//! The listener (TCP and QUIC) answers connections from local addresses
//! only for mutually approved contacts that show who they are first (an
//! admission frame), unless the device is discoverable; connections from
//! public addresses are answered as ever (Appendix E). Loopback stands in
//! for a local address here (`treat_loopback_as_local`).

use std::time::Duration;

use threnody_core::Identity;
use threnody_core::handshake::Initiator;
use threnody_core::store::Home;
use threnody_net::frame::{read_frame, write_frame};
use threnody_net::{AcceptPolicy, Event, Node, NodeConfig};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;

fn node(dir: &std::path::Path, name: &str) -> (Node, UnboundedReceiver<Event>) {
    let home = Home::new(dir.join(name));
    let identity = home.create_identity(None).unwrap();
    Node::new(NodeConfig {
        home,
        identity,
        policy: AcceptPolicy::Anyone,
        constant_rate: None,
        tunnel_port: None,
    })
    .unwrap()
}

/// Listens on TCP and QUIC on one loopback port.
async fn listening(n: &Node) -> std::net::SocketAddr {
    let addr = n.listen("127.0.0.1:0").await.unwrap();
    n.listen_quic(&addr.to_string()).await.unwrap();
    addr
}

/// What a throwaway identity learns over TCP: the identity HS2 shows.
async fn tcp_probe(addr: std::net::SocketAddr) -> Option<threnody_core::PublicIdentity> {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let me = Identity::generate();
    let (ini, hs1) = Initiator::start(&me).unwrap();
    write_frame(&mut s, &hs1).await.ok()?;
    let hs2 = timeout(Duration::from_secs(5), read_frame(&mut s))
        .await
        .ok()?
        .ok()??;
    ini.authenticate(&hs2).ok().map(|a| *a.peer())
}

/// Whether a fresh, unknown node gets a session over TCP and over QUIC.
async fn stranger_connects(
    dir: &std::path::Path,
    name: &str,
    addr: std::net::SocketAddr,
) -> (bool, bool) {
    let (s, _rx) = node(dir, name);
    s.listen_quic("127.0.0.1:0").await.unwrap();
    let tcp = timeout(Duration::from_secs(10), s.connect(&addr.to_string(), None))
        .await
        .unwrap()
        .is_ok();
    let quic = timeout(Duration::from_secs(10), s.connect_quic(addr, None))
        .await
        .unwrap()
        .is_ok();
    (tcp, quic)
}

#[tokio::test]
async fn an_unknown_initiator_from_a_local_address_learns_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (n, _rx) = node(dir.path(), "n");
    n.treat_loopback_as_local(true);
    let addr = listening(&n).await;
    assert_eq!(tcp_probe(addr).await, None, "TCP told who it is");
    assert_eq!(
        stranger_connects(dir.path(), "s", addr).await,
        (false, false),
        "a session came up"
    );
}

#[tokio::test]
async fn an_unknown_initiator_from_a_public_address_still_connects() {
    let dir = tempfile::tempdir().unwrap();
    let (n, _rx) = node(dir.path(), "n");
    let addr = listening(&n).await;
    assert_eq!(tcp_probe(addr).await, Some(n.identity()));
    assert_eq!(stranger_connects(dir.path(), "s", addr).await, (true, true));
}

#[tokio::test]
async fn a_discoverable_device_answers_unknown_initiators_from_local_addresses() {
    let dir = tempfile::tempdir().unwrap();
    let (n, _rx) = node(dir.path(), "n");
    n.treat_loopback_as_local(true);
    let addr = listening(&n).await;
    n.set_discoverable(Some(Duration::from_secs(60)));
    assert_eq!(tcp_probe(addr).await, Some(n.identity()));
    assert_eq!(stranger_connects(dir.path(), "s", addr).await, (true, true));
}

#[tokio::test]
async fn a_contact_from_a_local_address_is_admitted() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(dir.path(), "alice");
    let (bob, _brx) = node(dir.path(), "bob");
    alice.listen_quic("127.0.0.1:0").await.unwrap();
    let addr = listening(&bob).await;
    // Mutually approved, with discovery keys, over a public address.
    alice.connect(&addr.to_string(), None).await.unwrap();
    bob.accept_contact(&alice.identity());
    alice.set_approval(&bob.identity(), true).unwrap();
    bob.set_approval(&alice.identity(), true).unwrap();
    timeout(Duration::from_secs(10), async {
        while bob.contacts().iter().all(|c| c.discovery_key.is_none())
            || alice.contacts().iter().all(|c| c.discovery_key.is_none())
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    alice.disconnect(&bob.identity());
    // Now the address counts as local on both sides.
    alice.treat_loopback_as_local(true);
    bob.treat_loopback_as_local(true);
    assert_eq!(tcp_probe(addr).await, None, "others still get nothing");
    let fp = Some(bob.identity().fingerprint());
    for quic in [false, true] {
        timeout(Duration::from_secs(5), async {
            while alice.sessions().iter().any(|s| s.peer == bob.identity()) {
                alice.disconnect(&bob.identity());
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        let got = if quic {
            alice.connect_quic(addr, fp).await
        } else {
            alice.connect(&addr.to_string(), fp).await
        };
        assert_eq!(got.unwrap(), bob.identity(), "quic: {quic}");
    }
}

/// What a throwaway identity learns over TCP from `src`.
async fn tcp_probe_from(
    src: std::net::IpAddr,
    dst: std::net::SocketAddr,
) -> Option<threnody_core::PublicIdentity> {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind(std::net::SocketAddr::new(src, 0)).unwrap();
    let mut s = sock.connect(dst).await.unwrap();
    let me = Identity::generate();
    let (ini, hs1) = Initiator::start(&me).unwrap();
    write_frame(&mut s, &hs1).await.ok()?;
    let hs2 = timeout(Duration::from_secs(5), read_frame(&mut s))
        .await
        .ok()?
        .ok()??;
    ini.authenticate(&hs2).ok().map(|a| *a.peer())
}

/// A source on one of the device's own networks counts as local whatever
/// its address range (here the address of the interface the default route
/// uses; nothing is tested where that is already a private address).
#[tokio::test]
async fn an_unknown_initiator_on_the_same_network_learns_nothing_whatever_its_range() {
    let u = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    if u.connect("198.51.100.1:9").is_err() {
        eprintln!("skipped: no route");
        return;
    }
    let on_link = u.local_addr().unwrap().ip();
    if on_link.is_loopback() || threnody_core::discovery::is_local_address(on_link) {
        eprintln!("skipped: interface address {on_link} is private already");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (n, _rx) = node(dir.path(), "n");
    let bound = n.listen("0.0.0.0:0").await.unwrap();
    let dst = std::net::SocketAddr::new(on_link, bound.port());
    assert_eq!(
        tcp_probe_from(on_link, dst).await,
        None,
        "an unknown initiator on the same network ({on_link}) learned who the device is"
    );
}

/// A private source outside every one of the device's prefixes (another
/// subnet of a routed private network) counts as local too. Runs where
/// 10.99.99.99 is a local address without an interface address (as root:
/// `ip route add local 10.99.99.99/32 dev lo table local`); skips otherwise.
#[tokio::test]
async fn an_unknown_initiator_from_a_routed_private_address_learns_nothing() {
    let src: std::net::IpAddr = "10.99.99.99".parse().unwrap();
    if std::net::UdpSocket::bind((src, 0)).is_err() {
        eprintln!("skipped: 10.99.99.99 isn't a local address here");
        return;
    }
    let u = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    if u.connect("198.51.100.1:9").is_err() {
        eprintln!("skipped: no route");
        return;
    }
    let dst_ip = u.local_addr().unwrap().ip();
    let dir = tempfile::tempdir().unwrap();
    let (n, _rx) = node(dir.path(), "n");
    let bound = n.listen("0.0.0.0:0").await.unwrap();
    let dst = std::net::SocketAddr::new(dst_ip, bound.port());
    assert_eq!(
        tcp_probe_from(src, dst).await,
        None,
        "an unknown initiator from a private address outside our prefixes learned who the device is"
    );
}
