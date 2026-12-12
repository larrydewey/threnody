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
