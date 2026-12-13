//! The Bluetooth listener answers only mutually approved contacts that show
//! who they are first (an admission frame), unless the device is
//! discoverable: until then nobody learns the device's identity from it
//! (Appendix K, *Privacy*).

use std::time::Duration;

use threnody_core::Identity;
use threnody_core::handshake::Initiator;
use threnody_core::store::Home;
use threnody_net::frame::{read_frame, write_frame};
use threnody_net::{AcceptPolicy, Event, Node, NodeConfig};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;

fn node(
    dir: &std::path::Path,
    name: &str,
    policy: AcceptPolicy,
) -> (Node, UnboundedReceiver<Event>) {
    let home = Home::new(dir.join(name));
    let identity = home.create_identity(None).unwrap();
    Node::new(NodeConfig {
        home,
        identity,
        policy,
        constant_rate: None,
        tunnel_port: None,
    })
    .unwrap()
}

/// What a throwaway identity learns from `node`'s radio listener: the
/// identity HS2 authenticates, if it gets that far.
async fn probe(node: &Node) -> Option<threnody_core::PublicIdentity> {
    let (mut other, link) = tokio::io::duplex(1 << 16);
    let v = node.clone();
    let acc = tokio::spawn(async move {
        v.accept_stream(link, "ble", "AA:BB:CC:DD:EE:FF".into())
            .await
    });
    let throwaway = Identity::generate();
    let (ini, hs1) = Initiator::start(&throwaway).unwrap();
    write_frame(&mut other, &hs1).await.ok()?;
    let hs2 = timeout(Duration::from_secs(5), read_frame(&mut other))
        .await
        .ok()?
        .ok()??;
    let learned = ini.authenticate(&hs2).ok().map(|a| *a.peer());
    // Gone before HS3: no session.
    drop(other);
    let r = timeout(Duration::from_secs(20), acc)
        .await
        .unwrap()
        .unwrap();
    assert!(r.is_err(), "no session without HS3");
    learned
}

#[tokio::test]
async fn an_unknown_initiator_does_not_learn_the_identity_over_a_radio_link() {
    let dir = tempfile::tempdir().unwrap();
    for policy in [AcceptPolicy::ApprovedOnly, AcceptPolicy::Anyone] {
        let (node, _rx) = node(dir.path(), &format!("{policy:?}"), policy);
        let learned = probe(&node).await;
        assert_ne!(
            learned,
            Some(node.identity()),
            "the radio listener told an unknown initiator who it is"
        );
    }
}

#[tokio::test]
async fn a_discoverable_device_answers_anyone_for_a_while() {
    let dir = tempfile::tempdir().unwrap();
    let (node, _rx) = node(dir.path(), "n", AcceptPolicy::Anyone);
    node.set_discoverable(Some(Duration::from_secs(60)));
    assert!(node.discoverable());
    assert_eq!(probe(&node).await, Some(node.identity()));
    node.set_discoverable(Some(Duration::ZERO));
    assert!(!node.discoverable());
    assert_eq!(probe(&node).await, None);
}

/// Alice and bob, mutually approved over TCP, with discovery keys.
async fn contacts(dir: &std::path::Path) -> (Node, Node, UnboundedReceiver<Event>) {
    let (alice, _arx) = node(dir, "alice", AcceptPolicy::Anyone);
    let (bob, brx) = node(dir, "bob", AcceptPolicy::Anyone);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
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
    .expect("discovery keys exchanged");
    alice.disconnect(&bob.identity());
    bob.disconnect(&alice.identity());
    (alice, bob, brx)
}

#[tokio::test]
async fn a_contact_that_heard_the_advert_is_admitted() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob, _brx) = contacts(dir.path()).await;
    // Bob, with only contacts that admit themselves, refuses others.
    assert_eq!(probe(&bob).await, None);
    let _ = alice.ble_heard(&bob.ble_beacon(0x81), "");
    let (a_end, b_end) = tokio::io::duplex(1 << 16);
    let b = bob.clone();
    let acc = tokio::spawn(async move { b.accept_stream(b_end, "ble", "AA".into()).await });
    let got = timeout(
        Duration::from_secs(10),
        alice.connect_stream(
            a_end,
            "ble",
            "BB".into(),
            Some(bob.identity().fingerprint()),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(got, bob.identity());
    assert_eq!(acc.await.unwrap().unwrap(), alice.identity());
}

#[tokio::test]
async fn an_admission_from_an_old_advert_or_for_another_device_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob, _brx) = contacts(dir.path()).await;
    let (carol, _crx) = node(dir.path(), "carol", AcceptPolicy::Anyone);
    // Alice heard carol's advert? No: she heard bob's, but dials carol
    // with bob's fingerprint expected; carol never sees an admission she
    // can check, and alice never learns carol's identity.
    let _ = alice.ble_heard(&bob.ble_beacon(0x81), "");
    let (a_end, c_end) = tokio::io::duplex(1 << 16);
    let c = carol.clone();
    let acc = tokio::spawn(async move { c.accept_stream(c_end, "ble", "AA".into()).await });
    let r = timeout(
        Duration::from_secs(10),
        alice.connect_stream(
            a_end,
            "ble",
            "CC".into(),
            Some(bob.identity().fingerprint()),
        ),
    )
    .await
    .unwrap();
    assert!(r.is_err());
    assert!(acc.await.unwrap().is_err());
}
