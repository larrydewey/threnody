//! A beacon heard again from another Bluetooth address (anyone can
//! record one and play it back) must not take the contact's automatic
//! dial slot. The dial to that address reaches no one; a beacon from the
//! contact's own address, heard right after, must still be dialed.

use std::time::{Duration, Instant};

use threnody_core::identity::PublicIdentity;
use threnody_core::store::Home;
use threnody_net::{AcceptPolicy, Node, NodeConfig};
use tokio::time::timeout;

fn node(dir: &std::path::Path, name: &str) -> Node {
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
    .0
}

/// The advert `data` was heard from advertiser address `addr` at `now`.
fn heard(n: &Node, data: &[u8], addr: &str, now: Instant) -> Option<(PublicIdentity, u16)> {
    n.ble_heard_from_at(data, addr, now)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_beacon_copied_to_another_address_does_not_hold_back_the_contact() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (node(dir.path(), "a"), node(dir.path(), "b"));
    let addr = b.listen("127.0.0.1:0").await.unwrap();
    a.connect(&addr.to_string(), None).await.unwrap();
    b.accept_contact(&a.identity());
    a.set_approval(&b.identity(), true).unwrap();
    b.set_approval(&a.identity(), true).unwrap();
    timeout(Duration::from_secs(30), async {
        while b.contacts().iter().all(|c| c.discovery_key.is_none())
            || a.contacts().iter().all(|c| c.discovery_key.is_none())
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    a.disconnect(&b.identity());
    b.disconnect(&a.identity());
    timeout(Duration::from_secs(30), async {
        while !a.sessions().is_empty() || !b.sessions().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // The dialing rule: the side with the smaller key dials at once.
    let (dialer, contact) = if a.identity().as_bytes() < b.identity().as_bytes() {
        (&a, &b)
    } else {
        (&b, &a)
    };
    let contact_id = contact.identity();

    // Someone recorded the contact's advert and plays it back, unchanged,
    // from their own random address. The dialer recognises it and dials
    // that address; the dial reaches no one.
    let recorded = contact.ble_beacon(0x0081);
    let t0 = Instant::now();
    assert_eq!(
        heard(dialer, &recorded, "OTHER:01", t0),
        Some((contact_id, 0x0081)),
        "precondition: the copy is recognised (beacons carry no address)"
    );

    // One second later the contact's own fresh advert arrives from its own
    // address. It must be dialed: the other address must not hold the
    // contact's only dial slot (and its back-off) for 30 s to 5 min.
    let genuine = contact.ble_beacon(0x0081);
    assert_eq!(
        heard(dialer, &genuine, "CONTACT:02", t0 + Duration::from_secs(1)),
        Some((contact_id, 0x0081)),
        "a copied beacon from another address held back the contact's own beacon"
    );
}
