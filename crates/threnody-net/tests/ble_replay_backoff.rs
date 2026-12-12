//! Automatic Bluetooth dials to a contact whose beacon keeps being heard
//! but whose dials bring no session back off: the gaps between them grow.

use std::time::{Duration, Instant};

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

#[tokio::test(flavor = "multi_thread")]
async fn redials_without_a_session_back_off() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob) = (node(dir.path(), "alice"), node(dir.path(), "bob"));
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
    .unwrap();
    alice.disconnect(&bob.identity());
    bob.disconnect(&alice.identity());
    tokio::time::sleep(Duration::from_millis(300)).await;

    // One beacon, heard over and over; no dial brings a session.
    let beacon = alice.ble_beacon(0x0081);
    let start = Instant::now();
    let mut dials = Vec::new();
    if bob.ble_heard_at(&beacon, start).is_some() {
        dials.push(0);
    }
    while start.elapsed() < Duration::from_secs(95) {
        // Heard for long enough that either side dials.
        let now = Instant::now() + Duration::from_secs(46);
        if bob.ble_heard_at(&beacon, now).is_some() {
            dials.push(start.elapsed().as_secs());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(dials.len() >= 2, "no dial at all: {dials:?}");
    let gaps: Vec<u64> = dials.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(
        gaps.windows(2).all(|g| g[1] >= g[0] + 10),
        "redials at a fixed interval: dials at {dials:?} s, gaps {gaps:?}"
    );
}
