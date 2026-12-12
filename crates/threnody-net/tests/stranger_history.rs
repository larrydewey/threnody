//! What a message request (from someone not accepted) stores is small,
//! however long its text, and a contact's message doesn't wait behind a
//! stream of texts from someone not accepted.

use std::time::{Duration, Instant};

use threnody_core::AppMessage;
use threnody_core::store::Home;
use threnody_net::{AcceptPolicy, Event, Node, NodeConfig};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;

fn node(dir: &tempfile::TempDir, name: &str) -> (Node, UnboundedReceiver<Event>) {
    let home = Home::new(dir.path().join(name));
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

fn text(id: u64, body: String) -> AppMessage {
    AppMessage::Text {
        sent_ms: 1,
        body,
        expires_in_s: None,
        id,
        quote: None,
        forwarded: false,
        preview: None,
        card: None,
    }
}

fn dir_bytes(p: &std::path::Path) -> u64 {
    // Files saved meanwhile come and go (written aside, then renamed):
    // one gone between listing and looking counts as nothing.
    let Ok(rd) = std::fs::read_dir(p) else {
        return 0;
    };
    rd.flatten()
        .filter_map(|e| Some((e.path(), e.metadata().ok()?)))
        .map(|(path, m)| {
            if m.is_dir() {
                dir_bytes(&path)
            } else {
                m.len()
            }
        })
        .sum()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_request_stores_little_and_doesnt_hold_up_contacts() {
    let dir = tempfile::tempdir().unwrap();
    let (bob, mut brx) = node(&dir, "bob");
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let (alice, _arx) = node(&dir, "alice");
    let alice_addr = alice.listen("127.0.0.1:0").await.unwrap();
    // Bob dials Alice: she is an accepted contact on his side.
    bob.connect(
        &alice_addr.to_string(),
        Some(alice.identity().fingerprint()),
    )
    .await
    .unwrap();
    let (other, _orx) = node(&dir, "other");
    let bob_id = other
        .connect(&addr.to_string(), Some(bob.identity().fingerprint()))
        .await
        .unwrap();
    let before = dir_bytes(&dir.path().join("bob"));
    other
        .send(&bob_id, text(1, "A".repeat(15 * 1024 * 1024)))
        .unwrap();
    loop {
        if let Some(Event::MessageRequest { .. }) =
            timeout(Duration::from_secs(300), brx.recv()).await.unwrap()
        {
            break;
        }
    }
    let grown = dir_bytes(&dir.path().join("bob")) - before;
    for i in 0..200u64 {
        other.send(&bob_id, text(100 + i, "x".into())).unwrap();
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    let t = Instant::now();
    alice.send(&bob.identity(), text(7, "hi".into())).unwrap();
    let latency = loop {
        match timeout(Duration::from_secs(300), brx.recv()).await.unwrap() {
            Some(Event::Message { peer, .. }) if peer == alice.identity() => break t.elapsed(),
            Some(_) => {}
            None => panic!("closed"),
        }
    };
    assert!(
        grown < 1024 * 1024,
        "a request grew the history by {grown} bytes"
    );
    assert!(
        latency < Duration::from_secs(1),
        "a contact's message waited {latency:?}"
    );
}
