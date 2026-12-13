//! A stranger's long first text over the pace still arrives in its own
//! session, even when it's larger than the session's deferral budget.

use std::time::Duration;

use threnody_core::AppMessage;
use threnody_core::store::Home;
use threnody_net::{AcceptPolicy, Event, Node, NodeConfig};
use tokio::time::timeout;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_long_first_text_over_the_pace_still_arrives_in_its_session() {
    let dir = tempfile::tempdir().unwrap();
    let mk = |name: &str| {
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
    };
    let (bob, mut brx) = mk("bob");
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let text = |id: u64, body: String| AppMessage::Text {
        sent_ms: 1,
        body,
        expires_in_s: None,
        id,
        quote: None,
        forwarded: false,
        preview: None,
        card: None,
    };
    // Four strangers behind one address (the source's burst is 3), each
    // sending one long first message (a pasted text, 300 KiB).
    let mut keep = Vec::new();
    for i in 0..4 {
        let (s, rx) = mk(&format!("s{i}"));
        let bid = s.connect(&addr.to_string(), None).await.unwrap();
        keep.push((s, rx, bid));
    }
    for (k, (s, _, bid)) in keep.iter().enumerate() {
        s.send(bid, text(1 + k as u64, "P".repeat(300 * 1024)))
            .unwrap();
    }
    let mut got = 0;
    let r = timeout(Duration::from_secs(30), async {
        while got < 4 {
            match brx.recv().await {
                Some(Event::MessageRequest { .. }) => got += 1,
                Some(_) => {}
                None => break,
            }
        }
    })
    .await;
    assert!(
        r.is_ok(),
        "only {got} of 4 long first messages arrived within 30 s (same sessions)"
    );
}
