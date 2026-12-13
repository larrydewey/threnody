//! Over the wire: a contact's `Edit` enlarging its
//! earlier text must not wipe the conversation (our messages, the pin).

use std::time::Duration;

use threnody_core::AppMessage;
use threnody_core::store::Home;
use threnody_net::{AcceptPolicy, Event, Node, NodeConfig};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;

async fn spawn(dir: &tempfile::TempDir, name: &str) -> (Node, UnboundedReceiver<Event>, String) {
    let home = Home::new(dir.path().join(name));
    let identity = home.create_identity(None).unwrap();
    let (node, rx) = Node::new(NodeConfig {
        home,
        identity,
        policy: AcceptPolicy::Anyone,
        constant_rate: None,
        tunnel_port: None,
    })
    .unwrap();
    let addr = node.listen("127.0.0.1:0").await.unwrap().to_string();
    (node, rx, addr)
}

async fn next(rx: &mut UnboundedReceiver<Event>, pred: impl Fn(&Event) -> bool) -> Event {
    timeout(Duration::from_secs(60), async {
        loop {
            let e = rx.recv().await.expect("event stream open");
            if pred(&e) {
                return e;
            }
        }
    })
    .await
    .expect("expected event did not arrive")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_contacts_edit_cannot_wipe_the_conversation() {
    let dir = tempfile::tempdir().unwrap();
    let (a, _arx, _) = spawn(&dir, "a").await;
    let (b, mut brx, baddr) = spawn(&dir, "b").await;
    let bid = a.connect(&baddr, None).await.unwrap();
    let aid = a.identity();
    next(&mut brx, |e| matches!(e, Event::Connected { .. })).await;
    b.accept_contact(&aid);
    a.accept_contact(&bid);

    // Ours: one we pin, and a long one.
    b.send_text(&aid, "my own message").unwrap();
    b.send_text(&aid, &"o".repeat(1 << 20)).unwrap();
    let conv = b.conversation_for(&aid);
    let mine = b.history(conv).unwrap().entries()[0].message_id();
    assert!(b.pin(&aid, mine, true));

    // Theirs, then their edit of it into one of 15.5 MiB (fits a frame).
    a.send(
        &bid,
        AppMessage::Text {
            sent_ms: 1,
            body: "hi".into(),
            expires_in_s: None,
            id: 5,
            quote: None,
            forwarded: false,
            preview: None,
            card: None,
        },
    )
    .unwrap();
    next(&mut brx, |e| matches!(e, Event::Message { .. })).await;
    a.send(
        &bid,
        AppMessage::Edit {
            conversation: Vec::new(),
            id: 5,
            body: "z".repeat(31 << 19),
        },
    )
    .unwrap();
    next(&mut brx, |e| matches!(e, Event::MessageEdited { .. })).await;

    let h = b.history(conv).unwrap();
    let lens: Vec<(bool, usize)> = h
        .entries()
        .iter()
        .map(|e| (e.outgoing, e.text.len()))
        .collect();
    eprintln!("after the edit: {lens:?}, pinned {:?}", h.pinned());
    assert!(
        h.entries()
            .iter()
            .any(|e| e.outgoing && e.text == "my own message"),
        "one edit from a contact evicted our messages"
    );
    assert_eq!(h.pinned(), [mine], "the pin was dropped");
}
