//! A disappearing text still waiting for its
//! recipient must not go into a backup (Appendix C, *Backups*: "A backup
//! leaves out disappearing messages, expired or not"), nor come back with
//! a restore to be sent again later.

use std::time::Duration;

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
    timeout(Duration::from_secs(30), async {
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

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn backup_leaves_out_pending_disappearing_texts() {
    let dir = tempfile::tempdir().unwrap();
    let (a, _arx, _) = spawn(&dir, "a").await;
    let (b, mut brx, baddr) = spawn(&dir, "b").await;
    let bid = a.connect(&baddr, None).await.unwrap();
    next(&mut brx, |e| matches!(e, Event::Connected { .. })).await;
    b.accept_contact(&a.identity());
    a.set_timer(&bid, Some(7 * 24 * 3600)).unwrap();

    // Bob goes away; Alice's disappearing text waits for him.
    b.shutdown();
    drop(brx);
    let gone = std::time::Instant::now();
    while a.sessions().iter().any(|s| s.peer == bid) {
        assert!(gone.elapsed() < Duration::from_secs(30), "session stayed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let secret = "meet at the north gate 23:00 (disappearing)";
    let report = a.send_text(&bid, secret).unwrap();
    assert_eq!(report.live, 0, "{report:?}");

    let pass = "correct horse battery staple";
    let backup = a.export_backup(pass).unwrap();
    a.shutdown();

    let c = Home::new(dir.path().join("restored"));
    let restored = c.restore_backup(&backup, pass, None).unwrap();
    let unacked = c.load_state(&restored.identity, "unacked").unwrap();
    assert!(
        unacked.is_none_or(|u| !contains(&u, secret.as_bytes())),
        "restored `unacked` holds the disappearing text"
    );
    let names: Vec<String> = std::fs::read_dir(c.dir())
        .unwrap()
        .filter_map(|e| {
            e.ok()?
                .file_name()
                .to_str()?
                .strip_suffix(".state")
                .map(str::to_string)
        })
        .collect();
    assert!(!names.is_empty());
    for name in names {
        let Ok(Some(b)) = c.load_state(&restored.identity, &name) else {
            continue;
        };
        assert!(
            !contains(&b, secret.as_bytes()),
            "restored state `{name}` holds the disappearing text"
        );
    }
}
