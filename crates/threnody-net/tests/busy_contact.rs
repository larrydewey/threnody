//! One contact changing its long conversation as fast as it can (edits and
//! reactions, each rewriting that conversation) doesn't hold up another
//! contact's messages. The receiving node runs on a 2-worker runtime, as
//! the FFI's does.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use threnody_core::AppMessage;
use threnody_core::store::Home;
use threnody_net::{AcceptPolicy, Event, Node, NodeConfig};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;

fn mknode(dir: &std::path::Path, name: &str) -> (Node, UnboundedReceiver<Event>) {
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

#[test]
fn a_busy_contact_doesnt_hold_up_another() {
    let dir = tempfile::tempdir().unwrap();
    let dirp = dir.path().to_path_buf();
    let bob_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (bob, mut brx) = {
        let _g = bob_rt.enter();
        mknode(&dirp, "bob")
    };
    let bob_id = bob.identity();
    let drv = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let (alice, _arx) = {
        let _g = drv.enter();
        mknode(&dirp, "alice")
    };
    let (busy, _crx) = {
        let _g = drv.enter();
        mknode(&dirp, "busy")
    };
    let alice_addr = drv.block_on(alice.listen("127.0.0.1:0")).unwrap();
    let busy_addr = drv.block_on(busy.listen("127.0.0.1:0")).unwrap();
    // Bob dials both, so both are accepted contacts on his side.
    for (n, a) in [(&alice, alice_addr), (&busy, busy_addr)] {
        bob_rt
            .block_on(bob.connect(&a.to_string(), Some(n.identity().fingerprint())))
            .unwrap();
    }
    let stop = Arc::new(AtomicBool::new(false));
    let _g = drv.enter();
    let worst = drv.block_on(async {
        // A long conversation: every change to it rewrites it all.
        busy.send(&bob_id, text(1, "A".repeat(8 * 1024 * 1024)))
            .unwrap();
        loop {
            match timeout(Duration::from_secs(300), brx.recv()).await.unwrap() {
                Some(Event::Message { peer, .. }) if peer == busy.identity() => break,
                Some(_) => {}
                None => panic!("closed"),
            }
        }
        let busy = Arc::new(busy);
        {
            let (busy, stop) = (busy.clone(), stop.clone());
            tokio::spawn(async move {
                let mut k = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    let m = if k.is_multiple_of(2) {
                        AppMessage::React {
                            conversation: Vec::new(),
                            id: 1,
                            emoji: "👍".into(),
                            add: k.is_multiple_of(4),
                        }
                    } else {
                        AppMessage::Edit {
                            conversation: Vec::new(),
                            id: 1,
                            body: format!("edit {k}"),
                        }
                    };
                    let _ = busy.send(&bob_id, m);
                    k += 1;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            });
        }
        let mut worst = Duration::ZERO;
        for round in 0..5u64 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let t = Instant::now();
            alice
                .send(&bob_id, text(1000 + round, "hi".into()))
                .unwrap();
            let lat = loop {
                match timeout(Duration::from_secs(60), brx.recv()).await.unwrap() {
                    Some(Event::Message { peer, .. }) if peer == alice.identity() => {
                        break t.elapsed();
                    }
                    Some(_) => {}
                    None => panic!("closed"),
                }
            };
            worst = worst.max(lat);
        }
        stop.store(true, Ordering::Relaxed);
        worst
    });
    assert!(
        worst < Duration::from_secs(1),
        "a contact's message waited {worst:?}"
    );
}
