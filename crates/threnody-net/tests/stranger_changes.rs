//! A message request's sender can't grow what the request keeps by
//! editing it, and reactions from peers not accepted don't hold up a
//! contact's messages. The receiving node runs on a 2-worker runtime, as
//! the FFI's does.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use threnody_core::AppMessage;
use threnody_core::store::Home;
use threnody_net::{AcceptPolicy, Event, Node, NodeConfig};
use tokio::runtime::Runtime;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;

fn mknode(dir: &std::path::Path, name: &str) -> (Node, UnboundedReceiver<Event>) {
    let home = Home::new(dir.join(name));
    let identity = home.create_identity(None).unwrap();
    Node::new(NodeConfig {
        home,
        identity,
        policy: AcceptPolicy::Anyone,
        constant_rate: Some(Duration::from_millis(1000)),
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

async fn requests(brx: &mut UnboundedReceiver<Event>, n: usize) {
    let mut got = 0;
    while got < n {
        match timeout(Duration::from_secs(600), brx.recv()).await.unwrap() {
            Some(Event::MessageRequest { .. }) => got += 1,
            Some(Event::MessageEdited { .. }) => panic!("a request's text was edited"),
            Some(_) => {}
            None => panic!("closed early"),
        }
    }
}

/// How much `senders` requests grew by editing, the worst latency of a
/// contact's messages while they react as fast as they can, and whether a
/// new contact connected meanwhile. Each edit is `edit` bytes: together
/// they stay within what frames from peers not accepted may hold at once.
fn edits_and_reactions(senders: usize, edit: usize) -> (u64, Duration, bool) {
    let dir = tempfile::tempdir().unwrap();
    let dirp = dir.path().to_path_buf();
    let bob_rt: Arc<Runtime> = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap(),
    );
    let (bob, mut brx) = {
        let _g = bob_rt.enter();
        mknode(&dirp, "bob")
    };
    let bob = Arc::new(bob);
    let bob_id = bob.identity();
    let bob_addr = bob_rt.block_on(bob.listen("127.0.0.1:0")).unwrap();
    let drv: Arc<Runtime> = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(8)
            .enable_all()
            .build()
            .unwrap(),
    );
    let (alice, _arx) = {
        let _g = drv.enter();
        mknode(&dirp, "alice")
    };
    let alice = Arc::new(alice);
    let alice_addr = drv.block_on(alice.listen("127.0.0.1:0")).unwrap();
    bob_rt
        .block_on(bob.connect(
            &alice_addr.to_string(),
            Some(alice.identity().fingerprint()),
        ))
        .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let _g = drv.enter();
    drv.block_on(async {
        let mut others = Vec::new();
        for i in 0..senders {
            let (m, _rx) = mknode(&dirp, &format!("other{i}"));
            let m = Arc::new(m);
            // At most 4 sessions from one source: spread over loopback.
            let src = format!("127.0.0.{}", 1 + i / 4);
            let sock = tokio::net::TcpSocket::new_v4().unwrap();
            sock.bind(format!("{src}:0").parse().unwrap()).unwrap();
            let stream = sock.connect(bob_addr).await.unwrap();
            let id = m
                .connect_stream(
                    stream,
                    "tcp",
                    bob_addr.to_string(),
                    Some(bob_id.fingerprint()),
                )
                .await
                .unwrap();
            m.send(&id, text(1, "hi".into())).unwrap();
            others.push((m, id));
        }
        requests(&mut brx, senders).await;
        // Requests are stored at a pace: let it catch up.
        tokio::time::sleep(Duration::from_millis(2500)).await;
        let before = dir_bytes(&dirp.join("bob"));
        // Each edits its text to something long, then writes once more:
        // that one, handled after the edit, shows the edit was handled.
        for (m, id) in &others {
            m.send(
                id,
                AppMessage::Edit {
                    conversation: Vec::new(),
                    id: 1,
                    body: "A".repeat(edit),
                },
            )
            .unwrap();
            m.send(id, text(2, "again".into())).unwrap();
        }
        requests(&mut brx, senders).await;
        let grown = dir_bytes(&dirp.join("bob")).saturating_sub(before);
        for (m, id) in &others {
            let (m, id, stop) = (m.clone(), *id, stop.clone());
            tokio::spawn(async move {
                let mut add = true;
                while !stop.load(Ordering::Relaxed) {
                    let _ = m.send(
                        &id,
                        AppMessage::React {
                            conversation: Vec::new(),
                            id: 1,
                            emoji: "👍".into(),
                            add,
                        },
                    );
                    add = !add;
                    // 100 a second each, 16 times what all strangers may
                    // send: more would only have this test's own senders
                    // take the machine (on 2 cores in a debug build, faster
                    // sending left the node itself idle and starved).
                    tokio::time::sleep(Duration::from_millis(10)).await;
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
                match timeout(Duration::from_secs(120), brx.recv()).await.unwrap() {
                    Some(Event::Message { peer, .. }) if peer == alice.identity() => {
                        break t.elapsed();
                    }
                    Some(_) => {}
                    None => panic!("closed"),
                }
            };
            worst = worst.max(lat);
        }
        let (charlie, _crx) = mknode(&dirp, "charlie");
        let hs = timeout(
            Duration::from_secs(15),
            charlie.connect(&bob_addr.to_string(), Some(bob_id.fingerprint())),
        )
        .await;
        // Someone new, not accepted either, writes meanwhile: its request
        // gets through while the others still send as fast as they can.
        let (honest, _hrx) = mknode(&dirp, "honest");
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind("127.0.0.250:0".parse().unwrap()).unwrap();
        let stream = sock.connect(bob_addr).await.unwrap();
        let id = honest
            .connect_stream(
                stream,
                "tcp",
                bob_addr.to_string(),
                Some(bob_id.fingerprint()),
            )
            .await
            .unwrap();
        honest.send(&id, text(1, "hello".into())).unwrap();
        let t = Instant::now();
        let heard = timeout(Duration::from_secs(10), async {
            loop {
                match brx.recv().await {
                    Some(Event::MessageRequest { peer, .. }) if peer == honest.identity() => break,
                    Some(_) => {}
                    None => panic!("closed"),
                }
            }
        })
        .await
        .is_ok();
        assert!(heard, "a new request didn't get through within 10 s");
        eprintln!("a new request got through after {:?}", t.elapsed());
        stop.store(true, Ordering::Relaxed);
        (grown, worst, matches!(hs, Ok(Ok(_))))
    })
}

#[test]
fn one_request_cant_grow_by_editing() {
    let (grown, worst, _) = edits_and_reactions(1, 15 * 1024 * 1024);
    assert!(
        grown < 1024 * 1024,
        "an edit grew the request by {grown} bytes"
    );
    assert!(
        worst < Duration::from_secs(1),
        "a contact's message waited {worst:?}"
    );
}

#[test]
fn contacts_go_on_while_four_requests_edit_and_react() {
    let (grown, worst, connected) = edits_and_reactions(4, 15 * 1024 * 1024);
    assert!(connected, "a new contact couldn't connect");
    assert!(
        grown < 1024 * 1024,
        "edits grew the requests by {grown} bytes"
    );
    assert!(
        worst < Duration::from_secs(1),
        "a contact's message waited {worst:?}"
    );
}

#[test]
fn contacts_go_on_while_sixteen_requests_edit_and_react() {
    let (grown, worst, connected) = edits_and_reactions(16, 1024 * 1024);
    assert!(connected, "a new contact couldn't connect");
    assert!(
        grown < 1024 * 1024,
        "edits grew the requests by {grown} bytes"
    );
    assert!(
        // Sixteen senders on a 2-core debug build starve the node's own
        // threads at times: within a few cover beats is what counts.
        worst < Duration::from_secs(3),
        "a contact's message waited {worst:?}"
    );
}
