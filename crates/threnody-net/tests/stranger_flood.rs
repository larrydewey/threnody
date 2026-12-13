//! A contact's messages are recorded promptly, and a new contact can still
//! connect, while several peers not accepted send texts as fast as they
//! can. The receiving node runs on a 2-worker runtime, as the FFI's does.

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

/// The worst latency of a contact's messages, and whether a new contact
/// connected, with `senders` peers not accepted sending meanwhile, each
/// first sending a text of `first` bytes. Together those first texts stay
/// within what frames from peers not accepted may hold at once (four
/// maximal frames): past it their sessions are refused, by design, and
/// their senders try again only minutes later.
fn busy(senders: usize, first: usize) -> (Duration, bool) {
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
    // Bob dials Alice, so she is an accepted contact on his side.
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
            m.send(&id, text(1, "A".repeat(first))).unwrap();
            others.push((m, id));
        }
        let mut first = 0;
        while first < senders {
            match timeout(Duration::from_secs(600), brx.recv()).await.unwrap() {
                Some(Event::MessageRequest { .. }) => first += 1,
                Some(_) => {}
                None => panic!("closed early"),
            }
        }
        for (m, id) in &others {
            let (m, id, stop) = (m.clone(), *id, stop.clone());
            tokio::spawn(async move {
                let mut k = 100u64;
                while !stop.load(Ordering::Relaxed) {
                    let _ = m.send(&id, text(k, "x".into()));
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
        let (charlie, _crx) = mknode(&dirp, "charlie");
        let hs = timeout(
            Duration::from_secs(15),
            charlie.connect(&bob_addr.to_string(), Some(bob_id.fingerprint())),
        )
        .await;
        stop.store(true, Ordering::Relaxed);
        (worst, matches!(hs, Ok(Ok(_))))
    })
}

#[test]
fn contacts_go_on_while_four_from_one_source_send() {
    let (worst, connected) = busy(4, 15 * 1024 * 1024);
    assert!(connected, "a new contact couldn't connect");
    assert!(
        worst < Duration::from_secs(1),
        "a contact's message waited {worst:?}"
    );
}

#[test]
fn contacts_go_on_while_sixteen_send() {
    let (worst, connected) = busy(16, 2 * 1024 * 1024);
    assert!(connected, "a new contact couldn't connect");
    // Sixteen senders on a 2-core debug build starve the node's own
    // threads at times: within a few cover beats is what counts.
    assert!(
        worst < Duration::from_secs(3),
        "a contact's message waited {worst:?}"
    );
}
