//! A message request's file offers and cards count toward what the request
//! keeps: many offers with long captions, or texts with large cards, grow
//! it by little.

use std::sync::Arc;
use std::time::Duration;

use threnody_core::AppMessage;
use threnody_core::store::Home;
use threnody_core::transfer::Offer;
use threnody_net::{AcceptPolicy, Event, LargeFileStore, Node, NodeConfig};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;

struct NoFiles;

impl LargeFileStore for NoFiles {
    fn size(&self, _: &str) -> Option<u64> {
        None
    }

    fn read_at(&self, _: &str, _: u64, _: usize) -> Option<Vec<u8>> {
        None
    }

    fn keep_stream(&self, _: &str, _: bool, _: &mut dyn std::io::Read) -> Option<String> {
        None
    }

    fn free_space(&self) -> Option<u64> {
        Some(0)
    }
}

fn node(dir: &std::path::Path, name: &str) -> (Node, UnboundedReceiver<Event>) {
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

fn dir_bytes(p: &std::path::Path) -> u64 {
    let mut n = 0;
    let Ok(rd) = std::fs::read_dir(p) else {
        return 0;
    };
    for e in rd {
        let e = e.unwrap();
        let m = e.metadata().unwrap();
        n += if m.is_dir() {
            dir_bytes(&e.path())
        } else {
            m.len()
        };
    }
    n
}

/// Waits a while for what `brx` brings; how many requests came.
async fn requests_for(brx: &mut UnboundedReceiver<Event>, secs: u64) -> usize {
    let mut got = 0;
    let _ = timeout(Duration::from_secs(secs), async {
        while let Some(e) = brx.recv().await {
            if matches!(e, Event::MessageRequest { .. }) {
                got += 1;
            }
        }
    })
    .await;
    got
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_requests_offers_grow_it_by_little() {
    let dir = tempfile::tempdir().unwrap();
    let (bob, mut brx) = node(dir.path(), "bob");
    bob.set_large_file_store(Arc::new(NoFiles));
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let (m, _mrx) = node(dir.path(), "other");
    let bob_id = m
        .connect(&addr.to_string(), Some(bob.identity().fingerprint()))
        .await
        .unwrap();
    let before = dir_bytes(&dir.path().join("bob"));
    for i in 0..40u64 {
        let o = Offer {
            sent_ms: 1,
            id: 10 + i,
            name: format!("f{i}.bin"),
            size: 100_000_000,
            root: [i as u8; 32],
            key: [7; 32],
            sensitive: false,
            forwarded: false,
            clip: None,
            caption: "C".repeat(90 * 1024),
            album: 0,
            thumbnail: Vec::new(),
        };
        m.send(&bob_id, AppMessage::Offer(o.encode().unwrap()))
            .unwrap();
    }
    requests_for(&mut brx, 15).await;
    let grown = dir_bytes(&dir.path().join("bob")).saturating_sub(before);
    assert!(
        grown < 1024 * 1024,
        "offers grew the request by {grown} bytes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_requests_cards_count_toward_what_it_keeps() {
    use threnody_core::card::*;
    let dir = tempfile::tempdir().unwrap();
    let (bob, mut brx) = node(dir.path(), "bob");
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let (m, _mrx) = node(dir.path(), "other");
    let bob_id = m
        .connect(&addr.to_string(), Some(bob.identity().fingerprint()))
        .await
        .unwrap();
    let before = dir_bytes(&dir.path().join("bob"));
    for i in 0..30u64 {
        let card = Card {
            item: CardItem::Secret(SecretCard {
                kind: SecretKind::default(),
                title: "t".into(),
                fields: (0..16)
                    .map(|f| SecretField {
                        name: format!("f{f}"),
                        value: "\u{20AC}".repeat(2000),
                        hidden: false,
                    })
                    .collect(),
                source: String::new(),
            }),
            flags: 0,
            expires_in_s: 0,
        };
        m.send(
            &bob_id,
            AppMessage::Text {
                sent_ms: 1,
                body: "x".into(),
                expires_in_s: None,
                id: 10 + i,
                quote: None,
                forwarded: false,
                preview: None,
                card: Some(Box::new(card)),
            },
        )
        .unwrap();
    }
    requests_for(&mut brx, 15).await;
    let grown = dir_bytes(&dir.path().join("bob")).saturating_sub(before);
    assert!(
        grown < 256 * 1024,
        "cards grew the request by {grown} bytes"
    );
}
