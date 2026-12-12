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
    let got = requests_for(&mut brx, 15).await;
    let grown = dir_bytes(&dir.path().join("bob")).saturating_sub(before);
    assert!(got >= 5, "only {got} offers were kept");
    assert!(
        grown < 1024 * 1024,
        "offers grew the request by {grown} bytes"
    );
}

/// `n` texts from a request, each with a secret card of `fields` fields
/// of `value` characters; how many came, and how much the request grew.
async fn carded(n: u64, fields: usize, value: usize) -> (usize, u64) {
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
    for i in 0..n {
        let card = Card {
            item: CardItem::Secret(SecretCard {
                kind: SecretKind::default(),
                title: "t".into(),
                fields: (0..fields)
                    .map(|f| SecretField {
                        name: format!("f{f}"),
                        value: "\u{20AC}".repeat(value),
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
    let got = requests_for(&mut brx, 15).await;
    let grown = dir_bytes(&dir.path().join("bob")).saturating_sub(before);
    (got, grown)
}

/// Large cards (each past what a request keeps) don't get in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_requests_large_cards_count_toward_what_it_keeps() {
    let (_, grown) = carded(30, 16, 2000).await;
    assert!(
        grown < 256 * 1024,
        "cards grew the request by {grown} bytes"
    );
}

/// Small cards (about 1 KiB each) do, until the request is full.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_requests_small_cards_get_in_until_it_is_full() {
    let (got, grown) = carded(30, 1, 300).await;
    assert!(got >= 5, "only {got} small cards got in");
    assert!(got < 30, "all {got} cards got in");
    assert!(
        grown < 256 * 1024,
        "cards grew the request by {grown} bytes"
    );
}
