//! Prekey bundles are kept only from mutually approved peers.
//!
//! Honest nodes hand prekey bundles only to mutually approved contacts
//! (`prekeys_for`), so a bundle from anyone else is unsolicited and isn't
//! kept, whatever the accept policy lets through.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use threnody_core::prekey::{BundleBook, PrekeyStore};
use threnody_core::store::Home;
use threnody_core::{AppMessage, Identity};
use threnody_net::frame::write_frame;
use threnody_net::{AcceptPolicy, Event, Node, NodeConfig, handshake};
use tokio::io::DuplexStream;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn node(dir: &tempfile::TempDir, name: &str) -> (Node, UnboundedReceiver<Event>, Home) {
    let home = Home::new(dir.path().join(name));
    let identity = home.create_identity(None).unwrap();
    let (n, rx) = Node::new(NodeConfig {
        home: Home::new(dir.path().join(name)),
        identity,
        // The default in the Android app and the CLI.
        policy: AcceptPolicy::Anyone,
        constant_rate: None,
        tunnel_port: None,
    })
    .unwrap();
    (n, rx, home)
}

/// The bundle book `home`'s node last saved.
fn saved_book(home: &Home) -> BundleBook {
    let id = home.load_identity(None).unwrap();
    match home.load_state(&id, "bundles").unwrap() {
        Some(b) => BundleBook::decode(&b).unwrap(),
        None => BundleBook::default(),
    }
}

fn text(s: &str) -> AppMessage {
    AppMessage::Text {
        sent_ms: 0,
        body: s.into(),
        expires_in_s: None,
        id: 0,
        quote: None,
        forwarded: false,
        preview: None,
        card: None,
    }
}

/// A fresh identity connects to `bob` over a radio-style link (through
/// `accept_stream`), says Hello, sends a self-signed prekey bundle, then a
/// message request carrying `marker`. Returns that identity and its end of
/// the link (dropping it ends the session).
async fn unknown_sends_bundle(bob: &Node, marker: &str) -> (Identity, DuplexStream) {
    let unknown = Identity::generate();
    // Answering anyone over the radio, as when adding someone by hand.
    bob.set_discoverable(Some(Duration::from_secs(60)));
    let (mut x, y) = tokio::io::duplex(1 << 20);
    let b = bob.clone();
    let accepted = tokio::spawn(async move { b.accept_stream(y, "ble", "unknown".into()).await });
    let mut chan = handshake::initiate(&mut x, &unknown, Some(bob.identity().fingerprint()))
        .await
        .unwrap();
    assert_eq!(accepted.await.unwrap().unwrap(), unknown.public());

    let hello = AppMessage::Hello {
        features: threnody_core::message::FEATURES,
    };
    write_frame(&mut x, &chan.seal(&hello).unwrap())
        .await
        .unwrap();
    let bundle = PrekeyStore::new(now_ms()).bundle_for(&unknown, &bob.identity(), now_ms());
    let prekeys = AppMessage::Prekeys(bundle.encode().unwrap());
    write_frame(&mut x, &chan.seal(&prekeys).unwrap())
        .await
        .unwrap();
    write_frame(&mut x, &chan.seal(&text(marker)).unwrap())
        .await
        .unwrap();
    (unknown, x)
}

/// Waits for the message request carrying `body`: frames on a session are
/// handled in order, so by then the Prekeys before it has been too.
async fn request(rx: &mut UnboundedReceiver<Event>, body: &str) {
    timeout(Duration::from_secs(10), async {
        loop {
            match rx.recv().await {
                Some(Event::MessageRequest {
                    msg: AppMessage::Text { body: b, .. },
                    ..
                }) if b == body => return,
                Some(_) => {}
                None => panic!("event stream closed"),
            }
        }
    })
    .await
    .expect("the message request arrived");
}

#[tokio::test]
async fn a_bundle_from_a_peer_not_mutually_approved_is_not_kept() {
    let dir = tempfile::tempdir().unwrap();
    let (bob, mut brx, bob_home) = node(&dir, "bob");

    let mut links = Vec::new();
    let mut unknown = Vec::new();
    for i in 0..3 {
        let marker = format!("hi {i}");
        let (s, link) = unknown_sends_bundle(&bob, &marker).await;
        request(&mut brx, &marker).await;
        unknown.push(s.public());
        links.push(link);
    }

    let book = saved_book(&bob_home);
    let kept: Vec<_> = unknown
        .iter()
        .filter(|s| book.has(s, now_ms()))
        .map(|s| s.fingerprint().to_string())
        .collect();
    assert!(
        kept.is_empty(),
        "kept {} bundle(s) from peers not mutually approved: {kept:?}",
        kept.len()
    );
}

#[tokio::test]
async fn what_an_unknown_peer_supports_is_forgotten_when_its_session_ends() {
    let dir = tempfile::tempdir().unwrap();
    let (bob, mut brx, _) = node(&dir, "bob");
    let (s, link) = unknown_sends_bundle(&bob, "hello").await;
    request(&mut brx, "hello").await;
    let any = threnody_core::message::FEATURES;
    assert!(bob.supports(&s.public(), any));
    drop(link);
    timeout(Duration::from_secs(10), async {
        while !matches!(brx.recv().await, Some(Event::Disconnected { .. }) | None) {}
    })
    .await
    .unwrap();
    assert!(!bob.supports(&s.public(), any));
}
