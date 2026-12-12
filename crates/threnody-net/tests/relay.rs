use std::time::Duration;

use threnody_core::AppMessage;
use threnody_core::store::Home;
use threnody_net::{AcceptPolicy, Event, Node, NodeConfig};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;

struct N {
    node: Node,
    rx: UnboundedReceiver<Event>,
    addr: String,
}

async fn spawn(dir: &tempfile::TempDir, name: &str) -> N {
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
    N { node, rx, addr }
}

async fn next(rx: &mut UnboundedReceiver<Event>, pred: impl Fn(&Event) -> bool) -> Event {
    timeout(Duration::from_secs(20), async {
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

/// Connects x -> y directly and (optionally) approves both ways.
async fn link(x: &mut N, y: &mut N, approve: bool) {
    let yid = x.node.connect(&y.addr, None).await.unwrap();
    next(&mut y.rx, |e| matches!(e, Event::Connected { .. })).await;
    if approve {
        x.node.set_approval(&yid, true).unwrap();
        y.node.set_approval(&x.node.identity(), true).unwrap();
        next(&mut x.rx, |e| {
            matches!(e, Event::ApprovalChanged { mutual: true, .. })
        })
        .await;
        next(&mut y.rx, |e| {
            matches!(e, Event::ApprovalChanged { mutual: true, .. })
        })
        .await;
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

#[tokio::test]
async fn one_relay_carries_an_end_to_end_session() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b, mut c) = (
        spawn(&dir, "a").await,
        spawn(&dir, "b").await,
        spawn(&dir, "c").await,
    );
    link(&mut a, &mut b, true).await;
    link(&mut c, &mut b, true).await;
    let cid = c.node.identity();

    assert_eq!(
        a.node.connect_relayed(cid.fingerprint()).await.unwrap(),
        cid
    );
    let Event::Connected { peer, .. } = next(
        &mut c.rx,
        |e| matches!(e, Event::Connected { peer, .. } if *peer == a.node.identity()),
    )
    .await
    else {
        unreachable!()
    };
    assert_eq!(peer, a.node.identity());
    let s = a
        .node
        .sessions()
        .into_iter()
        .find(|s| s.peer == cid)
        .unwrap();
    assert_eq!((s.transport, s.via), ("relay", Some(b.node.identity())));

    c.node.accept_contact(&a.node.identity()); // else a's messages are requests
    a.node.send(&cid, text("through b")).unwrap();
    let Event::Message { peer, msg } =
        next(&mut c.rx, |e| matches!(e, Event::Message { .. })).await
    else {
        unreachable!()
    };
    assert_eq!((peer, msg), (a.node.identity(), text("through b")));
    c.node.send(&a.node.identity(), text("and back")).unwrap();
    next(
        &mut a.rx,
        |e| matches!(e, Event::Message { msg, .. } if *msg == text("and back")),
    )
    .await;
    // The relay never saw a session with either endpoint beyond its own links.
    assert_eq!(b.node.sessions().len(), 2);
}

#[tokio::test]
async fn two_relays_in_a_chain() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = spawn(&dir, "a").await;
    let mut b = spawn(&dir, "b").await;
    let mut d = spawn(&dir, "d").await;
    let mut c = spawn(&dir, "c").await;
    link(&mut a, &mut b, true).await;
    link(&mut b, &mut d, true).await;
    link(&mut d, &mut c, true).await;
    let cid = c.node.identity();
    a.node.connect_relayed(cid.fingerprint()).await.unwrap();
    c.node.accept_contact(&a.node.identity());
    a.node.send(&cid, text("two hops")).unwrap();
    next(
        &mut c.rx,
        |e| matches!(e, Event::Message { msg, .. } if *msg == text("two hops")),
    )
    .await;
}

#[tokio::test]
async fn relays_only_serve_approved_neighbours() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b, mut c) = (
        spawn(&dir, "a").await,
        spawn(&dir, "b").await,
        spawn(&dir, "c").await,
    );
    link(&mut a, &mut b, false).await; // connected, not approved
    link(&mut c, &mut b, true).await;
    assert!(
        a.node
            .connect_relayed(c.node.identity().fingerprint())
            .await
            .is_err()
    );

    // b approves a, but not the destination: still refused.
    let (mut a2, mut c2) = (spawn(&dir, "a2").await, spawn(&dir, "c2").await);
    link(&mut a2, &mut b, true).await;
    link(&mut c2, &mut b, false).await;
    assert!(
        a2.node
            .connect_relayed(c2.node.identity().fingerprint())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn relayed_session_ends_when_the_relay_link_drops() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b, mut c) = (
        spawn(&dir, "a").await,
        spawn(&dir, "b").await,
        spawn(&dir, "c").await,
    );
    link(&mut a, &mut b, true).await;
    link(&mut c, &mut b, true).await;
    let cid = c.node.identity();
    a.node.connect_relayed(cid.fingerprint()).await.unwrap();
    next(
        &mut c.rx,
        |e| matches!(e, Event::Connected { peer, .. } if *peer == a.node.identity()),
    )
    .await;
    // Drop the a-b link: the circuit, and so the a-c session, must end.
    a.node.disconnect(&b.node.identity());
    next(
        &mut a.rx,
        |e| matches!(e, Event::Disconnected { peer, .. } if *peer == cid),
    )
    .await;
    next(
        &mut c.rx,
        |e| matches!(e, Event::Disconnected { peer, .. } if *peer == a.node.identity()),
    )
    .await;
}

#[tokio::test]
async fn cycles_without_a_path_are_refused_promptly() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = spawn(&dir, "a").await;
    let mut b = spawn(&dir, "b").await;
    let mut d = spawn(&dir, "d").await;
    let mut e = spawn(&dir, "e").await;
    let z = spawn(&dir, "z").await; // never linked
    link(&mut a, &mut b, true).await;
    link(&mut b, &mut d, true).await;
    link(&mut d, &mut e, true).await;
    link(&mut e, &mut b, true).await; // b-d-e-b cycle
    let started = std::time::Instant::now();
    assert!(
        a.node
            .connect_relayed(z.node.identity().fingerprint())
            .await
            .is_err()
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "search did not terminate promptly"
    );
}

#[tokio::test]
async fn bluetooth_only_device_reaches_ip_peer_through_a_relay() {
    let dir = tempfile::tempdir().unwrap();
    let (mut phone, mut laptop, mut server) = (
        spawn(&dir, "phone").await,
        spawn(&dir, "laptop").await,
        spawn(&dir, "server").await,
    );
    // phone <-> laptop over a non-IP byte stream (as over Bluetooth).
    let (p_end, l_end) = tokio::io::duplex(1 << 16);
    let l = laptop.node.clone();
    // Not contacts yet: the laptop answers while discoverable.
    l.set_discoverable(Some(Duration::from_secs(60)));
    tokio::spawn(async move { l.accept_stream(l_end, "ble", "AA:BB".into()).await });
    let lid = phone
        .node
        .connect_stream(p_end, "ble", "CC:DD".into(), None)
        .await
        .unwrap();
    next(&mut laptop.rx, |e| matches!(e, Event::Connected { .. })).await;
    phone.node.set_approval(&lid, true).unwrap();
    laptop
        .node
        .set_approval(&phone.node.identity(), true)
        .unwrap();
    next(&mut phone.rx, |e| {
        matches!(e, Event::ApprovalChanged { mutual: true, .. })
    })
    .await;
    // laptop <-> server over TCP.
    link(&mut laptop, &mut server, true).await;

    // The phone holds only an invite whose address it cannot reach.
    let sid = server.node.identity();
    let got = phone
        .node
        .reach(Some("127.0.0.1:1"), Some(sid.fingerprint()))
        .await
        .unwrap();
    assert_eq!(got, sid);
    let s = phone
        .node
        .sessions()
        .into_iter()
        .find(|s| s.peer == sid)
        .unwrap();
    assert_eq!(s.via, Some(lid));

    server.node.accept_contact(&phone.node.identity()); // else a request
    phone
        .node
        .send(&sid, text("over the radio and the wire"))
        .unwrap();
    let e = next(&mut server.rx, |e| matches!(e, Event::Message { .. })).await;
    assert!(matches!(e, Event::Message { peer, .. } if peer == phone.node.identity()));

    // Without a fingerprint there is nothing to relay to.
    assert!(phone.node.reach(Some("127.0.0.1:1"), None).await.is_err());
    // reach_peer reuses the live session.
    phone.node.reach_peer(&sid).await.unwrap();
}

/// Under slow cover traffic on every link, a message through a relay still
/// arrives at once: with pacing off (the default) the cells carrying it
/// don't wait for a tick at each hop. Paced, each hop waits for one.
#[tokio::test]
async fn unpaced_cells_skip_the_cover_ticks_at_every_hop() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b, mut c) = (
        spawn(&dir, "a").await,
        spawn(&dir, "b").await,
        spawn(&dir, "c").await,
    );
    link(&mut a, &mut b, true).await;
    link(&mut c, &mut b, true).await;
    let cid = c.node.identity();
    a.node.connect_relayed(cid.fingerprint()).await.unwrap();
    c.node.accept_contact(&a.node.identity());
    // Session setup done, then every link ticks once a minute.
    for n in [&a, &b, &c] {
        assert!(!n.node.pace_messages(), "unpaced by default");
        n.node.set_constant_rate(Some(Duration::from_secs(60)));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = std::time::Instant::now();
    a.node.send(&cid, text("through b, at once")).unwrap();
    next(
        &mut c.rx,
        |e| matches!(e, Event::Message { msg, .. } if *msg == text("through b, at once")),
    )
    .await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "took {:?}",
        started.elapsed()
    );
}
