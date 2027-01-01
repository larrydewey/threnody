//! Wake-ups for sleeping devices (Appendix R).

use std::time::Duration;

use threnody_core::AppMessage;
use threnody_core::push::{AllowedPush, PushTarget, WebPushKeys};
use threnody_core::store::Home;
use threnody_net::{AcceptPolicy, Event, Node, NodeConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
    // Every node runs here: the push servers below are on loopback.
    node.allow_loopback_push(true);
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

async fn link(x: &mut N, y: &mut N) {
    let yid = x.node.connect(&y.addr, None).await.unwrap();
    next(&mut y.rx, |e| matches!(e, Event::Connected { .. })).await;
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

async fn wait_for(secs: u64, cond: impl Fn() -> bool) {
    timeout(Duration::from_secs(secs), async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("condition not reached");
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

/// A one-request push server answering `status`; yields its URL and the
/// request it got (head, body).
async fn push_server(status: &str) -> (String, tokio::sync::oneshot::Receiver<(String, Vec<u8>)>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/up/device", listener.local_addr().unwrap());
    let (tx, rx) = tokio::sync::oneshot::channel();
    let status = status.to_owned();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let (head, body) = loop {
            let n = s.read(&mut chunk).await.unwrap();
            buf.extend_from_slice(&chunk[..n]);
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..i]).to_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .map_or(0, |v| v.trim().parse().unwrap());
                while buf.len() < i + 4 + len {
                    let n = s.read(&mut chunk).await.unwrap();
                    buf.extend_from_slice(&chunk[..n]);
                }
                break (head, buf[i + 4..i + 4 + len].to_vec());
            }
            assert!(n > 0, "connection closed early");
        };
        s.write_all(format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let _ = tx.send((head, body));
    });
    (url, rx)
}

fn target(url: &str) -> PushTarget {
    PushTarget {
        url: url.into(),
        keys: None,
        dummies_per_day: 0,
        expires_ms: 0,
        ring: false,
    }
}

#[tokio::test]
async fn a_mailbox_wakes_a_sleeping_recipient_with_an_empty_ping() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b, mut r) = (
        spawn(&dir, "a").await,
        spawn(&dir, "b").await,
        spawn(&dir, "r").await,
    );
    link(&mut a, &mut b).await;
    link(&mut a, &mut r).await;
    link(&mut b, &mut r).await;
    let bid = b.node.identity();
    wait_for(10, || a.node.can_send_offline(&bid)).await;

    let (url, got) = push_server("201 Created").await;
    b.node.set_push_target(Some(target(&url))).unwrap();
    // Every mutually approved contact connected now learns it.
    wait_for(10, || {
        r.node.push_targets() == 1 && a.node.push_targets() == 1
    })
    .await;
    assert_eq!(b.node.push_target().unwrap().url, url);

    // B goes to sleep.
    a.node.disconnect(&bid);
    r.node.disconnect(&bid);
    wait_for(10, || {
        a.node.sessions().iter().all(|s| s.peer != bid)
            && r.node.sessions().iter().all(|s| s.peer != bid)
    })
    .await;

    a.node.send_offline(&bid, &text("wake up")).unwrap();
    wait_for(10, || r.node.held_messages() == 1).await;
    // R holds it, so R wakes B: after a random wait, an empty POST.
    let (head, body) = timeout(Duration::from_secs(40), got)
        .await
        .expect("no wake-up")
        .unwrap();
    assert!(head.starts_with("post /up/device "), "{head}");
    assert!(head.contains("\nttl: 86400"), "{head}");
    assert!(head.contains("\nurgency: high"), "{head}");
    assert!(!head.contains("user-agent"), "{head}");
    assert_eq!(body.len(), threnody_net::push::WAKE_CONTENT);
    assert!(!body.windows(4).any(|w| w == b"wake"));

    // Withdrawn: contacts forget it.
    b.node.set_push_target(None).unwrap();
    b.node.connect(&r.addr, None).await.unwrap();
    wait_for(10, || r.node.push_targets() == 0).await;
}

#[tokio::test]
async fn a_sender_wakes_the_recipient_itself_and_forgets_a_gone_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b) = (spawn(&dir, "a").await, spawn(&dir, "b").await);
    link(&mut a, &mut b).await;
    let bid = b.node.identity();
    let (url, got) = push_server("410 Gone").await;
    b.node.set_push_target(Some(target(&url))).unwrap();
    wait_for(10, || a.node.push_targets() == 1).await;
    a.node.disconnect(&bid);
    wait_for(10, || a.node.sessions().iter().all(|s| s.peer != bid)).await;

    // No mailbox anywhere: the message waits at A for a session, and A
    // wakes B.
    let r = a.node.send_text(&bid, "are you there").unwrap();
    assert_eq!(r.queued, 1);
    timeout(Duration::from_secs(40), got)
        .await
        .expect("no wake-up")
        .unwrap();
    // The endpoint is gone (B unregistered it): A forgets it.
    wait_for(10, || a.node.push_targets() == 0).await;
}

#[tokio::test]
async fn strangers_get_no_endpoint_and_bad_ones_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, b) = (spawn(&dir, "a").await, spawn(&dir, "b").await);
    // Connected but never approved: no endpoint goes to B.
    a.node.connect(&b.addr, None).await.unwrap();
    a.node
        .set_push_target(Some(target("http://127.0.0.1:9/x")))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(b.node.push_targets(), 0);
    // Malformed endpoints are refused.
    assert!(
        a.node
            .set_push_target(Some(target("http://push.example/x")))
            .is_err()
    );
    let _ = &mut a.rx;
}

#[tokio::test]
async fn endpoints_go_when_we_revoke_or_block_the_contact() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b, mut c) = (
        spawn(&dir, "a").await,
        spawn(&dir, "b").await,
        spawn(&dir, "c").await,
    );
    link(&mut a, &mut b).await;
    link(&mut a, &mut c).await;
    for n in [&b, &c] {
        n.node
            .set_push_target(Some(target("https://push.example.org/up/x")))
            .unwrap();
    }
    wait_for(10, || a.node.push_targets() == 2).await;
    a.node.set_approval(&b.node.identity(), false).unwrap();
    assert_eq!(a.node.push_targets(), 1, "kept after revoking approval");
    a.node.block_contact(&c.node.identity());
    assert_eq!(a.node.push_targets(), 0, "kept after blocking");
    let _ = (&mut b.rx, &mut c.rx);
}

#[tokio::test]
async fn a_contact_cannot_point_our_wake_ups_at_our_own_machine() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b) = (spawn(&dir, "a").await, spawn(&dir, "b").await);
    // A runs as a real node would: loopback endpoints refused.
    a.node.allow_loopback_push(false);
    link(&mut a, &mut b).await;
    b.node
        .set_push_target(Some(target("http://127.0.0.1:2375/containers/web/kill")))
        .unwrap();
    next(&mut a.rx, |e| {
        matches!(e, Event::ReachNote { note } if note.contains("push endpoint") && note.contains("refused"))
    })
    .await;
    assert_eq!(a.node.push_targets(), 0);
    // Nor can we hand out one on our own network.
    assert!(
        a.node
            .set_push_target(Some(target("https://192.168.1.10/up/x")))
            .is_err()
    );
    let _ = &mut b.rx;
}

/// An endpoint with Web Push keys (a fresh P-256 key), as a household's
/// push server needs: it refuses unencrypted wake-ups.
fn keyed(url: &str) -> PushTarget {
    let rng = ring::rand::SystemRandom::new();
    let key =
        ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng).unwrap();
    let p256dh: [u8; 65] = key
        .compute_public_key()
        .unwrap()
        .as_ref()
        .try_into()
        .unwrap();
    PushTarget {
        keys: Some(WebPushKeys {
            p256dh,
            auth: [5; 16],
        }),
        ..target(url)
    }
}

/// Disconnects `b` from each of `others`, as a phone going to sleep does.
async fn sleep_device(b: &N, others: &[&N]) {
    let bid = b.node.identity();
    for o in others {
        o.node.disconnect(&bid);
    }
    wait_for(10, || {
        others
            .iter()
            .all(|o| o.node.sessions().iter().all(|s| s.peer != bid))
    })
    .await;
}

/// The household case: a mailbox at home that everyone approved wakes a
/// sleeping phone through the household's push server, which listens on
/// the mailbox's own machine. Only the mailbox gets the phone's endpoint,
/// and only its operator's allowlist lets it take one on loopback.
#[tokio::test]
async fn a_household_mailbox_wakes_a_phone_through_the_push_server_at_home() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b, mut m) = (
        spawn(&dir, "a").await,
        spawn(&dir, "b").await,
        spawn(&dir, "m").await,
    );
    // Every node runs as a real one would: loopback endpoints refused.
    for n in [&a, &b, &m] {
        n.node.allow_loopback_push(false);
    }
    // Everyone approves everyone, the mailbox included.
    link(&mut a, &mut b).await;
    link(&mut a, &mut m).await;
    link(&mut b, &mut m).await;
    let bid = b.node.identity();
    wait_for(10, || a.node.can_send_offline(&bid)).await;

    let (url, got) = push_server("201 Created").await;
    let home = url.trim_end_matches("device");
    m.node
        .set_push_allowlist(vec![AllowedPush::parse(home).unwrap()]);
    assert_eq!(m.node.push_allowlist().len(), 1);
    // A private endpoint can't go to every contact, who would refuse it...
    assert!(b.node.set_push_target(Some(keyed(&url))).is_err());
    // ...only to the mailbox chosen for it, and only with Web Push keys:
    // the household's push server refuses unencrypted wake-ups.
    b.node
        .set_push_recipients(Some(vec![m.node.identity()]))
        .unwrap();
    assert!(b.node.set_push_target(Some(target(&url))).is_err());
    b.node.set_push_target(Some(keyed(&url))).unwrap();
    assert_eq!(b.node.push_recipients(), Some(vec![m.node.identity()]));
    wait_for(10, || m.node.push_targets() == 1).await;
    // A was never given it.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(a.node.push_targets(), 0);
    // Nor can B go back to every contact with it.
    assert!(b.node.set_push_recipients(None).is_err());

    sleep_device(&b, &[&a, &m]).await;
    // A writes. Both A and B approved M, so M takes A's deposit (directly:
    // A has no other contact to build a circuit through).
    let r = a.node.send_text(&bid, "dinner at seven").unwrap();
    assert_eq!(r.sealed, 1);
    wait_for(10, || m.node.held_messages() == 1).await;
    // M wakes B through the push server at home: an encrypted, empty POST.
    let (head, body) = timeout(Duration::from_secs(40), got)
        .await
        .expect("no wake-up")
        .unwrap();
    assert!(head.starts_with("post /up/device "), "{head}");
    assert!(head.contains("\ncontent-encoding: aes128gcm"), "{head}");
    assert_eq!(
        body.len(),
        16 + 4 + 1 + 65 + threnody_net::push::WAKE_CONTENT + 1 + 16
    );
    // Woken, B connects to M and gets what M held.
    b.node.connect(&m.addr, None).await.unwrap();
    let Event::OfflineMessage { from, via, msg } =
        next(&mut b.rx, |e| matches!(e, Event::OfflineMessage { .. })).await
    else {
        unreachable!()
    };
    assert_eq!(from, a.node.identity());
    assert_eq!(via, m.node.identity());
    assert!(matches!(msg, AppMessage::Text { body, .. } if body == "dinner at seven"));
    wait_for(10, || m.node.held_messages() == 0).await;
}

#[tokio::test]
async fn the_allowlist_admits_only_the_push_server_it_names() {
    let dir = tempfile::tempdir().unwrap();
    let (mut b, mut m) = (spawn(&dir, "b").await, spawn(&dir, "m").await);
    for n in [&b, &m] {
        n.node.allow_loopback_push(false);
    }
    link(&mut b, &mut m).await;
    m.node.set_push_allowlist(vec![
        AllowedPush::parse("http://127.0.0.1:2586/up/").unwrap(),
    ]);
    b.node
        .set_push_recipients(Some(vec![m.node.identity()]))
        .unwrap();
    // Another service on M's machine, another port of it, or the push
    // server's other paths: all still refused.
    for other in [
        "http://127.0.0.1:2375/containers/web/kill",
        "http://127.0.0.1:2586/admin",
        "https://192.168.1.1/admin",
    ] {
        b.node.set_push_target(Some(keyed(other))).unwrap();
        next(&mut m.rx, |e| {
            matches!(e, Event::ReachNote { note } if note.contains("push endpoint") && note.contains("refused"))
        })
        .await;
        assert_eq!(m.node.push_targets(), 0, "{other}");
    }
    b.node
        .set_push_target(Some(keyed("http://127.0.0.1:2586/up/b")))
        .unwrap();
    wait_for(10, || m.node.push_targets() == 1).await;
    // Taken off the list: the endpoint it admitted goes at once.
    m.node.set_push_allowlist(Vec::new());
    assert_eq!(m.node.push_targets(), 0);
    let _ = &mut b.rx;
}

#[tokio::test]
async fn an_endpoint_can_go_only_to_chosen_mailboxes() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b, mut m) = (
        spawn(&dir, "a").await,
        spawn(&dir, "b").await,
        spawn(&dir, "m").await,
    );
    link(&mut a, &mut b).await;
    link(&mut b, &mut m).await;
    b.node
        .set_push_target(Some(keyed("https://push.example.org/up/x")))
        .unwrap();
    assert_eq!(b.node.push_recipients(), None);
    wait_for(10, || {
        a.node.push_targets() == 1 && m.node.push_targets() == 1
    })
    .await;

    // Only M now: A, connected, hears at once that the endpoint is gone.
    b.node
        .set_push_recipients(Some(vec![m.node.identity()]))
        .unwrap();
    wait_for(10, || a.node.push_targets() == 0).await;
    assert_eq!(m.node.push_targets(), 1);
    // And again at every session, should it have missed that.
    sleep_device(&b, &[&a]).await;
    b.node.connect(&a.addr, None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(a.node.push_targets(), 0);

    // Every contact again.
    b.node.set_push_recipients(None).unwrap();
    wait_for(10, || a.node.push_targets() == 1).await;
    assert_eq!(m.node.push_targets(), 1);
    let _ = (&mut a.rx, &mut m.rx);
}

/// A push server named on the list by a name, not an address: the wake-up
/// connects to the private address the name resolves to (here `localhost`,
/// which a name off the list may never lead to).
#[tokio::test]
async fn a_push_server_on_the_list_by_name_is_reached_at_its_private_address() {
    let dir = tempfile::tempdir().unwrap();
    let (mut b, mut m) = (spawn(&dir, "b").await, spawn(&dir, "m").await);
    for n in [&b, &m] {
        n.node.allow_loopback_push(false);
    }
    link(&mut b, &mut m).await;
    let (url, got) = push_server("201 Created").await;
    let url = url.replace("127.0.0.1", "localhost");
    m.node.set_push_allowlist(vec![
        AllowedPush::parse(url.trim_end_matches("device")).unwrap(),
    ]);
    b.node
        .set_push_recipients(Some(vec![m.node.identity()]))
        .unwrap();
    b.node.set_push_target(Some(keyed(&url))).unwrap();
    wait_for(10, || m.node.push_targets() == 1).await;
    sleep_device(&b, &[&m]).await;
    // M's own message waits for a session with B, so M wakes B.
    let r = m.node.send_text(&b.node.identity(), "are you up").unwrap();
    assert_eq!(r.queued, 1);
    let (head, _) = timeout(Duration::from_secs(40), got)
        .await
        .expect("no wake-up")
        .unwrap();
    assert!(head.starts_with("post /up/device "), "{head}");
    assert!(head.contains("\nhost: localhost:"), "{head}");
    let _ = &mut b.rx;
}

/// A phone that writes before its session with the household mailbox is
/// up (just woken, say) keeps the text; once that session comes up, the
/// text goes to the mailbox too, which wakes the recipient. The plain copy
/// still waits for the recipient, which shows the text once.
#[tokio::test]
async fn a_text_written_before_the_mailbox_connects_still_reaches_it() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b, mut m) = (
        spawn(&dir, "a").await,
        spawn(&dir, "b").await,
        spawn(&dir, "m").await,
    );
    link(&mut a, &mut b).await;
    link(&mut a, &mut m).await;
    link(&mut b, &mut m).await;
    let (aid, bid) = (a.node.identity(), b.node.identity());
    wait_for(10, || a.node.can_send_offline(&bid)).await;
    let (url, got) = push_server("201 Created").await;
    b.node
        .set_push_recipients(Some(vec![m.node.identity()]))
        .unwrap();
    b.node.set_push_target(Some(keyed(&url))).unwrap();
    wait_for(10, || m.node.push_targets() == 1).await;

    // B sleeps, and A has no session with M yet.
    sleep_device(&b, &[&a, &m]).await;
    a.node.disconnect(&m.node.identity());
    wait_for(10, || a.node.sessions().is_empty()).await;
    let r = a.node.send_text(&bid, "home by six").unwrap();
    assert_eq!((r.queued, r.sealed), (1, 0));

    // A's session with M comes up: M gets the text, and wakes B.
    a.node.connect(&m.addr, None).await.unwrap();
    wait_for(10, || m.node.held_messages() == 1).await;
    timeout(Duration::from_secs(40), got)
        .await
        .expect("no wake-up")
        .unwrap();
    b.node.connect(&m.addr, None).await.unwrap();
    next(&mut b.rx, |e| {
        matches!(e, Event::OfflineMessage { from, msg: AppMessage::Text { body, .. }, .. }
            if *from == aid && body == "home by six")
    })
    .await;

    // When B and A meet, the plain copy arrives too, and isn't shown again.
    b.node.connect(&a.addr, None).await.unwrap();
    wait_for(10, || a.node.unacked(&bid) == 0).await;
    while let Ok(e) = b.rx.try_recv() {
        assert!(
            !matches!(&e, Event::Message { msg: AppMessage::Text { body, .. }, .. } if body == "home by six"),
            "shown twice"
        );
    }
    let _ = &mut m.rx;
}

/// The mailbox answers a registration (Appendix R, *The holder's answer*):
/// refused while its operator's allowlist doesn't name the push server,
/// taken once it does, and refused again, at once, when the list drops it.
/// The phone keeps only answers about the endpoint it has now.
#[tokio::test]
async fn the_mailbox_says_whether_it_took_the_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let (mut b, mut m) = (spawn(&dir, "b").await, spawn(&dir, "m").await);
    for n in [&b, &m] {
        n.node.allow_loopback_push(false);
    }
    link(&mut b, &mut m).await;
    let mid = m.node.identity();
    b.node.set_push_recipients(Some(vec![mid])).unwrap();
    assert!(b.node.push_answers().is_empty(), "nothing set yet");

    // No allowlist at M: refused, and B hears so.
    b.node
        .set_push_target(Some(keyed("http://127.0.0.1:2586/up/b1")))
        .unwrap();
    let answered = |e: &Event, want: bool| matches!(e, Event::PushAnswer { peer, taken } if *peer == mid && *taken == want);
    next(&mut b.rx, |e| answered(e, false)).await;
    assert_eq!(b.node.push_answers(), vec![(mid, false)]);
    assert_eq!(m.node.push_targets(), 0);

    // The operator names the push server; B's next endpoint is taken.
    m.node.set_push_allowlist(vec![
        AllowedPush::parse("http://127.0.0.1:2586/up/").unwrap(),
    ]);
    b.node
        .set_push_target(Some(keyed("http://127.0.0.1:2586/up/b2")))
        .unwrap();
    // Until the answer comes, the new endpoint is not confirmed: the
    // refusal of the old one no longer counts.
    assert!(b.node.push_answers().is_empty());
    next(&mut b.rx, |e| answered(e, true)).await;
    assert_eq!(b.node.push_answers(), vec![(mid, true)]);
    assert_eq!(m.node.push_targets(), 1);

    // Taken off the list: M drops the endpoint and tells B at once.
    m.node.set_push_allowlist(Vec::new());
    next(&mut b.rx, |e| answered(e, false)).await;
    assert_eq!(b.node.push_answers(), vec![(mid, false)]);
}

/// A device that doesn't read answers (an older version, here one that
/// withholds the bit) gets none: it would read one as the holder
/// withdrawing its own endpoint.
#[tokio::test]
async fn a_device_without_the_bit_gets_no_answer() {
    use threnody_core::message::FEATURE_PUSH_ANSWER;
    let dir = tempfile::tempdir().unwrap();
    let (mut b, mut m) = (spawn(&dir, "b").await, spawn(&dir, "m").await);
    b.node.withhold_features(FEATURE_PUSH_ANSWER);
    link(&mut b, &mut m).await;
    // Each holds the other's endpoint.
    m.node
        .set_push_target(Some(target("http://127.0.0.1:9/up/m")))
        .unwrap();
    wait_for(10, || b.node.push_targets() == 1).await;
    b.node
        .set_push_target(Some(target("http://127.0.0.1:9/up/b")))
        .unwrap();
    wait_for(10, || m.node.push_targets() == 1).await;
    // M sent no answer: B still holds M's endpoint, and heard nothing.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(b.node.push_targets(), 1);
    assert!(b.node.push_answers().is_empty());
    while let Ok(e) = b.rx.try_recv() {
        assert!(!matches!(e, Event::PushAnswer { .. }), "{e:?}");
    }
    // M, which reads answers, still gets B's.
    wait_for(10, || m.node.push_answers().len() == 1).await;
    assert_eq!(m.node.push_answers(), vec![(b.node.identity(), true)]);
}
