//! Rings for calls (Appendix R, *Rings*) and mailbox hints for contacts
//! outside the household (Appendix H, *Mailbox hints*), end to end over
//! loopback.

use std::time::{Duration, Instant};

use threnody_core::AppMessage;
use threnody_core::push::{AllowedPush, PushTarget, WebPushKeys};
use threnody_core::store::Home;
use threnody_net::grant::{HintAudience, RingStatus};
use threnody_net::mailbox::DepositStatus;
use threnody_net::{AcceptPolicy, Event, Node, NodeConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio::time::timeout;

struct N {
    node: Node,
    rx: UnboundedReceiver<Event>,
    addr: String,
}

async fn spawn(dir: &tempfile::TempDir, name: &str) -> N {
    let mut n = phone(dir, name);
    n.addr = n.node.listen("127.0.0.1:0").await.unwrap().to_string();
    n
}

/// A phone: it never listens, so nobody can dial it; it is reached only
/// when it dials out (after a wake-up, say).
fn phone(dir: &tempfile::TempDir, name: &str) -> N {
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
    N {
        node,
        rx,
        addr: String::new(),
    }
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

async fn wait_for(secs: u64, what: &str, cond: impl Fn() -> bool) {
    timeout(Duration::from_secs(secs), async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}: not reached"));
}

/// A push server that answers every request with 201 and reports when
/// each arrived.
async fn push_server() -> (String, UnboundedReceiver<Instant>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/wp/phone", listener.local_addr().unwrap());
    let (tx, rx) = unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let Ok(n) = s.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..i]).to_lowercase();
                        let len: usize = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .map_or(0, |v| v.trim().parse().unwrap());
                        while buf.len() < i + 4 + len {
                            let Ok(n) = s.read(&mut chunk).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                        }
                        let _ = tx.send(Instant::now());
                        let _ = s
                            .write_all(b"HTTP/1.1 201 Created\r\ncontent-length: 0\r\n\r\n")
                            .await;
                        buf.drain(..i + 4 + len);
                    }
                }
            });
        }
    });
    (url, rx)
}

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
        url: url.into(),
        keys: Some(WebPushKeys {
            p256dh,
            auth: [5; 16],
        }),
        dummies_per_day: 0,
        expires_ms: 0,
        ring: false,
    }
}

/// Disconnects `b` from each of `others`, as a phone going to sleep does
/// (it never listens, so nobody dials it back).
async fn sleep_device(b: &N, others: &[&N]) {
    let bid = b.node.identity();
    for o in others {
        o.node.disconnect(&bid);
    }
    wait_for(10, "asleep", || {
        others
            .iter()
            .all(|o| o.node.sessions().iter().all(|s| s.peer != bid))
    })
    .await;
}

/// `phone` gives its endpoint only to `mailbox`, whose operator allows the
/// push server at `url`.
async fn household_push(phone: &N, mailbox: &N, url: &str) {
    let home = url.trim_end_matches("phone");
    mailbox
        .node
        .set_push_allowlist(vec![AllowedPush::parse(home).unwrap()]);
    phone
        .node
        .set_push_recipients(Some(vec![mailbox.node.identity()]))
        .unwrap();
    phone.node.set_push_target(Some(keyed(url))).unwrap();
    wait_for(10, "the mailbox has the endpoint", || {
        mailbox.node.push_targets() == 1
    })
    .await;
}

fn ring_answer(e: &Event) -> Option<(Option<threnody_core::PublicIdentity>, RingStatus)> {
    match e {
        Event::Ring { via, status, .. } => Some((*via, *status)),
        _ => None,
    }
}

/// A household member calls a sleeping phone: the household's mailbox,
/// holding its endpoint, wakes it at once (no jitter), but only once the
/// phone allows rings, and only so often.
#[tokio::test]
async fn a_household_mailbox_rings_a_sleeping_phone_for_a_call() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut l, mut m) = (
        spawn(&dir, "a").await,
        phone(&dir, "l"),
        spawn(&dir, "m").await,
    );
    link(&mut l, &mut a).await;
    link(&mut a, &mut m).await;
    link(&mut l, &mut m).await;
    let lid = l.node.identity();
    let (url, mut posts) = push_server().await;
    household_push(&l, &m, &url).await;
    sleep_device(&l, &[&a, &m]).await;

    // Rings are off unless the phone turns them on: the mailbox declines.
    let call = {
        let (node, lid) = (a.node.clone(), lid);
        tokio::spawn(async move { node.reach_for_call(&lid).await })
    };
    let (via, status) = ring_answer(&next(&mut a.rx, |e| ring_answer(e).is_some()).await).unwrap();
    assert_eq!(via, Some(m.node.identity()));
    assert_eq!(status, RingStatus::Declined);
    call.abort();
    assert!(posts.try_recv().is_err(), "no wake-up without rings");

    // The phone allows rings (while connected to its mailbox, which hears
    // at once), then sleeps again.
    l.node.connect(&m.addr, None).await.unwrap();
    l.node.set_push_ring(true);
    assert!(l.node.push_ring());
    tokio::time::sleep(Duration::from_millis(500)).await;
    sleep_device(&l, &[&a, &m]).await;

    let asked = Instant::now();
    let call = {
        let (node, lid) = (a.node.clone(), lid);
        tokio::spawn(async move { node.reach_for_call(&lid).await })
    };
    let (via, status) = ring_answer(&next(&mut a.rx, |e| ring_answer(e).is_some()).await).unwrap();
    assert_eq!((via, status), (Some(m.node.identity()), RingStatus::Rang));
    let at = timeout(Duration::from_secs(10), posts.recv())
        .await
        .expect("no wake-up")
        .unwrap();
    // No jitter: a message's wake-up waits at least 2 s.
    assert!(
        at.duration_since(asked) < Duration::from_millis(threnody_net::push::MIN_JITTER_MS),
        "the ring waited {:?}",
        at.duration_since(asked)
    );
    // Woken, the phone dials its contacts; the caller's reach is done.
    l.node.connect(&a.addr, None).await.unwrap();
    timeout(Duration::from_secs(20), call)
        .await
        .expect("reach didn't end")
        .unwrap()
        .expect("reached");

    // Asked again at once, the same caller is over its budget.
    sleep_device(&l, &[&a, &m]).await;
    let call = {
        let (node, lid) = (a.node.clone(), lid);
        tokio::spawn(async move { node.reach_for_call(&lid).await })
    };
    let (_, status) = ring_answer(&next(&mut a.rx, |e| ring_answer(e).is_some()).await).unwrap();
    assert_eq!(status, RingStatus::Budget);
    call.abort();
}

/// Upstream's default: every contact holds the endpoint, so a caller rings
/// the phone itself.
#[tokio::test]
async fn a_caller_holding_the_endpoint_rings_the_phone_itself() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut l) = (spawn(&dir, "a").await, phone(&dir, "l"));
    for n in [&a, &l] {
        n.node.allow_loopback_push(true);
    }
    link(&mut l, &mut a).await;
    let lid = l.node.identity();
    let (url, mut posts) = push_server().await;
    l.node.set_push_ring(true);
    l.node.set_push_target(Some(keyed(&url))).unwrap();
    wait_for(10, "a has the endpoint", || a.node.push_targets() == 1).await;
    sleep_device(&l, &[&a]).await;
    let call = {
        let (node, lid) = (a.node.clone(), lid);
        tokio::spawn(async move { node.reach_for_call(&lid).await })
    };
    let (via, status) = ring_answer(&next(&mut a.rx, |e| ring_answer(e).is_some()).await).unwrap();
    assert_eq!((via, status), (None, RingStatus::Rang));
    timeout(Duration::from_secs(10), posts.recv())
        .await
        .expect("no wake-up")
        .unwrap();
    call.abort();
}

/// A directory with one volunteer relay, and a mailbox keeping a meeting
/// point there.
async fn mailbox_with_meeting_point(dir: &tempfile::TempDir) -> (N, N, N) {
    let d = spawn(dir, "directory").await;
    let link = d.node.serve_directory(&d.addr, false).unwrap();
    let mut v = spawn(dir, "volunteer").await;
    v.node.subscribe_directory(&link).await.unwrap();
    v.node.set_volunteer(Some(vec![v.addr.clone()])).unwrap();
    next(&mut v.rx, |e| {
        matches!(e, Event::VolunteerNote { note } if note.contains("listed as a volunteer relay"))
    })
    .await;
    let m = spawn(dir, "mailbox").await;
    m.node.subscribe_directory(&link).await.unwrap();
    m.node.set_meeting_point(true);
    wait_for(20, "a meeting point", || !m.node.own_meetings().is_empty()).await;
    (d, v, m)
}

/// L tells C, a contact the household's mailbox has never met, where to
/// leave messages: C deposits there through the mailbox's meeting point
/// with L's grant key, and the mailbox holds it for L. Revoking ends the
/// key C holds. C can ring L there too.
#[tokio::test]
async fn a_contact_outside_the_household_leaves_messages_at_the_hinted_mailbox() {
    let dir = tempfile::tempdir().unwrap();
    let (_d, _v, mut m) = mailbox_with_meeting_point(&dir).await;
    let (mut l, mut c) = (phone(&dir, "l"), spawn(&dir, "c").await);
    link(&mut l, &mut m).await;
    link(&mut l, &mut c).await;
    let (lid, cid, mid) = (l.node.identity(), c.node.identity(), m.node.identity());
    wait_for(10, "C has L's prekeys", || c.node.can_send_offline(&lid)).await;
    // C and M never met.
    assert!(c.node.contacts().get(&mid).is_none());

    // Off by default; then every approved contact (M excepted) gets one.
    assert_eq!(l.node.mailbox_hints().audience, HintAudience::Nobody);
    assert!(!c.node.holds_hint(&lid));
    l.node
        .set_mailbox_hints(Some(mid), HintAudience::Chosen(vec![cid]))
        .unwrap();
    wait_for(10, "L's grant", || l.node.mailbox_hints().ready).await;
    assert_eq!(m.node.grants_given(), 1);
    wait_for(10, "C's hint", || c.node.holds_hint(&lid)).await;

    // Rings allowed at the mailbox only.
    let (url, mut posts) = push_server().await;
    household_push(&l, &m, &url).await;
    l.node.set_push_ring(true);
    tokio::time::sleep(Duration::from_millis(500)).await;

    sleep_device(&l, &[&c, &m]).await;
    let r = c.node.send_text(&lid, "left at your mailbox").unwrap();
    assert_eq!(r.sealed, 1, "one mailbox asked: the hinted one");
    let Event::DepositReceipt {
        mailbox,
        status,
        anonymous,
        ..
    } = next(&mut c.rx, |e| matches!(e, Event::DepositReceipt { .. })).await
    else {
        unreachable!()
    };
    assert_eq!(
        (mailbox, status, anonymous),
        (mid, DepositStatus::Held, true)
    );
    assert_eq!(m.node.held_messages(), 1);
    // M learned nothing about C: no contact, no session.
    assert!(m.node.contacts().get(&cid).is_none());
    assert!(m.node.sessions().iter().all(|s| s.peer != cid));
    // M woke L (paced, as for any deposit).
    timeout(Duration::from_secs(30), posts.recv())
        .await
        .expect("no wake-up")
        .unwrap();

    // C calls L: the ring goes through M's meeting point too.
    let call = {
        let (node, lid) = (c.node.clone(), lid);
        tokio::spawn(async move { node.reach_for_call(&lid).await })
    };
    let (via, status) = ring_answer(&next(&mut c.rx, |e| ring_answer(e).is_some()).await).unwrap();
    assert_eq!(via, Some(mid));
    assert!(
        matches!(status, RingStatus::Rang | RingStatus::Budget),
        "{status:?}"
    );
    call.abort();

    // Woken, L collects from M.
    l.node.connect(&m.addr, None).await.unwrap();
    let Event::OfflineMessage { from, via, msg } =
        next(&mut l.rx, |e| matches!(e, Event::OfflineMessage { .. })).await
    else {
        unreachable!()
    };
    assert_eq!((from, via), (cid, mid));
    assert!(matches!(msg, AppMessage::Text { body, .. } if body == "left at your mailbox"));

    // L revokes every hint: the key C holds stops working at M.
    l.node.revoke_mailbox_hints();
    wait_for(10, "a new grant", || l.node.mailbox_hints().ready).await;
    sleep_device(&l, &[&m]).await;
    assert!(c.node.holds_hint(&lid), "C still has the old one");
    c.node.send_text(&lid, "too late").unwrap();
    let Event::DepositReceipt { status, .. } =
        next(&mut c.rx, |e| matches!(e, Event::DepositReceipt { .. })).await
    else {
        unreachable!()
    };
    assert_eq!(status, DepositStatus::Declined);
    assert_eq!(m.node.held_messages(), 0);

    // Taking C off the list withdraws its hint (when they next talk).
    l.node.connect(&m.addr, None).await.unwrap();
    l.node
        .set_mailbox_hints(Some(mid), HintAudience::Nobody)
        .unwrap();
    l.node.connect(&c.addr, None).await.unwrap();
    wait_for(10, "C forgets the hint", || !c.node.holds_hint(&lid)).await;
}

/// H-1: L blocks C, who holds L's hint. C was offline and never heard (a C
/// that ignores what it hears is no different), so it still has the old
/// hint; the key in it no longer works at the mailbox.
#[tokio::test]
async fn blocking_a_hint_holder_ends_the_key_it_holds() {
    let dir = tempfile::tempdir().unwrap();
    let (_d, _v, mut m) = mailbox_with_meeting_point(&dir).await;
    let (mut l, mut c) = (phone(&dir, "l"), spawn(&dir, "c").await);
    link(&mut l, &mut m).await;
    link(&mut l, &mut c).await;
    let (lid, cid, mid) = (l.node.identity(), c.node.identity(), m.node.identity());
    wait_for(10, "C has L's prekeys", || c.node.can_send_offline(&lid)).await;
    l.node
        .set_mailbox_hints(Some(mid), HintAudience::Chosen(vec![cid]))
        .unwrap();
    wait_for(10, "L's grant", || l.node.mailbox_hints().ready).await;
    wait_for(10, "C's hint", || c.node.holds_hint(&lid)).await;

    sleep_device(&l, &[&c]).await;
    l.node.block_contact(&cid);
    // L, still connected to M, has the key replaced at once.
    assert!(
        !l.node.mailbox_hints().ready,
        "the old key isn't handed out"
    );
    wait_for(10, "a new grant", || l.node.mailbox_hints().ready).await;

    sleep_device(&l, &[&m]).await;
    assert!(c.node.holds_hint(&lid), "C still has the old one");
    c.node.send_text(&lid, "still here").unwrap();
    let Event::DepositReceipt { status, .. } =
        next(&mut c.rx, |e| matches!(e, Event::DepositReceipt { .. })).await
    else {
        unreachable!()
    };
    assert_eq!(status, DepositStatus::Declined);
    assert_eq!(m.node.held_messages(), 0);
}

/// M-1 and M-2: a ring never tells the caller that the device is connected
/// to the mailbox. While L is connected, a contact of the mailbox that
/// asks to ring it hears "rang" and pays for it, as if L had been woken;
/// asked again at once, "budget", as for a sleeping phone.
#[tokio::test]
async fn a_ring_does_not_say_whether_the_phone_is_online() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut l, mut m) = (
        spawn(&dir, "a").await,
        phone(&dir, "l"),
        spawn(&dir, "m").await,
    );
    link(&mut l, &mut a).await;
    link(&mut a, &mut m).await;
    link(&mut l, &mut m).await;
    let lid = l.node.identity();
    let (url, mut posts) = push_server().await;
    household_push(&l, &m, &url).await;
    l.node.set_push_ring(true);
    tokio::time::sleep(Duration::from_millis(500)).await;
    // L stays connected to M, not to A.
    sleep_device(&l, &[&a]).await;
    assert!(m.node.sessions().iter().any(|s| s.peer == lid));

    for want in [RingStatus::Rang, RingStatus::Budget] {
        let call = {
            let (node, lid) = (a.node.clone(), lid);
            tokio::spawn(async move { node.reach_for_call(&lid).await })
        };
        let (via, status) =
            ring_answer(&next(&mut a.rx, |e| ring_answer(e).is_some()).await).unwrap();
        assert_eq!((via, status), (Some(m.node.identity()), want));
        call.abort();
    }
    // Connected, L was never actually woken.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(posts.try_recv().is_err(), "no wake-up while connected");
}

/// L-5: a contact with L's hint that shares a live mailbox with L leaves
/// its message there only, as the hint's sender was told; the hinted
/// mailbox sees nothing.
#[tokio::test]
async fn the_hint_is_used_only_when_no_shared_mailbox_takes_it() {
    let dir = tempfile::tempdir().unwrap();
    let (_d, _v, mut m) = mailbox_with_meeting_point(&dir).await;
    let (mut l, mut c, mut x) = (
        phone(&dir, "l"),
        spawn(&dir, "c").await,
        spawn(&dir, "x").await,
    );
    link(&mut l, &mut m).await;
    link(&mut l, &mut c).await;
    link(&mut l, &mut x).await;
    link(&mut c, &mut x).await;
    let (lid, cid, mid) = (l.node.identity(), c.node.identity(), m.node.identity());
    wait_for(10, "C has L's prekeys", || c.node.can_send_offline(&lid)).await;
    l.node
        .set_mailbox_hints(Some(mid), HintAudience::Chosen(vec![cid]))
        .unwrap();
    wait_for(10, "C's hint", || c.node.holds_hint(&lid)).await;

    sleep_device(&l, &[&c, &m, &x]).await;
    let r = c
        .node
        .send_text(&lid, "left with our shared mailbox")
        .unwrap();
    assert_eq!(r.sealed, 1, "only the shared mailbox is asked");
    wait_for(10, "X holds it", || x.node.held_messages() == 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(m.node.held_messages(), 0, "the hinted mailbox saw nothing");
}
