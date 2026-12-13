use std::time::Duration;

use threnody_core::store::Home;
use threnody_core::{AppMessage, Identity};
use threnody_net::{AcceptPolicy, Event, NetError, Node, NodeConfig};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;

fn node(
    dir: &tempfile::TempDir,
    name: &str,
    policy: AcceptPolicy,
    rate: Option<Duration>,
) -> (Node, UnboundedReceiver<Event>) {
    let home = Home::new(dir.path().join(name));
    let identity = home.create_identity(None).unwrap();
    Node::new(NodeConfig {
        home,
        identity,
        policy,
        constant_rate: rate,
        tunnel_port: Some(51820),
    })
    .unwrap()
}

async fn next(rx: &mut UnboundedReceiver<Event>, pred: impl Fn(&Event) -> bool) -> Event {
    timeout(Duration::from_secs(10), async {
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

#[tokio::test]
async fn chat_and_mutual_approval_over_tcp() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, mut arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();

    let bob_id = alice
        .connect(&addr.to_string(), Some(bob.identity().fingerprint()))
        .await
        .unwrap();
    assert_eq!(bob_id, bob.identity());
    let Event::Connected {
        peer, new_contact, ..
    } = next(&mut brx, |e| matches!(e, Event::Connected { .. })).await
    else {
        unreachable!()
    };
    assert_eq!(peer, alice.identity());
    assert!(new_contact);

    alice
        .send(
            &bob_id,
            AppMessage::Text {
                sent_ms: 1,
                body: "hi bob".into(),
                expires_in_s: None,
                id: 0,
                quote: None,
                forwarded: false,
                preview: None,
                card: None,
            },
        )
        .unwrap();
    // Bob never contacted Alice, so her first message is a request.
    let Event::MessageRequest { msg, .. } =
        next(&mut brx, |e| matches!(e, Event::MessageRequest { .. })).await
    else {
        unreachable!()
    };
    bob.accept_contact(&alice.identity());
    assert_eq!(
        msg,
        AppMessage::Text {
            sent_ms: 1,
            body: "hi bob".into(),
            expires_in_s: None,
            id: 0,
            quote: None,
            forwarded: false,
            preview: None,
            card: None,
        }
    );

    bob.send(
        &alice.identity(),
        AppMessage::Text {
            sent_ms: 2,
            body: "hi alice".into(),
            expires_in_s: None,
            id: 0,
            quote: None,
            forwarded: false,
            preview: None,
            card: None,
        },
    )
    .unwrap();
    next(&mut arx, |e| matches!(e, Event::Message { .. })).await;

    alice.set_approval(&bob_id, true).unwrap();
    next(&mut brx, |e| {
        matches!(
            e,
            Event::ApprovalChanged {
                remote_approved: true,
                mutual: false,
                ..
            }
        )
    })
    .await;
    bob.set_approval(&alice.identity(), true).unwrap();
    next(&mut arx, |e| {
        matches!(e, Event::ApprovalChanged { mutual: true, .. })
    })
    .await;
    assert!(alice.contacts().get(&bob_id).unwrap().mutually_approved());

    // Revocation propagates.
    bob.set_approval(&alice.identity(), false).unwrap();
    next(&mut arx, |e| {
        matches!(e, Event::ApprovalChanged { mutual: false, .. })
    })
    .await;
    assert!(!alice.contacts().get(&bob_id).unwrap().mutually_approved());
    assert_eq!(
        alice.contacts().get(&bob_id).unwrap().last_addr.as_deref(),
        Some(addr.to_string().as_str())
    );
}

#[tokio::test]
async fn pinned_fingerprint_mismatch_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, _brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let wrong = Identity::generate().public().fingerprint();
    let r = alice.connect(&addr.to_string(), Some(wrong)).await;
    assert!(matches!(r, Err(NetError::IdentityMismatch { .. })));
    assert!(alice.sessions().is_empty());
}

#[tokio::test]
async fn pinned_mismatch_never_reveals_the_dialer() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (impostor, mut irx) = node(&dir, "impostor", AcceptPolicy::Anyone, None);
    let addr = impostor.listen("127.0.0.1:0").await.unwrap();
    let wanted = Identity::generate().public().fingerprint();
    let r = alice.connect(&addr.to_string(), Some(wanted)).await;
    assert!(matches!(r, Err(NetError::IdentityMismatch { .. })));
    // Alice gave up before sending her identity, so whoever answered never
    // learns who was dialing.
    let connected = timeout(Duration::from_secs(1), async {
        while let Some(e) = irx.recv().await {
            if matches!(e, Event::Connected { .. }) {
                return;
            }
        }
    })
    .await;
    assert!(connected.is_err(), "the impostor saw a session");
    assert!(impostor.contacts().get(&alice.identity()).is_none());
}

#[tokio::test]
async fn strangers_cannot_park_big_frames_without_limit() {
    use threnody_net::frame::MAX_FRAME;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().unwrap();
    let (bob, _brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    // Throwaway identities authenticate, then each sends all but the last
    // byte of a maximal frame and stalls. Together they ask for more than
    // bob holds for strangers.
    let mut links = Vec::new();
    for _ in 0..5 {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        threnody_net::handshake::initiate(&mut s, &Identity::generate(), None)
            .await
            .unwrap();
        let _ = s.write_all(&(MAX_FRAME as u32).to_be_bytes()).await;
        let _ = s.write_all(&vec![0; MAX_FRAME - 1]).await;
        links.push(s);
    }
    let checks: Vec<_> = links
        .into_iter()
        .map(|mut s| {
            tokio::spawn(async move {
                let mut buf = vec![0; 1 << 16];
                let ended = timeout(Duration::from_secs(5), async {
                    while let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {}
                })
                .await;
                ended.is_ok()
            })
        })
        .collect();
    let mut closed = 0;
    for c in checks {
        closed += usize::from(c.await.unwrap());
    }
    // At least one stranger was cut off, but not every one.
    assert!(closed >= 1, "bob held every stalled frame");
    assert!(closed < 5);
}

#[tokio::test]
async fn approved_only_policy_rejects_strangers() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::ApprovedOnly, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    // The handshake completes (alice learns who bob is), then bob hangs up.
    let _ = alice.connect(&addr.to_string(), None).await;
    let e = next(&mut brx, |e| matches!(e, Event::Rejected { .. })).await;
    assert!(matches!(e, Event::Rejected { reason, .. } if reason.contains("refused")));
    assert!(bob.sessions().is_empty());
}

/// Tightening the policy, or revoking under `ApprovedOnly`, ends the
/// sessions it would now refuse instead of letting them run on.
#[tokio::test]
async fn tightening_the_policy_ends_sessions_it_now_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let (carol, mut crx) = node(&dir, "carol", AcceptPolicy::Anyone, None);
    let addr = alice.listen("127.0.0.1:0").await.unwrap().to_string();
    // Bob is a stranger; Carol becomes a mutually approved contact.
    bob.connect(&addr, None).await.unwrap();
    let alice_id = carol.connect(&addr, None).await.unwrap();
    carol.set_approval(&alice_id, true).unwrap();
    alice.set_approval(&carol.identity(), true).unwrap();
    next(&mut crx, |e| {
        matches!(e, Event::ApprovalChanged { mutual: true, .. })
    })
    .await;

    alice.set_policy(AcceptPolicy::ApprovedOnly);
    next(&mut brx, |e| matches!(e, Event::Disconnected { .. })).await;
    let peers = |n: &Node| n.sessions().into_iter().map(|s| s.peer).collect::<Vec<_>>();
    assert_eq!(peers(&alice), vec![carol.identity()]);

    alice.set_approval(&carol.identity(), false).unwrap();
    next(&mut crx, |e| matches!(e, Event::Disconnected { .. })).await;
    assert!(alice.sessions().is_empty());
}

#[tokio::test]
async fn constant_rate_mode_delivers_and_hides_idle() {
    let dir = tempfile::tempdir().unwrap();
    let rate = Some(Duration::from_millis(20));
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, rate);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, rate);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let bob_id = alice.connect(&addr.to_string(), None).await.unwrap();
    bob.accept_contact(&alice.identity()); // else alice's messages are requests
    alice
        .send(
            &bob_id,
            AppMessage::Text {
                sent_ms: 3,
                body: "steady".into(),
                expires_in_s: None,
                id: 0,
                quote: None,
                forwarded: false,
                preview: None,
                card: None,
            },
        )
        .unwrap();
    let Event::Message { msg, .. } = next(&mut brx, |e| matches!(e, Event::Message { .. })).await
    else {
        unreachable!()
    };
    assert_eq!(
        msg,
        AppMessage::Text {
            sent_ms: 3,
            body: "steady".into(),
            expires_in_s: None,
            id: 0,
            quote: None,
            forwarded: false,
            preview: None,
            card: None,
        }
    );
}

/// Under slow cover traffic a text goes at once unless pacing is on.
#[tokio::test]
async fn unpaced_texts_skip_the_cover_ticks() {
    let dir = tempfile::tempdir().unwrap();
    let rate = Some(Duration::from_secs(30));
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, rate);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, rate);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let bob_id = alice.connect(&addr.to_string(), None).await.unwrap();
    bob.accept_contact(&alice.identity());
    assert!(!alice.pace_messages(), "unpaced by default");
    let started = std::time::Instant::now();
    alice.send_text(&bob_id, "now").unwrap();
    next(
        &mut brx,
        |e| matches!(e, Event::Message { msg: AppMessage::Text { body, .. }, .. } if body == "now"),
    )
    .await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "took {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn cover_traffic_can_be_switched_on_and_off_live() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let bob_id = alice.connect(&addr.to_string(), None).await.unwrap();
    bob.accept_contact(&alice.identity()); // else alice's messages are requests
    let say = |s: &str| AppMessage::Text {
        sent_ms: 0,
        body: s.into(),
        expires_in_s: None,
        id: 0,
        quote: None,
        forwarded: false,
        preview: None,
        card: None,
    };
    for (rate, body) in [
        (Some(Duration::from_millis(20)), "at a constant rate"),
        (None, "immediately again"),
        (Some(Duration::from_millis(50)), "and slower"),
    ] {
        alice.set_constant_rate(rate);
        assert_eq!(alice.constant_rate(), rate);
        alice.send(&bob_id, say(body)).unwrap();
        next(
            &mut brx,
            |e| matches!(e, Event::Message { msg, .. } if *msg == say(body)),
        )
        .await;
    }
}

#[tokio::test]
async fn tunnels_follow_mutual_approval() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, mut arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let bob_id = alice.connect(&addr.to_string(), None).await.unwrap();
    bob.accept_contact(&alice.identity()); // else alice's messages are requests
    alice.set_approval(&bob_id, true).unwrap();
    bob.set_approval(&alice.identity(), true).unwrap();

    let up = |e: &Event| matches!(e, Event::TunnelUp { .. });
    let Event::TunnelUp {
        peer: pa,
        endpoint: ea,
        psk: ka,
        overlay: oa,
        ..
    } = next(&mut arx, up).await
    else {
        unreachable!()
    };
    let Event::TunnelUp {
        peer: pb,
        psk: kb,
        overlay: ob,
        ..
    } = next(&mut brx, up).await
    else {
        unreachable!()
    };
    assert_eq!(pa, bob_id);
    assert_eq!(pb, alice.identity());
    assert_eq!(ea, "127.0.0.1:51820".parse().unwrap());
    assert_eq!(*ka.0, *kb.0, "both ends must derive the same WireGuard PSK");
    assert_eq!(oa, threnody_core::tunnel::overlay_addr(&bob_id));
    assert_eq!(ob, threnody_core::tunnel::overlay_addr(&alice.identity()));
    assert_eq!(alice.tunnel_peers(), vec![bob_id]);

    bob.set_approval(&alice.identity(), false).unwrap();
    next(&mut arx, |e| {
        matches!(
            e,
            Event::TunnelDown {
                wg_public: Some(_),
                ..
            }
        )
    })
    .await;
    next(&mut brx, |e| matches!(e, Event::TunnelDown { .. })).await;
    assert!(alice.tunnel_peers().is_empty());
}

/// Blocking or forgetting an approved contact takes its tunnel down on
/// both sides, as revoking does, even under cover traffic.
#[tokio::test]
async fn blocking_or_forgetting_takes_the_tunnel_down() {
    for forget in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let rate = Some(Duration::from_millis(200));
        let (alice, mut arx) = node(&dir, "alice", AcceptPolicy::Anyone, rate);
        let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, rate);
        let addr = bob.listen("127.0.0.1:0").await.unwrap();
        let bob_id = alice.connect(&addr.to_string(), None).await.unwrap();
        bob.accept_contact(&alice.identity());
        alice.set_approval(&bob_id, true).unwrap();
        bob.set_approval(&alice.identity(), true).unwrap();
        let up = |e: &Event| matches!(e, Event::TunnelUp { .. });
        next(&mut arx, up).await;
        next(&mut brx, up).await;

        let saved = dir.path().join("alice").join("tunnels.state");
        assert!(saved.exists());
        if forget {
            alice.delete_conversation(&bob_id);
        } else {
            alice.block_contact(&bob_id);
        }
        assert!(alice.tunnel_peers().is_empty(), "forget: {forget}");
        assert!(!saved.exists(), "forget: {forget}");
        next(&mut arx, |e| {
            matches!(
                e,
                Event::TunnelDown {
                    wg_public: Some(_),
                    ..
                }
            )
        })
        .await;
        // Bob hears of it before the session ends, and drops his side.
        next(&mut brx, |e| matches!(e, Event::TunnelDown { .. })).await;
        assert!(bob.tunnel_peers().is_empty(), "forget: {forget}");
    }
}

/// Revoking and approving again within one session pairs the tunnel
/// on both sides again, not only on the side that revoked.
#[tokio::test]
async fn revoking_and_approving_again_pairs_the_tunnel_again() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, mut arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let bob_id = alice.connect(&addr.to_string(), None).await.unwrap();
    bob.accept_contact(&alice.identity());
    alice.set_approval(&bob_id, true).unwrap();
    bob.set_approval(&alice.identity(), true).unwrap();
    let up = |e: &Event| matches!(e, Event::TunnelUp { .. });
    next(&mut arx, up).await;
    next(&mut brx, up).await;

    alice.set_approval(&bob_id, false).unwrap();
    next(&mut brx, |e| matches!(e, Event::TunnelDown { .. })).await;
    assert!(alice.tunnel_peers().is_empty() && bob.tunnel_peers().is_empty());

    alice.set_approval(&bob_id, true).unwrap();
    next(&mut arx, up).await;
    next(&mut brx, up).await;
    assert_eq!(alice.tunnel_peers(), vec![bob_id]);
    assert_eq!(bob.tunnel_peers(), vec![alice.identity()]);
    assert!(
        alice
            .contacts()
            .get(&bob_id)
            .is_some_and(|c| c.discovery_key.is_some()),
        "discovery key derived again"
    );
}

/// A contact can't offer another contact's WireGuard key, or ours, as
/// its own: WireGuard knows peers by key, so that would take over the
/// other's tunnel. The first holder keeps the key.
#[tokio::test]
async fn a_tunnel_offer_cannot_claim_anothers_key() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, mut arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let (carol, mut crx) = node(&dir, "carol", AcceptPolicy::Anyone, None);
    let addr = alice.listen("127.0.0.1:0").await.unwrap().to_string();
    for (n, rx) in [(&bob, &mut brx), (&carol, &mut crx)] {
        let aid = n.connect(&addr, None).await.unwrap();
        n.set_approval(&aid, true).unwrap();
        alice.set_approval(&n.identity(), true).unwrap();
        next(rx, |e| matches!(e, Event::TunnelUp { .. })).await;
    }
    timeout(Duration::from_secs(10), async {
        while alice.tunnel_peers().len() < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let key_of = |id| {
        alice
            .tunnel_peer_entries()
            .into_iter()
            .find(|(k, _)| *k == id)
            .map(|(_, tp)| tp.wg_public)
    };
    let (bob_key, carol_key) = (key_of(bob.identity()), key_of(carol.identity()));
    assert!(bob_key.is_some() && carol_key.is_some() && bob_key != carol_key);
    // Alice's own key is what carol holds for her.
    let alice_key = carol
        .tunnel_peer_entries()
        .into_iter()
        .find(|(k, _)| *k == alice.identity())
        .map(|(_, tp)| tp.wg_public)
        .unwrap();

    let aid = alice.identity();
    for stolen in [carol_key.unwrap(), alice_key] {
        bob.send(
            &aid,
            AppMessage::TunnelOffer {
                wg_public: stolen,
                port: 9,
            },
        )
        .unwrap();
    }
    // Something after the offers, to know they've been handled.
    bob.send_text(&aid, "after").unwrap();
    next(&mut arx, |e| {
        matches!(e, Event::Message { .. } | Event::MessageRequest { .. })
    })
    .await;
    assert_eq!(key_of(bob.identity()), bob_key);
    assert_eq!(key_of(carol.identity()), carol_key);
    assert_eq!(alice.tunnel_peers().len(), 2);
}

/// A session over Bluetooth has no IP address: a tunnel offer on it
/// keeps the endpoint an earlier session gave, rather than pointing
/// WireGuard at 0.0.0.0.
#[tokio::test]
async fn a_bluetooth_session_keeps_the_tunnel_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, mut arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let bob_id = alice.connect(&addr.to_string(), None).await.unwrap();
    bob.accept_contact(&alice.identity());
    alice.set_approval(&bob_id, true).unwrap();
    bob.set_approval(&alice.identity(), true).unwrap();
    let up = |e: &Event| matches!(e, Event::TunnelUp { .. });
    next(&mut arx, up).await;
    next(&mut brx, up).await;
    let entry = || {
        alice
            .tunnel_peer_entries()
            .into_iter()
            .find(|(k, _)| *k == bob_id)
            .map(|(_, tp)| (tp.endpoint, *tp.psk.0))
            .unwrap()
    };
    let (direct, psk) = entry();
    assert!(!direct.ip().is_unspecified());

    // The same pair over a Bluetooth link replaces the TCP session: alice
    // hears bob's advert and dials it, showing she is his contact.
    timeout(Duration::from_secs(10), async {
        while bob.contacts().iter().all(|c| c.discovery_key.is_none())
            || alice.contacts().iter().all(|c| c.discovery_key.is_none())
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let advert = bob.ble_beacon(0x81);
    let _ = alice.ble_heard(&advert, "");
    let (a_end, b_end) = tokio::io::duplex(1 << 16);
    let bob2 = bob.clone();
    let accept =
        tokio::spawn(async move { bob2.accept_stream(b_end, "ble", "AA:BB".into()).await });
    alice
        .connect_stream(a_end, "ble", "CC:DD".into(), Some(bob_id.fingerprint()))
        .await
        .unwrap();
    accept.await.unwrap().unwrap();
    // Its offer arrives with the new session's PSK.
    let (e, _) = timeout(Duration::from_secs(10), async {
        loop {
            let now = entry();
            if now.1 != psk {
                return now;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("offered over the link");
    assert_eq!(e, direct);
}

/// Tunnel peers are kept encrypted at rest (Appendix D, *Persistence*):
/// neither the PSK nor the peer's identity shows in the file.
#[tokio::test]
async fn tunnel_peers_are_saved_encrypted() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, mut arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let bob_id = alice.connect(&addr.to_string(), None).await.unwrap();
    bob.accept_contact(&alice.identity());
    alice.set_approval(&bob_id, true).unwrap();
    bob.set_approval(&alice.identity(), true).unwrap();
    let up = |e: &Event| matches!(e, Event::TunnelUp { .. });
    next(&mut arx, up).await;
    next(&mut brx, up).await;

    let psk = *alice.tunnel_peers_full()[0].psk.0;
    let raw = std::fs::read(dir.path().join("alice").join("tunnels.state")).unwrap();
    assert!(!raw.windows(32).any(|w| w == psk));
    assert!(!raw.windows(32).any(|w| w == bob_id.as_bytes()));
    let home = Home::new(dir.path().join("alice"));
    let plain = home
        .load_state(alice.identity_ref(), threnody_core::tunnel::STATE)
        .unwrap()
        .unwrap();
    let saved = threnody_core::tunnel::decode_saved(&plain).unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].peer, bob_id);
    assert_eq!(*saved[0].psk, psk);
    assert_eq!(saved[0].wg_public, alice.tunnel_peers_full()[0].wg_public);
}

/// A node that runs on without a tunnel change still drops a saved PSK
/// once it is older than `KEEP_FOR_MS` (the history sweep), while the
/// tunnel itself keeps working.
#[tokio::test]
async fn saved_tunnels_expire_while_the_node_runs() {
    use threnody_core::tunnel::KEEP_FOR_MS;
    let dir = tempfile::tempdir().unwrap();
    let (alice, mut arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let bob_id = alice.connect(&addr.to_string(), None).await.unwrap();
    bob.accept_contact(&alice.identity());
    alice.set_approval(&bob_id, true).unwrap();
    bob.set_approval(&alice.identity(), true).unwrap();
    let up = |e: &Event| matches!(e, Event::TunnelUp { .. });
    next(&mut arx, up).await;
    next(&mut brx, up).await;
    // Each side's answering offer has landed.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let saved = dir.path().join("alice").join("tunnels.state");
    assert!(saved.exists());
    let made = alice.tunnel_peers_full()[0].made_ms;
    alice.expire_saved_tunnels_at(made + KEEP_FOR_MS);
    assert!(saved.exists(), "expired too early");
    alice.expire_saved_tunnels_at(made + KEEP_FOR_MS + 1);
    assert!(!saved.exists());
    assert_eq!(alice.tunnel_peers(), vec![bob_id]);
}

/// An anonymous identity keeps nothing of its tunnels on disk.
#[tokio::test]
async fn personas_never_save_tunnels() {
    use threnody_core::persona::Personas;
    let dir = tempfile::tempdir().unwrap();
    let main_home = Home::new(dir.path().join("me"));
    let me = main_home.create_identity(None).unwrap();
    let (_, home, pid) = Personas::new(&main_home, &me)
        .create("market", None, None, 0)
        .unwrap();
    let persona_dir = home.dir().to_path_buf();
    let (p, mut prx) = Node::new(NodeConfig {
        home,
        identity: pid,
        policy: AcceptPolicy::Anyone,
        constant_rate: None,
        tunnel_port: Some(51820),
    })
    .unwrap();
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let bob_id = p.connect(&addr.to_string(), None).await.unwrap();
    bob.accept_contact(&p.identity());
    p.set_approval(&bob_id, true).unwrap();
    bob.set_approval(&p.identity(), true).unwrap();
    let up = |e: &Event| matches!(e, Event::TunnelUp { .. });
    next(&mut prx, up).await;
    next(&mut brx, up).await;
    assert_eq!(p.tunnel_peers(), vec![bob_id]);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!persona_dir.join("tunnels.state").exists());
    assert!(dir.path().join("bob").join("tunnels.state").exists());
}

#[tokio::test]
async fn no_tunnel_without_mutual_approval() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, mut arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, _brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let bob_id = alice.connect(&addr.to_string(), None).await.unwrap();
    bob.accept_contact(&alice.identity()); // else alice's messages are requests
    alice.set_approval(&bob_id, true).unwrap();
    alice
        .send(
            &bob_id,
            AppMessage::Text {
                sent_ms: 0,
                body: "sync".into(),
                expires_in_s: None,
                id: 0,
                quote: None,
                forwarded: false,
                preview: None,
                card: None,
            },
        )
        .unwrap();
    let r = timeout(Duration::from_millis(500), async {
        loop {
            if let Some(Event::TunnelUp { .. }) = arx.recv().await {
                return;
            }
        }
    })
    .await;
    assert!(r.is_err(), "tunnel offered with one-sided approval");
}

fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn approved_peers_rediscover_each_other_on_the_lan() {
    use threnody_net::DiscoveryConfig;
    let dir = tempfile::tempdir().unwrap();
    let (alice, mut arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let a_tcp = alice.listen("127.0.0.1:0").await.unwrap();
    let b_tcp = bob.listen("127.0.0.1:0").await.unwrap();

    // Pair once over TCP so both sides hold the discovery key.
    let bob_id = alice.connect(&b_tcp.to_string(), None).await.unwrap();
    alice.set_approval(&bob_id, true).unwrap();
    bob.set_approval(&alice.identity(), true).unwrap();
    next(&mut arx, |e| {
        matches!(e, Event::ApprovalChanged { mutual: true, .. })
    })
    .await;
    next(&mut brx, |e| {
        matches!(e, Event::ApprovalChanged { mutual: true, .. })
    })
    .await;
    timeout(Duration::from_secs(5), async {
        while alice
            .contacts()
            .get(&bob_id)
            .unwrap()
            .discovery_key
            .is_none()
            || bob
                .contacts()
                .get(&alice.identity())
                .unwrap()
                .discovery_key
                .is_none()
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        alice.contacts().get(&bob_id).unwrap().discovery_key,
        bob.contacts().get(&alice.identity()).unwrap().discovery_key
    );

    // Drop the session; forget where bob was.
    alice.disconnect(&bob_id);
    next(&mut brx, |e| matches!(e, Event::Disconnected { .. })).await;
    alice.update_contacts(|c| c.get_mut(&bob_id).unwrap().last_addr = None);

    let (pa, pb) = (free_udp_port(), free_udp_port());
    let cfg = |me: u16, other: u16| DiscoveryConfig {
        bind: format!("127.0.0.1:{me}").parse().unwrap(),
        targets: vec![format!("127.0.0.1:{other}").parse().unwrap()],
        interval: Duration::from_millis(100),
        auto_connect: true,
    };
    alice.start_discovery(cfg(pa, pb), a_tcp.port()).unwrap();
    bob.start_discovery(cfg(pb, pa), b_tcp.port()).unwrap();

    // Each side discovers the other, and one side dials (smaller key), so
    // both end up connected again. The side that is dialled can be
    // connected before its own beacon listener has heard the other, so
    // the two events are awaited in either order.
    let alice_id = alice.identity();
    both(
        &mut arx,
        |e| matches!(e, Event::Discovered { peer, .. } if *peer == bob_id),
        |e| matches!(e, Event::Connected { peer, .. } if *peer == bob_id),
    )
    .await;
    both(
        &mut brx,
        |e| matches!(e, Event::Discovered { peer, .. } if *peer == alice_id),
        |e| matches!(e, Event::Connected { peer, .. } if *peer == alice_id),
    )
    .await;
}

/// Waits for two events that may arrive in either order.
async fn both(
    rx: &mut UnboundedReceiver<Event>,
    first: impl Fn(&Event) -> bool,
    second: impl Fn(&Event) -> bool,
) {
    let (mut a, mut b) = (false, false);
    timeout(Duration::from_secs(10), async {
        while !(a && b) {
            let e = rx.recv().await.expect("event stream open");
            a |= first(&e);
            b |= second(&e);
        }
    })
    .await
    .expect("expected events did not arrive");
}

#[tokio::test]
async fn revocation_clears_discovery_keys() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, mut arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let bob_id = alice.connect(&addr.to_string(), None).await.unwrap();
    bob.accept_contact(&alice.identity()); // else alice's messages are requests
    alice.set_approval(&bob_id, true).unwrap();
    bob.set_approval(&alice.identity(), true).unwrap();
    next(&mut arx, |e| {
        matches!(e, Event::ApprovalChanged { mutual: true, .. })
    })
    .await;
    next(&mut brx, |e| {
        matches!(e, Event::ApprovalChanged { mutual: true, .. })
    })
    .await;
    bob.set_approval(&alice.identity(), false).unwrap();
    next(&mut arx, |e| {
        matches!(e, Event::ApprovalChanged { mutual: false, .. })
    })
    .await;
    assert!(
        alice
            .contacts()
            .get(&bob_id)
            .unwrap()
            .discovery_key
            .is_none()
    );
    assert!(
        bob.contacts()
            .get(&alice.identity())
            .unwrap()
            .discovery_key
            .is_none()
    );
}

#[tokio::test]
async fn sessions_run_over_any_byte_stream() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    // Strangers: bob answers while discoverable.
    bob.set_discoverable(Some(Duration::from_secs(60)));
    let (a_end, b_end) = tokio::io::duplex(1 << 16);
    let bob2 = bob.clone();
    let accept =
        tokio::spawn(async move { bob2.accept_stream(b_end, "ble", "AA:BB".into()).await });
    let bid = alice
        .connect_stream(
            a_end,
            "ble",
            "CC:DD".into(),
            Some(bob.identity().fingerprint()),
        )
        .await
        .unwrap();
    assert_eq!(accept.await.unwrap().unwrap(), alice.identity());
    bob.accept_contact(&alice.identity());
    let s = alice
        .sessions()
        .into_iter()
        .find(|s| s.peer == bid)
        .unwrap();
    assert_eq!(
        (s.transport, s.remote.as_str(), s.via),
        ("ble", "CC:DD", None)
    );
    alice
        .send(
            &bid,
            AppMessage::Text {
                sent_ms: 0,
                body: "over a pipe".into(),
                expires_in_s: None,
                id: 0,
                quote: None,
                forwarded: false,
                preview: None,
                card: None,
            },
        )
        .unwrap();
    next(&mut brx, |e| matches!(e, Event::Message { .. })).await;
}

#[tokio::test]
async fn bluetooth_beacons_pick_exactly_one_dialer() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, mut arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let (carol, _crx) = node(&dir, "carol", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let bob_id = alice.connect(&addr.to_string(), None).await.unwrap();
    bob.accept_contact(&alice.identity()); // else alice's messages are requests
    alice.set_approval(&bob_id, true).unwrap();
    bob.set_approval(&alice.identity(), true).unwrap();
    next(&mut arx, |e| {
        matches!(e, Event::ApprovalChanged { mutual: true, .. })
    })
    .await;
    next(&mut brx, |e| {
        matches!(e, Event::ApprovalChanged { mutual: true, .. })
    })
    .await;
    timeout(Duration::from_secs(5), async {
        while alice
            .contacts()
            .get(&bob_id)
            .unwrap()
            .discovery_key
            .is_none()
            || bob
                .contacts()
                .get(&alice.identity())
                .unwrap()
                .discovery_key
                .is_none()
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Connected peers are not dialed.
    let (a_adv, b_adv) = (alice.ble_beacon(0x81), bob.ble_beacon(0x82));
    assert_eq!(a_adv.len(), 146, "one extended-advert-sized block");
    assert_eq!(bob.ble_heard(&a_adv, ""), None);
    assert_eq!(alice.ble_heard(&b_adv, ""), None);

    alice.disconnect(&bob_id);
    next(&mut brx, |e| matches!(e, Event::Disconnected { .. })).await;
    timeout(Duration::from_secs(5), async {
        while !alice.sessions().is_empty() || !bob.sessions().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Exactly one side dials, with the PSM from the other's advert.
    let by_bob = bob.ble_heard(&alice.ble_beacon(0x81), "");
    let by_alice = alice.ble_heard(&bob.ble_beacon(0x82), "");
    if alice.identity().as_bytes() < bob_id.as_bytes() {
        assert_eq!((by_alice, by_bob), (Some((bob_id, 0x82)), None));
        assert_eq!(
            alice.ble_heard(&bob.ble_beacon(0x82), ""),
            None,
            "redial waits"
        );
    } else {
        assert_eq!((by_alice, by_bob), (None, Some((alice.identity(), 0x81))));
        assert_eq!(
            bob.ble_heard(&alice.ble_beacon(0x81), ""),
            None,
            "redial waits"
        );
    }
    // If the dialer never shows up, the other side dials after a while.
    let t0 = std::time::Instant::now();
    let (other, other_psm) = if alice.identity().as_bytes() < bob_id.as_bytes() {
        (&bob, 0x81)
    } else {
        (&alice, 0x82)
    };
    let heard = |n: &Node, at| {
        let b = if n.identity() == bob_id {
            alice.ble_beacon(0x81)
        } else {
            bob.ble_beacon(0x82)
        };
        n.ble_heard_at(&b, at)
    };
    assert_eq!(heard(other, t0 + Duration::from_secs(10)), None);
    assert_eq!(heard(other, t0 + Duration::from_secs(40)), None);
    let fallback = heard(other, t0 + Duration::from_secs(60)).expect("fallback dial");
    assert_eq!(fallback.1, other_psm);
    // A long silence restarts the clock.
    assert_eq!(heard(other, t0 + Duration::from_secs(300)), None);

    // Two sessions that started at once leave each side with the other's
    // key as "latest"; recent keys still match.
    let a_id = alice.identity();
    alice.update_contacts(|c| {
        let c = c.get_mut(&bob_id).unwrap();
        c.set_discovery_key([1; 32]);
        c.set_discovery_key([2; 32]);
    });
    bob.update_contacts(|c| {
        let c = c.get_mut(&a_id).unwrap();
        c.set_discovery_key([2; 32]);
        c.set_discovery_key([1; 32]);
    });
    let recognises = |n: &Node, b: &[u8], peer| {
        let keys: Vec<_> = n
            .contacts()
            .get(&peer)
            .unwrap()
            .recognition_keys()
            .copied()
            .collect();
        keys.iter().any(|k| {
            !threnody_core::discovery::recognise(b, [(&peer, k)], threnody_core::now_ms() / 1000)
                .is_empty()
        })
    };
    assert!(recognises(&bob, &alice.ble_beacon(0x81), a_id));
    assert!(recognises(&alice, &bob.ble_beacon(0x82), bob_id));

    // Strangers learn nothing they can act on.
    assert_eq!(carol.ble_heard(&alice.ble_beacon(0x81), ""), None);
    assert_eq!(
        threnody_core::discovery::beacon_port(&alice.ble_beacon(0x81)),
        Some(0x81)
    );
}

#[tokio::test]
async fn wifi_direct_offers_only_between_approved_neighbours() {
    use threnody_net::DirectOffer;
    let dir = tempfile::tempdir().unwrap();
    let (alice, mut arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let bob_id = alice.connect(&addr.to_string(), None).await.unwrap();
    bob.accept_contact(&alice.identity()); // else alice's messages are requests
    next(&mut brx, |e| matches!(e, Event::Connected { .. })).await;
    let offer = DirectOffer {
        ssid: "DIRECT-th-test".into(),
        passphrase: "a long passphrase".into(),
        addr: "192.168.49.1:7450".into(),
    };
    // Not yet approved: refused locally.
    assert!(alice.offer_wifi_direct(&bob_id, offer.clone()).is_err());
    assert!(alice.request_wifi_direct(&bob_id).is_err());

    alice.set_approval(&bob_id, true).unwrap();
    bob.set_approval(&alice.identity(), true).unwrap();
    next(&mut arx, |e| {
        matches!(e, Event::ApprovalChanged { mutual: true, .. })
    })
    .await;
    next(&mut brx, |e| {
        matches!(e, Event::ApprovalChanged { mutual: true, .. })
    })
    .await;

    alice.request_wifi_direct(&bob_id).unwrap();
    let e = next(&mut brx, |e| matches!(e, Event::WifiDirectRequested { .. })).await;
    assert!(matches!(e, Event::WifiDirectRequested { peer } if peer == alice.identity()));
    // Asking again at once makes no second group.
    alice.request_wifi_direct(&bob_id).unwrap();
    let again = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            if let Event::WifiDirectRequested { .. } = brx.recv().await.unwrap() {
                return;
            }
        }
    })
    .await;
    assert!(again.is_err(), "a second request so soon is dropped");

    bob.offer_wifi_direct(&alice.identity(), offer.clone())
        .unwrap();
    let e = next(&mut arx, |e| matches!(e, Event::WifiDirectOffer { .. })).await;
    let Event::WifiDirectOffer { peer, offer: got } = e else {
        unreachable!()
    };
    assert_eq!((peer, got), (bob_id, offer.clone()));

    // Bad offers are refused before they leave.
    let mut bad = offer.clone();
    bad.passphrase = "short".into();
    assert!(bob.offer_wifi_direct(&alice.identity(), bad).is_err());
    // So are passphrases that aren't printable ASCII.
    let mut bad = offer;
    bad.passphrase = "a long passphrase\nmode=ap".into();
    assert!(bob.offer_wifi_direct(&alice.identity(), bad).is_err());
}

#[tokio::test]
async fn turning_tunnels_on_mid_session_still_pairs_both_sides() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, mut arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    bob.set_tunnel_port(None).unwrap();
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let bob_id = alice.connect(&addr.to_string(), None).await.unwrap();
    bob.accept_contact(&alice.identity());
    alice.set_approval(&bob_id, true).unwrap();
    bob.set_approval(&alice.identity(), true).unwrap();
    // Alice's offer reaches Bob while his tunnels are off.
    next(&mut arx, |e| {
        matches!(e, Event::ApprovalChanged { mutual: true, .. })
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(bob.tunnel_peers().is_empty());

    bob.set_tunnel_port(Some(51821)).unwrap();
    let up = |e: &Event| matches!(e, Event::TunnelUp { .. });
    next(&mut arx, up).await;
    next(&mut brx, up).await;
    assert_eq!(alice.tunnel_peers(), vec![bob_id]);
    assert_eq!(bob.tunnel_peers(), vec![alice.identity()]);
}

/// A TCP proxy to `to` that holds back what the dialer sends by `delay`.
async fn late_requests(to: std::net::SocketAddr, delay: Duration) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let server = tokio::net::TcpStream::connect(to).await.unwrap();
        let (mut cr, mut cw) = client.into_split();
        let (mut sr, mut sw) = server.into_split();
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut sr, &mut cw).await;
        });
        let mut buf = vec![0u8; 1 << 16];
        while let Ok(n) = cr.read(&mut buf).await {
            tokio::time::sleep(delay).await;
            if n == 0 || sw.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
    });
    addr
}

/// Both sides dialing at once keep one session, and neither reports a
/// disconnection for the duplicate the other dropped, even when that
/// duplicate was, for a moment, the only session on one side.
#[tokio::test]
async fn simultaneous_dials_report_no_disconnection() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, mut arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let a_addr = alice.listen("127.0.0.1:0").await.unwrap();
    let b_addr = bob.listen("127.0.0.1:0").await.unwrap();
    // Both keep the session the smaller key (x) dialed. x dials first,
    // over a slow path; y dials a moment later. x has its own session
    // first, so drops y's at once, while y still holds that as its only
    // one: x's session completes on y's side only later.
    let alice_smaller = alice.identity().as_bytes() < bob.identity().as_bytes();
    let (x, y, yrx, y_addr) = if alice_smaller {
        (&alice, &bob, &mut brx, b_addr)
    } else {
        (&bob, &alice, &mut arx, a_addr)
    };
    let x_addr = if alice_smaller { a_addr } else { b_addr };
    let slow = late_requests(y_addr, Duration::from_millis(200)).await;
    let x2 = x.clone();
    let dial = tokio::spawn(async move { x2.connect(&slow, None).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    y.connect(&x_addr.to_string(), None).await.unwrap();
    dial.await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(y.sessions().len(), 1);
    assert_eq!(x.sessions().len(), 1);
    while let Ok(e) = yrx.try_recv() {
        assert!(
            !matches!(e, Event::Disconnected { .. }),
            "spurious disconnection: {e:?}"
        );
    }
}

#[tokio::test]
async fn read_receipts_reach_the_sender() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, mut arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let bob_id = alice.connect(&addr.to_string(), None).await.unwrap();
    bob.accept_contact(&alice.identity());
    alice.set_approval(&bob_id, true).unwrap();
    bob.set_approval(&alice.identity(), true).unwrap();
    next(&mut arx, |e| {
        matches!(e, Event::ApprovalChanged { mutual: true, .. })
    })
    .await;

    alice.send_text(&bob_id, "read me").unwrap();
    let Event::Message {
        msg: AppMessage::Text { id, .. },
        ..
    } = next(&mut brx, |e| {
        matches!(
            e,
            Event::Message {
                msg: AppMessage::Text { .. },
                ..
            }
        )
    })
    .await
    else {
        unreachable!()
    };
    bob.report_read(&alice.identity(), &[id]).unwrap();
    next(&mut arx, |e| matches!(e, Event::Read { .. })).await;
    let conv = alice.conversation_for(&bob_id);
    let read = alice
        .history(conv)
        .unwrap()
        .entries()
        .iter()
        .any(|e| e.outgoing && e.local_id == id && e.read_ms != 0);
    assert!(read, "Alice's message shows as read");
}

/// A read report for more messages than one `Read` or `Receipt` may name
/// goes in pieces: the receiver refuses an oversize one, which would end
/// the session.
#[tokio::test]
async fn oversize_read_report_is_chunked() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, mut arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let bob_id = alice.connect(&addr.to_string(), None).await.unwrap();
    bob.accept_contact(&alice.identity());
    alice.set_approval(&bob_id, true).unwrap();
    bob.set_approval(&alice.identity(), true).unwrap();
    next(&mut arx, |e| {
        matches!(e, Event::ApprovalChanged { mutual: true, .. })
    })
    .await;

    const N: usize = 600;
    for i in 0..N {
        alice.send_text(&bob_id, &format!("message {i}")).unwrap();
    }
    let conv_b = bob.conversation_for(&alice.identity());
    let ids = timeout(Duration::from_secs(60), async {
        loop {
            let ids: Vec<u64> = bob
                .history(conv_b)
                .map(|h| {
                    h.entries()
                        .iter()
                        .filter(|e| !e.outgoing)
                        .map(|e| e.remote_id)
                        .collect()
                })
                .unwrap_or_default();
            if ids.len() == N {
                return ids;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("all messages arrived");
    while brx.try_recv().is_ok() {}

    bob.report_read(&alice.identity(), &ids).unwrap();
    let conv_a = alice.conversation_for(&bob_id);
    timeout(Duration::from_secs(20), async {
        loop {
            let read = alice
                .history(conv_a)
                .unwrap()
                .entries()
                .iter()
                .filter(|e| e.outgoing && e.read_ms != 0)
                .count();
            if read == N {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("every message shows as read");
    let dropped = timeout(Duration::from_secs(3), async {
        loop {
            if let Some(Event::Disconnected { .. }) = brx.recv().await {
                return;
            }
        }
    })
    .await;
    assert!(dropped.is_err(), "the session ended");
    assert!(bob.sessions().iter().any(|s| s.peer == alice.identity()));
}

/// Copies `from` to `to` frame by frame, recording the length of every
/// ratchet frame (everything after the handshake) in `seen`.
async fn tap_frames(
    mut from: tokio::io::DuplexStream,
    mut to: tokio::io::DuplexStream,
    seen: std::sync::Arc<std::sync::Mutex<Vec<usize>>>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        let mut len = [0u8; 4];
        if from.read_exact(&mut len).await.is_err() {
            return;
        }
        let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
        if from.read_exact(&mut buf).await.is_err() {
            return;
        }
        if let Ok((threnody_core::wire::MsgType::Ratchet, _)) =
            threnody_core::wire::decode_envelope(&buf)
        {
            seen.lock().unwrap().push(4 + buf.len());
        }
        if to.write_all(&len).await.is_err() || to.write_all(&buf).await.is_err() {
            return;
        }
    }
}

#[tokio::test]
async fn constant_rate_frames_are_all_one_size() {
    let dir = tempfile::tempdir().unwrap();
    let rate = Some(Duration::from_millis(20));
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, rate);
    let (bob, _brx) = node(&dir, "bob", AcceptPolicy::Anyone, rate);
    let (a_end, a_tap) = tokio::io::duplex(1 << 20);
    let (b_tap, b_end) = tokio::io::duplex(1 << 20);
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (a_rd, a_wr) = tokio::io::split(a_tap);
    let (b_rd, b_wr) = tokio::io::split(b_tap);
    // Alice to Bob through the tap; Bob to Alice as is.
    let (up_in, up_out) = tokio::io::duplex(1 << 20);
    let (down_in, down_out) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        let (mut r, mut w) = (a_rd, up_in);
        let _ = tokio::io::copy(&mut r, &mut w).await;
    });
    tokio::spawn(tap_frames(up_out, down_in, seen.clone()));
    tokio::spawn(async move {
        let (mut r, mut w) = (down_out, b_wr);
        let _ = tokio::io::copy(&mut r, &mut w).await;
    });
    tokio::spawn(async move {
        let (mut r, mut w) = (b_rd, a_wr);
        let _ = tokio::io::copy(&mut r, &mut w).await;
    });
    bob.set_discoverable(Some(Duration::from_secs(60)));
    let bob2 = bob.clone();
    let accept = tokio::spawn(async move { bob2.accept_stream(b_end, "ble", "AA".into()).await });
    let bid = alice
        .connect_stream(
            a_end,
            "ble",
            "BB".into(),
            Some(bob.identity().fingerprint()),
        )
        .await
        .unwrap();
    accept.await.unwrap().unwrap();
    // Setup done, the link idles on cover.
    tokio::time::sleep(Duration::from_millis(400)).await;
    seen.lock().unwrap().clear();
    alice
        .send(
            &bid,
            AppMessage::Text {
                sent_ms: 0,
                body: "between cover frames".into(),
                expires_in_s: None,
                id: 0,
                quote: None,
                forwarded: false,
                preview: None,
                card: None,
            },
        )
        .unwrap();
    // What an onion cell looks like on a link: a 2048-byte cell and its
    // circuit header.
    alice
        .send(
            &bid,
            AppMessage::Onion(vec![7; threnody_core::onion::CELL_LEN + 16]),
        )
        .unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let seen = seen.lock().unwrap().clone();
    assert!(seen.len() > 5, "frames went by: {seen:?}");
    assert!(
        seen.iter().all(|n| *n == seen[0]),
        "cover, message and cell frames differ in size: {seen:?}"
    );
    eprintln!("constant-rate frame on the wire: {} bytes", seen[0]);
}

#[tokio::test]
async fn features_default_to_everything() {
    use threnody_core::message::{FEATURE_CALLS, FEATURES};
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    assert_eq!(alice.local_features(), FEATURES);
    alice.withhold_features(0);
    assert_eq!(alice.local_features(), FEATURES);
    alice.withhold_features(FEATURE_CALLS);
    alice.withhold_features(FEATURE_CALLS);
    assert_eq!(alice.local_features(), FEATURES & !FEATURE_CALLS);
    assert_eq!(alice.local_features() | FEATURE_CALLS, FEATURES);
}

#[tokio::test]
async fn withheld_features_stay_out_of_hello() {
    use threnody_core::message::{FEATURE_ACKS, FEATURE_CALLS, FEATURE_LISTS, FEATURES};
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, _brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    alice.withhold_features(FEATURE_CALLS);
    assert_eq!(alice.local_features(), FEATURES & !FEATURE_CALLS);
    let addr = bob.listen("127.0.0.1:0").await.unwrap();
    let bob_id = alice
        .connect(&addr.to_string(), Some(bob.identity().fingerprint()))
        .await
        .unwrap();
    let a_id = alice.identity();
    timeout(Duration::from_secs(10), async {
        while !(bob.supports(&a_id, FEATURE_ACKS) && alice.supports(&bob_id, FEATURE_ACKS)) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("both Hellos arrive");
    assert!(!bob.supports(&a_id, FEATURE_CALLS));
    assert!(bob.supports(&a_id, FEATURE_LISTS));
    assert!(alice.supports(&bob_id, FEATURE_CALLS));
}

// --- Expected contacts after an NFC tap (Appendix T) ---

use threnody_net::EXPECT_FOR;

/// Alice dials bob (pinned, as after a scan or tap) and sends a text;
/// returns whether bob took it as a message (true) or a request (false).
async fn alice_writes(
    alice: &Node,
    bob: &Node,
    brx: &mut UnboundedReceiver<Event>,
    addr: &str,
) -> bool {
    let bob_id = alice
        .connect(addr, Some(bob.identity().fingerprint()))
        .await
        .unwrap();
    alice.send_text(&bob_id, "hi").unwrap();
    let e = next(brx, |e| {
        matches!(e, Event::Message { .. } | Event::MessageRequest { .. })
    })
    .await;
    matches!(e, Event::Message { .. })
}

#[tokio::test]
async fn expected_peers_arrive_as_contacts_not_requests() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap().to_string();
    bob.expect_contact(
        alice.identity().fingerprint(),
        Some(" Al ".into()),
        EXPECT_FOR,
    )
    .unwrap();
    assert!(alice_writes(&alice, &bob, &mut brx, &addr).await);
    let contacts = bob.contacts();
    let c = contacts.get(&alice.identity()).unwrap();
    assert!(c.accepted);
    assert_eq!(c.petname.as_deref(), Some("Al"));
    assert!(!c.verified && !c.local_approved);
}

#[tokio::test]
async fn unexpected_peers_are_still_requests() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap().to_string();
    assert!(!alice_writes(&alice, &bob, &mut brx, &addr).await);
    assert!(!bob.is_accepted(&alice.identity()));
}

#[tokio::test]
async fn expecting_a_known_requester_accepts_it() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap().to_string();
    assert!(!alice_writes(&alice, &bob, &mut brx, &addr).await);
    bob.expect_contact(
        alice.identity().fingerprint(),
        Some("Al".into()),
        EXPECT_FOR,
    )
    .unwrap();
    assert!(bob.is_accepted(&alice.identity()));
    let contacts = bob.contacts();
    assert_eq!(
        contacts.get(&alice.identity()).unwrap().petname.as_deref(),
        Some("Al")
    );
}

#[tokio::test]
async fn expectations_do_not_rename() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap().to_string();
    assert!(!alice_writes(&alice, &bob, &mut brx, &addr).await);
    let a = alice.identity();
    bob.update_contacts(|c| c.get_mut(&a).unwrap().petname = Some("Alice".into()));
    bob.expect_contact(a.fingerprint(), Some("Al".into()), EXPECT_FOR)
        .unwrap();
    assert_eq!(
        bob.contacts().get(&a).unwrap().petname.as_deref(),
        Some("Alice")
    );
    // Nor does the session the expectation lets in.
    alice.disconnect(&bob.identity());
    next(&mut brx, |e| matches!(e, Event::Disconnected { .. })).await;
    bob.expect_contact(a.fingerprint(), Some("Al".into()), EXPECT_FOR)
        .unwrap();
    assert!(alice_writes(&alice, &bob, &mut brx, &addr).await);
    assert_eq!(
        bob.contacts().get(&a).unwrap().petname.as_deref(),
        Some("Alice")
    );
}

#[tokio::test]
async fn expectations_expire() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap().to_string();
    bob.expect_contact(alice.identity().fingerprint(), None, Duration::ZERO)
        .unwrap();
    assert!(!alice_writes(&alice, &bob, &mut brx, &addr).await);
}

#[tokio::test]
async fn expectations_are_used_once() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::ContactsOnly, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap().to_string();
    bob.expect_contact(alice.identity().fingerprint(), None, EXPECT_FOR)
        .unwrap();
    assert!(alice_writes(&alice, &bob, &mut brx, &addr).await);
    // Alice is a contact now and keeps getting in; the expectation is
    // gone, which bob forgetting her shows: she is refused again.
    let a = alice.identity();
    alice.disconnect(&bob.identity());
    next(&mut brx, |e| matches!(e, Event::Disconnected { .. })).await;
    bob.update_contacts(|c| c.remove(&a));
    let _ = alice.connect(&addr, None).await;
    let e = next(&mut brx, |e| matches!(e, Event::Rejected { .. })).await;
    assert!(matches!(e, Event::Rejected { reason, .. } if reason.contains("refused")));
}

#[tokio::test]
async fn expectations_are_capped() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap().to_string();
    // Alice's expires soonest, so the seventeenth pushes it out.
    bob.expect_contact(alice.identity().fingerprint(), None, EXPECT_FOR / 2)
        .unwrap();
    for _ in 0..16 {
        let other = Identity::generate().public().fingerprint();
        bob.expect_contact(other, None, EXPECT_FOR).unwrap();
    }
    assert!(!alice_writes(&alice, &bob, &mut brx, &addr).await);
}

#[tokio::test]
async fn expecting_yourself_or_a_blocked_contact_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap().to_string();
    assert!(matches!(
        bob.expect_contact(bob.identity().fingerprint(), None, EXPECT_FOR),
        Err(NetError::NotAllowed(_))
    ));
    assert!(!alice_writes(&alice, &bob, &mut brx, &addr).await);
    bob.block_contact(&alice.identity());
    assert!(matches!(
        bob.expect_contact(alice.identity().fingerprint(), None, EXPECT_FOR),
        Err(NetError::NotAllowed(_))
    ));
    let _ = alice.connect(&addr, None).await;
    let e = next(&mut brx, |e| matches!(e, Event::Rejected { .. })).await;
    assert!(matches!(e, Event::Rejected { reason, .. } if reason.contains("blocked")));
}

#[tokio::test]
async fn contacts_only_policy_admits_expected_peers() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (carol, _crx) = node(&dir, "carol", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::ContactsOnly, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap().to_string();
    bob.expect_contact(alice.identity().fingerprint(), None, EXPECT_FOR)
        .unwrap();
    assert!(alice_writes(&alice, &bob, &mut brx, &addr).await);
    assert!(bob.is_accepted(&alice.identity()));
    let _ = carol.connect(&addr, None).await;
    let e = next(&mut brx, |e| matches!(e, Event::Rejected { .. })).await;
    assert!(matches!(e, Event::Rejected { reason, .. } if reason.contains("refused")));
}

#[tokio::test]
async fn approved_only_policy_ignores_expectations() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::ApprovedOnly, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap().to_string();
    bob.expect_contact(alice.identity().fingerprint(), None, EXPECT_FOR)
        .unwrap();
    let _ = alice.connect(&addr, None).await;
    let e = next(&mut brx, |e| matches!(e, Event::Rejected { .. })).await;
    assert!(matches!(e, Event::Rejected { reason, .. } if reason.contains("refused")));
    assert!(!bob.is_accepted(&alice.identity()));
}

#[tokio::test]
async fn the_expecting_side_dialing_still_gets_the_name() {
    // Across networks the hole punch may have the expecting side dial
    // (Appendix S): the session is outbound, and the name still applies.
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, _brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let a_addr = alice.listen("127.0.0.1:0").await.unwrap().to_string();
    let a = alice.identity();
    bob.expect_contact(a.fingerprint(), Some("Al".into()), EXPECT_FOR)
        .unwrap();
    bob.connect(&a_addr, Some(a.fingerprint())).await.unwrap();
    assert!(bob.is_accepted(&a));
    assert_eq!(
        bob.contacts().get(&a).unwrap().petname.as_deref(),
        Some("Al")
    );
}

#[tokio::test]
async fn crossed_dials_keep_the_expected_name() {
    // Whichever session survives the duplicate check, the first to start
    // took the expectation, so the name lands either way.
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, _brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let a_addr = alice.listen("127.0.0.1:0").await.unwrap().to_string();
    let b_addr = bob.listen("127.0.0.1:0").await.unwrap().to_string();
    let a = alice.identity();
    bob.expect_contact(a.fingerprint(), Some("Al".into()), EXPECT_FOR)
        .unwrap();
    let (x, y) = tokio::join!(
        alice.connect(&b_addr, Some(bob.identity().fingerprint())),
        bob.connect(&a_addr, Some(a.fingerprint())),
    );
    x.unwrap();
    y.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(alice.is_accepted(&bob.identity()));
    assert!(bob.is_accepted(&a));
    assert_eq!(
        bob.contacts().get(&a).unwrap().petname.as_deref(),
        Some("Al")
    );
}

/// A link card the sender attaches arrives with the text and is kept on
/// both sides; one for a link the text doesn't have isn't sent.
#[tokio::test]
async fn link_previews_travel_with_their_text() {
    use threnody_core::LinkPreview;
    use threnody_net::history::{Extras, local_id};
    let dir = tempfile::tempdir().unwrap();
    let (alice, _arx) = node(&dir, "alice", AcceptPolicy::Anyone, None);
    let (bob, mut brx) = node(&dir, "bob", AcceptPolicy::Anyone, None);
    let addr = bob.listen("127.0.0.1:0").await.unwrap().to_string();
    let bob_id = alice
        .connect(&addr, Some(bob.identity().fingerprint()))
        .await
        .unwrap();
    // A contact, so its texts arrive as messages rather than a request.
    bob.accept_contact(&alice.identity());
    let card = |url: &str| LinkPreview {
        url: url.into(),
        title: "A page".into(),
        description: "About it".into(),
        site: "Example".into(),
        image: Vec::new(),
    };
    let with = |url: &str| Extras {
        preview: Some(card(url)),
        ..Extras::default()
    };
    let text = "see https://a.example/page";
    alice
        .send_message_with(&bob_id, text, with("https://a.example/page"), local_id())
        .unwrap();
    let got = |e: &Event| match e {
        Event::Message {
            msg: AppMessage::Text { preview, .. },
            ..
        } => Some(preview.clone()),
        _ => None,
    };
    let e = next(&mut brx, |e| got(e).is_some()).await;
    assert_eq!(
        got(&e).unwrap().as_deref(),
        Some(&card("https://a.example/page"))
    );
    let kept = |n: &Node, conv| {
        n.history(conv)
            .unwrap()
            .entries()
            .iter()
            .rev()
            .find(|e| e.text.starts_with("see"))
            .and_then(|e| e.preview.clone())
    };
    assert_eq!(
        kept(&bob, bob.conversation_for(&alice.identity())),
        Some(card("https://a.example/page"))
    );
    assert_eq!(
        kept(&alice, alice.conversation_for(&bob_id)),
        Some(card("https://a.example/page"))
    );

    // A card for somewhere else stays home.
    alice
        .send_message_with(
            &bob_id,
            "see https://a.example/other",
            with("https://evil.example/"),
            local_id(),
        )
        .unwrap();
    let e = next(&mut brx, |e| got(e).is_some()).await;
    assert_eq!(got(&e).unwrap(), None);
}
