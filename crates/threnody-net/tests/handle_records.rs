//! A finder knocks sealed to the identity a handle record names, unless the
//! owner itself signed a record asking otherwise. An unsigned record (which
//! anyone holding the handle can write, under a BEP 44 key derived from the
//! handle) can't ask for readable knocks.

use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mainline::{Dht, MutableItem, SigningKey};
use threnody_core::Identity;
use threnody_core::handle::{Handle, HandleRecord, KNOCK_SLOTS, Knock, Meeting};
use threnody_core::rendezvous::{Candidate, CandidateKind, Candidates, epoch};
use threnody_core::store::Home;
use threnody_net::reach::ReachConfig;
use threnody_net::{AcceptPolicy, Event, Node, NodeConfig};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;

fn node(dir: &tempfile::TempDir, name: &str) -> (Node, UnboundedReceiver<Event>) {
    let home = Home::new(dir.path().join(name));
    let identity: Identity = home.create_identity(None).unwrap();
    Node::new(NodeConfig {
        home,
        identity,
        policy: AcceptPolicy::Anyone,
        constant_rate: None,
        tunnel_port: None,
    })
    .unwrap()
}

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn knocks_stay_sealed_under_an_unsigned_record() {
    let testnet = tokio::task::spawn_blocking(|| mainline::Testnet::builder(8).build().unwrap())
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (finder, _frx) = node(&dir, "finder");
    let (owner, mut orx) = node(&dir, "owner");
    let cfg = ReachConfig {
        bootstrap: Some(testnet.bootstrap.clone()),
        reflectors: vec![],
        poll_foreground: Duration::from_secs(1),
        poll_seeking: Duration::from_secs(1),
        loopback: true,
        ..ReachConfig::default()
    };
    for n in [&finder, &owner] {
        n.listen_quic("127.0.0.1:0").await.unwrap();
        n.start_reach(cfg.clone()).unwrap();
    }
    let handle = owner.set_handle(Some("Bob"), 0).unwrap().unwrap();
    timeout(Duration::from_secs(60), async {
        loop {
            if let Some(Event::ReachNote { note }) = orx.recv().await
                && note.starts_with("published handle")
            {
                break;
            }
        }
    })
    .await
    .expect("owner published its handle");

    // A third party who knows only the handle string writes unsigned
    // records without the sealing flag, with a seq the owner's can't beat.
    let third = Identity::generate();
    let h: Handle = handle.to_string().parse().unwrap();
    let mut b = Dht::builder();
    b.bootstrap(&testnet.bootstrap)
        .bind_address(Ipv4Addr::LOCALHOST);
    let dht = tokio::task::spawn_blocking(move || b.build().unwrap())
        .await
        .unwrap()
        .as_async();
    assert!(dht.bootstrapped().await);
    let ep = epoch(now_ms() / 1000);
    for e in [ep.saturating_sub(1), ep, ep + 1] {
        let rk = h.record_keys(e);
        let unsigned = HandleRecord {
            id: owner.identity(),
            version: 0,
            candidates: Candidates {
                list: vec![Candidate {
                    kind: CandidateKind::Reflexive,
                    addr: "198.51.100.7:4000".parse().unwrap(),
                }],
                issued_ms: now_ms(),
                flags: 0,
                seeking_until_ms: None,
                meetings: vec![],
            },
            sealed_knocks: false,
            sig: None,
        }
        .seal(&rk)
        .unwrap();
        let item = MutableItem::new(
            SigningKey::from_bytes(&rk.signing_seed),
            &unsigned,
            i64::MAX,
            Some(&rk.salt),
        );
        dht.put_mutable(item, None).await.expect("record stored");
    }

    // The finder looks the owner up (no onion path to a stranger, so it
    // meets through a knock).
    let f = finder.clone();
    let typed = handle.to_string();
    let find =
        tokio::spawn(async move { timeout(Duration::from_secs(90), f.find_handle(&typed)).await });

    // The third party reads the knock slots.
    let mut seen = 0usize;
    let mut read = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while tokio::time::Instant::now() < deadline && seen == 0 {
        let ep = epoch(now_ms() / 1000);
        for e in [ep.saturating_sub(1), ep] {
            for slot in 0..KNOCK_SLOTS {
                let rk = h.knock_keys(e, slot);
                let key = SigningKey::from_bytes(&rk.signing_seed)
                    .verifying_key()
                    .to_bytes();
                use futures_lite::StreamExt;
                let mut items = dht.get_mutable(&key, Some(&rk.salt), None);
                while let Some(i) = items.next().await {
                    seen += 1;
                    if let Ok(k) = Knock::open(&rk, i.value(), &third) {
                        read.push(k);
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(seen > 0, "the finder never knocked");
    assert!(
        read.is_empty(),
        "{} knock(s) readable by others: finder {} at {:?}",
        read.len(),
        read[0].id.fingerprint(),
        read[0].candidates.list
    );
    // Sealing doesn't stop the owner from being found.
    let found = find.await.unwrap().expect("found in time").unwrap();
    assert_eq!(found, owner.identity());
}
