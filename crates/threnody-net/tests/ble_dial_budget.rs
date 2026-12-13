//! Automatic Bluetooth dials: beacons heard again from other addresses
//! never hold back the contact's own, and a dial the platform skips
//! keeps the back-off.

use std::time::{Duration, Instant};

use threnody_core::identity::PublicIdentity;
use threnody_core::store::Home;
use threnody_net::{AcceptPolicy, Node, NodeConfig};
use tokio::time::timeout;

fn node(dir: &std::path::Path, name: &str) -> Node {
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
    .0
}

/// Two contacts, mutually approved, discovery keys exchanged, disconnected.
/// Returns (dialer, contact) by the smaller-key rule.
async fn pair(dir: &std::path::Path) -> (Node, Node) {
    let (a, b) = (node(dir, "a"), node(dir, "b"));
    let addr = b.listen("127.0.0.1:0").await.unwrap();
    a.connect(&addr.to_string(), None).await.unwrap();
    b.accept_contact(&a.identity());
    a.set_approval(&b.identity(), true).unwrap();
    b.set_approval(&a.identity(), true).unwrap();
    timeout(Duration::from_secs(30), async {
        while b.contacts().iter().all(|c| c.discovery_key.is_none())
            || a.contacts().iter().all(|c| c.discovery_key.is_none())
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    a.disconnect(&b.identity());
    b.disconnect(&a.identity());
    timeout(Duration::from_secs(30), async {
        while !a.sessions().is_empty() || !b.sessions().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    if a.identity().as_bytes() < b.identity().as_bytes() {
        (a, b)
    } else {
        (b, a)
    }
}

fn heard(n: &Node, data: &[u8], addr: &str, now: Instant) -> Option<(PublicIdentity, u16)> {
    n.ble_heard_from_at(data, addr, now)
}

/// Four other addresses fill the per-peer address budget, and
/// the contact's own (new) address is then refused for 5 minutes.
#[tokio::test(flavor = "multi_thread")]
async fn four_copy_addresses_leave_the_contact_its_dial() {
    let dir = tempfile::tempdir().unwrap();
    let (dialer, contact) = pair(dir.path()).await;
    let cid = contact.identity();
    let rec = contact.ble_beacon(0x81);
    let t0 = Instant::now();
    for i in 0..4u64 {
        assert_eq!(
            heard(
                &dialer,
                &rec,
                &format!("REPLAY:{i}"),
                t0 + Duration::from_millis(i)
            ),
            Some((cid, 0x81))
        );
    }
    assert_eq!(
        heard(
            &dialer,
            &contact.ble_beacon(0x81),
            "CONTACT:02",
            t0 + Duration::from_secs(1)
        ),
        Some((cid, 0x81)),
        "four other addresses used up the budget and held back the contact's own beacon"
    );
}

/// Sustained: someone keeps its 4 addresses advertising.
/// Each second (as Android's once-a-second look), the copies
/// are looked at before the contact's. The contact is never dialed in 30
/// minutes (the replay dials all fail: they reach no one).
#[tokio::test(flavor = "multi_thread")]
async fn four_copy_addresses_never_hold_the_contact_off() {
    let dir = tempfile::tempdir().unwrap();
    let (dialer, contact) = pair(dir.path()).await;
    let rec = contact.ble_beacon(0x81);
    let genuine = contact.ble_beacon(0x81);
    let t0 = Instant::now();
    let (mut replay_dials, mut genuine_dials) = (0, 0);
    for s in 0..1800u64 {
        let now = t0 + Duration::from_secs(s);
        for i in 0..4 {
            if heard(&dialer, &rec, &format!("REPLAY:{i}"), now).is_some() {
                replay_dials += 1;
            }
        }
        if heard(
            &dialer,
            &genuine,
            "CONTACT:02",
            now + Duration::from_millis(10),
        )
        .is_some()
        {
            genuine_dials += 1;
        }
    }
    eprintln!("replay dials {replay_dials}, genuine dials {genuine_dials}");
    assert!(
        genuine_dials > 0,
        "contact never dialed in 30 min ({replay_dials} replay dials)"
    );
}

/// Android calls bleDialSkipped when a
/// dial to the same peer|address is still in flight. A silent address
/// (a copy elsewhere, or a contact out of connect range) holds a dial ~31 s
/// (3 x 10 s watchdog + 2 x 0.5 s), longer than the first 30 s window, so
/// the look at 30 s is "skipped", and ble_dial_skipped deletes the record
/// (and its failure count) instead of restoring it. The back-off never
/// grows: the address is dialed every ~32 s for as long as it advertises.
/// This models Bluetooth.kt's watch() exactly, with injected time.
#[tokio::test(flavor = "multi_thread")]
async fn skipped_in_flight_dials_keep_the_back_off() {
    let dir = tempfile::tempdir().unwrap();
    let (dialer, contact) = pair(dir.path()).await;
    let cid = contact.identity();
    let rec = contact.ble_beacon(0x81);
    let addr = "REPLAY:01";
    let t0 = Instant::now();
    let dial_lasts = Duration::from_millis(31_100);
    let mut in_flight_until: Option<Instant> = None;
    let mut dials = Vec::new();
    for s in 0..900u64 {
        let now = t0 + Duration::from_secs(s);
        if in_flight_until.is_some_and(|u| now >= u) {
            in_flight_until = None; // finally { inFlight.remove(key) }
        }
        let Some((peer, _)) = heard(&dialer, &rec, addr, now) else {
            continue;
        };
        assert_eq!(peer, cid);
        if in_flight_until.is_some() {
            dialer.ble_dial_skipped(&peer, addr); // !inFlight.add(key) -> skipped()
            continue;
        }
        in_flight_until = Some(now + dial_lasts);
        dials.push(s);
    }
    eprintln!("dials made at {dials:?}");
    // Intended back-off (dials 0, 30, 90, 210, 450, 750 s, give or take the
    // in-flight second): about 6 in 15 minutes.
    assert!(
        dials.len() <= 8,
        "back-off defeated: {} dials in 15 min: {dials:?}",
        dials.len()
    );
}

fn rng(seed0: u64) -> impl FnMut() -> u64 {
    let mut seed: u64 = 0x9e3779b97f4a7c15u64.wrapping_mul(seed0) | 1;
    move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    }
}

/// Seconds from the contact's arrival (60 s after the copies start) to
/// its first dial, within `horizon` s (horizon if never). `k` copies are
/// looked at each second; `first`: the copies are looked at before the
/// contact's, otherwise the contact's falls at random among the k+1.
async fn wait_for_genuine(k: usize, rotating: bool, first: bool, seed0: u64, horizon: u64) -> u64 {
    let dir = tempfile::tempdir().unwrap();
    let (dialer, contact) = pair(dir.path()).await;
    let rec = contact.ble_beacon(0x81);
    let genuine = contact.ble_beacon(0x81);
    let mut rnd = rng(seed0);
    let t0 = Instant::now();
    let arrive = 60u64;
    for s in 0..arrive + horizon {
        let now = t0 + Duration::from_secs(s);
        let pos = if first {
            k
        } else {
            (rnd() % (k as u64 + 1)) as usize
        };
        for j in 0..=k {
            let at = now + Duration::from_micros(j as u64);
            if j == pos {
                if s >= arrive && heard(&dialer, &genuine, "CONTACT:02", at).is_some() {
                    return s - arrive;
                }
            } else {
                let i = if j < pos { j } else { j - 1 };
                let a = if rotating {
                    format!("R{s}:{i}")
                } else {
                    format!("REPLAY:{i}")
                };
                let _ = heard(&dialer, &rec, &a, at);
            }
        }
    }
    horizon
}

/// With 8 addresses whose copies are looked at before the contact's own
/// beacon, the contact is still dialed within 5 minutes.
#[tokio::test(flavor = "multi_thread")]
async fn eight_copy_addresses_first_still_let_the_contact_through() {
    let w = wait_for_genuine(8, false, true, 1, 1800).await;
    assert!(
        w <= 300,
        "contact's own beacon held back {w} s (1800 = whole run)"
    );
}

/// The same with copies from a new address each second, and with the
/// contact's beacon looked at in random order among 16 copies.
#[tokio::test(flavor = "multi_thread")]
async fn rotating_or_many_copies_still_let_the_contact_through() {
    let w = wait_for_genuine(8, true, true, 2, 1800).await;
    assert!(w <= 300, "rotating copies held the contact back {w} s");
    let w = wait_for_genuine(16, false, false, 3, 1800).await;
    assert!(
        w <= 300,
        "16 copies in random order held the contact back {w} s"
    );
}

/// Real-time relay. The contact (Android) sends a new beacon from a new
/// address every 60 s. A relayer re-advertises each from a new address of
/// its own; with probability `p` the dialer looks at the relayed copy first
/// (it wins that nonce's first-heard), and then the contact's own beacon is
/// the copy. The relayer keeps playing the nonces it won (good ~10 min)
/// from their addresses, plus `k` copy addresses. `first`: the relayer's
/// adverts are looked at before the contact's each second. Returns the
/// contact's wait (horizon = never).
async fn relay_wait(p_percent: u64, k: usize, first: bool, seed0: u64, horizon: u64) -> u64 {
    let dir = tempfile::tempdir().unwrap();
    let (dialer, contact) = pair(dir.path()).await;
    let mut rnd = rng(seed0);
    let t0 = Instant::now();
    let arrive = 60u64;
    let mut won: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let mut cur_won = false;
    for s in 0..arrive + horizon {
        let now = t0 + Duration::from_secs(s);
        let m = s / 60;
        let mut fresh = false;
        if s % 60 == 0 {
            cur = contact.ble_beacon(0x81);
            cur_won = rnd() % 100 < p_percent;
            if cur_won {
                won.push((m, cur.clone()));
            }
            fresh = true;
        }
        won.retain(|(wm, _)| m - wm < 10);
        let mut looks: Vec<(String, Vec<u8>, bool)> = Vec::new();
        for (wm, b) in &won {
            looks.push((format!("RELAY:{wm}"), b.clone(), false));
        }
        for i in 0..k {
            looks.push((format!("COPY:{i}"), cur.clone(), false));
        }
        let contact_look = (format!("CONTACT:{m}"), cur.clone(), true);
        if first || (fresh && cur_won) {
            looks.push(contact_look);
        } else if fresh {
            looks.insert(0, contact_look);
        } else {
            let pos = (rnd() % (looks.len() as u64 + 1)) as usize;
            looks.insert(pos, contact_look);
        }
        for (j, (a, b, is_contact)) in looks.iter().enumerate() {
            let at = now + Duration::from_micros(j as u64);
            if heard(&dialer, b, a, at).is_some() && *is_contact && s >= arrive {
                return s - arrive;
            }
        }
    }
    horizon
}

/// The known limit of Appendix E, *Replays*: a relayer that wins every
/// nonce's first look holds the contact off for as long as it relays.
/// Only binding beacons to their sender's address would end it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known limit: a live relay (Appendix E, Replays)"]
async fn a_real_time_relay_holds_the_contact_off() {
    let w = relay_wait(100, 6, true, 1, 1800).await;
    assert!(
        w <= 300,
        "relay held the contact back {w} s (1800 = whole run)"
    );
}
