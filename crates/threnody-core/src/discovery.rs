//! Private local discovery beacons (spec §7.1, §10).
//!
//! A beacon tells mutually approved peers on the same network where to
//! reach us, and tells nobody else anything linkable:
//!
//! ```text
//! beacon = nonce (16) || port (u16 BE) || tag_1 || ... || tag_k     k = multiple of 8
//! tag_i  = BLAKE3-keyed(D_i, label || sender_id || epoch (u64 LE) || nonce || port)[0..16]
//! epoch  = unix_seconds / 300
//! ```
//!
//! `D_i` is the discovery key the sender shares with approved peer `i`,
//! exported from their latest session (`DISCOVERY_CONTEXT`). Unused tag
//! slots are random. Receivers try each approved contact for the current
//! and adjacent epochs. Binding `sender_id` stops a node from matching its
//! own beacons; dialing pins the fingerprint, so a replayed beacon can at
//! worst trigger a failed connection.

use getrandom::SysRng;
use rand_core::{Rng as RandRng, UnwrapErr};

use crate::identity::PublicIdentity;

/// Exporter context for the pairwise discovery key.
pub const DISCOVERY_CONTEXT: &[u8] = b"lan discovery key";
pub const EPOCH_SECS: u64 = 300;
const NONCE_LEN: usize = 16;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = NONCE_LEN + 2;
const TAG_LABEL: &[u8] = b"threnody v1 2026-10-03 discovery beacon";
/// Tag slots come in blocks of this many, hiding the exact peer count.
pub const TAG_BLOCK: usize = 8;
/// Upper bound on tags per beacon (keeps datagrams under ~1.1 KB).
pub const MAX_TAGS: usize = 64;
/// Tags per Bluetooth LE beacon: one block, so the beacon (146 bytes) fits
/// a single extended advertising PDU. With more approved peers, each beacon
/// carries a fresh random subset of them.
pub const BLE_TAGS: usize = TAG_BLOCK;

fn tag(
    key: &[u8; 32],
    sender: &PublicIdentity,
    epoch: u64,
    nonce: &[u8],
    port: u16,
) -> [u8; TAG_LEN] {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(TAG_LABEL);
    h.update(sender.as_bytes());
    h.update(&epoch.to_le_bytes());
    h.update(nonce);
    h.update(&port.to_be_bytes());
    let mut out = [0u8; TAG_LEN];
    out.copy_from_slice(&h.finalize().as_bytes()[..TAG_LEN]);
    out
}

/// Builds a beacon for `keys` (one discovery key per approved peer; at most
/// [`MAX_TAGS`] are used).
pub fn beacon(me: &PublicIdentity, keys: &[[u8; 32]], port: u16, now_secs: u64) -> Vec<u8> {
    beacon_with(me, keys, port, now_secs, MAX_TAGS)
}

/// Builds a beacon with at most `max_tags` tags. If there are more keys
/// than that, a random subset is used, so over successive beacons every
/// peer is eventually included.
pub fn beacon_with(
    me: &PublicIdentity,
    keys: &[[u8; 32]],
    port: u16,
    now_secs: u64,
    max_tags: usize,
) -> Vec<u8> {
    let mut nonce = [0u8; NONCE_LEN];
    UnwrapErr(SysRng).fill_bytes(&mut nonce);
    let max_tags = max_tags.clamp(1, MAX_TAGS);
    let mut keys: Vec<&[u8; 32]> = keys.iter().collect();
    if keys.len() > max_tags {
        shuffle(&mut keys);
        keys.truncate(max_tags);
    }
    let slots = keys.len().div_ceil(TAG_BLOCK).max(1) * TAG_BLOCK;
    let epoch = now_secs / EPOCH_SECS;
    let mut out = Vec::with_capacity(HEADER_LEN + slots * TAG_LEN);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&port.to_be_bytes());
    let mut tags: Vec<[u8; TAG_LEN]> = keys
        .iter()
        .map(|k| tag(k, me, epoch, &nonce, port))
        .collect();
    while tags.len() < slots {
        let mut r = [0u8; TAG_LEN];
        UnwrapErr(SysRng).fill_bytes(&mut r);
        tags.push(r);
    }
    // Shuffle so slot position does not reveal contact-book order.
    shuffle(&mut tags);
    for t in tags {
        out.extend_from_slice(&t);
    }
    out
}

fn shuffle<T>(v: &mut [T]) {
    for i in (1..v.len()).rev() {
        let j = (UnwrapErr(SysRng).next_u32() as usize) % (i + 1);
        v.swap(i, j);
    }
}

/// The port (or Bluetooth PSM) a beacon advertises, readable by anyone.
pub fn beacon_port(data: &[u8]) -> Option<u16> {
    let p = data.get(NONCE_LEN..HEADER_LEN)?;
    Some(u16::from_be_bytes([p[0], p[1]]))
}

/// Whether `data` has a beacon's shape: a header and a whole number of
/// tags, no more than a beacon carries. Cheap; check it before gathering
/// keys to [`recognise`] with.
pub fn looks_like_beacon(data: &[u8]) -> bool {
    data.len() >= HEADER_LEN + TAG_LEN
        && (data.len() - HEADER_LEN).is_multiple_of(TAG_LEN)
        && (data.len() - HEADER_LEN) / TAG_LEN <= MAX_TAGS.div_ceil(TAG_BLOCK) * TAG_BLOCK
}

/// Returns every candidate `(peer, port)` whose tag appears in `data`.
pub fn recognise<'a>(
    data: &[u8],
    candidates: impl IntoIterator<Item = (&'a PublicIdentity, &'a [u8; 32])>,
    now_secs: u64,
) -> Vec<(PublicIdentity, u16)> {
    if !looks_like_beacon(data) {
        return Vec::new();
    }
    let (nonce, rest) = data.split_at(NONCE_LEN);
    let (port, tags) = rest.split_at(2);
    let port = u16::from_be_bytes([port[0], port[1]]);
    let epoch = now_secs / EPOCH_SECS;
    let mut found = Vec::new();
    for (peer, key) in candidates {
        let hit = [epoch.saturating_sub(1), epoch, epoch + 1]
            .iter()
            .any(|&e| {
                let want = tag(key, peer, e, nonce, port);
                tags.as_chunks::<TAG_LEN>().0.contains(&want)
            });
        // A peer may be listed once per key it is known by.
        if hit && !found.iter().any(|(p, _)| p == peer) {
            found.push((*peer, port));
        }
    }
    found
}

/// The newest epoch (of those [`recognise`] accepts at `now_secs`) for
/// which `data` carries `peer`'s tag under `key`, if any.
pub fn beacon_epoch(
    data: &[u8],
    peer: &PublicIdentity,
    key: &[u8; 32],
    now_secs: u64,
) -> Option<u64> {
    if !looks_like_beacon(data) {
        return None;
    }
    let (nonce, rest) = data.split_at(NONCE_LEN);
    let (port, tags) = rest.split_at(2);
    let port = u16::from_be_bytes([port[0], port[1]]);
    let epoch = now_secs / EPOCH_SECS;
    [epoch + 1, epoch, epoch.saturating_sub(1)]
        .into_iter()
        .find(|&e| {
            tags.as_chunks::<TAG_LEN>()
                .0
                .contains(&tag(key, peer, e, nonce, port))
        })
}

/// The nonce of a beacon (its first 16 bytes).
pub fn beacon_nonce(data: &[u8]) -> Option<[u8; NONCE_LEN]> {
    data.get(..NONCE_LEN)?.try_into().ok()
}

// ----- Admission on radio links -----
//
// On a radio link the responder answers only an initiator that shows it is
// a mutually approved contact, before anything reveals who the responder
// is. The initiator's first frame is an admission frame:
//
// admission = "thnadmt1" || tag
// tag       = BLAKE3-keyed(D, label || responder_id || nonce || BLAKE3(hs1))[0..16]
//
// `D` is the discovery key the two share, `nonce` that of a beacon the
// responder sent lately (the one the initiator heard) and `hs1` the
// handshake message that follows, which carries the initiator's ephemeral
// keys. A tag is only good with that HS1, whose reply only the holder of
// those ephemeral keys can read.

const ADMIT_LABEL: &[u8] = b"threnody v1 2026-12-12 radio admission";
const ADMIT_MAGIC: &[u8; 8] = b"thnadmt1";
/// Length of an admission frame.
pub const ADMIT_LEN: usize = ADMIT_MAGIC.len() + TAG_LEN;

/// `hs1_hash` is BLAKE3(HS1), hashed once for every key tried.
fn admit_tag(
    key: &[u8; 32],
    responder: &PublicIdentity,
    nonce: &[u8; NONCE_LEN],
    hs1_hash: &blake3::Hash,
) -> [u8; TAG_LEN] {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(ADMIT_LABEL);
    h.update(responder.as_bytes());
    h.update(nonce);
    h.update(hs1_hash.as_bytes());
    let mut out = [0u8; TAG_LEN];
    out.copy_from_slice(&h.finalize().as_bytes()[..TAG_LEN]);
    out
}

/// The admission frame an initiator sends ahead of `hs1` to `responder`,
/// whose beacon with `nonce` it recognised under the shared key `key`.
pub fn admission(
    key: &[u8; 32],
    responder: &PublicIdentity,
    nonce: &[u8; NONCE_LEN],
    hs1: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(ADMIT_LEN);
    out.extend_from_slice(ADMIT_MAGIC);
    out.extend_from_slice(&admit_tag(key, responder, nonce, &blake3::hash(hs1)));
    out
}

/// Whether `frame` is an admission frame (an HS1 is far longer).
pub fn is_admission(frame: &[u8]) -> bool {
    frame.len() == ADMIT_LEN && frame.starts_with(ADMIT_MAGIC)
}

/// Checks an admission frame for `hs1` sent to `responder` (us) against
/// the nonces of our recent beacons and our contacts' shared keys. Returns
/// the contact it shows the initiator to be.
pub fn admitted<'a>(
    frame: &[u8],
    hs1: &[u8],
    responder: &PublicIdentity,
    nonces: &[[u8; NONCE_LEN]],
    candidates: impl IntoIterator<Item = (&'a PublicIdentity, &'a [u8; 32])>,
) -> Option<PublicIdentity> {
    if !is_admission(frame) {
        return None;
    }
    let got = &frame[ADMIT_MAGIC.len()..];
    let hs1_hash = blake3::hash(hs1);
    let mut found = None;
    // Every candidate is tried, so the time taken doesn't show which matched.
    for (peer, key) in candidates {
        for nonce in nonces {
            let want = admit_tag(key, responder, nonce, &hs1_hash);
            let diff = want.iter().zip(got).fold(0u8, |d, (a, b)| d | (a ^ b));
            if diff == 0 && found.is_none() {
                found = Some(*peer);
            }
        }
    }
    found
}

// ----- Admission on the listener, from local addresses -----
//
// The same frame, for connections to the ordinary (TCP and QUIC) listener
// from a private, link-local or unique-local address, bound to a time
// epoch rather than a beacon nonce, so any dial to a contact's local
// address can carry one (after a beacon, a DHT record or a hole punch):
//
// tag = BLAKE3-keyed(D, lan label || responder_id || epoch (u64 LE) || BLAKE3(hs1))[0..16]
//
// with `epoch` = unix seconds / [`EPOCH_SECS`]; the responder takes the
// current epoch and the one before.

const LAN_ADMIT_LABEL: &[u8] = b"threnody v1 2026-12-12 lan admission";

fn lan_admit_tag(
    key: &[u8; 32],
    responder: &PublicIdentity,
    epoch: u64,
    hs1_hash: &blake3::Hash,
) -> [u8; TAG_LEN] {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(LAN_ADMIT_LABEL);
    h.update(responder.as_bytes());
    h.update(&epoch.to_le_bytes());
    h.update(hs1_hash.as_bytes());
    let mut out = [0u8; TAG_LEN];
    out.copy_from_slice(&h.finalize().as_bytes()[..TAG_LEN]);
    out
}

/// The admission frame an initiator sends ahead of `hs1` when it dials
/// `responder`, a contact sharing `key`, at a local address at `now_secs`.
pub fn lan_admission(
    key: &[u8; 32],
    responder: &PublicIdentity,
    now_secs: u64,
    hs1: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(ADMIT_LEN);
    out.extend_from_slice(ADMIT_MAGIC);
    out.extend_from_slice(&lan_admit_tag(
        key,
        responder,
        now_secs / EPOCH_SECS,
        &blake3::hash(hs1),
    ));
    out
}

/// Checks a listener admission frame for `hs1` sent to `responder` (us)
/// at `now_secs` (this epoch or the one before) against our contacts'
/// shared keys. Returns the contact it shows the initiator to be.
pub fn lan_admitted<'a>(
    frame: &[u8],
    hs1: &[u8],
    responder: &PublicIdentity,
    now_secs: u64,
    candidates: impl IntoIterator<Item = (&'a PublicIdentity, &'a [u8; 32])>,
) -> Option<PublicIdentity> {
    if !is_admission(frame) {
        return None;
    }
    let got = &frame[ADMIT_MAGIC.len()..];
    let epoch = now_secs / EPOCH_SECS;
    let hs1_hash = blake3::hash(hs1);
    let mut found = None;
    for (peer, key) in candidates {
        for e in [epoch, epoch.saturating_sub(1)] {
            let want = lan_admit_tag(key, responder, e, &hs1_hash);
            let diff = want.iter().zip(got).fold(0u8, |d, (a, b)| d | (a ^ b));
            if diff == 0 && found.is_none() {
                found = Some(*peer);
            }
        }
    }
    found
}

/// Whether connections from `ip` count as local for admission: private
/// IPv4 (RFC 1918), IPv4 link-local, IPv6 link-local and unique-local
/// addresses. Shared address space (100.64.0.0/10), loopback and the rest
/// count as public.
pub fn is_local_address(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments()[0];
            (s & 0xffc0) == 0xfe80 || (s & 0xfe00) == 0xfc00
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    #[test]
    fn lan_admission_needs_the_key_a_recent_epoch_and_the_same_hs1() {
        let (alice, bob) = (Identity::generate().public(), Identity::generate().public());
        let k = [3u8; 32];
        let now = 1_791_000_000;
        let hs1 = vec![9u8; 1300];
        let frame = lan_admission(&k, &alice, now, &hs1);
        assert!(is_admission(&frame));
        let c = [(&bob, &k)];
        assert_eq!(lan_admitted(&frame, &hs1, &alice, now, c), Some(bob));
        assert_eq!(
            lan_admitted(&frame, &hs1, &alice, now + EPOCH_SECS, c),
            Some(bob)
        );
        assert_eq!(
            lan_admitted(&frame, &hs1, &alice, now + 2 * EPOCH_SECS, c),
            None
        );
        assert_eq!(lan_admitted(&frame, &[1u8; 1300], &alice, now, c), None);
        assert_eq!(lan_admitted(&frame, &hs1, &bob, now, c), None);
        assert_eq!(
            lan_admitted(&frame, &hs1, &alice, now, [(&bob, &[4u8; 32])]),
            None
        );
        // A Bluetooth admission frame isn't one for the listener.
        let b = beacon(&alice, &[k], 0x81, now);
        let radio = admission(&k, &alice, &beacon_nonce(&b).unwrap(), &hs1);
        assert_eq!(lan_admitted(&radio, &hs1, &alice, now, c), None);
    }

    #[test]
    fn local_addresses() {
        let local = [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.49.1",
            "169.254.3.4",
            "fe80::1",
            "fd12::1",
            "fc00::1",
            "::ffff:192.168.1.2",
        ];
        let public = [
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "8.8.8.8",
            "172.32.0.1",
            "::1",
            "2001:db8::1",
            "fec0::1",
        ];
        for a in local {
            assert!(is_local_address(a.parse().unwrap()), "{a}");
        }
        for a in public {
            assert!(!is_local_address(a.parse().unwrap()), "{a}");
        }
    }

    #[test]
    fn admission_needs_the_shared_key_the_nonce_and_the_same_hs1() {
        let (alice, bob, carol) = (
            Identity::generate().public(),
            Identity::generate().public(),
            Identity::generate().public(),
        );
        let (k_ab, k_ac) = ([1u8; 32], [2u8; 32]);
        let b = beacon(&alice, &[k_ab], 0x0081, 1_791_000_000);
        let nonce = beacon_nonce(&b).unwrap();
        let hs1 = vec![7u8; 1300];
        let frame = admission(&k_ab, &alice, &nonce, &hs1);
        assert!(is_admission(&frame));
        assert!(!is_admission(&hs1));
        let contacts = [(&bob, &k_ab), (&carol, &k_ac)];
        assert_eq!(
            admitted(&frame, &hs1, &alice, &[[0; 16], nonce], contacts),
            Some(bob)
        );
        // Another nonce, another HS1, another responder or no shared key.
        assert_eq!(admitted(&frame, &hs1, &alice, &[[0; 16]], contacts), None);
        assert_eq!(
            admitted(&frame, &[8u8; 1300], &alice, &[nonce], contacts),
            None
        );
        assert_eq!(admitted(&frame, &hs1, &carol, &[nonce], contacts), None);
        assert_eq!(
            admitted(&frame, &hs1, &alice, &[nonce], [(&carol, &k_ac)]),
            None
        );
        let mut bad = frame.clone();
        bad[ADMIT_LEN - 1] ^= 1;
        assert_eq!(admitted(&bad, &hs1, &alice, &[nonce], contacts), None);
    }

    #[test]
    fn approved_peers_recognise_and_others_do_not() {
        let alice = Identity::generate().public();
        let bob = Identity::generate().public();
        let carol = Identity::generate().public();
        let (k_ab, k_ac) = ([1u8; 32], [2u8; 32]);
        let now = 1_791_000_000;
        let b = beacon(&alice, &[k_ab, k_ac], 7450, now);
        assert_eq!(b.len(), HEADER_LEN + TAG_BLOCK * TAG_LEN);

        // Bob knows alice with k_ab.
        assert_eq!(recognise(&b, [(&alice, &k_ab)], now), vec![(alice, 7450)]);
        // Adjacent epoch still matches; far epochs do not.
        assert_eq!(recognise(&b, [(&alice, &k_ab)], now + EPOCH_SECS).len(), 1);
        assert!(recognise(&b, [(&alice, &k_ab)], now + 3 * EPOCH_SECS).is_empty());
        // A stranger's key, or the wrong sender identity, finds nothing.
        assert!(recognise(&b, [(&alice, &[9u8; 32])], now).is_empty());
        assert!(recognise(&b, [(&bob, &k_ab)], now).is_empty());
        // Alice does not recognise her own beacon as coming from bob/carol.
        assert!(recognise(&b, [(&bob, &k_ab), (&carol, &k_ac)], now).is_empty());
        // Its shape is told apart from junk before any key is tried.
        assert!(looks_like_beacon(&b));
        assert!(!looks_like_beacon(&b[..b.len() - 1]));
        assert!(!looks_like_beacon(&b[..HEADER_LEN]));
        assert!(!looks_like_beacon(&[0; 4096]));
    }

    #[test]
    fn ble_beacons_rotate_through_peers() {
        let alice = Identity::generate().public();
        let keys: Vec<[u8; 32]> = (0..20u8).map(|i| [i; 32]).collect();
        let now = 1_791_000_000;
        let mut seen = [false; 20];
        for _ in 0..64 {
            let b = beacon_with(&alice, &keys, 128, now, BLE_TAGS);
            assert_eq!(b.len(), HEADER_LEN + BLE_TAGS * TAG_LEN);
            let hits: Vec<usize> = (0..20)
                .filter(|&i| !recognise(&b, [(&alice, &keys[i])], now).is_empty())
                .collect();
            assert_eq!(hits.len(), BLE_TAGS);
            for i in hits {
                seen[i] = true;
            }
        }
        assert!(seen.iter().all(|&s| s), "every peer gets a turn");
    }

    #[test]
    fn beacons_are_unlinkable_and_reject_garbage() {
        let alice = Identity::generate().public();
        let b1 = beacon(&alice, &[[1u8; 32]], 7450, 0);
        let b2 = beacon(&alice, &[[1u8; 32]], 7450, 0);
        assert_ne!(b1[..NONCE_LEN], b2[..NONCE_LEN]);
        assert!(
            !b1[HEADER_LEN..]
                .chunks(TAG_LEN)
                .any(|t| b2[HEADER_LEN..].chunks(TAG_LEN).any(|u| u == t))
        );
        assert_eq!(
            beacon(&alice, &[], 1, 0).len(),
            HEADER_LEN + TAG_BLOCK * TAG_LEN
        );
        assert_eq!(beacon_port(&b1), Some(7450));
        assert_eq!(beacon_port(&[0u8; 17]), None);
        for bad in [&[][..], &[0u8; 20][..], &b1[..b1.len() - 1]] {
            assert!(recognise(bad, [(&alice, &[1u8; 32])], 0).is_empty());
        }
    }
}
