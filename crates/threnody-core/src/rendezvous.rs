//! Rendezvous records and hole-punching probes (Appendix N).
//!
//! Two mutually approved contacts find each other's current addresses in
//! the public Mainline DHT (BEP 44) without revealing who they are. Every
//! key comes from the pairwise discovery key `D` (see `discovery`):
//!
//! ```text
//! epoch      = unix_seconds / 3600
//! seed(X→Y)  = KDF("… rendezvous signing key", D, id_X, epoch)   -- X's records for Y
//! salt       = KDF("… rendezvous salt", D, id_X, epoch)[0..16]
//! enc_key    = KDF("… rendezvous encryption", D, id_X, epoch)
//! value      = nonce (24) || XChaCha20-Poly1305(enc_key, nonce, pad(Candidates), aad)
//! Candidates = { 0: [* [kind, addr bstr, port]], 1: issued_ms, 2: flags, ? 3: seeking_until_ms }
//! ```
//!
//! The DHT signing key is an Ed25519 key pair built from `seed`; the caller
//! does that with whichever Ed25519 implementation its DHT client uses.
//!
//! A probe is a 32-byte UDP datagram, `nonce (16) || tag (16)`, with the
//! QUIC fixed bit (0x40) and long-header bit (0x80) of the first byte
//! cleared, so a QUIC endpoint never takes it for a packet. Only the
//! contact holding `D` recognises it. A timed probe also binds
//! `unix_seconds / 300` into its tag, so a copy replayed later is ignored;
//! it is used with contacts whose `Hello` has `FEATURE_TIMED_PROBES`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use const_cbor::Decoder;

use crate::cbor::{self, finish, read_map, required};
use crate::crypto::kdf::derive;
use crate::crypto::random_bytes;
use crate::error::{Error, Result};
use crate::identity::PublicIdentity;

pub const EPOCH_SECS: u64 = 3600;
/// Most candidates one record carries.
pub const MAX_CANDIDATES: usize = 12;
/// Every record's plaintext is padded to this length, so its size doesn't
/// say how many candidates a node has.
pub const PADDED_LEN: usize = 384;
const NONCE_LEN: usize = 24;
/// Length of every record value: under BEP 44's 1,000-byte limit.
pub const RECORD_LEN: usize = NONCE_LEN + PADDED_LEN + 16;
pub const PROBE_LEN: usize = 32;
/// Timed probes are recognised in their epoch of this many seconds and the
/// two adjacent ones, as LAN beacons are.
pub const PROBE_EPOCH_SECS: u64 = 300;
/// Exporter context for a session's recovery slot: the DHT record either
/// side writes its new addresses to if the session is lost.
pub const RECOVERY_CONTEXT: &[u8] = b"rendezvous recovery slot";
/// Record flag: this node's NAT looks symmetric (a new outside port for
/// every destination).
pub const FLAG_SYMMETRIC: u64 = 1;

const SIGNING: &str = "threnody v1 2026-10-05 rendezvous signing key";
const SALT: &str = "threnody v1 2026-10-05 rendezvous salt";
const ENCRYPTION: &str = "threnody v1 2026-10-05 rendezvous encryption";
const PROBE: &str = "threnody v1 2026-10-05 hole punching probe";
const TIMED_PROBE: &str = "threnody v1 2026-11-05 timed hole punching probe";
const AAD: &[u8] = b"threnody rendezvous v1";

/// The DHT keys for the records `sender` publishes for one contact.
pub struct RecordKeys {
    /// Seed of the Ed25519 key pair the record is stored (and signed) under.
    pub signing_seed: [u8; 32],
    pub salt: [u8; 16],
    pub(crate) enc_key: [u8; 32],
}

impl Drop for RecordKeys {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.signing_seed.zeroize();
        self.enc_key.zeroize();
    }
}

/// The rendezvous epoch at `now_secs`.
pub fn epoch(now_secs: u64) -> u64 {
    now_secs / EPOCH_SECS
}

/// The BEP 44 sequence number for a value written at `now_secs` under a
/// key of epoch `key_epoch`: seconds since the start of the hour before
/// the key's, so a small number that still grows with every write under
/// that key (DHT nodes and readers keep the highest).
pub fn dht_seq(now_secs: u64, key_epoch: u64) -> i64 {
    let since = now_secs.saturating_sub(key_epoch.saturating_sub(1) * EPOCH_SECS);
    i64::try_from(since).unwrap_or(i64::MAX)
}

/// The BEP 44 sequence number for a value written at `now_secs` under a
/// key that doesn't change with the hour: seconds since 2026-01-01.
pub fn steady_dht_seq(now_secs: u64) -> i64 {
    const BASE_SECS: u64 = 1_767_225_600;
    i64::try_from(now_secs.saturating_sub(BASE_SECS)).unwrap_or(i64::MAX)
}

/// Keys for `sender`'s records in `epoch`, under discovery key `d`. Both
/// contacts can derive both directions.
pub fn record_keys(d: &[u8; 32], sender: &PublicIdentity, epoch: u64) -> RecordKeys {
    let parts: [&[u8]; 3] = [d, sender.as_bytes(), &epoch.to_le_bytes()];
    RecordKeys {
        signing_seed: derive(SIGNING, &parts),
        salt: derive(SALT, &parts),
        enc_key: derive(ENCRYPTION, &parts),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CandidateKind {
    /// Our address as seen from outside the NAT.
    Reflexive = 1,
    /// A LAN address, for two devices behind the same NAT.
    Local = 2,
    /// A global IPv6 address (no NAT, only a firewall).
    Ipv6 = 3,
}

impl CandidateKind {
    fn from_wire(v: u64) -> Option<Self> {
        match v {
            1 => Some(Self::Reflexive),
            2 => Some(Self::Local),
            3 => Some(Self::Ipv6),
            _ => None,
        }
    }

    /// Dialing order: IPv6, then local, then reflexive.
    pub fn rank(self) -> u8 {
        match self {
            Self::Ipv6 => 0,
            Self::Local => 1,
            Self::Reflexive => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Candidate {
    pub kind: CandidateKind,
    pub addr: SocketAddr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidates {
    pub list: Vec<Candidate>,
    pub issued_ms: u64,
    pub flags: u64,
    /// The sender wants to reach the reader until then.
    pub seeking_until_ms: Option<u64>,
    /// Volunteer relays the sender listens at (Appendix N, *Meeting
    /// points*): reachable there through any NAT. At most
    /// [`MAX_MEETINGS`]; older readers skip them.
    pub meetings: Vec<MeetingPoint>,
}

/// A volunteer relay that splices circuits naming `cookie` onto the link
/// the sender keeps with it (Appendix N, *Meeting points*). The cookie is
/// all it takes to reach the sender there, so it travels only inside
/// records, links and handles meant for whoever may reach it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeetingPoint {
    pub relay: crate::identity::Fingerprint,
    pub addr: SocketAddr,
    pub cookie: [u8; 16],
}

/// Most meeting points one record carries.
pub const MAX_MEETINGS: usize = 2;
/// Most candidates beside meeting points, so a record still fits.
pub const MAX_CANDIDATES_WITH_MEETINGS: usize = 8;

pub(crate) fn encode_meetings(
    e: &mut const_cbor::Encoder<'_>,
    list: &[MeetingPoint],
) -> core::result::Result<(), const_cbor::Error> {
    let list = &list[..list.len().min(MAX_MEETINGS)];
    e.array_len(list.len())?;
    for m in list {
        e.array_len(4)?.bytes(&m.relay.0)?;
        match m.addr.ip() {
            IpAddr::V4(a) => e.bytes(&a.octets())?,
            IpAddr::V6(a) => e.bytes(&a.octets())?,
        };
        e.u16(m.addr.port())?.bytes(&m.cookie)?;
    }
    Ok(())
}

pub(crate) fn decode_meetings(d: &mut Decoder<'_>) -> Result<Vec<MeetingPoint>> {
    let n = d.array_len()?;
    if n > MAX_MEETINGS {
        return Err(Error::Malformed("too many meeting points"));
    }
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        if d.array_len()? != 4 {
            return Err(Error::Malformed("meeting point"));
        }
        let relay = crate::identity::Fingerprint(
            <[u8; 20]>::try_from(d.bytes()?).map_err(|_| Error::Malformed("meeting relay"))?,
        );
        let ip = match d.bytes()? {
            b if b.len() == 4 => {
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(b).unwrap_or_default()))
            }
            b if b.len() == 16 => {
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(b).unwrap_or_default()))
            }
            _ => return Err(Error::Malformed("meeting address")),
        };
        let port = d.u16()?;
        let cookie =
            <[u8; 16]>::try_from(d.bytes()?).map_err(|_| Error::Malformed("meeting cookie"))?;
        v.push(MeetingPoint {
            relay,
            addr: SocketAddr::new(ip, port),
            cookie,
        });
    }
    Ok(v)
}

fn encode_list(
    e: &mut const_cbor::Encoder<'_>,
    list: &[Candidate],
) -> core::result::Result<(), const_cbor::Error> {
    let list = &list[..list.len().min(MAX_CANDIDATES)];
    e.array_len(list.len())?;
    for c in list {
        e.array_len(3)?.u8(c.kind as u8)?;
        match c.addr.ip() {
            IpAddr::V4(a) => e.bytes(&a.octets())?,
            IpAddr::V6(a) => e.bytes(&a.octets())?,
        };
        e.u16(c.addr.port())?;
    }
    Ok(())
}

fn decode_list(d: &mut Decoder<'_>) -> Result<Vec<Candidate>> {
    let n = d.array_len()?;
    if n > MAX_CANDIDATES {
        return Err(Error::Malformed("too many candidates"));
    }
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        if d.array_len()? != 3 {
            return Err(Error::Malformed("candidate"));
        }
        let kind = d.u64()?;
        let ip = match d.bytes()? {
            b if b.len() == 4 => {
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(b).unwrap_or_default()))
            }
            b if b.len() == 16 => {
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(b).unwrap_or_default()))
            }
            _ => return Err(Error::Malformed("candidate address")),
        };
        let port = d.u16()?;
        // Unknown kinds (a later relay kind, say) are skipped.
        if let Some(kind) = CandidateKind::from_wire(kind) {
            v.push(Candidate {
                kind,
                addr: SocketAddr::new(ip, port),
            });
        }
    }
    Ok(v)
}

/// What one side of a live session tells the other about its paths, so
/// that losing the session can be repaired at once (Appendix N, fast
/// recovery):
///
/// ```text
/// Paths = { 0: [* candidate], 1: [* candidate], 2: beat_ms uint, ? 3: cover_ms uint }
/// ```
///
/// `main` are our current addresses; `standby` the addresses of a second
/// network we keep a path open on (mobile data while on Wi-Fi), empty when
/// none is warm; `beat_ms` the longest gap between our frames, so the peer
/// knows when silence means we are gone; `cover_ms` our own cover-traffic
/// interval, absent with cover off: the peer needn't send us cover more
/// often, as each frame wakes a sleeping phone. Older versions skip it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Paths {
    pub main: Vec<Candidate>,
    pub standby: Vec<Candidate>,
    pub beat_ms: u64,
    pub cover_ms: Option<u64>,
}

impl Paths {
    pub fn encode(&self) -> Result<Vec<u8>> {
        cbor::to_vec(PADDED_LEN, |e| {
            e.map_len(3 + usize::from(self.cover_ms.is_some()))?;
            e.u8(0)?;
            encode_list(e, &self.main)?;
            e.u8(1)?;
            encode_list(e, &self.standby)?;
            e.u8(2)?.uint(self.beat_ms)?;
            if let Some(ms) = self.cover_ms {
                e.u8(3)?.uint(ms)?;
            }
            Ok(())
        })
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut dec = Decoder::new(b);
        let mut p = Paths::default();
        read_map(&mut dec, |key, d| {
            match key {
                0 => p.main = decode_list(d)?,
                1 => p.standby = decode_list(d)?,
                2 => p.beat_ms = d.u64()?,
                3 => p.cover_ms = Some(d.u64()?),
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&dec)?;
        Ok(p)
    }
}

impl Candidates {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let meet = !self.meetings.is_empty();
        let list = if meet {
            &self.list[..self.list.len().min(MAX_CANDIDATES_WITH_MEETINGS)]
        } else {
            &self.list[..]
        };
        cbor::to_vec(PADDED_LEN, |e| {
            e.map_len(3 + usize::from(self.seeking_until_ms.is_some()) + usize::from(meet))?;
            e.u8(0)?;
            encode_list(e, list)?;
            e.u8(1)?.uint(self.issued_ms)?;
            e.u8(2)?.uint(self.flags)?;
            if let Some(t) = self.seeking_until_ms {
                e.u8(3)?.uint(t)?;
            }
            if meet {
                e.u8(4)?;
                encode_meetings(e, &self.meetings)?;
            }
            Ok(())
        })
    }

    pub(crate) fn decode(b: &[u8]) -> Result<Self> {
        let mut dec = Decoder::new(b);
        let (mut list, mut issued, mut flags, mut seeking, mut meetings) =
            (None, None, 0, None, Vec::new());
        read_map(&mut dec, |key, d| {
            match key {
                0 => list = Some(decode_list(d)?),
                1 => issued = Some(d.u64()?),
                2 => flags = d.u64()?,
                3 => seeking = Some(d.u64()?),
                4 => meetings = decode_meetings(d)?,
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&dec)?;
        Ok(Self {
            list: required(list, "candidates")?,
            issued_ms: required(issued, "issued time")?,
            flags,
            seeking_until_ms: seeking,
            meetings,
        })
    }
}

/// Encrypts `c` into a record value of exactly [`RECORD_LEN`] bytes.
pub fn seal_record(keys: &RecordKeys, c: &Candidates) -> Result<Vec<u8>> {
    let mut pt = c.encode()?;
    if pt.len() >= PADDED_LEN {
        return Err(Error::Malformed("record too large"));
    }
    pt.push(0x80);
    pt.resize(PADDED_LEN, 0);
    let nonce: [u8; NONCE_LEN] = random_bytes();
    let ct = XChaCha20Poly1305::new((&keys.enc_key).into())
        .encrypt((&nonce).into(), Payload { msg: &pt, aad: AAD })
        .map_err(|_| Error::Malformed("record encryption"))?;
    let mut out = Vec::with_capacity(RECORD_LEN);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypts a record value sealed with [`seal_record`].
pub fn open_record(keys: &RecordKeys, value: &[u8]) -> Result<Candidates> {
    if value.len() != RECORD_LEN {
        return Err(Error::Malformed("record length"));
    }
    let (nonce, ct) = value.split_at(NONCE_LEN);
    let nonce: &[u8; NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| Error::Malformed("record nonce"))?;
    let pt = XChaCha20Poly1305::new((&keys.enc_key).into())
        .decrypt(nonce.into(), Payload { msg: ct, aad: AAD })
        .map_err(|_| Error::Malformed("record authentication"))?;
    let pt = crate::message::unpad(pt)?;
    Candidates::decode(&pt)
}

fn probe_tag(d: &[u8; 32], sender: &PublicIdentity, nonce: &[u8]) -> [u8; 16] {
    derive(PROBE, &[d, sender.as_bytes(), nonce])
}

fn timed_probe_tag(d: &[u8; 32], sender: &PublicIdentity, epoch: u64, nonce: &[u8]) -> [u8; 16] {
    derive(
        TIMED_PROBE,
        &[d, sender.as_bytes(), &epoch.to_le_bytes(), nonce],
    )
}

fn probe_nonce() -> [u8; 16] {
    let mut nonce: [u8; 16] = random_bytes();
    nonce[0] &= 0x3f;
    nonce
}

fn assemble_probe(nonce: &[u8; 16], tag: &[u8; 16]) -> [u8; PROBE_LEN] {
    let mut out = [0u8; PROBE_LEN];
    out[..16].copy_from_slice(nonce);
    out[16..].copy_from_slice(tag);
    out
}

/// A probe from `sender` that the holder of `d` recognises.
///
/// Nothing in it says when it was sent, so a copy works for as long as `d`
/// does: use [`timed_probe`] with contacts that understand it.
pub fn probe(d: &[u8; 32], sender: &PublicIdentity) -> [u8; PROBE_LEN] {
    let nonce = probe_nonce();
    assemble_probe(&nonce, &probe_tag(d, sender, &nonce))
}

/// A probe bound to the current [`PROBE_EPOCH_SECS`] epoch, so a captured
/// copy stops being recognised within minutes.
pub fn timed_probe(d: &[u8; 32], sender: &PublicIdentity, now_secs: u64) -> [u8; PROBE_LEN] {
    let nonce = probe_nonce();
    let epoch = now_secs / PROBE_EPOCH_SECS;
    assemble_probe(&nonce, &timed_probe_tag(d, sender, epoch, &nonce))
}

/// Whether a datagram could be a probe (rather than a QUIC packet).
pub fn looks_like_probe(data: &[u8]) -> bool {
    data.len() == PROBE_LEN && data[0] & 0xc0 == 0
}

/// The first candidate whose key recognises `data` as its probe.
pub fn recognise_probe<'a>(
    data: &[u8],
    candidates: impl IntoIterator<Item = (&'a PublicIdentity, &'a [u8; 32])>,
) -> Option<PublicIdentity> {
    if !looks_like_probe(data) {
        return None;
    }
    let (nonce, tag) = data.split_at(16);
    candidates.into_iter().find_map(|(peer, d)| {
        let want = probe_tag(d, peer, nonce);
        // The sender of a probe picks its nonce: compared in constant time.
        crate::crypto::ct_eq(&want, tag).then_some(*peer)
    })
}

/// The first candidate whose key recognises `data` as its [`timed_probe`]
/// from the current or an adjacent epoch.
pub fn recognise_timed_probe<'a>(
    data: &[u8],
    now_secs: u64,
    candidates: impl IntoIterator<Item = (&'a PublicIdentity, &'a [u8; 32])>,
) -> Option<PublicIdentity> {
    if !looks_like_probe(data) {
        return None;
    }
    let (nonce, tag) = data.split_at(16);
    let epoch = now_secs / PROBE_EPOCH_SECS;
    candidates.into_iter().find_map(|(peer, d)| {
        [epoch.saturating_sub(1), epoch, epoch + 1]
            .into_iter()
            .any(|e| crate::crypto::ct_eq(&timed_probe_tag(d, peer, e, nonce), tag))
            .then_some(*peer)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dht_sequence_numbers_are_small_and_grow() {
        let ep = epoch(1_800_000_000);
        let start = ep * EPOCH_SECS;
        // Under this hour's key, through the hour.
        assert_eq!(dht_seq(start, ep), 3600);
        assert!(dht_seq(start + 1, ep) > dht_seq(start, ep));
        assert_eq!(dht_seq(start + 3599, ep), 7199);
        // Written ahead under next hour's key, still positive and growing.
        assert_eq!(dht_seq(start + 10, ep + 1), 10);
        assert!(dht_seq(start + 11, ep + 1) > dht_seq(start + 10, ep + 1));
        assert!(steady_dht_seq(1_800_000_000) < 100_000_000);
        assert!(steady_dht_seq(1_800_000_001) > steady_dht_seq(1_800_000_000));
    }
    use crate::Identity;

    fn sample() -> Candidates {
        Candidates {
            list: vec![
                Candidate {
                    kind: CandidateKind::Reflexive,
                    addr: "203.0.113.7:41000".parse().unwrap(),
                },
                Candidate {
                    kind: CandidateKind::Ipv6,
                    addr: "[2001:db8::1]:7450".parse().unwrap(),
                },
            ],
            issued_ms: 1_700_000_000_000,
            flags: FLAG_SYMMETRIC,
            seeking_until_ms: Some(1_700_000_120_000),
            meetings: Vec::new(),
        }
    }

    #[test]
    fn both_sides_derive_the_same_keys_per_direction_and_epoch() {
        let (a, b) = (Identity::generate().public(), Identity::generate().public());
        let d = [7u8; 32];
        let ka = record_keys(&d, &a, 5);
        assert_eq!(ka.signing_seed, record_keys(&d, &a, 5).signing_seed);
        assert_ne!(ka.signing_seed, record_keys(&d, &b, 5).signing_seed);
        assert_ne!(ka.signing_seed, record_keys(&d, &a, 6).signing_seed);
        assert_ne!(ka.salt, record_keys(&[8; 32], &a, 5).salt);
    }

    #[test]
    fn records_round_trip_and_have_one_length() {
        let a = Identity::generate().public();
        let keys = record_keys(&[1; 32], &a, 9);
        let c = sample();
        let v = seal_record(&keys, &c).unwrap();
        assert_eq!(v.len(), RECORD_LEN);
        assert_eq!(open_record(&keys, &v).unwrap(), c);
        let empty = Candidates {
            list: vec![],
            issued_ms: 1,
            flags: 0,
            seeking_until_ms: None,
            meetings: Vec::new(),
        };
        assert_eq!(seal_record(&keys, &empty).unwrap().len(), RECORD_LEN);
        let full = Candidates {
            list: vec![c.list[1]; MAX_CANDIDATES],
            ..c
        };
        assert_eq!(seal_record(&keys, &full).unwrap().len(), RECORD_LEN);
    }

    #[test]
    fn paths_round_trip() {
        let p = Paths {
            main: sample().list,
            standby: vec![sample().list[0]],
            beat_ms: 10_000,
            cover_ms: Some(30_000),
        };
        assert_eq!(Paths::decode(&p.encode().unwrap()).unwrap(), p);
        assert_eq!(
            Paths::decode(&Paths::default().encode().unwrap()).unwrap(),
            Paths::default()
        );
    }

    #[test]
    fn records_need_the_right_keys_and_resist_tampering() {
        let a = Identity::generate().public();
        let keys = record_keys(&[1; 32], &a, 9);
        let mut v = seal_record(&keys, &sample()).unwrap();
        assert!(open_record(&record_keys(&[2; 32], &a, 9), &v).is_err());
        assert!(open_record(&record_keys(&[1; 32], &a, 10), &v).is_err());
        v[40] ^= 1;
        assert!(open_record(&keys, &v).is_err());
    }

    #[test]
    fn probes_are_recognised_only_with_the_key_and_never_look_like_quic() {
        let (a, b) = (Identity::generate().public(), Identity::generate().public());
        let d = [3u8; 32];
        for _ in 0..64 {
            let p = probe(&d, &a);
            assert!(looks_like_probe(&p));
            assert_eq!(p[0] & 0x40, 0, "QUIC fixed bit clear");
            assert_eq!(recognise_probe(&p, [(&b, &d), (&a, &d)]), Some(a));
            assert_eq!(recognise_probe(&p, [(&a, &[4; 32])]), None);
            assert_eq!(recognise_probe(&p, [(&b, &d)]), None);
        }
    }

    #[test]
    fn timed_probes_go_stale() {
        let (a, b) = (Identity::generate().public(), Identity::generate().public());
        let d = [3u8; 32];
        let now = 1_791_000_000;
        let p = timed_probe(&d, &a, now);
        assert!(looks_like_probe(&p));
        assert_eq!(
            recognise_timed_probe(&p, now, [(&b, &d), (&a, &d)]),
            Some(a)
        );
        // Clocks a few minutes apart still agree.
        assert_eq!(
            recognise_timed_probe(&p, now + PROBE_EPOCH_SECS, [(&a, &d)]),
            Some(a)
        );
        assert_eq!(
            recognise_timed_probe(&p, now - PROBE_EPOCH_SECS, [(&a, &d)]),
            Some(a)
        );
        // A capture replayed later is not recognised.
        let later = now + 3 * PROBE_EPOCH_SECS;
        assert_eq!(recognise_timed_probe(&p, later, [(&a, &d)]), None);
        // The two kinds never stand in for each other.
        assert_eq!(recognise_probe(&p, [(&a, &d)]), None);
        assert_eq!(recognise_timed_probe(&probe(&d, &a), now, [(&a, &d)]), None);
    }
}
