//! Waking devices that sleep (`docs/appendix-r-push.md`).
//!
//! A device that turns off its always-on connection hands its mutually
//! approved contacts a UnifiedPush (Web Push) endpoint in `AppMessage::Push`.
//! A contact that then holds something for it (a sealed message in its
//! mailbox, or a message of its own waiting for a session) POSTs an empty
//! wake-up to that endpoint: a fixed-size random body, encrypted to the
//! device (RFC 8291) when it gave keys. The device wakes, connects, takes
//! what is waiting, and sleeps again.
//!
//! Wake-ups are paced per device (jitter, at most one a minute and
//! [`MAX_PER_HOUR`] an hour, bursts coalesced), and padded with cover
//! wake-ups at random times, at the rate the device asked for.
//!
//! Two settings serve a household that runs its own mailbox and push
//! server at home. The mailbox's operator can allow that push server
//! although it isn't on a public host ([`Node::set_push_allowlist`]), and
//! a phone can give its endpoint only to mailboxes it chooses instead of
//! to every mutually approved contact ([`Node::set_push_recipients`]).

use std::collections::HashMap;
use std::time::Duration;

use const_cbor::Decoder;
use threnody_core::cbor::{self, finish, fixed_bytes, read_map};
use threnody_core::message::{FEATURE_PUSH, FEATURE_PUSH_ANSWER};
use threnody_core::push::{
    AllowedPush, MAX_KEEP_MS, PushAnswer, PushAnswerStatus, PushReg, PushTarget, WebPushKeys,
    admitted, endpoint_id, public_ip, valid_url_allowing,
};
use threnody_core::{AppMessage, PublicIdentity, now_ms};

use crate::error::{NetError, Result};
use crate::node::{Event, Node, lock};

/// At least this long between two wake-ups of one device.
pub const MIN_GAP_MS: u64 = 60_000;
/// At most this many wake-ups (cover included) of one device an hour.
pub const MAX_PER_HOUR: u32 = 20;
/// A wake-up waits a random time up to this long, so its timing says less
/// about the message that caused it, and messages close together share it.
pub const MAX_JITTER_MS: u64 = 20_000;
/// The shortest such wait.
pub const MIN_JITTER_MS: u64 = 2_000;
/// After the push server says "too many" or fails, wait this long.
pub const BACKOFF_MS: u64 = 10 * 60_000;
/// Cover wake-ups a device asks for unless it says otherwise.
pub const DEFAULT_DUMMIES_PER_DAY: u8 = 4;
/// Size of the random wake-up content, before encryption.
pub const WAKE_CONTENT: usize = 32;
/// How long the push server may keep a wake-up for an unreachable device.
const TTL_S: u32 = 24 * 60 * 60;
/// The aes128gcm record size we declare.
const RECORD_SIZE: u32 = 4096;
const HOUR_MS: u64 = 60 * 60_000;
const DAY_MS: u64 = 24 * HOUR_MS;
const UPKEEP: Duration = Duration::from_secs(15);
/// Rings (prompt wake-ups for calls) from one caller to one device: at
/// least this long apart, at most [`RINGS_PER_CALLER`] in
/// [`RING_WINDOW_MS`], and at most [`RINGS_PER_CALLER_HOUR`] an hour. All
/// rings also count in [`MAX_PER_HOUR`], and together take at most
/// [`MAX_RINGS_PER_HOUR`] of it, so one caller can't use up the wake-ups
/// that messages need.
pub const RING_GAP_MS: u64 = 20_000;
pub const RINGS_PER_CALLER: usize = 6;
pub const RING_WINDOW_MS: u64 = 10 * 60_000;
pub const RINGS_PER_CALLER_HOUR: usize = 8;
pub const MAX_RINGS_PER_HOUR: u32 = 12;
const STATE: &str = "push";
const STATE_VERSION: u64 = 1;

/// One device's wake-up budget.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Pace {
    last_ms: Option<u64>,
    /// The wake-ups counted over the last hour, a rolling hour, so no
    /// hour ever holds more than [`MAX_PER_HOUR`] of them (N-4): when each
    /// was counted, and whether it was a ring ([`MAX_RINGS_PER_HOUR`]).
    /// At most [`MAX_PER_HOUR`] entries.
    recent: Vec<(u64, bool)>,
    /// A wake-up is already on its way: later reasons share it.
    scheduled: bool,
    backoff_until: u64,
}

impl Pace {
    /// When to send a wake-up asked for at `now` (with `jitter` added), or
    /// `None` if one already is scheduled or the budget is spent.
    pub(crate) fn plan(&mut self, now: u64, jitter: u64) -> Option<u64> {
        if self.scheduled || now < self.backoff_until {
            return None;
        }
        self.new_window(now);
        if self.in_window() >= MAX_PER_HOUR {
            return None;
        }
        self.recent.push((now, false));
        self.scheduled = true;
        let earliest = self.last_ms.map_or(now, |l| now.max(l + MIN_GAP_MS));
        Some(earliest + jitter)
    }

    /// The wake-up planned last went (or was dropped) at `now`.
    pub(crate) fn fired(&mut self, now: u64, sent: bool) {
        self.scheduled = false;
        if sent {
            self.last_ms = Some(now);
        }
    }

    fn back_off(&mut self, now: u64) {
        self.backoff_until = now + BACKOFF_MS;
    }

    /// Forgets the wake-ups counted an hour or more before `now`.
    fn new_window(&mut self, now: u64) {
        self.recent
            .retain(|&(t, _)| now.saturating_sub(t) < HOUR_MS);
    }

    /// Wake-ups counted in the last hour.
    fn in_window(&self) -> u32 {
        u32::try_from(self.recent.len()).unwrap_or(u32::MAX)
    }

    /// Of those, rings.
    fn rings_in_window(&self) -> u32 {
        u32::try_from(self.recent.iter().filter(|&&(_, ring)| ring).count()).unwrap_or(u32::MAX)
    }

    /// Whether a ring may go at `now`: at once, without jitter or the gap
    /// after the last wake-up, but counted in the hourly cap like any
    /// wake-up, so rings can't wake a device more often than messages can;
    /// and rings take at most [`MAX_RINGS_PER_HOUR`] of it, leaving the
    /// rest for messages.
    pub(crate) fn ring(&mut self, now: u64) -> bool {
        if now < self.backoff_until {
            return false;
        }
        self.new_window(now);
        if self.in_window() >= MAX_PER_HOUR || self.rings_in_window() >= MAX_RINGS_PER_HOUR {
            return false;
        }
        self.recent.push((now, true));
        true
    }

    /// A ring went (or failed) at `now`. A wake-up planned meanwhile still
    /// goes, after the usual gap.
    pub(crate) fn rang(&mut self, now: u64, sent: bool) {
        if sent {
            self.last_ms = Some(now);
        }
    }
}

/// A contact's endpoint, as we keep it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Held {
    target: PushTarget,
    /// When we forget it.
    until_ms: u64,
    /// When the next cover wake-up goes (0 = none).
    next_dummy_ms: u64,
}

/// Endpoints we gave out and were given.
#[derive(Default)]
pub(crate) struct PushState {
    /// Ours, handed to mutually approved contacts.
    own: Option<PushTarget>,
    /// We withdrew ours: tell contacts in `given` that no longer get it.
    withdrawn: bool,
    /// Contacts we sent our endpoint to and haven't since told it's gone.
    given: std::collections::BTreeSet<[u8; 32]>,
    /// A state saved before `given` was kept, with an endpoint withdrawn:
    /// we don't know who had it, so every contact left out hears.
    given_unknown: bool,
    /// What each holder answered about our current endpoint: taken (true)
    /// or refused (Appendix R, *The holder's answer*). Cleared when the
    /// endpoint changes.
    answers: std::collections::BTreeMap<[u8; 32], bool>,
    held: HashMap<[u8; 32], Held>,
    pace: HashMap<[u8; 32], Pace>,
    upkeep: bool,
    /// Endpoints on loopback are taken (tests on one machine only).
    loopback: bool,
    /// Push servers the operator allows although they aren't public
    /// ([`Node::set_push_allowlist`]). Kept with the state, so that the
    /// endpoints it admitted survive a restart.
    allow: Vec<AllowedPush>,
    /// Ours goes only to these mailboxes (sorted), not to every mutually
    /// approved contact ([`Node::set_push_recipients`]).
    only: Option<Vec<[u8; 32]>>,
    /// Whoever holds our endpoint may ring us for calls
    /// ([`Node::set_push_ring`]). Off by default.
    ring: bool,
    /// Rings sent lately, per device and caller (see [`RING_GAP_MS`]).
    /// In memory only.
    rings: HashMap<([u8; 32], [u8; 32]), Vec<u64>>,
}

/// Whether `peer` gets our endpoint under `only`.
fn gets(only: Option<&Vec<[u8; 32]>>, peer: &PublicIdentity) -> bool {
    only.is_none_or(|o| o.binary_search(peer.as_bytes()).is_ok())
}

impl PushState {
    fn encode(&self) -> threnody_core::Result<Vec<u8>> {
        let own = PushReg(self.own.clone()).encode()?;
        let held: Vec<(&[u8; 32], Vec<u8>, u64)> = self
            .held
            .iter()
            .filter_map(|(k, h)| {
                PushReg(Some(h.target.clone()))
                    .encode()
                    .ok()
                    .map(|b| (k, b, h.until_ms))
            })
            .collect();
        let allow: Vec<String> = self.allow.iter().map(ToString::to_string).collect();
        let size = own.len()
            + held.iter().map(|(_, b, _)| b.len() + 64).sum::<usize>()
            + allow.iter().map(|a| a.len() + 4).sum::<usize>()
            + self.only.as_ref().map_or(0, |o| o.len() * 34)
            + self.given.len() * 34
            + self.answers.len() * 38
            + 64;
        cbor::to_vec(size, |e| {
            e.map_len(
                5 + usize::from(!allow.is_empty())
                    + usize::from(self.given_unknown)
                    + usize::from(!self.answers.is_empty())
                    + usize::from(self.only.is_some())
                    + usize::from(self.ring),
            )?;
            e.u8(0)?.u64(STATE_VERSION)?;
            e.u8(1)?.bytes(&own)?;
            e.u8(2)?.bool(self.withdrawn)?;
            e.u8(3)?.array_len(held.len())?;
            for (k, b, until) in &held {
                e.array_len(3)?.bytes(*k)?.bytes(b)?.u64(*until)?;
            }
            if !allow.is_empty() {
                e.u8(4)?.array_len(allow.len())?;
                for a in &allow {
                    e.str(a)?;
                }
            }
            if let Some(only) = &self.only {
                e.u8(5)?.array_len(only.len())?;
                for k in only {
                    e.bytes(k)?;
                }
            }
            if self.ring {
                e.u8(6)?.bool(true)?;
            }
            e.u8(7)?.array_len(self.given.len())?;
            for k in &self.given {
                e.bytes(k)?;
            }
            if self.given_unknown {
                e.u8(8)?.bool(true)?;
            }
            if !self.answers.is_empty() {
                e.u8(9)?.array_len(self.answers.len())?;
                for (k, taken) in &self.answers {
                    e.array_len(2)?.bytes(k)?.bool(*taken)?;
                }
            }
            Ok(())
        })
    }

    fn decode(b: &[u8], now: u64) -> threnody_core::Result<Self> {
        let mut me = Self::default();
        let mut dec = Decoder::new(b);
        let mut ver = None;
        let mut own = None;
        let mut held = Vec::new();
        let mut has_given = false;
        read_map(&mut dec, |k, d| {
            match k {
                0 => ver = Some(d.u64()?),
                1 => own = Some(d.bytes()?.to_vec()),
                2 => me.withdrawn = d.bool()?,
                3 => {
                    for _ in 0..d.array_len()? {
                        if d.array_len()? != 3 {
                            return Err(threnody_core::Error::Malformed("push entry"));
                        }
                        let k = fixed_bytes::<32>(d)?;
                        let reg = d.bytes()?.to_vec();
                        held.push((k, reg, d.u64()?));
                    }
                }
                4 => {
                    for _ in 0..d.array_len()? {
                        // One this version can't read is left out.
                        if let Ok(a) = AllowedPush::parse(d.str()?) {
                            me.allow.push(a);
                        }
                    }
                }
                5 => {
                    let mut only = Vec::new();
                    for _ in 0..d.array_len()? {
                        only.push(fixed_bytes::<32>(d)?);
                    }
                    only.sort_unstable();
                    only.dedup();
                    me.only = Some(only);
                }
                6 => me.ring = d.bool()?,
                7 => {
                    has_given = true;
                    for _ in 0..d.array_len()? {
                        me.given.insert(fixed_bytes::<32>(d)?);
                    }
                }
                8 => me.given_unknown = d.bool()?,
                9 => {
                    for _ in 0..d.array_len()? {
                        if d.array_len()? != 2 {
                            return Err(threnody_core::Error::Malformed("push answer entry"));
                        }
                        let k = fixed_bytes::<32>(d)?;
                        me.answers.insert(k, d.bool()?);
                    }
                }
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&dec)?;
        if ver != Some(STATE_VERSION) {
            return Err(threnody_core::Error::Malformed("push state version"));
        }
        if !has_given && me.withdrawn {
            me.given_unknown = true;
        }
        // Ours as we set it, held to the rule `set_push_target` applies (a
        // loopback one only in tests on one machine, which set it again).
        me.own = own.and_then(|b| {
            if me.only.is_some() {
                PushReg::decode_for_chosen(&b)
            } else {
                PushReg::decode_with(&b, me.loopback)
            }
            .ok()
            .and_then(|r| r.0)
        });
        if me.own.is_none() {
            me.answers.clear();
        }
        for (k, reg, until_ms) in held {
            // One an older version took, or the allowlist admitted, that we
            // no longer would (on the local network, say) is dropped.
            if let Ok(PushReg(Some(target))) = PushReg::decode_allowing(&reg, false, &me.allow)
                && until_ms > now
            {
                let next_dummy_ms = next_dummy(now, target.dummies_per_day);
                me.held.insert(
                    k,
                    Held {
                        target,
                        until_ms,
                        next_dummy_ms,
                    },
                );
            }
        }
        Ok(me)
    }
}

/// A uniform random number in `[0, 1)`.
pub(crate) fn unit() -> f64 {
    let r = u64::from_le_bytes(threnody_core::crypto::random_bytes());
    (r >> 11) as f64 / (1u64 << 53) as f64
}

/// When the next cover wake-up goes: exponential gaps (a Poisson process)
/// averaging `per_day` a day, so their times say nothing. 0 = none.
fn next_dummy(now: u64, per_day: u8) -> u64 {
    if per_day == 0 {
        return 0;
    }
    let mean = DAY_MS as f64 / f64::from(per_day);
    let gap = -(1.0 - unit()).ln() * mean;
    now + (gap as u64).max(1)
}

fn jitter() -> u64 {
    MIN_JITTER_MS + (unit() * (MAX_JITTER_MS - MIN_JITTER_MS) as f64) as u64
}

// ----- Web Push message encryption (RFC 8291, RFC 8188 aes128gcm) -----

struct Len(usize);

impl ring::hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf(salt: &[u8], ikm: &[u8], info: &[&[u8]], out: &mut [u8]) -> Option<()> {
    ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, salt)
        .extract(ikm)
        .expand(info, Len(out.len()))
        .ok()?
        .fill(out)
        .ok()
}

/// The (content encryption key, nonce) RFC 8291 derives.
fn webpush_keys(
    ecdh: &[u8],
    auth: &[u8; 16],
    ua_public: &[u8],
    as_public: &[u8],
    salt: &[u8; 16],
) -> Option<([u8; 16], [u8; 12])> {
    let mut ikm = [0u8; 32];
    hkdf(
        auth,
        ecdh,
        &[b"WebPush: info\0", ua_public, as_public],
        &mut ikm,
    )?;
    let (mut cek, mut nonce) = ([0u8; 16], [0u8; 12]);
    hkdf(salt, &ikm, &[b"Content-Encoding: aes128gcm\0"], &mut cek)?;
    hkdf(salt, &ikm, &[b"Content-Encoding: nonce\0"], &mut nonce)?;
    Some((cek, nonce))
}

/// `content` encrypted to `keys` as one aes128gcm record: salt, record
/// size, our ephemeral public key, then the ciphertext.
pub(crate) fn webpush_encrypt(keys: &WebPushKeys, content: &[u8]) -> Option<Vec<u8>> {
    use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
    let rng = ring::rand::SystemRandom::new();
    let ours = EphemeralPrivateKey::generate(&ECDH_P256, &rng).ok()?;
    let as_public = ours.compute_public_key().ok()?.as_ref().to_vec();
    let ecdh = agree_ephemeral(
        ours,
        &UnparsedPublicKey::new(&ECDH_P256, &keys.p256dh),
        |s| s.to_vec(),
    )
    .ok()?;
    let salt: [u8; 16] = threnody_core::crypto::random_bytes();
    let (cek, nonce) = webpush_keys(&ecdh, &keys.auth, &keys.p256dh, &as_public, &salt)?;
    let mut record = content.to_vec();
    record.push(2); // last-record delimiter, no padding
    let key = ring::aead::LessSafeKey::new(
        ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, &cek).ok()?,
    );
    key.seal_in_place_append_tag(
        ring::aead::Nonce::assume_unique_for_key(nonce),
        ring::aead::Aad::empty(),
        &mut record,
    )
    .ok()?;
    // One record of at most RECORD_SIZE bytes (what Web Push receivers
    // accept by default).
    if record.len() > RECORD_SIZE as usize {
        return None;
    }
    let rs = RECORD_SIZE;
    let mut out = Vec::with_capacity(21 + as_public.len() + record.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&rs.to_be_bytes());
    out.push(u8::try_from(as_public.len()).ok()?);
    out.extend_from_slice(&as_public);
    out.extend_from_slice(&record);
    Some(out)
}

/// The body and headers of one wake-up to `t`: always the same size and
/// headers, whatever caused it.
fn wake_request(t: &PushTarget) -> Option<(Vec<u8>, bool)> {
    let content: [u8; WAKE_CONTENT] = threnody_core::crypto::random_bytes();
    match &t.keys {
        Some(k) => webpush_encrypt(k, &content).map(|b| (b, true)),
        None => Some((content.to_vec(), false)),
    }
}

/// What the push server said.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Sent,
    /// The endpoint is gone (unregistered): forget it.
    Gone,
    /// Rate-limited or failing: back off.
    Later,
}

async fn post(client: &reqwest::Client, t: &PushTarget) -> Outcome {
    let Some((body, encrypted)) = wake_request(t) else {
        return Outcome::Later;
    };
    let mut req = client
        .post(&t.url)
        .header("TTL", TTL_S.to_string())
        .header("Urgency", "high")
        .header("Content-Type", "application/octet-stream")
        .body(body);
    if encrypted {
        req = req.header("Content-Encoding", "aes128gcm");
    }
    match req.send().await {
        Ok(r) if r.status().is_success() => Outcome::Sent,
        Ok(r) if matches!(r.status().as_u16(), 404 | 410) => Outcome::Gone,
        // A request the server will never take (too large, malformed):
        // as good as gone.
        Ok(r) if matches!(r.status().as_u16(), 400 | 401 | 403 | 413) => Outcome::Gone,
        _ => Outcome::Later,
    }
}

fn client() -> Option<reqwest::Client> {
    static CLIENT: std::sync::OnceLock<Option<reqwest::Client>> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .redirect(reqwest::redirect::Policy::none())
                .dns_resolver(std::sync::Arc::new(PublicOnly))
                .build()
                .ok()
        })
        .clone()
}

/// The client for a wake-up to `t`: the shared one, which connects only to
/// public addresses, unless the operator's allowlist admits `t`; then one
/// that also connects to the private addresses of that endpoint's host.
fn client_for(t: &PushTarget, allow: &[AllowedPush]) -> Option<reqwest::Client> {
    if !admitted(&t.url, allow) {
        return client();
    }
    let url = reqwest::Url::parse(&t.url).ok()?;
    let host = url.host_str()?.to_owned();
    // Plain HTTP goes only to this machine, whatever the name resolves to.
    let loopback_only = url.scheme() == "http";
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(std::sync::Arc::new(Admitted {
            host,
            loopback_only,
        }))
        .build()
        .ok()
}

/// Resolves push server names to public addresses only: a contact's
/// endpoint must not lead our request into our own machine or network
/// through a name that resolves there.
struct PublicOnly;

/// Resolves the one host the operator's allowlist admitted (a push server
/// at home) to its loopback, private or public addresses, never link-local
/// ones; to loopback addresses only for a plain `http://` entry; and any
/// other name to public addresses only, as [`PublicOnly`] does.
struct Admitted {
    host: String,
    loopback_only: bool,
}

/// Whether the admitted host may be reached at `ip`.
fn admitted_ip(ip: &std::net::IpAddr, loopback_only: bool) -> bool {
    use std::net::IpAddr;
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(*ip, IpAddr::V4),
        v4 => *v4,
    };
    if loopback_only {
        return ip.is_loopback();
    }
    let link_local = match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
    };
    !link_local && !ip.is_unspecified() && !ip.is_multicast()
}

impl reqwest::dns::Resolve for Admitted {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let (host, loopback_only) = (self.host.clone(), self.loopback_only);
        Box::pin(async move {
            let mine = name.as_str().eq_ignore_ascii_case(&host);
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|a| {
                    if mine {
                        admitted_ip(&a.ip(), loopback_only)
                    } else {
                        public_ip(&a.ip())
                    }
                })
                .collect();
            if addrs.is_empty() {
                return Err(format!("{} has no usable address", name.as_str()).into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|a| public_ip(&a.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(format!("{} has no public address", name.as_str()).into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// What a wake-up sync found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WakeReport {
    /// Mutually approved contacts.
    pub contacts: usize,
    /// Of them, connected when it ended.
    pub connected: usize,
}

impl Node {
    fn push(&self) -> std::sync::MutexGuard<'_, PushState> {
        lock(&self.shared.push)
    }

    pub(crate) fn load_push(&self) {
        let state = self
            .shared
            .home
            .load_state(self.identity_ref(), STATE)
            .ok()
            .flatten()
            .and_then(|b| PushState::decode(&b, now_ms()).ok());
        if let Some(s) = state {
            *self.push() = s;
        }
        self.start_push_upkeep();
    }

    fn persist_push(&self, s: &PushState) {
        self.shared.save_state(STATE, s.encode());
    }

    /// Sets where contacts wake this device (`None`: they no longer may),
    /// and tells the mutually approved ones connected now that get it
    /// (all of them, or only the mailboxes [`Node::set_push_recipients`]
    /// chose); the rest learn it in their next session. Not for anonymous
    /// identities: one push server seeing both would tie them together.
    ///
    /// The endpoint must be `https://` to a public host, as contacts check,
    /// unless it goes only to chosen mailboxes: they check it against their
    /// operators' allowlists themselves, so any host will do then.
    pub fn set_push_target(&self, target: Option<PushTarget>) -> Result<()> {
        if self.is_persona() && target.is_some() {
            return Err(NetError::NotAllowed(
                "anonymous identities are never woken by push".into(),
            ));
        }
        {
            let mut s = self.push();
            if let Some(t) = &target {
                if s.only.is_some() {
                    t.validate_for_chosen()?;
                } else {
                    t.validate_with(s.loopback)?;
                }
            }
            if s.own == target {
                return Ok(());
            }
            s.withdrawn = match (&target, s.only.is_some()) {
                (None, _) => s.own.is_some() || s.withdrawn,
                // Everyone gets the new one, which replaces the old.
                (Some(_), false) => false,
                // Those left out never had this one; any that had an older
                // one still hear that it's gone.
                (Some(_), true) => s.withdrawn,
            };
            // Answers were about the old endpoint.
            if s.own.as_ref().map(|t| &t.url) != target.as_ref().map(|t| &t.url) {
                s.answers.clear();
            }
            s.own = target;
            self.persist_push(&s);
        }
        let (withdrawing, only) = {
            let s = self.push();
            (s.own.is_none(), s.only.clone())
        };
        for sess in self.sessions() {
            if !(withdrawing || gets(only.as_ref(), &sess.peer))
                || !self.shared.mutual(&sess.peer)
                || !self.supports(&sess.peer, FEATURE_PUSH)
            {
                continue;
            }
            if let Some(m) = self.push_message_for(&sess.peer) {
                let _ = self.send_push(&sess.peer, m);
            }
        }
        Ok(())
    }

    /// Gives our endpoint only to `mailboxes` (a household's mailbox at
    /// home, say) instead of to every mutually approved contact; `None`
    /// goes back to every one. Those connected now hear at once (the newly
    /// chosen get the endpoint, the newly left out its withdrawal), the
    /// rest at their next session: until then a contact left out still
    /// holds the endpoint, and one that ignores the withdrawal keeps it
    /// until it expires ([`MAX_KEEP_MS`]). So whoever narrows the choice
    /// should register a new endpoint too (the Android app does), which
    /// goes only to the chosen mailboxes; then contacts left out can't wake
    /// this device, and what they hold for it waits until it next connects.
    ///
    /// Going back to every contact is refused while our endpoint isn't
    /// `https://` to a public host, since contacts would refuse it; and
    /// choosing mailboxes is refused while it has no Web Push keys
    /// ([`PushTarget::validate_for_chosen`]).
    pub fn set_push_recipients(&self, mailboxes: Option<Vec<PublicIdentity>>) -> Result<()> {
        let only = mailboxes.map(|m| {
            let mut keys: Vec<[u8; 32]> = m.iter().map(|p| *p.as_bytes()).collect();
            keys.sort_unstable();
            keys.dedup();
            keys
        });
        let (old, new, had_own) = {
            let mut s = self.push();
            if s.only == only {
                return Ok(());
            }
            if only.is_none()
                && let Some(t) = &s.own
                && t.validate_with(s.loopback).is_err()
            {
                return Err(NetError::NotAllowed(
                    "this push endpoint isn't on a public host: it can go only to mailboxes you choose"
                        .into(),
                ));
            }
            if only.is_some()
                && let Some(t) = &s.own
            {
                t.validate_for_chosen()?;
            }
            // Anyone who had it and no longer gets it hears that it's gone.
            let covered = match (&s.only, &only) {
                (_, None) => true,
                (None, Some(_)) => false,
                (Some(o), Some(n)) => o.iter().all(|k| n.binary_search(k).is_ok()),
            };
            if s.own.is_some() && !covered {
                s.withdrawn = true;
            }
            let old = std::mem::replace(&mut s.only, only.clone());
            self.persist_push(&s);
            (old, only, s.own.is_some())
        };
        if !had_own {
            return Ok(());
        }
        for sess in self.sessions() {
            if gets(old.as_ref(), &sess.peer) == gets(new.as_ref(), &sess.peer)
                || !self.shared.mutual(&sess.peer)
                || !self.supports(&sess.peer, FEATURE_PUSH)
            {
                continue;
            }
            if let Some(m) = self.push_message_for(&sess.peer) {
                let _ = self.send_push(&sess.peer, m);
            }
        }
        Ok(())
    }

    /// The mailboxes our endpoint goes to, or `None` for every mutually
    /// approved contact.
    pub fn push_recipients(&self) -> Option<Vec<PublicIdentity>> {
        self.push().only.as_ref().map(|o| {
            o.iter()
                .filter_map(|k| PublicIdentity::from_bytes(k).ok())
                .collect()
        })
    }

    /// Push servers that contacts' endpoints may name although they aren't
    /// on a public host: the household's push server, on this machine
    /// (`http://127.0.0.1:<port>/…`) or the home network (`https://…`).
    /// For a node's operator only, never a contact: a contact's endpoint
    /// anywhere else on our machine or network is still refused, and so is
    /// a name outside the list that resolves there. Replaces the list, and
    /// drops endpoints held under the old one that the new one doesn't
    /// admit. Kept with the push state, so the endpoints it admits survive
    /// a restart; empty by default.
    pub fn set_push_allowlist(&self, allow: Vec<AllowedPush>) {
        let mut s = self.push();
        if s.allow == allow {
            return;
        }
        s.allow = allow;
        let (loopback, allow) = (s.loopback, s.allow.clone());
        let mut dropped = Vec::new();
        s.held.retain(|k, h| {
            let keep = h.target.validate_allowing(loopback, &allow).is_ok();
            if !keep {
                dropped.push((*k, endpoint_id(&h.target.url)));
            }
            keep
        });
        self.persist_push(&s);
        drop(s);
        // Devices connected now learn at once that we can no longer wake
        // them; the rest when they next send their endpoint.
        for (k, id) in dropped {
            if let Ok(peer) = PublicIdentity::from_bytes(&k)
                && self.sessions().iter().any(|x| x.peer == peer)
            {
                self.answer_push(&peer, PushAnswerStatus::Refused, id);
            }
        }
    }

    /// The operator's allowlist ([`Node::set_push_allowlist`]).
    pub fn push_allowlist(&self) -> Vec<AllowedPush> {
        self.push().allow.clone()
    }

    /// Takes push endpoints on loopback (plain `http://` too), ours and
    /// contacts'. Only for tests with every node on one machine: anywhere
    /// else a contact's loopback endpoint points us at our own machine.
    /// Off by default.
    pub fn allow_loopback_push(&self, on: bool) {
        self.push().loopback = on;
    }

    /// Lets whoever holds our endpoint (every mutually approved contact, or
    /// the mailboxes [`Node::set_push_recipients`] chose) wake us at once
    /// for a call: a *ring*, with no jitter and no gap after the last
    /// wake-up, inside the same cap of [`MAX_PER_HOUR`] (Appendix R,
    /// *Rings*). A caller asks one of those mailboxes to ring us, or rings
    /// us itself if it holds the endpoint; we wake, dial our contacts as on
    /// any wake-up, and the call rings once the caller's session is up.
    ///
    /// What it reveals: a ring is a wake-up whose time is not blurred, so
    /// the push server can tell, over many of them, wake-ups for calls from
    /// those for messages by their timing and by the call that follows; a
    /// mailbox that rings us learns that someone is calling us, and when
    /// (who, if the caller asked over its own session). Off by default.
    /// Those holding the endpoint and connected now hear at once, the rest
    /// at their next session; and since a wake-up carries nothing, a holder
    /// that ignores the change can still wake us without delay. Only a new
    /// endpoint ends that.
    pub fn set_push_ring(&self, on: bool) {
        let only = {
            let mut s = self.push();
            if s.ring == on {
                return;
            }
            s.ring = on;
            self.persist_push(&s);
            if s.own.is_none() {
                return;
            }
            s.only.clone()
        };
        for sess in self.sessions() {
            if !gets(only.as_ref(), &sess.peer)
                || !self.shared.mutual(&sess.peer)
                || !self.supports(&sess.peer, FEATURE_PUSH)
            {
                continue;
            }
            if let Some(m) = self.push_message_for(&sess.peer) {
                let _ = self.send_push(&sess.peer, m);
            }
        }
    }

    /// Whether those holding our endpoint may ring us ([`Node::set_push_ring`]).
    pub fn push_ring(&self) -> bool {
        self.push().ring
    }

    /// Whether we hold an endpoint for `dest` that lets us ring it.
    pub(crate) fn can_ring(&self, dest: &PublicIdentity) -> bool {
        let now = now_ms();
        self.push()
            .held
            .get(dest.as_bytes())
            .is_some_and(|h| h.until_ms > now && h.target.ring)
    }

    /// Wakes `dest` at once for a call that `caller` (a contact's key, or
    /// a stand-in for anonymous callers) is making, if it gave us a
    /// ring-enabled endpoint and the budgets allow: at most one ring a
    /// caller every [`RING_GAP_MS`], [`RINGS_PER_CALLER`] a caller in
    /// [`RING_WINDOW_MS`] and [`RINGS_PER_CALLER_HOUR`] an hour, and every
    /// ring counts in the device's hourly cap of wake-ups (rings at most
    /// [`MAX_RINGS_PER_HOUR`] of it).
    ///
    /// A device connected now is not woken, but the answer and the cost
    /// are the same as if it had been ([`RingStatus::Rang`], or
    /// [`RingStatus::Budget`]), so ringing can't be used to ask whether it
    /// is online. Every other refusal (not our contact, no endpoint, rings
    /// off) is [`RingStatus::Declined`]. The budgets are kept in memory.
    ///
    /// [`RingStatus::Rang`]: crate::grant::RingStatus::Rang
    /// [`RingStatus::Budget`]: crate::grant::RingStatus::Budget
    /// [`RingStatus::Declined`]: crate::grant::RingStatus::Declined
    pub(crate) fn ring_now(
        &self,
        dest: &PublicIdentity,
        caller: [u8; 32],
    ) -> crate::grant::RingStatus {
        use crate::grant::RingStatus;
        if self.is_persona() || !self.shared.mutual(dest) {
            return RingStatus::Declined;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return RingStatus::Declined;
        };
        let now = now_ms();
        let connected = self.sessions().iter().any(|x| x.peer == *dest);
        {
            let mut s = self.push();
            match s.held.get(dest.as_bytes()) {
                Some(h) if h.until_ms > now && h.target.ring => {}
                _ => return RingStatus::Declined,
            }
            // The caller's budget first, then the device's, whether or not
            // it is connected: both answers cost the same.
            let key = (*dest.as_bytes(), caller);
            let recent = s.rings.entry(key).or_default();
            recent.retain(|&t| now.saturating_sub(t) < HOUR_MS);
            let in_window = recent
                .iter()
                .filter(|&&t| now.saturating_sub(t) < RING_WINDOW_MS)
                .count();
            if in_window >= RINGS_PER_CALLER
                || recent.len() >= RINGS_PER_CALLER_HOUR
                || recent
                    .last()
                    .is_some_and(|&t| now.saturating_sub(t) < RING_GAP_MS)
            {
                return RingStatus::Budget;
            }
            if !s.pace.entry(*dest.as_bytes()).or_default().ring(now) {
                return RingStatus::Budget;
            }
            s.rings.entry(key).or_default().push(now);
            // Forget callers whose rings are all old.
            s.rings
                .retain(|_, v| v.last().is_some_and(|&t| now.saturating_sub(t) < HOUR_MS));
        }
        if connected {
            return RingStatus::Rang;
        }
        let (node, dest) = (self.clone(), *dest);
        handle.spawn(async move {
            let outcome = node.send_wake(&dest, "ringing").await;
            node.wake_done(&dest, outcome, true);
        });
        RingStatus::Rang
    }

    /// Our endpoint, if contacts may wake us.
    pub fn push_target(&self) -> Option<PushTarget> {
        self.push().own.clone()
    }

    /// How many contacts gave us an endpoint to wake them at.
    pub fn push_targets(&self) -> usize {
        self.push().held.len()
    }

    /// Our registration (or its withdrawal) for `peer`, for a session's
    /// setup; `None` when there is nothing to say. A withdrawal goes only
    /// to a contact we gave an endpoint to: anyone else would learn from it
    /// that we use push and left it out.
    pub(crate) fn push_message_for(&self, peer: &PublicIdentity) -> Option<AppMessage> {
        let mut s = self.push();
        let k = *peer.as_bytes();
        let (reg, changed) = match &s.own {
            Some(t) if gets(s.only.as_ref(), peer) => {
                let mut t = t.clone();
                t.expires_ms = now_ms() + MAX_KEEP_MS;
                t.ring = s.ring;
                (PushReg(Some(t)), s.given.insert(k))
            }
            _ if s.withdrawn && (s.given.contains(&k) || s.given_unknown) => {
                (PushReg(None), s.given.remove(&k))
            }
            _ => return None,
        };
        if changed {
            self.persist_push(&s);
        }
        drop(s);
        // A withdrawal still waiting for `peer` is stale now: were it to
        // arrive after this registration, `peer` would drop the endpoint
        // (N3-1).
        if reg.0.is_some() {
            self.shared.delivery(|d| {
                d.drop_withdrawals(peer, |m| matches!(m, AppMessage::Push(_)));
            });
        }
        reg.encode().ok().map(AppMessage::Push)
    }

    /// [`Node::push_message_for`], for a session's setup: a withdrawal is
    /// tracked, so it goes again at each session until the contact
    /// acknowledges it (N-2), as a text does.
    pub(crate) fn push_setup_for(&self, peer: &PublicIdentity) -> Option<AppMessage> {
        self.push_message_for(peer)
            .map(|m| crate::grant::track_withdrawal(self, peer, m))
    }

    /// Sends `m` from [`Node::push_message_for`] to `peer`, connected now:
    /// a withdrawal tracked, so a session that drops before it goes
    /// doesn't lose it (N-2).
    fn send_push(&self, peer: &PublicIdentity, m: AppMessage) -> Result<()> {
        if crate::grant::is_withdrawal(&m) {
            self.send_tracked(peer, m)
        } else {
            self.send(peer, m)
        }
    }

    /// A contact's registration or withdrawal.
    pub(crate) fn on_push(&self, from: PublicIdentity, payload: &[u8]) {
        // Anonymous identities don't wake anyone: the request would show
        // the push server this device's address.
        if self.is_persona() || !self.shared.mutual(&from) {
            return;
        }
        // A holder's answer about our own endpoint, not a registration.
        match PushAnswer::decode(payload) {
            Ok(Some(answer)) => return self.on_push_answer(from, answer),
            Ok(None) => {}
            Err(_) => return,
        }
        let (loopback, allow) = {
            let s = self.push();
            (s.loopback, s.allow.clone())
        };
        let reg = match PushReg::decode_allowing(payload, loopback, &allow) {
            Ok(PushReg(reg)) => reg,
            Err(e) => {
                self.emit(Event::ReachNote {
                    note: format!("push endpoint from {} refused: {e}", from.fingerprint()),
                });
                if let Some(id) = PushReg::endpoint_id_of(payload) {
                    self.answer_push(&from, PushAnswerStatus::Refused, id);
                }
                return;
            }
        };
        if let Some(t) = &reg {
            self.answer_push(&from, PushAnswerStatus::Taken, endpoint_id(&t.url));
        }
        self.emit(Event::ReachNote {
            note: format!(
                "{} {}",
                from.fingerprint(),
                if reg.is_some() {
                    "can be woken through its push server"
                } else {
                    "withdrew its push endpoint"
                }
            ),
        });
        let now = now_ms();
        let mut s = self.push();
        match reg {
            Some(target) => {
                let until_ms = target.expires_ms.min(now + MAX_KEEP_MS);
                let next_dummy_ms = match s.held.get(from.as_bytes()) {
                    Some(h) if h.target.dummies_per_day == target.dummies_per_day => {
                        h.next_dummy_ms
                    }
                    _ => next_dummy(now, target.dummies_per_day),
                };
                s.held.insert(
                    *from.as_bytes(),
                    Held {
                        target,
                        until_ms,
                        next_dummy_ms,
                    },
                );
            }
            None => {
                if s.held.remove(from.as_bytes()).is_none() {
                    return;
                }
            }
        }
        self.persist_push(&s);
    }

    /// `peer` is no longer mutually approved: forget its endpoint, and its
    /// answer about ours.
    pub(crate) fn forget_push(&self, peer: &PublicIdentity) {
        let mut s = self.push();
        let held = s.held.remove(peer.as_bytes()).is_some();
        if held | s.answers.remove(peer.as_bytes()).is_some() {
            self.persist_push(&s);
        }
    }

    /// Tells `device`, if it reads answers ([`FEATURE_PUSH_ANSWER`]), what
    /// we did with the endpoint whose [`endpoint_id`] is `endpoint`. To
    /// any other device we say nothing: an older one would read the answer
    /// as a withdrawal.
    fn answer_push(&self, device: &PublicIdentity, status: PushAnswerStatus, endpoint: [u8; 16]) {
        if !self.supports(device, FEATURE_PUSH_ANSWER) {
            return;
        }
        if let Ok(b) = (PushAnswer { status, endpoint }).encode() {
            let _ = self.send(device, AppMessage::Push(b));
        }
    }

    /// A holder answered about our endpoint. Kept only when it is about
    /// the endpoint we have now and the holder is one we give it to: an
    /// answer about an older one, or from a contact we left out, says
    /// nothing about whether we can be woken now.
    fn on_push_answer(&self, from: PublicIdentity, answer: PushAnswer) {
        let taken = answer.status == PushAnswerStatus::Taken;
        {
            let mut s = self.push();
            let current = s
                .own
                .as_ref()
                .is_some_and(|t| endpoint_id(&t.url) == answer.endpoint);
            if !current || !gets(s.only.as_ref(), &from) {
                return;
            }
            if s.answers.insert(*from.as_bytes(), taken) != Some(taken) {
                self.persist_push(&s);
            }
        }
        self.emit(Event::PushAnswer { peer: from, taken });
    }

    /// What the holders of our current endpoint answered: for each that
    /// answered, whether it took the endpoint (true) or refused it. Only
    /// those we give it to now (every mutually approved contact, or the
    /// chosen mailboxes). A holder that hasn't answered yet, or runs an
    /// older version that never answers, is not listed.
    pub fn push_answers(&self) -> Vec<(PublicIdentity, bool)> {
        let (answers, only) = {
            let s = self.push();
            if s.own.is_none() {
                return Vec::new();
            }
            (s.answers.clone(), s.only.clone())
        };
        answers
            .into_iter()
            .filter_map(|(k, taken)| PublicIdentity::from_bytes(&k).ok().map(|p| (p, taken)))
            .filter(|(p, _)| gets(only.as_ref(), p) && self.shared.mutual(p))
            .collect()
    }

    /// We hold something for `dest` (a sealed message, or a message of our
    /// own waiting for a session): wake it, if it gave us an endpoint and
    /// its budget allows. Returns whether a wake-up is now on its way.
    pub(crate) fn push_wake(&self, dest: &PublicIdentity) -> bool {
        self.plan_wake(dest, jitter())
    }

    fn plan_wake(&self, dest: &PublicIdentity, jitter: u64) -> bool {
        if self.is_persona() {
            return false;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return false;
        };
        let now = now_ms();
        let at = {
            let mut s = self.push();
            match s.held.get(dest.as_bytes()) {
                Some(h) if h.until_ms > now => {}
                _ => {
                    drop(s);
                    self.emit(Event::ReachNote {
                        note: format!(
                            "can't wake {}: no push endpoint from it",
                            dest.fingerprint()
                        ),
                    });
                    return false;
                }
            }
            match s
                .pace
                .entry(*dest.as_bytes())
                .or_default()
                .plan(now, jitter)
            {
                Some(at) => at,
                None => return false,
            }
        };
        let (node, dest) = (self.clone(), *dest);
        handle.spawn(async move {
            tokio::time::sleep(Duration::from_millis(at.saturating_sub(now_ms()))).await;
            node.fire_wake(&dest).await;
        });
        true
    }

    async fn fire_wake(&self, dest: &PublicIdentity) {
        let outcome = self.send_wake(dest, "waking").await;
        self.wake_done(dest, outcome, false);
    }

    /// Posts one wake-up to `dest`'s endpoint, unless it is pointless now.
    async fn send_wake(&self, dest: &PublicIdentity, what: &str) -> Option<Outcome> {
        let (target, allow) = {
            let s = self.push();
            let target = s
                .held
                .get(dest.as_bytes())
                .filter(|h| {
                    h.until_ms > now_ms()
                        && valid_url_allowing(&h.target.url, s.loopback, &s.allow).is_ok()
                })
                .map(|h| h.target.clone());
            (target, s.allow.clone())
        };
        // Connected again by now, or no longer a contact: nothing to wake.
        let pointless = self.is_closed()
            || !self.shared.mutual(dest)
            || self.sessions().iter().any(|s| s.peer == *dest);
        let outcome = match (target, pointless) {
            (Some(t), false) => match client_for(&t, &allow) {
                Some(c) => Some(post(&c, &t).await),
                None => None,
            },
            _ => None,
        };
        if let Some(o) = &outcome {
            self.emit(Event::ReachNote {
                note: format!(
                    "{what} {}: {}",
                    dest.fingerprint(),
                    match o {
                        Outcome::Sent => "sent",
                        Outcome::Gone => "endpoint gone",
                        Outcome::Later => "push server busy or unreachable; backing off",
                    }
                ),
            });
        }
        outcome
    }

    /// Bookkeeping after a wake-up (`ring`: a ring, which leaves a planned
    /// wake-up planned).
    fn wake_done(&self, dest: &PublicIdentity, outcome: Option<Outcome>, ring: bool) {
        let now = now_ms();
        let mut s = self.push();
        let pace = s.pace.entry(*dest.as_bytes()).or_default();
        if ring {
            pace.rang(now, outcome == Some(Outcome::Sent));
        } else {
            pace.fired(now, outcome == Some(Outcome::Sent));
        }
        match outcome {
            Some(Outcome::Later) => pace.back_off(now),
            Some(Outcome::Gone) => {
                s.held.remove(dest.as_bytes());
                self.persist_push(&s);
            }
            _ => {}
        }
    }

    /// Sends the cover wake-ups that are due, and forgets expired endpoints.
    fn push_upkeep(&self) {
        let now = now_ms();
        let due: Vec<PublicIdentity> = {
            let mut s = self.push();
            let before = s.held.len();
            s.held.retain(|_, h| h.until_ms > now);
            if s.held.len() != before {
                self.persist_push(&s);
            }
            let mut due = Vec::new();
            for (k, h) in &mut s.held {
                if h.next_dummy_ms != 0 && h.next_dummy_ms <= now {
                    h.next_dummy_ms = next_dummy(now, h.target.dummies_per_day);
                    due.extend(PublicIdentity::from_bytes(k).ok());
                }
            }
            due
        };
        for d in due {
            // A cover wake-up goes exactly like a real one: same budget,
            // same jitter, same request.
            self.push_wake(&d);
        }
    }

    fn start_push_upkeep(&self) {
        {
            let mut s = self.push();
            if s.upkeep {
                return;
            }
            s.upkeep = true;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.push().upkeep = false;
            return;
        };
        let node = self.clone();
        handle.spawn(async move {
            let closed = node.closed();
            tokio::pin!(closed);
            let mut tick = tokio::time::interval(UPKEEP);
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        node.push_upkeep();
                        node.grants_upkeep();
                    }
                    () = &mut closed => break,
                }
            }
        });
    }

    /// Woken by a push: dials every mutually approved contact and waits
    /// until what they held for us has had time to arrive. Ends when every
    /// contact is connected and things have settled, when no new contact
    /// has connected for a while, or at `timeout`.
    pub async fn wake_sync(&self, timeout: Duration) -> WakeReport {
        let start = tokio::time::Instant::now();
        let deadline = start + timeout;
        let mutual: Vec<PublicIdentity> = self
            .contacts()
            .iter()
            .filter(|c| c.mutually_approved())
            .map(|c| c.key)
            .collect();
        for peer in &mutual {
            let (node, peer) = (self.clone(), *peer);
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(30), node.reach_peer(&peer)).await;
            });
        }
        // Held messages go one per cover tick: leave room for a few.
        let settle = self.constant_rate().map_or(Duration::from_secs(3), |r| {
            (r * 3).max(Duration::from_secs(3))
        });
        let quiet = settle.max(Duration::from_secs(15));
        let (mut connected, mut changed) = (0, start);
        loop {
            let live = self.sessions();
            let now_connected = mutual
                .iter()
                .filter(|p| live.iter().any(|s| s.peer == **p))
                .count();
            let now = tokio::time::Instant::now();
            if now_connected != connected {
                connected = now_connected;
                changed = now;
            }
            let idle = now - changed;
            let done = if connected == mutual.len() {
                idle >= settle
            } else {
                connected > 0 && idle >= quiet
            };
            if done || now >= deadline || self.is_closed() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        WakeReport {
            contacts: mutual.len(),
            connected,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pace_coalesces_spaces_and_caps() {
        let mut p = Pace::default();
        assert_eq!(p.plan(1000, 5), Some(1005));
        assert_eq!(p.plan(1001, 5), None, "coalesced into the scheduled one");
        p.fired(1005, true);
        // The next one waits for the minimum gap.
        assert_eq!(p.plan(2000, 7), Some(1005 + MIN_GAP_MS + 7));
        p.fired(1005 + MIN_GAP_MS + 7, true);
        let mut t = 1005 + MIN_GAP_MS + 7;
        for _ in 2..MAX_PER_HOUR {
            t += MIN_GAP_MS;
            assert!(p.plan(t, 0).is_some());
            p.fired(t, true);
        }
        assert_eq!(p.plan(t + MIN_GAP_MS, 0), None, "hourly cap");
        assert!(p.plan(1000 + HOUR_MS + 1, 0).is_some(), "next hour");
        p.fired(1000 + HOUR_MS + 1, false);
        p.back_off(1000 + HOUR_MS + 2);
        assert_eq!(p.plan(1000 + HOUR_MS + 3, 0), None, "backing off");
        assert!(p.plan(1000 + HOUR_MS + 2 + BACKOFF_MS, 0).is_some());
    }

    /// N-4: the caps hold over any hour, not per clock window: wake-ups
    /// bunched at the end of one hour leave no room at the start of the
    /// next.
    #[test]
    fn the_hourly_caps_hold_over_any_hour() {
        let mut p = Pace::default();
        assert!(p.plan(0, 0).is_some());
        p.fired(0, true);
        let mut t = 50 * 60_000;
        for _ in 1..MAX_PER_HOUR {
            assert!(p.plan(t, 0).is_some());
            p.fired(t, true);
            t += MIN_GAP_MS / 2;
        }
        // Just past the hour from the first: only that one has left it.
        let mut allowed = 0;
        let mut t = HOUR_MS + 1;
        for _ in 0..MAX_PER_HOUR {
            if p.plan(t, 0).is_some() {
                allowed += 1;
                p.fired(t, true);
            }
            t += MIN_GAP_MS;
        }
        assert_eq!(allowed, 1, "one hour holds at most MAX_PER_HOUR");
        // Rings the same way.
        let mut p = Pace::default();
        for i in 0..MAX_RINGS_PER_HOUR {
            assert!(p.ring(50 * 60_000 + u64::from(i)));
        }
        assert!(!p.ring(HOUR_MS + 1), "the rings' share is still spent");
        assert!(p.ring(50 * 60_000 + HOUR_MS), "an hour after the first");
    }

    #[test]
    fn rings_skip_jitter_and_gap_but_count_in_the_cap() {
        let mut p = Pace::default();
        // A message's wake-up is planned, jittered: a ring still goes now.
        assert!(p.plan(0, 5_000).is_some());
        assert!(p.ring(100));
        p.rang(100, true);
        // The planned one still goes, after the gap from the ring.
        p.fired(5_000, true);
        assert_eq!(p.plan(6_000, 0), Some(65_000));
        p.fired(65_000, true);
        // Rings share the hourly cap with every other wake-up, and take at
        // most their share of it: messages keep the rest.
        let mut p = Pace::default();
        for i in 0..MAX_RINGS_PER_HOUR {
            assert!(p.ring(u64::from(i)), "ring {i}");
        }
        assert!(!p.ring(100), "the rings' share is spent");
        let mut t = 200;
        for i in MAX_RINGS_PER_HOUR..MAX_PER_HOUR {
            assert!(p.plan(t, 0).is_some(), "message {i}");
            p.fired(t, true);
            t += MIN_GAP_MS;
        }
        assert!(p.plan(t, 0).is_none(), "messages too");
        assert!(!p.ring(t), "and rings");
        assert!(p.ring(HOUR_MS + 1), "a new hour");
        // Messages that used up the hour leave no room for rings either.
        let mut p = Pace::default();
        let mut t = 0;
        for _ in 0..MAX_PER_HOUR {
            assert!(p.plan(t, 0).is_some());
            p.fired(t, true);
            t += MIN_GAP_MS;
        }
        assert!(!p.ring(t));
        // Nor while the push server asked us to back off.
        let mut p = Pace::default();
        p.back_off(0);
        assert!(!p.ring(1));
    }

    /// A node with `dest`, a mutually approved contact that gave it a
    /// ring-enabled endpoint (one no wake-up is ever sent to: it isn't
    /// taken at send time, so nothing backs off).
    fn ringable() -> (tempfile::TempDir, Node, PublicIdentity) {
        let dir = tempfile::tempdir().unwrap();
        let home = threnody_core::store::Home::new(dir.path().join("m"));
        let identity = home.create_identity(None).unwrap();
        let (node, _rx) = Node::new(crate::NodeConfig {
            home,
            identity,
            policy: crate::AcceptPolicy::Anyone,
            constant_rate: None,
            tunnel_port: None,
        })
        .unwrap();
        let dest = threnody_core::Identity::generate().public();
        node.set_approval(&dest, true).unwrap();
        lock(&node.shared.contacts)
            .get_mut(&dest)
            .unwrap()
            .remote_approved = true;
        node.push().held.insert(
            *dest.as_bytes(),
            Held {
                target: PushTarget {
                    url: "http://127.0.0.1:9/never".into(),
                    keys: None,
                    dummies_per_day: 0,
                    expires_ms: 0,
                    ring: true,
                },
                until_ms: now_ms() + HOUR_MS,
                next_dummy_ms: 0,
            },
        );
        (dir, node, dest)
    }

    /// One caller alone can't use up the device's wake-ups: past
    /// [`RINGS_PER_CALLER_HOUR`] in an hour its rings stop, though each
    /// ten minutes allowed more.
    #[tokio::test]
    async fn one_caller_cannot_spend_the_whole_hour() {
        use crate::grant::RingStatus;
        const { assert!(RINGS_PER_CALLER_HOUR < MAX_RINGS_PER_HOUR as usize) };
        const { assert!(MAX_RINGS_PER_HOUR < MAX_PER_HOUR) };
        let (_dir, node, dest) = ringable();
        let now = now_ms();
        // Rings spread over the last hour, none in the last ten minutes.
        let past: Vec<u64> = (0..RINGS_PER_CALLER_HOUR as u64)
            .map(|i| now - RING_WINDOW_MS - 60_000 - i * 5 * 60_000)
            .rev()
            .collect();
        node.push().rings.insert((*dest.as_bytes(), [1; 32]), past);
        assert_eq!(node.ring_now(&dest, [1; 32]), RingStatus::Budget);
        // Another caller still may.
        assert_eq!(node.ring_now(&dest, [2; 32]), RingStatus::Rang);
    }

    /// L-4: our endpoint's withdrawal goes only to contacts that had it.
    #[tokio::test]
    async fn a_withdrawal_goes_only_to_those_that_had_it() {
        let (_dir, node, dest) = ringable();
        let other = threnody_core::Identity::generate().public();
        node.set_approval(&other, true).unwrap();
        lock(&node.shared.contacts)
            .get_mut(&other)
            .unwrap()
            .remote_approved = true;
        let reg = |m: Option<AppMessage>| match m {
            Some(AppMessage::Push(b)) => Some(PushReg::decode(&b).unwrap().0.is_some()),
            _ => None,
        };
        node.set_push_target(Some(PushTarget {
            url: "https://push.example/up/me".into(),
            keys: None,
            dummies_per_day: 0,
            expires_ms: 0,
            ring: false,
        }))
        .unwrap();
        assert_eq!(reg(node.push_message_for(&dest)), Some(true));
        node.set_push_target(None).unwrap();
        assert_eq!(reg(node.push_message_for(&other)), None, "never had it");
        assert_eq!(reg(node.push_message_for(&dest)), Some(false));
        assert_eq!(reg(node.push_message_for(&dest)), None, "told once");
    }

    /// N-2: a withdrawal is kept until the contact acknowledges it, so a
    /// session that drops before it goes doesn't lose it. A registration
    /// isn't: it goes again at every session anyway.
    #[tokio::test]
    async fn a_withdrawal_goes_again_until_acknowledged() {
        let (_dir, node, dest) = ringable();
        node.set_push_target(Some(PushTarget {
            url: "https://push.example/up/me".into(),
            keys: None,
            dummies_per_day: 0,
            expires_ms: 0,
            ring: false,
        }))
        .unwrap();
        let given = node.push_setup_for(&dest).unwrap();
        assert!(
            matches!(given, AppMessage::Push(_)),
            "a registration goes plain"
        );
        assert_eq!(node.shared.delivery(|d| d.unacked(&dest)), 0);
        node.set_push_target(None).unwrap();
        let Some(AppMessage::Tracked { id, inner }) = node.push_setup_for(&dest) else {
            panic!("the withdrawal is tracked");
        };
        assert!(
            matches!(*inner, AppMessage::Push(ref b) if PushReg::decode(b).unwrap().0.is_none())
        );
        // The session drops: the next one sends it again.
        let again = node.shared.delivery(|d| d.resend(&dest));
        assert!(matches!(again.as_slice(), [AppMessage::Tracked { id: i, .. }] if *i == id));
        assert_eq!(node.push_setup_for(&dest), None, "not queued twice");
        // Acknowledged: done.
        node.shared.delivery(|d| d.acked(&dest, &[id]));
        assert!(node.shared.delivery(|d| d.resend(&dest)).is_empty());
    }

    /// N3-1: a withdrawal still waiting when the contact is given the
    /// endpoint again is dropped, so it can't land after the registration
    /// and make the contact forget it. The same holds for a withdrawal sent
    /// to a contact connected now.
    #[tokio::test]
    async fn a_newer_registration_cancels_a_waiting_withdrawal() {
        let (_dir, node, dest) = ringable();
        let t = || PushTarget {
            url: "https://push.example/up/me".into(),
            keys: None,
            dummies_per_day: 0,
            expires_ms: 0,
            ring: false,
        };
        node.set_push_target(Some(t())).unwrap();
        node.push_setup_for(&dest).unwrap();
        node.set_push_target(None).unwrap();
        let Some(AppMessage::Tracked { id, .. }) = node.push_setup_for(&dest) else {
            panic!("the withdrawal is tracked");
        };
        assert!(node.shared.delivery(|d| d.holds(&dest, id)));
        // Push on again before the contact acknowledged it.
        node.set_push_target(Some(t())).unwrap();
        let reg = node.push_setup_for(&dest).unwrap();
        assert!(matches!(reg, AppMessage::Push(ref b) if PushReg::decode(b).unwrap().0.is_some()));
        assert!(
            !node.shared.delivery(|d| d.holds(&dest, id)),
            "the stale withdrawal no longer waits"
        );
        assert!(node.shared.delivery(|d| d.resend(&dest)).is_empty());
        // Nothing else waiting for the contact is dropped.
        let text = AppMessage::Text {
            sent_ms: 0,
            body: "hi".into(),
            expires_in_s: None,
            id: 1,
            quote: None,
            forwarded: false,
            preview: None,
            card: None,
        };
        node.shared
            .delivery(|d| d.track(&dest, text, crate::delivery::Tag::NONE));
        node.push_setup_for(&dest).unwrap();
        assert_eq!(node.shared.delivery(|d| d.unacked(&dest)), 1);
    }

    /// No endpoint, rings off, or not a contact: one answer, so a caller
    /// can't tell which.
    #[tokio::test]
    async fn every_refusal_looks_alike() {
        use crate::grant::RingStatus;
        let (_dir, node, dest) = ringable();
        let other = threnody_core::Identity::generate().public();
        node.set_approval(&other, true).unwrap();
        lock(&node.shared.contacts)
            .get_mut(&other)
            .unwrap()
            .remote_approved = true;
        assert_eq!(node.ring_now(&other, [1; 32]), RingStatus::Declined);
        let stranger = threnody_core::Identity::generate().public();
        assert_eq!(node.ring_now(&stranger, [1; 32]), RingStatus::Declined);
        node.push()
            .held
            .get_mut(dest.as_bytes())
            .unwrap()
            .target
            .ring = false;
        assert_eq!(node.ring_now(&dest, [1; 32]), RingStatus::Declined);
    }

    /// Our own endpoint is read back under the rule that set it: a loopback
    /// one only while loopback endpoints are taken (tests on one machine).
    #[test]
    fn our_loopback_endpoint_is_not_restored_outside_tests() {
        let s = PushState {
            own: Some(PushTarget {
                url: "http://127.0.0.1:2586/up/me".into(),
                keys: None,
                dummies_per_day: 0,
                expires_ms: 0,
                ring: false,
            }),
            ..PushState::default()
        };
        assert_eq!(
            PushState::decode(&s.encode().unwrap(), 0).unwrap().own,
            None
        );
    }

    /// Who had our endpoint is kept, so its withdrawal goes only to them; a
    /// state saved before that, with an endpoint withdrawn, tells everyone.
    #[test]
    fn who_had_our_endpoint_is_kept() {
        let mut s = PushState {
            withdrawn: true,
            ..PushState::default()
        };
        s.given.insert([1; 32]);
        let back = PushState::decode(&s.encode().unwrap(), 0).unwrap();
        assert_eq!(back.given, s.given);
        assert!(!back.given_unknown);
        // As an older version saved it: no key 7.
        let reg = PushReg(None).encode().unwrap();
        let old = cbor::to_vec(64, |e| {
            e.map_len(4)?;
            e.u8(0)?.u64(STATE_VERSION)?;
            e.u8(1)?.bytes(&reg)?;
            e.u8(2)?.bool(true)?;
            e.u8(3)?.array_len(0)?;
            Ok(())
        })
        .unwrap();
        let back = PushState::decode(&old, 0).unwrap();
        assert!(back.given_unknown && back.given.is_empty());
        assert!(
            PushState::decode(&back.encode().unwrap(), 0)
                .unwrap()
                .given_unknown
        );
    }

    /// A holder's answer counts only for our current endpoint and for a
    /// holder we give it to; it is kept with the state, and a new endpoint
    /// starts with no answers.
    #[tokio::test]
    async fn answers_count_only_for_the_endpoint_we_have_now() {
        let (_dir, node, dest) = ringable();
        let url = "https://push.example/up/me";
        let t = |url: &str| PushTarget {
            url: url.into(),
            keys: Some(WebPushKeys {
                p256dh: {
                    let mut k = [7; 65];
                    k[0] = 4;
                    k
                },
                auth: [9; 16],
            }),
            dummies_per_day: 0,
            expires_ms: 0,
            ring: false,
        };
        node.set_push_target(Some(t(url))).unwrap();
        assert!(node.push_answers().is_empty(), "not confirmed yet");
        let answer = |status, url: &str| PushAnswer {
            status,
            endpoint: endpoint_id(url),
        };
        // About another endpoint (an older one, say): ignored.
        node.on_push_answer(
            dest,
            answer(PushAnswerStatus::Taken, "https://push.example/up/old"),
        );
        assert!(node.push_answers().is_empty());
        node.on_push_answer(dest, answer(PushAnswerStatus::Refused, url));
        assert_eq!(node.push_answers(), vec![(dest, false)]);
        node.on_push_answer(dest, answer(PushAnswerStatus::Taken, url));
        assert_eq!(node.push_answers(), vec![(dest, true)]);
        // Kept with the state.
        let back = PushState::decode(&node.push().encode().unwrap(), now_ms()).unwrap();
        assert_eq!(back.answers.get(dest.as_bytes()), Some(&true));
        // A contact we leave out: its answer isn't listed, nor taken.
        let other = threnody_core::Identity::generate().public();
        node.set_approval(&other, true).unwrap();
        lock(&node.shared.contacts)
            .get_mut(&other)
            .unwrap()
            .remote_approved = true;
        node.set_push_recipients(Some(vec![dest])).unwrap();
        node.on_push_answer(other, answer(PushAnswerStatus::Taken, url));
        assert_eq!(node.push_answers(), vec![(dest, true)]);
        // N3-3: dropped on receipt, not only left out of the list.
        assert!(!node.push().answers.contains_key(other.as_bytes()));
        // A new endpoint: nothing is confirmed until it is answered.
        node.set_push_recipients(None).unwrap();
        node.set_push_target(Some(t("https://push.example/up/new")))
            .unwrap();
        assert!(node.push_answers().is_empty());
        // Withdrawn: nothing to confirm.
        node.on_push_answer(
            dest,
            answer(PushAnswerStatus::Taken, "https://push.example/up/new"),
        );
        node.set_push_target(None).unwrap();
        assert!(node.push_answers().is_empty());
        // Forgetting the contact drops its answer.
        node.set_push_target(Some(t(url))).unwrap();
        node.on_push_answer(dest, answer(PushAnswerStatus::Taken, url));
        node.forget_push(&dest);
        assert!(node.push().answers.is_empty());
    }

    #[test]
    fn the_admitted_host_is_never_reached_at_a_link_local_address() {
        use std::net::IpAddr;
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for ok in ["127.0.0.1", "192.168.1.10", "10.0.0.2", "fd00::5", "::1"] {
            assert!(admitted_ip(&ip(ok), false), "{ok}");
        }
        for bad in [
            "169.254.169.254",
            "fe80::1",
            "::ffff:169.254.169.254",
            "0.0.0.0",
            "224.0.0.1",
        ] {
            assert!(!admitted_ip(&ip(bad), false), "{bad}");
        }
        // Plain HTTP: loopback only.
        assert!(admitted_ip(&ip("127.0.0.1"), true));
        assert!(admitted_ip(&ip("::1"), true));
        assert!(admitted_ip(&ip("::ffff:127.0.0.1"), true));
        for bad in ["192.168.1.10", "93.184.216.34", "fd00::5"] {
            assert!(!admitted_ip(&ip(bad), true), "{bad}");
        }
    }

    #[test]
    fn the_ring_setting_is_kept() {
        let s = PushState {
            ring: true,
            ..PushState::default()
        };
        assert!(PushState::decode(&s.encode().unwrap(), 0).unwrap().ring);
        let off = PushState::default();
        assert!(!PushState::decode(&off.encode().unwrap(), 0).unwrap().ring);
    }

    #[test]
    fn cover_wakeups_average_their_rate() {
        assert_eq!(next_dummy(5, 0), 0);
        let n = 4000;
        let total: u64 = (0..n).map(|_| next_dummy(0, 4)).sum();
        let mean = total as f64 / f64::from(n);
        let want = DAY_MS as f64 / 4.0;
        assert!((mean - want).abs() < want * 0.1, "mean gap {mean}");
        for _ in 0..1000 {
            let j = jitter();
            assert!((MIN_JITTER_MS..=MAX_JITTER_MS).contains(&j));
        }
    }

    /// Decrypts as the device (the user agent) would, RFC 8291 §3.
    fn decrypt(
        ua: ring::agreement::EphemeralPrivateKey,
        ua_public: &[u8],
        auth: &[u8; 16],
        body: &[u8],
    ) -> Vec<u8> {
        use ring::agreement::{ECDH_P256, UnparsedPublicKey, agree_ephemeral};
        let salt: [u8; 16] = body[..16].try_into().unwrap();
        let idlen = body[20] as usize;
        let as_public = &body[21..21 + idlen];
        let ecdh = agree_ephemeral(ua, &UnparsedPublicKey::new(&ECDH_P256, as_public), |s| {
            s.to_vec()
        })
        .unwrap();
        let (cek, nonce) = webpush_keys(&ecdh, auth, ua_public, as_public, &salt).unwrap();
        let key = ring::aead::LessSafeKey::new(
            ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, &cek).unwrap(),
        );
        let mut ct = body[21 + idlen..].to_vec();
        let pt = key
            .open_in_place(
                ring::aead::Nonce::assume_unique_for_key(nonce),
                ring::aead::Aad::empty(),
                &mut ct,
            )
            .unwrap();
        assert_eq!(pt.last(), Some(&2), "last-record delimiter");
        pt[..pt.len() - 1].to_vec()
    }

    #[test]
    fn webpush_wakeups_decrypt_and_all_look_alike() {
        let rng = ring::rand::SystemRandom::new();
        let ua = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng)
            .unwrap();
        let ua_public: [u8; 65] = ua
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let keys = WebPushKeys {
            p256dh: ua_public,
            auth: [3; 16],
        };
        let body = webpush_encrypt(&keys, b"hello").unwrap();
        assert_eq!(decrypt(ua, &ua_public, &keys.auth, &body), b"hello");
        assert_eq!(
            u32::from_be_bytes(body[16..20].try_into().unwrap()),
            RECORD_SIZE
        );

        let t = PushTarget {
            url: "https://push.example/x".into(),
            keys: Some(keys),
            dummies_per_day: 0,
            expires_ms: 0,
            ring: false,
        };
        let (a, enc) = wake_request(&t).unwrap();
        let (b, _) = wake_request(&t).unwrap();
        assert!(enc);
        assert_eq!(a.len(), b.len());
        assert_ne!(a, b);
        assert_eq!(a.len(), 16 + 4 + 1 + 65 + WAKE_CONTENT + 1 + 16);
        let plain = PushTarget { keys: None, ..t };
        let (c, enc) = wake_request(&plain).unwrap();
        assert!(!enc);
        assert_eq!(c.len(), WAKE_CONTENT);
    }

    #[test]
    fn state_round_trips_and_drops_expired() {
        let t = |u: &str| PushTarget {
            url: u.into(),
            keys: None,
            dummies_per_day: 2,
            expires_ms: 0,
            ring: false,
        };
        let mut s = PushState {
            own: Some(t("https://a.example/x")),
            withdrawn: false,
            ..PushState::default()
        };
        for (k, until, url) in [
            ([1; 32], 100, "https://b.example/y"),
            ([2; 32], 5000, "https://b.example/y"),
            // Taken by an older version: dropped now.
            ([3; 32], 5000, "http://127.0.0.1:2375/x"),
        ] {
            s.held.insert(
                k,
                Held {
                    target: t(url),
                    until_ms: until,
                    next_dummy_ms: 0,
                },
            );
        }
        let back = PushState::decode(&s.encode().unwrap(), 1000).unwrap();
        assert_eq!(back.own, s.own);
        assert_eq!(back.held.len(), 1);
        assert_eq!(back.held[&[2; 32]].target, t("https://b.example/y"));
        assert!(back.held[&[2; 32]].next_dummy_ms > 1000);
        assert!(back.allow.is_empty() && back.only.is_none());
    }

    #[test]
    fn the_allowlist_and_chosen_mailboxes_are_kept() {
        let t = |u: &str| PushTarget {
            url: u.into(),
            keys: None,
            dummies_per_day: 0,
            expires_ms: 0,
            ring: false,
        };
        let home = "http://127.0.0.1:2586/up/";
        let mut s = PushState {
            // Ours, for chosen mailboxes only: any host, with keys.
            own: Some(PushTarget {
                keys: Some(WebPushKeys {
                    p256dh: [4; 65],
                    auth: [1; 16],
                }),
                ..t("https://192.168.1.10/up/me")
            }),
            allow: vec![AllowedPush::parse(home).unwrap()],
            only: Some(vec![[1; 32], [9; 32]]),
            ..PushState::default()
        };
        for (k, url) in [
            ([1; 32], "http://127.0.0.1:2586/up/a"),
            // Not admitted by the list: dropped.
            ([2; 32], "http://127.0.0.1:2375/x"),
            ([3; 32], "https://b.example/y"),
        ] {
            s.held.insert(
                k,
                Held {
                    target: t(url),
                    until_ms: 5000,
                    next_dummy_ms: 0,
                },
            );
        }
        let back = PushState::decode(&s.encode().unwrap(), 1000).unwrap();
        assert_eq!(back.own, s.own);
        assert_eq!(back.allow, s.allow);
        assert_eq!(back.only, s.only);
        let mut kept: Vec<_> = back.held.keys().copied().collect();
        kept.sort_unstable();
        assert_eq!(kept, vec![[1; 32], [3; 32]]);

        // Without the list, the one at home goes too; and our own private
        // endpoint, once it would go to every contact, isn't taken back.
        s.allow.clear();
        s.only = None;
        let back = PushState::decode(&s.encode().unwrap(), 1000).unwrap();
        assert_eq!(back.held.keys().collect::<Vec<_>>(), vec![&[3; 32]]);
        assert_eq!(back.own, None);
    }

    #[test]
    fn only_chosen_mailboxes_get_it() {
        let a = threnody_core::Identity::generate().public();
        let b = threnody_core::Identity::generate().public();
        assert!(gets(None, &a) && gets(None, &b));
        let only = vec![*a.as_bytes()];
        assert!(gets(Some(&only), &a));
        assert!(!gets(Some(&only), &b));
    }
}
