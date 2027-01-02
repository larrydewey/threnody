//! Deposit grants and mailbox hints (Appendix H, *Mailbox hints*), and
//! rings: prompt wake-ups for calls (Appendix R, *Rings*).
//!
//! **Grants.** A mailbox M keeps, for each mutually approved contact L that
//! asks (`mailbox` op 5), a random *grant key* for L alone. A deposit or a
//! ring for L whose onion tag was made with it is taken over any circuit,
//! as one tagged with M's deposit key is, but only for L, and only into
//! part of L's places ([`crate::mailbox::MAX_GRANTED_MESSAGES`]) with a
//! daily budget ([`GRANTED_PER_DAY`]). M learns from it what it learns from
//! any anonymous deposit: that someone L chose left something for L, when,
//! and roughly how large. L can have the key replaced at any time, which
//! ends every hint it handed out: at once if M is connected, else at M's
//! next session with L. A key works for at most [`MAX_HINT_MS`] after M
//! made it, whatever its holders do; M makes a new one for L once the old
//! one is half that age, and the old one still works until it runs out.
//!
//! **Hints.** L passes the key on, with M's meeting points (never M's
//! address), to the contacts it chooses (op 8). Such a contact C, with no
//! session to L and no mailbox in common, deposits at M through a circuit
//! that ends at M's meeting point.
//!
//! **Rings.** A caller with no session to the callee asks the callee's
//! mailboxes to ring it (ops 6 and 7, or a `RING` cell over a circuit). A
//! mailbox holding the callee's ring-enabled endpoint wakes it at once,
//! inside the hourly cap ([`Node::ring_now`]); the woken phone dials its
//! contacts, the caller among them, and the call rings once that session
//! is up.

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use const_cbor::Decoder;
use threnody_core::cbor::{self, finish, fixed_bytes, read_map};
use threnody_core::grant::{MAX_HINT_MS, MailboxHint};
use threnody_core::message::{FEATURE_HINTS, FEATURE_RING};
use threnody_core::{AppMessage, PublicIdentity, now_ms};
use tokio::sync::oneshot;

use crate::error::{NetError, Result};
use crate::mailbox::{DepositStatus, MailboxMsg};
use crate::node::{Event, Node, lock};

/// Deposits under one recipient's grant key that we, as its mailbox, start
/// taking in a day. Each also needs one of the recipient's granted places.
pub const GRANTED_PER_DAY: u32 = 50;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// A grant key older than this is replaced at the recipient's next ask
/// (or at once, while it is connected), so the hints it hands out always
/// have at least this long left.
const REFRESH_MS: u64 = MAX_HINT_MS / 2;
/// Stand-ins for anonymous callers in the ring budget: all of our contacts
/// ringing over circuits share one, and all holders of a recipient's grant
/// key another (we can't tell them apart).
pub(crate) const ANON_CONTACT_CALLER: [u8; 32] = [0xa0; 32];
pub(crate) const GRANTED_CALLER: [u8; 32] = [0xb0; 32];
/// How long a caller waits for a mailbox's answer to a ring over a session.
const RING_ANSWER_WAIT: Duration = Duration::from_secs(10);
/// A caller still not connected this long after its first rings asks once
/// more (each caller may ring a device once every
/// [`crate::push::RING_GAP_MS`]).
pub const RING_AGAIN: Duration = Duration::from_secs(25);
const STATE: &str = "mailbox-grants";
const STATE_VERSION: u64 = 1;

/// What a mailbox (or the caller itself, holding the endpoint) did with a
/// ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingStatus {
    /// The device was woken.
    Rang = 0,
    /// It is connected to the mailbox now, so it wasn't woken.
    Connected = 1,
    /// The ring budget for this device (or this caller) is spent.
    Budget = 2,
    /// The device gave the mailbox no endpoint.
    NoEndpoint = 3,
    /// Not taken: the device doesn't allow rings, the caller or the device
    /// isn't the mailbox's contact, or the tag was wrong.
    Declined = 4,
}

impl RingStatus {
    pub(crate) fn from_wire(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Rang,
            1 => Self::Connected,
            2 => Self::Budget,
            3 => Self::NoEndpoint,
            4 => Self::Declined,
            _ => return None,
        })
    }

    /// A short name: `rang`, `connected`, `budget`, `no_endpoint`, `declined`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rang => "rang",
            Self::Connected => "connected",
            Self::Budget => "budget",
            Self::NoEndpoint => "no_endpoint",
            Self::Declined => "declined",
        }
    }
}

/// Who gets our mailbox hints ([`Node::set_mailbox_hints`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum HintAudience {
    /// Nobody (the default).
    #[default]
    Nobody,
    /// These mutually approved contacts.
    Chosen(Vec<PublicIdentity>),
    /// Every mutually approved contact.
    Everyone,
}

/// What [`Node::mailbox_hints`] reports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MailboxHints {
    /// The mailbox contacts are told to leave messages at.
    pub mailbox: Option<PublicIdentity>,
    pub audience: HintAudience,
    /// The mailbox gave us a grant with a meeting point, so hints go out.
    pub ready: bool,
}

/// Who gets our hints, as kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum Audience {
    #[default]
    Nobody,
    Chosen(Vec<[u8; 32]>),
    Everyone,
}

impl Audience {
    fn gets(&self, peer: &PublicIdentity) -> bool {
        match self {
            Self::Nobody => false,
            Self::Chosen(c) => c.binary_search(peer.as_bytes()).is_ok(),
            Self::Everyone => true,
        }
    }

    /// Whether everyone `self` gives hints to, `new` does too.
    fn covered_by(&self, new: &Self) -> bool {
        match (self, new) {
            (Self::Nobody, _) | (_, Self::Everyone) => true,
            (_, Self::Nobody) | (Self::Everyone, Self::Chosen(_)) => false,
            (Self::Chosen(o), Self::Chosen(n)) => o.iter().all(|k| n.binary_search(k).is_ok()),
        }
    }
}

/// A grant key we gave a contact, as its mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Given {
    key: [u8; 32],
    epoch: u32,
    /// When we made it: it works for [`MAX_HINT_MS`] from then, whatever
    /// the contacts holding it do.
    since_ms: u64,
    /// The key this one replaced because of its age (never one replaced
    /// on request), with when that one was made: the hints already handed
    /// out with it still work until it runs out.
    prev: Option<([u8; 32], u64)>,
}

impl Given {
    fn new(epoch: u32, now: u64) -> Self {
        Self {
            key: threnody_core::crypto::random_bytes(),
            epoch,
            since_ms: now,
            prev: None,
        }
    }

    /// The keys that still work at `now`: the current one and the one it
    /// replaced for its age, each while younger than [`MAX_HINT_MS`].
    fn live(&self, now: u64) -> [Option<[u8; 32]>; 2] {
        let fresh = |since: u64| now.saturating_sub(since) < MAX_HINT_MS;
        [
            fresh(self.since_ms).then_some(self.key),
            self.prev.filter(|(_, since)| fresh(*since)).map(|(k, _)| k),
        ]
    }
}

#[derive(Default)]
pub(crate) struct GrantState {
    /// As a mailbox: the grant key of each contact that asked for one.
    given: HashMap<[u8; 32], Given>,
    /// As a mailbox: when each granted deposit per recipient started, over
    /// the last day ([`GRANTED_PER_DAY`]). Kept with the state, so a
    /// restart doesn't refill it.
    budget: HashMap<[u8; 32], Vec<u64>>,
    /// As a recipient: the mailbox our hints name, who gets them, and the
    /// grant it gave us (the hint, ready to pass on).
    mailbox: Option<[u8; 32]>,
    audience: Audience,
    grant: Option<MailboxHint>,
    /// Mailboxes to ask for a new grant key at their next session: the
    /// old key went to contacts that should no longer have it.
    rotate_at: BTreeSet<[u8; 32]>,
    /// For a mailbox in `rotate_at`, the key it is to replace, if we know
    /// it: an answer still carrying that key (one that crossed our ask)
    /// doesn't end the wait.
    stale: HashMap<[u8; 32], [u8; 32]>,
    /// Some contact that had a hint of ours no longer gets one: tell
    /// those in `told` that are left out to forget it.
    withdrawn: bool,
    /// Contacts we sent a hint to and haven't since told to forget it.
    told: BTreeSet<[u8; 32]>,
    /// A state saved before `told` was kept, with hints on: we don't know
    /// who got one, so forgetting any contact the audience covers ends the
    /// key (N-3). Cleared when the key is next replaced on request.
    told_unknown: bool,
    /// As a contact: the hints others gave us.
    held: HashMap<[u8; 32], MailboxHint>,
    /// As a caller: rings waiting for their answers, by ref. In memory.
    ringing: HashMap<u64, oneshot::Sender<RingStatus>>,
}

impl GrantState {
    pub(crate) fn encode(&self) -> threnody_core::Result<Vec<u8>> {
        let grant = self.grant.as_ref().map(MailboxHint::encode).transpose()?;
        let held: Vec<([u8; 32], Vec<u8>)> = self
            .held
            .iter()
            .filter_map(|(k, h)| h.encode().ok().map(|b| (*k, b)))
            .collect();
        let size = 160
            + self.given.len() * 140
            + self.told.len() * 34
            + self.stale.len() * 70
            + self
                .budget
                .values()
                .map(|v| 40 + v.len() * 9)
                .sum::<usize>()
            + match &self.audience {
                Audience::Chosen(c) => c.len() * 34,
                _ => 0,
            }
            + grant.as_ref().map_or(0, Vec::len)
            + self.rotate_at.len() * 34
            + held.iter().map(|(_, b)| b.len() + 40).sum::<usize>();
        cbor::to_vec(size, |e| {
            e.map_len(
                9 + usize::from(self.told_unknown)
                    + usize::from(self.mailbox.is_some())
                    + usize::from(matches!(self.audience, Audience::Chosen(_)))
                    + usize::from(grant.is_some()),
            )?;
            e.u8(0)?.u64(STATE_VERSION)?;
            e.u8(1)?.array_len(self.given.len())?;
            for (to, g) in &self.given {
                e.array_len(if g.prev.is_some() { 6 } else { 4 })?
                    .bytes(to)?
                    .bytes(&g.key)?
                    .u32(g.epoch)?
                    .u64(g.since_ms)?;
                if let Some((k, since)) = &g.prev {
                    e.bytes(k)?.u64(*since)?;
                }
            }
            if let Some(m) = &self.mailbox {
                e.u8(2)?.bytes(m)?;
            }
            e.u8(3)?.u8(match self.audience {
                Audience::Nobody => 0,
                Audience::Chosen(_) => 1,
                Audience::Everyone => 2,
            })?;
            if let Audience::Chosen(c) = &self.audience {
                e.u8(4)?.array_len(c.len())?;
                for k in c {
                    e.bytes(k)?;
                }
            }
            if let Some(g) = &grant {
                e.u8(5)?.bytes(g)?;
            }
            e.u8(6)?.array_len(self.rotate_at.len())?;
            for k in &self.rotate_at {
                e.bytes(k)?;
            }
            e.u8(7)?.bool(self.withdrawn)?;
            e.u8(8)?.array_len(held.len())?;
            for (k, b) in &held {
                e.array_len(2)?.bytes(k)?.bytes(b)?;
            }
            e.u8(9)?.array_len(self.told.len())?;
            for k in &self.told {
                e.bytes(k)?;
            }
            e.u8(10)?.array_len(self.stale.len())?;
            for (m, k) in &self.stale {
                e.array_len(2)?.bytes(m)?.bytes(k)?;
            }
            e.u8(11)?.array_len(self.budget.len())?;
            for (to, times) in &self.budget {
                e.array_len(2)?.bytes(to)?.array_len(times.len())?;
                for t in times {
                    e.u64(*t)?;
                }
            }
            if self.told_unknown {
                e.u8(12)?.bool(true)?;
            }
            Ok(())
        })
    }

    pub(crate) fn decode(b: &[u8], now: u64) -> threnody_core::Result<Self> {
        let mut me = Self::default();
        let mut dec = Decoder::new(b);
        let (mut ver, mut kind, mut chosen, mut has_told) = (None, 0u8, Vec::new(), false);
        read_map(&mut dec, |k, d| {
            match k {
                0 => ver = Some(d.u64()?),
                1 => {
                    for _ in 0..d.array_len()? {
                        let n = d.array_len()?;
                        if !matches!(n, 3 | 4 | 6) {
                            return Err(threnody_core::Error::Malformed("grant entry"));
                        }
                        let to = fixed_bytes::<32>(d)?;
                        let key = fixed_bytes::<32>(d)?;
                        let epoch = d.u32()?;
                        // One kept before keys had an age has run out: it
                        // is replaced at the recipient's next ask.
                        let since_ms = if n > 3 { d.u64()? } else { 0 };
                        let prev = if n == 6 {
                            Some((fixed_bytes::<32>(d)?, d.u64()?))
                        } else {
                            None
                        };
                        me.given.insert(
                            to,
                            Given {
                                key,
                                epoch,
                                since_ms,
                                prev,
                            },
                        );
                    }
                }
                2 => me.mailbox = Some(fixed_bytes::<32>(d)?),
                3 => kind = d.u8()?,
                4 => {
                    for _ in 0..d.array_len()? {
                        chosen.push(fixed_bytes::<32>(d)?);
                    }
                }
                // One this version can't read is dropped; the mailbox
                // sends it again at the next session.
                5 => me.grant = MailboxHint::decode(d.bytes()?).ok(),
                6 => {
                    for _ in 0..d.array_len()? {
                        me.rotate_at.insert(fixed_bytes::<32>(d)?);
                    }
                }
                7 => me.withdrawn = d.bool()?,
                8 => {
                    for _ in 0..d.array_len()? {
                        if d.array_len()? != 2 {
                            return Err(threnody_core::Error::Malformed("hint entry"));
                        }
                        let from = fixed_bytes::<32>(d)?;
                        if let Ok(h) = MailboxHint::decode(d.bytes()?)
                            && h.expires_ms > now
                        {
                            me.held.insert(from, h);
                        }
                    }
                }
                9 => {
                    has_told = true;
                    for _ in 0..d.array_len()? {
                        me.told.insert(fixed_bytes::<32>(d)?);
                    }
                }
                10 => {
                    for _ in 0..d.array_len()? {
                        if d.array_len()? != 2 {
                            return Err(threnody_core::Error::Malformed("stale grant entry"));
                        }
                        let m = fixed_bytes::<32>(d)?;
                        me.stale.insert(m, fixed_bytes::<32>(d)?);
                    }
                }
                11 => {
                    for _ in 0..d.array_len()? {
                        if d.array_len()? != 2 {
                            return Err(threnody_core::Error::Malformed("grant budget entry"));
                        }
                        let to = fixed_bytes::<32>(d)?;
                        let n = d.array_len()?;
                        if n > GRANTED_PER_DAY as usize {
                            return Err(threnody_core::Error::Malformed("grant budget entry"));
                        }
                        let mut times = Vec::with_capacity(n);
                        for _ in 0..n {
                            let t = d.u64()?;
                            if now.saturating_sub(t) < DAY_MS {
                                times.push(t);
                            }
                        }
                        if !times.is_empty() {
                            me.budget.insert(to, times);
                        }
                    }
                }
                12 => me.told_unknown = d.bool()?,
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&dec)?;
        if ver != Some(STATE_VERSION) {
            return Err(threnody_core::Error::Malformed("grant state version"));
        }
        chosen.sort_unstable();
        chosen.dedup();
        me.audience = match kind {
            1 => Audience::Chosen(chosen),
            2 => Audience::Everyone,
            _ => Audience::Nobody,
        };
        // Saved before `told` was kept: hints may have gone to anyone the
        // audience covers.
        if !has_told && me.mailbox.is_some() && me.audience != Audience::Nobody {
            me.told_unknown = true;
        }
        Ok(me)
    }
}

impl GrantState {
    /// Ends the key our hints through mailbox `m` carry: `m` is asked for a
    /// new one at once or at its next session, and until it answers with a
    /// key other than the one ended, no hint goes out.
    fn rotate(&mut self, m: [u8; 32]) {
        if let Some(g) = self.grant.take_if(|g| g.mailbox == m) {
            self.stale.insert(m, g.key);
        }
        self.rotate_at.insert(m);
        // Every hint handed out so far ends with the key.
        self.told_unknown = false;
    }
}

/// Whether `m` tells a contact to forget our endpoint or our hint: such a
/// message must reach it, so it is tracked (acknowledged, and sent again
/// at each session until it is), wherever it is sent (N-2).
pub(crate) fn is_withdrawal(m: &AppMessage) -> bool {
    match m {
        // A holder's answer decodes as an empty `PushReg` too (N3-6).
        AppMessage::Push(b) => {
            !matches!(threnody_core::push::PushAnswer::decode(b), Ok(Some(_)))
                && matches!(
                    threnody_core::push::PushReg::decode(b),
                    Ok(threnody_core::push::PushReg(None))
                )
        }
        AppMessage::Mailbox(b) => {
            matches!(MailboxMsg::decode(b), Ok(MailboxMsg::Hint { hint: None }))
        }
        _ => false,
    }
}

/// `m` for `peer`'s session setup: tracked if it is a withdrawal
/// ([`is_withdrawal`]), else as it is.
pub(crate) fn track_withdrawal(node: &Node, peer: &PublicIdentity, m: AppMessage) -> AppMessage {
    if is_withdrawal(&m) {
        node.shared
            .delivery(|d| d.track(peer, m, crate::delivery::Tag::NONE))
    } else {
        m
    }
}

fn fresh_ref() -> u64 {
    u64::from_le_bytes(threnody_core::crypto::random_bytes())
}

impl Node {
    fn grants(&self) -> std::sync::MutexGuard<'_, GrantState> {
        lock(&self.shared.grants)
    }

    /// Saves `s`; whether that worked.
    fn persist_grants(&self, s: &GrantState) -> bool {
        let r = s
            .encode()
            .and_then(|b| self.shared.home.save_state(self.identity_ref(), STATE, &b));
        if let Err(e) = &r {
            eprintln!("threnody: failed to save {STATE}: {e}");
        }
        r.is_ok()
    }

    pub(crate) fn load_grants(&self) {
        let state = self
            .shared
            .home
            .load_state(self.identity_ref(), STATE)
            .ok()
            .flatten()
            .and_then(|b| GrantState::decode(&b, now_ms()).ok());
        if let Some(s) = state {
            *self.grants() = s;
        }
    }

    /// `peer` is no longer mutually approved (or is gone): the grant key we
    /// gave it, the hint it gave us, and the grant it gave us as our hint
    /// mailbox all go. Should it come back, it gets a new key. If we sent
    /// it our hint, the key in that hint ends too: our mailbox is asked
    /// to replace it, and those still chosen get the new one.
    pub(crate) fn forget_grants(&self, peer: &PublicIdentity) {
        let ask = {
            let mut s = self.grants();
            let k = peer.as_bytes();
            let mut changed = s.given.remove(k).is_some() | s.held.remove(k).is_some();
            if s.mailbox.as_ref() == Some(k) && s.grant.take().is_some() {
                changed = true;
            }
            changed |= s.budget.remove(k).is_some();
            // Every hint goes through `hint_message_for`, which records
            // who got one, so a contact never sent one (a declined request,
            // say) costs every other holder nothing.
            let unknown = s.told_unknown && s.audience.gets(peer);
            let told = s.told.remove(k) | unknown;
            let ask = match s.mailbox {
                Some(m) if told && m != *k => {
                    s.rotate(m);
                    s.withdrawn = true;
                    changed = true;
                    Some(m)
                }
                _ => None,
            };
            changed |= told;
            if changed {
                self.persist_grants(&s);
            }
            ask
        };
        if let Some(m) = ask {
            self.ask_mailbox_now(&m);
        }
    }

    /// Sends mailbox `m` what it should hear about our grant (an ask for a
    /// new key, say), if it is connected now; else it hears at its next
    /// session.
    fn ask_mailbox_now(&self, m: &[u8; 32]) {
        if let Ok(m) = PublicIdentity::from_bytes(m)
            && self.sessions().iter().any(|x| x.peer == m)
        {
            for msg in self.mailbox_extras_for(&m) {
                let _ = self.send(&m, msg);
            }
        }
    }

    // ----- As a mailbox -----

    /// The grant key we gave `to`, if it still works.
    #[cfg(test)]
    pub(crate) fn grant_key(&self, to: &[u8; 32]) -> Option<[u8; 32]> {
        self.grant_keys(to)[0]
    }

    /// The grant keys for `to` that still work: the current one, and the
    /// one it replaced for its age (each for [`MAX_HINT_MS`] after we made
    /// it).
    pub(crate) fn grant_keys(&self, to: &[u8; 32]) -> [Option<[u8; 32]>; 2] {
        self.grants()
            .given
            .get(to)
            .map_or([None, None], |g| g.live(now_ms()))
    }

    /// Whether another deposit under `to`'s grant key may start: fewer
    /// than [`GRANTED_PER_DAY`] in the last day. Counts nothing.
    pub(crate) fn granted_deposit_room(&self, to: &[u8; 32]) -> bool {
        let now = now_ms();
        self.grants().budget.get(to).is_none_or(|t| {
            t.iter()
                .filter(|&&t| now.saturating_sub(t) < DAY_MS)
                .count()
                < GRANTED_PER_DAY as usize
        })
    }

    /// Whether another deposit under `to`'s grant key may start
    /// ([`GRANTED_PER_DAY`] in any day); counts it if so. Call it only once
    /// the deposit is starting, so a declined one costs nothing.
    pub(crate) fn granted_deposit_allowed(&self, to: &[u8; 32]) -> bool {
        let now = now_ms();
        let mut s = self.grants();
        let times = s.budget.entry(*to).or_default();
        times.retain(|&t| now.saturating_sub(t) < DAY_MS);
        if times.len() >= GRANTED_PER_DAY as usize {
            return false;
        }
        times.push(now);
        self.persist_grants(&s);
        true
    }

    /// How many deposits under `to`'s grant key started in the last day.
    #[cfg(test)]
    pub(crate) fn granted_today(&self, to: &[u8; 32]) -> usize {
        let now = now_ms();
        self.grants().budget.get(to).map_or(0, |t| {
            t.iter()
                .filter(|&&t| now.saturating_sub(t) < DAY_MS)
                .count()
        })
    }

    /// Makes `to`'s grant key look `by_ms` older (tests of its lifetime).
    #[cfg(test)]
    pub(crate) fn age_grant(&self, to: &[u8; 32], by_ms: u64) {
        if let Some(g) = self.grants().given.get_mut(to) {
            g.since_ms = g.since_ms.saturating_sub(by_ms);
            if let Some((_, since)) = &mut g.prev {
                *since = since.saturating_sub(by_ms);
            }
        }
    }

    /// How many contacts hold a grant key of ours.
    pub fn grants_given(&self) -> usize {
        self.grants().given.len()
    }

    /// A mutually approved contact asks us, as its mailbox, for a grant
    /// key: a new one with `rotate`, which ends the old one at once (and
    /// the deposits under it still under way). A key half its lifetime old
    /// is replaced too, but the old one then works until it runs out.
    pub(crate) fn on_grant_ask(&self, from: PublicIdentity, rotate: bool) {
        if self.is_persona() || !self.shared.mutual(&from) || from == self.identity() {
            return;
        }
        let now = now_ms();
        let saved = {
            let mut s = self.grants();
            let old = s.given.get(from.as_bytes()).cloned();
            let renew = old
                .as_ref()
                .is_none_or(|g| rotate || now.saturating_sub(g.since_ms) >= REFRESH_MS);
            if renew {
                let epoch = old.as_ref().map_or(0, |g| g.epoch.saturating_add(1));
                let mut g = Given::new(epoch, now);
                if !rotate {
                    g.prev = old
                        .filter(|o| now.saturating_sub(o.since_ms) < MAX_HINT_MS)
                        .map(|o| (o.key, o.since_ms));
                }
                s.given.insert(*from.as_bytes(), g);
                self.persist_grants(&s)
            } else {
                true
            }
        };
        if rotate {
            self.drop_granted_deposits(from.as_bytes());
        }
        // A new key we couldn't save would come back as the old one after
        // a restart: say nothing, so the contact asks again next time.
        if !saved {
            self.emit(Event::ReachNote {
                note: format!(
                    "couldn't save a new grant key for {}; not handing it out",
                    from.fingerprint()
                ),
            });
            return;
        }
        if let Some(m) = self.grant_answer(&from) {
            let _ = self.send(&from, m);
        }
    }

    /// Keeps the grant keys of contacts connected now fresh: one half its
    /// lifetime old is replaced and sent, so the hints they hand out never
    /// run out while they stay connected.
    pub(crate) fn grants_upkeep(&self) {
        let now = now_ms();
        let due: Vec<[u8; 32]> = self
            .grants()
            .given
            .iter()
            .filter(|(_, g)| now.saturating_sub(g.since_ms) >= REFRESH_MS)
            .map(|(k, _)| *k)
            .collect();
        if due.is_empty() {
            return;
        }
        for sess in self.sessions() {
            if due.contains(sess.peer.as_bytes()) && self.supports(&sess.peer, FEATURE_HINTS) {
                self.on_grant_ask(sess.peer, false);
            }
        }
    }

    /// Our grant for `to`, as the hint it passes on: with our meeting
    /// points, or none while we have none to offer.
    fn grant_answer(&self, to: &PublicIdentity) -> Option<AppMessage> {
        let given = self.grants().given.get(to.as_bytes()).cloned()?;
        let meetings = self.own_meetings();
        let now = now_ms();
        // The hint runs out when the key does.
        let expires_ms = given.since_ms.saturating_add(MAX_HINT_MS);
        // Whether a key the contact had before still works (N-1): it is
        // waiting for a replacement on request only once this is false.
        let older = Some(given.live(now)[1].is_some());
        let hint = (!meetings.is_empty() && expires_ms > now)
            .then(|| MailboxHint {
                mailbox: *self.identity().as_bytes(),
                meetings,
                key: given.key,
                epoch: given.epoch,
                expires_ms,
            })
            .and_then(|h| h.encode().ok());
        MailboxMsg::Grant { hint, older }
            .encode()
            .ok()
            .map(AppMessage::Mailbox)
    }

    /// Our meeting point changed: contacts holding a grant of ours that are
    /// connected now get the new hint at once, the rest at their next ask.
    pub(crate) fn grants_meeting_changed(&self) {
        let holders: Vec<[u8; 32]> = self.grants().given.keys().copied().collect();
        if holders.is_empty() {
            return;
        }
        for sess in self.sessions() {
            if holders.contains(sess.peer.as_bytes())
                && self.shared.mutual(&sess.peer)
                && let Some(m) = self.grant_answer(&sess.peer)
            {
                let _ = self.send(&sess.peer, m);
            }
        }
    }

    /// A ring request over `from`'s own session, for `to`: answered with
    /// what we did. Only between our own mutually approved contacts; `from`
    /// need not be `to`'s contact (we can't tell), as over a circuit. The
    /// answer never says whether `to` is connected to us now, and costs
    /// the caller's budget either way ([`Node::ring_now`]).
    pub(crate) fn on_ring(&self, from: PublicIdentity, to: [u8; 32], reference: u64) {
        let status = match PublicIdentity::from_bytes(&to) {
            Ok(dest) if self.shared.mutual(&from) && dest != from => {
                self.ring_now(&dest, *from.as_bytes())
            }
            _ => RingStatus::Declined,
        };
        self.emit(Event::ReachNote {
            note: format!(
                "ring from {} for a contact: {}",
                from.fingerprint(),
                status.as_str()
            ),
        });
        self.mailbox_send(
            &from,
            &MailboxMsg::Rang {
                to,
                status,
                reference,
            },
        );
    }

    // ----- As a recipient -----

    /// Tells chosen contacts where to leave messages for us when they
    /// can't reach us or any mailbox they share with us: at `mailbox`, a
    /// mutually approved contact that holds messages for us (a household's
    /// mailbox at home), which reaches it at its meeting point (Appendix
    /// H, *Mailbox hints*). `audience` says who: nobody (the default),
    /// chosen contacts, or every mutually approved contact. Anonymous
    /// identities never send hints.
    ///
    /// What it reveals: to the mailbox, no more than an anonymous deposit
    /// does (someone we chose left something for us, when, how large); to
    /// those contacts, the mailbox's identity key and its meeting point at
    /// a volunteer relay, never its address. The grant key in the hint is
    /// good only for deposits and rings addressed to us.
    ///
    /// Whenever someone who might have a hint no longer gets one (the
    /// audience shrinks, the mailbox changes, or hints are turned off),
    /// the mailbox is asked to replace the key, which ends every hint
    /// handed out; those still chosen get the new one.
    pub fn set_mailbox_hints(
        &self,
        mailbox: Option<PublicIdentity>,
        audience: HintAudience,
    ) -> Result<()> {
        if self.is_persona() && mailbox.is_some() && audience != HintAudience::Nobody {
            return Err(NetError::NotAllowed(
                "anonymous identities never send mailbox hints".into(),
            ));
        }
        if let Some(m) = &mailbox
            && (*m == self.identity() || !self.shared.mutual(m))
        {
            return Err(NetError::NotAllowed(
                "the mailbox must be a mutually approved contact".into(),
            ));
        }
        let new_audience = match audience {
            HintAudience::Nobody => Audience::Nobody,
            HintAudience::Everyone => Audience::Everyone,
            HintAudience::Chosen(c) => {
                let mut keys: Vec<[u8; 32]> = c.iter().map(|p| *p.as_bytes()).collect();
                keys.sort_unstable();
                keys.dedup();
                Audience::Chosen(keys)
            }
        };
        let new_mailbox = mailbox.map(|m| *m.as_bytes());
        let (old_audience, old_mailbox) = {
            let mut s = self.grants();
            if s.mailbox == new_mailbox && s.audience == new_audience {
                return Ok(());
            }
            let old_audience = std::mem::replace(&mut s.audience, new_audience.clone());
            let old_mailbox = std::mem::replace(&mut s.mailbox, new_mailbox);
            // Hints went out under the old key: if anyone who may have one
            // is left out now, or they named another mailbox, end it.
            let shrunk = old_mailbox.is_some()
                && (old_mailbox != new_mailbox || !old_audience.covered_by(&new_audience));
            if shrunk {
                s.withdrawn = true;
                if let Some(m) = old_mailbox {
                    s.rotate(m);
                }
            }
            if old_mailbox != new_mailbox {
                s.grant = None;
            }
            self.persist_grants(&s);
            (old_audience, old_mailbox)
        };
        // Those connected now hear at once: the mailbox gets asked (for a
        // new key if need be), the newly left out are told to forget it,
        // the rest get the hint if there is one.
        for sess in self.sessions() {
            let peer = sess.peer;
            if !self.shared.mutual(&peer) {
                continue;
            }
            let was = old_mailbox.is_some() && old_audience.gets(&peer);
            let is = new_mailbox.is_some() && new_audience.gets(&peer);
            let ask = Some(*peer.as_bytes()) == new_mailbox
                || self.grants().rotate_at.contains(peer.as_bytes());
            if ask || was != is {
                for m in self.mailbox_extras_for(&peer) {
                    let _ = self.send(&peer, m);
                }
            }
        }
        Ok(())
    }

    /// Ends every hint we handed out: the mailbox replaces our grant key
    /// (now, or at its next session), and contacts still chosen get the
    /// new hint.
    pub fn revoke_mailbox_hints(&self) {
        let mailbox = {
            let mut s = self.grants();
            let Some(m) = s.mailbox else { return };
            s.rotate(m);
            s.grant = None;
            self.persist_grants(&s);
            m
        };
        self.ask_mailbox_now(&mailbox);
    }

    /// Our hint settings ([`Node::set_mailbox_hints`]).
    pub fn mailbox_hints(&self) -> MailboxHints {
        let s = self.grants();
        MailboxHints {
            mailbox: s.mailbox.and_then(|m| PublicIdentity::from_bytes(&m).ok()),
            audience: match &s.audience {
                Audience::Nobody => HintAudience::Nobody,
                Audience::Everyone => HintAudience::Everyone,
                Audience::Chosen(c) => HintAudience::Chosen(
                    c.iter()
                        .filter_map(|k| PublicIdentity::from_bytes(k).ok())
                        .collect(),
                ),
            },
            ready: s.grant.as_ref().is_some_and(|g| g.expires_ms > now_ms()),
        }
    }

    /// What goes to `peer` at the start of a session (and when settings
    /// change) about grants and hints: our ask to the mailbox our hints
    /// name (or one whose key we want replaced), and our hint, or its
    /// withdrawal, to a contact.
    pub(crate) fn mailbox_extras_for(&self, peer: &PublicIdentity) -> Vec<AppMessage> {
        if self.is_persona()
            || !self.shared.mutual(peer)
            || *peer == self.identity()
            || !self.supports(peer, FEATURE_HINTS)
        {
            return Vec::new();
        }
        let ask = {
            let s = self.grants();
            let k = peer.as_bytes();
            (s.mailbox.as_ref() == Some(k) || s.rotate_at.contains(k))
                .then(|| s.rotate_at.contains(k))
        };
        let ask = ask.and_then(|rotate| {
            MailboxMsg::GrantAsk { rotate }
                .encode()
                .ok()
                .map(AppMessage::Mailbox)
        });
        ask.into_iter().chain(self.hint_message_for(peer)).collect()
    }

    /// [`Node::mailbox_extras_for`], for a session's setup: a withdrawal
    /// is tracked, so it goes again at each session until the contact
    /// acknowledges it (N-2).
    pub(crate) fn mailbox_setup_for(&self, peer: &PublicIdentity) -> Vec<AppMessage> {
        self.mailbox_extras_for(peer)
            .into_iter()
            .map(|m| track_withdrawal(self, peer, m))
            .collect()
    }

    /// Our hint for `peer`, its withdrawal if we sent `peer` one and it no
    /// longer gets it, or nothing. Never for the mailbox itself, and no
    /// withdrawal to a contact that never had a hint: that would tell it we
    /// use hints and left it out.
    fn hint_message_for(&self, peer: &PublicIdentity) -> Option<AppMessage> {
        let mut s = self.grants();
        let k = peer.as_bytes();
        if s.mailbox.as_ref() == Some(k) {
            return None;
        }
        let gets = s.mailbox.is_some() && s.audience.gets(peer);
        let hint = s
            .grant
            .as_ref()
            .filter(|g| gets && g.expires_ms > now_ms() && g.mailbox != *k)
            .and_then(|g| g.encode().ok());
        let changed = if hint.is_some() {
            s.told.insert(*k)
        } else if s.withdrawn && s.told.contains(k) {
            s.told.remove(k)
        } else {
            return None;
        };
        if changed {
            self.persist_grants(&s);
        }
        drop(s);
        // A withdrawal still waiting for `peer` is stale now: were it to
        // arrive after this hint, `peer` would drop the hint (N3-1).
        if hint.is_some() {
            self.shared.delivery(|d| {
                d.drop_withdrawals(peer, |m| matches!(m, AppMessage::Mailbox(_)));
            });
        }
        MailboxMsg::Hint { hint }
            .encode()
            .ok()
            .map(AppMessage::Mailbox)
    }

    /// Our hint mailbox's grant (or none, while it has no meeting point).
    /// `older`: whether the mailbox says a key it gave us before still
    /// works (`None` from a mailbox too old to say).
    pub(crate) fn on_grant(&self, from: PublicIdentity, hint: Option<&[u8]>, older: Option<bool>) {
        let hint = hint.and_then(|b| MailboxHint::decode(b).ok());
        let changed = {
            let mut s = self.grants();
            let k = *from.as_bytes();
            let hint = hint.filter(|h| h.mailbox == k);
            // A replacement we asked for has happened only once the box
            // answers with a key other than the one to end: an answer that
            // crossed our ask still carries it, and is not used. A box that
            // says an older key still works renewed the key for its age,
            // keeping the old one (N-1): our ask is still to come, or was
            // lost, so we keep asking. Only an old box, which can't say,
            // is taken at its new key.
            let mut rotated = false;
            if s.rotate_at.contains(&k) {
                match &hint {
                    Some(h) if s.stale.get(&k) != Some(&h.key) && older != Some(true) => {
                        s.rotate_at.remove(&k);
                        s.stale.remove(&k);
                        rotated = true;
                    }
                    _ => {
                        if s.mailbox == Some(k) && s.grant.take().is_some() {
                            self.persist_grants(&s);
                        }
                        return;
                    }
                }
            }
            if s.mailbox != Some(k) || !self.shared.mutual(&from) {
                if rotated {
                    self.persist_grants(&s);
                }
                return;
            }
            let changed = s.grant != hint;
            s.grant = hint;
            if changed || rotated {
                self.persist_grants(&s);
            }
            changed
        };
        if !changed {
            return;
        }
        // Contacts connected now that get hints hear the new one.
        for sess in self.sessions() {
            if sess.peer == from
                || !self.shared.mutual(&sess.peer)
                || !self.supports(&sess.peer, FEATURE_HINTS)
                || self.is_persona()
            {
                continue;
            }
            if let Some(m) = self.hint_message_for(&sess.peer) {
                let _ = self.send(&sess.peer, m);
            }
        }
    }

    // ----- As a contact -----

    /// A mutually approved contact tells us where to leave messages for it
    /// (or, with `None`, to forget that).
    pub(crate) fn on_hint(&self, from: PublicIdentity, hint: Option<&[u8]>) {
        if !self.shared.mutual(&from) {
            return;
        }
        let now = now_ms();
        let hint = match hint.map(MailboxHint::decode) {
            None => None,
            Some(Ok(mut h)) => {
                if h.mailbox == *from.as_bytes() || h.mailbox == *self.identity().as_bytes() {
                    return;
                }
                h.expires_ms = h.expires_ms.min(now + MAX_HINT_MS);
                if h.expires_ms <= now {
                    return;
                }
                Some(h)
            }
            Some(Err(_)) => return,
        };
        let mut s = self.grants();
        let k = *from.as_bytes();
        match hint {
            Some(h) => {
                if s.held.get(&k) == Some(&h) {
                    return;
                }
                s.held.insert(k, h);
            }
            None => {
                if s.held.remove(&k).is_none() {
                    return;
                }
            }
        }
        self.persist_grants(&s);
        drop(s);
        self.emit(Event::ReachNote {
            note: format!(
                "{} {}",
                from.fingerprint(),
                if self.grants().held.contains_key(&k) {
                    "told us where to leave messages for it"
                } else {
                    "withdrew where to leave messages for it"
                }
            ),
        });
    }

    /// The hint `dest` gave us, if it is still good and names a mailbox
    /// other than us and `dest`.
    pub(crate) fn hint_for(&self, dest: &PublicIdentity) -> Option<MailboxHint> {
        let now = now_ms();
        let me = *self.identity().as_bytes();
        self.grants()
            .held
            .get(dest.as_bytes())
            .filter(|h| h.expires_ms > now && h.mailbox != me && h.mailbox != *dest.as_bytes())
            .cloned()
    }

    /// Whether `dest` told us where to leave messages for it.
    pub fn holds_hint(&self, dest: &PublicIdentity) -> bool {
        self.hint_for(dest).is_some()
    }

    /// Leaves `sealed` for `to` at the mailbox `hint` names, through a
    /// circuit to one of its meeting points, tagged with `to`'s grant key.
    pub(crate) async fn hint_deposit(
        &self,
        hint: &MailboxHint,
        to: &PublicIdentity,
        sealed: &[u8],
    ) -> Result<DepositStatus> {
        let mailbox = PublicIdentity::from_bytes(&hint.mailbox)
            .map_err(|_| NetError::NoRoute("the hint names no mailbox".into()))?;
        for m in &hint.meetings {
            for route in self.meeting_routes(mailbox.fingerprint(), m).await {
                if let Ok(status) = self
                    .try_onion_deposit(&route, to, sealed, Some(hint.key))
                    .await
                {
                    return Ok(status);
                }
            }
        }
        Err(NetError::NoRoute(format!(
            "{} (its meeting point didn't answer)",
            mailbox.fingerprint()
        )))
    }

    /// Asks the mailbox `hint` names to ring `to`, through a circuit to one
    /// of its meeting points, tagged with `to`'s grant key.
    async fn hint_ring(&self, hint: &MailboxHint, to: &PublicIdentity) -> Result<RingStatus> {
        let mailbox = PublicIdentity::from_bytes(&hint.mailbox)
            .map_err(|_| NetError::NoRoute("the hint names no mailbox".into()))?;
        for m in &hint.meetings {
            for route in self.meeting_routes(mailbox.fingerprint(), m).await {
                if let Ok(status) = self.try_onion_ring(&route, to, &hint.key).await {
                    return Ok(status);
                }
            }
        }
        Err(NetError::NoRoute(format!(
            "{} (its meeting point didn't answer)",
            mailbox.fingerprint()
        )))
    }

    // ----- As a caller -----

    /// Asks for `devices` (a callee's, none of them connected) to be woken
    /// for a call: we ring a device ourselves if we hold its ring-enabled
    /// endpoint, and ask our mailbox neighbours that take rings (over an
    /// onion circuit where one reaches them, so they learn only that one
    /// of their contacts calls, else over our session with them), and the
    /// mailbox the device's hint names. Each answer is an [`Event::Ring`];
    /// returns them all.
    pub(crate) async fn ring_for_call(&self, devices: &[PublicIdentity]) -> Vec<RingStatus> {
        let mut tasks = tokio::task::JoinSet::new();
        for d in devices {
            if *d == self.identity() || self.sessions().iter().any(|s| s.peer == *d) {
                continue;
            }
            if self.can_ring(d) {
                let status = self.ring_now(d, *self.identity().as_bytes());
                self.emit(Event::Ring {
                    to: *d,
                    via: None,
                    status,
                });
                tasks.spawn(async move { status });
            }
            for m in self.mailbox_neighbours(d) {
                if !self.supports(&m, FEATURE_RING) {
                    continue;
                }
                let (node, d) = (self.clone(), *d);
                tasks.spawn(async move {
                    let hidden = node.prefer_onion()
                        && lock(&node.shared.deposit_keys).contains_key(&m)
                        && !node
                            .onion_paths(m.fingerprint(), &[d.fingerprint()], 2)
                            .is_empty();
                    let status = match hidden {
                        true => match node.onion_ring(&m, &d).await {
                            Ok(s) => s,
                            Err(_) => node.ring_mailbox(&m, &d).await,
                        },
                        false => node.ring_mailbox(&m, &d).await,
                    };
                    node.emit(Event::Ring {
                        to: d,
                        via: Some(m),
                        status,
                    });
                    status
                });
            }
            if let Some(hint) = self.hint_for(d)
                && let Ok(mailbox) = PublicIdentity::from_bytes(&hint.mailbox)
                && !self.sessions().iter().any(|s| s.peer == mailbox)
            {
                let (node, d) = (self.clone(), *d);
                tasks.spawn(async move {
                    let status = node
                        .hint_ring(&hint, &d)
                        .await
                        .unwrap_or(RingStatus::Declined);
                    node.emit(Event::Ring {
                        to: d,
                        via: Some(mailbox),
                        status,
                    });
                    status
                });
            }
        }
        let mut out = Vec::new();
        while let Some(r) = tasks.join_next().await {
            out.extend(r.ok());
        }
        out
    }

    /// Asks mailbox `m` over our session with it to ring `to`, and waits
    /// for its answer (declined, if none comes).
    async fn ring_mailbox(&self, m: &PublicIdentity, to: &PublicIdentity) -> RingStatus {
        let reference = fresh_ref();
        let (tx, rx) = oneshot::channel();
        self.grants().ringing.insert(reference, tx);
        let sent = self.mailbox_send(
            m,
            &MailboxMsg::Ring {
                to: *to.as_bytes(),
                reference,
            },
        );
        let status = if sent {
            tokio::time::timeout(RING_ANSWER_WAIT, rx)
                .await
                .ok()
                .and_then(std::result::Result::ok)
        } else {
            None
        };
        self.grants().ringing.remove(&reference);
        status.unwrap_or(RingStatus::Declined)
    }

    /// A mailbox's answer to our ring.
    pub(crate) fn on_rang(
        &self,
        _from: PublicIdentity,
        _to: [u8; 32],
        status: RingStatus,
        reference: u64,
    ) {
        if let Some(tx) = self.grants().ringing.remove(&reference) {
            let _ = tx.send(status);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use threnody_core::identity::Fingerprint;
    use threnody_core::rendezvous::MeetingPoint;

    fn hint(epoch: u32) -> MailboxHint {
        MailboxHint {
            mailbox: [3; 32],
            meetings: vec![MeetingPoint {
                relay: Fingerprint([5; 20]),
                addr: "192.0.2.1:7450".parse().unwrap(),
                cookie: [6; 16],
            }],
            key: [7; 32],
            epoch,
            expires_ms: 10_000,
        }
    }

    #[test]
    fn state_round_trips_and_drops_expired_hints() {
        let mut s = GrantState::default();
        s.given.insert(
            [1; 32],
            Given {
                key: [2; 32],
                epoch: 4,
                since_ms: 0,
                prev: None,
            },
        );
        s.mailbox = Some([3; 32]);
        s.audience = Audience::Chosen(vec![[8; 32], [9; 32]]);
        s.grant = Some(hint(1));
        s.rotate_at.insert([3; 32]);
        s.withdrawn = true;
        s.held.insert([10; 32], hint(2));
        let mut old = hint(3);
        old.expires_ms = 5;
        s.held.insert([11; 32], old);
        let again = GrantState::decode(&s.encode().unwrap(), 100).unwrap();
        assert_eq!(again.given, s.given);
        assert_eq!(again.mailbox, s.mailbox);
        assert_eq!(again.audience, s.audience);
        assert_eq!(again.grant, s.grant);
        assert_eq!(again.rotate_at, s.rotate_at);
        assert!(again.withdrawn);
        assert_eq!(again.held.len(), 1, "the expired hint is dropped");
        assert_eq!(again.held.get(&[10; 32]), Some(&hint(2)));
        let empty = GrantState::default();
        let again = GrantState::decode(&empty.encode().unwrap(), 0).unwrap();
        assert_eq!(again.audience, Audience::Nobody);
        assert!(again.given.is_empty() && again.grant.is_none());
    }

    /// What the state learned to keep: key ages and the keys they replaced,
    /// who got a hint, the key a rotation is to end, and the day's budget.
    #[test]
    fn the_new_state_round_trips() {
        let mut s = GrantState::default();
        s.given.insert(
            [1; 32],
            Given {
                key: [2; 32],
                epoch: 4,
                since_ms: 5_000,
                prev: Some(([3; 32], 1_000)),
            },
        );
        s.given.insert([4; 32], Given::new(0, 7_000));
        s.told.insert([8; 32]);
        s.rotate_at.insert([3; 32]);
        s.stale.insert([3; 32], [9; 32]);
        s.budget.insert([1; 32], vec![10, DAY_MS + 20]);
        let again = GrantState::decode(&s.encode().unwrap(), DAY_MS + 30).unwrap();
        assert_eq!(again.given, s.given);
        assert_eq!(again.told, s.told);
        assert_eq!(again.stale, s.stale);
        // Starts older than a day are dropped.
        assert_eq!(again.budget.get(&[1; 32]), Some(&vec![DAY_MS + 20]));
    }

    /// A key works for [`MAX_HINT_MS`] from when the mailbox made it, and
    /// the one it replaced for its age until that one runs out.
    #[test]
    fn grant_keys_run_out() {
        let g = Given::new(0, 1_000);
        assert_eq!(g.live(1_000), [Some(g.key), None]);
        assert_eq!(g.live(1_000 + MAX_HINT_MS - 1), [Some(g.key), None]);
        assert_eq!(g.live(1_000 + MAX_HINT_MS), [None, None]);
        let g = Given {
            prev: Some(([5; 32], 0)),
            ..Given::new(1, REFRESH_MS)
        };
        assert_eq!(g.live(REFRESH_MS), [Some(g.key), Some([5; 32])]);
        assert_eq!(g.live(MAX_HINT_MS), [Some(g.key), None]);
    }

    async fn node(dir: &tempfile::TempDir, name: &str) -> Node {
        let home = threnody_core::store::Home::new(dir.path().join(name));
        let identity = home.create_identity(None).unwrap();
        Node::new(crate::NodeConfig {
            home,
            identity,
            policy: crate::AcceptPolicy::Anyone,
            constant_rate: None,
            tunnel_port: None,
        })
        .unwrap()
        .0
    }

    fn mutual(n: &Node) -> PublicIdentity {
        let p = threnody_core::Identity::generate().public();
        n.set_approval(&p, true).unwrap();
        crate::node::lock(&n.shared.contacts)
            .get_mut(&p)
            .unwrap()
            .remote_approved = true;
        p
    }

    /// The grant our hint mailbox `m` would send, with key `key`.
    fn grant_from(m: &PublicIdentity, key: u8) -> Vec<u8> {
        MailboxHint {
            mailbox: *m.as_bytes(),
            key: [key; 32],
            epoch: u32::from(key),
            expires_ms: now_ms() + MAX_HINT_MS,
            ..hint(0)
        }
        .encode()
        .unwrap()
    }

    /// M-5: an answer from the mailbox that crossed our ask for a new key
    /// (sent when its meeting point changed, say) still carries the old
    /// key. It must not end the wait, nor be handed out.
    #[tokio::test]
    async fn an_answer_crossing_a_rotation_does_not_end_it() {
        let dir = tempfile::tempdir().unwrap();
        let l = node(&dir, "l").await;
        let m = mutual(&l);
        l.set_mailbox_hints(Some(m), HintAudience::Everyone)
            .unwrap();
        l.on_grant(m, Some(&grant_from(&m, 1)), None);
        assert!(l.mailbox_hints().ready);
        l.revoke_mailbox_hints();
        assert!(l.grants().rotate_at.contains(m.as_bytes()));
        // The old key again: still waiting, and no hint goes out.
        l.on_grant(m, Some(&grant_from(&m, 1)), None);
        assert!(l.grants().rotate_at.contains(m.as_bytes()), "still asking");
        assert!(!l.mailbox_hints().ready, "the old key isn't handed out");
        // None (no meeting point) doesn't end it either.
        l.on_grant(m, None, None);
        assert!(l.grants().rotate_at.contains(m.as_bytes()));
        // The wait survives a restart.
        let saved = GrantState::decode(&l.grants().encode().unwrap(), now_ms()).unwrap();
        assert_eq!(saved.stale.get(m.as_bytes()), Some(&[1; 32]));
        // A new key ends it.
        l.on_grant(m, Some(&grant_from(&m, 2)), None);
        assert!(l.grants().rotate_at.is_empty());
        assert!(l.grants().stale.is_empty());
        assert!(l.mailbox_hints().ready);
    }

    /// The `older` flag in `grant`'s answer, as the mailbox sends it.
    fn older_in(m: Option<AppMessage>) -> Option<bool> {
        match m {
            Some(AppMessage::Mailbox(b)) => match MailboxMsg::decode(&b).unwrap() {
                MailboxMsg::Grant { older, .. } => older,
                _ => None,
            },
            _ => None,
        }
    }

    /// N-1: a key renewed for its age leaves the old one working, and the
    /// mailbox says so; a key replaced on request is the only one.
    #[tokio::test]
    async fn the_mailbox_says_whether_an_older_key_still_works() {
        let dir = tempfile::tempdir().unwrap();
        let m = node(&dir, "m").await;
        let l = mutual(&m);
        m.on_grant_ask(l, false);
        assert_eq!(older_in(m.grant_answer(&l)), Some(false), "the first key");
        m.age_grant(l.as_bytes(), REFRESH_MS);
        m.on_grant_ask(l, false);
        assert_eq!(older_in(m.grant_answer(&l)), Some(true), "renewed for age");
        m.on_grant_ask(l, true);
        assert_eq!(
            older_in(m.grant_answer(&l)),
            Some(false),
            "replaced on request"
        );
        // Once the key it replaced for age runs out, the new one is alone.
        m.age_grant(l.as_bytes(), REFRESH_MS);
        m.on_grant_ask(l, false);
        assert_eq!(older_in(m.grant_answer(&l)), Some(true));
        m.age_grant(l.as_bytes(), REFRESH_MS);
        assert_eq!(older_in(m.grant_answer(&l)), Some(false));
    }

    /// N-1: while we wait for a replacement, an answer with a new key
    /// that the mailbox renewed for its age (the old key still works)
    /// doesn't end the wait: our ask hasn't been handled yet, or was lost.
    #[tokio::test]
    async fn an_age_renewal_does_not_end_a_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let l = node(&dir, "l").await;
        let (m, c) = (mutual(&l), mutual(&l));
        l.set_mailbox_hints(Some(m), HintAudience::Everyone)
            .unwrap();
        l.on_grant(m, Some(&grant_from(&m, 1)), Some(false));
        assert!(l.hint_message_for(&c).is_some());
        l.block_contact(&c);
        assert!(l.grants().rotate_at.contains(m.as_bytes()));
        // The mailbox renewed key 1 for its age before it read our ask.
        l.on_grant(m, Some(&grant_from(&m, 2)), Some(true));
        assert!(l.grants().rotate_at.contains(m.as_bytes()), "still asking");
        assert!(!l.mailbox_hints().ready, "not handed out meanwhile");
        // The ask survives a restart, so the next session asks again.
        let saved = GrantState::decode(&l.grants().encode().unwrap(), now_ms()).unwrap();
        assert!(saved.rotate_at.contains(m.as_bytes()));
        // The replacement: the new key is the only one.
        l.on_grant(m, Some(&grant_from(&m, 3)), Some(false));
        assert!(l.grants().rotate_at.is_empty());
        assert!(l.mailbox_hints().ready);
    }

    /// N-3: a state saved before `told` was kept, with hints on, doesn't
    /// say who got one: forgetting any contact the audience covers ends the
    /// key, until the key is next replaced.
    #[tokio::test]
    async fn hints_from_before_told_was_kept_still_end_on_block() {
        let dir = tempfile::tempdir().unwrap();
        let l = node(&dir, "l").await;
        let (m, c, d, x) = (mutual(&l), mutual(&l), mutual(&l), mutual(&l));
        // As the earlier build saved it: no key 9.
        let old = |audience: u8| {
            cbor::to_vec(200, |e| {
                e.map_len(6)?.u8(0)?.u64(STATE_VERSION)?;
                e.u8(1)?.array_len(0)?;
                e.u8(2)?.bytes(m.as_bytes())?;
                e.u8(3)?.u8(audience)?;
                e.u8(6)?.array_len(0)?;
                e.u8(7)?.bool(false)?;
                Ok(())
            })
            .unwrap()
        };
        let s = GrantState::decode(&old(2), now_ms()).unwrap();
        assert!(s.told_unknown && s.told.is_empty());
        // It survives a save, and hints off never set it.
        let again = GrantState::decode(&s.encode().unwrap(), now_ms()).unwrap();
        assert!(again.told_unknown);
        assert!(!GrantState::decode(&old(0), now_ms()).unwrap().told_unknown);
        *l.grants() = s;
        l.on_grant(m, Some(&grant_from(&m, 1)), Some(false));
        // C never connected since the upgrade: blocking it still ends the key.
        l.block_contact(&c);
        assert!(
            l.grants().rotate_at.contains(m.as_bytes()),
            "the mailbox is asked"
        );
        assert!(!l.grants().told_unknown, "every old hint ends with the key");
        l.on_grant(m, Some(&grant_from(&m, 2)), Some(false));
        assert!(l.grants().rotate_at.is_empty());
        // From now on `told` says who has it: D got the new hint, X didn't.
        assert!(l.hint_message_for(&d).is_some());
        l.set_approval(&x, false).unwrap();
        assert!(l.grants().rotate_at.is_empty(), "X never had the new key");
        l.block_contact(&d);
        assert!(l.grants().rotate_at.contains(m.as_bytes()));
    }

    /// L-4: a withdrawal goes only to contacts we gave a hint to.
    #[tokio::test]
    async fn only_those_told_hear_a_withdrawal() {
        let dir = tempfile::tempdir().unwrap();
        let l = node(&dir, "l").await;
        let (m, c, d) = (mutual(&l), mutual(&l), mutual(&l));
        l.set_mailbox_hints(Some(m), HintAudience::Chosen(vec![c]))
            .unwrap();
        l.on_grant(m, Some(&grant_from(&m, 1)), None);
        let hint_in = |msg: Option<AppMessage>| match msg {
            Some(AppMessage::Mailbox(b)) => match MailboxMsg::decode(&b).unwrap() {
                MailboxMsg::Hint { hint } => Some(hint.is_some()),
                _ => None,
            },
            _ => None,
        };
        assert_eq!(hint_in(l.hint_message_for(&c)), Some(true));
        assert_eq!(hint_in(l.hint_message_for(&d)), None);
        // C is taken off the list: it hears once; D, never told, doesn't.
        l.set_mailbox_hints(Some(m), HintAudience::Nobody).unwrap();
        assert!(l.grants().withdrawn);
        assert_eq!(hint_in(l.hint_message_for(&d)), None, "D never had one");
        assert_eq!(hint_in(l.hint_message_for(&c)), Some(false));
        assert_eq!(hint_in(l.hint_message_for(&c)), None, "told once");
    }

    /// N-2: a hint's withdrawal is kept until the contact acknowledges
    /// it, so a session that drops before it goes doesn't lose it.
    #[tokio::test]
    async fn a_hint_withdrawal_goes_again_until_acknowledged() {
        let dir = tempfile::tempdir().unwrap();
        let l = node(&dir, "l").await;
        let (m, c) = (mutual(&l), mutual(&l));
        l.set_mailbox_hints(Some(m), HintAudience::Chosen(vec![c]))
            .unwrap();
        l.on_grant(m, Some(&grant_from(&m, 1)), Some(false));
        // FEATURE_HINTS, as C's Hello would say.
        crate::node::lock(&l.shared.peer_features).insert(c, FEATURE_HINTS);
        let hint = l.mailbox_setup_for(&c);
        assert!(
            matches!(hint.as_slice(), [AppMessage::Mailbox(_)]),
            "a hint goes plain"
        );
        l.set_mailbox_hints(Some(m), HintAudience::Nobody).unwrap();
        let out = l.mailbox_setup_for(&c);
        let [AppMessage::Tracked { id, inner }] = out.as_slice() else {
            panic!("the withdrawal is tracked: {out:?}");
        };
        assert!(is_withdrawal(inner));
        let again = l.shared.delivery(|d| d.resend(&c));
        assert!(matches!(again.as_slice(), [AppMessage::Tracked { id: i, .. }] if i == id));
        l.shared.delivery(|d| d.acked(&c, &[*id]));
        assert!(l.shared.delivery(|d| d.resend(&c)).is_empty());
    }

    /// N3-1: a hint withdrawal still waiting when the contact is given a
    /// hint again is dropped, so it can't land after the hint.
    #[tokio::test]
    async fn a_newer_hint_cancels_a_waiting_withdrawal() {
        let dir = tempfile::tempdir().unwrap();
        let l = node(&dir, "l").await;
        let (m, c) = (mutual(&l), mutual(&l));
        l.set_mailbox_hints(Some(m), HintAudience::Chosen(vec![c]))
            .unwrap();
        l.on_grant(m, Some(&grant_from(&m, 1)), Some(false));
        crate::node::lock(&l.shared.peer_features).insert(c, FEATURE_HINTS);
        l.mailbox_setup_for(&c);
        l.set_mailbox_hints(Some(m), HintAudience::Nobody).unwrap();
        let out = l.mailbox_setup_for(&c);
        let [AppMessage::Tracked { id, .. }] = out.as_slice() else {
            panic!("the withdrawal is tracked: {out:?}");
        };
        // Chosen again before C acknowledged it, and the mailbox gives the
        // new key that ending the old one asked for.
        l.set_mailbox_hints(Some(m), HintAudience::Chosen(vec![c]))
            .unwrap();
        l.on_grant(m, Some(&grant_from(&m, 2)), Some(false));
        let hint = l.mailbox_setup_for(&c);
        assert!(matches!(hint.as_slice(), [AppMessage::Mailbox(_)]));
        assert!(!is_withdrawal(&hint[0]));
        assert!(
            !l.shared.delivery(|d| d.holds(&c, *id)),
            "the stale withdrawal no longer waits"
        );
        assert!(l.shared.delivery(|d| d.resend(&c)).iter().all(|m| match m {
            AppMessage::Tracked { inner, .. } => !is_withdrawal(inner),
            _ => true,
        }));
    }

    /// N3-6: a holder's answer about our endpoint is not a withdrawal,
    /// though it decodes as an empty `PushReg`.
    #[test]
    fn an_answer_is_not_a_withdrawal() {
        use threnody_core::push::{PushAnswer, PushAnswerStatus, PushReg};
        for status in [PushAnswerStatus::Taken, PushAnswerStatus::Refused] {
            let b = PushAnswer {
                status,
                endpoint: [3; 16],
            }
            .encode()
            .unwrap();
            assert_eq!(PushReg::decode(&b).unwrap(), PushReg(None));
            assert!(!is_withdrawal(&AppMessage::Push(b)));
        }
        let empty = PushReg(None).encode().unwrap();
        assert!(is_withdrawal(&AppMessage::Push(empty)));
    }

    /// H-1: blocking (or removing, or no longer approving) a contact that
    /// got our hint ends the key in it.
    #[tokio::test]
    async fn forgetting_a_hint_holder_ends_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let l = node(&dir, "l").await;
        let (m, c, d) = (mutual(&l), mutual(&l), mutual(&l));
        l.set_mailbox_hints(Some(m), HintAudience::Chosen(vec![c, d]))
            .unwrap();
        l.on_grant(m, Some(&grant_from(&m, 1)), None);
        assert!(l.hint_message_for(&c).is_some());
        l.block_contact(&c);
        let s = l.grants();
        assert!(s.rotate_at.contains(m.as_bytes()), "the mailbox is asked");
        assert_eq!(s.stale.get(m.as_bytes()), Some(&[1; 32]));
        assert!(s.grant.is_none(), "the old key isn't handed out");
        assert!(!s.told.contains(c.as_bytes()));
        drop(s);
        // D gets the new key once it comes.
        l.on_grant(m, Some(&grant_from(&m, 2)), None);
        assert!(l.grants().rotate_at.is_empty());
        assert!(l.hint_message_for(&d).is_some());
        // Forgetting a contact that never had one changes nothing.
        let e = mutual(&l);
        l.set_approval(&e, false).unwrap();
        assert!(l.grants().rotate_at.is_empty());
    }

    #[test]
    fn who_loses_a_hint() {
        let a = Audience::Chosen(vec![[1; 32], [2; 32]]);
        assert!(Audience::Nobody.covered_by(&a));
        assert!(a.covered_by(&Audience::Everyone));
        assert!(a.covered_by(&Audience::Chosen(vec![[1; 32], [2; 32], [3; 32]])));
        assert!(!a.covered_by(&Audience::Chosen(vec![[1; 32]])));
        assert!(!a.covered_by(&Audience::Nobody));
        assert!(!Audience::Everyone.covered_by(&a));
    }

    #[test]
    fn ring_statuses_round_trip() {
        for s in [
            RingStatus::Rang,
            RingStatus::Connected,
            RingStatus::Budget,
            RingStatus::NoEndpoint,
            RingStatus::Declined,
        ] {
            assert_eq!(RingStatus::from_wire(s as u8), Some(s));
        }
        assert_eq!(RingStatus::from_wire(5), None);
    }
}
