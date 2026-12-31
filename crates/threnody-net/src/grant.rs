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
//! ends every hint it handed out at once.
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
}

#[derive(Default)]
pub(crate) struct GrantState {
    /// As a mailbox: the grant key of each contact that asked for one.
    given: HashMap<[u8; 32], Given>,
    /// As a mailbox: granted deposits started per recipient today (start
    /// of the window, count). In memory only.
    budget: HashMap<[u8; 32], (u64, u32)>,
    /// As a recipient: the mailbox our hints name, who gets them, and the
    /// grant it gave us (the hint, ready to pass on).
    mailbox: Option<[u8; 32]>,
    audience: Audience,
    grant: Option<MailboxHint>,
    /// Mailboxes to ask for a new grant key at their next session: the
    /// old key went to contacts that should no longer have it.
    rotate_at: BTreeSet<[u8; 32]>,
    /// Some contact that had a hint of ours no longer gets one: tell
    /// contacts left out to forget it.
    withdrawn: bool,
    /// As a contact: the hints others gave us.
    held: HashMap<[u8; 32], MailboxHint>,
    /// As a caller: rings waiting for their answers, by ref. In memory.
    ringing: HashMap<u64, oneshot::Sender<RingStatus>>,
}

impl GrantState {
    fn encode(&self) -> threnody_core::Result<Vec<u8>> {
        let grant = self.grant.as_ref().map(MailboxHint::encode).transpose()?;
        let held: Vec<([u8; 32], Vec<u8>)> = self
            .held
            .iter()
            .filter_map(|(k, h)| h.encode().ok().map(|b| (*k, b)))
            .collect();
        let size = 128
            + self.given.len() * 80
            + match &self.audience {
                Audience::Chosen(c) => c.len() * 34,
                _ => 0,
            }
            + grant.as_ref().map_or(0, Vec::len)
            + self.rotate_at.len() * 34
            + held.iter().map(|(_, b)| b.len() + 40).sum::<usize>();
        cbor::to_vec(size, |e| {
            e.map_len(
                6 + usize::from(self.mailbox.is_some())
                    + usize::from(matches!(self.audience, Audience::Chosen(_)))
                    + usize::from(grant.is_some()),
            )?;
            e.u8(0)?.u64(STATE_VERSION)?;
            e.u8(1)?.array_len(self.given.len())?;
            for (to, g) in &self.given {
                e.array_len(3)?.bytes(to)?.bytes(&g.key)?.u32(g.epoch)?;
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
            Ok(())
        })
    }

    fn decode(b: &[u8], now: u64) -> threnody_core::Result<Self> {
        let mut me = Self::default();
        let mut dec = Decoder::new(b);
        let (mut ver, mut kind, mut chosen) = (None, 0u8, Vec::new());
        read_map(&mut dec, |k, d| {
            match k {
                0 => ver = Some(d.u64()?),
                1 => {
                    for _ in 0..d.array_len()? {
                        if d.array_len()? != 3 {
                            return Err(threnody_core::Error::Malformed("grant entry"));
                        }
                        let to = fixed_bytes::<32>(d)?;
                        let key = fixed_bytes::<32>(d)?;
                        me.given.insert(
                            to,
                            Given {
                                key,
                                epoch: d.u32()?,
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
        Ok(me)
    }
}

fn fresh_ref() -> u64 {
    u64::from_le_bytes(threnody_core::crypto::random_bytes())
}

impl Node {
    fn grants(&self) -> std::sync::MutexGuard<'_, GrantState> {
        lock(&self.shared.grants)
    }

    fn persist_grants(&self, s: &GrantState) {
        self.shared.save_state(STATE, s.encode());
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
    /// mailbox all go. Should it come back, it gets a new key.
    pub(crate) fn forget_grants(&self, peer: &PublicIdentity) {
        let mut s = self.grants();
        let k = peer.as_bytes();
        let mut changed = s.given.remove(k).is_some() | s.held.remove(k).is_some();
        if s.mailbox.as_ref() == Some(k) && s.grant.take().is_some() {
            changed = true;
        }
        s.budget.remove(k);
        if changed {
            self.persist_grants(&s);
        }
    }

    // ----- As a mailbox -----

    /// The grant key we gave `to`, if any.
    pub(crate) fn grant_key(&self, to: &[u8; 32]) -> Option<[u8; 32]> {
        self.grants().given.get(to).map(|g| g.key)
    }

    /// Whether another deposit under `to`'s grant key may start today
    /// ([`GRANTED_PER_DAY`]); counts it if so.
    pub(crate) fn granted_deposit_allowed(&self, to: &[u8; 32]) -> bool {
        let now = now_ms();
        let mut s = self.grants();
        let (start, n) = s.budget.entry(*to).or_insert((now, 0));
        if now.saturating_sub(*start) >= DAY_MS {
            *start = now;
            *n = 0;
        }
        if *n >= GRANTED_PER_DAY {
            return false;
        }
        *n += 1;
        true
    }

    /// How many contacts hold a grant key of ours.
    pub fn grants_given(&self) -> usize {
        self.grants().given.len()
    }

    /// A mutually approved contact asks us, as its mailbox, for a grant
    /// key: a new one with `rotate`, which ends the old one at once.
    pub(crate) fn on_grant_ask(&self, from: PublicIdentity, rotate: bool) {
        if self.is_persona() || !self.shared.mutual(&from) || from == self.identity() {
            return;
        }
        {
            let mut s = self.grants();
            let old = s.given.get(from.as_bytes()).cloned();
            if rotate || old.is_none() {
                let epoch = old.map_or(0, |g| g.epoch.wrapping_add(1));
                s.given.insert(
                    *from.as_bytes(),
                    Given {
                        key: threnody_core::crypto::random_bytes(),
                        epoch,
                    },
                );
                self.persist_grants(&s);
            }
        }
        if let Some(m) = self.grant_answer(&from) {
            let _ = self.send(&from, m);
        }
    }

    /// Our grant for `to`, as the hint it passes on: with our meeting
    /// points, or none while we have none to offer.
    fn grant_answer(&self, to: &PublicIdentity) -> Option<AppMessage> {
        let given = self.grants().given.get(to.as_bytes()).cloned()?;
        let meetings = self.own_meetings();
        let hint = (!meetings.is_empty())
            .then(|| MailboxHint {
                mailbox: *self.identity().as_bytes(),
                meetings,
                key: given.key,
                epoch: given.epoch,
                expires_ms: now_ms() + MAX_HINT_MS,
            })
            .and_then(|h| h.encode().ok());
        MailboxMsg::Grant { hint }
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
    /// what we did. Only between our own mutually approved contacts.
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
    /// can't reach us and share no mailbox with us: at `mailbox`, a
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
                    s.rotate_at.insert(m);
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
            s.rotate_at.insert(m);
            s.grant = None;
            self.persist_grants(&s);
            m
        };
        if let Ok(m) = PublicIdentity::from_bytes(&mailbox)
            && self.sessions().iter().any(|x| x.peer == m)
        {
            for msg in self.mailbox_extras_for(&m) {
                let _ = self.send(&m, msg);
            }
        }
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

    /// Our hint for `peer`, its withdrawal if `peer` may have had one and
    /// no longer gets it, or nothing. Never for the mailbox itself.
    fn hint_message_for(&self, peer: &PublicIdentity) -> Option<AppMessage> {
        let s = self.grants();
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
        if hint.is_none() && !s.withdrawn {
            return None;
        }
        MailboxMsg::Hint { hint }
            .encode()
            .ok()
            .map(AppMessage::Mailbox)
    }

    /// Our hint mailbox's grant (or none, while it has no meeting point).
    pub(crate) fn on_grant(&self, from: PublicIdentity, hint: Option<&[u8]>) {
        let hint = hint.and_then(|b| MailboxHint::decode(b).ok());
        let changed = {
            let mut s = self.grants();
            let k = *from.as_bytes();
            // A replacement we asked for has happened (or the box answered).
            let rotated = s.rotate_at.remove(&k);
            if s.mailbox != Some(k) || !self.shared.mutual(&from) {
                if rotated {
                    self.persist_grants(&s);
                }
                return;
            }
            let hint = hint.filter(|h| h.mailbox == k);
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
