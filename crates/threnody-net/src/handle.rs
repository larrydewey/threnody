//! Handles (Appendix S): publishing ours, answering knocks, and finding
//! someone by theirs.
//!
//! The owner keeps an encrypted record under its handle's keys in the DHT
//! (its identity and addresses) and polls the handle's knock slots. A
//! finder reads the record, checks the handle's code against the identity
//! in it, leaves a knock with its own addresses, and both sides punch
//! toward each other as contacts do (Appendix N), with probes keyed by the
//! handle. The session that results is an ordinary one with a stranger: a
//! message request until accepted.
//!
//! Invite links carry a secret that names a meeting place of the same kind
//! (`threnody_core::invite`), so an invite made on mobile data, whose
//! addresses take no dial, still finds its maker. The fingerprint in the
//! link is what a record there must match.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use std::net::IpAddr;

use mainline::async_dht::AsyncDht;
use mainline::{MutableItem, SigningKey};
use threnody_core::handle::{Handle, HandleRecord, KNOCK_SLOTS, Knock, Meeting};
use threnody_core::invite::{InviteKey, InviteLink, MAX_ADDRS};
use threnody_core::rendezvous::{
    Candidate, CandidateKind, Candidates, FLAG_SYMMETRIC, RecordKeys, epoch,
};
use threnody_core::{Fingerprint, PublicIdentity, now_ms};
use tokio::sync::Notify;
use tokio::task::JoinSet;

use crate::error::{NetError, Result};
use crate::node::{Event, FallbackPath, Node, lock};
use crate::reach::{ReachConfig, Urge, get_latest};

/// Knocks older than this are ignored: the finder has stopped punching.
const KNOCK_FRESH_MS: u64 = 5 * 60 * 1000;
/// How long a finder waits for the session.
const FIND_FOR: Duration = Duration::from_secs(120);
/// How long a finder tries the owner's addresses directly first.
const DIRECT_FOR: Duration = Duration::from_secs(5);
/// How often a finder re-reads the owner's record while punching.
const REREAD_EVERY: Duration = Duration::from_secs(10);
/// Most peers kept with handle probe keys.
const MAX_PROBE_KEYS: usize = 64;
/// How long a finder waits for the DHT and its own addresses after the app
/// starts: an invite scanned at once shouldn't fail for that.
const READY_WAIT: Duration = Duration::from_secs(15);
/// Each address in an invite gets this long to answer.
const ADDR_DIAL_FOR: Duration = Duration::from_secs(6);
/// Addresses are dialed this far apart, best first (as Happy Eyeballs
/// does), so two that reach the same device rarely both make a session.
const ADDR_STAGGER: Duration = Duration::from_millis(300);
/// While the user is handing out an invite or handle (just shown, copied
/// or changed), knocks are read this often, whether or not the app is in
/// the foreground: sharing a link usually means switching to another app,
/// and the finder must not wait for the background rate.
const AWAIT_POLL: Duration = Duration::from_secs(3);
/// How long that lasts after the invite or handle was last shown.
const AWAIT_FOR: Duration = Duration::from_secs(10 * 60);
/// The finder's hidden path (onion or volunteer circuit) to someone met
/// through an invite gets this long before the direct paths are tried.
const HIDDEN_INVITE_FOR: Duration = Duration::from_secs(12);
/// The meeting place is read this long after the link's addresses were
/// first dialed, not after they all gave up.
const MEET_AFTER: Duration = Duration::from_millis(1500);
/// QUIC follows TCP to the same address after this: firewalls (most IPv6
/// ones on mobile networks) drop TCP silently, and UDP may still pass.
const QUIC_AFTER: Duration = Duration::from_millis(500);
/// Where our invite key is kept.
pub const INVITE_KEY_STATE: &str = "invite-key";
/// How long a contact the user added after an NFC tap (Appendix T) is
/// expected: its first session in that time is a contact, not a request.
pub const EXPECT_FOR: Duration = Duration::from_secs(10 * 60);
/// Most expected contacts at once; the one expiring soonest makes room.
const MAX_EXPECTED: usize = 16;

#[derive(Default)]
pub(crate) struct HandleState {
    own: Mutex<Option<Own>>,
    /// The meeting place our invite links name, once one was made.
    invite: Mutex<Option<Own>>,
    /// Probe keys for peers we punch toward through a handle: finders
    /// knocking on ours, and owners of handles we looked up; and when each
    /// was added.
    pub(crate) probe_keys: Mutex<HashMap<PublicIdentity, ([u8; 32], Instant)>>,
    pub(crate) kick: Notify,
    /// Fingerprints the user said to add after an NFC tap: an inbound
    /// session from one is a contact we want (named so), not a message
    /// request. In memory only; at most [`MAX_EXPECTED`].
    pub(crate) expected: Mutex<HashMap<Fingerprint, Expected>>,
    /// Until when someone is likely to knock (an invite or handle was just
    /// shown): knocks are read every [`AWAIT_POLL`] until then.
    awaiting: Mutex<Option<Instant>>,
}

/// A contact the user added after a tap, until its session arrives.
pub(crate) struct Expected {
    until_ms: u64,
    name: Option<String>,
}

/// What a published record said: epoch, addresses, flags.
type Digest = (u64, Vec<Candidate>, u64);

/// A meeting place in the DHT that we publish.
#[derive(Clone, PartialEq, Eq)]
enum Spot {
    Handle(Handle),
    Invite(InviteKey),
}

impl Meeting for Spot {
    fn base(&self) -> [u8; 32] {
        match self {
            Self::Handle(h) => h.base(),
            Self::Invite(k) => k.base(),
        }
    }
}

impl std::fmt::Display for Spot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Handle(h) => write!(f, "handle {h}"),
            Self::Invite(_) => f.write_str("invite"),
        }
    }
}

struct Own {
    spot: Spot,
    version: u64,
    /// What we last published, and when.
    published: Option<(Digest, Instant)>,
    /// Knocks acted on: (knocker, issued).
    seen: HashSet<(PublicIdentity, u64)>,
}

impl Own {
    fn new(spot: Spot, version: u64) -> Self {
        Self {
            spot,
            version,
            published: None,
            seen: HashSet::new(),
        }
    }
}

impl Node {
    fn handles(&self) -> &HandleState {
        &self.rdv().handles
    }

    /// Publishes our handle for `name` at `version` (a new version gives a
    /// new code, and the old handle stops working within the hour), or
    /// stops (`None`). Slow: computing the code takes an Argon2id run.
    pub fn set_handle(&self, name: Option<&str>, version: u64) -> Result<Option<Handle>> {
        let own = match name {
            Some(n) => {
                let handle = Handle::new(&self.identity(), n, version)
                    .map_err(|e| NetError::NotAllowed(e.to_string()))?;
                Some(Own::new(Spot::Handle(handle), version))
            }
            None => None,
        };
        let on = own.is_some();
        *lock(&self.handles().own) = own;
        if on {
            self.await_knocks();
        }
        self.handles().kick.notify_one();
        Ok(self.handle())
    }

    /// Our handle, if we publish one.
    pub fn handle(&self) -> Option<Handle> {
        match lock(&self.handles().own).as_ref().map(|o| &o.spot) {
            Some(Spot::Handle(h)) => Some(h.clone()),
            _ => None,
        }
    }

    /// The secret our invite links carry, made (and saved) the first time
    /// it is asked for. From then on we keep our addresses in the meeting
    /// place it names and answer knocks there, as for a handle.
    pub fn invite_key(&self) -> InviteKey {
        if let Some(k) = self.load_invite() {
            return k;
        }
        let k = InviteKey::generate();
        self.use_invite_key(k);
        k
    }

    /// Replaces our invite key: invites made so far keep only their
    /// addresses, and stop finding us once we move.
    pub fn reset_invite_key(&self) -> InviteKey {
        let k = InviteKey::generate();
        self.use_invite_key(k);
        k
    }

    /// Someone is likely to knock soon (an invite or handle was just
    /// shown or shared): reads knocks every few seconds for a while, in
    /// the background too, so the finder isn't kept waiting.
    pub fn await_knocks(&self) {
        *lock(&self.handles().awaiting) = Some(Instant::now() + AWAIT_FOR);
        self.handles().kick.notify_one();
    }

    fn awaiting_knocks(&self) -> bool {
        lock(&self.handles().awaiting).is_some_and(|t| Instant::now() < t)
    }

    fn use_invite_key(&self, k: InviteKey) {
        self.shared
            .save_state(INVITE_KEY_STATE, Ok(k.as_bytes().as_slice()));
        *lock(&self.handles().invite) = Some(Own::new(Spot::Invite(k), 0));
        self.handles().kick.notify_one();
    }

    /// Our invite key, from memory or saved by an earlier run; `None` if no
    /// invite was ever made.
    fn load_invite(&self) -> Option<InviteKey> {
        let mut invite = lock(&self.handles().invite);
        if let Some(Own {
            spot: Spot::Invite(k),
            ..
        }) = invite.as_ref()
        {
            return Some(*k);
        }
        let saved = self
            .shared
            .home
            .load_state(self.identity_ref(), INVITE_KEY_STATE)
            .ok()
            .flatten()?;
        let k = InviteKey::from_bytes(&saved).ok()?;
        *invite = Some(Own::new(Spot::Invite(k), 0));
        Some(k)
    }

    /// An invite link for this device: its addresses (global IPv6 first,
    /// then `addr`, the one the app suggests, then the rest of what we know)
    /// and, with internet reachability on, our invite key.
    pub fn invite_link(&self, addr: Option<&str>) -> InviteLink {
        // Shown to someone: they may use it any moment.
        if self.reach_enabled() {
            self.await_knocks();
        }
        // An anonymous identity's link carries no address: whoever has it
        // (or sees it posted) would learn where the device is, the same
        // address as its main identity's. It is reached at its meeting
        // point only.
        if self.shared.persona {
            self.kick_meeting();
            return InviteLink {
                fingerprint: self.identity().fingerprint(),
                addrs: Vec::new(),
                key: None,
                meet: self.own_meetings().first().copied(),
            };
        }
        let candidates = lock(&self.rdv().inner).candidates.clone();
        let of = |kind: CandidateKind| {
            candidates
                .iter()
                .filter(move |c| c.kind == kind && dialable(c.addr.ip()))
                .map(|c| c.addr.to_string())
        };
        let mut addrs: Vec<String> = Vec::new();
        let all = of(CandidateKind::Ipv6)
            .chain(addr.map(str::to_owned))
            .chain(of(CandidateKind::Local))
            .chain(of(CandidateKind::Reflexive));
        for a in all {
            if !addrs.contains(&a) && addrs.len() < MAX_ADDRS {
                addrs.push(a);
            }
        }
        InviteLink {
            fingerprint: self.identity().fingerprint(),
            addrs,
            key: self.reach_enabled().then(|| self.invite_key()),
            meet: self.own_meetings().first().copied(),
        }
    }

    /// We tapped devices with `fp` in person and the user said to add it:
    /// for `ttl`, a session from it is a contact we want (called `name`,
    /// if given and it has no name yet), not a request. A contact we
    /// already have is accepted and named at once. Refuses our own
    /// fingerprint and a blocked contact (approve it to unblock it first).
    /// Never approves or verifies anyone.
    pub fn expect_contact(
        &self,
        fp: Fingerprint,
        name: Option<String>,
        ttl: Duration,
    ) -> Result<()> {
        if fp == self.identity().fingerprint() {
            return Err(NetError::NotAllowed("that's you".into()));
        }
        let known = self
            .contacts()
            .iter()
            .find(|c| c.fingerprint() == fp)
            .map(|c| (c.key, c.blocked));
        if known.is_some_and(|(_, blocked)| blocked) {
            return Err(NetError::NotAllowed(
                "you blocked them; approve them to unblock".into(),
            ));
        }
        let name = name.map(|n| n.trim().to_owned()).filter(|n| !n.is_empty());
        // The expectation goes in first, so that a session arriving at any
        // moment is either caught by it or by what follows.
        {
            let mut expected = lock(&self.handles().expected);
            let now = now_ms();
            expected.retain(|_, e| e.until_ms > now);
            expected.remove(&fp);
            while expected.len() >= MAX_EXPECTED {
                let Some(soonest) = expected
                    .iter()
                    .min_by_key(|(_, e)| e.until_ms)
                    .map(|(f, _)| *f)
                else {
                    break;
                };
                expected.remove(&soonest);
            }
            let until_ms = now.saturating_add(u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX));
            expected.insert(
                fp,
                Expected {
                    until_ms,
                    name: name.clone(),
                },
            );
        }
        if self.reach_enabled() {
            self.await_knocks();
        }
        if let Some((key, _)) = known {
            self.accept_contact(&key);
            if let Some(n) = name {
                self.update_contacts(|cs| {
                    if let Some(c) = cs.get_mut(&key)
                        && c.petname.is_none()
                    {
                        c.petname = Some(n);
                    }
                });
            }
        }
        Ok(())
    }

    /// Takes `peer`'s expectation, if any: `Some(name to give it)`.
    pub(crate) fn take_expected(&self, peer: &PublicIdentity) -> Option<Option<String>> {
        let mut expected = lock(&self.handles().expected);
        let now = now_ms();
        expected.retain(|_, e| e.until_ms > now);
        expected.remove(&peer.fingerprint()).map(|e| e.name)
    }

    /// Whether `peer` is expected (no side effect; for the accept policy).
    pub(crate) fn is_expected(&self, peer: &PublicIdentity) -> bool {
        let mut expected = lock(&self.handles().expected);
        let now = now_ms();
        expected.retain(|_, e| e.until_ms > now);
        expected.contains_key(&peer.fingerprint())
    }

    /// The newest record at `spot`, this hour's or the last.
    async fn read_record(&self, dht: &AsyncDht, spot: &impl Meeting) -> Option<HandleRecord> {
        let now = epoch(now_ms() / 1000);
        let read = |e: u64| {
            let (dht, rk) = (dht.clone(), spot.record_keys(e));
            async move {
                let v = fetch(&dht, &rk).await?;
                let mut r = HandleRecord::open(&rk, &v).ok()?;
                // From here on a signature present is one that checked out.
                if !r.owner_signed(&rk) {
                    r.sig = None;
                }
                Some(r)
            }
        };
        let (a, b) = tokio::join!(read(now), read(now.saturating_sub(1)));
        // The owner's own record before one anyone with the handle wrote.
        [a, b]
            .into_iter()
            .flatten()
            .max_by_key(|r| (r.sig.is_some(), r.candidates.issued_ms))
    }

    /// Reads the record behind `handle` and checks it belongs to the
    /// identity it names.
    pub async fn resolve_handle(&self, handle: &Handle) -> Result<HandleRecord> {
        let dht = self.ready_dht().await?;
        let r = self
            .read_record(&dht, handle)
            .await
            .ok_or_else(|| NetError::NotFound(format!("no one publishes {handle} now")))?;
        let (h, id, v) = (handle.clone(), r.id, r.version);
        let ok = tokio::task::spawn_blocking(move || h.belongs_to(&id, v))
            .await
            .unwrap_or(false);
        if !ok {
            return Err(NetError::NotAllowed(format!(
                "the record under {handle} isn't its owner's (forged?)"
            )));
        }
        Ok(r)
    }

    /// The DHT, waiting a little while it is still being joined.
    async fn ready_dht(&self) -> Result<AsyncDht> {
        let off = || NetError::NotAllowed("this needs internet reachability".into());
        if !self.reach_enabled() {
            return Err(off());
        }
        let deadline = Instant::now() + READY_WAIT;
        loop {
            if let Some(d) = self.dht() {
                return Ok(d);
            }
            if Instant::now() >= deadline || !self.reach_enabled() {
                return Err(off());
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Finds whoever owns `handle` and opens a session with them: directly
    /// if their addresses answer, else by knocking and punching (they must
    /// be polling: their app open, or a knock seen within minutes).
    pub async fn find_handle(&self, handle: &str) -> Result<PublicIdentity> {
        let handle: Handle = handle
            .parse()
            .map_err(|e: threnody_core::Error| NetError::NotAllowed(e.to_string()))?;
        let rec = self.resolve_handle(&handle).await?;
        if rec.id == self.identity() {
            return Err(NetError::NotAllowed("that's your own handle".into()));
        }
        // Hidden first, as for invites: through an onion or volunteer
        // circuit the owner sees a relay's address, not ours. Volunteers
        // dial only a public address, and only one the owner signed.
        let public = rec
            .candidates
            .list
            .iter()
            .filter(|_| rec.sig.is_some())
            .find(|c| crate::reach::is_public(&c.addr.ip()))
            .map(|c| c.addr.to_string());
        if let Ok(Some(p)) = tokio::time::timeout(
            HIDDEN_INVITE_FOR,
            self.reach_hidden(public.as_deref(), rec.id.fingerprint(), true),
        )
        .await
        {
            return Ok(p);
        }
        self.meet(&Spot::Handle(handle), rec).await
    }

    /// Connects to whoever made `link`: through onion circuits when they
    /// can be had (as `reach` does), else at the link's addresses (all of
    /// them, IPv6 first, over TCP and QUIC), else at the meeting place its
    /// key names, knocking and punching as for a handle, and last through
    /// approved relays.
    pub async fn reach_invite(&self, link: &InviteLink) -> Result<PublicIdentity> {
        let fp = link.fingerprint;
        if fp == self.identity().fingerprint() {
            return Err(NetError::NotAllowed("that's your own invite".into()));
        }
        if let Some(s) = self.sessions().iter().find(|s| s.peer.fingerprint() == fp) {
            return Ok(s.peer);
        }
        // A meeting point first: a circuit to it hides our address from
        // the inviter, and it gets through whatever NAT either side is
        // behind. An anonymous identity's link has nothing else.
        if let Some(m) = &link.meet {
            match self.connect_meeting(fp, m).await {
                Ok(p) => return Ok(p),
                Err(e) if link.addrs.is_empty() && link.key.is_none() => return Err(e),
                Err(_) => {}
            }
        }
        // A volunteer's exit dials the address for us: only a public one
        // can answer it (a LAN or carrier-NAT address just times out).
        let public = link.addrs.iter().map(String::as_str).find(|a| {
            a.parse::<std::net::SocketAddr>()
                .is_ok_and(|sa| crate::reach::is_public(&sa.ip()))
        });
        if let Ok(Some(p)) =
            tokio::time::timeout(HIDDEN_INVITE_FOR, self.reach_hidden(public, fp, true)).await
        {
            return Ok(p);
        }
        // From here on, whoever made the link sees our address (or a
        // relay sees both of us). The link's addresses and its meeting
        // place are tried together: the meeting place starts a moment
        // later, so a link whose address answers rarely knocks, but a dead
        // address no longer holds up the knock that brings its maker.
        let mut mismatch = None;
        let mut last = None;
        let key = link.key.filter(|_| self.reach_enabled());
        let direct = self.dial_any(&link.addrs, fp);
        let meeting = async {
            match key {
                Some(key) => {
                    tokio::time::sleep(MEET_AFTER).await;
                    self.find_invite(key, fp).await
                }
                None => std::future::pending().await,
            }
        };
        tokio::pin!(direct, meeting);
        let (mut direct_done, mut meeting_done) = (false, key.is_none());
        while !(direct_done && meeting_done) {
            let r = tokio::select! {
                r = &mut direct, if !direct_done => {
                    direct_done = true;
                    r
                }
                r = &mut meeting, if !meeting_done => {
                    meeting_done = true;
                    r
                }
            };
            match r {
                Ok(p) => {
                    self.fell_back(p, FallbackPath::Direct);
                    return Ok(p);
                }
                // A private address can be someone else's on another
                // network; worth saying only if nothing else works.
                Err(e @ NetError::IdentityMismatch { .. }) => mismatch = Some(e),
                Err(e) => last = Some(e),
            }
        }
        match self.connect_relayed(fp).await {
            Ok(p) => {
                self.fell_back(p, FallbackPath::Relayed);
                Ok(p)
            }
            Err(e) => Err(mismatch.or(last).unwrap_or(e)),
        }
    }

    /// Finds whoever keeps a record under the invite key `key`, which must
    /// be `fp`, and opens a session with them.
    async fn find_invite(&self, key: InviteKey, fp: Fingerprint) -> Result<PublicIdentity> {
        let dht = self.ready_dht().await?;
        let rec = self.read_record(&dht, &key).await.ok_or_else(|| {
            NetError::NotFound("they haven't been online lately; ask them to open Threnody".into())
        })?;
        if rec.id.fingerprint() != fp {
            return Err(NetError::NotAllowed(
                "the record for this invite isn't its maker's (forged?)".into(),
            ));
        }
        self.meet(&Spot::Invite(key), rec).await
    }

    /// Dials each address (best first, a little apart), over TCP and, a
    /// moment later, QUIC; the first session with `fp` wins.
    async fn dial_any(&self, addrs: &[String], fp: Fingerprint) -> Result<PublicIdentity> {
        let mut set = JoinSet::new();
        for (i, a) in addrs.iter().enumerate() {
            let (node, a) = (self.clone(), a.clone());
            let wait = ADDR_STAGGER * u32::try_from(i).unwrap_or(u32::MAX);
            set.spawn(async move {
                tokio::time::sleep(wait).await;
                tokio::time::timeout(ADDR_DIAL_FOR, node.dial_both(&a, fp))
                    .await
                    .unwrap_or(Err(NetError::Timeout))
            });
        }
        let mut last = NetError::NoRoute("no address".into());
        while let Some(r) = set.join_next().await {
            match r {
                Ok(Ok(p)) => {
                    set.abort_all();
                    return Ok(p);
                }
                // Keep a mismatch over a mere failure: it's what matters.
                Ok(Err(e)) if !matches!(last, NetError::IdentityMismatch { .. }) => last = e,
                _ => {}
            }
        }
        Err(last)
    }

    /// One address over TCP, and over QUIC shortly after; the first to
    /// make a session wins.
    async fn dial_both(&self, addr: &str, fp: Fingerprint) -> Result<PublicIdentity> {
        let tcp = self.connect_tcp(addr, Some(fp));
        let quic = async {
            tokio::time::sleep(QUIC_AFTER).await;
            let sa = tokio::net::lookup_host(addr)
                .await?
                .next()
                .ok_or_else(|| NetError::NoRoute(format!("{addr} has no address")))?;
            self.connect_quic(sa, Some(fp)).await
        };
        tokio::pin!(tcp, quic);
        let (mut tcp_done, mut quic_done) = (false, self.quic().is_none());
        loop {
            let e = tokio::select! {
                r = &mut tcp, if !tcp_done => {
                    tcp_done = true;
                    r
                }
                r = &mut quic, if !quic_done => {
                    quic_done = true;
                    r
                }
            };
            match e {
                Ok(p) => return Ok(p),
                Err(e) if tcp_done && quic_done => return Err(e),
                Err(_) => {}
            }
        }
    }

    /// Meets the owner of `spot`, whose record is `rec`: dials its
    /// addresses that take a dial, else knocks and punches while it answers.
    async fn meet(&self, spot: &Spot, rec: HandleRecord) -> Result<PublicIdentity> {
        let peer = rec.id;
        if self.connected(&peer) {
            return Ok(peer);
        }
        self.emit(Event::ReachNote {
            note: format!("{spot} is {}", peer.fingerprint()),
        });
        // Addresses that take a dial (a public IPv6 address, a mapped port),
        // and the knock, together: the knock takes a DHT write of a few
        // seconds, and waiting for the dials first added theirs to it.
        // A record the owner didn't sign may be anyone's who holds the
        // handle or link, naming the owner with addresses of their own: its
        // addresses aren't dialed at once (that would show them ours), only
        // public ones, and those only through the punch, which dials an
        // address once its probes answer from it.
        let signed = rec.sig.is_some();
        let targets: Vec<_> = self
            .quic()
            .filter(|_| signed)
            .map(|quic| {
                let mut list: Vec<_> = rec.candidates.list.clone();
                list.sort_by_key(|c| c.kind.rank());
                list.iter()
                    .map(|c| c.addr)
                    .filter(|a| quic.can_reach(a.ip()))
                    .collect()
            })
            .unwrap_or_default();
        let direct = async {
            if targets.is_empty() {
                return false;
            }
            match tokio::time::timeout(DIRECT_FOR, self.race(&targets)).await {
                Ok(Ok(conn)) => self
                    .quic_session(conn, Some(peer.fingerprint()), false)
                    .await
                    .is_ok(),
                _ => false,
            }
        };
        self.add_probe_key(peer, spot.probe_key());
        {
            let knock = self.knock(spot, &rec);
            tokio::pin!(direct, knock);
            let (mut direct_done, mut knocked) = (false, None);
            while knocked.is_none() {
                tokio::select! {
                    ok = &mut direct, if !direct_done => {
                        if ok {
                            return Ok(peer);
                        }
                        direct_done = true;
                    }
                    r = &mut knock => knocked = Some(r),
                }
            }
            if let Some(Err(e)) = knocked {
                // A dial still under way may yet answer.
                if direct_done || !direct.await {
                    return Err(e);
                }
                return Ok(peer);
            }
        }
        let mut symmetric = rec.candidates.flags & FLAG_SYMMETRIC != 0;
        // Its meeting points, alongside the punch: through any NAT. Only a
        // signed record's, or anyone could send us to a relay they run.
        if signed && !rec.candidates.meetings.is_empty() {
            let (node, points) = (self.clone(), rec.candidates.meetings.clone());
            tokio::spawn(async move {
                for m in &points {
                    if node.connected(&peer)
                        || node.connect_meeting(peer.fingerprint(), m).await.is_ok()
                    {
                        break;
                    }
                }
            });
        }
        // Probes to an unsigned record's addresses would show ours to
        // whoever wrote it: we knock, and an owner that sees the knock
        // probes us, which starts our side of the punch at its address.
        let mut list = if signed {
            rec.candidates.list
        } else {
            Vec::new()
        };
        let mut punching = self.punch(peer, &list, symmetric, Urge::Start);
        let deadline = Instant::now() + FIND_FOR;
        let mut issued = rec.candidates.issued_ms;
        let mut reread = Instant::now() + REREAD_EVERY;
        while Instant::now() < deadline {
            if self.connected(&peer) {
                return Ok(peer);
            }
            // Refused while others are punched (strangers get a share of
            // the slots): try again until it starts.
            if !punching {
                punching = self.punch(peer, &list, symmetric, Urge::Start);
            }
            // The owner may have moved since (a phone off Wi-Fi): aim at
            // its new addresses too, or our side of the NAT stays shut.
            // The record must still name the same owner, whose key the
            // first one was checked against.
            if Instant::now() >= reread {
                reread = Instant::now() + REREAD_EVERY;
                if let Some(dht) = self.dht()
                    && let Some(r) = self.read_record(&dht, spot).await
                    && r.id == peer
                    && (r.sig.is_some() || !signed)
                    && r.candidates.issued_ms > issued
                {
                    issued = r.candidates.issued_ms;
                    self.emit(Event::ReachNote {
                        note: format!("{spot} moved: {} address(es)", r.candidates.list.len()),
                    });
                    symmetric = r.candidates.flags & FLAG_SYMMETRIC != 0;
                    list = r.candidates.list;
                    punching = self.punch(peer, &list, symmetric, Urge::Start);
                }
                continue;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        Err(NetError::NotFound(match spot {
            Spot::Handle(h) => format!("{h} didn't answer; they may need to open the app"),
            Spot::Invite(_) => "they didn't answer; they may need to open the app".into(),
        }))
    }

    /// Keeps `key` for probes to and from `peer`. When full, the oldest
    /// key of a peer no longer punched makes room: knocks, which anyone
    /// with the handle can write, never wipe out a meeting under way.
    fn add_probe_key(&self, peer: PublicIdentity, key: [u8; 32]) {
        let punching: HashSet<PublicIdentity> = self.reachability().punching.into_iter().collect();
        let mut keys = lock(&self.handles().probe_keys);
        if keys.len() >= MAX_PROBE_KEYS && !keys.contains_key(&peer) {
            let oldest = keys
                .iter()
                .filter(|(p, _)| !punching.contains(*p))
                .min_by_key(|(_, (_, at))| *at)
                .map(|(p, _)| *p);
            if let Some(p) = oldest {
                keys.remove(&p);
            }
        }
        keys.insert(peer, (key, Instant::now()));
    }

    /// Leaves a knock with our addresses in a random slot of `spot`, whose
    /// owner's record is `rec`: sealed to the identity the record names, so
    /// others holding the handle can't see who knocks. Only a record the
    /// owner itself signed can ask for the older, readable form: anyone
    /// holding the handle can write an unsigned one.
    async fn knock(&self, spot: &impl Meeting, rec: &HandleRecord) -> Result<()> {
        let dht = self.ready_dht().await?;
        // Just after start (or a network change) our addresses may not be
        // known yet: give gathering a moment.
        let deadline = Instant::now() + READY_WAIT;
        let candidates = loop {
            let c = self.own_candidates();
            if !c.list.is_empty() {
                break c;
            }
            if Instant::now() >= deadline {
                return Err(NetError::NoRoute("our own address isn't known yet".into()));
            }
            self.rdv().regather.notify_one();
            tokio::time::sleep(Duration::from_millis(250)).await;
        };
        let slot = threnody_core::crypto::random_bytes::<1>()[0] % KNOCK_SLOTS;
        let rk = spot.knock_keys(epoch(now_ms() / 1000), slot);
        let knock = Knock {
            id: self.identity(),
            candidates,
        };
        let readable = !rec.sealed_knocks && rec.sig.is_some();
        let value = if readable {
            knock.seal(&rk)
        } else {
            knock.seal_to(&rk, &rec.id)
        }
        .map_err(|e| NetError::NotAllowed(e.to_string()))?;
        // Knock slots are shared by finders of every version, whose
        // sequence numbers are millisecond times.
        let seq = i64::try_from(now_ms()).unwrap_or(i64::MAX);
        put(&dht, &rk, &value, seq)
            .await
            .map_err(|e| NetError::NoRoute(format!("knocking failed: {e}")))
    }

    fn own_candidates(&self) -> Candidates {
        let inner = lock(&self.rdv().inner);
        Candidates {
            list: inner.candidates.clone(),
            issued_ms: now_ms(),
            flags: if inner.symmetric { FLAG_SYMMETRIC } else { 0 },
            seeking_until_ms: None,
            meetings: self.own_meetings(),
        }
    }

    /// Keeps our handle's and our invite's records current and answers
    /// knocks, polling at the foreground or background rate.
    pub(crate) async fn handle_loop(&self, cfg: &ReachConfig) {
        // Invites made in an earlier run still lead here.
        self.load_invite();
        loop {
            if self.reach_enabled()
                && let Some(dht) = self.dht()
            {
                let state = self.handles();
                tokio::join!(
                    self.publish_spot(&dht, cfg, &state.own),
                    self.publish_spot(&dht, cfg, &state.invite),
                );
                self.answer_knocks(&dht).await;
            }
            let wait = if self.awaiting_knocks() {
                AWAIT_POLL.min(cfg.poll_foreground)
            } else if self.rdv().foreground.load(Ordering::Relaxed) {
                cfg.poll_foreground
            } else {
                cfg.poll_background
            };
            if !self.pause(wait, &self.handles().kick).await {
                break;
            }
        }
    }

    async fn publish_spot(&self, dht: &AsyncDht, cfg: &ReachConfig, slot: &Mutex<Option<Own>>) {
        let candidates = self.own_candidates();
        if candidates.list.is_empty() {
            return;
        }
        let ep = epoch(now_ms() / 1000);
        let (spot, record, digest) = {
            let own = lock(slot);
            let Some(o) = own.as_ref() else { return };
            let digest = (ep, candidates.list.clone(), candidates.flags);
            if o.published
                .as_ref()
                .is_some_and(|(d, at)| *d == digest && at.elapsed() < cfg.republish)
            {
                return;
            }
            let record = HandleRecord {
                id: self.identity(),
                version: o.version,
                candidates,
                sealed_knocks: true,
                sig: None,
            };
            (o.spot.clone(), record, digest)
        };
        let rk = spot.record_keys(ep);
        let mut record = record;
        if record.sign(self.identity_ref(), &rk).is_err() {
            return;
        }
        let Ok(value) = record.seal(&rk) else { return };
        let seq = threnody_core::rendezvous::dht_seq(record.candidates.issued_ms / 1000, ep);
        let note = match put(dht, &rk, &value, seq).await {
            Ok(()) => {
                if let Some(o) = lock(slot).as_mut()
                    && o.spot == spot
                {
                    o.published = Some((digest, Instant::now()));
                }
                format!("published {spot}")
            }
            Err(e) => format!("publishing {spot} failed: {e}"),
        };
        self.emit(Event::ReachNote { note });
    }

    /// Whether a knock naming `id` is answered. Knocks aren't signed, so
    /// one can name anyone: never ourselves, someone already connected, a
    /// mutually approved contact or one of our own devices. Those reach us
    /// through the records we share, and a knock naming one could
    /// otherwise have us probe the addresses it lists (our LAN included)
    /// as for a contact, take a contact's punch slot, and recognise
    /// probes made with the handle's public key as theirs.
    fn knock_may_name(&self, id: &PublicIdentity) -> bool {
        *id != self.identity()
            && !self.connected(id)
            && !self.shared.mutual(id)
            && !self.own_devices().contains(id)
    }

    async fn answer_knocks(&self, dht: &AsyncDht) {
        let state = self.handles();
        let spots: Vec<(&Mutex<Option<Own>>, Spot)> = [&state.own, &state.invite]
            .into_iter()
            .filter_map(|m| lock(m).as_ref().map(|o| (m, o.spot.clone())))
            .collect();
        if spots.is_empty() {
            return;
        }
        let now = now_ms();
        let ep = epoch(now / 1000);
        // Last hour's slots only while a knock left there can still be
        // fresh: half the reads the rest of the time.
        let into_hour_ms = now % 3_600_000;
        let mut epochs = vec![ep];
        if into_hour_ms < KNOCK_FRESH_MS {
            epochs.push(ep.saturating_sub(1));
        }
        // All slots at once: one at a time, a knock waited up to a minute.
        let mut gets = JoinSet::new();
        for (i, (_, spot)) in spots.iter().enumerate() {
            for &e in &epochs {
                for slot in 0..KNOCK_SLOTS {
                    let (dht, rk) = (dht.clone(), spot.knock_keys(e, slot));
                    gets.spawn(async move { fetch(&dht, &rk).await.map(|v| (i, rk, v)) });
                }
            }
        }
        while let Some(r) = gets.join_next().await {
            let Ok(Some((i, rk, v))) = r else { continue };
            let Ok(k) = Knock::open(&rk, &v, self.identity_ref()) else {
                continue;
            };
            let (slot, spot) = &spots[i];
            let fresh = now.saturating_sub(k.candidates.issued_ms) < KNOCK_FRESH_MS;
            if !fresh || !self.knock_may_name(&k.id) {
                continue;
            }
            let new = lock(slot)
                .as_mut()
                .is_some_and(|o| o.spot == *spot && o.seen.insert((k.id, k.candidates.issued_ms)));
            if !new {
                continue;
            }
            self.emit(Event::ReachNote {
                note: format!("{} knocked on our {spot}", k.id.fingerprint()),
            });
            self.add_probe_key(k.id, spot.probe_key());
            let symmetric = k.candidates.flags & FLAG_SYMMETRIC != 0;
            if !self.punch(k.id, &k.candidates.list, symmetric, Urge::Knock) {
                // Not now (other strangers are punched, or it backs off):
                // the knock stays new, and the next poll tries again.
                if let Some(o) = lock(slot).as_mut() {
                    o.seen.remove(&(k.id, k.candidates.issued_ms));
                }
            }
        }
    }
}

/// Whether an address of ours is worth putting in an invite: not loopback,
/// link-local or the 464XLAT address (192.0.0.0/29) phones on IPv6-only
/// networks have, which nobody else can reach.
fn dialable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.octets()[..3] == [192, 0, 0])
        }
        IpAddr::V6(_) => crate::reach::is_global_v6(&ip),
    }
}

async fn fetch(dht: &AsyncDht, rk: &RecordKeys) -> Option<Vec<u8>> {
    let key = SigningKey::from_bytes(&rk.signing_seed)
        .verifying_key()
        .to_bytes();
    get_latest(dht, &key, &rk.salt)
        .await
        .map(|i| i.value().to_vec())
}

async fn put(
    dht: &AsyncDht,
    rk: &RecordKeys,
    value: &[u8],
    seq: i64,
) -> std::result::Result<(), String> {
    let signer = SigningKey::from_bytes(&rk.signing_seed);
    let item = MutableItem::new(signer, value, seq, Some(&rk.salt));
    dht.put_mutable(item, None)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use threnody_core::Identity;

    fn test_node(dir: &tempfile::TempDir, name: &str) -> Node {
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

    fn at(a: &str) -> Vec<Candidate> {
        vec![Candidate {
            kind: CandidateKind::Reflexive,
            addr: a.parse().unwrap(),
        }]
    }

    /// A stranger who knocked (any id will do), with the key its probes use.
    fn knocker(node: &Node) -> PublicIdentity {
        let id = Identity::generate().public();
        node.add_probe_key(id, [9; 32]);
        id
    }

    #[tokio::test]
    async fn knocks_leave_punch_slots_for_contacts() {
        let dir = tempfile::tempdir().unwrap();
        let node = test_node(&dir, "a");
        node.listen_quic("127.0.0.1:0").await.unwrap();
        // Knocks with made-up ids: only some get punched at once.
        let started = (0..4)
            .filter(|i| {
                let k = knocker(&node);
                node.punch(k, &at(&format!("203.0.113.{i}:7450")), false, Urge::Start)
            })
            .count();
        assert_eq!(started, 2, "strangers took {started} punch slots");
        // A contact still gets one.
        let friend = Identity::generate().public();
        node.update_contacts(|c| {
            c.observe(friend, None, 0);
            let x = c.get_mut(&friend).unwrap();
            (x.local_approved, x.remote_approved) = (true, true);
            x.set_discovery_key([5; 32]);
        });
        assert!(node.punch(friend, &at("203.0.113.50:7450"), false, Urge::Start));
    }

    #[tokio::test]
    async fn knocks_cannot_aim_our_probes_at_the_lan() {
        let dir = tempfile::tempdir().unwrap();
        let node = test_node(&dir, "a");
        node.listen_quic("127.0.0.1:0").await.unwrap();
        let k = knocker(&node);
        let lan = [
            at("192.168.1.1:53"),
            at("10.0.0.1:631"),
            at("224.0.0.251:5353"),
        ]
        .concat();
        assert!(
            !node.punch(k, &lan, false, Urge::Start),
            "probed a LAN address for a stranger"
        );
        assert!(node.punch(k, &at("203.0.113.9:7450"), false, Urge::Start));
    }

    #[tokio::test]
    async fn knocks_naming_a_contact_get_no_contact_treatment() {
        let dir = tempfile::tempdir().unwrap();
        let node = test_node(&dir, "a");
        node.listen_quic("127.0.0.1:0").await.unwrap();
        let friend = Identity::generate().public();
        node.update_contacts(|c| {
            c.observe(friend, None, 0);
            let x = c.get_mut(&friend).unwrap();
            (x.local_approved, x.remote_approved) = (true, true);
            x.set_discovery_key([5; 32]);
        });
        // A knock can name anyone: one naming our contact is ignored.
        assert!(!node.knock_may_name(&friend));
        assert!(!node.knock_may_name(&node.identity()));
        assert!(node.knock_may_name(&Identity::generate().public()));
        // Even punched for a knock, it gets the stranger rules: never our
        // LAN.
        let lan = at("192.168.1.1:53");
        assert!(!node.punch(friend, &lan, false, Urge::Knock));
        // A handle's public probe key kept under its name doesn't make
        // probes from anyone holding the handle count as the contact's.
        node.add_probe_key(friend, [9; 32]);
        let k = knocker(&node);
        let keys = crate::reach::ProbeKeys {
            contacts: node.mutual_probe_keys(),
            handles: lock(&node.handles().probe_keys)
                .iter()
                .map(|(p, (k, _))| (*p, *k))
                .collect(),
        };
        let forged = threnody_core::rendezvous::probe(&[9; 32], &friend);
        assert_eq!(
            crate::reach::recognise(&forged, now_ms() / 1000, &keys),
            None
        );
        // A stranger's still is.
        let probe = threnody_core::rendezvous::probe(&[9; 32], &k);
        assert_eq!(
            crate::reach::recognise(&probe, now_ms() / 1000, &keys),
            Some(k)
        );
    }

    #[tokio::test]
    async fn knocks_cannot_wipe_out_a_meeting_under_way() {
        let dir = tempfile::tempdir().unwrap();
        let node = test_node(&dir, "a");
        node.listen_quic("127.0.0.1:0").await.unwrap();
        let owner = knocker(&node);
        assert!(node.punch(owner, &at("203.0.113.1:7450"), false, Urge::Start));
        for _ in 0..2 * MAX_PROBE_KEYS {
            knocker(&node);
        }
        let keys = lock(&node.handles().probe_keys);
        assert!(keys.len() <= MAX_PROBE_KEYS);
        assert!(
            keys.contains_key(&owner),
            "the key of a peer being punched went"
        );
    }
}
