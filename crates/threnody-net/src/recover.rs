//! Fast recovery of lost sessions (Appendix N, "Fast recovery").
//!
//! The slow path (`reach`) finds a contact by polling the DHT. This module
//! prepares, during a live session, everything needed to repair it the
//! moment it breaks:
//!
//! - **Paths.** Each side tells the other its addresses, its standby
//!   addresses and its heartbeat (`AppMessage::Paths`), and both derive a
//!   per-session *recovery slot* in the DHT from the session keys.
//! - **Lease.** Silence for two heartbeats ends the session at once, so
//!   both sides notice a loss within seconds of each other.
//! - **Standby path.** A phone on Wi-Fi keeps a second socket bound to its
//!   mobile network (the platform binds it), learns that socket's outside
//!   address, and keeps a hole open to each contact through it. When Wi-Fi
//!   goes, it dials straight through that hole.
//! - **Moving side first.** The platform reports a network change the
//!   moment it happens; the side that moved dials, publishes its new
//!   addresses to the recovery slots, and the other side, whose session
//!   just ended, watches those slots every 1.5 s and probes.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mainline::{MutableItem, SigningKey};
use threnody_core::crypto::random_bytes;
use threnody_core::message::FEATURE_PATHS;
use threnody_core::rendezvous::{
    self, Candidate, CandidateKind, Candidates, FLAG_SYMMETRIC, Paths, record_keys,
};
use threnody_core::{AppMessage, PublicIdentity, now_ms};
use tokio::sync::Notify;
use tokio::task::JoinSet;

use crate::error::{NetError, Result};
use crate::node::{Event, Node, lock};
use crate::quic::{Quic, canonical};
use crate::reach::{
    ReachConfig, Urge, is_global_v6, is_public, krpc_ping, parse_krpc_reply, probes_for,
};
use crate::relay::Hidden;

/// How long the side that didn't move keeps trying after losing a session.
pub(crate) const RECOVER_FOR: Duration = Duration::from_secs(60);
/// How often it reads the other side's recovery slot meanwhile.
const SLOT_POLL: Duration = Duration::from_millis(1500);
/// The longest silence on a session when cover traffic is off: an empty
/// frame goes out at least this often, so the lease means something.
pub(crate) const HEARTBEAT: Duration = Duration::from_secs(10);
/// The longest heartbeat a peer may announce: cover traffic slower than
/// this still sends a frame this often.
pub(crate) const MAX_BEAT: Duration = Duration::from_secs(120);
/// A contact's own cover interval slows ours to it to this at most, so
/// none can stop our cover traffic by asking for a very slow one.
pub(crate) const MAX_FOLLOW: Duration = Duration::from_secs(30);
/// Missed heartbeats before a session counts as lost. QUIC and TCP
/// retransmit, so a frame arrives late rather than not at all.
const LEASE_BEATS: u32 = 2;
/// First gap between keepalives from our standby socket (mobile radio
/// time, so as rare as the mobile network allows). It adapts: shorter when
/// a refresh finds the mapping expired, slowly longer while it holds.
/// AT&T kept idle mappings for 60 to 120 s in testing.
pub const STANDBY_KEEPALIVE: Duration = Duration::from_secs(45);
const STANDBY_KEEPALIVE_MIN: Duration = Duration::from_secs(20);
const STANDBY_KEEPALIVE_MAX: Duration = Duration::from_secs(300);
/// Gap between our probes to contacts' standby addresses, from our main
/// socket. Home routers forget UDP mappings within a minute (one did in
/// under 60 s in testing); refreshing them is cheap on Wi-Fi or wired.
const HOLE_KEEPALIVE: Duration = Duration::from_secs(20);
/// How long the standby socket waits for DHT nodes to report its outside
/// address. An idle mobile radio takes a second or more to wake, so the
/// first IPv4 answers came too late at 1.5 s in testing.
const STANDBY_WAIT: Duration = Duration::from_secs(4);
/// How often the standby socket learns its outside address again, warm
/// or not: what contacts are told of it never follows the warm policy.
/// Each time wakes the mobile radio, all day long, so it is rare.
const STANDBY_RELEARN: Duration = Duration::from_secs(30 * 60);
/// A contact's `Paths` wakes the keepalive round at most this often: a
/// contact sending one after another can't keep our radio busy.
const PATHS_KICK_GAP: Duration = Duration::from_secs(10);
/// The recovery slot record is per session, so it has no epochs.
const SLOT_EPOCH: u64 = 0;
/// State file for recovery slots and peers' paths, so a restarted app can
/// still tell its contacts where it is.
const STATE_NAME: &str = "recovery";
/// Older entries aren't announced to on start.
const ANNOUNCE_WITHIN_MS: u64 = 24 * 3600 * 1000;

/// `count (u16) || { peer (32) || slot (32) || updated_ms (u64) || len (u16) || Paths }*`
fn encode_peers(peers: &HashMap<PublicIdentity, PeerPaths>) -> Vec<u8> {
    let mut out = Vec::new();
    let list: Vec<_> = peers
        .iter()
        .filter_map(|(p, pp)| Some((p, pp.slot?, pp)))
        .filter_map(|(p, slot, pp)| Some((p, slot, pp, pp.theirs.encode().ok()?)))
        .filter(|(.., b)| b.len() <= usize::from(u16::MAX))
        .take(usize::from(u16::MAX))
        .collect();
    out.extend_from_slice(&(list.len() as u16).to_be_bytes());
    for (p, slot, pp, paths) in list {
        out.extend_from_slice(p.as_bytes());
        out.extend_from_slice(&slot);
        out.extend_from_slice(&pp.updated_ms.to_be_bytes());
        out.extend_from_slice(&(paths.len() as u16).to_be_bytes());
        out.extend_from_slice(&paths);
    }
    out
}

fn decode_peers(b: &[u8]) -> HashMap<PublicIdentity, PeerPaths> {
    fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (head, tail) = b.split_at_checked(n)?;
        *b = tail;
        Some(head)
    }
    let mut out = HashMap::new();
    let mut b = b;
    let Some(n) = take(&mut b, 2) else {
        return out;
    };
    for _ in 0..u16::from_be_bytes([n[0], n[1]]) {
        let entry = (|| {
            let peer = PublicIdentity::from_bytes(take(&mut b, 32)?.try_into().ok()?).ok()?;
            let slot: [u8; 32] = take(&mut b, 32)?.try_into().ok()?;
            let updated_ms = u64::from_be_bytes(take(&mut b, 8)?.try_into().ok()?);
            let len = take(&mut b, 2)?;
            let theirs = Paths::decode(take(
                &mut b,
                usize::from(u16::from_be_bytes([len[0], len[1]])),
            )?)
            .ok()?;
            Some((
                peer,
                PeerPaths {
                    updated_ms,
                    slot: Some(slot),
                    theirs,
                    remote: None,
                },
            ))
        })();
        let Some((peer, pp)) = entry else { break };
        out.insert(peer, pp);
    }
    out
}

#[derive(Clone, Default)]
struct PeerPaths {
    /// When this was last updated (ms); kept across restarts.
    updated_ms: u64,
    /// Key of this session's recovery slot (both sides derive it).
    slot: Option<[u8; 32]>,
    /// What the peer last told us.
    theirs: Paths,
    /// Its outside address on our current QUIC session, if any.
    remote: Option<SocketAddr>,
}

struct Standby {
    quic: Arc<Quic>,
    /// Global IPv6 addresses of the standby network.
    ipv6: Vec<IpAddr>,
    candidates: Vec<Candidate>,
    pings: HashMap<[u8; 2], SocketAddr>,
    reflected: HashMap<SocketAddr, SocketAddr>,
}

/// What a recovery slot watcher reads: the slot of the session lost last,
/// when that was (ms), and when it began watching for it.
#[derive(Clone, Copy)]
struct Watch {
    slot: [u8; 32],
    lost_ms: u64,
    since: Instant,
}

pub(crate) struct RecoverState {
    peers: Mutex<HashMap<PublicIdentity, PeerPaths>>,
    standby: Mutex<Option<Standby>>,
    /// A socket made for the platform to bind to the standby network.
    pending: Mutex<Option<std::net::UdpSocket>>,
    warm: AtomicBool,
    keepalive_ms: AtomicU64,
    /// The gap adapts (off once set by hand).
    adaptive: AtomicBool,
    /// The next keepalive round includes the standby socket's.
    force: AtomicBool,
    /// Our default network is mobile data: its NAT keeps mappings long,
    /// and refreshing them costs radio time.
    on_mobile: AtomicBool,
    /// Wakes the keepalive loop (a hole to open now).
    kick: Notify,
    /// Recovery slots being watched, one watcher per peer.
    watching: Mutex<HashMap<PublicIdentity, Watch>>,
    /// When a contact's `Paths` last woke it.
    paths_kick: Mutex<Option<Instant>>,
    /// A `learn_standby` is running (one at a time), and whether it was
    /// asked for again meanwhile.
    learning: Mutex<(bool, bool)>,
    /// The standby socket refreshed its mapping (warm) since its address
    /// was last learned: only then does what the learning finds say how
    /// long the mapping lasts.
    refreshed: AtomicBool,
    /// The standby was warm when its address was last learned: probes
    /// since then followed a known mapping, not one that lapsed while cold.
    warm_at_learn: AtomicBool,
    /// When the current recovery began, for the timings in the log.
    t0: Mutex<Option<Instant>>,
}

impl RecoverState {
    pub(crate) fn new() -> Self {
        Self {
            peers: Mutex::default(),
            standby: Mutex::default(),
            pending: Mutex::default(),
            warm: AtomicBool::new(false),
            keepalive_ms: AtomicU64::new(STANDBY_KEEPALIVE.as_millis() as u64),
            adaptive: AtomicBool::new(true),
            force: AtomicBool::new(false),
            refreshed: AtomicBool::new(false),
            warm_at_learn: AtomicBool::new(false),
            on_mobile: AtomicBool::new(false),
            kick: Notify::new(),
            watching: Mutex::default(),
            paths_kick: Mutex::default(),
            learning: Mutex::default(),
            t0: Mutex::default(),
        }
    }
}

/// Link ticks between heartbeats inside a relay or onion circuit: a
/// heartbeat frame there (its ratchet header alone is over 2 KB) takes
/// two cells, and a constant-rate link carries one per tick, so beating
/// at the link's rate would queue cells on it without end.
const INNER_BEAT_TICKS: u32 = 16;

/// The heartbeat of a session inside a relay or onion circuit, over links
/// sending one frame per `rate` (or, with no cover, as fast as they like).
pub(crate) fn inner_beat_for(rate: Option<Duration>) -> Duration {
    rate.map_or(HEARTBEAT, |r| {
        (r * INNER_BEAT_TICKS).clamp(HEARTBEAT, MAX_BEAT)
    })
}

/// The lease for a peer whose heartbeat is `beat_ms`.
pub(crate) fn lease_for(beat_ms: u64) -> Duration {
    Duration::from_millis(beat_ms.clamp(500, MAX_BEAT.as_millis() as u64)) * LEASE_BEATS
        + Duration::from_secs(2)
}

fn slot_key(slot: &[u8; 32], writer: &PublicIdentity) -> rendezvous::RecordKeys {
    record_keys(slot, writer, SLOT_EPOCH)
}

impl Node {
    fn rec(&self) -> &RecoverState {
        &self.shared.recover
    }

    /// Loads recovery slots saved by an earlier run.
    pub(crate) fn load_recovery(&self) {
        if let Ok(Some(b)) = self.shared.home.load_state(self.identity_ref(), STATE_NAME) {
            *lock(&self.rec().peers) = decode_peers(&b);
        }
    }

    fn save_recovery(&self) {
        let bytes = encode_peers(&lock(&self.rec().peers));
        self.shared.save_state(STATE_NAME, Ok(bytes));
    }

    /// Logs a recovery step with the time since the recovery began.
    fn timed(&self, what: impl std::fmt::Display) {
        let ms = lock(&self.rec().t0).map(|t| t.elapsed().as_millis());
        let note = match ms {
            Some(ms) => format!("+{ms} ms: {what}"),
            None => what.to_string(),
        };
        self.emit(Event::ReachNote { note });
    }

    /// The cover interval on a link to `peer` (`None`: cover off): ours,
    /// or the peer's own if that is slower (at most [`MAX_FOLLOW`]). Every
    /// frame we send wakes a sleeping phone, so a phone that slowed its
    /// cover to save battery gains little unless we slow down too. Not
    /// while our messages wait for ticks ("hide when I send"), which would
    /// hold them up, nor for an anonymous identity, whose rate follows
    /// nobody's.
    pub(crate) fn link_rate(&self, peer: &PublicIdentity) -> Option<Duration> {
        let own = self.constant_rate()?.min(MAX_BEAT);
        if self.is_persona() || self.pace_messages() || !self.shared.mutual(peer) {
            return Some(own);
        }
        let theirs = lock(&self.rec().peers)
            .get(peer)
            .and_then(|p| p.theirs.cover_ms)
            .map_or(Duration::ZERO, Duration::from_millis);
        Some(own.max(theirs.min(MAX_FOLLOW)))
    }

    /// Our heartbeat in a session with `peer`: on a link the cover
    /// interval there, else [`HEARTBEAT`]; slower inside a relay or onion
    /// circuit (`inner`). Sessions send at least this often, and the
    /// `Paths` we send say so.
    pub(crate) fn beat_for(&self, peer: &PublicIdentity, inner: bool) -> Duration {
        if inner {
            inner_beat_for(self.constant_rate())
        } else {
            self.link_rate(peer).unwrap_or(HEARTBEAT)
        }
    }

    fn our_paths(&self, beat: Duration) -> Paths {
        let main = lock(&self.rdv().inner).candidates.clone();
        // Whether the standby is kept warm stays ours: contacts see its
        // candidates whenever there is one, so nothing they get follows
        // when we open the app or write to anyone.
        let standby = lock(&self.rec().standby)
            .as_ref()
            .map(|s| s.candidates.clone())
            .unwrap_or_default();
        Paths {
            main,
            standby,
            beat_ms: beat.as_millis() as u64,
            // Our own, never one we follow: two sides each following the
            // other would never speed up again.
            cover_ms: self
                .constant_rate()
                .map(|r| r.min(MAX_BEAT).as_millis() as u64),
        }
    }

    /// The `Paths` message for `peer`, when rendezvous is on: for a
    /// session inside a relay or onion circuit when `inner`, which beats
    /// more slowly. `now` is the cover interval the session still runs at:
    /// the heartbeat announced is never shorter, or the peer would end the
    /// session before a faster rate starts.
    pub(crate) fn paths_message(
        &self,
        peer: &PublicIdentity,
        inner: bool,
        now: Option<Duration>,
    ) -> Option<AppMessage> {
        if !self.reach_enabled() {
            return None;
        }
        let beat = self.beat_for(peer, inner).max(now.unwrap_or_default());
        self.our_paths(beat).encode().ok().map(AppMessage::Paths)
    }

    /// Tells every approved peer on a direct session our current paths.
    pub(crate) fn broadcast_paths(&self) {
        for s in self.sessions() {
            if self.supports(&s.peer, FEATURE_PATHS)
                && self.shared.mutual(&s.peer)
                && let Some(msg) = self.paths_message(&s.peer, s.via.is_some(), None)
            {
                let _ = self.send(&s.peer, msg);
            }
        }
    }

    /// A direct session with an approved peer is up: remember its
    /// recovery slot and, over QUIC, its outside address.
    pub(crate) fn session_up(
        &self,
        peer: PublicIdentity,
        slot: [u8; 32],
        remote: Option<SocketAddr>,
    ) {
        {
            let mut peers = lock(&self.rec().peers);
            let p = peers.entry(peer).or_default();
            p.slot = Some(slot);
            p.updated_ms = now_ms();
            if remote.is_some() {
                p.remote = remote.map(canonical);
            }
        }
        self.save_recovery();
    }

    /// Where `peer` last said it can be reached (its `Paths`): its main
    /// addresses, then its standby ones.
    pub(crate) fn their_paths(&self, peer: &PublicIdentity) -> Vec<Candidate> {
        lock(&self.rec().peers)
            .get(peer)
            .map(|p| {
                let t = &p.theirs;
                t.main.iter().chain(&t.standby).copied().collect()
            })
            .unwrap_or_default()
    }

    /// The peer's `Paths`; returns its lease.
    pub(crate) fn on_paths(&self, peer: PublicIdentity, payload: &[u8]) -> Option<Duration> {
        if !self.shared.mutual(&peer) {
            return None;
        }
        let paths = Paths::decode(payload).ok()?;
        let lease = lease_for(paths.beat_ms);
        let (new_standby, new_main, changed) = {
            let mut peers = lock(&self.rec().peers);
            let p = peers.entry(peer).or_default();
            let standby = p.theirs.standby != paths.standby;
            let main = p.theirs.main != paths.main;
            let changed = p.theirs != paths;
            p.theirs = paths;
            p.updated_ms = now_ms();
            (standby && !p.theirs.standby.is_empty(), main, changed)
        };
        // The same paths again (each session sends them) change nothing
        // worth a write; the time they came is saved with the next change.
        if changed {
            self.save_recovery();
        }
        // A contact sending one `Paths` after another gets one round per
        // [`PATHS_KICK_GAP`]; the regular rounds pick up the rest.
        let kick = (new_main || new_standby) && {
            let mut last = lock(&self.rec().paths_kick);
            let due = last.is_none_or(|t| t.elapsed() >= PATHS_KICK_GAP);
            if due {
                *last = Some(Instant::now());
            }
            due
        };
        if new_main && kick {
            // Open our standby socket's hole toward its new addresses now:
            // the next round may come after the network has changed.
            self.rec().force.store(true, Ordering::Relaxed);
            self.rec().kick.notify_one();
        }
        if new_standby {
            let addrs: Vec<String> = lock(&self.rec().peers)
                .get(&peer)
                .map(|p| {
                    p.theirs
                        .standby
                        .iter()
                        .map(|c| c.addr.to_string())
                        .collect()
                })
                .unwrap_or_default();
            self.emit(Event::ReachNote {
                note: format!(
                    "{} keeps a standby path at {}",
                    peer.fingerprint(),
                    addrs.join(", ")
                ),
            });
            // Open our side of its standby hole now, not at the next keepalive.
            if kick {
                self.rec().kick.notify_one();
            }
        }
        Some(lease)
    }

    /// A direct session with `peer` ended. Unless we are the side that
    /// moved (that side dials), probe where the peer may be now and watch
    /// its recovery slot.
    pub(crate) fn on_session_lost(&self, peer: PublicIdentity) {
        if !self.reach_enabled() || !self.shared.mutual(&peer) || self.is_closed() {
            return;
        }
        // A duplicate session dropped by the other side ends with an error
        // just as its twin takes over: give the twin a moment.
        let node = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            if !node.connected(&peer) {
                node.recover_lost(peer);
            }
        });
    }

    fn recover_lost(&self, peer: PublicIdentity) {
        let Some(paths) = lock(&self.rec().peers).get(&peer).cloned() else {
            return;
        };
        let lost_ms = now_ms();
        {
            let mut t0 = lock(&self.rec().t0);
            if t0.is_none_or(|t| t.elapsed() > RECOVER_FOR) {
                *t0 = Some(Instant::now());
            }
        }
        self.timed(format_args!("lost session with {}", peer.fingerprint()));
        let mut targets: Vec<Candidate> = paths.theirs.standby.clone();
        targets.extend(paths.remote.map(|addr| Candidate {
            kind: CandidateKind::Reflexive,
            addr,
        }));
        targets.extend(paths.theirs.main.iter().copied());
        if !targets.is_empty() {
            self.punch(peer, &targets, false, Urge::Lost);
        }
        if let Some(slot) = paths.slot {
            self.watch(peer, slot, lost_ms);
        }
    }

    /// Watches `peer`'s recovery `slot` for [`RECOVER_FOR`]. A peer
    /// already watched keeps its one watcher, now reading this slot for
    /// another [`RECOVER_FOR`]: sessions lost one after another don't add
    /// DHT reads. True if a watcher started.
    fn watch(&self, peer: PublicIdentity, slot: [u8; 32], lost_ms: u64) -> bool {
        let w = Watch {
            slot,
            lost_ms,
            since: Instant::now(),
        };
        if lock(&self.rec().watching).insert(peer, w).is_some() {
            return false;
        }
        let node = self.clone();
        tokio::spawn(async move { node.watch_slot(peer).await });
        true
    }

    /// A call's media stopped arriving over a session that still looks up:
    /// its path may have died unnoticed. Probe and dial where `peer` may
    /// be, as the side that moved does; a session that comes up replaces
    /// the old one, and the call carries on. True if punching started.
    pub(crate) fn repath(&self, peer: PublicIdentity) -> bool {
        let Some(pp) = lock(&self.rec().peers).get(&peer).cloned() else {
            return false;
        };
        let mut targets: Vec<Candidate> = pp.theirs.standby.clone();
        targets.extend(pp.remote.map(|addr| Candidate {
            kind: CandidateKind::Reflexive,
            addr,
        }));
        targets.extend(pp.theirs.main.iter().copied());
        !targets.is_empty() && self.punch(peer, &targets, false, Urge::Moved)
    }

    /// Reads `peer`'s recovery slot (see [`Node::watch`]) every
    /// [`SLOT_POLL`] until it is back or [`RECOVER_FOR`] has passed; new
    /// addresses there go to the punch.
    async fn watch_slot(&self, peer: PublicIdentity) {
        let mut seen = 0;
        let mut current = None;
        loop {
            let back = self.connected(&peer);
            let w = {
                let mut watching = lock(&self.rec().watching);
                let w = watching
                    .get(&peer)
                    .copied()
                    .filter(|w| !back && w.since.elapsed() < RECOVER_FOR && !self.is_closed());
                if w.is_none() {
                    watching.remove(&peer);
                }
                w
            };
            let Some(w) = w else {
                if back {
                    self.timed(format_args!("{} is back", peer.fingerprint()));
                }
                return;
            };
            if current != Some(w.slot) {
                current = Some(w.slot);
                seen = 0;
            }
            let rk = slot_key(&w.slot, &peer);
            let key = SigningKey::from_bytes(&rk.signing_seed)
                .verifying_key()
                .to_bytes();
            if let Some(dht) = self.dht()
                && let Some(item) = crate::reach::get_latest(&dht, &key, &rk.salt).await
                && let Ok(rec) = rendezvous::open_record(&rk, item.value())
                && rec.issued_ms + 10_000 >= w.lost_ms
                && rec.issued_ms > seen
            {
                seen = rec.issued_ms;
                self.timed(format_args!(
                    "{}'s recovery slot: {} address(es)",
                    peer.fingerprint(),
                    rec.list.len()
                ));
                self.punch(peer, &rec.list, rec.flags & FLAG_SYMMETRIC != 0, Urge::Lost);
            }
            tokio::time::sleep(SLOT_POLL).await;
        }
    }

    /// The platform's default network changed. With `to_standby`, it is
    /// now the network our standby socket is bound to (Wi-Fi went and
    /// mobile data took over, or a Wi-Fi we already prepared took over):
    /// dial every approved peer through its open standby hole at once. In any case, learn our new addresses, write them to
    /// every recovery slot and punch toward the peers we lost. Tunnels are
    /// offered again, so peers on sessions that survive learn our new
    /// endpoint.
    pub fn network_switched(&self, to_standby: bool) {
        *lock(&self.rec().t0) = Some(Instant::now());
        // Peers on sessions that survive the move (QUIC migrates) learn
        // our new tunnel endpoint now, internet reachability on or off.
        self.reoffer_tunnels();
        // Sessions from before may be dead: no first hops (see below).
        let changed = now_ms();
        self.rdv().changed_ms.store(changed, Ordering::Relaxed);
        self.timed(if to_standby {
            "network changed to the standby network"
        } else {
            "network changed"
        });
        let recent = now_ms().saturating_sub(ANNOUNCE_WITHIN_MS);
        let peers: Vec<(PublicIdentity, PeerPaths)> = lock(&self.rec().peers)
            .iter()
            .filter(|(p, pp)| self.shared.mutual(p) && pp.updated_ms >= recent)
            .map(|(p, pp)| (*p, pp.clone()))
            .collect();
        // The standby path is part of internet reachability: with it off,
        // nothing is dialed from the new network but what the user dials.
        if !self.reach_enabled() {
            return;
        }
        let standby = lock(&self.rec().standby).as_ref().map(|s| s.quic.clone());
        if to_standby && let Some(quic) = standby {
            for (peer, pp) in &peers {
                let mut targets: Vec<SocketAddr> = pp
                    .remote
                    .into_iter()
                    .filter(|a| is_public(&a.ip()))
                    .collect();
                for c in &pp.theirs.main {
                    if !targets.contains(&c.addr) {
                        targets.push(c.addr);
                    }
                }
                if targets.is_empty() {
                    continue;
                }
                let (node, quic, peer) = (self.clone(), quic.clone(), *peer);
                // Through an onion circuit once one can be built (the
                // first peer back gives the others their first hop); else
                // straight through the standby hole.
                tokio::spawn(async move {
                    if let Hidden::Direct(_claim) =
                        node.reconnect_hidden(&peer, changed, true).await
                    {
                        node.dial_through(&quic, peer, &targets).await;
                    }
                });
            }
        }
        self.network_changed();
        let node = self.clone();
        tokio::spawn(async move { node.announce_move(peers).await });
    }

    /// Dials `peer` at `targets` from the standby endpoint.
    async fn dial_through(&self, quic: &Arc<Quic>, peer: PublicIdentity, targets: &[SocketAddr]) {
        let mut set = JoinSet::new();
        for t in targets {
            let (node, quic, t) = (self.clone(), quic.clone(), *t);
            set.spawn(async move { node.quic_dial_via(&quic, t).await });
        }
        let mut last = NetError::Closed;
        while let Some(r) = set.join_next().await {
            match r {
                Ok(Ok(conn)) => {
                    set.abort_all();
                    match self
                        .quic_session(conn, Some(peer.fingerprint()), true)
                        .await
                    {
                        Ok(_) => self.timed(format_args!(
                            "reconnected to {} through the standby path",
                            peer.fingerprint()
                        )),
                        Err(e) => self.timed(format_args!("standby session failed: {e}")),
                    }
                    return;
                }
                Ok(Err(e)) => last = e,
                Err(_) => {}
            }
        }
        self.timed(format_args!(
            "standby dial to {} failed: {last}",
            peer.fingerprint()
        ));
    }

    /// After a network change: learn our new addresses, write them to each
    /// peer's recovery slot (asking it to come to us), and punch.
    async fn announce_move(&self, peers: Vec<(PublicIdentity, PeerPaths)>) {
        let Some(cfg) = self.reach_config() else {
            return;
        };
        self.gather(&cfg).await;
        let list = lock(&self.rdv().inner).candidates.clone();
        self.timed(format_args!("new addresses: {} known", list.len()));
        // Probe and dial at once; the slot write below runs meanwhile.
        for (peer, pp) in &peers {
            let mut targets: Vec<Candidate> = pp
                .remote
                .map(|addr| Candidate {
                    kind: CandidateKind::Reflexive,
                    addr,
                })
                .into_iter()
                .collect();
            targets.extend(pp.theirs.main.iter().copied());
            if !targets.is_empty() {
                self.punch(*peer, &targets, false, Urge::Moved);
            }
        }
        // Rejoining the DHT happens alongside; wait for it briefly.
        let mut dht = None;
        for _ in 0..200 {
            dht = self.dht();
            if dht.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let me = self.identity();
        let now = now_ms();
        if let Some(dht) = dht {
            let mut puts = JoinSet::new();
            for (peer, pp) in &peers {
                let Some(slot) = pp.slot else { continue };
                let record = Candidates {
                    list: list.clone(),
                    issued_ms: now,
                    flags: 0,
                    seeking_until_ms: Some(now + RECOVER_FOR.as_millis() as u64),
                    meetings: self.own_meetings(),
                };
                let (dht, peer) = (dht.clone(), *peer);
                puts.spawn(async move {
                    let rk = slot_key(&slot, &me);
                    let value = rendezvous::seal_record(&rk, &record).ok()?;
                    let signer = SigningKey::from_bytes(&rk.signing_seed);
                    let seq = rendezvous::steady_dht_seq(record.issued_ms / 1000);
                    let item = MutableItem::new(signer, &value, seq, Some(&rk.salt));
                    Some((peer, dht.put_mutable(item, None).await.is_ok()))
                });
            }
            while let Some(r) = puts.join_next().await {
                if let Ok(Some((peer, ok))) = r {
                    self.timed(format_args!(
                        "recovery slot for {} {}",
                        peer.fingerprint(),
                        if ok { "written" } else { "not written" }
                    ));
                }
            }
        }
    }

    /// Makes a UDP socket for the standby network and returns its file
    /// descriptor. The platform binds it to that network (on Android,
    /// `Network.bindSocket`) and then calls [`Node::standby_bound`].
    /// Not for an anonymous identity, which never accepts sessions on
    /// this device's addresses (see [`Node::listen`]).
    #[cfg(unix)]
    pub fn standby_socket(&self) -> Result<i32> {
        use std::os::fd::AsRawFd;
        if self.is_persona() {
            return Err(NetError::NotAllowed(
                "an anonymous identity keeps no standby path".into(),
            ));
        }
        let sock = crate::quic::bind("[::]:0".parse().map_err(|_| NetError::Closed)?)
            .or_else(|_| crate::quic::bind(SocketAddr::from(([0, 0, 0, 0], 0))))?;
        let fd = sock.as_raw_fd();
        *lock(&self.rec().pending) = Some(sock);
        Ok(fd)
    }

    /// Standby networks are bound by file descriptor, which only Unix
    /// platforms (Android) hand over.
    #[cfg(not(unix))]
    pub fn standby_socket(&self) -> Result<i32> {
        Err(NetError::NotAllowed(
            "standby networks need a Unix platform".into(),
        ))
    }

    /// The socket from [`Node::standby_socket`] is bound to the standby
    /// network, whose global IPv6 addresses are `ipv6`. Opens a QUIC
    /// endpoint on it and, with internet reachability on, learns its
    /// outside address.
    pub fn standby_bound(&self, ipv6: Vec<IpAddr>) -> Result<()> {
        let sock = lock(&self.rec().pending)
            .take()
            .ok_or_else(|| NetError::NotAllowed("no standby socket was made".into()))?;
        let v6 = sock.local_addr()?.is_ipv6();
        let quic = self.open_endpoint(sock, v6, true)?;
        *lock(&self.rec().standby) = Some(Standby {
            quic,
            ipv6: ipv6.into_iter().filter(is_global_v6).collect(),
            candidates: Vec::new(),
            pings: HashMap::new(),
            reflected: HashMap::new(),
        });
        let node = self.clone();
        tokio::spawn(async move { node.learn_standby().await });
        Ok(())
    }

    /// Whether the app said the default network is mobile data.
    pub(crate) fn on_mobile(&self) -> bool {
        self.rec().on_mobile.load(Ordering::Relaxed)
    }

    /// Tells recovery whether the default network is mobile data.
    /// Auto fetches from our other devices stop on mobile data and go on
    /// off it.
    pub fn set_on_mobile(&self, on: bool) {
        let was = self.rec().on_mobile.swap(on, Ordering::Relaxed);
        if on && !was {
            self.pause_auto_fetches();
        } else if !on && was {
            self.pump_fetches();
        }
    }

    /// The standby network went away.
    pub fn standby_lost(&self) {
        if lock(&self.rec().standby).take().is_some() {
            self.broadcast_paths();
        }
    }

    /// Whether to keep standby holes open (a keepalive per contact about
    /// every [`STANDBY_KEEPALIVE`]; it costs mobile radio time). Apps turn it on
    /// while a fast switch matters, on signals from the network alone (the
    /// Wi-Fi signal weakening, say), never the user's activity. Nothing is
    /// sent to contacts: they see the standby's candidates either way.
    pub fn set_standby_warm(&self, on: bool) {
        let was = self.rec().warm.swap(on, Ordering::Relaxed);
        if !on {
            // Cold from here: what a later relearn finds says nothing of
            // how long a refreshed mapping lasts.
            self.rec().refreshed.store(false, Ordering::Relaxed);
        }
        if was != on && on {
            self.rec().force.store(true, Ordering::Relaxed);
            self.rec().kick.notify_one();
        }
    }

    /// Fixes the gap between keepalives from the standby socket (it no
    /// longer adapts).
    pub fn set_standby_keepalive(&self, gap: Duration) {
        self.rec().adaptive.store(false, Ordering::Relaxed);
        self.rec()
            .keepalive_ms
            .store(gap.as_millis().max(1000) as u64, Ordering::Relaxed);
        self.rec().force.store(true, Ordering::Relaxed);
        self.rec().kick.notify_one();
    }

    /// The standby mapping held (`true`) or had expired since the last
    /// refresh: adapt the gap.
    fn adapt_keepalive(&self, held: bool) {
        if !self.rec().adaptive.load(Ordering::Relaxed) {
            return;
        }
        let cur = self.rec().keepalive_ms.load(Ordering::Relaxed);
        let next = if held { cur + cur / 10 } else { cur * 2 / 3 }.clamp(
            STANDBY_KEEPALIVE_MIN.as_millis() as u64,
            STANDBY_KEEPALIVE_MAX.as_millis() as u64,
        );
        self.rec().keepalive_ms.store(next, Ordering::Relaxed);
        if !held {
            self.emit(Event::ReachNote {
                note: format!(
                    "standby mapping had expired; keepalive now every {} s",
                    next / 1000
                ),
            });
        }
    }

    /// Pings DHT nodes from the standby socket to learn its outside address,
    /// and tells peers when it changed (after a long idle gap the mobile
    /// network may hand out a new port).
    async fn learn_standby(&self) {
        // DHT pings from the mobile network are internet reachability too.
        let Some(cfg) = self.reach_config().filter(|_| self.reach_enabled()) else {
            return;
        };
        // One at a time: two would clear each other's pings. Asked for
        // again meanwhile (a new standby socket), the running one goes again.
        {
            let mut l = lock(&self.rec().learning);
            if l.0 {
                l.1 = true;
                return;
            }
            *l = (true, false);
        }
        loop {
            self.learn_standby_with(&cfg).await;
            let mut l = lock(&self.rec().learning);
            if !std::mem::take(&mut l.1) {
                l.0 = false;
                break;
            }
        }
    }

    async fn learn_standby_with(&self, cfg: &ReachConfig) {
        let targets = self.reflectors(cfg).await;
        let Some(quic) = lock(&self.rec().standby).as_ref().map(|s| s.quic.clone()) else {
            return;
        };
        // A standby socket just bound isn't writable yet: the pings would
        // all fail, and its address wait for the next keepalive round.
        let _ = tokio::time::timeout(Duration::from_secs(1), quic.writable()).await;
        {
            let mut st = lock(&self.rec().standby);
            let Some(s) = st.as_mut() else { return };
            s.pings.clear();
            s.reflected.clear();
            for t in &targets {
                let tid: [u8; 2] = random_bytes();
                if quic.send_raw(*t, &krpc_ping(tid)).is_ok() {
                    s.pings.insert(tid, *t);
                }
            }
        }
        let deadline = Instant::now() + STANDBY_WAIT;
        while Instant::now() < deadline
            && lock(&self.rec().standby)
                .as_ref()
                .is_some_and(|s| s.reflected.len() < 2)
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let list = {
            let mut st = lock(&self.rec().standby);
            let Some(s) = st.as_mut() else { return };
            let port = quic.local.port();
            let mut list: Vec<Candidate> = s
                .ipv6
                .iter()
                .map(|ip| Candidate {
                    kind: CandidateKind::Ipv6,
                    addr: SocketAddr::new(*ip, port),
                })
                .collect();
            for a in s.reflected.values() {
                if is_public(&a.ip()) && !list.iter().any(|c| c.addr == *a) {
                    list.push(Candidate {
                        kind: CandidateKind::Reflexive,
                        addr: *a,
                    });
                }
            }
            s.pings.clear();
            // Same IP, new port: the mapping expired between refreshes.
            let reflexive = |l: &[Candidate]| {
                l.iter()
                    .find(|c| c.kind == CandidateKind::Reflexive)
                    .map(|c| c.addr)
            };
            // Only a mapping kept warm since the last look (warm then, and
            // probed since) says how long mappings last: one that lapsed
            // while cold, before the first probe, says nothing.
            let refreshed = self.rec().refreshed.swap(false, Ordering::Relaxed)
                & self
                    .rec()
                    .warm_at_learn
                    .swap(self.rec().warm.load(Ordering::Relaxed), Ordering::Relaxed);
            if let (Some(old), Some(new)) = (reflexive(&s.candidates), reflexive(&list))
                && old.ip() == new.ip()
                && refreshed
            {
                let held = old.port() == new.port();
                drop(st);
                self.adapt_keepalive(held);
                st = lock(&self.rec().standby);
            }
            let Some(s) = st.as_mut() else { return };
            if s.candidates == list {
                return;
            }
            s.candidates = list.clone();
            list
        };
        let addrs: Vec<String> = list.iter().map(|c| c.addr.to_string()).collect();
        self.emit(Event::ReachNote {
            note: format!("standby path addresses: {}", addrs.join(", ")),
        });
        self.broadcast_paths();
        // A new standby socket (or mapping) has no holes yet: open them now.
        self.rec().force.store(true, Ordering::Relaxed);
        self.rec().kick.notify_one();
    }

    pub(crate) fn on_standby_krpc(&self, src: SocketAddr, data: &[u8]) {
        if let Some((tid, ours)) = parse_krpc_reply(data) {
            let mut st = lock(&self.rec().standby);
            if let Some(s) = st.as_mut()
                && s.pings.get(&tid) == Some(&src)
            {
                s.reflected.insert(src, ours);
            }
        }
    }

    /// Keeps standby holes open: our standby socket probes the main
    /// addresses of each approved peer we have a session with (while
    /// warm), and our main socket probes each peer's standby addresses
    /// (those it advertises). The standby's outside address is learned
    /// again every [`STANDBY_RELEARN`], warm or not, so turning warm on
    /// finds nothing new to tell contacts.
    pub(crate) async fn keepalive_loop(&self) {
        let mut last_standby: Option<Instant> = None;
        // A new standby learns its address as it is made.
        let mut last_learn = Instant::now();
        loop {
            if self.reach_enabled() {
                if last_learn.elapsed() >= STANDBY_RELEARN && lock(&self.rec().standby).is_some() {
                    last_learn = Instant::now();
                    let node = self.clone();
                    tokio::spawn(async move { node.learn_standby().await });
                }
                let gap = Duration::from_millis(self.rec().keepalive_ms.load(Ordering::Relaxed));
                let due = self.rec().force.swap(false, Ordering::Relaxed)
                    || last_standby.is_none_or(|t| t.elapsed() >= gap);
                self.keepalive_round(due);
                if due {
                    last_standby = Some(Instant::now());
                }
            }
            // On mobile data our side of contacts' holes lasts as long as
            // the standby socket's does: refresh it as rarely.
            let gap = if self.rec().on_mobile.load(Ordering::Relaxed) {
                Duration::from_millis(self.rec().keepalive_ms.load(Ordering::Relaxed))
            } else {
                HOLE_KEEPALIVE
            };
            if !self.pause(gap, &self.rec().kick).await {
                break;
            }
        }
    }

    /// With `standby_due`, while warm, our standby socket refreshes its
    /// holes toward the contacts we have a session with (it learns its
    /// outside address on a timer of its own, see `keepalive_loop`); our
    /// main socket always refreshes ours toward contacts' standby
    /// addresses.
    fn keepalive_round(&self, standby_due: bool) {
        let standby_due = standby_due
            && self.rec().warm.load(Ordering::Relaxed)
            && lock(&self.rec().standby).is_some();
        let live: Vec<PublicIdentity> = self.sessions().iter().map(|s| s.peer).collect();
        let me = self.identity();
        let contacts = self.contacts();
        let standby = lock(&self.rec().standby).as_ref().map(|s| s.quic.clone());
        let main = self.quic();
        let peers: Vec<(PublicIdentity, PeerPaths)> = lock(&self.rec().peers)
            .iter()
            .map(|(p, pp)| (*p, pp.clone()))
            .collect();
        for (peer, pp) in peers {
            let Some((d, timed)) = contacts
                .get(&peer)
                .filter(|c| c.mutually_approved())
                .and_then(|c| c.discovery_key.map(|d| (d, c.timed_probes)))
            else {
                continue;
            };
            if standby_due
                && live.contains(&peer)
                && let Some(s) = &standby
            {
                let targets = pp
                    .remote
                    .into_iter()
                    .chain(pp.theirs.main.iter().map(|c| c.addr))
                    .filter(|a| is_public(&a.ip()));
                for t in targets.take(8) {
                    self.rec().refreshed.store(true, Ordering::Relaxed);
                    for p in probes_for(&d, &me, timed) {
                        let _ = s.send_raw(t, &p);
                    }
                }
            }
            if let Some(m) = &main {
                for t in standby_targets(&pp, now_ms()) {
                    for p in probes_for(&d, &me, timed) {
                        let _ = m.send_raw(t, &p);
                    }
                }
            }
        }
    }
}

/// Where our main socket keeps a hole open toward `pp`'s standby path:
/// its public standby addresses (at most 8), while it could still dial
/// through them, that is, until a day after its last `Paths` or session
/// (as [`Node::network_switched`] dials only peers that recent). A peer
/// gone longer, or one naming our LAN, loopback or a broadcast address,
/// gets nothing.
fn standby_targets(pp: &PeerPaths, now: u64) -> Vec<SocketAddr> {
    if now.saturating_sub(pp.updated_ms) > ANNOUNCE_WITHIN_MS {
        return Vec::new();
    }
    pp.theirs
        .standby
        .iter()
        .map(|c| c.addr)
        .filter(|a| is_public(&a.ip()))
        .take(8)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standby_holes_go_only_to_public_addresses_of_recent_peers() {
        let at = |a: &str| Candidate {
            kind: CandidateKind::Reflexive,
            addr: a.parse().unwrap(),
        };
        let now = 10 * ANNOUNCE_WITHIN_MS;
        let mut pp = PeerPaths {
            updated_ms: now - 1000,
            theirs: Paths {
                main: vec![],
                standby: vec![
                    at("127.0.0.1:631"),
                    at("192.168.1.1:53"),
                    at("224.0.0.251:5353"),
                    at("203.0.113.9:40000"),
                ],
                beat_ms: 2000,
                cover_ms: None,
            },
            ..PeerPaths::default()
        };
        assert_eq!(
            standby_targets(&pp, now),
            ["203.0.113.9:40000".parse::<SocketAddr>().unwrap()]
        );
        // A peer heard from over a day ago: its standby mapping is long gone.
        pp.updated_ms = now - ANNOUNCE_WITHIN_MS - 1;
        assert!(standby_targets(&pp, now).is_empty());
    }

    #[test]
    fn heartbeats_inside_circuits_leave_room_on_constant_rate_links() {
        for rate in [500, 2000, 5000, 10_000, 30_000].map(Duration::from_millis) {
            let beat = inner_beat_for(Some(rate));
            // A heartbeat frame inside a circuit (its ratchet header is
            // over 2 KB) takes two cells, and a link carries one per tick:
            // heartbeats use at most an eighth of a link, or, with very
            // slow cover, as little as the peer's lease allows.
            assert!(
                beat >= rate * 16 || beat == MAX_BEAT,
                "{beat:?} at {rate:?}"
            );
            assert!(beat >= rate * 4, "{beat:?} at {rate:?}");
            // And the peer's lease, from the beat we tell it, still holds.
            assert!(lease_for(beat.as_millis() as u64) > beat * 2);
        }
        assert_eq!(inner_beat_for(None), HEARTBEAT);
    }

    type Events = tokio::sync::mpsc::UnboundedReceiver<Event>;

    fn test_node(dir: &tempfile::TempDir, name: &str) -> (Node, Events) {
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
    }

    #[tokio::test(start_paused = true)]
    async fn circuit_heartbeats_follow_the_cover_rate_they_advertise() {
        let dir = tempfile::tempdir().unwrap();
        let (a, mut arx) = test_node(&dir, "a");
        let (c, mut crx) = test_node(&dir, "c");
        // A phone on mobile data: slow cover, so a slow beat in circuits.
        a.set_constant_rate(Some(Duration::from_secs(10)));
        // A session inside a relay circuit (the relay itself plays no part).
        let relay = threnody_core::Identity::generate().public();
        let (x, y) = tokio::io::duplex(1 << 20);
        let ((x, ax), (y, cy)) = tokio::join!(
            async {
                let mut x = x;
                let ch = crate::handshake::initiate(&mut x, a.identity_ref(), None).await;
                (x, ch.unwrap())
            },
            async {
                let mut y = y;
                let ch = crate::handshake::accept(&mut y, c.identity_ref()).await;
                (y, ch.unwrap())
            },
        );
        a.spawn_relayed_session(x, ax, relay, true, None);
        c.spawn_relayed_session(y, cy, relay, false, None);
        a.set_approval(&c.identity(), true).unwrap();
        c.set_approval(&a.identity(), true).unwrap();
        for rx in [&mut arx, &mut crx] {
            tokio::time::timeout(Duration::from_secs(20), async {
                while !matches!(
                    rx.recv().await,
                    Some(Event::ApprovalChanged { mutual: true, .. }) | None
                ) {}
            })
            .await
            .unwrap();
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        // It joins Wi-Fi: faster cover, and new addresses to tell contacts.
        // Then back to mobile data, with nothing else to tell, and then
        // cover goes off. The lease `c` gives `a` must hold through each.
        for rate in [Some(2), Some(10), None] {
            a.set_constant_rate(rate.map(Duration::from_secs));
            if rate == Some(2) {
                a.broadcast_paths();
            }
            let ended = tokio::time::timeout(Duration::from_secs(600), async {
                loop {
                    match crx.recv().await {
                        Some(Event::Disconnected { reason, .. }) => return reason,
                        None => return "closed".into(),
                        _ => {}
                    }
                }
            })
            .await;
            assert!(ended.is_err(), "ended at {rate:?} s: {ended:?}");
            assert!(c.sessions().iter().any(|s| s.peer == a.identity()));
        }
    }

    #[tokio::test]
    async fn sessions_lost_one_after_another_keep_one_slot_watcher() {
        let dir = tempfile::tempdir().unwrap();
        let (a, _arx) = test_node(&dir, "a");
        let peer = threnody_core::Identity::generate().public();
        assert!(a.watch(peer, [1; 32], 1));
        for i in 2..50 {
            assert!(!a.watch(peer, [i; 32], u64::from(i)), "a second watcher");
        }
        let w = lock(&a.rec().watching)[&peer];
        assert_eq!(
            (w.slot, w.lost_ms),
            ([49; 32], 49),
            "watches the latest slot"
        );
        // Another peer gets its own.
        assert!(a.watch(threnody_core::Identity::generate().public(), [1; 32], 1));
    }

    /// The file `name` somewhere under `dir`.
    fn find_file(dir: &std::path::Path, name: &str) -> Option<std::path::PathBuf> {
        for e in std::fs::read_dir(dir).ok()?.flatten() {
            let p = e.path();
            if p.is_dir() {
                if let Some(f) = find_file(&p, name) {
                    return Some(f);
                }
            } else if p.file_name().is_some_and(|n| n == name) {
                return Some(p);
            }
        }
        None
    }

    #[tokio::test]
    async fn repeated_paths_neither_rewrite_state_nor_keep_waking_the_radio() {
        let dir = tempfile::tempdir().unwrap();
        let (a, _arx) = test_node(&dir, "a");
        let peer = threnody_core::Identity::generate().public();
        a.update_contacts(|c| {
            c.observe(peer, None, 0);
            let x = c.get_mut(&peer).unwrap();
            (x.local_approved, x.remote_approved) = (true, true);
        });
        let paths = |port: u16| {
            Paths {
                main: vec![Candidate {
                    kind: CandidateKind::Reflexive,
                    addr: SocketAddr::new([203, 0, 113, 4].into(), port),
                }],
                standby: vec![],
                beat_ms: 2000,
                cover_ms: None,
            }
            .encode()
            .unwrap()
        };
        a.on_paths(peer, &paths(1)).unwrap();
        let state = find_file(dir.path(), "recovery.state").expect("saved");
        assert!(a.rec().force.swap(false, Ordering::Relaxed));
        // The same again: nothing to write.
        std::fs::remove_file(&state).unwrap();
        a.on_paths(peer, &paths(1)).unwrap();
        assert!(!state.exists(), "the same paths were written again");
        // New ones are kept, but don't force another standby round so soon.
        a.on_paths(peer, &paths(2)).unwrap();
        assert!(state.exists());
        assert!(
            !a.rec().force.load(Ordering::Relaxed),
            "a second Paths within seconds forced another standby round"
        );
    }

    #[test]
    fn saved_peers_round_trip() {
        let peer = threnody_core::Identity::generate().public();
        let mut peers = HashMap::new();
        peers.insert(
            peer,
            PeerPaths {
                updated_ms: 42,
                slot: Some([7; 32]),
                theirs: Paths {
                    main: vec![Candidate {
                        kind: CandidateKind::Reflexive,
                        addr: "203.0.113.4:7450".parse().unwrap(),
                    }],
                    standby: vec![],
                    beat_ms: 2000,
                    cover_ms: None,
                },
                remote: None,
            },
        );
        let back = decode_peers(&encode_peers(&peers));
        let pp = &back[&peer];
        assert_eq!((pp.updated_ms, pp.slot), (42, Some([7; 32])));
        assert_eq!(pp.theirs, peers[&peer].theirs);
        assert!(decode_peers(&[0, 5, 1, 2]).is_empty());
    }

    /// Two nodes `a` and `c` with a session between them, every frame
    /// passing a tap that records when `a` sent it. `inner` puts the session
    /// inside a relay circuit, else on a direct link.
    async fn tapped_session(
        dir: &tempfile::TempDir,
        rate: Option<Duration>,
        inner: bool,
    ) -> (
        Node,
        Node,
        Arc<Mutex<Vec<tokio::time::Instant>>>,
        Events,
        Events,
    ) {
        use crate::frame::{read_frame, write_frame};
        let (a, mut arx) = test_node(dir, "a");
        let (c, mut crx) = test_node(dir, "c");
        a.set_constant_rate(rate);
        c.set_constant_rate(rate);
        let (x, xt) = tokio::io::duplex(1 << 20);
        let (y, yt) = tokio::io::duplex(1 << 20);
        let sent: Arc<Mutex<Vec<tokio::time::Instant>>> = Arc::default();
        let (mut xr, mut xw) = tokio::io::split(xt);
        let (mut yr, mut yw) = tokio::io::split(yt);
        let log = sent.clone();
        tokio::spawn(async move {
            while let Ok(Some(f)) = read_frame(&mut xr).await {
                lock(&log).push(tokio::time::Instant::now());
                if write_frame(&mut yw, &f).await.is_err() {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            while let Ok(Some(f)) = read_frame(&mut yr).await {
                if write_frame(&mut xw, &f).await.is_err() {
                    break;
                }
            }
        });
        let ((x, ax), (y, cy)) = tokio::join!(
            async {
                let mut x = x;
                let ch = crate::handshake::initiate(&mut x, a.identity_ref(), None).await;
                (x, ch.unwrap())
            },
            async {
                let mut y = y;
                let ch = crate::handshake::accept(&mut y, c.identity_ref()).await;
                (y, ch.unwrap())
            },
        );
        if inner {
            let relay = threnody_core::Identity::generate().public();
            a.spawn_relayed_session(x, ax, relay, true, None);
            c.spawn_relayed_session(y, cy, relay, false, None);
        } else {
            let addr: SocketAddr = "192.0.2.1:7450".parse().unwrap();
            a.spawn_session(x, ax, addr, true, crate::node::Route::Direct(None));
            c.spawn_session(y, cy, addr, false, crate::node::Route::Direct(None));
        }
        a.set_approval(&c.identity(), true).unwrap();
        c.set_approval(&a.identity(), true).unwrap();
        for rx in [&mut arx, &mut crx] {
            tokio::time::timeout(Duration::from_secs(20), async {
                while !matches!(
                    rx.recv().await,
                    Some(Event::ApprovalChanged { mutual: true, .. }) | None
                ) {}
            })
            .await
            .unwrap();
        }
        (a, c, sent, arx, crx)
    }

    /// Frames `a` sent in the window `[from, from + len)`.
    fn sent_in(
        sent: &Mutex<Vec<tokio::time::Instant>>,
        from: tokio::time::Instant,
        len: Duration,
    ) -> usize {
        lock(sent)
            .iter()
            .filter(|t| **t >= from && **t < from + len)
            .count()
    }

    // Applying the same cover rate again, as the apps do for every identity
    // on screen, call and settings changes, sends nothing off schedule.
    #[tokio::test(start_paused = true)]
    async fn unchanged_rate_sends_nothing_in_a_circuit() {
        let dir = tempfile::tempdir().unwrap();
        // 2 s cover on the links, so a 32 s heartbeat in circuits.
        let (a, _c, sent, _arx, _crx) =
            tapped_session(&dir, Some(Duration::from_secs(2)), true).await;
        // Let setup and the circuit's one prekey hand-off (at a random
        // time up to 10 minutes in) finish, then wait for a heartbeat and
        // go mid-interval.
        tokio::time::sleep(Duration::from_secs(660)).await;
        let last = *lock(&sent).last().unwrap();
        tokio::time::sleep_until(last + Duration::from_secs(10)).await;
        let quiet = sent_in(&sent, tokio::time::Instant::now(), Duration::from_secs(10));
        assert_eq!(quiet, 0, "baseline: nothing due for another ~20 s");
        let at = tokio::time::Instant::now();
        a.set_constant_rate(Some(Duration::from_secs(2)));
        tokio::time::sleep(Duration::from_secs(5)).await;
        let n = sent_in(&sent, at, Duration::from_secs(5));
        assert_eq!(n, 0, "{n} frame(s) sent at once on an unchanged rate");
    }

    // A phone that slows its cover with the screen off is woken by every
    // frame a contact sends it: the contact must slow down too, keep the
    // session, and speed up again when the phone does.
    #[tokio::test(start_paused = true)]
    async fn a_contact_follows_a_phones_slower_cover() {
        let dir = tempfile::tempdir().unwrap();
        let secs = Duration::from_secs;
        // `sent` records what `a`, the contact, sends the phone.
        let (a, phone, sent, mut arx, _prx) = tapped_session(&dir, Some(secs(2)), false).await;
        let per_5_min = async || {
            tokio::time::sleep(secs(65)).await;
            let from = tokio::time::Instant::now();
            tokio::time::sleep(secs(300)).await;
            sent_in(&sent, from, secs(300))
        };
        let on = per_5_min().await;
        assert!(on >= 145, "{on} frames in 5 minutes at 2 s");
        phone.set_constant_rate(Some(secs(30)));
        let off = per_5_min().await;
        assert!(
            (9..=12).contains(&off),
            "{off} frames in 5 minutes with the screen off"
        );
        // Paths to every contact (new addresses) keep the slower beat.
        a.broadcast_paths();
        let off = per_5_min().await;
        assert!((9..=12).contains(&off), "{off} frames after a broadcast");
        // A contact that hides when it sends keeps its own rate.
        a.set_pace_messages(true);
        let paced = per_5_min().await;
        assert!(paced >= 145, "{paced} frames in 5 minutes, paced");
        a.set_pace_messages(false);
        assert!(per_5_min().await <= 12);
        // Asking for an even slower rate gets no less than MAX_FOLLOW.
        phone.set_constant_rate(Some(secs(120)));
        let slowest = per_5_min().await;
        assert!(slowest >= 9, "{slowest} frames in 5 minutes at most");
        // The screen comes on; a broadcast before the next slow tick
        // mustn't promise a beat the session doesn't keep yet.
        phone.set_constant_rate(Some(secs(2)));
        phone.broadcast_paths();
        tokio::time::sleep(secs(125)).await;
        let on = per_5_min().await;
        assert!(on >= 145, "{on} frames in 5 minutes, back at 2 s");
        assert!(a.connected(&phone.identity()) && phone.connected(&a.identity()));
        while let Ok(e) = arx.try_recv() {
            assert!(
                !matches!(e, Event::Disconnected { .. }),
                "the session ended: {e:?}"
            );
        }
    }

    // The same on a direct link with cover traffic: an unchanged rate
    // sends no extra `Paths` and keeps the ticker's grid.
    #[tokio::test(start_paused = true)]
    async fn unchanged_rate_keeps_a_links_grid() {
        let dir = tempfile::tempdir().unwrap();
        let rate = Duration::from_secs(30);
        let (a, _c, sent, _arx, _crx) = tapped_session(&dir, Some(rate), false).await;
        tokio::time::sleep(Duration::from_secs(95)).await;
        let last = *lock(&sent).last().unwrap();
        tokio::time::sleep_until(last + Duration::from_secs(10)).await;
        let at = tokio::time::Instant::now();
        a.set_constant_rate(Some(rate));
        tokio::time::sleep(Duration::from_secs(5)).await;
        let n = sent_in(&sent, at, Duration::from_secs(5));
        assert_eq!(n, 0, "{n} frame(s) off the 30 s grid on an unchanged rate");
    }

    // A real change of rate inside a circuit, whose heartbeat it doesn't
    // change, sends nothing at once either: the heartbeat keeps its grid.
    #[tokio::test(start_paused = true)]
    async fn a_rate_change_keeps_a_circuits_heartbeat() {
        let dir = tempfile::tempdir().unwrap();
        // 30 s and 60 s cover both give the longest inner heartbeat.
        let (a, _c, sent, _arx, _crx) =
            tapped_session(&dir, Some(Duration::from_secs(30)), true).await;
        assert_eq!(
            inner_beat_for(Some(Duration::from_secs(30))),
            inner_beat_for(Some(Duration::from_secs(60)))
        );
        // Past the circuit's one prekey hand-off, which goes at a random
        // time up to 10 minutes in (see `run_session`): only the heartbeat
        // is left after that.
        tokio::time::sleep(Duration::from_secs(660)).await;
        let last = *lock(&sent).last().unwrap();
        tokio::time::sleep_until(last + Duration::from_secs(10)).await;
        let at = tokio::time::Instant::now();
        a.set_constant_rate(Some(Duration::from_secs(60)));
        tokio::time::sleep(Duration::from_secs(5)).await;
        let n = sent_in(&sent, at, Duration::from_secs(5));
        assert_eq!(n, 0, "{n} frame(s) sent at once on a rate change");
    }

    /// A contact's view of our paths must not follow the app's
    /// standby-warm policy (app open, a message in the last ten minutes),
    /// or every mutual contact learns when we open the app or message
    /// anyone. Standby candidates are advertised whether or not the hole
    /// is kept warm, and toggling warm sends nothing to contacts.
    #[tokio::test]
    async fn standby_warm_toggles_are_invisible_to_contacts() {
        let dir = tempfile::tempdir().unwrap();
        let (a, mut arx) = test_node(&dir, "a");
        let (c, mut crx) = test_node(&dir, "c");
        assert!(a.reach_enabled() && c.reach_enabled());
        // `a` has a standby path (mobile data while on Wi-Fi), kept cold.
        let cand = Candidate {
            kind: CandidateKind::Reflexive,
            addr: "203.0.113.9:40000".parse().unwrap(),
        };
        let quic = a
            .open_endpoint(
                crate::quic::bind("127.0.0.1:0".parse().unwrap()).unwrap(),
                false,
                true,
            )
            .unwrap();
        *lock(&a.rec().standby) = Some(Standby {
            quic,
            ipv6: vec![],
            candidates: vec![cand],
            pings: HashMap::new(),
            reflected: HashMap::new(),
        });
        let relay = threnody_core::Identity::generate().public();
        let (x, y) = tokio::io::duplex(1 << 20);
        let ((x, ax), (y, cy)) = tokio::join!(
            async {
                let mut x = x;
                let ch = crate::handshake::initiate(&mut x, a.identity_ref(), None).await;
                (x, ch.unwrap())
            },
            async {
                let mut y = y;
                let ch = crate::handshake::accept(&mut y, c.identity_ref()).await;
                (y, ch.unwrap())
            },
        );
        a.spawn_relayed_session(x, ax, relay, true, None);
        c.spawn_relayed_session(y, cy, relay, false, None);
        a.set_approval(&c.identity(), true).unwrap();
        c.set_approval(&a.identity(), true).unwrap();
        for rx in [&mut arx, &mut crx] {
            tokio::time::timeout(Duration::from_secs(60), async {
                while !matches!(
                    rx.recv().await,
                    Some(Event::ApprovalChanged { mutual: true, .. }) | None
                ) {}
            })
            .await
            .unwrap();
        }
        let a_id = a.identity();
        let seen = |c: &Node| {
            lock(&c.rec().peers)
                .get(&a_id)
                .map(|p| (p.updated_ms, p.theirs.clone()))
        };
        // Wait for `a`'s first `Paths` to reach `c`.
        tokio::time::timeout(Duration::from_secs(60), async {
            while seen(&c).is_none_or(|(t, _)| t == 0) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("no Paths from a");
        let (_, before) = seen(&c).unwrap();
        // Mark the entry: any `Paths` that arrives from now on rewrites it.
        lock(&c.rec().peers).get_mut(&a_id).unwrap().updated_ms = 1;
        // The app opens and closes, messages come and go: warm flips. After
        // each flip a message: once it is in, anything sent before it on
        // the session has been handled.
        for (i, on) in [true, false, true, false].into_iter().enumerate() {
            a.set_standby_warm(on);
            a.send_text(&c.identity(), &format!("barrier {i}")).unwrap();
            tokio::time::timeout(Duration::from_secs(60), async {
                while !matches!(crx.recv().await, Some(Event::Message { .. }) | None) {}
            })
            .await
            .expect("barrier message never came");
            let (t, after) = seen(&c).unwrap();
            assert!(
                t == 1 && after == before,
                "warm={on}: a contact got Paths (standby {:?} -> {:?})",
                before.standby,
                after.standby
            );
        }
        assert_eq!(
            before.standby,
            vec![cand],
            "standby candidates advertised only while warm"
        );
    }

    #[tokio::test]
    async fn turning_warm_on_tells_contacts_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (a, mut arx) = test_node(&dir, "a");
        let (c, mut crx) = test_node(&dir, "c");
        assert!(a.reach_enabled() && c.reach_enabled());
        // `a` has a standby path (mobile data while on Wi-Fi), kept cold.
        let cand = Candidate {
            kind: CandidateKind::Reflexive,
            addr: "203.0.113.9:40000".parse().unwrap(),
        };
        let quic = a
            .open_endpoint(
                crate::quic::bind("127.0.0.1:0".parse().unwrap()).unwrap(),
                false,
                true,
            )
            .unwrap();
        *lock(&a.rec().standby) = Some(Standby {
            quic,
            ipv6: vec![],
            candidates: vec![cand],
            pings: HashMap::new(),
            reflected: HashMap::new(),
        });
        let relay = threnody_core::Identity::generate().public();
        let (x, y) = tokio::io::duplex(1 << 20);
        let ((x, ax), (y, cy)) = tokio::join!(
            async {
                let mut x = x;
                let ch = crate::handshake::initiate(&mut x, a.identity_ref(), None).await;
                (x, ch.unwrap())
            },
            async {
                let mut y = y;
                let ch = crate::handshake::accept(&mut y, c.identity_ref()).await;
                (y, ch.unwrap())
            },
        );
        a.spawn_relayed_session(x, ax, relay, true, None);
        c.spawn_relayed_session(y, cy, relay, false, None);
        a.set_approval(&c.identity(), true).unwrap();
        c.set_approval(&a.identity(), true).unwrap();
        for rx in [&mut arx, &mut crx] {
            tokio::time::timeout(Duration::from_secs(60), async {
                while !matches!(
                    rx.recv().await,
                    Some(Event::ApprovalChanged { mutual: true, .. }) | None
                ) {}
            })
            .await
            .unwrap();
        }
        let a_id = a.identity();
        let seen = |c: &Node| {
            lock(&c.rec().peers)
                .get(&a_id)
                .map(|p| (p.updated_ms, p.theirs.clone()))
        };
        // Wait for `a`'s first `Paths` to reach `c`.
        tokio::time::timeout(Duration::from_secs(60), async {
            while seen(&c).is_none_or(|(t, _)| t == 0) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("no Paths from a");
        let (_, before) = seen(&c).unwrap();
        // Mark the entry: any `Paths` that arrives from now on rewrites it.
        lock(&c.rec().peers).get_mut(&a_id).unwrap().updated_ms = 1;
        // Rendezvous running (as on a phone), the standby's mapping changed
        // while it was cold (the carrier forgot it). Warm turns on: the
        // keepalive loop, forced and kicked, runs a round at once.
        *lock(&a.rdv().cfg) = Some(std::sync::Arc::new(crate::reach::ReachConfig::default()));
        lock(&a.rdv().inner).reflectors = vec![
            "127.0.0.1:9".parse().unwrap(),
            "127.0.0.1:10".parse().unwrap(),
        ];
        a.set_standby_warm(true);
        assert!(a.rec().force.swap(false, Ordering::Relaxed));
        a.keepalive_round(true);
        tokio::time::sleep(STANDBY_WAIT + Duration::from_secs(2)).await;
        a.send_text(&c.identity(), "barrier").unwrap();
        tokio::time::timeout(Duration::from_secs(60), async {
            while !matches!(crx.recv().await, Some(Event::Message { .. }) | None) {}
        })
        .await
        .expect("barrier message never came");
        let (t, after) = seen(&c).unwrap();
        assert!(
            t == 1 && after == before,
            "warm on: a contact got Paths (standby {:?} -> {:?})",
            before.standby,
            after.standby
        );
    }

    /// The 5-minute relearn runs while cold, when nothing refreshes the
    /// carrier's mapping. A changed port then says nothing about whether
    /// the keepalive gap is too long, so it must not move the gap.
    #[tokio::test]
    async fn cold_relearn_leaves_the_keepalive_gap_alone() {
        let dir = tempfile::tempdir().unwrap();
        let (a, _arx) = test_node(&dir, "a");
        // A fake DHT node answering every ping with our "outside" address,
        // a new port each time (the carrier forgot the idle mapping).
        let refl = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let refl_addr = refl.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            let mut port: u16 = 40001;
            loop {
                let Ok((n, src)) = refl.recv_from(&mut buf).await else {
                    return;
                };
                let d = &buf[..n];
                let Some(t) = d.windows(5).position(|w| w == b"1:t2:") else {
                    continue;
                };
                let tid = [d[t + 5], d[t + 6]];
                let mut m = b"d2:ip6:".to_vec();
                m.extend_from_slice(&[203, 0, 113, 9]);
                m.extend_from_slice(&port.to_be_bytes());
                m.extend_from_slice(b"1:rd2:id20:");
                m.extend_from_slice(&[7u8; 20]);
                m.extend_from_slice(b"e1:t2:");
                m.extend_from_slice(&tid);
                m.extend_from_slice(b"1:y1:re");
                let _ = refl.send_to(&m, src).await;
                port += 1;
            }
        });
        *lock(&a.rdv().cfg) = Some(std::sync::Arc::new(crate::reach::ReachConfig::default()));
        lock(&a.rdv().inner).reflectors = vec![refl_addr, refl_addr];
        let quic = a
            .open_endpoint(
                crate::quic::bind("127.0.0.1:0".parse().unwrap()).unwrap(),
                false,
                true,
            )
            .unwrap();
        *lock(&a.rec().standby) = Some(Standby {
            quic,
            ipv6: vec![],
            candidates: vec![Candidate {
                kind: CandidateKind::Reflexive,
                addr: "203.0.113.9:40000".parse().unwrap(),
            }],
            pings: HashMap::new(),
            reflected: HashMap::new(),
        });
        assert!(!a.rec().warm.load(Ordering::Relaxed), "cold");
        let before = a.rec().keepalive_ms.load(Ordering::Relaxed);
        // Three cold relearns (15 minutes of the timer).
        for _ in 0..3 {
            a.learn_standby().await;
        }
        let cands = lock(&a.rec().standby).as_ref().unwrap().candidates.clone();
        assert_ne!(
            cands
                .iter()
                .find(|c| c.kind == CandidateKind::Reflexive)
                .map(|c| c.addr.port()),
            Some(40000),
            "the fake reflector wasn't heard"
        );
        let after = a.rec().keepalive_ms.load(Ordering::Relaxed);
        assert_eq!(
            after, before,
            "cold relearns moved the standby keepalive gap {before} ms -> {after} ms"
        );
    }
}
