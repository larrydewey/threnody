//! Reaching contacts across the internet (Appendix N §2–4).
//!
//! - **Candidates:** our LAN and global IPv6 addresses, and our outside
//!   address as seen by session peers (`Observed`) and by DHT nodes we
//!   ping from the QUIC socket (BEP 42 `ip`), so no STUN server is needed.
//! - **Rendezvous:** for each mutually approved contact without a session,
//!   we store our candidates in the Mainline DHT under keys only the two of
//!   us can derive (`threnody_core::rendezvous`), and poll for theirs.
//! - **Hole punching:** both sides probe each other's candidates from the
//!   QUIC socket, opening both NATs; one side dials over QUIC.
//!
//! Nothing here runs while the feature is off, and personas never use it:
//! a direct path shows each side's address to the other.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mainline::async_dht::AsyncDht;
use mainline::{Dht, MutableItem, SigningKey};
use threnody_core::crypto::random_bytes;
use threnody_core::rendezvous::{
    self, Candidate, CandidateKind, Candidates, FLAG_SYMMETRIC, epoch, record_keys,
};
use threnody_core::{PublicIdentity, now_ms};
use tokio::sync::Notify;
use tokio::task::JoinSet;

use crate::error::{NetError, Result};
use crate::node::{Event, Node, lock};
use crate::quic::canonical;
use crate::relay::Hidden;

/// DHT nodes that report the address they see us at (libtorrent's do).
/// Some nodes from the routing table are pinged as well.
pub const DEFAULT_REFLECTORS: &[&str] = &[
    "dht.libtorrent.org:25401",
    "router.bittorrent.com:6881",
    "router.utorrent.com:6881",
];
/// How long punching we start lasts: the contact only joins in once it
/// has polled our record.
const SEEK_FOR: Duration = Duration::from_secs(120);
/// How long a contact we want to reach (a message waits for it, its chat
/// is open) stays marked as sought in our record. Longer than the
/// background poll, so a contact whose app is in the background still
/// sees it once, and answers.
const WANT_FOR: Duration = Duration::from_secs(20 * 60);
/// How long we punch when answering a contact (its record seeks us, or
/// its probe arrived). Our record then seeks it too, and the contact
/// polls every [`ReachConfig::poll_seeking`], so this covers a poll, a
/// read and a write with room to spare.
const ANSWER_FOR: Duration = Duration::from_secs(60);
/// A probe carries no source we can check: one captured on the way and
/// sent again from a forged address made us punch toward that address
/// for a minute, about 500 times what it cost. So a probe starts a punch
/// toward a peer at most this often (unless we seek it), and adds at most
/// [`MAX_PROBED_TARGETS`] new addresses to one under way.
const PROBED_EVERY: Duration = Duration::from_secs(120);
const MAX_PROBED_TARGETS: usize = 2;
/// With "hide when I send" on, how long at most a seek waits before it
/// republishes our record (see [`Node::seek`]).
const SEEK_JITTER: Duration = Duration::from_secs(60);
const PROBE_EVERY: Duration = Duration::from_secs(1);
/// After [`SEEK_FOR`], a contact we still want is probed this often: it
/// keeps our NAT open toward it, so its probes get through whenever it
/// polls our record and answers (from the background, that is late).
const SLOW_PROBE_EVERY: Duration = Duration::from_secs(5);
/// Hearing the contact or new addresses brings back full-rate punching
/// for this long.
const LIVELY_FOR: Duration = Duration::from_secs(60);
/// The dialer waits this long for a probe before dialing anyway.
const DIAL_AFTER: Duration = Duration::from_secs(3);
const REDIAL_EVERY: Duration = Duration::from_secs(5);
/// After a session was lost, the side that didn't move waits this long for
/// the other to dial before dialing itself.
const LOST_DIAL_AFTER: Duration = Duration::from_secs(15);
/// Contacts punched at once.
const MAX_PUNCHES: usize = 4;
/// Of those, people met through a handle or invite (Appendix S): anyone
/// with one can knock, so knocks must leave room for contacts.
const MAX_STRANGER_PUNCHES: usize = 2;
/// Candidates probed per contact (so at most 32 probes in flight).
const MAX_TARGETS: usize = 8;
/// Probe-shaped datagrams looked at per source (an IPv4 address or an
/// IPv6 /64) per second.
const MAX_PROBES_PER_SOURCE: u32 = 16;
/// Sources counted at once; past it, new ones wait for the next second.
const MAX_PROBE_SOURCES: usize = 4096;
/// Waits before punching a contact again after failures.
const BACKOFF: [Duration; 3] = [
    Duration::from_secs(120),
    Duration::from_secs(300),
    Duration::from_secs(900),
];
/// Routing-table nodes pinged for our outside address, besides the reflectors.
const TABLE_REFLECTORS: usize = 6;
const REFLECT_WAIT: Duration = Duration::from_secs(2);
const MAX_REFLEXIVE: usize = 4;
/// Retries of a failed dial to the anchor, backing off between these.
const ANCHOR_RETRY_MIN: Duration = Duration::from_secs(5);
const ANCHOR_RETRY_MAX: Duration = Duration::from_secs(60);
const ANCHOR_DIAL_TIMEOUT: Duration = Duration::from_secs(15);
/// Gathering again this soon while our outside address is unknown.
const UNKNOWN_REGATHER: Duration = Duration::from_secs(30);

#[derive(Clone, Debug)]
pub struct ReachConfig {
    /// DHT bootstrap nodes; `None` uses the public Mainline defaults.
    pub bootstrap: Option<Vec<String>>,
    /// DHT nodes pinged from the QUIC socket to learn our outside address.
    pub reflectors: Vec<String>,
    /// Poll interval for contacts' records while the app is open.
    pub poll_foreground: Duration,
    /// Poll interval in the background.
    pub poll_background: Duration,
    /// Poll interval while we are seeking a contact.
    pub poll_seeking: Duration,
    /// Records are republished at least this often (and when they change).
    pub republish: Duration,
    /// Candidates are gathered again this often (and on network changes).
    pub regather: Duration,
    /// Also offer loopback addresses and keep the DHT on loopback (tests).
    pub loopback: bool,
    /// Offer our LAN address as a candidate (same-NAT dial shortcut).
    /// Off in the netns NAT test, where two subnets can't share one
    /// public address anyway.
    pub local_candidates: bool,
    /// An always-on, mutually approved contact we keep a session with
    /// (direct or through a relay circuit). It carries our address
    /// updates immediately, and its circuit's death means we moved.
    pub anchor: Option<PublicIdentity>,
    /// Ask the router to forward our port (UPnP, PCP, NAT-PMP). On by
    /// default. Off, nothing goes to the router and the rest of
    /// reachability (records in the DHT, hole punching, the anchor) runs
    /// as before: for a machine whose port forward, if any, its owner
    /// sets up by hand, such as a household's mailbox at home.
    pub port_map: bool,
}

impl Default for ReachConfig {
    fn default() -> Self {
        Self {
            bootstrap: None,
            reflectors: DEFAULT_REFLECTORS.iter().map(|s| (*s).to_owned()).collect(),
            poll_foreground: Duration::from_secs(20),
            poll_background: Duration::from_secs(900),
            poll_seeking: Duration::from_secs(15),
            republish: Duration::from_secs(1800),
            regather: Duration::from_secs(600),
            loopback: false,
            local_candidates: true,
            anchor: None,
            port_map: true,
        }
    }
}

/// What the UI can show about internet reachability.
#[derive(Clone, Debug, Default)]
pub struct Reachability {
    pub enabled: bool,
    /// Joined the DHT.
    pub online: bool,
    pub candidates: Vec<Candidate>,
    /// Our NAT gives a new outside port per destination.
    pub symmetric: bool,
    /// Contacts being hole-punched right now.
    pub punching: Vec<PublicIdentity>,
}

/// Why we punch toward a contact.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Urge {
    /// Its record is new to us: we start, and ask it to join in.
    Start,
    /// As [`Urge::Start`], for a knock on our handle or invite. Knocks
    /// aren't signed and can name anyone, so the punch keeps to the
    /// stranger rules whoever it names (and whatever approval says later).
    Knock,
    /// Its record asks for us: join in, even while backing off.
    Answer,
    /// Its probe arrived: it is punching toward us.
    Probed,
    /// Our network changed under a session with it: we know first, so we
    /// dial at once (see `recover`).
    Moved,
    /// Its session ended without warning: probe where it may be now, and
    /// dial only if it hasn't reached us in a few seconds (see `recover`).
    Lost,
    /// A call runs with it over a relay circuit: open a direct path, whose
    /// session then replaces the circuit and carries the call (better
    /// latency, and datagrams for media).
    Upgrade,
}

struct Punch {
    targets: Mutex<Vec<SocketAddr>>,
    lasts: Duration,
    /// Full-rate punching for this long; slow probes after it (see
    /// [`SLOW_PROBE_EVERY`]), dialing only once the contact is heard.
    brisk: Duration,
    /// A probe from the contact arrived.
    heard: Notify,
    /// New addresses for the contact arrived: dial now.
    retarget: Notify,
    we_dial: bool,
    /// With `we_dial`: wait this long before the first dial.
    dial_after: Duration,
    /// The other side is expected to dial: a probe from it means it is
    /// dialing, so don't dial too.
    defer: bool,
    /// Done only once a direct session exists (a relayed one is up
    /// already: see [`Urge::Upgrade`]).
    direct: bool,
    /// Someone met through a handle or invite, not a contact: whoever
    /// wrote its addresses (a knock, a record) may not be it, so we dial
    /// only where its probes came from.
    stranger: bool,
    /// Where the peer's probes came from.
    heard_from: Mutex<Vec<SocketAddr>>,
}

struct Published {
    /// What was published: candidates, flags, seeking, epoch, and the
    /// shared key it was published under (a new session changes the key;
    /// the contact keeps only the last few).
    digest: (Vec<Candidate>, u64, Option<u64>, u64, [u8; 32]),
    at: Instant,
}

#[derive(Default)]
pub(crate) struct Inner {
    pub(crate) candidates: Vec<Candidate>,
    pub(crate) symmetric: bool,
    /// Our address as each session peer sees it.
    observed: HashMap<PublicIdentity, SocketAddr>,
    /// DHT pings in flight: transaction id → node.
    pings: HashMap<[u8; 2], SocketAddr>,
    /// Our address as each pinged DHT node sees it.
    reflected: HashMap<SocketAddr, SocketAddr>,
    published: HashMap<PublicIdentity, Published>,
    /// Each contact's own point in the republish period (seconds), chosen
    /// at random: its record is republished (and moves to a new hour's
    /// key) when the clock passes that point, so the records don't all go
    /// out at once every period or when the hour turns.
    phase: HashMap<PublicIdentity, u64>,
    /// Contacts we want to reach, until (ms).
    seeking: HashMap<PublicIdentity, u64>,
    /// The newest record acted on, per contact.
    seen: HashMap<PublicIdentity, u64>,
    /// Meeting points contacts' records name (see `meeting`), and the
    /// contacts we are trying to meet there now.
    meet_at: HashMap<PublicIdentity, Vec<threnody_core::rendezvous::MeetingPoint>>,
    meeting_now: HashSet<PublicIdentity>,
    punches: HashMap<PublicIdentity, Arc<Punch>>,
    /// Per source: start of the current second and probes looked at in it.
    probe_rate: HashMap<crate::gate::Source, (Instant, u32)>,
    /// Failures so far and when punching may start again.
    backoff: HashMap<PublicIdentity, (usize, Instant)>,
    /// When we last started punching each contact (ms).
    last_punch: HashMap<PublicIdentity, u64>,
    /// When a recognised probe last started a punch, per peer (see
    /// [`PROBED_EVERY`]).
    probed: HashMap<PublicIdentity, Instant>,
    /// Publishing rounds in a row where every write failed.
    put_failures: u32,
    /// DHT nodes to ping for our outside address, resolved and kept, so a
    /// network change needs no DNS before the pings go out.
    pub(crate) reflectors: Vec<SocketAddr>,
    /// The last DHT routing table, to rejoin from quickly.
    warm_nodes: Vec<String>,
    /// External addresses the router forwarded to us.
    pub(crate) mapped: Vec<SocketAddr>,
}

pub(crate) struct ReachState {
    enabled: AtomicBool,
    pub(crate) foreground: AtomicBool,
    started: AtomicBool,
    dht: Mutex<Option<AsyncDht>>,
    pub(crate) inner: Mutex<Inner>,
    pub(crate) regather: Notify,
    pub(crate) republish: Notify,
    poll: Notify,
    pub(crate) cfg: Mutex<Option<Arc<ReachConfig>>>,
    /// The always-on contact we keep a session with ([`Node::set_anchor`]).
    anchor: Mutex<Option<PublicIdentity>>,
    /// The anchor changed, or the network did: dial it now.
    anchor_kick: Notify,
    /// Our handle and handle lookups (Appendix S).
    pub(crate) handles: crate::handle::HandleState,
    /// When the network last changed (ms): a session older than that may
    /// be dead without our knowing yet, so it is no first hop for a
    /// background onion circuit (see `Node::reconnect_hidden`).
    pub(crate) changed_ms: AtomicU64,
    /// When background reconnections now dialing directly, to bring up
    /// a first hop for the others, took their turns.
    pub(crate) first_hop: crate::relay::FirstHopClaims,
}

impl ReachState {
    pub(crate) fn new(enabled: bool) -> Self {
        Self {
            enabled: AtomicBool::new(enabled),
            foreground: AtomicBool::new(true),
            started: AtomicBool::new(false),
            dht: Mutex::new(None),
            inner: Mutex::default(),
            regather: Notify::new(),
            republish: Notify::new(),
            poll: Notify::new(),
            cfg: Mutex::new(None),
            anchor: Mutex::new(None),
            anchor_kick: Notify::new(),
            handles: Default::default(),
            changed_ms: AtomicU64::new(0),
            first_hop: Default::default(),
        }
    }
}

/// The longest KRPC reply we take. We only send pings, and their replies
/// are under 200 bytes; anything longer is not ours to read.
const MAX_KRPC_REPLY: usize = 512;

/// Whether a datagram is a KRPC (DHT) reply to one of our pings.
pub(crate) fn is_krpc_reply(data: &[u8]) -> bool {
    (12..=MAX_KRPC_REPLY).contains(&data.len())
        && data[0] == b'd'
        && data.last() == Some(&b'e')
        && find(data, b"1:y1:r").is_some()
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

pub(crate) fn krpc_ping(tid: [u8; 2]) -> Vec<u8> {
    let mut m = b"d1:ad2:id20:".to_vec();
    m.extend_from_slice(&random_bytes::<20>());
    m.extend_from_slice(b"e1:q4:ping1:t2:");
    m.extend_from_slice(&tid);
    m.extend_from_slice(b"1:y1:qe");
    m
}

/// The transaction id and our address (BEP 42 `ip`) from a ping reply.
pub(crate) fn parse_krpc_reply(data: &[u8]) -> Option<([u8; 2], SocketAddr)> {
    let t = find(data, b"1:t2:")? + 5;
    let tid = [*data.get(t)?, *data.get(t + 1)?];
    let addr = if let Some(i) = find(data, b"2:ip6:") {
        let b = data.get(i + 6..i + 12)?;
        SocketAddr::new(
            IpAddr::from([b[0], b[1], b[2], b[3]]),
            u16::from_be_bytes([b[4], b[5]]),
        )
    } else {
        let i = find(data, b"2:ip18:")?;
        let b = data.get(i + 7..i + 25)?;
        let ip: [u8; 16] = b[..16].try_into().ok()?;
        SocketAddr::new(IpAddr::from(ip), u16::from_be_bytes([b[16], b[17]]))
    };
    Some((tid, canonical(addr)))
}

/// The address the OS would send from to reach `probe` (no packet is sent).
fn route_source(bind: &str, probe: &str) -> Option<IpAddr> {
    let s = std::net::UdpSocket::bind(bind).ok()?;
    s.connect(probe).ok()?;
    Some(s.local_addr().ok()?.ip())
}

pub(crate) fn is_global_v6(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.segments()[0] & 0xe000 == 0x2000)
}

/// A unicast address on the internet: not private, shared (CGNAT),
/// loopback, link-local, multicast, broadcast, "this network" (0/8) or
/// reserved (240/4).
pub(crate) fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || o[0] == 0
                || o[0] >= 240
                || o[0] == 100 && o[1] & 0xc0 == 64)
        }
        v6 => is_global_v6(v6),
    }
}

impl Node {
    pub(crate) fn rdv(&self) -> &ReachState {
        &self.shared.reach
    }

    /// Whether contacts may be reached across the internet: router-free
    /// rendezvous in the public DHT and hole punching (on by default; never
    /// for anonymous identities).
    pub fn reach_enabled(&self) -> bool {
        self.rdv().enabled.load(Ordering::Relaxed)
    }

    /// Turns internet reachability on or off. An anonymous identity stays
    /// off: a direct path shows its address to the peer.
    pub fn set_reach(&self, on: bool) {
        let on = on && !self.shared.persona;
        if self.rdv().enabled.swap(on, Ordering::Relaxed) != on {
            if !on {
                // Leave the DHT; nothing more is published or fetched.
                *lock(&self.rdv().dht) = None;
                lock(&self.rdv().inner).published.clear();
            }
            self.rdv().regather.notify_one();
            self.rdv().republish.notify_one();
            self.rdv().poll.notify_one();
            self.rdv().handles.kick.notify_one();
        }
    }

    /// Tries to reach contact `peer` at the meeting points its record
    /// names, unless that is under way already.
    pub(crate) fn meet_contact(&self, peer: PublicIdentity) {
        let points = {
            let mut inner = lock(&self.rdv().inner);
            if self.connected(&peer) || !inner.meeting_now.insert(peer) {
                return;
            }
            inner.meet_at.get(&peer).cloned().unwrap_or_default()
        };
        let node = self.clone();
        tokio::spawn(async move {
            for m in &points {
                if node.connected(&peer)
                    || node.connect_meeting(peer.fingerprint(), m).await.is_ok()
                {
                    break;
                }
            }
            lock(&node.rdv().inner).meeting_now.remove(&peer);
        });
    }

    /// Publishes every record again at once (what they carry changed).
    pub(crate) fn republish_all(&self) {
        lock(&self.rdv().inner).published.clear();
        self.rdv().republish.notify_one();
        self.rdv().handles.kick.notify_one();
    }

    /// Tells rendezvous whether the app is in the foreground (contacts'
    /// records are polled more often then).
    pub fn set_foreground(&self, on: bool) {
        if !self.rdv().foreground.swap(on, Ordering::Relaxed) && on {
            self.rdv().poll.notify_one();
            // Knocks on our handle waiting since we went to the background.
            self.rdv().handles.kick.notify_one();
        }
    }

    /// We want to reach `peer` now (a message is waiting, or its chat is
    /// open): tell it through our record, and look for its record at once.
    pub fn seek(&self, peer: &PublicIdentity) {
        if !self.reach_enabled() || self.connected(peer) {
            return;
        }
        let until = now_ms() + WANT_FOR.as_millis() as u64;
        {
            let mut inner = lock(&self.rdv().inner);
            inner.seeking.insert(*peer, until);
            inner.backoff.remove(peer);
        }
        // Republishing at once puts a DHT write on the wire the moment the
        // user sends (or opens a chat): with "hide when I send" on, it
        // waits a random while instead, so the write no longer dates the
        // send to the second. The seeking itself starts now; the regular
        // rounds pick it up too.
        if self.pace_messages()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            let node = self.clone();
            let wait = Duration::from_millis(
                u64::from_le_bytes(threnody_core::crypto::random_bytes())
                    % SEEK_JITTER.as_millis() as u64,
            );
            rt.spawn(async move {
                tokio::time::sleep(wait).await;
                node.rdv().republish.notify_one();
                node.rdv().poll.notify_one();
            });
            return;
        }
        self.rdv().republish.notify_one();
        self.rdv().poll.notify_one();
    }

    /// The network changed: gather candidates again, publish and poll.
    pub fn network_changed(&self) {
        self.rdv().changed_ms.store(now_ms(), Ordering::Relaxed);
        crate::discovery::forget_prefixes();
        {
            let mut inner = lock(&self.rdv().inner);
            inner.backoff.clear();
            // Where peers and DHT nodes saw us is where we were: gathering
            // now must not offer the old network's address again.
            inner.observed.clear();
            inner.reflected.clear();
        }
        // The anchor needs no DHT: dial it from the new network at once.
        self.rdv().anchor_kick.notify_one();
        // DHT write tokens are bound to our address: rejoin from the new
        // one, starting from the nodes we knew, so it takes a moment.
        let old = lock(&self.rdv().dht).take();
        let node = self.clone();
        tokio::spawn(async move {
            if let Some(old) = old {
                let nodes = old.to_bootstrap().await;
                lock(&node.rdv().inner).warm_nodes = nodes;
            }
            node.leave_dht();
            node.rdv().regather.notify_one();
            node.rdv().poll.notify_one();
        });
    }

    pub fn reachability(&self) -> Reachability {
        let inner = lock(&self.rdv().inner);
        Reachability {
            enabled: self.reach_enabled(),
            online: lock(&self.rdv().dht).is_some(),
            candidates: inner.candidates.clone(),
            symmetric: inner.symmetric,
            punching: inner.punches.keys().copied().collect(),
        }
    }

    pub(crate) fn connected(&self, peer: &PublicIdentity) -> bool {
        self.sessions().iter().any(|s| s.peer == *peer)
    }

    pub(crate) fn connected_directly(&self, peer: &PublicIdentity) -> bool {
        self.sessions()
            .iter()
            .any(|s| s.peer == *peer && s.via.is_none())
    }

    /// Our session with `peer` runs over a relay circuit (Appendix G), not
    /// an onion one: those are relayed on purpose, to hide who talks to
    /// whom, and stay that way.
    pub(crate) fn relayed(&self, peer: &PublicIdentity) -> bool {
        self.sessions()
            .iter()
            .any(|s| s.peer == *peer && s.transport == "relay")
    }

    /// Punches toward the addresses `peer` gave us over our relayed
    /// session (its `Paths`), so a direct session can take over from the
    /// circuit. The peer does the same from its side. True if it started.
    pub(crate) fn upgrade_path(&self, peer: PublicIdentity) -> bool {
        if !self.relayed(&peer) || self.connected_directly(&peer) {
            return false;
        }
        let targets = self.their_paths(&peer);
        self.punch(peer, &targets, false, Urge::Upgrade)
    }

    /// Mutually approved contacts with discovery keys and no session.
    fn unreached(&self) -> Vec<(PublicIdentity, Vec<[u8; 32]>)> {
        let sessions = self.sessions();
        self.approved()
            .into_iter()
            .filter(|(p, _)| !sessions.iter().any(|s| s.peer == *p))
            .collect()
    }

    /// Mutually approved contacts with discovery keys. Our records stay
    /// current for all of them, connected or not: a session can die
    /// unnoticed, and a stale record sends the contact to an old address.
    fn approved(&self) -> Vec<(PublicIdentity, Vec<[u8; 32]>)> {
        self.contacts()
            .iter()
            .filter(|c| c.mutually_approved() && !c.blocked)
            .filter_map(|c| {
                let keys: Vec<_> = c.recognition_keys().copied().collect();
                (!keys.is_empty()).then_some((c.key, keys))
            })
            .collect()
    }

    fn leave_dht(&self) {
        *lock(&self.rdv().dht) = None;
        let mut inner = lock(&self.rdv().inner);
        inner.published.clear();
        inner.put_failures = 0;
    }

    pub(crate) fn reach_config(&self) -> Option<Arc<ReachConfig>> {
        lock(&self.rdv().cfg).clone()
    }

    pub(crate) fn dht(&self) -> Option<AsyncDht> {
        lock(&self.rdv().dht).clone()
    }

    /// Starts rendezvous and hole punching over the QUIC endpoint
    /// ([`Node::listen_quic`] first). While the feature is off, the tasks
    /// wait and the node stays out of the DHT.
    pub fn start_reach(&self, cfg: ReachConfig) -> Result<()> {
        if self.quic().is_none() {
            return Err(NetError::NotAllowed(
                "internet reachability needs the QUIC endpoint".into(),
            ));
        }
        if self.rdv().started.swap(true, Ordering::Relaxed) {
            return Ok(());
        }
        if cfg.anchor.is_some() {
            *lock(&self.rdv().anchor) = cfg.anchor;
        }
        let cfg = Arc::new(cfg);
        *lock(&self.rdv().cfg) = Some(cfg.clone());
        if cfg.port_map
            && let Some(port) = std::num::NonZeroU16::new(self.quic_addr().map_or(0, |a| a.port()))
        {
            let node = self.clone();
            tokio::spawn(async move { crate::portmap::run(node, port).await });
        }
        let node = self.clone();
        tokio::spawn(async move { node.keepalive_loop().await });
        let node = self.clone();
        tokio::spawn(async move { node.anchor_loop().await });
        let (node, c) = (self.clone(), cfg.clone());
        tokio::spawn(async move { node.gather_loop(&c).await });
        let (node, c) = (self.clone(), cfg.clone());
        tokio::spawn(async move { node.publish_loop(&c).await });
        let (node, c) = (self.clone(), cfg.clone());
        tokio::spawn(async move { node.handle_loop(&c).await });
        let node = self.clone();
        tokio::spawn(async move { node.poll_loop(&cfg).await });
        Ok(())
    }

    /// Waits for `d`, a notification, or shutdown (`false`).
    pub(crate) async fn pause(&self, d: Duration, n: &Notify) -> bool {
        let closed = self.closed();
        tokio::select! {
            () = tokio::time::sleep(d) => true,
            () = n.notified() => true,
            () = closed => false,
        }
    }

    async fn gather_loop(&self, cfg: &ReachConfig) {
        loop {
            if self.reach_enabled() {
                if self.dht().is_none() {
                    let warm = lock(&self.rdv().inner).warm_nodes.clone();
                    match join_dht(cfg, &warm).await {
                        Ok(dht) => *lock(&self.rdv().dht) = Some(dht),
                        Err(e) => eprintln!("threnody: joining the DHT failed: {e}"),
                    }
                    if !self.reach_enabled() {
                        *lock(&self.rdv().dht) = None;
                    }
                }
                self.gather(cfg).await;
                self.rdv().poll.notify_one();
            }
            // Until we know our outside address (the DHT may not have
            // answered yet), try again soon.
            let known = lock(&self.rdv().inner)
                .candidates
                .iter()
                .any(|c| c.kind == CandidateKind::Reflexive);
            let wait = if known || !self.reach_enabled() {
                cfg.regather
            } else {
                cfg.regather.min(UNKNOWN_REGATHER)
            };
            if !self.pause(wait, &self.rdv().regather).await {
                break;
            }
        }
    }

    /// The always-on contact this node keeps a session with, if any.
    pub fn anchor(&self) -> Option<PublicIdentity> {
        *lock(&self.rdv().anchor)
    }

    /// Keeps a direct session with `anchor`, an always-on mutually
    /// approved contact with a public address (a relay node you run, say),
    /// in the background too, or stops (`None`). Contacts that keep a
    /// session with it too can then always reach us through it as a relay
    /// circuit, and our address updates reach it at once. Unlike the DHT
    /// rendezvous, this works with internet reachability off: it only
    /// dials the anchor's own address.
    pub fn set_anchor(&self, anchor: Option<PublicIdentity>) -> Result<()> {
        if let Some(a) = &anchor
            && !self
                .contacts()
                .get(a)
                .is_some_and(|c| c.mutually_approved())
        {
            return Err(NetError::NotAllowed(
                "the always-on relay must be a mutually approved contact".into(),
            ));
        }
        *lock(&self.rdv().anchor) = anchor;
        self.rdv().anchor_kick.notify_one();
        Ok(())
    }

    /// Whether we have a direct session with the anchor now.
    pub fn anchor_connected(&self) -> bool {
        self.anchor().is_some_and(|a| self.connected_directly(&a))
    }

    /// Keeps a direct session with the anchor ([`Node::set_anchor`]): dials
    /// its address when there is none, backing off from 5 s to a minute
    /// while that fails, and at once when the anchor or the network
    /// changes.
    async fn anchor_loop(&self) {
        let mut wait = ANCHOR_RETRY_MIN;
        loop {
            match self.anchor() {
                Some(anchor) if !self.connected_directly(&anchor) => {
                    if self.dial_anchor(anchor).await {
                        wait = ANCHOR_RETRY_MIN;
                    } else {
                        wait = (wait * 2).min(ANCHOR_RETRY_MAX);
                    }
                }
                _ => wait = ANCHOR_RETRY_MIN,
            }
            let closed = self.closed();
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = self.rdv().anchor_kick.notified() => wait = ANCHOR_RETRY_MIN,
                () = closed => break,
            }
        }
    }

    /// Dials the anchor at its last known address (directly, never through
    /// a circuit: a relayed session can't relay for others). Without one,
    /// asks the DHT where it is.
    async fn dial_anchor(&self, anchor: PublicIdentity) -> bool {
        let addr = self
            .contacts()
            .get(&anchor)
            .and_then(|c| c.last_addr.clone());
        let Some(addr) = addr else {
            self.seek(&anchor);
            return false;
        };
        match tokio::time::timeout(
            ANCHOR_DIAL_TIMEOUT,
            self.connect(&addr, Some(anchor.fingerprint())),
        )
        .await
        {
            Ok(Ok(_)) => true,
            Ok(Err(e)) => {
                self.emit(Event::ReachNote {
                    note: format!("always-on relay {addr}: {e}"),
                });
                false
            }
            Err(_) => false,
        }
    }

    /// DHT nodes to ping for our outside address: the cached list, else
    /// the configured reflectors and some of the routing table (resolved
    /// now and cached for next time).
    pub(crate) async fn reflectors(&self, cfg: &ReachConfig) -> Vec<SocketAddr> {
        let cached = lock(&self.rdv().inner).reflectors.clone();
        if cached.len() >= 2 {
            // Refresh in the background for next time.
            let (node, cfg) = (self.clone(), cfg.clone());
            tokio::spawn(async move {
                let fresh = node.resolve_reflectors(&cfg).await;
                if !fresh.is_empty() {
                    lock(&node.rdv().inner).reflectors = fresh;
                }
            });
            return cached;
        }
        let fresh = self.resolve_reflectors(cfg).await;
        lock(&self.rdv().inner).reflectors = fresh.clone();
        fresh
    }

    async fn resolve_reflectors(&self, cfg: &ReachConfig) -> Vec<SocketAddr> {
        let mut targets = Vec::new();
        for r in &cfg.reflectors {
            if let Ok(addrs) = tokio::net::lookup_host(r.as_str()).await {
                targets.extend(addrs.filter(SocketAddr::is_ipv4).take(1));
            }
        }
        if let Some(dht) = self.dht() {
            let table = dht.to_bootstrap().await;
            targets.extend(
                table
                    .iter()
                    .filter_map(|s| s.parse::<SocketAddr>().ok())
                    .take(TABLE_REFLECTORS),
            );
        }
        targets
    }

    /// Gathers our candidates; republishes when they changed.
    pub(crate) async fn gather(&self, cfg: &ReachConfig) {
        let Some(quic) = self.quic() else { return };
        let port = quic.local.port();
        let mut list = Vec::new();
        if cfg.loopback || quic.local.ip().is_loopback() {
            list.push(Candidate {
                kind: CandidateKind::Local,
                addr: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port),
            });
        }
        // Addresses the router forwards to us: dialable without a punch.
        for a in lock(&self.rdv().inner).mapped.clone() {
            list.push(Candidate {
                kind: CandidateKind::Reflexive,
                addr: a,
            });
        }
        if cfg.local_candidates
            && let Some(ip) = route_source("0.0.0.0:0", "8.8.8.8:53")
            && !ip.is_loopback()
            && !ip.is_unspecified()
        {
            list.push(Candidate {
                kind: CandidateKind::Local,
                addr: SocketAddr::new(ip, port),
            });
        }
        if quic.can_reach(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
            && let Some(ip) = route_source("[::]:0", "[2001:4860:4860::8888]:53")
            && is_global_v6(&ip)
        {
            list.push(Candidate {
                kind: CandidateKind::Ipv6,
                addr: SocketAddr::new(ip, port),
            });
        }

        // Our outside address, from DHT nodes pinged off the QUIC socket.
        let targets = self.reflectors(cfg).await;
        {
            let mut inner = lock(&self.rdv().inner);
            inner.pings.clear();
            inner.reflected.clear();
            for t in &targets {
                let tid: [u8; 2] = random_bytes();
                if quic.send_raw(*t, &krpc_ping(tid)).is_ok() {
                    inner.pings.insert(tid, *t);
                }
            }
        }
        // Three answers are enough: two that agree outvote one that lies,
        // and three that differ show a symmetric NAT.
        let deadline = Instant::now() + REFLECT_WAIT;
        while !targets.is_empty()
            && Instant::now() < deadline
            && lock(&self.rdv().inner).reflected.len() < 3
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let dht_guess = match self.dht() {
            Some(dht) => dht.info().await.public_address(),
            None => None,
        };

        let mut inner = lock(&self.rdv().inner);
        let answered: Vec<String> = inner.reflected.values().map(ToString::to_string).collect();
        let note = format!(
            "{} of {} DHT nodes reported our address: {}",
            answered.len(),
            inner.pings.len(),
            answered.join(", ")
        );
        inner.pings.clear();
        let contacts = self.contacts();
        // Only approved peers' observations count: anyone else could steer
        // our probes at an address of its choosing.
        let observed: Vec<SocketAddr> = inner
            .observed
            .iter()
            .filter(|(p, _)| contacts.get(p).is_some_and(|c| c.mutually_approved()))
            .map(|(_, a)| *a)
            .collect();
        let reported: Vec<SocketAddr> = inner.reflected.values().copied().collect();
        let seen: Vec<SocketAddr> = reported.iter().chain(&observed).copied().collect();
        let dht_ip = dht_guess.map(|g| IpAddr::V4(*g.ip()));
        let (mut reflexive, symmetric) = outside_v4(&reported, &observed, dht_ip);
        if reflexive.is_empty()
            && let Some(g) = dht_guess
            && is_public(&IpAddr::V4(*g.ip()))
        {
            // Many NATs keep the port: the DHT's view of our IP, our port.
            reflexive.push(SocketAddr::new(IpAddr::V4(*g.ip()), port));
        }
        // Global IPv6 addresses peers see us at: the one the OS sends from
        // can differ from the route's preferred one (a temporary address),
        // and with no NAT in the way each is worth offering.
        // Only one an approved contact reports, two DHT nodes agree on, or
        // in the /64 of an address of our own: a single DHT node could
        // otherwise add any address, as for IPv4 (section 2).
        let ours: Vec<IpAddr> = list.iter().map(|c| c.addr.ip()).collect();
        let same_64 = |a: &IpAddr, b: &IpAddr| match (a, b) {
            (IpAddr::V6(a), IpAddr::V6(b)) => a.segments()[..4] == b.segments()[..4],
            _ => false,
        };
        let trusted = |a: &SocketAddr| {
            observed.iter().any(|o| o.ip() == a.ip())
                || reported.iter().filter(|r| r.ip() == a.ip()).count() >= 2
                || ours.iter().any(|o| same_64(o, &a.ip()))
        };
        for a in seen
            .iter()
            .filter(|a| is_global_v6(&a.ip()) && trusted(a))
            .take(2)
        {
            list.push(Candidate {
                kind: CandidateKind::Ipv6,
                addr: SocketAddr::new(a.ip(), port),
            });
        }
        list.extend(
            reflexive
                .into_iter()
                .take(MAX_REFLEXIVE)
                .map(|addr| Candidate {
                    kind: CandidateKind::Reflexive,
                    addr,
                }),
        );
        let mut unique = Vec::new();
        for c in list {
            if !unique.iter().any(|u: &Candidate| u.addr == c.addr) {
                unique.push(c);
            }
        }
        unique.sort_by_key(|c| c.kind.rank());
        unique.truncate(rendezvous::MAX_CANDIDATES);
        if unique != inner.candidates || symmetric != inner.symmetric {
            inner.candidates = unique;
            inner.symmetric = symmetric;
            let candidates = inner.candidates.iter().map(|c| c.addr).collect();
            drop(inner);
            self.emit(Event::ReachNote { note });
            self.emit(Event::Addresses {
                candidates,
                symmetric,
            });
            self.broadcast_paths();
            self.rdv().republish.notify_one();
            // Our handle's record says where we are too (Appendix S).
            self.rdv().handles.kick.notify_one();
        }
    }

    async fn publish_loop(&self, cfg: &ReachConfig) {
        loop {
            if self.reach_enabled()
                && let Some(dht) = self.dht()
            {
                self.publish_due(&dht, cfg).await;
            }
            if !self
                .pause(Duration::from_secs(60), &self.rdv().republish)
                .await
            {
                break;
            }
        }
    }

    /// Publishes our record for every contact whose record is missing,
    /// stale or out of date.
    async fn publish_due(&self, dht: &AsyncDht, cfg: &ReachConfig) {
        let now = now_ms();
        let ep = epoch(now / 1000);
        let me = self.identity();
        let mut puts = JoinSet::new();
        {
            let mut inner = lock(&self.rdv().inner);
            if inner.candidates.is_empty() {
                return;
            }
            inner.seeking.retain(|_, until| *until > now);
            let flags = if inner.symmetric { FLAG_SYMMETRIC } else { 0 };
            let approved = self.approved();
            inner
                .phase
                .retain(|p, _| approved.iter().any(|(a, _)| a == p));
            let period = cfg.republish.as_secs().max(1);
            let now_s = now / 1000;
            for (peer, keys) in approved {
                let seeking = inner.seeking.get(&peer).copied();
                let digest = (inner.candidates.clone(), flags, seeking, ep, keys[0]);
                let phase = *inner
                    .phase
                    .entry(peer)
                    .or_insert_with(|| u64::from_le_bytes(random_bytes::<8>()) % period);
                let fresh = inner.published.get(&peer).is_some_and(|p| {
                    // The record says the same (the hour aside), and the
                    // contact's point in the period hasn't come round since.
                    let (c, f, s, _, k) = &p.digest;
                    let same = (c, *f, *s, k) == (&digest.0, flags, seeking, &digest.4);
                    let at_s = now_s.saturating_sub(p.at.elapsed().as_secs());
                    let round = |t: u64| (t + period - phase) / period;
                    same && round(now_s) == round(at_s)
                });
                if fresh {
                    continue;
                }
                let record = Candidates {
                    list: inner.candidates.clone(),
                    issued_ms: now,
                    flags,
                    seeking_until_ms: seeking,
                    meetings: self.own_meetings(),
                };
                inner.published.insert(
                    peer,
                    Published {
                        digest,
                        at: Instant::now(),
                    },
                );
                // The current key: the contact recognises it whichever of
                // its recent keys it calls current.
                let d = keys[0];
                let dht = dht.clone();
                puts.spawn(async move {
                    let rk = record_keys(&d, &me, ep);
                    let value = rendezvous::seal_record(&rk, &record).ok()?;
                    let signer = SigningKey::from_bytes(&rk.signing_seed);
                    let seq = rendezvous::dht_seq(record.issued_ms / 1000, ep);
                    let item = MutableItem::new(signer, &value, seq, Some(&rk.salt));
                    let r = dht.put_mutable(item, None).await.map_err(|e| e.to_string());
                    Some((peer, r.map(|_| record.list.len())))
                });
            }
        }
        let (mut tried, mut failed) = (0, 0);
        while let Some(r) = puts.join_next().await {
            let Ok(Some((peer, r))) = r else { continue };
            tried += 1;
            let note = match r {
                Ok(n) => format!("published {n} address(es) for {}", peer.fingerprint()),
                Err(e) => {
                    failed += 1;
                    // Try again on the next round.
                    lock(&self.rdv().inner).published.remove(&peer);
                    format!("publishing for {} failed: {e}", peer.fingerprint())
                }
            };
            self.emit(Event::ReachNote { note });
        }
        if tried > 0 {
            let rejoin = {
                let mut inner = lock(&self.rdv().inner);
                inner.put_failures = if failed == tried {
                    inner.put_failures + 1
                } else {
                    0
                };
                inner.put_failures >= 2
            };
            if rejoin {
                // Nobody accepts our writes: our address probably changed
                // under the DHT client (stale write tokens). Rejoin.
                self.emit(Event::ReachNote {
                    note: "DHT writes keep failing; rejoining".into(),
                });
                self.leave_dht();
                self.rdv().regather.notify_one();
            }
        }
    }

    /// Contacts we seek and have no session with.
    fn sought(&self) -> Vec<PublicIdentity> {
        let now = now_ms();
        let sought: Vec<PublicIdentity> = lock(&self.rdv().inner)
            .seeking
            .iter()
            .filter(|(_, t)| **t > now)
            .map(|(p, _)| *p)
            .collect();
        sought.into_iter().filter(|p| !self.connected(p)).collect()
    }

    /// Polls every contact's record at the foreground or background rate,
    /// and the records of contacts we seek more often in between.
    async fn poll_loop(&self, cfg: &ReachConfig) {
        let mut last_full: Option<Instant> = None;
        let mut woken = true;
        loop {
            let every = if self.rdv().foreground.load(Ordering::Relaxed) {
                cfg.poll_foreground
            } else {
                cfg.poll_background
            };
            let full = woken || last_full.is_none_or(|t| t.elapsed() >= every);
            if self.reach_enabled()
                && let Some(dht) = self.dht()
            {
                let only = (!full).then(|| self.sought());
                self.poll_all(&dht, cfg, only.as_deref()).await;
                if full {
                    last_full = Some(Instant::now());
                }
            }
            let next_full = every.saturating_sub(last_full.map_or(Duration::ZERO, |t| t.elapsed()));
            let wait = if self.sought().is_empty() {
                next_full
            } else {
                cfg.poll_seeking.min(next_full)
            };
            let closed = self.closed();
            woken = tokio::select! {
                () = tokio::time::sleep(wait) => false,
                () = self.rdv().poll.notified() => true,
                () = closed => break,
            };
        }
    }

    /// Fetches the records of contacts we have no session with (only
    /// those in `only`, if given), and punches those that are fresh and
    /// new to us, or seeking us.
    async fn poll_all(&self, dht: &AsyncDht, cfg: &ReachConfig, only: Option<&[PublicIdentity]>) {
        let mut gets = JoinSet::new();
        for (peer, keys) in self.unreached() {
            if only.is_some_and(|o| !o.contains(&peer)) {
                continue;
            }
            let dht = dht.clone();
            gets.spawn(async move { (peer, fetch(&dht, &peer, &keys).await) });
        }
        let now = now_ms();
        // Records are republished every `republish`: older means gone.
        let max_age = cfg.republish.as_millis() as u64 * 3 / 2;
        while let Some(r) = gets.join_next().await {
            let Ok((peer, Some(rec))) = r else { continue };
            self.emit(Event::ReachNote {
                note: format!(
                    "record from {}: {} address(es), {} s old{}",
                    peer.fingerprint(),
                    rec.list.len(),
                    now.saturating_sub(rec.issued_ms) / 1000,
                    if rec.seeking_until_ms.is_some_and(|t| t > now) {
                        ", seeking us"
                    } else {
                        ""
                    }
                ),
            });
            if now.saturating_sub(rec.issued_ms) > max_age {
                continue;
            }
            let seeking = rec.seeking_until_ms.is_some_and(|t| t > now);
            if !rec.meetings.is_empty() {
                let both_symmetric = {
                    let mut inner = lock(&self.rdv().inner);
                    inner.meet_at.insert(peer, rec.meetings.clone());
                    inner.symmetric && rec.flags & FLAG_SYMMETRIC != 0
                };
                // No punch gets through two symmetric NATs: straight to
                // the meeting point (the punch still runs, in case).
                if both_symmetric {
                    self.meet_contact(peer);
                }
            }
            let newer = lock(&self.rdv().inner)
                .seen
                .get(&peer)
                .is_none_or(|last| rec.issued_ms > *last);
            // A contact we want (a message waits) is punched toward its
            // last addresses even when they are not new: it answers late
            // from the background, and our probes must be going out then.
            let wanted = !newer && {
                let inner = lock(&self.rdv().inner);
                !inner.punches.contains_key(&peer)
                    && inner
                        .seeking
                        .get(&peer)
                        .is_some_and(|t| *t > now + SEEK_FOR.as_millis() as u64 / 2)
            };
            if !newer && !wanted {
                continue;
            }
            let urge = if seeking { Urge::Answer } else { Urge::Start };
            {
                // Written since our last attempt failed: the contact is
                // (back) online, so don't wait out the backoff, unless
                // attempts keep failing anyway.
                let mut inner = lock(&self.rdv().inner);
                let fresh = inner
                    .last_punch
                    .get(&peer)
                    .is_some_and(|t| rec.issued_ms > *t);
                if fresh && inner.backoff.get(&peer).is_some_and(|(n, _)| *n < 2) {
                    inner.backoff.remove(&peer);
                }
            }
            // A record we couldn't act on (backing off, too busy) stays new.
            if self.punch(peer, &rec.list, rec.flags & FLAG_SYMMETRIC != 0, urge) {
                let mut inner = lock(&self.rdv().inner);
                inner.seen.insert(peer, rec.issued_ms);
                // Tell the contact we answer: it may have stopped punching
                // (its app in the background polled us late), and our
                // record seeking it makes it join in at its next poll.
                if urge == Urge::Answer && inner.seeking.get(&peer).is_none_or(|t| *t <= now) {
                    inner
                        .seeking
                        .insert(peer, now + ANSWER_FOR.as_millis() as u64);
                    drop(inner);
                    self.rdv().republish.notify_one();
                }
            }
        }
    }

    /// Starts hole punching toward `peer` at `candidates`, unless it is
    /// connected, already being punched, backing off, or too many are
    /// (see [`Urge`] for the exceptions). True if it started.
    pub(crate) fn punch(
        &self,
        peer: PublicIdentity,
        candidates: &[Candidate],
        their_symmetric: bool,
        urge: Urge,
    ) -> bool {
        let Some(quic) = self.quic() else {
            return false;
        };
        if !self.reach_enabled()
            || (self.connected(&peer) && !matches!(urge, Urge::Moved | Urge::Upgrade))
        {
            return false;
        }
        // Anyone with a handle or invite can write a knock or record with
        // addresses of their choosing: a stranger is probed only at public
        // addresses (loopback too when we listen there, for tests), never
        // our LAN or a broadcast one.
        let stranger = urge == Urge::Knock || !self.shared.mutual(&peer);
        let on_loopback = quic.local.ip().is_loopback();
        let allowed = |ip: IpAddr| {
            quic.can_reach(ip) && (!stranger || is_public(&ip) || on_loopback && ip.is_loopback())
        };
        let mut sorted = candidates.to_vec();
        sorted.sort_by_key(|c| c.kind.rank());
        let mut targets: Vec<SocketAddr> = Vec::new();
        for a in sorted.iter().map(|c| c.addr) {
            if allowed(a.ip()) && !targets.contains(&a) && targets.len() < MAX_TARGETS {
                targets.push(a);
            }
        }
        let punch = {
            let mut inner = lock(&self.rdv().inner);
            let backing_off = inner
                .backoff
                .get(&peer)
                .is_some_and(|(_, until)| Instant::now() < *until);
            let recovering = matches!(urge, Urge::Moved | Urge::Lost);
            let running = inner.punches.contains_key(&peer);
            let strangers = inner.punches.values().filter(|p| p.stranger).count();
            if targets.is_empty()
                || (backing_off && matches!(urge, Urge::Start | Urge::Knock) && !running)
                || (inner.punches.len() >= MAX_PUNCHES && !recovering && !running)
                || (stranger && strangers >= MAX_STRANGER_PUNCHES && !running)
            {
                return false;
            }
            if let Some(p) = inner.punches.get(&peer) {
                // Already punching (say, toward where it was before it went
                // away): aim it at the new places too, and dial now.
                let mut t = lock(&p.targets);
                for a in targets.iter().rev() {
                    if !t.contains(a) {
                        t.insert(0, *a);
                    }
                }
                t.truncate(MAX_TARGETS);
                p.retarget.notify_one();
                return true;
            }
            let lasts = match urge {
                Urge::Start | Urge::Knock => {
                    // Ask the contact to join in: our record says we seek it.
                    let now = now_ms();
                    let t = inner.seeking.entry(peer).or_default();
                    *t = (*t).max(now + SEEK_FOR.as_millis() as u64);
                    // Wanted longer (a message waits): keep the way open.
                    SEEK_FOR.max(Duration::from_millis(*t - now))
                }
                Urge::Lost => crate::recover::RECOVER_FOR,
                _ => ANSWER_FOR,
            };
            // Exactly one side dials: the one with a stable outside port if
            // only one has, else the one with the smaller key.
            let (we_dial, dial_after) = match urge {
                Urge::Moved => (true, Duration::ZERO),
                Urge::Lost => (true, LOST_DIAL_AFTER),
                _ => (
                    match (inner.symmetric, their_symmetric) {
                        (true, false) => false,
                        (false, true) => true,
                        _ => self.identity().as_bytes() < peer.as_bytes(),
                    },
                    DIAL_AFTER,
                ),
            };
            let p = Arc::new(Punch {
                lasts,
                brisk: lasts.min(SEEK_FOR),
                heard: Notify::new(),
                retarget: Notify::new(),
                we_dial,
                dial_after,
                // On a loss neither side caused, the smaller key dials once
                // it hears the other; the larger leaves it to that side.
                defer: urge == Urge::Lost && self.identity().as_bytes() > peer.as_bytes(),
                direct: urge == Urge::Upgrade,
                stranger,
                // A probe brought this on: it came from there.
                heard_from: Mutex::new(if urge == Urge::Probed {
                    targets.clone()
                } else {
                    Vec::new()
                }),
                targets: Mutex::new(targets),
            });
            inner.punches.insert(peer, p.clone());
            inner.last_punch.insert(peer, now_ms());
            p
        };
        if matches!(urge, Urge::Start | Urge::Knock) {
            self.rdv().republish.notify_one();
            self.rdv().poll.notify_one();
        }
        self.emit(Event::Punching {
            peer,
            targets: lock(&punch.targets).clone(),
            dialing: punch.we_dial,
        });
        // Onion first (Appendix I), whenever a circuit can be built: a
        // punched path shows each side's address to the other. Not for an
        // upgrade, which a call asks for to get a direct path.
        let hide = urge != Urge::Upgrade && !stranger;
        let node = self.clone();
        tokio::spawn(async move {
            let hidden = if hide {
                node.reconnect_hidden(&peer, 0, true).await
            } else {
                Hidden::Direct(None)
            };
            let ok = match hidden {
                Hidden::Up => true,
                // A turn to bring up a first hop lasts the punch.
                Hidden::Direct(_claim) => node.run_punch(peer, &punch).await,
            };
            let mut inner = lock(&node.rdv().inner);
            inner.punches.remove(&peer);
            if ok {
                inner.backoff.remove(&peer);
                inner.seeking.remove(&peer);
            } else {
                node.emit(Event::PunchFailed { peer });
                // Where no punch gets through, a meeting point may.
                if inner.meet_at.contains_key(&peer) {
                    let node = node.clone();
                    tokio::spawn(async move { node.meet_contact(peer) });
                }
                let fails = inner.backoff.get(&peer).map_or(0, |(n, _)| *n);
                let wait = BACKOFF[fails.min(BACKOFF.len() - 1)];
                inner
                    .backoff
                    .insert(peer, (fails + 1, Instant::now() + wait));
            }
        });
        true
    }

    /// Probes for as long as the punch lasts and (as the dialer) dials; true once a
    /// session with `peer` exists.
    async fn run_punch(&self, peer: PublicIdentity, punch: &Punch) -> bool {
        let Some(quic) = self.quic() else {
            return false;
        };
        let me = self.identity();
        let start = Instant::now();
        let mut next_dial = start + punch.dial_after;
        let mut heard: Option<Instant> = None;
        // When we last heard the contact or got new addresses for it.
        let mut lively = start;
        let mut probed: Option<Instant> = None;
        let mut dialing: Option<tokio::task::JoinHandle<()>> = None;
        let mut tick = tokio::time::interval(PROBE_EVERY);
        let closed = self.closed();
        tokio::pin!(closed);
        let ok = loop {
            // However it came about (a punched path, Wi-Fi back), done.
            if (punch.direct && self.connected_directly(&peer))
                || (!punch.direct && self.connected(&peer))
            {
                break true;
            }
            if start.elapsed() >= punch.lasts || !self.reach_enabled() {
                break false;
            }
            tokio::select! {
                _ = tick.tick() => {}
                () = punch.retarget.notified() => {
                    // A dial to the old places may take seconds to fail.
                    if let Some(h) = dialing.take() {
                        h.abort();
                    }
                    next_dial = Instant::now();
                    heard = None;
                    lively = Instant::now();
                }
                () = punch.heard.notified() => {
                    lively = Instant::now();
                    if punch.defer {
                        heard = Some(Instant::now());
                    } else {
                        next_dial = Instant::now();
                    }
                }
                () = &mut closed => break false,
            }
            // A contact's discovery key, or for someone found through a
            // handle (Appendix S), the handle's probe key.
            // (Looked up in place: this runs every second of a punch.)
            let contact = lock(&self.shared.contacts)
                .get(&peer)
                .and_then(|c| c.discovery_key.map(|d| (d, c.timed_probes)));
            let Some((d, timed)) = contact.or_else(|| {
                let keys = lock(&self.rdv().handles.probe_keys);
                keys.get(&peer).map(|(d, _)| (*d, false))
            }) else {
                break false;
            };
            let brisk = start.elapsed() < punch.brisk || lively.elapsed() < LIVELY_FOR;
            if !brisk && probed.is_some_and(|t| t.elapsed() < SLOW_PROBE_EVERY) {
                continue;
            }
            probed = Some(Instant::now());
            let targets = lock(&punch.targets).clone();
            for t in &targets {
                for p in probes_for(&d, &me, timed) {
                    let _ = quic.send_raw(*t, &p);
                }
            }
            let idle = dialing.as_ref().is_none_or(|h| h.is_finished());
            let quiet = heard.is_none_or(|h| h.elapsed() > Duration::from_secs(5));
            // A stranger only where it was heard from: the addresses it gave
            // us may be anyone's (Appendix S).
            let targets = if punch.stranger {
                lock(&punch.heard_from).clone()
            } else {
                targets
            };
            if punch.we_dial
                && brisk
                && idle
                && quiet
                && !targets.is_empty()
                && Instant::now() >= next_dial
            {
                next_dial = Instant::now() + REDIAL_EVERY;
                let node = self.clone();
                dialing = Some(tokio::spawn(async move {
                    let r = match node.race(&targets).await {
                        Ok(conn) => {
                            node.quic_session(conn, Some(peer.fingerprint()), false)
                                .await
                        }
                        Err(e) => Err(e),
                    };
                    if let Err(e) = r {
                        node.emit(Event::ReachNote {
                            note: format!("dialing {} failed: {e}", peer.fingerprint()),
                        });
                    }
                }));
            }
        };
        if !ok && let Some(h) = dialing {
            h.abort();
        }
        ok
    }

    /// Dials every target at once; the first QUIC connection wins.
    pub(crate) async fn race(&self, targets: &[SocketAddr]) -> Result<quinn::Connection> {
        let mut set = JoinSet::new();
        for t in targets {
            let (node, t) = (self.clone(), *t);
            set.spawn(async move { node.quic_dial(t).await });
        }
        let mut last = NetError::Closed;
        while let Some(r) = set.join_next().await {
            match r {
                Ok(Ok(conn)) => {
                    set.abort_all();
                    return Ok(conn);
                }
                Ok(Err(e)) => last = e,
                Err(_) => {}
            }
        }
        Err(last)
    }

    /// A non-QUIC datagram on the QUIC socket: a DHT reply or a probe.
    pub(crate) fn on_foreign(&self, src: SocketAddr, data: &[u8], standby: bool) {
        if standby && is_krpc_reply(data) {
            self.on_standby_krpc(src, data);
            return;
        }
        if is_krpc_reply(data) {
            if let Some((tid, ours)) = parse_krpc_reply(data) {
                let mut inner = lock(&self.rdv().inner);
                if inner.pings.get(&tid) == Some(&src) {
                    inner.reflected.insert(src, ours);
                }
            }
            return;
        }
        if !self.reach_enabled() || !rendezvous::looks_like_probe(data) || !self.probe_allowed(src)
        {
            return;
        }
        let mut handle_keys: Vec<(PublicIdentity, [u8; 32])> = lock(&self.rdv().handles.probe_keys)
            .iter()
            .map(|(p, (k, _))| (*p, *k))
            .collect();
        handle_keys.retain(|(p, _)| !self.shared.mutual(p));
        let keys = ProbeKeys {
            contacts: self.mutual_probe_keys(),
            handles: handle_keys,
        };
        let Some(peer) = recognise(data, now_ms() / 1000, &keys) else {
            return;
        };
        let punch = lock(&self.rdv().inner).punches.get(&peer).cloned();
        match punch {
            Some(p) => {
                // Where the probe came from is a path that works (with a
                // symmetric NAT, the only one): try it first.
                let room = {
                    let h = lock(&p.heard_from);
                    h.contains(&src) || h.len() < MAX_PROBED_TARGETS
                };
                let new = room && {
                    let mut t = lock(&p.targets);
                    let new = !t.contains(&src);
                    if new {
                        t.insert(0, src);
                        t.truncate(MAX_TARGETS);
                    }
                    new
                };
                if room {
                    let mut h = lock(&p.heard_from);
                    if !h.contains(&src) {
                        h.insert(0, src);
                        h.truncate(MAX_TARGETS);
                    }
                }
                if new {
                    self.emit(Event::ReachNote {
                        note: format!("probe from {} at {src}", peer.fingerprint()),
                    });
                }
                p.heard.notify_one();
            }
            None => {
                {
                    let mut inner = lock(&self.rdv().inner);
                    let seeking = inner.seeking.get(&peer).is_some_and(|t| *t > now_ms());
                    let recent = inner
                        .probed
                        .get(&peer)
                        .is_some_and(|t| t.elapsed() < PROBED_EVERY);
                    if recent && !seeking {
                        return;
                    }
                    inner.probed.retain(|_, t| t.elapsed() < PROBED_EVERY);
                    inner.probed.insert(peer, Instant::now());
                }
                self.punch(
                    peer,
                    &[Candidate {
                        kind: CandidateKind::Reflexive,
                        addr: src,
                    }],
                    false,
                    Urge::Probed,
                );
            }
        }
    }

    /// Whether a probe-shaped datagram from `src` is looked at: each costs
    /// a few hashes per contact key, and anyone may send them, so one
    /// source gets [`MAX_PROBES_PER_SOURCE`] a second. A peer punching
    /// toward us sends one or two a second to each address.
    fn probe_allowed(&self, src: SocketAddr) -> bool {
        let source = crate::gate::Source::ip(src.ip());
        let now = Instant::now();
        let mut inner = lock(&self.rdv().inner);
        let rate = &mut inner.probe_rate;
        if rate.len() >= MAX_PROBE_SOURCES {
            rate.retain(|_, (s, _)| now.duration_since(*s) < Duration::from_secs(1));
            if rate.len() >= MAX_PROBE_SOURCES {
                return false;
            }
        }
        let (start, n) = rate.entry(source).or_insert((now, 0));
        if now.duration_since(*start) >= Duration::from_secs(1) {
            (*start, *n) = (now, 0);
        }
        *n += 1;
        *n <= MAX_PROBES_PER_SOURCE
    }

    /// A session peer told us the address it sees us at.
    pub(crate) fn on_observed(&self, peer: PublicIdentity, addr: SocketAddr) {
        let addr = canonical(addr);
        let changed = lock(&self.rdv().inner).observed.insert(peer, addr) != Some(addr);
        if changed && self.shared.mutual(&peer) && self.reach_enabled() {
            self.rdv().regather.notify_one();
        }
    }
}

/// Probes from `me` under discovery key `d`. A contact whose `Hello` said
/// it times its probes (`timed`) gets a timed one only. Any other gets an
/// untimed one, all an older build understands, and a timed one as well:
/// it may have upgraded since its last `Hello` reached us, and then it
/// ignores untimed probes from us.
pub(crate) fn probes_for(
    d: &[u8; 32],
    me: &PublicIdentity,
    timed: bool,
) -> Vec<[u8; rendezvous::PROBE_LEN]> {
    let mut probes = vec![rendezvous::timed_probe(d, me, now_ms() / 1000)];
    if !timed {
        probes.push(rendezvous::probe(d, me));
    }
    probes
}

/// The keys probes are recognised by.
pub(crate) struct ProbeKeys {
    /// Mutually approved contacts' keys, and whether each times its
    /// probes (see [`Node::mutual_probe_keys`]).
    pub(crate) contacts: Vec<(PublicIdentity, [u8; 32], bool)>,
    /// Probe keys of handles and invites, per peer met through one.
    pub(crate) handles: Vec<(PublicIdentity, [u8; 32])>,
}

/// Who sent probe `data`, if anyone we know: a mutually approved contact
/// or someone found through a handle (`keys.handles`, Appendix S).
///
/// A timed probe is recognised from every mutually approved contact,
/// whatever we last heard about its build, so two sides that disagree
/// about it still recognise each other. An untimed one, which anyone who
/// once saw it could replay, is never recognised from a contact that
/// times its probes.
pub(crate) fn recognise(data: &[u8], now_secs: u64, keys: &ProbeKeys) -> Option<PublicIdentity> {
    let timed = keys.contacts.iter().map(|(p, k, _)| (p, k));
    // A handle's probe key is public to everyone holding the handle: it
    // never stands for a mutually approved contact, whose probes use the
    // key only the two share (a knock can name anyone).
    let mutual = |p: &PublicIdentity| keys.contacts.iter().any(|(c, _, _)| c == p);
    let untimed = keys
        .contacts
        .iter()
        .filter(|(_, _, timed)| !timed)
        .map(|(p, k, _)| (p, k))
        .chain(
            keys.handles
                .iter()
                .filter(|(p, _)| !mutual(p))
                .map(|(p, k)| (p, k)),
        );
    rendezvous::recognise_timed_probe(data, now_secs, timed)
        .or_else(|| rendezvous::recognise_probe(data, untimed))
}

/// Our outside IPv4 addresses, from where DHT nodes (`reported`, one
/// address each) and mutually approved contacts (`vouched`) saw us, and
/// whether our NAT looks symmetric (Appendix N §2).
///
/// An address two observers agree on is trusted, as is one a contact saw.
/// Without any, the addresses at an IP two observers (or the DHT client's
/// own view, `dht_ip`) agree on are kept, whatever their ports: that is
/// how a symmetric NAT, a new port per destination, looks. So a single
/// DHT node can neither add an address of its choosing nor, where two
/// others agree, make our NAT look symmetric.
fn outside_v4(
    reported: &[SocketAddr],
    vouched: &[SocketAddr],
    dht_ip: Option<IpAddr>,
) -> (Vec<SocketAddr>, bool) {
    let public = |a: &&SocketAddr| a.is_ipv4() && is_public(&a.ip());
    let all: Vec<SocketAddr> = reported
        .iter()
        .chain(vouched)
        .filter(public)
        .copied()
        .collect();
    let count = |f: &dyn Fn(&SocketAddr) -> bool| all.iter().filter(|a| f(a)).count();
    let mut out: Vec<SocketAddr> = Vec::new();
    for a in &all {
        if (count(&|b| b == a) >= 2 || vouched.contains(a)) && !out.contains(a) {
            out.push(*a);
        }
    }
    if !out.is_empty() {
        return (out, false);
    }
    for a in &all {
        if (count(&|b| b.ip() == a.ip()) >= 2 || dht_ip == Some(a.ip())) && !out.contains(a) {
            out.push(*a);
        }
    }
    let symmetric = out
        .iter()
        .any(|a| out.iter().any(|b| a.ip() == b.ip() && a.port() != b.port()));
    (out, symmetric)
}

async fn join_dht(cfg: &ReachConfig, warm: &[String]) -> std::io::Result<AsyncDht> {
    let mut b = Dht::builder();
    if let Some(bs) = &cfg.bootstrap {
        b.bootstrap(bs);
    }
    if !warm.is_empty() {
        b.extra_bootstrap(warm);
    }
    if cfg.loopback {
        b.bind_address(Ipv4Addr::LOCALHOST);
    }
    let dht = tokio::task::spawn_blocking(move || b.build())
        .await
        .map_err(std::io::Error::other)??;
    Ok(dht.as_async())
}

/// The newest record `peer` published for us, under any of our shared
/// discovery keys, this epoch or the last.
async fn fetch(dht: &AsyncDht, peer: &PublicIdentity, keys: &[[u8; 32]]) -> Option<Candidates> {
    let ep = epoch(now_ms() / 1000);
    // Usually the record is under our current shared key and this hour:
    // one read. Only if that misses, try the older keys and the last hour.
    if let Some(d) = keys.first()
        && let Some(c) = fetch_one(dht, peer, d, ep).await
    {
        return Some(c);
    }
    let mut gets = JoinSet::new();
    for (i, d) in keys.iter().enumerate() {
        for e in [ep, ep.saturating_sub(1)] {
            if i == 0 && e == ep {
                continue;
            }
            let (dht, d, peer) = (dht.clone(), *d, *peer);
            gets.spawn(async move { fetch_one(&dht, &peer, &d, e).await });
        }
    }
    let mut best: Option<Candidates> = None;
    while let Some(r) = gets.join_next().await {
        if let Ok(Some(c)) = r
            && best.as_ref().is_none_or(|b| c.issued_ms > b.issued_ms)
        {
            best = Some(c);
        }
    }
    best
}

/// `peer`'s record under discovery key `d` in epoch `e`.
async fn fetch_one(
    dht: &AsyncDht,
    peer: &PublicIdentity,
    d: &[u8; 32],
    e: u64,
) -> Option<Candidates> {
    let rk = record_keys(d, peer, e);
    let key = SigningKey::from_bytes(&rk.signing_seed)
        .verifying_key()
        .to_bytes();
    let item = get_latest(dht, &key, &rk.salt).await?;
    rendezvous::open_record(&rk, item.value()).ok()
}

/// How long a DHT read collects answers. A full lookup can take many
/// seconds when some nodes don't answer; the closest nodes usually answer
/// within a second or two, and a later poll catches anything missed.
const READ_WAIT: Duration = Duration::from_secs(3);

/// The newest value stored under `key` and `salt` that arrives within
/// [`READ_WAIT`].
pub(crate) async fn get_latest(dht: &AsyncDht, key: &[u8; 32], salt: &[u8]) -> Option<MutableItem> {
    use futures_lite::StreamExt;
    let mut items = dht.get_mutable(key, Some(salt), None);
    let mut best: Option<MutableItem> = None;
    let deadline = tokio::time::sleep(READ_WAIT);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            item = items.next() => match item {
                Some(i) => {
                    if best.as_ref().is_none_or(|b| i.seq() > b.seq()) {
                        best = Some(i);
                    }
                }
                None => break,
            },
            () = &mut deadline => break,
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use threnody_core::store::Contacts;

    #[test]
    fn probes_are_recognised_when_the_sides_disagree_about_timing() {
        let alice = threnody_core::Identity::generate().public();
        let d = [5; 32];
        let mut book = Contacts::default();
        book.observe(alice, None, 0);
        let c = book.get_mut(&alice).unwrap();
        (c.local_approved, c.remote_approved) = (true, true);
        c.set_discovery_key(d);
        let now = now_ms() / 1000;
        let recognise = |p: &[u8], book: &Contacts| {
            let contacts = book
                .iter()
                .filter(|c| c.mutually_approved())
                .flat_map(|c| c.recognition_keys().map(|k| (c.key, *k, c.timed_probes)))
                .collect();
            let keys = ProbeKeys {
                contacts,
                handles: Vec::new(),
            };
            recognise(p, now, &keys)
        };

        // Bob hasn't seen Alice's new Hello yet, but she already times
        // her probes: he still knows them.
        book.get_mut(&alice).unwrap().timed_probes = false;
        let timed = rendezvous::timed_probe(&d, &alice, now);
        assert_eq!(recognise(&timed, &book), Some(alice));

        // The other way round: Alice still thinks Bob is old, Bob knows
        // she times. What she sends includes a probe he accepts.
        book.get_mut(&alice).unwrap().timed_probes = true;
        let sent = probes_for(&d, &alice, false);
        assert_eq!(sent.len(), 2);
        assert!(sent.iter().any(|p| recognise(p, &book) == Some(alice)));
        // But an untimed probe alone is still refused for her.
        assert_eq!(recognise(&rendezvous::probe(&d, &alice), &book), None);
        assert_eq!(probes_for(&d, &alice, true).len(), 1);
    }

    #[tokio::test]
    async fn one_source_gets_only_so_many_probes_looked_at() {
        let dir = tempfile::tempdir().unwrap();
        let home = threnody_core::store::Home::new(dir.path().join("n"));
        let identity = home.create_identity(None).unwrap();
        let (node, _rx) = Node::new(crate::NodeConfig {
            home,
            identity,
            policy: crate::AcceptPolicy::Anyone,
            constant_rate: None,
            tunnel_port: None,
        })
        .unwrap();
        let src: SocketAddr = "203.0.113.7:7450".parse().unwrap();
        for _ in 0..MAX_PROBES_PER_SOURCE {
            assert!(node.probe_allowed(src));
        }
        assert!(!node.probe_allowed(src));
        // Another port of the same address is the same source; another
        // address is not.
        assert!(!node.probe_allowed("203.0.113.7:9".parse().unwrap()));
        assert!(node.probe_allowed("203.0.113.8:7450".parse().unwrap()));
    }

    #[test]
    fn krpc_replies_are_told_apart_and_parsed() {
        let mut r = b"d2:ip6:".to_vec();
        r.extend_from_slice(&[203, 0, 113, 5, 0x1d, 0x1a]);
        r.extend_from_slice(b"1:rd2:id20:");
        r.extend_from_slice(&[7; 20]);
        r.extend_from_slice(b"e1:t2:ab1:y1:re");
        assert!(is_krpc_reply(&r));
        let (tid, addr) = parse_krpc_reply(&r).unwrap();
        assert_eq!(&tid, b"ab");
        assert_eq!(addr, "203.0.113.5:7450".parse().unwrap());
        assert!(!is_krpc_reply(&krpc_ping(*b"xy")), "a query is not a reply");
        assert!(!is_krpc_reply(&[0x40; 1200]));
        let mut long = b"d1:y1:r".to_vec();
        long.resize(60_000, b'x');
        long.push(b'e');
        assert!(!is_krpc_reply(&long), "far longer than any ping reply");
    }

    #[test]
    fn one_dht_node_cannot_steer_our_outside_address() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let ours = a("203.0.113.5:7450");
        // A liar among honest reflectors: neither its port nor its
        // address gets in, and the NAT doesn't look symmetric.
        let (list, symmetric) = outside_v4(
            &[ours, ours, a("203.0.113.5:9999"), a("198.51.100.1:53")],
            &[],
            None,
        );
        assert_eq!((list, symmetric), (vec![ours], false));
        // One answer alone, unconfirmed, isn't an address.
        assert_eq!(outside_v4(&[a("198.51.100.1:53")], &[], None).0, []);
        // Unless the DHT's own view of our IP agrees.
        assert_eq!(outside_v4(&[ours], &[], Some(ours.ip())).0, [ours]);
        // A contact's word is enough.
        assert_eq!(outside_v4(&[], &[ours], None).0, [ours]);
        // A port per destination at one IP: symmetric.
        let sym = [
            a("203.0.113.5:1001"),
            a("203.0.113.5:1002"),
            a("203.0.113.5:1003"),
        ];
        let (list, symmetric) = outside_v4(&sym, &[], None);
        assert_eq!(list, sym);
        assert!(symmetric);
        // Private addresses never count.
        assert_eq!(outside_v4(&[a("10.0.0.2:7450"); 3], &[], None).0, []);
    }

    #[test]
    fn public_addresses_exclude_private_and_shared_ranges() {
        for a in [
            "10.1.2.3",
            "192.168.1.1",
            "100.64.0.1",
            "127.0.0.1",
            "fe80::1",
            "0.1.2.3",
            "224.0.0.251",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            "ff02::1",
        ] {
            assert!(!is_public(&a.parse().unwrap()), "{a}");
        }
        for a in ["203.0.113.1", "2001:db8::1"] {
            assert!(is_public(&a.parse().unwrap()), "{a}");
        }
    }
}
