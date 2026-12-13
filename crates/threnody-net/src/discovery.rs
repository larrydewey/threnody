//! UDP transport for private discovery beacons (`threnody_core::discovery`).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use threnody_core::discovery::{
    BLE_TAGS, admission, admitted, beacon, beacon_epoch, beacon_nonce, beacon_with,
    is_local_address, lan_admission, lan_admitted, looks_like_beacon, recognise,
};
use threnody_core::message::FEATURE_ADMIT;
use threnody_core::{PublicIdentity, now_ms};
use tokio::net::UdpSocket;

use crate::error::Result;
use crate::node::{Event, Node};
use crate::relay::Hidden;

/// How long the device's interface prefixes are kept before reading them
/// again: networks come and go, but not per connection.
const PREFIXES_FOR: Duration = Duration::from_secs(5);

/// This device's own interface prefixes (address, prefix length), loopback
/// left out. `None` where the interfaces can't be read.
type Prefixes = Option<Vec<(IpAddr, u8)>>;
static PREFIXES: std::sync::Mutex<Option<(Instant, Prefixes)>> = std::sync::Mutex::new(None);

/// The network changed: the interface prefixes are read afresh next time.
pub(crate) fn forget_prefixes() {
    *crate::node::lock(&PREFIXES) = None;
}

fn own_prefixes() -> Prefixes {
    let mut cache = crate::node::lock(&PREFIXES);
    if let Some((at, p)) = cache.as_ref()
        && at.elapsed() < PREFIXES_FOR
    {
        return p.clone();
    }
    let read = if_addrs::get_if_addrs().ok().map(|ifs| {
        ifs.iter()
            .filter(|i| !i.is_loopback())
            .map(|i| match &i.addr {
                if_addrs::IfAddr::V4(a) => (IpAddr::V4(a.ip), a.prefixlen),
                // An IPv6 address given alone (DHCPv6 hands out /128s) sits
                // on its link's /64 all the same.
                if_addrs::IfAddr::V6(a) => (IpAddr::V6(a.ip), a.prefixlen.min(64)),
            })
            // A whole-space prefix (some tunnels) is no link.
            .filter(|&(_, len)| len > 0)
            .collect::<Vec<_>>()
    });
    *cache = Some((Instant::now(), read.clone()));
    read
}

/// Whether `ip` lies inside one of `prefixes`.
pub(crate) fn in_prefixes(ip: IpAddr, prefixes: &[(IpAddr, u8)]) -> bool {
    let ip = ip.to_canonical();
    prefixes
        .iter()
        .any(|&(net, len)| match (ip, net.to_canonical()) {
            (IpAddr::V4(a), IpAddr::V4(n)) => {
                let len = u32::from(len.min(32));
                let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
                u32::from(a) & mask == u32::from(n) & mask
            }
            (IpAddr::V6(a), IpAddr::V6(n)) => {
                let len = u32::from(len.min(128));
                let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
                u128::from(a) & mask == u128::from(n) & mask
            }
            _ => false,
        })
}

/// Whether `ip` counts as local (see [`Node::is_local`]): on one of this
/// device's links, whatever its range, or in a private or link-local range
/// anywhere.
fn on_link(ip: IpAddr) -> bool {
    match own_prefixes() {
        Some(p) if !p.is_empty() => in_prefixes(ip, &p) || is_local_address(ip),
        _ => is_local_address(ip),
    }
}

/// Bluetooth LE service UUID for Threnody. Devices advertise service data
/// under it: a beacon ([`Node::ble_beacon`]) whose port field is the L2CAP
/// PSM they listen on.
pub const BLE_SERVICE_UUID: &str = "7e9f0e1c-3b5a-4c7e-9d2a-5f1e8b6c4a01";

/// Default multicast group and port for beacons (organisation-local scope).
pub const DEFAULT_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 84, 86);
pub const DEFAULT_PORT: u16 = 7451;
/// Minimum time between automatic dials to the same peer; it doubles with
/// each dial that brings no session, up to [`REDIAL_MAX`], and starts over
/// once there is one.
const REDIAL_AFTER: Duration = Duration::from_secs(30);
const REDIAL_MAX: Duration = Duration::from_secs(5 * 60);

/// Automatic dials: when each peer was last dialed at each address (a
/// Bluetooth advertiser's, or a LAN beacon's source) and how many dials
/// in a row there brought no session, and when each peer was dialed
/// lately. The back-off is per address, so a beacon heard again from
/// somewhere else never holds back the peer's own; what bounds the dials
/// a peer's beacons can draw is [`DIALS_PER_WINDOW`].
#[derive(Default)]
pub(crate) struct Dials {
    at: HashMap<(PublicIdentity, String), DialRecord>,
    recent: HashMap<PublicIdentity, VecDeque<Instant>>,
}

#[derive(Clone, Copy)]
struct DialRecord {
    last: Instant,
    failed: u32,
    /// What it was before the last dial, for a dial not made after all.
    before: Option<(Instant, u32)>,
}

/// Addresses whose back-off is kept per peer; a new one makes room by
/// forgetting the one with the most failed dials (the oldest, between
/// equals). A new address is never refused for want of room.
const ADDRESSES_PER_PEER: usize = 8;
/// Dials to one peer, at all its addresses together, within
/// [`REDIAL_MAX`]. Of those, [`DIALS_FOR_ORIGINALS`] are kept for beacons
/// first heard where they are heard: a beacon heard again from another
/// address (a copy) can use the rest only, so copies played from any
/// number of addresses never hold back the peer's own beacon for longer
/// than a window.
const DIALS_PER_WINDOW: usize = 8;
const DIALS_FOR_ORIGINALS: usize = 2;
/// Beacon nonces remembered with where each was first heard.
const MAX_NONCES: usize = 1024;
/// Dial records kept at most; past it, those that have waited longest go.
const MAX_DIALS: usize = 1024;

impl Dials {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// A session with `peer` came up: its back-off starts over.
    fn connected(&mut self, peer: &PublicIdentity) {
        self.at.retain(|(p, _), _| p != peer);
        self.recent.remove(peer);
    }

    /// Whether `peer` may be dialed at `addr` at `now` (`original`: the
    /// beacon was first heard there), and if so counts the dial.
    fn take(&mut self, peer: &PublicIdentity, addr: &str, now: Instant, original: bool) -> bool {
        let key = (*peer, addr.to_owned());
        let last = self.at.get(&key).copied();
        if last.is_some_and(|r| now.saturating_duration_since(r.last) < redial_after(r.failed)) {
            return false;
        }
        let recent = self.recent.entry(*peer).or_default();
        while recent
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= REDIAL_MAX)
        {
            recent.pop_front();
        }
        let room = if original {
            DIALS_PER_WINDOW
        } else {
            DIALS_PER_WINDOW - DIALS_FOR_ORIGINALS
        };
        if recent.len() >= room {
            return false;
        }
        recent.push_back(now);
        if last.is_none() {
            let mine: Vec<(String, DialRecord)> = self
                .at
                .iter()
                .filter(|((p, _), _)| p == peer)
                .map(|((_, a), r)| (a.clone(), *r))
                .collect();
            if mine.len() >= ADDRESSES_PER_PEER
                && let Some((a, _)) = mine
                    .iter()
                    .max_by_key(|(_, r)| (r.failed, std::cmp::Reverse(r.last)))
            {
                self.at.remove(&(*peer, a.clone()));
            }
            if self.at.len() >= MAX_DIALS
                && let Some(k) = self
                    .at
                    .iter()
                    .min_by_key(|(_, r)| r.last)
                    .map(|(k, _)| k.clone())
            {
                self.at.remove(&k);
            }
        }
        // Not connected since the last dial there: it brought no session.
        self.at.insert(
            key,
            DialRecord {
                last: now,
                failed: last.map_or(0, |r| r.failed.saturating_add(1)),
                before: last.map(|r| (r.last, r.failed)),
            },
        );
        true
    }

    /// The dial [`Dials::take`] just counted at `addr` wasn't made: as if
    /// it hadn't been asked for.
    fn skipped(&mut self, peer: &PublicIdentity, addr: &str) {
        let key = (*peer, addr.to_owned());
        let Some(r) = self.at.get(&key).copied() else {
            return;
        };
        match r.before {
            Some((last, failed)) => {
                self.at.insert(
                    key,
                    DialRecord {
                        last,
                        failed,
                        before: None,
                    },
                );
            }
            None => {
                self.at.remove(&key);
            }
        }
        if let Some(q) = self.recent.get_mut(peer)
            && let Some(i) = q.iter().rposition(|t| *t == r.last)
        {
            q.remove(i);
        }
    }
}

/// How long after a dial the next may follow, `failed` dials in a row
/// having brought no session.
fn redial_after(failed: u32) -> Duration {
    REDIAL_AFTER
        .saturating_mul(1u32.checked_shl(failed.min(16)).unwrap_or(u32::MAX))
        .min(REDIAL_MAX)
}
/// Bluetooth reception is often one-sided. If the peer that should dial
/// hasn't connected after we have heard it for this long, we dial instead.
pub const BLE_FALLBACK_AFTER: Duration = Duration::from_secs(45);
/// Not hearing a peer for this long restarts its fallback clock.
const BLE_SILENCE: Duration = Duration::from_secs(120);

/// Bluetooth dialing state.
#[derive(Default)]
pub(crate) struct BleState {
    /// When we last dialed each peer (see [`Dials`]).
    dials: Dials,
    /// Since when, and when last, we have heard each peer while not
    /// connected to it. A gap of [`BLE_SILENCE`] restarts the clock.
    heard_since: HashMap<PublicIdentity, (Instant, Instant)>,
    /// Nonces of our recent Bluetooth beacons, for admission (newest last).
    pub(crate) own_nonces: Vec<([u8; 16], Instant)>,
    /// The newest beacon heard from each contact: its nonce, the key we
    /// recognised it under, when, and its epoch, for the admission frame
    /// when we dial. One from an older epoch (a replay) doesn't replace it.
    pub(crate) heard: HashMap<PublicIdentity, ([u8; 16], [u8; 32], Instant, u64)>,
    /// Where each recent beacon nonce was first heard, and when: the same
    /// beacon heard from another address is a copy (see [`Dials`]).
    first_heard: HashMap<[u8; 16], (String, Instant)>,
    /// Until when our radio listener answers anyone (see
    /// [`Node::set_discoverable`]).
    pub(crate) discoverable_until: Option<Instant>,
}

/// How long a beacon's nonce stays good for admission: well over the
/// longest an advert stays up before it is refreshed.
pub(crate) const ADMIT_NONCE_FOR: Duration = Duration::from_secs(10 * 60);
/// At most this many recent beacon nonces are kept.
const ADMIT_NONCES: usize = 16;
/// Admission frames already used are refused for this long: longer than
/// any stays good (two epochs on the listener, [`ADMIT_NONCE_FOR`] on
/// radio links).
const ADMISSION_SEEN_FOR: Duration = Duration::from_secs(11 * 60);
/// At most this many used admission frames are remembered.
const MAX_ADMISSIONS_SEEN: usize = 1024;

#[derive(Clone, Debug)]
pub struct DiscoveryConfig {
    /// Local address to receive beacons on.
    pub bind: SocketAddr,
    /// Where to send beacons (multicast group, broadcast or unicast).
    pub targets: Vec<SocketAddr>,
    pub interval: Duration,
    /// Dial recognised peers automatically (spec §10).
    pub auto_connect: bool,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from((Ipv4Addr::UNSPECIFIED, DEFAULT_PORT)),
            targets: vec![SocketAddr::from((DEFAULT_GROUP, DEFAULT_PORT))],
            interval: Duration::from_secs(10),
            auto_connect: true,
        }
    }
}

fn bind(cfg: &DiscoveryConfig) -> Result<UdpSocket> {
    let domain = if cfg.bind.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    // Several nodes on one host (or one node per user) share the port.
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    sock.set_reuse_port(true)?;
    sock.set_broadcast(true)?;
    sock.bind(&cfg.bind.into())?;
    for t in &cfg.targets {
        if let IpAddr::V4(g) = t.ip()
            && g.is_multicast()
        {
            // Joining can fail without a multicast route; unicast targets still work.
            let _ = sock.join_multicast_v4(&g, &Ipv4Addr::UNSPECIFIED);
            let _ = sock.set_multicast_loop_v4(true);
        }
    }
    sock.set_nonblocking(true)?;
    Ok(UdpSocket::from_std(sock.into())?)
}

impl Node {
    /// Approved discovery keys, for building beacons.
    fn discovery_keys(&self) -> Vec<[u8; 32]> {
        self.contacts()
            .iter()
            .filter(|c| c.mutually_approved())
            .filter_map(|c| c.discovery_key)
            .collect()
    }

    /// Whether to dial `peer`, just recognised from a beacon heard from
    /// `addr` at `now` (`original`: first heard there). Exactly one side
    /// dials (the one with the smaller key, or either with `fallback`, the
    /// other having failed to for long enough), only when not already
    /// connected, and at most once per [`REDIAL_AFTER`] at an address,
    /// backing off while dials bring no session (see [`Dials`]).
    fn should_dial_at(
        &self,
        peer: &PublicIdentity,
        addr: &str,
        last_dial: &mut Dials,
        fallback: bool,
        now: Instant,
        original: bool,
    ) -> bool {
        let connected = self.sessions().iter().any(|s| s.peer == *peer);
        if connected {
            // A session came of it (or of something else): start over.
            last_dial.connected(peer);
            return false;
        }
        let we_dial = fallback || self.identity().as_bytes() < peer.as_bytes();
        we_dial && last_dial.take(peer, addr, now, original)
    }

    /// Service data for a Bluetooth LE advert: a private beacon (Appendix E)
    /// whose port field is the L2CAP `psm`. It carries tags for at most
    /// [`BLE_TAGS`] approved peers (a fresh random subset each time), so it
    /// fits one extended advertising PDU. Refresh it at least once per
    /// discovery epoch.
    pub fn ble_beacon(&self, psm: u16) -> Vec<u8> {
        let b = beacon_with(
            &self.identity(),
            &self.discovery_keys(),
            psm,
            now_ms() / 1000,
            BLE_TAGS,
        );
        if let Some(n) = beacon_nonce(&b) {
            let now = Instant::now();
            let mut st = crate::node::lock(&self.shared.ble);
            st.own_nonces
                .retain(|(_, t)| now.saturating_duration_since(*t) < ADMIT_NONCE_FOR);
            st.own_nonces.push((n, now));
            let over = st.own_nonces.len().saturating_sub(ADMIT_NONCES);
            st.own_nonces.drain(..over);
        }
        b
    }

    /// For `duration` (`None`: stop now), the Bluetooth listener answers
    /// anyone, not only mutually approved contacts that show who they are
    /// first: for connecting to someone new by hand (Appendix K, *Manual*).
    pub fn set_discoverable(&self, duration: Option<Duration>) {
        crate::node::lock(&self.shared.ble).discoverable_until =
            duration.map(|d| Instant::now() + d);
    }

    /// Whether the Bluetooth listener, and the listener for connections
    /// from local addresses, answer anyone right now.
    pub fn discoverable(&self) -> bool {
        crate::node::lock(&self.shared.ble)
            .discoverable_until
            .is_some_and(|t| Instant::now() < t)
    }

    /// Whether a connection without an admission frame gets an answer:
    /// while discoverable, while a link code for a new device of ours is
    /// out, or while a contact may still dial without one.
    pub(crate) fn answers_unadmitted(&self) -> bool {
        self.discoverable() || self.link_code_out() || self.admission_legacy()
    }

    /// Whether connections from `ip` count as local for admission: it is
    /// inside one of this device's own interface prefixes (on the same
    /// link, whatever its address range), or a private or link-local
    /// address (see `threnody_core::discovery::is_local_address`).
    pub(crate) fn is_local(&self, ip: std::net::IpAddr) -> bool {
        on_link(ip)
            || (ip.to_canonical().is_loopback()
                && self
                    .shared
                    .loopback_local
                    .load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Tests only: count loopback addresses as local for admission.
    #[doc(hidden)]
    pub fn treat_loopback_as_local(&self, on: bool) {
        self.shared
            .loopback_local
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// The admission frame maker for dialing `peer`, a contact that takes
    /// one, at the local address `addr`.
    pub(crate) fn lan_admission_for(
        &self,
        addr: std::net::SocketAddr,
        expect: Option<threnody_core::Fingerprint>,
    ) -> Option<impl FnOnce(&[u8]) -> Vec<u8> + use<>> {
        if !self.is_local(addr.ip()) {
            return None;
        }
        let fp = expect?;
        let (peer, key) = self
            .contacts()
            .iter()
            .find(|c| c.mutually_approved() && c.key.fingerprint() == fp)
            .and_then(|c| Some((c.key, c.discovery_key?)))?;
        if !self.known_to_support(&peer, FEATURE_ADMIT) {
            return None;
        }
        Some(move |hs1: &[u8]| lan_admission(&key, &peer, now_ms() / 1000, hs1))
    }

    /// Checks a listener admission frame for `hs1` against our contacts'
    /// keys: the contact it shows the initiator to be.
    pub(crate) fn lan_admitted(&self, frame: &[u8], hs1: &[u8]) -> Option<PublicIdentity> {
        let keys = self.mutual_recognition_keys();
        lan_admitted(
            frame,
            hs1,
            &self.identity(),
            now_ms() / 1000,
            keys.iter().map(|(p, k)| (p, k)),
        )
        .filter(|_| self.first_admission(frame))
    }

    /// Whether `frame`, a good admission frame, is the first we have seen
    /// of it while it could still be good: one admits one connection.
    fn first_admission(&self, frame: &[u8]) -> bool {
        let mut seen = crate::node::lock(&self.shared.admissions_seen);
        let now = Instant::now();
        seen.retain(|_, t| now.saturating_duration_since(*t) < ADMISSION_SEEN_FOR);
        if seen.contains_key(frame) {
            return false;
        }
        // Only good frames get here, and only contacts can make them.
        if seen.len() >= MAX_ADMISSIONS_SEEN
            && let Some(oldest) = seen.iter().min_by_key(|(_, t)| **t).map(|(f, _)| f.clone())
        {
            seen.remove(&oldest);
        }
        seen.insert(frame.to_vec(), now);
        true
    }

    /// Whether some mutually approved contact isn't known to send an
    /// admission frame (an older version): the radio listener, and the
    /// listener for local addresses, then also answer connections without
    /// one, as before.
    pub(crate) fn admission_legacy(&self) -> bool {
        self.contacts()
            .iter()
            .filter(|c| c.mutually_approved() && !c.blocked)
            .any(|c| c.features & FEATURE_ADMIT == 0)
    }

    /// The admission frame maker for a radio dial to `peer`, if it takes
    /// one and we heard its beacon lately.
    pub(crate) fn radio_admission(
        &self,
        peer: &PublicIdentity,
    ) -> Option<impl FnOnce(&[u8]) -> Vec<u8> + use<>> {
        if !self.known_to_support(peer, FEATURE_ADMIT) {
            return None;
        }
        let (nonce, key, at, _) = *crate::node::lock(&self.shared.ble).heard.get(peer)?;
        if at.elapsed() >= ADMIT_NONCE_FOR {
            return None;
        }
        let peer = *peer;
        Some(move |hs1: &[u8]| admission(&key, &peer, &nonce, hs1))
    }

    /// Checks an admission frame for `hs1` against our recent beacons and
    /// our contacts' keys: the contact it shows the initiator to be.
    pub(crate) fn radio_admitted(&self, frame: &[u8], hs1: &[u8]) -> Option<PublicIdentity> {
        let nonces: Vec<[u8; 16]> = {
            let st = crate::node::lock(&self.shared.ble);
            st.own_nonces
                .iter()
                .filter(|(_, t)| t.elapsed() < ADMIT_NONCE_FOR)
                .map(|(n, _)| *n)
                .collect()
        };
        let keys = self.mutual_recognition_keys();
        admitted(
            frame,
            hs1,
            &self.identity(),
            &nonces,
            keys.iter().map(|(p, k)| (p, k)),
        )
        .filter(|_| self.first_admission(frame))
    }

    /// Checks a Bluetooth advert's service data. Returns the approved peer
    /// and PSM to dial now, if the advert is from an approved peer we
    /// should connect to (see the dialing rule in Appendix E, plus the
    /// [`BLE_FALLBACK_AFTER`] fallback for one-sided reception).
    ///
    /// `addr` is the advertiser's Bluetooth address: automatic dials back
    /// off per address, so a beacon replayed from another address doesn't
    /// hold back the peer's own. Call [`Node::ble_dial_skipped`] if the
    /// dial returned isn't made after all.
    pub fn ble_heard(&self, data: &[u8], addr: &str) -> Option<(PublicIdentity, u16)> {
        self.ble_heard_from_at(data, addr, Instant::now())
    }

    #[doc(hidden)]
    pub fn ble_heard_at(&self, data: &[u8], now: Instant) -> Option<(PublicIdentity, u16)> {
        self.ble_heard_from_at(data, "", now)
    }

    /// The platform didn't make a dial [`Node::ble_heard`] returned (one
    /// to that peer was already under way, say): it doesn't count against
    /// the peer's back-off.
    pub fn ble_dial_skipped(&self, peer: &PublicIdentity, addr: &str) {
        crate::node::lock(&self.shared.ble)
            .dials
            .skipped(peer, addr);
    }

    #[doc(hidden)]
    pub fn ble_heard_from_at(
        &self,
        data: &[u8],
        addr: &str,
        now: Instant,
    ) -> Option<(PublicIdentity, u16)> {
        if !looks_like_beacon(data) {
            return None;
        }
        let keys = self.mutual_recognition_keys();
        let now_s = now_ms() / 1000;
        let found = recognise(data, keys.iter().map(|(p, k)| (p, k)), now_s);
        let sessions = self.sessions();
        let mut st = crate::node::lock(&self.shared.ble);
        // Remember the nonce and the key it matched, for admission.
        if let Some(nonce) = beacon_nonce(data) {
            st.heard
                .retain(|_, (_, _, t, _)| now.saturating_duration_since(*t) < ADMIT_NONCE_FOR);
            for (peer, _) in &found {
                let matched = keys
                    .iter()
                    .filter(|(p, _)| p == peer)
                    .find_map(|(p, k)| beacon_epoch(data, p, k, now_s).map(|e| (*k, e)));
                if let Some((key, epoch)) = matched
                    && st.heard.get(peer).is_none_or(|h| epoch >= h.3)
                {
                    st.heard.insert(*peer, (nonce, key, now, epoch));
                }
            }
        }
        // Whether this beacon was first heard here (or carries no nonce).
        let original = match beacon_nonce(data) {
            Some(nonce) if !found.is_empty() => {
                st.first_heard
                    .retain(|_, (_, t)| now.saturating_duration_since(*t) < ADMIT_NONCE_FOR);
                if st.first_heard.len() >= MAX_NONCES
                    && !st.first_heard.contains_key(&nonce)
                    && let Some(k) = st
                        .first_heard
                        .iter()
                        .min_by_key(|(_, (_, t))| *t)
                        .map(|(k, _)| *k)
                {
                    st.first_heard.remove(&k);
                }
                st.first_heard
                    .entry(nonce)
                    .or_insert_with(|| (addr.to_owned(), now))
                    .0
                    == addr
            }
            _ => true,
        };
        st.heard_since
            .retain(|p, _| !sessions.iter().any(|s| s.peer == *p));
        let BleState {
            dials, heard_since, ..
        } = &mut *st;
        found.into_iter().find(|(peer, _)| {
            let (since, last) = heard_since.entry(*peer).or_insert((now, now));
            if now.saturating_duration_since(*last) > BLE_SILENCE {
                *since = now;
            }
            *last = now;
            let since = *since;
            let fallback = now.saturating_duration_since(since) >= BLE_FALLBACK_AFTER;
            self.should_dial_at(peer, addr, dials, fallback, now, original)
        })
    }

    /// Starts sending and listening for beacons. `listen_port` is the TCP
    /// port peers should dial.
    pub fn start_discovery(&self, cfg: DiscoveryConfig, listen_port: u16) -> Result<SocketAddr> {
        let sock = std::sync::Arc::new(bind(&cfg)?);
        let local = sock.local_addr()?;

        let (node, tx, c) = (self.clone(), sock.clone(), cfg.clone());
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(c.interval);
            let closed = node.closed();
            tokio::pin!(closed);
            loop {
                tokio::select! {
                    _ = tick.tick() => {}
                    () = &mut closed => break,
                }
                let keys = node.discovery_keys();
                if keys.is_empty() {
                    continue;
                }
                let b = beacon(&node.identity(), &keys, listen_port, now_ms() / 1000);
                for t in &c.targets {
                    let _ = tx.send_to(&b, t).await;
                }
            }
        });

        let node = self.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut last_dial = Dials::new();
            // Where each recent beacon nonce was first heard (see `Dials`).
            let mut first_heard: HashMap<[u8; 16], (IpAddr, Instant)> = HashMap::new();
            let closed = node.closed();
            tokio::pin!(closed);
            loop {
                let received = tokio::select! {
                    r = sock.recv_from(&mut buf) => r,
                    () = &mut closed => break,
                };
                // Anyone on the LAN can send here: junk costs no more
                // than a look at its length.
                let Ok((n, src)) = received else {
                    continue;
                };
                if !looks_like_beacon(&buf[..n]) {
                    continue;
                }
                let keys = node.mutual_recognition_keys();
                let candidates = keys.iter().map(|(p, k)| (p, k));
                for (peer, port) in recognise(&buf[..n], candidates, now_ms() / 1000) {
                    let addr = SocketAddr::new(src.ip(), port);
                    let connected = node.sessions().iter().any(|s| s.peer == peer);
                    node.emit(Event::Discovered {
                        peer,
                        addr,
                        connected,
                    });
                    let now = Instant::now();
                    let original = beacon_nonce(&buf[..n]).is_none_or(|nonce| {
                        first_heard.retain(|_, (_, t)| {
                            now.saturating_duration_since(*t) < ADMIT_NONCE_FOR
                        });
                        if first_heard.len() >= MAX_NONCES
                            && !first_heard.contains_key(&nonce)
                            && let Some(k) = first_heard
                                .iter()
                                .min_by_key(|(_, (_, t))| *t)
                                .map(|(k, _)| *k)
                        {
                            first_heard.remove(&k);
                        }
                        first_heard.entry(nonce).or_insert((src.ip(), now)).0 == src.ip()
                    });
                    if cfg.auto_connect
                        && node.should_dial_at(
                            &peer,
                            &src.ip().to_string(),
                            &mut last_dial,
                            false,
                            now,
                            original,
                        )
                    {
                        let node = node.clone();
                        tokio::spawn(async move {
                            // Through an onion circuit when one can be
                            // built, as any background reconnection. With
                            // no first hop for one, the LAN peer is dialed
                            // directly at once, without waiting behind
                            // reconnections over the internet: it is the
                            // quickest first hop there is.
                            let _claim = match node.reconnect_hidden(&peer, 0, false).await {
                                Hidden::Up => return,
                                Hidden::Direct(claim) => claim,
                            };
                            let _ = node
                                .connect(&addr.to_string(), Some(peer.fingerprint()))
                                .await;
                        });
                    }
                }
            }
        });
        Ok(local)
    }
}

#[cfg(test)]
mod tests {
    use threnody_core::store::Home;

    use super::*;
    use crate::node::lock;
    use crate::{AcceptPolicy, NodeConfig};

    #[test]
    fn dials_are_budgeted_per_peer_and_new_addresses_never_refused_for_room() {
        let peer = threnody_core::Identity::generate().public();
        let t0 = Instant::now();
        let mut d = Dials::new();
        // Many addresses over time: each new one gets its dial (room is
        // made), the budget allowing.
        for i in 0..40u64 {
            let at = t0 + REDIAL_MAX * (i as u32);
            assert!(
                d.take(&peer, &format!("A{i}"), at, true),
                "address {i} refused"
            );
        }
        assert!(d.at.len() <= ADDRESSES_PER_PEER);
        // Within one window, at most DIALS_PER_WINDOW dials in all.
        let mut d = Dials::new();
        let n = (0..20)
            .filter(|i| d.take(&peer, &format!("B{i}"), t0, true))
            .count();
        assert_eq!(n, DIALS_PER_WINDOW);
        assert!(
            d.take(&peer, "B99", t0 + REDIAL_MAX, true),
            "the window moves on"
        );
        // Copies leave room for the peer's own beacon.
        let mut d = Dials::new();
        let n = (0..20)
            .filter(|i| d.take(&peer, &format!("D{i}"), t0, false))
            .count();
        assert_eq!(n, DIALS_PER_WINDOW - DIALS_FOR_ORIGINALS);
        assert!(d.take(&peer, "OWN", t0, true));
        // A skipped dial leaves things as they were.
        let mut d = Dials::new();
        assert!(d.take(&peer, "C", t0, true));
        assert!(d.take(&peer, "C", t0 + REDIAL_AFTER, true));
        d.skipped(&peer, "C");
        let r = d.at[&(peer, "C".to_string())];
        assert_eq!((r.last, r.failed), (t0, 0));
        assert_eq!(d.recent[&peer].len(), 1);
    }

    #[test]
    fn redials_back_off_until_capped() {
        assert_eq!(redial_after(0), Duration::from_secs(30));
        assert_eq!(redial_after(1), Duration::from_secs(60));
        assert_eq!(redial_after(2), Duration::from_secs(120));
        assert_eq!(redial_after(3), Duration::from_secs(240));
        assert_eq!(redial_after(4), REDIAL_MAX);
        assert_eq!(redial_after(u32::MAX), REDIAL_MAX);
    }

    #[test]
    fn local_means_inside_one_of_our_prefixes() {
        let ours: Vec<(IpAddr, u8)> = vec![
            ("2001:db8:1:2::10".parse().unwrap(), 64),
            ("203.0.113.7".parse().unwrap(), 24),
            ("fe80::1".parse().unwrap(), 64),
        ];
        // Global addresses on the same link are local.
        assert!(in_prefixes("2001:db8:1:2::99".parse().unwrap(), &ours));
        assert!(in_prefixes("203.0.113.200".parse().unwrap(), &ours));
        assert!(in_prefixes("::ffff:203.0.113.9".parse().unwrap(), &ours));
        assert!(in_prefixes("fe80::abcd".parse().unwrap(), &ours));
        // Elsewhere, private ranges included, they are not.
        assert!(!in_prefixes("2001:db8:1:3::99".parse().unwrap(), &ours));
        assert!(!in_prefixes("203.0.114.1".parse().unwrap(), &ours));
        assert!(!in_prefixes("10.1.2.3".parse().unwrap(), &ours));
        assert!(in_prefixes(
            "10.1.2.3".parse().unwrap(),
            &[("10.0.0.1".parse().unwrap(), 8)]
        ));
        assert!(in_prefixes(
            "192.0.2.1".parse().unwrap(),
            &[("192.0.2.1".parse().unwrap(), 32)]
        ));
    }

    #[test]
    fn contacts_on_older_versions_keep_the_radio_listener_open() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().join("n"));
        let identity = home.create_identity(None).unwrap();
        let (node, _rx) = Node::new(NodeConfig {
            home,
            identity,
            policy: AcceptPolicy::Anyone,
            constant_rate: None,
            tunnel_port: None,
        })
        .unwrap();
        assert!(!node.admission_legacy());
        let peer = threnody_core::Identity::generate().public();
        let set = |features: u64| {
            let mut contacts = lock(&node.shared.contacts);
            contacts.observe(peer, None, now_ms());
            let c = contacts.get_mut(&peer).unwrap();
            c.local_approved = true;
            c.remote_approved = true;
            c.features = features;
        };
        // A contact that said it sends admission frames.
        set(threnody_core::message::FEATURES);
        assert!(!node.admission_legacy());
        // One on an older version (or never heard from since).
        set(threnody_core::message::FEATURES & !FEATURE_ADMIT);
        assert!(node.admission_legacy());
    }
}
