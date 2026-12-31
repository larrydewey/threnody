//! Onion circuits over link sessions (`docs/appendix-i-onion.md`).
//!
//! ```text
//! OnionMsg = { 0: op, 1: circ u64, ? 2: e_pub, ? 3: id, ? 4: ct, ? 5: sig, ? 6: cell }
//! op: 1 create, 2 created, 3 cell, 4 destroy
//! ```
//!
//! Each relay keeps, per circuit, its hop keys and the link circuit to the
//! next hop. It learns only its neighbours on the path: the destination is
//! named inside an EXTEND cell readable by the last relay alone.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use const_cbor::Decoder;
use threnody_core::cbor::{self, finish, fixed_bytes, read_map, required};
use threnody_core::crypto::random_bytes;
use threnody_core::onion::{
    self, Cell, Cmd, CreateState, ExtendReq, HopKeys, MAX_DATA, OnionPath, Payload,
};
use threnody_core::{AppMessage, Fingerprint, PublicIdentity};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

use crate::budget;
use crate::error::{NetError, Result};
use crate::handshake;
use crate::mailbox::DepositStatus;
use crate::node::{Node, lock};

/// Most circuits one neighbour may hold through us.
pub const MAX_CIRCUITS_PER_PEER: usize = 64;
/// Bytes of a circuit's cells that may wait for the local side to take
/// them, at its end or ours. A far end sending faster than that (whether
/// it means to or not) has the circuit torn down.
pub const CIRCUIT_BUDGET: usize = 4 * 1024 * 1024;
const STEP_TIMEOUT: Duration = Duration::from_secs(5);
/// Steps over anonymous links wait for cover-traffic ticks at each hop.
const VOLUNTEER_STEP_TIMEOUT: Duration = Duration::from_secs(20);
/// Circuits this node carries for others through anonymous links, at most.
pub const MAX_STRANGER_HOPS: usize = 4096;
/// Of those, at most this many from one network (a /24 or a /56), so a
/// few addresses can't take them all.
pub const MAX_STRANGER_HOPS_PER_NETWORK: usize = 256;
/// A hop that hasn't extended, begun a stream or finished a deposit this
/// long after its CREATE is torn down. Building a circuit through
/// volunteers takes at most a minute.
const HOP_SETUP_TIMEOUT: Duration = Duration::from_secs(120);
/// Meeting EXTENDs one carrier (a contact, or a stranger's network) may
/// send toward one cookie per minute. Each makes the device at the
/// meeting point answer a CREATE, and its circuit slots on that link are
/// shared by everyone who comes to meet it.
pub const MAX_MEETS_PER_MINUTE: u32 = 30;
/// How long an anonymous deposit may take once its circuit is up.
const DEPOSIT_TIMEOUT: Duration = Duration::from_secs(10);
/// Anonymous deposits we accept per neighbour per minute: the depositor is
/// hidden, so the neighbour that carried the circuit is what we limit.
pub const MAX_DEPOSITS_PER_MINUTE: u32 = 30;
/// `to (32) || total_len (u32 BE)` before the sealed bytes.
const DEPOSIT_HEAD: usize = 36;
/// A deposit over an anonymous link adds a 16-byte deposit tag (see
/// [`crate::mailbox::DEPOSIT_KEY_STATE`]) after the head.
const DEPOSIT_TAG: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum OnionMsg {
    Create {
        circ: u64,
        e_pub: Vec<u8>,
        /// Pays a volunteer relay (Appendix P).
        token: Option<Vec<u8>>,
    },
    Created {
        circ: u64,
        id: [u8; 32],
        ct: Vec<u8>,
        sig: [u8; 64],
    },
    Cell {
        circ: u64,
        cell: Vec<u8>,
    },
    Destroy {
        circ: u64,
    },
    /// Over an anonymous link to a volunteer relay: splice circuits that
    /// EXTEND with `cookie` onto this link (Appendix N, *Meeting points*).
    /// The first time, paid with `token` (bound to the cookie).
    Listen {
        cookie: [u8; 16],
        token: Option<Vec<u8>>,
    },
    /// The relay's answer: it listens for `cookie` on this link.
    Listening {
        cookie: [u8; 16],
    },
}

impl OnionMsg {
    fn circ(&self) -> u64 {
        match self {
            Self::Create { circ, .. }
            | Self::Created { circ, .. }
            | Self::Cell { circ, .. }
            | Self::Destroy { circ } => *circ,
            Self::Listen { .. } | Self::Listening { .. } => 0,
        }
    }

    pub(crate) fn encode(&self) -> threnody_core::Result<Vec<u8>> {
        cbor::to_vec(onion::CELL_LEN + 1400, |e| {
            match self {
                Self::Create { circ, e_pub, token } => {
                    e.map_len(3 + usize::from(token.is_some()))?
                        .u8(0)?
                        .u8(1)?
                        .u8(1)?
                        .u64(*circ)?;
                    e.u8(2)?.bytes(e_pub)?;
                    if let Some(t) = token {
                        e.u8(7)?.bytes(t)?;
                    }
                }
                Self::Created { circ, id, ct, sig } => {
                    e.map_len(5)?.u8(0)?.u8(2)?.u8(1)?.u64(*circ)?;
                    e.u8(3)?.bytes(id)?;
                    e.u8(4)?.bytes(ct)?;
                    e.u8(5)?.bytes(sig)?;
                }
                Self::Cell { circ, cell } => {
                    e.map_len(3)?.u8(0)?.u8(3)?.u8(1)?.u64(*circ)?;
                    e.u8(6)?.bytes(cell)?;
                }
                Self::Destroy { circ } => {
                    e.map_len(2)?.u8(0)?.u8(4)?.u8(1)?.u64(*circ)?;
                }
                Self::Listen { cookie, token } => {
                    e.map_len(3 + usize::from(token.is_some()))?
                        .u8(0)?
                        .u8(5)?
                        .u8(1)?
                        .u64(0)?;
                    e.u8(8)?.bytes(cookie)?;
                    if let Some(t) = token {
                        e.u8(7)?.bytes(t)?;
                    }
                }
                Self::Listening { cookie } => {
                    e.map_len(3)?.u8(0)?.u8(6)?.u8(1)?.u64(0)?;
                    e.u8(8)?.bytes(cookie)?;
                }
            }
            Ok(())
        })
    }

    pub(crate) fn decode(b: &[u8]) -> threnody_core::Result<Self> {
        let mut dec = Decoder::new(b);
        let (mut op, mut circ, mut e_pub, mut id, mut ct, mut sig, mut cell, mut token) =
            (None, None, None, None, None, None, None, None);
        let mut cookie = None;
        read_map(&mut dec, |k, d| {
            match k {
                0 => op = Some(d.u8()?),
                1 => circ = Some(d.u64()?),
                2 => e_pub = Some(d.bytes()?.to_vec()),
                3 => id = Some(fixed_bytes::<32>(d)?),
                4 => ct = Some(d.bytes()?.to_vec()),
                5 => sig = Some(fixed_bytes::<64>(d)?),
                6 => cell = Some(d.bytes()?.to_vec()),
                7 => {
                    let t = d.bytes()?;
                    if t.len() > MAX_DATA {
                        return Err(threnody_core::Error::Malformed("token too long"));
                    }
                    token = Some(t.to_vec());
                }
                8 => cookie = Some(fixed_bytes::<16>(d)?),
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&dec)?;
        let circ = required(circ, "circuit id")?;
        Ok(match required(op, "onion op")? {
            1 => Self::Create {
                circ,
                e_pub: required(e_pub, "ephemeral key")?,
                token,
            },
            2 => Self::Created {
                circ,
                id: required(id, "hop identity")?,
                ct: required(ct, "kem ciphertext")?,
                sig: required(sig, "hop signature")?,
            },
            3 => Self::Cell {
                circ,
                cell: required(cell, "cell")?,
            },
            4 => Self::Destroy { circ },
            5 => Self::Listen {
                cookie: required(cookie, "meeting cookie")?,
                token,
            },
            6 => Self::Listening {
                cookie: required(cookie, "meeting cookie")?,
            },
            other => return Err(threnody_core::Error::UnexpectedType(u64::from(other))),
        })
    }
}

type Link = (PublicIdentity, u64);

/// A `RING` cell's body: `to (32) || tag (16)`, anything after ignored.
pub(crate) fn ring_body(data: &[u8]) -> Option<([u8; 32], &[u8])> {
    let to: [u8; 32] = data.get(..32)?.try_into().ok()?;
    let got = data.get(32..32 + DEPOSIT_TAG)?;
    Some((to, got))
}

/// A `RANG` cell's body: one status byte.
pub(crate) fn rang_body(data: &[u8]) -> Option<crate::grant::RingStatus> {
    data.first()
        .and_then(|b| crate::grant::RingStatus::from_wire(*b))
}

/// The circuit an encoded onion message is for, read without copying its
/// cell.
pub(crate) fn circ_of(b: &[u8]) -> Option<u64> {
    let mut dec = Decoder::new(b);
    let mut circ = None;
    read_map(&mut dec, |k, d| {
        if k == 1 {
            circ = Some(d.u64()?);
            return Ok(true);
        }
        Ok(false)
    })
    .ok()?;
    circ
}

/// Tests only: an encoded DESTROY for `circ`.
#[cfg(test)]
pub(crate) fn test_destroy(circ: u64) -> Vec<u8> {
    OnionMsg::Destroy { circ }.encode().unwrap()
}

/// One hop of a circuit we build.
#[derive(Clone, Debug)]
pub(crate) struct Hop {
    pub fp: Fingerprint,
    /// Where the previous hop dials it (volunteer relays and destinations
    /// reached through them); `None` for a live contact of the previous hop.
    pub addr: Option<String>,
    /// A volunteer relay, paid with a token.
    pub volunteer: Option<PublicIdentity>,
    /// Reached at a meeting point: the previous hop (the relay) extends
    /// over the link registered under this cookie.
    pub meet: Option<[u8; 16]>,
}

/// A circuit to build: its first hop and how we reach it, then every hop.
#[derive(Clone, Debug)]
pub(crate) struct OnionRoute {
    pub first: PublicIdentity,
    /// The first hop is a volunteer reached over an anonymous link at this
    /// address (else a live session).
    pub first_addr: Option<String>,
    pub hops: Vec<Hop>,
}

impl OnionRoute {
    /// A circuit through contacts only (Appendix I).
    fn contacts(first: PublicIdentity, path: &[Fingerprint]) -> Self {
        Self {
            first,
            first_addr: None,
            hops: path
                .iter()
                .map(|fp| Hop {
                    fp: *fp,
                    addr: None,
                    volunteer: None,
                    meet: None,
                })
                .collect(),
        }
    }

    fn anon(&self) -> bool {
        self.first_addr.is_some()
    }
}
type CreatedFields = ([u8; 32], Vec<u8>, [u8; 64]);

/// A CREATE being answered, and what was decided about it on arrival.
#[derive(Clone, Copy)]
struct Create {
    from: PublicIdentity,
    circ: u64,
    contact: bool,
    net: Option<[u8; 16]>,
    anon: bool,
    meeting: bool,
}

/// This node as a hop on someone's circuit.
struct RelayHop {
    keys: HopKeys,
    /// May extend: the circuit came from a mutually approved neighbour, or
    /// paid with a token. Others may only end here (BEGIN or DEPOSIT).
    full: bool,
    /// Came from a mutually approved neighbour's session: only such a
    /// circuit may go on to our contacts. A paid one goes on only to the
    /// address its EXTEND names, or a stranger could reach, and probe for,
    /// people who relay for their contacts alone.
    contact: bool,
    next: Option<Link>,
    endpoint: Option<budget::Sender<Vec<u8>>>,
    /// An anonymous mailbox deposit being received.
    deposit: Option<PendingDeposit>,
    /// Where an anonymous link's far end is (for per-network limits).
    net: Option<[u8; 16]>,
    /// When the CREATE came: tells this hop from a later one on the same
    /// link circuit.
    born: Instant,
    /// EXTENDs to an address this hop has asked us to dial.
    dials: u8,
}

impl RelayHop {
    fn new(keys: HopKeys, contact: bool, paid: bool, net: Option<[u8; 16]>) -> Self {
        Self {
            keys,
            full: contact || paid,
            contact,
            next: None,
            endpoint: None,
            deposit: None,
            net,
            born: Instant::now(),
            dials: 0,
        }
    }

    /// Carries a circuit on, or is its end.
    fn in_use(&self) -> bool {
        self.next.is_some() || self.endpoint.is_some()
    }
}

struct PendingDeposit {
    to: [u8; 32],
    total: usize,
    sealed: Vec<u8>,
    /// Tagged with `to`'s grant key rather than our deposit key.
    granted: bool,
}

#[derive(Default)]
pub(crate) struct OnionState {
    /// Keyed by the upstream link circuit.
    hops: HashMap<Link, RelayHop>,
    /// Downstream link circuit -> upstream link circuit.
    down: HashMap<Link, Link>,
    /// Downstream creates we sent for an EXTEND, awaiting CREATED.
    extending: HashMap<Link, Link>,
    /// Our own circuits: first-hop link circuit -> backward cells.
    origins: HashMap<Link, budget::Sender<Cell>>,
    /// Our first-hop CREATEs awaiting CREATED.
    creating: HashMap<Link, oneshot::Sender<CreatedFields>>,
    /// Per carrier: start of the current minute and deposits in it.
    deposit_rate: HashMap<Carrier, (Instant, u32)>,
    /// Link circuits that run over anonymous links rather than sessions.
    anon: HashSet<Link>,
    /// Per carrier: start of the current minute and tokens checked in it.
    token_rate: HashMap<Carrier, (Instant, u32)>,
    /// Hops whose EXTEND we are dialing an address for.
    dialing: HashSet<Link>,
    /// Per carrier and meeting cookie: start of the current minute and
    /// meeting EXTENDs in it.
    meet_rate: HashMap<(Carrier, [u8; 16]), (Instant, u32)>,
    /// Hops that began a deposit (some since finished or gone): what
    /// [`OnionState::deposit_room`] looks at for every cell, rather than
    /// every hop.
    depositing: HashSet<Link>,
}

/// Counts one more event for `key` in its current minute; false past `max`.
/// Old entries go once there are many, so the map stays bounded.
fn per_minute<K: std::hash::Hash + Eq>(
    rate: &mut HashMap<K, (Instant, u32)>,
    key: K,
    max: u32,
) -> bool {
    let now = Instant::now();
    if rate.len() > 4 * MAX_STRANGER_HOPS {
        rate.retain(|_, (s, _)| now.duration_since(*s) < Duration::from_secs(60));
    }
    let (start, n) = rate.entry(key).or_insert((now, 0));
    if now.duration_since(*start) >= Duration::from_secs(60) {
        (*start, *n) = (now, 0);
    }
    *n += 1;
    *n <= max
}

/// Addresses a volunteer relay dials for EXTENDs at once, in all.
const MAX_EXTEND_DIALS: usize = 32;
/// Addresses one hop may have us dial: a paid circuit names one, and a
/// retry or two covers a destination that moved.
const MAX_EXTEND_DIALS_PER_HOP: u8 = 3;

/// Relay tokens checked per neighbour per minute: each costs pairings.
pub const MAX_TOKEN_CHECKS_PER_MINUTE: u32 = 120;
/// Anonymous deposits still arriving may hold this many bytes in all.
const MAX_PENDING_DEPOSIT_BYTES: usize = 4 * crate::mailbox::MAX_HELD_BYTES;

/// Who answers for a circuit: the neighbour that carried it to us or,
/// over an anonymous link, where any identity costs nothing, its network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Carrier {
    Peer(PublicIdentity),
    Network([u8; 16]),
}

impl Carrier {
    fn of(link: &Link, net: Option<[u8; 16]>) -> Self {
        net.map_or(Self::Peer(link.0), Self::Network)
    }
}

impl OnionState {
    /// Whether link circuit `link` already names a circuit here, ours or a
    /// neighbour's. Both sides of a link pick ids for it, from one space:
    /// a neighbour that CREATEs with an id we gave it for a circuit of ours
    /// would otherwise get its cells mixed into that circuit.
    fn link_in_use(&self, link: &Link) -> bool {
        self.hops.contains_key(link)
            || self.down.contains_key(link)
            || self.extending.contains_key(link)
            || self.origins.contains_key(link)
            || self.creating.contains_key(link)
    }

    /// Whether another stranger's hop fits, from network `net`. Every hop
    /// that didn't come from a mutually approved neighbour's session is a
    /// stranger's, whether it came over an anonymous link or a session.
    fn stranger_room(&self, net: Option<[u8; 16]>) -> bool {
        let strangers = self.hops.values().filter(|h| !h.contact);
        let (all, here) = strangers.fold((0, 0), |(a, n), h| {
            (a + 1, n + usize::from(net.is_some() && h.net == net))
        });
        all < MAX_STRANGER_HOPS && here < MAX_STRANGER_HOPS_PER_NETWORK
    }

    fn token_check_allowed(&mut self, from: Carrier) -> bool {
        per_minute(&mut self.token_rate, from, MAX_TOKEN_CHECKS_PER_MINUTE)
    }

    fn deposit_allowed(&mut self, from: Carrier) -> bool {
        per_minute(&mut self.deposit_rate, from, MAX_DEPOSITS_PER_MINUTE)
    }

    fn meet_allowed(&mut self, from: Carrier, cookie: [u8; 16]) -> bool {
        per_minute(&mut self.meet_rate, (from, cookie), MAX_MEETS_PER_MINUTE)
    }

    /// The oldest hop from `peer` that carries nothing yet: on our own
    /// meeting link, a new CREATE takes its place rather than be refused.
    fn idle_hop_of(&self, peer: &PublicIdentity) -> Option<Link> {
        self.hops
            .iter()
            .filter(|(l, h)| l.0 == *peer && !h.in_use() && h.deposit.is_none())
            .min_by_key(|(_, h)| h.born)
            .map(|(l, _)| *l)
    }

    /// Whether `more` bytes of the deposit arriving over hop `up` may be
    /// kept: while they arrive, deposits are held in memory. What has
    /// arrived counts, not what a deposit's head claims, so holding room
    /// costs sending the bytes. Our contacts' circuits and everyone else's
    /// have room of their own, and within each one carrier (a contact, a
    /// stranger's network) may hold only one deposit's worth.
    fn deposit_room(&self, up: &Link, more: usize) -> bool {
        let Some(hop) = self.hops.get(up) else {
            return false;
        };
        let carrier = Carrier::of(up, hop.net);
        let (all, here) = self
            .depositing
            .iter()
            .filter_map(|l| self.hops.get(l).map(|h| (l, h)))
            .filter(|(_, h)| h.contact == hop.contact)
            .filter_map(|(l, h)| {
                h.deposit
                    .as_ref()
                    .map(|d| (Carrier::of(l, h.net), d.sealed.len()))
            })
            .fold((0, 0), |(a, n), (c, len)| {
                (a + len, n + if c == carrier { len } else { 0 })
            });
        all + more <= MAX_PENDING_DEPOSIT_BYTES && here + more <= crate::mailbox::MAX_HELD_BYTES
    }
}

impl Node {
    fn onion_send(&self, to: &PublicIdentity, m: &OnionMsg) -> bool {
        let anon = lock(&self.shared.onion).anon.contains(&(*to, m.circ()));
        self.onion_send_via(to, m, anon)
    }

    /// Sends over the anonymous link to `to` when `anon`, else its session.
    pub(crate) fn send_anon_msg(&self, to: &PublicIdentity, m: &OnionMsg) -> bool {
        self.onion_send_via(to, m, true)
    }

    /// Sends over the anonymous link to `to` when `anon`, else its session.
    fn onion_send_via(&self, to: &PublicIdentity, m: &OnionMsg, anon: bool) -> bool {
        let Ok(b) = m.encode() else { return false };
        if anon {
            return self.anon_send(to, AppMessage::Onion(b));
        }
        self.send(to, AppMessage::Onion(b)).is_ok()
    }

    /// Whether a relay token from network `net` may be checked now: CREATEs
    /// and meeting-point `Listen`s share one budget per network.
    pub(crate) fn token_check_allowed_from(&self, net: [u8; 16]) -> bool {
        lock(&self.shared.onion).token_check_allowed(Carrier::Network(net))
    }

    pub(crate) fn on_onion(&self, from: PublicIdentity, payload: &[u8]) {
        self.on_onion_from(from, payload, false);
    }

    /// An onion message from `from`, over an anonymous link when `anon`.
    pub(crate) fn on_onion_from(&self, from: PublicIdentity, payload: &[u8], anon: bool) {
        let Ok(msg) = OnionMsg::decode(payload) else {
            return;
        };
        match msg {
            OnionMsg::Create { circ, e_pub, token } => {
                self.onion_create(from, circ, &e_pub, token.as_deref(), anon)
            }
            OnionMsg::Created { circ, id, ct, sig } => self.onion_created(from, circ, id, ct, sig),
            OnionMsg::Cell { circ, cell } => {
                if let Ok(cell) = onion::cell_from(&cell) {
                    self.onion_cell(from, circ, cell);
                }
            }
            OnionMsg::Destroy { circ } => self.onion_destroy((from, circ), true),
            OnionMsg::Listen { cookie, token } if anon => {
                self.meeting_listen(from, cookie, token.as_deref());
            }
            OnionMsg::Listening { cookie } if anon => self.meeting_listening(from, cookie),
            OnionMsg::Listen { .. } | OnionMsg::Listening { .. } => {}
        }
    }

    fn onion_create(
        &self,
        from: PublicIdentity,
        circ: u64,
        e_pub: &[u8],
        token: Option<&[u8]>,
        anon: bool,
    ) {
        let contact = !anon && self.shared.mutual(&from);
        // Anyone else is a stranger, however the circuit came: over an
        // anonymous link or over a session our policy let a stranger
        // open. Identities cost nothing, so a stranger's limits key on
        // where it is (a /24 or a /56), the way its connections are let in.
        let net = if contact {
            None
        } else if anon {
            self.anon_addr(&from)
        } else {
            self.session_addr(&from)
        }
        .map(|a| crate::volunteer::network(a.ip()));
        // Circuits through our own meeting point all come from its relay,
        // whoever built them, and share that link's slots: when they are
        // taken, the oldest one that carries nothing yet makes room, so
        // whoever fills them must keep outpacing every real finder.
        let meeting = anon && self.own_meeting_link(&from);
        let evict = meeting
            .then(|| {
                let st = lock(&self.shared.onion);
                let full = !st.link_in_use(&(from, circ))
                    && st.hops.keys().filter(|(p, _)| *p == from).count() >= MAX_CIRCUITS_PER_PEER;
                full.then(|| st.idle_hop_of(&from)).flatten()
            })
            .flatten();
        if let Some(old) = evict {
            self.onion_send_via(&old.0, &OnionMsg::Destroy { circ: old.1 }, true);
            self.onion_destroy(old, true);
        }
        let admitted = self.create_admitted(from, circ, contact, net);
        // A stranger's circuit may end here; it goes further only if paid.
        // A token costs pairings to check: that happens on a blocking
        // thread (see `Node::check_token`), and the CREATE is answered
        // once it is done.
        let pay = token.filter(|_| !contact && admitted).filter(|_| {
            lock(&self.shared.onion).token_check_allowed(Carrier::of(&(from, circ), net))
        });
        let finish = Create {
            from,
            circ,
            contact,
            net,
            anon,
            meeting,
        };
        match (pay, tokio::runtime::Handle::try_current()) {
            (Some(t), Ok(rt)) => {
                let (node, t, e_pub) = (self.clone(), t.to_vec(), e_pub.to_vec());
                rt.spawn(async move {
                    let paid = node.check_token(t, e_pub.clone()).await;
                    // Still there, and still room, after the wait?
                    let live = if anon {
                        node.anon_addr(&from).is_some()
                    } else {
                        node.session_addr(&from).is_some()
                    };
                    let admitted = live && node.create_admitted(from, circ, contact, net);
                    node.finish_create(finish, &e_pub, admitted, paid);
                });
            }
            (Some(t), Err(_)) => {
                let paid = self.accept_token(t, e_pub);
                self.finish_create(finish, e_pub, admitted, paid);
            }
            (None, _) => self.finish_create(finish, e_pub, admitted, false),
        }
    }

    /// Whether a CREATE for link circuit `(from, circ)` fits: a free id,
    /// room among `from`'s circuits and, for a stranger, among strangers'.
    fn create_admitted(
        &self,
        from: PublicIdentity,
        circ: u64,
        contact: bool,
        net: Option<[u8; 16]>,
    ) -> bool {
        let st = lock(&self.shared.onion);
        !st.link_in_use(&(from, circ))
            && st.hops.keys().filter(|(p, _)| *p == from).count() < MAX_CIRCUITS_PER_PEER
            && (contact || st.stranger_room(net))
    }

    /// Answers a CREATE: CREATED and a new hop if `admitted`, else DESTROY.
    fn finish_create(&self, c: Create, e_pub: &[u8], admitted: bool, paid: bool) {
        let Create {
            from,
            circ,
            contact,
            net,
            anon,
            meeting,
        } = c;
        let responded = admitted
            .then(|| onion::respond(self.identity_ref(), e_pub).ok())
            .flatten();
        let Some((keys, ct, sig)) = responded else {
            // Back the way it came; nothing of it is kept.
            self.onion_send_via(&from, &OnionMsg::Destroy { circ }, anon);
            return;
        };
        {
            let mut st = lock(&self.shared.onion);
            if anon {
                st.anon.insert((from, circ));
            }
            let hop = RelayHop::new(keys, contact, paid, net);
            // A finder BEGINs as soon as it has CREATED, and gives up
            // after MEET_FOR: a meeting hop idle longer is no one's.
            let setup = if meeting {
                crate::meeting::MEET_FOR
            } else {
                HOP_SETUP_TIMEOUT
            };
            self.watch_hop((from, circ), hop.born, setup);
            st.hops.insert((from, circ), hop);
        }
        let id = *self.identity().as_bytes();
        self.onion_send(&from, &OnionMsg::Created { circ, id, ct, sig });
    }

    /// Tears hop `up` down if it still goes nowhere after `setup`
    /// ([`HOP_SETUP_TIMEOUT`], or less at our own meeting point): a
    /// stranger could otherwise hold it, and its share of the hops, for as
    /// long as its link stays up.
    fn watch_hop(&self, up: Link, born: Instant, setup: Duration) {
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let node = self.clone();
        rt.spawn(async move {
            tokio::time::sleep(setup).await;
            let (stalled, depositing) = lock(&node.shared.onion)
                .hops
                .get(&up)
                .filter(|h| h.born == born && !h.in_use())
                .map_or((false, false), |h| (true, h.deposit.is_some()));
            if depositing {
                let declined = DepositStatus::Declined as u8;
                node.onion_reply(up, &Payload::new(Cmd::Deposited, vec![declined]));
            }
            if stalled {
                node.onion_send(&up.0, &OnionMsg::Destroy { circ: up.1 });
                node.onion_destroy(up, true);
            }
        });
    }

    fn onion_created(
        &self,
        from: PublicIdentity,
        circ: u64,
        id: [u8; 32],
        ct: Vec<u8>,
        sig: [u8; 64],
    ) {
        let mut st = lock(&self.shared.onion);
        if let Some(tx) = st.creating.remove(&(from, circ)) {
            let _ = tx.send((id, ct, sig));
            return;
        }
        let Some(up) = st.extending.remove(&(from, circ)) else {
            return;
        };
        let Some(hop) = st.hops.get_mut(&up) else {
            // The circuit went while the next hop was being made: that hop
            // goes too, or it would sit there taking up a circuit slot.
            drop(st);
            self.onion_send(&from, &OnionMsg::Destroy { circ });
            lock(&self.shared.onion).anon.remove(&(from, circ));
            return;
        };
        hop.next = Some((from, circ));
        let mut data = id.to_vec();
        data.extend_from_slice(&ct);
        data.extend_from_slice(&sig);
        let cell = hop.keys.relay_originate(&Payload::new(Cmd::Extended, data));
        st.down.insert((from, circ), up);
        drop(st);
        if let Ok(cell) = cell {
            self.onion_send(
                &up.0,
                &OnionMsg::Cell {
                    circ: up.1,
                    cell: cell.to_vec(),
                },
            );
        }
    }

    fn onion_cell(&self, from: PublicIdentity, circ: u64, mut cell: Cell) {
        let link = (from, circ);
        let mut st = lock(&self.shared.onion);
        // From upstream: peel our layer.
        if let Some(hop) = st.hops.get_mut(&link) {
            match hop.keys.relay_forward(&mut cell) {
                Some(p) => {
                    drop(st);
                    self.onion_recognized(link, p);
                }
                None => {
                    if let Some((next, c)) = hop.next {
                        drop(st);
                        self.onion_send(
                            &next,
                            &OnionMsg::Cell {
                                circ: c,
                                cell: cell.to_vec(),
                            },
                        );
                    }
                }
            }
            return;
        }
        // From downstream: add our layer and pass upstream.
        if let Some(up) = st.down.get(&link).copied() {
            if let Some(hop) = st.hops.get_mut(&up) {
                hop.keys.relay_backward(&mut cell);
                drop(st);
                self.onion_send(
                    &up.0,
                    &OnionMsg::Cell {
                        circ: up.1,
                        cell: cell.to_vec(),
                    },
                );
            }
            return;
        }
        // For one of our own circuits. One whose far end sends faster than
        // we take its cells is torn down rather than kept growing.
        let full = st
            .origins
            .get(&link)
            .is_some_and(|tx| !tx.send(cell.len(), cell));
        if full {
            drop(st);
            self.onion_send(&link.0, &OnionMsg::Destroy { circ: link.1 });
            self.onion_destroy(link, false);
        }
    }

    fn onion_reply(&self, up: Link, p: &Payload) {
        let cell = lock(&self.shared.onion)
            .hops
            .get_mut(&up)
            .and_then(|h| h.keys.relay_originate(p).ok());
        if let Some(cell) = cell {
            self.onion_send(
                &up.0,
                &OnionMsg::Cell {
                    circ: up.1,
                    cell: cell.to_vec(),
                },
            );
        }
    }

    /// A cell addressed to us as a hop on `up`'s circuit.
    fn onion_recognized(&self, up: Link, p: Payload) {
        match p.cmd {
            Cmd::Extend => self.onion_extend(up, &p.data),
            Cmd::Begin => self.onion_endpoint(up),
            Cmd::Deposit => self.onion_deposit_start(up, &p.data),
            Cmd::Ring => self.onion_ring_asked(up, &p.data),
            Cmd::Data => {
                let mut st = lock(&self.shared.onion);
                let Some(hop) = st.hops.get_mut(&up) else {
                    return;
                };
                if hop.deposit.is_some() {
                    let fits = st.deposit_room(&up, p.data.len());
                    let Some(hop) = st.hops.get_mut(&up) else {
                        return;
                    };
                    if fits && let Some(d) = &mut hop.deposit {
                        d.sealed.extend_from_slice(&p.data);
                    } else {
                        // No room for the rest: none of it is kept.
                        hop.deposit = None;
                        drop(st);
                        return self.onion_deposited(up, DepositStatus::Declined);
                    }
                    drop(st);
                    self.onion_deposit_check(up);
                } else if let Some(tx) = hop.endpoint.clone() {
                    drop(st);
                    // Sent faster than the session here reads it: the
                    // circuit ends rather than queue without end.
                    if !tx.send(p.data.len(), p.data) {
                        self.onion_reply(up, &Payload::new(Cmd::End, vec![]));
                        self.onion_destroy(up, true);
                    }
                }
            }
            Cmd::End => self.onion_destroy(up, true),
            Cmd::Extended | Cmd::ExtendFailed | Cmd::Deposited | Cmd::Rang => {}
        }
    }

    /// An EXTEND for us as a hop on `up`'s circuit: to a live, mutually
    /// approved contact (Appendix I), or, as a volunteer relay, to the
    /// address given (Appendix P).
    fn onion_extend(&self, up: Link, data: &[u8]) {
        let fail = move |n: &Self| n.onion_reply(up, &Payload::new(Cmd::ExtendFailed, vec![]));
        let Ok(req) = ExtendReq::decode(data) else {
            return fail(self);
        };
        let (allowed, from_contact) = {
            let st = lock(&self.shared.onion);
            // One extension at a time: a second would orphan the first.
            let extending = st.extending.values().any(|u| *u == up) || st.dialing.contains(&up);
            st.hops.get(&up).map_or((false, false), |h| {
                // A meeting point extends any hop, paid or not: only onto
                // a link someone registered to be met at, never further.
                (
                    (h.full || req.meet.is_some()) && h.next.is_none() && !extending,
                    h.contact,
                )
            })
        };
        if !allowed {
            return fail(self);
        }
        if let Some(cookie) = req.meet {
            return self.extend_to_meeting(up, cookie, req.e_pub, req.token);
        }
        let contact = from_contact
            .then(|| {
                self.sessions()
                    .into_iter()
                    .find(|s| s.via.is_none() && s.peer.fingerprint() == req.to && s.peer != up.0)
                    .map(|s| s.peer)
                    .filter(|p| self.shared.mutual(p))
            })
            .flatten();
        let c = u64::from_le_bytes(random_bytes());
        if let Some(next) = contact {
            lock(&self.shared.onion).extending.insert((next, c), up);
            let create = OnionMsg::Create {
                circ: c,
                e_pub: req.e_pub,
                token: req.token,
            };
            if !self.onion_send(&next, &create) {
                lock(&self.shared.onion).extending.remove(&(next, c));
                fail(self);
            }
            return;
        }
        let Some(addr) = req.addr.clone().filter(|_| self.volunteering()) else {
            return fail(self);
        };
        // A dial in flight counts as the hop's one extension, and dials are
        // bounded in all and per hop: a paid client otherwise had us open
        // any number of connections at once, to anything.
        {
            let mut st = lock(&self.shared.onion);
            if st.dialing.len() >= MAX_EXTEND_DIALS {
                drop(st);
                return fail(self);
            }
            let Some(hop) = st.hops.get_mut(&up) else {
                return;
            };
            if hop.dials >= MAX_EXTEND_DIALS_PER_HOP {
                drop(st);
                return fail(self);
            }
            hop.dials += 1;
            st.dialing.insert(up);
        }
        let node = self.clone();
        tokio::spawn(async move {
            let dialed = match node.extend_target(&addr).await {
                Some(sa) => node.anon_dial(&sa.to_string(), Some(req.to), false).await,
                None => Err(NetError::NotAllowed("not an address relays dial".into())),
            };
            lock(&node.shared.onion).dialing.remove(&up);
            let Ok(next) = dialed else {
                return fail(&node);
            };
            {
                let mut st = lock(&node.shared.onion);
                if !st.hops.contains_key(&up) {
                    return;
                }
                st.anon.insert((next, c));
                st.extending.insert((next, c), up);
            }
            let create = OnionMsg::Create {
                circ: c,
                e_pub: req.e_pub,
                token: req.token,
            };
            if !node.onion_send(&next, &create) {
                {
                    let mut st = lock(&node.shared.onion);
                    st.extending.remove(&(next, c));
                    st.anon.remove(&(next, c));
                }
                fail(&node);
            }
        });
    }

    /// Where an EXTEND naming `addr` may take us: see [`dial_target`].
    async fn extend_target(&self, addr: &str) -> Option<SocketAddr> {
        dial_target(addr, &self.volunteer_addrs()).await
    }

    /// We are the circuit's last hop and a mailbox: someone, hidden from us,
    /// leaves a sealed message for one of our contacts.
    fn onion_deposit_start(&self, up: Link, data: &[u8]) {
        // Only a circuit a mutually approved neighbour carried may leave a
        // deposit untagged: there the neighbour answers for it. Any other
        // (over an anonymous link, or over a stranger's session) must show
        // it holds our deposit key first.
        let tagged = lock(&self.shared.onion)
            .hops
            .get(&up)
            .is_none_or(|h| !h.contact);
        let head_len = DEPOSIT_HEAD + if tagged { DEPOSIT_TAG } else { 0 };
        let head = data.get(..head_len).and_then(|h| {
            let to: [u8; 32] = h[..32].try_into().ok()?;
            let total = u32::from_be_bytes(h[32..36].try_into().ok()?) as usize;
            (total <= crate::mailbox::MAX_HELD_BYTES).then_some((to, total))
        });
        // Unless a contact carried it, only a contact's circuit (it holds
        // our deposit key), or one built by someone the recipient handed
        // its grant key (Appendix H, *Mailbox hints*), gets an answer that
        // depends on who it is for. The check comes first, so a stranger
        // learns nothing from the answer.
        let mut granted = false;
        let head = head.filter(|(to, _)| {
            !tagged || {
                let got = &data[DEPOSIT_HEAD..head_len];
                let (contact, grant) = self.tag_matches(&up, to, got, false);
                granted = grant && !contact;
                contact || grant
            }
        });
        // Only for our own mutually approved contacts: anything else would
        // be declined once complete, so it is declined before it is kept.
        let head = head
            .filter(|(to, _)| PublicIdentity::from_bytes(to).is_ok_and(|d| self.shared.mutual(&d)));
        let started = {
            let mut st = lock(&self.shared.onion);
            let hop = st.hops.get(&up);
            let free = hop
                .is_some_and(|h| h.next.is_none() && h.endpoint.is_none() && h.deposit.is_none());
            let net = hop.and_then(|h| h.net);
            let first = data.len().saturating_sub(head_len);
            // A grant's deposits have a daily budget for their recipient,
            // so a leaked key can't keep its places full. It is counted
            // only once the deposit starts.
            match head {
                Some((to, total))
                    if free
                        && st.deposit_room(&up, first)
                        && (!granted || self.granted_deposit_room(&to))
                        && st.deposit_allowed(Carrier::of(&up, net)) =>
                {
                    if granted {
                        self.granted_deposit_allowed(&to);
                    }
                    if let Some(h) = st.hops.get_mut(&up) {
                        h.deposit = Some(PendingDeposit {
                            to,
                            total,
                            sealed: data[head_len..].to_vec(),
                            granted,
                        });
                    }
                    // Deposits that finished, or whose hop went, drop out.
                    let OnionState {
                        hops, depositing, ..
                    } = &mut *st;
                    depositing.retain(|l| hops.get(l).is_some_and(|h| h.deposit.is_some()));
                    depositing.insert(up);
                    true
                }
                _ => false,
            }
        };
        if started {
            self.onion_deposit_check(up);
        } else {
            self.onion_deposited(up, DepositStatus::Declined);
        }
    }

    /// Stores a deposit once all of it has arrived.
    fn onion_deposit_check(&self, up: Link) {
        let done = {
            let mut st = lock(&self.shared.onion);
            let Some(hop) = st.hops.get_mut(&up) else {
                return;
            };
            match &hop.deposit {
                Some(d) if d.sealed.len() >= d.total => hop.deposit.take(),
                _ => return,
            }
        };
        let Some(d) = done else { return };
        let status = if d.sealed.len() == d.total {
            // The depositor could be anyone: "delivered now" would tell
            // them the recipient is online. Held says all they need.
            match self.store_deposit_as(d.to, d.sealed, d.granted) {
                DepositStatus::Delivered => DepositStatus::Held,
                s => s,
            }
        } else {
            DepositStatus::Declined
        };
        self.onion_deposited(up, status);
    }

    fn onion_deposited(&self, up: Link, status: DepositStatus) {
        self.onion_reply(up, &Payload::new(Cmd::Deposited, vec![status as u8]));
        self.onion_destroy(up, true);
    }

    /// `to` had its grant key replaced: deposits under the old key still
    /// arriving are declined, as a new one under it would be.
    pub(crate) fn drop_granted_deposits(&self, to: &[u8; 32]) {
        let ups: Vec<Link> = {
            let mut st = lock(&self.shared.onion);
            st.hops
                .iter_mut()
                .filter_map(|(up, h)| h.deposit.take_if(|d| d.granted && d.to == *to).map(|_| *up))
                .collect()
        };
        for up in ups {
            self.onion_deposited(up, DepositStatus::Declined);
        }
    }

    /// Whether `got`, the tag of a deposit (or with `ring`, a ring) for
    /// `to` on hop `up`, was made with our deposit key (a contact built the
    /// circuit) and whether with `to`'s grant key (someone `to` chose).
    /// Both are always worked out, so the time taken doesn't say whether
    /// `to` has a grant.
    pub(crate) fn tag_matches(
        &self,
        up: &Link,
        to: &[u8; 32],
        got: &[u8],
        ring: bool,
    ) -> (bool, bool) {
        let dk = *lock(&self.shared.deposit_key);
        let [gk, old] = self.grant_keys(to);
        let st = lock(&self.shared.onion);
        let Some(h) = st.hops.get(up) else {
            return (false, false);
        };
        let tag = |k: &[u8; 32]| {
            if ring {
                h.keys.ring_tag(k, to)
            } else {
                h.keys.deposit_tag(k, to)
            }
        };
        let contact = threnody_core::crypto::ct_eq(&tag(&dk), got);
        // Without a grant, the deposit key stands in, and the answer is no.
        // The key a grant replaced for its age still works until it runs
        // out; both are always tried.
        let grant = threnody_core::crypto::ct_eq(&tag(gk.as_ref().unwrap_or(&dk)), got);
        let older = threnody_core::crypto::ct_eq(&tag(old.as_ref().unwrap_or(&dk)), got);
        (contact, (grant && gk.is_some()) | (older && old.is_some()))
    }

    /// We are the circuit's last hop and a mailbox: someone, hidden from
    /// us, asks us to ring one of our contacts for a call (Appendix R,
    /// *Rings*). `to (32) || tag (16)`; the tag is always needed, made with
    /// our deposit key or `to`'s grant key. The answer never says that
    /// `to` is connected now (that is reported as rung), as a deposit's
    /// never says "delivered now".
    fn onion_ring_asked(&self, up: Link, data: &[u8]) {
        use crate::grant::RingStatus;
        let status = (|| {
            let (to, got) = ring_body(data)?;
            let free = lock(&self.shared.onion)
                .hops
                .get(&up)
                .is_some_and(|h| h.next.is_none() && h.endpoint.is_none() && h.deposit.is_none());
            if !free {
                return None;
            }
            let (contact, grant) = self.tag_matches(&up, &to, got, true);
            if !(contact || grant) {
                return None;
            }
            let dest = PublicIdentity::from_bytes(&to).ok()?;
            // Anonymous callers share one budget per kind: a contact of
            // ours, or someone `to` handed its grant key.
            let caller = if contact {
                crate::grant::ANON_CONTACT_CALLER
            } else {
                crate::grant::GRANTED_CALLER
            };
            // `ring_now` never says "connected" (nor costs less for it);
            // this stays as a guard.
            Some(match self.ring_now(&dest, caller) {
                RingStatus::Connected => RingStatus::Rang,
                RingStatus::NoEndpoint => RingStatus::Declined,
                s => s,
            })
        })()
        .unwrap_or(RingStatus::Declined);
        self.onion_reply(up, &Payload::new(Cmd::Rang, vec![status as u8]));
        self.onion_destroy(up, true);
    }

    /// We are the circuit's destination: attach a session to the stream.
    fn onion_endpoint(&self, up: Link) {
        let (ours, theirs) = tokio::io::duplex(1 << 20);
        let (tx, mut rx) = budget::channel::<Vec<u8>>(CIRCUIT_BUDGET);
        {
            let mut st = lock(&self.shared.onion);
            let Some(hop) = st.hops.get_mut(&up) else {
                return;
            };
            if hop.next.is_some() || hop.endpoint.is_some() {
                return;
            }
            hop.endpoint = Some(tx);
        }
        let node = self.clone();
        tokio::spawn(async move {
            let (mut rd, mut wr) = tokio::io::split(ours);
            let mut buf = vec![0u8; MAX_DATA];
            loop {
                tokio::select! {
                    n = rd.read(&mut buf) => match n {
                        Ok(n) if n > 0 => node.onion_reply(up, &Payload::new(Cmd::Data, buf[..n].to_vec())),
                        _ => break,
                    },
                    inbound = rx.recv() => match inbound {
                        Some(d) => if wr.write_all(&d).await.is_err() { break },
                        None => break,
                    },
                }
            }
            node.onion_reply(up, &Payload::new(Cmd::End, vec![]));
            node.onion_destroy(up, true);
        });
        let node = self.clone();
        tokio::spawn(async move {
            let mut stream = theirs;
            let result = async {
                let chan = handshake::accept(&mut stream, node.identity_ref()).await?;
                let pass = node.admit_via(chan.peer(), &up.0)?;
                Ok::<_, NetError>((chan, pass))
            }
            .await;
            match result {
                Ok((chan, pass)) => node.spawn_onion_session(stream, chan, up.0, false, pass),
                Err(e) => {
                    node.onion_destroy(up, true);
                    node.emit_rejected_relay(up.0, e.to_string());
                }
            }
        });
    }

    /// Tears down the circuit touching link circuit `link`, telling the
    /// other side when `propagate`.
    fn onion_destroy(&self, link: Link, propagate: bool) {
        let mut notify = Vec::new();
        {
            let mut st = lock(&self.shared.onion);
            st.origins.remove(&link);
            st.creating.remove(&link);
            st.extending.remove(&link);
            if let Some(hop) = st.hops.remove(&link) {
                if let Some(next) = hop.next {
                    st.down.remove(&next);
                    notify.push(next);
                }
                // A next hop still being made goes too.
                let making: Vec<Link> = st
                    .extending
                    .iter()
                    .filter(|(_, up)| **up == link)
                    .map(|(down, _)| *down)
                    .collect();
                for down in making {
                    st.extending.remove(&down);
                    notify.push(down);
                }
            } else if let Some(up) = st.down.remove(&link) {
                if let Some(hop) = st.hops.remove(&up) {
                    drop(hop);
                }
                notify.push(up);
            }
        }
        if propagate {
            for (peer, c) in &notify {
                self.onion_send(peer, &OnionMsg::Destroy { circ: *c });
            }
        }
        let mut st = lock(&self.shared.onion);
        st.anon.remove(&link);
        for l in notify {
            st.anon.remove(&l);
        }
    }

    /// Drops every onion circuit using the link to `peer`.
    pub(crate) fn drop_onion_circuits_of(&self, peer: &PublicIdentity) {
        let links: Vec<Link> = {
            let st = lock(&self.shared.onion);
            st.hops
                .keys()
                .chain(st.down.keys())
                .chain(st.origins.keys())
                .filter(|(p, _)| p == peer)
                .copied()
                .collect()
        };
        for l in links {
            self.onion_destroy(l, true);
        }
    }

    /// Circuit `link` has more cells waiting on its anonymous link than the
    /// link can carry: it ends in both directions (its waiting cells are
    /// gone), and the link carries on for its other circuits.
    pub(crate) fn onion_overflowed(&self, link: Link) {
        self.onion_send_via(&link.0, &OnionMsg::Destroy { circ: link.1 }, true);
        self.onion_destroy(link, true);
    }

    /// Whether any circuit uses a link to `peer` (keeps anonymous links open).
    pub(crate) fn onion_busy(&self, peer: &PublicIdentity) -> bool {
        let st = lock(&self.shared.onion);
        st.hops
            .keys()
            .chain(st.down.keys())
            .chain(st.origins.keys())
            .chain(st.creating.keys())
            .chain(st.extending.keys())
            .any(|(p, _)| p == peer)
    }

    /// Number of onion circuits this node is carrying for others.
    pub fn onion_hops(&self) -> usize {
        lock(&self.shared.onion).hops.len()
    }

    /// Opens an onion circuit to `dest` through at least `min_relays`
    /// relays (2 by default hides the ends from every single relay), then
    /// an authenticated end-to-end session over it.
    pub async fn connect_onion(
        &self,
        dest: Fingerprint,
        min_relays: usize,
    ) -> Result<PublicIdentity> {
        self.connect_onion_since(dest, min_relays, 0).await
    }

    /// [`Node::connect_onion`], starting only on first hops begun or
    /// heard from after `since_ms` (see [`Node::first_hop_peers`]).
    pub(crate) async fn connect_onion_since(
        &self,
        dest: Fingerprint,
        min_relays: usize,
        since_ms: u64,
    ) -> Result<PublicIdentity> {
        if dest == self.identity().fingerprint() {
            return Err(NetError::NoRoute("ourselves".into()));
        }
        for (first, path) in self.onion_paths_since(dest, &[], min_relays, since_ms) {
            if let Ok(peer) = self
                .try_onion_path(&OnionRoute::contacts(first, &path))
                .await
            {
                return Ok(peer);
            }
        }
        Err(NetError::NoRoute(format!(
            "{dest} (no onion path with {min_relays}+ relays among approved contacts)"
        )))
    }

    /// Candidate circuits to `dest`, each as its first hop (a live direct
    /// session) and the path: two relays among our mutually approved
    /// contacts, or one when `min_relays` allows. Nobody in `avoid` relays.
    pub(crate) fn onion_paths(
        &self,
        dest: Fingerprint,
        avoid: &[Fingerprint],
        min_relays: usize,
    ) -> Vec<(PublicIdentity, Vec<Fingerprint>)> {
        self.onion_paths_since(dest, avoid, min_relays, 0)
    }

    /// [`Node::onion_paths`] whose first hops were begun or heard from
    /// after `since_ms`, most recently heard from first.
    pub(crate) fn onion_paths_since(
        &self,
        dest: Fingerprint,
        avoid: &[Fingerprint],
        min_relays: usize,
        since_ms: u64,
    ) -> Vec<(PublicIdentity, Vec<Fingerprint>)> {
        let me = self.identity();
        let ok = |p: &PublicIdentity| {
            let fp = p.fingerprint();
            fp != dest && !avoid.contains(&fp) && *p != me
        };
        let firsts: Vec<PublicIdentity> = self
            .first_hop_peers(since_ms)
            .into_iter()
            .filter(|p| ok(p))
            .collect();
        let middles: Vec<PublicIdentity> = self
            .contacts()
            .iter()
            .filter(|c| c.mutually_approved() && ok(&c.key))
            .map(|c| c.key)
            .collect();
        let mut paths = Vec::new();
        for r1 in &firsts {
            for r2 in middles.iter().filter(|m| *m != r1) {
                paths.push((*r1, vec![r1.fingerprint(), r2.fingerprint(), dest]));
            }
        }
        if min_relays <= 1 {
            paths.extend(firsts.iter().map(|r1| (*r1, vec![r1.fingerprint(), dest])));
        }
        paths
    }

    /// Builds the circuit `route`. Returns the link circuit id, the hop
    /// keys and the backward cells.
    async fn build_circuit(
        &self,
        route: &OnionRoute,
    ) -> Result<(u64, OnionPath, budget::Receiver<Cell>)> {
        let first = route.first;
        if let Some(addr) = &route.first_addr {
            // A fresh identity: the entry relay learns our address, not who we are.
            let peer = self
                .anon_dial(addr, Some(first.fingerprint()), true)
                .await?;
            if peer != first {
                return Err(NetError::NoRoute(first.fingerprint().to_string()));
            }
        }
        let step = if route.anon() {
            VOLUNTEER_STEP_TIMEOUT
        } else {
            STEP_TIMEOUT
        };
        let pay = |hop: &Hop, e_pub: &[u8]| -> Result<Option<Vec<u8>>> {
            match &hop.volunteer {
                None => Ok(None),
                Some(r) => self
                    .mint_token(r, e_pub)
                    .map(Some)
                    .ok_or_else(|| NetError::NoRoute(format!("{} (no relay token left)", hop.fp))),
            }
        };
        let circ = u64::from_le_bytes(random_bytes());
        let link = (first, circ);
        let (tx, mut rx) = budget::channel::<Cell>(CIRCUIT_BUDGET);
        let result = async {
            let head = route.hops.first().ok_or(NetError::Closed)?;
            // First hop: CREATE over the link.
            let (st, e_pub) = CreateState::new(head.fp);
            let token = pay(head, &e_pub)?;
            let (ctx, crx) = oneshot::channel();
            {
                let mut s = lock(&self.shared.onion);
                s.origins.insert(link, tx);
                s.creating.insert(link, ctx);
                if route.anon() {
                    s.anon.insert(link);
                }
            }
            if !self.onion_send(&first, &OnionMsg::Create { circ, e_pub, token }) {
                return Err(NetError::Closed);
            }
            let (id, ct, sig) = tokio::time::timeout(step, crx)
                .await
                .map_err(|_| NetError::Timeout)?
                .map_err(|_| NetError::Closed)?;
            let mut onion = OnionPath::default();
            onion.push(st.finish(&id, &ct, &sig)?);

            // Every further hop: EXTEND through the circuit.
            for hop in &route.hops[1..] {
                let (st, e_pub) = CreateState::new(hop.fp);
                let token = pay(hop, &e_pub)?;
                let data = ExtendReq {
                    to: hop.fp,
                    e_pub,
                    addr: hop.addr.clone(),
                    token,
                    meet: hop.meet,
                }
                .encode()?;
                let cell = onion.wrap(onion.len() - 1, &Payload::new(Cmd::Extend, data))?;
                if !self.onion_send(
                    &first,
                    &OnionMsg::Cell {
                        circ,
                        cell: cell.to_vec(),
                    },
                ) {
                    return Err(NetError::Closed);
                }
                let back = tokio::time::timeout(step * 2, rx.recv())
                    .await
                    .map_err(|_| NetError::Timeout)?
                    .ok_or(NetError::Closed)?;
                let (at, p) = onion.unwrap(back)?;
                if at != onion.len() - 1 || p.cmd != Cmd::Extended || p.data.len() != 32 + 1120 + 64
                {
                    return Err(NetError::NoRoute(hop.fp.to_string()));
                }
                let id: [u8; 32] = p.data[..32].try_into().map_err(|_| NetError::Closed)?;
                let sig: [u8; 64] = p.data[32 + 1120..]
                    .try_into()
                    .map_err(|_| NetError::Closed)?;
                onion.push(st.finish(&id, &p.data[32..32 + 1120], &sig)?);
            }
            Ok(onion)
        }
        .await;
        match result {
            Ok(onion) => Ok((circ, onion, rx)),
            Err(e) => {
                self.onion_send(&first, &OnionMsg::Destroy { circ });
                self.onion_destroy(link, false);
                Err(e)
            }
        }
    }

    /// The mailbox's deposit key, for a route that reaches it by its
    /// address (through a volunteer, over an anonymous link): it takes a
    /// deposit or ring there only with its tag. `None` for a route through
    /// its contacts, which needs none.
    fn route_key(&self, route: &OnionRoute) -> Result<Option<[u8; 32]>> {
        let tagged = route
            .hops
            .last()
            .is_some_and(|h| h.addr.is_some() || h.meet.is_some());
        if !tagged {
            return Ok(None);
        }
        let mailbox = route.hops.last().map(|h| h.fp);
        lock(&self.shared.deposit_keys)
            .iter()
            .find(|(p, _)| Some(p.fingerprint()) == mailbox)
            .map(|(_, k)| Some(*k))
            .ok_or_else(|| NetError::NoRoute("no deposit key for this mailbox yet".into()))
    }

    /// Leaves `sealed` for `to` in the mailbox at the end of `path`, which
    /// sees the circuit's last relay rather than us. `key` tags it: the
    /// mailbox's deposit key, or `to`'s grant key (`None` for a route
    /// through the mailbox's contacts).
    pub(crate) async fn try_onion_deposit(
        &self,
        route: &OnionRoute,
        to: &PublicIdentity,
        sealed: &[u8],
        key: Option<[u8; 32]>,
    ) -> Result<DepositStatus> {
        let first = route.first;
        let (circ, mut onion, mut rx) = self.build_circuit(route).await?;
        let result = async {
            let last = onion.len() - 1;
            let mut head = to.as_bytes().to_vec();
            head.extend_from_slice(
                &u32::try_from(sealed.len())
                    .map_err(|_| NetError::Closed)?
                    .to_be_bytes(),
            );
            if let Some(k) = &key {
                let tag = onion
                    .deposit_tag(last, k, to.as_bytes())
                    .ok_or(NetError::Closed)?;
                head.extend_from_slice(&tag);
            }
            let split = sealed.len().min(MAX_DATA - head.len());
            head.extend_from_slice(&sealed[..split]);
            let cells = std::iter::once(Payload::new(Cmd::Deposit, head)).chain(
                sealed[split..]
                    .chunks(MAX_DATA)
                    .map(|c| Payload::new(Cmd::Data, c.to_vec())),
            );
            for p in cells {
                let cell = onion.wrap(last, &p)?;
                if !self.onion_send(
                    &first,
                    &OnionMsg::Cell {
                        circ,
                        cell: cell.to_vec(),
                    },
                ) {
                    return Err(NetError::Closed);
                }
            }
            tokio::time::timeout(DEPOSIT_TIMEOUT, async {
                while let Some(back) = rx.recv().await {
                    if let Ok((h, p)) = onion.unwrap(back)
                        && h == last
                        && p.cmd == Cmd::Deposited
                        && let Some(status) =
                            p.data.first().and_then(|b| DepositStatus::from_wire(*b))
                    {
                        return Ok(status);
                    }
                }
                Err(NetError::Closed)
            })
            .await
            .map_err(|_| NetError::Timeout)?
        }
        .await;
        self.onion_send(&first, &OnionMsg::Destroy { circ });
        self.onion_destroy((first, circ), false);
        result
    }

    /// Tries anonymous deposits with mailbox `mailbox` until one gets an
    /// answer.
    pub(crate) async fn onion_deposit(
        &self,
        mailbox: &PublicIdentity,
        to: &PublicIdentity,
        sealed: &[u8],
    ) -> Result<DepositStatus> {
        let mut routes: Vec<OnionRoute> = self
            .onion_paths(mailbox.fingerprint(), &[to.fingerprint()], 2)
            .into_iter()
            .map(|(first, path)| OnionRoute::contacts(first, &path))
            .collect();
        // Through volunteers when contacts can't make a path.
        if let Some(addr) = self
            .contacts()
            .get(mailbox)
            .and_then(|c| c.last_addr.clone())
        {
            routes.extend(self.volunteer_routes(mailbox.fingerprint(), &addr, &[to.fingerprint()]));
        }
        for route in routes {
            let Ok(key) = self.route_key(&route) else {
                continue;
            };
            if let Ok(status) = self.try_onion_deposit(&route, to, sealed, key).await {
                return Ok(status);
            }
        }
        Err(NetError::NoRoute(format!(
            "{} (no onion path to this mailbox)",
            mailbox.fingerprint()
        )))
    }

    /// Asks the mailbox at the end of `route` to ring `to` for a call
    /// (Appendix R, *Rings*), tagged with `key`: the mailbox's deposit
    /// key, or `to`'s grant key. The mailbox sees the circuit's last relay
    /// rather than us.
    pub(crate) async fn try_onion_ring(
        &self,
        route: &OnionRoute,
        to: &PublicIdentity,
        key: &[u8; 32],
    ) -> Result<crate::grant::RingStatus> {
        let first = route.first;
        let (circ, mut onion, mut rx) = self.build_circuit(route).await?;
        let result = async {
            let last = onion.len() - 1;
            let mut head = to.as_bytes().to_vec();
            head.extend_from_slice(
                &onion
                    .ring_tag(last, key, to.as_bytes())
                    .ok_or(NetError::Closed)?,
            );
            let cell = onion.wrap(last, &Payload::new(Cmd::Ring, head))?;
            if !self.onion_send(
                &first,
                &OnionMsg::Cell {
                    circ,
                    cell: cell.to_vec(),
                },
            ) {
                return Err(NetError::Closed);
            }
            tokio::time::timeout(DEPOSIT_TIMEOUT, async {
                while let Some(back) = rx.recv().await {
                    if let Ok((h, p)) = onion.unwrap(back)
                        && h == last
                        && p.cmd == Cmd::Rang
                        && let Some(status) = rang_body(&p.data)
                    {
                        return Ok(status);
                    }
                }
                Err(NetError::Closed)
            })
            .await
            .map_err(|_| NetError::Timeout)?
        }
        .await;
        self.onion_send(&first, &OnionMsg::Destroy { circ });
        self.onion_destroy((first, circ), false);
        result
    }

    /// Asks mailbox `mailbox`, a mutually approved contact, to ring `to`
    /// over an onion circuit, so it learns that one of its contacts is
    /// calling `to`, not which. Needs its deposit key (every ring over a
    /// circuit is tagged).
    pub(crate) async fn onion_ring(
        &self,
        mailbox: &PublicIdentity,
        to: &PublicIdentity,
    ) -> Result<crate::grant::RingStatus> {
        let key = lock(&self.shared.deposit_keys)
            .get(mailbox)
            .copied()
            .ok_or_else(|| NetError::NoRoute("no deposit key for this mailbox yet".into()))?;
        let routes = self
            .onion_paths(mailbox.fingerprint(), &[to.fingerprint()], 2)
            .into_iter()
            .map(|(first, path)| OnionRoute::contacts(first, &path));
        for route in routes {
            if let Ok(status) = self.try_onion_ring(&route, to, &key).await {
                return Ok(status);
            }
        }
        Err(NetError::NoRoute(format!(
            "{} (no onion path to this mailbox)",
            mailbox.fingerprint()
        )))
    }

    pub(crate) async fn meet_route(&self, route: &OnionRoute) -> Result<PublicIdentity> {
        self.try_onion_path(route).await
    }

    /// A meeting point's EXTEND (see `meeting`): onto the anonymous link
    /// registered for `cookie`, as a volunteer's EXTEND goes onto a link it
    /// dials, but to nothing it has to dial.
    fn extend_to_meeting(
        &self,
        up: Link,
        cookie: [u8; 16],
        e_pub: Vec<u8>,
        token: Option<Vec<u8>>,
    ) {
        let fail = |n: &Self| n.onion_reply(up, &Payload::new(Cmd::ExtendFailed, vec![]));
        let Some(next) = self.meeting_link(&cookie).filter(|_| self.volunteering()) else {
            return fail(self);
        };
        let c = u64::from_le_bytes(random_bytes());
        {
            let mut st = lock(&self.shared.onion);
            // Anyone holding a record or invite has the cookie, and needs
            // no token to come here: whoever carried the circuit to us (a
            // contact, or a stranger's network) passes on only so many a
            // minute toward one device.
            let carrier = st.hops.get(&up).map(|h| Carrier::of(&up, h.net));
            if carrier.is_none_or(|from| !st.meet_allowed(from, cookie))
                || st.link_in_use(&(next, c))
            {
                drop(st);
                return fail(self);
            }
            st.anon.insert((next, c));
            st.extending.insert((next, c), up);
        }
        if !self.onion_send(
            &next,
            &OnionMsg::Create {
                circ: c,
                e_pub,
                token,
            },
        ) {
            {
                let mut st = lock(&self.shared.onion);
                st.extending.remove(&(next, c));
                st.anon.remove(&(next, c));
            }
            fail(self);
        }
    }

    async fn try_onion_path(&self, route: &OnionRoute) -> Result<PublicIdentity> {
        let first = route.first;
        let (circ, mut onion, mut rx) = self.build_circuit(route).await?;
        let link = (first, circ);
        let last = onion.len() - 1;
        let begun = onion
            .wrap(last, &Payload::new(Cmd::Begin, vec![]))
            .ok()
            .is_some_and(|begin| {
                self.onion_send(
                    &first,
                    &OnionMsg::Cell {
                        circ,
                        cell: begin.to_vec(),
                    },
                )
            });
        if !begun {
            self.onion_send(&first, &OnionMsg::Destroy { circ });
            self.onion_destroy(link, false);
            return Err(NetError::Closed);
        }

        // Stream pump between the end-to-end session and the circuit.
        let (ours, theirs) = tokio::io::duplex(1 << 20);
        let node = self.clone();
        tokio::spawn(async move {
            let (mut rd, mut wr) = tokio::io::split(ours);
            let mut buf = vec![0u8; MAX_DATA];
            let last = onion.len() - 1;
            loop {
                tokio::select! {
                    n = rd.read(&mut buf) => {
                        let Ok(n) = n else { break };
                        if n == 0 { break }
                        let Ok(cell) = onion.wrap(last, &Payload::new(Cmd::Data, buf[..n].to_vec())) else { break };
                        if !node.onion_send(&first, &OnionMsg::Cell { circ, cell: cell.to_vec() }) { break }
                    }
                    back = rx.recv() => {
                        let Some(back) = back else { break };
                        match onion.unwrap(back) {
                            Ok((h, p)) if h == last && p.cmd == Cmd::Data => {
                                if wr.write_all(&p.data).await.is_err() { break }
                            }
                            Ok((_, p)) if p.cmd == Cmd::End => break,
                            _ => {}
                        }
                    }
                }
            }
            node.onion_send(&first, &OnionMsg::Destroy { circ });
            node.onion_destroy(link, false);
        });

        let mut stream = theirs;
        let dest = route.hops.last().ok_or(NetError::Closed)?.fp;
        let chan = handshake::initiate(&mut stream, self.identity_ref(), Some(dest)).await?;
        let peer = *chan.peer();
        self.spawn_onion_session(stream, chan, first, true, None);
        Ok(peer)
    }
}

impl Node {
    /// Circuits to `dest` (at `addr`) through two volunteer relays, entered
    /// over an anonymous link, each hop paid with a token. Nobody in
    /// `avoid` relays; the two relays are on different networks when
    /// possible.
    pub(crate) fn volunteer_routes(
        &self,
        dest: Fingerprint,
        addr: &str,
        avoid: &[Fingerprint],
    ) -> Vec<OnionRoute> {
        if !self.use_volunteers() {
            return Vec::new();
        }
        let me = self.identity();
        let mut relays: Vec<_> = self
            .volunteer_relays()
            .into_iter()
            .filter(|r| {
                let fp = r.identity.fingerprint();
                r.identity != me && fp != dest && !avoid.contains(&fp) && self.can_pay(&r.identity)
            })
            .collect();
        // A random order, so circuits spread over the relays.
        relays.sort_by_key(|_| u64::from_le_bytes(random_bytes()));
        let net = |r: &threnody_core::directory::RelayDescriptor| -> String {
            let host = r.addrs[0]
                .rsplit_once(':')
                .map_or(r.addrs[0].as_str(), |(h, _)| h);
            host.trim_matches(['[', ']'])
                .split(['.', ':'])
                .take(2)
                .collect::<Vec<_>>()
                .join(".")
        };
        let mut pairs = Vec::new();
        for (i, a) in relays.iter().enumerate() {
            for b in relays.iter().skip(i + 1) {
                pairs.push((net(a) == net(b), a.clone(), b.clone()));
            }
        }
        // Different networks first.
        pairs.sort_by_key(|(same, _, _)| *same);
        pairs
            .into_iter()
            .take(4)
            .map(|(_, r1, r2)| OnionRoute {
                first: r1.identity,
                first_addr: Some(r1.addrs[0].clone()),
                hops: vec![
                    Hop {
                        fp: r1.identity.fingerprint(),
                        addr: None,
                        volunteer: Some(r1.identity),
                        meet: None,
                    },
                    Hop {
                        fp: r2.identity.fingerprint(),
                        addr: Some(r2.addrs[0].clone()),
                        volunteer: Some(r2.identity),
                        meet: None,
                    },
                    Hop {
                        fp: dest,
                        addr: Some(addr.to_owned()),
                        volunteer: None,
                        meet: None,
                    },
                ],
            })
            .collect()
    }

    /// Opens a session with `dest`, at `addr`, through two volunteer relays.
    pub async fn connect_volunteer(&self, dest: Fingerprint, addr: &str) -> Result<PublicIdentity> {
        if dest == self.identity().fingerprint() {
            return Err(NetError::NoRoute("ourselves".into()));
        }
        for route in self.volunteer_routes(dest, addr, &[]) {
            if let Ok(peer) = self.try_onion_path(&route).await {
                return Ok(peer);
            }
        }
        Err(NetError::NoRoute(format!(
            "{dest} (no volunteer relays with tokens; subscribe to a directory)"
        )))
    }
}

/// Where a relay or directory may dial `addr` on someone else's behalf:
/// a public address (a name is looked up first, and every address it has
/// must be public), so a paying stranger can't use it to reach its LAN,
/// loopback or a cloud metadata service, or time connections to scan them.
/// One that itself serves at a private or loopback address (`own`: a
/// community network, tests) also dials addresses of that kind.
pub(crate) async fn dial_target(addr: &str, own: &[IpAddr]) -> Option<SocketAddr> {
    let found: Vec<SocketAddr> =
        tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(addr))
            .await
            .ok()?
            .ok()?
            .collect();
    let allowed = |ip: IpAddr| {
        let ip = ip.to_canonical();
        crate::reach::is_public(&ip)
            || own.iter().any(|o| {
                let o = o.to_canonical();
                (o.is_loopback() && ip.is_loopback())
                    || (!o.is_loopback()
                        && !crate::reach::is_public(&o)
                        && !ip.is_loopback()
                        && !ip.is_unspecified()
                        && !ip.is_multicast()
                        && !is_link_local(&ip)
                        && !crate::reach::is_public(&ip))
            })
    };
    if found.is_empty() || !found.iter().all(|a| allowed(a.ip())) {
        return None;
    }
    found.first().copied()
}

/// Link-local (169.254/16, fe80::/10): cloud metadata services live there.
fn is_link_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AcceptPolicy, NodeConfig};
    use threnody_core::store::Home;
    use tokio::sync::mpsc;

    fn test_node(dir: &tempfile::TempDir, name: &str) -> Node {
        let home = Home::new(dir.path().join(name));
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

    #[tokio::test]
    async fn volunteers_extend_only_to_addresses_of_their_kind() {
        let dir = tempfile::tempdir().unwrap();
        let public = test_node(&dir, "public");
        public
            .set_volunteer(Some(vec!["203.0.113.5:7450".into()]))
            .unwrap();
        for bad in [
            "127.0.0.1:7450",
            "10.1.2.3:7450",
            "192.168.1.1:22",
            "169.254.169.254:80",
            "[::1]:7450",
            "[fe80::1]:7450",
            "100.64.0.1:7450",
            "localhost:7450",
        ] {
            assert!(public.extend_target(bad).await.is_none(), "{bad}");
        }
        assert!(public.extend_target("198.51.100.7:7450").await.is_some());
        // A relay on loopback (tests) reaches loopback, still no metadata service.
        let local = test_node(&dir, "local");
        local
            .set_volunteer(Some(vec!["127.0.0.1:7450".into()]))
            .unwrap();
        assert!(local.extend_target("127.0.0.1:9").await.is_some());
        assert!(local.extend_target("169.254.169.254:80").await.is_none());
        assert!(local.extend_target("10.1.2.3:7450").await.is_none());
    }

    async fn listening(dir: &tempfile::TempDir, name: &str) -> (Node, Events, String) {
        let home = Home::new(dir.path().join(name));
        let identity = home.create_identity(None).unwrap();
        let (node, rx) = Node::new(NodeConfig {
            home,
            identity,
            policy: AcceptPolicy::Anyone,
            constant_rate: None,
            tunnel_port: None,
        })
        .unwrap();
        let addr = node.listen("127.0.0.1:0").await.unwrap().to_string();
        (node, rx, addr)
    }

    type Events = mpsc::UnboundedReceiver<crate::Event>;

    async fn mutual(x: &Node, xrx: &mut Events, y: &Node, yrx: &mut Events, yaddr: &str) {
        let yid = x.connect(yaddr, None).await.unwrap();
        x.set_approval(&yid, true).unwrap();
        y.set_approval(&x.identity(), true).unwrap();
        for rx in [xrx, yrx] {
            tokio::time::timeout(Duration::from_secs(20), async {
                while !matches!(
                    rx.recv().await,
                    Some(crate::Event::ApprovalChanged { mutual: true, .. }) | None
                ) {}
            })
            .await
            .unwrap();
        }
    }

    /// A hop on `node` for a circuit from `from`, as if it had been created.
    fn fake_hop(node: &Node, from: PublicIdentity, circ: u64, contact: bool, paid: bool) -> Link {
        let (_, e_pub) = CreateState::new(node.identity().fingerprint());
        let (keys, _, _) = onion::respond(node.identity_ref(), &e_pub).unwrap();
        let mut st = lock(&node.shared.onion);
        if !contact {
            st.anon.insert((from, circ));
        }
        st.hops
            .insert((from, circ), RelayHop::new(keys, contact, paid, None));
        (from, circ)
    }

    fn extend_to(to: Fingerprint) -> Vec<u8> {
        ExtendReq {
            to,
            e_pub: CreateState::new(to).1,
            addr: None,
            token: None,
            meet: None,
        }
        .encode()
        .unwrap()
    }

    #[tokio::test]
    async fn paid_strangers_never_reach_the_relays_contacts() {
        let dir = tempfile::tempdir().unwrap();
        let (v, mut vrx, _) = listening(&dir, "v").await;
        let (x, mut xrx, xaddr) = listening(&dir, "x").await;
        mutual(&v, &mut vrx, &x, &mut xrx, &xaddr).await;
        let xfp = x.identity().fingerprint();
        // A stranger's hop, paid with a token: an EXTEND naming the
        // relay's contact, with no address, gets nowhere.
        let stranger = threnody_core::Identity::generate().public();
        let up = fake_hop(&v, stranger, 1, false, true);
        v.onion_extend(up, &extend_to(xfp));
        assert!(lock(&v.shared.onion).extending.is_empty());
        // A contact's circuit still goes on to the relay's contacts.
        let friend = threnody_core::Identity::generate().public();
        let up = fake_hop(&v, friend, 2, true, false);
        v.onion_extend(up, &extend_to(xfp));
        assert_eq!(lock(&v.shared.onion).extending.len(), 1);
    }

    async fn eventually(what: &str, f: impl Fn() -> bool) {
        for _ in 0..100 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("never happened: {what}");
    }

    #[tokio::test]
    async fn no_hop_is_left_behind_downstream() {
        let dir = tempfile::tempdir().unwrap();
        let (v, mut vrx, _) = listening(&dir, "v").await;
        let (x, mut xrx, xaddr) = listening(&dir, "x").await;
        mutual(&v, &mut vrx, &x, &mut xrx, &xaddr).await;
        let xfp = x.identity().fingerprint();
        let friend = threnody_core::Identity::generate().public();
        // EXTEND, then DESTROY before X's CREATED is back.
        let up = fake_hop(&v, friend, 1, true, false);
        v.onion_extend(up, &extend_to(xfp));
        v.onion_destroy(up, true);
        tokio::time::sleep(Duration::from_millis(300)).await;
        eventually("X drops the hop", || x.onion_hops() == 0).await;
        // One EXTEND at a time: a second one would orphan the first.
        let up = fake_hop(&v, friend, 2, true, false);
        v.onion_extend(up, &extend_to(xfp));
        v.onion_extend(up, &extend_to(xfp));
        assert_eq!(lock(&v.shared.onion).extending.len(), 1);
        eventually("the circuit reaches X", || {
            lock(&v.shared.onion)
                .hops
                .get(&up)
                .is_some_and(|h| h.next.is_some())
        })
        .await;
        v.onion_destroy(up, true);
        eventually("X drops it with the circuit", || x.onion_hops() == 0).await;
    }

    fn create(circ: u64, e_pub: Vec<u8>) -> Vec<u8> {
        OnionMsg::Create {
            circ,
            e_pub,
            token: None,
        }
        .encode()
        .unwrap()
    }

    #[tokio::test]
    async fn a_refused_stranger_create_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let node = test_node(&dir, "n");
        let stranger = threnody_core::Identity::generate().public();
        // Admitted, but the key is junk, so the hop is never made.
        for circ in 0..8 {
            node.on_onion_from(stranger, &create(circ, vec![1; 8]), true);
        }
        let st = lock(&node.shared.onion);
        assert!(st.hops.is_empty());
        assert!(st.anon.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn hops_that_go_nowhere_are_torn_down() {
        let dir = tempfile::tempdir().unwrap();
        let node = test_node(&dir, "n");
        let stranger = threnody_core::Identity::generate().public();
        let (_, e_pub) = CreateState::new(node.identity().fingerprint());
        node.on_onion_from(stranger, &create(1, e_pub), true);
        assert_eq!(node.onion_hops(), 1);
        tokio::time::sleep(HOP_SETUP_TIMEOUT - Duration::from_secs(1)).await;
        assert_eq!(node.onion_hops(), 1);
        // Never extended, began a stream or finished a deposit.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(node.onion_hops(), 0);
        assert!(lock(&node.shared.onion).anon.is_empty());
    }

    #[test]
    fn one_network_holds_only_part_of_the_stranger_hops() {
        let me = threnody_core::Identity::generate();
        let hop = || {
            let (_, e_pub) = CreateState::new(me.public().fingerprint());
            let (keys, _, _) = onion::respond(&me, &e_pub).unwrap();
            keys
        };
        let mut st = OnionState::default();
        let (here, there) = ([1; 16], [2; 16]);
        for i in 0..MAX_STRANGER_HOPS_PER_NETWORK {
            assert!(st.stranger_room(Some(here)));
            let link = (threnody_core::Identity::generate().public(), i as u64);
            st.anon.insert(link);
            st.hops
                .insert(link, RelayHop::new(hop(), false, false, Some(here)));
        }
        assert!(!st.stranger_room(Some(here)));
        assert!(st.stranger_room(Some(there)));
    }

    #[test]
    fn anonymous_deposits_are_rate_limited_per_neighbour() {
        let mut st = OnionState::default();
        let (x, y) = (
            Carrier::Peer(threnody_core::Identity::generate().public()),
            Carrier::Peer(threnody_core::Identity::generate().public()),
        );
        for _ in 0..MAX_DEPOSITS_PER_MINUTE {
            assert!(st.deposit_allowed(x));
        }
        assert!(!st.deposit_allowed(x));
        assert!(st.deposit_allowed(y));
        // Over anonymous links identities are free: the network counts.
        let stranger = |n| {
            let link = (threnody_core::Identity::generate().public(), 1);
            Carrier::of(&link, Some([n; 16]))
        };
        for _ in 0..MAX_DEPOSITS_PER_MINUTE {
            assert!(st.deposit_allowed(stranger(1)));
        }
        assert!(!st.deposit_allowed(stranger(1)));
        assert!(st.deposit_allowed(stranger(2)));
    }

    #[tokio::test]
    async fn deposits_still_arriving_are_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let node = test_node(&dir, "m");
        let contact = threnody_core::Identity::generate().public();
        node.set_approval(&contact, true).unwrap();
        lock(&node.shared.contacts)
            .get_mut(&contact)
            .unwrap()
            .remote_approved = true;
        // A deposit's first cell; over an anonymous link, tagged with our
        // deposit key as a contact's circuit would be.
        let deposit = |up: Link, to: &PublicIdentity, total: usize| {
            let mut d = to.as_bytes().to_vec();
            d.extend_from_slice(&u32::try_from(total).unwrap().to_be_bytes());
            let st = lock(&node.shared.onion);
            if st.anon.contains(&up) {
                let key = *lock(&node.shared.deposit_key);
                d.extend_from_slice(&st.hops[&up].keys.deposit_tag(&key, to.as_bytes()));
            }
            d.extend_from_slice(&[0; 100]);
            d
        };
        let pending = |node: &Node| {
            lock(&node.shared.onion)
                .hops
                .values()
                .filter(|h| h.deposit.is_some())
                .count()
        };
        // Not our contact: declined at once, nothing buffered.
        let stranger = threnody_core::Identity::generate().public();
        let up = fake_hop(&node, stranger, 1, false, false);
        let nobody = threnody_core::Identity::generate().public();
        node.onion_deposit_start(up, &deposit(up, &nobody, 4096));
        assert_eq!(pending(&node), 0);
        // Without the tag (or with a wrong one), a stranger's deposit is
        // declined even for our contact: the answer doesn't say who is one.
        let probe = fake_hop(&node, stranger, 5, false, false);
        let mut untagged = contact.as_bytes().to_vec();
        untagged.extend_from_slice(&4096u32.to_be_bytes());
        untagged.extend_from_slice(&[0; 116]);
        node.onion_deposit_start(probe, &untagged);
        assert_eq!(pending(&node), 0, "untagged over an anonymous link");
        // What counts is what has arrived, not what a head claims: one
        // network may start several deposits.
        let max = crate::mailbox::MAX_HELD_BYTES;
        let hop_from = |n: u8, circ| {
            let from = threnody_core::Identity::generate().public();
            let up = fake_hop(&node, from, circ, false, false);
            lock(&node.shared.onion).hops.get_mut(&up).unwrap().net = Some([n; 16]);
            up
        };
        let data = |up: Link, len: usize| {
            node.onion_recognized(up, Payload::new(Cmd::Data, vec![0; len]));
        };
        let a = hop_from(1, 2);
        node.onion_deposit_start(a, &deposit(a, &contact, max));
        let b = hop_from(1, 3);
        node.onion_deposit_start(b, &deposit(b, &contact, max));
        assert_eq!(pending(&node), 2);
        // But together they may hold only so much from that network.
        data(a, max / 2);
        data(b, max / 2 - 200);
        assert_eq!(pending(&node), 2);
        data(b, 1);
        assert_eq!(pending(&node), 1, "the deposit that went over is declined");
        // And all strangers' deposits together only so much.
        let nets = MAX_PENDING_DEPOSIT_BYTES / max;
        for n in 2..=nets as u8 {
            let up = hop_from(n, 10 + u64::from(n));
            node.onion_deposit_start(up, &deposit(up, &contact, max));
            data(up, max - 200);
        }
        assert_eq!(pending(&node), nets);
        let late = hop_from(100, 200);
        node.onion_deposit_start(late, &deposit(late, &contact, max));
        assert_eq!(pending(&node), nets + 1);
        // Its network has room, but all of them together do not.
        data(late, max - 200);
        assert_eq!(pending(&node), nets);
        // Deposits over our contacts' circuits have their own room.
        let up = fake_hop(
            &node,
            threnody_core::Identity::generate().public(),
            300,
            true,
            false,
        );
        node.onion_deposit_start(up, &deposit(up, &contact, max));
        data(up, max - 200);
        assert_eq!(pending(&node), nets + 1);
    }

    #[tokio::test]
    async fn a_grant_key_deposits_only_for_its_recipient() {
        let dir = tempfile::tempdir().unwrap();
        let (m, _mrx, maddr) = listening(&dir, "m").await;
        let mutual = |p: &PublicIdentity| {
            m.set_approval(p, true).unwrap();
            lock(&m.shared.contacts).get_mut(p).unwrap().remote_approved = true;
        };
        let (l, x) = (
            threnody_core::Identity::generate().public(),
            threnody_core::Identity::generate().public(),
        );
        mutual(&l);
        mutual(&x);
        // L asks M for a grant key; X never does.
        m.on_grant_ask(l, false);
        let gk = m.grant_key(l.as_bytes()).expect("a grant for L");
        assert!(m.grant_key(x.as_bytes()).is_none());
        assert_eq!(m.grants_given(), 1);
        // Someone L handed it to, over an anonymous-looking session.
        let (a, _arx, _) = listening(&dir, "a").await;
        a.connect(&maddr, None).await.unwrap();
        let aid = a.identity();
        eventually("M has the session", || m.session_addr(&aid).is_some()).await;
        let hop = |circ| {
            let (_, e_pub) = CreateState::new(m.identity().fingerprint());
            m.on_onion_from(aid, &create(circ, e_pub), false);
            (aid, circ)
        };
        let deposit = |up: Link, to: &PublicIdentity, key: &[u8; 32], body: u8| {
            let tag = lock(&m.shared.onion).hops[&up]
                .keys
                .deposit_tag(key, to.as_bytes());
            let mut d = to.as_bytes().to_vec();
            d.extend_from_slice(&8u32.to_be_bytes());
            d.extend_from_slice(&tag);
            d.extend_from_slice(&[body; 8]);
            m.onion_deposit_start(up, &d);
        };
        // For L, it is taken, into L's granted places.
        deposit(hop(1), &l, &gk, 1);
        assert_eq!(m.held_messages(), 1);
        assert_eq!(lock(&m.shared.mailbox).granted_for(l.as_bytes()), 1);
        // For anyone else, it is declined like an untagged one: a leaked
        // key fills only L's places, and says nothing about M's contacts.
        let up = hop(2);
        deposit(up, &x, &gk, 2);
        assert!(!lock(&m.shared.onion).hops.contains_key(&up), "declined");
        assert_eq!(m.held_messages(), 1);
        // L has the key replaced: every hint it handed out ends at once.
        m.on_grant_ask(l, true);
        let new = m.grant_key(l.as_bytes()).unwrap();
        assert_ne!(new, gk);
        let up = hop(3);
        deposit(up, &l, &gk, 3);
        assert!(!lock(&m.shared.onion).hops.contains_key(&up), "the old key");
        deposit(hop(4), &l, &new, 4);
        assert_eq!(m.held_messages(), 2);
        // A day's budget per recipient.
        for _ in 2..crate::grant::GRANTED_PER_DAY {
            assert!(m.granted_deposit_allowed(l.as_bytes()));
        }
        assert!(!m.granted_deposit_allowed(l.as_bytes()));
        let up = hop(5);
        deposit(up, &l, &new, 5);
        assert!(
            !lock(&m.shared.onion).hops.contains_key(&up),
            "budget spent"
        );
        // L stops being a mutual contact: its grant goes.
        m.set_approval(&l, false).unwrap();
        assert!(m.grant_key(l.as_bytes()).is_none());
    }

    /// Grant tests' mailbox M with mutual contact L, holding a grant key,
    /// and a way to open a hop at M from an anonymous-looking session.
    async fn granting(dir: &tempfile::TempDir) -> (Node, PublicIdentity, Node, PublicIdentity) {
        let (m, _mrx, maddr) = listening(dir, "m").await;
        let l = threnody_core::Identity::generate().public();
        m.set_approval(&l, true).unwrap();
        lock(&m.shared.contacts)
            .get_mut(&l)
            .unwrap()
            .remote_approved = true;
        m.on_grant_ask(l, false);
        let (a, _arx, _) = listening(dir, "a").await;
        a.connect(&maddr, None).await.unwrap();
        let aid = a.identity();
        eventually("M has the session", || m.session_addr(&aid).is_some()).await;
        (m, l, a, aid)
    }

    fn grant_hop(m: &Node, aid: PublicIdentity, circ: u64) -> Link {
        let (_, e_pub) = CreateState::new(m.identity().fingerprint());
        m.on_onion_from(aid, &create(circ, e_pub), false);
        (aid, circ)
    }

    /// Starts a deposit of `body` (of `total` bytes in all) for `to` on
    /// hop `up`, tagged with `key`.
    fn grant_deposit(
        m: &Node,
        up: Link,
        to: &PublicIdentity,
        key: &[u8; 32],
        body: &[u8],
        total: u32,
    ) {
        let tag = lock(&m.shared.onion).hops[&up]
            .keys
            .deposit_tag(key, to.as_bytes());
        let mut d = to.as_bytes().to_vec();
        d.extend_from_slice(&total.to_be_bytes());
        d.extend_from_slice(&tag);
        d.extend_from_slice(body);
        m.onion_deposit_start(up, &d);
    }

    /// M-6: the mailbox ends a grant key [`MAX_HINT_MS`] after it made it,
    /// whatever its holders do; past half that, the recipient gets a new
    /// one, and the old one works until it runs out.
    #[tokio::test]
    async fn a_grant_key_runs_out_at_the_mailbox() {
        use threnody_core::grant::MAX_HINT_MS;
        let dir = tempfile::tempdir().unwrap();
        let (m, l, _a, aid) = granting(&dir).await;
        let first = m.grant_key(l.as_bytes()).unwrap();
        // Half its lifetime on, L's next ask brings a new key; the old one
        // still works.
        m.age_grant(l.as_bytes(), MAX_HINT_MS / 2);
        m.on_grant_ask(l, false);
        let second = m.grant_key(l.as_bytes()).unwrap();
        assert_ne!(second, first);
        grant_deposit(&m, grant_hop(&m, aid, 1), &l, &first, &[1; 8], 8);
        assert_eq!(m.held_messages(), 1, "the old key until it runs out");
        // Past its lifetime, a key no longer works.
        m.age_grant(l.as_bytes(), MAX_HINT_MS / 2);
        let up = grant_hop(&m, aid, 2);
        grant_deposit(&m, up, &l, &first, &[2; 8], 8);
        assert!(!lock(&m.shared.onion).hops.contains_key(&up), "ran out");
        grant_deposit(&m, grant_hop(&m, aid, 3), &l, &second, &[3; 8], 8);
        assert_eq!(m.held_messages(), 2);
        m.age_grant(l.as_bytes(), MAX_HINT_MS);
        let up = grant_hop(&m, aid, 4);
        grant_deposit(&m, up, &l, &second, &[4; 8], 8);
        assert!(!lock(&m.shared.onion).hops.contains_key(&up), "ran out too");
        assert_eq!(m.held_messages(), 2);
    }

    /// L-3: a granted deposit that never starts costs no budget, and the
    /// budget survives a restart.
    #[tokio::test]
    async fn only_started_granted_deposits_count() {
        let dir = tempfile::tempdir().unwrap();
        let (m, l, _a, aid) = granting(&dir).await;
        let gk = m.grant_key(l.as_bytes()).unwrap();
        // One under way (8 of 100 bytes)...
        let up = grant_hop(&m, aid, 1);
        grant_deposit(&m, up, &l, &gk, &[1; 8], 100);
        assert_eq!(m.granted_today(l.as_bytes()), 1);
        // ...so a second on the same hop is declined, and costs nothing.
        grant_deposit(&m, up, &l, &gk, &[2; 8], 8);
        assert_eq!(m.granted_today(l.as_bytes()), 1);
        // Kept with the state.
        let saved = lock(&m.shared.grants).encode().unwrap();
        let again = crate::grant::GrantState::decode(&saved, threnody_core::now_ms()).unwrap();
        *lock(&m.shared.grants) = again;
        assert_eq!(m.granted_today(l.as_bytes()), 1);
    }

    /// L-8: a new key on request ends the deposits still arriving under
    /// the old one.
    #[tokio::test]
    async fn a_rotation_drops_granted_deposits_under_way() {
        let dir = tempfile::tempdir().unwrap();
        let (m, l, _a, aid) = granting(&dir).await;
        let gk = m.grant_key(l.as_bytes()).unwrap();
        let up = grant_hop(&m, aid, 1);
        grant_deposit(&m, up, &l, &gk, &[1; 8], 100);
        assert!(lock(&m.shared.onion).hops[&up].deposit.is_some());
        m.on_grant_ask(l, true);
        assert!(!lock(&m.shared.onion).hops.contains_key(&up), "dropped");
        assert_eq!(m.held_messages(), 0);
    }

    #[tokio::test]
    async fn a_strangers_session_deposits_only_with_the_tag() {
        let dir = tempfile::tempdir().unwrap();
        let (m, _mrx, maddr) = listening(&dir, "m").await;
        let contact = threnody_core::Identity::generate().public();
        m.set_approval(&contact, true).unwrap();
        lock(&m.shared.contacts)
            .get_mut(&contact)
            .unwrap()
            .remote_approved = true;
        // A stranger with an ordinary session (our policy lets anyone in).
        let (a, _arx, _) = listening(&dir, "a").await;
        a.connect(&maddr, None).await.unwrap();
        let aid = a.identity();
        eventually("M has the stranger's session", || {
            m.session_addr(&aid).is_some()
        })
        .await;
        let here = Some(crate::volunteer::network("127.0.0.1".parse().unwrap()));
        let hop_from_stranger = |circ| {
            let (_, e_pub) = CreateState::new(m.identity().fingerprint());
            m.on_onion_from(aid, &create(circ, e_pub), false);
            let st = lock(&m.shared.onion);
            let hop = &st.hops[&(aid, circ)];
            // A stranger's hop, limited by where the stranger is.
            assert!(!hop.contact && !hop.full);
            assert_eq!(hop.net, here);
            (aid, circ)
        };
        let head = |to: &PublicIdentity| {
            let mut d = to.as_bytes().to_vec();
            d.extend_from_slice(&8u32.to_be_bytes());
            d
        };
        // Untagged, the deposit is declined whoever it names, so the
        // answer says nothing about who M's contacts are, and nothing of
        // it is kept.
        for (circ, to) in [contact, threnody_core::Identity::generate().public()]
            .into_iter()
            .enumerate()
        {
            let up = hop_from_stranger(100 + circ as u64);
            let mut d = head(&to);
            d.extend_from_slice(&[0; 8]);
            m.onion_deposit_start(up, &d);
            assert!(!lock(&m.shared.onion).hops.contains_key(&up), "declined");
        }
        assert_eq!(m.held_messages(), 0);
        // A stranger holding M's deposit key (as a contact's circuit
        // would) still gets through.
        let up = hop_from_stranger(1);
        let key = *lock(&m.shared.deposit_key);
        let tag = lock(&m.shared.onion).hops[&up]
            .keys
            .deposit_tag(&key, contact.as_bytes());
        let mut d = head(&contact);
        d.extend_from_slice(&tag);
        d.extend_from_slice(&[0; 8]);
        m.onion_deposit_start(up, &d);
        assert_eq!(m.held_messages(), 1);
        // A stranger's hops count against its network's share, however
        // many identities it uses.
        {
            let mut st = lock(&m.shared.onion);
            for i in 0..MAX_STRANGER_HOPS_PER_NETWORK {
                let (_, e_pub) = CreateState::new(m.identity().fingerprint());
                let (keys, _, _) = onion::respond(m.identity_ref(), &e_pub).unwrap();
                let link = (threnody_core::Identity::generate().public(), i as u64);
                st.hops
                    .insert(link, RelayHop::new(keys, false, false, here));
            }
        }
        let (_, e_pub) = CreateState::new(m.identity().fingerprint());
        m.on_onion_from(aid, &create(5000, e_pub), false);
        assert!(!lock(&m.shared.onion).hops.contains_key(&(aid, 5000)));
    }

    #[tokio::test]
    async fn meeting_extends_are_limited_per_carrier_and_cookie() {
        let dir = tempfile::tempdir().unwrap();
        let r = test_node(&dir, "r");
        r.set_volunteer(Some(vec!["127.0.0.1:7450".into()]))
            .unwrap();
        let (cookie, other) = ([1u8; 16], [2u8; 16]);
        // The devices' links (kept open: CREATEs go down them).
        let mut links = Vec::new();
        for c in [cookie, other] {
            let device = threnody_core::Identity::generate().public();
            links.push(r.fake_anon_link(device, "192.0.2.1:1".parse().unwrap()));
            r.test_listener(c, device, [9; 16]);
        }
        let meet = |c: [u8; 16]| {
            let to = threnody_core::Identity::generate().public().fingerprint();
            ExtendReq {
                to,
                e_pub: CreateState::new(to).1,
                addr: None,
                token: None,
                meet: Some(c),
            }
            .encode()
            .unwrap()
        };
        // Unpaid hops from one network, each extending once.
        let hop_from = |n: u8, circ| {
            let from = threnody_core::Identity::generate().public();
            let up = fake_hop(&r, from, circ, false, false);
            lock(&r.shared.onion).hops.get_mut(&up).unwrap().net = Some([n; 16]);
            up
        };
        let extending = || lock(&r.shared.onion).extending.len();
        for circ in 0..u64::from(MAX_MEETS_PER_MINUTE) {
            r.onion_extend(hop_from(1, circ), &meet(cookie));
        }
        assert_eq!(extending(), MAX_MEETS_PER_MINUTE as usize);
        r.onion_extend(hop_from(1, 100), &meet(cookie));
        assert_eq!(extending(), MAX_MEETS_PER_MINUTE as usize, "past the limit");
        // Other cookies, and other networks, have their own.
        r.onion_extend(hop_from(1, 101), &meet(other));
        r.onion_extend(hop_from(2, 102), &meet(cookie));
        assert_eq!(extending(), MAX_MEETS_PER_MINUTE as usize + 2);
    }

    #[tokio::test(start_paused = true)]
    async fn finders_at_our_meeting_point_are_not_crowded_out() {
        let dir = tempfile::tempdir().unwrap();
        let device = test_node(&dir, "d");
        let relay = threnody_core::Identity::generate().public();
        let mut rx = device.fake_anon_link(relay, "192.0.2.1:1".parse().unwrap());
        // (After the node's meeting loop has looked, and found it wants
        // no meeting point of its own.)
        tokio::time::sleep(Duration::from_secs(1)).await;
        device.test_own_meeting(relay);
        let create_at = |circ| {
            let (_, e_pub) = CreateState::new(device.identity().fingerprint());
            device.on_onion_from(relay, &create(circ, e_pub), true);
        };
        let destroyed = |rx: &mut budget::Receiver<AppMessage>| {
            let mut out = Vec::new();
            while let Some(m) = rx.try_recv() {
                if let AppMessage::Onion(b) = m
                    && let Ok(OnionMsg::Destroy { circ }) = OnionMsg::decode(&b)
                {
                    out.push(circ);
                }
            }
            out
        };
        // Someone holding our cookie fills the link's circuit slots; one
        // real finder has begun its session.
        for circ in 0..MAX_CIRCUITS_PER_PEER as u64 {
            create_at(circ);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        device.onion_endpoint((relay, 0));
        assert_eq!(device.onion_hops(), MAX_CIRCUITS_PER_PEER);
        destroyed(&mut rx);
        // The next finder still gets in: the oldest idle hop makes room,
        // never one that carries a session.
        create_at(1000);
        assert_eq!(device.onion_hops(), MAX_CIRCUITS_PER_PEER);
        assert_eq!(destroyed(&mut rx), vec![1]);
        assert!(lock(&device.shared.onion).hops.contains_key(&(relay, 0)));
        assert!(lock(&device.shared.onion).hops.contains_key(&(relay, 1000)));
        // And idle hops there go once no finder could still use them,
        // long before other strangers' hops would (the one that began has
        // given up on its handshake by then too).
        tokio::time::sleep(crate::meeting::MEET_FOR + Duration::from_secs(1)).await;
        assert_eq!(device.onion_hops(), 0);
        // Elsewhere, a full link still refuses.
        let other = threnody_core::Identity::generate().public();
        let _rx = device.fake_anon_link(other, "198.51.100.1:1".parse().unwrap());
        for circ in 0..=MAX_CIRCUITS_PER_PEER as u64 {
            let (_, e_pub) = CreateState::new(device.identity().fingerprint());
            device.on_onion_from(other, &create(circ, e_pub), true);
        }
        assert_eq!(device.onion_hops(), MAX_CIRCUITS_PER_PEER);
        assert!(!lock(&device.shared.onion).hops.contains_key(&(other, 64)));
    }

    #[test]
    fn onion_messages_round_trip() {
        for m in [
            OnionMsg::Create {
                circ: 1,
                e_pub: vec![1; 8],
                token: None,
            },
            OnionMsg::Create {
                circ: 9,
                e_pub: vec![1; 8],
                token: Some(vec![2; 300]),
            },
            OnionMsg::Created {
                circ: 2,
                id: [3; 32],
                ct: vec![4; 8],
                sig: [5; 64],
            },
            OnionMsg::Cell {
                circ: 6,
                cell: vec![7; 16],
            },
            OnionMsg::Destroy { circ: 8 },
        ] {
            assert_eq!(OnionMsg::decode(&m.encode().unwrap()).unwrap(), m);
        }
    }
}
