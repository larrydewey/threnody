//! A running Threnody node: listens, dials, runs one task per session,
//! enforces the trust policy and keeps the contact book current.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::Context;
use threnody_core::account::{AccountBook, AccountChain, AccountId};
use threnody_core::crypto::aead::Suite;
use threnody_core::discovery::DISCOVERY_CONTEXT;
use threnody_core::message::{
    FEATURE_ACKS, FEATURE_OBSERVED, FEATURE_PATHS, FEATURE_PUSH, FEATURE_TIMED_PROBES, FEATURES,
    MAX_ACK_IDS, PAD_CIRCUIT, PAD_LINK,
};
use threnody_core::prekey::{BundleBook, PrekeyBundle, PrekeyStore};
use threnody_core::store::{Contacts, Home};
use threnody_core::tunnel::{PSK_CONTEXT, WgKeys, overlay_addr};
use threnody_core::{AppMessage, Fingerprint, Identity, PublicIdentity, SecureChannel, now_ms};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::account::LinkState;
use crate::delivery::{Delivery, Tag, needs, trackable};
use crate::error::{NetError, Result};
use crate::frame::{MAX_FRAME, read_body_metered, read_len, write_frame};
use crate::gate::{Pass, Source};
use crate::handshake;
use crate::history::Recorded;
use crate::mailbox::MailboxStore;
use crate::onion::OnionState;
use crate::relay::RelayState;

/// Who may hold a session with us (checked right after authentication).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcceptPolicy {
    /// Trust on first use: any authenticated identity (spec §5.2 discovery).
    Anyone,
    /// Only identities already in the contact book.
    ContactsOnly,
    /// Only mutually approved contacts.
    ApprovedOnly,
}

pub struct NodeConfig {
    pub home: Home,
    pub identity: Identity,
    pub policy: AcceptPolicy,
    /// When set, each session sends exactly one padded frame per interval,
    /// using cover messages when idle (spec §9, layer 1). Can be changed
    /// later with [`Node::set_constant_rate`]; running sessions follow.
    pub constant_rate: Option<Duration>,
    /// When set, offer WireGuard tunnels on this UDP port to mutually
    /// approved peers (spec §8).
    pub tunnel_port: Option<u16>,
}

/// A 32-byte secret that never prints.
#[derive(Clone)]
pub struct Secret(pub Zeroizing<[u8; 32]>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// Hands WireGuard packets that came over sessions, with their sender, to
/// the userspace device.
pub(crate) type TunnelInbound = mpsc::Sender<(PublicIdentity, Vec<u8>)>;

/// Whether a tunnel endpoint says where to send: one learned only over a
/// link with no IP address (Bluetooth) doesn't, and WireGuard then waits
/// for the peer's own packets to show it.
pub fn has_endpoint(endpoint: &SocketAddr) -> bool {
    !endpoint.ip().is_unspecified()
}

/// A peer's WireGuard tunnel info.
#[derive(Clone)]
pub struct TunnelPeer {
    pub wg_public: [u8; 32],
    /// The endpoint the node last gave: from the peer's offer, or saved
    /// by an earlier run (Appendix D, *Persistence*).
    pub endpoint: SocketAddr,
    pub overlay: Ipv6Addr,
    pub psk: Secret,
    /// When `psk` was exported from a session (ms); restored peers keep theirs.
    pub made_ms: u64,
    /// Where packets authenticated by this peer's key last came from over
    /// UDP (userspace device only), when that differs from `endpoint`.
    pub seen: Option<SocketAddr>,
}

/// What became of a tunnel offer (see `Shared::add_tunnel_peer`).
enum Offered {
    /// Tunnels are off.
    Off,
    /// Its key is ours or another peer's.
    Refused,
    /// The same key, PSK and endpoint as we hold: nothing to do.
    Same,
    Changed(TunnelPeer),
}

/// How something went when no circuit could hide it (see
/// [`Event::Fallback`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackPath {
    /// A session dialed straight to the peer: it sees our address, and
    /// anyone watching our network sees that we talk.
    Direct,
    /// A session through a relay circuit (Appendix G): the relays know
    /// both ends.
    Relayed,
    /// A sealed message for the peer, left with `mailbox` directly: the
    /// mailbox learns that we write to the peer.
    Deposit { mailbox: PublicIdentity },
}

impl FallbackPath {
    /// A short notice for the chat with the peer.
    pub fn notice(&self) -> &'static str {
        match self {
            Self::Direct => "Sent directly: no relay circuit was available",
            Self::Relayed => {
                "Sent through a relay that can see both of you: no onion circuit was available"
            }
            Self::Deposit { .. } => {
                "Left with a mailbox directly: no relay circuit reached it, so it knows who sent it"
            }
        }
    }
}

/// Something the user interface should know about.
#[derive(Debug)]
pub enum Event {
    Connected {
        peer: PublicIdentity,
        addr: SocketAddr,
        suite: Suite,
        new_contact: bool,
        /// Set when the session runs over a relay circuit through this peer.
        via: Option<PublicIdentity>,
    },
    Message {
        peer: PublicIdentity,
        msg: AppMessage,
    },
    /// The peer's approval of us changed (spec §5.2).
    ApprovalChanged {
        peer: PublicIdentity,
        remote_approved: bool,
        mutual: bool,
    },
    Disconnected {
        peer: PublicIdentity,
        reason: String,
    },
    Rejected {
        addr: SocketAddr,
        reason: String,
    },
    /// A mutually approved peer offered a WireGuard tunnel. `psk` is from
    /// this session, or from the last one when a repeated offer only moves
    /// the endpoint; reapply it whenever this event repeats.
    TunnelUp {
        peer: PublicIdentity,
        wg_public: [u8; 32],
        endpoint: SocketAddr,
        overlay: Ipv6Addr,
        psk: Secret,
    },
    /// An approved peer's beacon was seen on the local network.
    Discovered {
        peer: PublicIdentity,
        addr: SocketAddr,
        connected: bool,
    },
    /// A peer account was learned or changed (devices added / removed).
    AccountChanged {
        account: AccountId,
        added: Vec<PublicIdentity>,
        removed: Vec<PublicIdentity>,
    },
    /// A device presented a chain that forks one we hold: possible compromise.
    AccountFork {
        device: PublicIdentity,
        account: AccountId,
    },
    /// We linked a new device into our account.
    DeviceLinked {
        device: PublicIdentity,
    },
    /// A link request failed (bad code, expired, revoked device).
    LinkRejected {
        device: PublicIdentity,
    },
    /// A list changed (here, on our other device, or by someone it's
    /// shared with), or arrived.
    ListChanged {
        id: [u8; 16],
    },
    /// One of our own devices changed the folders, pinned or archived
    /// chats.
    FoldersChanged {
        from: PublicIdentity,
    },
    /// One of our own devices sent us contact changes.
    ContactsSynced {
        from: PublicIdentity,
    },
    /// Our own device `from` sent history entries; `added` were new here.
    HistorySynced {
        from: PublicIdentity,
        added: usize,
    },
    /// Our own device `from` updated ticks or a file in existing history
    /// entries: reload.
    DeviceSync {
        from: PublicIdentity,
    },
    /// The download of the file `peer` offered as message `id` in `conv`
    /// changed (Appendix U).
    Transfer {
        conv: threnody_core::history::ConversationId,
        peer: PublicIdentity,
        id: u64,
        state: crate::transfer::TransferState,
    },
    /// `peer` (or one of our devices) pinned (or unpinned) message `id`.
    Pinned {
        peer: PublicIdentity,
        id: u64,
        pin: bool,
    },
    /// `peer` (or one of our devices) changed reactions on message `id`.
    Reacted {
        peer: PublicIdentity,
        id: u64,
    },
    /// `peer` says it displayed our outgoing messages, so their ticks can
    /// show "seen".
    Read {
        peer: PublicIdentity,
    },
    /// `peer` changed what it shares of its profile (see `Contact::profile`).
    ProfileChanged {
        peer: PublicIdentity,
    },
    /// `peer` (a persona, to us) revealed its main identity, proven by a
    /// signature from it; `invite` reaches it. Nothing is added: the user
    /// decides.
    IdentityRevealed {
        peer: PublicIdentity,
        identity: PublicIdentity,
        invite: Option<String>,
    },
    /// This device was removed from its account.
    ThisDeviceRemoved,
    /// Scheduled messages of a chat changed (added, edited, sent, failed
    /// or dropped): `peer` is the device an item was scheduled to, or
    /// `group` its group. Never carries text.
    ScheduledChanged {
        peer: Option<PublicIdentity>,
        group: Option<[u8; 16]>,
    },
    /// A scheduled message couldn't be sent; it stays listed until the
    /// user acts.
    ScheduledFailed {
        peer: Option<PublicIdentity>,
        group: Option<[u8; 16]>,
        id: u64,
        reason: crate::schedule::Failure,
    },
    /// A nearby approved peer created a Wi-Fi Direct group for us: join
    /// it, then connect to `offer.addr` pinning `peer`.
    WifiDirectOffer {
        peer: PublicIdentity,
        offer: crate::direct::DirectOffer,
    },
    /// A nearby approved peer asks us to create a Wi-Fi Direct group and
    /// offer it ([`Node::offer_wifi_direct`]).
    WifiDirectRequested {
        peer: PublicIdentity,
    },
    /// `peer` is calling us (see `call`): answer with
    /// [`Node::answer_call`], or decline with [`Node::hangup_call`].
    CallIncoming {
        peer: PublicIdentity,
        call: u64,
        video: bool,
    },
    /// Our call to `peer` is ringing there.
    CallRinging {
        peer: PublicIdentity,
        call: u64,
    },
    /// The call was answered: media flows ([`Node::call_media`]).
    CallStarted {
        peer: PublicIdentity,
        call: u64,
        peer_video: bool,
    },
    /// Signalling for the media layer from `peer` (see
    /// [`Node::send_call_signal`]).
    CallSignal {
        peer: PublicIdentity,
        call: u64,
        data: Vec<u8>,
    },
    /// `peer` turned its video on or off.
    CallVideo {
        peer: PublicIdentity,
        call: u64,
        video: bool,
    },
    /// `peer` sent an emoji to float over the call's video.
    CallReaction {
        peer: PublicIdentity,
        call: u64,
        emoji: String,
    },
    /// The call is over; `by_us` when this side ended it (including
    /// timeouts here).
    CallEnded {
        peer: PublicIdentity,
        call: u64,
        reason: threnody_core::call::HangupReason,
        by_us: bool,
    },
    /// `from` started group call `call` in `group`, or is in it: it rings
    /// here (join with [`Node::join_group_call`]).
    GroupCallRinging {
        group: [u8; 16],
        call: u64,
        from: PublicIdentity,
    },
    /// `device` joined or left group call `call`.
    GroupCallMember {
        group: [u8; 16],
        call: u64,
        device: PublicIdentity,
        joined: bool,
    },
    /// `device` turned its video on or off in group call `call`.
    GroupCallVideo {
        group: [u8; 16],
        call: u64,
        device: PublicIdentity,
        video: bool,
    },
    /// Signalling for the media layer on our leg with `from` in group call
    /// `call` (sent with [`Node::send_leg_signal`], or arriving in a group
    /// message).
    GroupLegSignal {
        call: u64,
        from: PublicIdentity,
        data: Vec<u8>,
    },
    /// Our sessions with group call `call`'s participants changed: the
    /// group layer tells them ([`Node::group_call_links`]).
    GroupCallLinks {
        call: u64,
    },
    /// We left group call `call`, or it stopped ringing here.
    GroupCallEnded {
        group: [u8; 16],
        call: u64,
    },
    /// A peer changed the conversation's disappearing-message timer.
    TimerChanged {
        peer: PublicIdentity,
        secs: Option<u32>,
    },
    Typing {
        peer: PublicIdentity,
        active: bool,
    },
    /// A sealed message from `from`, delivered by mailbox `via` (Appendix H).
    OfflineMessage {
        from: PublicIdentity,
        via: PublicIdentity,
        msg: AppMessage,
    },
    /// `peer` edited a message (its own; or, from our own device, ours).
    MessageEdited {
        peer: PublicIdentity,
        id: u64,
    },
    /// `peer` deleted messages: ours on its behalf (its own other device),
    /// or its own for everyone. `count` entries went from our history.
    MessagesDeleted {
        peer: PublicIdentity,
        count: usize,
    },
    /// A message from someone we haven't accepted yet (see
    /// `Node::accept_contact`). It is in history, but shouldn't be shown
    /// with the user's conversations or notified as one.
    MessageRequest {
        peer: PublicIdentity,
        msg: AppMessage,
    },
    /// `peer` acknowledged an outgoing message: the history entry
    /// `local_id` (in `group`, else the 1:1 conversation) changed.
    ///
    /// With `relay_for`, it was a group message we forwarded for that
    /// member (`local_id` is its reference): nothing of ours changed, but
    /// the group layer owes it a receipt.
    Delivered {
        peer: PublicIdentity,
        local_id: u64,
        group: Option<[u8; 16]>,
        relay_for: Option<PublicIdentity>,
    },
    /// What was done with our ring for `to`, a device of someone we are
    /// calling (Appendix R, *Rings*): by mailbox `via`, or by us, holding
    /// its endpoint (`None`). [`crate::grant::RingStatus::Rang`] means its
    /// phone is being woken.
    Ring {
        to: PublicIdentity,
        via: Option<PublicIdentity>,
        status: crate::grant::RingStatus,
    },
    /// A mailbox reported what it did with our deposit for `to`.
    DepositReceipt {
        mailbox: PublicIdentity,
        to: PublicIdentity,
        status: crate::mailbox::DepositStatus,
        /// Left over an onion circuit, so the mailbox didn't learn who
        /// sent it.
        anonymous: bool,
    },
    /// Onion routing is on, but no onion or volunteer circuit could be
    /// used, so we reached `peer` (or left a message for it) in the open
    /// instead (Appendix I, *Fallback*). Apps show a quiet notice in the
    /// chat with `peer`.
    Fallback {
        peer: PublicIdentity,
        path: FallbackPath,
    },
    /// An automatic dial (e.g. after discovery) failed.
    DialFailed {
        peer: PublicIdentity,
        addr: SocketAddr,
        reason: String,
    },
    /// Our addresses for contacts across the internet changed (Appendix N).
    Addresses {
        candidates: Vec<SocketAddr>,
        symmetric: bool,
    },
    /// Hole punching toward `peer` started at `targets`; `dialing` when
    /// this side dials.
    Punching {
        peer: PublicIdentity,
        targets: Vec<SocketAddr>,
        dialing: bool,
    },
    /// What internet rendezvous is doing (records published and found),
    /// for diagnostic logs.
    ReachNote {
        note: String,
    },
    /// A holder of our push endpoint answered about it (Appendix R, *The
    /// holder's answer*): it took it (`taken`), so it can wake us, or
    /// refused it, so it can't. See [`Node::push_answers`].
    PushAnswer {
        peer: PublicIdentity,
        taken: bool,
    },
    /// Progress with relay directories or volunteering (Appendix P).
    VolunteerNote {
        note: String,
    },
    /// A peer offers us a credential (Appendix O): accept or decline it.
    CredentialOffered {
        offer: crate::cred::CredentialOffer,
    },
    /// A credential we accepted arrived and is kept.
    CredentialReceived {
        peer: PublicIdentity,
        schema: String,
    },
    /// A peer asks us to prove attributes: present or decline.
    CredentialAsked {
        ask: crate::cred::CredentialAsk,
    },
    /// A peer proved attributes we asked for.
    CredentialPresented {
        peer: PublicIdentity,
        id: u64,
        verified: threnody_core::credential::Verified,
    },
    /// A credential exchange failed or was declined.
    CredentialFailed {
        peer: PublicIdentity,
        id: u64,
        reason: String,
    },
    /// Hole punching toward `peer` found no path; relays and mailboxes
    /// still work.
    PunchFailed {
        peer: PublicIdentity,
    },
    /// Mutual approval ended: remove the peer from the tunnel.
    TunnelDown {
        peer: PublicIdentity,
        wg_public: Option<[u8; 32]>,
    },
}

/// Read-only description of a live session.
#[derive(Clone, Debug)]
pub struct SessionInfo {
    pub peer: PublicIdentity,
    pub addr: SocketAddr,
    pub suite: Suite,
    pub transport: &'static str,
    pub since_ms: u64,
    pub outbound: bool,
    /// For relayed sessions, the neighbour the circuit runs through.
    pub via: Option<PublicIdentity>,
    /// The handshake transcript hash (public; binds link proofs).
    pub session_id: [u8; 32],
    /// Human-readable remote end (IP:port, Bluetooth address, …).
    pub remote: String,
}

/// How a session reaches its peer.
pub(crate) enum Route {
    /// A direct link; `Some(addr)` when we dialed a reusable address.
    Direct(Option<String>),
    /// A relay circuit (Appendix G) through this neighbour.
    Relay(PublicIdentity),
    /// An onion circuit (Appendix I) whose first hop is this neighbour.
    Onion(PublicIdentity),
    /// A direct QUIC connection (Appendix N).
    Quic(quinn::Connection),
    /// A QUIC connection from our standby endpoint (see `recover`): what
    /// the peer sees there is the standby network's address, not ours.
    QuicStandby(quinn::Connection),
    /// A direct link over another transport, e.g. Bluetooth LE.
    Link {
        transport: &'static str,
        remote: String,
    },
}

impl Route {
    /// `(dialed address, first hop, transport label, remote description)`.
    fn into_parts(
        self,
        addr: SocketAddr,
    ) -> (Option<String>, Option<PublicIdentity>, &'static str, String) {
        match self {
            Self::Direct(dialed) => (dialed, None, "tcp", addr.to_string()),
            Self::Relay(v) => (None, Some(v), "relay", addr.to_string()),
            Self::Onion(v) => (None, Some(v), "onion", addr.to_string()),
            // Punched paths are ephemeral: nothing to remember for redialing.
            Self::Quic(_) | Self::QuicStandby(_) => (None, None, "quic", addr.to_string()),
            Self::Link { transport, remote } => (None, None, transport, remote),
        }
    }
}

/// How long a replaced session lingers (see `spawn_session`).
const REPLACED_GRACE: Duration = Duration::from_secs(2);

/// Messages a session may have waiting to go out, queued and pending
/// together. Past it, a contact's session ends (what it was owed is kept
/// and resent with the next one), so a contact that stops reading, or
/// asks for answers faster than the link's ticks carry them, can't grow
/// our memory without end. Our own devices (history sync) are exempt.
pub const MAX_BACKLOG: usize = 4096;

struct SessionHandle {
    id: u64,
    tx: mpsc::UnboundedSender<AppMessage>,
    /// Messages in `tx` the session hasn't taken yet.
    queued: Arc<AtomicUsize>,
    info: SessionInfo,
    /// The QUIC connection under a QUIC session, for call media datagrams.
    datagrams: Option<quinn::Connection>,
    /// When a frame last came in (ms), to tell a live session from one a
    /// network change may have left dead (see [`Node::first_hop_peers`]).
    heard_ms: Arc<AtomicU64>,
}

pub(crate) struct Shared {
    pub(crate) identity: Identity,
    pub(crate) home: Home,
    pub(crate) contacts: Mutex<Contacts>,
    sessions: Mutex<HashMap<PublicIdentity, SessionHandle>>,
    events: mpsc::UnboundedSender<Event>,
    policy: Mutex<AcceptPolicy>,
    /// The cover-traffic interval; sessions watch it (see `run_session`).
    pub(crate) constant_rate: tokio::sync::watch::Sender<Option<Duration>>,
    /// Dial contacts through onion circuits first when possible.
    pub(crate) prefer_onion: std::sync::atomic::AtomicBool,
    /// An anonymous identity (`threnody_core::persona`): no device linking
    /// or renaming, nothing that could tie it to another identity.
    pub(crate) persona: bool,
    /// Our profile attributes; each contact sees those shared with it.
    pub(crate) profile: Mutex<threnody_core::persona::Profile>,
    /// Strip identifying metadata from images we send.
    pub(crate) strip_metadata: std::sync::atomic::AtomicBool,
    /// See [`Node::keep_sent_secrets`].
    pub(crate) keep_sent_secrets: std::sync::atomic::AtomicBool,
    /// Under cover traffic, what we write waits for the next tick, so
    /// sending looks like idling (on by default).
    pub(crate) pace_messages: std::sync::atomic::AtomicBool,
    /// Disappearing timer (s) for conversations without one; 0 = off.
    pub(crate) default_timer: std::sync::atomic::AtomicU32,
    /// The pace at which message requests are stored.
    pub(crate) request_pace: Mutex<crate::history::RequestPace>,
    /// Message requests from mailboxes waiting to be tried again.
    pub(crate) deferred_requests: AtomicUsize,
    /// The frame budget strangers' sessions share (see `pace`).
    pub(crate) stranger_frames: Mutex<crate::pace::Bucket>,
    /// Admission frames already used, and when (see `first_admission`).
    pub(crate) admissions_seen: Mutex<HashMap<Vec<u8>, std::time::Instant>>,
    /// Our tunnel port and WireGuard public key, while tunnels are on.
    pub(crate) tunnel: Mutex<Option<(u16, [u8; 32])>>,
    /// WireGuard peers offered us, for config and live apply.
    pub(crate) tunnel_peers: Mutex<HashMap<PublicIdentity, TunnelPeer>>,
    /// Held around turning tunnels off and each read or write of the
    /// saved peers, so a save can't bring the file back once tunnels are
    /// off (see `tunnels`).
    pub(crate) tunnel_io: Mutex<()>,
    /// When endpoints the userspace device saw were last saved (ms).
    #[cfg(feature = "boringtun")]
    pub(crate) tunnel_seen_saved_ms: AtomicU64,
    /// When each peer's last Wi-Fi Direct request and offer were taken
    /// (see `direct`), to take at most one of each per interval.
    pub(crate) direct_taken: Mutex<HashMap<(PublicIdentity, bool), std::time::Instant>>,
    /// Where WireGuard packets that arrive over sessions go: the userspace
    /// device (`wg_userspace`), when one runs.
    tunnel_inbound: Mutex<Option<TunnelInbound>>,
    pub(crate) relay: Mutex<RelayState>,
    pub(crate) prekeys: Mutex<PrekeyStore>,
    pub(crate) bundles: Mutex<BundleBook>,
    pub(crate) mailbox: Mutex<MailboxStore>,
    /// Our sealed messages waiting to hear whether a mailbox took them.
    pub(crate) placements: Mutex<crate::mailbox::Placements>,
    pub(crate) onion: Mutex<OnionState>,
    pub(crate) account: Mutex<AccountChain>,
    pub(crate) accounts: Mutex<AccountBook>,
    pub(crate) linking: Mutex<LinkState>,
    /// Shared prekey bundles of our own other devices, to forward.
    pub(crate) siblings: Mutex<HashMap<[u8; 32], PrekeyBundle>>,
    /// Our mailbox's deposit key, the same for every mutually approved
    /// contact, and replaced when one stops being one (see `mailbox`).
    pub(crate) deposit_key: Mutex<[u8; 32]>,
    /// The deposit keys our mutually approved contacts gave us. In memory:
    /// each session hands it over again.
    pub(crate) deposit_keys: Mutex<HashMap<PublicIdentity, [u8; 32]>>,
    /// Meeting points: ours, and those we listen for as a relay.
    pub(crate) meeting: crate::meeting::MeetingState,
    /// Grant keys we gave as a mailbox, the hints we send and hold, and
    /// rings waiting for answers (see `grant`).
    pub(crate) grants: Mutex<crate::grant::GrantState>,
    pub(crate) ble: Mutex<crate::discovery::BleState>,
    shutdown: tokio::sync::watch::Sender<bool>,
    next_id: AtomicU64,
    /// Acknowledgement bookkeeping for user content (see `delivery`).
    pub(crate) delivery: Mutex<Delivery>,
    /// What each peer's latest `Hello` said it supports.
    pub(crate) peer_features: Mutex<HashMap<PublicIdentity, u64>>,
    /// When (wall-clock ms) a session on a link last handed each peer our
    /// prekeys (circuit sessions then leave them out, see `run_session`).
    /// Kept across restarts.
    pub(crate) prekeys_given: Mutex<HashMap<PublicIdentity, u64>>,
    /// Tests only: loopback counts as local for admission.
    pub(crate) loopback_local: std::sync::atomic::AtomicBool,
    /// Delivery and read receipts waiting for their devices, and the
    /// read-receipt switch (see `receipts`).
    pub(crate) receipts: Mutex<crate::receipts::Outbox>,
    /// How long a receipt waits before it is sealed: a random time in
    /// this window (ms); tests shorten it.
    pub(crate) receipt_delay: Mutex<(u64, u64)>,
    /// Feature bits this node puts in its contact sessions' `Hello`
    /// (`FEATURES` less any withheld with [`Node::withhold_features`]).
    pub(crate) features: AtomicU64,
    /// Files offered and pulled in pieces (see `transfer`).
    pub(crate) transfers: Mutex<crate::transfer::Transfers>,
    /// Files over this many bytes are offered rather than sent inline.
    pub(crate) large_threshold: AtomicU64,
    /// How far each of our other devices has our history (see `sync`).
    pub(crate) sync: Mutex<crate::sync::SyncState>,
    /// How far each of our other devices has our ticks (see `sync`).
    pub(crate) ticks_sync: Mutex<crate::sync::SyncState>,
    /// How far each of our other devices has the records of files
    /// contacts sent us (see `sync`).
    pub(crate) files_sync: Mutex<crate::sync::SyncState>,
    /// Fetching file contents from our other devices, and serving ours
    /// (see `filesync`).
    pub(crate) file_sync: Mutex<crate::filesync::FileSync>,
    /// Whether new photos from our other devices come over by themselves.
    pub(crate) auto_fetch: std::sync::atomic::AtomicBool,
    /// Live ticks waiting a moment to go to our other devices together.
    pub(crate) tick_outbox:
        Mutex<HashMap<threnody_core::history::ConversationId, std::collections::BTreeSet<u64>>>,
    /// Ticks from our other devices for entries not here yet.
    pub(crate) orphan_ticks: Mutex<crate::sync::OrphanTicks>,
    /// Folders, pinned and archived chats (see `folders`).
    pub(crate) folders: Mutex<threnody_core::folders::Folders>,
    /// Lists (see `lists`).
    pub(crate) lists: Mutex<crate::lists::Lists>,
    /// Scheduled messages (see `schedule`).
    pub(crate) schedule: crate::schedule::ScheduleState,
    /// The QUIC endpoint, once listening (see `quic`).
    pub(crate) quic: Mutex<Option<Arc<crate::quic::Quic>>>,
    /// Reaching contacts across the internet (see `reach`).
    pub(crate) reach: crate::reach::ReachState,
    /// Repairing lost sessions fast (see `recover`).
    pub(crate) recover: crate::recover::RecoverState,
    /// Anonymous links (see `anon`).
    pub(crate) anon: Mutex<crate::anon::AnonState>,
    /// Inbound TCP connections still in their handshake (see `gate`).
    pub(crate) inbound: crate::gate::Gate,
    /// The same for radio links, apart so internet load can't fill it.
    pub(crate) link_inbound: crate::gate::Gate,
    /// The same for QUIC (see `quic`).
    pub(crate) quic_inbound: crate::gate::Gate,
    /// Sessions with strangers, which unlike handshakes last (see
    /// [`MAX_STRANGERS`]).
    pub(crate) strangers: crate::gate::Gate,
    /// How long a stranger's session lasts without application traffic
    /// (see [`STRANGER_IDLE`]); tests shorten it.
    stranger_idle: Mutex<Duration>,
    /// Places past [`MAX_STRANGERS`] for a new device of ours linking
    /// while a link code is out (see [`MAX_LINKING`]), and how long one
    /// may stay a stranger's; tests shorten that.
    pub(crate) linkers: crate::gate::Gate,
    link_grace: Mutex<Duration>,
    /// Peers whose waiting messages we try to deliver again (see
    /// `retry_held`), and the first wait between tries.
    retrying: Mutex<HashSet<PublicIdentity>>,
    retry_after: Mutex<Duration>,
    /// Texts held for a recipient when no mailbox was asked for them, by
    /// recipient and local id: the next mailbox to come up gets a sealed
    /// copy (`deposit_waiting`). Only for this run.
    pub(crate) want_mailbox: Mutex<HashSet<(PublicIdentity, u64)>>,
    /// Directories, volunteering and relay tokens (see `volunteer`).
    pub(crate) volunteer: crate::volunteer::VolunteerState,
    /// Credentials held and exchanges in progress (see `cred`).
    pub(crate) creds: Mutex<crate::cred::CredState>,
    /// The current voice or video call (see `call`).
    pub(crate) calls: Mutex<crate::call::CallState>,
    pub(crate) group_calls: Mutex<crate::groupcall::GroupCallState>,
    /// Wake-up endpoints, ours and contacts' (see `push`).
    pub(crate) push: Mutex<crate::push::PushState>,
    /// Bytes of frames from untrusted peers read but not yet handled,
    /// across every session (see `read_inbound`).
    untrusted_held: AtomicUsize,
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic while holding a lock leaves plain data behind; keep going.
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Shared {
    fn emit(&self, e: Event) {
        let _ = self.events.send(e);
    }

    pub(crate) fn mutual(&self, peer: &PublicIdentity) -> bool {
        lock(&self.contacts)
            .get(peer)
            .is_some_and(|c| c.mutually_approved())
    }

    pub(crate) fn tunnel_down(&self, peer: &PublicIdentity) {
        if lock(&self.tunnel).is_some() {
            let removed = lock(&self.tunnel_peers).remove(peer);
            if removed.is_some() {
                self.save_tunnels();
            }
            self.emit(Event::TunnelDown {
                peer: *peer,
                wg_public: removed.map(|tp| tp.wg_public),
            });
        }
    }

    /// Where `peer`'s tunnel endpoint is, offered `port` on a session from
    /// `addr`. A link with no IP address (Bluetooth) has an unspecified
    /// one: the endpoint an earlier session gave stays, else it is left
    /// unspecified (see [`has_endpoint`]) until the peer's packets show it.
    fn tunnel_endpoint(&self, peer: &PublicIdentity, addr: SocketAddr, port: u16) -> SocketAddr {
        let ip = if addr.ip().is_unspecified() {
            lock(&self.tunnel_peers)
                .get(peer)
                .map_or(addr.ip(), |tp| tp.endpoint.ip())
        } else {
            addr.ip()
        };
        SocketAddr::new(ip, port)
    }

    /// Records `peer`'s tunnel, unless its WireGuard key is ours or
    /// already another peer's. WireGuard knows peers by key, so a contact
    /// offering someone else's key would take over that peer's entry (and,
    /// once revoked, remove it). The first to hold a key keeps it.
    ///
    /// An offer repeated within a session (after the peer's network or
    /// port changed) keeps the PSK's age; one identical to what we hold
    /// changes nothing.
    fn add_tunnel_peer(
        &self,
        peer: PublicIdentity,
        wg_public: [u8; 32],
        endpoint: SocketAddr,
        psk: Secret,
    ) -> Offered {
        let mut peers = lock(&self.tunnel_peers);
        // Checked under `tunnel_peers`, which turning tunnels off clears
        // after `tunnel`: an offer racing with that can't leave a peer.
        let Some((_, ours)) = *lock(&self.tunnel) else {
            return Offered::Off;
        };
        if ours == wg_public {
            return Offered::Refused;
        }
        if peers
            .iter()
            .any(|(id, p)| *id != peer && p.wg_public == wg_public)
        {
            return Offered::Refused;
        }
        let old = peers
            .get(&peer)
            .filter(|o| o.wg_public == wg_public && *o.psk.0 == *psk.0);
        if old.is_some_and(|o| o.endpoint == endpoint) {
            return Offered::Same;
        }
        let tp = TunnelPeer {
            wg_public,
            endpoint,
            overlay: overlay_addr(&peer),
            made_ms: old.map_or_else(now_ms, |o| o.made_ms),
            // The device starts again from the offered endpoint.
            seen: None,
            psk,
        };
        peers.insert(peer, tp.clone());
        Offered::Changed(tp)
    }

    pub(crate) fn save_state(&self, name: &str, bytes: threnody_core::Result<impl AsRef<[u8]>>) {
        let r = bytes.and_then(|b| self.home.save_state(&self.identity, name, b.as_ref()));
        if let Err(e) = r {
            eprintln!("threnody: failed to save {name}: {e}");
        }
    }

    /// Runs `f` on the waiting receipts and saves what it changed.
    pub(crate) fn receipts<R>(&self, f: impl FnOnce(&mut crate::receipts::Outbox) -> R) -> R {
        let mut o = lock(&self.receipts);
        let r = f(&mut o);
        if std::mem::take(&mut o.dirty) {
            self.save_state(crate::receipts::STATE, Ok(o.encode()));
        }
        r
    }

    /// Runs `f` on the acknowledgement state and saves what it changed.
    pub(crate) fn delivery<R>(&self, f: impl FnOnce(&mut Delivery) -> R) -> R {
        let mut d = lock(&self.delivery);
        let r = f(&mut d);
        if std::mem::take(&mut d.unacked_dirty) {
            self.save_state("unacked", Ok(d.encode_unacked()));
        }
        if std::mem::take(&mut d.delivered_dirty) {
            self.save_state("delivered-ids", Ok(d.encode_delivered()));
        }
        r
    }

    /// Records that a link session handed `peer` our prekeys now, keeping
    /// only entries still within [`PREKEYS_GIVEN_FOR_MS`].
    pub(crate) fn prekeys_given_now(&self, peer: PublicIdentity) {
        let now = now_ms();
        let mut m = lock(&self.prekeys_given);
        m.retain(|_, t| now.saturating_sub(*t) < PREKEYS_GIVEN_FOR_MS);
        m.insert(peer, now);
        self.save_state(PREKEYS_GIVEN_STATE, Ok(encode_prekeys_given(&m)));
    }

    pub(crate) fn persist_prekeys(&self, p: &PrekeyStore) {
        self.save_state("prekeys", p.encode());
    }

    pub(crate) fn persist_bundles(&self, b: &BundleBook) {
        self.save_state("bundles", b.encode());
    }

    /// Forgets `peer`'s prekey bundle, if we kept one.
    pub(crate) fn drop_bundle(&self, peer: &PublicIdentity) {
        let mut book = lock(&self.bundles);
        if book.remove(peer) {
            self.persist_bundles(&book);
        }
    }

    pub(crate) fn persist_mailbox(&self, m: &MailboxStore) {
        self.save_state("mailbox", m.encode());
    }

    pub(crate) fn save_contacts(&self, c: &Contacts) {
        if let Err(e) = self.home.save_contacts(&self.identity, c) {
            eprintln!("threnody: failed to save contacts: {e}");
        }
    }
}

#[derive(Clone)]
pub struct Node {
    pub(crate) shared: Arc<Shared>,
}

impl Node {
    pub fn new(cfg: NodeConfig) -> Result<(Self, mpsc::UnboundedReceiver<Event>)> {
        let contacts = cfg.home.load_contacts(&cfg.identity)?;
        let now = now_ms();
        let prekeys = match cfg.home.load_state(&cfg.identity, "prekeys")? {
            Some(b) => PrekeyStore::decode(&b)?,
            None => PrekeyStore::new(now),
        };
        let mut bundles = match cfg.home.load_state(&cfg.identity, "bundles")? {
            Some(b) => BundleBook::decode(&b)?,
            None => BundleBook::default(),
        };
        // Saved again with the next bundle that arrives.
        bundles.sweep(now);
        let persona = threnody_core::persona::is_persona(&cfg.home);
        let profile = cfg
            .home
            .load_state(&cfg.identity, "profile")?
            .map(|b| crate::identity::decode_profile(&b))
            .unwrap_or_default();
        let account = match cfg.home.load_state(&cfg.identity, "account")? {
            Some(b) => AccountChain::decode(&b)?,
            None => {
                // A persona's chain names nothing about the machine.
                let name = if persona {
                    "device".to_owned()
                } else {
                    device_name()
                };
                let chain = AccountChain::genesis(&cfg.identity, &name)?;
                cfg.home
                    .save_state(&cfg.identity, "account", &chain.encode()?)?;
                chain
            }
        };
        let deposit_key = match cfg
            .home
            .load_state(&cfg.identity, crate::mailbox::DEPOSIT_KEY_STATE)?
        {
            Some(b) if b.len() == 32 => <[u8; 32]>::try_from(b.as_slice())
                .unwrap_or_else(|_| threnody_core::crypto::random_bytes()),
            _ => {
                let k: [u8; 32] = threnody_core::crypto::random_bytes();
                cfg.home
                    .save_state(&cfg.identity, crate::mailbox::DEPOSIT_KEY_STATE, &k)?;
                k
            }
        };
        let siblings = match cfg.home.load_state(&cfg.identity, "siblings")? {
            Some(b) => crate::mailbox::decode_bundle_list(&b)?,
            None => HashMap::new(),
        };
        let accounts = match cfg.home.load_state(&cfg.identity, "accounts")? {
            Some(b) => AccountBook::decode(&b)?,
            None => AccountBook::default(),
        };
        let mailbox = match cfg.home.load_state(&cfg.identity, "mailbox")? {
            Some(b) => {
                let mut mb = MailboxStore::decode(&b)?;
                if mb.prune(now) {
                    cfg.home
                        .save_state(&cfg.identity, "mailbox", &mb.encode()?)?;
                }
                mb
            }
            None => MailboxStore::default(),
        };
        let prekeys_given = decode_prekeys_given(
            &cfg.home
                .load_state(&cfg.identity, PREKEYS_GIVEN_STATE)
                .ok()
                .flatten()
                .unwrap_or_default(),
        );
        let folders = cfg
            .home
            .load_state(&cfg.identity, crate::folders::STATE)
            .ok()
            .flatten()
            .and_then(|b| threnody_core::folders::Folders::decode(&b).ok())
            .unwrap_or_default();
        let lists = crate::lists::Lists::decode(
            &cfg.home
                .load_state(&cfg.identity, crate::lists::STATE)
                .ok()
                .flatten()
                .unwrap_or_default(),
        );
        // Only loaded: nothing is sent before the app applies its settings
        // (see `Node::start_scheduled_sending`).
        let schedule = crate::schedule::Schedule::decode(
            &cfg.home
                .load_state(&cfg.identity, crate::schedule::STATE)
                .ok()
                .flatten()
                .unwrap_or_default(),
        );
        let sync = crate::sync::SyncState::decode(
            &cfg.home
                .load_state(&cfg.identity, "history-sync")
                .ok()
                .flatten()
                .unwrap_or_default(),
        );
        let file_sync = crate::filesync::FileSync::decode(
            &cfg.home
                .load_state(&cfg.identity, crate::filesync::STATE)
                .ok()
                .flatten()
                .unwrap_or_default(),
        );
        let transfers = {
            let load = |name| cfg.home.load_state(&cfg.identity, name).ok().flatten();
            let (out, inc) = (
                load(threnody_core::transfer::STATE_OUT),
                load(threnody_core::transfer::STATE_IN),
            );
            crate::transfer::Transfers::decode(
                out.as_deref().map(|v| &v[..]),
                inc.as_deref().map(|v| &v[..]),
            )
        };
        let ticks_sync = crate::sync::SyncState::decode(
            &cfg.home
                .load_state(&cfg.identity, crate::sync::TICKS_STATE)
                .ok()
                .flatten()
                .unwrap_or_default(),
        );
        let files_sync = crate::sync::SyncState::decode(
            &cfg.home
                .load_state(&cfg.identity, crate::sync::FILES_STATE)
                .ok()
                .flatten()
                .unwrap_or_default(),
        );
        let delivery = {
            let load = |n| {
                cfg.home
                    .load_state(&cfg.identity, n)
                    .ok()
                    .flatten()
                    .unwrap_or_default()
            };
            Delivery::load(&load("unacked"), &load("delivered-ids"))
        };
        let receipts = cfg
            .home
            .load_state(&cfg.identity, crate::receipts::STATE)
            .ok()
            .flatten()
            .and_then(|b| crate::receipts::Outbox::load(&b))
            .unwrap_or_else(|| crate::receipts::Outbox::new(now_ms()));
        let (tx, rx) = mpsc::unbounded_channel();
        let tunnel = cfg
            .tunnel_port
            .map(|port| (port, *WgKeys::derive(&cfg.identity).public()));
        let shared = Shared {
            identity: cfg.identity,
            home: cfg.home,
            contacts: Mutex::new(contacts),
            sessions: Mutex::new(HashMap::new()),
            events: tx,
            policy: Mutex::new(cfg.policy),
            constant_rate: tokio::sync::watch::Sender::new(cfg.constant_rate),
            prefer_onion: std::sync::atomic::AtomicBool::new(true),
            persona,
            profile: Mutex::new(profile),
            strip_metadata: std::sync::atomic::AtomicBool::new(true),
            keep_sent_secrets: std::sync::atomic::AtomicBool::new(false),
            pace_messages: std::sync::atomic::AtomicBool::new(false),
            default_timer: std::sync::atomic::AtomicU32::new(0),
            request_pace: Mutex::default(),
            deferred_requests: AtomicUsize::new(0),
            admissions_seen: Mutex::default(),
            stranger_frames: Mutex::new(crate::pace::shared()),
            tunnel: Mutex::new(tunnel),
            tunnel_peers: Mutex::new(HashMap::new()),
            tunnel_io: Mutex::new(()),
            #[cfg(feature = "boringtun")]
            tunnel_seen_saved_ms: AtomicU64::new(0),
            direct_taken: Mutex::new(HashMap::new()),
            tunnel_inbound: Mutex::new(None),
            relay: Mutex::new(RelayState::default()),
            prekeys: Mutex::new(prekeys),
            bundles: Mutex::new(bundles),
            mailbox: Mutex::new(mailbox),
            placements: Mutex::default(),
            onion: Mutex::new(OnionState::default()),
            ble: Mutex::default(),
            account: Mutex::new(account),
            accounts: Mutex::new(accounts),
            linking: Mutex::new(LinkState::default()),
            siblings: Mutex::new(siblings),
            deposit_key: Mutex::new(deposit_key),
            deposit_keys: Mutex::default(),
            meeting: crate::meeting::MeetingState::default(),
            shutdown: tokio::sync::watch::Sender::new(false),
            next_id: AtomicU64::new(1),
            delivery: Mutex::new(delivery),
            sync: Mutex::new(sync),
            ticks_sync: Mutex::new(ticks_sync),
            files_sync: Mutex::new(files_sync),
            file_sync: Mutex::new(file_sync),
            auto_fetch: std::sync::atomic::AtomicBool::new(true),
            tick_outbox: Mutex::new(HashMap::new()),
            orphan_ticks: Mutex::new(crate::sync::OrphanTicks::default()),
            folders: Mutex::new(folders),
            lists: Mutex::new(lists),
            schedule: crate::schedule::ScheduleState::new(schedule),
            peer_features: Mutex::new(HashMap::new()),
            prekeys_given: Mutex::new(prekeys_given),
            loopback_local: std::sync::atomic::AtomicBool::new(false),
            receipts: Mutex::new(receipts),
            receipt_delay: Mutex::new((
                crate::receipts::MIN_DELAY_MS,
                crate::receipts::MAX_DELAY_MS,
            )),
            features: AtomicU64::new(FEATURES),
            transfers: Mutex::new(transfers),
            large_threshold: AtomicU64::new(threnody_core::message::MAX_FILE as u64),
            quic: Mutex::new(None),
            reach: crate::reach::ReachState::new(!persona),
            recover: crate::recover::RecoverState::new(),
            anon: Mutex::default(),
            inbound: crate::gate::Gate::new(MAX_HANDSHAKING, MAX_HANDSHAKING_PER_SOURCE),
            link_inbound: crate::gate::Gate::new(
                MAX_HANDSHAKING_PER_SOURCE,
                MAX_HANDSHAKING_PER_SOURCE,
            ),
            quic_inbound: crate::gate::Gate::new(
                crate::quic::MAX_HANDSHAKING,
                crate::quic::MAX_HANDSHAKING_PER_SOURCE,
            ),
            strangers: crate::gate::Gate::new(MAX_STRANGERS, MAX_STRANGERS_PER_SOURCE),
            stranger_idle: Mutex::new(STRANGER_IDLE),
            linkers: crate::gate::Gate::new(MAX_LINKING, MAX_LINKING_PER_SOURCE),
            link_grace: Mutex::new(LINK_GRACE),
            retrying: Mutex::default(),
            want_mailbox: Mutex::default(),
            retry_after: Mutex::new(RETRY_AFTER),
            volunteer: crate::volunteer::VolunteerState::new(),
            creds: Mutex::default(),
            calls: Mutex::default(),
            group_calls: Mutex::default(),
            push: Mutex::default(),
            grants: Mutex::default(),
            untrusted_held: AtomicUsize::new(0),
        };
        let node = Self {
            shared: Arc::new(shared),
        };
        // Which peers' delivered ids to keep longest: not saved with them.
        let contacts: HashSet<PublicIdentity> = node
            .shared
            .delivery(|d| d.delivered_from())
            .into_iter()
            .filter(|p| node.is_accepted(p))
            .collect();
        node.shared.delivery(|d| d.mark_contacts(&contacts));
        // A fresh outbox is saved at once, so when it began stays put.
        node.shared.receipts(|_| ());
        node.start_history_sweep();
        node.start_receipt_flush();
        node.load_recovery();
        node.load_volunteer();
        node.load_credentials();
        node.start_directory_upkeep();
        node.load_push();
        node.load_grants();
        node.resume_placements();
        node.shared.restore_tunnels();
        Ok((node, rx))
    }

    pub(crate) fn emit(&self, e: Event) {
        self.shared.emit(e);
    }

    pub fn identity(&self) -> PublicIdentity {
        self.shared.identity.public()
    }

    pub fn policy(&self) -> AcceptPolicy {
        *lock(&self.shared.policy)
    }

    /// Sets who may hold a session with us. Sessions the new policy would
    /// refuse end at once rather than when they next reconnect.
    pub fn set_policy(&self, p: AcceptPolicy) {
        *lock(&self.shared.policy) = p;
        self.enforce_policy();
    }

    /// Ends sessions the accept policy refuses now, as it would have at
    /// accept: after it tightens, or an approval it relied on is revoked.
    /// Sessions we dialed ourselves stay, as the policy never covered them.
    pub(crate) fn enforce_policy(&self) {
        let refused: Vec<PublicIdentity> = self
            .sessions()
            .into_iter()
            .filter(|s| !s.outbound && self.check_policy(&s.peer).is_err())
            .map(|s| s.peer)
            .collect();
        for peer in refused {
            self.disconnect(&peer);
        }
    }

    pub fn constant_rate(&self) -> Option<Duration> {
        *self.shared.constant_rate.borrow()
    }

    /// Sets the cover-traffic interval (`None` = off). Running sessions
    /// switch to it at once.
    pub fn set_constant_rate(&self, rate: Option<Duration>) {
        // Sessions hear only of a real change: the apps apply the rate
        // again on many events, and a session acts on each change.
        self.shared.constant_rate.send_if_modified(|r| {
            let changed = *r != rate;
            *r = rate;
            changed
        });
    }

    /// Whether contacts are reached through onion circuits first, when two
    /// approved relays make one possible (on by default).
    pub fn prefer_onion(&self) -> bool {
        self.shared.prefer_onion.load(Ordering::Relaxed)
    }

    pub fn set_prefer_onion(&self, on: bool) {
        self.shared.prefer_onion.store(on, Ordering::Relaxed);
    }

    /// Leaves `bits` out of the `Hello` of every contact session that
    /// starts from now on, for things this build understands but can't do:
    /// a build without call media withholds `FEATURE_CALLS`, so contacts
    /// don't ring it. Call before `listen`/`connect`; running sessions keep
    /// what they said. Anonymous links always send the full `FEATURES`.
    pub fn withhold_features(&self, bits: u64) {
        self.shared.features.fetch_and(!bits, Ordering::Relaxed);
    }

    /// The feature bits this node advertises in contact sessions.
    pub fn local_features(&self) -> u64 {
        self.shared.features.load(Ordering::Relaxed)
    }

    /// Whether images we send lose their metadata (location, camera,
    /// times) first (on by default; see `threnody_core::media`).
    pub fn strip_metadata(&self) -> bool {
        self.shared.strip_metadata.load(Ordering::Relaxed)
    }

    pub fn set_strip_metadata(&self, on: bool) {
        self.shared.strip_metadata.store(on, Ordering::Relaxed);
    }

    /// Whether our own history keeps all of a secret or view-once card we
    /// send (off by default: it keeps only what it was, see
    /// [`threnody_core::card::Card::sender_copy`]). On, what we sent stays
    /// readable here, for good unless a timer says otherwise; backups
    /// still leave it out.
    pub fn keep_sent_secrets(&self) -> bool {
        self.shared.keep_sent_secrets.load(Ordering::Relaxed)
    }

    pub fn set_keep_sent_secrets(&self, on: bool) {
        self.shared.keep_sent_secrets.store(on, Ordering::Relaxed);
    }

    /// Whether, under cover traffic, what we write waits for the next tick
    /// like everything else, so someone watching the network can't tell
    /// sending from idling. Off (the default), messages, receipts and the
    /// relay and onion cells we carry go at once (padded like a tick) and
    /// arrive faster, but their timing shows; cover traffic still fills
    /// the quiet.
    pub fn pace_messages(&self) -> bool {
        self.shared.pace_messages.load(Ordering::Relaxed)
    }

    pub fn set_pace_messages(&self, on: bool) {
        if self.shared.pace_messages.swap(on, Ordering::Relaxed) != on {
            // It decides whether sessions follow a contact's slower cover
            // (see `Node::link_rate`): they look again.
            self.shared.constant_rate.send_modify(|_| {});
        }
    }

    /// WireGuard listen port, when tunnels are enabled.
    pub fn tunnel_port(&self) -> Option<u16> {
        lock(&self.shared.tunnel).map(|(p, _)| p)
    }

    /// Peers that currently have a tunnel configured.
    pub fn tunnel_peers(&self) -> Vec<PublicIdentity> {
        lock(&self.shared.tunnel_peers).keys().copied().collect()
    }

    /// Returns full tunnel peer info for config generation.
    pub fn tunnel_peers_full(&self) -> Vec<TunnelPeer> {
        lock(&self.shared.tunnel_peers).values().cloned().collect()
    }

    /// Returns tunnel peer entries with their identities for userspace WireGuard.
    pub fn tunnel_peer_entries(&self) -> Vec<(PublicIdentity, TunnelPeer)> {
        lock(&self.shared.tunnel_peers)
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect()
    }

    /// Sets the WireGuard tunnel port. Turning tunnels on restores peers
    /// saved by an earlier run (Appendix D, *Persistence*). Turning them
    /// off (`None`, even when already off) forgets every peer and deletes
    /// the saved ones. Changing the port keeps peers and offers the new
    /// one on every direct session.
    pub fn set_tunnel_port(&self, port: Option<u16>) -> Result<()> {
        let new_tunnel = port.map(|p| (p, *WgKeys::derive(&self.shared.identity).public()));
        let was = self.shared.set_tunnel(new_tunnel);
        if new_tunnel.is_some() {
            if was.is_none() {
                self.shared.restore_tunnels();
            }
            // Peers stay valid across a port change (their PSK doesn't
            // depend on it); the offer tells them our new port.
            self.reoffer_tunnels();
        }
        Ok(())
    }

    /// Applies current tunnel peers to a WireGuard interface via `wg set`.
    /// Requires CAP_NET_ADMIN or root.
    pub fn apply_wireguard(&self, iface: &str) -> Result<()> {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let keys = WgKeys::derive(&self.shared.identity);
        let port = self.tunnel_port().unwrap_or(51820);

        // First, set the interface's private key and listen port
        let mut child = Command::new("wg")
            .args([
                "set",
                iface,
                "listen-port",
                &port.to_string(),
                "private-key",
                "/dev/stdin",
            ])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("running wg (is wireguard-tools installed?)")?;
        child
            .stdin
            .take()
            .expect("piped stdin")
            .write_all(keys.secret_base64().as_bytes())?;
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(anyhow::anyhow!(
                "wg set listen-port/private-key: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )
            .into());
        }

        // Then add/update each peer
        for peer in self.tunnel_peers_full() {
            let psk = zeroize::Zeroizing::new(threnody_core::tunnel::base64(&peer.psk.0[..]));
            let key = threnody_core::tunnel::base64(&peer.wg_public);
            let endpoint = peer.endpoint.to_string();
            let allowed = format!("{}/128", peer.overlay);
            let mut args = vec!["set", iface, "peer", &key, "preshared-key", "/dev/stdin"];
            if has_endpoint(&peer.endpoint) {
                args.extend(["endpoint", &endpoint]);
            }
            args.extend(["allowed-ips", &allowed, "persistent-keepalive", "25"]);
            let mut child = Command::new("wg")
                .args(args)
                .stdin(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .context("running wg")?;
            child
                .stdin
                .take()
                .expect("piped stdin")
                .write_all(psk.as_bytes())?;
            let status = child.wait_with_output()?;
            if !status.status.success() {
                return Err(anyhow::anyhow!(
                    "wg set peer: {}",
                    String::from_utf8_lossy(&status.stderr).trim()
                )
                .into());
            }
        }

        Ok(())
    }

    /// Seals this node's identity, contacts, history and other state
    /// into a backup under `passphrase` (Appendix C, *Backups*). Restoring
    /// it, with [`Home::restore_backup`], needs no node running.
    pub fn export_backup(&self, passphrase: &str) -> Result<Vec<u8>> {
        Ok(self
            .shared
            .home
            .export_backup(&self.shared.identity, passphrase)?)
    }

    /// Binds a TCP listener and accepts sessions in the background. An
    /// anonymous identity may listen only on loopback (see
    /// [`Node::may_listen`]).
    pub async fn listen(&self, addr: &str) -> Result<SocketAddr> {
        self.may_listen(addr).await?;
        let listener = TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        let node = self.clone();
        tokio::spawn(async move {
            let closed = node.closed();
            tokio::pin!(closed);
            loop {
                let accepted = tokio::select! {
                    a = listener.accept() => a,
                    () = &mut closed => break,
                };
                let (stream, peer_addr) = match accepted {
                    Ok(a) => a,
                    Err(_) => {
                        // Most likely out of file descriptors. The listener
                        // stays ready, so accepting again at once would spin.
                        tokio::time::sleep(ACCEPT_BACKOFF).await;
                        continue;
                    }
                };
                // Over the limit the connection closes at once, before it
                // holds anything for long.
                let Some(pass) = node.shared.inbound.enter(Source::ip(peer_addr.ip())) else {
                    continue;
                };
                let node = node.clone();
                tokio::spawn(async move {
                    let _pass = pass;
                    if let Err(e) = node.run_inbound(stream, peer_addr).await {
                        node.shared.emit(Event::Rejected {
                            addr: peer_addr,
                            reason: e.to_string(),
                        });
                    }
                });
            }
        });
        Ok(local)
    }

    /// Refuses to listen on `addr` for an anonymous identity unless every
    /// address it names is loopback. Anyone who can reach a device's
    /// address could connect to a persona listening there and be told its
    /// fingerprint in the handshake, tying it to the main identity at the
    /// same address without any invite (Appendix M). Personas are reached
    /// at their meeting point, over a link they open themselves, so they
    /// need no listener.
    pub(crate) async fn may_listen(&self, addr: &str) -> Result<()> {
        if !self.shared.persona {
            return Ok(());
        }
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host(addr).await?.collect();
        if addrs.is_empty() || addrs.iter().any(|a| !a.ip().to_canonical().is_loopback()) {
            return Err(NetError::NotAllowed(
                "an anonymous identity doesn't listen on this device's addresses: \
                 it is reached at its meeting point"
                    .into(),
            ));
        }
        Ok(())
    }

    async fn run_inbound(&self, mut stream: TcpStream, addr: SocketAddr) -> Result<()> {
        tune_tcp(&stream);
        // Either the anonymous-link marker or HS1, both small.
        let first =
            tokio::time::timeout(handshake::HANDSHAKE_TIMEOUT, handshake::next(&mut stream))
                .await
                .map_err(|_| NetError::Timeout)??;
        // An anonymous link (Appendix P) announces itself before the handshake.
        if first == crate::anon::MAGIC {
            // From a local address only while we answer anyone, or relay
            // for strangers anyway.
            if self.is_local(addr.ip()) && !self.discoverable() && !self.volunteering() {
                return Err(NetError::Refused("not admitted".into()));
            }
            return self.accept_anon(stream, addr).await;
        }
        let (hs1, claimed) = self.listener_admission(&mut stream, addr, first).await?;
        let chan = handshake::accept_first(&mut stream, &self.shared.identity, &hs1).await?;
        if claimed.is_some_and(|c| c != *chan.peer()) {
            return Err(NetError::Refused("not the contact admitted".into()));
        }
        let pass = self.admit(chan.peer(), Source::ip(addr.ip()))?;
        self.start_session(stream, chan, addr, false, Route::Direct(None), pass);
        Ok(())
    }

    /// On the listener, from a local address nothing that reveals who we
    /// are goes out before the initiator has shown it is a mutually
    /// approved contact (a listener admission frame, Appendix E), unless
    /// we answer anyone right now (see `answers_unadmitted`). From other
    /// addresses a plain HS1 is answered as ever. `first` is the first
    /// frame read; returns HS1 and the contact an admission frame named.
    pub(crate) async fn listener_admission<S>(
        &self,
        stream: &mut S,
        addr: SocketAddr,
        first: Vec<u8>,
    ) -> Result<(Vec<u8>, Option<PublicIdentity>)>
    where
        S: AsyncRead + Unpin,
    {
        if threnody_core::discovery::is_admission(&first) {
            let hs1 = tokio::time::timeout(RADIO_FIRST_FRAME, handshake::next(stream))
                .await
                .map_err(|_| NetError::Timeout)??;
            let who = self
                .lan_admitted(&first, &hs1)
                .ok_or_else(|| NetError::Refused("not admitted".into()))?;
            return Ok((hs1, Some(who)));
        }
        if self.is_local(addr.ip()) && !self.answers_unadmitted() {
            return Err(NetError::Refused("not admitted".into()));
        }
        Ok((first, None))
    }

    /// Dials `addr`, authenticates, and starts a session. With `expect`, the
    /// peer must present that fingerprint (pinning from an out-of-band
    /// invite); otherwise the outbound connection is itself the user's
    /// decision to trust on first use.
    pub async fn connect(&self, addr: &str, expect: Option<Fingerprint>) -> Result<PublicIdentity> {
        let stream = match TcpStream::connect(addr).await {
            Ok(s) => s,
            Err(e) => {
                // The same address may still answer over QUIC (UDP).
                if self.quic().is_some()
                    && let Some(sa) = tokio::net::lookup_host(addr)
                        .await
                        .ok()
                        .and_then(|mut a| a.next())
                    && let Ok(peer) = self.connect_quic(sa, expect).await
                {
                    return Ok(peer);
                }
                return Err(e.into());
            }
        };
        self.connect_over(stream, addr, expect).await
    }

    /// [`Node::connect`] over TCP only.
    pub(crate) async fn connect_tcp(
        &self,
        addr: &str,
        expect: Option<Fingerprint>,
    ) -> Result<PublicIdentity> {
        let stream = TcpStream::connect(addr).await?;
        self.connect_over(stream, addr, expect).await
    }

    async fn connect_over(
        &self,
        mut stream: TcpStream,
        addr: &str,
        expect: Option<Fingerprint>,
    ) -> Result<PublicIdentity> {
        tune_tcp(&stream);
        let peer_addr = stream.peer_addr()?;
        // A contact at a local address gets our admission frame first.
        let admit = self.lan_admission_for(peer_addr, expect);
        let chan =
            handshake::initiate_admitted(&mut stream, &self.shared.identity, expect, admit).await?;
        let peer = *chan.peer();
        self.spawn_session(
            stream,
            chan,
            peer_addr,
            true,
            Route::Direct(Some(addr.to_owned())),
        );
        Ok(peer)
    }

    /// Authenticates over an already-connected byte stream from any
    /// transport (e.g. a Bluetooth LE L2CAP channel) as the initiator.
    /// `remote` describes the other end for display.
    pub async fn connect_stream<S>(
        &self,
        mut stream: S,
        transport: &'static str,
        remote: String,
        expect: Option<Fingerprint>,
    ) -> Result<PublicIdentity>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // On a radio link, a contact that takes one gets our admission
        // frame first, made from the beacon of its we heard.
        let admit = (transport == RADIO)
            .then(|| expect.and_then(|fp| self.contact_by_fingerprint(&fp)))
            .flatten()
            .and_then(|peer| self.radio_admission(&peer));
        let chan =
            handshake::initiate_admitted(&mut stream, &self.shared.identity, expect, admit).await?;
        let peer = *chan.peer();
        self.spawn_session(
            stream,
            chan,
            SocketAddr::from(([0, 0, 0, 0], 0)),
            true,
            Route::Link { transport, remote },
        );
        Ok(peer)
    }

    /// The mutually approved contact with fingerprint `fp`, if any.
    fn contact_by_fingerprint(&self, fp: &Fingerprint) -> Option<PublicIdentity> {
        lock(&self.shared.contacts)
            .iter()
            .find(|c| c.mutually_approved() && c.key.fingerprint() == *fp)
            .map(|c| c.key)
    }

    /// Accepts a session over an already-connected byte stream (responder),
    /// applying the accept policy.
    pub async fn accept_stream<S>(
        &self,
        mut stream: S,
        transport: &'static str,
        remote: String,
    ) -> Result<PublicIdentity>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // On a radio link nothing that reveals who we are goes out before
        // the initiator has shown it is a mutually approved contact (an
        // admission frame, see `threnody_core::discovery`), unless we are
        // discoverable or a contact on an older version may still dial
        // without one. Otherwise the link closes without a word, before
        // it takes a handshake place.
        let mut claimed = None;
        let hs1 = if transport == RADIO {
            let first = tokio::time::timeout(RADIO_FIRST_FRAME, handshake::next(&mut stream))
                .await
                .map_err(|_| NetError::Timeout)??;
            if threnody_core::discovery::is_admission(&first) {
                let hs1 = tokio::time::timeout(RADIO_FIRST_FRAME, handshake::next(&mut stream))
                    .await
                    .map_err(|_| NetError::Timeout)??;
                claimed = Some(
                    self.radio_admitted(&first, &hs1)
                        .ok_or_else(|| NetError::Refused("not admitted".into()))?,
                );
                Some(hs1)
            } else if self.discoverable() || self.admission_legacy() {
                // Not for a link code: a new device of ours joins over the
                // network the code names, never over radio.
                Some(first)
            } else {
                return Err(NetError::Refused("not admitted".into()));
            }
        } else {
            None
        };
        let _pass = self
            .shared
            .link_inbound
            .enter(Source::Link)
            .ok_or_else(|| NetError::Refused("too many links in their handshake".into()))?;
        let chan = match hs1 {
            Some(hs1) => handshake::accept_first(&mut stream, &self.shared.identity, &hs1).await?,
            None => handshake::accept(&mut stream, &self.shared.identity).await?,
        };
        if claimed.is_some_and(|c| c != *chan.peer()) {
            return Err(NetError::Refused("not the contact admitted".into()));
        }
        let pass = self.admit(chan.peer(), Source::Link)?;
        let peer = *chan.peer();
        self.start_session(
            stream,
            chan,
            SocketAddr::from(([0, 0, 0, 0], 0)),
            false,
            Route::Link { transport, remote },
            pass,
        );
        Ok(peer)
    }

    /// Stops listening, discovery and every session. Persisted state
    /// stays on disk; the node can be recreated from the same home.
    pub fn shutdown(&self) {
        self.shared.shutdown.send_replace(true);
        lock(&self.shared.sessions).clear();
        // Relay tokens spent a moment ago, not saved yet.
        self.save_seen();
    }

    pub(crate) fn is_closed(&self) -> bool {
        *self.shared.shutdown.borrow()
    }

    /// Resolves once [`Node::shutdown`] has been called.
    pub(crate) fn closed(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let mut rx = self.shared.shutdown.subscribe();
        async move {
            let _ = rx.wait_for(|stop| *stop).await;
        }
    }

    pub fn identity_ref(&self) -> &Identity {
        &self.shared.identity
    }

    /// Address shown for sessions and rejections that arrive over a relay.
    fn relay_addr(&self, via: &PublicIdentity) -> SocketAddr {
        self.sessions()
            .into_iter()
            .find(|s| s.peer == *via && s.via.is_none())
            .map_or(SocketAddr::from(([0, 0, 0, 0], 0)), |s| s.addr)
    }

    pub(crate) fn emit_rejected_relay(&self, via: PublicIdentity, reason: String) {
        let addr = self.relay_addr(&via);
        self.shared.emit(Event::Rejected {
            addr,
            reason: format!("via relay: {reason}"),
        });
    }

    pub(crate) fn spawn_relayed_session<S>(
        &self,
        stream: S,
        chan: SecureChannel,
        via: PublicIdentity,
        outbound: bool,
        stranger: Option<StrangerPass>,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let addr = self.relay_addr(&via);
        self.start_session(stream, chan, addr, outbound, Route::Relay(via), stranger);
    }

    pub(crate) fn spawn_onion_session<S>(
        &self,
        stream: S,
        chan: SecureChannel,
        via: PublicIdentity,
        outbound: bool,
        stranger: Option<StrangerPass>,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let addr = self.relay_addr(&via);
        self.start_session(stream, chan, addr, outbound, Route::Onion(via), stranger);
    }

    /// Keeps message requests to [`MAX_REQUESTS`], deleting those least
    /// recently heard from (never `keep`, the one just arrived). Requests
    /// with a session up go last.
    fn evict_requests(&self, keep: &PublicIdentity) {
        let live: HashSet<PublicIdentity> = self.sessions().into_iter().map(|s| s.peer).collect();
        let mut requests: Vec<(bool, u64, PublicIdentity)> = lock(&self.shared.contacts)
            .iter()
            .filter(|c| !c.accepted && !c.blocked && !c.local_approved && c.key != *keep)
            .map(|c| (live.contains(&c.key), c.last_seen_ms, c.key))
            .collect();
        // A device of an account we accepted counts as accepted.
        requests.retain(|(_, _, k)| !self.is_accepted(k));
        // One place for the newcomer.
        let over = (requests.len() + 1).saturating_sub(MAX_REQUESTS);
        if over == 0 {
            return;
        }
        requests.sort_unstable_by_key(|(live, seen, _)| (*live, *seen));
        for (_, _, key) in requests.into_iter().take(over) {
            self.delete_request(&key);
        }
    }

    /// [`Node::admit`] for a session arriving through a circuit whose last
    /// hop before us is `via`: a stranger there takes one of the same
    /// places a direct one would, counted against the network it came
    /// from (an anonymous link's address, else the neighbour's). Without
    /// this, circuits let any number of fresh identities hold sessions.
    pub(crate) fn admit_via(
        &self,
        peer: &PublicIdentity,
        via: &PublicIdentity,
    ) -> Result<Option<StrangerPass>> {
        let addr = self.anon_addr(via).unwrap_or_else(|| self.relay_addr(via));
        self.admit(peer, Source::ip(addr.ip()))
    }

    pub(crate) fn check_policy(&self, peer: &PublicIdentity) -> Result<()> {
        if self.is_revoked(peer) {
            return Err(NetError::Refused(format!(
                "{} (device removed from its account)",
                peer.fingerprint()
            )));
        }
        // Never held with the contacts lock.
        let expected = self.is_expected(peer);
        let contacts = lock(&self.shared.contacts);
        if contacts.get(peer).is_some_and(|c| c.blocked) {
            return Err(NetError::Refused(format!(
                "{} (blocked)",
                peer.fingerprint()
            )));
        }
        let ok = match self.policy() {
            AcceptPolicy::Anyone => true,
            // A contact, or one the user added after a tap (Appendix T).
            AcceptPolicy::ContactsOnly => contacts.get(peer).is_some() || expected,
            AcceptPolicy::ApprovedOnly => contacts.get(peer).is_some_and(|c| c.mutually_approved()),
        };
        if ok {
            Ok(())
        } else {
            Err(NetError::Refused(peer.fingerprint().to_string()))
        }
    }

    /// Whether `peer` is a stranger: not a contact we accepted, not one
    /// of our devices, not mutually approved. Its message requests still
    /// come in, but its session is capped and expires (see
    /// [`MAX_STRANGERS`]).
    pub(crate) fn is_stranger(&self, peer: &PublicIdentity) -> bool {
        !self.is_accepted(peer) && !self.shared.mutual(peer)
    }

    /// [`Node::check_policy`] for a session arriving over its own
    /// connection from `source`; a stranger also needs a place among
    /// [`MAX_STRANGERS`], which the returned pass holds. Sessions through
    /// relay and onion circuits take their place through
    /// [`Node::admit_via`].
    ///
    /// A new device of ours, linking with a code we issued, is a stranger
    /// until it shows the code inside its session: while a code is out,
    /// one past the limit takes one of [`MAX_LINKING`] places instead,
    /// and must have become ours within [`LINK_GRACE`].
    pub(crate) fn admit(
        &self,
        peer: &PublicIdentity,
        source: Source,
    ) -> Result<Option<StrangerPass>> {
        self.check_policy(peer)?;
        // An expected peer (Appendix T) becomes a contact as its session starts.
        if !self.is_stranger(peer) || self.is_expected(peer) {
            return Ok(None);
        }
        if let Some(place) = self.shared.strangers.enter(source) {
            return Ok(Some(StrangerPass {
                _place: place,
                linking: false,
            }));
        }
        if self.link_code_out()
            && let Some(place) = self.shared.linkers.enter(source)
        {
            return Ok(Some(StrangerPass {
                _place: place,
                linking: true,
            }));
        }
        Err(NetError::Refused(format!(
            "{} (too many strangers connected; it can try again later)",
            peer.fingerprint()
        )))
    }

    /// Tests only: how long a session let in past the strangers' limit
    /// for linking may stay a stranger's (normally [`LINK_GRACE`]).
    #[doc(hidden)]
    pub fn set_link_grace(&self, grace: Duration) {
        *lock(&self.shared.link_grace) = grace;
    }

    /// Tests only: how long a stranger's session may go without
    /// application traffic (normally [`STRANGER_IDLE`]).
    #[doc(hidden)]
    pub fn set_stranger_idle(&self, idle: Duration) {
        *lock(&self.shared.stranger_idle) = idle;
    }

    /// Tests only: the first wait before messages held for a peer that
    /// isn't mutually approved are tried again (normally [`RETRY_AFTER`]).
    #[doc(hidden)]
    pub fn set_retry_after(&self, wait: Duration) {
        *lock(&self.shared.retry_after) = wait;
    }

    /// Messages wait for `peer`, who isn't mutually approved: nothing
    /// else (recovery, rendezvous) will bring a session back to it, and
    /// a stranger's node may have refused ours for want of room (see
    /// [`MAX_STRANGERS`]). Dial it again now and then, waiting longer
    /// each time, while anything is unacknowledged and no session is up.
    pub(crate) fn retry_held(&self, peer: PublicIdentity) {
        if self.shared.mutual(&peer)
            || self.is_closed()
            || tokio::runtime::Handle::try_current().is_err()
            || !lock(&self.shared.retrying).insert(peer)
        {
            return;
        }
        let node = self.clone();
        tokio::spawn(async move {
            let mut wait = *lock(&node.shared.retry_after);
            for _ in 0..RETRIES {
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    () = node.closed() => break,
                }
                wait = (wait * 2).min(RETRY_MAX);
                if node.unacked(&peer) == 0 || node.shared.mutual(&peer) || node.is_closed() {
                    break;
                }
                if node.connected(&peer) {
                    continue;
                }
                let _ = tokio::time::timeout(RETRY_DIAL, node.reach_peer(&peer)).await;
            }
            lock(&node.shared.retrying).remove(&peer);
        });
    }

    /// Queues a message to a connected peer. User content (text, files,
    /// group and mailbox messages) is kept until the peer acknowledges it
    /// and sent again in the next session if this one dies first.
    pub fn send(&self, peer: &PublicIdentity, msg: AppMessage) -> Result<()> {
        self.send_tagged(peer, msg, Tag::NONE)
    }

    /// [`Node::send`], marking the history entry `tag` names delivered
    /// when the peer acknowledges.
    pub fn send_tagged(&self, peer: &PublicIdentity, msg: AppMessage, tag: Tag) -> Result<()> {
        self.queue(peer, msg, tag, false)
    }

    /// Sends `msg` tracked (acknowledged, resent if lost) whatever its kind.
    pub fn send_tracked(&self, peer: &PublicIdentity, msg: AppMessage) -> Result<()> {
        self.queue(peer, msg, Tag::NONE, true)
    }

    /// [`Node::send_tracked`], with `tag` for its acknowledgement.
    pub(crate) fn send_tagged_tracked(
        &self,
        peer: &PublicIdentity,
        msg: AppMessage,
        tag: Tag,
    ) -> Result<()> {
        self.queue(peer, msg, tag, true)
    }

    fn queue(&self, peer: &PublicIdentity, msg: AppMessage, tag: Tag, always: bool) -> Result<()> {
        let sessions = lock(&self.shared.sessions);
        let h = sessions.get(peer).ok_or(NetError::Closed)?;
        let msg = if always || trackable(&msg) {
            self.shared.delivery(|d| d.track(peer, msg, tag))
        } else {
            msg
        };
        // A session that stopped taking what we queue (its peer doesn't
        // read): refused, not kept. A tracked message stays for the next
        // session.
        if h.queued.load(Ordering::Relaxed) >= MAX_BACKLOG && !self.is_own_device(peer) {
            return Err(NetError::Closed);
        }
        h.queued.fetch_add(1, Ordering::Relaxed);
        h.tx.send(msg).map_err(|_| NetError::Closed)
    }

    /// Keeps `msg` for `peer` until a session with it comes up, when it
    /// goes first (see `spawn_session`), as anything a lost session left
    /// unacknowledged does.
    pub(crate) fn hold(&self, peer: &PublicIdentity, msg: AppMessage, tag: Tag) {
        self.shared.delivery(|d| {
            d.track(peer, msg, tag);
        });
        // It waits for a session: wake the peer if it sleeps (Appendix R).
        self.push_wake(peer);
        self.retry_held(*peer);
    }

    /// `peer` is gone (forgotten, blocked, or removed from its account):
    /// drops what we kept for it.
    pub(crate) fn forget_peer(&self, peer: &PublicIdentity) {
        self.shared.delivery(|d| d.forget_peer(peer));
        self.shared.drop_bundle(peer);
        lock(&self.shared.peer_features).remove(peer);
        self.forget_push(peer);
        self.forget_grants(peer);
        self.forget_held(peer);
    }

    /// The QUIC connection under the session with `peer`, if it has one.
    pub(crate) fn datagrams_to(&self, peer: &PublicIdentity) -> Option<quinn::Connection> {
        lock(&self.shared.sessions)
            .get(peer)
            .and_then(|h| h.datagrams.clone())
    }

    /// Hands `peer`'s datagrams on `conn` to the call layer, or to the
    /// tunnel when they are WireGuard packets, until the connection closes.
    fn read_datagrams(&self, peer: PublicIdentity, conn: quinn::Connection) {
        let node = self.clone();
        tokio::spawn(async move {
            while let Ok(d) = conn.read_datagram().await {
                if is_wireguard(&d) {
                    node.on_tunnel_packet(peer, d.to_vec());
                } else {
                    node.on_media(peer, &d);
                }
            }
        });
    }

    #[cfg(feature = "boringtun")]
    /// Sends WireGuard packets that arrive over sessions to `tx` (the
    /// userspace device), or nowhere with `None`.
    pub(crate) fn set_tunnel_inbound(&self, tx: Option<TunnelInbound>) {
        *lock(&self.shared.tunnel_inbound) = tx;
    }

    #[cfg(feature = "boringtun")]
    /// Stops sending to `tx`, unless another device has taken over since.
    pub(crate) fn clear_tunnel_inbound(&self, tx: &TunnelInbound) {
        let mut inbound = lock(&self.shared.tunnel_inbound);
        if inbound.as_ref().is_some_and(|t| t.same_channel(tx)) {
            *inbound = None;
        }
    }

    /// A WireGuard packet from `peer` over the session, for the tunnel
    /// with `peer` only. Dropped when the device is behind.
    pub(crate) fn on_tunnel_packet(&self, peer: PublicIdentity, packet: Vec<u8>) {
        // Only a mutually approved peer's take a place in the queue: the
        // tunnel would drop anyone else's, after they crowded it.
        if !self.shared.mutual(&peer) {
            return;
        }
        if let Some(tx) = lock(&self.shared.tunnel_inbound).as_ref() {
            let _ = tx.try_send((peer, packet));
        }
    }

    #[cfg(feature = "boringtun")]
    /// Sends one WireGuard packet to `peer` over its session, when the
    /// tunnel's own UDP path is blocked (Appendix D, *Over the session*):
    /// as a QUIC datagram when the link has them and it fits, else in the
    /// session stream. Never through onion circuits. False when there is
    /// no such session.
    pub(crate) fn send_tunnel_packet(&self, peer: &PublicIdentity, packet: &[u8]) -> bool {
        if !self.supports(peer, threnody_core::message::FEATURE_TUNNEL) {
            return false;
        }
        let datagrams = {
            let sessions = lock(&self.shared.sessions);
            match sessions.get(peer) {
                Some(h) if h.info.transport != "onion" => h.datagrams.clone(),
                _ => return false,
            }
        };
        if let Some(conn) = datagrams
            && conn.max_datagram_size().is_some_and(|m| packet.len() <= m)
        {
            return conn.send_datagram(packet.to_vec().into()).is_ok();
        }
        self.send(peer, AppMessage::Tunnel(packet.to_vec())).is_ok()
    }

    /// Whether `peer` said (in its latest session) it supports `feature`.
    pub fn supports(&self, peer: &PublicIdentity, feature: u64) -> bool {
        lock(&self.shared.peer_features)
            .get(peer)
            .is_some_and(|f| f & feature != 0)
    }

    /// Like [`Node::supports`], but for a peer with no session since we
    /// started, by what it said in its last one (saved with the contact).
    pub(crate) fn known_to_support(&self, peer: &PublicIdentity, feature: u64) -> bool {
        let latest = lock(&self.shared.peer_features).get(peer).copied();
        latest
            .or_else(|| lock(&self.shared.contacts).get(peer).map(|c| c.features))
            .is_some_and(|f| f & feature != 0)
    }

    /// Whether `peer` said (in a session since we started) it doesn't
    /// support `feature`. Unlike `!supports`, false for a peer we haven't
    /// heard from yet.
    pub(crate) fn lacks(&self, peer: &PublicIdentity, feature: u64) -> bool {
        lock(&self.shared.peer_features)
            .get(peer)
            .is_some_and(|f| f & feature == 0)
    }

    /// How many messages to `peer` are waiting for an acknowledgement.
    pub fn unacked(&self, peer: &PublicIdentity) -> usize {
        lock(&self.shared.delivery).unacked(peer)
    }

    /// Sets our approval of `peer`, persists it and tells the peer if online.
    /// Revoking (`false`) takes effect immediately on both ends' mutual state.
    pub fn set_approval(&self, peer: &PublicIdentity, approved: bool) -> Result<()> {
        {
            let mut contacts = lock(&self.shared.contacts);
            contacts.observe(*peer, None, now_ms());
            if let Some(c) = contacts.get_mut(peer) {
                c.local_approved = approved;
                c.approval_changed_ms = now_ms();
                if approved {
                    // Approving is the strongest way of accepting.
                    c.accepted = true;
                    c.blocked = false;
                } else {
                    c.clear_discovery_keys();
                }
            }
            self.shared.save_contacts(&contacts);
        }
        if approved {
            // A stranger until now may not have our account yet.
            self.send_chain(&[*peer]);
        } else {
            self.shared.tunnel_down(peer);
            // No longer mutual: its wake-up endpoint goes (Appendix R),
            // and so does its prekey bundle.
            self.forget_push(peer);
            self.forget_grants(peer);
            self.shared.drop_bundle(peer);
        }
        let _ = self.send(peer, AppMessage::Approval { approved });
        if !approved {
            // Under `ApprovedOnly` the peer has no business holding a
            // session any more (the revocation above still goes first).
            self.enforce_policy();
        }
        self.push_contact_sync();
        Ok(())
    }

    /// Takes back what mutual approval gave `peer`, when it is blocked or
    /// forgotten rather than revoked: its tunnel peer goes at once, and it
    /// is told we no longer approve it, so its side removes ours too. The
    /// session may end right after; its last act is to send that.
    pub(crate) fn withdraw_approval(&self, peer: &PublicIdentity) {
        self.shared.tunnel_down(peer);
        // It knew our deposit key: a new one for those still approved.
        self.rotate_deposit_key();
        lock(&self.shared.deposit_keys).remove(peer);
        // No longer mutual: its wake-up endpoint goes (Appendix R), and so
        // does its prekey bundle.
        self.forget_push(peer);
        self.forget_grants(peer);
        self.shared.drop_bundle(peer);
        let _ = self.send(peer, AppMessage::Approval { approved: false });
    }

    /// Ends the session with `peer`, if any.
    pub fn disconnect(&self, peer: &PublicIdentity) -> bool {
        lock(&self.shared.sessions).remove(peer).is_some()
    }

    /// Peers of the direct sessions a circuit can start on (mutually
    /// approved), most recently heard from first. With `since_ms`, only
    /// sessions begun or heard from after it, or over a radio link (which
    /// a change of network leaves alone): an older one may be dead
    /// without our knowing yet.
    pub(crate) fn first_hop_peers(&self, since_ms: u64) -> Vec<PublicIdentity> {
        let mut firsts: Vec<(u64, PublicIdentity)> = lock(&self.shared.sessions)
            .values()
            .filter_map(|h| {
                let s = &h.info;
                let heard = h.heard_ms.load(Ordering::Relaxed);
                let live =
                    s.since_ms >= since_ms || heard > since_ms || s.addr.ip().is_unspecified();
                (s.via.is_none() && live).then_some((heard, s.peer))
            })
            .collect();
        firsts.retain(|(_, p)| self.shared.mutual(p));
        firsts.sort_by_key(|f| std::cmp::Reverse(f.0));
        firsts.into_iter().map(|(_, p)| p).collect()
    }

    pub fn sessions(&self) -> Vec<SessionInfo> {
        lock(&self.shared.sessions)
            .values()
            .map(|h| h.info.clone())
            .collect()
    }

    /// Every key a mutually approved contact's probes and beacons may be
    /// made with, and whether it times its probes: copied out of the
    /// contact book under its lock, without the rest of the book, since
    /// anyone may send what is checked against them.
    pub(crate) fn mutual_probe_keys(&self) -> Vec<(PublicIdentity, [u8; 32], bool)> {
        lock(&self.shared.contacts)
            .iter()
            .filter(|c| c.mutually_approved())
            .flat_map(|c| c.recognition_keys().map(|k| (c.key, *k, c.timed_probes)))
            .collect()
    }

    /// [`Node::mutual_probe_keys`] without the timing.
    pub(crate) fn mutual_recognition_keys(&self) -> Vec<(PublicIdentity, [u8; 32])> {
        self.mutual_probe_keys()
            .into_iter()
            .map(|(p, k, _)| (p, k))
            .collect()
    }

    /// Where the far end of our direct session with `peer` is (for
    /// per-network limits on what a stranger's session may do).
    pub(crate) fn session_addr(&self, peer: &PublicIdentity) -> Option<SocketAddr> {
        lock(&self.shared.sessions)
            .get(peer)
            .filter(|h| h.info.via.is_none())
            .map(|h| h.info.addr)
    }

    pub fn contacts(&self) -> Contacts {
        lock(&self.shared.contacts).clone()
    }

    /// Mutates the contact book and persists the result.
    pub fn update_contacts<R>(&self, f: impl FnOnce(&mut Contacts) -> R) -> R {
        let mut contacts = lock(&self.shared.contacts);
        let r = f(&mut contacts);
        self.shared.save_contacts(&contacts);
        r
    }

    /// Two direct sessions with `peer` that start within a few seconds of
    /// each other came from both sides dialing at once. Newest-wins would
    /// let each side keep a different one and lose the other, over and
    /// over; so both keep the one dialed by the smaller identity key. True
    /// if the new session (`outbound` from our side) is the one to drop.
    ///
    /// Two onion sessions count the same way (each side may build a
    /// circuit to the other when it reconnects in the background), though
    /// their first hops differ; a direct and a circuit session never do.
    fn loses_duplicate(&self, peer: &PublicIdentity, outbound: bool, onion: bool) -> bool {
        let sessions = lock(&self.shared.sessions);
        let Some(old) = sessions.get(peer) else {
            return false;
        };
        let old_onion = old.info.transport == "onion";
        if (old.info.via.is_some() && !old_onion)
            || old_onion != onion
            || now_ms().saturating_sub(old.info.since_ms) > DUPLICATE_WINDOW_MS
            || old.info.outbound == outbound
        {
            return false;
        }
        let me = self.identity();
        let dialer = |out: bool| if out { me } else { *peer };
        dialer(old.info.outbound).as_bytes() < dialer(outbound).as_bytes()
    }

    pub(crate) fn spawn_session<S>(
        &self,
        stream: S,
        chan: SecureChannel,
        addr: SocketAddr,
        outbound: bool,
        route: Route,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.start_session(stream, chan, addr, outbound, route, None);
    }

    /// [`Node::spawn_session`], holding `stranger`'s place (see
    /// [`Node::admit`]) for as long as the session runs as a stranger's.
    pub(crate) fn start_session<S>(
        &self,
        stream: S,
        chan: SecureChannel,
        addr: SocketAddr,
        outbound: bool,
        route: Route,
        stranger: Option<StrangerPass>,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Over QUIC the peer's address is its outside address, worth telling it.
        let (over, datagrams) = match &route {
            Route::Quic(c) => (Over::Quic(addr), Some(c.clone())),
            Route::QuicStandby(c) => (Over::Standby, Some(c.clone())),
            _ => (Over::Other, None),
        };
        let (dialed, via, transport, remote) = route.into_parts(addr);
        let peer = *chan.peer();
        let onion = transport == "onion";
        if (via.is_none() || onion) && self.loses_duplicate(&peer, outbound, onion) {
            // Both sides dialed at once; the other session stays (dropping
            // this stream closes it).
            return;
        }
        // After the duplicate check, so a dropped session doesn't use it up.
        // Either way round: after a tap across networks, the hole punch
        // may have this side dial (Appendix S), and the name still applies.
        let expected = self.take_expected(&peer);
        let id = self.shared.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::unbounded_channel();
        let new_contact = {
            let mut contacts = lock(&self.shared.contacts);
            // Only remember dialable addresses: an inbound source port is ephemeral.
            let is_new = contacts.observe(peer, dialed, now_ms());
            // We dialed them, or the user said to add them after a tap
            // (Appendix T): we want to hear from them.
            if (outbound || expected.is_some())
                && let Some(c) = contacts.get_mut(&peer)
            {
                c.accepted = true;
                if let Some(Some(n)) = &expected
                    && c.petname.is_none()
                {
                    c.petname = Some(n.clone());
                }
            }
            self.shared.save_contacts(&contacts);
            is_new
        };
        if new_contact {
            self.evict_requests(&peer);
        }
        let since_ms = now_ms();
        let heard_ms = Arc::new(AtomicU64::new(since_ms));
        let info = SessionInfo {
            peer,
            addr,
            suite: chan.suite(),
            transport,
            since_ms,
            outbound,
            via,
            session_id: *chan.session_id(),
            remote,
        };
        // Whatever the last session didn't get acknowledged goes first.
        let queued = Arc::new(AtomicUsize::new(0));
        for m in lock(&self.shared.delivery).resend(&peer) {
            queued.fetch_add(1, Ordering::Relaxed);
            let _ = tx.send(m);
        }
        // A newer session to the same peer replaces the old one; dropping
        // the old handle's sender ends its task.
        let note = format!(
            "session with {} {} over {transport} at {addr}",
            peer.fingerprint(),
            if outbound { "dialed" } else { "accepted" },
        );
        if let Some(conn) = &datagrams {
            self.read_datagrams(peer, conn.clone());
        }
        // This session's own connection: `datagrams_to` would give a newer
        // session's while this one lingers after being replaced.
        let conn = datagrams.clone();
        let old = lock(&self.shared.sessions).insert(
            peer,
            SessionHandle {
                id,
                tx,
                queued: queued.clone(),
                info,
                datagrams,
                heard_ms: heard_ms.clone(),
            },
        );
        self.shared.emit(Event::ReachNote {
            note: match &old {
                Some(o) => format!(
                    "{note}, replacing one {} {} ms old",
                    if o.info.outbound {
                        "dialed"
                    } else {
                        "accepted"
                    },
                    now_ms().saturating_sub(o.info.since_ms)
                ),
                None => note,
            },
        });
        // The replaced session ends a moment later, not at once: had it
        // closed now, the peer could see that before the new session reaches
        // it, and report a disconnection (a call moving to QUIC, say).
        if let Some(o) = old {
            tokio::spawn(async move {
                tokio::time::sleep(REPLACED_GRACE).await;
                drop(o);
            });
        }
        self.shared.emit(Event::Connected {
            peer,
            addr,
            suite: chan.suite(),
            new_contact,
            via,
        });

        let node = self.clone();
        let started = tokio::time::Instant::now();
        tokio::spawn(async move {
            let result = run_session(
                &node, stream, chan, addr, via, over, conn, rx, queued, outbound, stranger,
                heard_ms,
            )
            .await;
            // Closed on purpose (either side) is not a loss to repair.
            let failed = result.is_err();
            let reason = match result {
                Ok(()) => "closed".to_owned(),
                Err(e) => e.to_string(),
            };
            let current = {
                let mut sessions = lock(&node.shared.sessions);
                // Absent (disconnected locally) or still ours: either way no
                // newer session has replaced this one.
                let current = !sessions.get(&peer).is_some_and(|h| h.id != id);
                if sessions.get(&peer).is_some_and(|h| h.id == id) {
                    sessions.remove(&peer);
                }
                current
            };
            // When both sides dial at once, the other side may drop this
            // session (see `loses_duplicate`) before its twin reaches us:
            // a young one gets a moment for the twin before counting as
            // a disconnection.
            let young = started.elapsed() < Duration::from_millis(DUPLICATE_WINDOW_MS);
            let current = if current && (via.is_none() || onion) && young {
                tokio::time::sleep(TWIN_GRACE).await;
                !node.connected(&peer)
            } else {
                current
            };
            // Circuits relayed over this link die with it (unless a newer
            // session to the same peer already took over).
            if current && via.is_none() {
                node.drop_circuits_of(&peer);
                node.drop_onion_circuits_of(&peer);
            }
            // A replaced session (e.g. Bluetooth upgraded to Wi-Fi Direct)
            // is not a disconnection: the peer is still connected.
            if current {
                // What a stranger said it supports is kept only while its
                // session lasts (contacts keep theirs with the contact).
                if !node.is_accepted(&peer) && !node.shared.mutual(&peer) {
                    lock(&node.shared.peer_features).remove(&peer);
                }
                node.shared.emit(Event::Disconnected { peer, reason });
                if via.is_none() && failed {
                    node.on_session_lost(peer);
                }
                // Left unacknowledged (refused by a stranger's full node,
                // say): try again later.
                if outbound && node.unacked(&peer) > 0 {
                    node.retry_held(peer);
                }
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_session<S>(
    node: &Node,
    stream: S,
    mut chan: SecureChannel,
    addr: SocketAddr,
    via: Option<PublicIdentity>,
    over: Over,
    conn: Option<quinn::Connection>,
    mut outbox: mpsc::UnboundedReceiver<AppMessage>,
    queued: Arc<AtomicUsize>,
    outbound: bool,
    mut stranger_pass: Option<StrangerPass>,
    heard_ms: Arc<AtomicU64>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let observed = match over {
        Over::Quic(a) => Some(a),
        _ => None,
    };
    let on_standby = matches!(over, Over::Standby);
    // The source whose share of the message-request pace this session's
    // requests take: the relay's for a relayed one.
    let request_net = match via {
        Some(v) => crate::history::RequestNet::Via(*v.as_bytes()),
        None => match crate::gate::Source::ip(addr.ip()) {
            crate::gate::Source::Ip(ip) => crate::history::RequestNet::Ip(ip),
            crate::gate::Source::Link => crate::history::RequestNet::Ip(addr.ip()),
        },
    };
    let shared: &Shared = &node.shared;
    let peer = *chan.peer();
    let (rd, mut wr) = tokio::io::split(stream);
    // Bytes of a frame still arriving (a large file) count as the peer
    // talking, for the lease: a whole frame may take longer than it.
    let heard = Heard::new();
    let mut rd = heard.reader(rd);

    // Frame reads are not cancellation-safe, so they get their own task.
    let (in_tx, mut inbox) = mpsc::channel::<Result<Inbound>>(16);
    let reader_shared = node.shared.clone();
    let reader_node = node.clone();
    let reader = tokio::spawn(async move {
        // A stranger's frames are read at a pace (see `pace`): waiting
        // here, holding nothing, backs its connection up.
        let mut pace = crate::pace::SessionPace::default();
        loop {
            // While it is in a call with us, at a call's pace: a group
            // call's members needn't be contacts, and audio alone is some
            // 50 frames a second where datagrams can't carry it.
            if reader_node.is_stranger(&peer) {
                let wait = if reader_node.in_call_with(&peer) {
                    pace.wait_in_call()
                } else {
                    pace.wait(&reader_shared.stranger_frames)
                };
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
            }
            let r = read_inbound(&reader_shared, &mut rd, || reader_shared.mutual(&peer)).await;
            let stop = !matches!(r, Ok(Some(_)));
            let item = match r {
                Ok(Some(f)) => Ok(f),
                Ok(None) => Err(NetError::Closed),
                Err(e) => Err(e),
            };
            if in_tx.send(item).await.is_err() || stop {
                break;
            }
        }
    });

    let local_approved = lock(&shared.contacts)
        .get(&peer)
        .is_some_and(|c| c.local_approved);
    // Responder cannot send until the initiator's first ratchet message.
    // Each side's first message is its Hello, so the other learns its
    // features before anything else.
    let mut pending: VecDeque<AppMessage> = VecDeque::new();
    // Message requests that came while requests arrived too fast, not yet
    // acknowledged, tried again when the pace allows (at most
    // [`REQUEST_DEFERRED`]; past that they stay with their sender, who
    // sends them again). The session goes on meanwhile.
    let mut deferred: VecDeque<(u64, AppMessage, usize)> = VecDeque::new();
    let mut retry_at: Option<tokio::time::Instant> = None;
    pending.push_back(AppMessage::Hello {
        features: node.local_features(),
    });
    pending.push_back(AppMessage::Approval {
        approved: local_approved,
    });
    // Whether the peer acknowledges `Tracked` messages: known from its
    // first message. Until then, tracked messages wait.
    let mut peer_acks: Option<bool> = None;

    // `now`: the first tick at once (a new session); otherwise (cover
    // traffic turned on) one period from now.
    let make_ticker = |rate: Option<Duration>, now: bool| {
        rate.map(|d| {
            // No slower than the longest heartbeat a lease allows.
            let d = d.min(crate::recover::MAX_BEAT);
            let start = tokio::time::Instant::now() + if now { Duration::ZERO } else { d };
            let mut t = tokio::time::interval_at(start, d);
            t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            t
        })
    };
    let mut rate = shared.constant_rate.subscribe();
    // Inside a relay or onion circuit the links' cover traffic hides the
    // timing (Appendix I); cover from this session too would send more
    // cells than a constant-rate link carries, and the backlog would grow
    // without end. For the same reason its heartbeat is slow (see
    // `inner_beat_for`).
    let inner = via.is_some();
    let mut ticker = make_ticker(rate.borrow_and_update().filter(|_| !inner), true);
    // A change of rate waiting for the next tick.
    let mut rate_change: Option<RateChange> = None;

    let mut offered = false;
    // Whether we took an offer of theirs this session (see TunnelOffer).
    let mut took_offer = false;
    let mut paths_sent = false;
    // Silence longer than this ends the session (see `recover`): known once
    // the peer's `Paths` says how often it sends.
    let mut lease: Option<Duration> = None;
    // `Paths` that arrived before approval was mutual (the peer's
    // `Approval` can trail them), kept until it is.
    let mut early_paths: Option<Vec<u8>> = None;
    // The peer's account chain, kept until the user accepts the peer (see
    // `Node::chain_wanted`).
    let mut early_chain: Option<Vec<u8>> = None;
    let mut last_rx = tokio::time::Instant::now();
    let began = last_rx;
    let setup_until = began + SETUP_BURST;
    // A stranger's session (one we didn't dial, from someone we haven't
    // accepted) ends after this long without application traffic either
    // way, and holds its place among the strangers' until then or until
    // we accept it.
    let mut stranger = !outbound && node.is_stranger(&peer);
    let stranger_idle = *lock(&shared.stranger_idle);
    // Let in past the limit to link: it has this long to become ours.
    let link_grace = stranger_pass
        .as_ref()
        .is_some_and(|p| p.linking)
        .then(|| *lock(&shared.link_grace));
    let mut last_app = last_rx;
    let make_heartbeat = |beat: Duration, now: bool| {
        let start = tokio::time::Instant::now() + if now { Duration::ZERO } else { beat };
        let mut t = tokio::time::interval_at(start, beat);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        t
    };
    let mut beat = node.beat_for(&peer, inner);
    // The cover rate or heartbeat may have changed: look again.
    let mut retune = false;
    // When our last tick or heartbeat went, on the wall clock (which runs
    // on while the device sleeps) and the timers' (which may not).
    let mut beat_sent = (now_ms(), tokio::time::Instant::now());
    let mut heartbeat = make_heartbeat(beat, true);
    let mut discovery_keyed = false;
    let mut prekeys_sent = false;
    // When a circuit session hands over its prekeys (see below).
    let mut prekeys_at: Option<tokio::time::Instant> = None;
    let mut push_sent = false;
    let mut hints_sent = false;
    // Our account chain (and, for own devices, our contacts), then anything
    // mailboxes held for this peer.
    pending.extend(node.account_hello(&peer));
    {
        // Held deliveries leave the mailbox store now; tracking keeps them
        // until the peer has them.
        let held = node.mailbox_for(&peer);
        shared.delivery(|d| pending.extend(held.into_iter().map(|m| d.track(&peer, m, Tag::NONE))));
    }
    let result: Result<()> = async {
        loop {
            if pending.len() + queued.load(Ordering::Relaxed) > MAX_BACKLOG
                && !node.is_own_device(&peer)
            {
                return Err(NetError::Refused("too much waiting to go to the peer".into()));
            }
            // Accepted (or approved) meanwhile: a stranger no more.
            if stranger && !node.is_stranger(&peer) {
                stranger = false;
                stranger_pass = None;
            }
            // Refresh the pairwise LAN discovery key once per session.
            if !discovery_keyed && shared.mutual(&peer) {
                let key = *chan.export(DISCOVERY_CONTEXT);
                {
                    let mut contacts = lock(&shared.contacts);
                    if let Some(c) = contacts.get_mut(&peer) {
                        c.set_discovery_key(key);
                    }
                    shared.save_contacts(&contacts);
                }
                if via.is_none() {
                    let slot = *chan.export(threnody_core::rendezvous::RECOVERY_CONTEXT);
                    node.session_up(peer, slot, observed);
                    // A mailbox is live: texts waiting for contacts we
                    // can't reach go to it too, after the session's setup.
                    let (n, p) = (node.clone(), peer);
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        n.deposit_waiting(p);
                    });
                }
                discovery_keyed = true;
            }
            if shared.mutual(&peer)
                && let Some(payload) = early_paths.take()
            {
                lease = node.on_paths(peer, &payload).or(lease);
                retune = true;
            }
            if early_chain.is_some()
                && node.is_accepted(&peer)
                && let Some(payload) = early_chain.take()
            {
                node.on_account(peer, &payload);
            }
            // Our cover rate changed, or the one the peer asks for did.
            if std::mem::take(&mut retune) {
                let new_beat = node.beat_for(&peer, inner);
                let new_rate = if inner { None } else { node.link_rate(&peer) };
                let announce = new_beat != beat
                    && paths_sent
                    && shared.mutual(&peer)
                    && node.supports(&peer, FEATURE_PATHS);
                if ticker.is_some() {
                    // From one rate to another, or cover traffic
                    // stopping: nothing goes off the grid. The next
                    // tick, still at the old rate, carries the new
                    // `Paths` (if the heartbeat it announces changed),
                    // and the new rate (or none) goes on from that
                    // tick. So the moment of the change doesn't show,
                    // and the peer's lease is renewed before frames
                    // come less often.
                    rate_change = Some(RateChange {
                        period: new_rate,
                        announce: announce || rate_change.is_some_and(|c| c.announce),
                    });
                } else {
                    // Cover traffic starting: there is no grid to keep. The peer's lease follows the
                    // heartbeat our `Paths` announced: announce a new
                    // one at once, before sending less often, or a
                    // slower rate would outlast the old lease and the
                    // peer would end the session.
                    rate_change = None;
                    if announce {
                        if chan.can_send() {
                            if let Some(m) = node.paths_message(&peer, inner, None) {
                                // Padded if either rate paces the link.
                                let paced = ticker.is_some() || new_rate.is_some();
                                write_frame(&mut wr, &seal_frame(inner, &mut chan, &m, paced)?).await?;
                            }
                        } else {
                            paths_sent = false;
                        }
                    }
                    if new_rate != ticker.as_ref().map(tokio::time::Interval::period) {
                        ticker = make_ticker(new_rate, false);
                    }
                }
                if new_beat != beat {
                    beat = new_beat;
                    heartbeat = make_heartbeat(beat, false);
                }
            }
            // Tell an approved peer how to find us if this session breaks.
            // Over relay and onion circuits too: the endpoints are mutual
            // contacts, and a persistent circuit to an always-on contact
            // (Appendix N) exists precisely to carry these updates fast.
            if !paths_sent
                && peer_acks.is_some()
                && node.supports(&peer, FEATURE_PATHS)
                && shared.mutual(&peer)
            {
                // Ahead of everything but `Hello`: with cover traffic each
                // message waits for a tick, and a short session must still
                // get its lease and recovery paths across.
                // Behind `Hello` and our `Approval`, though: the peer only
                // takes paths from a peer it knows approves it.
                let announced = node.beat_for(&peer, inner);
                if announced != beat {
                    beat = announced;
                    heartbeat = make_heartbeat(beat, false);
                }
                if let Some(m) = node.paths_message(&peer, inner, None) {
                    let at = pending
                        .iter()
                        .rposition(|m| matches!(m, AppMessage::Hello { .. } | AppMessage::Approval { .. }))
                        .map_or(0, |i| i + 1);
                    pending.insert(at, m);
                }
                paths_sent = true;
            }
            // Hand a mutually approved peer fresh prekeys once per session:
            // on a link at once. Inside a circuit, whose frames are all one
            // size, the bundles (larger than that) don't go at the start,
            // and not at all if a link handed them over lately; otherwise
            // at a random time a few minutes in.
            if !prekeys_sent && shared.mutual(&peer) {
                prekeys_sent = true;
                if !inner {
                    pending.extend(node.prekeys_for(&peer));
                    shared.prekeys_given_now(peer);
                } else if !lock(&shared.prekeys_given)
                    .get(&peer)
                    .is_some_and(|&t| now_ms().saturating_sub(t) < PREKEYS_GIVEN_FOR_MS)
                {
                    let wait = 60 + u64::from_le_bytes(threnody_core::crypto::random_bytes::<8>()) % 540;
                    prekeys_at = Some(tokio::time::Instant::now() + Duration::from_secs(wait));
                }
            }
            // Where to wake us, once per session (Appendix R); and our
            // grant ask to our hint mailbox, or our hint to a contact
            // (Appendix H, *Mailbox hints*).
            if !push_sent
                && peer_acks.is_some()
                && shared.mutual(&peer)
                && node.supports(&peer, FEATURE_PUSH)
            {
                pending.extend(node.push_setup_for(&peer));
                push_sent = true;
            }
            if !hints_sent && peer_acks.is_some() && shared.mutual(&peer) {
                pending.extend(node.mailbox_setup_for(&peer));
                hints_sent = true;
            }
            // Offer a tunnel once per session, as soon as approval is mutual.
            // Tunnels need a direct UDP path, so never over relayed sessions.
            // With the session setup, behind our approval and paths: under
            // cover traffic on mobile data, queued behind prekeys it went
            // out 30 s after a network change, and tunnels waited for it.
            if let Some((port, wg_public)) = *lock(&shared.tunnel)
                && via.is_none()
                && !offered
                && shared.mutual(&peer)
            {
                let at = pending
                    .iter()
                    .rposition(|m| {
                        matches!(
                            m,
                            AppMessage::Hello { .. } | AppMessage::Approval { .. } | AppMessage::Paths(_)
                        )
                    })
                    .map_or(0, |i| i + 1);
                pending.insert(at, AppMessage::TunnelOffer { wg_public, port });
                offered = true;
            }
            // Session setup (features, approval, recovery paths) goes at
            // once even under cover traffic: its timing is already visible
            // from the handshake, and a session that dies young must still
            // have its lease and paths.
            if ticker.is_some() && chan.can_send() && setup_until > tokio::time::Instant::now() {
                while matches!(
                    pending.front(),
                    Some(
                        AppMessage::Hello { .. }
                            | AppMessage::Approval { .. }
                            | AppMessage::Paths(_)
                            | AppMessage::TunnelOffer { .. }
                    )
                ) {
                    if let Some(m) = pending.pop_front() {
                        write_frame(&mut wr, &seal_frame(inner, &mut chan, &m, true)?).await?;
                    }
                }
            }
            // Unpaced (see `Node::pace_messages`), nothing waits for a tick:
            // what someone wrote, its receipts and acks, and the relay and
            // onion cells carrying other people's messages through us all
            // go at once, padded as a tick is. A cell that waited a tick at
            // every hop made a voice message over a two-hop circuit on
            // mobile data take minutes.
            let unpaced = ticker.is_some() && !shared.pace_messages.load(Ordering::Relaxed);
            if (ticker.is_none() || unpaced) && chan.can_send() {
                let mut waiting = VecDeque::new();
                while let Some(m) = pending.pop_front() {
                    match ready(node, &peer, m, peer_acks) {
                        Ok(Some(m)) => write_frame(&mut wr, &seal_frame(inner, &mut chan, &m, unpaced)?).await?,
                        Ok(None) => {}
                        Err(m) => waiting.push_back(m),
                    }
                }
                pending = waiting;
            }
            // The lease runs from whatever came in last, a whole frame or
            // just some bytes of one.
            let since = last_rx.max(heard.last());
            tokio::select! {
                () = lease_expired(link_grace.filter(|_| stranger), began) => {
                    if node.is_stranger(&peer) {
                        return Err(NetError::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "not linked in time",
                        )));
                    }
                }
                () = lease_expired(stranger.then_some(stranger_idle), last_app) => {
                    if node.is_stranger(&peer) {
                        return Err(NetError::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "stranger idle",
                        )));
                    }
                }
                () = lease_expired(lease, since) => {
                    // Bytes came in after `since`, or frames wait unread
                    // after a long write of ours: not silent. Only bytes
                    // newer than `since` count: a frame cut off midway
                    // would otherwise hold the session open for good.
                    if heard.last() > since || !inbox.is_empty() {
                        continue;
                    }
                    return Err(NetError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "lease expired (peer silent)",
                    )));
                }
                () = async {
                    match retry_at {
                        Some(t) => tokio::time::sleep_until(t).await,
                        None => std::future::pending().await,
                    }
                } => {
                    retry_at = None;
                    while let Some((id, msg, size)) = deferred.pop_front() {
                        let contact = node.is_accepted(&peer);
                        let recorded = blocking_for(contact, || {
                            node.record_incoming_from(&peer, &msg, false, Some(request_net))
                        });
                        if recorded == Recorded::Later {
                            deferred.push_front((id, msg, size));
                            let wait = lock(&shared.request_pace)
                                            .wait(crate::history::RequestKind::Message(Some(request_net)));
                            retry_at = Some(
                                tokio::time::Instant::now()
                                    + wait.clamp(REQUEST_RETRY_MIN, REQUEST_RETRY_MAX),
                            );
                            break;
                        }
                        // Sent again meanwhile, and taken then: nothing more.
                        if !shared.delivery(|d| d.first_delivery(&peer, id)) {
                            continue;
                        }
                        if recorded == Recorded::Failed {
                            shared.delivery(|d| d.undeliver(&peer, id));
                            continue;
                        }
                        match pending.back_mut() {
                            Some(AppMessage::Ack(ids)) if ids.len() < MAX_ACK_IDS => ids.push(id),
                            _ => pending.push_back(AppMessage::Ack(vec![id])),
                        }
                        if recorded == Recorded::New {
                            if matches!(msg, AppMessage::Group(_)) || node.is_accepted(&peer) {
                                shared.emit(Event::Message { peer, msg });
                            } else {
                                shared.emit(Event::MessageRequest {
                                    peer,
                                    msg: crate::history::as_stored_request(msg),
                                });
                            }
                        }
                        shared.delivery(|d| d.delivered(&peer, id, node.is_accepted(&peer)));
                    }
                }
                () = async {
                    match prekeys_at {
                        Some(t) => tokio::time::sleep_until(t).await,
                        None => std::future::pending().await,
                    }
                } => {
                    prekeys_at = None;
                    if shared.mutual(&peer) {
                        pending.extend(node.prekeys_for(&peer));
                    }
                }
                _ = heartbeat.tick(), if ticker.is_none() && paths_sent => {
                    // No cover traffic: an empty frame keeps the peer's lease.
                    beat_sent = (now_ms(), tokio::time::Instant::now());
                    if chan.can_send() && pending.is_empty() {
                        write_frame(&mut wr, &seal_frame(inner, &mut chan, &AppMessage::Cover, false)?).await?;
                    }
                }
                frame = inbox.recv() => {
                    last_rx = tokio::time::Instant::now();
                    heard_ms.store(now_ms(), Ordering::Relaxed);
                    // A frame woke a sleeping phone, whose timers stood
                    // still: a beat due by now goes now, while it is awake.
                    let period = ticker.as_ref().map_or(beat, tokio::time::Interval::period);
                    let wall = Duration::from_millis(now_ms().saturating_sub(beat_sent.0));
                    if let Some(left) = after_sleep(period, wall, beat_sent.1.elapsed()) {
                        ticker.as_mut().unwrap_or(&mut heartbeat).reset_after(left);
                    }
                    let frame = match frame {
                        Some(Ok(f)) => f,
                        Some(Err(NetError::Closed)) | None => return Ok(()),
                        Some(Err(e)) => return Err(e),
                    };
                    // Any authentication failure ends the session: on a
                    // reliable stream it can only mean tampering or a broken peer.
                    let opened = chan.open(&frame.bytes)?;
                    drop(frame);
                    if !matches!(opened, AppMessage::Cover) {
                        last_app = last_rx;
                    }
                    if peer_acks.is_none() {
                        let features = match opened {
                            AppMessage::Hello { features } => features,
                            _ => 0,
                        };
                        lock(&shared.peer_features).insert(peer, features);
                        {
                            // Kept for what arrives before the next session.
                            let mut contacts = lock(&shared.contacts);
                            if let Some(c) = contacts.get_mut(&peer)
                                && c.features != features
                            {
                                c.features = features;
                                shared.save_contacts(&contacts);
                            }
                        }
                        peer_acks = Some(features & FEATURE_ACKS != 0);
                        // Unpaced, what someone wrote while we waited to
                        // learn this goes now rather than at the next tick.
                        if ticker.is_some()
                            && chan.can_send()
                            && !shared.pace_messages.load(Ordering::Relaxed)
                        {
                            while let Some(m) = next_personal(node, &peer, &mut pending, peer_acks) {
                                write_frame(&mut wr, &seal_frame(inner, &mut chan, &m, true)?).await?;
                            }
                        }
                        // Receipts waiting for it, by what it says it takes
                        // now: after `peer_acks`, so tracked ones can go.
                        pending.extend(node.receipts_for(&peer, features));
                        // Remembered across restarts: probes matter most
                        // when there is no session to ask in.
                        let timed = features & FEATURE_TIMED_PROBES != 0;
                        {
                            let mut contacts = lock(&shared.contacts);
                            if let Some(c) = contacts.get_mut(&peer)
                                && c.timed_probes != timed
                            {
                                c.timed_probes = timed;
                                shared.save_contacts(&contacts);
                            }
                        }
                        node.send_profile(&peer);
                        node.start_history_sync(&peer);
                        node.device_sync_hello(&peer);
                        node.transfers_hello(&peer);
                        node.offer_to_late_device(&peer);
                        if let Some(addr) = observed
                            && features & FEATURE_OBSERVED != 0
                        {
                            pending.push_back(AppMessage::Observed { addr });
                        }
                    }
                    // The id of a tracked message delivered for the first
                    // time, saved as delivered only once handled below.
                    let mut handling = None;
                    let msg = match opened {
                        AppMessage::Tracked { id, inner } => {
                            // Acknowledge every copy (the last ack may have
                            // been lost), deliver only the first.
                            match pending.back_mut() {
                                Some(AppMessage::Ack(ids)) if ids.len() < MAX_ACK_IDS => ids.push(id),
                                _ => pending.push_back(AppMessage::Ack(vec![id])),
                            }
                            let first = shared.delivery(|d| d.first_delivery(&peer, id));
                            handling = first.then_some(id);
                            first.then_some(*inner)
                        }
                        AppMessage::Ack(ids) => {
                            let (tags, mail) = shared.delivery(|d| d.acked(&peer, &ids));
                            blocking(|| {
                                for tag in tags {
                                    node.mark_delivered(&peer, tag);
                                }
                            });
                            for m in mail {
                                shared.mail_delivered(&peer, &m);
                            }
                            None
                        }
                        m => Some(m),
                    };
                    let Some(msg) = msg else { continue };
                    // Remembered so a mailbox copy of it opened later is
                    // dropped (see `Delivery::seen_change`).
                    let contact = node.is_accepted(&peer);
                    shared.delivery(|d| d.seen_change(&peer, &msg, contact));
                    match msg {
                        AppMessage::Delete { conversation, ids, mode } => blocking_for(contact, || node.on_delete(&peer, &conversation, &ids, mode)),
                        AppMessage::Edit { conversation, id, body } => blocking_for(contact, || node.on_edit(&peer, &conversation, id, &body)),
                        AppMessage::Theme { conversation, theme } => blocking_for(contact, || node.on_theme(&peer, &conversation, &theme)),
                        AppMessage::Identity(payload) => node.on_identity(peer, &payload),
                        AppMessage::React { conversation, id, emoji, add } => blocking_for(contact, || node.on_react(&peer, &conversation, id, &emoji, add)),
                        AppMessage::Pin { conversation, id, pin } => blocking_for(contact, || node.on_pin(&peer, &conversation, id, pin)),
                        AppMessage::List(bytes) => blocking_for(contact, || node.on_list_message(peer, &bytes)),
                        AppMessage::Read { conversation, ids } => blocking_for(contact, || node.on_read(&peer, &conversation, &ids)),
                        AppMessage::Hello { .. }
                        | AppMessage::Cover
                        | AppMessage::Tracked { .. }
                        | AppMessage::Ack(_) => {}
                        AppMessage::Offer(bytes) => {
                            // Recorded in history by the node itself: the
                            // app downloads it when it wants it.
                            if blocking_for(contact, || node.on_file_offer_from(&peer, &bytes, Some(request_net))) {
                                let msg = AppMessage::Offer(bytes);
                                if node.is_accepted(&peer) {
                                    shared.emit(Event::Message { peer, msg });
                                } else {
                                    shared.emit(Event::MessageRequest {
                                    peer,
                                    msg: crate::history::as_stored_request(msg),
                                });
                                }
                            }
                        }
                        AppMessage::Transfer(bytes) => blocking(|| node.on_transfer(peer, &bytes)),
                        AppMessage::Approval { approved } => {
                            let changed = {
                                let mut contacts = lock(&shared.contacts);
                                let changed = contacts.get_mut(&peer).and_then(|c| {
                                    (c.remote_approved != approved).then(|| {
                                        c.remote_approved = approved;
                                        c.mutually_approved()
                                    })
                                });
                                if changed.is_some() {
                                    shared.save_contacts(&contacts);
                                }
                                changed
                            };
                            if let Some(mutual) = changed {
                                shared.emit(Event::ApprovalChanged { peer, remote_approved: approved, mutual });
                                if !mutual {
                                    shared.tunnel_down(&peer);
                                    offered = false;
                                    took_offer = false;
                                    discovery_keyed = false;
                                    prekeys_sent = false;
                                    prekeys_at = None;
                                    push_sent = false;
                                    hints_sent = false;
                                    node.forget_push(&peer);
                                    node.forget_grants(&peer);
                                    let mut contacts = lock(&shared.contacts);
                                    if let Some(c) = contacts.get_mut(&peer) {
                                        c.clear_discovery_keys();
                                    }
                                    shared.save_contacts(&contacts);
                                }
                            }
                        }
                        AppMessage::TunnelOffer { wg_public, port } => {
                            // Spec §8: tunnels only between mutually approved
                            // devices, offered on direct sessions only: the
                            // address of a relayed one is the relay's.
                            if via.is_none() && lock(&shared.tunnel).is_some() && shared.mutual(&peer) {
                                // This session's current address: a QUIC
                                // client that moves migrates its connection
                                // (quinn updates `remote_address`), and a
                                // repeated offer then moves the endpoint.
                                let from = conn
                                    .as_ref()
                                    .map_or(addr, |c| crate::quic::canonical(c.remote_address()));
                                let endpoint = shared.tunnel_endpoint(&peer, from, port);
                                let psk = Secret(chan.export(PSK_CONTEXT));
                                let changed = match shared.add_tunnel_peer(peer, wg_public, endpoint, psk) {
                                    Offered::Refused => {
                                        shared.emit(Event::ReachNote {
                                            note: format!(
                                                "tunnel offer from {} refused: its key is not its own",
                                                peer.fingerprint()
                                            ),
                                        });
                                        continue;
                                    }
                                    Offered::Off => continue,
                                    Offered::Same => None,
                                    Offered::Changed(tp) => Some(tp),
                                };
                                // They may have offered while our tunnels
                                // were off, and so ignored ours: answer
                                // their first offer with ours.
                                if !took_offer {
                                    took_offer = true;
                                    offered = false;
                                }
                                if let Some(tp) = changed {
                                    shared.save_tunnels();
                                    shared.emit(Event::TunnelUp {
                                        peer,
                                        wg_public: tp.wg_public,
                                        endpoint: tp.endpoint,
                                        overlay: tp.overlay,
                                        psk: tp.psk,
                                    });
                                }
                            }
                        }
                        AppMessage::Paths(payload) => {
                            if shared.mutual(&peer) {
                                lease = node.on_paths(peer, &payload).or(lease);
                                // It may ask for another cover rate.
                                retune = true;
                            } else {
                                early_paths = Some(payload);
                            }
                        }
                        AppMessage::Observed { addr } => {
                            if via.is_none() && !on_standby {
                                node.on_observed(peer, addr);
                            }
                        }
                        AppMessage::Prekeys(payload) => node.on_prekeys(peer, &payload),
                        AppMessage::Push(payload) => node.on_push(peer, &payload),
                        AppMessage::Receipt(payload) => blocking_for(contact, || node.on_receipt(&peer, &payload)),
                        AppMessage::Credential(payload) => node.on_credential(peer, &payload),
                        // Directory traffic belongs on anonymous links only.
                        AppMessage::Directory(_) => {}
                        AppMessage::Account(payload) => {
                            if !node.on_account(peer, &payload) {
                                early_chain = Some(payload);
                            }
                        }
                        // Sealed messages it hands over are recorded as any.
                        AppMessage::Mailbox(payload) => blocking(|| node.on_mailbox(peer, &payload)),
                        AppMessage::Onion(payload) => {
                            if via.is_none() {
                                node.on_onion(peer, &payload);
                            }
                        }
                        AppMessage::Direct(payload) => {
                            if via.is_none() {
                                node.on_direct(peer, &payload);
                            }
                        }
                        AppMessage::Call(payload) => node.on_call(peer, &payload),
                        AppMessage::Media(packet) => node.on_media(peer, &packet),
                        AppMessage::Tunnel(packet) => node.on_tunnel_packet(peer, packet),
                        AppMessage::Typing { active } => {
                            if via.is_none() && !on_standby {
                                shared.emit(Event::Typing { peer, active });
                            }
                        }
                        AppMessage::Relay(payload) => {
                            // Circuits only ride on direct links, never nest.
                            if via.is_none() {
                                node.on_relay(peer, &payload);
                            }
                        }
                        msg @ (AppMessage::Text { .. } | AppMessage::File { .. } | AppMessage::Group(_)) => {
                            let recorded = blocking_for(contact, || {
                                node.record_incoming_from(&peer, &msg, false, Some(request_net))
                            });
                            if matches!(recorded, Recorded::Failed | Recorded::Later)
                                && let Some(id) = handling
                            {
                                // Not stored (a full disk, no file descriptors
                                // left, or requests arriving too fast):
                                // unacknowledged, it stays with the sender,
                                // who sends it again. A request over the pace
                                // is also tried again here once the pace
                                // allows, without holding up the session.
                                unack(&mut pending, id);
                                shared.delivery(|d| d.undeliver(&peer, id));
                                // Kept whole (accepted meanwhile, it is a
                                // contact's), within a few hundred KiB in all;
                                // past that, as a request stores it.
                                let held: usize = deferred.iter().map(|(_, _, n)| *n).sum();
                                let size_of = |m: &AppMessage| m.encode().map_or(usize::MAX, |b| b.len());
                                let mut size = size_of(&msg);
                                let mut msg = msg;
                                if held.saturating_add(size) > REQUEST_DEFERRED_BYTES {
                                    msg = crate::history::as_stored_request(msg);
                                    size = size_of(&msg);
                                }
                                if recorded == Recorded::Later
                                    && deferred.len() < REQUEST_DEFERRED
                                    && held.saturating_add(size) <= REQUEST_DEFERRED_BYTES
                                    && !deferred.iter().any(|(i, ..)| *i == id)
                                {
                                    deferred.push_back((id, msg, size));
                                    if retry_at.is_none() {
                                        let wait = lock(&shared.request_pace)
                                            .wait(crate::history::RequestKind::Message(Some(request_net)));
                                        retry_at = Some(
                                            tokio::time::Instant::now()
                                                + wait.clamp(REQUEST_RETRY_MIN, REQUEST_RETRY_MAX),
                                        );
                                    }
                                }
                                continue;
                            }
                            // A text already here (through a mailbox too)
                            // doesn't show again, nor does one past what a
                            // request keeps.
                            if matches!(recorded, Recorded::New | Recorded::Failed) {
                                if matches!(msg, AppMessage::Group(_)) || node.is_accepted(&peer) {
                                    shared.emit(Event::Message { peer, msg });
                                } else {
                                    shared.emit(Event::MessageRequest {
                                    peer,
                                    msg: crate::history::as_stored_request(msg),
                                });
                                }
                            }
                        }
                    }
                    if let Some(id) = handling {
                        let contact = node.is_accepted(&peer);
                        shared.delivery(|d| d.delivered(&peer, id, contact));
                    }
                }
                out = outbox.recv() => {
                    if out.is_some() {
                        queued.fetch_sub(1, Ordering::Relaxed);
                    }
                    // Our own revocation on its way out: what this session
                    // set up under mutual approval (tunnel offer, discovery
                    // key, prekeys, push) is set up afresh if it returns,
                    // as when the peer revokes.
                    if matches!(out, Some(AppMessage::Approval { approved: false })) {
                        offered = false;
                        took_offer = false;
                        discovery_keyed = false;
                        prekeys_sent = false;
                        push_sent = false;
                    }
                    if out.as_ref().is_some_and(|m| !matches!(m, AppMessage::Cover)) {
                        last_app = tokio::time::Instant::now();
                    }
                    // Broadcast to every contact: with this session's beat.
                    let out = match out {
                        Some(AppMessage::Paths(p)) => {
                            let now = ticker.as_ref().map(tokio::time::Interval::period);
                            node.paths_message(&peer, inner, now).or(Some(AppMessage::Paths(p)))
                        }
                        out => out,
                    };
                    match out {
                    // Calls can't hide behind cover traffic (their media
                    // shows anyway), and a call can't wait for ticks.
                    Some(m) if ticker.is_some() && chan.can_send() && urgent(&m) => {
                        match ready(node, &peer, m, peer_acks) {
                            Ok(Some(m)) => write_frame(&mut wr, &seal_frame(inner, &mut chan, &m, false)?).await?,
                            Ok(None) => {}
                            Err(m) => pending.push_back(m),
                        }
                    }
                    // Unpaced, what someone wrote goes at once, padded as a
                    // tick is (its size still hides), once nothing it must
                    // follow is waiting.
                    Some(m)
                        if ticker.is_some()
                            && chan.can_send()
                            && personal(&m)
                            && !shared.pace_messages.load(Ordering::Relaxed)
                            && !pending.iter().any(personal) =>
                    {
                        match ready(node, &peer, m, peer_acks) {
                            Ok(Some(m)) => write_frame(&mut wr, &seal_frame(inner, &mut chan, &m, true)?).await?,
                            Ok(None) => {}
                            Err(m) => pending.push_back(m),
                        }
                    }
                    Some(m) => pending.push_back(m),
                    None => {
                        // Replaced or disconnected locally. A revocation
                        // queued just before (a block, say) still goes, even
                        // under cover traffic, so the peer drops its side.
                        // Only while it still holds: a replaced session's
                        // stale one must not undo a later approval.
                        let revoked = !lock(&shared.contacts).get(&peer).is_some_and(|c| c.local_approved);
                        if revoked && chan.can_send() {
                            for m in pending.iter().filter(|m| matches!(m, AppMessage::Approval { approved: false })) {
                                let sealed = seal_frame(inner, &mut chan, m, ticker.is_some())?;
                                let _ = tokio::time::timeout(LAST_WORDS, write_frame(&mut wr, &sealed)).await;
                            }
                            // Close gently, reading until the peer closes too:
                            // closing with its frames unread would reset the
                            // connection, and a reset can discard the
                            // revocation before the peer reads it.
                            let _ = tokio::time::timeout(LAST_WORDS, async {
                                let _ = tokio::io::AsyncWriteExt::shutdown(&mut wr).await;
                                while let Some(Ok(_)) = inbox.recv().await {}
                            })
                            .await;
                        }
                        return Ok(());
                    }
                    }
                }
                Ok(()) = rate.changed() => {
                    retune = true;
                }
                due = tick(&mut ticker) => {
                    beat_sent = (now_ms(), tokio::time::Instant::now());
                    // A change of rate takes over from this tick (see above);
                    // cover traffic stopping, after it.
                    let change = rate_change.take();
                    let stop = change.is_some_and(|c| c.period.is_none());
                    if let Some(c) = change
                        && let Some(period) = c.period
                        && Some(period) != ticker.as_ref().map(tokio::time::Interval::period)
                    {
                        ticker = Some(ticker_from(due, period));
                    }
                    let paths = change
                        .filter(|c| c.announce)
                        .and_then(|_| node.paths_message(&peer, inner, None));
                    if change.is_some_and(|c| c.announce) && !chan.can_send() {
                        paths_sent = false;
                    }
                    if chan.can_send() {
                        // The new `Paths` first, in this tick's place; then
                        // what someone wrote goes before background traffic
                        // (receipts, sync, acks), each kind in its order;
                        // then the first message that can go now; else cover.
                        let mut m = match paths {
                            Some(p) => p,
                            None => next_personal(node, &peer, &mut pending, peer_acks)
                                .unwrap_or(AppMessage::Cover),
                        };
                        for _ in 0..pending.len() {
                            if !matches!(m, AppMessage::Cover) {
                                break;
                            }
                            let Some(next) = pending.pop_front() else { break };
                            match ready(node, &peer, next, peer_acks) {
                                Ok(Some(r)) => {
                                    m = r;
                                    break;
                                }
                                Ok(None) => {}
                                Err(w) => pending.push_back(w),
                            }
                        }
                        write_frame(&mut wr, &seal_frame(inner, &mut chan, &m, true)?).await?;
                    }
                    if stop {
                        ticker = None;
                    }
                }
            }
        }
    }
    .await;
    reader.abort();
    result
}

/// Whether a datagram is a WireGuard packet: a message type from 1 to 4,
/// then three zero bytes. Call media starts with a random call id, so
/// mistaking one for the other is a one-in-a-billion event that costs one
/// packet.
fn is_wireguard(d: &[u8]) -> bool {
    d.len() >= 32 && (1..=4).contains(&d[0]) && d[1..4] == [0, 0, 0]
}

/// Takes `id` back out of the acknowledgements waiting in `pending`.
fn unack(pending: &mut VecDeque<AppMessage>, id: u64) {
    for m in pending.iter_mut() {
        if let AppMessage::Ack(ids) = m {
            ids.retain(|x| *x != id);
        }
    }
    pending.retain(|m| !matches!(m, AppMessage::Ack(ids) if ids.is_empty()));
}

/// Seals `m` for a session or anonymous link. On a constant-rate link
/// (`paced`) every frame pads to at least [`PAD_LINK`], the size of an
/// onion cell's, so ticks carrying cells, messages or cover look the same
/// (Appendix C, *Padding*). Urgent messages (calls, tunnel packets) are
/// sealed plainly: they skip the ticks, so their size hides nothing.
/// The transport label of Bluetooth LE links (`connect_stream`,
/// `accept_stream`), where admission applies.
const RADIO: &str = "ble";
/// How long a radio link may take to send its first frames.
const RADIO_FIRST_FRAME: Duration = Duration::from_secs(5);

/// How long prekeys handed over on a link spare circuit sessions with
/// the same peer from sending them: a signed prekey's rotation period.
const PREKEYS_GIVEN_FOR_MS: u64 = threnody_core::prekey::SPK_ROTATE_MS;
/// Where `Shared::prekeys_given` is kept.
const PREKEYS_GIVEN_STATE: &str = "prekeys-given";

/// `Shared::prekeys_given` as kept: 40 bytes per peer, its key and the
/// time (ms, little-endian).
fn encode_prekeys_given(m: &HashMap<PublicIdentity, u64>) -> Vec<u8> {
    let mut out = Vec::with_capacity(m.len() * 40);
    for (p, t) in m {
        out.extend_from_slice(p.as_bytes());
        out.extend_from_slice(&t.to_le_bytes());
    }
    out
}

fn decode_prekeys_given(b: &[u8]) -> HashMap<PublicIdentity, u64> {
    b.as_chunks::<40>()
        .0
        .iter()
        .filter_map(|c| {
            let key: &[u8; 32] = c[..32].try_into().ok()?;
            let t = u64::from_le_bytes(c[32..].try_into().ok()?);
            Some((PublicIdentity::from_bytes(key).ok()?, t))
        })
        .collect()
}

/// Seals `m` for a session: inside a relay or onion circuit (`inner`)
/// every frame but call media and other urgent traffic pads to
/// [`PAD_CIRCUIT`]; on a link as [`seal_link`] does.
pub(crate) fn seal_frame(
    inner: bool,
    chan: &mut SecureChannel,
    m: &AppMessage,
    paced: bool,
) -> Result<Vec<u8>> {
    if inner && !urgent(m) {
        Ok(chan.seal_padded(m, PAD_CIRCUIT)?)
    } else {
        seal_link(chan, m, paced)
    }
}

pub(crate) fn seal_link(chan: &mut SecureChannel, m: &AppMessage, paced: bool) -> Result<Vec<u8>> {
    Ok(if paced {
        chan.seal_padded(m, PAD_LINK)?
    } else {
        chan.seal(m)?
    })
}

/// Messages a person wrote and waits to see arrive: texts, files, group
/// messages (MLS keeps them, commits included, in their own order), and
/// changes to messages. Under cover traffic they take the next tick ahead
/// of background traffic.
fn personal(m: &AppMessage) -> bool {
    match m {
        AppMessage::Text { .. }
        | AppMessage::File { .. }
        | AppMessage::Offer(_)
        | AppMessage::Group(_)
        | AppMessage::Edit { .. }
        | AppMessage::Theme { .. }
        | AppMessage::Delete { .. }
        | AppMessage::React { .. }
        | AppMessage::Pin { .. } => true,
        AppMessage::Tracked { inner, .. } => personal(inner),
        _ => false,
    }
}

/// Takes the first [`personal`] message in `pending` that can go now (see
/// [`ready`]) out of it, leaving the rest in their order.
fn next_personal(
    node: &Node,
    peer: &PublicIdentity,
    pending: &mut VecDeque<AppMessage>,
    peer_acks: Option<bool>,
) -> Option<AppMessage> {
    let mut i = 0;
    while i < pending.len() {
        if !personal(&pending[i]) {
            i += 1;
            continue;
        }
        let m = pending.remove(i)?;
        match ready(node, peer, m, peer_acks) {
            Ok(Some(r)) => return Some(r),
            Ok(None) => {}
            Err(w) => {
                pending.insert(i, w);
                i += 1;
            }
        }
    }
    None
}

/// Call signalling and media, tunnel packets, and the pieces of large
/// files (Appendix U): sent at once even under constant-rate cover
/// traffic. Their volume shows whatever the ticks do, and a piece a tick
/// would take hours over a large file.
fn urgent(m: &AppMessage) -> bool {
    match m {
        AppMessage::Call(_)
        | AppMessage::Media(_)
        | AppMessage::Tunnel(_)
        | AppMessage::Transfer(_) => true,
        AppMessage::Tracked { inner, .. } => urgent(inner),
        _ => false,
    }
}

/// What to send for `m` now: tracked messages wait until we know whether
/// the peer acknowledges them, and go out plain (untracked) if it doesn't.
/// One the peer can't read (a change held before we knew its features) is
/// dropped: `Ok(None)`.
// `Err` hands the message back to wait, as it came; it's no error value.
#[allow(clippy::result_large_err)]
fn ready(
    node: &Node,
    peer: &PublicIdentity,
    m: AppMessage,
    peer_acks: Option<bool>,
) -> std::result::Result<Option<AppMessage>, AppMessage> {
    let shared = &*node.shared;
    match (m, peer_acks) {
        (m @ AppMessage::Tracked { .. }, None) => Err(m),
        (AppMessage::Tracked { id, inner }, Some(acks)) => {
            // A withdrawal a newer registration or hint replaced (N3-1):
            // it may still sit in this session's queue, ahead of or behind
            // the registration, but it no longer goes.
            if crate::grant::is_withdrawal(&inner) && !shared.delivery(|d| d.holds(peer, id)) {
                return Ok(None);
            }
            let features = lock(&shared.peer_features).get(peer).copied();
            // A receipt as the switch and this session's `Hello` now allow.
            let inner = match *inner {
                AppMessage::Receipt(b) => {
                    match node.receipt_ready(peer, features.unwrap_or(0), b) {
                        Ok(b) => Box::new(AppMessage::Receipt(b)),
                        Err(instead) => {
                            shared.delivery(|d| d.forget(peer, id));
                            return Ok(instead);
                        }
                    }
                }
                inner => Box::new(inner),
            };
            let feature = needs(&inner);
            let readable = feature == 0 || features.is_some_and(|f| f & feature != 0);
            if !readable {
                shared.delivery(|d| d.forget(peer, id));
                return Ok(None);
            }
            if acks {
                Ok(Some(AppMessage::Tracked { id, inner }))
            } else {
                shared.delivery(|d| d.forget(peer, id));
                // Sent plain is as delivered as it gets with this peer.
                if let AppMessage::Mailbox(m) = &*inner {
                    shared.mail_delivered(peer, m);
                }
                Ok(Some(*inner))
            }
        }
        (m, _) => Ok(Some(m)),
    }
}

/// What frames from untrusted peers may hold at once, across every
/// session: four maximal frames. Past it their frames are refused (and the
/// session ends) until some are handled; trusted peers are unaffected.
const UNTRUSTED_BUDGET: usize = 4 * MAX_FRAME;
/// Message requests a session keeps to try again once the pace allows,
/// and how long it waits between tries.
const REQUEST_DEFERRED: usize = 8;
const REQUEST_DEFERRED_BYTES: usize = 256 * 1024;
const REQUEST_RETRY_MIN: Duration = Duration::from_millis(50);
const REQUEST_RETRY_MAX: Duration = Duration::from_secs(1);
/// What a trusted peer's frame is given before its bytes arrive; past it
/// the buffer grows with them.
const TRUSTED_PREALLOC: usize = 64 * 1024;
/// An untrusted peer's frame that stops arriving for this long ends the
/// session. Cover traffic on a metered link spaces frames 10 s apart, and
/// each onion hop adds its own spacing, so a live transfer never pauses
/// this long.
const UNTRUSTED_STALL: Duration = Duration::from_secs(120);
/// The slowest average an untrusted peer's frame may arrive at (bytes per
/// second), past the first [`UNTRUSTED_STALL`]: a 16 MiB frame then has
/// about 70 minutes, so holding the whole budget costs a sender about
/// 16 KiB/s for as long as it holds it. Low enough for a message request
/// through an onion circuit paced by cover traffic on mobile data.
const UNTRUSTED_MIN_RATE: usize = 4 * 1024;

/// A frame a session's reader has read, keeping its share of the untrusted
/// budget until handled.
pub(crate) struct Inbound {
    pub(crate) bytes: Vec<u8>,
    _held: Option<Held>,
}

/// Bytes counted against [`UNTRUSTED_BUDGET`], given back on drop.
struct Held {
    shared: Arc<Shared>,
    n: usize,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.shared
            .untrusted_held
            .fetch_sub(self.n, Ordering::Relaxed);
    }
}

/// Reads a session's next frame; `Ok(None)` on clean end of stream.
///
/// Authentication alone is cheap (anyone can make an identity), so frames
/// from a peer `trusted` says no to, asked once each frame's length is in,
/// are read a step at a time against [`UNTRUSTED_BUDGET`] and must keep
/// arriving (see [`UNTRUSTED_STALL`]). Without this a stranger could
/// announce maximal frames on many sessions and make us hold them forever.
pub(crate) async fn read_inbound<R: AsyncRead + Unpin>(
    shared: &Arc<Shared>,
    rd: &mut R,
    trusted: impl Fn() -> bool,
) -> Result<Option<Inbound>> {
    let Some(len) = read_len(rd, MAX_FRAME).await? else {
        return Ok(None);
    };
    if trusted() {
        // Grown as the bytes arrive, not all at once on the length's word:
        // a contact announcing a maximal frame and sending nothing holds
        // no more than it sent.
        let mut bytes = Vec::with_capacity(len.min(TRUSTED_PREALLOC));
        let got = tokio::io::AsyncReadExt::read_to_end(
            &mut tokio::io::AsyncReadExt::take(&mut *rd, len as u64),
            &mut bytes,
        )
        .await?;
        if got != len {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
        }
        return Ok(Some(Inbound { bytes, _held: None }));
    }
    let mut held = Held {
        shared: shared.clone(),
        n: 0,
    };
    // A whole frame must also come at a minimum average rate: with only
    // the stall limit, one byte every couple of minutes kept a frame's
    // share of the budget held for as long as the sender liked, and a few
    // such frames shut every other stranger out.
    let whole = UNTRUSTED_STALL.max(Duration::from_secs(
        u64::try_from(len / UNTRUSTED_MIN_RATE).unwrap_or(u64::MAX),
    ));
    let bytes = tokio::time::timeout(
        whole,
        read_body_metered(rd, len, UNTRUSTED_STALL, |step| {
            let taken = shared.untrusted_held.fetch_add(step, Ordering::Relaxed) + step;
            held.n += step;
            taken <= UNTRUSTED_BUDGET
        }),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "frame too slow"))??;
    Ok(Some(Inbound {
        bytes,
        _held: Some(held),
    }))
}

/// Inbound connections in their handshake at once, and from one source.
/// Each can sit for the handshake timeout without sending a byte.
const MAX_HANDSHAKING: usize = 256;
const MAX_HANDSHAKING_PER_SOURCE: usize = 16;
/// The pause after a failed accept (see `listen`).
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// How long after a session starts its setup messages skip the cover-traffic
/// schedule.
const SETUP_BURST: Duration = Duration::from_secs(5);

/// How long a session ended locally may take to send its last revocation.
const LAST_WORDS: Duration = Duration::from_secs(1);

/// How long a young session that ended waits for a twin (see
/// `spawn_session`) before it counts as a disconnection.
const TWIN_GRACE: Duration = Duration::from_millis(500);

/// Message requests (contacts nobody accepted, approved or blocked) kept
/// at once. Every fresh identity that completes a handshake becomes one,
/// so without a bound a stranger could grow the contact book, and the
/// work every probe and beacon does with it, for as long as it liked.
/// Past it the request least recently heard from goes, with its
/// conversation, as if the user had deleted it.
pub const MAX_REQUESTS: usize = 256;

/// Sessions with one peer starting this close together are duplicates.
const DUPLICATE_WINDOW_MS: u64 = 5_000;

/// Sessions with strangers at once, and from one network (an IPv4
/// address, an IPv6 /64; radio links count as one). Under the `Anyone`
/// policy each fresh identity that completes a handshake would otherwise
/// keep a session, and a socket, for good. Past the limit a stranger is
/// refused after its handshake; what it sends waits on its side, and
/// gets through on a later try.
pub const MAX_STRANGERS: usize = 64;
pub const MAX_STRANGERS_PER_SOURCE: usize = 4;
/// A stranger's session ends after this long without application
/// traffic (anything but cover) either way.
pub const STRANGER_IDLE: Duration = Duration::from_secs(5 * 60);
/// Places past [`MAX_STRANGERS`] (in all, and from one network) for a
/// new device of ours that comes to link while a link code is out: one
/// stranger's crowd mustn't keep the user from adding a device. A session
/// let in there must have become one of our devices within
/// [`LINK_GRACE`], or it ends.
pub const MAX_LINKING: usize = 4;
pub const MAX_LINKING_PER_SOURCE: usize = 2;
pub const LINK_GRACE: Duration = Duration::from_secs(30);

/// A stranger's place (see [`Node::admit`]), held while its session runs
/// as a stranger's.
pub(crate) struct StrangerPass {
    _place: Pass,
    /// Let in past the limit to link a device (see [`MAX_LINKING`]).
    linking: bool,
}

/// Messages waiting for a peer that isn't mutually approved are tried
/// again after this, then after twice as long each time up to
/// [`RETRY_MAX`], at most [`RETRIES`] times (about 8 hours in all).
const RETRY_AFTER: Duration = Duration::from_secs(30);
const RETRY_MAX: Duration = Duration::from_secs(30 * 60);
const RETRIES: usize = 20;
const RETRY_DIAL: Duration = Duration::from_secs(30);

/// What a session runs over, as far as addresses go.
#[derive(Clone, Copy)]
enum Over {
    /// A main-endpoint QUIC connection: the peer's outside address is
    /// worth telling it.
    Quic(SocketAddr),
    /// Our standby endpoint: what the peer reports seeing is the standby
    /// network's address, not ours.
    Standby,
    Other,
}

/// When bytes from the peer last arrived on a session, partial frames
/// included, shared with the session's reader task.
#[derive(Clone)]
struct Heard {
    t0: tokio::time::Instant,
    /// Milliseconds after `t0`.
    at_ms: Arc<AtomicU64>,
}

impl Heard {
    fn new() -> Self {
        Self {
            t0: tokio::time::Instant::now(),
            at_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    fn last(&self) -> tokio::time::Instant {
        self.t0 + Duration::from_millis(self.at_ms.load(Ordering::Relaxed))
    }

    /// `inner`, noting here whenever bytes arrive on it.
    fn reader<R>(&self, inner: R) -> HeardReader<R> {
        HeardReader {
            inner,
            heard: self.clone(),
        }
    }
}

struct HeardReader<R> {
    inner: R,
    heard: Heard,
}

impl<R: AsyncRead + Unpin> AsyncRead for HeardReader<R> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let r = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            let ms = this.heard.t0.elapsed().as_millis() as u64;
            this.heard.at_ms.store(ms, Ordering::Relaxed);
        }
        r
    }
}

/// Resolves when `lease` has passed since `last_rx`; never without a lease.
async fn lease_expired(lease: Option<Duration>, last_rx: tokio::time::Instant) {
    match lease {
        Some(l) => tokio::time::sleep_until(last_rx + l).await,
        None => std::future::pending().await,
    }
}

/// [`blocking`] for a change from a peer we accepted. Others' changes are
/// bounded and paced, or ignored outright (see `request_may_write`), and
/// handing off the worker costs more than they do: they run in place.
fn blocking_for<R>(accepted: bool, f: impl FnOnce() -> R) -> R {
    if accepted { blocking(f) } else { f() }
}

/// Runs `f`, which reads and writes history (blocking file I/O under the
/// history lock), so that it doesn't hold up the runtime's other tasks:
/// on a multi-threaded runtime, the worker's other tasks move to another
/// thread meanwhile. One busy conversation then can't stall every other
/// session.
fn blocking<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(f),
        _ => f(),
    }
}

/// A change of cover rate that takes effect at the session's next tick.
#[derive(Clone, Copy, Debug)]
struct RateChange {
    /// The new period.
    period: Option<Duration>,
    /// Whether that tick carries a new `Paths`.
    announce: bool,
}

/// The next tick of `t` (never, without one): the instant it was due.
async fn tick(t: &mut Option<tokio::time::Interval>) -> tokio::time::Instant {
    match t {
        Some(t) => t.tick().await,
        None => std::future::pending().await,
    }
}

/// How long until a beat every `period` is due, when the device slept since
/// the last one: `wall` passed on the clock, but only `timers` on ours.
/// Soon counts as now, as the device may be asleep again by then. `None`
/// if it didn't sleep: the timer is right.
fn after_sleep(period: Duration, wall: Duration, timers: Duration) -> Option<Duration> {
    if wall.checked_sub(timers)? < Duration::from_secs(1) {
        return None;
    }
    let left = period.saturating_sub(wall);
    Some(if left < period / 4 {
        Duration::ZERO
    } else {
        left
    })
}

/// A ticker at `period` whose first tick is a period after `due`, the
/// instant the last tick was due: a change of rate keeps the grid.
pub(crate) fn ticker_from(due: tokio::time::Instant, period: Duration) -> tokio::time::Interval {
    let mut t = tokio::time::interval_at(due + period, period);
    t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    t
}

/// No Nagle delay, and dead links noticed within about a minute: a phone
/// that leaves Wi-Fi sends no FIN, and without this its session would look
/// alive (and block reaching it another way) for many minutes.
fn tune_tcp(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = socket2::SockRef::from(stream);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    #[cfg(unix)]
    let ka = ka.with_retries(3);
    let _ = sock.set_tcp_keepalive(&ka);
    // Unacknowledged writes (cover traffic) fail after this long.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let _ = sock.set_tcp_user_timeout(Some(Duration::from_secs(60)));
}

/// A default device name: the host name, else "device".
fn device_name() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "device".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use threnody_core::message::FEATURE_RECEIPTS;

    #[test]
    fn a_beat_missed_asleep_goes_on_waking() {
        let s = Duration::from_secs;
        // Awake: the timer is right, however long ago the last beat was.
        assert_eq!(after_sleep(s(30), s(25), s(25)), None);
        // The clock was set back, or runs a little ahead.
        assert_eq!(after_sleep(s(30), s(0), s(25)), None);
        assert_eq!(
            after_sleep(s(30), Duration::from_millis(25_500), s(25)),
            None
        );
        // Asleep: overdue or nearly due goes now, else when it is due.
        assert_eq!(after_sleep(s(30), s(300), s(2)), Some(s(0)));
        assert_eq!(after_sleep(s(30), s(29), s(2)), Some(s(0)));
        assert_eq!(after_sleep(s(30), s(10), s(2)), Some(s(20)));
    }

    fn test_node() -> (tempfile::TempDir, Node) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path());
        let identity = home.create_identity(None).unwrap();
        let (node, _rx) = Node::new(NodeConfig {
            home,
            identity,
            policy: AcceptPolicy::Anyone,
            constant_rate: None,
            tunnel_port: None,
        })
        .unwrap();
        (dir, node)
    }

    #[tokio::test]
    async fn a_group_calls_members_are_in_a_call_with_us() {
        let (_d, node) = test_node();
        let member = Identity::generate().public();
        let other = Identity::generate().public();
        assert!(!node.in_call_with(&member));
        if !node.group_call_rang([1; 16], 7, member, [2; 32], None, false) {
            // A build without call media doesn't ring.
            return;
        }
        // Ringing isn't being in a call.
        assert!(!node.in_call_with(&member));
        node.join_group_call(7, false).unwrap();
        assert!(node.in_call_with(&member));
        assert!(!node.in_call_with(&other));
        node.leave_group_call(7);
        assert!(!node.in_call_with(&member));
    }

    #[test]
    fn prekey_hand_overs_are_kept_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path());
        let identity = home.create_identity(None).unwrap();
        let open = |identity: Identity| {
            Node::new(NodeConfig {
                home: Home::new(dir.path()),
                identity,
                policy: AcceptPolicy::Anyone,
                constant_rate: None,
                tunnel_port: None,
            })
            .unwrap()
            .0
        };
        let peer = Identity::generate().public();
        let node = open(home.load_identity(None).unwrap());
        node.shared.prekeys_given_now(peer);
        let at = lock(&node.shared.prekeys_given)[&peer];
        drop(node);
        let node = open(identity);
        assert_eq!(lock(&node.shared.prekeys_given).get(&peer), Some(&at));
    }

    fn receipt(delivered: &[u64], read: &[u64]) -> AppMessage {
        let b = threnody_core::receipt::Receipt {
            delivered: delivered.to_vec(),
            read: read.to_vec(),
        }
        .encode()
        .unwrap();
        AppMessage::Receipt(b)
    }

    #[test]
    fn ready_drops_receipts_for_a_peer_without_the_bit() {
        let (_dir, node) = test_node();
        let shared = &node.shared;
        let p = Identity::generate().public();
        let track = |m| shared.delivery(|d| d.track(&p, m, Tag::NONE));
        let text = || AppMessage::Text {
            sent_ms: 0,
            body: "hi".into(),
            expires_in_s: None,
            id: 3,
            quote: None,
            forwarded: false,
            preview: None,
            card: None,
        };

        // A peer whose fresh Hello lacks the bit (an older build, say):
        // the receipt left from an earlier session goes, unsent.
        lock(&shared.peer_features).insert(p, FEATURES & !FEATURE_RECEIPTS);
        assert!(matches!(
            ready(&node, &p, track(receipt(&[1], &[])), Some(true)),
            Ok(None)
        ));
        assert_eq!(node.unacked(&p), 0);
        let t = track(text());
        assert_eq!(ready(&node, &p, t.clone(), Some(true)), Ok(Some(t)));
        shared.delivery(|d| d.forget_peer(&p));

        // With the bit, it goes.
        lock(&shared.peer_features).insert(p, FEATURES);
        let r = track(receipt(&[1], &[]));
        assert_eq!(ready(&node, &p, r.clone(), Some(true)), Ok(Some(r)));
        assert_eq!(node.unacked(&p), 1);
    }

    /// N3-1: a withdrawal dropped from the queue (a newer registration
    /// replaced it) doesn't go, even from a session's queue it was already
    /// put in.
    #[test]
    fn a_replaced_withdrawal_does_not_go() {
        let (_dir, node) = test_node();
        let shared = &node.shared;
        let p = Identity::generate().public();
        lock(&shared.peer_features).insert(p, FEATURES);
        let empty = threnody_core::push::PushReg(None).encode().unwrap();
        let w = shared.delivery(|d| d.track(&p, AppMessage::Push(empty), Tag::NONE));
        assert_eq!(ready(&node, &p, w.clone(), Some(true)), Ok(Some(w.clone())));
        shared.delivery(|d| d.drop_withdrawals(&p, |m| matches!(m, AppMessage::Push(_))));
        assert_eq!(ready(&node, &p, w, Some(true)), Ok(None));
    }

    #[test]
    fn a_receipt_for_a_downgraded_peer_keeps_its_reads() {
        // Queued as a Receipt by the bits of an earlier session; this
        // session's Hello has `Read` only: the reads go as a `Read`.
        let (_dir, node) = test_node();
        let shared = &node.shared;
        let p = Identity::generate().public();
        let m = shared.delivery(|d| d.track(&p, receipt(&[1], &[2, 3]), Tag::NONE));
        lock(&shared.peer_features).insert(p, FEATURES & !FEATURE_RECEIPTS);
        let Ok(Some(AppMessage::Read { ids, .. })) = ready(&node, &p, m, Some(true)) else {
            panic!("expected a Read");
        };
        assert_eq!(ids, [2, 3]);
        assert_eq!(node.unacked(&p), 0, "not tracked any more");
    }

    #[test]
    fn reads_off_leave_tracked_receipts_with_deliveries_only() {
        let (_dir, node) = test_node();
        let shared = &node.shared;
        let p = Identity::generate().public();
        lock(&shared.peer_features).insert(p, FEATURES);
        let both = shared.delivery(|d| d.track(&p, receipt(&[1], &[2]), Tag::NONE));
        let read = shared.delivery(|d| d.track(&p, receipt(&[], &[4]), Tag::NONE));

        // Switched off while one is in a session's queue: what goes then
        // has no reads (read implies delivered).
        shared.receipts(|o| o.reads_on = false);
        assert_eq!(
            ready(&node, &p, both.clone(), Some(true)),
            Ok(Some(AppMessage::Tracked {
                id: tracked_id(&both),
                inner: Box::new(receipt(&[1, 2], &[])),
            }))
        );

        // Switched off properly: what waits for the next session is
        // rewritten too, so a later switch back on can't send it.
        shared.receipts(|o| o.reads_on = true);
        node.set_send_read_receipts(false);
        node.set_send_read_receipts(true);
        let resent = shared.delivery(|d| d.resend(&p));
        let inner: Vec<AppMessage> = resent
            .into_iter()
            .map(|m| match m {
                AppMessage::Tracked { inner, .. } => *inner,
                m => m,
            })
            .collect();
        assert_eq!(inner, [receipt(&[1, 2], &[]), receipt(&[4], &[])]);
        let _ = read;
    }

    fn tracked_id(m: &AppMessage) -> u64 {
        match m {
            AppMessage::Tracked { id, .. } => *id,
            _ => 0,
        }
    }
}
