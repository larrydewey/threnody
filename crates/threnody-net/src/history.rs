//! Sending text to accounts, and recording history (spec §6.1, §6.4).

use std::collections::{HashMap, HashSet};
use std::time::Duration;
use threnody_core::message::DeleteMode;
use threnody_core::notice::Notice;

use threnody_core::history::{ConversationId, Entry, FileNote, History, Hit, Query};
use threnody_core::{AppMessage, LinkPreview, PublicIdentity, now_ms};

use threnody_core::message::{
    Clip, FEATURE_READ, FEATURE_RECEIPTS, FEATURE_TIMER_OFF, FEATURE_TYPING, Mention, Quote,
};

use crate::delivery::{Tag, needs};
use crate::error::{NetError, Result};
use crate::node::{Event, Node, lock};
use crate::receipts::read_messages;

/// A week: the usual choice when the user turns disappearing messages on.
pub const WEEK_S: u32 = 7 * 24 * 3600;
/// What an incoming entry's `read_ms` holds once we reported it read.
const REPORTED: u64 = 1;

/// A random non-zero id for an outgoing history entry.
pub fn local_id() -> u64 {
    u64::from_le_bytes(threnody_core::crypto::random_bytes()).max(1)
}

/// How often expired messages are swept from disk.
pub const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// What happened to one outgoing message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SendReport {
    pub live: usize,
    pub sealed: usize,
    /// Held until a session with the device comes up.
    pub queued: usize,
}

/// A file to send, with what goes with it.
#[derive(Clone, Debug, Default)]
pub struct OutgoingFile {
    pub name: String,
    pub data: Vec<u8>,
    /// Where it is on this device, recorded in history.
    pub location: Option<String>,
    /// Show it covered until opened.
    pub sensitive: bool,
    /// Text sent with it (empty if none).
    pub caption: String,
    /// Shared by files sent together (0 = alone); see [`album_id`].
    pub album: u64,
    /// A voice or video message recorded in the app.
    pub clip: Option<Clip>,
    /// Forwarded from another chat.
    pub forwarded: bool,
}

/// What a recorded message carries besides its text.
#[derive(Clone, Debug, Default)]
pub struct Extras {
    pub quote: Option<Quote>,
    pub mentions: Vec<Mention>,
    pub forwarded: bool,
    /// A card for a link in the text (sent only if it fits the text, see
    /// [`LinkPreview::for_text`]).
    pub preview: Option<LinkPreview>,
    /// A card (Appendix V) the text stands for.
    pub card: Option<threnody_core::card::Card>,
}

/// An entry recorded at `now`; `timer` is the message's own expiry in
/// seconds.
#[allow(clippy::too_many_arguments)]
fn new_entry(
    now: u64,
    device: [u8; 32],
    outgoing: bool,
    text: &str,
    offline: bool,
    timer: Option<u32>,
    remote_id: u64,
    extras: Extras,
) -> Entry {
    // A card with a time of its own goes then, or with the chat's
    // timer if that comes first.
    let card_expiry = extras
        .card
        .as_ref()
        .filter(|c| c.expires_in_s != 0)
        .map(|c| now + u64::from(c.expires_in_s) * 1000);
    let expires_at_ms = match (timer.map(|s| now + u64::from(s) * 1000), card_expiry) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    Entry {
        at_ms: now,
        outgoing,
        device,
        text: text.to_owned(),
        offline,
        expires_at_ms,
        file: None,
        local_id: 0,
        delivered: false,
        recipients: 0,
        delivered_to: Vec::new(),
        remote_id,
        edited_ms: 0,
        read_ms: 0,
        reactions: Vec::new(),
        quote: extras.quote,
        mentions: extras.mentions,
        poll: None,
        forwarded: extras.forwarded,
        list: None,
        ticked_ms: 0,
        preview: extras.preview,
        card: extras.card,
        notice: None,
    }
}

/// A fresh album id for files sent together.
pub fn album_id() -> u64 {
    local_id()
}

/// What [`Node::record_incoming`] did with a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Recorded {
    /// Recorded (or nothing to record): it shows.
    New,
    /// A copy of a text already recorded: it doesn't show again.
    Duplicate,
    /// It couldn't be stored (a full disk, no file descriptors left).
    Failed,
    /// A message request past what one request keeps (see
    /// [`REQUEST_ENTRIES`]): taken, but neither stored nor shown.
    Dropped,
    /// A message request while requests arrive faster than they are
    /// stored (see [`REQUESTS_PER_SECOND`]): not taken now.
    Later,
}

/// Of a message request (from someone not accepted), at most this much
/// text is kept: requests are read before anyone accepts them, and a
/// sender who wants to say more can once accepted. Longer texts are cut,
/// with an ellipsis.
pub const REQUEST_TEXT: usize = 2048;
/// At most this many messages of one request are kept, and at most
/// [`REQUEST_BYTES`] of their text; later ones are taken (so they aren't
/// sent again) but neither stored nor shown until the request is accepted.
pub const REQUEST_ENTRIES: usize = 20;
pub const REQUEST_BYTES: usize = 16 * 1024;
/// Message requests stored per second at most, across every sender, with
/// bursts of [`REQUEST_BURST`]: storing them never crowds out contacts'
/// messages. Those beyond wait with their senders. Only what is stored
/// counts: a copy already here, or a request past what it keeps, takes
/// nothing.
pub const REQUESTS_PER_SECOND: f64 = 10.0;
pub const REQUEST_BURST: f64 = 30.0;
/// Of those, what the senders behind one source share (an IPv4 address
/// or an IPv6 /64, as the strangers' session limit counts them), so one
/// source can't take the whole pace.
pub const REQUESTS_PER_NETWORK: f64 = 2.0;
pub const REQUEST_NETWORK_BURST: f64 = 3.0;
/// And what the sources in one wider network share (an IPv4 /24, an IPv6
/// /48), so many addresses of one network can't either: a few wider
/// networks together can still take the whole pace, as with any cap on
/// it (see Appendix A).
pub const REQUESTS_PER_WIDE_NETWORK: f64 = 4.0;
pub const REQUEST_WIDE_NETWORK_BURST: f64 = 6.0;
/// What everyone behind one relay shares (identities behind a relay cost
/// nothing, so they share it), and what all relayed requests share: it
/// takes six relays or more to fill the whole of it.
pub const REQUESTS_PER_RELAY: f64 = 1.0;
pub const REQUEST_RELAY_BURST: f64 = 3.0;
pub const REQUESTS_RELAYED: f64 = 6.0;
pub const REQUEST_RELAYED_BURST: f64 = 12.0;
/// What requests of unknown source (from a mailbox) share, and what
/// deletions from requests share, each.
pub const REQUESTS_UNKNOWN: f64 = 5.0;
pub const REQUEST_UNKNOWN_BURST: f64 = 10.0;
/// Shares tracked at once; past it, the one that has waited longest is
/// forgotten (and starts full again).
const REQUEST_NETWORKS: usize = 1024;

/// Where a message request came from, for its shares of the pace (see
/// [`REQUESTS_PER_NETWORK`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum RequestNet {
    /// An IPv4 address or an IPv6 /64 (`gate::Source`).
    Ip(std::net::IpAddr),
    /// Relayed through this peer.
    Via([u8; 32]),
}

/// One share of the pace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Share {
    Ip(std::net::IpAddr),
    Wide([u8; 8]),
    Relay([u8; 32]),
    Relayed,
    Unknown,
    Deletions,
}

impl Share {
    fn rate(self) -> (f64, f64) {
        match self {
            Share::Ip(_) => (REQUESTS_PER_NETWORK, REQUEST_NETWORK_BURST),
            Share::Wide(_) => (REQUESTS_PER_WIDE_NETWORK, REQUEST_WIDE_NETWORK_BURST),
            Share::Relay(_) => (REQUESTS_PER_RELAY, REQUEST_RELAY_BURST),
            Share::Relayed => (REQUESTS_RELAYED, REQUEST_RELAYED_BURST),
            Share::Unknown | Share::Deletions => (REQUESTS_UNKNOWN, REQUEST_UNKNOWN_BURST),
        }
    }
}

/// The wider network `ip` is in: an IPv4 /24 or an IPv6 /48.
fn wide(ip: std::net::IpAddr) -> [u8; 8] {
    let mut out = [0u8; 8];
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => out[1..4].copy_from_slice(&v4.octets()[..3]),
        std::net::IpAddr::V6(v6) => {
            out[0] = 6;
            out[1..7].copy_from_slice(&v6.octets()[..6]);
        }
    }
    out
}

/// What a request takes the pace for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequestKind {
    /// A text or file offer, arriving from `net` (if known).
    Message(Option<RequestNet>),
    /// A deletion of its own messages.
    Deletion,
}

/// The shares a request takes from.
fn shares(kind: RequestKind) -> Vec<Share> {
    match kind {
        RequestKind::Deletion => vec![Share::Deletions],
        RequestKind::Message(None) => vec![Share::Unknown],
        RequestKind::Message(Some(RequestNet::Ip(ip))) => {
            vec![Share::Ip(ip), Share::Wide(wide(ip))]
        }
        RequestKind::Message(Some(RequestNet::Via(r))) => vec![Share::Relay(r), Share::Relayed],
    }
}

/// A token bucket.
#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    at: std::time::Instant,
}

impl Bucket {
    fn full(burst: f64, now: std::time::Instant) -> Self {
        Self {
            tokens: burst,
            at: now,
        }
    }

    fn refill(&mut self, rate: f64, burst: f64, now: std::time::Instant) {
        let earned = now.saturating_duration_since(self.at).as_secs_f64() * rate;
        self.tokens = (self.tokens + earned).min(burst);
        self.at = now;
    }
}

/// The pace at which message requests are stored (see
/// [`REQUESTS_PER_SECOND`]): one bucket for all, and one per share.
#[derive(Debug)]
pub(crate) struct RequestPace {
    all: Bucket,
    nets: HashMap<Share, Bucket>,
}

impl Default for RequestPace {
    fn default() -> Self {
        Self {
            all: Bucket::full(REQUEST_BURST, std::time::Instant::now()),
            nets: HashMap::new(),
        }
    }
}

impl RequestPace {
    /// The tokens `share` has now (full if it isn't tracked).
    fn tokens(&mut self, share: Share, now: std::time::Instant) -> f64 {
        let (rate, burst) = share.rate();
        self.nets.get_mut(&share).map_or(burst, |b| {
            b.refill(rate, burst, now);
            b.tokens
        })
    }

    /// Whether one more request of `kind` may be stored now. Takes
    /// nothing: [`RequestPace::spend`] does, once it is stored.
    pub(crate) fn ready(&mut self, kind: RequestKind) -> bool {
        self.wait(kind).is_zero()
    }

    /// How long until [`RequestPace::ready`] could say yes.
    pub(crate) fn wait(&mut self, kind: RequestKind) -> std::time::Duration {
        let now = std::time::Instant::now();
        self.all.refill(REQUESTS_PER_SECOND, REQUEST_BURST, now);
        let short = |tokens: f64, rate: f64| {
            std::time::Duration::from_secs_f64((1.0 - tokens).max(0.0) / rate)
        };
        let mut w = short(self.all.tokens, REQUESTS_PER_SECOND);
        for share in shares(kind) {
            let t = self.tokens(share, now);
            w = w.max(short(t, share.rate().0));
        }
        w
    }

    /// Counts one request of `kind` stored.
    pub(crate) fn spend(&mut self, kind: RequestKind) {
        let now = std::time::Instant::now();
        self.all.refill(REQUESTS_PER_SECOND, REQUEST_BURST, now);
        self.all.tokens = (self.all.tokens - 1.0).max(-REQUEST_BURST);
        for share in shares(kind) {
            if !self.nets.contains_key(&share) && self.nets.len() >= REQUEST_NETWORKS {
                // Forget the one that has waited longest.
                if let Some(k) = self.nets.iter().min_by_key(|(_, b)| b.at).map(|(k, _)| *k) {
                    self.nets.remove(&k);
                }
            }
            let (rate, burst) = share.rate();
            let b = self
                .nets
                .entry(share)
                .or_insert_with(|| Bucket::full(burst, now));
            b.refill(rate, burst, now);
            b.tokens = (b.tokens - 1.0).max(-burst);
        }
    }
}

/// Roughly what `e` takes of a request's budget: its text, file name,
/// quote, link card (picture included) and card.
fn entry_bytes(e: &Entry) -> usize {
    e.text.len()
        + e.file.as_ref().map_or(0, |f| f.name.len())
        + e.quote.as_ref().map_or(0, |q| q.text.len())
        + e.preview.as_ref().map_or(0, |p| {
            p.url.len() + p.title.len() + p.description.len() + p.site.len() + p.image.len()
        })
        + e.card
            .as_ref()
            .and_then(|c| c.encode().ok())
            .map_or(0, |c| c.len())
}

/// Whether a message request whose history is `h` may keep one more entry
/// of `adding` bytes (see [`REQUEST_ENTRIES`], [`REQUEST_BYTES`]).
fn request_room(h: &History, adding: usize) -> bool {
    let (count, bytes) = h
        .entries()
        .iter()
        .filter(|e| !e.outgoing)
        .fold((0, 0), |(n, b), e| (n + 1, b + entry_bytes(e)));
    count < REQUEST_ENTRIES && bytes + adding <= REQUEST_BYTES
}

/// A message request's text or file offer as the app is told of it: no
/// more text or caption than is stored (see [`REQUEST_TEXT`]), without
/// the link card it doesn't keep.
pub(crate) fn as_stored_request(msg: AppMessage) -> AppMessage {
    match msg {
        AppMessage::Text {
            sent_ms,
            body,
            expires_in_s,
            id,
            quote,
            forwarded,
            card,
            ..
        } => AppMessage::Text {
            sent_ms,
            body: bounded_request_text(&body).into_owned(),
            expires_in_s,
            id,
            quote: quote.map(|q| Quote::new(q.id, q.author, &q.text)),
            forwarded,
            preview: None,
            card,
        },
        AppMessage::Offer(bytes) => match threnody_core::transfer::Offer::decode(&bytes) {
            Ok(mut o) if o.caption.len() > REQUEST_TEXT => {
                o.caption = bounded_request_text(&o.caption).into_owned();
                o.encode()
                    .map_or(AppMessage::Offer(bytes), AppMessage::Offer)
            }
            _ => AppMessage::Offer(bytes),
        },
        m => m,
    }
}

/// `text` cut to at most [`REQUEST_TEXT`] bytes (on a character
/// boundary), with an ellipsis if anything was cut.
pub(crate) fn bounded_request_text(text: &str) -> std::borrow::Cow<'_, str> {
    if text.len() <= REQUEST_TEXT {
        return text.into();
    }
    let mut end = REQUEST_TEXT - '…'.len_utf8();
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end]).into()
}

impl Node {
    /// Whether we want `peer`'s messages: we accepted it, or another device
    /// of its account, or it's ours. Blocked peers never are.
    pub fn is_accepted(&self, peer: &PublicIdentity) -> bool {
        if self.is_own_device(peer) {
            return true;
        }
        let contacts = lock(&self.shared.contacts);
        let Some(c) = contacts.get(peer) else {
            return false;
        };
        if c.blocked {
            return false;
        }
        c.accepted
            || c.account.is_some_and(|a| {
                contacts
                    .iter()
                    .any(|o| o.account == Some(a) && o.accepted && !o.blocked)
            })
    }

    /// Whether `peer`'s message request has room for an entry of `adding`
    /// bytes (see [`REQUEST_ENTRIES`]); true for anyone accepted.
    pub(crate) fn request_has_room(&self, peer: &PublicIdentity, adding: usize) -> bool {
        self.is_accepted(peer)
            || self
                .history(self.conversation_for(peer))
                .is_ok_and(|h| request_room(&h, adding))
    }

    /// Whether a change from `from` to its conversation may be written now:
    /// always for one we accepted; for a message request, at the pace
    /// requests are stored (see [`REQUESTS_PER_SECOND`]), counted with
    /// [`RequestPace::spend`] only once something is written.
    pub(crate) fn request_may_write(&self, from: &PublicIdentity) -> bool {
        self.is_accepted(from) || lock(&self.shared.request_pace).ready(RequestKind::Deletion)
    }

    /// Deletes messages (by [`Entry::message_id`]) from `peer`'s
    /// conversation, here and on our other devices. With `everyone`, our
    /// own messages among them are also deleted on the devices of `peer`'s
    /// account that support it, leaving a placeholder ("This message was
    /// deleted") there and here; with `no_trace` as well, none here, and
    /// none there where it hadn't been seen yet. Returns how many entries
    /// changed here.
    pub fn delete_messages(
        &self,
        peer: &PublicIdentity,
        ids: &[u64],
        everyone: bool,
        no_trace: bool,
    ) -> usize {
        let conv = self.conversation_for(peer);
        let me = *self.identity().as_bytes();
        let ours: Vec<u64> = self
            .history(conv)
            .map(|h| {
                h.entries()
                    .iter()
                    .filter(|e| e.outgoing && e.device == me && ids.contains(&e.local_id))
                    .map(|e| e.local_id)
                    .collect()
            })
            .unwrap_or_default();
        // Here and on our devices: "delete for me" leaves nothing; taking
        // our own back from everyone leaves "You deleted this message",
        // unless without a trace.
        let everyone = everyone && !ours.is_empty();
        let mine = if everyone && !no_trace {
            DeleteMode::Trace
        } else {
            DeleteMode::Remove
        };
        let gone = self.delete_local(conv, ids, mine);
        let msg = |ids: Vec<u64>, mode| AppMessage::Delete {
            conversation: conv.to_bytes(),
            ids,
            mode,
        };
        // Our other devices delete the same, whatever they are, and those
        // away now when they come back.
        for d in self.own_devices() {
            self.send_change(&d, &msg(ids.to_vec(), mine));
        }
        if everyone {
            let theirs = if no_trace {
                DeleteMode::NoTrace
            } else {
                DeleteMode::Trace
            };
            let devices: Vec<PublicIdentity> = match self.account_of(peer) {
                Some(a) => a.state().devices.iter().map(|(d, _)| *d).collect(),
                None => vec![*peer],
            };
            for d in devices {
                if d != self.identity() {
                    self.send_change(&d, &msg(ours.clone(), theirs));
                }
            }
        }
        gone
    }

    fn delete_local(&self, conv: ConversationId, ids: &[u64], mode: DeleteMode) -> usize {
        self.shared
            .home
            .delete_entries_as(self.identity_ref(), conv, now_ms(), mode, |e| {
                let id = e.message_id();
                id != 0 && ids.contains(&id)
            })
            .unwrap_or(0)
    }

    /// Deletes entries by time and device (for entries without an id, such
    /// as older ones or group messages): only here and on our devices'
    /// own copies, never for others.
    /// Remembered as deleted, so a sibling's transcript doesn't bring it
    /// back.
    pub fn delete_entry(&self, conv: ConversationId, at_ms: u64, device: [u8; 32]) -> usize {
        self.shared
            .home
            .forget_entries(self.identity_ref(), conv, now_ms(), |e| {
                e.at_ms == at_ms && e.device == device
            })
            .unwrap_or(0)
    }

    /// Handles a `Delete` from `from`: one of our devices deleting in a
    /// conversation, or a peer taking back its own messages.
    pub(crate) fn on_delete(
        &self,
        from: &PublicIdentity,
        conversation: &[u8],
        ids: &[u64],
        mode: DeleteMode,
    ) {
        if !self.request_may_write(from) {
            return;
        }
        let request = !self.is_accepted(from);
        let gone = if self.is_own_device(from) {
            match ConversationId::from_bytes(conversation) {
                // Our sibling's chat with *us* is our chat with it.
                Some(ConversationId::Peer(k)) if k == *self.identity().as_bytes() => {
                    self.delete_local(self.conversation_for(from), ids, mode)
                }
                Some(conv) => self.delete_local(conv, ids, mode),
                None => 0,
            }
        } else {
            // A peer only ever deletes for everyone: a placeholder stays,
            // unless it asked for none and we hadn't seen the message.
            let mode = if mode == DeleteMode::NoTrace {
                DeleteMode::NoTrace
            } else {
                DeleteMode::Trace
            };
            // Only messages that device's account sent us.
            let conv = self.conversation_for(from);
            let senders: Vec<[u8; 32]> = match self.account_of(from) {
                Some(a) => a
                    .state()
                    .devices
                    .iter()
                    .map(|(d, _)| *d.as_bytes())
                    .collect(),
                None => vec![*from.as_bytes()],
            };
            let theirs = |e: &Entry| {
                !e.outgoing
                    && senders.contains(&e.device)
                    && e.remote_id != 0
                    && ids.contains(&e.remote_id)
            };
            // Files among them: a file reached only one of our devices,
            // which passed its record on (see `sync`). A sibling that took
            // this deletion before that record would keep it, so ours
            // goes to them too.
            let files: Vec<u64> = self
                .history(conv)
                .map(|h| {
                    h.entries()
                        .iter()
                        .filter(|e| theirs(e) && e.file.is_some())
                        .map(|e| e.remote_id)
                        .collect()
                })
                .unwrap_or_default();
            let gone = self
                .shared
                .home
                .delete_entries_as(self.identity_ref(), conv, now_ms(), mode, theirs)
                .unwrap_or(0);
            if gone > 0 && !files.is_empty() {
                let msg = AppMessage::Delete {
                    conversation: conv.to_bytes(),
                    ids: files,
                    mode,
                };
                for d in self.own_devices() {
                    self.send_change(&d, &msg);
                }
            }
            gone
        };
        if request && gone > 0 {
            lock(&self.shared.request_pace).spend(RequestKind::Deletion);
        }
        if gone > 0 {
            self.emit(Event::MessagesDeleted {
                peer: *from,
                count: gone,
            });
        }
    }

    /// Edits one of our own messages to `peer` (by its id): here, on our
    /// other devices, and on the devices of `peer`'s account that support
    /// it. Returns false if there's no such message of ours.
    pub fn edit_message(&self, peer: &PublicIdentity, id: u64, body: &str) -> bool {
        let conv = self.conversation_for(peer);
        let me = *self.identity().as_bytes();
        let n = self
            .shared
            .home
            .edit_entries(self.identity_ref(), conv, now_ms(), body, |e| {
                e.outgoing && e.device == me && e.local_id == id && id != 0
            })
            .unwrap_or(0);
        if n == 0 {
            return false;
        }
        let msg = AppMessage::Edit {
            conversation: conv.to_bytes(),
            id,
            body: body.to_owned(),
        };
        for d in self.account_targets(peer) {
            self.send_change(&d, &msg);
        }
        true
    }

    /// Who reacts, as reactions record it: an account (so a person's
    /// devices are one reactor), else the device.
    pub fn reactor_of(&self, peer: &PublicIdentity) -> [u8; 32] {
        if *peer == self.identity() || self.is_own_device(peer) {
            return self.account().id().0;
        }
        self.account_of(peer)
            .map(|a| a.id().0)
            .or_else(|| {
                lock(&self.shared.contacts)
                    .get(peer)
                    .and_then(|c| c.account)
                    .map(|a| a.0)
            })
            .unwrap_or(*peer.as_bytes())
    }

    /// Pins (or with `pin` false, unpins) message `id` in `conv` on this
    /// device only (groups tell members themselves). Returns true if that
    /// changed anything.
    pub fn pin_in(&self, conv: ConversationId, id: u64, pin: bool) -> bool {
        self.shared
            .home
            .pin_entry(self.identity_ref(), conv, now_ms(), id, pin)
            .unwrap_or(false)
    }

    /// Sets when `conv`'s new messages notify, on this device.
    pub fn set_notify(
        &self,
        conv: ConversationId,
        n: threnody_core::history::Notify,
    ) -> Result<()> {
        self.shared
            .home
            .set_notify(self.identity_ref(), conv, now_ms(), n)
            .map_err(NetError::from)
    }

    /// Keeps what the user started writing in `conv` (empty: none), on
    /// this device.
    pub fn set_draft(&self, conv: ConversationId, draft: &str) -> Result<()> {
        self.shared
            .home
            .set_draft(self.identity_ref(), conv, now_ms(), draft)
            .map_err(NetError::from)
    }

    /// Notes to self: a chat with our own account, kept on all our
    /// devices (each sends what it writes there to the others).
    pub fn notes(&self) -> ConversationId {
        ConversationId::Peer(self.account().id().0)
    }

    /// Writes a note to self, optionally quoting an earlier one, or with a
    /// file (kept where it is on this device; the others get its record).
    pub fn write_note(&self, text: &str, quote: Option<Quote>, file: Option<FileNote>) {
        self.write_note_with(text, quote, file, None);
    }

    /// [`Node::write_note`], with a card for a link in `text`.
    pub fn write_note_with(
        &self,
        text: &str,
        quote: Option<Quote>,
        file: Option<FileNote>,
        preview: Option<LinkPreview>,
    ) {
        self.write_note_card(text, quote, file, preview, None);
    }

    /// [`Node::write_note_with`], or a note that is a card (Appendix V),
    /// whose text is then the card's fallback. A card that isn't one is
    /// dropped.
    pub fn write_note_card(
        &self,
        text: &str,
        quote: Option<Quote>,
        file: Option<FileNote>,
        preview: Option<LinkPreview>,
        card: Option<threnody_core::card::Card>,
    ) {
        // Our own note: nobody to view it once.
        let card = card
            .and_then(threnody_core::card::Card::clean)
            .map(|mut c| {
                c.flags &= !threnody_core::card::CARD_VIEW_ONCE;
                c
            });
        let fallback = card.as_ref().map(threnody_core::card::Card::fallback_text);
        let text = fallback.as_deref().unwrap_or(text);
        let preview = if card.is_some() {
            None
        } else {
            self.sendable_preview(preview, text)
        };
        let now = now_ms();
        let conv = self.notes();
        self.append(
            conv,
            Entry {
                at_ms: now,
                outgoing: true,
                device: *self.identity().as_bytes(),
                text: text.to_owned(),
                offline: false,
                expires_at_ms: self
                    .effective_timer(conv)
                    .map(|s| now + u64::from(s) * 1000),
                file,
                local_id: local_id(),
                // Nobody else to deliver to.
                delivered: true,
                recipients: 0,
                delivered_to: Vec::new(),
                remote_id: 0,
                edited_ms: 0,
                read_ms: 0,
                reactions: Vec::new(),
                quote,
                mentions: Vec::new(),
                poll: None,
                forwarded: false,
                list: None,
                ticked_ms: 0,
                preview,
                card,
                notice: None,
            },
        );
    }

    /// Sets `who`'s vote in poll `id` in `conv`, on this device; returns
    /// true if that changed anything.
    pub fn vote_in(&self, conv: ConversationId, id: u64, who: [u8; 32], choices: &[u32]) -> bool {
        self.shared
            .home
            .vote_entry(self.identity_ref(), conv, now_ms(), id, who, choices)
            .unwrap_or(false)
    }

    /// Closes poll `id` in `conv`, on this device, if `author` accepts the
    /// device that sent it; returns true if that changed anything.
    pub fn close_poll_in(
        &self,
        conv: ConversationId,
        id: u64,
        author: impl Fn(&[u8; 32]) -> bool,
    ) -> bool {
        self.shared
            .home
            .close_poll(self.identity_ref(), conv, now_ms(), id, author)
            .unwrap_or(false)
    }

    /// Pinned messages in `conv`, oldest pin first.
    pub fn pinned(&self, conv: ConversationId) -> Vec<Entry> {
        let Ok(h) = self.history(conv) else {
            return Vec::new();
        };
        h.pinned()
            .iter()
            .filter_map(|id| h.entries().iter().find(|e| e.message_id() == *id))
            .cloned()
            .collect()
    }

    /// Pins (or unpins) message `id` in our conversation with `peer`, for
    /// both sides: tells their devices and ours. Returns false if there's
    /// no such message.
    pub fn pin(&self, peer: &PublicIdentity, id: u64, pin: bool) -> bool {
        let conv = self.conversation_for(peer);
        let known = self
            .history(conv)
            .is_ok_and(|h| id != 0 && h.entries().iter().any(|e| e.message_id() == id));
        if !known {
            return false;
        }
        self.pin_in(conv, id, pin);
        let msg = AppMessage::Pin {
            conversation: conv.to_bytes(),
            id,
            pin,
        };
        for d in self.account_targets(peer) {
            self.send_change(&d, &msg);
        }
        true
    }

    /// `peer` (or one of our devices) pinned or unpinned message `id`.
    pub(crate) fn on_pin(&self, from: &PublicIdentity, conversation: &[u8], id: u64, pin: bool) {
        // Nor pinned by its sender, nor reacted to (see `on_react`).
        if !self.is_accepted(from) {
            return;
        }
        let Some(conv) = self.conversation_from(from, conversation) else {
            return;
        };
        if self.pin_in(conv, id, pin) {
            self.emit(Event::Pinned {
                peer: *from,
                id,
                pin,
            });
        }
    }

    /// The conversation a message from `from` names: ours with `from`, or
    /// for one of our own devices, the one it names (its chat with us
    /// being ours with it).
    fn conversation_from(
        &self,
        from: &PublicIdentity,
        conversation: &[u8],
    ) -> Option<ConversationId> {
        if !self.is_own_device(from) {
            return Some(self.conversation_for(from));
        }
        match ConversationId::from_bytes(conversation)? {
            ConversationId::Peer(k) if k == *self.identity().as_bytes() => {
                Some(self.conversation_for(from))
            }
            c => Some(c),
        }
    }

    /// Every device of `peer`'s account and our other devices, connected
    /// or not, except this one: where a change to our chat with `peer` goes.
    fn account_targets(&self, peer: &PublicIdentity) -> Vec<PublicIdentity> {
        let mut targets = self.own_devices();
        match self.account_of(peer) {
            Some(a) => targets.extend(a.state().devices.iter().map(|(d, _)| *d)),
            None => targets.push(*peer),
        }
        targets.sort_unstable_by_key(|p| *p.as_bytes());
        targets.dedup();
        targets.retain(|d| *d != self.identity());
        targets
    }

    /// Our account's other devices, connected or not.
    pub(crate) fn own_devices(&self) -> Vec<PublicIdentity> {
        let me = self.identity();
        self.account()
            .state()
            .devices
            .iter()
            .map(|(d, _)| *d)
            .filter(|d| *d != me)
            .collect()
    }

    /// Sends `msg`, a change to a conversation (a deletion, an edit, a
    /// reaction, a pin or a list), to device `d`. It is tracked, so it is
    /// sent again if lost. For a device that isn't connected it waits for
    /// its next session, and is also sealed for its mailboxes when we can,
    /// so it arrives even if we don't meet first; taking a change twice
    /// does nothing more, and a mailbox copy of one already taken is
    /// dropped (see `Delivery::seen_change`). A device that told us it can't read such changes
    /// is skipped; one we haven't heard from since starting gets it held,
    /// dropped then if it can't (see `needs`).
    pub(crate) fn send_change(&self, d: &PublicIdentity, msg: &AppMessage) {
        if self.lacks(d, needs(msg)) || self.send_tracked(d, msg.clone()).is_ok() {
            return;
        }
        self.hold(d, msg.clone(), Tag::NONE);
        if self.can_send_offline(d) {
            let _ = self.send_offline(d, msg);
        }
    }

    /// Adds (or with `add` false, takes away) our `emoji` on message `id`
    /// in our conversation with `peer`, whoever sent it; tells their
    /// devices and ours. Returns false if there's no such message.
    pub fn react(&self, peer: &PublicIdentity, id: u64, emoji: &str, add: bool) -> bool {
        if id == 0 || !threnody_core::history::valid_emoji(emoji) {
            return false;
        }
        let conv = self.conversation_for(peer);
        let me = self.reactor_of(&self.identity());
        let found = self
            .shared
            .home
            .load_history(self.identity_ref(), conv, now_ms())
            .is_ok_and(|h| h.entries().iter().any(|e| e.message_id() == id));
        if !found {
            return false;
        }
        let _ = self.shared.home.react_entries(
            self.identity_ref(),
            conv,
            now_ms(),
            me,
            emoji,
            add,
            |e| e.message_id() == id,
        );
        let msg = AppMessage::React {
            conversation: conv.to_bytes(),
            id,
            emoji: emoji.to_owned(),
            add,
        };
        for d in self.account_targets(peer) {
            self.send_change(&d, &msg);
        }
        true
    }

    /// Tells the devices of `peer`'s account we are (or aren't) typing in
    /// their conversation with us. Transient: not tracked, not sealed for
    /// mailboxes, and ignored by peers without [`FEATURE_TYPING`].
    pub fn set_typing(&self, peer: &PublicIdentity, active: bool) -> Result<()> {
        let msg = AppMessage::Typing { active };
        let devices: Vec<PublicIdentity> = match self.account_of(peer) {
            Some(a) if !self.is_own_device(peer) => {
                a.state().devices.iter().map(|(d, _)| *d).collect()
            }
            _ => vec![*peer],
        };
        let mut reached = false;
        for d in &devices {
            if !self.supports(d, FEATURE_TYPING) {
                continue;
            }
            if self.send(d, msg.clone()).is_ok() {
                reached = true;
            }
        }
        if reached {
            Ok(())
        } else {
            Err(NetError::NoRoute(format!(
                "{} (no session with a typing-capable peer)",
                peer.fingerprint()
            )))
        }
    }

    /// Adds or takes away `who`'s `emoji` on message `id` in `conv` (used
    /// for groups, whose reactions travel inside MLS). Returns true if it
    /// changed anything.
    pub fn apply_reaction(
        &self,
        conv: ConversationId,
        who: [u8; 32],
        id: u64,
        emoji: &str,
        add: bool,
    ) -> bool {
        id != 0
            && self
                .shared
                .home
                .react_entries(self.identity_ref(), conv, now_ms(), who, emoji, add, |e| {
                    e.message_id() == id
                })
                .unwrap_or(0)
                > 0
    }

    /// Handles a `React` from `from`: a peer reacting in our conversation,
    /// or one of our devices reacting (in `conversation`) as us.
    pub(crate) fn on_react(
        &self,
        from: &PublicIdentity,
        conversation: &[u8],
        id: u64,
        emoji: &str,
        add: bool,
    ) {
        // Someone not accepted reacts to nothing here: each reaction would
        // rewrite the conversation.
        if !self.is_accepted(from) {
            return;
        }
        let conv = if self.is_own_device(from) {
            match ConversationId::from_bytes(conversation) {
                Some(ConversationId::Peer(k)) if k == *self.identity().as_bytes() => {
                    self.conversation_for(from)
                }
                Some(c) => c,
                None => return,
            }
        } else {
            self.conversation_for(from)
        };
        let who = self.reactor_of(from);
        let n = self
            .shared
            .home
            .react_entries(self.identity_ref(), conv, now_ms(), who, emoji, add, |e| {
                e.message_id() == id && id != 0
            })
            .unwrap_or(0);
        if n > 0 {
            self.emit(Event::Reacted { peer: *from, id });
        }
    }

    /// Tells `peer`'s account we displayed the messages it sent us with
    /// the sender-ids `ids` (their `remote_id`s in our conversation): live
    /// to its connected devices, and to the device that sent each one, if
    /// it isn't connected, by a receipt that waits for it or goes sealed
    /// through mailboxes (see `receipts`). Each message is reported once
    /// (its `read_ms` here is set to 1, a flag that keeps no time). Nothing is sent with read
    /// receipts off, or to someone we haven't accepted. Messages from
    /// before this version first ran, or older than a mailbox keeps
    /// anything, are reported live only. Fails with `NoRoute` when nothing
    /// could go or wait, for the caller to try again later.
    pub fn report_read(&self, peer: &PublicIdentity, ids: &[u64]) -> Result<()> {
        if ids.is_empty()
            || self.is_own_device(peer)
            || !self.is_accepted(peer)
            || !self.send_read_receipts()
        {
            return Ok(());
        }
        let conv = self.conversation_for(peer);
        let now = now_ms();
        let since = self.shared.receipts(|o| o.since_ms);
        let wanted: HashSet<u64> = ids.iter().copied().filter(|i| *i != 0).collect();
        // Which are already reported, and which may wait for their device.
        let mut reported = HashSet::new();
        let mut queueable: Vec<(PublicIdentity, u64)> = Vec::new();
        if let Ok(h) = self.history(conv) {
            for e in h
                .entries()
                .iter()
                .filter(|e| !e.outgoing && wanted.contains(&e.remote_id))
            {
                if e.read_ms != 0 {
                    reported.insert(e.remote_id);
                } else if e.at_ms >= since
                    && now.saturating_sub(e.at_ms) < crate::receipts::MAX_AGE_MS
                    && let Ok(d) = PublicIdentity::from_bytes(&e.device)
                {
                    queueable.push((d, e.remote_id));
                }
            }
        }
        let mut seen = HashSet::new();
        let fresh: Vec<u64> = ids
            .iter()
            .copied()
            .filter(|i| wanted.contains(i) && !reported.contains(i) && seen.insert(*i))
            .collect();
        if fresh.is_empty() {
            return Ok(());
        }
        let conv_bytes = conv.to_bytes();
        let devices: Vec<PublicIdentity> = match self.account_of(peer) {
            Some(a) => a.state().devices.iter().map(|(d, _)| *d).collect(),
            None => vec![*peer],
        };
        let mut reached = HashSet::new();
        for d in &devices {
            // At most 512 ids a message: the receiver refuses more, and
            // that ends the session.
            let sent = if self.supports(d, FEATURE_RECEIPTS) {
                read_messages(FEATURE_RECEIPTS, &conv_bytes, &fresh)
                    .into_iter()
                    .all(|m| self.send_tracked(d, m).is_ok())
            } else if self.supports(d, FEATURE_READ) {
                read_messages(FEATURE_READ, &conv_bytes, &fresh)
                    .into_iter()
                    .all(|m| self.send(d, m).is_ok())
            } else {
                false
            };
            if sent {
                reached.insert(*d);
            }
        }
        let mut done: HashSet<u64> = if reached.is_empty() {
            HashSet::new()
        } else {
            fresh.iter().copied().collect()
        };
        // The device that sent each message, if it wasn't reached, gets
        // a receipt that waits for it.
        let mut by_device: Vec<(PublicIdentity, Vec<u64>)> = Vec::new();
        for (d, id) in queueable {
            if reached.contains(&d) || !fresh.contains(&id) {
                continue;
            }
            match by_device.iter_mut().find(|(x, _)| *x == d) {
                Some((_, v)) => v.push(id),
                None => by_device.push((d, vec![id])),
            }
        }
        for (d, these) in by_device {
            if self.queue_receipt(&d, &[], &these) {
                done.extend(these);
            }
        }
        if done.is_empty() {
            return Err(NetError::NoRoute(format!(
                "{} (no session with a read-receipt-capable peer)",
                peer.fingerprint()
            )));
        }
        // A flag, not a time: history at rest doesn't show when the user
        // read each message.
        let _ = self
            .shared
            .home
            .mark_read_entries(self.identity_ref(), conv, REPORTED, |e| {
                !e.outgoing && done.contains(&e.remote_id)
            });
        Ok(())
    }

    /// Handles a `Read` from `from`: it displayed our outgoing messages
    /// `ids` in our conversation with it; their "seen" ticks update.
    /// `conversation` is ours as the reader names it (after our account,
    /// not theirs), so like an edit's it says nothing here: the
    /// conversation is the one with `from`.
    /// A message request's are ignored, as its edits are: we sent it
    /// nothing to read.
    pub(crate) fn on_read(&self, from: &PublicIdentity, _conversation: &[u8], ids: &[u64]) {
        if self.is_own_device(from) || !self.is_accepted(from) {
            return;
        }
        let conv = self.conversation_for(from);
        let now = now_ms();
        let set: HashSet<u64> = ids.iter().copied().collect();
        let n = self
            .shared
            .home
            .mark_read_entries(self.identity_ref(), conv, now, |e| {
                e.outgoing && e.local_id != 0 && set.contains(&e.local_id)
            })
            .unwrap_or(0);
        if n > 0 {
            self.push_ticks(conv, ids);
            self.emit(Event::Read { peer: *from });
        }
    }

    /// Handles an `Edit` from `from`: one of our devices editing our own
    /// message, or a peer editing a message its account sent us.
    pub(crate) fn on_edit(&self, from: &PublicIdentity, conversation: &[u8], id: u64, body: &str) {
        // A message request's texts aren't edited: what it shows stays
        // within what a request keeps (see `record_incoming`).
        if !self.is_accepted(from) {
            return;
        }
        let n = if self.is_own_device(from) {
            let conv = match ConversationId::from_bytes(conversation) {
                Some(ConversationId::Peer(k)) if k == *self.identity().as_bytes() => {
                    self.conversation_for(from)
                }
                Some(c) => c,
                None => return,
            };
            // Our message, as any of our devices knows it.
            self.shared
                .home
                .edit_entries(self.identity_ref(), conv, now_ms(), body, |e| {
                    e.message_id() == id && id != 0
                })
                .unwrap_or(0)
        } else {
            let conv = self.conversation_for(from);
            let senders: Vec<[u8; 32]> = match self.account_of(from) {
                Some(a) => a
                    .state()
                    .devices
                    .iter()
                    .map(|(d, _)| *d.as_bytes())
                    .collect(),
                None => vec![*from.as_bytes()],
            };
            self.shared
                .home
                .edit_entries(self.identity_ref(), conv, now_ms(), body, |e| {
                    !e.outgoing && senders.contains(&e.device) && e.remote_id == id && id != 0
                })
                .unwrap_or(0)
        };
        if n > 0 {
            self.emit(Event::MessageEdited { peer: *from, id });
        }
    }

    /// Accepts `peer`'s message requests (every device of its account):
    /// its messages show as a conversation from now on.
    pub fn accept_contact(&self, peer: &PublicIdentity) {
        // Accepting in advance (before they've connected) works too.
        self.update_contacts(|c| c.observe(*peer, None, now_ms()));
        let devices = self.mark_contacts(peer, |c| c.accepted = true);
        // Now they may see our account (withheld from strangers).
        self.send_chain(&devices);
    }

    /// Blocks `peer` and every device of its account: their sessions end
    /// and are refused, their tunnels and discovery keys go, our
    /// conversation with them is deleted, and lists are no longer shared
    /// with them. Our other devices learn the block through contact sync.
    pub fn block_contact(&self, peer: &PublicIdentity) {
        let conv = self.conversation_for(peer);
        // Before the contacts change: their items are found through them.
        self.drop_scheduled(conv);
        let now = now_ms();
        let devices = self.mark_contacts(peer, |c| {
            c.blocked = true;
            c.accepted = false;
            // A revocation like any other: dated, so an older approval
            // synced from our other devices can't bring it back (the
            // latest of a block and an approval wins across our devices).
            c.local_approved = false;
            c.approval_changed_ms = c.approval_changed_ms.max(now);
            c.clear_discovery_keys();
        });
        for d in devices {
            self.withdraw_approval(&d);
            self.disconnect(&d);
            self.forget_peer(&d);
        }
        let _ = self.shared.home.delete_history(self.identity_ref(), conv);
        self.unshare_lists_with(conv);
        self.push_contact_sync();
    }

    /// Deletes a message request: the contact and the conversation go, and
    /// they can write again (as a new request). Returns false, changing
    /// nothing, when `peer` isn't a request: an accepted contact (its
    /// conversation stays), a blocked one (it stays blocked) or a stranger.
    pub fn delete_request(&self, peer: &PublicIdentity) -> bool {
        let request = !self.is_accepted(peer)
            && lock(&self.shared.contacts)
                .get(peer)
                .is_some_and(|c| !c.blocked);
        if !request {
            return false;
        }
        let conv = self.conversation_for(peer);
        self.drop_scheduled(conv);
        let devices = self.mark_contacts(peer, |_| {});
        let mut gone = Vec::new();
        self.update_contacts(|c| {
            for d in &devices {
                if c.get(d).is_some_and(|x| !x.accepted) {
                    c.remove(d);
                    gone.push(*d);
                }
            }
        });
        self.shared.prune_tunnels();
        for d in devices {
            self.disconnect(&d);
        }
        for d in &gone {
            self.forget_peer(d);
        }
        let _ = self.shared.home.delete_history(self.identity_ref(), conv);
        true
    }

    /// Deletes the conversation with `peer`: every device of its account
    /// leaves our contacts and the history goes, here and (through contact
    /// sync) on our other devices. If they write again, it's a new request.
    pub fn delete_conversation(&self, peer: &PublicIdentity) {
        let conv = self.conversation_for(peer);
        self.drop_scheduled(conv);
        let devices = self.mark_contacts(peer, |_| {});
        let now = now_ms();
        self.update_contacts(|c| {
            for d in &devices {
                c.forget(d, now);
            }
        });
        for d in &devices {
            self.withdraw_approval(d);
            self.disconnect(d);
            self.forget_peer(d);
        }
        let _ = self.shared.home.delete_history(self.identity_ref(), conv);
        self.push_contact_sync();
    }

    /// Clears the conversation with `peer`: its messages go, here and on
    /// our other devices, but the contact stays (approved, verified and
    /// reachable as before), and so does the chat's timer.
    pub fn clear_conversation(&self, peer: &PublicIdentity) {
        let now = now_ms();
        self.mark_contacts(peer, |c| c.cleared_ms = c.cleared_ms.max(now));
        self.clear_before(self.conversation_for(peer), now);
        self.push_contact_sync();
    }

    /// Clears a group's messages on this device (members keep theirs, and
    /// so do our other devices). Nothing from before now comes back, from
    /// our other devices' transcripts either.
    pub fn clear_group_conversation(&self, group: [u8; 16]) {
        self.clear_before(ConversationId::Group(group), now_ms());
    }

    pub(crate) fn clear_before(&self, conv: ConversationId, t: u64) {
        let _ = self
            .shared
            .home
            .clear_entries(self.identity_ref(), conv, now_ms(), t);
    }

    /// When the user last cleared the conversation `conv` (0 if never).
    pub(crate) fn cleared_at(&self, conv: ConversationId) -> u64 {
        let ConversationId::Peer(id) = conv else {
            return 0;
        };
        lock(&self.shared.contacts)
            .iter()
            .filter(|c| *c.key.as_bytes() == id || c.account.is_some_and(|a| a.0 == id))
            .map(|c| c.cleared_ms)
            .max()
            .unwrap_or(0)
    }

    /// Applies `f` to `peer` and the other devices of its account; returns them.
    fn mark_contacts(
        &self,
        peer: &PublicIdentity,
        f: impl Fn(&mut threnody_core::store::Contact),
    ) -> Vec<PublicIdentity> {
        let account = lock(&self.shared.contacts)
            .get(peer)
            .and_then(|c| c.account);
        self.update_contacts(|cs| {
            let keys: Vec<PublicIdentity> = cs
                .iter()
                .filter(|c| c.key == *peer || (account.is_some() && c.account == account))
                .map(|c| c.key)
                .collect();
            for k in &keys {
                if let Some(c) = cs.get_mut(k) {
                    f(c);
                }
            }
            keys
        })
    }

    /// The conversation a peer device belongs to: its account if known,
    /// otherwise the device itself.
    pub fn conversation_for(&self, peer: &PublicIdentity) -> ConversationId {
        if self.is_own_device(peer) {
            return ConversationId::Peer(*peer.as_bytes());
        }
        // The account chain if we've seen it, else the account our contact
        // book records (synced from our other devices, say).
        let account = self.account_of(peer).map(|a| a.id().0).or_else(|| {
            lock(&self.shared.contacts)
                .get(peer)
                .and_then(|c| c.account)
                .map(|a| a.0)
        });
        ConversationId::Peer(account.unwrap_or(*peer.as_bytes()))
    }

    /// Sends `body` to every device of `peer`'s account (live where
    /// connected, sealed for mailboxes otherwise), applying and recording
    /// the conversation's disappearing-message timer.
    pub fn send_text(&self, peer: &PublicIdentity, body: &str) -> Result<SendReport> {
        self.send_reply(peer, body, None)
    }

    /// A quote of the message in `conv` that `pick` chooses (the newest
    /// such), to reply to it with; `None` if there's none.
    pub fn quote_of(&self, conv: ConversationId, pick: impl Fn(&Entry) -> bool) -> Option<Quote> {
        self.quote_part_of(conv, pick, None)
    }

    /// [`Node::quote_of`], quoting only `part` of the message's text (as
    /// [`Quote::excerpt`]) if given.
    pub fn quote_part_of(
        &self,
        conv: ConversationId,
        pick: impl Fn(&Entry) -> bool,
        part: Option<&str>,
    ) -> Option<Quote> {
        let h = self.history(conv).ok()?;
        let e = h.entries().iter().rev().find(|e| pick(e))?;
        Some(match part {
            Some(p) => Quote::excerpt(e, p),
            None => Quote::of(e),
        })
    }

    /// [`Node::send_text`], replying to (quoting) an earlier message.
    pub fn send_reply(
        &self,
        peer: &PublicIdentity,
        body: &str,
        quote: Option<Quote>,
    ) -> Result<SendReport> {
        self.send_message(peer, body, quote, false)
    }

    /// [`Node::send_text`], quoting `quote`, and marked `forwarded`.
    pub fn send_message(
        &self,
        peer: &PublicIdentity,
        body: &str,
        quote: Option<Quote>,
        forwarded: bool,
    ) -> Result<SendReport> {
        let extras = Extras {
            quote,
            forwarded,
            ..Extras::default()
        };
        self.send_message_with(peer, body, extras, local_id())
    }

    /// [`Node::send_message`], with what it quotes and whether it's
    /// forwarded in `extras`, recorded (and sent) under `local_id`: a
    /// scheduled message keeps the id it was scheduled with, so it is
    /// never sent twice (see `schedule`).
    pub fn send_message_with(
        &self,
        peer: &PublicIdentity,
        body: &str,
        extras: Extras,
        local_id: u64,
    ) -> Result<SendReport> {
        let Extras {
            quote,
            forwarded,
            preview,
            card,
            ..
        } = extras;
        let card = self.sendable_card(card, Some(peer))?;
        // A card's text is what it says to an app without cards.
        let fallback = card.as_ref().map(threnody_core::card::Card::fallback_text);
        let body = fallback.as_deref().unwrap_or(body);
        let preview = if card.is_some() {
            None
        } else {
            self.sendable_preview(preview, body)
        };
        // Writing to someone accepts them.
        self.accept_contact(peer);
        let conv = self.conversation_for(peer);
        let timer = self.effective_timer(conv);
        // The message carries its history id, so we can delete it later.
        let msg = AppMessage::Text {
            sent_ms: now_ms(),
            body: body.to_owned(),
            expires_in_s: self.announced_timer(conv),
            id: local_id,
            quote: quote.clone(),
            forwarded,
            preview: preview.clone().map(Box::new),
            card: card.clone().map(Box::new),
        };
        let devices: Vec<PublicIdentity> = match self.account_of(peer) {
            Some(a) if !self.is_own_device(peer) => {
                a.state().devices.iter().map(|(d, _)| *d).collect()
            }
            _ => vec![*peer],
        };
        let mut r = SendReport::default();
        for d in &devices {
            let tag = Tag {
                local_id,
                ..Tag::NONE
            };
            if self.send_tagged(d, msg.clone(), tag).is_ok() {
                r.live += 1;
                continue;
            }
            // Try to reach it directly while the message waits.
            self.seek(d);
            // Should every mailbox decline it, it waits here after all.
            if self.can_send_offline(d) && self.send_offline_or_hold(d, &msg, tag).is_ok() {
                r.sealed += 1;
            } else {
                self.hold(d, msg.clone(), tag);
                // No mailbox was asked: the next one to come up gets a copy.
                self.want_mailbox(d, local_id);
                r.queued += 1;
            }
        }
        let now = now_ms();
        self.append(
            conv,
            Entry {
                at_ms: now,
                outgoing: true,
                device: *self.identity().as_bytes(),
                text: body.to_owned(),
                offline: false,
                expires_at_ms: timer.map(|s| now + u64::from(s) * 1000),
                file: None,
                local_id,
                delivered: false,
                recipients: 0,
                delivered_to: Vec::new(),
                remote_id: 0,
                edited_ms: 0,
                read_ms: 0,
                reactions: Vec::new(),
                quote,
                mentions: Vec::new(),
                poll: None,
                forwarded,
                list: None,
                ticked_ms: 0,
                preview,
                card: card.as_ref().map(|c| {
                    if self.keep_sent_secrets() {
                        c.clone()
                    } else {
                        c.sender_copy()
                    }
                }),
                notice: None,
            },
        );
        Ok(r)
    }

    /// The card of the message in `conv` that `pick` chooses, to show;
    /// a view-once card from someone else is emptied as it opens (see
    /// [`threnody_core::store::Home::open_card`]).
    pub fn open_card(
        &self,
        conv: ConversationId,
        pick: impl Fn(&Entry) -> bool,
    ) -> Option<threnody_core::card::Card> {
        self.shared
            .home
            .open_card(self.identity_ref(), conv, now_ms(), pick)
            .ok()
            .flatten()
    }

    /// A card (Appendix V) ready to send: cleaned up, or refused if it
    /// would go as plain text, or stay, where it must not: a secret or a
    /// view-once card goes only to a contact whose every device shows
    /// cards (`to`), never to a group (`to` None).
    pub fn sendable_card(
        &self,
        card: Option<threnody_core::card::Card>,
        to: Option<&PublicIdentity>,
    ) -> Result<Option<threnody_core::card::Card>> {
        let Some(card) = card else {
            return Ok(None);
        };
        let card = card
            .clean()
            .ok_or_else(|| NetError::NotAllowed("that card is empty or malformed".into()))?;
        if card.needs_cards() {
            let Some(peer) = to else {
                return Err(NetError::NotAllowed(
                    "secrets and view-once cards go to one person, not a group".into(),
                ));
            };
            let devices: Vec<PublicIdentity> = match self.account_of(peer) {
                Some(a) if !self.is_own_device(peer) => {
                    a.state().devices.iter().map(|(d, _)| *d).collect()
                }
                _ => vec![*peer],
            };
            if !devices
                .iter()
                .all(|d| self.known_to_support(d, threnody_core::message::FEATURE_CARDS))
            {
                return Err(NetError::NotAllowed(
                    "their app can't open this yet: it needs updating".into(),
                ));
            }
        }
        Ok(Some(card))
    }

    /// A link card ready to send with `body`: only if it fits the text
    /// ([`LinkPreview::for_text`]), its image without metadata, whatever
    /// the setting (a thumbnail has no use for any).
    pub fn sendable_preview(
        &self,
        preview: Option<LinkPreview>,
        body: &str,
    ) -> Option<LinkPreview> {
        let mut p = preview?.for_text(body)?;
        if !p.image.is_empty() {
            p.image = match threnody_core::media::strip(std::mem::take(&mut p.image)) {
                Ok(threnody_core::media::Stripped::Image(i)) => i,
                _ => Vec::new(),
            };
        }
        (!p.title.is_empty() || !p.description.is_empty() || !p.image.is_empty()).then_some(p)
    }

    /// Makes file contents ready to send: images and videos (JPEG, PNG,
    /// WebP, GIF, MP4/MOV and the like) lose their metadata
    /// unless that is switched off, and the size limit is checked. A photo
    /// whose metadata can't be removed (HEIC, AVIF, TIFF) is refused rather
    /// than sent with it; apps convert those to JPEG first.
    pub fn prepare_file(&self, data: Vec<u8>) -> Result<Vec<u8>> {
        use threnody_core::media::{Stripped, needs_converting, strip};
        let data = if self.strip_metadata() {
            match strip(data)? {
                Stripped::Unsupported(d) if needs_converting(&d) => {
                    return Err(NetError::NotAllowed(
                        "this photo's location and camera details can't be removed: \
                         send it as a JPEG, or turn metadata removal off"
                            .into(),
                    ));
                }
                Stripped::Image(d) | Stripped::Unsupported(d) => d,
            }
        } else {
            data
        };
        if data.len() > threnody_core::message::MAX_FILE {
            return Err(NetError::Protocol(threnody_core::Error::Malformed(
                "file too large",
            )));
        }
        Ok(data)
    }

    /// The name a file called `name` with contents `data` (as prepared)
    /// goes under: a photo's, video's or sound's loses what the device
    /// called it (`photo.jpg` for `PXL_20261117_143022123.jpg`) unless
    /// metadata removal is off, as that name says when and on what it was
    /// taken. Other files keep the names people gave them.
    pub fn prepare_name(&self, name: String, data: &[u8]) -> String {
        if !self.strip_metadata() {
            return name;
        }
        threnody_core::media::neutral_name(&name, data).unwrap_or(name)
    }

    /// Sends a file to `peer` (who must be reachable live: files aren't
    /// sealed for mailboxes) and records it in history, with
    /// `file.location`, where it lives on this device.
    pub fn send_file(&self, peer: &PublicIdentity, file: OutgoingFile) -> Result<()> {
        let OutgoingFile {
            name,
            data,
            location,
            sensitive,
            caption,
            album,
            clip,
            forwarded,
        } = file;
        let data = self.prepare_file(data)?;
        let name = self.prepare_name(name, &data);
        self.accept_contact(peer);
        let local_id = local_id();
        let size = data.len() as u64;
        let msg = AppMessage::File {
            sent_ms: now_ms(),
            name: name.clone(),
            data,
            id: local_id,
            sensitive,
            caption: caption.clone(),
            album,
            clip,
            forwarded,
        };
        let tag = Tag {
            local_id,
            ..Tag::NONE
        };
        if let Err(e) = self.send_tagged(peer, msg.clone(), tag) {
            if !matches!(e, NetError::Closed) {
                return Err(e);
            }
            // No session yet: it goes once one comes up.
            self.seek(peer);
            self.hold(peer, msg, tag);
        }
        let _ = self.append_file(
            peer,
            true,
            FileNote {
                name,
                size,
                location,
                sensitive,
                album,
                clip,
                forwarded,
            },
            &caption,
            local_id,
            0,
        );
        Ok(())
    }

    /// Records `peer`'s acknowledgement of the entry `tag` names, and
    /// tells the app if that changed anything. For a message forwarded on
    /// another member's behalf, only tells the app (to send a receipt).
    pub fn mark_delivered(&self, peer: &PublicIdentity, tag: Tag) {
        if tag.sync {
            self.on_sync_ack(peer, tag.local_id);
            return;
        }
        if let Some(origin) = tag.relay_for {
            if let Ok(origin) = PublicIdentity::from_bytes(&origin) {
                self.emit(Event::Delivered {
                    peer: *peer,
                    local_id: tag.local_id,
                    group: tag.group,
                    relay_for: Some(origin),
                });
            }
            return;
        }
        let conv = match tag.group {
            Some(g) => ConversationId::Group(g),
            None => self.conversation_for(peer),
        };
        if let Ok(true) = self.shared.home.mark_delivered(
            self.identity_ref(),
            conv,
            tag.local_id,
            *peer.as_bytes(),
            now_ms(),
        ) {
            self.push_ticks(conv, &[tag.local_id]);
            self.emit(Event::Delivered {
                peer: *peer,
                local_id: tag.local_id,
                group: tag.group,
                relay_for: None,
            });
        }
    }

    /// Appends an entry to a conversation's history.
    /// Our own outgoing 1:1 entries also go to our other devices.
    pub fn append(&self, conv: ConversationId, entry: Entry) {
        if !entry.outgoing {
            self.unarchive(conv);
        }
        let now = entry.at_ms;
        let ours = entry.outgoing && entry.device == *self.identity().as_bytes();
        let pushed = ours.then(|| entry.clone());
        let _ = self
            .shared
            .home
            .append_history(self.identity_ref(), conv, entry, now);
        if let Some(e) = pushed {
            self.push_entry(conv, &e);
        }
    }

    /// Sets the disappearing-message timer for the conversation with
    /// `peer` (`None` turns it off). Applies to messages sent from now on.
    pub fn set_timer(&self, peer: &PublicIdentity, secs: Option<u32>) -> Result<()> {
        self.set_conversation_timer(self.conversation_for(peer), secs)
    }

    /// [`Node::set_timer`] for any conversation (groups too: their timer
    /// applies on this device). A change is noted in the chat.
    pub fn set_conversation_timer(&self, conv: ConversationId, secs: Option<u32>) -> Result<()> {
        let changed = {
            let _lock = threnody_core::history::history_lock_for(conv);
            let mut h = self.history(conv)?;
            let before = self.effective_timer(conv).unwrap_or(0);
            // 0 records "off on purpose", unlike no setting (the default).
            h.timer_s = Some(secs.unwrap_or(0));
            self.shared
                .home
                .save_history(self.identity_ref(), conv, &h)
                .map_err(NetError::from)?;
            before != secs.unwrap_or(0)
        };
        if changed {
            let me = *self.identity().as_bytes();
            self.add_notice(
                conv,
                true,
                me,
                Notice::Timer {
                    secs: secs.unwrap_or(0),
                },
            );
        }
        Ok(())
    }

    /// Adds notice `notice` to `conv` (see [`Notice`]): from us
    /// (`outgoing`) or about `device`. Ours go to our other devices as our
    /// messages do; apps hear of it as history that changed.
    pub fn add_notice(
        &self,
        conv: ConversationId,
        outgoing: bool,
        device: [u8; 32],
        notice: Notice,
    ) {
        let now = now_ms();
        let entry = Entry {
            at_ms: now,
            outgoing,
            device,
            text: notice.text(outgoing),
            notice: Some(notice),
            ..Entry::blank()
        };
        if self
            .shared
            .home
            .append_history(self.identity_ref(), conv, entry.clone(), now)
            .is_err()
        {
            return;
        }
        if outgoing {
            self.push_entry(conv, &entry);
        }
        self.emit(Event::HistorySynced {
            from: PublicIdentity::from_bytes(&device).unwrap_or_else(|_| self.identity()),
            added: 1,
        });
    }

    /// The timer our messages in `conv` carry: the effective one, or
    /// `Some(0)` when the user turned it off on purpose (as opposed to
    /// never choosing one), so the peer can tell the two apart.
    fn announced_timer(&self, conv: ConversationId) -> Option<u32> {
        match self.history(conv).ok().and_then(|h| h.timer_s) {
            Some(0) => Some(0),
            _ => self.effective_timer(conv),
        }
    }

    /// The timer messages in `peer`'s conversation get now.
    pub fn timer(&self, peer: &PublicIdentity) -> Option<u32> {
        self.effective_timer(self.conversation_for(peer))
    }

    /// A conversation's own setting, else the default
    /// ([`Node::set_default_timer`]).
    pub fn effective_timer(&self, conv: ConversationId) -> Option<u32> {
        match self.history(conv).ok().and_then(|h| h.timer_s) {
            Some(0) => None,
            Some(t) => Some(t),
            None => self.default_timer(),
        }
    }

    /// The disappearing timer for conversations that haven't set one: off
    /// unless the user chooses one (the user decided messages stay by
    /// default; every timer remains available per chat and as a default).
    pub fn default_timer(&self) -> Option<u32> {
        match self
            .shared
            .default_timer
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            0 => None,
            t => Some(t),
        }
    }

    pub fn set_default_timer(&self, secs: Option<u32>) {
        self.shared
            .default_timer
            .store(secs.unwrap_or(0), std::sync::atomic::Ordering::Relaxed);
    }

    pub fn history(&self, conv: ConversationId) -> Result<History> {
        self.shared
            .home
            .load_history(self.identity_ref(), conv, now_ms())
            .map_err(NetError::from)
    }

    /// Where the app saved every file still in some conversation's
    /// history: contacts, message requests, groups and the notes to self,
    /// expired entries left out. Apps delete their own copies of files not
    /// listed (deleted or disappeared messages). An error if any history
    /// can't be read, so callers never delete on a partial answer: files
    /// are kept rather than lost. A left group's history stays, and so do
    /// its files, until the chat is cleared. Each identity (a persona has
    /// its own home) answers only for itself.
    pub fn file_locations(&self) -> Result<Vec<String>> {
        self.shared
            .home
            .file_locations(self.identity_ref(), now_ms())
            .map_err(NetError::from)
    }

    /// The app moved the file `conv` keeps at `from` to `to`. Returns
    /// whether a message there names it.
    pub fn move_file(&self, conv: ConversationId, from: &str, to: &str) -> Result<bool> {
        self.shared
            .home
            .move_file_location(self.identity_ref(), conv, from, to, now_ms())
            .map_err(NetError::from)
    }

    /// Searches one conversation, or all of them (`None`), for `query`;
    /// at most `limit` hits, newest first.
    pub fn search(
        &self,
        scope: Option<ConversationId>,
        query: &str,
        limit: usize,
    ) -> Result<Vec<Hit>> {
        self.shared
            .home
            .search_history(
                self.identity_ref(),
                scope,
                &Query::new(query),
                now_ms(),
                limit,
            )
            .map_err(NetError::from)
    }

    /// Appends one entry; `timer` is the message's own expiry in seconds.
    pub fn record(
        &self,
        conv: ConversationId,
        device: [u8; 32],
        outgoing: bool,
        text: &str,
        offline: bool,
        timer: Option<u32>,
    ) {
        self.record_with_id(
            conv,
            device,
            outgoing,
            text,
            offline,
            timer,
            0,
            Extras::default(),
        );
    }

    /// [`Node::record`] for an incoming message with the sender's id.
    /// False if it couldn't be stored.
    #[allow(clippy::too_many_arguments)]
    pub fn record_with_id(
        &self,
        conv: ConversationId,
        device: [u8; 32],
        outgoing: bool,
        text: &str,
        offline: bool,
        timer: Option<u32>,
        remote_id: u64,
        extras: Extras,
    ) -> bool {
        if !outgoing {
            self.unarchive(conv);
        }
        let now = now_ms();
        let entry = new_entry(
            now, device, outgoing, text, offline, timer, remote_id, extras,
        );
        if let Err(e) = self
            .shared
            .home
            .append_history(self.identity_ref(), conv, entry, now)
        {
            eprintln!("threnody: failed to save history: {e}");
            return false;
        }
        true
    }

    /// Records a file received from (or sent to) `peer`'s conversation,
    /// with where the app saved it. It follows the conversation's
    /// disappearing-message timer. Sending through [`Node::send_file`]
    /// records it already.
    pub fn record_file(&self, peer: &PublicIdentity, outgoing: bool, file: FileNote) {
        let _ = self.append_file(peer, outgoing, file, "", 0, 0);
    }

    /// Records a received file, with its caption and the sender's id for
    /// it (from the `File` message, so a later delete-for-everyone can
    /// find it).
    pub fn record_received_file(
        &self,
        peer: &PublicIdentity,
        file: FileNote,
        caption: &str,
        remote_id: u64,
    ) {
        let _ = self.append_file(peer, false, file, caption, 0, remote_id);
    }

    pub(crate) fn append_file(
        &self,
        peer: &PublicIdentity,
        outgoing: bool,
        file: FileNote,
        caption: &str,
        local_id: u64,
        remote_id: u64,
    ) -> bool {
        let conv = self.conversation_for(peer);
        // A message request's file is noted within the same bounds as its
        // texts: its caption cut, and only while the request has room.
        let request = !outgoing && !self.is_accepted(peer);
        let caption = if request {
            bounded_request_text(caption)
        } else {
            caption.into()
        };
        let _held = request.then(|| threnody_core::history::history_lock_for(conv));
        if request {
            let room = self
                .history(conv)
                .is_ok_and(|h| request_room(&h, caption.len() + file.name.len()));
            if !room {
                return false;
            }
        }
        let timer = self.effective_timer(conv);
        let now = now_ms();
        let device = if outgoing {
            *self.identity().as_bytes()
        } else {
            *peer.as_bytes()
        };
        if !outgoing && remote_id != 0 && self.fill_in_received(conv, device, remote_id, &file) {
            return true;
        }
        // A contact's file reaches only this device: our others hear of
        // it from us. A message request's stays here, as its texts do.
        // `ticked_ms` marks the records this device received itself (see
        // `sync`): only those are passed on, never ones merged from a
        // sibling.
        let received = !outgoing && !self.is_own_device(peer) && self.is_accepted(peer);
        let entry = Entry {
            at_ms: now,
            outgoing,
            device,
            text: caption.into_owned(),
            offline: false,
            expires_at_ms: timer.map(|s| now + u64::from(s) * 1000),
            file: Some(file),
            local_id,
            delivered: false,
            recipients: 0,
            delivered_to: Vec::new(),
            remote_id,
            edited_ms: 0,
            read_ms: 0,
            reactions: Vec::new(),
            quote: None,
            mentions: Vec::new(),
            poll: None,
            forwarded: false,
            list: None,
            ticked_ms: if received { now } else { 0 },
            preview: None,
            card: None,
            notice: None,
        };
        let received = received.then(|| entry.clone());
        self.append(conv, entry);
        if let Some(e) = received {
            self.push_received_file(conv, &e);
        }
        true
    }

    /// For a file `device` sent us under `remote_id`: if another of our
    /// devices told us of it already, fills in where this copy is (when
    /// it has one) rather than recording it twice. True if it was here.
    fn fill_in_received(
        &self,
        conv: ConversationId,
        device: [u8; 32],
        remote_id: u64,
        file: &FileNote,
    ) -> bool {
        let r = threnody_core::devsync::FileRef {
            device,
            id: remote_id,
            name: file.name.clone(),
            size: file.size,
            at_ms: now_ms(),
        };
        let here = self.history(conv).is_ok_and(|h| {
            h.entries()
                .iter()
                .any(|e| !e.outgoing && threnody_core::history::file_matches(&r, e))
        });
        if !here {
            return false;
        }
        if let Some(location) = &file.location
            && let Ok(true) = self.shared.home.set_file_location(
                self.identity_ref(),
                conv,
                &r,
                location,
                now_ms(),
            )
        {
            // A fetch for it is no longer needed.
            self.pump_fetches();
        }
        true
    }

    /// Records an incoming text, adopting the sender's timer setting.
    /// Says what became of it: a copy of a text already recorded (one may
    /// come both from its sender and from a mailbox, when the sender
    /// stopped waiting for the mailbox's receipt) shouldn't show again, and
    /// one that couldn't be stored shouldn't be acknowledged. Other
    /// messages need nothing here.
    pub(crate) fn record_incoming(
        &self,
        from: &PublicIdentity,
        msg: &AppMessage,
        offline: bool,
    ) -> Recorded {
        self.record_incoming_from(from, msg, offline, None)
    }

    /// [`Node::record_incoming`] for a message that came from `net` (a
    /// session's network), whose share of the request pace a message
    /// request also takes (see [`REQUESTS_PER_NETWORK`]).
    pub(crate) fn record_incoming_from(
        &self,
        from: &PublicIdentity,
        msg: &AppMessage,
        offline: bool,
        net: Option<RequestNet>,
    ) -> Recorded {
        let AppMessage::Text {
            body,
            expires_in_s,
            id,
            quote,
            forwarded,
            preview,
            card,
            ..
        } = msg
        else {
            return Recorded::New;
        };
        let conv = self.conversation_for(from);
        // A message request is kept short, and stored at a pace, so that
        // strangers can't make the history (and the lock every
        // conversation shares) slow for contacts. Only what is stored
        // takes from the pace.
        let request = !self.is_accepted(from);
        if request && !lock(&self.shared.request_pace).ready(RequestKind::Message(net)) {
            return Recorded::Later;
        }
        let now = now_ms();
        // Held until it is recorded, so two copies can't both pass.
        let held = threnody_core::history::history_lock_for(conv);
        // Loaded once, for every check below and the append.
        let mut h = match self
            .shared
            .home
            .load_history(self.identity_ref(), conv, now)
        {
            Ok(h) => h,
            Err(e) => {
                eprintln!("threnody: failed to load history: {e}");
                return Recorded::Failed;
            }
        };
        if *id != 0
            && h.entries()
                .iter()
                .any(|e| !e.outgoing && e.device == *from.as_bytes() && e.remote_id == *id)
        {
            return Recorded::Duplicate;
        }
        // The conversation's own setting, else the default (as
        // `effective_timer`, without loading it again).
        let current = match h.timer_s {
            Some(0) => None,
            Some(t) => Some(t),
            None => self.default_timer(),
        };
        // `Some(0)`: turned off on purpose. No timer at all from a peer that
        // would have said so means it never chose one: ours stands, and
        // it adopts ours from our next message. From an older peer it may
        // mean either, and is taken as off, as such peers intend.
        let chosen = expires_in_s.is_some() || !self.known_to_support(from, FEATURE_TIMER_OFF);
        // A message with no timer of its own goes when ours says: in a
        // disappearing chat, it must not stay for good.
        let expiry = if chosen {
            expires_in_s.filter(|&s| s > 0)
        } else {
            current
        };
        let mut timer_note = None;
        if chosen && current != expiry {
            h.timer_s = Some(expiry.unwrap_or(0));
            // Told, and noted, once it is stored.
            timer_note = Some(expiry.unwrap_or(0));
        }
        let text = if request {
            bounded_request_text(body)
        } else {
            body.as_str().into()
        };
        let entry = new_entry(
            now,
            *from.as_bytes(),
            false,
            &text,
            offline,
            expiry,
            *id,
            Extras {
                // A request's quote is kept short (as senders make them).
                quote: quote.as_ref().map(|q| {
                    if request {
                        Quote::new(q.id, q.author, &q.text)
                    } else {
                        q.clone()
                    }
                }),
                forwarded: *forwarded,
                // A request's link card, picture and all, isn't kept: the
                // sender can send it again once accepted.
                preview: (!request).then(|| preview.as_deref().cloned()).flatten(),
                card: card.as_deref().cloned(),
                ..Extras::default()
            },
        );
        // A request keeps at most so much; what is past it is taken but
        // neither stored nor shown.
        if request && !request_room(&h, entry_bytes(&entry)) {
            return Recorded::Dropped;
        }
        if request {
            lock(&self.shared.request_pace).spend(RequestKind::Message(net));
        }
        if timer_note.is_some() {
            self.emit(Event::TimerChanged {
                peer: *from,
                secs: expiry,
            });
        }
        self.unarchive(conv);
        let stored =
            match self
                .shared
                .home
                .append_loaded(self.identity_ref(), conv, &mut h, entry, now)
            {
                Ok(()) => true,
                Err(e) => {
                    eprintln!("threnody: failed to save history: {e}");
                    false
                }
            };
        drop(held);
        if let Some(secs) = timer_note {
            self.add_notice(conv, false, *from.as_bytes(), Notice::Timer { secs });
        }
        if stored {
            Recorded::New
        } else {
            Recorded::Failed
        }
    }

    /// Starts the background sweep of expired history (and of what is
    /// left of it waiting for a peer), and of sealed messages we have held
    /// too long for others.
    pub(crate) fn start_history_sweep(&self) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let node = self.clone();
        handle.spawn(async move {
            let closed = node.closed();
            tokio::pin!(closed);
            let mut tick = tokio::time::interval(SWEEP_EVERY);
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        // Every conversation's file is read: on a thread of
                        // its own, not one that runs sessions.
                        let n = node.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            n.shared.home.sweep_history(n.identity_ref(), now_ms());
                            n.seal_expired_unacked(now_ms());
                            n.sweep_mailbox(now_ms());
                            n.shared.expire_saved_tunnels(now_ms());
                            n.resume_fetches();
                            n.sweep_transfers();
                        })
                        .await;
                    }
                    () = &mut closed => break,
                }
            }
        });
    }
}

#[cfg(test)]
mod request_pace_tests {
    use super::*;
    use crate::node::{AcceptPolicy, NodeConfig};
    use threnody_core::Identity;
    use threnody_core::store::Home;

    fn text(id: u64, body: &str) -> AppMessage {
        AppMessage::Text {
            sent_ms: 1,
            body: body.into(),
            expires_in_s: None,
            id,
            quote: None,
            forwarded: false,
            preview: None,
            card: None,
        }
    }

    /// Changes from a stranger that write nothing (a `Read` or
    /// `Delete` naming no message of ours, a duplicate text) must not
    /// spend the budget all message requests share, or one stranger keeps
    /// every other stranger's first message out.
    #[tokio::test]
    async fn no_write_changes_from_a_stranger_leave_others_requests_room() {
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
        let busy = Identity::generate().public();
        let honest = Identity::generate().public();
        // Its own first request is stored; its copies are not.
        assert_eq!(
            node.record_incoming(&busy, &text(1, "hi"), false),
            Recorded::New
        );
        // Far more than the burst, each writing nothing: no message of
        // ours has these ids, and the conversation named is empty.
        for i in 0..(4 * REQUEST_BURST as u64) {
            node.on_read(&busy, &[], &[1_000 + i]);
            node.on_delete(&busy, &[], &[2_000 + i], DeleteMode::Trace);
            // A copy of its first text: a duplicate, stored nowhere.
            let _ = node.record_incoming(&busy, &text(1, "hi"), false);
        }
        // Someone else's first message right after.
        let got = node.record_incoming(&honest, &text(7, "hello, we met at the meetup"), false);
        assert_eq!(
            got,
            Recorded::New,
            "an honest stranger's first message was put off"
        );
    }

    /// One network takes at most its share of the pace: senders behind
    /// another still get their first messages in.
    #[tokio::test]
    async fn one_network_leaves_the_others_their_share() {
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
        let busy = Some(RequestNet::Ip("10.0.0.1".parse().unwrap()));
        let mut stored = 0;
        for i in 0..(2 * REQUEST_BURST as u64) {
            let sender = Identity::generate().public();
            if node.record_incoming_from(&sender, &text(i + 1, "first"), false, busy)
                == Recorded::New
            {
                stored += 1;
            }
        }
        assert!(
            stored <= REQUEST_NETWORK_BURST as usize + 1,
            "{stored} stored from one network"
        );
        let honest = Identity::generate().public();
        let other = Some(RequestNet::Ip("10.0.0.2".parse().unwrap()));
        assert_eq!(
            node.record_incoming_from(&honest, &text(99, "hello"), false, other),
            Recorded::New,
            "another network's first message was put off"
        );
    }
}

#[cfg(test)]
mod request_tier_tests {
    use super::*;
    use crate::node::{AcceptPolicy, NodeConfig};
    use threnody_core::Identity;
    use threnody_core::store::Home;

    fn text(id: u64, body: &str) -> AppMessage {
        AppMessage::Text {
            sent_ms: 1,
            body: body.into(),
            expires_in_s: None,
            id,
            quote: None,
            forwarded: false,
            preview: None,
            card: None,
        }
    }

    fn mk() -> (tempfile::TempDir, Node) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path());
        let identity = home.create_identity(None).unwrap();
        let (node, rx) = Node::new(NodeConfig {
            home,
            identity,
            policy: AcceptPolicy::Anyone,
            constant_rate: None,
            tunnel_port: None,
        })
        .unwrap();
        std::mem::forget(rx);
        (dir, node)
    }

    fn v6(s: &str) -> Option<RequestNet> {
        match crate::gate::Source::ip(s.parse().unwrap()) {
            crate::gate::Source::Ip(ip) => Some(RequestNet::Ip(ip)),
            _ => unreachable!(),
        }
    }

    /// One sender holding an IPv6 /48 (or /56): its /64s each get a
    /// share, so four of them empty the global burst (five hold the
    /// sustained 10/s), and an honest stranger on another network is put
    /// off.
    #[tokio::test]
    async fn four_slash64s_of_one_network_leave_others_room() {
        let (_d, node) = mk();
        let mut stored = 0;
        for n in 0..4u16 {
            let net = v6(&format!("2001:db8:1:{n:x}::1"));
            for i in 0..REQUEST_NETWORK_BURST as u64 {
                let s = Identity::generate().public();
                if node.record_incoming_from(&s, &text(i + 1, "x"), false, net) == Recorded::New {
                    stored += 1;
                }
            }
        }
        eprintln!("stored from 4 /64s: {stored}");
        let honest = Identity::generate().public();
        let got =
            node.record_incoming_from(&honest, &text(9, "hello"), false, v6("2001:db8:ffff::1"));
        assert_eq!(
            got,
            Recorded::New,
            "4 /64s of one /48 kept an honest stranger out"
        );
    }

    /// Everyone behind one relay shares its room (identities cost nothing
    /// there): within it, strangers behind the same relay all get in.
    #[tokio::test]
    async fn strangers_behind_one_relay_share_its_room() {
        let (_d, node) = mk();
        let relay = Some(RequestNet::Via([9; 32]));
        for i in 0..REQUEST_RELAY_BURST as u64 - 1 {
            let s = Identity::generate().public();
            assert_eq!(
                node.record_incoming_from(&s, &text(i + 1, "x"), false, relay),
                Recorded::New
            );
        }
        let honest = Identity::generate().public();
        let got = node.record_incoming_from(&honest, &text(9, "hello"), false, relay);
        assert_eq!(
            got,
            Recorded::New,
            "an honest stranger behind the same relay was put off"
        );
    }

    struct NoFiles;
    impl crate::LargeFileStore for NoFiles {
        fn size(&self, _: &str) -> Option<u64> {
            None
        }
        fn read_at(&self, _: &str, _: u64, _: usize) -> Option<Vec<u8>> {
            None
        }
        fn keep_stream(&self, _: &str, _: bool, _: &mut dyn std::io::Read) -> Option<String> {
            None
        }
        fn free_space(&self) -> Option<u64> {
            Some(0)
        }
    }

    /// File offers from many identities of one unknown source are held to
    /// that source's share: someone else still gets in.
    #[tokio::test]
    async fn offers_from_one_source_are_held_to_its_share() {
        let (_d, node) = mk();
        node.set_large_file_store(std::sync::Arc::new(NoFiles));
        let mut took = 0;
        for i in 0..2 * REQUEST_BURST as u64 {
            let s = Identity::generate().public();
            let o = threnody_core::transfer::Offer {
                sent_ms: 1,
                id: 10 + i,
                name: format!("f{i}.bin"),
                size: 100_000_000,
                root: [i as u8; 32],
                key: [7; 32],
                sensitive: false,
                forwarded: false,
                clip: None,
                caption: String::new(),
                album: 0,
                thumbnail: Vec::new(),
            };
            if node.on_file_offer(&s, &o.encode().unwrap()) {
                took += 1;
            }
        }
        eprintln!("offers stored (no source share): {took}");
        let honest = Identity::generate().public();
        let got = node.record_incoming_from(
            &honest,
            &text(9, "hello"),
            false,
            Some(RequestNet::Ip("10.9.9.9".parse().unwrap())),
        );
        assert_eq!(
            got,
            Recorded::New,
            "offers (one source, many identities) kept an honest stranger out"
        );
    }
}

#[cfg(test)]
mod request_share_tests {
    use super::*;
    use crate::node::{AcceptPolicy, NodeConfig};
    use threnody_core::Identity;
    use threnody_core::store::Home;

    fn text(id: u64, body: &str) -> AppMessage {
        AppMessage::Text {
            sent_ms: 1,
            body: body.into(),
            expires_in_s: None,
            id,
            quote: None,
            forwarded: false,
            preview: None,
            card: None,
        }
    }

    fn mk() -> (tempfile::TempDir, Node) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path());
        let identity = home.create_identity(None).unwrap();
        let (node, rx) = Node::new(NodeConfig {
            home,
            identity,
            policy: AcceptPolicy::Anyone,
            constant_rate: None,
            tunnel_port: None,
        })
        .unwrap();
        std::mem::forget(rx);
        (dir, node)
    }

    fn ip(s: &str) -> Option<RequestNet> {
        Some(RequestNet::Ip(s.parse().unwrap()))
    }

    /// Fresh identities from 2 addresses in each of 2 /24s leave room in
    /// the global burst for someone else.
    #[tokio::test]
    async fn four_addresses_in_two_slash24s_leave_others_room() {
        let (_d, node) = mk();
        let mut stored = 0;
        for a in ["198.51.100.1", "198.51.100.2", "203.0.113.1", "203.0.113.2"] {
            for i in 0..REQUEST_NETWORK_BURST as u64 {
                let s = Identity::generate().public();
                if node.record_incoming_from(&s, &text(i + 1, "x"), false, ip(a)) == Recorded::New {
                    stored += 1;
                }
            }
        }
        eprintln!("stored from 4 addresses in 2 /24s: {stored}");
        let honest = Identity::generate().public();
        let got = node.record_incoming_from(&honest, &text(9, "hello"), false, ip("192.0.2.77"));
        assert_eq!(got, Recorded::New, "two /24s kept an honest stranger out");
    }

    /// One stranger behind one relay, a fresh identity per request, takes
    /// at most the relay's share: a stranger behind another relay still
    /// gets in.
    #[tokio::test]
    async fn one_relayed_sender_leaves_other_relays_room() {
        let (_d, node) = mk();
        let relay = Some(RequestNet::Via([9; 32]));
        let mut stored = 0;
        for i in 0..2 * REQUEST_WIDE_NETWORK_BURST as u64 {
            let s = Identity::generate().public();
            if node.record_incoming_from(&s, &text(i + 1, "x"), false, relay) == Recorded::New {
                stored += 1;
            }
        }
        eprintln!("stored behind one relay: {stored}");
        let honest = Identity::generate().public();
        let other = Some(RequestNet::Via([7; 32]));
        let got = node.record_incoming_from(&honest, &text(9, "hello"), false, other);
        assert_eq!(
            got,
            Recorded::New,
            "a stranger behind another relay was put off"
        );
    }

    /// Strangers' deletions (of their own messages) don't take from the
    /// share mailbox requests have.
    #[tokio::test]
    async fn strangers_deleting_leave_the_mailbox_share_alone() {
        let (_d, node) = mk();
        let mut who = Vec::new();
        for a in ["198.51.100.1", "203.0.113.1", "192.0.2.1"] {
            let s = Identity::generate().public();
            for i in 0..REQUEST_NETWORK_BURST as u64 {
                assert_eq!(
                    node.record_incoming_from(&s, &text(i + 1, "x"), false, ip(a)),
                    Recorded::New
                );
            }
            who.push(s);
        }
        for s in &who {
            for i in 0..REQUEST_NETWORK_BURST as u64 {
                node.on_delete(s, &[], &[i + 1], DeleteMode::Trace);
            }
        }
        // A request opened from a mailbox (no source).
        let honest = Identity::generate().public();
        let got = node.record_incoming(&honest, &text(9, "hello"), true);
        assert_eq!(
            got,
            Recorded::New,
            "strangers' deletions kept a mailbox request out"
        );
    }

    /// One sender using two relays (a fresh identity per request) takes
    /// both relays' shares, and leaves the rest of what relayed requests
    /// share: a stranger behind a third relay still gets in.
    #[tokio::test]
    async fn one_sender_through_two_relays_leaves_other_relays_room() {
        let (_d, node) = mk();
        for r in [[1u8; 32], [2u8; 32]] {
            for i in 0..REQUEST_RELAY_BURST as u64 {
                let s = Identity::generate().public();
                let _ = node.record_incoming_from(
                    &s,
                    &text(i + 1, "x"),
                    false,
                    Some(RequestNet::Via(r)),
                );
            }
        }
        let honest = Identity::generate().public();
        let got = node.record_incoming_from(
            &honest,
            &text(9, "hello"),
            false,
            Some(RequestNet::Via([3; 32])),
        );
        assert_eq!(
            got,
            Recorded::New,
            "a stranger behind a third relay was put off"
        );
    }
}
