//! Application messages carried inside the ratchet (spec §6.1, §6.3), and the
//! length-hiding padding applied before encryption (spec §9, layer 1).
//!
//! ```text
//! AppMessage = { 0: kind uint, ? 1: sent_ms uint, ? 2: body, * uint => any }
//! ```

use const_cbor::Decoder;

use crate::card::Card;
use crate::cbor::{self, finish, read_map, required};
use crate::error::{Error, Result};
use crate::preview::LinkPreview;

/// Smallest padded plaintext size.
pub const PAD_MIN: usize = 256;
/// Above this, padding rounds up to a multiple of this size instead of the
/// next power of two.
pub const PAD_STEP_MAX: usize = 64 * 1024;
/// Smallest padded plaintext on a constant-rate link: the bucket an onion
/// cell (`Onion`, a 2048-byte cell and its circuit header) pads to. Cover,
/// cells and short messages on such a link are then one size, so an
/// observer can't tell ticks that carry circuit traffic from idle ones.
pub const PAD_LINK: usize = 4096;
/// Padded plaintext of every frame a session inside a relay or onion
/// circuit sends (call media aside, and anything larger). With the
/// ratchet header (2,415 bytes) and the relay's wrapping it makes a link
/// frame of the 8 KiB bucket, the smallest that holds a text of about
/// 4 KB: so on every hop texts up to that size, cover and control
/// messages are one size.
pub const PAD_CIRCUIT: usize = 5632;
/// Largest file a single message may carry.
pub const MAX_FILE: usize = 8 * 1024 * 1024;
/// `File` flag (key 6): the sender marked it sensitive.
pub const FILE_SENSITIVE: u64 = 1;
/// `File` flag (key 6): a voice message recorded in the app.
pub const FILE_VOICE: u64 = 2;
/// `File` flag (key 6): a video message recorded in the app.
pub const FILE_VIDEO: u64 = 4;
/// `Text` and `File` flag (key 6): forwarded from another chat.
pub const FORWARDED: u64 = 8;
/// `Text` flag (key 6): the sender turned its disappearing timer off on
/// purpose. Decoded as `expires_in_s: Some(0)`; key 4 is then left out,
/// so a peer that doesn't know the flag reads no timer, as before it.
pub const TIMER_OFF: u64 = 16;
/// Longest voice or video message, in milliseconds.
pub const MAX_CLIP_MS: u32 = 10 * 60 * 1000;

/// A voice or video message: a file recorded in the app to be played in
/// the chat, rather than one picked to send. Peers that don't know clips
/// show it as an ordinary file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clip {
    /// Video (with sound) rather than sound alone.
    pub video: bool,
    /// How long it plays, as the sender measured it (0 = unknown).
    pub duration_ms: u32,
}

impl Clip {
    /// The `File` flag bit for this clip.
    pub fn flag(self) -> u64 {
        if self.video { FILE_VIDEO } else { FILE_VOICE }
    }

    /// The clip `flags` and `duration_ms` describe, if any. Both clip bits
    /// at once are malformed.
    pub fn from_flags(flags: u64, duration_ms: u32) -> Result<Option<Self>> {
        match (flags & FILE_VOICE != 0, flags & FILE_VIDEO != 0) {
            (true, true) => Err(Error::Malformed("voice and video clip")),
            (false, false) => Ok(None),
            (_, video) => Ok(Some(Self {
                video,
                duration_ms: duration_ms.min(MAX_CLIP_MS),
            })),
        }
    }
}
/// `Hello` feature bit: this side acknowledges `Tracked` messages with
/// `Ack` and accepts them (so the other side may send both).
pub const FEATURE_ACKS: u64 = 1;
/// `Hello` feature bit: this side understands `Delete` (so it can be sent).
pub const FEATURE_DELETE: u64 = 2;
/// `Hello` feature bit: this side understands `Edit`.
pub const FEATURE_EDIT: u64 = 4;
/// Every feature this implementation has.
/// The peer understands `AppMessage::Identity` (profiles, reveals).
pub const FEATURE_IDENTITY: u64 = 8;
/// The peer understands `AppMessage::React`.
pub const FEATURE_REACT: u64 = 16;
/// The peer understands `AppMessage::Observed`.
pub const FEATURE_OBSERVED: u64 = 32;
/// The peer understands `AppMessage::Paths` and keeps the lease it implies.
pub const FEATURE_PATHS: u64 = 64;
/// The peer understands `AppMessage::Credential` (Appendix O).
pub const FEATURE_CREDENTIALS: u64 = 128;
/// The peer understands `AppMessage::Typing` (typing indicators).
pub const FEATURE_TYPING: u64 = 256;
/// The peer understands `AppMessage::Read` (read receipts).
pub const FEATURE_READ: u64 = 512;
/// The peer understands `AppMessage::Call` and `AppMessage::Media`
/// (voice and video calls, see `crate::call`).
pub const FEATURE_CALLS: u64 = 1024;
/// The peer understands `AppMessage::Pin` (pinned messages).
pub const FEATURE_PIN: u64 = 2048;
/// The peer understands `AppMessage::List` (shared lists).
pub const FEATURE_LISTS: u64 = 4096;
/// The peer understands `AppMessage::Tunnel` and WireGuard packets in
/// session datagrams (Appendix D, *Over the session*).
pub const FEATURE_TUNNEL: u64 = 8192;
/// The peer understands `AppMessage::Push` (wake-up endpoints, Appendix R).
pub const FEATURE_PUSH: u64 = 16384;
/// The peer sends timed hole-punching probes and accepts only those from
/// us (`rendezvous::timed_probe`, Appendix N).
pub const FEATURE_TIMED_PROBES: u64 = 32768;
/// The peer marks a disappearing timer it turned off with [`TIMER_OFF`],
/// so a `Text` from it with no timer means it never chose one.
pub const FEATURE_TIMER_OFF: u64 = 65536;
/// The peer understands `AppMessage::Receipt` (delivery and read receipts,
/// live or sealed through mailboxes, Appendix H).
pub const FEATURE_RECEIPTS: u64 = 131072;
/// The peer understands account messages 11-14: file fetches between our
/// own devices and tick sync (Appendix J, *Files* and *Ticks*).
pub const FEATURE_DEVICE_SYNC: u64 = 262144;
/// The peer understands `AppMessage::Offer` and `AppMessage::Transfer`:
/// files over [`MAX_FILE`] offered and pulled in pieces (Appendix U). Not
/// in [`FEATURES`]: a node adds it once the app installs a large-file
/// store (`Node::set_large_file_store`).
pub const FEATURE_LARGE_FILES: u64 = 524288;
/// The peer shows cards (Appendix V): only such peers get a card that
/// must not fall back to plain text (a secret, or one viewed once).
pub const FEATURE_CARDS: u64 = 1_048_576;
/// `Hello` feature bit: this side takes `Theme` (Appendix W).
pub const FEATURE_THEMES: u64 = 2_097_152;
/// The peer sends an admission frame before its handshake on radio links,
/// and its radio listener answers only admitted contacts (Appendix K).
pub const FEATURE_ADMIT: u64 = 4_194_304;
/// The peer, as a mailbox, takes ring requests (`mailbox` ops 6 and 7):
/// it wakes a contact that gave it a ring-enabled push endpoint at once
/// for a call (Appendix R, *Rings*).
pub const FEATURE_RING: u64 = 8_388_608;
/// The peer understands deposit grants and mailbox hints (`mailbox` ops 5
/// and 8): as a mailbox it hands a contact a grant key for deposits
/// addressed to that contact alone, and as a contact it keeps the hints
/// others send it (Appendix H, *Mailbox hints*).
pub const FEATURE_HINTS: u64 = 16_777_216;
/// The peer understands a holder's answer to its push registration
/// (`AppMessage::Push` with a `PushAnswer`, Appendix R, *The holder's
/// answer*): as a device it reads whether a holder took or refused its
/// endpoint, and as a holder it sends that answer to devices with this bit.
pub const FEATURE_PUSH_ANSWER: u64 = 33_554_432;

/// What a deletion leaves where the messages were (`Delete`'s flags).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DeleteMode {
    /// Nothing: our own devices' "delete for me", and (read from a peer)
    /// an older version's "delete for everyone", which counts as `Trace`.
    #[default]
    Remove,
    /// A placeholder, "This message was deleted".
    Trace,
    /// Nothing where it hadn't been seen yet; a placeholder where it had.
    NoTrace,
}

const DELETE_TRACE: u64 = 1;
const DELETE_NO_TRACE: u64 = 2;

impl DeleteMode {
    fn flags(self) -> u64 {
        match self {
            Self::Remove => 0,
            Self::Trace => DELETE_TRACE,
            Self::NoTrace => DELETE_NO_TRACE,
        }
    }

    fn from_flags(flags: u64) -> Self {
        if flags & DELETE_NO_TRACE != 0 {
            Self::NoTrace
        } else if flags & DELETE_TRACE != 0 {
            Self::Trace
        } else {
            Self::Remove
        }
    }
}
pub const FEATURES: u64 = FEATURE_CARDS
    | FEATURE_THEMES
    | FEATURE_ADMIT
    | FEATURE_ACKS
    | FEATURE_DELETE
    | FEATURE_EDIT
    | FEATURE_IDENTITY
    | FEATURE_REACT
    | FEATURE_OBSERVED
    | FEATURE_PATHS
    | FEATURE_CREDENTIALS
    | FEATURE_TYPING
    | FEATURE_READ
    | FEATURE_CALLS
    | FEATURE_PIN
    | FEATURE_LISTS
    | FEATURE_TUNNEL
    | FEATURE_PUSH
    | FEATURE_TIMED_PROBES
    | FEATURE_TIMER_OFF
    | FEATURE_RECEIPTS
    | FEATURE_DEVICE_SYNC
    | FEATURE_RING
    | FEATURE_HINTS
    | FEATURE_PUSH_ANSWER;
/// Longest quote snippet, in characters.
pub const MAX_QUOTE_CHARS: usize = 200;

/// Most mentions one message carries.
pub const MAX_MENTIONS: usize = 32;

/// Someone a group message mentions: the characters `start..start+len`
/// of its text (as written, "@Name"), and who (an account, or a device
/// whose account isn't known). Receivers show their own name for them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mention {
    pub start: u32,
    pub len: u32,
    pub who: [u8; 32],
}

impl Mention {
    /// The mentions of `list` that fit `text`, in order and apart, at most
    /// [`MAX_MENTIONS`]: what a receiver keeps.
    pub fn valid(list: Vec<Mention>, text: &str) -> Vec<Mention> {
        let chars = text.chars().count() as u64;
        let mut out: Vec<Mention> = Vec::new();
        for m in list {
            let end = u64::from(m.start) + u64::from(m.len);
            let after = out.last().is_none_or(|p| p.start + p.len <= m.start);
            if m.len > 0 && end <= chars && after && out.len() < MAX_MENTIONS {
                out.push(m);
            }
        }
        out
    }
}

/// The earlier message a reply quotes: its id, who sent it (a device),
/// and the start of its text, so the reply reads even where the original
/// isn't (deleted, expired, or from before we joined).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Quote {
    pub id: u64,
    pub author: [u8; 32],
    pub text: String,
}

impl Quote {
    /// A quote with `text` cut to [`MAX_QUOTE_CHARS`].
    pub fn new(id: u64, author: [u8; 32], text: &str) -> Self {
        Self {
            id,
            author,
            text: text.chars().take(MAX_QUOTE_CHARS).collect(),
        }
    }
}

/// `Pin` flag (key 6): unpin.
const PIN_REMOVE: u64 = 1;
/// `React` flag (key 6): take the reaction away.
const REACT_REMOVE: u64 = 1;
/// Most ids one `Ack` carries.
pub const MAX_ACK_IDS: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppMessage {
    /// The first message each side sends: opens the responder's sending
    /// chain, and says which optional features this side supports
    /// (`FEATURE_*` bits; 0 encodes exactly as before features existed).
    Hello { features: u64 },
    Text {
        sent_ms: u64,
        body: String,
        /// Disappearing-message timer (spec §6.1): both sides delete the
        /// message this many seconds after sending.
        expires_in_s: Option<u32>,
        /// The sender's id for this message, so it can later be deleted
        /// for everyone (0 = none).
        id: u64,
        /// The message this one replies to.
        quote: Option<Quote>,
        /// Forwarded from another chat.
        forwarded: bool,
        /// The sender's card for a link in `body` (key 13). Receivers keep
        /// it only if [`LinkPreview::for_text`] does.
        preview: Option<Box<LinkPreview>>,
        /// A card (Appendix V) the text stands for (key 14): `body` is its
        /// fallback text. Receivers keep it only if [`Card::clean`] does.
        card: Option<Box<Card>>,
    },
    File {
        sent_ms: u64,
        name: String,
        data: Vec<u8>,
        /// As for `Text`.
        id: u64,
        /// The sender marked it sensitive: show it covered until opened.
        sensitive: bool,
        /// Text sent with it, as with a photo (empty if none).
        caption: String,
        /// Files sent together share a random album id (0 = alone); the
        /// caption comes with the first.
        album: u64,
        /// A voice or video message rather than a plain file.
        clip: Option<Clip>,
        /// Forwarded from another chat.
        forwarded: bool,
    },
    /// Our current mesh/tunnel approval of the peer (spec §5.2). Sent at
    /// session start and whenever it changes.
    Approval { approved: bool },
    /// Cover traffic: indistinguishable on the wire, discarded on receipt.
    Cover,
    /// Offer a WireGuard tunnel (spec §8). Only sent and honoured between
    /// mutually approved peers; the preshared key comes from the session.
    TunnelOffer { wg_public: [u8; 32], port: u16 },
    /// An opaque group-layer message (MLS, see `threnody-groups`).
    Group(Vec<u8>),
    /// A shared list's state (`crate::lists::List`), to merge. Only to
    /// peers whose `Hello` has [`FEATURE_LISTS`].
    List(Vec<u8>),
    /// An opaque relay-circuit message (see `threnody-net::relay`).
    Relay(Vec<u8>),
    /// Our prekey bundle for the peer (`prekey::PrekeyBundle`, Appendix H).
    Prekeys(Vec<u8>),
    /// An opaque mailbox message (see `threnody-net::mailbox`).
    Mailbox(Vec<u8>),
    /// An opaque onion-circuit message (see `threnody-net::onion`).
    Onion(Vec<u8>),
    /// An opaque account / device-linking message (see `threnody-net::account`).
    Account(Vec<u8>),
    /// An opaque Wi-Fi Direct link message (see `threnody-net::direct`).
    Direct(Vec<u8>),
    /// Call signalling ([`crate::call::CallMsg`]). Only sent to peers whose
    /// `Hello` has [`FEATURE_CALLS`].
    Call(Vec<u8>),
    /// One sealed call media packet ([`crate::call::MediaKeys`]), on links
    /// that have no datagrams.
    Media(Vec<u8>),
    /// One WireGuard packet for the tunnel with the peer (Appendix D), on
    /// links that have no datagrams, when the tunnel's own UDP path is
    /// blocked. Only sent to peers whose `Hello` has [`FEATURE_TUNNEL`].
    Tunnel(Vec<u8>),
    /// Where to wake us when we sleep (`push::PushReg`, Appendix R), or that
    /// we withdrew it. Only to a mutually approved peer whose `Hello` has
    /// [`FEATURE_PUSH`].
    Push(Vec<u8>),
    /// Delivery and read receipts ([`crate::receipt::Receipt`]). Only to
    /// peers whose `Hello` has [`FEATURE_RECEIPTS`]; may be sealed for a
    /// mailbox.
    Receipt(Vec<u8>),
    /// A profile or a revealed identity ([`crate::persona::IdentityMsg`]).
    Identity(Vec<u8>),
    /// A file offered rather than sent inline
    /// ([`crate::transfer::Offer`], Appendix U). Only to peers whose
    /// `Hello` has [`FEATURE_LARGE_FILES`]; may be sealed for a mailbox.
    Offer(Vec<u8>),
    /// Pulling an offered file ([`crate::transfer::TransferMsg`]). Only to
    /// peers whose `Hello` has [`FEATURE_LARGE_FILES`].
    Transfer(Vec<u8>),
    /// `inner`, which the receiver acknowledges by `id` and delivers once
    /// even if it arrives again. Only sent to peers whose `Hello` has
    /// [`FEATURE_ACKS`]; never nested.
    Tracked { id: u64, inner: Box<AppMessage> },
    /// Acknowledges `Tracked` messages by id.
    Ack(Vec<u64>),
    /// Tells the peer that the messages with these sender-ids were
    /// displayed: "seen". Only sent to peers whose `Hello` has
    /// [`FEATURE_READ`]. Like `Ack`, bounded to [`MAX_ACK_IDS`].
    Read {
        conversation: Vec<u8>,
        ids: Vec<u64>,
    },
    /// Delete these messages (by the sender's `id`s). From a peer: its own
    /// messages, "delete for everyone". From one of our devices: any
    /// messages in `conversation`, which it deleted. Only sent to peers
    /// whose `Hello` has [`FEATURE_DELETE`].
    Delete {
        conversation: Vec<u8>,
        ids: Vec<u64>,
        /// What to leave where they were (flags at key 6; none from older
        /// versions). From a peer, anything but `NoTrace` leaves the
        /// placeholder; from our own devices, `Remove` is "delete for me".
        mode: DeleteMode,
    },
    /// A chat's theme (Appendix W, an encoded [`crate::theme::Theme`]):
    /// from the contact, for our chat with them; from one of our devices,
    /// for `conversation`. The newest one wins. Only sent to peers whose
    /// `Hello` has [`FEATURE_THEMES`].
    Theme {
        conversation: Vec<u8>,
        theme: Vec<u8>,
    },
    /// Replace the text of message `id` (the sender's own; or, from one of
    /// our devices, in `conversation`). Only sent to peers whose `Hello`
    /// has [`FEATURE_EDIT`].
    Edit {
        conversation: Vec<u8>,
        id: u64,
        body: String,
    },
    /// Add (or with `add` false, take away) the sender's `emoji` on message
    /// `id`, whoever sent it (or, from one of our devices, in
    /// `conversation`). Only sent to peers whose `Hello` has
    /// [`FEATURE_REACT`].
    React {
        conversation: Vec<u8>,
        id: u64,
        emoji: String,
        add: bool,
    },
    /// Pin (or with `pin` false, unpin) message `id` in a conversation
    /// (`conversation` as for `React`). Only sent to peers whose `Hello`
    /// has [`FEATURE_PIN`].
    Pin {
        conversation: Vec<u8>,
        id: u64,
        pin: bool,
    },
    /// The address and port the sender sees us at (Appendix N): our
    /// outside address, for rendezvous. Only to a peer whose `Hello` has
    /// [`FEATURE_OBSERVED`].
    Observed { addr: std::net::SocketAddr },
    /// Our paths and heartbeat (`rendezvous::Paths`), for repairing a lost
    /// session fast. Only to a mutually approved peer whose `Hello` has
    /// [`FEATURE_PATHS`].
    Paths(Vec<u8>),
    /// Credential issuance or presentation (`credential::CredMsg`,
    /// Appendix O). Only to a peer whose `Hello` has [`FEATURE_CREDENTIALS`].
    Credential(Vec<u8>),
    /// A relay directory request or answer (`directory::DirMsg`,
    /// Appendix P), over an anonymous link.
    Directory(Vec<u8>),
    /// "I am (or am not) typing right now": a transient hint, never
    /// tracked, sealed or stored. Only sent to a peer whose `Hello` has
    /// [`FEATURE_TYPING`].
    Typing { active: bool },
}

mod kind {
    pub const HELLO: u64 = 0;
    pub const TEXT: u64 = 1;
    pub const FILE: u64 = 2;
    pub const APPROVAL: u64 = 3;
    pub const COVER: u64 = 4;
    pub const TUNNEL_OFFER: u64 = 5;
    pub const GROUP: u64 = 6;
    pub const RELAY: u64 = 7;
    pub const PREKEYS: u64 = 8;
    pub const MAILBOX: u64 = 9;
    pub const ONION: u64 = 10;
    pub const ACCOUNT: u64 = 11;
    pub const DIRECT: u64 = 12;
    pub const TRACKED: u64 = 13;
    pub const ACK: u64 = 14;
    pub const DELETE: u64 = 15;
    pub const EDIT: u64 = 16;
    pub const IDENTITY: u64 = 17;
    pub const REACT: u64 = 18;
    pub const OBSERVED: u64 = 19;
    pub const PATHS: u64 = 20;
    pub const CREDENTIAL: u64 = 21;
    pub const DIRECTORY: u64 = 22;
    pub const TYPING: u64 = 23;
    pub const READ: u64 = 24;
    pub const CALL: u64 = 25;
    pub const MEDIA: u64 = 26;
    pub const PIN: u64 = 27;
    pub const LIST: u64 = 28;
    pub const TUNNEL: u64 = 29;
    pub const PUSH: u64 = 30;
    pub const RECEIPT: u64 = 31;
    pub const OFFER: u64 = 32;
    pub const TRANSFER: u64 = 33;
    pub const THEME: u64 = 34;
}

impl AppMessage {
    pub fn encode(&self) -> Result<Vec<u8>> {
        // These wrap bytes built first, so the (retried) encoder below
        // never re-encodes them.
        match self {
            Self::Tracked { id, inner } => {
                let inner = inner.encode()?;
                return cbor::to_vec(inner.len() + 32, |e| {
                    e.map_len(3)?.u8(0)?.uint(kind::TRACKED)?;
                    e.u8(2)?.bytes(&inner)?;
                    e.u8(5)?.uint(*id)?;
                    Ok(())
                });
            }
            Self::Ack(ids) => {
                let packed: Vec<u8> = ids.iter().flat_map(|i| i.to_be_bytes()).collect();
                return cbor::to_vec(packed.len() + 16, |e| {
                    e.map_len(2)?.u8(0)?.uint(kind::ACK)?;
                    e.u8(2)?.bytes(&packed)?;
                    Ok(())
                });
            }
            Self::Pin {
                conversation,
                id,
                pin,
            } => {
                return cbor::to_vec(conversation.len() + 32, |e| {
                    e.map_len(3 + usize::from(!*pin))?.u8(0)?.uint(kind::PIN)?;
                    e.u8(3)?.bytes(conversation)?;
                    e.u8(5)?.uint(*id)?;
                    if !*pin {
                        e.u8(6)?.uint(PIN_REMOVE)?;
                    }
                    Ok(())
                });
            }
            Self::Read { conversation, ids } => {
                let packed: Vec<u8> = ids.iter().flat_map(|i| i.to_be_bytes()).collect();
                return cbor::to_vec(packed.len() + conversation.len() + 24, |e| {
                    e.map_len(3)?.u8(0)?.uint(kind::READ)?;
                    e.u8(2)?.bytes(&packed)?;
                    e.u8(3)?.bytes(conversation)?;
                    Ok(())
                });
            }
            Self::Theme {
                conversation,
                theme,
            } => {
                return cbor::to_vec(theme.len() + conversation.len() + 32, |e| {
                    e.map_len(3)?.u8(0)?.uint(kind::THEME)?;
                    e.u8(2)?.bytes(theme)?;
                    e.u8(3)?.bytes(conversation)?;
                    Ok(())
                });
            }
            Self::Edit {
                conversation,
                id,
                body,
            } => {
                return cbor::to_vec(body.len() + conversation.len() + 32, |e| {
                    e.map_len(4)?.u8(0)?.uint(kind::EDIT)?;
                    e.u8(2)?.str(body)?;
                    e.u8(3)?.bytes(conversation)?;
                    e.u8(5)?.uint(*id)?;
                    Ok(())
                });
            }
            Self::React {
                conversation,
                id,
                emoji,
                add,
            } => {
                return cbor::to_vec(emoji.len() + conversation.len() + 40, |e| {
                    e.map_len(4 + usize::from(!*add))?
                        .u8(0)?
                        .uint(kind::REACT)?;
                    e.u8(2)?.str(emoji)?;
                    e.u8(3)?.bytes(conversation)?;
                    e.u8(5)?.uint(*id)?;
                    if !*add {
                        e.u8(6)?.uint(REACT_REMOVE)?;
                    }
                    Ok(())
                });
            }
            Self::Delete {
                conversation,
                ids,
                mode,
            } => {
                let packed: Vec<u8> = ids.iter().flat_map(|i| i.to_be_bytes()).collect();
                let flags = mode.flags();
                return cbor::to_vec(packed.len() + conversation.len() + 32, |e| {
                    e.map_len(3 + usize::from(flags != 0))?
                        .u8(0)?
                        .uint(kind::DELETE)?;
                    e.u8(2)?.bytes(&packed)?;
                    e.u8(3)?.bytes(conversation)?;
                    if flags != 0 {
                        e.u8(6)?.uint(flags)?;
                    }
                    Ok(())
                });
            }
            _ => {}
        }
        // A text's link card goes encoded, as its own CBOR.
        let text_preview = match self {
            Self::Text {
                preview: Some(p), ..
            } => Some(p.encode()?),
            _ => None,
        };
        let text_card = match self {
            Self::Text { card: Some(c), .. } => Some(c.encode()?),
            _ => None,
        };
        cbor::to_vec(self.size_hint(), |e| {
            match self {
                Self::Hello { features } => {
                    e.map_len(1 + usize::from(*features != 0))?
                        .u8(0)?
                        .uint(kind::HELLO)?;
                    if *features != 0 {
                        e.u8(5)?.uint(*features)?;
                    }
                }
                Self::Tracked { .. }
                | Self::Ack(_)
                | Self::Delete { .. }
                | Self::Theme { .. }
                | Self::Edit { .. }
                | Self::React { .. }
                | Self::Read { .. }
                | Self::Pin { .. } => {
                    unreachable!("encoded above")
                }
                Self::Cover => {
                    e.map_len(1)?.u8(0)?.uint(kind::COVER)?;
                }
                Self::Text {
                    sent_ms,
                    body,
                    expires_in_s,
                    id,
                    quote,
                    forwarded,
                    preview: _,
                    card: _,
                } => {
                    let preview = &text_preview;
                    let card = &text_card;
                    let expiry = expires_in_s.filter(|&s| s > 0);
                    let flags = u64::from(*forwarded) * FORWARDED
                        + u64::from(*expires_in_s == Some(0)) * TIMER_OFF;
                    e.map_len(
                        3 + usize::from(expiry.is_some())
                            + usize::from(*id != 0)
                            + usize::from(flags != 0)
                            + 3 * usize::from(quote.is_some())
                            + usize::from(preview.is_some())
                            + usize::from(card.is_some()),
                    )?
                    .u8(0)?
                    .uint(kind::TEXT)?;
                    e.u8(1)?.uint(*sent_ms)?;
                    e.u8(2)?.str(body)?;
                    if let Some(x) = expiry {
                        e.u8(4)?.u32(x)?;
                    }
                    if *id != 0 {
                        e.u8(5)?.uint(*id)?;
                    }
                    if flags != 0 {
                        e.u8(6)?.uint(flags)?;
                    }
                    if let Some(q) = quote {
                        e.u8(10)?.uint(q.id)?;
                        e.u8(11)?.bytes(&q.author)?;
                        e.u8(12)?.str(&q.text)?;
                    }
                    if let Some(p) = preview {
                        e.u8(13)?.bytes(p)?;
                    }
                    if let Some(c) = card {
                        e.u8(14)?.bytes(c)?;
                    }
                }
                Self::File {
                    sent_ms,
                    name,
                    data,
                    id,
                    sensitive,
                    caption,
                    album,
                    clip,
                    forwarded,
                } => {
                    let flags = (u64::from(*sensitive) * FILE_SENSITIVE)
                        | clip.map_or(0, |c| c.flag())
                        | (u64::from(*forwarded) * FORWARDED);
                    let duration = clip.map_or(0, |c| c.duration_ms);
                    e.map_len(
                        4 + usize::from(*id != 0)
                            + usize::from(flags != 0)
                            + usize::from(!caption.is_empty())
                            + usize::from(*album != 0)
                            + usize::from(duration != 0),
                    )?
                    .u8(0)?
                    .uint(kind::FILE)?;
                    e.u8(1)?.uint(*sent_ms)?;
                    e.u8(2)?.bytes(data)?;
                    e.u8(3)?.str(name)?;
                    if *id != 0 {
                        e.u8(5)?.uint(*id)?;
                    }
                    if flags != 0 {
                        e.u8(6)?.uint(flags)?;
                    }
                    if !caption.is_empty() {
                        e.u8(7)?.str(caption)?;
                    }
                    if *album != 0 {
                        e.u8(8)?.uint(*album)?;
                    }
                    if duration != 0 {
                        e.u8(9)?.u32(duration)?;
                    }
                }
                Self::TunnelOffer { wg_public, port } => {
                    e.map_len(3)?.u8(0)?.uint(kind::TUNNEL_OFFER)?;
                    e.u8(2)?.bytes(wg_public)?;
                    e.u8(3)?.u16(*port)?;
                }
                Self::Group(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::GROUP)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::Relay(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::RELAY)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::Prekeys(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::PREKEYS)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::Mailbox(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::MAILBOX)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::Onion(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::ONION)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::Account(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::ACCOUNT)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::Direct(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::DIRECT)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::Call(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::CALL)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::Media(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::MEDIA)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::Tunnel(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::TUNNEL)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::Push(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::PUSH)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::Receipt(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::RECEIPT)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::Identity(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::IDENTITY)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::Offer(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::OFFER)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::Transfer(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::TRANSFER)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::Paths(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::PATHS)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::Credential(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::CREDENTIAL)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::Directory(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::DIRECTORY)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::List(payload) => {
                    e.map_len(2)?.u8(0)?.uint(kind::LIST)?;
                    e.u8(2)?.bytes(payload)?;
                }
                Self::Approval { approved } => {
                    e.map_len(2)?.u8(0)?.uint(kind::APPROVAL)?;
                    e.u8(2)?.bool(*approved)?;
                }
                Self::Typing { active } => {
                    e.map_len(2)?.u8(0)?.uint(kind::TYPING)?;
                    e.u8(2)?.bool(*active)?;
                }
                Self::Observed { addr } => {
                    e.map_len(3)?.u8(0)?.uint(kind::OBSERVED)?;
                    match addr.ip() {
                        std::net::IpAddr::V4(a) => e.u8(2)?.bytes(&a.octets())?,
                        std::net::IpAddr::V6(a) => e.u8(2)?.bytes(&a.octets())?,
                    };
                    e.u8(3)?.u16(addr.port())?;
                }
            }
            Ok(())
        })
    }

    /// Roughly how many bytes this message encodes to.
    pub fn encoded_len_hint(&self) -> usize {
        self.size_hint()
    }

    fn size_hint(&self) -> usize {
        match self {
            Self::Text {
                body,
                quote,
                preview,
                card,
                ..
            } => {
                card.as_ref().map_or(0, |_| 512)
                    + body.len()
                    + quote.as_ref().map_or(0, |q| q.text.len() + 48)
                    + preview.as_ref().map_or(0, |p| {
                        p.url.len() + p.title.len() + p.description.len() + p.site.len()
                    })
                    + preview.as_ref().map_or(0, |p| p.image.len() + 48)
                    + 32
            }
            Self::File {
                name,
                data,
                caption,
                ..
            } => name.len() + data.len() + caption.len() + 64,
            Self::Group(p)
            | Self::Relay(p)
            | Self::Prekeys(p)
            | Self::Mailbox(p)
            | Self::Onion(p)
            | Self::Paths(p)
            | Self::Credential(p)
            | Self::Directory(p)
            | Self::List(p)
            | Self::Call(p)
            | Self::Media(p)
            | Self::Tunnel(p)
            | Self::Push(p)
            | Self::Receipt(p)
            | Self::Offer(p)
            | Self::Transfer(p)
            | Self::Identity(p) => p.len() + 16,
            Self::Theme {
                conversation,
                theme,
            } => conversation.len() + theme.len() + 32,
            Self::Tracked { inner, .. } => inner.size_hint() + 32,
            Self::Ack(ids) => ids.len() * 8 + 16,
            Self::Read { conversation, ids } => conversation.len() + ids.len() * 8 + 16,
            _ => 16,
        }
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        Self::decode_at(b, false)
    }

    /// `inside` is true for the message inside a `Tracked`, which may not
    /// be a wrapper itself. That is checked before decoding any deeper, so
    /// nesting can't recurse.
    fn decode_at(b: &[u8], inside: bool) -> Result<Self> {
        let mut dec = Decoder::new(b);
        let (mut k, mut ts, mut text, mut bytes, mut flag, mut name, mut port, mut expiry) =
            (None, None, None, None, None, None, None, None);
        let mut five = None;
        let mut conv = None;
        let mut flags = 0;
        let (mut caption, mut album, mut duration) = (None, 0, 0);
        let (mut quote_id, mut quote_author, mut quote_text) = (0, None, None);
        let mut preview = None;
        let mut card = None;
        read_map(&mut dec, |key, d| {
            match key {
                0 => k = Some(d.u64()?),
                1 => ts = Some(d.u64()?),
                2 => match d.peek_major() {
                    Some(const_cbor::Major::Text) => text = Some(d.str()?.to_owned()),
                    Some(const_cbor::Major::Bytes) => bytes = Some(d.bytes()?.to_vec()),
                    _ => flag = Some(d.bool()?),
                },
                3 => match d.peek_major() {
                    Some(const_cbor::Major::Text) => name = Some(d.str()?.to_owned()),
                    Some(const_cbor::Major::Bytes) => conv = Some(d.bytes()?.to_vec()),
                    _ => port = Some(d.u16()?),
                },
                4 => expiry = Some(d.u32()?),
                5 => five = Some(d.u64()?),
                6 => flags = d.u64()?,
                7 => caption = Some(d.str()?.to_owned()),
                8 => album = d.u64()?,
                9 => duration = d.u32()?,
                10 => quote_id = d.u64()?,
                11 => quote_author = Some(cbor::fixed_bytes::<32>(d)?),
                12 => quote_text = Some(d.str()?.to_owned()),
                13 => preview = Some(d.bytes()?.to_vec()),
                14 => card = Some(d.bytes()?.to_vec()),
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&dec)?;
        if inside && matches!(k, Some(kind::TRACKED | kind::ACK)) {
            return Err(Error::Malformed("nested tracked message"));
        }
        Ok(match required(k, "message kind")? {
            kind::HELLO => Self::Hello {
                features: five.unwrap_or(0),
            },
            kind::TRACKED => {
                let inner = Self::decode_at(&required(bytes, "tracked message")?, true)?;
                Self::Tracked {
                    id: required(five, "message id")?,
                    inner: Box::new(inner),
                }
            }
            kind::PIN => Self::Pin {
                conversation: required(conv, "conversation")?,
                id: required(five, "message id")?,
                pin: flags & PIN_REMOVE == 0,
            },
            kind::THEME => Self::Theme {
                conversation: required(conv, "conversation")?,
                theme: required(bytes, "theme")?,
            },
            kind::EDIT => Self::Edit {
                conversation: required(conv, "conversation")?,
                id: required(five, "message id")?,
                body: required(text, "text body")?,
            },
            kind::REACT => {
                let emoji = required(text, "emoji")?;
                if !crate::history::valid_emoji(&emoji) {
                    return Err(Error::Malformed("emoji"));
                }
                Self::React {
                    conversation: required(conv, "conversation")?,
                    id: required(five, "message id")?,
                    emoji,
                    add: flags & REACT_REMOVE == 0,
                }
            }
            kind::DELETE => {
                let packed = required(bytes, "deleted ids")?;
                if packed.len() % 8 != 0 || packed.len() / 8 > MAX_ACK_IDS {
                    return Err(Error::Malformed("delete"));
                }
                Self::Delete {
                    conversation: required(conv, "conversation")?,
                    ids: packed
                        .as_chunks::<8>()
                        .0
                        .iter()
                        .map(|c| u64::from_be_bytes(*c))
                        .collect(),
                    mode: DeleteMode::from_flags(flags),
                }
            }
            kind::ACK => {
                let packed = required(bytes, "acknowledged ids")?;
                if packed.len() % 8 != 0 || packed.len() / 8 > MAX_ACK_IDS {
                    return Err(Error::Malformed("ack"));
                }
                Self::Ack(
                    packed
                        .as_chunks::<8>()
                        .0
                        .iter()
                        .map(|c| u64::from_be_bytes(*c))
                        .collect(),
                )
            }
            kind::READ => {
                let packed = required(bytes, "read ids")?;
                if packed.len() % 8 != 0 || packed.len() / 8 > MAX_ACK_IDS {
                    return Err(Error::Malformed("read"));
                }
                Self::Read {
                    conversation: required(conv, "conversation")?,
                    ids: packed
                        .as_chunks::<8>()
                        .0
                        .iter()
                        .map(|c| u64::from_be_bytes(*c))
                        .collect(),
                }
            }
            kind::COVER => Self::Cover,
            kind::TEXT => {
                let body = required(text, "text body")?;
                // A card that doesn't decode or doesn't fit the text is
                // dropped; the message stands.
                let preview = preview
                    .and_then(|p| LinkPreview::decode(&p).ok())
                    .and_then(|p| p.for_text(&body))
                    .map(Box::new);
                // So is a card that doesn't decode or isn't fit to show.
                let card = card
                    .and_then(|c| Card::decode(&c).ok())
                    .and_then(Card::clean)
                    .map(Box::new);
                Self::Text {
                    sent_ms: ts.unwrap_or(0),
                    body,
                    preview,
                    card,
                    expires_in_s: expiry.or((flags & TIMER_OFF != 0).then_some(0)),
                    id: five.unwrap_or(0),
                    forwarded: flags & FORWARDED != 0,
                    // A quote names its message's sender (and, but for messages
                    // from before ids, its id); one that doesn't is dropped.
                    quote: quote_author
                        .map(|a| Quote::new(quote_id, a, quote_text.as_deref().unwrap_or(""))),
                }
            }
            kind::FILE => {
                let data = required(bytes, "file data")?;
                if data.len() > MAX_FILE {
                    return Err(Error::Malformed("file too large"));
                }
                Self::File {
                    sent_ms: ts.unwrap_or(0),
                    name: required(name, "file name")?,
                    data,
                    id: five.unwrap_or(0),
                    sensitive: flags & FILE_SENSITIVE != 0,
                    forwarded: flags & FORWARDED != 0,
                    caption: caption.unwrap_or_default(),
                    album,
                    clip: Clip::from_flags(flags, duration)?,
                }
            }
            kind::GROUP
            | kind::RELAY
            | kind::PREKEYS
            | kind::MAILBOX
            | kind::ONION
            | kind::ACCOUNT
            | kind::DIRECT
            | kind::CALL
            | kind::MEDIA
            | kind::TUNNEL
            | kind::PATHS
            | kind::CREDENTIAL
            | kind::DIRECTORY
            | kind::LIST
            | kind::PUSH
            | kind::RECEIPT
            | kind::OFFER
            | kind::TRANSFER
            | kind::IDENTITY => {
                let p = required(bytes, "payload")?;
                if p.len() > MAX_FILE + 4096 {
                    return Err(Error::Malformed("message too large"));
                }
                match k {
                    Some(kind::GROUP) => Self::Group(p),
                    Some(kind::RELAY) => Self::Relay(p),
                    Some(kind::PREKEYS) => Self::Prekeys(p),
                    Some(kind::ONION) => Self::Onion(p),
                    Some(kind::ACCOUNT) => Self::Account(p),
                    Some(kind::DIRECT) => Self::Direct(p),
                    Some(kind::IDENTITY) => Self::Identity(p),
                    Some(kind::PATHS) => Self::Paths(p),
                    Some(kind::CREDENTIAL) => Self::Credential(p),
                    Some(kind::DIRECTORY) => Self::Directory(p),
                    Some(kind::LIST) => Self::List(p),
                    Some(kind::CALL) => Self::Call(p),
                    Some(kind::MEDIA) => Self::Media(p),
                    Some(kind::TUNNEL) => Self::Tunnel(p),
                    Some(kind::PUSH) => Self::Push(p),
                    Some(kind::RECEIPT) => Self::Receipt(p),
                    Some(kind::OFFER) => Self::Offer(p),
                    Some(kind::TRANSFER) => Self::Transfer(p),
                    _ => Self::Mailbox(p),
                }
            }
            kind::TUNNEL_OFFER => Self::TunnelOffer {
                wg_public: required(bytes, "wireguard key")?
                    .try_into()
                    .map_err(|_| Error::Malformed("wireguard key length"))?,
                port: required(port, "wireguard port")?,
            },
            kind::APPROVAL => Self::Approval {
                approved: required(flag, "approval flag")?,
            },
            kind::TYPING => Self::Typing {
                active: required(flag, "typing flag")?,
            },
            kind::OBSERVED => {
                let b = required(bytes, "observed address")?;
                let ip = match <[u8; 4]>::try_from(b.as_slice()) {
                    Ok(v4) => std::net::IpAddr::from(v4),
                    Err(_) => std::net::IpAddr::from(
                        <[u8; 16]>::try_from(b.as_slice())
                            .map_err(|_| Error::Malformed("observed address"))?,
                    ),
                };
                Self::Observed {
                    addr: std::net::SocketAddr::new(ip, required(port, "observed port")?),
                }
            }
            other => return Err(Error::UnexpectedType(other)),
        })
    }
}

/// Pads with ISO/IEC 7816-4 (`0x80` then zeros) up to the next bucket:
/// powers of two from [`PAD_MIN`], then multiples of [`PAD_STEP_MAX`].
pub fn pad(mut msg: Vec<u8>) -> Vec<u8> {
    let target = padded_len(msg.len() + 1);
    msg.push(0x80);
    msg.resize(target, 0);
    msg
}

/// [`pad`], to at least `min` bytes (e.g. [`PAD_LINK`]). Receivers unpad
/// any length, so this needs nothing from the peer.
pub fn pad_at_least(mut msg: Vec<u8>, min: usize) -> Vec<u8> {
    let target = padded_len(msg.len() + 1).max(min);
    msg.push(0x80);
    msg.resize(target, 0);
    msg
}

pub fn padded_len(n: usize) -> usize {
    if n <= PAD_MIN {
        PAD_MIN
    } else if n <= PAD_STEP_MAX {
        n.next_power_of_two()
    } else {
        n.div_ceil(PAD_STEP_MAX) * PAD_STEP_MAX
    }
}

pub fn unpad(mut msg: Vec<u8>) -> Result<Vec<u8>> {
    let end = msg
        .iter()
        .rposition(|&b| b != 0)
        .ok_or(Error::Malformed("padding"))?;
    if msg[end] != 0x80 {
        return Err(Error::Malformed("padding"));
    }
    msg.truncate(end);
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A text's link card round-trips; one that doesn't fit the text is
    /// dropped and the text stands.
    #[test]
    fn texts_carry_link_cards() {
        let card = |url: &str| {
            Box::new(LinkPreview {
                url: url.into(),
                title: "Title".into(),
                ..LinkPreview::default()
            })
        };
        let text = |preview| AppMessage::Text {
            sent_ms: 1,
            body: "go to https://a.example/".into(),
            expires_in_s: None,
            id: 3,
            quote: None,
            forwarded: false,
            preview,
            card: None,
        };
        let m = text(Some(card("https://a.example/")));
        assert_eq!(AppMessage::decode(&m.encode().unwrap()).unwrap(), m);
        let elsewhere = text(Some(card("https://b.example/")));
        assert_eq!(
            AppMessage::decode(&elsewhere.encode().unwrap()).unwrap(),
            text(None)
        );
    }

    #[test]
    fn feature_bits_are_distinct_powers_of_two() {
        let bits = [
            FEATURE_ACKS,
            FEATURE_DELETE,
            FEATURE_EDIT,
            FEATURE_IDENTITY,
            FEATURE_REACT,
            FEATURE_OBSERVED,
            FEATURE_PATHS,
            FEATURE_CREDENTIALS,
            FEATURE_TYPING,
            FEATURE_READ,
            FEATURE_CALLS,
            FEATURE_PIN,
            FEATURE_LISTS,
            FEATURE_TUNNEL,
            FEATURE_PUSH,
            FEATURE_TIMED_PROBES,
            FEATURE_TIMER_OFF,
            FEATURE_RECEIPTS,
            FEATURE_DEVICE_SYNC,
            FEATURE_LARGE_FILES,
            FEATURE_CARDS,
            FEATURE_THEMES,
            FEATURE_ADMIT,
            FEATURE_RING,
            FEATURE_HINTS,
            FEATURE_PUSH_ANSWER,
        ];
        let mut all = 0;
        for b in bits {
            assert!(b.is_power_of_two(), "{b} is not a single bit");
            assert_eq!(all & b, 0, "{b} is used twice");
            all |= b;
        }
        // FEATURE_LARGE_FILES is added per node, once it has a large-file
        // store (see threnody-net).
        assert_eq!(
            all & !FEATURE_LARGE_FILES,
            FEATURES,
            "every bit is advertised, and only those"
        );
        assert_eq!(FEATURES & FEATURE_LARGE_FILES, 0);
    }

    #[test]
    fn quotes_are_cut_short_and_need_a_sender() {
        let long = "x".repeat(MAX_QUOTE_CHARS * 2);
        assert_eq!(
            Quote::new(1, [0; 32], &long).text.chars().count(),
            MAX_QUOTE_CHARS
        );
        let m = AppMessage::Text {
            sent_ms: 1,
            body: "hi".into(),
            expires_in_s: None,
            id: 2,
            quote: Some(Quote::new(0, [1; 32], "nothing")),
            forwarded: false,
            preview: None,
            card: None,
        };
        // Messages from before ids are quoted by sender and text alone.
        assert_eq!(AppMessage::decode(&m.encode().unwrap()).unwrap(), m);
        let mut b = m.encode().unwrap();
        // Without its sender (key 11), the quote is dropped.
        let at = b.windows(2).position(|w| w == [0x0b, 0x58]).unwrap();
        b.splice(at..at + 3 + 32, []);
        b[0] -= 1;
        let m = AppMessage::decode(&b).unwrap();
        let AppMessage::Text { quote, .. } = AppMessage::decode(&m.encode().unwrap()).unwrap()
        else {
            unreachable!()
        };
        assert_eq!(quote, None, "a quote without a sender is dropped");
    }

    #[test]
    fn messages_round_trip() {
        for m in [
            AppMessage::Hello { features: 0 },
            AppMessage::Observed {
                addr: "203.0.113.9:7450".parse().unwrap(),
            },
            AppMessage::Paths(vec![1, 2, 3]),
            AppMessage::Observed {
                addr: "[2001:db8::7]:61000".parse().unwrap(),
            },
            AppMessage::Hello {
                features: FEATURE_ACKS,
            },
            AppMessage::Tracked {
                id: u64::MAX,
                inner: Box::new(AppMessage::Group(vec![1])),
            },
            AppMessage::Tracked {
                id: 7,
                inner: Box::new(AppMessage::File {
                    sent_ms: 1,
                    name: "big".into(),
                    data: vec![3; MAX_FILE],
                    id: 0,
                    sensitive: false,
                    caption: String::new(),
                    album: 0,
                    clip: None,
                    forwarded: false,
                }),
            },
            AppMessage::Text {
                sent_ms: 3,
                body: "agreed".into(),
                expires_in_s: None,
                id: 9,
                quote: Some(Quote::new(5, [4; 32], "shall we?")),
                forwarded: false,
                preview: None,
                card: None,
            },
            AppMessage::Pin {
                conversation: vec![0; 33],
                id: 4,
                pin: true,
            },
            AppMessage::Pin {
                conversation: vec![1; 17],
                id: u64::MAX,
                pin: false,
            },
            AppMessage::List(vec![1, 2, 3]),
            AppMessage::Ack(vec![]),
            AppMessage::Ack(vec![1, u64::MAX]),
            AppMessage::Delete {
                conversation: vec![0; 33],
                ids: vec![7, u64::MAX],
                mode: DeleteMode::Remove,
            },
            AppMessage::Delete {
                conversation: vec![0; 33],
                ids: vec![7],
                mode: DeleteMode::Trace,
            },
            AppMessage::Delete {
                conversation: vec![0; 33],
                ids: vec![7],
                mode: DeleteMode::NoTrace,
            },
            AppMessage::Edit {
                conversation: vec![1; 17],
                id: 9,
                body: "better wording".into(),
            },
            AppMessage::Theme {
                conversation: vec![1; 17],
                theme: vec![0xa0],
            },
            AppMessage::Cover,
            AppMessage::Text {
                sent_ms: 42,
                body: "héllo".into(),
                expires_in_s: None,
                id: 0,
                quote: None,
                forwarded: false,
                preview: None,
                card: None,
            },
            AppMessage::Text {
                sent_ms: 43,
                body: "gone soon".into(),
                expires_in_s: Some(30),
                id: 0,
                quote: None,
                forwarded: false,
                preview: None,
                card: None,
            },
            AppMessage::Text {
                sent_ms: 44,
                body: "timer off on purpose".into(),
                expires_in_s: Some(0),
                id: 0,
                quote: None,
                forwarded: true,
                preview: None,
                card: None,
            },
            AppMessage::File {
                sent_ms: 1,
                name: "a.txt".into(),
                data: vec![0, 1, 2],
                id: 0,
                sensitive: false,
                caption: String::new(),
                album: 0,
                clip: None,
                forwarded: false,
            },
            AppMessage::File {
                sent_ms: 2,
                name: "IMG_1.jpg".into(),
                data: vec![0xFF, 0xD8],
                id: 9,
                sensitive: true,
                caption: "from the summit".into(),
                album: u64::MAX,
                clip: None,
                forwarded: false,
            },
            AppMessage::File {
                sent_ms: 3,
                name: "voice.m4a".into(),
                data: vec![1; 40],
                id: 10,
                sensitive: false,
                caption: String::new(),
                album: 0,
                clip: Some(Clip {
                    video: false,
                    duration_ms: 4_200,
                }),
                forwarded: false,
            },
            AppMessage::File {
                sent_ms: 4,
                name: "video.mp4".into(),
                data: vec![2; 40],
                id: 11,
                sensitive: true,
                caption: "look".into(),
                album: 0,
                clip: Some(Clip {
                    video: true,
                    duration_ms: 0,
                }),
                forwarded: false,
            },
            AppMessage::React {
                conversation: vec![1; 33],
                id: 7,
                emoji: "👍🏽".into(),
                add: true,
            },
            AppMessage::React {
                conversation: vec![2; 17],
                id: u64::MAX,
                emoji: "❤️".into(),
                add: false,
            },
            AppMessage::Approval { approved: true },
            AppMessage::Typing { active: true },
            AppMessage::Typing { active: false },
            AppMessage::TunnelOffer {
                wg_public: [7; 32],
                port: 51820,
            },
            AppMessage::Group(vec![1, 2, 3]),
            AppMessage::Relay(vec![4, 5]),
            AppMessage::Prekeys(vec![6]),
            AppMessage::Mailbox(vec![7]),
            AppMessage::Onion(vec![8]),
            AppMessage::Account(vec![9]),
            AppMessage::Direct(vec![10]),
            AppMessage::Call(vec![11]),
            AppMessage::Media(vec![12]),
            AppMessage::Tunnel(vec![13]),
            AppMessage::Push(vec![14]),
            AppMessage::Receipt(vec![1, 2, 3]),
            AppMessage::Offer(vec![4, 5]),
            AppMessage::Transfer(vec![6]),
        ] {
            assert_eq!(AppMessage::decode(&m.encode().unwrap()).unwrap(), m);
        }
    }

    #[test]
    fn receipts_feature_is_advertised() {
        assert_ne!(FEATURES & FEATURE_RECEIPTS, 0);
        assert_eq!(FEATURE_RECEIPTS.count_ones(), 1);
        let older = FEATURE_ACKS
            | FEATURE_DELETE
            | FEATURE_EDIT
            | FEATURE_IDENTITY
            | FEATURE_REACT
            | FEATURE_OBSERVED
            | FEATURE_PATHS
            | FEATURE_CREDENTIALS
            | FEATURE_TYPING
            | FEATURE_READ
            | FEATURE_CALLS
            | FEATURE_PIN
            | FEATURE_LISTS
            | FEATURE_TUNNEL
            | FEATURE_PUSH
            | FEATURE_TIMED_PROBES
            | FEATURE_TIMER_OFF;
        assert_eq!(older & FEATURE_RECEIPTS, 0, "the bit is taken");
    }

    #[test]
    fn hello_without_features_is_unchanged_and_tracking_is_bounded() {
        // Old peers sent (and expect) exactly this.
        assert_eq!(
            AppMessage::Hello { features: 0 }.encode().unwrap(),
            [0xa1, 0, 0]
        );
        let ack = |n: usize| AppMessage::Ack((0..n as u64).collect()).encode().unwrap();
        assert!(AppMessage::decode(&ack(MAX_ACK_IDS)).is_ok());
        assert!(AppMessage::decode(&ack(MAX_ACK_IDS + 1)).is_err());
        let nested = AppMessage::Tracked {
            id: 1,
            inner: Box::new(AppMessage::Tracked {
                id: 2,
                inner: Box::new(AppMessage::Cover),
            }),
        };
        assert!(AppMessage::decode(&nested.encode().unwrap()).is_err());
        let acked = AppMessage::Tracked {
            id: 1,
            inner: Box::new(AppMessage::Ack(vec![1])),
        };
        assert!(AppMessage::decode(&acked.encode().unwrap()).is_err());
        // Deep nesting is refused at the second level, without recursing.
        let mut deep = AppMessage::Cover;
        for i in 0..10_000 {
            deep = AppMessage::Tracked {
                id: i,
                inner: Box::new(deep),
            };
        }
        let deep = std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(move || deep.encode().unwrap())
            .unwrap()
            .join()
            .unwrap();
        let r = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || AppMessage::decode(&deep).is_err())
            .unwrap()
            .join()
            .unwrap();
        assert!(r);
        // A tracked message needs its id.
        let mut no_id = acked.encode().unwrap();
        no_id[0] = 0xa2;
        assert!(AppMessage::decode(&no_id).is_err());
    }

    #[test]
    fn clips_are_flagged_files() {
        let file = |flags: u64| {
            let b = cbor::to_vec(32, |e| {
                e.map_len(5)?.u8(0)?.uint(kind::FILE)?;
                e.u8(1)?.uint(1)?;
                e.u8(2)?.bytes(&[1, 2])?;
                e.u8(3)?.str("a.ogg")?;
                e.u8(6)?.uint(flags)?;
                Ok(())
            })
            .unwrap();
            AppMessage::decode(&b)
        };
        let clip = |m: AppMessage| match m {
            AppMessage::File {
                clip, sensitive, ..
            } => (clip, sensitive),
            _ => panic!("not a file"),
        };
        assert_eq!(
            clip(file(FILE_VOICE | FILE_SENSITIVE).unwrap()),
            (
                Some(Clip {
                    video: false,
                    duration_ms: 0
                }),
                true
            )
        );
        assert!(file(FILE_VOICE | FILE_VIDEO).is_err());
        // Bits from a later version are ignored, as before.
        assert_eq!(clip(file(1 << 40).unwrap()), (None, false));
    }

    #[test]
    fn padding_hides_length_within_bucket() {
        let a = pad(b"hi".to_vec());
        let b = pad(vec![7u8; 200]);
        assert_eq!(a.len(), PAD_MIN);
        assert_eq!(b.len(), PAD_MIN);
        assert_eq!(unpad(a).unwrap(), b"hi");
        assert_eq!(pad(vec![1; 300]).len(), 512);
        assert_eq!(padded_len(PAD_STEP_MAX + 1), 2 * PAD_STEP_MAX);
        assert!(unpad(vec![0; 10]).is_err());
        assert_eq!(unpad(pad(vec![0x80, 0])).unwrap(), vec![0x80, 0]);
    }

    #[test]
    fn link_padding_makes_cover_and_cells_one_size() {
        let cover = AppMessage::Cover.encode().unwrap();
        let cell = AppMessage::Onion(vec![0; crate::onion::CELL_LEN + 16])
            .encode()
            .unwrap();
        assert_eq!(pad_at_least(cover.clone(), PAD_LINK).len(), PAD_LINK);
        assert_eq!(pad_at_least(cell.clone(), PAD_LINK).len(), PAD_LINK);
        assert_eq!(pad(cell).len(), PAD_LINK, "a cell fills the link bucket");
        assert_eq!(
            unpad(pad_at_least(cover.clone(), PAD_LINK)).unwrap(),
            cover,
            "plain unpadding reads it"
        );
        // Bigger messages keep their own bucket.
        assert_eq!(pad_at_least(vec![1; 5000], PAD_LINK).len(), 8192);
    }
}
