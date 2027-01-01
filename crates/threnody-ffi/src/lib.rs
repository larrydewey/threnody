//! UniFFI bindings for embedding a Threnody node in apps (Android via
//! Kotlin, iOS via Swift, and Python for tests and scripting).
//!
//! The API is deliberately small and blocking: each call runs on the
//! node's own Tokio runtime, so apps call it from a background thread and
//! drain events with [`ThrenodyNode::next_event`].

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use threnody_core::history::{ConversationId, FileNote, Notify};
use threnody_core::store::{Home, Lookup};
use threnody_core::{AppMessage, Fingerprint, PublicIdentity, safety_number};
use threnody_net::history::OutgoingFile;
use threnody_net::{AcceptPolicy, Event, Node, NodeConfig};
use tokio::runtime::Runtime;
use tokio::sync::mpsc::UnboundedReceiver;

uniffi::setup_scaffolding!();

mod applock;
pub use applock::{
    AppLockClock, LockKind, LockOutcome, LockSettings, app_lock, app_lock_enabled,
    biometric_unlocked, clear_app_lock, lock_secret_ok, set_app_lock, set_duress_pin,
    set_lock_policy, unlock_app, wipe_home,
};
mod calls;
mod cards;
pub use cards::{
    CardInfo, CardItemInfo, SecretFieldInfo, card_brand, card_number_valid, card_text,
    format_card_expiry, format_card_number,
};
mod folders;
mod lists;
mod media;
pub use folders::{ChatUnread, FolderInfo, QuietSlotInfo};
pub use lists::{ListInfo, ListItemInfo};
pub use media::{is_sealed_media, media_size, secure_delete_file};
mod groupcalls;
mod groups;
mod persona;
mod present;
pub use present::{
    METERED_COVER_MS, MentionSpan, ShownText, TextLink, TextRange, cover_interval_ms,
    entry_preview, file_label, image_needs_conversion, is_image_name, looks_like_handle,
    safe_file_name, search_matches, search_ranges, show_mentions, text_links,
};
mod push;
#[cfg(all(feature = "radio", target_os = "linux"))]
mod radio;
pub use push::{PushAnswerEntry, PushEndpoint, WakeReport};
mod schedule;
pub use schedule::{ScheduleFailure, ScheduledInfo};
mod tap;
mod themes;
pub use themes::{
    BackgroundInfo, PatternInfo, PictureInfo, ShapeInfo, ThemeInfo, ThemePackInfo,
    max_background_photo, max_picture_photo, night_color, pattern_name, pattern_shapes,
    theme_colors, theme_gradients, theme_packs, theme_patterns,
};
mod transfer;
pub use tap::{NfcCard, NfcFailure, NfcOutcome, NfcReader, NfcStep, NfcTransport};
pub use transfer::{LargeFileStore, ReservedFile, TransferState};
mod volunteer;
pub use persona::{PersonaRecord, ProfileAttr};
pub use volunteer::{
    CredentialAskRecord, CredentialOfferRecord, CredentialRecord, DirectoryRecord,
    DirectoryRelayRecord, PendingCredentials, relay_addrs,
};

pub use calls::{CallRecord, CallStats, VideoFrame};
pub use groupcalls::{GroupCallParticipant, GroupCallRecord, GroupVideoFrame};
pub use groups::{
    GroupBanner, GroupInfo, GroupInvite, GroupMemberAction, GroupMemberRow, MemberRole,
};
use threnody_groups::node::GroupNode;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum ThrenodyError {
    // Not `message`: that would clash with `Throwable.message` in Kotlin.
    #[error("{reason}")]
    Failed { reason: String },
}

fn fail(e: impl std::fmt::Display) -> ThrenodyError {
    ThrenodyError::Failed {
        reason: e.to_string(),
    }
}

type Result<T> = std::result::Result<T, ThrenodyError>;

/// Cover-traffic interval a node starts with (see `set_cover_traffic`).
pub const DEFAULT_COVER_MS: u32 = 2000;

/// A contact as an app shows it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ContactInfo {
    pub fingerprint: String,
    pub name: Option<String>,
    pub mutually_approved: bool,
    pub verified: bool,
    pub account: Option<String>,
    pub connected: bool,
    /// We want its messages (else they're requests); see `accept_contact`.
    pub accepted: bool,
    pub blocked: bool,
    /// What it shares of its profile with us, as it describes itself.
    pub shared_profile: Vec<ProfileAttr>,
    /// The main identity it proved it is (it reached us as a persona),
    /// and the invite it gave to reach that identity.
    pub revealed: Option<String>,
    pub revealed_invite: Option<String>,
    /// We approved them (regardless of whether they approved us back).
    pub local_approved: bool,
}

/// A device of our account.
/// Internet reachability (Appendix N), for status displays.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReachInfo {
    pub enabled: bool,
    /// Joined the public DHT.
    pub online: bool,
    /// Our addresses as contacts would dial them.
    pub addresses: Vec<String>,
    /// Our NAT gives a new outside port per destination: direct paths
    /// are unlikely.
    pub symmetric: bool,
    /// Contacts being hole-punched right now.
    pub punching: u32,
}

/// WireGuard tunnel info for this device.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct WireguardInfo {
    /// This device's WireGuard static public key (base64).
    pub public_key: String,
    /// This device's overlay IPv6 ULA address.
    pub overlay: String,
}

/// A link card: on a message (what its sender's device found at `url`),
/// or one to send with a message whose text has that link. `image` is a
/// JPEG thumbnail of at most [`max_preview_image`] bytes, or empty; from
/// `fetch_link_preview` it is the site's image as downloaded, for the app
/// to shrink first.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LinkPreviewInfo {
    pub url: String,
    pub title: String,
    pub description: String,
    pub site: String,
    pub image: Vec<u8>,
}

impl From<threnody_core::LinkPreview> for LinkPreviewInfo {
    fn from(p: threnody_core::LinkPreview) -> Self {
        Self {
            url: p.url,
            title: p.title,
            description: p.description,
            site: p.site,
            image: p.image,
        }
    }
}

impl From<LinkPreviewInfo> for threnody_core::LinkPreview {
    fn from(p: LinkPreviewInfo) -> Self {
        Self {
            url: p.url,
            title: p.title,
            description: p.description,
            site: p.site,
            image: p.image,
        }
    }
}

/// The largest thumbnail an offered file carries: apps make a JPEG within
/// this of a photo or video too large for one message.
#[uniffi::export]
pub fn max_offer_thumbnail() -> u32 {
    threnody_core::transfer::MAX_THUMBNAIL as u32
}

/// The largest preview image a message carries: apps shrink the fetched
/// one to a JPEG within this.
#[uniffi::export]
pub fn max_preview_image() -> u32 {
    threnody_core::preview::MAX_PREVIEW_IMAGE as u32
}

/// A URL preview with Open Graph meta tags.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UrlPreview {
    /// The original URL.
    pub url: String,
    /// The page title (from og:title or <title>).
    pub title: Option<String>,
    /// The page description (from og:description or meta description).
    pub description: Option<String>,
    /// The preview image URL (from og:image).
    pub image_url: Option<String>,
    /// The site name (from og:site_name).
    pub site_name: Option<String>,
    /// The content type (from og:type).
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceInfo {
    pub fingerprint: String,
    pub name: String,
    pub this_device: bool,
}

/// One stored message.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HistoryEntry {
    pub at_ms: u64,
    pub outgoing: bool,
    pub device: String,
    pub text: String,
    pub disappearing: bool,
    /// Set when the entry is a file transfer (then `text` is empty).
    pub file: Option<FileInfo>,
    /// An outgoing message a device of the recipient acknowledged (for a
    /// group, every recipient did).
    pub delivered: bool,
    /// An outgoing message that the recipient displayed: "seen".
    pub read: bool,
    /// The id to delete it by (`delete_messages`); 0 = none, use
    /// `delete_entry` with `at_ms` and `device`.
    pub id: u64,
    /// The text was edited after sending.
    pub edited: bool,
    /// For outgoing group messages: how many members it went to, and how
    /// many acknowledged their copy (forwarded or mailbox copies don't
    /// count until the member itself acknowledges).
    pub recipients: u32,
    pub delivered_to: u32,
    /// Reactions, one per emoji in the order first added.
    pub reactions: Vec<ReactionInfo>,
    /// The message this one replies to.
    pub quote: Option<QuoteInfo>,
    /// Who it mentions, in order.
    pub mentions: Vec<MentionInfo>,
    /// A poll (its question is `text`).
    pub poll: Option<PollInfo>,
    /// Forwarded from another chat.
    pub forwarded: bool,
    /// A list shared here (its hex id; open it with `list`).
    pub list: Option<String>,
    /// The ticks to show on an outgoing message (`None` for incoming
    /// ones). Apps add "from your other device" themselves when `device`
    /// isn't this one.
    pub tick: TickMark,
    /// The sender's card for a link in `text`.
    #[uniffi(default = None)]
    pub preview: Option<LinkPreviewInfo>,
    /// A card the message stands for (Appendix V); `text` is what it says
    /// to an app without cards. A view-once card from someone else comes
    /// without its contents (`opened` false): `open_card` gives them.
    #[uniffi(default = None)]
    pub card: Option<CardInfo>,
    /// When the entry is a notice of what happened (not a message): drawn
    /// as a quiet centred line; `text` says it in a sentence.
    #[uniffi(default = None)]
    pub notice: Option<NoticeInfo>,
}

/// What a notice in a chat says happened.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum NoticeInfo {
    /// A message deleted for everyone stood here: "This message was
    /// deleted", or on our own, "You deleted this message".
    Deleted,
    /// A call (the entry's `outgoing` says who called): how it went, and
    /// how long it lasted once answered. Tapping it calls back.
    Call {
        video: bool,
        outcome: CallOutcomeInfo,
        duration_s: u32,
    },
    /// Someone joined or left a group, or was added or removed.
    Member,
    /// A group member's role changed.
    Role,
    /// Disappearing messages were set (seconds; 0: turned off).
    Timer { secs: u32 },
    /// A contact's device came or went, or we verified them.
    Security,
    /// The chat's theme (or a group's picture) changed (Appendix W).
    Theme,
}

/// How a call went, as this device saw it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum CallOutcomeInfo {
    Answered,
    /// Rang here unanswered (counts as unread).
    Missed,
    Declined,
    /// They were busy, or (rang here) we were: missed.
    Busy,
    NoAnswer,
    Cancelled,
    Failed,
    AnsweredElsewhere,
}

impl From<threnody_core::notice::Notice> for NoticeInfo {
    fn from(n: threnody_core::notice::Notice) -> Self {
        use threnody_core::notice::{CallOutcome as O, Notice};
        match n {
            Notice::Deleted => Self::Deleted,
            Notice::Call {
                video,
                outcome,
                duration_s,
                ..
            } => Self::Call {
                video,
                outcome: match outcome {
                    O::Answered => CallOutcomeInfo::Answered,
                    O::Missed => CallOutcomeInfo::Missed,
                    O::Declined => CallOutcomeInfo::Declined,
                    O::Busy => CallOutcomeInfo::Busy,
                    O::NoAnswer => CallOutcomeInfo::NoAnswer,
                    O::Cancelled => CallOutcomeInfo::Cancelled,
                    O::Failed => CallOutcomeInfo::Failed,
                    O::AnsweredElsewhere => CallOutcomeInfo::AnsweredElsewhere,
                },
                duration_s,
            },
            Notice::Member { .. } => Self::Member,
            Notice::Role { .. } => Self::Role,
            Notice::Timer { secs } => Self::Timer { secs },
            Notice::Security { .. } => Self::Security,
            Notice::Theme { .. } => Self::Theme,
        }
    }
}

/// The ticks an outgoing message shows, weakest first (so the weakest
/// of several is the smallest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, uniffi::Enum)]
pub enum TickMark {
    /// Nothing to show: incoming, or a message from another of our
    /// devices whose delivery this device hasn't heard of.
    None,
    /// Sent from this device.
    Sent,
    /// A group message some members have.
    Partial {
        delivered: u32,
        recipients: u32,
    },
    Delivered,
    Read,
}

/// What `e` shows as ticks, on the device `this_device`. A message sent
/// from another of our devices never shows just "sent": this device
/// can't know that, only what that device has told it since.
pub(crate) fn tick_mark(e: &threnody_core::history::Entry, this_device: [u8; 32]) -> TickMark {
    if !e.outgoing {
        TickMark::None
    } else if e.delivered && e.read_ms != 0 {
        TickMark::Read
    } else if e.delivered {
        TickMark::Delivered
    } else if e.recipients > 0 && !e.delivered_to.is_empty() {
        TickMark::Partial {
            delivered: u32::try_from(e.delivered_to.len()).unwrap_or(u32::MAX),
            recipients: e.recipients,
        }
    } else if e.device == this_device {
        TickMark::Sent
    } else {
        TickMark::None
    }
}

/// Where a file's contents are, for an entry without them on this device
/// (see `fetch_file`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FileFetch {
    /// Nothing can bring it here (no other device, or no file store):
    /// say it isn't on this device.
    NotHere,
    /// Another of our devices may have it: tap to get it.
    Idle,
    /// Asked for; waiting for another of our devices to connect.
    Waiting,
    /// Coming from another of our devices.
    Fetching { received: u64, total: u64 },
    /// None of our other devices has it (tapping asks again).
    Unavailable,
}

impl From<threnody_net::FetchState> for FileFetch {
    fn from(s: threnody_net::FetchState) -> Self {
        use threnody_net::FetchState as S;
        match s {
            S::NotHere => Self::NotHere,
            S::Idle => Self::Idle,
            S::Waiting => Self::Waiting,
            S::Fetching { received, total } => Self::Fetching { received, total },
            S::Unavailable => Self::Unavailable,
        }
    }
}

/// A queued fetch: the entry it is for (by `at_ms` and `device`, as in
/// `HistoryEntry`) and where it is.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FileProgress {
    pub at_ms: u64,
    pub device: String,
    pub fetch: FileFetch,
}

/// A poll: its options with how many chose each and whether we did, and
/// how many voted.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PollInfo {
    pub options: Vec<PollOption>,
    pub multi: bool,
    pub closed: bool,
    pub voters: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PollOption {
    pub text: String,
    pub votes: u32,
    pub mine: bool,
}

/// Someone a message mentions: characters `start..start+len` of its text
/// (as the sender wrote it), shown as `@` and the name of `device` (one of
/// theirs). `mine`: it's us.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MentionInfo {
    pub start: u32,
    pub len: u32,
    pub device: String,
    pub mine: bool,
}

/// When a chat's new messages notify (`quiet` on its events otherwise).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NotifyLevel {
    All,
    /// In groups, only messages that mention us or reply to us.
    Mentions,
    Off,
}

impl From<Notify> for NotifyLevel {
    fn from(n: Notify) -> Self {
        match n {
            Notify::All => Self::All,
            Notify::Mentions => Self::Mentions,
            Notify::Off => Self::Off,
        }
    }
}

impl From<NotifyLevel> for Notify {
    fn from(n: NotifyLevel) -> Self {
        match n {
            NotifyLevel::All => Self::All,
            NotifyLevel::Mentions => Self::Mentions,
            NotifyLevel::Off => Self::Off,
        }
    }
}

/// What a reply quotes: the message's id (as [`HistoryEntry::id`]), its
/// sender's device, and the start of its text (empty once the message is
/// deleted or has disappeared).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct QuoteInfo {
    pub id: u64,
    pub author: String,
    pub text: String,
}

/// A message found by `search_all`: where it is, and the message. For a
/// chat with a contact `peer` is a device of theirs (preferring a
/// connected one) to open the chat by; for a group, `group` is its id.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SearchHit {
    pub peer: Option<String>,
    pub group: Option<String>,
    pub entry: HistoryEntry,
}

/// One emoji on a message: how many reacted with it, and whether we did.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReactionInfo {
    pub emoji: String,
    pub count: u32,
    pub mine: bool,
}

/// A file in history: its name, size and where the app saved it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FileInfo {
    pub name: String,
    pub size: u64,
    pub location: Option<String>,
    /// Marked sensitive by its sender: show it covered until opened.
    pub sensitive: bool,
    /// Files sent together share an album id (0 = alone); the caption is
    /// the text of the album's first entry.
    pub album: u64,
    /// A voice or video message: play it in the chat.
    pub clip: Option<Clip>,
    /// Without a `location`: whether and how its contents can come from
    /// another of our devices.
    pub fetch: FileFetch,
}

/// A voice or video message, recorded in the app: a file that plays in
/// the chat. Peers without clips see an ordinary file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct Clip {
    /// Video with sound, rather than sound alone.
    pub video: bool,
    /// How long it plays, as its sender measured it (0 = unknown).
    pub duration_ms: u32,
}

impl From<threnody_core::message::Clip> for Clip {
    fn from(c: threnody_core::message::Clip) -> Self {
        Self {
            video: c.video,
            duration_ms: c.duration_ms,
        }
    }
}

impl From<Clip> for threnody_core::message::Clip {
    fn from(c: Clip) -> Self {
        Self {
            video: c.video,
            duration_ms: c.duration_ms.min(threnody_core::message::MAX_CLIP_MS),
        }
    }
}

/// What goes with a file: whether it is sensitive, its caption, the
/// album it belongs to (0 = alone; see `album_id`), and whether it is a
/// voice or video message.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct FileOptions {
    pub sensitive: bool,
    pub caption: String,
    pub album: u64,
    #[uniffi(default = None)]
    pub clip: Option<Clip>,
    /// Forwarded from another chat.
    #[uniffi(default = false)]
    pub forwarded: bool,
    /// A small JPEG of it (at most 24 KiB) shown before a large file is
    /// downloaded (`send_file_at`); ignored for a file sent inline.
    #[uniffi(default = None)]
    pub thumbnail: Option<Vec<u8>>,
}

/// A fresh album id for photos or files sent together.
#[uniffi::export]
pub fn album_id() -> u64 {
    threnody_net::history::album_id()
}

/// Whether this build carries call media (the `calls` feature). Builds
/// without it (the F-Droid build, iOS) hide call buttons, and their nodes
/// leave `FEATURE_CALLS` out of `Hello`, so contacts don't ring them.
/// Callable before any node is open.
#[uniffi::export]
pub fn calls_built_in() -> bool {
    cfg!(feature = "calls")
}

/// Whether a file is a photo whose location and camera details the node
/// can't remove (HEIC, AVIF, TIFF and camera raw), going by its first bytes
/// (32 are enough) rather than its name. The app sends such a photo as
/// JPEG; the node refuses it as it is while metadata removal is on.
#[uniffi::export]
pub fn needs_converting(head: Vec<u8>) -> bool {
    threnody_core::media::needs_converting(&head)
}

/// A QR code as a square of modules, row by row (`true` = dark).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct QrMatrix {
    pub size: u32,
    pub dark: Vec<bool>,
}

/// Encodes `text` (an invite link or link code) as a QR code for apps to draw.
#[uniffi::export]
pub fn qr_matrix(text: String) -> Result<QrMatrix> {
    let code = qrcode::QrCode::new(text.as_bytes()).map_err(fail)?;
    Ok(QrMatrix {
        size: u32::try_from(code.width()).map_err(fail)?,
        dark: code
            .to_colors()
            .into_iter()
            .map(|c| c == qrcode::Color::Dark)
            .collect(),
    })
}

/// Looks for a QR code in a greyscale image (a camera frame's luma
/// plane: `width` × `height` pixels, rows `row_stride` bytes apart) and
/// returns the text of the first one that decodes.
#[uniffi::export]
pub fn decode_qr(width: u32, height: u32, row_stride: u32, luma: Vec<u8>) -> Option<String> {
    let (w, h, stride) = (width as usize, height as usize, row_stride as usize);
    if w == 0 || h == 0 || stride < w || luma.len() < stride * (h - 1) + w {
        return None;
    }
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| luma[y * stride + x]);
    img.detect_grids()
        .into_iter()
        .find_map(|g| g.decode().ok().map(|(_, text)| text))
}

/// What a link is, for routing it: an invite (Appendix S), a device link
/// code (Appendix J) or a relay directory (Appendix P).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LinkKind {
    Invite,
    DeviceLink,
    Directory,
}

/// A link [`classify_link`] recognised. `link` is the trimmed text as
/// given (not re-serialised, so query fields a newer version adds
/// survive); `fingerprint` the device it leads to (invites and link
/// codes), formatted as `device_fingerprint()` is; `directory_id` and
/// `directory_id_hex` a directory's short id and full issuer id, as
/// `DirectoryRecord.id` and `.id_hex`. Compare directories by
/// `directory_id_hex`: one issuer id has many spellings in a link.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LinkInfo {
    pub kind: LinkKind,
    pub link: String,
    pub fingerprint: Option<String>,
    pub directory_id: Option<String>,
    pub directory_id_hex: Option<String>,
}

/// Longest text [`classify_link`] looks at (clipboards can hold anything).
const MAX_LINK_CHARS: usize = 4096;

/// Whether `text` is exactly one well-formed Threnody link, and which.
/// Strict: it must parse in full, so `threnody://nonsense` or a sentence
/// containing a link is not one. Apps route clicked, scanned and copied
/// links with it.
#[uniffi::export]
pub fn classify_link(text: String) -> Option<LinkInfo> {
    use threnody_core::{account::LinkCode, directory, invite};
    let t = text.trim();
    if t.len() > MAX_LINK_CHARS || t.chars().any(char::is_whitespace) {
        return None;
    }
    let info = |kind, fingerprint, directory_id, directory_id_hex| LinkInfo {
        kind,
        link: t.to_owned(),
        fingerprint,
        directory_id,
        directory_id_hex,
    };
    // The scheme decides which parser runs, so one kind of link is never
    // taken for another.
    if t.starts_with(threnody_core::account::LINK_SCHEME) {
        let c: LinkCode = t.parse().ok()?;
        Some(info(
            LinkKind::DeviceLink,
            Some(c.device.to_string()),
            None,
            None,
        ))
    } else if t.starts_with(directory::LINK_SCHEME) {
        let d: directory::DirectoryLink = t.parse().ok()?;
        Some(info(
            LinkKind::Directory,
            None,
            Some(directory::short_id(&d.issuer)),
            Some(volunteer::hex(&d.issuer)),
        ))
    } else if t.starts_with(invite::SCHEME) {
        let l: invite::InviteLink = t.parse().ok()?;
        Some(info(
            LinkKind::Invite,
            Some(l.fingerprint.to_string()),
            None,
            None,
        ))
    } else {
        None
    }
}

/// Whether the identity in `home` is sealed with a passphrase (false when
/// there is no identity yet). Call before `open` to decide what to pass.
#[uniffi::export]
pub fn identity_is_sealed(home: String) -> Result<bool> {
    let home = Home::new(home);
    if !home.has_identity() {
        return Ok(false);
    }
    home.identity_is_sealed().map_err(fail)
}

/// Adds, changes or removes (`new = None`) the passphrase sealing the
/// identity in `home`. Use it while no node has `home` open.
#[uniffi::export]
pub fn change_passphrase(home: String, current: Option<String>, new: Option<String>) -> Result<()> {
    Home::new(home)
        .change_passphrase(
            current.as_deref().map(str::as_bytes),
            new.as_deref().map(str::as_bytes),
        )
        .map_err(fail)
}

/// The shortest passphrase [`ThrenodyNode::export_backup`] accepts.
#[uniffi::export]
pub fn backup_passphrase_min_chars() -> u32 {
    threnody_core::backup::MIN_PASSPHRASE_CHARS as u32
}

/// Whose a backup is and when it was made.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BackupInfo {
    pub fingerprint: String,
    pub created_ms: u64,
}

fn backup_error(e: threnody_core::Error) -> ThrenodyError {
    match e {
        threnody_core::Error::Decrypt => fail("wrong passphrase, or the backup is damaged"),
        e => fail(e),
    }
}

fn backup_info(r: threnody_core::backup::Restored) -> BackupInfo {
    BackupInfo {
        fingerprint: r.identity.public().fingerprint().to_string(),
        created_ms: r.created_ms,
    }
}

/// Opens a backup made by [`ThrenodyNode::export_backup`] without
/// restoring it, to show the user whose it is before replacing anything.
#[uniffi::export]
pub fn inspect_backup(backup: Vec<u8>, passphrase: String) -> Result<BackupInfo> {
    threnody_core::backup::inspect_backup(&backup, &passphrase)
        .map(backup_info)
        .map_err(backup_error)
}

/// Prepares replacing everything in `home` with a backup: identity,
/// contacts, history and other state; any personas are removed. Nothing
/// changes until [`apply_staged_restore`] runs, before the next `open`,
/// so the app should restart once this returns. The identity is sealed
/// under `seal`, as `open` would create it.
#[uniffi::export]
pub fn stage_restore(
    home: String,
    backup: Vec<u8>,
    passphrase: String,
    seal: Option<String>,
) -> Result<BackupInfo> {
    Home::new(home)
        .stage_restore(&backup, &passphrase, seal.as_deref().map(str::as_bytes))
        .map(backup_info)
        .map_err(backup_error)
}

/// Carries out a restore staged by [`stage_restore`], if any. Call it
/// before `open`, with no node open on `home`. Returns whether it did.
#[uniffi::export]
pub fn apply_staged_restore(home: String) -> Result<bool> {
    threnody_core::backup::apply_staged_restore(&Home::new(home)).map_err(fail)
}

/// An approved contact heard over Bluetooth that this device should dial.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BleDial {
    pub peer: String,
    pub psm: u16,
}

/// Things the app should react to.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum NodeEvent {
    /// Scheduled messages of a chat changed (added, edited, sent, failed
    /// or dropped): reload its scheduled bar, and set the wake-up alarm
    /// again (`next_scheduled_ms`). `peer` is the contact device an item
    /// was scheduled to, `group` its group.
    ScheduledChanged {
        peer: Option<String>,
        group: Option<String>,
    },
    /// A scheduled message wasn't sent (it stays listed): tell the user.
    ScheduledFailed {
        peer: Option<String>,
        group: Option<String>,
        id: u64,
        reason: ScheduleFailure,
    },
    /// `peer` is calling: `answer_call` or `hangup_call` (to decline).
    CallIncoming {
        peer: String,
        call: u64,
        video: bool,
    },
    /// While we reach `peer` for a call, its phone, asleep, was asked to
    /// wake: `status` is `rang` (it is being woken: say "Waking their
    /// phone…", though a phone that was online is not woken but answers
    /// the same), `budget` (it was asked to wake too often lately), or
    /// `declined` (it doesn't let calls wake it, gave no endpoint, or the
    /// mailbox isn't its). `no_endpoint` and `connected` come only from
    /// older mailboxes.
    CallWaking {
        peer: String,
        status: String,
    },
    /// A holder of our push endpoint (`peer`, a chosen mailbox or a
    /// contact) answered about it: `taken` (it can wake this device) or
    /// refused (it can't). `push_answers` has them all.
    PushAnswered {
        peer: String,
        taken: bool,
    },
    /// Our call to `peer` is ringing there.
    CallRinging {
        peer: String,
        call: u64,
    },
    /// The call was answered; audio follows (`CallMedia`).
    CallStarted {
        peer: String,
        call: u64,
        peer_video: bool,
    },
    /// The call's audio: "connected", "interrupted" (recovering) or
    /// "failed" (the call ends).
    CallMedia {
        call: u64,
        state: String,
    },
    /// `peer` turned its video on or off.
    CallVideo {
        peer: String,
        call: u64,
        video: bool,
    },
    /// `peer` sent an emoji to float over the call's video for a moment.
    CallReaction {
        peer: String,
        call: u64,
        emoji: String,
    },
    /// The call is over: "ended", "declined", "busy", "unanswered",
    /// "failed", …; `by_us` when this side ended it.
    CallEnded {
        peer: String,
        call: u64,
        reason: String,
        by_us: bool,
    },
    /// `from` started a call in `group`, or is in one: it rings here
    /// (`join_group_call`, or `leave_group_call` to stop it).
    GroupCallRinging {
        group: String,
        call: u64,
        from: String,
    },
    /// `device` joined or left the group call.
    GroupCallMember {
        group: String,
        call: u64,
        device: String,
        joined: bool,
    },
    /// `device` turned its video on or off in the group call.
    GroupCallVideo {
        group: String,
        call: u64,
        device: String,
        video: bool,
    },
    /// We left the group call, or it stopped ringing here.
    GroupCallEnded {
        group: String,
        call: u64,
    },
    Connected {
        peer: String,
        via: Option<String>,
    },
    Disconnected {
        peer: String,
        reason: String,
    },
    Message {
        peer: String,
        text: String,
        offline: bool,
        /// The chat's notification setting says not to notify.
        quiet: bool,
    },
    /// `id` is the sender's id for it: pass it to `record_received_file`,
    /// with the caption, sensitivity and album.
    File {
        peer: String,
        name: String,
        data: Vec<u8>,
        id: u64,
        sensitive: bool,
        caption: String,
        album: u64,
        clip: Option<Clip>,
        /// As for `Message`.
        quiet: bool,
        /// Forwarded from another chat: pass it on in `FileOptions`.
        forwarded: bool,
    },
    /// `peer` offered a file too large for one message (Appendix U). The
    /// node recorded it in history without its contents: reload the
    /// conversation, and download it with `download_file(peer, id)` (or
    /// show `transfer_state`). It may already be downloading by itself.
    FileOffered {
        peer: String,
        name: String,
        size: u64,
        id: u64,
        sensitive: bool,
        caption: String,
        album: u64,
        clip: Option<Clip>,
        /// As for `Message`.
        quiet: bool,
        forwarded: bool,
    },
    /// The download of the file `peer` offered as message `id` changed.
    TransferChanged {
        peer: String,
        id: u64,
        state: TransferState,
    },
    /// `peer` edited a message: reload its conversation.
    MessageEdited {
        peer: String,
    },
    /// `peer` deleted messages (its own, for everyone; or, from our own
    /// device, ones we deleted there): reload its conversation.
    MessagesDeleted {
        peer: String,
        count: u32,
    },
    ApprovalChanged {
        peer: String,
        mutual: bool,
    },
    AccountChanged {
        account: String,
        added: Vec<String>,
        removed: Vec<String>,
    },
    DeviceLinked {
        device: String,
    },
    ThisDeviceRemoved,
    /// A nearby approved peer created a Wi-Fi Direct group for us: join
    /// it (network name + passphrase), then `connect` to
    /// `threnody://<peer>@<addr>`.
    WifiDirectOffer {
        peer: String,
        ssid: String,
        passphrase: String,
        addr: String,
    },
    /// A nearby approved peer asks us to create a group and offer it.
    WifiDirectRequested {
        peer: String,
    },
    /// A message from someone not accepted yet (it's in history): show it
    /// among requests, not conversations. `text` or `file` (a name).
    MessageRequest {
        peer: String,
        text: Option<String>,
        file: Option<String>,
    },
    /// `peer` acknowledged one of our messages: reload the history of its
    /// conversation (`group` if set, else the 1:1 one with `peer`).
    Delivered {
        peer: String,
        group: Option<String>,
    },
    /// We joined a group (after accepting, or automatically when a
    /// mutually approved contact invited us).
    GroupJoined {
        group: String,
        name: String,
        owner: String,
    },
    /// Someone who isn't a mutually approved contact invites us: ask the
    /// user, then `accept_group_invite` or `decline_group_invite`.
    GroupInvited {
        group: String,
        name: String,
        from: String,
        /// One of many from strangers: list it, but don't notify.
        quiet: bool,
    },
    /// `by`: who added or removed them (themselves, if they left), when
    /// known: "Carol was added by Bob".
    GroupMembersChanged {
        group: String,
        added: Vec<String>,
        removed: Vec<String>,
        by: Option<String>,
    },
    /// The owner removed us.
    GroupLeft {
        group: String,
    },
    /// A member's role was changed.
    GroupRoleChanged {
        group: String,
        member: String,
        role: u8, // 0=Owner, 1=Admin, 2=Member
    },
    /// A change of ours (an invitation, a removal, a role) never made it
    /// into the group: "Couldn't apply your change to <group>: <reason>".
    GroupChangeFailed {
        group: String,
        reason: String,
    },
    /// Roles in `group` wait for these members to update Threnody.
    GroupUpgradePending {
        group: String,
        outdated: Vec<String>,
    },
    /// This device fell out of step with the group and asked to be brought
    /// back (`GroupInfo::out_of_step` says so until it is).
    GroupOutOfStep {
        group: String,
    },
    /// `ours`: sent by another device of our own account.
    GroupMessage {
        group: String,
        from: String,
        text: String,
        ours: bool,
        /// It mentions us, or replies to one of our messages.
        mentioned: bool,
        /// The group's notification setting says not to notify.
        quiet: bool,
    },
    /// A file from a group member: save it, then call
    /// `record_received_group_file`.
    /// `id` is the sender's id for it: pass it to `record_received_group_file`.
    GroupFile {
        id: u64,
        group: String,
        from: String,
        name: String,
        data: Vec<u8>,
        ours: bool,
        sensitive: bool,
        caption: String,
        album: u64,
        clip: Option<Clip>,
        /// As for `GroupMessage`.
        quiet: bool,
        /// As for `File`.
        forwarded: bool,
    },
    /// `peer` says it displayed our outgoing messages `ids` (their
    /// sender-ids, as recorded on our side): ticks update on reload.
    Read {
        peer: String,
    },
    /// Our other device changed the folders, pinned or archived chats.
    FoldersChanged,
    /// A list changed or arrived (hex id); reload it.
    ListChanged {
        id: String,
    },
    /// `peer` pinned (or unpinned) a message in our chat, or in `group`.
    Pinned {
        peer: String,
        group: Option<String>,
        pin: bool,
    },
    /// `peer` changed reactions in our chat, or in `group`; reload it.
    Reacted {
        peer: String,
        group: Option<String>,
    },
    /// `peer` changed what it shares of its profile; reload contacts.
    ProfileChanged {
        peer: String,
    },
    /// `peer` is (or isn't) typing in its conversation with us: show (or
    /// hide) the typing indicator bubble.
    Typing {
        peer: String,
        active: bool,
    },
    /// Onion routing is on, but nothing could hide a session with `peer`,
    /// or a message left for it, so it went in the open: show `notice`
    /// quietly in the chat with `peer`.
    Fallback {
        peer: String,
        notice: String,
    },
    /// `peer` (a persona, to us) proved it is `identity`; `invite` reaches
    /// that identity. Also kept as `ContactInfo::revealed`.
    IdentityRevealed {
        peer: String,
        identity: String,
        invite: Option<String>,
    },
    /// Our own device `from` shared history; reload conversations.
    /// `added`: entries new here; 0 when existing ones changed (ticks, or
    /// a file arrived).
    HistorySynced {
        from: String,
        added: u32,
    },
    /// Progress with relay directories or volunteering, for logs.
    VolunteerNote {
        note: String,
    },
    /// `peer` offers us a credential: `accept_credential_offer(id)` or
    /// `decline_credential(id)`.
    CredentialOffered {
        offer: CredentialOfferRecord,
    },
    /// A credential we accepted arrived.
    CredentialReceived {
        peer: String,
        schema: String,
    },
    /// `peer` asks us to prove attributes: `present_credential` or
    /// `decline_credential`.
    CredentialAsked {
        ask: CredentialAskRecord,
    },
    /// `peer` proved attributes we asked for (exchange `id`). The
    /// pseudonym is the same each time that credential is shown to us.
    CredentialPresented {
        id: u64,
        peer: String,
        issuer: String,
        schema: String,
        attributes: Vec<ProfileAttr>,
        pseudonym: String,
    },
    CredentialFailed {
        id: u64,
        peer: String,
        reason: String,
    },
    /// A mutually approved peer offered a WireGuard tunnel. The app
    /// should apply this to its WireGuard interface (or userspace
    /// implementation like boringtun on Android). Also repeats with the
    /// same PSK when the peer's endpoint moves.
    TunnelUp {
        peer: String,
        wg_public: Vec<u8>,
        endpoint: String,
        overlay: String,
        psk: Vec<u8>,
    },
    /// A tunnel peer was removed (approval revoked, the contact blocked
    /// or deleted, or its device left its account). Turning tunnels off
    /// emits nothing.
    TunnelDown {
        peer: String,
    },
    /// Anything else, described for logs.
    Other {
        description: String,
    },
    /// A device presented a history of `account` that forks the one we
    /// hold (Appendix J): only someone holding a device key of that
    /// account can make one, so a device of it may be compromised. The
    /// node refused it; apps warn. `own`: it is our own account, so one of
    /// our devices' keys is in someone else's hands. Raised at most once
    /// an hour for each device and account.
    AccountFork {
        device: String,
        account: String,
        own: bool,
    },
}

/// Where the app keeps files, for fetching them between our own devices
/// (Appendix J). Called from a Rust worker thread.
#[uniffi::export(with_foreign)]
pub trait SyncedFileStore: Send + Sync {
    /// The bytes at `location` (as recorded in history), if still there
    /// and at most `max` bytes.
    fn read(&self, location: String, max: u64) -> Option<Vec<u8>>;
    /// Keeps a file from another of our devices privately; its location.
    fn keep(&self, name: String, data: Vec<u8>, clip: bool) -> Option<String>;
}

/// The app's [`SyncedFileStore`] as the node's file store.
struct AppFiles(Arc<dyn SyncedFileStore>);

impl threnody_net::FileStore for AppFiles {
    fn read(&self, location: &str, max: u64) -> Option<Vec<u8>> {
        self.0.read(location.to_owned(), max)
    }

    fn keep(&self, name: &str, data: &[u8], clip: bool) -> Option<String> {
        self.0.keep(name.to_owned(), data.to_vec(), clip)
    }
}

/// A platform byte pipe (e.g. an Android Bluetooth L2CAP socket),
/// implemented in Kotlin / Swift. Called from a Rust worker thread.
#[uniffi::export(with_foreign)]
pub trait ByteLink: Send + Sync {
    /// Writes bytes to the remote end; returns false once the link is dead.
    fn send(&self, data: Vec<u8>) -> bool;
    /// Closes the link (Rust is done with it). Not `close`: that clashes
    /// with `AutoCloseable.close` in the generated Kotlin.
    fn disconnect(&self);
}

/// The app's handle for feeding a link's received bytes into the node.
#[derive(uniffi::Object)]
pub struct LinkHandle {
    tx: Mutex<Option<tokio::sync::mpsc::Sender<Vec<u8>>>>,
}

/// Reads from a link waiting for the session, at most. Past this
/// [`LinkHandle::receive`] waits, so the platform stops reading and the
/// far end, out of flow-control credit, stops sending.
const LINK_QUEUE: usize = 64;

#[uniffi::export]
impl LinkHandle {
    /// Bytes read from the platform socket. Call it from the thread that
    /// reads the socket: it waits while the session is behind.
    pub fn receive(&self, data: Vec<u8>) {
        let tx = self
            .tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(tx) = tx {
            let _ = tx.blocking_send(data);
        }
    }

    /// The platform socket hit end-of-stream or an error.
    pub fn closed(&self) {
        self.tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }
}

#[derive(uniffi::Object)]
pub struct ThrenodyNode {
    rt: Runtime,
    node: Node,
    events: Mutex<UnboundedReceiver<Event>>,
    groups: Arc<Mutex<GroupNode>>,
    /// The group call's media (see `groupcalls`).
    #[cfg_attr(not(feature = "calls"), allow(dead_code))]
    group_media: groupcalls::GroupMedia,
    /// Leg signalling from the group call's media, sent in order.
    #[cfg_attr(not(feature = "calls"), allow(dead_code))]
    leg_signals: groupcalls::LegSignals,
    /// Events produced while handling another (group traffic, call
    /// media), not yet returned.
    queued: Arc<Mutex<VecDeque<NodeEvent>>>,
    /// Call audio (see `calls`).
    #[cfg_attr(not(feature = "calls"), allow(dead_code))]
    media: calls::Media,
    /// Userspace WireGuard on a TUN descriptor (`tunnel_start_device`).
    #[cfg(all(feature = "boringtun", unix))]
    tunnel_device: Mutex<Option<threnody_net::WgDevice>>,
    /// Bluetooth LE and Wi-Fi Direct (see `radio`).
    #[cfg(all(feature = "radio", target_os = "linux"))]
    radio: radio::Radio,
    /// Account forks warned of lately (`AccountFork`), by device and
    /// account, so a device replaying one can't flood the app.
    forks_warned: Mutex<ForksWarned>,
}

/// When each (device, account) fork was last raised.
type ForksWarned = std::collections::HashMap<([u8; 32], [u8; 32]), std::time::Instant>;

/// How often an account fork by the same device is raised again.
const FORK_WARNING_EVERY: Duration = Duration::from_secs(3600);
/// Most account forks remembered at once (each needs a device key in a
/// valid chain); past it, new ones wait until old ones expire.
const MAX_FORKS_WARNED: usize = 64;

/// Radio state holds D-Bus objects that must go while the runtime (the
/// first field, so dropped first) still exists.
#[cfg(all(feature = "radio", target_os = "linux"))]
impl Drop for ThrenodyNode {
    fn drop(&mut self) {
        self.radio_drop();
    }
}

/// Groups an entry's reactions by emoji; `me` is our reactor id.
fn reactions(e: &threnody_core::history::Entry, me: &[u8; 32]) -> Vec<ReactionInfo> {
    let mut out: Vec<ReactionInfo> = Vec::new();
    for (who, emoji) in &e.reactions {
        match out.iter_mut().find(|r| r.emoji == *emoji) {
            Some(r) => {
                r.count += 1;
                r.mine |= who == me;
            }
            None => out.push(ReactionInfo {
                emoji: emoji.clone(),
                count: 1,
                mine: who == me,
            }),
        }
    }
    out
}

/// A device of whoever `who` (a reactor: an account, or a device) is,
/// to name them by: ours, a contact's, or `who` itself.
fn device_of(node: &threnody_net::Node, who: &[u8; 32]) -> String {
    if node.reactor_of(&node.identity()) == *who {
        return fp(&node.identity());
    }
    node.contacts()
        .iter()
        .find(|c| node.reactor_of(&c.key) == *who)
        .map(|c| fp(&c.key))
        .or_else(|| PublicIdentity::from_bytes(who).ok().map(|d| fp(&d)))
        .unwrap_or_default()
}

fn history_entries(
    node: &threnody_net::Node,
    entries: &[threnody_core::history::Entry],
    me: [u8; 32],
) -> Vec<HistoryEntry> {
    let this_device = *node.identity().as_bytes();
    // Notices about people name them as the user knows them: "You" for
    // our own devices, a contact's name, else a short fingerprint. Looked
    // up only if there's such a notice.
    let names = std::cell::OnceCell::new();
    let name = |d: &[u8; 32]| -> String {
        let names: &Vec<([u8; 32], String)> = names.get_or_init(|| {
            node.contacts()
                .iter()
                .filter_map(|c| {
                    // As `contacts` names them: ours, else theirs once accepted.
                    let n = c.petname.clone().or_else(|| {
                        c.shared_name()
                            .filter(|_| c.accepted && !c.blocked)
                            .map(str::to_owned)
                    })?;
                    Some((*c.key.as_bytes(), n))
                })
                .collect()
        });
        let own =
            threnody_core::PublicIdentity::from_bytes(d).is_ok_and(|p| node.is_own_device(&p));
        if *d == this_device || own {
            return "You".into();
        }
        names
            .iter()
            .find(|(id, _)| id == d)
            .map_or_else(|| threnody_core::notice::short_name(d), |(_, n)| n.clone())
    };
    entries
        .iter()
        .map(|e| HistoryEntry {
            // A notice isn't sent anywhere: no ticks.
            tick: if e.notice.is_some() {
                TickMark::None
            } else {
                tick_mark(e, this_device)
            },
            preview: e.preview.clone().map(Into::into),
            card: e.card.as_ref().map(|c| cards::shown(c, e.outgoing)),
            notice: e.notice.map(Into::into),
            forwarded: e.forwarded || e.file.as_ref().is_some_and(|f| f.forwarded),
            list: e.list.as_ref().map(lists::list_hex),
            poll: e.poll.as_ref().map(|p| {
                let counts = p.counts();
                let mine: Vec<u32> = p
                    .votes
                    .iter()
                    .find(|(w, _)| *w == me)
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                PollInfo {
                    options: p
                        .options
                        .iter()
                        .enumerate()
                        .map(|(i, o)| PollOption {
                            text: o.clone(),
                            votes: counts.get(i).copied().unwrap_or(0),
                            mine: mine.contains(&(i as u32)),
                        })
                        .collect(),
                    multi: p.multi,
                    closed: p.closed,
                    voters: u32::try_from(p.votes.len()).unwrap_or(u32::MAX),
                }
            }),
            mentions: e
                .mentions
                .iter()
                .map(|m| MentionInfo {
                    start: m.start,
                    len: m.len,
                    device: device_of(node, &m.who),
                    mine: m.who == me,
                })
                .collect(),
            reactions: reactions(e, &me),
            at_ms: e.at_ms,
            outgoing: e.outgoing,
            device: PublicIdentity::from_bytes(&e.device)
                .map(|d| fp(&d))
                .unwrap_or_default(),
            text: match e.notice {
                Some(
                    n @ (threnody_core::notice::Notice::Member { .. }
                    | threnody_core::notice::Notice::Role { .. }
                    | threnody_core::notice::Notice::Theme { .. }),
                ) => n.describe(e.outgoing, &name),
                _ => e.text.clone(),
            },
            disappearing: e.expires_at_ms.is_some(),
            file: e.file.as_ref().map(|f| FileInfo {
                name: f.name.clone(),
                size: f.size,
                location: f.location.clone(),
                sensitive: f.sensitive,
                album: f.album,
                clip: f.clip.map(Into::into),
                fetch: if f.location.is_some() {
                    FileFetch::NotHere
                } else {
                    threnody_core::history::file_ref(e)
                        .map_or(FileFetch::NotHere, |r| node.fetch_state(&r).into())
                },
            }),
            delivered: e.delivered,
            // On incoming entries `read_ms` records that we reported it.
            read: e.outgoing && e.read_ms != 0,
            id: e.message_id(),
            edited: e.edited_ms != 0,
            recipients: e.recipients,
            delivered_to: u32::try_from(e.delivered_to.len()).unwrap_or(u32::MAX),
            quote: e.quote.as_ref().map(|q| QuoteInfo {
                id: q.id,
                author: PublicIdentity::from_bytes(&q.author)
                    .map(|d| fp(&d))
                    .unwrap_or_default(),
                text: q.text.clone(),
            }),
        })
        .collect()
}

/// Picks the history entry received (or sent) at `at_ms` by `device`.
pub(crate) fn entry_at(
    at_ms: u64,
    device: &str,
) -> impl Fn(&threnody_core::history::Entry) -> bool + '_ {
    move |e| {
        e.at_ms == at_ms && PublicIdentity::from_bytes(&e.device).is_ok_and(|d| fp(&d) == device)
    }
}

pub(crate) fn fp(p: &PublicIdentity) -> String {
    p.fingerprint().to_string()
}

fn text_of(msg: &AppMessage) -> Option<String> {
    match msg {
        AppMessage::Text { body, .. } => Some(body.clone()),
        _ => None,
    }
}

fn convert(e: Event) -> NodeEvent {
    if let Some(g) = groupcalls::convert(&e) {
        return g;
    }
    match e {
        Event::Connected { peer, via, .. } => NodeEvent::Connected {
            peer: fp(&peer),
            via: via.as_ref().map(fp),
        },
        Event::Disconnected { peer, reason } => NodeEvent::Disconnected {
            peer: fp(&peer),
            reason,
        },
        Event::Message { peer, msg } if text_of(&msg).is_some() => NodeEvent::Message {
            peer: fp(&peer),
            text: text_of(&msg).unwrap_or_default(),
            offline: false,
            quiet: false,
        },
        Event::OfflineMessage { from, msg, .. } if text_of(&msg).is_some() => NodeEvent::Message {
            peer: fp(&from),
            text: text_of(&msg).unwrap_or_default(),
            offline: true,
            quiet: false,
        },
        Event::Message {
            peer,
            msg:
                AppMessage::File {
                    name,
                    data,
                    id,
                    sensitive,
                    caption,
                    album,
                    clip,
                    forwarded,
                    ..
                },
        } => NodeEvent::File {
            peer: fp(&peer),
            name,
            data,
            id,
            sensitive,
            caption,
            album,
            clip: clip.map(Into::into),
            quiet: false,
            forwarded,
        },
        Event::MessageEdited { peer, .. } => NodeEvent::MessageEdited { peer: fp(&peer) },
        Event::MessagesDeleted { peer, count } => NodeEvent::MessagesDeleted {
            peer: fp(&peer),
            count: u32::try_from(count).unwrap_or(u32::MAX),
        },
        Event::ApprovalChanged { peer, mutual, .. } => NodeEvent::ApprovalChanged {
            peer: fp(&peer),
            mutual,
        },
        Event::AccountChanged {
            account,
            added,
            removed,
        } => NodeEvent::AccountChanged {
            account: account.fingerprint().to_string(),
            added: added.iter().map(fp).collect(),
            removed: removed.iter().map(fp).collect(),
        },
        Event::DeviceLinked { device } => NodeEvent::DeviceLinked {
            device: fp(&device),
        },
        Event::ThisDeviceRemoved => NodeEvent::ThisDeviceRemoved,
        Event::MessageRequest { peer, msg } => NodeEvent::MessageRequest {
            peer: fp(&peer),
            text: text_of(&msg),
            file: match msg {
                AppMessage::File { name, .. } => Some(name),
                AppMessage::Offer(b) => threnody_core::transfer::Offer::decode(&b)
                    .ok()
                    .map(|o| o.name),
                _ => None,
            },
        },
        // An offer opened from a mailbox (Appendix U) shows as one that
        // came over a session: its pieces come from the sender either way.
        Event::Message {
            peer,
            msg: AppMessage::Offer(b),
        }
        | Event::OfflineMessage {
            from: peer,
            msg: AppMessage::Offer(b),
            ..
        } => match threnody_core::transfer::Offer::decode(&b) {
            Ok(o) => NodeEvent::FileOffered {
                peer: fp(&peer),
                name: o.name,
                size: o.size,
                id: o.id,
                sensitive: o.sensitive,
                caption: o.caption,
                album: o.album,
                clip: o.clip.map(Into::into),
                quiet: false,
                forwarded: o.forwarded,
            },
            Err(_) => NodeEvent::Other {
                description: "an offer that doesn't decode".into(),
            },
        },
        Event::Transfer {
            peer, id, state, ..
        } => NodeEvent::TransferChanged {
            peer: fp(&peer),
            id,
            state: state.into(),
        },
        Event::Read { peer, .. } => NodeEvent::Read { peer: fp(&peer) },
        Event::ProfileChanged { peer } => NodeEvent::ProfileChanged { peer: fp(&peer) },
        Event::Typing { peer, active } => NodeEvent::Typing {
            peer: fp(&peer),
            active,
        },
        Event::FoldersChanged { .. } => NodeEvent::FoldersChanged,
        Event::ListChanged { id } => NodeEvent::ListChanged {
            id: lists::list_hex(&id),
        },
        Event::Pinned { peer, pin, .. } => NodeEvent::Pinned {
            peer: fp(&peer),
            group: None,
            pin,
        },
        Event::Reacted { peer, .. } => NodeEvent::Reacted {
            peer: fp(&peer),
            group: None,
        },
        Event::IdentityRevealed {
            peer,
            identity,
            invite,
        } => NodeEvent::IdentityRevealed {
            peer: fp(&peer),
            identity: fp(&identity),
            invite,
        },
        Event::VolunteerNote { note } => NodeEvent::VolunteerNote { note },
        Event::CredentialOffered { offer } => NodeEvent::CredentialOffered {
            offer: volunteer::offer_record(offer),
        },
        Event::CredentialReceived { peer, schema } => NodeEvent::CredentialReceived {
            peer: fp(&peer),
            schema,
        },
        Event::CredentialAsked { ask } => NodeEvent::CredentialAsked {
            ask: volunteer::ask_record(ask),
        },
        Event::CredentialPresented { peer, id, verified } => NodeEvent::CredentialPresented {
            id,
            peer: fp(&peer),
            issuer: fp(&verified.issuer),
            schema: verified.schema,
            attributes: persona::attrs(&verified.attributes),
            pseudonym: verified
                .pseudonym
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        },
        Event::CredentialFailed { peer, id, reason } => NodeEvent::CredentialFailed {
            id,
            peer: fp(&peer),
            reason,
        },
        Event::HistorySynced { from, added } => NodeEvent::HistorySynced {
            from: fp(&from),
            added: u32::try_from(added).unwrap_or(u32::MAX),
        },
        Event::DeviceSync { from } => NodeEvent::HistorySynced {
            from: fp(&from),
            added: 0,
        },
        Event::ScheduledChanged { peer, group } => NodeEvent::ScheduledChanged {
            peer: peer.as_ref().map(fp),
            group: group.as_ref().map(groups::hex),
        },
        Event::ScheduledFailed {
            peer,
            group,
            id,
            reason,
        } => NodeEvent::ScheduledFailed {
            peer: peer.as_ref().map(fp),
            group: group.as_ref().map(groups::hex),
            id,
            reason: reason.into(),
        },
        Event::Delivered { peer, group, .. } => NodeEvent::Delivered {
            peer: fp(&peer),
            group: group.map(|g| g.iter().map(|b| format!("{b:02x}")).collect()),
        },
        Event::WifiDirectOffer { peer, offer } => NodeEvent::WifiDirectOffer {
            peer: fp(&peer),
            ssid: offer.ssid,
            passphrase: offer.passphrase,
            addr: offer.addr,
        },
        Event::WifiDirectRequested { peer } => NodeEvent::WifiDirectRequested { peer: fp(&peer) },
        Event::TunnelUp {
            peer,
            wg_public,
            endpoint,
            overlay,
            psk,
        } => NodeEvent::TunnelUp {
            peer: fp(&peer),
            wg_public: wg_public.to_vec(),
            endpoint: endpoint.to_string(),
            overlay: overlay.to_string(),
            psk: psk.0.to_vec(),
        },
        Event::TunnelDown { peer, .. } => NodeEvent::TunnelDown { peer: fp(&peer) },
        Event::CallIncoming { peer, call, video } => NodeEvent::CallIncoming {
            peer: fp(&peer),
            call,
            video,
        },
        Event::CallRinging { peer, call } => NodeEvent::CallRinging {
            peer: fp(&peer),
            call,
        },
        Event::CallStarted {
            peer,
            call,
            peer_video,
        } => NodeEvent::CallStarted {
            peer: fp(&peer),
            call,
            peer_video,
        },
        Event::CallVideo { peer, call, video } => NodeEvent::CallVideo {
            peer: fp(&peer),
            call,
            video,
        },
        Event::CallReaction { peer, call, emoji } => NodeEvent::CallReaction {
            peer: fp(&peer),
            call,
            emoji,
        },
        Event::CallEnded {
            peer,
            call,
            reason,
            by_us,
        } => NodeEvent::CallEnded {
            peer: fp(&peer),
            call,
            reason: calls::reason(reason),
            by_us,
        },
        Event::Ring { to, status, .. } => NodeEvent::CallWaking {
            peer: fp(&to),
            status: status.as_str().into(),
        },
        Event::PushAnswer { peer, taken } => NodeEvent::PushAnswered {
            peer: fp(&peer),
            taken,
        },
        Event::Fallback { peer, path } => NodeEvent::Fallback {
            peer: fp(&peer),
            notice: path.notice().into(),
        },
        // Other messages (pins, reactions, lists, a file a contact sealed)
        // are applied by the node; the log gets their kind, never what
        // they carry.
        Event::Message { msg, .. } | Event::OfflineMessage { msg, .. } => NodeEvent::Other {
            description: format!("{} message", kind_of(&msg)),
        },
        other => NodeEvent::Other {
            description: describe(&other, MAX_DESCRIPTION),
        },
    }
}

/// Longest description an `Other` event carries.
const MAX_DESCRIPTION: usize = 512;

/// The name of a message's kind ("File", "Pin"), without its content.
fn kind_of(msg: &AppMessage) -> String {
    describe(msg, 32)
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect()
}

/// `value`'s debug text, cut to at most `max` bytes. Formatting stops at
/// the limit, so a large value is never written out whole.
fn describe(value: &impl std::fmt::Debug, max: usize) -> String {
    struct Bounded(String, usize);
    impl std::fmt::Write for Bounded {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            let room = self.1 - self.0.len();
            if s.len() <= room {
                self.0.push_str(s);
                return Ok(());
            }
            let mut cut = room;
            while !s.is_char_boundary(cut) {
                cut -= 1;
            }
            self.0.push_str(&s[..cut]);
            Err(std::fmt::Error)
        }
    }
    let mut out = Bounded(String::new(), max);
    if std::fmt::write(&mut out, format_args!("{value:?}")).is_err() {
        out.0.push('…');
    }
    out.0
}

impl ThrenodyNode {
    fn group_node(&self) -> MutexGuard<'_, GroupNode> {
        self.groups
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Deletes the entry at `at_ms` from `device` (a fingerprint) in `conv`.
    pub(crate) fn delete_any(
        &self,
        conv: threnody_core::history::ConversationId,
        at_ms: u64,
        device: &str,
    ) -> u32 {
        let dev = self.node.history(conv).ok().and_then(|h| {
            h.entries()
                .iter()
                .find(|e| {
                    e.at_ms == at_ms
                        && PublicIdentity::from_bytes(&e.device).is_ok_and(|d| fp(&d) == device)
                })
                .map(|e| e.device)
        });
        dev.map_or(0, |d| {
            u32::try_from(self.node.delete_entry(conv, at_ms, d)).unwrap_or(u32::MAX)
        })
    }

    fn queued(&self) -> MutexGuard<'_, VecDeque<NodeEvent>> {
        self.queued
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Tries for a while to get a session with `p` (directly or through
    /// relays); callers find out whether it worked when they send.
    fn try_reach(&self, p: &PublicIdentity) {
        let _ = self.rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(15), self.node.reach_peer(p)).await
        });
    }

    pub(crate) fn draft_in(&self, conv: ConversationId) -> String {
        self.node.history(conv).map(|h| h.draft).unwrap_or_default()
    }

    /// Every device of `p`'s account, or just `p` without one.
    pub(crate) fn account_devices(&self, p: &PublicIdentity) -> Vec<PublicIdentity> {
        match self.node.account_of(p) {
            Some(a) => a.state().devices.iter().map(|(d, _)| *d).collect(),
            None => vec![*p],
        }
    }

    /// What a reply quotes: the message in `conv` at `at_ms` from
    /// `device`, or just `part` of its text (a selection) if given.
    pub(crate) fn quote_in(
        &self,
        conv: ConversationId,
        at_ms: Option<u64>,
        device: Option<&str>,
        part: Option<&str>,
    ) -> Option<threnody_core::message::Quote> {
        let (at, d) = (at_ms?, device?);
        self.node.quote_part_of(conv, entry_at(at, d), part)
    }

    pub(crate) fn resolve(&self, peer: &str) -> Result<PublicIdentity> {
        match self.node.contacts().find(peer) {
            Lookup::Found(c) => Ok(c.key),
            Lookup::None => Err(fail(format!("no contact matches {peer:?}"))),
            Lookup::Ambiguous(_) => Err(fail(format!("{peer:?} matches several contacts"))),
        }
    }
}

#[uniffi::export]
impl ThrenodyNode {
    /// Opens (creating on first use) the node stored in `home`. A
    /// passphrase protects a newly created identity and is required to
    /// open a protected one. When `tunnel_port` is set, the node offers
    /// WireGuard tunnels to mutually approved peers on that UDP port.
    #[uniffi::constructor]
    pub fn open(
        home: String,
        passphrase: Option<String>,
        tunnel_port: Option<u16>,
    ) -> Result<Arc<Self>> {
        #[cfg(all(feature = "radio", target_os = "linux"))]
        let scratch = std::path::PathBuf::from(&home);
        let home = Home::new(home);
        let pw = passphrase.as_deref().map(str::as_bytes);
        let identity = if home.has_identity() {
            home.load_identity(pw).map_err(fail)?
        } else {
            home.create_identity(pw).map_err(fail)?
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(fail)?;
        let groups = GroupNode::load(&home, &identity).map_err(fail)?;
        let (node, events) = {
            let _guard = rt.enter();
            Node::new(NodeConfig {
                home,
                identity,
                policy: AcceptPolicy::Anyone,
                // Metadata protection is on unless the app turns it off.
                constant_rate: Some(Duration::from_millis(u64::from(DEFAULT_COVER_MS))),
                tunnel_port,
            })
            .map_err(fail)?
        };
        if !calls_built_in() {
            node.withhold_features(threnody_core::message::FEATURE_CALLS);
        }
        let queued = Arc::new(Mutex::new(VecDeque::new()));
        let media = {
            let _guard = rt.enter();
            calls::media(&node, queued.clone())
        };
        let groups = Arc::new(Mutex::new(groups));
        // What waited at shutdown: proposals the coordinator stored, roles
        // waiting on an upgrade, upgrades of our own leaf.
        let resumed = {
            let _guard = rt.enter();
            groups
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .resume_all(&node)
        };
        // The group call's leg signalling goes out in the order the media
        // made it (an offer before its candidates).
        let (leg_signals, mut legs) = tokio::sync::mpsc::unbounded_channel();
        {
            let (node, groups) = (node.clone(), groups.clone());
            rt.spawn(async move {
                while let Some((call, peer, data)) = legs.recv().await {
                    let _ = groups
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .send_call_leg(&node, call, &peer, data);
                }
            });
        }
        #[cfg(all(feature = "radio", target_os = "linux"))]
        let me = node.identity();
        let this = Arc::new(Self {
            rt,
            node,
            events: Mutex::new(events),
            groups,
            #[cfg(feature = "calls")]
            group_media: Mutex::new(None),
            #[cfg(not(feature = "calls"))]
            group_media: (),
            leg_signals,
            queued,
            media,
            #[cfg(all(feature = "boringtun", unix))]
            tunnel_device: Mutex::new(None),
            #[cfg(all(feature = "radio", target_os = "linux"))]
            radio: radio::Radio::new(scratch, &me),
            forks_warned: Mutex::new(std::collections::HashMap::new()),
        });
        this.queue_group_updates(resumed);
        Ok(this)
    }

    pub fn device_fingerprint(&self) -> String {
        fp(&self.node.identity())
    }

    pub fn account_fingerprint(&self) -> String {
        self.node.account().id().fingerprint().to_string()
    }

    /// `threnody://…` link others can connect with. `addr` (`host:port`,
    /// IPv6 in brackets) is the address the app suggests, or empty when it
    /// has none; the link adds this device's global IPv6 and public
    /// addresses, and, with internet reachability on, a key that finds
    /// this device wherever it is, mobile data included.
    pub fn invite_link(&self, addr: String) -> String {
        let addr = Some(addr.trim()).filter(|a| !a.is_empty());
        let _guard = self.rt.enter();
        self.node.invite_link(addr).to_string()
    }

    /// Waits up to `timeout_ms` for this node's meeting point at a
    /// volunteer relay (Appendix N, section 6); true once it has one. An
    /// anonymous identity's invite is usable only then, since it carries
    /// no address. Blocks: call off the main thread.
    pub fn wait_meeting_point(&self, timeout_ms: u64) -> bool {
        let _guard = self.rt.enter();
        self.node.kick_meeting();
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        while self.node.own_meetings().is_empty() {
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        true
    }

    /// Keeps a meeting point whatever this device's NAT looks like (for
    /// someone who knows they're behind a VPN), or stops.
    pub fn set_meeting_point(&self, on: bool) {
        let _guard = self.rt.enter();
        self.node.set_meeting_point(on);
    }

    /// Makes invite links made so far stop finding this device once it
    /// moves (they keep only the addresses they carry).
    pub fn reset_invites(&self) {
        let _guard = self.rt.enter();
        self.node.reset_invite_key();
    }

    /// Starts listening; returns the bound address. QUIC (UDP) listens on
    /// the same port, for IPv4 and IPv6, and with it reaching contacts
    /// across the internet starts (unless turned off; see `set_reach_internet`).
    /// An anonymous identity's node refuses any address but loopback: it
    /// is met at its meeting point, so apps don't call this for one.
    pub fn listen(&self, addr: String) -> Result<String> {
        let bound = self.rt.block_on(self.node.listen(&addr)).map_err(fail)?;
        let quic = self.rt.block_on(async {
            if !bound.ip().is_unspecified() {
                return self.node.listen_quic(&bound.to_string()).await;
            }
            match self
                .node
                .listen_quic(&format!("[::]:{}", bound.port()))
                .await
            {
                Ok(a) => Ok(a),
                Err(_) => {
                    self.node
                        .listen_quic(&format!("0.0.0.0:{}", bound.port()))
                        .await
                }
            }
        });
        // On loopback there is nobody to reach.
        if quic.is_ok() && !bound.ip().is_loopback() {
            let _guard = self.rt.enter();
            let _ = self
                .node
                .start_reach(threnody_net::reach::ReachConfig::default());
        }
        Ok(bound.to_string())
    }

    /// Reach contacts across the internet: addresses published (encrypted,
    /// for approved contacts only) in the public BitTorrent DHT, and hole
    /// punching through both sides' routers. On by default; strangers in
    /// the DHT see this device's IP address, not who it talks to. Always
    /// off for anonymous identities.
    pub fn set_reach_internet(&self, on: bool) {
        let _guard = self.rt.enter();
        self.node.set_reach(on);
    }

    pub fn reach_internet(&self) -> bool {
        self.node.reach_enabled()
    }

    /// Keeps a session with `peer` at all times, in the background too:
    /// a mutually approved contact that is always reachable (a relay
    /// node you run on a server, say). Contacts that keep one with it too
    /// can then always reach this device through it, wherever both are.
    /// `None` stops. It dials only the contact's own address, so it works
    /// with internet reachability off. Apps set it on the main identity
    /// only.
    pub fn set_anchor(&self, peer: Option<String>) -> Result<()> {
        let _guard = self.rt.enter();
        let p = peer.map(|p| self.resolve(&p)).transpose()?;
        self.node.set_anchor(p).map_err(fail)
    }

    /// The always-on contact (`set_anchor`), if any.
    pub fn anchor(&self) -> Option<String> {
        self.node.anchor().map(|p| fp(&p))
    }

    /// Whether this device has a session with its always-on contact now.
    pub fn anchor_connected(&self) -> bool {
        self.node.anchor_connected()
    }

    /// Publishes a handle others can type to find this device
    /// (`name-XXXX-XXXX`, Appendix S) and returns it, or stops (`None`).
    /// A new `version` gives a new code; the old handle stops working
    /// within the hour. Slow (an Argon2id run): call it off the UI thread.
    /// Needs internet reachability. Apps set it on the main identity only.
    pub fn set_handle(&self, name: Option<String>, version: u64) -> Result<Option<String>> {
        let _guard = self.rt.enter();
        self.node
            .set_handle(name.as_deref(), version)
            .map(|h| h.map(|h| h.to_string()))
            .map_err(fail)
    }

    /// The handle this device publishes, if any.
    pub fn own_handle(&self) -> Option<String> {
        self.node.handle().map(|h| h.to_string())
    }

    /// Finds whoever owns `handle` and opens a session with them; returns
    /// their fingerprint. Their first messages are a message request, as
    /// with any stranger. Blocks for up to two minutes while they answer.
    pub fn find_handle(&self, handle: String) -> Result<String> {
        self.rt
            .block_on(self.node.find_handle(&handle))
            .map(|p| fp(&p))
            .map_err(fail)
    }

    pub fn reachability(&self) -> ReachInfo {
        let r = self.node.reachability();
        ReachInfo {
            enabled: r.enabled,
            online: r.online,
            addresses: r.candidates.iter().map(|c| c.addr.to_string()).collect(),
            symmetric: r.symmetric,
            punching: u32::try_from(r.punching.len()).unwrap_or(u32::MAX),
        }
    }

    /// Whether the app is in the foreground: contacts are looked for more
    /// often then.
    pub fn set_foreground(&self, on: bool) {
        self.node.set_foreground(on);
    }

    /// The default network changed (another Wi-Fi, mobile data). Call it
    /// the moment the platform says so: this side knows first, so it
    /// redials through the standby path (`to_standby`: the new default is
    /// the network the standby socket is bound to), tells contacts where
    /// it is now, and punches. `mobile`: the new default is mobile data.
    pub fn network_changed(&self, to_standby: bool, mobile: bool) {
        let _guard = self.rt.enter();
        self.node.set_on_mobile(mobile);
        self.node.network_switched(to_standby);
    }

    /// Makes the standby socket and returns its file descriptor; bind it
    /// to the network that isn't the default (mobile data while on Wi-Fi,
    /// or a Wi-Fi that just appeared while on mobile data) with
    /// `Network.bindSocket`, then call `standby_bound`.
    pub fn standby_socket(&self) -> Result<i32> {
        self.node.standby_socket().map_err(fail)
    }

    /// The standby socket is bound; `ipv6` are the standby network's
    /// global IPv6 addresses. Binding a new one replaces the old (sessions
    /// already running over the old one carry on).
    pub fn standby_bound(&self, ipv6: Vec<String>) -> Result<()> {
        let _guard = self.rt.enter();
        let ips = ipv6.iter().filter_map(|a| a.parse().ok()).collect();
        self.node.standby_bound(ips).map_err(fail)
    }

    /// The standby network went away (or became the default).
    pub fn standby_lost(&self) {
        self.node.standby_lost();
    }

    /// Keep holes open through the standby path, so losing Wi-Fi costs a
    /// fraction of a second. Costs mobile radio time: turn it on while the
    /// app is open, a chat was active recently, or Wi-Fi is weakening.
    pub fn set_standby_warm(&self, on: bool) {
        self.node.set_standby_warm(on);
    }

    /// Gap between keepalives on standby holes, in seconds.
    pub fn set_standby_keepalive(&self, secs: u32) {
        self.node
            .set_standby_keepalive(Duration::from_secs(u64::from(secs)));
    }

    /// Enables or disables WireGuard tunnel offering on `port`. When
    /// enabled, the node offers tunnels to mutually approved peers and
    /// emits `TunnelUp` events when peers offer tunnels to us. Turning
    /// tunnels on restores peers saved by an earlier run (Appendix D,
    /// *Persistence*); `None` forgets every peer and deletes the saved
    /// ones, even when tunnels were already off. Changing the port keeps
    /// peers.
    pub fn set_tunnel_port(&self, port: Option<u16>) -> Result<()> {
        let _guard = self.rt.enter();
        self.node.set_tunnel_port(port).map_err(fail)
    }

    /// Returns the current tunnel port if enabled.
    pub fn tunnel_port(&self) -> Option<u16> {
        self.node.tunnel_port()
    }

    /// Contacts this device has a WireGuard tunnel with (fingerprints).
    pub fn tunnel_peers(&self) -> Vec<String> {
        self.node.tunnel_peers().iter().map(fp).collect()
    }

    /// Returns this device's WireGuard static public key (base64) and
    /// overlay address. The overlay address is an IPv6 ULA in fd00::/8
    /// derived from the identity key.
    pub fn wireguard_info(&self) -> WireguardInfo {
        let keys = threnody_core::tunnel::WgKeys::derive(self.node.identity_ref());
        let overlay = threnody_core::tunnel::overlay_addr(&self.node.identity());
        WireguardInfo {
            public_key: keys.public_base64(),
            overlay: overlay.to_string(),
        }
    }

    /// Returns a wg-quick config for the current tunnel peers. The app
    /// should write this to a file and bring up the interface (Linux:
    /// `wg-quick up`; Android: pass to boringtun).
    pub fn wireguard_config(&self) -> String {
        let keys = threnody_core::tunnel::WgKeys::derive(self.node.identity_ref());
        let port = self.node.tunnel_port().unwrap_or(51820);
        let overlay = threnody_core::tunnel::overlay_addr(&self.node.identity());
        let mut s = format!(
            "# Generated by Threnody. Bring up with: wg-quick up <this file>\n\
[Interface]\n\
PrivateKey = {}\n\
ListenPort = {}\n\
Address = {}/128\n",
            keys.secret_base64().as_str(),
            port,
            overlay
        );
        for peer in self.node.tunnel_peers_full() {
            let psk = threnody_core::tunnel::base64(&peer.psk.0[..]);
            let peer_overlay = peer.overlay;
            // Learned over Bluetooth only: WireGuard finds it from its packets.
            let endpoint = if threnody_net::node::has_endpoint(&peer.endpoint) {
                format!("Endpoint = {}\n", peer.endpoint)
            } else {
                String::new()
            };
            s.push_str(&format!(
                "\n[Peer]\n\
PublicKey = {}\n\
PresharedKey = {}\n\
{}\
AllowedIPs = {}/128\n\
PersistentKeepalive = 25\n",
                threnody_core::tunnel::base64(&peer.wg_public),
                psk,
                endpoint,
                peer_overlay
            ));
        }
        s
    }

    /// Applies current tunnel peers to a running kernel WireGuard
    /// interface with `wg set` (Linux; needs `CAP_NET_ADMIN`). Without
    /// kernel WireGuard, use `tunnel_start_device`.
    pub fn wireguard_apply(&self, iface: String) -> Result<()> {
        let _guard = self.rt.enter();
        self.node.apply_wireguard(&iface).map_err(fail)
    }

    /// Seals this node's identity, contacts, history and other state into
    /// a backup under `passphrase`, at least
    /// [`backup_passphrase_min_chars`] long. Restore it with
    /// [`stage_restore`], then [`apply_staged_restore`] before the next
    /// [`ThrenodyNode::open`].
    pub fn export_backup(&self, passphrase: String) -> Result<Vec<u8>> {
        self.node.export_backup(&passphrase).map_err(fail)
    }

    /// Fetches a URL preview (Open Graph meta tags: title, description,
    /// image, site name, type) from the given URL. Returns `None` if the
    /// URL cannot be fetched or has no preview data.
    pub fn fetch_preview(&self, url: String) -> Option<UrlPreview> {
        threnody_core::fetch_preview(&url).map(|p| UrlPreview {
            url: p.url,
            title: p.title,
            description: p.description,
            image_url: p.image_url,
            site_name: p.site_name,
            content_type: p.content_type,
        })
    }

    /// Fetches a card for `url` to send with a message: the page's title,
    /// description and site name, and its image as downloaded (shrink it
    /// to a JPEG within [`max_preview_image`] bytes, or clear it). Blocks;
    /// `None` if the page has nothing to show. It goes straight from this
    /// device, so the site sees its address: only for a link the user
    /// chose to preview.
    pub fn fetch_link_preview(&self, url: String) -> Option<LinkPreviewInfo> {
        threnody_core::fetch_link_preview(&url).map(Into::into)
    }

    /// `send_reply` (or `send_text`, without `quote_at_ms` and
    /// `quote_device`) with a card for a link in `text`. The card goes
    /// only if its URL is a link in `text`; its image loses any metadata.
    #[uniffi::method(default(quote_part = None))]
    pub fn send_text_with_preview(
        &self,
        peer: String,
        text: String,
        quote_at_ms: Option<u64>,
        quote_device: Option<String>,
        preview: LinkPreviewInfo,
        quote_part: Option<String>,
    ) -> Result<u32> {
        let p = self.resolve(&peer)?;
        let quote = self.quote_in(
            self.node.conversation_for(&p),
            quote_at_ms,
            quote_device.as_deref(),
            quote_part.as_deref(),
        );
        self.node.seek(&p);
        self.try_reach(&p);
        let _guard = self.rt.enter();
        let extras = threnody_net::history::Extras {
            quote,
            preview: Some(preview.into()),
            ..Default::default()
        };
        let r = self
            .node
            .send_message_with(&p, &text, extras, threnody_net::history::local_id())
            .map_err(fail)?;
        Ok(u32::try_from(r.live + r.sealed + r.queued).unwrap_or(u32::MAX))
    }

    /// `write_note` with a card for a link in `text` (as
    /// `send_text_with_preview`).
    #[uniffi::method(default(quote_part = None))]
    pub fn write_note_with_preview(
        &self,
        text: String,
        quote_at_ms: Option<u64>,
        quote_device: Option<String>,
        preview: LinkPreviewInfo,
        quote_part: Option<String>,
    ) -> Result<()> {
        let conv = self.node.notes();
        let quote = self.quote_in(
            conv,
            quote_at_ms,
            quote_device.as_deref(),
            quote_part.as_deref(),
        );
        let _guard = self.rt.enter();
        self.node
            .write_note_with(&text, quote, None, Some(preview.into()));
        Ok(())
    }

    /// We want to reach `peer` (its chat is open): look for it across the
    /// internet now.
    pub fn seek(&self, peer: String) -> Result<()> {
        let p = self.resolve(&peer)?;
        for d in &self.account_devices(&p) {
            self.node.seek(d);
        }
        Ok(())
    }

    /// A reader for tapping a phone that shows its invite (Appendix T); it
    /// gives that phone this device's fingerprint, nothing else. Make one
    /// per tag.
    pub fn nfc_reader(&self) -> Arc<NfcReader> {
        Arc::new(NfcReader::from(threnody_core::tap::Reader::new(
            self.node.identity().fingerprint(),
        )))
    }

    /// We tapped devices with whoever `target` (an invite link or a
    /// fingerprint) names, and the user said to add them: for the next ten
    /// minutes their session is a contact we want, called `name` if given
    /// (and it has no name yet), not a request. A contact that already
    /// wrote is accepted at once. Returns their fingerprint.
    pub fn expect_contact(&self, target: String, name: Option<String>) -> Result<String> {
        let fp = match target.parse::<threnody_core::invite::InviteLink>() {
            Ok(l) => l.fingerprint,
            Err(_) => target.trim().parse::<Fingerprint>().map_err(fail)?,
        };
        let name = name.map(|n| n.trim().to_owned()).filter(|n| !n.is_empty());
        self.node
            .expect_contact(fp, name, threnody_net::EXPECT_FOR)
            .map_err(fail)?;
        Ok(fp.to_string())
    }

    /// Connects to an invite link, handle, `host:port`, contact or fingerprint;
    /// returns the peer's fingerprint. When the direct path fails (or
    /// there is none), it goes through approved relays, whatever links
    /// they are on (spec §7.3).
    pub fn connect(&self, target: String) -> Result<String> {
        let (addr, pin) = if target.starts_with(threnody_core::invite::SCHEME) {
            let link: threnody_core::invite::InviteLink = target.parse().map_err(fail)?;
            return self
                .rt
                .block_on(self.node.reach_invite(&link))
                .map(|p| fp(&p))
                .map_err(fail);
        } else if let Ok(f) = target.parse::<Fingerprint>() {
            let addr = self
                .node
                .contacts()
                .iter()
                .find(|c| c.key.fingerprint() == f)
                .and_then(|c| c.last_addr.clone());
            (addr, Some(f))
        } else if let Lookup::Found(c) = self.node.contacts().find(&target) {
            (c.last_addr.clone(), Some(c.key.fingerprint()))
        } else if target.parse::<threnody_core::handle::Handle>().is_ok() {
            // Someone's handle (Appendix S).
            return self.find_handle(target);
        } else {
            (Some(target), None)
        };
        self.rt
            .block_on(self.node.reach(addr.as_deref(), pin))
            .map(|p| fp(&p))
            .map_err(fail)
    }

    /// Reconnects every mutually approved contact that isn't connected:
    /// through an onion circuit once one can be built (with onion routing
    /// on), else at its last known address or through relays. Returns at
    /// once; sessions show up as `Connected` events. Apps call it on start
    /// and when the network comes back.
    pub fn reconnect(&self) {
        let live: Vec<PublicIdentity> = self.node.sessions().iter().map(|s| s.peer).collect();
        for c in self.node.contacts().iter() {
            if !c.mutually_approved() || live.contains(&c.key) {
                continue;
            }
            let (node, peer) = (self.node.clone(), c.key);
            self.rt.spawn(async move {
                // Room to wait for a first hop, then dial.
                let _ =
                    tokio::time::timeout(Duration::from_secs(75), node.reconnect_peer(&peer)).await;
            });
        }
    }

    /// Sends text to every device of `peer`'s account: live where
    /// connected (reaching `peer` through relays if need be), sealed for
    /// mailboxes, or else held until a session comes up; recorded in
    /// history. Returns how many devices it reached or will.
    pub fn send_text(&self, peer: String, text: String) -> Result<u32> {
        let p = self.resolve(&peer)?;
        // No session: try to reach it before falling back to sealed delivery.
        self.node.seek(&p);
        self.try_reach(&p);
        let _guard = self.rt.enter();
        let r = self.node.send_text(&p, &text).map_err(fail)?;
        Ok(u32::try_from(r.live + r.sealed + r.queued).unwrap_or(u32::MAX))
    }

    /// `send_text`, marked as forwarded from another chat.
    pub fn forward_text(&self, peer: String, text: String) -> Result<u32> {
        let p = self.resolve(&peer)?;
        self.node.seek(&p);
        self.try_reach(&p);
        let _guard = self.rt.enter();
        let r = self
            .node
            .send_message(&p, &text, None, true)
            .map_err(fail)?;
        Ok(u32::try_from(r.live + r.sealed + r.queued).unwrap_or(u32::MAX))
    }

    /// `send_text`, replying to the message in the chat with `peer` that
    /// `at_ms` and `device` name (as in [`HistoryEntry`]), which it quotes.
    #[uniffi::method(default(quote_part = None))]
    pub fn send_reply(
        &self,
        peer: String,
        text: String,
        at_ms: u64,
        device: String,
        quote_part: Option<String>,
    ) -> Result<u32> {
        let p = self.resolve(&peer)?;
        let quote = self.quote_in(
            self.node.conversation_for(&p),
            Some(at_ms),
            Some(&device),
            quote_part.as_deref(),
        );
        self.node.seek(&p);
        self.try_reach(&p);
        let _guard = self.rt.enter();
        let r = self.node.send_reply(&p, &text, quote).map_err(fail)?;
        Ok(u32::try_from(r.live + r.sealed + r.queued).unwrap_or(u32::MAX))
    }

    /// Sends a file (at most `max_file_size` bytes) to `peer`, reaching
    /// them directly or through relays; fails if they can't be reached.
    /// It is recorded in history with `location`, where the file lives on
    /// this device (a path or URI).
    pub fn send_file(
        &self,
        peer: String,
        name: String,
        data: Vec<u8>,
        location: Option<String>,
        options: FileOptions,
    ) -> Result<()> {
        let p = self.resolve(&peer)?;
        if data.len() > threnody_core::message::MAX_FILE {
            return Err(fail(format!(
                "file larger than {} bytes",
                threnody_core::message::MAX_FILE
            )));
        }
        // Files aren't sealed for mailboxes: they wait for a live session.
        self.try_reach(&p);
        let _guard = self.rt.enter();
        self.node
            .send_file(
                &p,
                OutgoingFile {
                    name,
                    data,
                    location,
                    sensitive: options.sensitive,
                    caption: options.caption,
                    album: options.album,
                    clip: options.clip.map(Into::into),
                    forwarded: options.forwarded,
                },
            )
            .map_err(fail)
    }

    /// Records a received file (from a `File` event) in history once the
    /// app has saved it at `location`.
    pub fn record_received_file(
        &self,
        peer: String,
        name: String,
        size: u64,
        location: Option<String>,
        id: u64,
        options: FileOptions,
    ) -> Result<()> {
        let p = self.resolve(&peer)?;
        self.node.record_received_file(
            &p,
            FileNote {
                name,
                size,
                location,
                sensitive: options.sensitive,
                album: options.album,
                clip: options.clip.map(Into::into),
                forwarded: options.forwarded,
            },
            &options.caption,
            id,
        );
        Ok(())
    }

    /// Where this device keeps files, so it can get files' contents from
    /// our other devices and give them ours. Set once at start.
    pub fn set_file_store(&self, store: Arc<dyn SyncedFileStore>) {
        let _guard = self.rt.enter();
        self.node.set_file_store(Arc::new(AppFiles(store)));
    }

    /// Whether new photos and voice and video messages from our other
    /// devices download by themselves (on by default): only ones neither
    /// sensitive nor disappearing, at most 30 days old, from a device
    /// reached directly. Apps pass `false` on metered networks too.
    pub fn set_auto_fetch_files(&self, on: bool) {
        let _guard = self.rt.enter();
        self.node.set_auto_fetch(on);
    }

    pub fn auto_fetch_files(&self) -> bool {
        self.node.auto_fetch()
    }

    /// Gets the contents of the file `device` sent at `at_ms` in our
    /// chat with `peer` from another of our devices.
    pub fn fetch_file(&self, peer: String, at_ms: u64, device: String) -> Result<FileFetch> {
        let p = self.resolve(&peer)?;
        let _guard = self.rt.enter();
        self.node
            .fetch_file(self.node.conversation_for(&p), entry_at(at_ms, &device))
            .map(Into::into)
            .map_err(fail)
    }

    /// [`ThrenodyNode::fetch_file`] for a note to self.
    pub fn fetch_note_file(&self, at_ms: u64, device: String) -> Result<FileFetch> {
        let _guard = self.rt.enter();
        self.node
            .fetch_file(self.node.notes(), entry_at(at_ms, &device))
            .map(Into::into)
            .map_err(fail)
    }

    /// Fetches in progress or waiting, for progress labels (cheap: no
    /// history is read).
    pub fn file_fetches(&self) -> Vec<FileProgress> {
        self.node
            .file_fetches()
            .into_iter()
            .filter_map(|f| {
                Some(FileProgress {
                    at_ms: f.file.at_ms,
                    device: PublicIdentity::from_bytes(&f.file.device)
                        .ok()
                        .map(|d| fp(&d))?,
                    fetch: f.state.into(),
                })
            })
            .collect()
    }

    /// Whether images lose their metadata (location, camera, times)
    /// before they are sent. On by default.
    pub fn set_strip_metadata(&self, on: bool) {
        self.node.set_strip_metadata(on);
    }

    pub fn strip_metadata(&self) -> bool {
        self.node.strip_metadata()
    }

    /// Whether our history keeps all of a secret or view-once card we
    /// send, rather than only its kind and title. Off by default.
    pub fn set_keep_sent_secrets(&self, on: bool) {
        self.node.set_keep_sent_secrets(on);
    }

    pub fn keep_sent_secrets(&self) -> bool {
        self.node.keep_sent_secrets()
    }

    /// Whether, under cover traffic, messages wait for the next cover tick
    /// so sending can't be told from idling (on by default). Off, they go
    /// at once and arrive faster, but an observer sees when you send.
    pub fn set_pace_messages(&self, on: bool) {
        self.node.set_pace_messages(on);
    }

    pub fn pace_messages(&self) -> bool {
        self.node.pace_messages()
    }

    /// Read receipts (on unless turned off): whether displayed messages
    /// are reported to their sender, live or through mailboxes. Kept by
    /// the node, so it holds from the moment it starts; turning it off
    /// drops any reads still waiting to be sent.
    pub fn set_send_read_receipts(&self, on: bool) {
        self.node.set_send_read_receipts(on);
    }

    pub fn send_read_receipts(&self) -> bool {
        self.node.send_read_receipts()
    }

    /// Deletes messages (by `HistoryEntry.id`) with `peer`, here and on
    /// our other devices; with `everyone`, our own among them also on
    /// `peer`'s devices that support it, leaving "This message was
    /// deleted" in their place. With `no_trace` too, no placeholder here,
    /// nor there where it hadn't been seen yet. Returns how many changed
    /// here.
    #[uniffi::method(default(no_trace = false))]
    pub fn delete_messages(
        &self,
        peer: String,
        ids: Vec<u64>,
        everyone: bool,
        no_trace: bool,
    ) -> Result<u32> {
        let p = self.resolve(&peer)?;
        let _guard = self.rt.enter();
        let n = self.node.delete_messages(&p, &ids, everyone, no_trace);
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    /// Edits our own text message `id` to `peer`, everywhere that supports
    /// it. False if there's no such message of ours.
    pub fn edit_message(&self, peer: String, id: u64, body: String) -> Result<bool> {
        let p = self.resolve(&peer)?;
        let _guard = self.rt.enter();
        Ok(self.node.edit_message(&p, id, &body))
    }

    /// Deletes one entry without an id (older messages, group messages)
    /// from `peer`'s conversation, on this device.
    pub fn delete_entry(&self, peer: String, at_ms: u64, device: String) -> Result<u32> {
        let p = self.resolve(&peer)?;
        let conv = self.node.conversation_for(&p);
        Ok(self.delete_any(conv, at_ms, &device))
    }

    /// The largest file `send_file` accepts.
    pub fn max_file_size(&self) -> u64 {
        threnody_core::message::MAX_FILE as u64
    }

    /// Where the app saved every file still in this identity's histories
    /// (chats, message requests, groups and notes to self). Apps delete
    /// their own copies of files not listed, once they are a few minutes
    /// old (their message may not be recorded yet). Fails rather than
    /// answer partially, when a history can't be read: then nothing is
    /// deleted.
    pub fn file_locations(&self) -> Result<Vec<String>> {
        self.node.file_locations().map_err(fail)
    }

    /// The last `limit` messages with `peer` (oldest first).
    pub fn history(&self, peer: String, limit: u32) -> Result<Vec<HistoryEntry>> {
        let p = self.resolve(&peer)?;
        let h = self
            .node
            .history(self.node.conversation_for(&p))
            .map_err(fail)?;
        let me = self.node.reactor_of(&self.node.identity());
        Ok(history_entries(&self.node, h.recent(limit as usize), me))
    }

    /// Messages with `peer` matching `query`, newest first, at most
    /// `limit`. Terms are matched ignoring case against text and file
    /// names, and every one must appear; `"quoted words"` match as a
    /// phrase. An empty query finds nothing.
    pub fn search_messages(
        &self,
        peer: String,
        query: String,
        limit: u32,
    ) -> Result<Vec<HistoryEntry>> {
        let p = self.resolve(&peer)?;
        let hits = self
            .node
            .search(Some(self.node.conversation_for(&p)), &query, limit as usize)
            .map_err(fail)?;
        let me = self.node.reactor_of(&self.node.identity());
        let entries: Vec<_> = hits.into_iter().map(|h| h.entry).collect();
        Ok(history_entries(&self.node, &entries, me))
    }

    /// Messages in every conversation (contacts and groups) matching
    /// `query` as in `search_messages`, newest first, at most `limit`.
    pub fn search_all(&self, query: String, limit: u32) -> Result<Vec<SearchHit>> {
        let hits = self
            .node
            .search(None, &query, limit as usize)
            .map_err(fail)?;
        let me = self.node.reactor_of(&self.node.identity());
        let contacts = self.node.contacts();
        let live: Vec<PublicIdentity> = self.node.sessions().iter().map(|s| s.peer).collect();
        Ok(hits
            .into_iter()
            .map(|h| {
                let (peer, group) = match h.conversation {
                    ConversationId::Peer(k) => {
                        // A device of that account (or that device itself).
                        let mut devices: Vec<PublicIdentity> = contacts
                            .iter()
                            .filter(|c| {
                                c.account.is_some_and(|a| a.0 == k) || *c.key.as_bytes() == k
                            })
                            .map(|c| c.key)
                            .collect();
                        devices.sort_by_key(|d| !live.contains(d));
                        let device = devices
                            .first()
                            .copied()
                            .or_else(|| PublicIdentity::from_bytes(&k).ok());
                        (device.map(|d| fp(&d)), None)
                    }
                    ConversationId::Group(g) => (None, Some(groups::hex(&g))),
                };
                SearchHit {
                    peer,
                    group,
                    entry: history_entries(&self.node, std::slice::from_ref(&h.entry), me)
                        .pop()
                        .expect("one entry"),
                }
            })
            .collect())
    }

    /// The disappearing timer messages with `peer` get now (`None` = off):
    /// its own setting, else the default.
    pub fn disappearing(&self, peer: String) -> Result<Option<u32>> {
        Ok(self.node.timer(&self.resolve(&peer)?))
    }

    /// The timer for chats without their own (on by default: a week).
    pub fn default_disappearing(&self) -> Option<u32> {
        self.node.default_timer()
    }

    pub fn set_default_disappearing(&self, seconds: Option<u32>) {
        self.node.set_default_timer(seconds);
    }

    /// Sets the disappearing-message timer with `peer` (`None` = off).
    pub fn set_disappearing(&self, peer: String, seconds: Option<u32>) -> Result<()> {
        let p = self.resolve(&peer)?;
        self.node.set_timer(&p, seconds).map_err(fail)
    }

    /// Accepts `peer`'s message requests (its whole account).
    pub fn accept_contact(&self, peer: String) -> Result<()> {
        self.node.accept_contact(&self.resolve(&peer)?);
        Ok(())
    }

    /// Blocks `peer` (its whole account): sessions refused, conversation
    /// deleted. Approving it again unblocks.
    pub fn block_contact(&self, peer: String) -> Result<()> {
        self.node.block_contact(&self.resolve(&peer)?);
        Ok(())
    }

    /// Deletes a message request; they can write again as a new request.
    /// Fails, changing nothing, if `peer` isn't a message request.
    pub fn delete_request(&self, peer: String) -> Result<()> {
        if !self.node.delete_request(&self.resolve(&peer)?) {
            return Err(fail(format!("{peer:?} is not a message request")));
        }
        Ok(())
    }

    /// Adds (or with `add` false, takes away) our `emoji` on message `id`
    /// (`HistoryEntry.id`) in our chat with `peer`. Several emoji each are
    /// fine. Returns false if there's no such message.
    pub fn react(&self, peer: String, id: u64, emoji: String, add: bool) -> Result<bool> {
        let p = self.resolve(&peer)?;
        let _guard = self.rt.enter();
        Ok(self.node.react(&p, id, &emoji, add))
    }

    /// Pins (or unpins) message `id` (a [`HistoryEntry::id`]) in our chat
    /// with `peer`, for both sides; at most three stay pinned. Returns
    /// false if there's no such message.
    pub fn pin(&self, peer: String, id: u64, pin: bool) -> Result<bool> {
        let p = self.resolve(&peer)?;
        let _guard = self.rt.enter();
        Ok(self.node.pin(&p, id, pin))
    }

    /// What we started writing to `peer` and haven't sent ("" if nothing).
    pub fn draft(&self, peer: String) -> Result<String> {
        let p = self.resolve(&peer)?;
        Ok(self.draft_in(self.node.conversation_for(&p)))
    }

    /// Keeps what we started writing to `peer` (encrypted, on this device).
    pub fn set_draft(&self, peer: String, text: String) -> Result<()> {
        let p = self.resolve(&peer)?;
        self.node
            .set_draft(self.node.conversation_for(&p), &text)
            .map_err(fail)
    }

    /// Notes to self (a chat with our own account, on all our devices):
    /// the last `limit`, oldest first.
    pub fn note_history(&self, limit: u32) -> Result<Vec<HistoryEntry>> {
        let h = self.node.history(self.node.notes()).map_err(fail)?;
        let me = self.node.reactor_of(&self.node.identity());
        Ok(history_entries(&self.node, h.recent(limit as usize), me))
    }

    /// Writes a note to self, optionally replying to the note at
    /// `quote_at_ms` from `quote_device`.
    #[uniffi::method(default(quote_part = None))]
    pub fn write_note(
        &self,
        text: String,
        quote_at_ms: Option<u64>,
        quote_device: Option<String>,
        quote_part: Option<String>,
    ) -> Result<()> {
        let conv = self.node.notes();
        let quote = self.quote_in(
            conv,
            quote_at_ms,
            quote_device.as_deref(),
            quote_part.as_deref(),
        );
        let _guard = self.rt.enter();
        self.node.write_note(&text, quote, None);
        Ok(())
    }

    /// Keeps a file among the notes to self: it stays at `location` on this
    /// device; our other devices get its record.
    pub fn add_note_file(
        &self,
        name: String,
        size: u64,
        location: Option<String>,
        options: FileOptions,
    ) -> Result<()> {
        let _guard = self.rt.enter();
        self.node.write_note(
            &options.caption,
            None,
            Some(FileNote {
                name,
                size,
                location,
                sensitive: options.sensitive,
                album: options.album,
                clip: options.clip.map(Into::into),
                forwarded: options.forwarded,
            }),
        );
        Ok(())
    }

    /// Deletes the note at `at_ms` from `device`, on this device.
    pub fn delete_note(&self, at_ms: u64, device: String) -> Result<u32> {
        Ok(self.delete_any(self.node.notes(), at_ms, &device))
    }

    /// Pins (or unpins) note `id` (on this device).
    pub fn pin_note(&self, id: u64, pin: bool) -> bool {
        self.node.pin_in(self.node.notes(), id, pin)
    }

    pub fn pinned_notes(&self) -> Vec<HistoryEntry> {
        let me = self.node.reactor_of(&self.node.identity());
        history_entries(&self.node, &self.node.pinned(self.node.notes()), me)
    }

    pub fn note_draft(&self) -> String {
        self.draft_in(self.node.notes())
    }

    pub fn set_note_draft(&self, text: String) -> Result<()> {
        self.node.set_draft(self.node.notes(), &text).map_err(fail)
    }

    /// When new messages in our chat with `peer` notify.
    pub fn notify_level(&self, peer: String) -> Result<NotifyLevel> {
        let p = self.resolve(&peer)?;
        let h = self
            .node
            .history(self.node.conversation_for(&p))
            .map_err(fail)?;
        Ok(h.notify.into())
    }

    pub fn set_notify_level(&self, peer: String, level: NotifyLevel) -> Result<()> {
        let p = self.resolve(&peer)?;
        self.node
            .set_notify(self.node.conversation_for(&p), level.into())
            .map_err(fail)
    }

    /// The pinned messages in our chat with `peer`, oldest pin first.
    pub fn pinned(&self, peer: String) -> Result<Vec<HistoryEntry>> {
        let p = self.resolve(&peer)?;
        let me = self.node.reactor_of(&self.node.identity());
        Ok(history_entries(
            &self.node,
            &self.node.pinned(self.node.conversation_for(&p)),
            me,
        ))
    }

    /// Clears the messages with `peer`, here and on our other devices;
    /// the contact stays.
    pub fn clear_conversation(&self, peer: String) -> Result<()> {
        let p = self.resolve(&peer)?;
        let _guard = self.rt.enter();
        self.node.clear_conversation(&p);
        Ok(())
    }

    /// Deletes the conversation with `peer`: the contact (every device of
    /// its account) and the history, here and on our other devices. They
    /// can write again, as a new request.
    pub fn delete_conversation(&self, peer: String) -> Result<()> {
        let p = self.resolve(&peer)?;
        let _guard = self.rt.enter();
        self.node.delete_conversation(&p);
        Ok(())
    }

    pub fn set_approval(&self, peer: String, approved: bool) -> Result<()> {
        let p = self.resolve(&peer)?;
        let _guard = self.rt.enter();
        self.node.set_approval(&p, approved).map_err(fail)
    }

    /// Tells `peer` whether we are typing in its conversation with us.
    /// Rides the same session — direct, relayed or over the internet — so
    /// it reaches them even on an LTE/5G-only connection.
    pub fn set_typing(&self, peer: String, active: bool) -> Result<()> {
        let p = self.resolve(&peer)?;
        let _guard = self.rt.enter();
        self.node.set_typing(&p, active).map_err(fail)
    }

    /// Reports the incoming messages of `peer` we've now displayed —
    /// `ids` are their sender-ids — so its ticks can show "seen": live to
    /// its connected devices, and to the device that sent each one, if it
    /// isn't connected, by a receipt that waits for it or goes through
    /// mailboxes. Each is reported once. Does nothing with read receipts
    /// off or for someone not accepted. Fails only when nothing could go
    /// or wait (messages from before this version, with no session).
    pub fn report_read(&self, peer: String, ids: Vec<u64>) -> Result<()> {
        let p = self.resolve(&peer)?;
        let _guard = self.rt.enter();
        self.node.report_read(&p, &ids).map_err(fail)
    }

    pub fn set_name(&self, peer: String, name: String) -> Result<()> {
        let p = self.resolve(&peer)?;
        self.node.update_contacts(|c| {
            if let Some(c) = c.get_mut(&p) {
                c.petname = Some(name);
            }
        });
        Ok(())
    }

    pub fn contacts(&self) -> Vec<ContactInfo> {
        let live: Vec<PublicIdentity> = self.node.sessions().iter().map(|s| s.peer).collect();
        self.node
            .contacts()
            .iter()
            .map(|c| ContactInfo {
                fingerprint: fp(&c.key),
                // Our name for it, else the name it shares once accepted.
                name: c.petname.clone().or_else(|| {
                    c.shared_name()
                        .filter(|_| c.accepted && !c.blocked)
                        .map(str::to_owned)
                }),
                shared_profile: persona::attrs(&c.profile),
                revealed: c.revealed.as_ref().map(|(id, _)| fp(id)),
                revealed_invite: c.revealed.as_ref().and_then(|(_, i)| i.clone()),
                mutually_approved: c.mutually_approved(),
                verified: c.verified,
                account: c.account.map(|a| a.fingerprint().to_string()),
                connected: live.contains(&c.key),
                accepted: self.node.is_accepted(&c.key),
                blocked: c.blocked,
                local_approved: c.local_approved,
            })
            .collect()
    }

    /// The 60-digit safety number to compare with `peer` out of band.
    pub fn safety_number(&self, peer: String) -> Result<String> {
        let p = self.resolve(&peer)?;
        Ok(safety_number(&self.node.identity(), &p))
    }

    /// Records that the safety number with `peer` was compared out of band.
    pub fn mark_verified(&self, peer: String) -> Result<()> {
        let p = self.resolve(&peer)?;
        let mut newly = false;
        self.node.update_contacts(|c| {
            if let Some(c) = c.get_mut(&p) {
                newly = !c.verified;
                c.verified = true;
            }
        });
        if newly {
            let notice = threnody_core::notice::Notice::Security {
                change: threnody_core::notice::SecurityChange::Verified,
                device: Some(*p.as_bytes()),
            };
            let me = *self.node.identity().as_bytes();
            self.node
                .add_notice(self.node.conversation_for(&p), true, me, notice);
        }
        Ok(())
    }

    /// Cover traffic (spec §9 layer 1): each session sends one padded frame
    /// every `interval_ms`, filler when idle, so timing shows nothing.
    /// `None` turns it off. Each frame is about 6.5 kB. On by default.
    pub fn set_cover_traffic(&self, interval_ms: Option<u32>) {
        self.node
            .set_constant_rate(interval_ms.map(|ms| Duration::from_millis(u64::from(ms.max(10)))));
    }

    pub fn cover_traffic_ms(&self) -> Option<u32> {
        self.node
            .constant_rate()
            .map(|d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX))
    }

    /// Reach contacts through onion circuits first when two approved
    /// relays make one possible (spec §9 layer 2). On by default.
    pub fn set_onion_first(&self, on: bool) {
        self.node.set_prefer_onion(on);
    }

    pub fn onion_first(&self) -> bool {
        self.node.prefer_onion()
    }

    /// The devices of our account, in the order they joined.
    pub fn devices(&self) -> Vec<DeviceInfo> {
        let me = self.node.identity();
        self.node
            .account()
            .state()
            .devices
            .iter()
            .map(|(d, name)| DeviceInfo {
                fingerprint: fp(d),
                name: name.clone(),
                this_device: *d == me,
            })
            .collect()
    }

    /// Renames a device of our account (`device` = fingerprint, or ours);
    /// every sibling and contact learns the name.
    pub fn rename_device(&self, device: String, name: String) -> Result<()> {
        let d = self
            .node
            .account()
            .state()
            .devices
            .iter()
            .map(|(d, _)| *d)
            .find(|d| fp(d) == device || d.fingerprint().compact() == device)
            .ok_or_else(|| fail("not a device of this account"))?;
        let _guard = self.rt.enter();
        self.node.rename_device(&d, &name).map_err(fail)
    }

    /// Removes a device from our account (`device` = fingerprint): a lost
    /// or retired one, or this one (it then leaves the account). Every
    /// sibling and contact stops trusting it; this device gets
    /// `ThisDeviceRemoved` if it's the one. The account's only device
    /// can't be removed.
    pub fn remove_device(&self, device: String) -> Result<()> {
        let d = self
            .node
            .account()
            .state()
            .devices
            .iter()
            .map(|(d, _)| *d)
            .find(|d| fp(d) == device || d.fingerprint().compact() == device)
            .ok_or_else(|| fail("not a device of this account"))?;
        let _guard = self.rt.enter();
        self.node.remove_device(&d).map_err(fail)
    }

    /// A one-time code for a new device to join this account.
    pub fn create_link_code(&self, addr: String) -> String {
        self.node.create_link_code(addr).to_string()
    }

    /// The app stopped showing its link code (its dialog closed): codes go
    /// within a minute.
    pub fn close_link_codes(&self) {
        self.node.close_link_codes();
    }

    /// Joins the account of the device that showed `code`; returns the
    /// account fingerprint.
    pub fn link_with(&self, code: String) -> Result<String> {
        let code = code.parse().map_err(fail)?;
        self.rt
            .block_on(self.node.link_with(&code))
            .map(|a| a.fingerprint().to_string())
            .map_err(fail)
    }

    /// Runs a session over a platform byte pipe. `outbound` picks the
    /// handshake role (the side that opened the connection initiates).
    /// `transport` labels it ("ble", …); `expect` pins a fingerprint.
    /// The outcome arrives as a `Connected` (or `Other`) event.
    pub fn attach_link(
        &self,
        link: Arc<dyn ByteLink>,
        outbound: bool,
        transport: String,
        remote: String,
        expect: Option<String>,
    ) -> Result<Arc<LinkHandle>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let expect = expect
            .map(|f| f.parse::<Fingerprint>())
            .transpose()
            .map_err(fail)?;
        let label: &'static str = match transport.as_str() {
            "ble" => "ble",
            "wifi-direct" => "wifi-direct",
            _ => "link",
        };
        let (ours, theirs) = tokio::io::duplex(1 << 18);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(LINK_QUEUE);
        let handle = Arc::new(LinkHandle {
            tx: Mutex::new(Some(tx)),
        });
        // Pump: session bytes -> platform, platform bytes -> session. Each
        // direction runs on its own: a write the platform holds up (a peer
        // that grants no credit) must not stop what it reads reaching the
        // session.
        let pump_link = Arc::clone(&link);
        self.rt.spawn(async move {
            let (mut rd, mut wr) = tokio::io::split(ours);
            let l = Arc::clone(&pump_link);
            let outbound = async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    let n = match rd.read(&mut buf).await {
                        Ok(n) if n > 0 => n,
                        _ => break,
                    };
                    let data = buf[..n].to_vec();
                    let l = Arc::clone(&l);
                    let ok = tokio::task::spawn_blocking(move || l.send(data))
                        .await
                        .unwrap_or(false);
                    if !ok {
                        break;
                    }
                }
            };
            let inbound = async move {
                while let Some(d) = rx.recv().await {
                    if wr.write_all(&d).await.is_err() {
                        break;
                    }
                }
            };
            tokio::select! {
                () = outbound => {}
                () = inbound => {}
            }
            let l = Arc::clone(&pump_link);
            let _ = tokio::task::spawn_blocking(move || l.disconnect()).await;
        });
        let node = self.node.clone();
        self.rt.spawn(async move {
            let r = if outbound {
                node.connect_stream(theirs, label, remote, expect).await
            } else {
                node.accept_stream(theirs, label, remote).await
            };
            if r.is_err() {
                link.disconnect();
            }
        });
        Ok(handle)
    }

    /// Service data to advertise under the Threnody Bluetooth UUID: a
    /// private beacon carrying `psm`. Replace it at least every minute.
    pub fn ble_beacon(&self, psm: u16) -> Vec<u8> {
        self.node.ble_beacon(psm)
    }

    /// For `seconds` (0 stops it), the Bluetooth listener answers anyone,
    /// not only mutually approved contacts that show who they are first:
    /// for connecting to someone new by hand. Whoever connects meanwhile
    /// learns who this device is.
    pub fn set_discoverable(&self, seconds: u32) {
        self.node.set_discoverable(
            (seconds > 0).then(|| std::time::Duration::from_secs(u64::from(seconds))),
        );
    }

    /// Whether the Bluetooth listener answers anyone right now.
    pub fn discoverable(&self) -> bool {
        self.node.discoverable()
    }

    /// The PSM in any Threnody advert (readable without being a contact).
    pub fn ble_advert_psm(&self, data: Vec<u8>) -> Option<u16> {
        threnody_core::discovery::beacon_port(&data)
    }

    /// Checks service data heard from the advertiser at `address` (its
    /// Bluetooth address). Returns the contact to dial (with
    /// `attach_link(outbound = true, expect = peer)`) if it is an approved
    /// contact this device should connect to now. Call `ble_dial_skipped`
    /// if that dial isn't made after all.
    pub fn ble_heard(&self, data: Vec<u8>, address: String) -> Option<BleDial> {
        self.node
            .ble_heard(&data, &address)
            .map(|(peer, psm)| BleDial {
                peer: peer.fingerprint().to_string(),
                psm,
            })
    }

    /// A dial `ble_heard` returned for `peer` at `address` wasn't made (one
    /// to it was under way, or there was no room to start it): it doesn't
    /// count against the contact's back-off.
    pub fn ble_dial_skipped(&self, peer: String, address: String) -> Result<()> {
        let p = self.resolve(&peer)?;
        self.node.ble_dial_skipped(&p, &address);
        Ok(())
    }

    /// Offers `peer` (a nearby, mutually approved contact) the Wi-Fi Direct
    /// group we created; `addr` is where we listen inside it.
    pub fn offer_wifi_direct(
        &self,
        peer: String,
        ssid: String,
        passphrase: String,
        addr: String,
    ) -> Result<()> {
        let p = self.resolve(&peer)?;
        self.node
            .offer_wifi_direct(
                &p,
                threnody_net::DirectOffer {
                    ssid,
                    passphrase,
                    addr,
                },
            )
            .map_err(fail)
    }

    /// Asks `peer` to create a Wi-Fi Direct group and offer it to us.
    pub fn request_wifi_direct(&self, peer: String) -> Result<()> {
        let p = self.resolve(&peer)?;
        self.node.request_wifi_direct(&p).map_err(fail)
    }

    /// Waits up to `timeout_ms` for the next event.
    pub fn next_event(&self, timeout_ms: u32) -> Option<NodeEvent> {
        self.next_event_raw(timeout_ms).map(|e| self.hush(e))
    }
}

impl ThrenodyNode {
    /// Sets `quiet` on message events by the conversation's notification
    /// setting (and, in groups, whether we're mentioned).
    fn hush(&self, mut e: NodeEvent) -> NodeEvent {
        let level = |conv| {
            self.node
                .history(conv)
                .map(|h| h.notify)
                .unwrap_or_default()
        };
        // A folder may quiet it too, unless the sender keeps writing to
        // us directly (its breakthrough); the chat's own "off" stays off.
        let device = |s: &str| self.resolve(s).ok().map(|p| *p.as_bytes());
        match &mut e {
            NodeEvent::Message { peer, quiet, .. }
            | NodeEvent::File { peer, quiet, .. }
            | NodeEvent::FileOffered { peer, quiet, .. } => {
                if let Ok(p) = self.resolve(peer) {
                    let conv = self.node.conversation_for(&p);
                    *quiet = level(conv) != Notify::All
                        || self.folder_quiets(conv, true, true, Some(*p.as_bytes()));
                }
            }
            NodeEvent::GroupMessage {
                group,
                from,
                mentioned,
                quiet,
                ..
            } => {
                if let Ok(g) = self.group_id(group) {
                    let conv = ConversationId::Group(g);
                    *quiet = match level(conv) {
                        Notify::All => false,
                        Notify::Mentions => !*mentioned,
                        Notify::Off => true,
                    } || self.folder_quiets(conv, *mentioned, false, device(from));
                }
            }
            NodeEvent::GroupFile {
                group, from, quiet, ..
            } => {
                if let Ok(g) = self.group_id(group) {
                    let conv = ConversationId::Group(g);
                    *quiet = level(conv) != Notify::All
                        || self.folder_quiets(conv, false, false, device(from));
                }
            }
            _ => {}
        }
        e
    }

    /// The app's warning of an account fork, unless one for that device
    /// and account was raised within [`FORK_WARNING_EVERY`].
    fn account_fork(
        &self,
        device: &PublicIdentity,
        account: &threnody_core::account::AccountId,
    ) -> Option<NodeEvent> {
        let now = std::time::Instant::now();
        let key = (*device.as_bytes(), account.0);
        let mut warned = self
            .forks_warned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        warned.retain(|_, at| now.duration_since(*at) < FORK_WARNING_EVERY);
        if warned.contains_key(&key) || warned.len() >= MAX_FORKS_WARNED {
            return None;
        }
        warned.insert(key, now);
        Some(NodeEvent::AccountFork {
            device: fp(device),
            account: account.fingerprint().to_string(),
            own: *account == self.node.account().id(),
        })
    }

    fn next_event_raw(&self, timeout_ms: u32) -> Option<NodeEvent> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(u64::from(timeout_ms));
        loop {
            if let Some(e) = self.queued().pop_front() {
                return Some(e);
            }
            let next = {
                let mut rx = self
                    .events
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // Build the timer inside the runtime (it needs the reactor).
                self.rt
                    .block_on(async { tokio::time::timeout_at(deadline, rx.recv()).await })
                    .ok()
                    .flatten()?
            };
            // Group traffic goes to the MLS engine; what it yields is queued.
            match next {
                Event::Message {
                    peer,
                    msg: AppMessage::Group(payload),
                }
                | Event::OfflineMessage {
                    from: peer,
                    msg: AppMessage::Group(payload),
                    ..
                } => self.group_incoming(peer, &payload),
                // A member acknowledged a group message we forwarded: the
                // sender gets a receipt; nothing for the app to show.
                Event::Delivered {
                    peer,
                    local_id,
                    group: Some(group),
                    relay_for: Some(origin),
                } => {
                    let _guard = self.rt.enter();
                    self.group_node()
                        .relayed(&self.node, &peer, &group, local_id, &origin);
                }
                // Media-layer signalling (SDP, ICE) is for the call's
                // media only, and never reaches the app or its logs.
                ref e @ Event::CallSignal { .. } => self.call_event(e),
                Event::GroupLegSignal { call, from, data } => {
                    self.group_leg_signal(call, from, data)
                }
                // Our sessions with the call's participants changed: tell them.
                Event::GroupCallLinks { call } => {
                    let _guard = self.rt.enter();
                    let _ = self.group_node().announce_call_links(&self.node, call);
                }
                Event::AccountFork { device, account } => {
                    if let Some(e) = self.account_fork(&device, &account) {
                        return Some(e);
                    }
                }
                other => {
                    match &other {
                        Event::Connected { peer, .. } => self.group_connected(peer),
                        Event::DeviceLinked { device } => self.group_linked(device),
                        Event::AccountChanged { removed, .. } if !removed.is_empty() => {
                            self.group_revoked(removed);
                        }
                        Event::ListChanged { .. } => {
                            let _guard = self.rt.enter();
                            for (bytes, g) in self.node.take_list_forwards() {
                                let _ = self.group_node().send_list(&self.node, &g, bytes);
                            }
                        }
                        // Due group items, handed over by the node.
                        Event::ScheduledChanged { group: Some(_), .. } => {
                            self.send_due_group_scheduled();
                        }
                        _ => {}
                    }
                    self.call_event(&other);
                    self.group_call_event(&other);
                    return Some(convert(other));
                }
            }
        }
    }
}

#[uniffi::export]
impl ThrenodyNode {
    /// Stops listening and closes every session (and, on Linux, stops
    /// Bluetooth and leaves Wi-Fi Direct groups).
    pub fn shutdown(&self) {
        #[cfg(all(feature = "radio", target_os = "linux"))]
        self.radio_shutdown();
        self.node.shutdown();
    }
}

/// Userspace WireGuard (boringtun), for platforms without kernel WireGuard
/// support. Kept in its own block: `#[uniffi::export]` ignores `#[cfg]` on
/// individual methods.
#[cfg(all(feature = "boringtun", unix))]
#[uniffi::export]
impl ThrenodyNode {
    /// Carries tunnel traffic through `fd`, a TUN interface such as
    /// Android's `VpnService` gives, routing the overlay network
    /// (`wireguard_info`), with userspace WireGuard on the tunnel port
    /// (`set_tunnel_port`, which must be set). Takes ownership of `fd`.
    /// Replaces any device already running.
    pub fn tunnel_start_device(&self, fd: i32) -> Result<()> {
        let port = self
            .node
            .tunnel_port()
            .ok_or_else(|| fail("tunnels are off: set a tunnel port first"))?;
        // Adopting registers the descriptor with the runtime's reactor.
        let _guard = self.rt.enter();
        let tun = threnody_tun::FdTun::adopt(fd);
        let mut device = self.tunnel_device.lock().unwrap();
        // Free the port before binding it again.
        *device = None;
        let tun = tun.map_err(fail)?;
        let started = self
            .rt
            .block_on(threnody_net::WgDevice::start(self.node.clone(), tun, port))
            .map_err(fail)?;
        *device = Some(started);
        Ok(())
    }

    /// Stops carrying tunnel traffic and closes the TUN descriptor.
    pub fn tunnel_stop_device(&self) {
        *self.tunnel_device.lock().unwrap() = None;
    }

    /// Whether a TUN device is carrying tunnel traffic.
    pub fn tunnel_device_running(&self) -> bool {
        self.tunnel_device.lock().unwrap().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use threnody_core::transfer as tx;

    /// Apps open nodes with tunnels off and call `set_tunnel_port(None)`
    /// when they find them off at start: that deletes saved tunnel keys a
    /// run killed mid-toggle left behind.
    #[test]
    fn tunnel_port_none_deletes_saved_tunnels() {
        let dir = tempfile::tempdir().unwrap();
        for port in [Some(51820), None] {
            let path = dir.path().join(format!("{port:?}"));
            let node = ThrenodyNode::open(path.display().to_string(), None, port).unwrap();
            let home = Home::new(&path);
            let identity = home.load_identity(None).unwrap();
            home.save_state(&identity, threnody_core::tunnel::STATE, b"saved keys")
                .unwrap();
            let file = path.join("tunnels.state");
            assert!(file.exists());
            node.set_tunnel_port(None).unwrap();
            assert!(!file.exists(), "port {port:?}");
        }
    }

    /// An account fork reaches the app once an hour for each device and
    /// account, saying whether the account is ours, and a device can't
    /// grow what is remembered without bound.
    #[test]
    fn account_forks_are_raised_once_per_device_and_account() {
        let dir = tempfile::tempdir().unwrap();
        let node =
            ThrenodyNode::open(dir.path().join("me").display().to_string(), None, None).unwrap();
        let own = node.node.account().id();
        let other = threnody_core::account::AccountId([7; 32]);
        let device = || threnody_core::Identity::generate().public();
        let d = device();
        let Some(NodeEvent::AccountFork {
            device: dev,
            account,
            own: true,
        }) = node.account_fork(&d, &own)
        else {
            panic!("no warning about our own account");
        };
        assert_eq!((dev, account), (fp(&d), own.fingerprint().to_string()));
        assert!(node.account_fork(&d, &own).is_none());
        assert!(matches!(
            node.account_fork(&d, &other),
            Some(NodeEvent::AccountFork { own: false, .. })
        ));
        assert!(node.account_fork(&device(), &own).is_some());
        while node.account_fork(&device(), &other).is_some() {}
        assert_eq!(
            node.forks_warned
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            MAX_FORKS_WARNED
        );
    }

    /// Rings and mailbox hints are off until set, and kept; hints need a
    /// mutually approved mailbox, and anonymous identities send none.
    #[test]
    fn ring_and_hint_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("me").display().to_string();
        let node = ThrenodyNode::open(path.clone(), None, None).unwrap();
        assert!(!node.push_ring());
        node.set_push_ring(true);
        assert!(node.push_ring());
        let h = node.mailbox_hints();
        assert_eq!(h.audience, crate::push::MailboxHintAudience::Nobody);
        assert!(h.mailbox.is_none() && !h.ready);
        // Nobody here is a mutually approved contact.
        let stranger = fp(&threnody_core::Identity::generate().public());
        assert!(
            node.set_mailbox_hints(Some(stranger), crate::push::MailboxHintAudience::Everyone)
                .is_err()
        );
        node.set_mailbox_hints(None, crate::push::MailboxHintAudience::Everyone)
            .unwrap();
        assert_eq!(
            node.mailbox_hints().audience,
            crate::push::MailboxHintAudience::Everyone
        );
        node.shutdown();
        drop(node);
        let node = ThrenodyNode::open(path, None, None).unwrap();
        assert!(node.push_ring(), "kept");
        assert_eq!(
            node.mailbox_hints().audience,
            crate::push::MailboxHintAudience::Everyone
        );
    }

    /// The first event matching `pred` within 20 s (earlier ones are dropped).
    #[track_caller]
    fn wait(node: &ThrenodyNode, pred: impl Fn(&NodeEvent) -> bool) -> NodeEvent {
        let end = std::time::Instant::now() + Duration::from_secs(20);
        let mut skipped = VecDeque::new();
        while std::time::Instant::now() < end {
            if let Some(e) = node.next_event(100) {
                if pred(&e) {
                    return e;
                }
                skipped.push_back(format!("{e:?}"));
                if skipped.len() > 20 {
                    skipped.pop_front();
                }
            }
        }
        panic!("event did not arrive; last saw {skipped:#?}");
    }

    /// Waits for history syncs until `pred` holds for the last ten notes.
    #[track_caller]
    fn wait_notes(
        node: &ThrenodyNode,
        pred: impl Fn(&[HistoryEntry]) -> bool,
    ) -> Vec<HistoryEntry> {
        let end = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            let n = node.note_history(10).unwrap();
            if pred(&n) {
                return n;
            }
            assert!(
                std::time::Instant::now() < end,
                "notes never matched: {n:#?}"
            );
            node.next_event(100);
        }
    }

    /// Renders `text` as a QR code into a `w`×`h` greyscale frame with
    /// `scale`-pixel modules, offset and with some noise, as a camera sees it.
    fn frame(text: &str, w: usize, h: usize, scale: usize, stride: usize) -> Vec<u8> {
        let q = qr_matrix(text.into()).unwrap();
        let n = q.size as usize;
        // Uneven light (a gradient) and sensor noise (±8, from an LCG).
        let mut seed = 0x2545_f491_u32;
        let mut noise = move || {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (seed >> 16) as usize % 17
        };
        let mut img = vec![0u8; stride * h];
        for y in 0..h {
            for x in 0..w {
                img[y * stride + x] = (150 + (x + y) / 16 + noise()).min(255) as u8;
            }
        }
        let (ox, oy) = (37, 23);
        for y in 0..n * scale {
            for x in 0..n * scale {
                if q.dark[(y / scale) * n + x / scale] {
                    img[(oy + y) * stride + ox + x] = (30 + noise()) as u8;
                }
            }
        }
        img
    }

    #[test]
    fn qr_codes_decode_from_camera_frames() {
        let link = "threnody://Q3XRE4SF7Q5CWSTAFB7MZ58T6BJBCN55@192.168.100.107:7450";
        let (w, h, stride) = (640, 480, 704);
        let img = frame(link, w, h, 6, stride);
        assert_eq!(
            decode_qr(w as u32, h as u32, stride as u32, img.clone()).as_deref(),
            Some(link)
        );
        // No code, or a truncated buffer: nothing, and no panic.
        assert_eq!(
            decode_qr(w as u32, h as u32, stride as u32, vec![128; stride * h]),
            None
        );
        assert_eq!(
            decode_qr(w as u32, h as u32, stride as u32, img[..1000].to_vec()),
            None
        );
        assert_eq!(decode_qr(0, 0, 0, vec![]), None);
    }

    /// An offer opened from a mailbox shows as any other offer.
    #[test]
    fn an_offer_from_a_mailbox_is_offered() {
        let from = threnody_core::Identity::generate().public();
        let offer = threnody_core::transfer::Offer {
            sent_ms: 1,
            id: 9,
            name: "film.mp4".into(),
            size: 40_000_000,
            root: [1; 32],
            key: [2; 32],
            sensitive: false,
            forwarded: false,
            clip: None,
            caption: String::new(),
            album: 0,
            thumbnail: Vec::new(),
        };
        let e = Event::OfflineMessage {
            from,
            via: from,
            msg: AppMessage::Offer(offer.encode().unwrap()),
        };
        let NodeEvent::FileOffered { name, size, id, .. } = convert(e) else {
            panic!("expected FileOffered");
        };
        assert_eq!((name.as_str(), size, id), ("film.mp4", 40_000_000, 9));
    }

    /// A message the app has no event for is logged by kind only: a sealed
    /// file's bytes, or a pin's text, never reach the log.
    #[test]
    fn other_messages_are_described_without_their_content() {
        let from = threnody_core::Identity::generate().public();
        let file = AppMessage::File {
            sent_ms: 1,
            name: "secret.bin".into(),
            data: vec![7; 1 << 20],
            id: 1,
            sensitive: false,
            caption: "a caption".into(),
            album: 0,
            clip: None,
            forwarded: false,
        };
        let e = Event::OfflineMessage {
            from,
            via: from,
            msg: file,
        };
        let NodeEvent::Other { description } = convert(e) else {
            panic!("expected Other");
        };
        assert_eq!(description, "File message");
        // Anything else is cut short.
        let long = describe(&vec![7u8; 1 << 20], MAX_DESCRIPTION);
        assert!(long.len() <= MAX_DESCRIPTION + '…'.len_utf8());
    }

    #[test]
    fn links_are_classified_strictly() {
        use threnody_core::directory::{DirectoryLink, short_id};
        let dir = tempfile::tempdir().unwrap();
        let node =
            ThrenodyNode::open(dir.path().join("n").display().to_string(), None, None).unwrap();
        let addr = node.listen("127.0.0.1:0".into()).unwrap();
        let fp = node.device_fingerprint();

        let invite = node.invite_link(addr.clone());
        let i = classify_link(invite.clone()).unwrap();
        assert_eq!(i.kind, LinkKind::Invite);
        assert_eq!(i.fingerprint.as_deref(), Some(fp.as_str()));
        assert_eq!(i.link, invite);
        // Surrounding whitespace is trimmed, and `link` is the trimmed text.
        let i = classify_link(format!("  {invite}\n")).unwrap();
        assert_eq!(i.link, invite);

        let code = node.create_link_code(addr.clone());
        let c = classify_link(code.clone()).unwrap();
        assert_eq!(c.kind, LinkKind::DeviceLink);
        assert_eq!(c.fingerprint.as_deref(), Some(fp.as_str()));
        assert_eq!(c.link, code);

        let d = DirectoryLink {
            issuer: [7; 32],
            addr: "192.0.2.1:7450".into(),
        }
        .to_string();
        let info = classify_link(d.clone()).unwrap();
        assert_eq!(info.kind, LinkKind::Directory);
        assert_eq!(info.fingerprint, None);
        assert_eq!(info.directory_id, Some(short_id(&[7; 32])));
        assert_eq!(info.directory_id_hex, Some("07".repeat(32)));
        // Another spelling of the same issuer: the same hex id.
        let (scheme, rest) = d.split_at("threnody-dir://".len());
        let (id, at) = rest.split_once('@').unwrap();
        let lower = format!("{scheme}{}@{at}", id.to_lowercase());
        assert_ne!(lower, d);
        assert_eq!(
            classify_link(lower).unwrap().directory_id_hex,
            Some("07".repeat(32))
        );

        // A query field a newer version adds survives in `link`.
        let key = invite.split_once("?r=").map(|(_, k)| k.to_owned());
        let with_key = match key {
            Some(_) => format!("{invite}&z=1"),
            None => format!("{invite}?z=1"),
        };
        let i = classify_link(with_key.clone()).unwrap();
        assert_eq!(i.kind, LinkKind::Invite);
        assert_eq!(i.link, with_key);

        let short_secret = code
            .rsplit_once('#')
            .map(|(a, h)| format!("{a}#{}", &h[1..]));
        for bad in [
            "threnody://nonsense".to_owned(),
            format!("threnody://{}", fp.replace('-', "")),
            format!("see {invite} here"),
            "https://example.org".to_owned(),
            String::new(),
            "x".repeat(5000),
            format!("{invite}{}", "0".repeat(5000)),
            short_secret.unwrap(),
        ] {
            assert_eq!(classify_link(bad.clone()), None, "{bad:.80}");
        }
    }

    #[test]
    fn classify_link_checks_the_scheme_first() {
        // A broken link code is not taken for an invite, nor a directory.
        for bad in [
            "threnody-link://ABCD@192.0.2.1:7450",
            "threnody-link://",
            "threnody-dir://ABCD@192.0.2.1:7450",
        ] {
            assert_eq!(classify_link(bad.into()), None, "{bad}");
        }
    }

    #[test]
    fn qr_matrix_is_square() {
        let q = qr_matrix("threnody://ABC@192.0.2.7:7450".into()).unwrap();
        assert!(q.size >= 21);
        assert_eq!(q.dark.len(), (q.size * q.size) as usize);
        assert!(q.dark[0], "finder pattern corner is dark");
    }

    fn entry(outgoing: bool, device: [u8; 32]) -> threnody_core::history::Entry {
        threnody_core::history::Entry {
            at_ms: 1,
            outgoing,
            device,
            text: "x".into(),
            offline: false,
            expires_at_ms: None,
            file: None,
            local_id: 5,
            delivered: false,
            recipients: 0,
            delivered_to: Vec::new(),
            remote_id: 0,
            edited_ms: 0,
            read_ms: 0,
            reactions: Vec::new(),
            quote: None,
            mentions: Vec::new(),
            poll: None,
            forwarded: false,
            list: None,
            ticked_ms: 0,
            preview: None,
            card: None,
            notice: None,
        }
    }

    #[test]
    fn tick_mark_never_says_sent_for_a_sibling() {
        let (me, sibling) = ([1; 32], [2; 32]);
        let mine = entry(true, me);
        assert_eq!(tick_mark(&mine, me), TickMark::Sent);
        assert_eq!(tick_mark(&entry(false, sibling), me), TickMark::None);
        assert_eq!(tick_mark(&entry(true, sibling), me), TickMark::None);
        let delivered = threnody_core::history::Entry {
            delivered: true,
            ..entry(true, sibling)
        };
        assert_eq!(tick_mark(&delivered, me), TickMark::Delivered);
        let read = threnody_core::history::Entry {
            read_ms: 9,
            ..delivered.clone()
        };
        assert_eq!(tick_mark(&read, me), TickMark::Read);
        let partial = threnody_core::history::Entry {
            recipients: 3,
            delivered_to: vec![[7; 32]],
            ..entry(true, sibling)
        };
        assert_eq!(
            tick_mark(&partial, me),
            TickMark::Partial {
                delivered: 1,
                recipients: 3
            }
        );
        // Weakest first: an album shows the least of its ticks.
        assert!(TickMark::None < TickMark::Sent);
        assert!(
            TickMark::Sent
                < TickMark::Partial {
                    delivered: 1,
                    recipients: 2
                }
        );
        assert!(
            TickMark::Partial {
                delivered: 1,
                recipients: 2
            } < TickMark::Delivered
        );
        assert!(TickMark::Delivered < TickMark::Read);
    }

    /// Files in a directory, as an app keeps them.
    struct TempFiles(std::path::PathBuf);

    impl SyncedFileStore for TempFiles {
        fn read(&self, location: String, max: u64) -> Option<Vec<u8>> {
            let d = std::fs::read(location).ok()?;
            (d.len() as u64 <= max).then_some(d)
        }

        fn keep(&self, name: String, data: Vec<u8>, _clip: bool) -> Option<String> {
            let p = self.0.join(format!("kept-{name}"));
            std::fs::write(&p, data).ok()?;
            Some(p.display().to_string())
        }
    }

    fn file_options() -> FileOptions {
        FileOptions {
            sensitive: false,
            caption: String::new(),
            album: 0,
            clip: None,
            forwarded: false,
            thumbnail: None,
        }
    }

    #[test]
    fn fetch_state_is_not_here_without_a_store_or_siblings() {
        let dir = tempfile::tempdir().unwrap();
        let me =
            ThrenodyNode::open(dir.path().join("me").display().to_string(), None, None).unwrap();
        me.add_note_file("a.png".into(), 10, None, file_options())
            .unwrap();
        let notes = me.note_history(10).unwrap();
        let f = notes[0].file.as_ref().unwrap();
        assert_eq!(f.fetch, FileFetch::NotHere);
        let e = me
            .fetch_note_file(notes[0].at_ms, notes[0].device.clone())
            .unwrap_err();
        assert!(e.to_string().contains("no file store"), "{e}");
        // A store, but no other device: still nothing to fetch from.
        me.set_file_store(Arc::new(TempFiles(dir.path().to_path_buf())));
        let notes = me.note_history(10).unwrap();
        assert_eq!(notes[0].file.as_ref().unwrap().fetch, FileFetch::NotHere);
    }

    #[test]
    fn auto_fetch_files_defaults_on() {
        let dir = tempfile::tempdir().unwrap();
        let me =
            ThrenodyNode::open(dir.path().join("me").display().to_string(), None, None).unwrap();
        assert!(me.auto_fetch_files());
        me.set_auto_fetch_files(false);
        assert!(!me.auto_fetch_files());
    }

    #[test]
    fn notes_files_fetch_between_linked_devices_through_the_ffi() {
        let dir = tempfile::tempdir().unwrap();
        let open = |n: &str| {
            let node =
                ThrenodyNode::open(dir.path().join(n).display().to_string(), None, None).unwrap();
            let files = dir.path().join(format!("{n}-files"));
            std::fs::create_dir_all(&files).unwrap();
            node.set_file_store(Arc::new(TempFiles(files.clone())));
            // Cover traffic (on by default) paces every message.
            node.set_cover_traffic(None);
            (node, files)
        };
        let (laptop, laptop_files) = open("laptop");
        let (phone, _) = open("phone");
        let addr = laptop.listen("127.0.0.1:0".into()).unwrap();
        let code = laptop.create_link_code(addr);
        phone.link_with(code).unwrap();

        let data = threnody_core::random_bytes_vec(30_000);
        let at = laptop_files.join("notes.bin");
        std::fs::write(&at, &data).unwrap();
        laptop
            .add_note_file(
                "notes.bin".into(),
                data.len() as u64,
                Some(at.display().to_string()),
                file_options(),
            )
            .unwrap();
        let is_notes = |e: &HistoryEntry| e.file.as_ref().is_some_and(|f| f.name == "notes.bin");
        let n = wait_notes(&phone, |n| n.iter().any(is_notes));
        let e = n.iter().find(|e| is_notes(e)).unwrap();
        assert_eq!(e.file.as_ref().unwrap().fetch, FileFetch::Idle);
        phone.fetch_note_file(e.at_ms, e.device.clone()).unwrap();
        let n = wait_notes(&phone, |n| {
            n.iter()
                .any(|e| is_notes(e) && e.file.as_ref().unwrap().location.is_some())
        });
        let f = n
            .iter()
            .find(|e| is_notes(e))
            .unwrap()
            .file
            .clone()
            .unwrap();
        assert_eq!(std::fs::read(f.location.unwrap()).unwrap(), data);
        assert!(phone.file_fetches().is_empty());
    }

    #[test]
    fn going_in_the_open_reaches_the_app_as_a_notice() {
        let dir = tempfile::tempdir().unwrap();
        let a = ThrenodyNode::open(dir.path().join("a").display().to_string(), None, None).unwrap();
        let b = ThrenodyNode::open(dir.path().join("b").display().to_string(), None, None).unwrap();
        let addr = b.listen("127.0.0.1:0".into()).unwrap();
        // No relays to build a circuit from: the dial goes direct.
        let b_fp = a.connect(b.invite_link(addr)).unwrap();
        let e = wait(&a, |e| matches!(e, NodeEvent::Fallback { .. }));
        assert_eq!(
            e,
            NodeEvent::Fallback {
                peer: b_fp,
                notice: "Sent directly: no relay circuit was available".into(),
            }
        );
    }

    #[test]
    fn calls_bit_follows_the_build() {
        use threnody_core::message::FEATURE_CALLS;
        let dir = tempfile::tempdir().unwrap();
        let me =
            ThrenodyNode::open(dir.path().join("me").display().to_string(), None, None).unwrap();
        assert_eq!(calls_built_in(), cfg!(feature = "calls"));
        assert_eq!(
            me.node.local_features() & FEATURE_CALLS != 0,
            cfg!(feature = "calls")
        );
        assert_eq!(me.calls_supported(), calls_built_in());
        // Personas are nodes of the same build: they follow it too.
        let rec = me
            .create_persona("p".into(), None, Some("pw".into()))
            .unwrap();
        let p = ThrenodyNode::open(rec.home.clone(), Some("pw".into()), None).unwrap();
        assert_eq!(
            p.node.local_features() & FEATURE_CALLS != 0,
            cfg!(feature = "calls")
        );
    }

    #[cfg(not(feature = "calls"))]
    #[test]
    fn no_calls_build_is_not_rung() {
        use threnody_core::message::{FEATURE_ACKS, FEATURE_CALLS};
        let dir = tempfile::tempdir().unwrap();
        let open = |n: &str| {
            ThrenodyNode::open(dir.path().join(n).display().to_string(), None, None).unwrap()
        };
        let (a, b) = (open("a"), open("b"));
        let addr = b.listen("127.0.0.1:0".into()).unwrap();
        a.connect(b.invite_link(addr)).unwrap();
        wait(&b, |e| matches!(e, NodeEvent::Connected { .. }));
        let (a_id, b_id) = (a.node.identity(), b.node.identity());
        let end = std::time::Instant::now() + Duration::from_secs(10);
        while !(b.node.supports(&a_id, FEATURE_ACKS) && a.node.supports(&b_id, FEATURE_ACKS)) {
            assert!(std::time::Instant::now() < end, "both Hellos arrive");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!b.node.supports(&a_id, FEATURE_CALLS));
        assert!(!a.node.supports(&b_id, FEATURE_CALLS));
    }

    #[test]
    fn personas_share_profiles_and_reveal_through_apps() {
        let dir = tempfile::tempdir().unwrap();
        let me =
            ThrenodyNode::open(dir.path().join("me").display().to_string(), None, None).unwrap();
        let bob =
            ThrenodyNode::open(dir.path().join("b").display().to_string(), None, None).unwrap();
        let addr = bob.listen("127.0.0.1:0".into()).unwrap();
        let rec = me
            .create_persona("market".into(), None, Some("pw".into()))
            .unwrap();
        assert_eq!(me.personas().unwrap(), vec![rec.clone()]);
        let p = ThrenodyNode::open(rec.home.clone(), Some("pw".into()), None).unwrap();
        assert!(p.is_persona() && !me.is_persona() && p.personas().is_err());
        assert_ne!(p.device_fingerprint(), me.device_fingerprint());

        let b_fp = p.connect(bob.invite_link(addr)).unwrap();
        let p_fp = p.device_fingerprint();
        wait(&bob, |e| matches!(e, NodeEvent::Connected { .. }));
        bob.accept_contact(p_fp.clone()).unwrap();
        p.set_profile(vec![
            ProfileAttr {
                key: "name".into(),
                value: "Stall 12".into(),
            },
            ProfileAttr {
                key: "email".into(),
                value: "s@example.org".into(),
            },
        ])
        .unwrap();
        p.set_shared_with(b_fp.clone(), vec!["name".into()])
            .unwrap();
        assert_eq!(
            p.shared_with(b_fp.clone()).unwrap(),
            vec!["name".to_owned()]
        );
        wait(&bob, |e| matches!(e, NodeEvent::ProfileChanged { .. }));
        let seen = bob
            .contacts()
            .into_iter()
            .find(|c| c.fingerprint == p_fp)
            .unwrap();
        assert_eq!(seen.name.as_deref(), Some("Stall 12"));
        assert_eq!(seen.shared_profile.len(), 1);

        // The main identity's own link: one naming anyone else is dropped.
        let link = me.invite_link("10.0.0.2:7450".into());
        me.reveal_through(p.clone(), b_fp, Some(link.clone()))
            .unwrap();
        let e = wait(&bob, |e| matches!(e, NodeEvent::IdentityRevealed { .. }));
        assert_eq!(
            e,
            NodeEvent::IdentityRevealed {
                peer: p_fp.clone(),
                identity: me.device_fingerprint(),
                invite: Some(link),
            }
        );
        let seen = bob
            .contacts()
            .into_iter()
            .find(|c| c.fingerprint == p_fp)
            .unwrap();
        assert_eq!(seen.revealed, Some(me.device_fingerprint()));

        p.shutdown();
        drop(p);
        me.burn_persona(rec.id).unwrap();
        assert!(me.personas().unwrap().is_empty());
        assert!(!std::path::Path::new(&rec.home).exists());
    }

    /// A call with the real microphone and speaker: run by hand with
    /// `cargo test -p threnody-ffi --features calls -- --ignored call_audio`.
    #[cfg(feature = "calls")]
    #[test]
    #[ignore = "needs a microphone and speaker"]
    fn call_audio_connects_on_real_devices() {
        let dir = tempfile::tempdir().unwrap();
        let open = |n: &str| {
            ThrenodyNode::open(dir.path().join(n).display().to_string(), None, None).unwrap()
        };
        let (alice, bob) = (open("a"), open("b"));
        let addr = bob.listen("127.0.0.1:0".into()).unwrap();
        let bob_fp = alice.connect(bob.invite_link(addr)).unwrap();
        wait(&bob, |e| matches!(e, NodeEvent::Connected { .. }));
        bob.accept_contact(alice.device_fingerprint()).unwrap();
        // Apps drain events all the time; the call's media relies on it.
        let pump = |n: Arc<ThrenodyNode>| {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                loop {
                    if let Some(e) = n.next_event(100)
                        && tx.send(e).is_err()
                    {
                        return;
                    }
                }
            });
            rx
        };
        let until = |rx: &std::sync::mpsc::Receiver<NodeEvent>,
                     pred: &dyn Fn(&NodeEvent) -> bool| {
            let end = std::time::Instant::now() + Duration::from_secs(20);
            while let Ok(e) = rx.recv_timeout(end - std::time::Instant::now()) {
                if pred(&e) {
                    return e;
                }
            }
            panic!("event did not arrive");
        };
        let (arx, brx) = (pump(alice.clone()), pump(bob.clone()));
        std::thread::sleep(Duration::from_millis(500));
        // Twice: the audio device must survive the first call's end.
        for round in 0..2 {
            let t0 = std::time::Instant::now();
            let id = alice.start_call(bob_fp.clone(), false).unwrap();
            until(&brx, &|e| matches!(e, NodeEvent::CallIncoming { .. }));
            bob.answer_call(id, false).unwrap();
            let connected = |e: &NodeEvent| matches!(e, NodeEvent::CallMedia { state, .. } if state == "connected");
            until(&arx, &connected);
            until(&brx, &connected);
            eprintln!("call {round}: audio connected after {:?}", t0.elapsed());
            bob.set_call_muted(true);
            // Alice turns her camera on; Bob sees her frames.
            alice.set_call_video(true).unwrap();
            until(&brx, &|e| {
                matches!(e, NodeEvent::CallVideo { video: true, .. })
            });
            let frame = [vec![90u8; 320 * 240], vec![128u8; 2 * 160 * 120]].concat();
            let (sender, stop) = (
                alice.clone(),
                Arc::new(std::sync::atomic::AtomicBool::new(false)),
            );
            let s2 = stop.clone();
            let pusher = std::thread::spawn(move || {
                while !s2.load(std::sync::atomic::Ordering::Relaxed) {
                    assert!(sender.send_video_frame(320, 240, 90, frame.clone()));
                    std::thread::sleep(Duration::from_millis(33));
                }
            });
            // The first frames can be WebRTC's black ones (sent before ours
            // arrive): wait for the grey picture.
            let mut got = None;
            for _ in 0..100 {
                if let Some(f) = bob.next_video_frame(100)
                    && f.rgba.chunks(4).any(|p| p[0] > 40)
                {
                    got = Some(f);
                    break;
                }
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            pusher.join().unwrap();
            let f = got.expect("Bob got a video frame");
            assert_eq!(f.rgba.len(), (f.width * f.height * 4) as usize);
            // Upright either way: turned by the sender, or tagged to turn.
            let upright = if f.rotation % 180 == 90 {
                (f.height, f.width)
            } else {
                (f.width, f.height)
            };
            assert!(
                upright.0 < upright.1,
                "sent portrait (320x240 turned 90°): {f:?}"
            );
            eprintln!(
                "call {round}: video {}x{} after {:?}",
                f.width,
                f.height,
                t0.elapsed()
            );
            let report = alice
                .call_media_report()
                .expect("a report while the call runs");
            assert!(report.contains("video out"), "{report}");
            eprintln!("call {round}: {report}");
            alice.hangup_call(id);
            until(&brx, &|e| matches!(e, NodeEvent::CallEnded { .. }));
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    #[test]
    fn two_embedded_nodes_chat() {
        let dir = tempfile::tempdir().unwrap();
        let alice =
            ThrenodyNode::open(dir.path().join("a").display().to_string(), None, None).unwrap();
        let bob = ThrenodyNode::open(
            dir.path().join("b").display().to_string(),
            Some("pw".into()),
            None,
        )
        .unwrap();
        // No microphone or speaker: CI runners have none, and a call whose
        // audio device can't open ends as failed, racing the hang-up below.
        alice.set_call_devices(false);
        bob.set_call_devices(false);
        let addr = bob.listen("127.0.0.1:0".into()).unwrap();
        let bob_fp = alice.connect(bob.invite_link(addr)).unwrap();
        assert_eq!(bob_fp, bob.device_fingerprint());
        // Metadata protection is on unless turned off.
        assert_eq!(alice.cover_traffic_ms(), Some(DEFAULT_COVER_MS));
        assert!(alice.onion_first());
        wait(&bob, |e| matches!(e, NodeEvent::Connected { .. }));

        alice
            .send_text(bob_fp.clone(), "hello from an app".into())
            .unwrap();
        // Bob never contacted Alice: her first message is a request.
        let e = wait(&bob, |e| matches!(e, NodeEvent::MessageRequest { .. }));
        assert_eq!(
            e,
            NodeEvent::MessageRequest {
                peer: alice.device_fingerprint(),
                text: Some("hello from an app".into()),
                file: None,
            }
        );
        assert!(bob.contacts().iter().any(|c| !c.accepted));
        bob.accept_contact(alice.device_fingerprint()).unwrap();
        assert!(bob.contacts().iter().all(|c| c.accepted));
        alice
            .send_text(bob_fp.clone(), "hello from an app".into())
            .unwrap();
        let e = wait(&bob, |e| matches!(e, NodeEvent::Message { .. }));
        assert_eq!(
            e,
            NodeEvent::Message {
                peer: alice.device_fingerprint(),
                text: "hello from an app".into(),
                offline: false,
                quiet: false,
            }
        );
        alice
            .send_file(
                bob_fp.clone(),
                "notes.txt".into(),
                b"some notes".to_vec(),
                Some("/tmp/notes.txt".into()),
                FileOptions {
                    sensitive: true,
                    caption: "read these".into(),
                    album: 0,
                    clip: None,
                    forwarded: false,
                    thumbnail: None,
                },
            )
            .unwrap();
        let f = wait(&bob, |e| matches!(e, NodeEvent::File { .. }));
        assert!(
            matches!(f, NodeEvent::File { name, data, sensitive: true, caption, clip: None, .. }
                if name == "notes.txt" && data == b"some notes" && caption == "read these")
        );
        let video = Clip {
            video: true,
            duration_ms: 7_000,
        };
        alice
            .send_file(
                bob_fp.clone(),
                "video.mp4".into(),
                vec![9; 64],
                None,
                FileOptions {
                    clip: Some(video),
                    ..FileOptions::default()
                },
            )
            .unwrap();
        let f = wait(&bob, |e| matches!(e, NodeEvent::File { .. }));
        assert!(matches!(f, NodeEvent::File { clip: Some(c), .. } if c == video));
        let too_big = vec![0u8; usize::try_from(alice.max_file_size()).unwrap() + 1];
        assert!(
            alice
                .send_file(
                    bob_fp.clone(),
                    "big".into(),
                    too_big,
                    None,
                    FileOptions::default()
                )
                .is_err()
        );
        bob.record_received_file(
            alice.device_fingerprint(),
            "notes.txt".into(),
            10,
            None,
            0,
            FileOptions {
                sensitive: true,
                caption: "read these".into(),
                album: 0,
                clip: None,
                forwarded: false,
                thumbnail: None,
            },
        )
        .unwrap();
        let last = bob
            .history(alice.device_fingerprint(), 1)
            .unwrap()
            .pop()
            .unwrap();
        assert!(last.text == "read these" && last.file.unwrap().sensitive);
        alice.mark_verified(bob_fp.clone()).unwrap();
        assert!(
            alice
                .contacts()
                .iter()
                .any(|c| c.fingerprint == bob_fp && c.verified)
        );
        alice.set_approval(bob_fp.clone(), true).unwrap();
        bob.set_approval(alice.device_fingerprint(), true).unwrap();
        wait(&alice, |e| {
            matches!(e, NodeEvent::ApprovalChanged { mutual: true, .. })
        });
        let contacts = alice.contacts();
        assert!(
            contacts
                .iter()
                .any(|c| c.fingerprint == bob_fp && c.mutually_approved && c.connected)
        );

        // A call: ringing, answered, hung up; the app never sees the media
        // layer's signalling. Builds without calls aren't rung at all.
        bob.accept_contact(alice.device_fingerprint()).unwrap();
        if cfg!(feature = "calls") {
            let id = alice.start_call(bob_fp.clone(), false).unwrap();
            wait(
                &bob,
                |e| matches!(e, NodeEvent::CallIncoming { call, .. } if *call == id),
            );
            wait(&alice, |e| matches!(e, NodeEvent::CallRinging { .. }));
            assert_eq!(bob.current_call().unwrap().phase, "incoming");
            bob.answer_call(id, false).unwrap();
            wait(&alice, |e| matches!(e, NodeEvent::CallStarted { .. }));
            assert_eq!(alice.current_call().unwrap().phase, "active");
            bob.hangup_call(id);
            let NodeEvent::CallEnded { reason, by_us, .. } =
                wait(&alice, |e| matches!(e, NodeEvent::CallEnded { .. }))
            else {
                unreachable!()
            };
            assert!(reason == "ended" && !by_us);
            assert!(alice.current_call().is_none() && bob.current_call().is_none());
        } else {
            let b_id = bob.node.identity();
            assert!(
                !alice
                    .node
                    .supports(&b_id, threnody_core::message::FEATURE_CALLS)
            );
            // Neither side can call: this build has no call media.
            assert!(alice.start_call(bob_fp.clone(), false).is_err());
            assert!(alice.node.call().is_none());
        }
        // The messages, without the call's notice (with call media).
        let h: Vec<_> = alice
            .history(bob_fp.clone(), 10)
            .unwrap()
            .into_iter()
            .filter(|e| e.notice.is_none())
            .collect();
        assert_eq!(
            h.len(),
            4,
            "the request, the same text again, the file, the video message"
        );
        assert!(h[0].outgoing && h[0].text == "hello from an app");
        let f = h[2].file.as_ref().unwrap();
        assert!(h[2].outgoing && f.name == "notes.txt" && f.size == 10);
        assert_eq!(h[3].file.as_ref().unwrap().clip, Some(video));
        // Search: within the chat, and across every conversation.
        let found = alice
            .search_messages(bob_fp.clone(), "FROM an".into(), 10)
            .unwrap();
        assert_eq!(found.len(), 2, "both copies of the text, newest first");
        assert!(found[0].at_ms >= found[1].at_ms);
        assert_eq!(
            alice
                .search_messages(bob_fp.clone(), "notes.txt".into(), 10)
                .unwrap()
                .len(),
            1,
            "file names match"
        );
        let all = alice.search_all("hello app".into(), 1).unwrap();
        assert_eq!(all.len(), 1);
        assert!(all[0].peer.as_deref() == Some(bob_fp.as_str()) && all[0].group.is_none());
        assert!(alice.search_all("  ".into(), 10).unwrap().is_empty());
        // Bob acknowledged both (the Delivered events went by above).
        for _ in 0..100 {
            if alice
                .history(bob_fp.clone(), 10)
                .unwrap()
                .iter()
                .all(|e| e.delivered || e.notice.is_some())
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let h = alice.history(bob_fp.clone(), 10).unwrap();
        assert!(h.iter().all(|e| e.delivered || e.notice.is_some()), "{h:?}");
        assert_eq!(f.location.as_deref(), Some("/tmp/notes.txt"));
        let hb = bob.history(alice.device_fingerprint(), 10).unwrap();
        assert!(!hb[2].outgoing && hb[2].file.as_ref().is_some_and(|f| f.name == "notes.txt"));
        assert_eq!(
            bob.history(alice.device_fingerprint(), 10).unwrap()[0].text,
            "hello from an app"
        );
        assert_eq!(
            alice.safety_number(bob_fp.clone()).unwrap(),
            bob.safety_number(alice.device_fingerprint()).unwrap()
        );
        alice.shutdown();
        bob.shutdown();

        // A session over a foreign byte pipe (as Android's L2CAP sockets use).
        /// The far end, and whether it was ever wired up (just after
        /// both links are attached: a handshake may start before that).
        struct Pipe(
            Mutex<Option<Arc<LinkHandle>>>,
            std::sync::atomic::AtomicBool,
        );
        impl ByteLink for Pipe {
            fn send(&self, data: Vec<u8>) -> bool {
                let end = std::time::Instant::now() + Duration::from_secs(10);
                while !self.1.load(std::sync::atomic::Ordering::SeqCst)
                    && std::time::Instant::now() < end
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                match self.0.lock().unwrap().as_ref() {
                    Some(h) => {
                        h.receive(data);
                        true
                    }
                    None => false,
                }
            }
            fn disconnect(&self) {
                if let Some(h) = self.0.lock().unwrap().take() {
                    h.closed();
                }
            }
        }
        let (to_bob, to_alice) = (
            Arc::new(Pipe(Mutex::new(None), Default::default())),
            Arc::new(Pipe(Mutex::new(None), Default::default())),
        );
        // Not contacts yet: bob answers anyone over the radio for now.
        bob.set_discoverable(600);
        let ha = alice
            .attach_link(
                to_bob.clone(),
                true,
                "ble".into(),
                "bob-radio".into(),
                Some(bob.device_fingerprint()),
            )
            .unwrap();
        let hb = bob
            .attach_link(
                to_alice.clone(),
                false,
                "ble".into(),
                "alice-radio".into(),
                None,
            )
            .unwrap();
        *to_bob.0.lock().unwrap() = Some(hb);
        *to_alice.0.lock().unwrap() = Some(ha);
        for p in [&to_bob, &to_alice] {
            p.1.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        let e = wait(&bob, |e| matches!(e, NodeEvent::Connected { .. }));
        assert_eq!(
            e,
            NodeEvent::Connected {
                peer: alice.device_fingerprint(),
                via: None
            }
        );
        alice
            .send_text(bob.device_fingerprint(), "over the radio".into())
            .unwrap();
        let m = wait(&bob, |e| matches!(e, NodeEvent::Message { .. }));
        assert!(matches!(m, NodeEvent::Message { text, .. } if text == "over the radio"));

        // A protected identity needs its passphrase.
        drop(bob);
        let b_home = dir.path().join("b").display().to_string();
        assert!(ThrenodyNode::open(b_home.clone(), None, None).is_err());
        assert!(identity_is_sealed(b_home.clone()).unwrap());
        assert!(!identity_is_sealed(dir.path().join("nobody").display().to_string()).unwrap());

        // Sealing an existing identity keeps it (as an app does when it
        // moves the key under the platform keystore).
        let a_home = dir.path().join("a").display().to_string();
        let a_fp = alice.device_fingerprint();
        drop(alice);
        assert!(!identity_is_sealed(a_home.clone()).unwrap());
        change_passphrase(a_home.clone(), None, Some("from keystore".into())).unwrap();
        assert!(identity_is_sealed(a_home.clone()).unwrap());
        assert!(change_passphrase(a_home.clone(), Some("wrong".into()), None).is_err());
        let alice = ThrenodyNode::open(a_home, Some("from keystore".into()), None).unwrap();
        assert_eq!(alice.device_fingerprint(), a_fp);
        assert_eq!(
            alice.history(bob_fp.clone(), 10).unwrap()[0].text,
            "hello from an app",
            "state still readable"
        );
    }

    /// Pumps several nodes' events (every node must run for group
    /// handshakes to progress), keeping each node's events until asked for.
    struct Pump<'a> {
        nodes: Vec<&'a ThrenodyNode>,
        seen: Vec<VecDeque<NodeEvent>>,
    }

    impl<'a> Pump<'a> {
        fn new(nodes: &[&'a ThrenodyNode]) -> Self {
            Self {
                nodes: nodes.to_vec(),
                seen: vec![VecDeque::new(); nodes.len()],
            }
        }

        /// Runs every node for a while, keeping their events.
        fn settle(&mut self) {
            for _ in 0..40 {
                for (i, n) in self.nodes.iter().enumerate() {
                    if let Some(e) = n.next_event(5) {
                        self.seen[i].push_back(e);
                    }
                }
            }
        }

        /// The first event of node `target` matching `pred` (earlier ones are dropped).
        #[track_caller]
        fn until(&mut self, target: usize, pred: impl Fn(&NodeEvent) -> bool) -> NodeEvent {
            let end = std::time::Instant::now() + Duration::from_secs(20);
            let mut skipped = VecDeque::new();
            while std::time::Instant::now() < end {
                while let Some(e) = self.seen[target].pop_front() {
                    if pred(&e) {
                        return e;
                    }
                    skipped.push_back(format!("{e:?}"));
                    if skipped.len() > 20 {
                        skipped.pop_front();
                    }
                }
                for (i, n) in self.nodes.iter().enumerate() {
                    if let Some(e) = n.next_event(5) {
                        self.seen[i].push_back(e);
                    }
                }
            }
            panic!("event did not arrive at node {target}; it last saw {skipped:#?}");
        }
    }

    /// A group call through the apps' API: it rings, both members join,
    /// every leg's media connects (Bob and Carol's through Alice, the
    /// hub), and video reaches each participant from both others.
    #[cfg(feature = "calls")]
    #[test]
    fn group_calls_ring_join_and_carry_video() {
        let dir = tempfile::tempdir().unwrap();
        let open = |n: &str| {
            let node =
                ThrenodyNode::open(dir.path().join(n).display().to_string(), None, None).unwrap();
            node.set_cover_traffic(None);
            node.set_call_devices(false);
            node
        };
        let (alice, bob, carol) = (open("a"), open("b"), open("c"));
        let addr = alice.listen("127.0.0.1:0".into()).unwrap();
        let a_fp = alice.device_fingerprint();
        for n in [&bob, &carol] {
            n.connect(alice.invite_link(addr.clone())).unwrap();
        }
        let mut all = Pump::new(&[&*alice, &*bob, &*carol]);
        let (b_fp, c_fp) = (bob.device_fingerprint(), carol.device_fingerprint());
        all.until(
            0,
            |e| matches!(e, NodeEvent::Connected { peer, .. } if *peer == c_fp),
        );
        for (i, (n, f)) in [(&bob, &b_fp), (&carol, &c_fp)].into_iter().enumerate() {
            alice.set_approval(f.clone(), true).unwrap();
            n.set_approval(a_fp.clone(), true).unwrap();
            all.until(i + 1, |e| {
                matches!(e, NodeEvent::ApprovalChanged { mutual: true, .. })
            });
        }
        let g = alice.create_group("band".into()).unwrap();
        for f in [&b_fp, &c_fp] {
            alice.invite_to_group(g.clone(), f.clone()).unwrap();
        }
        all.until(1, |e| matches!(e, NodeEvent::GroupJoined { .. }));
        all.until(2, |e| matches!(e, NodeEvent::GroupJoined { .. }));
        alice.send_group_text(g.clone(), "ready?".into()).unwrap();
        for i in [1, 2] {
            all.until(i, |e| matches!(e, NodeEvent::GroupMessage { .. }));
        }

        let call = alice.start_group_call(g.clone(), true).unwrap();
        for i in [1, 2] {
            let r = all.until(i, |e| matches!(e, NodeEvent::GroupCallRinging { .. }));
            assert_eq!(
                r,
                NodeEvent::GroupCallRinging {
                    group: g.clone(),
                    call,
                    from: a_fp.clone()
                }
            );
        }
        bob.join_group_call(call, true).unwrap();
        all.until(2, |e| {
            matches!(e, NodeEvent::GroupCallMember { joined: true, .. })
        });
        carol.join_group_call(call, true).unwrap();
        for i in [0, 1] {
            all.until(i, |e| {
                matches!(e, NodeEvent::GroupCallMember { device, joined: true, .. } if *device == c_fp)
            });
        }
        // Each side's legs connect: two for everyone.
        for i in 0..3 {
            for _ in 0..2 {
                all.until(
                    i,
                    |e| matches!(e, NodeEvent::CallMedia { state, .. } if state == "connected"),
                );
            }
        }
        for n in [&alice, &bob, &carol] {
            let c = n.current_group_call().unwrap();
            assert!(c.joined && c.participants.len() == 2 && c.hub == a_fp);
        }

        // Everyone's camera; everyone sees both others.
        let (w, h) = (160u32, 120u32);
        let i420 = vec![128u8; (w * h + 2 * (w / 2) * (h / 2)) as usize];
        let fps = [&a_fp, &b_fp, &c_fp];
        for (i, n) in [&alice, &bob, &carol].into_iter().enumerate() {
            let mut seen = std::collections::HashSet::new();
            for _ in 0..300 {
                for m in [&alice, &bob, &carol] {
                    m.send_video_frame(w, h, 0, i420.clone());
                }
                if let Some(f) = n.next_group_video_frame(30) {
                    seen.insert(f.device);
                }
                if seen.len() == 2 {
                    break;
                }
            }
            assert_eq!(seen.len(), 2, "participant {i} saw {seen:?}");
            assert!(!seen.contains(fps[i]));
        }

        // Alice (the hub) leaves: Bob and Carol carry on with a new hub.
        alice.leave_group_call();
        all.until(0, |e| matches!(e, NodeEvent::GroupCallEnded { .. }));
        for i in [1, 2] {
            all.until(i, |e| {
                matches!(e, NodeEvent::GroupCallMember { device, joined: false, .. } if *device == a_fp)
            });
        }
        assert!(alice.current_group_call().is_none());
        let hub = bob.current_group_call().unwrap().hub;
        assert!(hub == b_fp || hub == c_fp);
        assert_eq!(carol.current_group_call().unwrap().hub, hub);
    }

    /// The starter of a group call reaches only one member (the owner, who
    /// reaches everyone): the starter's leg with the third member goes
    /// through the owner, both ways, signalling and media.
    #[cfg(feature = "calls")]
    #[test]
    fn a_starter_reaching_one_member_still_sees_everyone() {
        let dir = tempfile::tempdir().unwrap();
        let open = |n: &str| {
            let node =
                ThrenodyNode::open(dir.path().join(n).display().to_string(), None, None).unwrap();
            node.set_cover_traffic(None);
            node.set_call_devices(false);
            node
        };
        // Owner O reaches P and E; P and E never meet. P starts the call.
        let (owner, p, e) = (open("o"), open("p"), open("e"));
        let addr = owner.listen("127.0.0.1:0".into()).unwrap();
        let o_fp = owner.device_fingerprint();
        for n in [&p, &e] {
            n.connect(owner.invite_link(addr.clone())).unwrap();
        }
        let mut all = Pump::new(&[&*owner, &*p, &*e]);
        let (p_fp, e_fp) = (p.device_fingerprint(), e.device_fingerprint());
        all.until(
            0,
            |ev| matches!(ev, NodeEvent::Connected { peer, .. } if *peer == e_fp),
        );
        for (i, (n, f)) in [(&p, &p_fp), (&e, &e_fp)].into_iter().enumerate() {
            owner.set_approval(f.clone(), true).unwrap();
            n.set_approval(o_fp.clone(), true).unwrap();
            all.until(i + 1, |ev| {
                matches!(ev, NodeEvent::ApprovalChanged { mutual: true, .. })
            });
        }
        let g = owner.create_group("relay".into()).unwrap();
        for f in [&p_fp, &e_fp] {
            owner.invite_to_group(g.clone(), f.clone()).unwrap();
        }
        all.until(1, |ev| matches!(ev, NodeEvent::GroupJoined { .. }));
        all.until(2, |ev| matches!(ev, NodeEvent::GroupJoined { .. }));
        owner.send_group_text(g.clone(), "ready?".into()).unwrap();
        for i in [1, 2] {
            all.until(i, |ev| matches!(ev, NodeEvent::GroupMessage { .. }));
        }

        let call = p.start_group_call(g.clone(), true).unwrap();
        all.until(0, |ev| matches!(ev, NodeEvent::GroupCallRinging { .. }));
        owner.join_group_call(call, true).unwrap();
        all.until(2, |ev| matches!(ev, NodeEvent::GroupCallRinging { .. }));
        e.join_group_call(call, true).unwrap();
        // Everyone ends up seeing both others, and video from both.
        let (w, h) = (160u32, 120u32);
        let i420 = vec![128u8; (w * h + 2 * (w / 2) * (h / 2)) as usize];
        let nodes = [&owner, &p, &e];
        let fps = [&o_fp, &p_fp, &e_fp];
        for (i, n) in nodes.into_iter().enumerate() {
            let mut seen = std::collections::HashSet::new();
            for round in 0..600 {
                if round % 10 == 0 {
                    all.settle();
                }
                for m in nodes {
                    m.send_video_frame(w, h, 0, i420.clone());
                }
                if let Some(f) = n.next_group_video_frame(20) {
                    seen.insert(f.device);
                }
                if seen.len() == 2 {
                    break;
                }
            }
            let roster = n.current_group_call().unwrap();
            assert_eq!(
                seen.len(),
                2,
                "{} saw {seen:?} (owner {o_fp}, starter {p_fp}, other {e_fp})",
                fps[i]
            );
            assert_eq!(roster.participants.len(), 2, "{}", fps[i]);
        }
    }

    #[test]
    fn read_receipts_switch_reaches_the_node() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a").display().to_string();
        let node = ThrenodyNode::open(path.clone(), None, None).unwrap();
        assert!(node.send_read_receipts(), "on unless turned off");
        node.set_send_read_receipts(false);
        assert!(!node.send_read_receipts());
        node.shutdown();
        drop(node);
        let node = ThrenodyNode::open(path, None, None).unwrap();
        assert!(!node.send_read_receipts(), "kept across a restart");
        node.set_send_read_receipts(true);
        assert!(node.send_read_receipts());
    }

    #[test]
    fn incoming_entries_never_show_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = |n: &str| dir.path().join(n).display().to_string();
        let alice = ThrenodyNode::open(path("a"), None, None).unwrap();
        let addr = alice.listen("127.0.0.1:0".into()).unwrap();
        let bob = ThrenodyNode::open(path("b"), None, None).unwrap();
        let a_fp = bob.connect(alice.invite_link(addr)).unwrap();
        let b_fp = bob.device_fingerprint();
        wait(&alice, |e| matches!(e, NodeEvent::Connected { .. }));
        alice.set_approval(b_fp.clone(), true).unwrap();
        bob.set_approval(a_fp.clone(), true).unwrap();
        wait(&bob, |e| {
            matches!(e, NodeEvent::ApprovalChanged { mutual: true, .. })
        });
        alice.send_text(b_fp.clone(), "seen?".into()).unwrap();
        wait(&bob, |e| matches!(e, NodeEvent::Message { .. }));
        let incoming = bob.history(a_fp.clone(), 10).unwrap();
        let theirs = incoming.iter().find(|e| !e.outgoing).unwrap();
        bob.report_read(a_fp.clone(), vec![theirs.id]).unwrap();
        wait(&alice, |e| matches!(e, NodeEvent::Read { .. }));
        let ours = alice.history(b_fp, 10).unwrap();
        assert!(ours.iter().any(|e| e.outgoing && e.read));
        // Bob reported it read; to Bob it is still just a message.
        let incoming = bob.history(a_fp, 10).unwrap();
        assert!(incoming.iter().all(|e| !e.outgoing && !e.read));
    }

    #[test]
    fn a_reply_quotes_just_the_part_selected() {
        let dir = tempfile::tempdir().unwrap();
        let path = |n: &str| dir.path().join(n).display().to_string();
        let alice = ThrenodyNode::open(path("a"), None, None).unwrap();
        let addr = alice.listen("127.0.0.1:0".into()).unwrap();
        let bob = ThrenodyNode::open(path("b"), None, None).unwrap();
        let a_fp = bob.connect(alice.invite_link(addr)).unwrap();
        let b_fp = bob.device_fingerprint();
        wait(&alice, |e| matches!(e, NodeEvent::Connected { .. }));
        alice.set_approval(b_fp.clone(), true).unwrap();
        bob.set_approval(a_fp.clone(), true).unwrap();
        wait(&bob, |e| {
            matches!(e, NodeEvent::ApprovalChanged { mutual: true, .. })
        });
        alice
            .send_text(
                b_fp.clone(),
                "Milk, eggs.\nAnd call the plumber at 3.".into(),
            )
            .unwrap();
        wait(&bob, |e| matches!(e, NodeEvent::Message { .. }));
        let theirs = bob.history(a_fp.clone(), 10).unwrap().pop().unwrap();
        bob.send_reply(
            a_fp,
            "will do".into(),
            theirs.at_ms,
            theirs.device.clone(),
            Some("call the plumber".into()),
        )
        .unwrap();
        wait(&alice, |e| matches!(e, NodeEvent::Message { .. }));
        let reply = alice.history(b_fp, 10).unwrap().pop().unwrap();
        let q = reply.quote.unwrap();
        assert_eq!(q.text, "call the plumber");
        assert_eq!(q.id, theirs.id, "still points at the whole message");
    }

    #[test]
    fn cards_arrive_whole_and_secrets_open_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = |n: &str| dir.path().join(n).display().to_string();
        let alice = ThrenodyNode::open(path("a"), None, None).unwrap();
        let addr = alice.listen("127.0.0.1:0".into()).unwrap();
        let bob = ThrenodyNode::open(path("b"), None, None).unwrap();
        let a_fp = bob.connect(alice.invite_link(addr)).unwrap();
        let b_fp = bob.device_fingerprint();
        wait(&alice, |e| matches!(e, NodeEvent::Connected { .. }));
        alice.set_approval(b_fp.clone(), true).unwrap();
        bob.set_approval(a_fp.clone(), true).unwrap();
        wait(&bob, |e| {
            matches!(e, NodeEvent::ApprovalChanged { mutual: true, .. })
        });
        let wifi = CardInfo {
            item: CardItemInfo::Wifi {
                ssid: "Home".into(),
                password: "correct horse".into(),
                security: "wpa".into(),
                hidden: false,
            },
            view_once: false,
            no_forward: false,
            opened: false,
            expires_in_s: 0,
        };
        alice.send_card(b_fp.clone(), wifi.clone()).unwrap();
        wait(&bob, |e| matches!(e, NodeEvent::Message { .. }));
        let got = bob.history(a_fp.clone(), 10).unwrap().pop().unwrap();
        assert_eq!(got.card, Some(wifi));
        assert!(got.text.contains("Wi-Fi: Home"), "{}", got.text);

        let secret = CardInfo {
            item: CardItemInfo::Secret {
                kind: "login".into(),
                title: "Bank".into(),
                fields: vec![
                    SecretFieldInfo {
                        name: "username".into(),
                        value: "ada".into(),
                        hidden: false,
                    },
                    SecretFieldInfo {
                        name: "password".into(),
                        value: "hunter2".into(),
                        hidden: true,
                    },
                ],
                source: "symbolon".into(),
            },
            view_once: true,
            no_forward: false,
            opened: false,
            expires_in_s: 3600,
        };
        alice.send_card(b_fp.clone(), secret.clone()).unwrap();
        wait(&bob, |e| matches!(e, NodeEvent::Message { .. }));
        let got = bob.history(a_fp.clone(), 10).unwrap().pop().unwrap();
        assert!(got.disappearing, "goes after an hour");
        assert!(!got.text.contains("hunter2"));
        let shown = got.card.clone().unwrap();
        assert!(shown.view_once && !shown.opened && shown.no_forward);
        assert!(
            matches!(&shown.item, CardItemInfo::Secret { fields, .. } if fields.is_empty()),
            "history keeps its contents for opening"
        );
        let opened = bob
            .open_card(a_fp.clone(), got.at_ms, got.device.clone())
            .unwrap()
            .unwrap();
        assert_eq!(
            opened,
            CardInfo {
                no_forward: true,
                ..secret
            }
        );
        let again = bob
            .open_card(a_fp.clone(), got.at_ms, got.device)
            .unwrap()
            .unwrap();
        assert!(again.opened);
        assert!(matches!(again.item, CardItemInfo::Secret { fields, .. } if fields.is_empty()));
        // Alice's own copy says what she sent, not what it held.
        let mine = alice.history(b_fp.clone(), 10).unwrap().pop().unwrap();
        let mine = mine.card.unwrap();
        assert!(mine.opened);
        assert!(
            matches!(mine.item, CardItemInfo::Secret { title, fields, .. } if title == "Bank" && fields.is_empty())
        );
        // Not to a group.
        let g = alice.create_group("g".into()).unwrap();
        let mut secret_again = opened_secret();
        secret_again.view_once = false;
        assert!(alice.send_group_card(g, secret_again).is_err());

        // Asked to keep what she sends, her copy holds all of it, for
        // good (no time of its own), and opens as often as she likes.
        assert!(!alice.keep_sent_secrets(), "off by default");
        alice.set_keep_sent_secrets(true);
        let kept = CardInfo {
            view_once: true,
            ..opened_secret()
        };
        alice.send_card(b_fp.clone(), kept.clone()).unwrap();
        let mine = alice.history(b_fp.clone(), 10).unwrap().pop().unwrap();
        assert!(!mine.disappearing);
        let card = mine.card.clone().unwrap();
        assert!(!card.opened);
        assert!(matches!(&card.item, CardItemInfo::Secret { fields, .. } if fields.len() == 1));
        for _ in 0..2 {
            let again = alice
                .open_card(b_fp.clone(), mine.at_ms, mine.device.clone())
                .unwrap()
                .unwrap();
            assert!(
                matches!(&again.item, CardItemInfo::Secret { fields, .. } if fields[0].value == "1234")
            );
        }
        // What Bob gets is unchanged: view once.
        wait(&bob, |e| matches!(e, NodeEvent::Message { .. }));
        let got = bob.history(a_fp, 10).unwrap().pop().unwrap();
        assert!(got.card.unwrap().view_once);
    }

    fn opened_secret() -> CardInfo {
        CardInfo {
            item: CardItemInfo::Secret {
                kind: "note".into(),
                title: "Alarm".into(),
                fields: vec![SecretFieldInfo {
                    name: "pin".into(),
                    value: "1234".into(),
                    hidden: true,
                }],
                source: String::new(),
            },
            view_once: false,
            no_forward: false,
            opened: false,
            expires_in_s: 0,
        }
    }

    #[test]
    fn reconnect_redials_approved_contacts_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = |n: &str| dir.path().join(n).display().to_string();
        let alice = ThrenodyNode::open(path("a"), None, None).unwrap();
        let addr = alice.listen("127.0.0.1:0".into()).unwrap();
        let bob = ThrenodyNode::open(path("b"), None, None).unwrap();
        let a_fp = bob.connect(alice.invite_link(addr)).unwrap();
        let b_fp = bob.device_fingerprint();
        wait(&alice, |e| matches!(e, NodeEvent::Connected { .. }));
        alice.set_approval(b_fp.clone(), true).unwrap();
        bob.set_approval(a_fp.clone(), true).unwrap();
        wait(&bob, |e| {
            matches!(e, NodeEvent::ApprovalChanged { mutual: true, .. })
        });

        bob.shutdown();
        drop(bob);
        let bob = ThrenodyNode::open(path("b"), None, None).unwrap();
        assert!(bob.contacts().iter().all(|c| !c.connected));
        bob.reconnect();
        let e = wait(&bob, |e| matches!(e, NodeEvent::Connected { .. }));
        assert!(matches!(e, NodeEvent::Connected { peer, .. } if peer == a_fp));
    }

    #[test]
    fn the_only_device_or_a_stranger_cant_be_removed() {
        let dir = tempfile::tempdir().unwrap();
        let node =
            ThrenodyNode::open(dir.path().join("a").display().to_string(), None, None).unwrap();
        let me = node.device_fingerprint();
        assert_eq!(node.devices().len(), 1);
        assert!(node.remove_device(me).is_err(), "the account's only device");
        assert!(node.remove_device("not a device".into()).is_err());
        assert_eq!(node.devices().len(), 1);
    }

    #[test]
    fn groups_invite_chat_and_remove() {
        let dir = tempfile::tempdir().unwrap();
        // Group handshakes take many round trips: opt out of cover traffic
        // (on by default) so this test about group logic runs quickly.
        let open = |n: &str| {
            let node =
                ThrenodyNode::open(dir.path().join(n).display().to_string(), None, None).unwrap();
            node.set_cover_traffic(None);
            node
        };
        let (alice, bob, carol) = (open("a"), open("b"), open("c"));
        let addr = alice.listen("127.0.0.1:0".into()).unwrap();
        let a_fp = alice.device_fingerprint();
        for n in [&bob, &carol] {
            n.connect(alice.invite_link(addr.clone())).unwrap();
        }
        let mut all = Pump::new(&[&*alice, &*bob, &*carol]);
        let (b_fp, c_fp) = (bob.device_fingerprint(), carol.device_fingerprint());
        all.until(
            0,
            |e| matches!(e, NodeEvent::Connected { peer, .. } if *peer == c_fp),
        );
        // Bob approves Alice mutually, so he joins without asking.
        alice.set_approval(b_fp.clone(), true).unwrap();
        bob.set_approval(a_fp.clone(), true).unwrap();
        all.until(1, |e| {
            matches!(e, NodeEvent::ApprovalChanged { mutual: true, .. })
        });

        let g = alice.create_group("climbing".into()).unwrap();
        alice.invite_to_group(g.clone(), b_fp.clone()).unwrap();
        let joined = all.until(1, |e| matches!(e, NodeEvent::GroupJoined { .. }));
        assert_eq!(
            joined,
            NodeEvent::GroupJoined {
                group: g.clone(),
                name: "climbing".into(),
                owner: a_fp.clone()
            }
        );

        // Carol isn't approved: she is asked first.
        alice.invite_to_group(g.clone(), c_fp.clone()).unwrap();
        all.until(
            2,
            |e| matches!(e, NodeEvent::GroupInvited { from, .. } if *from == a_fp),
        );
        assert_eq!(carol.group_invites().len(), 1);
        // The invitation survives Carol restarting before she answers.
        drop(all);
        carol.shutdown();
        drop(carol);
        let carol = open("c");
        assert_eq!(carol.group_invites()[0].name, "climbing");
        carol.connect(alice.invite_link(addr.clone())).unwrap();
        let mut all = Pump::new(&[&*alice, &*bob, &*carol]);
        carol.accept_group_invite(g[..6].into()).unwrap();
        all.until(2, |e| matches!(e, NodeEvent::GroupJoined { .. }));
        all.until(1, |e| matches!(e, NodeEvent::GroupMembersChanged { added, .. } if *added == [c_fp.clone()]));
        assert!(carol.group_invites().is_empty());
        let info = &bob.groups()[0];
        assert_eq!(info.members.len(), 3);
        assert!(!info.owned && alice.groups()[0].owned);

        // Carol has no session with Bob and no relay they both approve:
        // Alice, the owner, forwards her messages to him.
        carol.send_group_text(g.clone(), "hi all".into()).unwrap();
        for i in [0, 1] {
            let m = all.until(i, |e| matches!(e, NodeEvent::GroupMessage { .. }));
            assert_eq!(
                m,
                NodeEvent::GroupMessage {
                    group: g.clone(),
                    from: c_fp.clone(),
                    text: "hi all".into(),
                    ours: false,
                    mentioned: false,
                    quiet: false,
                }
            );
        }
        // (After the notice that Bob joined.)
        let said: Vec<String> = bob
            .group_history(g.clone(), 10)
            .unwrap()
            .into_iter()
            .filter(|e| e.notice.is_none())
            .map(|e| e.text)
            .collect();
        assert_eq!(said[0], "hi all");
        assert_eq!(
            bob.search_group_messages(g.clone(), "HI".into(), 10)
                .unwrap()[0]
                .text,
            "hi all"
        );
        let hit = bob.search_all("hi all".into(), 10).unwrap();
        assert!(hit.iter().any(|h| h.group.as_deref() == Some(g.as_str())));
        assert!(
            carol
                .group_history(g.clone(), 10)
                .unwrap()
                .iter()
                .find(|e| e.notice.is_none())
                .unwrap()
                .outgoing
        );
        // Alice acknowledges her own copy, and forwards Bob's: when Bob
        // acknowledges it, Alice sends Carol a receipt. Both count.
        let mine = &carol
            .group_history(g.clone(), 10)
            .unwrap()
            .into_iter()
            .find(|e| e.notice.is_none())
            .unwrap();
        assert_eq!(mine.recipients, 2);
        for _ in 0..2 {
            all.until(
                2,
                |e| matches!(e, NodeEvent::Delivered { group: Some(x), .. } if *x == g),
            );
        }
        let mine = &carol
            .group_history(g.clone(), 10)
            .unwrap()
            .into_iter()
            .find(|e| e.notice.is_none())
            .unwrap();
        assert!(mine.delivered_to == 2 && mine.delivered, "{mine:?}");
        // The owner reaches both directly: delivered.
        alice
            .send_group_text(g.clone(), "from the owner".into())
            .unwrap();
        for i in [1, 2] {
            all.until(
                i,
                |e| matches!(e, NodeEvent::GroupMessage { text, .. } if text == "from the owner"),
            );
        }
        all.until(0, |e| matches!(e, NodeEvent::Delivered { .. }));
        all.until(0, |e| matches!(e, NodeEvent::Delivered { .. }));
        let sent = alice.group_history(g.clone(), 10).unwrap();
        let sent = sent.last().unwrap();
        assert!(
            sent.delivered && sent.delivered_to == 2 && sent.recipients == 2,
            "{sent:?}"
        );

        // Files go to the group the same way; each member saves, then records.
        alice
            .send_group_file(
                g.clone(),
                "route.gpx".into(),
                vec![7; 3000],
                None,
                FileOptions {
                    sensitive: true,
                    caption: "tomorrow".into(),
                    album: 0,
                    clip: Some(Clip {
                        video: false,
                        duration_ms: 2_500,
                    }),
                    forwarded: false,
                    thumbnail: None,
                },
            )
            .unwrap();
        for (i, member) in [(1, &bob), (2, &carol)] {
            let NodeEvent::GroupFile {
                id,
                group,
                from,
                name,
                data,
                ours,
                sensitive,
                caption,
                album,
                clip,
                ..
            } = all.until(i, |e| matches!(e, NodeEvent::GroupFile { .. }))
            else {
                unreachable!()
            };
            assert_eq!(
                (&group, &from, name.as_str(), data.len(), ours),
                (&g, &a_fp, "route.gpx", 3000, false)
            );
            assert!(sensitive && caption == "tomorrow" && album == 0);
            assert_eq!(
                clip,
                Some(Clip {
                    video: false,
                    duration_ms: 2_500
                })
            );
            let options = FileOptions {
                sensitive,
                caption,
                album,
                clip,
                forwarded: false,
                thumbnail: None,
            };
            member
                .record_received_group_file(group, from, name, 3000, Some("/x".into()), id, options)
                .unwrap();
            let h = member.group_history(g.clone(), 10).unwrap();
            let f = h.last().unwrap().file.clone().unwrap();
            assert_eq!((f.name.as_str(), f.size), ("route.gpx", 3000));
            assert!(f.sensitive && h.last().unwrap().text == "tomorrow");
            assert_eq!(f.clip, clip, "the clip is kept in history");
            assert_eq!(
                h.last().unwrap().id,
                id,
                "group messages carry the sender's id"
            );
        }
        // Bob reacts twice to Alice's file; everyone sees both, by Bob.
        let id = bob.group_history(g.clone(), 10).unwrap().last().unwrap().id;
        assert!(
            bob.react_in_group(g.clone(), id, "👍".into(), true)
                .unwrap()
        );
        assert!(
            bob.react_in_group(g.clone(), id, "🎉".into(), true)
                .unwrap()
        );
        for _ in 0..2 {
            all.until(0, |e| {
                matches!(e, NodeEvent::Reacted { group: Some(_), .. })
            });
        }
        let mine = alice.group_history(g.clone(), 10).unwrap();
        let r = &mine.last().unwrap().reactions;
        assert_eq!(r.len(), 2);
        assert!(r.iter().all(|x| x.count == 1 && !x.mine));
        assert!(
            bob.group_history(g.clone(), 10)
                .unwrap()
                .last()
                .unwrap()
                .reactions
                .iter()
                .all(|x| x.mine)
        );
        assert!(
            !bob.react_in_group(g.clone(), 999, "👍".into(), true)
                .unwrap()
        );
        let h = alice.group_history(g.clone(), 10).unwrap();
        assert_eq!(h.last().unwrap().file.as_ref().unwrap().name, "route.gpx");

        // Store and forward: Bob is away when Carol writes; Alice holds
        // her message until he is back.
        drop(all);
        bob.shutdown();
        drop(bob);
        let mut all = Pump::new(&[&*alice, &*carol]);
        all.until(
            0,
            |e| matches!(e, NodeEvent::Disconnected { peer, .. } if *peer == b_fp),
        );
        carol
            .send_group_text(g.clone(), "while you were out".into())
            .unwrap();
        // Let Alice take the forward (and hold it) before Bob is back.
        all.settle();
        drop(all);
        let bob = open("b");
        let mut all = Pump::new(&[&*alice, &*bob, &*carol]);
        bob.reconnect();
        let m = all.until(1, |e| matches!(e, NodeEvent::GroupMessage { .. }));
        assert!(
            matches!(m, NodeEvent::GroupMessage { from, text, .. } if from == c_fp && text == "while you were out")
        );

        // Only the owner removes members.
        assert!(bob.remove_from_group(g.clone(), c_fp.clone()).is_err());
        alice.remove_from_group(g.clone(), c_fp.clone()).unwrap();
        all.until(2, |e| matches!(e, NodeEvent::GroupLeft { .. }));
        all.until(1, |e| matches!(e, NodeEvent::GroupMembersChanged { removed, .. } if *removed == [c_fp.clone()]));
        assert!(carol.groups().is_empty());

        // Groups survive a restart.
        drop(all);
        bob.shutdown();
        drop(bob);
        assert_eq!(open("b").groups()[0].members.len(), 2);
    }

    #[test]
    fn group_admins_over_ffi() {
        let dir = tempfile::tempdir().unwrap();
        let open = |n: &str| {
            let node =
                ThrenodyNode::open(dir.path().join(n).display().to_string(), None, None).unwrap();
            node.set_cover_traffic(None);
            node
        };
        let (alice, bob, carol) = (open("a"), open("b"), open("c"));
        let addr = alice.listen("127.0.0.1:0".into()).unwrap();
        let a_fp = alice.device_fingerprint();
        for n in [&bob, &carol] {
            n.connect(alice.invite_link(addr.clone())).unwrap();
        }
        let mut all = Pump::new(&[&*alice, &*bob, &*carol]);
        let (b_fp, c_fp) = (bob.device_fingerprint(), carol.device_fingerprint());
        all.until(
            0,
            |e| matches!(e, NodeEvent::Connected { peer, .. } if *peer == c_fp),
        );
        for (n, fp) in [(&bob, &b_fp), (&carol, &c_fp)] {
            alice.set_approval(fp.clone(), true).unwrap();
            n.set_approval(a_fp.clone(), true).unwrap();
        }
        all.until(2, |e| {
            matches!(e, NodeEvent::ApprovalChanged { mutual: true, .. })
        });
        let g = alice.create_group("crew".into()).unwrap();
        for fp in [&b_fp, &c_fp] {
            alice.invite_to_group(g.clone(), fp.clone()).unwrap();
        }
        all.until(1, |e| matches!(e, NodeEvent::GroupJoined { .. }));
        all.until(2, |e| matches!(e, NodeEvent::GroupJoined { .. }));
        all.until(0, |e| {
            matches!(e, NodeEvent::GroupMembersChanged { added, .. } if *added == [c_fp.clone()])
        });

        // Alice makes Bob an admin: every member knows.
        alice.promote_in_group(g.clone(), b_fp.clone()).unwrap();
        all.until(
            2,
            |e| matches!(e, NodeEvent::GroupRoleChanged { member, role: 1, .. } if *member == b_fp),
        );
        all.until(1, |e| matches!(e, NodeEvent::GroupRoleChanged { .. }));
        assert_eq!(bob.groups()[0].my_role, groups::MemberRole::Admin);
        assert!(bob.may_pin_in_group(g.clone()).unwrap());
        assert_eq!(carol.groups()[0].admins, std::slice::from_ref(&b_fp));
        let rows = alice.group_member_rows(g.clone()).unwrap();
        let row = |fp: &str| rows.iter().find(|r| r.fingerprint == fp).unwrap().clone();
        assert!(
            row(&b_fp)
                .actions
                .contains(&groups::GroupMemberAction::RemoveAdmin)
        );
        assert!(row(&a_fp).is_me && row(&a_fp).coordinator && row(&a_fp).actions.is_empty());
        assert!(
            carol
                .group_member_rows(g.clone())
                .unwrap()
                .iter()
                .all(|r| r.actions.is_empty())
        );

        // Bob removes Carol, through Alice.
        bob.remove_from_group(g.clone(), c_fp.clone()).unwrap();
        all.until(0, |e| {
            matches!(e, NodeEvent::GroupMembersChanged { removed, by: Some(by), .. }
                if *removed == [c_fp.clone()] && *by == b_fp)
        });
        all.until(2, |e| matches!(e, NodeEvent::GroupLeft { .. }));

        // The owner can't just leave a group with others in it; she
        // deletes it.
        assert!(alice.leave_group(g.clone()).is_err());
        alice.delete_group(g.clone()).unwrap();
        all.until(1, |e| matches!(e, NodeEvent::GroupLeft { .. }));
        assert!(alice.groups().is_empty() && bob.groups().is_empty());
    }

    /// Large frames over a slow, chunked, back-pressured link (like an
    /// L2CAP channel), in both directions at once.
    #[test]
    fn large_frames_cross_a_slow_link_both_ways() {
        use std::sync::mpsc::{SyncSender, sync_channel};
        struct Radio(SyncSender<Vec<u8>>);
        impl ByteLink for Radio {
            fn send(&self, data: Vec<u8>) -> bool {
                // Blocks when the "air" is full, as a socket write would.
                data.chunks(247).all(|c| self.0.send(c.to_vec()).is_ok())
            }
            fn disconnect(&self) {}
        }
        let dir = tempfile::tempdir().unwrap();
        let alice =
            ThrenodyNode::open(dir.path().join("a").display().to_string(), None, None).unwrap();
        let bob =
            ThrenodyNode::open(dir.path().join("b").display().to_string(), None, None).unwrap();
        let (a_tx, a_rx) = sync_channel::<Vec<u8>>(16);
        let (b_tx, b_rx) = sync_channel::<Vec<u8>>(16);
        bob.set_discoverable(600);
        let ha = alice
            .attach_link(Arc::new(Radio(a_tx)), true, "ble".into(), "b".into(), None)
            .unwrap();
        let hb = bob
            .attach_link(Arc::new(Radio(b_tx)), false, "ble".into(), "a".into(), None)
            .unwrap();
        std::thread::spawn(move || {
            for c in a_rx {
                hb.receive(c);
            }
        });
        std::thread::spawn(move || {
            for c in b_rx {
                ha.receive(c);
            }
        });
        wait(&bob, |e| matches!(e, NodeEvent::Connected { .. }));
        wait(&alice, |e| matches!(e, NodeEvent::Connected { .. }));
        // Bob answered Alice's call: he accepts her before she writes.
        bob.accept_contact(alice.device_fingerprint()).unwrap();
        let (a_id, b_id) = (alice.node.identity(), bob.node.identity());
        let file = |n: &str| AppMessage::File {
            sent_ms: 0,
            name: n.into(),
            data: vec![7u8; 400_000],
            id: 0,
            sensitive: false,
            caption: String::new(),
            album: 0,
            clip: None,
            forwarded: false,
        };
        alice.node.send(&b_id, file("to-bob")).unwrap();
        bob.node.send(&a_id, file("to-alice")).unwrap();
        alice
            .send_text(bob.device_fingerprint(), "after".into())
            .unwrap();
        let got = |n: &ThrenodyNode, name: &str| {
            let e = wait(n, |e| matches!(e, NodeEvent::File { .. }));
            assert!(
                matches!(e, NodeEvent::File { name: x, data, .. } if x == name && data.len() == 400_000)
            );
        };
        got(&bob, "to-bob");
        got(&alice, "to-alice");
        wait(&bob, |e| matches!(e, NodeEvent::Message { .. }));
    }

    /// A link whose writes stall (a peer that grants no credit) still
    /// carries what arrives into the session.
    #[test]
    fn a_stalled_write_does_not_stop_reading() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::mpsc::{Receiver, channel};
        struct Stalling {
            to: Mutex<Option<Arc<LinkHandle>>>,
            stall: AtomicBool,
            release: Mutex<Receiver<()>>,
        }
        impl ByteLink for Stalling {
            fn send(&self, data: Vec<u8>) -> bool {
                if self.stall.load(Ordering::SeqCst) {
                    // Until the test ends.
                    let _ = self.release.lock().unwrap().recv();
                    return false;
                }
                // The far end is wired up just after both links are
                // attached: a handshake may start before that.
                let end = std::time::Instant::now() + Duration::from_secs(10);
                let h = loop {
                    if let Some(h) = self.to.lock().unwrap().clone() {
                        break Some(h);
                    }
                    if std::time::Instant::now() > end {
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                };
                h.is_some_and(|h| {
                    h.receive(data);
                    true
                })
            }
            fn disconnect(&self) {}
        }
        let dir = tempfile::tempdir().unwrap();
        let alice =
            ThrenodyNode::open(dir.path().join("a").display().to_string(), None, None).unwrap();
        let bob =
            ThrenodyNode::open(dir.path().join("b").display().to_string(), None, None).unwrap();
        // Without cover traffic Bob's "stuck" text is written at once, so
        // his writer hangs right away, and Alice's lease (a heartbeat of
        // 10 s) outlasts the test: with the 2 s default it ended the
        // session first on a slow machine.
        for n in [&alice, &bob] {
            n.set_cover_traffic(None);
        }
        let (_release_a, ra) = channel();
        let (release_b, rb) = channel();
        let (to_bob, to_alice) = (
            Arc::new(Stalling {
                to: Mutex::new(None),
                stall: AtomicBool::new(false),
                release: Mutex::new(ra),
            }),
            Arc::new(Stalling {
                to: Mutex::new(None),
                stall: AtomicBool::new(false),
                release: Mutex::new(rb),
            }),
        );
        bob.set_discoverable(600);
        let ha = alice
            .attach_link(to_bob.clone(), true, "ble".into(), "b".into(), None)
            .unwrap();
        let hb = bob
            .attach_link(to_alice.clone(), false, "ble".into(), "a".into(), None)
            .unwrap();
        *to_bob.to.lock().unwrap() = Some(hb);
        *to_alice.to.lock().unwrap() = Some(ha);
        wait(&bob, |e| matches!(e, NodeEvent::Connected { .. }));
        wait(&alice, |e| matches!(e, NodeEvent::Connected { .. }));
        bob.accept_contact(alice.device_fingerprint()).unwrap();
        alice.accept_contact(bob.device_fingerprint()).unwrap();
        // Both ways once, so each side has the other's Hello.
        bob.send_text(alice.device_fingerprint(), "hi".into())
            .unwrap();
        wait(
            &alice,
            |e| matches!(e, NodeEvent::Message { text, .. } if text == "hi"),
        );
        // Bob's writes now hang, starting with this one.
        to_alice.stall.store(true, Ordering::SeqCst);
        bob.send_text(alice.device_fingerprint(), "stuck".into())
            .unwrap();
        std::thread::sleep(Duration::from_secs(1));
        alice
            .send_text(bob.device_fingerprint(), "still heard".into())
            .unwrap();
        let m = wait(&bob, |e| matches!(e, NodeEvent::Message { .. }));
        assert!(matches!(m, NodeEvent::Message { text, .. } if text == "still heard"));
        drop(release_b);
    }

    fn in_ms(ms: u64) -> u64 {
        threnody_core::now_ms() + ms
    }

    /// Two nodes with cover traffic off (it would only slow these down),
    /// connected and accepting each other: (alice, bob, alice's fp, bob's fp).
    fn scheduling_pair(
        dir: &tempfile::TempDir,
    ) -> (Arc<ThrenodyNode>, Arc<ThrenodyNode>, String, String) {
        let open = |n: &str| {
            let node =
                ThrenodyNode::open(dir.path().join(n).display().to_string(), None, None).unwrap();
            node.set_cover_traffic(None);
            node.set_call_devices(false);
            node
        };
        let (alice, bob) = (open("a"), open("b"));
        let addr = bob.listen("127.0.0.1:0".into()).unwrap();
        let b_fp = alice.connect(bob.invite_link(addr)).unwrap();
        let a_fp = alice.device_fingerprint();
        wait(&bob, |e| matches!(e, NodeEvent::Connected { .. }));
        bob.accept_contact(a_fp.clone()).unwrap();
        alice.accept_contact(b_fp.clone()).unwrap();
        (alice, bob, a_fp, b_fp)
    }

    /// `scheduling_pair`, mutually approved, in a group Alice owns:
    /// (alice, bob, bob's fp, group).
    fn scheduling_group(
        dir: &tempfile::TempDir,
    ) -> (Arc<ThrenodyNode>, Arc<ThrenodyNode>, String, String) {
        let (alice, bob, a_fp, b_fp) = scheduling_pair(dir);
        alice.set_approval(b_fp.clone(), true).unwrap();
        bob.set_approval(a_fp, true).unwrap();
        let g = {
            let mut all = Pump::new(&[&*alice, &*bob]);
            all.until(1, |e| {
                matches!(e, NodeEvent::ApprovalChanged { mutual: true, .. })
            });
            let g = alice.create_group("later".into()).unwrap();
            alice.invite_to_group(g.clone(), b_fp.clone()).unwrap();
            all.until(1, |e| matches!(e, NodeEvent::GroupJoined { .. }));
            all.settle();
            g
        };
        (alice, bob, b_fp, g)
    }

    #[test]
    fn scheduled_text_and_events_cross_the_ffi() {
        let dir = tempfile::tempdir().unwrap();
        let (alice, bob, a_fp, b_fp) = scheduling_pair(&dir);
        alice.start_scheduled_sending();
        alice.send_text(b_fp.clone(), "the plan".into()).unwrap();
        wait(
            &bob,
            |e| matches!(e, NodeEvent::Message { text, .. } if text == "the plan"),
        );
        let first = alice.history(b_fp.clone(), 10).unwrap()[0].clone();

        let id = alice
            .schedule_text(
                b_fp.clone(),
                "agreed".into(),
                in_ms(1500),
                Some(first.at_ms),
                Some(a_fp.clone()),
            )
            .unwrap();
        let listed = alice.scheduled(b_fp.clone()).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(
            (listed[0].id, listed[0].text.as_str(), listed[0].failed),
            (id, "agreed", None)
        );
        assert_eq!(listed[0].peer.as_deref(), Some(b_fp.as_str()));
        assert_eq!(listed[0].quote.as_ref().map(|q| q.id), Some(first.id));
        assert!(alice.next_scheduled_ms().is_some());
        wait(
            &alice,
            |e| matches!(e, NodeEvent::ScheduledChanged { peer: Some(p), group: None } if *p == b_fp),
        );

        wait(
            &bob,
            |e| matches!(e, NodeEvent::Message { text, .. } if text == "agreed"),
        );
        let got = bob.history(a_fp, 10).unwrap();
        let got = got.last().unwrap();
        assert_eq!(
            got.quote.as_ref().map(|q| q.text.as_str()),
            Some("the plan")
        );
        for _ in 0..50 {
            if alice.next_scheduled_ms().is_none() && alice.all_scheduled().is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(alice.next_scheduled_ms(), None);
        assert!(alice.scheduled(b_fp).unwrap().is_empty());
    }

    #[test]
    fn scheduled_group_text_sends_through_the_event_pump() {
        let dir = tempfile::tempdir().unwrap();
        let (alice, bob, b_fp, g) = scheduling_group(&dir);
        alice.start_scheduled_sending();
        let mention = MentionInfo {
            start: 0,
            len: 4,
            device: b_fp,
            mine: false,
        };
        let id = alice
            .schedule_group_text(
                g.clone(),
                "@Bob look".into(),
                in_ms(1500),
                None,
                None,
                vec![mention],
            )
            .unwrap();
        assert_eq!(alice.group_scheduled(g[..8].into()).unwrap()[0].id, id);
        let mut all = Pump::new(&[&*alice, &*bob]);
        let m = all.until(1, |e| matches!(e, NodeEvent::GroupMessage { .. }));
        assert!(
            matches!(&m, NodeEvent::GroupMessage { text, mentioned: true, .. } if text == "@Bob look"),
            "{m:?}"
        );
        let mine = alice.group_history(g.clone(), 10).unwrap();
        assert_eq!(mine.last().unwrap().id, id);
        assert!(alice.group_scheduled(g).unwrap().is_empty());
    }

    #[test]
    fn run_due_scheduled_sends_what_is_due() {
        let dir = tempfile::tempdir().unwrap();
        let (alice, bob, _, b_fp) = scheduling_pair(&dir);
        // The gate stays closed: only run_due_scheduled sends.
        alice
            .schedule_text(b_fp, "woken".into(), in_ms(300), None, None)
            .unwrap();
        std::thread::sleep(Duration::from_millis(600));
        for _ in 0..5 {
            assert!(!matches!(
                bob.next_event(100),
                Some(NodeEvent::Message { .. })
            ));
        }
        assert_eq!(alice.run_due_scheduled(10_000), 1);
        wait(
            &bob,
            |e| matches!(e, NodeEvent::Message { text, .. } if text == "woken"),
        );
        assert_eq!(alice.run_due_scheduled(10_000), 0);
        assert!(alice.all_scheduled().is_empty());
    }

    #[test]
    fn run_due_scheduled_out_of_time_leaves_the_send_going() {
        let dir = tempfile::tempdir().unwrap();
        let (alice, bob, _, b_fp) = scheduling_pair(&dir);
        let b = alice.resolve(&b_fp).unwrap();
        // Bob gone, his address silent: reaching him outlasts the budget.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = silent.local_addr().unwrap().to_string();
        bob.shutdown();
        for _ in 0..100 {
            if alice.node.sessions().iter().all(|s| s.peer != b) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        alice
            .node
            .update_contacts(|c| c.get_mut(&b).unwrap().last_addr = Some(addr));
        let id = alice
            .schedule_text(b_fp.clone(), "eventually".into(), in_ms(200), None, None)
            .unwrap();
        std::thread::sleep(Duration::from_millis(400));
        alice.run_due_scheduled(500);
        // Still going, not abandoned half-way.
        assert_eq!(alice.scheduled_sending(), 1);
        assert!(alice.all_scheduled()[0].sending);
        assert!(!alice.cancel_scheduled(id));
        for _ in 0..300 {
            if alice.scheduled_sending() == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(alice.scheduled_sending(), 0);
        // Sent (sealed or held for Bob), or failed for the user to retry:
        // either way it ended.
        assert!(alice.all_scheduled().iter().all(|s| !s.sending));
        drop(silent);
    }

    #[test]
    fn run_due_scheduled_sends_group_items_without_the_pump() {
        let dir = tempfile::tempdir().unwrap();
        let (alice, bob, _, g) = scheduling_group(&dir);
        let id = alice
            .schedule_group_text(
                g.clone(),
                "woken too".into(),
                in_ms(300),
                None,
                None,
                vec![],
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(600));
        // Alice's events are never pumped.
        assert_eq!(alice.run_due_scheduled(10_000), 1);
        wait(
            &bob,
            |e| matches!(e, NodeEvent::GroupMessage { text, .. } if text == "woken too"),
        );
        let mine = alice.group_history(g.clone(), 10).unwrap();
        assert_eq!(mine.last().unwrap().id, id);
        assert!(alice.group_scheduled(g).unwrap().is_empty());
    }

    #[test]
    fn leaving_a_group_drops_its_scheduled_messages() {
        let dir = tempfile::tempdir().unwrap();
        let (alice, bob, _, g) = scheduling_group(&dir);
        bob.start_scheduled_sending();
        bob.schedule_group_text(g.clone(), "bye".into(), in_ms(1000), None, None, vec![])
            .unwrap();
        assert_eq!(bob.group_scheduled(g.clone()).unwrap().len(), 1);
        bob.leave_group(g.clone()).unwrap();
        assert!(bob.group_scheduled(g.clone()).unwrap().is_empty());
        assert!(bob.all_scheduled().is_empty());
        let mut all = Pump::new(&[&*alice, &*bob]);
        for _ in 0..3 {
            all.settle();
        }
        assert!(
            alice
                .group_history(g, 10)
                .unwrap_or_default()
                .iter()
                .all(|e| e.text != "bye")
        );
    }

    #[test]
    fn removed_from_a_group_fails_at_fire_time() {
        let dir = tempfile::tempdir().unwrap();
        let (alice, bob, b_fp, g) = scheduling_group(&dir);
        bob.start_scheduled_sending();
        let id = bob
            .schedule_group_text(
                g.clone(),
                "still here?".into(),
                in_ms(2000),
                None,
                None,
                vec![],
            )
            .unwrap();
        alice.remove_from_group(g.clone(), b_fp).unwrap();
        let mut all = Pump::new(&[&*alice, &*bob]);
        all.until(1, |e| matches!(e, NodeEvent::GroupLeft { .. }));
        let f = all.until(1, |e| matches!(e, NodeEvent::ScheduledFailed { .. }));
        assert_eq!(
            f,
            NodeEvent::ScheduledFailed {
                peer: None,
                group: Some(g.clone()),
                id,
                reason: ScheduleFailure::Group,
            }
        );
        let listed = bob.group_scheduled(g).unwrap();
        assert_eq!(listed[0].failed, Some(ScheduleFailure::Group));
    }

    /// A test transport: the card in-process, optionally going away
    /// before the command numbered `drop_at` (or answering `fixed`).
    struct Wire {
        card: Arc<NfcCard>,
        sent: Mutex<usize>,
        drop_at: Option<usize>,
        fixed: Option<Vec<u8>>,
    }

    impl NfcTransport for Wire {
        fn transceive(&self, apdu: Vec<u8>) -> Option<Vec<u8>> {
            let mut sent = self.sent.lock().unwrap();
            if self.drop_at.is_some_and(|n| *sent >= n) {
                return None;
            }
            *sent += 1;
            Some(match &self.fixed {
                Some(r) => r.clone(),
                None => self.card.process(apdu),
            })
        }
    }

    fn wire(card: &Arc<NfcCard>, drop_at: Option<usize>, fixed: Option<Vec<u8>>) -> Arc<Wire> {
        Arc::new(Wire {
            card: card.clone(),
            sent: Mutex::new(0),
            drop_at,
            fixed,
        })
    }

    #[test]
    fn nfc_tap_adds_both_sides() {
        let dir = tempfile::tempdir().unwrap();
        let alice =
            ThrenodyNode::open(dir.path().join("a").display().to_string(), None, None).unwrap();
        let bob =
            ThrenodyNode::open(dir.path().join("b").display().to_string(), None, None).unwrap();
        let addr = bob.listen("127.0.0.1:0".into()).unwrap();
        // Bob shows his invite; alice taps.
        let card = NfcCard::new(bob.invite_link(addr)).unwrap();
        let NfcOutcome::Tapped { peer_link, mutual } =
            alice.nfc_reader().run(wire(&card, None, None))
        else {
            panic!("the tap failed")
        };
        assert!(mutual);
        let a_fp = card.peer_fingerprint().unwrap();
        assert_eq!(a_fp, alice.device_fingerprint());
        assert_eq!(
            bob.expect_contact(a_fp.clone(), Some("Alice".into()))
                .unwrap(),
            a_fp
        );
        alice.expect_contact(peer_link.clone(), None).unwrap();
        let b_fp = alice.connect(peer_link).unwrap();
        assert_eq!(b_fp, bob.device_fingerprint());
        alice.send_text(b_fp.clone(), "hello".into()).unwrap();
        wait(&bob, |e| matches!(e, NodeEvent::Message { .. }));
        let a = bob
            .contacts()
            .into_iter()
            .find(|c| c.fingerprint == a_fp)
            .unwrap();
        assert!(a.accepted && !a.verified && !a.mutually_approved);
        assert_eq!(a.name.as_deref(), Some("Alice"));
        let b = alice
            .contacts()
            .into_iter()
            .find(|c| c.fingerprint == b_fp)
            .unwrap();
        assert!(b.accepted && !b.verified);
    }

    #[test]
    fn nfc_half_tap_is_one_way() {
        let dir = tempfile::tempdir().unwrap();
        let alice =
            ThrenodyNode::open(dir.path().join("a").display().to_string(), None, None).unwrap();
        let card =
            NfcCard::new("threnody://0000000000000000000000000000000Z@192.0.2.1:7450".into())
                .unwrap();
        // 14 commands: everything but the GIVE.
        let outcome = alice.nfc_reader().run(wire(&card, Some(14), None));
        assert!(matches!(outcome, NfcOutcome::Tapped { mutual: false, .. }));
        assert_eq!(card.peer_fingerprint(), None);
    }

    #[test]
    fn nfc_failures_are_typed() {
        let dir = tempfile::tempdir().unwrap();
        let alice =
            ThrenodyNode::open(dir.path().join("a").display().to_string(), None, None).unwrap();
        let card =
            NfcCard::new("threnody://0000000000000000000000000000000Z@192.0.2.1:7450".into())
                .unwrap();
        assert_eq!(
            alice
                .nfc_reader()
                .run(wire(&card, None, Some(vec![0x6A, 0x82]))),
            NfcOutcome::Failed {
                why: NfcFailure::NotAnInvite
            }
        );
        assert_eq!(
            alice.nfc_reader().run(wire(&card, Some(0), None)),
            NfcOutcome::Failed {
                why: NfcFailure::Moved
            }
        );
        // Step by step, as iOS drives it.
        let reader = alice.nfc_reader();
        let mut apdu = reader.start();
        let link = loop {
            match reader.step(card.process(apdu)) {
                NfcStep::Send { apdu: next } => apdu = next,
                NfcStep::Done { peer_link } => break peer_link,
                NfcStep::Failed { why } => panic!("{why:?}"),
            }
        };
        assert!(link.starts_with("threnody://0000000000000000000000000000000Z@"));
        assert_eq!(reader.lost(), Some(link));
    }

    #[test]
    fn nfc_bad_input_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let alice =
            ThrenodyNode::open(dir.path().join("a").display().to_string(), None, None).unwrap();
        assert!(NfcCard::new("https://x".into()).is_err());
        assert!(alice.expect_contact("nonsense".into(), None).is_err());
        assert!(
            alice
                .expect_contact(alice.device_fingerprint(), None)
                .is_err()
        );
    }

    /// The AID is written out in the platforms' manifests: they must match
    /// `threnody_core::tap::AID`.
    #[test]
    fn nfc_aid_matches_platform_manifests() {
        let hex: String = threnody_core::tap::AID
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        for (file, text) in [
            (
                "nfc_invite.xml",
                include_str!("../../../apps/android/app/src/main/res/xml/nfc_invite.xml"),
            ),
            (
                "Nfc.kt",
                include_str!("../../../apps/android/app/src/main/java/org/threnody/app/Nfc.kt"),
            ),
            ("project.yml", include_str!("../../../apps/ios/project.yml")),
        ] {
            assert!(text.contains(&hex), "{file} doesn't name AID {hex}");
        }
    }

    #[test]
    fn pending_credentials_are_listed_per_contact() {
        let dir = tempfile::tempdir().unwrap();
        let open = |n: &str| {
            ThrenodyNode::open(dir.path().join(n).display().to_string(), None, None).unwrap()
        };
        let (a, b, c) = (open("a"), open("b"), open("c"));
        let addr = b.listen("127.0.0.1:0".into()).unwrap();
        let b_fp = a.connect(b.invite_link(addr.clone())).unwrap();
        c.connect(b.invite_link(addr)).unwrap();
        let (a_fp, c_fp) = (a.device_fingerprint(), c.device_fingerprint());
        for _ in 0..2 {
            wait(&b, |e| matches!(e, NodeEvent::Connected { .. }));
        }
        b.accept_contact(a_fp.clone()).unwrap();
        b.accept_contact(c_fp.clone()).unwrap();
        // Features are exchanged in the first messages.
        let attrs = vec![ProfileAttr {
            key: "name".into(),
            value: "Ada".into(),
        }];
        let mut offered = None;
        for _ in 0..200 {
            if let Ok(id) =
                a.offer_credential(b_fp.clone(), "club/member".into(), attrs.clone(), 30)
            {
                offered = Some(id);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(offered.is_some(), "credentials never supported");
        a.ask_credential(b_fp.clone(), "club/member".into(), vec!["name".into()])
            .unwrap();
        let (mut got_offer, mut got_ask) = (false, false);
        for _ in 0..300 {
            match b.next_event(100) {
                Some(NodeEvent::CredentialOffered { .. }) => got_offer = true,
                Some(NodeEvent::CredentialAsked { .. }) => got_ask = true,
                _ => {}
            }
            if got_offer && got_ask {
                break;
            }
        }
        assert!(got_offer && got_ask);

        let p = b.pending_credentials(a_fp.clone()).unwrap();
        assert_eq!((p.offers.len(), p.asks.len()), (1, 1));
        assert_eq!(p.offers[0].peer, a_fp);
        assert_eq!(p.asks[0].peer, a_fp);
        let none = b.pending_credentials(c_fp).unwrap();
        assert!(none.offers.is_empty() && none.asks.is_empty());

        b.decline_credential(p.offers[0].id).unwrap();
        b.decline_credential(p.asks[0].id).unwrap();
        let p = b.pending_credentials(a_fp).unwrap();
        assert!(p.offers.is_empty() && p.asks.is_empty());
        assert!(b.pending_credentials("UNKNOWN".into()).is_err());
    }

    #[test]
    fn relay_addrs_parse_lists() {
        assert_eq!(
            relay_addrs("a.example:7450, b.example:1  [::1]:9".into()).unwrap(),
            vec!["a.example:7450", "b.example:1", "[::1]:9"]
        );
        for bad in [
            "a.example",
            "a.example:0",
            "a.example:70000",
            ":7450",
            "::1:7450",
            "[]:1",
            "",
            " , ",
        ] {
            assert!(relay_addrs(bad.into()).is_err(), "{bad:?}");
        }
        let nine: Vec<String> = (0..9).map(|i| format!("r{i}.example:7450")).collect();
        assert!(relay_addrs(nine.join(",")).is_err());
    }

    #[test]
    fn directories_are_served_and_stopped_through_the_ffi() {
        let dir = tempfile::tempdir().unwrap();
        let open = |n: &str| {
            ThrenodyNode::open(dir.path().join(n).display().to_string(), None, None).unwrap()
        };
        let (me, other) = (open("me"), open("other"));
        let link = me.serve_directory("127.0.0.1:7450".into(), true).unwrap();
        assert!(link.starts_with("threnody-dir://"), "{link}");
        assert!(me.serving_directory());
        assert!(me.directory_relays().is_empty());
        assert!(
            !me.set_relay_listed(other.device_fingerprint(), true)
                .unwrap()
        );
        assert!(me.set_relay_listed("garbage".into(), true).is_err());
        assert!(me.serve_directory("no address".into(), true).is_err());
        assert!(me.stop_serving_directory());
        assert!(!me.serving_directory());

        let rec = me
            .create_persona("market".into(), None, Some("pw".into()))
            .unwrap();
        let p = ThrenodyNode::open(rec.home, Some("pw".into()), None).unwrap();
        assert!(p.serve_directory("127.0.0.1:7451".into(), true).is_err());
    }

    #[test]
    fn seek_reaches_every_device_of_the_account() {
        let dir = tempfile::tempdir().unwrap();
        let a = ThrenodyNode::open(dir.path().join("a").display().to_string(), None, None).unwrap();
        let b = ThrenodyNode::open(dir.path().join("b").display().to_string(), None, None).unwrap();
        let addr = b.listen("127.0.0.1:0".into()).unwrap();
        let b_fp = a.connect(b.invite_link(addr)).unwrap();
        a.seek(b_fp.clone()).unwrap();
        assert!(a.seek("UNKNOWN".into()).is_err());
        let p = a.resolve(&b_fp).unwrap();
        assert_eq!(a.account_devices(&p), vec![p]);
    }

    /// The files apps keep, through the bindings: a group's and a
    /// contact's both, and a deleted group entry's no longer.
    #[test]
    fn file_locations_through_the_bindings_include_groups() {
        let dir = tempfile::tempdir().unwrap();
        let open = |n: &str| {
            let node =
                ThrenodyNode::open(dir.path().join(n).display().to_string(), None, None).unwrap();
            node.set_cover_traffic(None);
            node
        };
        let (alice, bob) = (open("a"), open("b"));
        let addr = alice.listen("127.0.0.1:0".into()).unwrap();
        let a_fp = alice.device_fingerprint();
        bob.connect(alice.invite_link(addr)).unwrap();
        let b_fp = bob.device_fingerprint();
        let mut all = Pump::new(&[&*alice, &*bob]);
        all.until(
            0,
            |e| matches!(e, NodeEvent::Connected { peer, .. } if *peer == b_fp),
        );
        alice.set_approval(b_fp.clone(), true).unwrap();
        bob.set_approval(a_fp.clone(), true).unwrap();
        all.until(1, |e| {
            matches!(e, NodeEvent::ApprovalChanged { mutual: true, .. })
        });
        let g = alice.create_group("files".into()).unwrap();
        alice.invite_to_group(g.clone(), b_fp.clone()).unwrap();
        all.until(1, |e| matches!(e, NodeEvent::GroupJoined { .. }));

        alice
            .send_group_file(
                g.clone(),
                "a.txt".into(),
                b"x".to_vec(),
                Some("media/g-a.txt".into()),
                FileOptions::default(),
            )
            .unwrap();
        alice
            .send_file(
                b_fp.clone(),
                "b.txt".into(),
                b"y".to_vec(),
                Some("media/p-b.txt".into()),
                FileOptions::default(),
            )
            .unwrap();
        let kept = alice.file_locations().unwrap();
        assert!(kept.contains(&"media/g-a.txt".to_string()), "{kept:?}");
        assert!(kept.contains(&"media/p-b.txt".to_string()), "{kept:?}");

        let sent = alice
            .group_history(g.clone(), 10)
            .unwrap()
            .into_iter()
            .find(|e| e.file.is_some())
            .unwrap();
        alice
            .delete_group_entry(g, sent.at_ms, sent.device)
            .unwrap();
        assert_eq!(alice.file_locations().unwrap(), ["media/p-b.txt"]);
    }

    /// Files in a directory, for transfers too large for one message.
    struct TempLarge {
        dir: std::path::PathBuf,
        free: Arc<std::sync::atomic::AtomicU64>,
    }

    impl LargeFileStore for TempLarge {
        fn size(&self, location: String) -> Option<u64> {
            std::fs::metadata(location).ok().map(|m| m.len())
        }

        fn read_at(&self, location: String, offset: u64, len: u32) -> Option<Vec<u8>> {
            use std::io::{Read, Seek, SeekFrom};
            let mut f = std::fs::File::open(location).ok()?;
            f.seek(SeekFrom::Start(offset)).ok()?;
            let mut out = Vec::new();
            f.take(u64::from(len)).read_to_end(&mut out).ok()?;
            Some(out)
        }

        fn reserve(&self, name: String, _clip: bool) -> Option<ReservedFile> {
            let p = self
                .dir
                .join(format!("kept-{}-{name}", threnody_net::history::local_id()));
            std::fs::write(&p, b"").ok()?;
            let path = p.display().to_string();
            Some(ReservedFile {
                path: path.clone(),
                location: path,
            })
        }

        fn free_space(&self) -> Option<u64> {
            Some(self.free.load(std::sync::atomic::Ordering::Relaxed))
        }
    }

    #[test]
    fn large_files_are_offered_and_pulled_in_pieces() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let open = |n: &str| {
            ThrenodyNode::open(dir.path().join(n).display().to_string(), None, None).unwrap()
        };
        let (alice, bob) = (open("a"), open("b"));
        alice.set_call_devices(false);
        bob.set_call_devices(false);
        let free = Arc::new(AtomicU64::new(u64::MAX / 2));
        for (n, name) in [(&alice, "a"), (&bob, "b")] {
            n.set_large_file_store(Arc::new(TempLarge {
                dir: dir.path().join(name),
                free: free.clone(),
            }));
            // Offered past one piece, so the test needn't move 8 MiB.
            n.node.set_large_threshold(tx::PIECE as u64);
        }
        let addr = bob.listen("127.0.0.1:0".into()).unwrap();
        let bob_fp = alice.connect(bob.invite_link(addr)).unwrap();
        let alice_fp = alice.device_fingerprint();
        wait(&bob, |e| matches!(e, NodeEvent::Connected { .. }));
        bob.accept_contact(alice_fp.clone()).unwrap();

        // A file that fits a message still goes inline.
        let small = dir.path().join("small.txt");
        std::fs::write(&small, b"short").unwrap();
        alice
            .send_file_at(
                bob_fp.clone(),
                "small.txt".into(),
                small.display().to_string(),
                file_options(),
            )
            .unwrap();
        wait(
            &bob,
            |e| matches!(e, NodeEvent::File { name, .. } if name == "small.txt"),
        );

        // A large one is offered, and waits for a tap.
        let data: Vec<u8> = (0..3 * tx::PIECE + 1234)
            .map(|i| (i * 31 % 251) as u8)
            .collect();
        let big = dir.path().join("data.bin");
        std::fs::write(&big, &data).unwrap();
        alice
            .send_file_at(
                bob_fp.clone(),
                "data.bin".into(),
                big.display().to_string(),
                FileOptions {
                    caption: "the data".into(),
                    ..file_options()
                },
            )
            .unwrap();
        let e = wait(&bob, |e| matches!(e, NodeEvent::FileOffered { .. }));
        let NodeEvent::FileOffered {
            name,
            size,
            id,
            caption,
            ..
        } = e
        else {
            unreachable!()
        };
        assert_eq!(
            (name.as_str(), size, caption.as_str()),
            ("data.bin", data.len() as u64, "the data")
        );
        assert_eq!(
            bob.transfer_state(alice_fp.clone(), id),
            Some(TransferState::Idle)
        );
        let entry = bob.history(alice_fp.clone(), 1).unwrap().pop().unwrap();
        assert!(entry.file.as_ref().is_some_and(|f| f.location.is_none()));

        // Too little room: it doesn't start.
        free.store(1000, Ordering::Relaxed);
        bob.download_file(alice_fp.clone(), id).unwrap();
        assert_eq!(
            bob.transfer_state(alice_fp.clone(), id),
            Some(TransferState::NoSpace)
        );
        free.store(u64::MAX / 2, Ordering::Relaxed);

        bob.download_file(alice_fp.clone(), id).unwrap();
        wait(
            &bob,
            |e| matches!(e, NodeEvent::TransferChanged { id: i, state: TransferState::Done, .. } if *i == id),
        );
        assert_eq!(bob.transfer_state(alice_fp.clone(), id), None);
        let entry = bob.history(alice_fp.clone(), 1).unwrap().pop().unwrap();
        let loc = entry.file.unwrap().location.expect("kept");
        assert!(is_sealed_media(loc.clone()), "kept sealed");
        assert_eq!(bob.open_media(loc).unwrap(), data);
        // No piece outlives the transfer.
        let partial = dir.path().join("b").join("transfers");
        let left: Vec<_> = std::fs::read_dir(&partial)
            .map(|d| d.flatten().collect())
            .unwrap_or_default();
        assert!(left.is_empty(), "{left:?}");
        // The sender hears `Have` and stops serving.
        let end = std::time::Instant::now() + Duration::from_secs(10);
        while alice.node.files_served() != 0 {
            assert!(std::time::Instant::now() < end, "sender still serving");
            std::thread::sleep(Duration::from_millis(50));
        }

        // A photo from a contact comes by itself.
        let pic = dir.path().join("pic.png");
        std::fs::write(&pic, &data[..2 * tx::PIECE]).unwrap();
        alice
            .send_file_at(
                bob_fp.clone(),
                "pic.png".into(),
                pic.display().to_string(),
                file_options(),
            )
            .unwrap();
        wait(&bob, |e| {
            matches!(
                e,
                NodeEvent::TransferChanged {
                    state: TransferState::Done,
                    ..
                }
            )
        });
        let entry = bob.history(alice_fp.clone(), 1).unwrap().pop().unwrap();
        let loc = entry.file.unwrap().location.expect("kept");
        assert_eq!(bob.open_media(loc).unwrap(), &data[..2 * tx::PIECE]);

        // A file changed since it was offered isn't served as something
        // else: the download says it's unavailable.
        let doc = dir.path().join("doc.bin");
        std::fs::write(&doc, &data).unwrap();
        alice
            .send_file_at(
                bob_fp.clone(),
                "doc.bin".into(),
                doc.display().to_string(),
                file_options(),
            )
            .unwrap();
        let e = wait(&bob, |e| matches!(e, NodeEvent::FileOffered { .. }));
        let NodeEvent::FileOffered { id, .. } = e else {
            unreachable!()
        };
        let mut changed = data.clone();
        changed[tx::PIECE + 5] ^= 1;
        std::fs::write(&doc, &changed).unwrap();
        bob.download_file(alice_fp.clone(), id).unwrap();
        wait(
            &bob,
            |e| matches!(e, NodeEvent::TransferChanged { id: i, state: TransferState::Unavailable, .. } if *i == id),
        );

        // A video longer than memory would hold loses where it was taken
        // as it is read, piece by piece.
        let bx = |ty: &[u8], body: &[u8]| {
            let mut b = u32::try_from(8 + body.len())
                .unwrap()
                .to_be_bytes()
                .to_vec();
            b.extend_from_slice(ty);
            b.extend_from_slice(body);
            b
        };
        let mut video = bx(b"ftyp", b"isom\0\0\0\0isom");
        let mut mvhd = vec![0; 4];
        mvhd.extend([0xC1; 8]);
        mvhd.extend([0x55; 88]);
        let mut moov = bx(b"mvhd", &mvhd);
        moov.extend(bx(b"udta", &bx(b"\xa9xyz", b"+51.5074-000.1278/")));
        video.extend(bx(b"moov", &moov));
        video.extend(bx(b"mdat", &data[..2 * tx::PIECE + 77]));
        video.extend(bx(b"meta", b"\0\0\0\0Pixel 9 at +51.5074"));
        let threnody_core::media::Stripped::Image(stripped) =
            threnody_core::media::strip(video.clone()).unwrap()
        else {
            unreachable!()
        };
        assert_ne!(stripped, video);
        let clip = dir.path().join("VID_20261120_101500.mp4");
        std::fs::write(&clip, &video).unwrap();
        alice
            .send_file_at(
                bob_fp.clone(),
                "VID_20261120_101500.mp4".into(),
                clip.display().to_string(),
                file_options(),
            )
            .unwrap();
        let e = wait(&bob, |e| matches!(e, NodeEvent::FileOffered { .. }));
        let NodeEvent::FileOffered { id, name, size, .. } = e else {
            unreachable!()
        };
        assert_eq!((name.as_str(), size), ("video.mp4", video.len() as u64));
        bob.download_file(alice_fp.clone(), id).unwrap();
        wait(
            &bob,
            |e| matches!(e, NodeEvent::TransferChanged { id: i, state: TransferState::Done, .. } if *i == id),
        );
        let entry = bob.history(alice_fp.clone(), 1).unwrap().pop().unwrap();
        let got = bob
            .open_media(entry.file.unwrap().location.unwrap())
            .unwrap();
        assert_eq!(got, stripped);

        // A photo whose metadata can't be removed isn't offered as it is.
        let heic = dir.path().join("IMG_1.HEIC");
        let mut h = b"\0\0\0\x18ftypheic\0\0\0\0mif1heic".to_vec();
        h.extend(&data[..2 * tx::PIECE]);
        std::fs::write(&heic, &h).unwrap();
        assert!(
            alice
                .send_file_at(
                    bob_fp.clone(),
                    "IMG_1.HEIC".into(),
                    heic.display().to_string(),
                    file_options(),
                )
                .is_err()
        );
    }
}
