//! Threnody protocol core.
//!
//! Sans-IO implementation of the Threnody specification v0.1.0: identities,
//! the hybrid post-quantum handshake, the hybrid double ratchet, the CBOR
//! wire format and local persistence. Transports live in `threnody-net`.

pub mod account;
pub mod applock;
pub mod backup;
pub mod call;
pub mod card;
pub mod cbor;
pub mod channel;
pub mod credential;
pub mod crypto;
pub mod devsync;
pub mod directory;
pub mod discovery;
pub mod error;
pub mod folders;
pub mod grant;
pub mod handle;
pub mod handshake;
pub mod history;
pub mod identity;
pub mod invite;
pub mod lists;
pub mod media;
pub mod media_seal;
pub mod message;
pub mod notice;
pub mod onion;
pub mod persona;
pub mod prekey;
pub mod preview;
pub mod push;
pub mod ratchet;
pub mod receipt;
pub mod rendezvous;
#[cfg(test)]
mod robustness;
pub mod sealed;
pub mod store;
pub mod tap;
pub mod theme;
pub mod transfer;
pub mod tunnel;
#[cfg(test)]
mod vectors;
pub mod wipe;
pub mod wire;

pub use channel::SecureChannel;
pub use crypto::random_bytes_vec;
pub use error::{Error, Result};
pub use identity::{Fingerprint, Identity, PublicIdentity, safety_number};
pub use message::AppMessage;
pub use preview::{
    LinkPreview, TextLink, UrlPreview, fetch_link_preview, fetch_preview, find_links,
};

/// Milliseconds since the Unix epoch, saturating at zero for clocks set
/// before 1970.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}
