//! Transports and the session driver for Threnody.
//!
//! Every transport carries only handshake frames and ratchet ciphertext
//! (spec §7.1: cleartext is forbidden on any transport). TCP over IP is the
//! first backend; the [`node::Node`] session driver is generic over any
//! reliable byte stream, so Bluetooth sockets and Wi-Fi Direct links slot in.

pub mod account;
mod anon;
mod budget;
pub mod call;
pub mod cred;
pub mod delivery;
pub mod direct;
pub mod discovery;
pub mod error;
mod filesync;
pub mod folders;
pub mod frame;
mod gate;
pub mod grant;
pub mod groupcall;
mod handle;
pub mod handshake;
pub mod history;
pub mod identity;
pub mod lists;
pub mod mailbox;
mod meeting;
pub mod node;
pub mod onion;
mod pace;
pub(crate) mod portmap;
pub mod push;
mod quic;
pub mod reach;
pub mod receipts;
mod recover;
pub mod relay;
pub mod schedule;
pub mod sync;
mod themes;
pub mod transfer;
mod tunnels;
pub mod volunteer;
#[cfg(feature = "boringtun")]
pub mod wg_userspace;

pub use call::{CallInfo, CallStats, Phase as CallPhase};
pub use cred::{CredentialAsk, CredentialInfo, CredentialOffer};
pub use delivery::Tag;
pub use direct::DirectOffer;
pub use discovery::DiscoveryConfig;
pub use error::{NetError, Result};
pub use filesync::{FetchProgress, FetchState, FileStore};
pub use groupcall::GroupCallInfo;
pub use handle::{EXPECT_FOR, INVITE_KEY_STATE};
pub use node::{AcceptPolicy, Event, FallbackPath, MAX_REQUESTS, Node, NodeConfig, SessionInfo};
pub use push::WakeReport;
pub use transfer::{LargeFileStore, SendOptions, TransferState};
pub use volunteer::{DirectoryInfo, ListedRelay, TestPay};
#[cfg(feature = "boringtun")]
pub use wg_userspace::{TunIo, WgDevice};
