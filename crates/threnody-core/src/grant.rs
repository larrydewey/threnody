//! Mailbox hints (`docs/appendix-h-offline.md`, *Mailbox hints*): "leave
//! messages for me at this mailbox", for contacts the mailbox has never met.
//!
//! ```text
//! MailboxHint = { 0: mailbox identity (32), 1: [ meeting point ], 2: grant key (32),
//!                 3: epoch uint, 4: expires_ms uint }
//! ```
//!
//! A mailbox M hands one of its mutually approved contacts L a *grant
//! key*, random and for L alone, inside their session. A deposit or ring
//! for L tagged with it is taken over any circuit, as one tagged with M's
//! deposit key is, but only for L: the key says that someone L chose sent
//! it, not who. L passes the key on to contacts it chooses, with where to
//! reach M: its meeting points at volunteer relays, never M's address. M
//! sends L the hint ready-made; L checks that it names M, and passes it on.

use const_cbor::Decoder;

use crate::cbor::{self, finish, fixed_bytes, read_map, required};
use crate::error::{Error, Result};
use crate::rendezvous::{MeetingPoint, decode_meetings, encode_meetings};

/// How long a hint is good for at most: the longest a mailbox holds
/// anything. A contact forgets one that says it lasts longer.
pub const MAX_HINT_MS: u64 = 14 * 24 * 60 * 60 * 1000;

/// Where a contact may leave messages for us, and the key that lets it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxHint {
    /// The mailbox's identity key: the circuit's last hop is checked
    /// against it, as any onion hop is.
    pub mailbox: [u8; 32],
    /// The mailbox's meeting points (at least one, at most
    /// [`crate::rendezvous::MAX_MEETINGS`]).
    pub meetings: Vec<MeetingPoint>,
    /// The grant key: tags deposits and rings for the recipient alone.
    pub key: [u8; 32],
    /// Counts the mailbox's replacements of the key: a newer hint replaces
    /// an older one.
    pub epoch: u32,
    /// When the contact forgets it.
    pub expires_ms: u64,
}

impl MailboxHint {
    pub fn encode(&self) -> Result<Vec<u8>> {
        cbor::to_vec(256, |e| {
            e.map_len(5)?;
            e.u8(0)?.bytes(&self.mailbox)?;
            e.u8(1)?;
            encode_meetings(e, &self.meetings)?;
            e.u8(2)?.bytes(&self.key)?;
            e.u8(3)?.u32(self.epoch)?;
            e.u8(4)?.u64(self.expires_ms)?;
            Ok(())
        })
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut dec = Decoder::new(b);
        let (mut mailbox, mut meetings, mut key, mut epoch, mut expires) =
            (None, None, None, None, None);
        read_map(&mut dec, |k, d| {
            match k {
                0 => mailbox = Some(fixed_bytes::<32>(d)?),
                1 => meetings = Some(decode_meetings(d)?),
                2 => key = Some(fixed_bytes::<32>(d)?),
                3 => epoch = Some(d.u32()?),
                4 => expires = Some(d.u64()?),
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&dec)?;
        let meetings = required(meetings, "meeting points")?;
        if meetings.is_empty() {
            return Err(Error::Malformed("a mailbox hint needs a meeting point"));
        }
        Ok(Self {
            mailbox: required(mailbox, "mailbox")?,
            meetings,
            key: required(key, "grant key")?,
            epoch: required(epoch, "grant epoch")?,
            expires_ms: required(expires, "hint expiry")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Fingerprint;

    pub(crate) fn hint() -> MailboxHint {
        MailboxHint {
            mailbox: [3; 32],
            meetings: vec![MeetingPoint {
                relay: Fingerprint([5; 20]),
                addr: "[2001:db8::1]:7450".parse().unwrap(),
                cookie: [6; 16],
            }],
            key: [7; 32],
            epoch: 2,
            expires_ms: 1_000,
        }
    }

    #[test]
    fn hints_round_trip() {
        let h = hint();
        assert_eq!(MailboxHint::decode(&h.encode().unwrap()).unwrap(), h);
    }

    #[test]
    fn a_hint_without_a_meeting_point_is_refused() {
        let mut h = hint();
        h.meetings.clear();
        assert!(MailboxHint::decode(&h.encode().unwrap()).is_err());
    }
}
