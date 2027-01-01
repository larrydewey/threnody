//! Waking a sleeping app with UnifiedPush (Appendix R).

use std::time::Duration;

use threnody_core::push::{PushTarget, WebPushKeys};
use threnody_net::grant::HintAudience;
use threnody_net::push::DEFAULT_DUMMIES_PER_DAY;

use crate::{Result, ThrenodyNode, fail, fp};

/// Where contacts wake this device: a UnifiedPush endpoint, with the Web
/// Push keys (RFC 8291) the distributor gave, decoded from base64url.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PushEndpoint {
    pub url: String,
    /// P-256 public key, uncompressed (65 bytes).
    pub public_key: Option<Vec<u8>>,
    /// Authentication secret (16 bytes).
    pub auth: Option<Vec<u8>>,
}

/// Who is told where to leave messages for this device
/// (`set_mailbox_hints`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum MailboxHintAudience {
    /// Nobody (the default).
    Nobody,
    /// These contacts (names or fingerprints).
    Chosen { contacts: Vec<String> },
    /// Every mutually approved contact.
    Everyone,
}

/// The mailbox-hint settings, and whether hints are going out.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MailboxHintSettings {
    /// The mailbox contacts are told to leave messages at (fingerprint).
    pub mailbox: Option<String>,
    pub audience: MailboxHintAudience,
    /// The mailbox gave this device a grant with a meeting point, so the
    /// chosen contacts get hints. False while it has none to offer (it
    /// keeps a meeting point only with volunteer relays to keep it at).
    pub ready: bool,
}

/// What a holder of this device's endpoint (a chosen mailbox, or a
/// contact) answered about it (Appendix R, *The holder's answer*).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PushAnswerEntry {
    /// The holder (fingerprint).
    pub peer: String,
    /// It took the endpoint, so it can wake this device; false: it
    /// refused it, so it can't.
    pub taken: bool,
}

/// What a wake-up sync found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct WakeReport {
    /// Mutually approved contacts.
    pub contacts: u32,
    /// Of them, connected when the sync ended.
    pub connected: u32,
}

#[uniffi::export]
impl ThrenodyNode {
    /// Lets mutually approved contacts wake this device at `endpoint` when
    /// they hold a message for it; `None` withdraws it. Off unless set: a
    /// push server then sees when this device is woken, and the addresses
    /// of the contacts that wake it (Appendix R). Refused for anonymous
    /// identities.
    pub fn set_push_endpoint(&self, endpoint: Option<PushEndpoint>) -> Result<()> {
        let target = match endpoint {
            None => None,
            Some(e) => {
                let keys = match (e.public_key, e.auth) {
                    (Some(p), Some(a)) => Some(WebPushKeys {
                        p256dh: p
                            .try_into()
                            .map_err(|_| fail("push public key must be 65 bytes"))?,
                        auth: a
                            .try_into()
                            .map_err(|_| fail("push auth secret must be 16 bytes"))?,
                    }),
                    (None, None) => None,
                    _ => return Err(fail("push keys come in pairs")),
                };
                Some(PushTarget {
                    url: e.url,
                    keys,
                    dummies_per_day: DEFAULT_DUMMIES_PER_DAY,
                    expires_ms: 0,
                    ring: false,
                })
            }
        };
        let _guard = self.rt.enter();
        self.node.set_push_target(target).map_err(fail)
    }

    /// Gives the endpoint only to these mailboxes (contact names or
    /// fingerprints): a household's mailbox at home, say, whose operator
    /// allows the household's push server although it isn't public.
    /// `None` gives it to every mutually approved contact again (the
    /// default), which is refused while the endpoint isn't `https://` to a
    /// public host. Contacts left out can't wake this device; what they
    /// hold waits until it next connects. Set this before an endpoint on a
    /// private push server, which must come with its Web Push keys (a
    /// household's push server refuses unencrypted wake-ups).
    pub fn set_push_mailboxes(&self, mailboxes: Option<Vec<String>>) -> Result<()> {
        let _guard = self.rt.enter();
        let only = mailboxes
            .map(|m| {
                m.iter()
                    .map(|p| self.resolve(p))
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?;
        self.node.set_push_recipients(only).map_err(fail)
    }

    /// The mailboxes the endpoint goes to (fingerprints), or `None` for
    /// every mutually approved contact.
    pub fn push_mailboxes(&self) -> Option<Vec<String>> {
        self.node
            .push_recipients()
            .map(|m| m.iter().map(fp).collect())
    }

    /// Lets whoever holds the endpoint (every contact, or the chosen
    /// mailboxes) wake this device at once for a call: a ring, with no
    /// random delay and no minute's gap after the last wake-up, inside the
    /// same 20 wake-ups an hour. Off by default. What it reveals: the push
    /// server can tell over time which wake-ups are for calls (they aren't
    /// blurred, and a call follows), and the mailbox that rings learns that
    /// someone is calling, and when (who, for a household member who asks
    /// over their own connection to it). Contacts connected now hear at
    /// once.
    pub fn set_push_ring(&self, on: bool) {
        let _guard = self.rt.enter();
        self.node.set_push_ring(on);
    }

    /// Whether calls may wake this device (`set_push_ring`).
    pub fn push_ring(&self) -> bool {
        self.node.push_ring()
    }

    /// Tells contacts where to leave messages for this device when they
    /// can't reach it or any mailbox they share with it: at `mailbox` (a name or
    /// fingerprint of a mutually approved contact that holds messages for
    /// it, such as the household's mailbox at home). The mailbox gives a
    /// key good only for deposits and rings addressed to this device, and
    /// learns from such a deposit no more than from any anonymous one.
    /// Contacts get the mailbox's identity key and its meeting point at a
    /// volunteer relay, never its address. Off by default; refused for
    /// anonymous identities. Leaving someone out (or turning it off) has
    /// the mailbox replace the key, which ends every hint handed out.
    pub fn set_mailbox_hints(
        &self,
        mailbox: Option<String>,
        audience: MailboxHintAudience,
    ) -> Result<()> {
        let _guard = self.rt.enter();
        let mailbox = mailbox.map(|m| self.resolve(&m)).transpose()?;
        let audience = match audience {
            MailboxHintAudience::Nobody => HintAudience::Nobody,
            MailboxHintAudience::Everyone => HintAudience::Everyone,
            MailboxHintAudience::Chosen { contacts } => HintAudience::Chosen(
                contacts
                    .iter()
                    .map(|c| self.resolve(c))
                    .collect::<Result<Vec<_>>>()?,
            ),
        };
        self.node.set_mailbox_hints(mailbox, audience).map_err(fail)
    }

    /// Ends every mailbox hint handed out: the mailbox replaces the key
    /// (now, or when it next connects), and contacts still chosen get the
    /// new one.
    pub fn revoke_mailbox_hints(&self) {
        let _guard = self.rt.enter();
        self.node.revoke_mailbox_hints();
    }

    /// The mailbox-hint settings (`set_mailbox_hints`).
    pub fn mailbox_hints(&self) -> MailboxHintSettings {
        let h = self.node.mailbox_hints();
        MailboxHintSettings {
            mailbox: h.mailbox.as_ref().map(fp),
            audience: match h.audience {
                HintAudience::Nobody => MailboxHintAudience::Nobody,
                HintAudience::Everyone => MailboxHintAudience::Everyone,
                HintAudience::Chosen(c) => MailboxHintAudience::Chosen {
                    contacts: c.iter().map(fp).collect(),
                },
            },
            ready: h.ready,
        }
    }

    /// The endpoint contacts may wake us at, if any.
    pub fn push_endpoint(&self) -> Option<String> {
        self.node.push_target().map(|t| t.url)
    }

    /// What the holders of our current endpoint answered about it, one
    /// entry per holder that answered. A chosen mailbox missing here hasn't
    /// answered yet ("not confirmed yet"), or runs an older version that
    /// never does. Empty without an endpoint; a new endpoint starts empty.
    pub fn push_answers(&self) -> Vec<PushAnswerEntry> {
        self.node
            .push_answers()
            .into_iter()
            .map(|(p, taken)| PushAnswerEntry {
                peer: fp(&p),
                taken,
            })
            .collect()
    }

    /// How many contacts gave us an endpoint to wake them at.
    pub fn push_wakeable_contacts(&self) -> u32 {
        u32::try_from(self.node.push_targets()).unwrap_or(u32::MAX)
    }

    /// Woken by a push: dials every mutually approved contact and returns
    /// once what they held has had time to arrive (messages come as the
    /// usual events), or after `timeout_ms`. Blocks; call it from a
    /// background thread with the node listening.
    pub fn wake_sync(&self, timeout_ms: u32) -> WakeReport {
        let r = self.rt.block_on(
            self.node
                .wake_sync(Duration::from_millis(u64::from(timeout_ms))),
        );
        WakeReport {
            contacts: u32::try_from(r.contacts).unwrap_or(u32::MAX),
            connected: u32::try_from(r.connected).unwrap_or(u32::MAX),
        }
    }
}
