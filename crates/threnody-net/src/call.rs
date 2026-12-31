//! Voice and video calls (Appendix Q): the call state machine and moving
//! sealed media between the peers.
//!
//! One call at a time. A call rings every device of the peer's account
//! that we have a session with (and any that connects while it rings);
//! the first to answer takes it, and the others are told it was answered
//! elsewhere. An offer while we're in a call gets `Busy`. Offers from people we haven't accepted (message
//! requests) never ring; they are declined silently, as a request's
//! messages wait silently. Media rides QUIC datagrams when the session is
//! over QUIC, and `AppMessage::Media` in the session stream otherwise
//! (TCP, Bluetooth, relays). Either way it is sealed with the call's own
//! keys ([`MediaKeys`]), so a call carries on through a new session when
//! the old one is replaced.
//!
//! The media layer above (codecs, jitter buffer, echo cancellation) gets
//! decrypted payloads from [`Node::call_media`] and sends with
//! [`Node::send_media`]; it chooses the stream ids.

use std::time::Duration;

use threnody_core::call::{self, CallMsg, HangupReason, MediaKeys};
use threnody_core::crypto::random_bytes;
use threnody_core::message::FEATURE_CALLS;
use threnody_core::notice::{CallOutcome, Notice};
use threnody_core::{AppMessage, PublicIdentity, now_ms};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::error::{NetError, Result};
use crate::node::{Event, Node, lock};

/// How long a call may ring before it counts as unanswered.
pub const RING_TIMEOUT: Duration = Duration::from_secs(60);
/// An active call with no media from the peer for this long has failed.
pub const MEDIA_TIMEOUT: Duration = Duration::from_secs(30);
/// Received media payloads waiting for the media layer; more are dropped
/// (late media is useless).
const MEDIA_QUEUE: usize = 512;
/// Reactions faster than this are dropped: a peer can't flood the screen.
const REACTION_GAP_MS: u64 = 150;
const WATCH_EVERY: Duration = Duration::from_secs(1);
/// How long placing a call looks for a session with the peer: a DHT
/// poll, a record write and a punch on both sides, with room to spare.
pub const CALL_REACH_TIMEOUT: Duration = Duration::from_secs(45);
const REACH_CHECK_EVERY: Duration = Duration::from_millis(250);
const RELAY_RETRY_EVERY: Duration = Duration::from_secs(2);
/// A call over a relay circuit tries for a direct path this often (each
/// try punches for a minute).
const UPGRADE_EVERY: Duration = Duration::from_secs(60);
/// Media silent this long on a session that still looks up: its path may
/// have died (a network change the platform didn't report; the session's
/// lease takes longer to notice), so look for a new one meanwhile.
const MEDIA_STALL: Duration = Duration::from_secs(4);
/// Gap between those looks.
const REPATH_EVERY: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// We offered; the peer hasn't said it's ringing yet.
    Calling,
    /// We offered and the peer is ringing.
    Ringing,
    /// The peer offered; we haven't answered.
    Incoming,
    Active,
}

/// The current call, as the user interface sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallInfo {
    pub call: u64,
    pub peer: PublicIdentity,
    pub outgoing: bool,
    pub phase: Phase,
    /// Whether we send video, and whether the peer says it does.
    pub video: bool,
    pub peer_video: bool,
    pub started_ms: u64,
    /// When it was answered (0 = not yet).
    pub answered_ms: u64,
}

/// How a call's media is moving, for diagnostics: counts only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallStats {
    /// Packets sent as QUIC datagrams, in the session stream, and those
    /// that couldn't be sent (the link was congested or gone).
    pub sent_datagrams: u64,
    pub sent_stream: u64,
    pub send_failed: u64,
    /// Packets received that opened, that didn't, and that the media layer
    /// was too far behind to take.
    pub received: u64,
    pub rejected: u64,
    pub dropped: u64,
}

struct Call {
    info: CallInfo,
    stats: CallStats,
    /// Our outgoing call, until answered: the peer's devices that got the
    /// offer and haven't turned it down. Empty otherwise.
    offered: Vec<PublicIdentity>,
    /// The secret we contributed (offer or answer), and the offer's when
    /// we're the callee.
    secret: Zeroizing<[u8; 32]>,
    offer_secret: Option<Zeroizing<[u8; 32]>>,
    keys: Option<MediaKeys>,
    last_rx_ms: u64,
    /// When the peer's last reaction was shown; more come no faster than
    /// [`REACTION_GAP_MS`] apart.
    last_reaction_ms: u64,
    media_tx: Option<mpsc::Sender<(u8, Vec<u8>)>>,
    media_rx: Option<mpsc::Receiver<(u8, Vec<u8>)>>,
}

impl Call {
    /// Whether `device` speaks for the other side of this call: before an
    /// outgoing call is answered, any device we offered it to; after, only
    /// the one that answered (or, incoming, the one that called).
    fn from(&self, device: &PublicIdentity) -> bool {
        if self.offered.is_empty() {
            self.info.peer == *device
        } else {
            self.offered.contains(device)
        }
    }
}

/// Aborts a task when dropped.
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Default)]
pub(crate) struct CallState {
    current: Option<Call>,
}

impl Node {
    /// The current call, if any.
    pub fn call(&self) -> Option<CallInfo> {
        lock(&self.shared.calls)
            .current
            .as_ref()
            .map(|c| c.info.clone())
    }

    /// Makes sure there is a session with `peer` before calling it. A
    /// call can't wait in a mailbox, so this tries every path at once:
    /// the DHT rendezvous (our record says we're looking, and hole
    /// punching starts as soon as either side sees the other's), a dial
    /// to the last known address, and a relay circuit through a contact
    /// both of us keep a session with (an always-on anchor, say). With
    /// onion circuits preferred and possible, the relay waits for the
    /// onion attempt first. Whichever path comes up first carries the
    /// call; a relayed one moves to a direct path later if it can (see
    /// `upgrade_path`). It gives up after [`CALL_REACH_TIMEOUT`].
    ///
    /// A callee's phone that sleeps in push mode is found by none of
    /// those, so we also ask for it to be rung (Appendix R, *Rings*): by
    /// its mailboxes, or by us if we hold its endpoint. Once woken, it
    /// dials its contacts, us among them. We ask at the start and once
    /// more [`crate::grant::RING_AGAIN`] later; each answer is an
    /// [`Event::Ring`].
    pub async fn reach_for_call(&self, peer: &PublicIdentity) -> Result<()> {
        let devices = self.call_devices(peer);
        let connected = || self.sessions().iter().any(|s| devices.contains(&s.peer));
        if connected() {
            return Ok(());
        }
        for d in &devices {
            self.seek(d);
        }
        let dial = {
            let (node, peer) = (self.clone(), *peer);
            tokio::spawn(async move { node.reach_peer(&peer).await })
        };
        let relay = {
            let (node, fp) = (self.clone(), peer.fingerprint());
            let onion_first = self.prefer_onion() && self.onion_possible(fp);
            tokio::spawn(async move {
                if onion_first {
                    tokio::time::sleep(crate::relay::ONION_DIAL_TIMEOUT).await;
                }
                // Again and again: a session with the anchor may come up
                // (after a network change, say) while we look.
                while node.connect_relayed(fp).await.is_err() {
                    tokio::time::sleep(RELAY_RETRY_EVERY).await;
                }
            })
        };
        let rang = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let ring = {
            let (node, devices, rang) = (self.clone(), devices.clone(), rang.clone());
            tokio::spawn(async move {
                let first = node.ring_for_call(&devices).await;
                lock(&rang).extend(first);
                tokio::time::sleep(crate::grant::RING_AGAIN).await;
                let again = node.ring_for_call(&devices).await;
                lock(&rang).extend(again);
            })
        };
        // Given up on (the caller hung up while we looked, say): no more
        // rings go.
        let _ring_guard = AbortOnDrop(ring.abort_handle());
        let deadline = tokio::time::Instant::now() + CALL_REACH_TIMEOUT;
        // A session that comes up later would replace the one carrying
        // the call: stop the other attempts once one has won.
        let stop = || {
            dial.abort();
            relay.abort();
            ring.abort();
        };
        while !connected() {
            if tokio::time::Instant::now() >= deadline {
                stop();
                use crate::grant::RingStatus;
                let rang = lock(&rang);
                return Err(NetError::NotAllowed(
                    if rang.contains(&RingStatus::Rang) {
                        "couldn't reach them: their phone was woken but didn't connect in time"
                    } else if rang.contains(&RingStatus::Budget) {
                        "couldn't reach them: their phone sleeps, and it was woken too often \
                         lately to wake it again now"
                    } else {
                        "couldn't reach them: they may be offline, or no network path \
                         between you is open"
                    }
                    .into(),
                ));
            }
            tokio::time::sleep(REACH_CHECK_EVERY).await;
        }
        stop();
        Ok(())
    }

    /// `peer` and the other devices of its account: all of them ring when
    /// we call. Just `peer` for our own devices.
    fn call_devices(&self, peer: &PublicIdentity) -> Vec<PublicIdentity> {
        match self.account_of(peer) {
            Some(a) if !self.is_own_device(peer) => {
                let mut out: Vec<_> = a.state().devices.iter().map(|(d, _)| *d).collect();
                if !out.contains(peer) {
                    out.push(*peer);
                }
                out
            }
            _ => vec![*peer],
        }
    }

    /// Calls `peer`, which must be connected and support calls, ringing
    /// every connected device of its account that takes calls. Returns
    /// the call id; [`Event::CallRinging`], [`Event::CallStarted`] or
    /// [`Event::CallEnded`] follow.
    pub fn start_call(&self, peer: &PublicIdentity, video: bool) -> Result<u64> {
        self.can_call()?;
        let live: Vec<PublicIdentity> = {
            let sessions = self.sessions();
            self.call_devices(peer)
                .into_iter()
                .filter(|d| sessions.iter().any(|s| s.peer == *d))
                .collect()
        };
        if live.is_empty() {
            return Err(NetError::NotAllowed(
                "calls need a connection to them".into(),
            ));
        }
        let offered: Vec<PublicIdentity> = live
            .into_iter()
            .filter(|d| self.supports(d, FEATURE_CALLS))
            .collect();
        if offered.is_empty() {
            return Err(NetError::NotAllowed("their app can't take calls".into()));
        }
        if self.in_group_call() {
            return Err(NetError::NotAllowed("already in a call".into()));
        }
        let mut calls = lock(&self.shared.calls);
        if calls.current.is_some() {
            return Err(NetError::NotAllowed("already in a call".into()));
        }
        let id = loop {
            let id = u64::from_be_bytes(random_bytes());
            if id != 0 {
                break id;
            }
        };
        let secret = Zeroizing::new(random_bytes::<32>());
        let offer = AppMessage::Call(
            CallMsg::Offer {
                call: id,
                secret: *secret,
                video,
            }
            .encode()?,
        );
        let offered: Vec<PublicIdentity> = offered
            .into_iter()
            .filter(|d| self.send(d, offer.clone()).is_ok())
            .collect();
        if offered.is_empty() {
            return Err(NetError::Closed);
        }
        let shown = if offered.contains(peer) {
            *peer
        } else {
            offered[0]
        };
        calls.current = Some(Call {
            offered,
            info: CallInfo {
                call: id,
                peer: shown,
                outgoing: true,
                phase: Phase::Calling,
                video,
                peer_video: false,
                started_ms: now_ms(),
                answered_ms: 0,
            },
            secret,
            stats: CallStats::default(),
            offer_secret: None,
            keys: None,
            last_rx_ms: 0,
            last_reaction_ms: 0,
            media_tx: None,
            media_rx: None,
        });
        drop(calls);
        self.watch_call(id);
        Ok(id)
    }

    /// Answers the incoming call `id`, sending video or not.
    pub fn answer_call(&self, id: u64, video: bool) -> Result<()> {
        let mut calls = lock(&self.shared.calls);
        let c = calls
            .current
            .as_mut()
            .filter(|c| c.info.call == id && c.info.phase == Phase::Incoming)
            .ok_or_else(|| NetError::NotAllowed("no such call ringing".into()))?;
        let offer = c.offer_secret.take().ok_or(NetError::Closed)?;
        let answer = CallMsg::Answer {
            call: id,
            secret: *c.secret,
            video,
        };
        self.send(&c.info.peer, AppMessage::Call(answer.encode()?))?;
        c.keys = Some(MediaKeys::new(id, &offer, &c.secret, false));
        c.info.video = video;
        let (tx, rx) = mpsc::channel(MEDIA_QUEUE);
        (c.media_tx, c.media_rx) = (Some(tx), Some(rx));
        c.info.phase = Phase::Active;
        c.info.answered_ms = now_ms();
        c.last_rx_ms = now_ms();
        let (peer, peer_video) = (c.info.peer, c.info.peer_video);
        drop(calls);
        self.upgrade_for_media(peer);
        self.emit(Event::CallStarted {
            peer,
            call: id,
            peer_video,
        });
        Ok(())
    }

    /// Ends call `id`: hangs up, declines it if it's ringing here, or
    /// cancels it if it's ringing there.
    pub fn hangup_call(&self, id: u64) {
        let reason = match self.call() {
            Some(c) if c.call == id && c.phase == Phase::Incoming => HangupReason::Declined,
            _ => HangupReason::Ended,
        };
        self.end_call(id, reason, true);
    }

    /// Ends call `id` because its media failed (the media layer's verdict).
    pub fn fail_call(&self, id: u64) {
        self.end_call(id, HangupReason::Failed, true);
    }

    /// Tells the peer we turned our video on or off.
    pub fn set_call_video(&self, id: u64, on: bool) -> Result<()> {
        let mut calls = lock(&self.shared.calls);
        let c = calls
            .current
            .as_mut()
            .filter(|c| c.info.call == id)
            .ok_or_else(|| NetError::NotAllowed("no such call".into()))?;
        c.info.video = on;
        let peer = c.info.peer;
        drop(calls);
        let m = CallMsg::Update {
            call: id,
            video: on,
        };
        self.send(&peer, AppMessage::Call(m.encode()?))
    }

    /// Floats `emoji` over the peer's video (and the app floats it over
    /// ours): one emoji, see [`call::valid_reaction`]. Only in an answered
    /// call.
    pub fn send_call_reaction(&self, id: u64, emoji: &str) -> Result<()> {
        if !call::valid_reaction(emoji) {
            return Err(NetError::NotAllowed("not a reaction".into()));
        }
        let peer = self
            .call()
            .filter(|c| c.call == id && c.phase == Phase::Active)
            .map(|c| c.peer)
            .ok_or_else(|| NetError::NotAllowed("no such call".into()))?;
        let m = CallMsg::Reaction {
            call: id,
            emoji: emoji.to_owned(),
        };
        self.send(&peer, AppMessage::Call(m.encode()?))
    }

    /// Sends the media layer's signalling (at most
    /// [`threnody_core::call::MAX_SIGNAL`] bytes) to the peer of call `id`;
    /// it arrives as [`Event::CallSignal`]. Tracked: it survives the session
    /// being replaced.
    pub fn send_call_signal(&self, id: u64, data: Vec<u8>) -> Result<()> {
        let peer = self
            .call()
            .filter(|c| c.call == id)
            .map(|c| c.peer)
            .ok_or_else(|| NetError::NotAllowed("no such call".into()))?;
        let m = CallMsg::Signal { call: id, data }.encode()?;
        // Validate as the receiver will.
        CallMsg::decode(&m)?;
        self.send_tracked(&peer, AppMessage::Call(m))
    }

    /// Takes the stream of received media for the active call `id`:
    /// `(stream, payload)` in arrival order (not necessarily send order).
    /// Only the first caller gets it.
    pub fn call_media(&self, id: u64) -> Option<mpsc::Receiver<(u8, Vec<u8>)>> {
        lock(&self.shared.calls)
            .current
            .as_mut()
            .filter(|c| c.info.call == id)?
            .media_rx
            .take()
    }

    /// Seals and sends one media payload (at most
    /// [`threnody_core::call::MAX_PAYLOAD`] bytes) on `stream`. Dropped
    /// rather than queued when the link is congested: returns false then.
    pub fn send_media(&self, id: u64, stream: u8, payload: &[u8]) -> Result<bool> {
        let (peer, packet) = {
            let mut calls = lock(&self.shared.calls);
            let c = calls
                .current
                .as_mut()
                .filter(|c| c.info.call == id)
                .ok_or_else(|| NetError::NotAllowed("no such call".into()))?;
            let keys = c.keys.as_mut().ok_or(NetError::Closed)?;
            (c.info.peer, keys.seal(stream, payload)?)
        };
        let (sent, datagram) = if let Some(conn) = self.datagrams_to(&peer)
            && conn.max_datagram_size().is_some_and(|m| packet.len() <= m)
        {
            (conn.send_datagram(packet.into()).is_ok(), true)
        } else {
            // No datagrams on this link: the stream keeps order and
            // delivers everything, late or not.
            (self.send(&peer, AppMessage::Media(packet)).is_ok(), false)
        };
        if let Some(c) = lock(&self.shared.calls)
            .current
            .as_mut()
            .filter(|c| c.info.call == id)
        {
            match (sent, datagram) {
                (true, true) => c.stats.sent_datagrams += 1,
                (true, false) => c.stats.sent_stream += 1,
                (false, _) => c.stats.send_failed += 1,
            }
        }
        Ok(sent)
    }

    /// How the current call's media is moving (counts only).
    pub fn call_stats(&self) -> Option<CallStats> {
        lock(&self.shared.calls).current.as_ref().map(|c| c.stats)
    }

    /// Whether media to `peer` goes as datagrams (else in the session
    /// stream, where late packets still arrive, late).
    pub fn media_datagrams(&self, peer: &PublicIdentity) -> bool {
        self.datagrams_to(peer)
            .is_some_and(|c| c.max_datagram_size().is_some())
    }

    /// A call over a TCP session we dialed: also dial the peer's QUIC
    /// endpoint (the same address; nodes listen on both), so media can go
    /// as datagrams. The new session replaces the TCP one; the call, whose
    /// keys aren't the session's, carries on. Only the dialer does this, so
    /// the two sides never race.
    pub(crate) fn upgrade_for_media(&self, peer: PublicIdentity) {
        let Some(s) = self
            .sessions()
            .into_iter()
            .find(|s| s.peer == peer && s.via.is_none() && s.outbound && s.transport == "tcp")
        else {
            return;
        };
        if self.media_datagrams(&peer) || self.quic().is_none() {
            return;
        }
        let node = self.clone();
        tokio::spawn(async move {
            let _ = node.connect_quic(s.addr, Some(peer.fingerprint())).await;
        });
    }

    pub(crate) fn on_call(&self, peer: PublicIdentity, payload: &[u8]) {
        let Ok(m) = CallMsg::decode(payload) else {
            return;
        };
        let id = m.call();
        match m {
            CallMsg::Offer { secret, video, .. } => self.on_offer(peer, id, secret, video),
            CallMsg::Ringing { .. } => {
                let mut calls = lock(&self.shared.calls);
                if let Some(c) = calls.current.as_mut().filter(|c| {
                    c.info.call == id && c.from(&peer) && c.info.phase == Phase::Calling
                }) {
                    c.info.phase = Phase::Ringing;
                    drop(calls);
                    self.emit(Event::CallRinging { peer, call: id });
                }
            }
            CallMsg::Answer { secret, video, .. } => {
                let mut calls = lock(&self.shared.calls);
                let Some(c) = calls.current.as_mut().filter(|c| {
                    c.info.call == id
                        && c.from(&peer)
                        && matches!(c.info.phase, Phase::Calling | Phase::Ringing)
                }) else {
                    return;
                };
                // This device takes the call; the others stop ringing.
                let others: Vec<_> = std::mem::take(&mut c.offered)
                    .into_iter()
                    .filter(|d| *d != peer)
                    .collect();
                c.info.peer = peer;
                c.keys = Some(MediaKeys::new(id, &c.secret, &secret, true));
                let (tx, rx) = mpsc::channel(MEDIA_QUEUE);
                (c.media_tx, c.media_rx) = (Some(tx), Some(rx));
                c.info.phase = Phase::Active;
                c.info.peer_video = video;
                c.info.answered_ms = now_ms();
                c.last_rx_ms = now_ms();
                drop(calls);
                self.tell_hangup(id, &others, HangupReason::AnsweredElsewhere);
                self.upgrade_for_media(peer);
                self.emit(Event::CallStarted {
                    peer,
                    call: id,
                    peer_video: video,
                });
            }
            CallMsg::Hangup { reason, .. } => {
                let mut calls = lock(&self.shared.calls);
                let Some(c) = calls
                    .current
                    .as_mut()
                    .filter(|c| c.info.call == id && c.from(&peer))
                else {
                    return;
                };
                // One of several ringing devices is busy or gave up: the
                // others ring on. A decline on any of them ends the call.
                if c.offered.len() > 1 && reason != HangupReason::Declined {
                    c.offered.retain(|d| *d != peer);
                    if c.info.peer == peer {
                        c.info.peer = c.offered[0];
                    }
                    return;
                }
                let others: Vec<_> = c.offered.iter().filter(|d| **d != peer).copied().collect();
                drop(calls);
                self.end_call(id, reason, false);
                self.tell_hangup(id, &others, HangupReason::DeclinedElsewhere);
            }
            CallMsg::Signal { data, .. } => {
                if self
                    .call()
                    .is_some_and(|c| c.call == id && c.peer == peer && c.phase == Phase::Active)
                {
                    self.emit(Event::CallSignal {
                        peer,
                        call: id,
                        data,
                    });
                } else {
                    self.on_leg_signal(peer, id, data);
                }
            }
            CallMsg::Reaction { emoji, .. } => {
                let mut calls = lock(&self.shared.calls);
                let now = now_ms();
                if let Some(c) = calls.current.as_mut().filter(|c| {
                    c.info.call == id
                        && c.info.peer == peer
                        && c.info.phase == Phase::Active
                        && now.saturating_sub(c.last_reaction_ms) >= REACTION_GAP_MS
                }) {
                    c.last_reaction_ms = now;
                    drop(calls);
                    self.emit(Event::CallReaction {
                        peer,
                        call: id,
                        emoji,
                    });
                }
            }
            CallMsg::Update { video, .. } => {
                let mut calls = lock(&self.shared.calls);
                if let Some(c) = calls
                    .current
                    .as_mut()
                    .filter(|c| c.info.call == id && c.from(&peer))
                {
                    c.info.peer_video = video;
                    drop(calls);
                    self.emit(Event::CallVideo {
                        peer,
                        call: id,
                        video,
                    });
                }
            }
        }
    }

    fn on_offer(&self, peer: PublicIdentity, id: u64, offer: [u8; 32], video: bool) {
        let reply = |reason| {
            if let Ok(m) = (CallMsg::Hangup { call: id, reason }).encode() {
                let _ = self.send(&peer, AppMessage::Call(m));
            }
        };
        if !self.is_accepted(&peer) {
            // A message request: don't ring, and don't say whether we're here.
            return;
        }
        if self.local_features() & FEATURE_CALLS == 0 {
            // This build can't take calls and said so in its Hello; only a
            // caller that ignored that gets here. Declining would end the
            // ringing on our other devices too, so stay quiet.
            return;
        }
        // Busy elsewhere: the call is missed here, and noted as such.
        let busy = |reason| {
            reply(reason);
            self.note_call(&peer, false, id, video, CallOutcome::Busy, 0);
        };
        if self.in_group_call() {
            return busy(HangupReason::Busy);
        }
        let mut calls = lock(&self.shared.calls);
        match &calls.current {
            // The same offer again (resent over a new session): ring on.
            Some(c) if c.info.call == id => return,
            // Glare: we're calling them as they call us. Both sides keep
            // the call with the higher id, so ours rings there, or theirs
            // rings here and ours gives way.
            Some(c)
                if c.from(&peer)
                    && c.info.outgoing
                    && matches!(c.info.phase, Phase::Calling | Phase::Ringing) =>
            {
                let ours = c.info.call;
                if ours > id {
                    return;
                }
                drop(calls);
                // Our call gives way to theirs, which takes its place: no
                // "Cancelled" notice for it.
                self.end_call_as(ours, HangupReason::Ended, true, false);
                calls = lock(&self.shared.calls);
                if calls.current.is_some() {
                    drop(calls);
                    return busy(HangupReason::Busy);
                }
            }
            Some(_) => {
                drop(calls);
                return busy(HangupReason::Busy);
            }
            None => {}
        }
        calls.current = Some(Call {
            offered: Vec::new(),
            info: CallInfo {
                call: id,
                peer,
                outgoing: false,
                phase: Phase::Incoming,
                video: false,
                peer_video: video,
                started_ms: now_ms(),
                answered_ms: 0,
            },
            secret: Zeroizing::new(random_bytes::<32>()),
            stats: CallStats::default(),
            offer_secret: Some(Zeroizing::new(offer)),
            keys: None,
            last_rx_ms: 0,
            last_reaction_ms: 0,
            media_tx: None,
            media_rx: None,
        });
        drop(calls);
        if let Ok(m) = (CallMsg::Ringing { call: id }).encode() {
            let _ = self.send(&peer, AppMessage::Call(m));
        }
        self.emit(Event::CallIncoming {
            peer,
            call: id,
            video,
        });
        self.watch_call(id);
    }

    /// A sealed media packet from `peer`, by datagram or in the stream.
    pub(crate) fn on_media(&self, peer: PublicIdentity, packet: &[u8]) {
        if self.on_group_media(peer, packet) {
            return;
        }
        let mut calls = lock(&self.shared.calls);
        let Some(c) = calls
            .current
            .as_mut()
            .filter(|c| c.info.peer == peer && call::call_of(packet) == Some(c.info.call))
        else {
            return;
        };
        let (Some(keys), Some(tx)) = (c.keys.as_mut(), c.media_tx.as_ref()) else {
            return;
        };
        match keys.open(packet) {
            Ok(m) => {
                c.last_rx_ms = now_ms();
                c.stats.received += 1;
                // Full: the media layer is behind; dropping is what it'd do.
                if tx.try_send(m).is_err() {
                    c.stats.dropped += 1;
                }
            }
            Err(_) => c.stats.rejected += 1,
        }
    }

    /// Ends call `id` with `reason`, telling the peer when `tell`, and
    /// notes it in the chat.
    fn end_call(&self, id: u64, reason: HangupReason, tell: bool) {
        self.end_call_as(id, reason, tell, true);
    }

    fn end_call_as(&self, id: u64, reason: HangupReason, tell: bool, note: bool) {
        let ended = {
            let mut calls = lock(&self.shared.calls);
            if calls.current.as_ref().is_some_and(|c| c.info.call == id) {
                calls.current.take()
            } else {
                None
            }
        };
        let Some(c) = ended else { return };
        if tell {
            let to = if c.offered.is_empty() {
                vec![c.info.peer]
            } else {
                c.offered.clone()
            };
            self.tell_hangup(id, &to, reason);
        }
        if note {
            let i = &c.info;
            let outcome = call_outcome(i, reason, tell);
            let secs = if i.answered_ms == 0 {
                0
            } else {
                u32::try_from(now_ms().saturating_sub(i.answered_ms) / 1000).unwrap_or(u32::MAX)
            };
            self.note_call(
                &i.peer,
                i.outgoing,
                id,
                i.video || i.peer_video,
                outcome,
                secs,
            );
        }
        self.emit(Event::CallEnded {
            peer: c.info.peer,
            call: id,
            reason,
            by_us: tell,
        });
    }

    /// Notes, in the chat with `peer`, a call that couldn't be made: it
    /// never reached them ([`Node::reach_for_call`] gave up).
    pub fn note_unreached_call(&self, peer: &PublicIdentity, video: bool) {
        let id = u64::from_le_bytes(random_bytes::<8>());
        self.note_call(peer, true, id, video, CallOutcome::Failed, 0);
    }

    /// Notes a call in the chat with `peer`'s account, once per call: a
    /// line saying how it went (Missed, Video call · 12 min…). One we
    /// made goes to our other devices too, as our sent messages do; one
    /// that rang here rang on them, which note it themselves.
    fn note_call(
        &self,
        peer: &PublicIdentity,
        outgoing: bool,
        call: u64,
        video: bool,
        outcome: CallOutcome,
        duration_s: u32,
    ) {
        let conv = self.conversation_for(peer);
        let noted = self.history(conv).is_ok_and(|h| {
            h.entries()
                .iter()
                .any(|e| matches!(e.notice, Some(Notice::Call { call: c, .. }) if c == call))
        });
        if noted {
            return;
        }
        let notice = Notice::Call {
            call,
            video,
            outcome,
            duration_s,
        };
        let device = if outgoing {
            *self.identity().as_bytes()
        } else {
            *peer.as_bytes()
        };
        self.add_notice(conv, outgoing, device, notice);
    }

    /// Tells `devices` call `id` is over for them. Tracked: if the session
    /// drops now, the next one still says so.
    fn tell_hangup(&self, id: u64, devices: &[PublicIdentity], reason: HangupReason) {
        let Ok(m) = (CallMsg::Hangup { call: id, reason }).encode() else {
            return;
        };
        for d in devices {
            let _ = self.send_tracked(d, AppMessage::Call(m.clone()));
        }
    }

    /// A session with `device` just came up (its features are known):
    /// if our call to its account is still ringing, it rings there too.
    pub(crate) fn offer_to_late_device(&self, device: &PublicIdentity) {
        if !self.supports(device, FEATURE_CALLS) {
            return;
        }
        let mut calls = lock(&self.shared.calls);
        let Some(c) = calls.current.as_mut().filter(|c| {
            c.info.outgoing
                && matches!(c.info.phase, Phase::Calling | Phase::Ringing)
                && !c.offered.is_empty()
                && !c.offered.contains(device)
        }) else {
            return;
        };
        if !self.call_devices(&c.info.peer).contains(device) {
            return;
        }
        let offer = CallMsg::Offer {
            call: c.info.call,
            secret: *c.secret,
            video: c.info.video,
        };
        if let Ok(m) = offer.encode()
            && self.send(device, AppMessage::Call(m)).is_ok()
        {
            c.offered.push(*device);
        }
    }

    /// Ends call `id` when it rings unanswered too long, or when its media
    /// stops arriving. Meanwhile, if the call runs over a relay circuit,
    /// it looks for a direct path to move to; if its session ends (Wi-Fi or
    /// Bluetooth went), it reaches the peer again by any path, so the call
    /// carries on over the new session.
    fn watch_call(&self, id: u64) {
        let node = self.clone();
        tokio::spawn(async move {
            let mut upgraded: Option<tokio::time::Instant> = None;
            let mut repathed: Option<tokio::time::Instant> = None;
            let mut rescue = Rescue(None);
            loop {
                tokio::time::sleep(WATCH_EVERY).await;
                let (peer, phase, started, last_rx) = {
                    let calls = lock(&node.shared.calls);
                    match calls.current.as_ref().filter(|c| c.info.call == id) {
                        Some(c) => (c.info.peer, c.info.phase, c.info.started_ms, c.last_rx_ms),
                        None => return,
                    }
                };
                if upgraded.is_none_or(|t| t.elapsed() >= UPGRADE_EVERY) && node.upgrade_path(peer)
                {
                    upgraded = Some(tokio::time::Instant::now());
                }
                let now = now_ms();
                if phase == Phase::Active {
                    if !node.connected(&peer) {
                        if rescue.0.as_ref().is_none_or(|h| h.is_finished()) {
                            node.emit(Event::ReachNote {
                                note: format!(
                                    "call with {}: session lost, reaching them again",
                                    peer.fingerprint()
                                ),
                            });
                            let n = node.clone();
                            rescue.0 = Some(tokio::spawn(async move {
                                let _ = n.reach_for_call(&peer).await;
                            }));
                        }
                    } else if now.saturating_sub(last_rx) > MEDIA_STALL.as_millis() as u64
                        && node.connected_directly(&peer)
                        && repathed.is_none_or(|t| t.elapsed() >= REPATH_EVERY)
                        && node.repath(peer)
                    {
                        repathed = Some(tokio::time::Instant::now());
                        node.emit(Event::ReachNote {
                            note: format!(
                                "call with {}: no media for {} s, looking for a new path",
                                peer.fingerprint(),
                                now.saturating_sub(last_rx) / 1000
                            ),
                        });
                    }
                }
                let reason = match phase {
                    Phase::Active
                        if now.saturating_sub(last_rx) > MEDIA_TIMEOUT.as_millis() as u64 =>
                    {
                        HangupReason::Failed
                    }
                    Phase::Calling | Phase::Ringing | Phase::Incoming
                        if now.saturating_sub(started) > RING_TIMEOUT.as_millis() as u64 =>
                    {
                        HangupReason::Unanswered
                    }
                    _ => continue,
                };
                // The callee stops ringing quietly; the caller tells it.
                let tell = phase != Phase::Incoming;
                node.end_call(id, reason, tell);
                return;
            }
        });
    }
}

/// The task reaching a call's peer again; stopped with the call.
struct Rescue(Option<tokio::task::JoinHandle<()>>);

impl Drop for Rescue {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

/// How a 1:1 call went, as this device saw it: answered, or why not.
/// `by_us`: this side ended it (hung up, declined, or timed out ringing
/// out).
fn call_outcome(i: &CallInfo, reason: HangupReason, by_us: bool) -> CallOutcome {
    if i.answered_ms != 0 {
        return CallOutcome::Answered;
    }
    match (i.outgoing, reason) {
        (true, HangupReason::Declined | HangupReason::DeclinedElsewhere) => CallOutcome::Declined,
        (true, HangupReason::Busy) => CallOutcome::Busy,
        (true, HangupReason::Unanswered) => CallOutcome::NoAnswer,
        (_, HangupReason::Failed) => CallOutcome::Failed,
        (true, _) if by_us => CallOutcome::Cancelled,
        (true, _) => CallOutcome::NoAnswer,
        (false, HangupReason::AnsweredElsewhere) => CallOutcome::AnsweredElsewhere,
        (false, HangupReason::DeclinedElsewhere) => CallOutcome::Declined,
        (false, HangupReason::Declined) if by_us => CallOutcome::Declined,
        (false, _) => CallOutcome::Missed,
    }
}
