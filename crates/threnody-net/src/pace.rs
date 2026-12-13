//! How fast sessions with strangers (peers not accepted, not ours, not
//! mutually approved) may send frames. Every frame costs its decryption
//! and handling, whatever it says, so without a bound a few strangers
//! sending as fast as they can would keep the node too busy for its
//! contacts.
//!
//! Each stranger's session has a rate of its own ([`SESSION_RATE`], with
//! bursts of [`SESSION_BURST`] for a session's setup), and beyond a small
//! reserve of its own ([`RESERVE`], refilled slowly) takes from one budget
//! all strangers share ([`SHARED_RATE`]). A stranger that floods uses up
//! its reserve and then competes for the shared budget, while one that
//! sends a request now and then draws only on its reserve and is never
//! held up by the others. Frames wait unread, so the sender's connection
//! backs up; nothing is dropped. Honest strangers send far less: cover
//! traffic is a frame every 2 s or more, plus a few at the start.
//!
//! Anonymous links (Appendix P) have limits of their own and aren't
//! counted here.

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A stranger's session's frames per second at most, after its bursts
/// (a session's setup is under 10 frames).
pub(crate) const SESSION_RATE: f64 = 10.0;
pub(crate) const SESSION_BURST: f64 = 20.0;
/// Frames a stranger's session may send without drawing on the shared
/// budget (a setup and a request), refilled at one every 5 s (above
/// cover traffic's one every 10 s on mobile data, below its one every 2 s
/// on Wi-Fi, which then also draws on the shared budget).
pub(crate) const RESERVE: f64 = 10.0;
pub(crate) const RESERVE_RATE: f64 = 1.0 / 5.0;
/// Frames per second all strangers' sessions share beyond their reserves:
/// three times what the most strangers a node holds (64) send as cover
/// on Wi-Fi, so their decryption takes a bounded share of the node even
/// when they all send as fast as they can, bursts included.
pub(crate) const SHARED_RATE: f64 = 100.0;
pub(crate) const SHARED_BURST: f64 = 100.0;
/// While a stranger takes part in a call with us (a group call's members
/// needn't be contacts), its session's frames per second at most: audio
/// alone is some 50 frames a second where datagrams can't carry it. Calls
/// hold a few members at most, so these don't draw on the shared budget.
pub(crate) const CALL_RATE: f64 = 80.0;
pub(crate) const CALL_BURST: f64 = 80.0;

/// A token bucket.
#[derive(Debug)]
pub(crate) struct Bucket {
    tokens: f64,
    at: Instant,
    rate: f64,
    burst: f64,
}

impl Bucket {
    pub(crate) fn new(rate: f64, burst: f64) -> Self {
        Self {
            tokens: burst,
            at: Instant::now(),
            rate,
            burst,
        }
    }

    fn refill(&mut self, now: Instant) {
        let earned = now.saturating_duration_since(self.at).as_secs_f64() * self.rate;
        self.tokens = (self.tokens + earned).min(self.burst);
        self.at = now;
    }

    /// Takes a token if there is one now.
    fn try_take(&mut self, now: Instant) -> bool {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Takes a token, perhaps one not earned yet: how long to wait for it.
    fn take(&mut self, now: Instant) -> Duration {
        self.refill(now);
        self.tokens -= 1.0;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-self.tokens / self.rate)
        }
    }
}

/// The budget all strangers' sessions share.
pub(crate) fn shared() -> Bucket {
    Bucket::new(SHARED_RATE, SHARED_BURST)
}

/// One stranger's session's pace.
#[derive(Debug)]
pub(crate) struct SessionPace {
    own: Bucket,
    reserve: Bucket,
    call: Bucket,
}

impl Default for SessionPace {
    fn default() -> Self {
        Self {
            own: Bucket::new(SESSION_RATE, SESSION_BURST),
            reserve: Bucket::new(RESERVE_RATE, RESERVE),
            call: Bucket::new(CALL_RATE, CALL_BURST),
        }
    }
}

impl SessionPace {
    /// How long the session must wait before reading its next frame. The
    /// shared budget's lock is held only to count, never while waiting.
    pub(crate) fn wait(&mut self, shared: &Mutex<Bucket>) -> Duration {
        let now = Instant::now();
        let own = self.own.take(now);
        let others = if self.reserve.try_take(now) {
            Duration::ZERO
        } else {
            crate::node::lock(shared).take(now)
        };
        own.max(others)
    }

    /// [`SessionPace::wait`] while the stranger is in a call with us: at
    /// [`CALL_RATE`], on its own.
    pub(crate) fn wait_in_call(&mut self) -> Duration {
        self.call.take(Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flood_waits_and_a_quiet_session_doesnt() {
        let shared = Mutex::new(Bucket::new(SHARED_RATE, SHARED_BURST));
        // A flooding session: its burst goes at once, then it waits.
        let mut flood = SessionPace::default();
        let waits: Vec<Duration> = (0..200).map(|_| flood.wait(&shared)).collect();
        assert!(waits[..SESSION_BURST as usize].iter().all(|w| w.is_zero()));
        assert!(waits[199] >= Duration::from_secs(10));
        // Many floods drain the shared budget...
        for _ in 0..50 {
            let mut s = SessionPace::default();
            for _ in 0..40 {
                s.wait(&shared);
            }
        }
        let mut late = SessionPace {
            reserve: Bucket::new(RESERVE_RATE, 0.0),
            ..SessionPace::default()
        };
        assert!(late.wait(&shared) > Duration::ZERO);
        // ...but a quiet session's few frames come from its own reserve.
        let mut quiet = SessionPace::default();
        for _ in 0..RESERVE as usize {
            assert!(quiet.wait(&shared).is_zero());
        }
    }

    #[test]
    fn a_stranger_in_a_call_is_paced_too() {
        let mut s = SessionPace::default();
        let waits: Vec<Duration> = (0..400).map(|_| s.wait_in_call()).collect();
        assert!(waits[..CALL_BURST as usize].iter().all(|w| w.is_zero()));
        // Far past what a call sends: it waits.
        assert!(waits[399] >= Duration::from_secs(3));
    }
}
