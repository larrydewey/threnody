//! Meeting points (Appendix N, *Meeting points*): reaching a device that
//! no hole punch gets through to, such as two people each behind a VPN.
//!
//! A device that can't count on being reached directly (its NAT looks
//! symmetric, or it is an anonymous identity, which never shows its
//! address) keeps an anonymous link, under a throwaway identity, to a
//! volunteer relay and registers a random cookie there (`Listen`). It
//! puts the relay and cookie in its rendezvous records, handle and invite
//! records, and an anonymous identity's invite links. Whoever may reach it
//! builds an onion circuit whose last relay is that volunteer and EXTENDs
//! with the cookie: the relay passes the CREATE down the registered link,
//! the device answers as a circuit's last hop does, and the finder BEGINs
//! a session over the circuit as over any other.
//!
//! The relay learns the device's address but not who it is (the link's
//! identity is thrown away) nor who reaches it (a session inside the
//! circuit, and the finder's address hidden behind the circuit's first
//! relay when it has one). Nothing changes for the device's NAT: the link
//! is outgoing, as any web page's is.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use threnody_core::crypto::random_bytes;
use threnody_core::rendezvous::MeetingPoint;
use threnody_core::{Fingerprint, PublicIdentity};
use tokio::sync::oneshot;

use crate::error::{NetError, Result};
use crate::node::{Event, Node, lock};
use crate::onion::{Hop, OnionMsg, OnionRoute};

/// Cookies a relay listens for at once, in all and from one network.
const MAX_LISTENERS: usize = 4096;
const MAX_LISTENERS_PER_NETWORK: usize = 64;
/// How often a device checks its meeting point, and refreshes it (which
/// also keeps the link's NAT mapping and the relay's idle timer alive).
const KEEP_EVERY: Duration = Duration::from_secs(60);
/// How long a relay has to say it listens.
const LISTEN_WAIT: Duration = Duration::from_secs(15);
/// How long a finder gives a meeting point to answer.
pub(crate) const MEET_FOR: Duration = Duration::from_secs(30);

/// Relay side: who listens for which cookie.
#[derive(Default)]
struct Listeners {
    /// Cookie → the anonymous link registered for it, and its network.
    by_cookie: HashMap<[u8; 16], (PublicIdentity, [u8; 16])>,
    /// Each link's one cookie.
    by_link: HashMap<PublicIdentity, [u8; 16]>,
    /// Cookies per network, for [`MAX_LISTENERS_PER_NETWORK`].
    per_net: HashMap<[u8; 16], usize>,
}

impl Listeners {
    fn link(&self, cookie: &[u8; 16]) -> Option<PublicIdentity> {
        self.by_cookie.get(cookie).map(|(l, _)| *l)
    }

    /// Whether `link`, at network `net`, may register a cookie: what it
    /// holds now would be replaced, so it doesn't count.
    fn room(&self, link: &PublicIdentity, net: &[u8; 16]) -> bool {
        let old = self.by_link.get(link).and_then(|c| self.by_cookie.get(c));
        let all = self.by_cookie.len() - usize::from(old.is_some());
        let here = self.per_net.get(net).copied().unwrap_or(0)
            - usize::from(old.is_some_and(|(_, n)| n == net));
        all < MAX_LISTENERS && here < MAX_LISTENERS_PER_NETWORK
    }

    /// One cookie per link: a new one replaces the old.
    fn insert(&mut self, cookie: [u8; 16], link: PublicIdentity, net: [u8; 16]) {
        self.remove_link(&link);
        self.by_cookie.insert(cookie, (link, net));
        self.by_link.insert(link, cookie);
        *self.per_net.entry(net).or_default() += 1;
    }

    fn remove_link(&mut self, link: &PublicIdentity) {
        let Some(cookie) = self.by_link.remove(link) else {
            return;
        };
        if let Some((_, net)) = self.by_cookie.remove(&cookie)
            && let Some(n) = self.per_net.get_mut(&net)
        {
            *n -= 1;
            if *n == 0 {
                self.per_net.remove(&net);
            }
        }
    }
}

/// Relay tokens a meeting relay checks at once, off the async workers:
/// each costs pairings, and a burst of them mustn't stall every circuit,
/// directory and meeting point it serves.
const MAX_TOKEN_CHECKS_AT_ONCE: usize = 2;

pub(crate) struct MeetingState {
    /// Relay side: cookie → the anonymous link registered for it.
    listeners: Mutex<Listeners>,
    /// Relay side: `Listen` tokens being checked.
    checks: Arc<tokio::sync::Semaphore>,
    /// Our own meeting point and the link it rides on.
    own: Mutex<Option<(MeetingPoint, PublicIdentity)>>,
    /// `Listen`s waiting for their `Listening`.
    waiting: Mutex<HashMap<[u8; 16], oneshot::Sender<()>>>,
    /// Keep a meeting point whatever the NAT looks like (tests, and users
    /// who know they're behind a VPN).
    forced: AtomicBool,
    /// Wakes the loop: something changed that may call for a meeting point.
    kick: tokio::sync::Notify,
}

impl Default for MeetingState {
    fn default() -> Self {
        Self {
            listeners: Mutex::default(),
            checks: Arc::new(tokio::sync::Semaphore::new(MAX_TOKEN_CHECKS_AT_ONCE)),
            own: Mutex::default(),
            waiting: Mutex::default(),
            forced: AtomicBool::default(),
            kick: tokio::sync::Notify::default(),
        }
    }
}

impl Node {
    fn meet_state(&self) -> &MeetingState {
        &self.shared.meeting
    }

    // ----- Relay side -----

    /// A device on anonymous link `from` asks us to splice circuits that
    /// name `cookie` onto that link. Only volunteers listen. A new cookie
    /// takes a token (bound to the cookie); refreshing one is free.
    ///
    /// First come, first served: a cookie another link holds is never
    /// taken over. Cookies are public (records, handles and invites carry
    /// them), so anyone with a token could otherwise cut a device off from
    /// its meeting point and watch for its finders. Everything that can
    /// refuse a `Listen` is checked before the token, so a refused one
    /// spends nothing, and token checks share the per-network budget of
    /// paid CREATEs (each costs pairings).
    pub(crate) fn meeting_listen(
        &self,
        from: PublicIdentity,
        cookie: [u8; 16],
        token: Option<&[u8]>,
    ) {
        if !self.volunteering() {
            return;
        }
        let Some(net) = self
            .anon_addr(&from)
            .map(|a| crate::volunteer::network(a.ip()))
        else {
            return;
        };
        {
            let l = lock(&self.meet_state().listeners);
            match l.link(&cookie) {
                Some(p) if p == from => {
                    drop(l);
                    return self.onion_reply_listening(from, cookie);
                }
                Some(_) => return,
                None => {}
            }
            if !l.room(&from, &net) {
                return;
            }
        }
        let Some(t) = token else { return };
        if !self.token_check_allowed_from(net) {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            if self.accept_token(t, &cookie) {
                self.meeting_register(from, cookie, net);
            }
            return;
        };
        let (node, t) = (self.clone(), t.to_vec());
        rt.spawn(async move {
            let Ok(_turn) = node.meet_state().checks.clone().acquire_owned().await else {
                return;
            };
            let check = node.clone();
            let paid = tokio::task::spawn_blocking(move || check.accept_token(&t, &cookie))
                .await
                .unwrap_or(false);
            if paid {
                node.meeting_register(from, cookie, net);
            }
        });
    }

    /// Registers `cookie` for link `from` (paid for), if it still may be.
    fn meeting_register(&self, from: PublicIdentity, cookie: [u8; 16], net: [u8; 16]) {
        {
            let mut l = lock(&self.meet_state().listeners);
            if l.link(&cookie).is_some_and(|p| p != from) || !l.room(&from, &net) {
                return;
            }
            l.insert(cookie, from, net);
        }
        // The link may have gone while its token was checked.
        if self.anon_addr(&from).is_none() {
            lock(&self.meet_state().listeners).remove_link(&from);
            return;
        }
        self.onion_reply_listening(from, cookie);
    }

    fn onion_reply_listening(&self, to: PublicIdentity, cookie: [u8; 16]) {
        self.send_anon_msg(&to, &OnionMsg::Listening { cookie });
    }

    /// The link registered for `cookie`, if any.
    pub(crate) fn meeting_link(&self, cookie: &[u8; 16]) -> Option<PublicIdentity> {
        lock(&self.meet_state().listeners).link(cookie)
    }

    /// An anonymous link ended: whatever listened on it stops, and our own
    /// meeting point goes if it rode on it.
    pub(crate) fn meeting_link_closed(&self, peer: &PublicIdentity) {
        lock(&self.meet_state().listeners).remove_link(peer);
        let lost = {
            let mut own = lock(&self.meet_state().own);
            let lost = own.as_ref().is_some_and(|(_, l)| l == peer);
            if lost {
                *own = None;
            }
            lost
        };
        if lost {
            self.meeting_changed();
        }
    }

    /// Tests only: listens for `cookie` on `link`, at network `net`.
    #[cfg(test)]
    pub(crate) fn test_listener(&self, cookie: [u8; 16], link: PublicIdentity, net: [u8; 16]) {
        lock(&self.meet_state().listeners).insert(cookie, link, net);
    }

    /// Tests only: our meeting point rides on the link to `relay`.
    #[cfg(test)]
    pub(crate) fn test_own_meeting(&self, relay: PublicIdentity) {
        let point = MeetingPoint {
            relay: relay.fingerprint(),
            addr: "192.0.2.1:1".parse().unwrap(),
            cookie: [0; 16],
        };
        *lock(&self.meet_state().own) = Some((point, relay));
    }

    /// Whether `peer` is the relay end of the link our own meeting point
    /// rides on.
    pub(crate) fn own_meeting_link(&self, peer: &PublicIdentity) -> bool {
        lock(&self.meet_state().own)
            .as_ref()
            .is_some_and(|(_, l)| l == peer)
    }

    /// Whether the anonymous link with `peer` carries a meeting point
    /// (ours, or one we listen for), so it isn't closed for being idle.
    pub(crate) fn meeting_busy(&self, peer: &PublicIdentity) -> bool {
        self.own_meeting_link(peer)
            || lock(&self.meet_state().listeners)
                .by_link
                .contains_key(peer)
    }

    // ----- Device side -----

    /// The relay answered our `Listen`.
    pub(crate) fn meeting_listening(&self, _from: PublicIdentity, cookie: [u8; 16]) {
        if let Some(tx) = lock(&self.meet_state().waiting).remove(&cookie) {
            let _ = tx.send(());
        }
    }

    /// Keeps a meeting point whatever our NAT looks like (or stops).
    pub fn set_meeting_point(&self, on: bool) {
        self.meet_state().forced.store(on, Ordering::Relaxed);
        self.meet_state().kick.notify_one();
    }

    /// Looks again at whether we want a meeting point (our NAT or our
    /// relays changed).
    pub fn kick_meeting(&self) {
        self.meet_state().kick.notify_one();
    }

    /// Whether we want a meeting point: we can use volunteers, and either
    /// we never show an address (an anonymous identity), our NAT looks
    /// symmetric, or the user asked for one.
    fn wants_meeting(&self) -> bool {
        self.use_volunteers()
            && (self.meet_state().forced.load(Ordering::Relaxed)
                || self.shared.persona
                || (self.reach_enabled() && self.reachability().symmetric))
    }

    /// Our meeting points, for our records and invites.
    pub fn own_meetings(&self) -> Vec<MeetingPoint> {
        lock(&self.meet_state().own)
            .as_ref()
            .map(|(m, _)| *m)
            .into_iter()
            .collect()
    }

    /// Keeps our meeting point up while we want one.
    pub(crate) async fn meeting_loop(&self) {
        loop {
            if self.wants_meeting() {
                let own = *lock(&self.meet_state().own);
                match own {
                    // Refreshing keeps the link and its NAT mapping alive.
                    Some((m, link)) => {
                        if !self.listen_at(link, m.cookie, None).await {
                            self.meeting_link_closed(&link);
                        }
                    }
                    None => {
                        if let Err(e) = self.open_meeting().await {
                            self.emit(Event::ReachNote {
                                note: format!("no meeting point: {e}"),
                            });
                        }
                    }
                }
            } else if lock(&self.meet_state().own).take().is_some() {
                self.meeting_changed();
            }
            if !self.pause(KEEP_EVERY, &self.meet_state().kick).await {
                break;
            }
        }
    }

    async fn open_meeting(&self) -> Result<()> {
        let mut relays = self.volunteer_relays();
        relays.sort_by_key(|_| u64::from_le_bytes(random_bytes()));
        for r in relays.into_iter().filter(|r| self.can_pay(&r.identity)) {
            // A meeting point names an address, not a name to look up.
            let Some(addr) = r.addrs.iter().find_map(|a| a.parse::<SocketAddr>().ok()) else {
                continue;
            };
            // A throwaway identity: the relay never learns who listens.
            let Ok(link) = self
                .anon_dial(&addr.to_string(), Some(r.identity.fingerprint()), true)
                .await
            else {
                continue;
            };
            let cookie: [u8; 16] = random_bytes();
            let Some(token) = self.mint_token(&r.identity, &cookie) else {
                continue;
            };
            if self.listen_at(link, cookie, Some(token)).await {
                let point = MeetingPoint {
                    relay: r.identity.fingerprint(),
                    addr,
                    cookie,
                };
                *lock(&self.meet_state().own) = Some((point, link));
                self.emit(Event::ReachNote {
                    note: format!("meeting point at {}", r.identity.fingerprint()),
                });
                self.meeting_changed();
                return Ok(());
            }
        }
        Err(NetError::NoRoute(
            "no volunteer relay to meet at (subscribe to a directory)".into(),
        ))
    }

    /// Sends `Listen` for `cookie` over `link` and waits for the answer.
    async fn listen_at(
        &self,
        link: PublicIdentity,
        cookie: [u8; 16],
        token: Option<Vec<u8>>,
    ) -> bool {
        let (tx, rx) = oneshot::channel();
        lock(&self.meet_state().waiting).insert(cookie, tx);
        let sent = self.send_anon_msg(&link, &OnionMsg::Listen { cookie, token });
        let ok = sent && matches!(tokio::time::timeout(LISTEN_WAIT, rx).await, Ok(Ok(())));
        lock(&self.meet_state().waiting).remove(&cookie);
        ok
    }

    /// Our meeting point changed: records go out again with it.
    fn meeting_changed(&self) {
        self.republish_all();
    }

    // ----- Finder side -----

    /// Opens a session with `dest` at its meeting point `m`: through a
    /// volunteer relay we pay first when we can (so the meeting relay
    /// doesn't see our address), else straight from us to the meeting
    /// relay.
    pub async fn connect_meeting(
        &self,
        dest: Fingerprint,
        m: &MeetingPoint,
    ) -> Result<PublicIdentity> {
        if dest == self.identity().fingerprint() {
            return Err(NetError::NoRoute("ourselves".into()));
        }
        let relays = self.volunteer_relays();
        let meeting_relay = relays.iter().find(|r| r.identity.fingerprint() == m.relay);
        let pay_meeting = meeting_relay
            .filter(|r| self.can_pay(&r.identity))
            .map(|r| r.identity);
        let end = Hop {
            fp: dest,
            addr: None,
            volunteer: None,
            meet: Some(m.cookie),
        };
        let mut routes = Vec::new();
        let mut firsts: Vec<_> = relays
            .iter()
            .filter(|r| {
                r.identity.fingerprint() != m.relay
                    && r.identity.fingerprint() != dest
                    && self.can_pay(&r.identity)
            })
            .collect();
        firsts.sort_by_key(|_| u64::from_le_bytes(random_bytes()));
        for r1 in firsts.into_iter().take(2) {
            routes.push(OnionRoute {
                first: r1.identity,
                first_addr: Some(r1.addrs[0].clone()),
                hops: vec![
                    Hop {
                        fp: r1.identity.fingerprint(),
                        addr: None,
                        volunteer: Some(r1.identity),
                        meet: None,
                    },
                    Hop {
                        fp: m.relay,
                        addr: Some(m.addr.to_string()),
                        volunteer: pay_meeting,
                        meet: None,
                    },
                    end.clone(),
                ],
            });
        }
        // Straight to the meeting relay: it sees our address, but not who
        // we reach, and this works with no tokens at all. Its identity is
        // checked by the link's handshake against the fingerprint.
        if let Some(first) = meeting_relay.map(|r| r.identity).or_else(|| {
            self.contacts()
                .iter()
                .find(|c| c.fingerprint() == m.relay)
                .map(|c| c.key)
        }) {
            routes.push(OnionRoute {
                first,
                first_addr: Some(m.addr.to_string()),
                hops: vec![
                    Hop {
                        fp: m.relay,
                        addr: None,
                        volunteer: pay_meeting,
                        meet: None,
                    },
                    end,
                ],
            });
        } else if let Ok(first) = self
            .anon_dial(&m.addr.to_string(), Some(m.relay), true)
            .await
        {
            // A relay from someone else's directories: the link's
            // handshake tells us its identity, checked against the
            // fingerprint.
            routes.push(OnionRoute {
                first,
                first_addr: Some(m.addr.to_string()),
                hops: vec![
                    Hop {
                        fp: m.relay,
                        addr: None,
                        volunteer: None,
                        meet: None,
                    },
                    end,
                ],
            });
        }
        let mut last = NetError::NoRoute(format!("{dest} (meeting point)"));
        for route in routes {
            match tokio::time::timeout(MEET_FOR, self.meet_route(&route)).await {
                Ok(Ok(p)) if p.fingerprint() == dest => {
                    self.emit(Event::ReachNote {
                        note: format!("met {dest} at {}", m.relay),
                    });
                    return Ok(p);
                }
                Ok(Ok(_)) => last = NetError::NoRoute("the meeting point led elsewhere".into()),
                Ok(Err(e)) => last = e,
                Err(_) => last = NetError::Timeout,
            }
        }
        Err(last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use threnody_core::AppMessage;
    use threnody_core::credential::{self, Issuer, RELAY_SCHEMA, RelayToken, Request};

    fn relay(dir: &tempfile::TempDir) -> Node {
        let home = threnody_core::store::Home::new(dir.path().join("r"));
        let identity = home.create_identity(None).unwrap();
        let (r, _) = Node::new(crate::NodeConfig {
            home,
            identity,
            policy: crate::AcceptPolicy::Anyone,
            constant_rate: None,
            tunnel_port: None,
        })
        .unwrap();
        r.set_volunteer(Some(vec!["127.0.0.1:7450".into()]))
            .unwrap();
        r
    }

    /// Tokens for relay `r`, bound to a cookie, from a directory it trusts.
    fn wallet(r: &Node) -> impl Fn(u16, &[u8; 16]) -> Vec<u8> {
        let issuer = Issuer::new(&threnody_core::Identity::generate(), 0).unwrap();
        r.trust_issuer(issuer.key().clone());
        let today = credential::day(threnody_core::now_ms());
        let req = Request::new().unwrap();
        let issued = issuer
            .issue(&req.commitment, RELAY_SCHEMA, &Vec::new(), today)
            .unwrap();
        let cred = req.finish(issuer.key(), &issued).unwrap();
        let me = r.identity();
        move |slot, cookie| {
            RelayToken::new(&cred, &me, today, slot, cookie)
                .unwrap()
                .encode()
                .unwrap()
        }
    }

    fn listening(rx: &mut crate::budget::Receiver<AppMessage>) -> Option<[u8; 16]> {
        while let Some(m) = rx.try_recv() {
            if let AppMessage::Onion(b) = m
                && let Ok(OnionMsg::Listening { cookie }) = OnionMsg::decode(&b)
            {
                return Some(cookie);
            }
        }
        None
    }

    /// Lets a token check that wrongly went ahead finish.
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    /// The relay's answer, once its token check is done.
    async fn answered(rx: &mut crate::budget::Receiver<AppMessage>) -> Option<[u8; 16]> {
        for _ in 0..100 {
            if let Some(c) = listening(rx) {
                return Some(c);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        None
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_cookie_is_never_taken_over() {
        let dir = tempfile::tempdir().unwrap();
        let r = relay(&dir);
        let token = wallet(&r);
        let cookie = [7u8; 16];
        let owner = threnody_core::Identity::generate().public();
        let mut ours = r.fake_anon_link(owner, "192.0.2.1:1".parse().unwrap());
        r.meeting_listen(owner, cookie, Some(&token(0, &cookie)));
        assert_eq!(answered(&mut ours).await, Some(cookie));
        // Someone who read the cookie in a record, with a token of its
        // own, from another link: refused, and its token isn't spent.
        let thief = threnody_core::Identity::generate().public();
        let mut theirs = r.fake_anon_link(thief, "198.51.100.1:1".parse().unwrap());
        let stolen = token(1, &cookie);
        r.meeting_listen(thief, cookie, Some(&stolen));
        settle().await;
        assert_eq!(listening(&mut theirs), None);
        assert_eq!(r.meeting_link(&cookie), Some(owner));
        assert!(!r.meeting_busy(&thief));
        // The owner's free refresh is still answered.
        r.meeting_listen(owner, cookie, None);
        assert_eq!(listening(&mut ours), Some(cookie));
        assert!(
            r.accept_token(&stolen, &cookie),
            "the refused token was spent"
        );
        // Once the owner's link goes, the cookie is free again.
        r.meeting_link_closed(&owner);
        assert_eq!(r.meeting_link(&cookie), None);
        r.meeting_listen(thief, cookie, Some(&token(2, &cookie)));
        assert_eq!(answered(&mut theirs).await, Some(cookie));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_full_relay_refuses_before_spending_the_token() {
        let dir = tempfile::tempdir().unwrap();
        let r = relay(&dir);
        let token = wallet(&r);
        // One network's share of the relay is taken.
        let net = crate::volunteer::network("192.0.2.1".parse().unwrap());
        {
            let mut l = lock(&r.meet_state().listeners);
            for i in 0..MAX_LISTENERS_PER_NETWORK {
                let link = threnody_core::Identity::generate().public();
                l.insert([i as u8; 16], link, net);
            }
        }
        let late = threnody_core::Identity::generate().public();
        let mut rx = r.fake_anon_link(late, "192.0.2.200:1".parse().unwrap());
        let cookie = [200u8; 16];
        let t = token(0, &cookie);
        r.meeting_listen(late, cookie, Some(&t));
        settle().await;
        assert_eq!(listening(&mut rx), None);
        assert!(
            r.accept_token(&t, &cookie),
            "a refused Listen spent its token"
        );
        // Another network still has room.
        let other = threnody_core::Identity::generate().public();
        let mut rx = r.fake_anon_link(other, "198.51.100.1:1".parse().unwrap());
        r.meeting_listen(other, cookie, Some(&token(1, &cookie)));
        assert_eq!(answered(&mut rx).await, Some(cookie));
        // A link replacing its own cookie needs no more room.
        let fresh = [201u8; 16];
        r.meeting_listen(other, fresh, Some(&token(2, &fresh)));
        assert_eq!(answered(&mut rx).await, Some(fresh));
        assert_eq!(r.meeting_link(&cookie), None);
        let l = lock(&r.meet_state().listeners);
        assert_eq!(l.by_cookie.len(), MAX_LISTENERS_PER_NETWORK + 1);
        assert_eq!(l.per_net.values().sum::<usize>(), l.by_cookie.len());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn listen_tokens_share_the_networks_check_budget() {
        let dir = tempfile::tempdir().unwrap();
        let r = relay(&dir);
        let net = crate::volunteer::network("192.0.2.1".parse().unwrap());
        // Paid CREATEs from that network used up this minute's checks.
        while r.token_check_allowed_from(net) {}
        let token = wallet(&r);
        let link = threnody_core::Identity::generate().public();
        let mut rx = r.fake_anon_link(link, "192.0.2.9:1".parse().unwrap());
        let cookie = [3u8; 16];
        let t = token(0, &cookie);
        r.meeting_listen(link, cookie, Some(&t));
        settle().await;
        assert_eq!(listening(&mut rx), None);
        assert!(r.accept_token(&t, &cookie), "checked past the budget");
    }
}
