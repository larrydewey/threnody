//! Credentials between peers (Appendix O): issuing them, asking for them,
//! and presenting them.
//!
//! Any identity can issue credentials on attributes it vouches for. The
//! holder keeps them and later proves chosen attributes to someone else,
//! who learns those attributes, the issuer and a pseudonym that is stable
//! for that verifier only. Proofs are bound to the session they travel in,
//! so a verifier can't show them to a third party as fresh.
//!
//! Every step that gives something away waits for the user: accepting an
//! offer, and presenting.

use std::collections::HashMap;

use threnody_core::credential::{
    self, CredMsg, Credential, Issued, Issuer, IssuerKey, PEER_ISSUER_GENERATION, Presentation,
    Request, Verified,
};
use threnody_core::crypto::random_bytes;
use threnody_core::message::FEATURE_CREDENTIALS;
use threnody_core::persona::{Profile, check_profile};
use threnody_core::{AppMessage, Fingerprint, PublicIdentity, now_ms};

use crate::error::{NetError, Result};
use crate::node::{Event, Node, lock};

const STATE: &str = "credentials";
/// The issuer key each issuer has shown us, as holder or verifier.
const ISSUERS_STATE: &str = "credential-issuers";
/// How many issuers' keys are remembered (the oldest go first).
const MAX_ISSUERS: usize = 1024;
/// Exchanges waiting for the user or the peer, per kind.
const MAX_PENDING: usize = 64;
/// Of those waiting for the user, from one peer.
const MAX_PENDING_PER_PEER: usize = 8;

/// A held credential, as apps show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialInfo {
    pub id: u64,
    pub issuer: Fingerprint,
    pub schema: String,
    pub attributes: Profile,
    pub expires_day: u32,
}

/// A request from a peer for a presentation, waiting for the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialAsk {
    pub id: u64,
    pub peer: PublicIdentity,
    pub schema: String,
    pub keys: Vec<String>,
}

/// An offer from a peer, waiting for the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialOffer {
    pub id: u64,
    pub peer: PublicIdentity,
    pub issuer: Fingerprint,
    pub schema: String,
    pub attributes: Profile,
    pub expires_day: u32,
}

#[derive(Default)]
pub(crate) struct CredState {
    held: Vec<Credential>,
    /// Offers we made: id -> (peer, schema, attributes, expiry).
    offered: HashMap<u64, (PublicIdentity, String, Profile, u32)>,
    /// Offers made to us, waiting for the user.
    offers: HashMap<u64, (CredentialOffer, IssuerKey)>,
    /// Offers we accepted: id -> (the offer, our secrets, its key).
    requested: HashMap<u64, (CredentialOffer, Request, IssuerKey)>,
    /// Presentations we asked for: id -> (peer, schema, keys, nonce).
    asked: HashMap<u64, (PublicIdentity, String, Vec<String>, [u8; 32])>,
    /// Requests for our presentations, waiting for the user.
    asks: HashMap<u64, (CredentialAsk, [u8; 32])>,
    /// The key each issuer has shown us (offering, or in a presentation),
    /// oldest first: an issuer has one key between peers, so another one
    /// can only be meant to tell its holders apart.
    issuers: Vec<(PublicIdentity, [u8; 32])>,
}

/// Why a key is refused under the one-key rule.
const OTHER_GENERATION: &str = "the issuer used a key other than its peer credential key: \
     a key of its own for one holder would let the issuer recognise their presentations";
const OTHER_KEY: &str = "the issuer has used another key before: \
     a key of its own for one holder would let the issuer recognise their presentations";

impl CredState {
    /// The key `issuer` has shown us: that of a credential we hold from
    /// it, or the one remembered.
    fn issuer_id(&self, issuer: &PublicIdentity) -> Option<[u8; 32]> {
        self.held
            .iter()
            .find(|c| c.key.identity == *issuer)
            .map(|c| c.key.id())
            .or_else(|| {
                self.issuers
                    .iter()
                    .find(|(i, _)| i == issuer)
                    .map(|(_, id)| *id)
            })
    }

    /// Checks `key` against the one-key rule for peer credentials (Appendix
    /// O): the peer generation, and the key its issuer showed us before.
    fn check_issuer(&self, key: &IssuerKey) -> std::result::Result<(), &'static str> {
        if key.generation != PEER_ISSUER_GENERATION {
            return Err(OTHER_GENERATION);
        }
        match self.issuer_id(&key.identity) {
            Some(id) if id != key.id() => Err(OTHER_KEY),
            _ => Ok(()),
        }
    }

    /// Checks `key` and remembers it if it is its issuer's first; whether
    /// anything changed (to save).
    fn pin_issuer(&mut self, key: &IssuerKey) -> std::result::Result<bool, &'static str> {
        self.check_issuer(key)?;
        if self.issuers.iter().any(|(i, _)| *i == key.identity) {
            return Ok(false);
        }
        if self.issuers.len() >= MAX_ISSUERS {
            self.issuers.remove(0);
        }
        self.issuers.push((key.identity, key.id()));
        Ok(true)
    }
}

fn encode_issuers(issuers: &[(PublicIdentity, [u8; 32])]) -> threnody_core::Result<Vec<u8>> {
    threnody_core::cbor::to_vec(16 + issuers.len() * 70, |e| {
        e.array_len(issuers.len())?;
        for (who, id) in issuers {
            e.array_len(2)?.bytes(who.as_bytes())?.bytes(id)?;
        }
        Ok(())
    })
}

fn decode_issuers(b: &[u8]) -> threnody_core::Result<Vec<(PublicIdentity, [u8; 32])>> {
    let mut d = const_cbor::Decoder::new(b);
    let n = d.array_len()?;
    let mut out = Vec::new();
    for _ in 0..n {
        if d.array_len()? != 2 {
            return Err(threnody_core::Error::Malformed("credential issuer"));
        }
        let who = <[u8; 32]>::try_from(d.bytes()?);
        let id = <[u8; 32]>::try_from(d.bytes()?);
        if let (Ok(who), Ok(id)) = (who, id)
            && let Ok(who) = PublicIdentity::from_bytes(&who)
            && out.len() < MAX_ISSUERS
        {
            out.push((who, id));
        }
    }
    threnody_core::cbor::finish(&d)?;
    Ok(out)
}

fn encode_held(held: &[Credential]) -> threnody_core::Result<Vec<u8>> {
    let raw = held
        .iter()
        .map(Credential::encode)
        .collect::<threnody_core::Result<Vec<_>>>()?;
    threnody_core::cbor::to_vec(64 + raw.iter().map(|r| r.len() + 8).sum::<usize>(), |e| {
        e.array_len(raw.len())?;
        for r in &raw {
            e.bytes(r)?;
        }
        Ok(())
    })
}

fn decode_held(b: &[u8]) -> threnody_core::Result<Vec<Credential>> {
    let mut d = const_cbor::Decoder::new(b);
    let n = d.array_len()?;
    let mut out = Vec::new();
    for _ in 0..n {
        if let Ok(c) = Credential::decode(d.bytes()?) {
            out.push(c);
        }
    }
    threnody_core::cbor::finish(&d)?;
    Ok(out)
}

fn new_id() -> u64 {
    u64::from_le_bytes(random_bytes())
}

impl Node {
    pub(crate) fn load_credentials(&self) {
        let home = &self.shared.home;
        let mut st = lock(&self.shared.creds);
        if let Ok(Some(b)) = home.load_state(self.identity_ref(), STATE) {
            st.held = decode_held(&b).unwrap_or_default();
        }
        if let Ok(Some(b)) = home.load_state(self.identity_ref(), ISSUERS_STATE) {
            st.issuers = decode_issuers(&b).unwrap_or_default();
        }
    }

    fn save_credentials(&self) {
        let bytes = encode_held(&lock(&self.shared.creds).held);
        self.shared.save_state(STATE, bytes);
    }

    fn save_issuers(&self) {
        let bytes = encode_issuers(&lock(&self.shared.creds).issuers);
        self.shared.save_state(ISSUERS_STATE, bytes);
    }

    fn cred_send(&self, peer: &PublicIdentity, m: &CredMsg) -> Result<()> {
        if !self.supports(peer, FEATURE_CREDENTIALS) {
            return Err(NetError::NotAllowed(
                "their app doesn't support credentials yet".into(),
            ));
        }
        self.send(peer, AppMessage::Credential(m.encode()?))
    }

    /// Our issuer key (for this identity).
    pub fn issuer_key(&self) -> Result<IssuerKey> {
        Ok(self.issuer()?.key().clone())
    }

    fn issuer(&self) -> threnody_core::Result<Issuer> {
        Issuer::new(self.identity_ref(), PEER_ISSUER_GENERATION)
    }

    /// Offers `peer` a credential on `attributes`, issued by us, valid
    /// through the end of the month `expires_day` (days since 1970) falls
    /// in: every presentation shows the expiry, so a day of its own would
    /// tell us which holder is presenting. Returns the exchange id.
    pub fn offer_credential(
        &self,
        peer: &PublicIdentity,
        schema: &str,
        attributes: Profile,
        expires_day: u32,
    ) -> Result<u64> {
        check_profile(&attributes)?;
        let expires_day = credential::end_of_month(expires_day);
        let id = new_id();
        let key = self.issuer_key()?.encode()?;
        self.cred_send(
            peer,
            &CredMsg::Offer {
                id,
                key,
                schema: schema.to_owned(),
                attributes: attributes.clone(),
                expires_day,
            },
        )?;
        let mut st = lock(&self.shared.creds);
        if st.offered.len() >= MAX_PENDING {
            let oldest = st.offered.keys().next().copied();
            if let Some(k) = oldest {
                st.offered.remove(&k);
            }
        }
        st.offered
            .insert(id, (*peer, schema.to_owned(), attributes, expires_day));
        Ok(id)
    }

    /// Offers waiting for the user.
    pub fn credential_offers(&self) -> Vec<CredentialOffer> {
        lock(&self.shared.creds)
            .offers
            .values()
            .map(|(o, _)| o.clone())
            .collect()
    }

    /// Accepts an offer: asks the issuer to sign, with our secrets hidden.
    pub fn accept_credential_offer(&self, id: u64) -> Result<()> {
        let (offer, key) = lock(&self.shared.creds)
            .offers
            .remove(&id)
            .ok_or_else(|| NetError::NotAllowed("no such offer".into()))?;
        let req = Request::new()?;
        self.cred_send(
            &offer.peer,
            &CredMsg::Request {
                id,
                commitment: req.commitment.clone(),
            },
        )?;
        lock(&self.shared.creds)
            .requested
            .insert(id, (offer, req, key));
        Ok(())
    }

    /// Declines an offer or a request for a presentation.
    pub fn decline_credential(&self, id: u64) -> Result<()> {
        let peer = {
            let mut st = lock(&self.shared.creds);
            st.offers
                .remove(&id)
                .map(|(o, _)| o.peer)
                .or_else(|| st.asks.remove(&id).map(|(a, _)| a.peer))
        };
        match peer {
            Some(p) => self.cred_send(&p, &CredMsg::Decline { id }),
            None => Err(NetError::NotAllowed("nothing to decline".into())),
        }
    }

    /// The credentials we hold.
    pub fn credentials(&self) -> Vec<CredentialInfo> {
        lock(&self.shared.creds)
            .held
            .iter()
            .map(|c| CredentialInfo {
                id: c.id(),
                issuer: c.key.identity.fingerprint(),
                schema: c.header.schema.clone(),
                attributes: c.attributes.clone(),
                expires_day: c.header.expires_day,
            })
            .collect()
    }

    pub fn delete_credential(&self, id: u64) -> bool {
        let removed = {
            let mut st = lock(&self.shared.creds);
            let before = st.held.len();
            st.held.retain(|c| c.id() != id);
            st.held.len() != before
        };
        if removed {
            self.save_credentials();
        }
        removed
    }

    /// Asks `peer` to prove the attributes `keys` of a `schema` credential.
    pub fn ask_credential(
        &self,
        peer: &PublicIdentity,
        schema: &str,
        keys: Vec<String>,
    ) -> Result<u64> {
        let id = new_id();
        let nonce: [u8; 32] = random_bytes();
        self.cred_send(
            peer,
            &CredMsg::Ask {
                id,
                schema: schema.to_owned(),
                keys: keys.clone(),
                nonce,
            },
        )?;
        lock(&self.shared.creds)
            .asked
            .insert(id, (*peer, schema.to_owned(), keys, nonce));
        Ok(id)
    }

    /// Requests for our presentations waiting for the user.
    pub fn credential_asks(&self) -> Vec<CredentialAsk> {
        lock(&self.shared.creds)
            .asks
            .values()
            .map(|(a, _)| a.clone())
            .collect()
    }

    /// Answers request `id` with a proof of `disclose` from credential
    /// `credential` (by its id). Only keys the peer asked for are shown.
    pub fn present_credential(&self, id: u64, credential: u64, disclose: &[String]) -> Result<()> {
        let (ask, nonce) = lock(&self.shared.creds)
            .asks
            .remove(&id)
            .ok_or_else(|| NetError::NotAllowed("no such request".into()))?;
        let session = self
            .sessions()
            .into_iter()
            .find(|s| s.peer == ask.peer)
            .ok_or(NetError::Closed)?
            .session_id;
        let (key, presentation) = {
            let st = lock(&self.shared.creds);
            let cred = st
                .held
                .iter()
                .find(|c| c.id() == credential)
                .ok_or_else(|| NetError::NotAllowed("no such credential".into()))?;
            if cred.header.schema != ask.schema {
                return Err(NetError::NotAllowed(
                    "that credential has another schema".into(),
                ));
            }
            // One its issuer marked as ours alone would give us away.
            if cred.key.generation != PEER_ISSUER_GENERATION
                || st.issuer_id(&cred.key.identity) != Some(cred.key.id())
            {
                return Err(NetError::NotAllowed(OTHER_KEY.into()));
            }
            let shown: Vec<&str> = disclose
                .iter()
                .filter(|k| ask.keys.contains(k))
                .map(String::as_str)
                .collect();
            let p = cred.present(
                &shown,
                &credential::peer_context(&ask.peer),
                &credential::presentation_binding(&session, &nonce),
            )?;
            (cred.key.encode()?, p.encode()?)
        };
        self.cred_send(
            &ask.peer,
            &CredMsg::Proof {
                id,
                key,
                presentation,
            },
        )
    }

    /// A credential message from `peer` (a session).
    pub(crate) fn on_credential(&self, peer: PublicIdentity, payload: &[u8]) {
        let Ok(msg) = CredMsg::decode(payload) else {
            return;
        };
        match msg {
            CredMsg::Offer {
                id,
                key,
                schema,
                attributes,
                expires_day,
            } => {
                // Only from the peer itself: an offer names the issuer.
                let Ok(key) = IssuerKey::decode(&key) else {
                    return;
                };
                if key.identity != peer {
                    return;
                }
                let offer = CredentialOffer {
                    id,
                    peer,
                    issuer: key.identity.fingerprint(),
                    schema,
                    attributes,
                    expires_day,
                };
                if !self.may_wait(&peer) {
                    let _ = self.cred_send(&peer, &CredMsg::Decline { id });
                    return;
                }
                // The one key this issuer has: a key of its own for us would
                // mark every presentation of the credential as ours.
                let taken = {
                    let mut st = lock(&self.shared.creds);
                    let theirs = st.offers.values().filter(|(o, _)| o.peer == peer).count();
                    let room = st.offers.len() < MAX_PENDING && theirs < MAX_PENDING_PER_PEER;
                    match st.pin_issuer(&key) {
                        Ok(pinned) if room => {
                            st.offers.insert(id, (offer.clone(), key));
                            Ok(pinned)
                        }
                        Ok(pinned) => Err((pinned, None)),
                        Err(why) => Err((false, Some(why))),
                    }
                };
                if matches!(taken, Ok(true) | Err((true, _))) {
                    self.save_issuers();
                }
                if let Err((_, why)) = taken {
                    let _ = self.cred_send(&peer, &CredMsg::Decline { id });
                    if let Some(why) = why {
                        self.emit(Event::CredentialFailed {
                            peer,
                            id,
                            reason: why.into(),
                        });
                    }
                    return;
                }
                self.emit(Event::CredentialOffered { offer });
            }
            CredMsg::Request { id, commitment } => {
                let offer = {
                    let mut st = lock(&self.shared.creds);
                    match st.offered.get(&id) {
                        Some((p, ..)) if *p == peer => st.offered.remove(&id),
                        _ => None,
                    }
                };
                let Some((_, schema, attributes, expires)) = offer else {
                    return;
                };
                let issued = self
                    .issuer()
                    .and_then(|i| i.issue(&commitment, &schema, &attributes, expires))
                    .and_then(|i| i.encode());
                if let Ok(issued) = issued {
                    let _ = self.cred_send(&peer, &CredMsg::Issued { id, issued });
                }
            }
            CredMsg::Issued { id, issued } => {
                let pending = {
                    let mut st = lock(&self.shared.creds);
                    match st.requested.get(&id) {
                        Some((o, ..)) if o.peer == peer => st.requested.remove(&id),
                        _ => None,
                    }
                };
                let Some((offer, req, key)) = pending else {
                    return;
                };
                let cred = Issued::decode(&issued).and_then(|i| req.finish(&key, &i));
                // Exactly what the user accepted: another expiry, schema or
                // a hidden extra attribute shows in every presentation, so
                // the issuer could tell this holder's apart.
                let cred = cred.and_then(|c| {
                    let same = c.header.schema == offer.schema
                        && c.header.expires_day == offer.expires_day
                        && c.attributes == offer.attributes
                        && c.key.generation == PEER_ISSUER_GENERATION;
                    same.then_some(c).ok_or(threnody_core::Error::Malformed(
                        "the issuer signed something other than its offer",
                    ))
                });
                match cred {
                    Ok(cred) => {
                        let schema = cred.header.schema.clone();
                        lock(&self.shared.creds).held.push(cred);
                        self.save_credentials();
                        self.emit(Event::CredentialReceived { peer, schema });
                    }
                    Err(e) => self.emit(Event::CredentialFailed {
                        peer,
                        id,
                        reason: e.to_string(),
                    }),
                }
            }
            CredMsg::Decline { id } => {
                let mine = {
                    let mut st = lock(&self.shared.creds);
                    let a = st.offered.remove(&id).is_some();
                    let b = st.asked.remove(&id).is_some();
                    a || b
                };
                if mine {
                    self.emit(Event::CredentialFailed {
                        peer,
                        id,
                        reason: "declined".into(),
                    });
                }
            }
            CredMsg::Ask {
                id,
                schema,
                keys,
                nonce,
            } => {
                let ask = CredentialAsk {
                    id,
                    peer,
                    schema,
                    keys,
                };
                let taken = self.may_wait(&peer) && {
                    let mut st = lock(&self.shared.creds);
                    let theirs = st.asks.values().filter(|(a, _)| a.peer == peer).count();
                    let room = st.asks.len() < MAX_PENDING && theirs < MAX_PENDING_PER_PEER;
                    if room {
                        st.asks.insert(id, (ask.clone(), nonce));
                    }
                    room
                };
                if !taken {
                    let _ = self.cred_send(&peer, &CredMsg::Decline { id });
                    return;
                }
                self.emit(Event::CredentialAsked { ask });
            }
            CredMsg::Proof {
                id,
                key,
                presentation,
            } => {
                let asked = {
                    let mut st = lock(&self.shared.creds);
                    match st.asked.get(&id) {
                        Some((p, ..)) if *p == peer => st.asked.remove(&id),
                        _ => None,
                    }
                };
                let Some((_, schema, keys, nonce)) = asked else {
                    return;
                };
                let result = self.check_proof(&peer, &key, &presentation, &schema, &keys, &nonce);
                match result {
                    Ok(verified) => self.emit(Event::CredentialPresented { peer, id, verified }),
                    Err(reason) => self.emit(Event::CredentialFailed { peer, id, reason }),
                }
            }
        }
    }

    /// Whether an offer or ask from `peer` may wait for the user: only
    /// from someone whose messages are accepted. A stranger's would show
    /// past the message-request gate, one notification each. Anything
    /// turned away is declined, so the peer hears of it.
    fn may_wait(&self, peer: &PublicIdentity) -> bool {
        self.is_accepted(peer)
    }

    fn check_proof(
        &self,
        peer: &PublicIdentity,
        key: &[u8],
        presentation: &[u8],
        schema: &str,
        keys: &[String],
        nonce: &[u8; 32],
    ) -> std::result::Result<Verified, String> {
        let key = IssuerKey::decode(key).map_err(|e| e.to_string())?;
        // Under any key but its issuer's one, the issuer (or verifiers
        // comparing notes) could tell which holder presented.
        lock(&self.shared.creds).check_issuer(&key)?;
        let p = Presentation::decode(presentation).map_err(|e| e.to_string())?;
        let session = self
            .sessions()
            .into_iter()
            .find(|s| s.peer == *peer)
            .ok_or("the session ended")?
            .session_id;
        let v = p
            .verify(
                &key,
                &credential::peer_context(&self.identity()),
                &credential::presentation_binding(&session, nonce),
                now_ms(),
            )
            .map_err(|e| format!("invalid proof: {e}"))?;
        if v.schema != schema {
            return Err("a credential of another schema".into());
        }
        if v.attributes.iter().any(|(k, _)| !keys.contains(k)) {
            return Err("showed attributes nobody asked for".into());
        }
        if lock(&self.shared.creds).pin_issuer(&key)? {
            self.save_issuers();
        }
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_node(dir: &tempfile::TempDir) -> Node {
        let home = threnody_core::store::Home::new(dir.path().join("n"));
        let identity = home.create_identity(None).unwrap();
        Node::new(crate::NodeConfig {
            home,
            identity,
            policy: crate::AcceptPolicy::Anyone,
            constant_rate: None,
            tunnel_port: None,
        })
        .unwrap()
        .0
    }

    fn offer(from: &threnody_core::Identity, id: u64) -> Vec<u8> {
        offer_under(from, PEER_ISSUER_GENERATION, id)
    }

    fn offer_under(from: &threnody_core::Identity, generation: u32, id: u64) -> Vec<u8> {
        CredMsg::Offer {
            id,
            key: Issuer::new(from, generation)
                .unwrap()
                .key()
                .encode()
                .unwrap(),
            schema: "example/member/1".into(),
            attributes: vec![("member".into(), "yes".into())],
            expires_day: 99_999,
        }
        .encode()
        .unwrap()
    }

    fn ask(id: u64) -> Vec<u8> {
        CredMsg::Ask {
            id,
            schema: "example/member/1".into(),
            keys: vec!["member".into()],
            nonce: [0; 32],
        }
        .encode()
        .unwrap()
    }

    async fn next(
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<Event>,
        pred: impl Fn(&Event) -> bool,
    ) -> Event {
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            loop {
                let e = rx.recv().await.expect("event stream open");
                if pred(&e) {
                    return e;
                }
            }
        })
        .await
        .expect("expected event did not arrive")
    }

    #[tokio::test]
    async fn holders_take_only_what_was_offered() {
        let dir = tempfile::tempdir().unwrap();
        let open = |name: &str| {
            let home = threnody_core::store::Home::new(dir.path().join(name));
            let identity = home.create_identity(None).unwrap();
            Node::new(crate::NodeConfig {
                home,
                identity,
                policy: crate::AcceptPolicy::Anyone,
                constant_rate: None,
                tunnel_port: None,
            })
            .unwrap()
        };
        let (issuer, mut irx) = open("issuer");
        let (holder, mut hrx) = open("holder");
        let addr = holder.listen("127.0.0.1:0").await.unwrap().to_string();
        let hid = issuer.connect(&addr, None).await.unwrap();
        holder.accept_contact(&issuer.identity());
        // Features are exchanged in the first messages: wait for them (a
        // fixed pause is too short on a busy machine).
        let iid = issuer.identity();
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            while !(issuer.supports(&hid, FEATURE_CREDENTIALS)
                && holder.supports(&iid, FEATURE_CREDENTIALS))
            {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("features exchanged");
        let attrs = vec![("member".to_owned(), "yes".to_owned())];
        let today = credential::day(now_ms());
        for tamper in [
            |o: &mut (PublicIdentity, String, Profile, u32)| o.3 += 1,
            |o: &mut (PublicIdentity, String, Profile, u32)| o.1.push('2'),
            |o: &mut (PublicIdentity, String, Profile, u32)| o.2.push(("x".into(), "1".into())),
        ] {
            let id = issuer
                .offer_credential(&hid, "example/member/1", attrs.clone(), today + 30)
                .unwrap();
            // The issuer signs something other than what it offered: a
            // different expiry or a hidden attribute could mark this
            // holder's presentations.
            tamper(lock(&issuer.shared.creds).offered.get_mut(&id).unwrap());
            next(&mut hrx, |e| matches!(e, Event::CredentialOffered { .. })).await;
            holder.accept_credential_offer(id).unwrap();
            next(&mut hrx, |e| {
                matches!(
                    e,
                    Event::CredentialFailed { .. } | Event::CredentialReceived { .. }
                )
            })
            .await;
            assert!(holder.credentials().is_empty());
        }
        let id = issuer
            .offer_credential(&hid, "example/member/1", attrs.clone(), today + 30)
            .unwrap();
        next(&mut hrx, |e| matches!(e, Event::CredentialOffered { .. })).await;
        holder.accept_credential_offer(id).unwrap();
        next(&mut hrx, |e| matches!(e, Event::CredentialReceived { .. })).await;
        assert_eq!(holder.credentials().len(), 1);
        // Expiries are whole months, so they don't tell holders apart.
        let held = &holder.credentials()[0];
        assert_eq!(held.expires_day, credential::end_of_month(today + 30));
        let _ = &mut irx;
    }

    #[test]
    fn an_issuer_has_one_key_between_peers() {
        let dir = tempfile::tempdir().unwrap();
        let node = test_node(&dir);
        let friend = threnody_core::Identity::generate();
        node.accept_contact(&friend.public());
        // A key of another generation is a key of its own for us.
        node.on_credential(friend.public(), &offer_under(&friend, 7, 1));
        assert!(node.credential_offers().is_empty());
        // The peer key is taken, and remembered.
        node.on_credential(friend.public(), &offer(&friend, 2));
        assert_eq!(node.credential_offers().len(), 1);
        let key = Issuer::new(&friend, PEER_ISSUER_GENERATION)
            .unwrap()
            .key()
            .clone();
        let st = lock(&node.shared.creds);
        assert_eq!(st.issuer_id(&friend.public()), Some(key.id()));
        drop(st);
        // Remembered, it outlasts a restart.
        let saved = node
            .shared
            .home
            .load_state(node.identity_ref(), ISSUERS_STATE)
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_issuers(&saved).unwrap(),
            vec![(friend.public(), key.id())]
        );
        // An issuer that showed us another key before (made up here: an
        // identity can sign any number of generation-0 bundles) is refused,
        // as holder and as verifier.
        lock(&node.shared.creds).issuers[0].1 = [7; 32];
        node.on_credential(friend.public(), &offer(&friend, 3));
        assert_eq!(node.credential_offers().len(), 1);
        let st = lock(&node.shared.creds);
        assert_eq!(st.check_issuer(&key), Err(OTHER_KEY));
        let other = Issuer::new(&friend, 1).unwrap().key().clone();
        assert_eq!(st.check_issuer(&other), Err(OTHER_GENERATION));
    }

    #[test]
    fn remembered_issuers_are_bounded() {
        let mut st = CredState::default();
        let fake = threnody_core::Identity::generate().public();
        st.issuers = vec![(fake, [1; 32]); MAX_ISSUERS];
        let issuer = threnody_core::Identity::generate();
        let key = Issuer::new(&issuer, PEER_ISSUER_GENERATION)
            .unwrap()
            .key()
            .clone();
        assert_eq!(st.pin_issuer(&key), Ok(true));
        assert_eq!(st.pin_issuer(&key), Ok(false));
        assert_eq!(st.issuers.len(), MAX_ISSUERS);
        assert_eq!(st.issuers.last(), Some(&(issuer.public(), key.id())));
        let back = decode_issuers(&encode_issuers(&st.issuers).unwrap()).unwrap();
        assert_eq!(back, st.issuers);
    }

    #[tokio::test]
    async fn offers_and_asks_wait_only_from_accepted_peers_and_only_so_many() {
        let dir = tempfile::tempdir().unwrap();
        let node = test_node(&dir);
        // A stranger's offers and asks are message requests' business.
        let stranger = threnody_core::Identity::generate();
        node.on_credential(stranger.public(), &offer(&stranger, 1));
        node.on_credential(stranger.public(), &ask(2));
        assert!(node.credential_offers().is_empty());
        assert!(node.credential_asks().is_empty());
        // An accepted peer can't take every slot either.
        let friend = threnody_core::Identity::generate();
        node.accept_contact(&friend.public());
        for id in 0..100 {
            node.on_credential(friend.public(), &offer(&friend, 10 + id));
            node.on_credential(friend.public(), &ask(1000 + id));
        }
        assert_eq!(node.credential_offers().len(), MAX_PENDING_PER_PEER);
        assert_eq!(node.credential_asks().len(), MAX_PENDING_PER_PEER);
        let other = threnody_core::Identity::generate();
        node.accept_contact(&other.public());
        node.on_credential(other.public(), &offer(&other, 5000));
        node.on_credential(other.public(), &ask(5001));
        assert_eq!(node.credential_offers().len(), MAX_PENDING_PER_PEER + 1);
        assert_eq!(node.credential_asks().len(), MAX_PENDING_PER_PEER + 1);
    }

    #[test]
    fn held_credentials_round_trip() {
        let issuer = Issuer::new(&threnody_core::Identity::generate(), 0).unwrap();
        let req = Request::new().unwrap();
        let attrs = vec![("member".to_owned(), "yes".to_owned())];
        let iss = issuer.issue(&req.commitment, "s", &attrs, 99_999).unwrap();
        let cred = req.finish(issuer.key(), &iss).unwrap();
        let id = cred.id();
        let back = decode_held(&encode_held(&[cred]).unwrap()).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].id(), id);
        assert_eq!(back[0].attributes, attrs);
    }
}
