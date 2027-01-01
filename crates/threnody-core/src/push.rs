//! Wake-up endpoints (`docs/appendix-r-push.md`): where a device that sleeps
//! can be woken, handed to its mutually approved contacts inside
//! `AppMessage::Push`.
//!
//! ```text
//! PushReg = { ? 1: url tstr, ? 2: p256dh bstr(65), ? 3: auth bstr(16),
//!             ? 4: dummies_per_day uint, ? 5: expires_ms uint, ? 6: ring bool }
//! ```
//!
//! A holder that got a registration answers it, to devices whose `Hello`
//! has `FEATURE_PUSH_ANSWER`, in the same `AppMessage::Push`:
//!
//! ```text
//! PushAnswer = { 7: status uint (0 taken, 1 refused), 8: endpoint bstr(16) }
//! ```
//!
//! `endpoint` is [`endpoint_id`] of the URL answered, so an answer about an
//! older endpoint is never read as one about the current one. Keys 7 and 8
//! never appear in a registration. Older nodes would read an answer as an
//! empty map (a withdrawal), which is why it goes only to devices with
//! the bit.
//!
//! An empty map withdraws the endpoint. The wake-up itself carries nothing:
//! a fixed-size random body, encrypted to `p256dh`/`auth` (RFC 8291) when
//! the device gave them.
//!
//! A contact takes only endpoints on public hosts, so that nobody can aim
//! its wake-ups at its own machine or network. The one exception is a push
//! server its operator names in an allowlist ([`AllowedPush`]): a household
//! mailbox that wakes its household's phones through a push server at home.

use const_cbor::Decoder;

use crate::cbor::{self, finish, fixed_bytes, read_map};
use crate::error::{Error, Result};

/// Longest endpoint URL accepted.
pub const MAX_URL: usize = 1024;
/// Most cover wake-ups per day a device may ask a contact for.
pub const MAX_DUMMIES_PER_DAY: u8 = 24;
/// How long a contact keeps an endpoint at most, whatever it says.
pub const MAX_KEEP_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Web Push keys (RFC 8291) the wake-up is encrypted to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebPushKeys {
    /// The device's P-256 public key, uncompressed (`0x04 ‖ x ‖ y`).
    pub p256dh: [u8; 65],
    /// The shared authentication secret.
    pub auth: [u8; 16],
}

/// Where and how to wake a device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushTarget {
    /// The UnifiedPush (Web Push) endpoint: `https://` to a public host.
    /// The contact, not the device, sends to it, so nothing local to the
    /// device (loopback, private networks) makes sense, and it would point
    /// the contact at its own network.
    pub url: String,
    pub keys: Option<WebPushKeys>,
    /// Cover wake-ups per day the contact sends, at random times.
    pub dummies_per_day: u8,
    /// When the contact forgets it (capped at [`MAX_KEEP_MS`] from receipt).
    pub expires_ms: u64,
    /// The device lets whoever holds this endpoint wake it at once for a
    /// call (a *ring*, Appendix R), without the jitter and spacing of other
    /// wake-ups, inside the same hourly cap. Off unless the device says so;
    /// older devices never do (key 6 is left out when false).
    pub ring: bool,
}

/// A registration, or its withdrawal (`None`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushReg(pub Option<PushTarget>);

impl PushTarget {
    /// Checks the URL: `https://` to a public host (see [`valid_url`]);
    /// no user info, no whitespace, at most [`MAX_URL`] bytes.
    pub fn validate(&self) -> Result<()> {
        self.validate_with(false)
    }

    /// [`PushTarget::validate`], also taking loopback endpoints (plain
    /// `http://` too) with `loopback`: for tests on one machine only.
    pub fn validate_with(&self, loopback: bool) -> Result<()> {
        self.validate_allowing(loopback, &[])
    }

    /// [`PushTarget::validate_with`], also taking endpoints that one of
    /// `allow`, the operator's allowlist, admits (see [`AllowedPush`]).
    pub fn validate_allowing(&self, loopback: bool, allow: &[AllowedPush]) -> Result<()> {
        valid_url_allowing(&self.url, loopback, allow)?;
        self.validate_rest()
    }

    /// A device's check of its own endpoint when it goes only to mailboxes
    /// it chose: the URL's form ([`valid_url_form`]) but any host, since
    /// those mailboxes check the host against their own allowlists and no
    /// one else gets it. Web Push keys are required: a household's push
    /// server takes only encrypted wake-ups (RFC 8291) and refuses a plain
    /// body, which the mailbox would read as the endpoint being gone.
    pub fn validate_for_chosen(&self) -> Result<()> {
        valid_url_form(&self.url)?;
        if self.keys.is_none() {
            return Err(Error::Malformed(
                "push endpoint for chosen mailboxes needs Web Push keys",
            ));
        }
        self.validate_rest()
    }

    fn validate_rest(&self) -> Result<()> {
        if self.dummies_per_day > MAX_DUMMIES_PER_DAY {
            return Err(Error::Malformed("push dummies"));
        }
        if let Some(k) = &self.keys
            && k.p256dh[0] != 0x04
        {
            return Err(Error::Malformed("push key"));
        }
        Ok(())
    }
}

/// The URL's scheme and host check of [`PushTarget::validate`]: `https://`
/// to a public host. Not an address on loopback, a private network,
/// link-local or otherwise not routed on the internet, nor `localhost`, a
/// single-label name (which resolve on the local network) or a name with a
/// trailing dot. Hosts are
/// read as an HTTP client reads them, so `https://2130706433/` is
/// 127.0.0.1. A name that resolves to such an address is the sender's to
/// refuse when it connects.
pub fn valid_url(url: &str) -> Result<()> {
    valid_url_with(url, false)
}

/// [`valid_url`], also taking loopback hosts, over plain `http://` too,
/// with `loopback`: for tests on one machine only.
pub fn valid_url_with(url: &str, loopback: bool) -> Result<()> {
    valid_url_allowing(url, loopback, &[])
}

/// The form every endpoint must have, whatever its host: `https://` or
/// `http://`, a host, no user info, no whitespace or control characters,
/// at most [`MAX_URL`] bytes. Returns the URL as an HTTP client reads it.
pub fn valid_url_form(url: &str) -> Result<reqwest::Url> {
    let bad = Error::Malformed("push endpoint");
    if url.len() > MAX_URL || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad);
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or(Error::Malformed("push endpoint"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(bad);
    }
    let parsed = reqwest::Url::parse(url).map_err(|_| Error::Malformed("push endpoint"))?;
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(bad);
    }
    Ok(parsed)
}

/// [`valid_url_with`], also taking a URL that one of `allow`, the
/// operator's allowlist, admits, whatever its host (see [`AllowedPush`]).
/// Everything else is held to the public-host rule of [`valid_url`].
pub fn valid_url_allowing(url: &str, loopback: bool, allow: &[AllowedPush]) -> Result<()> {
    let bad = Error::Malformed("push endpoint");
    let parsed = valid_url_form(url)?;
    if allow.iter().any(|a| a.admits(&parsed)) {
        return Ok(());
    }
    let host = parsed.host_str().unwrap_or("");
    let ip = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
        .parse::<std::net::IpAddr>()
        .ok();
    let local = match ip {
        Some(ip) => ip.is_loopback(),
        None => host == "localhost" || host.ends_with(".localhost"),
    };
    if loopback && local {
        return Ok(());
    }
    let public = match ip {
        Some(ip) => public_ip(&ip),
        None => !local && host.contains('.') && !host.ends_with('.'),
    };
    if parsed.scheme() != "https" || !public {
        return Err(bad);
    }
    Ok(())
}

/// Whether `ip` is routed on the public internet: not loopback, private,
/// shared (CGNAT), link-local, unspecified, broadcast, multicast,
/// documentation, benchmarking or reserved space, including IPv4 addresses
/// embedded in IPv6 ones.
pub fn public_ip(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && b & 0xc0 == 64)
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && b & 0xfe == 18))
        }
        std::net::IpAddr::V6(v6) => {
            let seg = v6.segments();
            let embedded = |o: [u16; 2]| {
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    (o[0] >> 8) as u8,
                    o[0] as u8,
                    (o[1] >> 8) as u8,
                    o[1] as u8,
                ))
            };
            if let Some(v4) = v6.to_ipv4_mapped() {
                return public_ip(&std::net::IpAddr::V4(v4));
            }
            // NAT64 (64:ff9b::/96) and 6to4 (2002::/16) carry IPv4 ones.
            if seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                return public_ip(&embedded([seg[6], seg[7]]));
            }
            if seg[0] == 0x2002 {
                return public_ip(&embedded([seg[1], seg[2]]));
            }
            // Global unicast (2000::/3), less documentation (2001:db8::/32).
            seg[0] & 0xe000 == 0x2000 && !(seg[0] == 0x2001 && seg[1] == 0x0db8)
        }
    }
}

/// A push server that a node's operator allows although its host is not
/// public: a household mailbox that wakes the household's phones through a
/// push server at home, reached on loopback or the home network.
///
/// The public-host rule ([`valid_url`]) stops a contact from aiming the
/// node's wake-ups at the node's own machine or network. An entry here
/// lifts it for one service only, named by its operator, never by a
/// contact: a URL prefix with a scheme, a host, a port (the scheme's
/// default if left out) and a path. An endpoint is admitted when its
/// scheme, host and port are the entry's and its path lies under the
/// entry's path, segment by segment. Plain `http://` is taken only for a
/// loopback host (the push server on the same machine), since anything
/// else would carry wake-ups unencrypted across a network. An entry has no
/// user info, query or fragment, and no wildcards.
///
/// The origin is what matters: a path prefix narrows what a well-behaved
/// server serves, so an endpoint admitted under one may not contain
/// encoded slashes, backslashes or dots, which some servers decode into a
/// path outside it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowedPush {
    scheme: String,
    host: String,
    port: u16,
    /// Ends with `/`.
    path: String,
}

impl AllowedPush {
    /// Reads an allowlist entry such as `http://127.0.0.1:2586/up/`.
    pub fn parse(prefix: &str) -> Result<Self> {
        let bad = Error::Malformed("push allowlist entry");
        let url = valid_url_form(prefix).map_err(|_| Error::Malformed("push allowlist entry"))?;
        if url.query().is_some() || url.fragment().is_some() || prefix.contains('*') {
            return Err(bad);
        }
        let host = url.host_str().unwrap_or("").to_owned();
        let ip = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(&host)
            .parse::<std::net::IpAddr>()
            .ok();
        if let Some(ip) = ip
            && (ip.is_unspecified()
                || ip.is_multicast()
                || matches!(ip, std::net::IpAddr::V4(v4) if v4.is_broadcast()))
        {
            return Err(bad);
        }
        // Plain HTTP only to this machine: a loopback address, or the name
        // `localhost` itself (the sender connects only to loopback
        // addresses for it). Not `*.localhost`, which some resolvers send
        // to DNS.
        let loopback = match ip {
            Some(ip) => ip.is_loopback(),
            None => host == "localhost",
        };
        if url.scheme() == "http" && !loopback {
            return Err(bad);
        }
        let port = url
            .port_or_known_default()
            .ok_or(Error::Malformed("push allowlist entry"))?;
        let mut path = url.path().to_owned();
        if !path.ends_with('/') {
            path.push('/');
        }
        Ok(Self {
            scheme: url.scheme().to_owned(),
            host,
            port,
            path,
        })
    }

    /// Whether this entry admits `url` (as [`valid_url_form`] returns it).
    pub fn admits(&self, url: &reqwest::Url) -> bool {
        if url.scheme() != self.scheme
            || url.host_str() != Some(self.host.as_str())
            || url.port_or_known_default() != Some(self.port)
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return false;
        }
        let path = url.path();
        if self.path == "/" {
            return true;
        }
        // Encoded separators, dots or percent signs (double encoding), and
        // `;` path parameters, could lead a server out of the prefix.
        let lower = path.to_ascii_lowercase();
        if path.contains('\\')
            || path.contains(';')
            || ["%2f", "%5c", "%2e", "%25"]
                .iter()
                .any(|e| lower.contains(e))
        {
            return false;
        }
        path.starts_with(&self.path) || format!("{path}/") == self.path
    }

    /// The host, as an HTTP client reads it (`[...]` around IPv6).
    pub fn host(&self) -> &str {
        &self.host
    }
}

impl std::fmt::Display for AllowedPush {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}://{}:{}{}",
            self.scheme, self.host, self.port, self.path
        )
    }
}

/// Whether one of `allow` admits `url`, a URL that passed one of the checks
/// above: the sender then connects to whatever the entry's host resolves
/// to, not only to public addresses.
pub fn admitted(url: &str, allow: &[AllowedPush]) -> bool {
    !allow.is_empty() && reqwest::Url::parse(url).is_ok_and(|u| allow.iter().any(|a| a.admits(&u)))
}

impl PushReg {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let Some(t) = &self.0 else {
            return cbor::to_vec(8, |e| {
                e.map_len(0)?;
                Ok(())
            });
        };
        cbor::to_vec(t.url.len() + 128, |e| {
            e.map_len(3 + 2 * usize::from(t.keys.is_some()) + usize::from(t.ring))?;
            e.u8(1)?.str(&t.url)?;
            if let Some(k) = &t.keys {
                e.u8(2)?.bytes(&k.p256dh)?;
                e.u8(3)?.bytes(&k.auth)?;
            }
            e.u8(4)?.u8(t.dummies_per_day)?;
            e.u8(5)?.u64(t.expires_ms)?;
            if t.ring {
                e.u8(6)?.bool(true)?;
            }
            Ok(())
        })
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        Self::decode_with(b, false)
    }

    /// [`PushReg::decode`], also taking loopback endpoints with
    /// `loopback` (see [`PushTarget::validate_with`]).
    pub fn decode_with(b: &[u8], loopback: bool) -> Result<Self> {
        Self::decode_allowing(b, loopback, &[])
    }

    /// [`PushReg::decode_with`], also taking endpoints that one of `allow`
    /// admits (see [`AllowedPush`]).
    pub fn decode_allowing(b: &[u8], loopback: bool, allow: &[AllowedPush]) -> Result<Self> {
        let reg = Self::decode_unchecked(b)?;
        if let Some(t) = &reg.0 {
            t.validate_allowing(loopback, allow)?;
        }
        Ok(reg)
    }

    /// Our own registration as we stored it, when it goes only to mailboxes
    /// we chose ([`PushTarget::validate_for_chosen`]).
    pub fn decode_for_chosen(b: &[u8]) -> Result<Self> {
        let reg = Self::decode_unchecked(b)?;
        if let Some(t) = &reg.0 {
            t.validate_for_chosen()?;
        }
        Ok(reg)
    }

    fn decode_unchecked(b: &[u8]) -> Result<Self> {
        let mut dec = Decoder::new(b);
        let (mut url, mut p256dh, mut auth, mut dummies, mut expires) = (None, None, None, 0, 0);
        let mut ring = false;
        read_map(&mut dec, |k, d| {
            match k {
                1 => url = Some(d.str()?.to_owned()),
                2 => p256dh = Some(fixed_bytes::<65>(d)?),
                3 => auth = Some(fixed_bytes::<16>(d)?),
                4 => dummies = d.u8()?,
                5 => expires = d.u64()?,
                6 => ring = d.bool()?,
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&dec)?;
        let keys = match (p256dh, auth) {
            (Some(p256dh), Some(auth)) => Some(WebPushKeys { p256dh, auth }),
            (None, None) => None,
            _ => return Err(Error::Malformed("push keys")),
        };
        let Some(url) = url else {
            if keys.is_some() {
                return Err(Error::Malformed("push keys without endpoint"));
            }
            return Ok(Self(None));
        };
        Ok(Self(Some(PushTarget {
            url,
            keys,
            dummies_per_day: dummies,
            expires_ms: expires,
            ring,
        })))
    }
}

/// Length of an [`endpoint_id`].
pub const ENDPOINT_ID_LEN: usize = 16;

/// Names an endpoint in a [`PushAnswer`] without repeating its URL: the
/// first 16 bytes of `KDF("threnody v1 2026-12-31 push endpoint id", url)`.
pub fn endpoint_id(url: &str) -> [u8; ENDPOINT_ID_LEN] {
    crate::crypto::kdf::derive(
        crate::crypto::kdf::label::PUSH_ENDPOINT_ID,
        &[url.as_bytes()],
    )
}

/// What a holder did with a registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushAnswerStatus {
    /// It keeps the endpoint and will wake the device through it.
    Taken = 0,
    /// It refused the endpoint (not a public `https://` host, and not on
    /// its operator's allowlist; or malformed), so it can't wake the device.
    Refused = 1,
}

/// A holder's answer to a registration (Appendix R, *The holder's answer*).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PushAnswer {
    pub status: PushAnswerStatus,
    /// [`endpoint_id`] of the URL answered.
    pub endpoint: [u8; ENDPOINT_ID_LEN],
}

impl PushAnswer {
    pub fn encode(&self) -> Result<Vec<u8>> {
        cbor::to_vec(40, |e| {
            e.map_len(2)?;
            e.u8(7)?.u8(self.status as u8)?;
            e.u8(8)?.bytes(&self.endpoint)?;
            Ok(())
        })
    }

    /// The answer in `b`, or `None` when `b` is a registration (it has no
    /// key 7). A map with key 7 and any registration key, or without key 8,
    /// or with an unknown status, is malformed.
    pub fn decode(b: &[u8]) -> Result<Option<Self>> {
        let mut dec = Decoder::new(b);
        let (mut status, mut endpoint, mut reg) = (None, None, false);
        read_map(&mut dec, |k, d| {
            match k {
                1..=6 => {
                    reg = true;
                    return Ok(false);
                }
                7 => status = Some(d.u64()?),
                8 => endpoint = Some(fixed_bytes::<ENDPOINT_ID_LEN>(d)?),
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        finish(&dec)?;
        let Some(status) = status else {
            return Ok(None);
        };
        if reg {
            return Err(Error::Malformed("push answer with a registration"));
        }
        let status = match status {
            0 => PushAnswerStatus::Taken,
            1 => PushAnswerStatus::Refused,
            _ => return Err(Error::Malformed("push answer status")),
        };
        let endpoint = endpoint.ok_or(Error::Malformed("push answer without endpoint"))?;
        Ok(Some(Self { status, endpoint }))
    }
}

impl PushReg {
    /// [`endpoint_id`] of the URL in registration `b`, read without the
    /// checks a holder applies, so a refused endpoint can be answered too.
    /// `None` for a withdrawal or bytes that don't parse.
    pub fn endpoint_id_of(b: &[u8]) -> Option<[u8; ENDPOINT_ID_LEN]> {
        Self::decode_unchecked(b)
            .ok()
            .and_then(|r| r.0)
            .map(|t| endpoint_id(&t.url))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> PushTarget {
        PushTarget {
            url: "https://push.example.org/up/abc?x=1".into(),
            keys: Some(WebPushKeys {
                p256dh: {
                    let mut k = [7; 65];
                    k[0] = 4;
                    k
                },
                auth: [9; 16],
            }),
            dummies_per_day: 4,
            expires_ms: 123,
            ring: false,
        }
    }

    #[test]
    fn registrations_round_trip() {
        let mut plain = target();
        plain.keys = None;
        let mut rings = target();
        rings.ring = true;
        for r in [
            PushReg(Some(target())),
            PushReg(Some(plain)),
            PushReg(Some(rings.clone())),
            PushReg(None),
        ] {
            assert_eq!(PushReg::decode(&r.encode().unwrap()).unwrap(), r);
        }
        // Without rings, key 6 is left out, so older contacts see the same
        // registration as before.
        let enc = PushReg(Some(target())).encode().unwrap();
        assert_eq!(
            enc.len() + 2,
            PushReg(Some(rings)).encode().unwrap().len(),
            "ring adds only its key"
        );
    }

    #[test]
    fn answers_round_trip_and_are_told_apart_from_registrations() {
        let id = endpoint_id(&target().url);
        assert_ne!(id, endpoint_id("https://push.example.org/up/other"));
        for status in [PushAnswerStatus::Taken, PushAnswerStatus::Refused] {
            let a = PushAnswer {
                status,
                endpoint: id,
            };
            let enc = a.encode().unwrap();
            assert_eq!(PushAnswer::decode(&enc).unwrap(), Some(a));
            // An older node reads it as an empty registration: a
            // withdrawal. That is why it goes only to devices with the bit.
            assert_eq!(PushReg::decode(&enc).unwrap(), PushReg(None));
        }
        // Registrations and withdrawals are not answers.
        for r in [PushReg(Some(target())), PushReg(None)] {
            assert_eq!(PushAnswer::decode(&r.encode().unwrap()).unwrap(), None);
        }
        // The id is read from a registration whatever a holder thinks of it.
        let mut local = target();
        local.url = "http://127.0.0.1:8471/wp/abc".into();
        let enc = PushReg(Some(local.clone())).encode().unwrap();
        assert!(PushReg::decode(&enc).is_err());
        assert_eq!(PushReg::endpoint_id_of(&enc), Some(endpoint_id(&local.url)));
        assert_eq!(
            PushReg::endpoint_id_of(&PushReg(None).encode().unwrap()),
            None
        );
        // Mixed, unknown status, or no endpoint: malformed.
        let bad = |f: &dyn Fn(
            &mut const_cbor::Encoder<'_>,
        ) -> core::result::Result<(), const_cbor::Error>| {
            let b = cbor::to_vec(64, |e| f(e)).unwrap();
            assert!(PushAnswer::decode(&b).is_err());
        };
        bad(&|e| {
            e.map_len(3)?.u8(1)?.str("https://a.example/")?;
            e.u8(7)?.u8(0)?.u8(8)?.bytes(&id)?;
            Ok(())
        });
        bad(&|e| {
            e.map_len(2)?.u8(7)?.u8(2)?.u8(8)?.bytes(&id)?;
            Ok(())
        });
        bad(&|e| {
            e.map_len(1)?.u8(7)?.u8(0)?;
            Ok(())
        });
        bad(&|e| {
            e.map_len(2)?.u8(7)?.u8(0)?.u8(8)?.bytes(&[0; 8])?;
            Ok(())
        });
    }

    #[test]
    fn urls_are_checked() {
        for ok in [
            "https://ntfy.sh/upAbC",
            "https://[2606:4700::1111]:8443/x",
            "https://1.1.1.1/x?y=1",
        ] {
            assert!(valid_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://ntfy.sh/up",
            "ftp://x/y",
            "https://",
            "https://user@host/x",
            "https://host/a b",
            "http://127.0.0.1.evil.example/x",
            "javascript:alert(1)",
        ] {
            assert!(valid_url(bad).is_err(), "{bad}");
        }
        // Nothing on the waker's own machine or network: a contact's URL
        // is fetched by us.
        for local in [
            "http://127.0.0.1:2375/containers/web/kill",
            "http://localhost/x",
            "http://[::1]:80/",
            "https://127.0.0.1/x",
            "https://localhost:8443/x",
            "https://api.localhost/x",
            "https://router/x",
            "https://localhost./x",
            "https://10.0.0.1/x",
            "https://192.168.1.1/admin",
            "https://172.16.5.4/x",
            "https://169.254.169.254/latest/meta-data",
            "https://100.64.0.1/x",
            "https://0.0.0.0/x",
            "https://[fd00::1]/x",
            "https://[fe80::1]/x",
            "https://[::ffff:127.0.0.1]/x",
            "https://[64:ff9b::a00:1]/x",
            "https://[2002:c0a8:101::1]/x",
            "https://[2001:db8::1]/x",
            "https://2130706433/x",
            "https://0x7f.1/x",
            "https://017700000001/x",
        ] {
            assert!(valid_url(local).is_err(), "{local}");
        }
        // Only tests on one machine take loopback.
        for test in [
            "http://127.0.0.1:9/x",
            "http://localhost/x",
            "https://[::1]/",
        ] {
            assert!(valid_url_with(test, true).is_ok(), "{test}");
        }
        assert!(valid_url_with("https://192.168.1.1/x", true).is_err());
        assert!(valid_url(&format!("https://h/{}", "a".repeat(MAX_URL))).is_err());
        let mut t = target();
        t.dummies_per_day = MAX_DUMMIES_PER_DAY + 1;
        assert!(PushReg::decode(&PushReg(Some(t)).encode().unwrap()).is_err());
    }

    #[test]
    fn allowlist_entries_are_checked() {
        for ok in [
            "http://127.0.0.1:2586/up/",
            "http://127.0.0.1:2586",
            "http://[::1]:2586/up",
            "http://localhost:2586/",
            "https://192.168.1.10/up/",
            "https://push.home.arpa/up/",
            "https://[fd00::5]:8443/",
        ] {
            assert!(AllowedPush::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            // Plain HTTP only on this machine.
            "http://192.168.1.10/up/",
            "http://push.home.arpa/up/",
            "ftp://127.0.0.1/x",
            "https://user@192.168.1.10/",
            "https://192.168.1.10/up/?topic=x",
            "https://192.168.1.10/up/#x",
            "https://*.home.arpa/",
            "https://0.0.0.0/",
            "https://[::]/",
            "https://224.0.0.1/",
            "https://255.255.255.255/",
            "https://",
            "https://192.168.1.10/a b",
            // A name under .localhost may go to DNS: not over plain HTTP.
            "http://push.localhost:2586/",
            "http://localhost.localhost/",
        ] {
            assert!(AllowedPush::parse(bad).is_err(), "{bad}");
        }
        let a = AllowedPush::parse("http://127.0.0.1:2586/up").unwrap();
        assert_eq!(a.to_string(), "http://127.0.0.1:2586/up/");
        assert_eq!(
            AllowedPush::parse("https://Push.Home.Arpa/")
                .unwrap()
                .to_string(),
            "https://push.home.arpa:443/"
        );
    }

    /// The household push server's helper ingest: loopback, no path.
    #[test]
    fn the_household_ingest_on_loopback_is_admitted() {
        let allow = [AllowedPush::parse("http://127.0.0.1:8471").unwrap()];
        assert_eq!(allow[0].to_string(), "http://127.0.0.1:8471/");
        for ok in [
            "http://127.0.0.1:8471/wp/abc",
            "http://127.0.0.1:8471/x?t=1",
        ] {
            assert!(valid_url_allowing(ok, false, &allow).is_ok(), "{ok}");
        }
        for bad in [
            "http://127.0.0.1:8472/wp/abc",
            "https://127.0.0.1:8471/wp/abc",
        ] {
            assert!(valid_url_allowing(bad, false, &allow).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_allowlist_admits_its_own_service_and_nothing_else() {
        let allow = [
            AllowedPush::parse("http://127.0.0.1:2586/up/").unwrap(),
            AllowedPush::parse("https://push.home.arpa/").unwrap(),
        ];
        for ok in [
            "http://127.0.0.1:2586/up/device",
            "http://127.0.0.1:2586/up/a/b?x=1",
            "http://127.0.0.1:2586/up",
            "https://push.home.arpa/anything",
            "https://push.home.arpa:443/x",
            "https://PUSH.home.arpa/x",
        ] {
            assert!(valid_url_allowing(ok, false, &allow).is_ok(), "{ok}");
            assert!(admitted(ok, &allow), "{ok}");
        }
        // Without the operator's list, the public-host rule holds: on an
        // address at once, and for a name when the sender resolves it
        // (`admitted` says whether it may connect to a private address).
        for ok in [
            "http://127.0.0.1:2586/up/device",
            "http://127.0.0.1:2586/up",
        ] {
            assert!(valid_url(ok).is_err(), "{ok}");
        }
        for bad in [
            // Another port, scheme, host or path on the same machine.
            "http://127.0.0.1:2375/containers/web/kill",
            "http://127.0.0.1:2586/admin",
            "http://127.0.0.1:2586/upload",
            "https://127.0.0.1:2586/up/device",
            "http://localhost:2586/up/device",
            "http://127.0.0.2:2586/up/device",
            "http://push.home.arpa/x",
            "https://192.168.1.1/admin",
            // Encoded ways out of the path prefix.
            "http://127.0.0.1:2586/up/..%2Fadmin",
            "http://127.0.0.1:2586/up/%2e%2e/admin",
            "http://127.0.0.1:2586/up/x%5C..%5Cadmin",
            "http://127.0.0.1:2586/up/../admin",
            "http://user@127.0.0.1:2586/up/device",
            // Double encoding and path parameters.
            "http://127.0.0.1:2586/up/%252e%252e/admin",
            "http://127.0.0.1:2586/up/device;x=1",
        ] {
            assert!(valid_url_allowing(bad, false, &allow).is_err(), "{bad}");
            assert!(!admitted(bad, &allow), "{bad}");
        }
        // Other names pass the form, as any public name does, but aren't
        // admitted: the sender connects only to public addresses for them.
        for other in [
            "https://push.home.arpa:8443/x",
            "https://evil.push.home.arpa/x",
        ] {
            assert!(!admitted(other, &allow), "{other}");
        }
        // Public endpoints still pass alongside the list.
        assert!(valid_url_allowing("https://ntfy.sh/upX", false, &allow).is_ok());
        assert!(!admitted("https://ntfy.sh/upX", &allow));
        assert!(!admitted("http://127.0.0.1:2586/up/device", &[]));
    }

    #[test]
    fn registrations_decode_against_the_allowlist() {
        let allow = [AllowedPush::parse("http://127.0.0.1:2586/up/").unwrap()];
        let mut t = target();
        t.url = "http://127.0.0.1:2586/up/device".into();
        let b = PushReg(Some(t.clone())).encode().unwrap();
        assert!(PushReg::decode(&b).is_err());
        assert!(PushReg::decode_with(&b, false).is_err());
        assert_eq!(
            PushReg::decode_allowing(&b, false, &allow).unwrap(),
            PushReg(Some(t.clone()))
        );
        // A device's own, for chosen mailboxes: any host, but the form holds.
        assert!(PushReg::decode_for_chosen(&b).is_ok());
        assert!(t.validate_for_chosen().is_ok());
        // Only with Web Push keys: the household's server refuses plain bodies.
        let plain = PushTarget {
            keys: None,
            ..t.clone()
        };
        assert!(plain.validate_for_chosen().is_err());
        for bad in [
            "ftp://x/y",
            "http://user@127.0.0.1/x",
            "http://",
            "https://h/a b",
        ] {
            t.url = bad.into();
            assert!(t.validate_for_chosen().is_err(), "{bad}");
        }
    }

    #[test]
    fn half_a_key_pair_is_malformed() {
        let b = cbor::to_vec(64, |e| {
            e.map_len(2)?.u8(1)?.str("https://h/x")?;
            e.u8(3)?.bytes(&[0; 16])?;
            Ok(())
        })
        .unwrap();
        assert!(PushReg::decode(&b).is_err());
    }
}
