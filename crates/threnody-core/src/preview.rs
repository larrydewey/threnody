//! Links in message text, and link previews: the card a sender attaches
//! to a message with a link (fetched by the sender, from the Open Graph
//! tags of the page, so receivers never contact the site).

use std::io::Read;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

use reqwest::Url;
use reqwest::blocking::Client;
use scraper::{Html, Selector};

/// Maximum time to wait for a preview response.
const PREVIEW_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum response size to process.
const MAX_RESPONSE_SIZE: usize = 1_000_000; // 1 MB
/// Most redirects followed.
const MAX_REDIRECTS: usize = 5;

/// Preview information extracted from a URL's Open Graph meta tags.
#[derive(Clone, Debug, PartialEq, Eq)]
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

/// Longest preview title, description and site name, in characters.
pub const MAX_PREVIEW_TITLE: usize = 200;
pub const MAX_PREVIEW_DESCRIPTION: usize = 300;
pub const MAX_PREVIEW_SITE: usize = 100;
/// Longest preview URL, in bytes: a card for a longer one is dropped.
pub const MAX_PREVIEW_URL: usize = 8 * 1024;
/// Largest preview image (a JPEG thumbnail the sender's app makes).
pub const MAX_PREVIEW_IMAGE: usize = 24 * 1024;
/// The longest side a preview image may declare, in pixels (apps send
/// 400): a small JPEG can declare a huge picture, so receivers check.
pub const MAX_PREVIEW_IMAGE_SIDE: u32 = 2048;
/// Largest image [`fetch_link_preview`] downloads for the app to shrink.
const MAX_FETCHED_IMAGE: usize = 2 * 1024 * 1024;

/// The card a message shows for a link in its text: what the sender's
/// device found at `url`, with an optional JPEG thumbnail.
///
/// ```text
/// LinkPreview = { 0: url tstr, ? 1: title tstr, ? 2: description tstr,
///                 ? 3: site tstr, ? 4: image bstr (JPEG) }
/// ```
///
/// Messages carry it encoded (key 13 of a `Text`, key 14 of a group
/// text); receivers keep it only if [`LinkPreview::for_text`] accepts it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkPreview {
    pub url: String,
    pub title: String,
    pub description: String,
    pub site: String,
    /// A JPEG of at most [`MAX_PREVIEW_IMAGE`] bytes, or empty.
    pub image: Vec<u8>,
}

impl LinkPreview {
    /// This preview, cleaned up for `text`: kept only if its URL, at most
    /// [`MAX_PREVIEW_URL`] bytes, is one of the links in `text` (as
    /// [`find_links`] normalizes them), so the card can't send its reader
    /// somewhere the message doesn't. Texts are cut
    /// to their limits, on one line, without control characters or
    /// bidirectional overrides, and an image that
    /// isn't a JPEG within [`MAX_PREVIEW_IMAGE`] is dropped. None if
    /// nothing is left to show.
    pub fn for_text(self, text: &str) -> Option<Self> {
        if self.url.len() > MAX_PREVIEW_URL {
            return None;
        }
        let url = links(&self.url).next()?.url;
        if !links(text).any(|l| l.url == url) {
            return None;
        }
        let clean = |s: &str, max: usize| -> String {
            let words: Vec<&str> = s.split_whitespace().collect();
            words
                .join(" ")
                .chars()
                .filter(|c| !c.is_control() && !is_bidi_control(*c))
                .take(max)
                .collect()
        };
        let image = if self.image.len() <= MAX_PREVIEW_IMAGE
            && crate::media::kind(&self.image) == Some(crate::media::Kind::Jpeg)
            && crate::media::fits(
                &self.image,
                MAX_PREVIEW_IMAGE_SIDE,
                u64::from(MAX_PREVIEW_IMAGE_SIDE).pow(2),
            ) {
            self.image
        } else {
            Vec::new()
        };
        let p = Self {
            url,
            title: clean(&self.title, MAX_PREVIEW_TITLE),
            description: clean(&self.description, MAX_PREVIEW_DESCRIPTION),
            site: clean(&self.site, MAX_PREVIEW_SITE),
            image,
        };
        (!p.title.is_empty() || !p.description.is_empty() || !p.image.is_empty()).then_some(p)
    }

    pub fn encode(&self) -> crate::Result<Vec<u8>> {
        let size = self.url.len()
            + self.title.len()
            + self.description.len()
            + self.site.len()
            + self.image.len()
            + 32;
        crate::cbor::to_vec(size, |e| {
            e.map_len(
                1 + usize::from(!self.title.is_empty())
                    + usize::from(!self.description.is_empty())
                    + usize::from(!self.site.is_empty())
                    + usize::from(!self.image.is_empty()),
            )?;
            e.u8(0)?.str(&self.url)?;
            if !self.title.is_empty() {
                e.u8(1)?.str(&self.title)?;
            }
            if !self.description.is_empty() {
                e.u8(2)?.str(&self.description)?;
            }
            if !self.site.is_empty() {
                e.u8(3)?.str(&self.site)?;
            }
            if !self.image.is_empty() {
                e.u8(4)?.bytes(&self.image)?;
            }
            Ok(())
        })
    }

    pub fn decode(b: &[u8]) -> crate::Result<Self> {
        let mut dec = const_cbor::Decoder::new(b);
        let mut p = Self::default();
        let mut url = None;
        crate::cbor::read_map(&mut dec, |k, d| {
            match k {
                0 => url = Some(d.str()?.to_owned()),
                1 => p.title = d.str()?.to_owned(),
                2 => p.description = d.str()?.to_owned(),
                3 => p.site = d.str()?.to_owned(),
                4 => p.image = d.bytes()?.to_vec(),
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        crate::cbor::finish(&dec)?;
        p.url = crate::cbor::required(url, "preview url")?;
        Ok(p)
    }
}

/// Bidirectional overrides and isolates, which could make a card's text
/// read differently from what it says.
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Fetches a preview of `url` for the sender to attach: the page's title,
/// description and site name, and its image as downloaded (any format, up
/// to 2 MB) for the app to shrink to a JPEG thumbnail of at most
/// [`MAX_PREVIEW_IMAGE`] bytes before sending ([`LinkPreview::for_text`]
/// drops anything else). Blocks; None if the page has nothing to show.
///
/// Like [`fetch_preview`], it goes straight from this device, and only to
/// public addresses: only fetch a link the user chose to preview.
pub fn fetch_link_preview(url: &str) -> Option<LinkPreview> {
    fetch_link_preview_in(url, PUBLIC)
}

fn fetch_link_preview_in(url: &str, reach: Reach) -> Option<LinkPreview> {
    let client = client(reach)?;
    let page = fetch_page(&client, url, reach)?;
    let image = page
        .image_url
        .as_deref()
        .and_then(|i| Url::parse(url).ok()?.join(i).ok())
        // Not over plain HTTP for a page that came over HTTPS.
        .filter(|i| goes(reach, Url::parse(url).ok().as_ref(), i))
        .and_then(|i| fetch_image(&client, i.as_str()))
        .unwrap_or_default();
    Some(LinkPreview {
        url: page.url,
        title: page.title.unwrap_or_default(),
        description: page.description.unwrap_or_default(),
        site: page.site_name.unwrap_or_default(),
        image,
    })
}

/// An image's bytes, if `url` answers with an image of at most
/// [`MAX_FETCHED_IMAGE`] bytes.
fn fetch_image(client: &Client, url: &str) -> Option<Vec<u8>> {
    let response = client.get(url).send().ok()?;
    let is_image = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| t.to_ascii_lowercase().starts_with("image/"));
    if !response.status().is_success() || !is_image {
        return None;
    }
    let mut body = Vec::new();
    response
        .take(MAX_FETCHED_IMAGE as u64 + 1)
        .read_to_end(&mut body)
        .ok()?;
    (body.len() <= MAX_FETCHED_IMAGE).then_some(body)
}

/// Where a preview fetch may go: hosts whose every address it connects
/// to passes `ip` ([`crate::push::public_ip`] outside tests).
#[derive(Clone, Copy)]
struct Reach {
    ip: fn(&IpAddr) -> bool,
}

/// Public addresses only: a page a contact links to must not make this
/// device reach into its own network (routers, printers, local
/// services, cloud metadata, the overlay to our tunnel peers) and put
/// what it finds into a message.
const PUBLIC: Reach = Reach {
    ip: crate::push::public_ip,
};

/// Whether a fetch may go to `to`, coming from `from` (a redirect, or a
/// page's image) if anything: http or https, never from https to http,
/// and to a host that may be public. An address written in the URL must
/// pass `reach` here, since it is never looked up; names are checked
/// when they are looked up ([`Resolver`]), which catches every address
/// they have, at every hop, and a name that changes its answer.
fn goes(reach: Reach, from: Option<&Url>, to: &Url) -> bool {
    let secure = from.is_some_and(|f| f.scheme() == "https");
    let scheme_ok = match to.scheme() {
        "https" => true,
        "http" => !secure,
        _ => false,
    };
    let host = to.host_str().unwrap_or("");
    let ip = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
        .parse::<IpAddr>();
    let host_ok = match ip {
        Ok(ip) => (reach.ip)(&ip),
        Err(_) => public_name(host),
    };
    scheme_ok && host_ok
}

/// Whether `name` may be a host on the internet: not `localhost` or under
/// it, and with a dot (a single label is a name on the local network).
fn public_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    name.contains('.') && !name.ends_with(".localhost") && !name.ends_with(".local")
}

/// Looks names up as the system does, then keeps only the addresses
/// `reach` allows: a name with none of those fails, so no connection is
/// made to a name that answers with a private address, whenever it
/// answers.
struct Resolver(Reach);

impl reqwest::dns::Resolve for Resolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let reach = self.0;
        let host = name.as_str().to_owned();
        Box::pin(async move {
            if !public_name(&host) {
                return Err("not a public host".into());
            }
            // The blocking client runs this on its own thread, one request
            // at a time, so looking up here holds up nothing else.
            let found: Vec<SocketAddr> = (host.as_str(), 0)
                .to_socket_addrs()?
                .filter(|a| (reach.ip)(&a.ip()))
                .collect();
            if found.is_empty() {
                return Err("no public address".into());
            }
            Ok(Box::new(found.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// The client every preview fetch uses: its lookups go through
/// [`Resolver`], and each redirect must pass [`goes`].
fn client(reach: Reach) -> Option<Client> {
    let redirects = reqwest::redirect::Policy::custom(move |attempt| {
        let ok = attempt.previous().len() <= MAX_REDIRECTS
            && goes(reach, attempt.previous().last(), attempt.url());
        if ok { attempt.follow() } else { attempt.stop() }
    });
    Client::builder()
        .timeout(PREVIEW_TIMEOUT)
        .redirect(redirects)
        .dns_resolver(Arc::new(Resolver(reach)))
        // A proxy would look names up itself, past the check.
        .no_proxy()
        .build()
        .ok()
}

/// A web link found in message text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextLink {
    /// Where it is in the text, in bytes.
    pub range: Range<usize>,
    /// The link as a browser would open it (normalized: lowercased scheme
    /// and host, international hosts in punycode).
    pub url: String,
    /// The host it goes to, in ASCII (punycode for international names),
    /// so a look-alike can't pass for the real one.
    pub host: String,
}

/// The http(s) links in `text`, in order. A link starts with `http://` or
/// `https://` (any case) not glued to a letter or digit before it, and
/// runs to whitespace or one of `<>"` and backtick; trailing punctuation
/// (`.,!?;:'*~`) and closing brackets without an opening one inside the
/// link are left out, so "(see https://a.example/x)." links only the
/// address. Anything that isn't a valid URL with a host written out
/// after the `//` is skipped.
pub fn find_links(text: &str) -> Vec<TextLink> {
    links(text).collect()
}

/// The links [`find_links`] finds, one at a time, for a caller that may
/// stop at the first it wants.
fn links(text: &str) -> impl Iterator<Item = TextLink> + '_ {
    let lower = text.to_ascii_lowercase();
    let mut from = 0;
    std::iter::from_fn(move || {
        while let Some(at) = next_scheme(&lower, from) {
            let start = from + at;
            let glued = text[..start]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric);
            let len = text[start..]
                .find(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '`'))
                .unwrap_or(text.len() - start);
            let end = start + trimmed_len(&text[start..start + len]);
            from = start + len.max(1);
            // "https:///x" would parse with "x" as its host.
            let after = text[start..end].split_once("//").map_or("", |(_, a)| a);
            if glued || after.starts_with(['/', '\\']) {
                continue;
            }
            let Ok(url) = reqwest::Url::parse(&text[start..end]) else {
                continue;
            };
            let Some(host) = url.host_str().filter(|h| !h.is_empty()) else {
                continue;
            };
            return Some(TextLink {
                range: start..end,
                host: host.to_owned(),
                url: url.into(),
            });
        }
        None
    })
}

/// Where the next "http://" or "https://" starts in `lower` at or after
/// `from`, relative to `from`. One pass forward, so finding every link
/// in a text costs time in proportion to its length.
fn next_scheme(lower: &str, from: usize) -> Option<usize> {
    let rest = &lower[from..];
    let mut at = 0;
    // "http" is ASCII, so one byte past where it starts is still a
    // character boundary.
    while let Some(i) = rest[at..].find("http") {
        let start = at + i;
        let tail = &rest[start + 4..];
        if tail.starts_with("://") || tail.starts_with("s://") {
            return Some(start);
        }
        at = start + 1;
    }
    None
}

/// How much of `link` to keep: without trailing punctuation, nor closing
/// brackets that close nothing in the link. The brackets are counted
/// once, and the counts kept as characters are dropped from the end, so
/// a link of thousands of closing brackets costs no more than its
/// length.
fn trimmed_len(link: &str) -> usize {
    const PAIRS: [(char, char); 3] = [('(', ')'), ('[', ']'), ('{', '}')];
    // Opening and closing brackets of each kind in what is kept so far.
    let mut counts = [[0usize; 2]; 3];
    for c in link.chars() {
        for (k, &(open, close)) in PAIRS.iter().enumerate() {
            if c == open {
                counts[k][0] += 1;
            } else if c == close {
                counts[k][1] += 1;
            }
        }
    }
    let mut end = link.len();
    for last in link.chars().rev() {
        let bracket = PAIRS.iter().position(|&(_, close)| close == last);
        let drop = match bracket {
            Some(k) => counts[k][0] < counts[k][1],
            None => matches!(last, '.' | ',' | '!' | '?' | ';' | ':' | '\'' | '*' | '~'),
        };
        if !drop {
            return end;
        }
        if let Some(k) = bracket {
            counts[k][1] -= 1;
        }
        end -= last.len_utf8();
    }
    0
}

/// Fetches and parses a URL preview from the given URL.
/// Returns None if the URL cannot be fetched or has no preview data.
///
/// The request goes straight from this device, not through onion routes, so
/// the site sees its address. An app should only fetch a link the user chose
/// to preview, never one a contact sent on its own. Only public addresses
/// are reached, at every redirect: never this device, its network, or the
/// overlay; and a redirect from https never goes to http.
pub fn fetch_preview(url: &str) -> Option<UrlPreview> {
    fetch_page(&client(PUBLIC)?, url, PUBLIC)
}

fn fetch_page(client: &Client, url: &str, reach: Reach) -> Option<UrlPreview> {
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return None;
    }
    if !goes(reach, None, &Url::parse(url).ok()?) {
        return None;
    }

    // Fetch the page. A redirect refused stops at the redirect itself,
    // which isn't a page.
    let response = client.get(url).send().ok()?;
    if !response.status().is_success() {
        return None;
    }

    // Check content type is HTML
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !content_type.to_lowercase().contains("text/html") {
        return None;
    }

    // Read the body only up to the limit: a page that never ends is cut
    // there rather than held whole in memory. The cut can split a character,
    // so the text is read leniently.
    let mut body = Vec::new();
    response
        .take(MAX_RESPONSE_SIZE as u64)
        .read_to_end(&mut body)
        .ok()?;
    let body = String::from_utf8_lossy(&body);

    // Parse HTML
    let document = Html::parse_document(&body);

    // Extract Open Graph meta tags
    let meta_selector = Selector::parse(
        "meta[property^='og:'], meta[name='description'], meta[name='twitter:card'], title",
    )
    .ok()?;

    let mut title = None;
    let mut description = None;
    let mut image_url = None;
    let mut site_name = None;
    let mut content_type = None;

    for element in document.select(&meta_selector) {
        if let Some(property) = element.value().attr("property") {
            let content = element.value().attr("content").unwrap_or("");
            match property {
                "og:title" => title = Some(content.to_string()),
                "og:description" => description = Some(content.to_string()),
                "og:image" => image_url = Some(content.to_string()),
                "og:site_name" => site_name = Some(content.to_string()),
                "og:type" => content_type = Some(content.to_string()),
                _ => {}
            }
        } else if let Some(name) = element.value().attr("name") {
            let content = element.value().attr("content").unwrap_or("");
            match name {
                "description" if description.is_none() => description = Some(content.to_string()),
                "twitter:card" if content_type.is_none() => {
                    content_type = Some(content.to_string())
                }
                _ => {}
            }
        } else if element.value().name() == "title" && title.is_none() {
            title = Some(element.text().collect::<String>());
        }
    }

    // Only return if we found at least some data
    if title.is_none()
        && description.is_none()
        && image_url.is_none()
        && site_name.is_none()
        && content_type.is_none()
    {
        return None;
    }

    Some(UrlPreview {
        url: url.to_string(),
        title,
        description,
        image_url,
        site_name,
        content_type,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn links(text: &str) -> Vec<(&str, String, String)> {
        find_links(text)
            .into_iter()
            .map(|l| (&text[l.range], l.url, l.host))
            .collect()
    }

    fn shown(text: &str) -> Vec<&str> {
        find_links(text)
            .into_iter()
            .map(|l| &text[l.range])
            .collect()
    }

    #[test]
    fn finds_links_in_text() {
        assert_eq!(
            links("see https://example.com/a?b=1#c ok"),
            vec![(
                "https://example.com/a?b=1#c",
                "https://example.com/a?b=1#c".into(),
                "example.com".into()
            )]
        );
        assert_eq!(
            shown("http://a.example and HTTPS://B.example/x"),
            vec!["http://a.example", "HTTPS://B.example/x"]
        );
        assert_eq!(links("HTTPS://B.example/x")[0].1, "https://b.example/x");
        assert!(find_links("no links here, nor ftp://a.example").is_empty());
    }

    #[test]
    fn leaves_out_punctuation_around_links() {
        assert_eq!(shown("Look: https://a.example."), vec!["https://a.example"]);
        assert_eq!(
            shown("(see https://a.example/x)."),
            vec!["https://a.example/x"]
        );
        assert_eq!(
            shown("https://en.wikipedia.org/wiki/Rust_(language)"),
            vec!["https://en.wikipedia.org/wiki/Rust_(language)"]
        );
        assert_eq!(shown("<https://a.example/x>"), vec!["https://a.example/x"]);
        assert_eq!(shown("\"https://a.example\""), vec!["https://a.example"]);
        assert_eq!(shown("**https://a.example**"), vec!["https://a.example"]);
        assert_eq!(shown("https://a.example/?!?"), vec!["https://a.example/"]);
    }

    #[test]
    fn skips_what_is_not_a_link() {
        assert!(find_links("https://").is_empty());
        assert!(find_links("https:///path").is_empty());
        assert!(find_links("xhttps://a.example").is_empty());
        assert_eq!(shown("https://exa mple.com"), vec!["https://exa"]);
        assert_eq!(
            shown("1https://a.example 2https://b.example"),
            Vec::<&str>::new()
        );
    }

    /// The host shown is the one the browser goes to, in ASCII.
    #[test]
    fn hosts_are_the_real_destination() {
        assert_eq!(
            links("https://bank.example@evil.example/")[0].2,
            "evil.example"
        );
        assert_eq!(links("https://аpple.com/")[0].2, "xn--pple-43d.com");
    }

    #[test]
    fn ranges_are_bytes_of_the_text() {
        let t = "é → https://a.example/ü ok";
        let l = &find_links(t)[0];
        assert_eq!(&t[l.range.clone()], "https://a.example/ü");
        assert_eq!(l.url, "https://a.example/%C3%BC");
    }

    fn card(url: &str) -> LinkPreview {
        LinkPreview {
            url: url.into(),
            title: "Title".into(),
            ..LinkPreview::default()
        }
    }

    #[test]
    fn previews_round_trip() {
        let p = LinkPreview {
            url: "https://a.example/".into(),
            title: "T".into(),
            description: "D".into(),
            site: "S".into(),
            image: vec![0xFF, 0xD8, 0xFF, 0xE0],
        };
        assert_eq!(LinkPreview::decode(&p.encode().unwrap()).unwrap(), p);
        let bare = card("https://a.example/");
        assert_eq!(LinkPreview::decode(&bare.encode().unwrap()).unwrap(), bare);
    }

    /// A card only stands for a link the message has.
    #[test]
    fn previews_must_match_a_link_in_the_text() {
        let text = "look at https://a.example/x.";
        let p = card("https://A.example/x").for_text(text).unwrap();
        assert_eq!(p.url, "https://a.example/x");
        assert!(card("https://evil.example/").for_text(text).is_none());
        assert!(card("javascript:alert(1)").for_text(text).is_none());
        assert!(card("https://a.example/x").for_text("no link").is_none());
    }

    #[test]
    fn previews_are_cleaned_and_bounded() {
        let p = LinkPreview {
            url: "https://a.example/".into(),
            title: format!("  a\n\tb\u{202e}{}", "x".repeat(500)),
            description: String::new(),
            site: String::new(),
            image: b"\x89PNG\r\n\x1a\n".to_vec(),
        }
        .for_text("https://a.example/")
        .unwrap();
        assert!(p.title.starts_with("a b"));
        assert_eq!(p.title.chars().count(), MAX_PREVIEW_TITLE);
        assert!(!p.title.contains('\u{202e}'));
        // Not a JPEG: dropped.
        assert!(p.image.is_empty());
        let big = LinkPreview {
            image: [&[0xFF, 0xD8, 0xFF][..], &vec![0; MAX_PREVIEW_IMAGE]].concat(),
            ..card("https://a.example/")
        };
        assert!(big.for_text("https://a.example/").unwrap().image.is_empty());
        // A JPEG kept, unless it declares a huge picture (a few hundred
        // bytes that take gigabytes to decode) or its header is unreadable.
        let fine = LinkPreview {
            image: crate::media::jpeg_declaring(400, 300),
            ..card("https://a.example/")
        };
        assert!(
            !fine
                .for_text("https://a.example/")
                .unwrap()
                .image
                .is_empty()
        );
        for bad in [
            crate::media::jpeg_declaring(30000, 30000),
            vec![0xFF, 0xD8, 0xFF, 0xE0],
        ] {
            let bomb = LinkPreview {
                image: bad,
                ..card("https://a.example/")
            };
            assert!(
                bomb.for_text("https://a.example/")
                    .unwrap()
                    .image
                    .is_empty()
            );
        }
        // Nothing to show: no card.
        let empty = LinkPreview {
            url: "https://a.example/".into(),
            ..LinkPreview::default()
        };
        assert!(empty.for_text("https://a.example/").is_none());
    }

    /// Finding links costs time in proportion to the text, however its
    /// brackets and would-be schemes are arranged: each of these took
    /// minutes or hours when trimming recounted brackets per character
    /// dropped and the scheme search rescanned the rest of the text.
    #[test]
    fn finding_links_is_linear() {
        let parens = format!("https://a.example/{}", ")".repeat(1 << 20));
        let opens = format!("https://a.example/{}", "(".repeat(1 << 20));
        let schemes = "http:// ".repeat(1 << 17);
        let half = "https:/".repeat(1 << 17);
        let many = "https://a.example/ ".repeat(1 << 15);
        let started = std::time::Instant::now();
        assert_eq!(shown(&parens), vec!["https://a.example/"]);
        assert_eq!(shown(&opens), vec![opens.as_str()]);
        assert!(find_links(&schemes).is_empty());
        assert!(find_links(&half).is_empty());
        assert_eq!(find_links(&many).len(), 1 << 15);
        // A card for that text, and one whose own address is the long
        // one, are checked as quickly.
        assert!(card("https://a.example/").for_text(&parens).is_some());
        assert!(card(&parens).for_text("https://a.example/").is_none());
        // Unoptimized, this takes well under a second; the quadratic
        // version took hours.
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    /// Trimming counts brackets of each kind on their own, as characters
    /// are dropped from the end.
    #[test]
    fn trims_unopened_brackets_of_each_kind() {
        assert_eq!(trimmed_len("a(b)"), 4);
        assert_eq!(trimmed_len("a(b))"), 4);
        assert_eq!(trimmed_len("a[b]])."), 4);
        assert_eq!(trimmed_len("a{b}}"), 4);
        assert_eq!(trimmed_len("a(b]"), 3);
        assert_eq!(trimmed_len("a((b))).,"), 6);
        assert_eq!(trimmed_len("a(b)]"), 4);
        assert_eq!(trimmed_len("))"), 0);
        assert_eq!(trimmed_len("é)"), "é".len());
        assert_eq!(trimmed_len(""), 0);
    }

    /// The counting trimmer keeps exactly what the obvious one (recount
    /// what is left after every character dropped) keeps.
    #[test]
    fn trimming_matches_recounting() {
        fn recounted(link: &str) -> usize {
            let mut s = link;
            while let Some(last) = s.chars().next_back() {
                let unopened = |open: char| s.matches(open).count() < s.matches(last).count();
                let drop = match last {
                    '.' | ',' | '!' | '?' | ';' | ':' | '\'' | '*' | '~' => true,
                    ')' => unopened('('),
                    ']' => unopened('['),
                    '}' => unopened('{'),
                    _ => false,
                };
                if !drop {
                    break;
                }
                s = &s[..s.len() - last.len_utf8()];
            }
            s.len()
        }
        let alphabet: Vec<char> = "()[]{}.,!?;:'*~aé/".chars().collect();
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize
        };
        for _ in 0..20_000 {
            let len = next() % 12;
            let link: String = (0..len)
                .map(|_| alphabet[next() % alphabet.len()])
                .collect();
            assert_eq!(trimmed_len(&link), recounted(&link), "{link:?}");
        }
    }

    #[test]
    fn test_fetch_preview_invalid_url() {
        assert!(fetch_preview("not-a-url").is_none());
        assert!(fetch_preview("ftp://example.com").is_none());
    }

    /// A page that never stops sending is read only up to the limit, and a
    /// character cut in two at the limit doesn't lose the preview.
    #[test]
    fn endless_page_is_cut_at_the_limit() {
        use std::io::{Read, Write};
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = server.accept().unwrap();
            let mut req = [0u8; 1024];
            let _ = s.read(&mut req);
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title>Endless</title>";
            let _ = s.write_all(head.as_bytes());
            // An odd offset makes the cut fall inside a two-byte character.
            let _ = s.write_all(b"x");
            let chunk = "\u{e9}".repeat(32 * 1024);
            while s.write_all(chunk.as_bytes()).is_ok() {}
        });
        let started = std::time::Instant::now();
        let url = format!("http://{addr}/");
        let p = fetch_page(&client(LOOPBACK).unwrap(), &url, LOOPBACK).expect("a preview");
        assert_eq!(p.title.as_deref(), Some("Endless"));
        assert!(started.elapsed() < PREVIEW_TIMEOUT);
    }

    /// For tests: 127.0.0.1 stands for the internet, and the rest of
    /// 127/8 for the user's own network.
    fn only_127_0_0_1(ip: &IpAddr) -> bool {
        *ip == IpAddr::from([127, 0, 0, 1])
    }

    const LOOPBACK: Reach = Reach { ip: only_127_0_0_1 };

    /// A server on `ip` answering one request with `response`.
    fn serve(ip: [u8; 4], response: String) -> SocketAddr {
        use std::io::{Read, Write};
        let server = std::net::TcpListener::bind((IpAddr::from(ip), 0)).unwrap();
        let addr = server.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut s, _)) = server.accept() {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req);
                let _ = s.write_all(response.as_bytes());
            }
        });
        addr
    }

    /// A listener on the "private" 127.0.0.2 that must never be reached,
    /// where the system has that address (macOS gives loopback only
    /// 127.0.0.1 unless it is aliased).
    fn private() -> Option<std::net::TcpListener> {
        let l = std::net::TcpListener::bind("127.0.0.2:0").ok()?;
        l.set_nonblocking(true).unwrap();
        Some(l)
    }

    fn untouched(l: &std::net::TcpListener) -> bool {
        std::thread::sleep(Duration::from_millis(100));
        matches!(l.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
    }

    fn page(head: &str) -> String {
        let body = format!("<html><head>{head}</head></html>");
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn redirect(to: &str) -> String {
        format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n")
    }

    /// Previews reach only public addresses: never this device, its
    /// network, link-local (cloud metadata), the overlay or other private
    /// space, however the address is written.
    #[test]
    fn previews_go_only_to_public_hosts() {
        let to = |u: &str| goes(PUBLIC, None, &Url::parse(u).unwrap());
        for no in [
            "http://127.0.0.1/",
            "http://10.1.2.3/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://0.0.0.0/",
            "http://[::1]/",
            "http://[fe80::1]/",
            "http://[fd00::1]/",
            "http://[fd54:6872:6e6f::1]/",
            "http://[::ffff:192.168.0.1]/",
            "http://[64:ff9b::a00:1]/",
            "http://2130706433/",
            "http://0x7f.1/",
            "http://localhost/",
            "http://LOCALHOST./",
            "http://a.localhost/",
            "http://router/",
            "http://printer.local/",
            "ftp://example.com/",
        ] {
            assert!(!to(no), "{no}");
        }
        for yes in [
            "https://example.com/",
            "http://example.com./",
            "http://93.184.216.34/",
            "http://[2606:2800:220:1:248:1893:25c8:1946]/",
            "http://[64:ff9b::5db8:d822]/",
        ] {
            assert!(to(yes), "{yes}");
        }
        // Never from https down to http.
        let https = Url::parse("https://a.example/").unwrap();
        let http = Url::parse("http://a.example/").unwrap();
        assert!(!goes(PUBLIC, Some(&https), &http));
        assert!(goes(PUBLIC, Some(&http), &https));
        assert!(goes(PUBLIC, Some(&http), &http));
    }

    /// A link to this device isn't fetched at all.
    #[test]
    fn previews_of_private_addresses_connect_nowhere() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let addr = l.local_addr().unwrap();
        assert!(fetch_preview(&format!("http://{addr}/")).is_none());
        assert!(fetch_link_preview(&format!("http://{addr}/")).is_none());
        assert!(untouched(&l));
    }

    /// A public page can't redirect a preview into the user's network,
    /// nor name an image there.
    #[test]
    fn redirects_and_images_stay_public() {
        let Some(inside) = private() else {
            eprintln!("skipped: 127.0.0.2 is not available here");
            return;
        };
        let target = inside.local_addr().unwrap();
        for to in [
            format!("http://{target}/admin"),
            format!("http://localhost:{}/admin", target.port()),
        ] {
            let outside = serve([127, 0, 0, 1], redirect(&to));
            let url = format!("http://{outside}/x");
            assert!(fetch_link_preview_in(&url, LOOPBACK).is_none(), "{to}");
        }
        let outside = serve(
            [127, 0, 0, 1],
            page(&format!(
                "<title>Public</title><meta property='og:image' content='http://{target}/cam.jpg'>"
            )),
        );
        let p = fetch_link_preview_in(&format!("http://{outside}/"), LOOPBACK).unwrap();
        assert_eq!(p.title, "Public");
        assert!(p.image.is_empty());
        assert!(untouched(&inside));
        // Redirects between public addresses are followed.
        let end = serve([127, 0, 0, 1], page("<title>Moved</title>"));
        let start = serve([127, 0, 0, 1], redirect(&format!("http://{end}/")));
        let p = fetch_link_preview_in(&format!("http://{start}/"), LOOPBACK).unwrap();
        assert_eq!(p.title, "Moved");
    }
}
