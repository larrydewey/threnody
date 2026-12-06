#![no_main]
//! Links in message text and the link-preview cards that travel with
//! them (Appendix C, *Link previews*): every receiver finds the links in
//! a body while decoding it, and every app again to draw it.
use libfuzzer_sys::fuzz_target;
use threnody_core::{LinkPreview, find_links};

fuzz_target!(|data: &[u8]| {
    // The first byte splits the input into a card and a body.
    let split = data.first().map_or(0, |b| usize::from(*b)).min(data.len());
    let (card, body) = data.split_at(split);
    let body = String::from_utf8_lossy(body);
    for l in find_links(&body) {
        // Every link is a part of the text, and an http(s) URL.
        let shown = &body[l.range.clone()];
        assert!(shown.to_ascii_lowercase().starts_with("http"));
        assert!(l.url.starts_with("http://") || l.url.starts_with("https://"));
    }
    if let Ok(p) = LinkPreview::decode(card) {
        let again = LinkPreview::decode(&p.encode().unwrap()).unwrap();
        assert_eq!(p, again);
        if let Some(kept) = p.for_text(&body) {
            // A card kept stands for one of the body's links.
            assert!(find_links(&body).iter().any(|l| l.url == kept.url));
        }
    }
});
