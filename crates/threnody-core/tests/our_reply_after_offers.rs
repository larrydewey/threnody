//! With our entry newest, the fit must still take what others sent before
//! anything of ours or pinned.

use threnody_core::history::{ConversationId, Entry, FileNote, History};
use threnody_core::store::Home;

fn entry(at: u64, outgoing: bool, text: &str) -> Entry {
    Entry {
        at_ms: at,
        outgoing,
        device: [7; 32],
        text: text.into(),
        offline: false,
        expires_at_ms: None,
        file: None,
        local_id: if outgoing { at } else { 0 },
        delivered: outgoing,
        read_ms: 0,
        recipients: 0,
        delivered_to: vec![],
        remote_id: if outgoing { 0 } else { at },
        edited_ms: 0,
        reactions: vec![],
        quote: None,
        mentions: vec![],
        poll: None,
        forwarded: false,
        list: None,
        ticked_ms: 0,
        preview: None,
        card: None,
        notice: None,
    }
}

/// An offer from the contact as the node records it: a file not here yet
/// (held), caption at the 64 KiB incoming cap.
fn offer(at: u64) -> Entry {
    let mut e = entry(at, false, &"c".repeat(64 * 1024));
    e.file = Some(FileNote {
        name: "f.bin".into(),
        size: 100_000_000,
        location: None,
        sensitive: false,
        album: 0,
        clip: None,
        forwarded: false,
    });
    e
}

/// ~200 offers with 64 KiB captions put the conversation over its bound
/// with held entries; our next message must not take our older messages
/// or the pin before the contact's files.
#[test]
fn our_reply_after_a_flood_of_offers_keeps_our_messages() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::new(dir.path());
    let id = home.create_identity(None).unwrap();
    let c = ConversationId::Peer([3; 32]);
    let now = threnody_core::now_ms();
    let mut h = History::default();
    h.push(entry(now + 1, true, "my own message"), now);
    h.push(entry(now + 2, true, "another of mine"), now);
    assert!(h.pin(now + 1, true));
    for i in 0..200u64 {
        h.push(offer(now + 10 + i), now);
    }
    // We answer.
    h.push(entry(now + 1000, true, "ok"), now);
    home.save_history(&id, c, &h).unwrap();
    let h = home.load_history(&id, c, now).unwrap();
    let ours = h.entries().iter().filter(|e| e.outgoing).count();
    eprintln!(
        "after our reply: {} entries, {ours} ours, pinned {:?}",
        h.entries().len(),
        h.pinned()
    );
    assert!(
        h.entries()
            .iter()
            .any(|e| e.outgoing && e.text == "another of mine"),
        "our reply evicted our own older message (the contact's files stayed)"
    );
    assert_eq!(
        h.pinned(),
        [now + 1],
        "our reply evicted our pinned message"
    );
}
