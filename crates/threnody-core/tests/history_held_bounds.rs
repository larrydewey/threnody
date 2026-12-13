//! What one contact can still do to our own and pinned entries: neither
//! the count bound nor a save's last trim takes them while what the
//! contact sent remains.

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

/// An offer from the contact (a large file not downloaded), as the node
/// records it: held, name at its 255-byte cap, caption already shrunk to
/// the 1 KiB the emergency save leaves.
fn offer(at: u64) -> Entry {
    let mut e = entry(at, false, &"c".repeat(1024));
    e.file = Some(FileNote {
        name: "n".repeat(255),
        size: 100_000_000,
        location: None,
        sensitive: false,
        album: 0,
        clip: None,
        forwarded: false,
    });
    e
}

/// ~10,000 file offers from one contact are all held, and a caption isn't
/// shrunk below 1 KiB: with 8 MiB of ours, nothing incoming is left to
/// shrink or drop, so the save trims by encoded size, and our pinned
/// message must stay.
#[test]
fn many_held_offers_leave_our_pinned_message() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::new(dir.path());
    let id = home.create_identity(None).unwrap();
    let c = ConversationId::Peer([3; 32]);
    let now = threnody_core::now_ms();
    let mut h = History::default();
    h.push(entry(now + 1, true, "my own message"), now);
    h.push(entry(now + 2, true, &"o".repeat(8 << 20)), now);
    assert!(h.pin(now + 1, true));
    for i in 0..9_990u64 {
        h.push(offer(now + 10 + i), now);
    }
    home.save_history(&id, c, &h).unwrap();
    let h = home.load_history(&id, c, now).unwrap();
    let ours = h.entries().iter().filter(|e| e.outgoing).count();
    eprintln!(
        "left: {} entries, {ours} ours, pinned {:?}",
        h.entries().len(),
        h.pinned()
    );
    assert!(
        h.entries()
            .iter()
            .any(|e| e.outgoing && e.text == "my own message"),
        "our own pinned message was evicted by a contact's offers"
    );
    assert_eq!(h.pinned(), [now + 1], "the pin was dropped");
}

/// The count bound (10,000 entries): 10,000 one-character texts from a
/// contact must not push out our pinned message.
#[test]
fn ten_thousand_short_texts_leave_our_pinned_message() {
    let now = 1_000_000;
    let mut h = History::default();
    h.push(entry(now + 1, true, "my own message"), now);
    assert!(h.pin(now + 1, true));
    for i in 0..10_000u64 {
        h.push(entry(now + 10 + i, false, "x"), now);
    }
    assert!(
        h.entries().iter().any(|e| e.outgoing),
        "10,000 short texts from a contact evicted our pinned message"
    );
}
