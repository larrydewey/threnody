//! Pruning a conversation for size keeps pinned messages and files still
//! on their way while it can.

use threnody_core::history::{ConversationId, Entry, FileNote};
use threnody_core::store::Home;

fn entry(at: u64) -> Entry {
    Entry {
        at_ms: at,
        outgoing: false,
        device: [7; 32],
        text: "c".into(),
        offline: false,
        expires_at_ms: None,
        file: None,
        local_id: 0,
        delivered: false,
        read_ms: 0,
        recipients: 0,
        delivered_to: vec![],
        remote_id: at,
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

fn setup() -> (
    tempfile::TempDir,
    Home,
    threnody_core::Identity,
    ConversationId,
) {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::new(dir.path());
    let id = home.create_identity(None).unwrap();
    (dir, home, id, ConversationId::Peer([3; 32]))
}

#[test]
fn pinned_messages_and_files_on_their_way_are_kept() {
    let (_d, home, id, c) = setup();
    let now = threnody_core::now_ms();
    // The first: a file offered to us, not here yet. The second: pinned.
    let mut offer = entry(now);
    offer.file = Some(FileNote {
        name: "f.bin".into(),
        size: 1,
        location: None,
        sensitive: false,
        album: 0,
        clip: None,
        forwarded: false,
    });
    home.append_history(&id, c, offer, now).unwrap();
    home.append_history(&id, c, entry(now + 1), now).unwrap();
    home.pin_entry(&id, c, now, now + 1, true).unwrap();
    // Ours: incoming text is kept to 64 KiB an entry, and never pushes
    // out what we keep.
    let long = "x".repeat(3 * 1024 * 1024);
    for i in 2..10u64 {
        let mut e = entry(now + i);
        e.outgoing = true;
        e.local_id = now + i;
        e.text = long.clone();
        home.append_history(&id, c, e, now).unwrap();
    }
    let h = home.load_history(&id, c, now).unwrap();
    let at: Vec<u64> = h.entries().iter().map(|e| e.at_ms).collect();
    assert!(at.contains(&now), "the file on its way went");
    assert!(at.contains(&(now + 1)), "the pinned message went");
    assert!(!at.contains(&(now + 2)), "nothing went");
    assert_eq!(h.pinned(), &[now + 1]);
}
