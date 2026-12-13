//! What a peer sends must not evict our own,
//! pinned or saved-file entries, by any path, not only a long new text.

use threnody_core::history::{ConversationId, Entry, FileNote};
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

fn photo(at: u64) -> Entry {
    let mut p = entry(at, false, "");
    p.file = Some(FileNote {
        name: "evidence.jpg".into(),
        size: 1000,
        location: Some("media/evidence.jpg".into()),
        sensitive: false,
        album: 0,
        clip: None,
        forwarded: false,
    });
    p
}

/// A conversation: our message (pinned), a 4 MiB message of ours, a saved
/// photo and the peer's short message (id `now + 4`).
fn setup() -> (
    tempfile::TempDir,
    Home,
    threnody_core::Identity,
    ConversationId,
    u64,
) {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::new(dir.path());
    let id = home.create_identity(None).unwrap();
    let c = ConversationId::Peer([3; 32]);
    let now = threnody_core::now_ms();
    home.append_history(&id, c, entry(now + 1, true, "my own message"), now)
        .unwrap();
    home.append_history(&id, c, entry(now + 2, true, &"o".repeat(4 << 20)), now)
        .unwrap();
    home.append_history(&id, c, photo(now + 3), now).unwrap();
    home.append_history(&id, c, entry(now + 4, false, "hi"), now)
        .unwrap();
    home.pin_entry(&id, c, now, now + 1, true).unwrap();
    (dir, home, id, c, now)
}

fn check(home: &Home, id: &threnody_core::Identity, c: ConversationId, now: u64) {
    let h = home.load_history(id, c, now).unwrap();
    let at: Vec<u64> = h.entries().iter().map(|e| e.at_ms).collect();
    eprintln!("left: {at:?} pinned {:?}", h.pinned());
    assert!(
        at.contains(&(now + 1)),
        "our own pinned message was evicted"
    );
    assert_eq!(h.pinned(), [now + 1], "the pin was dropped");
    assert_eq!(
        home.file_locations(id, now).unwrap(),
        ["media/evidence.jpg"],
        "the saved photo's entry was evicted"
    );
}

/// The peer edits its short message into one of ~13 MiB (an `Edit` frame
/// carries up to 16 MiB; `on_edit` -> `edit_entries` stores the body as
/// is): the save is past what a file holds and the emergency fit drops
/// everything older than the newest.
#[test]
fn an_edit_that_enlarges_a_text_does_not_wipe_the_conversation() {
    let (_d, home, id, c, now) = setup();
    let body = "z".repeat(13 << 20);
    let n = home
        .edit_entries(&id, c, now, &body, |e| {
            !e.outgoing && e.remote_id == now + 4
        })
        .unwrap();
    assert_eq!(n, 1);
    check(&home, &id, c, now);
}

/// Same, but the edit stays under what a file holds; then we send a
/// message of our own: the next prune runs unguarded (newest is ours)
/// and goes oldest-first through our entries.
#[test]
fn an_edit_then_our_reply_does_not_wipe_the_conversation() {
    let (_d, home, id, c, now) = setup();
    let body = "z".repeat(10 << 20);
    home.edit_entries(&id, c, now, &body, |e| {
        !e.outgoing && e.remote_id == now + 4
    })
    .unwrap();
    home.append_history(&id, c, entry(now + 5, true, "ok"), now)
        .unwrap();
    check(&home, &id, c, now);
}

/// An inline `File` from a contact: the app passes the event's name to
/// `record_received_file` as is (Threnody.kt:1019), and the name isn't
/// capped (only text is).
#[test]
fn a_received_file_with_a_huge_name_does_not_wipe_the_conversation() {
    let (_d, home, id, c, now) = setup();
    let mut f = photo(now + 6);
    let note = f.file.as_mut().unwrap();
    note.name = "n".repeat(13 << 20);
    note.location = Some("media/other.jpg".into());
    home.append_history(&id, c, f, now).unwrap();
    let h = home.load_history(&id, c, now).unwrap();
    let at: Vec<u64> = h.entries().iter().map(|e| e.at_ms).collect();
    eprintln!("left: {at:?} pinned {:?}", h.pinned());
    assert!(
        at.contains(&(now + 1)),
        "our own pinned message was evicted"
    );
    assert_eq!(h.pinned(), [now + 1], "the pin was dropped");
    assert!(
        at.contains(&(now + 3)),
        "the saved photo's entry was evicted"
    );
}

/// A contact (or any group member) sending texts of 64 KiB each, all
/// within the incoming cap: incoming saved media (a file entry with a
/// location) isn't `held`, so it goes with the other incoming entries,
/// and the app's sweep then deletes the file.
#[test]
fn a_flood_of_capped_texts_does_not_evict_saved_media() {
    let (_d, home, id, c, now) = setup();
    // Close to the bound already (ours), so a few dozen texts cross it.
    home.append_history(&id, c, entry(now + 5, true, &"o".repeat(7 << 20)), now)
        .unwrap();
    let t = "y".repeat(64 * 1024);
    for i in 0..30u64 {
        home.append_history(&id, c, entry(now + 10 + i, false, &t), now)
            .unwrap();
    }
    check(&home, &id, c, now);
}
