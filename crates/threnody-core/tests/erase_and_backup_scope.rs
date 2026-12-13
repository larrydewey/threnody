//! An erase removes partial large-file
//! downloads, and a backup leaves out the plaintext queues of messages
//! not yet acknowledged (`unacked`) and mailbox placements (`placements`).

use std::fs;

use threnody_core::sealed::KdfParams;
use threnody_core::store::Home;

const FAST: KdfParams = KdfParams {
    m_kib: 64,
    t: 1,
    lanes: 1,
};

/// `transfers/<root>.part` (threnody-net's partial downloads,
/// Appendix U) is Threnody's own file: the duress PIN, "Erase all" and
/// `threnody wipe` must remove it, and the data directory with it.
#[test]
fn erase_removes_partial_large_file_downloads() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("threnody");
    let home = Home::new(&dir);
    let _id = home.create_identity(None).unwrap();
    let part = dir
        .join("transfers")
        .join("00112233445566778899aabbccddeeff.part");
    fs::create_dir_all(part.parent().unwrap()).unwrap();
    fs::write(&part, vec![7u8; 4096]).unwrap();

    let erased = home.erase().unwrap();
    assert!(
        !part.exists(),
        "partial download survives the erase; left = {:?}",
        erased.left
    );
    assert!(erased.left.is_empty(), "left = {:?}", erased.left);
    assert!(!dir.exists(), "data directory survives the erase");
}

/// `unacked` and `placements` hold whole AppMessages (texts,
/// disappearing or not, secret/view-once cards, small files) under the
/// seed key, which a backup carries. Appendix C, *Backups*, promises
/// disappearing messages and secret/view-once cards stay out, and that a
/// restored backup never sends old messages.
#[test]
fn backup_leaves_out_unacked_and_placements() {
    let t = tempfile::tempdir().unwrap();
    let home = Home::new(t.path().join("a"));
    let id = home.create_identity(None).unwrap();
    let marker = b"meet at the north gate 23:00 (disappearing)";
    for name in ["unacked", "placements"] {
        home.save_state(&id, name, marker).unwrap();
    }
    home.save_state(&id, "kept", b"ordinary state").unwrap();

    let pass = "correct horse battery staple";
    let backup = home.export_backup_with(&id, pass, FAST).unwrap();
    let restored_home = Home::new(t.path().join("restored"));
    let restored = restored_home.restore_backup(&backup, pass, None).unwrap();

    // Control: ordinary state does round-trip.
    assert_eq!(
        restored_home
            .load_state(&restored.identity, "kept")
            .unwrap()
            .as_deref()
            .map(|v| &v[..]),
        Some(&b"ordinary state"[..])
    );
    for name in ["unacked", "placements"] {
        let got = restored_home.load_state(&restored.identity, name).unwrap();
        assert!(
            got.is_none(),
            "backup carried `{name}`: {:?}",
            got.map(|v| String::from_utf8_lossy(&v).into_owned())
        );
    }
}
