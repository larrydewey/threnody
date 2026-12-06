//! Keeps the identity's passphrase in the platform keyring (spec §3.1): the
//! Secret Service on Linux (GNOME Keyring, KWallet, KeePassXC), the
//! Keychain on macOS, the Credential Manager on Windows.
//!
//! As on Android, the identity file is sealed (Argon2id) with a random
//! passphrase, and only the keyring holds that passphrase. Copying the
//! data directory then gets an attacker nothing without the user's
//! unlocked keyring. One entry per data directory.

use anyhow::{Context, Result, anyhow};
use threnody_core::store::Home;

use crate::zeroize_string::Secret;

const SERVICE: &str = "threnody";

fn entry(home: &Home) -> Result<keyring::Entry> {
    let dir = std::path::absolute(home.dir()).context("resolving the data directory")?;
    keyring::Entry::new(SERVICE, &dir.display().to_string())
        .map_err(|e| anyhow!("no keyring available: {e}"))
}

/// Where a new key waits while the identity is re-sealed with it: the
/// identity file is rewritten (atomically) before the main entry is
/// replaced, so whichever moment the work stops at, one of the two
/// entries opens what is on disk.
fn pending_entry(home: &Home) -> Result<keyring::Entry> {
    let dir = std::path::absolute(home.dir()).context("resolving the data directory")?;
    keyring::Entry::new(SERVICE, &format!("{} pending", dir.display()))
        .map_err(|e| anyhow!("no keyring available: {e}"))
}

/// The stored passphrase for `home`, if the keyring has one.
pub fn get(home: &Home) -> Option<Secret> {
    entry(home).ok()?.get_password().ok().map(Secret)
}

/// The keys the keyring holds for `home` that may open its identity: the
/// main entry's, then one left [`stage`]d by a re-seal that was cut short.
pub fn candidates(home: &Home) -> Vec<Secret> {
    let pending = pending_entry(home)
        .ok()
        .and_then(|e| e.get_password().ok())
        .map(Secret);
    get(home).into_iter().chain(pending).collect()
}

/// Keeps `pw`, a key the identity is about to be sealed with, in the
/// keyring before it is used: if the keyring can't keep it, nothing has
/// changed yet. [`promote`] makes it the main entry once the identity on
/// disk is sealed with it, [`unstage`] forgets it if that failed.
pub fn stage(home: &Home, pw: &Secret) -> Result<()> {
    set(&pending_entry(home)?, pw)
}

/// Makes the [`stage`]d `pw` the main entry, replacing the old key, now
/// that the identity is sealed with it. If that fails the staged copy
/// stays, and still opens the identity ([`candidates`]).
pub fn promote(home: &Home, pw: &Secret) -> Result<()> {
    store(home, pw)?;
    unstage(home);
    Ok(())
}

/// Forgets a [`stage`]d key (no error if there is none).
pub fn unstage(home: &Home) {
    if let Ok(e) = pending_entry(home) {
        let _ = e.delete_credential();
    }
}

/// A random passphrase, for [`store`].
pub fn random() -> Secret {
    let bytes: [u8; 32] = threnody_core::crypto::random_bytes();
    Secret(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Stores `pw` as `home`'s passphrase, replacing any old one.
pub fn store(home: &Home, pw: &Secret) -> Result<()> {
    set(&entry(home)?, pw)
}

fn set(e: &keyring::Entry, pw: &Secret) -> Result<()> {
    e.set_password(&pw.0)
        .map_err(|e| anyhow!("storing the key in the keyring: {e}"))?;
    // Only rely on it once it reads back.
    match e.get_password() {
        Ok(back) if back == pw.0 => Ok(()),
        _ => Err(anyhow!("the keyring did not keep the key")),
    }
}

/// The desktop app's app-lock pepper for `home` (Appendix C, *App
/// lock*): its own entry, so re-keying the identity can't orphan the
/// lock file.
fn lock_pepper_entry(home: &Home) -> Result<keyring::Entry> {
    let dir = std::path::absolute(home.dir()).context("resolving the data directory")?;
    keyring::Entry::new(SERVICE, &format!("{} app-lock", dir.display()))
        .map_err(|e| anyhow!("no keyring available: {e}"))
}

/// Forgets the app-lock pepper for `home` (no error if there is none).
pub fn delete_lock_pepper(home: &Home) {
    if let Ok(e) = lock_pepper_entry(home) {
        let _ = e.delete_credential();
    }
}

/// Forgets the keyring entries for `home` (no error if there are none).
pub fn delete(home: &Home) {
    if let Ok(e) = entry(home) {
        let _ = e.delete_credential();
    }
    unstage(home);
}

/// The keyring operations re-sealing needs, so the order they run in can
/// be tested without a system keyring.
pub trait Keys {
    fn get(&self, home: &Home) -> Option<Secret>;
    fn candidates(&self, home: &Home) -> Vec<Secret>;
    fn stage(&self, home: &Home, pw: &Secret) -> Result<()>;
    fn promote(&self, home: &Home, pw: &Secret) -> Result<()>;
    fn unstage(&self, home: &Home);
}

/// The system keyring.
pub struct System;

impl Keys for System {
    fn get(&self, home: &Home) -> Option<Secret> {
        get(home)
    }
    fn candidates(&self, home: &Home) -> Vec<Secret> {
        candidates(home)
    }
    fn stage(&self, home: &Home, pw: &Secret) -> Result<()> {
        stage(home, pw)
    }
    fn promote(&self, home: &Home, pw: &Secret) -> Result<()> {
        promote(home, pw)
    }
    fn unstage(&self, home: &Home) {
        unstage(home)
    }
}
