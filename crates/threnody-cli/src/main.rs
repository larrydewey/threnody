//! `threnody`: command-line client for the Threnody protocol.

#[macro_use]
mod out;

mod chat;
mod groups;
mod keyring;
mod target;
mod tunnel;

use std::io::{BufRead, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use threnody_core::invite::{InviteKey, InviteLink};
use threnody_core::persona::Personas;
use threnody_core::store::{Contact, Home, Lookup};
use threnody_core::{Identity, safety_number};
use threnody_net::AcceptPolicy;

#[derive(Clone, Copy, ValueEnum)]
enum KeyringAction {
    /// Seal the identity under a key kept in the keyring.
    On,
    /// Remove the keyring key and store the identity unprotected (set a
    /// passphrase afterwards with `threnody passphrase`).
    Off,
    /// Say how the identity is protected.
    Status,
}

/// Cover-traffic interval unless told otherwise: one ~6.5 kB frame each
/// way every 2 s per session, about 560 MB a day per connected contact.
const DEFAULT_COVER_MS: u64 = 2000;

#[derive(Parser)]
#[command(
    name = "threnody",
    version,
    about = "Encrypted, metadata-resistant messaging"
)]
struct Cli {
    /// Data directory (default: $THRENODY_HOME, else the platform data dir).
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    /// Act as one of your anonymous identities (`threnody persona list`):
    /// its own keys, contacts and history, unlinkable to yours.
    #[arg(long, global = true, value_name = "ID|LABEL")]
    persona: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create this device's identity.
    Init {
        /// Replace an existing identity, deleting its contacts, history and
        /// anonymous identities. Contacts will no longer recognise you.
        #[arg(long)]
        force: bool,
        /// Protect the identity key with a passphrase (Argon2id) instead of
        /// the system keyring.
        #[arg(long, conflicts_with = "no_keyring")]
        passphrase: bool,
        /// Store the identity key unprotected instead of sealing it with a
        /// key kept in the system keyring (the default when there is one).
        #[arg(long)]
        no_keyring: bool,
    },
    /// Keep the identity's key in the system keyring, or stop doing so.
    Keyring {
        #[arg(value_enum, default_value_t = KeyringAction::Status)]
        action: KeyringAction,
    },
    /// Add, change or remove the identity passphrase.
    Passphrase {
        /// Store the identity without a passphrase.
        #[arg(long)]
        remove: bool,
    },
    /// Show this device's fingerprint and its account.
    Id,
    /// Save an encrypted backup of this identity, its contacts and history
    /// to FILE, sealed under a passphrase you choose. Restore it with
    /// `threnody restore` after losing this device.
    Backup {
        file: PathBuf,
        /// Replace FILE if it exists.
        #[arg(long)]
        force: bool,
    },
    /// Replace this device's identity, contacts and history with a backup
    /// from `threnody backup`. Only for a device that replaces a lost one:
    /// to use two devices as one, link them (`threnody link`).
    Restore {
        file: PathBuf,
        /// Replace the identity already here, and its anonymous identities.
        #[arg(long)]
        force: bool,
        /// Protect the restored identity key with a passphrase instead of
        /// the system keyring.
        #[arg(long, conflicts_with = "no_keyring")]
        passphrase: bool,
        /// Store the restored identity key unprotected.
        #[arg(long)]
        no_keyring: bool,
    },
    /// Erase this device's identity, contacts, history, files and anonymous
    /// identities, and their keyring keys. Nothing is sent: contacts and
    /// your other devices aren't told.
    Wipe {
        /// Don't ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Join an existing account using a link code from one of its devices.
    Link {
        /// The `threnody-link://…` code shown by `/device add`.
        code: String,
    },
    /// Print an invite link (and QR code) others can connect with.
    Invite {
        /// Addresses peers should dial, comma-separated, e.g.
        /// `192.0.2.7:7450` or `[2001:db8::7]:7450,192.0.2.7:7450`.
        addr: String,
        /// Skip the QR code.
        #[arg(long)]
        no_qr: bool,
    },
    /// List contacts.
    Contacts,
    /// Give a contact a local name.
    Name { peer: String, name: String },
    /// Approve a contact for mesh / tunnel participation (spec §5.2).
    Approve { peer: String },
    /// Revoke a contact's approval.
    Revoke { peer: String },
    /// Compare safety numbers and mark a contact verified.
    Verify { peer: String },
    /// Delete a contact.
    Forget { peer: String },
    /// Run the node: listen, connect, and chat interactively.
    Run {
        /// Address to listen on.
        #[arg(long, default_value = "0.0.0.0:7450")]
        listen: String,
        /// Do not listen for inbound connections.
        #[arg(long)]
        no_listen: bool,
        /// Peers to dial at start: invite link, contact name/fingerprint, or host:port.
        #[arg(long = "connect", short = 'c')]
        connect: Vec<String>,
        /// Who may connect to us.
        #[arg(long, value_enum, default_value_t = Policy::Anyone)]
        policy: Policy,
        /// Send one padded frame per interval per session, with cover traffic
        /// when idle, so an observer can't tell when you are idle, at a
        /// bandwidth cost (each frame is about 6.5 kB). On by default.
        /// Messages still go out at once, so their timing shows: --pace
        /// hides that too.
        #[arg(long, value_name = "MS", default_value_t = DEFAULT_COVER_MS, conflicts_with = "no_cover")]
        constant_rate_ms: u64,
        /// Turn cover traffic off.
        #[arg(long)]
        no_cover: bool,
        /// With cover traffic, hold what we send (messages, receipts, and
        /// relay and onion cells carried for others) for the next frame, so
        /// sending looks like idling. Slower: up to one interval per hop.
        #[arg(long, conflicts_with = "no_cover")]
        pace: bool,
        /// Dial contacts directly instead of through onion circuits first.
        #[arg(long)]
        no_onion: bool,
        /// Send photos and videos with their metadata (location, camera,
        /// times) and their original file names instead of stripping it.
        #[arg(long)]
        keep_metadata: bool,
        /// How long messages last in chats that haven't set their own timer
        /// (`30s`, `10m`, `1h`, `1d`, `1w`), or `off` (the default).
        #[arg(long, value_name = "TIME", default_value = "off")]
        disappear_default: String,
        /// Also use Bluetooth LE: advertise a private beacon, accept sessions, and connect to approved contacts nearby.
        #[arg(long)]
        ble: bool,
        /// Join Wi-Fi Direct groups that nearby approved contacts offer
        /// (through NetworkManager; the Wi-Fi interface leaves its network
        /// meanwhile): those asked for with /wifi-direct request, others
        /// after /wifi-direct join.
        #[arg(long)]
        wifi_direct: bool,
        /// Do not send or listen for LAN discovery beacons.
        #[arg(long)]
        no_discover: bool,
        /// Do not reach contacts across the internet: no rendezvous records
        /// in the public DHT and no hole punching (Appendix N). Sessions
        /// over QUIC still work on addresses you dial.
        #[arg(long)]
        no_rendezvous: bool,
        /// Never ask the router to forward the listening port (UPnP, PCP,
        /// NAT-PMP), while still reaching contacts across the internet:
        /// records in the DHT and hole punching stay on. For a machine
        /// whose port is forwarded by hand or not at all, such as a
        /// household's mailbox at home (docs/relay-node.md).
        #[arg(long)]
        no_portmap: bool,
        /// Always-on approved contact (name or fingerprint) to keep a
        /// session with for instant address updates (Appendix N).
        #[arg(long)]
        anchor: Option<String>,
        /// UDP port for LAN discovery beacons (multicast 239.255.84.86).
        #[arg(long, default_value_t = threnody_net::discovery::DEFAULT_PORT)]
        discover_port: u16,
        /// Build WireGuard tunnels to mutually approved peers on this UDP port.
        #[arg(long, value_name = "PORT", num_args = 0..=1, default_missing_value = "51820")]
        tunnel: Option<u16>,
        /// WireGuard interface name.
        #[arg(long, default_value = "thr0")]
        wg_iface: String,
        /// Push peer changes to the running interface with `wg set`
        /// (needs CAP_NET_ADMIN; bring the interface up with wg-quick first).
        #[arg(long, requires = "tunnel")]
        wg_apply: bool,
        /// Volunteer as a relay for strangers' onion circuits, reachable at
        /// this public address (repeatable). Registers with your subscribed
        /// directories (`/dir add`) and carries circuits paid with their
        /// anonymous tokens (Appendix P).
        #[arg(long = "volunteer-relay", value_name = "HOST:PORT")]
        volunteer_relay: Vec<String>,
        /// Run a relay directory reachable at this public address: list
        /// relays that register and prove reachable, and issue anonymous
        /// relay tokens. Prints the link to share.
        #[arg(long, value_name = "HOST:PORT")]
        serve_directory: Option<String>,
        /// With --serve-directory: list relays as soon as they prove
        /// reachable, without waiting for `/directory list <relay>`. Review
        /// is on by default.
        #[arg(long, requires = "serve_directory")]
        no_review_relays: bool,
        /// Accepted for older service files and does nothing: relays wait
        /// for review by default (see --no-review-relays).
        #[arg(
            long,
            requires = "serve_directory",
            conflicts_with = "no_review_relays"
        )]
        review_relays: bool,
        /// Never route through volunteer relays, even with directories
        /// subscribed.
        #[arg(long)]
        no_volunteers: bool,
        /// How many subscribed directories must list a relay before it is
        /// used (default: 1 with one subscription, else 2).
        #[arg(long, value_name = "K", default_value_t = 0)]
        directory_threshold: usize,
        /// As a mailbox, take contacts' wake-up endpoints on this push
        /// server although it isn't on a public host (repeatable): a URL
        /// prefix such as `http://127.0.0.1:8471/wp/` for the household's
        /// push server on this machine, or `https://push.home.arpa/` on the
        /// home network. Plain http only on loopback. Endpoints anywhere
        /// else on this machine or network are still refused (Appendix R).
        #[arg(long = "push-allow", value_name = "URL")]
        push_allow: Vec<String>,
        /// Keep a meeting point at a volunteer relay whatever the NAT
        /// looks like (needs a subscribed directory). A household mailbox
        /// needs one to give its contacts mailbox hints, which name the
        /// meeting point, never this machine's address (Appendix H,
        /// *Mailbox hints*).
        #[arg(long)]
        meeting_point: bool,
        /// Run as a service (systemd, a VPS relay): don't read commands
        /// from stdin, and take them over a control socket instead
        /// (`threnody ctl`): `control.sock` in the data directory, or
        /// `$THRENODY_CONTROL`. Unix only.
        #[arg(long)]
        daemon: bool,
    },
    /// Send one command (as typed in `threnody run`, e.g. `/approve bob`)
    /// to the node running here as a service (`run --daemon`), and print
    /// what it says.
    Ctl {
        /// The command and its arguments.
        #[arg(required = true, num_args = 1.., trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Show this device's WireGuard public key and overlay address.
    Tunnel,
    /// Anonymous identities (personas): separate identities for people who
    /// shouldn't be able to link you to your main one, or to each other.
    Persona {
        #[command(subcommand)]
        action: PersonaCmd,
    },
}

#[derive(Subcommand)]
enum PersonaCmd {
    /// Make a new anonymous identity.
    New {
        /// Your own label for it (never sent).
        #[arg(default_value = "anonymous")]
        label: String,
        /// Burn it (delete it and everything it kept) after this long:
        /// `30m`, `12h`, `7d`, `4w`.
        #[arg(long, value_name = "TIME")]
        burn_after: Option<String>,
        /// Store its key unprotected instead of sealing it with the keyring.
        #[arg(long)]
        no_keyring: bool,
    },
    /// List your anonymous identities.
    List,
    /// Delete an anonymous identity and everything it kept, for good.
    Burn { persona: String },
    /// Change an anonymous identity's label.
    Rename { persona: String, label: String },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Policy {
    /// Anyone who authenticates (trust on first use).
    Anyone,
    /// Only known contacts.
    Contacts,
    /// Only mutually approved contacts.
    Approved,
}

impl From<Policy> for AcceptPolicy {
    fn from(p: Policy) -> Self {
        match p {
            Policy::Anyone => Self::Anyone,
            Policy::Contacts => Self::ContactsOnly,
            Policy::Approved => Self::ApprovedOnly,
        }
    }
}

fn default_home() -> PathBuf {
    if let Some(h) = std::env::var_os("THRENODY_HOME") {
        return h.into();
    }
    if cfg!(windows)
        && let Some(a) = std::env::var_os("APPDATA")
    {
        return PathBuf::from(a).join("Threnody");
    }
    if cfg!(target_os = "macos")
        && let Some(h) = std::env::var_os("HOME")
    {
        return PathBuf::from(h).join("Library/Application Support/Threnody");
    }
    if let Some(x) = std::env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(x).join("threnody");
    }
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from);
    home.join(".local/share/threnody")
}

pub fn load_identity(home: &Home) -> Result<Identity> {
    if !home.has_identity() {
        bail!(
            "no identity in {}; run `threnody init` first",
            home.dir().display()
        );
    }
    if !home.identity_is_sealed()? {
        return home.load_identity(None).context("loading identity");
    }
    let keys = keyring::candidates(home);
    for pw in &keys {
        match home.load_identity(Some(pw.as_bytes())) {
            Err(threnody_core::Error::Decrypt) => {}
            r => return r.context("loading identity"),
        }
    }
    if !keys.is_empty() {
        eprintln!("The keyring's key no longer opens this identity; asking for the passphrase.");
    }
    let pw = read_passphrase("Passphrase: ")?;
    match home.load_identity(Some(pw.as_bytes())) {
        Err(threnody_core::Error::Decrypt) => bail!("wrong passphrase"),
        r => r.context("loading identity"),
    }
}

/// The passphrase the identity is sealed with now: the keyring's if it
/// opens it, else asked for. `None` if the identity isn't sealed.
fn current_passphrase(home: &Home) -> Result<Option<zeroize_string::Secret>> {
    current_with(home, &keyring::System, &|| {
        read_passphrase("Current passphrase: ")
    })
}

fn current_with(
    home: &Home,
    keys: &dyn keyring::Keys,
    ask: &dyn Fn() -> Result<zeroize_string::Secret>,
) -> Result<Option<zeroize_string::Secret>> {
    if !home.identity_is_sealed()? {
        return Ok(None);
    }
    if let Some(pw) = keyring_key(home, keys) {
        return Ok(Some(pw));
    }
    Ok(Some(ask()?))
}

/// The key in the keyring that opens `home`'s sealed identity, if any
/// (the main entry's, or one a cut-short re-seal left staged).
fn keyring_key(home: &Home, keys: &dyn keyring::Keys) -> Option<zeroize_string::Secret> {
    keys.candidates(home)
        .into_iter()
        .find(|pw| home.load_identity(Some(pw.as_bytes())).is_ok())
}

/// `threnody keyring on`: seals the identity with a new random key kept
/// in the keyring; false if it already was. The new key is in the keyring
/// (staged) before the identity is sealed with it, and the key that opens
/// the identity now stays until the identity on disk is sealed with the
/// new one: stopped or failing at any point, one of them opens it. Before
/// 2.0.0 the entry was replaced first, so an interruption, or an error
/// while writing, left the identity sealed under a key no one had.
fn keyring_on(
    home: &Home,
    keys: &dyn keyring::Keys,
    ask: &dyn Fn() -> Result<zeroize_string::Secret>,
) -> Result<bool> {
    if home.identity_is_sealed()?
        && let Some(pw) = keyring_key(home, keys)
    {
        // A re-seal cut short after the identity was written: finish it.
        // Otherwise there is nothing to do.
        if keys.get(home).is_none_or(|k| k.as_bytes() != pw.as_bytes()) {
            keys.promote(home, &pw)?;
        }
        return Ok(false);
    }
    let current = current_with(home, keys, ask)?;
    let new = keyring::random();
    keys.stage(home, &new)?;
    let changed =
        home.change_passphrase(current.as_ref().map(|p| p.as_bytes()), Some(new.as_bytes()));
    if let Err(e) = changed {
        keys.unstage(home);
        return Err(match e {
            threnody_core::Error::Decrypt => anyhow::anyhow!("wrong passphrase"),
            e => e.into(),
        });
    }
    keys.promote(home, &new).context(
        "the identity is sealed with a new key, kept in the keyring under a \
         temporary entry; run `threnody keyring on` again to finish",
    )?;
    Ok(true)
}

fn keyring_command(home: &Home, action: KeyringAction) -> Result<()> {
    if !home.has_identity() {
        bail!(
            "no identity in {}; run `threnody init` first",
            home.dir().display()
        );
    }
    let change =
        |current: Option<zeroize_string::Secret>, new: Option<&zeroize_string::Secret>| match home
            .change_passphrase(
                current.as_ref().map(|p| p.as_bytes()),
                new.map(|p| p.as_bytes()),
            ) {
            Err(threnody_core::Error::Decrypt) => bail!("wrong passphrase"),
            r => Ok(r?),
        };
    match action {
        KeyringAction::On => {
            if keyring_on(home, &keyring::System, &|| {
                read_passphrase("Current passphrase: ")
            })? {
                println!("The identity is now sealed with a key kept in the system keyring.");
            } else {
                println!("The identity is already sealed with a key kept in the system keyring.");
            }
        }
        KeyringAction::Off => {
            let current = current_passphrase(home)?;
            change(current, None)?;
            keyring::delete(home);
            println!("Keyring key removed; the identity is stored unprotected.");
            println!("Run `threnody passphrase` to protect it with a passphrase instead.");
        }
        KeyringAction::Status => {
            let sealed = home.identity_is_sealed()?;
            let opens = keyring_key(home, &keyring::System).is_some();
            println!(
                "{}",
                match (sealed, opens) {
                    (true, true) => "Sealed with a key kept in the system keyring.",
                    (true, false) => "Sealed with a passphrase.",
                    (false, _) =>
                        "Not protected: anyone who can read the data directory has the key.",
                }
            );
        }
    }
    Ok(())
}

/// Reads a passphrase from `$THRENODY_PASSPHRASE`, the file
/// `$THRENODY_PASSPHRASE_FILE` names, a systemd credential named
/// `threnody-passphrase`, or else the terminal.
fn read_passphrase(prompt: &str) -> Result<zeroize_string::Secret> {
    if let Ok(p) = std::env::var("THRENODY_PASSPHRASE") {
        return Ok(zeroize_string::Secret(p));
    }
    if let Some(path) = passphrase_file() {
        let mut p = std::fs::read_to_string(&path)
            .with_context(|| format!("reading the passphrase from {}", path.display()))?;
        // A file usually ends with a newline that isn't part of it.
        while p.ends_with(['\n', '\r']) {
            p.pop();
        }
        return Ok(zeroize_string::Secret(p));
    }
    Ok(zeroize_string::Secret(rpassword::prompt_password(prompt)?))
}

/// Where a passphrase given without the terminal is kept, if anywhere.
fn passphrase_file() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("THRENODY_PASSPHRASE_FILE") {
        return Some(PathBuf::from(p));
    }
    // systemd's LoadCredential= / LoadCredentialEncrypted=.
    let creds = PathBuf::from(std::env::var_os("CREDENTIALS_DIRECTORY")?);
    Some(creds.join("threnody-passphrase")).filter(|p| p.exists())
}

/// Once an identity sealed as [`identity_seal`] chose has been written
/// (`written`), makes its keyring key the main entry; if it wasn't,
/// forgets the staged key, leaving the entry that opens what is on disk.
fn seal_done(home: &Home, seal: &Seal, written: bool) -> Result<()> {
    let Seal::Keyring(pw) = seal else {
        return Ok(());
    };
    if !written {
        keyring::unstage(home);
        return Ok(());
    }
    keyring::promote(home, pw).context(
        "the identity is sealed with a key kept in the keyring under a temporary \
         entry; run `threnody keyring on` to finish",
    )?;
    println!("The identity key is sealed with a key kept in the system keyring.");
    Ok(())
}

/// What a new or restored identity is sealed with.
enum Seal {
    /// Nothing: stored unprotected.
    None,
    /// A passphrase the user chose.
    Passphrase(zeroize_string::Secret),
    /// A random key, [`keyring::stage`]d.
    Keyring(zeroize_string::Secret),
}

impl Seal {
    fn key(&self) -> Option<&[u8]> {
        match self {
            Seal::None => None,
            Seal::Passphrase(p) | Seal::Keyring(p) => Some(p.as_bytes()),
        }
    }
}

/// How a new or restored identity is sealed: by default with a key in
/// the system keyring (staged: [`seal_done`] keeps it). Without one it is refused, unless `--no-keyring`
/// says unprotected is what the user wants: before 1.1.0 it was stored
/// unprotected with only a line on stderr, easy to miss on a server.
fn identity_seal(home: &Home, passphrase: bool, no_keyring: bool) -> Result<Seal> {
    if passphrase {
        return Ok(Seal::Passphrase(new_passphrase()?));
    }
    if no_keyring {
        return Ok(Seal::None);
    }
    // Staged, not stored: the key that opens an identity there now stays
    // until the new one is written ([`seal_done`]).
    let pw = keyring::random();
    match keyring::stage(home, &pw) {
        Ok(()) => Ok(Seal::Keyring(pw)),
        Err(e) => bail!(
            "no system keyring ({e:#}) to seal the identity key with. \
             Use --passphrase (or THRENODY_PASSPHRASE, or a systemd credential) to seal it \
             with a passphrase, or --no-keyring to store it unprotected"
        ),
    }
}

/// A backup's passphrase: `$THRENODY_BACKUP_PASSPHRASE`, else asked for
/// (twice for a new backup).
fn backup_passphrase(new: bool) -> Result<zeroize_string::Secret> {
    if let Ok(p) = std::env::var("THRENODY_BACKUP_PASSPHRASE") {
        return Ok(zeroize_string::Secret(p));
    }
    if new {
        let min = threnody_core::backup::MIN_PASSPHRASE_CHARS;
        let a = zeroize_string::Secret(rpassword::prompt_password(format!(
            "Backup passphrase (at least {min} characters): "
        ))?);
        if a.0.chars().count() < min {
            bail!("a backup passphrase needs at least {min} characters");
        }
        let b = zeroize_string::Secret(rpassword::prompt_password("Repeat passphrase: ")?);
        if a.as_bytes() != b.as_bytes() {
            bail!("passphrases do not match");
        }
        return Ok(a);
    }
    Ok(zeroize_string::Secret(rpassword::prompt_password(
        "Backup passphrase: ",
    )?))
}

/// Fails if a node has `home` open, else keeps any from opening it until
/// the returned lock is dropped. Every node holds `desktop.lock` (named
/// for the desktop app, which took it first) while it runs: `run`, with
/// or without `--daemon`, and the desktop app. A daemon from before that
/// only had its control socket, so that is tried too.
fn no_node_running(home: &Home) -> Result<std::fs::File> {
    #[cfg(unix)]
    {
        let path = chat::control_path(home);
        if std::os::unix::net::UnixStream::connect(&path).is_ok() {
            bail!(
                "a node is already running here ({}); stop it first",
                path.display()
            );
        }
    }
    node_lock(home)
}

/// The shortest new identity passphrase accepted.
const MIN_PASSPHRASE_CHARS: usize = 8;

/// Asks for a new passphrase twice.
fn new_passphrase() -> Result<zeroize_string::Secret> {
    let a = read_passphrase("New passphrase: ")?;
    if std::env::var_os("THRENODY_PASSPHRASE").is_none() && passphrase_file().is_none() {
        let b = read_passphrase("Repeat passphrase: ")?;
        if a.as_bytes() != b.as_bytes() {
            bail!("passphrases do not match");
        }
    }
    if a.as_bytes().is_empty() {
        bail!("empty passphrase; use --remove to store the key unprotected");
    }
    // Argon2id slows guessing, but a few characters still fall fast.
    if a.0.chars().count() < MIN_PASSPHRASE_CHARS {
        bail!("a passphrase needs at least {MIN_PASSPHRASE_CHARS} characters");
    }
    Ok(a)
}

mod zeroize_string {
    /// A passphrase string that is wiped from memory on drop.
    pub struct Secret(pub String);

    impl Secret {
        pub fn as_bytes(&self) -> &[u8] {
            self.0.as_bytes()
        }
    }

    impl Drop for Secret {
        fn drop(&mut self) {
            zeroize::Zeroize::zeroize(&mut self.0);
        }
    }
}

/// Resolves a contact by name or fingerprint prefix.
pub fn find_contact<'a>(
    contacts: &'a threnody_core::store::Contacts,
    q: &str,
) -> Result<&'a Contact> {
    match contacts.find(q) {
        Lookup::Found(c) => Ok(c),
        Lookup::None => bail!("no contact matches {q:?}"),
        Lookup::Ambiguous(v) => {
            let names: Vec<_> = v.iter().map(|c| c.label()).collect();
            bail!("{q:?} is ambiguous: {}", names.join(", "))
        }
    }
}

pub fn describe_contact(c: &Contact) -> String {
    let approval = match (c.local_approved, c.remote_approved) {
        (true, true) => "mutually approved",
        (true, false) => "approved by you",
        (false, true) => "approved by them",
        (false, false) => "not approved",
    };
    let verified = if c.verified { "verified" } else { "unverified" };
    let addr = c.last_addr.as_deref().unwrap_or("-");
    format!("{:<40} {approval}, {verified}, last addr {addr}", c.label())
}

/// `println!` panics once stdout is a closed pipe (`threnody id | head
/// -0`): stop quietly instead, as other command-line tools do.
fn quiet_on_closed_stdout() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let msg = info.payload().downcast_ref::<String>().map(String::as_str);
        if msg.is_some_and(|m| {
            m.starts_with("failed printing to stdout") && m.contains("Broken pipe")
        }) {
            std::process::exit(0);
        }
        default(info);
    }));
}

fn main() -> Result<()> {
    quiet_on_closed_stdout();
    let cli = Cli::parse();
    let main_home = Home::new(cli.home.unwrap_or_else(default_home));
    // Before the staged restore below, which would restore a backup only
    // for it to be erased.
    if let Cmd::Wipe { yes } = cli.cmd {
        if cli.persona.is_some() {
            bail!(
                "wipe erases everything; to delete one anonymous identity use `threnody persona burn`"
            );
        }
        return wipe_command(&main_home, yes);
    }
    // The desktop app stages a restore and quits; finish it if it hasn't.
    if threnody_core::backup::staging_dir(main_home.dir()).is_ok_and(|d| d.exists())
        && let Ok(_lock) = no_node_running(&main_home)
        && threnody_core::backup::apply_staged_restore(&main_home)?
    {
        eprintln!("Finished restoring a backup.");
    }
    if let Cmd::Persona { action } = cli.cmd {
        return persona_command(&main_home, action);
    }
    // As a persona, every command works on the persona's own home; the
    // main identity is kept only to sign a reveal (`/reveal`).
    let main_dir = main_home.dir().to_path_buf();
    let (home, main_identity, persona_info) = match &cli.persona {
        Some(q) => {
            let main = load_identity(&main_home)?;
            let personas = Personas::new(&main_home, &main);
            for id in burn_expired(&personas, threnody_core::now_ms())? {
                eprintln!("Burned expired anonymous identity {id}.");
            }
            let info = find_persona(&personas.list()?, q)?;
            (personas.home(&info.id)?, Some(main), Some(info))
        }
        None => (main_home, None, None),
    };
    match cli.cmd {
        Cmd::Persona { .. } | Cmd::Wipe { .. } => unreachable!(),
        Cmd::Init {
            force,
            passphrase,
            no_keyring,
        } => {
            if home.has_identity() && !force {
                bail!(
                    "identity already exists in {} (--force replaces it and everything it kept)",
                    home.dir().display()
                );
            }
            let _lock = no_node_running(&home)?;
            // Chosen first: with no keyring, the old identity stays.
            let seal = identity_seal(&home, passphrase, no_keyring)?;
            // What the old identity kept is sealed under its seed and
            // names its contacts: none of it belongs to the new one.
            let created = home
                .remove_identity_files()
                .and_then(|_| home.create_identity(seal.key()));
            seal_done(&home, &seal, created.is_ok())?;
            let id = created?;
            println!("Created identity in {}", home.dir().display());
            println!("Fingerprint: {}", id.public().fingerprint());
        }
        Cmd::Keyring { action } => keyring_command(&home, action)?,
        Cmd::Backup { .. } if main_identity.is_some() => {
            bail!("anonymous identities aren't backed up: a backup would link them to you")
        }
        Cmd::Backup { file, force } => {
            let id = load_identity(&home)?;
            let pw = backup_passphrase(true)?;
            let backup = home.export_backup(&id, &pw.0)?;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true);
            if force {
                opts.create(true).truncate(true);
            } else {
                opts.create_new(true);
            }
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            let mut f = opts.open(&file).with_context(|| {
                format!(
                    "creating {}{}",
                    file.display(),
                    if force { "" } else { " (--force replaces it)" }
                )
            })?;
            std::io::Write::write_all(&mut f, &backup)?;
            f.sync_all()?;
            println!("Backup saved to {}.", file.display());
            println!("It holds your identity: keep it and its passphrase safe.");
        }
        Cmd::Restore { .. } if main_identity.is_some() => {
            bail!("restore into your main identity (without --persona)")
        }
        Cmd::Restore {
            file,
            force,
            passphrase,
            no_keyring,
        } => {
            if home.has_identity() && !force {
                bail!(
                    "{} already has an identity; --force replaces it, its contacts, history and anonymous identities",
                    home.dir().display()
                );
            }
            let _lock = no_node_running(&home)?;
            let backup =
                std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
            let pw = backup_passphrase(false)?;
            // Check the passphrase before making a keyring key.
            match threnody_core::backup::inspect_backup(&backup, &pw.0) {
                Err(threnody_core::Error::Decrypt) => {
                    bail!("wrong passphrase, or the backup is damaged")
                }
                r => r?,
            };
            let seal = identity_seal(&home, passphrase, no_keyring)?;
            // The keyring's key for the identity there now is replaced
            // only once the restored one is written.
            let restored = home.restore_backup(&backup, &pw.0, seal.key());
            seal_done(&home, &seal, restored.is_ok())?;
            let restored = match restored {
                Err(threnody_core::Error::Decrypt) => {
                    bail!("wrong passphrase, or the backup is damaged")
                }
                r => r?,
            };
            println!(
                "Restored {} from a backup made {}.",
                restored.identity.public().fingerprint(),
                made_ago(restored.created_ms, threnody_core::now_ms())
            );
        }
        Cmd::Passphrase { remove } => {
            let current = current_passphrase(&home)?;
            let new = if remove {
                None
            } else {
                Some(new_passphrase()?)
            };
            match home.change_passphrase(
                current.as_ref().map(|p| p.as_bytes()),
                new.as_ref().map(|p| p.as_bytes()),
            ) {
                Err(threnody_core::Error::Decrypt) => bail!("wrong passphrase"),
                r => r?,
            }
            // A passphrase of the user's own replaces the keyring's.
            keyring::delete(&home);
            println!(
                "{}",
                if remove {
                    "Passphrase removed."
                } else {
                    "Passphrase set."
                }
            );
        }
        Cmd::Tunnel => {
            let id = load_identity(&home)?;
            let keys = threnody_core::tunnel::WgKeys::derive(&id);
            println!("WireGuard public key  {}", keys.public_base64());
            println!(
                "Overlay address       {}",
                threnody_core::tunnel::overlay_addr(&id.public())
            );
            let p = threnody_core::tunnel::overlay_prefix();
            println!(
                "Overlay network       {:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}::/48",
                p[0], p[1], p[2], p[3], p[4], p[5]
            );
        }
        Cmd::Id => {
            let id = load_identity(&home)?;
            println!("{}", id.public().fingerprint());
            if let Some(b) = home.load_state(&id, "account")?
                && let Ok(chain) = threnody_core::account::AccountChain::decode(&b)
            {
                println!(
                    "account {} ({} device(s))",
                    chain.id().fingerprint(),
                    chain.state().devices.len()
                );
            }
        }
        Cmd::Link { .. } if main_identity.is_some() => {
            bail!("an anonymous identity can't be linked with other devices")
        }
        Cmd::Link { code } => {
            let code: threnody_core::account::LinkCode =
                code.parse().context("parsing link code")?;
            let identity = load_identity(&home)?;
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async move {
                let (node, mut events) = threnody_net::Node::new(threnody_net::NodeConfig {
                    home,
                    identity,
                    policy: threnody_net::AcceptPolicy::Anyone,
                    constant_rate: None,
                    tunnel_port: None,
                })?;
                println!("Linking with {} at {}…", code.device, code.addr);
                let account = node.link_with(&code).await?;
                println!("Joined account {}", account.fingerprint());
                // Give the existing device a moment to send our contacts.
                let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    while let Some(e) = events.recv().await {
                        if matches!(e, threnody_net::Event::ContactsSynced { .. }) {
                            println!("Contacts synced.");
                            break;
                        }
                    }
                })
                .await;
                node.shutdown();
                anyhow::Ok(())
            })?;
        }
        Cmd::Invite { addr, no_qr } => {
            let id = load_identity(&home)?;
            // The key that finds this device across the internet; `run`
            // keeps its addresses there (unless --no-rendezvous).
            let key = home
                .load_state(&id, threnody_net::INVITE_KEY_STATE)?
                .and_then(|b| InviteKey::from_bytes(&b).ok());
            let key = match key {
                Some(k) => k,
                None => {
                    let k = InviteKey::generate();
                    home.save_state(&id, threnody_net::INVITE_KEY_STATE, k.as_bytes())?;
                    k
                }
            };
            let link = InviteLink {
                fingerprint: id.public().fingerprint(),
                addrs: addr
                    .split(',')
                    .map(str::trim)
                    .filter(|a| !a.is_empty())
                    .map(str::to_owned)
                    .collect(),
                key: Some(key),
                meet: None,
            }
            .to_string();
            println!("{link}");
            if !no_qr {
                let code = qrcode::QrCode::new(link.as_bytes())?;
                let art = code
                    .render::<qrcode::render::unicode::Dense1x2>()
                    .dark_color(qrcode::render::unicode::Dense1x2::Light)
                    .light_color(qrcode::render::unicode::Dense1x2::Dark)
                    .build();
                println!("{art}");
            }
        }
        Cmd::Contacts => {
            let contacts = home.load_contacts(&load_identity(&home)?)?;
            let mut any = false;
            for c in contacts.iter() {
                any = true;
                println!("{}", describe_contact(c));
            }
            if !any {
                println!("No contacts yet.");
            }
        }
        Cmd::Name { peer, name } => {
            let id = load_identity(&home)?;
            edit_contact(&home, &id, &peer, |c| c.petname = Some(name))?
        }
        Cmd::Approve { peer } => {
            edit_contact(&home, &load_identity(&home)?, &peer, |c| {
                c.local_approved = true;
                c.approval_changed_ms = threnody_core::now_ms();
            })?;
            println!("Approved. The peer learns this at your next session.");
        }
        Cmd::Revoke { peer } => {
            // Dated, so our other devices follow it rather than undo it,
            // and the discovery keys go as with any revocation.
            edit_contact(&home, &load_identity(&home)?, &peer, |c| {
                c.local_approved = false;
                c.approval_changed_ms = threnody_core::now_ms();
                c.clear_discovery_keys();
            })?;
            println!("Revoked. The peer learns this at your next session.");
        }
        Cmd::Verify { peer } => {
            let id = load_identity(&home)?;
            let contacts = home.load_contacts(&id)?;
            let c = find_contact(&contacts, &peer)?;
            println!(
                "Safety number with {}:\n\n  {}\n",
                c.label(),
                safety_number(&id.public(), &c.key)
            );
            print!("Does it match what your contact sees? [y/N] ");
            std::io::stdout().flush()?;
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line)?;
            let ok = line.trim().eq_ignore_ascii_case("y");
            edit_contact(&home, &id, &peer, |c| c.verified = ok)?;
            println!(
                "{}",
                if ok {
                    "Marked verified."
                } else {
                    "Not verified."
                }
            );
        }
        Cmd::Forget { peer } => {
            let _lock = contacts_editable(&home)?;
            let id = load_identity(&home)?;
            let mut contacts = home.load_contacts(&id)?;
            let c = find_contact(&contacts, &peer)?;
            let (key, account) = (c.key, c.account);
            // Every device of their account, and the conversation.
            let keys: Vec<_> = contacts
                .iter()
                .filter(|o| o.key == key || (account.is_some() && o.account == account))
                .map(|o| o.key)
                .collect();
            let now = threnody_core::now_ms();
            for k in &keys {
                contacts.forget(k, now);
            }
            home.save_contacts(&id, &contacts)?;
            let conv = threnody_core::history::ConversationId::Peer(
                account.map_or(*key.as_bytes(), |a| a.0),
            );
            home.delete_history(&id, conv)?;
            println!(
                "Deleted {} and your conversation; your other devices follow when they sync.",
                key.fingerprint()
            );
        }
        Cmd::Run {
            listen,
            no_listen,
            connect,
            policy,
            constant_rate_ms,
            no_cover,
            pace,
            no_onion,
            keep_metadata,
            disappear_default,
            tunnel,
            wg_iface,
            wg_apply,
            no_discover,
            no_rendezvous,
            no_portmap,
            anchor,
            discover_port,
            ble,
            wifi_direct,
            volunteer_relay,
            serve_directory,
            no_review_relays,
            review_relays: _,
            no_volunteers,
            directory_threshold,
            push_allow,
            meeting_point,
            daemon,
        } => {
            // Two nodes with one identity would overwrite each other's
            // sessions, prekeys and contacts.
            let _lock = no_node_running(&home)?;
            let identity = load_identity(&home)?;
            let persona = main_identity.is_some();
            // The main identity's node burns its expired anonymous
            // identities as it runs; an anonymous identity's node stops
            // when its own time is up, and burns it below.
            let burn_personas: Option<chat::BurnExpired> = (!persona).then(|| {
                let (dir, main) = (main_dir.clone(), Identity::from_seed(&identity.seed()));
                Box::new(move || {
                    let home = Home::new(&dir);
                    burn_expired(&Personas::new(&home, &main), threnody_core::now_ms())
                }) as chat::BurnExpired
            });
            let burn_self = main_identity
                .as_ref()
                .map(|m| Identity::from_seed(&m.seed()))
                .zip(persona_info.clone());
            if persona && (!volunteer_relay.is_empty() || serve_directory.is_some()) {
                bail!(
                    "anonymous identities can't volunteer or run a directory: both publish \
                     the identity with this machine's address"
                );
            }
            if persona && (ble || wifi_direct || tunnel.is_some()) {
                eprintln!(
                    "Bluetooth, Wi-Fi Direct and tunnels are off for anonymous identities: \
                     each would show nearby devices or contacts who you are."
                );
            }
            // An anonymous identity listens on none of this machine's
            // addresses: anyone reaching them could learn its fingerprint
            // and tie it to the main identity there (Appendix M). It is
            // reached at its meeting point; only loopback may be asked for.
            let no_listen = no_listen || (persona && listen == "0.0.0.0:7450");
            let push_allow = push_allow
                .iter()
                .map(|u| {
                    threnody_core::push::AllowedPush::parse(u).map_err(|_| {
                        anyhow::anyhow!(
                            "--push-allow {u:?}: expected a URL prefix such as \
                             http://127.0.0.1:8471/wp/ (https unless on loopback; no user, \
                             query or wildcard)"
                        )
                    })
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            let control = daemon.then(|| chat::control_path(&home));
            let rt = tokio::runtime::Runtime::new()?;
            let r = rt.block_on(chat::run(chat::Options {
                home,
                identity,
                main_identity,
                listen: (!no_listen).then_some(listen),
                connect,
                policy: policy.into(),
                constant_rate: (!no_cover)
                    .then(|| std::time::Duration::from_millis(constant_rate_ms.max(10))),
                pace: pace && !no_cover,
                onion_first: !no_onion,
                strip_metadata: !keep_metadata,
                default_timer: match disappear_default.as_str() {
                    "off" => None,
                    t => Some(chat::parse_duration(t).ok_or_else(|| {
                        anyhow::anyhow!("--disappear-default: expected 30s, 10m, 1h, 1d, 1w or off")
                    })?),
                },
                discover: (!no_discover && !persona).then_some(discover_port),
                rendezvous: !no_rendezvous && !persona,
                port_map: !no_portmap,
                anchor,
                ble: ble && !persona,
                wifi_direct: wifi_direct && !persona,
                tunnel: tunnel.filter(|_| !persona).map(|port| chat::TunnelOptions {
                    port,
                    iface: wg_iface,
                    apply: wg_apply,
                }),
                volunteer_relay,
                serve_directory: directory_opts(serve_directory, no_review_relays),
                use_volunteers: !no_volunteers,
                directory_threshold,
                push_allow,
                meeting_point,
                control,
                expires_ms: persona_info.as_ref().and_then(|p| p.expires_ms),
                burn_personas,
            }));
            // Don't wait on a stdin read still pending after a signal.
            rt.shutdown_timeout(std::time::Duration::from_secs(1));
            r?;
            if let Some((main, info)) = burn_self
                && info
                    .expires_ms
                    .is_some_and(|t| t <= threnody_core::now_ms())
            {
                // Its node (this one) has stopped; the lock is ours.
                let main_home = Home::new(&main_dir);
                let personas = Personas::new(&main_home, &main);
                keyring::delete(&personas.home(&info.id)?);
                personas.burn(&info.id)?;
                println!(
                    "Burned {} ({}): its time was up, and its keys and everything it kept are gone.",
                    info.id, info.label
                );
            }
        }
        Cmd::Ctl { command } => ctl(&home, &command.join(" "))?,
    }
    Ok(())
}

/// Sends `command` to the service's control socket and prints the answer.
#[cfg(unix)]
fn ctl(home: &Home, command: &str) -> Result<()> {
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    let path = chat::control_path(home);
    let mut s = UnixStream::connect(&path).with_context(|| {
        format!(
            "no node running as a service here ({}); start one with `threnody run --daemon`",
            path.display()
        )
    })?;
    s.write_all(command.as_bytes())?;
    s.write_all(b"\n")?;
    s.shutdown(std::net::Shutdown::Write)?;
    let mut answer = String::new();
    s.read_to_string(&mut answer)?;
    print!("{answer}");
    if answer.lines().any(|l| l.starts_with("! ")) {
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(not(unix))]
fn ctl(_: &Home, _: &str) -> Result<()> {
    bail!("`threnody ctl` needs Unix (the service's control socket)")
}

fn find_persona(
    list: &[threnody_core::persona::PersonaInfo],
    q: &str,
) -> Result<threnody_core::persona::PersonaInfo> {
    let hits: Vec<_> = list
        .iter()
        .filter(|p| p.id.starts_with(q) || p.label.to_lowercase().starts_with(&q.to_lowercase()))
        .collect();
    match hits.as_slice() {
        [p] => Ok((*p).clone()),
        [] => bail!("no anonymous identity matches {q:?}; see `threnody persona list`"),
        _ => bail!("{q:?} matches several anonymous identities; use more of the id"),
    }
}

/// A rough duration: "6 days", "3 hours", "a minute".
fn about(ms: u64) -> String {
    let s = ms / 1000;
    let (n, unit) = match s {
        0..60 => return "under a minute".into(),
        60..3600 => (s / 60, "minute"),
        3600..86_400 => (s / 3600, "hour"),
        _ => (s / 86_400, "day"),
    };
    if n == 1 {
        format!("1 {unit}")
    } else {
        format!("{n} {unit}s")
    }
}

/// How long before `now_ms` something made at `at_ms` was made: "3 days
/// ago", "under a minute ago" ("just now" when the clock is behind it).
fn made_ago(at_ms: u64, now_ms: u64) -> String {
    match now_ms.checked_sub(at_ms) {
        Some(d) => format!("{} ago", about(d)),
        None => "just now".into(),
    }
}

/// Holds `home`'s node lock (see [`no_node_running`]) until dropped, or
/// fails if a node has it.
fn node_lock(home: &Home) -> Result<std::fs::File> {
    std::fs::create_dir_all(home.dir())?;
    let f = std::fs::File::create(home.dir().join("desktop.lock"))?;
    if f.try_lock().is_err() {
        bail!(
            "a node is already running with {} (threnody run, or the app); stop it first",
            home.dir().display()
        );
    }
    Ok(f)
}

/// Burns the anonymous identities whose time is up, with their keyring
/// entries; returns their ids. One whose node is running is left to it:
/// the node stops at that time and burns it then.
fn burn_expired(personas: &Personas, now_ms: u64) -> Result<Vec<String>> {
    let mut burned = Vec::new();
    for p in personas.list()? {
        if !p.expires_ms.is_some_and(|t| t <= now_ms) {
            continue;
        }
        let home = personas.home(&p.id)?;
        let Ok(_lock) = node_lock(&home) else {
            continue;
        };
        keyring::delete(&home);
        personas.burn(&p.id)?;
        burned.push(p.id);
    }
    Ok(burned)
}

/// `threnody wipe`: erases `home` (see `Home::erase`), the keyring
/// entries of its identities, and, for the default home the desktop app
/// shares, the desktop app's settings.
fn wipe_command(home: &Home, yes: bool) -> Result<()> {
    let lock = no_node_running(home)?;
    if !yes {
        print!(
            "This erases everything in {}: identity, contacts, history, received files and \
             anonymous identities. Contacts and your other devices are not told. \
             Type 'erase' to continue: ",
            home.dir().display()
        );
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        if line.trim() != "erase" {
            bail!("not erased");
        }
    }
    // Only sealed identities have an identity entry in the keyring: don't
    // touch the keyring for the others. The desktop app's app-lock pepper
    // outlives the seal (it is kept when the identity is re-keyed or
    // unsealed), so it goes whenever the app lock is on too.
    let sealed = |dir: &std::path::Path| {
        let h = Home::new(dir);
        h.has_identity() && h.identity_is_sealed().unwrap_or(true)
    };
    let main_sealed = sealed(home.dir());
    let peppered = main_sealed || home.app_lock_enabled();
    let mut keyed = Vec::new();
    if main_sealed {
        keyed.push(home.dir().to_path_buf());
    }
    if let Ok(entries) = std::fs::read_dir(home.dir().join("personas")) {
        keyed.extend(entries.flatten().map(|e| e.path()).filter(|p| sealed(p)));
    }
    // Windows can't delete a file that is open; elsewhere the lock is
    // held across the erase.
    #[cfg(windows)]
    drop(lock);
    let erased = home.erase()?;
    if peppered {
        keyring::delete_lock_pepper(home);
    }
    for h in erased.homes.iter().filter(|h| keyed.contains(h)) {
        keyring::delete(&Home::new(h));
    }
    #[cfg(not(windows))]
    drop(lock);
    let abs = |p: &std::path::Path| std::path::absolute(p).ok();
    if abs(home.dir()).is_some() && abs(home.dir()) == abs(&default_home()) {
        let conf = desktop_config_dir();
        let _ = std::fs::remove_file(conf.join("desktop.conf"));
        let _ = std::fs::remove_dir(&conf);
    }
    for p in &erased.left {
        println!("Kept, not Threnody's: {}", p.display());
    }
    println!(
        "The desktop app's Downloads/Threnody folder isn't touched; \
         \"Erase all Threnody data\" in the app removes it."
    );
    println!("Erased.");
    Ok(())
}

/// Where the desktop app keeps its settings (`desktop.conf`).
fn desktop_config_dir() -> PathBuf {
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(x).join("threnody");
    }
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from);
    home.join(".config/threnody")
}

fn persona_command(main_home: &Home, action: PersonaCmd) -> Result<()> {
    let main = load_identity(main_home)?;
    let personas = Personas::new(main_home, &main);
    let now = threnody_core::now_ms();
    for id in burn_expired(&personas, now)? {
        println!("Burned expired anonymous identity {id}.");
    }
    match action {
        PersonaCmd::New {
            label,
            burn_after,
            no_keyring,
        } => {
            let expires = match burn_after {
                Some(t) => {
                    let secs = chat::parse_duration(&t).ok_or_else(|| {
                        anyhow::anyhow!("--burn-after: expected 30m, 12h, 7d or 4w")
                    })?;
                    Some(now + u64::from(secs) * 1000)
                }
                None => None,
            };
            // Sealed like the main identity, from its first write: with a
            // keyring key of its own.
            let pw = (!no_keyring).then(keyring::random);
            let (info, home, identity) =
                personas.create(&label, expires, pw.as_ref().map(|p| p.as_bytes()), now)?;
            if let Some(pw) = &pw
                && let Err(e) = keyring::store(&home, pw)
            {
                // Nowhere to keep its key.
                home.change_passphrase(Some(pw.as_bytes()), None)?;
                eprintln!("No system keyring ({e:#}); its key is stored unprotected.");
            }
            println!("Anonymous identity {} ({label})", info.id);
            println!("Fingerprint: {}", identity.public().fingerprint());
            if let Some(t) = info.expires_ms {
                println!("Burns itself in {}.", about(t - now));
            }
            println!("Use it with: threnody --persona {} run", info.id);
            println!(
                "Invite with: threnody --persona {} invite <your-ip>:<port>",
                info.id
            );
        }
        PersonaCmd::List => {
            let list = personas.list()?;
            if list.is_empty() {
                println!("No anonymous identities. `threnody persona new <label>` makes one.");
            }
            for p in list {
                let fp = personas
                    .home(&p.id)
                    .ok()
                    .and_then(|h| {
                        let pw = keyring::get(&h);
                        h.load_identity(pw.as_ref().map(|p| p.as_bytes())).ok()
                    })
                    .map_or_else(|| "?".to_owned(), |i| i.public().fingerprint().to_string());
                let burns = p.expires_ms.map_or_else(String::new, |t| {
                    format!(", burns in {}", about(t.saturating_sub(now)))
                });
                println!("{}  {:<20} {fp}{burns}", p.id, p.label);
            }
        }
        PersonaCmd::Burn { persona } => {
            let info = find_persona(&personas.list()?, &persona)?;
            let home = personas.home(&info.id)?;
            // Its running node would keep it reachable and write it back.
            let _lock = node_lock(&home)?;
            keyring::delete(&home);
            personas.burn(&info.id)?;
            println!(
                "Burned {} ({}): its keys and everything it kept are gone.",
                info.id, info.label
            );
        }
        PersonaCmd::Rename { persona, label } => {
            let info = find_persona(&personas.list()?, &persona)?;
            personas.rename(&info.id, &label)?;
            println!("Renamed {} to {label}.", info.id);
        }
    }
    Ok(())
}

/// The directory to serve, and whether relays wait for the operator's
/// review before they're listed: yes unless `--no-review-relays` (every
/// protection is on until turned off).
fn directory_opts(serve: Option<String>, no_review: bool) -> Option<(String, bool)> {
    serve.map(|a| (a, !no_review))
}

/// [`no_node_running`]; a running node keeps contacts in memory and
/// would write over the change, so it has to make it.
fn contacts_editable(home: &Home) -> Result<std::fs::File> {
    no_node_running(home).map_err(|e| {
        anyhow::anyhow!("{e}, or make the change through it (threnody ctl, or the app)")
    })
}

fn edit_contact(
    home: &Home,
    identity: &Identity,
    peer: &str,
    f: impl FnOnce(&mut Contact),
) -> Result<()> {
    // A running node keeps contacts in memory and would write over this.
    let _lock = contacts_editable(home)?;
    let mut contacts = home.load_contacts(identity)?;
    let key = find_contact(&contacts, peer)?.key;
    if let Some(c) = contacts.get_mut(&key) {
        f(c);
    }
    home.save_contacts(identity, &contacts)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An in-memory keyring that can be told to fail a step.
    #[derive(Default)]
    struct FakeKeys {
        main: std::cell::RefCell<Option<String>>,
        pending: std::cell::RefCell<Option<String>>,
        fail_stage: std::cell::Cell<bool>,
        fail_promote: std::cell::Cell<bool>,
    }

    impl keyring::Keys for FakeKeys {
        fn get(&self, _: &Home) -> Option<zeroize_string::Secret> {
            self.main.borrow().clone().map(zeroize_string::Secret)
        }
        fn candidates(&self, h: &Home) -> Vec<zeroize_string::Secret> {
            let pending = self.pending.borrow().clone().map(zeroize_string::Secret);
            self.get(h).into_iter().chain(pending).collect()
        }
        fn stage(&self, _: &Home, pw: &zeroize_string::Secret) -> Result<()> {
            if self.fail_stage.get() {
                bail!("no keyring");
            }
            *self.pending.borrow_mut() = Some(pw.0.clone());
            Ok(())
        }
        fn promote(&self, _: &Home, pw: &zeroize_string::Secret) -> Result<()> {
            if self.fail_promote.get() {
                bail!("the keyring is locked");
            }
            *self.main.borrow_mut() = Some(pw.0.clone());
            *self.pending.borrow_mut() = None;
            Ok(())
        }
        fn unstage(&self, _: &Home) {
            *self.pending.borrow_mut() = None;
        }
    }

    fn opens(home: &Home, keys: &FakeKeys) -> bool {
        keyring_key(home, keys).is_some()
    }

    /// Whatever step of `keyring on` fails, the identity on disk still
    /// opens with a key the keyring holds (or the passphrase it had), and
    /// running it again finishes the job.
    #[test]
    fn keyring_on_never_strands_the_identity() {
        let never = || -> Result<zeroize_string::Secret> { panic!("asked for a passphrase") };
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path());
        home.create_identity(None).unwrap();
        let keys = FakeKeys::default();
        assert!(keyring_on(&home, &keys, &never).unwrap());
        assert!(home.identity_is_sealed().unwrap() && opens(&home, &keys));
        assert!(keys.pending.borrow().is_none());
        // Again: nothing changes (before, the entry was replaced first).
        let (before, sealed) = (
            keys.main.borrow().clone(),
            std::fs::read(dir.path().join("identity.cbor")).ok(),
        );
        assert!(!keyring_on(&home, &keys, &never).unwrap());
        assert_eq!(*keys.main.borrow(), before);
        assert_eq!(std::fs::read(dir.path().join("identity.cbor")).ok(), sealed);

        // From a passphrase, with the keyring failing to take the new key
        // as the main entry after the identity was sealed with it: it
        // still opens (the staged key), and running it again finishes.
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path());
        home.create_identity(Some(b"correct horse")).unwrap();
        let keys = FakeKeys::default();
        let ask = || Ok(zeroize_string::Secret("correct horse".into()));
        keys.fail_promote.set(true);
        assert!(keyring_on(&home, &keys, &ask).is_err());
        assert!(opens(&home, &keys), "stranded by a failed promote");
        keys.fail_promote.set(false);
        assert!(!keyring_on(&home, &keys, &never).unwrap());
        assert!(keys.pending.borrow().is_none() && opens(&home, &keys));

        // A wrong passphrase, or no keyring: nothing changes.
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path());
        home.create_identity(Some(b"correct horse")).unwrap();
        let keys = FakeKeys::default();
        let wrong = || Ok(zeroize_string::Secret("wrong".into()));
        assert!(keyring_on(&home, &keys, &wrong).is_err());
        assert!(keys.main.borrow().is_none() && keys.pending.borrow().is_none());
        assert!(home.load_identity(Some(b"correct horse")).is_ok());
        keys.fail_stage.set(true);
        assert!(keyring_on(&home, &keys, &ask).is_err());
        assert!(home.load_identity(Some(b"correct horse")).is_ok());
    }

    #[test]
    fn a_backup_age_is_how_long_ago_it_was_made() {
        // 2026-11-05, and a backup made two days before.
        let now = 1_793_923_200_000;
        assert_eq!(made_ago(now - 2 * 86_400_000, now), "2 days ago");
        assert_eq!(made_ago(now - 5_000, now), "under a minute ago");
        assert_eq!(made_ago(now + 5_000, now), "just now");
    }

    /// `--pace` turns pacing on, and only goes with cover traffic.
    #[test]
    fn pacing_is_a_run_option() {
        let pace = |args: &[&str]| {
            Cli::try_parse_from(["threnody", "run"].iter().chain(args)).map(|c| match c.cmd {
                Cmd::Run { pace, .. } => pace,
                _ => unreachable!(),
            })
        };
        assert!(!pace(&[]).unwrap());
        assert!(pace(&["--pace"]).unwrap());
        assert!(pace(&["--pace", "--constant-rate-ms", "10000"]).unwrap());
        assert!(pace(&["--pace", "--no-cover"]).is_err());
    }

    /// The directory options `args` give `threnody run`.
    fn directory(args: &[&str]) -> Option<(String, bool)> {
        let cli = Cli::try_parse_from(["threnody", "run"].iter().chain(args)).unwrap();
        let Cmd::Run {
            serve_directory,
            no_review_relays,
            ..
        } = cli.cmd
        else {
            unreachable!()
        };
        directory_opts(serve_directory, no_review_relays)
    }

    #[test]
    fn directories_review_relays_unless_told_not_to() {
        let at = "dir.example.org:7450";
        assert_eq!(directory(&[]), None);
        assert_eq!(
            directory(&["--serve-directory", at]),
            Some((at.into(), true))
        );
        assert_eq!(
            directory(&["--serve-directory", at, "--no-review-relays"]),
            Some((at.into(), false))
        );
        // Older service files still start.
        assert_eq!(
            directory(&["--serve-directory", at, "--review-relays"]),
            Some((at.into(), true))
        );
        assert!(
            Cli::try_parse_from([
                "threnody",
                "run",
                "--serve-directory",
                at,
                "--review-relays",
                "--no-review-relays"
            ])
            .is_err()
        );
    }
}
