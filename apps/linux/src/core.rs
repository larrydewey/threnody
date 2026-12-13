//! The nodes behind the window: the main identity's and one per anonymous
//! identity, each with a thread draining its events. Received files are
//! saved here, approved contacts redialed, and everything the window
//! needs to hear about is passed to it over a channel.
//!
//! Every `ThrenodyNode` call blocks, so the window calls into this from
//! worker threads (see `ui::bg`).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use threnody_ffi::{
    Clip, ContactInfo, FileOptions, GroupInfo, GroupInvite, HistoryEntry, NodeEvent, PersonaRecord,
    SearchHit, ThrenodyNode,
};

use crate::keyring;
use crate::settings::{self, Settings};

pub type Node = Arc<ThrenodyNode>;

/// The port the main identity listens on, as on Android and in the CLI.
pub const PORT: u16 = 7450;

/// How long after "Faster link" the Wi-Fi Direct group offered back is
/// joined without asking (as the CLI's `/wifi-direct request`).
const ASKED_FOR: Duration = Duration::from_secs(120);

/// A Wi-Fi Direct group a contact offered without being asked, kept for
/// "Faster link" to take.
struct DirectOffered {
    peer: String,
    ssid: String,
    passphrase: String,
    addr: String,
    at: Instant,
}

/// What the window hears from the nodes.
pub enum UiEvent {
    /// `persona` is the anonymous identity it concerns (`None`: the main one).
    Node {
        persona: Option<String>,
        event: NodeEvent,
    },
    Log(String),
    /// An anonymous identity was created, burned or renamed.
    PersonasChanged,
}

/// Set while erasing everything: files kept outside the node's data
/// directory handle (media, clips, downloads) mustn't be written any more.
pub static WIPING: AtomicBool = AtomicBool::new(false);

/// How a new identity is protected.
pub enum Protect {
    /// A random key kept in the system keyring (the default).
    Keyring,
    Passphrase(String),
    /// Stored unprotected: only when the user explicitly chose it.
    Nothing,
}

/// Why the main identity didn't open.
pub enum OpenError {
    /// It is sealed and the keyring can't open it: ask for the passphrase.
    NeedPassphrase,
    /// A new identity, and there is no keyring to seal it with.
    NoKeyring(String),
    Failed(String),
}

/// Opens (creating on first use) the identity in `home`. An existing plain
/// identity is sealed with a keyring key first, when there is a keyring.
pub fn open_main(
    home: &Path,
    protect: Option<Protect>,
    passphrase: Option<String>,
) -> Result<Node, OpenError> {
    let dir = home.display().to_string();
    let store = threnody_core::store::Home::new(home);
    let failed = |e: threnody_ffi::ThrenodyError| OpenError::Failed(e.to_string());
    // A restore staged from Preferences (`backup.rs`) finishes here.
    threnody_ffi::apply_staged_restore(dir.clone())
        .map_err(|e| OpenError::Failed(format!("finishing a restore from a backup: {e}")))?;
    if !store.has_identity() {
        let pw = match protect.unwrap_or(Protect::Keyring) {
            Protect::Keyring => match keyring::create(home) {
                Ok(pw) => Some(pw.0.clone()),
                Err(e) => return Err(OpenError::NoKeyring(e)),
            },
            Protect::Passphrase(p) => Some(p),
            Protect::Nothing => None,
        };
        return ThrenodyNode::open(dir, pw, None).map_err(failed);
    }
    if !threnody_ffi::identity_is_sealed(dir.clone()).map_err(failed)? {
        // Seal a plain identity, as `threnody keyring on` would.
        if let Ok(pw) = keyring::create(home) {
            if threnody_ffi::change_passphrase(dir.clone(), None, Some(pw.0.clone())).is_err() {
                keyring::delete(home);
                return ThrenodyNode::open(dir, None, None).map_err(failed);
            }
            return ThrenodyNode::open(dir, Some(pw.0.clone()), None).map_err(failed);
        }
        return ThrenodyNode::open(dir, None, None).map_err(failed);
    }
    if let Some(pw) = passphrase {
        return ThrenodyNode::open(dir, Some(pw), None).map_err(|e| {
            OpenError::Failed(if e.to_string().to_lowercase().contains("decrypt") {
                "Wrong passphrase".into()
            } else {
                e.to_string()
            })
        });
    }
    // The main entry's key, or one a re-seal cut short left staged.
    for pw in keyring::candidates(home) {
        if let Ok(node) = ThrenodyNode::open(dir.clone(), Some(pw.0.clone()), None) {
            return Ok(node);
        }
    }
    Err(OpenError::NeedPassphrase)
}

/// A conversation: a contact's account (all its devices) or a group.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChatRef {
    pub persona: Option<String>,
    pub target: Target,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Target {
    /// The conversation key (account fingerprint, else the device's).
    Contact(String),
    Group(String),
    /// Notes to self, on all our devices.
    Note,
}

/// One row of the conversation list, with what the chat needs to know.
#[derive(Clone, Debug)]
pub struct Conversation {
    pub chat: ChatRef,
    pub title: String,
    /// The device to address; sends reach every device of the account.
    pub device: String,
    pub devices: Vec<String>,
    pub connected: bool,
    pub approved: bool,
    pub verified: bool,
    pub any_verified: bool,
    pub unverified: Vec<String>,
    pub accepted: bool,
    pub revealed: Option<String>,
    pub revealed_invite: Option<String>,
    pub group: Option<GroupInfo>,
    /// A group invitation waiting for an answer.
    pub invite: Option<GroupInvite>,
    pub last: Option<HistoryEntry>,
    /// What we started writing here and haven't sent.
    pub draft: String,
    /// The chat's key (as folders name chats), for the main identity's
    /// chats; empty otherwise.
    pub key: String,
    pub unread: u32,
    /// Where it is among the pinned chats.
    pub pinned: Option<usize>,
    pub archived: bool,
    /// A group's picture (Appendix W), unless we keep our own look there.
    pub picture: Option<threnody_ffi::PictureInfo>,
}

impl Conversation {
    pub fn is_request(&self) -> bool {
        self.group.is_none() && self.invite.is_none() && !self.accepted
    }

    pub fn sort_key(&self) -> (u8, u64) {
        let pinned = if self.invite.is_some() || self.is_request() {
            1
        } else {
            0
        };
        (pinned, self.last.as_ref().map_or(0, |e| e.at_ms))
    }
}

/// A message found by searching every identity.
pub struct Found {
    pub persona: Option<String>,
    pub hit: SearchHit,
    /// Who sent it: "You", else the contact's name.
    pub sender: String,
}

pub struct Persona {
    pub node: Node,
    pub label: String,
    pub home: PathBuf,
    alive: Arc<AtomicBool>,
    /// Keeps other nodes (`threnody --persona … run`) off its directory.
    _lock: std::fs::File,
}

pub struct Core {
    pub home: PathBuf,
    pub main: Node,
    pub port: u16,
    personas: Mutex<HashMap<String, Persona>>,
    settings: Mutex<Settings>,
    log: Mutex<String>,
    ui: async_channel::Sender<UiEvent>,
    metered: AtomicBool,
    /// Whether the network's meteredness has been read once.
    metered_known: AtomicBool,
    /// Each identity's meteredness as its cover rate follows it (None for
    /// the main identity), while a change hasn't reached it yet; absent,
    /// it follows `metered`.
    cover_metered: Mutex<HashMap<Option<String>, bool>>,
    /// Each identity's latest pending cover switch, by number.
    cover_switch: Mutex<HashMap<Option<String>, u64>>,
    /// The window is shown (not hidden by "Keep running when closed").
    visible: AtomicBool,
    /// The system's power saver is on.
    power_saver: AtomicBool,
    /// Whether the nodes poll contacts at the foreground rate (as they
    /// start).
    foreground: AtomicBool,
    /// Held across `update_foreground`, so the last caller applies the
    /// current state.
    foreground_op: Mutex<()>,
    /// Held across `apply_radio`: its settings read and the start or stop
    /// it leads to, so a quick on-then-off always ends off.
    radio_op: Mutex<()>,
    /// Contacts asked to host a Wi-Fi Direct group, and when.
    asked_direct: Mutex<HashMap<String, Instant>>,
    /// The latest Wi-Fi Direct offer nobody asked for.
    offered_direct: Mutex<Option<DirectOffered>>,
    /// The link of the relay directory this identity runs, if it does.
    directory_link: Mutex<Option<String>>,
    /// The last word on volunteering or directories (`VolunteerNote`).
    volunteer_note: Mutex<Option<String>>,
    redialing: Mutex<HashSet<Option<String>>>,
    /// The conversation on screen while the window is focused; its
    /// messages don't notify.
    pub watching: Mutex<Option<ChatRef>>,
    /// Holds the advisory lock on the data directory.
    _lock: std::fs::File,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Core {
    /// Starts the main node: listening, redialing, its anonymous
    /// identities, and the event threads.
    pub fn start(
        home: PathBuf,
        main: Node,
        lock_file: std::fs::File,
        ui: async_channel::Sender<UiEvent>,
    ) -> Arc<Self> {
        // When the usual port is taken (the CLI running too), keep the one
        // used last time, so invites already given out keep working.
        let saved = Settings::load();
        let fallback = saved.number("port").unwrap_or(0);
        // Listening starts internet reachability, which mustn't join the
        // DHT, even briefly, when the user turned it off.
        main.set_reach_internet(saved.flag(settings::REACH));
        // Receipts waiting for a contact may go as soon as it connects:
        // the user's choice applies first (the node keeps it too).
        main.set_send_read_receipts(saved.flag(settings::SEND_READ));
        // Files too large for one message, sent and downloaded in pieces;
        // before listening, so every session says this device takes them.
        // Only the main identity: it seals what it downloads.
        main.set_large_file_store(Arc::new(LinuxLarge {
            dir: home.join("media"),
            node: Arc::downgrade(&main),
        }));
        let port = main
            .listen(format!("0.0.0.0:{PORT}"))
            .or_else(|_| main.listen(format!("0.0.0.0:{fallback}")))
            .or_else(|_| main.listen("0.0.0.0:0".into()))
            .ok()
            .and_then(|a| a.rsplit(':').next()?.parse().ok())
            .unwrap_or(0);
        set_media_node(&main, &home);
        let core = Arc::new(Self {
            home,
            main,
            port,
            personas: Mutex::new(HashMap::new()),
            settings: Mutex::new(Settings::load()),
            log: Mutex::new(String::new()),
            ui,
            metered: AtomicBool::new(false),
            metered_known: AtomicBool::new(false),
            cover_metered: Mutex::new(HashMap::new()),
            cover_switch: Mutex::new(HashMap::new()),
            visible: AtomicBool::new(true),
            power_saver: AtomicBool::new(false),
            foreground: AtomicBool::new(true),
            foreground_op: Mutex::new(()),
            radio_op: Mutex::new(()),
            asked_direct: Mutex::new(HashMap::new()),
            offered_direct: Mutex::new(None),
            directory_link: Mutex::new(None),
            volunteer_note: Mutex::new(None),
            redialing: Mutex::new(HashSet::new()),
            watching: Mutex::new(None),
            _lock: lock_file,
        });
        if port != PORT {
            core.settings().set_number("port", Some(u32::from(port)));
        }
        if port == PORT {
            core.say(format!("listening on port {port}"));
        } else {
            core.say(format!(
                "port {PORT} is taken (is the CLI running?); listening on port {port}"
            ));
        }
        core.apply_privacy_to(&core.main, None);
        // Only the main identity: personas are never linked to other devices.
        core.main.set_file_store(Arc::new(LinuxFiles {
            dir: core.media_dir(None),
            node: Arc::downgrade(&core.main),
        }));
        // Radios and the relay roles can take seconds to start: the
        // window shouldn't wait.
        let weak = Arc::downgrade(&core);
        std::thread::spawn(move || {
            if let Some(core) = weak.upgrade() {
                core.apply_radio();
                core.start_roles();
            }
        });
        // Tunnels as the setting says from the start: on, they come back
        // with the peers kept from the last run; off, anything a killed
        // run left on disk goes.
        core.apply_tunnels();
        // Settings applied: scheduled messages may go out now.
        core.main.start_scheduled_sending();
        core.apply_handle();
        core.name_this_device();
        core.pump(core.main.clone(), None, Arc::new(AtomicBool::new(true)));
        core.open_personas();
        core.main.reconnect();
        // Decrypted copies, recordings and edited photos a crash left; and
        // edited photos older versions kept in the data directory.
        clear_scratch();
        wipe_dir(&core.home.join("edited"));
        core.sweeper();
        core
    }

    pub fn say(&self, line: impl Into<String>) {
        let line = line.into();
        {
            let mut log = lock(&self.log);
            log.push_str(&line);
            log.push('\n');
        }
        let _ = self.ui.send_blocking(UiEvent::Log(line));
    }

    pub fn log_text(&self) -> String {
        lock(&self.log).clone()
    }

    pub fn settings(&self) -> MutexGuard<'_, Settings> {
        lock(&self.settings)
    }

    /// The node for a conversation: the main identity's, or a persona's.
    pub fn node(&self, persona: Option<&str>) -> Result<Node, String> {
        match persona {
            None => Ok(self.main.clone()),
            Some(id) => lock(&self.personas)
                .get(id)
                .map(|p| p.node.clone())
                .ok_or_else(|| "that anonymous identity no longer exists".into()),
        }
    }

    pub fn persona_label(&self, id: &str) -> Option<String> {
        lock(&self.personas).get(id).map(|p| p.label.clone())
    }

    /// Anonymous identities as the main identity lists them, with whether
    /// each is running here.
    pub fn personas(&self) -> Vec<PersonaRecord> {
        self.main.personas().unwrap_or_default()
    }

    /// The fingerprints our own invites and link codes carry: every device
    /// of the account (this one included) and each open anonymous identity.
    /// A copied link with one of these isn't offered.
    pub fn own_fingerprints(&self) -> Vec<String> {
        let mut own: Vec<String> = self
            .main
            .devices()
            .into_iter()
            .map(|d| d.fingerprint)
            .collect();
        own.push(self.main.device_fingerprint());
        own.extend(
            lock(&self.personas)
                .values()
                .map(|p| p.node.device_fingerprint()),
        );
        own
    }

    pub fn persona_ids(&self) -> Vec<String> {
        lock(&self.personas).keys().cloned().collect()
    }

    // ----- Privacy -----

    pub fn set_metered(self: &Arc<Self>, metered: bool) {
        // The first reading applies at once, to every identity.
        let first = !self.metered_known.swap(true, Ordering::Relaxed);
        let was = self.metered.load(Ordering::Relaxed);
        if was != metered {
            // Later ones reach each identity's cover rate after a delay of
            // its own (see `switch_cover_later`); until then each keeps
            // the rate it has.
            let ids: Vec<Option<String>> = std::iter::once(None)
                .chain(self.persona_ids().into_iter().map(Some))
                .collect();
            if !first {
                let mut held = lock(&self.cover_metered);
                for id in &ids {
                    held.entry(id.clone()).or_insert(was);
                }
            }
            self.metered.store(metered, Ordering::Relaxed);
            self.apply_privacy();
            if !first {
                for id in ids {
                    self.switch_cover_later(id, metered);
                }
            }
            self.say(format!(
                "* {} network: cover traffic every {}{}",
                if metered { "metered" } else { "unmetered" },
                if metered {
                    format!("{} ms", settings::COVER_METERED_MS)
                } else {
                    format!("{} ms", settings::COVER_UNMETERED_MS)
                },
                if first { "" } else { " within 10 minutes" }
            ));
        }
        self.update_foreground();
    }

    // ----- Nearby: Bluetooth and Wi-Fi Direct -----

    /// Starts or stops Bluetooth and leaves Wi-Fi Direct groups as the
    /// Nearby settings say (main identity only: anonymous identities never
    /// use radios). Blocks: call it off the GTK thread. Not run on network
    /// changes, so a computer without an adapter doesn't retry and log
    /// each time.
    pub fn apply_radio(&self) {
        // Settings are read under the lock: whichever call runs last sees
        // the latest switches, and a start still running when the switch
        // goes off finishes before that call stops it.
        let _op = lock(&self.radio_op);
        let (bluetooth, wifi_direct) = {
            let s = self.settings();
            (
                s.opted_in(settings::BLUETOOTH),
                s.opted_in(settings::WIFI_DIRECT),
            )
        };
        let running = self.main.bluetooth_running();
        if bluetooth && !running {
            match self.main.start_bluetooth() {
                Ok(psm) => self.say(format!(
                    "Bluetooth LE: advertising, L2CAP psm {psm}; approved contacts nearby connect automatically"
                )),
                Err(e) => self.say(format!("! Bluetooth LE unavailable: {e}")),
            }
        } else if !bluetooth {
            // Always: stopping what isn't running costs nothing.
            self.main.stop_bluetooth();
            if running {
                self.say("* Bluetooth LE off");
            }
        }
        if !wifi_direct {
            lock(&self.offered_direct).take();
            // A join still running counts: it's left once done.
            if self.main.wifi_direct_busy() {
                let n = self.main.leave_wifi_direct();
                self.say(format!("* left {n} Wi-Fi Direct group(s)"));
            }
        }
    }

    /// "Faster link" in a contact's chat: joins the group `devices` (the
    /// contact's) offered unasked in the last two minutes, else asks
    /// `device` to host one, whose offer is then joined when it comes.
    /// Returns what happened, for a toast. Blocks.
    pub fn faster_link(
        self: &Arc<Self>,
        devices: &[String],
        device: &str,
        title: &str,
    ) -> Result<String, String> {
        let waiting = {
            let mut o = lock(&self.offered_direct);
            match o.as_ref() {
                Some(d) if devices.contains(&d.peer) && d.at.elapsed() < ASKED_FOR => o.take(),
                _ => None,
            }
        };
        if let Some(d) = waiting {
            self.join_wifi_direct(d.peer, d.ssid, d.passphrase, d.addr);
            return Ok(format!("Joining {title}'s Wi-Fi Direct link…"));
        }
        self.main
            .request_wifi_direct(device.to_owned())
            .map_err(|e| e.to_string())?;
        lock(&self.asked_direct).insert(device.to_owned(), Instant::now());
        Ok(format!("Asked {title} to set up Wi-Fi Direct…"))
    }

    /// An offer from a contact (main identity only): joined if we asked
    /// that contact for it lately, else kept for "Faster link". Joining
    /// takes this computer's Wi-Fi off its network, so a contact can't
    /// make it happen alone.
    fn wifi_direct_offer(self: &Arc<Self>, peer: &str, ssid: &str, passphrase: &str, addr: &str) {
        let who = short(peer);
        if !self.settings().opted_in(settings::WIFI_DIRECT) {
            self.say(format!(
                "* {who} offers a Wi-Fi Direct link; turn on Join Wi-Fi Direct links in Preferences to use it"
            ));
            return;
        }
        let asked = {
            let mut asked = lock(&self.asked_direct);
            asked.retain(|_, t| t.elapsed() < ASKED_FOR);
            asked.remove(peer).is_some()
        };
        if asked {
            self.join_wifi_direct(
                peer.to_owned(),
                ssid.to_owned(),
                passphrase.to_owned(),
                addr.to_owned(),
            );
        } else {
            *lock(&self.offered_direct) = Some(DirectOffered {
                peer: peer.to_owned(),
                ssid: ssid.to_owned(),
                passphrase: passphrase.to_owned(),
                addr: addr.to_owned(),
                at: Instant::now(),
            });
            self.say(format!(
                "* {who} offers a Wi-Fi Direct link ({ssid}); Faster link in their chat takes it \
                 (the Wi-Fi leaves its network meanwhile)"
            ));
        }
    }

    /// Joins in the background: it takes up to a minute.
    fn join_wifi_direct(
        self: &Arc<Self>,
        peer: String,
        ssid: String,
        passphrase: String,
        addr: String,
    ) {
        let weak = Arc::downgrade(self);
        std::thread::spawn(move || {
            let Some(core) = weak.upgrade() else { return };
            let who = short(&peer);
            core.say(format!("* joining {who}'s Wi-Fi Direct group {ssid}…"));
            match core
                .main
                .join_wifi_direct(peer, ssid.clone(), passphrase, addr)
            {
                Ok(()) => core.say(format!("* joined {who}'s Wi-Fi Direct group {ssid}")),
                Err(e) => core.say(format!("! Wi-Fi Direct: {e}")),
            }
        });
    }

    // ----- Volunteering and running a relay directory -----

    /// Volunteers and serves a directory as the settings say (main
    /// identity only: net refuses both for anonymous identities). Blocks.
    fn start_roles(&self) {
        let (volunteer, directory, review) = {
            let s = self.settings();
            (
                s.text(settings::VOLUNTEER_ADDRS).map(str::to_owned),
                s.text(settings::DIRECTORY_ADDR).map(str::to_owned),
                s.flag(settings::DIRECTORY_REVIEW),
            )
        };
        if let Some(text) = volunteer {
            match threnody_ffi::relay_addrs(text)
                .and_then(|a| self.main.set_volunteer(a.clone()).map(|()| a))
            {
                Ok(addrs) => {
                    self.say(format!("* volunteering as a relay at {}", addrs.join(", ")));
                    self.check_volunteer_port(&addrs);
                }
                Err(e) => self.say(format!("! volunteering: {e}")),
            }
        }
        if let Some(addr) = directory {
            match self.main.serve_directory(addr, review) {
                Ok(link) => {
                    self.say("* serving a relay directory");
                    *lock(&self.directory_link) = Some(link);
                }
                Err(e) => self.say(format!("! relay directory: {e}")),
            }
        } else if self.main.serving_directory() {
            self.say(
                "* this identity serves a relay directory; set its address in Preferences to get its link",
            );
        }
    }

    /// A directory checks that a volunteer is reachable at its address:
    /// after a fallback to another port, a saved address may not be.
    fn check_volunteer_port(&self, addrs: &[String]) {
        if volunteer_port_moved(addrs, self.port) {
            self.say(format!(
                "! volunteer address uses port {PORT}, but it was taken: this computer listens on {}",
                self.port
            ));
        }
    }

    /// Volunteers at the addresses in `text` (`host:port`s), or stops
    /// (`None`), and keeps the choice. Returns the addresses. Blocks.
    pub fn set_volunteer(&self, text: Option<&str>) -> Result<Vec<String>, String> {
        let Some(text) = text else {
            self.main
                .set_volunteer(Vec::new())
                .map_err(|e| e.to_string())?;
            self.settings().set_text(settings::VOLUNTEER_ADDRS, "");
            self.say("* stopped volunteering as a relay");
            return Ok(Vec::new());
        };
        let addrs = threnody_ffi::relay_addrs(text.to_owned()).map_err(|e| e.to_string())?;
        self.main
            .set_volunteer(addrs.clone())
            .map_err(|e| e.to_string())?;
        self.settings()
            .set_text(settings::VOLUNTEER_ADDRS, &addrs.join(","));
        self.say(format!("* volunteering as a relay at {}", addrs.join(", ")));
        self.check_volunteer_port(&addrs);
        Ok(addrs)
    }

    /// Runs a relay directory at `addr`, and keeps the choice; returns
    /// its link. Blocks.
    pub fn serve_directory(&self, addr: &str, review: bool) -> Result<String, String> {
        let link = self
            .main
            .serve_directory(addr.trim().to_owned(), review)
            .map_err(|e| e.to_string())?;
        {
            let mut s = self.settings();
            s.set_text(settings::DIRECTORY_ADDR, addr.trim());
            s.set_flag(settings::DIRECTORY_REVIEW, review);
        }
        *lock(&self.directory_link) = Some(link.clone());
        self.say("* serving a relay directory");
        Ok(link)
    }

    /// Stops the directory and forgets it, so it doesn't start again.
    pub fn stop_directory(&self) {
        self.main.stop_serving_directory();
        {
            let mut s = self.settings();
            s.set_text(settings::DIRECTORY_ADDR, "");
            s.set_text(settings::DIRECTORY_REVIEW, "");
        }
        lock(&self.directory_link).take();
        self.say("* stopped serving the relay directory");
    }

    pub fn directory_link(&self) -> Option<String> {
        lock(&self.directory_link).clone()
    }

    pub fn volunteer_note(&self) -> Option<String> {
        lock(&self.volunteer_note).clone()
    }

    /// An address to suggest for volunteering or a directory (blocks:
    /// reachability asks the node).
    pub fn suggested_public_addr(&self) -> Option<String> {
        let r = self.main.reachability();
        suggest_public_addr(&r.addresses, r.symmetric, self.port)
    }

    // ----- Foreground -----

    /// The window was shown or hidden. Only notes it: call it on the GTK
    /// thread, in signal order, then `update_foreground` off that thread.
    pub fn set_window_visible(&self, on: bool) {
        self.visible.store(on, Ordering::Relaxed);
    }

    /// The system's power saver was turned on or off. Only notes it, as
    /// `set_window_visible` does.
    pub fn set_power_saver(&self, on: bool) {
        self.power_saver.store(on, Ordering::Relaxed);
    }

    /// Polls contacts at the foreground rate unless the window is hidden
    /// and the network is metered or power saver is on. Blocks briefly.
    pub fn update_foreground(&self) {
        let _op = lock(&self.foreground_op);
        let on = foreground_wanted(
            self.visible.load(Ordering::Relaxed),
            self.metered.load(Ordering::Relaxed),
            self.power_saver.load(Ordering::Relaxed),
        );
        if self.foreground.swap(on, Ordering::Relaxed) == on {
            return;
        }
        self.main.set_foreground(on);
        let personas: Vec<Node> = lock(&self.personas)
            .values()
            .map(|p| p.node.clone())
            .collect();
        for p in personas {
            p.set_foreground(on);
        }
        self.say(format!(
            "* polling contacts at the {} rate",
            if on { "foreground" } else { "background" }
        ));
    }

    /// The cover interval for the main identity (`id` None) or an
    /// anonymous one: each follows a metered change after a delay of its
    /// own (see [`Core::set_metered`]).
    fn cover_ms_for(&self, id: Option<&str>) -> Option<u32> {
        let metered = lock(&self.cover_metered)
            .get(&id.map(str::to_owned))
            .copied()
            .unwrap_or_else(|| self.metered.load(Ordering::Relaxed));
        self.settings().flag(settings::COVER).then_some(if metered {
            settings::COVER_METERED_MS
        } else {
            settings::COVER_UNMETERED_MS
        })
    }

    /// Moves one identity (`id`, None for the main one) to the cover rate
    /// for `metered` after a random 1 to 10 minutes, unless a later change
    /// comes first. Until then it keeps the rate it has, so identities
    /// don't change rate together.
    fn switch_cover_later(self: &Arc<Self>, id: Option<String>, metered: bool) {
        let generation = {
            let mut g = lock(&self.cover_switch);
            let n = g.entry(id.clone()).or_insert(0);
            *n += 1;
            *n
        };
        let r = u64::from_le_bytes(threnody_core::crypto::random_bytes::<8>());
        let delay = Duration::from_secs(60 + r % (9 * 60 + 1));
        let weak = Arc::downgrade(self);
        std::thread::spawn(move || {
            std::thread::sleep(delay);
            let Some(core) = weak.upgrade() else { return };
            // A later change has its own switch.
            if lock(&core.cover_switch).get(&id) != Some(&generation)
                || core.metered.load(Ordering::Relaxed) != metered
            {
                return;
            }
            lock(&core.cover_metered).insert(id.clone(), metered);
            let node = match &id {
                None => Some(core.main.clone()),
                Some(p) => lock(&core.personas).get(p).map(|p| p.node.clone()),
            };
            if let Some(node) = node {
                node.set_cover_traffic(core.cover_ms_for(id.as_deref()));
            }
        });
    }

    /// Applies the privacy settings (all on unless turned off) to every node.
    pub fn apply_privacy(&self) {
        self.apply_privacy_to(&self.main, None);
        self.apply_anchor();
        self.apply_tunnels();
        for (id, p) in lock(&self.personas).iter() {
            self.apply_privacy_to(&p.node, Some(id));
        }
    }

    /// WireGuard tunnels (Appendix D), on the main identity only. The node
    /// offers them to mutually approved contacts, and the config for
    /// kernel WireGuard is kept current in [`Core::wireguard_conf`].
    fn apply_tunnels(&self) {
        let on = self.settings().opted_in(settings::TUNNELS);
        if on == self.main.tunnel_port().is_some() {
            if !on {
                // Nothing of tunnels stays on disk while they're off:
                // neither saved peers nor a wg-quick config with plaintext
                // PSKs, left by a run that was killed or whose setting
                // changed while the app was closed. Both are cheap when
                // there is nothing to delete.
                if let Err(e) = self.main.set_tunnel_port(None) {
                    self.say(format!("! tunnels: {e}"));
                }
                self.write_wireguard_conf();
            }
            return;
        }
        let port = on.then_some(threnody_core::tunnel::DEFAULT_PORT);
        if let Err(e) = self.main.set_tunnel_port(port) {
            self.say(format!("! tunnels: {e}"));
        }
        self.write_wireguard_conf();
    }

    /// Where the wg-quick config for the tunnels lives, as for the CLI.
    pub fn wireguard_conf(&self) -> PathBuf {
        self.home.join("wireguard").join("thr0.conf")
    }

    fn write_wireguard_conf(&self) {
        let path = self.wireguard_conf();
        let r = if self.main.tunnel_port().is_some() {
            write_private(&path, self.main.wireguard_config().as_bytes())
        } else {
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            }
        };
        if let Err(e) = r {
            self.say(format!("! writing {}: {e}", path.display()));
        }
    }

    /// Publishes the chosen handle (main identity only), off the calling
    /// thread: computing it takes an Argon2id run.
    pub fn apply_handle(&self) {
        let (name, version) = {
            let s = self.settings();
            (
                s.text(settings::HANDLE_NAME).map(str::to_owned),
                s.number(settings::HANDLE_VERSION).unwrap_or(0),
            )
        };
        let (node, ui) = (self.main.clone(), self.ui.clone());
        std::thread::spawn(move || {
            if let Err(e) = node.set_handle(name, u64::from(version)) {
                let _ = ui.send_blocking(UiEvent::Log(format!("! handle: {e}")));
            }
        });
    }

    /// The always-on relay, on the main identity only: a persona's
    /// address stays its own.
    fn apply_anchor(&self) {
        let fp = self.settings().text(settings::ANCHOR).map(str::to_owned);
        if let Err(e) = self.main.set_anchor(fp) {
            // No longer a mutually approved contact: nothing to keep.
            self.say(format!("! always-on relay: {e}"));
            let _ = self.main.set_anchor(None);
        }
    }

    /// `id`: the anonymous identity's, or None for the main identity.
    fn apply_privacy_to(&self, node: &Node, id: Option<&str>) {
        let persona = id.is_some();
        let (onion, strip, reach, timer, volunteers, read, fetch) = {
            let s = self.settings();
            (
                s.flag(settings::ONION),
                s.flag(settings::STRIP),
                s.flag(settings::REACH),
                s.number(settings::TIMER),
                s.flag(settings::VOLUNTEERS),
                s.flag(settings::SEND_READ),
                s.flag(settings::AUTO_FETCH),
            )
        };
        // Never on metered networks; `set_metered` applies this again.
        node.set_auto_fetch_files(fetch && !persona && !self.metered.load(Ordering::Relaxed));
        node.set_use_volunteers(volunteers);
        node.set_meeting_point(self.settings().opted_in(settings::MEETING));
        node.set_cover_traffic(self.cover_ms_for(id));
        node.set_pace_messages(self.settings().flag(settings::PACE));
        node.set_onion_first(onion);
        node.set_strip_metadata(strip);
        // Off also drops reads still waiting for their sender.
        node.set_send_read_receipts(read);
        // Anonymous identities never publish themselves in the DHT.
        node.set_reach_internet(reach && !persona);
        node.set_default_disappearing(timer);
    }

    // ----- Devices and addresses -----

    /// New identities are called "device"; name this one after the machine.
    fn name_this_device(&self) {
        let Some(me) = self.main.devices().into_iter().find(|d| d.this_device) else {
            return;
        };
        if me.name != "device" {
            return;
        }
        let host = gtk::glib::host_name().to_string();
        if host.is_empty() {
            return;
        }
        match self.main.rename_device(me.fingerprint, host.clone()) {
            Ok(()) => self.say(format!("* named this device \"{host}\"")),
            Err(e) => self.say(format!("! naming this device: {e}")),
        }
    }

    /// This machine's address on its default network, for invites: IPv4,
    /// else a global IPv6 address on an IPv6-only network.
    /// Our addresses on the default IPv4 and IPv6 routes: which network
    /// we are on, as far as sessions can tell.
    pub fn route_addrs() -> (Option<std::net::IpAddr>, Option<std::net::IpAddr>) {
        let route = |bind: &str, to: &str| {
            let s = std::net::UdpSocket::bind(bind).ok()?;
            s.connect(to).ok()?;
            Some(s.local_addr().ok()?.ip())
        };
        (
            route("0.0.0.0:0", "192.0.2.1:9"),
            route("[::]:0", "[2001:db8::1]:9"),
        )
    }

    pub fn lan_ip() -> Option<std::net::IpAddr> {
        // Connecting a UDP socket picks a route without sending anything.
        let route = |bind: &str, to: &str| {
            let s = std::net::UdpSocket::bind(bind).ok()?;
            s.connect(to).ok()?;
            let ip = s.local_addr().ok()?.ip();
            (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
        };
        route("0.0.0.0:0", "192.0.2.1:9").or_else(|| {
            route("[::]:0", "[2001:db8::1]:9").filter(
                |ip| matches!(ip, std::net::IpAddr::V6(v6) if v6.segments()[0] & 0xe000 == 0x2000),
            )
        })
    }

    /// The invite link for the main identity or a persona.
    pub fn invite(&self, persona: Option<&str>) -> Result<String, String> {
        // An anonymous identity's invite carries no address, only its
        // meeting point at a volunteer relay (Appendix N, section 6).
        if let Some(id) = persona {
            let node = self.node(Some(id))?;
            // Asks for one if it has none yet, without waiting.
            if !node.wait_meeting_point(0) {
                return Err(
                    "This anonymous identity can't be reached yet: it meets people at a \
                     volunteer relay, and has none so far. Subscribe to a relay directory in \
                     Preferences, or try again in a few seconds."
                        .into(),
                );
            }
            return Ok(node.invite_link(String::new()));
        }
        let ip = Self::lan_ip();
        // With internet reachability on, the link's key finds us anyway.
        if ip.is_none() && !self.main.reach_internet() {
            return Err("No network: connect to a network to make an invite.".into());
        }
        let addr = ip
            .map(|ip| std::net::SocketAddr::new(ip, self.port).to_string())
            .unwrap_or_default();
        Ok(self.main.invite_link(addr))
    }

    pub fn link_code(&self) -> Result<String, String> {
        let ip =
            Self::lan_ip().ok_or("No network: both devices need to be on the same network.")?;
        Ok(self
            .main
            .create_link_code(std::net::SocketAddr::new(ip, self.port).to_string()))
    }

    /// The network changed: tell every node, and redial.
    pub fn network_changed(&self) {
        let mobile = self.metered.load(Ordering::Relaxed);
        self.main.network_changed(false, mobile);
        self.main.reconnect();
        for p in lock(&self.personas).values() {
            p.node.network_changed(false, mobile);
            p.node.reconnect();
        }
        self.say("* network changed; reconnecting");
    }

    // ----- Conversations -----

    /// Every conversation of every identity, newest first, requests and
    /// invitations on top.
    pub fn conversations(&self) -> Vec<Conversation> {
        let mut out = conversations(&self.main, None);
        let personas: Vec<(String, Node)> = lock(&self.personas)
            .iter()
            .map(|(id, p)| (id.clone(), p.node.clone()))
            .collect();
        for (id, node) in personas {
            out.extend(conversations(&node, Some(id)));
        }
        // Requests and invitations, then pinned chats in order, then newest.
        out.sort_by_key(|c| {
            let (top, at) = c.sort_key();
            (
                std::cmp::Reverse(top),
                c.pinned.unwrap_or(usize::MAX),
                std::cmp::Reverse(at),
            )
        });
        out
    }

    /// The main identity's folders, and the chats each shows now.
    pub fn folders(&self) -> (Vec<threnody_ffi::FolderInfo>, HashMap<u64, HashSet<String>>) {
        let f = self.main.folders();
        let chats = f
            .iter()
            .map(|x| (x.id, self.main.folder_chats(x.id).into_iter().collect()))
            .collect();
        (f, chats)
    }

    /// A contact's name, "You" for this device, else a short fingerprint.
    pub fn name_of(node: &Node, fp: &str) -> String {
        if fp == node.device_fingerprint() {
            return "You".into();
        }
        node.contacts()
            .into_iter()
            .find(|c| c.fingerprint == fp)
            .and_then(|c| c.name)
            .unwrap_or_else(|| short(fp))
    }

    /// Messages matching `query` in every conversation of every identity,
    /// newest first, at most `limit`.
    pub fn search(&self, query: &str, limit: u32) -> Vec<Found> {
        let mut nodes = vec![(None, self.main.clone())];
        nodes.extend(
            lock(&self.personas)
                .iter()
                .map(|(id, p)| (Some(id.clone()), p.node.clone())),
        );
        let mut out = Vec::new();
        for (persona, node) in nodes {
            let hits = node.search_all(query.to_owned(), limit).unwrap_or_default();
            if hits.is_empty() {
                continue;
            }
            // Names once per identity, not once per message.
            let me = node.device_fingerprint();
            let names: HashMap<String, String> = node
                .contacts()
                .into_iter()
                .filter_map(|c| Some((c.fingerprint, c.name?)))
                .collect();
            for hit in hits {
                let d = &hit.entry.device;
                let sender = if hit.entry.outgoing || *d == me {
                    "You".into()
                } else {
                    names.get(d).cloned().unwrap_or_else(|| short(d))
                };
                out.push(Found {
                    persona: persona.clone(),
                    hit,
                    sender,
                });
            }
        }
        out.sort_by_key(|f| std::cmp::Reverse(f.hit.entry.at_ms));
        out.truncate(limit as usize);
        out
    }

    // ----- Relay directories (Appendix P) -----

    /// Subscribes every identity, main and anonymous, to a directory: each
    /// fetches relays and tokens over its own anonymous links.
    pub fn subscribe_directory(&self, link: &str) -> Result<threnody_ffi::DirectoryRecord, String> {
        let rec = self
            .main
            .subscribe_directory(link.to_owned())
            .map_err(|e| e.to_string())?;
        for id in self.persona_ids() {
            if let Ok(n) = self.node(Some(&id))
                && let Err(e) = n.subscribe_directory(link.to_owned())
            {
                self.say(format!(
                    "! anonymous identity {}: directory: {e}",
                    short(&id)
                ));
            }
        }
        Ok(rec)
    }

    pub fn unsubscribe_directory(&self, id_hex: &str) {
        self.main.unsubscribe_directory(id_hex.to_owned());
        for id in self.persona_ids() {
            if let Ok(n) = self.node(Some(&id)) {
                n.unsubscribe_directory(id_hex.to_owned());
            }
        }
    }

    // ----- Anonymous identities -----

    fn open_personas(self: &Arc<Self>) {
        let homes: HashMap<String, PathBuf> = self
            .personas()
            .into_iter()
            .map(|r| (r.id, PathBuf::from(r.home)))
            .collect();
        match self.main.burn_expired_personas() {
            Ok(burned) => {
                for id in burned {
                    // Its keyring entry would show it existed.
                    if let Some(h) = homes.get(&id) {
                        keyring::delete(h);
                    }
                    // And so would its port in our settings.
                    self.settings().set_number(&format!("port_{id}"), None);
                    self.say(format!(
                        "* burned expired anonymous identity {}",
                        short(&id)
                    ));
                }
            }
            Err(e) => self.say(format!("! anonymous identities: {e}")),
        }
        for rec in self.personas() {
            if let Err(e) = self.open_persona(&rec) {
                self.say(format!("! anonymous identity {}: {e}", rec.label));
            }
        }
    }

    /// Opens a persona's node on a port of its own (kept, so its invites
    /// keep working). No discovery, Bluetooth or DHT: those would tell
    /// nearby devices or strangers who it is.
    fn open_persona(self: &Arc<Self>, rec: &PersonaRecord) -> Result<(), String> {
        if lock(&self.personas).contains_key(&rec.id) {
            return Ok(());
        }
        let home = PathBuf::from(&rec.home);
        let dir_lock = crate::lock_home(&home)?;
        let sealed =
            threnody_ffi::identity_is_sealed(rec.home.clone()).map_err(|e| e.to_string())?;
        let pw = if sealed {
            Some(
                keyring::get(&home)
                    .ok_or("its key isn't in the keyring")?
                    .0
                    .clone(),
            )
        } else {
            None
        };
        let node = ThrenodyNode::open(rec.home.clone(), pw, None).map_err(|e| e.to_string())?;
        self.apply_privacy_to(&node, Some(&rec.id));
        node.set_foreground(self.foreground.load(Ordering::Relaxed));
        // No listener: on this computer's addresses anyone who reached
        // them could learn its fingerprint and tie it to the main identity
        // (Appendix M). It is met at its meeting point, over a link it
        // opens itself. The port older versions kept goes.
        self.settings()
            .set_number(&format!("port_{}", rec.id), None);
        // Settings applied: its scheduled messages may go out now.
        node.start_scheduled_sending();
        let alive = Arc::new(AtomicBool::new(true));
        self.pump(node.clone(), Some(rec.id.clone()), alive.clone());
        node.reconnect();
        lock(&self.personas).insert(
            rec.id.clone(),
            Persona {
                node,
                label: rec.label.clone(),
                home,
                alive,
                _lock: dir_lock,
            },
        );
        // Edited photos older versions kept in its data directory.
        if let Some(h) = self.identity_home(Some(&rec.id)) {
            wipe_dir(&h.join("edited"));
        }
        self.say(format!("anonymous identity {} started", short(&rec.id)));
        // Same directories as the main identity, through links of its own.
        let links: Vec<String> = self
            .main
            .directories()
            .into_iter()
            .map(|d| d.link)
            .collect();
        if !links.is_empty() {
            let (core, id) = (Arc::downgrade(self), rec.id.clone());
            std::thread::spawn(move || {
                let Some(core) = core.upgrade() else { return };
                let Ok(node) = core.node(Some(&id)) else {
                    return;
                };
                let have: Vec<String> = node.directories().into_iter().map(|d| d.link).collect();
                for l in links.into_iter().filter(|l| !have.contains(l)) {
                    let _ = node.subscribe_directory(l);
                }
            });
        }
        Ok(())
    }

    /// Makes and starts an anonymous identity, sealed from its first
    /// write with a keyring key of its own (as the CLI does).
    pub fn create_persona(
        self: &Arc<Self>,
        label: &str,
        expires_ms: Option<u64>,
    ) -> Result<String, String> {
        let pw = keyring::random();
        let rec = self
            .main
            .create_persona(label.into(), expires_ms, Some(pw.0.clone()))
            .map_err(|e| e.to_string())?;
        if let Err(e) = keyring::store(&PathBuf::from(&rec.home), &pw) {
            // Nowhere to keep its key, and an anonymous identity whose key
            // sits unprotected on disk is one anyone with the disk can be.
            // It goes again rather than live that way.
            let _ = self.main.burn_persona(rec.id.clone());
            return Err(format!(
                "No system keyring ({e}) to protect an anonymous identity's key with. \
                 Start a keyring (GNOME Keyring, KWallet) and try again."
            ));
        }
        self.open_persona(&rec)?;
        let _ = self.ui.send_blocking(UiEvent::PersonasChanged);
        Ok(rec.id)
    }

    pub fn rename_persona(&self, id: &str, label: &str) -> Result<(), String> {
        self.main
            .rename_persona(id.into(), label.into())
            .map_err(|e| e.to_string())?;
        if let Some(p) = lock(&self.personas).get_mut(id) {
            p.label = label.into();
        }
        let _ = self.ui.send_blocking(UiEvent::PersonasChanged);
        Ok(())
    }

    /// Burns an anonymous identity: its node, keys, history and files.
    pub fn burn_persona(&self, id: &str) -> Result<(), String> {
        let gone = lock(&self.personas).remove(id);
        let home = gone.as_ref().map(|p| p.home.clone()).or_else(|| {
            self.personas()
                .into_iter()
                .find(|r| r.id == id)
                .map(|r| PathBuf::from(r.home))
        });
        if let Some(p) = gone {
            p.alive.store(false, Ordering::Relaxed);
            p.node.shutdown();
        }
        self.main
            .burn_persona(id.into())
            .map_err(|e| e.to_string())?;
        if let Some(h) = home {
            keyring::delete(&h);
        }
        self.settings().set_number(&format!("port_{id}"), None);
        self.say(format!("* burned anonymous identity {}", short(id)));
        let _ = self.ui.send_blocking(UiEvent::PersonasChanged);
        Ok(())
    }

    // ----- Files -----

    /// Keeps `data` as `name` in a node's private media directory (never
    /// in Downloads); its location.
    pub fn keep_private(&self, persona: Option<&str>, name: &str, data: &[u8]) -> Option<String> {
        keep_in(&self.main, &self.media_dir(persona), name, data)
    }

    /// Where a node keeps received photos (and a persona everything): in
    /// its own data directory, so burning a persona takes them along.
    fn media_dir(&self, persona: Option<&str>) -> PathBuf {
        let base = match persona {
            None => self.home.clone(),
            Some(id) => lock(&self.personas)
                .get(id)
                .map_or_else(|| self.home.clone(), |p| p.home.clone()),
        };
        base.join("media")
    }

    /// An identity's own data directory: the main one's, or an open
    /// anonymous identity's. None for one that isn't open (burned, or its
    /// key missing), rather than the main one's in its place.
    fn identity_home(&self, persona: Option<&str>) -> Option<PathBuf> {
        match persona {
            None => Some(self.home.clone()),
            Some(id) => lock(&self.personas).get(id).map(|p| p.home.clone()),
        }
    }

    /// Where edited photos wait to be sent or saved: in the scratch
    /// directory (see [`scratch_dir`]), not in `media/`, so the sweep can't
    /// take one still being edited. One per identity.
    fn edit_dir(&self, persona: Option<&str>) -> Option<PathBuf> {
        self.identity_home(persona)?;
        Some(scratch_dir().join(format!("edited-{}", persona.unwrap_or("main"))))
    }

    /// A new, empty file (only the user can read it) for an edited photo
    /// called about `name`. Made at once, so two editors open at the same
    /// time can't pick the same one.
    pub fn edit_draft_path(&self, persona: Option<&str>, name: &str) -> Result<PathBuf, String> {
        if WIPING.load(Ordering::SeqCst) {
            return Err("erasing".into());
        }
        let dir = self
            .edit_dir(persona)
            .ok_or("that anonymous identity isn't open")?;
        reserve_draft(&dir, name).map_err(|e| e.to_string())
    }

    /// Whether `path` is an edited photo of this identity's, not yet sent.
    pub fn is_edit_draft(&self, persona: Option<&str>, path: &Path) -> bool {
        self.edit_dir(persona).is_some_and(|d| path.starts_with(d))
    }

    /// Where a sent edited photo is kept (with received photos), reserved
    /// with an empty file so a received file can't take the name while
    /// the photo is sent. The draft moves there with [`adopt_edit`]; if
    /// the send fails, remove the placeholder.
    pub fn edit_destination(&self, persona: Option<&str>, draft: &Path) -> Result<PathBuf, String> {
        if WIPING.load(Ordering::SeqCst) {
            return Err("erasing".into());
        }
        let home = self
            .identity_home(persona)
            .ok_or("that anonymous identity isn't open")?;
        let name = draft
            .file_name()
            .map_or_else(|| "edited.jpg".into(), |n| n.to_string_lossy().into_owned());
        reserve_draft(&home.join("media"), &name).map_err(|e| e.to_string())
    }

    /// Where to record a voice or video message: in the scratch directory,
    /// sealed into `media/` once sent ([`Core::keep_private`]).
    pub fn clip_path(&self, persona: Option<&str>, video: bool) -> Result<PathBuf, String> {
        if WIPING.load(Ordering::SeqCst) {
            return Err("erasing".into());
        }
        let dir = scratch_dir().join(format!("clips-{}", persona.unwrap_or("main")));
        private_dir(&dir).map_err(|e| e.to_string())?;
        let name = if video {
            format!("video-{}.webm", threnody_core::now_ms())
        } else {
            format!("voice-{}.ogg", threnody_core::now_ms())
        };
        Ok(free_path(&dir, &name))
    }

    /// Keeps a received file: privately as [`Keep::privately`] says,
    /// others in Downloads/Threnody. A persona keeps everything privately.
    pub fn keep(
        &self,
        persona: Option<&str>,
        name: &str,
        data: &[u8],
        how: Keep,
    ) -> Option<String> {
        if WIPING.load(Ordering::SeqCst) {
            return None;
        }
        let written = if persona.is_some() || how.privately(name) {
            write_sealed(&self.main, &self.media_dir(persona), name, data)
        } else {
            write_new(&self.downloads(), name, data)
        };
        match written {
            Ok(path) => Some(path.display().to_string()),
            Err(e) => {
                self.say(format!("! saving {name}: {e}"));
                None
            }
        }
    }

    /// Where received files go that other applications may read.
    fn downloads(&self) -> PathBuf {
        gtk::glib::user_special_dir(gtk::glib::UserDirectory::Downloads)
            .unwrap_or_else(|| self.home.join("downloads"))
            .join("Threnody")
    }

    /// Moves a finished download (a file too large for one message) to
    /// Downloads/Threnody, where [`Core::keep`] puts smaller ones. If that
    /// fails it stays where the node sealed it.
    fn to_downloads(&self, node: &ThrenodyNode, peer: &str, id: u64) {
        if let Err(e) = move_download(node, &self.downloads(), peer, id) {
            self.say(format!("! moving a download to Downloads: {e}"));
        }
    }

    /// Seals media kept before media was sealed; then removes kept photos
    /// whose messages were deleted or disappeared, and burns anonymous
    /// identities whose time is up: at start, then every five minutes.
    fn sweeper(self: &Arc<Self>) {
        let core = Arc::downgrade(self);
        std::thread::spawn(move || {
            if let Some(core) = core.upgrade() {
                let personas = core.persona_ids().into_iter().map(Some);
                for persona in std::iter::once(None).chain(personas) {
                    let dir = core.media_dir(persona.as_deref());
                    match core.main.seal_media_dir(dir.display().to_string()) {
                        Ok(0) => {}
                        Ok(n) => core.say(format!("* sealed {n} media files kept unsealed")),
                        Err(e) => core.say(format!("! sealing kept media: {e}")),
                    }
                    if dir.exists() {
                        let _ = private_dir(&dir);
                    }
                }
            }
            let mut first = true;
            loop {
                if !std::mem::take(&mut first) {
                    std::thread::sleep(Duration::from_secs(300));
                }
                let Some(core) = core.upgrade() else { return };
                let now = threnody_core::now_ms();
                for p in core.personas() {
                    if p.expires_ms.is_some_and(|t| t <= now) {
                        let _ = core.burn_persona(&p.id);
                    }
                }
                core.sweep(None);
                for id in core.persona_ids() {
                    core.sweep(Some(&id));
                }
            }
        });
    }

    fn sweep(&self, persona: Option<&str>) {
        let Ok(node) = self.node(persona) else { return };
        if let Some(kept) = media_in_use(&node) {
            sweep_media(&self.media_dir(persona), &kept);
        }
    }

    // ----- Events -----

    fn pump(self: &Arc<Self>, node: Node, persona: Option<String>, alive: Arc<AtomicBool>) {
        let core = Arc::downgrade(self);
        std::thread::Builder::new()
            .name("threnody-events".into())
            .spawn(move || {
                while alive.load(Ordering::Relaxed) {
                    let Some(e) = node.next_event(1000) else {
                        continue;
                    };
                    let Some(core) = core.upgrade() else { return };
                    if let NodeEvent::TransferChanged {
                        peer,
                        id,
                        state: threnody_ffi::TransferState::Done,
                    } = &e
                        && persona.is_none()
                    {
                        // The window hears it is done once it is where it
                        // belongs.
                        let (node, peer, id) = (node.clone(), peer.clone(), *id);
                        std::thread::spawn(move || {
                            core.to_downloads(&node, &peer, id);
                            let _ = core.ui.send_blocking(UiEvent::Node {
                                persona: None,
                                event: e,
                            });
                        });
                        continue;
                    }
                    let e = core.handle(&node, persona.as_deref(), e);
                    let _ = core.ui.send_blocking(UiEvent::Node {
                        persona: persona.clone(),
                        event: e,
                    });
                }
            })
            .expect("spawning the event thread");
    }

    /// What the window doesn't need to do itself: logging (never message
    /// text), keeping files, redialing. Returns the event, file data dropped.
    fn handle(self: &Arc<Self>, node: &Node, persona: Option<&str>, e: NodeEvent) -> NodeEvent {
        match e {
            NodeEvent::File {
                peer,
                name,
                data,
                id,
                sensitive,
                caption,
                album,
                clip,
                quiet,
                forwarded,
            } => {
                self.say(format!(
                    "* {} sent a file ({} bytes)",
                    short(&peer),
                    data.len()
                ));
                let how = Keep {
                    clip: clip.is_some(),
                    sensitive,
                    disappears: node
                        .disappearing(peer.clone())
                        .map_or(true, |t| t.is_some()),
                };
                let location = self.keep(persona, &name, &data, how);
                let options = FileOptions {
                    sensitive,
                    caption: caption.clone(),
                    album,
                    clip,
                    forwarded,
                    thumbnail: None,
                };
                if let Err(x) = node.record_received_file(
                    peer.clone(),
                    name.clone(),
                    data.len() as u64,
                    location,
                    id,
                    options,
                ) {
                    self.say(format!("! recording a file: {x}"));
                }
                NodeEvent::File {
                    peer,
                    name,
                    data: Vec::new(),
                    id,
                    sensitive,
                    caption,
                    album,
                    clip,
                    quiet,
                    forwarded,
                }
            }
            NodeEvent::GroupFile {
                id,
                group,
                from,
                name,
                data,
                ours,
                sensitive,
                caption,
                album,
                clip,
                quiet,
                forwarded,
            } => {
                self.say(format!(
                    "* group {}: {} sent a file ({} bytes)",
                    short(&group),
                    short(&from),
                    data.len()
                ));
                let how = Keep {
                    clip: clip.is_some(),
                    sensitive,
                    disappears: node
                        .group_disappearing(group.clone())
                        .map_or(true, |t| t.is_some()),
                };
                let location = self.keep(persona, &name, &data, how);
                let options = FileOptions {
                    sensitive,
                    caption: caption.clone(),
                    album,
                    clip,
                    forwarded,
                    thumbnail: None,
                };
                if let Err(x) = node.record_received_group_file(
                    group.clone(),
                    from.clone(),
                    name.clone(),
                    data.len() as u64,
                    location,
                    id,
                    options,
                ) {
                    self.say(format!("! recording a file: {x}"));
                }
                NodeEvent::GroupFile {
                    id,
                    group,
                    from,
                    name,
                    data: Vec::new(),
                    ours,
                    sensitive,
                    caption,
                    album,
                    clip,
                    quiet,
                    forwarded,
                }
            }
            // The passphrase is only for joining; nothing past here needs it.
            NodeEvent::WifiDirectOffer {
                peer,
                ssid,
                passphrase,
                addr,
            } => {
                let e = NodeEvent::WifiDirectOffer {
                    peer,
                    ssid,
                    passphrase: String::new(),
                    addr,
                };
                self.say(describe(&e));
                // Anonymous identities never get here (their nodes drop
                // offers); were one to, it still mustn't join.
                if persona.is_none()
                    && let NodeEvent::WifiDirectOffer {
                        peer, ssid, addr, ..
                    } = &e
                {
                    self.wifi_direct_offer(peer, ssid, &passphrase, addr);
                }
                e
            }
            e => {
                match &e {
                    NodeEvent::Connected { peer, via } => self.say(format!(
                        "* connected {}{}",
                        short(peer),
                        via.as_deref()
                            .map(|v| format!(" via {}", short(v)))
                            .unwrap_or_default()
                    )),
                    NodeEvent::Disconnected { peer, reason } => {
                        self.say(format!("* {} disconnected ({reason})", short(peer)));
                        if node
                            .contacts()
                            .iter()
                            .any(|c| c.fingerprint == *peer && c.mutually_approved)
                        {
                            self.redial(node.clone(), persona.map(str::to_owned));
                        }
                    }
                    // The log is for transports, not content.
                    NodeEvent::Message { peer, text, .. } => self.say(format!(
                        "* message from {} ({} chars)",
                        short(peer),
                        text.chars().count()
                    )),
                    NodeEvent::GroupMessage {
                        group, from, text, ..
                    } => self.say(format!(
                        "* group {}: message from {} ({} chars)",
                        short(group),
                        short(from),
                        text.chars().count()
                    )),
                    NodeEvent::MessageRequest { peer, .. } => {
                        self.say(format!("* message request from {}", short(peer)));
                    }
                    NodeEvent::ApprovalChanged { peer, mutual } => {
                        self.say(format!("* {} approval: mutual={mutual}", short(peer)));
                    }
                    // The tunnel's preshared key stays out of the log.
                    NodeEvent::TunnelUp { peer, .. } | NodeEvent::TunnelDown { peer } => {
                        self.say(format!("* tunnel change with {}", short(peer)));
                        if persona.is_none() {
                            self.write_wireguard_conf();
                        }
                    }
                    NodeEvent::Fallback { peer, notice } => {
                        self.say(format!("* {}: {notice}", short(peer)));
                    }
                    NodeEvent::VolunteerNote { note } if persona.is_none() => {
                        self.say(format!("* {note}"));
                        *lock(&self.volunteer_note) = Some(note.clone());
                    }
                    // Hosting needs root access to wpa_supplicant.
                    NodeEvent::WifiDirectRequested { peer } => self.say(format!(
                        "* {} asked for a Wi-Fi Direct link; this computer can only join groups",
                        short(peer)
                    )),
                    other => self.say(describe(other)),
                }
                e
            }
        }
    }

    /// After an approved contact's session ends, redials with backoff
    /// until every approved contact is connected again.
    fn redial(self: &Arc<Self>, node: Node, persona: Option<String>) {
        if !lock(&self.redialing).insert(persona.clone()) {
            return;
        }
        let core = Arc::downgrade(self);
        std::thread::spawn(move || {
            const DELAYS: [u64; 6] = [3, 10, 30, 60, 120, 300];
            for n in 0.. {
                std::thread::sleep(Duration::from_secs(DELAYS[n.min(DELAYS.len() - 1)]));
                let Some(core) = core.upgrade() else { return };
                let missing = node
                    .contacts()
                    .iter()
                    .any(|c| c.mutually_approved && !c.connected);
                let gone = persona
                    .as_deref()
                    .is_some_and(|p| core.node(Some(p)).is_err());
                if !missing || gone {
                    lock(&core.redialing).remove(&persona);
                    return;
                }
                core.say("* redialing approved contacts");
                node.reconnect();
            }
        });
    }

    /// Before erasing everything: nothing writes files any more, and the
    /// nodes stop.
    pub fn shutdown_for_wipe(&self) {
        WIPING.store(true, Ordering::SeqCst);
        self.shutdown();
    }

    pub fn shutdown(&self) {
        for p in lock(&self.personas).values() {
            p.alive.store(false, Ordering::Relaxed);
            p.node.shutdown();
        }
        self.main.shutdown();
        clear_scratch();
    }
}

/// One entry per contact account and group of `node`.
fn conversations(node: &Node, persona: Option<String>) -> Vec<Conversation> {
    // Folders, pins, the archive and unread counts: the main identity's.
    let main = persona.is_none();
    let unread: HashMap<String, u32> = if main {
        node.unread_counts()
            .into_iter()
            .map(|u| (u.chat, u.unread))
            .collect()
    } else {
        HashMap::new()
    };
    let pinned = if main {
        node.pinned_chats()
    } else {
        Vec::new()
    };
    let archived: HashSet<String> = if main {
        node.archived_chats().into_iter().collect()
    } else {
        HashSet::new()
    };
    let mark = |mut c: Conversation, key: &str| {
        if main {
            c.key = key.to_owned();
            c.unread = unread.get(key).copied().unwrap_or(0);
            c.pinned = pinned.iter().position(|p| p == key);
            c.archived = archived.contains(key);
        }
        c
    };
    let mine = node.account_fingerprint();
    let me = node.device_fingerprint();
    let mut by_key: Vec<(String, Vec<ContactInfo>)> = Vec::new();
    for c in node.contacts() {
        if c.blocked || c.fingerprint == me || c.account.as_deref() == Some(mine.as_str()) {
            continue;
        }
        let k = c.account.clone().unwrap_or_else(|| c.fingerprint.clone());
        match by_key.iter_mut().find(|(key, _)| *key == k) {
            Some((_, v)) => v.push(c),
            None => by_key.push((k, vec![c])),
        }
    }
    let mut out = Vec::new();
    for (key, devices) in by_key {
        let best = devices
            .iter()
            .find(|d| d.connected)
            .unwrap_or(&devices[0])
            .clone();
        let name = devices.iter().find_map(|d| d.name.clone());
        let last = node
            .history(best.fingerprint.clone(), 1)
            .ok()
            .and_then(|mut h| h.pop());
        let k = key.clone();
        out.push(mark(
            Conversation {
                chat: ChatRef {
                    persona: persona.clone(),
                    target: Target::Contact(key),
                },
                title: name.unwrap_or_else(|| short(&best.fingerprint)),
                device: best.fingerprint.clone(),
                connected: devices.iter().any(|d| d.connected),
                approved: devices.iter().any(|d| d.local_approved),
                verified: devices.iter().all(|d| d.verified),
                any_verified: devices.iter().any(|d| d.verified),
                unverified: devices
                    .iter()
                    .filter(|d| !d.verified)
                    .map(|d| d.fingerprint.clone())
                    .collect(),
                accepted: devices.iter().any(|d| d.accepted),
                revealed: devices.iter().find_map(|d| d.revealed.clone()),
                revealed_invite: devices.iter().find_map(|d| d.revealed_invite.clone()),
                devices: devices.iter().map(|d| d.fingerprint.clone()).collect(),
                group: None,
                invite: None,
                draft: node.draft(best.fingerprint.clone()).unwrap_or_default(),
                last,
                key: String::new(),
                unread: 0,
                pinned: None,
                archived: false,
                picture: None,
            },
            &k,
        ));
    }
    for g in node.groups() {
        let last = node
            .group_history(g.id.clone(), 1)
            .ok()
            .and_then(|mut h| h.pop());
        let k = g.id.clone();
        out.push(mark(
            Conversation {
                chat: ChatRef {
                    persona: persona.clone(),
                    target: Target::Group(g.id.clone()),
                },
                title: g.name.clone(),
                device: String::new(),
                devices: Vec::new(),
                connected: false,
                approved: true,
                verified: true,
                any_verified: false,
                unverified: Vec::new(),
                accepted: true,
                revealed: None,
                revealed_invite: None,
                draft: node.group_draft(g.id.clone()).unwrap_or_default(),
                picture: if node.group_own_look(g.id.clone()).unwrap_or(false) {
                    None
                } else {
                    node.group_theme(g.id.clone())
                        .ok()
                        .flatten()
                        .and_then(|t| t.picture)
                },
                group: Some(g),
                invite: None,
                last,
                key: String::new(),
                unread: 0,
                pinned: None,
                archived: false,
            },
            &k,
        ));
    }
    // Notes to self, for the main identity.
    if persona.is_none() {
        out.push(mark(
            Conversation {
                chat: ChatRef {
                    persona: None,
                    target: Target::Note,
                },
                title: "Note to self".into(),
                device: String::new(),
                devices: Vec::new(),
                connected: false,
                approved: true,
                verified: true,
                any_verified: false,
                unverified: Vec::new(),
                accepted: true,
                revealed: None,
                revealed_invite: None,
                group: None,
                invite: None,
                draft: node.note_draft(),
                last: node.note_history(1).ok().and_then(|mut h| h.pop()),
                key: String::new(),
                unread: 0,
                pinned: None,
                archived: false,
                picture: None,
            },
            "notes",
        ));
    }
    for i in node.group_invites() {
        out.push(Conversation {
            chat: ChatRef {
                persona: persona.clone(),
                target: Target::Group(i.group.clone()),
            },
            title: i.name.clone(),
            device: String::new(),
            devices: Vec::new(),
            connected: false,
            approved: false,
            verified: true,
            any_verified: false,
            unverified: Vec::new(),
            accepted: true,
            revealed: None,
            revealed_invite: None,
            group: None,
            invite: Some(i),
            last: None,
            draft: String::new(),
            key: String::new(),
            unread: 0,
            pinned: None,
            archived: false,
            picture: None,
        });
    }
    out
}

/// Whether contacts are polled at the foreground rate: always while the
/// window is shown; hidden, unless the network is metered or power saver
/// is on (a desktop on mains power and an unmetered network keeps it, as
/// a contact's punch only lasts minutes).
/// Whether volunteer addresses name the usual port while this computer
/// fell back to another. Only then: a router's mapping or a reflected
/// address (what `suggest_public_addr` offers) often has a port of its
/// own, and that's fine.
fn volunteer_port_moved(addrs: &[String], listening: u16) -> bool {
    let ports: Vec<u16> = addrs
        .iter()
        .filter_map(|a| a.rsplit_once(':')?.1.parse().ok())
        .collect();
    listening != PORT && ports.contains(&PORT) && !ports.contains(&listening)
}

pub fn foreground_wanted(visible: bool, metered: bool, power_saver: bool) -> bool {
    visible || !(metered || power_saver)
}

/// A public address to suggest for volunteering or a directory: the
/// first of ours (as contacts would dial them) whose IP is global, kept
/// as reported; `port` only fills in one without a port. None behind a
/// symmetric NAT, whose reflected address nobody can dial.
pub fn suggest_public_addr(addresses: &[String], symmetric: bool, port: u16) -> Option<String> {
    use std::net::{IpAddr, SocketAddr};
    if symmetric {
        return None;
    }
    let global = |ip: IpAddr| match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || (a == 100 && (b & 0xc0) == 64))
        }
        IpAddr::V6(v6) => v6.segments()[0] & 0xe000 == 0x2000,
    };
    addresses.iter().find_map(|a| {
        if let Ok(sa) = a.parse::<SocketAddr>() {
            return global(sa.ip()).then(|| a.clone());
        }
        let ip = a.parse::<IpAddr>().ok()?;
        global(ip).then(|| SocketAddr::new(ip, port).to_string())
    })
}

pub fn short(fp: &str) -> String {
    fp.chars().take(9).collect()
}

/// An event for the log, which is for transports, not content: events
/// carrying secrets (a Wi-Fi Direct passphrase) or content (credential
/// attributes, pseudonyms, group names, reactions) are logged by kind and
/// short ids only; anything else by its `Debug` text.
pub fn describe(e: &NodeEvent) -> String {
    match e {
        NodeEvent::WifiDirectOffer {
            peer, ssid, addr, ..
        } => format!(
            "· WifiDirectOffer {{ peer: {}, ssid: {ssid:?}, addr: {addr} }}",
            short(peer)
        ),
        NodeEvent::CredentialOffered { offer } => format!(
            "· CredentialOffered {{ id: {}, peer: {}, schema: {:?} }}",
            offer.id,
            short(&offer.peer),
            offer.schema
        ),
        NodeEvent::CredentialAsked { ask } => format!(
            "· CredentialAsked {{ id: {}, peer: {}, schema: {:?} }}",
            ask.id,
            short(&ask.peer),
            ask.schema
        ),
        NodeEvent::CredentialPresented {
            id, peer, schema, ..
        } => format!(
            "· CredentialPresented {{ id: {id}, peer: {}, schema: {schema:?} }}",
            short(peer)
        ),
        NodeEvent::GroupInvited {
            group, from, quiet, ..
        } => format!(
            "· GroupInvited {{ group: {}, from: {}, quiet: {quiet} }}",
            short(group),
            short(from)
        ),
        NodeEvent::GroupJoined { group, owner, .. } => format!(
            "· GroupJoined {{ group: {}, owner: {} }}",
            short(group),
            short(owner)
        ),
        NodeEvent::IdentityRevealed { peer, .. } => {
            format!("· IdentityRevealed {{ peer: {} }}", short(peer))
        }
        NodeEvent::CallReaction { peer, call, .. } => {
            format!("· CallReaction {{ peer: {}, call: {call} }}", short(peer))
        }
        NodeEvent::Other { description } => description.clone(),
        other => format!("· {other:?}"),
    }
}

pub fn is_image(name: &str) -> bool {
    threnody_ffi::is_image_name(name.to_owned())
}

/// Seals `data` as `name` (any path in it stripped) into `dir`; its
/// location.
fn keep_in(node: &ThrenodyNode, dir: &Path, name: &str, data: &[u8]) -> Option<String> {
    if WIPING.load(Ordering::SeqCst) {
        return None;
    }
    write_sealed(node, dir, name, data)
        .ok()
        .map(|p| p.display().to_string())
}

/// Writes `data` to a new file in `dir` named `name`, or numbered if that
/// is taken: never into a file already there (an edited photo being
/// sent reserves its name in media/ before it is moved in). Plain, for
/// Downloads: private files go through [`write_sealed`].
fn write_new(dir: &Path, name: &str, data: &[u8]) -> std::io::Result<PathBuf> {
    use std::io::Write;
    std::fs::create_dir_all(dir)?;
    let (path, mut f) = create_free(dir, name, 0o666)?;
    f.write_all(data).inspect_err(|_| {
        let _ = std::fs::remove_file(&path);
    })?;
    Ok(path)
}

/// Moves the file `peer` offered as message `id`, now downloaded and
/// sealed, into `dir`, plain, if it belongs there; where it went.
fn move_download(
    node: &ThrenodyNode,
    dir: &Path,
    peer: &str,
    id: u64,
) -> std::io::Result<Option<PathBuf>> {
    let other = |e: threnody_ffi::ThrenodyError| std::io::Error::other(e.to_string());
    let Some(f) = node.finished_download(peer.to_owned(), id).map_err(other)? else {
        return Ok(None);
    };
    if WIPING.load(Ordering::SeqCst) {
        return Ok(None);
    }
    std::fs::create_dir_all(dir)?;
    // The empty file holds the name; it goes if it can't be filled.
    let (path, _) = create_free(dir, &f.name, 0o666)?;
    let to = path.display().to_string();
    let moved = node
        .open_media_file(f.location.clone(), to.clone())
        .and_then(|()| node.move_file(peer.to_owned(), f.location.clone(), to));
    match moved {
        Ok(true) => {
            let _ = std::fs::remove_file(&f.location);
            Ok(Some(path))
        }
        // Its message was deleted meanwhile: the copy goes too.
        Ok(false) => std::fs::remove_file(&path).map(|()| None),
        Err(e) => {
            let _ = std::fs::remove_file(&path);
            Err(other(e))
        }
    }
}

/// Seals `data` (under `node`'s identity: the main one's) into a new file
/// in `dir` (made 0700) named `name`, or numbered if that is taken; 0600.
fn write_sealed(
    node: &ThrenodyNode,
    dir: &Path,
    name: &str,
    data: &[u8],
) -> std::io::Result<PathBuf> {
    private_dir(dir)?;
    // The empty file holds the name while the sealed copy is written
    // beside it, then replaced by it.
    let (path, _) = create_free(dir, name, 0o600)?;
    node.seal_media(data.to_vec(), path.display().to_string())
        .map_err(|e| {
            let _ = std::fs::remove_file(&path);
            std::io::Error::other(e.to_string())
        })?;
    Ok(path)
}

/// Makes `dir` (and its parents) if needed, and only the user's.
fn private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    // Made by an older version with the umask's permissions.
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

/// Where the main identity keeps files, for getting them from our other
/// devices and giving them ours (Appendix J). Files that come over are
/// sealed into the private media directory, never put in Downloads.
pub struct LinuxFiles {
    pub dir: PathBuf,
    /// The main node, whose identity seals them.
    pub node: std::sync::Weak<ThrenodyNode>,
}

impl threnody_ffi::SyncedFileStore for LinuxFiles {
    fn read(&self, location: String, max: u64) -> Option<Vec<u8>> {
        // What a sent file's path holds now may have grown, or been
        // replaced by something else entirely.
        let m = std::fs::metadata(&location).ok()?;
        let len = threnody_ffi::media_size(location.clone()).ok()?;
        if !m.is_file() || len > max {
            return None;
        }
        let node = self.node.upgrade()?;
        let data = read_with(&node, Path::new(&location)).ok()?;
        (data.len() as u64 <= max).then_some(data)
    }

    fn keep(&self, name: String, data: Vec<u8>, _clip: bool) -> Option<String> {
        keep_in(&*self.node.upgrade()?, &self.dir, &name, &data)
    }
}

/// Where the main identity keeps files too large for one message
/// (Appendix U): a picked file is read in pieces where it is, never
/// whole, and a download is sealed into the private media directory as
/// it is written.
pub struct LinuxLarge {
    pub dir: PathBuf,
    /// The main node, whose identity seals them.
    pub node: std::sync::Weak<ThrenodyNode>,
}

impl threnody_ffi::LargeFileStore for LinuxLarge {
    fn size(&self, location: String) -> Option<u64> {
        std::fs::metadata(&location)
            .ok()
            .filter(std::fs::Metadata::is_file)?;
        threnody_ffi::media_size(location).ok()
    }

    fn read_at(&self, location: String, offset: u64, len: u32) -> Option<Vec<u8>> {
        use std::io::{Read, Seek, SeekFrom};
        let path = Path::new(&location);
        if is_sealed(path) {
            return self
                .node
                .upgrade()?
                .read_media_range(location, offset, len)
                .ok();
        }
        let mut f = std::fs::File::open(path).ok()?;
        f.seek(SeekFrom::Start(offset)).ok()?;
        let mut out = Vec::with_capacity(len as usize);
        f.take(u64::from(len)).read_to_end(&mut out).ok()?;
        Some(out)
    }

    fn reserve(&self, name: String, _clip: bool) -> Option<threnody_ffi::ReservedFile> {
        if WIPING.load(Ordering::SeqCst) {
            return None;
        }
        private_dir(&self.dir).ok()?;
        let (path, _) = create_free(&self.dir, &name, 0o600).ok()?;
        let path = path.display().to_string();
        Some(threnody_ffi::ReservedFile {
            path: path.clone(),
            location: path,
        })
    }

    fn free_space(&self) -> Option<u64> {
        let _ = private_dir(&self.dir);
        free_space(&self.dir)
    }
}

/// Bytes free on the filesystem holding `dir`.
fn free_space(dir: &Path) -> Option<u64> {
    use gtk::gio::prelude::FileExt;
    gtk::gio::File::for_path(dir)
        .query_filesystem_info("filesystem::free", gtk::gio::Cancellable::NONE)
        .ok()
        .map(|i| i.attribute_uint64("filesystem::free"))
}

// ----- Media at rest -----
//
// Private media (received photos, voice and video messages, anything a
// persona or a disappearing chat receives) is sealed under the main
// identity (`seal_media`), so it is protected as the identity is. Reading
// decrypts in memory; players and other apps get a decrypted copy in the
// scratch directory, emptied at start, on lock and at exit. Downloads stay
// plain: the user put them where any app can read them.

/// The node whose identity seals private media (the main one), for code
/// with no `Core` at hand: decoding, players, *Open*.
static MEDIA_NODE: Mutex<Option<std::sync::Weak<ThrenodyNode>>> = Mutex::new(None);
/// See [`scratch_dir`].
static SCRATCH: Mutex<Option<PathBuf>> = Mutex::new(None);
/// Decrypted copies made so far: sealed file to copy.
static OPENED: Mutex<Option<HashMap<PathBuf, PathBuf>>> = Mutex::new(None);

fn set_media_node(main: &Node, home: &Path) {
    *lock(&MEDIA_NODE) = Some(Arc::downgrade(main));
    // One per data directory (two can run at once), the same every run so
    // a crash's leftovers are found.
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    home.hash(&mut h);
    let dir = gtk::glib::user_runtime_dir().join(format!("threnody-{:016x}", h.finish()));
    *lock(&SCRATCH) = Some(dir);
}

/// Where plaintext waits while it must be a file: decrypted copies for a
/// player or another app, recordings until sent, edited photos until sent
/// or saved. In the user's runtime directory (in memory on most systems,
/// never backed up), owner-only.
pub fn scratch_dir() -> PathBuf {
    lock(&SCRATCH)
        .clone()
        .unwrap_or_else(|| gtk::glib::user_runtime_dir().join("threnody"))
}

/// Empties the scratch directory (at start and at exit).
fn clear_scratch() {
    lock(&OPENED).take();
    let _ = std::fs::remove_dir_all(scratch_dir());
}

/// Deletes the decrypted copies made for players and other apps (on lock).
pub fn wipe_plain_copies() {
    lock(&OPENED).take();
    let _ = std::fs::remove_dir_all(scratch_dir().join("open"));
}

/// Securely deletes the files in `dir`, then `dir` if empty; ignoring errors.
fn wipe_dir(dir: &Path) {
    let Ok(files) = std::fs::read_dir(dir) else {
        return;
    };
    for f in files.flatten() {
        if f.file_type().is_ok_and(|t| t.is_file()) {
            let _ = threnody_ffi::secure_delete_file(f.path().display().to_string());
        }
    }
    let _ = std::fs::remove_dir(dir);
}

fn media_node() -> std::io::Result<Node> {
    lock(&MEDIA_NODE)
        .as_ref()
        .and_then(std::sync::Weak::upgrade)
        .ok_or_else(|| std::io::Error::other("the identity isn't open"))
}

/// Whether the file at `path` is sealed media.
pub fn is_sealed(path: &Path) -> bool {
    threnody_ffi::is_sealed_media(path.display().to_string())
}

fn read_with(node: &ThrenodyNode, path: &Path) -> std::io::Result<Vec<u8>> {
    if !is_sealed(path) {
        return std::fs::read(path);
    }
    node.open_media(path.display().to_string())
        .map_err(|e| std::io::Error::other(e.to_string()))
}

/// What the file at `path` holds: decrypted in memory if sealed, as it is
/// otherwise (a download, or media kept before sealing). Blocking.
pub fn read_media(path: &Path) -> std::io::Result<Vec<u8>> {
    if !is_sealed(path) {
        return std::fs::read(path);
    }
    read_with(&*media_node()?, path)
}

/// A file with what `path` holds, for a player or another app: `path`
/// itself if it isn't sealed, otherwise a decrypted copy in the scratch
/// directory under the same name (so apps are picked by its extension),
/// made once and deleted on lock and at exit. Blocking.
pub fn plain_path(path: &Path) -> std::io::Result<PathBuf> {
    if !is_sealed(path) {
        return Ok(path.to_owned());
    }
    if let Some(p) = lock(&OPENED).as_ref().and_then(|m| m.get(path))
        && p.exists()
    {
        return Ok(p.clone());
    }
    let node = media_node()?;
    let dir = scratch_dir().join("open");
    private_dir(&dir)?;
    // The scratch directory is in memory on most systems: a copy that
    // won't fit there isn't made anywhere else (plaintext on disk).
    let size = threnody_ffi::media_size(path.display().to_string())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    if free_space(&dir).is_some_and(|free| size.saturating_add(64 << 20) > free) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            "too large to open from here: save a copy instead",
        ));
    }
    let name = path
        .file_name()
        .map_or_else(|| "file".into(), |n| n.to_string_lossy().into_owned());
    let (dst, _) = create_free(&dir, &name, 0o600)?;
    node.open_media_file(path.display().to_string(), dst.display().to_string())
        .map_err(|e| {
            let _ = std::fs::remove_file(&dst);
            std::io::Error::other(e.to_string())
        })?;
    lock(&OPENED)
        .get_or_insert_with(HashMap::new)
        .insert(path.to_owned(), dst.clone());
    Ok(dst)
}

/// Copies what `from` holds to `to` (where the user chose: plain),
/// decrypting it if sealed.
pub fn save_plain(from: &Path, to: &Path) -> std::io::Result<()> {
    if !is_sealed(from) {
        return std::fs::copy(from, to).map(|_| ());
    }
    // Decrypted as it is written: a large file never whole in memory.
    media_node()?
        .open_media_file(from.display().to_string(), to.display().to_string())
        .map_err(|e| std::io::Error::other(e.to_string()))
}

/// `dir/name` with any path the sender put in the name stripped, and a
/// number added if a file of that name exists.
fn free_path(dir: &Path, name: &str) -> PathBuf {
    // Short enough for a numbered suffix to fit (a name over 255 bytes
    // can't be created, and the file was lost), without what could
    // escape `dir`, hide, or fail to open (a NUL).
    let base = threnody_core::media::safe_file_name(name, threnody_core::media::MAX_SAVED_NAME);
    let base = base.as_str();
    let candidate = dir.join(base);
    if !candidate.exists() {
        return candidate;
    }
    let (stem, ext) = match base.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, format!(".{e}")),
        _ => (base, String::new()),
    };
    (1..)
        .map(|n| dir.join(format!("{stem} ({n}){ext}")))
        .find(|p| !p.exists())
        .unwrap_or(candidate)
}

/// Creates a new file for a draft in `dir` (made 0700): `name`, or a
/// numbered one if that is taken, mode 0600.
fn reserve_draft(dir: &Path, name: &str) -> std::io::Result<PathBuf> {
    private_dir(dir)?;
    create_free(dir, name, 0o600).map(|(path, _)| path)
}

/// Creates a new file in `dir`: `name`, or a numbered one if that is
/// taken. Never opens a file that is already there, even one created
/// between the check and the open.
fn create_free(dir: &Path, name: &str, mode: u32) -> std::io::Result<(PathBuf, std::fs::File)> {
    use std::os::unix::fs::OpenOptionsExt;
    for _ in 0..100 {
        let path = free_path(dir, name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&path)
        {
            Ok(f) => return Ok((path, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other(format!("no free name for {name}")))
}

/// Seals a sent edited photo from its draft into `dest`, the empty file
/// [`Core::edit_destination`] reserved in `media/`, and deletes the draft.
/// Fails rather than replace a file with anything in it.
pub fn adopt_edit(node: &ThrenodyNode, draft: &Path, dest: &Path) -> std::io::Result<()> {
    if std::fs::metadata(dest)?.len() != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "another file has that name",
        ));
    }
    node.seal_media_file(draft.display().to_string(), dest.display().to_string())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    threnody_ffi::secure_delete_file(draft.display().to_string())
        .map_err(|e| std::io::Error::other(e.to_string()))
}

/// What decides where a received file is kept.
#[derive(Clone, Copy, Debug)]
pub struct Keep {
    /// A voice or video message.
    pub clip: bool,
    /// The sender marked it sensitive.
    pub sensitive: bool,
    /// Its chat has disappearing messages (or that can't be told).
    pub disappears: bool,
}

impl Keep {
    /// Whether a file called `name` stays in the data directory, where the
    /// sweep removes it with its message, rather than going to Downloads,
    /// where any app can read it and it outlives the message: photos,
    /// voice and video messages, and files that are sensitive or disappear.
    pub fn privately(self, name: &str) -> bool {
        self.clip || self.sensitive || self.disappears || is_image(name)
    }
}

/// How long a kept file is safe from the sweep without a message referring
/// to it: a clip being recorded, or a photo or GIF waiting to be sent, has
/// no message yet.
const MEDIA_GRACE: Duration = Duration::from_secs(10 * 60);

/// Every file location a node's messages refer to: its chats, message
/// requests, groups and notes to self. `None` if some history can't be
/// read, so nothing is swept on a guess.
fn media_in_use(node: &ThrenodyNode) -> Option<HashSet<String>> {
    Some(node.file_locations().ok()?.into_iter().collect())
}

/// Deletes the files in `dir` that nothing in `kept` refers to, once they
/// are older than [`MEDIA_GRACE`].
fn sweep_media(dir: &Path, kept: &HashSet<String>) {
    let Ok(files) = std::fs::read_dir(dir) else {
        return;
    };
    for f in files.flatten() {
        let path = f.path();
        let recent = f
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_none_or(|age| age < MEDIA_GRACE);
        if !recent && !kept.contains(&path.display().to_string()) {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// What the list or a notification says for a file.
pub fn file_label(name: &str, sensitive: bool, caption: &str, clip: Option<Clip>) -> String {
    threnody_ffi::file_label(name.to_owned(), sensitive, caption.to_owned(), clip)
}

/// A one-line preview of a stored message.
pub fn preview(e: &HistoryEntry) -> String {
    threnody_ffi::entry_preview(e.clone())
}

/// Writes `data` to `path` (and its directory) readable only by the user:
/// a WireGuard config holds the private key.
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name too long for the file system (90 Japanese characters are
    /// 270 bytes), with a NUL, or with a path, is still saved, numbered
    /// when taken, inside the directory.
    #[test]
    fn received_names_always_make_a_file() {
        let dir = std::env::temp_dir().join(format!("threnody-names-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let long = format!("{}.pdf", "資".repeat(90));
        for name in [
            long.as_str(),
            long.as_str(),
            "a\0b.txt",
            "../../x.txt",
            "..",
        ] {
            let (path, _) = create_free(&dir, name, 0o600).unwrap();
            assert_eq!(path.parent(), Some(dir.as_path()));
            assert!(path.file_name().unwrap().len() <= 255);
        }
        assert!(dir.join("ab.txt").exists() && dir.join("x.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_plain_files_go_to_downloads() {
        let plain = Keep {
            clip: false,
            sensitive: false,
            disappears: false,
        };
        assert!(!plain.privately("report.pdf"));
        assert!(plain.privately("photo.jpg"));
        for private in [
            Keep {
                clip: true,
                ..plain
            },
            Keep {
                sensitive: true,
                ..plain
            },
            Keep {
                disappears: true,
                ..plain
            },
        ] {
            assert!(private.privately("report.pdf"), "{private:?}");
        }
    }

    #[test]
    fn synced_files_are_kept_privately() {
        use std::os::unix::fs::PermissionsExt;
        use threnody_ffi::SyncedFileStore;
        let dir = temp("synced");
        let node = ThrenodyNode::open(dir.join("node").display().to_string(), None, None).unwrap();
        let files = LinuxFiles {
            dir: dir.join("media"),
            node: Arc::downgrade(&node),
        };
        let at = files
            .keep("../../x.png".into(), b"png".to_vec(), false)
            .unwrap();
        assert_eq!(PathBuf::from(&at), dir.join("media").join("x.png"));
        // Sealed, only the user's, and read back through the node.
        let raw = std::fs::read(&at).unwrap();
        assert!(raw.starts_with(b"thr-media1") && !raw.ends_with(b"png"));
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(Path::new(&at)), 0o600);
        assert_eq!(mode(&dir.join("media")), 0o700);
        assert_eq!(files.read(at.clone(), 3).unwrap(), b"png");
        assert_eq!(read_with(&node, Path::new(&at)).unwrap(), b"png");
        // A second one of the same name doesn't replace the first.
        let again = files
            .keep("x.png".into(), b"other".to_vec(), false)
            .unwrap();
        assert_ne!(again, at);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Waits up to 30 s for an event `want` matches.
    fn wait_for(node: &ThrenodyNode, want: impl Fn(&NodeEvent) -> bool) -> NodeEvent {
        let end = std::time::Instant::now() + Duration::from_secs(30);
        while std::time::Instant::now() < end {
            if let Some(e) = node.next_event(200)
                && want(&e)
            {
                return e;
            }
        }
        panic!("no such event");
    }

    #[test]
    fn large_files_go_both_ways_through_the_store() {
        use std::os::unix::fs::PermissionsExt;
        use threnody_ffi::{LargeFileStore, TransferState};
        let dir = temp("large");
        let open = |n: &str| {
            let node = ThrenodyNode::open(dir.join(n).display().to_string(), None, None).unwrap();
            node.set_call_devices(false);
            node.set_large_file_store(Arc::new(LinuxLarge {
                dir: dir.join(n).join("media"),
                node: Arc::downgrade(&node),
            }));
            node
        };
        let (alice, bob) = (open("a"), open("b"));
        let addr = bob.listen("127.0.0.1:0".into()).unwrap();
        let bob_fp = alice.connect(bob.invite_link(addr)).unwrap();
        let alice_fp = alice.device_fingerprint();
        wait_for(&bob, |e| matches!(e, NodeEvent::Connected { .. }));
        bob.accept_contact(alice_fp.clone()).unwrap();

        // Too large for one message: offered from where it is.
        let data: Vec<u8> = (0..9 * 1024 * 1024 + 4321)
            .map(|i: usize| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let src = dir.join("data.bin");
        std::fs::write(&src, &data).unwrap();
        let options = || FileOptions {
            sensitive: false,
            caption: String::new(),
            album: 0,
            clip: None,
            forwarded: false,
            thumbnail: None,
        };
        // Once Alice has Bob's Hello, saying he takes large files.
        let start = std::time::Instant::now();
        while let Err(e) = alice.send_file_at(
            bob_fp.clone(),
            "data.bin".into(),
            src.display().to_string(),
            options(),
        ) {
            assert!(start.elapsed() < Duration::from_secs(60), "{e:?}");
            std::thread::sleep(Duration::from_millis(50));
        }
        let NodeEvent::FileOffered { id, size, .. } =
            wait_for(&bob, |e| matches!(e, NodeEvent::FileOffered { .. }))
        else {
            unreachable!()
        };
        assert_eq!(size, data.len() as u64);
        assert_eq!(
            bob.transfer_state(alice_fp.clone(), id),
            Some(TransferState::Idle)
        );
        bob.download_file(alice_fp.clone(), id).unwrap();
        wait_for(
            &bob,
            |e| matches!(e, NodeEvent::TransferChanged { id: i, state: TransferState::Done, .. } if *i == id),
        );
        // Sealed into the private media directory, only the user's.
        let kept = bob.history(alice_fp.clone(), 1).unwrap()[0]
            .file
            .clone()
            .unwrap()
            .location
            .unwrap();
        let kept_path = PathBuf::from(&kept);
        assert!(kept_path.starts_with(dir.join("b").join("media")));
        assert!(is_sealed(&kept_path));
        let mode = std::fs::metadata(&kept_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(read_with(&bob, &kept_path).unwrap(), data);
        // Read back in ranges, decrypting only those.
        let store = LinuxLarge {
            dir: dir.join("b").join("media"),
            node: Arc::downgrade(&bob),
        };
        assert_eq!(store.size(kept.clone()), Some(data.len() as u64));
        assert_eq!(
            store.read_at(kept.clone(), 5_000_000, 70_000).unwrap(),
            &data[5_000_000..5_070_000]
        );
        assert!(store.free_space().is_some_and(|f| f > 0));

        // It then moves to Downloads, as a small file would go there.
        let down = dir.join("downloads");
        let moved = move_download(&bob, &down, &alice_fp, id).unwrap().unwrap();
        assert_eq!(moved, down.join("data.bin"));
        assert_eq!(std::fs::read(&moved).unwrap(), data);
        assert!(!kept_path.exists(), "only one copy stays");
        let kept = bob.history(alice_fp.clone(), 1).unwrap()[0]
            .file
            .clone()
            .unwrap()
            .location
            .unwrap();
        assert_eq!(kept, moved.display().to_string());

        // Sent on from where it is now: read through the node.
        bob.send_file_at(alice_fp.clone(), "again.bin".into(), kept, options())
            .unwrap();
        let NodeEvent::FileOffered { id, .. } =
            wait_for(&alice, |e| matches!(e, NodeEvent::FileOffered { .. }))
        else {
            unreachable!()
        };
        alice.download_file(bob_fp.clone(), id).unwrap();
        wait_for(
            &alice,
            |e| matches!(e, NodeEvent::TransferChanged { id: i, state: TransferState::Done, .. } if *i == id),
        );
        let back = alice.history(bob_fp, 1).unwrap()[0]
            .file
            .clone()
            .unwrap()
            .location
            .unwrap();
        assert_eq!(read_with(&alice, Path::new(&back)).unwrap(), data);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_refuses_files_over_max() {
        use threnody_ffi::SyncedFileStore;
        let dir = temp("read");
        let node = ThrenodyNode::open(dir.join("node").display().to_string(), None, None).unwrap();
        let files = LinuxFiles {
            dir: dir.clone(),
            node: Arc::downgrade(&node),
        };
        let f = dir.join("big.bin");
        std::fs::write(&f, vec![0u8; 100]).unwrap();
        let at = f.display().to_string();
        assert_eq!(files.read(at.clone(), 100).map(|d| d.len()), Some(100));
        assert_eq!(files.read(at.clone(), 99), None);
        // Sealed: its plaintext size counts.
        node.seal_media(vec![0u8; 100], at.clone()).unwrap();
        assert_eq!(files.read(at.clone(), 100).map(|d| d.len()), Some(100));
        assert_eq!(files.read(at, 99), None);
        assert_eq!(
            files.read(dir.display().to_string(), 1 << 20),
            None,
            "not a file"
        );
        assert_eq!(
            files.read(dir.join("gone").display().to_string(), 100),
            None
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_sweep_keeps_notes_and_recent_files() {
        let dir = std::env::temp_dir().join(format!("threnody-sweep-{}", std::process::id()));
        let media = dir.join("media");
        std::fs::create_dir_all(&media).unwrap();
        let node = ThrenodyNode::open(dir.join("node").display().to_string(), None, None).unwrap();

        // A photo kept only in notes to self is in use.
        let note = media.join("note.jpg");
        std::fs::write(&note, b"photo").unwrap();
        let options = FileOptions {
            sensitive: false,
            caption: String::new(),
            album: 0,
            clip: None,
            forwarded: false,
            thumbnail: None,
        };
        let location = note.display().to_string();
        node.add_note_file("note.jpg".into(), 5, Some(location.clone()), options)
            .unwrap();
        let kept = media_in_use(&node).unwrap();
        assert!(kept.contains(&location));

        // A clip still being recorded has no message yet; an old file
        // nothing refers to goes.
        let recording = media.join("voice-1.ogg");
        let stale = media.join("stale.jpg");
        std::fs::write(&recording, b"ogg").unwrap();
        std::fs::write(&stale, b"old").unwrap();
        let long_ago = std::time::SystemTime::now() - 2 * MEDIA_GRACE;
        for f in [&note, &stale] {
            std::fs::File::options()
                .write(true)
                .open(f)
                .unwrap()
                .set_modified(long_ago)
                .unwrap();
        }
        sweep_media(&media, &kept);
        assert!(note.exists() && recording.exists());
        assert!(!stale.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn labels_come_from_the_bindings() {
        assert_eq!(
            file_label("a.png", false, "", None),
            threnody_ffi::file_label("a.png".into(), false, String::new(), None)
        );
        assert_eq!(file_label("a.png", false, "", None), "📷 Photo");
        let node_dir = temp("preview");
        let node =
            ThrenodyNode::open(node_dir.join("node").display().to_string(), None, None).unwrap();
        node.write_note("first line\nsecond".into(), None, None, None)
            .unwrap();
        let e = node.note_history(1).unwrap().pop().unwrap();
        assert_eq!(preview(&e), "first line");
        let _ = std::fs::remove_dir_all(&node_dir);
    }

    fn temp(what: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("threnody-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn edit_drafts_move_into_media() {
        let dir = temp("adopt");
        let node = ThrenodyNode::open(dir.join("node").display().to_string(), None, None).unwrap();
        let (edited, media) = (dir.join("edited"), dir.join("media"));
        std::fs::create_dir_all(&edited).unwrap();
        std::fs::create_dir_all(&media).unwrap();
        let draft = edited.join("a-edited.jpg");
        std::fs::write(&draft, b"jpeg").unwrap();
        let dest = reserve_draft(&media, "a-edited.jpg").unwrap();
        assert_eq!(dest, media.join("a-edited.jpg"));
        // The reserved name is taken: a received file gets another.
        let other = create_free(&media, "a-edited.jpg", 0o666).unwrap().0;
        assert_eq!(other, media.join("a-edited (1).jpg"));
        adopt_edit(&node, &draft, &dest).unwrap();
        assert!(!draft.exists());
        assert!(is_sealed(&dest));
        assert_eq!(read_with(&node, &dest).unwrap(), b"jpeg");

        // Never over a file already there.
        std::fs::write(&draft, b"new").unwrap();
        assert!(adopt_edit(&node, &draft, &dest).is_err());
        assert_eq!(std::fs::read(&draft).unwrap(), b"new");
        assert_eq!(read_with(&node, &dest).unwrap(), b"jpeg");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn draft_names_are_reserved() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp("reserve");
        let edited = dir.join("edited");
        let a = reserve_draft(&edited, "x-edited.jpg").unwrap();
        let b = reserve_draft(&edited, "x-edited.jpg").unwrap();
        assert_ne!(a, b);
        for f in [&a, &b] {
            let mode = std::fs::metadata(f).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}", f.display());
        }
        let mode = std::fs::metadata(&edited).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        // A path from a sender's name can't leave the directory.
        let c = reserve_draft(&edited, "../../escape.jpg").unwrap();
        assert_eq!(c.parent(), Some(edited.as_path()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn edit_drafts_are_cleared() {
        let dir = temp("clear");
        let edited = dir.join("edited");
        std::fs::create_dir(&edited).unwrap();
        std::fs::write(edited.join("a.jpg"), b"a").unwrap();
        std::fs::write(edited.join("b.jpg"), b"b").unwrap();
        wipe_dir(&edited);
        assert!(!edited.exists());
        wipe_dir(&dir.join("missing"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn describe_never_logs_secrets_or_content() {
        use threnody_ffi::{CredentialOfferRecord, ProfileAttr};
        let peer = "ABCDEFGHIJKLMNOP".to_string();
        let offer = describe(&NodeEvent::WifiDirectOffer {
            peer: peer.clone(),
            ssid: "DIRECT-th-abcd".into(),
            passphrase: "s3cretpass".into(),
            addr: "192.168.49.1:7450".into(),
        });
        assert!(!offer.contains("s3cretpass"), "{offer}");
        assert!(offer.contains("DIRECT-th-abcd"), "{offer}");

        let attr = |key: &str, value: &str| ProfileAttr {
            key: key.into(),
            value: value.into(),
        };
        let credential = describe(&NodeEvent::CredentialOffered {
            offer: CredentialOfferRecord {
                id: 7,
                peer: peer.clone(),
                issuer: "issuer".into(),
                schema: "club/member".into(),
                attributes: vec![attr("name", "Jane Roe")],
                expires_day: 0,
            },
        });
        assert!(!credential.contains("Jane Roe"), "{credential}");
        assert!(credential.contains("club/member"), "{credential}");

        let presented = describe(&NodeEvent::CredentialPresented {
            id: 3,
            peer: peer.clone(),
            issuer: "issuer".into(),
            schema: "age/over18".into(),
            attributes: vec![attr("born", "1990-01-01")],
            pseudonym: "nym123".into(),
        });
        assert!(!presented.contains("1990-01-01"), "{presented}");
        assert!(!presented.contains("nym123"), "{presented}");
        assert!(presented.contains("age/over18"), "{presented}");

        let invited = describe(&NodeEvent::GroupInvited {
            group: "0123456789abcdef".into(),
            name: "Secret club".into(),
            from: peer.clone(),
            quiet: false,
        });
        assert!(!invited.contains("Secret club"), "{invited}");
        assert!(invited.contains("012345678"), "{invited}");

        let delivered = NodeEvent::Delivered {
            peer: peer.clone(),
            group: None,
        };
        assert!(describe(&delivered).contains(&format!("{delivered:?}")));
        let other = NodeEvent::Other {
            description: "radio: hello".into(),
        };
        assert_eq!(describe(&other), "radio: hello");
    }

    #[test]
    fn foreground_when_shown_or_unconstrained() {
        for metered in [false, true] {
            for saver in [false, true] {
                assert!(foreground_wanted(true, metered, saver));
                assert_eq!(foreground_wanted(false, metered, saver), !metered && !saver);
            }
        }
    }

    #[test]
    fn public_address_suggestion() {
        let pick = |a: &[&str], symmetric: bool| {
            let a: Vec<String> = a.iter().map(|s| s.to_string()).collect();
            suggest_public_addr(&a, symmetric, 7450)
        };
        let private = [
            "192.168.1.5:7450",
            "10.0.0.1:7450",
            "100.64.0.1:1",
            "127.0.0.1:1",
            "fe80::1",
        ];
        assert_eq!(pick(&private, false), None);
        let mut v4 = private.to_vec();
        v4.push("203.0.113.9:40000");
        assert_eq!(pick(&v4, false).as_deref(), Some("203.0.113.9:40000"));
        let mut v6 = private.to_vec();
        v6.push("[2001:db8::1]:7450");
        assert_eq!(pick(&v6, false).as_deref(), Some("[2001:db8::1]:7450"));
        assert_eq!(
            pick(&["2001:db8::2"], false).as_deref(),
            Some("[2001:db8::2]:7450")
        );
        assert_eq!(pick(&[], false), None);
        assert_eq!(pick(&["203.0.113.9:40000"], true), None);
    }

    #[test]
    fn volunteer_port_warning_only_after_a_fallback() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // A mapped or reflected port of its own is fine.
        assert!(!volunteer_port_moved(&v(&["203.0.113.9:40000"]), PORT));
        assert!(!volunteer_port_moved(&v(&["203.0.113.9:40000"]), 40001));
        assert!(!volunteer_port_moved(&v(&["203.0.113.9:7450"]), PORT));
        // Saved with the usual port, which was taken this time.
        assert!(volunteer_port_moved(&v(&["203.0.113.9:7450"]), 40001));
        assert!(!volunteer_port_moved(
            &v(&["203.0.113.9:7450", "198.51.100.2:40001"]),
            40001
        ));
        assert!(!volunteer_port_moved(&v(&["relay.example"]), 40001));
    }
}
