//! The main window: the conversation list beside the open chat, and the
//! app-wide dialogs (invites, groups, devices, profile, anonymous
//! identities, preferences, diagnostics).

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use adw::prelude::*;
use gtk::{gio, glib};
use threnody_ffi::{LinkInfo, LinkKind, NodeEvent, ProfileAttr};

use crate::call::CallBar;
use crate::chat::{ChatView, Key};
use crate::core::{self, ChatRef, Conversation, Core, Node, Target, UiEvent};
use crate::links::{self, LinkFrom};
use crate::ui::{self, bg};
use crate::{schedule, settings};

/// The most messages the app-wide search shows.
const SEARCH_ALL: u32 = 200;

/// What rings, for the call notification's buttons.
#[derive(Clone, Copy)]
enum Ring {
    /// A contact, with video or not.
    Contact {
        video: bool,
    },
    Group,
}

/// What a row of the app-wide search's results opens.
#[derive(Clone)]
enum Pick {
    Chat(ChatRef),
    Message { chat: ChatRef, key: Key },
}

pub struct App {
    /// Notification ids and targets: a random token per chat for this run,
    /// so the notification daemon (and anything watching D-Bus) sees no
    /// contact key or anonymous identity, even with private notifications.
    note_tokens: RefCell<HashMap<String, String>>,
    pub app: adw::Application,
    pub window: adw::ApplicationWindow,
    pub core: Arc<Core>,
    split: adw::NavigationSplitView,
    toasts: adw::ToastOverlay,
    list: gtk::ListBox,
    list_stack: gtk::Stack,
    search_bar: gtk::SearchBar,
    search_entry: gtk::SearchEntry,
    results: gtk::ListBox,
    /// What each row of `results` opens (None: a heading).
    picks: RefCell<Vec<Option<Pick>>>,
    /// Counts searches, so a slow one doesn't overwrite a newer one.
    search_gen: Cell<u32>,
    content: adw::NavigationPage,
    convs: RefCell<Vec<Conversation>>,
    /// Which conversations the list shows, and which of `convs` each row is.
    tab: Cell<Tab>,
    rows: RefCell<Vec<usize>>,
    tabs: gtk::Box,
    /// The folders, and the chats each shows (chat keys).
    folders: RefCell<Vec<threnody_ffi::FolderInfo>>,
    /// The Lists window, while open.
    lists: RefCell<Option<Rc<crate::lists::ListsWindow>>>,
    folder_chats: RefCell<HashMap<u64, HashSet<String>>>,
    unread: RefCell<HashMap<ChatRef, u32>>,
    /// Quiet notices for chats, by the identity that heard them (`None`:
    /// the main one, else a persona) and the device: onion routing
    /// couldn't hide a session with it or a message left for it
    /// (`NodeEvent::Fallback`). Shown in that identity's chat until
    /// dismissed there.
    pub notices: RefCell<HashMap<(Option<String>, String), String>>,
    chat: RefCell<Option<Rc<ChatView>>>,
    refresh_pending: Cell<bool>,
    /// Ignore selection changes while the list is rebuilt.
    rebuilding: Cell<bool>,
    log: RefCell<Option<gtk::TextBuffer>>,
    /// The current call, across the top of the window.
    call: Rc<CallBar>,
    /// While a call we started waits for its id: events for a call the
    /// bar doesn't know yet, which may be that one's. Over a session
    /// already open, its ringing (or busy) answer can come back before the
    /// id does, and then the ringback tone never played.
    call_early: RefCell<Option<Vec<UiEvent>>>,
    /// App lock: the lock page in front of everything.
    pub lock: Rc<crate::lock::Lock>,
    /// The copied link last offered, so it's offered once. Memory only:
    /// nothing read from the clipboard is written anywhere.
    offered: RefCell<Option<String>>,
    /// The QR scanner, while open (one at a time).
    scanner: RefCell<Option<Rc<crate::scan::ScanDialog>>>,
    /// Kept so its power-saver signal keeps coming.
    power: RefCell<Option<gio::PowerProfileMonitor>>,
}

impl App {
    pub fn new(
        app: &adw::Application,
        window: &adw::ApplicationWindow,
        core: Arc<Core>,
        events: async_channel::Receiver<UiEvent>,
    ) -> Rc<Self> {
        let list = gtk::ListBox::new();
        list.add_css_class("navigation-sidebar");
        list.set_selection_mode(gtk::SelectionMode::Single);

        let empty = adw::StatusPage::builder()
            .icon_name("system-users-symbolic")
            .title("No contacts yet")
            .description(
                "Show your invite to someone, or paste theirs. \
                 Their link opens here when you click it.",
            )
            .build();
        let empty_buttons = gtk::Box::new(gtk::Orientation::Vertical, 8);
        empty_buttons.set_halign(gtk::Align::Center);
        let show = gtk::Button::with_label("Show my invite");
        show.add_css_class("pill");
        show.add_css_class("suggested-action");
        show.set_action_name(Some("win.invite"));
        let add = gtk::Button::with_label("Add a contact");
        add.add_css_class("pill");
        add.set_action_name(Some("win.add-contact"));
        let scan = gtk::Button::with_label("Scan a QR code");
        scan.add_css_class("pill");
        scan.set_action_name(Some("win.scan"));
        empty_buttons.append(&show);
        empty_buttons.append(&add);
        empty_buttons.append(&scan);
        empty.set_child(Some(&empty_buttons));

        let scroller = gtk::ScrolledWindow::builder()
            .child(&list)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .build();
        // While searching every conversation, its results replace the list.
        let results = gtk::ListBox::new();
        results.add_css_class("navigation-sidebar");
        results.set_selection_mode(gtk::SelectionMode::None);
        let results_scroller = gtk::ScrolledWindow::builder()
            .child(&results)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .build();
        let no_results = adw::StatusPage::builder()
            .icon_name("system-search-symbolic")
            .title("No results")
            .description("Words are matched in messages and file names; \"quote\" a phrase.")
            .build();
        no_results.add_css_class("compact");
        let list_stack = gtk::Stack::new();
        list_stack.add_named(&scroller, Some("list"));
        list_stack.add_named(&empty, Some("empty"));
        list_stack.add_named(&results_scroller, Some("search"));
        list_stack.add_named(&no_results, Some("no-results"));

        let search_entry = gtk::SearchEntry::builder()
            .placeholder_text("Search all messages")
            .hexpand(true)
            .build();
        let search_bar = gtk::SearchBar::builder().child(&search_entry).build();
        search_bar.connect_entry(&search_entry);

        // Search, New and the menu: the rest is a click away in those, so
        // the title has room.
        let header = adw::HeaderBar::new();
        let search = gtk::ToggleButton::builder()
            .icon_name("system-search-symbolic")
            .tooltip_text("Search all messages (Ctrl+Shift+F)")
            .build();
        search
            .bind_property("active", &search_bar, "search-mode-enabled")
            .bidirectional()
            .sync_create()
            .build();
        header.pack_start(&search);

        let add_menu = gio::Menu::new();
        add_menu.append(Some("My invite"), Some("win.invite"));
        add_menu.append(Some("Add a contact"), Some("win.add-contact"));
        add_menu.append(Some("Scan a QR code"), Some("win.scan"));
        add_menu.append(Some("New group"), Some("win.new-group"));
        add_menu.append(Some("Anonymous invite"), Some("win.anonymous-invite"));
        let add_button = gtk::MenuButton::builder()
            .icon_name("list-add-symbolic")
            .tooltip_text("New conversation")
            .menu_model(&add_menu)
            .build();

        let main_menu = gio::Menu::new();
        let s1 = gio::Menu::new();
        s1.append(Some("Lists"), Some("win.lists"));
        s1.append(Some("Your profile"), Some("win.profile"));
        s1.append(Some("Anonymous identities"), Some("win.personas"));
        s1.append(Some("Credentials"), Some("win.credentials"));
        s1.append(Some("Devices"), Some("win.devices"));
        main_menu.append_section(None, &s1);
        let s2 = gio::Menu::new();
        s2.append(Some("Link a new device"), Some("win.link-device"));
        s2.append(
            Some("Join another device's account"),
            Some("win.join-account"),
        );
        main_menu.append_section(None, &s2);
        let s3 = gio::Menu::new();
        s3.append(Some("Lock Now"), Some("win.lock-now"));
        s3.append(Some("Preferences"), Some("win.preferences"));
        s3.append(Some("Diagnostics"), Some("win.diagnostics"));
        s3.append(Some("About Threnody"), Some("win.about"));
        s3.append(Some("Quit"), Some("app.quit"));
        main_menu.append_section(None, &s3);
        let menu_button = gtk::MenuButton::builder()
            .icon_name("open-menu-symbolic")
            .tooltip_text("Main menu")
            .menu_model(&main_menu)
            .primary(true)
            .build();
        header.pack_end(&menu_button);
        header.pack_end(&add_button);

        let sidebar_view = adw::ToolbarView::new();
        sidebar_view.add_top_bar(&header);
        sidebar_view.add_top_bar(&search_bar);
        // Filter chips, set apart (as on the phone), not one joined bar.
        let tabs = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        tabs.add_css_class("chip-row");
        tabs.set_halign(gtk::Align::Start);
        sidebar_view.add_top_bar(&tabs);
        sidebar_view.set_content(Some(&list_stack));
        let sidebar = adw::NavigationPage::builder()
            .title("Threnody")
            .child(&sidebar_view)
            .build();

        let content = adw::NavigationPage::builder()
            .title("Threnody")
            .child(&placeholder())
            .build();

        let split = adw::NavigationSplitView::new();
        split.set_sidebar(Some(&sidebar));
        split.set_content(Some(&content));
        split.set_min_sidebar_width(280.0);
        split.set_max_sidebar_width(380.0);

        let call = CallBar::new(core.clone());
        let column = gtk::Box::new(gtk::Orientation::Vertical, 0);
        column.append(&call.widget);
        column.append(&split);
        split.set_vexpand(true);
        let toasts = adw::ToastOverlay::new();
        toasts.set_child(Some(&column));
        // The window's content is the app and the lock page, the lock page
        // in front from the first frame when app lock is on.
        let lock = crate::lock::Lock::new(&core.home, window, &toasts);

        // Narrow windows show one pane at a time.
        let bp = adw::Breakpoint::new(adw::BreakpointCondition::new_length(
            adw::BreakpointConditionLengthType::MaxWidth,
            640.0,
            adw::LengthUnit::Sp,
        ));
        bp.add_setter(&split, "collapsed", Some(&true.to_value()));
        window.add_breakpoint(bp);

        let tab = Tab::from_key(core.settings().text(settings::LIST_TAB));
        let this = Rc::new(Self {
            note_tokens: RefCell::new(HashMap::new()),
            app: app.clone(),
            window: window.clone(),
            core,
            split,
            toasts,
            list,
            list_stack,
            search_bar,
            search_entry,
            results,
            picks: RefCell::new(Vec::new()),
            search_gen: Cell::new(0),
            content,
            convs: RefCell::new(Vec::new()),
            tab: Cell::new(tab),
            rows: RefCell::new(Vec::new()),
            tabs: tabs.clone(),
            folders: RefCell::new(Vec::new()),
            lists: RefCell::new(None),
            folder_chats: RefCell::new(HashMap::new()),
            unread: RefCell::new(HashMap::new()),
            notices: RefCell::new(HashMap::new()),
            chat: RefCell::new(None),
            refresh_pending: Cell::new(false),
            rebuilding: Cell::new(false),
            log: RefCell::new(None),
            call,
            call_early: RefCell::new(None),
            lock,
            offered: RefCell::new(None),
            scanner: RefCell::new(None),
            power: RefCell::new(None),
        });
        this.actions();
        crate::lock::install(&this);
        this.watch(events);
        this.watch_window();
        this.watch_network();

        let weak = Rc::downgrade(&this);
        this.list.connect_row_selected(move |_, row| {
            let (Some(this), Some(row)) = (weak.upgrade(), row) else {
                return;
            };
            if this.rebuilding.get() {
                return;
            }
            let i = usize::try_from(row.index()).unwrap_or(0);
            let i = this.rows.borrow().get(i).copied().unwrap_or(usize::MAX);
            let conv = this.convs.borrow().get(i).cloned();
            if let Some(c) = conv {
                this.open_chat(c);
            }
        });
        let weak = Rc::downgrade(&this);
        this.results.connect_row_activated(move |_, row| {
            let Some(this) = weak.upgrade() else { return };
            let i = usize::try_from(row.index()).unwrap_or(0);
            let pick = this.picks.borrow().get(i).cloned().flatten();
            if let Some(p) = pick {
                this.open_pick(p);
            }
        });
        let weak = Rc::downgrade(&this);
        this.search_entry.connect_search_changed(move |_| {
            if let Some(this) = weak.upgrade() {
                this.search();
            }
        });
        let weak = Rc::downgrade(&this);
        this.search_bar
            .connect_search_mode_enabled_notify(move |bar| {
                let Some(this) = weak.upgrade() else { return };
                if !bar.is_search_mode() {
                    this.search_entry.set_text("");
                    this.search();
                }
            });
        this.refresh();
        this
    }

    pub fn toast(&self, text: &str) {
        let t = adw::Toast::new(text);
        t.set_timeout(4);
        self.toasts.add_toast(t);
    }

    // ----- The conversation list -----

    /// Reloads the list soon (events often come in bursts).
    pub fn refresh_soon(self: &Rc<Self>) {
        if self.refresh_pending.replace(true) {
            return;
        }
        let weak = Rc::downgrade(self);
        glib::timeout_add_local_once(std::time::Duration::from_millis(150), move || {
            if let Some(this) = weak.upgrade() {
                this.refresh_pending.set(false);
                this.refresh();
            }
        });
    }

    pub fn refresh(self: &Rc<Self>) {
        let core = self.core.clone();
        let weak = Rc::downgrade(self);
        bg(
            move || (core.conversations(), core.folders()),
            move |(convs, (folders, chats))| {
                if let Some(this) = weak.upgrade() {
                    if let Tab::Folder(id) = this.tab.get()
                        && !folders.iter().any(|f| f.id == id)
                    {
                        this.tab.set(Tab::All);
                    }
                    *this.folders.borrow_mut() = folders;
                    *this.folder_chats.borrow_mut() = chats;
                    this.show_conversations(convs);
                }
            },
        );
    }

    fn show_conversations(self: &Rc<Self>, convs: Vec<Conversation>) {
        self.rebuilding.set(true);
        let open = self.chat.borrow().as_ref().map(|c| c.chat());
        while let Some(row) = self.list.row_at_index(0) {
            self.list.remove(&row);
        }
        let unread = self.unread.borrow();
        let tab = self.tab.get();
        if tab == Tab::Archived && !convs.iter().any(|c| c.archived) {
            self.tab.set(Tab::All);
        }
        let tab = self.tab.get();
        let rows: Vec<usize> = (0..convs.len())
            .filter(|i| self.shows(tab, &convs[*i]))
            .collect();
        for i in &rows {
            let c = &convs[*i];
            let n = unread.get(&c.chat).copied().unwrap_or(0).max(c.unread);
            let row = self.row(c, n);
            if !c.key.is_empty() && !c.archived {
                self.draggable(&row, c);
            }
            self.list.append(&row);
        }
        drop(unread);
        self.draw_tabs(&convs);
        if let Some(open) = &open
            && let Some(i) = convs.iter().position(|c| c.chat == *open)
            && let Some(chat) = self.chat.borrow().as_ref()
        {
            chat.update(convs[i].clone());
        }
        if let Some(open) = &open
            && let Some(r) = rows.iter().position(|i| convs[*i].chat == *open)
        {
            self.list.select_row(
                self.list
                    .row_at_index(i32::try_from(r).unwrap_or(0))
                    .as_ref(),
            );
        }
        *self.convs.borrow_mut() = convs;
        *self.rows.borrow_mut() = rows;
        if !self.searching() {
            self.show_list();
        }
        self.rebuilding.set(false);
    }

    /// Opens the Lists window (at list `id`, from a chat).
    pub fn open_lists(self: &Rc<Self>, id: Option<String>) {
        let w = self
            .lists
            .borrow_mut()
            .get_or_insert_with(|| crate::lists::ListsWindow::new(self))
            .clone();
        if let Some(id) = id {
            w.reload();
            w.show(&id);
        }
        w.present();
    }

    /// Lets a chat be dragged onto another: among the pinned chats it's
    /// pinned there; below them it's unpinned (the rest follow recent
    /// activity).
    fn draggable(self: &Rc<Self>, row: &gtk::ListBoxRow, c: &Conversation) {
        let source = gtk::DragSource::new();
        source.set_actions(gtk::gdk::DragAction::MOVE);
        let key = c.key.clone();
        source.connect_prepare(move |_, _, _| {
            Some(gtk::gdk::ContentProvider::for_value(&key.to_value()))
        });
        row.add_controller(source);
        let target = gtk::DropTarget::new(glib::Type::STRING, gtk::gdk::DragAction::MOVE);
        let (weak, here, r) = (Rc::downgrade(self), c.key.clone(), row.clone());
        target.connect_drop(move |_, value, _, y| {
            let Some(this) = weak.upgrade() else { return false };
            let Ok(moved) = value.get::<String>() else { return false };
            if moved == here {
                return false;
            }
            // The chats shown, in order, that can be pinned.
            let shown: Vec<Conversation> = {
                let convs = this.convs.borrow();
                this.rows
                    .borrow()
                    .iter()
                    .map(|i| convs[*i].clone())
                    .filter(|c| !c.key.is_empty() && !c.archived)
                    .collect()
            };
            let Some(was) = shown.iter().find(|c| c.key == moved).cloned() else {
                return false;
            };
            let others: Vec<&Conversation> = shown.iter().filter(|c| c.key != moved).collect();
            let Some(at) = others.iter().position(|c| c.key == here) else {
                return false;
            };
            let to = at + usize::from(y > f64::from(r.height()) / 2.0);
            let pinned_here = others.iter().filter(|c| c.pinned.is_some()).count();
            // Every pinned chat, the hidden ones too, in order.
            let mut pinned: Vec<(usize, String)> = this
                .convs
                .borrow()
                .iter()
                .filter(|c| c.key != moved && !c.key.is_empty())
                .filter_map(|c| c.pinned.map(|p| (p, c.key.clone())))
                .collect();
            pinned.sort();
            let mut order: Vec<String> = pinned.into_iter().map(|(_, k)| k).collect();
            order.dedup();
            if to <= pinned_here {
                // Next to the pinned chat it now follows, or before the first.
                let at = match to.checked_sub(1).and_then(|i| others.get(i)) {
                    Some(before) => order.iter().position(|k| *k == before.key).map_or(order.len(), |i| i + 1),
                    None => others
                        .iter()
                        .find(|c| c.pinned.is_some())
                        .and_then(|f| order.iter().position(|k| *k == f.key))
                        .unwrap_or(0),
                };
                order.insert(at.min(order.len()), moved);
            } else if was.pinned.is_none() {
                this.toast("Drop it among the pinned chats to pin it there; the others follow recent activity.");
                return false;
            }
            this.run(None, "reorder the chats", move |n| n.set_pinned_chats(order), None);
            true
        });
        row.add_controller(target);
    }

    /// Whether `tab` shows `c`: archived chats only in the archive.
    fn shows(&self, tab: Tab, c: &Conversation) -> bool {
        match tab {
            Tab::Archived => c.archived,
            _ if c.archived => false,
            Tab::Folder(id) => self
                .folder_chats
                .borrow()
                .get(&id)
                .is_some_and(|s| !c.key.is_empty() && s.contains(&c.key)),
            t => t.has(c),
        }
    }

    /// The tabs: All, Chats, Groups, the folders, the archive when it has
    /// chats, and "+" for a new folder; each says how many of its chats are
    /// unread or wait for an answer.
    fn draw_tabs(self: &Rc<Self>, convs: &[Conversation]) {
        while let Some(c) = self.tabs.first_child() {
            self.tabs.remove(&c);
        }
        let mut tabs: Vec<(Tab, String)> = [Tab::All, Tab::Chats, Tab::Groups]
            .iter()
            .map(|t| (*t, t.label().to_owned()))
            .collect();
        for f in self.folders.borrow().iter() {
            let label = [f.emoji.as_str(), f.name.as_str()]
                .iter()
                .filter(|s| !s.is_empty())
                .copied()
                .collect::<Vec<_>>()
                .join(" ");
            tabs.push((Tab::Folder(f.id), label));
        }
        if convs.iter().any(|c| c.archived) {
            tabs.push((Tab::Archived, "Archived".into()));
        }
        let mut first: Option<gtk::ToggleButton> = None;
        for (t, name) in tabs {
            let waiting = convs
                .iter()
                .filter(|c| {
                    t != Tab::All
                        && self.shows(t, c)
                        && (c.unread > 0 || c.invite.is_some() || c.is_request())
                })
                .count();
            let label = if waiting > 0 {
                format!("{name} · {waiting}")
            } else {
                name.clone()
            };
            let b = gtk::ToggleButton::with_label(&label);
            if let Some(f) = &first {
                b.set_group(Some(f));
            } else {
                first = Some(b.clone());
            }
            b.set_active(t == self.tab.get());
            let weak = Rc::downgrade(self);
            b.connect_toggled(move |b| {
                let Some(this) = weak.upgrade() else { return };
                if !b.is_active() || this.tab.get() == t {
                    return;
                }
                this.tab.set(t);
                let core = this.core.clone();
                let key = t.key();
                ui::bg_quiet(move || core.settings().set_text(settings::LIST_TAB, &key));
                let convs = this.convs.borrow().clone();
                this.show_conversations(convs);
            });
            if let Tab::Folder(id) = t {
                // Right-click a folder: change, move or delete it.
                let click = gtk::GestureClick::new();
                click.set_button(gtk::gdk::BUTTON_SECONDARY);
                let weak = Rc::downgrade(self);
                let anchor = b.clone();
                click.connect_pressed(move |_, _, _, _| {
                    if let Some(this) = weak.upgrade() {
                        this.folder_menu(&anchor, id);
                    }
                });
                b.add_controller(click);
                b.set_tooltip_text(Some("Right-click to edit, move or delete"));
            }
            self.tabs.append(&b);
        }
        let add = gtk::Button::from_icon_name("list-add-symbolic");
        add.set_tooltip_text(Some("New folder"));
        let weak = Rc::downgrade(self);
        add.connect_clicked(move |_| {
            if let Some(this) = weak.upgrade() {
                this.edit_folder(None);
            }
        });
        self.tabs.append(&add);
    }

    /// Every chat a folder can hold: key and title.
    fn chat_choices(&self) -> Vec<(String, String)> {
        self.convs
            .borrow()
            .iter()
            .filter(|c| !c.key.is_empty())
            .map(|c| (c.key.clone(), c.title.clone()))
            .collect()
    }

    /// Makes a folder (`f` None) or changes one, on all our devices.
    fn edit_folder(self: &Rc<Self>, f: Option<threnody_ffi::FolderInfo>) {
        let weak = Rc::downgrade(self);
        crate::folders::edit(&self.window, f, self.chat_choices(), move |folder| {
            let Some(this) = weak.upgrade() else { return };
            if folder.name.is_empty() {
                this.toast("A folder needs a name.");
                return;
            }
            let core = this.core.clone();
            let weak = Rc::downgrade(&this);
            bg(
                move || core.main.save_folder(folder),
                move |r| {
                    let Some(this) = weak.upgrade() else { return };
                    match r {
                        Ok(id) => {
                            this.tab.set(Tab::Folder(id));
                            this.refresh();
                        }
                        Err(e) => this.toast(&format!("Couldn't save the folder: {e}")),
                    }
                },
            );
        });
    }

    fn folder_menu(self: &Rc<Self>, anchor: &gtk::ToggleButton, id: u64) {
        let folders = self.folders.borrow().clone();
        let Some(at) = folders.iter().position(|f| f.id == id) else {
            return;
        };
        let pop = gtk::Popover::new();
        pop.set_parent(anchor);
        pop.connect_closed(|p| {
            let p = p.clone();
            glib::idle_add_local_once(move || p.unparent());
        });
        let b = gtk::Box::new(gtk::Orientation::Vertical, 2);
        let item = |label: &str, f: AppAction| {
            let btn = gtk::Button::with_label(label);
            btn.add_css_class("flat");
            let (weak, p) = (Rc::downgrade(self), pop.clone());
            btn.connect_clicked(move |_| {
                p.popdown();
                if let Some(this) = weak.upgrade() {
                    f(&this);
                }
            });
            b.append(&btn);
        };
        let f = folders[at].clone();
        item("Edit…", Box::new(move |t| t.edit_folder(Some(f.clone()))));
        let ids: Vec<u64> = folders.iter().map(|f| f.id).collect();
        for (label, to) in [
            ("Move left", at.checked_sub(1)),
            ("Move right", Some(at + 1)),
        ] {
            let Some(to) = to.filter(|t| *t < ids.len()) else {
                continue;
            };
            let mut order = ids.clone();
            let moved = order.remove(at);
            order.insert(to, moved);
            item(
                label,
                Box::new(move |t| {
                    let order = order.clone();
                    t.run(
                        None,
                        "move the folder",
                        move |n| {
                            n.order_folders(order);
                            Ok(())
                        },
                        None,
                    );
                }),
            );
        }
        let name = folders[at].name.clone();
        item(
            "Delete…",
            Box::new(move |t| {
                let weak = Rc::downgrade(t);
                ui::confirm(
                    &t.window,
                    &format!("Delete {name}?"),
                    "The folder goes on all your devices. Its chats stay.",
                    "Delete",
                    true,
                    move || {
                        if let Some(t) = weak.upgrade() {
                            t.run(
                                None,
                                "delete the folder",
                                move |n| {
                                    n.delete_folder(id);
                                    Ok(())
                                },
                                None,
                            );
                        }
                    },
                );
            }),
        );
        pop.set_child(Some(&b));
        pop.popup();
    }

    /// Pins a chat to the top of every list, or unpins it.
    fn toggle_pin(self: &Rc<Self>, c: &Conversation) {
        let (key, pin) = (c.key.clone(), c.pinned.is_none());
        self.run(
            None,
            "pin the chat",
            move |n| n.set_chat_pinned(key, pin),
            None,
        );
    }

    /// Archives a chat (a new message brings it back), or unarchives it.
    fn toggle_archive(self: &Rc<Self>, c: &Conversation) {
        let (key, archive) = (c.key.clone(), !c.archived);
        let ok = archive.then(|| "Archived. A new message brings it back.".to_owned());
        self.run(
            None,
            "archive the chat",
            move |n| n.set_chat_archived(key, archive),
            ok,
        );
    }

    /// Puts a chat in folders, or takes it out.
    fn file_in_folders(self: &Rc<Self>, c: &Conversation) {
        let folders = self.folders.borrow().clone();
        if folders.is_empty() {
            return self.edit_folder(None);
        }
        let d = ui::alert(
            &format!("Folders for {}", c.title),
            "",
            &[("cancel", "Cancel"), ("ok", "Done")],
        );
        d.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
        let list = gtk::Box::new(gtk::Orientation::Vertical, 2);
        let checks: Vec<(u64, bool, gtk::CheckButton)> = folders
            .iter()
            .map(|f| {
                let on = f.chats.contains(&c.key);
                let b = gtk::CheckButton::with_label(&format!("{} {}", f.emoji, f.name));
                b.set_active(on);
                list.append(&b);
                (f.id, on, b)
            })
            .collect();
        d.set_extra_child(Some(&list));
        let (weak, key) = (Rc::downgrade(self), c.key.clone());
        d.connect_response(None, move |_, r| {
            let Some(this) = weak.upgrade() else { return };
            if r != "ok" {
                return;
            }
            let changes: Vec<(u64, bool)> = checks
                .iter()
                .filter(|(_, was, b)| b.is_active() != *was)
                .map(|(id, _, b)| (*id, b.is_active()))
                .collect();
            let key = key.clone();
            this.run(
                None,
                "file the chat",
                move |n| {
                    for (id, inside) in changes {
                        n.set_in_folder(id, key.clone(), inside)?;
                    }
                    Ok(())
                },
                None,
            );
        });
        d.present(Some(&self.window));
    }

    fn show_list(&self) {
        self.list_stack
            .set_visible_child_name(if self.rows.borrow().is_empty() {
                "empty"
            } else {
                "list"
            });
    }

    /// A conversation's name in the list, with the anonymous identity it
    /// belongs to.
    fn list_title(&self, c: &Conversation) -> String {
        match &c.chat.persona {
            Some(p) => format!(
                "🎭 {} · {}",
                c.title,
                self.core.persona_label(p).unwrap_or_default()
            ),
            None => c.title.clone(),
        }
    }

    fn row(&self, c: &Conversation, unread: u32) -> gtk::ListBoxRow {
        let title = self.list_title(c);
        let subtitle = if let Some(i) = &c.invite {
            format!("Group invitation from {}", core::short(&i.from))
        } else if c.is_request() {
            "Message request · click to review".into()
        } else if !c.draft.is_empty() {
            format!("Draft: {}", c.draft)
        } else if let Some(e) = &c.last {
            let who = if e.notice.is_some() {
                // A notice says who in its own words.
                String::new()
            } else if e.outgoing {
                "You: ".into()
            } else if c.group.is_some() {
                let node = self.core.node(c.chat.persona.as_deref()).ok();
                node.map(|n| format!("{}: ", Core::name_of(&n, &e.device)))
                    .unwrap_or_default()
            } else {
                String::new()
            };
            format!("{who}{}", core::preview(e))
        } else if let Some(g) = &c.group {
            if g.members.len() == 1 {
                "1 member".into()
            } else {
                format!("{} members", g.members.len())
            }
        } else if c.approved && c.verified {
            "Approved · verified".into()
        } else if c.approved {
            "Approved".into()
        } else {
            "Not approved yet".into()
        };

        let b = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        b.set_margin_top(6);
        b.set_margin_bottom(6);
        let avatar = adw::Avatar::new(36, Some(&c.title), true);
        if c.group.is_some() || c.invite.is_some() {
            avatar.set_icon_name(Some("system-users-symbolic"));
            avatar.set_show_initials(false);
            crate::themes::show_picture(&avatar, c.picture.as_ref());
        }
        let avatar_overlay = gtk::Overlay::new();
        avatar_overlay.set_child(Some(&avatar));
        if c.connected {
            let dot = gtk::Box::new(gtk::Orientation::Horizontal, 0);
            dot.add_css_class("online-dot");
            dot.set_halign(gtk::Align::End);
            dot.set_valign(gtk::Align::End);
            dot.set_tooltip_text(Some("Connected"));
            avatar_overlay.add_overlay(&dot);
        }
        avatar_overlay.set_valign(gtk::Align::Center);
        b.append(&avatar_overlay);

        let text = gtk::Box::new(gtk::Orientation::Vertical, 2);
        text.set_hexpand(true);
        let top = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let t = gtk::Label::builder()
            .label(&title)
            .xalign(0.0)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .hexpand(true)
            .build();
        t.add_css_class(if unread > 0 { "heading" } else { "body" });
        top.append(&t);
        if c.pinned.is_some() {
            let pin = gtk::Image::from_icon_name("view-pin-symbolic");
            pin.add_css_class("dim-label");
            pin.set_tooltip_text(Some("Pinned"));
            top.append(&pin);
        }
        if let Some(e) = &c.last {
            let time = gtk::Label::new(Some(&ui::list_time(e.at_ms)));
            time.add_css_class("dim-label");
            time.add_css_class("caption");
            top.append(&time);
        }
        text.append(&top);
        let bottom = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let s = gtk::Label::builder()
            .label(&subtitle)
            .xalign(0.0)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .hexpand(true)
            .single_line_mode(true)
            .build();
        s.add_css_class("caption");
        if c.is_request() || c.invite.is_some() {
            s.add_css_class("accent");
        } else {
            s.add_css_class("dim-label");
        }
        bottom.append(&s);
        if unread > 0 {
            let badge = gtk::Label::new(Some(&unread.to_string()));
            badge.add_css_class("unread-badge");
            bottom.append(&badge);
        }
        text.append(&bottom);
        b.append(&text);

        let row = gtk::ListBoxRow::new();
        row.set_child(Some(&b));

        // Right-click: pin, archive, folders, clear or delete.
        let menu = gio::Menu::new();
        let target = chat_variant(&c.chat);
        if !c.key.is_empty() {
            for (label, action) in [
                (
                    if c.pinned.is_some() {
                        "Unpin"
                    } else {
                        "Pin to top"
                    },
                    "win.pin-chat",
                ),
                (
                    if c.archived { "Unarchive" } else { "Archive" },
                    "win.archive-chat",
                ),
                ("Folders…", "win.chat-folders"),
            ] {
                let i = gio::MenuItem::new(Some(label), None);
                i.set_action_and_target_value(Some(action), Some(&target.to_variant()));
                menu.append_item(&i);
            }
        }
        menu.append_item(&{
            let i = gio::MenuItem::new(Some("Clear chat…"), None);
            i.set_action_and_target_value(Some("win.clear-chat"), Some(&target.to_variant()));
            i
        });
        if c.group.is_none() && c.invite.is_none() {
            menu.append_item(&{
                let i = gio::MenuItem::new(Some("Delete contact…"), None);
                i.set_action_and_target_value(
                    Some("win.delete-contact"),
                    Some(&target.to_variant()),
                );
                i
            });
        }
        let click = gtk::GestureClick::new();
        click.set_button(gtk::gdk::BUTTON_SECONDARY);
        let r = row.clone();
        click.connect_pressed(move |_, _, x, y| {
            // Made on demand and dropped on close: the row may be rebuilt.
            let pop = gtk::PopoverMenu::from_model(Some(&menu));
            pop.set_parent(&r);
            pop.set_has_arrow(false);
            #[allow(clippy::cast_possible_truncation)]
            pop.set_pointing_to(Some(&gtk::gdk::Rectangle::new(x as i32, y as i32, 1, 1)));
            pop.connect_closed(|p| {
                let p = p.clone();
                glib::idle_add_local_once(move || p.unparent());
            });
            pop.popup();
        });
        row.add_controller(click);
        row
    }

    // ----- Searching every conversation -----

    fn searching(&self) -> bool {
        self.search_bar.is_search_mode() && !self.search_entry.text().trim().is_empty()
    }

    /// Opens the search of every conversation (Ctrl+Shift+F, Ctrl+K).
    fn open_search_all(self: &Rc<Self>) {
        self.split.set_show_content(false);
        self.search_bar.set_search_mode(true);
        self.search_entry.grab_focus();
        self.search_entry.select_region(0, -1);
    }

    /// Ctrl+F: searches the open chat, else every conversation.
    fn find(self: &Rc<Self>) {
        let chat = self.chat.borrow().clone();
        match chat {
            Some(c) if !self.split.is_collapsed() || self.split.shows_content() => {
                c.open_search();
            }
            _ => self.open_search_all(),
        }
    }

    fn search(self: &Rc<Self>) {
        let query = self.search_entry.text().trim().to_owned();
        let generation = self.search_gen.get().wrapping_add(1);
        self.search_gen.set(generation);
        if !self.searching() {
            self.show_list();
            return;
        }
        let core = self.core.clone();
        let weak = Rc::downgrade(self);
        let q = query.clone();
        bg(
            move || core.search(&q, SEARCH_ALL),
            move |found| {
                let Some(this) = weak.upgrade() else { return };
                if this.search_gen.get() == generation {
                    this.show_results(&query, found);
                }
            },
        );
    }

    /// Conversations whose names match, then the messages that do.
    fn show_results(self: &Rc<Self>, query: &str, found: Vec<core::Found>) {
        while let Some(row) = self.results.row_at_index(0) {
            self.results.remove(&row);
        }
        let terms = ui::search_terms(query);
        let mut picks = Vec::new();
        let chats: Vec<Conversation> = self
            .convs
            .borrow()
            .iter()
            .filter(|c| {
                let title = c.title.to_lowercase();
                !terms.is_empty() && terms.iter().all(|t| title.contains(t.as_str()))
            })
            .cloned()
            .collect();
        if !chats.is_empty() {
            self.results.append(&heading_row("Conversations"));
            picks.push(None);
            let unread = self.unread.borrow();
            for c in chats {
                let n = unread.get(&c.chat).copied().unwrap_or(0);
                self.results.append(&self.row(&c, n));
                picks.push(Some(Pick::Chat(c.chat)));
            }
        }
        // Only messages of conversations in the list (not blocked ones).
        let messages: Vec<(Conversation, core::Found)> = found
            .into_iter()
            .filter_map(|f| {
                let at = f.hit.group.as_deref().or(f.hit.peer.as_deref())?;
                Some((self.conversation_of(f.persona.as_deref(), at)?, f))
            })
            .collect();
        if !messages.is_empty() {
            self.results.append(&heading_row("Messages"));
            picks.push(None);
            for (c, f) in messages {
                self.results.append(&self.found_row(&c, &f, &terms));
                let e = f.hit.entry;
                picks.push(Some(Pick::Message {
                    chat: c.chat,
                    key: (e.at_ms, e.device),
                }));
            }
        }
        self.list_stack.set_visible_child_name(if picks.is_empty() {
            "no-results"
        } else {
            "search"
        });
        *self.picks.borrow_mut() = picks;
    }

    /// A found message: where, who, when, and the words around the match.
    fn found_row(&self, c: &Conversation, f: &core::Found, terms: &[String]) -> gtk::ListBoxRow {
        let e = &f.hit.entry;
        let b = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        b.set_margin_top(6);
        b.set_margin_bottom(6);
        let avatar = adw::Avatar::new(36, Some(&c.title), true);
        if c.group.is_some() {
            avatar.set_icon_name(Some("system-users-symbolic"));
            avatar.set_show_initials(false);
        }
        avatar.set_valign(gtk::Align::Center);
        b.append(&avatar);

        let text = gtk::Box::new(gtk::Orientation::Vertical, 2);
        text.set_hexpand(true);
        let top = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let t = gtk::Label::builder()
            .label(self.list_title(c))
            .xalign(0.0)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .hexpand(true)
            .build();
        top.append(&t);
        let time = gtk::Label::new(Some(&ui::list_time(e.at_ms)));
        time.add_css_class("dim-label");
        time.add_css_class("caption");
        top.append(&time);
        text.append(&top);
        let snippet = match &e.file {
            // As the list shows them: not even the name.
            Some(file) if file.sensitive => None,
            Some(file) if file.clip.is_some() => None,
            Some(file) => ui::snippet_markup(&e.text, terms, 100).or_else(|| {
                let icon = if core::is_image(&file.name) {
                    "📷"
                } else {
                    "📎"
                };
                ui::snippet_markup(&file.name, terms, 100).map(|s| format!("{icon} {s}"))
            }),
            None => ui::snippet_markup(&e.text, terms, 100),
        }
        .unwrap_or_else(|| glib::markup_escape_text(&core::preview(e)).to_string());
        let s = gtk::Label::builder()
            .xalign(0.0)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .hexpand(true)
            .single_line_mode(true)
            .build();
        s.set_markup(&format!(
            "<span alpha=\"70%\">{}:</span> {snippet}",
            glib::markup_escape_text(&f.sender)
        ));
        s.add_css_class("caption");
        s.add_css_class("search-snippet");
        text.append(&s);
        b.append(&text);

        let row = gtk::ListBoxRow::new();
        row.set_child(Some(&b));
        row.set_tooltip_text(Some(&ui::time_label(e.at_ms)));
        row
    }

    /// Opens a search result; a message is scrolled to and highlighted,
    /// with the search carried over to the chat.
    fn open_pick(self: &Rc<Self>, pick: Pick) {
        let (chat, key) = match pick {
            Pick::Chat(chat) => (chat, None),
            Pick::Message { chat, key } => (chat, Some(key)),
        };
        let Some(c) = self.conversation(&chat) else {
            return;
        };
        self.open_chat(c);
        let view = self.chat.borrow().clone();
        if let (Some(view), Some(key)) = (view, key) {
            view.find(self.search_entry.text().trim(), key);
        }
    }

    fn conversation(&self, chat: &ChatRef) -> Option<Conversation> {
        self.convs
            .borrow()
            .iter()
            .find(|c| c.chat == *chat)
            .cloned()
    }

    /// The conversation a device (or group) of `persona` belongs to.
    fn conversation_of(&self, persona: Option<&str>, peer_or_group: &str) -> Option<Conversation> {
        self.convs
            .borrow()
            .iter()
            .find(|c| {
                c.chat.persona.as_deref() == persona
                    && (c.devices.iter().any(|d| d == peer_or_group)
                        || matches!(&c.chat.target, Target::Group(g) | Target::Contact(g) if g == peer_or_group))
            })
            .cloned()
    }

    pub fn open_chat(self: &Rc<Self>, conv: Conversation) {
        let same = self
            .chat
            .borrow()
            .as_ref()
            .is_some_and(|c| c.chat() == conv.chat);
        if !same {
            let view = ChatView::new(self, conv.clone());
            self.content.set_child(Some(view.widget()));
            self.content.set_title(&conv.title);
            *self.chat.borrow_mut() = Some(view);
        }
        if self.unread.borrow_mut().remove(&conv.chat).is_some() {
            self.refresh_soon();
        }
        self.app
            .withdraw_notification(&self.notification_id(&conv.chat));
        if let Some(i) = self.convs.borrow().iter().position(|c| c.chat == conv.chat) {
            self.rebuilding.set(true);
            self.list.select_row(
                self.list
                    .row_at_index(i32::try_from(i).unwrap_or(0))
                    .as_ref(),
            );
            self.rebuilding.set(false);
        }
        self.split.set_show_content(true);
        self.update_watching();
    }

    /// Opens the chat with the contact (any device) or group, once the
    /// list knows it.
    pub fn open_when_listed(self: &Rc<Self>, persona: Option<String>, peer: String) {
        let weak = Rc::downgrade(self);
        let core = self.core.clone();
        bg(
            move || core.conversations(),
            move |convs| {
                let Some(this) = weak.upgrade() else { return };
                this.show_conversations(convs);
                if let Some(c) = this.conversation_of(persona.as_deref(), &peer) {
                    this.open_chat(c);
                }
            },
        );
    }

    /// The chat was closed (contact deleted, group left).
    pub fn close_chat(self: &Rc<Self>) {
        *self.chat.borrow_mut() = None;
        self.content.set_child(Some(&placeholder()));
        self.content.set_title("Threnody");
        self.split.set_show_content(false);
        self.update_watching();
        self.refresh();
    }

    /// Which chat is on screen, for notifications and reading: none
    /// while the lock page covers the window.
    pub(crate) fn update_watching(&self) {
        let open = self.chat.borrow().as_ref().map(|c| c.chat());
        let shown = self.window.is_active()
            && !self.lock.is_locked()
            && self.window.is_visible()
            && (!self.split.is_collapsed() || self.split.shows_content());
        *self
            .core
            .watching
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = open.filter(|_| shown);
    }

    /// The open chat is in front of the user: its notification goes and
    /// what it shows is read. Nothing while the lock page covers it.
    pub(crate) fn chat_shown(&self) {
        if self.lock.is_locked() || !self.window.is_active() {
            return;
        }
        if let Some(c) = self.chat.borrow().as_ref() {
            self.app
                .withdraw_notification(&self.notification_id(&c.chat()));
            c.shown();
        }
    }

    // ----- Events -----

    fn watch(self: &Rc<Self>, events: async_channel::Receiver<UiEvent>) {
        let weak = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            while let Ok(e) = events.recv().await {
                let Some(this) = weak.upgrade() else { return };
                this.handle(e);
            }
        });
    }

    fn handle(self: &Rc<Self>, e: UiEvent) {
        let (persona, event) = match e {
            UiEvent::Log(line) => {
                if let Some(buf) = self.log.borrow().as_ref() {
                    buf.insert(&mut buf.end_iter(), &format!("{line}\n"));
                }
                return;
            }
            UiEvent::PersonasChanged => return self.refresh_soon(),
            UiEvent::Node { persona, event } => (persona, event),
        };
        if let NodeEvent::CallRinging { call, .. }
        | NodeEvent::CallStarted { call, .. }
        | NodeEvent::CallEnded { call, .. } = &event
            && !self.call.is(*call)
            && let Some(early) = self.call_early.borrow_mut().as_mut()
        {
            early.push(UiEvent::Node { persona, event });
            return;
        }
        // Which conversation it concerns, and whether it's news.
        let (about, news): (Option<String>, Option<(String, String)>) = match &event {
            NodeEvent::Message { peer, text, .. } => (
                Some(peer.clone()),
                Some((self.title_of(persona.as_deref(), peer), text.clone())),
            ),
            NodeEvent::File {
                peer,
                name,
                sensitive,
                caption,
                clip,
                ..
            }
            | NodeEvent::FileOffered {
                peer,
                name,
                sensitive,
                caption,
                clip,
                ..
            } => (
                Some(peer.clone()),
                Some((
                    self.title_of(persona.as_deref(), peer),
                    core::file_label(name, *sensitive, caption, *clip),
                )),
            ),
            // A download's progress: its row, not a reload.
            NodeEvent::TransferChanged { peer, id, state } => {
                if let Some(chat) = self.chat.borrow().as_ref() {
                    let conv = self.conversation_of(persona.as_deref(), peer);
                    if conv.as_ref().is_some_and(|c| c.chat == chat.chat()) {
                        chat.offer_changed(*id, *state);
                    }
                }
                (None, None)
            }
            NodeEvent::GroupMessage {
                group,
                from,
                text,
                ours,
                ..
            } => (
                Some(group.clone()),
                (!ours).then(|| {
                    (
                        self.group_title(persona.as_deref(), group),
                        format!("{}: {text}", self.name(persona.as_deref(), from)),
                    )
                }),
            ),
            NodeEvent::GroupFile {
                group,
                from,
                name,
                ours,
                sensitive,
                caption,
                clip,
                ..
            } => (
                Some(group.clone()),
                (!ours).then(|| {
                    (
                        self.group_title(persona.as_deref(), group),
                        format!(
                            "{}: {}",
                            self.name(persona.as_deref(), from),
                            core::file_label(name, *sensitive, caption, *clip)
                        ),
                    )
                }),
            ),
            NodeEvent::GroupInvited {
                group, name, from, ..
            } => {
                let known = self.core.node(persona.as_deref()).is_ok_and(|n| {
                    n.contacts()
                        .iter()
                        .any(|c| c.fingerprint == *from && c.accepted)
                });
                (
                    Some(group.clone()),
                    Some(if known {
                        (
                            name.clone(),
                            format!(
                                "{} invites you to join",
                                self.name(persona.as_deref(), from)
                            ),
                        )
                    } else {
                        // Not even the group's name: a stranger's can be a
                        // message in itself.
                        ("Threnody".into(), "New group invitation".into())
                    }),
                )
            }
            // Not even who: a stranger's name can be a message in itself.
            NodeEvent::MessageRequest { peer, .. } => (
                Some(peer.clone()),
                Some(("Threnody".into(), "New message request".into())),
            ),
            NodeEvent::IdentityRevealed { peer, .. } => (
                Some(peer.clone()),
                Some((
                    self.title_of(persona.as_deref(), peer),
                    "Proved who they are. Open the chat to add them.".into(),
                )),
            ),
            NodeEvent::AccountChanged { account, added, .. }
                if !added.is_empty() && *account != self.core.main.account_fingerprint() =>
            {
                let c = added
                    .iter()
                    .find_map(|d| self.conversation_of(persona.as_deref(), d))
                    .or_else(|| self.conversation_of(persona.as_deref(), account));
                match c {
                    Some(c) if c.any_verified => (
                        Some(account.clone()),
                        Some((
                            format!("Safety alert: {}", c.title),
                            format!(
                                "{} added a device you haven't verified. Compare safety numbers.",
                                c.title
                            ),
                        )),
                    ),
                    _ => (Some(account.clone()), None),
                }
            }
            NodeEvent::Connected { peer, .. }
            | NodeEvent::Disconnected { peer, .. }
            | NodeEvent::MessageEdited { peer }
            | NodeEvent::MessagesDeleted { peer, .. }
            | NodeEvent::ApprovalChanged { peer, .. }
            | NodeEvent::ProfileChanged { peer } => (Some(peer.clone()), None),
            NodeEvent::Delivered { peer, group }
            | NodeEvent::Reacted { peer, group }
            | NodeEvent::Pinned { peer, group, .. } => {
                (Some(group.clone().unwrap_or_else(|| peer.clone())), None)
            }
            NodeEvent::Fallback { peer, notice } => {
                self.notices
                    .borrow_mut()
                    .insert((persona.clone(), peer.clone()), notice.clone());
                (Some(peer.clone()), None)
            }
            NodeEvent::Typing { peer, active } => {
                if let Some(chat) = self.chat.borrow().as_ref() {
                    let conv = self.conversation_of(persona.as_deref(), peer);
                    if conv.as_ref().is_some_and(|c| c.chat == chat.chat()) {
                        chat.set_typing(*active);
                    }
                }
                (None, None)
            }
            NodeEvent::Read { peer } => {
                if let Some(chat) = self.chat.borrow().as_ref() {
                    let conv = self.conversation_of(persona.as_deref(), peer);
                    if conv.as_ref().is_some_and(|c| c.chat == chat.chat()) {
                        chat.reload();
                    }
                }
                (Some(peer.clone()), None)
            }
            // "Carol was removed by Bob", "You're now an admin": the group's
            // history notes these (as notices), so reloading the open chat
            // shows them; a toast as well said it twice.
            NodeEvent::GroupMembersChanged { group, .. }
            | NodeEvent::GroupRoleChanged { group, .. } => (Some(group.clone()), None),
            NodeEvent::GroupChangeFailed { group, reason } => {
                let name = self.title_of(persona.as_deref(), group);
                self.toast(&format!("Couldn't apply your change to {name}: {reason}"));
                (Some(group.clone()), None)
            }
            NodeEvent::GroupJoined { group, .. }
            | NodeEvent::GroupOutOfStep { group }
            | NodeEvent::GroupUpgradePending { group, .. }
            | NodeEvent::GroupLeft { group } => (Some(group.clone()), None),
            // Shown in the contact's chat, with Review (no modal: a contact
            // mustn't be able to push dialogs onto the screen).
            NodeEvent::CredentialOffered { offer } => (
                Some(offer.peer.clone()),
                Some((
                    self.title_of(persona.as_deref(), &offer.peer),
                    "Offers you a credential".into(),
                )),
            ),
            NodeEvent::CredentialAsked { ask } => (
                Some(ask.peer.clone()),
                Some((
                    self.title_of(persona.as_deref(), &ask.peer),
                    "Asks you to prove something".into(),
                )),
            ),
            NodeEvent::CredentialReceived { peer, schema } => {
                self.toast(&format!(
                    "Got a credential ({schema}) from {}",
                    self.title_of(persona.as_deref(), peer)
                ));
                (None, None)
            }
            NodeEvent::CredentialPresented {
                peer,
                issuer,
                schema,
                attributes,
                pseudonym,
                ..
            } => {
                let shown: Vec<String> = attributes
                    .iter()
                    .map(|a| format!("{}: {}", a.key, a.value))
                    .collect();
                let body = format!(
                    "{} proved a credential ({schema}) issued by {}.\n\n{}\n\nTheir pseudonym for you: {}",
                    self.title_of(persona.as_deref(), peer),
                    self.name(persona.as_deref(), issuer),
                    if shown.is_empty() {
                        "Nothing else was shown.".to_owned()
                    } else {
                        shown.join("\n")
                    },
                    &pseudonym[..16.min(pseudonym.len())]
                );
                ui::alert("Credential proved", &body, &[("ok", "OK")]).present(Some(&self.window));
                (None, None)
            }
            NodeEvent::CredentialFailed { peer, reason, .. } => {
                self.toast(&format!(
                    "Credential with {}: {reason}",
                    self.title_of(persona.as_deref(), peer)
                ));
                (None, None)
            }
            NodeEvent::CallIncoming { peer, call, video } => {
                let title = self.title_of(persona.as_deref(), peer);
                self.call
                    .incoming(persona.clone(), *call, &title, *video, &self.window);
                if !self.window.is_active() {
                    self.notify_call(&title, *call, Ring::Contact { video: *video });
                }
                (None, None)
            }
            NodeEvent::GroupCallRinging { group, call, from } => {
                let title = self.group_title(persona.as_deref(), group);
                let from = self.title_of(persona.as_deref(), from);
                self.call.group_incoming(
                    persona.clone(),
                    *call,
                    group,
                    &title,
                    &from,
                    &self.window,
                );
                if !self.window.is_active() {
                    self.notify_call(&format!("A group call in {title}"), *call, Ring::Group);
                }
                (None, None)
            }
            NodeEvent::GroupCallMember {
                call,
                device,
                joined,
                ..
            } => {
                let name = self.title_of(persona.as_deref(), device);
                self.call.member(*call, device, &name, *joined);
                (None, None)
            }
            NodeEvent::GroupCallVideo {
                call,
                device,
                video,
                ..
            } => {
                self.call.member_video(*call, device, *video);
                (None, None)
            }
            NodeEvent::GroupCallEnded { call, .. } => {
                self.app.withdraw_notification("call");
                let joined = self.call.joined(*call);
                if let Some(what) = self.call.ended(*call, "ended", joined) {
                    self.toast(&what);
                }
                (None, None)
            }
            NodeEvent::CallRinging { call, .. } => {
                self.call.ringing(*call);
                (None, None)
            }
            NodeEvent::CallStarted {
                call, peer_video, ..
            } => {
                self.call.started(*call, *peer_video);
                (None, None)
            }
            NodeEvent::CallVideo { call, video, .. } => {
                self.call.peer_video(*call, *video);
                (None, None)
            }
            NodeEvent::CallReaction { call, emoji, .. } => {
                self.call.reaction(*call, emoji);
                (None, None)
            }
            NodeEvent::CallMedia { call, state } => {
                self.call.media(*call, state);
                (None, None)
            }
            NodeEvent::CallEnded {
                call,
                reason,
                by_us,
                ..
            } => {
                self.app.withdraw_notification("call");
                if let Some(what) = self.call.ended(*call, reason, *by_us) {
                    self.toast(&what);
                }
                (None, None)
            }
            NodeEvent::ThisDeviceRemoved => {
                self.toast("This device was removed from your account.");
                (None, None)
            }
            NodeEvent::AccountFork {
                device,
                account,
                own,
            } => {
                self.account_fork(persona.as_deref(), device, account, *own);
                (None, None)
            }
            // Linked here, or (seen as a new device of our own account)
            // through another of our devices.
            NodeEvent::DeviceLinked { .. } => {
                self.toast("A new device joined your account. If you didn't link it, remove it in Devices.");
                (None, None)
            }
            NodeEvent::AccountChanged { account, added, .. }
                if !added.is_empty() && *account == self.core.main.account_fingerprint() =>
            {
                self.toast("A new device joined your account. If you didn't link it, remove it in Devices.");
                (None, None)
            }
            NodeEvent::ListChanged { .. } => {
                let open = self.lists.borrow().clone();
                if let Some(w) = open {
                    w.reload();
                }
                (None, None)
            }
            // Reload the chat's scheduled bar.
            NodeEvent::ScheduledChanged { peer, group } => (group.clone().or(peer.clone()), None),
            // Told apart from the chat's messages, and never with the text.
            NodeEvent::ScheduledFailed {
                peer,
                group,
                reason,
                ..
            } => {
                let about = group.clone().or(peer.clone());
                if let Some(a) = &about {
                    self.notify_scheduled_failed(persona.as_deref(), a, group.is_some(), *reason);
                }
                (about, None)
            }
            _ => (None, None),
        };

        let conv = about
            .as_deref()
            .and_then(|a| self.conversation_of(persona.as_deref(), a));
        // Reload the open chat if it's about it; history from our other
        // devices may be about any chat.
        if let Some(chat) = self.chat.borrow().as_ref()
            && matches!(event, NodeEvent::HistorySynced { .. })
        {
            chat.reload();
        } else if let Some(chat) = self.chat.borrow().as_ref() {
            let open = chat.chat();
            let matches = conv.as_ref().is_some_and(|c| c.chat == open)
                || about.as_deref().is_some_and(|a| match &open.target {
                    Target::Group(g) => g == a && open.persona == persona,
                    Target::Contact(_) | Target::Note => false,
                });
            if matches {
                chat.reload();
            }
        }
        if let Some((title, body)) = news {
            let watching = self
                .core
                .watching
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let chat = conv.as_ref().map(|c| c.chat.clone()).or_else(|| {
                about.as_ref().map(|a| ChatRef {
                    persona: persona.clone(),
                    target: if matches!(
                        event,
                        NodeEvent::GroupMessage { .. }
                            | NodeEvent::GroupFile { .. }
                            | NodeEvent::GroupInvited { .. }
                    ) {
                        Target::Group(a.clone())
                    } else {
                        Target::Contact(a.clone())
                    },
                })
            });
            if let Some(chat) = chat
                && watching.as_ref() != Some(&chat)
            {
                *self.unread.borrow_mut().entry(chat.clone()).or_default() += 1;
                // The chat's notification setting may say to stay quiet.
                let quiet = matches!(
                    event,
                    NodeEvent::Message { quiet: true, .. }
                        | NodeEvent::File { quiet: true, .. }
                        | NodeEvent::FileOffered { quiet: true, .. }
                        | NodeEvent::GroupMessage { quiet: true, .. }
                        | NodeEvent::GroupFile { quiet: true, .. }
                        | NodeEvent::GroupInvited { quiet: true, .. }
                );
                if !quiet {
                    // A disappearing message's text would outlive it there.
                    let body = if self.disappears(persona.as_deref(), &event) {
                        "New message"
                    } else {
                        &body
                    };
                    self.notify(&chat, &title, body);
                }
            }
        }
        self.refresh_soon();
    }

    /// A scheduled message to `about` (a contact's device, or a group)
    /// wasn't sent: say why, unless that chat is on screen (its bar does).
    /// A device presented a history of an account that conflicts with
    /// the one we hold (Appendix J): one of that account's device keys is
    /// in someone else's hands. The node refused it; this says so, in a
    /// dialog since it matters. With the app locked, only a toast naming
    /// no one (the node raises it again within the hour if it recurs).
    fn account_fork(&self, persona: Option<&str>, device: &str, account: &str, own: bool) {
        if self.lock.is_locked() {
            self.toast("Safety alert: a device may be compromised. Unlock Threnody for details.");
            return;
        }
        let body = if own {
            format!(
                "Device {} presented a history of your account that conflicts with the one \
                 this computer holds. Only someone with one of your devices' keys can make \
                 one, so one of them may be in someone else's hands. It was refused. Check \
                 Devices and remove any device you don't recognise.",
                core::short(device)
            )
        } else {
            format!(
                "A device of {} ({}) presented a history of their account that conflicts \
                 with the one this computer holds, so one of their devices may be \
                 compromised. It was refused. Compare safety numbers with them before \
                 trusting their new devices.",
                self.title_of(persona, account),
                core::short(device)
            )
        };
        ui::alert("Safety alert", &body, &[("ok", "OK")]).present(Some(&self.window));
    }

    fn notify_scheduled_failed(
        &self,
        persona: Option<&str>,
        about: &str,
        group: bool,
        reason: threnody_ffi::ScheduleFailure,
    ) {
        let chat = self
            .conversation_of(persona, about)
            .map(|c| c.chat)
            .unwrap_or_else(|| ChatRef {
                persona: persona.map(str::to_owned),
                target: if group {
                    Target::Group(about.to_owned())
                } else {
                    Target::Contact(about.to_owned())
                },
            });
        let watching = self
            .core
            .watching
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if watching.as_ref() == Some(&chat) {
            return;
        }
        // With app lock on: like a message's, saying nothing and naming
        // no chat.
        if self.lock.enabled() {
            let n = gio::Notification::new("Threnody");
            n.set_body(Some("New message"));
            self.app.send_notification(Some("message"), &n);
            return;
        }
        let title = if group {
            self.group_title(persona, about)
        } else {
            self.title_of(persona, about)
        };
        let body = format!(
            "Scheduled message not sent: {}",
            schedule::failure_text(reason)
        );
        // As for messages: with private notifications, not who or what.
        let private = self.core.settings().flag(settings::PRIVATE_NOTIFICATIONS);
        let n = if private {
            let n = gio::Notification::new("Threnody");
            n.set_body(Some("New message"));
            n
        } else {
            let n = gio::Notification::new(&title);
            n.set_body(Some(&body));
            n
        };
        let token = self.note_token(&chat);
        n.set_default_action_and_target_value(
            "app.open-chat",
            Some(&format!("t:{token}").to_variant()),
        );
        // Its own id: it doesn't replace the chat's message notification.
        self.app
            .send_notification(Some(&format!("scheduled-chat-{token}")), &n);
    }

    /// How many messages are scheduled, across every identity, that won't
    /// go while the app is closed.
    fn waiting_scheduled(&self) -> usize {
        let mut nodes = vec![self.core.main.clone()];
        nodes.extend(
            self.core
                .persona_ids()
                .iter()
                .filter_map(|id| self.core.node(Some(id)).ok()),
        );
        nodes
            .iter()
            .map(|n| {
                n.all_scheduled()
                    .iter()
                    .filter(|s| s.failed.is_none())
                    .count()
            })
            .sum()
    }

    /// Quits, asking first if scheduled messages would then not be sent.
    pub fn confirm_quit(self: &Rc<Self>) {
        let n = self.waiting_scheduled();
        if n == 0 {
            return self.app.quit();
        }
        let app = self.app.clone();
        // Hidden in the background: show it, so the question can be seen.
        self.window.present();
        ui::confirm(
            &self.window,
            "Quit Threnody?",
            &if n == 1 {
                "1 scheduled message won't be sent while Threnody is closed.".to_owned()
            } else {
                format!("{n} scheduled messages won't be sent while Threnody is closed.")
            },
            "Quit",
            true,
            move || app.quit(),
        );
    }

    fn title_of(&self, persona: Option<&str>, peer: &str) -> String {
        self.conversation_of(persona, peer)
            .map_or_else(|| self.name(persona, peer), |c| c.title)
    }

    fn group_title(&self, persona: Option<&str>, group: &str) -> String {
        self.conversation_of(persona, group)
            .map_or_else(|| "Group".into(), |c| c.title)
    }

    fn name(&self, persona: Option<&str>, fp: &str) -> String {
        self.core
            .node(persona)
            .map_or_else(|_| core::short(fp), |n| Core::name_of(&n, fp))
    }

    /// Shows a notification; unless the user turned private notifications
    /// off, it says only "New message".
    /// Calls `conv` (a contact), with our camera on if `video`.
    pub fn start_call(self: &Rc<Self>, conv: &Conversation, video: bool) {
        if self.call.busy() {
            return self.toast("You're already in a call.");
        }
        let persona = conv.chat.persona.clone();
        let Ok(node) = self.core.node(persona.as_deref()) else {
            return;
        };
        let (device, title) = (conv.device.clone(), conv.title.clone());
        // Without a session, reaching them first can take up to 45 s.
        self.toast(&format!("Calling {title}…"));
        *self.call_early.borrow_mut() = Some(Vec::new());
        let weak = Rc::downgrade(self);
        bg(
            move || node.start_call(device, video),
            move |r| {
                let Some(this) = weak.upgrade() else { return };
                let early = this.call_early.take().unwrap_or_default();
                match r {
                    Ok(id) => this.call.outgoing(persona, id, &title, video),
                    Err(e) => this.toast(&format!("Couldn't call {title}: {e}")),
                }
                // Now the bar knows the call, they go where they belong.
                for e in early {
                    this.handle(e);
                }
            },
        );
    }

    /// Starts a call in group `conv`, with our camera on if `video`.
    pub fn start_group_call(self: &Rc<Self>, conv: &Conversation, video: bool) {
        if self.call.busy() {
            return self.toast("You're already in a call.");
        }
        let Some(group) = conv.group.as_ref().map(|g| g.id.clone()) else {
            return;
        };
        let persona = conv.chat.persona.clone();
        let Ok(node) = self.core.node(persona.as_deref()) else {
            return;
        };
        let title = conv.title.clone();
        let weak = Rc::downgrade(self);
        let g = group.clone();
        bg(
            move || node.start_group_call(g, video),
            move |r| {
                let Some(this) = weak.upgrade() else { return };
                match r {
                    Ok(id) => this.call.group_outgoing(persona, id, &group, &title, video),
                    Err(e) => this.toast(&format!("Couldn't start the call: {e}")),
                }
            },
        );
    }

    /// Tells the desktop someone is calling (not who, with private
    /// notifications on), with buttons to answer (with video too, for a
    /// video call) or decline.
    fn notify_call(&self, title: &str, call: u64, ring: Ring) {
        // With app lock on: that there's a call, not who. It is answered
        // after unlocking (the call bar is under the lock page).
        let n = if self.lock.enabled() {
            let n = gio::Notification::new("Threnody");
            n.set_body(Some("Incoming call. Unlock Threnody to answer."));
            n
        } else if self.core.settings().flag(settings::PRIVATE_NOTIFICATIONS) {
            let n = gio::Notification::new("Threnody");
            n.set_body(Some("Incoming call"));
            n
        } else {
            let n = gio::Notification::new(&format!("{title} is calling"));
            n.set_body(Some("Open Threnody to answer."));
            n
        };
        if !self.lock.enabled() {
            let id = call.to_variant();
            let buttons: &[(&str, &str)] = match ring {
                Ring::Contact { video: true } => &[
                    ("Decline", "app.call-decline"),
                    ("Voice", "app.call-voice"),
                    ("Video", "app.call-video"),
                ],
                Ring::Contact { video: false } => &[
                    ("Decline", "app.call-decline"),
                    ("Answer", "app.call-voice"),
                ],
                Ring::Group => &[
                    ("Not Now", "app.call-decline"),
                    ("Join", "app.call-voice"),
                    ("Join with Video", "app.call-video"),
                ],
            };
            for (label, action) in buttons {
                n.add_button_with_target_value(label, action, Some(&id));
            }
        }
        n.set_priority(gio::NotificationPriority::Urgent);
        self.app.send_notification(Some("call"), &n);
    }

    /// Answered (`Some(video)`) or declined (`None`) from the call's
    /// notification. Answering brings the window up, for the call bar.
    pub fn respond_call(&self, call: u64, answer: Option<bool>) {
        self.app.withdraw_notification("call");
        if self.lock.enabled() {
            // App lock turned on since it rang: answered after unlocking.
            self.window.present();
            return;
        }
        if answer.is_some() {
            self.window.present();
        }
        self.call.respond(call, answer);
    }

    /// Whether the message an event brought disappears, so its text stays
    /// out of the notification. If it can't be told, it is taken to.
    fn disappears(&self, persona: Option<&str>, event: &NodeEvent) -> bool {
        let Ok(node) = self.core.node(persona) else {
            return true;
        };
        let newest = match event {
            NodeEvent::Message { peer, .. }
            | NodeEvent::File { peer, .. }
            | NodeEvent::FileOffered { peer, .. } => node.history(peer.clone(), 1),
            NodeEvent::GroupMessage { group, .. } | NodeEvent::GroupFile { group, .. } => {
                node.group_history(group.clone(), 1)
            }
            _ => return false,
        };
        newest
            .ok()
            .and_then(|mut h| h.pop())
            .is_none_or(|e| e.disappearing)
    }

    fn notify(&self, chat: &ChatRef, title: &str, body: &str) {
        // With app lock on: one notification for everything, saying
        // nothing, and naming no chat in its action.
        if self.lock.enabled() {
            let n = gio::Notification::new("Threnody");
            n.set_body(Some("New message"));
            self.app.send_notification(Some("message"), &n);
            return;
        }
        let private = self.core.settings().flag(settings::PRIVATE_NOTIFICATIONS);
        let n = if private {
            let n = gio::Notification::new("Threnody");
            n.set_body(Some("New message"));
            n
        } else {
            let n = gio::Notification::new(title);
            n.set_body(Some(body));
            n
        };
        let token = self.note_token(chat);
        n.set_default_action_and_target_value(
            "app.open-chat",
            Some(&format!("t:{token}").to_variant()),
        );
        self.app
            .send_notification(Some(&format!("chat-{token}")), &n);
    }

    /// This run's notification token for `chat`.
    fn note_token(&self, chat: &ChatRef) -> String {
        self.note_tokens
            .borrow_mut()
            .entry(chat_variant(chat))
            .or_insert_with(|| glib::uuid_string_random().to_string())
            .clone()
    }

    fn notification_id(&self, c: &ChatRef) -> String {
        format!("chat-{}", self.note_token(c))
    }

    /// Opens a chat from a notification's target.
    pub fn open_variant(self: &Rc<Self>, v: &str) {
        if self.lock.is_locked() {
            // Opened once unlocked.
            *self.lock.queued.borrow_mut() = Some(v.to_owned());
            self.window.present();
            return;
        }
        let resolved = v.strip_prefix("t:").and_then(|t| {
            self.note_tokens
                .borrow()
                .iter()
                .find(|(_, tok)| *tok == t)
                .map(|(variant, _)| variant.clone())
        });
        let Some(chat) = parse_chat(resolved.as_deref().unwrap_or(v)) else {
            return;
        };
        self.window.present();
        if let Some(c) = self.conversation(&chat) {
            self.open_chat(c);
        }
    }

    fn watch_window(self: &Rc<Self>) {
        let weak = Rc::downgrade(self);
        self.window.connect_is_active_notify(move |w| {
            if let Some(this) = weak.upgrade() {
                // Contacts' records are polled at the foreground rate
                // whether or not the window has focus (a contact's punch
                // only lasts minutes); hidden, too, unless the network is
                // metered or power saver is on (`Core::update_foreground`).
                let on = w.is_active();
                this.update_watching();
                if on {
                    this.chat_shown();
                }
                if on {
                    this.check_clipboard();
                }
            }
        });
        // On Wayland the new selection can arrive just after focus.
        let weak = Rc::downgrade(self);
        self.window.clipboard().connect_changed(move |_| {
            if let Some(this) = weak.upgrade()
                && this.window.is_active()
            {
                this.check_clipboard();
            }
        });
        let weak = Rc::downgrade(self);
        self.split.connect_show_content_notify(move |_| {
            if let Some(this) = weak.upgrade() {
                this.update_watching();
            }
        });
        let core = self.core.clone();
        self.window.connect_visible_notify(move |w| {
            // Noted here, in signal order; applied off the GTK thread.
            core.set_window_visible(w.is_visible());
            let core = core.clone();
            ui::bg_quiet(move || core.update_foreground());
        });
        // Closing the window keeps the node running for messages, unless
        // the user turned that off.
        let weak = Rc::downgrade(self);
        self.window.connect_close_request(move |w| {
            let Some(this) = weak.upgrade() else {
                return glib::Propagation::Proceed;
            };
            if this.core.settings().flag(settings::BACKGROUND) {
                w.set_visible(false);
                this.update_watching();
                glib::Propagation::Stop
            } else if this.waiting_scheduled() > 0 {
                // Scheduled messages would not go: ask first.
                this.confirm_quit();
                glib::Propagation::Stop
            } else {
                this.app.quit();
                glib::Propagation::Proceed
            }
        });
    }

    fn watch_network(self: &Rc<Self>) {
        // Power saver slows polling while the window is hidden.
        let ppm = gio::PowerProfileMonitor::get_default();
        let core = self.core.clone();
        core.set_power_saver(ppm.is_power_saver_enabled());
        ui::bg_quiet(move || core.update_foreground());
        let core = self.core.clone();
        ppm.connect_power_saver_enabled_notify(move |m| {
            core.set_power_saver(m.is_power_saver_enabled());
            let core = core.clone();
            ui::bg_quiet(move || core.update_foreground());
        });
        *self.power.borrow_mut() = Some(ppm);
        let monitor = gio::NetworkMonitor::default();
        let core = self.core.clone();
        let metered = monitor.is_network_metered();
        ui::bg_quiet(move || core.set_metered(metered));
        let weak = Rc::downgrade(self);
        let last = Rc::new(Cell::new(monitor.is_network_available()));
        // GNetworkMonitor signals any change of routes, not only another
        // network: only a new address on a default route, or the network
        // coming back, is a change for the node. Each one marks every
        // session as possibly dead, and costs onion circuits their first
        // hops until they are heard from again.
        let addrs = Arc::new(std::sync::Mutex::new(Core::route_addrs()));
        monitor.connect_network_changed(move |m, available| {
            let Some(this) = weak.upgrade() else { return };
            let core = this.core.clone();
            let metered = m.is_network_metered();
            let was = last.replace(available);
            let addrs = addrs.clone();
            ui::bg_quiet(move || {
                core.set_metered(metered);
                let now = Core::route_addrs();
                let moved = {
                    let mut last = addrs.lock().unwrap_or_else(|e| e.into_inner());
                    std::mem::replace(&mut *last, now) != now
                };
                if available && (moved || !was) {
                    core.network_changed();
                } else if !available && was {
                    core.say("* network lost");
                }
            });
        });
    }

    // ----- Actions -----

    fn actions(self: &Rc<Self>) {
        let add = |name: &str, f: fn(&Rc<Self>)| {
            let a = gio::SimpleAction::new(name, None);
            let weak = Rc::downgrade(self);
            a.connect_activate(move |_, _| {
                if let Some(this) = weak.upgrade() {
                    f(&this);
                }
            });
            self.window.add_action(&a);
        };
        add("invite", |t| t.show_invite(None));
        add("lists", |t| t.open_lists(None));
        add("add-contact", |t| t.add_contact(""));
        add("scan", Self::scan);
        add("new-group", |t| t.new_group(None));
        add("anonymous-invite", Self::new_persona);
        add("profile", |t| t.edit_profile(None));
        add("personas", Self::personas);
        add("devices", Self::devices);
        add("link-device", Self::link_device);
        add("join-account", |t| t.join_account(""));
        add("preferences", Self::preferences);
        add("diagnostics", Self::diagnostics);
        add("credentials", Self::credentials);
        add("about", Self::about);
        add("find", Self::find);
        add("search-all", Self::open_search_all);
        add("lock-now", |t| t.lock.lock_now());
        self.app.set_accels_for_action("win.find", &["<Ctrl>f"]);
        self.app
            .set_accels_for_action("win.search-all", &["<Ctrl><Shift>f", "<Ctrl>k"]);

        let with_chat = |name: &str, f: fn(&Rc<Self>, Conversation)| {
            let a = gio::SimpleAction::new(name, Some(glib::VariantTy::STRING));
            let weak = Rc::downgrade(self);
            a.connect_activate(move |_, v| {
                let Some(this) = weak.upgrade() else { return };
                let chat = v.and_then(glib::Variant::str).and_then(parse_chat);
                if let Some(c) = chat.and_then(|c| this.conversation(&c)) {
                    f(&this, c);
                }
            });
            self.window.add_action(&a);
        };
        with_chat("clear-chat", |t, c| t.clear_chat(&c));
        with_chat("pin-chat", |t, c| t.toggle_pin(&c));
        with_chat("archive-chat", |t, c| t.toggle_archive(&c));
        with_chat("chat-folders", |t, c| t.file_in_folders(&c));
        with_chat("delete-contact", |t, c| t.delete_contact(&c));
    }

    /// Runs `work` against the node of `persona`; shows `ok` or the error.
    pub fn run(
        self: &Rc<Self>,
        persona: Option<String>,
        what: &str,
        work: impl FnOnce(&Node) -> Result<(), threnody_ffi::ThrenodyError> + Send + 'static,
        ok: Option<String>,
    ) {
        let core = self.core.clone();
        let weak = Rc::downgrade(self);
        let what = what.to_owned();
        bg(
            move || {
                let node = core.node(persona.as_deref())?;
                work(&node).map_err(|e| e.to_string())
            },
            move |r| {
                let Some(this) = weak.upgrade() else { return };
                match r {
                    Ok(()) => {
                        if let Some(ok) = ok {
                            this.toast(&ok);
                        }
                    }
                    Err(e) => this.toast(&format!("Couldn't {what}: {e}")),
                }
                this.refresh();
                if let Some(c) = this.chat.borrow().as_ref() {
                    c.reload();
                }
            },
        );
    }

    pub fn show_invite(self: &Rc<Self>, persona: Option<String>) {
        match self.core.invite(persona.as_deref()) {
            Ok(link) => {
                let (heading, body, caption) = match &persona {
                    None => (
                        "Your invite".to_owned(),
                        "Let the other person scan this, or send them the link. \
                         Anyone with it can contact this device.",
                        format!("Device {}", self.core.main.device_fingerprint()),
                    ),
                    Some(id) => (
                        format!(
                            "Anonymous invite · {}",
                            self.core.persona_label(id).unwrap_or_default()
                        ),
                        "Whoever uses this reaches your anonymous identity, not you. \
                         It works while this computer is on this network.",
                        self.core
                            .node(Some(id))
                            .map(|n| format!("Anonymous identity {}", n.device_fingerprint()))
                            .unwrap_or_default(),
                    ),
                };
                let d = ui::show_code_dialog(&self.window, &heading, body, &link, &caption, false);
                // While the main identity's invite shows, this computer
                // answers people new to it on the local network and over
                // Bluetooth, who can't show they are contacts yet (the
                // node's discoverable mode), until the dialog closes.
                if persona.is_none() {
                    let main = self.core.main.clone();
                    bg(
                        move || main.set_discoverable(INVITE_DISCOVERABLE_S),
                        |()| {},
                    );
                    let main = self.core.main.clone();
                    d.connect_closed(move |_| {
                        let main = main.clone();
                        bg(move || main.set_discoverable(0), |()| {});
                    });
                }
            }
            Err(e) => self.toast(&e),
        }
    }

    pub fn add_contact(self: &Rc<Self>, initial: &str) {
        let d = ui::alert(
            "Add a contact",
            "Paste their invite link or type their handle (name-XXXX-XXXX), and give them \
             a name you'll recognise if you like. You'll compare safety numbers together later.",
            &[
                ("cancel", "Cancel"),
                ("scan", "Scan QR code"),
                ("ok", "Connect"),
            ],
        );
        d.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
        let link = gtk::Entry::builder()
            .placeholder_text("threnody://… or name-XXXX-XXXX")
            .text(initial)
            .activates_default(true)
            .build();
        let name = gtk::Entry::builder()
            .placeholder_text("Name (optional; only you see it)")
            .activates_default(true)
            .build();
        let b = gtk::Box::new(gtk::Orientation::Vertical, 8);
        b.append(&link);
        b.append(&name);
        d.set_extra_child(Some(&b));
        // The link a tap gave us, while the entry still holds it.
        let tapped: Rc<RefCell<Option<String>>> = Rc::default();
        self.add_tap_button(&d, &b, &link, &name, &tapped);
        let weak = Rc::downgrade(self);
        let (l, n) = (link.clone(), name.clone());
        d.connect_response(None, move |_, r| {
            if r == "scan"
                && let Some(this) = weak.upgrade()
            {
                this.scan();
            } else if r == "ok"
                && let Some(this) = weak.upgrade()
            {
                let target = l.text().trim().to_owned();
                // A hand-edited link isn't the phone we tapped.
                let expect = tapped.borrow().as_deref() == Some(target.as_str());
                this.connect_named(target, n.text().trim().to_owned(), expect);
            }
        });
        d.present(Some(&self.window));
        // A link already filled in: naming them comes next.
        let focus: gtk::Entry = if initial.is_empty() {
            link.clone()
        } else {
            name.clone()
        };
        glib::idle_add_local_once(move || {
            focus.grab_focus();
        });
        // A copied invite (say, from a web page) fills itself in.
        if initial.is_empty() {
            self.copied(LinkKind::Invite, move |l| {
                if link.text().is_empty() {
                    link.set_text(&l);
                    name.grab_focus();
                }
            });
        }
    }

    /// "Tap a phone" in *Add a contact*, with a PC/SC NFC reader attached
    /// (Appendix T): a phone showing its invite, held on the reader, fills
    /// in its link and gets this computer's fingerprint.
    #[cfg(feature = "nfc")]
    fn add_tap_button(
        self: &Rc<Self>,
        d: &adw::AlertDialog,
        b: &gtk::Box,
        link: &gtk::Entry,
        name: &gtk::Entry,
        tapped: &Rc<RefCell<Option<String>>>,
    ) {
        use crate::nfc;
        use threnody_ffi::NfcOutcome;
        if !nfc::available() {
            return;
        }
        let button = gtk::Button::with_label("Tap a phone");
        let status = ui::label("", &["dim-label"]);
        status.set_visible(false);
        b.append(&button);
        b.append(&status);
        let waiter: Rc<RefCell<Option<Arc<nfc::Waiter>>>> = Rc::default();
        let w = waiter.clone();
        d.connect_closed(move |_| {
            if let Some(w) = w.borrow_mut().take() {
                w.cancel();
            }
        });
        let core = self.core.clone();
        let (link, name, tapped) = (link.clone(), name.clone(), tapped.clone());
        button.connect_clicked(move |button| {
            let Some(wt) = nfc::Waiter::new().map(Arc::new) else {
                status.set_text("The NFC reader isn't available.");
                status.set_visible(true);
                return;
            };
            *waiter.borrow_mut() = Some(wt.clone());
            button.set_sensitive(false);
            status.set_text("Hold their phone on the reader…");
            status.set_visible(true);
            let node = core.main.clone();
            let (button, status, link, name, tapped, waiter) = (
                button.clone(),
                status.clone(),
                link.clone(),
                name.clone(),
                tapped.clone(),
                waiter.clone(),
            );
            bg(
                move || nfc::tap(&node, &wt, std::time::Duration::from_secs(30)),
                move |outcome| {
                    // Closed meanwhile (the wait was cancelled): nothing to show.
                    if waiter.borrow_mut().take().is_none() {
                        return;
                    }
                    button.set_sensitive(true);
                    match outcome {
                        NfcOutcome::Tapped { peer_link, .. } => {
                            link.set_text(&peer_link);
                            *tapped.borrow_mut() = Some(peer_link);
                            status.set_text(
                                "Got their invite. Give them a name you'll recognise, if you like.",
                            );
                            name.grab_focus();
                        }
                        NfcOutcome::Failed { why } => status.set_text(nfc::text(why)),
                    }
                },
            );
        });
    }

    #[cfg(not(feature = "nfc"))]
    fn add_tap_button(
        self: &Rc<Self>,
        _: &adw::AlertDialog,
        _: &gtk::Box,
        _: &gtk::Entry,
        _: &gtk::Entry,
        _: &Rc<RefCell<Option<String>>>,
    ) {
    }

    /// Scans a QR code (camera, image file or pasted image) and acts on
    /// what it holds.
    pub fn scan(self: &Rc<Self>) {
        if let Some(s) = self.scanner.borrow().as_ref().filter(|s| s.is_open()) {
            s.present(&self.window);
            return;
        }
        // Held weakly: the app holds the dialog.
        let weak = Rc::downgrade(self);
        let dialog = crate::scan::ScanDialog::open(&self.window, move |text| {
            if let Some(this) = weak.upgrade() {
                this.scanner.borrow_mut().take();
                this.open_link(&text, LinkFrom::Scanned);
            }
        });
        *self.scanner.borrow_mut() = Some(dialog);
    }

    /// Acts on a Threnody link that was clicked, scanned or copied: an
    /// invite opens *Add a contact*, a link code *Join*, a directory link
    /// the subscribe confirmation. Nothing happens without a click.
    pub fn open_link(self: &Rc<Self>, text: &str, from: LinkFrom) {
        let Some(info) = threnody_ffi::classify_link(text.to_owned()) else {
            match from {
                LinkFrom::Scanned => {
                    ui::alert("Not a Threnody code", links::NOT_A_CODE, &[("ok", "OK")])
                        .present(Some(&self.window))
                }
                LinkFrom::Opened => self.toast(links::NOT_A_LINK),
            }
            return;
        };
        match info.kind {
            LinkKind::Invite => self.add_contact(&info.link),
            LinkKind::DeviceLink => self.join_account(&info.link),
            LinkKind::Directory => self.offer_directory(info),
        }
    }

    /// Offers a Threnody link someone else's app put on the clipboard,
    /// once. Our own links (any device of the account, any anonymous
    /// identity), directories already subscribed and anything we copied
    /// ourselves are skipped; so is any moment a dialog is open.
    fn check_clipboard(self: &Rc<Self>) {
        let cb = self.window.clipboard();
        // Locked: offered once unlocked and in front again.
        if cb.is_local() || self.lock.is_locked() {
            return;
        }
        let weak = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            let Some(text) = read_clip(&cb).await else {
                return;
            };
            let Some(info) = threnody_ffi::classify_link(text) else {
                return;
            };
            let Some(core) = weak.upgrade().map(|t| t.core.clone()) else {
                return;
            };
            let Ok((own, subscribed)) = gio::spawn_blocking(move || {
                let dirs = core.main.directories().into_iter().map(|d| d.id_hex);
                (core.own_fingerprints(), dirs.collect::<Vec<_>>())
            })
            .await
            else {
                return;
            };
            let Some(this) = weak.upgrade() else { return };
            // Offered next time instead of over another dialog (or the
            // lock page).
            if this.window.visible_dialog().is_some() || this.lock.is_locked() {
                return;
            }
            let last = this.offered.borrow().clone();
            if !links::should_offer(&info, &own, &subscribed, last.as_deref()) {
                return;
            }
            *this.offered.borrow_mut() = Some(info.link.clone());
            this.offer_copied(info);
        });
    }

    /// Asks what to do with a copied link (Android's wording).
    fn offer_copied(self: &Rc<Self>, info: LinkInfo) {
        let (heading, body, action) = match info.kind {
            LinkKind::Invite => ("Add the copied invite?", info.link.clone(), "Connect"),
            LinkKind::DeviceLink => (
                "Join with the copied link code?",
                format!(
                    "{}\n\nDevice {}\n\n{}",
                    info.link,
                    info.fingerprint.as_deref().unwrap_or("?"),
                    links::OWN_DEVICES_ONLY
                ),
                "Continue",
            ),
            LinkKind::Directory => (
                "Subscribe to the copied directory?",
                info.link.clone(),
                "Subscribe",
            ),
        };
        let d = ui::alert(heading, &body, &[("cancel", "Not now"), ("ok", action)]);
        d.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
        // The offer appears unasked, maybe while typing, and someone else
        // may have chosen the link: Enter must not act on it.
        d.set_default_response(Some("cancel"));
        let weak = Rc::downgrade(self);
        d.connect_response(None, move |_, r| {
            let (Some(this), "ok") = (weak.upgrade(), r) else {
                return;
            };
            match info.kind {
                LinkKind::Invite => this.connect(info.link.clone()),
                LinkKind::DeviceLink => this.join_account(&info.link),
                LinkKind::Directory => this.subscribe(info.link.clone()),
            }
        });
        d.present(Some(&self.window));
    }

    /// Calls `fill` with a copied link of `kind` that isn't one of ours,
    /// to fill in an empty field. Unlike the offers, a link we copied
    /// ourselves (*Copy text* on a message) counts.
    fn copied(self: &Rc<Self>, kind: LinkKind, fill: impl FnOnce(String) + 'static) {
        let cb = self.window.clipboard();
        let core = self.core.clone();
        glib::spawn_future_local(async move {
            let Some(text) = read_clip(&cb).await else {
                return;
            };
            let Some(info) = threnody_ffi::classify_link(text).filter(|i| i.kind == kind) else {
                return;
            };
            let Ok(own) = gio::spawn_blocking(move || core.own_fingerprints()).await else {
                return;
            };
            if !links::is_ours(&info, &own) {
                fill(info.link);
            }
        });
    }

    /// Asks before subscribing to a directory from a link.
    pub fn offer_directory(self: &Rc<Self>, info: LinkInfo) {
        if self.subscribed(&info) {
            self.toast("Already subscribed to this directory");
            return;
        }
        let weak = Rc::downgrade(self);
        let body = format!(
            "Directory {}. It lists volunteer relays and gives out anonymous tokens to pay \
             them. Subscribing shows it this computer's address, never who you are; every \
             identity here, anonymous ones included, subscribes through links of its own.",
            info.directory_id.as_deref().unwrap_or("?")
        );
        let link = info.link;
        ui::confirm(
            &self.window,
            "Subscribe to this relay directory?",
            &body,
            "Subscribe",
            false,
            move || {
                if let Some(t) = weak.upgrade() {
                    t.subscribe(link.clone());
                }
            },
        );
    }

    /// Whether a directory link is one we already subscribe to (by issuer
    /// id: one id has many spellings in a link).
    fn subscribed(&self, info: &LinkInfo) -> bool {
        info.directory_id_hex
            .as_ref()
            .is_some_and(|id| self.core.main.directories().iter().any(|d| &d.id_hex == id))
    }

    /// Subscribes every identity to a directory, and says how it went.
    fn subscribe(self: &Rc<Self>, link: String) {
        self.toast("Subscribing…");
        let (core, weak) = (self.core.clone(), Rc::downgrade(self));
        bg(
            move || core.subscribe_directory(&link),
            move |r| {
                if let Some(t) = weak.upgrade() {
                    t.toast(&match r {
                        Ok(d) => format!("Subscribed: {} relays, {} tokens", d.relays, d.tokens),
                        Err(e) => format!("Couldn't subscribe: {e}"),
                    });
                }
            },
        );
    }

    /// Dials an invite (or offers to join for a device link code).
    pub fn connect(self: &Rc<Self>, link: String) {
        self.connect_named(link, String::new(), false);
    }

    /// As [`connect`](Self::connect), calling the contact `name` (only
    /// here) if one is given. `expect`: we tapped phones with them
    /// (Appendix T), so they're a contact even if they reached us first.
    pub fn connect_named(self: &Rc<Self>, link: String, name: String, expect: bool) {
        if link.is_empty() {
            return;
        }
        if link.starts_with("threnody-link://") {
            return self.join_account(&link);
        }
        // Finding someone can take a while (their app may be in the
        // background): say what is going on rather than a short toast.
        let handle = looks_like_handle(&link);
        let dialog = ui::alert(
            &if handle {
                format!("Looking for {link}")
            } else {
                "Connecting".to_owned()
            },
            connect_stage(0, handle),
            &[("hide", "Hide")],
        );
        dialog.present(Some(&self.window));
        let started = std::time::Instant::now();
        let shown = Rc::new(Cell::new(true));
        dialog.connect_closed({
            let shown = shown.clone();
            move |_| shown.set(false)
        });
        glib::timeout_add_seconds_local(1, {
            let (dialog, shown) = (dialog.clone(), shown.clone());
            move || {
                if !shown.get() {
                    return glib::ControlFlow::Break;
                }
                dialog.set_body(connect_stage(started.elapsed().as_millis(), handle));
                glib::ControlFlow::Continue
            }
        });
        let core = self.core.clone();
        let weak = Rc::downgrade(self);
        bg(
            move || {
                if expect {
                    core.main
                        .expect_contact(link.clone(), None)
                        .map_err(|e| e.to_string())?;
                }
                let peer = core.main.connect(link).map_err(|e| e.to_string())?;
                if !name.is_empty()
                    && let Err(e) = core.main.set_name(peer.clone(), name)
                {
                    core.say(format!("! naming a contact: {e}"));
                }
                Ok(peer)
            },
            move |r: Result<String, String>| {
                if shown.get() {
                    dialog.force_close();
                }
                let Some(this) = weak.upgrade() else { return };
                match r {
                    Ok(peer) => {
                        this.toast("Connected");
                        this.open_when_listed(None, peer);
                    }
                    Err(e) => this.toast(&format!("Couldn't connect: {e}")),
                }
            },
        );
    }

    pub fn new_group(self: &Rc<Self>, persona: Option<String>) {
        let weak = Rc::downgrade(self);
        ui::ask_text(
            &self.window,
            "New group",
            "You'll own the group: only you can add and remove members. \
             Everyone in it sees who else is.",
            "Group name",
            "",
            "Create",
            move |name| {
                let Some(this) = weak.upgrade() else { return };
                if name.is_empty() {
                    return;
                }
                let core = this.core.clone();
                let persona = persona.clone();
                let weak = Rc::downgrade(&this);
                bg(
                    {
                        let persona = persona.clone();
                        move || {
                            core.node(persona.as_deref())?
                                .create_group(name)
                                .map_err(|e| e.to_string())
                        }
                    },
                    move |r| {
                        let Some(this) = weak.upgrade() else { return };
                        match r {
                            Ok(id) => this.open_when_listed(persona, id),
                            Err(e) => this.toast(&format!("Couldn't create the group: {e}")),
                        }
                    },
                );
            },
        );
    }

    fn new_persona(self: &Rc<Self>) {
        const BURN: [(&str, Option<u64>); 4] = [
            ("Keep it until I burn it", None),
            ("Burn after 1 day", Some(86_400_000)),
            ("Burn after 1 week", Some(7 * 86_400_000)),
            ("Burn after 4 weeks", Some(28 * 86_400_000)),
        ];
        let d = ui::alert(
            "Anonymous invite",
            "A new identity with its own keys and conversations. Nothing links it to you \
             unless you reveal it. Anyone you reach directly can still see your network address.",
            &[("cancel", "Cancel"), ("ok", "Create")],
        );
        d.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
        let b = gtk::Box::new(gtk::Orientation::Vertical, 8);
        let entry = gtk::Entry::builder()
            .placeholder_text("Your label for it (only you see this)")
            .activates_default(true)
            .build();
        let burn = gtk::DropDown::from_strings(&BURN.map(|(l, _)| l));
        b.append(&entry);
        b.append(&burn);
        d.set_extra_child(Some(&b));
        let weak = Rc::downgrade(self);
        d.connect_response(None, move |_, r| {
            let Some(this) = weak.upgrade() else { return };
            if r != "ok" {
                return;
            }
            let label = Some(entry.text().trim().to_owned())
                .filter(|l| !l.is_empty())
                .unwrap_or_else(|| "Anonymous".into());
            let after = BURN[burn.selected() as usize].1;
            let core = this.core.clone();
            let weak = Rc::downgrade(&this);
            bg(
                move || {
                    let expires = after.map(|ms| threnody_core::now_ms() + ms);
                    core.create_persona(&label, expires)
                },
                move |r| {
                    let Some(this) = weak.upgrade() else { return };
                    match r {
                        Ok(id) => this.show_invite(Some(id)),
                        Err(e) => this.toast(&format!("Couldn't create it: {e}")),
                    }
                },
            );
        });
        d.present(Some(&self.window));
        let e = d.extra_child().and_then(|b| b.first_child());
        glib::idle_add_local_once(move || {
            if let Some(e) = e {
                e.grab_focus();
            }
        });
    }

    fn personas(self: &Rc<Self>) {
        let core = self.core.clone();
        let weak = Rc::downgrade(self);
        bg(
            move || core.personas(),
            move |list| {
                let Some(this) = weak.upgrade() else { return };
                if list.is_empty() {
                    let d = ui::alert(
                        "Anonymous identities",
                        "None yet. + → Anonymous invite makes one.",
                        &[("close", "Close"), ("make", "Make one")],
                    );
                    let weak = Rc::downgrade(&this);
                    d.connect_response(Some("make"), move |_, _| {
                        if let Some(t) = weak.upgrade() {
                            t.new_persona();
                        }
                    });
                    d.present(Some(&this.window));
                    return;
                }
                let names: Vec<String> = list
                    .iter()
                    .map(|p| {
                        let burns = p.expires_ms.map_or("kept until burned".to_owned(), |t| {
                            format!("burns {}", ui::time_label(t))
                        });
                        format!("🎭 {} · {burns}", p.label)
                    })
                    .collect();
                let weak = Rc::downgrade(&this);
                ui::choose(
                    &this.window,
                    "Anonymous identities",
                    "",
                    &names,
                    None,
                    move |i| {
                        if let Some(t) = weak.upgrade() {
                            t.persona_actions(list[i].id.clone(), list[i].label.clone());
                        }
                    },
                );
            },
        );
    }

    fn persona_actions(self: &Rc<Self>, id: String, label: String) {
        let options = [
            "Show its invite",
            "Its profile",
            "New group as it",
            "Rename",
            "Burn it",
        ]
        .map(String::from);
        let weak = Rc::downgrade(self);
        ui::choose(
            &self.window,
            &format!("🎭 {label}"),
            "",
            &options,
            None,
            move |i| {
                let Some(this) = weak.upgrade() else { return };
                match i {
                    0 => this.show_invite(Some(id.clone())),
                    1 => this.edit_profile(Some(id.clone())),
                    2 => this.new_group(Some(id.clone())),
                    3 => {
                        let (weak, id) = (Rc::downgrade(&this), id.clone());
                        ui::ask_text(
                            &this.window,
                            "Rename",
                            "Only you see this label.",
                            "Label",
                            &label,
                            "Save",
                            move |l| {
                                let Some(this) = weak.upgrade() else { return };
                                if l.is_empty() {
                                    return;
                                }
                                let (core, id, w) =
                                    (this.core.clone(), id.clone(), Rc::downgrade(&this));
                                bg(
                                    move || core.rename_persona(&id, &l),
                                    move |r| {
                                        if let (Some(t), Err(e)) = (w.upgrade(), r) {
                                            t.toast(&format!("Couldn't rename: {e}"));
                                        }
                                    },
                                );
                            },
                        );
                    }
                    _ => {
                        let (weak, id) = (Rc::downgrade(&this), id.clone());
                        ui::confirm(
                            &this.window,
                            &format!("Burn {label}?"),
                            "Its keys, contacts, messages and files are deleted for good. Nobody can reach it again.",
                            "Burn",
                            true,
                            move || {
                                let Some(this) = weak.upgrade() else { return };
                                if this.chat.borrow().as_ref().is_some_and(|c| {
                                    c.chat().persona.as_deref() == Some(id.as_str())
                                }) {
                                    this.close_chat();
                                }
                                let (core, id, w) =
                                    (this.core.clone(), id.clone(), Rc::downgrade(&this));
                                bg(
                                    move || core.burn_persona(&id),
                                    move |r| {
                                        if let Some(t) = w.upgrade() {
                                            t.toast(&match r {
                                                Ok(()) => "Burned".into(),
                                                Err(e) => format!("Couldn't burn it: {e}"),
                                            });
                                            t.refresh();
                                        }
                                    },
                                );
                            },
                        );
                    }
                }
            },
        );
    }

    /// Edits the profile of the main identity or a persona.
    pub fn edit_profile(self: &Rc<Self>, persona: Option<String>) {
        let core = self.core.clone();
        let weak = Rc::downgrade(self);
        let p = persona.clone();
        bg(
            move || core.node(p.as_deref()).map(|n| n.profile()),
            move |r| {
                let Some(this) = weak.upgrade() else { return };
                let attrs = match r {
                    Ok(a) => a,
                    Err(e) => return this.toast(&e),
                };
                this.profile_dialog(persona, attrs);
            },
        );
    }

    fn profile_dialog(self: &Rc<Self>, persona: Option<String>, attrs: Vec<ProfileAttr>) {
        const SUGGESTED: [&str; 4] = ["name", "email", "phone", "about"];
        let d = adw::Dialog::builder()
            .title(if persona.is_some() {
                "This identity's profile"
            } else {
                "Your profile"
            })
            .content_width(440)
            .build();
        let page = adw::PreferencesPage::new();
        let group = adw::PreferencesGroup::builder()
            .description(
                "Contacts see only the details you share with each of them \
                 (a chat's menu → Share your profile). Leave a field empty to remove it.",
            )
            .build();
        let mut keys: Vec<String> = SUGGESTED.iter().map(|s| (*s).to_owned()).collect();
        for a in &attrs {
            if !keys.contains(&a.key) {
                keys.push(a.key.clone());
            }
        }
        let rows: Vec<(String, adw::EntryRow)> = keys
            .into_iter()
            .map(|k| {
                let row = adw::EntryRow::builder().title(capitalize(&k)).build();
                if let Some(a) = attrs.iter().find(|a| a.key == k) {
                    row.set_text(&a.value);
                }
                group.add(&row);
                (k, row)
            })
            .collect();
        page.add(&group);
        let save = gtk::Button::with_label("Save");
        save.add_css_class("suggested-action");
        let header = adw::HeaderBar::new();
        header.pack_end(&save);
        let view = adw::ToolbarView::new();
        view.add_top_bar(&header);
        view.set_content(Some(&page));
        d.set_child(Some(&view));
        let weak = Rc::downgrade(self);
        let dd = d.clone();
        save.connect_clicked(move |_| {
            let Some(this) = weak.upgrade() else { return };
            let attrs: Vec<ProfileAttr> = rows
                .iter()
                .filter_map(|(k, r)| {
                    let v = r.text().trim().to_owned();
                    (!v.is_empty()).then(|| ProfileAttr {
                        key: k.clone(),
                        value: v,
                    })
                })
                .collect();
            this.run(
                persona.clone(),
                "save",
                move |n| n.set_profile(attrs),
                Some("Profile saved".into()),
            );
            dd.close();
        });
        d.present(Some(&self.window));
    }

    fn devices(self: &Rc<Self>) {
        let core = self.core.clone();
        let weak = Rc::downgrade(self);
        bg(
            move || core.main.devices(),
            move |devices| {
                let Some(this) = weak.upgrade() else { return };
                let names: Vec<String> = devices
                    .iter()
                    .map(|d| {
                        format!(
                            "{}{} · {}",
                            d.name,
                            if d.this_device { " (this device)" } else { "" },
                            core::short(&d.fingerprint)
                        )
                    })
                    .collect();
                let weak = Rc::downgrade(&this);
                ui::choose(
                    &this.window,
                    "Your devices",
                    "Devices in one account share contacts and message history. \
                     Click one to rename it, or to remove a lost or retired one.",
                    &names,
                    None,
                    move |i| {
                        let Some(this) = weak.upgrade() else { return };
                        let d = devices[i].clone();
                        if d.this_device || devices.len() < 2 {
                            this.rename_device(d);
                            return;
                        }
                        let (weak, name) = (Rc::downgrade(&this), d.name.clone());
                        ui::choose(
                            &this.window,
                            &name,
                            "",
                            &["Rename".to_owned(), "Remove from account".to_owned()],
                            None,
                            move |i| {
                                let Some(this) = weak.upgrade() else { return };
                                if i == 0 {
                                    this.rename_device(d.clone());
                                } else {
                                    this.remove_device(d.clone());
                                }
                            },
                        );
                    },
                );
            },
        );
    }

    fn rename_device(self: &Rc<Self>, d: threnody_ffi::DeviceInfo) {
        let weak = Rc::downgrade(self);
        ui::ask_text(
            &self.window,
            "Rename device",
            "Your other devices and your contacts see this name.",
            "Name",
            &d.name,
            "Save",
            move |name| {
                if let (Some(t), false) = (weak.upgrade(), name.is_empty()) {
                    let fp = d.fingerprint.clone();
                    let ok = format!("Renamed to {name}");
                    t.run(None, "rename", move |n| n.rename_device(fp, name), Some(ok));
                }
            },
        );
    }

    fn remove_device(self: &Rc<Self>, d: threnody_ffi::DeviceInfo) {
        let weak = Rc::downgrade(self);
        ui::confirm(
            &self.window,
            &format!("Remove {}?", d.name),
            "It leaves your account: your other devices and your contacts stop trusting it, \
             and it gets no more of your messages. Do this for a lost or retired device. \
             To use it again, link it anew.",
            "Remove",
            true,
            move || {
                if let Some(t) = weak.upgrade() {
                    let fp = d.fingerprint.clone();
                    let ok = format!("Removed {}", d.name);
                    t.run(None, "remove", move |n| n.remove_device(fp), Some(ok));
                }
            },
        );
    }

    fn link_device(self: &Rc<Self>) {
        match self.core.link_code() {
            Ok(code) => {
                let d = ui::show_code_dialog(
                    &self.window,
                    "Link a new device",
                    "On the new device, choose “Join another device's account” and scan or paste this. \
                     It works once. Only show it to your own devices.",
                    &code,
                    &format!("Account {}", self.core.main.account_fingerprint()),
                    true,
                );
                // Closed: the code goes soon after.
                let node = self.core.main.clone();
                d.connect_closed(move |_| node.close_link_codes());
            }
            Err(e) => self.toast(&e),
        }
    }

    pub fn join_account(self: &Rc<Self>, initial: &str) {
        let weak = Rc::downgrade(self);
        let entry = ui::ask_text_with(
            &self.window,
            "Join another device's account",
            "Paste the link code your other device shows (its menu → Link a new device). \
             Only use a code you made yourself: whoever made it gets this device's \
             contacts and history.",
            "threnody-link://…",
            initial,
            "Join",
            move |code| {
                let Some(this) = weak.upgrade() else { return };
                if code.is_empty() {
                    return;
                }
                this.toast("Joining…");
                let core = this.core.clone();
                let weak = Rc::downgrade(&this);
                bg(
                    move || core.main.link_with(code).map_err(|e| e.to_string()),
                    move |r| {
                        let Some(this) = weak.upgrade() else { return };
                        match r {
                            Ok(account) => {
                                this.toast(&format!("Joined account {}", core::short(&account)))
                            }
                            Err(e) => this.toast(&format!("Couldn't join: {e}")),
                        }
                        this.refresh();
                    },
                );
            },
        );
        if initial.is_empty() {
            self.copied(LinkKind::DeviceLink, move |l| {
                if entry.text().is_empty() {
                    entry.set_text(&l);
                }
            });
        }
    }

    /// Publishes our handle for `name` at `version` (an empty name
    /// removes it), then shows the preferences again with it.
    fn set_handle(self: &Rc<Self>, prefs: &adw::PreferencesDialog, name: String, version: u32) {
        let core = self.core.clone();
        let weak = Rc::downgrade(self);
        let prefs = prefs.clone();
        ui::bg(
            move || {
                let n = (!name.is_empty()).then(|| name.clone());
                let r = core.main.set_handle(n, u64::from(version));
                if r.is_ok() {
                    let mut s = core.settings();
                    s.set_text(settings::HANDLE_NAME, &name);
                    s.set_number(settings::HANDLE_VERSION, Some(version));
                }
                r.map_err(|e| e.to_string())
            },
            move |r| {
                let Some(t) = weak.upgrade() else { return };
                match r {
                    Ok(Some(h)) => t.toast(&format!("Your handle: {h}")),
                    Ok(None) => t.toast("Handle removed; it stops working within the hour"),
                    Err(e) => t.toast(&format!("Couldn't make that handle: {e}")),
                }
                prefs.close();
                t.preferences();
            },
        );
    }

    fn preferences(self: &Rc<Self>) {
        let d = adw::PreferencesDialog::new();
        d.set_title("Preferences");
        let page = adw::PreferencesPage::new();
        let privacy = adw::PreferencesGroup::builder()
            .title("Metadata protection")
            .description("All on unless you switch them off, but for hiding when you send, which slows messages down.")
            .build();
        let toggle = |group: &adw::PreferencesGroup, key: &'static str, title: &str, sub: &str| {
            let row = adw::SwitchRow::builder()
                .title(title)
                .subtitle(sub)
                .active(self.core.settings().flag(key))
                .build();
            let core = self.core.clone();
            row.connect_active_notify(move |r| {
                core.settings().set_flag(key, r.is_active());
                let core = core.clone();
                ui::bg_quiet(move || core.apply_privacy());
            });
            group.add(&row);
        };
        toggle(
            &privacy,
            settings::COVER,
            "Cover traffic",
            "Each session sends a padded frame every 2 s (10 s on metered networks), so an observer can't tell when you're idle. With \u{201c}Hide when I send\u{201d}, not when you send either",
        );
        toggle(
            &privacy,
            settings::PACE,
            "Hide when I send",
            "With cover traffic, messages wait for its next beat, so sending looks like idling. Off, they go at once and arrive faster, but an observer can see when you send.",
        );
        toggle(
            &privacy,
            settings::ONION,
            "Onion routing first",
            "Contacts are reached through two-relay onion circuits when approved relays allow",
        );
        toggle(
            &privacy,
            settings::STRIP,
            "Remove photo metadata",
            "Photos are sent without location, camera or time details",
        );
        toggle(
            &privacy,
            settings::AUTO_FETCH,
            "Get photos from my other devices automatically",
            "Photos, voice and video messages up to 30 days old, on unmetered networks. Sensitive and disappearing ones only when you click them.",
        );
        toggle(
            &privacy,
            settings::REACH,
            "Reach contacts over the internet",
            "Strangers in the public DHT see this computer's IP address, not who you talk to",
        );
        page.add(&privacy);
        page.add(&self.nearby_group());

        let relays = adw::PreferencesGroup::builder()
            .title("Volunteer relays")
            .description(
                "When your contacts can't relay for you, circuits can go through volunteers \
                 listed by relay directories you subscribe to.",
            )
            .build();
        toggle(
            &relays,
            settings::VOLUNTEERS,
            "Route through volunteer relays",
            "Each hop is paid with an anonymous token; no relay learns who you are",
        );
        let meeting = adw::SwitchRow::builder()
            .title("I'm behind a VPN")
            .subtitle(
                "Keep a meeting point at a volunteer relay, so contacts reach you whatever NAT \
                 either of you is behind. The relay sees this computer's address, not who you \
                 talk to. Without it, one opens only when the network looks like it needs one.",
            )
            .active(self.core.settings().opted_in(settings::MEETING))
            .build();
        let core = self.core.clone();
        meeting.connect_active_notify(move |r| {
            core.settings().set_flag(settings::MEETING, r.is_active());
            let core = core.clone();
            ui::bg_quiet(move || core.apply_privacy());
        });
        relays.add(&meeting);
        let dirs = adw::ActionRow::builder()
            .title("Relay directories")
            .subtitle(format!(
                "{} subscribed · {} relays usable",
                self.core.main.directories().len(),
                self.core.main.volunteer_relay_count()
            ))
            .activatable(true)
            .build();
        dirs.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
        let weak = Rc::downgrade(self);
        dirs.connect_activated(move |_| {
            if let Some(t) = weak.upgrade() {
                t.directories();
            }
        });
        relays.add(&dirs);
        // Serving strangers: the main identity only, off until chosen.
        let volunteer = adw::ActionRow::builder()
            .title("Volunteer as a relay")
            .subtitle(self.volunteer_state())
            .activatable(true)
            .build();
        volunteer.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
        let weak = Rc::downgrade(self);
        volunteer.connect_activated(move |row| {
            if let Some(t) = weak.upgrade() {
                t.volunteer_dialog(row);
            }
        });
        relays.add(&volunteer);
        let serve = adw::ActionRow::builder()
            .title("Run a relay directory")
            .subtitle(self.directory_state())
            .activatable(true)
            .build();
        serve.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
        let weak = Rc::downgrade(self);
        serve.connect_activated(move |row| {
            if let Some(t) = weak.upgrade() {
                t.directory_server_dialog(row);
            }
        });
        relays.add(&serve);
        page.add(&relays);

        // A handle people can type to find us (Appendix S).
        let handle_group = adw::PreferencesGroup::builder()
            .title("Your handle")
            .description(
                "People who have your handle can find you by typing it into “Add a contact”, \
                 without an invite. A code made from your key follows the name, so no one else \
                 can take it. Anyone with it can write to you (as a message request) and learn \
                 this computer's IP address. Needs internet reachability.",
            )
            .build();
        let current = self.core.main.own_handle();
        let handle_row = adw::ActionRow::builder()
            .title(current.as_deref().unwrap_or("No handle"))
            .subtitle(if current.is_some() {
                "Give it to people you want to find you"
            } else {
                "Off"
            })
            .build();
        if let Some(h) = current.clone() {
            let copy = gtk::Button::from_icon_name("edit-copy-symbolic");
            copy.set_valign(gtk::Align::Center);
            copy.set_tooltip_text(Some("Copy"));
            let weak = Rc::downgrade(self);
            copy.connect_clicked(move |b| {
                b.clipboard().set_text(&h);
                if let Some(t) = weak.upgrade() {
                    t.toast("Handle copied");
                }
            });
            handle_row.add_suffix(&copy);
        }
        handle_group.add(&handle_row);
        let name_row = adw::EntryRow::builder()
            .title("Name")
            .text(
                self.core
                    .settings()
                    .text(settings::HANDLE_NAME)
                    .unwrap_or(""),
            )
            .show_apply_button(true)
            .build();
        let (weak, dd) = (Rc::downgrade(self), d.clone());
        name_row.connect_apply(move |r| {
            if let Some(t) = weak.upgrade() {
                let v = t
                    .core
                    .settings()
                    .number(settings::HANDLE_VERSION)
                    .unwrap_or(0);
                t.set_handle(&dd, r.text().trim().to_owned(), v);
            }
        });
        handle_group.add(&name_row);
        if current.is_some() {
            let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            buttons.set_margin_top(8);
            let renew = gtk::Button::with_label("New code");
            renew.set_tooltip_text(Some("The old handle stops working within the hour"));
            let (weak, dd) = (Rc::downgrade(self), d.clone());
            renew.connect_clicked(move |_| {
                if let Some(t) = weak.upgrade() {
                    let (name, v) = {
                        let s = t.core.settings();
                        (
                            s.text(settings::HANDLE_NAME).unwrap_or("").to_owned(),
                            s.number(settings::HANDLE_VERSION).unwrap_or(0),
                        )
                    };
                    t.set_handle(&dd, name, v + 1);
                }
            });
            let remove = gtk::Button::with_label("Remove");
            remove.add_css_class("destructive-action");
            let (weak, dd) = (Rc::downgrade(self), d.clone());
            remove.connect_clicked(move |_| {
                if let Some(t) = weak.upgrade() {
                    t.set_handle(&dd, String::new(), 0);
                }
            });
            buttons.append(&renew);
            buttons.append(&remove);
            handle_group.add(&buttons);
        }
        page.add(&handle_group);

        // A new invite key (Appendix S): old links stop finding us via the DHT.
        let invites = adw::PreferencesGroup::builder()
            .title("Invite links")
            .description(
                "Invite links carry a key that finds this computer across the internet. \
                 Resetting it makes the links you've shared stop finding it there. They still \
                 work at the addresses they carry while this computer is there. Contacts you've \
                 already added aren't affected.",
            )
            .build();
        let reset = adw::ActionRow::builder()
            .title("Reset invite links")
            .subtitle("Then make a new invite to share")
            .activatable(true)
            .build();
        reset.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
        let (weak, dd) = (Rc::downgrade(self), d.clone());
        reset.connect_activated(move |_| {
            let weak = weak.clone();
            ui::confirm(
                &dd,
                "Reset invite links?",
                "Invite links you've shared stop finding this computer across the internet. \
                 Someone on the same network could still use one.",
                "Reset",
                true,
                move || {
                    if let Some(t) = weak.upgrade() {
                        t.core.main.reset_invites();
                        t.toast("Invite links reset: make a new invite to share");
                    }
                },
            );
        });
        invites.add(&reset);
        page.add(&invites);

        // A relay node of your own (docs/relay-node.md), kept connected.
        let always = adw::PreferencesGroup::builder()
            .title("Always-on relay")
            .description(
                "A contact that is always reachable, such as a relay node you run on a server. \
                 This computer keeps a session with it, so contacts who use it too can reach \
                 you through it wherever you both are.",
            )
            .build();
        let candidates: Vec<(String, String)> = self
            .core
            .main
            .contacts()
            .into_iter()
            .filter(|c| c.mutually_approved && !c.blocked)
            .map(|c| {
                let name = c
                    .name
                    .clone()
                    .unwrap_or_else(|| core::short(&c.fingerprint));
                (c.fingerprint, name)
            })
            .collect();
        let mut names = vec!["None"];
        names.extend(candidates.iter().map(|(_, n)| n.as_str()));
        let current = self
            .core
            .settings()
            .text(settings::ANCHOR)
            .map(str::to_owned);
        let relay = adw::ComboRow::builder()
            .title("Keep connected")
            .subtitle(match &current {
                None => "Off",
                Some(_) if self.core.main.anchor_connected() => "Connected",
                Some(_) => "Not connected right now",
            })
            .model(&gtk::StringList::new(&names))
            .build();
        relay.set_selected(
            current
                .and_then(|fp| candidates.iter().position(|(f, _)| *f == fp))
                .and_then(|i| u32::try_from(i + 1).ok())
                .unwrap_or(0),
        );
        let core = self.core.clone();
        relay.connect_selected_notify(move |r| {
            let fp = (r.selected() as usize)
                .checked_sub(1)
                .and_then(|i| candidates.get(i))
                .map_or("", |(f, _)| f.as_str());
            core.settings().set_text(settings::ANCHOR, fp);
            let core = core.clone();
            ui::bg_quiet(move || core.apply_privacy());
        });
        always.add(&relay);
        page.add(&always);

        // Kernel WireGuard to approved contacts (Appendix D).
        let conf = self.core.wireguard_conf();
        let tunnels = adw::PreferencesGroup::builder()
            .title("WireGuard tunnels")
            .description(format!(
                "Each mutually approved contact who turns tunnels on too is reachable at their \
                 overlay address, for apps like ssh. Threnody keeps {} current; bring it up \
                 with “sudo wg-quick up {}”. Tunnels come back by themselves after a restart; \
                 turning this off deletes their keys from this computer.",
                conf.display(),
                conf.display()
            ))
            .build();
        let peers = self.core.main.tunnel_peers().len();
        let row = adw::SwitchRow::builder()
            .title("Offer tunnels")
            .subtitle(match (self.core.main.tunnel_port().is_some(), peers) {
                (false, _) => "Off".to_owned(),
                (true, 1) => "On: a tunnel with 1 contact".to_owned(),
                (true, n) => format!("On: tunnels with {n} contacts"),
            })
            .active(self.core.settings().opted_in(settings::TUNNELS))
            .build();
        let core = self.core.clone();
        row.connect_active_notify(move |r| {
            core.settings().set_flag(settings::TUNNELS, r.is_active());
            let core = core.clone();
            ui::bg_quiet(move || core.apply_privacy());
        });
        tunnels.add(&row);
        page.add(&tunnels);

        let messages = adw::PreferencesGroup::builder().title("Messages").build();
        let timers: Vec<&str> = settings::TIMERS.iter().map(|(l, _)| *l).collect();
        let timer = adw::ComboRow::builder()
            .title("Default disappearing timer")
            .subtitle("For chats that haven't chosen their own")
            .model(&gtk::StringList::new(&timers))
            .build();
        let current = self.core.settings().number(settings::TIMER);
        timer.set_selected(
            u32::try_from(
                settings::TIMERS
                    .iter()
                    .position(|(_, s)| *s == current)
                    .unwrap_or(0),
            )
            .unwrap_or(0),
        );
        let core = self.core.clone();
        timer.connect_selected_notify(move |r| {
            let secs = settings::TIMERS[r.selected() as usize].1;
            core.settings().set_number(settings::TIMER, secs);
            let core = core.clone();
            ui::bg_quiet(move || core.apply_privacy());
        });
        messages.add(&timer);
        toggle(
            &messages,
            settings::PRIVATE_NOTIFICATIONS,
            "Private notifications",
            "Notifications say only “New message”, without sender or text",
        );
        toggle(
            &messages,
            settings::SEND_READ,
            "Send read receipts",
            "When you open a chat, the sender learns you've displayed their messages",
        );
        toggle(
            &messages,
            settings::SEND_TYPING,
            "Send typing indicators",
            "Contacts see “…” while you write to them",
        );
        // Off until chosen, unlike the switches above: it tells GIPHY things.
        let giphy = adw::SwitchRow::builder()
            .title("GIF search with GIPHY")
            .subtitle(
                "GIPHY sees your searches and this computer's IP address, not who you send GIFs to",
            )
            .active(self.core.settings().opted_in(settings::GIPHY))
            .build();
        let core = self.core.clone();
        giphy.connect_active_notify(move |r| {
            core.settings().set_flag(settings::GIPHY, r.is_active());
        });
        messages.add(&giphy);
        toggle(
            &messages,
            settings::BACKGROUND,
            "Keep running when closed",
            "Closing the window keeps you reachable; quit from the menu",
        );
        let login = adw::SwitchRow::builder()
            .title("Start when you log in")
            .subtitle("Opens in the background, so contacts can reach you before you open it")
            .active(self.core.settings().flag(settings::START_AT_LOGIN))
            .build();
        let this = Rc::downgrade(self);
        login.connect_active_notify(move |r| {
            let on = r.is_active();
            let Some(this) = this.upgrade() else { return };
            this.core.settings().set_flag(settings::START_AT_LOGIN, on);
            if let Err(e) = crate::autostart::set(on) {
                this.toast(&format!("Couldn't change starting at login: {e}"));
            }
        });
        messages.add(&login);
        page.add(&messages);
        page.add(&crate::backup::group(self));
        page.add(&crate::lock::group(self));
        page.add(&crate::lock::danger_group(self));
        d.add(&page);
        d.present(Some(&self.window));
    }

    /// Bluetooth and Wi-Fi Direct, for the main identity: off until
    /// chosen (they show this computer's presence on radios), and applied
    /// off the GTK thread, since starting Bluetooth can take seconds.
    fn nearby_group(self: &Rc<Self>) -> adw::PreferencesGroup {
        let nearby = adw::PreferencesGroup::builder()
            .title("Nearby")
            .description("Off until you switch them on. Anonymous identities never use them.")
            .build();
        const BT_SUB: &str = "Advertise a private beacon only approved contacts recognise, \
                              and connect to them nearby without a network";
        let bt = adw::SwitchRow::builder()
            .title("Bluetooth")
            .subtitle(BT_SUB)
            .active(self.core.settings().opted_in(settings::BLUETOOTH))
            .build();
        let wd = adw::SwitchRow::builder()
            .title("Join Wi-Fi Direct links")
            .subtitle(
                "When a nearby approved contact offers a faster link you asked for, this \
                 computer's Wi-Fi leaves its network to join it, through NetworkManager, and \
                 returns when the link ends",
            )
            .active(self.core.settings().opted_in(settings::WIFI_DIRECT))
            .build();
        // The subtitle says how Bluetooth is once a start or stop is done.
        let state = {
            let bt = bt.downgrade();
            move |(running, error): (bool, Option<String>)| {
                let Some(bt) = bt.upgrade() else { return };
                bt.set_subtitle(&match (bt.is_active(), running, error) {
                    (false, _, _) => BT_SUB.to_owned(),
                    (true, true, _) => "On".to_owned(),
                    // BlueZ errors are text, not markup.
                    (true, false, Some(e)) => {
                        format!("Couldn't start: {}", glib::markup_escape_text(&e))
                    }
                    (true, false, None) => "Starting…".to_owned(),
                });
            }
        };
        let apply = {
            let core = self.core.clone();
            move |state: Box<dyn FnOnce((bool, Option<String>))>| {
                let core = core.clone();
                bg(
                    move || {
                        core.apply_radio();
                        (core.main.bluetooth_running(), core.main.bluetooth_error())
                    },
                    state,
                );
            }
        };
        {
            let main = self.core.main.clone();
            state((main.bluetooth_running(), main.bluetooth_error()));
        }
        // Over Bluetooth this computer answers only contacts that show who
        // they are first: connecting to someone new needs this, for a while.
        let open = adw::SwitchRow::builder()
            .title("Let anyone nearby connect for 5 minutes")
            .subtitle(
                "For adding someone new over Bluetooth or the local network.                  Whoever connects meanwhile learns who this computer is",
            )
            .active(false)
            .build();
        {
            let main = self.core.main.clone();
            let off_later: Rc<RefCell<Option<glib::SourceId>>> = Rc::default();
            open.connect_active_notify(move |r| {
                if let Some(id) = off_later.borrow_mut().take() {
                    id.remove();
                }
                let secs = if r.is_active() {
                    NEARBY_DISCOVERABLE_S
                } else {
                    0
                };
                let m = main.clone();
                bg(move || m.set_discoverable(secs), |()| {});
                if r.is_active() {
                    let r = r.downgrade();
                    let slot = off_later.clone();
                    let id =
                        glib::timeout_add_seconds_local_once(NEARBY_DISCOVERABLE_S, move || {
                            slot.borrow_mut().take();
                            if let Some(r) = r.upgrade() {
                                r.set_active(false);
                            }
                        });
                    *off_later.borrow_mut() = Some(id);
                }
            });
        }
        for (row, key) in [(&bt, settings::BLUETOOTH), (&wd, settings::WIFI_DIRECT)] {
            let (core, apply, state) = (self.core.clone(), apply.clone(), state.clone());
            row.connect_active_notify(move |r| {
                core.settings().set_flag(key, r.is_active());
                if key == settings::BLUETOOTH {
                    state((false, None));
                }
                apply(Box::new(state.clone()));
            });
            nearby.add(row);
        }
        nearby.add(&open);
        nearby
    }

    fn diagnostics(self: &Rc<Self>) {
        let d = adw::Dialog::builder()
            .title("Diagnostics")
            .content_width(640)
            .content_height(520)
            .build();
        let info = gtk::Box::new(gtk::Orientation::Vertical, 4);
        info.set_margin_start(12);
        info.set_margin_end(12);
        info.set_margin_top(6);
        let core = &self.core;
        let sealed =
            threnody_ffi::identity_is_sealed(core.home.display().to_string()).unwrap_or(false);
        for line in [
            format!("Device {}", core.main.device_fingerprint()),
            format!("Account {}", core.main.account_fingerprint()),
            format!("Data {}", core.home.display()),
            format!(
                "Identity key {}",
                if sealed {
                    "sealed (system keyring or passphrase)"
                } else {
                    "stored unprotected"
                }
            ),
            format!(
                "Listening on port {}{}",
                core.port,
                Core::lan_ip()
                    .map(|ip| format!(" · {ip}"))
                    .unwrap_or_default()
            ),
        ] {
            let l = ui::label(&line, &["caption", "monospace"]);
            l.set_selectable(true);
            info.append(&l);
        }
        let reach = ui::label("", &["caption", "dim-label"]);
        info.append(&reach);
        info.append(&self.radio_tools());
        let c = core.clone();
        let r = reach.clone();
        bg(
            move || c.main.reachability(),
            move |ri| {
                r.set_label(&if !ri.enabled {
                    "Internet reachability off".into()
                } else {
                    format!(
                        "Internet: {}{}{}",
                        if ri.online {
                            "in the DHT"
                        } else {
                            "not in the DHT yet"
                        },
                        if ri.addresses.is_empty() {
                            String::new()
                        } else {
                            format!(" · {}", ri.addresses.join(", "))
                        },
                        if ri.symmetric {
                            " · symmetric NAT"
                        } else {
                            ""
                        }
                    )
                });
            },
        );
        let buf = gtk::TextBuffer::new(None);
        buf.set_text(&core.log_text());
        let text = gtk::TextView::builder()
            .buffer(&buf)
            .editable(false)
            .monospace(true)
            .wrap_mode(gtk::WrapMode::WordChar)
            .top_margin(8)
            .bottom_margin(8)
            .left_margin(12)
            .right_margin(12)
            .build();
        let scroll = gtk::ScrolledWindow::builder()
            .child(&text)
            .vexpand(true)
            .build();
        let b = gtk::Box::new(gtk::Orientation::Vertical, 6);
        b.append(&info);
        b.append(&scroll);
        let view = adw::ToolbarView::new();
        view.add_top_bar(&adw::HeaderBar::new());
        view.set_content(Some(&b));
        d.set_child(Some(&view));
        *self.log.borrow_mut() = Some(buf);
        let weak = Rc::downgrade(self);
        d.connect_closed(move |_| {
            if let Some(t) = weak.upgrade() {
                *t.log.borrow_mut() = None;
            }
        });
        d.present(Some(&self.window));
    }

    /// Diagnostics' Bluetooth and Wi-Fi Direct tools (main identity), as
    /// Android's log screen and the CLI's `/ble` have: a status line, a
    /// scan with Connect per device found, and Leave Wi-Fi Direct.
    fn radio_tools(self: &Rc<Self>) -> gtk::Box {
        let b = gtk::Box::new(gtk::Orientation::Vertical, 4);
        let main = &self.core.main;
        let status = ui::label(
            &match (main.bluetooth_running(), main.bluetooth_error()) {
                (true, _) => "Bluetooth: on".to_owned(),
                (false, Some(e)) if self.core.settings().opted_in(settings::BLUETOOTH) => {
                    format!("Bluetooth: {e}")
                }
                _ => "Bluetooth: off".to_owned(),
            },
            &["caption", "dim-label"],
        );
        status.set_halign(gtk::Align::Start);
        b.append(&status);
        let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let scan = gtk::Button::with_label("Scan Bluetooth");
        let leave = gtk::Button::with_label("Leave Wi-Fi Direct");
        buttons.append(&scan);
        buttons.append(&leave);
        b.append(&buttons);
        let found = gtk::ListBox::new();
        found.add_css_class("boxed-list");
        found.set_selection_mode(gtk::SelectionMode::None);
        found.set_visible(false);
        b.append(&found);

        let weak = Rc::downgrade(self);
        let list = found.clone();
        scan.connect_clicked(move |btn| {
            let Some(this) = weak.upgrade() else { return };
            btn.set_sensitive(false);
            btn.set_label("Scanning…");
            let (core, weak, list, btn) = (
                this.core.clone(),
                Rc::downgrade(&this),
                list.clone(),
                btn.clone(),
            );
            bg(
                move || core.main.bluetooth_scan(8),
                move |r| {
                    btn.set_sensitive(true);
                    btn.set_label("Scan Bluetooth");
                    let Some(this) = weak.upgrade() else { return };
                    while let Some(child) = list.first_child() {
                        list.remove(&child);
                    }
                    let devices = match r {
                        Ok(d) => d,
                        Err(e) => {
                            this.toast(&format!("Couldn't scan: {e}"));
                            return;
                        }
                    };
                    if devices.is_empty() {
                        this.toast("No Threnody devices nearby");
                    }
                    list.set_visible(!devices.is_empty());
                    for dev in devices {
                        // Any nearby device picks its advertised name.
                        let row = adw::ActionRow::builder()
                            .title(glib::markup_escape_text(&dev.address))
                            .subtitle(glib::markup_escape_text(&format!(
                                "psm {} · rssi {} · {}",
                                dev.psm,
                                dev.rssi.map_or("?".into(), |r| r.to_string()),
                                dev.name.as_deref().unwrap_or("-")
                            )))
                            .build();
                        let connect = gtk::Button::with_label("Connect");
                        connect.set_valign(gtk::Align::Center);
                        let weak = Rc::downgrade(&this);
                        connect.connect_clicked(move |_| {
                            let Some(this) = weak.upgrade() else { return };
                            let (a, r, psm) = (dev.address.clone(), dev.random, dev.psm);
                            this.run(
                                None,
                                "connect over Bluetooth",
                                move |n| n.bluetooth_connect(a, r, psm).map(|_| ()),
                                Some("Connected".into()),
                            );
                        });
                        row.add_suffix(&connect);
                        list.append(&row);
                    }
                },
            );
        });
        let weak = Rc::downgrade(self);
        leave.connect_clicked(move |_| {
            let Some(this) = weak.upgrade() else { return };
            let (core, weak) = (this.core.clone(), Rc::downgrade(&this));
            bg(
                move || core.main.leave_wifi_direct(),
                move |n| {
                    if let Some(t) = weak.upgrade() {
                        t.toast(&match n {
                            0 => "No Wi-Fi Direct group joined".to_owned(),
                            n => format!("Left {n} Wi-Fi Direct group(s)"),
                        });
                    }
                },
            );
        });
        b
    }

    fn about(self: &Rc<Self>) {
        let a = adw::AboutDialog::builder()
            .application_name("Threnody")
            .application_icon(crate::APP_ID)
            .version(env!("CARGO_PKG_VERSION"))
            .comments("Encrypted, metadata-resistant messaging with post-quantum hybrid cryptography.\n\nNot audited: don't rely on it for real-world safety yet.")
            .website("https://github.com/larrydewey/threnody")
            .license_type(gtk::License::MitX11)
            .build();
        a.present(Some(&self.window));
    }

    // ----- Relay directories and credentials -----

    fn directories(self: &Rc<Self>) {
        let d = adw::Dialog::builder()
            .title("Relay directories")
            .content_width(560)
            .content_height(480)
            .build();
        let page = adw::PreferencesPage::new();
        let list = adw::PreferencesGroup::builder()
            .description(
                "A directory lists volunteer relays and gives out anonymous tokens to pay them. \
                 Subscribing shows it this computer's address, never who you are. A relay is used \
                 only if enough of your directories list it.",
            )
            .build();
        let dirs = self.core.main.directories();
        if dirs.is_empty() {
            list.add(
                &adw::ActionRow::builder()
                    .title("No directories yet")
                    .build(),
            );
        }
        for dir in dirs {
            let until = dir
                .valid_until_ms
                .map_or("no relay list yet".to_owned(), |t| {
                    format!("valid until {}", ui::time_label(t))
                });
            let row = adw::ActionRow::builder()
                .title(format!("Directory {}", dir.id))
                .subtitle(format!(
                    "{} relays · {} tokens · {until}",
                    dir.relays, dir.tokens
                ))
                .build();
            let remove = gtk::Button::from_icon_name("user-trash-symbolic");
            remove.add_css_class("flat");
            remove.set_valign(gtk::Align::Center);
            remove.set_tooltip_text(Some("Unsubscribe"));
            let (core, id, dd) = (self.core.clone(), dir.id_hex.clone(), d.clone());
            remove.connect_clicked(move |_| {
                let (core, id) = (core.clone(), id.clone());
                ui::bg_quiet(move || core.unsubscribe_directory(&id));
                dd.close();
            });
            row.add_suffix(&remove);
            list.add(&row);
        }
        page.add(&list);
        let add = adw::PreferencesGroup::builder().title("Subscribe").build();
        let entry = adw::EntryRow::builder()
            .title("threnody-dir://…")
            .show_apply_button(true)
            .build();
        let weak = Rc::downgrade(self);
        let dd = d.clone();
        // Typing a link and applying it is the confirmation: no second
        // question. Only directory links belong here.
        entry.connect_apply(move |e| {
            let Some(this) = weak.upgrade() else { return };
            let text = e.text().trim().to_owned();
            if text.is_empty() {
                return;
            }
            match threnody_ffi::classify_link(text) {
                Some(info) if info.kind == LinkKind::Directory => {
                    dd.close();
                    this.subscribe(info.link);
                }
                _ => this.toast("That isn't a threnody-dir:// link"),
            }
        });
        add.add(&entry);
        let scan = adw::ActionRow::builder()
            .title("Scan a QR code")
            .activatable(true)
            .build();
        scan.add_prefix(&gtk::Image::from_icon_name("threnody-qr-symbolic"));
        let (weak, dd) = (Rc::downgrade(self), d.clone());
        scan.connect_activated(move |_| {
            dd.close();
            if let Some(this) = weak.upgrade() {
                this.scan();
            }
        });
        add.add(&scan);
        page.add(&add);
        let view = adw::ToolbarView::new();
        view.add_top_bar(&adw::HeaderBar::new());
        view.set_content(Some(&page));
        d.set_child(Some(&view));
        d.present(Some(&self.window));
    }

    // ----- Volunteering and running a directory -----

    /// As markup, for a row's subtitle: the note can quote a directory's
    /// reason for refusing.
    fn volunteer_state(&self) -> String {
        glib::markup_escape_text(&self.volunteer_text()).to_string()
    }

    fn volunteer_text(&self) -> String {
        let main = &self.core.main;
        let saved = self
            .core
            .settings()
            .text(settings::VOLUNTEER_ADDRS)
            .map(str::to_owned);
        match (main.volunteering(), saved, self.core.volunteer_note()) {
            (true, _, Some(note)) => note,
            (true, Some(a), None) => format!("On at {}", a.replace(',', ", ")),
            (true, None, None) => "On".into(),
            (false, ..) => "Off".into(),
        }
    }

    /// As markup, for a row's subtitle.
    fn directory_state(&self) -> String {
        glib::markup_escape_text(&self.directory_text()).to_string()
    }

    fn directory_text(&self) -> String {
        if !self.core.main.serving_directory() {
            return "Off".into();
        }
        let relays = self.core.main.directory_relays().len();
        match self.core.settings().text(settings::DIRECTORY_ADDR) {
            Some(a) => format!("Serving at {a} · {relays} relays"),
            None => format!("Serving · {relays} relays"),
        }
    }

    /// Fills `entry` with the saved addresses, else with a suggestion from
    /// reachability (fetched off the GTK thread).
    fn prefill_address(&self, entry: &adw::EntryRow, saved: Option<String>) {
        if let Some(a) = saved {
            entry.set_text(&a.replace(',', ", "));
            return;
        }
        let (core, entry) = (self.core.clone(), entry.downgrade());
        bg(
            move || core.suggested_public_addr(),
            move |a| {
                if let (Some(e), Some(a)) = (entry.upgrade(), a)
                    && e.text().is_empty()
                {
                    e.set_text(&a);
                }
            },
        );
    }

    fn volunteer_dialog(self: &Rc<Self>, row: &adw::ActionRow) {
        let d = adw::Dialog::builder()
            .title("Volunteer as a relay")
            .content_width(560)
            .build();
        let page = adw::PreferencesPage::new();
        let group = adw::PreferencesGroup::builder()
            .description(format!(
                "Strangers' onion circuits pass through this computer, paid with anonymous \
                 tokens. Directories you subscribe to list this computer's identity with this \
                 address. Needs a public address that reaches port {}, TCP and UDP.",
                self.core.port
            ))
            .build();
        let entry = adw::EntryRow::builder()
            .title("Public address (host:port, comma-separated)")
            .build();
        let saved = self
            .core
            .settings()
            .text(settings::VOLUNTEER_ADDRS)
            .map(str::to_owned);
        self.prefill_address(&entry, saved);
        group.add(&entry);
        if self.core.main.directories().is_empty() {
            group.add(
                &adw::ActionRow::builder()
                    .title("Subscribe to a directory to be listed")
                    .subtitle("Preferences → Relay directories")
                    .build(),
            );
        }
        let state = adw::ActionRow::builder()
            .title("Now")
            .subtitle(self.volunteer_state())
            .build();
        group.add(&state);
        let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        buttons.set_halign(gtk::Align::End);
        buttons.set_margin_top(12);
        let stop = gtk::Button::with_label("Stop");
        let start = gtk::Button::with_label("Start");
        start.add_css_class("suggested-action");
        stop.set_sensitive(self.core.main.volunteering());
        buttons.append(&stop);
        buttons.append(&start);
        group.add(&buttons);
        page.add(&group);

        let done = {
            let (weak, row, d) = (Rc::downgrade(self), row.clone(), d.clone());
            move |r: Result<Vec<String>, String>| {
                let Some(t) = weak.upgrade() else { return };
                match r {
                    Ok(a) if a.is_empty() => t.toast("Stopped volunteering"),
                    Ok(_) => t.toast(
                        "Volunteering; directories list this computer once it proves reachable",
                    ),
                    Err(e) => {
                        t.toast(&format!("Couldn't volunteer: {e}"));
                        return;
                    }
                }
                row.set_subtitle(&t.volunteer_state());
                d.close();
            }
        };
        let (core, e, done2) = (self.core.clone(), entry.clone(), done.clone());
        start.connect_clicked(move |_| {
            let (core, text) = (core.clone(), e.text().to_string());
            bg(move || core.set_volunteer(Some(&text)), done2.clone());
        });
        let core = self.core.clone();
        stop.connect_clicked(move |_| {
            let core = core.clone();
            bg(move || core.set_volunteer(None), done.clone());
        });
        let view = adw::ToolbarView::new();
        view.add_top_bar(&adw::HeaderBar::new());
        view.set_content(Some(&page));
        d.set_child(Some(&view));
        d.present(Some(&self.window));
    }

    fn directory_server_dialog(self: &Rc<Self>, row: &adw::ActionRow) {
        let d = adw::Dialog::builder()
            .title("Run a relay directory")
            .content_width(600)
            .content_height(560)
            .build();
        let page = adw::PreferencesPage::new();
        let group = adw::PreferencesGroup::builder()
            .description(
                "List volunteer relays that register and prove reachable, and give out anonymous \
                 tokens to pay them. The link you share names this identity and this address.",
            )
            .build();
        let entry = adw::EntryRow::builder()
            .title("Public address (host:port)")
            .build();
        let saved = self
            .core
            .settings()
            .text(settings::DIRECTORY_ADDR)
            .map(str::to_owned);
        self.prefill_address(&entry, saved);
        group.add(&entry);
        let review = adw::SwitchRow::builder()
            .title("Review relays before listing them")
            .subtitle("Protects your users against someone registering many relays at once")
            .active(self.core.settings().flag(settings::DIRECTORY_REVIEW))
            .build();
        group.add(&review);
        let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        buttons.set_halign(gtk::Align::End);
        buttons.set_margin_top(12);
        let serving = self.core.main.serving_directory();
        let stop = gtk::Button::with_label("Stop");
        let start = gtk::Button::with_label(if serving { "Apply" } else { "Start" });
        start.add_css_class("suggested-action");
        stop.set_sensitive(serving);
        buttons.append(&stop);
        buttons.append(&start);
        group.add(&buttons);
        page.add(&group);

        if serving {
            let link_group = adw::PreferencesGroup::builder().title("Link").build();
            match self.core.directory_link() {
                Some(link) => {
                    let show = adw::ActionRow::builder()
                        .title("Show link")
                        .subtitle("Share it with people who should use your directory")
                        .activatable(true)
                        .build();
                    show.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
                    let weak = Rc::downgrade(self);
                    show.connect_activated(move |_| {
                        if let Some(t) = weak.upgrade() {
                            ui::show_code(
                                &t.window,
                                "Relay directory",
                                "Share this link with people who should use your directory.",
                                &link,
                                "",
                                false,
                            );
                        }
                    });
                    link_group.add(&show);
                }
                None => link_group.add(
                    &adw::ActionRow::builder()
                        .title("Set its address above and apply to get its link")
                        .build(),
                ),
            }
            page.add(&link_group);
            let relays = adw::PreferencesGroup::builder()
                .title("Registered relays")
                .description("Clients see only the listed ones.")
                .build();
            let list = self.core.main.directory_relays();
            if list.is_empty() {
                relays.add(&adw::ActionRow::builder().title("None yet").build());
            }
            for r in list {
                let row = adw::ActionRow::builder()
                    .title(core::short(&r.fingerprint))
                    // Relays register their own addresses.
                    .subtitle(glib::markup_escape_text(&format!(
                        "{} · until {}",
                        r.addrs.join(", "),
                        ui::time_label(r.expires_ms)
                    )))
                    .build();
                let listed = gtk::Switch::builder()
                    .active(r.listed)
                    .valign(gtk::Align::Center)
                    .tooltip_text("Listed")
                    .build();
                let (weak, fp) = (Rc::downgrade(self), r.fingerprint.clone());
                listed.connect_state_set(move |_, on| {
                    if let Some(t) = weak.upgrade() {
                        let fp = fp.clone();
                        t.run(
                            None,
                            "change the listing",
                            move |n| n.set_relay_listed(fp, on).map(|_| ()),
                            None,
                        );
                    }
                    glib::Propagation::Proceed
                });
                row.add_suffix(&listed);
                relays.add(&row);
            }
            page.add(&relays);
        }

        let (weak, e, sw, row2, d2) = (
            Rc::downgrade(self),
            entry.clone(),
            review.clone(),
            row.clone(),
            d.clone(),
        );
        start.connect_clicked(move |_| {
            let Some(t) = weak.upgrade() else { return };
            let (core, addr, on) = (t.core.clone(), e.text().to_string(), sw.is_active());
            let (weak, row, d) = (Rc::downgrade(&t), row2.clone(), d2.clone());
            bg(
                move || core.serve_directory(&addr, on),
                move |r| {
                    let Some(t) = weak.upgrade() else { return };
                    match r {
                        Ok(_) => {
                            row.set_subtitle(&t.directory_state());
                            d.close();
                            // Open again, now with its link and relays.
                            t.directory_server_dialog(&row);
                        }
                        Err(e) => t.toast(&format!("Couldn't run the directory: {e}")),
                    }
                },
            );
        });
        let (weak, row, d2) = (Rc::downgrade(self), row.clone(), d.clone());
        stop.connect_clicked(move |_| {
            let Some(t) = weak.upgrade() else { return };
            let (row, d) = (row.clone(), d2.clone());
            ui::confirm(
                &t.window,
                "Stop the directory?",
                "Its clients can't refresh from it any more, and it doesn't start again. \
                 Relays that registered are forgotten.",
                "Stop",
                true,
                {
                    let weak = Rc::downgrade(&t);
                    move || {
                        let Some(t) = weak.upgrade() else { return };
                        let (core, weak, row, d) =
                            (t.core.clone(), Rc::downgrade(&t), row.clone(), d.clone());
                        bg(
                            move || core.stop_directory(),
                            move |()| {
                                if let Some(t) = weak.upgrade() {
                                    row.set_subtitle(&t.directory_state());
                                    t.toast("Stopped the relay directory");
                                }
                                d.close();
                            },
                        );
                    }
                },
            );
        });
        let view = adw::ToolbarView::new();
        view.add_top_bar(&adw::HeaderBar::new());
        view.set_content(Some(&page));
        d.set_child(Some(&view));
        d.present(Some(&self.window));
    }

    fn credentials(self: &Rc<Self>) {
        let core = self.core.clone();
        let weak = Rc::downgrade(self);
        bg(
            move || core.main.credentials(),
            move |creds| {
                let Some(this) = weak.upgrade() else { return };
                let d = adw::Dialog::builder()
                    .title("Credentials")
                    .content_width(520)
                    .content_height(460)
                    .build();
                let page = adw::PreferencesPage::new();
                let group = adw::PreferencesGroup::builder()
                    .description(
                        "Attributes others vouched for. When someone asks, you choose what to prove; \
                         nothing else is shown, and proofs can't be linked to each other.",
                    )
                    .build();
                if creds.is_empty() {
                    group.add(&adw::ActionRow::builder().title("None yet").build());
                }
                for c in creds {
                    let attrs: Vec<String> = c
                        .attributes
                        .iter()
                        .map(|a| format!("{}: {}", a.key, a.value))
                        .collect();
                    let row = adw::ActionRow::builder()
                        .title(glib::markup_escape_text(&c.schema))
                        .subtitle(glib::markup_escape_text(&format!(
                            "{} · from {} · until {}",
                            attrs.join(", "),
                            this.name(None, &c.issuer),
                            expiry_date(c.expires_day)
                        )))
                        .build();
                    let del = gtk::Button::from_icon_name("user-trash-symbolic");
                    del.add_css_class("flat");
                    del.set_valign(gtk::Align::Center);
                    let (core, id, dd) = (this.core.clone(), c.id, d.clone());
                    del.connect_clicked(move |_| {
                        core.main.delete_credential(id);
                        dd.close();
                    });
                    row.add_suffix(&del);
                    group.add(&row);
                }
                page.add(&group);
                let view = adw::ToolbarView::new();
                view.add_top_bar(&adw::HeaderBar::new());
                view.set_content(Some(&page));
                d.set_child(Some(&view));
                d.present(Some(&this.window));
            },
        );
    }

    /// Reviews a credential offer, with its expiry: Later (also Escape)
    /// leaves it waiting.
    pub(crate) fn credential_offer(
        self: &Rc<Self>,
        persona: Option<String>,
        offer: threnody_ffi::CredentialOfferRecord,
    ) {
        let attrs: Vec<String> = offer
            .attributes
            .iter()
            .map(|a| format!("{}: {}", a.key, a.value))
            .collect();
        let d = ui::alert(
            &format!(
                "{} offers you a credential",
                self.title_of(persona.as_deref(), &offer.peer)
            ),
            &format!(
                "{}\n\n{}\n\n{}\n\nKeep it to prove these later, choosing what to show each time.",
                offer.schema,
                attrs.join("\n"),
                expiry_note(offer.expires_day)
            ),
            &[
                ("later", "Later"),
                ("decline", "Decline"),
                ("accept", "Accept"),
            ],
        );
        d.set_response_appearance("accept", adw::ResponseAppearance::Suggested);
        let weak = Rc::downgrade(self);
        d.connect_response(None, move |_, r| {
            let Some(this) = weak.upgrade() else { return };
            let id = offer.id;
            if r == "accept" {
                this.run(
                    persona.clone(),
                    "accept the credential",
                    move |n| n.accept_credential_offer(id),
                    None,
                );
            } else if r == "decline" {
                this.run(
                    persona.clone(),
                    "decline",
                    move |n| n.decline_credential(id),
                    None,
                );
            }
        });
        d.present(Some(&self.window));
    }

    /// Reviews a request to prove something: Later (also Escape) leaves
    /// it waiting, and tells the contact nothing.
    pub(crate) fn credential_ask(
        self: &Rc<Self>,
        persona: Option<String>,
        ask: threnody_ffi::CredentialAskRecord,
    ) {
        let Ok(node) = self.core.node(persona.as_deref()) else {
            return;
        };
        let who = self.title_of(persona.as_deref(), &ask.peer);
        let matching: Vec<threnody_ffi::CredentialRecord> = node
            .credentials()
            .into_iter()
            .filter(|c| c.schema == ask.schema)
            .collect();
        if matching.is_empty() {
            let d = ui::alert(
                &format!("{who} asks for a credential ({})", ask.schema),
                "You don't hold one.",
                &[("later", "Later"), ("decline", "Decline")],
            );
            // Enter mustn't answer for the user.
            d.set_default_response(Some("later"));
            let (id, weak) = (ask.id, Rc::downgrade(self));
            d.connect_response(None, move |_, r| {
                let Some(this) = weak.upgrade() else { return };
                if r == "decline" {
                    this.run(
                        persona.clone(),
                        "decline",
                        move |n| n.decline_credential(id),
                        None,
                    );
                }
            });
            d.present(Some(&self.window));
            return;
        }
        let d = ui::alert(
            &format!("{who} asks you to prove something"),
            &format!(
                "From your {} credential. Choose what to show; nothing else is revealed.",
                ask.schema
            ),
            &[
                ("later", "Later"),
                ("decline", "Decline"),
                ("present", "Prove"),
            ],
        );
        d.set_response_appearance("present", adw::ResponseAppearance::Suggested);
        let b = gtk::Box::new(gtk::Orientation::Vertical, 6);
        let labels: Vec<String> = matching
            .iter()
            .map(|c| {
                format!(
                    "{} from {}",
                    c.schema,
                    self.name(persona.as_deref(), &c.issuer)
                )
            })
            .collect();
        let pick =
            gtk::DropDown::from_strings(&labels.iter().map(String::as_str).collect::<Vec<_>>());
        b.append(&pick);
        // Nothing is shown unless ticked.
        let checks: Vec<(String, gtk::CheckButton)> = ask
            .keys
            .iter()
            .map(|k| {
                let c = gtk::CheckButton::with_label(k);
                b.append(&c);
                (k.clone(), c)
            })
            .collect();
        if ask.keys.is_empty() {
            b.append(&ui::label("Only that you hold one.", &["dim-label"]));
        }
        d.set_extra_child(Some(&b));
        let weak = Rc::downgrade(self);
        d.connect_response(None, move |_, r| {
            let Some(this) = weak.upgrade() else { return };
            let id = ask.id;
            if r == "decline" {
                this.run(
                    persona.clone(),
                    "decline",
                    move |n| n.decline_credential(id),
                    None,
                );
            }
            if r != "present" {
                return;
            }
            let cred = matching[pick.selected() as usize].id;
            let keys: Vec<String> = checks
                .iter()
                .filter(|(_, c)| c.is_active())
                .map(|(k, _)| k.clone())
                .collect();
            this.run(
                persona.clone(),
                "prove it",
                move |n| n.present_credential(id, cred, keys),
                Some("Proof sent".into()),
            );
        });
        d.present(Some(&self.window));
    }

    // ----- Clearing and deleting -----

    pub fn clear_chat(self: &Rc<Self>, c: &Conversation) {
        let group = matches!(c.chat.target, Target::Group(_));
        let body = if group {
            "Its messages are deleted from this device. You stay in the group, and members keep their copies.".to_owned()
        } else {
            format!(
                "Your messages with {} are deleted from all your devices. They stay a contact, \
                 and you can keep talking. They keep their copy.",
                c.title
            )
        };
        let (weak, c2) = (Rc::downgrade(self), c.clone());
        ui::confirm(
            &self.window,
            &format!("Clear chat with {}?", c.title),
            &body,
            "Clear",
            true,
            move || {
                let Some(this) = weak.upgrade() else { return };
                let c = c2.clone();
                this.run(
                    c.chat.persona.clone(),
                    "clear",
                    move |n| match &c.chat.target {
                        Target::Group(g) => n.clear_group_conversation(g.clone()),
                        Target::Contact(_) => n.clear_conversation(c.device.clone()),
                        Target::Note => Ok(()),
                    },
                    None,
                );
            },
        );
    }

    pub fn delete_contact(self: &Rc<Self>, c: &Conversation) {
        let (weak, c2) = (Rc::downgrade(self), c.clone());
        ui::confirm(
            &self.window,
            &format!("Delete {}?", c.title),
            "They leave your contacts and your messages with them are deleted, on all your devices. \
             They keep their copy. If they write again, it arrives as a new message request.",
            "Delete",
            true,
            move || {
                let Some(this) = weak.upgrade() else { return };
                if this
                    .chat
                    .borrow()
                    .as_ref()
                    .is_some_and(|v| v.chat() == c2.chat)
                {
                    this.close_chat();
                }
                let device = c2.device.clone();
                this.run(
                    c2.chat.persona.clone(),
                    "delete",
                    move |n| n.delete_conversation(device),
                    None,
                );
            },
        );
    }
}

/// The clipboard's text, if it offers plain text and holds no more than
/// a link can be. Reads at most [`links::CLIP_READ_MAX`] bytes: another
/// app can put hundreds of MB there.
async fn read_clip(cb: &gtk::gdk::Clipboard) -> Option<String> {
    const TEXT: [&str; 2] = ["text/plain;charset=utf-8", "text/plain"];
    // Another app's clipboard advertises mime types only (no GTypes).
    let formats = cb.formats();
    if !TEXT.iter().any(|m| formats.contain_mime_type(m)) {
        return None;
    }
    let (stream, _) = cb.read_future(&TEXT, glib::Priority::DEFAULT).await.ok()?;
    let read = stream
        .read_all_future(vec![0u8; links::CLIP_READ_MAX], glib::Priority::DEFAULT)
        .await;
    let _ = stream.close_future(glib::Priority::DEFAULT).await;
    match read {
        Ok((buf, n, None)) => links::clip_text(&buf, n),
        _ => None,
    }
}

/// A heading between groups of search results.
fn heading_row(text: &str) -> gtk::ListBoxRow {
    let l = gtk::Label::new(Some(text));
    l.set_xalign(0.0);
    l.add_css_class("heading");
    l.add_css_class("dim-label");
    l.add_css_class("search-heading");
    gtk::ListBoxRow::builder()
        .child(&l)
        .activatable(false)
        .selectable(false)
        .build()
}

fn placeholder() -> adw::StatusPage {
    adw::StatusPage::builder()
        .icon_name(crate::APP_ID)
        .title("Threnody")
        .description("Choose a conversation")
        .build()
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
        .unwrap_or_default()
}

/// A conversation as a string, for actions and notifications.
fn chat_variant(c: &ChatRef) -> String {
    let (kind, key) = match &c.target {
        Target::Contact(k) => ("c", k.as_str()),
        Target::Group(g) => ("g", g.as_str()),
        Target::Note => ("n", ""),
    };
    format!("{}|{kind}|{key}", c.persona.as_deref().unwrap_or(""))
}

fn parse_chat(s: &str) -> Option<ChatRef> {
    let mut parts = s.splitn(3, '|');
    let persona = parts.next()?;
    let kind = parts.next()?;
    let key = parts.next()?.to_owned();
    Some(ChatRef {
        persona: (!persona.is_empty()).then(|| persona.to_owned()),
        target: match kind {
            "g" => Target::Group(key),
            "n" => Target::Note,
            _ => Target::Contact(key),
        },
    })
}

impl App {
    /// The notification ids of every conversation, for withdrawing them.
    pub fn conversation_ids(&self) -> Vec<String> {
        self.convs
            .borrow()
            .iter()
            .map(|c| self.notification_id(&c.chat))
            .collect()
    }
}

/// Something a menu item does to the window.
type AppAction = Box<dyn Fn(&Rc<App>)>;

/// Which conversations the list shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tab {
    All,
    Chats,
    Groups,
    Folder(u64),
    Archived,
}

impl Tab {
    fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Chats => "Chats",
            Self::Groups => "Groups",
            Self::Folder(_) => "Folder",
            Self::Archived => "Archived",
        }
    }

    fn key(self) -> String {
        match self {
            Self::All => "all".into(),
            Self::Chats => "chats".into(),
            Self::Groups => "groups".into(),
            Self::Folder(id) => format!("folder:{id}"),
            Self::Archived => "archived".into(),
        }
    }

    fn from_key(k: Option<&str>) -> Self {
        match k {
            Some("chats") => Self::Chats,
            Some("groups") => Self::Groups,
            Some("archived") => Self::Archived,
            Some(f) if f.starts_with("folder:") => f[7..].parse().map_or(Self::All, Self::Folder),
            _ => Self::All,
        }
    }

    /// For the built-in tabs: whether they show `c`.
    fn has(self, c: &Conversation) -> bool {
        let group = matches!(c.chat.target, Target::Group(_));
        match self {
            Self::Chats => !group,
            Self::Groups => group,
            _ => true,
        }
    }
}

/// The day a credential expires at the end of (days since 1970, UTC).
fn expiry_date(day: u32) -> String {
    glib::DateTime::from_unix_utc(i64::from(day) * 86_400)
        .and_then(|d| d.format("%-d %B %Y"))
        .map(|s| s.to_string())
        .unwrap_or_else(|_| format!("day {day}"))
}

/// An offer's expiry, as the holder should weigh it: every proof shows it,
/// and issuers since 2.0 offer through the end of a month, so a date of
/// its own could set this holder's proofs apart (Appendix O).
fn expiry_note(day: u32) -> String {
    let date = expiry_date(day);
    if threnody_core::credential::end_of_month(day) == day {
        format!("Valid through {date}.")
    } else {
        format!(
            "Valid through {date}. Every proof shows this date, and it isn't the end of a \
             month as most are: it could set your proofs apart from other holders'."
        )
    }
}

/// Whether `target` reads as a handle (`name-code`) rather than a link or
/// an address, as the Android app tells them apart.
fn looks_like_handle(target: &str) -> bool {
    let t = target.trim();
    let t = t.strip_prefix('@').unwrap_or(t);
    let name_then_dash = t.find(['-', ' ']).is_some_and(|i| {
        i > 0
            && t[..i]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    });
    !t.contains("://")
        && !t.contains(':')
        && name_then_dash
        && t.chars().filter(|c| c.is_alphanumeric()).count() >= 9
}

/// What connecting to someone is likely doing `ms` in.
fn connect_stage(ms: u128, handle: bool) -> &'static str {
    match ms {
        ms if ms < 4_000 && !handle => "Trying the addresses in the link…",
        ms if ms < 12_000 => "Looking them up…",
        ms if ms < 45_000 => {
            "Waiting for them to answer. They need Threnody open, or opened in the last few minutes."
        }
        _ => {
            "Still trying, through relays if need be. This can take up to two minutes; \
             you can hide this and their chat opens when they answer."
        }
    }
}

#[cfg(test)]
mod connect_tests {
    use super::*;

    #[test]
    fn handles_and_links_are_told_apart() {
        assert!(looks_like_handle("@alice-7K3QM-2PX9A"));
        assert!(looks_like_handle("alice 7k3qm2px9a"));
        assert!(!looks_like_handle("threnody://ABCDEFGHJK@1.2.3.4:7450"));
        assert!(!looks_like_handle("1.2.3.4:7450"));
        assert!(!looks_like_handle("alice"));
        assert_eq!(connect_stage(0, false), "Trying the addresses in the link…");
        assert_eq!(connect_stage(0, true), "Looking them up…");
        assert!(connect_stage(60_000, true).starts_with("Still trying"));
    }
}

#[cfg(test)]
mod expiry_tests {
    #[test]
    fn offers_say_when_they_expire_and_whether_that_stands_out() {
        // 2025-02-28 ends its month; 2025-02-27 doesn't.
        // (Month names follow the locale.)
        let date = super::expiry_date(20_147);
        assert!(date.starts_with("28 ") && date.ends_with(" 2025"), "{date}");
        assert_eq!(super::expiry_note(20_147), format!("Valid through {date}."));
        assert!(super::expiry_note(20_146).contains("isn't the end of a month"));
    }
}

/// How long "Your invite" keeps the computer discoverable at most (it ends
/// when the dialog closes).
const INVITE_DISCOVERABLE_S: u32 = 15 * 60;
/// How long "Let anyone nearby connect" lasts.
const NEARBY_DISCOVERABLE_S: u32 = 5 * 60;
