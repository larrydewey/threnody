//! Small helpers shared by the window and the chat: running node calls off
//! the main thread, dialogs, QR codes and time formatting.

use adw::prelude::*;
use gtk::{gdk, glib};

/// Runs `work` (blocking node calls) on a worker thread, then `done` with
/// its result on the main thread.
pub fn bg<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
    done: impl FnOnce(T) + 'static,
) {
    glib::spawn_future_local(async move {
        if let Ok(v) = gtk::gio::spawn_blocking(work).await {
            done(v);
        }
    });
}

/// Runs `work` in the background and ignores what it returns.
pub fn bg_quiet(work: impl FnOnce() + Send + 'static) {
    bg(work, |()| {});
}

pub fn label(text: &str, classes: &[&str]) -> gtk::Label {
    let l = gtk::Label::builder()
        .label(text)
        .wrap(true)
        .wrap_mode(gtk::pango::WrapMode::WordChar)
        .xalign(0.0)
        .build();
    for c in classes {
        l.add_css_class(c);
    }
    l
}

/// A dialog with a heading, body and responses (`(id, label)`); the first
/// response is the cancelling one, the last the default.
pub fn alert(heading: &str, body: &str, responses: &[(&str, &str)]) -> adw::AlertDialog {
    let d = adw::AlertDialog::new(Some(heading), Some(body));
    for (id, text) in responses {
        d.add_response(id, text);
    }
    if let Some((first, _)) = responses.first() {
        d.set_close_response(first);
    }
    if let Some((last, _)) = responses.last() {
        d.set_default_response(Some(last));
    }
    d
}

/// Asks a yes-or-no question; `run` happens on `confirm`. `destructive`
/// colours the button red.
pub fn confirm(
    parent: &impl IsA<gtk::Widget>,
    heading: &str,
    body: &str,
    confirm: &str,
    destructive: bool,
    run: impl Fn() + 'static,
) {
    let d = alert(heading, body, &[("cancel", "Cancel"), ("ok", confirm)]);
    d.set_response_appearance(
        "ok",
        if destructive {
            adw::ResponseAppearance::Destructive
        } else {
            adw::ResponseAppearance::Suggested
        },
    );
    d.connect_response(None, move |_, r| {
        if r == "ok" {
            run();
        }
    });
    d.present(Some(parent));
}

/// Asks for one line of text; `run` gets it (trimmed) when confirmed.
pub fn ask_text(
    parent: &impl IsA<gtk::Widget>,
    heading: &str,
    body: &str,
    placeholder: &str,
    initial: &str,
    confirm: &str,
    run: impl Fn(String) + 'static,
) {
    ask_text_with(parent, heading, body, placeholder, initial, confirm, run);
}

/// As [`ask_text`], returning its entry (to fill it in later).
pub fn ask_text_with(
    parent: &impl IsA<gtk::Widget>,
    heading: &str,
    body: &str,
    placeholder: &str,
    initial: &str,
    confirm: &str,
    run: impl Fn(String) + 'static,
) -> gtk::Entry {
    let d = alert(heading, body, &[("cancel", "Cancel"), ("ok", confirm)]);
    d.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
    let entry = gtk::Entry::builder()
        .placeholder_text(placeholder)
        .text(initial)
        .activates_default(true)
        .build();
    d.set_extra_child(Some(&entry));
    let e = entry.clone();
    d.connect_response(None, move |_, r| {
        if r == "ok" {
            run(e.text().trim().to_owned());
        }
    });
    d.present(Some(parent));
    // Grab after presenting; the dialog focuses its default button otherwise.
    let e = entry.clone();
    glib::idle_add_local_once(move || {
        e.grab_focus();
    });
    entry
}

/// Offers a list of choices; `run` gets the chosen index.
pub fn choose(
    parent: &impl IsA<gtk::Widget>,
    heading: &str,
    body: &str,
    options: &[String],
    current: Option<usize>,
    run: impl Fn(usize) + 'static,
) {
    let d = alert(heading, body, &[("cancel", "Cancel")]);
    let list = gtk::ListBox::new();
    list.add_css_class("boxed-list");
    list.set_selection_mode(gtk::SelectionMode::None);
    for (i, o) in options.iter().enumerate() {
        // Options are plain text (often names others chose), and a row
        // reads its title as markup.
        let row = adw::ActionRow::builder()
            .title(glib::markup_escape_text(o))
            .activatable(true)
            .build();
        if current == Some(i) {
            row.add_suffix(&gtk::Image::from_icon_name("object-select-symbolic"));
        }
        list.append(&row);
    }
    let scroller = gtk::ScrolledWindow::builder()
        .child(&list)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .propagate_natural_height(true)
        .max_content_height(420)
        .build();
    d.set_extra_child(Some(&scroller));
    let dd = d.clone();
    list.connect_row_activated(move |_, row| {
        let i = usize::try_from(row.index()).unwrap_or(0);
        dd.close();
        run(i);
    });
    d.present(Some(parent));
}

/// A QR code as a texture, `scale` pixels per module, with a quiet zone.
pub fn qr_texture(text: &str, scale: usize) -> Option<gdk::Texture> {
    let qr = threnody_ffi::qr_matrix(text.to_owned()).ok()?;
    let n = qr.size as usize;
    let quiet = 4;
    let side = (n + 2 * quiet) * scale;
    let mut px = vec![255u8; side * side * 3];
    for y in 0..n {
        for x in 0..n {
            if !qr.dark[y * n + x] {
                continue;
            }
            for dy in 0..scale {
                let row = ((y + quiet) * scale + dy) * side;
                for dx in 0..scale {
                    let i = (row + (x + quiet) * scale + dx) * 3;
                    px[i..i + 3].fill(0);
                }
            }
        }
    }
    let side_i = i32::try_from(side).ok()?;
    Some(
        gdk::MemoryTexture::new(
            side_i,
            side_i,
            gdk::MemoryFormat::R8g8b8,
            &glib::Bytes::from_owned(px),
            side * 3,
        )
        .upcast(),
    )
}

/// Shows a QR code and the text it holds, with a copy button. A `secret`
/// is copied with the hint clipboard managers take to leave it out of their
/// history.
pub fn show_code(
    parent: &impl IsA<gtk::Widget>,
    heading: &str,
    body: &str,
    text: &str,
    caption: &str,
    secret: bool,
) {
    show_code_dialog(parent, heading, body, text, caption, secret);
}

/// [`show_code`], returning the dialog (to act when it closes).
pub fn show_code_dialog(
    parent: &impl IsA<gtk::Widget>,
    heading: &str,
    body: &str,
    text: &str,
    caption: &str,
    secret: bool,
) -> adw::AlertDialog {
    let d = alert(heading, body, &[("close", "Done")]);
    let b = gtk::Box::new(gtk::Orientation::Vertical, 12);
    if let Some(t) = qr_texture(text, 6) {
        let pic = gtk::Picture::for_paintable(&t);
        pic.set_can_shrink(false);
        pic.set_halign(gtk::Align::Center);
        b.append(&pic);
    }
    let link = label(text, &["monospace", "caption"]);
    link.set_selectable(true);
    link.set_xalign(0.5);
    link.set_justify(gtk::Justification::Center);
    b.append(&link);
    let copy = gtk::Button::with_label("Copy");
    copy.set_halign(gtk::Align::Center);
    copy.add_css_class("pill");
    let t = text.to_owned();
    copy.connect_clicked(move |btn| {
        if secret {
            let content = gdk::ContentProvider::new_union(&[
                gdk::ContentProvider::for_value(&t.to_value()),
                gdk::ContentProvider::for_bytes(
                    "x-kde-passwordManagerHint",
                    &glib::Bytes::from_static(b"secret"),
                ),
            ]);
            if btn.clipboard().set_content(Some(&content)).is_err() {
                btn.clipboard().set_text(&t);
            }
        } else {
            btn.clipboard().set_text(&t);
        }
        btn.set_label("Copied");
    });
    b.append(&copy);
    if !caption.is_empty() {
        let c = label(caption, &["dim-label", "caption"]);
        c.set_xalign(0.5);
        c.set_justify(gtk::Justification::Center);
        b.append(&c);
    }
    d.set_extra_child(Some(&b));
    d.present(Some(parent));
    // Not the selectable link: focusing it would select all of it.
    glib::idle_add_local_once(move || {
        copy.grab_focus();
    });
    d
}

/// Opens a file in the app the desktop picks for it; `on_fail` runs if
/// none can, with what to say.
pub fn open_externally(
    window: &impl IsA<gtk::Window>,
    path: &std::path::Path,
    on_fail: impl FnOnce(&str) + 'static,
) {
    // A sealed file goes as a decrypted copy in the scratch directory
    // (`core::plain_path`), deleted on lock and at exit.
    let window: gtk::Window = window.clone().upcast();
    let path = path.to_owned();
    bg(
        move || crate::core::plain_path(&path),
        move |r| {
            let plain = match r {
                Ok(p) => p,
                Err(e) if e.kind() == std::io::ErrorKind::StorageFull => {
                    on_fail("Too large to open from here: save a copy instead");
                    return;
                }
                Err(_) => {
                    on_fail("No application can open this file");
                    return;
                }
            };
            gtk::FileLauncher::new(Some(&gtk::gio::File::for_path(plain))).launch(
                Some(&window),
                gtk::gio::Cancellable::NONE,
                move |r| {
                    if r.is_err() {
                        on_fail("No application can open this file");
                    }
                },
            );
        },
    );
}

/// Asks before a link leaves for the browser: *Open*, *Copy* or *Cancel*.
/// It names the host the link really goes to (in ASCII, so a look-alike
/// shows as punycode).
pub fn confirm_link(window: &adw::ApplicationWindow, url: &str) {
    let goes = threnody_core::find_links(url)
        .first()
        .map(|l| format!("Goes to {}\n\n", l.host))
        .unwrap_or_default();
    let d = alert(
        "Open this link?",
        &format!(
            "{goes}{url}\n\nIt opens in your browser, outside Threnody. The site sees your network address."
        ),
        &[("cancel", "Cancel"), ("copy", "Copy"), ("open", "Open")],
    );
    d.set_response_appearance("open", adw::ResponseAppearance::Suggested);
    let (w, u) = (window.clone(), url.to_owned());
    d.connect_response(None, move |_, r| match r {
        "open" => gtk::UriLauncher::new(&u).launch(Some(&w), gtk::gio::Cancellable::NONE, |_| {}),
        "copy" => w.clipboard().set_text(&u),
        _ => {}
    });
    d.present(Some(window));
}

/// Plays an animated GIF (`data`, in memory) in `pic` (GTK draws only
/// its first frame) while the picture exists; it only advances while it's
/// on screen.
pub fn animate(pic: &gtk::Picture, data: &glib::Bytes) {
    let stream = gtk::gio::MemoryInputStream::from_bytes(data);
    let Ok(anim) =
        gdk::gdk_pixbuf::PixbufAnimation::from_stream(&stream, gtk::gio::Cancellable::NONE)
    else {
        return;
    };
    if anim.is_static_image() {
        return;
    }
    let iter = anim.iter(None);
    let weak = pic.downgrade();
    glib::timeout_add_local(std::time::Duration::from_millis(20), move || {
        let Some(pic) = weak.upgrade() else {
            return glib::ControlFlow::Break;
        };
        if pic.is_mapped() && iter.advance(std::time::SystemTime::now()) {
            pic.set_paintable(Some(&gdk::Texture::for_pixbuf(&iter.pixbuf())));
        }
        glib::ControlFlow::Continue
    });
}

/// Formats a safety number as twelve groups of five digits.
pub fn safety_groups(n: &str) -> String {
    let digits: Vec<char> = n.chars().filter(char::is_ascii_digit).collect();
    digits
        .chunks(5)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .chunks(4)
        .map(|row| row.join("  "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A time for a message: "14:05" today, else "Mon 14:05" or "3 Oct".
pub fn time_label(at_ms: u64) -> String {
    let Ok(t) = glib::DateTime::from_unix_local(i64::try_from(at_ms / 1000).unwrap_or(0)) else {
        return String::new();
    };
    let now = glib::DateTime::now_local().ok();
    let fmt = match now {
        Some(n) if n.ymd() == t.ymd() => "%H:%M",
        Some(n) if n.difference(&t).as_seconds() < 6 * 86_400 => "%a %H:%M",
        Some(n) if n.year() == t.year() => "%-d %b %H:%M",
        _ => "%-d %b %Y",
    };
    t.format(fmt).map(|s| s.to_string()).unwrap_or_default()
}

/// A short time for the conversation list.
pub fn list_time(at_ms: u64) -> String {
    let Ok(t) = glib::DateTime::from_unix_local(i64::try_from(at_ms / 1000).unwrap_or(0)) else {
        return String::new();
    };
    let now = glib::DateTime::now_local().ok();
    let fmt = match now {
        Some(n) if n.ymd() == t.ymd() => "%H:%M",
        Some(n) if n.difference(&t).as_seconds() < 6 * 86_400 => "%a",
        _ => "%-d %b",
    };
    t.format(fmt).map(|s| s.to_string()).unwrap_or_default()
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "kB", "MB", "GB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1000.0 && u < UNITS.len() - 1 {
        v /= 1000.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// A row with a title, a subtitle and a trailing button.
pub fn link_button_row(title: &str, subtitle: &str) -> adw::ActionRow {
    adw::ActionRow::builder()
        .title(glib::markup_escape_text(title))
        .subtitle(glib::markup_escape_text(subtitle))
        .activatable(true)
        .build()
}

/// The terms of a message search, parsed as the node parses them: words
/// and `"quoted phrases"`, lowercased.
pub fn search_terms(query: &str) -> Vec<String> {
    threnody_core::history::Query::new(query).terms().to_vec()
}

/// Lowercases one character at a time, so positions in the result are
/// positions in the original.
fn fold(s: &str) -> Vec<char> {
    s.chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}

/// Pango markup for one line of `text` starting a little before its first
/// match of `terms`, about `width` characters long, every match in bold.
/// None when nothing in `text` matches.
pub fn snippet_markup(text: &str, terms: &[String], width: usize) -> Option<String> {
    /// How much comes before the first match.
    const LEAD: usize = 24;
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let chars: Vec<char> = line.chars().collect();
    let folded = fold(&line);
    let mut found: Vec<(usize, usize)> = Vec::new();
    for t in terms.iter().map(|t| fold(t)) {
        if t.is_empty() {
            continue;
        }
        let mut i = 0;
        while i + t.len() <= folded.len() {
            if folded[i..i + t.len()] == t[..] {
                found.push((i, i + t.len()));
                i += t.len();
            } else {
                i += 1;
            }
        }
    }
    found.sort_unstable();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for (s, e) in found {
        match spans.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => spans.push((s, e)),
        }
    }
    let (first, first_end) = *spans.first()?;
    // Start at a word, if one starts shortly before the match.
    let mut start = first.saturating_sub(LEAD);
    if start > 0
        && let Some(sp) = chars[start..first].iter().position(|c| *c == ' ')
    {
        start += sp + 1;
    }
    // Always the whole first match, however long.
    let end = (start + width).max(first_end).min(chars.len());
    let piece = |a: usize, b: usize| {
        glib::markup_escape_text(&chars[a..b].iter().collect::<String>()).to_string()
    };
    let mut out = String::new();
    if start > 0 {
        out.push('…');
    }
    let mut at = start;
    for (s, e) in spans {
        let (s, e) = (s.max(start), e.min(end));
        if s >= e {
            continue;
        }
        out.push_str(&piece(at, s));
        out.push_str("<b>");
        out.push_str(&piece(s, e));
        out.push_str("</b>");
        at = e;
    }
    out.push_str(&piece(at, end));
    if end < chars.len() {
        out.push('…');
    }
    Some(out)
}

/// A day as a chat heading: Today, Yesterday, the weekday within a week,
/// else the date (with the year only when it isn't this one).
pub fn day_heading(at_ms: u64) -> String {
    let Ok(t) = glib::DateTime::from_unix_local(i64::try_from(at_ms / 1000).unwrap_or(0)) else {
        return String::new();
    };
    let Ok(now) = glib::DateTime::now_local() else {
        return String::new();
    };
    let day = |d: &glib::DateTime| {
        glib::DateTime::from_local(d.year(), d.month(), d.day_of_month(), 0, 0, 0.0).ok()
    };
    let ago = match (day(&now), day(&t)) {
        (Some(a), Some(b)) => a.difference(&b).as_seconds().div_euclid(86_400),
        _ => i64::MAX,
    };
    let fmt = match ago {
        0 => return "Today".into(),
        1 => return "Yesterday".into(),
        2..=6 => "%A",
        _ if now.year() == t.year() => "%a %-d %b",
        _ => "%-d %b %Y",
    };
    t.format(fmt).map(|s| s.to_string()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snippet_bolds_matches_around_the_first() {
        let terms = search_terms(r#"LUNCH "at noon""#);
        let s = snippet_markup("Shall we have lunch at noon? <ok> lunch", &terms, 100);
        assert_eq!(
            s.as_deref(),
            Some("Shall we have <b>lunch</b> <b>at noon</b>? &lt;ok&gt; <b>lunch</b>")
        );
        assert_eq!(snippet_markup("nothing here", &terms, 100), None);
        let long = format!("{} needle and more", "word ".repeat(20));
        let s = snippet_markup(&long, &search_terms("needle"), 20).unwrap_or_default();
        assert!(s.starts_with('…') && s.contains("<b>needle</b>") && s.ends_with('…'));
    }
}
