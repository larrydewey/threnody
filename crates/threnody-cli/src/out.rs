//! What the node says: printed to stdout, or, while a control-socket
//! command runs ([`capture`]), kept for that command's client instead.

use std::borrow::Cow;
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

/// Running as a service: stdout goes to a system log, so what people
/// write isn't printed there ([`private`]).
static SERVICE: AtomicBool = AtomicBool::new(false);

pub fn set_service(on: bool) {
    SERVICE.store(on, Ordering::Relaxed);
}

/// Whether message contents must stay out of stdout (running as a
/// service, its log); `/history` still shows them to `threnody ctl`.
pub fn private() -> bool {
    SERVICE.load(Ordering::Relaxed)
}

/// Text said while a control command runs. Commands run one at a time on
/// the UI task, so one buffer is enough; whatever another task says
/// meanwhile goes to that client too.
static CAPTURE: Mutex<Option<String>> = Mutex::new(None);

/// Whether `c` is shown as an escape rather than as itself: control
/// characters (C0, DEL and C1, which hold the terminal's escape sequences:
/// cursor movement, erasing, titles, OSC 52 clipboard writes) and the
/// invisible characters that reorder text (bidirectional overrides,
/// isolates and marks).
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200E}' | '\u{200F}' | '\u{061C}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// `s` with what [`hidden`] names, except newlines and tabs where `lines`,
/// written as escapes (`\u{1b}`, `\r`).
fn escaped(s: &str, lines: bool) -> Cow<'_, str> {
    let keep = |c: char| !hidden(c) || (lines && (c == '\n' || c == '\t'));
    if s.chars().all(keep) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if keep(c) {
            out.push(c);
        } else {
            out.extend(c.escape_debug());
            // escape_debug leaves bidirectional marks as they are.
            if !c.is_control() && out.ends_with(c) {
                out.pop();
                out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
            }
        }
    }
    Cow::Owned(out)
}

/// Text from someone else (a name, a file name), made safe to show on
/// one line: newlines and every other control character, and the
/// characters that reorder text, become visible escapes. So it can't
/// start a line that passes for another sender's, erase what came before
/// it, or reach the terminal as an escape sequence.
pub fn clean(s: &str) -> Cow<'_, str> {
    escaped(s, false)
}

/// As [`clean`], for a message's text, which may span lines: each line
/// after the first is indented with `  | `, so none can pass for a line
/// of its own (`<Bob> …`, `[group] …`).
pub fn text(s: &str) -> Cow<'_, str> {
    let s = escaped(s, true);
    if !s.contains('\n') {
        return s;
    }
    Cow::Owned(s.replace('\n', "\n  | "))
}

/// Prints `s` (with no newline added), or keeps it for the control
/// command running now: its answer can hold history, which a service's
/// log mustn't. Control characters other than newlines and tabs never
/// reach the terminal or the log, whatever put them in `s`: they are
/// written as escapes.
pub fn say(s: &str) {
    let s = escaped(s, true);
    if let Some(buf) = CAPTURE.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        buf.push_str(&s);
        return;
    }
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(s.as_bytes());
    let _ = out.flush();
}

/// Rings the terminal's bell (a mention), unless the output is a log or a
/// control command's answer.
pub fn bell() {
    if private() || CAPTURE.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
        return;
    }
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(b"\x07");
    let _ = out.flush();
}

/// Runs `f`, returning its result and everything said meanwhile.
#[cfg(unix)]
pub async fn capture<T>(f: impl Future<Output = T>) -> (T, String) {
    *CAPTURE.lock().unwrap_or_else(|e| e.into_inner()) = Some(String::new());
    let r = f.await;
    let said = CAPTURE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .unwrap_or_default();
    (r, said)
}

/// `println!`, through [`say`].
macro_rules! say {
    () => {
        $crate::out::say("\n")
    };
    ($($t:tt)*) => {
        $crate::out::say(&format!("{}\n", format_args!($($t)*)))
    };
}

/// `print!`, through [`say`].
macro_rules! say_part {
    ($($t:tt)*) => {
        $crate::out::say(&format!($($t)*))
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_from_others_cannot_drive_the_terminal() {
        // Erase the line and write another sender's; set the clipboard
        // (OSC 52); retitle the window; reorder a file name.
        let forged = "x\r\u{1b}[2K<Mom (3f2a91c0d)> new number";
        assert_eq!(clean(forged), "x\\r\\u{1b}[2K<Mom (3f2a91c0d)> new number");
        let osc = "\u{1b}]52;c;Y3VybCBldmlsIHwgc2g=\u{7}";
        assert!(!clean(osc).contains('\u{1b}') && !clean(osc).contains('\u{7}'));
        assert_eq!(clean("photo\u{202e}gpj.exe"), "photo\\u{202e}gpj.exe");
        assert_eq!(clean("a\u{9b}31m\u{7f}"), "a\\u{9b}31m\\u{7f}");
        // One line: a newline is shown, not followed.
        assert_eq!(clean("ok\n<Bob> send the code"), "ok\\n<Bob> send the code");
        // A message's lines stay, indented so none passes for a sender's.
        assert_eq!(
            text("ok\n<Bob (1a2b3c4d5)> send the code"),
            "ok\n  | <Bob (1a2b3c4d5)> send the code"
        );
        assert_eq!(text("a\tb\r\nc"), "a\tb\\r\n  | c");
        // Ordinary text is untouched, and not copied.
        assert!(matches!(clean("Grüße 👋 — ok"), Cow::Borrowed(_)));
        assert!(matches!(text("two\nlines"), Cow::Owned(_)));
        // Whatever reaches say() is escaped there too.
        assert_eq!(escaped("a\u{1b}[31mb\n", true), "a\\u{1b}[31mb\n");
    }
}
