use alloc::string::String;
use obs_kit_rs::redact::{REDACTED_MARKER, scrub_string};
use once_cell::sync::Lazy;
use regex::{Captures, Regex};

static ANSI: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))").ok());
static KEY: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"tlk_[0-9a-f]{16}\.[A-Za-z0-9_-]{43}").ok());
static WINDOWS: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"(?i:C:[\\/]Users[\\/])[^\\/\n]+[\\/]([^\s]*)").ok());
static HOME: Lazy<Option<Regex>> = Lazy::new(|| Regex::new(r"/(?:Users|home)/[^/\n]+/").ok());

/// Remove formatting before matching credentials, and redact before any byte truncation.
#[must_use]
pub fn sanitize_text(input: &str, max_bytes: usize, single_line: bool) -> String {
    let (Some(ansi), Some(key), Some(win), Some(home)) = (&*ANSI, &*KEY, &*WINDOWS, &*HOME) else {
        return scrub_string(REDACTED_MARKER, max_bytes, single_line);
    };
    let clean: String = ansi
        .replace_all(input, "")
        .chars()
        .filter_map(|c| match c {
            '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200e}'..='\u{200f}'
            | '\u{061c}' => None,
            '\n' if !single_line => Some(c),
            '\n' | '\t' => Some(' '),
            '\u{2028}' | '\u{2029}' if single_line => Some(' '),
            _ if c.is_control() => None,
            _ => Some(c),
        })
        .collect();
    let masked = key.replace_all(&clean, REDACTED_MARKER);
    let reduced = win.replace_all(&masked, |caps: &Captures<'_>| {
        let mut path = String::from("<HOME>/");
        path.push_str(&caps[1].replace('\\', "/"));
        path
    });
    scrub_string(
        &home.replace_all(&reduced, "<HOME>/"),
        max_bytes,
        single_line,
    )
}
