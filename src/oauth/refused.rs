//! Log lines for return addresses `/oauth/register` refuses, so the owner can see in
//! `journalctl -u tessera` what an app asked for and add it to
//! `TESSERA_OAUTH_REDIRECTS`.
//!
//! Anyone can post there, so a logged address is a stranger's text: ASCII only, with
//! everything else escaped, cut short, and without the parts that could hold a secret.
//! Each line is logged once an hour, and only so many different ones, so a flood can't
//! fill the disk.

use std::collections::HashSet;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(3600);
const MAX_LINES: usize = 20;
const MAX_CHARS: usize = 200;

pub struct Refused {
    /// When this hour started, and the lines logged in it.
    logged: Mutex<(Instant, HashSet<String>)>,
}

impl Refused {
    pub fn new() -> Self {
        Self {
            logged: Mutex::new((Instant::now(), HashSet::new())),
        }
    }

    /// Log an address that isn't allowed.
    pub fn address(&self, uri: &str) {
        self.log(address_line(uri));
    }

    /// Log a registration with too many addresses.
    pub fn too_many(&self, sent: usize, most: usize) {
        self.log(format!(
            "OAuth registration refused: the app sent {sent} return addresses, at most {most} are taken"
        ));
    }

    fn log(&self, line: String) {
        if let Some(line) = self.fresh_at(line, Instant::now()) {
            tracing::warn!("{line}");
        }
    }

    /// `line` if it should be logged now, a last note when the hour's lines are used up,
    /// or nothing.
    fn fresh_at(&self, line: String, now: Instant) -> Option<String> {
        let mut logged = self.logged.lock().expect("refused lock poisoned");
        let (start, lines) = &mut *logged;
        if now.duration_since(*start) >= WINDOW {
            *start = now;
            lines.clear();
        }
        if lines.len() > MAX_LINES || lines.contains(&line) {
            return None;
        }
        let line = if lines.len() == MAX_LINES {
            "OAuth registration: more refused, not logged for up to an hour".to_owned()
        } else {
            line
        };
        lines.insert(line.clone());
        Some(line)
    }
}

fn address_line(uri: &str) -> String {
    // A query, a fragment or a user name and password may hold a secret.
    let end = uri.find(['?', '#']).unwrap_or(uri.len());
    let (kept, cut) = uri.split_at(end);
    let (user, kept) = match kept.rsplit_once('@') {
        Some((_, after)) => ("...@", after),
        None => ("", kept),
    };
    // One more than fits, to know whether it was cut.
    let mut shown: String = kept.escape_default().take(MAX_CHARS + 1).collect();
    let long = shown.len() > MAX_CHARS;
    shown.truncate(MAX_CHARS);
    let cut = if long || !cut.is_empty() { "..." } else { "" };
    format!(
        "OAuth registration: return address \"{user}{shown}{cut}\" isn't allowed (TESSERA_OAUTH_REDIRECTS lists those that are)"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_logged_as_harmless_text() {
        let line = address_line("https://app.example/cb");
        assert!(line.contains("\"https://app.example/cb\""), "{line}");

        let hostile = address_line("https://x.example/\n\u{1b}[31m\u{202E}\"é");
        assert!(hostile.chars().all(|c| c == ' ' || c.is_ascii_graphic()));
        assert!(
            hostile.contains(r#"/\n\u{1b}[31m\u{202e}\"\u{e9}""#),
            "{hostile}"
        );

        let long = address_line(&format!("https://x.example/{}", "\u{202E}".repeat(9999)));
        assert!(long.len() < MAX_CHARS + 150, "{}", long.len());
        assert!(long.contains("...\" isn't"));
    }

    #[test]
    fn a_logged_address_holds_no_secret() {
        for uri in [
            "https://me:s3cret@x.example/cb",
            "https://x.example/cb?key=s3cret",
            "https://x.example/cb#s3cret",
            "not a url ?s3cret",
            "a@s3cret@x.example/cb",
        ] {
            let line = address_line(uri);
            assert!(!line.contains("s3cret"), "{line}");
            assert!(line.contains("..."), "{line}");
        }
    }

    #[test]
    fn each_line_is_logged_once_an_hour_and_only_so_many() {
        let refused = Refused::new();
        let now = Instant::now();
        let fresh = |line: &str, at| refused.fresh_at(line.to_owned(), at);
        assert_eq!(fresh("a", now).as_deref(), Some("a"));
        assert_eq!(fresh("a", now), None);
        let more: Vec<String> = (0..1000)
            .filter_map(|i| fresh(&format!("line {i}"), now))
            .collect();
        assert_eq!(more.len(), MAX_LINES);
        assert!(more.last().unwrap().contains("not logged"));
        assert_eq!(fresh("b", now), None);

        let later = now + WINDOW + Duration::from_secs(1);
        assert_eq!(fresh("a", later).as_deref(), Some("a"));
    }
}
