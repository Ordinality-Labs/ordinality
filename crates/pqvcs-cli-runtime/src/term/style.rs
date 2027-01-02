//! Zero-dependency semantic ANSI SGR styler.

use std::collections::{BTreeSet, HashMap};

/// Zero-dependency semantic ANSI SGR styler.
///
/// When disabled, every method returns the input text unchanged with zero
/// `0x1b` escape bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Style {
    pub(super) enabled: bool,
}

impl Style {
    /// A styler that emits plain, uncolored text.
    pub const fn plain() -> Self {
        Self { enabled: false }
    }

    /// A styler that emits semantic ANSI SGR sequences.
    pub const fn colored() -> Self {
        Self { enabled: true }
    }

    /// Whether ANSI styling is enabled.
    pub const fn is_enabled(self) -> bool {
        self.enabled
    }

    fn paint(self, code: &str, text: &str) -> String {
        if !self.enabled || text.is_empty() {
            return text.to_owned();
        }
        format!("\x1b[{code}m{text}\x1b[0m")
    }

    /// Highlighted shortest-unique Change_ID prefix (bold magenta).
    pub fn change_id_unique(self, text: &str) -> String {
        self.paint("1;35", text)
    }

    /// Highlighted shortest-unique Revision / Op_ID / Key_ID prefix (bold blue).
    pub fn revision_id_unique(self, text: &str) -> String {
        self.paint("1;34", text)
    }

    /// Dimmed suffix or secondary metadata (faint).
    pub fn dim(self, text: &str) -> String {
        self.paint("2", text)
    }

    /// Branch badge or active label (bold cyan).
    pub fn branch_badge(self, text: &str) -> String {
        self.paint("1;36", text)
    }

    /// Working-copy `@` marker (bold green).
    pub fn working_copy(self, text: &str) -> String {
        self.paint("1;32", text)
    }

    /// Positive verification or completed status (bold green).
    pub fn ok(self, text: &str) -> String {
        self.paint("1;32", text)
    }

    /// Added file status marker (green).
    pub fn added(self, text: &str) -> String {
        self.paint("32", text)
    }

    /// Intraline emphasis for changed tokens on added diff lines (bold reverse green).
    pub fn added_emphasis(self, text: &str) -> String {
        self.paint("1;7;32", text)
    }

    /// Modified file status marker (yellow).
    pub fn modified(self, text: &str) -> String {
        self.paint("33", text)
    }

    /// Deleted file status marker (red).
    pub fn deleted(self, text: &str) -> String {
        self.paint("31", text)
    }

    /// Intraline emphasis for changed tokens on deleted diff lines (bold reverse red).
    pub fn deleted_emphasis(self, text: &str) -> String {
        self.paint("1;7;31", text)
    }

    /// Kind-changed file status marker (magenta).
    pub fn kind_changed(self, text: &str) -> String {
        self.paint("35", text)
    }

    /// Warning label or notice (bold yellow).
    pub fn warning(self, text: &str) -> String {
        self.paint("1;33", text)
    }

    /// Conflict or error header (bold red).
    pub fn conflict(self, text: &str) -> String {
        self.paint("1;31", text)
    }

    /// Recovery hint label (bold cyan).
    pub fn hint(self, text: &str) -> String {
        self.paint("1;36", text)
    }

    /// Syntax-highlighted keyword token (magenta).
    pub fn syntax_keyword(self, text: &str) -> String {
        self.paint("35", text)
    }

    /// Syntax-highlighted string or character literal token (yellow).
    pub fn syntax_string(self, text: &str) -> String {
        self.paint("33", text)
    }

    /// Syntax-highlighted comment token (faint/dim).
    pub fn syntax_comment(self, text: &str) -> String {
        self.paint("2", text)
    }

    /// Syntax-highlighted numeric literal token (cyan).
    pub fn syntax_number(self, text: &str) -> String {
        self.paint("36", text)
    }

    /// Syntax-highlighted type or built-in type token (blue).
    pub fn syntax_type(self, text: &str) -> String {
        self.paint("34", text)
    }

    /// Formats a standard error `ord: <message>` line using [`Style::conflict`]
    /// on the `ord:` prefix and [`Style::hint`] on any subsequent `hint: `
    /// label when enabled.
    pub(crate) fn format_error(self, message: &str) -> String {
        if !self.enabled {
            return format!("ord: {message}");
        }
        let mut lines = message.split('\n');
        let first = lines.next().unwrap_or("");
        let mut out = format!("{} {first}", self.conflict("ord:"));
        let hint_label = self.hint("hint:");
        for line in lines {
            out.push('\n');
            if let Some(rest) = line.strip_prefix("hint: ") {
                out.push_str(&hint_label);
                out.push(' ');
                out.push_str(rest);
            } else {
                out.push_str(line);
            }
        }
        out
    }

    /// Formats a standard error `ord: warning: <message>` line using
    /// [`Style::warning`] on the `ord: warning:` prefix when enabled.
    pub(crate) fn format_warning(self, message: &str) -> String {
        format!("{} {message}", self.warning("ord: warning:"))
    }

    /// Section header or field label (bold).
    pub fn header(self, text: &str) -> String {
        self.paint("1", text)
    }

    /// Timestamp text (cyan).
    pub fn timestamp(self, text: &str) -> String {
        self.paint("36", text)
    }

    /// Local device signer label (`you ...`, green).
    pub fn signer_you(self, text: &str) -> String {
        self.paint("32", text)
    }

    /// Agent signer label (`agent ...`, cyan).
    pub fn signer_agent(self, text: &str) -> String {
        self.paint("36", text)
    }

    /// Other-device signer label (`other device ...`, yellow).
    pub fn signer_other(self, text: &str) -> String {
        self.paint("33", text)
    }

    /// File path in search results (magenta).
    pub fn path(self, text: &str) -> String {
        self.paint("35", text)
    }

    /// Line number in search and annotate results (green).
    pub fn line_number(self, text: &str) -> String {
        self.paint("32", text)
    }

    /// Highlighted match span in search results (bold red).
    pub fn search_match(self, text: &str) -> String {
        self.paint("1;31", text)
    }

    /// Styles an already-escaped signer string according to its role prefix.
    pub fn signer(self, text: &str) -> String {
        if !self.enabled {
            return text.to_owned();
        }
        let trimmed = text.trim_start();
        if trimmed.starts_with("you ") || trimmed == "you" {
            self.signer_you(text)
        } else if trimmed.starts_with("agent ") || trimmed == "agent" {
            self.signer_agent(text)
        } else if trimmed.starts_with("other device ") {
            self.signer_other(text)
        } else {
            self.warning(text)
        }
    }

    /// Formats `displayed` (an ASCII ID prefix) by highlighting its first
    /// `unique_len` bytes with `highlight` and dimming any remaining suffix.
    ///
    /// Uses safe `.get(..)` slicing and handles short or colliding prefixes
    /// without panicking.
    pub fn format_unique_prefix(
        self,
        displayed: &str,
        unique_len: usize,
        highlight: fn(Self, &str) -> String,
    ) -> String {
        if !self.enabled {
            return displayed.to_owned();
        }
        let split = unique_len.min(displayed.len());
        let head = displayed.get(..split).unwrap_or(displayed);
        let tail = displayed.get(split..).unwrap_or("");
        if tail.is_empty() {
            highlight(self, head)
        } else {
            format!("{}{}", highlight(self, head), self.dim(tail))
        }
    }
}

pub(super) fn shortest_unique_prefixes<'a>(
    ids: impl IntoIterator<Item = &'a str>,
    min_len: usize,
) -> HashMap<String, usize> {
    let sorted: Vec<&'a str> = ids
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut out = HashMap::with_capacity(sorted.len());
    for (idx, &id) in sorted.iter().enumerate() {
        let prev_lcp = idx
            .checked_sub(1)
            .and_then(|p| sorted.get(p))
            .map_or(0, |prev| common_ascii_prefix_len(prev, id));
        let next_lcp = idx
            .checked_add(1)
            .and_then(|n| sorted.get(n))
            .map_or(0, |next| common_ascii_prefix_len(id, next));
        let unique = prev_lcp
            .max(next_lcp)
            .saturating_add(1)
            .max(min_len)
            .min(id.len());
        out.insert(id.to_owned(), unique);
    }
    out
}

fn common_ascii_prefix_len(a: &str, b: &str) -> usize {
    a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count()
}

pub(super) fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            let _ = chars.by_ref().find(|&c| c == 'm');
        } else {
            out.push(ch);
        }
    }
    out
}
