//! Zero-dependency terminal presentation: ANSI styling, shortest-unique ID
//! prefixes, checked relative timestamps, and optional stdout paging.
//!
//! All untrusted repository bytes MUST be escaped through
//! [`crate::display::escape`] before being wrapped in ANSI SGR sequences.

use std::collections::{BTreeSet, HashMap};
use std::io::{self, IsTerminal};

#[cfg(test)]
use crate::console::VtEnableResult;
use crate::error::CliError;
use pqvcs_cli_core::prefs::{LayeredPreferences, PrefKey};

mod cli_enum;
mod color_policy;
mod pager;
mod presentation;
mod style;
mod time;

pub use pager::PagedWriter;
#[cfg(test)]
use pager::{resolve_pager_command, resolve_windows_default_pager, try_run_pager};
pub use presentation::Presentation;
pub use style::Style;

/// Returns whether standard output is attached to an interactive terminal.
pub fn stdout_is_terminal() -> bool {
    io::stdout().is_terminal()
}

/// Returns whether standard error is attached to an interactive terminal.
pub fn stderr_is_terminal() -> bool {
    io::stderr().is_terminal()
}

/// Minimum prefix length highlighted for unique IDs, matching `ord`'s prefix
/// acceptance rules (Requirements 11.6, 12.3).
pub const MIN_UNIQUE_PREFIX: usize = 4;

pub use crate::console::terminal_columns;
/// Hex digits of a Revision, Op_ID, Git commit, or Key_ID prefix.
pub const HEX_PREFIX: usize = 12;
/// Letters of a Change_ID prefix.
pub const CHANGE_PREFIX: usize = 8;
/// Hex digits of a Run_ID prefix.
pub const RUN_PREFIX: usize = 8;

/// Global `--color` flag value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ColorChoice {
    /// Enable ANSI color automatically on interactive terminals unless disabled by environment.
    #[default]
    Auto,
    /// Always emit ANSI color for human-readable output (still forced off for JSON output).
    Always,
    /// Never emit ANSI color.
    Never,
}

impl ColorChoice {
    /// Parses a `ui.color` preference value (`auto`, `always`, or `never`).
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "always" => Some(Self::Always),
            "never" => Some(Self::Never),
            _ => None,
        }
    }
}

/// Global `--time` flag value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeChoice {
    /// Render human-friendly relative ages (e.g. `5m ago`, `3h ago`, `YYYY-MM-DD`).
    Relative,
    /// Render exact UTC RFC 3339 timestamps (`YYYY-MM-DDTHH:MM:SSZ`).
    Utc,
}

/// Preference value for `ui.time`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimePref {
    /// Follow stdout TTY (relative on interactive terminal, UTC when piped).
    #[default]
    Auto,
    /// Render human-friendly relative ages.
    Relative,
    /// Render exact UTC RFC 3339 timestamps.
    Utc,
}

impl TimePref {
    /// Parses a `ui.time` preference value (`auto`, `relative`, or `utc`).
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "relative" => Some(Self::Relative),
            "utc" => Some(Self::Utc),
            _ => None,
        }
    }
}

/// Parsed `ui.*` preferences extracted from [`LayeredPreferences`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UiPreferences {
    /// Configured `ui.color` preference (`None` when unset or invalid).
    pub color: Option<ColorChoice>,
    /// Configured `ui.pager` preference (`"auto"`, `"never"`, or custom command).
    pub pager: Option<String>,
    /// Configured `ui.time` preference (`"auto"`, `"relative"`, or `"utc"`).
    pub time: Option<TimePref>,
}

impl UiPreferences {
    /// Extracts effective `ui.*` preference overrides (Local > Global) from `prefs`.
    pub fn from_layered(prefs: &LayeredPreferences) -> Self {
        let color = prefs
            .configured_get(&PrefKey::UiColor)
            .and_then(|(v, _)| ColorChoice::parse(v));
        let pager = prefs
            .configured_get(&PrefKey::UiPager)
            .map(|(v, _)| v.to_owned());
        let time = prefs
            .configured_get(&PrefKey::UiTime)
            .and_then(|(v, _)| TimePref::parse(v));
        Self { color, pager, time }
    }
}

/// Resolved timestamp display format for human-readable output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimeFormat {
    /// Human-friendly relative ages with checked arithmetic.
    Relative,
    /// Exact UTC RFC 3339 timestamps (`YYYY-MM-DDTHH:MM:SSZ`).
    #[default]
    Utc,
}

/// Resolved diagnostic verbosity level from global `-q`/`--quiet` and
/// `-v`/`--verbose` flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Verbosity {
    /// Suppress non-error advisory output and warnings.
    Quiet,
    /// Standard output and warnings.
    #[default]
    Normal,
    /// Emit additional diagnostic context on standard error.
    Verbose,
}

impl Verbosity {
    /// Resolves a verbosity level from the mutually exclusive `--quiet` and
    /// `--verbose` CLI flags.
    pub const fn from_flags(quiet: bool, verbose: bool) -> Self {
        if quiet {
            Self::Quiet
        } else if verbose {
            Self::Verbose
        } else {
            Self::Normal
        }
    }

    /// Whether non-error advisory output and warnings should be suppressed.
    pub const fn is_quiet(self) -> bool {
        matches!(self, Self::Quiet)
    }

    /// Whether additional diagnostic context should be emitted on standard error.
    pub const fn is_verbose(self) -> bool {
        matches!(self, Self::Verbose)
    }
}

/// Computes the shortest unique prefix length (at least `min_len`, capped at
/// each ID's length) for every distinct ASCII ID in `ids`.
///
/// Runs in O(N log N) by sorting distinct IDs and comparing each ID only with
/// its immediate lexicographic neighbors.
pub fn shortest_unique_prefixes<'a>(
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

/// Formats a millisecond Unix timestamp according to `mode`, using `now_ms` as
/// the reference clock when `mode` is [`TimeFormat::Relative`].
pub fn format_timestamp(ms: u64, mode: TimeFormat, now_ms: u64) -> String {
    time::format_timestamp_impl(ms, mode, now_ms)
}

/// Formats `ms` as `YYYY-MM-DDTHH:MM:SSZ` (UTC), or `ms:<n>` past year 9999.
pub fn format_utc_time(ms: u64) -> String {
    time::format_utc_time_impl(ms)
}

/// Formats `ms` as `YYYY-MM-DD` (UTC), or `ms:<n>` past year 9999.
pub fn format_utc_date(ms: u64) -> String {
    time::format_utc_date_impl(ms)
}

/// Formats `ms` relative to `now_ms` using checked/saturating arithmetic:
/// `just now`, `Nm ago`, `Nh ago`, `Nd ago`, future `in Nm`/`in Nh`/`in Nd`,
/// or `YYYY-MM-DD` when 30 days or more away.
pub fn format_relative_time(ms: u64, now_ms: u64) -> String {
    time::format_relative_time_impl(ms, now_ms)
}

/// Writes `text` directly to standard output. A closed pipe (`BrokenPipe`)
/// ends the output quietly.
pub fn print_direct(text: &str) -> Result<(), CliError> {
    pager::print_direct_impl(text)
}

/// Writes `text` through a pager when `presentation.pager` is true and a pager
/// command can be resolved and spawned; otherwise falls back cleanly to direct
/// standard output. Suppressed when `presentation.is_quiet()` is true.
pub fn print_paged(text: &str, presentation: Presentation) -> Result<(), CliError> {
    pager::print_paged_with_cmd_impl(text, presentation, None)
}

pub(crate) fn print_paged_with_cmd(
    text: &str,
    presentation: Presentation,
    configured_pager: Option<&str>,
) -> Result<(), CliError> {
    pager::print_paged_with_cmd_impl(text, presentation, configured_pager)
}

/// Validates a `ui.pager` preference value: accepts `auto`, `never`, or a
/// non-empty single-line pager command with balanced quotes.
pub fn validate_pager_command(value: &str) -> Result<(), CliError> {
    pager::validate_pager_command_impl(value)
}

mod progress;
pub use progress::{format_elapsed, ProgressReporter};

/// Strips ANSI CSI SGR sequences (`\x1b[...m`), preserving standalone `\x1b`
/// bytes and all non-escape text.
pub fn strip_ansi(s: &str) -> String {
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

mod units;

/// Formats a byte count using compact binary IEC units (`B`, `KiB`, `MiB`, `GiB`).
pub fn format_bytes(bytes: u64) -> String {
    units::format_bytes(bytes)
}

/// Formats a millisecond duration into compact human-readable units (`ms`, `s`, `m`, `h`, `d`).
pub fn format_duration_ms(ms: u64) -> String {
    units::format_duration_ms(ms)
}

#[cfg(test)]
mod prefs_tests;
#[cfg(test)]
mod progress_delay_tests;
#[cfg(test)]
mod stderr_defer_tests;
#[cfg(test)]
mod tests;
