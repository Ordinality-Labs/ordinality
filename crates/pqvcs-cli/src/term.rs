//! Zero-dependency terminal presentation: ANSI styling, shortest-unique ID
//! prefixes, checked relative timestamps, and optional stdout paging.
//!
//! All untrusted repository bytes MUST be escaped through
//! [`crate::display::escape`] before being wrapped in ANSI SGR sequences.

use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::io::{self, IsTerminal, Write};
#[cfg(any(windows, test))]
use std::path::Path;
use std::path::PathBuf;
use std::process::Stdio;

use clap::ValueEnum;

use crate::console::VtEnableResult;
use crate::error::CliError;

/// Minimum prefix length highlighted for unique IDs, matching `ord`'s prefix
/// acceptance rules (Requirements 11.6, 12.3).
pub(crate) const MIN_UNIQUE_PREFIX: usize = 4;
/// Hex digits of a Revision, Op_ID, Git commit, or Key_ID prefix.
pub(crate) const HEX_PREFIX: usize = 12;
/// Letters of a Change_ID prefix.
pub(crate) const CHANGE_PREFIX: usize = 8;
/// Hex digits of a Run_ID prefix.
pub(crate) const RUN_PREFIX: usize = 8;

/// Default pager program and arguments when neither `ORD_PAGER` nor `PAGER` is set.
const DEFAULT_PAGER_PROGRAM: &str = "less";
const DEFAULT_PAGER_ARGS: &[&str] = &["-FRX"];

/// Global `--color` flag value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum ColorChoice {
    /// Enable ANSI color automatically on interactive terminals unless disabled by environment.
    #[default]
    Auto,
    /// Always emit ANSI color for human-readable output (still forced off for JSON output).
    Always,
    /// Never emit ANSI color.
    Never,
}

/// Global `--time` flag value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TimeChoice {
    /// Render human-friendly relative ages (e.g. `5m ago`, `3h ago`, `YYYY-MM-DD`).
    Relative,
    /// Render exact UTC RFC 3339 timestamps (`YYYY-MM-DDTHH:MM:SSZ`).
    Utc,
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

/// Resolved terminal presentation settings carried through [`crate::commands::RunContext`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Presentation {
    /// Whether semantic ANSI SGR styling is enabled.
    pub color: bool,
    /// Whether long-output commands may pipe stdout through a pager.
    pub pager: bool,
    /// How timestamps are formatted in human-readable output.
    pub time: TimeFormat,
}

impl Presentation {
    /// Plain, uncolored, unpaged UTC presentation suitable for pipes, JSON, and unit tests.
    pub const fn plain() -> Self {
        Self {
            color: false,
            pager: false,
            time: TimeFormat::Utc,
        }
    }

    /// Resolves presentation settings from CLI flags, `--json` state, environment
    /// variables (read via `crate::env`), `io::stdout().is_terminal()`, and
    /// Win32 virtual terminal enablement on interactive Windows consoles.
    pub fn resolve(
        color: ColorChoice,
        no_pager: bool,
        time: Option<TimeChoice>,
        is_json: bool,
    ) -> Self {
        Self::resolve_with_tty_and_vt(
            color,
            no_pager,
            time,
            is_json,
            io::stdout().is_terminal(),
            crate::console::enable_stdout_vt,
        )
    }

    /// Resolves presentation settings with an explicit `stdout_is_tty` flag for testing.
    pub fn resolve_with_tty(
        color: ColorChoice,
        no_pager: bool,
        time: Option<TimeChoice>,
        is_json: bool,
        stdout_is_tty: bool,
    ) -> Self {
        Self::resolve_with_tty_and_vt(color, no_pager, time, is_json, stdout_is_tty, || {
            VtEnableResult::Enabled
        })
    }

    /// Resolves presentation settings with explicit `stdout_is_tty` and VT
    /// enablement hooks so Win32 VT fallback behavior can be tested cleanly.
    fn resolve_with_tty_and_vt(
        color: ColorChoice,
        no_pager: bool,
        time: Option<TimeChoice>,
        is_json: bool,
        stdout_is_tty: bool,
        enable_vt: impl FnOnce() -> VtEnableResult,
    ) -> Self {
        if is_json {
            return Self::plain();
        }
        let color_enabled = resolve_color_with_vt(color, stdout_is_tty, enable_vt);
        let pager_enabled = stdout_is_tty && !no_pager;
        let time_format = match time {
            Some(TimeChoice::Relative) => TimeFormat::Relative,
            Some(TimeChoice::Utc) => TimeFormat::Utc,
            None if stdout_is_tty => TimeFormat::Relative,
            None => TimeFormat::Utc,
        };
        Self {
            color: color_enabled,
            pager: pager_enabled,
            time: time_format,
        }
    }

    /// Returns a [`Style`] handle matching this presentation's color setting.
    pub const fn style(self) -> Style {
        Style {
            enabled: self.color,
        }
    }
}

/// Resolves color enablement for non-JSON commands using standard precedence:
/// explicit `--color`, then non-empty `NO_COLOR` or `TERM=dumb`, then non-empty
/// `CLICOLOR_FORCE`, and finally `stdout_is_tty` gated by Win32 VT enablement.
fn resolve_color_with_vt(
    choice: ColorChoice,
    stdout_is_tty: bool,
    enable_vt: impl FnOnce() -> VtEnableResult,
) -> bool {
    match choice {
        ColorChoice::Always => {
            if stdout_is_tty {
                let _ = enable_vt();
            }
            return true;
        }
        ColorChoice::Never => return false,
        ColorChoice::Auto => {}
    }
    if crate::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if crate::env::var_os("TERM").is_some_and(|v| v == "dumb") {
        return false;
    }
    if crate::env::var_os("CLICOLOR_FORCE").is_some_and(|v| !v.is_empty()) {
        if stdout_is_tty {
            let _ = enable_vt();
        }
        return true;
    }
    if !stdout_is_tty {
        return false;
    }
    !matches!(enable_vt(), VtEnableResult::Failed)
}

/// Zero-dependency semantic ANSI SGR styler.
///
/// When disabled, every method returns the input text unchanged with zero
/// `0x1b` escape bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Style {
    enabled: bool,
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

    /// Modified file status marker (yellow).
    pub fn modified(self, text: &str) -> String {
        self.paint("33", text)
    }

    /// Deleted file status marker (red).
    pub fn deleted(self, text: &str) -> String {
        self.paint("31", text)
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

/// Computes the shortest unique prefix length (at least `min_len`, capped at
/// each ID's length) for every distinct ASCII ID in `ids`.
///
/// Runs in O(N log N) by sorting distinct IDs and comparing each ID only with
/// its immediate lexicographic neighbors.
pub(crate) fn shortest_unique_prefixes<'a>(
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
pub(crate) fn format_timestamp(ms: u64, mode: TimeFormat, now_ms: u64) -> String {
    match mode {
        TimeFormat::Utc => format_utc_time(ms),
        TimeFormat::Relative => format_relative_time(ms, now_ms),
    }
}

/// Formats `ms` as `YYYY-MM-DDTHH:MM:SSZ` (UTC), or `ms:<n>` past year 9999.
pub(crate) fn format_utc_time(ms: u64) -> String {
    civil_parts(ms).map_or_else(
        || format!("ms:{ms}"),
        |(year, month, day, hour, minute, second)| {
            format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
        },
    )
}

/// Formats `ms` as `YYYY-MM-DD` (UTC), or `ms:<n>` past year 9999.
pub(crate) fn format_utc_date(ms: u64) -> String {
    civil_parts(ms).map_or_else(
        || format!("ms:{ms}"),
        |(year, month, day, _, _, _)| format!("{year:04}-{month:02}-{day:02}"),
    )
}

/// Formats `ms` relative to `now_ms` using checked/saturating arithmetic:
/// `just now`, `Nm ago`, `Nh ago`, `Nd ago`, future `in Nm`/`in Nh`/`in Nd`,
/// or `YYYY-MM-DD` when 30 days or more away.
pub(crate) fn format_relative_time(ms: u64, now_ms: u64) -> String {
    const SECS_PER_MINUTE: u64 = 60;
    const SECS_PER_HOUR: u64 = 3_600;
    const SECS_PER_DAY: u64 = 86_400;
    const SECS_PER_30_DAYS: u64 = 2_592_000;

    let (is_future, diff_ms) = if ms > now_ms {
        (true, ms.saturating_sub(now_ms))
    } else {
        (false, now_ms.saturating_sub(ms))
    };
    let secs = diff_ms.checked_div(1000).unwrap_or(0);
    if secs < SECS_PER_MINUTE {
        return "just now".to_owned();
    }
    if secs < SECS_PER_HOUR {
        let mins = secs.checked_div(SECS_PER_MINUTE).unwrap_or(0);
        return if is_future {
            format!("in {mins}m")
        } else {
            format!("{mins}m ago")
        };
    }
    if secs < SECS_PER_DAY {
        let hours = secs.checked_div(SECS_PER_HOUR).unwrap_or(0);
        return if is_future {
            format!("in {hours}h")
        } else {
            format!("{hours}h ago")
        };
    }
    if secs < SECS_PER_30_DAYS {
        let days = secs.checked_div(SECS_PER_DAY).unwrap_or(0);
        return if is_future {
            format!("in {days}d")
        } else {
            format!("{days}d ago")
        };
    }
    format_utc_date(ms)
}

/// The proleptic Gregorian `(year, month, day, hour, minute, second)` of `ms`,
/// by Howard Hinnant's days-to-civil algorithm, with checked arithmetic throughout.
fn civil_parts(ms: u64) -> Option<(u64, u64, u64, u64, u64, u64)> {
    let secs = ms.checked_div(1000)?;
    let days = secs.checked_div(86_400)?;
    let in_day = secs.checked_rem(86_400)?;
    let hour = in_day.checked_div(3600)?;
    let minute = in_day.checked_rem(3600)?.checked_div(60)?;
    let second = in_day.checked_rem(60)?;

    // Days from 0000-03-01.
    let z = days.checked_add(719_468)?;
    let era = z.checked_div(146_097)?;
    let day_of_era = z.checked_rem(146_097)?;
    let year_of_era = day_of_era
        .checked_sub(day_of_era.checked_div(1460)?)?
        .checked_add(day_of_era.checked_div(36_524)?)?
        .checked_sub(day_of_era.checked_div(146_096)?)?
        .checked_div(365)?;
    let day_of_year = day_of_era.checked_sub(
        year_of_era
            .checked_mul(365)?
            .checked_add(year_of_era.checked_div(4)?)?
            .checked_sub(year_of_era.checked_div(100)?)?,
    )?;
    let mp = day_of_year
        .checked_mul(5)?
        .checked_add(2)?
        .checked_div(153)?;
    let day = day_of_year
        .checked_sub(mp.checked_mul(153)?.checked_add(2)?.checked_div(5)?)?
        .checked_add(1)?;
    let month = if mp < 10 {
        mp.checked_add(3)?
    } else {
        mp.checked_sub(9)?
    };
    let mut year = year_of_era.checked_add(era.checked_mul(400)?)?;
    if month <= 2 {
        year = year.checked_add(1)?;
    }
    if year > 9999 {
        return None;
    }
    Some((year, month, day, hour, minute, second))
}

/// Writes `text` directly to standard output. A closed pipe (`BrokenPipe`)
/// ends the output quietly.
pub(crate) fn print_direct(text: &str) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(CliError::Io {
            path: PathBuf::from("standard output"),
            source: e,
        }),
        _ => Ok(()),
    }
}

/// Writes `text` through a pager when `presentation.pager` is true and a pager
/// command can be resolved and spawned; otherwise falls back cleanly to direct
/// standard output.
pub(crate) fn print_paged(text: &str, presentation: Presentation) -> Result<(), CliError> {
    if text.is_empty() || !presentation.pager {
        return print_direct(text);
    }
    let Some((program, args)) = resolve_pager_command() else {
        return print_direct(text);
    };
    if try_run_pager(&program, &args, text)? {
        Ok(())
    } else {
        print_direct(text)
    }
}

/// Resolves the pager command from `ORD_PAGER`, then `PAGER`, defaulting to
/// `less -FRX` (and on Windows also probing Git for Windows's bundled
/// `usr\bin\less.exe` and `bin\less.exe` when `less` is not on `PATH`). An
/// explicitly empty or whitespace-only value disables paging.
fn resolve_pager_command() -> Option<(String, Vec<String>)> {
    if let Ok(spec) = crate::env::var("ORD_PAGER") {
        return split_pager_command(&spec);
    }
    if let Ok(spec) = crate::env::var("PAGER") {
        return split_pager_command(&spec);
    }
    default_pager_command()
}

fn default_pager_args() -> Vec<String> {
    DEFAULT_PAGER_ARGS.iter().map(|s| (*s).to_owned()).collect()
}

#[cfg(not(windows))]
fn default_pager_command() -> Option<(String, Vec<String>)> {
    Some((DEFAULT_PAGER_PROGRAM.to_owned(), default_pager_args()))
}

#[cfg(windows)]
fn default_pager_command() -> Option<(String, Vec<String>)> {
    let path_less = crate::executable::find_on_path(OsStr::new(DEFAULT_PAGER_PROGRAM));
    let git_exe = crate::git::binary::selected_executable();
    resolve_windows_default_pager(path_less, git_exe.as_deref())
}

/// Resolves the default Windows pager when `ORD_PAGER` and `PAGER` are unset:
/// prefers `less` on `PATH`, then probes `usr\bin\less.exe` and `bin\less.exe`
/// relative to the selected Git executable, returning `None` if neither exists.
#[cfg(any(windows, test))]
fn resolve_windows_default_pager(
    path_less: Option<PathBuf>,
    git_exe: Option<&Path>,
) -> Option<(String, Vec<String>)> {
    if path_less.is_some() {
        return Some((DEFAULT_PAGER_PROGRAM.to_owned(), default_pager_args()));
    }
    let less_exe = git_exe.and_then(find_windows_less_relative_to_git)?;
    Some((less_exe.to_str()?.to_owned(), default_pager_args()))
}

/// Probes `usr\bin\less.exe` and `bin\less.exe` relative to ancestors of
/// `git_exe`, matching `find_windows_sh` in `pqvcs-cli-git/src/hooks.rs`.
#[cfg(any(windows, test))]
fn find_windows_less_relative_to_git(git_exe: &Path) -> Option<PathBuf> {
    let mut cursor = git_exe.parent();
    while let Some(dir) = cursor {
        for rel in [
            Path::new("usr").join("bin").join("less.exe"),
            Path::new("bin").join("less.exe"),
        ] {
            let candidate = dir.join(rel);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        cursor = dir.parent();
    }
    None
}

/// Splits a pager command string on ASCII whitespace, supporting basic single
/// and double quotes without external dependencies.
fn split_pager_command(spec: &str) -> Option<(String, Vec<String>)> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut in_word = false;

    for ch in spec.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some(_) => {
                current.push(ch);
            }
            None if ch == '\'' || ch == '"' => {
                quote = Some(ch);
                in_word = true;
            }
            None if ch.is_ascii_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut current));
                    in_word = false;
                }
            }
            None => {
                current.push(ch);
                in_word = true;
            }
        }
    }
    if in_word {
        words.push(current);
    }
    let mut iter = words.into_iter();
    let program = iter.next()?;
    if program.is_empty() {
        return None;
    }
    Some((program, iter.collect()))
}

/// Attempts to spawn `program` with `args` and pipe `text` into its stdin.
/// Returns `Ok(true)` if the pager ran (including early `BrokenPipe` exit),
/// `Ok(false)` if spawning failed so the caller can fall back to direct stdout.
fn try_run_pager(program: &str, args: &[String], text: &str) -> Result<bool, CliError> {
    let mut command = crate::executable::command_for(OsStr::new(program), None);
    command.args(args).stdin(Stdio::piped());

    let Ok(mut child) = command.spawn() else {
        return Ok(false);
    };
    if let Some(mut stdin) = child.stdin.take() {
        match stdin
            .write_all(text.as_bytes())
            .and_then(|()| stdin.flush())
        {
            Err(e) if e.kind() != io::ErrorKind::BrokenPipe => {
                drop(stdin);
                let _ = child.wait();
                return Err(CliError::Io {
                    path: PathBuf::from(program),
                    source: e,
                });
            }
            _ => {}
        }
    }
    let _ = child.wait();
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::EnvGuard;

    #[test]
    fn color_precedence_respects_json_flags_and_env() {
        let mut env = EnvGuard::new();
        env.remove("NO_COLOR");
        env.remove("TERM");
        env.remove("CLICOLOR_FORCE");

        // Auto follows TTY when no env vars are set.
        assert!(Presentation::resolve_with_tty(ColorChoice::Auto, false, None, false, true).color);
        assert!(
            !Presentation::resolve_with_tty(ColorChoice::Auto, false, None, false, false).color
        );

        // CLICOLOR_FORCE enables color on non-TTY when NO_COLOR/TERM=dumb are unset.
        env.set("CLICOLOR_FORCE", "1");
        assert!(Presentation::resolve_with_tty(ColorChoice::Auto, false, None, false, false).color);
        assert!(
            !Presentation::resolve_with_tty(ColorChoice::Never, false, None, false, true).color
        );

        // NO_COLOR overrides CLICOLOR_FORCE and TTY, but explicit --color=always overrides NO_COLOR.
        env.set("NO_COLOR", "1");
        assert!(!Presentation::resolve_with_tty(ColorChoice::Auto, false, None, false, true).color);
        assert!(
            Presentation::resolve_with_tty(ColorChoice::Always, false, None, false, false).color
        );

        // TERM=dumb disables auto color even with CLICOLOR_FORCE.
        env.remove("NO_COLOR");
        env.set("TERM", "dumb");
        assert!(!Presentation::resolve_with_tty(ColorChoice::Auto, false, None, false, true).color);

        // Empty NO_COLOR does not disable color.
        env.remove("TERM");
        env.set("NO_COLOR", "");
        assert!(Presentation::resolve_with_tty(ColorChoice::Auto, false, None, false, true).color);

        // --json forces color off, pager off, and UTC time regardless of flags/env/TTY.
        let json_pres = Presentation::resolve_with_tty(
            ColorChoice::Always,
            false,
            Some(TimeChoice::Relative),
            true,
            true,
        );
        assert_eq!(json_pres, Presentation::plain());
    }

    #[test]
    fn time_and_pager_resolution_adapt_to_tty_and_flags() {
        let tty = Presentation::resolve_with_tty(ColorChoice::Auto, false, None, false, true);
        assert!(tty.pager);
        assert_eq!(tty.time, TimeFormat::Relative);

        let tty_no_pager = Presentation::resolve_with_tty(
            ColorChoice::Auto,
            true,
            Some(TimeChoice::Utc),
            false,
            true,
        );
        assert!(!tty_no_pager.pager);
        assert_eq!(tty_no_pager.time, TimeFormat::Utc);

        let piped = Presentation::resolve_with_tty(ColorChoice::Auto, false, None, false, false);
        assert!(!piped.pager);
        assert_eq!(piped.time, TimeFormat::Utc);

        let piped_rel = Presentation::resolve_with_tty(
            ColorChoice::Auto,
            false,
            Some(TimeChoice::Relative),
            false,
            false,
        );
        assert!(!piped_rel.pager);
        assert_eq!(piped_rel.time, TimeFormat::Relative);
    }

    #[test]
    fn shortest_unique_prefixes_handles_collisions_duplicates_and_short_ids() {
        let ids = ["abcdef12", "abcd9999", "abcdef12", "ab", "zzzzzzzz", ""];
        let map = shortest_unique_prefixes(ids, MIN_UNIQUE_PREFIX);
        assert_eq!(map.get("abcdef12"), Some(&5));
        assert_eq!(map.get("abcd9999"), Some(&5));
        assert_eq!(map.get("zzzzzzzz"), Some(&4));
        assert_eq!(map.get("ab"), Some(&2));
        assert_eq!(map.get(""), Some(&0));

        // Colliding beyond displayed length never panics when formatting.
        let styled = Style::colored().format_unique_prefix("abcdef12", 12, Style::change_id_unique);
        assert_eq!(styled, "\x1b[1;35mabcdef12\x1b[0m");

        // Normal split highlights prefix and dims suffix.
        let split = Style::colored().format_unique_prefix("abcdef12", 5, Style::change_id_unique);
        assert_eq!(split, "\x1b[1;35mabcde\x1b[0m\x1b[2mf12\x1b[0m");

        // Plain style emits zero escape bytes.
        let plain = Style::plain().format_unique_prefix("abcdef12", 5, Style::change_id_unique);
        assert_eq!(plain, "abcdef12");
        assert!(!plain.as_bytes().contains(&0x1b));
    }

    #[test]
    fn relative_time_handles_past_present_future_and_extreme_values() {
        let now = 1_700_000_000_000u64; // 2023-11-14T22:13:20Z
        assert_eq!(format_relative_time(now, now), "just now");
        assert_eq!(format_relative_time(now - 59_999, now), "just now");
        assert_eq!(format_relative_time(now - 60_000, now), "1m ago");
        assert_eq!(format_relative_time(now - 5 * 60_000, now), "5m ago");
        assert_eq!(format_relative_time(now - 3 * 3_600_000, now), "3h ago");
        assert_eq!(format_relative_time(now - 4 * 86_400_000, now), "4d ago");
        assert_eq!(
            format_relative_time(now - 30 * 86_400_000, now),
            "2023-10-15"
        );

        // Future clock skew.
        assert_eq!(format_relative_time(now + 30_000, now), "just now");
        assert_eq!(format_relative_time(now + 5 * 60_000, now), "in 5m");
        assert_eq!(format_relative_time(now + 2 * 3_600_000, now), "in 2h");
        assert_eq!(format_relative_time(now + 3 * 86_400_000, now), "in 3d");
        assert_eq!(
            format_relative_time(now + 40 * 86_400_000, now),
            "2023-12-24"
        );

        // Extreme values never panic.
        assert_eq!(format_relative_time(0, now), "1970-01-01");
        assert_eq!(
            format_relative_time(u64::MAX, now),
            format!("ms:{}", u64::MAX)
        );
        assert_eq!(format_relative_time(0, u64::MAX), "1970-01-01");
    }

    #[test]
    fn pager_command_resolution_and_missing_binary_fallback() {
        let mut env = EnvGuard::new();
        env.remove("ORD_PAGER");
        env.remove("PAGER");
        #[cfg(not(windows))]
        assert_eq!(
            resolve_pager_command(),
            Some(("less".to_owned(), vec!["-FRX".to_owned()]))
        );

        env.set("PAGER", "more -s");
        assert_eq!(
            resolve_pager_command(),
            Some(("more".to_owned(), vec!["-s".to_owned()]))
        );

        env.set("ORD_PAGER", "less '-R' \"--quit-if-one-screen\"");
        assert_eq!(
            resolve_pager_command(),
            Some((
                "less".to_owned(),
                vec!["-R".to_owned(), "--quit-if-one-screen".to_owned()]
            ))
        );

        env.set("ORD_PAGER", "   ");
        assert_eq!(resolve_pager_command(), None);

        // Unavailable pager returns Ok(false) so caller falls back cleanly.
        assert!(!try_run_pager("/nonexistent-ord-pager-binary-for-test", &[], "hello\n").unwrap());
    }

    #[test]
    fn vt_enablement_fallback_disables_auto_color_on_failed_console_only() {
        use std::cell::Cell;

        let mut env = EnvGuard::new();
        env.remove("NO_COLOR");
        env.remove("TERM");
        env.remove("CLICOLOR_FORCE");

        // Auto + interactive + VT enabled => color on.
        let calls = Cell::new(0usize);
        let enabled = Presentation::resolve_with_tty_and_vt(
            ColorChoice::Auto,
            false,
            None,
            false,
            true,
            || {
                calls.set(calls.get() + 1);
                VtEnableResult::Enabled
            },
        );
        assert!(enabled.color);
        assert_eq!(calls.get(), 1);

        // Auto + interactive + non-console PTY (e.g. MinTTY/MSYS2) => color stays on.
        calls.set(0);
        let pty = Presentation::resolve_with_tty_and_vt(
            ColorChoice::Auto,
            false,
            None,
            false,
            true,
            || {
                calls.set(calls.get() + 1);
                VtEnableResult::NotConsole
            },
        );
        assert!(pty.color);
        assert_eq!(calls.get(), 1);

        // Auto + interactive + legacy console SetConsoleMode failure => plain text (zero 0x1b).
        calls.set(0);
        let failed = Presentation::resolve_with_tty_and_vt(
            ColorChoice::Auto,
            false,
            None,
            false,
            true,
            || {
                calls.set(calls.get() + 1);
                VtEnableResult::Failed
            },
        );
        assert!(!failed.color);
        assert_eq!(calls.get(), 1);
        let rendered = failed.style().ok("clean");
        assert_eq!(rendered, "clean");
        assert!(!rendered.as_bytes().contains(&0x1b));

        // Explicit --color=always keeps color on even if VT enablement fails.
        calls.set(0);
        let forced_always = Presentation::resolve_with_tty_and_vt(
            ColorChoice::Always,
            false,
            None,
            false,
            true,
            || {
                calls.set(calls.get() + 1);
                VtEnableResult::Failed
            },
        );
        assert!(forced_always.color);
        assert_eq!(calls.get(), 1);

        // CLICOLOR_FORCE keeps color on even if VT enablement fails.
        env.set("CLICOLOR_FORCE", "1");
        calls.set(0);
        let forced_env = Presentation::resolve_with_tty_and_vt(
            ColorChoice::Auto,
            false,
            None,
            false,
            true,
            || {
                calls.set(calls.get() + 1);
                VtEnableResult::Failed
            },
        );
        assert!(forced_env.color);
        assert_eq!(calls.get(), 1);
        env.remove("CLICOLOR_FORCE");

        // Non-TTY, --color=never, NO_COLOR, TERM=dumb, and --json never probe VT mode.
        calls.set(0);
        let non_tty = Presentation::resolve_with_tty_and_vt(
            ColorChoice::Auto,
            false,
            None,
            false,
            false,
            || {
                calls.set(calls.get() + 1);
                VtEnableResult::Failed
            },
        );
        assert!(!non_tty.color);
        assert_eq!(calls.get(), 0);

        let never = Presentation::resolve_with_tty_and_vt(
            ColorChoice::Never,
            false,
            None,
            false,
            true,
            || {
                calls.set(calls.get() + 1);
                VtEnableResult::Failed
            },
        );
        assert!(!never.color);
        assert_eq!(calls.get(), 0);

        let json_mode = Presentation::resolve_with_tty_and_vt(
            ColorChoice::Always,
            false,
            None,
            true,
            true,
            || {
                calls.set(calls.get() + 1);
                VtEnableResult::Failed
            },
        );
        assert_eq!(json_mode, Presentation::plain());
        assert_eq!(calls.get(), 0);

        env.set("NO_COLOR", "1");
        let no_color = Presentation::resolve_with_tty_and_vt(
            ColorChoice::Auto,
            false,
            None,
            false,
            true,
            || {
                calls.set(calls.get() + 1);
                VtEnableResult::Failed
            },
        );
        assert!(!no_color.color);
        assert_eq!(calls.get(), 0);
        env.remove("NO_COLOR");

        env.set("TERM", "dumb");
        let dumb = Presentation::resolve_with_tty_and_vt(
            ColorChoice::Auto,
            false,
            None,
            false,
            true,
            || {
                calls.set(calls.get() + 1);
                VtEnableResult::Failed
            },
        );
        assert!(!dumb.color);
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn windows_default_pager_prefers_path_then_git_usr_bin_then_git_bin_then_none() {
        let dir = crate::ops::test_support::TestDir::new();
        let git_root = dir.0.join("Git");
        let git_cmd = git_root.join("cmd");
        let git_usr_bin = git_root.join("usr").join("bin");
        let git_bin = git_root.join("bin");
        std::fs::create_dir_all(&git_cmd).unwrap();
        std::fs::create_dir_all(&git_usr_bin).unwrap();
        std::fs::create_dir_all(&git_bin).unwrap();

        let git_exe = git_cmd.join("git.exe");
        std::fs::write(&git_exe, b"").unwrap();
        let usr_bin_less = git_usr_bin.join("less.exe");
        let bin_less = git_bin.join("less.exe");

        // Neither PATH nor Git has less.exe => None (no more.com fallback).
        assert_eq!(resolve_windows_default_pager(None, Some(&git_exe)), None);
        assert_eq!(resolve_windows_default_pager(None, None), None);

        // Only bin\less.exe exists => resolves bin\less.exe with ["-FRX"].
        std::fs::write(&bin_less, b"").unwrap();
        assert_eq!(
            resolve_windows_default_pager(None, Some(&git_exe)),
            Some((
                bin_less.to_string_lossy().into_owned(),
                vec!["-FRX".to_owned()]
            ))
        );

        // Both usr\bin\less.exe and bin\less.exe exist => prefers usr\bin\less.exe.
        std::fs::write(&usr_bin_less, b"").unwrap();
        assert_eq!(
            resolve_windows_default_pager(None, Some(&git_exe)),
            Some((
                usr_bin_less.to_string_lossy().into_owned(),
                vec!["-FRX".to_owned()]
            ))
        );

        // less on PATH takes precedence over Git-relative less.exe.
        assert_eq!(
            resolve_windows_default_pager(Some(dir.0.join("path-less.exe")), Some(&git_exe)),
            Some(("less".to_owned(), vec!["-FRX".to_owned()]))
        );
    }

    #[cfg(unix)]
    #[test]
    fn try_run_pager_resolves_program_through_executable_command_for_and_env_path() {
        use std::os::unix::fs::PermissionsExt;

        let dir = crate::ops::test_support::TestDir::new();
        let bin = dir.0.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let capture = dir.0.join("captured.txt");
        let pager = bin.join("ord-test-pager");
        std::fs::write(
            &pager,
            format!("#!/bin/sh\ncat > \"{}\"\n", capture.display()),
        )
        .unwrap();
        std::fs::set_permissions(&pager, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = EnvGuard::new();
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut entries = vec![bin];
        entries.extend(std::env::split_paths(&path));
        env.set("PATH", std::env::join_paths(entries).unwrap());

        assert!(try_run_pager("ord-test-pager", &[], "paged-output\n").unwrap());
        assert_eq!(std::fs::read_to_string(&capture).unwrap(), "paged-output\n");
    }

    #[cfg(windows)]
    #[test]
    fn try_run_pager_spawns_extensionless_cmd_and_bat_shims_via_pathext() {
        let dir = crate::ops::test_support::TestDir::new();
        let bin = dir.0.join("bin");
        std::fs::create_dir_all(&bin).unwrap();

        let cmd_out = dir.0.join("cmd-out.txt");
        let bat_out = dir.0.join("bat-out.txt");
        std::fs::write(
            bin.join("mypager.cmd"),
            format!("@echo off\r\nfindstr \"^\" > \"{}\"\r\n", cmd_out.display()),
        )
        .unwrap();
        std::fs::write(
            bin.join("batpager.bat"),
            format!("@echo off\r\nfindstr \"^\" > \"{}\"\r\n", bat_out.display()),
        )
        .unwrap();

        let mut env = EnvGuard::new();
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut entries = vec![bin.clone()];
        entries.extend(std::env::split_paths(&path));
        env.set("PATH", std::env::join_paths(entries).unwrap());
        env.set("PATHEXT", ".CMD;.BAT;.EXE");

        assert!(try_run_pager("mypager", &[], "hello-cmd\r\n").unwrap());
        assert!(std::fs::read_to_string(&cmd_out)
            .unwrap()
            .contains("hello-cmd"));

        assert!(try_run_pager("batpager", &[], "hello-bat\r\n").unwrap());
        assert!(std::fs::read_to_string(&bat_out)
            .unwrap()
            .contains("hello-bat"));
    }

    #[cfg(windows)]
    #[test]
    fn resolve_pager_command_discovers_git_for_windows_less_when_unset() {
        let dir = crate::ops::test_support::TestDir::new();
        let empty_path = dir.0.join("empty-path");
        let git_root = dir.0.join("Git");
        let git_cmd = git_root.join("cmd");
        let git_usr_bin = git_root.join("usr").join("bin");
        std::fs::create_dir_all(&empty_path).unwrap();
        std::fs::create_dir_all(&git_cmd).unwrap();
        std::fs::create_dir_all(&git_usr_bin).unwrap();

        let git_exe = git_cmd.join("git.exe");
        let less_exe = git_usr_bin.join("less.exe");
        std::fs::write(&git_exe, b"").unwrap();
        std::fs::write(&less_exe, b"").unwrap();

        let mut env = EnvGuard::new();
        env.remove("ORD_PAGER");
        env.remove("PAGER");
        env.set("PATH", &empty_path);
        env.set("ORD_GIT", &git_exe);

        let (program, args) = resolve_pager_command().expect("expected Git-relative less.exe");
        assert_eq!(args, vec!["-FRX".to_owned()]);
        assert_eq!(
            std::fs::canonicalize(program).unwrap(),
            std::fs::canonicalize(&less_exe).unwrap()
        );
    }
}
