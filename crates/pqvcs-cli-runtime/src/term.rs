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
use pqvcs_cli_core::prefs::{LayeredPreferences, PrefKey};
use pqvcs_cli_core::repo::bad;

/// Minimum prefix length highlighted for unique IDs, matching `ord`'s prefix
/// acceptance rules (Requirements 11.6, 12.3).
pub const MIN_UNIQUE_PREFIX: usize = 4;
/// Hex digits of a Revision, Op_ID, Git commit, or Key_ID prefix.
pub const HEX_PREFIX: usize = 12;
/// Letters of a Change_ID prefix.
pub const CHANGE_PREFIX: usize = 8;
/// Hex digits of a Run_ID prefix.
pub const RUN_PREFIX: usize = 8;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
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

/// Resolved terminal presentation settings carried through [`crate::RunContext`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Presentation {
    /// Whether semantic ANSI SGR styling is enabled on standard output.
    pub color: bool,
    /// Whether semantic ANSI SGR styling is enabled on standard error.
    pub stderr_color: bool,
    /// Whether long-output commands may pipe stdout through a pager.
    pub pager: bool,
    /// How timestamps are formatted in human-readable output.
    pub time: TimeFormat,
    /// Whether machine-readable JSON output (`--json`) is active.
    pub json: bool,
    /// Diagnostic verbosity level (`quiet`, `normal`, or `verbose`).
    pub verbosity: Verbosity,
}

impl Presentation {
    /// Plain, uncolored, unpaged UTC presentation suitable for pipes and unit tests.
    pub const fn plain() -> Self {
        Self {
            color: false,
            stderr_color: false,
            pager: false,
            time: TimeFormat::Utc,
            json: false,
            verbosity: Verbosity::Normal,
        }
    }

    /// Plain, uncolored, unpaged UTC presentation with JSON output enabled.
    pub const fn json() -> Self {
        Self {
            color: false,
            stderr_color: false,
            pager: false,
            time: TimeFormat::Utc,
            json: true,
            verbosity: Verbosity::Normal,
        }
    }

    /// Resolves presentation settings from CLI flags, `--json` state, environment
    /// variables (read via `crate::env`), `io::stdout().is_terminal()`,
    /// `io::stderr().is_terminal()`, and Win32 virtual terminal enablement on
    /// interactive Windows consoles.
    pub fn resolve(
        color: ColorChoice,
        no_pager: bool,
        time: Option<TimeChoice>,
        is_json: bool,
        verbosity: Verbosity,
    ) -> Self {
        Self::resolve_with_prefs(
            Some(color),
            no_pager,
            time,
            is_json,
            verbosity,
            &UiPreferences::default(),
        )
    }

    /// Resolves presentation settings from optional CLI flags, `ui.*`
    /// preferences, `--json` state, environment variables, TTY probes, and
    /// Win32 virtual terminal enablement.
    pub fn resolve_with_prefs(
        color: Option<ColorChoice>,
        no_pager: bool,
        time: Option<TimeChoice>,
        is_json: bool,
        verbosity: Verbosity,
        prefs: &UiPreferences,
    ) -> Self {
        Self::resolve_with_tty_probes_and_vt(
            color,
            no_pager,
            time,
            is_json,
            verbosity,
            prefs,
            || io::stdout().is_terminal(),
            crate::console::enable_stdout_vt,
            || io::stderr().is_terminal(),
            crate::console::enable_stderr_vt,
        )
    }

    /// Resolves presentation settings with an explicit `stdout_is_tty` flag for testing
    /// (also applied to stderr when only one TTY flag is provided).
    pub fn resolve_with_tty(
        color: ColorChoice,
        no_pager: bool,
        time: Option<TimeChoice>,
        is_json: bool,
        verbosity: Verbosity,
        stdout_is_tty: bool,
    ) -> Self {
        Self::resolve_with_ttys(
            color,
            no_pager,
            time,
            is_json,
            verbosity,
            stdout_is_tty,
            stdout_is_tty,
        )
    }

    /// Resolves presentation settings with `ui.*` preferences and an explicit
    /// `stdout_is_tty` flag for testing.
    pub fn resolve_with_tty_and_prefs(
        color: Option<ColorChoice>,
        no_pager: bool,
        time: Option<TimeChoice>,
        is_json: bool,
        verbosity: Verbosity,
        prefs: &UiPreferences,
        stdout_is_tty: bool,
    ) -> Self {
        Self::resolve_with_tty_probes_and_vt(
            color,
            no_pager,
            time,
            is_json,
            verbosity,
            prefs,
            || stdout_is_tty,
            || VtEnableResult::Enabled,
            || stdout_is_tty,
            || VtEnableResult::Enabled,
        )
    }

    /// Resolves presentation settings with independent `stdout_is_tty` and
    /// `stderr_is_tty` probes, gating interactive ANSI color on Win32 VT
    /// enablement when either stream reports a terminal.
    pub fn resolve_with_tty_probes(
        color: ColorChoice,
        no_pager: bool,
        time: Option<TimeChoice>,
        is_json: bool,
        verbosity: Verbosity,
        probe_stdout_tty: impl FnOnce() -> bool,
        probe_stderr_tty: impl FnOnce() -> bool,
    ) -> Self {
        Self::resolve_with_tty_probes_and_prefs(
            Some(color),
            no_pager,
            time,
            is_json,
            verbosity,
            &UiPreferences::default(),
            probe_stdout_tty,
            probe_stderr_tty,
        )
    }

    /// Resolves presentation settings with `ui.*` preferences and independent
    /// `stdout_is_tty` and `stderr_is_tty` probes.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_with_tty_probes_and_prefs(
        color: Option<ColorChoice>,
        no_pager: bool,
        time: Option<TimeChoice>,
        is_json: bool,
        verbosity: Verbosity,
        prefs: &UiPreferences,
        probe_stdout_tty: impl FnOnce() -> bool,
        probe_stderr_tty: impl FnOnce() -> bool,
    ) -> Self {
        Self::resolve_with_tty_probes_and_vt(
            color,
            no_pager,
            time,
            is_json,
            verbosity,
            prefs,
            probe_stdout_tty,
            crate::console::enable_stdout_vt,
            probe_stderr_tty,
            crate::console::enable_stderr_vt,
        )
    }

    /// Resolves presentation settings with independent `stdout_is_tty` and
    /// `stderr_is_tty` flags for testing.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn resolve_with_ttys(
        color: ColorChoice,
        no_pager: bool,
        time: Option<TimeChoice>,
        is_json: bool,
        verbosity: Verbosity,
        stdout_is_tty: bool,
        stderr_is_tty: bool,
    ) -> Self {
        Self::resolve_with_tty_probes_and_vt(
            Some(color),
            no_pager,
            time,
            is_json,
            verbosity,
            &UiPreferences::default(),
            || stdout_is_tty,
            || VtEnableResult::Enabled,
            || stderr_is_tty,
            || VtEnableResult::Enabled,
        )
    }

    /// Resolves presentation settings with explicit `stdout_is_tty` and VT
    /// enablement hooks so Win32 VT fallback behavior can be tested cleanly.
    #[cfg(test)]
    fn resolve_with_tty_and_vt(
        color: ColorChoice,
        no_pager: bool,
        time: Option<TimeChoice>,
        is_json: bool,
        verbosity: Verbosity,
        stdout_is_tty: bool,
        enable_vt: impl FnOnce() -> VtEnableResult,
    ) -> Self {
        Self::resolve_with_tty_probes_and_vt(
            Some(color),
            no_pager,
            time,
            is_json,
            verbosity,
            &UiPreferences::default(),
            || stdout_is_tty,
            enable_vt,
            || false,
            || VtEnableResult::Enabled,
        )
    }

    #[cfg(test)]
    fn resolve_with_tty_probe_and_vt(
        color: ColorChoice,
        no_pager: bool,
        time: Option<TimeChoice>,
        is_json: bool,
        verbosity: Verbosity,
        probe_tty: impl FnOnce() -> bool,
        enable_vt: impl FnOnce() -> VtEnableResult,
    ) -> Self {
        Self::resolve_with_tty_probes_and_vt(
            Some(color),
            no_pager,
            time,
            is_json,
            verbosity,
            &UiPreferences::default(),
            probe_tty,
            enable_vt,
            || false,
            || VtEnableResult::Enabled,
        )
    }

    /// Resolves presentation settings while probing stdout/stderr TTY at most
    /// once each and only when `--json`, explicit flags, and environment
    /// variables do not already determine every setting, gating interactive
    /// ANSI color on Win32 VT enablement.
    #[allow(clippy::too_many_arguments)]
    fn resolve_with_tty_probes_and_vt(
        color: Option<ColorChoice>,
        no_pager: bool,
        time: Option<TimeChoice>,
        is_json: bool,
        verbosity: Verbosity,
        prefs: &UiPreferences,
        probe_stdout_tty: impl FnOnce() -> bool,
        enable_stdout_vt: impl FnOnce() -> VtEnableResult,
        probe_stderr_tty: impl FnOnce() -> bool,
        enable_stderr_vt: impl FnOnce() -> VtEnableResult,
    ) -> Self {
        if is_json {
            return Self {
                verbosity,
                ..Self::json()
            };
        }
        let mut stdout_probe = Some(probe_stdout_tty);
        let mut cached_stdout_tty: Option<bool> = None;
        let mut stdout_is_tty = || -> bool {
            if let Some(tty) = cached_stdout_tty {
                return tty;
            }
            let tty = stdout_probe.take().is_some_and(|f| f());
            cached_stdout_tty = Some(tty);
            tty
        };

        let mut stderr_probe = Some(probe_stderr_tty);
        let mut cached_stderr_tty: Option<bool> = None;
        let mut stderr_is_tty = || -> bool {
            if let Some(tty) = cached_stderr_tty {
                return tty;
            }
            let tty = stderr_probe.take().is_some_and(|f| f());
            cached_stderr_tty = Some(tty);
            tty
        };

        let color_enabled =
            resolve_color_with_vt(color, prefs.color, &mut stdout_is_tty, enable_stdout_vt);
        let stderr_color_enabled =
            resolve_color_with_vt(color, prefs.color, &mut stderr_is_tty, enable_stderr_vt);
        let pager_enabled = resolve_pager_enabled(
            no_pager,
            verbosity,
            prefs.pager.as_deref(),
            &mut stdout_is_tty,
        );
        let time_format = match time {
            Some(TimeChoice::Relative) => TimeFormat::Relative,
            Some(TimeChoice::Utc) => TimeFormat::Utc,
            None => match prefs.time {
                Some(TimePref::Relative) => TimeFormat::Relative,
                Some(TimePref::Utc) => TimeFormat::Utc,
                Some(TimePref::Auto) | None => {
                    if stdout_is_tty() {
                        TimeFormat::Relative
                    } else {
                        TimeFormat::Utc
                    }
                }
            },
        };
        Self {
            color: color_enabled,
            stderr_color: stderr_color_enabled,
            pager: pager_enabled,
            time: time_format,
            json: false,
            verbosity,
        }
    }

    /// Resolves whether ANSI styling is enabled on standard error independently
    /// of standard output.
    pub fn resolve_stderr_color(color: ColorChoice, is_json: bool) -> bool {
        Self::resolve_stderr_color_with_prefs(Some(color), is_json, &UiPreferences::default())
    }

    /// Resolves whether ANSI styling is enabled on standard error independently
    /// of standard output, honoring `ui.color` preferences when `--color` is omitted.
    pub fn resolve_stderr_color_with_prefs(
        color: Option<ColorChoice>,
        is_json: bool,
        prefs: &UiPreferences,
    ) -> bool {
        if is_json {
            return false;
        }
        let mut probed: Option<bool> = None;
        let mut stderr_is_tty = || -> bool {
            if let Some(tty) = probed {
                return tty;
            }
            let tty = io::stderr().is_terminal();
            probed = Some(tty);
            tty
        };
        resolve_color_with_vt(
            color,
            prefs.color,
            &mut stderr_is_tty,
            crate::console::enable_stderr_vt,
        )
    }

    /// Sets whether human-readable success output is suppressed (`-q`/`--quiet`).
    pub const fn with_quiet(mut self, quiet: bool) -> Self {
        if quiet {
            self.verbosity = Verbosity::Quiet;
            self.pager = false;
        } else if self.verbosity.is_quiet() {
            self.verbosity = Verbosity::Normal;
        }
        self
    }

    /// Returns a [`Style`] handle matching this presentation's stdout color setting.
    pub const fn style(self) -> Style {
        Style {
            enabled: self.color,
        }
    }

    /// Returns a [`Style`] handle matching this presentation's stderr color setting.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) const fn stderr_style(self) -> Style {
        Style {
            enabled: self.stderr_color,
        }
    }

    /// Whether non-error advisory output and warnings should be suppressed.
    pub const fn is_quiet(self) -> bool {
        self.verbosity.is_quiet()
    }

    /// Whether diagnostic context should be emitted on standard error.
    pub const fn is_verbose(self) -> bool {
        self.verbosity.is_verbose()
    }

    /// Emits a warning to standard error unless [`Verbosity::Quiet`] is active.
    pub fn warn(self, text: &str) {
        if !self.is_quiet() {
            crate::helpers::write_warning(text);
        }
    }

    /// Emits a diagnostic line to standard error when [`Verbosity::Verbose`] is active.
    pub fn verbose(self, text: &str) {
        if self.is_verbose() {
            pqvcs_cli_core::stderr::write_line(&format!("ord: verbose: {text}"));
        }
    }
}

/// Resolves color enablement for non-JSON commands using standard precedence:
/// explicit `--color`, then non-empty `NO_COLOR` or `TERM=dumb`, then non-empty
/// `CLICOLOR_FORCE`, then `ui.color` preference (when `--color` was omitted),
/// and finally `stdout_is_tty` gated by Win32 VT enablement.
fn resolve_color_with_vt(
    choice: Option<ColorChoice>,
    pref_choice: Option<ColorChoice>,
    stdout_is_tty: &mut impl FnMut() -> bool,
    enable_vt: impl FnOnce() -> VtEnableResult,
) -> bool {
    match choice {
        Some(ColorChoice::Always) => {
            if stdout_is_tty() {
                let _ = enable_vt();
            }
            return true;
        }
        Some(ColorChoice::Never) => return false,
        Some(ColorChoice::Auto) | None => {}
    }
    if crate::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if crate::env::var_os("TERM").is_some_and(|v| v == "dumb") {
        return false;
    }
    if crate::env::var_os("CLICOLOR_FORCE").is_some_and(|v| !v.is_empty()) {
        if stdout_is_tty() {
            let _ = enable_vt();
        }
        return true;
    }
    if choice.is_none() {
        match pref_choice {
            Some(ColorChoice::Always) => {
                if stdout_is_tty() {
                    let _ = enable_vt();
                }
                return true;
            }
            Some(ColorChoice::Never) => return false,
            Some(ColorChoice::Auto) | None => {}
        }
    }
    if !stdout_is_tty() {
        return false;
    }
    !matches!(enable_vt(), VtEnableResult::Failed)
}

fn resolve_pager_enabled(
    no_pager: bool,
    verbosity: Verbosity,
    configured_pager: Option<&str>,
    stdout_is_tty: &mut impl FnMut() -> bool,
) -> bool {
    if no_pager || verbosity.is_quiet() || !stdout_is_tty() {
        return false;
    }
    if configured_pager.map(str::trim) == Some("never") {
        if let Ok(spec) = crate::env::var("ORD_PAGER") {
            return split_pager_command(&spec).is_some();
        }
        if let Ok(spec) = crate::env::var("PAGER") {
            return split_pager_command(&spec).is_some();
        }
        return false;
    }
    true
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

    /// Formats a standard error `ord: <message>` line using [`Style::conflict`]
    /// on the `ord:` prefix when enabled.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn format_error(self, message: &str) -> String {
        format!("{} {message}", self.conflict("ord:"))
    }

    /// Formats a standard error `ord: warning: <message>` line using
    /// [`Style::warning`] on the `ord: warning:` prefix when enabled.
    #[cfg_attr(not(test), allow(dead_code))]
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
    match mode {
        TimeFormat::Utc => format_utc_time(ms),
        TimeFormat::Relative => format_relative_time(ms, now_ms),
    }
}

/// Formats `ms` as `YYYY-MM-DDTHH:MM:SSZ` (UTC), or `ms:<n>` past year 9999.
pub fn format_utc_time(ms: u64) -> String {
    civil_parts(ms).map_or_else(
        || format!("ms:{ms}"),
        |(year, month, day, hour, minute, second)| {
            format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
        },
    )
}

/// Formats `ms` as `YYYY-MM-DD` (UTC), or `ms:<n>` past year 9999.
pub fn format_utc_date(ms: u64) -> String {
    civil_parts(ms).map_or_else(
        || format!("ms:{ms}"),
        |(year, month, day, _, _, _)| format!("{year:04}-{month:02}-{day:02}"),
    )
}

/// Formats `ms` relative to `now_ms` using checked/saturating arithmetic:
/// `just now`, `Nm ago`, `Nh ago`, `Nd ago`, future `in Nm`/`in Nh`/`in Nd`,
/// or `YYYY-MM-DD` when 30 days or more away.
pub fn format_relative_time(ms: u64, now_ms: u64) -> String {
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
pub fn print_direct(text: &str) -> Result<(), CliError> {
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
/// standard output. Suppressed when `presentation.is_quiet()` is true.
pub fn print_paged(text: &str, presentation: Presentation) -> Result<(), CliError> {
    print_paged_with_cmd(text, presentation, None)
}

/// Writes `text` through a pager when `presentation.pager` is true, consulting
/// `ORD_PAGER`, `PAGER`, `configured_pager` (`ui.pager`), and finally the
/// built-in default pager. Falls back cleanly to direct standard output if
/// paging is disabled or the pager binary cannot be spawned.
pub fn print_paged_with_cmd(
    text: &str,
    presentation: Presentation,
    configured_pager: Option<&str>,
) -> Result<(), CliError> {
    if presentation.is_quiet() || text.is_empty() {
        return Ok(());
    }
    if !presentation.pager {
        return print_direct(text);
    }
    let Some((program, args)) = resolve_pager_command(configured_pager) else {
        return print_direct(text);
    };
    if try_run_pager(&program, &args, text)? {
        Ok(())
    } else {
        print_direct(text)
    }
}

/// Validates a `ui.pager` preference value: accepts `auto`, `never`, or a
/// non-empty single-line pager command with balanced quotes.
pub fn validate_pager_command(value: &str) -> Result<(), CliError> {
    if matches!(value, "auto" | "never") {
        return Ok(());
    }
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(bad(
            "ui.pager",
            "expected 'auto', 'never', or a non-empty pager command",
        ));
    }
    let mut quote: Option<char> = None;
    for ch in trimmed.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            None => {}
        }
    }
    if quote.is_some() {
        return Err(bad("ui.pager", "unterminated quote in pager command"));
    }
    if split_pager_command(trimmed).is_none() {
        return Err(bad(
            "ui.pager",
            "expected 'auto', 'never', or a non-empty pager command",
        ));
    }
    Ok(())
}

/// Resolves the pager command from `ORD_PAGER`, then `PAGER`, then `configured_pager`
/// (`ui.pager`), defaulting to `less -FRX` (and on Windows also probing Git for
/// Windows's bundled `usr\bin\less.exe` and `bin\less.exe` when `less` is not on
/// `PATH`). An explicitly empty or whitespace-only env value or `ui.pager = never`
/// disables paging.
fn resolve_pager_command(configured_pager: Option<&str>) -> Option<(String, Vec<String>)> {
    if let Ok(spec) = crate::env::var("ORD_PAGER") {
        return split_pager_command(&spec);
    }
    if let Ok(spec) = crate::env::var("PAGER") {
        return split_pager_command(&spec);
    }
    match configured_pager.map(str::trim) {
        Some("never") => None,
        Some("auto") | None => default_pager_command(),
        Some(custom) => split_pager_command(custom),
    }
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
    let git_exe = crate::env::var_os("ORD_GIT")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| crate::executable::find_on_path(OsStr::new("git")));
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
mod tests;
