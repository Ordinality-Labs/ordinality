//! Resolved terminal presentation settings and per-stream policy resolution.

use crate::console::VtEnableResult;

use super::color_policy::{apply_color_policy, resolve_color_policy, StreamColorPolicy};
use super::pager::split_pager_command;
use super::{
    stderr_is_terminal, stdout_is_terminal, ColorChoice, Style, TimeChoice, TimeFormat, TimePref,
    UiPreferences, Verbosity,
};

/// Resolved terminal presentation settings carried through [`crate::RunContext`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Presentation {
    /// Whether semantic ANSI SGR styling is enabled on standard output.
    pub color: bool,
    /// Whether semantic ANSI SGR styling is enabled on standard error when
    /// resolved eagerly, or forced on when [`Self::stderr_color_deferred`] is
    /// `true` (see [`Self::resolve_stderr_color_with`]).
    pub stderr_color: bool,
    /// Whether standard error TTY/VT probing was deferred at startup.
    /// When `true`, `stderr_color == true` means forced-color with deferred VT
    /// enablement, and `stderr_color == false` means auto TTY/VT detection.
    #[doc(hidden)]
    pub stderr_color_deferred: bool,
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
            stderr_color_deferred: false,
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
            stderr_color_deferred: false,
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
            stdout_is_terminal,
            crate::console::enable_stdout_vt,
            stderr_is_terminal,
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
        let mut pres = Self::resolve_with_tty_probes_and_vt(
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
        );
        pres.stderr_color =
            pres.resolve_stderr_color_with(|| stdout_is_tty, || VtEnableResult::Enabled);
        pres.stderr_color_deferred = false;
        pres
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
    pub(crate) fn resolve_with_ttys(
        color: ColorChoice,
        no_pager: bool,
        time: Option<TimeChoice>,
        is_json: bool,
        verbosity: Verbosity,
        stdout_is_tty: bool,
        stderr_is_tty: bool,
    ) -> Self {
        let mut pres = Self::resolve_with_tty_probes_and_vt(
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
        );
        pres.stderr_color =
            pres.resolve_stderr_color_with(|| stderr_is_tty, || VtEnableResult::Enabled);
        pres.stderr_color_deferred = false;
        pres
    }

    /// Resolves presentation settings with explicit `stdout_is_tty` and VT
    /// enablement hooks so Win32 VT fallback behavior can be tested cleanly.
    #[cfg(test)]
    pub(super) fn resolve_with_tty_and_vt(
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
    pub(super) fn resolve_with_tty_probe_and_vt(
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

    /// Resolves presentation settings while probing stdout TTY at most once and
    /// deferring stderr TTY/VT probing until stderr output is actually emitted.
    /// Environment checks (`NO_COLOR`, `TERM`, `CLICOLOR_FORCE`) are evaluated
    /// at most once and shared between stdout and stderr.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn resolve_with_tty_probes_and_vt(
        color: Option<ColorChoice>,
        no_pager: bool,
        time: Option<TimeChoice>,
        is_json: bool,
        verbosity: Verbosity,
        prefs: &UiPreferences,
        probe_stdout_tty: impl FnOnce() -> bool,
        enable_stdout_vt: impl FnOnce() -> VtEnableResult,
        _probe_stderr_tty: impl FnOnce() -> bool,
        _enable_stderr_vt: impl FnOnce() -> VtEnableResult,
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

        let policy = resolve_color_policy(color, prefs.color);
        let color_enabled = apply_color_policy(policy, &mut stdout_is_tty, enable_stdout_vt);
        let (stderr_color_enabled, stderr_color_deferred) = match policy {
            StreamColorPolicy::Disabled => (false, false),
            StreamColorPolicy::Forced => (true, true),
            StreamColorPolicy::Auto => (false, true),
        };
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
            stderr_color_deferred,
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
        let policy = resolve_color_policy(color, prefs.color);
        let mut probed: Option<bool> = None;
        let mut stderr_is_tty = || -> bool {
            if let Some(tty) = probed {
                return tty;
            }
            let tty = stderr_is_terminal();
            probed = Some(tty);
            tty
        };
        apply_color_policy(policy, &mut stderr_is_tty, crate::console::enable_stderr_vt)
    }

    /// Resolves whether ANSI styling is enabled on standard error using custom
    /// TTY and Win32 VT enablement hooks when stderr resolution was deferred.
    pub fn resolve_stderr_color_with(
        self,
        probe_stderr_tty: impl FnOnce() -> bool,
        enable_stderr_vt: impl FnOnce() -> VtEnableResult,
    ) -> bool {
        if !self.stderr_color_deferred {
            return self.stderr_color;
        }
        if self.stderr_color {
            if probe_stderr_tty() {
                let _ = enable_stderr_vt();
            }
            true
        } else {
            probe_stderr_tty() && !matches!(enable_stderr_vt(), VtEnableResult::Failed)
        }
    }

    /// Resolves whether ANSI styling is enabled on standard error, lazily
    /// probing `stderr` TTY status and Win32 VT enablement when startup
    /// deferred stderr resolution.
    #[cfg(test)]
    pub(super) fn resolve_stderr_color_enabled(self) -> bool {
        self.resolve_stderr_color_with(stderr_is_terminal, crate::console::enable_stderr_vt)
    }

    /// Installs a thread-local stderr color guard for [`pqvcs_cli_core::helpers`]
    /// without eagerly probing `stderr` TTY or Win32 VT enablement when stderr
    /// color resolution was deferred at startup.
    pub fn install_stderr_color_guard(self) -> pqvcs_cli_core::helpers::StderrColorGuard {
        if !self.stderr_color_deferred {
            return pqvcs_cli_core::helpers::set_stderr_color_guard(self.stderr_color);
        }
        if self.stderr_color {
            pqvcs_cli_core::helpers::set_stderr_color_resolver_guard(|| {
                if stderr_is_terminal() {
                    let _ = crate::console::enable_stderr_vt();
                }
                true
            })
        } else {
            pqvcs_cli_core::helpers::set_stderr_color_resolver_guard(|| {
                stderr_is_terminal()
                    && !matches!(crate::console::enable_stderr_vt(), VtEnableResult::Failed)
            })
        }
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
    #[cfg(test)]
    pub(crate) fn stderr_style(self) -> Style {
        Style {
            enabled: self.resolve_stderr_color_enabled(),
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
