//! Zero-dependency transient TTY progress reporter and elapsed-time formatter.
//!
//! Writes a single updating status line to standard error through
//! [`crate::RunContext`] when interactive terminal output is active, suppressing
//! all progress output under `--json`, `--quiet`, or non-TTY stderr. Untrusted
//! strings passed to phase labels are always escaped through
//! [`crate::display::escape`].

use std::time::{Duration, Instant};

use crate::console::VtEnableResult;
use crate::display::escape;
use crate::run_context::RunContext;

/// Default delay before displaying transient progress so fast sub-second
/// commands avoid terminal flicker.
pub(super) const DEFAULT_INITIAL_DELAY: Duration = Duration::from_millis(150);

/// Test-only: initial delay in milliseconds before displaying transient
/// progress, overriding [`DEFAULT_INITIAL_DELAY`] (accepts `0` for immediate
/// rendering).
pub(crate) const PROGRESS_DELAY_ENV: &str = "ORD_TEST_PROGRESS_DELAY_MS";

/// Default minimum interval between in-place count updates within the same phase.
pub(super) const DEFAULT_MIN_INTERVAL: Duration = Duration::from_millis(80);

/// ANSI carriage return + erase entire line sequence for in-place updates.
const ANSI_CLEAR_LINE: &str = "\r\x1b[2K";

/// Formats an elapsed [`Duration`] into a compact, human-readable string using
/// checked/saturating integer arithmetic (e.g. `240ms`, `1.4s`, `1m 12s`,
/// `1h 2m 3s`).
pub fn format_elapsed(elapsed: Duration) -> String {
    const SECS_PER_MINUTE: u64 = 60;
    const SECS_PER_HOUR: u64 = 3_600;

    let secs = elapsed.as_secs();
    if secs == 0 {
        return format!("{}ms", elapsed.subsec_millis());
    }
    if secs < SECS_PER_MINUTE {
        let tenths = elapsed.subsec_millis().checked_div(100).unwrap_or(0);
        return format!("{secs}.{tenths}s");
    }
    if secs < SECS_PER_HOUR {
        let mins = secs.checked_div(SECS_PER_MINUTE).unwrap_or(0);
        let rem_secs = secs.checked_rem(SECS_PER_MINUTE).unwrap_or(0);
        return format!("{mins}m {rem_secs}s");
    }
    let hours = secs.checked_div(SECS_PER_HOUR).unwrap_or(0);
    let rem_after_hours = secs.checked_rem(SECS_PER_HOUR).unwrap_or(0);
    let mins = rem_after_hours.checked_div(SECS_PER_MINUTE).unwrap_or(0);
    let rem_secs = rem_after_hours.checked_rem(SECS_PER_MINUTE).unwrap_or(0);
    format!("{hours}h {mins}m {rem_secs}s")
}

/// Output mode resolved for a [`ProgressReporter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProgressMode {
    /// Progress output is completely suppressed (`--json`, `--quiet`, or non-TTY stderr).
    Disabled,
    /// Interactive terminal with ANSI VT support: overwrites a single stderr line in place.
    Ansi,
    /// Interactive terminal without ANSI VT support (`NO_COLOR`, `TERM=dumb`, or VT failure):
    /// emits plain newline-terminated milestone lines with zero `0x1b` escape bytes.
    Plain,
}

/// Transient stderr progress reporter for long-running CLI commands.
///
/// Activated only when `!ctx.is_json() && !ctx.presentation().is_quiet() && ctx.stderr_is_terminal()`.
/// Automatically clears any active transient line on [`Self::clear`],
/// [`Self::finish`], and [`Drop`] (including early error returns) so stderr
/// warnings, prompts, errors, and stdout payloads never interleave.
#[derive(Debug)]
pub struct ProgressReporter<'a> {
    ctx: &'a RunContext,
    mode: ProgressMode,
    started_at: Instant,
    initial_delay: Duration,
    min_interval: Duration,
    last_render_at: Option<Instant>,
    active_phase: Option<String>,
    count: Option<(u64, Option<u64>)>,
    line_active: bool,
    plain_phase_emitted: bool,
    finished: bool,
}

impl<'a> ProgressReporter<'a> {
    /// Creates a new progress reporter bound to `ctx`.
    ///
    /// Gated on `!ctx.is_json() && !ctx.presentation().is_quiet() && ctx.stderr_is_terminal()`.
    pub fn new(ctx: &'a RunContext) -> Self {
        let initial_delay =
            resolve_initial_delay(crate::env::var(PROGRESS_DELAY_ENV).ok().as_deref());
        Self::with_hooks(
            ctx,
            ctx.stderr_is_terminal(),
            crate::console::enable_stderr_vt,
            Instant::now(),
            initial_delay,
            DEFAULT_MIN_INTERVAL,
        )
    }

    pub(super) fn with_hooks(
        ctx: &'a RunContext,
        stderr_is_tty: bool,
        enable_stderr_vt: impl FnOnce() -> VtEnableResult,
        started_at: Instant,
        initial_delay: Duration,
        min_interval: Duration,
    ) -> Self {
        let mode = resolve_progress_mode(
            ctx.is_json(),
            ctx.presentation().is_quiet(),
            stderr_is_tty,
            enable_stderr_vt,
        );
        Self {
            ctx,
            mode,
            started_at,
            initial_delay,
            min_interval,
            last_render_at: None,
            active_phase: None,
            count: None,
            line_active: false,
            plain_phase_emitted: false,
            finished: false,
        }
    }

    /// Returns whether this reporter is enabled (will emit progress once the
    /// initial display delay elapses).
    pub const fn is_enabled(&self) -> bool {
        !matches!(self.mode, ProgressMode::Disabled)
    }

    /// Returns the elapsed duration since this reporter was created.
    pub fn elapsed(&self) -> Duration {
        self.started_at.elapsed()
    }

    /// Transitions to a new phase label, clearing any previous item count.
    ///
    /// `label` is escaped through [`crate::display::escape`] before rendering.
    pub fn phase(&mut self, label: &str) {
        self.phase_at(label, None, Instant::now());
    }

    /// Transitions to a new phase label with an initial item count.
    ///
    /// `label` is escaped through [`crate::display::escape`] before rendering.
    pub fn phase_with_count(&mut self, label: &str, completed: u64, total: Option<u64>) {
        self.phase_at(label, Some((completed, total)), Instant::now());
    }

    /// Transitions to a new phase label with an optional `(completed, total)` count.
    ///
    /// `label` is escaped through [`crate::display::escape`] before rendering.
    pub fn set_phase(&mut self, label: &str, count: Option<(u64, Option<u64>)>) {
        self.phase_at(label, count, Instant::now());
    }

    /// Updates the item count for the active phase (throttled to avoid
    /// excessive stderr writes).
    pub fn set_count(&mut self, completed: u64, total: Option<u64>) {
        self.set_count_at(completed, total, Instant::now());
    }

    /// Clears any active transient ANSI line without finishing the reporter.
    ///
    /// Call this before emitting stderr warnings, interactive prompts, or
    /// intermediate output when more phases will follow.
    pub fn clear(&mut self) {
        if self.mode == ProgressMode::Ansi && self.line_active {
            self.ctx.write_stderr(ANSI_CLEAR_LINE);
            self.line_active = false;
        }
    }

    /// Clears any active transient line and marks the reporter finished so
    /// [`Drop`] performs no additional writes.
    pub fn finish(mut self) {
        self.clear();
        self.finished = true;
    }

    pub(super) fn phase_at(
        &mut self,
        label: &str,
        count: Option<(u64, Option<u64>)>,
        now: Instant,
    ) {
        if self.finished || self.mode == ProgressMode::Disabled {
            return;
        }
        let escaped = escape(label.as_bytes());
        self.active_phase = Some(escaped);
        self.count = count;
        self.plain_phase_emitted = false;
        self.maybe_render(now, true);
    }

    fn set_count_at(&mut self, completed: u64, total: Option<u64>, now: Instant) {
        if self.finished || self.mode == ProgressMode::Disabled || self.active_phase.is_none() {
            return;
        }
        self.count = Some((completed, total));
        self.maybe_render(now, false);
    }

    fn maybe_render(&mut self, now: Instant, is_phase_change: bool) {
        let elapsed = now.saturating_duration_since(self.started_at);
        if elapsed < self.initial_delay {
            return;
        }
        let Some(phase) = self.active_phase.as_deref() else {
            return;
        };
        match self.mode {
            ProgressMode::Disabled => {}
            ProgressMode::Ansi => {
                if !is_phase_change
                    && let Some(last) = self.last_render_at
                    && now.saturating_duration_since(last) < self.min_interval
                {
                    return;
                }
                let line = format_progress_line(phase, self.count, elapsed);
                self.ctx.write_stderr(&format!("{ANSI_CLEAR_LINE}{line}"));
                self.line_active = true;
                self.last_render_at = Some(now);
            }
            ProgressMode::Plain => {
                if self.plain_phase_emitted {
                    return;
                }
                let line = format_progress_line(phase, self.count, elapsed);
                self.ctx.write_stderr_line(&line);
                self.plain_phase_emitted = true;
                self.last_render_at = Some(now);
            }
        }
    }
}

impl Drop for ProgressReporter<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.clear();
            self.finished = true;
        }
    }
}

pub(super) fn resolve_initial_delay(env_override: Option<&str>) -> Duration {
    if let Some(ms) = env_override.and_then(|v| v.parse::<u64>().ok()) {
        return Duration::from_millis(ms);
    }
    DEFAULT_INITIAL_DELAY
}

fn resolve_progress_mode(
    is_json: bool,
    is_quiet: bool,
    stderr_is_tty: bool,
    enable_stderr_vt: impl FnOnce() -> VtEnableResult,
) -> ProgressMode {
    if is_json || is_quiet || !stderr_is_tty {
        return ProgressMode::Disabled;
    }
    if crate::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return ProgressMode::Plain;
    }
    if crate::env::var_os("TERM").is_some_and(|v| v == "dumb") {
        return ProgressMode::Plain;
    }
    if matches!(enable_stderr_vt(), VtEnableResult::Failed) {
        return ProgressMode::Plain;
    }
    ProgressMode::Ansi
}

fn format_progress_line(
    escaped_phase: &str,
    count: Option<(u64, Option<u64>)>,
    elapsed: Duration,
) -> String {
    let timing = format_elapsed(elapsed);
    match count {
        Some((completed, Some(total))) => {
            format!("ord: {escaped_phase} ({completed}/{total}, {timing})")
        }
        Some((completed, None)) => format!("ord: {escaped_phase} ({completed}, {timing})"),
        None => format!("ord: {escaped_phase} ({timing})"),
    }
}

#[cfg(test)]
mod tests;
