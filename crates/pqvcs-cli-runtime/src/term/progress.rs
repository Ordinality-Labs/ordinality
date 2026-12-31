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
mod tests {
    use super::*;
    use crate::env::EnvGuard;
    use crate::run_context::OutputBuffer;
    use crate::term::{Presentation, Verbosity};

    fn buffered_context(presentation: Presentation) -> (RunContext, OutputBuffer, OutputBuffer) {
        let stdout = OutputBuffer::new();
        let stderr = OutputBuffer::new();
        let ctx = RunContext::without_directory(presentation)
            .with_output_buffers(stdout.clone(), stderr.clone());
        (ctx, stdout, stderr)
    }

    #[test]
    fn format_elapsed_covers_milliseconds_seconds_minutes_hours_and_max() {
        assert_eq!(format_elapsed(Duration::from_millis(0)), "0ms");
        assert_eq!(format_elapsed(Duration::from_millis(240)), "240ms");
        assert_eq!(format_elapsed(Duration::from_millis(999)), "999ms");
        assert_eq!(format_elapsed(Duration::from_millis(1_000)), "1.0s");
        assert_eq!(format_elapsed(Duration::from_millis(1_450)), "1.4s");
        assert_eq!(format_elapsed(Duration::from_millis(59_999)), "59.9s");
        assert_eq!(format_elapsed(Duration::from_secs(60)), "1m 0s");
        assert_eq!(format_elapsed(Duration::from_secs(72)), "1m 12s");
        assert_eq!(format_elapsed(Duration::from_secs(3_599)), "59m 59s");
        assert_eq!(format_elapsed(Duration::from_secs(3_600)), "1h 0m 0s");
        assert_eq!(format_elapsed(Duration::from_secs(3_723)), "1h 2m 3s");
        // Checked arithmetic must never panic on Duration::MAX.
        let max_str = format_elapsed(Duration::MAX);
        assert!(max_str.contains('h') && max_str.contains('m') && max_str.ends_with('s'));
    }

    #[test]
    fn gating_suppresses_non_tty_quiet_and_json() {
        let mut env = EnvGuard::new();
        env.remove("NO_COLOR");
        env.remove("TERM");

        let start = Instant::now();
        let later = start + Duration::from_secs(1);

        // Buffered RunContext reports stderr_is_terminal() == false by default.
        let (ctx, _stdout, stderr) = buffered_context(Presentation::plain());
        assert!(!ctx.stderr_is_terminal());
        let mut reporter = ProgressReporter::new(&ctx);
        assert!(!reporter.is_enabled());
        reporter.phase_at("verifying objects...", Some((10, Some(20))), later);
        reporter.finish();
        assert!(stderr.take_bytes().is_empty());

        // --quiet suppresses progress even when stderr is a TTY.
        let quiet_pres = Presentation {
            verbosity: Verbosity::Quiet,
            ..Presentation::plain()
        };
        let (ctx_quiet, _stdout, stderr_quiet) = buffered_context(quiet_pres);
        let mut reporter_quiet = ProgressReporter::with_hooks(
            &ctx_quiet,
            true,
            || VtEnableResult::Enabled,
            start,
            DEFAULT_INITIAL_DELAY,
            DEFAULT_MIN_INTERVAL,
        );
        assert!(!reporter_quiet.is_enabled());
        reporter_quiet.phase_at("verifying objects...", None, later);
        reporter_quiet.finish();
        assert!(stderr_quiet.take_bytes().is_empty());

        // --json suppresses progress even when stderr is a TTY.
        let (ctx_json, _stdout, stderr_json) = buffered_context(Presentation::json());
        let mut reporter_json = ProgressReporter::with_hooks(
            &ctx_json,
            true,
            || VtEnableResult::Enabled,
            start,
            DEFAULT_INITIAL_DELAY,
            DEFAULT_MIN_INTERVAL,
        );
        assert!(!reporter_json.is_enabled());
        reporter_json.phase_at("verifying objects...", None, later);
        reporter_json.finish();
        assert!(stderr_json.take_bytes().is_empty());
    }

    #[test]
    fn ansi_tty_respects_delay_throttle_counts_and_clears_on_finish() {
        let mut env = EnvGuard::new();
        env.remove("NO_COLOR");
        env.remove("TERM");

        let (ctx, _stdout, stderr) = buffered_context(Presentation::plain());
        let start = Instant::now();
        let mut reporter = ProgressReporter::with_hooks(
            &ctx,
            true,
            || VtEnableResult::Enabled,
            start,
            Duration::from_millis(150),
            Duration::from_millis(80),
        );
        assert!(reporter.is_enabled());

        // Before initial delay: zero bytes emitted.
        reporter.phase_at(
            "scanning objects...",
            None,
            start + Duration::from_millis(50),
        );
        reporter.set_count_at(5, Some(100), start + Duration::from_millis(100));
        assert!(stderr.take_bytes().is_empty());

        // At/after initial delay: count update renders in place with ANSI clear.
        reporter.set_count_at(10, Some(100), start + Duration::from_millis(200));
        let first = String::from_utf8(stderr.take_bytes()).unwrap();
        assert_eq!(first, "\r\x1b[2Kord: scanning objects... (10/100, 200ms)");

        // Within throttle interval (200ms + 40ms < 280ms): suppressed.
        reporter.set_count_at(15, Some(100), start + Duration::from_millis(240));
        assert!(stderr.take_bytes().is_empty());

        // Past throttle interval: renders updated count.
        reporter.set_count_at(50, Some(100), start + Duration::from_millis(300));
        let second = String::from_utf8(stderr.take_bytes()).unwrap();
        assert_eq!(second, "\r\x1b[2Kord: scanning objects... (50/100, 300ms)");

        // Phase transition renders immediately even within throttle interval.
        reporter.phase_at(
            "packing objects...",
            None,
            start + Duration::from_millis(320),
        );
        let third = String::from_utf8(stderr.take_bytes()).unwrap();
        assert_eq!(third, "\r\x1b[2Kord: packing objects... (320ms)");

        // Finish clears the active transient line cleanly.
        reporter.finish();
        let cleared = String::from_utf8(stderr.take_bytes()).unwrap();
        assert_eq!(cleared, "\r\x1b[2K");
    }

    #[test]
    fn drop_clears_active_line_on_early_return_and_clear_is_idempotent() {
        let mut env = EnvGuard::new();
        env.remove("NO_COLOR");
        env.remove("TERM");

        let (ctx, _stdout, stderr) = buffered_context(Presentation::plain());
        let start = Instant::now();
        {
            let mut reporter = ProgressReporter::with_hooks(
                &ctx,
                true,
                || VtEnableResult::Enabled,
                start,
                Duration::from_millis(150),
                Duration::from_millis(80),
            );
            reporter.phase_at(
                "verifying signatures...",
                None,
                start + Duration::from_millis(200),
            );
            let rendered = String::from_utf8(stderr.take_bytes()).unwrap();
            assert_eq!(rendered, "\r\x1b[2Kord: verifying signatures... (200ms)");

            // Explicit clear before emitting a warning, then another clear is a no-op.
            reporter.clear();
            assert_eq!(String::from_utf8(stderr.take_bytes()).unwrap(), "\r\x1b[2K");
            reporter.clear();
            assert!(stderr.take_bytes().is_empty());

            // Render a second phase and let Drop clear it without calling finish().
            reporter.phase_at(
                "verifying objects...",
                Some((3, None)),
                start + Duration::from_millis(1_400),
            );
            let rendered2 = String::from_utf8(stderr.take_bytes()).unwrap();
            assert_eq!(rendered2, "\r\x1b[2Kord: verifying objects... (3, 1.4s)");
        }
        assert_eq!(String::from_utf8(stderr.take_bytes()).unwrap(), "\r\x1b[2K");
    }

    #[test]
    fn no_color_term_dumb_and_vt_failure_fall_back_to_plain_non_ansi_lines() {
        let mut env = EnvGuard::new();
        let start = Instant::now();

        // 1. NO_COLOR=1 -> Plain milestone lines with zero 0x1b bytes.
        env.set("NO_COLOR", "1");
        env.remove("TERM");
        let (ctx, _stdout, stderr) = buffered_context(Presentation::plain());
        let mut reporter = ProgressReporter::with_hooks(
            &ctx,
            true,
            || VtEnableResult::Enabled,
            start,
            Duration::from_millis(150),
            Duration::from_millis(80),
        );
        reporter.phase_at(
            "verifying objects...",
            Some((1, Some(10))),
            start + Duration::from_millis(200),
        );
        // Repeated count updates in the same phase do not spam dumb/plain terminals.
        reporter.set_count_at(5, Some(10), start + Duration::from_millis(500));
        reporter.phase_at(
            "verifying git bridge...",
            None,
            start + Duration::from_millis(1_200),
        );
        reporter.finish();
        let out = String::from_utf8(stderr.take_bytes()).unwrap();
        assert!(
            !out.contains('\x1b'),
            "NO_COLOR must not emit ANSI escapes: {out:?}"
        );
        assert!(
            !out.contains('\r'),
            "Plain fallback must not emit CR overwrites: {out:?}"
        );
        assert_eq!(
            out,
            "ord: verifying objects... (1/10, 200ms)\nord: verifying git bridge... (1.2s)\n"
        );

        // 2. Empty NO_COLOR does NOT disable ANSI.
        env.set("NO_COLOR", "");
        let (ctx_empty_nc, _stdout, stderr_empty_nc) = buffered_context(Presentation::plain());
        let mut reporter_empty_nc = ProgressReporter::with_hooks(
            &ctx_empty_nc,
            true,
            || VtEnableResult::Enabled,
            start,
            Duration::from_millis(150),
            Duration::from_millis(80),
        );
        reporter_empty_nc.phase_at("packing...", None, start + Duration::from_millis(200));
        reporter_empty_nc.finish();
        let out_empty_nc = String::from_utf8(stderr_empty_nc.take_bytes()).unwrap();
        assert!(out_empty_nc.contains("\r\x1b[2K"));

        // 3. TERM=dumb -> Plain fallback with zero 0x1b bytes.
        env.remove("NO_COLOR");
        env.set("TERM", "dumb");
        let (ctx_dumb, _stdout, stderr_dumb) = buffered_context(Presentation::plain());
        let mut reporter_dumb = ProgressReporter::with_hooks(
            &ctx_dumb,
            true,
            || VtEnableResult::Enabled,
            start,
            Duration::from_millis(150),
            Duration::from_millis(80),
        );
        reporter_dumb.phase_at("syncing...", None, start + Duration::from_millis(250));
        reporter_dumb.finish();
        let out_dumb = String::from_utf8(stderr_dumb.take_bytes()).unwrap();
        assert!(!out_dumb.contains('\x1b'));
        assert_eq!(out_dumb, "ord: syncing... (250ms)\n");

        // 4. Win32 stderr VT enablement failure -> Plain fallback with zero 0x1b bytes.
        env.remove("TERM");
        let (ctx_vt_fail, _stdout, stderr_vt_fail) = buffered_context(Presentation::plain());
        let mut reporter_vt_fail = ProgressReporter::with_hooks(
            &ctx_vt_fail,
            true,
            || VtEnableResult::Failed,
            start,
            Duration::from_millis(150),
            Duration::from_millis(80),
        );
        reporter_vt_fail.phase_at(
            "pulling policy...",
            None,
            start + Duration::from_millis(300),
        );
        reporter_vt_fail.finish();
        let out_vt_fail = String::from_utf8(stderr_vt_fail.take_bytes()).unwrap();
        assert!(!out_vt_fail.contains('\x1b'));
        assert_eq!(out_vt_fail, "ord: pulling policy... (300ms)\n");
    }

    #[test]
    fn phase_labels_escape_untrusted_control_sequences() {
        let mut env = EnvGuard::new();
        env.remove("NO_COLOR");
        env.remove("TERM");

        let (ctx, _stdout, stderr) = buffered_context(Presentation::plain());
        let start = Instant::now();
        let mut reporter = ProgressReporter::with_hooks(
            &ctx,
            true,
            || VtEnableResult::Enabled,
            start,
            Duration::from_millis(150),
            Duration::from_millis(80),
        );
        reporter.phase_at(
            "branch \x1b[31mred\nline",
            None,
            start + Duration::from_millis(200),
        );
        let rendered = String::from_utf8(stderr.take_bytes()).unwrap();
        // Only the leading ANSI_CLEAR_LINE escape is present; the injected ESC and newline are escaped.
        let body = rendered.strip_prefix(ANSI_CLEAR_LINE).unwrap();
        assert!(
            !body.contains('\x1b'),
            "injected ESC must be escaped: {body:?}"
        );
        assert!(
            !body.contains('\n'),
            "injected newline must be escaped: {body:?}"
        );
        reporter.finish();
    }
}
