//! Shared CI check polling loop for `ord pr checks --watch`.

use std::time::Duration;

use crate::error::CliError;
use crate::forge::CheckStatus;

/// Outcome of polling CI checks until completion, `--fail-fast`, or timeout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WatchChecksResult {
    pub checks: Vec<CheckStatus>,
    pub polls: usize,
    pub failed: bool,
    pub stopped_early: bool,
    pub timed_out: bool,
}

/// Returns true when a check bucket represents a terminal failure/cancellation.
pub(super) fn is_failed_check(check: &CheckStatus) -> bool {
    matches!(
        check.bucket.trim().to_ascii_lowercase().as_str(),
        "fail" | "failed" | "failure" | "error" | "timed_out" | "action_required" | "cancel"
    )
}

/// Returns true when a check bucket is still pending / in progress.
pub(super) fn is_pending_check(check: &CheckStatus) -> bool {
    !matches!(
        check.bucket.trim().to_ascii_lowercase().as_str(),
        "pass"
            | "passed"
            | "success"
            | "skipping"
            | "skipped"
            | "fail"
            | "failed"
            | "failure"
            | "error"
            | "timed_out"
            | "action_required"
            | "cancel"
    )
}

/// Summarizes `(passed, failed, pending)` counts for a list of checks.
pub(super) fn summarize_counts(checks: &[CheckStatus]) -> (usize, usize, usize) {
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut pending = 0usize;
    for check in checks {
        if is_failed_check(check) {
            failed = failed.saturating_add(1);
        } else if is_pending_check(check) {
            pending = pending.saturating_add(1);
        } else {
            passed = passed.saturating_add(1);
        }
    }
    (passed, failed, pending)
}

/// Polls `fetch` every `interval` until all checks reach a terminal state, or
/// immediately when `fail_fast` is enabled and any check fails.
#[cfg(test)]
pub(super) fn watch_checks_loop<F, S, O>(
    fetch: F,
    sleep: S,
    on_update: O,
    interval: Duration,
    fail_fast: bool,
) -> Result<WatchChecksResult, CliError>
where
    F: FnMut() -> Result<Vec<CheckStatus>, CliError>,
    S: FnMut(Duration),
    O: FnMut(usize, &[CheckStatus]),
{
    watch_checks_loop_with_timeout(
        fetch,
        sleep,
        on_update,
        || Duration::ZERO,
        interval,
        None,
        fail_fast,
    )
}

/// Polls `fetch` every `interval` until all checks reach a terminal state,
/// `fail_fast` triggers on a failure, or `elapsed()` reaches `timeout`.
pub(super) fn watch_checks_loop_with_timeout<F, S, O, E>(
    mut fetch: F,
    mut sleep: S,
    mut on_update: O,
    mut elapsed: E,
    interval: Duration,
    timeout: Option<Duration>,
    fail_fast: bool,
) -> Result<WatchChecksResult, CliError>
where
    F: FnMut() -> Result<Vec<CheckStatus>, CliError>,
    S: FnMut(Duration),
    O: FnMut(usize, &[CheckStatus]),
    E: FnMut() -> Duration,
{
    let mut polls = 0usize;
    loop {
        polls = polls.saturating_add(1);
        let checks = fetch()?;
        on_update(polls, &checks);
        let (_, failed_count, pending_count) = summarize_counts(&checks);
        if fail_fast && failed_count > 0 {
            return Ok(WatchChecksResult {
                checks,
                polls,
                failed: true,
                stopped_early: pending_count > 0,
                timed_out: false,
            });
        }
        if pending_count == 0 {
            return Ok(WatchChecksResult {
                checks,
                polls,
                failed: failed_count > 0,
                stopped_early: false,
                timed_out: false,
            });
        }
        if let Some(limit) = timeout
            && elapsed() >= limit
        {
            return Ok(WatchChecksResult {
                checks,
                polls,
                failed: failed_count > 0,
                stopped_early: true,
                timed_out: true,
            });
        }
        sleep(interval);
    }
}
