//! Isolated RAII signal guard for `ord agent` child supervision.
//!
//! This module is one of the small FFI-isolated modules in `pqvcs-cli` allowed
//! to use `unsafe`. While `ord agent` waits for its child process:
//!
//! - On Unix, `SIGINT` and `SIGTERM` are caught with an async-signal-safe
//!   handler backed by atomic state. On the first signal, `SIGTERM` is
//!   forwarded to the child PID and the wrapper waits for the child to exit so
//!   it can record `RUN_END`. On a second interrupt signal, default signal
//!   handling is restored and the signal is re-raised so a hung child cannot
//!   trap the user.
//! - On Windows, `SetConsoleCtrlHandler` catches `CTRL_C_EVENT` and
//!   `CTRL_BREAK_EVENT`. The first event is handled so the wrapper can wait for
//!   the child and record `RUN_END`; a second event unregisters the handler and
//!   returns `FALSE` so default termination runs promptly.

#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::path::Path;
use std::process::ExitStatus;
use std::thread;
use std::time::{Duration, Instant};

use pqvcs_kernel::clock::{Clock, SystemClock};

use crate::error::CliError;

#[cfg(unix)]
mod imp {
    use std::io;
    use std::mem;
    use std::ptr;
    use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

    static SIGNAL_COUNT: AtomicUsize = AtomicUsize::new(0);
    static CHILD_PID: AtomicI32 = AtomicI32::new(0);

    /// Async-signal-safe handler for `SIGINT` and `SIGTERM`.
    extern "C" fn handle_signal(sig: libc::c_int) {
        let prev = SIGNAL_COUNT.fetch_add(1, Ordering::SeqCst);
        if prev == 0 {
            if sig == libc::SIGTERM || sig == libc::SIGINT {
                let pid = CHILD_PID.load(Ordering::SeqCst);
                if pid > 0 {
                    // SAFETY: `libc::kill` is async-signal-safe and `pid > 0`
                    // targets only the supervised child process group (or PID
                    // fallback) while it is still live (cleared immediately
                    // after waiting).
                    unsafe {
                        let pgid = pid.checked_neg();
                        if pgid.is_none_or(|g| libc::kill(g, sig) != 0) {
                            let _ = libc::kill(pid, sig);
                        }
                    }
                }
            }
            return;
        }

        // Second interrupt signal: restore default handling and exit promptly
        // so a hung child cannot trap the user.
        // SAFETY: `sigaction`, `sigemptyset`, `sigaddset`, `sigprocmask`,
        // `raise`, and `_exit` are all POSIX async-signal-safe.
        unsafe {
            let mut dfl: libc::sigaction = mem::zeroed();
            dfl.sa_sigaction = libc::SIG_DFL;
            let _ = libc::sigemptyset(&mut dfl.sa_mask);
            dfl.sa_flags = 0;
            let _ = libc::sigaction(libc::SIGINT, &dfl, ptr::null_mut());
            let _ = libc::sigaction(libc::SIGTERM, &dfl, ptr::null_mut());

            let mut set: libc::sigset_t = mem::zeroed();
            let _ = libc::sigemptyset(&mut set);
            let _ = libc::sigaddset(&mut set, sig);
            let _ = libc::sigprocmask(libc::SIG_UNBLOCK, &set, ptr::null_mut());

            let _ = libc::raise(sig);
            let code = if sig > 0 {
                128_i32.saturating_add(sig)
            } else {
                1
            };
            libc::_exit(code);
        }
    }

    /// Active Unix `SIGINT`/`SIGTERM` guard restored on drop.
    pub(super) struct Guard {
        old_sigint: libc::sigaction,
        old_sigterm: libc::sigaction,
    }

    impl Guard {
        pub(super) fn install(child_pid: u32) -> io::Result<Self> {
            SIGNAL_COUNT.store(0, Ordering::SeqCst);
            let pid = i32::try_from(child_pid).unwrap_or(0);
            CHILD_PID.store(pid, Ordering::SeqCst);

            // SAFETY: `action`, `old_sigint`, and `old_sigterm` are valid
            // `libc::sigaction` structs and `handle_signal` is an
            // async-signal-safe `extern "C"` signal handler.
            unsafe {
                let mut action: libc::sigaction = mem::zeroed();
                action.sa_sigaction = handle_signal as *const () as usize;
                if libc::sigemptyset(&mut action.sa_mask) != 0 {
                    CHILD_PID.store(0, Ordering::SeqCst);
                    return Err(io::Error::last_os_error());
                }
                action.sa_flags = 0;

                let mut old_sigint: libc::sigaction = mem::zeroed();
                if libc::sigaction(libc::SIGINT, &action, &mut old_sigint) != 0 {
                    CHILD_PID.store(0, Ordering::SeqCst);
                    return Err(io::Error::last_os_error());
                }

                let mut old_sigterm: libc::sigaction = mem::zeroed();
                if libc::sigaction(libc::SIGTERM, &action, &mut old_sigterm) != 0 {
                    let err = io::Error::last_os_error();
                    let _ = libc::sigaction(libc::SIGINT, &old_sigint, ptr::null_mut());
                    CHILD_PID.store(0, Ordering::SeqCst);
                    return Err(err);
                }

                Ok(Self {
                    old_sigint,
                    old_sigterm,
                })
            }
        }

        pub(super) fn clear_child(&self) {
            CHILD_PID.store(0, Ordering::SeqCst);
        }
    }

    pub(super) fn terminate_child_group(child_pid: u32, force: bool) {
        let Ok(pid) = i32::try_from(child_pid) else {
            return;
        };
        if pid <= 0 {
            return;
        }
        let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
        // SAFETY: `libc::kill` with `-pid` signals the supervised child's own
        // process group created via `CommandExt::process_group(0)`, falling
        // back to `pid` if the process group is not separately addressable.
        unsafe {
            let pgid = pid.checked_neg();
            if pgid.is_none_or(|g| libc::kill(g, sig) != 0) {
                let _ = libc::kill(pid, sig);
            }
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            CHILD_PID.store(0, Ordering::SeqCst);
            // SAFETY: `self.old_sigint` and `self.old_sigterm` were populated
            // by `libc::sigaction` in `Guard::install`.
            unsafe {
                let _ = libc::sigaction(libc::SIGINT, &self.old_sigint, ptr::null_mut());
                let _ = libc::sigaction(libc::SIGTERM, &self.old_sigterm, ptr::null_mut());
            }
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use windows_sys::core::BOOL;
    use windows_sys::Win32::System::Console::{
        SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_C_EVENT,
    };

    static SIGNAL_COUNT: AtomicUsize = AtomicUsize::new(0);

    /// Windows console control handler for `CTRL_C_EVENT` and `CTRL_BREAK_EVENT`.
    unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> BOOL {
        if ctrl_type != CTRL_C_EVENT && ctrl_type != CTRL_BREAK_EVENT {
            return 0;
        }
        let prev = SIGNAL_COUNT.fetch_add(1, Ordering::SeqCst);
        if prev == 0 {
            // First Ctrl-C / Ctrl-Break: stay alive so `child.wait()` finishes
            // and `ord agent` records `RUN_END`.
            return 1;
        }
        // Second Ctrl-C / Ctrl-Break: unregister and defer to default
        // termination so a hung child cannot trap the user.
        // SAFETY: `console_ctrl_handler` was registered by `Guard::install`.
        unsafe {
            let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), 0);
        }
        0
    }

    /// Active Windows console control handler guard unregistered on drop.
    pub(super) struct Guard;

    impl Guard {
        pub(super) fn install(_child_pid: u32) -> io::Result<Self> {
            SIGNAL_COUNT.store(0, Ordering::SeqCst);
            // SAFETY: `console_ctrl_handler` has the required `PHANDLER_ROUTINE`
            // ABI and is unregistered in `Drop`.
            let ok = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 1) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self)
        }

        pub(super) fn clear_child(&self) {}
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            // SAFETY: `console_ctrl_handler` was registered in `Guard::install`.
            unsafe {
                let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), 0);
            }
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use std::io;

    pub(super) struct Guard;

    impl Guard {
        pub(super) fn install(_child_pid: u32) -> io::Result<Self> {
            Ok(Self)
        }

        pub(super) fn clear_child(&self) {}
    }
}

/// Terminates the supervised Unix child's process group (or PID fallback).
#[cfg(unix)]
pub(crate) fn terminate_unix_process_group(child_pid: u32, force: bool) {
    imp::terminate_child_group(child_pid, force);
}

/// Polling interval while supervising a child process against a wall-clock deadline.
const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Grace period between `SIGTERM` and `SIGKILL` when a child exceeds its deadline.
const TERM_GRACE_PERIOD: Duration = Duration::from_secs(2);

/// Reserve before delegation `expiry` so `Agent_Key` can still sign `RUN_END`.
const FINALIZATION_RESERVE: Duration = Duration::from_secs(2);

/// Result of supervising a child process with a wall-clock deadline.
#[derive(Debug, Clone)]
pub(crate) struct ChildWaitOutcome {
    /// Final process exit status after reaping the child.
    pub(crate) status: ExitStatus,
    /// Whether the child exceeded the supervision deadline and was terminated.
    pub(crate) timed_out: bool,
    /// Whether force-kill (`SIGKILL` / `TerminateProcess`) was needed after the grace period.
    pub(crate) forced_kill: bool,
    /// Effective deadline limit in milliseconds when `timed_out` is true.
    pub(crate) limit_ms: Option<u64>,
    /// Formatted limit label (e.g. `2s`, `15m`) when `timed_out` is true.
    limit_label: Option<String>,
    /// Why the deadline triggered (`"timeout"` or `"delegation ttl"`).
    reason: &'static str,
}

impl ChildWaitOutcome {
    /// Converts a timeout outcome into [`CliError::AgentTimeout`].
    pub(crate) fn timeout_error(&self) -> Option<CliError> {
        if !self.timed_out {
            return None;
        }
        Some(CliError::AgentTimeout {
            limit: self.limit_label.clone().unwrap_or_default(),
            reason: self.reason,
            forced_kill: self.forced_kill,
        })
    }
}

/// Delegation timing window captured when the delegation record is created so
/// child supervision subtracts startup latency before computing its deadline.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DelegationBudget {
    ttl: Duration,
    not_before: u64,
    expiry: u64,
    started: Instant,
}

impl DelegationBudget {
    /// Starts a new delegation timing window for `ttl` using [`SystemClock`].
    pub(crate) fn start(ttl: Duration) -> Result<Self, CliError> {
        let not_before = SystemClock.now();
        let started = Instant::now();
        let length = u64::try_from(ttl.as_millis())
            .map_err(|_| CliError::BadAgentArgs("the delegation length overflows"))?;
        let expiry = not_before
            .checked_add(length)
            .ok_or(CliError::BadAgentArgs("the delegation expiry overflows"))?;
        Ok(Self {
            ttl,
            not_before,
            expiry,
            started,
        })
    }

    /// Wall-clock `not_before` timestamp in milliseconds since the Unix epoch.
    pub(crate) fn not_before(&self) -> u64 {
        self.not_before
    }

    /// Wall-clock `expiry` timestamp in milliseconds since the Unix epoch.
    pub(crate) fn expiry(&self) -> u64 {
        self.expiry
    }

    /// Remaining time before delegation `expiry`, taking the minimum of the
    /// monotonic elapsed budget and wall-clock time remaining until `expiry`.
    pub(crate) fn remaining(&self, now_ms: u64) -> Duration {
        let monotonic_remaining = self.ttl.saturating_sub(self.started.elapsed());
        let wall_remaining = Duration::from_millis(self.expiry.saturating_sub(now_ms));
        monotonic_remaining.min(wall_remaining)
    }
}

/// Resolves the finalization reserve before delegation `expiry`, honoring
/// [`crate::prefs::AGENT_FINALIZATION_RESERVE_ENV`] for tests when set to a
/// valid positive integer in `1..=2000` (clamped strictly below `ttl`), and
/// falling back to `min(FINALIZATION_RESERVE, ttl / 4)` otherwise.
fn resolve_finalization_reserve(ttl: Duration, raw: Option<&str>) -> Duration {
    const MAX_OVERRIDE_MS: u64 = 2_000;
    let default_reserve = FINALIZATION_RESERVE.min(ttl.checked_div(4).unwrap_or(Duration::ZERO));
    let Some(ms) = raw
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&ms| (1..=MAX_OVERRIDE_MS).contains(&ms))
    else {
        return default_reserve;
    };
    let max_for_ttl = ttl.saturating_sub(Duration::from_millis(1));
    Duration::from_millis(ms).min(max_for_ttl)
}

/// Computes `(budget, reported_limit, reason, grace)` for child supervision,
/// anchored to `remaining_ttl` before delegation `expiry` while preserving
/// the configured `ttl` for timeout error reporting.
fn compute_supervision_plan(
    ttl: Duration,
    remaining_ttl: Duration,
    timeout: Option<Duration>,
) -> (Duration, Duration, &'static str, Duration) {
    let raw_reserve = pqvcs_cli_core::env::var(crate::prefs::AGENT_FINALIZATION_RESERVE_ENV).ok();
    let reserve = resolve_finalization_reserve(ttl, raw_reserve.as_deref());
    let delegation_budget = remaining_ttl.saturating_sub(reserve);
    let available_reserve = remaining_ttl.min(reserve);
    let half_reserve = available_reserve.checked_div(2).unwrap_or(Duration::ZERO);
    match timeout {
        Some(t) if t <= delegation_budget => {
            let max_grace = remaining_ttl.saturating_sub(t).saturating_sub(half_reserve);
            let grace = TERM_GRACE_PERIOD.min(
                max_grace
                    .max(Duration::from_millis(200))
                    .min(remaining_ttl.saturating_sub(t)),
            );
            (t, t, "timeout", grace)
        }
        _ => {
            let grace = TERM_GRACE_PERIOD.min(
                half_reserve
                    .max(Duration::from_millis(100))
                    .min(available_reserve),
            );
            (delegation_budget, ttl, "delegation ttl", grace)
        }
    }
}

/// Supervises `child` against the earlier of `timeout` and the remaining time
/// before delegation `expiry` (minus a short finalization reserve so
/// `Agent_Key` can still sign `RUN_END`).
pub(crate) fn wait_for_agent_child(
    child: &mut crate::sandbox::SandboxedChild,
    delegation: DelegationBudget,
    timeout: Option<Duration>,
    program: &OsStr,
) -> Result<ChildWaitOutcome, CliError> {
    let remaining_ttl = delegation.remaining(SystemClock.now());
    let (budget, limit, reason, grace) =
        compute_supervision_plan(delegation.ttl, remaining_ttl, timeout);
    let deadline = Instant::now()
        .checked_add(budget)
        .unwrap_or_else(Instant::now);
    let mut outcome = wait_for_child_with_deadline(child, deadline, grace, program)?;
    if outcome.timed_out {
        outcome.limit_ms = Some(u64::try_from(limit.as_millis()).unwrap_or(u64::MAX));
        outcome.limit_label = Some(crate::prefs::AgentDuration::format(limit));
        outcome.reason = reason;
    }
    Ok(outcome)
}

#[cfg(any(test, debug_assertions))]
fn exit_status_from_code(code: i32) -> ExitStatus {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        let byte = u8::try_from(code).unwrap_or(1);
        ExitStatus::from_raw(i32::from(byte) << 8)
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::ExitStatusExt as _;
        ExitStatus::from_raw(u32::try_from(code).unwrap_or(1))
    }
}

/// Builds a normal-exit [`ChildWaitOutcome`] for the in-process agent child test hook.
#[cfg(any(test, debug_assertions))]
pub(crate) fn simulated_exit_outcome(exit_code: i32) -> ChildWaitOutcome {
    ChildWaitOutcome {
        status: exit_status_from_code(exit_code),
        timed_out: false,
        forced_kill: false,
        limit_ms: None,
        limit_label: None,
        reason: "",
    }
}

/// Builds a timed-out [`ChildWaitOutcome`] using the real supervision plan for
/// `delegation` and `timeout`, without sleeping for wall-clock duration.
#[cfg(any(test, debug_assertions))]
pub(crate) fn simulated_timeout_outcome(
    delegation: DelegationBudget,
    timeout: Option<Duration>,
    forced_kill: bool,
) -> ChildWaitOutcome {
    let remaining_ttl = delegation.remaining(SystemClock.now());
    let (_budget, limit, reason, _grace) =
        compute_supervision_plan(delegation.ttl, remaining_ttl, timeout);
    let code = if forced_kill { 137 } else { 143 };
    ChildWaitOutcome {
        status: exit_status_from_code(code),
        timed_out: true,
        forced_kill,
        limit_ms: Some(u64::try_from(limit.as_millis()).unwrap_or(u64::MAX)),
        limit_label: Some(crate::prefs::AgentDuration::format(limit)),
        reason,
    }
}

/// Waits for `child` to exit before `deadline`. If `deadline` elapses first,
/// sends `SIGTERM` to the child process group on Unix (or terminates the child
/// on Windows), waits up to `grace` for a clean exit, escalates to `SIGKILL`
/// if needed, and reaps the child before returning.
pub(crate) fn wait_for_child_with_deadline(
    child: &mut crate::sandbox::SandboxedChild,
    deadline: Instant,
    grace: Duration,
    program: &OsStr,
) -> Result<ChildWaitOutcome, CliError> {
    loop {
        if let Some(status) = child
            .child
            .try_wait()
            .map_err(|e| CliError::io(Path::new(program), e))?
        {
            return Ok(ChildWaitOutcome {
                status,
                timed_out: false,
                forced_kill: false,
                limit_ms: None,
                limit_label: None,
                reason: "",
            });
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        thread::sleep(remaining.min(POLL_INTERVAL));
    }

    // Deadline expired: request graceful termination of the entire process
    // tree (Unix process group or Windows Job Object).
    child.terminate_tree(false);

    let kill_at = Instant::now()
        .checked_add(grace)
        .unwrap_or_else(Instant::now);
    loop {
        if let Some(status) = child
            .child
            .try_wait()
            .map_err(|e| CliError::io(Path::new(program), e))?
        {
            return Ok(ChildWaitOutcome {
                status,
                timed_out: true,
                forced_kill: false,
                limit_ms: None,
                limit_label: None,
                reason: "",
            });
        }
        let now = Instant::now();
        if now >= kill_at {
            break;
        }
        let remaining = kill_at.saturating_duration_since(now);
        thread::sleep(remaining.min(POLL_INTERVAL));
    }

    // Grace period elapsed: escalate to SIGKILL / TerminateJobObject and reap.
    child.terminate_tree(true);
    let status = child
        .child
        .wait()
        .map_err(|e| CliError::io(Path::new(program), e))?;
    Ok(ChildWaitOutcome {
        status,
        timed_out: true,
        forced_kill: true,
        limit_ms: None,
        limit_label: None,
        reason: "",
    })
}

/// RAII signal guard active while `ord agent` supervises its child process.
pub(crate) struct SignalGuard(imp::Guard);

impl SignalGuard {
    /// Installs the interrupt signal guard for the supervised child `child_pid`.
    pub(crate) fn install(child_pid: u32) -> io::Result<Self> {
        imp::Guard::install(child_pid).map(Self)
    }

    /// Clears the supervised child PID once `child.wait()` has returned.
    pub(crate) fn clear_child(&self) {
        self.0.clear_child();
    }
}

impl fmt::Debug for SignalGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignalGuard").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
