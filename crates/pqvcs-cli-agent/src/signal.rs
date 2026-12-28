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
use std::process::{Child, ExitStatus};
use std::thread;
use std::time::{Duration, Instant};

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::keys::Signer;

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

/// Polling interval while supervising a child process against a wall-clock deadline.
const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Grace period between `SIGTERM` and `SIGKILL` when a child exceeds its deadline.
const TERM_GRACE_PERIOD: Duration = Duration::from_secs(2);

/// Reserve before delegation `expiry` for child termination and `RUN_END` signing.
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

/// Supervision deadline selected from the configured TTL, the TTL remaining
/// when supervision starts, and the optional wall-clock timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DeadlinePlan {
    /// How long the child may still run from now.
    budget: Duration,
    /// Configured limit reported when `budget` expires.
    limit: Duration,
    /// Why the deadline triggered (`"timeout"` or `"delegation ttl"`).
    reason: &'static str,
    /// Grace period before force-kill escalation.
    grace: Duration,
}

/// Selects the supervision deadline. `ttl` is the signed delegation length,
/// while `ttl_remaining` is what is left of it after repository setup and child
/// spawn; without that distinction startup time is incorrectly given to the
/// child a second time and finalization can run past the signed expiry.
fn deadline_plan(
    ttl: Duration,
    ttl_remaining: Duration,
    timeout: Option<Duration>,
) -> DeadlinePlan {
    let reserve = FINALIZATION_RESERVE.min(ttl.checked_div(2).unwrap_or(Duration::ZERO));
    let half_reserve = reserve.checked_div(2).unwrap_or(Duration::ZERO);
    let delegation_budget = ttl_remaining.saturating_sub(reserve);
    match timeout {
        Some(t) if t <= delegation_budget => {
            let max_grace = ttl_remaining.saturating_sub(t).saturating_sub(half_reserve);
            let grace = TERM_GRACE_PERIOD.min(max_grace.max(Duration::from_millis(200)));
            DeadlinePlan {
                budget: t,
                limit: t,
                reason: "timeout",
                grace,
            }
        }
        _ => {
            let grace = TERM_GRACE_PERIOD.min(half_reserve.max(Duration::from_millis(100)));
            DeadlinePlan {
                budget: delegation_budget,
                limit: ttl,
                reason: "delegation ttl",
                grace,
            }
        }
    }
}

/// Reads the signed delegation window as its total length and the time left
/// when supervision starts. The signed record is authoritative: repository
/// setup, signing, and spawning the child have already consumed part of it.
fn delegation_window(agent: &Signer) -> Result<(Duration, Duration), CliError> {
    let Signer::Agent { delegation, .. } = agent else {
        return Err(
            KernelError::InvalidParams("agent child supervision requires an agent signer").into(),
        );
    };
    let record = delegation.decode_record().map_err(KernelError::from)?;
    let ttl = Duration::from_millis(record.expiry.saturating_sub(record.not_before));
    let remaining = Duration::from_millis(record.expiry.saturating_sub(SystemClock.now())).min(ttl);
    Ok((ttl, remaining))
}

/// Supervises `child` against the earlier of `timeout` and the signed
/// delegation expiry (minus a short finalization reserve so `Agent_Key` can
/// still sign `RUN_END`).
pub(crate) fn wait_for_agent_child(
    child: &mut Child,
    agent: &Signer,
    timeout: Option<Duration>,
    program: &OsStr,
) -> Result<ChildWaitOutcome, CliError> {
    let (ttl, ttl_remaining) = delegation_window(agent)?;
    let plan = deadline_plan(ttl, ttl_remaining, timeout);
    let deadline = Instant::now()
        .checked_add(plan.budget)
        .unwrap_or_else(Instant::now);
    let mut outcome = wait_for_child_with_deadline(child, deadline, plan.grace, program)?;
    if outcome.timed_out {
        outcome.limit_ms = Some(u64::try_from(plan.limit.as_millis()).unwrap_or(u64::MAX));
        outcome.limit_label = Some(crate::prefs::AgentDuration::format(plan.limit));
        outcome.reason = plan.reason;
    }
    Ok(outcome)
}

/// Waits for `child` to exit before `deadline`. If `deadline` elapses first,
/// sends `SIGTERM` to the child process group on Unix (or terminates the child
/// on Windows), waits up to `grace` for a clean exit, escalates to `SIGKILL`
/// if needed, and reaps the child before returning.
pub(crate) fn wait_for_child_with_deadline(
    child: &mut Child,
    deadline: Instant,
    grace: Duration,
    program: &OsStr,
) -> Result<ChildWaitOutcome, CliError> {
    loop {
        if let Some(status) = child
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

    // Deadline expired: request graceful termination first on Unix, or terminate on Windows.
    let child_pid = child.id();
    #[cfg(unix)]
    imp::terminate_child_group(child_pid, false);
    #[cfg(not(unix))]
    {
        let _ = child_pid;
        let _ = child.kill();
    }

    let kill_at = Instant::now()
        .checked_add(grace)
        .unwrap_or_else(Instant::now);
    loop {
        if let Some(status) = child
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

    // Grace period elapsed: escalate to SIGKILL / hard kill and reap.
    #[cfg(unix)]
    imp::terminate_child_group(child_pid, true);
    let _ = child.kill();
    let status = child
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
