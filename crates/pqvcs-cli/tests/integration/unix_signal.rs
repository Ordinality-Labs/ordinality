//! Unix signal and readiness polling helpers for `ord agent` integration tests.

use std::io;
use std::path::Path;
use std::process::Child;
use std::thread;
use std::time::{Duration, Instant};

pub(crate) const POLL: Duration = Duration::from_millis(2);
const WAIT_TIMEOUT: Duration = Duration::from_secs(10);

#[allow(unsafe_code)]
fn kill_raw(target: libc::pid_t, sig: libc::c_int) -> io::Result<()> {
    // SAFETY: `libc::kill` is a standard POSIX syscall taking a pid/pgid and
    // signal number with no pointer arguments.
    let rc = unsafe { libc::kill(target, sig) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Sends `sig` directly to `pid`.
pub(crate) fn send_signal(pid: u32, sig: libc::c_int) -> io::Result<()> {
    let target = libc::pid_t::try_from(pid).expect("pid fits in libc::pid_t");
    kill_raw(target, sig)
}

/// Sends `sig` to the process group `-pgid`.
pub(crate) fn send_signal_to_group(pgid: u32, sig: libc::c_int) -> io::Result<()> {
    let target = libc::pid_t::try_from(pgid).expect("pgid fits in libc::pid_t");
    kill_raw(-target, sig)
}

/// Polls until `path` exists, failing fast if `child` exits early or times out.
pub(crate) fn wait_for_file(path: &Path, child: &mut Child, label: &str) {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    while !path.exists() {
        if let Some(status) = child.try_wait().unwrap() {
            panic!(
                "child exited ({status}) before writing {label} file {}",
                path.display()
            );
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {label} file {}",
            path.display()
        );
        thread::sleep(POLL);
    }
}

#[cfg(target_os = "linux")]
fn proc_sigcgt_has_agent_handlers(pid: u32) -> bool {
    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return false;
    };
    let required = (1u64 << (libc::SIGINT - 1)) | (1u64 << (libc::SIGTERM - 1));
    for line in status.lines() {
        if let Some(hex_mask) = line.strip_prefix("SigCgt:")
            && let Ok(mask) = u64::from_str_radix(hex_mask.trim(), 16)
        {
            return (mask & required) == required;
        }
    }
    false
}

/// Waits until `ord agent` has installed its `SIGINT`/`SIGTERM` handlers via
/// `SignalGuard::install`.
#[cfg(target_os = "linux")]
pub(crate) fn wait_for_signal_guard(pid: u32, child: &mut Child) {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    while !proc_sigcgt_has_agent_handlers(pid) {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("ord agent exited ({status}) before installing signal handlers");
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for ord agent pid {pid} to install SIGINT/SIGTERM handlers"
        );
        thread::sleep(POLL);
    }
}

/// Fallback on non-Linux Unix hosts without `/proc/<pid>/status`.
#[cfg(not(target_os = "linux"))]
pub(crate) fn wait_for_signal_guard(_pid: u32, child: &mut Child) {
    thread::sleep(Duration::from_millis(15));
    if let Some(status) = child.try_wait().unwrap() {
        panic!("ord agent exited ({status}) before installing signal handlers");
    }
}
