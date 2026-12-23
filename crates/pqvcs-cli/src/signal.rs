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

use std::fmt;
use std::io;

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
            if sig == libc::SIGTERM {
                let pid = CHILD_PID.load(Ordering::SeqCst);
                if pid > 0 {
                    // SAFETY: `libc::kill` is async-signal-safe and `pid > 0`
                    // targets only the supervised child process while it is
                    // still live (cleared immediately after `child.wait()`).
                    unsafe {
                        let _ = libc::kill(pid, libc::SIGTERM);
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
