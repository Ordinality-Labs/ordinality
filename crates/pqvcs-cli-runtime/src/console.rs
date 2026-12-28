//! Isolated Win32 console virtual terminal (VT) processing helper.
//!
//! This module is one of the small FFI-isolated modules in `pqvcs-cli` allowed
//! to use `unsafe`. On Windows, it enables `ENABLE_VIRTUAL_TERMINAL_PROCESSING`
//! on the standard output and standard error console handles so ANSI escape
//! sequences render properly rather than as raw escape bytes in Windows conhost.

#![allow(unsafe_code)]

/// Outcome of attempting to enable virtual terminal processing on a standard
/// console handle (stdout or stderr).
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VtEnableResult {
    /// Virtual terminal processing is active (already enabled, newly enabled,
    /// or not required on this platform).
    Enabled,
    /// Stdout is not a Win32 console handle (e.g. a non-console PTY such as
    /// MinTTY/MSYS2, or a redirected/invalid handle).
    NotConsole,
    /// Stdout is a Win32 console handle, but `SetConsoleMode` rejected
    /// `ENABLE_VIRTUAL_TERMINAL_PROCESSING`.
    Failed,
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetConsoleScreenBufferInfo, GetStdHandle, SetConsoleMode, CONSOLE_MODE,
        CONSOLE_SCREEN_BUFFER_INFO, ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_ERROR_HANDLE,
        STD_HANDLE, STD_OUTPUT_HANDLE,
    };

    use super::VtEnableResult;

    fn enable_vt_for_handle(std_handle: STD_HANDLE) -> VtEnableResult {
        // SAFETY: `GetStdHandle` has no preconditions and returns a
        // process-owned standard handle (or null / `INVALID_HANDLE_VALUE`)
        // that must not be closed by the caller.
        let handle = unsafe { GetStdHandle(std_handle) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return VtEnableResult::NotConsole;
        }

        let mut mode: CONSOLE_MODE = 0;
        // SAFETY: `handle` is non-null and not `INVALID_HANDLE_VALUE`, and
        // `&mut mode` is a valid writable pointer to a `CONSOLE_MODE`.
        let got_mode = unsafe { GetConsoleMode(handle, &mut mode) };
        if got_mode == 0 {
            return VtEnableResult::NotConsole;
        }

        if (mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0 {
            return VtEnableResult::Enabled;
        }

        // SAFETY: `handle` was verified as a Win32 console handle by
        // `GetConsoleMode` above.
        let set_ok = unsafe { SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) };
        if set_ok != 0 {
            VtEnableResult::Enabled
        } else {
            VtEnableResult::Failed
        }
    }

    pub(super) fn enable_stdout_vt() -> VtEnableResult {
        enable_vt_for_handle(STD_OUTPUT_HANDLE)
    }

    pub(super) fn enable_stderr_vt() -> VtEnableResult {
        enable_vt_for_handle(STD_ERROR_HANDLE)
    }

    pub(super) fn stdout_terminal_columns() -> Option<usize> {
        // SAFETY: `GetStdHandle` has no preconditions and returns a
        // process-owned standard handle (or null / `INVALID_HANDLE_VALUE`).
        let handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        // SAFETY: `CONSOLE_SCREEN_BUFFER_INFO` is a plain C struct of integer
        // fields where all-zeroes is a valid bit pattern.
        let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
        // SAFETY: `handle` is non-null and not `INVALID_HANDLE_VALUE`, and
        // `&mut info` is a valid writable pointer.
        let ok = unsafe { GetConsoleScreenBufferInfo(handle, &mut info) };
        if ok == 0 {
            return None;
        }
        let width = i32::from(info.srWindow.Right)
            .saturating_sub(i32::from(info.srWindow.Left))
            .saturating_add(1);
        usize::try_from(width).ok().filter(|&cols| cols > 0)
    }
}

#[cfg(unix)]
mod imp {
    use super::VtEnableResult;

    pub(super) fn enable_stdout_vt() -> VtEnableResult {
        VtEnableResult::Enabled
    }

    pub(super) fn enable_stderr_vt() -> VtEnableResult {
        VtEnableResult::Enabled
    }

    pub(super) fn stdout_terminal_columns() -> Option<usize> {
        // SAFETY: `libc::winsize` is a plain C struct of unsigned integer
        // fields where all-zeroes is a valid bit pattern.
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        // SAFETY: `STDOUT_FILENO` is a valid process file descriptor and
        // `&mut ws` points to a properly aligned, writable `libc::winsize`.
        let rc = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) };
        if rc == 0 && ws.ws_col > 0 {
            Some(usize::from(ws.ws_col))
        } else {
            None
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use super::VtEnableResult;

    pub(super) fn enable_stdout_vt() -> VtEnableResult {
        VtEnableResult::Enabled
    }

    pub(super) fn enable_stderr_vt() -> VtEnableResult {
        VtEnableResult::Enabled
    }

    pub(super) fn stdout_terminal_columns() -> Option<usize> {
        None
    }
}

/// Attempts to enable `ENABLE_VIRTUAL_TERMINAL_PROCESSING` on standard output.
pub(crate) fn enable_stdout_vt() -> VtEnableResult {
    imp::enable_stdout_vt()
}

/// Attempts to enable `ENABLE_VIRTUAL_TERMINAL_PROCESSING` on standard error.
pub(crate) fn enable_stderr_vt() -> VtEnableResult {
    imp::enable_stderr_vt()
}

/// Parses a positive column count from the `COLUMNS` environment variable.
pub(crate) fn parse_columns_env(raw: &str) -> Option<usize> {
    raw.trim().parse::<usize>().ok().filter(|&cols| cols > 0)
}

/// Detects the current terminal width in columns, consulting `COLUMNS` first
/// and then querying the platform console/TTY (`TIOCGWINSZ` on Unix,
/// `GetConsoleScreenBufferInfo` on Windows).
pub(crate) fn terminal_columns() -> Option<usize> {
    if let Ok(raw) = crate::env::var("COLUMNS")
        && let Some(cols) = parse_columns_env(&raw)
    {
        return Some(cols);
    }
    imp::stdout_terminal_columns()
}
