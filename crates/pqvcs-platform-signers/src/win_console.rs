//! Isolated Win32 console virtual terminal (VT) processing helper.
//!
//! Confines `windows-sys` console mode FFI (`GetStdHandle`, `GetConsoleMode`,
//! `SetConsoleMode`) to `pqvcs-platform-signers` so `#![forbid(unsafe_code)]`
//! crates such as `pqvcs-sign` and runtime crates such as `pqvcs-cli-runtime`
//! share a single audited implementation.

/// Outcome of attempting to enable virtual terminal processing on a standard
/// console handle (stdout or stderr).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VtEnableResult {
    /// Virtual terminal processing is active (already enabled, newly enabled,
    /// or not required on this platform).
    Enabled,
    /// The stream is not a Win32 console handle (e.g. a non-console PTY such
    /// as MinTTY/MSYS2, or a redirected/invalid handle).
    NotConsole,
    /// The stream is a Win32 console handle, but `SetConsoleMode` rejected
    /// `ENABLE_VIRTUAL_TERMINAL_PROCESSING`.
    Failed,
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, CONSOLE_MODE,
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_ERROR_HANDLE, STD_HANDLE, STD_OUTPUT_HANDLE,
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
}

#[cfg(not(windows))]
mod imp {
    use super::VtEnableResult;

    pub(super) const fn enable_stdout_vt() -> VtEnableResult {
        VtEnableResult::Enabled
    }

    pub(super) const fn enable_stderr_vt() -> VtEnableResult {
        VtEnableResult::Enabled
    }
}

/// Attempts to enable `ENABLE_VIRTUAL_TERMINAL_PROCESSING` on standard output.
///
/// On non-Windows platforms this is a zero-syscall no-op returning
/// [`VtEnableResult::Enabled`].
pub fn enable_stdout_vt() -> VtEnableResult {
    imp::enable_stdout_vt()
}

/// Attempts to enable `ENABLE_VIRTUAL_TERMINAL_PROCESSING` on standard error.
///
/// On non-Windows platforms this is a zero-syscall no-op returning
/// [`VtEnableResult::Enabled`].
pub fn enable_stderr_vt() -> VtEnableResult {
    imp::enable_stderr_vt()
}
