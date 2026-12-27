//! Cross-platform opener for inherited `--status-fd` file descriptors/handles.
//!
//! On Unix this opens `/dev/fd/{fd}`. On Windows this duplicates the OS handle
//! backing CRT descriptor `fd` via `_get_osfhandle` + `DuplicateHandle` so
//! `git-signer --status-fd=<N>` works reliably for values above 2 without
//! double-closing the inherited handle.

use std::fs::File;
use std::io;

/// Opens an inherited status file descriptor (`fd > 2`) as an owned [`File`].
#[cfg(unix)]
pub fn open_status_fd(fd: u32) -> io::Result<File> {
    std::fs::OpenOptions::new()
        .write(true)
        .open(format!("/dev/fd/{fd}"))
}

/// Opens an inherited CRT file descriptor (`fd > 2`) on Windows by resolving
/// its OS handle with `_get_osfhandle` and duplicating it into an owned [`File`].
#[cfg(windows)]
pub fn open_status_fd(fd: u32) -> io::Result<File> {
    use std::ffi::c_int;
    use std::os::windows::io::FromRawHandle;
    use std::ptr;
    use windows_sys::Win32::Foundation::{
        DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    unsafe extern "C" {
        fn _get_osfhandle(fd: c_int) -> isize;
    }

    let fd_int = c_int::try_from(fd)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "status-fd out of range"))?;

    // SAFETY: `_get_osfhandle` queries the CRT fd table for `fd_int` and returns
    // `-1` (`INVALID_HANDLE_VALUE`) if the descriptor is not open.
    let raw = unsafe { _get_osfhandle(fd_int) };
    let src_handle = raw as HANDLE;
    if raw == -1 || src_handle.is_null() || src_handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("invalid or closed Windows status-fd {fd}"),
        ));
    }

    let mut dup_handle: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns the current process pseudo-handle;
    // `DuplicateHandle` creates an independent owned handle so dropping `File`
    // does not close the caller's CRT descriptor prematurely.
    let ok = unsafe {
        let proc = GetCurrentProcess();
        DuplicateHandle(
            proc,
            src_handle,
            proc,
            &mut dup_handle,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 || dup_handle.is_null() {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `dup_handle` is a freshly duplicated, exclusively owned OS handle.
    Ok(unsafe { File::from_raw_handle(dup_handle.cast()) })
}

#[cfg(not(any(unix, windows)))]
pub fn open_status_fd(fd: u32) -> io::Result<File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!("unsupported --status-fd={fd} on this platform"),
    ))
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::*;

    #[cfg(unix)]
    #[test]
    fn open_status_fd_rejects_unopened_descriptor() {
        assert!(open_status_fd(99_999).is_err());
    }
}
