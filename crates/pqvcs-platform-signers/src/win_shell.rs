//! Safe Windows `ShellExecuteW` HTTPS URL launcher.
//!
//! Confines Win32 FFI `unsafe` code to `pqvcs-platform-signers` so `pqvcs-sign`
//! retains `#![forbid(unsafe_code)]` while avoiding `cmd.exe` shell invocation.

use std::io;

fn validate_https_url(url: &str) -> io::Result<()> {
    if !url.starts_with("https://") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "URL must start with https://",
        ));
    }
    if url.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "URL must not contain NUL bytes",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn encode_utf16_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Opens an `https://` URL in the default Windows browser via `ShellExecuteW`
/// with the `"open"` verb and `SW_SHOWNORMAL`, without invoking `cmd.exe`.
#[cfg(windows)]
pub fn open_https_url(url: &str) -> io::Result<()> {
    use std::ptr;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    validate_https_url(url)?;
    let verb_wide = encode_utf16_nul("open");
    let url_wide = encode_utf16_nul(url);

    // SAFETY: `verb_wide` and `url_wide` are NUL-terminated UTF-16 buffers that
    // remain valid for the duration of the `ShellExecuteW` call; null pointers
    // are permitted for `hwnd`, `lpParameters`, and `lpDirectory`.
    let result = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb_wide.as_ptr(),
            url_wide.as_ptr(),
            ptr::null(),
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    let code = result as isize;
    if code <= 32 {
        return Err(io::Error::other(format!(
            "ShellExecuteW failed with code {code}"
        )));
    }
    Ok(())
}

/// Non-Windows stub (macOS and Linux invoke native browser openers directly).
#[cfg(not(windows))]
pub fn open_https_url(url: &str) -> io::Result<()> {
    validate_https_url(url)?;
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "ShellExecuteW URL launcher is only available on Windows",
    ))
}

#[cfg(test)]
mod tests;
