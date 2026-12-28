//! Safe Windows `ShellExecuteW` HTTPS URL launcher.
//!
//! Confines Win32 FFI `unsafe` code to `pqvcs-platform-signers` so `pqvcs-sign`
//! retains `#![forbid(unsafe_code)]` while avoiding `cmd.exe` shell invocation.
//!
//! `ShellExecuteW` is resolved lazily from `shell32.dll` via `LoadLibraryExW`
//! (`LOAD_LIBRARY_SEARCH_SYSTEM32`) and `GetProcAddress` on first browser
//! launch so binaries linking this crate do not carry a static `SHELL32.dll`
//! PE import on either MSVC or GNU toolchains.

use std::io;

#[cfg(windows)]
mod win_api {
    use std::ffi::CStr;
    use std::io;
    use std::mem::transmute;
    use std::ptr;
    use std::sync::{Mutex, OnceLock};

    use windows_sys::core::{PCSTR, PCWSTR};
    use windows_sys::Win32::Foundation::{FARPROC, HANDLE, HINSTANCE, HMODULE, HWND};
    use windows_sys::Win32::UI::WindowsAndMessaging::SHOW_WINDOW_CMD;

    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(lp_lib_file_name: PCWSTR, h_file: HANDLE, dw_flags: u32) -> HMODULE;
        fn GetProcAddress(h_module: HMODULE, lp_proc_name: PCSTR) -> FARPROC;
    }

    type ShellExecuteWFn = unsafe extern "system" fn(
        HWND,
        PCWSTR,
        PCWSTR,
        PCWSTR,
        PCWSTR,
        SHOW_WINDOW_CMD,
    ) -> HINSTANCE;

    /// Dynamically resolved `SHELL32.dll` launcher function table.
    ///
    /// Loading `shell32.dll` on first browser launch rather than via static PE
    /// imports keeps `pqvcs-sign.exe` and `ord.exe` from mapping `SHELL32.dll`
    /// and its desktop/COM dependencies at process startup. The module handle
    /// stays loaded for the process lifetime so cached function pointers remain
    /// valid across threads.
    pub(super) struct ShellApi {
        pub(super) shell_execute_w: ShellExecuteWFn,
    }

    static SHELL_API: OnceLock<ShellApi> = OnceLock::new();
    static SHELL_API_INIT: Mutex<()> = Mutex::new(());

    /// Resolves a single exported symbol from `module` via `GetProcAddress`.
    ///
    /// # Safety
    /// `module` must be a valid, loaded `HMODULE` that remains loaded for the
    /// lifetime of the returned function pointer.
    unsafe fn resolve_raw_proc(
        module: HMODULE,
        name: &'static CStr,
    ) -> io::Result<unsafe extern "system" fn() -> isize> {
        // SAFETY: Caller guarantees `module` is valid and `name` is NUL-terminated.
        let Some(proc_addr) =
            (unsafe { GetProcAddress(module, name.as_ptr().cast::<u8>() as PCSTR) })
        else {
            return Err(io::Error::last_os_error());
        };
        Ok(proc_addr)
    }

    fn load_shell_api() -> io::Result<ShellApi> {
        // SAFETY: `windows_sys::w!("shell32.dll")` is a NUL-terminated UTF-16
        // string and `LOAD_LIBRARY_SEARCH_SYSTEM32` restricts resolution to
        // System32. The returned handle is intentionally never freed so cached
        // function pointers remain valid for the process lifetime.
        let module = unsafe {
            LoadLibraryExW(
                windows_sys::w!("shell32.dll"),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: `module` is a valid loaded handle for `shell32.dll` (never
        // unloaded for the process lifetime) and `ShellExecuteWFn` matches the
        // exact Win32 ABI for the `ShellExecuteW` export.
        unsafe {
            let raw_shell_execute = resolve_raw_proc(module, c"ShellExecuteW")?;
            Ok(ShellApi {
                shell_execute_w: transmute::<unsafe extern "system" fn() -> isize, ShellExecuteWFn>(
                    raw_shell_execute,
                ),
            })
        }
    }

    pub(super) fn shell_api() -> io::Result<&'static ShellApi> {
        if let Some(api) = SHELL_API.get() {
            return Ok(api);
        }
        let _guard = SHELL_API_INIT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(api) = SHELL_API.get() {
            return Ok(api);
        }
        let api = load_shell_api()?;
        Ok(SHELL_API.get_or_init(|| api))
    }
}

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
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    validate_https_url(url)?;
    let api = win_api::shell_api()?;
    let verb_wide = encode_utf16_nul("open");
    let url_wide = encode_utf16_nul(url);

    // SAFETY: `verb_wide` and `url_wide` are NUL-terminated UTF-16 buffers that
    // remain valid for the duration of the `ShellExecuteW` call; null pointers
    // are permitted for `hwnd`, `lpParameters`, and `lpDirectory`.
    let result = unsafe {
        (api.shell_execute_w)(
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
