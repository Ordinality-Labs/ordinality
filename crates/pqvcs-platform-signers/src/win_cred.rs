//! Native Windows Credential Manager (`CredReadW` / `CredFree`) lookup.
//!
//! Confines Win32 FFI `unsafe` code to `pqvcs-platform-signers` so
//! `pqvcs-keystore` and `pqvcs-sign` retain `#![forbid(unsafe_code)]`.
//!
//! `CredReadW` and `CredFree` are resolved lazily from `advapi32.dll` via
//! `LoadLibraryExW` (`LOAD_LIBRARY_SEARCH_SYSTEM32`) and `GetProcAddress` on
//! first lookup so binaries linking this crate do not carry a static
//! `ADVAPI32.dll` PE import on either MSVC or GNU toolchains.

use std::io;
use zeroize::Zeroizing;

#[cfg(windows)]
mod win_api {
    use std::ffi::{c_void, CStr};
    use std::io;
    use std::mem::transmute;
    use std::ptr;
    use std::sync::{Mutex, OnceLock};

    use windows_sys::core::{BOOL, PCSTR, PCWSTR};
    use windows_sys::Win32::Foundation::{FARPROC, HANDLE, HMODULE};
    use windows_sys::Win32::Security::Credentials::{CREDENTIALW, CRED_TYPE};

    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(lp_lib_file_name: PCWSTR, h_file: HANDLE, dw_flags: u32) -> HMODULE;
        fn GetProcAddress(h_module: HMODULE, lp_proc_name: PCSTR) -> FARPROC;
    }

    type CredReadWFn =
        unsafe extern "system" fn(PCWSTR, CRED_TYPE, u32, *mut *mut CREDENTIALW) -> BOOL;
    type CredFreeFn = unsafe extern "system" fn(*const c_void);

    /// Dynamically resolved `ADVAPI32.dll` credential API function table.
    ///
    /// Loading `advapi32.dll` on first credential lookup rather than via static
    /// PE imports keeps `pqvcs-sign.exe` and `ord.exe` from mapping
    /// `ADVAPI32.dll` at process startup. The module handle stays loaded for
    /// the process lifetime so cached function pointers remain valid across
    /// threads.
    pub(super) struct CredApi {
        pub(super) cred_read_w: CredReadWFn,
        pub(super) cred_free: CredFreeFn,
    }

    static CRED_API: OnceLock<CredApi> = OnceLock::new();
    static CRED_API_INIT: Mutex<()> = Mutex::new(());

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

    fn load_cred_api() -> io::Result<CredApi> {
        // SAFETY: `windows_sys::w!("advapi32.dll")` is a NUL-terminated UTF-16
        // string and `LOAD_LIBRARY_SEARCH_SYSTEM32` restricts resolution to
        // System32. The returned handle is intentionally never freed so cached
        // function pointers remain valid for the process lifetime.
        let module = unsafe {
            LoadLibraryExW(
                windows_sys::w!("advapi32.dll"),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: `module` is a valid loaded handle for `advapi32.dll` (never
        // unloaded for the process lifetime) and each target function pointer
        // type matches the exact `windows-sys` declaration for the named export.
        unsafe {
            let raw_read = resolve_raw_proc(module, c"CredReadW")?;
            let raw_free = resolve_raw_proc(module, c"CredFree")?;
            Ok(CredApi {
                cred_read_w: transmute::<unsafe extern "system" fn() -> isize, CredReadWFn>(
                    raw_read,
                ),
                cred_free: transmute::<unsafe extern "system" fn() -> isize, CredFreeFn>(raw_free),
            })
        }
    }

    pub(super) fn cred_api() -> io::Result<&'static CredApi> {
        if let Some(api) = CRED_API.get() {
            return Ok(api);
        }
        let _guard = CRED_API_INIT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(api) = CRED_API.get() {
            return Ok(api);
        }
        let api = load_cred_api()?;
        Ok(CRED_API.get_or_init(|| api))
    }
}

/// Formats the Windows Credential Manager target name for `(service, account)`.
#[cfg_attr(not(windows), allow(dead_code))]
fn credential_target_name(service: &str, account: &str) -> String {
    format!("{service}/{account}")
}

/// Encodes a Rust string into a NUL-terminated UTF-16 buffer for Win32 `*W` APIs.
#[cfg_attr(not(windows), allow(dead_code))]
fn encode_utf16_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Decodes a Windows Credential Manager `CredentialBlob` into UTF-8 text.
///
/// Windows generic credentials may be stored either as UTF-8 bytes or as
/// UTF-16LE bytes (e.g. when created by PowerShell or Credential Manager UI).
#[cfg_attr(not(windows), allow(dead_code))]
fn decode_credential_blob(blob: &[u8]) -> Result<Zeroizing<String>, io::Error> {
    if let Ok(s) = std::str::from_utf8(blob) {
        let trimmed = s.trim_matches('\0').trim();
        if !trimmed.is_empty() && !trimmed.contains('\0') {
            return Ok(Zeroizing::new(trimmed.to_owned()));
        }
    }
    if blob.len().is_multiple_of(2) && !blob.is_empty() {
        let mut units = Vec::with_capacity(blob.len() / 2);
        for &[lo, hi] in blob.as_chunks::<2>().0 {
            units.push(u16::from_le_bytes([lo, hi]));
        }
        let decoded = Zeroizing::new(String::from_utf16(&units).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows credential blob is neither valid UTF-8 nor UTF-16LE",
            )
        })?);
        let trimmed = decoded.trim_matches('\0').trim();
        if !trimmed.is_empty() {
            return Ok(Zeroizing::new(trimmed.to_owned()));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "Windows credential blob is empty or invalid",
    ))
}

/// Reads a generic credential from Windows Credential Manager for
/// `keychain://<service>/<account>`.
#[cfg(windows)]
pub fn read_generic_credential(
    service: &str,
    account: &str,
) -> Result<Zeroizing<String>, io::Error> {
    use std::ptr;
    use windows_sys::Win32::Security::Credentials::{CREDENTIALW, CRED_TYPE_GENERIC};

    let api = win_api::cred_api()?;
    let target = credential_target_name(service, account);
    let target_wide = encode_utf16_nul(&target);
    let mut cred_ptr: *mut CREDENTIALW = ptr::null_mut();

    // SAFETY: `target_wide` is NUL-terminated UTF-16 and `cred_ptr` is a valid
    // out-pointer. On success `CredReadW` allocates a `CREDENTIALW` buffer that
    // we immediately copy, zeroize, and release with `CredFree`.
    let ok =
        unsafe { (api.cred_read_w)(target_wide.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
    if ok == 0 || cred_ptr.is_null() {
        return Err(io::Error::last_os_error());
    }

    let result = {
        // SAFETY: `cred_ptr` is non-null and initialized by `CredReadW`.
        let cred = unsafe { &*cred_ptr };
        let blob_len = usize::try_from(cred.CredentialBlobSize).unwrap_or(0);
        if cred.CredentialBlob.is_null() || blob_len == 0 {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows Credential Manager entry has an empty secret blob",
            ))
        } else {
            // SAFETY: `CredentialBlob` points to `blob_len` valid bytes owned by `cred_ptr`.
            let slice = unsafe { std::slice::from_raw_parts(cred.CredentialBlob, blob_len) };
            let copied = Zeroizing::new(slice.to_vec());
            decode_credential_blob(&copied)
        }
    };

    // SAFETY: `cred_ptr` was allocated by `CredReadW` and is freed exactly once.
    unsafe {
        (api.cred_free)(cred_ptr.cast());
    }
    result
}

/// Non-Windows stub (macOS and Linux use native OS keychain tools directly).
#[cfg(not(windows))]
pub fn read_generic_credential(
    _service: &str,
    _account: &str,
) -> Result<Zeroizing<String>, io::Error> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Windows Credential Manager is only available on Windows",
    ))
}

#[cfg(test)]
#[path = "win_cred_tests.rs"]
mod tests;
