//! Shared dynamic Win32 system DLL and symbol resolution helpers.
//!
//! Confines `kernel32` `LoadLibraryExW` (`LOAD_LIBRARY_SEARCH_SYSTEM32`) and
//! `GetProcAddress` FFI declarations to a single audited module in
//! `pqvcs-platform-signers` so workspace callers avoid duplicating unsafe DLL
//! loading logic.

use std::ffi::CStr;
use std::io;
use std::ptr;

use windows_sys::core::{PCSTR, PCWSTR};
use windows_sys::Win32::Foundation::{FARPROC, HANDLE, HMODULE};

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(lp_lib_file_name: PCWSTR, h_file: HANDLE, dw_flags: u32) -> HMODULE;
    fn GetProcAddress(h_module: HMODULE, lp_proc_name: PCSTR) -> FARPROC;
}

/// Loads a system DLL from `System32` via `LoadLibraryExW` with
/// `LOAD_LIBRARY_SEARCH_SYSTEM32`.
///
/// The returned `HMODULE` is intentionally never unloaded so function pointers
/// resolved with [`resolve_raw_proc`] remain valid for the process lifetime.
///
/// # Safety
/// `dll_name` must point to a valid NUL-terminated UTF-16 string naming a DLL
/// in `System32`.
pub unsafe fn load_system32_dll(dll_name: PCWSTR) -> io::Result<HMODULE> {
    // SAFETY: Caller guarantees `dll_name` is a NUL-terminated UTF-16 string
    // and `LOAD_LIBRARY_SEARCH_SYSTEM32` restricts resolution to System32.
    let module = unsafe { LoadLibraryExW(dll_name, ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(module)
}

/// Resolves a single exported symbol from `module` via `GetProcAddress`.
///
/// # Safety
/// `module` must be a valid, loaded `HMODULE` that remains loaded for the
/// lifetime of the returned function pointer.
pub unsafe fn resolve_raw_proc(
    module: HMODULE,
    name: &'static CStr,
) -> io::Result<unsafe extern "system" fn() -> isize> {
    // SAFETY: Caller guarantees `module` is valid and `name` is NUL-terminated.
    let Some(proc_addr) = (unsafe { GetProcAddress(module, name.as_ptr().cast::<u8>() as PCSTR) })
    else {
        return Err(io::Error::last_os_error());
    };
    Ok(proc_addr)
}
