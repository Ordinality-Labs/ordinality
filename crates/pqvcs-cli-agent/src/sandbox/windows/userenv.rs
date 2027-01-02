//! Dynamic `userenv.dll` AppContainer symbol loader for [`super`].
//!
//! `userenv.dll` is loaded on first use via `LoadLibraryExW` with
//! `LOAD_LIBRARY_SEARCH_SYSTEM32` and `GetProcAddress` so fast local `ord`
//! commands do not eagerly map `USERENV.dll` at process startup on either MSVC
//! or GNU toolchains. Missing DLLs or entry points on older Windows editions
//! return an [`io::Error`] instead of panicking.

#![allow(unsafe_code)]

use std::io;
use std::mem::transmute;
use std::sync::{Mutex, OnceLock};

use pqvcs_platform_signers::win_dll::{load_system32_dll, resolve_raw_proc};
use windows_sys::core::{HRESULT, PCWSTR};
use windows_sys::Win32::Security::{PSID, SID_AND_ATTRIBUTES};

type CreateAppContainerProfileFn = unsafe extern "system" fn(
    PCWSTR,
    PCWSTR,
    PCWSTR,
    *const SID_AND_ATTRIBUTES,
    u32,
    *mut PSID,
) -> HRESULT;
type DeriveAppContainerSidFromAppContainerNameFn =
    unsafe extern "system" fn(PCWSTR, *mut PSID) -> HRESULT;
type DeleteAppContainerProfileFn = unsafe extern "system" fn(PCWSTR) -> HRESULT;

/// Dynamically resolved `USERENV.dll` AppContainer function table.
///
/// The `HMODULE` returned by [`load_system32_dll`] is intentionally never
/// unloaded so cached function pointers remain valid for the process lifetime.
pub(super) struct UserenvApi {
    pub(super) create_appcontainer_profile: CreateAppContainerProfileFn,
    pub(super) derive_appcontainer_sid: DeriveAppContainerSidFromAppContainerNameFn,
    pub(super) delete_appcontainer_profile: DeleteAppContainerProfileFn,
}

static USERENV_API: OnceLock<UserenvApi> = OnceLock::new();
static USERENV_API_INIT: Mutex<()> = Mutex::new(());

fn load_userenv_api() -> io::Result<UserenvApi> {
    // SAFETY: `windows_sys::w!("userenv.dll")` is a NUL-terminated UTF-16
    // string naming a System32 DLL.
    let module = unsafe { load_system32_dll(windows_sys::w!("userenv.dll")) }?;
    macro_rules! resolve {
        ($name:literal, $ty:ty) => {{
            let raw = resolve_raw_proc(module, $name)?;
            transmute::<unsafe extern "system" fn() -> isize, $ty>(raw)
        }};
    }
    // SAFETY: `module` is a valid loaded handle for `userenv.dll` (never
    // unloaded for process lifetime) and every target function pointer type
    // matches the exact `windows-sys` declaration for the named export.
    unsafe {
        Ok(UserenvApi {
            create_appcontainer_profile: resolve!(
                c"CreateAppContainerProfile",
                CreateAppContainerProfileFn
            ),
            derive_appcontainer_sid: resolve!(
                c"DeriveAppContainerSidFromAppContainerName",
                DeriveAppContainerSidFromAppContainerNameFn
            ),
            delete_appcontainer_profile: resolve!(
                c"DeleteAppContainerProfile",
                DeleteAppContainerProfileFn
            ),
        })
    }
}

pub(super) fn userenv() -> io::Result<&'static UserenvApi> {
    if let Some(api) = USERENV_API.get() {
        return Ok(api);
    }
    let _guard = USERENV_API_INIT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(api) = USERENV_API.get() {
        return Ok(api);
    }
    let api = load_userenv_api()?;
    Ok(USERENV_API.get_or_init(|| api))
}
