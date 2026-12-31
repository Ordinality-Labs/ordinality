//! Dynamic `advapi32.dll` symbol loader for [`super`].
//!
//! `advapi32.dll` is loaded on first use via `LoadLibraryExW` with
//! `LOAD_LIBRARY_SEARCH_SYSTEM32` so CLI startup latency does not increase when
//! signing or keystore operations are unused.

use std::ffi::{c_void, CStr};
use std::io;
use std::mem::transmute;
use std::ptr;
use std::sync::{Mutex, OnceLock};

#[cfg(test)]
use windows_sys::core::PCWSTR;
use windows_sys::core::{BOOL, PCSTR};
use windows_sys::Win32::Foundation::{FARPROC, HANDLE, HMODULE, WIN32_ERROR};
use windows_sys::Win32::Security::Authorization::SE_OBJECT_TYPE;
use windows_sys::Win32::Security::{
    ACL, ACL_INFORMATION_CLASS, OBJECT_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_DESCRIPTOR_CONTROL, TOKEN_ACCESS_MASK, TOKEN_INFORMATION_CLASS,
};

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: HANDLE, dw_flags: u32) -> HMODULE;
    fn GetProcAddress(h_module: HMODULE, lp_proc_name: PCSTR) -> FARPROC;
}

type OpenProcessTokenFn = unsafe extern "system" fn(HANDLE, TOKEN_ACCESS_MASK, *mut HANDLE) -> BOOL;
type IsValidSidFn = unsafe extern "system" fn(PSID) -> BOOL;
type GetLengthSidFn = unsafe extern "system" fn(PSID) -> u32;
type CopySidFn = unsafe extern "system" fn(u32, PSID, PSID) -> BOOL;
type EqualSidFn = unsafe extern "system" fn(PSID, PSID) -> BOOL;
type GetTokenInformationFn =
    unsafe extern "system" fn(HANDLE, TOKEN_INFORMATION_CLASS, *mut c_void, u32, *mut u32) -> BOOL;
type InitializeSecurityDescriptorFn = unsafe extern "system" fn(PSECURITY_DESCRIPTOR, u32) -> BOOL;
type SetSecurityDescriptorOwnerFn =
    unsafe extern "system" fn(PSECURITY_DESCRIPTOR, PSID, BOOL) -> BOOL;
type SetSecurityDescriptorDaclFn =
    unsafe extern "system" fn(PSECURITY_DESCRIPTOR, BOOL, *const ACL, BOOL) -> BOOL;
type SetSecurityDescriptorControlFn = unsafe extern "system" fn(
    PSECURITY_DESCRIPTOR,
    SECURITY_DESCRIPTOR_CONTROL,
    SECURITY_DESCRIPTOR_CONTROL,
) -> BOOL;
type InitializeAclFn = unsafe extern "system" fn(*mut ACL, u32, u32) -> BOOL;
type AddAccessAllowedAceFn = unsafe extern "system" fn(*mut ACL, u32, u32, PSID) -> BOOL;
type GetSecurityInfoFn = unsafe extern "system" fn(
    HANDLE,
    SE_OBJECT_TYPE,
    OBJECT_SECURITY_INFORMATION,
    *mut PSID,
    *mut PSID,
    *mut *mut ACL,
    *mut *mut ACL,
    *mut PSECURITY_DESCRIPTOR,
) -> WIN32_ERROR;
type GetSecurityDescriptorOwnerFn =
    unsafe extern "system" fn(PSECURITY_DESCRIPTOR, *mut PSID, *mut BOOL) -> BOOL;
type GetSecurityDescriptorDaclFn =
    unsafe extern "system" fn(PSECURITY_DESCRIPTOR, *mut BOOL, *mut *mut ACL, *mut BOOL) -> BOOL;
type GetAclInformationFn =
    unsafe extern "system" fn(*const ACL, *mut c_void, u32, ACL_INFORMATION_CLASS) -> BOOL;
type GetAceFn = unsafe extern "system" fn(*const ACL, u32, *mut *mut c_void) -> BOOL;
#[cfg(test)]
type GetSecurityDescriptorControlFn = unsafe extern "system" fn(
    PSECURITY_DESCRIPTOR,
    *mut SECURITY_DESCRIPTOR_CONTROL,
    *mut u32,
) -> BOOL;
type SetSecurityInfoFn = unsafe extern "system" fn(
    HANDLE,
    SE_OBJECT_TYPE,
    OBJECT_SECURITY_INFORMATION,
    PSID,
    PSID,
    *const ACL,
    *const ACL,
) -> WIN32_ERROR;
#[cfg(test)]
type ConvertStringSidToSidWFn = unsafe extern "system" fn(PCWSTR, *mut PSID) -> BOOL;

/// Dynamically resolved `ADVAPI32.dll` function table.
pub(super) struct Advapi32Api {
    pub(super) open_process_token: OpenProcessTokenFn,
    pub(super) is_valid_sid: IsValidSidFn,
    pub(super) get_length_sid: GetLengthSidFn,
    pub(super) copy_sid: CopySidFn,
    pub(super) equal_sid: EqualSidFn,
    pub(super) get_token_information: GetTokenInformationFn,
    pub(super) initialize_security_descriptor: InitializeSecurityDescriptorFn,
    pub(super) set_security_descriptor_owner: SetSecurityDescriptorOwnerFn,
    pub(super) set_security_descriptor_dacl: SetSecurityDescriptorDaclFn,
    pub(super) set_security_descriptor_control: SetSecurityDescriptorControlFn,
    pub(super) initialize_acl: InitializeAclFn,
    pub(super) add_access_allowed_ace: AddAccessAllowedAceFn,
    pub(super) get_security_info: GetSecurityInfoFn,
    pub(super) get_security_descriptor_owner: GetSecurityDescriptorOwnerFn,
    pub(super) get_security_descriptor_dacl: GetSecurityDescriptorDaclFn,
    pub(super) get_acl_information: GetAclInformationFn,
    pub(super) get_ace: GetAceFn,
    #[cfg(test)]
    pub(super) get_security_descriptor_control: GetSecurityDescriptorControlFn,
    pub(super) set_security_info: SetSecurityInfoFn,
    #[cfg(test)]
    pub(super) convert_string_sid_to_sid_w: ConvertStringSidToSidWFn,
}

static ADVAPI32_API: OnceLock<Advapi32Api> = OnceLock::new();
static ADVAPI32_API_INIT: Mutex<()> = Mutex::new(());

/// UTF-16 NUL-terminated `"advapi32.dll"` for `LoadLibraryExW`.
const ADVAPI32_DLL_WIDE: &[u16] = &[
    b'a' as u16,
    b'd' as u16,
    b'v' as u16,
    b'a' as u16,
    b'p' as u16,
    b'i' as u16,
    b'3' as u16,
    b'2' as u16,
    b'.' as u16,
    b'd' as u16,
    b'l' as u16,
    b'l' as u16,
    0,
];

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
    let Some(proc_addr) = (unsafe { GetProcAddress(module, name.as_ptr().cast::<u8>() as PCSTR) })
    else {
        return Err(io::Error::last_os_error());
    };
    Ok(proc_addr)
}

fn load_advapi32_api() -> io::Result<Advapi32Api> {
    // SAFETY: `ADVAPI32_DLL_WIDE` is a NUL-terminated UTF-16 string and
    // `LOAD_LIBRARY_SEARCH_SYSTEM32` restricts resolution to System32.
    let module = unsafe {
        LoadLibraryExW(
            ADVAPI32_DLL_WIDE.as_ptr(),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return Err(io::Error::last_os_error());
    }
    macro_rules! resolve {
        ($name:literal, $ty:ty) => {{
            let raw = resolve_raw_proc(module, $name)?;
            transmute::<unsafe extern "system" fn() -> isize, $ty>(raw)
        }};
    }
    // SAFETY: `module` is a valid loaded handle for `advapi32.dll` (never
    // unloaded for process lifetime) and every target function pointer type
    // matches the exact `windows-sys` declaration for the named export.
    unsafe {
        Ok(Advapi32Api {
            open_process_token: resolve!(c"OpenProcessToken", OpenProcessTokenFn),
            is_valid_sid: resolve!(c"IsValidSid", IsValidSidFn),
            get_length_sid: resolve!(c"GetLengthSid", GetLengthSidFn),
            copy_sid: resolve!(c"CopySid", CopySidFn),
            equal_sid: resolve!(c"EqualSid", EqualSidFn),
            get_token_information: resolve!(c"GetTokenInformation", GetTokenInformationFn),
            initialize_security_descriptor: resolve!(
                c"InitializeSecurityDescriptor",
                InitializeSecurityDescriptorFn
            ),
            set_security_descriptor_owner: resolve!(
                c"SetSecurityDescriptorOwner",
                SetSecurityDescriptorOwnerFn
            ),
            set_security_descriptor_dacl: resolve!(
                c"SetSecurityDescriptorDacl",
                SetSecurityDescriptorDaclFn
            ),
            set_security_descriptor_control: resolve!(
                c"SetSecurityDescriptorControl",
                SetSecurityDescriptorControlFn
            ),
            initialize_acl: resolve!(c"InitializeAcl", InitializeAclFn),
            add_access_allowed_ace: resolve!(c"AddAccessAllowedAce", AddAccessAllowedAceFn),
            get_security_info: resolve!(c"GetSecurityInfo", GetSecurityInfoFn),
            get_security_descriptor_owner: resolve!(
                c"GetSecurityDescriptorOwner",
                GetSecurityDescriptorOwnerFn
            ),
            get_security_descriptor_dacl: resolve!(
                c"GetSecurityDescriptorDacl",
                GetSecurityDescriptorDaclFn
            ),
            get_acl_information: resolve!(c"GetAclInformation", GetAclInformationFn),
            get_ace: resolve!(c"GetAce", GetAceFn),
            #[cfg(test)]
            get_security_descriptor_control: resolve!(
                c"GetSecurityDescriptorControl",
                GetSecurityDescriptorControlFn
            ),
            set_security_info: resolve!(c"SetSecurityInfo", SetSecurityInfoFn),
            #[cfg(test)]
            convert_string_sid_to_sid_w: resolve!(
                c"ConvertStringSidToSidW",
                ConvertStringSidToSidWFn
            ),
        })
    }
}

pub(super) fn advapi32() -> io::Result<&'static Advapi32Api> {
    if let Some(api) = ADVAPI32_API.get() {
        return Ok(api);
    }
    let _guard = ADVAPI32_API_INIT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(api) = ADVAPI32_API.get() {
        return Ok(api);
    }
    let api = load_advapi32_api()?;
    Ok(ADVAPI32_API.get_or_init(|| api))
}
