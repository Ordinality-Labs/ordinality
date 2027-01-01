//! Test-only Win32 token and DACL inspection helpers for Windows sandbox tests.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    AclSizeInformation, EqualSid, GetAce, GetAclInformation, GetTokenInformation,
    TokenIsAppContainer, WinAuthenticatedUserSid, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
    ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::acl::{apply_appcontainer_acl, to_wide_nul, AclMode, LocalBuf, Sid};
use super::OwnedHandle;

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const INHERITED_ACE: u8 = 0x10;

/// Returns whether the current process token reports `TokenIsAppContainer != 0`.
pub(crate) fn current_token_is_appcontainer() -> io::Result<bool> {
    let mut token_raw: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = OwnedHandle::from_raw(token_raw, "OpenProcessToken")?;
    let mut is_appcontainer: u32 = 0;
    let mut ret_len: u32 = 0;
    // SAFETY: `token` is a valid token handle with `TOKEN_QUERY`.
    if unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenIsAppContainer,
            (&raw mut is_appcontainer).cast(),
            u32::try_from(size_of::<u32>()).unwrap_or(4),
            &mut ret_len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(is_appcontainer != 0)
}

/// Grants an explicit `Authenticated Users` read/execute ACE on `path` so
/// tests can verify pre-existing explicit DACL entries survive sandboxing.
pub(crate) fn add_test_explicit_dacl_entry(path: &Path) -> io::Result<()> {
    let sid = Sid::well_known(WinAuthenticatedUserSid)?;
    apply_appcontainer_acl(path, &sid, AclMode::GrantReadExecute)
}

/// Returns whether `path` currently has an explicit (non-inherited)
/// `ACCESS_ALLOWED_ACE` for `Authenticated Users`.
pub(crate) fn has_test_explicit_dacl_entry(path: &Path) -> io::Result<bool> {
    let target_sid = Sid::well_known(WinAuthenticatedUserSid)?;
    let wide = to_wide_nul(path.as_os_str())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd_raw: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated UTF-16.
    let code = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd_raw,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let _sd_guard = LocalBuf::new(sd_raw, "GetNamedSecurityInfoW")?;
    if dacl.is_null() {
        return Ok(false);
    }
    let mut size_info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: `dacl` is a valid non-null ACL inside `_sd_guard`.
    if unsafe {
        GetAclInformation(
            dacl,
            (&raw mut size_info).cast(),
            u32::try_from(size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(0),
            AclSizeInformation,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    for idx in 0..size_info.AceCount {
        let mut ace_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: `idx < size_info.AceCount`.
        if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            continue;
        }
        // SAFETY: `ace_ptr` points to an `ACE_HEADER` inside `_sd_guard`.
        let header = unsafe { &*ace_ptr.cast::<ACE_HEADER>() };
        if header.AceType == ACCESS_ALLOWED_ACE_TYPE
            && (header.AceFlags & INHERITED_ACE) == 0
            && usize::from(header.AceSize) >= size_of::<ACCESS_ALLOWED_ACE>()
        {
            // SAFETY: Checked `AceType` and `AceSize` above.
            let ace = unsafe { &*ace_ptr.cast::<ACCESS_ALLOWED_ACE>() };
            let sid_ptr: PSID = (&raw const ace.SidStart).cast_mut().cast();
            // SAFETY: `sid_ptr` points to a valid SID inside the ACE.
            if unsafe { EqualSid(sid_ptr, target_sid.as_psid()) } != 0 {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Counts explicit (non-inherited) ACEs on `path`.
pub(crate) fn count_explicit_dacl_entries(path: &Path) -> io::Result<u32> {
    let wide = to_wide_nul(path.as_os_str())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd_raw: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated UTF-16.
    let code = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd_raw,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let _sd_guard = LocalBuf::new(sd_raw, "GetNamedSecurityInfoW")?;
    if dacl.is_null() {
        return Ok(0);
    }
    let mut size_info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: `dacl` is a valid non-null ACL inside `_sd_guard`.
    if unsafe {
        GetAclInformation(
            dacl,
            (&raw mut size_info).cast(),
            u32::try_from(size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(0),
            AclSizeInformation,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut count: u32 = 0;
    for idx in 0..size_info.AceCount {
        let mut ace_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: `idx < size_info.AceCount`.
        if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            continue;
        }
        // SAFETY: `ace_ptr` points to an `ACE_HEADER` inside `_sd_guard`.
        let header = unsafe { &*ace_ptr.cast::<ACE_HEADER>() };
        if (header.AceFlags & INHERITED_ACE) == 0 {
            count = count.saturating_add(1);
        }
    }
    Ok(count)
}
