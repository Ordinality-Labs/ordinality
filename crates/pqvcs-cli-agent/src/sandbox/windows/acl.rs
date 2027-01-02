//! Windows AppContainer SID, capability, and DACL merge/revoke helpers.

#![allow(unsafe_code)]

use std::ffi::{c_void, OsStr};
use std::fs;
use std::io;
use std::mem::{size_of, size_of_val};
use std::os::windows::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::ptr::{self, NonNull};

use pqvcs_cli_core::prefs::{NetworkPolicy, SandboxMode};
use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HLOCAL, S_OK};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W,
    GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS, SE_FILE_OBJECT, TRUSTEE_IS_SID,
    TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, AddAce, CopySid, CreateWellKnownSid, EqualSid, GetAce, GetAclInformation,
    GetLengthSid, GetSecurityDescriptorControl, InitializeAcl, IsValidSid,
    WinCapabilityInternetClientSid, WinCapabilityPrivateNetworkClientServerSid, ACCESS_ALLOWED_ACE,
    ACE_HEADER, ACL, ACL_REVISION, ACL_SIZE_INFORMATION, CONTAINER_INHERIT_ACE,
    DACL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_DESCRIPTOR_CONTROL, SECURITY_MAX_SID_SIZE,
    SE_DACL_PROTECTED, UNPROTECTED_DACL_SECURITY_INFORMATION, WELL_KNOWN_SID_TYPE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
};

use super::super::env::windows_path_is_within;
use super::super::sandbox_unavailable;
use super::userenv::userenv;
use crate::error::CliError;

/// Maximum number of 32-bit words needed for any valid Windows SID
/// (`SECURITY_MAX_SID_SIZE` = 68 bytes = 17 `u32` words).
const MAX_SID_WORDS: usize = 17;
const _: () =
    assert!(SECURITY_MAX_SID_SIZE as usize == MAX_SID_WORDS.saturating_mul(size_of::<u32>()));

/// Owned `HLOCAL` allocation returned by Win32 APIs, released via `LocalFree`.
pub(super) struct LocalBuf(NonNull<c_void>);

impl LocalBuf {
    pub(super) fn new(ptr: HLOCAL, api_name: &str) -> io::Result<Self> {
        NonNull::new(ptr)
            .ok_or_else(|| {
                io::Error::other(format!("{api_name} succeeded but returned a null pointer"))
            })
            .map(Self)
    }

    pub(super) fn as_ptr(&self) -> *mut c_void {
        self.0.as_ptr()
    }
}

impl Drop for LocalBuf {
    fn drop(&mut self) {
        // SAFETY: `self.0` was allocated by a Win32 API requiring `LocalFree`.
        unsafe {
            let _ = LocalFree(self.0.as_ptr());
        }
    }
}

/// Owned, 4-byte aligned inline copy of a validated Windows SID.
#[derive(Clone, Copy, Debug)]
pub(super) struct Sid {
    words: [u32; MAX_SID_WORDS],
}

impl Sid {
    pub(super) fn as_psid(&self) -> PSID {
        self.words.as_ptr().cast_mut().cast()
    }

    pub(super) fn copy_from_raw(source: PSID) -> io::Result<Self> {
        if source.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows SID pointer is null",
            ));
        }
        // SAFETY: `source` is non-null and points to a SID returned by Win32.
        if unsafe { IsValidSid(source) } == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows SID is invalid",
            ));
        }
        // SAFETY: `IsValidSid(source)` succeeded above.
        let len = unsafe { GetLengthSid(source) };
        if len == 0 || len > SECURITY_MAX_SID_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows SID length out of range",
            ));
        }
        let mut words = [0u32; MAX_SID_WORDS];
        // SAFETY: `words` is 4-byte aligned with `SECURITY_MAX_SID_SIZE >= len` bytes.
        if unsafe { CopySid(len, words.as_mut_ptr().cast(), source) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { words })
    }

    pub(super) fn well_known(sid_type: WELL_KNOWN_SID_TYPE) -> io::Result<Self> {
        let mut words = [0u32; MAX_SID_WORDS];
        let mut size = u32::try_from(size_of_val(&words)).unwrap_or(SECURITY_MAX_SID_SIZE);
        // SAFETY: `words` is 4-byte aligned with `size` writable bytes.
        if unsafe {
            CreateWellKnownSid(
                sid_type,
                ptr::null_mut(),
                words.as_mut_ptr().cast(),
                &mut size,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { words })
    }
}

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
const ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 10;
const INHERITED_ACE: u8 = 0x10;

#[derive(Clone, Copy)]
pub(super) enum AclMode {
    GrantReadWrite,
    GrantReadExecute,
    Revoke,
}

/// Saved pre-sandbox DACL state for a `deny_paths` target whose inheritance
/// was temporarily protected so an ancestor's AppContainer grant cannot leak
/// into the denied subtree.
pub(super) struct ProtectedDenyAcl {
    path: PathBuf,
    was_protected: bool,
    original_explicit_aces: Vec<Vec<u8>>,
}

pub(super) fn to_wide_nul(s: &OsStr) -> Result<Vec<u16>, CliError> {
    let mut wide = Vec::new();
    for unit in s.encode_wide() {
        if unit == 0 {
            return Err(CliError::BadAgentArgs(
                "Windows sandbox path or argument must not contain NUL",
            ));
        }
        wide.push(unit);
    }
    wide.push(0);
    Ok(wide)
}

pub(super) fn to_wide_units(s: &OsStr) -> Result<Vec<u16>, CliError> {
    let mut wide = Vec::new();
    for unit in s.encode_wide() {
        if unit == 0 {
            return Err(CliError::BadAgentArgs(
                "Windows sandbox argument must not contain NUL",
            ));
        }
        wide.push(unit);
    }
    Ok(wide)
}

/// Strips a short `\\?\` verbatim prefix before calling `GetNamedSecurityInfoW`
/// or `SetNamedSecurityInfoW` so NTFS ACL inheritance propagates reliably to
/// existing children even when `path` was produced by `fs::canonicalize`.
fn acl_object_path(path: &Path) -> std::borrow::Cow<'_, OsStr> {
    let raw = path.as_os_str();
    if let Some(s) = raw.to_str()
        && let Some(stripped) = s.strip_prefix(r"\\?\")
        && !stripped.starts_with("UNC\\")
        && stripped.len() < 248
    {
        return std::borrow::Cow::Owned(std::ffi::OsString::from(stripped));
    }
    std::borrow::Cow::Borrowed(raw)
}

/// Canonicalizes `path` to resolve 8.3 short names (e.g. `RUNNER~1`) and
/// strips any short `\\?\` verbatim prefix so Win32 tools such as `cmd.exe`
/// do not need parent-directory enumeration inside AppContainer.
pub(super) fn canonical_win32_path(path: &Path) -> PathBuf {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    PathBuf::from(acl_object_path(&canonical).into_owned())
}

/// Filters `paths` to existing entries, canonicalizes them to Win32 paths,
/// sorts ancestors before descendants, and deduplicates exact canonical matches.
pub(super) fn sort_ancestors_first<'a>(paths: impl IntoIterator<Item = &'a Path>) -> Vec<PathBuf> {
    let mut resolved: Vec<PathBuf> = paths
        .into_iter()
        .filter(|p| p.exists())
        .map(canonical_win32_path)
        .collect();
    resolved.sort_by_key(|p| {
        (
            p.as_os_str().len(),
            p.to_string_lossy().to_ascii_lowercase(),
        )
    });
    let mut deduped: Vec<PathBuf> = Vec::with_capacity(resolved.len());
    for path in resolved {
        if !deduped.iter().any(|existing| {
            existing
                .to_string_lossy()
                .eq_ignore_ascii_case(&path.to_string_lossy())
        }) {
            deduped.push(path);
        }
    }
    deduped
}

/// Merges or revokes an explicit ACE for `sid` on `path` while preserving all
/// existing explicit and inherited DACL entries.
pub(super) fn apply_appcontainer_acl(path: &Path, sid: &Sid, mode: AclMode) -> io::Result<()> {
    let object_path = acl_object_path(path);
    let wide = to_wide_nul(object_path.as_ref())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

    let mut old_dacl: *mut ACL = ptr::null_mut();
    let mut sd_raw: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated UTF-16; `sd_raw` receives a `LocalAlloc`
    // security descriptor freed by `LocalBuf`.
    let get_code = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut old_dacl,
            ptr::null_mut(),
            &mut sd_raw,
        )
    };
    if get_code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(get_code as i32));
    }
    let _sd_guard = LocalBuf::new(sd_raw, "GetNamedSecurityInfoW")?;

    let (access_mask, access_mode) = match mode {
        AclMode::GrantReadWrite => (FILE_ALL_ACCESS, GRANT_ACCESS),
        AclMode::GrantReadExecute => (FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, GRANT_ACCESS),
        AclMode::Revoke => (0, REVOKE_ACCESS),
    };
    let inheritance = if path.is_dir() {
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
    } else {
        0
    };
    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: access_mask,
        grfAccessMode: access_mode,
        grfInheritance: inheritance,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.as_psid().cast::<u16>(),
        },
    };

    let mut new_acl_raw: *mut ACL = ptr::null_mut();
    // SAFETY: `ea` points to a valid SID in `sid`, `old_dacl` is valid while
    // `_sd_guard` is alive (or null if the object has a null DACL).
    let merge_code = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_acl_raw) };
    if merge_code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(merge_code as i32));
    }
    let new_acl = LocalBuf::new(new_acl_raw.cast(), "SetEntriesInAclW")?;

    // SAFETY: `wide` is NUL-terminated UTF-16 and `new_acl` is a valid merged ACL.
    let set_code = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            new_acl.as_ptr().cast::<ACL>(),
            ptr::null(),
        )
    };
    if set_code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(set_code as i32));
    }
    Ok(())
}

/// Returns whether a standard DACL ACE matches `target_sid`.
///
/// # Safety
/// `ace_ptr` must point to a valid ACE of at least `header.AceSize` bytes.
unsafe fn ace_matches_sid(ace_ptr: *const c_void, header: ACE_HEADER, target_sid: &Sid) -> bool {
    let is_standard_ace = matches!(
        header.AceType,
        ACCESS_ALLOWED_ACE_TYPE
            | ACCESS_DENIED_ACE_TYPE
            | ACCESS_ALLOWED_CALLBACK_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_ACE_TYPE
    );
    if !is_standard_ace || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>() {
        return false;
    }
    // SAFETY: Standard ACE types share the `(ACE_HEADER, u32, u32)` layout
    // of `ACCESS_ALLOWED_ACE` with the SID starting at `SidStart`.
    let ace = unsafe { &*ace_ptr.cast::<ACCESS_ALLOWED_ACE>() };
    let sid_ptr: PSID = (&raw const ace.SidStart).cast_mut().cast();
    // SAFETY: `sid_ptr` points to the inline SID inside the ACE.
    unsafe { EqualSid(sid_ptr, target_sid.as_psid()) != 0 }
}

/// Builds a 4-byte-aligned Win32 `ACL` containing the raw `aces` bytes.
fn build_acl_from_aces(aces: &[Vec<u8>]) -> io::Result<Vec<u32>> {
    let mut total_bytes = size_of::<ACL>();
    for ace in aces {
        total_bytes = total_bytes.checked_add(ace.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "Windows ACL size overflow")
        })?;
    }
    if total_bytes > usize::from(u16::MAX) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows ACL exceeds maximum 64 KiB size",
        ));
    }
    let word_count = total_bytes.div_ceil(size_of::<u32>());
    let mut buf = vec![0u32; word_count];
    let acl_ptr: *mut ACL = buf.as_mut_ptr().cast();
    let acl_bytes = u32::try_from(total_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Windows ACL size out of range"))?;
    // SAFETY: `buf` is 4-byte aligned with at least `acl_bytes` writable bytes.
    if unsafe { InitializeAcl(acl_ptr, acl_bytes, ACL_REVISION) } == 0 {
        return Err(io::Error::last_os_error());
    }
    for ace in aces {
        let ace_len = u32::try_from(ace.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "Windows ACE size out of range")
        })?;
        // SAFETY: `acl_ptr` was initialized with enough space for every ACE in `aces`.
        if unsafe {
            AddAce(
                acl_ptr,
                ACL_REVISION,
                u32::MAX,
                ace.as_ptr().cast(),
                ace_len,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(buf)
}

/// Blocks `sid` from accessing `path` (and its existing descendants) by
/// setting a protected DACL that preserves all non-`sid` ACEs while stripping
/// `sid` and breaking inheritance from allowed ancestor directories.
///
/// Windows NT `SeAccessCheck` only evaluates `ACCESS_ALLOWED_ACE` entries in
/// the AppContainer package/capability pass and ignores `ACCESS_DENIED_ACE`
/// entries for AppContainer SIDs; breaking inheritance on `path` ensures no
/// inherited `ALLOW` ACE for `sid` reaches `path` or its children.
pub(super) fn protect_deny_path(path: &Path, sid: &Sid) -> io::Result<ProtectedDenyAcl> {
    let object_path = acl_object_path(path);
    let wide = to_wide_nul(object_path.as_ref())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

    let mut old_dacl: *mut ACL = ptr::null_mut();
    let mut sd_raw: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated UTF-16; `sd_raw` is freed by `LocalBuf`.
    let get_code = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut old_dacl,
            ptr::null_mut(),
            &mut sd_raw,
        )
    };
    if get_code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(get_code as i32));
    }
    let _sd_guard = LocalBuf::new(sd_raw, "GetNamedSecurityInfoW")?;
    if old_dacl.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cannot protect denied path with a null DACL",
        ));
    }

    let mut control: SECURITY_DESCRIPTOR_CONTROL = 0;
    let mut revision: u32 = 0;
    // SAFETY: `sd_raw` is a valid security descriptor owned by `_sd_guard`.
    if unsafe { GetSecurityDescriptorControl(sd_raw, &mut control, &mut revision) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let was_protected = (control & SE_DACL_PROTECTED) != 0;

    let mut size_info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: `old_dacl` is a valid non-null ACL inside `_sd_guard`.
    if unsafe {
        GetAclInformation(
            old_dacl,
            (&raw mut size_info).cast(),
            u32::try_from(size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(0),
            AclSizeInformation,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }

    let mut original_explicit_aces: Vec<Vec<u8>> = Vec::new();
    let mut protected_aces: Vec<Vec<u8>> =
        Vec::with_capacity(usize::try_from(size_info.AceCount).unwrap_or(0));
    for idx in 0..size_info.AceCount {
        let mut ace_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: `idx < size_info.AceCount`.
        if unsafe { GetAce(old_dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `ace_ptr` points to a valid `ACE_HEADER` inside `_sd_guard`.
        let header = unsafe { ptr::read_unaligned(ace_ptr.cast::<ACE_HEADER>()) };
        let ace_len = usize::from(header.AceSize);
        if ace_len < size_of::<ACE_HEADER>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows ACE smaller than ACE_HEADER",
            ));
        }
        // SAFETY: `ace_ptr` points to a valid ACE of `ace_len` bytes.
        if unsafe { ace_matches_sid(ace_ptr, header, sid) } {
            continue;
        }
        let mut raw = vec![0u8; ace_len];
        // SAFETY: `ace_ptr` is valid for `ace_len` readable bytes.
        unsafe {
            ptr::copy_nonoverlapping(ace_ptr.cast::<u8>(), raw.as_mut_ptr(), ace_len);
        }
        if (header.AceFlags & INHERITED_ACE) == 0 {
            original_explicit_aces.push(raw.clone());
        } else {
            let mut cleared_header = header;
            cleared_header.AceFlags &= !INHERITED_ACE;
            // SAFETY: `raw.len() >= size_of::<ACE_HEADER>()`.
            unsafe {
                ptr::write_unaligned(raw.as_mut_ptr().cast::<ACE_HEADER>(), cleared_header);
            }
        }
        protected_aces.push(raw);
    }

    let mut protected_acl = build_acl_from_aces(&protected_aces)?;
    // SAFETY: `wide` is NUL-terminated UTF-16 and `protected_acl` is a valid ACL.
    let set_code = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            protected_acl.as_mut_ptr().cast::<ACL>(),
            ptr::null(),
        )
    };
    if set_code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(set_code as i32));
    }
    Ok(ProtectedDenyAcl {
        path: path.to_path_buf(),
        was_protected,
        original_explicit_aces,
    })
}

/// Restores a `deny_paths` target to its pre-sandbox DACL protection state and
/// explicit ACEs after the ancestor AppContainer grant has been revoked.
pub(super) fn restore_deny_path(saved: &ProtectedDenyAcl) -> io::Result<()> {
    let object_path = acl_object_path(&saved.path);
    let wide = to_wide_nul(object_path.as_ref())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let mut restored_acl = build_acl_from_aces(&saved.original_explicit_aces)?;
    let flags = if saved.was_protected {
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION
    };
    // SAFETY: `wide` is NUL-terminated UTF-16 and `restored_acl` is a valid ACL.
    let set_code = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            flags,
            ptr::null_mut(),
            ptr::null_mut(),
            restored_acl.as_mut_ptr().cast::<ACL>(),
            ptr::null(),
        )
    };
    if set_code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(set_code as i32));
    }
    Ok(())
}

/// Canonicalizes `path` (or its nearest existing ancestor plus remaining
/// components) so path-containment checks resolve symlinks and junctions.
pub(super) fn canonicalize_or_nearest(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut tail = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            let mut out = canon;
            for comp in tail.into_iter().rev() {
                out.push(comp);
            }
            return out;
        }
        let Some(name) = cur.file_name() else {
            return path.to_path_buf();
        };
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            return path.to_path_buf();
        };
        cur = parent;
    }
}

pub(super) fn path_within_any(candidate: &Path, allowed: &[PathBuf]) -> bool {
    let cand_str = canonicalize_or_nearest(candidate)
        .to_string_lossy()
        .into_owned();
    allowed.iter().any(|dir| {
        let dir_str = canonicalize_or_nearest(dir).to_string_lossy().into_owned();
        windows_path_is_within(&cand_str, &dir_str)
    })
}

pub(super) fn is_under_system_root(path: &Path) -> bool {
    let Some(sysroot) =
        pqvcs_cli_core::env::var_os("SYSTEMROOT").or_else(|| pqvcs_cli_core::env::var_os("WINDIR"))
    else {
        return false;
    };
    let cand = canonicalize_or_nearest(path).to_string_lossy().into_owned();
    let root = canonicalize_or_nearest(Path::new(&sysroot))
        .to_string_lossy()
        .into_owned();
    windows_path_is_within(&cand, &root)
}

pub(super) fn create_appcontainer_sid(
    profile_wide: &[u16],
    mode: SandboxMode,
) -> Result<Sid, CliError> {
    let api = userenv().map_err(|e| {
        sandbox_unavailable(
            mode,
            format!("Windows AppContainer APIs are unavailable: {e}"),
            "ensure Windows AppContainer support is enabled or pass '--sandbox off' to run unconfined",
        )
    })?;
    let display_wide = to_wide_nul(OsStr::new("Ordinality Agent Sandbox"))?;
    let mut raw_sid: PSID = ptr::null_mut();
    // SAFETY: `profile_wide` and `display_wide` are NUL-terminated UTF-16.
    let hr = unsafe {
        (api.create_appcontainer_profile)(
            profile_wide.as_ptr(),
            display_wide.as_ptr(),
            display_wide.as_ptr(),
            ptr::null(),
            0,
            &mut raw_sid,
        )
    };
    if hr != S_OK && raw_sid.is_null() {
        // SAFETY: `profile_wide` is NUL-terminated UTF-16.
        let hr2 = unsafe { (api.derive_appcontainer_sid)(profile_wide.as_ptr(), &mut raw_sid) };
        if hr2 != S_OK || raw_sid.is_null() {
            return Err(sandbox_unavailable(
                mode,
                format!("failed to create AppContainer profile (HRESULT 0x{hr:08x})"),
                "ensure Windows AppContainer support is enabled or pass '--sandbox off' to run unconfined",
            ));
        }
    }
    let _sid_guard = LocalBuf::new(raw_sid.cast(), "CreateAppContainerProfile").map_err(|e| {
        sandbox_unavailable(
            mode,
            format!("AppContainer profile returned invalid SID: {e}"),
            "ensure Windows AppContainer support is enabled or pass '--sandbox off' to run unconfined",
        )
    })?;
    Sid::copy_from_raw(raw_sid).map_err(|e| {
        sandbox_unavailable(
            mode,
            format!("failed to copy AppContainer SID: {e}"),
            "ensure Windows AppContainer support is enabled or pass '--sandbox off' to run unconfined",
        )
    })
}

pub(super) fn network_capability_sids(
    mode: SandboxMode,
    network: NetworkPolicy,
) -> Result<Vec<Sid>, CliError> {
    match network {
        NetworkPolicy::Off => Ok(Vec::new()),
        NetworkPolicy::Host => {
            let internet = Sid::well_known(WinCapabilityInternetClientSid).map_err(|e| {
                sandbox_unavailable(
                    mode,
                    format!("failed to build WinCapabilityInternetClientSid: {e}"),
                    "use '--network off' or pass '--sandbox off' to run unconfined",
                )
            })?;
            let private_net =
                Sid::well_known(WinCapabilityPrivateNetworkClientServerSid).map_err(|e| {
                    sandbox_unavailable(
                        mode,
                        format!("failed to build WinCapabilityPrivateNetworkClientServerSid: {e}"),
                        "use '--network off' or pass '--sandbox off' to run unconfined",
                    )
                })?;
            Ok(vec![internet, private_net])
        }
        NetworkPolicy::Allowlist => Err(sandbox_unavailable(
            mode,
            "Windows AppContainer cannot enforce per-port loopback-only isolation for '--network allowlist' without administrator-privileged WFP filters",
            "use '--network off' or '--network host', or pass '--sandbox off' to run unconfined",
        )),
    }
}
