//! Isolated Windows ownership and SID helpers backed by `windows-sys`.
//!
//! This is the only module in `pqvcs-cli` allowed to use `unsafe`. Every Win32
//! handle and `HLOCAL` allocation returned by Windows is wrapped in a private
//! RAII guard so resources are released via `CloseHandle` and `LocalFree` on
//! every return path.
//!
//! On Windows MSVC builds, `crates/pqvcs-cli/build.rs` passes
//! `/DELAYLOAD:advapi32.dll` and `delayimp.lib` when linking `ord.exe` so
//! commands that never invoke these helpers do not load `ADVAPI32.dll` at
//! process launch.

#![allow(unsafe_code)]

#[cfg(test)]
use std::cell::Cell;
use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::mem::{size_of, size_of_val, transmute};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;
#[cfg(test)]
use std::ptr::NonNull;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use pqvcs_platform_signers::win_dll::{load_system32_dll, resolve_raw_proc};
use windows_sys::core::BOOL;
#[cfg(test)]
use windows_sys::core::PCWSTR;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_PATH_NOT_FOUND,
    ERROR_SUCCESS, HANDLE, WIN32_ERROR,
};
#[cfg(test)]
use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SE_OBJECT_TYPE};
use windows_sys::Win32::Security::{
    SecurityImpersonation, TokenUser, WinBuiltinAdministratorsSid, ACL,
    OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_IMPERSONATION_LEVEL, SECURITY_MAX_SID_SIZE, TOKEN_ACCESS_MASK, TOKEN_DUPLICATE,
    TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_USER, WELL_KNOWN_SID_TYPE,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileAttributesW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    INVALID_FILE_ATTRIBUTES,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

type OpenProcessTokenFn = unsafe extern "system" fn(HANDLE, TOKEN_ACCESS_MASK, *mut HANDLE) -> BOOL;
type DuplicateTokenFn =
    unsafe extern "system" fn(HANDLE, SECURITY_IMPERSONATION_LEVEL, *mut HANDLE) -> BOOL;
type IsValidSidFn = unsafe extern "system" fn(PSID) -> BOOL;
type GetLengthSidFn = unsafe extern "system" fn(PSID) -> u32;
type CopySidFn = unsafe extern "system" fn(u32, PSID, PSID) -> BOOL;
type GetTokenInformationFn =
    unsafe extern "system" fn(HANDLE, TOKEN_INFORMATION_CLASS, *mut c_void, u32, *mut u32) -> BOOL;
type CreateWellKnownSidFn =
    unsafe extern "system" fn(WELL_KNOWN_SID_TYPE, PSID, PSID, *mut u32) -> BOOL;
type CheckTokenMembershipFn = unsafe extern "system" fn(HANDLE, PSID, *mut BOOL) -> BOOL;
type GetKernelObjectSecurityFn = unsafe extern "system" fn(
    HANDLE,
    OBJECT_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
    u32,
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
type GetSecurityDescriptorOwnerFn =
    unsafe extern "system" fn(PSECURITY_DESCRIPTOR, *mut PSID, *mut BOOL) -> BOOL;
#[cfg(test)]
type ConvertStringSidToSidWFn = unsafe extern "system" fn(PCWSTR, *mut PSID) -> BOOL;

/// Dynamically resolved `ADVAPI32.dll` function table.
///
/// Loading `advapi32.dll` on first ownership check rather than via static PE
/// imports keeps fast-path `ord` invocations from mapping security DLLs at
/// process startup. The module handle stays loaded for the process lifetime so
/// cached function pointers remain valid.
struct Advapi32Api {
    open_process_token: OpenProcessTokenFn,
    duplicate_token: DuplicateTokenFn,
    is_valid_sid: IsValidSidFn,
    get_length_sid: GetLengthSidFn,
    copy_sid: CopySidFn,
    get_token_information: GetTokenInformationFn,
    create_well_known_sid: CreateWellKnownSidFn,
    check_token_membership: CheckTokenMembershipFn,
    get_kernel_object_security: GetKernelObjectSecurityFn,
    set_security_info: SetSecurityInfoFn,
    get_security_descriptor_owner: GetSecurityDescriptorOwnerFn,
    #[cfg(test)]
    convert_string_sid_to_sid_w: ConvertStringSidToSidWFn,
}

static ADVAPI32_API: OnceLock<Advapi32Api> = OnceLock::new();
static ADVAPI32_API_INIT: Mutex<()> = Mutex::new(());

fn load_advapi32_api() -> io::Result<Advapi32Api> {
    // SAFETY: `windows_sys::w!("advapi32.dll")` is a NUL-terminated UTF-16
    // string naming a System32 DLL.
    let module = unsafe { load_system32_dll(windows_sys::w!("advapi32.dll")) }?;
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
            duplicate_token: resolve!(c"DuplicateToken", DuplicateTokenFn),
            is_valid_sid: resolve!(c"IsValidSid", IsValidSidFn),
            get_length_sid: resolve!(c"GetLengthSid", GetLengthSidFn),
            copy_sid: resolve!(c"CopySid", CopySidFn),
            get_token_information: resolve!(c"GetTokenInformation", GetTokenInformationFn),
            create_well_known_sid: resolve!(c"CreateWellKnownSid", CreateWellKnownSidFn),
            check_token_membership: resolve!(c"CheckTokenMembership", CheckTokenMembershipFn),
            get_kernel_object_security: resolve!(
                c"GetKernelObjectSecurity",
                GetKernelObjectSecurityFn
            ),
            set_security_info: resolve!(c"SetSecurityInfo", SetSecurityInfoFn),
            get_security_descriptor_owner: resolve!(
                c"GetSecurityDescriptorOwner",
                GetSecurityDescriptorOwnerFn
            ),
            #[cfg(test)]
            convert_string_sid_to_sid_w: resolve!(
                c"ConvertStringSidToSidW",
                ConvertStringSidToSidWFn
            ),
        })
    }
}

fn advapi32() -> io::Result<&'static Advapi32Api> {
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

/// Fast-path pre-check hint returned by [`precheck_repo_dir`].
///
/// This is strictly an optimization hint and never a security boundary:
/// callers must still open the directory handle with
/// `FILE_FLAG_OPEN_REPARSE_POINT` and re-verify `is_real_dir` and ownership
/// on that handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirPrecheck {
    /// Path is missing, not a directory, or a reparse point.
    NotRealDir,
    /// Path appears to be a non-reparse directory, or `GetFileAttributesW`
    /// could not decide (for example a long-path or access error) so the
    /// caller should fall back to opening the handle.
    OpenHandle,
}

pub(crate) fn classify_dir_attributes(attrs: u32, last_error: Option<i32>) -> DirPrecheck {
    if attrs == INVALID_FILE_ATTRIBUTES {
        return match last_error {
            Some(code)
                if code == ERROR_FILE_NOT_FOUND as i32 || code == ERROR_PATH_NOT_FOUND as i32 =>
            {
                DirPrecheck::NotRealDir
            }
            _ => DirPrecheck::OpenHandle,
        };
    }
    if (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return DirPrecheck::NotRealDir;
    }
    DirPrecheck::OpenHandle
}

/// Fast `GetFileAttributesW` pre-check for ancestor `.ord` discovery.
///
/// Returns [`DirPrecheck::NotRealDir`] when `path` does not exist, is not a
/// directory, or is a reparse point. Returns [`DirPrecheck::OpenHandle`] when
/// `path` looks like a real directory or when `GetFileAttributesW` fails with
/// another error (or the path exceeds `MAX_PATH` / contains an interior NUL),
/// so callers fall back to `open_dir_handle`.
pub(crate) fn precheck_repo_dir(path: &Path) -> DirPrecheck {
    let mut wide = [0u16; 260];
    let mut slots = wide.iter_mut();
    for unit in path.as_os_str().encode_wide() {
        if unit == 0 {
            return DirPrecheck::OpenHandle;
        }
        let Some(slot) = slots.next() else {
            return DirPrecheck::OpenHandle;
        };
        *slot = unit;
    }
    // Leave at least one trailing zero slot as the UTF-16 NUL terminator.
    if slots.next().is_none() {
        return DirPrecheck::OpenHandle;
    }
    // SAFETY: `wide` is NUL-terminated (initialized to 0 with at least one
    // untouched trailing slot) and contains no interior NULs.
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    let last_error = (attrs == INVALID_FILE_ATTRIBUTES)
        .then(|| io::Error::last_os_error().raw_os_error())
        .flatten();
    classify_dir_attributes(attrs, last_error)
}

/// Owned Win32 kernel handle, released via `CloseHandle` on drop.
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn open_current_process_token(access: u32) -> io::Result<Self> {
        #[cfg(test)]
        OPEN_PROCESS_TOKEN_COUNT.fetch_add(1, Ordering::Relaxed);
        let api = advapi32()?;
        let mut handle: HANDLE = ptr::null_mut();
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle valid for the
        // calling process (which must not be closed). `handle` is a valid
        // writable out-parameter for `OpenProcessToken`.
        let ok = unsafe { (api.open_process_token)(GetCurrentProcess(), access, &mut handle) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if handle.is_null() {
            return Err(io::Error::other(
                "OpenProcessToken succeeded but returned a null handle",
            ));
        }
        Ok(Self(handle))
    }

    fn duplicate_impersonation(&self) -> io::Result<Self> {
        let api = advapi32()?;
        let mut dup: HANDLE = ptr::null_mut();
        // SAFETY: `self.0` is an open token handle opened with `TOKEN_DUPLICATE`
        // and `dup` is a valid writable out-parameter.
        let ok = unsafe { (api.duplicate_token)(self.0, SecurityImpersonation, &mut dup) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if dup.is_null() {
            return Err(io::Error::other(
                "DuplicateToken succeeded but returned a null handle",
            ));
        }
        Ok(Self(dup))
    }

    fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid, non-null handle exclusively owned by
        // `OwnedHandle` and closed once on drop.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Owned `HLOCAL` allocation returned by Win32 APIs, released via `LocalFree`.
#[cfg(test)]
struct LocalBuf(NonNull<c_void>);

#[cfg(test)]
impl LocalBuf {
    fn new(ptr: HLOCAL, api_name: &str) -> io::Result<Self> {
        NonNull::new(ptr)
            .ok_or_else(|| {
                io::Error::other(format!("{api_name} succeeded but returned a null pointer"))
            })
            .map(Self)
    }

    fn as_ptr(&self) -> *mut c_void {
        self.0.as_ptr()
    }
}

#[cfg(test)]
impl Drop for LocalBuf {
    fn drop(&mut self) {
        // SAFETY: `self.0` was allocated by a Win32 API documented to require
        // `LocalFree`, is non-null, and is exclusively owned by `LocalBuf`.
        unsafe {
            let _ = LocalFree(self.0.as_ptr());
        }
    }
}

/// Maximum number of 32-bit words needed to store any valid Windows SID
/// (`SECURITY_MAX_SID_SIZE` = 68 bytes = 17 `u32` words).
const MAX_SID_WORDS: usize = 17;
const _: () =
    assert!(SECURITY_MAX_SID_SIZE as usize == MAX_SID_WORDS.saturating_mul(size_of::<u32>()));

/// Owned, 4-byte aligned inline copy of a validated Windows security
/// identifier (SID).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Sid {
    words: [u32; MAX_SID_WORDS],
    len: u32,
}

pub(crate) fn validate_sid_len(len: u32) -> io::Result<u32> {
    if len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows SID has zero length",
        ));
    }
    if len > SECURITY_MAX_SID_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows SID length exceeds SECURITY_MAX_SID_SIZE",
        ));
    }
    Ok(len)
}

impl Sid {
    fn as_psid(&self) -> PSID {
        self.words.as_ptr().cast_mut().cast()
    }

    #[cfg(test)]
    pub(crate) fn byte_len(&self) -> usize {
        self.len as usize
    }

    /// Copies a validated raw `PSID` into an owned, 4-byte aligned stack buffer.
    ///
    /// Returns an `InvalidData` error if `source` is null, fails `IsValidSid`,
    /// or has a length outside `1..=SECURITY_MAX_SID_SIZE`.
    fn copy_from_raw(source: PSID) -> io::Result<Self> {
        let api = advapi32()?;
        if source.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows SID pointer is null",
            ));
        }
        // SAFETY: `source` is non-null and points to a SID returned by a
        // succeeding Win32 API for the duration of this call. `IsValidSid`
        // validates the structure before `GetLengthSid` and `CopySid` read it.
        let valid = unsafe { (api.is_valid_sid)(source) };
        if valid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows SID is invalid",
            ));
        }
        // SAFETY: `IsValidSid(source)` succeeded above, so `GetLengthSid` is
        // valid on `source`.
        let len = validate_sid_len(unsafe { (api.get_length_sid)(source) })?;
        let mut words = [0u32; MAX_SID_WORDS];
        // SAFETY: `words` is 4-byte aligned and holds `SECURITY_MAX_SID_SIZE`
        // (`>= len`) writable bytes, and `source` is a valid SID of length
        // `len`.
        let ok = unsafe { (api.copy_sid)(len, words.as_mut_ptr().cast(), source) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { words, len })
    }
}

impl PartialEq for Sid {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.words == other.words
    }
}

impl Eq for Sid {}

/// Extracts the user SID from a `TokenUser` buffer populated by
/// `GetTokenInformation`.
fn token_user_sid_from_buf(buf: &[u64]) -> io::Result<Sid> {
    let buf_bytes_usize = buf.len().checked_mul(size_of::<u64>()).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "token buffer length overflow")
    })?;
    if buf_bytes_usize < size_of::<TOKEN_USER>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "GetTokenInformation returned a buffer smaller than TOKEN_USER",
        ));
    }
    // SAFETY: `GetTokenInformation` succeeded with `TokenUser`, initializing a
    // `TOKEN_USER` at the start of `buf`. `buf` is 8-byte aligned
    // (`>= align_of::<TOKEN_USER>()`) and at least `size_of::<TOKEN_USER>()`
    // bytes long, and stays alive while `Sid::copy_from_raw` copies out
    // `user.User.Sid`.
    let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
    Sid::copy_from_raw(user.User.Sid)
}

static CURRENT_PROCESS_SID: OnceLock<Sid> = OnceLock::new();
static CURRENT_PROCESS_SID_INIT: Mutex<()> = Mutex::new(());
static BUILTIN_ADMINISTRATORS_SID: OnceLock<Sid> = OnceLock::new();
static BUILTIN_ADMINISTRATORS_SID_INIT: Mutex<()> = Mutex::new(());
static CURRENT_TOKEN_IS_ADMIN_MEMBER: OnceLock<bool> = OnceLock::new();
static CURRENT_TOKEN_IS_ADMIN_MEMBER_INIT: Mutex<()> = Mutex::new(());

#[cfg(test)]
static PROCESS_SID_QUERY_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
static OPEN_PROCESS_TOKEN_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
static GET_TOKEN_INFORMATION_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
static BUILTIN_ADMIN_SID_QUERY_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
static ADMIN_MEMBER_QUERY_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Returns how many times the current process token SID has been queried from
/// Windows in this process.
#[cfg(test)]
pub(crate) fn process_sid_query_count() -> usize {
    PROCESS_SID_QUERY_COUNT.load(Ordering::Relaxed)
}

/// Returns how many times `OpenProcessToken` has been invoked in this process.
#[cfg(test)]
pub(crate) fn open_process_token_count() -> usize {
    OPEN_PROCESS_TOKEN_COUNT.load(Ordering::Relaxed)
}

/// Returns how many times `GetTokenInformation` has been invoked in this
/// process.
#[cfg(test)]
pub(crate) fn get_token_information_count() -> usize {
    GET_TOKEN_INFORMATION_COUNT.load(Ordering::Relaxed)
}

/// Returns how many times `CreateWellKnownSid` for `BUILTIN\Administrators`
/// has been invoked in this process.
#[cfg(test)]
pub(crate) fn builtin_admin_sid_query_count() -> usize {
    BUILTIN_ADMIN_SID_QUERY_COUNT.load(Ordering::Relaxed)
}

/// Returns how many times administrator token membership has been queried via
/// `DuplicateToken` and `CheckTokenMembership` in this process.
#[cfg(test)]
pub(crate) fn admin_member_query_count() -> usize {
    ADMIN_MEMBER_QUERY_COUNT.load(Ordering::Relaxed)
}
/// Returns the cached user SID of the current process access token.
///
/// `ord` is a short-lived CLI process that never impersonates another user, so
/// caching the SID for the process lifetime avoids repeated `OpenProcessToken`
/// and `GetTokenInformation` syscalls. Transient query errors are not cached.
pub(crate) fn current_process_sid() -> io::Result<&'static Sid> {
    if let Some(sid) = CURRENT_PROCESS_SID.get() {
        return Ok(sid);
    }
    let _guard = CURRENT_PROCESS_SID_INIT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(sid) = CURRENT_PROCESS_SID.get() {
        return Ok(sid);
    }
    let sid = query_current_process_sid()?;
    Ok(CURRENT_PROCESS_SID.get_or_init(|| sid))
}

/// Queries the user SID of the current process access token from Windows.
fn query_current_process_sid() -> io::Result<Sid> {
    #[cfg(test)]
    PROCESS_SID_QUERY_COUNT.fetch_add(1, Ordering::Relaxed);
    let api = advapi32()?;
    let token = OwnedHandle::open_current_process_token(TOKEN_QUERY)?;
    // `TOKEN_USER` plus a max-size SID fits well inside 128 bytes, so trying
    // an 8-byte-aligned stack buffer first completes in one Win32 call on the
    // common path without heap allocation.
    let mut stack_buf = [0u64; 16];
    let stack_bytes = u32::try_from(size_of_val(&stack_buf))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "token buffer length overflow"))?;
    let mut needed: u32 = 0;

    // SAFETY: `token.as_raw()` is an open token handle with `TOKEN_QUERY`.
    // `stack_buf` is 8-byte aligned and holds `stack_bytes` writable bytes.
    // `needed` is a valid writable `u32` out-parameter.
    #[cfg(test)]
    GET_TOKEN_INFORMATION_COUNT.fetch_add(1, Ordering::Relaxed);
    let ok = unsafe {
        (api.get_token_information)(
            token.as_raw(),
            TokenUser,
            stack_buf.as_mut_ptr().cast(),
            stack_bytes,
            &mut needed,
        )
    };
    if ok != 0 {
        return token_user_sid_from_buf(&stack_buf);
    }

    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || needed <= stack_bytes {
        return Err(err);
    }

    loop {
        let needed_usize = usize::try_from(needed).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "token buffer length overflow")
        })?;
        // `TOKEN_USER` contains a pointer (`PSID`), so `Vec<u64>` guarantees
        // sufficient alignment on both 32-bit and 64-bit Windows targets.
        let word_count = needed_usize.div_ceil(size_of::<u64>());
        let mut buf = vec![0u64; word_count];
        let buf_bytes_usize = buf.len().checked_mul(size_of::<u64>()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "token buffer length overflow")
        })?;
        let buf_bytes = u32::try_from(buf_bytes_usize).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "token buffer length overflow")
        })?;

        // SAFETY: `token.as_raw()` is an open token handle with `TOKEN_QUERY`.
        // `buf` holds `buf_bytes` writable bytes (`buf_bytes >= needed > 0`).
        // `needed` is a valid writable `u32` out-parameter.
        #[cfg(test)]
        GET_TOKEN_INFORMATION_COUNT.fetch_add(1, Ordering::Relaxed);
        let ok = unsafe {
            (api.get_token_information)(
                token.as_raw(),
                TokenUser,
                buf.as_mut_ptr().cast(),
                buf_bytes,
                &mut needed,
            )
        };
        if ok != 0 {
            return token_user_sid_from_buf(&buf);
        }

        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER as i32) && needed > buf_bytes {
            continue;
        }
        return Err(err);
    }
}

/// Returns the cached well-known `BUILTIN\Administrators` SID.
///
/// The SID is fixed for the process lifetime, so caching avoids repeated
/// `CreateWellKnownSid` calls. Transient errors are not cached.
pub(crate) fn builtin_administrators_sid() -> io::Result<&'static Sid> {
    if let Some(sid) = BUILTIN_ADMINISTRATORS_SID.get() {
        return Ok(sid);
    }
    let _guard = BUILTIN_ADMINISTRATORS_SID_INIT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(sid) = BUILTIN_ADMINISTRATORS_SID.get() {
        return Ok(sid);
    }
    let sid = query_builtin_administrators_sid()?;
    Ok(BUILTIN_ADMINISTRATORS_SID.get_or_init(|| sid))
}

fn query_builtin_administrators_sid() -> io::Result<Sid> {
    #[cfg(test)]
    BUILTIN_ADMIN_SID_QUERY_COUNT.fetch_add(1, Ordering::Relaxed);

    let api = advapi32()?;
    let mut len = SECURITY_MAX_SID_SIZE;
    let mut words = [0u32; MAX_SID_WORDS];

    // SAFETY: `words` is 4-byte aligned and holds `SECURITY_MAX_SID_SIZE`
    // writable bytes. Passing null for `domainsid` requests the local
    // well-known `BUILTIN\Administrators` SID.
    let ok = unsafe {
        (api.create_well_known_sid)(
            WinBuiltinAdministratorsSid,
            ptr::null_mut(),
            words.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let len = validate_sid_len(len)?;
    Ok(Sid { words, len })
}

/// Checks whether the current process token is an enabled member of `sid`.
fn current_token_is_member_of(sid: &Sid) -> io::Result<bool> {
    let api = advapi32()?;
    let process_token = OwnedHandle::open_current_process_token(TOKEN_QUERY | TOKEN_DUPLICATE)?;
    let impersonation_token = process_token.duplicate_impersonation()?;
    let mut is_member: BOOL = 0;

    // SAFETY: `impersonation_token` is an open impersonation token handle,
    // `sid` is a valid initialized SID, and `is_member` is a valid writable
    // `BOOL` out-parameter.
    let ok = unsafe {
        (api.check_token_membership)(impersonation_token.as_raw(), sid.as_psid(), &mut is_member)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(is_member != 0)
}

/// Returns whether the current process token is an enabled member of
/// `BUILTIN\Administrators`, cached for the lifetime of this process.
///
/// Uses `DuplicateToken(SecurityImpersonation)` and `CheckTokenMembership` so
/// UAC split-token administrator checks remain exact. Transient errors are not
/// cached.
pub(crate) fn current_token_is_admin_member() -> io::Result<bool> {
    if let Some(&is_member) = CURRENT_TOKEN_IS_ADMIN_MEMBER.get() {
        return Ok(is_member);
    }
    let _guard = CURRENT_TOKEN_IS_ADMIN_MEMBER_INIT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(&is_member) = CURRENT_TOKEN_IS_ADMIN_MEMBER.get() {
        return Ok(is_member);
    }
    #[cfg(test)]
    ADMIN_MEMBER_QUERY_COUNT.fetch_add(1, Ordering::Relaxed);
    let administrators = builtin_administrators_sid()?;
    let is_member = current_token_is_member_of(administrators)?;
    Ok(*CURRENT_TOKEN_IS_ADMIN_MEMBER.get_or_init(|| is_member))
}

#[cfg(test)]
thread_local! {
    static GET_KERNEL_OBJECT_SECURITY_CALLS: Cell<usize> = const { Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_get_kernel_object_security_calls() {
    GET_KERNEL_OBJECT_SECURITY_CALLS.with(|c| c.set(0));
}

#[cfg(test)]
pub(crate) fn get_kernel_object_security_calls() -> usize {
    GET_KERNEL_OBJECT_SECURITY_CALLS.with(Cell::get)
}

/// Queries a variable-size security descriptor into an 8-byte-aligned stack
/// buffer first, falling back to a heap `Vec<u64>` loop on
/// `ERROR_INSUFFICIENT_BUFFER`.
pub(crate) fn query_security_descriptor_with<T>(
    mut query: impl FnMut(PSECURITY_DESCRIPTOR, u32, &mut u32) -> io::Result<()>,
    parse: impl FnOnce(PSECURITY_DESCRIPTOR) -> io::Result<T>,
) -> io::Result<T> {
    // A self-relative security descriptor containing only
    // `OWNER_SECURITY_INFORMATION` is 20 bytes + SID (<= 68 bytes) = <= 88
    // bytes, so an 8-byte-aligned 128-byte stack buffer avoids heap allocation
    // on the common path.
    let mut stack_buf = [0u64; 16];
    let stack_bytes = u32::try_from(size_of_val(&stack_buf)).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "security descriptor buffer length overflow",
        )
    })?;
    let mut needed: u32 = 0;

    match query(stack_buf.as_mut_ptr().cast(), stack_bytes, &mut needed) {
        Ok(()) => return parse(stack_buf.as_mut_ptr().cast()),
        Err(err)
            if err.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER as i32)
                && needed > stack_bytes => {}
        Err(err) => return Err(err),
    }

    loop {
        let needed_usize = usize::try_from(needed).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "security descriptor buffer length overflow",
            )
        })?;
        let word_count = needed_usize.div_ceil(size_of::<u64>());
        let mut buf = vec![0u64; word_count];
        let buf_bytes_usize = buf.len().checked_mul(size_of::<u64>()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "security descriptor buffer length overflow",
            )
        })?;
        let buf_bytes = u32::try_from(buf_bytes_usize).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "security descriptor buffer length overflow",
            )
        })?;

        match query(buf.as_mut_ptr().cast(), buf_bytes, &mut needed) {
            Ok(()) => return parse(buf.as_mut_ptr().cast()),
            Err(err)
                if err.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER as i32)
                    && needed > buf_bytes => {}
            Err(err) => return Err(err),
        }
    }
}

fn owner_sid_from_sd(api: &Advapi32Api, sd: PSECURITY_DESCRIPTOR) -> io::Result<Option<Sid>> {
    let mut owner: PSID = ptr::null_mut();
    let mut defaulted: BOOL = 0;
    // SAFETY: `sd` points to a valid self-relative security descriptor
    // populated by `GetKernelObjectSecurity` and stays alive while
    // `Sid::copy_from_raw` copies out `owner`.
    let ok = unsafe { (api.get_security_descriptor_owner)(sd, &mut owner, &mut defaulted) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if owner.is_null() {
        return Ok(None);
    }
    Sid::copy_from_raw(owner).map(Some)
}

/// Reads the owner SID from an open file or directory handle opened with
/// `READ_CONTROL`.
pub(crate) fn file_owner_sid(file: &File) -> io::Result<Option<Sid>> {
    let api = advapi32()?;
    query_security_descriptor_with(
        |buf, len, needed| {
            #[cfg(test)]
            GET_KERNEL_OBJECT_SECURITY_CALLS.with(|c| c.set(c.get().saturating_add(1)));
            // SAFETY: `file.as_raw_handle()` is a valid open file/directory
            // handle. `buf` is 8-byte aligned and holds `len` writable bytes.
            // `needed` is a valid writable `u32` out-parameter.
            let ok = unsafe {
                (api.get_kernel_object_security)(
                    file.as_raw_handle(),
                    OWNER_SECURITY_INFORMATION,
                    buf,
                    len,
                    needed,
                )
            };
            if ok == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        },
        |sd| owner_sid_from_sd(api, sd),
    )
}

/// Sets the owner SID on an open file or directory handle opened with
/// `WRITE_OWNER`.
pub(crate) fn set_file_owner_sid(file: &File, owner: &Sid) -> io::Result<()> {
    let api = advapi32()?;
    // SAFETY: `file.as_raw_handle()` is a valid open file/directory handle and
    // `owner.as_psid()` points to a valid initialized SID for the duration of
    // this call. Only `OWNER_SECURITY_INFORMATION` is requested, so the null
    // group/DACL/SACL pointers are ignored by `SetSecurityInfo`.
    let code = unsafe {
        (api.set_security_info)(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            owner.as_psid(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
        )
    };
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(())
}

/// Parses an SDDL SID string (for example `"S-1-1-0"`) for Windows unit tests.
#[cfg(test)]
pub(crate) fn parse_sid(text: &str) -> io::Result<Sid> {
    let api = advapi32()?;
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let mut raw_sid: PSID = ptr::null_mut();

    // SAFETY: `wide` is a NUL-terminated UTF-16 string and `raw_sid` receives a
    // `LocalAlloc`-allocated SID that is immediately wrapped in `LocalBuf` so
    // `LocalFree` runs on every return path.
    let ok = unsafe { (api.convert_string_sid_to_sid_w)(wide.as_ptr(), &mut raw_sid) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let raw_sid = LocalBuf::new(raw_sid, "ConvertStringSidToSidW")?;
    Sid::copy_from_raw(raw_sid.as_ptr())
}
