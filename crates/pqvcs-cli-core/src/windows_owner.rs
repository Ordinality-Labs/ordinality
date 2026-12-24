//! Isolated Windows ownership and SID helpers backed by `windows-sys`.
//!
//! This is the only module in `pqvcs-cli` allowed to use `unsafe`. Every Win32
//! handle and `HLOCAL` allocation returned by Windows is wrapped in a private
//! RAII guard so resources are released via `CloseHandle` and `LocalFree` on
//! every return path.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::mem::{size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::{self, NonNull};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_PATH_NOT_FOUND,
    ERROR_SUCCESS, HANDLE, HLOCAL,
};
use windows_sys::Win32::Security::Authorization::{
    GetSecurityInfo, SetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CopySid, CreateWellKnownSid, DuplicateToken, EqualSid, GetLengthSid,
    GetSecurityDescriptorOwner, GetTokenInformation, IsValidSid, SecurityImpersonation, TokenUser,
    WinBuiltinAdministratorsSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_MAX_SID_SIZE, TOKEN_DUPLICATE, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileAttributesW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    INVALID_FILE_ATTRIBUTES,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

static CURRENT_PROCESS_SID: OnceLock<Sid> = OnceLock::new();
static CURRENT_PROCESS_SID_INIT: Mutex<()> = Mutex::new(());
static BUILTIN_ADMINISTRATORS_SID: OnceLock<Sid> = OnceLock::new();
static CURRENT_TOKEN_IS_ADMIN_MEMBER: OnceLock<bool> = OnceLock::new();

#[cfg(test)]
static PROCESS_SID_QUERY_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Returns how many times the current process token SID has been queried from
/// Windows in this process.
#[cfg(test)]
pub(crate) fn process_sid_query_count() -> usize {
    PROCESS_SID_QUERY_COUNT.load(Ordering::Relaxed)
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

fn classify_dir_attributes(attrs: u32, last_error: Option<i32>) -> DirPrecheck {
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

/// Returns the cached value in `cell` or initializes it with `init`, caching
/// only `Ok` results so transient failures are never stored permanently.
fn get_or_try_init_ok<T>(
    cell: &OnceLock<T>,
    init: impl FnOnce() -> io::Result<T>,
) -> io::Result<&T> {
    if let Some(value) = cell.get() {
        return Ok(value);
    }
    let value = init()?;
    Ok(cell.get_or_init(|| value))
}

/// Owned Win32 kernel handle, released via `CloseHandle` on drop.
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn open_current_process_token(access: u32) -> io::Result<Self> {
        let mut handle: HANDLE = ptr::null_mut();
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle valid for the
        // calling process (which must not be closed). `handle` is a valid
        // writable out-parameter for `OpenProcessToken`.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut handle) };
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
        let mut dup: HANDLE = ptr::null_mut();
        // SAFETY: `self.0` is an open token handle opened with `TOKEN_DUPLICATE`
        // and `dup` is a valid writable out-parameter.
        let ok = unsafe { DuplicateToken(self.0, SecurityImpersonation, &mut dup) };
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
struct LocalBuf(NonNull<c_void>);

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

impl Drop for LocalBuf {
    fn drop(&mut self) {
        // SAFETY: `self.0` was allocated by a Win32 API documented to require
        // `LocalFree`, is non-null, and is exclusively owned by `LocalBuf`.
        unsafe {
            let _ = LocalFree(self.0.as_ptr());
        }
    }
}

/// Owned, 4-byte aligned copy of a validated Windows security identifier (SID).
#[derive(Debug)]
pub(crate) struct Sid {
    words: Vec<u32>,
}

impl Sid {
    fn as_psid(&self) -> PSID {
        self.words.as_ptr().cast_mut().cast()
    }

    /// Copies a validated raw `PSID` into an owned, 4-byte aligned buffer.
    ///
    /// Returns an `InvalidData` error if `source` is null or fails `IsValidSid`.
    fn copy_from_raw(source: PSID) -> io::Result<Self> {
        if source.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows SID pointer is null",
            ));
        }
        // SAFETY: `source` is non-null and points to a SID returned by a
        // succeeding Win32 API for the duration of this call. `IsValidSid`
        // validates the structure before `GetLengthSid` and `CopySid` read it.
        let valid = unsafe { IsValidSid(source) };
        if valid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows SID is invalid",
            ));
        }
        // SAFETY: `IsValidSid(source)` succeeded above, so `GetLengthSid` is
        // valid on `source`.
        let len = unsafe { GetLengthSid(source) };
        let len_usize = usize::try_from(len).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "Windows SID length overflow")
        })?;
        if len_usize == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows SID has zero length",
            ));
        }
        let word_count = len_usize.div_ceil(size_of::<u32>());
        let mut words = vec![0u32; word_count];
        // SAFETY: `words` is 4-byte aligned and holds at least `len` writable
        // bytes (`word_count * 4 >= len`), and `source` is a valid SID of
        // length `len`.
        let ok = unsafe { CopySid(len, words.as_mut_ptr().cast(), source) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { words })
    }
}

impl PartialEq for Sid {
    fn eq(&self, other: &Self) -> bool {
        // SAFETY: Both `self` and `other` hold valid, initialized, 4-byte
        // aligned SIDs produced by `CopySid` or `CreateWellKnownSid`.
        unsafe { EqualSid(self.as_psid(), other.as_psid()) != 0 }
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
    let ok = unsafe {
        GetTokenInformation(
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
        let ok = unsafe {
            GetTokenInformation(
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
pub(crate) fn builtin_administrators_sid() -> io::Result<&'static Sid> {
    get_or_try_init_ok(
        &BUILTIN_ADMINISTRATORS_SID,
        query_builtin_administrators_sid,
    )
}

/// Constructs the well-known `BUILTIN\Administrators` SID from Windows.
fn query_builtin_administrators_sid() -> io::Result<Sid> {
    let mut len = SECURITY_MAX_SID_SIZE;
    let max_words = usize::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SID buffer length overflow"))?
        .div_ceil(size_of::<u32>());
    let mut words = vec![0u32; max_words];

    // SAFETY: `words` is 4-byte aligned and holds at least `len`
    // (`SECURITY_MAX_SID_SIZE`) writable bytes. Passing null for `domainsid`
    // requests the local well-known `BUILTIN\Administrators` SID.
    let ok = unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            ptr::null_mut(),
            words.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let used_words = usize::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SID length overflow"))?
        .div_ceil(size_of::<u32>());
    words.truncate(used_words);
    Ok(Sid { words })
}

/// Checks whether the current process token is an enabled member of `sid`.
pub(crate) fn current_token_is_member_of(sid: &Sid) -> io::Result<bool> {
    let process_token = OwnedHandle::open_current_process_token(TOKEN_QUERY | TOKEN_DUPLICATE)?;
    let impersonation_token = process_token.duplicate_impersonation()?;
    let mut is_member: BOOL = 0;

    // SAFETY: `impersonation_token` is an open impersonation token handle,
    // `sid` is a valid initialized SID, and `is_member` is a valid writable
    // `BOOL` out-parameter.
    let ok = unsafe {
        CheckTokenMembership(impersonation_token.as_raw(), sid.as_psid(), &mut is_member)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(is_member != 0)
}

/// Returns the cached result of whether the current process token is an
/// enabled member of `BUILTIN\Administrators`.
pub(crate) fn current_token_is_admin_member() -> io::Result<bool> {
    get_or_try_init_ok(&CURRENT_TOKEN_IS_ADMIN_MEMBER, || {
        let administrators = builtin_administrators_sid()?;
        current_token_is_member_of(administrators)
    })
    .copied()
}

/// Reads the owner SID from an open file or directory handle opened with
/// `READ_CONTROL`.
pub(crate) fn file_owner_sid(file: &File) -> io::Result<Option<Sid>> {
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();

    // SAFETY: `file.as_raw_handle()` is a valid open file/directory handle for
    // the duration of this call. `sd` receives a newly allocated security
    // descriptor owned by the caller and freed via `LocalBuf`.
    let code = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let sd = LocalBuf::new(sd, "GetSecurityInfo")?;

    let mut owner: PSID = ptr::null_mut();
    let mut defaulted: BOOL = 0;
    // SAFETY: `sd.as_ptr()` is a valid security descriptor returned by
    // `GetSecurityInfo` and remains alive until `sd` drops after
    // `Sid::copy_from_raw` completes.
    let ok = unsafe { GetSecurityDescriptorOwner(sd.as_ptr(), &mut owner, &mut defaulted) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if owner.is_null() {
        return Ok(None);
    }
    Sid::copy_from_raw(owner).map(Some)
}

/// Sets the owner SID on an open file or directory handle opened with
/// `WRITE_OWNER`.
pub(crate) fn set_file_owner_sid(file: &File, owner: &Sid) -> io::Result<()> {
    // SAFETY: `file.as_raw_handle()` is a valid open file/directory handle and
    // `owner.as_psid()` points to a valid initialized SID for the duration of
    // this call. Only `OWNER_SECURITY_INFORMATION` is requested, so the null
    // group/DACL/SACL pointers are ignored by `SetSecurityInfo`.
    let code = unsafe {
        SetSecurityInfo(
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
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;

    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let mut raw_sid: PSID = ptr::null_mut();

    // SAFETY: `wide` is a NUL-terminated UTF-16 string and `raw_sid` receives a
    // `LocalAlloc`-allocated SID that is immediately wrapped in `LocalBuf` so
    // `LocalFree` runs on every return path.
    let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut raw_sid) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let raw_sid = LocalBuf::new(raw_sid, "ConvertStringSidToSidW")?;
    Sid::copy_from_raw(raw_sid.as_ptr())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn get_or_try_init_ok_caches_only_successes() {
        let cell = OnceLock::new();
        let calls = Cell::new(0usize);

        let err = get_or_try_init_ok(&cell, || {
            calls.set(calls.get() + 1);
            Err(io::Error::other("transient"))
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert_eq!(calls.get(), 1);
        assert!(cell.get().is_none());

        let first = *get_or_try_init_ok(&cell, || {
            calls.set(calls.get() + 1);
            Ok(42u32)
        })
        .unwrap();
        let second = *get_or_try_init_ok(&cell, || {
            calls.set(calls.get() + 1);
            Ok(99u32)
        })
        .unwrap();
        assert_eq!(first, 42);
        assert_eq!(second, 42);
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn classify_dir_attributes_filters_missing_non_dir_and_reparse_points() {
        assert_eq!(
            classify_dir_attributes(INVALID_FILE_ATTRIBUTES, Some(ERROR_FILE_NOT_FOUND as i32)),
            DirPrecheck::NotRealDir
        );
        assert_eq!(
            classify_dir_attributes(INVALID_FILE_ATTRIBUTES, Some(ERROR_PATH_NOT_FOUND as i32)),
            DirPrecheck::NotRealDir
        );
        // Other errors (e.g. path-length or access errors) fall back to open_dir_handle.
        assert_eq!(
            classify_dir_attributes(INVALID_FILE_ATTRIBUTES, Some(206)),
            DirPrecheck::OpenHandle
        );
        assert_eq!(
            classify_dir_attributes(INVALID_FILE_ATTRIBUTES, None),
            DirPrecheck::OpenHandle
        );
        // Regular file (not a directory).
        assert_eq!(classify_dir_attributes(0, None), DirPrecheck::NotRealDir);
        // Directory reparse point (junction or directory symlink).
        assert_eq!(
            classify_dir_attributes(
                FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT,
                None
            ),
            DirPrecheck::NotRealDir
        );
        // Plain real directory.
        assert_eq!(
            classify_dir_attributes(FILE_ATTRIBUTE_DIRECTORY, None),
            DirPrecheck::OpenHandle
        );
    }

    #[test]
    fn cached_sid_and_admin_lookups_are_stable_across_calls() {
        let user1 = current_process_sid().unwrap();
        let user2 = current_process_sid().unwrap();
        assert!(ptr::eq(user1, user2));
        assert_eq!(user1, user2);

        let admin1 = builtin_administrators_sid().unwrap();
        let admin2 = builtin_administrators_sid().unwrap();
        assert!(ptr::eq(admin1, admin2));
        assert_eq!(admin1, admin2);

        let member1 = current_token_is_admin_member().unwrap();
        let member2 = current_token_is_admin_member().unwrap();
        assert_eq!(member1, member2);
    }
}
