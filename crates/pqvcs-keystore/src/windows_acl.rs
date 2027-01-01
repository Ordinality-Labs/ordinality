//! Isolated Windows DACL creation and verification helpers backed by
//! `windows-sys`.
//!
//! This is the only module in `pqvcs-keystore` allowed to use `unsafe`. Every
//! Win32 handle and `HLOCAL` allocation returned by Windows is wrapped in a
//! private RAII guard so resources are released via `CloseHandle` and
//! `LocalFree` on every return path.
//!
//! `advapi32.dll` is loaded dynamically on first use via `LoadLibraryExW` with
//! `LOAD_LIBRARY_SEARCH_SYSTEM32` so CLI startup latency does not increase when
//! signing or keystore operations are unused.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::{size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr::{self, NonNull};
use std::sync::{Mutex, OnceLock};

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GENERIC_WRITE, HANDLE,
    HLOCAL, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::SE_FILE_OBJECT;
use windows_sys::Win32::Security::{
    AclSizeInformation, TokenOwner, TokenUser, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION,
    ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE,
    SE_DACL_PROTECTED, TOKEN_INFORMATION_CLASS, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileAttributesW, MoveFileExW, CREATE_NEW, FILE_ALL_ACCESS,
    FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, INVALID_FILE_ATTRIBUTES, READ_CONTROL, WRITE_OWNER,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::error::KeyStoreError;

mod advapi32;

use self::advapi32::{advapi32_read, advapi32_write, Advapi32WriteApi};

const SECURITY_DESCRIPTOR_REVISION_1: u32 = 1;
// Standard Win32 ACE_HEADER.AceType values (from `winnt.h`).
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
// ACE_HEADER.AceFlags bit set on every ACE copied in by inheritance from the
// containing directory rather than written on this object itself.
const INHERITED_ACE: u8 = 0x10;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 6;

/// Owned Win32 kernel handle, released via `CloseHandle` on drop.
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn open_current_process_token(access: u32) -> io::Result<Self> {
        let api = advapi32_read()?;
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

/// Maximum number of 32-bit words needed to store any valid Windows SID
/// (`SECURITY_MAX_SID_SIZE` = 68 bytes = 17 `u32` words).
const MAX_SID_WORDS: usize = 17;
const _: () =
    assert!(SECURITY_MAX_SID_SIZE as usize == MAX_SID_WORDS.saturating_mul(size_of::<u32>()));

/// Owned, 4-byte aligned inline copy of a validated Windows security
/// identifier (SID).
#[derive(Clone, Copy, Debug)]
struct Sid {
    words: [u32; MAX_SID_WORDS],
    len: u32,
}

fn validate_sid_len(len: u32) -> io::Result<u32> {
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

    fn copy_from_raw(source: PSID) -> io::Result<Self> {
        let api = advapi32_read()?;
        if source.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows SID pointer is null",
            ));
        }
        // SAFETY: `source` is non-null and points to a SID returned by a
        // succeeding Win32 API for the duration of this call.
        let valid = unsafe { (api.is_valid_sid)(source) };
        if valid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows SID is invalid",
            ));
        }
        // SAFETY: `IsValidSid(source)` succeeded above.
        let len = validate_sid_len(unsafe { (api.get_length_sid)(source) })?;
        let mut words = [0u32; MAX_SID_WORDS];
        // SAFETY: `words` is 4-byte aligned and holds `SECURITY_MAX_SID_SIZE`
        // (`>= len`) writable bytes.
        let ok = unsafe { (api.copy_sid)(len, words.as_mut_ptr().cast(), source) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { words, len })
    }
}

impl PartialEq for Sid {
    fn eq(&self, other: &Self) -> bool {
        if self.len != other.len {
            return false;
        }
        let Ok(api) = advapi32_read() else {
            return false;
        };
        // SAFETY: Both `self` and `other` hold valid, initialized, 4-byte
        // aligned SIDs produced by `CopySid`.
        unsafe { (api.equal_sid)(self.as_psid(), other.as_psid()) != 0 }
    }
}

impl Eq for Sid {}

/// Extracts the SID `GetTokenInformation` wrote at the start of `buf` for
/// `class` using the open process token `token`, whose record layout is
/// described by `read_sid`.
fn token_information_sid(
    token: &OwnedHandle,
    class: TOKEN_INFORMATION_CLASS,
    record_size: usize,
    record_name: &str,
    read_sid: fn(&[u64]) -> PSID,
) -> io::Result<Sid> {
    let api = advapi32_read()?;
    let mut stack_buf = [0u64; 16];
    let stack_bytes = u32::try_from(size_of_val(&stack_buf))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "token buffer length overflow"))?;
    let mut needed: u32 = 0;

    // SAFETY: `token.as_raw()` is an open token handle with `TOKEN_QUERY`,
    // `stack_buf` is 8-byte aligned and holds `stack_bytes` writable bytes.
    let ok = unsafe {
        (api.get_token_information)(
            token.as_raw(),
            class,
            stack_buf.as_mut_ptr().cast(),
            stack_bytes,
            &mut needed,
        )
    };
    if ok != 0 {
        return sid_from_token_buf(&stack_buf, record_size, record_name, read_sid);
    }

    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || needed <= stack_bytes {
        return Err(err);
    }

    loop {
        let needed_usize = usize::try_from(needed).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "token buffer length overflow")
        })?;
        let word_count = needed_usize.div_ceil(size_of::<u64>());
        let mut buf = vec![0u64; word_count];
        let buf_bytes_usize = buf.len().checked_mul(size_of::<u64>()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "token buffer length overflow")
        })?;
        let buf_bytes = u32::try_from(buf_bytes_usize).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "token buffer length overflow")
        })?;

        // SAFETY: `token.as_raw()` is an open token handle with `TOKEN_QUERY`,
        // and `buf` holds `buf_bytes` writable bytes (`buf_bytes >= needed`).
        let ok = unsafe {
            (api.get_token_information)(
                token.as_raw(),
                class,
                buf.as_mut_ptr().cast(),
                buf_bytes,
                &mut needed,
            )
        };
        if ok != 0 {
            return sid_from_token_buf(&buf, record_size, record_name, read_sid);
        }

        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER as i32) && needed > buf_bytes {
            continue;
        }
        return Err(err);
    }
}

/// Validates that `buf` is large enough for the `record_name` record and
/// copies out the SID `read_sid` locates inside it.
fn sid_from_token_buf(
    buf: &[u64],
    record_size: usize,
    record_name: &str,
    read_sid: fn(&[u64]) -> PSID,
) -> io::Result<Sid> {
    let buf_bytes_usize = buf.len().checked_mul(size_of::<u64>()).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "token buffer length overflow")
    })?;
    if buf_bytes_usize < record_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("GetTokenInformation returned a buffer smaller than {record_name}"),
        ));
    }
    Sid::copy_from_raw(read_sid(buf))
}

/// Process owner SIDs queried once from the current process token.
///
/// `user` is `TokenUser`. `token_owner` is `TokenOwner` when it differs from
/// `user` (for example `BUILTIN\Administrators` on an elevated administrator
/// token), and `None` when both SIDs are equal.
#[derive(Debug)]
struct ProcessOwnerSids {
    user: Sid,
    token_owner: Option<Sid>,
}

impl ProcessOwnerSids {
    fn from_pair(user: Sid, token_owner: Sid) -> Self {
        let token_owner = (token_owner != user).then_some(token_owner);
        Self { user, token_owner }
    }
}

static CURRENT_PROCESS_OWNERS: OnceLock<ProcessOwnerSids> = OnceLock::new();
static CURRENT_PROCESS_OWNERS_INIT: Mutex<()> = Mutex::new(());

fn current_process_owners() -> io::Result<&'static ProcessOwnerSids> {
    if let Some(owners) = CURRENT_PROCESS_OWNERS.get() {
        return Ok(owners);
    }
    let _guard = CURRENT_PROCESS_OWNERS_INIT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(owners) = CURRENT_PROCESS_OWNERS.get() {
        return Ok(owners);
    }
    let owners = query_current_process_owners()?;
    Ok(CURRENT_PROCESS_OWNERS.get_or_init(|| owners))
}

/// The SID of the user this process runs as (`TokenUser`).
fn current_process_sid() -> io::Result<&'static Sid> {
    Ok(&current_process_owners()?.user)
}

fn query_current_process_owners() -> io::Result<ProcessOwnerSids> {
    let token = OwnedHandle::open_current_process_token(TOKEN_QUERY)?;
    let user = token_information_sid(
        &token,
        TokenUser,
        size_of::<TOKEN_USER>(),
        "TOKEN_USER",
        |buf| {
            // SAFETY: `GetTokenInformation` succeeded with `TokenUser`, initializing
            // a `TOKEN_USER` at the start of `buf` (8-byte aligned).
            unsafe { (&*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid }
        },
    )?;
    let token_owner = token_information_sid(
        &token,
        TokenOwner,
        size_of::<TOKEN_OWNER>(),
        "TOKEN_OWNER",
        |buf| {
            // SAFETY: `GetTokenInformation` succeeded with `TokenOwner`,
            // initializing a `TOKEN_OWNER` at the start of `buf` (8-byte aligned).
            unsafe { (&*buf.as_ptr().cast::<TOKEN_OWNER>()).Owner }
        },
    )?;
    Ok(ProcessOwnerSids::from_pair(user, token_owner))
}

fn encode_wide_nul(path: &Path) -> io::Result<Vec<u16>> {
    let mut wide = Vec::new();
    for unit in path.as_os_str().encode_wide() {
        if unit == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains interior NUL byte",
            ));
        }
        wide.push(unit);
    }
    wide.push(0);
    Ok(wide)
}

/// 4-byte aligned stack buffer large enough to hold an `ACL` header plus one
/// `ACCESS_ALLOWED_ACE` for any valid Windows SID (`<= 8 + 8 + 68 = 84` bytes).
const SINGLE_ACE_ACL_WORDS: usize = 32;
const _: () = assert!(
    SINGLE_ACE_ACL_WORDS.saturating_mul(size_of::<u32>())
        >= size_of::<ACL>()
            .saturating_add(size_of::<ACCESS_ALLOWED_ACE>())
            .saturating_add(SECURITY_MAX_SID_SIZE as usize)
);

/// Builds a 1-ACE DACL granting `FILE_ALL_ACCESS` solely to `user_sid`.
fn build_single_user_dacl(
    api: &Advapi32WriteApi,
    user_sid: &Sid,
) -> io::Result<[u32; SINGLE_ACE_ACL_WORDS]> {
    let mut acl_words = [0u32; SINGLE_ACE_ACL_WORDS];
    let acl_bytes = u32::try_from(size_of_val(&acl_words))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ACL buffer length overflow"))?;
    let acl_ptr: *mut ACL = acl_words.as_mut_ptr().cast();

    // SAFETY: `acl_words` is 4-byte aligned and holds `acl_bytes` writable
    // bytes, large enough for `ACL` plus one `ACCESS_ALLOWED_ACE` with any
    // valid SID.
    let ok = unsafe { (api.initialize_acl)(acl_ptr, acl_bytes, ACL_REVISION) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `acl_ptr` was initialized by `InitializeAcl` above and
    // `user_sid.as_psid()` points to a valid SID.
    let ok = unsafe {
        (api.add_access_allowed_ace)(acl_ptr, ACL_REVISION, FILE_ALL_ACCESS, user_sid.as_psid())
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(acl_words)
}

/// Creates a new file at `path` (`CREATE_NEW`) with a protected DACL that
/// disables inheritance (`SE_DACL_PROTECTED`), sets the owner to the current
/// user SID, and grants access exclusively to the current user SID before any
/// key bytes are written.
pub(crate) fn create_private_file(path: &Path) -> io::Result<File> {
    let api = advapi32_write()?;
    let user_sid = current_process_sid()?;
    let wide = encode_wide_nul(path)?;
    let dacl_words = build_single_user_dacl(api, user_sid)?;

    let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    let sd_ptr: PSECURITY_DESCRIPTOR = (&raw mut sd).cast();

    // SAFETY: `sd_ptr` points to a valid writable `SECURITY_DESCRIPTOR`.
    if unsafe { (api.initialize_security_descriptor)(sd_ptr, SECURITY_DESCRIPTOR_REVISION_1) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `sd_ptr` is initialized and `user_sid` outlives `CreateFileW`.
    if unsafe { (api.set_security_descriptor_owner)(sd_ptr, user_sid.as_psid(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `sd_ptr` is initialized and `dacl_words` outlives `CreateFileW`.
    if unsafe {
        (api.set_security_descriptor_dacl)(sd_ptr, 1, dacl_words.as_ptr().cast::<ACL>(), 0)
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `sd_ptr` is initialized; setting `SE_DACL_PROTECTED` prevents
    // inheritance from the parent directory at creation time.
    if unsafe {
        (api.set_security_descriptor_control)(sd_ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED)
    } == 0
    {
        return Err(io::Error::last_os_error());
    }

    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd_ptr,
        bInheritHandle: 0,
    };

    // SAFETY: `wide` is NUL-terminated UTF-16, `sa` and its referenced
    // security descriptor and DACL remain alive for the entire `CreateFileW`
    // call.
    // Request `WRITE_OWNER` so we can explicitly set the owner to `TokenUser`:
    // Windows `CreateFileW` ignores the owner field of `lpSecurityDescriptor`
    // and assigns the token's default owner (`TokenOwner`), which on elevated
    // processes (including GitHub Actions Windows runners) is
    // `BUILTIN\Administrators` rather than `TokenUser`.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE | WRITE_OWNER,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `handle` is a valid newly opened file handle exclusively owned
    // by this function and transferred to `File` so it is closed on any error.
    let file = unsafe { File::from_raw_handle(handle.cast()) };

    // SAFETY: `handle` is live for the duration of `file`, has `WRITE_OWNER`,
    // and `user_sid.as_psid()` points to a valid static SID.
    let owner_code = unsafe {
        (api.set_security_info)(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            user_sid.as_psid(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if owner_code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(owner_code as i32));
    }

    Ok(file)
}

fn check_private_with_current_owners<F>(path: &Path, check: F) -> Result<(), KeyStoreError>
where
    F: FnOnce(&[&Sid]) -> Result<(), KeyStoreError>,
{
    let owners = current_process_owners().map_err(|source| KeyStoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    match &owners.token_owner {
        Some(token_owner) => check(&[&owners.user, token_owner]),
        None => check(&[&owners.user]),
    }
}

/// Verifies that the file at `path` is owned by the current process identity
/// and that no ACE written on the file itself grants access to any other
/// principal.
///
/// Both SIDs the process's own identity can appear under are accepted as the
/// owner (`TokenUser` and, when distinct, `TokenOwner`), because Windows stores
/// the latter when it creates an object for a token whose owner defaults to a
/// group.
pub(crate) fn check_private_file(path: &Path) -> Result<(), KeyStoreError> {
    check_private_with_current_owners(path, |owners| check_private_file_for_owners(path, owners))
}

/// Verifies that the already-open file handle `file` (at `path`) is owned by
/// the current process identity and that no ACE written on the file itself
/// grants access to any other principal.
///
/// Callers must ensure `file` was opened with at least `READ_CONTROL` access
/// (which `GENERIC_READ` / `OpenOptions::read(true)` includes).
pub(crate) fn check_private_handle(path: &Path, file: &File) -> Result<(), KeyStoreError> {
    check_private_with_current_owners(path, |owners| {
        check_private_handle_for_owners(path, file, owners)
    })
}

/// [`check_private_file`] with the accepted owner SIDs passed explicitly so
/// tests can verify owner mismatch rejection without changing process
/// credentials.
fn check_private_file_for_owners(path: &Path, owners: &[&Sid]) -> Result<(), KeyStoreError> {
    let file = OpenOptions::new()
        .access_mode(READ_CONTROL)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|source| KeyStoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    check_private_handle_for_owners(path, &file, owners)
}

/// [`check_private_handle`] with the accepted owner SIDs passed explicitly.
fn check_private_handle_for_owners(
    path: &Path,
    file: &File,
    owners: &[&Sid],
) -> Result<(), KeyStoreError> {
    let api = advapi32_read().map_err(|source| KeyStoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `file.as_raw_handle()` is a valid open handle with `READ_CONTROL`.
    // `sd` receives a `LocalAlloc`-allocated security descriptor freed by
    // `LocalBuf`.
    let code = unsafe {
        (api.get_security_info)(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(KeyStoreError::Io {
            path: path.to_path_buf(),
            source: io::Error::from_raw_os_error(code as i32),
        });
    }
    let sd = LocalBuf::new(sd, "GetSecurityInfo").map_err(|source| KeyStoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    // 1. Verify owner SID matches `expected_owner`.
    let mut owner_ptr: PSID = ptr::null_mut();
    let mut owner_defaulted: BOOL = 0;
    // SAFETY: `sd.as_ptr()` is a valid security descriptor owned by `sd`.
    if unsafe {
        (api.get_security_descriptor_owner)(sd.as_ptr(), &mut owner_ptr, &mut owner_defaulted)
    } == 0
    {
        return Err(KeyStoreError::Io {
            path: path.to_path_buf(),
            source: io::Error::last_os_error(),
        });
    }
    if owner_ptr.is_null() {
        return Err(KeyStoreError::WrongOwner {
            path: path.to_path_buf(),
        });
    }
    let owner = Sid::copy_from_raw(owner_ptr).map_err(|source| KeyStoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !owners.iter().any(|expected| owner == **expected) {
        return Err(KeyStoreError::WrongOwner {
            path: path.to_path_buf(),
        });
    }

    // 2. Verify a non-null DACL is present and grants access to no non-owner.
    let mut dacl_present: BOOL = 0;
    let mut dacl_ptr: *mut ACL = ptr::null_mut();
    let mut dacl_defaulted: BOOL = 0;
    // SAFETY: `sd.as_ptr()` is a valid security descriptor owned by `sd`.
    if unsafe {
        (api.get_security_descriptor_dacl)(
            sd.as_ptr(),
            &mut dacl_present,
            &mut dacl_ptr,
            &mut dacl_defaulted,
        )
    } == 0
    {
        return Err(KeyStoreError::Io {
            path: path.to_path_buf(),
            source: io::Error::last_os_error(),
        });
    }
    // A missing or NULL DACL grants unrestricted access to Everyone.
    if dacl_present == 0 || dacl_ptr.is_null() {
        return Err(KeyStoreError::Permissions {
            path: path.to_path_buf(),
        });
    }

    let mut size_info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    let info_size =
        u32::try_from(size_of::<ACL_SIZE_INFORMATION>()).map_err(|_| KeyStoreError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidData, "ACL_SIZE_INFORMATION overflow"),
        })?;
    // SAFETY: `dacl_ptr` is a valid non-null ACL inside `sd`, and `size_info`
    // is a writable `ACL_SIZE_INFORMATION`.
    if unsafe {
        (api.get_acl_information)(
            dacl_ptr,
            (&raw mut size_info).cast(),
            info_size,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(KeyStoreError::Io {
            path: path.to_path_buf(),
            source: io::Error::last_os_error(),
        });
    }

    for idx in 0..size_info.AceCount {
        let mut ace_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: `dacl_ptr` is a valid ACL and `idx < size_info.AceCount`.
        if unsafe { (api.get_ace)(dacl_ptr, idx, &mut ace_ptr) } == 0 {
            return Err(KeyStoreError::Io {
                path: path.to_path_buf(),
                source: io::Error::last_os_error(),
            });
        }
        if ace_ptr.is_null() {
            return Err(KeyStoreError::Permissions {
                path: path.to_path_buf(),
            });
        }
        // SAFETY: `GetAce` succeeded and returned a pointer to an `ACE_HEADER`
        // inside `sd`.
        let header = unsafe { &*ace_ptr.cast::<ACE_HEADER>() };
        match header.AceType {
            ACCESS_ALLOWED_ACE_TYPE => {
                if usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>() {
                    return Err(KeyStoreError::Permissions {
                        path: path.to_path_buf(),
                    });
                }
                // An ACE copied in by inheritance expresses the containing
                // directory's policy, which this file's own ACL does not
                // control: `%LOCALAPPDATA%` and `%TEMP%` carry `SYSTEM` and
                // `Administrators` ACEs that any file created there inherits.
                // Only an ACE written on the file itself can widen this file's
                // access beyond what the user profile already grants.
                if header.AceFlags & INHERITED_ACE != 0 {
                    continue;
                }
                // SAFETY: `header.AceType == ACCESS_ALLOWED_ACE_TYPE` and
                // `header.AceSize >= size_of::<ACCESS_ALLOWED_ACE>()`.
                let ace = unsafe { &*ace_ptr.cast::<ACCESS_ALLOWED_ACE>() };
                if ace.Mask != 0 {
                    let sid_ptr: PSID = (&raw const ace.SidStart).cast_mut().cast();
                    let ace_sid =
                        Sid::copy_from_raw(sid_ptr).map_err(|source| KeyStoreError::Io {
                            path: path.to_path_buf(),
                            source,
                        })?;
                    if !owners.iter().any(|expected| ace_sid == **expected) {
                        return Err(KeyStoreError::Permissions {
                            path: path.to_path_buf(),
                        });
                    }
                }
            }
            ACCESS_DENIED_ACE_TYPE | ACCESS_DENIED_OBJECT_ACE_TYPE => {
                // Deny ACEs restrict access rather than granting it.
            }
            _ => {
                // Fail closed on any other allow/object/callback ACE type.
                return Err(KeyStoreError::Permissions {
                    path: path.to_path_buf(),
                });
            }
        }
    }

    Ok(())
}

/// Queries the Win32 file attributes for `path` without following reparse
/// points (`GetFileAttributesW`).
pub(crate) fn file_attributes(path: &Path) -> io::Result<u32> {
    let wide = encode_wide_nul(path)?;
    // SAFETY: `wide` is a NUL-terminated UTF-16 path string live for the
    // duration of the call.
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(io::Error::last_os_error());
    }
    Ok(attrs)
}

/// Atomically renames `from` to `to` on the same volume without replacing an
/// existing entry (`MoveFileExW` with `dwFlags = 0`, omitting
/// `MOVEFILE_REPLACE_EXISTING`).
///
/// If `to` already exists, Windows fails with `ERROR_ALREADY_EXISTS` or
/// `ERROR_FILE_EXISTS`, both of which map to [`io::ErrorKind::AlreadyExists`].
pub(crate) fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    let from_wide = encode_wide_nul(from)?;
    let to_wide = encode_wide_nul(to)?;
    // SAFETY: `from_wide` and `to_wide` are NUL-terminated UTF-16 strings.
    // Passing `dwFlags = 0` omits `MOVEFILE_REPLACE_EXISTING` and
    // `MOVEFILE_COPY_ALLOWED`, ensuring an atomic same-volume no-replace rename.
    if unsafe { MoveFileExW(from_wide.as_ptr(), to_wide.as_ptr(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
