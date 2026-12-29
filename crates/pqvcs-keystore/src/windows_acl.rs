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

use std::ffi::{c_void, CStr};
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::{size_of, size_of_val, transmute};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr::{self, NonNull};
use std::sync::{Mutex, OnceLock};

#[cfg(test)]
use windows_sys::core::PCWSTR;
use windows_sys::core::{BOOL, PCSTR};
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, FARPROC, GENERIC_WRITE,
    HANDLE, HLOCAL, HMODULE, INVALID_HANDLE_VALUE, WIN32_ERROR,
};
use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SE_OBJECT_TYPE};
use windows_sys::Win32::Security::{
    AclSizeInformation, TokenOwner, TokenUser, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
    ACL_INFORMATION_CLASS, ACL_REVISION, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
    OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SECURITY_DESCRIPTOR_CONTROL, SECURITY_MAX_SID_SIZE,
    SE_DACL_PROTECTED, TOKEN_ACCESS_MASK, TOKEN_INFORMATION_CLASS, TOKEN_OWNER, TOKEN_QUERY,
    TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, CREATE_NEW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, WRITE_OWNER,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::error::KeyStoreError;

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const SECURITY_DESCRIPTOR_REVISION_1: u32 = 1;
// Standard Win32 ACE_HEADER.AceType values (from `winnt.h`).
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
// ACE_HEADER.AceFlags bit set on every ACE copied in by inheritance from the
// containing directory rather than written on this object itself.
const INHERITED_ACE: u8 = 0x10;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 6;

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
struct Advapi32Api {
    open_process_token: OpenProcessTokenFn,
    is_valid_sid: IsValidSidFn,
    get_length_sid: GetLengthSidFn,
    copy_sid: CopySidFn,
    equal_sid: EqualSidFn,
    get_token_information: GetTokenInformationFn,
    initialize_security_descriptor: InitializeSecurityDescriptorFn,
    set_security_descriptor_owner: SetSecurityDescriptorOwnerFn,
    set_security_descriptor_dacl: SetSecurityDescriptorDaclFn,
    set_security_descriptor_control: SetSecurityDescriptorControlFn,
    initialize_acl: InitializeAclFn,
    add_access_allowed_ace: AddAccessAllowedAceFn,
    get_security_info: GetSecurityInfoFn,
    get_security_descriptor_owner: GetSecurityDescriptorOwnerFn,
    get_security_descriptor_dacl: GetSecurityDescriptorDaclFn,
    get_acl_information: GetAclInformationFn,
    get_ace: GetAceFn,
    #[cfg(test)]
    get_security_descriptor_control: GetSecurityDescriptorControlFn,
    set_security_info: SetSecurityInfoFn,
    #[cfg(test)]
    convert_string_sid_to_sid_w: ConvertStringSidToSidWFn,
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

/// Owned Win32 kernel handle, released via `CloseHandle` on drop.
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn open_current_process_token(access: u32) -> io::Result<Self> {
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
        let api = advapi32()?;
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
        let Ok(api) = advapi32() else {
            return false;
        };
        // SAFETY: Both `self` and `other` hold valid, initialized, 4-byte
        // aligned SIDs produced by `CopySid`.
        unsafe { (api.equal_sid)(self.as_psid(), other.as_psid()) != 0 }
    }
}

impl Eq for Sid {}

/// Extracts the SID `GetTokenInformation` wrote at the start of `buf` for
/// `class`, whose record layout is described by `read_sid`.
fn token_information_sid(
    class: TOKEN_INFORMATION_CLASS,
    record_size: usize,
    record_name: &str,
    read_sid: fn(&[u64]) -> PSID,
) -> io::Result<Sid> {
    let api = advapi32()?;
    let token = OwnedHandle::open_current_process_token(TOKEN_QUERY)?;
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

static CURRENT_PROCESS_SID: OnceLock<Sid> = OnceLock::new();
static CURRENT_PROCESS_SID_INIT: Mutex<()> = Mutex::new(());
static CURRENT_TOKEN_OWNER_SID: OnceLock<Sid> = OnceLock::new();
static CURRENT_TOKEN_OWNER_SID_INIT: Mutex<()> = Mutex::new(());

/// The SID of the user this process runs as (`TokenUser`).
fn current_process_sid() -> io::Result<&'static Sid> {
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

/// The SID Windows assigns as the owner of an object this process creates
/// (`TokenOwner`).
///
/// For an ordinary user token this equals [`current_process_sid`]. For a token
/// whose owner defaults to a group, such as an elevated administrator token
/// (whose default owner is `BUILTIN\Administrators`), Windows ignores the owner
/// in a creation-time security descriptor and stores the token default owner
/// instead, so both SIDs name the process's own identity and both must be
/// accepted when verifying ownership of an existing file.
fn current_token_owner_sid() -> io::Result<&'static Sid> {
    if let Some(sid) = CURRENT_TOKEN_OWNER_SID.get() {
        return Ok(sid);
    }
    let _guard = CURRENT_TOKEN_OWNER_SID_INIT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(sid) = CURRENT_TOKEN_OWNER_SID.get() {
        return Ok(sid);
    }
    let sid = query_current_token_owner_sid()?;
    Ok(CURRENT_TOKEN_OWNER_SID.get_or_init(|| sid))
}

fn query_current_process_sid() -> io::Result<Sid> {
    token_information_sid(TokenUser, size_of::<TOKEN_USER>(), "TOKEN_USER", |buf| {
        // SAFETY: `GetTokenInformation` succeeded with `TokenUser`, initializing
        // a `TOKEN_USER` at the start of `buf` (8-byte aligned).
        unsafe { (&*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    })
}

fn query_current_token_owner_sid() -> io::Result<Sid> {
    token_information_sid(TokenOwner, size_of::<TOKEN_OWNER>(), "TOKEN_OWNER", |buf| {
        // SAFETY: `GetTokenInformation` succeeded with `TokenOwner`,
        // initializing a `TOKEN_OWNER` at the start of `buf` (8-byte aligned).
        unsafe { (&*buf.as_ptr().cast::<TOKEN_OWNER>()).Owner }
    })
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
    api: &Advapi32Api,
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
    let api = advapi32()?;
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

/// Verifies that the file at `path` is owned by the current process identity
/// and that no ACE written on the file itself grants access to any other
/// principal.
///
/// Both SIDs the process's own identity can appear under are accepted as the
/// owner ([`current_process_sid`] and the token default owner,
/// [`current_token_owner_sid`]), because Windows stores the latter when it
/// creates an object for a token whose owner defaults to a group.
pub(crate) fn check_private_file(path: &Path) -> Result<(), KeyStoreError> {
    let user_sid = current_process_sid().map_err(|source| KeyStoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let token_owner_sid = current_token_owner_sid().map_err(|source| KeyStoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    check_private_file_for_owners(path, &[user_sid, token_owner_sid])
}

/// [`check_private_file`] with the accepted owner SIDs passed explicitly so
/// tests can verify owner mismatch rejection without changing process
/// credentials.
fn check_private_file_for_owners(path: &Path, owners: &[&Sid]) -> Result<(), KeyStoreError> {
    let api = advapi32().map_err(|source| KeyStoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let file = OpenOptions::new()
        .access_mode(READ_CONTROL)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|source| KeyStoreError::Io {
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
                        // An ACE copied in by inheritance expresses the
                        // containing directory's policy, which this file's
                        // own ACL does not control: `%LOCALAPPDATA%` and
                        // `%TEMP%` carry `SYSTEM` and `Administrators` ACEs
                        // that any file created there inherits. Only an ACE
                        // written on the file itself can widen this file's
                        // access beyond what the user profile already grants.
                        if header.AceFlags & INHERITED_ACE != 0 {
                            continue;
                        }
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

#[cfg(test)]
mod tests;
