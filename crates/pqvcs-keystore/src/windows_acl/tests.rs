use std::fs;
use std::io::Write;
use std::mem::size_of_val;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Security::Authorization::SE_FILE_OBJECT;
use windows_sys::Win32::Security::{
    ACL, ACL_REVISION, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_DESCRIPTOR_CONTROL, SE_DACL_PROTECTED,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, WRITE_DAC,
};

use super::{
    advapi32, check_private_file_for_owners, create_private_file, current_process_sid, LocalBuf,
    Sid,
};
use crate::error::KeyStoreError;
use std::fs::OpenOptions;

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-keystore-winacl-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn parse_sid(text: &str) -> Sid {
    let api = advapi32().unwrap();
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let mut raw_sid: PSID = ptr::null_mut();
    let ok = unsafe { (api.convert_string_sid_to_sid_w)(wide.as_ptr(), &mut raw_sid) };
    assert_ne!(ok, 0, "ConvertStringSidToSidW failed for {text}");
    let raw_sid = LocalBuf::new(raw_sid, "ConvertStringSidToSidW").unwrap();
    Sid::copy_from_raw(raw_sid.as_ptr()).unwrap()
}

#[test]
fn create_private_applies_protected_owner_only_dacl_and_passes_check() {
    let dir = TestDir::new("protected");
    let path = dir.0.join("secret.key");

    let mut file = create_private_file(&path).expect("create_private_file");
    file.write_all(b"secret").unwrap();
    drop(file);

    let meta = fs::metadata(&path).unwrap();
    crate::file::check_private(&path, &meta).expect("created file passes check_private");

    // Verify SE_DACL_PROTECTED is set on the file's security descriptor.
    let api = advapi32().unwrap();
    let handle = OpenOptions::new()
        .access_mode(READ_CONTROL)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(&path)
        .unwrap();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let code = unsafe {
        (api.get_security_info)(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    assert_eq!(code, ERROR_SUCCESS);
    let sd = LocalBuf::new(sd, "GetSecurityInfo").unwrap();
    let mut control: SECURITY_DESCRIPTOR_CONTROL = 0;
    let mut revision: u32 = 0;
    let ok =
        unsafe { (api.get_security_descriptor_control)(sd.as_ptr(), &mut control, &mut revision) };
    assert_ne!(ok, 0);
    assert_ne!(
        control & SE_DACL_PROTECTED,
        0,
        "created key file must disable DACL inheritance"
    );
}

/// A key file written by another tool (`std::fs::write`, `ssh-keygen`) carries
/// the ACL of the directory holding it: its owner is the token default owner
/// (`BUILTIN\\Administrators` for an elevated token) and its DACL holds the
/// inherited `SYSTEM`/`Administrators`/user ACEs. Such a file is as protected
/// as the user profile allows, so it must pass.
#[test]
fn check_private_accepts_file_with_inherited_profile_acl() {
    let dir = TestDir::new("inherited");
    let path = dir.0.join("external.key");
    fs::write(&path, b"pqvcs-secret-key-v1:external\n").unwrap();

    let meta = fs::metadata(&path).unwrap();
    crate::file::check_private(&path, &meta)
        .expect("a file inheriting the user-profile ACL passes check_private");
}

#[test]
fn check_private_rejects_wrong_owner_sid() {
    let dir = TestDir::new("wrong-owner");
    let path = dir.0.join("secret.key");
    drop(create_private_file(&path).expect("create_private_file"));

    let everyone = parse_sid("S-1-1-0");
    let err = check_private_file_for_owners(&path, &[&everyone]).unwrap_err();
    assert!(
        matches!(err, KeyStoreError::WrongOwner { path: ref p } if *p == path),
        "expected WrongOwner, got {err:?}"
    );
}

#[test]
fn check_private_rejects_file_granting_access_to_everyone() {
    let dir = TestDir::new("broad-dacl");
    let path = dir.0.join("broad.key");
    drop(create_private_file(&path).expect("create_private_file"));

    // Grant Everyone (S-1-1-0) access in a DACL alongside the current user.
    let api = advapi32().unwrap();
    let user_sid = current_process_sid().unwrap();
    let everyone = parse_sid("S-1-1-0");
    let mut acl_words = [0u32; 64];
    let acl_bytes = u32::try_from(size_of_val(&acl_words)).unwrap();
    let acl_ptr: *mut ACL = acl_words.as_mut_ptr().cast();
    assert_ne!(
        unsafe { (api.initialize_acl)(acl_ptr, acl_bytes, ACL_REVISION) },
        0
    );
    assert_ne!(
        unsafe {
            (api.add_access_allowed_ace)(acl_ptr, ACL_REVISION, FILE_ALL_ACCESS, user_sid.as_psid())
        },
        0
    );
    assert_ne!(
        unsafe {
            (api.add_access_allowed_ace)(acl_ptr, ACL_REVISION, FILE_ALL_ACCESS, everyone.as_psid())
        },
        0
    );

    let handle = OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(&path)
        .unwrap();
    let code = unsafe {
        (api.set_security_info)(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            acl_ptr,
            ptr::null(),
        )
    };
    assert_eq!(code, ERROR_SUCCESS);
    drop(handle);

    let meta = fs::metadata(&path).unwrap();
    let err = crate::file::check_private(&path, &meta).unwrap_err();
    assert!(
        matches!(err, KeyStoreError::Permissions { path: ref p } if *p == path),
        "expected Permissions error, got {err:?}"
    );
}
