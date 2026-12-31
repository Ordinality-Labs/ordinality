use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::mem::size_of_val;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::Command;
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

use super::advapi32::{
    advapi32_read, advapi32_read_is_initialized, advapi32_write, advapi32_write_is_initialized,
};
use super::{
    check_private_file_for_owners, check_private_handle, check_private_handle_for_owners,
    create_private_file, current_process_sid, LocalBuf, ProcessOwnerSids, Sid,
};
use crate::error::KeyStoreError;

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
    let api = advapi32_read().unwrap();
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
    let api = advapi32_read().unwrap();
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
    grant_everyone_access(&path);

    let meta = fs::metadata(&path).unwrap();
    let err = crate::file::check_private(&path, &meta).unwrap_err();
    assert!(
        matches!(err, KeyStoreError::Permissions { path: ref p } if *p == path),
        "expected Permissions error, got {err:?}"
    );
}

fn grant_everyone_access(path: &Path) {
    let api = advapi32_write().unwrap();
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
        .open(path)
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
}

#[test]
fn check_private_handle_accepts_protected_file() {
    let dir = TestDir::new("handle-protected");
    let path = dir.0.join("secret.key");

    let mut created = create_private_file(&path).expect("create_private_file");
    created.write_all(b"secret").unwrap();
    drop(created);

    let file = File::open(&path).unwrap();
    check_private_handle(&path, &file).expect("protected file passes check_private_handle");
}

#[test]
fn check_private_handle_accepts_inherited_profile_acl() {
    let dir = TestDir::new("handle-inherited");
    let path = dir.0.join("external.key");
    fs::write(&path, b"pqvcs-secret-key-v1:external\n").unwrap();

    let file = File::open(&path).unwrap();
    check_private_handle(&path, &file).expect("inherited ACL file passes check_private_handle");
}

#[test]
fn check_private_handle_rejects_wrong_owner_sid() {
    let dir = TestDir::new("handle-wrong-owner");
    let path = dir.0.join("secret.key");
    drop(create_private_file(&path).expect("create_private_file"));

    let everyone = parse_sid("S-1-1-0");
    let file = File::open(&path).unwrap();
    let err = check_private_handle_for_owners(&path, &file, &[&everyone]).unwrap_err();
    assert!(
        matches!(err, KeyStoreError::WrongOwner { path: ref p } if *p == path),
        "expected WrongOwner, got {err:?}"
    );
}

#[test]
fn check_private_handle_rejects_file_granting_access_to_everyone() {
    let dir = TestDir::new("handle-broad-dacl");
    let path = dir.0.join("broad.key");
    drop(create_private_file(&path).expect("create_private_file"));
    grant_everyone_access(&path);

    let file = File::open(&path).unwrap();
    let err = check_private_handle(&path, &file).unwrap_err();
    assert!(
        matches!(err, KeyStoreError::Permissions { path: ref p } if *p == path),
        "expected Permissions error, got {err:?}"
    );
}

#[test]
fn process_owner_sids_deduplicates_equal_sids_and_preserves_distinct_sids() {
    let user = *current_process_sid().unwrap();
    let everyone = parse_sid("S-1-1-0");

    let same = ProcessOwnerSids::from_pair(user, user);
    assert_eq!(same.user, user);
    assert!(
        same.token_owner.is_none(),
        "equal TokenUser and TokenOwner must collapse to a single SID"
    );

    let distinct = ProcessOwnerSids::from_pair(user, everyone);
    assert_eq!(distinct.user, user);
    assert_eq!(
        distinct.token_owner,
        Some(everyone),
        "distinct TokenOwner must be retained alongside TokenUser"
    );
}

#[test]
fn read_only_check_leaves_advapi32_write_api_uninitialized() {
    const PROBE_ENV: &str = "PQVCS_WINACL_LAZY_WRITE_PROBE";

    if let Ok(path_str) = std::env::var(PROBE_ENV) {
        assert!(
            !advapi32_write_is_initialized(),
            "Advapi32WriteApi must start uninitialized in a fresh process"
        );
        let path = PathBuf::from(path_str);
        let file = File::open(&path).unwrap();
        check_private_handle(&path, &file).expect("read-only handle check succeeds");
        assert!(
            advapi32_read_is_initialized(),
            "Advapi32ReadApi must be initialized after check_private_handle"
        );
        assert!(
            !advapi32_write_is_initialized(),
            "read-only check_private_handle must not initialize Advapi32WriteApi"
        );
        let _ = advapi32_write().expect("Advapi32WriteApi loads lazily on demand");
        assert!(
            advapi32_write_is_initialized(),
            "Advapi32WriteApi must be initialized after advapi32_write()"
        );
        return;
    }

    let dir = TestDir::new("lazy-write-api");
    let path = dir.0.join("external.key");
    fs::write(&path, b"pqvcs-secret-key-v1:external\n").unwrap();

    let exe = std::env::current_exe().expect("current test executable");
    let output = Command::new(exe)
        .args([
            "--exact",
            "windows_acl::tests::read_only_check_leaves_advapi32_write_api_uninitialized",
            "--nocapture",
        ])
        .env(PROBE_ENV, &path)
        .output()
        .expect("spawn lazy-write-api probe");
    assert!(
        output.status.success(),
        "lazy-write-api probe failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
