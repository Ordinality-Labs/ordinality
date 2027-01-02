use std::fs::{self, File};
use std::io;
use std::mem::{align_of, size_of};
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_PATH_NOT_FOUND,
};
use windows_sys::Win32::Security::SECURITY_MAX_SID_SIZE;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES,
};

use crate::ops::test_support::TestDir;
use crate::repo::create_and_set_owner_with_io;
use crate::windows_owner::{
    builtin_administrators_sid, classify_dir_attributes, current_process_sid,
    current_token_is_admin_member, file_owner_sid, get_kernel_object_security_calls, parse_sid,
    query_security_descriptor_with, reset_get_kernel_object_security_calls, validate_sid_len,
    DirPrecheck, Sid,
};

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

#[test]
fn sid_is_inline_copy_4_byte_aligned_and_bounds_checked() {
    fn assert_copy<T: Copy>() {}
    assert_copy::<Sid>();
    assert!(align_of::<Sid>() >= align_of::<u32>());
    assert!(size_of::<Sid>() >= SECURITY_MAX_SID_SIZE as usize);
    assert_eq!(
        validate_sid_len(0).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        validate_sid_len(SECURITY_MAX_SID_SIZE).unwrap(),
        SECURITY_MAX_SID_SIZE
    );
    assert_eq!(
        validate_sid_len(SECURITY_MAX_SID_SIZE + 1)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    let everyone = parse_sid("S-1-1-0").unwrap();
    let copy = everyone;
    assert_eq!(everyone, copy);
    assert!(everyone.byte_len() > 0 && everyone.byte_len() <= SECURITY_MAX_SID_SIZE as usize);
}

#[test]
fn sid_in_memory_equality_matches_equal_and_distinguishes_different_sids() {
    let everyone_a = parse_sid("S-1-1-0").unwrap();
    let everyone_b = parse_sid("S-1-1-0").unwrap();
    let auth_users = parse_sid("S-1-5-11").unwrap();
    let admins = parse_sid("S-1-5-32-544").unwrap();
    let user = current_process_sid().unwrap();

    assert_eq!(everyone_a, everyone_b);
    assert_eq!(everyone_a.byte_len(), auth_users.byte_len());
    assert_ne!(everyone_a, auth_users);
    assert_ne!(everyone_a.byte_len(), admins.byte_len());
    assert_ne!(everyone_a, admins);
    assert_eq!(admins, *builtin_administrators_sid().unwrap());
    assert_ne!(*user, admins);
}

#[test]
fn file_owner_sid_uses_single_stack_buffered_kernel_security_query() {
    let dir = TestDir::new();
    let path = dir.0.join("stack-owner-query");
    let file = File::create_new(&path).unwrap();
    let user = current_process_sid().unwrap();

    reset_get_kernel_object_security_calls();
    let owner = file_owner_sid(&file).unwrap();
    assert_eq!(
        get_kernel_object_security_calls(),
        1,
        "owner-only GetKernelObjectSecurity should succeed in one stack-buffered call"
    );
    assert!(
        owner == Some(*user) || owner == Some(*builtin_administrators_sid().unwrap()),
        "unexpected file owner SID: {owner:?}"
    );
}

#[test]
fn query_security_descriptor_retries_with_heap_buffer_on_insufficient_buffer() {
    let mut attempts = Vec::new();
    query_security_descriptor_with(
        |buf, len, needed| {
            attempts.push((buf as usize % align_of::<u64>(), len));
            if len < 256 {
                *needed = 260;
                return Err(io::Error::from_raw_os_error(
                    ERROR_INSUFFICIENT_BUFFER as i32,
                ));
            }
            Ok(())
        },
        |_sd| Ok(()),
    )
    .unwrap();

    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0], (0, 128));
    assert_eq!(attempts[1].0, 0);
    assert!(attempts[1].1 >= 260);
}

#[test]
fn create_and_set_owner_removes_temp_file_when_owner_normalization_fails() {
    let dir = TestDir::new();
    let temp = dir.0.join("temp-cleanup-write-err");
    let user = *current_process_sid().unwrap();
    let other = parse_sid("S-1-1-0").unwrap();

    // Creation succeeds, then set_owner fails: handle is closed and temp file is removed.
    let err = create_and_set_owner_with_io(
        &temp,
        &user,
        |p| File::create_new(p),
        |p| File::create_new(p),
        |_| Ok(Some(other)),
        |_, _| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "set failed",
            ))
        },
        |p| {
            let _ = fs::remove_file(p);
        },
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(
        !temp.exists(),
        "temp file must be removed when owner normalization fails after creation"
    );

    // Fallback creation succeeds, then owner does not match: handle is closed and temp file is removed.
    let temp_ro = dir.0.join("temp-cleanup-ro-mismatch");
    let err = create_and_set_owner_with_io(
        &temp_ro,
        &user,
        |_| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "no write_owner",
            ))
        },
        |p| File::create_new(p),
        |_| Ok(Some(other)),
        |_, _| unreachable!(),
        |p| {
            let _ = fs::remove_file(p);
        },
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(
        !temp_ro.exists(),
        "temp file must be removed when READ_CONTROL fallback owner check fails"
    );

    // Colliding existing file must NOT be removed when create_new returns AlreadyExists.
    let existing = dir.0.join("existing-file");
    fs::write(&existing, b"keep").unwrap();
    let err = create_and_set_owner_with_io(
        &existing,
        &user,
        |p| File::create_new(p),
        |p| File::create_new(p),
        |_| unreachable!(),
        |_, _| unreachable!(),
        |p| {
            let _ = fs::remove_file(p);
        },
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&existing).unwrap(), b"keep");
}
