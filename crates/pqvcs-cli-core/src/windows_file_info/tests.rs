use super::{
    clear_readonly_no_follow, entry_info_for_path, filetime_ticks_to_unix_ns,
    query_record_metadata, record_metadata_for_path, regular_file_info_for_file,
    regular_file_info_for_path, rename_no_replace, same_entry_no_follow, EntryInfoPathWatcher,
    WINDOWS_EPOCH_OFFSET_100NS,
};
use std::fs::{self, File, FileTimes};
use std::io::{self, Write};
use std::os::windows::fs::FileTimesExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = crate::test_tmp::temp_root().join(format!(
            "ord-win-file-info-{label}-{}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn record_metadata_for_path_regular_file_returns_fingerprint() {
    let dir = TestDir::new("regular");
    let file_path = dir.path().join("sample.txt");
    let payload = b"single-open-regular-file";
    fs::write(&file_path, payload).unwrap();

    let (size, mtime_ns, fp) = record_metadata_for_path(&file_path).unwrap();
    let info = regular_file_info_for_path(&file_path)
        .unwrap()
        .expect("regular file must return WindowsFileInfo");

    assert_eq!(size, payload.len() as u64);
    assert_eq!(mtime_ns, info.mtime_ns);
    assert!(mtime_ns > 0);
    assert_eq!(fp, Some(info.wc_fingerprint()));
}

#[test]
fn query_record_metadata_after_sync_all_matches_post_rename_path_metadata() {
    let dir = TestDir::new("sync-rename");
    let staged_path = dir.path().join(".staged.tmp");
    let final_path = dir.path().join("committed.txt");
    let payload = b"staged-then-synced-then-renamed-payload";

    let mut file = File::create_new(&staged_path).unwrap();
    file.write_all(payload).unwrap();
    file.sync_all().unwrap();
    let captured = query_record_metadata(&file).unwrap();
    drop(file);

    #[allow(clippy::disallowed_methods)]
    fs::rename(&staged_path, &final_path).unwrap();

    let after_rename = record_metadata_for_path(&final_path).unwrap();
    assert_eq!(captured.0, payload.len() as u64);
    assert!(captured.1 > 0);
    assert!(
        captured.2.is_some(),
        "regular staged file must capture a Windows fingerprint"
    );
    assert_eq!(
        captured, after_rename,
        "handle metadata captured right after sync_all must match post-rename path metadata"
    );
}

#[test]
fn record_metadata_for_path_directory_returns_none_fingerprint() {
    let dir = TestDir::new("dir");
    let sub = dir.path().join("subdir");
    fs::create_dir(&sub).unwrap();

    let (_size, mtime_ns, fp) = record_metadata_for_path(&sub).unwrap();
    assert!(mtime_ns > 0);
    assert_eq!(fp, None);
}

#[test]
fn record_metadata_for_path_symlinks_return_none_fingerprint() {
    let dir = TestDir::new("symlink");
    let target_file = dir.path().join("target.txt");
    fs::write(&target_file, b"symlink-target").unwrap();
    let target_dir = dir.path().join("target_dir");
    fs::create_dir(&target_dir).unwrap();

    let file_link = dir.path().join("file_link.txt");
    if std::os::windows::fs::symlink_file(&target_file, &file_link).is_ok() {
        let (_size, mtime_ns, fp) = record_metadata_for_path(&file_link).unwrap();
        assert!(mtime_ns > 0);
        assert_eq!(
            fp, None,
            "file symlink must never receive a regular-file fingerprint"
        );
    }

    let dir_link = dir.path().join("dir_link");
    if std::os::windows::fs::symlink_dir(&target_dir, &dir_link).is_ok() {
        let (_size, mtime_ns, fp) = record_metadata_for_path(&dir_link).unwrap();
        assert!(mtime_ns > 0);
        assert_eq!(
            fp, None,
            "directory symlink must never receive a regular-file fingerprint"
        );
    }
}

#[test]
fn record_metadata_for_path_missing_returns_not_found() {
    let dir = TestDir::new("missing");
    let missing = dir.path().join("does-not-exist.txt");
    let err = record_metadata_for_path(&missing).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
}

#[test]
fn clear_readonly_no_follow_clears_file_and_dir_without_touching_junction_target() {
    use std::process::Command;

    let dir = TestDir::new("clear-ro");
    let file_path = dir.path().join("ro.txt");
    fs::write(&file_path, b"payload").unwrap();
    assert!(!clear_readonly_no_follow(&file_path).unwrap());

    let mut perms = fs::metadata(&file_path).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&file_path, perms).unwrap();
    assert!(clear_readonly_no_follow(&file_path).unwrap());
    assert!(!fs::metadata(&file_path).unwrap().permissions().readonly());
    assert!(!clear_readonly_no_follow(&file_path).unwrap());

    let sub_dir = dir.path().join("ro-dir");
    fs::create_dir(&sub_dir).unwrap();
    let mut dir_perms = fs::metadata(&sub_dir).unwrap().permissions();
    dir_perms.set_readonly(true);
    fs::set_permissions(&sub_dir, dir_perms).unwrap();
    assert!(clear_readonly_no_follow(&sub_dir).unwrap());
    assert!(!fs::metadata(&sub_dir).unwrap().permissions().readonly());

    let external_dir = dir.path().join("external-ro");
    fs::create_dir(&external_dir).unwrap();
    let mut ext_perms = fs::metadata(&external_dir).unwrap().permissions();
    ext_perms.set_readonly(true);
    fs::set_permissions(&external_dir, ext_perms).unwrap();

    let junction = dir.path().join("junction");
    let output = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&external_dir)
        .output()
        .unwrap();
    if output.status.success() {
        assert!(!clear_readonly_no_follow(&junction).unwrap());
        assert!(
            fs::metadata(&external_dir)
                .unwrap()
                .permissions()
                .readonly(),
            "clear_readonly_no_follow must never clear attributes on a junction target"
        );
    }

    let _ = clear_readonly_no_follow(&external_dir);
}

#[test]
fn same_entry_no_follow_matches_case_folded_file_and_dir_aliases() {
    let dir = TestDir::new("same-entry-alias");
    let file_upper = dir.path().join("SampleFile.txt");
    let file_lower = dir.path().join("samplefile.txt");
    fs::write(&file_upper, b"case-folded-file").unwrap();
    assert!(same_entry_no_follow(&file_upper, &file_lower).unwrap());

    let sub_upper = dir.path().join("SubDir");
    let sub_lower = dir.path().join("subdir");
    fs::create_dir(&sub_upper).unwrap();
    assert!(same_entry_no_follow(&sub_upper, &sub_lower).unwrap());
}

#[test]
fn same_entry_no_follow_distinguishes_siblings_with_identical_size_and_timestamps() {
    let dir = TestDir::new("same-entry-siblings");
    let a = dir.path().join("sibling-a.txt");
    let b = dir.path().join("sibling-b.txt");
    let payload = b"identical-sibling-payload";
    let fixed_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let times = FileTimes::new()
        .set_modified(fixed_time)
        .set_created(fixed_time);

    for path in [&a, &b] {
        let mut f = File::create(path).unwrap();
        f.write_all(payload).unwrap();
        f.set_times(times).unwrap();
    }

    let meta_a = fs::symlink_metadata(&a).unwrap();
    let meta_b = fs::symlink_metadata(&b).unwrap();
    assert_eq!(meta_a.file_type(), meta_b.file_type());
    assert_eq!(meta_a.len(), meta_b.len());
    assert_eq!(meta_a.modified().ok(), meta_b.modified().ok());
    assert_eq!(meta_a.created().ok(), meta_b.created().ok());
    assert!(
        !same_entry_no_follow(&a, &b).unwrap(),
        "distinct sibling files with identical size and timestamps must not match"
    );

    let dir_a = dir.path().join("dir-a");
    let dir_b = dir.path().join("dir-b");
    fs::create_dir(&dir_a).unwrap();
    fs::create_dir(&dir_b).unwrap();
    assert!(
        !same_entry_no_follow(&dir_a, &dir_b).unwrap(),
        "distinct sibling directories must not match"
    );
}

#[test]
fn same_entry_no_follow_handles_symlinks_without_following_targets() {
    let dir = TestDir::new("same-entry-symlinks");
    let target_file = dir.path().join("target.txt");
    fs::write(&target_file, b"symlink-target").unwrap();

    let link_a = dir.path().join("LinkA.txt");
    let link_a_lower = dir.path().join("linka.txt");
    let link_b = dir.path().join("LinkB.txt");
    if std::os::windows::fs::symlink_file(&target_file, &link_a).is_ok()
        && std::os::windows::fs::symlink_file(&target_file, &link_b).is_ok()
    {
        assert!(
            same_entry_no_follow(&link_a, &link_a_lower).unwrap(),
            "case-folded alias of the same file symlink must match"
        );
        assert!(
            !same_entry_no_follow(&link_a, &link_b).unwrap(),
            "distinct file symlinks pointing to the same target must not match"
        );
        assert!(
            !same_entry_no_follow(&link_a, &target_file).unwrap(),
            "file symlink must not match its target"
        );
    }

    let target_dir = dir.path().join("target-dir");
    fs::create_dir(&target_dir).unwrap();
    let dir_link_a = dir.path().join("DirLinkA");
    let dir_link_a_lower = dir.path().join("dirlinka");
    let dir_link_b = dir.path().join("DirLinkB");
    if std::os::windows::fs::symlink_dir(&target_dir, &dir_link_a).is_ok()
        && std::os::windows::fs::symlink_dir(&target_dir, &dir_link_b).is_ok()
    {
        assert!(
            same_entry_no_follow(&dir_link_a, &dir_link_a_lower).unwrap(),
            "case-folded alias of the same directory symlink must match"
        );
        assert!(
            !same_entry_no_follow(&dir_link_a, &dir_link_b).unwrap(),
            "distinct directory symlinks pointing to the same target must not match"
        );
        assert!(
            !same_entry_no_follow(&dir_link_a, &target_dir).unwrap(),
            "directory symlink must not match its target"
        );
    }
}

#[test]
fn same_entry_no_follow_handles_junctions_without_following_targets() {
    use std::process::Command;

    let dir = TestDir::new("same-entry-junctions");
    let target_dir = dir.path().join("target-dir");
    fs::create_dir(&target_dir).unwrap();

    let junction_a = dir.path().join("JunctionA");
    let junction_b = dir.path().join("JunctionB");
    let out_a = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction_a)
        .arg(&target_dir)
        .output()
        .unwrap();
    let out_b = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction_b)
        .arg(&target_dir)
        .output()
        .unwrap();
    if out_a.status.success() {
        assert!(same_entry_no_follow(&junction_a, &junction_a).unwrap());
        assert!(
            !same_entry_no_follow(&junction_a, &target_dir).unwrap(),
            "directory junction must not match its target"
        );
        let junction_a_lower = dir.path().join("junctiona");
        if fs::symlink_metadata(&junction_a_lower).is_ok() {
            assert!(
                same_entry_no_follow(&junction_a, &junction_a_lower).unwrap(),
                "case-folded alias of the same directory junction must match"
            );
        }
        if out_b.status.success() {
            assert!(
                !same_entry_no_follow(&junction_a, &junction_b).unwrap(),
                "distinct directory junctions pointing to the same target must not match"
            );
        }
    }
}

#[test]
fn same_entry_no_follow_missing_paths_return_false() {
    let dir = TestDir::new("same-entry-missing");
    let existing = dir.path().join("existing.txt");
    let missing_a = dir.path().join("missing-a.txt");
    let missing_b = dir.path().join("missing-b.txt");
    fs::write(&existing, b"present").unwrap();

    assert!(!same_entry_no_follow(&existing, &missing_a).unwrap());
    assert!(!same_entry_no_follow(&missing_a, &existing).unwrap());
    assert!(!same_entry_no_follow(&missing_a, &missing_b).unwrap());
}

#[test]
fn filetime_ticks_to_unix_ns_handles_pre_epoch_and_overflow() {
    assert_eq!(filetime_ticks_to_unix_ns(0), 0);
    assert_eq!(filetime_ticks_to_unix_ns(WINDOWS_EPOCH_OFFSET_100NS - 1), 0);
    assert_eq!(filetime_ticks_to_unix_ns(WINDOWS_EPOCH_OFFSET_100NS), 0);
    assert_eq!(
        filetime_ticks_to_unix_ns(WINDOWS_EPOCH_OFFSET_100NS + 123),
        12_300
    );
    assert_eq!(filetime_ticks_to_unix_ns(u64::MAX), 0);
}

#[test]
fn regular_file_info_for_file_matches_path_and_survives_unlink() {
    let dir = TestDir::new("for-file");
    let file_path = dir.path().join("open-handle.txt");
    let payload = b"open-handle-payload";
    fs::write(&file_path, payload).unwrap();

    let via_path = regular_file_info_for_path(&file_path)
        .unwrap()
        .expect("regular file must return WindowsFileInfo");
    let file = File::open(&file_path).unwrap();
    let via_file = regular_file_info_for_file(&file)
        .unwrap()
        .expect("open handle must return WindowsFileInfo");
    assert_eq!(via_file, via_path);

    // Unlink the path while keeping `file` open; querying the open handle must
    // still succeed with the original file's identity and metadata.
    fs::remove_file(&file_path).unwrap();
    let after_unlink = regular_file_info_for_file(&file)
        .unwrap()
        .expect("open handle must still return WindowsFileInfo after unlink");
    assert_eq!(after_unlink, via_path);
}

#[test]
fn rename_no_replace_moves_absent_and_rejects_existing_entries() {
    let dir = TestDir::new("rename-no-replace");

    let src = dir.path().join("staged.tmp");
    let dst = dir.path().join("target.txt");
    fs::write(&src, b"new-payload").unwrap();
    rename_no_replace(&src, &dst).unwrap();
    assert!(!src.exists());
    assert_eq!(fs::read(&dst).unwrap(), b"new-payload");

    // Existing regular file must not be overwritten.
    let src2 = dir.path().join("staged2.tmp");
    fs::write(&src2, b"replacement").unwrap();
    let err = rename_no_replace(&src2, &dst).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&dst).unwrap(), b"new-payload");
    assert_eq!(fs::read(&src2).unwrap(), b"replacement");

    // Case-folded alias of an existing file must not be overwritten.
    let alias_dst = dir.path().join("TARGET.TXT");
    let err = rename_no_replace(&src2, &alias_dst).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&dst).unwrap(), b"new-payload");
    assert_eq!(fs::read(&src2).unwrap(), b"replacement");

    // Existing directory must not be overwritten.
    let sub = dir.path().join("existing-dir");
    fs::create_dir(&sub).unwrap();
    let err = rename_no_replace(&src2, &sub).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert!(sub.is_dir());
    assert_eq!(fs::read(&src2).unwrap(), b"replacement");
}

#[test]
fn rename_no_replace_rejects_interior_nul() {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    let dir = TestDir::new("rename-no-replace-nul");
    let valid = dir.path().join("valid.txt");
    fs::write(&valid, b"payload").unwrap();

    let bad_name = OsString::from_wide(&[b'a' as u16, 0, b'b' as u16]);
    let with_nul = dir.path().join(bad_name);

    let err_to = rename_no_replace(&valid, &with_nul).unwrap_err();
    assert_eq!(err_to.kind(), io::ErrorKind::InvalidInput);

    let err_from = rename_no_replace(&with_nul, &valid).unwrap_err();
    assert_eq!(err_from.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn rename_no_replace_supports_symlinks_when_permitted() {
    let dir = TestDir::new("rename-no-replace-symlinks");
    let target_file = dir.path().join("target.txt");
    fs::write(&target_file, b"symlink-target").unwrap();
    let existing = dir.path().join("occupied.txt");
    fs::write(&existing, b"keep-me").unwrap();

    let staged_file_link = dir.path().join("staged_file_link");
    if std::os::windows::fs::symlink_file(&target_file, &staged_file_link).is_ok() {
        let err = rename_no_replace(&staged_file_link, &existing).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&existing).unwrap(), b"keep-me");

        let final_file_link = dir.path().join("final_file_link");
        rename_no_replace(&staged_file_link, &final_file_link).unwrap();
        assert!(fs::symlink_metadata(&final_file_link)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    let target_dir = dir.path().join("target_dir");
    fs::create_dir(&target_dir).unwrap();
    let staged_dir_link = dir.path().join("staged_dir_link");
    if std::os::windows::fs::symlink_dir(&target_dir, &staged_dir_link).is_ok() {
        let err = rename_no_replace(&staged_dir_link, &existing).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&existing).unwrap(), b"keep-me");

        let final_dir_link = dir.path().join("final_dir_link");
        rename_no_replace(&staged_dir_link, &final_dir_link).unwrap();
        assert!(fs::symlink_metadata(&final_dir_link)
            .unwrap()
            .file_type()
            .is_symlink());
    }
}

#[test]
fn entry_info_path_watcher_counts_calls_under_root() {
    let watched = TestDir::new("entry-watcher");
    let other = TestDir::new("entry-watcher-other");
    let file_in = watched.path().join("inside.txt");
    let file_out = other.path().join("outside.txt");
    fs::write(&file_in, b"in").unwrap();
    fs::write(&file_out, b"out").unwrap();

    let watcher = EntryInfoPathWatcher::under(watched.path());
    assert_eq!(watcher.count(), 0);

    let _ = entry_info_for_path(&file_out).unwrap();
    assert_eq!(watcher.count(), 0);

    let _ = entry_info_for_path(&file_in).unwrap();
    assert_eq!(watcher.count(), 1);

    let _ = entry_info_for_path(watched.path()).unwrap();
    assert_eq!(watcher.count(), 2);

    watcher.reset();
    assert_eq!(watcher.count(), 0);
}
