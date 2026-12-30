use super::{
    clear_readonly_no_follow, query_record_metadata, record_metadata_for_path,
    regular_file_info_for_path, same_entry_for_paths,
};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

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
fn same_entry_for_paths_distinguishes_siblings_and_matches_case_aliases() {
    let dir = TestDir::new("same-entry");
    let file_a = dir.path().join("Alpha.txt");
    let file_b = dir.path().join("Beta.txt");
    fs::write(&file_a, b"same-bytes").unwrap();
    fs::write(&file_b, b"same-bytes").unwrap();
    let missing = dir.path().join("missing.txt");

    assert_eq!(same_entry_for_paths(&file_a, &file_a).unwrap(), Some(true));
    assert_eq!(same_entry_for_paths(&file_a, &file_b).unwrap(), Some(false));
    assert_eq!(
        same_entry_for_paths(&file_a, &missing).unwrap(),
        Some(false)
    );
    assert_eq!(
        same_entry_for_paths(&missing, &file_a).unwrap(),
        Some(false)
    );

    let file_a_lower = dir.path().join("alpha.txt");
    if fs::symlink_metadata(&file_a_lower).is_ok() {
        assert_eq!(
            same_entry_for_paths(&file_a, &file_a_lower).unwrap(),
            Some(true)
        );
    }

    let dir_a = dir.path().join("DirOne");
    let dir_b = dir.path().join("DirTwo");
    fs::create_dir(&dir_a).unwrap();
    fs::create_dir(&dir_b).unwrap();

    assert_eq!(same_entry_for_paths(&dir_a, &dir_a).unwrap(), Some(true));
    assert_eq!(same_entry_for_paths(&dir_a, &dir_b).unwrap(), Some(false));
    assert_eq!(same_entry_for_paths(&file_a, &dir_a).unwrap(), Some(false));

    let dir_a_lower = dir.path().join("dirone");
    if fs::symlink_metadata(&dir_a_lower).is_ok() {
        assert_eq!(
            same_entry_for_paths(&dir_a, &dir_a_lower).unwrap(),
            Some(true)
        );
    }
}

#[test]
fn same_entry_for_paths_reports_reparse_point_identity_without_following() {
    use std::process::Command;

    let dir = TestDir::new("same-entry-reparse");
    let target_file = dir.path().join("target.txt");
    fs::write(&target_file, b"reparse-target").unwrap();
    let target_dir = dir.path().join("target_dir");
    fs::create_dir(&target_dir).unwrap();

    let file_link = dir.path().join("FileLink.txt");
    if std::os::windows::fs::symlink_file(&target_file, &file_link).is_ok() {
        assert_eq!(
            same_entry_for_paths(&file_link, &file_link).unwrap(),
            Some(true)
        );
        assert_eq!(
            same_entry_for_paths(&file_link, &target_file).unwrap(),
            Some(false)
        );
        let file_link_lower = dir.path().join("filelink.txt");
        if fs::symlink_metadata(&file_link_lower).is_ok() {
            assert_eq!(
                same_entry_for_paths(&file_link, &file_link_lower).unwrap(),
                Some(true)
            );
        }
    }

    let dir_link = dir.path().join("DirLink");
    if std::os::windows::fs::symlink_dir(&target_dir, &dir_link).is_ok() {
        assert_eq!(
            same_entry_for_paths(&dir_link, &dir_link).unwrap(),
            Some(true)
        );
        assert_eq!(
            same_entry_for_paths(&dir_link, &target_dir).unwrap(),
            Some(false)
        );
        let dir_link_lower = dir.path().join("dirlink");
        if fs::symlink_metadata(&dir_link_lower).is_ok() {
            assert_eq!(
                same_entry_for_paths(&dir_link, &dir_link_lower).unwrap(),
                Some(true)
            );
        }
    }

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
        assert_eq!(
            same_entry_for_paths(&junction_a, &junction_a).unwrap(),
            Some(true)
        );
        assert_eq!(
            same_entry_for_paths(&junction_a, &target_dir).unwrap(),
            Some(false)
        );
        let junction_a_lower = dir.path().join("junctiona");
        if fs::symlink_metadata(&junction_a_lower).is_ok() {
            assert_eq!(
                same_entry_for_paths(&junction_a, &junction_a_lower).unwrap(),
                Some(true)
            );
        }
        if out_b.status.success() {
            assert_eq!(
                same_entry_for_paths(&junction_a, &junction_b).unwrap(),
                Some(false)
            );
        }
    }
}
