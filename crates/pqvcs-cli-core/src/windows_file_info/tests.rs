use super::{query_record_metadata, record_metadata_for_path, regular_file_info_for_path};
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
