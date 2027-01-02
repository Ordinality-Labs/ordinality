use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use super::find_single_entry;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = crate::test_tmp::temp_root().join(format!(
            "ord-win-find-entry-{label}-{}-{n}",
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
fn find_single_entry_returns_canonical_name_size_and_mtime_for_regular_file() {
    let dir = TestDir::new("regular");
    let file_path = dir.path().join("MixedCase.txt");
    let payload = b"find-first-file-ex-payload";
    fs::write(&file_path, payload).unwrap();

    let meta = fs::symlink_metadata(&file_path).unwrap();
    let entry = find_single_entry(dir.path(), "MixedCase.txt")
        .unwrap()
        .expect("existing file must be found");

    assert!(entry.is_real_file());
    assert!(!entry.is_real_dir());
    assert!(!entry.is_reparse_point());
    assert!(entry.exact_name_matches(OsStr::new("MixedCase.txt")));
    assert_eq!(entry.size, payload.len() as u64);
    assert_eq!(entry.modified(), meta.modified().ok());

    // Case-mismatched query still finds the entry, exposing the canonical
    // on-disk name so callers reject it.
    let folded = find_single_entry(dir.path(), "mixedcase.txt")
        .unwrap()
        .expect("NTFS lookup resolves case-insensitively");
    assert_eq!(folded.file_name, OsStr::new("MixedCase.txt"));
    assert!(!folded.exact_name_matches(OsStr::new("mixedcase.txt")));
}

#[test]
fn find_single_entry_rejects_wildcards_reserved_names_and_invalid_segments() {
    let dir = TestDir::new("invalid");
    fs::write(dir.path().join("alpha.txt"), b"a").unwrap();

    for bad in [
        "",
        ".",
        "..",
        "*",
        "*.txt",
        "alpha.???",
        "CON",
        "NUL.txt",
        "alpha.txt:stream",
        "a/b",
        "a\\b",
        "trailing.",
        "trailing ",
    ] {
        let err = find_single_entry(dir.path(), bad).unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::InvalidInput,
            "expected InvalidInput for {bad:?}"
        );
    }
}

#[test]
fn find_single_entry_returns_none_for_missing_entry_and_missing_parent() {
    let dir = TestDir::new("missing");
    assert_eq!(
        find_single_entry(dir.path(), "does-not-exist.txt").unwrap(),
        None
    );
    assert_eq!(
        find_single_entry(&dir.path().join("no-such-parent"), "file.txt").unwrap(),
        None
    );
}

#[test]
fn find_single_entry_distinguishes_real_dir_reparse_junction_and_symlink() {
    let dir = TestDir::new("types");
    let sub = dir.path().join("SubDir");
    fs::create_dir(&sub).unwrap();

    let sub_entry = find_single_entry(dir.path(), "SubDir")
        .unwrap()
        .expect("directory must be found");
    assert!(sub_entry.is_real_dir());
    assert!(!sub_entry.is_real_file());
    assert!(!sub_entry.is_reparse_point());
    assert!(sub_entry.exact_name_matches(OsStr::new("SubDir")));

    let junction = dir.path().join("JunctionDir");
    let output = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&sub)
        .output()
        .unwrap();
    if output.status.success() {
        let j_entry = find_single_entry(dir.path(), "JunctionDir")
            .unwrap()
            .expect("junction must be found");
        assert!(j_entry.is_reparse_point());
        assert!(!j_entry.is_real_dir());
        assert!(!j_entry.is_real_file());
    }

    let target = dir.path().join("target.txt");
    fs::write(&target, b"target").unwrap();
    let link = dir.path().join("LinkFile.txt");
    if std::os::windows::fs::symlink_file(&target, &link).is_ok() {
        let l_entry = find_single_entry(dir.path(), "LinkFile.txt")
            .unwrap()
            .expect("symlink must be found");
        assert!(l_entry.is_reparse_point());
        assert!(!l_entry.is_real_file());
        assert!(!l_entry.is_real_dir());
    }
}

#[test]
fn find_single_entry_rejects_short_name_alias_via_canonical_cfilename() {
    let dir = TestDir::new("short-name");
    fs::write(dir.path().join("1234567890"), b"digits").unwrap();

    if fs::symlink_metadata(dir.path().join("123456~1")).is_ok() {
        let entry = find_single_entry(dir.path(), "123456~1")
            .unwrap()
            .expect("8.3 alias resolves to the underlying entry");
        assert_eq!(entry.file_name, OsStr::new("1234567890"));
        assert!(!entry.exact_name_matches(OsStr::new("123456~1")));
    }
}
