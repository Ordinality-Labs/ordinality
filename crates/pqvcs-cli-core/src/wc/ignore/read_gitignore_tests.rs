use std::fs;
use std::io;

use crate::ops::test_support::TestDir;
use crate::wc::MAX_EXCLUDE_FILE_BYTES;

use super::read_gitignore_file;

#[test]
fn reads_regular_file_and_skips_missing_and_directory() {
    let dir = TestDir::new();
    assert_eq!(read_gitignore_file(&dir.0).unwrap(), None);

    fs::create_dir(dir.0.join(".gitignore")).unwrap();
    assert_eq!(read_gitignore_file(&dir.0).unwrap(), None);
    fs::remove_dir(dir.0.join(".gitignore")).unwrap();

    fs::write(dir.0.join(".gitignore"), b"*.log\nbuild/\n").unwrap();
    assert_eq!(
        read_gitignore_file(&dir.0).unwrap(),
        Some(b"*.log\nbuild/\n".to_vec())
    );
}

#[test]
fn rejects_oversized_gitignore_file() {
    let dir = TestDir::new();
    let path = dir.0.join(".gitignore");
    let file = fs::File::create(&path).unwrap();
    file.set_len(MAX_EXCLUDE_FILE_BYTES.saturating_add(1))
        .unwrap();

    let err = read_gitignore_file(&dir.0).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(
        err.to_string()
            .contains(&MAX_EXCLUDE_FILE_BYTES.to_string()),
        "unexpected error: {err}"
    );
}

#[cfg(unix)]
#[test]
fn skips_symlinked_gitignore_pointing_outside_dir() {
    let outside = TestDir::new();
    let target = outside.0.join("secret_rules");
    fs::write(&target, b"*.secret\n").unwrap();

    let dir = TestDir::new();
    std::os::unix::fs::symlink(&target, dir.0.join(".gitignore")).unwrap();

    assert_eq!(read_gitignore_file(&dir.0).unwrap(), None);
}

#[cfg(unix)]
#[test]
fn skips_fifo_gitignore_without_blocking() {
    let dir = TestDir::new();
    crate::mkfifo_for_test(&dir.0.join(".gitignore"), "0600");

    assert_eq!(read_gitignore_file(&dir.0).unwrap(), None);
}
