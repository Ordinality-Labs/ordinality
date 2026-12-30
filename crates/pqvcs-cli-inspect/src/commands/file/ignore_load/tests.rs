use std::fs;

use pqvcs_cli_core::ops::test_support::TestDir;
use pqvcs_cli_core::wc::MAX_EXCLUDE_FILE_BYTES;

use super::read_gitignore;

#[test]
fn read_gitignore_handles_regular_not_a_dir_and_oversized() {
    let dir = TestDir::new();
    fs::write(dir.0.join(".gitignore"), b"*.tmp\n").unwrap();
    assert_eq!(
        read_gitignore(&dir.0, b"").unwrap(),
        Some(b"*.tmp\n".to_vec())
    );

    // Probing under a regular file (ENOTDIR) returns Ok(None).
    fs::write(dir.0.join("plain_file"), b"data").unwrap();
    assert_eq!(read_gitignore(&dir.0, b"plain_file").unwrap(), None);

    // Oversized .gitignore fails closed.
    fs::create_dir(dir.0.join("big")).unwrap();
    let file = fs::File::create(dir.0.join("big/.gitignore")).unwrap();
    file.set_len(MAX_EXCLUDE_FILE_BYTES.saturating_add(1))
        .unwrap();
    assert!(read_gitignore(&dir.0, b"big").is_err());
}

#[cfg(unix)]
#[test]
fn read_gitignore_skips_symlink_and_fifo() {
    let outside = TestDir::new();
    let target = outside.0.join("external");
    fs::write(&target, b"*.secret\n").unwrap();

    let dir = TestDir::new();
    fs::create_dir(dir.0.join("sym")).unwrap();
    std::os::unix::fs::symlink(&target, dir.0.join("sym/.gitignore")).unwrap();
    assert_eq!(read_gitignore(&dir.0, b"sym").unwrap(), None);

    fs::create_dir(dir.0.join("pipe")).unwrap();
    crate::mkfifo_for_test(&dir.0.join("pipe/.gitignore"), "0600");
    assert_eq!(read_gitignore(&dir.0, b"pipe").unwrap(), None);
}
