use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::{
    create_private_dir, open_private_file, write_private_file, write_private_file_or_remove,
    write_private_file_with,
};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = crate::test_tmp::temp_root()
            .join(format!("ord-private-fs-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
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
fn create_private_dir_sets_mode_and_rejects_existing() {
    let root = TestDir::new("dir");
    let dir = root.path().join("private-dir");

    create_private_dir(&dir).unwrap();
    assert!(dir.is_dir());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    let err = create_private_dir(&dir).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
}

#[test]
fn write_private_file_sets_mode_writes_bytes_and_rejects_existing() {
    let root = TestDir::new("file");
    let file_path = root.path().join("secret.txt");

    write_private_file(&file_path, b"hello private world").unwrap();
    assert_eq!(fs::read(&file_path).unwrap(), b"hello private world");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let err = write_private_file(&file_path, b"overwrite").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&file_path).unwrap(), b"hello private world");
}

#[test]
fn open_private_file_sets_mode_and_rejects_existing() {
    let root = TestDir::new("open");
    let file_path = root.path().join("opened.txt");

    {
        let mut file = open_private_file(&file_path).unwrap();
        file.write_all(b"streamed").unwrap();
    }
    assert_eq!(fs::read(&file_path).unwrap(), b"streamed");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let err = open_private_file(&file_path).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
}

#[test]
fn write_private_file_or_remove_preserves_existing_and_cleans_up_partial_on_write_error() {
    let root = TestDir::new("or-remove");
    let existing = root.path().join("existing.txt");

    write_private_file_or_remove(&existing, b"keep me").unwrap();
    assert_eq!(fs::read(&existing).unwrap(), b"keep me");

    let err = write_private_file_or_remove(&existing, b"clobber").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert!(
        existing.exists(),
        "AlreadyExists must not remove an existing file"
    );
    assert_eq!(fs::read(&existing).unwrap(), b"keep me");

    let partial = root.path().join("partial.txt");
    let err = write_private_file_with(&partial, |file| {
        file.write_all(b"partial")?;
        Err(io::Error::other("simulated write failure"))
    })
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Other);
    assert!(
        !partial.exists(),
        "partial file must be removed when write fails"
    );
}
