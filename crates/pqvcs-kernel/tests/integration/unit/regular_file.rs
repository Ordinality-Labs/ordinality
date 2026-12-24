use std::io::Read;
use std::path::Path;

use pqvcs_kernel::regular_file::*;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-regular-file-test-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn read_bounded_handles_regular_missing_oversized_and_dir() {
    let dir = TempDir::new();
    let file = dir.path().join("data");
    fs::write(&file, b"hello").unwrap();

    assert_eq!(
        read_bounded(&file, 5).unwrap(),
        BoundedFile::Bytes(b"hello".to_vec())
    );
    assert_eq!(read_bounded(&file, 4).unwrap(), BoundedFile::TooLarge);
    assert_eq!(
        read_bounded(&dir.path().join("missing"), 16).unwrap(),
        BoundedFile::NotFound
    );
    assert_eq!(
        read_bounded(dir.path(), 16).unwrap(),
        BoundedFile::NotRegular
    );
}

#[test]
fn open_with_metadata_returns_length_and_rejects_directories() {
    let dir = TempDir::new();
    let file = dir.path().join("data");
    fs::write(&file, b"hello world").unwrap();

    let (mut opened, metadata) = open_with_metadata(&file, false).unwrap();
    assert!(metadata.is_file());
    assert_eq!(metadata.len(), 11);
    let mut buf = Vec::new();
    opened.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, b"hello world");

    assert!(open_with_metadata(dir.path(), false).is_err());
}

#[cfg(unix)]
#[test]
fn read_bounded_rejects_fifo_and_symlinks_without_blocking() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new();
    let regular = dir.path().join("regular");
    fs::write(&regular, b"ok").unwrap();
    let link_to_regular = dir.path().join("link-regular");
    symlink(&regular, &link_to_regular).unwrap();

    let fifo = dir.path().join("fifo");
    let status = std::process::Command::new("mkfifo")
        .args(["-m", "0600"])
        .arg(&fifo)
        .status()
        .expect("invoke mkfifo");
    assert!(status.success(), "mkfifo failed for {}", fifo.display());
    let link_to_fifo = dir.path().join("link-fifo");
    symlink(&fifo, &link_to_fifo).unwrap();
    let link_to_dev = dir.path().join("link-dev");
    symlink("/dev/null", &link_to_dev).unwrap();

    assert_eq!(read_bounded(&fifo, 16).unwrap(), BoundedFile::NotRegular);
    assert_eq!(
        read_bounded(&link_to_regular, 16).unwrap(),
        BoundedFile::NotRegular
    );
    assert_eq!(
        read_bounded(&link_to_fifo, 16).unwrap(),
        BoundedFile::NotRegular
    );
    assert_eq!(
        read_bounded(&link_to_dev, 16).unwrap(),
        BoundedFile::NotRegular
    );

    assert_eq!(
        read_bounded_following_symlinks(&link_to_regular, 16).unwrap(),
        BoundedFile::Bytes(b"ok".to_vec())
    );
    assert_eq!(
        read_bounded_following_symlinks(&fifo, 16).unwrap(),
        BoundedFile::NotRegular
    );
    assert_eq!(
        read_bounded_following_symlinks(&link_to_fifo, 16).unwrap(),
        BoundedFile::NotRegular
    );
    assert_eq!(
        read_bounded_following_symlinks(&link_to_dev, 16).unwrap(),
        BoundedFile::NotRegular
    );
}
