use std::io::Read;
use std::path::Path;

use pqvcs_kernel::regular_file::{
    append_bounded_from_file, append_bounded_from_reader, open_read_only,
    open_read_only_with_metadata, open_with_metadata, read_bounded, read_bounded_from_file,
    read_bounded_from_reader, BoundedFile,
};
#[cfg(unix)]
use pqvcs_kernel::regular_file::{
    open_read_only_at_with_metadata, read_bounded_following_symlinks,
};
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

#[test]
fn open_read_only_with_metadata_returns_matching_file_and_rejects_non_regular() {
    let dir = TempDir::new();
    let file = dir.path().join("data");
    fs::write(&file, b"post-open").unwrap();

    let (mut opened, metadata) = open_read_only_with_metadata(&file).unwrap();
    assert!(metadata.is_file());
    assert_eq!(metadata.len(), 9);
    let mut buf = Vec::new();
    opened.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, b"post-open");

    assert!(open_read_only_with_metadata(dir.path()).is_err());
    let missing = open_read_only_with_metadata(&dir.path().join("missing")).unwrap_err();
    assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
}

#[cfg(unix)]
#[test]
fn open_read_only_at_with_metadata_opens_regular_and_rejects_symlinks_fifos_and_dirs() {
    use std::ffi::OsStr;
    use std::os::fd::AsFd;
    use std::os::unix::fs::{symlink, MetadataExt};

    let dir = TempDir::new();
    let regular = dir.path().join("regular.txt");
    fs::write(&regular, b"anchored-content").unwrap();
    let expected_meta = fs::symlink_metadata(&regular).unwrap();

    let subdir = dir.path().join("subdir");
    fs::create_dir(&subdir).unwrap();
    let link = dir.path().join("link.txt");
    symlink(&regular, &link).unwrap();

    let fifo = dir.path().join("pipe");
    let status = std::process::Command::new("mkfifo")
        .args(["-m", "0600"])
        .arg(&fifo)
        .status()
        .expect("invoke mkfifo");
    assert!(status.success(), "mkfifo failed for {}", fifo.display());

    let dir_file = fs::File::open(dir.path()).unwrap();
    let (mut opened, meta) =
        open_read_only_at_with_metadata(dir_file.as_fd(), OsStr::new("regular.txt")).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.len(), 16);
    assert_eq!(meta.dev(), expected_meta.dev());
    assert_eq!(meta.ino(), expected_meta.ino());
    let mut buf = Vec::new();
    opened.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, b"anchored-content");

    assert!(
        open_read_only_at_with_metadata(dir_file.as_fd(), OsStr::new("link.txt")).is_err(),
        "O_NOFOLLOW must reject symlinks"
    );
    assert!(
        open_read_only_at_with_metadata(dir_file.as_fd(), OsStr::new("pipe")).is_err(),
        "must reject FIFOs without blocking"
    );
    assert!(
        open_read_only_at_with_metadata(dir_file.as_fd(), OsStr::new("subdir")).is_err(),
        "must reject directories"
    );
    let missing =
        open_read_only_at_with_metadata(dir_file.as_fd(), OsStr::new("missing.txt")).unwrap_err();
    assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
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

#[test]
fn read_bounded_from_file_enforces_exact_cap_and_handles_stale_or_missing_hints() {
    let dir = TempDir::new();
    let file_path = dir.path().join("payload");
    let payload = vec![0xAB; 7_819];
    fs::write(&file_path, &payload).unwrap();

    // Exact cap succeeds with len + 1 capacity and no reallocation.
    let file = open_read_only(&file_path).unwrap();
    let bytes = read_bounded_from_file(file, Some(payload.len() as u64), 7_819)
        .unwrap()
        .expect("exact cap should succeed");
    assert_eq!(bytes, payload);
    assert_eq!(bytes.capacity(), payload.len() + 1);

    // Exceeding max_bytes by 1 byte is rejected with accurate size_hint.
    let file = open_read_only(&file_path).unwrap();
    assert_eq!(
        read_bounded_from_file(file, Some(payload.len() as u64), 7_818).unwrap(),
        None
    );

    // Exceeding max_bytes by 1 byte is rejected even with a stale smaller hint
    // (simulating concurrent growth after metadata()).
    let file = open_read_only(&file_path).unwrap();
    assert_eq!(
        read_bounded_from_file(file, Some(7_818), 7_818).unwrap(),
        None
    );

    // Missing size_hint queries file.metadata() and still preallocates + rejects +1 byte.
    let file = open_read_only(&file_path).unwrap();
    let bytes = read_bounded_from_file(file, None, 7_819)
        .unwrap()
        .expect("exact cap with None hint should succeed");
    assert_eq!(bytes.len(), 7_819);
    assert_eq!(bytes.capacity(), 7_820);

    let file = open_read_only(&file_path).unwrap();
    assert_eq!(read_bounded_from_file(file, None, 7_818).unwrap(), None);

    // Empty file with zero cap succeeds.
    let empty_path = dir.path().join("empty");
    fs::write(&empty_path, b"").unwrap();
    let file = open_read_only(&empty_path).unwrap();
    assert_eq!(
        read_bounded_from_file(file, Some(0), 0).unwrap(),
        Some(Vec::new())
    );
}

#[test]
fn read_bounded_preallocates_len_plus_one_and_completes_in_two_reads() {
    for &len in &[59usize, 97, 260, 7_819, 10_666] {
        let payload = vec![b'x'; len];
        let mut reader = CountingReader::new(&payload);
        let bytes = read_bounded_from_reader(&mut reader, Some(len as u64), 65_536)
            .unwrap()
            .expect("payload within limit");
        assert_eq!(bytes.len(), len);
        assert_eq!(
            reader.reads, 2,
            "expected 1 data read + 1 EOF probe for {len}-byte payload"
        );
        assert_eq!(
            bytes.capacity(),
            len + 1,
            "expected exact len + 1 preallocation with zero reallocations for {len}-byte payload"
        );
    }
}

#[test]
fn append_bounded_from_file_and_reader_handle_prefix_empty_exact_and_staged_reads() {
    let dir = TempDir::new();

    // Oversized file for prefix read succeeds without rejecting and reads at most max_bytes.
    let large_path = dir.path().join("large-hook");
    let large_payload = vec![b'a'; 4_096];
    fs::write(&large_path, &large_payload).unwrap();
    let mut file = open_read_only(&large_path).unwrap();
    let mut prefix = Vec::new();
    let n = append_bounded_from_file(&mut file, &mut prefix, None, 513).unwrap();
    assert_eq!(n, 513);
    assert_eq!(prefix.len(), 513);
    assert_eq!(prefix.capacity(), 513);

    // Exact-limit and empty files.
    let empty_path = dir.path().join("empty");
    fs::write(&empty_path, b"").unwrap();
    let mut empty_file = open_read_only(&empty_path).unwrap();
    let mut empty_buf = Vec::new();
    assert_eq!(
        append_bounded_from_file(&mut empty_file, &mut empty_buf, Some(0), 513).unwrap(),
        0
    );
    assert!(empty_buf.is_empty());

    // Two-stage read via CountingReader (prefix cap 65_537, then remaining up to 100_000).
    let staged_payload = vec![b'm'; 70_000];
    let mut reader = CountingReader::new(&staged_payload);
    let mut buf = Vec::new();
    let first = append_bounded_from_reader(
        &mut reader,
        &mut buf,
        Some(staged_payload.len() as u64),
        65_537,
    )
    .unwrap();
    assert_eq!(first, 65_537);
    assert_eq!(
        reader.reads, 1,
        "prefix read of larger payload should complete in 1 read"
    );
    let remaining_hint = (staged_payload.len() - buf.len()) as u64;
    let remaining_cap = 100_000 - buf.len() as u64;
    let second =
        append_bounded_from_reader(&mut reader, &mut buf, Some(remaining_hint), remaining_cap)
            .unwrap();
    assert_eq!(second, 70_000 - 65_537);
    assert_eq!(buf.len(), 70_000);
    assert_eq!(
        reader.reads, 3,
        "expected 1 prefix read + 1 tail data read + 1 EOF probe"
    );
}

#[test]
fn workspace_production_sources_do_not_pass_unpreallocated_vec_to_file_take_read_to_end() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("pqvcs-kernel is under <workspace>/crates/pqvcs-kernel");
    let crates_dir = workspace_root.join("crates");
    let mut stack = vec![crates_dir];
    let mut violations = Vec::new();

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().is_some_and(|n| n == "tests") {
                    continue;
                }
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let rel = path
                .strip_prefix(workspace_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if !rel.contains("/src/")
                || rel.ends_with("_tests.rs")
                || rel.ends_with("/tests.rs")
                || rel == "crates/pqvcs-kernel/src/regular_file.rs"
            {
                continue;
            }
            let Ok(source) = fs::read_to_string(&path) else {
                continue;
            };
            let lines: Vec<&str> = source.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                if !line.contains(".read_to_end(") {
                    continue;
                }
                let start = idx.saturating_sub(12);
                let window = lines[start..=idx].join("\n");
                if !window.contains("take(") {
                    continue;
                }
                if !window.contains("Vec::new()")
                    || window.contains("try_reserve")
                    || window.contains(".reserve(")
                {
                    continue;
                }
                // Non-file streams (stdin and generic `&mut dyn Read` readers) have no
                // regular-file metadata to pre-size from.
                if window.contains("stdin") || window.contains("reader: &mut dyn Read") {
                    continue;
                }
                violations.push(format!("{rel}:{}", idx + 1));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "found unpreallocated Vec::new() passed to take(...).read_to_end(...) on file handles; \
         use pqvcs_kernel::regular_file::read_bounded_from_file or append_bounded_from_file:\n{}",
        violations.join("\n")
    );
}

struct CountingReader<'a> {
    data: &'a [u8],
    pos: usize,
    reads: usize,
}

impl<'a> CountingReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            reads: 0,
        }
    }
}

impl std::io::Read for CountingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads += 1;
        let remaining = &self.data[self.pos..];
        let n = remaining.len().min(buf.len());
        buf[..n].copy_from_slice(&remaining[..n]);
        self.pos += n;
        Ok(n)
    }
}
