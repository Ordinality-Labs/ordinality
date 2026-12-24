//! Bounded, non-blocking regular-file reads without symlink traversal.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// Maximum size in bytes for a `compare-builds` build record (4 MiB).
pub const MAX_BUILD_RECORD_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum size in bytes for workspace manifests, lockfiles, and policy files (16 MiB).
pub const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum size in bytes for a precomputed `cargo metadata` JSON file (32 MiB).
pub const MAX_METADATA_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum size in bytes for a single Rust source file scanned by the firewall (4 MiB).
pub const MAX_SOURCE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum size in bytes for a `.crate` provenance archive (64 MiB).
pub const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;

/// Result of opening a path without following symlinks.
#[derive(Debug)]
pub enum OpenOutcome {
    /// Opened descriptor verified to be a regular file.
    File(File),
    /// The path is a symlink (or Windows reparse point).
    Symlink,
}

#[cfg(unix)]
mod unix_abi {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64",)
    ))]
    pub const O_NOFOLLOW: i32 = 0o400_000;

    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    pub const O_NOFOLLOW: i32 = 0o100_000;

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
        )
    ))]
    pub const O_NONBLOCK: i32 = 0o4_000;

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
        )
    ))]
    const ELOOP: i32 = 40;

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    ))]
    pub const O_NOFOLLOW: i32 = 0x0100;

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    ))]
    pub const O_NONBLOCK: i32 = 0x0004;

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    ))]
    const ELOOP: i32 = 62;

    #[cfg(target_os = "freebsd")]
    const EMLINK: i32 = 31;

    #[cfg(target_os = "netbsd")]
    const EFTYPE: i32 = 79;

    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "riscv64",
            )
        ),
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    )))]
    compile_error!(
        "pqvcs-build-firewall: unsupported Unix target; add verified O_NOFOLLOW, O_NONBLOCK, and ELOOP constants in regular_file.rs"
    );

    pub const fn is_symlink_errno(errno: i32) -> bool {
        #[cfg(target_os = "freebsd")]
        {
            errno == ELOOP || errno == EMLINK
        }
        #[cfg(target_os = "netbsd")]
        {
            errno == ELOOP || errno == EFTYPE
        }
        #[cfg(not(any(target_os = "freebsd", target_os = "netbsd")))]
        {
            errno == ELOOP
        }
    }
}

#[cfg(unix)]
fn open_no_follow_with_len(path: &Path) -> io::Result<Option<(File, u64)>> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(unix_abi::O_NOFOLLOW | unix_abi::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.raw_os_error().is_some_and(unix_abi::is_symlink_errno) => {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    Ok(Some((file, metadata.len())))
}

/// Opens `path` read-only without following symlinks or blocking on FIFOs.
///
/// Returns [`OpenOutcome::Symlink`] when the path is a symlink (or reparse
/// point on Windows), or an [`io::ErrorKind::InvalidInput`] error when the
/// opened descriptor is not a regular file (for example a FIFO, directory, or
/// device node).
#[cfg(unix)]
pub fn open_no_follow(path: &Path) -> io::Result<OpenOutcome> {
    match open_no_follow_with_len(path)? {
        Some((file, _)) => Ok(OpenOutcome::File(file)),
        None => Ok(OpenOutcome::Symlink),
    }
}

#[cfg(windows)]
fn open_no_follow_with_len(path: &Path) -> io::Result<Option<(File, u64)>> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Ok(None);
    }
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    Ok(Some((file, metadata.len())))
}

/// Opens `path` read-only without following symlinks or blocking on FIFOs.
///
/// Returns [`OpenOutcome::Symlink`] when the path is a symlink (or reparse
/// point on Windows), or an [`io::ErrorKind::InvalidInput`] error when the
/// opened descriptor is not a regular file.
#[cfg(windows)]
pub fn open_no_follow(path: &Path) -> io::Result<OpenOutcome> {
    match open_no_follow_with_len(path)? {
        Some((file, _)) => Ok(OpenOutcome::File(file)),
        None => Ok(OpenOutcome::Symlink),
    }
}

/// Opens `path` as a regular file, rejecting symlinks and non-regular files.
pub fn open_regular_file(path: &Path) -> io::Result<File> {
    match open_no_follow(path)? {
        OpenOutcome::File(file) => Ok(file),
        OpenOutcome::Symlink => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "symlinks are not allowed; expected a regular file",
        )),
    }
}

fn read_file_bounded_with_len(file: File, len: u64, max_bytes: u64) -> io::Result<Vec<u8>> {
    if len > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds maximum allowed size of {max_bytes} bytes"),
        ));
    }
    let limit = max_bytes.saturating_add(1);
    let capacity = usize::try_from(len.min(max_bytes).saturating_add(1)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(capacity);
    file.take(limit).read_to_end(&mut bytes)?;
    if (bytes.len() as u64) > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds maximum allowed size of {max_bytes} bytes"),
        ));
    }
    Ok(bytes)
}

/// Reads at most `max_bytes` bytes from an already-opened regular file.
///
/// Verifies descriptor metadata, rejects files larger than `max_bytes` with
/// [`io::ErrorKind::InvalidData`], and caps the read with [`Read::take`].
pub fn read_file_bounded(file: File, max_bytes: u64) -> io::Result<Vec<u8>> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    read_file_bounded_with_len(file, metadata.len(), max_bytes)
}

/// Opens `path` as a regular file and reads at most `max_bytes` bytes.
pub fn read_bytes_bounded(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    match open_no_follow_with_len(path)? {
        Some((file, len)) => read_file_bounded_with_len(file, len, max_bytes),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "symlinks are not allowed; expected a regular file",
        )),
    }
}

/// Opens `path` as a regular file and reads at most `max_bytes` UTF-8 bytes.
pub fn read_to_string_bounded(path: &Path, max_bytes: u64) -> io::Result<String> {
    let bytes = read_bytes_bounded(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::symlink;
    use std::process::Command;

    use super::{open_no_follow, OpenOutcome};

    #[cfg(target_os = "linux")]
    fn assert_cloexec_set(file: &std::fs::File) {
        const O_CLOEXEC: u32 = 0o2_000_000;
        let fd = file.as_raw_fd();
        let fdinfo = fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))
            .expect("read /proc/self/fdinfo for opened file");
        let flags_line = fdinfo
            .lines()
            .find(|line| line.starts_with("flags:"))
            .expect("flags line in /proc/self/fdinfo");
        let flags_octal = flags_line.trim_start_matches("flags:").trim();
        let flags =
            u32::from_str_radix(flags_octal, 8).expect("parse octal flags from /proc/self/fdinfo");
        assert_ne!(
            flags & O_CLOEXEC,
            0,
            "expected O_CLOEXEC to be set on opened file (flags=0o{flags:o})"
        );
    }

    #[cfg(not(target_os = "linux"))]
    fn assert_cloexec_set(file: &std::fs::File) {
        let fd = file.as_raw_fd();
        let status = Command::new("sh")
            .args(["-c", &format!("test ! -e /dev/fd/{fd}")])
            .status()
            .expect("spawn child shell to verify O_CLOEXEC");
        assert!(
            status.success(),
            "expected fd {fd} to be closed on exec in child process"
        );
    }

    #[test]
    fn open_no_follow_sets_cloexec_and_rejects_symlink_fifo_and_dir() {
        let dir =
            std::env::temp_dir().join(format!("pqvcs-regular-file-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");

        let regular = dir.join("regular.txt");
        fs::write(&regular, b"ok").expect("write regular file");

        let opened = match open_no_follow(&regular).expect("open regular file") {
            OpenOutcome::File(file) => file,
            OpenOutcome::Symlink => panic!("expected regular file, got symlink"),
        };
        assert_cloexec_set(&opened);
        drop(opened);

        let link = dir.join("link.txt");
        symlink(&regular, &link).expect("create symlink");
        assert!(matches!(
            open_no_follow(&link).expect("open symlink"),
            OpenOutcome::Symlink
        ));

        let fifo = dir.join("input.fifo");
        let mkfifo_status = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("invoke mkfifo");
        assert!(mkfifo_status.success(), "mkfifo failed");
        let fifo_err = open_no_follow(&fifo).expect_err("FIFO must be rejected");
        assert_eq!(fifo_err.kind(), io::ErrorKind::InvalidInput);

        let dir_err = open_no_follow(&dir).expect_err("directory must be rejected");
        assert_eq!(dir_err.kind(), io::ErrorKind::InvalidInput);

        let _ = fs::remove_dir_all(&dir);
    }
}
