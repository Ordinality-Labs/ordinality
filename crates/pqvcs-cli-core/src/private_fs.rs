//! Private filesystem primitives for temporary directories and files.
//!
//! Creates directories with owner-only `0o700` permissions on Unix and opens
//! newly created files with `create_new(true)` and owner-only `0o600`
//! permissions on Unix. Non-Unix platforms use the standard `std::fs`
//! equivalents without Unix mode bits.

use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::Path;

/// Creates a new directory at `path` with owner-only `0o700` permissions on
/// Unix.
///
/// Fails with [`io::ErrorKind::AlreadyExists`] if `path` already exists.
#[cfg(unix)]
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    fs::DirBuilder::new().mode(0o700).create(path)
}

/// Creates a new directory at `path`.
///
/// Fails with [`io::ErrorKind::AlreadyExists`] if `path` already exists.
#[cfg(not(unix))]
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir(path)
}

/// Opens a new writable file at `path` using `create_new(true)` and owner-only
/// `0o600` permissions on Unix.
///
/// Fails with [`io::ErrorKind::AlreadyExists`] if `path` already exists.
#[cfg(unix)]
pub fn open_private_file(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Opens a new writable file at `path` using `create_new(true)`.
///
/// Fails with [`io::ErrorKind::AlreadyExists`] if `path` already exists.
#[cfg(not(unix))]
pub fn open_private_file(path: &Path) -> io::Result<fs::File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

/// Creates a new private file (`0o600` on Unix) at `path` and writes `bytes`.
///
/// Fails with [`io::ErrorKind::AlreadyExists`] if `path` already exists.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = open_private_file(path)?;
    file.write_all(bytes)
}

/// Creates a new private file (`0o600` on Unix) at `path` and writes `bytes`,
/// removing the partial file if writing fails.
///
/// If opening `path` fails (for example with [`io::ErrorKind::AlreadyExists`]),
/// the existing path is left untouched.
pub fn write_private_file_or_remove(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_private_file_with(path, |file| file.write_all(bytes))
}

fn write_private_file_with(
    path: &Path,
    write_fn: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> io::Result<()> {
    let mut file = open_private_file(path)?;
    if let Err(err) = write_fn(&mut file) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
#[path = "private_fs_tests.rs"]
mod tests;
