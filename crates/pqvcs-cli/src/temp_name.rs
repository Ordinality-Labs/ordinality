//! Non-cryptographic temporary filename helpers for repository-private paths.
//!
//! Uses `std::process::id()` and a process-wide `AtomicU64` counter paired with
//! `File::create_new` / `fs::create_dir` retry loops on `AlreadyExists`. This
//! avoids initializing AWS-LC CPU jitter entropy on paths that do not require
//! cryptographic unpredictability.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_RETRIES: u32 = 64;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Returns a process-unique monotonic suffix (`<pid>-<counter>`).
pub(crate) fn next_suffix() -> String {
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{}-{seq}", std::process::id())
}

/// Returns a process-unique lowercase ASCII letter suffix for filesystem probes
/// that require alphabetic characters (such as case-sensitivity checks).
pub(crate) fn next_alpha_suffix() -> String {
    let pid = u64::from(std::process::id());
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut out = String::with_capacity(24);
    push_letters(&mut out, pid, 8);
    push_letters(&mut out, seq, 16);
    out
}

fn push_letters(out: &mut String, mut value: u64, nibbles: usize) {
    for _ in 0..nibbles {
        let nibble = u8::try_from(value & 0x0f).unwrap_or(0);
        out.push(char::from(b'a'.wrapping_add(nibble)));
        value >>= 4;
    }
}

/// Creates a new temporary file in `dir` via `File::create_new`, retrying on
/// `ErrorKind::AlreadyExists` with fresh monotonic suffixes.
pub(crate) fn create_temp_file(
    dir: &Path,
    make_name: impl Fn(&str) -> String,
) -> Result<(PathBuf, File), (PathBuf, io::Error)> {
    create_temp_file_with(dir, next_suffix, make_name).map(|(path, file, _)| (path, file))
}

/// Creates a new temporary file in `dir` via `File::create_new` using lowercase
/// ASCII letter suffixes, returning `(path, file, suffix)`.
pub(crate) fn create_temp_file_alpha(
    dir: &Path,
    make_name: impl Fn(&str) -> String,
) -> Result<(PathBuf, File, String), (PathBuf, io::Error)> {
    create_temp_file_with(dir, next_alpha_suffix, make_name)
}

fn create_temp_file_with(
    dir: &Path,
    mut next: impl FnMut() -> String,
    make_name: impl Fn(&str) -> String,
) -> Result<(PathBuf, File, String), (PathBuf, io::Error)> {
    for _ in 0..MAX_RETRIES {
        let suffix = next();
        let path = dir.join(make_name(&suffix));
        match File::create_new(&path) {
            Ok(file) => return Ok((path, file, suffix)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err((path, err)),
        }
    }
    Err((
        dir.to_path_buf(),
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create a unique temporary file",
        ),
    ))
}

/// Creates a new temporary directory in `dir` via `fs::create_dir`, retrying on
/// `ErrorKind::AlreadyExists` with fresh monotonic suffixes.
pub(crate) fn create_temp_dir(
    dir: &Path,
    make_name: impl Fn(&str) -> String,
) -> Result<PathBuf, (PathBuf, io::Error)> {
    create_temp_dir_with(dir, next_suffix, make_name)
}

fn create_temp_dir_with(
    dir: &Path,
    mut next: impl FnMut() -> String,
    make_name: impl Fn(&str) -> String,
) -> Result<PathBuf, (PathBuf, io::Error)> {
    for _ in 0..MAX_RETRIES {
        let suffix = next();
        let path = dir.join(make_name(&suffix));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err((path, err)),
        }
    }
    Err((
        dir.to_path_buf(),
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create a unique temporary directory",
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::test_support::TestDir;

    #[test]
    fn alpha_suffix_is_lowercase_ascii_and_unique() {
        let a = next_alpha_suffix();
        let b = next_alpha_suffix();
        assert_ne!(a, b);
        assert!(!a.is_empty());
        assert!(a.bytes().all(|byte| byte.is_ascii_lowercase()));
        assert!(b.bytes().all(|byte| byte.is_ascii_lowercase()));
    }

    #[test]
    fn create_temp_file_retries_on_already_exists() {
        let dir = TestDir::new();
        let colliding = dir.0.join("item.tmp-dup");
        fs::write(&colliding, b"existing").unwrap();

        let mut suffixes = ["dup", "dup", "fresh"].into_iter();
        let (path, file, suffix) = create_temp_file_with(
            &dir.0,
            || suffixes.next().unwrap().to_owned(),
            |s| format!("item.tmp-{s}"),
        )
        .unwrap();
        drop(file);
        assert_eq!(suffix, "fresh");
        assert_eq!(path, dir.0.join("item.tmp-fresh"));
        assert!(path.is_file());
        assert_eq!(fs::read(&colliding).unwrap(), b"existing");
    }

    #[test]
    fn create_temp_dir_retries_on_already_exists() {
        let dir = TestDir::new();
        let colliding = dir.0.join(".ord-init-dup");
        fs::create_dir(&colliding).unwrap();

        let mut suffixes = ["dup", "fresh"].into_iter();
        let path = create_temp_dir_with(
            &dir.0,
            || suffixes.next().unwrap().to_owned(),
            |s| format!(".ord-init-{s}"),
        )
        .unwrap();
        assert_eq!(path, dir.0.join(".ord-init-fresh"));
        assert!(path.is_dir());
    }
}
