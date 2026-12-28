//! Unique temporary file creation with cached process ID for [`FsStore`](super::FsStore).

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use super::TEMP_PREFIX;

/// Distinguishes temporary files made by one process.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Cached process ID so temporary file creation avoids per-object `getpid` syscalls.
static CACHED_PID: OnceLock<u32> = OnceLock::new();

const MAX_TEMP_ATTEMPTS: u32 = 1_000;

pub(super) fn cached_pid() -> u32 {
    *CACHED_PID.get_or_init(std::process::id)
}

/// Creates a new, uniquely named temporary file in `dir`.
#[doc(hidden)]
pub fn create_temp(dir: &Path) -> io::Result<(PathBuf, File)> {
    create_temp_with(dir, |path| {
        OpenOptions::new().write(true).create_new(true).open(path)
    })
}

#[doc(hidden)]
pub fn create_temp_with(
    dir: &Path,
    open: impl Fn(&Path) -> io::Result<File>,
) -> io::Result<(PathBuf, File)> {
    let pid = cached_pid();
    let mut attempts: u32 = 0;
    loop {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("{TEMP_PREFIX}{pid}-{n}"));
        attempts = attempts.saturating_add(1);
        match open(&path) {
            // Left over from an earlier process with the same pid: try the next name.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempts < MAX_TEMP_ATTEMPTS => {}
            Ok(f) => return Ok((path, f)),
            Err(e) => return Err(e),
        }
    }
}
