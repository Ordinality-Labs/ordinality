//! Thread-local directory flush recorder for debug and test verification.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

thread_local! {
    static FLUSHED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
}

/// Records that `dir` had a directory flush barrier invoked.
pub fn record(dir: &Path) {
    FLUSHED.with(|dirs| dirs.borrow_mut().push(dir.to_path_buf()));
}

/// Returns and clears all directory paths recorded on the current thread.
pub fn take() -> Vec<PathBuf> {
    FLUSHED.with(|dirs| std::mem::take(&mut *dirs.borrow_mut()))
}
