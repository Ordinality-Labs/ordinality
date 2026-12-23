use std::cell::RefCell;
use std::path::{Path, PathBuf};

thread_local! {
    static FLUSHED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
}

pub(crate) fn record(dir: &Path) {
    FLUSHED.with(|dirs| dirs.borrow_mut().push(dir.to_path_buf()));
}

pub(crate) fn take() -> Vec<PathBuf> {
    FLUSHED.with(|dirs| std::mem::take(&mut *dirs.borrow_mut()))
}
