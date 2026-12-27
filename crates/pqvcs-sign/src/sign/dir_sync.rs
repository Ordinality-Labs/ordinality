//! Directory synchronization helper and debug-only fault injection for publish tests.

use std::io;
use std::path::Path;
#[cfg(all(debug_assertions, unix))]
use std::path::PathBuf;

use crate::keys::sync_dir;

#[cfg(not(debug_assertions))]
pub(super) fn sync_dir_for_publish(dir: &Path) -> io::Result<()> {
    sync_dir(dir)
}

#[cfg(debug_assertions)]
pub(super) fn sync_dir_for_publish(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(fault) = take_dir_sync_fault(dir) {
        return match fault {
            DirSyncFault::Open => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "injected directory open failure",
            )),
            DirSyncFault::Flush => Err(io::Error::other("injected directory flush failure")),
        };
    }
    sync_dir(dir)
}

#[cfg(all(debug_assertions, unix))]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirSyncFault {
    Open,
    Flush,
}

#[cfg(all(debug_assertions, unix))]
std::thread_local! {
    static DIR_SYNC_FAULTS: std::cell::RefCell<std::collections::VecDeque<(PathBuf, DirSyncFault)>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

#[cfg(all(debug_assertions, unix))]
#[doc(hidden)]
pub fn fail_next_dir_sync_for_test(dir: impl Into<PathBuf>, fault: DirSyncFault) {
    DIR_SYNC_FAULTS.with(|faults| faults.borrow_mut().push_back((dir.into(), fault)));
}

#[cfg(all(debug_assertions, unix))]
fn take_dir_sync_fault(dir: &Path) -> Option<DirSyncFault> {
    DIR_SYNC_FAULTS.with(|faults| {
        let mut faults = faults.borrow_mut();
        let index = faults.iter().position(|(target, _)| target == dir)?;
        faults.remove(index).map(|(_, fault)| fault)
    })
}
