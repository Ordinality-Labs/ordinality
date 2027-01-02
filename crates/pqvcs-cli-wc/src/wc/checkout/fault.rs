//! Fault-injection hooks for [`super`] checkout crash-safety testing.
//!
//! Active only for unit tests and builds with the `fault-injection` feature;
//! normal builds compile to no-op stubs.

#[cfg(any(test, feature = "fault-injection"))]
use std::cell::RefCell;

#[cfg(any(test, feature = "fault-injection"))]
use pqvcs_kernel::KernelError;

use pqvcs_cli_core::error::CliError;

/// Where the hook is called.
#[cfg(any(test, feature = "fault-injection"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Point {
    /// [`super::begin`] wrote and flushed the marker.
    MarkerWritten,
    /// [`super::checkout`] started: the command's Operation is recorded.
    Started,
    /// Just before the disk at this path is looked at again and replaced
    /// or removed. A hook may change the file here.
    BeforeReplace(Vec<u8>),
    /// A staged temporary file or symlink was created and synced, before
    /// renaming it into place.
    TempCreated(Vec<u8>),
    /// A mutation hit access denied or a sharing violation and is about
    /// to wait before retrying.
    RetryWait(Vec<u8>),
    /// A rescue Operation was appended.
    RescueRecorded,
    /// This many paths are finished.
    PathDone(usize),
}

#[cfg(any(test, feature = "fault-injection"))]
type Hook = Box<dyn FnMut(&Point) -> bool>;

#[cfg(any(test, feature = "fault-injection"))]
thread_local! {
    static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
}

/// Installs `hook` for this thread. It returns `true` to stop the command
/// at that point with an error.
#[cfg(any(test, feature = "fault-injection"))]
pub fn set(hook: impl FnMut(&Point) -> bool + 'static) {
    #[cfg(feature = "fault-injection")]
    pqvcs_kernel::sync_policy::disable_test_fsync_bypass_permanently();
    HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
}

/// Removes this thread's hook.
#[cfg(any(test, feature = "fault-injection"))]
pub fn clear() {
    HOOK.with(|h| *h.borrow_mut() = None);
}

#[cfg(any(test, feature = "fault-injection"))]
pub(super) fn hit(point: Point) -> Result<(), CliError> {
    let stop = HOOK.with(|h| h.borrow_mut().as_mut().is_some_and(|f| f(&point)));
    if stop {
        Err(CliError::Kernel(KernelError::InvalidParams(
            "fault injected",
        )))
    } else {
        Ok(())
    }
}

// The fields are only read by the test hook.
#[cfg(not(any(test, feature = "fault-injection")))]
#[allow(dead_code)]
pub(super) enum Point {
    MarkerWritten,
    Started,
    BeforeReplace(Vec<u8>),
    TempCreated(Vec<u8>),
    RetryWait(Vec<u8>),
    RescueRecorded,
    PathDone(usize),
}

#[cfg(not(any(test, feature = "fault-injection")))]
#[inline]
pub(super) fn hit(_point: Point) -> Result<(), CliError> {
    Ok(())
}
