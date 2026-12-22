//! Fault-injection hooks for checkout crash-recovery testing.

#[cfg(any(test, feature = "fault-injection"))]
mod inner {
    use std::cell::RefCell;

    use pqvcs_kernel::KernelError;

    use crate::error::CliError;

    /// Where the hook is called.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Point {
        /// [`crate::wc::checkout::begin`] wrote and flushed the marker.
        MarkerWritten,
        /// [`crate::wc::checkout::checkout`] started: the command's Operation is recorded.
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

    type Hook = Box<dyn FnMut(&Point) -> bool>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Installs `hook` for this thread. It returns `true` to stop the command
    /// at that point with an error.
    pub fn set(hook: impl FnMut(&Point) -> bool + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    /// Removes this thread's hook.
    pub fn clear() {
        HOOK.with(|h| *h.borrow_mut() = None);
    }

    pub(in crate::wc::checkout) fn hit(point: Point) -> Result<(), CliError> {
        let stop = HOOK.with(|h| h.borrow_mut().as_mut().is_some_and(|f| f(&point)));
        if stop {
            Err(CliError::Kernel(KernelError::InvalidParams(
                "fault injected",
            )))
        } else {
            Ok(())
        }
    }
}

#[cfg(not(any(test, feature = "fault-injection")))]
mod inner {
    use crate::error::CliError;

    // The fields are only read by the test hook.
    #[allow(dead_code)]
    pub(in crate::wc::checkout) enum Point {
        MarkerWritten,
        Started,
        BeforeReplace(Vec<u8>),
        TempCreated(Vec<u8>),
        RetryWait(Vec<u8>),
        RescueRecorded,
        PathDone(usize),
    }

    #[inline]
    pub(in crate::wc::checkout) fn hit(_point: Point) -> Result<(), CliError> {
        Ok(())
    }
}

pub(super) use inner::hit;
#[cfg(not(any(test, feature = "fault-injection")))]
pub(super) use inner::Point;
#[cfg(any(test, feature = "fault-injection"))]
pub use inner::{clear, set, Point};
