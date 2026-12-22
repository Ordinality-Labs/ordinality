//! The test-only fault-injection hook (design.md, "Testing Strategy"): a
//! closure called at each point below that can stop the command there, as a
//! crash would. Built only for unit tests and with the `fault-injection`
//! feature, which is off by default.

#[cfg(any(test, feature = "fault-injection"))]
mod imp {
    use std::cell::RefCell;

    use pqvcs_kernel::KernelError;

    use crate::error::CliError;

    /// Where the hook is called.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Point {
        /// [`super::super::begin`] wrote and flushed the marker.
        MarkerWritten,
        /// [`super::super::checkout`] started: the command's Operation is recorded.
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

/// Normal builds: the points exist and do nothing.
#[cfg(not(any(test, feature = "fault-injection")))]
mod imp {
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

pub(super) use imp::hit;
#[cfg(not(any(test, feature = "fault-injection")))]
pub(super) use imp::Point;
#[cfg(any(test, feature = "fault-injection"))]
pub use imp::{clear, set, Point};
