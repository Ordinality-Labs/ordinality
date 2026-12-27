//! Staging guards for batched checkout writes.

use std::collections::VecDeque;
use std::path::PathBuf;

use super::{PendingSync, Staged};

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub enum PreparedWrite {
    Skip,
    Leave,
    Unmat(Vec<u8>),
    Pending(&'static [u8]),
    Staged {
        abs: PathBuf,
        staged: Staged,
        pending_sync: PendingSync,
    },
}

impl PreparedWrite {
    #[doc(hidden)]
    pub fn cleanup(&mut self) {
        if let Self::Staged {
            staged,
            pending_sync,
            ..
        } = self
        {
            drop(std::mem::take(pending_sync));
            staged.cleanup();
        }
    }
}

pub(super) struct BatchGuard(pub(super) VecDeque<PreparedWrite>);

impl Drop for BatchGuard {
    fn drop(&mut self) {
        for item in &mut self.0 {
            item.cleanup();
        }
    }
}
