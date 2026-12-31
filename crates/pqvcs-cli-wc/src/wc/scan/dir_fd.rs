//! Cross-platform parent-directory FD anchors and bounded FD retention for
//! working-copy scans.
//!
//! On Unix, [`DirAnchor`] and [`OwnedDirAnchor`] carry an optional parent
//! directory descriptor and child entry name so child directory, regular-file,
//! and symlink operations stay anchored via `openat` / `readlinkat`. On
//! non-Unix platforms all types in this module are zero-sized no-ops.

use std::ffi::OsStr;
#[cfg(unix)]
use std::ffi::OsString;
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
#[cfg(unix)]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(unix)]
use std::sync::Arc;

/// Default cap on distinct directory descriptors retained across queued parallel
/// work items and deferred dirty events so low `RLIMIT_NOFILE` environments
/// never exhaust descriptors.
#[cfg(unix)]
pub(super) const PARALLEL_RETAINED_FD_BUDGET: usize = 64;

#[cfg(all(test, unix))]
std::thread_local! {
    static RETAINED_FD_BUDGET_OVERRIDE: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
    static LAST_SCAN_PEAK_RETAINED_FDS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[cfg(all(test, unix))]
pub(super) fn set_retained_fd_budget_override(limit: Option<usize>) {
    RETAINED_FD_BUDGET_OVERRIDE.with(|c| c.set(limit));
}

#[cfg(all(test, unix))]
pub(super) fn record_peak_retained_fds(peak: usize) {
    LAST_SCAN_PEAK_RETAINED_FDS.with(|c| c.set(peak));
}

#[cfg(all(test, unix))]
pub(super) fn last_scan_peak_retained_fds() -> usize {
    LAST_SCAN_PEAK_RETAINED_FDS.with(std::cell::Cell::get)
}

#[cfg(unix)]
fn active_retained_fd_budget() -> usize {
    #[cfg(test)]
    if let Some(limit) = RETAINED_FD_BUDGET_OVERRIDE.with(std::cell::Cell::get) {
        return limit;
    }
    PARALLEL_RETAINED_FD_BUDGET
}

/// Borrowed parent-directory FD and child name for `openat` / `readlinkat`.
#[derive(Clone, Copy)]
pub(super) struct DirAnchor<'a> {
    #[cfg(unix)]
    inner: Option<(BorrowedFd<'a>, &'a OsStr)>,
    #[cfg(not(unix))]
    _marker: std::marker::PhantomData<&'a OsStr>,
}

impl<'a> DirAnchor<'a> {
    pub(super) const fn none() -> Self {
        Self {
            #[cfg(unix)]
            inner: None,
            #[cfg(not(unix))]
            _marker: std::marker::PhantomData,
        }
    }

    #[cfg(unix)]
    pub(super) fn new(fd: Option<BorrowedFd<'a>>, name: &'a OsStr) -> Self {
        Self {
            inner: fd.map(|f| (f, name)),
        }
    }

    #[cfg(unix)]
    pub(super) fn parts(self) -> Option<(BorrowedFd<'a>, &'a OsStr)> {
        self.inner
    }
}

/// A directory descriptor retained in queued parallel work items or deferred
/// dirty events, releasing its slot in [`DirFdBudget`] when the last `Arc`
/// reference drops.
#[cfg(unix)]
pub(super) struct RetainedDirFd {
    fd: OwnedFd,
    active: Arc<AtomicUsize>,
}

#[cfg(unix)]
impl AsFd for RetainedDirFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

#[cfg(unix)]
impl Drop for RetainedDirFd {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Shared retained directory handle carried by `WorkItem::Chunk`.
#[derive(Clone)]
pub(super) struct SharedDirFd {
    #[cfg(unix)]
    inner: Option<Arc<RetainedDirFd>>,
}

/// Owned parent-directory FD and child name carried by `WorkItem::Dir`,
/// `WalkEvent::DirtyFile`, and `WalkEvent::DirtySymlink`.
pub(super) struct OwnedDirAnchor {
    #[cfg(unix)]
    inner: Option<(Arc<RetainedDirFd>, OsString)>,
}

impl OwnedDirAnchor {
    pub(super) fn none() -> Self {
        Self {
            #[cfg(unix)]
            inner: None,
        }
    }

    pub(super) fn as_anchor(&self) -> DirAnchor<'_> {
        #[cfg(unix)]
        {
            DirAnchor {
                inner: self
                    .inner
                    .as_ref()
                    .map(|(fd, name)| (fd.as_fd(), name.as_os_str())),
            }
        }
        #[cfg(not(unix))]
        {
            DirAnchor::none()
        }
    }

    /// Explicitly drops any retained directory descriptor on Unix (no-op on
    /// non-Unix targets without triggering `clippy::drop_non_drop`).
    pub(super) fn release(self) {}
}

/// Bounded accounting for distinct retained [`RetainedDirFd`] handles in a
/// parallel scan.
pub(super) struct DirFdBudget {
    #[cfg(unix)]
    active: Arc<AtomicUsize>,
    #[cfg(all(test, unix))]
    peak: AtomicUsize,
    #[cfg(unix)]
    limit: usize,
}

impl DirFdBudget {
    pub(super) fn new() -> Self {
        Self {
            #[cfg(unix)]
            active: Arc::new(AtomicUsize::new(0)),
            #[cfg(all(test, unix))]
            peak: AtomicUsize::new(0),
            #[cfg(unix)]
            limit: active_retained_fd_budget(),
        }
    }

    #[cfg(unix)]
    fn try_retain(&self, fd: OwnedFd) -> Result<Arc<RetainedDirFd>, OwnedFd> {
        let mut current = self.active.load(Ordering::Relaxed);
        loop {
            if current >= self.limit {
                return Err(fd);
            }
            let next = current.saturating_add(1);
            match self.active.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    #[cfg(test)]
                    self.peak.fetch_max(next, Ordering::Relaxed);
                    return Ok(Arc::new(RetainedDirFd {
                        fd,
                        active: Arc::clone(&self.active),
                    }));
                }
                Err(observed) => current = observed,
            }
        }
    }

    #[cfg(all(test, unix))]
    pub(super) fn peak(&self) -> usize {
        self.peak.load(Ordering::Relaxed)
    }
}

/// Per-directory FD holder used by parallel workers. Keeps an unbudgeted local
/// `OwnedFd` while scanning the directory and promotes it to a shared
/// `Arc<RetainedDirFd>` at most once if a child work item or deferred dirty
/// event needs to retain it.
pub(super) struct DirFdSlot {
    #[cfg(unix)]
    local: Option<OwnedFd>,
    #[cfg(unix)]
    retained: Option<Arc<RetainedDirFd>>,
    #[cfg(unix)]
    budget_denied: bool,
}

impl DirFdSlot {
    pub(super) fn new(#[cfg(unix)] fd: Option<OwnedFd>) -> Self {
        Self {
            #[cfg(unix)]
            local: fd,
            #[cfg(unix)]
            retained: None,
            #[cfg(unix)]
            budget_denied: false,
        }
    }

    #[cfg(test)]
    pub(super) fn empty() -> Self {
        Self::new(
            #[cfg(unix)]
            None,
        )
    }

    pub(super) fn from_retained(fd: SharedDirFd) -> Self {
        #[cfg(not(unix))]
        let _ = fd;
        Self {
            #[cfg(unix)]
            local: None,
            #[cfg(unix)]
            retained: fd.inner,
            #[cfg(unix)]
            budget_denied: false,
        }
    }

    #[cfg(unix)]
    pub(super) fn as_fd(&self) -> Option<BorrowedFd<'_>> {
        self.retained
            .as_deref()
            .map(AsFd::as_fd)
            .or_else(|| self.local.as_ref().map(AsFd::as_fd))
    }

    pub(super) fn anchor<'a>(&'a self, name: &'a OsStr) -> DirAnchor<'a> {
        #[cfg(unix)]
        {
            DirAnchor::new(self.as_fd(), name)
        }
        #[cfg(not(unix))]
        {
            let _ = name;
            DirAnchor::none()
        }
    }

    pub(super) fn retain(&mut self, budget: &DirFdBudget) -> SharedDirFd {
        #[cfg(unix)]
        {
            if let Some(retained) = &self.retained {
                return SharedDirFd {
                    inner: Some(Arc::clone(retained)),
                };
            }
            if self.budget_denied {
                return SharedDirFd { inner: None };
            }
            let Some(fd) = self.local.take() else {
                return SharedDirFd { inner: None };
            };
            match budget.try_retain(fd) {
                Ok(arc) => {
                    self.retained = Some(Arc::clone(&arc));
                    SharedDirFd { inner: Some(arc) }
                }
                Err(fd) => {
                    self.local = Some(fd);
                    self.budget_denied = true;
                    SharedDirFd { inner: None }
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = budget;
            SharedDirFd {}
        }
    }

    pub(super) fn retain_anchor(&mut self, budget: &DirFdBudget, name: &OsStr) -> OwnedDirAnchor {
        #[cfg(unix)]
        {
            let fd = self.retain(budget).inner;
            OwnedDirAnchor {
                inner: fd.map(|f| (f, name.to_os_string())),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (budget, name);
            OwnedDirAnchor::none()
        }
    }

    /// Explicitly drops any held directory descriptor on Unix (no-op on
    /// non-Unix targets without triggering `clippy::drop_non_drop`).
    pub(super) fn release(self) {}
}
