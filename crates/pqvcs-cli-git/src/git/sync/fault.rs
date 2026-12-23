//! Fault-injection hook trait for [`super`] Git export crash-safety testing.
//!
//! Production callers use [`NoopFaultHook`], a zero-sized type whose methods
//! inline to no-ops. Test harnesses and `pqvcs-cli-fault` supply custom
//! [`ExportFaultHook`] implementations via the `*_with_hook` entry points, or
//! register a process-wide hook in the dedicated `ord-fault` binary via
//! [`install_process_hook`].

use std::sync::OnceLock;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;

use crate::git::mapping::Mapping;
use crate::git::refs::GitState;

use super::ExportSummary;

/// Where an [`ExportFaultHook`] is invoked during Git export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Point {
    /// The export marker was written and flushed.
    MarkerWritten,
    /// The Managed_Ref transaction is about to start.
    BeforeRefsTransaction,
    /// The Managed_Ref transaction committed in Git, before its durability barrier.
    BeforeRefsBarrier,
    /// The Managed_Ref transaction committed, before `HEAD` was written.
    RefsWritten,
    /// `HEAD` was written in Git, before its durability barrier.
    BeforeHeadBarrier,
    /// `HEAD` was written, before the index update.
    HeadWritten,
    /// An index rescue Operation was appended.
    RescueRecorded,
    /// The staged tree was captured, before the index reset.
    IndexCaptured,
    /// The replacement index was written and flushed, before the lock.
    IndexReplacementStaged,
    /// The owned index lock was acquired, before the compare-and-swap.
    IndexLockAcquired,
    /// The replacement index was renamed over `.git/index`, before the
    /// owned lock was removed.
    IndexRenamed,
    /// The index update finished, before the export Operation.
    IndexDone,
    /// The export Operation was appended, before marker removal.
    OperationRecorded,
}

impl Point {
    /// The point's kebab-case name (used by `ORD_TEST_FAULT` in `pqvcs-cli-fault`).
    pub fn name(&self) -> &'static str {
        match self {
            Self::MarkerWritten => "marker-written",
            Self::BeforeRefsTransaction => "before-refs-transaction",
            Self::BeforeRefsBarrier => "before-refs-barrier",
            Self::RefsWritten => "refs-written",
            Self::BeforeHeadBarrier => "before-head-barrier",
            Self::HeadWritten => "head-written",
            Self::RescueRecorded => "rescue-recorded",
            Self::IndexCaptured => "index-captured",
            Self::IndexReplacementStaged => "index-replacement-staged",
            Self::IndexLockAcquired => "index-lock-acquired",
            Self::IndexRenamed => "index-renamed",
            Self::IndexDone => "index-done",
            Self::OperationRecorded => "operation-recorded",
        }
    }

    /// The point named `name`, if there is one.
    pub fn from_name(name: &str) -> Option<Self> {
        [
            Self::MarkerWritten,
            Self::BeforeRefsTransaction,
            Self::BeforeRefsBarrier,
            Self::RefsWritten,
            Self::BeforeHeadBarrier,
            Self::HeadWritten,
            Self::RescueRecorded,
            Self::IndexCaptured,
            Self::IndexReplacementStaged,
            Self::IndexLockAcquired,
            Self::IndexRenamed,
            Self::IndexDone,
            Self::OperationRecorded,
        ]
        .into_iter()
        .find(|point| point.name() == name)
    }
}

/// Hook invoked at Git export crash-safety boundaries.
///
/// Production builds use [`NoopFaultHook`], keeping release binaries free of
/// active fault-injection hooks.
pub trait ExportFaultHook {
    /// Called at each export boundary. Return `Err` to stop export there.
    fn hit(&self, _point: Point) -> Result<(), CliError> {
        Ok(())
    }

    /// Whether export should split the Managed_Ref transaction and `HEAD`
    /// update into separate steps so crash boundaries between them can be
    /// exercised.
    fn split_refs_and_head(&self) -> bool {
        false
    }
}

/// Zero-sized default export hook that performs no fault injection.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopFaultHook;

impl ExportFaultHook for NoopFaultHook {
    #[inline(always)]
    fn hit(&self, _point: Point) -> Result<(), CliError> {
        Ok(())
    }

    #[inline(always)]
    fn split_refs_and_head(&self) -> bool {
        false
    }
}

static PROCESS_HOOK: OnceLock<&'static (dyn ExportFaultHook + Send + Sync)> = OnceLock::new();

/// Installs a process-wide [`ExportFaultHook`] for the lifetime of the
/// process. Used by the dedicated `ord-fault` binary in `pqvcs-cli-fault`
/// and isolated child-process tests; release `ord` never calls this.
///
/// Returns `Err` if a process hook was already installed.
pub fn install_process_hook(
    hook: &'static (dyn ExportFaultHook + Send + Sync),
) -> Result<(), &'static str> {
    PROCESS_HOOK
        .set(hook)
        .map_err(|_| "export process fault hook already installed")
}

pub(super) fn installed_process_hook() -> Option<&'static (dyn ExportFaultHook + Send + Sync)> {
    PROCESS_HOOK.get().copied()
}

/// Like [`super::export`], invoking `hook` at each export fault boundary.
pub fn export_with_hook<H: ExportFaultHook + ?Sized>(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    mapping: &Mapping,
    hook: &H,
) -> Result<ExportSummary, CliError> {
    super::export_with_observed_inner(repo, idx, signer, mapping, None, hook)
}

/// Like [`super::export_with_observed`], invoking `hook` at each export fault boundary.
pub fn export_with_observed_and_hook<H: ExportFaultHook + ?Sized>(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    mapping: &Mapping,
    observed: Option<GitState>,
    hook: &H,
) -> Result<ExportSummary, CliError> {
    super::export_with_observed_inner(repo, idx, signer, mapping, observed, hook)
}

/// Like [`super::resume_export`], invoking `hook` at each export fault boundary.
pub fn resume_export_with_hook<H: ExportFaultHook + ?Sized>(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    hook: &H,
) -> Result<(), CliError> {
    super::resume_export_with_policy(repo, idx, signer, false, hook)
}

/// Like [`super::resume_export_for_recovery`], invoking `hook` at each export fault boundary.
pub fn resume_export_for_recovery_with_hook<H: ExportFaultHook + ?Sized>(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    hook: &H,
) -> Result<(), CliError> {
    super::resume_export_with_policy(repo, idx, signer, true, hook)
}

#[cfg(test)]
pub(super) use test_hook::{clear, set};

#[cfg(test)]
pub(super) mod test_hook {
    use std::cell::RefCell;

    use pqvcs_cli_core::error::CliError;
    use pqvcs_kernel::KernelError;

    use super::{ExportFaultHook, Point};

    type Hook = Box<dyn FnMut(&Point) -> bool>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    pub(in crate::git::sync) fn set(hook: impl FnMut(&Point) -> bool + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    pub(in crate::git::sync) fn clear() {
        HOOK.with(|h| *h.borrow_mut() = None);
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub(in crate::git::sync) struct ThreadLocalTestHook;

    impl ExportFaultHook for ThreadLocalTestHook {
        fn hit(&self, point: Point) -> Result<(), CliError> {
            let stop = HOOK.with(|h| h.borrow_mut().as_mut().is_some_and(|f| f(&point)));
            if stop {
                Err(CliError::Kernel(KernelError::InvalidParams(
                    "fault injected",
                )))
            } else {
                Ok(())
            }
        }

        fn split_refs_and_head(&self) -> bool {
            HOOK.with(|h| h.borrow().is_some())
        }
    }
}
