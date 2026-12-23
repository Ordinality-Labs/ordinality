//! Thread-local Git export fault-injection hook for crash-safety tests.

use std::cell::RefCell;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_git::git::mapping::Mapping;
use pqvcs_cli_git::git::sync::fault::{
    export_with_hook, resume_export_for_recovery_with_hook, resume_export_with_hook,
    ExportFaultHook, Point,
};
use pqvcs_cli_git::git::sync::ExportSummary;
use pqvcs_kernel::KernelError;

type Hook = Box<dyn FnMut(&Point) -> bool>;

thread_local! {
    static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
}

/// Installs `hook` for this thread. Returning `true` stops Git export at that
/// fault boundary with an error.
pub fn set(hook: impl FnMut(&Point) -> bool + 'static) {
    HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
}

/// Removes this thread's Git export fault hook.
pub fn clear() {
    HOOK.with(|h| *h.borrow_mut() = None);
}

/// Git export hook that dispatches to the thread-local closure installed via
/// [`set`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ThreadLocalExportHook;

impl ExportFaultHook for ThreadLocalExportHook {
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

/// Runs [`pqvcs_cli_git::git::sync::export`] with [`ThreadLocalExportHook`].
pub fn export(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    mapping: &Mapping,
) -> Result<ExportSummary, CliError> {
    export_with_hook(repo, idx, signer, mapping, &ThreadLocalExportHook)
}

/// Runs [`pqvcs_cli_git::git::sync::resume_export`] with [`ThreadLocalExportHook`].
pub fn resume_export(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    resume_export_with_hook(repo, idx, signer, &ThreadLocalExportHook)
}

/// Runs [`pqvcs_cli_git::git::sync::resume_export_for_recovery`] with
/// [`ThreadLocalExportHook`].
pub fn resume_export_for_recovery(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    resume_export_for_recovery_with_hook(repo, idx, signer, &ThreadLocalExportHook)
}
