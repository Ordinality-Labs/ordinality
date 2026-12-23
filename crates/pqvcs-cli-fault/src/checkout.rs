//! Thread-local checkout fault-injection hook for crash-safety tests.

use std::cell::RefCell;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_wc::wc::checkout::fault::{
    begin_with_hook, checkout_with_hook, resume_report_with_hook, retry_pending_report_with_hook,
    CheckoutFaultHook, Point,
};
use pqvcs_cli_wc::wc::checkout::CheckoutReport;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::KernelError;

type Hook = Box<dyn FnMut(&Point) -> bool>;

thread_local! {
    static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
}

/// Installs `hook` for this thread. Returning `true` stops checkout at that
/// fault boundary with an error.
pub fn set(hook: impl FnMut(&Point) -> bool + 'static) {
    HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
}

/// Removes this thread's checkout fault hook.
pub fn clear() {
    HOOK.with(|h| *h.borrow_mut() = None);
}

/// Checkout hook that dispatches to the thread-local closure installed via
/// [`set`] and skips wall-clock retry backoff delays.
#[derive(Debug, Default, Clone, Copy)]
pub struct ThreadLocalCheckoutHook;

impl CheckoutFaultHook for ThreadLocalCheckoutHook {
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

    fn wait_for_retry(&self, _ms: u64) {}
}

/// Runs [`pqvcs_cli_wc::wc::checkout::begin`] with [`ThreadLocalCheckoutHook`].
pub fn begin(repo: &Repo, from: &ObjectId, to: &ObjectId) -> Result<(), CliError> {
    begin_with_hook(repo, from, to, &ThreadLocalCheckoutHook)
}

/// Runs [`pqvcs_cli_wc::wc::checkout::checkout`] with [`ThreadLocalCheckoutHook`].
pub fn checkout(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    from: &ObjectId,
    to: &ObjectId,
) -> Result<CheckoutReport, CliError> {
    checkout_with_hook(repo, idx, signer, from, to, &ThreadLocalCheckoutHook)
}

/// Runs [`pqvcs_cli_wc::wc::checkout::resume_report`] with [`ThreadLocalCheckoutHook`].
pub fn resume_report(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<Option<CheckoutReport>, CliError> {
    resume_report_with_hook(repo, idx, signer, &ThreadLocalCheckoutHook)
}

/// Runs [`pqvcs_cli_wc::wc::checkout::retry_pending_report`] with [`ThreadLocalCheckoutHook`].
pub fn retry_pending_report(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<CheckoutReport, CliError> {
    retry_pending_report_with_hook(repo, idx, signer, &ThreadLocalCheckoutHook)
}
