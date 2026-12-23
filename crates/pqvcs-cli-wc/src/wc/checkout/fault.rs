//! Fault-injection hook trait for [`super`] checkout crash-safety testing.
//!
//! Production callers use [`NoopFaultHook`], a zero-sized type whose methods
//! inline to no-ops with normal retry backoff. Test harnesses and
//! `pqvcs-cli-fault` supply custom [`CheckoutFaultHook`] implementations via
//! the `*_with_hook` entry points.

use std::time::Duration;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::hash::ObjectId;

use super::{CheckoutReport, WcState};

/// Where a [`CheckoutFaultHook`] is invoked during checkout.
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

/// Hook invoked at checkout crash-safety boundaries.
///
/// Production builds use [`NoopFaultHook`], keeping release binaries free of
/// active fault-injection hooks.
pub trait CheckoutFaultHook {
    /// Called at each checkout boundary. Return `Err` to stop checkout there.
    fn hit(&self, _point: Point) -> Result<(), CliError> {
        Ok(())
    }

    /// Waits between retry attempts when a rename or removal hits access
    /// denied or a sharing violation.
    fn wait_for_retry(&self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// Zero-sized default checkout hook that performs no fault injection and uses
/// production retry backoff.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopFaultHook;

impl CheckoutFaultHook for NoopFaultHook {
    #[inline(always)]
    fn hit(&self, _point: Point) -> Result<(), CliError> {
        Ok(())
    }
}

/// Like [`super::begin`], invoking `hook` at [`Point::MarkerWritten`].
pub fn begin_with_hook<H: CheckoutFaultHook + ?Sized>(
    repo: &Repo,
    from: &ObjectId,
    to: &ObjectId,
    hook: &H,
) -> Result<(), CliError> {
    let marker = super::Marker {
        from: from.clone(),
        to: to.clone(),
        nonce: Some(super::random_hex()?),
        dirty: super::MarkerDirty::Pending,
    };
    super::write_marker(repo, &marker)?;
    hook.hit(Point::MarkerWritten)
}

/// Like [`super::checkout`], invoking `hook` at each checkout fault boundary.
pub fn checkout_with_hook<H: CheckoutFaultHook + ?Sized>(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    from: &ObjectId,
    to: &ObjectId,
    hook: &H,
) -> Result<CheckoutReport, CliError> {
    hook.hit(Point::Started)?;
    let marker = super::read_marker(repo)?;
    super::run(
        repo,
        idx,
        signer.resolve()?,
        from,
        to,
        super::Mode::Normal,
        marker,
        hook,
    )
}

/// Like [`super::resume_report`], invoking `hook` at each checkout boundary.
pub fn resume_report_with_hook<H: CheckoutFaultHook + ?Sized>(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    hook: &H,
) -> Result<Option<CheckoutReport>, CliError> {
    let Some(marker) = super::read_marker(repo)? else {
        return Ok(None);
    };
    let recorded = match idx.current_view().cloned() {
        Some(view) => super::working_copy_tree(repo.store(), &view)? == marker.to,
        None => false,
    };
    if !recorded {
        super::remove_marker(repo)?;
        return Ok(None);
    }
    let from = marker.from.clone();
    let to = marker.to.clone();
    let signer = signer.resolve()?;
    super::run(
        repo,
        idx,
        signer,
        &from,
        &to,
        super::Mode::Resume,
        Some(marker),
        hook,
    )
    .map(Some)
}

/// Like [`super::retry_pending_report`], invoking `hook` at each boundary.
pub fn retry_pending_report_with_hook<H: CheckoutFaultHook + ?Sized>(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    hook: &H,
) -> Result<CheckoutReport, CliError> {
    super::retry_pending_with_state_inner(repo, idx, signer, hook).map(|(report, _)| report)
}

/// Like [`super::retry_pending_with_state`], invoking `hook` at each boundary.
pub fn retry_pending_with_state_and_hook<H: CheckoutFaultHook + ?Sized>(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    hook: &H,
) -> Result<(CheckoutReport, Option<WcState>), CliError> {
    super::retry_pending_with_state_inner(repo, idx, signer, hook)
}

#[cfg(test)]
pub(super) use test_hook::{clear, set};

#[cfg(test)]
pub(super) mod test_hook {
    use std::cell::RefCell;

    use pqvcs_kernel::KernelError;

    use super::{CheckoutFaultHook, Point};
    use pqvcs_cli_core::error::CliError;

    type Hook = Box<dyn FnMut(&Point) -> bool>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    pub(in crate::wc::checkout) fn set(hook: impl FnMut(&Point) -> bool + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    pub(in crate::wc::checkout) fn clear() {
        HOOK.with(|h| *h.borrow_mut() = None);
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub(in crate::wc::checkout) struct ThreadLocalTestHook;

    impl CheckoutFaultHook for ThreadLocalTestHook {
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
}
