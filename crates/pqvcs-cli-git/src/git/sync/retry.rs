/// Test-only: overrides each index-lock retry sleep in milliseconds in place of
/// `INDEX_LOCK_BACKOFF_MS` when built with debug assertions.
#[cfg(debug_assertions)]
pub const INDEX_RETRY_DELAY_ENV: &str = "ORD_TEST_INDEX_RETRY_MS";

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn index_retry_delay_ms(default_ms: u64, var: Option<&str>) -> u64 {
    var.and_then(|v| v.parse().ok()).unwrap_or(default_ms)
}

/// Waits between index-lock retry attempts in production; unit tests invoke
/// the thread-local hook without sleeping so backoff schedules stay intact.
#[cfg(not(debug_assertions))]
pub(super) fn wait_for_index_retry(ms: u64) {
    if ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

#[cfg(debug_assertions)]
type IndexRetryWaitHook = Box<dyn FnMut(u64)>;

#[cfg(debug_assertions)]
thread_local! {
    #[doc(hidden)]
    pub static INDEX_RETRY_WAIT_HOOK: std::cell::RefCell<Option<IndexRetryWaitHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(debug_assertions)]
pub(super) fn wait_for_index_retry(ms: u64) {
    let handled = INDEX_RETRY_WAIT_HOOK.with(|hook| {
        if let Some(callback) = hook.borrow_mut().as_mut() {
            callback(ms);
            true
        } else {
            false
        }
    });
    if !handled {
        let ms = index_retry_delay_ms(
            ms,
            pqvcs_cli_core::env::var(INDEX_RETRY_DELAY_ENV)
                .ok()
                .as_deref(),
        );
        if ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(ms));
        }
    }
}

pub(super) fn pending_index_for_in_progress(
    resume_reset: Option<crate::git::index::PendingReset>,
    target: &crate::git::index::ResetTarget,
    staged: Option<pqvcs_kernel::git::GitId>,
) -> super::PendingIndex {
    if let Some(pending) = resume_reset {
        super::PendingIndex {
            stage: super::PendingStage::Reset,
            target: Some(pending.target),
            sparse: pending.sparse,
            staged,
        }
    } else {
        super::PendingIndex {
            stage: super::PendingStage::Capture,
            target: Some(target.clone()),
            sparse: Vec::new(),
            staged,
        }
    }
}

pub(super) fn note_index_pending(
    repo: &pqvcs_cli_core::repo::Repo,
    marker: &mut super::Marker,
    stage: super::PendingStage,
    target: Option<crate::git::index::ResetTarget>,
    sparse: Vec<Vec<u8>>,
    staged: Option<pqvcs_kernel::git::GitId>,
) -> Result<(), pqvcs_cli_core::CliError> {
    marker.index = Some(super::PendingIndex {
        stage,
        target,
        sparse,
        staged,
    });
    super::write_marker(repo, marker)?;
    pqvcs_cli_core::stderr::write_line(
        "ord: Git index update is pending because .git/index.lock is held; it will retry at the start of the next command",
    );
    Ok(())
}
