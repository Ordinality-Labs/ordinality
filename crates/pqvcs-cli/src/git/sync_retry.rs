/// Test-only: overrides each index-lock retry sleep in milliseconds in place of
/// `INDEX_LOCK_BACKOFF_MS` when built with debug assertions or `test-utils`.
#[cfg(any(debug_assertions, feature = "test-utils"))]
pub const INDEX_RETRY_DELAY_ENV: &str = "ORD_TEST_INDEX_RETRY_MS";

#[cfg(any(debug_assertions, feature = "test-utils"))]
pub(super) fn index_retry_delay_ms(default_ms: u64, var: Option<&str>) -> u64 {
    var.and_then(|v| v.parse().ok()).unwrap_or(default_ms)
}

/// Waits between index-lock retry attempts in production; unit tests invoke
/// the thread-local hook without sleeping so backoff schedules stay intact.
#[cfg(not(test))]
pub(super) fn wait_for_index_retry(ms: u64) {
    #[cfg(any(debug_assertions, feature = "test-utils"))]
    let ms = index_retry_delay_ms(ms, std::env::var(INDEX_RETRY_DELAY_ENV).ok().as_deref());
    if ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

#[cfg(test)]
type IndexRetryWaitHook = Box<dyn FnMut(u64)>;

#[cfg(test)]
thread_local! {
    pub(super) static INDEX_RETRY_WAIT_HOOK: std::cell::RefCell<Option<IndexRetryWaitHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(super) fn wait_for_index_retry(ms: u64) {
    INDEX_RETRY_WAIT_HOOK.with(|hook| {
        if let Some(callback) = hook.borrow_mut().as_mut() {
            callback(ms);
        }
    });
}
