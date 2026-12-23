//! Test/debug-only counter for [`super::TreeCache::flatten`] invocations.

std::thread_local! {
    static FLATTEN_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) fn note_flatten() {
    FLATTEN_COUNT.with(|c| c.set(c.get().saturating_add(1)));
}

/// Resets the test-only [`super::TreeCache::flatten`] counter to zero.
pub fn reset_flatten_count() {
    FLATTEN_COUNT.with(|c| c.set(0));
}

/// Returns the number of [`super::TreeCache::flatten`] calls recorded on the current thread.
pub fn flatten_count() -> usize {
    FLATTEN_COUNT.with(std::cell::Cell::get)
}
