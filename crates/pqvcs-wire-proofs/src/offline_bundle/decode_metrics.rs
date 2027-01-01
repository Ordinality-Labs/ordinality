//! Thread-local bundle decode counter for regression tests and benchmarks.

use std::cell::Cell;

thread_local! {
    static CHANGE_PROOF_BUNDLE_DECODE_COUNT: Cell<u64> = const { Cell::new(0) };
}

pub(super) fn record_change_proof_bundle_decode() {
    CHANGE_PROOF_BUNDLE_DECODE_COUNT.with(|count| count.set(count.get().saturating_add(1)));
}

/// Total number of `read_change_proof_bundle` invocations on the current thread.
///
/// Used by regression tests and benchmarks to verify that lifecycle callers
/// decode `input.proof_bytes` once instead of twice.
pub fn change_proof_bundle_decode_count() -> u64 {
    CHANGE_PROOF_BUNDLE_DECODE_COUNT.with(Cell::get)
}
