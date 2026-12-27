//! Test-only thread-local counter of dedicated Windows security handle opens.

use std::cell::Cell;

thread_local! {
    static OPENS: Cell<usize> = const { Cell::new(0) };
}

pub(in crate::repo) fn record() {
    OPENS.with(|count| count.set(count.get().saturating_add(1)));
}

#[doc(hidden)]
pub fn reset() {
    OPENS.with(|count| count.set(0));
}

#[doc(hidden)]
pub fn count() -> usize {
    OPENS.with(Cell::get)
}
