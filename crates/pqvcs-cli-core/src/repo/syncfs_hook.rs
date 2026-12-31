//! Debug-only test hook tracking and injecting `syncfs(2)` errors in
//! [`super::try_syncfs_dir`].

use std::cell::RefCell;

/// Raw `ENOSYS` errno value for injecting unsupported-`syncfs` fallback in tests.
pub const ENOSYS: i32 = rustix::io::Errno::NOSYS.raw_os_error();
/// Raw `EPERM` errno value for injecting sandboxed-`syncfs` fallback in tests.
pub const EPERM: i32 = rustix::io::Errno::PERM.raw_os_error();
/// Raw `EIO` errno value for injecting real I/O failure propagation in tests.
pub const EIO: i32 = rustix::io::Errno::IO.raw_os_error();

#[derive(Default)]
struct State {
    calls: usize,
    fail_errno: Option<i32>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

/// Resets the hook state for the current thread.
pub fn reset() {
    STATE.with(|s| *s.borrow_mut() = State::default());
}

/// Injects `errno` on the next `syncfs(2)` call on this thread.
pub fn fail_with_errno(errno: i32) {
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        state.calls = 0;
        state.fail_errno = Some(errno);
    });
}

/// Returns and resets the number of `syncfs(2)` calls observed on this thread.
pub fn take_count() -> usize {
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        let calls = state.calls;
        state.calls = 0;
        state.fail_errno = None;
        calls
    })
}

pub(super) fn before_call() -> Result<(), rustix::io::Errno> {
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        state.calls = state.calls.saturating_add(1);
        if let Some(code) = state.fail_errno.take() {
            return Err(rustix::io::Errno::from_raw_os_error(code));
        }
        Ok(())
    })
}
