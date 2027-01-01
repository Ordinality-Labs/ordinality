//! Test-only hook for counting and injecting failures into `syncfs_dir`,
//! thread-local so unit tests can run in parallel.

use std::cell::RefCell;
use std::io;

#[derive(Default)]
struct State {
    calls: usize,
    fail_on_call: Option<(usize, Option<i32>)>,
    wave_limits: Option<(usize, usize)>,
    on_call: Option<Box<dyn FnMut(usize)>>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

#[doc(hidden)]
pub fn reset() {
    STATE.with(|s| *s.borrow_mut() = State::default());
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn set_on_call<F>(callback: F)
where
    F: FnMut(usize) + 'static,
{
    STATE.with(|s| {
        s.borrow_mut().on_call = Some(Box::new(callback));
    });
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn set_wave_limits(limits: Option<(usize, usize)>) {
    STATE.with(|s| {
        s.borrow_mut().wave_limits = limits;
    });
}

pub(super) fn wave_limits() -> Option<(usize, usize)> {
    STATE.with(|s| s.borrow().wave_limits)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn fail_on_call(call_index: usize) {
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        state.calls = 0;
        state.fail_on_call = Some((call_index, None));
    });
}

#[doc(hidden)]
pub fn fail_on_call_errno(call_index: usize, errno: i32) {
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        state.calls = 0;
        state.fail_on_call = Some((call_index, Some(errno)));
    });
}

#[doc(hidden)]
pub fn take_count() -> usize {
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        let calls = state.calls;
        state.calls = 0;
        state.fail_on_call = None;
        state.on_call = None;
        calls
    })
}

pub(super) fn before_call() -> io::Result<()> {
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        let current = state.calls;
        state.calls = state.calls.saturating_add(1);
        if let Some(callback) = state.on_call.as_mut() {
            callback(current);
        }
        if let Some((target, errno)) = state.fail_on_call
            && target == current
        {
            state.fail_on_call = None;
            return match errno {
                Some(code) => Err(io::Error::from_raw_os_error(code)),
                None => Err(io::Error::other("injected syncfs failure")),
            };
        }
        Ok(())
    })
}
