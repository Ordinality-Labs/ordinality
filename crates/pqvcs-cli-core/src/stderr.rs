//! Thread-local stderr warning sink for in-process CLI execution.
//!
//! Domain crates (`pqvcs-cli-core`, `pqvcs-cli-wc`, `pqvcs-cli-git`) emit
//! diagnostic warnings without taking a CLI `RunContext`. When the CLI runs
//! in-process, [`bind`] installs the calling thread's captured stderr buffer
//! via a RAII [`StderrGuard`]; outside an in-process run, [`write_line`]
//! writes directly to process stderr.

use std::cell::RefCell;
use std::fmt;
use std::marker::PhantomData;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

thread_local! {
    static STDERR_SINK: RefCell<Option<Arc<Mutex<Vec<u8>>>>> = const { RefCell::new(None) };
}

/// RAII guard restoring the previous thread-local stderr sink on drop.
pub struct StderrGuard {
    previous: Option<Arc<Mutex<Vec<u8>>>>,
    _not_send: PhantomData<Rc<()>>,
}

impl fmt::Debug for StderrGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StderrGuard").finish_non_exhaustive()
    }
}

impl Drop for StderrGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        STDERR_SINK.with(|cell| {
            *cell.borrow_mut() = previous;
        });
    }
}

/// Binds `buffer` as the calling thread's stderr warning sink until the
/// returned [`StderrGuard`] is dropped.
pub fn bind(buffer: Arc<Mutex<Vec<u8>>>) -> StderrGuard {
    let previous = STDERR_SINK.with(|cell| cell.borrow_mut().replace(buffer));
    StderrGuard {
        previous,
        _not_send: PhantomData,
    }
}

/// Returns `true` when the calling thread has an active in-process stderr
/// capture buffer bound via [`bind`].
pub fn is_bound() -> bool {
    STDERR_SINK.with(|cell| cell.borrow().is_some())
}

/// Writes `line` followed by a newline to the calling thread's bound stderr
/// buffer, or to process stderr when no buffer is bound.
pub fn write_line(line: &str) {
    let wrote = STDERR_SINK.with(|cell| {
        if let Some(buf) = cell.borrow().as_ref() {
            let mut guard = buf.lock().unwrap_or_else(|e| e.into_inner());
            guard.extend_from_slice(line.as_bytes());
            guard.push(b'\n');
            true
        } else {
            false
        }
    });
    if !wrote {
        eprintln!("{line}");
    }
}
