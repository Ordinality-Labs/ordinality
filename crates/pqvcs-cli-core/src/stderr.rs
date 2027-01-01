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

type SharedBuffer = Arc<Mutex<Vec<u8>>>;

thread_local! {
    static STDOUT_SINK: RefCell<Option<SharedBuffer>> = const { RefCell::new(None) };
    static STDERR_SINK: RefCell<Option<SharedBuffer>> = const { RefCell::new(None) };
}

/// RAII guard restoring the previous thread-local stdout/stderr sinks on drop.
pub struct StderrGuard {
    previous_stdout: Option<SharedBuffer>,
    restore_stdout: bool,
    previous: Option<SharedBuffer>,
    _not_send: PhantomData<Rc<()>>,
}

impl fmt::Debug for StderrGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StderrGuard").finish_non_exhaustive()
    }
}

impl Drop for StderrGuard {
    fn drop(&mut self) {
        if self.restore_stdout {
            let previous_stdout = self.previous_stdout.take();
            STDOUT_SINK.with(|cell| {
                *cell.borrow_mut() = previous_stdout;
            });
        }
        let previous = self.previous.take();
        STDERR_SINK.with(|cell| {
            *cell.borrow_mut() = previous;
        });
    }
}

/// Binds `buffer` as the calling thread's stderr warning sink until the
/// returned [`StderrGuard`] is dropped.
pub fn bind(buffer: SharedBuffer) -> StderrGuard {
    let previous = STDERR_SINK.with(|cell| cell.borrow_mut().replace(buffer));
    StderrGuard {
        previous_stdout: None,
        restore_stdout: false,
        previous,
        _not_send: PhantomData,
    }
}

/// Binds `stdout` and `stderr` as the calling thread's captured output sinks
/// during in-process CLI execution until the returned [`StderrGuard`] is
/// dropped.
pub fn bind_io(stdout: SharedBuffer, stderr: SharedBuffer) -> StderrGuard {
    let previous_stdout = STDOUT_SINK.with(|cell| cell.borrow_mut().replace(stdout));
    let previous = STDERR_SINK.with(|cell| cell.borrow_mut().replace(stderr));
    StderrGuard {
        previous_stdout,
        restore_stdout: true,
        previous,
        _not_send: PhantomData,
    }
}

/// Returns the calling thread's bound `(stdout, stderr)` capture buffers when
/// running inside an in-process CLI invocation, or `None` for normal process
/// execution.
pub fn captured_buffers() -> Option<(SharedBuffer, SharedBuffer)> {
    let stdout = STDOUT_SINK.with(|cell| cell.borrow().clone())?;
    let stderr = STDERR_SINK.with(|cell| cell.borrow().clone())?;
    Some((stdout, stderr))
}

/// Captures a child process's piped stdout/stderr into the active in-process
/// buffers on background threads.
#[derive(Debug)]
pub struct ChildOutputCapture {
    sinks: (SharedBuffer, SharedBuffer),
    readers: (
        std::thread::JoinHandle<Vec<u8>>,
        std::thread::JoinHandle<Vec<u8>>,
    ),
}

impl ChildOutputCapture {
    /// Starts draining `child`'s piped stdout and stderr into `sinks`.
    pub fn attach(child: &mut std::process::Child, sinks: (SharedBuffer, SharedBuffer)) -> Self {
        let out_pipe = child.stdout.take();
        let err_pipe = child.stderr.take();
        let out_handle = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = out_pipe {
                let _ = std::io::Read::read_to_end(&mut pipe, &mut buf);
            }
            buf
        });
        let err_handle = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = err_pipe {
                let _ = std::io::Read::read_to_end(&mut pipe, &mut buf);
            }
            buf
        });
        Self {
            sinks,
            readers: (out_handle, err_handle),
        }
    }

    /// Joins the reader threads and appends captured bytes into the bound
    /// in-process stdout and stderr buffers.
    pub fn finish(self) {
        if let Ok(bytes) = self.readers.0.join()
            && !bytes.is_empty()
        {
            self.sinks
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(&bytes);
        }
        if let Ok(bytes) = self.readers.1.join()
            && !bytes.is_empty()
        {
            self.sinks
                .1
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(&bytes);
        }
    }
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
