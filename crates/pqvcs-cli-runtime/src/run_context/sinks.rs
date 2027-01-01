//! In-memory and stdio output sinks for [`super::RunContext`].

use std::io::{self, Write};
use std::sync::{Arc, Mutex};

/// Shared in-memory byte buffer used by [`super::RunContext`] to capture
/// stdout or stderr during in-process execution.
#[derive(Debug, Clone, Default)]
pub struct OutputBuffer {
    bytes: Arc<Mutex<Vec<u8>>>,
}

impl OutputBuffer {
    /// Creates an empty capture buffer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Wraps a caller-supplied shared byte buffer.
    pub fn from_shared(bytes: Arc<Mutex<Vec<u8>>>) -> Self {
        Self { bytes }
    }

    /// Returns a cloned handle to the underlying shared capture buffer.
    pub fn shared_buffer(&self) -> Arc<Mutex<Vec<u8>>> {
        Arc::clone(&self.bytes)
    }

    /// Drains and returns all captured bytes.
    pub fn take_bytes(&self) -> Vec<u8> {
        match self.bytes.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        }
    }

    pub(crate) fn append(&self, data: &[u8]) {
        match self.bytes.lock() {
            Ok(mut guard) => guard.extend_from_slice(data),
            Err(poisoned) => poisoned.into_inner().extend_from_slice(data),
        }
    }
}

impl PartialEq for OutputBuffer {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.bytes, &other.bytes)
    }
}

impl Eq for OutputBuffer {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum OutputSink {
    Stdout,
    Stderr,
    Buffer(OutputBuffer),
}

impl OutputSink {
    pub(super) fn write_all_and_flush(&self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Stdout => {
                let mut out = io::stdout().lock();
                out.write_all(bytes).and_then(|()| out.flush())
            }
            Self::Stderr => {
                let mut err = io::stderr().lock();
                err.write_all(bytes).and_then(|()| err.flush())
            }
            Self::Buffer(buf) => {
                buf.append(bytes);
                Ok(())
            }
        }
    }
}

/// [`io::Write`] adapter targeting a [`super::RunContext`] stdout or stderr sink.
#[derive(Debug, Clone)]
pub struct SinkWriter {
    pub(super) sink: OutputSink,
}

impl Write for SinkWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &self.sink {
            OutputSink::Stdout => io::stdout().lock().write(buf),
            OutputSink::Stderr => io::stderr().lock().write(buf),
            OutputSink::Buffer(buffer) => {
                buffer.append(buf);
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &self.sink {
            OutputSink::Stdout => io::stdout().lock().flush(),
            OutputSink::Stderr => io::stderr().lock().flush(),
            OutputSink::Buffer(_) => Ok(()),
        }
    }
}
