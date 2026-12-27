//! Writing to standard output and standard error without panicking
//! (Requirements 1.5, 16.2).
//!
//! `println!` and `eprintln!` panic when the stream is closed, for example
//! `pqvcs-sign inspect x.pqsig | head -0`. [`outln!`] returns a
//! [`ToolError::Io`] for `<standard output>` instead, which `main` treats as a
//! clean exit when it is a broken pipe; [`errln!`] ignores write errors,
//! because there is nowhere left to report them.

use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::error::ToolError;

/// The path named in errors from writing to standard output.
pub(crate) const STDOUT_PATH: &str = "<standard output>";

/// Writes one line to standard output, or `?`-returns a [`ToolError`].
#[macro_export]
macro_rules! outln {
    ($($arg:tt)*) => {
        $crate::output::write_out(::std::format_args!($($arg)*))?
    };
}

/// Writes one line to standard error, ignoring a closed stream.
#[macro_export]
macro_rules! errln {
    ($($arg:tt)*) => {
        $crate::output::write_err(::std::format_args!($($arg)*))
    };
}

/// How a command formats its standard output and non-fatal notices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputMode {
    /// Human-readable aligned text (the default).
    #[default]
    Human,
    /// One minified `ordinality.sign.v1` JSON envelope per invocation.
    Json,
    /// Suppress standard output on success; keep standard error on failure.
    Quiet,
}

impl OutputMode {
    /// Whether the command is emitting structured JSON envelopes.
    pub fn is_json(self) -> bool {
        matches!(self, Self::Json)
    }
}

/// Flush threshold for [`BatchOut`] (8 KiB).
#[doc(hidden)]
pub const BATCH_FLUSH_THRESHOLD: usize = 8 * 1024;

/// Formats `args` followed by a newline into a single contiguous buffer so
/// callers can emit one `write_all` syscall.
fn format_line(args: fmt::Arguments<'_>) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(128);
    buf.write_fmt(args)?;
    buf.push(b'\n');
    Ok(buf)
}

/// One line to standard output.
pub(crate) fn write_out(args: fmt::Arguments<'_>) -> Result<(), ToolError> {
    let buf = format_line(args).map_err(stdout_error)?;
    let mut out = io::stdout().lock();
    out.write_all(&buf).map_err(stdout_error)
}

/// Writes pre-formatted text to standard output without appending a newline.
pub(crate) fn write_raw_out(text: &str) -> Result<(), ToolError> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes()).map_err(stdout_error)
}

/// One line to standard error; errors are ignored.
pub(crate) fn write_err(args: fmt::Arguments<'_>) {
    if let Ok(buf) = format_line(args) {
        let mut err = io::stderr().lock();
        let _ = err.write_all(&buf);
    }
}

#[cfg(debug_assertions)]
#[doc(hidden)]
#[derive(Clone)]
pub struct TestWriter(std::sync::Arc<std::sync::Mutex<Box<dyn Write + Send>>>);

#[cfg(debug_assertions)]
impl TestWriter {
    #[doc(hidden)]
    pub fn new(inner: std::sync::Arc<std::sync::Mutex<Box<dyn Write + Send>>>) -> Self {
        Self(inner)
    }
}

#[cfg(debug_assertions)]
impl fmt::Debug for TestWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TestWriter(..)")
    }
}

/// Standard output for a command that works through a batch, such as `sign`.
/// Lines are buffered in memory and flushed to standard output when the buffer
/// reaches [`BATCH_FLUSH_THRESHOLD`], on [`BatchOut::finish`], and on [`Drop`].
/// After the first failed write it prints nothing more and keeps the error,
/// so a closed pipe never stops the work half-way; [`BatchOut::finish`]
/// returns that error once the work is done.
#[derive(Debug, Default)]
pub struct BatchOut {
    buf: Vec<u8>,
    error: Option<ToolError>,
    #[cfg(debug_assertions)]
    writer: Option<TestWriter>,
}

impl BatchOut {
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn with_writer(writer: TestWriter) -> Self {
        Self {
            buf: Vec::new(),
            error: None,
            writer: Some(writer),
        }
    }

    /// One line to standard output, unless an earlier write failed.
    pub fn line(&mut self, args: fmt::Arguments<'_>) {
        if self.error.is_some() {
            return;
        }
        let start = self.buf.len();
        if let Err(e) = self.buf.write_fmt(args) {
            self.buf.truncate(start);
            self.error = Some(stdout_error(e));
            return;
        }
        self.buf.push(b'\n');
        if self.buf.len() >= BATCH_FLUSH_THRESHOLD {
            self.flush_buffer();
        }
    }

    /// Flushes any buffered lines and returns the first failed write, if any.
    pub fn finish(mut self) -> Result<(), ToolError> {
        self.flush_buffer();
        self.error.take().map_or(Ok(()), Err)
    }

    fn flush_buffer(&mut self) {
        if self.buf.is_empty() || self.error.is_some() {
            return;
        }
        let result = self.write_bytes(&self.buf);
        self.buf.clear();
        if let Err(e) = result {
            self.error = Some(stdout_error(e));
        }
    }

    fn write_bytes(&self, bytes: &[u8]) -> io::Result<()> {
        #[cfg(debug_assertions)]
        if let Some(writer) = &self.writer {
            return writer
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .write_all(bytes);
        }
        let mut out = io::stdout().lock();
        out.write_all(bytes)
    }
}

impl Drop for BatchOut {
    fn drop(&mut self) {
        self.flush_buffer();
    }
}

/// A failed write to standard output as a [`ToolError`].
pub(crate) fn stdout_error(source: io::Error) -> ToolError {
    ToolError::Io {
        path: PathBuf::from(STDOUT_PATH),
        source,
    }
}

/// Whether `e` is a write to a standard output whose reader has gone away,
/// which ends the command cleanly.
#[doc(hidden)]
pub fn is_closed_stdout(e: &ToolError) -> bool {
    matches!(
        e,
        ToolError::Io { path, source }
            if path.as_path() == Path::new(STDOUT_PATH)
                && source.kind() == io::ErrorKind::BrokenPipe
    )
}
