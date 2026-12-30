//! Writing to standard output and standard error without panicking
//! (Requirements 1.5, 16.2).
//!
//! `println!` and `eprintln!` panic when the stream is closed, for example
//! `pqvcs-sign inspect x.pqsig | head -0`. [`outln!`] returns a
//! [`ToolError::Io`] for `<standard output>` instead, which `main` treats as a
//! clean exit when it is a broken pipe; [`errln!`] ignores write errors,
//! because there is nowhere left to report them.

#[cfg(test)]
use std::ffi::OsString;
use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::error::ToolError;
#[cfg(test)]
use crate::style::resolve_stdio_colors_with_env_and_tty;
use crate::style::{resolve_stdio_colors, ColorChoice, SignStyle};

/// The path named in errors from writing to standard output.
pub const STDOUT_PATH: &str = "<standard output>";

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
pub enum OutputFormat {
    /// Human-readable aligned text (the default).
    #[default]
    Human,
    /// One minified `ordinality.sign.v1` JSON envelope per invocation.
    Json,
    /// Suppress standard output on success; keep standard error on failure.
    Quiet,
}

/// Resolved output format and independent stdout/stderr ANSI color state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OutputMode {
    format: OutputFormat,
    stdout_color: bool,
    stderr_color: bool,
}

impl OutputMode {
    /// Plain human-readable output with color disabled on both streams.
    pub const HUMAN: Self = Self {
        format: OutputFormat::Human,
        stdout_color: false,
        stderr_color: false,
    };

    /// Structured JSON output with color disabled on both streams.
    pub const JSON: Self = Self {
        format: OutputFormat::Json,
        stdout_color: false,
        stderr_color: false,
    };

    /// Quiet output with color disabled on both streams.
    pub const QUIET: Self = Self {
        format: OutputFormat::Quiet,
        stdout_color: false,
        stderr_color: false,
    };

    /// Creates a human-readable [`OutputMode`] with explicit stream color flags.
    pub const fn human(stdout_color: bool, stderr_color: bool) -> Self {
        Self {
            format: OutputFormat::Human,
            stdout_color,
            stderr_color,
        }
    }

    /// Creates a quiet [`OutputMode`] with an explicit stderr color flag.
    pub const fn quiet(stderr_color: bool) -> Self {
        Self {
            format: OutputFormat::Quiet,
            stdout_color: false,
            stderr_color,
        }
    }

    /// Resolves the output format and independent stdout/stderr color flags
    /// once per invocation against the process environment and terminal state.
    pub(crate) fn resolve(json: bool, quiet: bool, color: ColorChoice) -> Self {
        if json {
            return Self::JSON;
        }
        let (stdout_color, stderr_color) = resolve_stdio_colors(color, false);
        if quiet {
            Self::quiet(stderr_color)
        } else {
            Self::human(stdout_color, stderr_color)
        }
    }

    /// Resolves the output format and independent stdout/stderr color flags
    /// using caller-supplied environment and terminal probes.
    #[cfg(test)]
    pub(crate) fn resolve_with_env_and_tty(
        json: bool,
        quiet: bool,
        color: ColorChoice,
        env: impl Fn(&str) -> Option<OsString>,
        stdout_is_tty: impl FnOnce() -> bool,
        stderr_is_tty: impl FnOnce() -> bool,
    ) -> Self {
        if json {
            return Self::JSON;
        }
        let (stdout_color, stderr_color) =
            resolve_stdio_colors_with_env_and_tty(color, false, env, stdout_is_tty, stderr_is_tty);
        if quiet {
            Self::quiet(stderr_color)
        } else {
            Self::human(stdout_color, stderr_color)
        }
    }

    /// Returns the active output format (`Human`, `Json`, or `Quiet`).
    pub const fn format(self) -> OutputFormat {
        self.format
    }

    /// Whether the command is emitting structured JSON envelopes.
    pub const fn is_json(self) -> bool {
        matches!(self.format, OutputFormat::Json)
    }

    /// Whether the command is emitting human-readable text.
    pub const fn is_human(self) -> bool {
        matches!(self.format, OutputFormat::Human)
    }

    /// Returns a [`SignStyle`] configured for standard output.
    pub(crate) const fn stdout_style(self) -> SignStyle {
        SignStyle::new(self.stdout_color)
    }

    /// Returns a [`SignStyle`] configured for standard error.
    pub(crate) const fn stderr_style(self) -> SignStyle {
        SignStyle::new(self.stderr_color)
    }
}

/// Flush threshold for [`BatchOut`] (8 KiB).
const BATCH_FLUSH_THRESHOLD: usize = 8 * 1024;

/// Formats `args` followed by a newline into a single contiguous buffer so
/// callers can emit one `write_all` syscall.
fn format_line(args: fmt::Arguments<'_>) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(128);
    buf.write_fmt(args)?;
    buf.push(b'\n');
    Ok(buf)
}

/// One line to standard output.
pub fn write_out(args: fmt::Arguments<'_>) -> Result<(), ToolError> {
    let buf = format_line(args).map_err(stdout_error)?;
    let mut out = io::stdout().lock();
    out.write_all(&buf).map_err(stdout_error)
}

/// Writes pre-formatted text to standard output without appending a newline.
pub fn write_raw_out(text: &str) -> Result<(), ToolError> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes()).map_err(stdout_error)
}

/// One line to standard error; errors are ignored.
pub fn write_err(args: fmt::Arguments<'_>) {
    if let Ok(buf) = format_line(args) {
        let mut err = io::stderr().lock();
        let _ = err.write_all(&buf);
    }
}

#[cfg(test)]
#[derive(Clone)]
struct TestWriter(std::sync::Arc<std::sync::Mutex<Box<dyn Write + Send>>>);

#[cfg(test)]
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
    #[cfg(test)]
    writer: Option<TestWriter>,
}

impl BatchOut {
    #[cfg(test)]
    fn with_writer(writer: TestWriter) -> Self {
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
        #[cfg(test)]
        if let Some(writer) = &self.writer {
            return writer
                .0
                .lock()
                .expect("test writer mutex poisoned")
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
pub fn stdout_error(source: io::Error) -> ToolError {
    ToolError::Io {
        path: PathBuf::from(STDOUT_PATH),
        source,
    }
}

/// Whether `e` is a write to a standard output whose reader has gone away,
/// which ends the command cleanly.
pub fn is_closed_stdout(e: &ToolError) -> bool {
    matches!(
        e,
        ToolError::Io { path, source }
            if path.as_path() == Path::new(STDOUT_PATH)
                && source.kind() == io::ErrorKind::BrokenPipe
    )
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::{io, is_closed_stdout, BatchOut, TestWriter, Write, BATCH_FLUSH_THRESHOLD};

    #[derive(Default)]
    struct RecordingWriter {
        chunks: Vec<Vec<u8>>,
        fail_with: Option<io::ErrorKind>,
    }

    impl RecordingWriter {
        fn combined(&self) -> String {
            let bytes: Vec<u8> = self.chunks.iter().flatten().copied().collect();
            String::from_utf8(bytes).expect("recorded output should be utf-8")
        }
    }

    struct SharedWriter(Arc<Mutex<RecordingWriter>>);

    impl Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut guard = self.0.lock().expect("recording writer mutex poisoned");
            if let Some(kind) = guard.fail_with {
                return Err(io::Error::new(kind, "simulated write failure"));
            }
            guard.chunks.push(buf.to_vec());
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn make_batch_out(fail_with: Option<io::ErrorKind>) -> (BatchOut, Arc<Mutex<RecordingWriter>>) {
        let state = Arc::new(Mutex::new(RecordingWriter {
            chunks: Vec::new(),
            fail_with,
        }));
        let writer = TestWriter(Arc::new(Mutex::new(Box::new(SharedWriter(Arc::clone(
            &state,
        ))))));
        (BatchOut::with_writer(writer), state)
    }

    #[test]
    fn batch_out_coalesces_lines_and_flushes_on_finish() {
        let (mut out, state) = make_batch_out(None);
        out.line(format_args!("alpha {}", 1));
        out.line(format_args!("beta {}", 2));
        out.line(format_args!("gamma {}", 3));

        // Below 8 KiB threshold, nothing has been written yet.
        assert!(state.lock().unwrap().chunks.is_empty());

        out.finish().expect("finish should succeed");
        let guard = state.lock().unwrap();
        assert_eq!(guard.chunks.len(), 1);
        assert_eq!(guard.combined(), "alpha 1\nbeta 2\ngamma 3\n");
    }

    #[test]
    fn batch_out_flushes_when_reaching_threshold() {
        let (mut out, state) = make_batch_out(None);
        let payload = "x".repeat(4096);
        out.line(format_args!("{payload}"));
        assert!(state.lock().unwrap().chunks.is_empty());

        out.line(format_args!("{payload}"));
        // 2 * (4096 + 1) >= 8192 triggers an automatic flush.
        assert_eq!(state.lock().unwrap().chunks.len(), 1);

        out.line(format_args!("tail"));
        out.finish().expect("finish should succeed");
        let guard = state.lock().unwrap();
        assert_eq!(guard.chunks.len(), 2);
        assert_eq!(guard.combined(), format!("{payload}\n{payload}\ntail\n"));
    }

    #[test]
    fn batch_out_drop_flushes_partial_batch_without_finish() {
        let (mut out, state) = make_batch_out(None);
        out.line(format_args!("verified a.bin"));
        out.line(format_args!("verified b.bin"));
        assert!(state.lock().unwrap().chunks.is_empty());

        drop(out);
        let guard = state.lock().unwrap();
        assert_eq!(guard.chunks.len(), 1);
        assert_eq!(guard.combined(), "verified a.bin\nverified b.bin\n");
    }

    #[test]
    fn batch_out_preserves_broken_pipe_and_stops_writing() {
        let (mut out, state) = make_batch_out(Some(io::ErrorKind::BrokenPipe));
        let large = "y".repeat(BATCH_FLUSH_THRESHOLD);
        out.line(format_args!("{large}"));
        // Subsequent lines after the first failed flush are ignored.
        out.line(format_args!("ignored after broken pipe"));

        let err = out.finish().expect_err("expected BrokenPipe error");
        assert!(is_closed_stdout(&err));
        assert!(state.lock().unwrap().chunks.is_empty());
    }
}
