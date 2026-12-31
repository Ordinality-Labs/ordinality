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
use std::io::{self, IsTerminal as _, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::error::ToolError;
use crate::style::{resolve_env_color_policy, ColorChoice, EnvColorPolicy, SignStyle};
#[cfg(test)]
use crate::style::{resolve_stdio_colors_with_env_and_tty, resolve_stream_color_with_env};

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

/// Per-stream ANSI color enablement state for [`OutputMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum StreamColor {
    /// Never emit ANSI styling on this stream.
    #[default]
    Disabled,
    /// Always emit ANSI styling on this stream.
    Enabled,
    /// Resolve lazily from the process color environment policy and terminal state.
    Auto,
}

impl StreamColor {
    const fn from_bool(enabled: bool) -> Self {
        if enabled {
            Self::Enabled
        } else {
            Self::Disabled
        }
    }

    const fn from_choice(choice: ColorChoice) -> Self {
        match choice {
            ColorChoice::Auto => Self::Auto,
            ColorChoice::Always => Self::Enabled,
            ColorChoice::Never => Self::Disabled,
        }
    }
}

static PROCESS_ENV_COLOR_POLICY: OnceLock<EnvColorPolicy> = OnceLock::new();
static STDOUT_IS_TTY: OnceLock<bool> = OnceLock::new();
static STDERR_IS_TTY: OnceLock<bool> = OnceLock::new();

fn process_env_color_policy() -> EnvColorPolicy {
    *PROCESS_ENV_COLOR_POLICY
        .get_or_init(|| resolve_env_color_policy(|name| std::env::var_os(name)))
}

fn resolve_auto_stream_color(tty_cache: &OnceLock<bool>, probe: fn() -> bool) -> bool {
    match process_env_color_policy() {
        EnvColorPolicy::Always => true,
        EnvColorPolicy::Never => false,
        EnvColorPolicy::UseTty => *tty_cache.get_or_init(probe),
    }
}

fn stdout_is_terminal() -> bool {
    io::stdout().is_terminal()
}

fn stderr_is_terminal() -> bool {
    io::stderr().is_terminal()
}

/// Resolved output format and independent stdout/stderr ANSI color state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OutputMode {
    format: OutputFormat,
    stdout_color: StreamColor,
    stderr_color: StreamColor,
}

impl OutputMode {
    /// Plain human-readable output with color disabled on both streams.
    pub const HUMAN: Self = Self {
        format: OutputFormat::Human,
        stdout_color: StreamColor::Disabled,
        stderr_color: StreamColor::Disabled,
    };

    /// Structured JSON output with color disabled on both streams.
    pub const JSON: Self = Self {
        format: OutputFormat::Json,
        stdout_color: StreamColor::Disabled,
        stderr_color: StreamColor::Disabled,
    };

    /// Quiet output with color disabled on both streams.
    pub const QUIET: Self = Self {
        format: OutputFormat::Quiet,
        stdout_color: StreamColor::Disabled,
        stderr_color: StreamColor::Disabled,
    };

    /// Creates a human-readable [`OutputMode`] with explicit stream color flags.
    pub const fn human(stdout_color: bool, stderr_color: bool) -> Self {
        Self {
            format: OutputFormat::Human,
            stdout_color: StreamColor::from_bool(stdout_color),
            stderr_color: StreamColor::from_bool(stderr_color),
        }
    }

    /// Creates a quiet [`OutputMode`] with an explicit stderr color flag.
    pub const fn quiet(stderr_color: bool) -> Self {
        Self {
            format: OutputFormat::Quiet,
            stdout_color: StreamColor::Disabled,
            stderr_color: StreamColor::from_bool(stderr_color),
        }
    }

    /// Resolves the output format and configures per-stream color policy
    /// without probing process environment variables or terminals up front.
    pub(crate) fn resolve(json: bool, quiet: bool, color: ColorChoice) -> Self {
        if json {
            return Self::JSON;
        }
        let stream_color = StreamColor::from_choice(color);
        if quiet {
            Self {
                format: OutputFormat::Quiet,
                stdout_color: StreamColor::Disabled,
                stderr_color: stream_color,
            }
        } else {
            Self {
                format: OutputFormat::Human,
                stdout_color: stream_color,
                stderr_color: stream_color,
            }
        }
    }

    /// Resolves the output format and independent stdout/stderr color flags
    /// using caller-supplied environment and terminal probes, isolated from
    /// process-wide caches.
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
        if quiet {
            let stderr_color = resolve_stream_color_with_env(color, false, env, stderr_is_tty);
            return Self::quiet(stderr_color);
        }
        let (stdout_color, stderr_color) =
            resolve_stdio_colors_with_env_and_tty(color, false, env, stdout_is_tty, stderr_is_tty);
        Self::human(stdout_color, stderr_color)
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
    pub(crate) fn stdout_style(self) -> SignStyle {
        let enabled = match self.stdout_color {
            StreamColor::Disabled => false,
            StreamColor::Enabled => true,
            StreamColor::Auto => resolve_auto_stream_color(&STDOUT_IS_TTY, stdout_is_terminal),
        };
        SignStyle::new(enabled)
    }

    /// Returns a [`SignStyle`] configured for standard error.
    pub(crate) fn stderr_style(self) -> SignStyle {
        let enabled = match self.stderr_color {
            StreamColor::Disabled => false,
            StreamColor::Enabled => true,
            StreamColor::Auto => resolve_auto_stream_color(&STDERR_IS_TTY, stderr_is_terminal),
        };
        SignStyle::new(enabled)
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
mod tests;
