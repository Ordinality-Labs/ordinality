//! Terminal color styling and pager output helpers.
//!
//! All styling and paging are zero-dependency and strictly opt-in for
//! interactive terminals, so non-TTY pipelines and `--json` commands keep plain
//! uncolored, unpaged output.

use std::ffi::OsStr;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use clap::ValueEnum;

use crate::error::CliError;

/// When to emit ANSI SGR color sequences on standard output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum ColorChoice {
    /// Emit color only on an interactive terminal when `NO_COLOR` is unset or
    /// empty and `TERM` is not `dumb`.
    #[default]
    Auto,
    /// Always emit ANSI SGR color sequences.
    Always,
    /// Never emit ANSI SGR color sequences.
    Never,
}

/// Output formatting and paging configuration derived from global CLI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OutputConfig {
    /// Color policy from `--color`.
    pub color: ColorChoice,
    /// Disable pager invocation from `--no-pager`.
    pub no_pager: bool,
}

impl OutputConfig {
    /// Creates an output configuration from global CLI flags.
    pub const fn new(color: ColorChoice, no_pager: bool) -> Self {
        Self { color, no_pager }
    }

    /// Whether ANSI SGR color styling should be emitted for standard output.
    pub fn should_color(self) -> bool {
        let is_tty = io::stdout().is_terminal();
        let no_color = crate::env::var_os("NO_COLOR");
        let term = crate::env::var_os("TERM");
        should_color_with(self.color, is_tty, no_color.as_deref(), term.as_deref())
    }

    /// Returns a [`Styler`] configured for this output setting.
    pub fn styler(self) -> Styler {
        Styler::new(self.should_color())
    }
}

/// Pure decision function for ANSI SGR color enablement.
pub fn should_color_with(
    choice: ColorChoice,
    is_tty: bool,
    no_color: Option<&OsStr>,
    term: Option<&OsStr>,
) -> bool {
    match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => {
            if !is_tty {
                return false;
            }
            if no_color.is_some_and(|value| !value.is_empty()) {
                return false;
            }
            if term.is_some_and(|value| value == "dumb") {
                return false;
            }
            true
        }
    }
}

/// Zero-dependency ANSI SGR styler for human-readable command output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Styler {
    enabled: bool,
}

impl Styler {
    /// Creates a styler that emits ANSI codes only when `enabled` is true.
    pub const fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    /// Creates a styler that emits plain uncolored text.
    pub const fn plain() -> Self {
        Self { enabled: false }
    }

    /// Whether ANSI SGR sequences are enabled.
    pub const fn is_enabled(self) -> bool {
        self.enabled
    }

    fn paint(self, code: &str, text: &str) -> String {
        if self.enabled && !text.is_empty() {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    /// Styles a working-copy marker (`@`).
    pub fn marker(self, text: &str) -> String {
        self.paint("1;32", text)
    }

    /// Styles a Change_ID prefix.
    pub fn change_id(self, text: &str) -> String {
        self.paint("1;35", text)
    }

    /// Styles a Revision_ID or Op_ID prefix.
    pub fn revision_id(self, text: &str) -> String {
        self.paint("33", text)
    }

    /// Styles a Git commit reference or prefix.
    pub fn git_ref(self, text: &str) -> String {
        self.paint("36", text)
    }

    /// Styles a positive status verb (such as `added`).
    pub fn added(self, text: &str) -> String {
        self.paint("32", text)
    }

    /// Styles a modification status verb (such as `modified` or `changed`).
    pub fn modified(self, text: &str) -> String {
        self.paint("33", text)
    }

    /// Styles a deletion status verb (such as `deleted`).
    pub fn deleted(self, text: &str) -> String {
        self.paint("31", text)
    }

    /// Styles a kind-change status verb (such as `kind changed`).
    pub fn kind_changed(self, text: &str) -> String {
        self.paint("36", text)
    }

    /// Styles a warning, conflict, or caution label.
    pub fn warning(self, text: &str) -> String {
        self.paint("1;33", text)
    }

    /// Styles a heading or key label.
    pub fn label(self, text: &str) -> String {
        self.paint("1", text)
    }

    /// Styles dimmed metadata such as timestamps.
    pub fn dim(self, text: &str) -> String {
        self.paint("2", text)
    }
}

/// Writes `text` directly to standard output, ignoring `BrokenPipe`.
pub fn write_stdout(text: &str) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    write_ignoring_broken_pipe(&mut out, text)
}

fn write_ignoring_broken_pipe(writer: &mut dyn Write, text: &str) -> Result<(), CliError> {
    match writer
        .write_all(text.as_bytes())
        .and_then(|()| writer.flush())
    {
        Err(source) if source.kind() != io::ErrorKind::BrokenPipe => Err(CliError::Io {
            path: PathBuf::from("standard output"),
            source,
        }),
        _ => Ok(()),
    }
}

/// Writes `text` to standard output, piping through `$ORD_PAGER`, `$PAGER`, or
/// `less -FRX` when standard output is a terminal and paging is enabled.
///
/// Ignores `BrokenPipe` and falls back to direct standard output if the pager
/// fails to start.
pub fn write_paged(text: &str, config: OutputConfig) -> Result<(), CliError> {
    let is_tty = io::stdout().is_terminal();
    let pager_cmd = resolve_pager_command();
    let mut out = io::stdout().lock();
    write_paged_with(
        text,
        pager_cmd.as_deref(),
        is_tty,
        config.no_pager,
        &mut out,
    )
}

/// Resolves the pager command string from `ORD_PAGER`, `PAGER`, or default
/// `less -FRX`. Returns `None` when an explicitly set pager variable is empty
/// or whitespace-only.
fn resolve_pager_command() -> Option<String> {
    if let Some(value) = crate::env::var_os("ORD_PAGER") {
        let trimmed = value.to_string_lossy().trim().to_owned();
        return (!trimmed.is_empty()).then_some(trimmed);
    }
    if let Some(value) = crate::env::var_os("PAGER") {
        let trimmed = value.to_string_lossy().trim().to_owned();
        return (!trimmed.is_empty()).then_some(trimmed);
    }
    Some("less -FRX".to_owned())
}

fn write_paged_with(
    text: &str,
    pager_cmd: Option<&str>,
    is_tty: bool,
    no_pager: bool,
    fallback: &mut dyn Write,
) -> Result<(), CliError> {
    if no_pager || !is_tty {
        return write_ignoring_broken_pipe(fallback, text);
    }
    let Some(cmd_str) = pager_cmd else {
        return write_ignoring_broken_pipe(fallback, text);
    };
    let Some((program, args)) = split_pager_command(cmd_str) else {
        return write_ignoring_broken_pipe(fallback, text);
    };
    let mut command = Command::new(&program);
    command.args(&args).stdin(Stdio::piped());
    crate::env::apply_to_command(&mut command);

    let Ok(mut child) = command.spawn() else {
        return write_ignoring_broken_pipe(fallback, text);
    };

    let write_result = if let Some(mut stdin) = child.stdin.take() {
        write_ignoring_broken_pipe(&mut stdin, text)
    } else {
        Ok(())
    };
    let _ = child.wait();
    write_result
}

/// Splits a pager command string into `(program, args)` with basic single- and
/// double-quote handling and without invoking a shell.
fn split_pager_command(input: &str) -> Option<(String, Vec<String>)> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = input.chars();

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    if let Some(escaped) = chars.next() {
                        current.push(escaped);
                    } else {
                        current.push('\\');
                    }
                } else {
                    current.push(ch);
                }
            }
            Some(_) => {
                current.push(ch);
            }
            None => {
                if ch.is_whitespace() {
                    if in_word {
                        words.push(std::mem::take(&mut current));
                        in_word = false;
                    }
                } else if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                    in_word = true;
                } else if ch == '\\' {
                    in_word = true;
                    if let Some(escaped) = chars.next() {
                        current.push(escaped);
                    } else {
                        current.push('\\');
                    }
                } else {
                    in_word = true;
                    current.push(ch);
                }
            }
        }
    }
    if in_word {
        words.push(current);
    }

    let mut iter = words.into_iter();
    let program = iter.next()?;
    if program.is_empty() {
        return None;
    }
    Some((program, iter.collect()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::EnvGuard;

    #[test]
    fn color_policy_respects_flags_tty_no_color_and_term() {
        let empty = OsStr::new("");
        let one = OsStr::new("1");
        let dumb = OsStr::new("dumb");
        let xterm = OsStr::new("xterm-256color");

        // Always and Never ignore TTY and environment.
        assert!(should_color_with(
            ColorChoice::Always,
            false,
            Some(one),
            Some(dumb)
        ));
        assert!(!should_color_with(
            ColorChoice::Never,
            true,
            None,
            Some(xterm)
        ));

        // Auto requires a TTY.
        assert!(!should_color_with(
            ColorChoice::Auto,
            false,
            None,
            Some(xterm)
        ));
        assert!(should_color_with(
            ColorChoice::Auto,
            true,
            None,
            Some(xterm)
        ));

        // Empty NO_COLOR still allows color; non-empty NO_COLOR disables it.
        assert!(should_color_with(
            ColorChoice::Auto,
            true,
            Some(empty),
            Some(xterm)
        ));
        assert!(!should_color_with(
            ColorChoice::Auto,
            true,
            Some(one),
            Some(xterm)
        ));

        // TERM=dumb disables color under Auto.
        assert!(!should_color_with(
            ColorChoice::Auto,
            true,
            None,
            Some(dumb)
        ));
    }

    #[test]
    fn styler_wraps_only_when_enabled() {
        let plain = Styler::plain();
        assert!(!plain.is_enabled());
        assert_eq!(plain.added("added"), "added");
        assert_eq!(plain.revision_id("abcdef"), "abcdef");

        let colored = Styler::new(true);
        assert!(colored.is_enabled());
        assert_eq!(colored.added("added"), "\x1b[32madded\x1b[0m");
        assert_eq!(colored.deleted("deleted"), "\x1b[31mdeleted\x1b[0m");
        assert_eq!(colored.modified("modified"), "\x1b[33mmodified\x1b[0m");
        assert_eq!(colored.warning("conflicts:"), "\x1b[1;33mconflicts:\x1b[0m");
        assert_eq!(colored.added(""), "");
    }

    #[test]
    fn pager_resolution_prefers_ord_pager_then_pager_then_default() {
        let mut guard = EnvGuard::new();
        guard.remove("ORD_PAGER");
        guard.remove("PAGER");
        assert_eq!(resolve_pager_command().as_deref(), Some("less -FRX"));

        guard.set("PAGER", "more");
        assert_eq!(resolve_pager_command().as_deref(), Some("more"));

        guard.set("ORD_PAGER", "less -R");
        assert_eq!(resolve_pager_command().as_deref(), Some("less -R"));

        guard.set("ORD_PAGER", "   ");
        assert_eq!(resolve_pager_command(), None);
    }

    #[test]
    fn split_pager_command_handles_quotes_and_whitespace() {
        assert_eq!(
            split_pager_command("less -FRX"),
            Some(("less".to_owned(), vec!["-FRX".to_owned()]))
        );
        assert_eq!(
            split_pager_command("\"/usr/local/my pager\" --flag 'arg one'"),
            Some((
                "/usr/local/my pager".to_owned(),
                vec!["--flag".to_owned(), "arg one".to_owned()]
            ))
        );
        assert_eq!(split_pager_command("   "), None);
    }

    #[test]
    fn write_paged_falls_back_when_no_pager_non_tty_or_missing_binary() {
        let mut buf = Vec::new();
        write_paged_with("hello\n", Some("less -FRX"), false, false, &mut buf).unwrap();
        assert_eq!(buf, b"hello\n");

        buf.clear();
        write_paged_with("hello\n", Some("less -FRX"), true, true, &mut buf).unwrap();
        assert_eq!(buf, b"hello\n");

        buf.clear();
        write_paged_with(
            "hello\n",
            Some("ord-nonexistent-pager-binary-999999"),
            true,
            false,
            &mut buf,
        )
        .unwrap();
        assert_eq!(buf, b"hello\n");
    }

    struct BrokenPipeWriter;

    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_ignores_broken_pipe() {
        let mut writer = BrokenPipeWriter;
        write_ignoring_broken_pipe(&mut writer, "output\n").unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn write_paged_ignores_broken_pipe_from_early_exiting_pager() {
        // `true` exits immediately without reading stdin; writing a large
        // payload exercises BrokenPipe handling when the pager quits early.
        let large = "line of output\n".repeat(16_384);
        let mut fallback = Vec::new();
        write_paged_with(&large, Some("true"), true, false, &mut fallback).unwrap();
        assert!(fallback.is_empty(), "should not fall back after spawn");
    }
}
