//! Stdout paging and `ui.pager` command resolution and validation.

use std::ffi::OsStr;
use std::io::{self, Write};
#[cfg(any(windows, test))]
use std::path::Path;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Stdio};

use pqvcs_cli_core::repo::bad;

use crate::error::CliError;
use crate::run_context::OutputBuffer;

use super::Presentation;

/// Default pager program and arguments when neither `ORD_PAGER` nor `PAGER` is set.
const DEFAULT_PAGER_PROGRAM: &str = "less";
const DEFAULT_PAGER_ARGS: &[&str] = &["-FRX"];

pub(super) fn print_direct_impl(text: &str) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(CliError::Io {
            path: PathBuf::from("standard output"),
            source: e,
        }),
        _ => Ok(()),
    }
}

pub(super) fn print_paged_with_cmd_impl(
    text: &str,
    presentation: Presentation,
    configured_pager: Option<&str>,
) -> Result<(), CliError> {
    if presentation.is_quiet() || text.is_empty() {
        return Ok(());
    }
    if !presentation.pager {
        return print_direct_impl(text);
    }
    let Some((program, args)) = resolve_pager_command(configured_pager) else {
        return print_direct_impl(text);
    };
    if try_run_pager(&program, &args, text)? {
        Ok(())
    } else {
        print_direct_impl(text)
    }
}

pub(super) fn validate_pager_command_impl(value: &str) -> Result<(), CliError> {
    if matches!(value, "auto" | "never") {
        return Ok(());
    }
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(bad(
            "ui.pager",
            "expected 'auto', 'never', or a non-empty pager command",
        ));
    }
    let mut quote: Option<char> = None;
    for ch in trimmed.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            None => {}
        }
    }
    if quote.is_some() {
        return Err(bad("ui.pager", "unterminated quote in pager command"));
    }
    if split_pager_command(trimmed).is_none() {
        return Err(bad(
            "ui.pager",
            "expected 'auto', 'never', or a non-empty pager command",
        ));
    }
    Ok(())
}

/// Resolves the pager command from `ORD_PAGER`, then `PAGER`, then `configured_pager`
/// (`ui.pager`), defaulting to `less -FRX` (and on Windows also probing Git for
/// Windows's bundled `usr\bin\less.exe` and `bin\less.exe` when `less` is not on
/// `PATH`). An explicitly empty or whitespace-only env value or `ui.pager = never`
/// disables paging.
pub(super) fn resolve_pager_command(
    configured_pager: Option<&str>,
) -> Option<(String, Vec<String>)> {
    if let Ok(spec) = crate::env::var("ORD_PAGER") {
        return split_pager_command(&spec);
    }
    if let Ok(spec) = crate::env::var("PAGER") {
        return split_pager_command(&spec);
    }
    match configured_pager.map(str::trim) {
        Some("never") => None,
        Some("auto") | None => default_pager_command(),
        Some(custom) => split_pager_command(custom),
    }
}

fn default_pager_args() -> Vec<String> {
    DEFAULT_PAGER_ARGS.iter().map(|s| (*s).to_owned()).collect()
}

#[cfg(not(windows))]
fn default_pager_command() -> Option<(String, Vec<String>)> {
    Some((DEFAULT_PAGER_PROGRAM.to_owned(), default_pager_args()))
}

#[cfg(windows)]
fn default_pager_command() -> Option<(String, Vec<String>)> {
    let path_less = crate::executable::find_on_path(OsStr::new(DEFAULT_PAGER_PROGRAM));
    let git_exe = crate::env::var_os("ORD_GIT")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| crate::executable::find_on_path(OsStr::new("git")));
    resolve_windows_default_pager(path_less, git_exe.as_deref())
}

/// Resolves the default Windows pager when `ORD_PAGER` and `PAGER` are unset:
/// prefers `less` on `PATH`, then probes `usr\bin\less.exe` and `bin\less.exe`
/// relative to the selected Git executable, returning `None` if neither exists.
#[cfg(any(windows, test))]
pub(super) fn resolve_windows_default_pager(
    path_less: Option<PathBuf>,
    git_exe: Option<&Path>,
) -> Option<(String, Vec<String>)> {
    if path_less.is_some() {
        return Some((DEFAULT_PAGER_PROGRAM.to_owned(), default_pager_args()));
    }
    let less_exe = git_exe.and_then(find_windows_less_relative_to_git)?;
    Some((less_exe.to_str()?.to_owned(), default_pager_args()))
}

/// Probes `usr\bin\less.exe` and `bin\less.exe` relative to ancestors of
/// `git_exe`, matching `find_windows_sh` in `pqvcs-cli-git/src/hooks.rs`.
#[cfg(any(windows, test))]
fn find_windows_less_relative_to_git(git_exe: &Path) -> Option<PathBuf> {
    let mut cursor = git_exe.parent();
    while let Some(dir) = cursor {
        for rel in [
            Path::new("usr").join("bin").join("less.exe"),
            Path::new("bin").join("less.exe"),
        ] {
            let candidate = dir.join(rel);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        cursor = dir.parent();
    }
    None
}

/// Splits a pager command string on ASCII whitespace, supporting basic single
/// and double quotes without external dependencies.
pub(super) fn split_pager_command(spec: &str) -> Option<(String, Vec<String>)> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut in_word = false;

    for ch in spec.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some(_) => {
                current.push(ch);
            }
            None if ch == '\'' || ch == '"' => {
                quote = Some(ch);
                in_word = true;
            }
            None if ch.is_ascii_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut current));
                    in_word = false;
                }
            }
            None => {
                current.push(ch);
                in_word = true;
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

/// Attempts to spawn `program` with `args` and pipe `text` into its stdin.
/// Returns `Ok(true)` if the pager ran (including early `BrokenPipe` exit),
/// `Ok(false)` if spawning failed so the caller can fall back to direct stdout.
pub(super) fn try_run_pager(program: &str, args: &[String], text: &str) -> Result<bool, CliError> {
    let Ok(mut command) = crate::executable::command_for_script(OsStr::new(program), None) else {
        return Ok(false);
    };
    command.args(args).stdin(Stdio::piped());

    let Ok(mut child) = command.spawn() else {
        return Ok(false);
    };
    if let Some(mut stdin) = child.stdin.take() {
        match stdin
            .write_all(text.as_bytes())
            .and_then(|()| stdin.flush())
        {
            Err(e) if e.kind() != io::ErrorKind::BrokenPipe => {
                drop(stdin);
                let _ = child.wait();
                return Err(CliError::Io {
                    path: PathBuf::from(program),
                    source: e,
                });
            }
            _ => {}
        }
    }
    let _ = child.wait();
    Ok(true)
}

enum PagedSink {
    Quiet,
    Buffer(OutputBuffer),
    Stdout,
    PendingPager {
        program: String,
        args: Vec<String>,
    },
    RunningPager {
        program: String,
        child: Child,
        stdin: Option<ChildStdin>,
    },
    Closed,
}

/// Streaming writer that sends formatted chunks incrementally to a lazily
/// spawned pager, direct stdout, an in-memory capture buffer, or a quiet sink.
///
/// Treats `io::ErrorKind::BrokenPipe` as a clean early stop (`Ok(false)`) so
/// callers can halt commit traversal immediately when the user quits the pager
/// or a downstream pipe (`head`) closes.
pub struct PagedWriter {
    sink: PagedSink,
}

impl PagedWriter {
    pub(crate) const fn quiet() -> Self {
        Self {
            sink: PagedSink::Quiet,
        }
    }

    pub(crate) const fn buffer(buf: OutputBuffer) -> Self {
        Self {
            sink: PagedSink::Buffer(buf),
        }
    }

    pub(crate) const fn stdout() -> Self {
        Self {
            sink: PagedSink::Stdout,
        }
    }

    pub(crate) fn paged(presentation: Presentation, configured_pager: Option<&str>) -> Self {
        if presentation.is_quiet() {
            return Self::quiet();
        }
        if !presentation.pager {
            return Self::stdout();
        }
        match resolve_pager_command(configured_pager) {
            Some((program, args)) => Self {
                sink: PagedSink::PendingPager { program, args },
            },
            None => Self::stdout(),
        }
    }

    /// Writes `text` to the underlying sink.
    ///
    /// Returns `Ok(true)` if the caller should continue streaming, or
    /// `Ok(false)` if output stopped cleanly (quiet mode or `BrokenPipe`).
    pub fn write_chunk(&mut self, text: &str) -> Result<bool, CliError> {
        if text.is_empty() {
            return Ok(!matches!(self.sink, PagedSink::Quiet | PagedSink::Closed));
        }
        if let PagedSink::PendingPager { program, args } = &self.sink {
            let program_owned = program.clone();
            let args_owned = args.clone();
            match crate::executable::command_for_script(OsStr::new(&program_owned), None).and_then(
                |mut command| {
                    command.args(&args_owned).stdin(Stdio::piped());
                    command.spawn()
                },
            ) {
                Ok(mut child) => {
                    let stdin = child.stdin.take();
                    self.sink = PagedSink::RunningPager {
                        program: program_owned,
                        child,
                        stdin,
                    };
                }
                Err(_) => {
                    self.sink = PagedSink::Stdout;
                }
            }
        }
        match &mut self.sink {
            PagedSink::Quiet | PagedSink::Closed => Ok(false),
            PagedSink::Buffer(buf) => {
                buf.append(text.as_bytes());
                Ok(true)
            }
            PagedSink::Stdout => {
                let mut out = io::stdout().lock();
                match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
                    Ok(()) => Ok(true),
                    Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                        self.sink = PagedSink::Closed;
                        Ok(false)
                    }
                    Err(e) => Err(CliError::Io {
                        path: PathBuf::from("standard output"),
                        source: e,
                    }),
                }
            }
            PagedSink::RunningPager {
                program,
                child,
                stdin,
            } => {
                let write_res = if let Some(pipe) = stdin.as_mut() {
                    pipe.write_all(text.as_bytes()).and_then(|()| pipe.flush())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "pager stdin closed",
                    ))
                };
                match write_res {
                    Ok(()) => Ok(true),
                    Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                        let _ = stdin.take();
                        let _ = child.wait();
                        self.sink = PagedSink::Closed;
                        Ok(false)
                    }
                    Err(e) => {
                        let path = PathBuf::from(program.as_str());
                        let _ = stdin.take();
                        let _ = child.wait();
                        self.sink = PagedSink::Closed;
                        Err(CliError::Io { path, source: e })
                    }
                }
            }
            PagedSink::PendingPager { .. } => unreachable!("transitioned above"),
        }
    }

    /// Flushes and closes any running pager, waiting cleanly for it to exit.
    pub fn finish(mut self) -> Result<(), CliError> {
        self.close_pager();
        Ok(())
    }

    fn close_pager(&mut self) {
        if let PagedSink::RunningPager {
            mut child,
            mut stdin,
            ..
        } = std::mem::replace(&mut self.sink, PagedSink::Closed)
        {
            drop(stdin.take());
            let _ = child.wait();
        }
    }
}

impl Drop for PagedWriter {
    fn drop(&mut self) {
        self.close_pager();
    }
}

impl std::fmt::Debug for PagedWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match &self.sink {
            PagedSink::Quiet => "Quiet",
            PagedSink::Buffer(_) => "Buffer",
            PagedSink::Stdout => "Stdout",
            PagedSink::PendingPager { .. } => "PendingPager",
            PagedSink::RunningPager { .. } => "RunningPager",
            PagedSink::Closed => "Closed",
        };
        f.debug_struct("PagedWriter").field("sink", &kind).finish()
    }
}

#[cfg(test)]
mod tests;
