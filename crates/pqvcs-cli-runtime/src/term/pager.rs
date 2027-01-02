//! Stdout paging and `ui.pager` command resolution and validation.

#[cfg(windows)]
use std::ffi::OsStr;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Stdio};

use pqvcs_cli_core::repo::bad;

use crate::error::CliError;
use crate::run_context::OutputBuffer;

use super::{Presentation, Verbosity};

/// Buffer size for streaming stdout / pager writes (64 KiB).
const STREAM_BUF_CAPACITY: usize = 64 * 1024;

/// Default pager program and arguments when neither `ORD_PAGER` nor `PAGER` is set.
const DEFAULT_PAGER_PROGRAM: &str = "less";
const DEFAULT_PAGER_ARGS: &[&str] = &["-FRX"];

/// Streaming writer that pipes output directly to a lazily spawned pager child,
/// buffered stdout, or an in-memory capture buffer, ignoring `BrokenPipe` cleanly.
#[derive(Debug)]
pub struct PagedWriter {
    target: PagedTarget,
}

#[derive(Debug)]
enum PagedTarget {
    Quiet,
    Buffer(OutputBuffer),
    DirectStdoutUnbuffered {
        written: bool,
    },
    DirectStdout(BufWriter<io::Stdout>),
    PendingPager {
        configured_pager: Option<String>,
    },
    Pager {
        child: Child,
        stdin: Option<BufWriter<ChildStdin>>,
        program: PathBuf,
    },
    Closed,
}

impl PagedWriter {
    pub(crate) fn quiet() -> Self {
        Self {
            target: PagedTarget::Quiet,
        }
    }

    pub(crate) fn buffered(buffer: OutputBuffer) -> Self {
        Self {
            target: PagedTarget::Buffer(buffer),
        }
    }

    pub(crate) fn stdout_or_pager(
        presentation: Presentation,
        configured_pager: Option<&str>,
    ) -> Self {
        if presentation.is_quiet() {
            return Self::quiet();
        }
        if presentation.pager {
            return Self {
                target: PagedTarget::PendingPager {
                    configured_pager: configured_pager.map(str::to_owned),
                },
            };
        }
        Self {
            target: PagedTarget::DirectStdoutUnbuffered { written: false },
        }
    }

    /// Returns `true` when output is suppressed (quiet mode) or the downstream
    /// reader has closed the pipe (`BrokenPipe`), allowing callers to stop work
    /// early.
    pub fn is_closed(&self) -> bool {
        matches!(self.target, PagedTarget::Quiet | PagedTarget::Closed)
    }

    /// Writes `text` to the underlying sink, lazily spawning the pager on the
    /// first non-empty write and ignoring `BrokenPipe` cleanly.
    pub fn write_str(&mut self, text: &str) -> Result<(), CliError> {
        if text.is_empty() || self.is_closed() {
            return Ok(());
        }
        if matches!(self.target, PagedTarget::PendingPager { .. }) {
            let prev = std::mem::replace(&mut self.target, PagedTarget::Closed);
            if let PagedTarget::PendingPager { configured_pager } = prev {
                let spawned = resolve_pager_command(configured_pager.as_deref()).and_then(
                    |(program, args)| {
                        let child =
                            crate::executable::command_for_script(program.as_os_str(), None)
                                .and_then(|mut command| {
                                    command.args(&args).stdin(Stdio::piped());
                                    command.spawn()
                                })
                                .ok()?;
                        Some((program, child))
                    },
                );
                if let Some((program, mut child)) = spawned {
                    if let Some(stdin) = child.stdin.take() {
                        self.target = PagedTarget::Pager {
                            child,
                            stdin: Some(BufWriter::with_capacity(STREAM_BUF_CAPACITY, stdin)),
                            program,
                        };
                    } else {
                        let _ = child.wait();
                        self.target = PagedTarget::DirectStdoutUnbuffered { written: false };
                    }
                } else {
                    self.target = PagedTarget::DirectStdoutUnbuffered { written: false };
                }
            }
        } else if matches!(
            self.target,
            PagedTarget::DirectStdoutUnbuffered { written: true }
        ) {
            self.target = PagedTarget::DirectStdout(BufWriter::with_capacity(
                STREAM_BUF_CAPACITY,
                io::stdout(),
            ));
        }

        let bytes = text.as_bytes();
        match &mut self.target {
            PagedTarget::Quiet | PagedTarget::Closed | PagedTarget::PendingPager { .. } => Ok(()),
            PagedTarget::Buffer(buf) => {
                buf.append(bytes);
                Ok(())
            }
            PagedTarget::DirectStdoutUnbuffered { written } => {
                match io::stdout().lock().write_all(bytes) {
                    Ok(()) => {
                        *written = true;
                        Ok(())
                    }
                    Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                        self.target = PagedTarget::Closed;
                        Ok(())
                    }
                    Err(e) => {
                        self.target = PagedTarget::Closed;
                        Err(CliError::Io {
                            path: PathBuf::from("standard output"),
                            source: e,
                        })
                    }
                }
            }
            PagedTarget::DirectStdout(out) => match out.write_all(bytes) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                    self.target = PagedTarget::Closed;
                    Ok(())
                }
                Err(e) => {
                    self.target = PagedTarget::Closed;
                    Err(CliError::Io {
                        path: PathBuf::from("standard output"),
                        source: e,
                    })
                }
            },
            PagedTarget::Pager { stdin, .. } => {
                let write_res = match stdin.as_mut() {
                    Some(w) => w.write_all(bytes),
                    None => Ok(()),
                };
                match write_res {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                        self.close_pager_child();
                        Ok(())
                    }
                    Err(e) => {
                        let program = self.close_pager_child().unwrap_or_default();
                        Err(CliError::Io {
                            path: program,
                            source: e,
                        })
                    }
                }
            }
        }
    }

    /// Writes `text` to the underlying sink and flushes immediately so
    /// downstream pipe closures (`BrokenPipe`) are observed promptly.
    ///
    /// Returns `Ok(true)` if the caller should continue streaming, or
    /// `Ok(false)` if output stopped cleanly (quiet mode or `BrokenPipe`).
    pub fn write_chunk(&mut self, text: &str) -> Result<bool, CliError> {
        if text.is_empty() {
            return Ok(!self.is_closed());
        }
        if matches!(self.target, PagedTarget::DirectStdoutUnbuffered { .. }) {
            let mut out = io::stdout().lock();
            return match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                    self.target = PagedTarget::Closed;
                    Ok(false)
                }
                Err(e) => {
                    self.target = PagedTarget::Closed;
                    Err(CliError::Io {
                        path: PathBuf::from("standard output"),
                        source: e,
                    })
                }
            };
        }
        self.write_str(text)?;
        match &mut self.target {
            PagedTarget::Quiet | PagedTarget::Closed => Ok(false),
            PagedTarget::Buffer(_) | PagedTarget::PendingPager { .. } => Ok(true),
            PagedTarget::DirectStdoutUnbuffered { .. } => match io::stdout().lock().flush() {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                    self.target = PagedTarget::Closed;
                    Ok(false)
                }
                Err(e) => {
                    self.target = PagedTarget::Closed;
                    Err(CliError::Io {
                        path: PathBuf::from("standard output"),
                        source: e,
                    })
                }
            },
            PagedTarget::DirectStdout(out) => match out.flush() {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                    self.target = PagedTarget::Closed;
                    Ok(false)
                }
                Err(e) => {
                    self.target = PagedTarget::Closed;
                    Err(CliError::Io {
                        path: PathBuf::from("standard output"),
                        source: e,
                    })
                }
            },
            PagedTarget::Pager { stdin, .. } => {
                let flush_res = match stdin.as_mut() {
                    Some(w) => w.flush(),
                    None => Ok(()),
                };
                match flush_res {
                    Ok(()) => Ok(true),
                    Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                        self.close_pager_child();
                        Ok(false)
                    }
                    Err(e) => {
                        let program = self.close_pager_child().unwrap_or_default();
                        Err(CliError::Io {
                            path: program,
                            source: e,
                        })
                    }
                }
            }
        }
    }

    /// Flushes any buffered output, closes the pager's stdin, and waits for the
    /// pager child to exit.
    pub fn finish(mut self) -> Result<(), CliError> {
        self.finish_inner()
    }

    fn finish_inner(&mut self) -> Result<(), CliError> {
        let target = std::mem::replace(&mut self.target, PagedTarget::Closed);
        match target {
            PagedTarget::Quiet
            | PagedTarget::Closed
            | PagedTarget::Buffer(_)
            | PagedTarget::DirectStdoutUnbuffered { written: false }
            | PagedTarget::PendingPager { .. } => Ok(()),
            PagedTarget::DirectStdoutUnbuffered { written: true } => {
                match io::stdout().lock().flush() {
                    Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(CliError::Io {
                        path: PathBuf::from("standard output"),
                        source: e,
                    }),
                    _ => Ok(()),
                }
            }
            PagedTarget::DirectStdout(mut out) => match out.flush() {
                Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(CliError::Io {
                    path: PathBuf::from("standard output"),
                    source: e,
                }),
                _ => Ok(()),
            },
            PagedTarget::Pager {
                mut child,
                mut stdin,
                program,
            } => {
                let flush_res = if let Some(mut w) = stdin.take() {
                    let res = w.flush();
                    drop(w);
                    res
                } else {
                    Ok(())
                };
                let _ = child.wait();
                match flush_res {
                    Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(CliError::Io {
                        path: program,
                        source: e,
                    }),
                    _ => Ok(()),
                }
            }
        }
    }

    fn close_pager_child(&mut self) -> Option<PathBuf> {
        let target = std::mem::replace(&mut self.target, PagedTarget::Closed);
        if let PagedTarget::Pager {
            mut child,
            mut stdin,
            program,
        } = target
        {
            drop(stdin.take());
            let _ = child.wait();
            Some(program)
        } else {
            None
        }
    }
}

impl Drop for PagedWriter {
    fn drop(&mut self) {
        let _ = self.finish_inner();
    }
}

fn print_direct_to(out: &mut impl Write, text: &str) -> Result<(), CliError> {
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(CliError::Io {
            path: PathBuf::from("standard output"),
            source: e,
        }),
        _ => Ok(()),
    }
}

pub(super) fn print_direct_impl(text: &str) -> Result<(), CliError> {
    print_direct_to(&mut io::stdout().lock(), text)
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
    let tokens =
        pqvcs_cli_core::command_tokens::tokenize_command(trimmed).map_err(|err| match err {
            pqvcs_cli_core::command_tokens::CommandTokenizeError::UnterminatedSingleQuote
            | pqvcs_cli_core::command_tokens::CommandTokenizeError::UnterminatedDoubleQuote => {
                bad("ui.pager", "unterminated quote in pager command")
            }
        })?;
    if tokens.first().is_none_or(String::is_empty) {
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
) -> Option<(PathBuf, Vec<String>)> {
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
fn default_pager_command() -> Option<(PathBuf, Vec<String>)> {
    Some((PathBuf::from(DEFAULT_PAGER_PROGRAM), default_pager_args()))
}

#[cfg(windows)]
fn default_pager_command() -> Option<(PathBuf, Vec<String>)> {
    if let Some(path_less) = crate::executable::find_on_path(OsStr::new(DEFAULT_PAGER_PROGRAM)) {
        return resolve_windows_default_pager(Some(path_less), None);
    }
    let git_exe = crate::env::var_os("ORD_GIT")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| crate::executable::find_on_path(OsStr::new("git")));
    resolve_windows_default_pager(None, git_exe.as_deref())
}

/// Resolves the default Windows pager when `ORD_PAGER` and `PAGER` are unset:
/// prefers `less` on `PATH`, then probes `usr\bin\less.exe` and `bin\less.exe`
/// relative to the selected Git executable, returning `None` if neither exists.
#[cfg(any(windows, test))]
pub(super) fn resolve_windows_default_pager(
    path_less: Option<PathBuf>,
    git_exe: Option<&Path>,
) -> Option<(PathBuf, Vec<String>)> {
    if let Some(path_less) = path_less {
        return Some((path_less, default_pager_args()));
    }
    let less_exe = git_exe.and_then(find_windows_less_relative_to_git)?;
    Some((less_exe, default_pager_args()))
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

/// Resolves whether stdout paging should be enabled given CLI flags, verbosity,
/// configured `ui.pager`, and stdout TTY status.
pub(super) fn resolve_pager_enabled(
    no_pager: bool,
    verbosity: Verbosity,
    configured_pager: Option<&str>,
    stdout_is_tty: &mut impl FnMut() -> bool,
) -> bool {
    if no_pager || verbosity.is_quiet() || !stdout_is_tty() {
        return false;
    }
    if configured_pager.map(str::trim) == Some("never") {
        if let Ok(spec) = crate::env::var("ORD_PAGER") {
            return split_pager_command(&spec).is_some();
        }
        if let Ok(spec) = crate::env::var("PAGER") {
            return split_pager_command(&spec).is_some();
        }
        return false;
    }
    true
}

/// Splits a pager command string into program and arguments using the shared
/// platform-aware non-shell command tokenizer.
fn split_pager_command(spec: &str) -> Option<(PathBuf, Vec<String>)> {
    let words = pqvcs_cli_core::command_tokens::tokenize_command(spec).ok()?;
    let mut iter = words.into_iter();
    let program = iter.next()?;
    if program.is_empty() {
        return None;
    }
    Some((PathBuf::from(program), iter.collect()))
}

/// Attempts to spawn `program` with `args` and pipe `text` into its stdin.
/// Returns `Ok(true)` if the pager ran (including early `BrokenPipe` exit),
/// `Ok(false)` if spawning failed so the caller can fall back to direct stdout.
pub(super) fn try_run_pager(
    program: impl AsRef<Path>,
    args: &[String],
    text: &str,
) -> Result<bool, CliError> {
    let program = program.as_ref();
    let Ok(mut command) = crate::executable::command_for_script(program.as_os_str(), None) else {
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
                    path: program.to_path_buf(),
                    source: e,
                });
            }
            _ => {}
        }
    }
    let _ = child.wait();
    Ok(true)
}

#[cfg(test)]
mod tests;
