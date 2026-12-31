//! Windows `#!` shebang parsing and interpreter resolution for hooks.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::exec::hook_failed;
use pqvcs_cli_core::error::CliError;

/// Maximum number of bytes read from the first line of a Windows shebang hook.
#[doc(hidden)]
pub const MAX_SHEBANG_BYTES: usize = 512;

/// Parsed interpreter target from a `#!` shebang line on Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum ShebangTarget {
    /// POSIX shell (`/bin/sh`, `/usr/bin/sh`, `/bin/bash`, `/usr/bin/bash`)
    /// routed to the Windows POSIX shell discovered by `find_windows_sh`.
    PosixShell { raw: String, args: Vec<String> },
    /// Interpreter resolved through `pqvcs_cli_core::executable::command_for`
    /// (with POSIX absolute path basename fallback when no literal file exists).
    Command {
        raw: String,
        program: String,
        args: Vec<String>,
    },
}

/// Reads the first line of `path` (bounded to [`MAX_SHEBANG_BYTES`]) if it
/// begins with `#!`.
///
/// Returns `Ok(None)` when the file does not start with `#!`, or
/// `Err(CliError::HookFailed)` when the file cannot be read, the shebang line
/// exceeds [`MAX_SHEBANG_BYTES`], contains NUL bytes, or is not valid UTF-8.
#[doc(hidden)]
pub fn read_shebang_line(
    path: &Path,
    stage: &str,
    label: &str,
) -> Result<Option<String>, CliError> {
    let mut file = fs::File::open(path).map_err(|err| {
        hook_failed(
            stage,
            label,
            format!("cannot open {}: {err}", path.display()),
        )
    })?;
    let mut buf = Vec::new();
    let max_read = (MAX_SHEBANG_BYTES as u64).saturating_add(1);
    pqvcs_kernel::regular_file::append_bounded_from_file(&mut file, &mut buf, None, max_read)
        .map_err(|err| {
            hook_failed(
                stage,
                label,
                format!("cannot read {}: {err}", path.display()),
            )
        })?;

    if !buf.starts_with(b"#!") {
        return Ok(None);
    }

    let line_bytes = match buf.iter().position(|&b| b == b'\n') {
        Some(nl) => {
            if nl > MAX_SHEBANG_BYTES {
                return Err(hook_failed(
                    stage,
                    label,
                    format!("shebang line exceeds {MAX_SHEBANG_BYTES} bytes"),
                ));
            }
            buf.get(..nl).unwrap_or_default()
        }
        None => {
            if buf.len() > MAX_SHEBANG_BYTES {
                return Err(hook_failed(
                    stage,
                    label,
                    format!("shebang line exceeds {MAX_SHEBANG_BYTES} bytes"),
                ));
            }
            buf.as_slice()
        }
    };

    let line_bytes = line_bytes.strip_suffix(b"\r").unwrap_or(line_bytes);
    let body = line_bytes.strip_prefix(b"#!").unwrap_or_default();
    if body.contains(&0) {
        return Err(hook_failed(
            stage,
            label,
            "malformed shebang line: contains NUL byte".to_owned(),
        ));
    }
    let text = std::str::from_utf8(body).map_err(|_| {
        hook_failed(
            stage,
            label,
            "malformed shebang line: not valid UTF-8".to_owned(),
        )
    })?;
    Ok(Some(text.to_owned()))
}

/// Parses the body of a `#!` shebang line (with `#!` and line endings removed)
/// into a [`ShebangTarget`].
#[doc(hidden)]
pub fn parse_shebang(body: &str, stage: &str, label: &str) -> Result<ShebangTarget, CliError> {
    let malformed = |reason: String| hook_failed(stage, label, reason);

    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err(malformed(
            "malformed shebang line: empty interpreter".to_owned(),
        ));
    }

    let (interpreter, rest) = match trimmed.find(char::is_whitespace) {
        Some(idx) => {
            let head = trimmed.get(..idx).unwrap_or_default();
            let tail = trimmed.get(idx..).unwrap_or_default().trim();
            (head, tail)
        }
        None => (trimmed, ""),
    };

    match interpreter {
        "/bin/sh" | "/usr/bin/sh" | "/bin/bash" | "/usr/bin/bash" => {
            let args = if rest.is_empty() {
                Vec::new()
            } else {
                vec![rest.to_owned()]
            };
            Ok(ShebangTarget::PosixShell {
                raw: interpreter.to_owned(),
                args,
            })
        }
        "/usr/bin/env" | "/bin/env" | "env" => parse_env_shebang(rest, stage, label),
        other => {
            if other.starts_with('/') && other.rsplit('/').next().is_none_or(str::is_empty) {
                return Err(malformed(format!(
                    "malformed shebang interpreter '{other}'"
                )));
            }
            let args = if rest.is_empty() {
                Vec::new()
            } else {
                vec![rest.to_owned()]
            };
            Ok(ShebangTarget::Command {
                raw: other.to_owned(),
                program: other.to_owned(),
                args,
            })
        }
    }
}

/// Parses the argument portion of a `#!/usr/bin/env ...` shebang line,
/// supporting `-S` argument splitting and optional `--`.
fn parse_env_shebang(rest: &str, stage: &str, label: &str) -> Result<ShebangTarget, CliError> {
    let malformed = |reason: String| hook_failed(stage, label, reason);

    if rest.is_empty() {
        return Err(malformed(
            "malformed shebang line: missing interpreter after env".to_owned(),
        ));
    }

    if rest == "-S" {
        return Err(malformed(
            "malformed shebang line: missing interpreter after env -S".to_owned(),
        ));
    }

    if let Some(after_s) = rest
        .strip_prefix("-S")
        .filter(|s| s.starts_with(char::is_whitespace))
    {
        let tokens = split_env_s_args(after_s).map_err(malformed)?;
        let mut iter = tokens.into_iter();
        let Some(program) = iter.next() else {
            return Err(malformed(
                "malformed shebang line: missing interpreter after env -S".to_owned(),
            ));
        };
        if program.starts_with('/') && program.rsplit('/').next().is_none_or(str::is_empty) {
            return Err(malformed(format!(
                "malformed shebang interpreter '{program}'"
            )));
        }
        return Ok(ShebangTarget::Command {
            raw: program.clone(),
            program,
            args: iter.collect(),
        });
    }

    let target_str = if rest == "--" {
        return Err(malformed(
            "malformed shebang line: missing interpreter after env --".to_owned(),
        ));
    } else if let Some(after_dd) = rest
        .strip_prefix("--")
        .filter(|s| s.starts_with(char::is_whitespace))
    {
        after_dd.trim()
    } else if rest.starts_with('-') {
        return Err(malformed(format!(
            "malformed shebang line: unsupported env option in '{rest}'"
        )));
    } else {
        rest
    };

    if target_str.is_empty() {
        return Err(malformed(
            "malformed shebang line: missing interpreter after env".to_owned(),
        ));
    }
    if target_str.starts_with('/') && target_str.rsplit('/').next().is_none_or(str::is_empty) {
        return Err(malformed(format!(
            "malformed shebang interpreter '{target_str}'"
        )));
    }

    Ok(ShebangTarget::Command {
        raw: target_str.to_owned(),
        program: target_str.to_owned(),
        args: Vec::new(),
    })
}

/// Splits an `env -S` argument string into tokens, respecting single quotes,
/// double quotes, and backslash escapes.
fn split_env_s_args(input: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut has_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
        } else if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' {
                let Some(next) = chars.next() else {
                    return Err("malformed shebang line: unterminated escape in env -S".to_owned());
                };
                current.push(next);
            } else {
                current.push(ch);
            }
        } else {
            match ch {
                '\'' => {
                    in_single = true;
                    has_token = true;
                }
                '"' => {
                    in_double = true;
                    has_token = true;
                }
                '\\' => {
                    let Some(next) = chars.next() else {
                        return Err(
                            "malformed shebang line: unterminated escape in env -S".to_owned()
                        );
                    };
                    current.push(next);
                    has_token = true;
                }
                c if c.is_whitespace() => {
                    if has_token {
                        tokens.push(std::mem::take(&mut current));
                        has_token = false;
                    }
                }
                c => {
                    current.push(c);
                    has_token = true;
                }
            }
        }
    }

    if in_single || in_double {
        return Err("malformed shebang line: unterminated quote in env -S".to_owned());
    }
    if has_token {
        tokens.push(current);
    }
    Ok(tokens)
}

/// Resolves a parsed [`ShebangTarget`] into a [`Command`] ready for
/// `prepare_hook_command`, appending any shebang arguments and `hook_path`.
#[doc(hidden)]
pub fn resolve_shebang_command_with(
    target: &ShebangTarget,
    hook_path: &Path,
    stage: &str,
    label: &str,
    find_sh: impl FnOnce() -> Option<PathBuf>,
) -> Result<Command, CliError> {
    match target {
        ShebangTarget::PosixShell { raw, args } => {
            let Some(sh) = find_sh() else {
                return Err(hook_failed(
                    stage,
                    label,
                    format!(
                        "shebang interpreter '{raw}' not found on PATH (no POSIX shell sh.exe available)"
                    ),
                ));
            };
            let mut cmd = Command::new(sh);
            cmd.args(args);
            cmd.arg(hook_path);
            Ok(cmd)
        }
        ShebangTarget::Command { raw, program, args } => {
            if pqvcs_cli_core::executable::resolve_executable(OsStr::new(program), None).is_some() {
                let mut cmd = pqvcs_cli_core::executable::command_for(OsStr::new(program), None);
                cmd.args(args);
                cmd.arg(hook_path);
                return Ok(cmd);
            }

            if program.starts_with('/') {
                if let Some(basename) = program.rsplit('/').next().filter(|s| !s.is_empty()) {
                    if pqvcs_cli_core::executable::resolve_executable(OsStr::new(basename), None)
                        .is_some()
                    {
                        let mut cmd =
                            pqvcs_cli_core::executable::command_for(OsStr::new(basename), None);
                        cmd.args(args);
                        cmd.arg(hook_path);
                        return Ok(cmd);
                    }
                    if matches!(basename, "sh" | "bash")
                        && let Some(sh) = find_sh()
                    {
                        let mut cmd = Command::new(sh);
                        cmd.args(args);
                        cmd.arg(hook_path);
                        return Ok(cmd);
                    }
                    return Err(hook_failed(
                        stage,
                        label,
                        format!(
                            "shebang interpreter '{raw}' (resolved as '{basename}') not found on PATH"
                        ),
                    ));
                }
            } else if matches!(program.as_str(), "sh" | "bash")
                && let Some(sh) = find_sh()
            {
                let mut cmd = Command::new(sh);
                cmd.args(args);
                cmd.arg(hook_path);
                return Ok(cmd);
            }

            Err(hook_failed(
                stage,
                label,
                format!("shebang interpreter '{raw}' not found on PATH"),
            ))
        }
    }
}

#[cfg(windows)]
pub(super) fn find_windows_sh() -> Option<PathBuf> {
    if let Some(git_exe) = crate::git::binary::selected_executable() {
        let mut cursor = git_exe.parent();
        while let Some(dir) = cursor {
            for rel in [
                Path::new("usr").join("bin").join("sh.exe"),
                Path::new("bin").join("sh.exe"),
            ] {
                let candidate = dir.join(rel);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
            cursor = dir.parent();
        }
    }
    let path = pqvcs_cli_core::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join("sh.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}
