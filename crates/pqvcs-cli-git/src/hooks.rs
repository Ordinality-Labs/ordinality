//! Native pre-save hooks and opt-in colocated Git `pre-commit` hook bridge.
//!
//! Pre-save hooks run before `ord save` acquires `LockMode::Write`, snapshots
//! the working copy, mints an agent proof, or appends `op_type::SAVE`. This
//! lets hooks run read-only `ord` commands without lock contention and lets
//! formatters update working-copy files before snapshotting.
//!
//! Every hook subprocess runs with:
//! - the repository root as its working directory (regardless of `-C` / `-R`),
//! - `ORD_AGENT_KEY`, `ORD_AGENT_RUN`, and Git repository/config override
//!   variables scrubbed from its environment,
//! - deterministic metadata variables (`ORD_REPO_ROOT`, `ORD_SIGNER_KIND`),
//! - inherited stdout/stderr so hook output streams directly to the caller.

#[cfg(any(windows, test))]
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use crate::git::binary::{Git, GitHooksPath, REMOVED_ENVIRONMENT};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::AGENT_RUN_VAR;
use pqvcs_cli_core::repo::Config;

/// Repository-root metadata variable passed to every hook subprocess.
pub const HOOK_REPO_ROOT_ENV: &str = "ORD_REPO_ROOT";
/// Signer kind metadata variable (`"device"` or `"agent"`) passed to hooks.
pub const HOOK_SIGNER_KIND_ENV: &str = "ORD_SIGNER_KIND";

/// Signer category exposed to pre-save hooks via [`HOOK_SIGNER_KIND_ENV`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerKind {
    /// Human device signer (`Signer::Device`).
    Device,
    /// Delegated `ord agent` signer (`Signer::Agent`).
    Agent,
}

impl SignerKind {
    /// Stable lowercase string value exported in [`HOOK_SIGNER_KIND_ENV`].
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::Agent => "agent",
        }
    }
}

/// Returns `true` if any pre-save hook may need to run (native `.ord/hooks/pre-save`,
/// configured `pre_save_hook`, or opt-in colocated Git `pre-commit`).
///
/// Spawns no subprocesses so callers holding `LockMode::Write` can check hook
/// presence first, drop the lock only when hooks are active, and avoid
/// reopening the repository on the common no-hook path. Invalid native hook
/// files (non-regular files or broken symlinks) still fail immediately.
pub fn has_pre_save_hooks(
    repo_root: &Path,
    config: &Config,
    colocated: bool,
) -> Result<bool, CliError> {
    let native_base = repo_root.join(".ord").join("hooks").join("pre-save");
    if resolve_hook_executable(&native_base, ".ord/hooks/pre-save", false)?.is_some() {
        return Ok(true);
    }
    if config.pre_save_hook.is_some() {
        return Ok(true);
    }
    if config.git_pre_commit_hook && colocated {
        return Ok(true);
    }
    Ok(false)
}

/// Runs all active pre-save hooks in deterministic order:
/// 1. Native `.ord/hooks/pre-save` executable (when
///    `config.allow_tracked_pre_save_hook` is `true` and the hook is present).
/// 2. Configured `pre_save_hook` shell command from `.ord/config` (when set).
/// 3. Colocated Git `pre-commit` hook (when `config.git_pre_commit_hook` and
///    `colocated` are both `true`).
pub fn run_pre_save(
    repo_root: &Path,
    config: &Config,
    colocated: bool,
    signer_kind: SignerKind,
) -> Result<(), CliError> {
    let native_base = repo_root.join(".ord").join("hooks").join("pre-save");
    if config.allow_tracked_pre_save_hook {
        if let Some(hook_path) =
            resolve_hook_executable(&native_base, ".ord/hooks/pre-save", false)?
        {
            run_hook_file(repo_root, &hook_path, ".ord/hooks/pre-save", signer_kind)?;
        }
    } else if has_any_hook_candidate(&native_base) {
        eprintln!(
            "ord: warning: skipping .ord/hooks/pre-save (run `ord config set allow_tracked_pre_save_hook true` to enable)"
        );
    }

    if let Some(command) = &config.pre_save_hook {
        run_shell_command(repo_root, command, "config pre_save_hook", signer_kind)?;
    }

    if config.git_pre_commit_hook && colocated {
        if let Some(git_hook) = resolve_git_pre_commit_hook(repo_root)? {
            let label = format!("git pre-commit ({})", git_hook.display());
            run_hook_file(repo_root, &git_hook, &label, signer_kind)?;
        }
    }

    Ok(())
}

fn has_any_hook_candidate(base_path: &Path) -> bool {
    platform_hook_candidates(base_path)
        .into_iter()
        .any(|candidate| fs::symlink_metadata(&candidate).is_ok())
}

/// Resolves the active Git `pre-commit` hook path for a colocated repository,
/// honoring `core.hooksPath` without applying `HOOKS_OVERRIDE`.
pub(crate) fn resolve_git_pre_commit_hook(repo_root: &Path) -> Result<Option<PathBuf>, CliError> {
    let git = Git::find(repo_root).map_err(|unavailable| CliError::HookFailed {
        hook: "git pre-commit".to_owned(),
        reason: unavailable.0.to_owned(),
    })?;
    let hooks_dir = match git.read_hooks_path()? {
        GitHooksPath::Unset => git.git_dir().join("hooks"),
        GitHooksPath::Disabled => return Ok(None),
        GitHooksPath::Custom(path) => path,
    };
    let candidate = hooks_dir.join("pre-commit");
    resolve_hook_executable(&candidate, "git pre-commit", true)
}

/// Validates and selects an executable hook file at `base_path`.
///
/// Refuses non-regular files (such as FIFOs, broken symlinks, directories, or
/// device nodes) so a hostile repository cannot hang `ord save`.
///
/// When `allow_not_a_dir` is true, `ErrorKind::NotADirectory` is treated as
/// absent (for example, `core.hooksPath=/dev/null` on Unix).
fn resolve_hook_executable(
    base_path: &Path,
    label: &str,
    allow_not_a_dir: bool,
) -> Result<Option<PathBuf>, CliError> {
    let candidates = platform_hook_candidates(base_path);
    for candidate in candidates {
        match inspect_hook_file(&candidate, label, allow_not_a_dir)? {
            HookPresence::Missing => continue,
            #[cfg(unix)]
            HookPresence::NotExecutable => return Ok(None),
            HookPresence::Ready => return Ok(Some(candidate)),
        }
    }
    Ok(None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HookPresence {
    Missing,
    #[cfg(unix)]
    NotExecutable,
    Ready,
}

fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink() || pqvcs_cli_core::helpers::is_reparse_point(meta)
}

fn inspect_hook_file(
    path: &Path,
    label: &str,
    allow_not_a_dir: bool,
) -> Result<HookPresence, CliError> {
    let sym_meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(HookPresence::Missing),
        Err(err) if allow_not_a_dir && err.kind() == io::ErrorKind::NotADirectory => {
            return Ok(HookPresence::Missing);
        }
        Err(err) => {
            return Err(CliError::HookFailed {
                hook: label.to_owned(),
                reason: format!("cannot inspect {}: {err}", path.display()),
            });
        }
    };

    if is_symlink_or_reparse_point(&sym_meta) {
        return Err(CliError::HookFailed {
            hook: label.to_owned(),
            reason: format!("refusing symlink at {}", path.display()),
        });
    }

    if !sym_meta.is_file() {
        return Err(CliError::HookFailed {
            hook: label.to_owned(),
            reason: format!("refusing non-regular file at {}", path.display()),
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if sym_meta.permissions().mode() & 0o111 == 0 {
            return Ok(HookPresence::NotExecutable);
        }
    }

    Ok(HookPresence::Ready)
}

/// Ensures neither the hook file itself nor its parent hook directory
/// components are symlinks (or Windows reparse points).
fn verify_no_symlink_components(
    repo_root: &Path,
    hook_path: &Path,
    label: &str,
) -> Result<(), CliError> {
    let check_entry = |entry: &Path| -> Result<fs::Metadata, CliError> {
        let meta = fs::symlink_metadata(entry).map_err(|err| CliError::HookFailed {
            hook: label.to_owned(),
            reason: format!("cannot inspect {}: {err}", entry.display()),
        })?;
        if is_symlink_or_reparse_point(&meta) {
            return Err(CliError::HookFailed {
                hook: label.to_owned(),
                reason: format!("refusing symlink at {}", entry.display()),
            });
        }
        Ok(meta)
    };

    let rel_inside_repo =
        pqvcs_cli_core::helpers::strip_repo_prefix(hook_path, repo_root, cfg!(windows)).filter(
            |rel| {
                rel.components()
                    .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
            },
        );

    if let Some(rel) = rel_inside_repo {
        let mut cursor = repo_root.to_path_buf();
        let mut last_meta = None;
        for component in rel.components() {
            if matches!(component, Component::CurDir) {
                continue;
            }
            cursor.push(component);
            last_meta = Some(check_entry(&cursor)?);
        }
        if let Some(meta) = last_meta {
            if !meta.is_file() {
                return Err(CliError::HookFailed {
                    hook: label.to_owned(),
                    reason: format!("refusing non-regular file at {}", hook_path.display()),
                });
            }
        }
    } else {
        if let Some(parent) = hook_path.parent() {
            let _ = check_entry(parent)?;
        }
        let meta = check_entry(hook_path)?;
        if !meta.is_file() {
            return Err(CliError::HookFailed {
                hook: label.to_owned(),
                reason: format!("refusing non-regular file at {}", hook_path.display()),
            });
        }
    }

    Ok(())
}

#[cfg(not(windows))]
fn platform_hook_candidates(base_path: &Path) -> Vec<PathBuf> {
    vec![base_path.to_path_buf()]
}

#[cfg(windows)]
fn platform_hook_candidates(base_path: &Path) -> Vec<PathBuf> {
    let mut candidates = vec![base_path.to_path_buf()];
    if base_path.extension().is_none() {
        let base_os = base_path.as_os_str();
        for ext in [".cmd", ".bat", ".exe"] {
            let mut candidate = base_os.to_os_string();
            candidate.push(ext);
            candidates.push(PathBuf::from(candidate));
        }
    }
    candidates
}

fn run_shell_command(
    repo_root: &Path,
    shell_command: &str,
    label: &str,
    signer_kind: SignerKind,
) -> Result<(), CliError> {
    #[cfg(not(windows))]
    let mut command = {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(shell_command);
        cmd
    };
    #[cfg(windows)]
    let mut command = {
        let mut cmd = Command::new("cmd");
        cmd.arg("/C").arg(shell_command);
        cmd
    };
    prepare_hook_command(&mut command, repo_root, signer_kind);
    run_prepared_command(&mut command, label)
}

fn run_hook_file(
    repo_root: &Path,
    hook_path: &Path,
    label: &str,
    signer_kind: SignerKind,
) -> Result<(), CliError> {
    verify_no_symlink_components(repo_root, hook_path, label)?;
    let mut command = build_hook_file_command(hook_path, label)?;
    prepare_hook_command(&mut command, repo_root, signer_kind);
    run_prepared_command(&mut command, label)
}

#[cfg(not(windows))]
fn build_hook_file_command(hook_path: &Path, _label: &str) -> Result<Command, CliError> {
    Ok(Command::new(hook_path))
}

#[cfg(windows)]
fn build_hook_file_command(hook_path: &Path, label: &str) -> Result<Command, CliError> {
    let ext = hook_path
        .extension()
        .and_then(OsStr::to_str)
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("bat" | "cmd") => {
            let mut cmd = Command::new("cmd");
            cmd.arg("/C").arg(hook_path);
            Ok(cmd)
        }
        Some("exe" | "com") => Ok(Command::new(hook_path)),
        _ => match read_shebang_line(hook_path, label)? {
            Some(line) => {
                let target = parse_shebang(&line, label)?;
                resolve_shebang_command_with(&target, hook_path, label, find_windows_sh)
            }
            None => Ok(Command::new(hook_path)),
        },
    }
}

/// Maximum number of bytes read from the first line of a Windows shebang hook.
#[cfg(any(windows, test))]
const MAX_SHEBANG_BYTES: usize = 512;

/// Parsed interpreter target from a `#!` shebang line on Windows.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum ShebangTarget {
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
#[cfg(any(windows, test))]
fn read_shebang_line(path: &Path, label: &str) -> Result<Option<String>, CliError> {
    use std::io::Read;

    let file = fs::File::open(path).map_err(|err| CliError::HookFailed {
        hook: label.to_owned(),
        reason: format!("cannot open {}: {err}", path.display()),
    })?;
    let mut buf = Vec::new();
    let max_read = (MAX_SHEBANG_BYTES as u64).saturating_add(1);
    file.take(max_read)
        .read_to_end(&mut buf)
        .map_err(|err| CliError::HookFailed {
            hook: label.to_owned(),
            reason: format!("cannot read {}: {err}", path.display()),
        })?;

    if !buf.starts_with(b"#!") {
        return Ok(None);
    }

    let line_bytes = match buf.iter().position(|&b| b == b'\n') {
        Some(nl) => {
            if nl > MAX_SHEBANG_BYTES {
                return Err(CliError::HookFailed {
                    hook: label.to_owned(),
                    reason: format!("shebang line exceeds {MAX_SHEBANG_BYTES} bytes"),
                });
            }
            buf.get(..nl).unwrap_or_default()
        }
        None => {
            if buf.len() > MAX_SHEBANG_BYTES {
                return Err(CliError::HookFailed {
                    hook: label.to_owned(),
                    reason: format!("shebang line exceeds {MAX_SHEBANG_BYTES} bytes"),
                });
            }
            buf.as_slice()
        }
    };

    let line_bytes = line_bytes.strip_suffix(b"\r").unwrap_or(line_bytes);
    let body = line_bytes.strip_prefix(b"#!").unwrap_or_default();
    if body.contains(&0) {
        return Err(CliError::HookFailed {
            hook: label.to_owned(),
            reason: "malformed shebang line: contains NUL byte".to_owned(),
        });
    }
    let text = std::str::from_utf8(body).map_err(|_| CliError::HookFailed {
        hook: label.to_owned(),
        reason: "malformed shebang line: not valid UTF-8".to_owned(),
    })?;
    Ok(Some(text.to_owned()))
}

/// Parses the body of a `#!` shebang line (with `#!` and line endings removed)
/// into a [`ShebangTarget`].
#[cfg(any(windows, test))]
fn parse_shebang(body: &str, label: &str) -> Result<ShebangTarget, CliError> {
    let malformed = |reason: String| CliError::HookFailed {
        hook: label.to_owned(),
        reason,
    };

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
        "/usr/bin/env" | "/bin/env" | "env" => parse_env_shebang(rest, label),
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
#[cfg(any(windows, test))]
fn parse_env_shebang(rest: &str, label: &str) -> Result<ShebangTarget, CliError> {
    let malformed = |reason: String| CliError::HookFailed {
        hook: label.to_owned(),
        reason,
    };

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
#[cfg(any(windows, test))]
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
/// [`prepare_hook_command`], appending any shebang arguments and `hook_path`.
#[cfg(any(windows, test))]
fn resolve_shebang_command_with(
    target: &ShebangTarget,
    hook_path: &Path,
    label: &str,
    find_sh: impl FnOnce() -> Option<PathBuf>,
) -> Result<Command, CliError> {
    match target {
        ShebangTarget::PosixShell { raw, args } => {
            let Some(sh) = find_sh() else {
                return Err(CliError::HookFailed {
                    hook: label.to_owned(),
                    reason: format!(
                        "shebang interpreter '{raw}' not found on PATH (no POSIX shell sh.exe available)"
                    ),
                });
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
                    if matches!(basename, "sh" | "bash") {
                        if let Some(sh) = find_sh() {
                            let mut cmd = Command::new(sh);
                            cmd.args(args);
                            cmd.arg(hook_path);
                            return Ok(cmd);
                        }
                    }
                    return Err(CliError::HookFailed {
                        hook: label.to_owned(),
                        reason: format!(
                            "shebang interpreter '{raw}' (resolved as '{basename}') not found on PATH"
                        ),
                    });
                }
            } else if matches!(program.as_str(), "sh" | "bash") {
                if let Some(sh) = find_sh() {
                    let mut cmd = Command::new(sh);
                    cmd.args(args);
                    cmd.arg(hook_path);
                    return Ok(cmd);
                }
            }

            Err(CliError::HookFailed {
                hook: label.to_owned(),
                reason: format!("shebang interpreter '{raw}' not found on PATH"),
            })
        }
    }
}

#[cfg(windows)]
fn find_windows_sh() -> Option<PathBuf> {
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

fn prepare_hook_command(command: &mut Command, repo_root: &Path, signer_kind: SignerKind) {
    command
        .current_dir(repo_root)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    pqvcs_cli_core::env::apply_to_command(command);
    for variable in REMOVED_ENVIRONMENT {
        command.env_remove(variable);
    }
    command.env_remove(AGENT_RUN_VAR);
    command.env(HOOK_REPO_ROOT_ENV, repo_root);
    command.env(HOOK_SIGNER_KIND_ENV, signer_kind.as_str());
}

fn run_prepared_command(command: &mut Command, label: &str) -> Result<(), CliError> {
    let status = status_with_retry(command).map_err(|err| CliError::HookFailed {
        hook: label.to_owned(),
        reason: err.to_string(),
    })?;
    if status.success() {
        return Ok(());
    }
    let reason = match status.code() {
        Some(code) => format!("exited with status {code}"),
        None => "terminated by signal".to_owned(),
    };
    Err(CliError::HookFailed {
        hook: label.to_owned(),
        reason,
    })
}

#[cfg(unix)]
fn status_with_retry(command: &mut Command) -> io::Result<std::process::ExitStatus> {
    for attempt in 0u32..8 {
        match command.status() {
            Ok(status) => return Ok(status),
            Err(err) if err.kind() == io::ErrorKind::ExecutableFileBusy && attempt < 7 => {
                let shift = attempt.min(3);
                std::thread::sleep(std::time::Duration::from_millis(2u64 << shift));
            }
            Err(err) => return Err(err),
        }
    }
    command.status()
}

#[cfg(not(unix))]
fn status_with_retry(command: &mut Command) -> io::Result<std::process::ExitStatus> {
    command.status()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::binary::test_support::{isolate_git_env, real_git, EnvGuard, TestDir};
    use pqvcs_cli_core::keys::AGENT_KEY_VAR;
    use pqvcs_kernel::crypto::keys::Profile;
    use pqvcs_kernel::hash::HashAlgorithm;

    fn sample_config() -> Config {
        Config {
            format: 1,
            repository: [0x11; 16],
            hash: HashAlgorithm::Sha384,
            profile: Profile::Default,
            case_insensitive: false,
            normalization: pqvcs_cli_core::wc::portable::Normalization::None,
            max_new_file_size: pqvcs_cli_core::repo::DEFAULT_MAX_NEW_FILE_SIZE,
            git_provenance_trailers: pqvcs_cli_core::repo::DEFAULT_GIT_PROVENANCE_TRAILERS,
            mergetool: None,
            pre_save_hook: None,
            allow_tracked_pre_save_hook: false,
            git_pre_commit_hook: false,
        }
    }

    fn write_hook(path: &Path, unix: &str, windows: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        #[cfg(windows)]
        {
            let _ = unix;
            fs::write(path, windows).unwrap();
        }
        #[cfg(not(windows))]
        {
            let _ = windows;
            fs::write(path, unix).unwrap();
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn configured_hook_scrubs_agent_env_and_sets_metadata() {
        let dir = TestDir::new("hook-env-scrub");
        let root = dir.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        let report = root.join("env-report.txt");
        let mut env = EnvGuard::new();
        env.set(AGENT_KEY_VAR, "secret-agent-key-material");
        env.set(AGENT_RUN_VAR, "0123456789abcdef0123456789abcdef");
        env.set("GIT_DIR", "/tmp/wrong-git");

        let mut cfg = sample_config();
        #[cfg(not(windows))]
        {
            cfg.pre_save_hook = Some(
                "printf 'key=%s\\nrun=%s\\ngit=%s\\nsigner=%s\\nroot=%s\\ncwd=%s\\n' \
                 \"${ORD_AGENT_KEY:-absent}\" \"${ORD_AGENT_RUN:-absent}\" \
                 \"${GIT_DIR:-absent}\" \"$ORD_SIGNER_KIND\" \"$ORD_REPO_ROOT\" \"$(pwd)\" \
                 > env-report.txt"
                    .to_owned(),
            );
        }
        #[cfg(windows)]
        {
            cfg.pre_save_hook = Some(
                "(echo key=%ORD_AGENT_KEY%& echo run=%ORD_AGENT_RUN%& echo git=%GIT_DIR%& \
                 echo signer=%ORD_SIGNER_KIND%& echo root=%ORD_REPO_ROOT%& echo cwd=%CD%) > env-report.txt"
                    .to_owned(),
            );
        }

        run_pre_save(&root, &cfg, false, SignerKind::Agent).unwrap();
        let text = fs::read_to_string(&report).unwrap();
        assert!(!text.contains("secret-agent-key-material"), "{text}");
        assert!(!text.contains("0123456789abcdef0123456789abcdef"), "{text}");
        assert!(!text.contains("/tmp/wrong-git"), "{text}");
        assert!(text.contains("signer=agent"), "{text}");
        assert!(
            text.contains(&format!("root={}", root.display())),
            "missing repo root in {text}"
        );
    }

    #[test]
    fn native_hook_is_skipped_unless_explicitly_allowed() {
        let dir = TestDir::new("hook-default-opt-out");
        let root = dir.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        #[cfg(windows)]
        let hook_path = root.join(".ord").join("hooks").join("pre-save.cmd");
        #[cfg(not(windows))]
        let hook_path = root.join(".ord").join("hooks").join("pre-save");
        write_hook(
            &hook_path,
            "#!/bin/sh\necho ran > marker.txt\n",
            "@echo off\r\necho ran> marker.txt\r\n",
        );

        let mut cfg = sample_config();
        assert!(!cfg.allow_tracked_pre_save_hook);
        run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap();
        assert!(
            !root.join("marker.txt").exists(),
            "native hook must not execute when allow_tracked_pre_save_hook is false"
        );

        cfg.allow_tracked_pre_save_hook = true;
        run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap();
        assert!(root.join("marker.txt").is_file());
    }

    #[test]
    fn non_regular_hook_files_are_refused() {
        let dir = TestDir::new("hook-non-regular");
        let root = dir.path().join("repo");
        let hook_path = root.join(".ord").join("hooks").join("pre-save");
        fs::create_dir_all(&hook_path).unwrap();

        let mut cfg = sample_config();
        cfg.allow_tracked_pre_save_hook = true;

        let err = run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap_err();
        assert!(
            matches!(err, CliError::HookFailed { .. }),
            "expected HookFailed for directory, got {err:?}"
        );
        fs::remove_dir(&hook_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            // Broken symlink is refused.
            symlink(root.join("does-not-exist"), &hook_path).unwrap();
            let err = run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap_err();
            assert!(
                matches!(err, CliError::HookFailed { .. }),
                "expected HookFailed for broken symlink, got {err:?}"
            );
            fs::remove_file(&hook_path).unwrap();

            // Valid symlink pointing to an executable regular file is also refused.
            let target_script = dir.path().join("real-hook.sh");
            write_hook(
                &target_script,
                "#!/bin/sh\necho symlink-ran > symlink-marker.txt\n",
                "",
            );
            symlink(&target_script, &hook_path).unwrap();
            let err = run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap_err();
            assert!(
                matches!(err, CliError::HookFailed { .. }),
                "expected HookFailed for valid symlink, got {err:?}"
            );
            assert!(!root.join("symlink-marker.txt").exists());
            fs::remove_file(&hook_path).unwrap();

            // FIFO is refused without blocking.
            crate::mkfifo_for_test(&hook_path, "0700");
            let err = run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap_err();
            assert!(
                matches!(err, CliError::HookFailed { .. }),
                "expected HookFailed for FIFO, got {err:?}"
            );
            fs::remove_file(&hook_path).unwrap();

            // Symlinked parent directory (.ord/hooks -> external dir) is refused.
            let external_hooks = dir.path().join("external-hooks");
            write_hook(
                &external_hooks.join("pre-save"),
                "#!/bin/sh\necho parent-symlink-ran > parent-marker.txt\n",
                "",
            );
            let hooks_dir = root.join(".ord").join("hooks");
            fs::remove_dir(&hooks_dir).unwrap();
            symlink(&external_hooks, &hooks_dir).unwrap();
            let err = run_pre_save(&root, &cfg, false, SignerKind::Device).unwrap_err();
            assert!(
                matches!(err, CliError::HookFailed { .. }),
                "expected HookFailed for symlinked parent directory, got {err:?}"
            );
            assert!(!root.join("parent-marker.txt").exists());
        }
    }

    #[test]
    fn git_pre_commit_resolution_respects_core_hooks_path_and_default_fallback() {
        let dir = TestDir::new("hook-git-path");
        let home = TestDir::new("hook-git-home");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, home.path());
        env.remove("ORD_GIT");

        let root = dir.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        assert!(real_git(&root, &["init", "--quiet", "--template="])
            .status
            .success());

        // Default fallback: .git/hooks/pre-commit.
        #[cfg(windows)]
        let default_hook = root.join(".git/hooks/pre-commit.cmd");
        #[cfg(not(windows))]
        let default_hook = root.join(".git/hooks/pre-commit");
        write_hook(
            &default_hook,
            "#!/bin/sh\necho default > ran.txt\n",
            "@echo off\r\necho default> ran.txt\r\n",
        );
        assert_eq!(
            resolve_git_pre_commit_hook(&root).unwrap(),
            Some(default_hook.clone())
        );

        // Relative core.hooksPath overrides default.
        assert!(real_git(&root, &["config", "core.hooksPath", ".githooks"])
            .status
            .success());
        #[cfg(windows)]
        let custom_rel = root.join(".githooks/pre-commit.cmd");
        #[cfg(not(windows))]
        let custom_rel = root.join(".githooks/pre-commit");
        write_hook(
            &custom_rel,
            "#!/bin/sh\necho custom-rel > ran.txt\n",
            "@echo off\r\necho custom-rel> ran.txt\r\n",
        );
        assert_eq!(
            resolve_git_pre_commit_hook(&root).unwrap(),
            Some(custom_rel.clone())
        );

        // Absolute core.hooksPath overrides relative.
        let abs_dir = dir.path().join("abs-hooks");
        #[cfg(windows)]
        let custom_abs = abs_dir.join("pre-commit.cmd");
        #[cfg(not(windows))]
        let custom_abs = abs_dir.join("pre-commit");
        write_hook(
            &custom_abs,
            "#!/bin/sh\necho custom-abs > ran.txt\n",
            "@echo off\r\necho custom-abs> ran.txt\r\n",
        );
        assert!(real_git(
            &root,
            &["config", "core.hooksPath", abs_dir.to_str().unwrap()]
        )
        .status
        .success());
        assert_eq!(
            resolve_git_pre_commit_hook(&root).unwrap(),
            Some(custom_abs)
        );
    }

    #[test]
    fn shebang_parsing_supports_posix_shells_env_split_crlf_and_rejects_malformed() {
        assert_eq!(
            parse_shebang("/bin/sh", "hook").unwrap(),
            ShebangTarget::PosixShell {
                raw: "/bin/sh".to_owned(),
                args: vec![],
            }
        );
        assert_eq!(
            parse_shebang("/usr/bin/sh -e", "hook").unwrap(),
            ShebangTarget::PosixShell {
                raw: "/usr/bin/sh".to_owned(),
                args: vec!["-e".to_owned()],
            }
        );
        assert_eq!(
            parse_shebang("/bin/bash", "hook").unwrap(),
            ShebangTarget::PosixShell {
                raw: "/bin/bash".to_owned(),
                args: vec![],
            }
        );
        assert_eq!(
            parse_shebang("/usr/bin/bash", "hook").unwrap(),
            ShebangTarget::PosixShell {
                raw: "/usr/bin/bash".to_owned(),
                args: vec![],
            }
        );
        assert_eq!(
            parse_shebang("/usr/bin/env python3", "hook").unwrap(),
            ShebangTarget::Command {
                raw: "python3".to_owned(),
                program: "python3".to_owned(),
                args: vec![],
            }
        );
        assert_eq!(
            parse_shebang("/usr/bin/env node", "hook").unwrap(),
            ShebangTarget::Command {
                raw: "node".to_owned(),
                program: "node".to_owned(),
                args: vec![],
            }
        );
        assert_eq!(
            parse_shebang("/usr/bin/env pwsh", "hook").unwrap(),
            ShebangTarget::Command {
                raw: "pwsh".to_owned(),
                program: "pwsh".to_owned(),
                args: vec![],
            }
        );
        assert_eq!(
            parse_shebang("/usr/bin/env -S python3 -u", "hook").unwrap(),
            ShebangTarget::Command {
                raw: "python3".to_owned(),
                program: "python3".to_owned(),
                args: vec!["-u".to_owned()],
            }
        );
        assert_eq!(
            parse_shebang(
                "/usr/bin/env -S node --no-warnings \"arg with spaces\"",
                "hook"
            )
            .unwrap(),
            ShebangTarget::Command {
                raw: "node".to_owned(),
                program: "node".to_owned(),
                args: vec!["--no-warnings".to_owned(), "arg with spaces".to_owned()],
            }
        );
        assert_eq!(
            parse_shebang("/usr/bin/python3", "hook").unwrap(),
            ShebangTarget::Command {
                raw: "/usr/bin/python3".to_owned(),
                program: "/usr/bin/python3".to_owned(),
                args: vec![],
            }
        );

        for bad in [
            "",
            "   ",
            "/usr/bin/env",
            "/usr/bin/env   ",
            "/usr/bin/env -S",
            "/usr/bin/env -S   ",
            "/usr/bin/env -S \"unterminated",
            "/usr/bin/env -i",
            "/usr/bin/",
        ] {
            let err = parse_shebang(bad, "hook").unwrap_err();
            assert!(
                matches!(err, CliError::HookFailed { .. }),
                "expected HookFailed for {bad:?}, got {err:?}"
            );
        }

        // Bounded first-line reading handles CRLF, non-shebang files, and overlong lines.
        let dir = TestDir::new("hook-shebang-read");
        let crlf_hook = dir.path().join("crlf-hook");
        fs::write(&crlf_hook, "#!/usr/bin/env python3\r\nprint('hi')\r\n").unwrap();
        assert_eq!(
            read_shebang_line(&crlf_hook, "hook").unwrap(),
            Some("/usr/bin/env python3".to_owned())
        );

        let no_shebang = dir.path().join("plain-hook");
        fs::write(&no_shebang, "echo hello\n").unwrap();
        assert_eq!(read_shebang_line(&no_shebang, "hook").unwrap(), None);

        let overlong = dir.path().join("overlong-hook");
        let mut long_line = String::from("#!/usr/bin/env ");
        long_line.push_str(&"a".repeat(MAX_SHEBANG_BYTES + 16));
        long_line.push('\n');
        fs::write(&overlong, long_line).unwrap();
        let err = read_shebang_line(&overlong, "hook").unwrap_err();
        assert!(matches!(err, CliError::HookFailed { .. }), "{err:?}");
    }

    #[test]
    fn shebang_resolution_resolves_path_interpreters_and_errors_when_missing() {
        let dir = TestDir::new("hook-shebang-resolve");
        let bin = dir.path().join("bin");
        fs::create_dir_all(&bin).unwrap();

        #[cfg(windows)]
        let (py_name, node_name) = ("ord-test-python3.cmd", "ord-test-node.cmd");
        #[cfg(not(windows))]
        let (py_name, node_name) = ("ord-test-python3", "ord-test-node");

        let py_shim = bin.join(py_name);
        let node_shim = bin.join(node_name);
        write_hook(&py_shim, "#!/bin/sh\nexit 0\n", "@echo off\r\n");
        write_hook(&node_shim, "#!/bin/sh\nexit 0\n", "@echo off\r\n");

        let mut env = EnvGuard::new();
        env.set("PATH", &bin);
        #[cfg(windows)]
        env.set("PATHEXT", ".CMD;.EXE;.BAT");

        let hook_path = dir.path().join("pre-save");
        let fake_sh = bin.join("sh.exe");

        // 1. POSIX shell maps to find_sh().
        let sh_target = parse_shebang("/bin/sh -e", "hook").unwrap();
        let sh_cmd =
            resolve_shebang_command_with(&sh_target, &hook_path, "hook", || Some(fake_sh.clone()))
                .unwrap();
        assert_eq!(sh_cmd.get_program(), fake_sh.as_os_str());
        assert_eq!(
            sh_cmd.get_args().collect::<Vec<_>>(),
            vec![OsStr::new("-e"), hook_path.as_os_str()]
        );

        // Missing POSIX shell returns descriptive HookFailed.
        let err =
            resolve_shebang_command_with(&sh_target, &hook_path, "hook", || None).unwrap_err();
        assert!(matches!(err, CliError::HookFailed { .. }), "{err:?}");

        // 2. `#!/usr/bin/env -S ord-test-python3 -u` resolves via PATH and preserves `-u`.
        let env_py = parse_shebang("/usr/bin/env -S ord-test-python3 -u", "hook").unwrap();
        let py_cmd = resolve_shebang_command_with(&env_py, &hook_path, "hook", || None).unwrap();
        assert!(
            py_cmd
                .get_program()
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(py_name),
            "unexpected program: {:?}",
            py_cmd.get_program()
        );
        assert_eq!(
            py_cmd.get_args().collect::<Vec<_>>(),
            vec![OsStr::new("-u"), hook_path.as_os_str()]
        );

        // 3. `#!/usr/bin/env ord-test-node` resolves via PATH.
        let env_node = parse_shebang("/usr/bin/env ord-test-node", "hook").unwrap();
        let node_cmd =
            resolve_shebang_command_with(&env_node, &hook_path, "hook", || None).unwrap();
        assert!(
            node_cmd
                .get_program()
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(node_name),
            "unexpected program: {:?}",
            node_cmd.get_program()
        );
        assert_eq!(
            node_cmd.get_args().collect::<Vec<_>>(),
            vec![hook_path.as_os_str()]
        );

        // 4. POSIX absolute path `/usr/bin/ord-test-python3` falls back to basename on PATH.
        let abs_py = parse_shebang("/usr/bin/ord-test-python3", "hook").unwrap();
        let abs_cmd = resolve_shebang_command_with(&abs_py, &hook_path, "hook", || None).unwrap();
        assert!(
            abs_cmd
                .get_program()
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(py_name),
            "unexpected program: {:?}",
            abs_cmd.get_program()
        );

        // 5. Missing interpreter returns descriptive HookFailed.
        let missing = parse_shebang("/usr/bin/env definitely-missing-interp-xyz", "hook").unwrap();
        let err = resolve_shebang_command_with(&missing, &hook_path, "hook", || None).unwrap_err();
        assert!(
            matches!(err, CliError::HookFailed { ref reason, .. } if reason.contains("definitely-missing-interp-xyz")),
            "expected descriptive HookFailed, got {err:?}"
        );

        let missing_abs = parse_shebang("/usr/bin/definitely-missing-interp-xyz", "hook").unwrap();
        let err =
            resolve_shebang_command_with(&missing_abs, &hook_path, "hook", || None).unwrap_err();
        assert!(
            matches!(err, CliError::HookFailed { ref reason, .. } if reason.contains("definitely-missing-interp-xyz")),
            "expected descriptive HookFailed, got {err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn verify_no_symlink_components_walks_nested_intermediate_directories() {
        use std::os::unix::fs::symlink;

        let dir = TestDir::new("hook-nested-symlink");
        let root = dir.path().join("repo");
        let external = dir.path().join("external");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(external.join("sub")).unwrap();

        let target_hook = external.join("sub").join("pre-commit");
        write_hook(&target_hook, "#!/bin/sh\nexit 0\n", "");

        // repo/link -> external, so repo/link/sub/pre-commit has a real immediate
        // parent (`sub`) and real file (`pre-commit`), but an intermediate symlink (`link`).
        symlink(&external, root.join("link")).unwrap();
        let hook_path = root.join("link").join("sub").join("pre-commit");
        let err = verify_no_symlink_components(&root, &hook_path, "git pre-commit").unwrap_err();
        assert!(
            matches!(err, CliError::HookFailed { ref reason, .. } if reason.contains("refusing symlink")),
            "expected symlink refusal for intermediate dir, got {err:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn verify_no_symlink_components_walks_intermediate_dirs_across_windows_prefix_and_drive_case() {
        let dir = TestDir::new("hook-win-prefix-junction");
        let root = dir.path().join("repo");
        let external = dir.path().join("external");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(external.join("sub")).unwrap();

        let target_hook = external.join("sub").join("pre-commit.cmd");
        write_hook(&target_hook, "", "@echo off\r\n");

        // Create a directory junction at repo\link -> external (no admin privileges needed).
        let link = root.join("link");
        let status = Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(&link)
            .arg(&external)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");

        let canon_root = fs::canonicalize(&root).unwrap();
        let canon_str = canon_root.to_str().unwrap();
        let non_verbatim = canon_str.strip_prefix(r"\\?\").unwrap_or(canon_str);
        let non_verbatim_root = PathBuf::from(non_verbatim);

        // 1. Verbatim `repo_root` vs non-verbatim `hook_path`.
        let hook_non_verbatim = non_verbatim_root
            .join("link")
            .join("sub")
            .join("pre-commit.cmd");
        let err = verify_no_symlink_components(&canon_root, &hook_non_verbatim, "git pre-commit")
            .unwrap_err();
        assert!(
            matches!(err, CliError::HookFailed { ref reason, .. } if reason.contains("refusing symlink")),
            "expected symlink refusal across verbatim mismatch, got {err:?}"
        );

        // 2. Different drive-letter casing between `repo_root` and `hook_path`.
        let mut flipped = non_verbatim.to_owned();
        if let Some(first) = flipped.chars().next() {
            let toggled = if first.is_ascii_uppercase() {
                first.to_ascii_lowercase()
            } else {
                first.to_ascii_uppercase()
            };
            flipped.replace_range(..first.len_utf8(), &toggled.to_string());
        }
        let hook_flipped_drive = PathBuf::from(flipped)
            .join("link")
            .join("sub")
            .join("pre-commit.cmd");
        let err =
            verify_no_symlink_components(&non_verbatim_root, &hook_flipped_drive, "git pre-commit")
                .unwrap_err();
        assert!(
            matches!(err, CliError::HookFailed { ref reason, .. } if reason.contains("refusing symlink")),
            "expected symlink refusal across drive-letter casing mismatch, got {err:?}"
        );
    }
}
