//! Hook file validation, temporary message file management, environment
//! scrubbing, and cross-platform timeout execution.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use pqvcs_kernel::history::ChangeId;

use super::{SignerKind, HOOK_REPO_ROOT_ENV, HOOK_SIGNER_KIND_ENV, HOOK_STAGE_ENV};
use crate::git::binary::REMOVED_ENVIRONMENT;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::AGENT_RUN_VAR;
use pqvcs_cli_core::private_fs::{create_private_dir, write_private_file};

pub(super) fn hook_failed(stage: &str, label: &str, reason: String) -> CliError {
    CliError::HookFailed {
        stage: stage.to_owned(),
        hook: label.to_owned(),
        reason,
    }
}

pub(super) fn has_any_hook_candidate(base_path: &Path) -> bool {
    platform_hook_candidates(base_path)
        .into_iter()
        .any(|candidate| fs::symlink_metadata(&candidate).is_ok())
}

/// Validates and selects an executable hook file at `base_path`.
///
/// Refuses non-regular files (such as FIFOs, broken symlinks, directories, or
/// device nodes) so a hostile repository cannot hang `ord`.
///
/// When `allow_not_a_dir` is true, `ErrorKind::NotADirectory` is treated as
/// absent (for example, `core.hooksPath=/dev/null` on Unix).
pub(super) fn resolve_hook_executable(
    base_path: &Path,
    stage: &str,
    label: &str,
    allow_not_a_dir: bool,
) -> Result<Option<PathBuf>, CliError> {
    let candidates = platform_hook_candidates(base_path);
    for candidate in candidates {
        match inspect_hook_file(&candidate, stage, label, allow_not_a_dir)? {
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
    stage: &str,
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
            return Err(hook_failed(
                stage,
                label,
                format!("cannot inspect {}: {err}", path.display()),
            ));
        }
    };

    if is_symlink_or_reparse_point(&sym_meta) {
        return Err(hook_failed(
            stage,
            label,
            format!("refusing symlink at {}", path.display()),
        ));
    }

    if !sym_meta.is_file() {
        return Err(hook_failed(
            stage,
            label,
            format!("refusing non-regular file at {}", path.display()),
        ));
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
#[doc(hidden)]
pub fn verify_no_symlink_components(
    repo_root: &Path,
    hook_path: &Path,
    stage: &str,
    label: &str,
) -> Result<(), CliError> {
    let check_entry = |entry: &Path| -> Result<fs::Metadata, CliError> {
        let meta = fs::symlink_metadata(entry).map_err(|err| {
            hook_failed(
                stage,
                label,
                format!("cannot inspect {}: {err}", entry.display()),
            )
        })?;
        if is_symlink_or_reparse_point(&meta) {
            return Err(hook_failed(
                stage,
                label,
                format!("refusing symlink at {}", entry.display()),
            ));
        }
        Ok(meta)
    };

    let folding = pqvcs_cli_core::wc::portable::NameFolding {
        case: cfg!(any(windows, target_os = "macos")),
        normalization: if cfg!(target_os = "macos") {
            pqvcs_cli_core::wc::portable::Normalization::Canonical
        } else {
            pqvcs_cli_core::wc::portable::Normalization::None
        },
    };
    let rel_inside_repo = pqvcs_cli_core::helpers::strip_repo_prefix(hook_path, repo_root, folding)
        .filter(|rel| {
            rel.components()
                .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
        });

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
        if let Some(meta) = last_meta
            && !meta.is_file()
        {
            return Err(hook_failed(
                stage,
                label,
                format!("refusing non-regular file at {}", hook_path.display()),
            ));
        }
    } else {
        let mut cursor = PathBuf::new();
        let mut last_meta = None;
        for component in hook_path.components() {
            match component {
                Component::Prefix(_) | Component::RootDir | Component::CurDir => {
                    cursor.push(component.as_os_str());
                }
                Component::ParentDir | Component::Normal(_) => {
                    cursor.push(component.as_os_str());
                    last_meta = Some(check_entry(&cursor)?);
                }
            }
        }
        let meta = match last_meta {
            Some(meta) => meta,
            None => check_entry(hook_path)?,
        };
        if !meta.is_file() {
            return Err(hook_failed(
                stage,
                label,
                format!("refusing non-regular file at {}", hook_path.display()),
            ));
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
    windows_hook_candidates(base_path)
}

/// Returns candidate hook file paths probed on Windows for `base_path`,
/// including `.cmd`, `.bat`, `.exe`, and `.ps1` when `base_path` has no
/// extension.
#[cfg(any(windows, debug_assertions))]
#[doc(hidden)]
pub fn windows_hook_candidates(base_path: &Path) -> Vec<PathBuf> {
    let mut candidates = vec![base_path.to_path_buf()];
    if base_path.extension().is_none() {
        let base_os = base_path.as_os_str();
        for ext in [".cmd", ".bat", ".exe", ".ps1"] {
            let mut candidate = base_os.to_os_string();
            candidate.push(ext);
            candidates.push(PathBuf::from(candidate));
        }
    }
    candidates
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_shell_command(
    repo_root: &Path,
    shell_command: &str,
    stage: &str,
    label: &str,
    signer_kind: SignerKind,
    extra_args: &[OsString],
    extra_env: &[(&str, &OsStr)],
    timeout: Option<Duration>,
) -> Result<(), CliError> {
    #[cfg(not(windows))]
    let mut command = {
        let mut cmd = pqvcs_cli_core::executable::shell_command(shell_command, None)
            .map_err(|err| hook_failed(stage, label, err.to_string()))?;
        if !extra_args.is_empty() {
            cmd.arg("_").args(extra_args);
        }
        cmd
    };
    #[cfg(windows)]
    let (_wrapper, mut command) = if extra_args.is_empty() {
        (
            None,
            build_windows_shell_command(shell_command, stage, label)?,
        )
    } else {
        let wrapper = TempHookCmdWrapper::write(shell_command, stage, label)?;
        let cmd = build_windows_batch_hook_command(wrapper.path(), extra_args, stage, label)?;
        (Some(wrapper), cmd)
    };
    prepare_hook_command(&mut command, repo_root, stage, signer_kind, extra_env);
    run_prepared_command(&mut command, stage, label, timeout)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_hook_file(
    repo_root: &Path,
    hook_path: &Path,
    stage: &str,
    label: &str,
    signer_kind: SignerKind,
    extra_args: &[OsString],
    extra_env: &[(&str, &OsStr)],
    timeout: Option<Duration>,
) -> Result<(), CliError> {
    verify_no_symlink_components(repo_root, hook_path, stage, label)?;
    let mut command = build_hook_file_command(hook_path, extra_args, stage, label)?;
    prepare_hook_command(&mut command, repo_root, stage, signer_kind, extra_env);
    run_prepared_command(&mut command, stage, label, timeout)
}

/// Private temporary commit-message file for `prepare-commit-msg` and
/// `commit-msg` hooks, cleaned up automatically on drop.
pub(super) struct TempHookMessageFile {
    dir: PathBuf,
    file: PathBuf,
}

pub(super) fn create_private_temp_dir(
    prefix: &str,
    kind: &str,
    stage: &str,
    label: &str,
) -> Result<PathBuf, CliError> {
    let base_tmp = std::env::temp_dir();
    for _ in 0..16u8 {
        let nonce = ChangeId::random()?.render();
        let candidate = base_tmp.join(format!("{prefix}-{}-{nonce}", std::process::id()));
        match create_private_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(hook_failed(
                    stage,
                    label,
                    format!("cannot create temporary {kind} dir: {err}"),
                ));
            }
        }
    }
    Err(hook_failed(
        stage,
        label,
        format!("could not create a unique temporary directory for hook {kind}"),
    ))
}

impl TempHookMessageFile {
    pub(super) fn write(message: &str, stage: &str, label: &str) -> Result<Self, CliError> {
        let dir = create_private_temp_dir("ord-hookmsg", "message", stage, label)?;
        let file = dir.join("COMMIT_EDITMSG");
        let mut content = message.to_owned();
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        if let Err(err) = write_private_file(&file, content.as_bytes()) {
            let _ = fs::remove_dir_all(&dir);
            return Err(hook_failed(
                stage,
                label,
                format!("cannot write temporary message file: {err}"),
            ));
        }
        Ok(Self { dir, file })
    }

    pub(super) fn path(&self) -> &Path {
        &self.file
    }

    pub(super) fn read_back(&self, stage: &str, label: &str) -> Result<String, CliError> {
        let bytes = fs::read(&self.file).map_err(|err| {
            hook_failed(
                stage,
                label,
                format!("cannot read temporary message file: {err}"),
            )
        })?;
        let text = String::from_utf8(bytes).map_err(|_| {
            hook_failed(
                stage,
                label,
                "hook wrote non-UTF-8 commit message".to_owned(),
            )
        })?;
        Ok(text.trim_end_matches(['\r', '\n']).to_owned())
    }
}

impl Drop for TempHookMessageFile {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Private temporary `.cmd` wrapper script for Windows configured shell hooks
/// that receive positional `extra_args` (`%1`, `%*`), cleaned up on drop.
#[cfg(any(windows, debug_assertions))]
#[doc(hidden)]
#[derive(Debug)]
pub struct TempHookCmdWrapper {
    dir: PathBuf,
    file: PathBuf,
}

#[cfg(any(windows, debug_assertions))]
impl TempHookCmdWrapper {
    /// Writes `shell_command` into a private temporary `hook.cmd` wrapper.
    pub fn write(shell_command: &str, stage: &str, label: &str) -> Result<Self, CliError> {
        validate_windows_shell_command(shell_command, stage, label)?;
        let dir = create_private_temp_dir("ord-hookcmd", "wrapper", stage, label)?;
        let file = dir.join("hook.cmd");
        let content = format!("@echo off\r\n{shell_command}\r\n");
        if let Err(err) = write_private_file(&file, content.as_bytes()) {
            let _ = fs::remove_dir_all(&dir);
            return Err(hook_failed(
                stage,
                label,
                format!("cannot write temporary wrapper file: {err}"),
            ));
        }
        Ok(Self { dir, file })
    }

    /// Returns the path to the temporary `.cmd` wrapper script.
    pub fn path(&self) -> &Path {
        &self.file
    }
}

#[cfg(any(windows, debug_assertions))]
impl Drop for TempHookCmdWrapper {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[cfg(any(windows, debug_assertions))]
fn validate_windows_shell_command(
    shell_command: &str,
    stage: &str,
    label: &str,
) -> Result<(), CliError> {
    for byte in shell_command.bytes() {
        if byte == 0 {
            return Err(hook_failed(
                stage,
                label,
                "hook shell command contains NUL byte".to_owned(),
            ));
        }
        if (byte < 0x20 && byte != b'\t') || byte == 0x7f {
            return Err(hook_failed(
                stage,
                label,
                "hook shell command contains unsafe control character".to_owned(),
            ));
        }
    }
    Ok(())
}

#[cfg(any(windows, debug_assertions))]
fn validate_windows_batch_arg(
    value: &OsStr,
    kind: &str,
    stage: &str,
    label: &str,
) -> Result<(), CliError> {
    for &byte in value.as_encoded_bytes() {
        if byte == 0 {
            return Err(hook_failed(
                stage,
                label,
                format!("{kind} contains NUL byte"),
            ));
        }
        if (byte < 0x20 && byte != b'\t') || byte == 0x7f {
            return Err(hook_failed(
                stage,
                label,
                format!("{kind} contains unsafe control character"),
            ));
        }
        if byte == b'"' {
            return Err(hook_failed(
                stage,
                label,
                format!("{kind} contains unsupported double quote"),
            ));
        }
        if byte == b'%' {
            return Err(hook_failed(
                stage,
                label,
                format!("{kind} contains unsupported percent character"),
            ));
        }
    }
    Ok(())
}

#[cfg(any(windows, debug_assertions))]
fn needs_windows_batch_quoting(value: &OsStr) -> bool {
    let bytes = value.as_encoded_bytes();
    bytes.is_empty()
        || bytes.iter().any(|&b| {
            matches!(
                b,
                b' ' | b'\t'
                    | b'&'
                    | b'<'
                    | b'>'
                    | b'('
                    | b')'
                    | b'^'
                    | b'|'
                    | b','
                    | b';'
                    | b'='
                    | b'!'
            )
        })
}

#[cfg(any(windows, debug_assertions))]
fn format_windows_batch_command_line(
    batch_path: &Path,
    extra_args: &[OsString],
    stage: &str,
    label: &str,
) -> Result<OsString, CliError> {
    validate_windows_batch_arg(batch_path.as_os_str(), "hook path", stage, label)?;
    let mut line = OsString::new();
    // Outer quotes ensure `cmd /D /C` strips only the outer pair and preserves
    // inner quoting when both the batch path and arguments contain spaces.
    line.push("\"\"");
    line.push(batch_path.as_os_str());
    line.push("\"");
    for arg in extra_args {
        validate_windows_batch_arg(arg.as_os_str(), "hook argument", stage, label)?;
        line.push(" ");
        if needs_windows_batch_quoting(arg.as_os_str()) {
            line.push("\"");
            line.push(arg);
            line.push("\"");
        } else {
            line.push(arg);
        }
    }
    line.push("\"");
    Ok(line)
}

/// Builds a `cmd /D /C` [`Command`] for a Windows `.bat` or `.cmd` hook with
/// outer quoting that preserves spaced hook paths and spaced `extra_args`.
#[cfg(any(windows, debug_assertions))]
#[doc(hidden)]
pub fn build_windows_batch_hook_command(
    hook_path: &Path,
    extra_args: &[OsString],
    stage: &str,
    label: &str,
) -> Result<Command, CliError> {
    let command_line = format_windows_batch_command_line(hook_path, extra_args, stage, label)?;
    let mut cmd = Command::new("cmd");
    cmd.arg("/D").arg("/C");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.raw_arg(command_line);
    }
    #[cfg(not(windows))]
    {
        cmd.arg(command_line);
    }
    Ok(cmd)
}

/// Builds a direct `cmd /D /C` [`Command`] for a configured Windows shell hook
/// with no `extra_args`, rejecting NUL bytes and unsafe control characters.
#[cfg(any(windows, debug_assertions))]
#[doc(hidden)]
pub fn build_windows_shell_command(
    shell_command: &str,
    stage: &str,
    label: &str,
) -> Result<Command, CliError> {
    pqvcs_cli_core::executable::windows_shell_command(shell_command, None)
        .map_err(|err| hook_failed(stage, label, err.to_string()))
}

#[cfg(not(windows))]
fn build_hook_file_command(
    hook_path: &Path,
    extra_args: &[OsString],
    _stage: &str,
    _label: &str,
) -> Result<Command, CliError> {
    let mut cmd = Command::new(hook_path);
    cmd.args(extra_args);
    Ok(cmd)
}

/// Builds a [`Command`] to execute a `.ps1` hook via the shared PowerShell
/// interpreter helper (`pwsh` with `powershell` fallback), mapping a missing
/// interpreter to [`CliError::HookFailed`].
#[cfg(any(windows, debug_assertions))]
#[doc(hidden)]
pub fn build_powershell_hook_command(
    hook_path: &Path,
    stage: &str,
    label: &str,
) -> Result<Command, CliError> {
    pqvcs_cli_core::executable::powershell_command(hook_path)
        .map_err(|err| hook_failed(stage, label, err.to_string()))
}

#[cfg(windows)]
fn build_hook_file_command(
    hook_path: &Path,
    extra_args: &[OsString],
    stage: &str,
    label: &str,
) -> Result<Command, CliError> {
    let ext = hook_path
        .extension()
        .and_then(OsStr::to_str)
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("bat" | "cmd") => {
            build_windows_batch_hook_command(hook_path, extra_args, stage, label)
        }
        Some("exe" | "com") => {
            let mut cmd = Command::new(hook_path);
            cmd.args(extra_args);
            Ok(cmd)
        }
        Some("ps1") => {
            let mut cmd = build_powershell_hook_command(hook_path, stage, label)?;
            cmd.args(extra_args);
            Ok(cmd)
        }
        _ => {
            let mut cmd = match super::shebang::read_shebang_line(hook_path, stage, label)? {
                Some(line) => {
                    let target = super::shebang::parse_shebang(&line, stage, label)?;
                    super::shebang::resolve_shebang_command_with(
                        &target,
                        hook_path,
                        stage,
                        label,
                        super::shebang::find_windows_sh,
                    )?
                }
                None => Command::new(hook_path),
            };
            cmd.args(extra_args);
            Ok(cmd)
        }
    }
}

fn prepare_hook_command(
    command: &mut Command,
    repo_root: &Path,
    stage: &str,
    signer_kind: SignerKind,
    extra_env: &[(&str, &OsStr)],
) {
    command
        .current_dir(repo_root)
        .stdin(pqvcs_cli_core::executable::null_stdin())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    pqvcs_cli_core::env::apply_to_command(command);
    for variable in REMOVED_ENVIRONMENT {
        command.env_remove(variable);
    }
    command.env_remove(AGENT_RUN_VAR);
    command.env(HOOK_REPO_ROOT_ENV, repo_root);
    command.env(HOOK_SIGNER_KIND_ENV, signer_kind.as_str());
    command.env(HOOK_STAGE_ENV, stage);
    for (key, value) in extra_env {
        command.env(key, value);
    }
}

fn run_prepared_command(
    command: &mut Command,
    stage: &str,
    label: &str,
    timeout: Option<Duration>,
) -> Result<(), CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }

    let captured = pqvcs_cli_core::stderr::captured_buffers();
    if captured.is_some() {
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
    }

    let mut child =
        spawn_with_retry(command).map_err(|err| hook_failed(stage, label, err.to_string()))?;
    let capture =
        captured.map(|sinks| pqvcs_cli_core::stderr::ChildOutputCapture::attach(&mut child, sinks));

    let wait_result = match timeout {
        None => child
            .wait()
            .map_err(|err| hook_failed(stage, label, err.to_string())),
        Some(limit) => wait_with_timeout(&mut child, limit, stage, label),
    };
    if let Some(capture) = capture {
        capture.finish();
    }
    let status = wait_result?;

    if status.success() {
        return Ok(());
    }
    let reason = match status.code() {
        Some(code) => format!("exited with status {code}"),
        None => "terminated by signal".to_owned(),
    };
    Err(hook_failed(stage, label, reason))
}

fn wait_with_timeout(
    child: &mut Child,
    limit: Duration,
    stage: &str,
    label: &str,
) -> Result<ExitStatus, CliError> {
    let start = Instant::now();
    let deadline = start.checked_add(limit);
    let mut poll = Duration::from_millis(5);
    loop {
        match child
            .try_wait()
            .map_err(|err| hook_failed(stage, label, err.to_string()))?
        {
            Some(status) => return Ok(status),
            None => {
                let now = Instant::now();
                if deadline.is_some_and(|d| now >= d) {
                    terminate_timed_out_child(child);
                    let limit_text = if limit.subsec_nanos() == 0 {
                        format!("{}s", limit.as_secs())
                    } else {
                        format!("{}ms", limit.as_millis())
                    };
                    return Err(hook_failed(
                        stage,
                        label,
                        format!("timed out after {limit_text}"),
                    ));
                }
                let sleep_for = deadline
                    .map(|d| d.saturating_duration_since(now).min(poll))
                    .unwrap_or(poll);
                std::thread::sleep(sleep_for);
                poll = poll.saturating_mul(2).min(Duration::from_millis(25));
            }
        }
    }
}

fn terminate_timed_out_child(child: &mut Child) {
    #[cfg(unix)]
    {
        if let Ok(raw_pid) = i32::try_from(child.id())
            && let Some(pid) = rustix::process::Pid::from_raw(raw_pid)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &child.id().to_string()])
            .stdin(pqvcs_cli_core::executable::null_stdin())
            .stdout(pqvcs_cli_core::executable::null_output())
            .stderr(pqvcs_cli_core::executable::null_output())
            .status();
        let _ = child.kill();
        let _ = child.wait();
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[cfg(unix)]
fn spawn_with_retry(command: &mut Command) -> io::Result<Child> {
    for attempt in 0u32..8 {
        match command.spawn() {
            Ok(child) => return Ok(child),
            Err(err) if err.kind() == io::ErrorKind::ExecutableFileBusy && attempt < 7 => {
                let shift = attempt.min(3);
                std::thread::sleep(Duration::from_millis(2u64 << shift));
            }
            Err(err) => return Err(err),
        }
    }
    command.spawn()
}

#[cfg(not(unix))]
fn spawn_with_retry(command: &mut Command) -> io::Result<Child> {
    command.spawn()
}
