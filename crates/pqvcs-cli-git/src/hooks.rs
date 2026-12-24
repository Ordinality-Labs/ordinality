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

#[cfg(windows)]
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use pqvcs_kernel::history::ChangeId;

use crate::git::binary::{Git, GitHooksPath, REMOVED_ENVIRONMENT};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::AGENT_RUN_VAR;
use pqvcs_cli_core::repo::Config;

/// Colocated Git hooks bridged by Ordinality.
pub const BRIDGED_GIT_HOOKS: &[&str] =
    &["pre-commit", "prepare-commit-msg", "commit-msg", "pre-push"];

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
    if config.has_any_git_save_hook_enabled() && colocated {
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
            run_hook_file(
                repo_root,
                &hook_path,
                ".ord/hooks/pre-save",
                signer_kind,
                &[],
            )?;
        }
    } else if has_any_hook_candidate(&native_base) {
        eprintln!(
            "ord: warning: skipping .ord/hooks/pre-save (run `ord config set allow_tracked_pre_save_hook true` to enable)"
        );
    }

    if let Some(command) = &config.pre_save_hook {
        run_shell_command(repo_root, command, "config pre_save_hook", signer_kind)?;
    }

    if config.git_pre_commit_enabled() && colocated {
        if let Some(git_hook) = resolve_git_hook(repo_root, "pre-commit")? {
            let label = format!("git pre-commit ({})", git_hook.display());
            run_hook_file(repo_root, &git_hook, &label, signer_kind, &[])?;
        }
    }

    Ok(())
}

/// Runs the colocated Git `prepare-commit-msg` hook when enabled in `config`.
///
/// Writes `message` to a private temporary file, passes its path (and optional
/// Git commit-message `source`, such as `"message"`) to the hook, and returns
/// the resulting message text.
pub fn run_prepare_commit_msg(
    repo_root: &Path,
    config: &Config,
    colocated: bool,
    signer_kind: SignerKind,
    message: &str,
    source: Option<&str>,
) -> Result<String, CliError> {
    if !config.git_prepare_commit_msg_enabled() || !colocated {
        return Ok(message.to_owned());
    }
    let Some(git_hook) = resolve_git_hook(repo_root, "prepare-commit-msg")? else {
        return Ok(message.to_owned());
    };
    let label = format!("git prepare-commit-msg ({})", git_hook.display());
    let temp = TempHookMessageFile::write(message, &label)?;
    let mut extra_args: Vec<std::ffi::OsString> = vec![temp.path().as_os_str().to_os_string()];
    if let Some(src) = source {
        extra_args.push(std::ffi::OsString::from(src));
    }
    run_hook_file(repo_root, &git_hook, &label, signer_kind, &extra_args)?;
    temp.read_back(&label)
}

/// Runs the colocated Git `commit-msg` hook when enabled in `config`.
///
/// Writes `message` to a private temporary file, passes its path to the hook,
/// and returns the resulting message text (or aborts if the hook exits
/// non-zero).
pub fn run_commit_msg(
    repo_root: &Path,
    config: &Config,
    colocated: bool,
    signer_kind: SignerKind,
    message: &str,
) -> Result<String, CliError> {
    if !config.git_commit_msg_enabled() || !colocated {
        return Ok(message.to_owned());
    }
    let Some(git_hook) = resolve_git_hook(repo_root, "commit-msg")? else {
        return Ok(message.to_owned());
    };
    let label = format!("git commit-msg ({})", git_hook.display());
    let temp = TempHookMessageFile::write(message, &label)?;
    let extra_args = [temp.path().as_os_str().to_os_string()];
    run_hook_file(repo_root, &git_hook, &label, signer_kind, &extra_args)?;
    temp.read_back(&label)
}

/// Validates that any active Git hook named `hook_name` is a regular,
/// non-symlinked file with no symlinked parent components.
pub fn validate_git_hook(repo_root: &Path, hook_name: &str) -> Result<(), CliError> {
    if let Some(hook_path) = resolve_git_hook(repo_root, hook_name)? {
        let label = format!("git {hook_name} ({})", hook_path.display());
        verify_no_symlink_components(repo_root, &hook_path, &label)?;
    }
    Ok(())
}

/// Best-effort detection of executable regular Git hooks in the repository's
/// active hooks directory (`core.hooksPath` or `.git/hooks`).
///
/// Never fails initialization or colocation if Git is unavailable or a hook
/// directory cannot be read.
pub fn detect_git_hooks(repo_root: &Path) -> Vec<&'static str> {
    let Ok(git) = Git::find(repo_root) else {
        return Vec::new();
    };
    let hooks_dir = match git.read_hooks_path() {
        Ok(GitHooksPath::Unset) => git.git_dir().join("hooks"),
        Ok(GitHooksPath::Disabled) | Err(_) => return Vec::new(),
        Ok(GitHooksPath::Custom(path)) => path,
    };
    detect_git_hooks_in_dir(&hooks_dir)
}

/// Best-effort detection of executable regular Git hooks using an already
/// resolved Git directory and optional `core.hooksPath` value (avoiding extra
/// Git subprocesses during `ord init` and `ord git colocate`).
pub fn detect_git_hooks_in(
    repo_root: &Path,
    git_dir: &Path,
    configured_hooks_path: Option<&Path>,
) -> Vec<&'static str> {
    let hooks_dir = match configured_hooks_path {
        None => git_dir.join("hooks"),
        Some(path) if path.as_os_str().is_empty() => return Vec::new(),
        Some(path) if path.is_absolute() => path.to_path_buf(),
        Some(path) => repo_root.join(path),
    };
    detect_git_hooks_in_dir(&hooks_dir)
}

fn detect_git_hooks_in_dir(hooks_dir: &Path) -> Vec<&'static str> {
    let mut found = Vec::new();
    for &hook_name in BRIDGED_GIT_HOOKS {
        let candidate = hooks_dir.join(hook_name);
        if let Ok(Some(_)) = resolve_hook_executable(&candidate, hook_name, true) {
            found.push(hook_name);
        }
    }
    found
}

fn has_any_hook_candidate(base_path: &Path) -> bool {
    platform_hook_candidates(base_path)
        .into_iter()
        .any(|candidate| fs::symlink_metadata(&candidate).is_ok())
}

/// Resolves the active Git hook named `hook_name` for a colocated repository,
/// honoring `core.hooksPath` without applying `HOOKS_OVERRIDE`.
pub fn resolve_git_hook(repo_root: &Path, hook_name: &str) -> Result<Option<PathBuf>, CliError> {
    let label = format!("git {hook_name}");
    let git = Git::find(repo_root).map_err(|unavailable| CliError::HookFailed {
        hook: label.clone(),
        reason: unavailable.0.to_owned(),
    })?;
    let hooks_dir = match git.read_hooks_path()? {
        GitHooksPath::Unset => git.git_dir().join("hooks"),
        GitHooksPath::Disabled => return Ok(None),
        GitHooksPath::Custom(path) => path,
    };
    let candidate = hooks_dir.join(hook_name);
    resolve_hook_executable(&candidate, &label, true)
}

/// Resolves the active Git `pre-commit` hook path for a colocated repository,
/// honoring `core.hooksPath` without applying `HOOKS_OVERRIDE`.
#[cfg(test)]
pub(crate) fn resolve_git_pre_commit_hook(repo_root: &Path) -> Result<Option<PathBuf>, CliError> {
    resolve_git_hook(repo_root, "pre-commit")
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

    let rel_inside_repo = hook_path.strip_prefix(repo_root).ok().filter(|rel| {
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
    extra_args: &[std::ffi::OsString],
) -> Result<(), CliError> {
    verify_no_symlink_components(repo_root, hook_path, label)?;
    let mut command = build_hook_file_command(hook_path)?;
    command.args(extra_args);
    prepare_hook_command(&mut command, repo_root, signer_kind);
    run_prepared_command(&mut command, label)
}

/// Private temporary commit-message file for `prepare-commit-msg` and
/// `commit-msg` hooks, cleaned up automatically on drop.
struct TempHookMessageFile {
    dir: PathBuf,
    file: PathBuf,
}

impl TempHookMessageFile {
    fn write(message: &str, label: &str) -> Result<Self, CliError> {
        let base_tmp = std::env::temp_dir();
        let mut dir = None;
        for _ in 0..16u8 {
            let nonce = ChangeId::random()?.render();
            let candidate = base_tmp.join(format!("ord-hookmsg-{}-{nonce}", std::process::id()));
            match create_private_dir(&candidate) {
                Ok(()) => {
                    dir = Some(candidate);
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(CliError::HookFailed {
                        hook: label.to_owned(),
                        reason: format!("cannot create temporary message dir: {err}"),
                    });
                }
            }
        }
        let dir = dir.ok_or_else(|| CliError::HookFailed {
            hook: label.to_owned(),
            reason: "could not create a unique temporary directory for hook message".to_owned(),
        })?;
        let file = dir.join("COMMIT_EDITMSG");
        let mut content = message.to_owned();
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        if let Err(err) = write_private_file(&file, content.as_bytes()) {
            let _ = fs::remove_dir_all(&dir);
            return Err(CliError::HookFailed {
                hook: label.to_owned(),
                reason: format!("cannot write temporary message file: {err}"),
            });
        }
        Ok(Self { dir, file })
    }

    fn path(&self) -> &Path {
        &self.file
    }

    fn read_back(&self, label: &str) -> Result<String, CliError> {
        let bytes = fs::read(&self.file).map_err(|err| CliError::HookFailed {
            hook: label.to_owned(),
            reason: format!("cannot read temporary message file: {err}"),
        })?;
        let text = String::from_utf8(bytes).map_err(|_| CliError::HookFailed {
            hook: label.to_owned(),
            reason: "hook wrote non-UTF-8 commit message".to_owned(),
        })?;
        Ok(text.trim_end_matches(['\r', '\n']).to_owned())
    }
}

impl Drop for TempHookMessageFile {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir(path)
}

#[cfg(unix)]
fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)
}

#[cfg(not(unix))]
fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)
}

#[cfg(not(windows))]
fn build_hook_file_command(hook_path: &Path) -> Result<Command, CliError> {
    Ok(Command::new(hook_path))
}

#[cfg(windows)]
fn build_hook_file_command(hook_path: &Path) -> Result<Command, CliError> {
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
        _ => {
            if has_shebang(hook_path) {
                let sh = find_windows_sh().unwrap_or_else(|| PathBuf::from("sh"));
                let mut cmd = Command::new(sh);
                cmd.arg(hook_path);
                Ok(cmd)
            } else {
                Ok(Command::new(hook_path))
            }
        }
    }
}

#[cfg(windows)]
fn has_shebang(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut prefix = [0u8; 2];
    file.read_exact(&mut prefix).is_ok() && prefix == *b"#!"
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
            git_hooks: false,
            git_pre_push_hook: false,
            auto_pack_loose_objects: pqvcs_cli_core::repo::DEFAULT_AUTO_PACK_LOOSE_OBJECTS,
            auto_pack_loose_bytes: pqvcs_cli_core::repo::DEFAULT_AUTO_PACK_LOOSE_BYTES,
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
}
