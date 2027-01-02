//! Ephemeral isolated workspace provisioning, child launch, and active-lock helpers for `ord agent`.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_cli_core::git_dirs::resolve_linked_worktree_gitfile;
use pqvcs_cli_core::helpers::{is_real_dir_metadata, strip_windows_verbatim_prefix};
use pqvcs_cli_engine::commands::workspace::{
    create_workspace, isolated_workspace_root, primary_root, remove_workspace,
    CreateWorkspaceOptions, RemoveWorkspaceOptions,
};
use pqvcs_kernel::crypto::SecretKey;

use super::super::{open_index_write, RunContext};
use super::{current_view, prepare_start, AgentArgs};
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::write_warning;
use crate::keys::{ensure_key_store_outside_repo, Signer, VerifiedKeyStore};
use crate::ops::OpIndex;
use crate::prefs::ScopeViolationAction;
use crate::repo::{flush_dir, LockMode, Repo};
use crate::sandbox::{SandboxBackend, SandboxConfig, SandboxedChild};

#[cfg(test)]
mod tests;

/// Prepared repository, index, resolved executable, and optional isolated
/// workspace identity `(name, root)` for an `ord agent` invocation.
pub(super) struct PreparedAgentWorkspace {
    pub(super) repo: Repo,
    pub(super) idx: OpIndex,
    pub(super) resolved: PathBuf,
    pub(super) isolated: Option<(String, PathBuf)>,
}

fn resolve_child_executable(program: &OsStr, dir: Option<&Path>) -> Result<PathBuf, io::Error> {
    #[cfg(any(test, debug_assertions))]
    if super::test_hook::is_installed() {
        return Ok(PathBuf::from(program));
    }
    crate::executable::resolve_executable_or_error(program, dir)
}

/// Prepares the workspace for `ord agent`, provisioning a managed ephemeral
/// workspace under `.ord/agent-workspaces/<name>` when `--isolated` is set.
#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_run_workspace(
    args: &AgentArgs,
    ctx: &RunContext,
    caller_repo: Repo,
    mut idx: OpIndex,
    device: &Signer,
    key_store: &pqvcs_keystore::KeyStore,
    verified_key_store: &VerifiedKeyStore,
    program: &OsStr,
    run: &[u8; 16],
    stderr: &mut dyn Write,
) -> Result<PreparedAgentWorkspace, CliError> {
    if !args.isolated {
        let resolved = resolve_child_executable(program, ctx.child_dir())
            .map_err(|e| CliError::io(Path::new(program), e))?;
        prepare_start(&caller_repo, &mut idx, device, verified_key_store)?;
        return Ok(PreparedAgentWorkspace {
            repo: caller_repo,
            idx,
            resolved,
            isolated: None,
        });
    }

    prepare_start(&caller_repo, &mut idx, device, verified_key_store)?;
    let ws_name = match args.workspace.as_deref() {
        Some(explicit) => explicit.to_owned(),
        None => default_isolated_workspace_name(&caller_repo, &idx, run)?,
    };
    let ws_root = isolated_workspace_root(caller_repo.dir(), &ws_name);
    let created = create_workspace(
        &caller_repo,
        &mut idx,
        device,
        &CreateWorkspaceOptions {
            name: &ws_name,
            root: &ws_root,
            revision: args.base.as_deref(),
        },
    )?;
    if !ctx.is_json() && !ctx.presentation().is_quiet() {
        let _ = writeln!(
            stderr,
            "isolated workspace {} created at {}",
            escape(created.name.as_bytes()),
            escape(created.root.as_os_str().as_encoded_bytes()),
        );
    }
    let resolved = match resolve_child_executable(program, Some(created.root.as_path())) {
        Ok(resolved) => resolved,
        Err(err) => {
            let _ = remove_workspace(
                &caller_repo,
                &mut idx,
                device,
                &created.name,
                RemoveWorkspaceOptions {
                    force: true,
                    allow_unsaved_changes: true,
                },
            );
            return Err(CliError::io(Path::new(program), err));
        }
    };
    drop(idx);
    drop(caller_repo);
    let ws_repo = Repo::open(&created.root, LockMode::Write)?;
    let _ = ensure_key_store_outside_repo(ws_repo.root(), key_store)?;
    let ws_idx = open_index_write(&ws_repo)?;
    Ok(PreparedAgentWorkspace {
        repo: ws_repo,
        idx: ws_idx,
        resolved,
        isolated: Some((created.name, created.root)),
    })
}

/// Cleans up a freshly provisioned isolated workspace when child launch fails.
pub(super) fn cleanup_isolated_workspace_on_launch_error(
    ctx: &RunContext,
    device: &Signer,
    isolated: Option<&(String, PathBuf)>,
) {
    if let Some((ws_name, _)) = isolated
        && let Ok(primary_repo) = ctx.open_repo(LockMode::Write)
        && let Ok(mut primary_idx) = open_index_write(&primary_repo)
        && let Err(e) = remove_workspace(
            &primary_repo,
            &mut primary_idx,
            device,
            ws_name,
            RemoveWorkspaceOptions {
                force: true,
                allow_unsaved_changes: true,
            },
        )
    {
        write_warning(&format!(
            "could not clean up isolated workspace '{}': {e}",
            escape(ws_name.as_bytes())
        ));
    }
}

/// Creates `.ord/runs/<Run_ID hex>/active` and holds its exclusive lock in
/// the returned open file (Requirement 13.9).
pub(super) fn create_locked_active(repo: &Repo, run: &[u8; 16]) -> Result<File, CliError> {
    let path = repo
        .dir()
        .join("runs")
        .join(hex::encode(run))
        .join("active");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| CliError::io(path.as_path(), e))?;
    let ready = file.sync_all().and_then(|()| flush_dir_for_file(&path));
    if let Err(source) = ready {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(CliError::io(path.as_path(), source));
    }
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => {
            drop(file);
            let _ = fs::remove_file(&path);
            Err(CliError::io(
                &path,
                io::Error::new(io::ErrorKind::WouldBlock, "the run active lock is held"),
            ))
        }
        Err(TryLockError::Error(source)) => {
            drop(file);
            let _ = fs::remove_file(&path);
            Err(CliError::io(path.as_path(), source))
        }
    }
}

/// Flushes the parent directory of a file just created in it.
fn flush_dir_for_file(path: &Path) -> io::Result<()> {
    match path.parent() {
        Some(dir) => flush_dir_io(dir),
        None => Ok(()),
    }
}

/// `flush_dir` as an `io::Result`, for use inside standard I/O operations.
fn flush_dir_io(dir: &Path) -> io::Result<()> {
    flush_dir(dir).map_err(|e| match e {
        CliError::Io { source, .. } => source,
        other => io::Error::other(other.to_string()),
    })
}

/// Spawns the child under the resolved OS sandbox configuration (`secret` and its text drop on return; Requirement 13.5).
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_child(
    program: impl AsRef<OsStr>,
    operands: &[OsString],
    run: &[u8; 16],
    secret: SecretKey,
    on_scope_violation: ScopeViolationAction,
    child_dir: Option<&Path>,
    sandbox_config: &SandboxConfig,
    sandbox_backend: SandboxBackend,
    redirect_stdout_to_stderr: bool,
) -> Result<SandboxedChild, CliError> {
    crate::sandbox::spawn_sandboxed_with_stdio(
        program.as_ref(),
        operands,
        run,
        secret,
        on_scope_violation,
        child_dir,
        sandbox_config,
        sandbox_backend,
        redirect_stdout_to_stderr,
    )
}

#[cfg(test)]
pub(super) fn spawn_off(
    program: &str,
    args: &[OsString],
    run: &[u8; 16],
    secret: SecretKey,
    act: ScopeViolationAction,
) -> Result<SandboxedChild, CliError> {
    let cfg = SandboxConfig::off_for_tests();
    spawn_child(
        OsStr::new(program),
        args,
        run,
        secret,
        act,
        None,
        &cfg,
        SandboxBackend::None,
        false,
    )
}

/// Resolves and validates the colocated Git common directory when `repo` is a
/// managed `--isolated` workspace or verified secondary workspace whose
/// `<workspace_root>/.git` is a linked-worktree gitfile belonging to the
/// trusted primary repository.
///
/// Returns `None` for the primary workspace, non-colocated repositories, or
/// any unvalidated `.git` file (symlinks, cross-owner targets, missing
/// directories, submodules, or gitfiles pointing outside the primary `.git`).
pub(super) fn resolve_colocated_git_dir(repo: &Repo, is_isolated: bool) -> Option<PathBuf> {
    if !is_isolated && !repo.is_secondary_workspace() {
        return None;
    }
    if !super::super::has_colocated_git(repo) {
        return None;
    }
    let primary_repo_root = primary_root(repo).ok()?;
    resolve_validated_worktree_common_dir(repo.root(), &primary_repo_root)
}

/// Validates `<workspace_root>/.git` as a linked-worktree gitfile and verifies
/// that its canonical `common_dir` matches the canonical real directory
/// `<primary_repo_root>/.git`.
fn resolve_validated_worktree_common_dir(
    workspace_root: &Path,
    primary_repo_root: &Path,
) -> Option<PathBuf> {
    let primary_dot_git = primary_repo_root.join(".git");
    let primary_meta = fs::symlink_metadata(&primary_dot_git).ok()?;
    if !is_real_dir_metadata(&primary_meta) {
        return None;
    }
    let expected_common_dir = fs::canonicalize(&primary_dot_git).ok()?;
    let expected_common_dir = strip_windows_verbatim_prefix(&expected_common_dir).into_owned();

    let dot_git = workspace_root.join(".git");
    let resolved = resolve_linked_worktree_gitfile(workspace_root, &dot_git).ok()?;
    if resolved.common_dir != expected_common_dir {
        return None;
    }
    Some(resolved.common_dir)
}

/// Generates a deterministic workspace name (`agent-<8-hex-prefix>`) for an
/// `--isolated` run, falling back to the full 32-hex run ID on collision.
fn default_isolated_workspace_name(
    repo: &Repo,
    idx: &OpIndex,
    run: &[u8; 16],
) -> Result<String, CliError> {
    let full_hex = hex::encode(run);
    let short_name = format!("agent-{}", full_hex.get(..8).unwrap_or(full_hex.as_str()));
    let view = current_view(repo, idx)?;
    if view.workspace(short_name.as_bytes()).is_none() {
        Ok(short_name)
    } else {
        Ok(format!("agent-{full_hex}"))
    }
}

/// Runs the agent child either through the thread-local in-process test hook
/// (debug/test builds only) or by spawning the real sandboxed OS process.
#[allow(clippy::too_many_arguments)]
pub(super) fn run_child_and_wait(
    ctx: &RunContext,
    repo: Repo,
    idx: OpIndex,
    device: Signer,
    agent: &Signer,
    active: &mut Option<File>,
    resolved: &Path,
    operands: &[OsString],
    run: &[u8; 16],
    secret: SecretKey,
    act: ScopeViolationAction,
    dir: Option<&Path>,
    sandbox_config: &SandboxConfig,
    sandbox_backend: SandboxBackend,
    expiry: u64,
    isolated_workspace: Option<&(String, PathBuf)>,
    install_signal_guard: bool,
    budget: crate::signal::DelegationBudget,
    timeout: Option<std::time::Duration>,
    program: &OsStr,
) -> Result<
    (
        crate::signal::ChildWaitOutcome,
        Option<crate::signal::SignalGuard>,
    ),
    CliError,
> {
    #[cfg(any(test, debug_assertions))]
    if super::test_hook::is_installed() {
        let work_dir = dir.unwrap_or_else(|| repo.root()).to_path_buf();
        drop(device);
        drop(idx);
        drop(repo);
        let outcome = super::test_hook::execute_in_process(
            program, operands, run, secret, act, &work_dir, budget, timeout, ctx,
        )?;
        return Ok((outcome, None));
    }
    spawn_and_wait_child(
        ctx,
        repo,
        idx,
        device,
        agent,
        active,
        resolved,
        operands,
        run,
        secret,
        act,
        dir,
        sandbox_config,
        sandbox_backend,
        expiry,
        isolated_workspace,
        install_signal_guard,
        budget,
        timeout,
        program,
    )
}

#[allow(clippy::too_many_arguments)]
fn spawn_and_wait_child(
    ctx: &RunContext,
    repo: Repo,
    mut idx: OpIndex,
    device: Signer,
    agent: &Signer,
    active: &mut Option<File>,
    resolved: &Path,
    operands: &[OsString],
    run: &[u8; 16],
    secret: SecretKey,
    act: ScopeViolationAction,
    dir: Option<&Path>,
    sandbox_config: &SandboxConfig,
    sandbox_backend: SandboxBackend,
    expiry: u64,
    isolated_workspace: Option<&(String, PathBuf)>,
    install_signal_guard: bool,
    budget: crate::signal::DelegationBudget,
    timeout: Option<std::time::Duration>,
    program: &OsStr,
) -> Result<
    (
        crate::signal::ChildWaitOutcome,
        Option<crate::signal::SignalGuard>,
    ),
    CliError,
> {
    let mut child = match spawn_child(
        resolved,
        operands,
        run,
        secret,
        act,
        dir,
        sandbox_config,
        sandbox_backend,
        ctx.is_json(),
    ) {
        Ok(child) => {
            drop(device);
            child
        }
        Err(launch) => {
            if pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock) < expiry {
                match super::end_unlaunched_run(&repo, &mut idx, agent) {
                    Ok(()) => {}
                    Err(CliError::AgentWindow) => super::delegation_expired(None),
                    Err(e) => write_warning(&format!("could not end the agent run: {e}")),
                }
            } else {
                super::delegation_expired(None);
            }
            drop(active.take());
            drop(idx);
            drop(repo);
            cleanup_isolated_workspace_on_launch_error(ctx, &device, isolated_workspace);
            drop(device);
            return Err(launch);
        }
    };
    drop(idx);
    drop(repo);
    let signal_guard = if install_signal_guard {
        match crate::signal::SignalGuard::install(child.id()) {
            Ok(guard) => Some(guard),
            Err(err) => {
                write_warning(&format!("could not install signal handler: {err}"));
                None
            }
        }
    } else {
        None
    };
    let wait_outcome = crate::signal::wait_for_agent_child(&mut child, budget, timeout, program)?;
    if let Some(guard) = &signal_guard {
        guard.clear_child();
    }
    Ok((wait_outcome, signal_guard))
}
