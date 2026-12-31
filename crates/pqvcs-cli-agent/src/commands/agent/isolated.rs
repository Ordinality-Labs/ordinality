//! Ephemeral isolated workspace provisioning, child launch, and active-lock helpers for `ord agent`.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Child;

use pqvcs_cli_engine::commands::workspace::{
    create_workspace, isolated_workspace_root, remove_workspace, CreateWorkspaceOptions,
    RemoveWorkspaceOptions,
};
use pqvcs_kernel::crypto::SecretKey;

use super::super::{open_index_write, RunContext};
use super::{current_view, prepare_start, AgentArgs};
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::write_warning;
use crate::keys::{
    ensure_key_store_outside_repo, Signer, VerifiedKeyStore, AGENT_KEY_VAR,
    AGENT_ON_SCOPE_VIOLATION_VAR, AGENT_RUN_VAR,
};
use crate::ops::OpIndex;
use crate::prefs::{
    BlastRadiusBudget, ScopeViolationAction, AGENT_MAX_BYTES_VAR, AGENT_MAX_FILES_VAR,
    AGENT_MAX_LINES_VAR,
};
use crate::repo::{flush_dir, LockMode, Repo};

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
        let resolved = crate::executable::resolve_executable_or_error(program, ctx.child_dir())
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
    let _ = writeln!(
        stderr,
        "isolated workspace {} created at {}",
        escape(created.name.as_bytes()),
        escape(created.root.as_os_str().as_encoded_bytes()),
    );
    let resolved =
        match crate::executable::resolve_executable_or_error(program, Some(created.root.as_path()))
        {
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

/// Spawns the child with the run's environment variables (`secret` and its text drop on return; Requirement 13.5).
pub(super) fn spawn_child(
    program: impl AsRef<OsStr>,
    operands: &[OsString],
    run: &[u8; 16],
    secret: SecretKey,
    on_scope_violation: ScopeViolationAction,
    budget: BlastRadiusBudget,
    child_dir: Option<&Path>,
) -> Result<Child, CliError> {
    let program = program.as_ref();
    let mut cmd = crate::executable::command_for_script(program, child_dir)
        .map_err(|e| CliError::io(Path::new(program), e))?;
    cmd.args(operands)
        .env(AGENT_RUN_VAR, hex::encode(run))
        .env(AGENT_KEY_VAR, secret.to_text()?.as_str())
        .env(AGENT_ON_SCOPE_VIOLATION_VAR, on_scope_violation.as_str());
    for (var, limit) in [
        (AGENT_MAX_FILES_VAR, budget.max_files),
        (AGENT_MAX_LINES_VAR, budget.max_lines),
        (AGENT_MAX_BYTES_VAR, budget.max_bytes),
    ] {
        match limit {
            Some(value) => {
                cmd.env(var, value.to_string());
            }
            None => {
                cmd.env_remove(var);
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0);
    }
    cmd.spawn().map_err(|e| CliError::io(Path::new(program), e))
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
