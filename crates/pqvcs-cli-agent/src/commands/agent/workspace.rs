//! Managed isolated/ephemeral/named workspace lifecycle helpers for `ord agent`.

use std::path::{Path, PathBuf};

use pqvcs_cli_engine::commands::workspace_lifecycle::{
    forget_secondary_workspace, provision_secondary_workspace,
};
use pqvcs_cli_git::git::worktree::{
    prepare_linked_worktree, remove_linked_worktree, LinkedWorktreeOutcome,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{ChangeId, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::AgentArgs;
use crate::commands::RunContext;
use crate::error::CliError;
use crate::keys::{device_signer_verified, ensure_key_store_outside_repo};
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};

/// Lifecycle disposition for the workspace hosting an `ord agent` run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WorkspaceLifecycle {
    /// Existing workspace (either the caller's current workspace or `--workspace <NAME>`).
    Existing,
    /// Newly provisioned `--isolated` workspace (kept on disk after exit).
    Isolated,
    /// Newly provisioned `--ephemeral` workspace (torn down on clean finalization).
    Ephemeral,
}

/// Target workspace handle and metadata resolved before starting an agent run.
#[derive(Debug)]
pub(super) struct AgentWorkspace {
    /// Opened target workspace repository holding its write lock.
    pub(super) repo: Repo,
    /// Working directory passed to the spawned child command.
    pub(super) child_dir: Option<PathBuf>,
    /// Explicit root to reopen in Step 6 when targeting a workspace outside `ctx`.
    pub(super) reopen_root: Option<PathBuf>,
    /// Primary repository root used for ephemeral teardown.
    pub(super) primary_root: PathBuf,
    /// Workspace name recorded in `RunMetadata`.
    pub(super) name: String,
    /// Lifecycle disposition for post-exit handling.
    pub(super) lifecycle: WorkspaceLifecycle,
}

/// Resolves or provisions the target workspace for `run_agent`.
pub(super) fn acquire_agent_workspace(
    args: &AgentArgs,
    ctx: &RunContext,
    run_id: &[u8; 16],
) -> Result<AgentWorkspace, CliError> {
    if !args.isolated && !args.ephemeral && args.workspace.is_none() {
        let repo = ctx.open_repo(LockMode::Write)?;
        let primary_root = repo.primary_root()?;
        let name = repo.workspace_name().to_owned();
        return Ok(AgentWorkspace {
            repo,
            child_dir: ctx.child_dir().map(Path::to_path_buf),
            reopen_root: None,
            primary_root,
            name,
            lifecycle: WorkspaceLifecycle::Existing,
        });
    }

    if let Some(target_name) = args.workspace.as_deref() {
        let initial_repo = ctx.open_repo(LockMode::Read)?;
        let primary_root = initial_repo.primary_root()?;
        let target_root = if target_name == Repo::DEFAULT_WORKSPACE_NAME {
            primary_root.clone()
        } else {
            Repo::validate_workspace_name(target_name)?;
            let idx = crate::commands::open_index_read_only(&initial_repo)?;
            let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
                "the repository has no init operation",
            ))?;
            let view =
                View::decode(&initial_repo.store().get(view_id)?).map_err(KernelError::from)?;
            if view.workspace(target_name.as_bytes()).is_none() {
                return Err(CliError::Workspace(format!(
                    "workspace '{target_name}' does not exist"
                )));
            }
            let registered = initial_repo
                .lookup_workspace_path(target_name)?
                .ok_or_else(|| {
                    CliError::Workspace(format!(
                        "workspace '{target_name}' has no registered disk path; run from its directory directly"
                    ))
                })?;
            initial_repo.verify_registered_workspace_path(target_name, &registered)?
        };
        drop(initial_repo);
        let repo = Repo::open_with_options(&target_root, LockMode::Write, None, Some("agent"))?;
        return Ok(AgentWorkspace {
            repo,
            child_dir: Some(target_root.clone()),
            reopen_root: Some(target_root),
            primary_root,
            name: target_name.to_owned(),
            lifecycle: WorkspaceLifecycle::Existing,
        });
    }

    // `--isolated` or `--ephemeral`: provision a new managed secondary workspace.
    let caller_repo = ctx.open_repo(LockMode::Write)?;
    let primary_root = caller_repo.primary_root()?;
    let mut idx = crate::commands::open_index_write(&caller_repo)?;
    let key_store = ctx.key_store()?;
    let verified_key_store = ensure_key_store_outside_repo(caller_repo.root(), &key_store)?;
    let mut stderr = ctx.stderr_writer();
    let device = device_signer_verified(&caller_repo, &verified_key_store, &mut stderr)?;
    let (report, mut bridge) =
        crate::commands::prepare(&caller_repo, &mut idx, &device, &verified_key_store, &[])?;
    for warning in &report.warnings {
        ctx.write_stderr_line(&format!("ord: warning: {warning}"));
    }

    let ws_name = choose_managed_workspace_name(&caller_repo, &idx, run_id)?;
    let ws_root = caller_repo.managed_workspace_path(&ws_name)?;
    let provisioned = provision_secondary_workspace(
        &caller_repo,
        &mut idx,
        &device,
        &ws_name,
        &ws_root,
        args.base.as_deref(),
        |repo, idx, path, base_rev| {
            let LinkedWorktreeOutcome {
                attached_or_created,
                created_new,
            } = prepare_linked_worktree(repo, idx, path, base_rev)?;
            Ok((attached_or_created, created_new))
        },
        remove_linked_worktree,
    )?;
    crate::commands::finish_with_context(&caller_repo, &mut idx, &device, Some(&mut bridge))?;
    drop(idx);
    drop(caller_repo);

    let repo = Repo::open_with_options(&provisioned.path, LockMode::Write, None, Some("agent"))?;
    let lifecycle = if args.ephemeral {
        WorkspaceLifecycle::Ephemeral
    } else {
        WorkspaceLifecycle::Isolated
    };
    Ok(AgentWorkspace {
        repo,
        child_dir: Some(provisioned.path.clone()),
        reopen_root: Some(provisioned.path),
        primary_root,
        name: provisioned.name,
        lifecycle,
    })
}

/// Reopens the workspace repository for Step 6 finalization.
pub(super) fn reopen_agent_workspace(
    reopen_root: Option<&Path>,
    ctx: &RunContext,
) -> Result<Repo, CliError> {
    match reopen_root {
        Some(root) => Repo::open_with_options(root, LockMode::Write, None, Some("agent")),
        None => ctx.open_repo(LockMode::Write),
    }
}

/// Handles post-exit reporting for `--isolated` or safe automatic teardown for
/// `--ephemeral`. If finalization failed (for example, delegation expired),
/// an ephemeral workspace is kept on disk with a warning so unrecorded work is
/// never deleted.
pub(super) fn finish_agent_workspace(
    lifecycle: WorkspaceLifecycle,
    primary_root: &Path,
    ws_name: &str,
    ws_root: Option<&Path>,
    finalized_ok: bool,
    ctx: &RunContext,
) -> Result<(), CliError> {
    match lifecycle {
        WorkspaceLifecycle::Existing => Ok(()),
        WorkspaceLifecycle::Isolated => {
            if let Some(root) = ws_root {
                ctx.write_stderr_line(&format!(
                    "ord: isolated workspace '{ws_name}' kept at {}",
                    root.display()
                ));
            }
            Ok(())
        }
        WorkspaceLifecycle::Ephemeral => {
            if !finalized_ok {
                if let Some(root) = ws_root {
                    ctx.write_stderr_line(&format!(
                        "ord: warning: keeping ephemeral workspace '{ws_name}' at {} because run finalization did not complete",
                        root.display()
                    ));
                }
                return Ok(());
            }
            teardown_ephemeral_workspace(primary_root, ws_name, ctx)
        }
    }
}

/// Safely forgets and deletes an ephemeral workspace from the primary
/// repository after its run has been finalized and locks released.
pub(super) fn teardown_ephemeral_workspace(
    primary_root: &Path,
    ws_name: &str,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let primary_repo = Repo::open_with_options(primary_root, LockMode::Write, None, Some("agent"))?;
    let mut idx = crate::commands::open_index_write(&primary_repo)?;
    let key_store = ctx.key_store()?;
    let verified_key_store = ensure_key_store_outside_repo(primary_repo.root(), &key_store)?;
    let mut stderr = ctx.stderr_writer();
    let device = device_signer_verified(&primary_repo, &verified_key_store, &mut stderr)?;
    let (_report, mut bridge) = crate::commands::prepare_for_recovery(
        &primary_repo,
        &mut idx,
        &device,
        &verified_key_store,
        &[],
    )?;
    forget_secondary_workspace(
        &primary_repo,
        &mut idx,
        &device,
        ws_name,
        true,
        false,
        remove_linked_worktree,
    )?;
    crate::commands::finish_with_context(&primary_repo, &mut idx, &device, Some(&mut bridge))
}

fn choose_managed_workspace_name(
    repo: &Repo,
    idx: &OpIndex,
    run_id: &[u8; 16],
) -> Result<String, CliError> {
    let view = idx
        .current_view()
        .and_then(|id| repo.store().get(id).ok())
        .and_then(|bytes| View::decode(&bytes).ok());

    let prefix = hex::encode(run_id);
    let candidate = format!("agent-{}", &prefix[..8]);
    if view
        .as_ref()
        .is_none_or(|v| v.workspace(candidate.as_bytes()).is_none())
    {
        return Ok(candidate);
    }
    for _ in 0..8 {
        let extra = hex::encode(ChangeId::random()?.0);
        let fallback = format!("agent-{}", &extra[..8]);
        if view
            .as_ref()
            .is_none_or(|v| v.workspace(fallback.as_bytes()).is_none())
        {
            return Ok(fallback);
        }
    }
    Err(CliError::Workspace(
        "could not allocate a unique managed workspace name".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::super::policy::check_args;
    use super::super::AgentArgs;
    use crate::error::CliError;

    #[test]
    fn check_args_rejects_conflicting_workspace_flags() {
        let mut isolated_and_ws = AgentArgs::for_command(vec![OsString::from("true")]);
        isolated_and_ws.isolated = true;
        isolated_and_ws.workspace = Some("worker".to_owned());
        assert!(matches!(
            check_args(&isolated_and_ws),
            Err(CliError::BadAgentArgs(_))
        ));

        let mut isolated_and_ephemeral = AgentArgs::for_command(vec![OsString::from("true")]);
        isolated_and_ephemeral.isolated = true;
        isolated_and_ephemeral.ephemeral = true;
        assert!(matches!(
            check_args(&isolated_and_ephemeral),
            Err(CliError::BadAgentArgs(_))
        ));

        let mut ephemeral_and_ws = AgentArgs::for_command(vec![OsString::from("true")]);
        ephemeral_and_ws.ephemeral = true;
        ephemeral_and_ws.workspace = Some("worker".to_owned());
        assert!(matches!(
            check_args(&ephemeral_and_ws),
            Err(CliError::BadAgentArgs(_))
        ));

        let mut base_without_mode = AgentArgs::for_command(vec![OsString::from("true")]);
        base_without_mode.base = Some("@-".to_owned());
        assert!(matches!(
            check_args(&base_without_mode),
            Err(CliError::BadAgentArgs(_))
        ));
    }
}
