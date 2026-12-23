//! Post-exit hook and `--check` verification for `ord agent`.

use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;

use super::current_view;
use crate::commands::{integrate, open_index_read_only, RunContext};
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};

/// Runs repository pre-save hooks (when working-copy or un-saved run changes
/// exist) and an optional `--check <CMD>` command with no repository lock held.
///
/// Returns `Ok(Some(err))` when a hook or `--check` command fails so the caller
/// can still acquire `LockMode::Write` and record the end snapshot and
/// `op_type::RUN_END` before returning the failure and rollback hint.
pub(super) fn run_post_exit_verification(
    ctx: &RunContext,
    run: &[u8; 16],
    start_view: &View,
    child_succeeded: bool,
    check_cmd: Option<&str>,
) -> Result<Option<CliError>, CliError> {
    let (repo_root, config, colocated, hooks_check, needs_hooks) = {
        let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
        let repo_root = repo.root().to_path_buf();
        let config = repo.config().clone();
        let colocated = crate::git::colocate::is_colocated(&repo);
        let hooks_check = crate::hooks::has_pre_save_hooks(&repo_root, &config, colocated);
        let hooks_may_run = !matches!(hooks_check, Ok(false));
        let needs_hooks = if hooks_may_run {
            let idx = open_index_read_only(&repo)?;
            agent_run_needs_pre_save_hooks(&repo, &idx, run, start_view, colocated)?
        } else {
            false
        };
        (repo_root, config, colocated, hooks_check, needs_hooks)
    };

    if needs_hooks {
        if let Err(hook_err) = hooks_check {
            return Ok(Some(hook_err));
        }
        if let Err(hook_err) = crate::hooks::run_pre_save(
            &repo_root,
            &config,
            colocated,
            crate::hooks::SignerKind::Agent,
        ) {
            return Ok(Some(hook_err));
        }
    }

    if child_succeeded {
        if let Some(cmd) = check_cmd {
            if let Err(check_err) =
                crate::hooks::run_check_command(&repo_root, cmd, crate::hooks::SignerKind::Agent)
            {
                return Ok(Some(check_err));
            }
        }
    }

    Ok(None)
}

/// Returns `true` when the agent run has working-copy or colocated Git changes
/// that have not already been verified by a final `ord save` during the run.
fn agent_run_needs_pre_save_hooks(
    repo: &Repo,
    idx: &OpIndex,
    run: &[u8; 16],
    start_view: &View,
    colocated: bool,
) -> Result<bool, CliError> {
    if colocated && crate::git::import::has_pending_import(repo, idx)? {
        return Ok(true);
    }
    if idx.current_view().is_some() {
        let overlay = crate::wc::overlay::ScanOverlayStore::new(repo.store(), repo.config().hash);
        let scan = crate::wc::scan::scan_revision_with_store(repo, idx, &[], &overlay)?;
        if scan.changed.is_some() {
            return Ok(true);
        }
    }
    let last_run_op = idx
        .ops()
        .iter()
        .rev()
        .find(|op| op.run.as_deref() == Some(run.as_slice()));
    if let Some(last) = last_run_op {
        if last.op_type != op_type::RUN_START && last.op_type != op_type::SAVE {
            let current = current_view(repo, idx)?;
            if current.working_copy != start_view.working_copy {
                let start_change = integrate::load_change(repo.store(), &start_view.working_copy)?;
                let current_change = integrate::load_change(repo.store(), &current.working_copy)?;
                if current_change.tree != start_change.tree {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}
