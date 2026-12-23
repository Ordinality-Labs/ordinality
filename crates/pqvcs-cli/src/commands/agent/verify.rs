//! Post-exit hook and `--check` verification for `ord agent`.

use std::fs::File;
use std::process::ExitStatus;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;

use super::metadata::{exit_code_for_metadata, write_run_metadata, RunMetadata};
use super::{current_view, delegation_expired, end_run, Signer};
use crate::commands::{integrate, open_index_read_only, open_index_write, RunContext};
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};

/// Runs post-exit verification, records the agent run's end snapshot and
/// `op_type::RUN_END`, releases run resources, and resolves the final CLI
/// result/exit status.
#[allow(clippy::too_many_arguments)]
pub(super) fn finish_agent_run(
    ctx: &RunContext,
    run: &[u8; 16],
    start_view: &View,
    expiry: u64,
    status: ExitStatus,
    check_cmd: Option<&str>,
    mut run_metadata: RunMetadata,
    agent: Signer,
    active: File,
    signal_guard: Option<crate::signal::SignalGuard>,
) -> Result<i32, CliError> {
    // Step 5b: run mandatory pre-save hooks (when the agent left un-saved
    // changes) and any explicit `--check <CMD>` BEFORE acquiring
    // `LockMode::Write` so verification scripts can invoke `ord` commands
    // without lock contention.
    let verification_error =
        run_post_exit_verification(ctx, run, start_view, status.success(), check_cmd)?;

    // Step 6: reopen the repository, take the end Snapshot and record the
    // end Operation, both as the Agent_Key. When the Delegation expired while
    // the child ran, nothing more is recorded and the next writing command
    // closes the run as dead.
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    run_metadata.exit_code = Some(exit_code_for_metadata(status));
    write_run_metadata(&repo, run, &run_metadata)?;
    let mut idx = open_index_write(&repo)?;
    let end_result = if SystemClock.now() < expiry {
        end_run(&repo, &mut idx, &agent)
    } else {
        delegation_expired();
        Ok(())
    };

    // The key is dropped before the lock is released and before a nonzero
    // status exits the process.
    drop(agent);
    drop(active);
    drop(idx);
    drop(repo);
    drop(signal_guard);

    match (verification_error, end_result) {
        (Some(verify_err), Ok(())) => Err(CliError::AgentVerificationFailed {
            run: crate::commands::log::prefix(&hex::encode(run), crate::commands::log::RUN_PREFIX)
                .to_owned(),
            source: Box::new(verify_err),
        }),
        (Some(verify_err), Err(end_err)) => {
            let run_hex = hex::encode(run);
            let run_prefix =
                crate::commands::log::prefix(&run_hex, crate::commands::log::RUN_PREFIX);
            eprintln!(
                "ord: {verify_err}; run 'ord undo --run {run_prefix}' to revert this agent run"
            );
            Err(end_err)
        }
        (None, Err(end_err)) => Err(end_err),
        (None, Ok(())) => Ok(status.code().unwrap_or(1)),
    }
}

/// Runs repository pre-save hooks (when working-copy or un-saved run changes
/// exist) and an optional `--check <CMD>` command with no repository lock held.
///
/// Returns `Ok(Some(err))` when a hook or `--check` command fails so the caller
/// can still acquire `LockMode::Write` and record the end snapshot and
/// `op_type::RUN_END` before returning the failure and rollback hint.
fn run_post_exit_verification(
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
