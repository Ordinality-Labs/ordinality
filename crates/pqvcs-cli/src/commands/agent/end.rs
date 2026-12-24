use pqvcs_kernel::record::op_type;

use super::{current_view, delegation_expired, enforce_view_diff_scope};
use crate::commands::{self, BridgeContext};
use crate::error::CliError;
use crate::keys::Signer;
use crate::ops::{record, OpIndex};
use crate::repo::Repo;
use crate::wc;

fn import_git_before_end_snapshot(
    repo: &Repo,
    idx: &mut OpIndex,
    agent: &Signer,
    bridge: &mut BridgeContext,
) -> Result<(), CliError> {
    if commands::has_colocated_git(repo) {
        crate::git::sync::import_before_snapshot_with_context(repo, idx, agent, bridge)?;
    }
    Ok(())
}

/// Step 6's end Snapshot and run end Operation, both as the Agent_Key.
/// [`record`] refuses any agent-signed Operation whose time is outside the
/// Delegation; then nothing more is recorded, WC_State is left unsaved if the
/// Snapshot was refused, and the next writing command closes the run as dead.
///
/// When the working-copy diff violates the delegation's path scope, the
/// rejected snapshot is not recorded, `RUN_END` is still recorded at the last
/// valid view so the run is not left dead, and the [`CliError::AgentScopeViolation`]
/// error (with its `ord restore <path>` hint) is returned.
pub(super) fn end_run(repo: &Repo, idx: &mut OpIndex, agent: &Signer) -> Result<(), CliError> {
    let mut bridge = BridgeContext::default();
    let scope_violation = match import_git_before_end_snapshot(repo, idx, agent, &mut bridge) {
        Ok(()) => {
            let scan = wc::scan::scan_revision_with_store_and_context(
                repo,
                idx,
                &[],
                repo.store(),
                Some(&mut bridge),
            )?;
            let scope_check = if let Some((ref new_view, _)) = scan.changed {
                enforce_view_diff_scope(repo, idx, agent, new_view)
            } else {
                Ok(())
            };
            match scope_check {
                Ok(()) => match wc::scan::record_scan_returning_state(repo, idx, agent, scan) {
                    Ok((report, state)) => {
                        bridge.set_wc_state(state);
                        for warning in &report.warnings {
                            eprintln!("ord: warning: {warning}");
                        }
                        None
                    }
                    Err(scope_err @ CliError::AgentScopeViolation { .. }) => Some(scope_err),
                    Err(CliError::AgentWindow) => {
                        delegation_expired();
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                },
                Err(scope_err @ CliError::AgentScopeViolation { .. }) => Some(scope_err),
                Err(CliError::AgentWindow) => {
                    delegation_expired();
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
        }
        Err(scope_err @ CliError::AgentScopeViolation { .. }) => Some(scope_err),
        Err(CliError::AgentWindow) => {
            delegation_expired();
            return Ok(());
        }
        Err(error) => return Err(error),
    };

    let view = current_view(repo, idx)?;
    match record(repo, idx, agent, op_type::RUN_END, &view, &[], None) {
        Ok(op) => {
            if let Some(scope_err) = scope_violation {
                if let Err(source) =
                    commands::finish_with_context(repo, idx, agent, Some(&mut bridge))
                {
                    eprintln!(
                        "ord: warning: recorded run end {}; post-command sync failed: {source}",
                        commands::save::id_prefix(&op)
                    );
                }
                Err(scope_err)
            } else {
                commands::finish_with_context(repo, idx, agent, Some(&mut bridge)).map_err(
                    |source| CliError::RecordedThenFailed {
                        op: commands::save::id_prefix(&op),
                        source: Box::new(source),
                    },
                )
            }
        }
        Err(CliError::AgentWindow) => {
            delegation_expired();
            if let Some(scope_err) = scope_violation {
                Err(scope_err)
            } else {
                Ok(())
            }
        }
        Err(error) => {
            if let Some(scope_err) = scope_violation {
                eprintln!("ord: warning: could not record run end after scope violation: {error}");
                Err(scope_err)
            } else {
                Err(error)
            }
        }
    }
}
