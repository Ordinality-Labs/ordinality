use std::ffi::{OsStr, OsString};

use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::HeadState;

use super::{
    can_unify_transaction, expected_absence_holds, files_ignorecase, flush_transaction_dirs_scoped,
    head_link_matches, plan_unified_head, raw_ref_present, read_head_link, ref_error,
    skip_absence_precheck, transaction_input, transaction_input_with_head, update_head,
    valid_head_ref_name, valid_update_name, BarrierSnapshot, HeadTxnOp, HeadUpdate, RefError,
    RefUpdate,
};
use crate::git::binary::Git;
use crate::git::config::GitConfig;

/// Same as [`super::transaction`], returning `true` when all requested updates
/// ran in a single atomic transaction (or no updates were needed) and `false`
/// when ref updates and `HEAD` were applied in separate steps.
pub(crate) fn transaction_reporting_atomic(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<&HeadUpdate>,
    message: &str,
) -> Result<bool, RefError> {
    if updates
        .iter()
        .any(|update| !valid_update_name(&update.name))
    {
        return Err(RefError::Cli(CliError::GitData(
            "ref update is not a Managed_Ref",
        )));
    }
    if updates.is_empty() && head.is_none() {
        return Ok(true);
    }
    let snapshot = BarrierSnapshot::capture(cfg, git.git_dir(), updates);
    let reason = format!("ord: {message}");

    let mixed_case_head = if files_ignorecase(cfg) {
        if let Some(update) = head {
            if matches!(update.old, HeadState::Attached(_) | HeadState::Unborn(_)) {
                let link = read_head_link(git.git_dir(), cfg, git).map_err(RefError::Cli)?;
                !head_link_matches(&link, &update.old, false)
            } else {
                false
            }
        } else {
            false
        }
    } else {
        false
    };

    if !mixed_case_head && can_unify_transaction(git, updates, head) {
        let head_op = head.and_then(|h| plan_unified_head(updates, h));
        if let Some(update) = head {
            if let HeadState::Attached(name) | HeadState::Unborn(name) = &update.new {
                if !valid_head_ref_name(name) {
                    return Err(RefError::Cli(CliError::GitData(
                        "invalid Git HEAD ref name",
                    )));
                }
            }
            if matches!(
                head_op,
                Some(
                    HeadTxnOp::SymrefUpdateFromOid { .. }
                        | HeadTxnOp::AlreadySymbolicVerifyPre
                        | HeadTxnOp::DetachedUpdate { .. }
                        | HeadTxnOp::DetachedVerify { .. }
                )
            ) {
                let link = read_head_link(git.git_dir(), cfg, git).map_err(RefError::Cli)?;
                if !head_link_matches(&link, &update.old, files_ignorecase(cfg)) {
                    return Err(RefError::Moved);
                }
            }
        }
        if !skip_absence_precheck(cfg, git) {
            let absent = expected_absence_holds(updates, |name| raw_ref_present(cfg, git, name));
            if !absent.map_err(RefError::Cli)? {
                return Err(RefError::Moved);
            }
        }
        let emits_head_cmd =
            head_op.is_some() && !matches!(head_op, Some(HeadTxnOp::AlreadySymbolicVerifyPre));
        if !updates.is_empty() || emits_head_cmd {
            let input = transaction_input_with_head(updates, head_op.as_ref());
            let update_ref = OsStr::new("update-ref");
            let stdin = OsStr::new("--stdin");
            let nul = OsStr::new("-z");
            let message_arg = OsStr::new("-m");
            let reason_os = OsString::from(reason);
            let result = git.run(
                &[update_ref, stdin, nul, message_arg, reason_os.as_os_str()],
                &input,
            );
            result.map_err(ref_error)?;
        }
        if !updates.is_empty() {
            crate::git::sync::fault::hit(crate::git::sync::fault::Point::BeforeRefsBarrier)
                .map_err(RefError::Cli)?;
        }
        if head.is_some() {
            crate::git::sync::fault::hit(crate::git::sync::fault::Point::BeforeHeadBarrier)
                .map_err(RefError::Cli)?;
        }
        flush_transaction_dirs_scoped(cfg, git, updates, head, Some(&snapshot))
            .map_err(RefError::Cli)?;
        return Ok(true);
    }

    if let Some(update) = head {
        let link = read_head_link(git.git_dir(), cfg, git).map_err(RefError::Cli)?;
        if !head_link_matches(&link, &update.old, files_ignorecase(cfg)) {
            return Err(RefError::Moved);
        }
    }
    if !skip_absence_precheck(cfg, git) {
        let absent = expected_absence_holds(updates, |name| raw_ref_present(cfg, git, name));
        if !absent.map_err(RefError::Cli)? {
            return Err(RefError::Moved);
        }
    }
    if !updates.is_empty() {
        let input = transaction_input(updates);
        let update_ref = OsStr::new("update-ref");
        let stdin = OsStr::new("--stdin");
        let nul = OsStr::new("-z");
        let message_arg = OsStr::new("-m");
        let reason_os = OsString::from(reason.clone());
        let result = git.run(
            &[update_ref, stdin, nul, message_arg, reason_os.as_os_str()],
            &input,
        );
        result.map_err(ref_error)?;
        crate::git::sync::fault::hit(crate::git::sync::fault::Point::BeforeRefsBarrier)
            .map_err(RefError::Cli)?;
    }
    if let Some(update) = head {
        update_head(cfg, git, update, &reason)?;
        crate::git::sync::fault::hit(crate::git::sync::fault::Point::BeforeHeadBarrier)
            .map_err(RefError::Cli)?;
    }
    flush_transaction_dirs_scoped(cfg, git, updates, head, Some(&snapshot))
        .map_err(RefError::Cli)?;
    Ok(updates.is_empty() || head.is_none())
}
