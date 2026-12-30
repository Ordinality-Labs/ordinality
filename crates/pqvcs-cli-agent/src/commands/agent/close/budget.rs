//! Blast-radius measurement, working-copy revert, and interactive prompt
//! helpers evaluated at agent run close before snapshot recording.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::{self, BufRead, IsTerminal};
use std::path::PathBuf;

use pqvcs_cli_core::keys::{device_signer_verified, ensure_key_store_outside_repo};
use pqvcs_cli_engine::commands::diff_core::{
    diff_path_entries, is_regular_file, render_stat_entries_styled,
};
use pqvcs_cli_engine::commands::file_diff::DEFAULT_CONTEXT_LINES;
use pqvcs_cli_engine::commands::restore_paths::apply_restore_paths;
use pqvcs_kernel::chunk::open_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::ActionType;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::commands::agent::scope::uncovered_paths;

use crate::commands::{BridgeContext, RunContext};
use crate::error::{CliError, ScopeViolationDisposition};
use crate::keys::Signer;
use crate::ops::OpIndex;
use crate::prefs::{BlastRadiusBudget, ScopeViolationAction};
use crate::repo::Repo;
use crate::wc;
use crate::wc::scan::RevisionScan;
use crate::wc::state::{Entry, WcState};
use crate::wc::tree::TreeCache;

use super::ScopePromptDecision;

/// Measured working-copy diff size between a run's pre-run and post-run trees.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct BlastRadiusMeasurement {
    pub(super) files: u64,
    pub(super) lines: u64,
    pub(super) bytes: u64,
}

impl BlastRadiusMeasurement {
    pub(super) fn exceeds(self, budget: BlastRadiusBudget) -> bool {
        budget.max_files.is_some_and(|limit| self.files > limit)
            || budget.max_lines.is_some_and(|limit| self.lines > limit)
            || budget.max_bytes.is_some_and(|limit| self.bytes > limit)
    }
}

fn entry_file_len(store: &dyn ObjectStore, entry: Option<&Entry>) -> Result<u64, CliError> {
    let Some(entry) = entry else {
        return Ok(0);
    };
    if !is_regular_file(entry.kind) {
        return Ok(0);
    }
    let reader = open_file(store, &entry.target)?;
    Ok(reader.total_length())
}

/// Measures changed files, added/deleted lines across regular text files, and
/// total diff byte size between `idx.current_view()` and `new_view`, returning
/// `Ok(Some(measurement))` when any limit in `budget` is exceeded.
pub(super) fn check_view_diff_blast_radius(
    repo: &Repo,
    idx: &OpIndex,
    new_view: &View,
    budget: BlastRadiusBudget,
) -> Result<Option<BlastRadiusMeasurement>, CliError> {
    if budget.is_unbounded() {
        return Ok(None);
    }
    let Some(before_view_id) = idx.current_view() else {
        return Ok(None);
    };
    let before_view =
        View::decode(&repo.store().get(before_view_id)?).map_err(KernelError::from)?;
    let before_wc = repo.workspace_working_copy(&before_view)?;
    let after_wc = repo.workspace_working_copy(new_view)?;
    let before_change = Change::decode(&repo.store().get(before_wc)?).map_err(KernelError::from)?;
    let after_change = Change::decode(&repo.store().get(after_wc)?).map_err(KernelError::from)?;

    let mut changed_paths = BTreeSet::new();
    let mut tree_cache = TreeCache::new(repo.store());
    tree_cache.diff_paths_into(&before_change.tree, &after_change.tree, &mut changed_paths)?;
    if changed_paths.is_empty() {
        return Ok(None);
    }

    let raw_files = u64::try_from(changed_paths.len()).unwrap_or(u64::MAX);
    // Fast path: when only max_files is configured and the diff is within budget,
    // skip reading file contents altogether.
    if budget.max_lines.is_none()
        && budget.max_bytes.is_none()
        && budget.max_files.is_some_and(|limit| raw_files <= limit)
    {
        return Ok(None);
    }

    let mut files: u64 = 0;
    let mut lines: u64 = 0;
    let mut bytes: u64 = 0;
    for path in &changed_paths {
        let before = tree_cache.flat_entry_at(&before_change.tree, path)?;
        let after = tree_cache.flat_entry_at(&after_change.tree, path)?;
        if before == after {
            continue;
        }
        files = files.saturating_add(1);
        let diff = diff_path_entries(
            repo.store(),
            path,
            before.as_ref(),
            after.as_ref(),
            DEFAULT_CONTEXT_LINES,
            true,
        )?;
        let ins = u64::try_from(diff.insertions.unwrap_or(0)).unwrap_or(u64::MAX);
        let del = u64::try_from(diff.deletions.unwrap_or(0)).unwrap_or(u64::MAX);
        lines = lines.saturating_add(ins).saturating_add(del);
        if diff.binary {
            let before_len = entry_file_len(repo.store(), before.as_ref())?;
            let after_len = entry_file_len(repo.store(), after.as_ref())?;
            bytes = bytes.saturating_add(before_len).saturating_add(after_len);
        } else {
            let patch_len =
                u64::try_from(diff.patch.as_deref().map_or(0, str::len)).unwrap_or(u64::MAX);
            bytes = bytes.saturating_add(patch_len);
        }
    }

    let measured = BlastRadiusMeasurement {
        files,
        lines,
        bytes,
    };
    if measured.exceeds(budget) {
        Ok(Some(measured))
    } else {
        Ok(None)
    }
}

/// Reverts all changed paths in `new_view` back to the pre-run tree on disk.
/// Returns `Ok(true)` when every path was cleanly reverted.
pub(super) fn revert_all_changed_paths(
    repo: &Repo,
    idx: &mut OpIndex,
    agent: &Signer,
    new_view: &View,
    scan_state: WcState,
    bridge: &mut BridgeContext,
) -> Result<bool, CliError> {
    let Some(before_view_id) = idx.current_view() else {
        return Ok(false);
    };
    let before_view =
        View::decode(&repo.store().get(before_view_id)?).map_err(KernelError::from)?;
    let before_wc = repo.workspace_working_copy(&before_view)?;
    let after_wc = repo.workspace_working_copy(new_view)?;
    let before_change = Change::decode(&repo.store().get(before_wc)?).map_err(KernelError::from)?;
    let after_change = Change::decode(&repo.store().get(after_wc)?).map_err(KernelError::from)?;

    let mut changed_paths = BTreeSet::new();
    let mut tree_cache = TreeCache::new(repo.store());
    tree_cache.load_local_stats(repo);
    tree_cache.diff_paths_into(&before_change.tree, &after_change.tree, &mut changed_paths)?;
    let all_changed: Vec<Vec<u8>> = changed_paths.into_iter().collect();
    if all_changed.is_empty() {
        return Ok(false);
    }

    let reverted_tree = apply_restore_paths(
        &mut tree_cache,
        &after_change.tree,
        &before_change.tree,
        &all_changed,
    )?;
    let (report, wc_state, cached_trees) = wc::checkout::checkout_with_state(
        repo,
        idx,
        agent,
        &after_change.tree,
        &reverted_tree,
        Some(scan_state),
        bridge.take_cached_trees(),
    )?;
    bridge.set_wc_state(wc_state);
    bridge.set_cached_trees(cached_trees);
    tree_cache.persist_local_stats(repo);
    Ok(report.pending.is_empty() && report.unmaterialized.is_empty() && report.left.is_empty())
}

fn format_limit_suffix(limit: Option<u64>, measured: u64) -> String {
    match limit {
        Some(cap) if measured > cap => format!("(limit: {cap}, EXCEEDED)"),
        Some(cap) => format!("(limit: {cap})"),
        None => "(unbounded)".to_owned(),
    }
}

/// Prompts the operator on an interactive terminal when a run exceeds its
/// blast-radius budget, printing measured values alongside configured limits.
/// Falls back to [`ScopePromptDecision::Revert`] when non-interactive.
pub(super) fn prompt_blast_radius_violation_with_io(
    measured: BlastRadiusMeasurement,
    budget: BlastRadiusBudget,
    interactive: bool,
    input: &mut dyn BufRead,
    output: &mut dyn io::Write,
) -> Result<ScopePromptDecision, CliError> {
    if !interactive {
        return Ok(ScopePromptDecision::Revert);
    }
    let mut prompt = String::from("Agent run exceeded blast-radius budget:\n");
    let _ = writeln!(
        prompt,
        "  files: {}  {}",
        measured.files,
        format_limit_suffix(budget.max_files, measured.files),
    );
    let _ = writeln!(
        prompt,
        "  lines: {}  {}",
        measured.lines,
        format_limit_suffix(budget.max_lines, measured.lines),
    );
    let _ = writeln!(
        prompt,
        "  bytes: {}  {}",
        measured.bytes,
        format_limit_suffix(budget.max_bytes, measured.bytes),
    );
    prompt.push_str("Approve under local device key, revert, or keep on disk? [a/R/k] ");
    output
        .write_all(prompt.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard error>"),
            source,
        })?;

    let mut answer = String::new();
    let bytes_read = input
        .read_line(&mut answer)
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard input>"),
            source,
        })?;
    if bytes_read == 0 {
        return Ok(ScopePromptDecision::Revert);
    }
    match answer.trim().to_ascii_lowercase().as_str() {
        "a" | "approve" => Ok(ScopePromptDecision::ApproveWithDeviceKey),
        "k" | "keep" => Ok(ScopePromptDecision::Keep),
        _ => Ok(ScopePromptDecision::Revert),
    }
}

/// Evaluates `budget` on `scan` after path-scope verification passes, applying
/// `on_scope_violation` (`revert`, `keep`, or `prompt`) on breach or recording
/// the snapshot normally when within budget.
#[allow(clippy::too_many_arguments)]
pub(super) fn record_scan_with_blast_radius(
    repo: &Repo,
    idx: &mut OpIndex,
    agent: &Signer,
    scan: RevisionScan,
    on_scope_violation: ScopeViolationAction,
    budget: BlastRadiusBudget,
    ctx: Option<&RunContext>,
    bridge: &mut BridgeContext,
) -> Result<Option<CliError>, CliError> {
    let breach = if let Some((ref new_view, _)) = scan.changed {
        check_view_diff_blast_radius(repo, idx, new_view, budget)?
    } else {
        None
    };
    let Some(measured) = breach else {
        return match wc::scan::record_scan_returning_state(repo, idx, agent, scan) {
            Ok((report, state)) => {
                bridge.set_wc_state(state);
                for warning in &report.warnings {
                    crate::helpers::write_warning(&warning.to_string());
                }
                Ok(None)
            }
            Err(scope_err @ CliError::AgentScopeViolation { .. }) => Ok(Some(scope_err)),
            Err(error) => Err(error),
        };
    };

    let decision = match on_scope_violation {
        ScopeViolationAction::Revert => ScopePromptDecision::Revert,
        ScopeViolationAction::Keep => ScopePromptDecision::Keep,
        ScopeViolationAction::Prompt => {
            let interactive =
                ctx.is_some_and(|c| !c.is_json() && c.is_interactive(io::stdin().is_terminal()));
            if let (true, Some(run_ctx)) = (interactive, ctx) {
                let stdin = io::stdin();
                let mut input = stdin.lock();
                let mut output = run_ctx.stderr_writer();
                prompt_blast_radius_violation_with_io(
                    measured,
                    budget,
                    true,
                    &mut input,
                    &mut output,
                )?
            } else {
                ScopePromptDecision::Revert
            }
        }
    };
    apply_blast_radius_decision(
        repo, idx, agent, scan, measured, budget, decision, ctx, bridge,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_blast_radius_decision(
    repo: &Repo,
    idx: &mut OpIndex,
    agent: &Signer,
    scan: RevisionScan,
    measured: BlastRadiusMeasurement,
    budget: BlastRadiusBudget,
    decision: ScopePromptDecision,
    ctx: Option<&RunContext>,
    bridge: &mut BridgeContext,
) -> Result<Option<CliError>, CliError> {
    match decision {
        ScopePromptDecision::ApproveWithDeviceKey => {
            let run_ctx = ctx.ok_or(CliError::BadAgentArgs(
                "missing run context for device approval",
            ))?;
            let key_store = run_ctx.key_store()?;
            let verified_key_store = ensure_key_store_outside_repo(repo.root(), &key_store)?;
            let mut stderr = run_ctx.stderr_writer();
            let device = device_signer_verified(repo, &verified_key_store, &mut stderr)?;
            let (report, state) = wc::scan::record_scan_returning_state(repo, idx, &device, scan)?;
            bridge.set_wc_state(state);
            for warning in &report.warnings {
                crate::helpers::write_warning(&warning.to_string());
            }
            Ok(None)
        }
        ScopePromptDecision::Revert => {
            let mut disposition = ScopeViolationDisposition::Kept;
            if let Some((ref new_view, _)) = scan.changed {
                match revert_all_changed_paths(repo, idx, agent, new_view, scan.state, bridge) {
                    Ok(true) => disposition = ScopeViolationDisposition::Reverted,
                    Ok(false) => crate::helpers::write_warning(
                        "could not automatically revert all run changes; run 'ord restore .' to clean remaining files",
                    ),
                    Err(err) => crate::helpers::write_warning(&format!(
                        "could not automatically revert run changes: {err}"
                    )),
                }
            }
            Ok(Some(CliError::AgentBlastRadiusViolation {
                changed_files: measured.files,
                max_files: budget.max_files,
                changed_lines: measured.lines,
                max_lines: budget.max_lines,
                diff_bytes: measured.bytes,
                max_bytes: budget.max_bytes,
                disposition,
            }))
        }
        ScopePromptDecision::Keep => Ok(Some(CliError::AgentBlastRadiusViolation {
            changed_files: measured.files,
            max_files: budget.max_files,
            changed_lines: measured.lines,
            max_lines: budget.max_lines,
            diff_bytes: measured.bytes,
            max_bytes: budget.max_bytes,
            disposition: ScopeViolationDisposition::Kept,
        })),
    }
}

pub(super) fn format_scope_violation_diffstat(
    repo: &Repo,
    idx: &OpIndex,
    agent: &Signer,
    new_view: &View,
    ctx: &RunContext,
) -> Result<String, CliError> {
    let Signer::Agent { delegation, .. } = agent else {
        return Ok(String::new());
    };
    let Some(before_view_id) = idx.current_view() else {
        return Ok(String::new());
    };
    let before_view =
        View::decode(&repo.store().get(before_view_id)?).map_err(KernelError::from)?;
    let before_wc = repo.workspace_working_copy(&before_view)?;
    let after_wc = repo.workspace_working_copy(new_view)?;
    let before_change = Change::decode(&repo.store().get(before_wc)?).map_err(KernelError::from)?;
    let after_change = Change::decode(&repo.store().get(after_wc)?).map_err(KernelError::from)?;

    let mut changed_paths = BTreeSet::new();
    let mut tree_cache = TreeCache::new(repo.store());
    tree_cache.diff_paths_into(&before_change.tree, &after_change.tree, &mut changed_paths)?;
    let all_changed: Vec<Vec<u8>> = changed_paths.into_iter().collect();
    let delegation_record = delegation.decode_record().map_err(KernelError::from)?;
    let rejected = uncovered_paths(
        &delegation_record,
        &repo.config().repository,
        ActionType::Land,
        &all_changed,
    );
    let mut diffs = Vec::new();
    for path in &rejected {
        let before = tree_cache.flat_entry_at(&before_change.tree, path)?;
        let after = tree_cache.flat_entry_at(&after_change.tree, path)?;
        if before == after {
            continue;
        }
        diffs.push(diff_path_entries(
            repo.store(),
            path,
            before.as_ref(),
            after.as_ref(),
            DEFAULT_CONTEXT_LINES,
            false,
        )?);
    }
    let mut out = String::new();
    render_stat_entries_styled(&mut out, &diffs, "  ", ctx.presentation().style());
    Ok(out)
}

#[cfg(test)]
#[path = "budget_tests.rs"]
mod tests;
