//! Drift detection, 3-way tree merging, conflict guards, and save/output
//! helpers for `ord agent promote`.

use std::fmt::Write as _;

use pqvcs_cli_wc::wc::tree::TreeCache;
use pqvcs_cli_wc::wc::tree_merge;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ConflictOrigin, View};
use pqvcs_kernel::json::JsonSink;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::super::super::integrate::{after_snapshot, empty_tree_id};
use super::super::super::BridgeContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_change_from_store;
use crate::json::JsonObject;
use crate::keys::Signer;
use crate::ops::{OpIndex, PendingOp};
use crate::repo::Repo;
use crate::term::Style;
use crate::wc::checkout::{self, CheckoutReport, CheckoutTx};

/// Outcome of checking target workspace drift and optionally running a 3-way
/// structural tree merge for `ord agent promote`.
#[derive(Debug)]
pub(super) struct PromoteMergeOutcome {
    /// Whether the target workspace tree differed from the run's start base tree.
    pub(super) drifted: bool,
    /// Whether a 3-way merge was executed (true when `drifted && !force`).
    pub(super) merged: bool,
    /// Resulting tree to check out (either `winning_tree` or the merged tree).
    pub(super) tree: ObjectId,
    /// Sorted repository-relative paths that ended in `EntryKind::Conflict`.
    pub(super) conflicts: Vec<Vec<u8>>,
}

/// Inputs for executing the promotion checkout transaction (either 3-way merge
/// via `op_type::RESTORE` or direct snapshot restore via `op_type::OP_RESTORE`).
#[derive(Debug)]
pub(super) struct PromoteTxInput<'a> {
    pub(super) run_short: &'a str,
    pub(super) base_tree: &'a ObjectId,
    pub(super) winning_wc_rev: &'a ObjectId,
    pub(super) winning_change: &'a Change,
    pub(super) end_op_id: &'a ObjectId,
    pub(super) current_view: &'a View,
    pub(super) pre_promote_change: &'a Change,
    pub(super) from_tree: &'a ObjectId,
    pub(super) force: bool,
    pub(super) wants_save: bool,
    pub(super) snapshot_op: Option<&'a ObjectId>,
}

/// Result of executing the promotion checkout transaction.
#[derive(Debug)]
pub(super) struct PromoteTxOutcome {
    pub(super) merge_outcome: PromoteMergeOutcome,
    pub(super) target_view: View,
    pub(super) promoted_wc_rev: ObjectId,
    pub(super) precomputed_save_change: Option<Change>,
    pub(super) restore_op: ObjectId,
    pub(super) checkout_report: CheckoutReport,
}

/// Executes either the drifted 3-way merge (`op_type::RESTORE`) or the direct
/// snapshot restore (`op_type::OP_RESTORE`) transaction.
pub(super) fn execute_promote_transaction(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    bridge: &mut BridgeContext,
    input: &PromoteTxInput<'_>,
) -> Result<PromoteTxOutcome, CliError> {
    if input.from_tree != input.base_tree && !input.force {
        let batch = repo.store().batch();
        let merge_outcome = plan_promote_tree(
            &batch,
            repo.config().hash,
            input.base_tree,
            input.from_tree,
            &input.winning_change.tree,
            false,
            input.run_short,
        )
        .map_err(|error| after_snapshot(input.snapshot_op, error))?;

        let active_wc = repo
            .workspace_working_copy(input.current_view)
            .map_err(|error| after_snapshot(input.snapshot_op, error))?;
        let merged_change = Change {
            id: input.pre_promote_change.id,
            parents: input.pre_promote_change.parents.clone(),
            predecessors: vec![active_wc.clone()],
            tree: merge_outcome.tree.clone(),
            description: input.pre_promote_change.description.clone(),
            time: SystemClock.now(),
        };
        let precomputed_save_change = if input.wants_save {
            Some(
                build_save_change(
                    &batch,
                    &merged_change,
                    input.pre_promote_change,
                    &merge_outcome.conflicts,
                    input.run_short,
                    true,
                )
                .map_err(|error| after_snapshot(input.snapshot_op, error))?,
            )
        } else {
            None
        };

        let merged_rev = batch
            .put(&merged_change.encode()?)
            .map_err(|error| after_snapshot(input.snapshot_op, error.into()))?;
        let target_view: View = input
            .current_view
            .with_workspace_revision(repo.workspace_name().as_bytes(), merged_rev.clone())
            .map_err(|error| after_snapshot(input.snapshot_op, error.into()))?;
        batch
            .put(&target_view.encode()?)
            .map_err(|error| after_snapshot(input.snapshot_op, error.into()))?;

        let pending_op = PendingOp {
            op_type: op_type::RESTORE,
            view: &target_view,
            created: std::slice::from_ref(&merged_rev),
            second_input: None,
        };
        let tx_res = checkout::execute_transaction(
            repo,
            idx,
            signer,
            CheckoutTx {
                from: input.from_tree,
                to: &merge_outcome.tree,
                ops: std::slice::from_ref(&pending_op),
                batch: Some(batch),
                wc_state: bridge.take_wc_state(),
                cached_trees: bridge.take_cached_trees(),
                head_transition: None,
                skip_checkout: false,
            },
        )
        .map_err(|error| match error {
            CliError::RecordedThenFailed { .. } => error,
            other => after_snapshot(input.snapshot_op, other),
        })?;
        if let Some(wc_state) = tx_res.wc_state {
            bridge.set_wc_state(wc_state);
        }
        if let Some(cached_trees) = tx_res.cached_trees {
            bridge.set_cached_trees(cached_trees);
        }
        return Ok(PromoteTxOutcome {
            merge_outcome,
            target_view,
            promoted_wc_rev: merged_rev,
            precomputed_save_change,
            restore_op: tx_res.op,
            checkout_report: tx_res.report,
        });
    }

    let merge_outcome = plan_promote_tree(
        repo.store(),
        repo.config().hash,
        input.base_tree,
        input.from_tree,
        &input.winning_change.tree,
        true,
        input.run_short,
    )
    .map_err(|error| after_snapshot(input.snapshot_op, error))?;
    let target_view: View = input
        .current_view
        .with_workspace_revision(
            repo.workspace_name().as_bytes(),
            input.winning_wc_rev.clone(),
        )
        .map_err(|error| after_snapshot(input.snapshot_op, error.into()))?;
    let pending_op = PendingOp {
        op_type: op_type::OP_RESTORE,
        view: &target_view,
        created: &[],
        second_input: Some(input.end_op_id),
    };
    let tx_res = checkout::execute_transaction(
        repo,
        idx,
        signer,
        CheckoutTx {
            from: input.from_tree,
            to: &merge_outcome.tree,
            ops: std::slice::from_ref(&pending_op),
            batch: None,
            wc_state: bridge.take_wc_state(),
            cached_trees: bridge.take_cached_trees(),
            head_transition: None,
            skip_checkout: false,
        },
    )
    .map_err(|error| match error {
        CliError::RecordedThenFailed { .. } => error,
        other => after_snapshot(input.snapshot_op, other),
    })?;
    if let Some(wc_state) = tx_res.wc_state {
        bridge.set_wc_state(wc_state);
    }
    if let Some(cached_trees) = tx_res.cached_trees {
        bridge.set_cached_trees(cached_trees);
    }
    Ok(PromoteTxOutcome {
        merge_outcome,
        target_view,
        promoted_wc_rev: input.winning_wc_rev.clone(),
        precomputed_save_change: None,
        restore_op: tx_res.op,
        checkout_report: tx_res.report,
    })
}

/// Refuses a drifted 3-way merge if any input tree already contains an
/// unresolved `EntryKind::Conflict`, preventing multi-sided `pqvcs/conflict/v2`
/// emission while keeping the working copy and history unchanged.
fn ensure_no_existing_promote_conflicts(
    store: &dyn ObjectStore,
    base_tree: &ObjectId,
    current_tree: &ObjectId,
    winning_tree: &ObjectId,
    run_short: &str,
) -> Result<(), CliError> {
    let mut cache = TreeCache::new(store);
    if let Some(path) = tree_merge::first_conflict_path_with_cache(&mut cache, current_tree)? {
        return Err(CliError::Integrate(format!(
            "cannot 3-way merge agent run {run_short} into drifted workspace: current workspace already has an unresolved conflict at {}; working copy and repository history were left unchanged; resolve it first with 'ord resolve --list' or pass 'ord agent promote {run_short} --force' to overwrite the workspace with the run snapshot",
            escape(&path)
        )));
    }
    if let Some(path) = tree_merge::first_conflict_path_with_cache(&mut cache, winning_tree)? {
        return Err(CliError::Integrate(format!(
            "cannot 3-way merge agent run {run_short} into drifted workspace: winning run tree already has an unresolved conflict at {}; working copy and repository history were left unchanged; pass 'ord agent promote {run_short} --force' to restore the run snapshot directly and resolve with 'ord resolve --list'",
            escape(&path)
        )));
    }
    if let Some(path) = tree_merge::first_conflict_path_with_cache(&mut cache, base_tree)? {
        return Err(CliError::Integrate(format!(
            "cannot 3-way merge agent run {run_short} into drifted workspace: run base tree already has an unresolved conflict at {}; working copy and repository history were left unchanged; pass 'ord agent promote {run_short} --force' to restore the run snapshot directly",
            escape(&path)
        )));
    }
    Ok(())
}

/// Compares `current_tree` against `base_tree` and either keeps the direct
/// `winning_tree` fast path (no drift or `--force`) or runs a deterministic
/// 3-way merge `(base_tree, current_tree, winning_tree)` with
/// [`ConflictOrigin::Merge`].
pub(super) fn plan_promote_tree(
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    base_tree: &ObjectId,
    current_tree: &ObjectId,
    winning_tree: &ObjectId,
    force: bool,
    run_short: &str,
) -> Result<PromoteMergeOutcome, CliError> {
    let drifted = current_tree != base_tree;
    if !drifted || force {
        return Ok(PromoteMergeOutcome {
            drifted,
            merged: false,
            tree: winning_tree.clone(),
            conflicts: Vec::new(),
        });
    }

    ensure_no_existing_promote_conflicts(store, base_tree, current_tree, winning_tree, run_short)?;
    let result = tree_merge::merge_trees(
        store,
        hash_alg,
        base_tree,
        current_tree,
        winning_tree,
        ConflictOrigin::Merge,
    )?;
    Ok(PromoteMergeOutcome {
        drifted: true,
        merged: true,
        tree: result.tree,
        conflicts: result.conflicts,
    })
}

/// Prepares the [`Change`] passed to `record_save_commit` for
/// `ord agent promote --save`.
///
/// Refuses `--save` with R11 recovery guidance when the merged tree contains
/// unresolved conflicts. When `was_merged` is true and clean, saves the merged
/// tree onto `pre_promote_change.parents`. On the non-merged fast/`--force`
/// path, preserves the existing parent-tree check and re-parenting behavior.
pub(super) fn build_save_change(
    store: &dyn ObjectStore,
    promoted_change: &Change,
    pre_promote_change: &Change,
    conflicts: &[Vec<u8>],
    run_short: &str,
    was_merged: bool,
) -> Result<Change, CliError> {
    if let Some(first_conflict) = conflicts.first() {
        let count = conflicts.len();
        let plural = if count == 1 { "conflict" } else { "conflicts" };
        return Err(CliError::Integrate(format!(
            "cannot save promoted agent run {run_short}: 3-way merge produced {count} unresolved {plural} (first: {}); working copy and repository history were left unchanged; re-run 'ord agent promote {run_short}' without '--save', resolve conflicts with 'ord resolve --list', and then run 'ord save', or pass '--force' to overwrite the drifted workspace",
            escape(first_conflict)
        )));
    }

    if was_merged {
        let pre_parent_tree = match pre_promote_change.parents.first() {
            Some(parent) => load_change_from_store(store, parent)?.tree,
            None => empty_tree_id(store)?,
        };
        if promoted_change.tree != pre_parent_tree {
            return Ok(Change {
                id: pre_promote_change.id,
                parents: pre_promote_change.parents.clone(),
                predecessors: Vec::new(),
                tree: promoted_change.tree.clone(),
                description: Vec::new(),
                time: SystemClock.now(),
            });
        }
        return Err(CliError::NothingToSave);
    }

    let winning_parent_tree = match promoted_change.parents.first() {
        Some(parent) => load_change_from_store(store, parent)?.tree,
        None => empty_tree_id(store)?,
    };
    if promoted_change.tree != winning_parent_tree {
        return Ok(promoted_change.clone());
    }
    let pre_parent_tree = match pre_promote_change.parents.first() {
        Some(parent) => load_change_from_store(store, parent)?.tree,
        None => empty_tree_id(store)?,
    };
    if promoted_change.tree != pre_parent_tree {
        return Ok(Change {
            id: pre_promote_change.id,
            parents: pre_promote_change.parents.clone(),
            predecessors: Vec::new(),
            tree: promoted_change.tree.clone(),
            description: Vec::new(),
            time: SystemClock.now(),
        });
    }
    Err(CliError::NothingToSave)
}

/// Writes drift, merge, force, and conflict fields into a promote JSON payload.
pub(super) fn write_promote_merge_json_fields<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    outcome: &PromoteMergeOutcome,
    forced: bool,
) {
    obj.field_bool("drifted", outcome.drifted);
    obj.field_bool("merged", outcome.merged);
    obj.field_bool("forced", forced);
    obj.field_array("conflicts", |arr| {
        for path in &outcome.conflicts {
            arr.str(&String::from_utf8_lossy(path));
        }
    });
}

/// Appends human-readable conflict notices after a live 3-way merge promotion.
pub(super) fn write_live_conflict_notices(out: &mut String, conflicts: &[Vec<u8>], style: Style) {
    if conflicts.is_empty() {
        return;
    }
    let count = conflicts.len();
    let noun = if count == 1 { "path" } else { "paths" };
    let _ = writeln!(
        out,
        "{} {count} conflicted {noun} recorded as pqvcs/conflict/v1 (clean paths were merged and kept):",
        style.warning("conflict"),
    );
    for path in conflicts {
        let _ = writeln!(out, "  {} {}", style.warning("conflict"), escape(path));
    }
    let _ = writeln!(
        out,
        "run 'ord resolve --list' to inspect conflicts and 'ord resolve <path>' to finish resolution"
    );
}

/// Appends human-readable drift and conflict preview lines for `--dry-run`.
pub(super) fn write_dry_run_merge_notices(
    out: &mut String,
    outcome: &PromoteMergeOutcome,
    forced: bool,
    style: Style,
) {
    if outcome.merged {
        let _ = writeln!(
            out,
            "{} base drift detected: would 3-way merge winning run onto current workspace tree",
            style.warning("drift"),
        );
    } else if outcome.drifted && forced {
        let _ = writeln!(
            out,
            "{} base drift detected: --force would overwrite current workspace tree with winning run snapshot",
            style.warning("drift"),
        );
    }
    if !outcome.conflicts.is_empty() {
        let count = outcome.conflicts.len();
        let noun = if count == 1 { "path" } else { "paths" };
        let _ = writeln!(
            out,
            "{} would record {count} conflicted {noun} as pqvcs/conflict/v1:",
            style.warning("conflict"),
        );
        for path in &outcome.conflicts {
            let _ = writeln!(out, "  {} {}", style.warning("conflict"), escape(path));
        }
        let _ = writeln!(
            out,
            "after promoting, run 'ord resolve --list' to inspect and resolve conflicts"
        );
    }
}
