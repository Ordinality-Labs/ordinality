//! Lean undo/preflight helpers shared across CLI command crates.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::log_helpers::{hex_prefix, HEX_PREFIX};
use super::save_helpers::id_prefix;
use super::RunContext;
use crate::display::{escape, escape_cow};
use crate::error::CliError;
use crate::json;
use crate::ops::{IndexedOp, OpIndex};
use crate::repo::Repo;
use crate::term::Style;
use crate::wc::checkout;

/// Stable schema tag for `ord undo --json` payloads.
pub const UNDO_JSON_SCHEMA: &str = "pqvcs/undo/v1";
/// Stable schema tag for `ord redo --json` payloads.
pub const REDO_JSON_SCHEMA: &str = "pqvcs/redo/v1";

/// Resolves the `(op_id_prefix, op_type_name)` label for a redo target by
/// following `target.second_input` to the original undone operation when it
/// exists and is not itself an `op_type::UNDO`. Falls back to `target`
/// otherwise.
pub fn redo_target_label(idx: &OpIndex, target: &IndexedOp) -> (String, String) {
    redo_target_label_with(|id| idx.by_id(id), target)
}

fn redo_target_label_with<'a>(
    lookup: impl Fn(&ObjectId) -> Option<&'a IndexedOp>,
    target: &IndexedOp,
) -> (String, String) {
    if let Some(original) = target
        .second_input
        .as_ref()
        .and_then(lookup)
        .filter(|op| op.op_type != op_type::UNDO)
    {
        return (
            id_prefix(&original.op_id),
            super::log_helpers::type_name(original.op_type),
        );
    }
    (
        id_prefix(&target.op_id),
        super::log_helpers::type_name(target.op_type),
    )
}

/// Refuses to mutate a colocated repository while a Git operation is in
/// progress unless `force` is set.
pub fn refuse_git_in_progress(repo: &Repo, force: bool) -> Result<(), CliError> {
    pqvcs_cli_bridge_api::refuse_git_in_progress(repo, force)
}

/// Emits read-only warnings on stderr when real `commands::prepare` would
/// recover an interrupted checkout/export or import colocated Git ref drift
/// before snapshotting.
pub fn warn_dry_run_preflight(
    repo: &Repo,
    idx: &OpIndex,
    command: &str,
    ctx: &RunContext,
) -> Result<(), CliError> {
    if checkout::marker_path(repo).exists() {
        ctx.write_warning(&format!(
            "an interrupted checkout is pending; real '{command}' will recover it before snapshotting"
        ));
    }
    if pqvcs_cli_bridge_api::is_colocated(repo, None) {
        if pqvcs_cli_bridge_api::has_pending_export(repo) {
            ctx.write_warning(&format!(
                "an interrupted Git export is pending; real '{command}' will recover it before snapshotting"
            ));
        }
        if pqvcs_cli_bridge_api::has_pending_import(repo, idx)? {
            ctx.write_warning(&format!(
                "colocated Git refs have changed since the last sync; real '{command}' will import them before snapshotting"
            ));
        }
    }
    Ok(())
}

/// Returns the tree object ID of the active workspace's working-copy change
/// referenced by `view`.
pub fn working_copy_tree(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
) -> Result<ObjectId, CliError> {
    let wc = repo.workspace_working_copy(view)?;
    let bytes = store.get(wc)?;
    let change = Change::decode(&bytes).map_err(KernelError::from)?;
    Ok(change.tree)
}

/// Kind of change to a branch pointer between two [`View`] snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchDeltaKind {
    /// Branch exists in `after` but not in `before`.
    Added,
    /// Branch exists in both views and points to a different revision.
    Moved,
    /// Branch existed in `before` and was removed in `after`.
    Deleted,
}

impl BranchDeltaKind {
    /// Lowercase status string for JSON payloads.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Moved => "moved",
            Self::Deleted => "deleted",
        }
    }
}

/// Single branch pointer delta between two [`View`] snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchDelta {
    /// Raw branch name bytes.
    pub name: Vec<u8>,
    /// Whether the branch was added, moved, or deleted.
    pub kind: BranchDeltaKind,
    /// Target revision before the transition, if present.
    pub before: Option<ObjectId>,
    /// Target revision after the transition, if present.
    pub after: Option<ObjectId>,
}

/// Computes sorted branch pointer deltas between an optional `before` view and
/// an `after` view.
pub fn diff_branches(before: Option<&View>, after: &View) -> Vec<BranchDelta> {
    let before_map: BTreeMap<&[u8], &ObjectId> = before.map_or_else(BTreeMap::new, |view| {
        view.branches()
            .iter()
            .map(|(name, id)| (name.as_slice(), id))
            .collect()
    });
    let after_map: BTreeMap<&[u8], &ObjectId> = after
        .branches()
        .iter()
        .map(|(name, id)| (name.as_slice(), id))
        .collect();

    let mut deltas = Vec::new();
    for (&name, &after_id) in &after_map {
        match before_map.get(name) {
            None => deltas.push(BranchDelta {
                name: name.to_vec(),
                kind: BranchDeltaKind::Added,
                before: None,
                after: Some(after_id.clone()),
            }),
            Some(&before_id) if before_id != after_id => deltas.push(BranchDelta {
                name: name.to_vec(),
                kind: BranchDeltaKind::Moved,
                before: Some(before_id.clone()),
                after: Some(after_id.clone()),
            }),
            Some(_) => {}
        }
    }
    for (&name, &before_id) in &before_map {
        if !after_map.contains_key(name) {
            deltas.push(BranchDelta {
                name: name.to_vec(),
                kind: BranchDeltaKind::Deleted,
                before: Some(before_id.clone()),
                after: None,
            });
        }
    }
    deltas.sort_by(|a, b| a.name.cmp(&b.name));
    deltas
}

/// Formats human-readable branch pointer deltas into `out`, escaping control
/// characters in branch names before applying `style`.
pub fn write_branch_deltas(out: &mut String, deltas: &[BranchDelta], style: Style) {
    if deltas.is_empty() {
        let _ = writeln!(
            out,
            "{}     {}",
            style.header("branches:"),
            style.dim("(no changes)"),
        );
        return;
    }
    let _ = writeln!(
        out,
        "{}",
        style.header(&format!("branches ({}):", deltas.len())),
    );
    for delta in deltas {
        let name = style.branch_badge(&escape(&delta.name));
        match delta.kind {
            BranchDeltaKind::Added => {
                if let Some(after) = &delta.after {
                    let _ = writeln!(
                        out,
                        "  {}   {name} -> {}",
                        style.added("added"),
                        style.revision_id_unique(&hex_prefix(after.digest(), HEX_PREFIX)),
                    );
                }
            }
            BranchDeltaKind::Moved => {
                if let (Some(before), Some(after)) = (&delta.before, &delta.after) {
                    let _ = writeln!(
                        out,
                        "  {}   {name}: {} -> {}",
                        style.modified("moved"),
                        style.revision_id_unique(&hex_prefix(before.digest(), HEX_PREFIX)),
                        style.revision_id_unique(&hex_prefix(after.digest(), HEX_PREFIX)),
                    );
                }
            }
            BranchDeltaKind::Deleted => {
                if let Some(before) = &delta.before {
                    let _ = writeln!(
                        out,
                        "  {} {name} (was {})",
                        style.deleted("deleted"),
                        style.revision_id_unique(&hex_prefix(before.digest(), HEX_PREFIX)),
                    );
                }
            }
        }
    }
}

/// Writes `deltas` into a JSON array, escaping control characters in branch names.
pub fn write_branch_deltas_json<S: json::JsonSink>(
    arr: &mut json::JsonArray<'_, S>,
    deltas: &[BranchDelta],
) {
    for d in deltas {
        let name = escape_cow(&d.name);
        let before = d.before.as_ref().map(ObjectId::render);
        let after = d.after.as_ref().map(ObjectId::render);
        arr.object(|obj| {
            obj.field_str("name", &name);
            obj.field_str("status", d.kind.as_str());
            obj.field_opt_str("before", before.as_deref());
            obj.field_opt_str("after", after.as_deref());
        });
    }
}
