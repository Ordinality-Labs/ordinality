//! Demand-driven predecessor lookup for colocated Git imports.

use std::collections::{HashMap, HashSet};

use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{parse_commit_body, GitId};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

#[cfg(debug_assertions)]
use super::lazy::record_latest_revisions_load;
use super::walk::Walk;
use super::{effective_parents, load};
use crate::git::mapping::Mapping;

/// Collects the exact set of [`ChangeId`] values from `walk` that require
/// predecessor lookup against `OpIndex`: every `Ord-Change` trailer present in
/// `walk`, plus `old_working_id` only when a walked commit can take it under
/// the working-copy adoption rules.
pub(super) fn collect_needed_change_ids(
    walk: &Walk,
    shallow: &HashSet<GitId>,
    wc_first_git: Option<&GitId>,
    old_working_id: ChangeId,
) -> Result<HashSet<ChangeId>, CliError> {
    let mut needed = HashSet::new();
    let mut used_working_change = false;
    for git_id in &walk.order {
        let body = walk
            .bodies
            .get(git_id)
            .ok_or(CliError::GitData("walked commit body missing"))?;
        let parsed = parse_commit_body(git_id.format(), body).map_err(KernelError::from)?;
        let git_parents = effective_parents(git_id, &parsed.parents, shallow);
        let takes_working_id = parsed.ord_change.is_none()
            && wc_first_git.is_some()
            && git_parents.first() == wc_first_git
            && !used_working_change;
        if let Some(id) = parsed.ord_change {
            needed.insert(id);
            if id == old_working_id {
                used_working_change = true;
            }
        } else if takes_working_id {
            needed.insert(old_working_id);
            used_working_change = true;
        }
    }
    Ok(needed)
}

/// Resolves the latest revision in `idx.revisions()` order for each requested
/// [`ChangeId`] in `needed`, scanning `idx.ops()` from newest to oldest and
/// stopping as soon as every requested ID is resolved.
///
/// When `needed` is empty, returns immediately without scanning `idx.ops()` or
/// hydrating deferred `GitSyncRecord` entries.
pub(super) fn latest_revisions_for_needed(
    object_store: &dyn ObjectStore,
    idx: &OpIndex,
    mapping: &Mapping,
    needed: &HashSet<ChangeId>,
) -> Result<HashMap<ChangeId, ObjectId>, CliError> {
    if needed.is_empty() {
        return Ok(HashMap::new());
    }
    let mut remaining = needed.clone();
    let mut latest = HashMap::with_capacity(needed.len());
    let mut non_matching_revs: HashSet<ObjectId> = HashSet::new();

    for op in idx.ops().iter().rev() {
        if remaining.is_empty() {
            break;
        }
        let is_git_sync = matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT);
        let created = if is_git_sync {
            idx.created_revisions(op.position)
        } else {
            op.created.as_slice()
        };
        for (i, revision) in created.iter().enumerate().rev() {
            if remaining.is_empty() {
                break;
            }
            if created
                .get(..i)
                .is_some_and(|prefix| prefix.contains(revision))
            {
                continue;
            }
            if non_matching_revs.contains(revision) {
                continue;
            }
            #[cfg(debug_assertions)]
            record_latest_revisions_load();
            let change: Change = load(object_store, revision)?;
            if !remaining.contains(&change.id) {
                non_matching_revs.insert(revision.clone());
                continue;
            }
            // Match `idx.revisions()` ordering: a revision appears only at its
            // first creator's position, so ignore later operations that re-list it.
            let first_creator_matches =
                if is_git_sync || mapping.git_for_revision(revision).is_some() {
                    idx.creator(revision)
                        .is_some_and(|creator| creator.position == op.position)
                } else {
                    idx.first_indexed_creator_position(revision) == Some(op.position)
                };
            if first_creator_matches {
                remaining.remove(&change.id);
                latest.insert(change.id, revision.clone());
            }
        }
    }
    Ok(latest)
}
