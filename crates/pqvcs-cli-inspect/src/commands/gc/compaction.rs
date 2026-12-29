//! Geometric packfile compaction planner for `ord gc`.
//!
//! Replaces eager full-repository rewrites with geometric tier compaction:
//! - Routine incremental runs with new loose objects write a small incremental
//!   packfile without touching large base packfiles.
//! - When smaller tiers accumulate and violate the geometric size ratio
//!   (`GEOMETRIC_FACTOR`), only the violating smallest prefix of packs is
//!   merged with new loose objects.
//! - Full consolidation runs when explicitly requested (`--full`), when legacy
//!   pack formats (`format_version < 3`) exist, when unreachable packed objects
//!   exceed [`DEFAULT_PACK_WASTE_THRESHOLD_PERCENT`], or when the geometric
//!   split covers all existing packs.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel_store::{PackFileInfo, PackIndexSnapshot};

use super::order::{sort_ids_for_pack, PackOrderMeta};
use super::to_u64;
use crate::error::CliError;

/// Geometric growth factor between consecutive retained packfile tiers.
///
/// Each retained larger pack must contain at least `GEOMETRIC_FACTOR` times the
/// combined object count of all smaller packs plus newly packed loose objects.
pub const GEOMETRIC_FACTOR: u64 = 2;

/// Minimum percentage of unreachable packed index entries (out of total packed
/// entries for the active algorithm) that triggers automatic full consolidation.
pub const DEFAULT_PACK_WASTE_THRESHOLD_PERCENT: u64 = 20;

/// Packfile compaction strategy selected for a single `ord gc` run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CompactionPlan {
    /// Nothing to pack or consolidate.
    None,
    /// Pack only new loose objects into an incremental packfile, leaving all
    /// existing packfiles untouched.
    Incremental,
    /// Merge a prefix of smaller packfiles together with any new loose objects
    /// into one new packfile, leaving larger retained packfiles untouched.
    Subset {
        superseded_packs: Vec<PackFileInfo>,
        object_ids: Vec<ObjectId>,
    },
    /// Consolidate all reachable objects for the active algorithm into a single
    /// v3 packfile, superseding all existing packfiles.
    Full {
        superseded_packs: Vec<PackFileInfo>,
        object_ids: Vec<ObjectId>,
    },
}

impl CompactionPlan {
    /// Computes planned `(packed_objects, packed_uncompressed_bytes, packs_consolidated, pack_bytes_reclaimed)`
    /// for `ord gc --dry-run`.
    pub(super) fn dry_run_stats(
        &self,
        to_pack: &[ObjectId],
        to_pack_bytes: u64,
        pack_snapshot: &PackIndexSnapshot,
    ) -> Result<(u64, u64, u64, u64), CliError> {
        match self {
            Self::None => Ok((0, 0, 0, 0)),
            Self::Incremental => Ok((to_u64(to_pack.len()), to_pack_bytes, 0, 0)),
            Self::Subset {
                superseded_packs,
                object_ids,
            }
            | Self::Full {
                superseded_packs,
                object_ids,
            } => {
                let mut total_uncompressed = to_pack_bytes;
                let to_pack_set: HashSet<&ObjectId> = to_pack.iter().collect();
                for id in object_ids {
                    if !to_pack_set.contains(id)
                        && let Some(len) = pack_snapshot.lookup_uncompressed_len(id)?
                    {
                        total_uncompressed = total_uncompressed.saturating_add(u64::from(len));
                    }
                }
                let reclaimed_bytes = superseded_packs
                    .iter()
                    .fold(0u64, |acc, info| acc.saturating_add(info.total_bytes()));
                Ok((
                    to_u64(object_ids.len()),
                    total_uncompressed,
                    to_u64(superseded_packs.len()),
                    reclaimed_bytes,
                ))
            }
        }
    }
}

/// Returns `true` when unreachable packed objects reach or exceed
/// [`DEFAULT_PACK_WASTE_THRESHOLD_PERCENT`] of all packed index entries.
pub(super) fn exceeds_waste_threshold(unreachable_packed: u64, total_packed_objects: u64) -> bool {
    unreachable_packed > 0
        && total_packed_objects > 0
        && unreachable_packed.saturating_mul(100)
            >= total_packed_objects.saturating_mul(DEFAULT_PACK_WASTE_THRESHOLD_PERCENT)
}

/// Selects the number of smallest packs (sorted ascending by object count) that
/// must be merged with `new_loose_count` loose objects to restore the geometric
/// invariant with factor [`GEOMETRIC_FACTOR`].
///
/// Returns `0` when no existing packs need merging.
pub(super) fn geometric_split_prefix(sorted_packs: &[PackFileInfo], new_loose_count: u64) -> usize {
    let mut split: usize = 0;
    let mut running = new_loose_count;
    for (idx, pack) in sorted_packs.iter().enumerate() {
        if running > 0 && running.saturating_mul(GEOMETRIC_FACTOR) > pack.object_count {
            split = idx.saturating_add(1);
        }
        running = running.saturating_add(pack.object_count);
    }
    split
}

/// Inputs for [`plan_compaction`].
pub(super) struct CompactionInputs<'a> {
    pub(super) existing_packs: Vec<PackFileInfo>,
    pub(super) to_pack: &'a [ObjectId],
    pub(super) reachable: &'a HashSet<ObjectId>,
    pub(super) reachable_matching: Vec<ObjectId>,
    pub(super) order_meta: &'a HashMap<ObjectId, PackOrderMeta>,
    pub(super) pack_snapshot: &'a PackIndexSnapshot,
    pub(super) unreachable_packed: u64,
    pub(super) full_requested: bool,
}

/// Computes the packfile compaction plan for `ord gc`.
pub(super) fn plan_compaction(inputs: CompactionInputs<'_>) -> Result<CompactionPlan, CliError> {
    let CompactionInputs {
        mut existing_packs,
        to_pack,
        reachable,
        reachable_matching,
        order_meta,
        pack_snapshot,
        unreachable_packed,
        full_requested,
    } = inputs;

    if reachable_matching.is_empty() {
        return Ok(CompactionPlan::None);
    }

    let existing_pack_count = existing_packs.len();
    let has_legacy_pack = existing_packs.iter().any(|info| info.format_version < 3);
    let total_packed_objects = existing_packs
        .iter()
        .fold(0u64, |acc, info| acc.saturating_add(info.object_count));
    let waste_exceeded = exceeds_waste_threshold(unreachable_packed, total_packed_objects);

    let force_full = has_legacy_pack
        || waste_exceeded
        || (full_requested
            && (existing_pack_count > 1
                || unreachable_packed > 0
                || (existing_pack_count == 1 && !to_pack.is_empty())));

    if force_full {
        return Ok(CompactionPlan::Full {
            superseded_packs: existing_packs,
            object_ids: reachable_matching,
        });
    }

    // Order existing packs ascending by object count (breaking ties by total
    // bytes and path for deterministic selection).
    existing_packs.sort_by(|a, b| {
        a.object_count
            .cmp(&b.object_count)
            .then_with(|| a.total_bytes().cmp(&b.total_bytes()))
            .then_with(|| a.pack_path.cmp(&b.pack_path))
    });

    let split = geometric_split_prefix(&existing_packs, to_u64(to_pack.len()));
    if split == 0 {
        if to_pack.is_empty() {
            return Ok(CompactionPlan::None);
        }
        return Ok(CompactionPlan::Incremental);
    }

    if split >= existing_packs.len() {
        return Ok(CompactionPlan::Full {
            superseded_packs: existing_packs,
            object_ids: reachable_matching,
        });
    }

    let retained_packs = existing_packs.split_off(split);
    let superseded_packs = existing_packs;

    let superseded_paths: HashSet<&Path> = superseded_packs
        .iter()
        .map(|info| info.pack_path.as_path())
        .collect();
    let retained_paths: HashSet<&Path> = retained_packs
        .iter()
        .map(|info| info.pack_path.as_path())
        .collect();

    let mut object_ids = pack_snapshot.reachable_objects_exclusive_to_packs(
        &superseded_paths,
        &retained_paths,
        reachable,
    )?;
    object_ids.extend(to_pack.iter().cloned());
    sort_ids_for_pack(&mut object_ids, order_meta);

    Ok(CompactionPlan::Subset {
        superseded_packs,
        object_ids,
    })
}

#[cfg(test)]
mod tests;
