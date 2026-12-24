//! View-delta rebasing for concurrent multi-workspace operation log appends.

use std::collections::BTreeMap;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;

use crate::error::CliError;

/// Applies the delta between `old_base` and `proposed` onto `latest` so
/// concurrent workspace operations compose without losing updates from other
/// workspaces.
pub(crate) fn rebase_view_delta(
    old_base: &View,
    proposed: &View,
    latest: &View,
) -> Result<View, CliError> {
    let working_copy = if proposed.working_copy != old_base.working_copy {
        proposed.working_copy.clone()
    } else {
        latest.working_copy.clone()
    };

    let branches = merge_named_entries(latest.branches(), old_base.branches(), proposed.branches());
    let tags = merge_named_entries(latest.tags(), old_base.tags(), proposed.tags());
    let workspaces = merge_named_entries(
        latest.workspaces(),
        old_base.workspaces(),
        proposed.workspaces(),
    );

    Ok(View::new_with_workspaces(
        working_copy,
        branches,
        tags,
        workspaces,
    )?)
}

fn merge_named_entries(
    latest: &[(Vec<u8>, ObjectId)],
    old_base: &[(Vec<u8>, ObjectId)],
    proposed: &[(Vec<u8>, ObjectId)],
) -> Vec<(Vec<u8>, ObjectId)> {
    let mut merged: BTreeMap<Vec<u8>, ObjectId> = latest.iter().cloned().collect();
    let old_map: BTreeMap<&[u8], &ObjectId> =
        old_base.iter().map(|(k, v)| (k.as_slice(), v)).collect();
    let prop_map: BTreeMap<&[u8], &ObjectId> =
        proposed.iter().map(|(k, v)| (k.as_slice(), v)).collect();
    for (k, v) in &prop_map {
        if old_map.get(k) != Some(v) {
            merged.insert((*k).to_vec(), (*v).clone());
        }
    }
    for k in old_map.keys() {
        if !prop_map.contains_key(k) {
            merged.remove(*k);
        }
    }
    merged.into_iter().collect()
}
