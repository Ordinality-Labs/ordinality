//! View-delta rebasing for concurrent multi-workspace operation log appends.

use std::collections::BTreeMap;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::ops::{OpIndex, PendingOp};
use crate::repo::Repo;

impl OpIndex {
    /// Refreshes this index from `.ord/oplog` if another workspace appended
    /// operations since it was opened. Caller must hold `repo.lock_oplog(LockMode::Write)`.
    pub(crate) fn refresh_under_lock(&mut self, repo: &Repo) -> Result<bool, CliError> {
        let path = repo.dir().join("oplog");
        let current_len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if current_len == self.log_file_len {
            return Ok(false);
        }
        let (log, _report, operations) = OpLogFile::open_with_operations(&path)?;
        let refreshed = Self::replay(repo, log, operations, current_len)?;
        self.log = refreshed.log;
        self.index = refreshed.index;
        self.log_file_len = current_len;
        Ok(true)
    }
}

/// Rebases each pending operation's `View` delta from `stale_base_view_id` onto
/// `latest_view_id` when another workspace appended to the shared oplog while
/// this workspace was scanning.
pub(crate) fn rebase_pending_views<S: ObjectStore + ?Sized>(
    store: &S,
    stale_base_view_id: Option<&ObjectId>,
    latest_view_id: Option<&ObjectId>,
    ops: &[PendingOp<'_>],
    is_same_view: impl Fn(u64) -> Result<bool, CliError>,
) -> Result<Option<Vec<View>>, CliError> {
    let old_base = stale_base_view_id
        .map(|id| View::decode(&store.get(id)?).map_err(KernelError::from))
        .transpose()?;
    let latest_base = latest_view_id
        .map(|id| View::decode(&store.get(id)?).map_err(KernelError::from))
        .transpose()?;
    let (Some(mut prev_old), Some(mut cur_latest)) = (old_base, latest_base) else {
        return Ok(None);
    };
    let mut merged = Vec::with_capacity(ops.len());
    for spec in ops {
        let next_latest = if is_same_view(spec.op_type)? {
            cur_latest.clone()
        } else {
            rebase_view_delta(&prev_old, spec.view, &cur_latest)?
        };
        prev_old = spec.view.clone();
        cur_latest = next_latest.clone();
        merged.push(next_latest);
    }
    Ok(Some(merged))
}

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
