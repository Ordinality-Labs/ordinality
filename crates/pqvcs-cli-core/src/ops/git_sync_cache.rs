//! Selective on-demand `GitSyncRecord` creator lookup and partial cache for
//! [`crate::ops::OpIndex`].

use std::collections::{HashMap, HashSet};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::ops::{IndexData, IndexedOp, OpIndex};

/// Selective on-demand `GIT_IMPORT` creator cache populated by [`OpIndex::creator`].
#[derive(Debug, Default)]
pub(crate) struct PartialGitSyncCache {
    pub(crate) decoded_positions: HashSet<usize>,
    pub(crate) revision_creator: HashMap<ObjectId, usize>,
}

impl PartialGitSyncCache {
    pub(crate) fn clear(&mut self) {
        self.decoded_positions.clear();
        self.revision_creator.clear();
    }
}

impl OpIndex {
    pub(crate) fn selective_git_sync_creator<'a>(
        &'a self,
        index: &'a IndexData,
        revision: &ObjectId,
    ) -> Option<&'a IndexedOp> {
        let has_undone_import = index.unhydrated_git_syncs.iter().any(|(pos, _)| {
            index
                .ops
                .get(*pos)
                .is_some_and(|op| op.op_type == op_type::GIT_IMPORT && op.undone)
        });
        if has_undone_import {
            let hydrated = self.get_or_hydrate();
            return hydrated
                .revision_creator
                .get(revision)
                .and_then(|&p| hydrated.ops.get(p));
        }

        let local_pos = index.revision_creator.get(revision).copied();
        if let Some(p) = local_pos
            && !index.unhydrated_git_syncs.iter().any(|(pos, _)| {
                *pos < p
                    && index
                        .ops
                        .get(*pos)
                        .is_some_and(|op| op.op_type == op_type::GIT_IMPORT)
            })
        {
            return index.ops.get(p);
        }

        let mut cache = self
            .partial_git_syncs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(&cached_pos) = cache.revision_creator.get(revision)
            && local_pos.is_none_or(|p| cached_pos < p)
        {
            return index.ops.get(cached_pos);
        }

        for (pos, sync_id) in index.unhydrated_git_syncs.iter().rev() {
            if local_pos.is_some_and(|p| *pos >= p) {
                continue;
            }
            if !index
                .ops
                .get(*pos)
                .is_some_and(|op| op.op_type == op_type::GIT_IMPORT)
            {
                continue;
            }
            if !cache.decoded_positions.insert(*pos) {
                continue;
            }
            let Ok(bytes) = self.store.get(sync_id) else {
                continue;
            };
            let Ok(sync) = GitSyncRecord::decode(&bytes) else {
                continue;
            };
            for rev in sync.revisions {
                cache
                    .revision_creator
                    .entry(rev)
                    .and_modify(|cur| *cur = (*cur).min(*pos))
                    .or_insert(*pos);
            }
            if let Some(&found_pos) = cache.revision_creator.get(revision)
                && local_pos.is_none_or(|p| found_pos < p)
            {
                return index.ops.get(found_pos);
            }
        }

        local_pos.and_then(|p| index.ops.get(p))
    }
}
