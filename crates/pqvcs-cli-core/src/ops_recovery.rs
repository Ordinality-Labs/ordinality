//! Crash-recovery validation for uncheckpointed trailing `SNAPSHOT` operations.
//!
//! When a dirty auto-snapshot publishes loose objects and appends its
//! `op_type::SNAPSHOT` frame behind a single Linux `syncfs(2)` barrier, a power
//! loss before the barrier finishes can leave the `SNAPSHOT` frame in
//! `.ord/oplog` (uncheckpointed in `.ord/opindex.cache`) while one or more of
//! its loose objects (`View`, `Change`/Revision, `Tree`, `Blob`, or
//! `FileManifest`/`Chunk`) are missing or zero-length on disk.
//!
//! [`recover_incomplete_trailing_snapshots`] runs during [`crate::ops::OpIndex::open`]
//! only for trailing `SNAPSHOT` frames absent from `.ord/opindex.cache`, moves
//! any incomplete tail into a durable sidecar file via
//! [`OpLogFile::discard_tail_from`], rebuilds [`IndexData`], and repairs
//! `.ord/wc-rev` so the next command can safely re-snapshot the working copy.

use std::collections::HashSet;

use pqvcs_kernel::encoding::{Canonical, DomainTag};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree, View};
use pqvcs_kernel::log::{OpLogFile, OpenReport};
use pqvcs_kernel::object::{has_tag, FileManifest};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;
use crate::ops::{IndexData, IndexedOp};
use crate::repo::Repo;

/// Verifies object-closure presence and integrity for uncheckpointed trailing
/// `op_type::SNAPSHOT` frames (`checkpointed_op_count..`).
///
/// Returns `Ok(true)` if one or more incomplete trailing `SNAPSHOT` frames were
/// moved to a sidecar file and truncated, or `Ok(false)` if no recovery was
/// needed (including the zero-overhead fast path when all frames were already
/// checkpointed).
pub(crate) fn recover_incomplete_trailing_snapshots(
    repo: &Repo,
    log: &mut OpLogFile,
    index: &mut IndexData,
    report: &mut OpenReport,
    checkpointed_op_count: usize,
) -> Result<bool, CliError> {
    let original_len = index.ops.len();
    if original_len <= checkpointed_op_count {
        return Ok(false);
    }

    let store = repo.store();
    let mut keep_frames = original_len;
    while keep_frames > checkpointed_op_count {
        let Some(op) = index.ops.get(keep_frames.saturating_sub(1)) else {
            break;
        };
        if op.op_type != op_type::SNAPSHOT {
            break;
        }
        if snapshot_closure_complete(store, op) {
            break;
        }
        keep_frames = keep_frames.saturating_sub(1);
    }

    if keep_frames == original_len {
        return Ok(false);
    }

    let discard_report = log.discard_tail_from(keep_frames)?;
    report.discarded_tail_bytes = report
        .discarded_tail_bytes
        .saturating_add(discard_report.discarded_tail_bytes);
    report.discarded_tail_offset = discard_report.discarded_tail_offset;
    if discard_report.sidecar.is_some() {
        report.sidecar = discard_report.sidecar;
    }

    let mut ops = std::mem::take(&mut index.ops);
    ops.truncate(keep_frames);
    let git_sync_entries = std::mem::take(&mut index.git_sync_entries);
    let unhydrated_git_syncs = std::mem::take(&mut index.unhydrated_git_syncs);
    let marks_set_by = std::mem::take(&mut index.marks_set_by);
    *index = IndexData::from_checkpoint(ops, git_sync_entries, unhydrated_git_syncs, marks_set_by);

    crate::ops_rebase::sync_workspace_wc_rev(
        repo,
        store,
        index.ops.last().map(|op| &op.output_view),
    );
    invalidate_wc_state_stat_cache(repo);
    Ok(true)
}

/// Clears `wc-state` stat-cache freshness (`written_ms = 0`, `base_tree = None`)
/// after discarding an incomplete trailing `SNAPSHOT`, preserving any
/// `Unmaterialized`, `Pending`, `SymlinkAsFile`, and `ConflictWritten` records
/// while forcing the next snapshot to re-hash and re-store normal files.
fn invalidate_wc_state_stat_cache(repo: &Repo) {
    if let Ok(mut state) = crate::wc::state::WcState::load(repo) {
        state.written_ms = 0;
        state.base_tree = None;
        state.base_tree_stats = None;
        let _ = state.save(repo);
    }
}

fn snapshot_closure_complete(store: &dyn ObjectStore, op: &IndexedOp) -> bool {
    let Ok(view_bytes) = store.get(&op.output_view) else {
        return false;
    };
    if View::decode(&view_bytes).is_err() {
        return false;
    }

    let mut visited: HashSet<ObjectId> = HashSet::new();
    for rev_id in &op.created {
        let Ok(rev_bytes) = store.get(rev_id) else {
            return false;
        };
        let Ok(change) = Change::decode(&rev_bytes) else {
            return false;
        };
        if !tree_closure_complete(store, &change.tree, &mut visited) {
            return false;
        }
    }
    true
}

fn tree_closure_complete(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
    visited: &mut HashSet<ObjectId>,
) -> bool {
    if !visited.insert(tree_id.clone()) {
        return true;
    }
    let Ok(tree_bytes) = store.get(tree_id) else {
        return false;
    };
    let Ok(tree) = Tree::decode(&tree_bytes) else {
        return false;
    };
    for entry in tree.entries() {
        match entry.kind {
            EntryKind::Directory => {
                if !tree_closure_complete(store, &entry.target, visited) {
                    return false;
                }
            }
            EntryKind::File | EntryKind::Executable => {
                if !visited.insert(entry.target.clone()) {
                    continue;
                }
                let Ok(bytes) = store.get(&entry.target) else {
                    return false;
                };
                if has_tag(&bytes, DomainTag::FILE_MANIFEST) {
                    let Ok(manifest) = FileManifest::decode(&bytes) else {
                        return false;
                    };
                    for (chunk_id, _) in &manifest.chunks {
                        if visited.insert(chunk_id.clone()) && store.get(chunk_id).is_err() {
                            return false;
                        }
                    }
                }
            }
            EntryKind::Symlink | EntryKind::Conflict | EntryKind::Submodule => {
                if visited.insert(entry.target.clone()) && store.get(&entry.target).is_err() {
                    return false;
                }
            }
        }
    }
    true
}
