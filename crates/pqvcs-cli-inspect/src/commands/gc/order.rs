//! Packfile locality ordering metadata captured during `ord gc` reachability walks.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::sync::Arc;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::object::{InspectedObject, ObjectKind};

const KIND_BLOB: u8 = 0;
const KIND_CHUNK: u8 = 1;
const KIND_FILE_MANIFEST: u8 = 2;
const KIND_TREE: u8 = 3;
const KIND_CHANGE: u8 = 4;
const KIND_VIEW: u8 = 5;
const KIND_CONFLICT: u8 = 6;
const KIND_GIT_COMMIT: u8 = 7;
const KIND_GIT_SYNC: u8 = 8;
const KIND_GIT_LINK: u8 = 9;
const KIND_AGENT_WARRANT: u8 = 10;
const KIND_OPLOG_CHECKPOINT: u8 = 11;
const KIND_UNKNOWN: u8 = u8::MAX;

/// Monotonic revision recency rank `(op_rank, sub_rank)`.
///
/// Higher values represent newer revisions. Direct oplog operations receive
/// `op_rank = op_idx + 1` (working-copy state receives `ops.len() + 1`), while
/// ancestor `Change` hops decrement `sub_rank` within the same `op_rank`.
pub(super) type RecencyRank = (u64, u64);

/// Path and recency context propagated along the reachability graph.
#[derive(Debug, Clone)]
pub(super) struct WalkContext {
    pub(super) path: Option<Arc<[u8]>>,
    pub(super) recency: RecencyRank,
}

impl WalkContext {
    pub(super) fn root(recency: RecencyRank) -> Self {
        Self {
            path: None,
            recency,
        }
    }

    pub(super) fn with_path(path: Arc<[u8]>, recency: RecencyRank) -> Self {
        Self {
            path: Some(path),
            recency,
        }
    }
}

/// Locality metadata used to order packfile entries before streaming.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PackOrderMeta {
    kind_rank: u8,
    path: Option<Arc<[u8]>>,
    recency: RecencyRank,
}

impl PackOrderMeta {
    pub(super) fn from_inspected(obj: Option<&InspectedObject>, ctx: &WalkContext) -> Self {
        Self {
            kind_rank: obj.map_or(KIND_UNKNOWN, |o| kind_rank(o.kind())),
            path: ctx.path.clone(),
            recency: ctx.recency,
        }
    }

    pub(super) fn chunk(path: Option<Arc<[u8]>>, recency: RecencyRank) -> Self {
        Self {
            kind_rank: KIND_CHUNK,
            path,
            recency,
        }
    }
}

fn kind_rank(kind: ObjectKind) -> u8 {
    match kind {
        ObjectKind::Blob => KIND_BLOB,
        ObjectKind::Chunk => KIND_CHUNK,
        ObjectKind::FileManifest => KIND_FILE_MANIFEST,
        ObjectKind::Tree => KIND_TREE,
        ObjectKind::Change => KIND_CHANGE,
        ObjectKind::View => KIND_VIEW,
        ObjectKind::Conflict => KIND_CONFLICT,
        ObjectKind::GitCommit => KIND_GIT_COMMIT,
        ObjectKind::GitSync => KIND_GIT_SYNC,
        ObjectKind::GitLink => KIND_GIT_LINK,
        ObjectKind::AgentChangeWarrant => KIND_AGENT_WARRANT,
        ObjectKind::OpLogCheckpoint => KIND_OPLOG_CHECKPOINT,
    }
}

fn join_path(parent: Option<&[u8]>, name: &[u8]) -> Arc<[u8]> {
    match parent {
        Some(base) if !base.is_empty() => {
            let mut joined =
                Vec::with_capacity(base.len().saturating_add(1).saturating_add(name.len()));
            joined.extend_from_slice(base);
            joined.push(b'/');
            joined.extend_from_slice(name);
            Arc::from(joined)
        }
        _ => Arc::from(name),
    }
}

/// Extracts outgoing object references from an already-decoded [`InspectedObject`],
/// propagating path and recency context without any extra object reads.
///
/// Returns `(non_chunk_children, manifest_chunk_ids)` matching the exact
/// reachability edges of [`InspectedObject::child_refs`].
pub(super) fn extract_children_with_context(
    obj: &InspectedObject,
    ctx: &WalkContext,
) -> (Vec<(ObjectId, WalkContext)>, Vec<ObjectId>) {
    match obj {
        InspectedObject::View(view) => {
            let cap = 1usize
                .saturating_add(view.branches().len())
                .saturating_add(view.tags().len())
                .saturating_add(view.workspaces().len());
            let mut children = Vec::with_capacity(cap);
            let child_ctx = WalkContext::root(ctx.recency);
            children.push((view.working_copy.clone(), child_ctx.clone()));
            for (_, target) in view.branches() {
                children.push((target.clone(), child_ctx.clone()));
            }
            for (_, target) in view.tags() {
                children.push((target.clone(), child_ctx.clone()));
            }
            for (_, target) in view.workspaces() {
                children.push((target.clone(), child_ctx.clone()));
            }
            (children, Vec::new())
        }
        InspectedObject::Change(change) => {
            let cap = change
                .parents
                .len()
                .saturating_add(change.predecessors.len())
                .saturating_add(1);
            let mut children = Vec::with_capacity(cap);
            let ancestor_ctx = WalkContext::root((ctx.recency.0, ctx.recency.1.saturating_sub(1)));
            for parent in &change.parents {
                children.push((parent.clone(), ancestor_ctx.clone()));
            }
            for pred in &change.predecessors {
                children.push((pred.clone(), ancestor_ctx.clone()));
            }
            children.push((
                change.tree.clone(),
                WalkContext::with_path(Arc::from(b"".as_slice()), ctx.recency),
            ));
            (children, Vec::new())
        }
        InspectedObject::Tree(tree) => {
            let parent_path = ctx.path.as_deref();
            let children = tree
                .entries()
                .iter()
                .map(|entry| {
                    let child_path = join_path(parent_path, &entry.name);
                    (
                        entry.target.clone(),
                        WalkContext::with_path(child_path, ctx.recency),
                    )
                })
                .collect();
            (children, Vec::new())
        }
        InspectedObject::Conflict(conflict) => {
            let children = [&conflict.base, &conflict.current, &conflict.other]
                .into_iter()
                .filter_map(|side| side.target.clone())
                .map(|id| (id, ctx.clone()))
                .collect();
            (children, Vec::new())
        }
        InspectedObject::MultiConflict(conflict) => {
            let children = conflict
                .bases
                .iter()
                .chain(conflict.adds.iter())
                .filter_map(|side| side.target.clone())
                .map(|id| (id, ctx.clone()))
                .collect();
            (children, Vec::new())
        }
        InspectedObject::FileManifest(manifest) => {
            let chunks = manifest.chunks.iter().map(|(id, _)| id.clone()).collect();
            (Vec::new(), chunks)
        }
        InspectedObject::GitSync(sync) => {
            let mut children =
                Vec::with_capacity(sync.commits.len().saturating_add(sync.revisions.len()));
            let child_ctx = WalkContext::root(ctx.recency);
            for commit in &sync.commits {
                children.push((commit.clone(), child_ctx.clone()));
            }
            for rev in &sync.revisions {
                children.push((rev.clone(), child_ctx.clone()));
            }
            (children, Vec::new())
        }
        InspectedObject::GitCommit(commit) => (
            vec![(commit.revision.clone(), WalkContext::root(ctx.recency))],
            Vec::new(),
        ),
        InspectedObject::OpLogCheckpoint(cp) => {
            let mut children = Vec::with_capacity(1usize.saturating_add(cp.git_sync_entries.len()));
            let child_ctx = WalkContext::root(ctx.recency);
            children.push((cp.view.clone(), child_ctx.clone()));
            for (_, sync_id) in &cp.git_sync_entries {
                children.push((sync_id.clone(), child_ctx.clone()));
            }
            (children, Vec::new())
        }
        InspectedObject::Blob { .. }
        | InspectedObject::Chunk { .. }
        | InspectedObject::GitLink(_)
        | InspectedObject::AgentChangeWarrant(_) => (Vec::new(), Vec::new()),
    }
}

fn order_key<'a>(
    id: &'a ObjectId,
    meta: &'a HashMap<ObjectId, PackOrderMeta>,
) -> (u8, &'a [u8], Reverse<RecencyRank>, &'a [u8]) {
    match meta.get(id) {
        Some(m) => (
            m.kind_rank,
            m.path.as_deref().unwrap_or(&[]),
            Reverse(m.recency),
            id.digest(),
        ),
        None => (KIND_UNKNOWN, &[], Reverse((0u64, 0u64)), id.digest()),
    }
}

/// Sorts `ids` for locality-aware packfile streaming by:
/// 1. Object kind (`kind_rank` ascending)
/// 2. Path grouping key (`path` ascending)
/// 3. Descending recency rank (newest revision first so older revisions point
///    backward via `rel_offset > 0` and latest-revision reads take 0 delta hops)
/// 4. Cryptographic digest tie-breaker (ascending)
pub(super) fn sort_ids_for_pack(ids: &mut [ObjectId], meta: &HashMap<ObjectId, PackOrderMeta>) {
    ids.sort_by(|a, b| order_key(a, meta).cmp(&order_key(b, meta)));
}
