//! Packfile locality ordering metadata captured during `ord gc` reachability walks.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::sync::Arc;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::object::{InspectedObject, ObjectKind, CHUNK_HEADER_LEN};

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
const KIND_GIT_PROMISOR: u8 = 10;
const KIND_AGENT_WARRANT: u8 = 11;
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
    size_bucket: u8,
    path: Option<Arc<[u8]>>,
    recency: RecencyRank,
}

impl PackOrderMeta {
    pub(super) fn from_inspected(
        obj: Option<&InspectedObject>,
        encoded_len: u64,
        ctx: &WalkContext,
    ) -> Self {
        Self {
            kind_rank: obj.map_or(KIND_UNKNOWN, |o| kind_rank(o.kind())),
            size_bucket: size_bucket(encoded_len),
            path: ctx.path.clone(),
            recency: ctx.recency,
        }
    }

    pub(super) fn chunk(path: Option<Arc<[u8]>>, chunk_len: u64, recency: RecencyRank) -> Self {
        let encoded_len = chunk_len.saturating_add(u64::try_from(CHUNK_HEADER_LEN).unwrap_or(19));
        Self {
            kind_rank: KIND_CHUNK,
            size_bucket: size_bucket(encoded_len),
            path,
            recency,
        }
    }
}

fn size_bucket(len: u64) -> u8 {
    let bits = u64::BITS.saturating_sub(len.leading_zeros());
    u8::try_from(bits).unwrap_or(u8::MAX)
}

fn split_basename_and_parent(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(pos) => (
            path.get(pos.saturating_add(1)..).unwrap_or(&[]),
            path.get(..pos).unwrap_or(&[]),
        ),
        None => (path, &[]),
    }
}

fn kind_rank(kind: ObjectKind) -> u8 {
    match kind {
        ObjectKind::Blob => KIND_BLOB,
        ObjectKind::Chunk => KIND_CHUNK,
        ObjectKind::FileManifest => KIND_FILE_MANIFEST,
        ObjectKind::Tree => KIND_TREE,
        ObjectKind::Change => KIND_CHANGE,
        ObjectKind::View | ObjectKind::Tag => KIND_VIEW,
        ObjectKind::Conflict => KIND_CONFLICT,
        ObjectKind::GitCommit => KIND_GIT_COMMIT,
        ObjectKind::GitSync => KIND_GIT_SYNC,
        ObjectKind::GitLink => KIND_GIT_LINK,
        ObjectKind::GitPromisorRef => KIND_GIT_PROMISOR,
        ObjectKind::AgentChangeWarrant => KIND_AGENT_WARRANT,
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

/// Non-chunk child edges paired with manifest `(chunk_id, chunk_len)` entries.
pub(super) type WalkChildren = (Vec<(ObjectId, WalkContext)>, Vec<(ObjectId, u64)>);

/// Tuple sort key for locality-aware packfile streaming.
type OrderKey<'a> = (u8, &'a [u8], u8, &'a [u8], Reverse<RecencyRank>, &'a [u8]);

/// Extracts outgoing object references from an already-decoded [`InspectedObject`],
/// propagating path and recency context without any extra object reads.
///
/// Returns `(non_chunk_children, manifest_chunk_ids_with_len)` matching the exact
/// reachability edges of [`InspectedObject::child_refs`].
pub(super) fn extract_children_with_context(
    obj: &InspectedObject,
    ctx: &WalkContext,
) -> WalkChildren {
    match obj {
        InspectedObject::View(view) => {
            let cap = 1usize
                .saturating_add(view.branches().len())
                .saturating_add(view.tags().len())
                .saturating_add(view.tag_objects().len())
                .saturating_add(view.workspaces().len());
            let mut children = Vec::with_capacity(cap);
            let child_ctx = WalkContext::root(ctx.recency);
            children.push((view.default_working_copy().clone(), child_ctx.clone()));
            for (_, target) in view.branches() {
                children.push((target.clone(), child_ctx.clone()));
            }
            for (_, target) in view.tags() {
                children.push((target.clone(), child_ctx.clone()));
            }
            for (_, tag_obj) in view.tag_objects() {
                children.push((tag_obj.clone(), child_ctx.clone()));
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
            let chunks = manifest
                .chunks
                .iter()
                .map(|(id, len)| (id.clone(), *len))
                .collect();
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
        InspectedObject::Tag(tag) => (
            vec![(tag.target.clone(), WalkContext::root(ctx.recency))],
            Vec::new(),
        ),
        InspectedObject::GitCommit(commit) => (
            vec![(commit.revision.clone(), WalkContext::root(ctx.recency))],
            Vec::new(),
        ),
        InspectedObject::Blob { .. }
        | InspectedObject::Chunk { .. }
        | InspectedObject::GitLink(_)
        | InspectedObject::GitPromisorRef(_)
        | InspectedObject::AgentChangeWarrant(_) => (Vec::new(), Vec::new()),
    }
}

fn order_key<'a>(id: &'a ObjectId, meta: &'a HashMap<ObjectId, PackOrderMeta>) -> OrderKey<'a> {
    match meta.get(id) {
        Some(m) => {
            let full_path = m.path.as_deref().unwrap_or(&[]);
            let (basename, parent_path) = split_basename_and_parent(full_path);
            (
                m.kind_rank,
                basename,
                m.size_bucket,
                parent_path,
                Reverse(m.recency),
                id.digest(),
            )
        }
        None => (
            KIND_UNKNOWN,
            &[],
            u8::MAX,
            &[],
            Reverse((0u64, 0u64)),
            id.digest(),
        ),
    }
}

/// Sorts `ids` for locality-aware packfile streaming by:
/// 1. Object kind (`kind_rank` ascending)
/// 2. File basename (`basename` ascending) so cross-directory copies and moves
///    land inside the same `DeltaWindow`
/// 3. Log2 size bucket (`size_bucket` ascending) matching `DeltaWindow` bucketing
/// 4. Parent directory path (`parent_path` ascending)
/// 5. Descending recency rank (newest revision first so older revisions point
///    backward via `rel_offset > 0` and latest-revision reads take 0 delta hops)
/// 6. Cryptographic digest tie-breaker (ascending)
pub(super) fn sort_ids_for_pack(ids: &mut [ObjectId], meta: &HashMap<ObjectId, PackOrderMeta>) {
    ids.sort_by(|a, b| order_key(a, meta).cmp(&order_key(b, meta)));
}

#[cfg(test)]
mod tests;
