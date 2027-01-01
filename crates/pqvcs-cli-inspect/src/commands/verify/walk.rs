//! Bounded parallel single-pass reachability walk for `ord verify`.

use std::collections::{BTreeMap, HashMap};

use pqvcs_kernel::git::{GitCommitRecord, GitLink, GitSyncRecord};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::object::{inspect_object, ChildExpect, InspectedObject, ObjectKind};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::{BatchWorkerPool, ObjectStore};
use pqvcs_kernel::tag::Tag;
use pqvcs_kernel::{DecodeError, KernelError};
use pqvcs_kernel_store::FsStore;

use super::{Op, Verify};
use crate::error::CliError;
use crate::repo::Repo;

/// What a reference must point at. Tree entries and Conflict sides may
/// point at any kind, unknown ones included (Requirement 3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Expect {
    View,
    Change,
    Tree,
    Chunk { len: u64 },
    Tag,
    GitSync,
    GitCommit,
    Any,
}

impl Expect {
    fn allows(self, kind: Option<ObjectKind>) -> bool {
        match self {
            Self::View => kind == Some(ObjectKind::View),
            Self::Change => kind == Some(ObjectKind::Change),
            Self::Tree => kind == Some(ObjectKind::Tree),
            Self::Chunk { .. } => kind == Some(ObjectKind::Chunk),
            Self::Tag => kind == Some(ObjectKind::Tag),
            Self::GitSync => kind == Some(ObjectKind::GitSync),
            Self::GitCommit => kind == Some(ObjectKind::GitCommit),
            Self::Any => true,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::View => "a view",
            Self::Change => "a revision",
            Self::Tree => "a tree",
            Self::Chunk { .. } => "a chunk",
            Self::Tag => "a tag",
            Self::GitSync => "a git sync record",
            Self::GitCommit => "a git commit record",
            Self::Any => "an object",
        }
    }

    fn chunk_len(self) -> Option<u64> {
        match self {
            Self::Chunk { len } => Some(len),
            _ => None,
        }
    }
}

impl From<ChildExpect> for Expect {
    fn from(expect: ChildExpect) -> Self {
        match expect {
            ChildExpect::Change => Self::Change,
            ChildExpect::Tree => Self::Tree,
            ChildExpect::Chunk { len } => Self::Chunk { len },
            ChildExpect::Tag => Self::Tag,
            ChildExpect::GitCommit => Self::GitCommit,
            ChildExpect::Any => Self::Any,
        }
    }
}

/// Minimum number of operations before `Walk::new_for_ops` allocates a
/// [`BatchWorkerPool`] instead of running object verification inline.
const PARALLEL_WALK_OP_THRESHOLD: usize = 16;
/// Minimum number of unseen objects in a frontier batch before dispatching
/// to the walk's reusable worker pool.
const PARALLEL_OBJECT_THRESHOLD: usize = 4;
/// Upper bound on concurrent object-verification workers so simultaneous
/// in-flight reads of large chunks (up to 16 MiB) stay within predictable
/// memory limits.
const MAX_OBJECT_VERIFY_WORKERS: usize = 8;
/// Maximum number of distinct unseen objects verified in one frontier batch.
const OBJECT_VERIFY_BATCH_SIZE: usize = 64;

#[derive(Debug, Clone, Copy)]
pub(super) struct SeenObject {
    pub(super) kind: Option<ObjectKind>,
    chunk_len: Option<u64>,
    first_pos: usize,
    has_children: bool,
}

pub(super) type ViewTagCheck = (Vec<u8>, ObjectId, ObjectId);

enum RetainedObject {
    GitSync(GitSyncRecord),
    GitCommit(GitCommitRecord),
    GitLink(GitLink),
    Change(Change),
    Tag(Tag),
    ViewTags(Vec<ViewTagCheck>),
}

struct InspectedEntry {
    kind: Option<ObjectKind>,
    chunk_len: Option<u64>,
    children: Result<Vec<(ObjectId, Expect)>, String>,
    retained: Option<RetainedObject>,
}

type FetchOutcome = Result<Result<InspectedEntry, String>, CliError>;

/// The reachability walk's memory: every object checked, with its kind
/// (`None` for an unknown kind), decoded chunk length, and retained bridge
/// records/changes so `check_bridge` needs no extra disk reads.
pub(super) struct Walk<'a> {
    repo: &'a Repo,
    pool: Option<BatchWorkerPool>,
    pub(super) seen: HashMap<ObjectId, SeenObject>,
    pub(super) not_decoded: u64,
    pub(super) git_commits: Vec<(usize, ObjectId)>,
    pub(super) git_links: Vec<(usize, ObjectId)>,
    pub(super) tags: Vec<(usize, ObjectId)>,
    pub(super) view_tag_checks: Vec<(usize, Vec<ViewTagCheck>)>,
    git_commit_first_pos: HashMap<ObjectId, (usize, usize)>,
    git_link_first_pos: HashMap<ObjectId, (usize, usize)>,
    tag_first_pos: HashMap<ObjectId, (usize, usize)>,
    pub(super) git_syncs: HashMap<ObjectId, GitSyncRecord>,
    pub(super) git_commit_records: HashMap<ObjectId, GitCommitRecord>,
    pub(super) git_link_records: HashMap<ObjectId, GitLink>,
    pub(super) changes: HashMap<ObjectId, Change>,
    pub(super) tag_records: HashMap<ObjectId, Tag>,
    #[cfg(test)]
    pub(super) parallel_batches_dispatched: usize,
    #[cfg(test)]
    pub(super) max_batch_size: usize,
}

impl<'a> Walk<'a> {
    #[cfg(test)]
    pub(super) fn new(repo: &'a Repo) -> Self {
        let workers = pqvcs_kernel::store::worker_budget(MAX_OBJECT_VERIFY_WORKERS);
        let pool = (workers > 1).then(|| BatchWorkerPool::with_exact_workers(workers));
        Self::from_pool(repo, pool)
    }

    pub(super) fn new_for_ops(repo: &'a Repo, op_count: usize) -> Self {
        let pool = if op_count < PARALLEL_WALK_OP_THRESHOLD {
            None
        } else {
            let workers = pqvcs_kernel::store::worker_budget(MAX_OBJECT_VERIFY_WORKERS);
            (workers > 1).then(|| BatchWorkerPool::with_exact_workers(workers))
        };
        Self::from_pool(repo, pool)
    }

    #[cfg(test)]
    pub(super) fn with_workers(repo: &'a Repo, max_workers: usize) -> Self {
        let pool = (max_workers > 1).then(|| BatchWorkerPool::with_exact_workers(max_workers));
        Self::from_pool(repo, pool)
    }

    fn from_pool(repo: &'a Repo, pool: Option<BatchWorkerPool>) -> Self {
        Self {
            repo,
            pool,
            seen: HashMap::new(),
            not_decoded: 0,
            git_commits: Vec::new(),
            git_links: Vec::new(),
            tags: Vec::new(),
            view_tag_checks: Vec::new(),
            git_commit_first_pos: HashMap::new(),
            git_link_first_pos: HashMap::new(),
            tag_first_pos: HashMap::new(),
            git_syncs: HashMap::new(),
            git_commit_records: HashMap::new(),
            git_link_records: HashMap::new(),
            changes: HashMap::new(),
            tag_records: HashMap::new(),
            #[cfg(test)]
            parallel_batches_dispatched: 0,
            #[cfg(test)]
            max_batch_size: 0,
        }
    }

    fn record_git_commit(&mut self, id: &ObjectId, position: usize) {
        if let Some((min_pos, idx)) = self.git_commit_first_pos.get_mut(id) {
            if position < *min_pos {
                *min_pos = position;
                if let Some(entry) = self.git_commits.get_mut(*idx) {
                    entry.0 = position;
                }
            }
        } else {
            let idx = self.git_commits.len();
            self.git_commits.push((position, id.clone()));
            self.git_commit_first_pos
                .insert(id.clone(), (position, idx));
        }
    }

    fn record_git_link(&mut self, id: &ObjectId, position: usize) {
        if let Some((min_pos, idx)) = self.git_link_first_pos.get_mut(id) {
            if position < *min_pos {
                *min_pos = position;
                if let Some(entry) = self.git_links.get_mut(*idx) {
                    entry.0 = position;
                }
            }
        } else {
            let idx = self.git_links.len();
            self.git_links.push((position, id.clone()));
            self.git_link_first_pos.insert(id.clone(), (position, idx));
        }
    }

    fn record_tag(&mut self, id: &ObjectId, position: usize) {
        if let Some((min_pos, idx)) = self.tag_first_pos.get_mut(id) {
            if position < *min_pos {
                *min_pos = position;
                if let Some(entry) = self.tags.get_mut(*idx) {
                    entry.0 = position;
                }
            }
        } else {
            let idx = self.tags.len();
            self.tags.push((position, id.clone()));
            self.tag_first_pos.insert(id.clone(), (position, idx));
        }
    }

    /// Checks `root` and everything it reaches that wasn't checked before.
    /// The inner error is the failure reason; the outer one an I/O failure.
    #[cfg(test)]
    pub(super) fn walk(
        &mut self,
        root: &ObjectId,
        expect: Expect,
        position: usize,
    ) -> Result<Result<(), String>, CliError> {
        match self.walk_roots([(root.clone(), expect, position)])? {
            Ok(()) => Ok(Ok(())),
            Err((_, reason)) => Ok(Err(reason)),
        }
    }

    /// Checks all `roots` and everything they reach across multiple operations
    /// in batched frontiers. Preserves earliest-operation attribution for both
    /// object failures and bridge records (`git_commits` / `git_links`), and
    /// deterministic LIFO frontier ordering within each operation.
    pub(super) fn walk_roots(
        &mut self,
        roots: impl IntoIterator<Item = (ObjectId, Expect, usize)>,
    ) -> Result<Result<(), (usize, String)>, CliError> {
        let alg = self.repo.config().hash;
        let store = self.repo.store();
        // Per-operation explicit LIFO stacks keyed by operation index so we
        // always prioritize lower operation indices while batching across
        // operations up to `OBJECT_VERIFY_BATCH_SIZE`, and never overflow the
        // call stack on deeply nested trees.
        let mut frontier: BTreeMap<usize, Vec<(ObjectId, Expect)>> = BTreeMap::new();
        for (root, expect, pos) in roots {
            frontier.entry(pos).or_default().push((root, expect));
        }
        // Reverse each operation's initial root list so popping LIFO visits
        // roots in their original declaration order (primary view first).
        for stack in frontier.values_mut() {
            stack.reverse();
        }

        let mut first_failure: Option<(usize, String)> = None;
        let mut failed_objects: HashMap<ObjectId, String> = HashMap::new();
        let mut pending: Vec<(ObjectId, Expect, usize)> = Vec::new();
        let mut to_fetch: Vec<ObjectId> = Vec::new();
        let mut fetch_index: HashMap<ObjectId, usize> = HashMap::new();

        loop {
            let limit = first_failure.as_ref().map_or(usize::MAX, |(p, _)| *p);
            // Discard any queued work at or after an already-recorded failure.
            frontier.retain(|&pos, stack| pos < limit && !stack.is_empty());
            if frontier.is_empty() {
                break;
            }

            pending.clear();
            to_fetch.clear();
            fetch_index.clear();

            'fill: while to_fetch.len() < OBJECT_VERIFY_BATCH_SIZE {
                let Some((&pos, stack)) = frontier.iter_mut().next() else {
                    break;
                };
                if pos >= limit {
                    break;
                }
                let Some((id, expect)) = stack.pop() else {
                    frontier.remove(&pos);
                    continue;
                };
                if stack.is_empty() {
                    frontier.remove(&pos);
                }

                if id.alg() != alg || failed_objects.contains_key(&id) {
                    pending.push((id, expect, pos));
                    break 'fill;
                }
                if let Some(seen) = self.seen.get_mut(&id) {
                    let seen_copy = *seen;
                    if check_seen(&id, expect, seen_copy).is_err() {
                        pending.push((id, expect, pos));
                        break 'fill;
                    }
                    if pos < seen_copy.first_pos {
                        if seen_copy.has_children {
                            if !fetch_index.contains_key(&id) {
                                let idx = to_fetch.len();
                                fetch_index.insert(id.clone(), idx);
                                to_fetch.push(id.clone());
                            }
                            pending.push((id, expect, pos));
                        } else {
                            seen.first_pos = pos;
                            if seen_copy.kind == Some(ObjectKind::GitCommit) {
                                self.record_git_commit(&id, pos);
                            } else if seen_copy.kind == Some(ObjectKind::GitLink) {
                                self.record_git_link(&id, pos);
                            }
                        }
                    }
                    continue;
                }
                if !fetch_index.contains_key(&id) {
                    let idx = to_fetch.len();
                    fetch_index.insert(id.clone(), idx);
                    to_fetch.push(id.clone());
                }
                pending.push((id, expect, pos));
            }

            if pending.is_empty() {
                continue;
            }

            let batch_len = to_fetch.len();
            #[cfg(test)]
            {
                self.max_batch_size = self.max_batch_size.max(batch_len);
                if batch_len >= PARALLEL_OBJECT_THRESHOLD
                    && self
                        .pool
                        .as_ref()
                        .is_some_and(|pool| pool.max_workers() > 1)
                {
                    self.parallel_batches_dispatched += 1;
                }
            }
            let _ = batch_len;

            let mut fetched: Vec<Option<FetchOutcome>> =
                fetch_and_inspect_batch(self.pool.as_ref(), store, std::mem::take(&mut to_fetch))?
                    .into_iter()
                    .map(Some)
                    .collect();

            for (id, expect, pos) in pending.drain(..) {
                if first_failure.as_ref().is_some_and(|(p, _)| pos >= *p) {
                    continue;
                }
                if id.alg() != alg {
                    record_failure(
                        &mut first_failure,
                        pos,
                        format!("object {} uses another hash algorithm", id.render()),
                    );
                    continue;
                }
                if let Some(reason) = failed_objects.get(&id) {
                    record_failure(&mut first_failure, pos, reason.clone());
                    continue;
                }
                if let Some(seen) = self.seen.get(&id).copied() {
                    if let Err(reason) = check_seen(&id, expect, seen) {
                        record_failure(&mut first_failure, pos, reason);
                        continue;
                    }
                    if pos >= seen.first_pos {
                        continue;
                    }
                    if !seen.has_children {
                        if let Some(entry) = self.seen.get_mut(&id) {
                            entry.first_pos = pos;
                        }
                        if seen.kind == Some(ObjectKind::GitCommit) {
                            self.record_git_commit(&id, pos);
                        } else if seen.kind == Some(ObjectKind::GitLink) {
                            self.record_git_link(&id, pos);
                        }
                        continue;
                    }
                    // Rare case: a non-leaf object previously seen at a later
                    // operation is now reached at an earlier operation. Re-expand
                    // its children at `pos` so descendants inherit `pos`.
                    let outcome = fetch_index
                        .get(&id)
                        .copied()
                        .and_then(|idx| fetched.get_mut(idx))
                        .and_then(Option::take);
                    let Some(outcome) = outcome else {
                        let reason = format!("missing object {}", id.render());
                        failed_objects.insert(id, reason.clone());
                        record_failure(&mut first_failure, pos, reason);
                        continue;
                    };
                    let entry = match outcome? {
                        Ok(entry) => entry,
                        Err(reason) => {
                            failed_objects.insert(id, reason.clone());
                            record_failure(&mut first_failure, pos, reason);
                            continue;
                        }
                    };
                    let children = match entry.children {
                        Ok(children) => children,
                        Err(reason) => {
                            let full = format!("object {} {reason}", id.render());
                            failed_objects.insert(id, full.clone());
                            record_failure(&mut first_failure, pos, full);
                            continue;
                        }
                    };
                    if let Some(entry_seen) = self.seen.get_mut(&id) {
                        entry_seen.first_pos = pos;
                    }
                    if seen.kind == Some(ObjectKind::GitCommit) {
                        self.record_git_commit(&id, pos);
                    } else if seen.kind == Some(ObjectKind::GitLink) {
                        self.record_git_link(&id, pos);
                    } else if seen.kind == Some(ObjectKind::Tag) {
                        self.record_tag(&id, pos);
                    }
                    frontier.entry(pos).or_default().extend(children);
                    continue;
                }

                let outcome = fetch_index
                    .get(&id)
                    .copied()
                    .and_then(|idx| fetched.get_mut(idx))
                    .and_then(Option::take);
                let Some(outcome) = outcome else {
                    let reason = format!("missing object {}", id.render());
                    failed_objects.insert(id, reason.clone());
                    record_failure(&mut first_failure, pos, reason);
                    continue;
                };
                let entry = match outcome? {
                    Ok(entry) => entry,
                    Err(reason) => {
                        failed_objects.insert(id, reason.clone());
                        record_failure(&mut first_failure, pos, reason);
                        continue;
                    }
                };
                let has_children = entry.children.as_ref().is_ok_and(|c| !c.is_empty());
                let seen = SeenObject {
                    kind: entry.kind,
                    chunk_len: entry.chunk_len,
                    first_pos: pos,
                    has_children,
                };
                if let Err(reason) = check_seen(&id, expect, seen) {
                    record_failure(&mut first_failure, pos, reason);
                    continue;
                }
                let children = match entry.children {
                    Ok(children) => children,
                    Err(reason) => {
                        let full = format!("object {} {reason}", id.render());
                        failed_objects.insert(id, full.clone());
                        record_failure(&mut first_failure, pos, full);
                        continue;
                    }
                };
                if entry.kind.is_none() {
                    self.not_decoded = self.not_decoded.saturating_add(1);
                }
                if entry.kind == Some(ObjectKind::GitCommit) {
                    self.record_git_commit(&id, pos);
                }
                if entry.kind == Some(ObjectKind::GitLink) {
                    self.record_git_link(&id, pos);
                }
                if entry.kind == Some(ObjectKind::Tag) {
                    self.record_tag(&id, pos);
                }
                if let Some(retained) = entry.retained {
                    match retained {
                        RetainedObject::GitSync(sync) => {
                            self.git_syncs.insert(id.clone(), sync);
                        }
                        RetainedObject::GitCommit(commit) => {
                            self.git_commit_records.insert(id.clone(), commit);
                        }
                        RetainedObject::GitLink(link) => {
                            self.git_link_records.insert(id.clone(), link);
                        }
                        RetainedObject::Change(change) => {
                            self.changes.insert(id.clone(), change);
                        }
                        RetainedObject::Tag(tag) => {
                            self.tag_records.insert(id.clone(), tag);
                        }
                        RetainedObject::ViewTags(checks) => {
                            self.view_tag_checks.push((pos, checks));
                        }
                    }
                }
                self.seen.insert(id, seen);
                // Every reference is pushed, so each one's expected kind is
                // compared; an object is read and expanded only once per
                // earliest reaching operation.
                frontier.entry(pos).or_default().extend(children);
            }
        }
        match first_failure {
            Some(failure) => Ok(Err(failure)),
            None => Ok(Ok(())),
        }
    }
}

fn record_failure(first_failure: &mut Option<(usize, String)>, pos: usize, reason: String) {
    if first_failure.as_ref().is_none_or(|(p, _)| pos < *p) {
        *first_failure = Some((pos, reason));
    }
}

impl<'a> Verify<'a> {
    /// Step 6: everything reachable from each Operation's outputs, batched
    /// across operations while preserving earliest-operation attribution so a
    /// bad object fails at the first Operation that reaches it (Req 16.5).
    pub(super) fn check_objects(&mut self, ops: &[Op]) -> Result<Walk<'a>, CliError> {
        self.check_objects_with_walk(ops, Walk::new_for_ops(self.repo, ops.len()))
    }

    /// Test helper that runs [`Self::check_objects`] with an explicit worker
    /// count so parallel-batch tests exercise [`BatchWorkerPool`] even when
    /// `NEXTEST=1` caps `worker_budget` to 1.
    #[cfg(test)]
    pub(super) fn check_objects_with_workers(
        &mut self,
        ops: &[Op],
        max_workers: usize,
    ) -> Result<Walk<'a>, CliError> {
        self.check_objects_with_walk(ops, Walk::with_workers(self.repo, max_workers))
    }

    pub(super) fn check_tags(&mut self, walk: &Walk<'_>, keys: &super::SignerKeys) {
        let limit = self.limit(usize::MAX);
        for &(pos, ref tag_id) in &walk.tags {
            if pos >= limit {
                continue;
            }
            let Some(tag) = walk.tag_records.get(tag_id) else {
                continue;
            };
            let Some(sig) = &tag.signature else {
                continue;
            };
            if let Some(reason) = keys.rejected.get(&sig.signer) {
                self.fail(
                    pos,
                    format!(
                        "tag {} signed by rejected key {}: {reason}",
                        tag_id.render(),
                        hex::encode(sig.signer.as_bytes())
                    ),
                );
                continue;
            }
            let Some(pk) = keys.keys.get(&sig.signer) else {
                self.fail(
                    pos,
                    format!(
                        "tag {} signed by unknown key {}",
                        tag_id.render(),
                        hex::encode(sig.signer.as_bytes())
                    ),
                );
                continue;
            };
            if let Err(err) = tag.verify_signature(pk) {
                self.fail(
                    pos,
                    format!("tag {} has invalid signature: {err}", tag_id.render()),
                );
            }
        }
        for (pos, checks) in &walk.view_tag_checks {
            if *pos >= limit {
                continue;
            }
            for (name, expected_target, tag_id) in checks {
                let Some(tag) = walk.tag_records.get(tag_id) else {
                    continue;
                };
                if tag.target != *expected_target {
                    self.fail(
                        *pos,
                        format!(
                            "tag {} target {} does not match view target {}",
                            crate::display::escape(name),
                            tag.target.render(),
                            expected_target.render()
                        ),
                    );
                }
            }
        }
    }

    fn check_objects_with_walk(
        &mut self,
        ops: &[Op],
        mut walk: Walk<'a>,
    ) -> Result<Walk<'a>, CliError> {
        let limit = self.limit(ops.len());
        let mut roots = Vec::with_capacity(limit.saturating_mul(2));
        for (k, op) in ops.iter().enumerate().take(limit) {
            let secondary = match op.rec.operation_type {
                op_type::GIT_IMPORT | op_type::GIT_EXPORT => Expect::GitSync,
                op_type::CHECKPOINT => Expect::Any,
                _ => Expect::Change,
            };
            let mut outputs = op.rec.outputs.iter();
            if let Some(view) = outputs.next() {
                roots.push((view.clone(), Expect::View, k));
            }
            for id in outputs {
                roots.push((id.clone(), secondary, k));
            }
            if k == 0 && op.rec.operation_type == op_type::CHECKPOINT {
                super::checkpoint::push_checkpoint_walk_roots(self.repo, op, &mut roots)?;
            }
        }
        if let Err((position, reason)) = walk.walk_roots(roots)? {
            self.fail(position, reason);
        }
        Ok(walk)
    }
}

fn check_seen(id: &ObjectId, expect: Expect, seen: SeenObject) -> Result<(), String> {
    if !expect.allows(seen.kind) {
        return Err(format!("object {} is not {}", id.render(), expect.name()));
    }
    if expect
        .chunk_len()
        .is_some_and(|len| seen.chunk_len != Some(len))
    {
        return Err(format!(
            "object {} does not have the chunk length its manifest entry declares",
            id.render()
        ));
    }
    Ok(())
}

fn inspect_stored_object(store: &FsStore, id: &ObjectId) -> FetchOutcome {
    let shown = id.render();
    let bytes = match store.get(id) {
        Ok(bytes) => bytes,
        Err(KernelError::NotFound(_)) => return Ok(Err(format!("missing object {shown}"))),
        Err(KernelError::Integrity(_)) => {
            return Ok(Err(format!("object {shown} doesn't hash to its ID")))
        }
        Err(KernelError::Io(e)) => {
            return Err(CliError::io(store.object_path(id), e));
        }
        Err(e) => return Err(e.into()),
    };
    let entry = match inspect_object(&bytes) {
        Ok(inspected) => extract_inspected(inspected),
        Err(DecodeError::UnknownRecord { .. }) => InspectedEntry {
            kind: None,
            chunk_len: None,
            children: Ok(Vec::new()),
            retained: None,
        },
        Err(e) => return Ok(Err(format!("object {shown} doesn't decode: {e}"))),
    };
    Ok(Ok(entry))
}

fn fetch_and_inspect_batch(
    pool: Option<&BatchWorkerPool>,
    store: &FsStore,
    ids: Vec<ObjectId>,
) -> Result<Vec<FetchOutcome>, CliError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let Some(pool) =
        pool.filter(|pool| ids.len() >= PARALLEL_OBJECT_THRESHOLD && pool.max_workers() > 1)
    else {
        let mut results = Vec::with_capacity(ids.len());
        for id in &ids {
            results.push(inspect_stored_object(store, id));
        }
        return Ok(results);
    };
    let store = store.clone();
    pool.map_owned(ids, move |id| inspect_stored_object(&store, id))
        .map_err(CliError::from)
}

/// Extracts child references, chunk length, and retained bridge metadata from
/// one already-inspected object without re-decoding.
fn extract_inspected(inspected: InspectedObject) -> InspectedEntry {
    let kind = Some(inspected.kind());
    let children = match &inspected {
        InspectedObject::FileManifest(manifest) => {
            let total = manifest
                .chunks
                .iter()
                .try_fold(0u64, |sum, (_, len)| sum.checked_add(*len));
            if total != Some(manifest.total_length) {
                Err("has a manifest whose chunk lengths don't add up to its total length".into())
            } else {
                Ok(inspected
                    .child_refs()
                    .into_iter()
                    .map(|child| (child.id, Expect::from(child.expect)))
                    .collect())
            }
        }
        _ => Ok(inspected
            .child_refs()
            .into_iter()
            .map(|child| (child.id, Expect::from(child.expect)))
            .collect()),
    };
    let (chunk_len, retained) = match inspected {
        InspectedObject::Chunk { len } => (Some(len), None),
        InspectedObject::GitLink(link) => (None, Some(RetainedObject::GitLink(link))),
        InspectedObject::Change(change) => (None, Some(RetainedObject::Change(change))),
        InspectedObject::GitSync(sync) => (None, Some(RetainedObject::GitSync(sync))),
        InspectedObject::GitCommit(commit) => (None, Some(RetainedObject::GitCommit(commit))),
        InspectedObject::Tag(tag) => (None, Some(RetainedObject::Tag(tag))),
        InspectedObject::View(view) => {
            if view.tag_objects().is_empty() {
                (None, None)
            } else {
                let checks = view
                    .tag_objects()
                    .iter()
                    .filter_map(|(name, tag_id)| {
                        view.tag(name)
                            .map(|target| (name.clone(), target.clone(), tag_id.clone()))
                    })
                    .collect();
                (None, Some(RetainedObject::ViewTags(checks)))
            }
        }
        InspectedObject::Blob { .. }
        | InspectedObject::GitPromisorRef(_)
        | InspectedObject::AgentChangeWarrant(_)
        | InspectedObject::Tree(_)
        | InspectedObject::Conflict(_)
        | InspectedObject::MultiConflict(_)
        | InspectedObject::FileManifest(_) => (None, None),
    };
    InspectedEntry {
        kind,
        chunk_len,
        children,
        retained,
    }
}
