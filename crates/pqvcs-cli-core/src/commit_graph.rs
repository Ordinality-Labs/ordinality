//! Derived commit-graph cache with topological generation numbers at
//! `.ord/commit-graph.cache`.
//!
//! This file is strictly a non-authoritative derived cache: it may be deleted
//! or corrupted at any time without data loss, and any version, repository,
//! hash-algorithm, structural, or checksum mismatch degrades cleanly to an
//! empty in-memory graph backed by `ObjectStore` reads.
//!
//! Read-only commands, dry-run invocations, and ephemeral overlay stores
//! (`ScanOverlayStore`) layer unindexed revisions in memory without ever
//! writing `.ord/commit-graph.cache` on disk. Persistence happens exclusively
//! during committed mutating operations via atomic temporary-file replacement.
//!
//! Binary layout (all multi-byte integers little-endian):
//! - Header (33 bytes):
//!   - `magic`: `ORDCGR\x00\x01` (8 bytes)
//!   - `repository`: 16-byte repository UUID
//!   - `alg`: 1-byte hash algorithm tag (`0 = Sha384`, `1 = Sha512`)
//!   - `node_count`: `u32`
//!   - `edge_count`: `u32`
//! - Body: `node_count` nodes in topological index order (every parent index
//!   is strictly less than its child index):
//!   - `digest`: `alg.len()` bytes
//!   - `generation`: `u64` (`1` for root commits, `1 + max(parent.generation)` otherwise)
//!   - `parent_count`: `u32`
//!   - `parent_indices`: `parent_count` × `u32`
//! - Trailer (4 bytes): `CRC32C` (`u32 LE`) over all preceding bytes.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::{DecodeError, KernelError};

use crate::error::CliError;
use crate::repo::Repo;
use crate::temp_name::{create_prefixed_temp_file, COMMIT_GRAPH_CACHE_TEMP_PREFIX};

/// File name of the derived commit-graph cache inside `.ord/`.
pub const COMMIT_GRAPH_FILE: &str = "commit-graph.cache";

/// Magic header and schema version for `.ord/commit-graph.cache`.
const COMMIT_GRAPH_MAGIC: &[u8; 8] = b"ORDCGR\x00\x01";

/// Fixed header length in bytes: 8 (magic) + 16 (repo UUID) + 1 (alg) + 4 (nodes) + 4 (edges).
const HEADER_LEN: usize = 33;

/// Byte length of the trailing CRC32C checksum.
const CRC_TRAILER_LEN: usize = 4;

/// Upper bound on `.ord/commit-graph.cache` size read or written (64 MiB).
const MAX_COMMIT_GRAPH_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
struct GraphNode {
    id: ObjectId,
    generation: u64,
    parent_start: u32,
    parent_len: u32,
}

/// In-memory representation of `.ord/commit-graph.cache`.
///
/// Maps each indexed revision [`ObjectId`] to compact `u32` parent node indices
/// and its topological generation number (`1` for root commits, and
/// `1 + max(parent.generation)` otherwise). Unindexed or ephemeral overlay
/// revisions can be layered into memory without mutating disk state.
#[derive(Debug, Clone)]
pub struct CommitGraphCache {
    repository: [u8; 16],
    alg: HashAlgorithm,
    nodes: Vec<GraphNode>,
    parent_edges: Vec<u32>,
    index_by_id: HashMap<ObjectId, u32>,
    loaded_from_disk: bool,
    persisted_len: usize,
}

impl CommitGraphCache {
    /// Creates an empty in-memory commit-graph cache for the given repository
    /// identity and hash algorithm.
    pub fn empty(repository: [u8; 16], alg: HashAlgorithm) -> Self {
        Self {
            repository,
            alg,
            nodes: Vec::new(),
            parent_edges: Vec::new(),
            index_by_id: HashMap::new(),
            loaded_from_disk: false,
            persisted_len: 0,
        }
    }

    /// Path to `.ord/commit-graph.cache` for `repo`.
    pub fn path(repo: &Repo) -> PathBuf {
        repo.dir().join(COMMIT_GRAPH_FILE)
    }

    /// Number of revisions currently indexed in this cache (persisted + overlay).
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` when no revisions are indexed.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Returns the cached topological generation number for `id`, if indexed.
    pub fn generation_of(&self, id: &ObjectId) -> Option<u64> {
        let &idx = self.index_by_id.get(id)?;
        self.nodes.get(idx as usize).map(|n| n.generation)
    }

    /// Loads `.ord/commit-graph.cache` for `repo`, degrading cleanly to an
    /// empty cache on missing file, I/O error, version/repo/algorithm mismatch,
    /// truncation, structural corruption, or checksum failure.
    pub fn load(repo: &Repo) -> Self {
        let repository = repo.config().repository;
        let alg = repo.config().hash;
        Self::load_from(&Self::path(repo), repository, alg)
    }

    /// Loads a commit-graph cache from an explicit `path`, validating
    /// `repository` and `alg`. Any error returns an empty cache.
    pub fn load_from(path: &Path, repository: [u8; 16], alg: HashAlgorithm) -> Self {
        let Ok(BoundedFile::Bytes(bytes)) = read_bounded(path, MAX_COMMIT_GRAPH_BYTES) else {
            return Self::empty(repository, alg);
        };
        Self::decode(&bytes, repository, alg).unwrap_or_else(|| Self::empty(repository, alg))
    }

    /// Best-effort atomic write of `.ord/commit-graph.cache` for `repo`.
    /// Never returns an error because the file is strictly a derived cache.
    pub fn save(&self, repo: &Repo) {
        self.save_to(repo.dir());
    }

    /// Best-effort atomic write of `commit-graph.cache` into `dir`.
    pub(crate) fn save_to(&self, dir: &Path) {
        let Some(encoded) = self.encode() else {
            return;
        };
        if u64::try_from(encoded.len()).is_ok_and(|len| len > MAX_COMMIT_GRAPH_BYTES) {
            return;
        }
        let Ok((temp_path, mut file)) =
            create_prefixed_temp_file(dir, COMMIT_GRAPH_CACHE_TEMP_PREFIX)
        else {
            return;
        };
        let written = file.write_all(&encoded);
        drop(file);
        let target = dir.join(COMMIT_GRAPH_FILE);
        if written.is_err() || rename_with_retry(&temp_path, &target).is_err() {
            let _ = fs::remove_file(&temp_path);
        }
    }

    /// Ensures `root` and all of its unindexed ancestors are present in `self`,
    /// reading missing [`Change`] objects from `store` (or from `changes` if
    /// already decoded by the caller) in an iterative post-order traversal.
    ///
    /// Newly decoded [`Change`] objects are inserted into `changes` when
    /// provided so callers can reuse them without re-reading `store`.
    pub fn ensure_indexed(
        &mut self,
        store: &dyn ObjectStore,
        root: &ObjectId,
        mut changes: Option<&mut HashMap<ObjectId, Change>>,
    ) -> Result<u32, CliError> {
        if let Some(&idx) = self.index_by_id.get(root) {
            return Ok(idx);
        }

        enum Frame {
            Enter(ObjectId),
            Exit {
                id: ObjectId,
                parents: Vec<ObjectId>,
            },
        }

        let mut stack: Vec<Frame> = vec![Frame::Enter(root.clone())];
        let mut active: HashSet<ObjectId> = HashSet::new();

        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Enter(id) => {
                    if self.index_by_id.contains_key(&id) {
                        continue;
                    }
                    if !active.insert(id.clone()) {
                        return Err(KernelError::from(DecodeError::InvalidValue {
                            field: "cyclic change parent graph",
                        })
                        .into());
                    }
                    let parents = load_parents(store, &id, changes.as_deref_mut())?;
                    stack.push(Frame::Exit {
                        id,
                        parents: parents.clone(),
                    });
                    for parent in parents.into_iter().rev() {
                        if !self.index_by_id.contains_key(&parent) {
                            stack.push(Frame::Enter(parent));
                        }
                    }
                }
                Frame::Exit { id, parents } => {
                    active.remove(&id);
                    if self.index_by_id.contains_key(&id) {
                        continue;
                    }
                    let mut parent_indices: Vec<u32> = Vec::with_capacity(parents.len());
                    let mut max_parent_gen = 0u64;
                    for parent in &parents {
                        let &p_idx = self
                            .index_by_id
                            .get(parent)
                            .ok_or_else(|| KernelError::NotFound(parent.clone()))?;
                        let p_gen = self
                            .nodes
                            .get(p_idx as usize)
                            .map(|n| n.generation)
                            .ok_or_else(|| KernelError::NotFound(parent.clone()))?;
                        if !parent_indices.contains(&p_idx) {
                            parent_indices.push(p_idx);
                        }
                        if p_gen > max_parent_gen {
                            max_parent_gen = p_gen;
                        }
                    }
                    let generation = if parent_indices.is_empty() {
                        1
                    } else {
                        max_parent_gen.saturating_add(1)
                    };
                    let node_idx = u32::try_from(self.nodes.len()).map_err(|_| {
                        KernelError::from(DecodeError::InvalidValue {
                            field: "commit-graph node count overflow",
                        })
                    })?;
                    let parent_start = u32::try_from(self.parent_edges.len()).map_err(|_| {
                        KernelError::from(DecodeError::InvalidValue {
                            field: "commit-graph edge count overflow",
                        })
                    })?;
                    let parent_len = u32::try_from(parent_indices.len()).map_err(|_| {
                        KernelError::from(DecodeError::InvalidValue {
                            field: "commit-graph parent count overflow",
                        })
                    })?;
                    self.parent_edges.extend_from_slice(&parent_indices);
                    self.nodes.push(GraphNode {
                        id: id.clone(),
                        generation,
                        parent_start,
                        parent_len,
                    });
                    self.index_by_id.insert(id, node_idx);
                }
            }
        }

        self.index_by_id
            .get(root)
            .copied()
            .ok_or_else(|| KernelError::NotFound(root.clone()).into())
    }

    /// Returns all strict descendants of `target` reachable from `view`.
    ///
    /// Incrementally ingests any unindexed view roots (and `target`) into
    /// memory, discards view roots with `generation <= target.generation`, and
    /// walks remaining higher-generation roots in memory while pruning any node
    /// with `generation <= target.generation`.
    pub fn strict_descendants(
        &mut self,
        store: &dyn ObjectStore,
        view: &View,
        target: &ObjectId,
        mut changes: Option<&mut HashMap<ObjectId, Change>>,
    ) -> Result<HashSet<ObjectId>, CliError> {
        if all_view_roots_equal(view, target) {
            return Ok(HashSet::new());
        }

        let target_idx = self.ensure_indexed(store, target, changes.as_deref_mut())?;
        let target_gen = self.node_generation(target_idx);

        let mut queue: VecDeque<u32> = VecDeque::new();
        let mut visited: HashSet<u32> = HashSet::new();

        for root in view_roots(view) {
            if root == target {
                continue;
            }
            let root_idx = self.ensure_indexed(store, root, changes.as_deref_mut())?;
            if self.node_generation(root_idx) > target_gen && visited.insert(root_idx) {
                queue.push_back(root_idx);
            }
        }

        if queue.is_empty() {
            return Ok(HashSet::new());
        }

        let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut reached_target = false;

        while let Some(cur_idx) = queue.pop_front() {
            for &parent_idx in self.node_parents(cur_idx) {
                if parent_idx == target_idx {
                    reached_target = true;
                    children.entry(parent_idx).or_default().push(cur_idx);
                    continue;
                }
                if self.node_generation(parent_idx) > target_gen {
                    children.entry(parent_idx).or_default().push(cur_idx);
                    if visited.insert(parent_idx) {
                        queue.push_back(parent_idx);
                    }
                }
            }
        }

        if !reached_target {
            return Ok(HashSet::new());
        }

        let mut out_indices: HashSet<u32> = HashSet::new();
        let mut desc_queue: VecDeque<u32> = VecDeque::from([target_idx]);
        while let Some(cur_idx) = desc_queue.pop_front() {
            if let Some(kids) = children.get(&cur_idx) {
                for &kid_idx in kids {
                    if out_indices.insert(kid_idx) {
                        desc_queue.push_back(kid_idx);
                    }
                }
            }
        }

        let mut out = HashSet::with_capacity(out_indices.len());
        for idx in out_indices {
            if let Some(node) = self.nodes.get(idx as usize) {
                out.insert(node.id.clone());
            }
        }
        Ok(out)
    }

    /// Returns `true` if `target` has at least one strict descendant reachable
    /// from `view`, exiting early as soon as any generation-pruned parent walk
    /// reaches `target`.
    pub fn has_strict_descendants(
        &mut self,
        store: &dyn ObjectStore,
        view: &View,
        target: &ObjectId,
        mut changes: Option<&mut HashMap<ObjectId, Change>>,
    ) -> Result<bool, CliError> {
        if all_view_roots_equal(view, target) {
            return Ok(false);
        }

        let target_idx = self.ensure_indexed(store, target, changes.as_deref_mut())?;
        let target_gen = self.node_generation(target_idx);

        let mut queue: VecDeque<u32> = VecDeque::new();
        let mut visited: HashSet<u32> = HashSet::new();

        for root in view_roots(view) {
            if root == target {
                continue;
            }
            let root_idx = self.ensure_indexed(store, root, changes.as_deref_mut())?;
            if self.node_generation(root_idx) > target_gen && visited.insert(root_idx) {
                queue.push_back(root_idx);
            }
        }

        while let Some(cur_idx) = queue.pop_front() {
            for &parent_idx in self.node_parents(cur_idx) {
                if parent_idx == target_idx {
                    return Ok(true);
                }
                if self.node_generation(parent_idx) > target_gen && visited.insert(parent_idx) {
                    queue.push_back(parent_idx);
                }
            }
        }

        Ok(false)
    }

    /// Loads `.ord/commit-graph.cache`, incrementally ingests all roots of
    /// `view` and any `extra_revisions` from `repo.store()`, and atomically
    /// persists `.ord/commit-graph.cache` when new revisions were added or the
    /// file does not yet exist on disk.
    pub fn persist_for_view(repo: &Repo, view: &View, extra_revisions: &[ObjectId]) {
        let mut graph = Self::load(repo);
        let store = repo.store();
        for root in view_roots(view) {
            if graph.ensure_indexed(store, root, None).is_err() {
                return;
            }
        }
        for rev in extra_revisions {
            if graph.ensure_indexed(store, rev, None).is_err() {
                return;
            }
        }
        if !graph.loaded_from_disk || graph.nodes.len() > graph.persisted_len {
            graph.save(repo);
        }
    }

    fn node_generation(&self, idx: u32) -> u64 {
        self.nodes.get(idx as usize).map_or(0, |n| n.generation)
    }

    fn node_parents(&self, idx: u32) -> &[u32] {
        let Some(node) = self.nodes.get(idx as usize) else {
            return &[];
        };
        let start = node.parent_start as usize;
        let end = start.saturating_add(node.parent_len as usize);
        self.parent_edges.get(start..end).unwrap_or(&[])
    }

    fn encode(&self) -> Option<Vec<u8>> {
        let node_count = u32::try_from(self.nodes.len()).ok()?;
        let edge_count = u32::try_from(self.parent_edges.len()).ok()?;
        let digest_len = self.alg.len();
        let per_node_fixed = digest_len.checked_add(12)?; // digest + u64 gen + u32 parent_count
        let nodes_bytes = self.nodes.len().checked_mul(per_node_fixed)?;
        let edges_bytes = self.parent_edges.len().checked_mul(4)?;
        let total_len = HEADER_LEN
            .checked_add(nodes_bytes)?
            .checked_add(edges_bytes)?
            .checked_add(CRC_TRAILER_LEN)?;

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(COMMIT_GRAPH_MAGIC);
        out.extend_from_slice(&self.repository);
        out.push(alg_to_tag(self.alg));
        out.extend_from_slice(&node_count.to_le_bytes());
        out.extend_from_slice(&edge_count.to_le_bytes());

        for node in &self.nodes {
            if node.id.alg() != self.alg || node.id.digest().len() != digest_len {
                return None;
            }
            out.extend_from_slice(node.id.digest());
            out.extend_from_slice(&node.generation.to_le_bytes());
            out.extend_from_slice(&node.parent_len.to_le_bytes());
            let start = node.parent_start as usize;
            let end = start.checked_add(node.parent_len as usize)?;
            let parents = self.parent_edges.get(start..end)?;
            for &p_idx in parents {
                out.extend_from_slice(&p_idx.to_le_bytes());
            }
        }

        let crc = pqvcs_kernel::crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        Some(out)
    }

    fn decode(bytes: &[u8], expected_repo: [u8; 16], expected_alg: HashAlgorithm) -> Option<Self> {
        let min_len = HEADER_LEN.checked_add(CRC_TRAILER_LEN)?;
        if bytes.len() < min_len {
            return None;
        }
        let body_end = bytes.len().checked_sub(CRC_TRAILER_LEN)?;
        let (payload, crc_bytes) = bytes.split_at(body_end);
        let expected_crc = u32::from_le_bytes(crc_bytes.try_into().ok()?);
        if pqvcs_kernel::crc32c(payload) != expected_crc {
            return None;
        }

        let mut cur = payload;
        let magic = take_bytes(&mut cur, 8)?;
        if magic != COMMIT_GRAPH_MAGIC {
            return None;
        }
        let repo_bytes = take_bytes(&mut cur, 16)?;
        if repo_bytes != expected_repo {
            return None;
        }
        let alg = tag_to_alg(take_u8(&mut cur)?)?;
        if alg != expected_alg {
            return None;
        }
        let node_count = take_u32(&mut cur)? as usize;
        let edge_count = take_u32(&mut cur)? as usize;

        let digest_len = alg.len();
        let per_node_fixed = digest_len.checked_add(12)?;
        let expected_body = node_count
            .checked_mul(per_node_fixed)?
            .checked_add(edge_count.checked_mul(4)?)?;
        if cur.len() != expected_body {
            return None;
        }

        let mut nodes: Vec<GraphNode> = Vec::with_capacity(node_count);
        let mut parent_edges = Vec::with_capacity(edge_count);
        let mut index_by_id = HashMap::with_capacity(node_count);

        for node_idx in 0..node_count {
            let digest = take_bytes(&mut cur, digest_len)?;
            let id = ObjectId::from_digest(alg, digest).ok()?;
            let generation = take_u64(&mut cur)?;
            let parent_len = take_u32(&mut cur)?;
            let parent_start = u32::try_from(parent_edges.len()).ok()?;

            let mut max_parent_gen = 0u64;
            for _ in 0..parent_len {
                let p_idx = take_u32(&mut cur)?;
                // Enforce topological index order (acyclic DAG) in O(1).
                if (p_idx as usize) >= node_idx {
                    return None;
                }
                let p_gen = nodes.get(p_idx as usize)?.generation;
                if p_gen > max_parent_gen {
                    max_parent_gen = p_gen;
                }
                parent_edges.push(p_idx);
            }

            let expected_gen = if parent_len == 0 {
                1
            } else {
                max_parent_gen.checked_add(1)?
            };
            if generation != expected_gen {
                return None;
            }

            let idx_u32 = u32::try_from(node_idx).ok()?;
            if index_by_id.insert(id.clone(), idx_u32).is_some() {
                return None;
            }
            nodes.push(GraphNode {
                id,
                generation,
                parent_start,
                parent_len,
            });
        }

        if !cur.is_empty() || parent_edges.len() != edge_count {
            return None;
        }

        Some(Self {
            repository: expected_repo,
            alg,
            persisted_len: nodes.len(),
            nodes,
            parent_edges,
            index_by_id,
            loaded_from_disk: true,
        })
    }
}

/// Returns `true` when every reachability root in `view` (`working_copy`,
/// `workspaces`, `branches`, and `tags`) equals `target`.
pub(crate) fn all_view_roots_equal(view: &View, target: &ObjectId) -> bool {
    view_roots(view).all(|rev| rev == target)
}

/// Iterates over every reachability root in `view`: all workspace working
/// copies, all branch tips, and all tag tips.
fn view_roots(view: &View) -> impl Iterator<Item = &ObjectId> {
    view.all_working_copies()
        .map(|(_, id)| id)
        .chain(view.branches().iter().map(|(_, id)| id))
        .chain(view.tags().iter().map(|(_, id)| id))
}

/// Computes all strict descendants of `target` reachable from `view` using
/// `.ord/commit-graph.cache` for `repo`, layering any unindexed or overlay
/// revisions from `store` in memory without writing `.ord/commit-graph.cache`.
pub fn strict_descendants_for_repo(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    target: &ObjectId,
    changes: Option<&mut HashMap<ObjectId, Change>>,
) -> Result<HashSet<ObjectId>, CliError> {
    if all_view_roots_equal(view, target) {
        return Ok(HashSet::new());
    }
    let mut graph = CommitGraphCache::load(repo);
    graph.strict_descendants(store, view, target, changes)
}

/// Returns `true` if `target` has any strict descendant reachable from `view`
/// using `.ord/commit-graph.cache` for `repo`, exiting early on the first
/// matching edge and never writing `.ord/commit-graph.cache`.
pub fn has_strict_descendants_for_repo(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    target: &ObjectId,
    changes: Option<&mut HashMap<ObjectId, Change>>,
) -> Result<bool, CliError> {
    if all_view_roots_equal(view, target) {
        return Ok(false);
    }
    let mut graph = CommitGraphCache::load(repo);
    graph.has_strict_descendants(store, view, target, changes)
}

/// Computes all strict descendants of `target` reachable from `view` using a
/// fresh in-memory [`CommitGraphCache`] without touching disk.
pub fn strict_descendants_uncached(
    store: &dyn ObjectStore,
    view: &View,
    target: &ObjectId,
    changes: Option<&mut HashMap<ObjectId, Change>>,
) -> Result<HashSet<ObjectId>, CliError> {
    if all_view_roots_equal(view, target) {
        return Ok(HashSet::new());
    }
    let mut graph = CommitGraphCache::empty([0u8; 16], target.alg());
    graph.strict_descendants(store, view, target, changes)
}

/// Best-effort persistence hook called after mutating operations commit a new
/// `output_view` to `.ord/oplog`.
pub(crate) fn persist_for_view_id(repo: &Repo, view_id: &ObjectId, extra_revisions: &[ObjectId]) {
    let Ok(raw) = repo.store().get(view_id) else {
        return;
    };
    let Ok(view) = View::decode(&raw) else {
        return;
    };
    CommitGraphCache::persist_for_view(repo, &view, extra_revisions);
}

fn load_parents(
    store: &dyn ObjectStore,
    id: &ObjectId,
    changes: Option<&mut HashMap<ObjectId, Change>>,
) -> Result<Vec<ObjectId>, CliError> {
    if let Some(cache) = changes {
        if let Some(existing) = cache.get(id) {
            return Ok(existing.parents.clone());
        }
        let raw = store.get(id)?;
        let change = Change::decode(&raw).map_err(KernelError::from)?;
        let parents = change.parents.clone();
        cache.insert(id.clone(), change);
        return Ok(parents);
    }
    let raw = store.get(id)?;
    let change = Change::decode(&raw).map_err(KernelError::from)?;
    Ok(change.parents)
}

fn alg_to_tag(alg: HashAlgorithm) -> u8 {
    match alg {
        HashAlgorithm::Sha384 => 0,
        HashAlgorithm::Sha512 => 1,
    }
}

fn tag_to_alg(tag: u8) -> Option<HashAlgorithm> {
    match tag {
        0 => Some(HashAlgorithm::Sha384),
        1 => Some(HashAlgorithm::Sha512),
        _ => None,
    }
}

fn take_bytes<'a>(cur: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, tail) = cur.split_at_checked(len)?;
    *cur = tail;
    Some(head)
}

fn take_u8(cur: &mut &[u8]) -> Option<u8> {
    let bytes = take_bytes(cur, 1)?;
    bytes.first().copied()
}

fn take_u32(cur: &mut &[u8]) -> Option<u32> {
    let bytes = take_bytes(cur, 4)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn take_u64(cur: &mut &[u8]) -> Option<u64> {
    let bytes = take_bytes(cur, 8)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}
