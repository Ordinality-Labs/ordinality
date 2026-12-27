//! Shared DAG, LCA, and revision-integration helpers for `ord rebase`,
//! `ord merge`, and `ord duplicate`.

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ConflictOrigin, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::commands::log_helpers::{device_key, RepoRevsetContext};
use crate::commands::save_helpers::id_prefix;
use crate::display::escape;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::revset;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge::{self, TreeMergeResult};

/// Maximum recursion depth for virtual merge-base construction during
/// criss-cross merges before falling back to deterministic LCA selection.
const MAX_VIRTUAL_BASE_DEPTH: usize = 8;

/// Wrapper ordering [`ObjectId`] values deterministically by digest bytes.
#[derive(Clone, PartialEq, Eq)]
struct DigestOrder(ObjectId);

impl Ord for DigestOrder {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .digest()
            .cmp(other.0.digest())
            .then_with(|| self.0.alg().name().cmp(other.0.alg().name()))
    }
}

impl PartialOrd for DigestOrder {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Loads the current [`View`] from the object store.
pub fn load_current_view(store: &dyn ObjectStore, idx: &OpIndex) -> Result<View, CliError> {
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "command needs the init operation first",
        ))?;
    Ok(View::decode(&store.get(&view_id)?).map_err(KernelError::from)?)
}

/// Loads one [`Change`] object from `store`.
pub fn load_change(store: &dyn ObjectStore, id: &ObjectId) -> Result<Change, CliError> {
    crate::helpers::load_change_from_store(store, id)
}

/// Loads one [`Change`] object from `cache`, falling back to `store` and
/// inserting the decoded change into `cache` on a miss.
pub fn load_change_cached<'a>(
    store: &dyn ObjectStore,
    id: &ObjectId,
    cache: &'a mut HashMap<ObjectId, Change>,
) -> Result<&'a Change, CliError> {
    if !cache.contains_key(id) {
        let change = load_change(store, id)?;
        cache.insert(id.clone(), change);
    }
    cache
        .get(id)
        .ok_or_else(|| KernelError::NotFound(id.clone()).into())
}

/// Returns the canonical empty [`Tree`] ID, storing it in `store` if needed.
pub fn empty_tree_id(store: &dyn ObjectStore) -> Result<ObjectId, CliError> {
    let encoded = Tree::empty().encode()?;
    Ok(store.put(&encoded)?)
}

/// Wraps a failure after an automatic snapshot so the user knows the snapshot
/// Op_ID (Requirement 18.4).
pub fn after_snapshot(snapshot_op: Option<&ObjectId>, err: CliError) -> CliError {
    match snapshot_op {
        Some(op) => CliError::RecordedThenFailed {
            op: id_prefix(op),
            source: Box::new(err),
        },
        None => err,
    }
}

/// Short revision display prefix (12 hex digits).
pub fn rev_prefix(id: &ObjectId) -> String {
    let hex = hex::encode(id.digest());
    hex.chars().take(12).collect()
}

/// Resolves a revset expression to one or more revisions in deterministic
/// topological order (parents before children).
pub fn resolve_revisions(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    exprs: &[String],
) -> Result<Vec<ObjectId>, CliError> {
    let mut ordered = Vec::new();
    let mut seen = HashSet::new();
    let mut ctx: Option<RepoRevsetContext<'_>> = None;
    for expr in exprs {
        // Prefer direct single-revision resolution first when the expression
        // resolves to one revision, preserving the user's argument order.
        if let Ok(single) = revset::resolve_with(repo, store, idx, Some(view), expr) {
            if seen.insert(single.clone()) {
                ordered.push(single);
            }
            continue;
        }
        let listing = match &mut ctx {
            Some(listing) => listing,
            None => ctx.insert(RepoRevsetContext::open(repo, idx, |r| {
                crate::keys::device_key_store()
                    .and_then(|store| device_key(r, &store))
                    .ok()
                    .flatten()
                    .map(|(id, _)| id)
            })?),
        };
        let set = revset::resolve_set_with(repo, store, idx, Some(view), expr, listing)?;
        if set.is_empty() {
            return Err(CliError::UnknownRevision(expr.clone()));
        }
        let sorted = topo_sort(store, &set)?;
        for rev in sorted {
            if seen.insert(rev.clone()) {
                ordered.push(rev);
            }
        }
    }
    Ok(ordered)
}

/// Resolves a single revision expression, failing if it matches zero or
/// multiple revisions.
pub fn resolve_single(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    expr: &str,
) -> Result<ObjectId, CliError> {
    if let Ok(single) = revset::resolve_with(repo, store, idx, Some(view), expr) {
        return Ok(single);
    }
    let mut ctx = RepoRevsetContext::open(repo, idx, |r| {
        crate::keys::device_key_store()
            .and_then(|store| device_key(r, &store))
            .ok()
            .flatten()
            .map(|(id, _)| id)
    })?;
    let set = revset::resolve_set_with(repo, store, idx, Some(view), expr, &mut ctx)?;
    let mut iter = set.into_iter();
    match (iter.next(), iter.next()) {
        (Some(only), None) => Ok(only),
        (None, _) => Err(CliError::UnknownRevision(expr.to_owned())),
        (Some(_), Some(_)) => Err(CliError::Integrate(format!(
            "revset '{}' matched multiple revisions; specify a single revision",
            escape(expr.as_bytes())
        ))),
    }
}

/// Refuses to integrate a revision whose tree already contains an unresolved
/// [`EntryKind::Conflict`](pqvcs_kernel::history::EntryKind::Conflict).
pub fn ensure_no_existing_conflicts(
    cache: &mut TreeCache<'_>,
    clean_trees: &mut HashSet<ObjectId>,
    rev_id: &ObjectId,
    change: &Change,
    working_copy: &ObjectId,
    verb: &str,
) -> Result<(), CliError> {
    if let Some(path) =
        tree_merge::first_conflict_path_with_cache(cache, clean_trees, &change.tree)?
    {
        let prefix = rev_prefix(rev_id);
        let hint_cmd = if rev_id == working_copy {
            "ord resolve --list".to_owned()
        } else {
            format!("ord resolve -r {prefix} --list")
        };
        return Err(CliError::Integrate(format!(
            "cannot {verb} revision {prefix} because it contains an unresolved conflict at {}; run '{hint_cmd}' first",
            escape(&path)
        )));
    }
    Ok(())
}

/// Formats the conflict list and revision-targeted `ord resolve` hint for
/// `ord rebase`, `ord merge`, and `ord duplicate`.
pub fn format_conflict_summary(
    conflicted_revs: &[(ObjectId, Vec<Vec<u8>>)],
    working_copy: &ObjectId,
) -> String {
    if conflicted_revs.is_empty() {
        return String::new();
    }
    let first_non_wc = conflicted_revs
        .iter()
        .find(|(rev, _)| rev != working_copy)
        .map(|(rev, _)| rev);

    let mut out = String::from("conflicts:\n");
    if first_non_wc.is_some() {
        for (rev, paths) in conflicted_revs {
            let prefix = rev_prefix(rev);
            for path in paths {
                out.push_str(&format!("  {} (in {prefix})\n", escape(path)));
            }
        }
    } else {
        for (_, paths) in conflicted_revs {
            for path in paths {
                out.push_str(&format!("  {}\n", escape(path)));
            }
        }
    }

    if let Some(rev) = first_non_wc {
        let prefix = rev_prefix(rev);
        out.push_str(&format!(
            "hint: run 'ord resolve -r {prefix} --list' to inspect or 'ord resolve -r {prefix} --take <side> <path>' to resolve\n"
        ));
    } else {
        out.push_str(
            "hint: run 'ord resolve --list' to inspect or 'ord resolve --take <side> <path>' to resolve\n",
        );
    }
    out
}

/// Formats deduplicated conflicted paths for `--dry-run` previews without
/// referencing simulated revision IDs that were never persisted.
pub fn format_dry_run_conflicts(conflicted_revs: &[(ObjectId, Vec<Vec<u8>>)]) -> String {
    let mut paths: Vec<&[u8]> = conflicted_revs
        .iter()
        .flat_map(|(_, rev_paths)| rev_paths.iter().map(Vec::as_slice))
        .collect();
    paths.sort();
    paths.dedup();
    if paths.is_empty() {
        return String::new();
    }
    let mut out = String::from("conflicts:\n");
    for path in paths {
        out.push_str(&format!("  {}\n", escape(path)));
    }
    out
}

/// Returns `true` when every reachability root in `view` (`working_copy`,
/// `workspaces`, `branches`, and `tags`) equals `target`.
///
/// In a content-addressed DAG, if every root equals `target`, `target` can have
/// no reachable strict descendants, allowing single-target rewrites to skip
/// full-history traversal in O(1).
pub fn all_view_roots_equal(view: &View, target: &ObjectId) -> bool {
    &view.working_copy == target
        && view.workspaces().iter().all(|(_, rev)| rev == target)
        && view.branches().iter().all(|(_, rev)| rev == target)
        && view.tags().iter().all(|(_, rev)| rev == target)
}

/// Builds a deterministic parent -> sorted-children map for all revisions
/// reachable from `view`.
pub fn reachable_children(
    store: &dyn ObjectStore,
    view: &View,
) -> Result<HashMap<ObjectId, Vec<ObjectId>>, CliError> {
    let mut cache = HashMap::new();
    reachable_children_cached(store, view, &mut cache)
}

/// Builds a deterministic parent -> sorted-children map for all revisions
/// reachable from `view`, populating and reusing `cache` so each reachable
/// [`Change`] is read and decoded at most once.
pub fn reachable_children_cached(
    store: &dyn ObjectStore,
    view: &View,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashMap<ObjectId, Vec<ObjectId>>, CliError> {
    let reachable = revset::all_reachable_with_cached(store, Some(view), cache)?;
    let mut children: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    for rev in &reachable {
        if let Some(change) = cache.get(rev) {
            for parent in &change.parents {
                children
                    .entry(parent.clone())
                    .or_default()
                    .push(rev.clone());
            }
        } else {
            let parents = load_change_cached(store, rev, cache)?.parents.clone();
            for parent in parents {
                children.entry(parent).or_default().push(rev.clone());
            }
        }
    }
    for list in children.values_mut() {
        list.sort_by(|a, b| a.digest().cmp(b.digest()));
        list.dedup();
    }
    Ok(children)
}

/// Returns all strict descendants of a single `target` revision reachable from
/// `view`, populating `cache` with any decoded [`Change`] objects.
///
/// Uses an O(1) fast path without scanning history when every root in `view`
/// equals `target`.
pub fn descendants_of_target_cached(
    store: &dyn ObjectStore,
    view: &View,
    target: &ObjectId,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    if all_view_roots_equal(view, target) {
        return Ok(HashSet::new());
    }
    let children = reachable_children_cached(store, view, cache)?;
    Ok(descendants_of([target.clone()], &children))
}

/// Returns all strict descendants of `seeds` within `children`.
pub fn descendants_of(
    seeds: impl IntoIterator<Item = ObjectId>,
    children: &HashMap<ObjectId, Vec<ObjectId>>,
) -> HashSet<ObjectId> {
    let mut out = HashSet::new();
    let mut queue: VecDeque<ObjectId> = seeds.into_iter().collect();
    while let Some(cur) = queue.pop_front() {
        if let Some(kids) = children.get(&cur) {
            for kid in kids {
                if out.insert(kid.clone()) {
                    queue.push_back(kid.clone());
                }
            }
        }
    }
    out
}

/// Topologically sorts `revs` (parents before children) with deterministic
/// tie-breaking by revision digest in O(V log V + E) time.
pub fn topo_sort(
    store: &dyn ObjectStore,
    revs: &HashSet<ObjectId>,
) -> Result<Vec<ObjectId>, CliError> {
    topo_sort_with(revs, |rev| Ok(load_change(store, rev)?.parents))
}

/// Topologically sorts `revs` (parents before children) with deterministic
/// tie-breaking by revision digest, reusing decoded [`Change`] objects from
/// `cache`.
pub fn topo_sort_cached(
    store: &dyn ObjectStore,
    revs: &HashSet<ObjectId>,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<Vec<ObjectId>, CliError> {
    topo_sort_with(revs, |rev| {
        Ok(load_change_cached(store, rev, cache)?.parents.clone())
    })
}

fn topo_sort_with<F>(revs: &HashSet<ObjectId>, mut parents_of: F) -> Result<Vec<ObjectId>, CliError>
where
    F: FnMut(&ObjectId) -> Result<Vec<ObjectId>, CliError>,
{
    let mut indegree: HashMap<ObjectId, usize> = HashMap::with_capacity(revs.len());
    let mut forward: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    for rev in revs {
        indegree.entry(rev.clone()).or_insert(0);
        for parent in parents_of(rev)? {
            if revs.contains(&parent) {
                forward.entry(parent).or_default().push(rev.clone());
                if let Some(deg) = indegree.get_mut(rev) {
                    *deg = deg.saturating_add(1);
                }
            }
        }
    }

    let mut ready: BinaryHeap<Reverse<DigestOrder>> = indegree
        .iter()
        .filter(|&(_, &deg)| deg == 0)
        .map(|(id, _)| Reverse(DigestOrder(id.clone())))
        .collect();

    let mut ordered = Vec::with_capacity(revs.len());
    while let Some(Reverse(DigestOrder(next))) = ready.pop() {
        ordered.push(next.clone());
        if let Some(kids) = forward.get(&next) {
            for kid in kids {
                if let Some(deg) = indegree.get_mut(kid) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.push(Reverse(DigestOrder(kid.clone())));
                    }
                }
            }
        }
    }

    if ordered.len() != revs.len() {
        return Err(CliError::Integrate(
            "revision graph contains a cycle".to_owned(),
        ));
    }
    Ok(ordered)
}

/// Deduplicates `ids` while preserving their first-seen order.
pub fn dedup_preserving_order(ids: Vec<ObjectId>) -> Vec<ObjectId> {
    let mut seen = HashSet::with_capacity(ids.len());
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if seen.insert(id.clone()) {
            out.push(id);
        }
    }
    out
}

/// Computes the lowest common ancestors (maximal common ancestors) of `a` and
/// `b`, sorted deterministically.
pub fn find_lcas(
    store: &dyn ObjectStore,
    a: &ObjectId,
    b: &ObjectId,
) -> Result<Vec<ObjectId>, CliError> {
    let anc_a = revset::ancestors_of_with(store, [a.clone()])?;
    let anc_b = revset::ancestors_of_with(store, [b.clone()])?;
    let common: HashSet<ObjectId> = anc_a.intersection(&anc_b).cloned().collect();
    if common.is_empty() {
        return Ok(Vec::new());
    }

    // Any node in `common` that is a parent of another node in `common` is a
    // strict ancestor of another common ancestor, so it is not minimal/lowest.
    let mut non_lca = HashSet::new();
    for rev in &common {
        let change = load_change(store, rev)?;
        for parent in change.parents {
            if common.contains(&parent) {
                non_lca.insert(parent);
            }
        }
    }

    let mut lcas: Vec<ObjectId> = common.difference(&non_lca).cloned().collect();
    lcas.sort_by(|x, y| x.digest().cmp(y.digest()));
    Ok(lcas)
}

/// Computes the merge-base [`Tree`] for two revisions `a` and `b`.
///
/// - 0 LCAs (disjoint histories): returns the empty tree.
/// - 1 LCA: returns that LCA's tree.
/// - Multiple LCAs (criss-cross merge): constructs a bounded recursive virtual
///   merge base across the LCAs so edits are never silently dropped; falls back
///   to deterministic selection if recursion exceeds `MAX_VIRTUAL_BASE_DEPTH`.
pub fn merge_base_tree(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    a: &ObjectId,
    b: &ObjectId,
) -> Result<ObjectId, CliError> {
    merge_base_tree_depth(cache, hash_alg, a, b, 0)
}

fn merge_base_tree_depth(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    a: &ObjectId,
    b: &ObjectId,
    depth: usize,
) -> Result<ObjectId, CliError> {
    let store = cache.store();
    let lcas = find_lcas(store, a, b)?;
    let Some(first) = lcas.first() else {
        return empty_tree_id(store);
    };
    if lcas.len() == 1 || depth >= MAX_VIRTUAL_BASE_DEPTH {
        return Ok(load_change(store, first)?.tree);
    }

    let mut acc_tree = load_change(store, first)?.tree;
    let mut acc_rev = first.clone();
    for next_lca in lcas.iter().skip(1) {
        let sub_base =
            merge_base_tree_depth(cache, hash_alg, &acc_rev, next_lca, depth.saturating_add(1))?;
        let next_tree = load_change(cache.store(), next_lca)?.tree;
        let merged = tree_merge::merge_trees_with_cache(
            cache,
            hash_alg,
            &sub_base,
            &acc_tree,
            &next_tree,
            ConflictOrigin::Merge,
        )?;
        acc_tree = merged.tree;
        acc_rev = next_lca.clone();
    }
    Ok(acc_tree)
}

/// Computes the effective combined [`Tree`] of a parent list `parents`:
/// - 0 parents: empty tree
/// - 1 parent: that parent's tree
/// - 2+ parents: sequentially merges parent trees using their merge bases
pub fn parents_tree(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    parents: &[ObjectId],
    origin: ConflictOrigin,
) -> Result<TreeMergeResult, CliError> {
    let store = cache.store();
    match parents {
        [] => Ok(TreeMergeResult {
            tree: empty_tree_id(store)?,
            conflicts: Vec::new(),
        }),
        [only] => Ok(TreeMergeResult {
            tree: load_change(store, only)?.tree,
            conflicts: Vec::new(),
        }),
        [first, rest @ ..] => {
            let mut acc_tree = load_change(store, first)?.tree;
            let mut acc_conflicts = Vec::new();
            let mut prev_rev = first.clone();
            for next in rest {
                let base = merge_base_tree(cache, hash_alg, &prev_rev, next)?;
                let next_tree = load_change(cache.store(), next)?.tree;
                let merged = tree_merge::merge_trees_with_cache(
                    cache, hash_alg, &base, &acc_tree, &next_tree, origin,
                )?;
                acc_tree = merged.tree;
                acc_conflicts.extend(merged.conflicts);
                prev_rev = next.clone();
            }
            acc_conflicts.sort();
            acc_conflicts.dedup();
            Ok(TreeMergeResult {
                tree: acc_tree,
                conflicts: acc_conflicts,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oid(n: u32) -> ObjectId {
        ObjectId::of_encoded(HashAlgorithm::Sha384, &n.to_le_bytes())
    }

    #[test]
    fn topo_sort_matches_deterministic_digest_order_on_large_dag() {
        // Build a 1,200-node layered DAG with fan-out and diamond merges.
        let layers = 40u32;
        let width = 30u32;
        let mut parents: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
        let mut ids: Vec<Vec<ObjectId>> = Vec::new();

        for layer in 0..layers {
            let mut row = Vec::new();
            for col in 0..width {
                let id = oid(layer * width + col);
                let mut p = Vec::new();
                if layer > 0 {
                    let prev = &ids[(layer - 1) as usize];
                    p.push(prev[col as usize].clone());
                    p.push(prev[((col + 1) % width) as usize].clone());
                }
                parents.insert(id.clone(), p);
                row.push(id);
            }
            ids.push(row);
        }

        let revs: HashSet<ObjectId> = parents.keys().cloned().collect();
        let actual = topo_sort_with(&revs, |id| Ok(parents[id].clone())).unwrap();
        assert_eq!(actual.len(), revs.len());

        // Verify every parent precedes its children and tie-breaking picks the
        // smallest available digest at every step.
        let pos: HashMap<&ObjectId, usize> =
            actual.iter().enumerate().map(|(i, id)| (id, i)).collect();
        for (node, ps) in &parents {
            for p in ps {
                assert!(
                    pos[p] < pos[node],
                    "parent must appear before child in topo_sort"
                );
            }
        }

        // Compare against reference Vec-sorted Kahn's algorithm.
        let mut indeg: HashMap<ObjectId, usize> = revs.iter().map(|id| (id.clone(), 0)).collect();
        let mut fwd: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
        for (node, ps) in &parents {
            for p in ps {
                fwd.entry(p.clone()).or_default().push(node.clone());
                *indeg.get_mut(node).unwrap() += 1;
            }
        }
        let mut ready: Vec<ObjectId> = indeg
            .iter()
            .filter(|&(_, &d)| d == 0)
            .map(|(id, _)| id.clone())
            .collect();
        ready.sort_by(|a, b| a.digest().cmp(b.digest()));
        let mut expected = Vec::with_capacity(revs.len());
        while !ready.is_empty() {
            let next = ready.remove(0);
            expected.push(next.clone());
            if let Some(kids) = fwd.get(&next) {
                for kid in kids {
                    let d = indeg.get_mut(kid).unwrap();
                    *d -= 1;
                    if *d == 0 {
                        ready.push(kid.clone());
                    }
                }
                ready.sort_by(|a, b| a.digest().cmp(b.digest()));
            }
        }
        assert_eq!(actual, expected);
    }

    #[test]
    fn topo_sort_detects_cycles() {
        let a = oid(1);
        let b = oid(2);
        let c = oid(3);
        let mut parents = HashMap::new();
        parents.insert(a.clone(), vec![c.clone()]);
        parents.insert(b.clone(), vec![a.clone()]);
        parents.insert(c.clone(), vec![b.clone()]);
        let revs: HashSet<ObjectId> = [a, b, c].into_iter().collect();

        let err = topo_sort_with(&revs, |id| Ok(parents[id].clone())).unwrap_err();
        assert!(err.to_string().contains("cycle"));
    }

    struct CountingStore {
        inner: pqvcs_kernel::store::MemoryStore,
        gets: std::sync::atomic::AtomicUsize,
    }

    impl CountingStore {
        fn new() -> Self {
            Self {
                inner: pqvcs_kernel::store::MemoryStore::new(HashAlgorithm::Sha384),
                gets: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn gets(&self) -> usize {
            self.gets.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn reset_gets(&self) {
            self.gets.store(0, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl ObjectStore for CountingStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    fn put_change(
        store: &dyn ObjectStore,
        tree: &ObjectId,
        parents: Vec<ObjectId>,
        seq: u64,
    ) -> ObjectId {
        let mut raw_id = [0u8; 16];
        raw_id[..8].copy_from_slice(&seq.to_le_bytes());
        let change = Change {
            id: pqvcs_kernel::history::ChangeId(raw_id),
            parents,
            predecessors: Vec::new(),
            tree: tree.clone(),
            description: format!("commit {seq}").into_bytes(),
            time: seq,
        };
        store.put(&change.encode().unwrap()).unwrap()
    }

    #[test]
    fn reachable_children_reads_each_commit_at_most_once() {
        let store = CountingStore::new();
        let tree = empty_tree_id(&store).unwrap();

        // Build a branched history with a diamond merge:
        // root -> c1 -> c2 -> a1 -> a2
        //                  \-> b1 -> b2
        //                       \   /
        //                       merge (parents: [a2, b2])
        let root = put_change(&store, &tree, vec![], 1);
        let c1 = put_change(&store, &tree, vec![root.clone()], 2);
        let c2 = put_change(&store, &tree, vec![c1.clone()], 3);
        let a1 = put_change(&store, &tree, vec![c2.clone()], 4);
        let a2 = put_change(&store, &tree, vec![a1.clone()], 5);
        let b1 = put_change(&store, &tree, vec![c2.clone()], 6);
        let b2 = put_change(&store, &tree, vec![b1.clone()], 7);
        let merge = put_change(&store, &tree, vec![a2.clone(), b2.clone()], 8);
        let total_commits = 8usize;

        let view = View::new_with_workspaces(
            merge.clone(),
            vec![
                (b"main".to_vec(), a2.clone()),
                (b"side".to_vec(), b2.clone()),
            ],
            vec![(b"v0".to_vec(), c1.clone())],
            vec![(b"ws1".to_vec(), merge.clone())],
        )
        .unwrap();

        store.reset_gets();
        let children = reachable_children(&store, &view).unwrap();
        assert!(
            store.gets() <= total_commits,
            "reachable_children must read each reachable commit at most once (got {} reads for {} commits)",
            store.gets(),
            total_commits
        );

        let mut expected_c2_kids = vec![a1.clone(), b1.clone()];
        expected_c2_kids.sort_by(|x, y| x.digest().cmp(y.digest()));
        assert_eq!(children.get(&c2), Some(&expected_c2_kids));
        assert_eq!(children.get(&a2), Some(&vec![merge.clone()]));
        assert_eq!(children.get(&b2), Some(&vec![merge.clone()]));
        assert_eq!(children.get(&merge), None);
    }

    #[test]
    fn reachable_children_cached_reused_by_topo_sort_and_replay() {
        let store = CountingStore::new();
        let tree = empty_tree_id(&store).unwrap();

        let mut prev = put_change(&store, &tree, vec![], 1);
        let mut chain = vec![prev.clone()];
        for seq in 2..=50u64 {
            prev = put_change(&store, &tree, vec![prev], seq);
            chain.push(prev.clone());
        }
        let tip = chain.last().unwrap().clone();
        let view =
            View::new_with_tags(tip, vec![(b"main".to_vec(), chain[25].clone())], vec![]).unwrap();

        store.reset_gets();
        let mut cache = HashMap::new();
        let children = reachable_children_cached(&store, &view, &mut cache).unwrap();
        assert!(
            store.gets() <= chain.len(),
            "expected <= {} reads, got {}",
            chain.len(),
            store.gets()
        );
        assert_eq!(cache.len(), chain.len());

        // Subsequent descendant discovery, topo_sort_cached, and load_change_cached
        // must perform zero additional store.get calls.
        store.reset_gets();
        let descendants = descendants_of([chain[10].clone()], &children);
        assert_eq!(descendants.len(), chain.len() - 11);
        let order = topo_sort_cached(&store, &descendants, &mut cache).unwrap();
        assert_eq!(order.len(), descendants.len());
        for rev in &order {
            let _ = load_change_cached(&store, rev, &mut cache).unwrap();
        }
        assert_eq!(
            store.gets(),
            0,
            "topo_sort_cached and cached replay reads must reuse populated cache with 0 store gets"
        );
    }

    #[test]
    fn descendants_of_target_cached_o1_fast_path_and_fallback() {
        let store = CountingStore::new();
        let tree = empty_tree_id(&store).unwrap();

        let mut prev = put_change(&store, &tree, vec![], 1);
        let mut chain = vec![prev.clone()];
        for seq in 2..=200u64 {
            prev = put_change(&store, &tree, vec![prev], seq);
            chain.push(prev.clone());
        }
        let tip = chain.last().unwrap().clone();
        let mid = chain[100].clone();

        // All roots equal `tip` -> O(1) fast path with 0 store.get calls.
        let leaf_view = View::new_with_workspaces(
            tip.clone(),
            vec![(b"main".to_vec(), tip.clone())],
            vec![(b"latest".to_vec(), tip.clone())],
            vec![(b"ws".to_vec(), tip.clone())],
        )
        .unwrap();
        assert!(all_view_roots_equal(&leaf_view, &tip));

        store.reset_gets();
        let mut cache = HashMap::new();
        let desc = descendants_of_target_cached(&store, &leaf_view, &tip, &mut cache).unwrap();
        assert!(desc.is_empty());
        assert_eq!(
            store.gets(),
            0,
            "O(1) leaf fast path must perform 0 store reads"
        );

        // Non-matching branch disables fast path.
        let branch_view = View::new_with_workspaces(
            mid.clone(),
            vec![(b"main".to_vec(), tip.clone())],
            vec![],
            vec![],
        )
        .unwrap();
        assert!(!all_view_roots_equal(&branch_view, &mid));

        store.reset_gets();
        let mut cache = HashMap::new();
        let desc = descendants_of_target_cached(&store, &branch_view, &mid, &mut cache).unwrap();
        assert_eq!(desc.len(), 99);
        assert!(store.gets() <= chain.len());

        // Non-matching tag disables fast path.
        let tag_view = View::new_with_workspaces(
            mid.clone(),
            vec![],
            vec![(b"v1".to_vec(), tip.clone())],
            vec![],
        )
        .unwrap();
        assert!(!all_view_roots_equal(&tag_view, &mid));

        // Non-matching workspace disables fast path.
        let ws_view =
            View::new_with_workspaces(mid.clone(), vec![], vec![], vec![(b"other".to_vec(), tip)])
                .unwrap();
        assert!(!all_view_roots_equal(&ws_view, &mid));
    }

    #[test]
    fn benchmark_reachable_children_5000_commits_linear_and_branched() {
        const H: usize = 5_000;

        // 1. Linear history of H = 5,000 commits.
        let linear_store = CountingStore::new();
        let linear_tree = empty_tree_id(&linear_store).unwrap();
        let mut prev = put_change(&linear_store, &linear_tree, vec![], 1);
        let mut linear_chain = Vec::with_capacity(H);
        linear_chain.push(prev.clone());
        for seq in 2..=(H as u64) {
            prev = put_change(&linear_store, &linear_tree, vec![prev], seq);
            linear_chain.push(prev.clone());
        }
        let linear_tip = linear_chain.last().unwrap().clone();
        let linear_target = linear_chain[H - 20].clone();
        let linear_leaf_view = View::new_with_tags(
            linear_tip.clone(),
            vec![(b"main".to_vec(), linear_tip.clone())],
            vec![],
        )
        .unwrap();
        let linear_non_leaf_view = View::new_with_tags(
            linear_target.clone(),
            vec![(b"main".to_vec(), linear_tip.clone())],
            vec![],
        )
        .unwrap();

        // Simulate baseline two-pass (all_reachable_with + load_change + topo_sort).
        linear_store.reset_gets();
        let t0 = std::time::Instant::now();
        let reachable =
            revset::all_reachable_with(&linear_store, Some(&linear_non_leaf_view)).unwrap();
        let mut baseline_children: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
        for rev in &reachable {
            let change = load_change(&linear_store, rev).unwrap();
            for parent in change.parents {
                baseline_children
                    .entry(parent)
                    .or_default()
                    .push(rev.clone());
            }
        }
        for list in baseline_children.values_mut() {
            list.sort_by(|a, b| a.digest().cmp(b.digest()));
            list.dedup();
        }
        let baseline_desc = descendants_of([linear_target.clone()], &baseline_children);
        let baseline_order = topo_sort(&linear_store, &baseline_desc).unwrap();
        let linear_baseline_time = t0.elapsed();
        let linear_baseline_gets = linear_store.gets();

        // Single-pass cached (non-leaf rewrite such as rebase/describe on older commit).
        linear_store.reset_gets();
        let t1 = std::time::Instant::now();
        let mut linear_cache = HashMap::new();
        let cached_children =
            reachable_children_cached(&linear_store, &linear_non_leaf_view, &mut linear_cache)
                .unwrap();
        let cached_desc = descendants_of([linear_target.clone()], &cached_children);
        let cached_order =
            topo_sort_cached(&linear_store, &cached_desc, &mut linear_cache).unwrap();
        let linear_cached_time = t1.elapsed();
        let linear_cached_gets = linear_store.gets();

        assert_eq!(cached_children, baseline_children);
        assert_eq!(cached_order, baseline_order);
        assert!(linear_cached_gets <= H);
        assert!(linear_cached_gets * 2 <= linear_baseline_gets);

        // O(1) leaf fast path (e.g. `ord describe` / `ord rebase -r @` on leaf tip).
        linear_store.reset_gets();
        let t2 = std::time::Instant::now();
        let mut leaf_cache = HashMap::new();
        let leaf_desc = descendants_of_target_cached(
            &linear_store,
            &linear_leaf_view,
            &linear_tip,
            &mut leaf_cache,
        )
        .unwrap();
        let leaf_order = topo_sort_cached(&linear_store, &leaf_desc, &mut leaf_cache).unwrap();
        let linear_leaf_time = t2.elapsed();
        let linear_leaf_gets = linear_store.gets();

        assert!(leaf_order.is_empty());
        assert_eq!(linear_leaf_gets, 0);

        // 2. Branched history of H = 5,000 commits (4,000 trunk + 10 branches of 100 commits).
        let branched_store = CountingStore::new();
        let branched_tree = empty_tree_id(&branched_store).unwrap();
        let mut trunk = Vec::with_capacity(4_000);
        let mut seq = 1u64;
        let mut cur = put_change(&branched_store, &branched_tree, vec![], seq);
        trunk.push(cur.clone());
        for _ in 1..4_000 {
            seq += 1;
            cur = put_change(&branched_store, &branched_tree, vec![cur], seq);
            trunk.push(cur.clone());
        }
        let mut branches = Vec::new();
        for b in 0..10usize {
            let mut tip = trunk[3_000 + b * 100].clone();
            for _ in 0..100 {
                seq += 1;
                tip = put_change(&branched_store, &branched_tree, vec![tip], seq);
            }
            branches.push((format!("feat-{b}").into_bytes(), tip));
        }
        let branched_view = View::new_with_tags(trunk[3_999].clone(), branches, vec![]).unwrap();
        let branched_target = trunk[3_500].clone();

        branched_store.reset_gets();
        let t3 = std::time::Instant::now();
        let b_reachable =
            revset::all_reachable_with(&branched_store, Some(&branched_view)).unwrap();
        let mut b_base_children: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
        for rev in &b_reachable {
            let change = load_change(&branched_store, rev).unwrap();
            for parent in change.parents {
                b_base_children.entry(parent).or_default().push(rev.clone());
            }
        }
        for list in b_base_children.values_mut() {
            list.sort_by(|a, b| a.digest().cmp(b.digest()));
            list.dedup();
        }
        let b_base_desc = descendants_of([branched_target.clone()], &b_base_children);
        let b_base_order = topo_sort(&branched_store, &b_base_desc).unwrap();
        let branched_baseline_time = t3.elapsed();
        let branched_baseline_gets = branched_store.gets();

        branched_store.reset_gets();
        let t4 = std::time::Instant::now();
        let mut b_cache = HashMap::new();
        let b_cached_children =
            reachable_children_cached(&branched_store, &branched_view, &mut b_cache).unwrap();
        let b_cached_desc = descendants_of([branched_target], &b_cached_children);
        let b_cached_order =
            topo_sort_cached(&branched_store, &b_cached_desc, &mut b_cache).unwrap();
        let branched_cached_time = t4.elapsed();
        let branched_cached_gets = branched_store.gets();

        assert_eq!(b_cached_children, b_base_children);
        assert_eq!(b_cached_order, b_base_order);
        assert!(branched_cached_gets <= H);
        assert!(branched_cached_gets * 2 <= branched_baseline_gets);

        eprintln!(
            "benchmark H={H} linear: baseline=({linear_baseline_gets} gets, {linear_baseline_time:?}), \
             single-pass=({linear_cached_gets} gets, {linear_cached_time:?}), \
             leaf-o1=({linear_leaf_gets} gets, {linear_leaf_time:?})"
        );
        eprintln!(
            "benchmark H={H} branched: baseline=({branched_baseline_gets} gets, {branched_baseline_time:?}), \
             single-pass=({branched_cached_gets} gets, {branched_cached_time:?})"
        );
    }
}
