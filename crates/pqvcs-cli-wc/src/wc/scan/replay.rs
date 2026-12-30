//! Mid-stack descendant replay for working-copy snapshots.
//!
//! When `@` sits on a leaf working-copy change with no strict descendants and
//! no attached branch/tag tips, [`store_changed_view_with_replay`] preserves
//! the O(1) leaf-`@` fast path without reading commit history. When `@` has
//! strict descendants (for example after `ord edit <rev>` or `ord prev --edit`)
//! or attached branch/tag tips, it replays all strict descendants in
//! deterministic topological order with conflict preservation and remaps the
//! [`View`] in one atomic update.

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ConflictOrigin, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::wc::resolution_cache::{open_resolution_cache_if_enabled, ResolutionCache};
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

/// Deterministic ordering wrapper for [`ObjectId`] values by digest bytes.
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

/// Result of storing a changed working-copy revision and (when `@` is
/// mid-stack or has attached refs) replaying its strict descendants.
pub(super) struct StoredChangedView {
    pub(super) view_id: ObjectId,
    pub(super) view: View,
    pub(super) rev: ObjectId,
    pub(super) change: Change,
    pub(super) created: Vec<ObjectId>,
}

/// Encodes and stores the updated working-copy [`Change`] and [`View`] when a
/// scan produced a new root [`Tree`], replaying strict descendants if `@` is
/// mid-stack and remapping attached branch/tag tips.
pub(super) fn store_changed_view_with_replay(
    repo: &Repo,
    scan_store: &dyn ObjectStore,
    view: &View,
    ws_rev: &ObjectId,
    old_rev: &Change,
    root: ObjectId,
    change_time: Option<u64>,
) -> Result<StoredChangedView, CliError> {
    let now = change_time.unwrap_or_else(|| SystemClock.now());
    let change = Change {
        id: old_rev.id,
        parents: old_rev.parents.clone(),
        predecessors: vec![ws_rev.clone()],
        tree: root,
        description: old_rev.description.clone(),
        time: now,
    };
    let rev = scan_store.put(&change.encode()?)?;

    let has_ref_at_ws = view.branches().iter().any(|(_, tip)| tip == ws_rev)
        || view.tags().iter().any(|(_, tip)| tip == ws_rev);

    let mut changes: HashMap<ObjectId, Change> = HashMap::new();
    let descendants = find_strict_descendants(scan_store, view, ws_rev, old_rev, &mut changes)?;

    // Leaf-@ fast path: no strict descendants and no attached branch/tag tips.
    if descendants.is_empty() && !has_ref_at_ws {
        let new_view = repo.with_workspace_revision(view, rev.clone())?;
        let new_view_id = scan_store.put(&new_view.encode()?)?;
        return Ok(StoredChangedView {
            view_id: new_view_id,
            view: new_view,
            rev: rev.clone(),
            change,
            created: vec![rev],
        });
    }

    if descendants.is_empty() {
        let new_view = view.remap_revisions(|id| {
            if id == ws_rev {
                rev.clone()
            } else {
                id.clone()
            }
        });
        let new_view = repo.with_workspace_revision(&new_view, rev.clone())?;
        let new_view_id = scan_store.put(&new_view.encode()?)?;
        return Ok(StoredChangedView {
            view_id: new_view_id,
            view: new_view,
            rev: rev.clone(),
            change,
            created: vec![rev],
        });
    }

    let desc_order = topo_sort_cached(scan_store, &descendants, &mut changes)?;
    let hash_alg = repo.config().hash;
    let mut cache = TreeCache::new(scan_store);
    let res_cache = open_resolution_cache_if_enabled(repo.dir(), false);

    let mut rewritten: HashMap<ObjectId, ObjectId> =
        HashMap::with_capacity(desc_order.len().saturating_add(1));
    rewritten.insert(ws_rev.clone(), rev.clone());

    let mut created: Vec<ObjectId> = Vec::with_capacity(desc_order.len().saturating_add(1));
    created.push(rev.clone());

    for desc_id in desc_order {
        let desc_change = load_change_cached(scan_store, &desc_id, &mut changes)?.clone();
        let new_parents = dedup_preserving_order(
            desc_change
                .parents
                .iter()
                .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                .collect(),
        );
        let new_id = replay_descendant(
            &mut cache,
            hash_alg,
            &desc_id,
            &desc_change,
            new_parents,
            now,
            res_cache.as_ref(),
        )?;
        rewritten.insert(desc_id, new_id.clone());
        created.push(new_id);
    }

    let new_view =
        view.remap_revisions(|id| rewritten.get(id).cloned().unwrap_or_else(|| id.clone()));
    let new_view = repo.with_workspace_revision(&new_view, rev.clone())?;
    let new_view_id = scan_store.put(&new_view.encode()?)?;

    Ok(StoredChangedView {
        view_id: new_view_id,
        view: new_view,
        rev,
        change,
        created,
    })
}

/// Finds all strict descendants of `ws_rev` reachable from `view` without
/// scanning history when every reachability root is `ws_rev` or one of
/// `old_rev.parents`.
fn find_strict_descendants(
    store: &dyn ObjectStore,
    view: &View,
    ws_rev: &ObjectId,
    old_rev: &Change,
    changes: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut stop_set: HashSet<ObjectId> = old_rev.parents.iter().cloned().collect();
    stop_set.insert(ws_rev.clone());

    let mut queue: VecDeque<ObjectId> = VecDeque::new();
    let mut visited: HashSet<ObjectId> = HashSet::new();

    for (_, root) in view.all_working_copies() {
        if !stop_set.contains(root) && visited.insert(root.clone()) {
            queue.push_back(root.clone());
        }
    }
    for (_, root) in view.branches() {
        if !stop_set.contains(root) && visited.insert(root.clone()) {
            queue.push_back(root.clone());
        }
    }
    for (_, root) in view.tags() {
        if !stop_set.contains(root) && visited.insert(root.clone()) {
            queue.push_back(root.clone());
        }
    }

    if queue.is_empty() {
        return Ok(HashSet::new());
    }

    let mut children: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    let mut reached_ws = false;

    while let Some(cur) = queue.pop_front() {
        let parents = load_change_cached(store, &cur, changes)?.parents.clone();
        for parent in parents {
            children
                .entry(parent.clone())
                .or_default()
                .push(cur.clone());
            if &parent == ws_rev {
                reached_ws = true;
                continue;
            }
            if !stop_set.contains(&parent) && visited.insert(parent.clone()) {
                queue.push_back(parent);
            }
        }
    }

    if !reached_ws {
        return Ok(HashSet::new());
    }

    let mut out = HashSet::new();
    let mut desc_queue = VecDeque::from([ws_rev.clone()]);
    while let Some(cur) = desc_queue.pop_front() {
        if let Some(kids) = children.get(&cur) {
            for kid in kids {
                if out.insert(kid.clone()) {
                    desc_queue.push_back(kid.clone());
                }
            }
        }
    }
    Ok(out)
}

fn load_change(store: &dyn ObjectStore, id: &ObjectId) -> Result<Change, CliError> {
    let raw = store.get(id)?;
    Ok(Change::decode(&raw).map_err(KernelError::from)?)
}

fn load_change_cached<'a>(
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

fn topo_sort_cached(
    store: &dyn ObjectStore,
    revs: &HashSet<ObjectId>,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<Vec<ObjectId>, CliError> {
    let mut indegree: HashMap<ObjectId, usize> = HashMap::with_capacity(revs.len());
    let mut edges: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    for rev in revs {
        indegree.insert(rev.clone(), 0);
    }
    for rev in revs {
        let parents = load_change_cached(store, rev, cache)?.parents.clone();
        let mut seen_parents = HashSet::new();
        for parent in parents {
            if revs.contains(&parent) && seen_parents.insert(parent.clone()) {
                edges.entry(parent).or_default().push(rev.clone());
                if let Some(deg) = indegree.get_mut(rev) {
                    *deg = deg.saturating_add(1);
                }
            }
        }
    }

    let mut ready: BinaryHeap<Reverse<DigestOrder>> = BinaryHeap::new();
    for (rev, &deg) in &indegree {
        if deg == 0 {
            ready.push(Reverse(DigestOrder(rev.clone())));
        }
    }

    let mut order = Vec::with_capacity(revs.len());
    while let Some(Reverse(DigestOrder(rev))) = ready.pop() {
        order.push(rev.clone());
        if let Some(kids) = edges.get(&rev) {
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
    Ok(order)
}

fn dedup_preserving_order(items: Vec<ObjectId>) -> Vec<ObjectId> {
    let mut seen = HashSet::with_capacity(items.len());
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

fn empty_tree_id(store: &dyn ObjectStore) -> Result<ObjectId, CliError> {
    let encoded = Tree::empty().encode()?;
    Ok(store.put(&encoded)?)
}

fn parents_tree(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    parents: &[ObjectId],
) -> Result<ObjectId, CliError> {
    match parents {
        [] => empty_tree_id(cache.store()),
        [only] => Ok(load_change(cache.store(), only)?.tree),
        [first, rest @ ..] => {
            let mut acc = load_change(cache.store(), first)?.tree;
            let empty = empty_tree_id(cache.store())?;
            for next in rest {
                let next_tree = load_change(cache.store(), next)?.tree;
                let merged = tree_merge::merge_trees_deterministic(
                    cache,
                    hash_alg,
                    &empty,
                    &acc,
                    &next_tree,
                    ConflictOrigin::Rebase,
                )?;
                acc = merged.tree;
            }
            Ok(acc)
        }
    }
}

fn replay_descendant(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    old_id: &ObjectId,
    old_change: &Change,
    new_parents: Vec<ObjectId>,
    now: u64,
    res_cache: Option<&ResolutionCache>,
) -> Result<ObjectId, CliError> {
    let old_parent_tree = parents_tree(cache, hash_alg, &old_change.parents)?;
    let new_parent_tree = parents_tree(cache, hash_alg, &new_parents)?;
    let new_tree = if old_parent_tree == new_parent_tree {
        old_change.tree.clone()
    } else {
        let merged = tree_merge::merge_trees_with_resolution_cache(
            cache,
            hash_alg,
            &old_parent_tree,
            &new_parent_tree,
            &old_change.tree,
            ConflictOrigin::Rebase,
            res_cache,
        )?;
        merged.tree
    };

    let new_change = Change {
        id: old_change.id,
        parents: new_parents,
        predecessors: vec![old_id.clone()],
        tree: new_tree,
        description: old_change.description.clone(),
        time: now,
    };
    Ok(cache.store().put(&new_change.encode()?)?)
}
