//! Shared DAG, LCA, and revision-integration helpers for `ord rebase`,
//! `ord merge`, and `ord duplicate`.

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::rc::Rc;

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
use crate::term::Style;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge::{self, TreeMergeResult};
use pqvcs_cli_wc::wc::resolution_cache::ResolutionCache;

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
        let set = revset::resolve_set_with_cached(
            repo,
            store,
            idx,
            Some(view),
            expr,
            listing,
            &mut HashMap::new(),
        )?;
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
    let set = revset::resolve_set_with_cached(
        repo,
        store,
        idx,
        Some(view),
        expr,
        &mut ctx,
        &mut HashMap::new(),
    )?;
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
    rev_id: &ObjectId,
    change: &Change,
    working_copy: &ObjectId,
    verb: &str,
) -> Result<(), CliError> {
    if let Some(path) = tree_merge::first_conflict_path_with_cache(cache, &change.tree)? {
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
/// `ord rebase`, `ord merge`, `ord duplicate`, and commit-reshaping commands.
pub fn format_conflict_summary(
    conflicted_revs: &[(ObjectId, Vec<Vec<u8>>)],
    working_copy: &ObjectId,
    style: Style,
) -> String {
    if conflicted_revs.is_empty() {
        return String::new();
    }
    let first_non_wc = conflicted_revs
        .iter()
        .find(|(rev, _)| rev != working_copy)
        .map(|(rev, _)| rev);

    let mut out = format!("{}\n", style.conflict("conflicts:"));
    if first_non_wc.is_some() {
        for (rev, paths) in conflicted_revs {
            let prefix = style.revision_id_unique(&rev_prefix(rev));
            for path in paths {
                out.push_str(&format!("  {} (in {prefix})\n", style.path(&escape(path))));
            }
        }
    } else {
        for (_, paths) in conflicted_revs {
            for path in paths {
                out.push_str(&format!("  {}\n", style.path(&escape(path))));
            }
        }
    }

    if let Some(rev) = first_non_wc {
        let prefix = rev_prefix(rev);
        let hint = format!(
            "hint: run 'ord resolve -r {prefix} --list' to inspect or 'ord resolve -r {prefix} --take <side> <path>' to resolve"
        );
        out.push_str(&format!("{}\n", style.dim(&hint)));
    } else {
        out.push_str(&format!(
            "{}\n",
            style.dim(
                "hint: run 'ord resolve --list' to inspect or 'ord resolve --take <side> <path>' to resolve"
            )
        ));
    }
    out
}

/// Formats deduplicated conflicted paths for `--dry-run` previews without
/// referencing simulated revision IDs that were never persisted.
pub fn format_dry_run_conflicts(
    conflicted_revs: &[(ObjectId, Vec<Vec<u8>>)],
    style: Style,
) -> String {
    let mut paths: Vec<&[u8]> = conflicted_revs
        .iter()
        .flat_map(|(_, rev_paths)| rev_paths.iter().map(Vec::as_slice))
        .collect();
    paths.sort();
    paths.dedup();
    if paths.is_empty() {
        return String::new();
    }
    let mut out = format!("{}\n", style.conflict("conflicts:"));
    for path in paths {
        out.push_str(&format!("  {}\n", style.path(&escape(path))));
    }
    out
}

/// Returns `true` when every reachability root in `view` (`working_copy`,
/// `workspaces`, `branches`, and `tags`) equals `target`.
///
/// In a content-addressed DAG, if every root equals `target`, `target` can have
/// no reachable strict descendants, allowing single-target rewrites to skip
/// full-history traversal in O(1).
fn all_view_roots_equal(view: &View, target: &ObjectId) -> bool {
    view.all_working_copies().all(|(_, rev)| rev == target)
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
    let reachable = revset::all_reachable_with_remotes_cached(
        store,
        Some(view),
        &std::collections::BTreeMap::new(),
        cache,
    )?;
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

/// Result of discovering local stack branches, including the discovered stack
/// revision subgraph, trunk stop boundary, and decoded [`Change`] cache so
/// callers can run bounded follow-up walks without re-decoding objects.
#[derive(Debug)]
pub struct DiscoveredStack {
    /// Local stack branches in bottom-up topological order.
    pub branches: Vec<(String, ObjectId)>,
    /// Revisions in the discovered stack subgraph above trunk.
    pub stack_revs: HashSet<ObjectId>,
    /// Revisions excluded at or below trunk (stop boundary for bounded walks).
    pub excluded_revs: HashSet<ObjectId>,
    /// Decoded [`Change`] cache populated during stack discovery.
    pub changes: HashMap<ObjectId, Change>,
}

/// Discovers local branches in the working copy's stack in bottom-up
/// topological order (closest to trunk first, tips last).
///
/// Collects both ancestors of `working_copy`'s parents above `trunk_revs` and
/// descendants of `working_copy`'s parents using [`reachable_children_cached`]
/// and [`descendants_of`]. Branches for which `is_excluded_branch` returns
/// `true` (such as parked branches, and trunk when `include_trunk` is `false`)
/// are omitted.
pub fn discover_stack_branches(
    store: &dyn ObjectStore,
    view: &View,
    working_copy: &ObjectId,
    trunk_revs: &[ObjectId],
    include_trunk: bool,
    is_excluded_branch: impl FnMut(&[u8]) -> bool,
) -> Result<Vec<(String, ObjectId)>, CliError> {
    discover_stack_branches_with_cache(
        store,
        view,
        working_copy,
        trunk_revs,
        include_trunk,
        is_excluded_branch,
    )
    .map(|discovered| discovered.branches)
}

/// Like [`discover_stack_branches`], returning the discovered stack revision
/// set, excluded trunk boundary, and shared [`Change`] cache so callers can
/// perform bounded ordering walks without re-reading the object store.
pub fn discover_stack_branches_with_cache(
    store: &dyn ObjectStore,
    view: &View,
    working_copy: &ObjectId,
    trunk_revs: &[ObjectId],
    include_trunk: bool,
    mut is_excluded_branch: impl FnMut(&[u8]) -> bool,
) -> Result<DiscoveredStack, CliError> {
    let mut changes: HashMap<ObjectId, Change> = HashMap::new();
    let wc_parents = load_change_cached(store, working_copy, &mut changes)?
        .parents
        .clone();
    let trunk_ancestors = if trunk_revs.is_empty() {
        HashSet::new()
    } else {
        revset::ancestors_of_cached(store, trunk_revs.iter().cloned(), &mut changes)?
    };
    let excluded_revs: HashSet<ObjectId> = if include_trunk {
        let trunk_tips: HashSet<&ObjectId> = trunk_revs.iter().collect();
        trunk_ancestors
            .into_iter()
            .filter(|id| !trunk_tips.contains(id))
            .collect()
    } else {
        trunk_ancestors
    };
    let wc_ancestors = if include_trunk {
        revset::ancestors_of_cached(store, wc_parents.iter().cloned(), &mut changes)?
    } else {
        revset::ancestors_of_bounded_cached(
            store,
            wc_parents.iter().cloned(),
            &excluded_revs,
            &mut changes,
        )?
    };
    let children = reachable_children_cached(store, view, &mut changes)?;
    let descendants = descendants_of(wc_parents, &children);

    let mut stack_revs: HashSet<ObjectId> = wc_ancestors
        .into_iter()
        .chain(descendants)
        .filter(|id| !excluded_revs.contains(id))
        .collect();
    stack_revs.remove(working_copy);

    let mut branches: Vec<(String, ObjectId)> = Vec::new();
    for (name_bytes, rev) in view.branches() {
        if is_excluded_branch(name_bytes) {
            continue;
        }
        if !stack_revs.contains(rev) {
            continue;
        }
        let Ok(branch) = std::str::from_utf8(name_bytes) else {
            continue;
        };
        branches.push((branch.to_owned(), rev.clone()));
    }
    if branches.is_empty() {
        return Ok(DiscoveredStack {
            branches,
            stack_revs,
            excluded_revs,
            changes,
        });
    }

    let ordered_revs = topo_sort_cached(store, &stack_revs, &mut changes)?;
    let rank: HashMap<ObjectId, usize> = ordered_revs
        .into_iter()
        .enumerate()
        .map(|(idx, id)| (id, idx))
        .collect();
    branches.sort_by(|(name_a, rev_a), (name_b, rev_b)| {
        let rank_a = rank.get(rev_a).copied().unwrap_or(usize::MAX);
        let rank_b = rank.get(rev_b).copied().unwrap_or(usize::MAX);
        rank_a.cmp(&rank_b).then_with(|| name_a.cmp(name_b))
    });
    Ok(DiscoveredStack {
        branches,
        stack_revs,
        excluded_revs,
        changes,
    })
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
fn find_lcas(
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
            auto_resolved: Vec::new(),
        }),
        [only] => Ok(TreeMergeResult {
            tree: load_change(store, only)?.tree,
            conflicts: Vec::new(),
            auto_resolved: Vec::new(),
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
                auto_resolved: Vec::new(),
            })
        }
    }
}

/// Computes the `before` tree for `target_change`, enforcing explicit
/// `--parent <N>` selection for multi-parent merge revisions and validating
/// parent bounds.
pub fn select_before_tree(
    store: &dyn ObjectStore,
    tree_cache: &mut TreeCache<'_>,
    target_rev_id: &ObjectId,
    rev_hex: &str,
    target_change: &Change,
    parent: Option<usize>,
    make_err: impl FnOnce(String) -> CliError,
) -> Result<ObjectId, CliError> {
    let parent_count = target_change.parents.len();
    match (parent_count, parent) {
        (0, None) => {
            let empty_id = ObjectId::of_encoded(target_rev_id.alg(), &Tree::empty().encode()?);
            tree_cache.insert(empty_id.clone(), Rc::new(Tree::empty()));
            Ok(empty_id)
        }
        (0, Some(n)) => Err(make_err(format!(
            "revision {rev_hex} is a root revision with no parents; --parent {n} cannot be used"
        ))),
        (1, None) | (1, Some(1)) => {
            let parent_id = target_change
                .parents
                .first()
                .ok_or_else(|| make_err(format!("revision {rev_hex} has no parent")))?;
            Ok(load_change(store, parent_id)?.tree)
        }
        (1, Some(n)) => Err(make_err(format!(
            "--parent {n} is out of range for revision {rev_hex} (it has 1 parent; valid range: 1..=1)"
        ))),
        (count, None) => Err(make_err(format!(
            "revision {rev_hex} is a merge with {count} parents; pass --parent <1..={count}> to choose which parent to reverse against"
        ))),
        (count, Some(n)) => {
            let parent_id = n
                .checked_sub(1)
                .and_then(|idx| target_change.parents.get(idx))
                .ok_or_else(|| {
                    make_err(format!(
                        "--parent {n} is out of range for revision {rev_hex} (it has {count} parents; valid range: 1..={count})"
                    ))
                })?;
            Ok(load_change(store, parent_id)?.tree)
        }
    }
}

/// Replays `old_change` onto `new_parents` with conflict preservation.
pub fn replay_revision(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    old_id: &ObjectId,
    old_change: &Change,
    new_parents: Vec<ObjectId>,
    now: u64,
) -> Result<(ObjectId, Vec<Vec<u8>>), CliError> {
    let (new_id, conflicts, _) =
        replay_revision_with_cache(cache, hash_alg, old_id, old_change, new_parents, now, None)?;
    Ok((new_id, conflicts))
}

/// Replays `old_change` onto `new_parents` with conflict preservation and an
/// optional conflict resolution cache.
#[allow(clippy::type_complexity)]
pub fn replay_revision_with_cache(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    old_id: &ObjectId,
    old_change: &Change,
    new_parents: Vec<ObjectId>,
    now: u64,
    resolution_cache: Option<&ResolutionCache>,
) -> Result<(ObjectId, Vec<Vec<u8>>, Vec<Vec<u8>>), CliError> {
    let old_parent_tree =
        parents_tree(cache, hash_alg, &old_change.parents, ConflictOrigin::Rebase)?.tree;
    let new_parent_res = parents_tree(cache, hash_alg, &new_parents, ConflictOrigin::Rebase)?;
    let (new_tree, conflicts, auto_resolved) = if old_parent_tree == new_parent_res.tree {
        (
            old_change.tree.clone(),
            new_parent_res.conflicts,
            Vec::new(),
        )
    } else {
        let merged = tree_merge::merge_trees_with_resolution_cache(
            cache,
            hash_alg,
            &old_parent_tree,
            &new_parent_res.tree,
            &old_change.tree,
            ConflictOrigin::Rebase,
            resolution_cache,
        )?;
        (merged.tree, merged.conflicts, merged.auto_resolved)
    };

    let new_change = Change {
        id: old_change.id,
        parents: new_parents,
        predecessors: vec![old_id.clone()],
        tree: new_tree,
        description: old_change.description.clone(),
        time: now,
    };
    let new_id = cache.store().put(&new_change.encode()?)?;
    Ok((new_id, conflicts, auto_resolved))
}

#[cfg(test)]
mod tests;
