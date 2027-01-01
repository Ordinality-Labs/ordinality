//! Splice placement (`--insert-after` / `-A` and `--insert-before` / `-B`)
//! for `ord rebase`.
//!
//! Computes the target parent DAG for all affected revisions (moved revisions,
//! extracted descendants in `-r` mode, and reparented anchor children and
//! their descendants), validates acyclicity via topological sort on the target
//! parent graph, and replays every affected revision once with conflict
//! preservation.

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap, HashSet};

use pqvcs_cli_engine::commands::integrate::{
    children_above_min_generation_in_repo_cached, descendants_of,
};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;

use super::super::integrate::{
    dedup_preserving_order, ensure_no_existing_conflicts, load_change, resolve_single, rev_prefix,
};
use super::{build_rebase_plan, replay_revision_with_cache, RebaseArgs, RebasePlan};
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::revset;
use crate::wc::tree::TreeCache;
use pqvcs_cli_wc::wc::resolution_cache::open_resolution_cache_if_enabled;

/// `(affected_revisions, target_parents_map)` for a splice rewrite.
type SpliceGraph = (HashSet<ObjectId>, HashMap<ObjectId, Vec<ObjectId>>);

/// Splice anchor placement relative to a target revision.
pub(super) enum SplicePlacement {
    /// Insert moved revisions immediately after `anchor`, reparenting
    /// `anchor`'s existing children onto the moved tip(s).
    After(ObjectId),
    /// Insert moved revisions immediately before `anchor` (onto `anchor`'s
    /// parents) and reparent `anchor` onto the moved tip(s).
    Before(ObjectId),
}

impl SplicePlacement {
    fn anchor(&self) -> &ObjectId {
        match self {
            Self::After(id) | Self::Before(id) => id,
        }
    }

    fn preposition(&self) -> &'static str {
        match self {
            Self::After(_) => "after",
            Self::Before(_) => "before",
        }
    }
}

/// Computes a splice rebase plan for `--insert-after` or `--insert-before`.
pub(super) fn compute_splice_rebase(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &RebaseArgs,
    placement: SplicePlacement,
) -> Result<Option<RebasePlan>, CliError> {
    let hash_alg = repo.config().hash;
    let active_wc = repo.workspace_working_copy(view)?;
    let anchor = placement.anchor().clone();
    let anchor_change = load_change(store, &anchor)?;

    let mut cache = TreeCache::new(store);
    cache.load_local_stats(repo);

    ensure_no_existing_conflicts(
        &mut cache,
        &anchor,
        &anchor_change,
        active_wc,
        "rebase onto",
    )?;
    if matches!(placement, SplicePlacement::Before(_)) {
        for parent_id in &anchor_change.parents {
            let parent_change = load_change(store, parent_id)?;
            ensure_no_existing_conflicts(
                &mut cache,
                parent_id,
                &parent_change,
                active_wc,
                "rebase onto",
            )?;
        }
    }

    let mut changes: HashMap<ObjectId, Change> = HashMap::new();
    let (affected, new_parents) = if let Some(rev_expr) = args.revision.as_deref() {
        let target = resolve_single(repo, store, idx, view, rev_expr)?;
        let children = children_above_min_generation_in_repo_cached(
            repo,
            store,
            view,
            [&target, &anchor],
            &mut changes,
        )?;
        plan_single_rev_splice(store, &children, target, &placement)?
    } else if let Some(src_expr) = args.source.as_deref() {
        let source = resolve_single(repo, store, idx, view, src_expr)?;
        let children = children_above_min_generation_in_repo_cached(
            repo,
            store,
            view,
            [&source, &anchor],
            &mut changes,
        )?;
        let mut moved = descendants_of([source.clone()], &children);
        moved.insert(source.clone());
        let mut roots = HashSet::new();
        roots.insert(source.clone());
        plan_subtree_splice(store, &children, &source, moved, roots, &placement)?
    } else {
        let branch_expr = args.branch.as_deref().unwrap_or("@");
        let branch_rev = resolve_single(repo, store, idx, view, branch_expr)?;
        let dest_parents = match &placement {
            SplicePlacement::After(a) => vec![a.clone()],
            SplicePlacement::Before(_) => anchor_change.parents.clone(),
        };
        let dest_ancestors = if dest_parents.is_empty() {
            HashSet::new()
        } else {
            revset::ancestors_of_with(store, dest_parents)?
        };
        let branch_ancestors = revset::ancestors_of_with(store, [branch_rev.clone()])?;
        let branch_only: HashSet<ObjectId> = branch_ancestors
            .difference(&dest_ancestors)
            .cloned()
            .collect();
        if branch_only.is_empty() {
            return Ok(None);
        }

        let mut roots = HashSet::new();
        for rev_id in &branch_only {
            let change = load_change(store, rev_id)?;
            if !change.parents.iter().any(|p| branch_only.contains(p)) {
                roots.insert(rev_id.clone());
            }
        }
        let children = children_above_min_generation_in_repo_cached(
            repo,
            store,
            view,
            roots.iter().chain(std::iter::once(&anchor)),
            &mut changes,
        )?;
        let mut moved = descendants_of(roots.iter().cloned(), &children);
        moved.extend(branch_only);
        plan_subtree_splice(store, &children, &branch_rev, moved, roots, &placement)?
    };

    if affected.is_empty() {
        return Ok(None);
    }

    let order = topo_sort_by_parents(&affected, |rev| {
        new_parents.get(rev).cloned().unwrap_or_default()
    })
    .ok_or_else(|| {
        CliError::Integrate("splice rebase would create a cycle in the revision graph".to_owned())
    })?;

    for rev_id in &order {
        let change = load_change(store, rev_id)?;
        ensure_no_existing_conflicts(&mut cache, rev_id, &change, active_wc, "rebase")?;
    }

    let now = SystemClock.now();
    let res_cache = open_resolution_cache_if_enabled(repo.dir(), args.no_reuse_resolutions);
    let mut rewritten: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut created: Vec<ObjectId> = Vec::new();
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();
    let mut auto_resolved_paths: Vec<Vec<u8>> = Vec::new();

    for rev_id in order {
        let change = load_change(store, &rev_id)?;
        let planned_parents = new_parents.get(&rev_id).cloned().unwrap_or_default();
        let mapped_parents = dedup_preserving_order(
            planned_parents
                .into_iter()
                .map(|p| rewritten.get(&p).cloned().unwrap_or(p))
                .collect(),
        );
        let (new_id, conflicts, auto_resolved) = replay_revision_with_cache(
            &mut cache,
            hash_alg,
            &rev_id,
            &change,
            mapped_parents,
            now,
            res_cache.as_ref(),
        )?;
        rewritten.insert(rev_id, new_id.clone());
        created.push(new_id.clone());
        if !conflicts.is_empty() {
            conflicted_revs.push((new_id, conflicts));
        }
        auto_resolved_paths.extend(auto_resolved);
    }

    auto_resolved_paths.sort();
    auto_resolved_paths.dedup();
    if !args.dry_run {
        cache.persist_local_stats(repo);
    }
    build_rebase_plan(
        repo,
        store,
        view,
        &rewritten,
        created,
        conflicted_revs,
        auto_resolved_paths,
    )
}

fn plan_single_rev_splice(
    store: &dyn ObjectStore,
    children: &HashMap<ObjectId, Vec<ObjectId>>,
    target: ObjectId,
    placement: &SplicePlacement,
) -> Result<SpliceGraph, CliError> {
    let anchor = placement.anchor();
    if target == *anchor {
        return Err(CliError::Integrate(format!(
            "cannot splice revision {} {} itself",
            rev_prefix(&target),
            placement.preposition(),
        )));
    }

    let target_change = load_change(store, &target)?;
    let target_descendants = descendants_of([target.clone()], children);
    let moved_tips = vec![target.clone()];

    let mut affected: HashSet<ObjectId> = target_descendants;
    affected.insert(target.clone());

    let mut new_parents: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();

    match placement {
        SplicePlacement::After(after_id) => {
            let reparented_children: HashSet<ObjectId> = children
                .get(after_id)
                .into_iter()
                .flatten()
                .filter(|c| **c != target)
                .cloned()
                .collect();
            let reparented_descendants =
                descendants_of(reparented_children.iter().cloned(), children);
            affected.extend(reparented_children.iter().cloned());
            affected.extend(reparented_descendants);

            for rev_id in &affected {
                if *rev_id == target {
                    new_parents.insert(target.clone(), vec![after_id.clone()]);
                } else {
                    let change = load_change(store, rev_id)?;
                    let mut parents = Vec::new();
                    for p in &change.parents {
                        if *p == target {
                            parents.extend(target_change.parents.iter().cloned());
                        } else if reparented_children.contains(rev_id) && p == after_id {
                            parents.extend(moved_tips.iter().cloned());
                        } else {
                            parents.push(p.clone());
                        }
                    }
                    new_parents.insert(rev_id.clone(), dedup_preserving_order(parents));
                }
            }
        }
        SplicePlacement::Before(before_id) => {
            let before_change = load_change(store, before_id)?;
            let before_descendants = descendants_of([before_id.clone()], children);
            affected.insert(before_id.clone());
            affected.extend(before_descendants);

            // `target` takes `before_id`'s original parents (substituting
            // `target`'s own parents if `target` was one of them).
            let mut target_new_parents = Vec::new();
            for p in &before_change.parents {
                if *p == target {
                    target_new_parents.extend(target_change.parents.iter().cloned());
                } else {
                    target_new_parents.push(p.clone());
                }
            }
            let target_new_parents = dedup_preserving_order(target_new_parents);

            for rev_id in &affected {
                if *rev_id == target {
                    new_parents.insert(target.clone(), target_new_parents.clone());
                } else if rev_id == before_id {
                    new_parents.insert(before_id.clone(), moved_tips.clone());
                } else {
                    let change = load_change(store, rev_id)?;
                    let mut parents = Vec::new();
                    for p in &change.parents {
                        if *p == target {
                            parents.extend(target_change.parents.iter().cloned());
                        } else {
                            parents.push(p.clone());
                        }
                    }
                    new_parents.insert(rev_id.clone(), dedup_preserving_order(parents));
                }
            }
        }
    }

    Ok((affected, new_parents))
}

fn plan_subtree_splice(
    store: &dyn ObjectStore,
    children: &HashMap<ObjectId, Vec<ObjectId>>,
    label_rev: &ObjectId,
    moved: HashSet<ObjectId>,
    roots: HashSet<ObjectId>,
    placement: &SplicePlacement,
) -> Result<SpliceGraph, CliError> {
    let anchor = placement.anchor();
    if moved.contains(anchor) {
        return Err(if anchor == label_rev {
            CliError::Integrate(format!(
                "cannot splice revision {} {} itself",
                rev_prefix(label_rev),
                placement.preposition(),
            ))
        } else {
            CliError::Integrate(format!(
                "cannot splice revision {} {} its descendant {}",
                rev_prefix(label_rev),
                placement.preposition(),
                rev_prefix(anchor),
            ))
        });
    }

    let moved_tips = subtree_tips(&moved, children);
    let mut affected: HashSet<ObjectId> = moved.clone();
    let mut new_parents: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();

    match placement {
        SplicePlacement::After(after_id) => {
            let reparented_children: HashSet<ObjectId> = children
                .get(after_id)
                .into_iter()
                .flatten()
                .filter(|c| !moved.contains(*c))
                .cloned()
                .collect();
            let reparented_descendants =
                descendants_of(reparented_children.iter().cloned(), children);
            affected.extend(reparented_children.iter().cloned());
            for desc in reparented_descendants {
                if !moved.contains(&desc) {
                    affected.insert(desc);
                }
            }

            for rev_id in &affected {
                if roots.contains(rev_id) {
                    new_parents.insert(rev_id.clone(), vec![after_id.clone()]);
                } else if moved.contains(rev_id) {
                    let change = load_change(store, rev_id)?;
                    new_parents.insert(rev_id.clone(), change.parents);
                } else {
                    let change = load_change(store, rev_id)?;
                    let mut parents = Vec::new();
                    for p in &change.parents {
                        if reparented_children.contains(rev_id) && p == after_id {
                            parents.extend(moved_tips.iter().cloned());
                        } else {
                            parents.push(p.clone());
                        }
                    }
                    new_parents.insert(rev_id.clone(), dedup_preserving_order(parents));
                }
            }
        }
        SplicePlacement::Before(before_id) => {
            let before_change = load_change(store, before_id)?;
            for p in &before_change.parents {
                if moved.contains(p) {
                    return Err(CliError::Integrate(format!(
                        "cannot splice revision {} before {} because its parent {} is in the moved set",
                        rev_prefix(label_rev),
                        rev_prefix(before_id),
                        rev_prefix(p),
                    )));
                }
            }

            let before_descendants = descendants_of([before_id.clone()], children);
            affected.insert(before_id.clone());
            for desc in before_descendants {
                if !moved.contains(&desc) {
                    affected.insert(desc);
                }
            }

            for rev_id in &affected {
                if roots.contains(rev_id) {
                    new_parents.insert(rev_id.clone(), before_change.parents.clone());
                } else if rev_id == before_id {
                    new_parents.insert(before_id.clone(), moved_tips.clone());
                } else {
                    let change = load_change(store, rev_id)?;
                    new_parents.insert(rev_id.clone(), change.parents);
                }
            }
        }
    }

    Ok((affected, new_parents))
}

/// Returns the leaf (tip) revisions of `moved` — those with no child inside
/// `moved` — in deterministic digest order.
fn subtree_tips(
    moved: &HashSet<ObjectId>,
    children: &HashMap<ObjectId, Vec<ObjectId>>,
) -> Vec<ObjectId> {
    let mut tips: Vec<ObjectId> = moved
        .iter()
        .filter(|rev| {
            children
                .get(*rev)
                .is_none_or(|kids| !kids.iter().any(|k| moved.contains(k)))
        })
        .cloned()
        .collect();
    tips.sort_by(|a, b| a.digest().cmp(b.digest()));
    tips
}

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

/// Topologically sorts `revs` (parents before children) using `parents_of`,
/// returning `None` if the induced subgraph contains a cycle.
fn topo_sort_by_parents<F>(revs: &HashSet<ObjectId>, mut parents_of: F) -> Option<Vec<ObjectId>>
where
    F: FnMut(&ObjectId) -> Vec<ObjectId>,
{
    let mut indegree: HashMap<ObjectId, usize> = HashMap::with_capacity(revs.len());
    let mut forward: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    for rev in revs {
        indegree.entry(rev.clone()).or_insert(0);
        for parent in parents_of(rev) {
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
        .map(|(rev, _)| Reverse(DigestOrder(rev.clone())))
        .collect();

    let mut order = Vec::with_capacity(revs.len());
    while let Some(Reverse(DigestOrder(rev))) = ready.pop() {
        if let Some(kids) = forward.get(&rev) {
            for kid in kids {
                if let Some(deg) = indegree.get_mut(kid) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.push(Reverse(DigestOrder(kid.clone())));
                    }
                }
            }
        }
        order.push(rev);
    }

    (order.len() == revs.len()).then_some(order)
}
