//! Lazy revset stream planner and incremental `TopoKey` max-heap frontier.
//!
//! Plans forward-walkable revset expressions (`Ancestors`, `All`, `Symbol`,
//! `Range`, `Union`, `Intersect`, `Diff`, `Parents`, and filter predicates)
//! onto a lazy [`TopoKey`] max-heap frontier so `ord log` can stream matching
//! revisions one commit at a time without loading full repository history.
//! Expressions requiring reverse-graph or global visibility (`Descendants`,
//! `Children`, `Heads`, or unsupported combinations) fall back to eager
//! evaluation.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::diff_search::DiffFilter;
use crate::display::utf8_or_escape;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::tree_path::{self, TreeEntry};
use crate::wc::portable::NameFolding;
use crate::wc::tree::TreeCache;

use super::{
    alias_source, current_remote_branches, current_view_from, load_change_cached,
    parse_revset_with_aliases, DateBound, Evaluator, RevsetContext, RevsetExpr,
};

/// Deterministic tie-breaking key for topological ordering of revisions.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct TopoKey {
    /// Revision timestamp in milliseconds since Unix epoch.
    pub time: u64,
    /// Whether this revision is the active working-copy revision.
    pub is_working_copy: bool,
    /// Operation-log position of the creating operation, if known.
    pub op_position: Option<usize>,
    /// Revision `ObjectId` used as the final deterministic tie-breaker.
    pub id: ObjectId,
}

impl Ord for TopoKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.time
            .cmp(&other.time)
            .then_with(|| self.is_working_copy.cmp(&other.is_working_copy))
            .then_with(|| self.op_position.cmp(&other.op_position))
            .then_with(|| self.id.digest().cmp(other.id.digest()))
    }
}

impl PartialOrd for TopoKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Builds a [`TopoKey`] for `id` using cached metadata, operation-log position,
/// and working-copy status.
pub fn make_topo_key(
    id: &ObjectId,
    changes: &HashMap<ObjectId, Change>,
    idx: &OpIndex,
    working_copy: Option<&ObjectId>,
) -> TopoKey {
    TopoKey {
        time: changes.get(id).map_or(0, |c| c.time),
        is_working_copy: working_copy == Some(id),
        op_position: idx.creator(id).map(|op| op.position),
        id: id.clone(),
    }
}

/// Collects all root revisions reachable from `view` and `remotes` (`all()`).
pub(super) fn collect_all_roots(
    view: &View,
    remotes: &BTreeMap<Vec<u8>, ObjectId>,
) -> Vec<ObjectId> {
    let mut roots = Vec::with_capacity(
        view.branches()
            .len()
            .saturating_add(view.tags().len())
            .saturating_add(view.workspaces().len())
            .saturating_add(remotes.len())
            .saturating_add(1),
    );
    for (_, rev) in view.all_working_copies() {
        roots.push(rev.clone());
    }
    for (_, rev) in view.branches() {
        roots.push(rev.clone());
    }
    for (_, rev) in view.tags() {
        roots.push(rev.clone());
    }
    for rev in remotes.values() {
        roots.push(rev.clone());
    }
    roots
}

/// Outcome of planning a log revset query.
pub enum LogStreamPlan<'a> {
    /// Forward-walkable lazy frontier stream.
    Lazy(Box<LazyRevsetStream<'a>>),
    /// Eagerly evaluated set for expressions requiring reverse-graph or global
    /// visibility (`Descendants`, `Children`, `Heads`, etc.).
    Eager(HashSet<ObjectId>),
}

/// One commit step yielded by [`LazyRevsetStream::next_step`].
#[derive(Debug, Clone)]
pub enum StreamStep {
    /// Commit matched the revset expression.
    Matched(ObjectId),
    /// Commit was visited on the frontier but filtered out by a revset predicate;
    /// `parents` lists its non-excluded direct parents so callers can preserve
    /// effective DAG edges.
    Skipped {
        /// Filtered-out revision ID.
        id: ObjectId,
        /// Non-excluded direct parent IDs in `Change.parents` order.
        parents: Vec<ObjectId>,
    },
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct FrontierEntry {
    is_excluded: bool,
    key: TopoKey,
}

impl Ord for FrontierEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key
            .time
            .cmp(&other.key.time)
            .then_with(|| self.key.op_position.cmp(&other.key.op_position))
            .then_with(|| self.is_excluded.cmp(&other.is_excluded))
            .then_with(|| self.key.cmp(&other.key))
    }
}

impl PartialOrd for FrontierEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

enum StreamPredicate {
    Always,
    Description(String),
    Author(String),
    Files(Vec<Vec<u8>>),
    DiffContains {
        filter: DiffFilter,
        path: Option<Vec<Vec<u8>>>,
    },
    After(u64),
    Before(u64),
    Merges,
    Empty,
    Conflicts,
    Agent(Option<String>),
    Mine,
    NotIn(HashSet<ObjectId>),
    And(Box<StreamPredicate>, Box<StreamPredicate>),
    Or(Box<StreamPredicate>, Box<StreamPredicate>),
    Not(Box<StreamPredicate>),
}

impl StreamPredicate {
    fn and(lhs: Self, rhs: Self) -> Self {
        match (lhs, rhs) {
            (Self::Always, other) | (other, Self::Always) => other,
            (l, r) => Self::And(Box::new(l), Box::new(r)),
        }
    }

    fn or(lhs: Self, rhs: Self) -> Self {
        match (lhs, rhs) {
            (Self::Always, _) | (_, Self::Always) => Self::Always,
            (l, r) => Self::Or(Box::new(l), Box::new(r)),
        }
    }

    fn is_always(&self) -> bool {
        matches!(self, Self::Always)
    }
}

struct PlannedExpr {
    roots: Vec<ObjectId>,
    excluded: Vec<ObjectId>,
    walk_ancestors: bool,
    pred: StreamPredicate,
    is_all_universe: bool,
}

/// Incremental `TopoKey` max-heap frontier stream for forward-walkable revsets.
pub struct LazyRevsetStream<'a> {
    store: &'a dyn ObjectStore,
    folding: NameFolding,
    idx: &'a OpIndex,
    working_copy: Option<ObjectId>,
    walk_ancestors: bool,
    predicate: StreamPredicate,
    heap: BinaryHeap<FrontierEntry>,
    discovered_interesting: HashSet<ObjectId>,
    in_heap_interesting: HashSet<ObjectId>,
    excluded: HashSet<ObjectId>,
    pending_expand: Option<Vec<ObjectId>>,
    tree_cache: TreeCache<'a>,
    path_lookup_cache: HashMap<Vec<Vec<u8>>, HashMap<ObjectId, TreeEntry>>,
}

impl std::fmt::Debug for LogStreamPlan<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lazy(stream) => f.debug_tuple("Lazy").field(stream).finish(),
            Self::Eager(set) => f.debug_tuple("Eager").field(&set.len()).finish(),
        }
    }
}

impl std::fmt::Debug for LazyRevsetStream<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LazyRevsetStream")
            .field("walk_ancestors", &self.walk_ancestors)
            .field("in_heap_interesting", &self.in_heap_interesting.len())
            .field("excluded", &self.excluded.len())
            .finish()
    }
}

impl<'a> LazyRevsetStream<'a> {
    fn new(
        store: &'a dyn ObjectStore,
        folding: NameFolding,
        idx: &'a OpIndex,
        working_copy: Option<ObjectId>,
        plan: PlannedExpr,
        changes: &mut HashMap<ObjectId, Change>,
    ) -> Result<Self, CliError> {
        let mut stream = Self {
            store,
            folding,
            idx,
            working_copy,
            walk_ancestors: plan.walk_ancestors,
            predicate: plan.pred,
            heap: BinaryHeap::new(),
            discovered_interesting: HashSet::new(),
            in_heap_interesting: HashSet::new(),
            excluded: HashSet::new(),
            pending_expand: None,
            tree_cache: TreeCache::new(store),
            path_lookup_cache: HashMap::new(),
        };

        for ex in plan.excluded {
            if stream.excluded.insert(ex.clone()) {
                load_change_cached(stream.store, &ex, changes)?;
                let key = make_topo_key(&ex, changes, stream.idx, stream.working_copy.as_ref());
                stream.heap.push(FrontierEntry {
                    is_excluded: true,
                    key,
                });
            }
        }

        for root in plan.roots {
            if !stream.excluded.contains(&root)
                && stream.discovered_interesting.insert(root.clone())
            {
                load_change_cached(stream.store, &root, changes)?;
                let key = make_topo_key(&root, changes, stream.idx, stream.working_copy.as_ref());
                stream.in_heap_interesting.insert(root);
                stream.heap.push(FrontierEntry {
                    is_excluded: false,
                    key,
                });
            }
        }

        Ok(stream)
    }

    /// Returns whether no interesting revisions remain in the frontier.
    pub fn is_exhausted(&self) -> bool {
        self.in_heap_interesting.is_empty()
            && self.pending_expand.as_ref().is_none_or(|parents| {
                parents
                    .iter()
                    .all(|p| self.excluded.contains(p) || self.discovered_interesting.contains(p))
            })
    }

    /// Returns whether `id` has been marked excluded by a range or difference
    /// lower bound (`A..B`, `A..`, or `X ~ ancestors(Y)`).
    pub fn is_excluded(&self, id: &ObjectId) -> bool {
        self.excluded.contains(id)
    }

    fn flush_pending_expand(
        &mut self,
        changes: &mut HashMap<ObjectId, Change>,
    ) -> Result<(), CliError> {
        let Some(parents) = self.pending_expand.take() else {
            return Ok(());
        };
        if !self.walk_ancestors {
            return Ok(());
        }
        for parent in parents {
            if !self.excluded.contains(&parent)
                && self.discovered_interesting.insert(parent.clone())
            {
                load_change_cached(self.store, &parent, changes)?;
                let key = make_topo_key(&parent, changes, self.idx, self.working_copy.as_ref());
                self.in_heap_interesting.insert(parent);
                self.heap.push(FrontierEntry {
                    is_excluded: false,
                    key,
                });
            }
        }
        Ok(())
    }

    /// Advances the frontier by one interesting revision, returning
    /// [`StreamStep::Matched`] if it satisfies the revset predicates,
    /// [`StreamStep::Skipped`] if filtered out, or `None` when exhausted.
    pub fn next_step(
        &mut self,
        ctx: &mut impl RevsetContext,
        changes: &mut HashMap<ObjectId, Change>,
    ) -> Result<Option<StreamStep>, CliError> {
        self.flush_pending_expand(changes)?;
        while !self.in_heap_interesting.is_empty() {
            let Some(entry) = self.heap.pop() else {
                break;
            };
            let id = entry.key.id;

            if entry.is_excluded || self.excluded.contains(&id) {
                self.in_heap_interesting.remove(&id);
                if self.walk_ancestors && !self.in_heap_interesting.is_empty() {
                    let parents = load_change_cached(self.store, &id, changes)?
                        .parents
                        .clone();
                    for parent in parents {
                        if self.excluded.insert(parent.clone()) {
                            self.in_heap_interesting.remove(&parent);
                            load_change_cached(self.store, &parent, changes)?;
                            let key = make_topo_key(
                                &parent,
                                changes,
                                self.idx,
                                self.working_copy.as_ref(),
                            );
                            self.heap.push(FrontierEntry {
                                is_excluded: true,
                                key,
                            });
                        }
                    }
                }
                continue;
            }

            if !self.in_heap_interesting.remove(&id) {
                continue;
            }

            let parents = load_change_cached(self.store, &id, changes)?
                .parents
                .clone();

            if self.eval_predicate(&id, ctx, changes)? {
                if self.walk_ancestors && !parents.is_empty() {
                    self.pending_expand = Some(parents);
                }
                return Ok(Some(StreamStep::Matched(id)));
            }

            let active_parents = if self.walk_ancestors {
                let active: Vec<ObjectId> = parents
                    .iter()
                    .filter(|p| !self.excluded.contains(*p))
                    .cloned()
                    .collect();
                if !parents.is_empty() {
                    self.pending_expand = Some(parents);
                }
                active
            } else {
                Vec::new()
            };
            return Ok(Some(StreamStep::Skipped {
                id,
                parents: active_parents,
            }));
        }
        Ok(None)
    }

    fn eval_predicate(
        &mut self,
        id: &ObjectId,
        ctx: &mut impl RevsetContext,
        changes: &mut HashMap<ObjectId, Change>,
    ) -> Result<bool, CliError> {
        let store = self.store;
        let folding = self.folding;
        eval_predicate_inner(
            &self.predicate,
            id,
            store,
            folding,
            ctx,
            changes,
            &mut self.tree_cache,
            &mut self.path_lookup_cache,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_predicate_inner(
    pred: &StreamPredicate,
    id: &ObjectId,
    store: &dyn ObjectStore,
    folding: NameFolding,
    ctx: &mut impl RevsetContext,
    changes: &mut HashMap<ObjectId, Change>,
    tree_cache: &mut TreeCache<'_>,
    path_lookup_cache: &mut HashMap<Vec<Vec<u8>>, HashMap<ObjectId, TreeEntry>>,
) -> Result<bool, CliError> {
    match pred {
        StreamPredicate::Always => Ok(true),
        StreamPredicate::Description(needle) => {
            let change = load_change_cached(store, id, changes)?;
            Ok(utf8_or_escape(&change.description)
                .to_lowercase()
                .contains(needle))
        }
        StreamPredicate::Author(needle) => {
            let fields = ctx.author_fields(id)?;
            Ok(fields
                .iter()
                .any(|field| field.to_lowercase().contains(needle)))
        }
        StreamPredicate::Files(path_names) => {
            let (tree, parents) = {
                let change = load_change_cached(store, id, changes)?;
                (change.tree.clone(), change.parents.clone())
            };
            let cache = path_lookup_cache.entry(path_names.clone()).or_default();
            let here = cached_lookup(store, &tree, path_names, folding, cache)?;
            if parents.is_empty() {
                return Ok(here.is_some());
            }
            for parent_id in &parents {
                let parent_tree = load_change_cached(store, parent_id, changes)?.tree.clone();
                let before = cached_lookup(store, &parent_tree, path_names, folding, cache)?;
                if here == before {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        StreamPredicate::DiffContains { filter, path } => {
            filter.matches_revision_id(store, id, changes, tree_cache, path.as_slice(), folding)
        }
        StreamPredicate::After(threshold) => {
            let change = load_change_cached(store, id, changes)?;
            Ok(change.time >= *threshold)
        }
        StreamPredicate::Before(threshold) => {
            let change = load_change_cached(store, id, changes)?;
            Ok(change.time < *threshold)
        }
        StreamPredicate::Merges => {
            let change = load_change_cached(store, id, changes)?;
            Ok(change.parents.len() > 1)
        }
        StreamPredicate::Empty => {
            let (tree, parents) = {
                let change = load_change_cached(store, id, changes)?;
                (change.tree.clone(), change.parents.clone())
            };
            if parents.is_empty() {
                let bytes = store.get(&tree)?;
                let decoded = Tree::decode(&bytes).map_err(KernelError::from)?;
                Ok(decoded.entries().is_empty())
            } else {
                for parent_id in &parents {
                    let parent_tree = load_change_cached(store, parent_id, changes)?.tree.clone();
                    if tree == parent_tree {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
        }
        StreamPredicate::Conflicts => {
            let tree = load_change_cached(store, id, changes)?.tree.clone();
            tree_cache.has_conflict(&tree)
        }
        StreamPredicate::Agent(needle) => {
            let Some(fields) = ctx.agent_fields(id)? else {
                return Ok(false);
            };
            Ok(match needle {
                None => true,
                Some(n) => fields.iter().any(|field| field.to_lowercase().contains(n)),
            })
        }
        StreamPredicate::Mine => ctx.is_mine(id),
        StreamPredicate::NotIn(excluded_set) => Ok(!excluded_set.contains(id)),
        StreamPredicate::And(lhs, rhs) => {
            if !eval_predicate_inner(
                lhs,
                id,
                store,
                folding,
                ctx,
                changes,
                tree_cache,
                path_lookup_cache,
            )? {
                return Ok(false);
            }
            eval_predicate_inner(
                rhs,
                id,
                store,
                folding,
                ctx,
                changes,
                tree_cache,
                path_lookup_cache,
            )
        }
        StreamPredicate::Or(lhs, rhs) => {
            if eval_predicate_inner(
                lhs,
                id,
                store,
                folding,
                ctx,
                changes,
                tree_cache,
                path_lookup_cache,
            )? {
                return Ok(true);
            }
            eval_predicate_inner(
                rhs,
                id,
                store,
                folding,
                ctx,
                changes,
                tree_cache,
                path_lookup_cache,
            )
        }
        StreamPredicate::Not(inner) => Ok(!eval_predicate_inner(
            inner,
            id,
            store,
            folding,
            ctx,
            changes,
            tree_cache,
            path_lookup_cache,
        )?),
    }
}

fn cached_lookup(
    store: &dyn ObjectStore,
    root: &ObjectId,
    names: &[Vec<u8>],
    folding: NameFolding,
    cache: &mut HashMap<ObjectId, TreeEntry>,
) -> Result<TreeEntry, CliError> {
    if let Some(entry) = cache.get(root) {
        return Ok(entry.clone());
    }
    let entry = tree_path::lookup_in_store(store, root, names, folding)?;
    cache.insert(root.clone(), entry.clone());
    Ok(entry)
}

struct StreamPlanner<'a, 'r, 'b> {
    store: &'a dyn ObjectStore,
    hash: pqvcs_kernel::hash::HashAlgorithm,
    workspace_name: &'a [u8],
    idx: &'a OpIndex,
    view: Option<&'a View>,
    remotes: &'r mut alias_source::RemoteBranchSource<'b>,
    aliases: &'a BTreeMap<String, String>,
    now_ms: u64,
}

impl StreamPlanner<'_, '_, '_> {
    fn all_roots(&mut self) -> Result<Vec<ObjectId>, CliError> {
        self.view.map_or(Ok(Vec::new()), |v| {
            Ok(collect_all_roots(v, self.remotes.get_or_load()?))
        })
    }

    fn resolve_symbol(
        &mut self,
        sym: &str,
        changes: &mut HashMap<ObjectId, Change>,
    ) -> Result<ObjectId, CliError> {
        let mut seen = BTreeSet::new();
        let mut aliases = alias_source::AliasSource::from_map(self.aliases);
        let resolved = alias_source::resolve_with_aliases_cached(
            self.store,
            self.hash,
            self.workspace_name,
            self.idx,
            self.view,
            self.remotes,
            sym,
            &mut aliases,
            &mut seen,
            0,
            changes,
        )?;
        Ok(resolved.id)
    }

    fn try_plan(
        &mut self,
        expr: &RevsetExpr,
        changes: &mut HashMap<ObjectId, Change>,
    ) -> Result<Option<PlannedExpr>, CliError> {
        match expr {
            RevsetExpr::Symbol(sym) => {
                let id = self.resolve_symbol(sym, changes)?;
                Ok(Some(PlannedExpr {
                    roots: vec![id],
                    excluded: Vec::new(),
                    walk_ancestors: false,
                    pred: StreamPredicate::Always,
                    is_all_universe: false,
                }))
            }
            RevsetExpr::All => Ok(Some(PlannedExpr {
                roots: self.all_roots()?,
                excluded: Vec::new(),
                walk_ancestors: true,
                pred: StreamPredicate::Always,
                is_all_universe: true,
            })),
            RevsetExpr::Ancestors(inner) => {
                let Some(sub) = self.try_plan(inner, changes)? else {
                    return Ok(None);
                };
                if sub.excluded.is_empty() && sub.pred.is_always() {
                    Ok(Some(PlannedExpr {
                        roots: sub.roots,
                        excluded: Vec::new(),
                        walk_ancestors: true,
                        pred: StreamPredicate::Always,
                        is_all_universe: sub.is_all_universe,
                    }))
                } else {
                    Ok(None)
                }
            }
            RevsetExpr::Parents(inner) => {
                let Some(sub) = self.try_plan(inner, changes)? else {
                    return Ok(None);
                };
                if !sub.walk_ancestors && sub.excluded.is_empty() && sub.pred.is_always() {
                    let mut parents = Vec::new();
                    for root in sub.roots {
                        let ps = load_change_cached(self.store, &root, changes)?
                            .parents
                            .clone();
                        parents.extend(ps);
                    }
                    Ok(Some(PlannedExpr {
                        roots: parents,
                        excluded: Vec::new(),
                        walk_ancestors: false,
                        pred: StreamPredicate::Always,
                        is_all_universe: false,
                    }))
                } else {
                    Ok(None)
                }
            }
            RevsetExpr::Range { from, to } => {
                let (upper_roots, upper_is_all) = match to {
                    None => (self.all_roots()?, true),
                    Some(sub) => {
                        let Some(planned) = self.try_plan(sub, changes)? else {
                            return Ok(None);
                        };
                        if planned.excluded.is_empty() && planned.pred.is_always() {
                            (planned.roots, planned.is_all_universe)
                        } else {
                            return Ok(None);
                        }
                    }
                };
                let lower_roots = match from {
                    None => Vec::new(),
                    Some(sub) => {
                        let Some(planned) = self.try_plan(sub, changes)? else {
                            return Ok(None);
                        };
                        if planned.excluded.is_empty() && planned.pred.is_always() {
                            planned.roots
                        } else {
                            return Ok(None);
                        }
                    }
                };
                let is_all_universe = upper_is_all && lower_roots.is_empty();
                Ok(Some(PlannedExpr {
                    roots: upper_roots,
                    excluded: lower_roots,
                    walk_ancestors: true,
                    pred: StreamPredicate::Always,
                    is_all_universe,
                }))
            }
            RevsetExpr::Description(q) => Ok(Some(
                self.all_with(StreamPredicate::Description(q.to_lowercase()))?,
            )),
            RevsetExpr::Author(q) => Ok(Some(
                self.all_with(StreamPredicate::Author(q.to_lowercase()))?,
            )),
            RevsetExpr::Files(path) => {
                Ok(Some(self.all_with(StreamPredicate::Files(path.clone()))?))
            }
            RevsetExpr::DiffContains { pattern, path } => {
                let filter = DiffFilter::from_regex(pattern)?;
                Ok(Some(self.all_with(StreamPredicate::DiffContains {
                    filter,
                    path: path.clone(),
                })?))
            }
            RevsetExpr::After(spec) => {
                let threshold = spec.to_millis(self.now_ms, DateBound::Start);
                Ok(Some(self.all_with(StreamPredicate::After(threshold))?))
            }
            RevsetExpr::Before(spec) => {
                let threshold = spec.to_millis(self.now_ms, DateBound::Start);
                Ok(Some(self.all_with(StreamPredicate::Before(threshold))?))
            }
            RevsetExpr::Merges => Ok(Some(self.all_with(StreamPredicate::Merges)?)),
            RevsetExpr::Empty => Ok(Some(self.all_with(StreamPredicate::Empty)?)),
            RevsetExpr::Conflicts => Ok(Some(self.all_with(StreamPredicate::Conflicts)?)),
            RevsetExpr::Agent(q) => Ok(Some(
                self.all_with(StreamPredicate::Agent(q.as_ref().map(|s| s.to_lowercase())))?,
            )),
            RevsetExpr::Mine => Ok(Some(self.all_with(StreamPredicate::Mine)?)),
            RevsetExpr::Union(lhs, rhs) => {
                let (Some(mut left), Some(right)) =
                    (self.try_plan(lhs, changes)?, self.try_plan(rhs, changes)?)
                else {
                    return Ok(None);
                };
                if left.walk_ancestors == right.walk_ancestors
                    && left.excluded.is_empty()
                    && right.excluded.is_empty()
                    && left.pred.is_always()
                    && right.pred.is_always()
                {
                    left.roots.extend(right.roots);
                    left.is_all_universe = left.is_all_universe || right.is_all_universe;
                    Ok(Some(left))
                } else if left.is_all_universe && right.is_all_universe {
                    left.pred = StreamPredicate::or(left.pred, right.pred);
                    Ok(Some(left))
                } else {
                    Ok(None)
                }
            }
            RevsetExpr::Intersect(lhs, rhs) => {
                let (Some(mut left), Some(mut right)) =
                    (self.try_plan(lhs, changes)?, self.try_plan(rhs, changes)?)
                else {
                    return Ok(None);
                };
                if right.is_all_universe {
                    left.pred = StreamPredicate::and(left.pred, right.pred);
                    Ok(Some(left))
                } else if left.is_all_universe {
                    right.pred = StreamPredicate::and(left.pred, right.pred);
                    Ok(Some(right))
                } else {
                    Ok(None)
                }
            }
            RevsetExpr::Diff(lhs, rhs) => {
                let (Some(mut left), Some(right)) =
                    (self.try_plan(lhs, changes)?, self.try_plan(rhs, changes)?)
                else {
                    return Ok(None);
                };
                if right.is_all_universe {
                    left.pred =
                        StreamPredicate::and(left.pred, StreamPredicate::Not(Box::new(right.pred)));
                    Ok(Some(left))
                } else if right.walk_ancestors
                    && right.excluded.is_empty()
                    && right.pred.is_always()
                {
                    left.excluded.extend(right.roots);
                    left.is_all_universe = false;
                    Ok(Some(left))
                } else if !right.walk_ancestors
                    && right.excluded.is_empty()
                    && right.pred.is_always()
                {
                    let excluded_set: HashSet<ObjectId> = right.roots.into_iter().collect();
                    left.pred =
                        StreamPredicate::and(left.pred, StreamPredicate::NotIn(excluded_set));
                    left.is_all_universe = false;
                    Ok(Some(left))
                } else {
                    Ok(None)
                }
            }
            RevsetExpr::Descendants(_)
            | RevsetExpr::Children(_)
            | RevsetExpr::Heads(_)
            | RevsetExpr::Roots(_)
            | RevsetExpr::ForkPoint(_)
            | RevsetExpr::WorkingCopies
            | RevsetExpr::Trunk
            | RevsetExpr::Mutable
            | RevsetExpr::Immutable
            | RevsetExpr::Bookmarks(_)
            | RevsetExpr::DagRange { .. } => Ok(None),
        }
    }

    fn all_with(&mut self, pred: StreamPredicate) -> Result<PlannedExpr, CliError> {
        Ok(PlannedExpr {
            roots: self.all_roots()?,
            excluded: Vec::new(),
            walk_ancestors: true,
            pred,
            is_all_universe: true,
        })
    }
}

/// Plans a `ord log` revision query into either a lazy [`TopoKey`] frontier
/// stream or an eager [`HashSet`] fallback for reverse-graph / global-visibility
/// expressions (`Descendants`, `Children`, `Heads`, etc.).
///
/// - `all == false, expr == None`: lazy ancestor stream from the workspace's
///   active working copy `@`.
/// - `all == true, expr == None`: lazy ancestor stream from all reachable roots.
/// - `expr == Some(raw)`: parses `raw` (expanding a bare top-level `Symbol` to
///   `Ancestors(Symbol)` to match [`super::resolve_log_set_cached`]), unions
///   with `All` when `all == true`, and plans lazily whenever possible.
#[allow(clippy::too_many_arguments)]
pub fn plan_log_stream<'a>(
    repo: &Repo,
    store: &'a dyn ObjectStore,
    idx: &'a OpIndex,
    view: Option<&View>,
    all: bool,
    expr: Option<&str>,
    aliases: &BTreeMap<String, String>,
    ctx: &mut impl RevsetContext,
    changes: &mut HashMap<ObjectId, Change>,
) -> Result<LogStreamPlan<'a>, CliError> {
    let working_copy = match view {
        Some(v) => Some(repo.workspace_working_copy(v)?.clone()),
        None => None,
    };

    if expr.is_none() {
        let Some(view) = view else {
            return Ok(LogStreamPlan::Lazy(Box::new(LazyRevsetStream::new(
                store,
                repo.config().name_folding(),
                idx,
                working_copy,
                PlannedExpr {
                    roots: Vec::new(),
                    excluded: Vec::new(),
                    walk_ancestors: true,
                    pred: StreamPredicate::Always,
                    is_all_universe: false,
                },
                changes,
            )?)));
        };
        let roots = if all {
            let remotes = current_remote_branches(repo, store, idx)?;
            collect_all_roots(view, &remotes)
        } else {
            working_copy.iter().cloned().collect()
        };
        let stream = LazyRevsetStream::new(
            store,
            repo.config().name_folding(),
            idx,
            working_copy,
            PlannedExpr {
                roots,
                excluded: Vec::new(),
                walk_ancestors: true,
                pred: StreamPredicate::Always,
                is_all_universe: all,
            },
            changes,
        )?;
        return Ok(LogStreamPlan::Lazy(Box::new(stream)));
    }

    let raw_expr = expr.unwrap_or_default();
    let owned_view = if view.is_none() {
        current_view_from(store, idx)?
    } else {
        None
    };
    let view = view.or(owned_view.as_ref());
    let mut remotes = alias_source::RemoteBranchSource::lazy(repo, store, idx);
    let mut seen = BTreeSet::new();
    let ast = parse_revset_with_aliases(raw_expr, view, &mut remotes, aliases, &mut seen, 0)?;
    let log_ast = match ast {
        RevsetExpr::Symbol(sym) => RevsetExpr::Ancestors(Box::new(RevsetExpr::Symbol(sym))),
        other => other,
    };
    let combined = if all {
        RevsetExpr::Union(Box::new(RevsetExpr::All), Box::new(log_ast))
    } else {
        log_ast
    };

    let now_ms = SystemClock.now();
    let mut planner = StreamPlanner {
        store,
        hash: repo.config().hash,
        workspace_name: repo.workspace_name().as_bytes(),
        idx,
        view,
        remotes: &mut remotes,
        aliases,
        now_ms,
    };
    if let Some(planned) = planner.try_plan(&combined, changes)? {
        let stream = LazyRevsetStream::new(
            store,
            repo.config().name_folding(),
            idx,
            working_copy,
            planned,
            changes,
        )?;
        return Ok(LogStreamPlan::Lazy(Box::new(stream)));
    }

    let revset_prefs = super::RevsetPrefs::load_if_needed(repo.dir(), &combined)?;
    let mut eval = Evaluator {
        store,
        hash: repo.config().hash,
        folding: repo.config().name_folding(),
        workspace_name: repo.workspace_name().as_bytes(),
        idx,
        view,
        remotes: &mut remotes,
        ctx,
        aliases,
        revset_prefs,
        config_depth: 0,
        all_cache: None,
        changes,
        children_cache: None,
        now_ms,
    };
    let set = eval.eval(&combined)?;
    Ok(LogStreamPlan::Eager(set))
}
