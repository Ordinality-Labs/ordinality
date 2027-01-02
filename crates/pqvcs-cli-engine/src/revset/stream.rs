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

use pqvcs_cli_core::commit_graph::{AncestorFrontier, CommitGraphCache};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::display::utf8_or_escape;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::tree_path::{self, TreeEntry};
use crate::wc::portable::NameFolding;
use crate::wc::tree::TreeCache;

use super::stream_planner::{PlannedExpr, StreamPlanner, StreamPredicate};
use super::{
    alias_source, current_remote_branches, current_view_from, load_change_cached,
    parse_revset_with_aliases, Evaluator, RevsetContext, RevsetExpr,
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

/// Incremental `TopoKey` max-heap frontier stream for forward-walkable revsets.
pub struct LazyRevsetStream<'a> {
    store: &'a dyn ObjectStore,
    folding: NameFolding,
    idx: &'a OpIndex,
    working_copy: Option<ObjectId>,
    walk_ancestors: bool,
    predicate: StreamPredicate,
    heap: BinaryHeap<TopoKey>,
    discovered_interesting: HashSet<ObjectId>,
    in_heap_interesting: HashSet<ObjectId>,
    excluded: HashSet<ObjectId>,
    excluded_frontier: Option<AncestorFrontier>,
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
        repo: &Repo,
        store: &'a dyn ObjectStore,
        folding: NameFolding,
        idx: &'a OpIndex,
        working_copy: Option<ObjectId>,
        plan: PlannedExpr,
        changes: &mut HashMap<ObjectId, Change>,
    ) -> Result<Self, CliError> {
        let excluded_frontier = if plan.excluded.is_empty() {
            None
        } else {
            let graph = CommitGraphCache::load(repo);
            Some(AncestorFrontier::new(
                graph,
                store,
                plan.excluded.iter().cloned(),
                Some(changes),
            )?)
        };

        let tree_cache = if plan.pred.contains_conflicts() {
            TreeCache::with_local_stats(store, repo)
        } else {
            TreeCache::new(store)
        };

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
            excluded: plan.excluded.into_iter().collect(),
            excluded_frontier,
            pending_expand: None,
            tree_cache,
            path_lookup_cache: HashMap::new(),
        };

        for root in plan.roots {
            if !stream.check_excluded(&root) && stream.discovered_interesting.insert(root.clone()) {
                load_change_cached(stream.store, &root, changes)?;
                let key = make_topo_key(&root, changes, stream.idx, stream.working_copy.as_ref());
                stream.in_heap_interesting.insert(root);
                stream.heap.push(key);
            }
        }

        Ok(stream)
    }

    fn check_excluded(&mut self, id: &ObjectId) -> bool {
        if self.excluded.contains(id) {
            return true;
        }
        if let Some(frontier) = self.excluded_frontier.as_mut()
            && frontier.contains(id)
        {
            self.excluded.insert(id.clone());
            return true;
        }
        false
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

    #[cfg(test)]
    pub(super) fn has_cached_clean_tree(&mut self, tree_id: &ObjectId) -> bool {
        self.tree_cache
            .cached_clean_subtree_stats(tree_id)
            .is_some()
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
            if !self.check_excluded(&parent) && self.discovered_interesting.insert(parent.clone()) {
                load_change_cached(self.store, &parent, changes)?;
                let key = make_topo_key(&parent, changes, self.idx, self.working_copy.as_ref());
                self.in_heap_interesting.insert(parent);
                self.heap.push(key);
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
            let Some(key) = self.heap.pop() else {
                break;
            };
            let id = key.id;

            if !self.in_heap_interesting.remove(&id) {
                continue;
            }

            let parents = load_change_cached(self.store, &id, changes)?
                .parents
                .clone();

            let active_parents: Vec<ObjectId> = if self.walk_ancestors {
                parents
                    .into_iter()
                    .filter(|p| !self.check_excluded(p))
                    .collect()
            } else {
                Vec::new()
            };

            if self.eval_predicate(&id, ctx, changes)? {
                if !active_parents.is_empty() {
                    self.pending_expand = Some(active_parents);
                }
                return Ok(Some(StreamStep::Matched(id)));
            }

            if !active_parents.is_empty() {
                self.pending_expand = Some(active_parents.clone());
            }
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
                repo,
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
            repo,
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
    let revset_prefs = super::RevsetPrefs::load_if_needed(repo.dir(), &combined)?;
    let mut planner = StreamPlanner {
        store,
        hash: repo.config().hash,
        workspace_name: repo.workspace_name().as_bytes(),
        idx,
        view,
        remotes: &mut remotes,
        aliases,
        revset_prefs: &revset_prefs,
        now_ms,
    };
    if let Some(planned) = planner.try_plan(&combined, changes)? {
        let stream = LazyRevsetStream::new(
            repo,
            store,
            repo.config().name_folding(),
            idx,
            working_copy,
            planned,
            changes,
        )?;
        return Ok(LogStreamPlan::Lazy(Box::new(stream)));
    }

    let mut eval = Evaluator {
        repo,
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
        commit_graph: None,
        now_ms,
    };
    let set = eval.eval(&combined)?;
    Ok(LogStreamPlan::Eager(set))
}
