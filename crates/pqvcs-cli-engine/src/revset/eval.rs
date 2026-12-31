//! each call; add a Change_ID index to [`OpIndex`] if that shows in timings.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::diff_search::DiffFilter;
use crate::display::utf8_or_escape;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::tree_path::{self, TreeEntry};
use crate::wc::tree::TreeCache;

use super::ancestors::ancestors_of_cached;
use super::date::DateBound;
use super::parity::RevsetPrefs;
use super::{alias_source, parity};
use super::{all_reachable_with_remotes_cached, load_change_cached, RevsetContext, RevsetExpr};

pub(super) struct Evaluator<'a, 'r, 'b, C: RevsetContext> {
    pub(super) repo: &'a Repo,
    pub(super) store: &'a dyn ObjectStore,
    pub(super) hash: HashAlgorithm,
    pub(super) folding: crate::wc::portable::NameFolding,
    pub(super) workspace_name: &'a [u8],
    pub(super) idx: &'a OpIndex,
    pub(super) view: Option<&'a View>,
    pub(super) remotes: &'r mut alias_source::RemoteBranchSource<'b>,
    pub(super) ctx: &'a mut C,
    pub(super) aliases: &'a BTreeMap<String, String>,
    pub(super) revset_prefs: RevsetPrefs,
    pub(super) config_depth: usize,
    pub(super) all_cache: Option<HashSet<ObjectId>>,
    pub(super) changes: &'a mut HashMap<ObjectId, Change>,
    pub(super) children_cache: Option<HashMap<ObjectId, Vec<ObjectId>>>,
    pub(super) commit_graph: Option<pqvcs_cli_core::commit_graph::CommitGraphCache>,
    pub(super) now_ms: u64,
}

impl<C: RevsetContext> Evaluator<'_, '_, '_, C> {
    pub(super) fn all(&mut self) -> Result<HashSet<ObjectId>, CliError> {
        if let Some(cached) = &self.all_cache {
            return Ok(cached.clone());
        }
        let remotes = self.remotes.get_or_load()?;
        let set = all_reachable_with_remotes_cached(self.store, self.view, remotes, self.changes)?;
        self.all_cache = Some(set.clone());
        Ok(set)
    }

    pub(super) fn children_map(&mut self) -> Result<HashMap<ObjectId, Vec<ObjectId>>, CliError> {
        if let Some(cached) = &self.children_cache {
            return Ok(cached.clone());
        }
        let universe = self.all()?;
        let mut map: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
        for rev in &universe {
            let parents = load_change_cached(self.store, rev, self.changes)?
                .parents
                .clone();
            for parent in parents {
                map.entry(parent).or_default().push(rev.clone());
            }
        }
        for kids in map.values_mut() {
            kids.sort_by(|a, b| a.digest().cmp(b.digest()));
            kids.dedup();
        }
        self.children_cache = Some(map.clone());
        Ok(map)
    }

    pub(super) fn descendants_of(
        &mut self,
        seeds: HashSet<ObjectId>,
    ) -> Result<HashSet<ObjectId>, CliError> {
        let children = self.children_map()?.clone();
        let mut out: HashSet<ObjectId> = HashSet::with_capacity(seeds.len());
        let mut queue: VecDeque<ObjectId> = VecDeque::with_capacity(seeds.len());
        for seed in seeds {
            if out.insert(seed.clone()) {
                queue.push_back(seed);
            }
        }
        while let Some(cur) = queue.pop_front() {
            if let Some(kids) = children.get(&cur) {
                for kid in kids {
                    if out.insert(kid.clone()) {
                        queue.push_back(kid.clone());
                    }
                }
            }
        }
        Ok(out)
    }

    pub(super) fn eval(&mut self, expr: &RevsetExpr) -> Result<HashSet<ObjectId>, CliError> {
        match expr {
            RevsetExpr::Symbol(sym) => {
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
                    self.changes,
                )?;
                let mut set = HashSet::with_capacity(1);
                set.insert(resolved.id);
                Ok(set)
            }
            RevsetExpr::All => self.all(),
            RevsetExpr::Heads(inner) => {
                let base = match inner {
                    Some(sub) => self.eval(sub)?,
                    None => self.all()?,
                };
                let mut non_heads = HashSet::new();
                for id in &base {
                    let parents = load_change_cached(self.store, id, self.changes)?
                        .parents
                        .clone();
                    for parent in parents {
                        if base.contains(&parent) {
                            non_heads.insert(parent);
                        }
                    }
                }
                Ok(base
                    .into_iter()
                    .filter(|id| !non_heads.contains(id))
                    .collect())
            }
            RevsetExpr::Ancestors(inner) => {
                let roots = self.eval(inner)?;
                ancestors_of_cached(self.store, roots, self.changes)
            }
            RevsetExpr::Descendants(inner) => {
                let seeds = self.eval(inner)?;
                self.descendants_of(seeds)
            }
            RevsetExpr::Roots(inner) => {
                let base = self.eval(inner)?;
                parity::eval_roots(self.store, self.changes, base)
            }
            RevsetExpr::ForkPoint(inner) => {
                let seeds = self.eval(inner)?;
                parity::eval_fork_point(self.store, self.changes, seeds)
            }
            RevsetExpr::WorkingCopies => Ok(parity::eval_working_copies(self.view)),
            RevsetExpr::Trunk => parity::eval_trunk(self),
            RevsetExpr::Mutable => parity::eval_mutable(self),
            RevsetExpr::Immutable => parity::eval_immutable(self),
            RevsetExpr::Bookmarks(pattern) => {
                Ok(parity::eval_bookmarks(self.view, pattern.as_deref()))
            }
            RevsetExpr::Children(inner) => {
                let seeds = self.eval(inner)?;
                let children = self.children_map()?.clone();
                let mut out = HashSet::new();
                for seed in &seeds {
                    if let Some(kids) = children.get(seed) {
                        for kid in kids {
                            out.insert(kid.clone());
                        }
                    }
                }
                Ok(out)
            }
            RevsetExpr::Parents(inner) => {
                let seeds = self.eval(inner)?;
                let mut out = HashSet::new();
                for seed in &seeds {
                    let parents = load_change_cached(self.store, seed, self.changes)?
                        .parents
                        .clone();
                    for parent in parents {
                        out.insert(parent);
                    }
                }
                Ok(out)
            }
            RevsetExpr::Conflicts => {
                let universe = self.all()?;
                let mut tree_cache = TreeCache::new(self.store);
                let mut matched = HashSet::new();
                for id in universe {
                    let tree = load_change_cached(self.store, &id, self.changes)?
                        .tree
                        .clone();
                    if tree_cache.has_conflict(&tree)? {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Files(path_names) => {
                let universe = self.all()?;
                let mut lookup_cache: HashMap<ObjectId, TreeEntry> = HashMap::new();
                let mut matched = HashSet::new();
                for id in universe {
                    let change = load_change_cached(self.store, &id, self.changes)?;
                    let (tree, parents) = (change.tree.clone(), change.parents.clone());
                    let here = self.cached_tree_lookup(&tree, path_names, &mut lookup_cache)?;
                    let changed = if parents.is_empty() {
                        here.is_some()
                    } else {
                        let mut differs_from_all = true;
                        for parent_id in &parents {
                            let parent_tree =
                                load_change_cached(self.store, parent_id, self.changes)?
                                    .tree
                                    .clone();
                            let before = self.cached_tree_lookup(
                                &parent_tree,
                                path_names,
                                &mut lookup_cache,
                            )?;
                            if here == before {
                                differs_from_all = false;
                                break;
                            }
                        }
                        differs_from_all
                    };
                    if changed {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::DiffContains { pattern, path } => {
                let filter = DiffFilter::from_regex(pattern)?;
                let universe = self.all()?;
                let mut tree_cache = TreeCache::new(self.store);
                let path_filters = path.as_slice();
                let mut matched = HashSet::new();
                for id in universe {
                    if filter.matches_revision_id(
                        self.store,
                        &id,
                        self.changes,
                        &mut tree_cache,
                        path_filters,
                        self.folding,
                    )? {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Empty => {
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let (tree, parents) = {
                        let change = load_change_cached(self.store, &id, self.changes)?;
                        (change.tree.clone(), change.parents.clone())
                    };
                    let is_empty = if parents.is_empty() {
                        let bytes = self.store.get(&tree)?;
                        let decoded = Tree::decode(&bytes).map_err(KernelError::from)?;
                        decoded.entries().is_empty()
                    } else {
                        let mut matches_parent = false;
                        for parent_id in &parents {
                            let parent_tree =
                                load_change_cached(self.store, parent_id, self.changes)?
                                    .tree
                                    .clone();
                            if tree == parent_tree {
                                matches_parent = true;
                                break;
                            }
                        }
                        matches_parent
                    };
                    if is_empty {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Merges => {
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let change = load_change_cached(self.store, &id, self.changes)?;
                    if change.parents.len() > 1 {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Description(query) => {
                let needle = query.to_lowercase();
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let change = load_change_cached(self.store, &id, self.changes)?;
                    let text = utf8_or_escape(&change.description);
                    if text.to_lowercase().contains(&needle) {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Author(query) => {
                let needle = query.to_lowercase();
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let fields = self.ctx.author_fields(&id)?;
                    if fields
                        .iter()
                        .any(|field| field.to_lowercase().contains(&needle))
                    {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Agent(query) => {
                let needle = query.as_ref().map(|q| q.to_lowercase());
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let Some(fields) = self.ctx.agent_fields(&id)? else {
                        continue;
                    };
                    let ok = match &needle {
                        None => true,
                        Some(n) => fields.iter().any(|field| field.to_lowercase().contains(n)),
                    };
                    if ok {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Mine => {
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    if self.ctx.is_mine(&id)? {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::After(spec) => {
                let threshold = spec.to_millis(self.now_ms, DateBound::Start);
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let change = load_change_cached(self.store, &id, self.changes)?;
                    if change.time >= threshold {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Before(spec) => {
                let threshold = spec.to_millis(self.now_ms, DateBound::Start);
                let universe = self.all()?;
                let mut matched = HashSet::new();
                for id in universe {
                    let change = load_change_cached(self.store, &id, self.changes)?;
                    if change.time < threshold {
                        matched.insert(id);
                    }
                }
                Ok(matched)
            }
            RevsetExpr::Range { from, to } => {
                parity::eval_range(self, from.as_deref(), to.as_deref())
            }
            RevsetExpr::DagRange { from, to } => {
                parity::eval_dag_range(self, from.as_deref(), to.as_deref())
            }
            RevsetExpr::Union(lhs, rhs) => {
                let mut left = self.eval(lhs)?;
                let right = self.eval(rhs)?;
                left.extend(right);
                Ok(left)
            }
            RevsetExpr::Intersect(lhs, rhs) => {
                let left = self.eval(lhs)?;
                let right = self.eval(rhs)?;
                Ok(left.into_iter().filter(|id| right.contains(id)).collect())
            }
            RevsetExpr::Diff(lhs, rhs) => {
                let left = self.eval(lhs)?;
                let right = self.eval(rhs)?;
                Ok(left.into_iter().filter(|id| !right.contains(id)).collect())
            }
        }
    }

    pub(super) fn cached_tree_lookup(
        &self,
        root: &ObjectId,
        names: &[Vec<u8>],
        cache: &mut HashMap<ObjectId, TreeEntry>,
    ) -> Result<TreeEntry, CliError> {
        if let Some(entry) = cache.get(root) {
            return Ok(entry.clone());
        }
        let entry = tree_path::lookup_in_store(self.store, root, names, self.folding)?;
        cache.insert(root.clone(), entry.clone());
        Ok(entry)
    }
}
