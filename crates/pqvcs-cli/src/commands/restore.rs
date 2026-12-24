//! `ord restore [--from R] [--force] [P...]` (Requirement 11.5).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::rc::Rc;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::commands::dry_run::{render_dry_run_preview, run_dry_run};
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::keys::LazySigner;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout::{self, CheckoutReport};
use crate::wc::portable::NameFolding;
use crate::wc::tree::{join, EmptyDirs, TreeBudget, TreeCache, TreePatch};

use super::integrate::load_change;
use super::save::{id_prefix, paths_for_repo, print_snapshot_warnings, write_stdout};
use super::RunContext;

/// Arguments of `ord restore`.
#[derive(Debug, Args)]
pub struct RestoreArgs {
    /// The revision to take files from (default `@-`, the parent).
    #[arg(long)]
    pub from: Option<String>,
    /// Allow restore during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Show what restore would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// The paths to restore (default: every path).
    pub paths: Vec<PathBuf>,
}

struct RestorePlan {
    current: Change,
    target_tree: ObjectId,
    resolved_paths: Vec<Vec<u8>>,
}

/// Takes paths from another revision and checks them out.
pub fn restore(args: &RestoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return restore_dry_run(args, ctx);
    }
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    let paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let from_expr = args.from.as_deref().unwrap_or("@-");
    if let Some(view_id) = idx.current_view() {
        let current_view = load_view(repo.store(), view_id)?;
        if let Ok(source_revision) =
            revset::resolve_with(&repo, repo.store(), &idx, Some(&current_view), from_expr)
        {
            if source_revision == current_view.working_copy {
                return Err(CliError::RestoreFromWorkingCopy);
            }
        }
    }
    let (report, _) = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "restore needs the init operation first",
        ))?;
    let view = load_view(repo.store(), &view_id)?;
    let plan = plan_restore(&repo, repo.store(), &idx, &view, from_expr, &paths)?;

    let restored_change = Change {
        id: plan.current.id,
        parents: plan.current.parents.clone(),
        predecessors: vec![view.working_copy.clone()],
        tree: plan.target_tree.clone(),
        description: plan.current.description.clone(),
        time: SystemClock.now(),
    };
    let restored = repo.store().put(&restored_change.encode()?)?;
    let next_view = View::new_with_tags(
        restored.clone(),
        view.branches().to_vec(),
        view.tags().to_vec(),
    )?;

    checkout::begin(&repo, &plan.current.tree, &plan.target_tree)?;
    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::RESTORE,
        &next_view,
        std::slice::from_ref(&restored),
        None,
    )?;
    let report = match checkout::checkout(
        &repo,
        &mut idx,
        &signer,
        &plan.current.tree,
        &plan.target_tree,
    ) {
        Ok(report) => report,
        Err(source) => {
            return Err(CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })
        }
    };
    let text = render_restore(&plan.resolved_paths, &report);
    write_stdout(&text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord restore --dry-run`. Opens under the shared lock
/// and never mutates `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the
/// working copy.
fn restore_dry_run(args: &RestoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord restore", |state| {
        let paths = paths_for_repo(state.repo, ctx.work_dir(), &args.paths)?;
        let view = state.effective_view()?;
        let from_expr = args.from.as_deref().unwrap_or("@-");
        let plan = plan_restore(
            state.repo,
            state.overlay,
            state.idx,
            &view,
            from_expr,
            &paths,
        )?;
        let header = if plan.resolved_paths.is_empty() {
            format!(
                "would restore all paths from {}",
                escape(from_expr.as_bytes())
            )
        } else {
            format!(
                "would restore {} {} from {}",
                plan.resolved_paths.len(),
                if plan.resolved_paths.len() == 1 {
                    "path"
                } else {
                    "paths"
                },
                escape(from_expr.as_bytes()),
            )
        };
        let out = render_dry_run_preview(
            state.overlay,
            &header,
            &plan.current.tree,
            &plan.target_tree,
        )?;
        write_stdout(&out)
    })
}

fn plan_restore(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    from_expr: &str,
    paths: &[Vec<u8>],
) -> Result<RestorePlan, CliError> {
    let source_revision = revset::resolve_with(repo, store, idx, Some(view), from_expr)?;
    if source_revision == view.working_copy {
        return Err(CliError::RestoreFromWorkingCopy);
    }
    let source_change = load_change(store, &source_revision)?;
    let current = load_change(store, &view.working_copy)?;

    let mut resolved_paths = Vec::with_capacity(paths.len());
    let target_tree = if paths.is_empty() {
        source_change.tree.clone()
    } else {
        let mut cache = TreeCache::new(store);
        let folding = repo.config().name_folding();
        let mut resolver = RestoreResolver::new();
        resolved_paths = resolve_restore_paths(
            &mut resolver,
            &mut cache,
            &current.tree,
            &source_change.tree,
            paths,
            folding,
        )?;
        apply_restore_paths(
            &mut cache,
            &current.tree,
            &source_change.tree,
            &resolved_paths,
        )?
    };
    Ok(RestorePlan {
        current,
        target_tree,
        resolved_paths,
    })
}

/// Deduplicates identical requested paths (preserving first-seen order) and
/// resolves each against `current_root` and `source_root` using a shared
/// [`RestoreResolver`].
fn resolve_restore_paths(
    resolver: &mut RestoreResolver,
    cache: &mut TreeCache<'_>,
    current_root: &ObjectId,
    source_root: &ObjectId,
    paths: &[Vec<u8>],
    folding: NameFolding,
) -> Result<Vec<Vec<u8>>, CliError> {
    let mut resolved_paths = Vec::with_capacity(paths.len());
    let mut seen: HashSet<&[u8]> = HashSet::with_capacity(paths.len());
    for path in paths {
        if !seen.insert(path.as_slice()) {
            continue;
        }
        resolved_paths.push(resolver.resolve_restore_path(
            cache,
            current_root,
            source_root,
            path,
            folding,
        )?);
    }
    Ok(resolved_paths)
}

/// Cached folded-name index for a single [`Tree`] under one [`NameFolding`] mode.
struct FoldedDir {
    tree: Rc<Tree>,
    by_key: HashMap<Vec<u8>, Vec<usize>>,
}

/// Resolves restore paths with a lazy per-`(ObjectId, NameFolding)` folded-name
/// index so each visited directory is scanned and folded at most once per
/// folding mode during a `restore` command.
struct RestoreResolver {
    folded: HashMap<(ObjectId, NameFolding), Rc<FoldedDir>>,
    #[cfg(test)]
    folded_builds: usize,
    #[cfg(test)]
    sibling_dir_checks: usize,
    #[cfg(test)]
    ancestor_dir_checks: usize,
}

impl RestoreResolver {
    fn new() -> Self {
        Self {
            folded: HashMap::new(),
            #[cfg(test)]
            folded_builds: 0,
            #[cfg(test)]
            sibling_dir_checks: 0,
            #[cfg(test)]
            ancestor_dir_checks: 0,
        }
    }

    fn get_folded(
        &mut self,
        cache: &mut TreeCache<'_>,
        tree_id: &ObjectId,
        folding: NameFolding,
    ) -> Result<Rc<FoldedDir>, CliError> {
        let cache_key = (tree_id.clone(), folding);
        if let Some(dir) = self.folded.get(&cache_key) {
            return Ok(Rc::clone(dir));
        }
        let tree = cache.load(tree_id)?;
        let mut by_key: HashMap<Vec<u8>, Vec<usize>> = HashMap::with_capacity(tree.entries().len());
        for (idx, entry) in tree.entries().iter().enumerate() {
            by_key
                .entry(folding.key(&entry.name))
                .or_default()
                .push(idx);
        }
        #[cfg(test)]
        {
            self.folded_builds = self.folded_builds.saturating_add(1);
        }
        let dir = Rc::new(FoldedDir { tree, by_key });
        self.folded.insert(cache_key, Rc::clone(&dir));
        Ok(dir)
    }

    /// Resolves a user restore path against `current_root` and `source_root`.
    /// Empty paths (representing `.`) are returned unchanged.
    /// On volumes without name folding, returns `path` if it exists in `source` or
    /// `current`, and errors with [`CliError::PathNotFound`] otherwise.
    /// On volumes that fold case or Unicode normalization, prefers an exact match
    /// in `source` or `current`; otherwise falls back to an unambiguous folded
    /// match, erroring if no path matches or if multiple distinct spellings match.
    fn resolve_restore_path(
        &mut self,
        cache: &mut TreeCache<'_>,
        current_root: &ObjectId,
        source_root: &ObjectId,
        path: &[u8],
        folding: NameFolding,
    ) -> Result<Vec<u8>, CliError> {
        if path.is_empty() {
            return Ok(Vec::new());
        }
        if cache.has_exact_path(source_root, path, EmptyDirs::Omit)?
            || cache.has_exact_path(current_root, path, EmptyDirs::Omit)?
        {
            return Ok(path.to_vec());
        }
        if !folding.any() {
            return Err(CliError::PathNotFound(path.to_vec()));
        }
        let wanted = self.component_matchers(cache, current_root, source_root, path, folding)?;
        let mut matches = BTreeSet::new();
        self.collect_case_matches(cache, source_root, &wanted, folding, &mut matches)?;
        self.collect_case_matches(cache, current_root, &wanted, folding, &mut matches)?;
        match matches.len() {
            0 => Err(CliError::PathNotFound(path.to_vec())),
            1 => {
                let resolved = matches.into_iter().next().unwrap_or_else(|| path.to_vec());
                if self.has_ancestor_case_clash(
                    cache,
                    current_root,
                    source_root,
                    &resolved,
                    folding,
                )? {
                    return Err(CliError::Kernel(KernelError::InvalidParams(
                        "ambiguous path differing only in case; pass the exact spelling",
                    )));
                }
                Ok(resolved)
            }
            _ => Err(CliError::Kernel(KernelError::InvalidParams(
                "ambiguous path differing only in case; pass the exact spelling",
            ))),
        }
    }

    /// Walks `current_root` once top-down across all ancestor prefixes of
    /// `resolved` to detect whether any ancestor exists in `current_root`
    /// under a different folded spelling with content.
    fn has_ancestor_case_clash(
        &mut self,
        cache: &mut TreeCache<'_>,
        current_root: &ObjectId,
        source_root: &ObjectId,
        resolved: &[u8],
        folding: NameFolding,
    ) -> Result<bool, CliError> {
        if !cache.has_exact_path(source_root, resolved, EmptyDirs::Omit)? {
            return Ok(false);
        }
        let Some(last_slash) = resolved.iter().rposition(|&b| b == b'/') else {
            return Ok(false);
        };
        let ancestor_prefix = resolved.get(..last_slash).unwrap_or_default();
        let budget = TreeBudget::default();
        let mut cur_tree_id = current_root.clone();
        let mut parts = ancestor_prefix.split(|&b| b == b'/').enumerate().peekable();
        while let Some((depth, comp)) = parts.next() {
            budget.check_depth(depth)?;
            #[cfg(test)]
            {
                self.ancestor_dir_checks = self.ancestor_dir_checks.saturating_add(1);
            }
            let folded_dir = self.get_folded(cache, &cur_tree_id, folding)?;
            let key = folding.key(comp);
            let Some(indices) = folded_dir.by_key.get(&key) else {
                return Ok(false);
            };
            let mut next_exact_dir: Option<ObjectId> = None;
            let has_more = parts.peek().is_some();
            for &idx in indices {
                let Some(entry) = folded_dir.tree.entries().get(idx) else {
                    continue;
                };
                if entry.name.as_slice() != comp {
                    if cache.entry_has_content(entry, depth, EmptyDirs::Omit, &budget)? {
                        return Ok(true);
                    }
                } else if has_more && entry.kind == EntryKind::Directory {
                    next_exact_dir = Some(entry.target.clone());
                }
            }
            if has_more {
                let Some(next_id) = next_exact_dir else {
                    return Ok(false);
                };
                if cache.try_load(&next_id)?.is_none() {
                    return Ok(false);
                }
                cur_tree_id = next_id;
            }
        }
        Ok(false)
    }

    /// Builds the per-component matchers for `path` by advancing an incremental
    /// frontier of exact parent directories for `current_root` and `source_root`.
    /// A component is pinned to its exact spelling when one exact parent
    /// directory holds both that spelling and another folded variant of it at
    /// the same level (distinct siblings such as `Docs` and `docs`), so matching
    /// stays on the branch the request named. Otherwise it is folded.
    fn component_matchers(
        &mut self,
        cache: &mut TreeCache<'_>,
        current_root: &ObjectId,
        source_root: &ObjectId,
        path: &[u8],
        folding: NameFolding,
    ) -> Result<Vec<Component>, CliError> {
        let budget = TreeBudget::default();
        let mut current_dirs: Vec<ObjectId> = vec![current_root.clone()];
        let mut source_dirs: Vec<ObjectId> = vec![source_root.clone()];
        let mut out: Vec<Component> = Vec::new();
        let mut parts = path.split(|&b| b == b'/').enumerate().peekable();
        while let Some((depth, comp)) = parts.next() {
            let has_more = parts.peek().is_some();
            if !current_dirs.is_empty() || !source_dirs.is_empty() {
                budget.check_depth(depth)?;
            }
            let key = folding.key(comp);
            let pinned = self.frontier_has_sibling_case_variant(
                cache,
                &current_dirs,
                depth,
                comp,
                &key,
                folding,
                &budget,
            )? || self.frontier_has_sibling_case_variant(
                cache,
                &source_dirs,
                depth,
                comp,
                &key,
                folding,
                &budget,
            )?;
            let matcher = if pinned {
                Component::Exact(comp.to_vec())
            } else {
                Component::Folded(key)
            };
            if has_more {
                current_dirs = self.advance_frontier(cache, &current_dirs, &matcher, folding)?;
                source_dirs = self.advance_frontier(cache, &source_dirs, &matcher, folding)?;
            }
            out.push(matcher);
        }
        Ok(out)
    }

    /// Whether any single exact parent directory in `dirs` holds both the exact
    /// spelling `comp` and a different spelling that folds to `key` (both with
    /// content under [`EmptyDirs::Omit`]). Spellings are tracked per exact
    /// parent directory, so children of distinct folded parents (such as
    /// `Docs/sub` and `docs/Sub`) are never treated as siblings.
    #[allow(clippy::too_many_arguments)]
    fn frontier_has_sibling_case_variant(
        &mut self,
        cache: &mut TreeCache<'_>,
        dirs: &[ObjectId],
        depth: usize,
        comp: &[u8],
        key: &[u8],
        folding: NameFolding,
        budget: &TreeBudget,
    ) -> Result<bool, CliError> {
        for dir_id in dirs {
            #[cfg(test)]
            {
                self.sibling_dir_checks = self.sibling_dir_checks.saturating_add(1);
            }
            let folded_dir = self.get_folded(cache, dir_id, folding)?;
            let Some(indices) = folded_dir.by_key.get(key) else {
                continue;
            };
            if indices.len() < 2 {
                continue;
            }
            let mut has_exact = false;
            let mut has_other = false;
            for &idx in indices {
                let Some(entry) = folded_dir.tree.entries().get(idx) else {
                    continue;
                };
                let is_exact = entry.name.as_slice() == comp;
                if (is_exact && has_exact) || (!is_exact && has_other) {
                    continue;
                }
                if !cache.entry_has_content(entry, depth, EmptyDirs::Omit, budget)? {
                    continue;
                }
                if is_exact {
                    has_exact = true;
                } else {
                    has_other = true;
                }
                if has_exact && has_other {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn advance_frontier(
        &mut self,
        cache: &mut TreeCache<'_>,
        dirs: &[ObjectId],
        matcher: &Component,
        folding: NameFolding,
    ) -> Result<Vec<ObjectId>, CliError> {
        if dirs.is_empty() {
            return Ok(Vec::new());
        }
        let mut next = Vec::new();
        for dir_id in dirs {
            match matcher {
                Component::Exact(exact) => {
                    let tree = cache.load(dir_id)?;
                    if let Some(entry) = tree.get(exact) {
                        if entry.kind == EntryKind::Directory
                            && cache.try_load(&entry.target)?.is_some()
                        {
                            next.push(entry.target.clone());
                        }
                    }
                }
                Component::Folded(key) => {
                    let folded_dir = self.get_folded(cache, dir_id, folding)?;
                    if let Some(indices) = folded_dir.by_key.get(key) {
                        for &idx in indices {
                            let Some(entry) = folded_dir.tree.entries().get(idx) else {
                                continue;
                            };
                            if entry.kind == EntryKind::Directory
                                && cache.try_load(&entry.target)?.is_some()
                            {
                                next.push(entry.target.clone());
                            }
                        }
                    }
                }
            }
        }
        Ok(next)
    }

    fn collect_case_matches(
        &mut self,
        cache: &mut TreeCache<'_>,
        root: &ObjectId,
        wanted: &[Component],
        folding: NameFolding,
        out: &mut BTreeSet<Vec<u8>>,
    ) -> Result<(), CliError> {
        if wanted.is_empty() {
            return Ok(());
        }
        let mut ctx = CaseMatchCtx {
            folding,
            budget: TreeBudget::default(),
            out,
        };
        self.collect_case_matches_at(cache, root, b"", 0, wanted, &mut ctx)
    }

    fn collect_case_matches_at(
        &mut self,
        cache: &mut TreeCache<'_>,
        tree_id: &ObjectId,
        prefix: &[u8],
        depth: usize,
        wanted: &[Component],
        ctx: &mut CaseMatchCtx<'_>,
    ) -> Result<(), CliError> {
        ctx.budget.check_depth(depth)?;
        let Some((want, rest)) = wanted.split_first() else {
            return Ok(());
        };
        let child_depth = depth.saturating_add(1);
        match want {
            Component::Exact(exact) => {
                let tree = cache.load(tree_id)?;
                if let Some(entry) = tree.get(exact) {
                    let path = join(prefix, &entry.name);
                    if rest.is_empty() {
                        if cache.entry_has_content(entry, depth, EmptyDirs::Omit, &ctx.budget)? {
                            ctx.out.insert(path);
                        }
                    } else if entry.kind == EntryKind::Directory
                        && cache.try_load(&entry.target)?.is_some()
                    {
                        self.collect_case_matches_at(
                            cache,
                            &entry.target,
                            &path,
                            child_depth,
                            rest,
                            ctx,
                        )?;
                    }
                }
            }
            Component::Folded(key) => {
                let folded_dir = self.get_folded(cache, tree_id, ctx.folding)?;
                let Some(indices) = folded_dir.by_key.get(key) else {
                    return Ok(());
                };
                for &idx in indices {
                    let Some(entry) = folded_dir.tree.entries().get(idx) else {
                        continue;
                    };
                    let path = join(prefix, &entry.name);
                    if rest.is_empty() {
                        if cache.entry_has_content(entry, depth, EmptyDirs::Omit, &ctx.budget)? {
                            ctx.out.insert(path);
                        }
                    } else if entry.kind == EntryKind::Directory
                        && cache.try_load(&entry.target)?.is_some()
                    {
                        self.collect_case_matches_at(
                            cache,
                            &entry.target,
                            &path,
                            child_depth,
                            rest,
                            ctx,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
fn resolve_restore_path(
    cache: &mut TreeCache<'_>,
    current_root: &ObjectId,
    source_root: &ObjectId,
    path: &[u8],
    folding: NameFolding,
) -> Result<Vec<u8>, CliError> {
    RestoreResolver::new().resolve_restore_path(cache, current_root, source_root, path, folding)
}

/// One component of a requested path: matched exactly or folded via `NameFolding`.
enum Component {
    Exact(Vec<u8>),
    Folded(Vec<u8>),
}

struct CaseMatchCtx<'a> {
    folding: NameFolding,
    budget: TreeBudget,
    out: &'a mut BTreeSet<Vec<u8>>,
}

/// Applies `resolved_paths` from `source_root` onto `current_root` via
/// incremental tree splicing, reusing `source_root` directly if any path is
/// empty (`.`).
fn apply_restore_paths(
    cache: &mut TreeCache<'_>,
    current_root: &ObjectId,
    source_root: &ObjectId,
    resolved_paths: &[Vec<u8>],
) -> Result<ObjectId, CliError> {
    if resolved_paths.iter().any(|p| p.is_empty()) {
        return Ok(source_root.clone());
    }
    let budget = TreeBudget::default();
    let mut patches = Vec::with_capacity(resolved_paths.len());
    for path in resolved_paths {
        let patch = match cache.entry_at(source_root, path)? {
            None => TreePatch::Remove,
            Some(entry) => {
                if entry.kind == EntryKind::Directory {
                    if let Some(sub) = cache.try_load(&entry.target)? {
                        let depth = path.split(|&b| b == b'/').count();
                        if cache.subtree_has_leaf(&sub, depth, EmptyDirs::Omit, &budget)? {
                            TreePatch::Set(entry)
                        } else {
                            TreePatch::Remove
                        }
                    } else {
                        TreePatch::Set(entry)
                    }
                } else {
                    TreePatch::Set(entry)
                }
            }
        };
        patches.push((path.clone(), patch));
    }
    cache.splice(current_root, &patches)
}

fn render_restore(paths: &[Vec<u8>], report: &CheckoutReport) -> String {
    let mut out = String::new();
    if paths.is_empty() {
        out.push_str("restored all paths\n");
    } else {
        for path in paths {
            if path.is_empty() {
                out.push_str("restored .\n");
            } else {
                out.push_str("restored ");
                out.push_str(&escape(path));
                out.push('\n');
            }
        }
    }
    for rescue in &report.rescues {
        let change: String = rescue.change.render().chars().take(8).collect();
        out.push_str(&format!(
            "rescued {} files into {change}\n",
            rescue.paths.len()
        ));
    }
    for path in &report.unmaterialized {
        out.push_str("unmaterialized ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    for path in &report.pending {
        out.push_str("pending ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::EntryKind;
    use pqvcs_kernel::store::MemoryStore;

    use super::*;
    use crate::wc::state::Entry;
    use crate::wc::tree::{build_tree, flatten};

    fn entry(tag: &[u8]) -> Entry {
        Entry {
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, tag),
        }
    }

    fn tree(store: &dyn ObjectStore, paths: &[&[u8]]) -> ObjectId {
        let map: BTreeMap<Vec<u8>, Entry> = paths.iter().map(|p| (p.to_vec(), entry(p))).collect();
        build_tree(store, &map).unwrap()
    }

    fn flatten_tree(store: &dyn ObjectStore, root: &ObjectId) -> BTreeMap<Vec<u8>, Entry> {
        let root_tree = Tree::decode(&store.get(root).unwrap()).unwrap();
        let mut flat = BTreeMap::new();
        flatten(store, &root_tree, &mut flat, None, EmptyDirs::Omit).unwrap();
        flat
    }

    use crate::wc::portable::Normalization;

    const EXACT: NameFolding = NameFolding {
        case: false,
        normalization: Normalization::None,
    };
    const NTFS: NameFolding = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    const APFS: NameFolding = NameFolding {
        case: true,
        normalization: Normalization::Canonical,
    };
    const HFSX: NameFolding = NameFolding {
        case: false,
        normalization: Normalization::Hfs,
    };

    #[test]
    fn case_sensitive_keeps_exact_bytes() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let current = tree(&store, &[b"Notes.txt", b"Dir/File.txt"]);
        let source = current.clone();
        let mut cache = TreeCache::new(&store);
        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"Notes.txt", EXACT).unwrap(),
            b"Notes.txt"
        );
        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"Dir", EXACT).unwrap(),
            b"Dir"
        );
        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"", EXACT).unwrap(),
            b""
        );
        assert!(matches!(
            resolve_restore_path(&mut cache, &current, &source, b"notes.txt", EXACT),
            Err(CliError::PathNotFound(ref p)) if p == b"notes.txt"
        ));
        assert!(matches!(
            resolve_restore_path(&mut cache, &current, &source, b"dir", EXACT),
            Err(CliError::PathNotFound(ref p)) if p == b"dir"
        ));
        assert!(matches!(
            resolve_restore_path(&mut cache, &current, &source, b"missing.txt", EXACT),
            Err(CliError::PathNotFound(ref p)) if p == b"missing.txt"
        ));
    }

    #[test]
    fn case_insensitive_resolves_unambiguous_file_dir_deleted_and_added() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let source = tree(&store, &[b"Notes.txt", b"Deleted.txt", b"Dir/Sub/Item.txt"]);
        let current = tree(&store, &[b"Notes.txt", b"Added.txt", b"Dir/Sub/Item.txt"]);
        let mut cache = TreeCache::new(&store);

        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"notes.txt", NTFS).unwrap(),
            b"Notes.txt"
        );
        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"deleted.txt", NTFS).unwrap(),
            b"Deleted.txt"
        );
        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"added.txt", NTFS).unwrap(),
            b"Added.txt"
        );
        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"dir/sub", NTFS).unwrap(),
            b"Dir/Sub"
        );
        assert!(matches!(
            resolve_restore_path(&mut cache, &current, &source, b"missing.txt", NTFS),
            Err(CliError::PathNotFound(ref p)) if p == b"missing.txt"
        ));
        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"", NTFS).unwrap(),
            b""
        );
    }

    #[test]
    fn case_insensitive_prefers_exact_and_rejects_ambiguous_alias() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let source = tree(&store, &[b"Notes.txt", b"notes.txt"]);
        let current = tree(&store, &[b"Notes.txt"]);
        let mut cache = TreeCache::new(&store);

        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"Notes.txt", NTFS).unwrap(),
            b"Notes.txt"
        );
        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"notes.txt", NTFS).unwrap(),
            b"notes.txt"
        );
        let err =
            resolve_restore_path(&mut cache, &current, &source, b"NOTES.TXT", NTFS).unwrap_err();
        assert!(
            matches!(err, CliError::Kernel(KernelError::InvalidParams(msg)) if msg.contains("ambiguous")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn case_insensitive_rejects_deleted_child_under_case_renamed_directory() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let source = tree(&store, &[b"Dir/a.txt", b"Dir/b.txt"]);
        let current = tree(&store, &[b"dir/b.txt"]);
        let mut cache = TreeCache::new(&store);

        let err =
            resolve_restore_path(&mut cache, &current, &source, b"dir/a.txt", NTFS).unwrap_err();
        assert!(
            matches!(err, CliError::Kernel(KernelError::InvalidParams(msg)) if msg.contains("ambiguous")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn case_insensitive_allows_removal_only_alias_under_case_renamed_directory() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let source = tree(&store, &[b"Dir/b.txt"]);
        let current = tree(&store, &[b"dir/b.txt", b"dir/New.txt"]);
        let mut cache = TreeCache::new(&store);

        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"dir/new.txt", NTFS).unwrap(),
            b"dir/New.txt"
        );
    }

    #[test]
    fn case_insensitive_keeps_exact_parent_among_case_distinct_siblings() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let source = tree(&store, &[b"Docs/keep.txt"]);
        let current = tree(&store, &[b"Docs/keep.txt", b"docs/New.txt"]);
        let mut cache = TreeCache::new(&store);

        let err =
            resolve_restore_path(&mut cache, &current, &source, b"Docs/new.txt", NTFS).unwrap_err();
        assert!(
            matches!(err, CliError::PathNotFound(ref p) if p == b"Docs/new.txt"),
            "unexpected error: {err:?}"
        );

        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"docs/new.txt", NTFS).unwrap(),
            b"docs/New.txt"
        );
    }

    #[test]
    fn case_insensitive_tracks_siblings_per_exact_parent() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let source = tree(&store, &[b"Docs/sub/Old.txt", b"docs/Sub/keep.txt"]);
        let current = tree(
            &store,
            &[
                b"Docs/sub/Old.txt",
                b"Docs/sub/New.txt",
                b"docs/Sub/keep.txt",
            ],
        );
        let mut cache = TreeCache::new(&store);

        let resolved =
            resolve_restore_path(&mut cache, &current, &source, b"DOCS/Sub/new.txt", NTFS).unwrap();
        assert_eq!(resolved, b"Docs/sub/New.txt");

        let target_id = apply_restore_paths(&mut cache, &current, &source, &[resolved]).unwrap();
        let target = flatten_tree(&store, &target_id);
        assert!(!target.contains_key(b"Docs/sub/New.txt".as_slice()));
        assert!(target.contains_key(b"docs/Sub/keep.txt".as_slice()));
    }

    #[test]
    fn case_insensitive_rejects_ambiguous_match_across_parents() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let source = tree(&store, &[b"Docs/sub/Old.txt", b"docs/Sub/keep.txt"]);
        let current = tree(
            &store,
            &[
                b"Docs/sub/Old.txt",
                b"Docs/sub/New.txt",
                b"docs/Sub/keep.txt",
                b"docs/Sub/New.txt",
            ],
        );
        let mut cache = TreeCache::new(&store);

        let err = resolve_restore_path(&mut cache, &current, &source, b"DOCS/Sub/new.txt", NTFS)
            .unwrap_err();
        assert!(
            matches!(err, CliError::Kernel(KernelError::InvalidParams(msg)) if msg.contains("ambiguous")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn normalization_folding_resolves_nfc_and_nfd_across_ntfs_apfs_and_hfsx() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let nfc = "Caf\u{00e9}/R\u{00e9}sum\u{00e9}.txt".as_bytes();
        let nfd_lower = "cafe\u{0301}/re\u{0301}sume\u{0301}.txt".as_bytes();
        let nfd_same_case = "Cafe\u{0301}/Re\u{0301}sume\u{0301}.txt".as_bytes();
        let source = tree(&store, &[nfc]);
        let current = source.clone();
        let mut cache = TreeCache::new(&store);

        // NTFS folds case only, never Unicode normalization.
        assert!(matches!(
            resolve_restore_path(&mut cache, &current, &source, nfd_same_case, NTFS),
            Err(CliError::PathNotFound(_))
        ));

        // APFS folds both case and canonical Unicode normalization.
        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, nfd_lower, APFS).unwrap(),
            nfc
        );

        // HFSX folds HFS+ normalization while remaining case-sensitive.
        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, nfd_same_case, HFSX).unwrap(),
            nfc
        );
        assert!(matches!(
            resolve_restore_path(&mut cache, &current, &source, nfd_lower, HFSX),
            Err(CliError::PathNotFound(_))
        ));
    }

    #[test]
    fn apfs_and_hfsx_detect_ancestor_normalization_clash() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let nfc_a = "Caf\u{00e9}/a.txt".as_bytes();
        let nfc_b = "Caf\u{00e9}/b.txt".as_bytes();
        let nfd_b = "Cafe\u{0301}/b.txt".as_bytes();
        let nfd_a = "Cafe\u{0301}/a.txt".as_bytes();
        let source = tree(&store, &[nfc_a, nfc_b]);
        let current = tree(&store, &[nfd_b]);
        let mut cache = TreeCache::new(&store);

        for folding in [APFS, HFSX] {
            let err =
                resolve_restore_path(&mut cache, &current, &source, nfd_a, folding).unwrap_err();
            assert!(
                matches!(err, CliError::Kernel(KernelError::InvalidParams(msg)) if msg.contains("ambiguous")),
                "unexpected error for {folding:?}: {err:?}"
            );
        }
    }

    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        gets: RefCell<Vec<ObjectId>>,
        puts: RefCell<Vec<ObjectId>>,
    }

    impl<'a> CountingStore<'a> {
        fn new(inner: &'a dyn ObjectStore) -> Self {
            Self {
                inner,
                gets: RefCell::new(Vec::new()),
                puts: RefCell::new(Vec::new()),
            }
        }
    }

    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            let id = self.inner.put(encoded)?;
            self.puts.borrow_mut().push(id.clone());
            Ok(id)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    #[test]
    fn single_file_restore_reads_only_ancestors_and_writes_only_modified_ancestors() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let mut source_map = BTreeMap::new();
        for dir in 0..20 {
            for f in 0..10 {
                let p = format!("pkg_{dir:02}/sub/file_{f:02}.txt").into_bytes();
                source_map.insert(p.clone(), entry(&p));
            }
        }
        let source_root = build_tree(&store, &source_map).unwrap();

        let mut current_map = source_map.clone();
        current_map.insert(b"pkg_00/sub/file_00.txt".to_vec(), entry(b"edited"));
        let current_root = build_tree(&store, &current_map).unwrap();

        let counting = CountingStore::new(&store);
        let mut cache = TreeCache::new(&counting);
        let resolved = resolve_restore_path(
            &mut cache,
            &current_root,
            &source_root,
            b"pkg_00/sub/file_00.txt",
            EXACT,
        )
        .unwrap();
        let target_root =
            apply_restore_paths(&mut cache, &current_root, &source_root, &[resolved]).unwrap();

        assert_eq!(target_root, source_root);
        // Only root, pkg_00, and pkg_00/sub from current and source (6 tree reads total),
        // never any of the 19 untouched sibling packages.
        assert!(
            counting.gets.borrow().len() <= 6,
            "unexpected full-tree reads: {}",
            counting.gets.borrow().len()
        );
        // Only pkg_00/sub, pkg_00, and root are written (3 tree puts).
        assert_eq!(counting.puts.borrow().len(), 3);
    }

    fn build_deep_wide_fixture(
        store: &dyn ObjectStore,
        depth: usize,
        entries_per_dir: usize,
        restore_count: usize,
    ) -> (ObjectId, ObjectId, Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let mut source_map = BTreeMap::new();
        let mut prefix = String::new();
        for d in 0..depth {
            for i in 0..entries_per_dir.saturating_sub(1) {
                let p = format!("{prefix}Pad_{d:02}_{i:04}.txt").into_bytes();
                source_map.insert(p.clone(), entry(&p));
            }
            prefix.push_str(&format!("Lvl{d:02}/"));
        }
        let mut requested = Vec::with_capacity(restore_count);
        let mut expected = Vec::with_capacity(restore_count);
        for i in 0..entries_per_dir {
            let p = format!("{prefix}Target_{i:04}.txt").into_bytes();
            source_map.insert(p.clone(), entry(&p));
            if i < restore_count {
                expected.push(p.clone());
                requested.push(p.to_ascii_lowercase());
            }
        }
        let source_root = build_tree(store, &source_map).unwrap();

        let mut current_map = source_map;
        for p in &expected {
            current_map.insert(p.clone(), entry(b"modified"));
        }
        let current_root = build_tree(store, &current_map).unwrap();
        (current_root, source_root, requested, expected)
    }

    #[test]
    fn benchmark_restore_500_folded_paths_deep_wide_tree() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let (current_root, source_root, requested, expected) =
            build_deep_wide_fixture(&store, 10, 1_000, 500);

        let start = std::time::Instant::now();
        let mut cache = TreeCache::new(&store);
        let mut resolver = RestoreResolver::new();
        let resolved = resolve_restore_paths(
            &mut resolver,
            &mut cache,
            &current_root,
            &source_root,
            &requested,
            APFS,
        )
        .unwrap();
        let target_root =
            apply_restore_paths(&mut cache, &current_root, &source_root, &resolved).unwrap();
        let elapsed = start.elapsed();

        assert_eq!(resolved, expected);
        assert_eq!(target_root, source_root);
        // 11 directory levels in current_root + 11 in source_root = 22 distinct trees;
        // each visited tree must be scanned and folded at most once per NameFolding mode.
        assert_eq!(resolver.folded_builds, 22);
        eprintln!(
            "benchmark_restore_500_folded_paths_deep_wide_tree (APFS, 500 paths): {:?} (folded_builds={})",
            elapsed, resolver.folded_builds
        );
    }

    #[test]
    fn deduplicates_identical_requested_paths_before_resolution() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let source = tree(&store, &[b"Dir/Alpha.txt", b"Dir/Beta.txt"]);
        let current = tree(&store, &[b"Dir/Alpha.txt", b"Dir/Beta.txt"]);
        let mut cache = TreeCache::new(&store);
        let mut resolver = RestoreResolver::new();
        let paths = vec![
            b"dir/alpha.txt".to_vec(),
            b"dir/beta.txt".to_vec(),
            b"dir/alpha.txt".to_vec(),
            b"dir/beta.txt".to_vec(),
            b"dir/alpha.txt".to_vec(),
        ];

        let resolved =
            resolve_restore_paths(&mut resolver, &mut cache, &current, &source, &paths, NTFS)
                .unwrap();
        assert_eq!(
            resolved,
            vec![b"Dir/Alpha.txt".to_vec(), b"Dir/Beta.txt".to_vec()]
        );
        // Only 2 distinct paths were resolved (not 5), and each of the 2 shared trees
        // (root and Dir) was folded once.
        assert_eq!(resolver.folded_builds, 2);
    }

    #[test]
    fn deep_path_resolution_is_linear_in_depth_without_root_restarts() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let depth = 20usize;
        let mut prefix = String::new();
        for d in 0..depth {
            prefix.push_str(&format!("Dir{d:02}/"));
        }
        let target_path = format!("{prefix}Leaf.txt").into_bytes();
        let sibling_path = format!("{prefix}Keep.txt").into_bytes();
        let source = tree(&store, &[&target_path, &sibling_path]);
        let current = tree(&store, &[&sibling_path]);

        let requested = target_path.to_ascii_lowercase();
        let mut cache = TreeCache::new(&store);
        let mut resolver = RestoreResolver::new();
        let resolved = resolver
            .resolve_restore_path(&mut cache, &current, &source, &requested, NTFS)
            .unwrap();
        assert_eq!(resolved, target_path);

        // With D = 20 ancestor dirs + 1 leaf = 21 components:
        // - Incremental frontier checks at most 1 dir per tree per component = 2 * 21 = 42.
        //   An O(D^2) root-restarting implementation would perform ~2 * D*(D+1)/2 = 420+ checks.
        assert!(
            resolver.sibling_dir_checks <= 2 * (depth + 1),
            "expected linear sibling checks <= {}, got {}",
            2 * (depth + 1),
            resolver.sibling_dir_checks
        );
        // - Single top-down ancestor clash walk checks at most D = 20 dirs.
        //   An O(D^2) root-restarting implementation would perform D*(D+1)/2 = 210 checks.
        assert!(
            resolver.ancestor_dir_checks <= depth,
            "expected linear ancestor checks <= {}, got {}",
            depth,
            resolver.ancestor_dir_checks
        );
    }
}
