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

use crate::commands::dry_run::{
    compute_wc_diff, render_dry_run_preview, run_dry_run, write_wc_diff_fields,
};
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout::{self, CheckoutReport};
use crate::wc::portable::NameFolding;
use crate::wc::tree::{join, EmptyDirs, TreeBudget, TreeCache, TreePatch};

use super::integrate::load_change;
use super::save::{id_prefix, paths_for_repo, print_snapshot_warnings, write_stdout};
use super::RunContext;

/// Stable schema tag for `ord restore --json` payloads.
pub(crate) const RESTORE_JSON_SCHEMA: &str = "pqvcs/restore/v1";

/// Arguments of `ord restore`.
#[derive(Debug, Args)]
pub struct RestoreArgs {
    /// The revision to take files from (default `@-`, the parent).
    #[arg(long)]
    pub from: Option<String>,
    /// Allow restore during an active Git operation (overrides the Git-operation guard).
    #[arg(short = 'f', long)]
    pub force: bool,
    /// Show what restore would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Emit machine-readable JSON under the ordinality.cli.v1 envelope.
    #[arg(long)]
    pub json: bool,
    /// The paths to restore (default: every path).
    pub paths: Vec<PathBuf>,
}

struct RestorePlan {
    current: Change,
    target_tree: ObjectId,
    resolved_paths: Vec<Vec<u8>>,
    source_label: String,
}

/// Takes paths from another revision and checks them out.
pub fn restore(args: &RestoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    if args.dry_run {
        return restore_dry_run(args, ctx);
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    super::bisect::refuse_bisect_in_progress(&repo)?;
    super::undo::refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    if let Some(from_expr) = args.from.as_deref() {
        if let Some(view_id) = idx.current_view() {
            let current_view = load_view(repo.store(), view_id)?;
            if let Ok(source_revision) =
                revset::resolve_with(&repo, repo.store(), &idx, Some(&current_view), from_expr)
            {
                if source_revision == *repo.workspace_working_copy(&current_view)? {
                    return Err(CliError::RestoreFromWorkingCopy);
                }
            }
        }
    }
    let (report, mut bridge) =
        super::prepare(&repo, &mut idx, &signer, signer.verified_key_store(), &[])?;
    print_snapshot_warnings(ctx, &report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "restore needs the init operation first",
        ))?;
    let view = load_view(repo.store(), &view_id)?;
    let plan = plan_restore(
        &repo,
        repo.store(),
        &idx,
        &view,
        args.from.as_deref(),
        &paths,
    )?;

    let active_wc = repo.workspace_working_copy(&view)?.clone();
    let restored_change = Change {
        id: plan.current.id,
        parents: plan.current.parents.clone(),
        predecessors: vec![active_wc],
        tree: plan.target_tree.clone(),
        description: plan.current.description.clone(),
        time: SystemClock.now(),
    };
    let restored = repo.store().put(&restored_change.encode()?)?;
    let next_view =
        view.with_workspace_revision(repo.workspace_name().as_bytes(), restored.clone())?;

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
    let (report, wc_state) = match checkout::checkout_with_state(
        &repo,
        &mut idx,
        &signer,
        &plan.current.tree,
        &plan.target_tree,
        bridge.take_wc_state(),
    ) {
        Ok(res) => res,
        Err(source) => {
            return Err(CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })
        }
    };
    bridge.set_wc_state(wc_state);
    if args.json {
        let out = json::success_stream("restore", 384, |w| {
            w.object(|obj| {
                obj.field_str("schema", RESTORE_JSON_SCHEMA);
                obj.field_bool("dry_run", false);
                obj.field_str("op_id", &op.render());
                obj.field_str("from", args.from.as_deref().unwrap_or(&plan.source_label));
                obj.field_str("working_copy", &restored.render());
                obj.field_array("paths", |arr| {
                    for p in &plan.resolved_paths {
                        arr.str(&String::from_utf8_lossy(p));
                    }
                });
                obj.field_object("checkout", |co| {
                    co.field_u64("written", report.written.len() as u64);
                    co.field_u64("removed", report.removed.len() as u64);
                    co.field_u64("rescued", report.rescued.len() as u64);
                    co.field_u64("unmaterialized", report.unmaterialized.len() as u64);
                    co.field_u64("pending", report.pending.len() as u64);
                });
            });
        });
        return super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            .and_then(|()| write_stdout(ctx, &out))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
    }
    let text = render_restore(&plan.resolved_paths, &report);
    write_stdout(ctx, &text)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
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
        let plan = plan_restore(
            state.repo,
            state.overlay,
            state.idx,
            &view,
            args.from.as_deref(),
            &paths,
        )?;
        if args.json {
            let wc_diff = compute_wc_diff(state.overlay, &plan.current.tree, &plan.target_tree)?;
            let out = json::success_stream("restore", 384, |w| {
                w.object(|obj| {
                    obj.field_str("schema", RESTORE_JSON_SCHEMA);
                    obj.field_bool("dry_run", true);
                    obj.field_str("from", args.from.as_deref().unwrap_or(&plan.source_label));
                    obj.field_array("paths", |arr| {
                        for p in &plan.resolved_paths {
                            arr.str(&String::from_utf8_lossy(p));
                        }
                    });
                    write_wc_diff_fields(obj, &wc_diff);
                });
            });
            return write_stdout(ctx, &out);
        }
        let header = if plan.resolved_paths.is_empty() {
            format!("would restore all paths from {}", plan.source_label)
        } else {
            format!(
                "would restore {} {} from {}",
                plan.resolved_paths.len(),
                if plan.resolved_paths.len() == 1 {
                    "path"
                } else {
                    "paths"
                },
                plan.source_label,
            )
        };
        let out = render_dry_run_preview(
            state.overlay,
            &header,
            &plan.current.tree,
            &plan.target_tree,
            ctx.presentation().style(),
        )?;
        write_stdout(ctx, &out)
    })
}

fn plan_restore(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    from: Option<&str>,
    paths: &[Vec<u8>],
) -> Result<RestorePlan, CliError> {
    let active_wc = repo.workspace_working_copy(view)?;
    let current = load_change(store, active_wc)?;
    let (source_tree, source_label) = match from {
        Some(from_expr) => {
            let source_revision = revset::resolve_with(repo, store, idx, Some(view), from_expr)?;
            if source_revision == *active_wc {
                return Err(CliError::RestoreFromWorkingCopy);
            }
            (
                load_change(store, &source_revision)?.tree,
                escape(from_expr.as_bytes()),
            )
        }
        None if current.parents.is_empty() => (
            super::integrate::empty_tree_id(store)?,
            "empty tree".to_owned(),
        ),
        None => {
            let source_revision = revset::resolve_with(repo, store, idx, Some(view), "@-")?;
            if source_revision == *active_wc {
                return Err(CliError::RestoreFromWorkingCopy);
            }
            (load_change(store, &source_revision)?.tree, "@-".to_owned())
        }
    };

    let (target_tree, resolved_paths) = if paths.is_empty() {
        (source_tree, Vec::new())
    } else {
        let mut cache = TreeCache::new(store);
        let folding = repo.config().name_folding();
        let mut resolver = RestoreResolver::new();
        let resolved_paths = resolve_restore_paths(
            &mut resolver,
            &mut cache,
            &current.tree,
            &source_tree,
            paths,
            folding,
        )?;
        let target_tree =
            apply_restore_paths(&mut cache, &current.tree, &source_tree, &resolved_paths)?;
        (target_tree, resolved_paths)
    };
    Ok(RestorePlan {
        current,
        target_tree,
        resolved_paths,
        source_label,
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
        let mut budget = TreeBudget::default();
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
                    if cache.entry_has_content(entry, depth, EmptyDirs::Omit, &mut budget)? {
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
        let mut budget = TreeBudget::default();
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
                &mut budget,
            )? || self.frontier_has_sibling_case_variant(
                cache,
                &source_dirs,
                depth,
                comp,
                &key,
                folding,
                &mut budget,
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
        budget: &mut TreeBudget,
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
                        if cache.entry_has_content(
                            entry,
                            depth,
                            EmptyDirs::Omit,
                            &mut ctx.budget,
                        )? {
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
                        if cache.entry_has_content(
                            entry,
                            depth,
                            EmptyDirs::Omit,
                            &mut ctx.budget,
                        )? {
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

/// Resolves a user restore path against `current_root` and `source_root`.
/// Empty paths (representing `.`) are returned unchanged.
/// On volumes without name folding, returns `path` if it exists in `source` or
/// `current`, and errors with [`CliError::PathNotFound`] otherwise.
/// On volumes that fold case or Unicode normalization, prefers an exact match
/// in `source` or `current`; otherwise falls back to an unambiguous folded
/// match, erroring if no path matches or if multiple distinct spellings match.
pub(crate) fn resolve_restore_path(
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
pub(crate) fn apply_restore_paths(
    cache: &mut TreeCache<'_>,
    current_root: &ObjectId,
    source_root: &ObjectId,
    resolved_paths: &[Vec<u8>],
) -> Result<ObjectId, CliError> {
    if resolved_paths.iter().any(|p| p.is_empty()) {
        return Ok(source_root.clone());
    }
    let mut budget = TreeBudget::default();
    let mut patches = Vec::with_capacity(resolved_paths.len());
    for path in resolved_paths {
        let patch = match cache.entry_at(source_root, path)? {
            None => TreePatch::Remove,
            Some(entry) => {
                if entry.kind == EntryKind::Directory {
                    if let Some(sub) = cache.try_load(&entry.target)? {
                        let depth = path.split(|&b| b == b'/').count();
                        if cache.subtree_has_leaf(&sub, depth, EmptyDirs::Omit, &mut budget)? {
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
mod tests;
