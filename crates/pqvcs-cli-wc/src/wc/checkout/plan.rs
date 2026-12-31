use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::ObjectKind;

use super::{clash_losers, reason_of, REPOSITORY_ALIAS};
use crate::wc::portable::{is_hfs_repository_alias, windows_name_problem, NameFolding, Problem};
use crate::wc::state::{self, Entry};
use crate::wc::tree::{join, CachedObject, TreeBudget, TreeCache, TreeDiffEntry};

/// Target entries split into writable leaves and Unmaterialized_Paths, plus the
/// diff and submodule-filtered source removal candidates collected in one pass.
#[derive(Debug, Default)]
pub(super) struct Plan {
    pub(super) from_budget: TreeBudget,
    pub(super) to_budget: TreeBudget,
    /// Leaves that can be written here, by path, excluding paths at or below a
    /// submodule in either `from` or `to`.
    pub(super) wanted: BTreeMap<Vec<u8>, Entry>,
    /// Shallowest paths that can't, with their entries and reasons.
    pub(super) unmat: BTreeMap<Vec<u8>, (Entry, Vec<u8>)>,
    /// Structural `(from, to)` diff entries under `EmptyDirs::Omit` semantics.
    pub(super) diff: BTreeMap<Vec<u8>, TreeDiffEntry>,
    /// Source leaf paths that are candidates for removal, already excluding
    /// paths at or below a submodule in either `from` or `to`.
    pub(super) removal_candidates: BTreeSet<Vec<u8>>,
    /// Whether any decoded directory in `to` was an empty-directory marker.
    pub(super) to_saw_empty_dir: bool,
    /// Whether any visited entry in `to` was a submodule.
    pub(super) to_saw_submodule: bool,
}

/// Platform-specific name problem for a single Tree component.
pub(crate) fn name_problem_for_platform(
    name: &[u8],
    is_windows: bool,
    is_macos: bool,
) -> Option<Problem> {
    if is_windows {
        windows_name_problem(name)
    } else if is_macos {
        std::str::from_utf8(name)
            .is_err()
            .then_some(Problem::NotUtf8)
    } else {
        None
    }
}

/// Whether `set` contains `path` or any path strictly below `path`.
fn has_at_or_below(set: &BTreeSet<Vec<u8>>, path: &[u8]) -> bool {
    if set.is_empty() {
        return false;
    }
    if set.contains(path) {
        return true;
    }
    let mut prefix = Vec::with_capacity(path.len().saturating_add(1));
    prefix.extend_from_slice(path);
    prefix.push(b'/');
    set.range(prefix.clone()..)
        .next()
        .is_some_and(|k| k.starts_with(&prefix))
}

enum TreeRef<'a> {
    Borrowed(&'a Tree),
    Owned(Rc<Tree>),
}

impl TreeRef<'_> {
    fn as_tree(&self) -> &Tree {
        match self {
            Self::Borrowed(tree) => tree,
            Self::Owned(tree) => tree,
        }
    }
}

fn record_removed_from_leaf(
    entry: &TreeEntry,
    path: Vec<u8>,
    in_sub: bool,
    record_diff: bool,
    plan: &mut Plan,
) {
    if record_diff {
        let old = Entry {
            kind: entry.kind,
            target: entry.target.clone(),
        };
        plan.diff.insert(
            path.clone(),
            TreeDiffEntry {
                old: Some(old),
                new: None,
            },
        );
    }
    if !in_sub {
        plan.removal_candidates.insert(path);
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_from_tree_leaves(
    cache: &mut TreeCache<'_>,
    tree: &Tree,
    prefix: &[u8],
    depth: usize,
    in_submodule: bool,
    record_diff: bool,
    plan: &mut Plan,
) -> Result<(), CliError> {
    fn enter<'a>(
        cache: &mut TreeCache<'_>,
        tree: TreeRef<'a>,
        prefix: Vec<u8>,
        depth: usize,
        in_submodule: bool,
        plan: &mut Plan,
    ) -> Result<(TreeRef<'a>, Vec<u8>, usize, bool, usize), CliError> {
        let entries = tree.as_tree().entries();
        plan.from_budget
            .enter_raw(depth, prefix.len(), entries.iter().map(|e| e.name.len()))?;
        let to_prefetch: Vec<&ObjectId> = entries
            .iter()
            .filter(|e| e.kind == EntryKind::Directory && !cache.is_inspected(&e.target))
            .map(|e| &e.target)
            .collect();
        if !to_prefetch.is_empty() {
            cache.prefetch_objects(&to_prefetch);
        }
        Ok((tree, prefix, depth, in_submodule, 0))
    }
    let mut stack = vec![enter(
        cache,
        TreeRef::Borrowed(tree),
        prefix.to_vec(),
        depth,
        in_submodule,
        plan,
    )?];
    while let Some((cur, cur_prefix, cur_depth, cur_in_sub, idx)) = stack.last_mut() {
        let Some(entry) = cur.as_tree().entries().get(*idx) else {
            stack.pop();
            continue;
        };
        *idx = idx.saturating_add(1);
        let path = join(cur_prefix, &entry.name);
        let entry_in_sub = *cur_in_sub || entry.kind == EntryKind::Submodule;
        let child_depth = cur_depth.saturating_add(1);
        if entry.kind == EntryKind::Directory
            && let Some(sub) = cache.try_load(&entry.target)?
        {
            let child = enter(
                cache,
                TreeRef::Owned(sub),
                path,
                child_depth,
                entry_in_sub,
                plan,
            )?;
            stack.push(child);
            continue;
        }
        record_removed_from_leaf(entry, path, entry_in_sub, record_diff, plan);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn collect_from_entry_leaves(
    cache: &mut TreeCache<'_>,
    entry: &TreeEntry,
    prefix: &[u8],
    depth: usize,
    in_submodule: bool,
    record_diff: bool,
    plan: &mut Plan,
) -> Result<(), CliError> {
    let path = join(prefix, &entry.name);
    let entry_in_sub = in_submodule || entry.kind == EntryKind::Submodule;
    if entry.kind == EntryKind::Directory
        && let Some(sub) = cache.try_load(&entry.target)?
    {
        return collect_from_tree_leaves(
            cache,
            &sub,
            &path,
            depth.saturating_add(1),
            entry_in_sub,
            record_diff,
            plan,
        );
    }
    record_removed_from_leaf(entry, path, entry_in_sub, record_diff, plan);
    Ok(())
}

struct PlanFrame<'a> {
    from: Option<TreeRef<'a>>,
    to: TreeRef<'a>,
    prefix: Vec<u8>,
    depth: usize,
    losers: BTreeSet<usize>,
    in_unmat: bool,
    in_from_submodule: bool,
    in_to_submodule: bool,
    from_idx: usize,
    to_idx: usize,
}

#[allow(clippy::too_many_arguments)]
fn enter_plan_frame<'a>(
    cache: &mut TreeCache<'_>,
    from: Option<TreeRef<'a>>,
    to: TreeRef<'a>,
    prefix: Vec<u8>,
    depth: usize,
    folding: NameFolding,
    prior_unmat: &BTreeSet<Vec<u8>>,
    in_unmat: bool,
    in_from_submodule: bool,
    in_to_submodule: bool,
    plan: &mut Plan,
) -> Result<PlanFrame<'a>, CliError> {
    if let Some(from_tree) = from.as_ref().map(TreeRef::as_tree) {
        plan.from_budget.enter(from_tree, &prefix)?;
    }
    plan.to_budget.enter(to.as_tree(), &prefix)?;
    let losers = if folding.any() {
        let names: Vec<&[u8]> = to
            .as_tree()
            .entries()
            .iter()
            .map(|e| e.name.as_slice())
            .collect();
        clash_losers(&names, folding)
    } else {
        BTreeSet::new()
    };
    prefetch_target_objects(
        cache,
        from.as_ref().map(TreeRef::as_tree),
        to.as_tree(),
        &losers,
        &prefix,
        prior_unmat,
        in_unmat,
    );
    Ok(PlanFrame {
        from,
        to,
        prefix,
        depth,
        losers,
        in_unmat,
        in_from_submodule,
        in_to_submodule,
        from_idx: 0,
        to_idx: 0,
    })
}

/// Walks the source Tree `from` and target Tree `to` together in one pass,
/// splitting target entries into writable leaves (`plan.wanted`) and
/// Unmaterialized_Paths (`plan.unmat`) while simultaneously recording the
/// structural `(from, to)` diff (`plan.diff`) and submodule-filtered source
/// removal candidates (`plan.removal_candidates`) (Requirements 3.4, 3.6,
/// 10.1, 10.2, 11.2). Names are checked in every directory that changed; an
/// entry equal to the source's is skipped unless it is at, above, or below a
/// prior Unmaterialized_Path that may now be materializable.
#[allow(clippy::too_many_arguments)]
pub(super) fn plan_and_diff_trees(
    cache: &mut TreeCache<'_>,
    from: Option<&Tree>,
    to: &Tree,
    prefix: &[u8],
    depth: usize,
    folding: NameFolding,
    prior_unmat: &BTreeSet<Vec<u8>>,
    in_unmat: bool,
    in_from_submodule: bool,
    in_to_submodule: bool,
    plan: &mut Plan,
) -> Result<(), CliError> {
    let mut stack = vec![enter_plan_frame(
        cache,
        from.map(TreeRef::Borrowed),
        TreeRef::Borrowed(to),
        prefix.to_vec(),
        depth,
        folding,
        prior_unmat,
        in_unmat,
        in_from_submodule,
        in_to_submodule,
        plan,
    )?];

    while let Some(frame) = stack.last_mut() {
        let from_e = frame
            .from
            .as_ref()
            .and_then(|t| t.as_tree().entries().get(frame.from_idx));
        let to_e = frame.to.as_tree().entries().get(frame.to_idx);
        let (from_only, to_step) = match (from_e, to_e) {
            (Some(fe), Some(te)) => match fe.name.cmp(&te.name) {
                Ordering::Less => {
                    frame.from_idx = frame.from_idx.saturating_add(1);
                    (Some(fe), None)
                }
                Ordering::Greater => {
                    let i = frame.to_idx;
                    frame.to_idx = frame.to_idx.saturating_add(1);
                    (None, Some((None, i, te)))
                }
                Ordering::Equal => {
                    let i = frame.to_idx;
                    frame.from_idx = frame.from_idx.saturating_add(1);
                    frame.to_idx = frame.to_idx.saturating_add(1);
                    (None, Some((Some(fe), i, te)))
                }
            },
            (Some(fe), None) => {
                frame.from_idx = frame.from_idx.saturating_add(1);
                (Some(fe), None)
            }
            (None, Some(te)) => {
                let i = frame.to_idx;
                frame.to_idx = frame.to_idx.saturating_add(1);
                (None, Some((None, i, te)))
            }
            (None, None) => {
                stack.pop();
                continue;
            }
        };
        if let Some(from_e) = from_only {
            collect_from_entry_leaves(
                cache,
                from_e,
                &frame.prefix,
                frame.depth,
                frame.in_from_submodule || frame.in_to_submodule,
                true,
                plan,
            )?;
        } else if let Some((from_e, i, to_e)) = to_step
            && let Some(child) = plan_to_entry(
                cache,
                from_e,
                to_e,
                i,
                &frame.losers,
                &frame.prefix,
                frame.depth,
                frame.depth.saturating_add(1),
                folding,
                prior_unmat,
                frame.in_unmat,
                frame.in_from_submodule,
                frame.in_to_submodule,
                plan,
            )?
        {
            stack.push(child);
        }
    }
    Ok(())
}

fn unmat_name_reason(name: &[u8], to_idx: usize, losers: &BTreeSet<usize>) -> Option<Vec<u8>> {
    if is_hfs_repository_alias(name) {
        Some(REPOSITORY_ALIAS.to_vec())
    } else {
        let name_problem =
            name_problem_for_platform(name, cfg!(windows), cfg!(target_os = "macos"));
        name_problem
            .or_else(|| losers.contains(&to_idx).then_some(Problem::CaseClash))
            .map(reason_of)
    }
}

fn prefetch_target_objects(
    cache: &mut TreeCache<'_>,
    from: Option<&Tree>,
    to: &Tree,
    losers: &BTreeSet<usize>,
    prefix: &[u8],
    prior_unmat: &BTreeSet<Vec<u8>>,
    in_unmat: bool,
) {
    let mut to_prefetch: Vec<&ObjectId> = Vec::new();
    let mut from_iter = from.into_iter().flat_map(|t| t.entries().iter()).peekable();
    let mut to_iter = to.entries().iter().enumerate().peekable();
    loop {
        let (from_e, to_idx, to_e) = match (from_iter.peek(), to_iter.peek()) {
            (Some(&fe), Some(&(i, te))) => match fe.name.cmp(&te.name) {
                Ordering::Less => {
                    from_iter.next();
                    if fe.kind == EntryKind::Directory && !cache.is_inspected(&fe.target) {
                        to_prefetch.push(&fe.target);
                    }
                    continue;
                }
                Ordering::Greater => {
                    to_iter.next();
                    (None, i, te)
                }
                Ordering::Equal => {
                    from_iter.next();
                    to_iter.next();
                    (Some(fe), i, te)
                }
            },
            (Some(&fe), None) => {
                from_iter.next();
                if fe.kind == EntryKind::Directory && !cache.is_inspected(&fe.target) {
                    to_prefetch.push(&fe.target);
                }
                continue;
            }
            (None, Some(&(i, te))) => {
                to_iter.next();
                (None, i, te)
            }
            (None, None) => break,
        };
        if unmat_name_reason(&to_e.name, to_idx, losers).is_some() {
            if let Some(fe) = from_e
                && fe.kind == EntryKind::Directory
                && !cache.is_inspected(&fe.target)
            {
                to_prefetch.push(&fe.target);
            }
            continue;
        }
        let same_entry = from_e.is_some_and(|h| h.kind == to_e.kind && h.target == to_e.target);
        if same_entry && !in_unmat {
            let path = join(prefix, &to_e.name);
            if !has_at_or_below(prior_unmat, &path) {
                continue;
            }
        }
        if !cache.is_inspected(&to_e.target) {
            to_prefetch.push(&to_e.target);
        }
        if let Some(fe) = from_e
            && fe.kind == EntryKind::Directory
            && fe.target != to_e.target
            && !cache.is_inspected(&fe.target)
        {
            to_prefetch.push(&fe.target);
        }
    }
    if !to_prefetch.is_empty() {
        cache.prefetch_objects(&to_prefetch);
    }
}

#[allow(clippy::too_many_arguments)]
fn plan_to_entry<'a>(
    cache: &mut TreeCache<'_>,
    from_e: Option<&TreeEntry>,
    to_e: &TreeEntry,
    to_idx: usize,
    losers: &BTreeSet<usize>,
    prefix: &[u8],
    depth: usize,
    child_depth: usize,
    folding: NameFolding,
    prior_unmat: &BTreeSet<Vec<u8>>,
    in_unmat: bool,
    in_from_submodule: bool,
    in_to_submodule: bool,
    plan: &mut Plan,
) -> Result<Option<PlanFrame<'a>>, CliError> {
    let path = join(prefix, &to_e.name);
    let entry = Entry {
        kind: to_e.kind,
        target: to_e.target.clone(),
    };
    let sub_in_from = in_from_submodule || from_e.is_some_and(|h| h.kind == EntryKind::Submodule);
    let sub_in_to = in_to_submodule || to_e.kind == EntryKind::Submodule;
    let any_sub = sub_in_from || sub_in_to;
    let same_entry = from_e.is_some_and(|h| h.kind == to_e.kind && h.target == to_e.target);

    if let Some(why) = unmat_name_reason(&to_e.name, to_idx, losers) {
        plan.unmat.insert(path, (entry, why));
        if let Some(from_e) = from_e {
            collect_from_entry_leaves(cache, from_e, prefix, depth, any_sub, !same_entry, plan)?;
        }
        return Ok(None);
    }

    let revisit = in_unmat || has_at_or_below(prior_unmat, &path);
    if !revisit && same_entry {
        return Ok(None);
    }

    match cache.inspect_object(&to_e.target)? {
        CachedObject::Tree(to_sub) if to_e.kind == EntryKind::Directory => {
            if to_sub.entries().is_empty() {
                plan.to_saw_empty_dir = true;
            }
            let from_sub = match from_e {
                Some(h) if h.kind == EntryKind::Directory => cache.try_load(&h.target)?,
                _ => None,
            };
            if let (Some(h), None) = (from_e, &from_sub) {
                record_removed_from_leaf(h, path.clone(), any_sub, true, plan);
            }
            let child_in_unmat = in_unmat || prior_unmat.contains(&path);
            let child = enter_plan_frame(
                cache,
                from_sub.map(TreeRef::Owned),
                TreeRef::Owned(to_sub),
                path,
                child_depth,
                folding,
                prior_unmat,
                child_in_unmat,
                sub_in_from,
                sub_in_to,
                plan,
            )?;
            Ok(Some(child))
        }
        inspected => {
            let mut is_unmat = false;
            match inspected {
                CachedObject::Other(None) => {
                    plan.unmat.insert(
                        path.clone(),
                        (entry.clone(), state::reason::UNSUPPORTED_KIND.to_vec()),
                    );
                    is_unmat = true;
                }
                // A submodule checkout belongs to Git: Checkout never materializes,
                // replaces or removes it (Requirement 11.2). A non-Git_Link target is
                // still the kind mismatch of Requirement 3.6 below.
                CachedObject::Other(Some(ObjectKind::GitLink))
                    if to_e.kind == EntryKind::Submodule =>
                {
                    plan.to_saw_submodule = true;
                }
                // A deferred Git promisor blob stays unmaterialized unless hydrated
                // on demand before checkout.
                CachedObject::Other(Some(ObjectKind::GitPromisorRef))
                    if matches!(
                        to_e.kind,
                        EntryKind::File | EntryKind::Executable | EntryKind::Symlink
                    ) =>
                {
                    plan.unmat.insert(
                        path.clone(),
                        (entry.clone(), state::reason::PROMISOR_DEFERRED.to_vec()),
                    );
                    is_unmat = true;
                }
                CachedObject::Other(Some(kind)) => {
                    let fits = matches!(
                        (to_e.kind, kind),
                        (
                            EntryKind::File | EntryKind::Executable,
                            ObjectKind::Blob | ObjectKind::FileManifest
                        ) | (EntryKind::Symlink, ObjectKind::Blob)
                            | (EntryKind::Conflict, ObjectKind::Conflict)
                    );
                    if fits {
                        if !any_sub {
                            plan.wanted.insert(path.clone(), entry.clone());
                        }
                    } else {
                        plan.unmat.insert(
                            path.clone(),
                            (entry.clone(), state::reason::KIND_MISMATCH.to_vec()),
                        );
                        is_unmat = true;
                    }
                }
                CachedObject::Tree(_) => {
                    plan.unmat.insert(
                        path.clone(),
                        (entry.clone(), state::reason::KIND_MISMATCH.to_vec()),
                    );
                    is_unmat = true;
                }
            }

            match from_e {
                None => {
                    plan.diff.insert(
                        path,
                        TreeDiffEntry {
                            old: None,
                            new: Some(entry),
                        },
                    );
                }
                Some(h) => {
                    let from_sub = if h.kind == EntryKind::Directory {
                        cache.try_load(&h.target)?
                    } else {
                        None
                    };
                    if let Some(from_sub) = from_sub {
                        plan.diff.insert(
                            path.clone(),
                            TreeDiffEntry {
                                old: None,
                                new: Some(entry),
                            },
                        );
                        collect_from_tree_leaves(
                            cache,
                            &from_sub,
                            &path,
                            child_depth,
                            any_sub,
                            true,
                            plan,
                        )?;
                    } else if !same_entry {
                        plan.diff.insert(
                            path.clone(),
                            TreeDiffEntry {
                                old: Some(Entry {
                                    kind: h.kind,
                                    target: h.target.clone(),
                                }),
                                new: Some(entry),
                            },
                        );
                        if !any_sub {
                            plan.removal_candidates.insert(path);
                        }
                    } else if is_unmat && !any_sub {
                        plan.removal_candidates.insert(path);
                    }
                }
            }
            Ok(None)
        }
    }
}

/// Returns whether a completed normal checkout left `WcState.records`
/// synchronized with `to` so `WcState.base_tree` may be bound to `Some(to)`.
///
/// Any path in `ctx.report.left` retains its stale `from`-tree record or omits
/// an added `to`-tree record (and is skipped by Step 5 pruning), so binding
/// `base_tree` to `Some(to)` would cause downstream `scan` and `status` fast
/// paths to trust diverged records.
pub(super) fn can_bind_base_tree(
    ctx: &super::Ctx<'_>,
    from: &ObjectId,
    from_empty: bool,
    to_saw_submodule: bool,
) -> bool {
    !to_saw_submodule
        && ctx.report.left.is_empty()
        && (ctx.old.base_tree.as_ref() == Some(from) || (from_empty && ctx.old.records.is_empty()))
}

/// Applies `next_delta` onto `old` in place, updates `base_tree` and
/// `summary_flags`, and returns an incremental [`WcStateDelta`] when any
/// records or base-tree metadata changed.
pub(super) fn finalize_wc_state(
    old: &mut crate::wc::state::WcState,
    next_delta: BTreeMap<Vec<u8>, Option<crate::wc::state::WcRecord>>,
    target_tree: Option<&pqvcs_kernel::hash::ObjectId>,
    saw_empty_dir: bool,
) -> Option<crate::wc::state::WcStateDelta> {
    let mut upserts = Vec::new();
    let mut deletes = Vec::new();
    for (path, change) in next_delta {
        match change {
            Some(rec) => upserts.push((path, rec)),
            None => deletes.push(path),
        }
    }
    let prev_base = old.base_tree.clone();
    let prev_flags = old.summary_flags;
    let has_empty = old.has_empty_dirs() || saw_empty_dir;
    let records_changed = !upserts.is_empty() || !deletes.is_empty();
    if records_changed {
        old.records.apply_delta(&upserts, &deletes);
    }
    let flags = if target_tree.is_some() {
        if !records_changed
            && old.base_tree.as_ref() == target_tree
            && old.has_empty_dirs() == has_empty
            && old.has_extended_summary()
        {
            old.summary_flags
        } else {
            old.summary_flags_from_records(has_empty)
        }
    } else {
        0
    };
    old.set_base_tree(target_tree.cloned(), flags);
    let meta_changed = old.base_tree != prev_base || old.summary_flags != prev_flags;
    if upserts.is_empty() && deletes.is_empty() && !meta_changed {
        None
    } else {
        Some(crate::wc::state::WcStateDelta::Records {
            written_ms: old.written_ms,
            upserts,
            deletes,
            base_tree: old.base_tree.clone(),
            summary_flags: old.summary_flags,
            base_tree_stats: old.base_tree_stats,
        })
    }
}

/// The Tree of the active workspace's Working_Copy_Change in the View `view`.
pub(super) fn working_copy_tree(
    repo: &pqvcs_cli_core::repo::Repo,
    view: &ObjectId,
) -> Result<ObjectId, CliError> {
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{Change, View};
    use pqvcs_kernel::store::ObjectStore;
    use pqvcs_kernel::KernelError;

    let view = View::decode(&repo.store().get(view)?).map_err(KernelError::from)?;
    let change = Change::decode(&repo.store().get(repo.workspace_working_copy(&view)?)?)
        .map_err(KernelError::from)?;
    Ok(change.tree)
}

/// Parent for rescue revisions: active workspace's WC revision before the op.
pub(super) fn rescue_parent(
    repo: &pqvcs_cli_core::repo::Repo,
    idx: &pqvcs_cli_core::ops::OpIndex,
) -> Result<ObjectId, CliError> {
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::View;
    use pqvcs_kernel::record::op_type;
    use pqvcs_kernel::store::ObjectStore;
    use pqvcs_kernel::KernelError;

    let err = KernelError::InvalidParams("checkout needs the init operation first");
    let op = idx
        .ops()
        .iter()
        .rev()
        .find(|op| op.op_type != op_type::RESCUE)
        .ok_or(err)?;
    let view_id = op.input_view.as_ref().unwrap_or(&op.output_view);
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let wc = repo.workspace_working_copy(&view).cloned();
    Ok(wc.unwrap_or(view.working_copy))
}

/// Constructs a checkout [`TreeCache`] with configured blob budgets, optional
/// pre-warmed tree and blob caches, and warms `.ord/tree-stats.cache` when
/// `from` does not already have cached root stats.
pub(super) fn warm_tree_cache<'a>(
    store: &'a dyn pqvcs_kernel::store::ObjectStore,
    repo: &pqvcs_cli_core::repo::Repo,
    cached_trees: Option<crate::wc::tree::CachedTrees>,
    cached_blobs: Option<crate::wc::tree::CachedBlobs>,
    from: &ObjectId,
    blob_budget: usize,
    max_blob_bytes: usize,
) -> TreeCache<'a> {
    let mut cache = match (cached_trees, cached_blobs) {
        (Some(trees), Some(blobs)) => {
            TreeCache::with_cached_trees_and_blobs(store, trees, blobs, blob_budget, max_blob_bytes)
        }
        (Some(trees), None) => {
            TreeCache::with_cached_trees_and_blob_budget(store, trees, blob_budget, max_blob_bytes)
        }
        (None, Some(blobs)) => TreeCache::with_cached_trees_and_blobs(
            store,
            crate::wc::tree::CachedTrees::empty(),
            blobs,
            blob_budget,
            max_blob_bytes,
        ),
        (None, None) => TreeCache::with_blob_budget(store, blob_budget, max_blob_bytes),
    };
    if cache.cached_root_stats(from).is_none() {
        cache.load_local_stats(repo);
    }
    cache
}
