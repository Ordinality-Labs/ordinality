//! Local 3-way structural tree merger built on top of [`crate::wc::merge::merge_text`].
//!
//! Merges `(base, ours, theirs)` canonical [`Tree`] objects deterministically
//! in a single recursive pass backed by [`crate::wc::tree::TreeCache`]:
//! - Identical subtrees (`ours == theirs`, `ours == base`, `theirs == base`)
//!   short-circuit in O(1) without reading untouched child trees.
//! - Non-overlapping UTF-8 text edits merge cleanly.
//! - Overlapping text edits, binary files, mode mismatches, symlinks,
//!   add/add, modify/delete, and file/directory collisions are recorded as
//!   first-class [`EntryKind::Conflict`] entries in the resulting [`Tree`].

use std::rc::Rc;

#[cfg(test)]
use pqvcs_kernel::chunk::read_file;
#[cfg(test)]
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
#[cfg(test)]
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{ConflictOrigin, EntryKind, Tree, TreeEntry};
#[cfg(test)]
use pqvcs_kernel::history::{ConflictSide, MultiConflict};
use pqvcs_kernel::store::ObjectStore;
#[cfg(test)]
use pqvcs_kernel::KernelError;

use crate::wc::resolution_cache::ResolutionCache;
#[cfg(test)]
use crate::wc::state::Entry;
use crate::wc::tree::{join, EntryClass, TreeBudget, TreeCache, TreeStats};
use pqvcs_cli_core::error::CliError;

mod conflicts;
mod leaf;

pub use conflicts::{
    conflict_paths, conflict_paths_with_cache, first_conflict_path, first_conflict_path_with_cache,
};
use conflicts::{finish_dir_entry, record_merge_summary, store_tree_cached, MergeSubtreeSummary};
#[cfg(test)]
use leaf::{compose_exprs, resolve_expr, ConflictExpr, MergedPath};
use leaf::{merge_leaf_entries, resolve_collision};

/// Result of a 3-way tree merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeMergeResult {
    /// The resulting canonical [`Tree`] ID stored in the object store.
    pub tree: ObjectId,
    /// Repository-relative paths that ended in [`EntryKind::Conflict`], sorted.
    pub conflicts: Vec<Vec<u8>>,
    /// Repository-relative paths automatically resolved from the local
    /// resolution cache, sorted.
    pub auto_resolved: Vec<Vec<u8>>,
}

fn collect_entry_conflicts(
    ctx: &mut MergeCtx<'_, '_, '_>,
    prefix: &[u8],
    depth: usize,
    entry: &TreeEntry,
) -> Result<(), CliError> {
    if entry.kind == EntryKind::Conflict {
        ctx.conflicts.push(join(prefix, &entry.name));
    } else if entry.kind == EntryKind::Directory {
        let child_depth = depth.saturating_add(1);
        let path = join(prefix, &entry.name);
        ctx.cache.collect_optional_conflict_paths(
            &entry.target,
            &path,
            child_depth,
            &mut ctx.budget,
            &mut ctx.conflicts,
        )?;
    }
    Ok(())
}

/// Performs a deterministic 3-way merge of `ours_tree` and `theirs_tree`
/// relative to `base_tree`, recording unresolved paths as [`MultiConflict`]
/// (or `pqvcs/conflict/v1` when 3-term) objects with `origin`.
pub fn merge_trees(
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    base_tree: &ObjectId,
    ours_tree: &ObjectId,
    theirs_tree: &ObjectId,
    origin: ConflictOrigin,
) -> Result<TreeMergeResult, CliError> {
    let mut cache = TreeCache::new(store);
    merge_trees_deterministic(
        &mut cache,
        hash_alg,
        base_tree,
        ours_tree,
        theirs_tree,
        origin,
    )
}

struct MergeCtx<'a, 'b, 'c> {
    pub(super) cache: &'a mut TreeCache<'b>,
    pub(super) hash_alg: HashAlgorithm,
    pub(super) origin: ConflictOrigin,
    budget: TreeBudget,
    conflicts: Vec<Vec<u8>>,
    pub(super) auto_resolved: Vec<Vec<u8>>,
    pub(super) resolution_cache: Option<&'c ResolutionCache>,
    pub(super) now: u64,
}

/// Deterministic recursive 3-way tree merge using a shared [`TreeCache`] without
/// consulting any local resolution cache (for rehearsal, merge-base, and parent trees).
pub fn merge_trees_deterministic(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    base_tree: &ObjectId,
    ours_tree: &ObjectId,
    theirs_tree: &ObjectId,
    origin: ConflictOrigin,
) -> Result<TreeMergeResult, CliError> {
    merge_trees_with_resolution_cache(
        cache,
        hash_alg,
        base_tree,
        ours_tree,
        theirs_tree,
        origin,
        None,
    )
}

/// Performs a deterministic recursive 3-way tree merge using a shared
/// [`TreeCache`] and optional local [`ResolutionCache`].
///
/// When `resolution_cache` is `Some`, unresolved conflicts (after automatic
/// 3-way text merge fails) are looked up by canonical `(bases, adds)` key and
/// replayed if a valid cached resolution exists in the local object store.
pub fn merge_trees_with_resolution_cache(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    base_tree: &ObjectId,
    ours_tree: &ObjectId,
    theirs_tree: &ObjectId,
    origin: ConflictOrigin,
    resolution_cache: Option<&ResolutionCache>,
) -> Result<TreeMergeResult, CliError> {
    if ours_tree == theirs_tree {
        let mut budget = TreeBudget::default();
        let mut conflicts = Vec::new();
        cache.collect_conflict_paths(ours_tree, b"", 0, &mut budget, &mut conflicts)?;
        conflicts.sort();
        conflicts.dedup();
        return Ok(TreeMergeResult {
            tree: ours_tree.clone(),
            conflicts,
            auto_resolved: Vec::new(),
        });
    }
    if ours_tree == base_tree {
        let mut budget = TreeBudget::default();
        let mut conflicts = Vec::new();
        cache.collect_conflict_paths(theirs_tree, b"", 0, &mut budget, &mut conflicts)?;
        conflicts.sort();
        conflicts.dedup();
        return Ok(TreeMergeResult {
            tree: theirs_tree.clone(),
            conflicts,
            auto_resolved: Vec::new(),
        });
    }
    if theirs_tree == base_tree {
        let mut budget = TreeBudget::default();
        let mut conflicts = Vec::new();
        cache.collect_conflict_paths(ours_tree, b"", 0, &mut budget, &mut conflicts)?;
        conflicts.sort();
        conflicts.dedup();
        return Ok(TreeMergeResult {
            tree: ours_tree.clone(),
            conflicts,
            auto_resolved: Vec::new(),
        });
    }

    let base = cache.load(base_tree)?;
    let ours = cache.load(ours_tree)?;
    let theirs = cache.load(theirs_tree)?;

    let mut ctx = MergeCtx {
        cache,
        hash_alg,
        origin,
        budget: TreeBudget::default(),
        conflicts: Vec::new(),
        auto_resolved: Vec::new(),
        resolution_cache,
        now: SystemClock.now(),
    };
    let (entries, summary) = merge_dir_entries(
        &mut ctx,
        Some(Rc::clone(&base)),
        Some(Rc::clone(&ours)),
        Some(Rc::clone(&theirs)),
        b"",
        0,
    )?;

    ctx.conflicts.sort();
    ctx.conflicts.dedup();
    ctx.auto_resolved.sort();
    ctx.auto_resolved.dedup();

    let effective_summary = if !ctx.conflicts.is_empty() {
        MergeSubtreeSummary::Conflicted
    } else {
        summary
    };

    let tree_id = if entries == ours.entries() {
        record_merge_summary(ctx.cache, ours_tree, effective_summary);
        ours_tree.clone()
    } else if entries == theirs.entries() {
        record_merge_summary(ctx.cache, theirs_tree, effective_summary);
        theirs_tree.clone()
    } else if entries == base.entries() {
        record_merge_summary(ctx.cache, base_tree, effective_summary);
        base_tree.clone()
    } else {
        store_tree_cached(ctx.cache, entries, effective_summary)?
    };

    Ok(TreeMergeResult {
        tree: tree_id,
        conflicts: ctx.conflicts,
        auto_resolved: ctx.auto_resolved,
    })
}

enum Classified<'a> {
    Absent,
    Leaf(&'a TreeEntry),
    ExpandedDir(&'a TreeEntry, Rc<Tree>),
}

fn classify_opt<'a>(
    cache: &mut TreeCache<'_>,
    entry: Option<&'a TreeEntry>,
) -> Result<Classified<'a>, CliError> {
    let Some(entry) = entry else {
        return Ok(Classified::Absent);
    };
    match cache.classify_entry(entry)? {
        EntryClass::ExpandedDir(sub) => Ok(Classified::ExpandedDir(entry, sub)),
        EntryClass::Leaf => Ok(Classified::Leaf(entry)),
    }
}

pub(super) enum EntryStep<'a> {
    Done(Option<TreeEntry>),
    Recurse {
        name: &'a [u8],
        path: Vec<u8>,
        b: Option<(&'a TreeEntry, Rc<Tree>)>,
        o: Option<(&'a TreeEntry, Rc<Tree>)>,
        t: Option<(&'a TreeEntry, Rc<Tree>)>,
    },
}

struct UnionEntry<'a> {
    name: &'a [u8],
    b: Option<&'a TreeEntry>,
    o: Option<&'a TreeEntry>,
    t: Option<&'a TreeEntry>,
}

fn next_union_entry<'a>(
    b_entries: &'a [TreeEntry],
    o_entries: &'a [TreeEntry],
    t_entries: &'a [TreeEntry],
    bi: &mut usize,
    oi: &mut usize,
    ti: &mut usize,
) -> Option<UnionEntry<'a>> {
    let b_peek = b_entries.get(*bi);
    let o_peek = o_entries.get(*oi);
    let t_peek = t_entries.get(*ti);
    let name = [
        b_peek.map(|e| e.name.as_slice()),
        o_peek.map(|e| e.name.as_slice()),
        t_peek.map(|e| e.name.as_slice()),
    ]
    .into_iter()
    .flatten()
    .min()?;

    let b = b_peek.filter(|e| e.name.as_slice() == name);
    if b.is_some() {
        *bi = bi.saturating_add(1);
    }
    let o = o_peek.filter(|e| e.name.as_slice() == name);
    if o.is_some() {
        *oi = oi.saturating_add(1);
    }
    let t = t_peek.filter(|e| e.name.as_slice() == name);
    if t.is_some() {
        *ti = ti.saturating_add(1);
    }
    Some(UnionEntry { name, b, o, t })
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn resolve_entry_step<'a>(
    ctx: &mut MergeCtx<'_, '_, '_>,
    prefix: &[u8],
    depth: usize,
    name: &'a [u8],
    b: Option<&'a TreeEntry>,
    o: Option<&'a TreeEntry>,
    t: Option<&'a TreeEntry>,
) -> Result<EntryStep<'a>, CliError> {
    ctx.budget
        .enter_raw(depth, prefix.len(), std::iter::once(name.len()))?;

    // O(1) subtree short-circuits: reuse identical subtrees without recursing
    // into 3-way merge. `merge_dir_entries` centralizes conflict verification
    // and full `TreeBudget` charging via `collect_entry_conflicts`.
    if o == t {
        return Ok(EntryStep::Done(o.cloned()));
    }
    if o == b {
        return Ok(EntryStep::Done(t.cloned()));
    }
    if t == b {
        return Ok(EntryStep::Done(o.cloned()));
    }

    let path = join(prefix, name);
    let child_depth = depth.saturating_add(1);
    let cb = classify_opt(ctx.cache, b)?;
    let co = classify_opt(ctx.cache, o)?;
    let ct = classify_opt(ctx.cache, t)?;

    match (cb, co, ct) {
        (cb, Classified::ExpandedDir(oe, ot), Classified::ExpandedDir(te, tt)) => {
            let b_pair = match cb {
                Classified::ExpandedDir(be, bt) => Some((be, bt)),
                _ => None,
            };
            Ok(EntryStep::Recurse {
                name,
                path,
                b: b_pair,
                o: Some((oe, ot)),
                t: Some((te, tt)),
            })
        }
        (Classified::Leaf(_), Classified::ExpandedDir(oe, _), Classified::Absent) => {
            Ok(EntryStep::Done(Some(oe.clone())))
        }
        (Classified::Leaf(_), Classified::Absent, Classified::ExpandedDir(te, _)) => {
            Ok(EntryStep::Done(Some(te.clone())))
        }
        (Classified::ExpandedDir(be, bt), Classified::ExpandedDir(oe, ot), Classified::Absent) => {
            Ok(EntryStep::Recurse {
                name,
                path,
                b: Some((be, bt)),
                o: Some((oe, ot)),
                t: None,
            })
        }
        (Classified::ExpandedDir(be, bt), Classified::Absent, Classified::ExpandedDir(te, tt)) => {
            Ok(EntryStep::Recurse {
                name,
                path,
                b: Some((be, bt)),
                o: None,
                t: Some((te, tt)),
            })
        }
        (cb, Classified::ExpandedDir(oe, ot), Classified::Leaf(te)) => {
            let b_sub = match &cb {
                Classified::ExpandedDir(_, bt) => Some(bt.as_ref()),
                _ => None,
            };
            if dir_has_surviving_entries(
                ctx.cache,
                b_sub,
                &ot,
                &path,
                child_depth,
                &mut ctx.budget,
            )? {
                resolve_collision(ctx, name, &path, b, Some(oe), Some(te))
            } else {
                Ok(EntryStep::Done(Some(te.clone())))
            }
        }
        (cb, Classified::Leaf(oe), Classified::ExpandedDir(te, tt)) => {
            let b_sub = match &cb {
                Classified::ExpandedDir(_, bt) => Some(bt.as_ref()),
                _ => None,
            };
            if dir_has_surviving_entries(
                ctx.cache,
                b_sub,
                &tt,
                &path,
                child_depth,
                &mut ctx.budget,
            )? {
                resolve_collision(ctx, name, &path, b, Some(oe), Some(te))
            } else {
                Ok(EntryStep::Done(Some(oe.clone())))
            }
        }
        (Classified::ExpandedDir(_, _), co, ct) => {
            // Neither `ours` nor `theirs` has descendants under `path/`.
            // All of `base`'s descendants are deleted on both sides, so at
            // `path` itself the effective flattened base entry is `None`.
            match (co, ct) {
                (Classified::Absent, Classified::Leaf(te)) => Ok(EntryStep::Done(Some(te.clone()))),
                (Classified::Leaf(oe), Classified::Absent) => Ok(EntryStep::Done(Some(oe.clone()))),
                (Classified::Leaf(oe), Classified::Leaf(te)) => {
                    resolve_collision(ctx, name, &path, None, Some(oe), Some(te))
                }
                _ => Ok(EntryStep::Done(None)),
            }
        }
        (cb, co, ct) => {
            let b_leaf = match cb {
                Classified::Leaf(e) => Some(e),
                _ => None,
            };
            let o_leaf = match co {
                Classified::Leaf(e) => Some(e),
                _ => None,
            };
            let t_leaf = match ct {
                Classified::Leaf(e) => Some(e),
                _ => None,
            };
            let (merged_entry, was_auto_resolved) = merge_leaf_entries(
                ctx.cache.store(),
                ctx.hash_alg,
                ctx.origin,
                name,
                b_leaf,
                o_leaf,
                t_leaf,
                ctx.resolution_cache,
                ctx.now,
            )?;
            if was_auto_resolved {
                ctx.auto_resolved.push(path);
            }
            Ok(EntryStep::Done(merged_entry))
        }
    }
}

fn prefetch_merge_dir_children(
    cache: &mut TreeCache<'_>,
    b_entries: &[TreeEntry],
    o_entries: &[TreeEntry],
    t_entries: &[TreeEntry],
) {
    let mut candidates: Vec<&ObjectId> = Vec::new();
    let (mut bi, mut oi, mut ti) = (0usize, 0usize, 0usize);
    while let Some(UnionEntry { b, o, t, .. }) =
        next_union_entry(b_entries, o_entries, t_entries, &mut bi, &mut oi, &mut ti)
    {
        if o == t {
            if let Some(entry) = o
                && entry.kind == EntryKind::Directory
                && !cache.is_clean_conflict_summary(&entry.target)
            {
                candidates.push(&entry.target);
            }
            continue;
        }
        if o == b {
            if let Some(entry) = t
                && entry.kind == EntryKind::Directory
                && !cache.is_clean_conflict_summary(&entry.target)
            {
                candidates.push(&entry.target);
            }
            continue;
        }
        if t == b {
            if let Some(entry) = o
                && entry.kind == EntryKind::Directory
                && !cache.is_clean_conflict_summary(&entry.target)
            {
                candidates.push(&entry.target);
            }
            continue;
        }
        for entry in [b, o, t].into_iter().flatten() {
            if entry.kind == EntryKind::Directory {
                candidates.push(&entry.target);
            }
        }
    }
    cache.prefetch_trees(&candidates);
}

struct PendingDir {
    name: Vec<u8>,
    b_target: Option<ObjectId>,
    o_target: Option<ObjectId>,
    t_target: Option<ObjectId>,
}

struct MergeDirFrame {
    base: Option<Rc<Tree>>,
    ours: Option<Rc<Tree>>,
    theirs: Option<Rc<Tree>>,
    prefix: Vec<u8>,
    depth: usize,
    bi: usize,
    oi: usize,
    ti: usize,
    out: Vec<TreeEntry>,
    summary: MergeSubtreeSummary,
    pending: Option<PendingDir>,
}

fn enter_merge_dir_frame(
    ctx: &mut MergeCtx<'_, '_, '_>,
    base: Option<Rc<Tree>>,
    ours: Option<Rc<Tree>>,
    theirs: Option<Rc<Tree>>,
    prefix: Vec<u8>,
    depth: usize,
    pending: Option<PendingDir>,
) -> Result<MergeDirFrame, CliError> {
    ctx.budget.check_depth(depth)?;
    let b_entries = base.as_deref().map_or(&[][..], Tree::entries);
    let o_entries = ours.as_deref().map_or(&[][..], Tree::entries);
    let t_entries = theirs.as_deref().map_or(&[][..], Tree::entries);
    prefetch_merge_dir_children(ctx.cache, b_entries, o_entries, t_entries);
    Ok(MergeDirFrame {
        base,
        ours,
        theirs,
        prefix,
        depth,
        bi: 0,
        oi: 0,
        ti: 0,
        out: Vec::new(),
        summary: MergeSubtreeSummary::Clean(TreeStats::default()),
        pending,
    })
}

fn merge_dir_entries(
    ctx: &mut MergeCtx<'_, '_, '_>,
    base: Option<Rc<Tree>>,
    ours: Option<Rc<Tree>>,
    theirs: Option<Rc<Tree>>,
    prefix: &[u8],
    depth: usize,
) -> Result<(Vec<TreeEntry>, MergeSubtreeSummary), CliError> {
    let mut stack = vec![enter_merge_dir_frame(
        ctx,
        base,
        ours,
        theirs,
        prefix.to_vec(),
        depth,
        None,
    )?];

    while let Some(frame) = stack.last_mut() {
        let next_step = {
            let b_entries = frame.base.as_deref().map_or(&[][..], Tree::entries);
            let o_entries = frame.ours.as_deref().map_or(&[][..], Tree::entries);
            let t_entries = frame.theirs.as_deref().map_or(&[][..], Tree::entries);
            match next_union_entry(
                b_entries,
                o_entries,
                t_entries,
                &mut frame.bi,
                &mut frame.oi,
                &mut frame.ti,
            ) {
                Some(UnionEntry { name, b, o, t }) => {
                    match resolve_entry_step(ctx, &frame.prefix, frame.depth, name, b, o, t)? {
                        EntryStep::Done(Some(entry)) => {
                            collect_entry_conflicts(ctx, &frame.prefix, frame.depth, &entry)?;
                            frame.summary.record_entry(ctx.cache, &entry);
                            frame.out.push(entry);
                            Some(None)
                        }
                        EntryStep::Done(None) => Some(None),
                        EntryStep::Recurse {
                            name,
                            path,
                            b,
                            o,
                            t,
                        } => Some(Some((
                            frame.depth.saturating_add(1),
                            path,
                            PendingDir {
                                name: name.to_vec(),
                                b_target: b.as_ref().map(|(e, _)| e.target.clone()),
                                o_target: o.as_ref().map(|(e, _)| e.target.clone()),
                                t_target: t.as_ref().map(|(e, _)| e.target.clone()),
                            },
                            b.map(|(_, tree)| tree),
                            o.map(|(_, tree)| tree),
                            t.map(|(_, tree)| tree),
                        ))),
                    }
                }
                None => None,
            }
        };

        match next_step {
            Some(Some((child_depth, path, pending, b_tree, o_tree, t_tree))) => {
                let child = enter_merge_dir_frame(
                    ctx,
                    b_tree,
                    o_tree,
                    t_tree,
                    path,
                    child_depth,
                    Some(pending),
                )?;
                stack.push(child);
            }
            Some(None) => {}
            None => {
                let Some(finished) = stack.pop() else {
                    break;
                };
                if let Some(parent) = stack.last_mut()
                    && let Some(pending) = finished.pending
                {
                    if let Some(entry) = finish_dir_entry(
                        ctx.cache,
                        &pending.name,
                        finished.out,
                        finished.summary,
                        pending.b_target.as_ref().zip(finished.base.as_deref()),
                        pending.o_target.as_ref().zip(finished.ours.as_deref()),
                        pending.t_target.as_ref().zip(finished.theirs.as_deref()),
                    )? {
                        parent
                            .summary
                            .record_child_dir(entry.name.len(), finished.summary);
                        parent.out.push(entry);
                    }
                } else {
                    return Ok((finished.out, finished.summary));
                }
            }
        }
    }

    Ok((Vec::new(), MergeSubtreeSummary::Clean(TreeStats::default())))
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

struct SurvivingFrame<'a> {
    base_tree: TreeRef<'a>,
    dir_tree: TreeRef<'a>,
    prefix: Vec<u8>,
    depth: usize,
    idx: usize,
}

/// Returns `true` when `dir_tree` has at least one flattened entry (under
/// `EmptyDirs::Keep` semantics) that differs from `base_tree`, meaning the
/// directory side retains surviving entries when merged against an absent or
/// leaf sibling on the other side.
fn dir_has_surviving_entries(
    cache: &mut TreeCache<'_>,
    base_tree: Option<&Tree>,
    dir_tree: &Tree,
    prefix: &[u8],
    depth: usize,
    budget: &mut TreeBudget,
) -> Result<bool, CliError> {
    let Some(base_tree) = base_tree else {
        return Ok(!dir_tree.entries().is_empty());
    };
    budget.check_depth(depth)?;
    let mut stack = vec![SurvivingFrame {
        base_tree: TreeRef::Borrowed(base_tree),
        dir_tree: TreeRef::Borrowed(dir_tree),
        prefix: prefix.to_vec(),
        depth,
        idx: 0,
    }];

    while let Some(frame) = stack.last_mut() {
        let next_child = {
            let Some(d_entry) = frame.dir_tree.as_tree().entries().get(frame.idx) else {
                stack.pop();
                continue;
            };
            frame.idx = frame.idx.saturating_add(1);
            budget.enter_raw(
                frame.depth,
                frame.prefix.len(),
                std::iter::once(d_entry.name.len()),
            )?;
            let b_entry = frame.base_tree.as_tree().get(&d_entry.name);
            if b_entry == Some(d_entry) {
                None
            } else {
                match cache.classify_entry(d_entry)? {
                    EntryClass::Leaf => return Ok(true),
                    EntryClass::ExpandedDir(d_sub) => {
                        let b_sub = match b_entry {
                            Some(be) => match cache.classify_entry(be)? {
                                EntryClass::ExpandedDir(sub) => Some(sub),
                                EntryClass::Leaf => None,
                            },
                            None => None,
                        };
                        match b_sub {
                            None => {
                                if !d_sub.entries().is_empty() {
                                    return Ok(true);
                                }
                                None
                            }
                            Some(b_sub) => Some(SurvivingFrame {
                                base_tree: TreeRef::Owned(b_sub),
                                dir_tree: TreeRef::Owned(d_sub),
                                prefix: join(&frame.prefix, &d_entry.name),
                                depth: frame.depth.saturating_add(1),
                                idx: 0,
                            }),
                        }
                    }
                }
            }
        };

        if let Some(child) = next_child {
            budget.check_depth(child.depth)?;
            stack.push(child);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod conflict_memo_tests;
#[cfg(test)]
mod conflict_propagation_tests;
#[cfg(test)]
mod prefetch_tests;
#[cfg(test)]
mod resolved_dir_tests;
#[cfg(test)]
mod tests;
