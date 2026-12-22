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

use std::cmp::Ordering;
use std::collections::HashSet;
use std::rc::Rc;

use pqvcs_kernel::chunk::{read_file, read_file_prefix, store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::wc::merge::{self, MergeOutcome};
use crate::wc::state::Entry;
use crate::wc::tree::{join, EntryClass, TreeBudget, TreeCache};

/// Result of a 3-way tree merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeMergeResult {
    /// The resulting canonical [`Tree`] ID stored in the object store.
    pub tree: ObjectId,
    /// Repository-relative paths that ended in [`EntryKind::Conflict`], sorted.
    pub conflicts: Vec<Vec<u8>>,
}

/// Returns the first conflicted path found in `tree_id` in byte-lexicographical
/// order, or `None` if clean.
pub fn first_conflict_path(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
) -> Result<Option<Vec<u8>>, CliError> {
    let mut cache = TreeCache::new(store);
    let mut clean_trees = HashSet::new();
    first_conflict_path_with_cache(&mut cache, &mut clean_trees, tree_id)
}

/// Depth-first pre-order tree walk that stops at the first [`EntryKind::Conflict`]
/// in byte-lexicographical path order and memoizes conflict-free directory
/// [`ObjectId`] values in `clean_trees`.
pub(crate) fn first_conflict_path_with_cache(
    cache: &mut TreeCache<'_>,
    clean_trees: &mut HashSet<ObjectId>,
    tree_id: &ObjectId,
) -> Result<Option<Vec<u8>>, CliError> {
    if clean_trees.contains(tree_id) {
        return Ok(None);
    }
    let tree = cache.load(tree_id)?;
    let mut budget = TreeBudget::default();
    let found = first_conflict_in_tree(cache, clean_trees, tree_id, &tree, b"", &mut budget)?;
    Ok(found)
}

fn first_conflict_in_tree(
    cache: &mut TreeCache<'_>,
    clean_trees: &mut HashSet<ObjectId>,
    tree_id: &ObjectId,
    tree: &Tree,
    prefix: &[u8],
    budget: &mut TreeBudget,
) -> Result<Option<Vec<u8>>, CliError> {
    budget.enter(tree, prefix)?;
    let entries = tree.entries();
    let is_sorted = entries.windows(2).all(|w| match (w.first(), w.get(1)) {
        (Some(a), Some(b)) => cmp_entry_path_order(a, b) != Ordering::Greater,
        _ => true,
    });

    if is_sorted {
        for entry in entries {
            if let Some(found) = visit_conflict_entry(cache, clean_trees, entry, prefix, budget)? {
                return Ok(Some(found));
            }
        }
    } else {
        let mut ordered: Vec<&TreeEntry> = entries.iter().collect();
        ordered.sort_by(|a, b| cmp_entry_path_order(a, b));
        for entry in ordered {
            if let Some(found) = visit_conflict_entry(cache, clean_trees, entry, prefix, budget)? {
                return Ok(Some(found));
            }
        }
    }

    clean_trees.insert(tree_id.clone());
    Ok(None)
}

fn visit_conflict_entry(
    cache: &mut TreeCache<'_>,
    clean_trees: &mut HashSet<ObjectId>,
    entry: &TreeEntry,
    prefix: &[u8],
    budget: &mut TreeBudget,
) -> Result<Option<Vec<u8>>, CliError> {
    if entry.kind == EntryKind::Conflict {
        return Ok(Some(join(prefix, &entry.name)));
    }
    if entry.kind == EntryKind::Directory {
        if clean_trees.contains(&entry.target) {
            return Ok(None);
        }
        if let Some(sub) = cache.try_load(&entry.target)? {
            if sub.entries().is_empty() {
                clean_trees.insert(entry.target.clone());
                return Ok(None);
            }
            let path = join(prefix, &entry.name);
            return first_conflict_in_tree(cache, clean_trees, &entry.target, &sub, &path, budget);
        }
        clean_trees.insert(entry.target.clone());
    }
    Ok(None)
}

/// Orders sibling [`TreeEntry`] values in the same byte-lexicographical order as
/// their expanded full paths (treating directory entries as having a virtual
/// trailing `'/'` so e.g. `foo-bar` precedes `foo/z`).
fn cmp_entry_path_order(a: &TreeEntry, b: &TreeEntry) -> Ordering {
    let a_is_dir = a.kind == EntryKind::Directory;
    let b_is_dir = b.kind == EntryKind::Directory;
    let common = a.name.len().min(b.name.len());
    let a_prefix = a.name.get(..common).unwrap_or_default();
    let b_prefix = b.name.get(..common).unwrap_or_default();
    match a_prefix.cmp(b_prefix) {
        Ordering::Equal => {
            let a_next = a
                .name
                .get(common)
                .copied()
                .or_else(|| a_is_dir.then_some(b'/'));
            let b_next = b
                .name
                .get(common)
                .copied()
                .or_else(|| b_is_dir.then_some(b'/'));
            a_next.cmp(&b_next)
        }
        ord => ord,
    }
}

/// Performs a deterministic 3-way merge of `ours_tree` and `theirs_tree`
/// relative to `base_tree`, recording unresolved paths as [`Conflict`] objects
/// with `origin`.
pub fn merge_trees(
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    base_tree: &ObjectId,
    ours_tree: &ObjectId,
    theirs_tree: &ObjectId,
    origin: ConflictOrigin,
) -> Result<TreeMergeResult, CliError> {
    let mut cache = TreeCache::new(store);
    merge_trees_with_cache(
        &mut cache,
        hash_alg,
        base_tree,
        ours_tree,
        theirs_tree,
        origin,
    )
}

struct MergeCtx<'a, 'b> {
    cache: &'a mut TreeCache<'b>,
    hash_alg: HashAlgorithm,
    origin: ConflictOrigin,
    budget: TreeBudget,
    conflicts: Vec<Vec<u8>>,
}

/// Performs a deterministic recursive 3-way tree merge using a shared
/// [`TreeCache`], short-circuiting untouched subtrees in O(1) and enforcing
/// [`TreeBudget`] limits.
pub(crate) fn merge_trees_with_cache(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    base_tree: &ObjectId,
    ours_tree: &ObjectId,
    theirs_tree: &ObjectId,
    origin: ConflictOrigin,
) -> Result<TreeMergeResult, CliError> {
    if ours_tree == theirs_tree {
        return Ok(TreeMergeResult {
            tree: ours_tree.clone(),
            conflicts: Vec::new(),
        });
    }
    if ours_tree == base_tree {
        return Ok(TreeMergeResult {
            tree: theirs_tree.clone(),
            conflicts: Vec::new(),
        });
    }
    if theirs_tree == base_tree {
        return Ok(TreeMergeResult {
            tree: ours_tree.clone(),
            conflicts: Vec::new(),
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
    };
    let entries = merge_dir_entries(&mut ctx, Some(&base), Some(&ours), Some(&theirs), b"", 0)?;

    ctx.conflicts.sort();
    ctx.conflicts.dedup();

    let tree_id = if entries == ours.entries() {
        ours_tree.clone()
    } else if entries == theirs.entries() {
        theirs_tree.clone()
    } else if entries == base.entries() {
        base_tree.clone()
    } else {
        store_tree_cached(ctx.cache, entries)?
    };

    Ok(TreeMergeResult {
        tree: tree_id,
        conflicts: ctx.conflicts,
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

fn store_tree_cached(
    cache: &mut TreeCache<'_>,
    entries: Vec<TreeEntry>,
) -> Result<ObjectId, CliError> {
    let tree = Tree::new(entries)?;
    let id = cache.store().put(&tree.encode()?)?;
    cache.insert(id.clone(), Rc::new(tree));
    Ok(id)
}

enum EntryStep<'a> {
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
    ctx: &mut MergeCtx<'_, '_>,
    prefix: &[u8],
    depth: usize,
    name: &'a [u8],
    b: Option<&'a TreeEntry>,
    o: Option<&'a TreeEntry>,
    t: Option<&'a TreeEntry>,
) -> Result<EntryStep<'a>, CliError> {
    ctx.budget
        .enter_raw(depth, prefix.len(), std::iter::once(name.len()))?;

    // O(1) subtree short-circuits: never load child trees when two sides match.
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
                let entry =
                    record_conflict(ctx.cache.store(), ctx.origin, name, b, Some(oe), Some(te))?;
                ctx.conflicts.push(path);
                Ok(EntryStep::Done(Some(entry)))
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
                let entry =
                    record_conflict(ctx.cache.store(), ctx.origin, name, b, Some(oe), Some(te))?;
                ctx.conflicts.push(path);
                Ok(EntryStep::Done(Some(entry)))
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
                    let entry = record_conflict(
                        ctx.cache.store(),
                        ctx.origin,
                        name,
                        None,
                        Some(oe),
                        Some(te),
                    )?;
                    ctx.conflicts.push(path);
                    Ok(EntryStep::Done(Some(entry)))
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
            let merged_entry = merge_leaf_entries(
                ctx.cache.store(),
                ctx.hash_alg,
                ctx.origin,
                name,
                b_leaf,
                o_leaf,
                t_leaf,
            )?;
            if merged_entry.kind == EntryKind::Conflict {
                ctx.conflicts.push(path);
            }
            Ok(EntryStep::Done(Some(merged_entry)))
        }
    }
}

#[inline(never)]
fn finish_dir_entry(
    cache: &mut TreeCache<'_>,
    name: &[u8],
    merged: Vec<TreeEntry>,
    b: Option<(&TreeEntry, Rc<Tree>)>,
    o: Option<(&TreeEntry, Rc<Tree>)>,
    t: Option<(&TreeEntry, Rc<Tree>)>,
) -> Result<Option<TreeEntry>, CliError> {
    if merged.is_empty() {
        return Ok(None);
    }
    let target = if let Some((oe, _)) = o.filter(|(_, ot)| merged == ot.entries()) {
        oe.target.clone()
    } else if let Some((te, _)) = t.filter(|(_, tt)| merged == tt.entries()) {
        te.target.clone()
    } else if let Some((be, _)) = b.filter(|(_, bt)| merged == bt.entries()) {
        be.target.clone()
    } else {
        store_tree_cached(cache, merged)?
    };
    Ok(Some(TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::Directory,
        target,
    }))
}

fn merge_dir_entries(
    ctx: &mut MergeCtx<'_, '_>,
    base: Option<&Tree>,
    ours: Option<&Tree>,
    theirs: Option<&Tree>,
    prefix: &[u8],
    depth: usize,
) -> Result<Vec<TreeEntry>, CliError> {
    ctx.budget.check_depth(depth)?;
    let child_depth = depth.saturating_add(1);

    let b_entries = base.map_or(&[][..], Tree::entries);
    let o_entries = ours.map_or(&[][..], Tree::entries);
    let t_entries = theirs.map_or(&[][..], Tree::entries);
    let (mut bi, mut oi, mut ti) = (0usize, 0usize, 0usize);
    let mut out = Vec::new();

    while let Some(UnionEntry { name, b, o, t }) =
        next_union_entry(b_entries, o_entries, t_entries, &mut bi, &mut oi, &mut ti)
    {
        match resolve_entry_step(ctx, prefix, depth, name, b, o, t)? {
            EntryStep::Done(Some(entry)) => out.push(entry),
            EntryStep::Done(None) => {}
            EntryStep::Recurse {
                name,
                path,
                b,
                o,
                t,
            } => {
                let merged = merge_dir_entries(
                    ctx,
                    b.as_ref().map(|(_, bt)| bt.as_ref()),
                    o.as_ref().map(|(_, ot)| ot.as_ref()),
                    t.as_ref().map(|(_, tt)| tt.as_ref()),
                    &path,
                    child_depth,
                )?;
                if let Some(entry) = finish_dir_entry(ctx.cache, name, merged, b, o, t)? {
                    out.push(entry);
                }
            }
        }
    }

    Ok(out)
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
    let child_depth = depth.saturating_add(1);

    for d_entry in dir_tree.entries() {
        budget.enter_raw(depth, prefix.len(), std::iter::once(d_entry.name.len()))?;
        let b_entry = base_tree.get(&d_entry.name);
        if b_entry == Some(d_entry) {
            continue;
        }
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
                let child_path = join(prefix, &d_entry.name);
                if dir_has_surviving_entries(
                    cache,
                    b_sub.as_deref(),
                    &d_sub,
                    &child_path,
                    child_depth,
                    budget,
                )? {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn merge_leaf_entries(
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    origin: ConflictOrigin,
    name: &[u8],
    base: Option<&TreeEntry>,
    ours: Option<&TreeEntry>,
    theirs: Option<&TreeEntry>,
) -> Result<TreeEntry, CliError> {
    // If the virtual merge base itself has a conflict at this path (e.g. from
    // a criss-cross merge), unwrap its base side so we never construct an
    // invalid ConflictSide of EntryKind::Conflict, and force a conflict
    // because ours != theirs.
    if base.is_some_and(|e| e.kind == EntryKind::Conflict) {
        return record_conflict(store, origin, name, base, ours, theirs);
    }

    if let Some(merged_entry) = try_merge_text_entries(store, hash_alg, base, ours, theirs)? {
        return Ok(TreeEntry {
            name: name.to_vec(),
            kind: merged_entry.kind,
            target: merged_entry.target,
        });
    }

    record_conflict(store, origin, name, base, ours, theirs)
}

fn record_conflict(
    store: &dyn ObjectStore,
    origin: ConflictOrigin,
    name: &[u8],
    base: Option<&TreeEntry>,
    ours: Option<&TreeEntry>,
    theirs: Option<&TreeEntry>,
) -> Result<TreeEntry, CliError> {
    let conflict = Conflict {
        origin,
        base: unwrap_conflict_base(store, base)?,
        current: conflict_side(ours)?,
        other: conflict_side(theirs)?,
    };
    let id = store.put(&conflict.encode()?)?;
    Ok(TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::Conflict,
        target: id,
    })
}

fn conflict_side(entry: Option<&TreeEntry>) -> Result<ConflictSide, CliError> {
    match entry {
        None => Ok(ConflictSide::absent()),
        Some(entry) if entry.kind == EntryKind::Conflict => Err(KernelError::InvalidParams(
            "cannot nest an existing conflict inside a new conflict",
        )
        .into()),
        Some(entry) => Ok(ConflictSide::entry(entry.kind, entry.target.clone())),
    }
}

fn unwrap_conflict_base(
    store: &dyn ObjectStore,
    entry: Option<&TreeEntry>,
) -> Result<ConflictSide, CliError> {
    let Some(entry) = entry else {
        return Ok(ConflictSide::absent());
    };
    if entry.kind == EntryKind::Conflict {
        let c = Conflict::decode(&store.get(&entry.target)?).map_err(KernelError::from)?;
        return Ok(c.base);
    }
    Ok(ConflictSide::entry(entry.kind, entry.target.clone()))
}

fn try_merge_text_entries(
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    base: Option<&TreeEntry>,
    ours: Option<&TreeEntry>,
    theirs: Option<&TreeEntry>,
) -> Result<Option<Entry>, CliError> {
    let (Some(b), Some(o), Some(t)) = (base, ours, theirs) else {
        return Ok(None);
    };
    if o.kind != b.kind
        || o.kind != t.kind
        || !matches!(o.kind, EntryKind::File | EntryKind::Executable)
    {
        return Ok(None);
    }
    for id in [&b.target, &o.target, &t.target] {
        let prefix = read_file_prefix(store, id, merge::MERGE_BINARY_SNIFF_LEN)?;
        if !merge::is_utf8_text_prefix(&prefix, prefix.len() == merge::MERGE_BINARY_SNIFF_LEN) {
            return Ok(None);
        }
    }
    let b_bytes = read_file(store, &b.target)?;
    let o_bytes = read_file(store, &o.target)?;
    let t_bytes = read_file(store, &t.target)?;
    if !(merge::is_utf8_text(&b_bytes)
        && merge::is_utf8_text(&o_bytes)
        && merge::is_utf8_text(&t_bytes))
    {
        return Ok(None);
    }
    match merge::merge_text(&o_bytes, &b_bytes, &t_bytes) {
        MergeOutcome::Clean(merged) => {
            let target = store_file(store, hash_alg, &merged, &ChunkerParams::default())?;
            Ok(Some(Entry {
                kind: o.kind,
                target,
            }))
        }
        MergeOutcome::Conflict { .. } => Ok(None),
    }
}

#[cfg(test)]
mod tests;
