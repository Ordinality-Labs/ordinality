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

use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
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
        MergeOutcome::Conflict(_) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};

    use pqvcs_kernel::store::MemoryStore;

    use super::*;
    use crate::wc::tree::{build_tree, flatten, EmptyDirs};

    fn flatten_tree(
        store: &dyn ObjectStore,
        tree_id: &ObjectId,
    ) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
        let tree = Tree::decode(&store.get(tree_id)?).map_err(KernelError::from)?;
        let mut flat = BTreeMap::new();
        flatten(store, &tree, &mut flat, None, EmptyDirs::Keep)?;
        Ok(flat)
    }

    fn store_tree(store: &dyn ObjectStore, entries: &[(&[u8], EntryKind, &[u8])]) -> ObjectId {
        let mut flat = BTreeMap::new();
        for &(path, kind, content) in entries {
            let target = if kind == EntryKind::Directory {
                store.put(&Tree::empty().encode().unwrap()).unwrap()
            } else {
                store_file(
                    store,
                    HashAlgorithm::Sha384,
                    content,
                    &ChunkerParams::default(),
                )
                .unwrap()
            };
            flat.insert(path.to_vec(), Entry { kind, target });
        }
        build_tree(store, &flat).unwrap()
    }

    /// Reference flat 3-way merger matching the prior implementation, used for
    /// differential testing against the structural recursive merger.
    mod reference_flat {
        use super::*;

        fn flat_conflict_side(entry: Option<&Entry>) -> Result<ConflictSide, CliError> {
            match entry {
                None => Ok(ConflictSide::absent()),
                Some(entry) if entry.kind == EntryKind::Conflict => {
                    Err(KernelError::InvalidParams(
                        "cannot nest an existing conflict inside a new conflict",
                    )
                    .into())
                }
                Some(entry) => Ok(ConflictSide::entry(entry.kind, entry.target.clone())),
            }
        }

        fn flat_unwrap_conflict_base(
            store: &dyn ObjectStore,
            entry: Option<&Entry>,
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

        fn flat_try_merge_text(
            store: &dyn ObjectStore,
            hash_alg: HashAlgorithm,
            base: Option<&Entry>,
            ours: Option<&Entry>,
            theirs: Option<&Entry>,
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
                MergeOutcome::Conflict(_) => Ok(None),
            }
        }

        fn descendant_prefix(path: &[u8]) -> Vec<u8> {
            let mut prefix = Vec::with_capacity(path.len().saturating_add(1));
            prefix.extend_from_slice(path);
            prefix.push(b'/');
            prefix
        }

        fn has_descendant(flat: &BTreeMap<Vec<u8>, Entry>, path: &[u8]) -> bool {
            let prefix = descendant_prefix(path);
            flat.range((
                std::ops::Bound::Included(prefix.clone()),
                std::ops::Bound::Unbounded,
            ))
            .next()
            .is_some_and(|(other, _)| other.starts_with(&prefix))
        }

        fn is_descendant(candidate: &[u8], ancestor: &[u8]) -> bool {
            candidate
                .strip_prefix(ancestor)
                .is_some_and(|rest| rest.starts_with(b"/"))
        }

        fn entry_at(
            store: &dyn ObjectStore,
            root: &ObjectId,
            path: &[u8],
        ) -> Result<Option<Entry>, CliError> {
            let mut tree = Tree::decode(&store.get(root)?).map_err(KernelError::from)?;
            let mut rest = path;
            loop {
                let cut = rest.iter().position(|&b| b == b'/');
                let name = match cut {
                    Some(cut) => rest.get(..cut).unwrap_or_default(),
                    None => rest,
                };
                let Some(entry) = tree.get(name) else {
                    return Ok(None);
                };
                let Some(cut) = cut else {
                    return Ok(Some(Entry {
                        kind: entry.kind,
                        target: entry.target.clone(),
                    }));
                };
                if entry.kind != EntryKind::Directory {
                    return Ok(None);
                }
                tree = Tree::decode(&store.get(&entry.target)?).map_err(KernelError::from)?;
                rest = rest.get(cut.saturating_add(1)..).unwrap_or_default();
            }
        }

        pub(super) fn merge_trees_flat(
            store: &dyn ObjectStore,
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

            let base_flat = flatten_tree(store, base_tree)?;
            let ours_flat = flatten_tree(store, ours_tree)?;
            let theirs_flat = flatten_tree(store, theirs_tree)?;

            let all_paths: BTreeSet<&[u8]> = base_flat
                .keys()
                .chain(ours_flat.keys())
                .chain(theirs_flat.keys())
                .map(Vec::as_slice)
                .collect();

            let mut result_flat: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
            let mut conflicts: BTreeSet<Vec<u8>> = BTreeSet::new();

            for path in all_paths {
                let b = base_flat.get(path);
                let o = ours_flat.get(path);
                let t = theirs_flat.get(path);

                if o == t {
                    if let Some(entry) = o {
                        result_flat.insert(path.to_vec(), entry.clone());
                    }
                    continue;
                }
                if o == b {
                    if let Some(entry) = t {
                        result_flat.insert(path.to_vec(), entry.clone());
                    }
                    continue;
                }
                if t == b {
                    if let Some(entry) = o {
                        result_flat.insert(path.to_vec(), entry.clone());
                    }
                    continue;
                }

                if b.is_some_and(|e| e.kind == EntryKind::Conflict) {
                    let conflict = Conflict {
                        origin,
                        base: flat_unwrap_conflict_base(store, b)?,
                        current: flat_conflict_side(o)?,
                        other: flat_conflict_side(t)?,
                    };
                    let id = store.put(&conflict.encode()?)?;
                    result_flat.insert(
                        path.to_vec(),
                        Entry {
                            kind: EntryKind::Conflict,
                            target: id,
                        },
                    );
                    conflicts.insert(path.to_vec());
                    continue;
                }

                if let Some(merged_entry) = flat_try_merge_text(store, hash_alg, b, o, t)? {
                    result_flat.insert(path.to_vec(), merged_entry);
                    continue;
                }

                let conflict = Conflict {
                    origin,
                    base: flat_conflict_side(b)?,
                    current: flat_conflict_side(o)?,
                    other: flat_conflict_side(t)?,
                };
                let id = store.put(&conflict.encode()?)?;
                result_flat.insert(
                    path.to_vec(),
                    Entry {
                        kind: EntryKind::Conflict,
                        target: id,
                    },
                );
                conflicts.insert(path.to_vec());
            }

            loop {
                let collision = result_flat
                    .keys()
                    .filter(|path| has_descendant(&result_flat, path))
                    .min()
                    .cloned();
                let Some(path) = collision else {
                    break;
                };
                result_flat
                    .retain(|candidate, _| candidate != &path && !is_descendant(candidate, &path));
                conflicts
                    .retain(|candidate| candidate != &path && !is_descendant(candidate, &path));

                let b = entry_at(store, base_tree, &path)?;
                let o = entry_at(store, ours_tree, &path)?;
                let t = entry_at(store, theirs_tree, &path)?;

                let conflict = Conflict {
                    origin,
                    base: flat_unwrap_conflict_base(store, b.as_ref())?,
                    current: flat_conflict_side(o.as_ref())?,
                    other: flat_conflict_side(t.as_ref())?,
                };
                let id = store.put(&conflict.encode()?)?;
                result_flat.insert(
                    path.clone(),
                    Entry {
                        kind: EntryKind::Conflict,
                        target: id,
                    },
                );
                conflicts.insert(path);
            }

            let tree = build_tree(store, &result_flat)?;
            Ok(TreeMergeResult {
                tree,
                conflicts: conflicts.into_iter().collect(),
            })
        }
    }

    struct CountingStore {
        inner: MemoryStore,
        gets: RefCell<Vec<ObjectId>>,
    }

    impl CountingStore {
        fn new() -> Self {
            Self {
                inner: MemoryStore::new(HashAlgorithm::Sha384),
                gets: RefCell::new(Vec::new()),
            }
        }

        fn clear_gets(&self) {
            self.gets.borrow_mut().clear();
        }

        fn get_count(&self, id: &ObjectId) -> usize {
            self.gets.borrow().iter().filter(|x| *x == id).count()
        }
    }

    impl ObjectStore for CountingStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    fn assert_differential_eq(
        store: &MemoryStore,
        base: &ObjectId,
        ours: &ObjectId,
        theirs: &ObjectId,
        origin: ConflictOrigin,
    ) -> TreeMergeResult {
        let expected = reference_flat::merge_trees_flat(
            store,
            HashAlgorithm::Sha384,
            base,
            ours,
            theirs,
            origin,
        )
        .unwrap();
        let actual = merge_trees(store, HashAlgorithm::Sha384, base, ours, theirs, origin).unwrap();
        assert_eq!(actual.tree, expected.tree, "root tree ObjectId mismatch");
        assert_eq!(
            actual.conflicts, expected.conflicts,
            "sorted conflict paths mismatch"
        );
        actual
    }

    #[test]
    fn merges_non_overlapping_text_cleanly() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let base = store_tree(&store, &[(b"a.txt", EntryKind::File, b"1\n2\n3\n4\n")]);
        let ours = store_tree(&store, &[(b"a.txt", EntryKind::File, b"1-ours\n2\n3\n4\n")]);
        let theirs = store_tree(
            &store,
            &[(b"a.txt", EntryKind::File, b"1\n2\n3\n4-theirs\n")],
        );

        let res = assert_differential_eq(&store, &base, &ours, &theirs, ConflictOrigin::Merge);
        assert!(res.conflicts.is_empty());
        let flat = flatten_tree(&store, &res.tree).unwrap();
        let bytes = read_file(&store, &flat[b"a.txt".as_slice()].target).unwrap();
        assert_eq!(bytes, b"1-ours\n2\n3\n4-theirs\n");
    }

    #[test]
    fn records_text_binary_and_mode_conflicts() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let base = store_tree(
            &store,
            &[
                (b"text.txt", EntryKind::File, b"a\nb\n"),
                (b"bin.dat", EntryKind::File, b"\x00\x01"),
                (b"script.sh", EntryKind::File, b"echo hi\n"),
            ],
        );
        let ours = store_tree(
            &store,
            &[
                (b"text.txt", EntryKind::File, b"a\nours\n"),
                (b"bin.dat", EntryKind::File, b"\x00\x02"),
                (b"script.sh", EntryKind::Executable, b"echo hi\n"),
            ],
        );
        let theirs = store_tree(
            &store,
            &[
                (b"text.txt", EntryKind::File, b"a\ntheirs\n"),
                (b"bin.dat", EntryKind::File, b"\x00\x03"),
                (b"script.sh", EntryKind::File, b"echo bye\n"),
            ],
        );

        let res = assert_differential_eq(&store, &base, &ours, &theirs, ConflictOrigin::Rebase);
        assert_eq!(
            res.conflicts,
            vec![
                b"bin.dat".to_vec(),
                b"script.sh".to_vec(),
                b"text.txt".to_vec(),
            ]
        );
        let flat = flatten_tree(&store, &res.tree).unwrap();
        for path in &res.conflicts {
            let entry = &flat[path];
            assert_eq!(entry.kind, EntryKind::Conflict);
            let c = Conflict::decode(&store.get(&entry.target).unwrap()).unwrap();
            assert_eq!(c.origin, ConflictOrigin::Rebase);
        }
    }

    #[test]
    fn collapses_file_directory_collision_into_single_conflict() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let base = store_tree(&store, &[]);
        let ours = store_tree(&store, &[(b"foo", EntryKind::File, b"file\n")]);
        let theirs = store_tree(&store, &[(b"foo/bar", EntryKind::File, b"nested\n")]);

        let res = assert_differential_eq(&store, &base, &ours, &theirs, ConflictOrigin::Merge);
        assert_eq!(res.conflicts, vec![b"foo".to_vec()]);
        let flat = flatten_tree(&store, &res.tree).unwrap();
        assert_eq!(flat.len(), 1);
        assert_eq!(flat[b"foo".as_slice()].kind, EntryKind::Conflict);
    }

    #[test]
    fn differential_empty_dirs_deletions_collisions_and_virtual_bases() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);

        // 1. Empty directory (EmptyDirs::Keep) preserved alongside edits, and
        //    empty directory vs non-empty directory collision.
        let base = store_tree(
            &store,
            &[
                (b"empty", EntryKind::Directory, b""),
                (b"dir_to_prune/a.txt", EntryKind::File, b"a\n"),
                (b"dir_to_prune/b.txt", EntryKind::File, b"b\n"),
                (b"replace_clean/x.txt", EntryKind::File, b"x\n"),
                (b"replace_clean/y.txt", EntryKind::File, b"y\n"),
                (b"replace_conflict/x.txt", EntryKind::File, b"x\n"),
                (b"replace_conflict/y.txt", EntryKind::File, b"y\n"),
                (b"dir_vs_empty/a.txt", EntryKind::File, b"a\n"),
                (b"dir_to_files/f.txt", EntryKind::File, b"f\n"),
                (b"leaf_to_dir", EntryKind::File, b"leaf\n"),
                (b"foo-bar", EntryKind::File, b"dash\n"),
                (b"foo/z.txt", EntryKind::File, b"z\n"),
            ],
        );
        let ours = store_tree(
            &store,
            &[
                (b"empty", EntryKind::Directory, b""),
                // Delete a.txt in dir_to_prune (theirs deletes b.txt -> dir pruned).
                (b"dir_to_prune/b.txt", EntryKind::File, b"b\n"),
                // Replace replace_clean/ with a file while theirs only deletes y.txt -> clean file!
                (b"replace_clean", EntryKind::File, b"now a file\n"),
                // Replace replace_conflict/ with a file while theirs edits x.txt -> collision!
                (b"replace_conflict", EntryKind::File, b"now a file\n"),
                // Empty dir vs modified dir -> collision!
                (b"dir_vs_empty", EntryKind::Directory, b""),
                // Delete dir_to_files while theirs replaces with file -> clean file!
                // Replace leaf_to_dir with a directory while theirs deletes leaf_to_dir -> clean dir!
                (b"leaf_to_dir/nested.txt", EntryKind::File, b"nested\n"),
                // Both sides conflict on foo-bar and foo/z.txt (tests byte-lex sort order).
                (b"foo-bar", EntryKind::File, b"dash-ours\n"),
                (b"foo/z.txt", EntryKind::File, b"z-ours\n"),
            ],
        );
        let theirs = store_tree(
            &store,
            &[
                (b"empty", EntryKind::Directory, b""),
                (b"dir_to_prune/a.txt", EntryKind::File, b"a\n"),
                (b"replace_clean/x.txt", EntryKind::File, b"x\n"),
                (b"replace_conflict/x.txt", EntryKind::File, b"x-theirs\n"),
                (b"replace_conflict/y.txt", EntryKind::File, b"y\n"),
                (b"dir_vs_empty/a.txt", EntryKind::File, b"a-theirs\n"),
                (b"dir_to_files", EntryKind::File, b"file-theirs\n"),
                (b"foo-bar", EntryKind::File, b"dash-theirs\n"),
                (b"foo/z.txt", EntryKind::File, b"z-theirs\n"),
            ],
        );

        let res = assert_differential_eq(&store, &base, &ours, &theirs, ConflictOrigin::Merge);
        assert_eq!(
            res.conflicts,
            vec![
                b"dir_vs_empty".to_vec(),
                b"foo-bar".to_vec(),
                b"foo/z.txt".to_vec(),
                b"replace_conflict".to_vec(),
            ]
        );
        let flat = flatten_tree(&store, &res.tree).unwrap();
        assert!(!flat.contains_key(b"dir_to_prune".as_slice()));
        assert_eq!(flat[b"empty".as_slice()].kind, EntryKind::Directory);
        assert_eq!(flat[b"replace_clean".as_slice()].kind, EntryKind::File);
        assert_eq!(flat[b"dir_to_files".as_slice()].kind, EntryKind::File);
        assert_eq!(
            flat[b"leaf_to_dir/nested.txt".as_slice()].kind,
            EntryKind::File
        );

        // 2. Criss-cross virtual base: merge with a base tree that already
        //    contains EntryKind::Conflict entries (both leaf and colliding dir).
        let virtual_base = res.tree;
        let ours2 = store_tree(
            &store,
            &[
                (b"foo-bar", EntryKind::File, b"dash-ours-2\n"),
                (b"foo/z.txt", EntryKind::File, b"z-ours-2\n"),
                (b"replace_conflict/a.txt", EntryKind::File, b"sub\n"),
            ],
        );
        let theirs2 = store_tree(
            &store,
            &[
                (b"foo-bar", EntryKind::File, b"dash-theirs-2\n"),
                (b"foo/z.txt", EntryKind::File, b"z-theirs-2\n"),
                (b"replace_conflict", EntryKind::File, b"leaf-2\n"),
            ],
        );
        assert_differential_eq(
            &store,
            &virtual_base,
            &ours2,
            &theirs2,
            ConflictOrigin::Merge,
        );
    }

    #[test]
    fn skips_untouched_subtrees_without_reading_child_trees() {
        let store = CountingStore::new();
        let base = store_tree(
            &store,
            &[
                (b"untouched_a/deep/f1.txt", EntryKind::File, b"one\n"),
                (b"untouched_b/deep/f2.txt", EntryKind::File, b"two\n"),
                (b"changed/target.txt", EntryKind::File, b"1\n2\n3\n"),
            ],
        );
        let ours = store_tree(
            &store,
            &[
                (b"untouched_a/deep/f1.txt", EntryKind::File, b"one\n"),
                (b"untouched_b/deep/f2.txt", EntryKind::File, b"two\n"),
                (b"changed/target.txt", EntryKind::File, b"1-ours\n2\n3\n"),
            ],
        );
        let theirs = store_tree(
            &store,
            &[
                (b"untouched_a/deep/f1.txt", EntryKind::File, b"one\n"),
                (b"untouched_b/deep/f2.txt", EntryKind::File, b"two\n"),
                (b"changed/target.txt", EntryKind::File, b"1\n2\n3-theirs\n"),
            ],
        );

        let root_tree = Tree::decode(&store.get(&base).unwrap()).unwrap();
        let untouched_a_id = root_tree.get(b"untouched_a").unwrap().target.clone();
        let untouched_b_id = root_tree.get(b"untouched_b").unwrap().target.clone();

        store.clear_gets();
        let mut cache = TreeCache::new(&store);
        let res = merge_trees_with_cache(
            &mut cache,
            HashAlgorithm::Sha384,
            &base,
            &ours,
            &theirs,
            ConflictOrigin::Rebase,
        )
        .unwrap();

        assert!(res.conflicts.is_empty());
        assert_eq!(
            store.get_count(&untouched_a_id),
            0,
            "untouched_a child tree should never be read"
        );
        assert_eq!(
            store.get_count(&untouched_b_id),
            0,
            "untouched_b child tree should never be read"
        );
    }

    #[test]
    fn first_conflict_path_stops_lexicographically_and_memoizes_clean_subtrees() {
        let store = CountingStore::new();
        let clean_file = store_file(
            &store,
            HashAlgorithm::Sha384,
            b"clean\n",
            &ChunkerParams::default(),
        )
        .unwrap();
        let conflict_obj = Conflict {
            origin: ConflictOrigin::Merge,
            base: ConflictSide::absent(),
            current: ConflictSide::entry(EntryKind::File, clean_file.clone()),
            other: ConflictSide::entry(EntryKind::File, clean_file.clone()),
        };
        let conflict_id = store.put(&conflict_obj.encode().unwrap()).unwrap();

        // Build clean subtree `aaa/` and conflicted subtrees `foo/z` and `foo-bar`
        // (note: `b"foo-bar" < b"foo/z"` in byte-lexicographical order).
        let aaa_tree = Tree::new(vec![TreeEntry {
            name: b"ok.txt".to_vec(),
            kind: EntryKind::File,
            target: clean_file.clone(),
        }])
        .unwrap();
        let aaa_id = store.put(&aaa_tree.encode().unwrap()).unwrap();

        let foo_tree = Tree::new(vec![TreeEntry {
            name: b"z.txt".to_vec(),
            kind: EntryKind::Conflict,
            target: conflict_id.clone(),
        }])
        .unwrap();
        let foo_id = store.put(&foo_tree.encode().unwrap()).unwrap();

        let zzz_tree = Tree::new(vec![TreeEntry {
            name: b"later.txt".to_vec(),
            kind: EntryKind::Conflict,
            target: conflict_id.clone(),
        }])
        .unwrap();
        let zzz_id = store.put(&zzz_tree.encode().unwrap()).unwrap();

        let root_with_conflicts = Tree::new(vec![
            TreeEntry {
                name: b"aaa".to_vec(),
                kind: EntryKind::Directory,
                target: aaa_id.clone(),
            },
            TreeEntry {
                name: b"foo".to_vec(),
                kind: EntryKind::Directory,
                target: foo_id.clone(),
            },
            TreeEntry {
                name: b"foo-bar".to_vec(),
                kind: EntryKind::Conflict,
                target: conflict_id,
            },
            TreeEntry {
                name: b"zzz".to_vec(),
                kind: EntryKind::Directory,
                target: zzz_id.clone(),
            },
        ])
        .unwrap();
        let root_conflict_id = store.put(&root_with_conflicts.encode().unwrap()).unwrap();

        let root_clean = Tree::new(vec![TreeEntry {
            name: b"aaa".to_vec(),
            kind: EntryKind::Directory,
            target: aaa_id.clone(),
        }])
        .unwrap();
        let root_clean_id = store.put(&root_clean.encode().unwrap()).unwrap();

        store.clear_gets();
        let mut cache = TreeCache::new(&store);
        let mut clean_trees = HashSet::new();

        // First call: scans `aaa` (marks clean), hits `foo-bar` BEFORE `foo/z.txt`,
        // and never reads `foo` or `zzz`.
        let first = first_conflict_path_with_cache(&mut cache, &mut clean_trees, &root_conflict_id)
            .unwrap();
        assert_eq!(first, Some(b"foo-bar".to_vec()));
        assert_eq!(store.get_count(&aaa_id), 1);
        assert_eq!(store.get_count(&foo_id), 0);
        assert_eq!(store.get_count(&zzz_id), 0);
        assert!(clean_trees.contains(&aaa_id));
        assert!(!clean_trees.contains(&root_conflict_id));

        // Second call on a clean root sharing `aaa`: `aaa` is skipped in O(1)
        // without another store read.
        let second =
            first_conflict_path_with_cache(&mut cache, &mut clean_trees, &root_clean_id).unwrap();
        assert_eq!(second, None);
        assert_eq!(store.get_count(&aaa_id), 1);
        assert!(clean_trees.contains(&root_clean_id));

        // Third call on the same clean root: even root_clean_id is skipped.
        store.clear_gets();
        let third =
            first_conflict_path_with_cache(&mut cache, &mut clean_trees, &root_clean_id).unwrap();
        assert_eq!(third, None);
        assert_eq!(store.get_count(&root_clean_id), 0);
    }

    #[test]
    fn enforces_tree_budget_depth_limit() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let blob_a = store_file(
            &store,
            HashAlgorithm::Sha384,
            b"a\n",
            &ChunkerParams::default(),
        )
        .unwrap();
        let blob_b = store_file(
            &store,
            HashAlgorithm::Sha384,
            b"b\n",
            &ChunkerParams::default(),
        )
        .unwrap();
        let blob_c = store_file(
            &store,
            HashAlgorithm::Sha384,
            b"c\n",
            &ChunkerParams::default(),
        )
        .unwrap();

        let make_deep = |leaf_blob: &ObjectId| -> ObjectId {
            let mut cur = store
                .put(
                    &Tree::new(vec![TreeEntry {
                        name: b"leaf".to_vec(),
                        kind: EntryKind::File,
                        target: leaf_blob.clone(),
                    }])
                    .unwrap()
                    .encode()
                    .unwrap(),
                )
                .unwrap();
            for _ in 0..260 {
                cur = store
                    .put(
                        &Tree::new(vec![TreeEntry {
                            name: b"d".to_vec(),
                            kind: EntryKind::Directory,
                            target: cur,
                        }])
                        .unwrap()
                        .encode()
                        .unwrap(),
                    )
                    .unwrap();
            }
            cur
        };

        let base = make_deep(&blob_a);
        let ours = make_deep(&blob_b);
        let theirs = make_deep(&blob_c);

        let err = merge_trees(
            &store,
            HashAlgorithm::Sha384,
            &base,
            &ours,
            &theirs,
            ConflictOrigin::Merge,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("depth limit"),
            "expected tree depth limit error, got: {err}"
        );
    }
}
