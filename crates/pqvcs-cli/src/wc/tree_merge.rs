//! Local 3-way tree merger built on top of [`crate::wc::merge::merge_text`].
//!
//! Merges `(base, ours, theirs)` canonical [`Tree`] objects deterministically:
//! - Non-overlapping UTF-8 text edits merge cleanly.
//! - Overlapping text edits, binary files, mode mismatches, symlinks,
//!   add/add, modify/delete, and file/directory collisions are recorded as
//!   first-class [`EntryKind::Conflict`] entries in the resulting [`Tree`].

use std::cmp::Ordering;
use std::collections::{BTreeSet, BinaryHeap};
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

struct ScanItem {
    /// Full repository-relative path for conflicts, or `path/` for directories
    /// so min-heap order matches `BTreeMap<Vec<u8>, Entry>` byte order.
    key: Vec<u8>,
    kind: ScanKind,
}

enum ScanKind {
    Conflict,
    Dir { target: ObjectId, depth: usize },
}

impl PartialEq for ScanItem {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl Eq for ScanItem {}

impl Ord for ScanItem {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reverse ordering so BinaryHeap acts as a min-heap by key.
        other.key.cmp(&self.key)
    }
}

impl PartialOrd for ScanItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Returns the first conflicted path found in `tree_id`, or `None` if clean.
pub fn first_conflict_path(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
) -> Result<Option<Vec<u8>>, CliError> {
    let mut cache = TreeCache::new(store);
    first_conflict_path_with_cache(&mut cache, tree_id)
}

/// Returns the first conflicted path found in `tree_id` in exact `BTreeMap`
/// byte order using a streaming min-heap traversal backed by `cache`.
pub(crate) fn first_conflict_path_with_cache(
    cache: &mut TreeCache<'_>,
    tree_id: &ObjectId,
) -> Result<Option<Vec<u8>>, CliError> {
    let root = cache.load(tree_id)?;
    let mut budget = TreeBudget::default();
    budget.enter_raw(0, 0, root.entries().iter().map(|entry| entry.name.len()))?;

    let mut heap = BinaryHeap::new();
    enqueue_scan_entries(&root, b"", 0, &mut heap);

    while let Some(item) = heap.pop() {
        match item.kind {
            ScanKind::Conflict => return Ok(Some(item.key)),
            ScanKind::Dir { target, depth } => {
                let dir_path = item.key.strip_suffix(b"/").unwrap_or(&item.key);
                if let Some(sub) = cache.try_load(&target)? {
                    if !sub.entries().is_empty() {
                        budget.enter_raw(
                            depth,
                            dir_path.len(),
                            sub.entries().iter().map(|entry| entry.name.len()),
                        )?;
                        enqueue_scan_entries(&sub, dir_path, depth, &mut heap);
                    }
                }
            }
        }
    }

    Ok(None)
}

fn enqueue_scan_entries(tree: &Tree, prefix: &[u8], depth: usize, heap: &mut BinaryHeap<ScanItem>) {
    let child_depth = depth.saturating_add(1);
    for entry in tree.entries() {
        match entry.kind {
            EntryKind::Conflict => {
                heap.push(ScanItem {
                    key: join(prefix, &entry.name),
                    kind: ScanKind::Conflict,
                });
            }
            EntryKind::Directory => {
                let mut key = join(prefix, &entry.name);
                key.push(b'/');
                heap.push(ScanItem {
                    key,
                    kind: ScanKind::Dir {
                        target: entry.target.clone(),
                        depth: child_depth,
                    },
                });
            }
            EntryKind::File | EntryKind::Executable | EntryKind::Symlink | EntryKind::Submodule => {
            }
        }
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

/// Performs a structural 3-way tree merge using a shared [`TreeCache`] so
/// unchanged subtrees are skipped in O(1) and decoded trees are reused across
/// multi-step operations.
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
        hash_alg,
        origin,
        empty_tree: Rc::new(Tree::new(Vec::new())?),
        budget: TreeBudget::default(),
        conflicts: BTreeSet::new(),
    };

    let merged_entries = merge_tree_nodes(cache, &mut ctx, &base, &ours, &theirs, b"", 0)?;
    let tree = cache.store_tree(Tree::new(merged_entries)?)?;
    Ok(TreeMergeResult {
        tree,
        conflicts: ctx.conflicts.into_iter().collect(),
    })
}

struct MergeCtx {
    hash_alg: HashAlgorithm,
    origin: ConflictOrigin,
    empty_tree: Rc<Tree>,
    budget: TreeBudget,
    conflicts: BTreeSet<Vec<u8>>,
}

enum SideClass {
    Absent,
    Leaf,
    Dir(Rc<Tree>),
}

fn opt_entry_eq(a: Option<&TreeEntry>, b: Option<&TreeEntry>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x.kind == y.kind && x.target == y.target,
        _ => false,
    }
}

fn tree_entry_to_entry(entry: &TreeEntry) -> Entry {
    Entry {
        kind: entry.kind,
        target: entry.target.clone(),
    }
}

fn classify_opt(
    cache: &mut TreeCache<'_>,
    entry: Option<&TreeEntry>,
) -> Result<SideClass, CliError> {
    let Some(entry) = entry else {
        return Ok(SideClass::Absent);
    };
    match cache.classify_entry(entry)? {
        EntryClass::ExpandedDir(sub) => Ok(SideClass::Dir(sub)),
        EntryClass::Leaf => Ok(SideClass::Leaf),
    }
}

fn merge_tree_nodes(
    cache: &mut TreeCache<'_>,
    ctx: &mut MergeCtx,
    base: &Tree,
    ours: &Tree,
    theirs: &Tree,
    prefix: &[u8],
    depth: usize,
) -> Result<Vec<TreeEntry>, CliError> {
    ctx.budget.check_depth(depth)?;

    let b_entries = base.entries();
    let o_entries = ours.entries();
    let t_entries = theirs.entries();

    let mut bi = 0usize;
    let mut oi = 0usize;
    let mut ti = 0usize;
    let mut out = Vec::with_capacity(o_entries.len().max(t_entries.len()));

    while bi < b_entries.len() || oi < o_entries.len() || ti < t_entries.len() {
        let b_cur = b_entries.get(bi);
        let o_cur = o_entries.get(oi);
        let t_cur = t_entries.get(ti);

        let Some(name) = [b_cur, o_cur, t_cur]
            .into_iter()
            .flatten()
            .map(|e| e.name.as_slice())
            .min()
        else {
            break;
        };

        let b = b_cur.filter(|e| e.name.as_slice() == name);
        let o = o_cur.filter(|e| e.name.as_slice() == name);
        let t = t_cur.filter(|e| e.name.as_slice() == name);

        if b.is_some() {
            bi = bi.saturating_add(1);
        }
        if o.is_some() {
            oi = oi.saturating_add(1);
        }
        if t.is_some() {
            ti = ti.saturating_add(1);
        }

        ctx.budget.enter_raw(depth, prefix.len(), [name.len()])?;

        // O(1) entry-level short-circuits reuse winning subtrees without
        // decoding or rewriting them, and do not report pre-existing conflicts.
        if opt_entry_eq(o, t) {
            if let Some(entry) = o {
                out.push(entry.clone());
            }
            continue;
        }
        if opt_entry_eq(o, b) {
            if let Some(entry) = t {
                out.push(entry.clone());
            }
            continue;
        }
        if opt_entry_eq(t, b) {
            if let Some(entry) = o {
                out.push(entry.clone());
            }
            continue;
        }

        let path = join(prefix, name);
        let child_depth = depth.saturating_add(1);
        let merged = merge_diverging_entry(cache, ctx, name, &path, child_depth, b, o, t)?;
        if let Some(entry) = merged {
            out.push(entry);
        }
    }

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn merge_diverging_entry(
    cache: &mut TreeCache<'_>,
    ctx: &mut MergeCtx,
    name: &[u8],
    path: &[u8],
    child_depth: usize,
    b: Option<&TreeEntry>,
    o: Option<&TreeEntry>,
    t: Option<&TreeEntry>,
) -> Result<Option<TreeEntry>, CliError> {
    let b_class = classify_opt(cache, b)?;
    let o_class = classify_opt(cache, o)?;
    let t_class = classify_opt(cache, t)?;

    match (b_class, o_class, t_class) {
        // Pure leaf 3-way merge (no side is an expanded directory).
        (
            SideClass::Absent | SideClass::Leaf,
            SideClass::Absent | SideClass::Leaf,
            SideClass::Absent | SideClass::Leaf,
        ) => merge_leaf_entries(cache.store(), ctx, name, path, b, o, t).map(Some),

        // Base was a Dir, both sides replaced it with distinct Leaves:
        // all base descendants are deleted on both sides (o == t == None),
        // and the leaf merge at `path` sees `base = None` (add/add conflict).
        (SideClass::Dir(_), SideClass::Leaf, SideClass::Leaf) => {
            merge_leaf_entries(cache.store(), ctx, name, path, None, o, t).map(Some)
        }

        // Directory-only 3-way merge (or base Leaf replaced by distinct Dirs
        // on both sides, where the base Leaf is deleted on both sides).
        (SideClass::Dir(b_sub), SideClass::Dir(o_sub), SideClass::Dir(t_sub)) => {
            merge_dir_subtrees(cache, ctx, name, path, child_depth, &b_sub, &o_sub, &t_sub)
        }
        (SideClass::Absent | SideClass::Leaf, SideClass::Dir(o_sub), SideClass::Dir(t_sub)) => {
            let empty = Rc::clone(&ctx.empty_tree);
            merge_dir_subtrees(cache, ctx, name, path, child_depth, &empty, &o_sub, &t_sub)
        }
        (SideClass::Dir(b_sub), SideClass::Absent, SideClass::Dir(t_sub)) => {
            let empty = Rc::clone(&ctx.empty_tree);
            merge_dir_subtrees(cache, ctx, name, path, child_depth, &b_sub, &empty, &t_sub)
        }
        (SideClass::Dir(b_sub), SideClass::Dir(o_sub), SideClass::Absent) => {
            let empty = Rc::clone(&ctx.empty_tree);
            merge_dir_subtrees(cache, ctx, name, path, child_depth, &b_sub, &o_sub, &empty)
        }

        // Already short-circuited above when two sides are Absent, kept
        // total without panicking.
        (SideClass::Absent, SideClass::Absent, SideClass::Dir(_)) => Ok(t.cloned()),
        (SideClass::Absent, SideClass::Dir(_), SideClass::Absent) => Ok(o.cloned()),
        (SideClass::Dir(_), SideClass::Absent, SideClass::Absent) => Ok(None),

        // Mixed Leaf and Dir: one side deleted the base entry, the other
        // replaced it with the opposite kind -> no surviving collision.
        (SideClass::Leaf, SideClass::Absent, SideClass::Dir(_))
        | (SideClass::Dir(_), SideClass::Absent, SideClass::Leaf) => Ok(t.cloned()),
        (SideClass::Leaf, SideClass::Dir(_), SideClass::Absent)
        | (SideClass::Dir(_), SideClass::Leaf, SideClass::Absent) => Ok(o.cloned()),

        // Mixed Leaf and Dir where both the leaf and a non-empty directory
        // survive unconditionally -> parent-level file/directory collision.
        (SideClass::Absent | SideClass::Leaf, SideClass::Leaf, SideClass::Dir(_))
        | (SideClass::Absent | SideClass::Leaf, SideClass::Dir(_), SideClass::Leaf) => {
            emit_parent_conflict(cache.store(), ctx, name, path, b, o, t).map(Some)
        }

        // Base was a Dir; one side modified the Dir and the other replaced it
        // with a Leaf. Collide only if at least one merged descendant survives
        // (i.e. the Dir side added or modified at least one leaf relative to base).
        (SideClass::Dir(b_sub), SideClass::Dir(o_sub), SideClass::Leaf) => {
            if has_added_or_modified_leaf(cache, &b_sub, &o_sub, child_depth, &ctx.budget)? {
                emit_parent_conflict(cache.store(), ctx, name, path, b, o, t).map(Some)
            } else {
                Ok(t.cloned())
            }
        }
        (SideClass::Dir(b_sub), SideClass::Leaf, SideClass::Dir(t_sub)) => {
            if has_added_or_modified_leaf(cache, &b_sub, &t_sub, child_depth, &ctx.budget)? {
                emit_parent_conflict(cache.store(), ctx, name, path, b, o, t).map(Some)
            } else {
                Ok(o.cloned())
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn merge_dir_subtrees(
    cache: &mut TreeCache<'_>,
    ctx: &mut MergeCtx,
    name: &[u8],
    path: &[u8],
    child_depth: usize,
    base: &Tree,
    ours: &Tree,
    theirs: &Tree,
) -> Result<Option<TreeEntry>, CliError> {
    let children = merge_tree_nodes(cache, ctx, base, ours, theirs, path, child_depth)?;
    if children.is_empty() {
        // Under EmptyDirs::Keep, an expanded directory whose merged child list
        // becomes empty is omitted (unlike an explicit empty-directory leaf).
        return Ok(None);
    }
    let target = cache.store_tree(Tree::new(children)?)?;
    Ok(Some(TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::Directory,
        target,
    }))
}

fn merge_leaf_entries(
    store: &dyn ObjectStore,
    ctx: &mut MergeCtx,
    name: &[u8],
    path: &[u8],
    b: Option<&TreeEntry>,
    o: Option<&TreeEntry>,
    t: Option<&TreeEntry>,
) -> Result<TreeEntry, CliError> {
    let b_entry = b.map(tree_entry_to_entry);
    let o_entry = o.map(tree_entry_to_entry);
    let t_entry = t.map(tree_entry_to_entry);

    // If the virtual merge base itself has a conflict at this path (e.g. from
    // a criss-cross merge), unwrap its base side so we never construct an
    // invalid ConflictSide of EntryKind::Conflict, and force a conflict
    // because ours != theirs.
    if b_entry
        .as_ref()
        .is_some_and(|e| e.kind == EntryKind::Conflict)
    {
        return emit_conflict(
            store,
            ctx,
            name,
            path,
            unwrap_conflict_base(store, b_entry.as_ref())?,
            conflict_side(o_entry.as_ref())?,
            conflict_side(t_entry.as_ref())?,
        );
    }

    if let Some(merged) = try_merge_text_entries(
        store,
        ctx.hash_alg,
        b_entry.as_ref(),
        o_entry.as_ref(),
        t_entry.as_ref(),
    )? {
        return Ok(TreeEntry {
            name: name.to_vec(),
            kind: merged.kind,
            target: merged.target,
        });
    }

    emit_conflict(
        store,
        ctx,
        name,
        path,
        conflict_side(b_entry.as_ref())?,
        conflict_side(o_entry.as_ref())?,
        conflict_side(t_entry.as_ref())?,
    )
}

fn emit_parent_conflict(
    store: &dyn ObjectStore,
    ctx: &mut MergeCtx,
    name: &[u8],
    path: &[u8],
    b: Option<&TreeEntry>,
    o: Option<&TreeEntry>,
    t: Option<&TreeEntry>,
) -> Result<TreeEntry, CliError> {
    let b_entry = b.map(tree_entry_to_entry);
    let o_entry = o.map(tree_entry_to_entry);
    let t_entry = t.map(tree_entry_to_entry);
    emit_conflict(
        store,
        ctx,
        name,
        path,
        unwrap_conflict_base(store, b_entry.as_ref())?,
        conflict_side(o_entry.as_ref())?,
        conflict_side(t_entry.as_ref())?,
    )
}

fn emit_conflict(
    store: &dyn ObjectStore,
    ctx: &mut MergeCtx,
    name: &[u8],
    path: &[u8],
    base: ConflictSide,
    current: ConflictSide,
    other: ConflictSide,
) -> Result<TreeEntry, CliError> {
    let conflict = Conflict {
        origin: ctx.origin,
        base,
        current,
        other,
    };
    let id = store.put(&conflict.encode()?)?;
    ctx.conflicts.insert(path.to_vec());
    Ok(TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::Conflict,
        target: id,
    })
}

/// Returns `true` iff `side` contains at least one flattened leaf (under
/// `EmptyDirs::Keep`) that was added or modified relative to `base`.
///
/// When `other` replaces a directory with a leaf, a descendant survives the
/// 3-way merge of `(base, side, empty)` if and only if `side` added or
/// modified at least one leaf relative to `base`.
fn has_added_or_modified_leaf(
    cache: &mut TreeCache<'_>,
    base: &Tree,
    side: &Tree,
    depth: usize,
    budget: &TreeBudget,
) -> Result<bool, CliError> {
    budget.check_depth(depth)?;
    let b_entries = base.entries();
    let s_entries = side.entries();
    let mut bi = 0usize;
    let mut si = 0usize;

    while si < s_entries.len() {
        let Some(s_entry) = s_entries.get(si) else {
            break;
        };
        let Some(b_entry) = b_entries.get(bi) else {
            // `side` has an entry not present in `base` -> added leaf or non-empty dir.
            return Ok(true);
        };
        match b_entry.name.cmp(&s_entry.name) {
            Ordering::Less => {
                // `side` deleted `b_entry` -> does not survive.
                bi = bi.saturating_add(1);
            }
            Ordering::Greater => {
                // `side` added `s_entry` -> survives.
                return Ok(true);
            }
            Ordering::Equal => {
                bi = bi.saturating_add(1);
                si = si.saturating_add(1);
                if b_entry.kind == s_entry.kind && b_entry.target == s_entry.target {
                    continue;
                }
                match (
                    cache.classify_entry(b_entry)?,
                    cache.classify_entry(s_entry)?,
                ) {
                    (EntryClass::ExpandedDir(b_child), EntryClass::ExpandedDir(s_child)) => {
                        if has_added_or_modified_leaf(
                            cache,
                            &b_child,
                            &s_child,
                            depth.saturating_add(1),
                            budget,
                        )? {
                            return Ok(true);
                        }
                    }
                    // Either `side` replaced a dir with a leaf (added leaf at this path),
                    // replaced a leaf with a non-empty dir (added descendants),
                    // or modified a leaf -> survives.
                    (EntryClass::ExpandedDir(_), EntryClass::Leaf)
                    | (EntryClass::Leaf, EntryClass::ExpandedDir(_))
                    | (EntryClass::Leaf, EntryClass::Leaf) => return Ok(true),
                }
            }
        }
    }

    Ok(false)
}

fn conflict_side(entry: Option<&Entry>) -> Result<ConflictSide, CliError> {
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

fn try_merge_text_entries(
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

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use pqvcs_kernel::store::MemoryStore;
    use pqvcs_kernel::DecodeError;

    use super::*;
    use crate::wc::tree::{build_tree, flatten, EmptyDirs, MAX_DEPTH};

    fn flatten_tree(
        store: &dyn ObjectStore,
        tree_id: &ObjectId,
    ) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
        let tree = Tree::decode(&store.get(tree_id)?).map_err(KernelError::from)?;
        let mut flat = BTreeMap::new();
        flatten(store, &tree, &mut flat, None, EmptyDirs::Keep)?;
        Ok(flat)
    }

    fn oracle_first_conflict_path(
        store: &dyn ObjectStore,
        tree_id: &ObjectId,
    ) -> Result<Option<Vec<u8>>, CliError> {
        let flat = flatten_tree(store, tree_id)?;
        Ok(flat
            .into_iter()
            .find(|(_, entry)| entry.kind == EntryKind::Conflict)
            .map(|(path, _)| path))
    }

    fn oracle_descendant_prefix(path: &[u8]) -> Vec<u8> {
        let mut prefix = Vec::with_capacity(path.len().saturating_add(1));
        prefix.extend_from_slice(path);
        prefix.push(b'/');
        prefix
    }

    fn oracle_has_descendant(flat: &BTreeMap<Vec<u8>, Entry>, path: &[u8]) -> bool {
        let prefix = oracle_descendant_prefix(path);
        flat.range((
            std::ops::Bound::Included(prefix.clone()),
            std::ops::Bound::Unbounded,
        ))
        .next()
        .is_some_and(|(other, _)| other.starts_with(&prefix))
    }

    fn oracle_is_descendant(candidate: &[u8], ancestor: &[u8]) -> bool {
        candidate
            .strip_prefix(ancestor)
            .is_some_and(|rest| rest.starts_with(b"/"))
    }

    fn oracle_entry_at(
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

    fn oracle_merge_trees(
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
                let base_side = unwrap_conflict_base(store, b)?;
                let conflict = Conflict {
                    origin,
                    base: base_side,
                    current: conflict_side(o)?,
                    other: conflict_side(t)?,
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

            if let Some(merged_entry) = try_merge_text_entries(store, hash_alg, b, o, t)? {
                result_flat.insert(path.to_vec(), merged_entry);
                continue;
            }

            let conflict = Conflict {
                origin,
                base: conflict_side(b)?,
                current: conflict_side(o)?,
                other: conflict_side(t)?,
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
                .filter(|path| oracle_has_descendant(&result_flat, path))
                .min()
                .cloned();
            let Some(path) = collision else {
                break;
            };
            result_flat.retain(|candidate, _| {
                candidate != &path && !oracle_is_descendant(candidate, &path)
            });
            conflicts
                .retain(|candidate| candidate != &path && !oracle_is_descendant(candidate, &path));

            let b = oracle_entry_at(store, base_tree, &path)?;
            let o = oracle_entry_at(store, ours_tree, &path)?;
            let t = oracle_entry_at(store, theirs_tree, &path)?;

            let conflict = Conflict {
                origin,
                base: unwrap_conflict_base(store, b.as_ref())?,
                current: conflict_side(o.as_ref())?,
                other: conflict_side(t.as_ref())?,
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

        fn read_ids(&self) -> Vec<ObjectId> {
            self.gets.borrow().clone()
        }

        fn put_ids(&self) -> Vec<ObjectId> {
            self.puts.borrow().clone()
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

    fn store_file_id(store: &MemoryStore, content: &[u8]) -> ObjectId {
        store_file(
            store,
            HashAlgorithm::Sha384,
            content,
            &ChunkerParams::default(),
        )
        .unwrap()
    }

    fn put_tree(store: &MemoryStore, entries: Vec<TreeEntry>) -> ObjectId {
        let tree = Tree::new(entries).unwrap();
        store.put(&tree.encode().unwrap()).unwrap()
    }

    fn store_tree(store: &MemoryStore, entries: &[(&[u8], EntryKind, &[u8])]) -> ObjectId {
        let mut flat = BTreeMap::new();
        for &(path, kind, content) in entries {
            let target = store_file_id(store, content);
            flat.insert(path.to_vec(), Entry { kind, target });
        }
        build_tree(store, &flat).unwrap()
    }

    fn store_tree_entries(store: &MemoryStore, entries: &[(&[u8], Entry)]) -> ObjectId {
        let mut flat = BTreeMap::new();
        for (path, entry) in entries {
            flat.insert(path.to_vec(), entry.clone());
        }
        build_tree(store, &flat).unwrap()
    }

    fn assert_matches_oracle(
        store: &MemoryStore,
        base: &ObjectId,
        ours: &ObjectId,
        theirs: &ObjectId,
        origin: ConflictOrigin,
        label: &str,
    ) {
        let expected =
            oracle_merge_trees(store, HashAlgorithm::Sha384, base, ours, theirs, origin).unwrap();
        let actual = merge_trees(store, HashAlgorithm::Sha384, base, ours, theirs, origin).unwrap();
        assert_eq!(
            actual.conflicts, expected.conflicts,
            "conflicts mismatch: {label}"
        );
        assert_eq!(
            actual.tree, expected.tree,
            "tree ObjectId mismatch: {label}"
        );
        assert_eq!(
            first_conflict_path(store, &actual.tree).unwrap(),
            oracle_first_conflict_path(store, &expected.tree).unwrap(),
            "first_conflict_path mismatch: {label}"
        );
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

        let res = merge_trees(
            &store,
            HashAlgorithm::Sha384,
            &base,
            &ours,
            &theirs,
            ConflictOrigin::Merge,
        )
        .unwrap();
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

        let res = merge_trees(
            &store,
            HashAlgorithm::Sha384,
            &base,
            &ours,
            &theirs,
            ConflictOrigin::Rebase,
        )
        .unwrap();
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

        let res = merge_trees(
            &store,
            HashAlgorithm::Sha384,
            &base,
            &ours,
            &theirs,
            ConflictOrigin::Merge,
        )
        .unwrap();
        assert_eq!(res.conflicts, vec![b"foo".to_vec()]);
        let flat = flatten_tree(&store, &res.tree).unwrap();
        assert_eq!(flat.len(), 1);
        assert_eq!(flat[b"foo".as_slice()].kind, EntryKind::Conflict);
    }

    #[test]
    fn differential_oracle_covers_all_entry_kinds_and_collision_shapes() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let empty_dir = put_tree(&store, Vec::new());
        let opaque_blob = store_file_id(&store, b"not-a-tree-object");
        let opaque_blob_2 = store_file_id(&store, b"not-a-tree-object-2");

        let file = |content: &[u8]| Entry {
            kind: EntryKind::File,
            target: store_file_id(&store, content),
        };
        let exec = |content: &[u8]| Entry {
            kind: EntryKind::Executable,
            target: store_file_id(&store, content),
        };
        let symlink = |content: &[u8]| Entry {
            kind: EntryKind::Symlink,
            target: store_file_id(&store, content),
        };
        let empty_dir_entry = Entry {
            kind: EntryKind::Directory,
            target: empty_dir.clone(),
        };
        let opaque_dir_1 = Entry {
            kind: EntryKind::Directory,
            target: opaque_blob,
        };
        let opaque_dir_2 = Entry {
            kind: EntryKind::Directory,
            target: opaque_blob_2,
        };

        // Create a criss-cross conflict object for base testing.
        let base_conflict_obj = Conflict {
            origin: ConflictOrigin::Merge,
            base: ConflictSide::entry(EntryKind::File, store_file_id(&store, b"orig\n")),
            current: ConflictSide::entry(EntryKind::File, store_file_id(&store, b"c1\n")),
            other: ConflictSide::entry(EntryKind::File, store_file_id(&store, b"c2\n")),
        };
        let base_conflict_entry = Entry {
            kind: EntryKind::Conflict,
            target: store.put(&base_conflict_obj.encode().unwrap()).unwrap(),
        };

        // 1. Rich multi-kind merge: text clean, text conflict, binary, mode,
        //    symlink, empty dir, opaque dir, emptied expanded dir, criss-cross
        //    conflict base, and carried-over pre-existing conflict in unchanged subtree.
        let base = store_tree_entries(
            &store,
            &[
                (b"clean.txt", file(b"1\n2\n3\n4\n")),
                (b"conflict.txt", file(b"a\nb\n")),
                (b"bin.dat", file(b"\x00\x01\x02")),
                (b"mode.sh", file(b"#!/bin/sh\n")),
                (b"link", symlink(b"target-v1")),
                (b"empty_kept", empty_dir_entry.clone()),
                (b"opaque_dir", opaque_dir_1.clone()),
                (b"emptied_dir/a.txt", file(b"a")),
                (b"emptied_dir/b.txt", file(b"b")),
                (b"criss_cross.txt", base_conflict_entry.clone()),
                (b"carried_subtree/preexisting", base_conflict_entry.clone()),
            ],
        );
        let ours = store_tree_entries(
            &store,
            &[
                (b"clean.txt", file(b"1-ours\n2\n3\n4\n")),
                (b"conflict.txt", file(b"a\nours\n")),
                (b"bin.dat", file(b"\x00\x01\x03")),
                (b"mode.sh", exec(b"#!/bin/sh\n")),
                (b"link", symlink(b"target-ours")),
                (b"empty_kept", empty_dir_entry.clone()),
                (b"empty_added_ours", empty_dir_entry.clone()),
                (b"opaque_dir", opaque_dir_2.clone()),
                (b"emptied_dir/b.txt", file(b"b")),
                (b"criss_cross.txt", file(b"ours-res\n")),
                (b"carried_subtree/preexisting", base_conflict_entry.clone()),
            ],
        );
        let theirs = store_tree_entries(
            &store,
            &[
                (b"clean.txt", file(b"1\n2\n3\n4-theirs\n")),
                (b"conflict.txt", file(b"a\ntheirs\n")),
                (b"bin.dat", file(b"\x00\x01\x04")),
                (b"mode.sh", file(b"#!/bin/sh\necho hi\n")),
                (b"link", symlink(b"target-theirs")),
                (b"empty_kept", empty_dir_entry.clone()),
                (b"empty_added_theirs", empty_dir_entry.clone()),
                (b"opaque_dir", opaque_dir_1.clone()),
                (b"emptied_dir/a.txt", file(b"a")),
                (b"criss_cross.txt", file(b"theirs-res\n")),
                (b"carried_subtree/preexisting", base_conflict_entry.clone()),
            ],
        );
        assert_matches_oracle(
            &store,
            &base,
            &ours,
            &theirs,
            ConflictOrigin::Merge,
            "rich multi-kind merge",
        );

        // Verify carried-over pre-existing conflict was NOT reported as a new conflict.
        let res = merge_trees(
            &store,
            HashAlgorithm::Sha384,
            &base,
            &ours,
            &theirs,
            ConflictOrigin::Merge,
        )
        .unwrap();
        assert!(
            !res.conflicts
                .contains(&b"carried_subtree/preexisting".to_vec()),
            "pre-existing conflict in unchanged subtree must not be emitted in conflicts"
        );
        // Verify emptied_dir was omitted while explicit empty dirs were preserved.
        let flat = flatten_tree(&store, &res.tree).unwrap();
        assert!(!flat.contains_key(b"emptied_dir".as_slice()));
        assert!(flat.contains_key(b"empty_kept".as_slice()));
        assert!(flat.contains_key(b"empty_added_ours".as_slice()));
        assert!(flat.contains_key(b"empty_added_theirs".as_slice()));

        // 2. All file-directory collision shapes (including symmetric pairs and
        //    partial deletion under a replaced directory).
        let empty = store_tree_entries(&store, &[]);
        let leaf_a = store_tree_entries(&store, &[(b"p", file(b"v1"))]);
        let leaf_b = store_tree_entries(&store, &[(b"p", file(b"v2"))]);
        let leaf_conflict = store_tree_entries(&store, &[(b"p", base_conflict_entry.clone())]);
        let dir_two = store_tree_entries(
            &store,
            &[(b"p/a.txt", file(b"a")), (b"p/b.txt", file(b"b"))],
        );
        let dir_partial_del = store_tree_entries(&store, &[(b"p/a.txt", file(b"a"))]);
        let dir_modified = store_tree_entries(
            &store,
            &[(b"p/a.txt", file(b"a-mod")), (b"p/b.txt", file(b"b"))],
        );
        let dir_added = store_tree_entries(
            &store,
            &[
                (b"p/a.txt", file(b"a")),
                (b"p/b.txt", file(b"b")),
                (b"p/c.txt", file(b"c")),
            ],
        );
        let dir_emptied_to_empty_dir =
            store_tree_entries(&store, &[(b"p/sub", empty_dir_entry.clone())]);
        let dir_with_sub = store_tree_entries(
            &store,
            &[(b"p/sub/x.txt", file(b"x")), (b"p/sub/y.txt", file(b"y"))],
        );
        let dir_with_sub_partial_del = store_tree_entries(&store, &[(b"p/sub/x.txt", file(b"x"))]);

        let cases: &[(&str, &ObjectId, &ObjectId, &ObjectId)] = &[
            ("absent / leaf / dir", &empty, &leaf_a, &dir_two),
            ("absent / dir / leaf", &empty, &dir_two, &leaf_a),
            ("leaf / absent / dir", &leaf_a, &empty, &dir_two),
            ("leaf / dir / absent", &leaf_a, &dir_two, &empty),
            ("leaf / leaf' / dir", &leaf_a, &leaf_b, &dir_two),
            ("leaf / dir / leaf'", &leaf_a, &dir_two, &leaf_b),
            (
                "conflict_leaf / absent / dir",
                &leaf_conflict,
                &empty,
                &dir_two,
            ),
            (
                "conflict_leaf / leaf' / dir",
                &leaf_conflict,
                &leaf_b,
                &dir_two,
            ),
            ("dir / absent / leaf", &dir_two, &empty, &leaf_a),
            ("dir / leaf / absent", &dir_two, &leaf_a, &empty),
            (
                "dir / partial_del / leaf (no collision)",
                &dir_two,
                &dir_partial_del,
                &leaf_a,
            ),
            (
                "dir / leaf / partial_del (no collision)",
                &dir_two,
                &leaf_a,
                &dir_partial_del,
            ),
            (
                "dir / modified / leaf (collision)",
                &dir_two,
                &dir_modified,
                &leaf_a,
            ),
            (
                "dir / leaf / modified (collision)",
                &dir_two,
                &leaf_a,
                &dir_modified,
            ),
            (
                "dir / added / leaf (collision)",
                &dir_two,
                &dir_added,
                &leaf_a,
            ),
            (
                "dir / leaf / added (collision)",
                &dir_two,
                &leaf_a,
                &dir_added,
            ),
            (
                "nested dir / partial_del / leaf (no collision)",
                &dir_with_sub,
                &dir_with_sub_partial_del,
                &leaf_a,
            ),
            (
                "nested dir / empty_dir_leaf / leaf (collision)",
                &dir_with_sub,
                &dir_emptied_to_empty_dir,
                &leaf_a,
            ),
            (
                "dir / leaf / empty_dir_leaf",
                &dir_two,
                &leaf_a,
                &store_tree_entries(&store, &[(b"p", empty_dir_entry)]),
            ),
            (
                "leaf / dir1 / dir2 (merged dirs)",
                &leaf_a,
                &dir_two,
                &dir_added,
            ),
            (
                "dir / leaf1 / leaf2 (add/add leaf conflict)",
                &dir_two,
                &leaf_a,
                &leaf_b,
            ),
        ];

        for &(label, b, o, t) in cases {
            assert_matches_oracle(&store, b, o, t, ConflictOrigin::Merge, label);
            assert_matches_oracle(&store, b, o, t, ConflictOrigin::Rebase, label);
        }
    }

    #[test]
    fn counting_store_skips_unchanged_sibling_subtrees_and_stops_conflict_scan_early() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let unchanged_sub = put_tree(
            &store,
            vec![TreeEntry {
                name: b"deep.txt".to_vec(),
                kind: EntryKind::File,
                target: store_file_id(&store, b"untouched\n"),
            }],
        );
        let changed_base = put_tree(
            &store,
            vec![TreeEntry {
                name: b"file.txt".to_vec(),
                kind: EntryKind::File,
                target: store_file_id(&store, b"1\n2\n3\n"),
            }],
        );
        let changed_ours = put_tree(
            &store,
            vec![TreeEntry {
                name: b"file.txt".to_vec(),
                kind: EntryKind::File,
                target: store_file_id(&store, b"1-ours\n2\n3\n"),
            }],
        );
        let changed_theirs = put_tree(
            &store,
            vec![TreeEntry {
                name: b"file.txt".to_vec(),
                kind: EntryKind::File,
                target: store_file_id(&store, b"1\n2\n3-theirs\n"),
            }],
        );

        let base_root = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"changed".to_vec(),
                    kind: EntryKind::Directory,
                    target: changed_base,
                },
                TreeEntry {
                    name: b"unchanged".to_vec(),
                    kind: EntryKind::Directory,
                    target: unchanged_sub.clone(),
                },
            ],
        );
        let ours_root = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"changed".to_vec(),
                    kind: EntryKind::Directory,
                    target: changed_ours,
                },
                TreeEntry {
                    name: b"unchanged".to_vec(),
                    kind: EntryKind::Directory,
                    target: unchanged_sub.clone(),
                },
            ],
        );
        let theirs_root = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"changed".to_vec(),
                    kind: EntryKind::Directory,
                    target: changed_theirs,
                },
                TreeEntry {
                    name: b"unchanged".to_vec(),
                    kind: EntryKind::Directory,
                    target: unchanged_sub.clone(),
                },
            ],
        );

        let counting = CountingStore::new(&store);
        let merged = merge_trees(
            &counting,
            HashAlgorithm::Sha384,
            &base_root,
            &ours_root,
            &theirs_root,
            ConflictOrigin::Merge,
        )
        .unwrap();
        assert!(merged.conflicts.is_empty());
        assert!(
            !counting.read_ids().contains(&unchanged_sub),
            "unchanged sibling subtree must not be read during merge_trees"
        );
        assert!(
            !counting.put_ids().contains(&unchanged_sub),
            "unchanged sibling subtree must not be rewritten during merge_trees"
        );

        // Verify streaming first_conflict_path ordering and early exit:
        // "a-b" ('-' = 0x2D) sorts BEFORE "a/" ('/' = 0x2F), so directory "a"
        // and directory "z" must not be read at all!
        let conflict_target = store
            .put(
                &Conflict {
                    origin: ConflictOrigin::Merge,
                    base: ConflictSide::absent(),
                    current: ConflictSide::entry(EntryKind::File, store_file_id(&store, b"o")),
                    other: ConflictSide::entry(EntryKind::File, store_file_id(&store, b"t")),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        let dir_a = put_tree(
            &store,
            vec![TreeEntry {
                name: b"c".to_vec(),
                kind: EntryKind::Conflict,
                target: conflict_target.clone(),
            }],
        );
        let dir_z = put_tree(
            &store,
            vec![TreeEntry {
                name: b"z.txt".to_vec(),
                kind: EntryKind::File,
                target: store_file_id(&store, b"z"),
            }],
        );
        let root_dash_before_dir = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"a".to_vec(),
                    kind: EntryKind::Directory,
                    target: dir_a.clone(),
                },
                TreeEntry {
                    name: b"a-b".to_vec(),
                    kind: EntryKind::Conflict,
                    target: conflict_target.clone(),
                },
                TreeEntry {
                    name: b"z".to_vec(),
                    kind: EntryKind::Directory,
                    target: dir_z.clone(),
                },
            ],
        );

        let scan_counting = CountingStore::new(&store);
        let found = first_conflict_path(&scan_counting, &root_dash_before_dir).unwrap();
        assert_eq!(found, Some(b"a-b".to_vec()));
        assert_eq!(
            found,
            oracle_first_conflict_path(&store, &root_dash_before_dir).unwrap()
        );
        assert!(
            !scan_counting.read_ids().contains(&dir_a),
            "directory 'a/' ordered after 'a-b' must not be read"
        );
        assert!(
            !scan_counting.read_ids().contains(&dir_z),
            "directory 'z/' ordered after 'a-b' must not be read"
        );

        // And when "a/c" IS before "a0" ('/' = 0x2F < '0' = 0x30), "a/" is
        // read and returns "a/c", while "z/" is still never read.
        let root_dir_before_a0 = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"a".to_vec(),
                    kind: EntryKind::Directory,
                    target: dir_a,
                },
                TreeEntry {
                    name: b"a0".to_vec(),
                    kind: EntryKind::Conflict,
                    target: conflict_target,
                },
                TreeEntry {
                    name: b"z".to_vec(),
                    kind: EntryKind::Directory,
                    target: dir_z.clone(),
                },
            ],
        );
        let scan_counting_2 = CountingStore::new(&store);
        let found_2 = first_conflict_path(&scan_counting_2, &root_dir_before_a0).unwrap();
        assert_eq!(found_2, Some(b"a/c".to_vec()));
        assert_eq!(
            found_2,
            oracle_first_conflict_path(&store, &root_dir_before_a0).unwrap()
        );
        assert!(
            !scan_counting_2.read_ids().contains(&dir_z),
            "directory 'z/' ordered after 'a/c' must not be read"
        );
    }

    #[test]
    fn merge_trees_and_first_conflict_path_enforce_depth_limit() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let mut deep_ours = put_tree(
            &store,
            vec![TreeEntry {
                name: b"a.txt".to_vec(),
                kind: EntryKind::File,
                target: store_file_id(&store, b"ours"),
            }],
        );
        let mut deep_theirs = put_tree(
            &store,
            vec![TreeEntry {
                name: b"b.txt".to_vec(),
                kind: EntryKind::File,
                target: store_file_id(&store, b"theirs"),
            }],
        );
        for _ in 0..MAX_DEPTH {
            deep_ours = put_tree(
                &store,
                vec![TreeEntry {
                    name: b"d".to_vec(),
                    kind: EntryKind::Directory,
                    target: deep_ours,
                }],
            );
            deep_theirs = put_tree(
                &store,
                vec![TreeEntry {
                    name: b"d".to_vec(),
                    kind: EntryKind::Directory,
                    target: deep_theirs,
                }],
            );
        }
        let empty_root = put_tree(&store, Vec::new());

        assert!(matches!(
            first_conflict_path(&store, &deep_ours),
            Err(CliError::Kernel(KernelError::Decode(
                DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));
        assert!(matches!(
            merge_trees(
                &store,
                HashAlgorithm::Sha384,
                &empty_root,
                &deep_ours,
                &deep_theirs,
                ConflictOrigin::Merge,
            ),
            Err(CliError::Kernel(KernelError::Decode(
                DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));
    }

    #[test]
    #[ignore = "repeatable performance benchmark; run with -- --ignored --nocapture"]
    fn benchmark_structural_vs_flat_merge_and_rebase() {
        use std::time::Instant;

        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let num_dirs = 100usize;
        let files_per_dir = 30usize; // 3,000 files total

        let mut base_entries = BTreeMap::new();
        for d in 0..num_dirs {
            for f in 0..files_per_dir {
                let path = format!("dir_{d:03}/file_{f:03}.txt").into_bytes();
                let content = format!("dir {d} file {f}\nline 2\nline 3\n");
                let target = store_file_id(&store, content.as_bytes());
                base_entries.insert(
                    path,
                    Entry {
                        kind: EntryKind::File,
                        target,
                    },
                );
            }
        }
        let base_root = build_tree(&store, &base_entries).unwrap();

        // Main branch modifies 1 file in dir_000.
        let mut main_entries = base_entries.clone();
        main_entries.insert(
            b"dir_000/file_000.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: store_file_id(&store, b"dir 0 file 0 (main)\nline 2\nline 3\n"),
            },
        );
        let main_root = build_tree(&store, &main_entries).unwrap();

        // Feature branch has 5 commits, each modifying 1 file in dir_050.
        let mut feature_roots = Vec::new();
        let mut cur_entries = base_entries;
        for step in 0..5usize {
            let path = format!("dir_050/file_{step:03}.txt").into_bytes();
            let content = format!("dir 50 file {step} (feat {step})\nline 2\nline 3\n");
            cur_entries.insert(
                path,
                Entry {
                    kind: EntryKind::File,
                    target: store_file_id(&store, content.as_bytes()),
                },
            );
            feature_roots.push(build_tree(&store, &cur_entries).unwrap());
        }

        // Single merge: flat oracle vs structural
        let flat_store = CountingStore::new(&store);
        let t0 = Instant::now();
        let flat_single = oracle_merge_trees(
            &flat_store,
            HashAlgorithm::Sha384,
            &base_root,
            &main_root,
            &feature_roots[0],
            ConflictOrigin::Merge,
        )
        .unwrap();
        let flat_single_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let struct_store = CountingStore::new(&store);
        let t1 = Instant::now();
        let struct_single = merge_trees(
            &struct_store,
            HashAlgorithm::Sha384,
            &base_root,
            &main_root,
            &feature_roots[0],
            ConflictOrigin::Merge,
        )
        .unwrap();
        let struct_single_ms = t1.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(flat_single, struct_single);

        // 5-commit rebase replay: flat oracle vs structural with shared TreeCache
        let flat_rebase_store = CountingStore::new(&store);
        let t2 = Instant::now();
        let mut flat_parent = main_root.clone();
        let mut old_parent = base_root.clone();
        for feat in &feature_roots {
            let res = oracle_merge_trees(
                &flat_rebase_store,
                HashAlgorithm::Sha384,
                &old_parent,
                &flat_parent,
                feat,
                ConflictOrigin::Rebase,
            )
            .unwrap();
            flat_parent = res.tree;
            old_parent = feat.clone();
        }
        let flat_rebase_ms = t2.elapsed().as_secs_f64() * 1000.0;

        let struct_rebase_store = CountingStore::new(&store);
        let t3 = Instant::now();
        let mut cache = TreeCache::new(&struct_rebase_store);
        let mut struct_parent = main_root;
        let mut old_parent = base_root;
        for feat in &feature_roots {
            let res = merge_trees_with_cache(
                &mut cache,
                HashAlgorithm::Sha384,
                &old_parent,
                &struct_parent,
                feat,
                ConflictOrigin::Rebase,
            )
            .unwrap();
            struct_parent = res.tree;
            old_parent = feat.clone();
        }
        let struct_rebase_ms = t3.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(flat_parent, struct_parent);

        eprintln!(
            "single merge (3000 files, 100 dirs): flat={flat_single_ms:.2}ms ({} gets, {} puts) vs structural={struct_single_ms:.2}ms ({} gets, {} puts)",
            flat_store.read_ids().len(),
            flat_store.put_ids().len(),
            struct_store.read_ids().len(),
            struct_store.put_ids().len(),
        );
        eprintln!(
            "5-commit rebase (3000 files, 100 dirs): flat={flat_rebase_ms:.2}ms ({} gets, {} puts) vs structural+cache={struct_rebase_ms:.2}ms ({} gets, {} puts)",
            flat_rebase_store.read_ids().len(),
            flat_rebase_store.put_ids().len(),
            struct_rebase_store.read_ids().len(),
            struct_rebase_store.put_ids().len(),
        );
    }
}
