use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::{check_object, ObjectKind};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::{DecodeError, KernelError};

use crate::error::CliError;
use crate::wc::portable::NameFolding;
use crate::wc::state::Entry;

const MAX_ENTRIES: usize = 1_000_000;
const MAX_PATH_BYTES: usize = 128 << 20;
const MAX_DEPTH: usize = 256;

#[derive(Debug)]
pub(crate) struct TreeBudget {
    entries: usize,
    path_bytes: usize,
}

impl Default for TreeBudget {
    fn default() -> Self {
        Self {
            entries: MAX_ENTRIES,
            path_bytes: MAX_PATH_BYTES,
        }
    }
}

impl TreeBudget {
    pub(crate) fn check_depth(&self, depth: usize) -> Result<(), CliError> {
        if depth >= MAX_DEPTH {
            return Err(KernelError::from(DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            })
            .into());
        }
        Ok(())
    }

    pub(crate) fn enter(&mut self, tree: &Tree, prefix: &[u8]) -> Result<(), CliError> {
        let depth = if prefix.is_empty() {
            0
        } else {
            prefix.split(|&b| b == b'/').count()
        };
        self.enter_raw(
            depth,
            prefix.len(),
            tree.entries().iter().map(|entry| entry.name.len()),
        )
    }

    pub(crate) fn enter_raw<I>(
        &mut self,
        depth: usize,
        prefix_len: usize,
        name_lens: I,
    ) -> Result<(), CliError>
    where
        I: IntoIterator<Item = usize>,
    {
        self.check_depth(depth)?;
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
        for name_len in name_lens {
            self.entries = self
                .entries
                .checked_sub(1)
                .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
            self.path_bytes = self
                .path_bytes
                .checked_sub(sep_prefix_len.saturating_add(name_len))
                .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        }
        Ok(())
    }
}

/// Aggregated expanded-tree counts for one tree node, used for O(unique nodes)
/// DAG budget validation before performing per-path I/O.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct TreeStats {
    entries: usize,
    path_bytes: usize,
    max_depth: usize,
}

impl TreeStats {
    pub(crate) fn add_entry(
        &mut self,
        name_len: usize,
        child: Option<Self>,
    ) -> Result<(), CliError> {
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        if let Some(child) = child {
            let child_depth = child
                .max_depth
                .checked_add(1)
                .filter(|&d| d < MAX_DEPTH)
                .ok_or_else(|| exceeded("working-copy tree depth limit"))?;
            if child_depth > self.max_depth {
                self.max_depth = child_depth;
            }
        }
        self.entries = self
            .entries
            .checked_add(1)
            .filter(|&n| n <= MAX_ENTRIES)
            .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
        self.path_bytes = self
            .path_bytes
            .checked_add(name_len)
            .filter(|&n| n <= MAX_PATH_BYTES)
            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        if let Some(child) = child {
            self.entries = self
                .entries
                .checked_add(child.entries)
                .filter(|&n| n <= MAX_ENTRIES)
                .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
            self.path_bytes = child
                .entries
                .checked_mul(name_len.saturating_add(1))
                .and_then(|extra| extra.checked_add(child.path_bytes))
                .and_then(|total| self.path_bytes.checked_add(total))
                .filter(|&n| n <= MAX_PATH_BYTES)
                .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        }
        Ok(())
    }

    pub(crate) fn check_at(self, depth: usize, prefix_len: usize) -> Result<(), CliError> {
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        if depth.saturating_add(self.max_depth) >= MAX_DEPTH {
            return Err(exceeded("working-copy tree depth limit").into());
        }
        if self.entries > MAX_ENTRIES {
            return Err(exceeded("working-copy tree entry limit").into());
        }
        let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
        self.entries
            .checked_mul(sep_prefix_len)
            .and_then(|extra| extra.checked_add(self.path_bytes))
            .filter(|&n| n <= MAX_PATH_BYTES)
            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        Ok(())
    }
}

/// Validates that the expanded Ordinality tree rooted at `root_id` fits within
/// [`TreeBudget`] in O(unique trees) using post-order DAG memoization.
pub(crate) fn validate_ord_tree_budget(
    store: &dyn ObjectStore,
    root_id: &ObjectId,
    prefix: &[u8],
) -> Result<(), CliError> {
    let mut cache = TreeCache::new(store);
    validate_ord_tree_budget_cached(&mut cache, root_id, prefix)
}

/// Validates that the expanded Ordinality tree rooted at `root_id` fits within
/// [`TreeBudget`] in O(unique trees) using post-order DAG memoization, caching
/// decoded [`Tree`] objects in `cache` for subsequent traversals.
pub(crate) fn validate_ord_tree_budget_cached(
    cache: &mut TreeCache<'_>,
    root_id: &ObjectId,
    prefix: &[u8],
) -> Result<(), CliError> {
    struct Frame {
        id: ObjectId,
        parent_name_len: Option<usize>,
        depth: usize,
        stats: TreeStats,
        pending_dirs: Vec<(usize, ObjectId)>,
    }

    let initial_depth = if prefix.is_empty() {
        0
    } else {
        prefix.split(|&b| b == b'/').count()
    };
    let budget = TreeBudget::default();
    let enter = |cache: &mut TreeCache<'_>,
                 id: ObjectId,
                 parent_name_len: Option<usize>,
                 depth: usize|
     -> Result<Frame, CliError> {
        budget.check_depth(depth)?;
        let tree = cache.load(&id)?;
        let mut stats = TreeStats::default();
        let mut pending_dirs = Vec::new();
        for entry in tree.entries() {
            if entry.kind == EntryKind::Directory {
                pending_dirs.push((entry.name.len(), entry.target.clone()));
            } else {
                stats.add_entry(entry.name.len(), None)?;
            }
        }
        pending_dirs.reverse();
        Ok(Frame {
            id,
            parent_name_len,
            depth,
            stats,
            pending_dirs,
        })
    };

    let mut memo: HashMap<ObjectId, TreeStats> = HashMap::new();
    let mut stack = vec![enter(cache, root_id.clone(), None, initial_depth)?];
    loop {
        let mut next_child = None;
        {
            let Some(frame) = stack.last_mut() else {
                return Ok(());
            };
            while let Some((name_len, child_id)) = frame.pending_dirs.pop() {
                let child_depth = frame.depth.saturating_add(1);
                budget.check_depth(child_depth)?;
                if let Some(&child_stats) = memo.get(&child_id) {
                    frame.stats.add_entry(name_len, Some(child_stats))?;
                    continue;
                }
                next_child = Some((name_len, child_id, child_depth));
                break;
            }
        }
        if let Some((name_len, child_id, child_depth)) = next_child {
            stack.push(enter(cache, child_id, Some(name_len), child_depth)?);
            continue;
        }
        let Some(frame) = stack.pop() else {
            return Ok(());
        };
        memo.insert(frame.id, frame.stats);
        if let Some(parent) = stack.last_mut() {
            if let Some(name_len) = frame.parent_name_len {
                parent.stats.add_entry(name_len, Some(frame.stats))?;
            }
        } else {
            frame.stats.check_at(initial_depth, prefix.len())?;
            return Ok(());
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum EmptyDirs {
    Omit,
    Keep,
}

/// The Tree's entries by path, directories expanded. Submodules and directory
/// entries that do not target a Tree stay single entries and can be marked opaque.
pub(crate) fn flatten(
    store: &dyn ObjectStore,
    tree: &Tree,
    out: &mut BTreeMap<Vec<u8>, Entry>,
    opaque: Option<&mut Vec<Vec<u8>>>,
    empty_dirs: EmptyDirs,
) -> Result<(), CliError> {
    flatten_at(
        store,
        tree,
        b"",
        Some(out),
        opaque,
        empty_dirs,
        &mut TreeBudget::default(),
    )
}

#[cfg(test)]
pub(super) fn validate(store: &dyn ObjectStore, root: &Tree) -> Result<(), CliError> {
    flatten_at(
        store,
        root,
        b"",
        None,
        None,
        EmptyDirs::Omit,
        &mut TreeBudget::default(),
    )
}

fn flatten_at(
    store: &dyn ObjectStore,
    tree: &Tree,
    prefix: &[u8],
    mut out: Option<&mut BTreeMap<Vec<u8>, Entry>>,
    mut opaque: Option<&mut Vec<Vec<u8>>>,
    empty_dirs: EmptyDirs,
    budget: &mut TreeBudget,
) -> Result<(), CliError> {
    budget.enter(tree, prefix)?;
    for entry in tree.entries() {
        let path = join(prefix, &entry.name);
        if entry.kind == EntryKind::Directory {
            if let Ok(sub) = Tree::decode(&store.get(&entry.target)?) {
                if !matches!(empty_dirs, EmptyDirs::Keep) || !sub.entries().is_empty() {
                    flatten_at(
                        store,
                        &sub,
                        &path,
                        out.as_deref_mut(),
                        opaque.as_deref_mut(),
                        empty_dirs,
                        budget,
                    )?;
                    continue;
                }
            }
        }
        if matches!(entry.kind, EntryKind::Directory | EntryKind::Submodule) {
            if let Some(opaque) = opaque.as_deref_mut() {
                opaque.push(path.clone());
            }
        }
        if let Some(out) = out.as_deref_mut() {
            out.insert(
                path,
                Entry {
                    kind: entry.kind,
                    target: entry.target.clone(),
                },
            );
        }
    }
    Ok(())
}

/// Stores the [`Tree`] objects for `entries` (sorted, `/`-separated paths,
/// with no path below another's entry) bottom-up in `store` and returns the
/// root tree's [`ObjectId`].
pub fn build_tree(
    store: &dyn ObjectStore,
    entries: &BTreeMap<Vec<u8>, Entry>,
) -> Result<ObjectId, CliError> {
    let list: Vec<(&[u8], &Entry)> = entries.iter().map(|(p, e)| (p.as_slice(), e)).collect();
    build_level(store, &list)
}

fn build_level(store: &dyn ObjectStore, entries: &[(&[u8], &Entry)]) -> Result<ObjectId, CliError> {
    let mut out = Vec::new();
    let mut rest = entries;
    while let Some((&(path, entry), tail)) = rest.split_first() {
        let Some(cut) = path.iter().position(|&b| b == b'/') else {
            out.push(TreeEntry {
                name: path.to_vec(),
                kind: entry.kind,
                target: entry.target.clone(),
            });
            rest = tail;
            continue;
        };
        let name = path.get(..cut).unwrap_or_default();
        // Paths below `name/` are contiguous in sorted order.
        let n = rest
            .iter()
            .take_while(|(p, _)| p.get(..cut) == Some(name) && p.get(cut) == Some(&b'/'))
            .count();
        let (group, tail) = rest.split_at_checked(n).unwrap_or((rest, &[]));
        let sub: Vec<(&[u8], &Entry)> = group
            .iter()
            .map(|&(p, e)| (p.get(cut.saturating_add(1)..).unwrap_or_default(), e))
            .collect();
        out.push(TreeEntry {
            name: name.to_vec(),
            kind: EntryKind::Directory,
            target: build_level(store, &sub)?,
        });
        rest = tail;
    }
    let tree = Tree::new(out)?;
    Ok(store.put(&tree.encode()?)?)
}

/// The before/after flattened entries for one path whose state changed between
/// two trees under [`EmptyDirs::Keep`] semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TreeDiffEntry {
    pub(crate) old: Option<Entry>,
    pub(crate) new: Option<Entry>,
}

enum EntryClass {
    ExpandedDir(Rc<Tree>),
    Leaf,
}

fn tree_entry_to_entry(entry: &TreeEntry) -> Entry {
    Entry {
        kind: entry.kind,
        target: entry.target.clone(),
    }
}

fn has_path_under(paths: &BTreeSet<Vec<u8>>, prefix: &[u8]) -> bool {
    let mut dir_prefix = Vec::with_capacity(prefix.len().saturating_add(1));
    dir_prefix.extend_from_slice(prefix);
    dir_prefix.push(b'/');
    paths
        .range((
            std::ops::Bound::Included(dir_prefix.clone()),
            std::ops::Bound::Unbounded,
        ))
        .next()
        .is_some_and(|other| other.starts_with(&dir_prefix))
}

/// Result of inspecting a target object via [`TreeCache::inspect_object`].
#[derive(Clone)]
pub(crate) enum CachedObject {
    Tree(Rc<Tree>),
    Other(Option<ObjectKind>),
}

/// One incremental mutation applied by [`TreeCache::splice`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TreePatch {
    /// Insert or replace the entry at this path (leaf or subtree `TreeEntry`).
    Set(Entry),
    /// Remove the entry (leaf or entire subtree) at this path.
    Remove,
}

enum BaseTree {
    Inherit,
    Empty,
    Override(ObjectId),
}

enum PatchNode {
    Replace(Option<Entry>),
    Dir {
        base: BaseTree,
        children: BTreeMap<Vec<u8>, PatchNode>,
    },
}

impl PatchNode {
    fn has_any_set(&self) -> bool {
        match self {
            Self::Replace(Some(_)) => true,
            Self::Replace(None) => false,
            Self::Dir { children, .. } => children.values().any(Self::has_any_set),
        }
    }
}

/// Caches decoded [`Tree`] objects across structural diffs and path lookups so
/// untouched subtrees are skipped in O(1) and shared ancestors are decoded once.
pub(crate) struct TreeCache<'a> {
    store: &'a dyn ObjectStore,
    trees: HashMap<ObjectId, Option<Rc<Tree>>>,
    kinds: HashMap<ObjectId, Option<ObjectKind>>,
}

impl<'a> TreeCache<'a> {
    pub(crate) fn new(store: &'a dyn ObjectStore) -> Self {
        Self {
            store,
            trees: HashMap::new(),
            kinds: HashMap::new(),
        }
    }

    /// Loads and caches a required [`Tree`] object, returning a decode error if
    /// the object is not a valid canonical tree.
    pub(crate) fn load(&mut self, id: &ObjectId) -> Result<Rc<Tree>, CliError> {
        if let Some(Some(tree)) = self.trees.get(id) {
            return Ok(Rc::clone(tree));
        }
        let tree = Rc::new(Tree::decode(&self.store.get(id)?).map_err(KernelError::from)?);
        self.trees.insert(id.clone(), Some(Rc::clone(&tree)));
        Ok(tree)
    }

    /// Attempts to load and cache a [`Tree`] object. Store read errors are
    /// propagated; non-tree payloads are cached as `None` to match [`flatten`].
    pub(crate) fn try_load(&mut self, id: &ObjectId) -> Result<Option<Rc<Tree>>, CliError> {
        if let Some(cached) = self.trees.get(id) {
            return Ok(cached.clone());
        }
        let bytes = self.store.get(id)?;
        match Tree::decode(&bytes) {
            Ok(tree) => {
                let tree = Rc::new(tree);
                self.trees.insert(id.clone(), Some(Rc::clone(&tree)));
                Ok(Some(tree))
            }
            Err(_) => {
                self.trees.insert(id.clone(), None);
                Ok(None)
            }
        }
    }

    /// Reads and validates an object once, returning either a cached [`Tree`]
    /// or its [`ObjectKind`] (`None` for an unknown record tag).
    pub(crate) fn inspect_object(&mut self, id: &ObjectId) -> Result<CachedObject, CliError> {
        if let Some(Some(tree)) = self.trees.get(id) {
            return Ok(CachedObject::Tree(Rc::clone(tree)));
        }
        if let Some(&kind) = self.kinds.get(id) {
            return Ok(CachedObject::Other(kind));
        }
        let bytes = self.store.get(id)?;
        let is_tree_tag = bytes
            .strip_prefix(Tree::TAG.name().as_bytes())
            .is_some_and(|rest| rest.first() == Some(&0));
        if is_tree_tag {
            let tree = Rc::new(Tree::decode(&bytes).map_err(KernelError::from)?);
            self.trees.insert(id.clone(), Some(Rc::clone(&tree)));
            return Ok(CachedObject::Tree(tree));
        }
        let kind = match check_object(&bytes) {
            Ok(k) => Some(k),
            Err(DecodeError::UnknownRecord { .. }) => None,
            Err(e) => return Err(KernelError::from(e).into()),
        };
        self.trees.insert(id.clone(), None);
        self.kinds.insert(id.clone(), kind);
        Ok(CachedObject::Other(kind))
    }

    fn classify_entry_with(
        &mut self,
        entry: &TreeEntry,
        empty_dirs: EmptyDirs,
    ) -> Result<EntryClass, CliError> {
        if entry.kind != EntryKind::Directory {
            return Ok(EntryClass::Leaf);
        }
        if let Some(sub) = self.try_load(&entry.target)? {
            if !matches!(empty_dirs, EmptyDirs::Keep) || !sub.entries().is_empty() {
                return Ok(EntryClass::ExpandedDir(sub));
            }
        }
        Ok(EntryClass::Leaf)
    }

    /// Structurally diffs two root trees under [`EmptyDirs::Keep`] semantics,
    /// skipping subtrees whose `kind` and `target` match in O(1).
    pub(crate) fn diff_trees(
        &mut self,
        old_root: &ObjectId,
        new_root: &ObjectId,
    ) -> Result<BTreeMap<Vec<u8>, TreeDiffEntry>, CliError> {
        self.diff_trees_with(old_root, new_root, EmptyDirs::Keep)
    }

    /// Structurally diffs two root trees under the requested [`EmptyDirs`]
    /// semantics, skipping subtrees whose `kind` and `target` match in O(1).
    pub(crate) fn diff_trees_with(
        &mut self,
        old_root: &ObjectId,
        new_root: &ObjectId,
        empty_dirs: EmptyDirs,
    ) -> Result<BTreeMap<Vec<u8>, TreeDiffEntry>, CliError> {
        let mut out = BTreeMap::new();
        if old_root == new_root {
            return Ok(out);
        }
        let old = self.load(old_root)?;
        let new = self.load(new_root)?;
        let budget = TreeBudget::default();
        self.diff_trees_at(
            &old,
            &new,
            b"",
            0,
            empty_dirs,
            &budget,
            &mut |path, diff| {
                out.insert(path, diff);
            },
        )?;
        Ok(out)
    }

    /// Structurally diffs two root trees under [`EmptyDirs::Keep`] semantics,
    /// inserting every changed path into `out`.
    pub(crate) fn diff_paths_into(
        &mut self,
        old_root: &ObjectId,
        new_root: &ObjectId,
        out: &mut BTreeSet<Vec<u8>>,
    ) -> Result<(), CliError> {
        if old_root == new_root {
            return Ok(());
        }
        let old = self.load(old_root)?;
        let new = self.load(new_root)?;
        let budget = TreeBudget::default();
        self.diff_trees_at(
            &old,
            &new,
            b"",
            0,
            EmptyDirs::Keep,
            &budget,
            &mut |path, _| {
                out.insert(path);
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_tree_leaves<F>(
        &mut self,
        tree: &Tree,
        prefix: &[u8],
        depth: usize,
        is_new: bool,
        empty_dirs: EmptyDirs,
        budget: &TreeBudget,
        emit: &mut F,
    ) -> Result<(), CliError>
    where
        F: FnMut(Vec<u8>, TreeDiffEntry),
    {
        budget.check_depth(depth)?;
        let child_depth = depth.saturating_add(1);
        for entry in tree.entries() {
            let path = join(prefix, &entry.name);
            match self.classify_entry_with(entry, empty_dirs)? {
                EntryClass::ExpandedDir(sub) => {
                    self.collect_tree_leaves(
                        &sub,
                        &path,
                        child_depth,
                        is_new,
                        empty_dirs,
                        budget,
                        emit,
                    )?;
                }
                EntryClass::Leaf => {
                    let leaf = tree_entry_to_entry(entry);
                    let diff = if is_new {
                        TreeDiffEntry {
                            old: None,
                            new: Some(leaf),
                        }
                    } else {
                        TreeDiffEntry {
                            old: Some(leaf),
                            new: None,
                        }
                    };
                    emit(path, diff);
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_entry_leaves<F>(
        &mut self,
        entry: &TreeEntry,
        prefix: &[u8],
        depth: usize,
        is_new: bool,
        empty_dirs: EmptyDirs,
        budget: &TreeBudget,
        emit: &mut F,
    ) -> Result<(), CliError>
    where
        F: FnMut(Vec<u8>, TreeDiffEntry),
    {
        let path = join(prefix, &entry.name);
        match self.classify_entry_with(entry, empty_dirs)? {
            EntryClass::ExpandedDir(sub) => self.collect_tree_leaves(
                &sub,
                &path,
                depth.saturating_add(1),
                is_new,
                empty_dirs,
                budget,
                emit,
            ),
            EntryClass::Leaf => {
                let leaf = tree_entry_to_entry(entry);
                let diff = if is_new {
                    TreeDiffEntry {
                        old: None,
                        new: Some(leaf),
                    }
                } else {
                    TreeDiffEntry {
                        old: Some(leaf),
                        new: None,
                    }
                };
                emit(path, diff);
                Ok(())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn diff_trees_at<F>(
        &mut self,
        old: &Tree,
        new: &Tree,
        prefix: &[u8],
        depth: usize,
        empty_dirs: EmptyDirs,
        budget: &TreeBudget,
        emit: &mut F,
    ) -> Result<(), CliError>
    where
        F: FnMut(Vec<u8>, TreeDiffEntry),
    {
        budget.check_depth(depth)?;
        let child_depth = depth.saturating_add(1);
        let mut old_entries = old.entries().iter().peekable();
        let mut new_entries = new.entries().iter().peekable();

        while let (Some(&old_entry), Some(&new_entry)) = (old_entries.peek(), new_entries.peek()) {
            match old_entry.name.cmp(&new_entry.name) {
                Ordering::Less => {
                    old_entries.next();
                    self.collect_entry_leaves(
                        old_entry, prefix, depth, false, empty_dirs, budget, emit,
                    )?;
                }
                Ordering::Greater => {
                    new_entries.next();
                    self.collect_entry_leaves(
                        new_entry, prefix, depth, true, empty_dirs, budget, emit,
                    )?;
                }
                Ordering::Equal => {
                    old_entries.next();
                    new_entries.next();
                    if old_entry.kind == new_entry.kind && old_entry.target == new_entry.target {
                        continue;
                    }
                    let path = join(prefix, &old_entry.name);
                    match (
                        self.classify_entry_with(old_entry, empty_dirs)?,
                        self.classify_entry_with(new_entry, empty_dirs)?,
                    ) {
                        (EntryClass::ExpandedDir(old_sub), EntryClass::ExpandedDir(new_sub)) => {
                            self.diff_trees_at(
                                &old_sub,
                                &new_sub,
                                &path,
                                child_depth,
                                empty_dirs,
                                budget,
                                emit,
                            )?;
                        }
                        (EntryClass::ExpandedDir(old_sub), EntryClass::Leaf) => {
                            emit(
                                path.clone(),
                                TreeDiffEntry {
                                    old: None,
                                    new: Some(tree_entry_to_entry(new_entry)),
                                },
                            );
                            self.collect_tree_leaves(
                                &old_sub,
                                &path,
                                child_depth,
                                false,
                                empty_dirs,
                                budget,
                                emit,
                            )?;
                        }
                        (EntryClass::Leaf, EntryClass::ExpandedDir(new_sub)) => {
                            emit(
                                path.clone(),
                                TreeDiffEntry {
                                    old: Some(tree_entry_to_entry(old_entry)),
                                    new: None,
                                },
                            );
                            self.collect_tree_leaves(
                                &new_sub,
                                &path,
                                child_depth,
                                true,
                                empty_dirs,
                                budget,
                                emit,
                            )?;
                        }
                        (EntryClass::Leaf, EntryClass::Leaf) => {
                            emit(
                                path,
                                TreeDiffEntry {
                                    old: Some(tree_entry_to_entry(old_entry)),
                                    new: Some(tree_entry_to_entry(new_entry)),
                                },
                            );
                        }
                    }
                }
            }
        }
        for old_entry in old_entries {
            self.collect_entry_leaves(old_entry, prefix, depth, false, empty_dirs, budget, emit)?;
        }
        for new_entry in new_entries {
            self.collect_entry_leaves(new_entry, prefix, depth, true, empty_dirs, budget, emit)?;
        }
        Ok(())
    }

    /// The exact entry at `path` in a hierarchical [`Tree`], including a
    /// non-empty `Directory` entry.
    pub(crate) fn entry_at(
        &mut self,
        root: &ObjectId,
        path: &[u8],
    ) -> Result<Option<Entry>, CliError> {
        if path.is_empty() {
            return Ok(None);
        }
        let budget = TreeBudget::default();
        let mut depth = 0usize;
        let mut tree = self.load(root)?;
        let mut rest = path;
        loop {
            budget.check_depth(depth)?;
            let cut = rest.iter().position(|&b| b == b'/');
            let name = match cut {
                Some(cut) => rest.get(..cut).unwrap_or_default(),
                None => rest,
            };
            let Some(entry) = tree.get(name) else {
                return Ok(None);
            };
            let Some(cut) = cut else {
                return Ok(Some(tree_entry_to_entry(entry)));
            };
            if entry.kind != EntryKind::Directory {
                return Ok(None);
            }
            let Some(sub) = self.try_load(&entry.target)? else {
                return Ok(None);
            };
            tree = sub;
            depth = depth.saturating_add(1);
            rest = rest.get(cut.saturating_add(1)..).unwrap_or_default();
        }
    }

    /// The flattened entry at `path` under [`EmptyDirs::Keep`] semantics.
    /// Non-empty directories return `None` because [`flatten`] expands them.
    pub(crate) fn flat_entry_at(
        &mut self,
        root: &ObjectId,
        path: &[u8],
    ) -> Result<Option<Entry>, CliError> {
        self.flat_entry_at_with(root, path, EmptyDirs::Keep)
    }

    /// The flattened entry at `path` under the requested [`EmptyDirs`] semantics.
    pub(crate) fn flat_entry_at_with(
        &mut self,
        root: &ObjectId,
        path: &[u8],
        empty_dirs: EmptyDirs,
    ) -> Result<Option<Entry>, CliError> {
        let Some(entry) = self.entry_at(root, path)? else {
            return Ok(None);
        };
        if entry.kind == EntryKind::Directory {
            if let Some(sub) = self.try_load(&entry.target)? {
                if !matches!(empty_dirs, EmptyDirs::Keep) || !sub.entries().is_empty() {
                    return Ok(None);
                }
            }
        }
        Ok(Some(entry))
    }

    /// True when `entry` contributes at least one leaf to `flatten(..., empty_dirs)`.
    pub(crate) fn entry_has_content(
        &mut self,
        entry: &TreeEntry,
        depth: usize,
        empty_dirs: EmptyDirs,
        budget: &TreeBudget,
    ) -> Result<bool, CliError> {
        match self.classify_entry_with(entry, empty_dirs)? {
            EntryClass::Leaf => Ok(true),
            EntryClass::ExpandedDir(sub) => {
                self.subtree_has_leaf(&sub, depth.saturating_add(1), empty_dirs, budget)
            }
        }
    }

    /// True when `tree` contributes at least one leaf to `flatten(..., empty_dirs)`.
    pub(crate) fn subtree_has_leaf(
        &mut self,
        tree: &Tree,
        depth: usize,
        empty_dirs: EmptyDirs,
        budget: &TreeBudget,
    ) -> Result<bool, CliError> {
        budget.check_depth(depth)?;
        if matches!(empty_dirs, EmptyDirs::Keep) {
            return Ok(!tree.entries().is_empty());
        }
        for entry in tree.entries() {
            if self.entry_has_content(entry, depth, empty_dirs, budget)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// True when `flatten(root, empty_dirs)` contains `path` or any path strictly below `path/`.
    pub(crate) fn has_exact_path(
        &mut self,
        root: &ObjectId,
        path: &[u8],
        empty_dirs: EmptyDirs,
    ) -> Result<bool, CliError> {
        let Some(entry) = self.entry_at(root, path)? else {
            return Ok(false);
        };
        if entry.kind != EntryKind::Directory {
            return Ok(true);
        }
        let Some(sub) = self.try_load(&entry.target)? else {
            return Ok(true);
        };
        if matches!(empty_dirs, EmptyDirs::Keep) {
            return Ok(true);
        }
        let depth = path.split(|&b| b == b'/').count();
        self.subtree_has_leaf(&sub, depth, empty_dirs, &TreeBudget::default())
    }

    /// True when `root` has an entry with `entry.kind == kind` at `path` or any
    /// ancestor of `path`.
    pub(crate) fn has_entry_kind_at_or_above(
        &mut self,
        root: &ObjectId,
        path: &[u8],
        kind: EntryKind,
    ) -> Result<bool, CliError> {
        if path.is_empty() {
            return Ok(false);
        }
        let budget = TreeBudget::default();
        let mut depth = 0usize;
        let mut tree = self.load(root)?;
        let mut rest = path;
        loop {
            budget.check_depth(depth)?;
            let cut = rest.iter().position(|&b| b == b'/');
            let name = match cut {
                Some(cut) => rest.get(..cut).unwrap_or_default(),
                None => rest,
            };
            let Some(entry) = tree.get(name) else {
                return Ok(false);
            };
            if entry.kind == kind {
                return Ok(true);
            }
            let Some(cut) = cut else {
                return Ok(false);
            };
            if entry.kind != EntryKind::Directory {
                return Ok(false);
            }
            let Some(sub) = self.try_load(&entry.target)? else {
                return Ok(false);
            };
            tree = sub;
            depth = depth.saturating_add(1);
            rest = rest.get(cut.saturating_add(1)..).unwrap_or_default();
        }
    }

    /// True when `flatten(root, EmptyDirs::Keep)` contains at least one entry
    /// strictly below `path/`.
    pub(crate) fn has_descendant(
        &mut self,
        root: &ObjectId,
        path: &[u8],
    ) -> Result<bool, CliError> {
        let Some(entry) = self.entry_at(root, path)? else {
            return Ok(false);
        };
        if entry.kind != EntryKind::Directory {
            return Ok(false);
        }
        let Some(sub) = self.try_load(&entry.target)? else {
            return Ok(false);
        };
        Ok(!sub.entries().is_empty())
    }

    /// True when `flatten(root, EmptyDirs::Keep)` contains at least one entry
    /// strictly below `path/` that is not listed in `excluded`.
    pub(crate) fn has_descendant_not_in(
        &mut self,
        root: &ObjectId,
        path: &[u8],
        excluded: &BTreeSet<Vec<u8>>,
    ) -> Result<bool, CliError> {
        let Some(entry) = self.entry_at(root, path)? else {
            return Ok(false);
        };
        if entry.kind != EntryKind::Directory {
            return Ok(false);
        }
        let Some(sub) = self.try_load(&entry.target)? else {
            return Ok(false);
        };
        if sub.entries().is_empty() {
            return Ok(false);
        }
        let depth = path.split(|&b| b == b'/').count();
        let budget = TreeBudget::default();
        self.subtree_has_leaf_not_in(&sub, path, depth, &budget, excluded)
    }

    fn subtree_has_leaf_not_in(
        &mut self,
        tree: &Tree,
        prefix: &[u8],
        depth: usize,
        budget: &TreeBudget,
        excluded: &BTreeSet<Vec<u8>>,
    ) -> Result<bool, CliError> {
        budget.check_depth(depth)?;
        if !has_path_under(excluded, prefix) {
            return Ok(!tree.entries().is_empty());
        }
        let child_depth = depth.saturating_add(1);
        for entry in tree.entries() {
            let path = join(prefix, &entry.name);
            match self.classify_entry_with(entry, EmptyDirs::Keep)? {
                EntryClass::ExpandedDir(sub) => {
                    if self.subtree_has_leaf_not_in(&sub, &path, child_depth, budget, excluded)? {
                        return Ok(true);
                    }
                }
                EntryClass::Leaf => {
                    if !excluded.contains(&path) {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    /// Flattens `root_id` into `out` while populating this [`TreeCache`] with
    /// every decoded [`Tree`] encountered.
    pub(crate) fn flatten(
        &mut self,
        root_id: &ObjectId,
        out: &mut BTreeMap<Vec<u8>, Entry>,
        opaque: Option<&mut Vec<Vec<u8>>>,
        empty_dirs: EmptyDirs,
    ) -> Result<(), CliError> {
        let root = self.load(root_id)?;
        self.flatten_at(
            &root,
            b"",
            out,
            opaque,
            empty_dirs,
            &mut TreeBudget::default(),
        )
    }

    fn flatten_at(
        &mut self,
        tree: &Tree,
        prefix: &[u8],
        out: &mut BTreeMap<Vec<u8>, Entry>,
        mut opaque: Option<&mut Vec<Vec<u8>>>,
        empty_dirs: EmptyDirs,
        budget: &mut TreeBudget,
    ) -> Result<(), CliError> {
        budget.enter(tree, prefix)?;
        for entry in tree.entries() {
            let path = join(prefix, &entry.name);
            if entry.kind == EntryKind::Directory {
                if let Some(sub) = self.try_load(&entry.target)? {
                    if !matches!(empty_dirs, EmptyDirs::Keep) || !sub.entries().is_empty() {
                        self.flatten_at(
                            &sub,
                            &path,
                            out,
                            opaque.as_deref_mut(),
                            empty_dirs,
                            budget,
                        )?;
                        continue;
                    }
                }
            }
            if matches!(entry.kind, EntryKind::Directory | EntryKind::Submodule) {
                if let Some(opaque) = opaque.as_deref_mut() {
                    opaque.push(path.clone());
                }
            }
            out.insert(path, tree_entry_to_entry(entry));
        }
        Ok(())
    }

    /// True when `entry` is a `Directory` targeting a valid empty [`Tree`].
    /// Used to filter [`TreeCache::diff_trees`] results under [`EmptyDirs::Omit`].
    pub(crate) fn is_empty_dir_entry(&mut self, entry: &Entry) -> Result<bool, CliError> {
        if entry.kind != EntryKind::Directory {
            return Ok(false);
        }
        Ok(self
            .try_load(&entry.target)?
            .is_some_and(|sub| sub.entries().is_empty()))
    }

    /// Incrementally patches `old_root` with a sorted map of inserted, updated
    /// (`Some(entry)`), and deleted (`None`) leaf paths, writing only affected
    /// ancestor [`Tree`] objects to `write_store` and enforcing [`TreeBudget`]
    /// inline via expanded DAG [`TreeStats`] aggregation.
    pub(crate) fn patch_tree(
        &mut self,
        write_store: &dyn ObjectStore,
        old_root: &ObjectId,
        changes: &BTreeMap<Vec<u8>, Option<Entry>>,
    ) -> Result<ObjectId, CliError> {
        if changes.is_empty() {
            return Ok(old_root.clone());
        }
        let mut root_patch = TreePatchNode::default();
        for (path, change) in changes {
            let mut node = &mut root_patch;
            for comp in path.split(|&b| b == b'/') {
                node = node.children.entry(comp).or_default();
            }
            node.leaf = Some(change.as_ref());
        }
        let old = self.load(old_root)?;
        let mut stats_memo = HashMap::new();
        let (entries, stats) =
            self.patch_level(write_store, Some(&old), &root_patch, 0, &mut stats_memo)?;
        stats.check_at(0, 0)?;
        let tree = Tree::new(entries)?;
        Ok(write_store.put(&tree.encode()?)?)
    }

    fn patch_level(
        &mut self,
        write_store: &dyn ObjectStore,
        old: Option<&Tree>,
        patch: &TreePatchNode<'_>,
        depth: usize,
        stats_memo: &mut HashMap<ObjectId, TreeStats>,
    ) -> Result<(Vec<TreeEntry>, TreeStats), CliError> {
        TreeBudget::default().check_depth(depth)?;
        let child_depth = depth.saturating_add(1);
        let mut out = Vec::new();
        let mut stats = TreeStats::default();
        let mut old_entries = old.map_or(&[][..], Tree::entries).iter().peekable();
        let mut patch_entries = patch.children.iter().peekable();

        while let (Some(&old_entry), Some(&(&patch_name, child_patch))) =
            (old_entries.peek(), patch_entries.peek())
        {
            match old_entry.name.as_slice().cmp(patch_name) {
                Ordering::Less => {
                    old_entries.next();
                    self.keep_unchanged_entry(
                        old_entry,
                        child_depth,
                        stats_memo,
                        &mut stats,
                        &mut out,
                    )?;
                }
                Ordering::Greater => {
                    patch_entries.next();
                    self.apply_patched_entry(
                        write_store,
                        patch_name,
                        None,
                        child_patch,
                        child_depth,
                        stats_memo,
                        &mut stats,
                        &mut out,
                    )?;
                }
                Ordering::Equal => {
                    old_entries.next();
                    patch_entries.next();
                    self.apply_patched_entry(
                        write_store,
                        patch_name,
                        Some(old_entry),
                        child_patch,
                        child_depth,
                        stats_memo,
                        &mut stats,
                        &mut out,
                    )?;
                }
            }
        }
        for old_entry in old_entries {
            self.keep_unchanged_entry(old_entry, child_depth, stats_memo, &mut stats, &mut out)?;
        }
        for (&patch_name, child_patch) in patch_entries {
            self.apply_patched_entry(
                write_store,
                patch_name,
                None,
                child_patch,
                child_depth,
                stats_memo,
                &mut stats,
                &mut out,
            )?;
        }
        Ok((out, stats))
    }

    fn keep_unchanged_entry(
        &mut self,
        old_entry: &TreeEntry,
        child_depth: usize,
        stats_memo: &mut HashMap<ObjectId, TreeStats>,
        stats: &mut TreeStats,
        out: &mut Vec<TreeEntry>,
    ) -> Result<(), CliError> {
        let child_stats = if old_entry.kind == EntryKind::Directory {
            self.subtree_stats_lenient(&old_entry.target, child_depth, stats_memo)?
        } else {
            None
        };
        stats.add_entry(old_entry.name.len(), child_stats)?;
        out.push(old_entry.clone());
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_patched_entry(
        &mut self,
        write_store: &dyn ObjectStore,
        name: &[u8],
        old_entry: Option<&TreeEntry>,
        child_patch: &TreePatchNode<'_>,
        child_depth: usize,
        stats_memo: &mut HashMap<ObjectId, TreeStats>,
        stats: &mut TreeStats,
        out: &mut Vec<TreeEntry>,
    ) -> Result<(), CliError> {
        if let Some(Some(entry)) = child_patch.leaf {
            let child_stats = if entry.kind == EntryKind::Directory {
                self.subtree_stats_lenient(&entry.target, child_depth, stats_memo)?
            } else {
                None
            };
            stats.add_entry(name.len(), child_stats)?;
            out.push(TreeEntry {
                name: name.to_vec(),
                kind: entry.kind,
                target: entry.target.clone(),
            });
            return Ok(());
        }
        if !child_patch.children.is_empty() {
            let old_sub = match old_entry {
                Some(oe) if oe.kind == EntryKind::Directory => self.try_load(&oe.target)?,
                _ => None,
            };
            let (sub_entries, sub_stats) = self.patch_level(
                write_store,
                old_sub.as_deref(),
                child_patch,
                child_depth,
                stats_memo,
            )?;
            if !sub_entries.is_empty() {
                stats.add_entry(name.len(), Some(sub_stats))?;
                let sub_tree = Tree::new(sub_entries)?;
                let target = write_store.put(&sub_tree.encode()?)?;
                out.push(TreeEntry {
                    name: name.to_vec(),
                    kind: EntryKind::Directory,
                    target,
                });
            }
        }
        Ok(())
    }

    /// Computes expanded DAG [`TreeStats`] for `root_id` under lenient
    /// [`flatten`] semantics (non-tree `Directory` targets return `None`).
    fn subtree_stats_lenient(
        &mut self,
        root_id: &ObjectId,
        initial_depth: usize,
        memo: &mut HashMap<ObjectId, TreeStats>,
    ) -> Result<Option<TreeStats>, CliError> {
        struct Frame {
            id: ObjectId,
            parent_name_len: Option<usize>,
            depth: usize,
            stats: TreeStats,
            pending_dirs: Vec<(usize, ObjectId)>,
        }

        let budget = TreeBudget::default();
        if let Some(&stats) = memo.get(root_id) {
            budget.check_depth(initial_depth)?;
            return Ok(Some(stats));
        }
        let Some(root_tree) = self.try_load(root_id)? else {
            return Ok(None);
        };
        budget.check_depth(initial_depth)?;

        let make_frame = |id: ObjectId,
                          tree: &Tree,
                          parent_name_len: Option<usize>,
                          depth: usize|
         -> Result<Frame, CliError> {
            let mut stats = TreeStats::default();
            let mut pending_dirs = Vec::new();
            for entry in tree.entries() {
                if entry.kind == EntryKind::Directory {
                    pending_dirs.push((entry.name.len(), entry.target.clone()));
                } else {
                    stats.add_entry(entry.name.len(), None)?;
                }
            }
            pending_dirs.reverse();
            Ok(Frame {
                id,
                parent_name_len,
                depth,
                stats,
                pending_dirs,
            })
        };

        let mut stack = vec![make_frame(
            root_id.clone(),
            &root_tree,
            None,
            initial_depth,
        )?];
        loop {
            let mut next_child = None;
            {
                let Some(frame) = stack.last_mut() else {
                    return Ok(None);
                };
                while let Some((name_len, child_id)) = frame.pending_dirs.pop() {
                    if let Some(&child_stats) = memo.get(&child_id) {
                        budget.check_depth(frame.depth.saturating_add(1))?;
                        frame.stats.add_entry(name_len, Some(child_stats))?;
                        continue;
                    }
                    let Some(sub_tree) = self.try_load(&child_id)? else {
                        frame.stats.add_entry(name_len, None)?;
                        continue;
                    };
                    let child_depth = frame.depth.saturating_add(1);
                    budget.check_depth(child_depth)?;
                    next_child = Some((name_len, child_id, sub_tree, child_depth));
                    break;
                }
            }
            if let Some((name_len, child_id, sub_tree, child_depth)) = next_child {
                stack.push(make_frame(
                    child_id,
                    &sub_tree,
                    Some(name_len),
                    child_depth,
                )?);
                continue;
            }
            let Some(frame) = stack.pop() else {
                return Ok(None);
            };
            memo.insert(frame.id, frame.stats);
            if let Some(parent) = stack.last_mut() {
                if let Some(name_len) = frame.parent_name_len {
                    parent.stats.add_entry(name_len, Some(frame.stats))?;
                }
            } else {
                return Ok(Some(frame.stats));
            }
        }
    }

    /// True when `flatten(root, empty_dirs)` contains at least one entry
    /// strictly below `path/` that is neither in `excluded_prefixes` nor below
    /// any path in `excluded_prefixes`.
    pub(crate) fn has_descendant_not_under(
        &mut self,
        root: &ObjectId,
        path: &[u8],
        empty_dirs: EmptyDirs,
        excluded_prefixes: &BTreeSet<Vec<u8>>,
    ) -> Result<bool, CliError> {
        if path.is_empty() || path_at_or_below(excluded_prefixes, path) {
            return Ok(false);
        }
        let Some(entry) = self.entry_at(root, path)? else {
            return Ok(false);
        };
        if entry.kind != EntryKind::Directory {
            return Ok(false);
        }
        let Some(sub) = self.try_load(&entry.target)? else {
            return Ok(false);
        };
        let depth = path.split(|&b| b == b'/').count();
        let budget = TreeBudget::default();
        self.subtree_has_leaf_not_under(&sub, path, depth, empty_dirs, &budget, excluded_prefixes)
    }

    /// True when `root` has any directory matching `parts` under `folding`
    /// that contains at least one flattened leaf not at or below any prefix in
    /// `excluded_prefixes`.
    pub(crate) fn has_folded_descendant_not_under(
        &mut self,
        root: &ObjectId,
        parts: &[&[u8]],
        empty_dirs: EmptyDirs,
        excluded_prefixes: &BTreeSet<Vec<u8>>,
        folding: NameFolding,
    ) -> Result<bool, CliError> {
        if parts.is_empty() {
            return Ok(false);
        }
        let folded_parts: Vec<Vec<u8>> = parts.iter().map(|p| folding.key(p)).collect();
        let root_tree = self.load(root)?;
        let budget = TreeBudget::default();
        self.folded_descendant_at(
            &root_tree,
            b"",
            0,
            &folded_parts,
            empty_dirs,
            excluded_prefixes,
            folding,
            &budget,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn folded_descendant_at(
        &mut self,
        tree: &Tree,
        prefix: &[u8],
        depth: usize,
        folded_parts: &[Vec<u8>],
        empty_dirs: EmptyDirs,
        excluded_prefixes: &BTreeSet<Vec<u8>>,
        folding: NameFolding,
        budget: &TreeBudget,
    ) -> Result<bool, CliError> {
        budget.check_depth(depth)?;
        let Some((want, rest)) = folded_parts.split_first() else {
            return self.subtree_has_leaf_not_under(
                tree,
                prefix,
                depth,
                empty_dirs,
                budget,
                excluded_prefixes,
            );
        };
        let child_depth = depth.saturating_add(1);
        for entry in tree.entries() {
            if entry.kind != EntryKind::Directory {
                continue;
            }
            if folding.key(&entry.name) != *want {
                continue;
            }
            let path = join(prefix, &entry.name);
            if excluded_prefixes.contains(&path) {
                continue;
            }
            let Some(sub) = self.try_load(&entry.target)? else {
                continue;
            };
            if self.folded_descendant_at(
                &sub,
                &path,
                child_depth,
                rest,
                empty_dirs,
                excluded_prefixes,
                folding,
                budget,
            )? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[allow(clippy::too_many_arguments)]
    fn subtree_has_leaf_not_under(
        &mut self,
        tree: &Tree,
        prefix: &[u8],
        depth: usize,
        empty_dirs: EmptyDirs,
        budget: &TreeBudget,
        excluded_prefixes: &BTreeSet<Vec<u8>>,
    ) -> Result<bool, CliError> {
        budget.check_depth(depth)?;
        if !has_path_under(excluded_prefixes, prefix) {
            return self.subtree_has_leaf(tree, depth, empty_dirs, budget);
        }
        let child_depth = depth.saturating_add(1);
        for entry in tree.entries() {
            let path = join(prefix, &entry.name);
            if excluded_prefixes.contains(&path) {
                continue;
            }
            match self.classify_entry_with(entry, empty_dirs)? {
                EntryClass::ExpandedDir(sub) => {
                    if self.subtree_has_leaf_not_under(
                        &sub,
                        &path,
                        child_depth,
                        empty_dirs,
                        budget,
                        excluded_prefixes,
                    )? {
                        return Ok(true);
                    }
                }
                EntryClass::Leaf => return Ok(true),
            }
        }
        Ok(false)
    }

    /// Collects all flattened leaves at or below `path` in `root` under
    /// `empty_dirs` semantics into `out`.
    pub(crate) fn collect_leaves_at_or_below(
        &mut self,
        root: &ObjectId,
        path: &[u8],
        empty_dirs: EmptyDirs,
        out: &mut BTreeMap<Vec<u8>, Entry>,
    ) -> Result<(), CliError> {
        let Some(entry) = self.entry_at(root, path)? else {
            return Ok(());
        };
        if entry.kind == EntryKind::Directory {
            if let Some(sub) = self.try_load(&entry.target)? {
                if !matches!(empty_dirs, EmptyDirs::Keep) || !sub.entries().is_empty() {
                    let depth = path.split(|&b| b == b'/').count();
                    let budget = TreeBudget::default();
                    return self.collect_tree_leaves(
                        &sub,
                        path,
                        depth,
                        true,
                        empty_dirs,
                        &budget,
                        &mut |p, diff| {
                            if let Some(e) = diff.new {
                                out.insert(p, e);
                            }
                        },
                    );
                }
            }
        }
        out.insert(path.to_vec(), entry);
        Ok(())
    }

    /// Collects all directories in `root` that contain at least one flattened
    /// leaf under `empty_dirs` not at or below `excluded_prefixes`.
    pub(crate) fn collect_dirs_not_under(
        &mut self,
        root: &ObjectId,
        empty_dirs: EmptyDirs,
        excluded_prefixes: &BTreeSet<Vec<u8>>,
    ) -> Result<BTreeSet<Vec<u8>>, CliError> {
        let root_tree = self.load(root)?;
        let budget = TreeBudget::default();
        let mut out = BTreeSet::new();
        self.collect_dirs_at(
            &root_tree,
            b"",
            0,
            empty_dirs,
            excluded_prefixes,
            &budget,
            &mut out,
        )?;
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_dirs_at(
        &mut self,
        tree: &Tree,
        prefix: &[u8],
        depth: usize,
        empty_dirs: EmptyDirs,
        excluded_prefixes: &BTreeSet<Vec<u8>>,
        budget: &TreeBudget,
        out: &mut BTreeSet<Vec<u8>>,
    ) -> Result<bool, CliError> {
        budget.check_depth(depth)?;
        let child_depth = depth.saturating_add(1);
        let mut has_leaf = false;
        for entry in tree.entries() {
            let path = join(prefix, &entry.name);
            if excluded_prefixes.contains(&path) {
                continue;
            }
            match self.classify_entry_with(entry, empty_dirs)? {
                EntryClass::ExpandedDir(sub) => {
                    if self.collect_dirs_at(
                        &sub,
                        &path,
                        child_depth,
                        empty_dirs,
                        excluded_prefixes,
                        budget,
                        out,
                    )? {
                        out.insert(path);
                        has_leaf = true;
                    }
                }
                EntryClass::Leaf => {
                    has_leaf = true;
                }
            }
        }
        Ok(has_leaf)
    }

    /// Applies `patches` incrementally onto `base_root`, reading only ancestor
    /// trees of modified paths and writing only modified ancestor [`Tree`]
    /// objects. Empty subdirectories created by removals are pruned.
    pub(crate) fn splice(
        &mut self,
        base_root: &ObjectId,
        patches: &[(Vec<u8>, TreePatch)],
    ) -> Result<ObjectId, CliError> {
        if patches.is_empty() {
            return Ok(base_root.clone());
        }
        let mut root_patch = PatchNode::Dir {
            base: BaseTree::Inherit,
            children: BTreeMap::new(),
        };
        for (path, patch) in patches {
            if path.is_empty() {
                match patch {
                    TreePatch::Remove => {
                        root_patch = PatchNode::Dir {
                            base: BaseTree::Empty,
                            children: BTreeMap::new(),
                        };
                    }
                    TreePatch::Set(entry) => {
                        root_patch = PatchNode::Dir {
                            base: BaseTree::Override(entry.target.clone()),
                            children: BTreeMap::new(),
                        };
                    }
                }
                continue;
            }
            self.insert_patch(&mut root_patch, path, patch)?;
        }
        let mut budget = TreeBudget::default();
        let root_entry = TreeEntry {
            name: Vec::new(),
            kind: EntryKind::Directory,
            target: base_root.clone(),
        };
        match self.apply_patch(Some(&root_entry), &root_patch, b"", 0, &mut budget)? {
            Some(entry) => Ok(entry.target),
            None => {
                let empty = Tree::new(Vec::new())?;
                let id = self.store.put(&empty.encode()?)?;
                self.trees.insert(id.clone(), Some(Rc::new(empty)));
                Ok(id)
            }
        }
    }

    fn insert_patch(
        &mut self,
        root: &mut PatchNode,
        path: &[u8],
        patch: &TreePatch,
    ) -> Result<(), CliError> {
        let mut cur = root;
        let mut parts = path.split(|&b| b == b'/').peekable();
        while let Some(comp) = parts.next() {
            let is_last = parts.peek().is_none();
            let PatchNode::Dir { children, .. } = cur else {
                return Ok(());
            };
            if is_last {
                let replacement = match patch {
                    TreePatch::Set(e) => PatchNode::Replace(Some(e.clone())),
                    TreePatch::Remove => PatchNode::Replace(None),
                };
                children.insert(comp.to_vec(), replacement);
                return Ok(());
            }
            let entry = children
                .entry(comp.to_vec())
                .or_insert_with(|| PatchNode::Dir {
                    base: BaseTree::Inherit,
                    children: BTreeMap::new(),
                });
            match entry {
                PatchNode::Dir { .. } => {
                    cur = entry;
                }
                PatchNode::Replace(None) => {
                    if matches!(patch, TreePatch::Remove) {
                        return Ok(());
                    }
                    *entry = PatchNode::Dir {
                        base: BaseTree::Empty,
                        children: BTreeMap::new(),
                    };
                    cur = entry;
                }
                PatchNode::Replace(Some(existing)) => {
                    let is_tree_dir = existing.kind == EntryKind::Directory
                        && self.try_load(&existing.target)?.is_some();
                    if is_tree_dir {
                        let target = existing.target.clone();
                        *entry = PatchNode::Dir {
                            base: BaseTree::Override(target),
                            children: BTreeMap::new(),
                        };
                        cur = entry;
                    } else if matches!(patch, TreePatch::Remove) {
                        return Ok(());
                    } else {
                        *entry = PatchNode::Dir {
                            base: BaseTree::Empty,
                            children: BTreeMap::new(),
                        };
                        cur = entry;
                    }
                }
            }
        }
        Ok(())
    }

    fn apply_patch(
        &mut self,
        existing: Option<&TreeEntry>,
        node: &PatchNode,
        prefix: &[u8],
        depth: usize,
        budget: &mut TreeBudget,
    ) -> Result<Option<Entry>, CliError> {
        budget.check_depth(depth)?;
        match node {
            PatchNode::Replace(opt) => Ok(opt.clone()),
            PatchNode::Dir { base, children } => {
                let original_tree: Option<(ObjectId, Rc<Tree>)> = match base {
                    BaseTree::Empty => None,
                    BaseTree::Override(id) => Some((id.clone(), self.load(id)?)),
                    BaseTree::Inherit => match existing {
                        Some(e) if e.kind == EntryKind::Directory => {
                            if let Some(t) = self.try_load(&e.target)? {
                                Some((e.target.clone(), t))
                            } else if node.has_any_set() {
                                None
                            } else {
                                return Ok(Some(tree_entry_to_entry(e)));
                            }
                        }
                        Some(e) => {
                            if node.has_any_set() {
                                None
                            } else {
                                return Ok(Some(tree_entry_to_entry(e)));
                            }
                        }
                        None => {
                            if node.has_any_set() {
                                None
                            } else {
                                return Ok(None);
                            }
                        }
                    },
                };

                let mut entries: BTreeMap<Vec<u8>, TreeEntry> = match &original_tree {
                    Some((_, t)) => t
                        .entries()
                        .iter()
                        .map(|e| (e.name.clone(), e.clone()))
                        .collect(),
                    None => BTreeMap::new(),
                };

                let child_depth = depth.saturating_add(1);
                for (name, child_patch) in children {
                    let child_prefix = join(prefix, name);
                    let child_existing = entries.get(name).cloned();
                    match self.apply_patch(
                        child_existing.as_ref(),
                        child_patch,
                        &child_prefix,
                        child_depth,
                        budget,
                    )? {
                        None => {
                            entries.remove(name);
                        }
                        Some(updated) => {
                            entries.insert(
                                name.clone(),
                                TreeEntry {
                                    name: name.clone(),
                                    kind: updated.kind,
                                    target: updated.target,
                                },
                            );
                        }
                    }
                }

                if entries.is_empty() && depth > 0 {
                    return Ok(None);
                }

                if let Some((orig_id, orig_tree)) = &original_tree {
                    let unchanged = entries.len() == orig_tree.entries().len()
                        && entries
                            .values()
                            .zip(orig_tree.entries().iter())
                            .all(|(a, b)| a == b);
                    if unchanged {
                        return Ok(Some(Entry {
                            kind: EntryKind::Directory,
                            target: orig_id.clone(),
                        }));
                    }
                }

                let tree = Tree::new(entries.into_values().collect())?;
                budget.enter(&tree, prefix)?;
                let new_id = self.store.put(&tree.encode()?)?;
                self.trees.insert(new_id.clone(), Some(Rc::new(tree)));
                Ok(Some(Entry {
                    kind: EntryKind::Directory,
                    target: new_id,
                }))
            }
        }
    }
}

#[derive(Default)]
struct TreePatchNode<'a> {
    leaf: Option<Option<&'a Entry>>,
    children: BTreeMap<&'a [u8], TreePatchNode<'a>>,
}

fn path_at_or_below(prefixes: &BTreeSet<Vec<u8>>, path: &[u8]) -> bool {
    if prefixes.is_empty() {
        return false;
    }
    if prefixes.contains(path) {
        return true;
    }
    for (i, &b) in path.iter().enumerate() {
        if b == b'/' {
            if let Some(anc) = path.get(..i) {
                if prefixes.contains(anc) {
                    return true;
                }
            }
        }
    }
    false
}

/// `prefix/name`, or `name` at the root.
pub(crate) fn join(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(prefix.len().saturating_add(name.len()).saturating_add(1));
    if !prefix.is_empty() {
        p.extend_from_slice(prefix);
        p.push(b'/');
    }
    p.extend_from_slice(name);
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::TreeEntry;
    use pqvcs_kernel::store::MemoryStore;

    #[test]
    fn flatten_counts_reused_subtree_at_each_path() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let leaf = Tree::new(vec![TreeEntry {
            name: b"leaf".to_vec(),
            kind: EntryKind::File,
            target: pqvcs_kernel::hash::ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
        }])
        .unwrap();
        let child = store.put(&leaf.encode().unwrap()).unwrap();
        let root = Tree::new(
            [b"a", b"b", b"c"]
                .into_iter()
                .map(|name| TreeEntry {
                    name: name.to_vec(),
                    kind: EntryKind::Directory,
                    target: child.clone(),
                })
                .collect(),
        )
        .unwrap();
        let mut budget = TreeBudget {
            entries: 5,
            ..TreeBudget::default()
        };
        let mut flat = BTreeMap::new();
        assert!(matches!(
            flatten_at(
                &store,
                &root,
                b"",
                Some(&mut flat),
                None,
                EmptyDirs::Omit,
                &mut budget
            ),
            Err(CliError::Kernel(KernelError::Decode(
                DecodeError::InvalidValue {
                    field: "working-copy tree entry limit",
                }
            )))
        ));
        assert_eq!(flat.len(), 2);
    }

    #[test]
    fn tree_budget_rejects_excessive_depth_and_path_bytes() {
        let tree = Tree::new(Vec::new()).unwrap();
        let mut budget = TreeBudget::default();
        assert!(budget.enter(&tree, &b"a/".repeat(MAX_DEPTH)).is_err());
        let tree = Tree::new(vec![TreeEntry {
            name: b"leaf".to_vec(),
            kind: EntryKind::File,
            target: pqvcs_kernel::hash::ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
        }])
        .unwrap();
        budget.path_bytes = 5;
        assert!(budget.enter(&tree, b"ab").is_err());
    }

    #[test]
    fn tree_budget_enter_raw_enforces_depth_entries_and_path_bytes() {
        let mut budget = TreeBudget::default();
        assert!(matches!(
            budget.enter_raw(MAX_DEPTH, 0, []),
            Err(CliError::Kernel(KernelError::Decode(
                DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));

        let mut budget = TreeBudget {
            entries: 2,
            ..TreeBudget::default()
        };
        assert!(matches!(
            budget.enter_raw(0, 0, [1, 1, 1]),
            Err(CliError::Kernel(KernelError::Decode(
                DecodeError::InvalidValue {
                    field: "working-copy tree entry limit",
                }
            )))
        ));

        let mut budget = TreeBudget {
            path_bytes: 5,
            ..TreeBudget::default()
        };
        // prefix_len=2 ("ab") -> sep_prefix_len=3 ("ab/") + name_len=3 = 6 > 5
        assert!(matches!(
            budget.enter_raw(1, 2, [3]),
            Err(CliError::Kernel(KernelError::Decode(
                DecodeError::InvalidValue {
                    field: "working-copy tree path byte limit",
                }
            )))
        ));
    }

    #[test]
    fn build_tree_round_trips_through_flatten() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let mut expected = BTreeMap::new();
        expected.insert(
            b"a.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"a"),
            },
        );
        expected.insert(
            b"dir/nested/b.txt".to_vec(),
            Entry {
                kind: EntryKind::Executable,
                target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"b"),
            },
        );
        expected.insert(
            b"dir/c.txt".to_vec(),
            Entry {
                kind: EntryKind::Symlink,
                target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"c"),
            },
        );

        let root_id = build_tree(&store, &expected).unwrap();
        let root = Tree::decode(&store.get(&root_id).unwrap()).unwrap();
        let mut actual = BTreeMap::new();
        flatten(&store, &root, &mut actual, None, EmptyDirs::Omit).unwrap();
        assert_eq!(actual, expected);

        let empty_id = build_tree(&store, &BTreeMap::new()).unwrap();
        let empty = Tree::decode(&store.get(&empty_id).unwrap()).unwrap();
        assert!(empty.entries().is_empty());
    }

    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        gets: std::cell::RefCell<Vec<ObjectId>>,
        puts: std::cell::RefCell<Vec<ObjectId>>,
    }

    impl<'a> CountingStore<'a> {
        fn new(inner: &'a dyn ObjectStore) -> Self {
            Self {
                inner,
                gets: std::cell::RefCell::new(Vec::new()),
                puts: std::cell::RefCell::new(Vec::new()),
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

    fn oracle_diff(
        store: &dyn ObjectStore,
        old_root: &ObjectId,
        new_root: &ObjectId,
    ) -> BTreeMap<Vec<u8>, TreeDiffEntry> {
        let old_tree = Tree::decode(&store.get(old_root).unwrap()).unwrap();
        let new_tree = Tree::decode(&store.get(new_root).unwrap()).unwrap();
        let mut old_flat = BTreeMap::new();
        let mut new_flat = BTreeMap::new();
        flatten(store, &old_tree, &mut old_flat, None, EmptyDirs::Keep).unwrap();
        flatten(store, &new_tree, &mut new_flat, None, EmptyDirs::Keep).unwrap();
        let all_paths: BTreeSet<Vec<u8>> =
            old_flat.keys().chain(new_flat.keys()).cloned().collect();
        let mut out = BTreeMap::new();
        for path in all_paths {
            let old = old_flat.get(&path).cloned();
            let new = new_flat.get(&path).cloned();
            if old != new {
                out.insert(path, TreeDiffEntry { old, new });
            }
        }
        out
    }

    fn put_tree(store: &MemoryStore, entries: Vec<TreeEntry>) -> ObjectId {
        let tree = Tree::new(entries).unwrap();
        store.put(&tree.encode().unwrap()).unwrap()
    }

    #[test]
    fn diff_trees_matches_flatten_oracle_across_entry_kinds_and_shapes() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let blob = |tag: &[u8]| {
            let obj = pqvcs_kernel::object::Blob {
                content: tag.to_vec(),
            };
            store.put(&obj.encode().unwrap()).unwrap()
        };

        let empty_dir = put_tree(&store, Vec::new());
        let non_tree_blob = blob(b"not a tree");

        let sub_old_dir = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"edit.txt".to_vec(),
                    kind: EntryKind::File,
                    target: blob(b"v1"),
                },
                TreeEntry {
                    name: b"removed.txt".to_vec(),
                    kind: EntryKind::Executable,
                    target: blob(b"rm"),
                },
                TreeEntry {
                    name: b"same.txt".to_vec(),
                    kind: EntryKind::File,
                    target: blob(b"same"),
                },
            ],
        );
        let sub_new_dir = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"added.txt".to_vec(),
                    kind: EntryKind::Symlink,
                    target: blob(b"sym"),
                },
                TreeEntry {
                    name: b"edit.txt".to_vec(),
                    kind: EntryKind::File,
                    target: blob(b"v2"),
                },
                TreeEntry {
                    name: b"same.txt".to_vec(),
                    kind: EntryKind::File,
                    target: blob(b"same"),
                },
            ],
        );

        let dir_to_file_old = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"child.txt".to_vec(),
                    kind: EntryKind::File,
                    target: blob(b"child"),
                },
                TreeEntry {
                    name: b"empty_child".to_vec(),
                    kind: EntryKind::Directory,
                    target: empty_dir.clone(),
                },
            ],
        );
        let file_to_dir_new = put_tree(
            &store,
            vec![TreeEntry {
                name: b"nested.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"nested"),
            }],
        );
        let empty_to_nonempty_new = put_tree(
            &store,
            vec![TreeEntry {
                name: b"now_here.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"now"),
            }],
        );
        let unchanged_dir = put_tree(
            &store,
            vec![TreeEntry {
                name: b"untouched.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"untouched"),
            }],
        );

        let old_root = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"conflict_path".to_vec(),
                    kind: EntryKind::Conflict,
                    target: blob(b"conflict-v1"),
                },
                TreeEntry {
                    name: b"dir_edit".to_vec(),
                    kind: EntryKind::Directory,
                    target: sub_old_dir,
                },
                TreeEntry {
                    name: b"dir_to_file".to_vec(),
                    kind: EntryKind::Directory,
                    target: dir_to_file_old,
                },
                TreeEntry {
                    name: b"empty_stays".to_vec(),
                    kind: EntryKind::Directory,
                    target: empty_dir.clone(),
                },
                TreeEntry {
                    name: b"empty_to_nonempty".to_vec(),
                    kind: EntryKind::Directory,
                    target: empty_dir.clone(),
                },
                TreeEntry {
                    name: b"file_to_dir".to_vec(),
                    kind: EntryKind::File,
                    target: blob(b"was-file"),
                },
                TreeEntry {
                    name: b"non_tree_dir".to_vec(),
                    kind: EntryKind::Directory,
                    target: non_tree_blob.clone(),
                },
                TreeEntry {
                    name: b"submod".to_vec(),
                    kind: EntryKind::Submodule,
                    target: blob(b"submod-v1"),
                },
                TreeEntry {
                    name: b"unchanged".to_vec(),
                    kind: EntryKind::Directory,
                    target: unchanged_dir.clone(),
                },
            ],
        );

        let new_root = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"conflict_path".to_vec(),
                    kind: EntryKind::File,
                    target: blob(b"resolved"),
                },
                TreeEntry {
                    name: b"dir_edit".to_vec(),
                    kind: EntryKind::Directory,
                    target: sub_new_dir,
                },
                TreeEntry {
                    name: b"dir_to_file".to_vec(),
                    kind: EntryKind::File,
                    target: blob(b"now-file"),
                },
                TreeEntry {
                    name: b"empty_added".to_vec(),
                    kind: EntryKind::Directory,
                    target: empty_dir.clone(),
                },
                TreeEntry {
                    name: b"empty_stays".to_vec(),
                    kind: EntryKind::Directory,
                    target: empty_dir.clone(),
                },
                TreeEntry {
                    name: b"empty_to_nonempty".to_vec(),
                    kind: EntryKind::Directory,
                    target: empty_to_nonempty_new,
                },
                TreeEntry {
                    name: b"file_to_dir".to_vec(),
                    kind: EntryKind::Directory,
                    target: file_to_dir_new,
                },
                TreeEntry {
                    name: b"non_tree_dir".to_vec(),
                    kind: EntryKind::Directory,
                    target: empty_dir,
                },
                TreeEntry {
                    name: b"submod".to_vec(),
                    kind: EntryKind::Submodule,
                    target: blob(b"submod-v2"),
                },
                TreeEntry {
                    name: b"unchanged".to_vec(),
                    kind: EntryKind::Directory,
                    target: unchanged_dir.clone(),
                },
            ],
        );

        let expected = oracle_diff(&store, &old_root, &new_root);

        let counting = CountingStore::new(&store);
        let mut cache = TreeCache::new(&counting);
        let actual = cache.diff_trees(&old_root, &new_root).unwrap();
        assert_eq!(actual, expected);
        assert!(
            !counting.read_ids().contains(&unchanged_dir),
            "unchanged sibling directory must not be read from the object store"
        );

        // Verify diff_paths_into matches the exact key set.
        let mut paths = BTreeSet::new();
        cache
            .diff_paths_into(&old_root, &new_root, &mut paths)
            .unwrap();
        let expected_paths: BTreeSet<Vec<u8>> = expected.keys().cloned().collect();
        assert_eq!(paths, expected_paths);

        // Verify flat_entry_at and has_descendant match flatten(..., EmptyDirs::Keep).
        let mut old_flat = BTreeMap::new();
        flatten(
            &store,
            &Tree::decode(&store.get(&old_root).unwrap()).unwrap(),
            &mut old_flat,
            None,
            EmptyDirs::Keep,
        )
        .unwrap();
        for probe in [
            b"conflict_path".as_slice(),
            b"dir_edit",
            b"dir_edit/edit.txt",
            b"dir_to_file",
            b"dir_to_file/empty_child",
            b"empty_stays",
            b"non_tree_dir",
            b"non_tree_dir/child",
            b"submod",
            b"missing",
        ] {
            assert_eq!(
                cache.flat_entry_at(&old_root, probe).unwrap(),
                old_flat.get(probe).cloned(),
                "flat_entry_at mismatch for {:?}",
                String::from_utf8_lossy(probe)
            );
            let prefix = [probe, b"/"].concat();
            let expected_has_desc = old_flat.keys().any(|k| k.starts_with(&prefix));
            assert_eq!(
                cache.has_descendant(&old_root, probe).unwrap(),
                expected_has_desc,
                "has_descendant mismatch for {:?}",
                String::from_utf8_lossy(probe)
            );
        }

        // Verify has_descendant_not_in prunes and accurately detects full vs partial exclusion.
        let all_dir_to_file: BTreeSet<Vec<u8>> = [
            b"dir_to_file/child.txt".to_vec(),
            b"dir_to_file/empty_child".to_vec(),
        ]
        .into_iter()
        .collect();
        assert!(!cache
            .has_descendant_not_in(&old_root, b"dir_to_file", &all_dir_to_file)
            .unwrap());
        let partial_dir_to_file: BTreeSet<Vec<u8>> =
            [b"dir_to_file/child.txt".to_vec()].into_iter().collect();
        assert!(cache
            .has_descendant_not_in(&old_root, b"dir_to_file", &partial_dir_to_file)
            .unwrap());
    }

    #[test]
    fn diff_trees_enforces_depth_limit() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let mut deep_id = put_tree(
            &store,
            vec![TreeEntry {
                name: b"leaf".to_vec(),
                kind: EntryKind::File,
                target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
            }],
        );
        for _ in 0..MAX_DEPTH {
            deep_id = put_tree(
                &store,
                vec![TreeEntry {
                    name: b"d".to_vec(),
                    kind: EntryKind::Directory,
                    target: deep_id,
                }],
            );
        }
        let empty_root = put_tree(&store, Vec::new());
        let mut cache = TreeCache::new(&store);
        assert!(matches!(
            cache.diff_trees(&empty_root, &deep_id),
            Err(CliError::Kernel(KernelError::Decode(
                DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));
    }

    fn collect_tree_structure(
        store: &dyn ObjectStore,
        root_id: &ObjectId,
        prefix: &[u8],
        out: &mut BTreeMap<Vec<u8>, ObjectId>,
    ) {
        out.insert(prefix.to_vec(), root_id.clone());
        let tree = Tree::decode(&store.get(root_id).unwrap()).unwrap();
        for entry in tree.entries() {
            if entry.kind == EntryKind::Directory
                && Tree::decode(&store.get(&entry.target).unwrap()).is_ok()
            {
                let child_prefix = join(prefix, &entry.name);
                collect_tree_structure(store, &entry.target, &child_prefix, out);
            }
        }
    }

    #[test]
    fn patch_tree_matches_build_tree_across_all_mutation_shapes() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let blob = |tag: &[u8]| {
            let obj = pqvcs_kernel::object::Blob {
                content: tag.to_vec(),
            };
            store.put(&obj.encode().unwrap()).unwrap()
        };
        let empty_dir = put_tree(&store, Vec::new());
        let non_tree_blob = blob(b"opaque-non-tree");

        let mut old_flat = BTreeMap::new();
        old_flat.insert(
            b"a".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: blob(b"file-a"),
            },
        );
        old_flat.insert(
            b"a-foo".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: blob(b"a-foo-v1"),
            },
        );
        old_flat.insert(
            b"dir_to_file/c1.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: blob(b"c1"),
            },
        );
        old_flat.insert(
            b"dir_to_file/nested/c2.txt".to_vec(),
            Entry {
                kind: EntryKind::Executable,
                target: blob(b"c2"),
            },
        );
        old_flat.insert(
            b"empty_keep".to_vec(),
            Entry {
                kind: EntryKind::Directory,
                target: empty_dir.clone(),
            },
        );
        old_flat.insert(
            b"opaque_dir".to_vec(),
            Entry {
                kind: EntryKind::Directory,
                target: non_tree_blob.clone(),
            },
        );
        old_flat.insert(
            b"prune/deep/only.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: blob(b"only"),
            },
        );
        old_flat.insert(
            b"keep_parent/empty_child".to_vec(),
            Entry {
                kind: EntryKind::Directory,
                target: empty_dir.clone(),
            },
        );
        old_flat.insert(
            b"keep_parent/gone.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: blob(b"gone"),
            },
        );
        old_flat.insert(
            b"submod".to_vec(),
            Entry {
                kind: EntryKind::Submodule,
                target: blob(b"submod-v1"),
            },
        );
        old_flat.insert(
            b"conflict".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: blob(b"conflict-v1"),
            },
        );
        old_flat.insert(
            b"unchanged/x/y.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: blob(b"stay"),
            },
        );

        let old_root = build_tree(&store, &old_flat).unwrap();

        let mut new_flat = old_flat.clone();
        // File-to-directory swap with intervening "a-foo" in ASCII byte order.
        new_flat.remove(b"a".as_slice());
        new_flat.insert(
            b"a/b.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: blob(b"a-b"),
            },
        );
        new_flat.insert(
            b"a-foo".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: blob(b"a-foo-v2"),
            },
        );
        // Directory-to-file swap.
        new_flat.remove(b"dir_to_file/c1.txt".as_slice());
        new_flat.remove(b"dir_to_file/nested/c2.txt".as_slice());
        new_flat.insert(
            b"dir_to_file".to_vec(),
            Entry {
                kind: EntryKind::Symlink,
                target: blob(b"now-symlink"),
            },
        );
        // Nested delete that empties "prune/deep" and "prune".
        new_flat.remove(b"prune/deep/only.txt".as_slice());
        // Delete file next to opaque empty dir: parent stays because empty_child remains.
        new_flat.remove(b"keep_parent/gone.txt".as_slice());
        // Add new opaque empty directory, update submodule and conflict.
        new_flat.insert(
            b"new_empty".to_vec(),
            Entry {
                kind: EntryKind::Directory,
                target: empty_dir,
            },
        );
        new_flat.insert(
            b"submod".to_vec(),
            Entry {
                kind: EntryKind::Submodule,
                target: blob(b"submod-v2"),
            },
        );
        new_flat.insert(
            b"conflict".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: blob(b"resolved"),
            },
        );

        let mut delta = BTreeMap::new();
        for (k, v) in &old_flat {
            match new_flat.get(k) {
                None => {
                    delta.insert(k.clone(), None);
                }
                Some(nv) if nv != v => {
                    delta.insert(k.clone(), Some(nv.clone()));
                }
                _ => {}
            }
        }
        for (k, nv) in &new_flat {
            if !old_flat.contains_key(k) {
                delta.insert(k.clone(), Some(nv.clone()));
            }
        }

        let expected_root = build_tree(&store, &new_flat).unwrap();
        let mut cache = TreeCache::new(&store);
        let patched_root = cache.patch_tree(&store, &old_root, &delta).unwrap();
        assert_eq!(patched_root, expected_root);

        let mut expected_structure = BTreeMap::new();
        let mut patched_structure = BTreeMap::new();
        collect_tree_structure(&store, &expected_root, b"", &mut expected_structure);
        collect_tree_structure(&store, &patched_root, b"", &mut patched_structure);
        assert_eq!(patched_structure, expected_structure);

        // Deleting every remaining entry yields the canonical empty root tree.
        let delete_all: BTreeMap<Vec<u8>, Option<Entry>> =
            new_flat.keys().map(|k| (k.clone(), None)).collect();
        let empty_patched = cache
            .patch_tree(&store, &patched_root, &delete_all)
            .unwrap();
        let empty_built = build_tree(&store, &BTreeMap::new()).unwrap();
        assert_eq!(empty_patched, empty_built);
    }

    #[test]
    fn patch_tree_single_file_writes_only_ancestor_trees() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let blob = |tag: &[u8]| {
            let obj = pqvcs_kernel::object::Blob {
                content: tag.to_vec(),
            };
            store.put(&obj.encode().unwrap()).unwrap()
        };
        let mut flat = BTreeMap::new();
        for d1 in 0..5u8 {
            for d2 in 0..4u8 {
                for f in 0..3u8 {
                    let path = format!("d{d1}/s{d2}/f{f}.txt").into_bytes();
                    flat.insert(
                        path,
                        Entry {
                            kind: EntryKind::File,
                            target: blob(&[d1, d2, f]),
                        },
                    );
                }
            }
        }
        let old_root = build_tree(&store, &flat).unwrap();
        let target_path = b"d2/s1/f0.txt".to_vec();
        let updated = Entry {
            kind: EntryKind::File,
            target: blob(b"edited"),
        };
        flat.insert(target_path.clone(), updated.clone());
        let expected_root = build_tree(&store, &flat).unwrap();

        let counting = CountingStore::new(&store);
        let mut cache = TreeCache::new(&counting);
        let mut delta = BTreeMap::new();
        delta.insert(target_path, Some(updated));
        let patched_root = cache.patch_tree(&counting, &old_root, &delta).unwrap();
        assert_eq!(patched_root, expected_root);
        // Only root + d2 + d2/s1 = 3 trees should be encoded and stored.
        assert_eq!(
            counting.put_ids().len(),
            3,
            "expected only 3 ancestor tree puts, got {}",
            counting.put_ids().len()
        );
    }

    #[test]
    fn patch_tree_and_validate_cached_enforce_dag_budgets_identically() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let leaf_target = ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf");
        let empty_root = put_tree(&store, Vec::new());

        // 1. DAG exceeding MAX_ENTRIES (binary doubling 2^20 > 1_000_000).
        let mut cur = put_tree(
            &store,
            vec![TreeEntry {
                name: b"x".to_vec(),
                kind: EntryKind::File,
                target: leaf_target.clone(),
            }],
        );
        for _ in 0..20 {
            cur = put_tree(
                &store,
                vec![
                    TreeEntry {
                        name: b"a".to_vec(),
                        kind: EntryKind::Directory,
                        target: cur.clone(),
                    },
                    TreeEntry {
                        name: b"b".to_vec(),
                        kind: EntryKind::Directory,
                        target: cur,
                    },
                ],
            );
        }
        let mut delta = BTreeMap::new();
        delta.insert(
            b"dag".to_vec(),
            Some(Entry {
                kind: EntryKind::Directory,
                target: cur.clone(),
            }),
        );
        let mut cache = TreeCache::new(&store);
        let patch_err = cache.patch_tree(&store, &empty_root, &delta).unwrap_err();
        let val_cached_err =
            validate_ord_tree_budget_cached(&mut TreeCache::new(&store), &cur, b"").unwrap_err();
        let cur_tree = Tree::decode(&store.get(&cur).unwrap()).unwrap();
        let validate_err = validate(&store, &cur_tree).unwrap_err();
        for err in [patch_err, val_cached_err, validate_err] {
            assert!(
                matches!(
                    err,
                    CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                        field: "working-copy tree entry limit",
                    }))
                ),
                "unexpected error: {err:?}"
            );
        }

        // 2. DAG exceeding MAX_PATH_BYTES while staying under MAX_ENTRIES.
        // 512-byte directory names doubled 18 times -> ~262k entries, > 128 MiB path bytes.
        let long_a = vec![b'a'; 200];
        let long_b = vec![b'b'; 200];
        let mut wide = put_tree(
            &store,
            vec![TreeEntry {
                name: vec![b'f'; 200],
                kind: EntryKind::File,
                target: leaf_target.clone(),
            }],
        );
        for _ in 0..17 {
            wide = put_tree(
                &store,
                vec![
                    TreeEntry {
                        name: long_a.clone(),
                        kind: EntryKind::Directory,
                        target: wide.clone(),
                    },
                    TreeEntry {
                        name: long_b.clone(),
                        kind: EntryKind::Directory,
                        target: wide,
                    },
                ],
            );
        }
        let mut wide_delta = BTreeMap::new();
        wide_delta.insert(
            b"wide".to_vec(),
            Some(Entry {
                kind: EntryKind::Directory,
                target: wide.clone(),
            }),
        );
        let patch_path_err = TreeCache::new(&store)
            .patch_tree(&store, &empty_root, &wide_delta)
            .unwrap_err();
        let val_path_err =
            validate_ord_tree_budget_cached(&mut TreeCache::new(&store), &wide, b"").unwrap_err();
        for err in [patch_path_err, val_path_err] {
            assert!(
                matches!(
                    err,
                    CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                        field: "working-copy tree path byte limit",
                    }))
                ),
                "unexpected error: {err:?}"
            );
        }

        // 3. Tree exceeding MAX_DEPTH.
        let mut deep_path = Vec::new();
        for i in 0..MAX_DEPTH {
            if i > 0 {
                deep_path.push(b'/');
            }
            deep_path.push(b'd');
        }
        deep_path.extend_from_slice(b"/leaf");
        let mut deep_delta = BTreeMap::new();
        deep_delta.insert(
            deep_path,
            Some(Entry {
                kind: EntryKind::File,
                target: leaf_target,
            }),
        );
        let deep_err = TreeCache::new(&store)
            .patch_tree(&store, &empty_root, &deep_delta)
            .unwrap_err();
        assert!(matches!(
            deep_err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }))
        ));

        // 4. validate_ord_tree_budget_cached reads each unique Tree in a valid DAG once.
        let leaf_tree = put_tree(
            &store,
            vec![TreeEntry {
                name: b"file".to_vec(),
                kind: EntryKind::File,
                target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"f"),
            }],
        );
        let shared_root = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"d1".to_vec(),
                    kind: EntryKind::Directory,
                    target: leaf_tree.clone(),
                },
                TreeEntry {
                    name: b"d2".to_vec(),
                    kind: EntryKind::Directory,
                    target: leaf_tree.clone(),
                },
            ],
        );
        let counting = CountingStore::new(&store);
        let mut cache = TreeCache::new(&counting);
        validate_ord_tree_budget_cached(&mut cache, &shared_root, b"").unwrap();
        let reads = counting.read_ids();
        assert_eq!(reads.len(), 2);
        assert!(reads.contains(&shared_root));
        assert!(reads.contains(&leaf_tree));
    }

    #[test]
    fn diff_trees_omit_matches_flatten_oracle_and_skips_unchanged() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let blob = |tag: &[u8]| {
            let obj = pqvcs_kernel::object::Blob {
                content: tag.to_vec(),
            };
            store.put(&obj.encode().unwrap()).unwrap()
        };

        let empty_dir = put_tree(&store, Vec::new());
        let nested_empty = put_tree(
            &store,
            vec![TreeEntry {
                name: b"inner".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir.clone(),
            }],
        );
        let unchanged_dir = put_tree(
            &store,
            vec![TreeEntry {
                name: b"stay.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"stay"),
            }],
        );
        let changed_old = put_tree(
            &store,
            vec![TreeEntry {
                name: b"a.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"v1"),
            }],
        );
        let changed_new = put_tree(
            &store,
            vec![TreeEntry {
                name: b"a.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"v2"),
            }],
        );

        let old_root = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"changed".to_vec(),
                    kind: EntryKind::Directory,
                    target: changed_old,
                },
                TreeEntry {
                    name: b"empty_only".to_vec(),
                    kind: EntryKind::Directory,
                    target: nested_empty,
                },
                TreeEntry {
                    name: b"unchanged".to_vec(),
                    kind: EntryKind::Directory,
                    target: unchanged_dir.clone(),
                },
            ],
        );
        let new_root = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"changed".to_vec(),
                    kind: EntryKind::Directory,
                    target: changed_new,
                },
                TreeEntry {
                    name: b"empty_added".to_vec(),
                    kind: EntryKind::Directory,
                    target: empty_dir,
                },
                TreeEntry {
                    name: b"unchanged".to_vec(),
                    kind: EntryKind::Directory,
                    target: unchanged_dir.clone(),
                },
            ],
        );

        let mut old_flat = BTreeMap::new();
        let mut new_flat = BTreeMap::new();
        flatten(
            &store,
            &Tree::decode(&store.get(&old_root).unwrap()).unwrap(),
            &mut old_flat,
            None,
            EmptyDirs::Omit,
        )
        .unwrap();
        flatten(
            &store,
            &Tree::decode(&store.get(&new_root).unwrap()).unwrap(),
            &mut new_flat,
            None,
            EmptyDirs::Omit,
        )
        .unwrap();
        let all: BTreeSet<Vec<u8>> = old_flat.keys().chain(new_flat.keys()).cloned().collect();
        let mut expected = BTreeMap::new();
        for p in all {
            let old = old_flat.get(&p).cloned();
            let new = new_flat.get(&p).cloned();
            if old != new {
                expected.insert(p, TreeDiffEntry { old, new });
            }
        }

        let counting = CountingStore::new(&store);
        let mut cache = TreeCache::new(&counting);
        let actual = cache
            .diff_trees_with(&old_root, &new_root, EmptyDirs::Omit)
            .unwrap();
        assert_eq!(actual, expected);
        assert!(
            !counting.read_ids().contains(&unchanged_dir),
            "unchanged sibling directory must not be read"
        );
    }

    #[test]
    fn inspect_object_reads_each_unique_object_at_most_once() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let blob_id = store
            .put(
                &pqvcs_kernel::object::Blob {
                    content: b"hello".to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        let tree_id = put_tree(
            &store,
            vec![TreeEntry {
                name: b"f.txt".to_vec(),
                kind: EntryKind::File,
                target: blob_id.clone(),
            }],
        );

        let counting = CountingStore::new(&store);
        let mut cache = TreeCache::new(&counting);
        assert!(matches!(
            cache.inspect_object(&tree_id).unwrap(),
            CachedObject::Tree(_)
        ));
        assert!(matches!(
            cache.inspect_object(&tree_id).unwrap(),
            CachedObject::Tree(_)
        ));
        assert!(matches!(
            cache.inspect_object(&blob_id).unwrap(),
            CachedObject::Other(Some(ObjectKind::Blob))
        ));
        assert!(matches!(
            cache.inspect_object(&blob_id).unwrap(),
            CachedObject::Other(Some(ObjectKind::Blob))
        ));
        assert_eq!(counting.read_ids().len(), 2);
    }

    #[test]
    fn splice_matches_build_tree_and_only_reads_and_writes_ancestors() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let mk_entry = |tag: &[u8]| Entry {
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, tag),
        };
        let mut base_map = BTreeMap::new();
        for dir in 0..10 {
            for f in 0..5 {
                let p = format!("dir_{dir:02}/sub/f_{f:02}.txt").into_bytes();
                base_map.insert(p.clone(), mk_entry(&p));
            }
        }
        base_map.insert(b"solo.txt".to_vec(), mk_entry(b"solo"));
        let base_root = build_tree(&store, &base_map).unwrap();

        let counting = CountingStore::new(&store);
        let mut cache = TreeCache::new(&counting);
        let spliced = cache
            .splice(
                &base_root,
                &[(
                    b"dir_00/sub/f_00.txt".to_vec(),
                    TreePatch::Set(mk_entry(b"new")),
                )],
            )
            .unwrap();

        let mut expected_map = base_map.clone();
        expected_map.insert(b"dir_00/sub/f_00.txt".to_vec(), mk_entry(b"new"));
        assert_eq!(spliced, build_tree(&store, &expected_map).unwrap());
        // Only root, dir_00, and dir_00/sub are read (3 reads).
        assert_eq!(counting.read_ids().len(), 3);

        // Removing a non-existent child beneath an existing file must leave the file intact.
        let untouched = cache
            .splice(
                &base_root,
                &[(b"solo.txt/child".to_vec(), TreePatch::Remove)],
            )
            .unwrap();
        assert_eq!(untouched, base_root);

        // Replacing a file with a nested file removes the ancestor leaf, and removing
        // all files in a directory prunes the empty parent directories.
        let mut complex_map = BTreeMap::new();
        complex_map.insert(b"a".to_vec(), mk_entry(b"file-a"));
        complex_map.insert(b"b/c/d.txt".to_vec(), mk_entry(b"d"));
        let complex_root = build_tree(&store, &complex_map).unwrap();
        let patched = cache
            .splice(
                &complex_root,
                &[
                    (
                        b"a/nested.txt".to_vec(),
                        TreePatch::Set(mk_entry(b"nested")),
                    ),
                    (b"b/c/d.txt".to_vec(), TreePatch::Remove),
                ],
            )
            .unwrap();
        let mut expected_complex = BTreeMap::new();
        expected_complex.insert(b"a/nested.txt".to_vec(), mk_entry(b"nested"));
        assert_eq!(patched, build_tree(&store, &expected_complex).unwrap());
    }
}
