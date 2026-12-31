//! Attribute probing for Git tree imports.

use std::collections::{HashMap, HashSet};

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::git::{GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;

use super::super::objects::{CatFile, GitTreeEntry};
use super::{join, load, object, store, ParsedGitTreeCache};
#[cfg(debug_assertions)]
use super::{record_checkout_move_git_tree_read, record_checkout_move_ord_tree_load};
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::portable::is_hfs_repository_alias;
use pqvcs_cli_core::wc::tree::{TreeBudget, TreeStats};
use pqvcs_cli_core::CliError;

#[doc(hidden)]
pub type ProbeCache = HashMap<GitId, (Option<ObjectId>, TreeStats)>;
type DirPredicate<'a> = &'a dyn Fn(&[u8]) -> bool;

#[cfg(debug_assertions)]
std::thread_local! {
    static ATTRIBUTE_PROBE_TREE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CONVERSION_DIR_ENTERS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
fn record_attribute_probe_tree_read() {
    ATTRIBUTE_PROBE_TREE_READS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_attribute_probe_tree_reads() -> usize {
    ATTRIBUTE_PROBE_TREE_READS.with(|count| count.replace(0))
}

#[cfg(debug_assertions)]
pub(super) fn record_conversion_dir_enter() {
    CONVERSION_DIR_ENTERS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_conversion_dir_enters() -> usize {
    CONVERSION_DIR_ENTERS.with(|count| count.replace(0))
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub(crate) struct AttributeProbe {
    #[doc(hidden)]
    pub tree: Option<ObjectId>,
    #[doc(hidden)]
    pub pruned: bool,
    #[doc(hidden)]
    pub pruned_dirs: Vec<Vec<u8>>,
    #[doc(hidden)]
    pub changed_attr_dirs: HashSet<Vec<u8>>,
}

enum ProbeFrameOutcome {
    Frame(ProbeFrame),
    MissingParentTree,
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub(crate) enum ProbeOutcome {
    Tree(Option<ObjectId>),
    MissingParentTree,
}

enum AttributeProbeOutcome {
    Probe(AttributeProbe),
    MissingParentTree,
}

struct PendingProbeDir {
    name: Vec<u8>,
    prefix: Vec<u8>,
    tree_id: GitId,
    parent_git: Option<GitId>,
    parent_ord: Option<ObjectId>,
    ancestor_attr_changed: bool,
}

struct ProbeFrame {
    tree_id: GitId,
    parent_name: Option<Vec<u8>>,
    depth: usize,
    stats: TreeStats,
    pruned: bool,
    converted: Vec<TreeEntry>,
    pending_dirs: Vec<PendingProbeDir>,
}

fn is_gitattributes_entry(entry: &GitTreeEntry) -> bool {
    matches!(entry.mode, 0o100644 | 0o100664 | 0o100755) && entry.name == b".gitattributes"
}

#[allow(clippy::too_many_arguments)]
fn enter_probe_frame(
    repo: &Repo,
    object_store: &dyn ObjectStore,
    reader: &mut CatFile,
    format: ObjectFormat,
    budget: &mut TreeBudget,
    tree_cache: &mut ParsedGitTreeCache,
    tree_id: GitId,
    parent_git: Option<&GitId>,
    parent_ord: Option<&ObjectId>,
    parent_name: Option<Vec<u8>>,
    depth: usize,
    prefix: Vec<u8>,
    ancestor_attr_changed: bool,
    track_attr_changes: bool,
    allow_missing_parent: bool,
    skip_hfs_aliases: bool,
    changed_attr_dirs: &mut HashSet<Vec<u8>>,
    pruned_dirs: &mut Vec<Vec<u8>>,
    must_enter_dir: Option<DirPredicate<'_>>,
) -> Result<ProbeFrameOutcome, CliError> {
    #[cfg(debug_assertions)]
    {
        record_attribute_probe_tree_read();
        if allow_missing_parent {
            record_checkout_move_git_tree_read();
        }
    }
    let entries = tree_cache.get_or_parse(reader, format, &tree_id)?;
    budget.enter_raw(
        depth,
        prefix.len(),
        entries.iter().map(|entry| entry.name.len()),
    )?;
    let pruning_parent = (!ancestor_attr_changed)
        .then(|| parent_git.zip(parent_ord))
        .flatten();
    let has_subdir = entries.iter().any(|entry| {
        entry.mode == 0o040000
            && check_entry_name(&entry.name).is_ok()
            && !(skip_hfs_aliases && is_hfs_repository_alias(&entry.name))
    });

    let mut current_attr: Option<(u64, GitId, EntryKind, ObjectId)> = None;
    if let Some(entry) = entries.iter().find(|entry| is_gitattributes_entry(entry)) {
        let blob_opt = if reader.is_no_lazy_fetch() {
            reader.try_read_local(&entry.id, GitObjectType::Blob)?
        } else {
            Some(object(reader, &entry.id, GitObjectType::Blob)?)
        };
        if let Some(blob) = blob_opt {
            let target = store_file(
                object_store,
                repo.config().hash,
                &blob,
                &ChunkerParams::default(),
            )?;
            let kind = if entry.mode == 0o100755 {
                EntryKind::Executable
            } else {
                EntryKind::File
            };
            current_attr = Some((entry.mode, entry.id.clone(), kind, target));
        }
    }

    let mut dir_attr_changed = false;
    let parent_context = match pruning_parent {
        Some((parent_git_id, parent_ord_id)) if has_subdir => {
            let parent_git_entries = if parent_git_id == &tree_id {
                None
            } else {
                #[cfg(debug_assertions)]
                record_attribute_probe_tree_read();
                if allow_missing_parent {
                    #[cfg(debug_assertions)]
                    record_checkout_move_git_tree_read();
                    match tree_cache.get_or_parse_optional(reader, format, parent_git_id)? {
                        Some(entries) => Some(entries),
                        None => return Ok(ProbeFrameOutcome::MissingParentTree),
                    }
                } else {
                    Some(tree_cache.get_or_parse(reader, format, parent_git_id)?)
                }
            };
            if track_attr_changes && let Some(parent_entries) = parent_git_entries.as_ref() {
                let parent_attr = parent_entries
                    .iter()
                    .find(|entry| is_gitattributes_entry(entry))
                    .map(|entry| (entry.mode, &entry.id));
                let cur_attr = current_attr.as_ref().map(|(mode, id, _, _)| (*mode, id));
                dir_attr_changed = cur_attr != parent_attr;
            }
            #[cfg(debug_assertions)]
            if allow_missing_parent {
                record_checkout_move_ord_tree_load();
            }
            let parent_ord_tree: Tree = load(object_store, parent_ord_id)?;
            Some((parent_git_entries, parent_ord_tree))
        }
        Some((parent_git_id, parent_ord_id)) if track_attr_changes && parent_git_id != &tree_id => {
            #[cfg(debug_assertions)]
            if allow_missing_parent {
                record_checkout_move_ord_tree_load();
            }
            let parent_ord_tree: Tree = load(object_store, parent_ord_id)?;
            let parent_ord_attr = parent_ord_tree
                .get(b".gitattributes")
                .filter(|entry| matches!(entry.kind, EntryKind::File | EntryKind::Executable));
            dir_attr_changed = match (current_attr.as_ref(), parent_ord_attr) {
                (None, None) => false,
                (Some((_, _, kind, target)), Some(prev))
                    if prev.kind == *kind && prev.target == *target =>
                {
                    false
                }
                (Some((mode, id, _, _)), Some(_)) => {
                    #[cfg(debug_assertions)]
                    record_attribute_probe_tree_read();
                    let parent_entries = if allow_missing_parent {
                        #[cfg(debug_assertions)]
                        record_checkout_move_git_tree_read();
                        match tree_cache.get_or_parse_optional(reader, format, parent_git_id)? {
                            Some(entries) => entries,
                            None => {
                                return Ok(ProbeFrameOutcome::MissingParentTree);
                            }
                        }
                    } else {
                        tree_cache.get_or_parse(reader, format, parent_git_id)?
                    };
                    let parent_attr = parent_entries
                        .iter()
                        .find(|entry| is_gitattributes_entry(entry))
                        .map(|entry| (entry.mode, &entry.id));
                    Some((*mode, id)) != parent_attr
                }
                (Some(_), None) | (None, Some(_)) => true,
            };
            None
        }
        _ => None,
    };
    if dir_attr_changed {
        changed_attr_dirs.insert(prefix.clone());
    }
    let child_ancestor_attr_changed = ancestor_attr_changed || dir_attr_changed;
    let parent_git_by_name: Option<HashMap<&[u8], (u64, &GitId)>> = parent_context
        .as_ref()
        .and_then(|(parent_entries, _)| parent_entries.as_ref())
        .map(|parent_entries| {
            parent_entries
                .iter()
                .map(|entry| (entry.name.as_slice(), (entry.mode, &entry.id)))
                .collect()
        });

    let mut stats = TreeStats::default();
    let mut pruned = false;
    let mut converted = Vec::new();
    let mut pending_dirs = Vec::new();
    for entry in entries.iter() {
        if check_entry_name(&entry.name).is_err()
            || (skip_hfs_aliases && is_hfs_repository_alias(&entry.name))
        {
            stats.add_entry(entry.name.len(), None)?;
            continue;
        }
        match entry.mode {
            0o040000 => {
                let child_prefix = join(&prefix, &entry.name);
                let mut child_parent_git = None;
                let mut child_parent_ord = None;
                if !child_ancestor_attr_changed
                    && let Some((_, parent_ord_tree)) = parent_context.as_ref()
                {
                    let parent_ord_dir = parent_ord_tree
                        .get(&entry.name)
                        .filter(|ord_entry| ord_entry.kind == EntryKind::Directory)
                        .map(|ord_entry| &ord_entry.target);
                    let parent_git_entry = match parent_git_by_name.as_ref() {
                        Some(by_name) => by_name.get(entry.name.as_slice()).copied(),
                        None => Some((entry.mode, &entry.id)),
                    };
                    let must_enter = must_enter_dir.is_some_and(|pred| pred(&child_prefix));
                    if !must_enter
                        && parent_git_entry
                            .is_some_and(|(mode, id)| mode == 0o040000 && *id == entry.id)
                        && parent_ord_dir.is_some()
                    {
                        pruned = true;
                        pruned_dirs.push(child_prefix);
                        stats.add_entry(entry.name.len(), None)?;
                        continue;
                    }
                    child_parent_git = parent_git_entry
                        .filter(|(mode, _)| *mode == 0o040000)
                        .map(|(_, id)| id.clone());
                    child_parent_ord = parent_ord_dir.cloned();
                }
                pending_dirs.push(PendingProbeDir {
                    name: entry.name.clone(),
                    prefix: child_prefix,
                    tree_id: entry.id.clone(),
                    parent_git: child_parent_git,
                    parent_ord: child_parent_ord,
                    ancestor_attr_changed: child_ancestor_attr_changed,
                });
            }
            0o100644 | 0o100664 | 0o100755 if entry.name == b".gitattributes" => {
                stats.add_entry(entry.name.len(), None)?;
                if let Some((_, _, kind, target)) = current_attr.take() {
                    converted.push(TreeEntry {
                        name: entry.name.clone(),
                        kind,
                        target,
                    });
                }
            }
            _ => {
                stats.add_entry(entry.name.len(), None)?;
            }
        }
    }
    pending_dirs.reverse();
    Ok(ProbeFrameOutcome::Frame(ProbeFrame {
        tree_id,
        parent_name,
        depth,
        stats,
        pruned,
        converted,
        pending_dirs,
    }))
}

#[allow(clippy::too_many_arguments)]
fn probe_attributes_inner(
    repo: &Repo,
    object_store: &dyn ObjectStore,
    reader: &mut CatFile,
    format: ObjectFormat,
    tree_id: &GitId,
    parent_git: Option<&GitId>,
    parent_ord: Option<&ObjectId>,
    cache: &mut ProbeCache,
    tree_cache: &mut ParsedGitTreeCache,
    track_attr_changes: bool,
    allow_missing_parent: bool,
    skip_hfs_aliases: bool,
    must_enter_dir: Option<DirPredicate<'_>>,
) -> Result<AttributeProbeOutcome, CliError> {
    let pruning_parent = parent_git.zip(parent_ord);
    if pruning_parent.is_none() {
        if let Some((cached, stats)) = cache.get(tree_id) {
            stats.check_at(0, 0)?;
            return Ok(AttributeProbeOutcome::Probe(AttributeProbe {
                tree: cached.clone(),
                pruned: false,
                pruned_dirs: Vec::new(),
                changed_attr_dirs: HashSet::new(),
            }));
        }
    } else if let Some((None, stats)) = cache.get(tree_id) {
        let safe_no_attr_change = !track_attr_changes
            || parent_git.is_some_and(|parent_id| {
                parent_id == tree_id || matches!(cache.get(parent_id), Some((None, _)))
            });
        if safe_no_attr_change {
            stats.check_at(0, 0)?;
            return Ok(AttributeProbeOutcome::Probe(AttributeProbe {
                tree: None,
                pruned: false,
                pruned_dirs: Vec::new(),
                changed_attr_dirs: HashSet::new(),
            }));
        }
    }

    let mut budget = TreeBudget::default();
    let mut changed_attr_dirs = HashSet::new();
    let mut pruned_dirs = Vec::new();
    let root = match enter_probe_frame(
        repo,
        object_store,
        reader,
        format,
        &mut budget,
        tree_cache,
        tree_id.clone(),
        parent_git,
        parent_ord,
        None,
        0,
        Vec::new(),
        false,
        track_attr_changes,
        allow_missing_parent,
        skip_hfs_aliases,
        &mut changed_attr_dirs,
        &mut pruned_dirs,
        must_enter_dir,
    )? {
        ProbeFrameOutcome::Frame(frame) => frame,
        ProbeFrameOutcome::MissingParentTree => {
            return Ok(AttributeProbeOutcome::MissingParentTree);
        }
    };
    let mut stack = vec![root];
    loop {
        let mut next_child = None;
        {
            let Some(frame) = stack.last_mut() else {
                return Err(CliError::GitData("empty attribute probe stack"));
            };
            while let Some(child) = frame.pending_dirs.pop() {
                let child_depth = frame.depth.saturating_add(1);
                budget.check_depth(child_depth)?;
                let child_pruning = (!child.ancestor_attr_changed)
                    .then(|| child.parent_git.as_ref().zip(child.parent_ord.as_ref()))
                    .flatten();
                if child_pruning.is_none() {
                    if let Some((cached, child_stats)) = cache.get(&child.tree_id) {
                        frame
                            .stats
                            .add_entry(child.name.len(), Some(*child_stats))?;
                        if let Some(target) = cached {
                            frame.converted.push(TreeEntry {
                                name: child.name,
                                kind: EntryKind::Directory,
                                target: target.clone(),
                            });
                        }
                        continue;
                    }
                } else if let Some((None, child_stats)) = cache.get(&child.tree_id) {
                    let safe_no_attr_change = !track_attr_changes
                        || child.parent_git.as_ref().is_some_and(|parent_id| {
                            parent_id == &child.tree_id
                                || matches!(cache.get(parent_id), Some((None, _)))
                        });
                    if safe_no_attr_change {
                        frame
                            .stats
                            .add_entry(child.name.len(), Some(*child_stats))?;
                        continue;
                    }
                }
                next_child = Some((child, child_depth));
                break;
            }
        }
        if let Some((child, child_depth)) = next_child {
            let child_frame = match enter_probe_frame(
                repo,
                object_store,
                reader,
                format,
                &mut budget,
                tree_cache,
                child.tree_id,
                child.parent_git.as_ref(),
                child.parent_ord.as_ref(),
                Some(child.name),
                child_depth,
                child.prefix,
                child.ancestor_attr_changed,
                track_attr_changes,
                allow_missing_parent,
                skip_hfs_aliases,
                &mut changed_attr_dirs,
                &mut pruned_dirs,
                must_enter_dir,
            )? {
                ProbeFrameOutcome::Frame(frame) => frame,
                ProbeFrameOutcome::MissingParentTree => {
                    return Ok(AttributeProbeOutcome::MissingParentTree);
                }
            };
            stack.push(child_frame);
            continue;
        }
        let Some(mut frame) = stack.pop() else {
            return Err(CliError::GitData("empty attribute probe stack"));
        };
        let result = if frame.converted.is_empty() {
            None
        } else {
            frame.converted.sort_by(|a, b| a.name.cmp(&b.name));
            let tree = Tree::new(frame.converted)?;
            Some(store(object_store, &tree)?)
        };
        if !frame.pruned {
            cache.insert(frame.tree_id, (result.clone(), frame.stats));
        }
        if let Some(parent) = stack.last_mut() {
            parent.pruned |= frame.pruned;
            if let Some(name) = frame.parent_name {
                parent.stats.add_entry(name.len(), Some(frame.stats))?;
                if let Some(target) = result {
                    parent.converted.push(TreeEntry {
                        name,
                        kind: EntryKind::Directory,
                        target,
                    });
                }
            }
        } else {
            frame.stats.check_at(0, 0)?;
            return Ok(AttributeProbeOutcome::Probe(AttributeProbe {
                tree: result,
                pruned: frame.pruned,
                pruned_dirs,
                changed_attr_dirs,
            }));
        }
    }
}

/// Stores the incoming commit's `.gitattributes` files in a Tree of their
/// directories, raw as Git stores them. This is only a probe for attribute
/// rules: ordinary blobs are neither read nor smudged here; the real
/// conversion below converts them under the incoming rules.
///
/// Subtrees unchanged relative to `(parent_git, parent_ord)` are skipped
/// when no ancestor `.gitattributes` changed, because `.gitattributes` rules
/// only apply to descendant paths. Full (unpruned) subtree probes are memoized
/// by Git tree ID in `cache`.
#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub(crate) fn probe_attributes(
    repo: &Repo,
    object_store: &dyn ObjectStore,
    reader: &mut CatFile,
    format: ObjectFormat,
    tree_id: &GitId,
    parent_git: Option<&GitId>,
    parent_ord: Option<&ObjectId>,
    cache: &mut ProbeCache,
    tree_cache: &mut ParsedGitTreeCache,
    track_attr_changes: bool,
) -> Result<AttributeProbe, CliError> {
    match probe_attributes_inner(
        repo,
        object_store,
        reader,
        format,
        tree_id,
        parent_git,
        parent_ord,
        cache,
        tree_cache,
        track_attr_changes,
        false,
        false,
        None,
    )? {
        AttributeProbeOutcome::Probe(probe) => Ok(probe),
        AttributeProbeOutcome::MissingParentTree => {
            Err(CliError::GitData("Git object is missing during import"))
        }
    }
}

/// Variant of [`probe_attributes`] that forces traversal into unchanged
/// subdirectories matching `must_enter_dir` while continuing to prune all other
/// unchanged subtrees.
#[allow(clippy::too_many_arguments)]
pub(in crate::git) fn probe_attributes_with_filter(
    repo: &Repo,
    object_store: &dyn ObjectStore,
    reader: &mut CatFile,
    format: ObjectFormat,
    tree_id: &GitId,
    parent_git: Option<&GitId>,
    parent_ord: Option<&ObjectId>,
    cache: &mut ProbeCache,
    tree_cache: &mut ParsedGitTreeCache,
    track_attr_changes: bool,
    must_enter_dir: &dyn Fn(&[u8]) -> bool,
) -> Result<AttributeProbe, CliError> {
    match probe_attributes_inner(
        repo,
        object_store,
        reader,
        format,
        tree_id,
        parent_git,
        parent_ord,
        cache,
        tree_cache,
        track_attr_changes,
        false,
        false,
        Some(must_enter_dir),
    )? {
        AttributeProbeOutcome::Probe(probe) => Ok(probe),
        AttributeProbeOutcome::MissingParentTree => {
            Err(CliError::GitData("Git object is missing during import"))
        }
    }
}

/// Variant of [`probe_attributes`] for staged index rescue that also skips
/// entries matching [`is_hfs_repository_alias`], matching
/// [`Attributes::from_git_tree`](super::super::attributes::Attributes::from_git_tree).
#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub(crate) fn probe_attributes_for_rescue(
    repo: &Repo,
    object_store: &dyn ObjectStore,
    reader: &mut CatFile,
    format: ObjectFormat,
    tree_id: &GitId,
    parent_git: Option<&GitId>,
    parent_ord: Option<&ObjectId>,
    cache: &mut ProbeCache,
    tree_cache: &mut ParsedGitTreeCache,
    track_attr_changes: bool,
) -> Result<AttributeProbe, CliError> {
    match probe_attributes_inner(
        repo,
        object_store,
        reader,
        format,
        tree_id,
        parent_git,
        parent_ord,
        cache,
        tree_cache,
        track_attr_changes,
        false,
        true,
        None,
    )? {
        AttributeProbeOutcome::Probe(probe) => Ok(probe),
        AttributeProbeOutcome::MissingParentTree => {
            Err(CliError::GitData("staged Git tree object is missing"))
        }
    }
}

/// Variant of [`probe_attributes_for_rescue`] that forces traversal into
/// unchanged subdirectories matching `must_enter_dir` while continuing to prune
/// all other unchanged subtrees.
#[allow(clippy::too_many_arguments)]
pub(in crate::git) fn probe_attributes_for_rescue_with_filter(
    repo: &Repo,
    object_store: &dyn ObjectStore,
    reader: &mut CatFile,
    format: ObjectFormat,
    tree_id: &GitId,
    parent_git: Option<&GitId>,
    parent_ord: Option<&ObjectId>,
    cache: &mut ProbeCache,
    tree_cache: &mut ParsedGitTreeCache,
    track_attr_changes: bool,
    must_enter_dir: &dyn Fn(&[u8]) -> bool,
) -> Result<AttributeProbe, CliError> {
    match probe_attributes_inner(
        repo,
        object_store,
        reader,
        format,
        tree_id,
        parent_git,
        parent_ord,
        cache,
        tree_cache,
        track_attr_changes,
        false,
        true,
        Some(must_enter_dir),
    )? {
        AttributeProbeOutcome::Probe(probe) => Ok(probe),
        AttributeProbeOutcome::MissingParentTree => {
            Err(CliError::GitData("staged Git tree object is missing"))
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub(crate) fn attribute_probe_tree_inner(
    repo: &Repo,
    object_store: &dyn ObjectStore,
    reader: &mut CatFile,
    format: ObjectFormat,
    tree_id: &GitId,
    parent_git: Option<&GitId>,
    parent_ord: Option<&ObjectId>,
    cache: &mut ProbeCache,
    tree_cache: &mut ParsedGitTreeCache,
    allow_missing_parent: bool,
) -> Result<ProbeOutcome, CliError> {
    match probe_attributes_inner(
        repo,
        object_store,
        reader,
        format,
        tree_id,
        parent_git,
        parent_ord,
        cache,
        tree_cache,
        false,
        allow_missing_parent,
        false,
        None,
    )? {
        AttributeProbeOutcome::Probe(probe) => Ok(ProbeOutcome::Tree(probe.tree)),
        AttributeProbeOutcome::MissingParentTree => Ok(ProbeOutcome::MissingParentTree),
    }
}

#[cfg(debug_assertions)]
#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn attribute_probe_tree(
    repo: &Repo,
    object_store: &dyn ObjectStore,
    reader: &mut CatFile,
    format: ObjectFormat,
    tree_id: &GitId,
    parent_git: Option<&GitId>,
    parent_ord: Option<&ObjectId>,
    cache: &mut ProbeCache,
    tree_cache: &mut ParsedGitTreeCache,
) -> Result<Option<ObjectId>, CliError> {
    Ok(probe_attributes(
        repo,
        object_store,
        reader,
        format,
        tree_id,
        parent_git,
        parent_ord,
        cache,
        tree_cache,
        false,
    )?
    .tree)
}
