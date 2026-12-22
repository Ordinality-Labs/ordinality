//! Incremental `.gitattributes` tree probing with memoized subtree reuse.

use super::*;

pub(super) type ProbeCache = HashMap<GitId, (Option<ObjectId>, TreeStats)>;

#[cfg(test)]
std::thread_local! {
    static ATTRIBUTE_PROBE_TREE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_attribute_probe_tree_read() {
    ATTRIBUTE_PROBE_TREE_READS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(test)]
pub(super) fn take_attribute_probe_tree_reads() -> usize {
    ATTRIBUTE_PROBE_TREE_READS.with(|count| count.replace(0))
}

struct PendingProbeDir {
    name: Vec<u8>,
    tree_id: GitId,
    parent_git: Option<GitId>,
    parent_sor: Option<ObjectId>,
}

struct ProbeFrame {
    tree_id: GitId,
    parent_name: Option<Vec<u8>>,
    depth: usize,
    prefix_len: usize,
    stats: TreeStats,
    pruned: bool,
    converted: Vec<TreeEntry>,
    pending_dirs: Vec<PendingProbeDir>,
}

enum ProbeFrameOutcome {
    Frame(ProbeFrame),
    MissingParentTree,
}

pub(super) enum ProbeOutcome {
    Tree(Option<ObjectId>),
    MissingParentTree,
}

#[allow(clippy::too_many_arguments)]
fn enter_probe_frame(
    repo: &Repo,
    reader: &mut CatFile,
    format: ObjectFormat,
    budget: &mut TreeBudget,
    tree_id: GitId,
    parent_git: Option<&GitId>,
    parent_sor: Option<&ObjectId>,
    parent_name: Option<Vec<u8>>,
    depth: usize,
    prefix_len: usize,
    allow_missing_parent: bool,
) -> Result<ProbeFrameOutcome, CliError> {
    #[cfg(test)]
    {
        record_attribute_probe_tree_read();
        if allow_missing_parent {
            record_checkout_move_git_tree_read();
        }
    }
    let body = object(reader, &tree_id, GitObjectType::Tree)?;
    let entries = parse_tree(format, &body)?;
    budget.enter_raw(
        depth,
        prefix_len,
        entries.iter().map(|entry| entry.name.len()),
    )?;
    let pruning_parent = parent_git.zip(parent_sor);
    let has_subdir = entries
        .iter()
        .any(|entry| entry.mode == 0o040000 && check_entry_name(&entry.name).is_ok());
    let parent_context = match (pruning_parent, has_subdir) {
        (Some((parent_git_id, parent_sor_id)), true) => {
            let parent_git_entries = if parent_git_id == &tree_id {
                None
            } else {
                #[cfg(test)]
                record_attribute_probe_tree_read();
                if allow_missing_parent {
                    #[cfg(test)]
                    record_checkout_move_git_tree_read();
                    match read_optional_git_tree(reader, format, parent_git_id)? {
                        OptionalTree::Present(entries) => Some(entries),
                        OptionalTree::Missing => return Ok(ProbeFrameOutcome::MissingParentTree),
                    }
                } else {
                    let parent_body = object(reader, parent_git_id, GitObjectType::Tree)?;
                    Some(parse_tree(format, &parent_body)?)
                }
            };
            #[cfg(test)]
            if allow_missing_parent {
                record_checkout_move_ord_tree_load();
            }
            let parent_sor_tree: Tree = load(repo, parent_sor_id)?;
            Some((parent_git_entries, parent_sor_tree))
        }
        _ => None,
    };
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
    for entry in entries {
        if check_entry_name(&entry.name).is_err() {
            stats.add_entry(entry.name.len(), None)?;
            continue;
        }
        match entry.mode {
            0o040000 => {
                let mut child_parent_git = None;
                let mut child_parent_sor = None;
                if let Some((_, parent_sor_tree)) = parent_context.as_ref() {
                    let parent_sor_dir = parent_sor_tree
                        .get(&entry.name)
                        .filter(|sor_entry| sor_entry.kind == EntryKind::Directory)
                        .map(|sor_entry| &sor_entry.target);
                    let parent_git_entry = match parent_git_by_name.as_ref() {
                        Some(by_name) => by_name.get(entry.name.as_slice()).copied(),
                        None => Some((entry.mode, &entry.id)),
                    };
                    if parent_git_entry
                        .is_some_and(|(mode, id)| mode == 0o040000 && *id == entry.id)
                        && parent_sor_dir.is_some()
                    {
                        pruned = true;
                        stats.add_entry(entry.name.len(), None)?;
                        continue;
                    }
                    child_parent_git = parent_git_entry
                        .filter(|(mode, _)| *mode == 0o040000)
                        .map(|(_, id)| id.clone());
                    child_parent_sor = parent_sor_dir.cloned();
                }
                pending_dirs.push(PendingProbeDir {
                    name: entry.name,
                    tree_id: entry.id,
                    parent_git: child_parent_git,
                    parent_sor: child_parent_sor,
                });
            }
            0o100644 | 0o100664 | 0o100755 if entry.name == b".gitattributes" => {
                stats.add_entry(entry.name.len(), None)?;
                let blob = object(reader, &entry.id, GitObjectType::Blob)?;
                let target = store_file(
                    repo.store(),
                    repo.config().hash,
                    &blob,
                    &ChunkerParams::default(),
                )?;
                converted.push(TreeEntry {
                    name: entry.name,
                    kind: if entry.mode == 0o100755 {
                        EntryKind::Executable
                    } else {
                        EntryKind::File
                    },
                    target,
                });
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
        prefix_len,
        stats,
        pruned,
        converted,
        pending_dirs,
    }))
}

/// Stores the incoming commit's `.gitattributes` files in a Tree of their
/// directories, raw as Git stores them. This is only a probe for attribute
/// rules: ordinary blobs are neither read nor smudged here; the real
/// conversion below converts them under the incoming rules.
///
/// Subtrees unchanged relative to `(parent_git, parent_sor)` are skipped
/// because `Conversion::directory` skips them and `.gitattributes` rules only
/// apply to descendant paths. Full (unpruned) subtree probes are memoized by
/// Git tree ID in `cache`.
pub(super) fn attribute_probe_tree(
    repo: &Repo,
    reader: &mut CatFile,
    format: ObjectFormat,
    tree_id: &GitId,
    parent_git: Option<&GitId>,
    parent_sor: Option<&ObjectId>,
    cache: &mut ProbeCache,
) -> Result<Option<ObjectId>, CliError> {
    match attribute_probe_tree_inner(
        repo, reader, format, tree_id, parent_git, parent_sor, cache, false,
    )? {
        ProbeOutcome::Tree(tree) => Ok(tree),
        ProbeOutcome::MissingParentTree => {
            Err(CliError::GitData("Git object is missing during import"))
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn attribute_probe_tree_inner(
    repo: &Repo,
    reader: &mut CatFile,
    format: ObjectFormat,
    tree_id: &GitId,
    parent_git: Option<&GitId>,
    parent_sor: Option<&ObjectId>,
    cache: &mut ProbeCache,
    allow_missing_parent: bool,
) -> Result<ProbeOutcome, CliError> {
    let pruning_parent = parent_git.zip(parent_sor);
    if pruning_parent.is_none() {
        if let Some((cached, stats)) = cache.get(tree_id) {
            stats.check_at(0, 0)?;
            return Ok(ProbeOutcome::Tree(cached.clone()));
        }
    } else if let Some((None, stats)) = cache.get(tree_id) {
        stats.check_at(0, 0)?;
        return Ok(ProbeOutcome::Tree(None));
    }

    let mut budget = TreeBudget::default();
    let root = match enter_probe_frame(
        repo,
        reader,
        format,
        &mut budget,
        tree_id.clone(),
        parent_git,
        parent_sor,
        None,
        0,
        0,
        allow_missing_parent,
    )? {
        ProbeFrameOutcome::Frame(frame) => frame,
        ProbeFrameOutcome::MissingParentTree => return Ok(ProbeOutcome::MissingParentTree),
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
                let child_pruning = child.parent_git.as_ref().zip(child.parent_sor.as_ref());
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
                    frame
                        .stats
                        .add_entry(child.name.len(), Some(*child_stats))?;
                    continue;
                }
                let sep_prefix_len = frame
                    .prefix_len
                    .saturating_add(usize::from(frame.prefix_len > 0));
                let child_prefix_len = sep_prefix_len.saturating_add(child.name.len());
                next_child = Some((child, child_depth, child_prefix_len));
                break;
            }
        }
        if let Some((child, child_depth, child_prefix_len)) = next_child {
            let child_frame = match enter_probe_frame(
                repo,
                reader,
                format,
                &mut budget,
                child.tree_id,
                child.parent_git.as_ref(),
                child.parent_sor.as_ref(),
                Some(child.name),
                child_depth,
                child_prefix_len,
                allow_missing_parent,
            )? {
                ProbeFrameOutcome::Frame(frame) => frame,
                ProbeFrameOutcome::MissingParentTree => {
                    return Ok(ProbeOutcome::MissingParentTree);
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
            Some(store(repo, &tree)?)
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
            return Ok(ProbeOutcome::Tree(result));
        }
    }
}
