//! Reverse-topological DAG blame attribution for `ord file annotate`, `ord blame`,
//! and `ord absorb`.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ops::Range;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::blob_cache::{BlobCache, BLAME_BLOB_CACHE_BUDGET_BYTES};
use super::split_lines;
use crate::commands::file_diff::match_lines;
use crate::commands::file_search::is_binary_content;
use crate::commands::integrate::load_change;
use crate::commands::log::Listing;
use crate::commands::tree_path;
use crate::error::CliError;
use crate::repo::Repo;

struct BlameNode {
    parents: Vec<ObjectId>,
    blob_id: ObjectId,
}

/// Walks the revision DAG in reverse topological order (children before parents)
/// to attribute every line in `target_range` of `names` at `target_rev` to the
/// revision that introduced it.
pub(super) fn blame_dag<S: ObjectStore>(
    repo: &Repo,
    _listing: &Listing<'_, S>,
    target_rev: &ObjectId,
    names: &[Vec<u8>],
    target_range: Range<usize>,
) -> Result<Vec<Option<ObjectId>>, CliError> {
    let attributed = blame_dag_with_lines(repo.store(), target_rev, names, target_range)?;
    Ok(attributed
        .into_iter()
        .map(|entry| entry.map(|(rev, _)| rev))
        .collect())
}

/// Walks the revision DAG in reverse topological order (children before parents)
/// to attribute every line in `target_range` of `names` at `target_rev` to the
/// `(origin_revision, origin_line_index)` that introduced it.
pub(crate) fn blame_dag_with_lines(
    store: &dyn ObjectStore,
    target_rev: &ObjectId,
    names: &[Vec<u8>],
    target_range: Range<usize>,
) -> Result<Vec<Option<(ObjectId, usize)>>, CliError> {
    let blame_len = target_range.end.saturating_sub(target_range.start);
    if blame_len == 0 {
        return Ok(Vec::new());
    }

    // Phase 1: discover reachable ancestor subgraph where `names` exists as a regular file.
    let mut changes: HashMap<ObjectId, pqvcs_kernel::history::Change> = HashMap::new();
    let mut nodes: HashMap<ObjectId, BlameNode> = HashMap::new();
    let mut in_degree: HashMap<ObjectId, usize> = HashMap::new();
    let mut discover_queue: VecDeque<ObjectId> = VecDeque::new();
    let mut seen: HashSet<ObjectId> = HashSet::new();

    if seen.insert(target_rev.clone()) {
        discover_queue.push_back(target_rev.clone());
    }

    while let Some(rev_id) = discover_queue.pop_front() {
        let change = load_change_cached(store, &mut changes, &rev_id)?;
        let tree_id = change.tree.clone();
        let direct_parents = change.parents.clone();
        let Some((kind, blob_id)) = tree_path::lookup_in_store(store, &tree_id, names)? else {
            continue;
        };
        if !matches!(kind, EntryKind::File | EntryKind::Executable) {
            continue;
        }
        let valid_parents =
            resolve_file_parents_in_store(store, &mut changes, &rev_id, &direct_parents, names)?;
        for parent_id in &valid_parents {
            let deg = in_degree.entry(parent_id.clone()).or_insert(0);
            *deg = deg.saturating_add(1);
            if seen.insert(parent_id.clone()) {
                discover_queue.push_back(parent_id.clone());
            }
        }
        in_degree.entry(rev_id.clone()).or_insert(0);
        nodes.insert(
            rev_id,
            BlameNode {
                parents: valid_parents,
                blob_id,
            },
        );
    }

    // Phase 2: Kahn's topological traversal propagating unattributed lines to parents.
    let mut active: HashMap<ObjectId, BTreeMap<usize, Vec<usize>>> = HashMap::new();
    let mut initial_lines: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for line_idx in target_range.clone() {
        initial_lines.insert(line_idx, vec![line_idx.saturating_sub(target_range.start)]);
    }
    active.insert(target_rev.clone(), initial_lines);

    let mut blame: Vec<Option<(ObjectId, usize)>> = vec![None; blame_len];
    let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);

    let mut ready: VecDeque<ObjectId> = VecDeque::new();
    for (id, &deg) in &in_degree {
        if deg == 0 {
            ready.push_back(id.clone());
        }
    }

    while let Some(rev_id) = ready.pop_front() {
        if active.is_empty() {
            break;
        }
        let Some(node) = nodes.get(&rev_id) else {
            continue;
        };
        for parent_id in &node.parents {
            if let Some(deg) = in_degree.get_mut(parent_id) {
                *deg = deg.saturating_sub(1);
                if *deg == 0 {
                    ready.push_back(parent_id.clone());
                }
            }
        }

        let Some(mut pending) = active.remove(&rev_id) else {
            continue;
        };
        if pending.is_empty() {
            continue;
        }

        // Fast path: if any parent has the exact same blob ObjectId, this revision
        // did not touch the file relative to that parent; forward all lines directly.
        if let Some(same_parent) = node.parents.iter().find(|parent_id| {
            nodes
                .get(*parent_id)
                .is_some_and(|p_node| p_node.blob_id == node.blob_id)
        }) {
            let entry = active.entry(same_parent.clone()).or_default();
            for (line_idx, targets) in pending {
                entry.entry(line_idx).or_default().extend(targets);
            }
            continue;
        }

        // Diff against each parent in order; lines matching a parent pass to it.
        if !node.parents.is_empty() {
            let child_bytes = blob_cache.get_or_load(store, &node.blob_id)?;
            if !is_binary_content(&child_bytes) {
                let child_lines = split_lines(&child_bytes);
                for parent_id in &node.parents {
                    if pending.is_empty() {
                        break;
                    }
                    let Some(p_node) = nodes.get(parent_id) else {
                        continue;
                    };
                    let parent_bytes = blob_cache.get_or_load(store, &p_node.blob_id)?;
                    if is_binary_content(&parent_bytes) {
                        continue;
                    }
                    let parent_lines = split_lines(&parent_bytes);
                    let matched = match_lines(&parent_lines, &child_lines);

                    for (parent_line_idx, child_line_idx) in matched {
                        if let Some(targets) = pending.remove(&child_line_idx) {
                            active
                                .entry(parent_id.clone())
                                .or_default()
                                .entry(parent_line_idx)
                                .or_default()
                                .extend(targets);
                        }
                    }
                }
            }
        }

        // Any lines still pending after checking all parents were introduced by `rev_id`.
        for (origin_line_idx, targets) in pending {
            for target_idx in targets {
                if let Some(slot) = blame.get_mut(target_idx) {
                    *slot = Some((rev_id.clone(), origin_line_idx));
                }
            }
        }
    }

    // Defensive fallback for damaged repositories with cycles: attribute any
    // remaining unblamed line to `target_rev`.
    for (idx, slot) in blame.iter_mut().enumerate() {
        if slot.is_none() {
            *slot = Some((target_rev.clone(), target_range.start.saturating_add(idx)));
        }
    }

    Ok(blame)
}

fn load_change_cached<'a>(
    store: &dyn ObjectStore,
    cache: &'a mut HashMap<ObjectId, pqvcs_kernel::history::Change>,
    id: &ObjectId,
) -> Result<&'a pqvcs_kernel::history::Change, CliError> {
    if !cache.contains_key(id) {
        let change = load_change(store, id)?;
        cache.insert(id.clone(), change);
    }
    cache
        .get(id)
        .ok_or_else(|| KernelError::NotFound(id.clone()).into())
}

/// Resolves the nearest ancestor revisions where `names` is a regular or
/// executable file, bridging transparently through `EntryKind::Conflict`
/// ancestors while deduplicating parent edges.
fn resolve_file_parents_in_store(
    store: &dyn ObjectStore,
    changes: &mut HashMap<ObjectId, pqvcs_kernel::history::Change>,
    child_rev: &ObjectId,
    direct_parents: &[ObjectId],
    names: &[Vec<u8>],
) -> Result<Vec<ObjectId>, CliError> {
    let mut valid_parents = Vec::new();
    let mut added_parents: HashSet<ObjectId> = HashSet::new();
    let mut visited_conflicts: HashSet<ObjectId> = HashSet::new();
    let mut queue: VecDeque<ObjectId> = direct_parents.iter().cloned().collect();

    while let Some(cand_id) = queue.pop_front() {
        if &cand_id == child_rev {
            continue;
        }
        let cand_change = load_change_cached(store, changes, &cand_id)?;
        let cand_tree = cand_change.tree.clone();
        let cand_parents = cand_change.parents.clone();
        let Some((p_kind, _)) = tree_path::lookup_in_store(store, &cand_tree, names)? else {
            continue;
        };
        match p_kind {
            EntryKind::File | EntryKind::Executable => {
                if added_parents.insert(cand_id.clone()) {
                    valid_parents.push(cand_id);
                }
            }
            EntryKind::Conflict => {
                if visited_conflicts.insert(cand_id) {
                    for gp in cand_parents {
                        queue.push_back(gp);
                    }
                }
            }
            EntryKind::Directory | EntryKind::Symlink | EntryKind::Submodule => {}
        }
    }

    Ok(valid_parents)
}
