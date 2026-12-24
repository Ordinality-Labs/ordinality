//! Tree diff planning, path filtering, and rename/copy detection for `ord diff`.

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;

use crate::commands::file_diff::compute_similarity;
use crate::error::CliError;
use crate::wc::state::Entry;
use crate::wc::tree::{EmptyDirs, TreeCache};

use super::{
    is_regular_file, select_changed_paths, DiffChangeKind, MAX_FUZZY_CANDIDATES,
    MAX_SIMILARITY_BLOB_BYTES,
};

/// A planned diff entry pairing optional base and target tree entries.
#[derive(Debug, Clone)]
pub struct PlannedDiffEntry {
    /// Destination path bytes.
    pub path: Vec<u8>,
    /// Source path bytes for renames and copies.
    pub old_path: Option<Vec<u8>>,
    /// Similarity percentage (0..=100) for renames and copies.
    pub similarity: Option<u8>,
    /// High-level change kind.
    pub change: DiffChangeKind,
    /// Base tree entry, if present.
    pub before: Option<Entry>,
    /// Target tree entry, if present.
    pub after: Option<Entry>,
}

/// Plans changed entries between `from_tree` and `to_tree`, including optional
/// path filtering and rename/copy detection.
pub fn plan_tree_diffs(
    store: &dyn ObjectStore,
    from_tree: Option<&ObjectId>,
    to_tree: &ObjectId,
    include: &[Vec<u8>],
    case_insensitive: bool,
    find_renames: Option<u8>,
    find_copies: Option<u8>,
) -> Result<Vec<PlannedDiffEntry>, CliError> {
    let mut tree_cache = TreeCache::new(store);
    let tree_diff = match from_tree {
        Some(old_tree) => tree_cache.diff_trees(old_tree, to_tree)?,
        None => tree_cache.diff_from_empty_with(to_tree, EmptyDirs::Keep)?,
    };

    let changed_paths: BTreeSet<Vec<u8>> = tree_diff.keys().cloned().collect();
    let selected = select_changed_paths(&changed_paths, include, case_insensitive)?;

    let rename_threshold = find_renames.or(find_copies);
    if rename_threshold.is_none() && find_copies.is_none() {
        let mut planned = Vec::with_capacity(selected.len());
        for path in selected {
            let Some(entry) = tree_diff.get(&path) else {
                continue;
            };
            if entry.old == entry.new {
                continue;
            }
            let change = match (&entry.old, &entry.new) {
                (None, Some(_)) => DiffChangeKind::Added,
                (Some(_), None) => DiffChangeKind::Deleted,
                _ => DiffChangeKind::Modified,
            };
            planned.push(PlannedDiffEntry {
                path,
                old_path: None,
                similarity: None,
                change,
                before: entry.old.clone(),
                after: entry.new.clone(),
            });
        }
        return Ok(planned);
    }

    // Collect deleted, added, and modified entries across selected paths.
    let mut deleted: Vec<(Vec<u8>, Entry)> = Vec::new();
    let mut added: Vec<(Vec<u8>, Entry)> = Vec::new();
    let mut planned: Vec<PlannedDiffEntry> = Vec::new();

    for path in &selected {
        let Some(entry) = tree_diff.get(path) else {
            continue;
        };
        if entry.old == entry.new {
            continue;
        }
        match (&entry.old, &entry.new) {
            (Some(old), None) if is_regular_file(old.kind) => {
                deleted.push((path.clone(), old.clone()));
            }
            (None, Some(new)) if is_regular_file(new.kind) => {
                added.push((path.clone(), new.clone()));
            }
            (old, new) => {
                let change = match (old, new) {
                    (None, Some(_)) => DiffChangeKind::Added,
                    (Some(_), None) => DiffChangeKind::Deleted,
                    _ => DiffChangeKind::Modified,
                };
                planned.push(PlannedDiffEntry {
                    path: path.clone(),
                    old_path: None,
                    similarity: None,
                    change,
                    before: old.clone(),
                    after: new.clone(),
                });
            }
        }
    }

    let mut matched_del = vec![false; deleted.len()];
    let mut matched_add = vec![false; added.len()];

    if let Some(threshold) = rename_threshold {
        // Pass 1: exact content hash match (`ObjectId` equality -> 100% similarity).
        for (ai, (add_path, add_entry)) in added.iter().enumerate() {
            if matched_add.get(ai).copied().unwrap_or(true) {
                continue;
            }
            for (di, (del_path, del_entry)) in deleted.iter().enumerate() {
                if matched_del.get(di).copied().unwrap_or(true) {
                    continue;
                }
                if del_entry.target == add_entry.target {
                    if let Some(slot) = matched_del.get_mut(di) {
                        *slot = true;
                    }
                    if let Some(slot) = matched_add.get_mut(ai) {
                        *slot = true;
                    }
                    planned.push(PlannedDiffEntry {
                        path: add_path.clone(),
                        old_path: Some(del_path.clone()),
                        similarity: Some(100),
                        change: DiffChangeKind::Renamed,
                        before: Some(del_entry.clone()),
                        after: Some(add_entry.clone()),
                    });
                    break;
                }
            }
        }

        // Pass 2: fuzzy similarity matching for remaining deleted/added pairs.
        let rem_del: Vec<usize> = (0..deleted.len())
            .filter(|&i| !matched_del.get(i).copied().unwrap_or(true))
            .take(MAX_FUZZY_CANDIDATES)
            .collect();
        let rem_add: Vec<usize> = (0..added.len())
            .filter(|&i| !matched_add.get(i).copied().unwrap_or(true))
            .take(MAX_FUZZY_CANDIDATES)
            .collect();

        if !rem_del.is_empty() && !rem_add.is_empty() {
            let mut del_blobs: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
            for &di in &rem_del {
                if let Some((_, entry)) = deleted.get(di) {
                    let bytes = read_file(store, &entry.target)?;
                    if bytes.len() <= MAX_SIMILARITY_BLOB_BYTES {
                        del_blobs.insert(di, bytes);
                    }
                }
            }
            let mut add_blobs: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
            for &ai in &rem_add {
                if let Some((_, entry)) = added.get(ai) {
                    let bytes = read_file(store, &entry.target)?;
                    if bytes.len() <= MAX_SIMILARITY_BLOB_BYTES {
                        add_blobs.insert(ai, bytes);
                    }
                }
            }

            let mut candidates: Vec<(u8, usize, usize)> = Vec::new();
            for (&di, d_bytes) in &del_blobs {
                for (&ai, a_bytes) in &add_blobs {
                    let sim = compute_similarity(d_bytes, a_bytes);
                    if sim >= threshold {
                        candidates.push((sim, di, ai));
                    }
                }
            }
            // Highest similarity first; deterministic tie-break by indices.
            candidates.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));

            for (sim, di, ai) in candidates {
                if matched_del.get(di).copied().unwrap_or(true)
                    || matched_add.get(ai).copied().unwrap_or(true)
                {
                    continue;
                }
                if let (Some((del_path, del_entry)), Some((add_path, add_entry))) =
                    (deleted.get(di), added.get(ai))
                {
                    if let Some(slot) = matched_del.get_mut(di) {
                        *slot = true;
                    }
                    if let Some(slot) = matched_add.get_mut(ai) {
                        *slot = true;
                    }
                    planned.push(PlannedDiffEntry {
                        path: add_path.clone(),
                        old_path: Some(del_path.clone()),
                        similarity: Some(sim),
                        change: DiffChangeKind::Renamed,
                        before: Some(del_entry.clone()),
                        after: Some(add_entry.clone()),
                    });
                }
            }
        }
    }

    // Step 2: copy detection for remaining unmatched added files against `from_tree`.
    if let Some(copy_threshold) = find_copies {
        if let Some(old_tree_id) = from_tree {
            let has_unmatched_add = matched_add.iter().any(|&m| !m);
            if has_unmatched_add {
                let mut old_files = BTreeMap::new();
                tree_cache.flatten(
                    old_tree_id,
                    &mut old_files,
                    None,
                    crate::wc::tree::EmptyDirs::Omit,
                )?;
                let mut by_target: std::collections::HashMap<ObjectId, Vec<(Vec<u8>, Entry)>> =
                    std::collections::HashMap::new();
                let mut regular_old: Vec<(Vec<u8>, Entry)> = Vec::new();
                for (path, entry) in old_files {
                    if is_regular_file(entry.kind) {
                        by_target
                            .entry(entry.target.clone())
                            .or_default()
                            .push((path.clone(), entry.clone()));
                        if regular_old.len() < MAX_FUZZY_CANDIDATES {
                            regular_old.push((path, entry));
                        }
                    }
                }

                // Exact copy pass.
                for (ai, (add_path, add_entry)) in added.iter().enumerate() {
                    if matched_add.get(ai).copied().unwrap_or(true) {
                        continue;
                    }
                    if let Some(sources) = by_target.get(&add_entry.target) {
                        if let Some((src_path, src_entry)) = sources.first() {
                            if let Some(slot) = matched_add.get_mut(ai) {
                                *slot = true;
                            }
                            planned.push(PlannedDiffEntry {
                                path: add_path.clone(),
                                old_path: Some(src_path.clone()),
                                similarity: Some(100),
                                change: DiffChangeKind::Copied,
                                before: Some(src_entry.clone()),
                                after: Some(add_entry.clone()),
                            });
                        }
                    }
                }

                // Fuzzy copy pass for remaining unmatched added files.
                let mut old_blobs: Vec<Option<Vec<u8>>> = Vec::new();
                for (ai, (add_path, add_entry)) in added.iter().enumerate() {
                    if matched_add.get(ai).copied().unwrap_or(true) {
                        continue;
                    }
                    let add_bytes = read_file(store, &add_entry.target)?;
                    if add_bytes.len() > MAX_SIMILARITY_BLOB_BYTES {
                        continue;
                    }
                    if old_blobs.is_empty() {
                        old_blobs.reserve(regular_old.len());
                        for (_, src_entry) in &regular_old {
                            let bytes = read_file(store, &src_entry.target)?;
                            if bytes.len() <= MAX_SIMILARITY_BLOB_BYTES {
                                old_blobs.push(Some(bytes));
                            } else {
                                old_blobs.push(None);
                            }
                        }
                    }
                    let mut best: Option<(u8, usize)> = None;
                    for (si, maybe_bytes) in old_blobs.iter().enumerate() {
                        let Some(src_bytes) = maybe_bytes.as_deref() else {
                            continue;
                        };
                        let sim = compute_similarity(src_bytes, &add_bytes);
                        if sim >= copy_threshold && best.is_none_or(|(best_sim, _)| sim > best_sim)
                        {
                            best = Some((sim, si));
                        }
                    }
                    if let Some((sim, si)) = best {
                        if let Some((src_path, src_entry)) = regular_old.get(si) {
                            if let Some(slot) = matched_add.get_mut(ai) {
                                *slot = true;
                            }
                            planned.push(PlannedDiffEntry {
                                path: add_path.clone(),
                                old_path: Some(src_path.clone()),
                                similarity: Some(sim),
                                change: DiffChangeKind::Copied,
                                before: Some(src_entry.clone()),
                                after: Some(add_entry.clone()),
                            });
                        }
                    }
                }
            }
        }
    }

    // Emit remaining unmatched deletes and adds.
    for (di, (del_path, del_entry)) in deleted.into_iter().enumerate() {
        if !matched_del.get(di).copied().unwrap_or(true) {
            planned.push(PlannedDiffEntry {
                path: del_path,
                old_path: None,
                similarity: None,
                change: DiffChangeKind::Deleted,
                before: Some(del_entry),
                after: None,
            });
        }
    }
    for (ai, (add_path, add_entry)) in added.into_iter().enumerate() {
        if !matched_add.get(ai).copied().unwrap_or(true) {
            planned.push(PlannedDiffEntry {
                path: add_path,
                old_path: None,
                similarity: None,
                change: DiffChangeKind::Added,
                before: None,
                after: Some(add_entry),
            });
        }
    }

    planned.sort_by(|a, b| a.path.cmp(&b.path).then(a.old_path.cmp(&b.old_path)));
    Ok(planned)
}
