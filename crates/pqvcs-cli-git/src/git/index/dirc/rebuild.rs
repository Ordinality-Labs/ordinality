//! In-memory replacement DIRC index builder with unchanged-subtree pruning.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use pqvcs_kernel::git::{parse_commit_body, GitId, GitObjectType, ObjectFormat};

use crate::git::binary::Git;
use crate::git::objects::{parse_tree, CatFile, GitTreeEntry};

#[cfg(debug_assertions)]
use super::record_dirc_object_read;
use super::{
    is_valid_index_leaf_mode, parse_dirc, prior_dirc_version, serialize_dirc_with_checksum,
    system_time_to_u32_secs, DircEntry, DircEntryRef, StatFields, MAX_TREE_DEPTH,
};
use crate::git::index::{empty_tree, IndexSnapshot, ResetTarget};

fn is_clean_prior_entry(entry: &DircEntryRef<'_>) -> bool {
    entry.stage == 0 && !entry.assume_valid && !entry.intent_to_add
}

fn is_prunable_prior_entry(entry: &DircEntryRef<'_>) -> bool {
    is_clean_prior_entry(entry)
        && is_valid_index_leaf_mode(entry.mode)
        && entry.path.iter().filter(|&&b| b == b'/').count() <= MAX_TREE_DEPTH
}

fn prior_entries_strictly_sorted(entries: &[DircEntryRef<'_>]) -> bool {
    entries.windows(2).all(|pair| {
        matches!(
            (pair.first(), pair.get(1)),
            (Some(left), Some(right)) if left.path < right.path
        )
    })
}

fn is_git_tree_strictly_sorted(entries: &[GitTreeEntry]) -> bool {
    entries.windows(2).all(|pair| {
        matches!(
            (pair.first(), pair.get(1)),
            (Some(left), Some(right)) if left.cmp_tree_order(right) == Ordering::Less
        )
    })
}

fn prior_dir_slice<'a>(entries: &'a [DircEntryRef<'a>], dir_path: &[u8]) -> &'a [DircEntryRef<'a>] {
    let mut dir_prefix = Vec::with_capacity(dir_path.len().saturating_add(1));
    dir_prefix.extend_from_slice(dir_path);
    dir_prefix.push(b'/');
    let start = entries.partition_point(|entry| entry.path.as_ref() < dir_prefix.as_slice());
    let tail = entries.get(start..).unwrap_or(&[]);
    let len = tail.partition_point(|entry| entry.path.starts_with(dir_prefix.as_slice()));
    tail.get(..len).unwrap_or(&[])
}

fn try_copy_pruned_slice(
    slice: &[DircEntryRef<'_>],
    prior_mtime_sec: u32,
    sparse: &HashSet<&[u8]>,
    merged: &mut Vec<DircEntry>,
) -> bool {
    if !slice.iter().all(is_prunable_prior_entry) {
        return false;
    }
    merged.reserve(slice.len());
    for prev in slice {
        let skip_worktree = sparse.contains(prev.path.as_ref());
        let stat = if prev.skip_worktree && !skip_worktree {
            StatFields::ZERO
        } else {
            let mut stat = prev.stat;
            stat.smudge_if_racy(prior_mtime_sec);
            stat
        };
        merged.push(DircEntry {
            stat,
            mode: prev.mode,
            oid: prev.oid.to_vec(),
            skip_worktree,
            path: prev.path.to_vec(),
        });
    }
    true
}

enum PriorLookup<'a> {
    None,
    Sorted(&'a [DircEntryRef<'a>]),
    Map(HashMap<&'a [u8], &'a DircEntryRef<'a>>),
}

impl<'a> PriorLookup<'a> {
    fn get(&self, path: &[u8]) -> Option<&'a DircEntryRef<'a>> {
        match self {
            Self::None => None,
            Self::Sorted(entries) => entries
                .binary_search_by(|entry| entry.path.as_ref().cmp(path))
                .ok()
                .and_then(|idx| entries.get(idx)),
            Self::Map(map) => map.get(path).copied(),
        }
    }
}

struct WalkFrame {
    prefix: Vec<u8>,
    target_tree: GitId,
    prior_tree: Option<GitId>,
    depth: usize,
}

/// Builds the merged replacement DIRC entries in memory by walking `target`
/// through `cat_file` and merging with prior `expected` index entries.
///
/// Reuses `expected.parsed` when already validated for `format` instead of
/// re-parsing `expected.bytes`. Returns `None` if any precondition fails,
/// signalling the caller to fall back to Git.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_replacement_entries(
    git: &Git,
    format: ObjectFormat,
    target: &ResetTarget,
    expected: &IndexSnapshot,
    prior_tree: Option<&GitId>,
    target_tree: Option<&GitId>,
    sparse: &[Vec<u8>],
    cat_file: &mut Option<CatFile>,
) -> Option<Vec<DircEntry>> {
    let prior = match &expected.bytes {
        Some(bytes) => {
            let parsed = match expected.parsed.as_deref() {
                Some(validated) if validated.format == format => {
                    if validated.has_non_zero_stage || validated.has_intent_to_add {
                        return None;
                    }
                    validated.as_parsed(bytes)?
                }
                _ => {
                    let parsed = parse_dirc(format, bytes)?;
                    if parsed.has_non_zero_stage || parsed.has_intent_to_add {
                        return None;
                    }
                    parsed
                }
            };
            let prior_mtime_sec = system_time_to_u32_secs(expected.mtime?);
            Some((parsed, prior_mtime_sec))
        }
        None => None,
    };

    let sparse_set: HashSet<&[u8]> = sparse.iter().map(Vec::as_slice).collect();

    let root_tree = match target {
        ResetTarget::Empty => return Some(Vec::new()),
        ResetTarget::Commit(commit_id) => {
            if let Some(tree_id) = target_tree {
                if tree_id.format() != format {
                    return None;
                }
                tree_id.clone()
            } else {
                read_commit_tree_id(git, format, commit_id, cat_file)?
            }
        }
    };

    let empty_tree_id = empty_tree(format);
    if root_tree == empty_tree_id {
        return Some(Vec::new());
    }

    let prior_sorted = prior
        .as_ref()
        .is_some_and(|(parsed, _)| prior_entries_strictly_sorted(&parsed.entries));
    let valid_prior_tree = prior_tree.filter(|pt| prior_sorted && pt.format() == format);

    if let Some((ref parsed, prior_mtime_sec)) = prior
        && valid_prior_tree == Some(&root_tree)
        && !parsed.entries.is_empty()
    {
        let mut merged = Vec::new();
        if try_copy_pruned_slice(&parsed.entries, prior_mtime_sec, &sparse_set, &mut merged) {
            return Some(merged);
        }
    }

    let prior_mtime_sec = prior.as_ref().map(|(_, mtime_sec)| *mtime_sec);
    let prior_lookup = match &prior {
        Some((parsed, _)) if prior_sorted && valid_prior_tree.is_some() => {
            PriorLookup::Sorted(&parsed.entries)
        }
        Some((parsed, _)) => {
            let mut map = HashMap::with_capacity(parsed.entries.len());
            for entry in &parsed.entries {
                map.insert(entry.path.as_ref(), entry);
            }
            PriorLookup::Map(map)
        }
        None => PriorLookup::None,
    };

    let mut merged =
        Vec::with_capacity(prior.as_ref().map_or(0, |(parsed, _)| parsed.entries.len()));
    let mut stack = vec![WalkFrame {
        prefix: Vec::new(),
        target_tree: root_tree,
        prior_tree: valid_prior_tree.cloned(),
        depth: 0,
    }];
    while let Some(frame) = stack.pop() {
        if frame.depth > MAX_TREE_DEPTH {
            return None;
        }
        let body = read_git_object(git, &frame.target_tree, GitObjectType::Tree, cat_file)?;
        let target_entries = parse_tree(format, &body).ok()?;
        let prior_entries = frame.prior_tree.as_ref().and_then(|prior_id| {
            let prior_body = read_git_object(git, prior_id, GitObjectType::Tree, cat_file)?;
            let parsed_prior = parse_tree(format, &prior_body).ok()?;
            (is_git_tree_strictly_sorted(&target_entries)
                && is_git_tree_strictly_sorted(&parsed_prior))
            .then_some(parsed_prior)
        });
        let next_depth = frame.depth.checked_add(1)?;
        let mut prior_idx = 0usize;
        for entry in target_entries {
            if entry.name.is_empty() || entry.name == b"." || entry.name == b".." {
                return None;
            }
            if let Some(ref p_entries) = prior_entries {
                while p_entries
                    .get(prior_idx)
                    .is_some_and(|p| p.cmp_tree_order(&entry) == Ordering::Less)
                {
                    prior_idx = prior_idx.saturating_add(1);
                }
            }
            let matched_prior = prior_entries
                .as_deref()
                .and_then(|p_entries| p_entries.get(prior_idx))
                .filter(|p| p.cmp_tree_order(&entry) == Ordering::Equal);

            let mut full_path = Vec::with_capacity(
                frame
                    .prefix
                    .len()
                    .saturating_add(usize::from(!frame.prefix.is_empty()))
                    .saturating_add(entry.name.len()),
            );
            if !frame.prefix.is_empty() {
                full_path.extend_from_slice(&frame.prefix);
                full_path.push(b'/');
            }
            full_path.extend_from_slice(&entry.name);

            if entry.mode & 0o170000 == 0o040000 {
                if next_depth > MAX_TREE_DEPTH {
                    return None;
                }
                if let Some(prior_dir) = matched_prior {
                    if prior_dir.id == entry.id {
                        if entry.id == empty_tree_id {
                            continue;
                        }
                        if let Some((ref parsed, prior_sec)) = prior {
                            let slice = prior_dir_slice(&parsed.entries, &full_path);
                            if !slice.is_empty()
                                && try_copy_pruned_slice(slice, prior_sec, &sparse_set, &mut merged)
                            {
                                continue;
                            }
                        }
                        stack.push(WalkFrame {
                            prefix: full_path,
                            target_tree: entry.id,
                            prior_tree: None,
                            depth: next_depth,
                        });
                    } else {
                        stack.push(WalkFrame {
                            prefix: full_path,
                            target_tree: entry.id,
                            prior_tree: Some(prior_dir.id.clone()),
                            depth: next_depth,
                        });
                    }
                } else {
                    stack.push(WalkFrame {
                        prefix: full_path,
                        target_tree: entry.id,
                        prior_tree: None,
                        depth: next_depth,
                    });
                }
            } else {
                let mode = u32::try_from(entry.mode).ok()?;
                if !is_valid_index_leaf_mode(mode) {
                    return None;
                }
                let oid = entry.id.bytes().to_vec();
                let skip_worktree = sparse_set.contains(full_path.as_slice());
                let stat = match prior_lookup.get(full_path.as_slice()) {
                    Some(prev)
                        if prev.mode == mode
                            && prev.oid == oid.as_slice()
                            && is_clean_prior_entry(prev)
                            && (!prev.skip_worktree || skip_worktree) =>
                    {
                        let mut stat = prev.stat;
                        if let Some(prior_sec) = prior_mtime_sec {
                            stat.smudge_if_racy(prior_sec);
                        }
                        stat
                    }
                    _ => StatFields::ZERO,
                };
                merged.push(DircEntry {
                    stat,
                    mode,
                    oid,
                    skip_worktree,
                    path: full_path,
                });
            }
        }
    }

    Some(merged)
}

/// Builds a replacement DIRC v2 index in memory by walking `target` through
/// `cat_file` and merging with prior `expected` index entries.
///
/// When `prior_tree` is provided and matches the prior parsed index, unchanged
/// subtrees are pruned by copying their sorted entry slices from `expected`
/// with racy-git smudging applied instead of reading unchanged Git tree objects.
///
/// Returns `None` if any precondition fails (invalid/unsupported prior index,
/// missing prior mtime when prior bytes exist, missing/unexpected Git object,
/// or excessive tree depth), signalling the caller to fall back to Git.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn build_replacement_index(
    git: &Git,
    format: ObjectFormat,
    target: &ResetTarget,
    expected: &IndexSnapshot,
    prior_tree: Option<&GitId>,
    target_tree: Option<&GitId>,
    cat_file: &mut Option<CatFile>,
) -> Option<Vec<u8>> {
    let merged = build_replacement_entries(
        git,
        format,
        target,
        expected,
        prior_tree,
        target_tree,
        &[],
        cat_file,
    )?;
    serialize_dirc_with_checksum(format, &merged, prior_dirc_version(expected)).map(|(buf, _)| buf)
}

fn read_commit_tree_id(
    git: &Git,
    format: ObjectFormat,
    commit_id: &GitId,
    cat_file: &mut Option<CatFile>,
) -> Option<GitId> {
    if commit_id.format() != format {
        return None;
    }
    let body = read_git_object(git, commit_id, GitObjectType::Commit, cat_file)?;
    let parsed = parse_commit_body(format, &body).ok()?;
    Some(parsed.tree)
}

fn read_git_object(
    git: &Git,
    id: &GitId,
    expected_kind: GitObjectType,
    cat_file: &mut Option<CatFile>,
) -> Option<Vec<u8>> {
    #[cfg(debug_assertions)]
    record_dirc_object_read();
    let reader = match cat_file {
        Some(reader) => reader,
        slot => slot.insert(CatFile::start_with_allow_in_process(git, true)),
    };
    let (kind, body) = reader.read(id).ok()??;
    if kind != expected_kind {
        return None;
    }
    Some(body)
}
