//! Path-filtering and per-revision `--name-status` / `--stat` detail helpers for `ord log`.

use std::collections::HashMap;
use std::fmt::Write as _;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::format::{
    empty_format_output, format_stat_bar, normalize_op_type, render_git_operation,
    render_local_operation,
};
use super::json_output::{self, compute_stat_counts, StatCounts};
use super::op_names::type_name;
use super::{prefix, Listing, OpsQuery, RevisionQuery, HEX_PREFIX};
use crate::commands::tree_path::{self, TreeEntry};
use crate::display::escape;
use crate::error::CliError;
use crate::repo::Repo;
use crate::term::{format_timestamp, shortest_unique_prefixes, Style, MIN_UNIQUE_PREFIX};
use crate::wc::state::Entry;
use crate::wc::tree::{EmptyDirs, TreeCache};

/// Ensures `id` is decoded and stored in `changes` using at most one store read.
pub(super) fn ensure_change_cached(
    store: &impl ObjectStore,
    id: &ObjectId,
    changes: &mut HashMap<ObjectId, Change>,
) -> Result<(), CliError> {
    if !changes.contains_key(id) {
        let bytes = store.get(id)?;
        let change = Change::decode(&bytes).map_err(KernelError::from)?;
        changes.insert(id.clone(), change);
    }
    Ok(())
}

/// Whether `id` changed at least one path in `paths` relative to every parent.
pub(super) fn matches_paths(
    repo: &Repo,
    store: &impl ObjectStore,
    id: &ObjectId,
    paths: &[Vec<Vec<u8>>],
    changes: &mut HashMap<ObjectId, Change>,
    path_cache: &mut HashMap<ObjectId, Vec<TreeEntry>>,
) -> Result<bool, CliError> {
    let Some((tree, parents)) = changes
        .get(id)
        .map(|change| (change.tree.clone(), change.parents.clone()))
    else {
        return Ok(false);
    };
    let here = cached_lookup_paths(repo, &tree, paths, path_cache)?;
    if parents.is_empty() {
        return Ok(here.iter().any(Option::is_some));
    }
    for parent_id in &parents {
        ensure_change_cached(store, parent_id, changes)?;
        let Some(parent_tree) = changes.get(parent_id).map(|p| p.tree.clone()) else {
            continue;
        };
        let before = cached_lookup_paths(repo, &parent_tree, paths, path_cache)?;
        if !here.iter().zip(&before).any(|(h, b)| h != b) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Looks up every requested path in `root`, caching results by tree ID.
fn cached_lookup_paths(
    repo: &Repo,
    root: &ObjectId,
    paths: &[Vec<Vec<u8>>],
    cache: &mut HashMap<ObjectId, Vec<TreeEntry>>,
) -> Result<Vec<TreeEntry>, CliError> {
    if let Some(entries) = cache.get(root) {
        return Ok(entries.clone());
    }
    let entries: Vec<TreeEntry> = paths
        .iter()
        .map(|names| tree_path::lookup(repo, root, names))
        .collect::<Result<_, _>>()?;
    cache.insert(root.clone(), entries.clone());
    Ok(entries)
}

#[derive(Clone, Copy)]
pub(super) enum ChangeStatus {
    Added,
    Modified,
    Deleted,
    Conflicted,
}

impl ChangeStatus {
    pub(super) fn code(self) -> char {
        match self {
            Self::Added => 'A',
            Self::Modified => 'M',
            Self::Deleted => 'D',
            Self::Conflicted => 'C',
        }
    }

    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
            Self::Conflicted => "conflicted",
        }
    }
}

pub(super) fn empty_revisions_output(query: &RevisionQuery<'_>) -> String {
    if query.json {
        json_output::empty_revisions_json()
    } else {
        empty_format_output(query.format)
    }
}

/// Computes read-only `--name-status` and/or `--stat` summary lines for `change`,
/// comparing against its first parent (or an empty tree for root revisions).
pub(super) fn revision_file_details(
    repo: &Repo,
    change: &Change,
    changes: &mut HashMap<ObjectId, Change>,
    tree_cache: &mut TreeCache<'_>,
    show_name_status: bool,
    show_stat: bool,
    style: Style,
) -> Result<Vec<String>, CliError> {
    let diff = if let Some(parent_id) = change.parents.first() {
        let parent_tree = if let Some(parent) = changes.get(parent_id) {
            parent.tree.clone()
        } else {
            let bytes = repo.store().get(parent_id)?;
            let parent = Change::decode(&bytes).map_err(KernelError::from)?;
            let tree = parent.tree.clone();
            changes.insert(parent_id.clone(), parent);
            tree
        };
        if parent_tree == change.tree {
            return Ok(Vec::new());
        }
        tree_cache.diff_trees_with(&parent_tree, &change.tree, EmptyDirs::Omit)?
    } else {
        tree_cache.diff_from_empty_with(&change.tree, EmptyDirs::Omit)?
    };

    struct ChangedFile<'a> {
        path: &'a [u8],
        status: ChangeStatus,
        before: Option<&'a Entry>,
        after: Option<&'a Entry>,
    }

    let mut changed: Vec<ChangedFile<'_>> = Vec::new();
    for (path, entry) in &diff {
        let b = entry.old.as_ref();
        let a = entry.new.as_ref();
        if b == a {
            continue;
        }
        let status = match (b, a) {
            (None, Some(entry)) if entry.kind == EntryKind::Conflict => ChangeStatus::Conflicted,
            (None, Some(_)) => ChangeStatus::Added,
            (Some(_), None) => ChangeStatus::Deleted,
            (Some(_), Some(entry)) if entry.kind == EntryKind::Conflict => ChangeStatus::Conflicted,
            (Some(_), Some(_)) => ChangeStatus::Modified,
            (None, None) => continue,
        };
        changed.push(ChangedFile {
            path: path.as_slice(),
            status,
            before: b,
            after: a,
        });
    }

    if changed.is_empty() {
        return Ok(Vec::new());
    }

    let mut lines = Vec::new();
    if show_name_status {
        for item in &changed {
            lines.push(format!("{} {}", item.status.code(), escape(item.path)));
        }
    }

    if show_stat {
        let mut entries_stat: Vec<(String, StatCounts)> = Vec::with_capacity(changed.len());
        let mut max_name_len = 0usize;
        let mut total_ins = 0usize;
        let mut total_del = 0usize;
        for item in &changed {
            let escaped = escape(item.path);
            max_name_len = max_name_len.max(escaped.len()).min(60);
            let counts = compute_stat_counts(repo, item.before, item.after)?;
            if let StatCounts::Text {
                insertions,
                deletions,
            } = counts
            {
                total_ins = total_ins.saturating_add(insertions);
                total_del = total_del.saturating_add(deletions);
            }
            entries_stat.push((escaped, counts));
        }
        for (escaped, counts) in entries_stat {
            match counts {
                StatCounts::Text {
                    insertions,
                    deletions,
                } => {
                    let total = insertions.saturating_add(deletions);
                    let bar = format_stat_bar(insertions, deletions, style);
                    if bar.is_empty() {
                        lines.push(format!("{escaped:<max_name_len$} | {total}"));
                    } else {
                        lines.push(format!("{escaped:<max_name_len$} | {total} {bar}"));
                    }
                }
                StatCounts::Binary => {
                    lines.push(format!("{escaped:<max_name_len$} | Bin"));
                }
            }
        }
        let file_count = changed.len();
        let file_word = if file_count == 1 { "file" } else { "files" };
        let ins_word = if total_ins == 1 {
            "insertion"
        } else {
            "insertions"
        };
        let del_word = if total_del == 1 {
            "deletion"
        } else {
            "deletions"
        };
        let ins_part = style.added(&format!("{total_ins} {ins_word}(+)"));
        let del_part = style.deleted(&format!("{total_del} {del_word}(-)"));
        lines.push(format!(
            "{file_count} {file_word} changed, {ins_part}, {del_part}"
        ));
    }

    Ok(lines)
}

/// Matching Operations, newest first (or oldest first with `--reverse`),
/// at most `query.limit`.
pub(in crate::commands) fn operations<S: ObjectStore>(
    listing: &mut Listing<'_, S>,
    query: &OpsQuery<'_>,
) -> Result<String, CliError> {
    let want_op_type = query.op_type.map(normalize_op_type);
    let author_needle = query.author.map(str::to_lowercase);
    let mut tree_cache = TreeCache::new(listing.repo().store());
    let mut matched = Vec::new();
    for op in listing.idx.ops().iter().rev() {
        if matched.len() >= query.limit {
            break;
        }
        let op_type_label = type_name(op.op_type);
        if let Some(ref want) = want_op_type
            && normalize_op_type(&op_type_label) != *want
        {
            continue;
        }
        let time = listing.time(op);
        if let Some(since) = query.since_ms
            && time < since
        {
            continue;
        }
        if let Some(until) = query.until_ms
            && time > until
        {
            continue;
        }
        let signer = listing.signer(op);
        if let Some(ref needle) = author_needle {
            let signer_matches = signer.to_lowercase().contains(needle);
            let run_matches = op
                .run
                .as_ref()
                .is_some_and(|run| hex::encode(run).contains(needle));
            if !signer_matches && !run_matches {
                continue;
            }
        }
        let detail = if matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
            listing
                .ensure_git_operations()?
                .get(&op.position)
                .map_or_else(String::new, |info| {
                    format!("  {}", render_git_operation(op.op_type, info))
                })
        } else {
            let fallback_created;
            let created: &[ObjectId] = if !op.created.is_empty() {
                op.created.as_slice()
            } else {
                fallback_created = listing
                    .operation_details(op.position)?
                    .outputs
                    .get(1..)
                    .unwrap_or(&[])
                    .to_vec();
                &fallback_created
            };
            render_local_operation(listing.repo(), &mut tree_cache, created)
                .map_or_else(String::new, |summary| format!("  {summary}"))
        };
        let op_hex = hex::encode(op.op_id.digest());
        matched.push((op_hex, time, op_type_label, signer, detail, op.undone));
    }
    if query.reverse {
        matched.reverse();
    }
    let op_unique =
        shortest_unique_prefixes(matched.iter().map(|m| m.0.as_str()), MIN_UNIQUE_PREFIX);
    let style = listing.presentation().style();
    let time_mode = listing.presentation().time;
    let now_ms = listing.now_ms();
    let mut out = String::new();
    for (op_hex, time, op_type_label, signer, detail, is_undone) in &matched {
        let undone = if *is_undone {
            style.dim("  (undone)")
        } else {
            String::new()
        };
        let unique_len = op_unique.get(op_hex).copied().unwrap_or(MIN_UNIQUE_PREFIX);
        let op_id_styled = style.format_unique_prefix(
            prefix(op_hex, HEX_PREFIX),
            unique_len,
            Style::revision_id_unique,
        );
        let time_styled = style.timestamp(&format_timestamp(*time, time_mode, now_ms));
        let kind_padded = format!("{op_type_label:<10}");
        let kind_styled = style.header(&kind_padded);
        let signer_styled = style.signer(signer);
        let _ = writeln!(
            out,
            "{op_id_styled}  {time_styled}  {kind_styled}  {signer_styled}{detail}{undone}"
        );
    }
    Ok(out)
}
