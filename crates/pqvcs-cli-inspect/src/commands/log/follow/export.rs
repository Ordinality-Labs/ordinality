//! Bounded per-revision changed-file and inline-patch collection for HTML log export.

use std::collections::HashMap;

use pqvcs_cli_engine::commands::diff_core::{
    diff_planned_entry, DiffChangeKind, DiffDetail, DiffOptions, PlannedDiffEntry,
    WhitespaceOptions,
};
use pqvcs_cli_engine::commands::file_diff::DEFAULT_CONTEXT_LINES;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::super::log_export::{bound_export_patch, ExportFile, MAX_EXPORT_FILES_PER_REV};
use super::super::format::ExportFilesMap;
use super::super::json_output::{compute_stat_counts, StatCounts};
use super::super::ChangeStatus;
use crate::display::escape;
use crate::error::CliError;
use crate::repo::Repo;
use crate::wc::tree::{EmptyDirs, TreeCache};

/// Collects bounded, deterministic per-revision changed files (with optional
/// diffstats and bounded unified patches) for `ord log --format html`.
pub(in crate::commands::log) fn collect_export_files(
    repo: &Repo,
    ordered: &[ObjectId],
    changes: &mut HashMap<ObjectId, Change>,
    tree_cache: &mut TreeCache<'_>,
    include_stat: bool,
    include_patch: bool,
    whitespace: WhitespaceOptions,
) -> Result<ExportFilesMap, CliError> {
    let mut out = HashMap::with_capacity(ordered.len());
    for id in ordered {
        let Some(change) = changes.get(id).cloned() else {
            continue;
        };
        let (files, overflow) = collect_revision_export_files(
            repo,
            &change,
            changes,
            tree_cache,
            include_stat,
            include_patch,
            whitespace,
        )?;
        out.insert(id.clone(), (files, overflow));
    }
    Ok(out)
}

fn collect_revision_export_files(
    repo: &Repo,
    change: &Change,
    changes: &mut HashMap<ObjectId, Change>,
    tree_cache: &mut TreeCache<'_>,
    include_stat: bool,
    include_patch: bool,
    whitespace: WhitespaceOptions,
) -> Result<(Vec<ExportFile>, usize), CliError> {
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
            return Ok((Vec::new(), 0));
        }
        tree_cache.diff_trees_with(&parent_tree, &change.tree, EmptyDirs::Omit)?
    } else {
        tree_cache.diff_from_empty_with(&change.tree, EmptyDirs::Omit)?
    };

    let mut files = Vec::new();
    let mut overflow = 0usize;
    let diff_options = DiffOptions {
        context: DEFAULT_CONTEXT_LINES,
        detail: DiffDetail::FullPatch,
        word_diff: false,
        find_renames: None,
        find_copies: None,
        whitespace: whitespace.mode,
        ignore_blank_lines: whitespace.ignore_blank_lines,
    };

    for (path, entry) in &diff {
        let b = entry.old.as_ref();
        let a = entry.new.as_ref();
        if b == a {
            continue;
        }
        let (status, change_kind) = match (b, a) {
            (None, Some(e)) if e.kind == EntryKind::Conflict => {
                (ChangeStatus::Conflicted, DiffChangeKind::Added)
            }
            (None, Some(_)) => (ChangeStatus::Added, DiffChangeKind::Added),
            (Some(_), None) => (ChangeStatus::Deleted, DiffChangeKind::Deleted),
            (Some(_), Some(e)) if e.kind == EntryKind::Conflict => {
                (ChangeStatus::Conflicted, DiffChangeKind::Modified)
            }
            (Some(_), Some(_)) => (ChangeStatus::Modified, DiffChangeKind::Modified),
            (None, None) => continue,
        };

        if files.len() >= MAX_EXPORT_FILES_PER_REV {
            overflow = overflow.saturating_add(1);
            continue;
        }

        let (stat, patch) = if include_patch {
            let planned = PlannedDiffEntry {
                path: path.clone(),
                old_path: None,
                similarity: None,
                change: change_kind,
                before: b.cloned(),
                after: a.cloned(),
            };
            let file_diff = diff_planned_entry(repo.store(), &planned, diff_options)?;
            if whitespace.is_active() && file_diff.is_empty_text_modification() {
                continue;
            }
            let stat = if include_stat {
                if file_diff.binary {
                    Some("Bin".to_owned())
                } else if let (Some(ins), Some(del)) = (file_diff.insertions, file_diff.deletions) {
                    Some(format!("+{ins} -{del}"))
                } else {
                    None
                }
            } else {
                None
            };
            let patch = file_diff
                .patch
                .as_deref()
                .filter(|p| !p.is_empty())
                .map(bound_export_patch);
            (stat, patch)
        } else {
            let same_kind = b.map(|e| e.kind) == a.map(|e| e.kind);
            let counts = if include_stat
                || (whitespace.is_active() && status == ChangeStatus::Modified && same_kind)
            {
                let c = compute_stat_counts(repo, b, a, whitespace)?;
                if whitespace.is_active()
                    && status == ChangeStatus::Modified
                    && same_kind
                    && matches!(
                        c,
                        StatCounts::Text {
                            insertions: 0,
                            deletions: 0
                        }
                    )
                {
                    continue;
                }
                include_stat.then_some(c)
            } else {
                None
            };
            let stat = counts.map(|c| match c {
                StatCounts::Text {
                    insertions,
                    deletions,
                } => format!("+{insertions} -{deletions}"),
                StatCounts::Binary => "Bin".to_owned(),
            });
            (stat, None)
        };

        files.push(ExportFile {
            path: escape(path),
            status: status.code().to_string(),
            stat,
            patch,
        });
    }

    Ok((files, overflow))
}
