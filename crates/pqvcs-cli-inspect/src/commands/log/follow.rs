//! On-demand rename following for `ord log --follow`.
//!
//! Tracks each revision's active path across parent edges, invoking the shared
//! read-only rename resolver only when a parent tree lacks the active path.

use std::collections::HashMap;

use pqvcs_cli_engine::commands::diff_core::{
    diff_planned_entry, is_regular_file, render_name_status_styled, render_patches_styled,
    render_stat_entries_styled, render_stat_summary_styled, resolve_rename_source_cached,
    DiffChangeKind, DiffDetail, DiffOptions, FileDiff, PatchRenderMode, PlannedDiffEntry,
    RenameDiffCache,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::log_export::{bound_export_patch, ExportFile, MAX_EXPORT_FILES_PER_REV};
use super::super::rev_order::ensure_change_cached;
use super::super::tree_path::{self, TreeEntry};
use super::format::{format_stat_bar, ExportFilesMap};
use super::json_output::{compute_stat_counts, StatCounts};
use super::{ChangeStatus, Listing};
use crate::display::escape;
use crate::error::CliError;
use crate::repo::Repo;
use crate::term::Style;
use crate::wc::portable::NameFolding;
use crate::wc::state::Entry;
use crate::wc::tree::{EmptyDirs, TreeCache};

/// Rename metadata recorded when a revision renamed the followed file
/// relative to its first parent.
#[derive(Debug, Clone)]
pub(super) struct FollowRename {
    pub(super) old_path: Vec<u8>,
    pub(super) old_entry: Entry,
    pub(super) new_entry: Entry,
    pub(super) similarity: u8,
}

/// Per-revision resolved path and optional rename pair for `ord log --follow`.
#[derive(Debug, Clone)]
pub(super) struct FollowRevInfo {
    /// Active path segments at this revision.
    pub(super) segments: Vec<Vec<u8>>,
    /// Active `/`-joined path bytes at this revision.
    pub(super) path: Vec<u8>,
    /// Present when this revision renamed the file relative to its first parent.
    pub(super) rename: Option<FollowRename>,
}

/// Stateful path tracker for `ord log --follow` walks (both lazy streaming and
/// eager revset evaluation).
pub(super) struct FollowState {
    initial_segments: Vec<Vec<u8>>,
    threshold: u8,
    folding: NameFolding,
    active_paths: HashMap<ObjectId, Vec<Vec<u8>>>,
    entry_cache: HashMap<(ObjectId, Vec<u8>), TreeEntry>,
    rename_diff_cache: RenameDiffCache,
    rev_info: HashMap<ObjectId, FollowRevInfo>,
}

impl FollowState {
    pub(super) fn new(initial_segments: Vec<Vec<u8>>, threshold: u8, folding: NameFolding) -> Self {
        Self {
            initial_segments,
            threshold,
            folding,
            active_paths: HashMap::new(),
            entry_cache: HashMap::new(),
            rename_diff_cache: RenameDiffCache::new(),
            rev_info: HashMap::new(),
        }
    }

    pub(super) fn info(&self, id: &ObjectId) -> Option<&FollowRevInfo> {
        self.rev_info.get(id)
    }

    pub(super) fn into_info_map(self) -> HashMap<ObjectId, FollowRevInfo> {
        self.rev_info
    }

    fn lookup(
        &mut self,
        tree_cache: &mut TreeCache<'_>,
        tree_id: &ObjectId,
        segments: &[Vec<u8>],
        path_bytes: &[u8],
    ) -> Result<TreeEntry, CliError> {
        let key = (tree_id.clone(), path_bytes.to_vec());
        if let Some(cached) = self.entry_cache.get(&key) {
            return Ok(cached.clone());
        }
        let entry = tree_path::lookup_cached(tree_cache, tree_id, segments, self.folding)?;
        self.entry_cache.insert(key, entry.clone());
        Ok(entry)
    }

    /// Evaluates whether `id` touched its active followed path relative to all
    /// parents, propagating the active (or pre-rename) path to every parent.
    pub(super) fn evaluate_revision(
        &mut self,
        store: &dyn ObjectStore,
        id: &ObjectId,
        changes: &mut HashMap<ObjectId, Change>,
        tree_cache: &mut TreeCache<'_>,
    ) -> Result<bool, CliError> {
        ensure_change_cached(store, id, changes)?;
        let Some((tree, parents)) = changes
            .get(id)
            .map(|change| (change.tree.clone(), change.parents.clone()))
        else {
            return Ok(false);
        };

        let active_segments = self
            .active_paths
            .get(id)
            .cloned()
            .unwrap_or_else(|| self.initial_segments.clone());
        let active_path = active_segments.join(&b'/');
        let here = self.lookup(tree_cache, &tree, &active_segments, &active_path)?;

        if parents.is_empty() {
            let matched = here.is_some();
            if matched {
                self.rev_info.insert(
                    id.clone(),
                    FollowRevInfo {
                        segments: active_segments,
                        path: active_path,
                        rename: None,
                    },
                );
            }
            return Ok(matched);
        }

        let mut same_as_any_parent = false;
        let mut first_parent_rename: Option<FollowRename> = None;

        for (parent_idx, parent_id) in parents.iter().enumerate() {
            ensure_change_cached(store, parent_id, changes)?;
            let Some(parent_tree) = changes.get(parent_id).map(|p| p.tree.clone()) else {
                continue;
            };
            let before = self.lookup(tree_cache, &parent_tree, &active_segments, &active_path)?;

            if before.is_some() {
                self.active_paths
                    .entry(parent_id.clone())
                    .or_insert_with(|| active_segments.clone());
                if here == before {
                    same_as_any_parent = true;
                }
                continue;
            }

            // Active path is missing in this parent tree. If it is a regular
            // file in `id`, query the shared rename resolver on demand.
            if let Some((kind, target)) = &here
                && is_regular_file(*kind)
            {
                let new_entry = Entry {
                    kind: *kind,
                    target: target.clone(),
                };
                if let Some(matched) = resolve_rename_source_cached(
                    store,
                    tree_cache,
                    &mut self.rename_diff_cache,
                    &parent_tree,
                    &tree,
                    &new_entry,
                    self.threshold,
                )? {
                    let old_segments = split_path_segments(&matched.old_path);
                    self.active_paths
                        .entry(parent_id.clone())
                        .or_insert(old_segments);
                    self.entry_cache.insert(
                        (parent_tree, matched.old_path.clone()),
                        Some((matched.old_entry.kind, matched.old_entry.target.clone())),
                    );
                    if parent_idx == 0 {
                        first_parent_rename = Some(FollowRename {
                            old_path: matched.old_path,
                            old_entry: matched.old_entry,
                            new_entry,
                            similarity: matched.similarity,
                        });
                    }
                    continue;
                }
            }

            self.active_paths
                .entry(parent_id.clone())
                .or_insert_with(|| active_segments.clone());
            if here == before {
                same_as_any_parent = true;
            }
        }

        let matched = !same_as_any_parent;
        if matched {
            self.rev_info.insert(
                id.clone(),
                FollowRevInfo {
                    segments: active_segments,
                    path: active_path,
                    rename: first_parent_rename,
                },
            );
        }
        Ok(matched)
    }
}

fn split_path_segments(path: &[u8]) -> Vec<Vec<u8>> {
    if path.is_empty() {
        Vec::new()
    } else {
        path.split(|&b| b == b'/').map(|s| s.to_vec()).collect()
    }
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

/// Builds a [`PlannedDiffEntry`] for the followed file at `change`, using its
/// resolved active path and optional first-parent rename pair.
pub(super) fn follow_planned_diff_entry(
    store: &dyn ObjectStore,
    change: &Change,
    changes: &mut HashMap<ObjectId, Change>,
    tree_cache: &mut TreeCache<'_>,
    info: &FollowRevInfo,
    folding: NameFolding,
) -> Result<Option<PlannedDiffEntry>, CliError> {
    if let Some(ref rename) = info.rename {
        return Ok(Some(PlannedDiffEntry {
            path: info.path.clone(),
            old_path: Some(rename.old_path.clone()),
            similarity: Some(rename.similarity),
            change: DiffChangeKind::Renamed,
            before: Some(rename.old_entry.clone()),
            after: Some(rename.new_entry.clone()),
        }));
    }

    let after = tree_path::lookup_cached(tree_cache, &change.tree, &info.segments, folding)?
        .map(|(kind, target)| Entry { kind, target });
    let before = if let Some(parent_id) = change.parents.first() {
        let parent_tree = if let Some(parent) = changes.get(parent_id) {
            parent.tree.clone()
        } else {
            let bytes = store.get(parent_id)?;
            let parent = Change::decode(&bytes).map_err(KernelError::from)?;
            let tree = parent.tree.clone();
            changes.insert(parent_id.clone(), parent);
            tree
        };
        tree_path::lookup_cached(tree_cache, &parent_tree, &info.segments, folding)?
            .map(|(kind, target)| Entry { kind, target })
    } else {
        None
    };

    if before == after {
        return Ok(None);
    }

    let change_kind = match (&before, &after) {
        (None, Some(_)) => DiffChangeKind::Added,
        (Some(_), None) => DiffChangeKind::Deleted,
        _ => DiffChangeKind::Modified,
    };
    Ok(Some(PlannedDiffEntry {
        path: info.path.clone(),
        old_path: None,
        similarity: None,
        change: change_kind,
        before,
        after,
    }))
}

/// Renders `--name-status` and/or `--stat` lines for a followed revision using
/// its active path and optional rename pair.
#[allow(clippy::too_many_arguments)]
pub(super) fn follow_revision_file_details(
    store: &dyn ObjectStore,
    change: &Change,
    changes: &mut HashMap<ObjectId, Change>,
    tree_cache: &mut TreeCache<'_>,
    info: &FollowRevInfo,
    folding: NameFolding,
    show_name_status: bool,
    show_stat: bool,
    whitespace: super::super::diff::WhitespaceOptions,
    style: Style,
) -> Result<Vec<String>, CliError> {
    let Some(planned) =
        follow_planned_diff_entry(store, change, changes, tree_cache, info, folding)?
    else {
        return Ok(Vec::new());
    };
    let diff = diff_planned_entry(
        store,
        &planned,
        DiffOptions {
            detail: if show_stat || whitespace.is_active() {
                DiffDetail::StatsOnly
            } else {
                DiffDetail::MetadataOnly
            },
            whitespace: whitespace.mode,
            ignore_blank_lines: whitespace.ignore_blank_lines,
            ..DiffOptions::default()
        },
    )?;
    if whitespace.is_active() && diff.is_empty_text_modification() {
        return Ok(Vec::new());
    }
    let diffs = [diff];
    let mut rendered = String::new();
    if show_name_status {
        render_name_status_styled(&mut rendered, &diffs, style);
    }
    if show_stat {
        render_stat_entries_styled(&mut rendered, &diffs, "", style);
        render_stat_summary_styled(&mut rendered, &diffs, style);
    }
    Ok(rendered.lines().map(str::to_owned).collect())
}

/// Formats a `FollowRevInfo` rename transition as `R <old_path> -> <new_path>`,
/// matching `--name-status` rename rendering.
pub(super) fn follow_rename_detail_line(info: &FollowRevInfo, style: Style) -> Option<String> {
    let rename = info.rename.as_ref()?;
    let code = style.kind_changed("R");
    Some(format!(
        "{code} {} -> {}",
        escape(&rename.old_path),
        escape(&info.path)
    ))
}

/// Builds per-revision rename detail lines for eager `ord log --follow` text
/// rendering when `--template`, `--stat`, `--name-status`, and `--patch` are all unset.
pub(super) fn follow_rename_details_map(
    ordered: &[ObjectId],
    follow_info: Option<&HashMap<ObjectId, FollowRevInfo>>,
    query: &super::RevisionQuery<'_>,
    style: Style,
) -> HashMap<ObjectId, Vec<String>> {
    if query.stat
        || query.name_status
        || query.patch
        || query.template.is_some()
        || query.format != super::LogFormat::Text
    {
        return HashMap::new();
    }
    let Some(info_map) = follow_info else {
        return HashMap::new();
    };
    ordered
        .iter()
        .filter_map(|id| {
            info_map
                .get(id)
                .and_then(|info| follow_rename_detail_line(info, style))
                .map(|line| (id.clone(), vec![line]))
        })
        .collect()
}

/// Renders unified diff patch lines for a followed revision using its active
/// path and optional rename pair.
#[allow(clippy::too_many_arguments)]
pub(super) fn follow_revision_patch_lines(
    store: &dyn ObjectStore,
    change: &Change,
    changes: &mut HashMap<ObjectId, Change>,
    tree_cache: &mut TreeCache<'_>,
    info: &FollowRevInfo,
    folding: NameFolding,
    whitespace: super::super::diff::WhitespaceOptions,
    style: Style,
    patch_mode: PatchRenderMode,
) -> Result<Vec<String>, CliError> {
    let Some(planned) =
        follow_planned_diff_entry(store, change, changes, tree_cache, info, folding)?
    else {
        return Ok(Vec::new());
    };
    let diff = diff_planned_entry(
        store,
        &planned,
        DiffOptions {
            whitespace: whitespace.mode,
            ignore_blank_lines: whitespace.ignore_blank_lines,
            ..DiffOptions::default()
        },
    )?;
    if whitespace.is_active() && diff.is_empty_text_modification() {
        return Ok(Vec::new());
    }
    let mut rendered = String::new();
    render_patches_styled(&mut rendered, &[diff], style, patch_mode);
    Ok(rendered.lines().map(str::to_owned).collect())
}

/// Structured per-file change entry collected against a revision's first parent.
pub(super) struct StructuredChangedFile {
    pub(super) path: String,
    pub(super) status: ChangeStatus,
    pub(super) counts: Option<StatCounts>,
}

/// Collects structured changed files (escaped path, status `A`/`M`/`D`/`C`, and
/// optional diffstat counts when `include_stat` is true) for `change` compared
/// against its first parent (or an empty tree for root revisions).
pub(super) fn collect_revision_changed_files(
    repo: &Repo,
    change: &Change,
    changes: &mut HashMap<ObjectId, Change>,
    tree_cache: &mut TreeCache<'_>,
    include_stat: bool,
    whitespace: super::super::diff::WhitespaceOptions,
) -> Result<Vec<StructuredChangedFile>, CliError> {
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

    let mut changed = Vec::new();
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
        changed.push(StructuredChangedFile {
            path: escape(path),
            status,
            counts,
        });
    }
    Ok(changed)
}

/// Collects bounded, deterministic per-revision changed files for HTML export.
pub(super) fn collect_export_files(
    repo: &Repo,
    ordered: &[ObjectId],
    changes: &mut HashMap<ObjectId, Change>,
    tree_cache: &mut TreeCache<'_>,
    include_stat: bool,
) -> Result<HashMap<ObjectId, (Vec<ExportFile>, usize)>, CliError> {
    let mut out = HashMap::with_capacity(ordered.len());
    for id in ordered {
        let Some(change) = changes.get(id).cloned() else {
            continue;
        };
        let collected = collect_revision_changed_files(
            repo,
            &change,
            changes,
            tree_cache,
            include_stat,
            super::super::diff::WhitespaceOptions::default(),
        )?;
        let overflow = collected.len().saturating_sub(MAX_EXPORT_FILES_PER_REV);
        let files = collected
            .into_iter()
            .take(MAX_EXPORT_FILES_PER_REV)
            .map(|item| {
                let stat = item.counts.map(|c| match c {
                    StatCounts::Text {
                        insertions,
                        deletions,
                    } => format!("+{insertions} -{deletions}"),
                    StatCounts::Binary => "Bin".to_owned(),
                });
                ExportFile {
                    path: item.path,
                    status: item.status.code().to_string(),
                    stat,
                    patch: None,
                }
            })
            .collect();
        out.insert(id.clone(), (files, overflow));
    }
    Ok(out)
}

/// Collects bounded, deterministic predecessor-diff file lists for `ord evolog --format html`.
pub(in crate::commands) fn collect_evolog_html_files(
    ordered: &[ObjectId],
    changes: &HashMap<ObjectId, Change>,
    listing: &Listing<'_>,
    diffs_by_rev: &HashMap<ObjectId, Vec<FileDiff>>,
    mut tree_cache: Option<&mut TreeCache<'_>>,
    include_stat: bool,
) -> Result<ExportFilesMap, CliError> {
    let mut out: ExportFilesMap = HashMap::with_capacity(ordered.len());
    for id in ordered {
        if let Some(diffs) = diffs_by_rev.get(id) {
            let overflow = diffs.len().saturating_sub(MAX_EXPORT_FILES_PER_REV);
            let files = diffs
                .iter()
                .take(MAX_EXPORT_FILES_PER_REV)
                .map(|item| {
                    let status = if item.after_kind == Some(EntryKind::Conflict) {
                        "C".to_owned()
                    } else {
                        item.change.code().to_string()
                    };
                    let stat = if include_stat {
                        if item.binary {
                            Some("Bin".to_owned())
                        } else if let (Some(ins), Some(del)) = (item.insertions, item.deletions) {
                            Some(format!("+{ins} -{del}"))
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    let patch = item
                        .patch
                        .as_deref()
                        .filter(|p| !p.is_empty())
                        .map(bound_export_patch);
                    ExportFile {
                        path: escape(&item.path),
                        status,
                        stat,
                        patch,
                    }
                })
                .collect();
            out.insert(id.clone(), (files, overflow));
            continue;
        }
        let Some(change) = changes.get(id) else {
            continue;
        };
        let Some(pred_id) = change.predecessors.first() else {
            out.insert(id.clone(), (Vec::new(), 0));
            continue;
        };
        let Some(cache) = tree_cache.as_deref_mut() else {
            out.insert(id.clone(), (Vec::new(), 0));
            continue;
        };
        let pred_tree = if let Some(pred) = changes.get(pred_id) {
            pred.tree.clone()
        } else {
            listing.change(pred_id)?.tree
        };
        if pred_tree == change.tree {
            out.insert(id.clone(), (Vec::new(), 0));
            continue;
        }
        let diff = cache.diff_trees(&pred_tree, &change.tree)?;
        let mut files = Vec::new();
        let mut total = 0usize;
        for (path, entry) in diff {
            if entry.old == entry.new || (entry.old.is_none() && entry.new.is_none()) {
                continue;
            }
            total = total.saturating_add(1);
            if files.len() < MAX_EXPORT_FILES_PER_REV {
                let status = if entry
                    .new
                    .as_ref()
                    .is_some_and(|e| e.kind == EntryKind::Conflict)
                {
                    "C"
                } else if entry.old.is_none() {
                    "A"
                } else if entry.new.is_none() {
                    "D"
                } else {
                    "M"
                };
                files.push(ExportFile {
                    path: escape(&path),
                    status: status.to_owned(),
                    stat: None,
                    patch: None,
                });
            }
        }
        let overflow = total.saturating_sub(MAX_EXPORT_FILES_PER_REV);
        out.insert(id.clone(), (files, overflow));
    }
    Ok(out)
}

/// Computes read-only `--name-status` and/or `--stat` summary lines for `change`,
/// comparing against its first parent (or an empty tree for root revisions).
#[allow(clippy::too_many_arguments)]
pub(super) fn revision_file_details(
    repo: &Repo,
    change: &Change,
    changes: &mut HashMap<ObjectId, Change>,
    tree_cache: &mut TreeCache<'_>,
    show_name_status: bool,
    show_stat: bool,
    whitespace: super::super::diff::WhitespaceOptions,
    style: Style,
) -> Result<Vec<String>, CliError> {
    let changed =
        collect_revision_changed_files(repo, change, changes, tree_cache, show_stat, whitespace)?;
    if changed.is_empty() {
        return Ok(Vec::new());
    }

    let mut lines = Vec::new();
    if show_name_status {
        for item in &changed {
            lines.push(format!("{} {}", item.status.code(), item.path));
        }
    }

    if show_stat {
        let mut max_name_len = 0usize;
        let mut total_ins = 0usize;
        let mut total_del = 0usize;
        for item in &changed {
            max_name_len = max_name_len.max(item.path.len()).min(60);
            if let Some(StatCounts::Text {
                insertions,
                deletions,
            }) = item.counts
            {
                total_ins = total_ins.saturating_add(insertions);
                total_del = total_del.saturating_add(deletions);
            }
        }
        for item in &changed {
            let escaped = &item.path;
            match item.counts {
                Some(StatCounts::Text {
                    insertions,
                    deletions,
                }) => {
                    let total = insertions.saturating_add(deletions);
                    let bar = format_stat_bar(insertions, deletions, style);
                    if bar.is_empty() {
                        lines.push(format!("{escaped:<max_name_len$} | {total}"));
                    } else {
                        lines.push(format!("{escaped:<max_name_len$} | {total} {bar}"));
                    }
                }
                Some(StatCounts::Binary) => {
                    lines.push(format!("{escaped:<max_name_len$} | Bin"));
                }
                None => {}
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

#[cfg(test)]
mod tests;
