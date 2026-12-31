//! Line-range and function evolution tracing for `ord log -L`.
//!
//! Resolves `-L START,END:FILE`, `-L START,+COUNT:FILE`, and `-L :FUNC:FILE`
//! at the starting revision, projects active intervals backward across parent
//! commits, file renames, and merges, and emits scoped unified diff hunks for
//! text and `pqvcs/log/v1` JSON output.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::rc::Rc;

use pqvcs_cli_engine::commands::apply_core::parser::{Hunk, HunkLineKind};
use pqvcs_cli_engine::commands::diff_core::render::render_unified_patch_styled;
use pqvcs_cli_engine::commands::diff_core::{
    is_regular_file, resolve_rename_source_cached, PatchRenderMode, RenameDiffCache,
};
use pqvcs_cli_engine::commands::file_blame::{BlobCache, BLAME_BLOB_CACHE_BUDGET_BYTES};
use pqvcs_cli_engine::commands::file_search::is_binary_content;
use pqvcs_cli_engine::wc::merge::split_lines;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

use super::super::rev_order::ensure_change_cached;
use super::super::tree_path::{self, TreeEntry};
use crate::display::escape;
use crate::error::CliError;
use crate::term::Style;
use crate::wc::portable::NameFolding;
use crate::wc::state::Entry;
use crate::wc::tree::TreeCache;

mod project;
mod spec;

#[cfg(test)]
mod tests;

pub(crate) use spec::{parse_line_range_spec, LineRangeSpec};

/// Rejects invalid CLI flag combinations with `-L`.
pub(crate) fn validate_line_range_args(args: &super::LogArgs) -> Result<(), CliError> {
    if args.line_ranges.is_empty() {
        return Ok(());
    }
    if args.ops {
        return Err(CliError::InvalidUsage(
            "-L cannot be combined with --ops".to_owned(),
        ));
    }
    if !args.paths.is_empty() {
        return Err(CliError::InvalidUsage(
            "-L cannot be combined with positional PATH arguments".to_owned(),
        ));
    }
    if args.follow {
        return Err(CliError::InvalidUsage(
            "-L cannot be combined with --follow".to_owned(),
        ));
    }
    Ok(())
}

use project::{
    build_scoped_hunks, clamp_intervals, compute_change_spans, normalize_intervals,
    project_interval, LineInterval,
};
use spec::resolve_spec_interval;

/// Default unified diff context lines for `-L` scoped hunks.
const DEFAULT_LINE_RANGE_CONTEXT: usize = 3;

/// One 1-based inclusive tracked line range before and after a revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LineRangeCoord {
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
    pub(crate) old_start_line: Option<usize>,
    pub(crate) old_end_line: Option<usize>,
}

/// Scoped line-range diff result for one tracked file at a matching revision.
#[derive(Debug, Clone)]
pub(crate) struct LineRangeFileResult {
    pub(crate) path: Vec<u8>,
    pub(crate) old_path: Option<Vec<u8>>,
    pub(crate) similarity: Option<u8>,
    pub(crate) created: bool,
    pub(crate) ranges: Vec<LineRangeCoord>,
    pub(crate) hunks: Vec<Hunk>,
}

/// Per-revision line-range trace details stored for every matching revision.
#[derive(Debug, Clone)]
pub(crate) struct LineRangeRevInfo {
    /// Active path segments at this revision (used by secondary filters like `-S`/`-G`).
    pub(crate) active_segments: Vec<Vec<Vec<u8>>>,
    /// Matched file results with scoped hunks.
    pub(crate) files: Vec<LineRangeFileResult>,
}

/// Stateful line-range tracker shared by lazy streaming and eager `ord log -L` walks.
pub(crate) struct LineRangeState<'a> {
    specs: &'a [LineRangeSpec],
    threshold: u8,
    folding: NameFolding,
    initialized: bool,
    /// Active tracked intervals per revision, keyed by repo-relative path segments.
    active: HashMap<ObjectId, BTreeMap<Vec<Vec<u8>>, Vec<LineInterval>>>,
    entry_cache: HashMap<(ObjectId, Vec<u8>), TreeEntry>,
    blob_cache: BlobCache,
    rename_diff_cache: RenameDiffCache,
    rev_info: HashMap<ObjectId, LineRangeRevInfo>,
}

impl<'a> LineRangeState<'a> {
    pub(crate) fn new(specs: &'a [LineRangeSpec], threshold: u8, folding: NameFolding) -> Self {
        Self {
            specs,
            threshold,
            folding,
            initialized: false,
            active: HashMap::new(),
            entry_cache: HashMap::new(),
            blob_cache: BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES),
            rename_diff_cache: RenameDiffCache::new(),
            rev_info: HashMap::new(),
        }
    }

    pub(crate) fn info(&self, id: &ObjectId) -> Option<&LineRangeRevInfo> {
        self.rev_info.get(id)
    }

    pub(crate) fn into_info_map(self) -> HashMap<ObjectId, LineRangeRevInfo> {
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

    fn read_blob(
        &mut self,
        store: &dyn ObjectStore,
        id: &ObjectId,
    ) -> Result<Rc<Vec<u8>>, CliError> {
        self.blob_cache.get_or_load(store, id)
    }

    /// Resolves all `-L` specs against `start_id`'s tree on the first visited revision.
    fn ensure_initialized(
        &mut self,
        store: &dyn ObjectStore,
        start_id: &ObjectId,
        changes: &mut HashMap<ObjectId, Change>,
        tree_cache: &mut TreeCache<'_>,
    ) -> Result<(), CliError> {
        if self.initialized {
            return Ok(());
        }
        ensure_change_cached(store, start_id, changes)?;
        let Some(start_tree) = changes.get(start_id).map(|c| c.tree.clone()) else {
            return Err(CliError::InvalidUsage(
                "cannot resolve -L: starting revision not found".to_owned(),
            ));
        };

        let mut initial_map: BTreeMap<Vec<Vec<u8>>, Vec<LineInterval>> = BTreeMap::new();
        for spec in self.specs {
            let path_bytes = spec.segments.join(&b'/');
            let entry = self.lookup(tree_cache, &start_tree, &spec.segments, &path_bytes)?;
            let Some((kind, target)) = entry else {
                return Err(CliError::InvalidUsage(format!(
                    "cannot trace '{}': file '{}' does not exist at the starting revision",
                    spec.raw, spec.path_display
                )));
            };
            if !is_regular_file(kind) {
                return Err(CliError::InvalidUsage(format!(
                    "cannot trace '{}': '{}' is not a regular file",
                    spec.raw, spec.path_display
                )));
            }
            let bytes = self.read_blob(store, &target)?;
            if is_binary_content(&bytes) {
                return Err(CliError::InvalidUsage(format!(
                    "cannot trace '{}': '{}' is a binary file",
                    spec.raw, spec.path_display
                )));
            }
            let lines = split_lines(&bytes);
            let interval = resolve_spec_interval(spec, &lines)?;
            initial_map
                .entry(spec.segments.clone())
                .or_default()
                .push(interval);
        }
        for intervals in initial_map.values_mut() {
            normalize_intervals(intervals);
        }
        self.active.insert(start_id.clone(), initial_map);
        self.initialized = true;
        Ok(())
    }

    /// Evaluates whether `id` modifies any active tracked line interval relative
    /// to every parent, projecting intervals backward to each parent (and across
    /// renames).
    pub(crate) fn evaluate_revision(
        &mut self,
        store: &dyn ObjectStore,
        id: &ObjectId,
        changes: &mut HashMap<ObjectId, Change>,
        tree_cache: &mut TreeCache<'_>,
    ) -> Result<bool, CliError> {
        self.ensure_initialized(store, id, changes, tree_cache)?;

        let Some(tracked_files) = self.active.remove(id) else {
            return Ok(false);
        };
        if tracked_files.is_empty() {
            return Ok(false);
        }

        ensure_change_cached(store, id, changes)?;
        let Some((tree, parents)) = changes
            .get(id)
            .map(|change| (change.tree.clone(), change.parents.clone()))
        else {
            return Ok(false);
        };

        let active_segments: Vec<Vec<Vec<u8>>> = tracked_files.keys().cloned().collect();

        if parents.is_empty() {
            let mut results = Vec::new();
            for (segments, intervals) in &tracked_files {
                let path_bytes = segments.join(&b'/');
                let Some((kind, target)) = self.lookup(tree_cache, &tree, segments, &path_bytes)?
                else {
                    continue;
                };
                if !is_regular_file(kind) {
                    continue;
                }
                let after_bytes = self.read_blob(store, &target)?;
                if is_binary_content(&after_bytes) {
                    continue;
                }
                let new_lines = split_lines(&after_bytes);
                let clamped = clamp_intervals(intervals, new_lines.len());
                if clamped.is_empty() {
                    continue;
                }
                let hunks =
                    build_scoped_hunks(b"", &after_bytes, &clamped, DEFAULT_LINE_RANGE_CONTEXT);
                let ranges = clamped
                    .iter()
                    .map(|iv| {
                        let (start_line, end_line) = iv.to_one_based();
                        LineRangeCoord {
                            start_line,
                            end_line,
                            old_start_line: None,
                            old_end_line: None,
                        }
                    })
                    .collect();
                results.push(LineRangeFileResult {
                    path: path_bytes,
                    old_path: None,
                    similarity: None,
                    created: true,
                    ranges,
                    hunks,
                });
            }
            if results.is_empty() {
                return Ok(false);
            }
            self.rev_info.insert(
                id.clone(),
                LineRangeRevInfo {
                    active_segments,
                    files: results,
                },
            );
            return Ok(true);
        }

        let mut all_parents_touched = true;
        let mut first_parent_results: Vec<LineRangeFileResult> = Vec::new();

        for (parent_idx, parent_id) in parents.iter().enumerate() {
            ensure_change_cached(store, parent_id, changes)?;
            let Some(parent_tree) = changes.get(parent_id).map(|p| p.tree.clone()) else {
                continue;
            };

            let mut parent_touched_any = false;
            let mut parent_projected: BTreeMap<Vec<Vec<u8>>, Vec<LineInterval>> = BTreeMap::new();

            for (segments, intervals) in &tracked_files {
                let path_bytes = segments.join(&b'/');
                let Some((kind, target)) = self.lookup(tree_cache, &tree, segments, &path_bytes)?
                else {
                    continue;
                };
                if !is_regular_file(kind) {
                    continue;
                }

                // Resolve file in parent tree, falling back to rename detection.
                let mut parent_segments = segments.clone();
                let mut rename_meta: Option<(Vec<u8>, u8)> = None;
                let before_entry =
                    match self.lookup(tree_cache, &parent_tree, segments, &path_bytes)? {
                        Some(found) => Some(found),
                        None => {
                            let new_entry = Entry {
                                kind,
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
                                parent_segments = split_path_segments(&matched.old_path);
                                self.entry_cache.insert(
                                    (parent_tree.clone(), matched.old_path.clone()),
                                    Some((
                                        matched.old_entry.kind,
                                        matched.old_entry.target.clone(),
                                    )),
                                );
                                rename_meta = Some((matched.old_path, matched.similarity));
                                Some((matched.old_entry.kind, matched.old_entry.target))
                            } else {
                                None
                            }
                        }
                    };

                if let Some((old_kind, ref old_target)) = before_entry
                    && is_regular_file(old_kind)
                    && *old_target == target
                {
                    // Identical content (unchanged or exact 100% rename): tracked
                    // intervals are already verified non-binary and in-bounds.
                    parent_projected
                        .entry(parent_segments)
                        .or_default()
                        .extend(intervals.iter().copied());
                    continue;
                }

                let after_bytes = self.read_blob(store, &target)?;
                if is_binary_content(&after_bytes) {
                    continue;
                }
                let new_lines = split_lines(&after_bytes);
                let clamped = clamp_intervals(intervals, new_lines.len());
                if clamped.is_empty() {
                    continue;
                }

                match before_entry {
                    None => {
                        // File did not exist in this parent -> created here.
                        parent_touched_any = true;
                        if parent_idx == 0 {
                            let hunks = build_scoped_hunks(
                                b"",
                                &after_bytes,
                                &clamped,
                                DEFAULT_LINE_RANGE_CONTEXT,
                            );
                            let ranges = clamped
                                .iter()
                                .map(|iv| {
                                    let (start_line, end_line) = iv.to_one_based();
                                    LineRangeCoord {
                                        start_line,
                                        end_line,
                                        old_start_line: None,
                                        old_end_line: None,
                                    }
                                })
                                .collect();
                            first_parent_results.push(LineRangeFileResult {
                                path: path_bytes,
                                old_path: None,
                                similarity: None,
                                created: true,
                                ranges,
                                hunks,
                            });
                        }
                    }
                    Some((old_kind, old_target)) if is_regular_file(old_kind) => {
                        let before_bytes = self.read_blob(store, &old_target)?;
                        if is_binary_content(&before_bytes) {
                            parent_touched_any = true;
                            continue;
                        }
                        let old_lines = split_lines(&before_bytes);
                        let spans = compute_change_spans(&old_lines, &new_lines);
                        let mut file_touched = false;
                        let mut touched_intervals = Vec::new();
                        let mut coords = Vec::new();

                        for &iv in &clamped {
                            let proj = project_interval(iv, &spans);
                            if let Some(old_iv) = proj.old_interval {
                                parent_projected
                                    .entry(parent_segments.clone())
                                    .or_default()
                                    .push(old_iv);
                            }
                            if proj.touched {
                                file_touched = true;
                                touched_intervals.push(iv);
                                let (start_line, end_line) = iv.to_one_based();
                                let (old_start_line, old_end_line) = match proj.old_interval {
                                    Some(old_iv) => {
                                        let (os, oe) = old_iv.to_one_based();
                                        (Some(os), Some(oe))
                                    }
                                    None => (None, None),
                                };
                                coords.push(LineRangeCoord {
                                    start_line,
                                    end_line,
                                    old_start_line,
                                    old_end_line,
                                });
                            }
                        }

                        if file_touched {
                            parent_touched_any = true;
                            if parent_idx == 0 {
                                let hunks = build_scoped_hunks(
                                    &before_bytes,
                                    &after_bytes,
                                    &touched_intervals,
                                    DEFAULT_LINE_RANGE_CONTEXT,
                                );
                                let (old_path, similarity) = match rename_meta {
                                    Some((old_p, sim)) => (Some(old_p), Some(sim)),
                                    None => (None, None),
                                };
                                first_parent_results.push(LineRangeFileResult {
                                    path: path_bytes,
                                    old_path,
                                    similarity,
                                    created: false,
                                    ranges: coords,
                                    hunks,
                                });
                            }
                        }
                    }
                    Some(_) => {
                        // File replaced a non-regular entry (e.g., symlink).
                        parent_touched_any = true;
                    }
                }
            }

            // Merge projected intervals into parent's active map.
            if !parent_projected.is_empty() {
                let entry = self.active.entry(parent_id.clone()).or_default();
                for (seg, mut ivs) in parent_projected {
                    let target_ivs = entry.entry(seg).or_default();
                    target_ivs.append(&mut ivs);
                    normalize_intervals(target_ivs);
                }
            }

            if !parent_touched_any {
                all_parents_touched = false;
            }
        }

        if all_parents_touched && !first_parent_results.is_empty() {
            self.rev_info.insert(
                id.clone(),
                LineRangeRevInfo {
                    active_segments,
                    files: first_parent_results,
                },
            );
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Renders scoped unified diff patch lines for a matching `-L` revision.
pub(crate) fn render_line_range_patch_lines(
    info: &LineRangeRevInfo,
    style: Style,
    patch_mode: PatchRenderMode,
) -> Vec<String> {
    let mut raw_patch = String::new();
    for file in &info.files {
        if file.hunks.is_empty() {
            continue;
        }
        let new_path = escape(&file.path);
        let old_path = file
            .old_path
            .as_deref()
            .map(escape)
            .unwrap_or_else(|| new_path.clone());
        let _ = writeln!(raw_patch, "diff --ord a/{old_path} b/{new_path}");
        if let Some(ref raw_old) = file.old_path {
            if let Some(sim) = file.similarity {
                let _ = writeln!(raw_patch, "similarity index {sim}%");
            }
            let _ = writeln!(raw_patch, "rename from {}", escape(raw_old));
            let _ = writeln!(raw_patch, "rename to {new_path}");
        }
        if file.created {
            let _ = writeln!(raw_patch, "--- /dev/null");
        } else {
            let _ = writeln!(raw_patch, "--- a/{old_path}");
        }
        let _ = writeln!(raw_patch, "+++ b/{new_path}");

        for hunk in &file.hunks {
            let _ = writeln!(raw_patch, "{}", hunk.header);
            for line in &hunk.lines {
                let prefix = match line.kind {
                    HunkLineKind::Context => ' ',
                    HunkLineKind::Delete => '-',
                    HunkLineKind::Add => '+',
                };
                raw_patch.push(prefix);
                raw_patch.push_str(&String::from_utf8_lossy(&line.content));
                raw_patch.push('\n');
                if !line.has_newline {
                    raw_patch.push_str("\\ No newline at end of file\n");
                }
            }
        }
    }
    if raw_patch.is_empty() {
        return Vec::new();
    }
    let mut styled = String::new();
    render_unified_patch_styled(&mut styled, &raw_patch, style, patch_mode);
    styled.lines().map(str::to_owned).collect()
}

fn split_path_segments(path: &[u8]) -> Vec<Vec<u8>> {
    if path.is_empty() {
        Vec::new()
    } else {
        path.split(|&b| b == b'/').map(|s| s.to_vec()).collect()
    }
}
