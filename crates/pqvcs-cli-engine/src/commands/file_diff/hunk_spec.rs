//! Non-interactive `--hunk` specification parsing, tree-hash validation,
//! candidate selection, and dry-run diff preview rendering.
//!
//! Reuses [`FileDiffCandidate`], [`SelectedFile`], and [`HunkSelection`] from
//! [`super::hunk_select`] so `ord split`, `ord squash`, and `ord restore` can
//! apply hunk-level selections without a TTY (`--json` / `--dry-run` under
//! `Stdio::null()`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::ObjectStore;

use super::hunk_select::{
    build_candidates, materialize_remaining_tree, materialize_selected_tree, FileDiffCandidate,
    FileDiffKind, HunkSelection, SelectedFile,
};
use crate::commands::diff_core::render::render_hunk_styled;
use crate::display::escape;
use crate::error::CliError;
use crate::term::Style;
use crate::wc::portable::NameFolding;
use crate::wc::tree::TreeCache;

const MAX_PREVIEW_LINES: usize = 200;

/// Parsed non-interactive `--hunk` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HunkSpec {
    /// Optional repository-relative path filter (`None` when bare indices were
    /// supplied and must be resolved against a single candidate file).
    pub(crate) path: Option<String>,
    /// Selected 1-based hunk indices, or [`HunkRange::All`] for every hunk/whole file.
    pub(crate) selector: HunkRange,
}

/// Hunk index selector within a single file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HunkRange {
    /// Select all hunks (or the entire file for non-hunked whole-file changes).
    All,
    /// Specific 1-based hunk indices.
    Indices(BTreeSet<usize>),
}

/// Parses a single `--hunk <SPEC>` argument.
///
/// Accepted forms:
/// - `path/to/file:1`
/// - `path/to/file:1,3,5`
/// - `path/to/file:1-3`
/// - `path/to/file:all` or `path/to/file:*`
/// - Bare `1`, `1,3`, `1-3`, `all`, or `*` (valid when a single file is targeted).
pub(crate) fn parse_hunk_spec(raw: &str) -> Result<HunkSpec, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::Integrate(
            "empty --hunk specification; expected `<path>:<indices>` (e.g. `src/lib.rs:1,3`)"
                .to_owned(),
        ));
    }

    if let Some((path_part, selector_part)) = trimmed.rsplit_once(':') {
        let path_trimmed = path_part.trim();
        if path_trimmed.is_empty() {
            return Err(CliError::Integrate(format!(
                "invalid --hunk specification `{}`: missing file path before `:`",
                escape(trimmed.as_bytes())
            )));
        }
        let normalized_path = normalize_spec_path(path_trimmed);
        let selector = parse_hunk_range(selector_part, trimmed)?;
        return Ok(HunkSpec {
            path: Some(normalized_path),
            selector,
        });
    }

    let selector = parse_hunk_range(trimmed, trimmed)?;
    Ok(HunkSpec {
        path: None,
        selector,
    })
}

/// Parses a slice of `--hunk` CLI strings into [`HunkSpec`] values.
pub(crate) fn parse_hunk_specs(raw_specs: &[String]) -> Result<Vec<HunkSpec>, CliError> {
    let mut specs = Vec::with_capacity(raw_specs.len());
    for raw in raw_specs {
        specs.push(parse_hunk_spec(raw)?);
    }
    Ok(specs)
}

fn normalize_spec_path(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let stripped = replaced.strip_prefix("./").unwrap_or(&replaced);
    stripped.trim_start_matches('/').to_owned()
}

fn parse_hunk_range(raw: &str, full_spec: &str) -> Result<HunkRange, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::Integrate(format!(
            "invalid --hunk specification `{}`: missing hunk index or range",
            escape(full_spec.as_bytes())
        )));
    }
    if trimmed.eq_ignore_ascii_case("all") || trimmed == "*" {
        return Ok(HunkRange::All);
    }

    let mut indices = BTreeSet::new();
    for part in trimmed.split(',') {
        let token = part.trim();
        if token.is_empty() {
            return Err(CliError::Integrate(format!(
                "invalid --hunk specification `{}`: empty index token",
                escape(full_spec.as_bytes())
            )));
        }
        if let Some((start_s, end_s)) = token.split_once('-') {
            let start = parse_positive_index(start_s.trim(), full_spec)?;
            let end = parse_positive_index(end_s.trim(), full_spec)?;
            if end < start {
                return Err(CliError::Integrate(format!(
                    "invalid --hunk range `{token}` in `{}`: end must be >= start",
                    escape(full_spec.as_bytes())
                )));
            }
            let span = end.saturating_sub(start);
            if span > 10_000 {
                return Err(CliError::Integrate(format!(
                    "invalid --hunk range `{token}` in `{}`: range too large",
                    escape(full_spec.as_bytes())
                )));
            }
            let mut cur = start;
            loop {
                indices.insert(cur);
                if cur == end {
                    break;
                }
                cur = cur.saturating_add(1);
            }
        } else {
            indices.insert(parse_positive_index(token, full_spec)?);
        }
    }

    if indices.is_empty() {
        return Err(CliError::Integrate(format!(
            "invalid --hunk specification `{}`: no hunk indices selected",
            escape(full_spec.as_bytes())
        )));
    }
    Ok(HunkRange::Indices(indices))
}

fn parse_positive_index(token: &str, full_spec: &str) -> Result<usize, CliError> {
    match token.parse::<usize>() {
        Ok(n) if n >= 1 => Ok(n),
        _ => Err(CliError::Integrate(format!(
            "invalid hunk index `{}` in `{}`: hunk indices are 1-based positive integers",
            escape(token.as_bytes()),
            escape(full_spec.as_bytes())
        ))),
    }
}

/// Validates an optional `--expected-tree` hash (exact or hex prefix) against
/// the current revision's tree ID, failing cleanly with a refresh hint if the
/// working copy or revision changed since preview.
pub(crate) fn validate_expected_tree(
    actual_tree: &ObjectId,
    expected_tree: Option<&str>,
) -> Result<(), CliError> {
    let Some(raw) = expected_tree.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let actual_hex = actual_tree.render();
    let expected_lower = raw.to_ascii_lowercase();
    if actual_hex == expected_lower || actual_hex.starts_with(&expected_lower) {
        return Ok(());
    }
    Err(CliError::Integrate(format!(
        "working copy or target revision tree changed since preview (expected {}, current {}); refresh diff and retry",
        escape(raw.as_bytes()),
        actual_hex.get(..12).unwrap_or(&actual_hex),
    )))
}

/// Applies non-interactive [`HunkSpec`] selections onto `candidates`,
/// producing a [`HunkSelection`] compatible with
/// [`super::hunk_select::materialize_selected_tree`] and
/// [`super::hunk_select::materialize_remaining_tree`].
pub(crate) fn select_hunks_non_interactive(
    candidates: &[FileDiffCandidate],
    specs: &[HunkSpec],
    folding: NameFolding,
) -> Result<HunkSelection, CliError> {
    if candidates.is_empty() {
        return Err(CliError::Integrate(
            "no diff hunks available for the target revision; refresh diff and retry".to_owned(),
        ));
    }

    let mut per_candidate: BTreeMap<usize, HunkRange> = BTreeMap::new();
    for spec in specs {
        let cand_idx = resolve_candidate_index(candidates, spec.path.as_deref(), folding)?;
        merge_selector(&mut per_candidate, cand_idx, &spec.selector);
    }

    let mut selected_files = Vec::with_capacity(candidates.len());
    for (idx, candidate) in candidates.iter().enumerate() {
        let range = per_candidate.get(&idx);
        match &candidate.kind {
            FileDiffKind::TextHunks {
                base_bytes,
                base_entry,
                target_kind,
                hunks,
            } => {
                let mut accepted = Vec::new();
                let mut rejected = Vec::new();
                match range {
                    None => {
                        rejected.extend(hunks.iter().cloned());
                    }
                    Some(HunkRange::All) => {
                        accepted.extend(hunks.iter().cloned());
                    }
                    Some(HunkRange::Indices(chosen)) => {
                        for &one_based in chosen {
                            if one_based == 0 || one_based > hunks.len() {
                                return Err(CliError::Integrate(format!(
                                    "hunk #{one_based} is out of range for `{}` (file has {} {}); refresh diff and retry",
                                    escape(&candidate.path),
                                    hunks.len(),
                                    if hunks.len() == 1 { "hunk" } else { "hunks" },
                                )));
                            }
                        }
                        for (h_idx, hunk) in hunks.iter().enumerate() {
                            let one_based = h_idx.saturating_add(1);
                            if chosen.contains(&one_based) {
                                accepted.push(hunk.clone());
                            } else {
                                rejected.push(hunk.clone());
                            }
                        }
                    }
                }
                selected_files.push(SelectedFile::TextHunks {
                    path: candidate.path.clone(),
                    base_bytes: base_bytes.clone(),
                    base_entry: base_entry.clone(),
                    target_kind: *target_kind,
                    accepted,
                    rejected,
                });
            }
            FileDiffKind::WholeFile { before, after, .. } => {
                let accepted = match range {
                    None => false,
                    Some(HunkRange::All) => true,
                    Some(HunkRange::Indices(chosen)) => {
                        if chosen.len() == 1 && chosen.contains(&1) {
                            true
                        } else {
                            return Err(CliError::Integrate(format!(
                                "file `{}` is a whole-file change without individual hunks; select `:1` or `:all`",
                                escape(&candidate.path),
                            )));
                        }
                    }
                };
                selected_files.push(SelectedFile::WholeFile {
                    path: candidate.path.clone(),
                    before: before.clone(),
                    after: after.clone(),
                    accepted,
                });
            }
        }
    }

    Ok(HunkSelection {
        files: selected_files,
        aborted: false,
    })
}

fn resolve_candidate_index(
    candidates: &[FileDiffCandidate],
    path: Option<&str>,
    folding: NameFolding,
) -> Result<usize, CliError> {
    let Some(target_path) = path else {
        if candidates.len() == 1 {
            return Ok(0);
        }
        return Err(CliError::Integrate(
            "ambiguous bare --hunk index with multiple changed files; specify `<path>:<indices>`"
                .to_owned(),
        ));
    };

    let target_bytes = target_path.as_bytes();
    if let Some(idx) = candidates.iter().position(|c| c.path == target_bytes) {
        return Ok(idx);
    }

    if folding.any() {
        let folded_target = folding.key(target_bytes);
        let mut matches = candidates
            .iter()
            .enumerate()
            .filter(|(_, c)| folding.key(&c.path) == folded_target);
        if let Some((idx, _)) = matches.next()
            && matches.next().is_none()
        {
            return Ok(idx);
        }
    }

    Err(CliError::Integrate(format!(
        "path `{}` has no diff hunks in the target revision; refresh diff and retry",
        escape(target_bytes),
    )))
}

fn merge_selector(map: &mut BTreeMap<usize, HunkRange>, idx: usize, incoming: &HunkRange) {
    match map.get_mut(&idx) {
        None => {
            map.insert(idx, incoming.clone());
        }
        Some(HunkRange::All) => {}
        Some(existing) => match incoming {
            HunkRange::All => *existing = HunkRange::All,
            HunkRange::Indices(add) => {
                if let HunkRange::Indices(cur) = existing {
                    cur.extend(add.iter().copied());
                }
            }
        },
    }
}

/// Renders a bounded, plain-text unified diff preview of the accepted hunks
/// and files in `selection` for `--dry-run --json` confirmation modals.
pub fn render_selection_diff_preview(selection: &HunkSelection) -> String {
    let mut out = String::new();
    let mut line_count = 0usize;
    let style = Style::plain();

    for file in &selection.files {
        match file {
            SelectedFile::TextHunks { path, accepted, .. } if !accepted.is_empty() => {
                let path_display = escape(path);
                let _ = writeln!(out, "--- a/{path_display}");
                let _ = writeln!(out, "+++ b/{path_display}");
                line_count = line_count.saturating_add(2);
                for hunk in accepted {
                    let mut rendered = String::new();
                    render_hunk_styled(&mut rendered, hunk, None, style);
                    for line in rendered.lines() {
                        if line_count >= MAX_PREVIEW_LINES {
                            out.push_str("... (preview truncated)\n");
                            return out;
                        }
                        out.push_str(line);
                        out.push('\n');
                        line_count = line_count.saturating_add(1);
                    }
                }
            }
            SelectedFile::WholeFile {
                path,
                before,
                after,
                accepted: true,
            } => {
                if line_count >= MAX_PREVIEW_LINES {
                    out.push_str("... (preview truncated)\n");
                    return out;
                }
                let path_display = escape(path);
                let action = match (before, after) {
                    (None, Some(_)) => "new file",
                    (Some(_), None) => "deleted file",
                    _ => "modified file",
                };
                let _ = writeln!(out, "[{action}] {path_display}");
                line_count = line_count.saturating_add(1);
            }
            _ => {}
        }
    }
    out
}

/// Validates `expected_tree`, builds diff candidates between `base_tree` and
/// `target_tree`, and applies non-interactive `--hunk` specifications.
#[allow(clippy::too_many_arguments)]
pub fn select_tree_hunks(
    store: &dyn ObjectStore,
    base_tree: &ObjectId,
    target_tree: &ObjectId,
    include: &[Vec<u8>],
    folding: NameFolding,
    raw_specs: &[String],
    expected_tree: Option<&str>,
    empty_msg: &str,
) -> Result<HunkSelection, CliError> {
    validate_expected_tree(target_tree, expected_tree)?;
    let specs = parse_hunk_specs(raw_specs)?;
    let candidates = build_candidates(store, base_tree, target_tree, include, folding)?;
    let selection = select_hunks_non_interactive(&candidates, &specs, folding)?;
    if !selection.has_accepted() {
        return Err(CliError::Integrate(empty_msg.to_owned()));
    }
    Ok(selection)
}

/// Materializes `(selected_tree, remaining_tree, all_selected)` for a
/// [`HunkSelection`] between `base_tree` and `target_tree`.
#[allow(clippy::too_many_arguments)]
pub fn materialize_selection_split(
    cache: &mut TreeCache<'_>,
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    base_tree: &ObjectId,
    target_tree: &ObjectId,
    selection: &HunkSelection,
    empty_msg: &str,
) -> Result<(ObjectId, ObjectId, bool), CliError> {
    let selected = materialize_selected_tree(cache, store, hash_alg, base_tree, selection)?;
    if selected == *base_tree {
        return Err(CliError::Integrate(empty_msg.to_owned()));
    }
    let remaining = materialize_remaining_tree(cache, store, hash_alg, target_tree, selection)?;
    let drop_source = remaining == *base_tree;
    Ok((selected, remaining, drop_source))
}

/// Non-interactively selects hunks, optionally renders a dry-run preview diff,
/// and materializes `(selected_tree, remaining_tree, all_selected, preview_diff)`.
#[allow(clippy::too_many_arguments)]
pub fn select_and_split_tree_hunks(
    cache: &mut TreeCache<'_>,
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    base_tree: &ObjectId,
    target_tree: &ObjectId,
    include: &[Vec<u8>],
    folding: NameFolding,
    raw_specs: &[String],
    expected_tree: Option<&str>,
    dry_run: bool,
    empty_msg: &str,
) -> Result<(ObjectId, ObjectId, bool, Option<String>), CliError> {
    let selection = select_tree_hunks(
        store,
        base_tree,
        target_tree,
        include,
        folding,
        raw_specs,
        expected_tree,
        empty_msg,
    )?;
    let preview = dry_run.then(|| render_selection_diff_preview(&selection));
    let (selected, remaining, drop_source) = materialize_selection_split(
        cache,
        store,
        hash_alg,
        base_tree,
        target_tree,
        &selection,
        empty_msg,
    )?;
    Ok((selected, remaining, drop_source, preview))
}
