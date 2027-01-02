//! File-mode resolution and validation helpers for `ord resolve --tool`.

use std::path::PathBuf;

use pqvcs_cli_core::helpers::{classify_metadata, FsEntryKind};
use pqvcs_cli_core::wc::conflict;
use pqvcs_cli_core::wc::file_kind::{self, ConflictSideKinds};
use pqvcs_kernel::history::{EntryKind, MultiConflict};
use pqvcs_kernel::store::ObjectStore;

use crate::display::{escape, shell_quote};
use crate::error::CliError;
use crate::prefs::{LayeredPreferences, PrefKey};
use crate::repo::Repo;

use super::{disk_path, mergetool, symlink_metadata_checked};

/// Disambiguates `ord resolve --tool <path>` from `ord resolve --tool <TOOL> <path>`.
pub(super) fn disambiguate_tool_arg<'a>(
    raw_tool: &'a str,
    all: bool,
    paths: &[PathBuf],
) -> (Option<&'a str>, Vec<PathBuf>) {
    let trimmed = raw_tool.trim();
    if trimmed.is_empty() {
        return (None, paths.to_vec());
    }
    if !all && paths.is_empty() && !mergetool::is_valid_tool_selector(trimmed) {
        return (None, vec![PathBuf::from(raw_tool)]);
    }
    (Some(trimmed), paths.to_vec())
}

pub(super) fn resolve_configured_tool(
    repo: &Repo,
    explicit_tool: Option<&str>,
    preloaded_prefs: Option<&LayeredPreferences>,
) -> Result<(String, Option<String>), CliError> {
    let owned_prefs;
    let prefs = match preloaded_prefs {
        Some(prefs) => prefs,
        None => {
            owned_prefs = LayeredPreferences::load(Some(repo.dir()))?;
            &owned_prefs
        }
    };
    let configured_cmd = prefs
        .configured_get(&PrefKey::MergeToolCmd)
        .map(|(v, _)| v.to_owned());

    if let Some(name) = explicit_tool.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok((name.to_owned(), configured_cmd));
    }

    if let Some(name) = repo
        .config()
        .mergetool
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok((name.to_owned(), configured_cmd));
    }

    let env_template = crate::env::var(mergetool::MERGETOOL_ENV)
        .ok()
        .filter(|s| !s.trim().is_empty());
    if env_template.is_some() {
        return Ok(("env".to_owned(), configured_cmd));
    }

    if let Some((tool, _)) = prefs.configured_get(&PrefKey::MergeTool) {
        return Ok((tool.to_owned(), configured_cmd));
    }

    if configured_cmd.is_some() {
        return Ok(("custom".to_owned(), configured_cmd));
    }

    let tool = mergetool::resolve_tool_name(None, None, None)?;
    Ok((tool, configured_cmd))
}

fn merge_three_way_file_mode(conflict: &MultiConflict) -> Option<EntryKind> {
    if let ([base], [ours, theirs]) = (conflict.bases.as_slice(), conflict.adds.as_slice())
        && let (
            Some(b @ (EntryKind::File | EntryKind::Executable)),
            Some(o @ (EntryKind::File | EntryKind::Executable)),
            Some(t @ (EntryKind::File | EntryKind::Executable)),
        ) = (base.kind, ours.kind, theirs.kind)
    {
        return if o == t || t == b {
            Some(o)
        } else if o == b {
            Some(t)
        } else {
            None
        };
    }
    let mut present = conflict
        .adds
        .iter()
        .chain(conflict.bases.iter())
        .filter_map(|s| s.kind)
        .filter(|k| matches!(k, EntryKind::File | EntryKind::Executable));
    let first = present.next()?;
    if present.all(|k| k == first) {
        Some(first)
    } else {
        None
    }
}

pub(super) fn resolve_tool_entry_kind(
    repo: &Repo,
    is_wc: bool,
    path: &[u8],
    conflict: &MultiConflict,
) -> Result<EntryKind, CliError> {
    if let Some(merged) = merge_three_way_file_mode(conflict) {
        return Ok(merged);
    }
    if is_wc {
        let abs = disk_path(repo.root(), path)?;
        if let Some(meta) = symlink_metadata_checked(repo.root(), &abs)?
            && cfg!(unix)
            && classify_metadata(&meta) == FsEntryKind::RealFile
        {
            return Ok(file_kind::classify_regular_file(
                &meta,
                ConflictSideKinds::from_multi_conflict(conflict).preferred_kind(),
            ));
        }
    }
    Ok(file_kind::classify_regular_file_for_platform(
        false,
        false,
        ConflictSideKinds::from_multi_conflict(conflict).preferred_kind(),
    ))
}

pub(super) fn validate_tool_conflict(
    store: &dyn ObjectStore,
    path: &[u8],
    conflict: &MultiConflict,
) -> Result<(), CliError> {
    let escaped = escape(path);
    let quoted = shell_quote(&escaped);
    let kind = conflict::classify_multi(store, conflict)?;
    if !kind.is_text() {
        return Err(CliError::Resolve(format!(
            "cannot launch merge tool for {} conflict at {escaped}; use `ord resolve --take <side> {quoted}` or `ord resolve --extract <dest> --side <side> {quoted}` instead",
            kind.as_str(),
        )));
    }
    let has_non_file_side = conflict
        .bases
        .iter()
        .chain(conflict.adds.iter())
        .filter_map(|s| s.kind)
        .any(|k| !matches!(k, EntryKind::File | EntryKind::Executable));
    if has_non_file_side {
        return Err(CliError::Resolve(format!(
            "cannot launch merge tool for non-file conflict at {escaped}; use `ord resolve --take <side> {quoted}` or `ord resolve --extract <dest> --side <side> {quoted}` instead",
        )));
    }
    if conflict::is_mode_only_conflict(store, conflict)? {
        return Err(CliError::Resolve(format!(
            "cannot launch merge tool for mode-only conflict at {escaped}: text merges cleanly and only file modes differ; use `ord resolve --take <side> {quoted}` instead",
        )));
    }
    Ok(())
}

pub(super) fn write_partial_summary(
    ctx: &super::RunContext,
    summary: &str,
    err: CliError,
) -> CliError {
    write_partial_summary_or_err(summary, err, |text| super::write_stdout(ctx, text))
}

pub(super) fn write_partial_summary_or_err(
    summary: &str,
    err: CliError,
    write: impl FnOnce(&str) -> Result<(), CliError>,
) -> CliError {
    match write(summary) {
        Ok(()) => err,
        Err(io_err) => io_err,
    }
}

pub(super) fn run_wizard_mergetool(
    ctx: &super::RunContext,
    force: bool,
    target_rev: &pqvcs_kernel::hash::ObjectId,
    is_wc: bool,
    path: &[u8],
    expected_conflict_id: &pqvcs_kernel::hash::ObjectId,
) -> Result<super::interactive::ops::WizardCommitOutcome, CliError> {
    let key_store;
    let (tool, configured_cmd, verified_key_store) = {
        let repo = ctx.open_repo(super::LockMode::Read)?;
        let (tool, configured_cmd) = resolve_configured_tool(&repo, None, None)?;
        mergetool::validate_tool(&tool, configured_cmd.as_deref())?;
        key_store = crate::keys::device_key_store()?;
        let verified_key_store =
            crate::keys::ensure_key_store_outside_repo(repo.root(), &key_store)?;
        (tool, configured_cmd, verified_key_store)
    };
    let prepared = super::prepare_tool_file(ctx, target_rev, is_wc, path)?;
    if &prepared.conflict_id != expected_conflict_id {
        return Err(CliError::Resolve(format!(
            "cannot launch merge tool for {}: conflict changed while waiting for input; run 'ord resolve --list' and retry",
            escape(path)
        )));
    }
    let merged_bytes = mergetool::run_merge_tool(
        &tool,
        configured_cmd.as_deref(),
        path,
        &prepared.base_bytes,
        &prepared.current_bytes,
        &prepared.other_bytes,
        &prepared.initial_output,
    )?;
    let (pre_view_id, pre_rev_id) = {
        let repo = ctx.open_repo(super::LockMode::Read)?;
        let idx = crate::commands::open_index_read_only(&repo)?;
        let view_id =
            idx.current_view()
                .cloned()
                .ok_or(pqvcs_kernel::KernelError::InvalidParams(
                    "resolve needs the init operation first",
                ))?;
        let target = if is_wc {
            super::load_target_revision(&repo, &idx, None)?
        } else {
            super::load_revision_by_id(&repo, &idx, target_rev)?
        };
        (view_id, target.rev_id)
    };
    let (new_rev, checkout_report, _auto_resolved) = super::commit_tool_resolution(
        ctx,
        force,
        &verified_key_store,
        target_rev,
        is_wc,
        path,
        expected_conflict_id,
        prepared.resolved_kind,
        &merged_bytes,
    )?;
    let post_view_id = {
        let repo = ctx.open_repo(super::LockMode::Read)?;
        let idx = crate::commands::open_index_read_only(&repo)?;
        idx.current_view()
            .cloned()
            .ok_or(pqvcs_kernel::KernelError::InvalidParams(
                "resolve needs the init operation first",
            ))?
    };
    Ok(super::interactive::ops::WizardCommitOutcome {
        how: format!("merged with {}", escape(tool.as_bytes())),
        new_rev,
        pre_rev_id,
        pre_view_id,
        post_view_id,
        report: checkout_report,
    })
}
