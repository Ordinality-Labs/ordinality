//! Single-hunk conflict resolution (`ord resolve --take <side> --hunk <N>`) and
//! on-disk hunk inspection helpers for `ord resolve --show --json`.

use std::fs;
use std::io;
use std::path::PathBuf;

use pqvcs_kernel::history::MultiConflict;

use crate::display::escape;
use crate::error::CliError;
use crate::repo::{LockMode, Repo};
use crate::wc::conflict;
use crate::wc::state::WcState;
use pqvcs_cli_core::wc::conflict::hunks as conflict_hunks;

use super::super::save::{paths_for_repo, write_stdout};
use super::super::RunContext;
use super::tree_lookup::{open_tree_cache, resolve_conflict_path_in_tree};
use super::{
    apply_resolution, disk_path, dry_run, is_conflict_modified_on_disk, json_output, load_conflict,
    load_target_revision, ConflictSideArg, Entry, ResolutionMode, ResolveArgs, TargetRevision,
    PREVIEW_CONTEXT_LINES,
};

pub(super) fn dispatch_take(
    args: &ResolveArgs,
    ctx: &RunContext,
    rev_expr: Option<&str>,
    side: ConflictSideArg,
) -> Result<(), CliError> {
    if let Some(hunk_index) = args.hunk {
        return apply_hunk_resolution(
            ctx,
            rev_expr,
            args.force,
            args.all,
            &args.paths,
            side,
            hunk_index,
            args.dry_run,
            ctx.is_json(),
        );
    }
    if args.dry_run {
        return dry_run::apply_resolution_dry_run(
            ctx,
            rev_expr,
            args.force,
            args.all,
            &args.paths,
            ResolutionMode::Take(side),
            ctx.is_json(),
        );
    }
    apply_resolution(
        ctx,
        rev_expr,
        args.force,
        args.all,
        &args.paths,
        ResolutionMode::Take(side),
        ctx.is_json(),
    )
}

pub(super) fn side_arg_to_hunk_selector(side: ConflictSideArg) -> conflict_hunks::HunkSideSelector {
    match side {
        ConflictSideArg::Current => conflict_hunks::HunkSideSelector::Current,
        ConflictSideArg::After => conflict_hunks::HunkSideSelector::Base,
        ConflictSideArg::Before => conflict_hunks::HunkSideSelector::Other,
        ConflictSideArg::AddIndex(idx) => conflict_hunks::HunkSideSelector::AddIndex(idx),
        ConflictSideArg::BaseIndex(idx) => conflict_hunks::HunkSideSelector::BaseIndex(idx),
        ConflictSideArg::Both => conflict_hunks::HunkSideSelector::Both,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_hunk_resolution(
    ctx: &RunContext,
    rev_expr: Option<&str>,
    force: bool,
    all: bool,
    raw_paths: &[PathBuf],
    side_arg: ConflictSideArg,
    hunk_index: usize,
    dry_run: bool,
    as_json: bool,
) -> Result<(), CliError> {
    if rev_expr.is_some() {
        return Err(CliError::Resolve(
            "--hunk only applies to the working copy (@); omit -r to resolve a single hunk in the working copy"
                .to_owned(),
        ));
    }
    if all {
        return Err(CliError::Resolve(
            "--hunk cannot be combined with --all; specify a single conflicted path".to_owned(),
        ));
    }
    if raw_paths.len() != 1 {
        return Err(CliError::Resolve(
            "--take --hunk requires exactly one conflicted path".to_owned(),
        ));
    }
    if hunk_index == 0 {
        return Err(CliError::Resolve(
            "--hunk is 1-based and must be at least 1".to_owned(),
        ));
    }

    let lock_mode = if dry_run {
        LockMode::Read
    } else {
        LockMode::Write
    };
    let repo = ctx.open_repo(lock_mode)?;
    super::super::undo::refuse_git_in_progress(&repo, force)?;
    let idx = super::super::open_index_read_only(&repo)?;
    let paths = paths_for_repo(&repo, ctx.work_dir(), raw_paths)?;
    let Some(req_path) = paths.first() else {
        return Err(CliError::Resolve(
            "--take --hunk requires exactly one conflicted path".to_owned(),
        ));
    };

    let target = load_target_revision(&repo, &idx, None)?;
    let mut cache = open_tree_cache(&repo, repo.store());
    let (resolved, entry) = resolve_conflict_path_in_tree(
        &mut cache,
        &target.change.tree,
        req_path,
        repo.config().name_folding(),
    )?;
    let conflict = load_conflict(&repo, &entry.target)?;
    let kind = conflict::classify_multi(repo.store(), &conflict)?;
    if !kind.is_text() {
        return Err(CliError::Resolve(format!(
            "cannot resolve hunk {hunk_index} of {}: --hunk only supports text conflicts (got {})",
            escape(&resolved),
            kind.as_str(),
        )));
    }

    let abs = disk_path(repo.root(), &resolved)?;
    let disk_bytes = read_regular_conflict_file(&abs, &resolved, hunk_index)?;
    let replacement = conflict_hunks::replace_conflict_hunk(
        &disk_bytes,
        hunk_index,
        side_arg_to_hunk_selector(side_arg),
    )
    .map_err(|err| format_hunk_error(hunk_index, &resolved, err))?;

    if !dry_run {
        fs::write(&abs, &replacement.bytes).map_err(|source| CliError::Io {
            path: abs.clone(),
            source,
        })?;
    }

    let side_label = side_arg.label_for_origin(conflict.origin);
    let action = format!("took {side_label} (hunk {hunk_index})");
    let ready_to_mark_resolved =
        replacement.remaining_hunks == 0 && !replacement.has_remaining_markers;

    if as_json {
        let out = json_output::format_hunk_apply_json(
            dry_run,
            &target.rev_id,
            &resolved,
            &action,
            hunk_index,
            replacement.remaining_hunks,
            ready_to_mark_resolved,
        );
        return write_stdout(ctx, &out);
    }

    let style = ctx.presentation().style();
    let rem = replacement.remaining_hunks;
    let word = if rem == 1 { "hunk" } else { "hunks" };
    let escaped = escape(&resolved);
    let mut text = if dry_run {
        format!(
            "would resolve hunk {hunk_index} of {escaped} (took {side_label}; {rem} {word} remaining)\n"
        )
    } else {
        format!(
            "{} hunk {hunk_index} of {} {}\n",
            style.ok("resolved"),
            style.path(&escaped),
            style.dim(&format!("(took {side_label}; {rem} {word} remaining)")),
        )
    };
    if !dry_run && ready_to_mark_resolved {
        text.push_str(&format!(
            "{} all conflict markers cleared; run 'ord resolve --mark-resolved -- {escaped}' to mark the file resolved\n",
            style.dim("hint:"),
        ));
    }
    write_stdout(ctx, &text)
}

pub(super) fn format_hunk_error(
    hunk_index: usize,
    resolved: &[u8],
    err: conflict_hunks::HunkError,
) -> CliError {
    let escaped = escape(resolved);
    match err {
        conflict_hunks::HunkError::HunkOutOfRange {
            requested,
            available: 0,
        } if requested > 0 => CliError::Resolve(format!(
            "cannot resolve hunk {hunk_index} of {escaped}: hunk {requested} is out of range: no conflict hunks remain on disk; refresh or run 'ord resolve --mark-resolved -- {escaped}'"
        )),
        other => CliError::Resolve(format!(
            "cannot resolve hunk {hunk_index} of {escaped}: {other}"
        )),
    }
}

pub(super) fn read_regular_conflict_file(
    abs: &std::path::Path,
    rel_path: &[u8],
    hunk_index: usize,
) -> Result<Vec<u8>, CliError> {
    let meta = match fs::symlink_metadata(abs) {
        Ok(meta) => meta,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Err(CliError::Resolve(format!(
                "cannot resolve hunk {hunk_index} of {}: file does not exist on disk",
                escape(rel_path)
            )));
        }
        Err(source) => {
            return Err(CliError::Io {
                path: abs.to_path_buf(),
                source,
            });
        }
    };
    if !meta.file_type().is_file() {
        return Err(CliError::Resolve(format!(
            "cannot resolve hunk {hunk_index} of {}: --hunk only supports regular text files on disk",
            escape(rel_path)
        )));
    }
    fs::read(abs).map_err(|source| CliError::Io {
        path: abs.to_path_buf(),
        source,
    })
}

/// Loads authoritative parsed hunks and optional on-disk preview for `ord resolve --show`.
pub(super) fn load_conflict_hunks_for_show(
    repo: &Repo,
    is_wc: bool,
    path: &[u8],
    conflict: &MultiConflict,
    summary: &conflict::ConflictSummary,
    modified_on_disk: bool,
) -> Result<(Vec<conflict_hunks::ParsedConflictHunk>, Option<String>), CliError> {
    if !summary.kind.is_text() {
        return Ok((Vec::new(), None));
    }
    if is_wc {
        let abs = disk_path(repo.root(), path)?;
        if let Ok(meta) = fs::symlink_metadata(&abs)
            && meta.file_type().is_file()
            && let Ok(bytes) = fs::read(&abs)
        {
            let hunks = conflict_hunks::parse_conflict_hunks(&bytes).unwrap_or_default();
            let preview = if modified_on_disk {
                conflict_hunks::format_bounded_on_disk_preview(&bytes, PREVIEW_CONTEXT_LINES)
            } else {
                None
            };
            return Ok((hunks, preview));
        }
    }
    let rendered = conflict::render_multi(repo.store(), conflict)?.unwrap_or_default();
    let hunks = conflict_hunks::parse_conflict_hunks(&rendered).unwrap_or_default();
    Ok((hunks, None))
}

pub(super) fn show_conflicts_json(
    repo: &Repo,
    ctx: &RunContext,
    target: &TargetRevision,
    target_entries: &[(Vec<u8>, Entry)],
) -> Result<(), CliError> {
    let wc_state = if target.is_wc {
        Some(WcState::load(repo)?)
    } else {
        None
    };
    let mut items = Vec::with_capacity(target_entries.len());
    for (path, entry) in target_entries {
        let conflict = load_conflict(repo, &entry.target)?;
        let summary = conflict::summarize_multi(repo.store(), &conflict)?;
        let modified = match &wc_state {
            Some(state) => is_conflict_modified_on_disk(repo, state, path, &conflict)?,
            None => false,
        };
        let (hunks, disk_preview) =
            load_conflict_hunks_for_show(repo, target.is_wc, path, &conflict, &summary, modified)?;
        let preview = match disk_preview {
            Some(p) => p,
            None => conflict::render_preview_multi(repo.store(), &conflict, PREVIEW_CONTEXT_LINES)?,
        };
        items.push((path.clone(), summary, modified, preview, hunks));
    }
    let out = json_output::format_show_json(&target.rev_id, target.is_wc, &items);
    write_stdout(ctx, &out)
}
