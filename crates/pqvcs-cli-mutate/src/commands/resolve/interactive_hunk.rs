//! Interactive hunk-by-hunk stepping sub-workflow for `ord resolve`.

use std::fs;
use std::io::{BufRead, Write};

use pqvcs_kernel::hash::ObjectId;

use crate::display::escape;
use crate::error::CliError;
use crate::repo::LockMode;
use crate::wc::conflict;
use pqvcs_cli_core::wc::conflict::hunks as conflict_hunks;

use super::super::RunContext;
use super::hunk::{read_regular_conflict_file, side_arg_to_hunk_selector};
use super::interactive::{
    commit_wizard_resolution, parse_wizard_side, style_preview, verify_expected_conflict, write_out,
};
use super::tree_lookup::open_tree_cache;
use super::{
    disk_path, load_working_copy, render_resolved, ConflictOrigin, ResolutionMode,
    PREVIEW_CONTEXT_LINES,
};

pub(super) enum HunkStepOutcome {
    ResolvedFile(ObjectId),
    BackToFileMenu,
    Quit,
}

fn hunk_prompt(
    hunk: &conflict_hunks::ParsedConflictHunk,
    total_hunks: usize,
    origin: ConflictOrigin,
) -> String {
    let idx = hunk.index;
    match hunk.kind {
        conflict_hunks::ConflictBlockKind::StackedMulti => {
            let sides = hunk.available_sides.join(", ");
            format!("Hunk {idx}/{total_hunks} [{sides}, n=next, f=file-menu, q=quit]: ")
        }
        conflict_hunks::ConflictBlockKind::UndoRun => {
            let has_base = hunk.available_sides.iter().any(|s| s == "after");
            if has_base {
                format!(
                    "Hunk {idx}/{total_hunks} [c=current, a=after, t=before, n=next, f=file-menu, q=quit]: "
                )
            } else {
                format!(
                    "Hunk {idx}/{total_hunks} [c=current, t=before, n=next, f=file-menu, q=quit]: "
                )
            }
        }
        conflict_hunks::ConflictBlockKind::Merge | conflict_hunks::ConflictBlockKind::Rebase => {
            let _ = origin;
            let has_base = hunk.available_sides.iter().any(|s| s == "base");
            if has_base {
                format!(
                    "Hunk {idx}/{total_hunks} [o=ours, b=base, t=theirs, n=next, f=file-menu, q=quit]: "
                )
            } else {
                format!(
                    "Hunk {idx}/{total_hunks} [o=ours, t=theirs, n=next, f=file-menu, q=quit]: "
                )
            }
        }
    }
}

pub(super) fn count_disk_hunks(ctx: &RunContext, path: &[u8]) -> Result<usize, CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let abs = disk_path(repo.root(), path)?;
    let Ok(meta) = fs::symlink_metadata(&abs) else {
        return Ok(0);
    };
    if !meta.file_type().is_file() {
        return Ok(0);
    }
    let Ok(bytes) = fs::read(&abs) else {
        return Ok(0);
    };
    Ok(conflict_hunks::parse_conflict_hunks(&bytes)
        .map(|h| h.len())
        .unwrap_or(0))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_hunk_stepper(
    ctx: &RunContext,
    force: bool,
    current_rev_id: &ObjectId,
    path: &[u8],
    expected_conflict_id: &ObjectId,
    summary: &conflict::ConflictSummary,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> Result<HunkStepOutcome, CliError> {
    let style = ctx.presentation().style();
    let mut current_hunk = 1usize;

    loop {
        let (bytes, hunks) = {
            let repo = ctx.open_repo(LockMode::Read)?;
            let idx = super::super::open_index_read_only(&repo)?;
            let wc = load_working_copy(&repo, &idx)?;
            let mut cache = open_tree_cache(&repo, repo.store());
            let _ =
                verify_expected_conflict(&mut cache, &wc.change.tree, path, expected_conflict_id)?;
            let abs = disk_path(repo.root(), path)?;
            let bytes = read_regular_conflict_file(&abs, path, current_hunk)?;
            let hunks = conflict_hunks::parse_conflict_hunks(&bytes).map_err(|err| {
                CliError::Resolve(format!("cannot inspect hunks of {}: {err}", escape(path)))
            })?;
            (bytes, hunks)
        };

        if hunks.is_empty() {
            return offer_mark_resolved(
                ctx,
                force,
                current_rev_id,
                path,
                expected_conflict_id,
                input,
                output,
            );
        }

        if current_hunk > hunks.len() {
            current_hunk = 1;
        }
        let Some(hunk) = hunks.get(current_hunk.saturating_sub(1)) else {
            return Ok(HunkStepOutcome::BackToFileMenu);
        };

        let plain =
            conflict_hunks::format_bounded_hunk_preview(&bytes, hunk.index, PREVIEW_CONTEXT_LINES)
                .map_err(|err| CliError::Resolve(err.to_string()))?;
        write_out(output, &style_preview(&plain, style))?;

        let prompt = hunk_prompt(hunk, hunks.len(), summary.origin);
        write_out(output, &prompt)?;

        let mut line = String::new();
        let read_bytes = input.read_line(&mut line).map_err(|source| CliError::Io {
            path: std::path::PathBuf::from("<standard input>"),
            source,
        })?;
        if read_bytes == 0 {
            return Ok(HunkStepOutcome::Quit);
        }

        let choice = line.trim().to_ascii_lowercase();
        match choice.as_str() {
            "n" | "next" | "s" | "skip" => {
                current_hunk = if current_hunk >= hunks.len() {
                    1
                } else {
                    current_hunk.saturating_add(1)
                };
            }
            "f" | "file" | "back" => {
                return Ok(HunkStepOutcome::BackToFileMenu);
            }
            "q" | "quit" => {
                return Ok(HunkStepOutcome::Quit);
            }
            other => {
                if let Some(side_arg) = parse_wizard_side(other) {
                    let apply_result = apply_single_disk_hunk(
                        ctx,
                        force,
                        path,
                        expected_conflict_id,
                        hunk.index,
                        side_arg,
                    );
                    match apply_result {
                        Ok(replacement) => {
                            let rem = replacement.remaining_hunks;
                            let word = if rem == 1 { "hunk" } else { "hunks" };
                            let side_label = side_arg.label_for_origin(summary.origin);
                            write_out(
                                output,
                                &format!(
                                    "{} hunk {} of {} {}\n",
                                    style.ok("resolved"),
                                    hunk.index,
                                    style.path(&escape(path)),
                                    style.dim(&format!(
                                        "(took {side_label}; {rem} {word} remaining)"
                                    )),
                                ),
                            )?;
                            if rem == 0 && !replacement.has_remaining_markers {
                                return offer_mark_resolved(
                                    ctx,
                                    force,
                                    current_rev_id,
                                    path,
                                    expected_conflict_id,
                                    input,
                                    output,
                                );
                            }
                            if current_hunk > rem {
                                current_hunk = rem.max(1);
                            }
                        }
                        Err(err) => {
                            write_out(output, &format!("{} {err}\n", style.conflict("error:")))?;
                        }
                    }
                } else {
                    write_out(
                        output,
                        "unrecognized hunk action; choose a side, n (next), f (file-menu), or q (quit)\n",
                    )?;
                }
            }
        }
    }
}

fn apply_single_disk_hunk(
    ctx: &RunContext,
    force: bool,
    path: &[u8],
    expected_conflict_id: &ObjectId,
    hunk_index: usize,
    side_arg: super::ConflictSideArg,
) -> Result<conflict_hunks::HunkReplacement, CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    super::super::undo::refuse_git_in_progress(&repo, force)?;
    let idx = super::super::open_index_read_only(&repo)?;
    let wc = load_working_copy(&repo, &idx)?;
    let mut cache = open_tree_cache(&repo, repo.store());
    let _ = verify_expected_conflict(&mut cache, &wc.change.tree, path, expected_conflict_id)?;
    let abs = disk_path(repo.root(), path)?;
    let disk_bytes = read_regular_conflict_file(&abs, path, hunk_index)?;
    let replacement = conflict_hunks::replace_conflict_hunk(
        &disk_bytes,
        hunk_index,
        side_arg_to_hunk_selector(side_arg),
    )
    .map_err(|err| {
        CliError::Resolve(format!(
            "cannot resolve hunk {hunk_index} of {}: {err}",
            escape(path)
        ))
    })?;
    fs::write(&abs, &replacement.bytes).map_err(|source| CliError::Io { path: abs, source })?;
    Ok(replacement)
}

fn offer_mark_resolved(
    ctx: &RunContext,
    force: bool,
    current_rev_id: &ObjectId,
    path: &[u8],
    expected_conflict_id: &ObjectId,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> Result<HunkStepOutcome, CliError> {
    let style = ctx.presentation().style();
    write_out(
        output,
        &format!(
            "All conflict hunks cleared in {}. Mark file resolved? [y/n]: ",
            escape(path)
        ),
    )?;
    let mut line = String::new();
    let read_bytes = input.read_line(&mut line).map_err(|source| CliError::Io {
        path: std::path::PathBuf::from("<standard input>"),
        source,
    })?;
    if read_bytes == 0 {
        return Ok(HunkStepOutcome::Quit);
    }
    let answer = line.trim().to_ascii_lowercase();
    if matches!(answer.as_str(), "y" | "yes") {
        let (how, new_rev, report) = commit_wizard_resolution(
            ctx,
            force,
            current_rev_id,
            true,
            path,
            expected_conflict_id,
            ResolutionMode::MarkResolved {
                allow_markers: false,
            },
        )?;
        let rendered = render_resolved(&[(path.to_vec(), how)], report.as_ref(), style);
        write_out(output, &rendered)?;
        return Ok(HunkStepOutcome::ResolvedFile(new_rev));
    }
    Ok(HunkStepOutcome::BackToFileMenu)
}
