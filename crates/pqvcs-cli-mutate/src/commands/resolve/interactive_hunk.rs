//! Interactive hunk-by-hunk stepping sub-workflow for `ord resolve`.

use std::io::{BufRead, Write};

use pqvcs_kernel::hash::ObjectId;

use crate::display::escape;
use crate::error::CliError;
use crate::repo::LockMode;
use crate::term::Style;
use crate::wc::conflict;
use pqvcs_cli_core::helpers::{classify_metadata, FsEntryKind};
use pqvcs_cli_core::wc::conflict::hunks as conflict_hunks;

use super::super::editor;
use super::super::RunContext;
use super::hunk::{format_hunk_error, read_regular_conflict_file, side_arg_to_hunk_selector};
use super::interactive::ops::{commit_wizard_resolution, WizardCommitOutcome};
use super::interactive::{is_conflict_changed_error, parse_wizard_side, write_out};
use super::preview_style::style_preview_for_path;
mod ui;

use super::tree_lookup::{open_tree_cache, verify_expected_conflict};
use super::{
    disk_path, load_working_copy, read_regular_file_nofollow, render_resolved,
    symlink_metadata_checked, write_regular_file_nofollow, RegularFileRead, ResolutionMode,
    PREVIEW_CONTEXT_LINES,
};
pub(super) use ui::format_prompt;
#[cfg(test)]
pub(super) use ui::{
    format_hunk_diff_preview as test_format_hunk_diff_preview, format_mark_resolved_prompt,
    format_mark_resolved_prompt_with_undo as test_format_mark_resolved_prompt_with_undo,
    hunk_prompt, HunkUndoStack as TestHunkUndoStack,
};
use ui::{
    format_hunk_diff_preview, format_mark_resolved_prompt_with_undo, hunk_prompt_with_state,
    HunkUndoStack,
};

pub(super) enum HunkStepOutcome {
    ResolvedFile(Box<WizardCommitOutcome>),
    BackToFileMenu,
    Quit,
}

enum MarkResolvedChoice {
    Outcome(HunkStepOutcome),
    Undo,
}

#[derive(Debug)]
pub(super) struct EditorEditOutcome {
    pre_bytes: Vec<u8>,
    changed: bool,
    remaining_hunks: usize,
}

pub(super) fn count_disk_hunks(ctx: &RunContext, path: &[u8]) -> Result<usize, CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let abs = disk_path(repo.root(), path)?;
    let RegularFileRead::Bytes(bytes) = read_regular_file_nofollow(repo.root(), &abs)? else {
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
    let mut show_diff = false;
    let mut undo_stack = HunkUndoStack::new();

    loop {
        let (bytes, hunks) = {
            let repo = ctx.open_repo(LockMode::Read)?;
            let idx = super::super::open_index_read_only(&repo)?;
            let wc = load_working_copy(&repo, &idx)?;
            let mut cache = open_tree_cache(&repo, repo.store());
            let _ =
                verify_expected_conflict(&mut cache, &wc.change.tree, path, expected_conflict_id)?;
            let abs = disk_path(repo.root(), path)?;
            let bytes = read_regular_conflict_file(repo.root(), &abs, path, current_hunk)?;
            let hunks = conflict_hunks::parse_conflict_hunks(&bytes).map_err(|err| {
                CliError::Resolve(format!("cannot inspect hunks of {}: {err}", escape(path)))
            })?;
            (bytes, hunks)
        };

        if hunks.is_empty() {
            if let Some(outcome) = handle_all_hunks_cleared(
                ctx,
                force,
                current_rev_id,
                path,
                expected_conflict_id,
                &mut undo_stack,
                &mut current_hunk,
                input,
                output,
                style,
            )? {
                return Ok(outcome);
            }
            continue;
        }

        if current_hunk > hunks.len() {
            current_hunk = 1;
        }
        let Some(hunk) = hunks.get(current_hunk.saturating_sub(1)) else {
            return Ok(HunkStepOutcome::BackToFileMenu);
        };

        if show_diff {
            let diff_view = format_hunk_diff_preview(path, &bytes, hunk, hunks.len(), style);
            write_out(output, &diff_view)?;
        } else {
            let plain = conflict_hunks::format_bounded_hunk_preview(
                &bytes,
                hunk.index,
                PREVIEW_CONTEXT_LINES,
            )
            .map_err(|err| CliError::Resolve(err.to_string()))?;
            write_out(output, &style_preview_for_path(&plain, path, style))?;
        }

        let prompt = hunk_prompt_with_state(
            hunk,
            hunks.len(),
            summary.origin,
            show_diff,
            !undo_stack.is_empty(),
            style,
        );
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
            "d" | "diff" => {
                show_diff = !show_diff;
            }
            "u" | "undo" => {
                perform_hunk_undo(
                    ctx,
                    force,
                    path,
                    expected_conflict_id,
                    &mut undo_stack,
                    &mut current_hunk,
                    output,
                    style,
                )?;
            }
            "n" | "next" | "s" | "skip" => {
                current_hunk = if current_hunk >= hunks.len() {
                    1
                } else {
                    current_hunk.saturating_add(1)
                };
            }
            "p" | "prev" | "previous" => {
                current_hunk = if current_hunk <= 1 {
                    hunks.len()
                } else {
                    current_hunk.saturating_sub(1)
                };
            }
            "e" | "edit" => match edit_conflict_file_in_editor(ctx, path, expected_conflict_id) {
                Ok(edit) => {
                    if edit.changed {
                        undo_stack.push(edit.pre_bytes, current_hunk);
                    }
                    if edit.remaining_hunks == 0 {
                        if let Some(outcome) = handle_all_hunks_cleared(
                            ctx,
                            force,
                            current_rev_id,
                            path,
                            expected_conflict_id,
                            &mut undo_stack,
                            &mut current_hunk,
                            input,
                            output,
                            style,
                        )? {
                            return Ok(outcome);
                        }
                        continue;
                    }
                    if current_hunk > edit.remaining_hunks {
                        current_hunk = edit.remaining_hunks.max(1);
                    }
                }
                Err(err) if is_conflict_changed_error(&err) => return Err(err),
                Err(err) => {
                    write_out(output, &format!("{} {err}\n", style.conflict("error:")))?;
                }
            },
            "f" | "file" | "back" => {
                return Ok(HunkStepOutcome::BackToFileMenu);
            }
            "q" | "quit" => {
                return Ok(HunkStepOutcome::Quit);
            }
            "all" | "rest" => {
                write_out(
                    output,
                    "usage: all <side> (or rest <side>), e.g. 'all ours', 'all theirs', or 'all both'\n",
                )?;
            }
            other => {
                if let Some(rest_side) = other
                    .strip_prefix("all ")
                    .or_else(|| other.strip_prefix("rest "))
                {
                    let trimmed_side = rest_side.trim();
                    let Some(side_arg) = parse_wizard_side(trimmed_side) else {
                        write_out(
                            output,
                            &format!(
                                "unrecognized side '{}' for bulk action; choose a valid side for this conflict\n",
                                escape(trimmed_side.as_bytes()),
                            ),
                        )?;
                        continue;
                    };
                    match apply_remaining_disk_hunks(
                        ctx,
                        force,
                        path,
                        expected_conflict_id,
                        hunk.index,
                        side_arg,
                    ) {
                        Ok((prior_bytes, bulk)) => {
                            undo_stack.push(prior_bytes, current_hunk);
                            let replaced = bulk.replaced_hunks;
                            let replaced_word = if replaced == 1 { "hunk" } else { "hunks" };
                            let rem = bulk.remaining_hunks;
                            let rem_word = if rem == 1 { "hunk" } else { "hunks" };
                            let side_label = side_arg.label_for_origin(summary.origin);
                            write_out(
                                output,
                                &format!(
                                    "{} {replaced} remaining {replaced_word} of {} {}\n",
                                    style.ok("resolved"),
                                    style.path(&escape(path)),
                                    style.dim(&format!(
                                        "(took {side_label}; {rem} {rem_word} remaining)"
                                    )),
                                ),
                            )?;
                            if rem == 0 && !bulk.has_remaining_markers {
                                if let Some(outcome) = handle_all_hunks_cleared(
                                    ctx,
                                    force,
                                    current_rev_id,
                                    path,
                                    expected_conflict_id,
                                    &mut undo_stack,
                                    &mut current_hunk,
                                    input,
                                    output,
                                    style,
                                )? {
                                    return Ok(outcome);
                                }
                                continue;
                            }
                            if current_hunk > rem {
                                current_hunk = rem.max(1);
                            }
                        }
                        Err(err) if is_conflict_changed_error(&err) => return Err(err),
                        Err(err) => {
                            write_out(output, &format!("{} {err}\n", style.conflict("error:")))?;
                        }
                    }
                } else if let Some(side_arg) = parse_wizard_side(other) {
                    let apply_result = apply_single_disk_hunk(
                        ctx,
                        force,
                        path,
                        expected_conflict_id,
                        hunk.index,
                        side_arg,
                    );
                    match apply_result {
                        Ok((prior_bytes, replacement)) => {
                            undo_stack.push(prior_bytes, current_hunk);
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
                                if let Some(outcome) = handle_all_hunks_cleared(
                                    ctx,
                                    force,
                                    current_rev_id,
                                    path,
                                    expected_conflict_id,
                                    &mut undo_stack,
                                    &mut current_hunk,
                                    input,
                                    output,
                                    style,
                                )? {
                                    return Ok(outcome);
                                }
                                continue;
                            }
                            if current_hunk > rem {
                                current_hunk = rem.max(1);
                            }
                        }
                        Err(err) if is_conflict_changed_error(&err) => return Err(err),
                        Err(err) => {
                            write_out(output, &format!("{} {err}\n", style.conflict("error:")))?;
                        }
                    }
                } else {
                    write_out(
                        output,
                        "unrecognized hunk action; choose a side, k (both), all <side>, d (diff), u (undo), n (next), p (prev), e (edit), f (file-menu), or q (quit)\n",
                    )?;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_all_hunks_cleared(
    ctx: &RunContext,
    force: bool,
    current_rev_id: &ObjectId,
    path: &[u8],
    expected_conflict_id: &ObjectId,
    undo_stack: &mut HunkUndoStack,
    current_hunk: &mut usize,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    style: Style,
) -> Result<Option<HunkStepOutcome>, CliError> {
    match offer_mark_resolved_or_undo(
        ctx,
        force,
        current_rev_id,
        path,
        expected_conflict_id,
        !undo_stack.is_empty(),
        input,
        output,
    )? {
        MarkResolvedChoice::Outcome(outcome) => Ok(Some(outcome)),
        MarkResolvedChoice::Undo => {
            perform_hunk_undo(
                ctx,
                force,
                path,
                expected_conflict_id,
                undo_stack,
                current_hunk,
                output,
                style,
            )?;
            Ok(None)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn perform_hunk_undo(
    ctx: &RunContext,
    force: bool,
    path: &[u8],
    expected_conflict_id: &ObjectId,
    undo_stack: &mut HunkUndoStack,
    current_hunk: &mut usize,
    output: &mut dyn Write,
    style: Style,
) -> Result<(), CliError> {
    let Some(entry) = undo_stack.pop() else {
        write_out(output, "nothing to undo\n")?;
        return Ok(());
    };
    match restore_disk_hunk_bytes(ctx, force, path, expected_conflict_id, &entry.bytes) {
        Ok(()) => {
            *current_hunk = entry.hunk_index.max(1);
            write_out(
                output,
                &format!(
                    "{} last change in {} {}\n",
                    style.ok("undid"),
                    style.path(&escape(path)),
                    style.dim(&format!("(back to hunk {})", *current_hunk)),
                ),
            )
        }
        Err(err) if is_conflict_changed_error(&err) => Err(err),
        Err(err) => {
            undo_stack.push(entry.bytes, entry.hunk_index);
            write_out(output, &format!("{} {err}\n", style.conflict("error:")))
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
) -> Result<(Vec<u8>, conflict_hunks::HunkReplacement), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    super::super::undo::refuse_git_in_progress(&repo, force)?;
    let idx = super::super::open_index_read_only(&repo)?;
    let wc = load_working_copy(&repo, &idx)?;
    let mut cache = open_tree_cache(&repo, repo.store());
    let _ = verify_expected_conflict(&mut cache, &wc.change.tree, path, expected_conflict_id)?;
    let abs = disk_path(repo.root(), path)?;
    let disk_bytes = read_regular_conflict_file(repo.root(), &abs, path, hunk_index)?;
    let replacement = conflict_hunks::replace_conflict_hunk(
        &disk_bytes,
        hunk_index,
        side_arg_to_hunk_selector(side_arg),
    )
    .map_err(|err| format_hunk_error(hunk_index, path, err))?;
    write_regular_file_nofollow(repo.root(), &abs, &replacement.bytes)?;
    Ok((disk_bytes, replacement))
}

fn apply_remaining_disk_hunks(
    ctx: &RunContext,
    force: bool,
    path: &[u8],
    expected_conflict_id: &ObjectId,
    start_hunk_index: usize,
    side_arg: super::ConflictSideArg,
) -> Result<(Vec<u8>, conflict_hunks::BulkHunkReplacement), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    super::super::undo::refuse_git_in_progress(&repo, force)?;
    let idx = super::super::open_index_read_only(&repo)?;
    let wc = load_working_copy(&repo, &idx)?;
    let mut cache = open_tree_cache(&repo, repo.store());
    let _ = verify_expected_conflict(&mut cache, &wc.change.tree, path, expected_conflict_id)?;
    let abs = disk_path(repo.root(), path)?;
    let disk_bytes = read_regular_conflict_file(repo.root(), &abs, path, start_hunk_index)?;
    let replacement = conflict_hunks::replace_remaining_conflict_hunks(
        &disk_bytes,
        start_hunk_index,
        side_arg_to_hunk_selector(side_arg),
    )
    .map_err(|err| format_hunk_error(start_hunk_index, path, err))?;
    write_regular_file_nofollow(repo.root(), &abs, &replacement.bytes)?;
    Ok((disk_bytes, replacement))
}

fn restore_disk_hunk_bytes(
    ctx: &RunContext,
    force: bool,
    path: &[u8],
    expected_conflict_id: &ObjectId,
    prior_bytes: &[u8],
) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    super::super::undo::refuse_git_in_progress(&repo, force)?;
    let idx = super::super::open_index_read_only(&repo)?;
    let wc = load_working_copy(&repo, &idx)?;
    let mut cache = open_tree_cache(&repo, repo.store());
    let _ = verify_expected_conflict(&mut cache, &wc.change.tree, path, expected_conflict_id)?;
    let abs = disk_path(repo.root(), path)?;
    let _ = read_regular_conflict_file(repo.root(), &abs, path, 1)?;
    write_regular_file_nofollow(repo.root(), &abs, prior_bytes)?;
    Ok(())
}

/// Launches the configured editor on the working-copy conflict file without
/// holding any repository lock, then re-verifies the expected conflict ID and
/// re-parses on-disk conflict markers.
pub(super) fn edit_conflict_file_in_editor(
    ctx: &RunContext,
    path: &[u8],
    expected_conflict_id: &ObjectId,
) -> Result<EditorEditOutcome, CliError> {
    let (editor_spec, abs_path, pre_bytes) = {
        let repo = ctx.open_repo(LockMode::Read)?;
        let idx = super::super::open_index_read_only(&repo)?;
        let wc = load_working_copy(&repo, &idx)?;
        let mut cache = open_tree_cache(&repo, repo.store());
        let _ = verify_expected_conflict(&mut cache, &wc.change.tree, path, expected_conflict_id)?;
        let abs = disk_path(repo.root(), path)?;
        let Some(meta) = symlink_metadata_checked(repo.root(), &abs)? else {
            return Err(CliError::Resolve(format!(
                "cannot edit {}: file does not exist on disk",
                escape(path)
            )));
        };
        if classify_metadata(&meta) != FsEntryKind::RealFile {
            return Err(CliError::Resolve(format!(
                "cannot edit {}: only regular text files can be opened in an editor",
                escape(path)
            )));
        }
        let pre_bytes = read_regular_conflict_file(repo.root(), &abs, path, 1)?;
        let spec = editor::resolve_interactive_editor_for_repo(
            &repo,
            ctx,
            ctx.stdin_is_interactive(),
            "ord resolve --interactive",
            "pass '--side <SIDE>' or '--mark-resolved' to resolve without launching an editor",
        )?;
        (spec, abs, pre_bytes)
    };

    spawn_editor_on_file(&editor_spec, &abs_path)?;

    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::super::open_index_read_only(&repo)?;
    let wc = load_working_copy(&repo, &idx)?;
    let mut cache = open_tree_cache(&repo, repo.store());
    let _ = verify_expected_conflict(&mut cache, &wc.change.tree, path, expected_conflict_id)?;
    let bytes = read_regular_conflict_file(repo.root(), &abs_path, path, 1)?;
    let hunks = conflict_hunks::parse_conflict_hunks(&bytes).map_err(|err| {
        CliError::Resolve(format!(
            "cannot inspect hunks of {} after editing: {err}",
            escape(path)
        ))
    })?;
    let changed = bytes != pre_bytes;
    Ok(EditorEditOutcome {
        pre_bytes,
        changed,
        remaining_hunks: hunks.len(),
    })
}

fn spawn_editor_on_file(
    spec: &editor::InteractiveEditor,
    file_path: &std::path::Path,
) -> Result<(), CliError> {
    let spec = spec.command();
    let mut cmd =
        pqvcs_cli_core::executable::command_for_script(&spec.program, None).map_err(|source| {
            CliError::Editor(format!(
                "failed to launch editor '{}': {source}",
                escape(spec.program.as_encoded_bytes())
            ))
        })?;
    cmd.args(&spec.args).arg(file_path);
    let status = cmd.status().map_err(|source| {
        CliError::Editor(format!(
            "failed to launch editor '{}': {source}",
            escape(spec.program.as_encoded_bytes())
        ))
    })?;
    if !status.success() {
        let detail = match status.code() {
            Some(code) => format!("exit status {code}"),
            None => "terminated by signal".to_owned(),
        };
        return Err(CliError::Editor(format!(
            "editor '{}' failed ({detail}); aborting",
            escape(spec.program.as_encoded_bytes())
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_wizard_edit_action(
    ctx: &RunContext,
    force: bool,
    current_rev_id: &ObjectId,
    path: &[u8],
    expected_conflict_id: &ObjectId,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    style: Style,
) -> Result<HunkStepOutcome, CliError> {
    match edit_conflict_file_in_editor(ctx, path, expected_conflict_id) {
        Ok(edit) if edit.remaining_hunks == 0 => offer_mark_resolved(
            ctx,
            force,
            current_rev_id,
            path,
            expected_conflict_id,
            input,
            output,
        ),
        Ok(edit) => {
            let rem = edit.remaining_hunks;
            let word = if rem == 1 { "hunk" } else { "hunks" };
            write_out(
                output,
                &format!(
                    "{} {} {}\n",
                    style.ok("edited"),
                    style.path(&escape(path)),
                    style.dim(&format!("({rem} {word} remaining)")),
                ),
            )?;
            Ok(HunkStepOutcome::BackToFileMenu)
        }
        Err(err) if is_conflict_changed_error(&err) => Err(err),
        Err(err) => {
            write_out(output, &format!("{} {err}\n", style.conflict("error:")))?;
            Ok(HunkStepOutcome::BackToFileMenu)
        }
    }
}

pub(super) fn offer_mark_resolved(
    ctx: &RunContext,
    force: bool,
    current_rev_id: &ObjectId,
    path: &[u8],
    expected_conflict_id: &ObjectId,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> Result<HunkStepOutcome, CliError> {
    match offer_mark_resolved_or_undo(
        ctx,
        force,
        current_rev_id,
        path,
        expected_conflict_id,
        false,
        input,
        output,
    )? {
        MarkResolvedChoice::Outcome(outcome) => Ok(outcome),
        MarkResolvedChoice::Undo => Ok(HunkStepOutcome::BackToFileMenu),
    }
}

#[allow(clippy::too_many_arguments)]
fn offer_mark_resolved_or_undo(
    ctx: &RunContext,
    force: bool,
    current_rev_id: &ObjectId,
    path: &[u8],
    expected_conflict_id: &ObjectId,
    can_undo: bool,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> Result<MarkResolvedChoice, CliError> {
    let style = ctx.presentation().style();
    write_out(
        output,
        &format_mark_resolved_prompt_with_undo(path, can_undo, style),
    )?;
    let mut line = String::new();
    let read_bytes = input.read_line(&mut line).map_err(|source| CliError::Io {
        path: std::path::PathBuf::from("<standard input>"),
        source,
    })?;
    if read_bytes == 0 {
        return Ok(MarkResolvedChoice::Outcome(HunkStepOutcome::Quit));
    }
    let answer = line.trim().to_ascii_lowercase();
    if can_undo && matches!(answer.as_str(), "u" | "undo") {
        return Ok(MarkResolvedChoice::Undo);
    }
    if matches!(answer.as_str(), "y" | "yes") {
        let outcome = commit_wizard_resolution(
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
        let rendered = render_resolved(
            &[(path.to_vec(), outcome.how.clone())],
            outcome.report.as_ref(),
            style,
        );
        write_out(output, &rendered)?;
        return Ok(MarkResolvedChoice::Outcome(HunkStepOutcome::ResolvedFile(
            Box::new(outcome),
        )));
    }
    Ok(MarkResolvedChoice::Outcome(HunkStepOutcome::BackToFileMenu))
}
