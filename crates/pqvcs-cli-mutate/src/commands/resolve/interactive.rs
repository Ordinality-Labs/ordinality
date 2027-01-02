//! Interactive conflict resolution wizard and inline preview (`ord resolve`, `ord resolve --show`).

use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use crate::term::Style;

pub(super) mod ops;
mod prompt;
mod show;

use self::ops::{
    commit_wizard_bulk_resolution, commit_wizard_resolution, load_wizard_diff,
    restore_wizard_undo_view, WizardCommitOutcome, WizardUndoEntry, WizardUndoStack,
};
pub(super) use self::prompt::{
    parse_wizard_side, unrecognized_action_message_with_state, wizard_prompt_with_state,
};
#[cfg(test)]
pub(super) use self::prompt::{
    unrecognized_action_message, wizard_prompt, wizard_prompt_styled, wizard_prompt_with_options,
};
#[cfg(test)]
pub(super) use self::show::format_show_header;
pub(super) use self::show::show_conflicts;
use super::preview_style::style_preview_for_path;
use super::tree_lookup::{open_tree_cache, resolve_optional_list_conflicts};
use super::{
    conflict, escape, format_conflict_entry, is_conflict_modified_on_disk, load_conflict,
    load_revision_by_id, load_target_revision, render_conflict_list, render_resolved, CliError,
    EntryKind, LockMode, ObjectId, ResolutionMode, RunContext, WcState, PREVIEW_CONTEXT_LINES,
};

pub(super) fn resolve_interactive(
    ctx: &RunContext,
    rev_expr: Option<&str>,
    force: bool,
    raw_paths: &[PathBuf],
) -> Result<(), CliError> {
    let is_tty = ctx.stdin_is_interactive() && ctx.stdout_is_terminal();
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut output = ctx.stdout_writer();
    resolve_interactive_for_rev_in(
        ctx,
        rev_expr,
        force,
        raw_paths,
        &mut input,
        &mut output,
        is_tty,
    )
}

pub(super) fn write_out(output: &mut dyn Write, text: &str) -> Result<(), CliError> {
    output
        .write_all(text.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard output>"),
            source,
        })
}

struct WizardFileSnapshot {
    conflict_id: ObjectId,
    summary: conflict::ConflictSummary,
    modified: bool,
}

fn load_wizard_file_snapshot(
    ctx: &RunContext,
    rev_id: &ObjectId,
    is_wc: bool,
    path: &[u8],
) -> Result<Option<WizardFileSnapshot>, CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = crate::commands::open_index_read_only(&repo)?;
    let target = load_revision_by_id(&repo, &idx, rev_id)?;
    let mut cache = open_tree_cache(&repo, repo.store());
    let Some(entry) = cache
        .entry_at(&target.change.tree, path)?
        .filter(|e| e.kind == EntryKind::Conflict)
    else {
        return Ok(None);
    };
    let conflict_id = entry.target;
    let conflict = load_conflict(&repo, &conflict_id)?;
    let summary = conflict::summarize_multi(repo.store(), &conflict)?;
    let modified = if is_wc {
        let wc_state = WcState::load(&repo)?;
        is_conflict_modified_on_disk(&repo, &wc_state, path, &conflict)?
    } else {
        false
    };
    Ok(Some(WizardFileSnapshot {
        conflict_id,
        summary,
        modified,
    }))
}

fn load_wizard_preview(
    ctx: &RunContext,
    rev_id: &ObjectId,
    path: &[u8],
) -> Result<String, CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = crate::commands::open_index_read_only(&repo)?;
    let target = load_revision_by_id(&repo, &idx, rev_id)?;
    let mut cache = open_tree_cache(&repo, repo.store());
    let Some(entry) = cache
        .entry_at(&target.change.tree, path)?
        .filter(|e| e.kind == EntryKind::Conflict)
    else {
        return Ok(format!("{} is no longer conflicted\n", escape(path)));
    };
    let conflict = load_conflict(&repo, &entry.target)?;
    let plain = conflict::render_preview_multi(repo.store(), &conflict, PREVIEW_CONTEXT_LINES)?;
    Ok(style_preview_for_path(
        &plain,
        path,
        ctx.presentation().style(),
    ))
}

#[cfg(test)]
pub(super) fn resolve_interactive_in(
    ctx: &RunContext,
    force: bool,
    raw_paths: &[PathBuf],
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    is_tty: bool,
) -> Result<(), CliError> {
    resolve_interactive_for_rev_in(ctx, None, force, raw_paths, input, output, is_tty)
}

pub(super) fn resolve_interactive_for_rev_in(
    ctx: &RunContext,
    rev_expr: Option<&str>,
    force: bool,
    raw_paths: &[PathBuf],
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    is_tty: bool,
) -> Result<(), CliError> {
    if !ctx.is_interactive(is_tty) {
        let list = render_conflict_list(ctx, rev_expr, raw_paths)?;
        return write_out(output, &list);
    }

    let style = ctx.presentation().style();
    // Load the deterministic list of conflicted paths under LockMode::Read and
    // drop the repository handle before interacting with the user.
    let (mut current_rev_id, is_wc, target_paths) = {
        let repo = ctx.open_repo(LockMode::Read)?;
        let idx = crate::commands::open_index_read_only(&repo)?;
        let target = load_target_revision(&repo, &idx, rev_expr)?;
        let mut cache = open_tree_cache(&repo, repo.store());
        let target_entries = resolve_optional_list_conflicts(
            &repo,
            ctx,
            &mut cache,
            &target.change.tree,
            raw_paths,
        )?;
        if target_entries.is_empty() {
            return write_out(output, &super::format::format_no_conflicts(style));
        }
        let target_paths: Vec<Vec<u8>> = target_entries.into_iter().map(|(p, _)| p).collect();
        (target.rev_id, target.is_wc, target_paths)
    };

    let total = target_paths.len();
    let mut index = 0usize;
    let mut resolved_count = 0usize;
    let mut skipped_count = 0usize;
    let mut undo_stack = WizardUndoStack::new();

    while index < total {
        let Some(path) = target_paths.get(index) else {
            break;
        };
        let Some(snapshot) = load_wizard_file_snapshot(ctx, &current_rev_id, is_wc, path)? else {
            write_out(
                output,
                &format!("{} is already resolved; skipping\n", escape(path)),
            )?;
            index = index.saturating_add(1);
            continue;
        };

        let progress = format!("[{}/{}]", index.saturating_add(1), total);
        let header = format!(
            "{} {}",
            style.header(&progress),
            format_conflict_entry(path, &snapshot.summary, snapshot.modified, style),
        );
        write_out(output, &header)?;

        let mut offer_post_bulk_undo = false;
        loop {
            let allow_edit = is_wc && snapshot.summary.kind.is_text();
            let disk_hunks = if allow_edit {
                super::interactive_hunk::count_disk_hunks(ctx, path)?
            } else {
                0
            };
            let allow_hunks = disk_hunks > 1;
            let can_undo = !undo_stack.is_empty();
            let prompt = wizard_prompt_with_state(
                &snapshot.summary,
                is_wc,
                allow_hunks,
                allow_edit,
                can_undo,
                style,
            );
            write_out(output, &prompt)?;
            let mut line = String::new();
            let read_bytes = input.read_line(&mut line).map_err(|source| CliError::Io {
                path: PathBuf::from("<standard input>"),
                source,
            })?;
            if read_bytes == 0 {
                write_out(
                    output,
                    &format!(
                        "\n{} {resolved_count} resolved, {skipped_count} skipped\n",
                        style.warning("quit:"),
                    ),
                )?;
                return Ok(());
            }

            let choice = line.trim().to_ascii_lowercase();
            match choice.as_str() {
                "p" | "preview" => {
                    let preview = load_wizard_preview(ctx, &current_rev_id, path)?;
                    write_out(output, &preview)?;
                }
                "d" | "diff" => {
                    let diff_view = load_wizard_diff(ctx, &current_rev_id, path, style)?;
                    write_out(output, &diff_view)?;
                }
                "u" | "undo" => {
                    if perform_wizard_undo(
                        ctx,
                        force,
                        &mut undo_stack,
                        &mut index,
                        &mut current_rev_id,
                        &mut resolved_count,
                        &mut skipped_count,
                        output,
                        style,
                    )? {
                        break;
                    }
                }
                "h" | "hunk" | "hunks"
                    if is_wc && snapshot.summary.kind.is_text() && disk_hunks > 0 =>
                {
                    match super::interactive_hunk::run_hunk_stepper(
                        ctx,
                        force,
                        &current_rev_id,
                        path,
                        &snapshot.conflict_id,
                        &snapshot.summary,
                        input,
                        output,
                    ) {
                        Ok(super::interactive_hunk::HunkStepOutcome::ResolvedFile(outcome)) => {
                            record_single_commit(
                                &mut undo_stack,
                                index,
                                path,
                                *outcome,
                                &mut current_rev_id,
                                &mut resolved_count,
                            );
                            index = index.saturating_add(1);
                            break;
                        }
                        Ok(super::interactive_hunk::HunkStepOutcome::BackToFileMenu) => {}
                        Ok(super::interactive_hunk::HunkStepOutcome::Quit) => {
                            write_out(
                                output,
                                &format!(
                                    "{} {resolved_count} resolved, {skipped_count} skipped\n",
                                    style.warning("quit:")
                                ),
                            )?;
                            return Ok(());
                        }
                        Err(err) if is_conflict_changed_error(&err) => return Err(err),
                        Err(err) => {
                            write_out(output, &format!("{} {err}\n", style.conflict("error:")))?
                        }
                    }
                }
                "e" | "edit" if allow_edit => {
                    match super::interactive_hunk::run_wizard_edit_action(
                        ctx,
                        force,
                        &current_rev_id,
                        path,
                        &snapshot.conflict_id,
                        input,
                        output,
                        style,
                    )? {
                        super::interactive_hunk::HunkStepOutcome::ResolvedFile(outcome) => {
                            record_single_commit(
                                &mut undo_stack,
                                index,
                                path,
                                *outcome,
                                &mut current_rev_id,
                                &mut resolved_count,
                            );
                            index = index.saturating_add(1);
                            break;
                        }
                        super::interactive_hunk::HunkStepOutcome::BackToFileMenu => {}
                        super::interactive_hunk::HunkStepOutcome::Quit => {
                            write_out(
                                output,
                                &format!(
                                    "{} {resolved_count} resolved, {skipped_count} skipped\n",
                                    style.warning("quit:")
                                ),
                            )?;
                            return Ok(());
                        }
                    }
                }
                "r" | "resolve" | "mark-resolved" => {
                    if !is_wc {
                        let msg = unrecognized_action_message_with_state(
                            &snapshot.summary,
                            false,
                            false,
                            false,
                            can_undo,
                        );
                        write_out(output, &msg)?;
                        continue;
                    }
                    match commit_wizard_resolution(
                        ctx,
                        force,
                        &current_rev_id,
                        is_wc,
                        path,
                        &snapshot.conflict_id,
                        ResolutionMode::MarkResolved {
                            allow_markers: false,
                        },
                    ) {
                        Ok(outcome) => {
                            let rendered = render_resolved(
                                &[(path.clone(), outcome.how.clone())],
                                outcome.report.as_ref(),
                                style,
                            );
                            write_out(output, &rendered)?;
                            record_single_commit(
                                &mut undo_stack,
                                index,
                                path,
                                outcome,
                                &mut current_rev_id,
                                &mut resolved_count,
                            );
                            index = index.saturating_add(1);
                            break;
                        }
                        Err(err) => {
                            if is_conflict_changed_error(&err) {
                                return Err(err);
                            }
                            write_out(output, &format!("{} {err}\n", style.conflict("error:")))?;
                        }
                    }
                }
                "m" | "mergetool" | "merge" => {
                    match super::tool_mode::run_wizard_mergetool(
                        ctx,
                        force,
                        &current_rev_id,
                        is_wc,
                        path,
                        &snapshot.conflict_id,
                    ) {
                        Ok(outcome) => {
                            let rendered = render_resolved(
                                &[(path.clone(), outcome.how.clone())],
                                outcome.report.as_ref(),
                                style,
                            );
                            write_out(output, &rendered)?;
                            record_single_commit(
                                &mut undo_stack,
                                index,
                                path,
                                outcome,
                                &mut current_rev_id,
                                &mut resolved_count,
                            );
                            index = index.saturating_add(1);
                            break;
                        }
                        Err(err) => {
                            if is_conflict_changed_error(&err) {
                                return Err(err);
                            }
                            write_out(output, &format!("{} {err}\n", style.conflict("error:")))?;
                        }
                    }
                }
                "s" | "skip" => {
                    write_out(
                        output,
                        &format!(
                            "{} {}\n",
                            style.warning("skipped"),
                            style.path(&escape(path))
                        ),
                    )?;
                    undo_stack.push(WizardUndoEntry::Skip {
                        index,
                        path: path.clone(),
                    });
                    skipped_count = skipped_count.saturating_add(1);
                    index = index.saturating_add(1);
                    break;
                }
                "q" | "quit" => {
                    write_out(
                        output,
                        &format!(
                            "{} {resolved_count} resolved, {skipped_count} skipped\n",
                            style.warning("quit:"),
                        ),
                    )?;
                    return Ok(());
                }
                "all" | "rest" => {
                    write_out(
                        output,
                        "usage: all <side> (or rest <side>), e.g. 'all ours' or 'all theirs'\n",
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
                                    "unrecognized side '{}' for bulk action; choose a valid side for remaining conflicts\n",
                                    escape(trimmed_side.as_bytes()),
                                ),
                            )?;
                            continue;
                        };
                        let remaining = target_paths.get(index..).unwrap_or(&[]);
                        match commit_wizard_bulk_resolution(
                            ctx,
                            force,
                            &current_rev_id,
                            is_wc,
                            remaining,
                            side_arg,
                        ) {
                            Ok(Some(bulk)) => {
                                let rendered = render_resolved(
                                    &bulk.resolved_details,
                                    bulk.report.as_ref(),
                                    style,
                                );
                                write_out(output, &rendered)?;
                                let count = bulk.resolved_details.len();
                                let word = if count == 1 { "file" } else { "files" };
                                undo_stack.push(WizardUndoEntry::Committed {
                                    index,
                                    resolved_delta: count,
                                    pre_view_id: bulk.pre_view_id,
                                    post_view_id: bulk.post_view_id,
                                    pre_rev_id: bulk.pre_rev_id,
                                    summary: format!("bulk resolution of {count} {word}"),
                                });
                                current_rev_id = bulk.new_rev;
                                resolved_count = resolved_count.saturating_add(count);
                                index = total;
                                offer_post_bulk_undo = true;
                                break;
                            }
                            Ok(None) => {
                                index = total;
                                break;
                            }
                            Err(err) => {
                                if is_conflict_changed_error(&err) {
                                    return Err(err);
                                }
                                if matches!(err, CliError::Resolve(_)) {
                                    write_out(
                                        output,
                                        &format!("{} {err}\n", style.conflict("error:")),
                                    )?;
                                } else {
                                    return Err(err);
                                }
                            }
                        }
                    } else if let Some(side_arg) = parse_wizard_side(other) {
                        match commit_wizard_resolution(
                            ctx,
                            force,
                            &current_rev_id,
                            is_wc,
                            path,
                            &snapshot.conflict_id,
                            ResolutionMode::Take(side_arg),
                        ) {
                            Ok(outcome) => {
                                let rendered = render_resolved(
                                    &[(path.clone(), outcome.how.clone())],
                                    outcome.report.as_ref(),
                                    style,
                                );
                                write_out(output, &rendered)?;
                                record_single_commit(
                                    &mut undo_stack,
                                    index,
                                    path,
                                    outcome,
                                    &mut current_rev_id,
                                    &mut resolved_count,
                                );
                                index = index.saturating_add(1);
                                break;
                            }
                            Err(err) => {
                                if is_conflict_changed_error(&err) {
                                    return Err(err);
                                }
                                if matches!(err, CliError::Resolve(_)) {
                                    write_out(
                                        output,
                                        &format!("{} {err}\n", style.conflict("error:")),
                                    )?;
                                } else {
                                    return Err(err);
                                }
                            }
                        }
                    } else {
                        let msg = unrecognized_action_message_with_state(
                            &snapshot.summary,
                            is_wc,
                            allow_hunks,
                            allow_edit,
                            can_undo,
                        );
                        write_out(output, &msg)?;
                    }
                }
            }
        }

        if offer_post_bulk_undo && index >= total && !undo_stack.is_empty() {
            loop {
                let prompt = super::interactive_hunk::format_prompt(
                    "Finish?",
                    &["Enter=done".to_owned(), "u=undo".to_owned()],
                    style,
                );
                write_out(output, &prompt)?;
                let mut line = String::new();
                let read_bytes = input.read_line(&mut line).map_err(|source| CliError::Io {
                    path: PathBuf::from("<standard input>"),
                    source,
                })?;
                if read_bytes == 0 {
                    break;
                }
                match line.trim().to_ascii_lowercase().as_str() {
                    "" | "y" | "yes" | "done" | "q" | "quit" => break,
                    "u" | "undo" => {
                        if perform_wizard_undo(
                            ctx,
                            force,
                            &mut undo_stack,
                            &mut index,
                            &mut current_rev_id,
                            &mut resolved_count,
                            &mut skipped_count,
                            output,
                            style,
                        )? {
                            break;
                        }
                    }
                    _ => {
                        write_out(
                            output,
                            "unrecognized action; press Enter/y to finish or u to undo\n",
                        )?;
                    }
                }
            }
        }
    }

    write_out(
        output,
        &format!(
            "{} {resolved_count} resolved, {skipped_count} skipped\n",
            style.ok("done:"),
        ),
    )?;
    Ok(())
}

fn record_single_commit(
    undo_stack: &mut WizardUndoStack,
    index: usize,
    path: &[u8],
    outcome: WizardCommitOutcome,
    current_rev_id: &mut ObjectId,
    resolved_count: &mut usize,
) {
    undo_stack.push(WizardUndoEntry::Committed {
        index,
        resolved_delta: 1,
        pre_view_id: outcome.pre_view_id,
        post_view_id: outcome.post_view_id,
        pre_rev_id: outcome.pre_rev_id,
        summary: format!("{} ({})", escape(path), outcome.how),
    });
    *current_rev_id = outcome.new_rev;
    *resolved_count = resolved_count.saturating_add(1);
}

#[allow(clippy::too_many_arguments)]
fn perform_wizard_undo(
    ctx: &RunContext,
    force: bool,
    undo_stack: &mut WizardUndoStack,
    index: &mut usize,
    current_rev_id: &mut ObjectId,
    resolved_count: &mut usize,
    skipped_count: &mut usize,
    output: &mut dyn Write,
    style: Style,
) -> Result<bool, CliError> {
    let Some(entry) = undo_stack.pop() else {
        write_out(output, "nothing to undo\n")?;
        return Ok(false);
    };
    match entry {
        WizardUndoEntry::Skip {
            index: prev_index,
            path,
        } => {
            *index = prev_index;
            *skipped_count = skipped_count.saturating_sub(1);
            write_out(
                output,
                &format!(
                    "{} skip of {}\n",
                    style.ok("undid"),
                    style.path(&escape(&path))
                ),
            )?;
            Ok(true)
        }
        WizardUndoEntry::Committed {
            index: prev_index,
            resolved_delta,
            pre_view_id,
            post_view_id,
            pre_rev_id,
            summary,
        } => match restore_wizard_undo_view(ctx, force, &pre_view_id, &post_view_id) {
            Ok(_report) => {
                *current_rev_id = pre_rev_id;
                *resolved_count = resolved_count.saturating_sub(resolved_delta);
                *index = prev_index;
                write_out(output, &format!("{} {summary}\n", style.ok("undid")))?;
                Ok(true)
            }
            Err(err) => {
                undo_stack.push(WizardUndoEntry::Committed {
                    index: prev_index,
                    resolved_delta,
                    pre_view_id,
                    post_view_id,
                    pre_rev_id,
                    summary,
                });
                write_out(output, &format!("{} {err}\n", style.conflict("error:")))?;
                Ok(false)
            }
        },
    }
}

pub(super) fn is_conflict_changed_error(err: &CliError) -> bool {
    matches!(
        err,
        CliError::Resolve(msg)
            if msg.contains("conflict changed") || msg.contains("already resolved or modified")
    )
}

#[cfg(test)]
pub(super) use super::preview_style::style_preview;
