//! Interactive hunk-by-hunk stepping sub-workflow for `ord resolve`.

use std::fs;
use std::io::{BufRead, Write};

use pqvcs_kernel::hash::ObjectId;

use crate::display::escape;
use crate::error::CliError;
use crate::repo::LockMode;
use crate::term::Style;
use crate::wc::conflict;
use pqvcs_cli_core::wc::conflict::hunks as conflict_hunks;

use super::super::editor;
use super::super::RunContext;
use super::hunk::{read_regular_conflict_file, side_arg_to_hunk_selector};
use super::interactive::{
    commit_wizard_resolution, is_conflict_changed_error, parse_wizard_side, style_preview,
    write_out,
};
use super::tree_lookup::{open_tree_cache, verify_expected_conflict};
use super::{
    disk_path, load_working_copy, render_resolved, ConflictOrigin, ResolutionMode,
    PREVIEW_CONTEXT_LINES,
};

pub(super) enum HunkStepOutcome {
    ResolvedFile(ObjectId),
    BackToFileMenu,
    Quit,
}

pub(super) fn style_prompt_option(opt: &str, style: Style) -> String {
    if let Some((key, label)) = opt.split_once('=') {
        format!("{}{}{}", style.hint(key), style.dim("="), label)
    } else {
        style.hint(opt)
    }
}

pub(super) fn format_prompt(label: &str, options: &[String], style: Style) -> String {
    let styled_options: Vec<String> = options
        .iter()
        .map(|opt| style_prompt_option(opt, style))
        .collect();
    format!(
        "{} {}{}{}",
        style.header(label),
        style.dim("["),
        styled_options.join(", "),
        style.dim("]: "),
    )
}

pub(super) fn hunk_prompt(
    hunk: &conflict_hunks::ParsedConflictHunk,
    total_hunks: usize,
    origin: ConflictOrigin,
    style: Style,
) -> String {
    let label = format!("Hunk {}/{total_hunks}", hunk.index);
    let mut options: Vec<String> = match hunk.kind {
        conflict_hunks::ConflictBlockKind::StackedMulti => hunk.available_sides.clone(),
        conflict_hunks::ConflictBlockKind::UndoRun => {
            let mut opts = vec!["c=current".to_owned()];
            if hunk.available_sides.iter().any(|s| s == "after") {
                opts.push("a=after".to_owned());
            }
            opts.push("t=before".to_owned());
            opts.push("k=both".to_owned());
            opts
        }
        conflict_hunks::ConflictBlockKind::Merge | conflict_hunks::ConflictBlockKind::Rebase => {
            let _ = origin;
            let mut opts = vec!["o=ours".to_owned()];
            if hunk.available_sides.iter().any(|s| s == "base") {
                opts.push("b=base".to_owned());
            }
            opts.push("t=theirs".to_owned());
            opts.push("k=both".to_owned());
            opts
        }
    };
    options.extend([
        "n=next".to_owned(),
        "p=prev".to_owned(),
        "e=edit".to_owned(),
        "f=file-menu".to_owned(),
        "q=quit".to_owned(),
    ]);
    format_prompt(&label, &options, style)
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

        let prompt = hunk_prompt(hunk, hunks.len(), summary.origin, style);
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
            "p" | "prev" | "previous" => {
                current_hunk = if current_hunk <= 1 {
                    hunks.len()
                } else {
                    current_hunk.saturating_sub(1)
                };
            }
            "e" | "edit" => match edit_conflict_file_in_editor(ctx, path, expected_conflict_id) {
                Ok(remaining) => {
                    if remaining == 0 {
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
                    if current_hunk > remaining {
                        current_hunk = remaining.max(1);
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
                        Err(err) if is_conflict_changed_error(&err) => return Err(err),
                        Err(err) => {
                            write_out(output, &format!("{} {err}\n", style.conflict("error:")))?;
                        }
                    }
                } else {
                    write_out(
                        output,
                        "unrecognized hunk action; choose a side, k (both), n (next), p (prev), e (edit), f (file-menu), or q (quit)\n",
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

/// Launches the configured editor on the working-copy conflict file without
/// holding any repository lock, then re-verifies the expected conflict ID and
/// re-parses on-disk conflict markers.
pub(super) fn edit_conflict_file_in_editor(
    ctx: &RunContext,
    path: &[u8],
    expected_conflict_id: &ObjectId,
) -> Result<usize, CliError> {
    let (editor_spec, abs_path) = {
        let repo = ctx.open_repo(LockMode::Read)?;
        let idx = super::super::open_index_read_only(&repo)?;
        let wc = load_working_copy(&repo, &idx)?;
        let mut cache = open_tree_cache(&repo, repo.store());
        let _ = verify_expected_conflict(&mut cache, &wc.change.tree, path, expected_conflict_id)?;
        let abs = disk_path(repo.root(), path)?;
        let meta = match fs::symlink_metadata(&abs) {
            Ok(meta) => meta,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Err(CliError::Resolve(format!(
                    "cannot edit {}: file does not exist on disk",
                    escape(path)
                )));
            }
            Err(source) => {
                return Err(CliError::Io { path: abs, source });
            }
        };
        if !meta.file_type().is_file() {
            return Err(CliError::Resolve(format!(
                "cannot edit {}: only regular text files can be opened in an editor",
                escape(path)
            )));
        }
        let spec = editor::resolve_interactive_editor_for_repo(
            &repo,
            ctx,
            ctx.stdin_is_interactive(),
            "ord resolve --interactive",
            "pass '--side <SIDE>' or '--mark-resolved' to resolve without launching an editor",
        )?;
        (spec, abs)
    };

    spawn_editor_on_file(&editor_spec, &abs_path)?;

    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::super::open_index_read_only(&repo)?;
    let wc = load_working_copy(&repo, &idx)?;
    let mut cache = open_tree_cache(&repo, repo.store());
    let _ = verify_expected_conflict(&mut cache, &wc.change.tree, path, expected_conflict_id)?;
    let bytes = read_regular_conflict_file(&abs_path, path, 1)?;
    let hunks = conflict_hunks::parse_conflict_hunks(&bytes).map_err(|err| {
        CliError::Resolve(format!(
            "cannot inspect hunks of {} after editing: {err}",
            escape(path)
        ))
    })?;
    Ok(hunks.len())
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

pub(super) fn format_mark_resolved_prompt(path: &[u8], style: Style) -> String {
    format!(
        "{} {}. {} {} ",
        style.ok("All conflict hunks cleared in"),
        style.path(&escape(path)),
        style.header("Mark file resolved?"),
        style.dim("[y/n]:"),
    )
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
        Ok(0) => offer_mark_resolved(
            ctx,
            force,
            current_rev_id,
            path,
            expected_conflict_id,
            input,
            output,
        ),
        Ok(rem) => {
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
    let style = ctx.presentation().style();
    write_out(output, &format_mark_resolved_prompt(path, style))?;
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
