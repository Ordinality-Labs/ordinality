//! Interactive conflict resolution wizard and inline preview (`ord resolve`, `ord resolve --show`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::str::FromStr;

use pqvcs_kernel::clock::Clock;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::ObjectStore;

use crate::term::Style;

use super::{
    after_snapshot, apply_conflict_side, apply_disk_state, build_tree, check_disk_markers,
    checkout, commit_tool_resolution, conflict, conflict_entries, escape, format_conflict_entry,
    id_prefix, is_conflict_modified_on_disk, json, load_conflict, load_target_revision,
    load_working_copy, mergetool, not_conflicted_error, op_type, paths_for_repo, prepare_tool_file,
    print_snapshot_warnings, render_conflict_list, render_resolved, resolve_configured_tool,
    resolve_conflict_path, scan, select_side, write_stdout, Change, CheckoutReport, CliError,
    ConflictOrigin, ConflictSideArg, Entry, EntryKind, LazySigner, LockMode, ObjectId, PendingOp,
    ResolutionMode, RunContext, SystemClock, View, WcState, PREVIEW_CONTEXT_LINES,
    RESOLVE_JSON_SCHEMA,
};

pub(super) fn resolve_interactive(
    ctx: &RunContext,
    force: bool,
    raw_paths: &[PathBuf],
) -> Result<(), CliError> {
    let is_tty = ctx.stdin_is_interactive() && ctx.stdout_is_terminal();
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut output = ctx.stdout_writer();
    resolve_interactive_in(ctx, force, raw_paths, &mut input, &mut output, is_tty)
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

#[cfg(test)]
pub(super) fn wizard_prompt(summary: &conflict::ConflictSummary) -> String {
    wizard_prompt_with_hunks(summary, false)
}

fn wizard_prompt_with_hunks(summary: &conflict::ConflictSummary, allow_hunks: bool) -> String {
    let hunk_opt = if allow_hunks { "h=hunks, " } else { "" };
    if summary.is_multi_sided() {
        let base_opt = match summary.bases.len() {
            0 => String::new(),
            1 => ", base-1".to_owned(),
            m => format!(", base-1..=base-{m}"),
        };
        return format!(
            "Action [p=preview, {hunk_opt}side-1..=side-{}{base_opt}, m=mergetool, r=mark-resolved, s=skip, q=quit]: ",
            summary.adds.len(),
        );
    }
    let (cur, base, oth) = conflict::side_labels(summary.origin);
    match summary.origin {
        ConflictOrigin::UndoRun => format!(
            "Action [p=preview, {hunk_opt}c={cur}, a={base}, t={oth}, m=mergetool, r=mark-resolved, s=skip, q=quit]: "
        ),
        ConflictOrigin::Merge | ConflictOrigin::Rebase => format!(
            "Action [p=preview, {hunk_opt}o={cur}, b={base}, t={oth}, m=mergetool, r=mark-resolved, s=skip, q=quit]: "
        ),
    }
}

fn unrecognized_action_message(summary: &conflict::ConflictSummary) -> String {
    if summary.is_multi_sided() {
        let base_opt = match summary.bases.len() {
            0 => String::new(),
            1 => ", base-1".to_owned(),
            m => format!(", base-1..=base-{m}"),
        };
        return format!(
            "unrecognized action; enter p, side-1..=side-{}{base_opt}, m, r, s, or q\n",
            summary.adds.len(),
        );
    }
    "unrecognized action; enter p, o/c, b/a, t, m, r, s, or q\n".to_owned()
}

pub(super) fn parse_wizard_side(choice: &str) -> Option<ConflictSideArg> {
    match choice {
        "o" | "c" => Some(ConflictSideArg::Current),
        "b" | "a" => Some(ConflictSideArg::After),
        "t" | "other" => Some(ConflictSideArg::Before),
        _ => ConflictSideArg::from_str(choice).ok(),
    }
}
struct WizardFileSnapshot {
    conflict_id: ObjectId,
    summary: conflict::ConflictSummary,
    modified: bool,
}

fn load_wizard_file_snapshot(
    ctx: &RunContext,
    path: &[u8],
) -> Result<Option<WizardFileSnapshot>, CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = crate::commands::open_index_read_only(&repo)?;
    let wc = load_working_copy(&repo, &idx)?;
    let Some(entry) = wc.flat.get(path).filter(|e| e.kind == EntryKind::Conflict) else {
        return Ok(None);
    };
    let conflict_id = entry.target.clone();
    let conflict = load_conflict(&repo, &conflict_id)?;
    let summary = conflict::summarize_multi(repo.store(), &conflict)?;
    let wc_state = WcState::load(&repo)?;
    let modified = is_conflict_modified_on_disk(&repo, &wc_state, path, &conflict)?;
    Ok(Some(WizardFileSnapshot {
        conflict_id,
        summary,
        modified,
    }))
}

fn load_wizard_preview(ctx: &RunContext, path: &[u8]) -> Result<String, CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = crate::commands::open_index_read_only(&repo)?;
    let wc = load_working_copy(&repo, &idx)?;
    let Some(entry) = wc.flat.get(path).filter(|e| e.kind == EntryKind::Conflict) else {
        return Ok(format!("{} is no longer conflicted\n", escape(path)));
    };
    let conflict = load_conflict(&repo, &entry.target)?;
    let plain = conflict::render_preview_multi(repo.store(), &conflict, PREVIEW_CONTEXT_LINES)?;
    Ok(style_preview(&plain, ctx.presentation().style()))
}

pub(super) fn resolve_interactive_in(
    ctx: &RunContext,
    force: bool,
    raw_paths: &[PathBuf],
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    is_tty: bool,
) -> Result<(), CliError> {
    if !ctx.is_interactive(is_tty) {
        let list = render_conflict_list(ctx, None, raw_paths)?;
        return write_out(output, &list);
    }

    let style = ctx.presentation().style();
    // Load the deterministic list of conflicted paths under LockMode::Read and
    // drop the repository handle before interacting with the user.
    let target_paths = {
        let repo = ctx.open_repo(LockMode::Read)?;
        let idx = crate::commands::open_index_read_only(&repo)?;
        let wc = load_working_copy(&repo, &idx)?;
        let conflicts = conflict_entries(&wc.flat);
        if conflicts.is_empty() {
            return write_out(output, &super::format::format_no_conflicts(style));
        }
        if raw_paths.is_empty() {
            conflicts.keys().cloned().collect::<Vec<_>>()
        } else {
            let paths = paths_for_repo(&repo, ctx.work_dir(), raw_paths)?;
            let folding = repo.config().name_folding();
            let mut out = Vec::with_capacity(paths.len());
            let mut seen = BTreeSet::new();
            for req in &paths {
                let resolved = resolve_conflict_path(&conflicts, req, folding)?;
                if seen.insert(resolved.clone()) {
                    out.push(resolved);
                }
            }
            out
        }
    };

    let total = target_paths.len();
    let mut resolved_count = 0usize;
    let mut skipped_count = 0usize;

    for (index, path) in target_paths.iter().enumerate() {
        let Some(snapshot) = load_wizard_file_snapshot(ctx, path)? else {
            write_out(
                output,
                &format!("{} is already resolved; skipping\n", escape(path)),
            )?;
            continue;
        };

        let progress = format!("[{}/{}]", index.saturating_add(1), total);
        let header = format!(
            "{} {}",
            style.header(&progress),
            format_conflict_entry(path, &snapshot.summary, snapshot.modified, style),
        );
        write_out(output, &header)?;

        loop {
            let disk_hunks = if snapshot.summary.kind.is_text() {
                super::interactive_hunk::count_disk_hunks(ctx, path)?
            } else {
                0
            };
            let prompt = wizard_prompt_with_hunks(&snapshot.summary, disk_hunks > 1);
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
                    let preview = load_wizard_preview(ctx, path)?;
                    write_out(output, &preview)?;
                }
                "h" | "hunk" | "hunks" if snapshot.summary.kind.is_text() && disk_hunks > 0 => {
                    match super::interactive_hunk::run_hunk_stepper(
                        ctx,
                        force,
                        path,
                        &snapshot.conflict_id,
                        &snapshot.summary,
                        input,
                        output,
                    ) {
                        Ok(super::interactive_hunk::HunkStepOutcome::ResolvedFile) => {
                            resolved_count = resolved_count.saturating_add(1);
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
                "r" | "resolve" | "mark-resolved" => {
                    match commit_wizard_resolution(
                        ctx,
                        force,
                        path,
                        &snapshot.conflict_id,
                        ResolutionMode::MarkResolved {
                            allow_markers: false,
                        },
                    ) {
                        Ok((how, report)) => {
                            let rendered =
                                render_resolved(&[(path.clone(), how)], Some(&report), style);
                            write_out(output, &rendered)?;
                            resolved_count = resolved_count.saturating_add(1);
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
                    match run_wizard_mergetool(ctx, force, path, &snapshot.conflict_id) {
                        Ok((how, report)) => {
                            let rendered =
                                render_resolved(&[(path.clone(), how)], report.as_ref(), style);
                            write_out(output, &rendered)?;
                            resolved_count = resolved_count.saturating_add(1);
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
                    write_out(output, &format!("skipped {}\n", escape(path)))?;
                    skipped_count = skipped_count.saturating_add(1);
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
                other => {
                    if let Some(side_arg) = parse_wizard_side(other) {
                        match commit_wizard_resolution(
                            ctx,
                            force,
                            path,
                            &snapshot.conflict_id,
                            ResolutionMode::Take(side_arg),
                        ) {
                            Ok((how, report)) => {
                                let rendered =
                                    render_resolved(&[(path.clone(), how)], Some(&report), style);
                                write_out(output, &rendered)?;
                                resolved_count = resolved_count.saturating_add(1);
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
                        write_out(output, &unrecognized_action_message(&snapshot.summary))?;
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

fn is_conflict_changed_error(err: &CliError) -> bool {
    matches!(
        err,
        CliError::Resolve(msg)
            if msg.contains("conflict changed") || msg.contains("already resolved or modified")
    )
}

fn run_wizard_mergetool(
    ctx: &RunContext,
    force: bool,
    path: &[u8],
    expected_conflict_id: &ObjectId,
) -> Result<(String, Option<CheckoutReport>), CliError> {
    let key_store;
    let (tool, configured_cmd, target_rev, verified_key_store) = {
        let repo = ctx.open_repo(LockMode::Read)?;
        let (tool, configured_cmd) = resolve_configured_tool(&repo, None, None)?;
        mergetool::validate_tool(&tool, configured_cmd.as_deref())?;
        key_store = crate::keys::device_key_store()?;
        let verified_key_store =
            crate::keys::ensure_key_store_outside_repo(repo.root(), &key_store)?;
        let idx = crate::commands::open_index_read_only(&repo)?;
        (
            tool,
            configured_cmd,
            load_working_copy(&repo, &idx)?.rev_id,
            verified_key_store,
        )
    };
    let prepared = prepare_tool_file(ctx, &target_rev, true, path)?;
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
    let (_new_rev, checkout_report, _auto_resolved) = commit_tool_resolution(
        ctx,
        force,
        &verified_key_store,
        &target_rev,
        true,
        path,
        expected_conflict_id,
        prepared.resolved_kind,
        &merged_bytes,
    )?;
    Ok((
        format!("merged with {}", escape(tool.as_bytes())),
        checkout_report,
    ))
}

pub(super) fn commit_wizard_resolution(
    ctx: &RunContext,
    force: bool,
    path: &[u8],
    expected_conflict_id: &ObjectId,
    mode: ResolutionMode,
) -> Result<(String, CheckoutReport), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    crate::commands::undo::refuse_git_in_progress(&repo, force)?;
    let mut idx = crate::commands::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
    let mut bridge = crate::commands::prepare_before_snapshot_allowing_rebase(
        &repo, &mut idx, &signer, &signer,
    )?;

    let pre_wc = load_working_copy(&repo, &idx)?;
    let pre_entry = verify_expected_conflict(&pre_wc.flat, path, expected_conflict_id)?;

    match mode {
        ResolutionMode::Take(side_arg) => {
            let pre_conflict = load_conflict(&repo, &pre_entry.target)?;
            select_side(&pre_conflict, side_arg, path)?;
        }
        ResolutionMode::MarkResolved {
            allow_markers: false,
        } => {
            check_disk_markers(&repo, path)?;
        }
        ResolutionMode::MarkResolved {
            allow_markers: true,
        } => {}
    }

    let all_conflict_paths: Vec<Vec<u8>> = conflict_entries(&pre_wc.flat).into_keys().collect();
    let report = scan::snapshot_preserving_conflicts_with_context(
        &repo,
        &mut idx,
        &signer,
        &all_conflict_paths,
        &mut bridge,
    )?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let prepared = (|| -> Result<(String, Change, View, ObjectId, ObjectId), CliError> {
        let wc = load_working_copy(&repo, &idx)?;
        let entry = verify_expected_conflict(&wc.flat, path, expected_conflict_id)?;
        let conflict_target = entry.target.clone();
        let mut target_flat = wc.flat;
        repo.with_store_batch(|batch| {
            let how = match mode {
                ResolutionMode::Take(side_arg) => {
                    let conflict = load_conflict(&repo, &conflict_target)?;
                    let side = select_side(&conflict, side_arg, path)?;
                    apply_conflict_side(batch, &mut target_flat, path, side)?;
                    format!("took {}", side_arg.label_for_origin(conflict.origin))
                }
                ResolutionMode::MarkResolved { allow_markers } => {
                    let conflict = load_conflict(&repo, &conflict_target)?;
                    let wc_state = match bridge.wc_state() {
                        Some(state) => state.clone(),
                        None => WcState::load(&repo)?,
                    };
                    apply_disk_state(
                        &repo,
                        batch,
                        &mut target_flat,
                        path,
                        &conflict,
                        &wc_state,
                        allow_markers,
                    )?;
                    "marked resolved".to_owned()
                }
            };
            let target_tree = build_tree(batch, &target_flat)?;
            let active_wc = repo.workspace_working_copy(&wc.view)?.clone();
            let resolved_change = Change {
                id: wc.change.id,
                parents: wc.change.parents.clone(),
                predecessors: vec![active_wc],
                tree: target_tree.clone(),
                description: wc.change.description.clone(),
                time: SystemClock.now(),
            };
            let resolved_id = batch.put(&resolved_change.encode()?)?;
            let next_view = wc
                .view
                .with_workspace_revision(repo.workspace_name().as_bytes(), resolved_id.clone())?;
            batch.put(&next_view.encode()?)?;
            Ok((how, wc.change, next_view, resolved_id, target_tree))
        })
    })();

    let (how, current, next_view, resolved_id, target_tree) = match prepared {
        Ok(v) => v,
        Err(err) => return Err(after_snapshot(snapshot_op.as_ref(), err)),
    };

    let batch = repo.store().batch();
    batch
        .put(&next_view.encode()?)
        .map_err(|err| after_snapshot(snapshot_op.as_ref(), err.into()))?;
    let tx_result = checkout::execute_transaction(
        &repo,
        &mut idx,
        &signer,
        checkout::CheckoutTx {
            from: &current.tree,
            to: &target_tree,
            ops: &[PendingOp {
                op_type: op_type::RESTORE,
                view: &next_view,
                created: std::slice::from_ref(&resolved_id),
                second_input: None,
            }],
            batch: Some(batch),
            wc_state: bridge.take_wc_state(),
            cached_trees: bridge.take_cached_trees(),
            head_transition: None,
            skip_checkout: false,
        },
    )
    .map_err(|err| {
        if matches!(err, CliError::RecordedThenFailed { .. }) {
            err
        } else {
            after_snapshot(snapshot_op.as_ref(), err)
        }
    })?;
    let op = tx_result.op;
    if let Some(wc_state) = tx_result.wc_state {
        bridge.set_wc_state(wc_state);
    }
    if let Some(cached_trees) = tx_result.cached_trees {
        bridge.set_cached_trees(cached_trees);
    }
    let checkout_report = tx_result.report;
    crate::commands::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)).map_err(
        |source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        },
    )?;
    Ok((how, checkout_report))
}

pub(super) fn verify_expected_conflict<'a>(
    flat: &'a BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
    expected_conflict_id: &ObjectId,
) -> Result<&'a Entry, CliError> {
    match flat.get(path) {
        Some(entry) if entry.kind == EntryKind::Conflict => {
            if &entry.target != expected_conflict_id {
                return Err(CliError::Resolve(format!(
                    "cannot commit resolution for {}: conflict changed while waiting for input; run 'ord resolve --list' and retry",
                    escape(path)
                )));
            }
            Ok(entry)
        }
        _ => Err(CliError::Resolve(format!(
            "cannot commit resolution for {}: conflict was already resolved or modified by another command; run 'ord status' to inspect the working copy",
            escape(path)
        ))),
    }
}

pub(super) fn show_conflicts(
    ctx: &RunContext,
    rev_expr: Option<&str>,
    all: bool,
    raw_paths: &[PathBuf],
    as_json: bool,
) -> Result<(), CliError> {
    if all && !raw_paths.is_empty() {
        return Err(CliError::Resolve(
            "--all cannot be combined with explicit path arguments".to_owned(),
        ));
    }
    if !all && raw_paths.is_empty() {
        return Err(CliError::Resolve(
            "--show requires at least one conflicted path (or pass --all)".to_owned(),
        ));
    }
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = crate::commands::open_index_read_only(&repo)?;
    let target = load_target_revision(&repo, &idx, rev_expr)?;
    let conflicts = conflict_entries(&target.flat);
    let folding = repo.config().name_folding();
    let target_paths = if all {
        if conflicts.is_empty() {
            if as_json {
                let out = json::success_stream("resolve", 192, |w| {
                    w.object(|obj| {
                        obj.field_str("schema", RESOLVE_JSON_SCHEMA);
                        obj.field_str("mode", "show");
                        obj.field_str("revision", &target.rev_id.render());
                        obj.field_bool("is_working_copy", target.is_wc);
                        obj.field_array("conflicts", |_| {});
                    });
                });
                return write_stdout(ctx, &out);
            }
            return write_stdout(ctx, "no conflicts\n");
        }
        conflicts.keys().cloned().collect::<Vec<_>>()
    } else {
        let paths = paths_for_repo(&repo, ctx.work_dir(), raw_paths)?;
        let mut out = Vec::with_capacity(paths.len());
        let mut seen = BTreeSet::new();
        for req in &paths {
            let resolved = resolve_conflict_path(&conflicts, req, folding)?;
            if seen.insert(resolved.clone()) {
                out.push(resolved);
            }
        }
        out
    };

    if as_json {
        return super::hunk::show_conflicts_json(&repo, ctx, &target, &conflicts, &target_paths);
    }

    let style = ctx.presentation().style();
    let mut out = String::new();
    for (idx, path) in target_paths.iter().enumerate() {
        let entry = conflicts
            .get(path)
            .ok_or_else(|| not_conflicted_error(path, &conflicts))?;
        let conflict = load_conflict(&repo, &entry.target)?;
        let summary = conflict::summarize_multi(repo.store(), &conflict)?;
        let kind_desc = match conflict::origin_label(summary.origin) {
            Some(origin) => format!("{}, {origin}", summary.kind.as_str()),
            None => summary.kind.as_str().to_owned(),
        };
        let hunk_desc = match summary.hunk_count {
            Some(1) => ", 1 hunk".to_owned(),
            Some(n) => format!(", {n} hunks"),
            None => String::new(),
        };
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&format_show_header(path, &kind_desc, &hunk_desc, style));
        let preview =
            conflict::render_preview_multi(repo.store(), &conflict, PREVIEW_CONTEXT_LINES)?;
        out.push_str(&style_preview(&preview, style));
    }
    write_stdout(ctx, &out)
}

pub(super) fn format_show_header(
    path: &[u8],
    kind_desc: &str,
    hunk_desc: &str,
    style: Style,
) -> String {
    let escaped_path = escape(path);
    let meta = format!("[{kind_desc}{hunk_desc}] ===");
    format!(
        "{} {} {}\n",
        style.header("==="),
        style.path(&escaped_path),
        style.header(&meta),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreviewSection {
    Context,
    Current,
    Base,
    Other,
    MultiSide,
    MultiBase,
}

/// Applies semantic ANSI styles to an already-escaped inline conflict preview.
///
/// When `style` is disabled, returns `plain` unchanged. When enabled, wraps
/// only exact substrings of `plain` so `strip_ansi(colored) == plain` holds
/// byte-for-byte.
pub(super) fn style_preview(plain: &str, style: Style) -> String {
    if !style.is_enabled() {
        return plain.to_owned();
    }
    let mut out = String::with_capacity(plain.len());
    let mut section = PreviewSection::Context;
    for raw_line in plain.split_inclusive('\n') {
        let (line, newline) = match raw_line.strip_suffix('\n') {
            Some(stripped) => (stripped, "\n"),
            None => (raw_line, ""),
        };
        if line.starts_with("@@ ") && line.ends_with(" @@") {
            out.push_str(&style.branch_badge(line));
            out.push_str(newline);
            continue;
        }
        if line.starts_with("...") {
            out.push_str(&style.dim(line));
            out.push_str(newline);
            continue;
        }
        if line.starts_with('(') && line.ends_with(": inline text preview unavailable)") {
            out.push_str(&style.warning(line));
            out.push_str(newline);
            continue;
        }

        let (gutter, content) = split_line_number_gutter(line);
        if let Some(num_part) = gutter {
            out.push_str(&style.line_number(num_part));
            out.push_str(&style.dim(" | "));
        }

        if is_open_marker(content) {
            section = if content.starts_with("<<<<<<< conflict (") {
                PreviewSection::Context
            } else {
                PreviewSection::Current
            };
            out.push_str(&style.conflict(content));
        } else if is_close_marker(content) {
            section = PreviewSection::Context;
            out.push_str(&style.conflict(content));
        } else if is_base_marker(content) {
            section = PreviewSection::Base;
            out.push_str(&style.warning(content));
        } else if content == "=======" {
            section = PreviewSection::Other;
            out.push_str(&style.warning(content));
        } else if content.starts_with("+++++++ side ") {
            section = PreviewSection::MultiSide;
            out.push_str(&style.branch_badge(content));
        } else if content.starts_with("------- base ") {
            section = PreviewSection::MultiBase;
            out.push_str(&style.warning(content));
        } else {
            let styled_content = match section {
                PreviewSection::Context => content.to_owned(),
                PreviewSection::Current | PreviewSection::MultiSide => style.added(content),
                PreviewSection::Base | PreviewSection::MultiBase => style.dim(content),
                PreviewSection::Other => style.timestamp(content),
            };
            out.push_str(&styled_content);
        }
        out.push_str(newline);
    }
    out
}

fn split_line_number_gutter(line: &str) -> (Option<&str>, &str) {
    if let Some((num_part, rest)) = line.split_once(" | ")
        && !num_part.is_empty()
        && num_part.bytes().all(|b| b == b' ' || b.is_ascii_digit())
        && num_part.bytes().any(|b| b.is_ascii_digit())
    {
        return (Some(num_part), rest);
    }
    (None, line)
}

fn is_open_marker(line: &str) -> bool {
    line == "<<<<<<< current"
        || line == "<<<<<<< ours"
        || line == "<<<<<<< ours (destination)"
        || (line.starts_with("<<<<<<< conflict (") && line.ends_with(" sides)"))
}

fn is_base_marker(line: &str) -> bool {
    line == "||||||| after agent run" || line == "||||||| base"
}

fn is_close_marker(line: &str) -> bool {
    line == ">>>>>>> before agent run"
        || line == ">>>>>>> theirs"
        || line == ">>>>>>> theirs (rebased)"
        || line == ">>>>>>> conflict ends"
}
