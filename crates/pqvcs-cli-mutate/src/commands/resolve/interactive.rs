//! Interactive conflict resolution wizard and inline preview (`ord resolve`, `ord resolve --show`).

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::str::FromStr;

use pqvcs_kernel::clock::Clock;

use crate::term::Style;

use super::tree_lookup::{
    collect_all_conflict_paths, open_tree_cache, open_tree_cache_for_root,
    resolve_optional_list_conflicts,
};
use super::{
    after_snapshot, apply_conflict_side, apply_disk_state, cache, check_disk_markers,
    commit_tool_resolution, conflict, escape, execute_rewrite_tx, format_conflict_entry, id_prefix,
    is_conflict_modified_on_disk, json, load_conflict, load_revision_by_id, load_target_revision,
    mergetool, paths_for_repo, prepare_tool_file, print_snapshot_warnings, render_conflict_list,
    render_resolved, resolve_configured_tool, rewrite_and_replay_in, scan, select_side,
    write_stdout, CachedTrees, CheckoutReport, CliError, ConflictOrigin, ConflictSideArg, Entry,
    EntryKind, LazySigner, LockMode, ObjectId, ResolutionMode, RunContext, SystemClock, TreeCache,
    WcState, PREVIEW_CONTEXT_LINES, RESOLVE_JSON_SCHEMA,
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

#[cfg(test)]
pub(super) fn wizard_prompt(summary: &conflict::ConflictSummary) -> String {
    wizard_prompt_with_options(summary, true, false)
}

pub(super) fn wizard_prompt_with_options(
    summary: &conflict::ConflictSummary,
    allow_mark_resolved: bool,
    allow_hunks: bool,
) -> String {
    let hunk_opt = if allow_hunks { "h=hunks, " } else { "" };
    let mark_opt = if allow_mark_resolved {
        ", r=mark-resolved"
    } else {
        ""
    };
    if summary.is_multi_sided() {
        let base_opt = match summary.bases.len() {
            0 => String::new(),
            1 => ", base-1".to_owned(),
            m => format!(", base-1..=base-{m}"),
        };
        return format!(
            "Action [p=preview, {hunk_opt}side-1..=side-{}{base_opt}, m=mergetool{mark_opt}, s=skip, q=quit]: ",
            summary.adds.len(),
        );
    }
    let (cur, base, oth) = conflict::side_labels(summary.origin);
    match summary.origin {
        ConflictOrigin::UndoRun => format!(
            "Action [p=preview, {hunk_opt}c={cur}, a={base}, t={oth}, m=mergetool{mark_opt}, s=skip, q=quit]: "
        ),
        ConflictOrigin::Merge | ConflictOrigin::Rebase => format!(
            "Action [p=preview, {hunk_opt}o={cur}, b={base}, t={oth}, m=mergetool{mark_opt}, s=skip, q=quit]: "
        ),
    }
}

pub(super) fn unrecognized_action_message(
    summary: &conflict::ConflictSummary,
    allow_mark_resolved: bool,
    allow_hunks: bool,
) -> String {
    let h_opt = if allow_hunks { "h, " } else { "" };
    let r_opt = if allow_mark_resolved { "r, " } else { "" };
    if summary.is_multi_sided() {
        let base_opt = match summary.bases.len() {
            0 => String::new(),
            1 => ", base-1".to_owned(),
            m => format!(", base-1..=base-{m}"),
        };
        return format!(
            "unrecognized action; enter p, {h_opt}side-1..=side-{}{base_opt}, m, {r_opt}s, or q\n",
            summary.adds.len(),
        );
    }
    format!("unrecognized action; enter p, {h_opt}o/c, b/a, t, m, {r_opt}s, or q\n")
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
    Ok(style_preview(&plain, ctx.presentation().style()))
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
    let mut resolved_count = 0usize;
    let mut skipped_count = 0usize;

    for (index, path) in target_paths.iter().enumerate() {
        let Some(snapshot) = load_wizard_file_snapshot(ctx, &current_rev_id, is_wc, path)? else {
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
            let disk_hunks = if is_wc && snapshot.summary.kind.is_text() {
                super::interactive_hunk::count_disk_hunks(ctx, path)?
            } else {
                0
            };
            let allow_hunks = disk_hunks > 1;
            let prompt = wizard_prompt_with_options(&snapshot.summary, is_wc, allow_hunks);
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
                        Ok(super::interactive_hunk::HunkStepOutcome::ResolvedFile(new_rev)) => {
                            current_rev_id = new_rev;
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
                    if !is_wc {
                        write_out(
                            output,
                            &unrecognized_action_message(&snapshot.summary, false, allow_hunks),
                        )?;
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
                        Ok((how, new_rev, report)) => {
                            current_rev_id = new_rev;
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
                "m" | "mergetool" | "merge" => {
                    match run_wizard_mergetool(
                        ctx,
                        force,
                        &current_rev_id,
                        is_wc,
                        path,
                        &snapshot.conflict_id,
                    ) {
                        Ok((how, new_rev, report)) => {
                            current_rev_id = new_rev;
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
                            &current_rev_id,
                            is_wc,
                            path,
                            &snapshot.conflict_id,
                            ResolutionMode::Take(side_arg),
                        ) {
                            Ok((how, new_rev, report)) => {
                                current_rev_id = new_rev;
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
                        write_out(
                            output,
                            &unrecognized_action_message(&snapshot.summary, is_wc, allow_hunks),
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
    target_rev: &ObjectId,
    is_wc: bool,
    path: &[u8],
    expected_conflict_id: &ObjectId,
) -> Result<(String, ObjectId, Option<CheckoutReport>), CliError> {
    let key_store;
    let (tool, configured_cmd, verified_key_store) = {
        let repo = ctx.open_repo(LockMode::Read)?;
        let (tool, configured_cmd) = resolve_configured_tool(&repo, None, None)?;
        mergetool::validate_tool(&tool, configured_cmd.as_deref())?;
        key_store = crate::keys::device_key_store()?;
        let verified_key_store =
            crate::keys::ensure_key_store_outside_repo(repo.root(), &key_store)?;
        (tool, configured_cmd, verified_key_store)
    };
    let prepared = prepare_tool_file(ctx, target_rev, is_wc, path)?;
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
    let (new_rev, checkout_report, _auto_resolved) = commit_tool_resolution(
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
    Ok((
        format!("merged with {}", escape(tool.as_bytes())),
        new_rev,
        checkout_report,
    ))
}

pub(super) fn commit_wizard_resolution(
    ctx: &RunContext,
    force: bool,
    target_rev: &ObjectId,
    is_wc: bool,
    path: &[u8],
    expected_conflict_id: &ObjectId,
    mode: ResolutionMode,
) -> Result<(String, ObjectId, Option<CheckoutReport>), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    crate::commands::undo::refuse_git_in_progress(&repo, force)?;
    let mut idx = crate::commands::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
    let mut bridge = crate::commands::prepare_before_snapshot_allowing_rebase(
        &repo, &mut idx, &signer, &signer,
    )?;

    let pre_target = if is_wc {
        load_target_revision(&repo, &idx, None)?
    } else {
        load_revision_by_id(&repo, &idx, target_rev)?
    };
    let mut pre_cache = open_tree_cache_for_root(
        &repo,
        repo.store(),
        &pre_target.change.tree,
        bridge.take_cached_trees(),
    );
    let pre_entry = verify_expected_conflict(
        &mut pre_cache,
        &pre_target.change.tree,
        path,
        expected_conflict_id,
    )?;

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

    let preserve_paths: Vec<Vec<u8>> = if is_wc {
        collect_all_conflict_paths(&mut pre_cache, &pre_target.change.tree)?
    } else {
        Vec::new()
    };
    bridge.set_cached_trees(pre_cache.into_cached_trees());

    let report = scan::snapshot_preserving_conflicts_with_context(
        &repo,
        &mut idx,
        &signer,
        &preserve_paths,
        &mut bridge,
    )?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let prepared = (|| -> Result<
        (String, cache::PendingCacheEntry, super::RewritePlan, CachedTrees),
        CliError,
    > {
        let target = if is_wc {
            load_target_revision(&repo, &idx, None)?
        } else {
            load_revision_by_id(&repo, &idx, target_rev)?
        };
        let wc_state = match (mode, bridge.wc_state()) {
            (ResolutionMode::MarkResolved { .. }, Some(state)) => state.clone(),
            (ResolutionMode::MarkResolved { .. }, None) => WcState::load(&repo)?,
            (ResolutionMode::Take(_), _) => WcState::default(),
        };
        let cached_trees = bridge.take_cached_trees();
        repo.with_store_batch(|batch| {
            let mut cache =
                open_tree_cache_for_root(&repo, batch, &target.change.tree, cached_trees);
            let entry = verify_expected_conflict(
                &mut cache,
                &target.change.tree,
                path,
                expected_conflict_id,
            )?;
            let conflict = load_conflict(&repo, &entry.target)?;
            let (resolved_entry, how) = match mode {
                ResolutionMode::Take(side_arg) => {
                    let side = select_side(&conflict, side_arg, path)?;
                    let resolved = apply_conflict_side(batch, side)?;
                    (
                        resolved,
                        format!("took {}", side_arg.label_for_origin(conflict.origin)),
                    )
                }
                ResolutionMode::MarkResolved { allow_markers } => {
                    let resolved = apply_disk_state(
                        &repo,
                        batch,
                        path,
                        &conflict,
                        &wc_state,
                        allow_markers,
                    )?;
                    (resolved, "marked resolved".to_owned())
                }
            };
            let cached = cache::extract_cached_resolution(resolved_entry.as_ref());
            let cache_entry = cache::PendingCacheEntry {
                conflict,
                path: path.to_vec(),
                resolution: cached,
            };
            let mut changes = BTreeMap::new();
            changes.insert(path.to_vec(), resolved_entry);
            let target_tree = cache.patch_tree(batch, &target.change.tree, &changes)?;
            let rewrite = rewrite_and_replay_in(
                &repo,
                batch,
                &mut cache,
                &target.view,
                &target.rev_id,
                &target.change,
                target_tree,
            )?;
            Ok((how, cache_entry, rewrite, cache.into_cached_trees()))
        })
    })();

    let (how, cache_entry, rewrite, cached_trees) = match prepared {
        Ok(v) => v,
        Err(err) => return Err(after_snapshot(snapshot_op.as_ref(), err)),
    };

    let (op, checkout_report) = execute_rewrite_tx(
        &repo,
        &mut idx,
        &signer,
        &rewrite,
        Some(cached_trees),
        &mut bridge,
    )
    .map_err(|err| {
        if matches!(err, CliError::RecordedThenFailed { .. }) {
            err
        } else {
            after_snapshot(snapshot_op.as_ref(), err)
        }
    })?;
    cache::record_entries_best_effort(&repo, &[cache_entry]);
    crate::commands::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)).map_err(
        |source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        },
    )?;
    Ok((how, rewrite.resolved_id, checkout_report))
}

pub(super) fn verify_expected_conflict(
    cache: &mut TreeCache<'_>,
    root: &ObjectId,
    path: &[u8],
    expected_conflict_id: &ObjectId,
) -> Result<Entry, CliError> {
    match cache.entry_at(root, path)? {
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
    let mut cache = open_tree_cache(&repo, repo.store());
    let folding = repo.config().name_folding();
    let target_entries = if all {
        let entries = super::tree_lookup::resolve_optional_list_conflicts(
            &repo,
            ctx,
            &mut cache,
            &target.change.tree,
            &[],
        )?;
        if entries.is_empty() {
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
        entries
    } else {
        let paths = paths_for_repo(&repo, ctx.work_dir(), raw_paths)?;
        super::tree_lookup::resolve_target_conflicts(
            &mut cache,
            &target.change.tree,
            false,
            &paths,
            folding,
        )?
    };

    if as_json {
        return super::hunk::show_conflicts_json(&repo, ctx, &target, &target_entries);
    }

    let style = ctx.presentation().style();
    let mut out = String::new();
    for (idx, (path, entry)) in target_entries.iter().enumerate() {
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

pub(super) use super::preview_style::style_preview;
