//! Drift-checked wave landing for `ord merge --from-rehearsal <PATH> --wave <N>`.

use std::io::{self, BufRead};

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use super::dry_run::run_dry_run;
use super::editor;
use super::integrate::{
    after_snapshot, dedup_preserving_order, ensure_no_existing_conflicts, load_change,
    load_current_view, merge_base_tree, rev_prefix,
};
use super::merge::{
    apply_merge_plan_locked, render_merge_dry_run, resolve_active_base, MergeArgs, MergeOutcomePlan,
};
use super::message;
use super::save::{attached_sync_point_branch, branch_to_move, print_snapshot_warnings};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::keys::LazySigner;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

/// Drift-verified wave parameters supplied by the CLI rehearsal bridge to
/// [`merge_rehearsal_wave`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RehearsalWaveMerge {
    /// 1-indexed wave number.
    pub wave: usize,
    /// Pinned base revision.
    pub base_rev: ObjectId,
    /// Pinned base tree digest.
    pub base_tree: ObjectId,
    /// Pinned wave member revisions in wave order.
    pub member_revs: Vec<ObjectId>,
    /// Pinned verified aggregate wave tree digest.
    pub expected_tree: ObjectId,
}

/// Lands a verified conflict-free wave from a saved rehearsal plan, checking
/// drift via `verify` before mutating any repository state, asserting zero
/// conflicts and exact `expected_tree` match, and recording one signed
/// `op_type::MERGE` operation (or previewing under `--dry-run`).
pub fn merge_rehearsal_wave<F>(
    args: &MergeArgs,
    ctx: &RunContext,
    verify: F,
) -> Result<(), CliError>
where
    F: Fn(&Repo, &OpIndex) -> Result<RehearsalWaveMerge, CliError>,
{
    let stdin = io::stdin();
    let mut input = stdin.lock();
    if args.dry_run {
        return merge_rehearsal_wave_dry_run(args, ctx, &mut input, verify);
    }
    let key_store = crate::keys::device_key_store()?;
    merge_rehearsal_wave_with_terminal_and_input(
        args,
        ctx,
        &key_store,
        ctx.stdin_is_interactive(),
        &mut input,
        verify,
        None,
    )
}

/// Test-only entrypoint allowing integration tests to exercise interactive TTY
/// prompting for rehearsal wave merges deterministically without allocating a
/// platform PTY.
///
/// When `on_editor` is `Some`, the callback is invoked in-process with the
/// generated prompt template right after the repository read lock is released,
/// and its returned raw text is parsed via [`editor::parse_edited_message`]
/// instead of spawning `$EDITOR`.
#[cfg(any(test, debug_assertions))]
#[allow(clippy::type_complexity)]
pub fn merge_rehearsal_wave_with_terminal_for_test<F>(
    args: &MergeArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
    verify: F,
    on_editor: Option<&mut dyn FnMut(&str) -> Result<String, CliError>>,
) -> Result<(), CliError>
where
    F: Fn(&Repo, &OpIndex) -> Result<RehearsalWaveMerge, CliError>,
{
    let mut empty: &[u8] = &[];
    merge_rehearsal_wave_with_terminal_and_input(
        args,
        ctx,
        key_store,
        is_terminal,
        &mut empty,
        verify,
        on_editor,
    )
}

fn merge_rehearsal_wave_dry_run<F>(
    args: &MergeArgs,
    ctx: &RunContext,
    input: &mut dyn BufRead,
    verify: F,
) -> Result<(), CliError>
where
    F: Fn(&Repo, &OpIndex) -> Result<RehearsalWaveMerge, CliError>,
{
    args.message.validate(false, "")?;
    let explicit_message = message::read_message_source(&args.message, ctx, input)?;
    run_dry_run(ctx, args.force, "ord merge", |state| {
        let wave = verify(state.repo, state.idx)?;
        let trailers = message::resolve_trailers(&args.message, state.repo)?;
        let composed =
            message::compose_message(explicit_message.as_deref().unwrap_or(""), &trailers);
        let view = state.effective_view()?;
        let plan = compute_wave_merge(
            state.repo,
            state.overlay,
            state.idx,
            &view,
            &wave,
            (!composed.is_empty()).then_some(composed.as_str()),
            true,
        )?;
        render_merge_dry_run(ctx, state.overlay, plan)
    })
}

#[allow(clippy::type_complexity)]
fn merge_rehearsal_wave_with_terminal_and_input<F>(
    args: &MergeArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
    input: &mut dyn BufRead,
    verify: F,
    on_editor: Option<&mut dyn FnMut(&str) -> Result<String, CliError>>,
) -> Result<(), CliError>
where
    F: Fn(&Repo, &OpIndex) -> Result<RehearsalWaveMerge, CliError>,
{
    args.message.validate(false, "")?;
    if args.dry_run {
        return merge_rehearsal_wave_dry_run(args, ctx, input, verify);
    }

    let explicit_message = message::read_message_source(&args.message, ctx, input)?;
    let message = if explicit_message.is_none() && ctx.is_interactive(is_terminal) && !ctx.is_json()
    {
        let (editor_spec, template) = {
            let repo = ctx.open_repo(LockMode::Read)?;
            super::bisect::refuse_bisect_in_progress(&repo)?;
            refuse_git_in_progress(&repo, args.force)?;
            let _ = message::resolve_trailers(&args.message, &repo)?;
            let idx = super::open_index_read_only(&repo)?;
            let wave = verify(&repo, &idx)?;
            let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
            let view = verify_active_base_with_scan(&repo, &overlay, &idx, &wave.base_rev)?;
            let template = prepare_wave_merge_prompt(&repo, &overlay, &view, &wave)?;
            let editor_spec = if on_editor.is_some() {
                None
            } else {
                Some(editor::resolve_interactive_editor_for_repo(
                    &repo,
                    ctx,
                    is_terminal,
                    "ord merge",
                    "pass '-m <MESSAGE>' or '-F <PATH>' to provide a merge message without launching an editor",
                )?)
            };
            (editor_spec, template)
        };
        // `repo` and its read lock are dropped before prompting or invoking the callback.
        let edited = if let Some(callback) = on_editor {
            let raw = callback(&template)?;
            editor::parse_edited_message(&raw)?
        } else {
            let Some(spec) = editor_spec else {
                return Err(CliError::Io {
                    path: ctx.external_dir().to_path_buf(),
                    source: io::Error::other("missing resolved editor specification"),
                });
            };
            editor::prompt_message_with(&spec, &template)?
        };
        Some(edited)
    } else {
        explicit_message
    };

    let repo = ctx.open_repo(LockMode::Write)?;
    super::bisect::refuse_bisect_in_progress(&repo)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;

    // Re-verify rehearsal pins and active workspace base BEFORE `super::prepare`
    // so any drift error (including drift while `$EDITOR` was open) leaves the
    // repository completely untouched.
    let initial_wave = verify(&repo, &idx)?;
    {
        let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
        let _ = verify_active_base_with_scan(&repo, &overlay, &idx, &initial_wave.base_rev)?;
    }

    let signer =
        LazySigner::new(&repo, key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let plan = (|| -> Result<MergeOutcomePlan, CliError> {
        let wave = verify(&repo, &idx)?;
        let trailers = message::resolve_trailers(&args.message, &repo)?;
        let composed = message::compose_message(message.as_deref().unwrap_or(""), &trailers);
        let view = load_current_view(repo.store(), &idx)?;
        repo.with_store_batch(|batch| {
            compute_wave_merge(
                &repo,
                batch,
                &idx,
                &view,
                &wave,
                (!composed.is_empty()).then_some(composed.as_str()),
                false,
            )
        })
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    apply_merge_plan_locked(
        &repo,
        &mut idx,
        &signer,
        plan,
        snapshot_op.as_ref(),
        ctx,
        &mut bridge,
        ctx.is_json(),
    )
}

fn verify_active_base_with_scan(
    repo: &Repo,
    overlay: &ScanOverlayStore<'_>,
    idx: &OpIndex,
    expected_base: &ObjectId,
) -> Result<View, CliError> {
    let view = load_current_view(overlay, idx)?;
    verify_active_base(repo, overlay, &view, expected_base)?;
    if idx.current_view().is_some() {
        let scan = scan_revision_with_store(repo, idx, &[], overlay)?;
        if let Some((sim_view, _)) = scan.changed {
            verify_active_base(repo, overlay, &sim_view, expected_base)?;
        }
    }
    Ok(view)
}

fn prepare_wave_merge_prompt(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    wave: &RehearsalWaveMerge,
) -> Result<String, CliError> {
    let active_wc = repo.workspace_working_copy(view)?;
    let actual_base_tree = load_change(store, &wave.base_rev)?.tree;
    if actual_base_tree != wave.base_tree {
        return Err(CliError::Rehearse(format!(
            "refusing stale rehearsal: base '{}' tree digest mismatch (pinned '{}', local '{}')",
            wave.base_rev.render(),
            wave.base_tree.render(),
            actual_base_tree.render(),
        )));
    }

    let mut raw_parents = Vec::with_capacity(wave.member_revs.len().saturating_add(1));
    raw_parents.push(wave.base_rev.clone());
    raw_parents.extend(wave.member_revs.iter().cloned());
    let parents = dedup_preserving_order(raw_parents);

    let mut cache = TreeCache::new(store);
    cache.load_local_stats(repo);
    for parent_id in &parents {
        let change = load_change(store, parent_id)?;
        ensure_no_existing_conflicts(&mut cache, parent_id, &change, active_wc, "merge")?;
    }

    let mut out = format!(
        "\n# Please enter the description for this merge. Lines starting\n\
         # with '#' will be ignored, and an empty message aborts the merge.\n#\n\
         # Landing rehearsal wave {}:\n\
         # Merging parents:\n",
        wave.wave
    );
    for parent_id in &parents {
        let change = load_change(store, parent_id)?;
        let change_prefix: String = change.id.render().chars().take(8).collect();
        out.push_str(&format!(
            "#   {} ({change_prefix})\n",
            rev_prefix(parent_id)
        ));
    }
    Ok(out)
}

fn verify_active_base(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    expected_base: &ObjectId,
) -> Result<(), CliError> {
    let active_wc = repo.workspace_working_copy(view)?;
    let wc_change = load_change(store, active_wc)?;
    let ours = resolve_active_base(store, active_wc, &wc_change)?;
    if ours != *expected_base {
        return Err(CliError::Rehearse(format!(
            "refusing stale rehearsal: active workspace base '{}' does not match pinned base '{}'",
            ours.render(),
            expected_base.render(),
        )));
    }
    Ok(())
}

fn compute_wave_merge(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    wave: &RehearsalWaveMerge,
    message: Option<&str>,
    dry_run: bool,
) -> Result<MergeOutcomePlan, CliError> {
    let hash_alg = repo.config().hash;
    let active_wc = repo.workspace_working_copy(view)?;
    let wc_change = load_change(store, active_wc)?;
    verify_active_base(repo, store, view, &wave.base_rev)?;

    let actual_base_tree = load_change(store, &wave.base_rev)?.tree;
    if actual_base_tree != wave.base_tree {
        return Err(CliError::Rehearse(format!(
            "refusing stale rehearsal: base '{}' tree digest mismatch (pinned '{}', local '{}')",
            wave.base_rev.render(),
            wave.base_tree.render(),
            actual_base_tree.render(),
        )));
    }

    let mut raw_parents = Vec::with_capacity(wave.member_revs.len().saturating_add(1));
    raw_parents.push(wave.base_rev.clone());
    raw_parents.extend(wave.member_revs.iter().cloned());
    let parents = dedup_preserving_order(raw_parents);

    let mut cache = TreeCache::new(store);
    cache.load_local_stats(repo);
    cache.load_commit_graph(repo);
    for parent_id in &parents {
        let change = load_change(store, parent_id)?;
        ensure_no_existing_conflicts(&mut cache, parent_id, &change, active_wc, "merge")?;
    }

    let mut acc_tree: Option<ObjectId> = None;
    for member_rev in &wave.member_revs {
        let mb = merge_base_tree(&mut cache, hash_alg, &wave.base_rev, member_rev)?;
        let member_tree = load_change(store, member_rev)?.tree;
        let integrated = tree_merge::merge_trees_deterministic(
            &mut cache,
            hash_alg,
            &mb,
            &wave.base_tree,
            &member_tree,
            ConflictOrigin::Merge,
        )?;
        if !integrated.conflicts.is_empty() {
            return Err(CliError::Rehearse(format!(
                "refusing wave {}: integrating '{}' onto base produced {} unexpected conflict(s)",
                wave.wave,
                member_rev.render(),
                integrated.conflicts.len()
            )));
        }
        acc_tree = Some(match acc_tree {
            None => integrated.tree,
            Some(prev) => {
                let merged = tree_merge::merge_trees_deterministic(
                    &mut cache,
                    hash_alg,
                    &wave.base_tree,
                    &prev,
                    &integrated.tree,
                    ConflictOrigin::Merge,
                )?;
                if !merged.conflicts.is_empty() {
                    return Err(CliError::Rehearse(format!(
                        "refusing wave {}: aggregate merge produced {} unexpected conflict(s)",
                        wave.wave,
                        merged.conflicts.len()
                    )));
                }
                merged.tree
            }
        });
    }

    let acc_tree = acc_tree.ok_or_else(|| {
        CliError::Rehearse(format!(
            "refusing wave {}: wave contains no candidates",
            wave.wave
        ))
    })?;
    if acc_tree != wave.expected_tree {
        return Err(CliError::Rehearse(format!(
            "refusing wave {}: computed merge tree '{}' does not match pinned wave tree '{}'",
            wave.wave,
            acc_tree.render(),
            wave.expected_tree.render(),
        )));
    }

    let attached = attached_sync_point_branch(repo, idx)?;
    let now = SystemClock.now();
    let description = message.unwrap_or("").as_bytes().to_vec();
    let merge_change = Change {
        id: ChangeId::random()?,
        parents: parents.clone(),
        predecessors: Vec::new(),
        tree: acc_tree.clone(),
        description: description.clone(),
        time: now,
    };
    let merge_id = store.put(&merge_change.encode()?)?;

    let next_wc_change = Change {
        id: ChangeId::random()?,
        parents: vec![merge_id.clone()],
        predecessors: Vec::new(),
        tree: acc_tree.clone(),
        description: Vec::new(),
        time: now,
    };
    let next_wc_id = store.put(&next_wc_change.encode()?)?;

    let mut branches = view.branches().to_vec();
    if let Some(branch) = branch_to_move(view, Some(&wave.base_rev), &attached) {
        branches.retain(|(n, _)| n.as_slice() != branch.as_slice());
        branches.push((branch, merge_id.clone()));
    }
    let next_view =
        repo.with_workspace_revision(&view.with_branches(branches)?, next_wc_id.clone())?;

    let verb = if dry_run { "would merge" } else { "merged" };
    let mut summary = format!(
        "{verb} wave {} ({} parents) into {} ({})",
        wave.wave,
        parents.len(),
        merge_change.id.render(),
        rev_prefix(&merge_id)
    );
    if !description.is_empty() {
        summary.push_str(": ");
        summary.push_str(&escape(&description));
    }
    summary.push('\n');

    if !dry_run {
        cache.persist_local_stats(repo);
    }

    Ok(MergeOutcomePlan::Apply {
        old_wc_tree: wc_change.tree,
        new_wc_tree: acc_tree,
        next_view: Box::new(next_view),
        created: vec![merge_id, next_wc_id],
        summary,
        conflicted_revs: Vec::new(),
        auto_resolved_paths: Vec::new(),
    })
}
