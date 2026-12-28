//! Atomic interactive rebase (`ord rebase -i <base>` / `ord rebase -i -s <rev>`).
//!
//! Lifecycle:
//! 1. Acquire `LockMode::Read`, discover the linear commit stack, validate no
//!    merge commits or existing conflicts, resolve the editor, render the todo
//!    template, and **drop the read lock**.
//! 2. Launch the external editor for the todo list, parse & validate the plan,
//!    and prompt for any `reword` or `squash` commit messages while no locks
//!    are held.
//! 3. Acquire `LockMode::Write`, snapshot any working-copy changes, execute the
//!    entire plan inside one store batch, record a single `op_type::REBASE`
//!    operation with conflict preservation, checkout if needed, and emit
//!    `pqvcs/rebase/v1` JSON or human output.

use std::collections::{HashMap, HashSet};
use std::io::{self, IsTerminal};

use pqvcs_cli_engine::commands::rebase_state::TodoStep;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, View};
use pqvcs_kernel::store::ObjectStore;

use super::super::editor::{self, EditorCommand};
use super::super::integrate::{
    after_snapshot, dedup_preserving_order, descendants_of, ensure_no_existing_conflicts,
    load_change, load_current_view, parents_tree, reachable_children, resolve_single, rev_prefix,
    topo_sort,
};
use super::super::save::print_snapshot_warnings;
use super::super::undo::refuse_git_in_progress;
use super::super::RunContext;
use super::todo::{edit_todo_file, parse_todo_plan, render_todo_template, StackItem};
use super::{
    build_rebase_plan_with_fallbacks, emit_noop_rebase, record_and_emit_rebase_plan,
    replay_revision, RebaseArgs, RebasePlan,
};
use crate::error::CliError;
use crate::keys::LazySigner;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

/// One execution unit in a validated interactive rebase plan: a leading
/// `pick`/`reword` revision plus zero or more folded `squash`/`fixup` revisions.
struct ExecutionGroup {
    head_id: ObjectId,
    folds: Vec<ObjectId>,
    final_description: Vec<u8>,
}

struct DiscoveredStack {
    original_base: Option<ObjectId>,
    target_base: Option<ObjectId>,
    stack: Vec<StackItem>,
    trailing_wc: Option<ObjectId>,
}

/// Snapshot of the interactive rebase scope collected under `LockMode::Read`
/// before releasing all locks to run the external editor.
struct PreparedInteractive {
    editor_spec: Option<EditorCommand>,
    original_base: Option<ObjectId>,
    target_base: Option<ObjectId>,
    stack: Vec<StackItem>,
    trailing_wc: Option<ObjectId>,
    /// If the active working copy was simulated from unsaved disk edits during
    /// Phase 1, records `(sim_wc_id, sim_wc_tree)` so Phase 3 can remap it to
    /// the freshly snapshotted working copy revision.
    simulated_wc: Option<(ObjectId, ObjectId)>,
}

/// Runs `ord rebase -i` / `--interactive` and `--exec` through one unified
/// discovery, todo parsing, and mode-selection pipeline.
pub(super) fn rebase_interactive(args: &RebaseArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return Err(CliError::Integrate(
            "cannot combine --interactive with --dry-run".to_owned(),
        ));
    }
    if args.insert_after.is_some() || args.insert_before.is_some() {
        return Err(CliError::Integrate(
            "cannot combine --interactive with --insert-after or --insert-before".to_owned(),
        ));
    }
    if args.interactive && args.revision.is_some() {
        return Err(CliError::Integrate(
            "cannot combine --interactive with -r/--revision; pass <base> or -s <rev>".to_owned(),
        ));
    }

    let is_terminal = io::stdin().is_terminal();

    // Phase 1: Inspect the repository under `LockMode::Read`, validate guards,
    // range, and editor availability, then drop the lock before spawning any editor.
    let prepared = {
        let repo = ctx.open_repo(LockMode::Read)?;
        super::super::rebase_state::refuse_rebase_in_progress(&repo)?;
        super::super::bisect::refuse_bisect_in_progress(&repo)?;
        refuse_git_in_progress(&repo, args.force)?;

        let editor_spec = if args.interactive {
            Some(resolve_interactive_editor(&repo, is_terminal)?)
        } else {
            None
        };

        let idx = super::super::open_index_read_only(&repo)?;
        let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
        let simulated = if idx.current_view().is_some() {
            let scan = scan_revision_with_store(&repo, &idx, &[], &overlay)?;
            scan.changed.map(|(view, _)| view)
        } else {
            None
        };
        let (view, simulated_wc) = match simulated {
            Some(sim_view) => {
                let sim_wc_id = repo.workspace_working_copy(&sim_view)?.clone();
                let sim_wc_tree = load_change(&overlay, &sim_wc_id)?.tree;
                (sim_view, Some((sim_wc_id, sim_wc_tree)))
            }
            None => (load_current_view(&overlay, &idx)?, None),
        };

        let discovered = discover_linear_stack(&repo, &overlay, &idx, &view, args)?;

        PreparedInteractive {
            editor_spec,
            original_base: discovered.original_base,
            target_base: discovered.target_base,
            stack: discovered.stack,
            trailing_wc: discovered.trailing_wc,
            simulated_wc,
        }
    };
    // All repository locks are released before launching external editors.

    if prepared.stack.is_empty() {
        return emit_noop_rebase(ctx, None);
    }

    // Phase 2: Edit or synthesize the todo plan while unlocked.
    let steps = if let Some(spec) = &prepared.editor_spec {
        let template =
            render_todo_template(prepared.target_base.as_ref(), &prepared.stack, &args.exec);
        let raw_plan = edit_todo_file(spec, &template)?;
        let allowed_revs: Vec<ObjectId> = prepared.stack.iter().map(|s| s.rev_id.clone()).collect();
        parse_todo_plan(&raw_plan, &allowed_revs)?
    } else {
        let mut generated = Vec::new();
        for item in &prepared.stack {
            generated.push(TodoStep::Pick(item.rev_id.clone()));
            for cmd in &args.exec {
                generated.push(TodoStep::Exec(cmd.clone()));
            }
        }
        generated
    };

    // Select execution mode from the parsed todo steps rather than CLI flags.
    let needs_stateful = steps
        .iter()
        .any(|step| matches!(step, TodoStep::Edit(_) | TodoStep::Exec(_)));
    if needs_stateful {
        return super::super::rebase_interactive::start_stateful_plan(
            prepared.target_base,
            prepared.trailing_wc,
            prepared.simulated_wc,
            steps,
            args.force,
            ctx,
        );
    }

    let is_noop = prepared.target_base == prepared.original_base
        && steps.len() == prepared.stack.len()
        && steps
            .iter()
            .zip(&prepared.stack)
            .all(|(step, item)| matches!(step, TodoStep::Pick(id) if *id == item.rev_id));
    if is_noop {
        return emit_noop_rebase(ctx, None);
    }

    let desc_by_rev: HashMap<ObjectId, Vec<u8>> = prepared
        .stack
        .iter()
        .map(|s| (s.rev_id.clone(), s.description.clone()))
        .collect();
    let groups = build_execution_groups(prepared.editor_spec.as_ref(), &steps, &desc_by_rev)?;

    // Phase 3: Acquire `LockMode::Write`, snapshot any WC edits, execute the
    // entire plan atomically inside one store batch, and record one REBASE op.
    let repo = ctx.open_repo(LockMode::Write)?;
    super::super::rebase_state::refuse_rebase_in_progress(&repo)?;
    super::super::bisect::refuse_bisect_in_progress(&repo)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = super::super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let Some(plan) = (|| -> Result<Option<RebasePlan>, CliError> {
        let view = load_current_view(repo.store(), &idx)?;
        repo.with_store_batch(|batch| {
            execute_interactive_plan(&repo, batch, &view, &prepared, &groups)
        })
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?
    else {
        return emit_noop_rebase(ctx, snapshot_op.as_ref());
    };

    record_and_emit_rebase_plan(
        &repo,
        &mut idx,
        &signer,
        &mut bridge,
        snapshot_op.as_ref(),
        plan,
        ctx,
    )
}

fn resolve_interactive_editor(repo: &Repo, is_terminal: bool) -> Result<EditorCommand, CliError> {
    if !is_terminal && !has_explicit_editor(repo)? {
        return Err(CliError::Editor(
            "ord rebase -i/--interactive requires an interactive terminal or an explicitly configured editor ($VISUAL, $EDITOR, or core.editor)"
                .to_owned(),
        ));
    }
    editor::resolve_editor_for_repo(repo)
}

fn has_explicit_editor(repo: &Repo) -> Result<bool, CliError> {
    let has_env = |var: &str| {
        crate::env::var(var)
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
    };
    if has_env("VISUAL") || has_env("EDITOR") {
        return Ok(true);
    }
    let prefs = crate::prefs::LayeredPreferences::load(Some(repo.dir()))?;
    if prefs
        .local()
        .get(&crate::prefs::PrefKey::CoreEditor)
        .or_else(|| prefs.global().get(&crate::prefs::PrefKey::CoreEditor))
        .is_some_and(|v| !v.trim().is_empty())
    {
        return Ok(true);
    }
    if pqvcs_cli_git::git::colocate::is_colocated(repo)
        && let Ok(pqvcs_cli_git::git::config::FoundGitConfig::Ready(_, git_config)) =
            pqvcs_cli_git::git::config::find_and_read_read_only(repo)
        && let Some(bytes) = git_config.editor
        && let Ok(s) = String::from_utf8(bytes)
        && !s.trim().is_empty()
    {
        return Ok(true);
    }
    Ok(false)
}

/// Discovers the linear range of revisions to edit in oldest-first order, plus
/// `(original_base, target_base, stack, trailing_wc)`.
fn discover_linear_stack(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &RebaseArgs,
) -> Result<DiscoveredStack, CliError> {
    let active_wc = repo.workspace_working_copy(view)?.clone();
    let children = reachable_children(store, view)?;
    let mut cache = TreeCache::new(store);

    if args.destination.len() > 1 {
        return Err(CliError::Integrate(
            "interactive rebase supports at most one -d/--destination base revision".to_owned(),
        ));
    }
    let explicit_dest = match args.destination.first() {
        Some(expr) => Some(resolve_single(repo, store, idx, view, expr)?),
        None => None,
    };

    let (original_base, target_base, rev_ids, trailing_wc) = if let Some(rev_expr) =
        args.revision.as_deref()
    {
        let target = resolve_single(repo, store, idx, view, rev_expr)?;
        let target_change = load_change(store, &target)?;
        let orig_base = target_change.parents.first().cloned();
        let tgt_base = explicit_dest.or_else(|| orig_base.clone());
        (orig_base, tgt_base, vec![target], None)
    } else if let Some(src_expr) = args.source.as_deref() {
        if args.base.is_some() {
            return Err(CliError::Integrate(
                "cannot specify both -s/--source and a positional <BASE> with --interactive"
                    .to_owned(),
            ));
        }
        let start = resolve_single(repo, store, idx, view, src_expr)?;
        let start_change = load_change(store, &start)?;
        if start_change.parents.len() > 1 {
            return Err(CliError::Integrate(format!(
                    "interactive rebase only supports linear commit ranges; revision {} is a merge commit",
                    rev_prefix(&start),
                )));
        }
        let orig_base = start_change.parents.first().cloned();
        let tgt_base = explicit_dest.or_else(|| orig_base.clone());

        let mut chain = vec![start.clone()];
        let mut cur = start;
        while let Some(kids) = children.get(&cur) {
            if kids.is_empty() {
                break;
            }
            if kids.len() > 1 {
                return Err(CliError::Integrate(format!(
                        "interactive rebase only supports linear commit ranges; revision {} has multiple children",
                        rev_prefix(&cur),
                    )));
            }
            let Some(next) = kids.first().cloned() else {
                break;
            };
            let next_change = load_change(store, &next)?;
            if next_change.parents.len() > 1 {
                return Err(CliError::Integrate(format!(
                        "interactive rebase only supports linear commit ranges; revision {} is a merge commit",
                        rev_prefix(&next),
                    )));
            }
            chain.push(next.clone());
            cur = next;
        }

        let trailing = pop_trailing_empty_wc(store, &mut chain, &active_wc)?;
        (orig_base, tgt_base, chain, trailing)
    } else if let Some(base_expr) = args.base.as_deref() {
        let base_id = resolve_single(repo, store, idx, view, base_expr)?;
        let tgt_base = explicit_dest.unwrap_or_else(|| base_id.clone());
        let tip = match args.branch.as_deref() {
            Some(expr) => resolve_single(repo, store, idx, view, expr)?,
            None => active_wc.clone(),
        };

        let (mut cur, trailing) = if tip == active_wc && is_empty_unnamed_wc(store, &active_wc)? {
            let wc_change = load_change(store, &active_wc)?;
            match wc_change.parents.first() {
                Some(parent) => (parent.clone(), Some(active_wc.clone())),
                None => (tip.clone(), None),
            }
        } else {
            (tip.clone(), None)
        };

        let mut stack_rev = Vec::new();
        let mut visited = HashSet::new();
        while cur != base_id {
            if !visited.insert(cur.clone()) {
                return Err(CliError::Integrate(
                    "cycle detected while walking interactive rebase range".to_owned(),
                ));
            }
            let change = load_change(store, &cur)?;
            let Some(parent) = change.parents.first() else {
                return Err(CliError::Integrate(format!(
                    "base revision {} is not an ancestor of {}",
                    rev_prefix(&base_id),
                    rev_prefix(&tip),
                )));
            };
            if change.parents.len() > 1 {
                return Err(CliError::Integrate(format!(
                        "interactive rebase only supports linear commit ranges; revision {} is a merge commit",
                        rev_prefix(&cur),
                    )));
            }
            stack_rev.push(cur);
            cur = parent.clone();
        }
        stack_rev.reverse();
        (Some(base_id), Some(tgt_base), stack_rev, trailing)
    } else if let Some(dest_id) = explicit_dest {
        let tip = match args.branch.as_deref() {
            Some(expr) => resolve_single(repo, store, idx, view, expr)?,
            None => active_wc.clone(),
        };
        let (effective_tip, trailing) = if tip == active_wc
            && !view.branches().iter().any(|(_, b)| b == &active_wc)
            && is_empty_unnamed_wc(store, &active_wc)?
        {
            let wc_change = load_change(store, &active_wc)?;
            match wc_change.parents.first() {
                Some(parent) => (parent.clone(), Some(active_wc.clone())),
                None => (tip, None),
            }
        } else {
            (tip, None)
        };
        let dest_ancestors = revset::ancestors_of_with(store, vec![dest_id.clone()])?;
        let tip_ancestors = revset::ancestors_of_with(store, [effective_tip])?;
        let branch_only: HashSet<ObjectId> =
            tip_ancestors.difference(&dest_ancestors).cloned().collect();
        let order = topo_sort(store, &branch_only)?;
        for rev_id in &order {
            let change = load_change(store, rev_id)?;
            if change.parents.len() > 1 {
                return Err(CliError::Integrate(format!(
                    "interactive rebase only supports linear commit ranges; revision {} is a merge commit",
                    rev_prefix(rev_id),
                )));
            }
        }
        let orig_base = match order.first() {
            Some(first) => load_change(store, first)?.parents.first().cloned(),
            None => Some(dest_id.clone()),
        };
        (orig_base, Some(dest_id), order, trailing)
    } else {
        return Err(CliError::Integrate(
            "interactive rebase requires a base revision (e.g. `ord rebase -i <base>`), `-s <rev>`, or `-d <dest>`"
                .to_owned(),
        ));
    };

    // Validate no existing conflicts on base, stack revisions, and trailing WC.
    if let Some(base_id) = &target_base {
        let base_change = load_change(store, base_id)?;
        ensure_no_existing_conflicts(&mut cache, base_id, &base_change, &active_wc, "rebase onto")?;
    }

    let mut stack = Vec::with_capacity(rev_ids.len());
    for rev_id in &rev_ids {
        let change = load_change(store, rev_id)?;
        ensure_no_existing_conflicts(&mut cache, rev_id, &change, &active_wc, "rebase")?;
        stack.push(StackItem {
            rev_id: rev_id.clone(),
            description: change.description,
        });
    }
    if let Some(wc_id) = &trailing_wc {
        let wc_change = load_change(store, wc_id)?;
        ensure_no_existing_conflicts(&mut cache, wc_id, &wc_change, &active_wc, "rebase")?;
    }

    Ok(DiscoveredStack {
        original_base,
        target_base,
        stack,
        trailing_wc,
    })
}

fn is_empty_unnamed_wc(store: &dyn ObjectStore, rev_id: &ObjectId) -> Result<bool, CliError> {
    let change = load_change(store, rev_id)?;
    let [parent_id] = change.parents.as_slice() else {
        return Ok(false);
    };
    if !change.description.is_empty() {
        return Ok(false);
    }
    let parent = load_change(store, parent_id)?;
    Ok(change.tree == parent.tree)
}

fn pop_trailing_empty_wc(
    store: &dyn ObjectStore,
    chain: &mut Vec<ObjectId>,
    active_wc: &ObjectId,
) -> Result<Option<ObjectId>, CliError> {
    if chain.len() >= 2 && chain.last() == Some(active_wc) && is_empty_unnamed_wc(store, active_wc)?
    {
        return Ok(chain.pop());
    }
    Ok(None)
}

/// Groups validated non-pausing todo steps into execution units and prompts the
/// user's editor for any `reword` or `squash` descriptions (called while unlocked).
fn build_execution_groups(
    editor_spec: Option<&EditorCommand>,
    steps: &[TodoStep],
    desc_by_rev: &HashMap<ObjectId, Vec<u8>>,
) -> Result<Vec<ExecutionGroup>, CliError> {
    struct RawGroup {
        head_id: ObjectId,
        head_reword: bool,
        folds: Vec<(ObjectId, bool)>,
    }

    let mut raw_groups: Vec<RawGroup> = Vec::new();
    for step in steps {
        match step {
            TodoStep::Pick(rev_id) => raw_groups.push(RawGroup {
                head_id: rev_id.clone(),
                head_reword: false,
                folds: Vec::new(),
            }),
            TodoStep::Reword(rev_id) => raw_groups.push(RawGroup {
                head_id: rev_id.clone(),
                head_reword: true,
                folds: Vec::new(),
            }),
            TodoStep::Squash(rev_id) => {
                let last = raw_groups.last_mut().ok_or_else(|| {
                    CliError::Integrate(
                        "internal error: squash/fixup without preceding group".to_owned(),
                    )
                })?;
                last.folds.push((rev_id.clone(), true));
            }
            TodoStep::Fixup(rev_id) => {
                let last = raw_groups.last_mut().ok_or_else(|| {
                    CliError::Integrate(
                        "internal error: squash/fixup without preceding group".to_owned(),
                    )
                })?;
                last.folds.push((rev_id.clone(), false));
            }
            TodoStep::Drop(_) => {}
            TodoStep::Edit(_) | TodoStep::Exec(_) => {
                unreachable!("edit/exec plans route to stateful engine")
            }
        }
    }

    let mut groups = Vec::with_capacity(raw_groups.len());
    for group in raw_groups {
        let head_desc = desc_by_rev.get(&group.head_id).cloned().unwrap_or_default();
        let squash_revs: Vec<&ObjectId> = group
            .folds
            .iter()
            .filter_map(|(id, is_squash)| (*is_squash).then_some(id))
            .collect();

        let final_description = if !squash_revs.is_empty() {
            let spec = editor_spec.ok_or_else(|| {
                CliError::Editor("reword/squash requires a configured editor".to_owned())
            })?;
            let mut parts: Vec<&[u8]> = Vec::new();
            if !head_desc.is_empty() {
                parts.push(&head_desc);
            }
            for rev in &squash_revs {
                if let Some(d) = desc_by_rev.get(*rev)
                    && !d.is_empty()
                {
                    parts.push(d);
                }
            }
            let combined = join_descriptions(&parts);
            let total = squash_revs.len().saturating_add(1);
            let template = squash_message_template(&combined, total);
            editor::prompt_message_with(spec, &template)?.into_bytes()
        } else if group.head_reword {
            let spec = editor_spec.ok_or_else(|| {
                CliError::Editor("reword/squash requires a configured editor".to_owned())
            })?;
            let template = reword_message_template(&head_desc, &group.head_id);
            editor::prompt_message_with(spec, &template)?.into_bytes()
        } else {
            head_desc
        };

        groups.push(ExecutionGroup {
            head_id: group.head_id,
            folds: group.folds.into_iter().map(|(id, _)| id).collect(),
            final_description,
        });
    }

    Ok(groups)
}

fn join_descriptions(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b"\n\n");
        }
        out.extend_from_slice(part);
    }
    out
}

fn reword_message_template(existing: &[u8], rev_id: &ObjectId) -> String {
    let text = String::from_utf8_lossy(existing);
    let mut out = String::new();
    out.push_str(&text);
    if !text.ends_with('\n') && !text.is_empty() {
        out.push('\n');
    }
    out.push_str(&format!(
        "\n# Rewording revision {}.\n\
         # Lines starting with '#' will be ignored, and an empty message aborts.\n",
        rev_prefix(rev_id),
    ));
    out
}

fn squash_message_template(combined: &[u8], count: usize) -> String {
    let text = String::from_utf8_lossy(combined);
    let mut out = String::new();
    out.push_str(&text);
    if !text.ends_with('\n') && !text.is_empty() {
        out.push('\n');
    }
    out.push_str(&format!(
        "\n# This is a combination of {count} revisions.\n\
         # Lines starting with '#' will be ignored, and an empty message aborts.\n"
    ));
    out
}

fn execute_interactive_plan(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    prepared: &PreparedInteractive,
    groups: &[ExecutionGroup],
) -> Result<Option<RebasePlan>, CliError> {
    let hash_alg = repo.config().hash;
    let active_wc = repo.workspace_working_copy(view)?.clone();

    // If Phase 1 simulated an unsaved working copy, remap its temporary ID to
    // the freshly snapshotted working copy revision after verifying its tree.
    let remap_id = |id: &ObjectId| -> Result<ObjectId, CliError> {
        if let Some((sim_id, sim_tree)) = &prepared.simulated_wc
            && id == sim_id
        {
            let real_wc = load_change(store, &active_wc)?;
            if real_wc.tree != *sim_tree {
                return Err(CliError::Integrate(
                    "working copy changed while the interactive rebase editor was open; please retry"
                        .to_owned(),
                ));
            }
            return Ok(active_wc.clone());
        }
        Ok(id.clone())
    };

    let stack_ids: Vec<ObjectId> = prepared
        .stack
        .iter()
        .map(|s| remap_id(&s.rev_id))
        .collect::<Result<Vec<_>, _>>()?;
    let stack_set: HashSet<ObjectId> = stack_ids.iter().cloned().collect();
    let old_stack_tip = stack_ids.last().cloned();
    let trailing_wc = prepared.trailing_wc.as_ref().map(remap_id).transpose()?;

    let mut cache = TreeCache::new(store);
    let now = SystemClock.now();
    let mut rewritten: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut created: Vec<ObjectId> = Vec::new();
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();
    let mut current_tip: Option<ObjectId> = prepared.target_base.clone();

    for group in groups {
        let head_id = remap_id(&group.head_id)?;
        let fold_ids: Vec<ObjectId> = group
            .folds
            .iter()
            .map(remap_id)
            .collect::<Result<Vec<_>, _>>()?;
        let new_parents: Vec<ObjectId> = current_tip.iter().cloned().collect();

        let (new_id, conflicts) = replay_group(
            &mut cache,
            hash_alg,
            &head_id,
            &fold_ids,
            new_parents,
            group.final_description.clone(),
            now,
        )?;
        rewritten.insert(head_id, new_id.clone());
        for fold_id in fold_ids {
            rewritten.insert(fold_id, new_id.clone());
        }
        created.push(new_id.clone());
        if !conflicts.is_empty() {
            conflicted_revs.push((new_id.clone(), conflicts));
        }
        current_tip = Some(new_id);
    }

    // Compute fallback target for dropped revisions (nearest surviving
    // ancestor in the stack, or `target_base` if all preceding commits dropped).
    let mut dropped_fallback: HashMap<ObjectId, Option<ObjectId>> = HashMap::new();
    let mut last_surviving = prepared.target_base.clone();
    for rev_id in &stack_ids {
        if let Some(mapped) = rewritten.get(rev_id) {
            last_surviving = Some(mapped.clone());
        } else {
            dropped_fallback.insert(rev_id.clone(), last_surviving.clone());
        }
    }

    // Replay trailing empty working copy onto the new stack tip (or base).
    if let Some(wc_id) = &trailing_wc {
        let wc_change = load_change(store, wc_id)?;
        let new_parents: Vec<ObjectId> = current_tip.iter().cloned().collect();
        let (new_wc_id, conflicts) =
            replay_revision(&mut cache, hash_alg, wc_id, &wc_change, new_parents, now)?;
        rewritten.insert(wc_id.clone(), new_wc_id.clone());
        created.push(new_wc_id.clone());
        if !conflicts.is_empty() {
            conflicted_revs.push((new_wc_id, conflicts));
        }
    }

    // Replay any external descendants of stack revisions (e.g., side branches).
    let children = reachable_children(store, view)?;
    let all_descendants = descendants_of(stack_ids.iter().cloned(), &children);
    let mut external: HashSet<ObjectId> = all_descendants
        .into_iter()
        .filter(|id| !stack_set.contains(id) && trailing_wc.as_ref() != Some(id))
        .collect();
    if !external.is_empty() {
        let ext_order = topo_sort(store, &external)?;
        for rev_id in ext_order {
            let change = load_change(store, &rev_id)?;
            let mut new_parents = Vec::new();
            for p in &change.parents {
                if old_stack_tip.as_ref() == Some(p) {
                    if let Some(tip) = &current_tip {
                        new_parents.push(tip.clone());
                    }
                } else if let Some(mapped) = rewritten.get(p) {
                    new_parents.push(mapped.clone());
                } else if let Some(fallback) = dropped_fallback.get(p) {
                    if let Some(fb) = fallback {
                        new_parents.push(fb.clone());
                    }
                } else {
                    new_parents.push(p.clone());
                }
            }
            let new_parents = dedup_preserving_order(new_parents);
            let (new_id, conflicts) =
                replay_revision(&mut cache, hash_alg, &rev_id, &change, new_parents, now)?;
            rewritten.insert(rev_id, new_id.clone());
            created.push(new_id.clone());
            if !conflicts.is_empty() {
                conflicted_revs.push((new_id, conflicts));
            }
        }
        external.clear();
    }

    // If the working copy itself was dropped (e.g. dirty/described `@` was
    // dropped in the plan), create a fresh empty `@` on the fallback parent.
    let mut wc_override: Option<ObjectId> = None;
    if dropped_fallback.contains_key(&active_wc) {
        let wc_parents: Vec<ObjectId> = dropped_fallback
            .get(&active_wc)
            .and_then(|opt| opt.clone())
            .into_iter()
            .collect();
        let parent_res = parents_tree(&mut cache, hash_alg, &wc_parents, ConflictOrigin::Rebase)?;
        let new_wc = Change {
            id: ChangeId::random()?,
            parents: wc_parents,
            predecessors: vec![active_wc.clone()],
            tree: parent_res.tree,
            description: Vec::new(),
            time: now,
        };
        let new_wc_id = store.put(&new_wc.encode()?)?;
        created.push(new_wc_id.clone());
        if !parent_res.conflicts.is_empty() {
            conflicted_revs.push((new_wc_id.clone(), parent_res.conflicts));
        }
        wc_override = Some(new_wc_id);
    } else if created.is_empty() {
        // `op_type::REBASE` requires at least one created revision in `outputs`
        // (e.g., when every commit in a non-WC branch stack was dropped).
        let old_wc_change = load_change(store, &active_wc)?;
        let kept_wc = Change {
            id: old_wc_change.id,
            parents: old_wc_change.parents,
            predecessors: vec![active_wc.clone()],
            tree: old_wc_change.tree,
            description: old_wc_change.description,
            time: now,
        };
        let kept_wc_id = store.put(&kept_wc.encode()?)?;
        created.push(kept_wc_id.clone());
        wc_override = Some(kept_wc_id);
    }

    build_rebase_plan_with_fallbacks(
        repo,
        store,
        view,
        &rewritten,
        &dropped_fallback,
        wc_override,
        created,
        conflicted_revs,
    )
}

#[allow(clippy::too_many_arguments)]
fn replay_group(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    head_id: &ObjectId,
    fold_ids: &[ObjectId],
    new_parents: Vec<ObjectId>,
    description: Vec<u8>,
    now: u64,
) -> Result<(ObjectId, Vec<Vec<u8>>), CliError> {
    let head_change = load_change(cache.store(), head_id)?;
    let head_old_parent_tree = parents_tree(
        cache,
        hash_alg,
        &head_change.parents,
        ConflictOrigin::Rebase,
    )?
    .tree;
    let new_parent_res = parents_tree(cache, hash_alg, &new_parents, ConflictOrigin::Rebase)?;

    let (mut running_tree, mut conflicts) = if head_old_parent_tree == new_parent_res.tree {
        (head_change.tree.clone(), new_parent_res.conflicts)
    } else {
        let merged = tree_merge::merge_trees_with_cache(
            cache,
            hash_alg,
            &head_old_parent_tree,
            &new_parent_res.tree,
            &head_change.tree,
            ConflictOrigin::Rebase,
        )?;
        (merged.tree, merged.conflicts)
    };

    let mut predecessors = Vec::with_capacity(fold_ids.len().saturating_add(1));
    predecessors.push(head_id.clone());

    for fold_id in fold_ids {
        let fold_change = load_change(cache.store(), fold_id)?;
        let fold_old_parent_tree = parents_tree(
            cache,
            hash_alg,
            &fold_change.parents,
            ConflictOrigin::Rebase,
        )?
        .tree;
        let merged = tree_merge::merge_trees_with_cache(
            cache,
            hash_alg,
            &fold_old_parent_tree,
            &running_tree,
            &fold_change.tree,
            ConflictOrigin::Rebase,
        )?;
        running_tree = merged.tree;
        conflicts.extend(merged.conflicts);
        predecessors.push(fold_id.clone());
    }

    conflicts.sort();
    conflicts.dedup();

    let new_change = Change {
        id: head_change.id,
        parents: new_parents,
        predecessors,
        tree: running_tree,
        description,
        time: now,
    };
    let new_id = cache.store().put(&new_change.encode()?)?;
    Ok((new_id, conflicts))
}
