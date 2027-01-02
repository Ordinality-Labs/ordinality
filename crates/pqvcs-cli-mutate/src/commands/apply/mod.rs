//! `ord apply [OPTIONS] [PATCH...]` — native zero-dependency unified diff
//! application with read-only `--check`/`--dry-run`, agent scope enforcement,
//! `--3way` conflict fallback, `--save`, and `--json`.

pub(crate) use pqvcs_cli_engine::commands::apply_core::{binary, parser};
mod output;
mod plan;
mod scope;

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_wc::wc::overlay::ScanOverlayStore;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::agent::enforce_agent_scope;
use crate::commands::dry_run::run_dry_run;
use crate::commands::integrate::{after_snapshot, empty_tree_id};
use crate::commands::save::{
    id_prefix, print_snapshot_warnings, stage_save_objects_in_batch, write_stdout,
};
use crate::commands::undo::refuse_git_in_progress;
use crate::commands::RunContext;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json;
use crate::keys::{ensure_key_store_outside_repo, LazySigner};
use crate::ops::PendingOp;
use crate::repo::LockMode;
use crate::wc::checkout;

use self::output::{
    render_apply_human, render_apply_json, write_apply_json, write_empty_apply_output,
    ApplyJsonData,
};
use self::parser::{parse_patch, FilePatch};
use self::plan::plan_apply;
use self::scope::{apply_scope_to_patches, validate_scope, ApplyScope};

const CHANGE_PREFIX_CHARS: usize = 8;

/// Arguments of `ord apply`.
#[derive(Debug)]
pub struct ApplyArgs {
    /// Strip <N> leading path components from patch file paths (default: 1).
    pub strip: usize,
    /// Only apply changes to files matching <GLOB> (repeatable; `--exclude` takes precedence).
    pub include: Vec<String>,
    /// Skip changes to files matching <GLOB> (repeatable; takes precedence over `--include`).
    pub exclude: Vec<String>,
    /// Prepend <ROOT> subdirectory prefix to all patch paths before filtering and applying.
    pub directory: Option<String>,
    /// Apply the patch in reverse (invert additions and deletions).
    pub reverse: bool,
    /// Check whether the patch applies cleanly without modifying the repository or working copy.
    pub check: bool,
    /// Preview planned file changes without modifying the repository or working copy.
    pub dry_run: bool,
    /// Fall back to 3-way merge when hunks do not match exactly, recording unresolved hunks as conflicts.
    pub three_way: bool,
    /// Describe and save the applied change in a single signed save operation.
    pub save: bool,
    /// Description for the saved change (requires `--save`).
    pub message: Option<String>,
    /// Skip pre-save hooks when `--save` is used (allowed for human device signers only; refused in `ord agent` runs).
    pub no_verify: bool,
    /// Allow apply during an active Git operation (overrides the Git-operation guard).
    pub force: bool,
    /// Patch file(s) to apply (`-` or omitted reads standard input).
    pub patches: Vec<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileOutcomeStatus {
    Created,
    Modified,
    Deleted,
    Renamed,
    Copied,
    Conflicted,
}

impl FileOutcomeStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
            Self::Renamed => "renamed",
            Self::Copied => "copied",
            Self::Conflicted => "conflicted",
        }
    }
}

#[derive(Debug, Clone)]
struct FileOutcome {
    path: Vec<u8>,
    old_path: Option<Vec<u8>>,
    status: FileOutcomeStatus,
    hunks: usize,
    binary: bool,
}

#[derive(Debug)]
struct ApplyPlan {
    current: Change,
    target_tree: ObjectId,
    files: Vec<FileOutcome>,
    conflicts: Vec<Vec<u8>>,
    hunks_applied: usize,
    hunks_conflicted: usize,
    cached_trees: crate::wc::tree::CachedTrees,
}

/// Applies one or more unified diff patches to the working copy.
pub fn apply(args: &ApplyArgs, ctx: &RunContext) -> Result<(), CliError> {
    let mut scope = validate_scope(args)?;
    let raw_inputs = read_patch_inputs(args, ctx)?;
    let parsed_patches = parse_all_patches(&raw_inputs, args.strip, args.reverse)?;
    let patches = apply_scope_to_patches(parsed_patches, &mut scope)?;
    let target_paths = collect_target_paths(&patches);

    if args.check || args.dry_run {
        return apply_dry_run(args, ctx, &patches, &target_paths, &scope);
    }

    if patches.is_empty() {
        let repo = ctx.open_repo(LockMode::Read)?;
        refuse_git_in_progress(&repo, args.force)?;
        return write_empty_apply_output(args, ctx, &scope);
    }

    let key_store = crate::keys::device_key_store()?;
    let mut repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;

    let now = SystemClock.now();
    let verified_key_store = ensure_key_store_outside_repo(repo.root(), &key_store)?;
    let signer_preview = LazySigner::from_verified(&repo, verified_key_store.clone(), now)?;
    if signer_preview.is_agent() {
        enforce_agent_scope(&repo, signer_preview.resolve()?, &target_paths, now)?;
    }

    let mut resolved_message = args.message.clone();
    if args.save {
        let signer_kind = if signer_preview.is_agent() {
            crate::hooks::SignerKind::Agent
        } else {
            crate::hooks::SignerKind::Device
        };
        drop(signer_preview);
        if args.no_verify {
            if signer_kind == crate::hooks::SignerKind::Agent {
                return Err(CliError::AgentNoVerify);
            }
            ctx.write_warning("skipping pre-save hooks (--no-verify)");
        } else {
            let colocated = crate::git::colocate::is_colocated(&repo);
            if crate::hooks::has_save_hooks(repo.root(), repo.config(), colocated)? {
                let pre_save_changes =
                    if crate::hooks::has_pre_save_hooks(repo.root(), repo.config(), colocated)? {
                        Some(compute_apply_pre_save_changes(
                            &repo, args, &patches, colocated,
                        )?)
                    } else {
                        None
                    };
                let repo_root = repo.root().to_path_buf();
                let config = repo.config().clone();
                drop(repo);
                let mut hook_resolver = crate::hooks::GitHookResolver::new();
                hook_resolver.run_pre_save_with_changes(
                    &repo_root,
                    &config,
                    colocated,
                    signer_kind,
                    pre_save_changes.as_ref(),
                )?;
                let initial = resolved_message.as_deref().unwrap_or("");
                let source = resolved_message.as_deref().map(|_| "message");
                let prepared = hook_resolver.run_prepare_commit_msg(
                    &repo_root,
                    &config,
                    colocated,
                    signer_kind,
                    initial,
                    source,
                )?;
                let final_msg = hook_resolver.run_commit_msg(
                    &repo_root,
                    &config,
                    colocated,
                    signer_kind,
                    &prepared,
                )?;
                if !final_msg.is_empty() || resolved_message.is_some() {
                    resolved_message = Some(final_msg);
                }
                repo = ctx.open_repo(LockMode::Write)?;
                refuse_git_in_progress(&repo, args.force)?;
            } else {
                crate::hooks::warn_skipped_tracked_hook(
                    repo.root(),
                    repo.config(),
                    crate::hooks::HookStage::PreSave,
                );
                crate::hooks::warn_skipped_tracked_hook(
                    repo.root(),
                    repo.config(),
                    crate::hooks::HookStage::CommitMsg,
                );
            }
        }
    }

    let mut idx = super::open_index_write(&repo)?;
    let signer = LazySigner::from_verified(&repo, verified_key_store, SystemClock.now())?
        .with_notice(ctx.stderr_writer());
    if signer.is_agent() {
        enforce_agent_scope(&repo, signer.resolve()?, &target_paths, SystemClock.now())?;
    }

    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "apply needs the init operation first",
        ))
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e.into()))?;
    let view = match bridge.view_change(&view_id) {
        Some((view, _)) => view.clone(),
        None => load_view(repo.store(), &view_id)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?,
    };
    let cached_trees = bridge.take_cached_trees();

    let active_wc = repo
        .workspace_working_copy(&view)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?
        .clone();
    let hash_alg = repo.config().hash;
    let folding = repo.config().name_folding();
    let mut plan = repo
        .with_store_batch(|batch| {
            plan_apply(
                Some(&repo),
                batch,
                hash_alg,
                &active_wc,
                &patches,
                args.three_way,
                folding,
                cached_trees,
            )
        })
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    if signer.is_agent() {
        let resolved_paths = collect_plan_paths(&plan);
        enforce_agent_scope(&repo, signer.resolve()?, &resolved_paths, SystemClock.now())
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    }

    let old_tree = plan.current.tree.clone();
    let new_tree = plan.target_tree.clone();
    let needs_checkout = old_tree != new_tree;

    let batch = repo.store().batch();
    let (op_kind, next_view, created, saved_change_id) = if args.save {
        let description = resolved_message
            .as_deref()
            .unwrap_or("")
            .as_bytes()
            .to_vec();
        let save_time = SystemClock.now();
        let updated_current = Change {
            id: plan.current.id,
            parents: plan.current.parents.clone(),
            predecessors: plan.current.predecessors.clone(),
            tree: new_tree.clone(),
            description: plan.current.description.clone(),
            time: plan.current.time,
        };
        let (described, next, next_view) = stage_save_objects_in_batch(
            &repo,
            &idx,
            &batch,
            &view,
            &active_wc,
            &updated_current,
            &description,
            save_time,
        )
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
        batch
            .put(&next_view.encode().map_err(CliError::from)?)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e.into()))?;
        let short_change: String = plan
            .current
            .id
            .render()
            .chars()
            .take(CHANGE_PREFIX_CHARS)
            .collect();
        (
            op_type::SAVE,
            next_view,
            vec![described, next],
            Some(short_change),
        )
    } else {
        let active_wc = repo
            .workspace_working_copy(&view)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?
            .clone();
        let updated_change = Change {
            id: plan.current.id,
            parents: plan.current.parents.clone(),
            predecessors: vec![active_wc],
            tree: new_tree.clone(),
            description: plan.current.description.clone(),
            time: SystemClock.now(),
        };
        let updated_rev = batch
            .put(&updated_change.encode().map_err(CliError::from)?)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e.into()))?;
        let next_view = view
            .with_workspace_revision(repo.workspace_name().as_bytes(), updated_rev.clone())
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e.into()))?;
        batch
            .put(&next_view.encode().map_err(CliError::from)?)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e.into()))?;
        (op_type::RESTORE, next_view, vec![updated_rev], None)
    };

    let planned_trees = std::mem::replace(
        &mut plan.cached_trees,
        crate::wc::tree::CachedTrees::empty(),
    );
    let tx_result = checkout::execute_transaction(
        &repo,
        &mut idx,
        &signer,
        checkout::CheckoutTx {
            from: &old_tree,
            to: &new_tree,
            ops: &[PendingOp {
                op_type: op_kind,
                view: &next_view,
                created: &created,
                second_input: None,
            }],
            batch: Some(batch),
            wc_state: bridge.take_wc_state(),
            cached_trees: Some(planned_trees),
            head_transition: None,
            skip_checkout: !needs_checkout,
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
        let cache = crate::wc::tree::TreeCache::with_cached_trees(repo.store(), cached_trees);
        cache.persist_local_stats(&repo);
        bridge.set_cached_trees(cache.into_cached_trees());
    }

    let write_res = if ctx.is_json() {
        let op_str = op.render();
        json::print_success_stream(ctx, "apply", |w| {
            w.object(|obj| {
                write_apply_json(
                    obj,
                    &ApplyJsonData::from_plan(
                        "apply",
                        args.save,
                        &plan,
                        Some(op_str.as_str()),
                        saved_change_id.as_deref(),
                    ),
                    args,
                    &scope,
                );
            });
        })
    } else {
        let output = render_apply_human(
            "applied",
            args,
            &plan,
            saved_change_id.as_deref(),
            ctx.presentation().style(),
        );
        write_stdout(ctx, &output)
    };

    write_res
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn apply_dry_run(
    args: &ApplyArgs,
    ctx: &RunContext,
    patches: &[FilePatch],
    target_paths: &[Vec<u8>],
    scope: &ApplyScope,
) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord apply", |state| {
        let key_store = crate::keys::device_key_store().ok();
        let now = SystemClock.now();
        let agent_signer = key_store
            .as_ref()
            .and_then(|ks| LazySigner::new(state.repo, ks, now).ok())
            .filter(LazySigner::is_agent);
        if let Some(ref signer) = agent_signer {
            enforce_agent_scope(state.repo, signer.resolve()?, target_paths, now)?;
        }
        let view = state.effective_view()?;
        let active_wc = state.repo.workspace_working_copy(&view)?;
        let cached_trees = state
            .snapshot_tree
            .as_ref()
            .filter(|snapshot| {
                state.simulated_view.as_ref().map_or_else(
                    || state.idx.current_view() == Some(&snapshot.view_id),
                    |sim| snapshot.view == *sim,
                )
            })
            .map(|snapshot| snapshot.cached_trees.clone());
        let plan = plan_apply(
            Some(state.repo),
            state.overlay,
            state.repo.config().hash,
            active_wc,
            patches,
            args.three_way,
            state.repo.config().name_folding(),
            cached_trees,
        )?;
        if let Some(ref signer) = agent_signer {
            let resolved_paths = collect_plan_paths(&plan);
            enforce_agent_scope(state.repo, signer.resolve()?, &resolved_paths, now)?;
        }
        let mode = if args.check { "check" } else { "dry_run" };
        let output = if ctx.is_json() {
            render_apply_json(
                &ApplyJsonData::from_plan(mode, false, &plan, None, None),
                args,
                scope,
            )
        } else {
            let verb = if args.check {
                "check ok"
            } else {
                "would apply"
            };
            render_apply_human(verb, args, &plan, None, ctx.presentation().style())
        };
        write_stdout(ctx, &output)
    })
}

fn read_patch_inputs(args: &ApplyArgs, ctx: &RunContext) -> Result<Vec<Vec<u8>>, CliError> {
    if args.patches.is_empty() {
        return Ok(vec![ctx.read_stdin_bytes()?]);
    }
    let mut inputs = Vec::with_capacity(args.patches.len());
    let mut stdin_read = false;
    for raw_path in &args.patches {
        if raw_path == Path::new("-") {
            if stdin_read {
                return Err(CliError::Apply(
                    "standard input ('-') may only be specified once".to_owned(),
                ));
            }
            stdin_read = true;
            inputs.push(ctx.read_stdin_bytes()?);
        } else {
            let resolved = ctx.resolve_external(raw_path);
            let bytes = fs::read(&resolved).map_err(|source| CliError::Io {
                path: resolved,
                source,
            })?;
            inputs.push(bytes);
        }
    }
    Ok(inputs)
}

fn parse_all_patches(
    raw_inputs: &[Vec<u8>],
    strip: usize,
    reverse: bool,
) -> Result<Vec<FilePatch>, CliError> {
    let mut all = Vec::new();
    let iter: Box<dyn Iterator<Item = &Vec<u8>>> = if reverse {
        Box::new(raw_inputs.iter().rev())
    } else {
        Box::new(raw_inputs.iter())
    };
    for bytes in iter {
        let mut parsed = parse_patch(bytes, strip, reverse)?;
        all.append(&mut parsed);
    }
    Ok(all)
}

fn collect_target_paths(patches: &[FilePatch]) -> Vec<Vec<u8>> {
    let mut seen = BTreeSet::new();
    for patch in patches {
        seen.insert(patch.path.clone());
        if let Some(ref old_path) = patch.old_path {
            seen.insert(old_path.clone());
        }
    }
    seen.into_iter().collect()
}

fn collect_plan_paths(plan: &ApplyPlan) -> Vec<Vec<u8>> {
    let mut seen = BTreeSet::new();
    for file in &plan.files {
        seen.insert(file.path.clone());
        if let Some(ref old_path) = file.old_path {
            seen.insert(old_path.clone());
        }
    }
    for conflict in &plan.conflicts {
        seen.insert(conflict.clone());
    }
    seen.into_iter().collect()
}

fn compute_apply_pre_save_changes(
    repo: &crate::repo::Repo,
    args: &ApplyArgs,
    patches: &[FilePatch],
    colocated: bool,
) -> Result<crate::hooks::PreSaveChanges, CliError> {
    let idx = super::open_index_read_only(repo)?;
    let view_id = idx.current_view().cloned();
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let scan = crate::wc::scan::scan_revision_with_store(repo, &idx, &[], &overlay)?;
    let active_wc = match &scan.changed {
        Some((_, snap_rev)) => snap_rev.clone(),
        None => {
            let view_id = view_id.ok_or(KernelError::InvalidParams(
                "apply needs the init operation first",
            ))?;
            let view = load_view(&overlay, &view_id)?;
            repo.workspace_working_copy(&view)?.clone()
        }
    };
    let plan = plan_apply(
        Some(repo),
        &overlay,
        repo.config().hash,
        &active_wc,
        patches,
        args.three_way,
        repo.config().name_folding(),
        None,
    )?;
    let empty_tree = empty_tree_id(&overlay)?;
    let need_staged = colocated && repo.config().git_pre_commit_enabled();
    crate::hooks::PreSaveChanges::from_tree_diff(
        &overlay,
        Some(&plan.current.tree),
        &plan.target_tree,
        &empty_tree,
        need_staged,
    )
}

impl clap::Args for ApplyArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::usize_arg("strip")
                .short('p')
                .long("strip")
                .value_name("N")
                .default_value("1")
                .help("Strip <N> leading path components from patch file paths (default: 1)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("include").long("include").value_name("GLOB").help("Only apply changes to files matching <GLOB> (repeatable; `--exclude` takes precedence)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("exclude").long("exclude").value_name("GLOB").help("Skip changes to files matching <GLOB> (repeatable; takes precedence over `--include`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("directory").long("directory").value_name("ROOT").help("Prepend <ROOT> subdirectory prefix to all patch paths before filtering and applying"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("reverse")
                .long("reverse")
                .help("Apply the patch in reverse (invert additions and deletions)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("check").long("check").help("Check whether the patch applies cleanly without modifying the repository or working copy"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help(
                    "Preview planned file changes without modifying the repository or working copy",
                ),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("three_way").long("3way").help("Fall back to 3-way merge when hunks do not match exactly, recording unresolved hunks as conflicts"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("save")
                .long("save")
                .help("Describe and save the applied change in a single signed save operation"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("message")
                .short('m')
                .long("message")
                .value_name("TEXT")
                .requires("save")
                .help("Description for the saved change (requires `--save`)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("no_verify").long("no-verify").requires("save").help("Skip pre-save hooks when `--save` is used (allowed for human device signers only; refused in `ord agent` runs)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").short('f').long("force").help("Allow apply during an active Git operation (overrides the Git-operation guard)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("patches")
                .num_args(0..)
                .value_name("PATCH")
                .help("Patch file(s) to apply (`-` or omitted reads standard input)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ApplyArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            strip: pqvcs_cli_runtime::cli_args::take_req(matches, "strip")?,
            include: pqvcs_cli_runtime::cli_args::take_vec(matches, "include")?,
            exclude: pqvcs_cli_runtime::cli_args::take_vec(matches, "exclude")?,
            directory: pqvcs_cli_runtime::cli_args::take_opt(matches, "directory")?,
            reverse: pqvcs_cli_runtime::cli_args::take_flag(matches, "reverse"),
            check: pqvcs_cli_runtime::cli_args::take_flag(matches, "check"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            three_way: pqvcs_cli_runtime::cli_args::take_flag(matches, "three_way"),
            save: pqvcs_cli_runtime::cli_args::take_flag(matches, "save"),
            message: pqvcs_cli_runtime::cli_args::take_opt(matches, "message")?,
            no_verify: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_verify"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            patches: pqvcs_cli_runtime::cli_args::take_vec(matches, "patches")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
