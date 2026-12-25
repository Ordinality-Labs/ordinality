//! `ord save [-m M] [--include P...] [--allow-empty]` (Requirements 11.1 to
//! 11.3).

use std::io::{self, BufRead, IsTerminal};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use clap::Args;
use pqvcs_cli_wc::wc::overlay::{DetachedOverlay, ScanOverlayStore};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

mod agent_proof;

use super::editor;
use super::hunk_select::{
    build_candidates, materialize_selected_tree, prompt_select_hunks, HunkSelection,
};
use super::integrate::load_change;
use super::RunContext;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json;
use crate::ops::{record, record_batch, OpIndex, PendingOp};
use crate::proof::{self, AuthorityScope, CaptureInput};
use crate::repo::{LockMode, Repo};
use crate::wc::scan::{RevisionScan, SnapshotReport};
use crate::wc::tree::{EmptyDirs, TreeCache};

mod format;
mod paths;
mod template;

#[cfg(test)]
use format::format_save_confirmation;
use format::format_save_confirmation_with_verb;
use paths::build_scoped_tree;
pub(crate) use paths::paths_for_repo;
use template::{
    build_verbose_diff, save_editor_template, DraftRecoveryGuard, ParentDisplay,
    SaveTemplateContext, TargetBranchDisplay,
};

const CHANGE_PREFIX_CHARS: usize = 8;

/// Stable schema tag for `ord save --json` payloads.
pub(crate) const SAVE_JSON_SCHEMA: &str = "pqvcs/save/v1";

/// Arguments of `ord save`.
#[derive(Debug, Args)]
pub struct SaveArgs {
    /// The description of the saved change.
    #[arg(short = 'm', long = "message")]
    pub message: Option<String>,
    /// Add these files whatever their size.
    #[arg(long, num_args = 1..)]
    pub include: Vec<PathBuf>,
    /// Save even when nothing changed.
    #[arg(long)]
    pub allow_empty: bool,
    /// Skip pre-save hooks (allowed for human device signers only; refused in `ord agent` runs).
    #[arg(long)]
    pub no_verify: bool,
    /// Amend the previous saved change (`@-`) instead of creating a new one.
    #[arg(long)]
    pub amend: bool,
    /// Show the unified diff in the interactive save editor buffer
    /// (populated from the global `-v`/`--verbose` flag on the CLI or set directly in tests).
    #[arg(skip)]
    pub verbose: bool,
    /// Interactively select hunks to save (alias: `-i`/`--interactive`).
    #[arg(
        short = 'p',
        long = "patch",
        short_alias = 'i',
        visible_alias = "interactive"
    )]
    pub patch: bool,
    /// Emit machine-readable JSON under the ordinality.cli.v1 envelope.
    #[arg(long)]
    pub json: bool,
    /// Save only changes under these paths (default: all working-copy changes).
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Describes the working-copy change and starts a new one.
pub fn save(args: &SaveArgs, ctx: &RunContext) -> Result<(), CliError> {
    let key_store = ctx.key_store()?;
    let stdin = io::stdin();
    let mut input = stdin.lock();
    save_with_terminal_and_input(args, ctx, &key_store, stdin.is_terminal(), &mut input)
}

/// Test-only entrypoint allowing integration tests to exercise interactive TTY
/// prompting deterministically without allocating a platform PTY.
#[cfg(any(test, debug_assertions))]
pub fn save_with_terminal_for_test(
    args: &SaveArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
) -> Result<(), CliError> {
    let mut empty: &[u8] = &[];
    save_with_terminal_and_input(args, ctx, key_store, is_terminal, &mut empty)
}

/// Test-only entrypoint allowing integration tests to drive interactive `-p`
/// hunk selection deterministically with scripted input.
#[cfg(any(test, debug_assertions))]
pub fn save_with_terminal_and_input_for_test<R: BufRead>(
    args: &SaveArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
    input: &mut R,
) -> Result<(), CliError> {
    save_with_terminal_and_input(args, ctx, key_store, is_terminal, input)
}

struct PreEditorScan {
    overlay: DetachedOverlay,
    scan: RevisionScan,
    view_id: Option<ObjectId>,
    ops_len: usize,
    wc_state_stamp: Option<(u64, u64)>,
    wc_journal_stamp: Option<(u64, u64)>,
}

fn file_stamp(path: &Path) -> Option<(u64, u64)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    Some((meta.len(), crate::wc::state::mtime_ns(&meta)))
}

fn save_with_terminal_and_input(
    args: &SaveArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
    input: &mut dyn BufRead,
) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    if args.patch && args.json {
        return Err(CliError::Editor(
            "ord save -p/--patch cannot be combined with --json".to_owned(),
        ));
    }
    if args.patch && !is_terminal {
        return Err(CliError::Editor(
            "ord save -p/--patch requires an interactive terminal".to_owned(),
        ));
    }
    if args.json && args.message.is_none() && !args.amend {
        return Err(CliError::Editor(
            "ord save --json requires -m/--message (cannot launch interactive editor)".to_owned(),
        ));
    }

    let mut hunk_selection: Option<HunkSelection> = None;
    let mut patch_pre_scan: Option<PreEditorScan> = None;
    let mut patch_pre_tree: Option<ObjectId> = None;

    if args.patch {
        let (candidates, pre_scan, pre_tree) = {
            let repo = ctx.open_repo(LockMode::Read)?;
            super::bisect::refuse_bisect_in_progress(&repo)?;
            let signer_kind = resolve_signer_kind(ctx, &repo, key_store)?;
            if args.no_verify && signer_kind == crate::hooks::SignerKind::Agent {
                return Err(CliError::AgentNoVerify);
            }
            let idx = super::open_index_read_only(&repo)?;
            let view_id = idx.current_view().cloned();
            let ops_len = idx.ops().len();
            let wc_state_stamp = file_stamp(&crate::wc::state::path(&repo));
            let wc_journal_stamp = file_stamp(&crate::wc::state::journal_path(&repo));
            let include = paths_for_repo(&repo, ctx.work_dir(), &args.include)?;
            let save_paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
            let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
            let scan = crate::wc::scan::scan_revision_with_store(&repo, &idx, &include, &overlay)?;

            let current = match &scan.changed {
                Some((_, snap_rev)) => load_change(&overlay, snap_rev)?,
                None => {
                    let view_id = view_id.clone().ok_or(KernelError::InvalidParams(
                        "save needs the init operation first",
                    ))?;
                    let view = load_view(&overlay, &view_id)?;
                    load_change(&overlay, repo.workspace_working_copy(&view)?)?
                }
            };
            let empty_tree = empty_tree_id(&repo)?;
            let base_tree = if args.amend {
                let prev_rev = current.parents.first().ok_or(KernelError::InvalidParams(
                    "cannot amend: no parent revision (@-) to amend",
                ))?;
                load_change(&overlay, prev_rev)?.tree
            } else {
                match current.parents.first() {
                    Some(parent) => load_change(&overlay, parent)?.tree,
                    None => empty_tree,
                }
            };
            let candidates = build_candidates(
                &overlay,
                &base_tree,
                &current.tree,
                &save_paths,
                repo.config().case_insensitive,
            )?;
            if candidates.is_empty() && !args.allow_empty {
                return Err(CliError::NothingToSave);
            }
            let pre_scan = PreEditorScan {
                overlay: overlay.into_detached(),
                scan,
                view_id,
                ops_len,
                wc_state_stamp,
                wc_journal_stamp,
            };
            (candidates, pre_scan, current.tree)
        };
        // `repo` and its read lock are dropped before interactive hunk prompting.
        let mut out_writer = ctx.stdout_writer();
        let selection = prompt_select_hunks(&candidates, "Save", input, &mut out_writer)?;
        if !selection.has_accepted() && !args.allow_empty {
            return Err(CliError::NothingToSave);
        }
        hunk_selection = Some(selection);
        patch_pre_scan = Some(pre_scan);
        patch_pre_tree = Some(pre_tree);
    }

    let (message, repo, draft_guard, signer_kind, pre_editor_scan) = if args.message.is_none()
        && !args.amend
        && is_terminal
    {
        let (editor_spec, template, repo_dir, repo_root, config, colocated, signer_kind, pre_scan) = {
            let repo = ctx.open_repo(LockMode::Read)?;
            super::bisect::refuse_bisect_in_progress(&repo)?;
            let signer_kind = resolve_signer_kind(ctx, &repo, key_store)?;
            if args.no_verify && signer_kind == crate::hooks::SignerKind::Agent {
                return Err(CliError::AgentNoVerify);
            }

            let idx = super::open_index_read_only(&repo)?;
            let view_id = idx.current_view().cloned();
            let ops_len = idx.ops().len();
            let wc_state_stamp = file_stamp(&crate::wc::state::path(&repo));
            let wc_journal_stamp = file_stamp(&crate::wc::state::journal_path(&repo));
            let include = paths_for_repo(&repo, ctx.work_dir(), &args.include)?;
            let save_paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
            let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
            let scan = crate::wc::scan::scan_revision_with_store(&repo, &idx, &include, &overlay)?;

            let (view, current) = match &scan.changed {
                Some((snap_view, snap_rev)) => {
                    (snap_view.clone(), load_change(&overlay, snap_rev)?)
                }
                None => {
                    let view_id = view_id.clone().ok_or(KernelError::InvalidParams(
                        "save needs the init operation first",
                    ))?;
                    let view = load_view(&overlay, &view_id)?;
                    let current = load_change(&overlay, repo.workspace_working_copy(&view)?)?;
                    (view, current)
                }
            };
            let parent_change = match current.parents.first() {
                Some(parent) => Some(load_change(&overlay, parent)?),
                None => None,
            };
            let parent_tree = parent_change.as_ref().map(|parent| parent.tree.clone());
            let empty_tree = empty_tree_id(&repo)?;
            let base_tree = parent_tree.as_ref().unwrap_or(&empty_tree);
            let saved_tree = if let Some(ref sel) = hunk_selection {
                materialize_selected_tree(&overlay, repo.config().hash, base_tree, sel)?
            } else {
                build_scoped_tree(&repo, &overlay, base_tree, &current.tree, &save_paths)?
            };
            if saved_tree == *base_tree && !args.allow_empty {
                return Err(CliError::NothingToSave);
            }
            let diff = diff_trees(&overlay, Some(base_tree), &saved_tree, &empty_tree)?;
            let attached = attached_sync_point_branch(&repo, &idx)?;
            let moved_branch = branch_to_move(&view, current.parents.first(), &attached);
            let target_branch = match (&moved_branch, &attached) {
                (Some(name), _) => TargetBranchDisplay::Branch(name.as_slice()),
                (None, SyncPointBranch::Detached) => TargetBranchDisplay::Detached,
                (None, _) => TargetBranchDisplay::None,
            };
            let verbose_diff = if args.verbose || ctx.presentation().verbosity.is_verbose() {
                Some(build_verbose_diff(
                    &overlay,
                    Some(base_tree),
                    &saved_tree,
                    &empty_tree,
                )?)
            } else {
                None
            };
            let template = save_editor_template(&SaveTemplateContext {
                diff: &diff,
                existing_description: &current.description,
                target_branch,
                parent: parent_change.as_ref().map(ParentDisplay::from_change),
                verbose_diff: verbose_diff.as_deref(),
            });
            let editor_spec = editor::resolve_editor_for_repo(&repo)?;
            let colocated = crate::git::colocate::is_colocated(&repo);
            let pre_scan = PreEditorScan {
                overlay: overlay.into_detached(),
                scan,
                view_id,
                ops_len,
                wc_state_stamp,
                wc_journal_stamp,
            };
            (
                editor_spec,
                template,
                repo.dir().to_path_buf(),
                repo.root().to_path_buf(),
                repo.config().clone(),
                colocated,
                signer_kind,
                pre_scan,
            )
        };
        // `repo` and its read lock are dropped before spawning the editor or any hook.
        let (final_message, draft_guard, hooks_ran) = if args.no_verify {
            ctx.write_stderr_line("ord: warning: skipping pre-save hooks (--no-verify)");
            let prompted = editor::prompt_message_with(&editor_spec, &template)?;
            let draft_path = editor::write_draft_message(&repo_dir, &prompted)?;
            (prompted, DraftRecoveryGuard::new(draft_path), false)
        } else {
            let prepared_template = crate::hooks::run_prepare_commit_msg(
                &repo_root,
                &config,
                colocated,
                signer_kind,
                &template,
                None,
            )?;
            let prompted = editor::prompt_message_with(&editor_spec, &prepared_template)?;
            let draft_path = editor::write_draft_message(&repo_dir, &prompted)?;
            let draft_guard = DraftRecoveryGuard::new(draft_path);
            let hooks_ran = crate::hooks::has_pre_save_hooks(&repo_root, &config, colocated)?;
            if hooks_ran {
                crate::hooks::run_pre_save(&repo_root, &config, colocated, signer_kind)?;
            }
            let final_message = crate::hooks::run_commit_msg(
                &repo_root,
                &config,
                colocated,
                signer_kind,
                &prompted,
            )?;
            if final_message != prompted && !final_message.is_empty() {
                editor::write_draft_message(&repo_dir, &final_message)?;
            }
            (final_message, draft_guard, hooks_ran)
        };
        let pre_editor_scan = (!hooks_ran).then_some(pre_scan);
        let repo = ctx.open_repo(LockMode::Write)?;
        (
            Some(final_message),
            repo,
            Some(draft_guard),
            signer_kind,
            pre_editor_scan,
        )
    } else {
        let mut repo = ctx.open_repo(LockMode::Write)?;
        super::bisect::refuse_bisect_in_progress(&repo)?;
        let signer_kind = resolve_signer_kind(ctx, &repo, key_store)?;
        let mut resolved_message = args.message.clone();
        let mut hooks_ran = false;
        if args.no_verify {
            if signer_kind == crate::hooks::SignerKind::Agent {
                return Err(CliError::AgentNoVerify);
            }
            ctx.write_stderr_line("ord: warning: skipping pre-save hooks (--no-verify)");
        } else {
            let colocated = crate::git::colocate::is_colocated(&repo);
            if crate::hooks::has_save_hooks(repo.root(), repo.config(), colocated)? {
                let repo_root = repo.root().to_path_buf();
                let config = repo.config().clone();
                // Drop `repo` and its write lock before running any hook subprocess.
                drop(repo);
                crate::hooks::run_pre_save(&repo_root, &config, colocated, signer_kind)?;
                hooks_ran = true;
                let initial = resolved_message.as_deref().unwrap_or("");
                let source = resolved_message.as_deref().map(|_| "message");
                let prepared = crate::hooks::run_prepare_commit_msg(
                    &repo_root,
                    &config,
                    colocated,
                    signer_kind,
                    initial,
                    source,
                )?;
                let final_msg = crate::hooks::run_commit_msg(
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
            }
        }
        let pre_editor_scan = (!hooks_ran).then_some(patch_pre_scan).flatten();
        (resolved_message, repo, None, signer_kind, pre_editor_scan)
    };

    let mut idx = super::open_index_write(&repo)?;
    let signer = ctx.lazy_signer(&repo, key_store, SystemClock.now())?;
    let include = paths_for_repo(&repo, ctx.work_dir(), &args.include)?;
    let save_paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let mut bridge = super::prepare_before_snapshot(&repo, &mut idx, &signer, key_store)?;
    let batch = repo.store().batch();
    let scan = if let Some(pre) = pre_editor_scan {
        let can_reuse = pre.scan.report.warnings.is_empty()
            && pre.scan.report.too_large.is_empty()
            && idx.current_view() == pre.view_id.as_ref()
            && idx.ops().len() == pre.ops_len
            && file_stamp(&crate::wc::state::path(&repo)) == pre.wc_state_stamp
            && file_stamp(&crate::wc::state::journal_path(&repo)) == pre.wc_journal_stamp
            && crate::wc::scan::verify_wc_matches_state_with_context(
                &repo,
                &pre.scan.state,
                Some(&mut bridge),
            )?;
        if can_reuse {
            pre.overlay.persist_into(&batch)?;
            pre.scan
        } else if args.patch {
            let repo_unchanged =
                idx.current_view() == pre.view_id.as_ref() && idx.ops().len() == pre.ops_len;
            drop(pre);
            if !repo_unchanged {
                drop(batch);
                return Err(CliError::Integrate(
                    "working copy or repository state changed during interactive hunk selection; please retry"
                        .to_owned(),
                ));
            }
            let rescanned = crate::wc::scan::scan_revision_with_store_and_context(
                &repo,
                &idx,
                &include,
                &batch,
                Some(&mut bridge),
            )?;
            let rescanned_tree = match &rescanned.changed {
                Some((_, snap_rev)) => load_change(&batch, snap_rev)?.tree,
                None => {
                    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
                        "save needs the init operation first",
                    ))?;
                    let view = load_view(&batch, view_id)?;
                    load_change(&batch, repo.workspace_working_copy(&view)?)?.tree
                }
            };
            if patch_pre_tree.as_ref() != Some(&rescanned_tree) {
                drop(batch);
                return Err(CliError::Integrate(
                    "working copy or repository state changed during interactive hunk selection; please retry"
                        .to_owned(),
                ));
            }
            rescanned
        } else {
            drop(pre);
            crate::wc::scan::scan_revision_with_store_and_context(
                &repo,
                &idx,
                &include,
                &batch,
                Some(&mut bridge),
            )?
        }
    } else {
        crate::wc::scan::scan_revision_with_store_and_context(
            &repo,
            &idx,
            &include,
            &batch,
            Some(&mut bridge),
        )?
    };
    print_snapshot_warnings(ctx, &scan.report);

    let (view, working_copy_rev, current) = match &scan.changed {
        Some((snap_view, snap_rev)) => (
            snap_view.clone(),
            snap_rev.clone(),
            load_change(&batch, snap_rev)?,
        ),
        None => {
            let view_id = idx
                .current_view()
                .cloned()
                .ok_or(KernelError::InvalidParams(
                    "save needs the init operation first",
                ))?;
            let view = load_view(repo.store(), &view_id)?;
            let working_copy_rev = repo.workspace_working_copy(&view)?.clone();
            let current = load_change(repo.store(), &working_copy_rev)?;
            (view, working_copy_rev, current)
        }
    };
    let empty_tree = empty_tree_id(&repo)?;
    let now = SystemClock.now();

    let (described, next, next_view, saved_change_id, diff, description, verb) = if args.amend {
        let prev_rev = current
            .parents
            .first()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "cannot amend: no parent revision (@-) to amend",
            ))?;
        let prev_change = load_change(&batch, &prev_rev)?;
        let amended_tree = if let Some(ref sel) = hunk_selection {
            materialize_selected_tree(&batch, repo.config().hash, &prev_change.tree, sel)?
        } else {
            build_scoped_tree(&repo, &batch, &prev_change.tree, &current.tree, &save_paths)?
        };
        let description = match &message {
            Some(msg) => msg.as_bytes().to_vec(),
            None => prev_change.description.clone(),
        };
        let unchanged = amended_tree == prev_change.tree && description == prev_change.description;
        if unchanged && !args.allow_empty {
            drop(batch);
            return Err(CliError::NothingToSave);
        }
        let grandparent_tree = prev_change
            .parents
            .first()
            .map(|gp| Ok::<_, CliError>(load_change(&batch, gp)?.tree))
            .transpose()?;
        let diff = diff_trees(
            &batch,
            grandparent_tree.as_ref(),
            &amended_tree,
            &empty_tree,
        )?;
        let attached = attached_sync_point_branch(&repo, &idx)?;
        let amended_change = Change {
            id: prev_change.id,
            parents: prev_change.parents.clone(),
            predecessors: vec![prev_rev.clone()],
            tree: amended_tree,
            description: description.clone(),
            time: now,
        };
        let amended_rev = batch.put(&amended_change.encode()?)?;
        let (next, next_view) = stage_saved_revision_with_next_tree(
            &batch,
            repo.workspace_name().as_bytes(),
            &view,
            &amended_rev,
            Some(&prev_rev),
            &current.tree,
            &attached,
            now,
        )?;
        let saved_id = prev_change.id;
        (
            amended_rev,
            next,
            next_view,
            saved_id,
            diff,
            description,
            "amended",
        )
    } else {
        let parent_tree = current
            .parents
            .first()
            .map(|p| Ok::<_, CliError>(load_change(&batch, p)?.tree))
            .transpose()?;
        let base_tree = parent_tree.as_ref().unwrap_or(&empty_tree);
        let saved_tree = if let Some(ref sel) = hunk_selection {
            materialize_selected_tree(&batch, repo.config().hash, base_tree, sel)?
        } else {
            build_scoped_tree(&repo, &batch, base_tree, &current.tree, &save_paths)?
        };
        if saved_tree == *base_tree && !args.allow_empty {
            drop(batch);
            return Err(CliError::NothingToSave);
        }
        let diff = diff_trees(&batch, Some(base_tree), &saved_tree, &empty_tree)?;
        let description = message.as_deref().unwrap_or("").as_bytes().to_vec();
        let (described, next, next_view) = stage_save_objects_with_trees_in_batch(
            &repo,
            &idx,
            &batch,
            &view,
            &working_copy_rev,
            &current,
            &saved_tree,
            &current.tree,
            &description,
            now,
        )?;
        (
            described,
            next,
            next_view,
            current.id,
            diff,
            description,
            "saved",
        )
    };
    let mut scan = scan;
    let (proof_path, preserve_loose) = if signer.is_agent() {
        let resolved = signer.resolve()?;
        let intent = description.as_slice();
        let capture_input = CaptureInput {
            authority: AuthorityScope {
                authority_domain: repo.config().repository,
                authority_journal_id: repo.config().repository,
                target_log_id: repo.config().repository,
            },
            signer: resolved,
            intent,
        };
        let snapshot = if !args.amend && save_paths.is_empty() && scan.changed.is_some() {
            proof::capture_scan_with_store(&repo, &idx, &scan, capture_input, &batch)
        } else {
            let saved_changed = scan.changed.replace((next_view.clone(), described.clone()));
            let res = proof::capture_scan_with_store(&repo, &idx, &scan, capture_input, &batch);
            scan.changed = saved_changed;
            res
        }
        .map_err(|error| match error {
            proof::ProofSnapshotError::Cli(error) => error,
            error => CliError::Proof(error.to_string()),
        })?;
        let (path, warrant_id) =
            agent_proof::create_agent_proof(&repo, &batch, resolved, key_store, &snapshot, ctx)?;
        (Some(path), Some(warrant_id))
    } else {
        (None, None)
    };
    batch.finish()?;

    let save_created = [described, next];
    let mut pending_ops = Vec::with_capacity(2);
    if let Some((ref snap_view, ref snap_rev)) = scan.changed {
        pending_ops.push(PendingOp {
            op_type: op_type::SNAPSHOT,
            view: snap_view,
            created: std::slice::from_ref(snap_rev),
            second_input: None,
        });
    }
    pending_ops.push(PendingOp {
        op_type: op_type::SAVE,
        view: &next_view,
        created: &save_created,
        second_input: None,
    });
    let op_ids = record_batch(&repo, &mut idx, signer.resolve()?, &pending_ops)?;
    if let Some(guard) = draft_guard {
        guard.disarm_and_remove();
    }
    let op = op_ids
        .last()
        .cloned()
        .ok_or(KernelError::InvalidParams("save recorded no operation"))?;

    let persist_wc_state = || -> Result<(), CliError> {
        if scan.changed.is_some() || scan.save_state() {
            scan.persist_state(&repo)?;
        }
        bridge.set_wc_state(scan.state);
        Ok(())
    };
    let post_save_root = repo.root().to_path_buf();
    let post_save_config = repo.config().clone();
    if args.json {
        let out = json::success_stream("save", 384, |w| {
            w.object(|obj| {
                obj.field_str("schema", SAVE_JSON_SCHEMA);
                obj.field_str("op_id", &op.render());
                obj.field_str("change_id", &saved_change_id.render());
                obj.field_str("revision", &save_created[0].render());
                obj.field_str("working_copy", &save_created[1].render());
                obj.field_str("description", &String::from_utf8_lossy(&description));
                obj.field_object("summary", |sum| {
                    sum.field_u64("added", diff.added.len() as u64);
                    sum.field_u64("modified", diff.modified.len() as u64);
                    sum.field_u64("deleted", diff.deleted.len() as u64);
                });
                obj.field_array("added", |arr| {
                    for p in &diff.added {
                        arr.str(&String::from_utf8_lossy(p));
                    }
                });
                obj.field_array("modified", |arr| {
                    for p in &diff.modified {
                        arr.str(&String::from_utf8_lossy(p));
                    }
                });
                obj.field_array("deleted", |arr| {
                    for p in &diff.deleted {
                        arr.str(&String::from_utf8_lossy(p));
                    }
                });
                match &proof_path {
                    Some(path) => obj.field_str("proof_path", &path.to_string_lossy()),
                    None => obj.field_null("proof_path"),
                }
            });
        });
        persist_wc_state()
            .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
            .and_then(|()| write_stdout(ctx, &out))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })?;
    } else {
        let short_id: String = saved_change_id
            .render()
            .chars()
            .take(CHANGE_PREFIX_CHARS)
            .collect();
        let text = format_save_confirmation_with_verb(
            verb,
            &short_id,
            diff.added.len(),
            diff.modified.len(),
            diff.deleted.len(),
            &description,
            proof_path.as_deref(),
            ctx.presentation().style(),
        );
        persist_wc_state()
            .and_then(|()| ctx.print_human(&text))
            .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })?;
    }
    if let Err(err) = super::auto_pack::maybe_auto_pack(&repo, preserve_loose.as_ref()) {
        ctx.write_stderr_line(&format!(
            "ord: warning: automatic packfile compaction skipped: {err}"
        ));
    }
    // Release the repository write lock before running `post-save` hooks so
    // hooks can invoke read-only `ord` commands without lock contention.
    drop(bridge);
    drop(signer);
    drop(idx);
    drop(repo);
    if !args.no_verify {
        match crate::hooks::has_post_save_hooks(&post_save_root, &post_save_config) {
            Ok(true) => {
                if let Err(err) =
                    crate::hooks::run_post_save(&post_save_root, &post_save_config, signer_kind)
                {
                    ctx.write_stderr_line(&format!("ord: warning: {err}"));
                }
            }
            Ok(false) => {}
            Err(err) => {
                ctx.write_stderr_line(&format!("ord: warning: {err}"));
            }
        }
    }
    Ok(())
}

fn resolve_signer_kind(
    ctx: &RunContext,
    repo: &Repo,
    key_store: &KeyStore,
) -> Result<crate::hooks::SignerKind, CliError> {
    use crate::hooks::SignerKind;
    let signer = ctx.lazy_signer(repo, key_store, SystemClock.now())?;
    Ok(if signer.is_agent() {
        SignerKind::Agent
    } else {
        SignerKind::Device
    })
}

pub(super) struct TreeDiffSummary {
    pub(super) added: Vec<Vec<u8>>,
    pub(super) modified: Vec<Vec<u8>>,
    pub(super) deleted: Vec<Vec<u8>>,
}

fn diff_trees(
    store: &dyn ObjectStore,
    parent_tree_id: Option<&ObjectId>,
    current_tree_id: &ObjectId,
    empty_tree_id: &ObjectId,
) -> Result<TreeDiffSummary, CliError> {
    let mut cache = TreeCache::new(store);
    let old_root = match parent_tree_id {
        Some(id) => id,
        None => {
            cache.insert(empty_tree_id.clone(), Rc::new(Tree::empty()));
            empty_tree_id
        }
    };
    let diff = cache.diff_trees_with(old_root, current_tree_id, EmptyDirs::Omit)?;
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut deleted = Vec::new();
    for (path, entry) in diff {
        match (entry.old, entry.new) {
            (None, Some(_)) => added.push(path),
            (Some(_), Some(_)) => modified.push(path),
            (Some(_), None) => deleted.push(path),
            (None, None) => {}
        }
    }
    Ok(TreeDiffSummary {
        added,
        modified,
        deleted,
    })
}

/// Result of recording a save commit shared by `ord save` and `ord proof create`.
#[derive(Debug)]
pub struct RecordedSave {
    /// The recorded `op_type::SAVE` operation ID.
    pub op: ObjectId,
    /// The logical timestamp used for the saved change.
    pub now: u64,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn stage_save_objects_in_batch(
    repo: &Repo,
    idx: &OpIndex,
    store: &dyn ObjectStore,
    view: &View,
    base_revision: &ObjectId,
    current: &Change,
    description: &[u8],
    now: u64,
) -> Result<(ObjectId, ObjectId, View), CliError> {
    stage_save_objects_with_trees_in_batch(
        repo,
        idx,
        store,
        view,
        base_revision,
        current,
        &current.tree,
        &current.tree,
        description,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
fn stage_save_objects_with_trees_in_batch(
    repo: &Repo,
    idx: &OpIndex,
    store: &dyn ObjectStore,
    view: &View,
    base_revision: &ObjectId,
    current: &Change,
    saved_tree: &ObjectId,
    next_tree: &ObjectId,
    description: &[u8],
    now: u64,
) -> Result<(ObjectId, ObjectId, View), CliError> {
    let attached = attached_sync_point_branch(repo, idx)?;
    let described_change = Change {
        id: current.id,
        parents: current.parents.clone(),
        predecessors: vec![base_revision.clone()],
        tree: saved_tree.clone(),
        description: description.to_vec(),
        time: now,
    };
    let described = store.put(&described_change.encode()?)?;
    let (next, next_view) = stage_saved_revision_with_next_tree(
        store,
        repo.workspace_name().as_bytes(),
        view,
        &described,
        described_change.parents.first(),
        next_tree,
        &attached,
        now,
    )?;
    Ok((described, next, next_view))
}

/// Records the described save change, advances the resolved attached branch
/// (or `main`), flushes staged objects in a single batch, and appends
/// `op_type::SAVE`.
pub fn record_save_commit(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &crate::keys::Signer,
    view: &View,
    base_revision: &ObjectId,
    current: &Change,
    description: &[u8],
) -> Result<RecordedSave, CliError> {
    let now = SystemClock.now();
    let (described, next, next_view) = repo.with_store_batch(|batch| {
        stage_save_objects_in_batch(
            repo,
            idx,
            batch,
            view,
            base_revision,
            current,
            description,
            now,
        )
    })?;
    let op = record(
        repo,
        idx,
        signer,
        op_type::SAVE,
        &next_view,
        &[described, next],
        None,
    )?;
    Ok(RecordedSave { op, now })
}

/// Advances the resolved attached branch (or `main`) to an already-persisted
/// revision, creates the next working-copy change, and appends `op_type::SAVE`.
pub(super) fn record_saved_revision(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &crate::keys::Signer,
    view: &View,
    saved_revision: &ObjectId,
    saved_change: &Change,
    now: u64,
) -> Result<RecordedSave, CliError> {
    let attached = attached_sync_point_branch(repo, idx)?;
    let (next, next_view) = repo.with_store_batch(|batch| {
        stage_saved_revision(
            batch,
            repo.workspace_name().as_bytes(),
            view,
            saved_revision,
            saved_change,
            &attached,
            now,
        )
    })?;
    let op = record(
        repo,
        idx,
        signer,
        op_type::SAVE,
        &next_view,
        &[saved_revision.clone(), next],
        None,
    )?;
    Ok(RecordedSave { op, now })
}

fn stage_saved_revision(
    store: &dyn ObjectStore,
    workspace_name: &[u8],
    view: &View,
    saved_revision: &ObjectId,
    saved_change: &Change,
    attached: &SyncPointBranch,
    now: u64,
) -> Result<(ObjectId, View), CliError> {
    stage_saved_revision_with_next_tree(
        store,
        workspace_name,
        view,
        saved_revision,
        saved_change.parents.first(),
        &saved_change.tree,
        attached,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
fn stage_saved_revision_with_next_tree(
    store: &dyn ObjectStore,
    workspace_name: &[u8],
    view: &View,
    saved_revision: &ObjectId,
    branch_base: Option<&ObjectId>,
    next_tree: &ObjectId,
    attached: &SyncPointBranch,
    now: u64,
) -> Result<(ObjectId, View), CliError> {
    let next_change = Change {
        id: ChangeId::random()?,
        parents: vec![saved_revision.clone()],
        predecessors: Vec::new(),
        tree: next_tree.clone(),
        description: Vec::new(),
        time: now,
    };
    let next = store.put(&next_change.encode()?)?;

    let branch = branch_to_move(view, branch_base, attached);
    let mut branches = view.branches().to_vec();
    if let Some(branch) = branch {
        branches.retain(|(name, _)| name.as_slice() != branch.as_slice());
        branches.push((branch, saved_revision.clone()));
    }
    let next_view = View::new_with_workspaces(
        view.working_copy.clone(),
        branches,
        view.tags().to_vec(),
        view.workspaces().to_vec(),
    )?
    .with_workspace_revision(workspace_name, next.clone())?;
    store.put(&next_view.encode()?)?;
    Ok((next, next_view))
}

mod branch;
pub(crate) use branch::{attached_sync_point_branch, branch_to_move, SyncPointBranch};

fn empty_tree_id(repo: &Repo) -> Result<ObjectId, CliError> {
    let empty = Tree::empty().encode()?;
    Ok(ObjectId::of_encoded(repo.config().hash, &empty))
}

/// The short form errors print for an Operation ID.
pub(super) fn id_prefix(id: &ObjectId) -> String {
    let hex = hex::encode(id.digest());
    let prefix: String = hex.chars().take(12).collect();
    format!("{}:{prefix}", id.alg().name())
}

/// Prints a Snapshot's warnings on standard error. Printing is best-effort,
/// as it is for warnings everywhere else in the CLI.
pub(crate) fn print_snapshot_warnings(ctx: &RunContext, report: &SnapshotReport) {
    for warning in &report.warnings {
        ctx.write_stderr_line(&format!("ord: warning: {warning}"));
    }
}

/// Writes command output to standard output as one pipe-safe operation.
pub(crate) fn write_stdout(ctx: &RunContext, text: &str) -> Result<(), CliError> {
    ctx.print_stdout(text)
}

#[cfg(test)]
mod tests;
