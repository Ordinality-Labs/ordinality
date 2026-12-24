//! `ord save [-m M] [--include P...] [--allow-empty]` (Requirements 11.1 to
//! 11.3).

use std::ffi::OsStr;
use std::io::{self, IsTerminal, Write};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitSyncRecord, HeadState};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{check_entry_name, Change, ChangeId, Tree, View};
use pqvcs_kernel::record::{
    op_type, sign_warrant, warrant_object_id, ActionRecord, ActionScope, ActionType,
    AgentChangeWarrant, SignedRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::editor;
use super::integrate::load_change;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::{load_view, strip_repo_prefix};
use crate::keys::LazySigner;
use crate::ops::{record, record_batch, OpIndex, PendingOp};
use crate::proof::{self, AuthorityScope, CaptureInput};
use crate::repo::{LockMode, Repo};
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::portable::is_hfs_repository_alias;
use crate::wc::scan::SnapshotReport;
use crate::wc::tree::{EmptyDirs, TreeCache};

const CHANGE_PREFIX_CHARS: usize = 8;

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
    /// Save only these file or directory paths, leaving other edits in the working copy.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Describes the working-copy change and starts a new one.
pub fn save(args: &SaveArgs, ctx: &RunContext) -> Result<(), CliError> {
    let key_store = KeyStore::device_default()?;
    save_with_terminal(args, ctx, &key_store, io::stdin().is_terminal())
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
    save_with_terminal(args, ctx, key_store, is_terminal)
}

fn save_with_terminal(
    args: &SaveArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
) -> Result<(), CliError> {
    let (message, repo) = if args.message.is_none() && !args.amend && is_terminal {
        let (editor_spec, template, repo_root, config, colocated, signer_kind) = {
            let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
            let signer_kind = if LazySigner::new(&repo, key_store, SystemClock.now())?.is_agent() {
                crate::hooks::SignerKind::Agent
            } else {
                crate::hooks::SignerKind::Device
            };
            if args.no_verify && signer_kind == crate::hooks::SignerKind::Agent {
                return Err(CliError::AgentNoVerify);
            }

            let idx = super::open_index_read_only(&repo)?;
            let include = paths_for_repo(&repo, ctx.work_dir(), &args.include)?;
            let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
            let scan = crate::wc::scan::scan_revision_with_store(&repo, &idx, &include, &overlay)?;

            let current = match &scan.changed {
                Some((_, snap_rev)) => load_change(&overlay, snap_rev)?,
                None => {
                    let view_id = idx
                        .current_view()
                        .cloned()
                        .ok_or(KernelError::InvalidParams(
                            "save needs the init operation first",
                        ))?;
                    let view = load_view(&overlay, &view_id)?;
                    load_change(&overlay, &view.working_copy)?
                }
            };
            let parent_tree = match current.parents.first() {
                Some(parent) => Some(load_change(&overlay, parent)?.tree),
                None => None,
            };
            let empty_tree = empty_tree_id(&repo)?;
            let unchanged = match &parent_tree {
                Some(tree) => current.tree == *tree,
                None => current.tree == empty_tree,
            };
            if unchanged && !args.allow_empty {
                return Err(CliError::NothingToSave);
            }
            let diff = diff_trees(&overlay, parent_tree.as_ref(), &current.tree, &empty_tree)?;
            let template = save_editor_template(&diff);
            let editor_spec = editor::resolve_editor_for_repo(&repo)?;
            let colocated = crate::git::colocate::is_colocated(&repo);
            (
                editor_spec,
                template,
                repo.root().to_path_buf(),
                repo.config().clone(),
                colocated,
                signer_kind,
            )
        };
        // `repo` and its read lock are dropped before spawning the editor or any hook.
        let prompted = editor::prompt_message_with(&editor_spec, &template)?;
        if args.no_verify {
            eprintln!("ord: warning: skipping pre-save hooks (--no-verify)");
        } else if crate::hooks::has_pre_save_hooks(&repo_root, &config, colocated)? {
            crate::hooks::run_pre_save(&repo_root, &config, colocated, signer_kind)?;
        }
        let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
        (Some(prompted), repo)
    } else {
        let mut repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
        let signer_kind = if LazySigner::new(&repo, key_store, SystemClock.now())?.is_agent() {
            crate::hooks::SignerKind::Agent
        } else {
            crate::hooks::SignerKind::Device
        };
        if args.no_verify {
            if signer_kind == crate::hooks::SignerKind::Agent {
                return Err(CliError::AgentNoVerify);
            }
            eprintln!("ord: warning: skipping pre-save hooks (--no-verify)");
        } else {
            let colocated = crate::git::colocate::is_colocated(&repo);
            if crate::hooks::has_pre_save_hooks(repo.root(), repo.config(), colocated)? {
                let repo_root = repo.root().to_path_buf();
                let config = repo.config().clone();
                // Drop `repo` and its write lock before running any hook subprocess.
                drop(repo);
                crate::hooks::run_pre_save(&repo_root, &config, colocated, signer_kind)?;
                repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
            }
        }
        (args.message.clone(), repo)
    };

    let mut idx = super::open_index_write(&repo)?;
    let signer = LazySigner::new(&repo, key_store, SystemClock.now())?;
    let include = paths_for_repo(&repo, ctx.work_dir(), &args.include)?;
    let mut bridge = super::prepare_before_snapshot(&repo, &mut idx, &signer, key_store)?;
    let batch = repo.store().batch();
    let scan = crate::wc::scan::scan_revision_with_store_and_context(
        &repo,
        &idx,
        &include,
        &batch,
        Some(&mut bridge),
    )?;
    let proof_path = if signer.is_agent() {
        let resolved = signer.resolve()?;
        let intent = message.as_deref().unwrap_or("").as_bytes();
        let snapshot = proof::capture_scan_with_store(
            &repo,
            &idx,
            &scan,
            CaptureInput {
                authority: AuthorityScope {
                    authority_domain: repo.config().repository,
                    authority_journal_id: repo.config().repository,
                    target_log_id: repo.config().repository,
                },
                signer: resolved,
                intent,
            },
            &batch,
        )
        .map_err(|error| match error {
            proof::ProofSnapshotError::Cli(error) => error,
            error => CliError::Proof(error.to_string()),
        })?;
        Some(create_agent_proof(
            &repo, &batch, resolved, key_store, &snapshot,
        )?)
    } else {
        None
    };
    print_snapshot_warnings(&scan.report);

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
            let working_copy_rev = view.working_copy.clone();
            let current = load_change(repo.store(), &working_copy_rev)?;
            (view, working_copy_rev, current)
        }
    };
    let empty_tree = empty_tree_id(&repo)?;
    let requested_paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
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
        let amended_tree = build_scoped_tree(
            &repo,
            &batch,
            &prev_change.tree,
            &current.tree,
            &requested_paths,
        )?;
        let description = match &message {
            Some(msg) => msg.as_bytes().to_vec(),
            None => prev_change.description.clone(),
        };
        let unchanged = amended_tree == prev_change.tree && description == prev_change.description;
        if unchanged && !args.allow_empty {
            drop(batch);
            return Err(CliError::NothingToSave);
        }
        let grandparent_tree = match prev_change.parents.first() {
            Some(gp) => Some(load_change(&batch, gp)?.tree),
            None => None,
        };
        let diff = diff_trees(
            &batch,
            grandparent_tree.as_ref(),
            &amended_tree,
            &empty_tree,
        )?;
        if signer.is_agent() {
            let resolved = signer.resolve()?;
            let mut changed_paths = Vec::with_capacity(
                diff.added
                    .len()
                    .saturating_add(diff.modified.len())
                    .saturating_add(diff.deleted.len()),
            );
            changed_paths.extend(diff.added.iter().cloned());
            changed_paths.extend(diff.modified.iter().cloned());
            changed_paths.extend(diff.deleted.iter().cloned());
            super::agent::enforce_agent_scope(&repo, resolved, &changed_paths, now)?;
        }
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
        let (next, next_view) = stage_saved_revision_with_wc_tree(
            &batch,
            &view,
            &amended_rev,
            Some(&prev_rev),
            &current.tree,
            &attached,
            now,
        )?;
        (
            amended_rev,
            next,
            next_view,
            prev_change.id,
            diff,
            description,
            "amended",
        )
    } else {
        let parent_tree = match current.parents.first() {
            Some(parent) => Some(load_change(&batch, parent)?.tree),
            None => None,
        };
        let base_tree = parent_tree.as_ref().unwrap_or(&empty_tree);
        let saved_tree =
            build_scoped_tree(&repo, &batch, base_tree, &current.tree, &requested_paths)?;
        let unchanged = saved_tree == *base_tree;
        if unchanged && !args.allow_empty {
            drop(batch);
            return Err(CliError::NothingToSave);
        }
        let diff = diff_trees(&batch, parent_tree.as_ref(), &saved_tree, &empty_tree)?;
        if signer.is_agent() {
            let resolved = signer.resolve()?;
            let mut changed_paths = Vec::with_capacity(
                diff.added
                    .len()
                    .saturating_add(diff.modified.len())
                    .saturating_add(diff.deleted.len()),
            );
            changed_paths.extend(diff.added.iter().cloned());
            changed_paths.extend(diff.modified.iter().cloned());
            changed_paths.extend(diff.deleted.iter().cloned());
            super::agent::enforce_agent_scope(&repo, resolved, &changed_paths, now)?;
        }
        let description = message.as_deref().unwrap_or("").as_bytes().to_vec();
        let attached = attached_sync_point_branch(&repo, &idx)?;
        let described_change = Change {
            id: current.id,
            parents: current.parents.clone(),
            predecessors: vec![working_copy_rev.clone()],
            tree: saved_tree,
            description: description.clone(),
            time: now,
        };
        let described = batch.put(&described_change.encode()?)?;
        let (next, next_view) = stage_saved_revision_with_wc_tree(
            &batch,
            &view,
            &described,
            described_change.parents.first(),
            &current.tree,
            &attached,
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
    let prev_head_selection = idx
        .current_view()
        .and_then(|vid| super::branch::current_head_selection(&repo, &idx, &view, vid));
    let op_ids = record_batch(&repo, &mut idx, signer.resolve()?, &pending_ops)?;
    let op = op_ids
        .last()
        .cloned()
        .ok_or(KernelError::InvalidParams("save recorded no operation"))?;
    if let (Some(sel), Some(new_view_id)) = (prev_head_selection, idx.current_view()) {
        let _ = super::branch::record_head_selection(&repo, new_view_id, &sel);
    }

    let short_id: String = saved_change_id
        .render()
        .chars()
        .take(CHANGE_PREFIX_CHARS)
        .collect();
    let mut text = format!(
        "{verb} {short_id} ({} added, {} modified, {} deleted)",
        diff.added.len(),
        diff.modified.len(),
        diff.deleted.len(),
    );
    if !description.is_empty() {
        text.push_str(": ");
        text.push_str(&escape(&description));
    }
    if let Some(path) = proof_path {
        text.push_str("\nproof ");
        text.push_str(&path.display().to_string());
    }
    text.push('\n');
    let persist_wc_state = || -> Result<(), CliError> {
        if scan.changed.is_some() || scan.save_state() {
            scan.state.save(&repo)?;
        }
        bridge.set_wc_state(scan.state);
        Ok(())
    };
    persist_wc_state()
        .and_then(|()| write_stdout(&text))
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

struct TreeDiffSummary {
    added: Vec<Vec<u8>>,
    modified: Vec<Vec<u8>>,
    deleted: Vec<Vec<u8>>,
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

fn save_editor_template(diff: &TreeDiffSummary) -> String {
    let mut out = String::from(
        "\n# Please enter the description for your change. Lines starting\n\
         # with '#' will be ignored, and an empty message aborts the save.\n#\n\
         # Changes to be saved:\n",
    );
    if diff.added.is_empty() && diff.modified.is_empty() && diff.deleted.is_empty() {
        out.push_str("#   (no file changes)\n");
    } else {
        for path in &diff.added {
            out.push_str(&format!("#   A {}\n", escape(path)));
        }
        for path in &diff.modified {
            out.push_str(&format!("#   M {}\n", escape(path)));
        }
        for path in &diff.deleted {
            out.push_str(&format!("#   D {}\n", escape(path)));
        }
    }
    out
}

/// Creates the exact device warrant and delegated action attachment for one
/// agent save, then stages the signed warrant in `store`.
fn create_agent_proof(
    repo: &Repo,
    store: &dyn ObjectStore,
    signer: &crate::keys::Signer,
    key_store: &KeyStore,
    snapshot: &proof::ProofSnapshot,
) -> Result<PathBuf, CliError> {
    let crate::keys::Signer::Agent {
        key: agent_key,
        delegation,
        delegation_id,
        run,
    } = signer
    else {
        return Err(KernelError::InvalidParams("agent proof requires an agent signer").into());
    };
    let mut notice = io::stderr();
    let device = crate::keys::device_signer(repo, key_store, &mut notice)?;
    let crate::keys::Signer::Device(device_key) = device else {
        return Err(KernelError::InvalidParams("device_signer returned an agent").into());
    };
    let delegation_record = delegation.decode_record().map_err(KernelError::from)?;
    let now = SystemClock.now();
    if now >= delegation_record.expiry {
        return Err(CliError::AgentWindow);
    }
    super::agent::enforce_agent_scope(repo, signer, &snapshot.proposal.paths, now)?;
    let nonce = ChangeId::random()?.0.to_vec();
    let warrant_id = HashAlgorithm::Sha384.digest(&nonce);
    let id = |digest: &[u8]| ObjectId::from_digest(HashAlgorithm::Sha384, digest);
    let policy_bytes = b"pqvcs/local-agent-policy/v1\nallow=Land\n";
    let policy_digest = pqvcs_wire::change_proof::canonical_policy_digest(policy_bytes);
    let target = if snapshot.repository.git.branch.is_empty() {
        b"local".to_vec()
    } else {
        snapshot.repository.git.branch.clone()
    };
    let proposal_id = id(&snapshot.proposal.proposal_digest)?;
    let warrant_record = AgentChangeWarrant {
        warrant_id: warrant_id.clone(),
        nonce,
        repository: repo.config().repository.to_vec(),
        branch_or_target: target,
        run: run.to_vec(),
        delegation: delegation_id.clone(),
        agent_key: agent_key.key_id(),
        delegator_key: device_key.key_id(),
        action: ActionType::Land,
        paths: snapshot.proposal.paths.clone(),
        previous_revision: id(&snapshot.repository.previous_revision)?,
        previous_tree: id(&snapshot.repository.previous_tree)?,
        proposal: proposal_id.clone(),
        policy_digest: id(&policy_digest)?,
        policy_epoch: 0,
        not_before: now,
        expiry: delegation_record.expiry.min(now.saturating_add(300_000)),
        maximum_one_use_window: 300_000,
        use_key: pqvcs_kernel::record::compute_use_key(
            HashAlgorithm::Sha384,
            &repo.config().repository,
            &warrant_id,
            &proposal_id,
        )?,
    };
    let signed_warrant = sign_warrant(&warrant_record, &device_key, repo.config().profile)?;
    let warrant_object = warrant_object_id(&signed_warrant, HashAlgorithm::Sha384);
    let action = ActionRecord {
        action_type: ActionType::Land,
        actor: agent_key.key_id(),
        device: delegation_record.workload,
        delegation: Some(delegation_id.clone()),
        agent_run: Some(run.to_vec()),
        scope: ActionScope {
            repository: repo.config().repository.to_vec(),
            paths: snapshot.proposal.paths.clone(),
        },
        base: None,
        inputs: snapshot
            .proposal
            .input_object_ids
            .iter()
            .map(|digest| id(digest))
            .collect::<Result<Vec<_>, _>>()?,
        outputs: snapshot
            .proposal
            .output_object_ids
            .iter()
            .map(|digest| id(digest))
            .collect::<Result<Vec<_>, _>>()?,
        intent: Some(warrant_object.clone()),
        client_time: now,
    };
    let signed_action = SignedRecord::sign(&action, agent_key, repo.config().profile)?;
    let policy_id: [u8; 48] = repo
        .config()
        .hash
        .digest(&repo.config().repository)
        .try_into()
        .map_err(|_| KernelError::InvalidParams("proof policy ID must be SHA-384"))?;
    let policy = proof::capture_policy(proof::PolicyEvidenceInput {
        policy_id,
        epoch: 0,
        version: 1,
        bytes: policy_bytes,
        evidence_object_id: None,
        rule_decisions: &[],
    })
    .map_err(|error| CliError::Proof(error.to_string()))?;
    let warrant = proof::capture_warrant(&signed_warrant)
        .map_err(|error| CliError::Proof(error.to_string()))?;
    proof::validate_warrant_binding(&warrant, &snapshot.repository, &snapshot.proposal, &policy)
        .map_err(|error| CliError::Proof(error.to_string()))?;
    let _authorization = proof::capture_authorization(
        &snapshot.proposal,
        proof::AuthorizationEvidenceInput {
            action: &signed_action,
            signer,
            profile: repo.config().profile,
            decision: proof::AuthorizationDecision::Allow,
            reasons: &[proof::AuthorizationReason {
                code: b"ACW_EXACT_MATCH".to_vec(),
                path: None,
                rule: b"local-agent-policy/v1".to_vec(),
            }],
        },
    )
    .map_err(|error| CliError::Proof(error.to_string()))?;
    // Stage the validated device-signed ACW in the caller's store/batch before
    // the save commits its reference in the agent authorization evidence.
    store.put(&signed_warrant.payload)?;
    Ok(repo.store().object_path(&warrant_object))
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
    let attached = attached_sync_point_branch(repo, idx)?;
    let described_change = Change {
        id: current.id,
        parents: current.parents.clone(),
        predecessors: vec![base_revision.clone()],
        tree: current.tree.clone(),
        description: description.to_vec(),
        time: now,
    };
    let described = store.put(&described_change.encode()?)?;
    let (next, next_view) =
        stage_saved_revision(store, view, &described, &described_change, &attached, now)?;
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
        stage_saved_revision(batch, view, saved_revision, saved_change, &attached, now)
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
    view: &View,
    saved_revision: &ObjectId,
    saved_change: &Change,
    attached: &SyncPointBranch,
    now: u64,
) -> Result<(ObjectId, View), CliError> {
    stage_saved_revision_with_wc_tree(
        store,
        view,
        saved_revision,
        saved_change.parents.first(),
        &saved_change.tree,
        attached,
        now,
    )
}

fn stage_saved_revision_with_wc_tree(
    store: &dyn ObjectStore,
    view: &View,
    saved_revision: &ObjectId,
    branch_base: Option<&ObjectId>,
    next_wc_tree: &ObjectId,
    attached: &SyncPointBranch,
    now: u64,
) -> Result<(ObjectId, View), CliError> {
    let next_change = Change {
        id: ChangeId::random()?,
        parents: vec![saved_revision.clone()],
        predecessors: Vec::new(),
        tree: next_wc_tree.clone(),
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
    let next_view = View::new_with_tags(next.clone(), branches, view.tags().to_vec())?;
    store.put(&next_view.encode()?)?;
    Ok((next, next_view))
}

fn build_scoped_tree(
    repo: &Repo,
    store: &dyn ObjectStore,
    base_tree: &ObjectId,
    current_tree: &ObjectId,
    requested_paths: &[Vec<u8>],
) -> Result<ObjectId, CliError> {
    if requested_paths.is_empty() {
        return Ok(current_tree.clone());
    }
    let mut cache = TreeCache::new(store);
    let folding = repo.config().name_folding();
    let mut resolved = Vec::with_capacity(requested_paths.len());
    for path in requested_paths {
        resolved.push(super::restore::resolve_restore_path(
            &mut cache,
            base_tree,
            current_tree,
            path,
            folding,
        )?);
    }
    super::restore::apply_restore_paths(&mut cache, base_tree, current_tree, &resolved)
}

/// Branch resolution state from a colocated Git sync point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SyncPointBranch {
    /// Non-colocated repository, or colocated repository with no sync point yet
    /// or unborn `HEAD` and no active Git operation.
    DefaultMain,
    /// Colocated repository attached to a specific `refs/heads/*` branch.
    /// When `fallback_to_main` is `false` (during an active Git operation),
    /// only the attached branch itself may advance without falling back to `main`.
    Attached {
        name: Vec<u8>,
        fallback_to_main: bool,
    },
    /// Colocated repository with a detached Git `HEAD` (or no attached branch
    /// during an active Git operation): do not advance `main` or any other branch.
    Detached,
}

pub(crate) fn attached_sync_point_branch(
    repo: &Repo,
    idx: &OpIndex,
) -> Result<SyncPointBranch, CliError> {
    if !crate::git::colocate::is_colocated(repo) {
        if let Some(view_id) = idx.current_view() {
            if let Ok(view) = load_view(repo.store(), view_id) {
                match super::branch::current_head_selection(repo, idx, &view, view_id) {
                    Some(super::branch::HeadSelection::Attached(name)) => {
                        return Ok(SyncPointBranch::Attached {
                            name,
                            fallback_to_main: false,
                        });
                    }
                    Some(super::branch::HeadSelection::Detached) => {
                        return Ok(SyncPointBranch::Detached);
                    }
                    None => {}
                }
            }
        }
        return Ok(SyncPointBranch::DefaultMain);
    }
    let in_progress = crate::git::index::in_progress(&repo.root().join(".git"))?.is_some();
    let fallback_state = if in_progress {
        SyncPointBranch::Detached
    } else {
        SyncPointBranch::DefaultMain
    };
    let Some(sync_id) = idx.git_syncs().last() else {
        return Ok(fallback_state);
    };
    let sync = GitSyncRecord::decode(&repo.store().get(sync_id)?).map_err(KernelError::from)?;
    match sync.head {
        HeadState::Detached(_) => Ok(SyncPointBranch::Detached),
        HeadState::Attached(head) | HeadState::Unborn(head) => {
            let Some(branch) = head.strip_prefix(b"refs/heads/") else {
                return Ok(fallback_state);
            };
            if branch.is_empty() {
                return Ok(fallback_state);
            }
            Ok(SyncPointBranch::Attached {
                name: branch.to_vec(),
                fallback_to_main: !in_progress,
            })
        }
    }
}

pub(crate) fn branch_to_move(
    view: &View,
    parent: Option<&ObjectId>,
    attached: &SyncPointBranch,
) -> Option<Vec<u8>> {
    let follows = |branch: &[u8]| match view.branch(branch) {
        None => true,
        Some(tip) => Some(tip) == parent,
    };
    match attached {
        SyncPointBranch::Detached => None,
        SyncPointBranch::Attached {
            name,
            fallback_to_main,
        } => {
            if name == b"main" {
                follows(b"main").then(|| b"main".to_vec())
            } else if view.branch(name) == parent {
                Some(name.clone())
            } else if *fallback_to_main && follows(b"main") {
                Some(b"main".to_vec())
            } else {
                None
            }
        }
        SyncPointBranch::DefaultMain => follows(b"main").then(|| b"main".to_vec()),
    }
}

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
pub(crate) fn print_snapshot_warnings(report: &SnapshotReport) {
    for warning in &report.warnings {
        eprintln!("ord: warning: {warning}");
    }
}

/// Writes command output to standard output as one operation.
pub(crate) fn write_stdout(text: &str) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard output>"),
            source,
        })
}

/// Converts user paths to repository-relative, `/`-separated byte paths.
/// Relative paths start at the command's working directory; `.` components
/// are removed and `..` components are resolved lexically without leaving
/// the repository. An empty result names the repository root.
pub(crate) fn paths_for_repo(
    repo: &Repo,
    cwd: &Path,
    paths: &[PathBuf],
) -> Result<Vec<Vec<u8>>, CliError> {
    paths
        .iter()
        .map(|path| path_for_repo(repo, cwd, path))
        .collect()
}

fn path_for_repo(repo: &Repo, cwd: &Path, path: &Path) -> Result<Vec<u8>, CliError> {
    let case_insensitive = repo.config().case_insensitive;
    let mut parts = Vec::new();
    if path.is_absolute() {
        let rel = strip_repo_prefix(path, repo.root(), case_insensitive).ok_or(
            CliError::Kernel(KernelError::InvalidParams("path is outside the repository")),
        )?;
        add_components(rel, &mut parts)?;
    } else {
        let cwd_rel = strip_repo_prefix(cwd, repo.root(), case_insensitive).ok_or(
            CliError::Kernel(KernelError::InvalidParams("path is outside the repository")),
        )?;
        add_components(cwd_rel, &mut parts)?;
        add_components(path, &mut parts)?;
    }
    let mut out = Vec::new();
    for part in parts {
        if !out.is_empty() {
            out.push(b'/');
        }
        out.extend_from_slice(&part);
    }
    Ok(out)
}

fn add_components(path: &Path, parts: &mut Vec<Vec<u8>>) -> Result<(), CliError> {
    for component in path.components() {
        match component {
            Component::Normal(name) => {
                let bytes = os_bytes(name).ok_or(CliError::Kernel(KernelError::InvalidParams(
                    "path is not valid Unicode on this platform",
                )))?;
                if check_entry_name(&bytes).is_err() {
                    return Err(CliError::Kernel(KernelError::InvalidParams(
                        "path contains a name a tree cannot hold",
                    )));
                }
                if is_hfs_repository_alias(&bytes) {
                    return Err(KernelError::InvalidParams(
                        "path contains a repository directory alias",
                    )
                    .into());
                }
                parts.push(bytes);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err(CliError::Kernel(KernelError::InvalidParams(
                        "path is outside the repository",
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(CliError::Kernel(KernelError::InvalidParams(
                    "path is outside the repository",
                )));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(s.as_bytes().to_vec())
}

#[cfg(not(unix))]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    s.to_str().map(|s| s.as_bytes().to_vec())
}

#[cfg(test)]
mod tests;
