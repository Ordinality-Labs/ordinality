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
use crate::helpers::load_view;
use crate::keys::current_signer;
use crate::ops::{record, record_batch, OpIndex, PendingOp};
use crate::proof::{self, AuthorityScope, CaptureInput};
use crate::repo::{LockMode, Repo};
use crate::wc::portable::{fold_key, is_hfs_repository_alias};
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
    let mut repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let signer = current_signer(&repo, key_store, SystemClock.now())?;
    let signer_kind = match &signer {
        crate::keys::Signer::Device(_) => crate::hooks::SignerKind::Device,
        crate::keys::Signer::Agent { .. } => crate::hooks::SignerKind::Agent,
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

    let message = if args.message.is_none() && is_terminal {
        let template = {
            let mut idx = super::open_index_write(&repo)?;
            let include = paths_for_repo(&repo, ctx.work_dir(), &args.include)?;
            let (report, _) = super::prepare(&repo, &mut idx, &signer, key_store, &include)?;
            print_snapshot_warnings(&report);

            let view_id = idx
                .current_view()
                .cloned()
                .ok_or(KernelError::InvalidParams(
                    "save needs the init operation first",
                ))?;
            let view = load_view(repo.store(), &view_id)?;
            let current = load_change(repo.store(), &view.working_copy)?;
            let parent_tree = match current.parents.first() {
                Some(parent) => Some(load_change(repo.store(), parent)?.tree),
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
            let diff = diff_trees(
                repo.store(),
                parent_tree.as_ref(),
                &current.tree,
                &empty_tree,
            )?;
            save_editor_template(&diff)
        };
        // `repo` and its write lock are dropped before spawning the editor.
        drop(repo);
        let prompted = editor::prompt_message(&template)?;
        repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
        Some(prompted)
    } else {
        args.message.clone()
    };

    let mut idx = super::open_index_write(&repo)?;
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
    let proof_path = match &signer {
        crate::keys::Signer::Agent { .. } => {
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
                    signer: &signer,
                    intent,
                },
                &batch,
            )
            .map_err(|error| match error {
                proof::ProofSnapshotError::Cli(error) => error,
                error => CliError::Proof(error.to_string()),
            })?;
            Some(create_agent_proof(
                &repo, &batch, &signer, key_store, &snapshot,
            )?)
        }
        crate::keys::Signer::Device(_) => None,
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
    let parent_tree = match current.parents.first() {
        Some(parent) => Some(load_change(&batch, parent)?.tree),
        None => None,
    };
    let empty_tree = empty_tree_id(&repo)?;
    let unchanged = match &parent_tree {
        Some(tree) => current.tree == *tree,
        None => current.tree == empty_tree,
    };
    if unchanged && !args.allow_empty {
        drop(batch);
        return Err(CliError::NothingToSave);
    }

    let diff = diff_trees(&batch, parent_tree.as_ref(), &current.tree, &empty_tree)?;
    let description = message.as_deref().unwrap_or("").as_bytes().to_vec();
    let now = SystemClock.now();
    let (described, next, next_view) = stage_save_objects_in_batch(
        &repo,
        &idx,
        &batch,
        &view,
        &working_copy_rev,
        &current,
        &description,
        now,
    )?;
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
    let op_ids = record_batch(&repo, &mut idx, &signer, &pending_ops)?;
    let op = op_ids
        .last()
        .cloned()
        .ok_or(KernelError::InvalidParams("save recorded no operation"))?;

    let short_id: String = current
        .id
        .render()
        .chars()
        .take(CHANGE_PREFIX_CHARS)
        .collect();
    let mut text = format!(
        "saved {short_id} ({} added, {} modified, {} deleted)",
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
        if scan.changed.is_some() || scan.save_state {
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
/// agent save, then stores both signed records in the ordinary object store.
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
fn stage_save_objects_in_batch(
    repo: &Repo,
    idx: &OpIndex,
    store: &dyn ObjectStore,
    view: &View,
    base_revision: &ObjectId,
    current: &Change,
    description: &[u8],
    now: u64,
) -> Result<(ObjectId, ObjectId, View), CliError> {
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
        stage_next_revision_in_batch(repo, idx, store, view, &described, &described_change, now)?;
    Ok((described, next, next_view))
}

fn stage_next_revision_in_batch(
    repo: &Repo,
    idx: &OpIndex,
    store: &dyn ObjectStore,
    view: &View,
    saved_revision: &ObjectId,
    saved_change: &Change,
    now: u64,
) -> Result<(ObjectId, View), CliError> {
    let attached = attached_sync_point_branch(repo, idx)?;
    let next_change = Change {
        id: ChangeId::random()?,
        parents: vec![saved_revision.clone()],
        predecessors: Vec::new(),
        tree: saved_change.tree.clone(),
        description: Vec::new(),
        time: now,
    };
    let next = store.put(&next_change.encode()?)?;

    let branch = branch_to_move(view, saved_change.parents.first(), &attached);
    let mut branches = view.branches().to_vec();
    if let Some(branch) = branch {
        branches.retain(|(name, _)| name.as_slice() != branch.as_slice());
        branches.push((branch, saved_revision.clone()));
    }
    let next_view = View::new_with_tags(next.clone(), branches, view.tags().to_vec())?;
    store.put(&next_view.encode()?)?;
    Ok((next, next_view))
}

/// Records the described save change, advances the resolved attached branch
/// (or `main`), and appends `op_type::SAVE`.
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
    let batch = repo.store().batch();
    let (described, next, next_view) = stage_save_objects_in_batch(
        repo,
        idx,
        &batch,
        view,
        base_revision,
        current,
        description,
        now,
    )?;
    batch.finish()?;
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
    let batch = repo.store().batch();
    let (next, next_view) =
        stage_next_revision_in_batch(repo, idx, &batch, view, saved_revision, saved_change, now)?;
    batch.finish()?;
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

fn strip_repo_prefix<'a>(path: &'a Path, root: &Path, case_insensitive: bool) -> Option<&'a Path> {
    if let Ok(rel) = path.strip_prefix(root) {
        return Some(rel);
    }
    if !case_insensitive {
        return None;
    }
    let mut root_comps = root.components();
    let mut path_comps = path.components();
    let mut candidate_root = PathBuf::new();
    for rc in &mut root_comps {
        let pc = path_comps.next()?;
        if !component_eq_ci(rc, pc) {
            return None;
        }
        candidate_root.push(pc.as_os_str());
    }
    let canon_root = std::fs::canonicalize(root).ok()?;
    let canon_candidate = std::fs::canonicalize(&candidate_root).ok()?;
    if canon_candidate != canon_root {
        return None;
    }
    Some(path_comps.as_path())
}

fn component_eq_ci(a: Component<'_>, b: Component<'_>) -> bool {
    match (a, b) {
        (Component::RootDir, Component::RootDir)
        | (Component::CurDir, Component::CurDir)
        | (Component::ParentDir, Component::ParentDir) => true,
        (Component::Normal(a), Component::Normal(b)) => os_eq_ci(a, b),
        (Component::Prefix(a), Component::Prefix(b)) => os_eq_ci(a.as_os_str(), b.as_os_str()),
        _ => false,
    }
}

fn os_eq_ci(a: &OsStr, b: &OsStr) -> bool {
    match (os_bytes(a), os_bytes(b)) {
        (Some(a), Some(b)) => fold_key(&a) == fold_key(&b),
        _ => a == b,
    }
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
mod tests {
    use super::*;

    #[test]
    fn strip_repo_prefix_verifies_root_identity() {
        let f = crate::ops::test_support::fixture();
        let base = f.repo.root();
        let repo_root = base.join("Repo");
        std::fs::create_dir(&repo_root).unwrap();

        let same_case = repo_root.join("a.txt");
        assert_eq!(
            strip_repo_prefix(&same_case, &repo_root, false),
            Some(Path::new("a.txt"))
        );

        let other_case_root = base.join("repo");
        let other_case_file = other_case_root.join("a.txt");
        let same_dir = std::fs::canonicalize(&other_case_root)
            .ok()
            .zip(std::fs::canonicalize(&repo_root).ok())
            .is_some_and(|(a, b)| a == b);
        if same_dir {
            assert_eq!(
                strip_repo_prefix(&other_case_file, &repo_root, true),
                Some(Path::new("a.txt"))
            );
            assert_eq!(strip_repo_prefix(&other_case_file, &repo_root, false), None);
        } else {
            std::fs::create_dir(&other_case_root).unwrap();
            assert_eq!(strip_repo_prefix(&other_case_root, &repo_root, true), None);
            assert_eq!(strip_repo_prefix(&other_case_file, &repo_root, true), None);
        }
    }

    fn branch_view(entries: &[(&[u8], u8)]) -> View {
        use pqvcs_kernel::hash::HashAlgorithm;

        let id = |tag: u8| ObjectId::of_encoded(HashAlgorithm::Sha384, &[tag]);
        let branches = entries
            .iter()
            .map(|(name, tag)| (name.to_vec(), id(*tag)))
            .collect();
        View::new(id(99), branches).unwrap()
    }

    fn branch_id(tag: u8) -> ObjectId {
        use pqvcs_kernel::hash::HashAlgorithm;

        ObjectId::of_encoded(HashAlgorithm::Sha384, &[tag])
    }

    #[test]
    fn save_prefers_an_attached_branch_at_the_parent() {
        let view = branch_view(&[(b"main", 1), (b"topic", 1)]);
        assert_eq!(
            branch_to_move(
                &view,
                Some(&branch_id(1)),
                &SyncPointBranch::Attached {
                    name: b"topic".to_vec(),
                    fallback_to_main: true,
                }
            ),
            Some(b"topic".to_vec())
        );
    }

    #[test]
    fn save_falls_back_to_main_when_the_attached_branch_is_not_at_the_parent() {
        let view = branch_view(&[(b"main", 1), (b"topic", 2)]);
        assert_eq!(
            branch_to_move(
                &view,
                Some(&branch_id(1)),
                &SyncPointBranch::Attached {
                    name: b"topic".to_vec(),
                    fallback_to_main: true,
                }
            ),
            Some(b"main".to_vec())
        );
        assert_eq!(
            branch_to_move(
                &view,
                Some(&branch_id(1)),
                &SyncPointBranch::Attached {
                    name: b"topic".to_vec(),
                    fallback_to_main: false,
                }
            ),
            None
        );
    }

    #[test]
    fn save_keeps_the_main_rule_for_default_main_and_leaves_main_unchanged_when_detached() {
        let view = branch_view(&[(b"main", 1)]);
        assert_eq!(
            branch_to_move(&view, Some(&branch_id(1)), &SyncPointBranch::DefaultMain),
            Some(b"main".to_vec())
        );
        assert_eq!(
            branch_to_move(&view, Some(&branch_id(2)), &SyncPointBranch::DefaultMain),
            None
        );
        assert_eq!(
            branch_to_move(
                &view,
                Some(&branch_id(1)),
                &SyncPointBranch::Attached {
                    name: b"topic".to_vec(),
                    fallback_to_main: true,
                }
            ),
            Some(b"main".to_vec())
        );
        assert_eq!(
            branch_to_move(&view, Some(&branch_id(1)), &SyncPointBranch::Detached),
            None
        );
        assert_eq!(
            branch_to_move(&branch_view(&[]), None, &SyncPointBranch::Detached),
            None
        );
    }

    #[test]
    fn diff_trees_matches_flatten_oracle_for_added_modified_deleted_and_empty_dirs() {
        use std::collections::BTreeMap;

        use pqvcs_kernel::history::EntryKind;

        use crate::wc::state::Entry;
        use crate::wc::tree::{build_tree, flatten};

        let f = crate::ops::test_support::fixture();
        let store = f.repo.store();
        let blob = |data: &[u8]| {
            let mut enc =
                pqvcs_kernel::encoding::Encoder::new(pqvcs_kernel::encoding::DomainTag::BLOB);
            enc.bytes(data);
            store.put(&enc.finish().unwrap()).unwrap()
        };
        let empty_tree = store.put(&Tree::empty().encode().unwrap()).unwrap();
        let file = |data: &[u8]| Entry {
            kind: EntryKind::File,
            target: blob(data),
        };
        let empty_dir = Entry {
            kind: EntryKind::Directory,
            target: empty_tree.clone(),
        };

        let mut old_map = BTreeMap::new();
        old_map.insert(b"unchanged/a.txt".to_vec(), file(b"same"));
        old_map.insert(b"dir/mod.txt".to_vec(), file(b"v1"));
        old_map.insert(b"dir/del.txt".to_vec(), file(b"gone"));
        old_map.insert(b"empty_old".to_vec(), empty_dir.clone());
        let old_root = build_tree(store, &old_map).unwrap();

        let mut new_map = BTreeMap::new();
        new_map.insert(b"unchanged/a.txt".to_vec(), file(b"same"));
        new_map.insert(b"dir/mod.txt".to_vec(), file(b"v2"));
        new_map.insert(b"dir/add.txt".to_vec(), file(b"new"));
        new_map.insert(b"empty_new".to_vec(), empty_dir);
        let new_root = build_tree(store, &new_map).unwrap();

        let oracle = |parent: Option<&ObjectId>, current: &ObjectId| {
            let p_tree = match parent {
                Some(id) => Tree::decode(&store.get(id).unwrap()).unwrap(),
                None => Tree::empty(),
            };
            let c_tree = Tree::decode(&store.get(current).unwrap()).unwrap();
            let mut p_flat = BTreeMap::new();
            flatten(store, &p_tree, &mut p_flat, None, EmptyDirs::Omit).unwrap();
            let mut c_flat = BTreeMap::new();
            flatten(store, &c_tree, &mut c_flat, None, EmptyDirs::Omit).unwrap();
            let mut added = Vec::new();
            let mut modified = Vec::new();
            let mut deleted = Vec::new();
            for (path, cur) in &c_flat {
                match p_flat.get(path) {
                    None => added.push(path.clone()),
                    Some(prev) if prev != cur => modified.push(path.clone()),
                    Some(_) => {}
                }
            }
            for path in p_flat.keys() {
                if !c_flat.contains_key(path) {
                    deleted.push(path.clone());
                }
            }
            (added, modified, deleted)
        };

        let diff = diff_trees(store, Some(&old_root), &new_root, &empty_tree).unwrap();
        let (exp_add, exp_mod, exp_del) = oracle(Some(&old_root), &new_root);
        assert_eq!(diff.added, exp_add);
        assert_eq!(diff.modified, exp_mod);
        assert_eq!(diff.deleted, exp_del);
        assert_eq!(diff.added, vec![b"dir/add.txt".to_vec()]);
        assert_eq!(diff.modified, vec![b"dir/mod.txt".to_vec()]);
        assert_eq!(diff.deleted, vec![b"dir/del.txt".to_vec()]);

        // Initial commit (parent = None)
        let init_diff = diff_trees(store, None, &new_root, &empty_tree).unwrap();
        let (exp_add, exp_mod, exp_del) = oracle(None, &new_root);
        assert_eq!(init_diff.added, exp_add);
        assert_eq!(init_diff.modified, exp_mod);
        assert_eq!(init_diff.deleted, exp_del);
    }
}
