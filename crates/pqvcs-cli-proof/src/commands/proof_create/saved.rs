//! Read-only `.ocp` proof bundle export for already-saved revisions (`--revision` / `--run`).

use std::fs;
use std::path::Path;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::{
    compute_use_key, op_type, sign_warrant, warrant_object_id, ActionRecord, ActionScope,
    ActionType, AgentChangeWarrant, Signable, SignedRecord, StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_wire_proofs::change_proof::{PccRefusal, RefusalCode};

use super::{
    build_and_write_proof_bundle, extract_run_id, id48, policy_snapshot, standalone_publication,
    validate_output_target, BuildBundleInput, ProofCreateArgs,
};
use crate::commands::proof_output;
use crate::commands::RunContext;
use crate::error::CliError;
use crate::keys::Signer;
use crate::ops::{IndexedOp, OpIndex};
use crate::proof::{self, AuthorityScope};
use crate::repo::LockMode;

fn load_stored_record<T: Signable>(path: &Path) -> Result<SignedRecord<T>, CliError> {
    let bytes = fs::read(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let stored = StoredRecord::decode(&bytes).map_err(KernelError::from)?;
    Ok(stored.to_signed::<T>().map_err(KernelError::from)?)
}

fn find_save_op_for_revision<'a>(
    idx: &'a OpIndex,
    target_rev: &ObjectId,
) -> Result<&'a IndexedOp, CliError> {
    idx.ops()
        .iter()
        .rev()
        .find(|op| op.op_type == op_type::SAVE && op.created.first() == Some(target_rev))
        .ok_or_else(|| {
            CliError::Proof(
                "requested revision is not a saved change; pass a saved revision such as '--revision @-' or omit '--revision' to prove uncommitted working-copy edits"
                    .to_owned(),
            )
        })
}

fn find_save_op_for_run<'a>(idx: &'a OpIndex, run_prefix: &str) -> Result<&'a IndexedOp, CliError> {
    let start = crate::ops::resolve_run(idx, run_prefix)?;
    let run_id = extract_run_id(start)?;
    idx.ops()
        .iter()
        .rev()
        .find(|op| {
            op.op_type == op_type::SAVE
                && !op.undone
                && op.run.as_deref() == Some(run_id.as_slice())
                && !op.created.is_empty()
        })
        .ok_or_else(|| {
            CliError::Proof(format!(
                "no saved change found for agent run '{}'",
                hex::encode(run_id)
            ))
        })
}

fn resolve_previous_view_and_position(idx: &OpIndex, save_op: &IndexedOp) -> (ObjectId, u64) {
    if let Some(prev_pos) = save_op.position.checked_sub(1)
        && let Some(prev) = idx.ops().get(prev_pos)
        && prev.op_type == op_type::SNAPSHOT
    {
        let view_id = prev
            .input_view
            .clone()
            .unwrap_or_else(|| prev.output_view.clone());
        let pos = (prev.position as u64).saturating_sub(1);
        return (view_id, pos);
    }
    let view_id = save_op
        .input_view
        .clone()
        .unwrap_or_else(|| save_op.output_view.clone());
    let pos = (save_op.position as u64).saturating_sub(1);
    (view_id, pos)
}

/// Assembles and writes an `.ocp` proof bundle read-only for an already-saved
/// revision (`--revision <REV>`) or agent run (`--run <RUN_ID>`).
pub(super) fn create_from_saved(args: &ProofCreateArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.message.is_some() {
        return Err(CliError::Proof(
            "proof create --message cannot be combined with --revision or --run".to_owned(),
        ));
    }
    if args.warrant.is_some() {
        return Err(CliError::Proof(
            "proof create --warrant cannot be combined with --revision or --run".to_owned(),
        ));
    }
    let resolved_output = args
        .output
        .as_deref()
        .map(|path| ctx.resolve_external(path));
    if let Some(output_path) = &resolved_output {
        validate_output_target(output_path)?;
    }

    let mut progress = pqvcs_cli_runtime::term::ProgressReporter::new(ctx);
    progress.phase("loading saved revision...");
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = crate::commands::open_index_read_only(&repo)?;

    let (save_op, target_rev) = if let Some(rev_expr) = args.revision.as_deref() {
        let current_view_id = idx
            .current_view()
            .ok_or(KernelError::InvalidParams("proof create needs init"))?;
        let current_view =
            View::decode(&repo.store().get(current_view_id)?).map_err(KernelError::from)?;
        let rev = pqvcs_cli_engine::commands::integrate::resolve_single(
            &repo,
            repo.store(),
            &idx,
            &current_view,
            rev_expr,
        )?;
        let op = find_save_op_for_revision(&idx, &rev)?;
        (op, rev)
    } else if let Some(run_prefix) = args.run.as_deref() {
        let op = find_save_op_for_run(&idx, run_prefix)?;
        let rev = op
            .created
            .first()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "saved operation has no revision",
            ))?;
        (op, rev)
    } else {
        return Err(CliError::Proof(
            "proof create requires --revision or --run in saved-revision mode".to_owned(),
        ));
    };

    let target_change =
        Change::decode(&repo.store().get(&target_rev)?).map_err(KernelError::from)?;
    let (previous_view_id, previous_log_position) =
        resolve_previous_view_and_position(&idx, save_op);
    let previous_view =
        View::decode(&repo.store().get(&previous_view_id)?).map_err(KernelError::from)?;
    let previous_revision = previous_view.working_copy.clone();
    let previous_tree = Change::decode(&repo.store().get(&previous_revision)?)
        .map_err(KernelError::from)?
        .tree;

    let git_evidence = proof::saved::reconstruct_saved_git_evidence(
        &repo,
        &idx,
        save_op.position,
        &previous_revision,
        &target_rev,
    )
    .map_err(|error| match error {
        proof::ProofSnapshotError::Cli(error) => error,
        error => CliError::Proof(error.to_string()),
    })?;

    let authority = AuthorityScope {
        authority_domain: repo.config().repository,
        authority_journal_id: repo.config().repository,
        target_log_id: repo.config().repository,
    };

    let agent_info = if save_op.run.is_some() {
        let run_id = extract_run_id(save_op)?;
        let delegation = crate::keys::read_delegation(&repo, &run_id)?;
        let delegation_id = delegation.entry_id(repo.config().hash);
        let delegation_id48: [u8; 48] = delegation_id
            .as_slice()
            .try_into()
            .map_err(|_| KernelError::InvalidParams("delegation ID must be SHA-384"))?;
        Some((run_id, delegation, delegation_id, delegation_id48))
    } else {
        None
    };

    let snapshot = proof::saved::capture_saved_revision(
        &repo,
        repo.store(),
        proof::saved::SavedRevisionSnapshotInput {
            authority,
            previous_view_id: &previous_view_id,
            previous_revision: &previous_revision,
            previous_tree: &previous_tree,
            previous_log_position,
            target_view_id: &save_op.output_view,
            target_revision: &target_rev,
            target_change: &target_change,
            intent_bytes: &target_change.description,
            agent_run_id: agent_info.as_ref().map(|(run, ..)| *run),
            delegation_id: agent_info.as_ref().map(|(_, _, _, id)| *id),
        },
        git_evidence.observation,
    )
    .map_err(|error| match error {
        proof::ProofSnapshotError::Cli(error) => error,
        error => CliError::Proof(error.to_string()),
    })?;

    progress.phase("verifying warrant and policy...");
    let policy = policy_snapshot(&repo)?;

    let (human, signed_warrant, warrant, warrant_object, authorization) = if let Some((
        run_id,
        delegation,
        delegation_id,
        _,
    )) = agent_info
    {
        let rev_hex = hex::encode(snapshot.proposal.change_id);
        let saved_dir = repo.dir().join("proofs").join("saved");
        let warrant_path = saved_dir.join(format!("{rev_hex}.acw"));
        let action_path = saved_dir.join(format!("{rev_hex}.action"));
        if !action_path.is_file() {
            return Err(CliError::Proof(format!(
                    "saved agent revision {} has no stored agent action evidence; re-save or use 'ord proof warrant' + 'ord proof create'",
                    &rev_hex[..12.min(rev_hex.len())]
                )));
        }
        let signed_action: SignedRecord<ActionRecord> = load_stored_record(&action_path)?;
        let delegation_record = delegation.decode_record().map_err(KernelError::from)?;
        let signed_warrant: SignedRecord<AgentChangeWarrant> = if warrant_path.is_file() {
            load_stored_record(&warrant_path)?
        } else {
            // When `ord save` ran inside an OS-sandboxed `ord agent` child,
            // host device keys were intentionally scrubbed. Countersign the
            // exact saved-revision warrant here using the delegator's device
            // key without mutating the repository.
            let key_store = crate::keys::device_key_store()?;
            let existing = crate::keys::existing_device_signer(&repo, &key_store)?;
            let Some(Signer::Device(device_key)) = existing else {
                return Err(CliError::Proof(format!(
                        "saved agent revision {} has no stored warrant and no device signer is available to issue one",
                        &rev_hex[..12.min(rev_hex.len())]
                    )));
            };
            if device_key.key_id() != delegation_record.delegator {
                return Err(CliError::Proof(
                    "current device key does not match the agent run's delegator key".to_owned(),
                ));
            }
            let nonce = ChangeId::random()?.0.to_vec();
            let warrant_id = HashAlgorithm::Sha384.digest(&nonce);
            let proposal_id = id48(&snapshot.proposal.proposal_digest)?;
            let target = if snapshot.repository.git.branch.is_empty() {
                b"local".to_vec()
            } else {
                snapshot.repository.git.branch.clone()
            };
            let now_ms = SystemClock.now();
            let not_before = if now_ms < delegation_record.expiry {
                now_ms.max(delegation_record.not_before)
            } else {
                target_change
                    .time
                    .clamp(delegation_record.not_before, delegation_record.expiry)
            };
            let expiry = delegation_record
                .expiry
                .min(not_before.saturating_add(300_000));
            let warrant_record = AgentChangeWarrant {
                warrant_id: warrant_id.clone(),
                nonce,
                repository: repo.config().repository.to_vec(),
                branch_or_target: target,
                run: run_id.to_vec(),
                delegation: delegation_id.clone(),
                agent_key: delegation_record.agent_public_key.key_id(),
                delegator_key: device_key.key_id(),
                action: ActionType::Land,
                paths: snapshot.proposal.paths.clone(),
                previous_revision: id48(&snapshot.repository.previous_revision)?,
                previous_tree: id48(&snapshot.repository.previous_tree)?,
                proposal: proposal_id.clone(),
                policy_digest: ObjectId::from_digest(
                    HashAlgorithm::Sha384,
                    &policy.fields.policy_digest,
                )?,
                policy_epoch: 0,
                not_before,
                expiry,
                maximum_one_use_window: 300_000,
                use_key: compute_use_key(
                    HashAlgorithm::Sha384,
                    &repo.config().repository,
                    &warrant_id,
                    &proposal_id,
                )?,
            };
            sign_warrant(&warrant_record, &device_key, repo.config().profile)?
        };
        let warrant = proof::capture_warrant(&signed_warrant)
            .map_err(|error| CliError::Proof(error.to_string()))?;
        let delegator_key = crate::keys::read_signer(&repo, &delegation_record.delegator)?
            .ok_or_else(|| {
                CliError::Proof(
                    "the run's delegation names a delegator key with no signer file".to_owned(),
                )
            })?;
        let emit_refusal = |refusal: PccRefusal| {
            if refusal.code == RefusalCode::AcwScope || ctx.is_json() {
                proof_output::create_refused(
                    proof_output::format_create_refusal_styled(
                        &refusal,
                        &warrant.fields.paths,
                        ctx.is_json(),
                        ctx.presentation().style(),
                    ),
                    ctx.is_json(),
                )
            } else {
                CliError::Proof(refusal.to_string())
            }
        };
        if let Err(error) = proof::verify_warrant_authority(
            &signed_warrant,
            &warrant,
            &delegator_key,
            &delegation_record.agent_public_key.key_id(),
            repo.config().profile,
        ) {
            return Err(emit_refusal(error));
        }
        if let Err(error) = proof::validate_warrant_binding(
            &warrant,
            &snapshot.repository,
            &snapshot.proposal,
            &policy,
        ) {
            return Err(emit_refusal(error));
        }
        if warrant.fields.not_before < delegation_record.not_before
            || warrant.fields.expiry > delegation_record.expiry
        {
            return Err(emit_refusal(PccRefusal::new(
                RefusalCode::AcwDelegationRejected,
                "warrant.expiry",
            )));
        }
        let warrant_object = warrant_object_id(&signed_warrant, HashAlgorithm::Sha384);
        let reason = proof::AuthorizationReason {
            code: b"ACW_EXACT_MATCH".to_vec(),
            path: None,
            rule: b"local-agent-policy/v1".to_vec(),
        };
        let authorization = proof::saved::capture_saved_agent_authorization(
            &snapshot.proposal,
            &signed_action,
            &delegation,
            &delegation_id,
            run_id,
            repo.config().profile,
            &[reason],
        )
        .map_err(|error| CliError::Proof(error.to_string()))?;
        (
            false,
            Some(signed_warrant),
            warrant,
            Some(warrant_object),
            authorization,
        )
    } else {
        let key_store = crate::keys::device_key_store()?;
        let existing = crate::keys::existing_device_signer(&repo, &key_store)?;
        let Some(ref signer @ Signer::Device(ref device_key)) = existing else {
            return Err(CliError::Proof(
                "proof create --revision requires the repository device signer".to_owned(),
            ));
        };
        let object_ids = |digests: &[[u8; 48]]| -> Result<Vec<ObjectId>, CliError> {
            digests
                .iter()
                .map(|digest| id48(digest))
                .collect::<Result<Vec<_>, _>>()
        };
        let inputs = object_ids(&snapshot.proposal.input_object_ids)?;
        let outputs = object_ids(&snapshot.proposal.output_object_ids)?;
        let action = ActionRecord {
            action_type: ActionType::Land,
            actor: device_key.key_id(),
            device: b"local:device".to_vec(),
            delegation: None,
            agent_run: None,
            scope: ActionScope {
                repository: repo.config().repository.to_vec(),
                paths: snapshot.proposal.paths.clone(),
            },
            base: None,
            inputs,
            outputs,
            intent: None,
            client_time: SystemClock.now(),
        };
        let signed_action = SignedRecord::sign(&action, signer.key(), repo.config().profile)?;
        let reason = proof::AuthorizationReason {
            code: b"HUMAN_DEVICE_SIGNATURE".to_vec(),
            path: None,
            rule: b"local-human-proof/v1".to_vec(),
        };
        let authorization = proof::capture_authorization(
            &snapshot.proposal,
            proof::AuthorizationEvidenceInput {
                action: &signed_action,
                signer,
                profile: repo.config().profile,
                decision: proof::AuthorizationDecision::Allow,
                reasons: &[reason],
            },
        )
        .map_err(|error| CliError::Proof(error.to_string()))?;
        let warrant =
            proof::capture_human_warrant().map_err(|error| CliError::Proof(error.to_string()))?;
        (true, None, warrant, None, authorization)
    };

    progress.phase("assembling proof bundle...");
    let operation_digest = save_op.op_id.digest().to_vec();
    let publication = match git_evidence.publication {
        Some(record) => record,
        None => standalone_publication(&snapshot.proposal.change_id, &operation_digest)?,
    };
    let rendered = build_and_write_proof_bundle(BuildBundleInput {
        repo: &repo,
        args,
        ctx,
        resolved_output: resolved_output.as_deref(),
        snapshot: &snapshot,
        policy: &policy,
        warrant: &warrant,
        signed_warrant: signed_warrant.as_ref(),
        warrant_object: warrant_object.as_ref(),
        authorization: &authorization,
        integrated_tree: target_change.tree.digest(),
        operation_digest: &operation_digest,
        save_position: save_op.position as u64,
        writer_key_id: save_op.signer.as_bytes(),
        now: save_op.client_time,
        human,
        publication,
        write_warrant_file: false,
    })?;
    progress.finish();
    if ctx.is_json() {
        ctx.print_stdout(&rendered)
    } else {
        ctx.print_human(&rendered)
    }
}
