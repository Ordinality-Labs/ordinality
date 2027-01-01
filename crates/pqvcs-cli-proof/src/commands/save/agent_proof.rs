//! Device warrant and delegated action proof creation for agent saves.

use std::path::PathBuf;

use pqvcs_cli_core::keys::{device_signer_verified, VerifiedKeyStore};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::record::{
    sign_warrant, warrant_object_id, ActionRecord, ActionScope, ActionType, AgentChangeWarrant,
    SignedRecord, StoredRecord,
};
use pqvcs_kernel::KernelError;
use pqvcs_kernel_store::FsStoreBatch;

use crate::error::CliError;
use crate::proof;
use crate::repo::Repo;

/// Creates the exact device warrant and delegated action attachment for one
/// agent save, then stages the signed warrant as a preserved loose object in `batch`.
pub(super) fn create_agent_proof(
    repo: &Repo,
    batch: &FsStoreBatch<'_>,
    signer: &crate::keys::Signer,
    key_store: &VerifiedKeyStore<'_>,
    snapshot: &proof::ProofSnapshot,
    ctx: &crate::commands::RunContext,
) -> Result<Option<(PathBuf, ObjectId)>, CliError> {
    let crate::keys::Signer::Agent {
        key: agent_key,
        delegation,
        delegation_id,
        run,
    } = signer
    else {
        return Err(KernelError::InvalidParams("agent proof requires an agent signer").into());
    };
    let delegation_record = delegation.decode_record().map_err(KernelError::from)?;
    let now = SystemClock.now();
    if now >= delegation_record.expiry {
        return Err(CliError::AgentWindow);
    }
    crate::commands::agent_scope::enforce_agent_scope(repo, signer, &snapshot.proposal.paths, now)?;
    let id = |digest: &[u8]| ObjectId::from_digest(HashAlgorithm::Sha384, digest);
    let make_action = |intent: Option<ObjectId>| -> Result<ActionRecord, CliError> {
        Ok(ActionRecord {
            action_type: ActionType::Land,
            actor: agent_key.key_id(),
            device: delegation_record.workload.clone(),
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
            intent,
            client_time: now,
        })
    };
    let rev_hex = hex::encode(snapshot.proposal.change_id);
    let saved_dir = repo.dir().join("proofs").join("saved");
    let persist_agent_action_only = || -> Result<(), CliError> {
        let action = make_action(None)?;
        let signed_action = SignedRecord::sign(&action, agent_key, repo.config().profile)?;
        let stored_action = StoredRecord::from_signed(&signed_action).encode()?;
        crate::commands::proof_create::write_atomic(
            &saved_dir.join(format!("{rev_hex}.action")),
            &stored_action,
            true,
        )
    };
    let mut notice = ctx.stderr_writer();
    let device = match device_signer_verified(repo, key_store, &mut notice) {
        Ok(device) => device,
        // Inside an OS-sandboxed `ord agent` child, `ORD_KEY_DIR` and
        // `PQVCS_KEY_DIR` are scrubbed and the host filesystem / key store is
        // read-only or permission-denied. Persist the agent-signed ActionRecord
        // so the human can later run `ord proof create --revision/--run` with
        // their device key, and continue the Agent-signed save.
        Err(ref err) if is_sandbox_blocked_key_store(err) => {
            persist_agent_action_only()?;
            return Ok(None);
        }
        Err(other) => return Err(other),
    };
    let crate::keys::Signer::Device(device_key) = device else {
        return Err(KernelError::InvalidParams("device_signer returned an agent").into());
    };
    if device_key.key_id() != delegation_record.delegator {
        // When `ORD_KEY_DIR` / `PQVCS_KEY_DIR` is scrubbed inside `ord agent`,
        // the fallback key store may hold a different device key than the
        // run's delegator. Never sign a mismatched warrant; persist the
        // agent-signed ActionRecord so the delegator can countersign later.
        persist_agent_action_only()?;
        return Ok(None);
    }
    let nonce = ChangeId::random()?.0.to_vec();
    let warrant_id = HashAlgorithm::Sha384.digest(&nonce);
    let policy_bytes = b"pqvcs/local-agent-policy/v1\nallow=Land\n";
    let policy_digest = pqvcs_wire_proofs::change_proof::canonical_policy_digest(policy_bytes);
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
    let action = make_action(Some(warrant_object.clone()))?;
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
    // Stage the validated device-signed ACW as a preserved loose file in the
    // caller's batch before the save commits its reference in the agent
    // authorization evidence.
    batch.put_loose(&signed_warrant.payload)?;
    let stored_warrant = StoredRecord::from_signed(&signed_warrant).encode()?;
    let stored_action = StoredRecord::from_signed(&signed_action).encode()?;
    crate::commands::proof_create::write_atomic(
        &saved_dir.join(format!("{rev_hex}.acw")),
        &stored_warrant,
        true,
    )?;
    crate::commands::proof_create::write_atomic(
        &saved_dir.join(format!("{rev_hex}.action")),
        &stored_action,
        true,
    )?;
    Ok(Some((
        repo.store().object_path(&warrant_object),
        warrant_object,
    )))
}

/// Returns `true` when `err` reflects an OS sandbox blocking access to the
/// platform-default device key store (neither `ORD_KEY_DIR` nor `PQVCS_KEY_DIR`
/// is explicitly set, and the key store failed with `PermissionDenied` or
/// `ReadOnlyFilesystem`).
fn is_sandbox_blocked_key_store(err: &CliError) -> bool {
    let explicit_key_dir = pqvcs_cli_core::env::var_os("ORD_KEY_DIR")
        .or_else(|| pqvcs_cli_core::env::var_os("PQVCS_KEY_DIR"))
        .is_some_and(|v| !v.is_empty());
    if explicit_key_dir {
        return false;
    }
    match err {
        CliError::KeyStore(pqvcs_keystore::KeyStoreError::Io { source, .. })
        | CliError::Io { source, .. } => matches!(
            source.kind(),
            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
        ),
        _ => false,
    }
}
