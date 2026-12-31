use std::collections::HashSet;

use pqvcs_kernel::crypto::{KeyId, Profile, PublicKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::record::{
    verify_warrant_device_signature, ActionRecord, AgentChangeWarrant, SignedRecord, StoredRecord,
};
use pqvcs_wire_proofs::change_proof::{
    authorization_digest as canonical_authorization_digest,
    authorization_record as build_authorization_record, canonical_policy_digest,
    first_uncovered_sorted, is_strictly_ascending, policy_record as build_policy_record,
    warrant_digest as canonical_warrant_digest, warrant_record as build_warrant_record,
    AuthorizationRecordFields, PccAuthorizationFacts, PccRefusal, PolicyRecordFields, ProofRecord,
    RefusalCode, WarrantRecordFields,
};

use crate::keys::Signer;

use super::{
    ProofSnapshotError, ProposalSnapshot, RepositorySnapshot, DIGEST_LEN, ZERO_DELEGATION,
};

/// One machine-readable policy rule outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRuleDecision {
    /// Stable rule identifier or canonical rule bytes.
    pub rule: Vec<u8>,
    /// Stable per-rule decision token.
    pub decision: Vec<u8>,
    /// Stable machine-readable reason.
    pub reason: Vec<u8>,
}

/// One machine-readable authorization reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationReason {
    /// Stable refusal or allowance code.
    pub code: Vec<u8>,
    /// Offending repository-relative path, when path-scoped.
    pub path: Option<Vec<u8>>,
    /// Stable rule identifier or canonical rule bytes.
    pub rule: Vec<u8>,
}

fn frame_fields(parts: &[&[u8]]) -> Result<Vec<u8>, ProofSnapshotError> {
    let mut out = Vec::new();
    let count = u32::try_from(parts.len())
        .map_err(|_| PccRefusal::new(RefusalCode::PccResourceLimit, "authorization.reasonSet"))?;
    out.extend_from_slice(&count.to_be_bytes());
    for part in parts {
        let len = u32::try_from(part.len()).map_err(|_| {
            PccRefusal::new(RefusalCode::PccResourceLimit, "authorization.reasonSet")
        })?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(part);
    }
    Ok(out)
}

impl PolicyRuleDecision {
    /// Canonical frame for the `(rule, decision, reason)` row.
    pub fn frame(&self) -> Result<Vec<u8>, ProofSnapshotError> {
        frame_fields(&[&self.rule, &self.decision, &self.reason])
    }
}

impl AuthorizationReason {
    /// Canonical frame for the `(code, path, rule)` row; an absent path is empty.
    pub fn frame(&self) -> Result<Vec<u8>, ProofSnapshotError> {
        frame_fields(&[&self.code, self.path.as_deref().unwrap_or(&[]), &self.rule])
    }
}

/// Exact policy evidence supplied before mutation.
#[derive(Debug, Clone)]
pub struct PolicyEvidenceInput<'a> {
    /// Policy identifier.
    pub policy_id: [u8; DIGEST_LEN],
    /// Policy epoch.
    pub epoch: u64,
    /// Policy version.
    pub version: u64,
    /// Exact canonical policy bytes.
    pub bytes: &'a [u8],
    /// Retained evidence object digest when object-backed.
    pub evidence_object_id: Option<[u8; DIGEST_LEN]>,
    /// Exact per-rule decisions used for this change.
    pub rule_decisions: &'a [PolicyRuleDecision],
}

/// Canonical policy evidence captured before mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySnapshot {
    /// Canonical policy record fields.
    pub fields: PolicyRecordFields,
}

impl PolicySnapshot {
    /// Builds the canonical PCC policy record.
    pub fn record(&self) -> Result<ProofRecord, ProofSnapshotError> {
        Ok(build_policy_record(self.fields.clone())?)
    }
}

/// Captures exact policy bytes, digest and rule decisions without mutating repository state.
pub fn capture_policy(
    input: PolicyEvidenceInput<'_>,
) -> Result<PolicySnapshot, ProofSnapshotError> {
    if input.bytes.is_empty() {
        return Err(PccRefusal::new(RefusalCode::PccPolicyMissing, "policy.bytes").into());
    }
    let mut decisions = Vec::with_capacity(input.rule_decisions.len());
    for decision in input.rule_decisions {
        decisions.push(decision.frame()?);
    }
    let fields = PolicyRecordFields {
        policy_id: input.policy_id.to_vec(),
        epoch: input.epoch,
        version: input.version,
        bytes: input.bytes.to_vec(),
        evidence_object_id: input
            .evidence_object_id
            .map_or_else(Vec::new, |id| id.to_vec()),
        rule_decisions: decisions,
        policy_digest: canonical_policy_digest(input.bytes).to_vec(),
    };
    let snapshot = PolicySnapshot { fields };
    let _ = snapshot.record()?;
    Ok(snapshot)
}

/// Canonical warrant evidence extracted from a signed ACW before mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarrantSnapshot {
    /// Canonical warrant record fields.
    pub fields: WarrantRecordFields,
}

impl WarrantSnapshot {
    /// Builds the canonical PCC warrant record.
    pub fn record(&self) -> Result<ProofRecord, ProofSnapshotError> {
        Ok(build_warrant_record(self.fields.clone())?)
    }
}

fn action_name(code: u64) -> &'static [u8] {
    match code {
        1 => b"Land",
        2 => b"Review",
        3 => b"Approval",
        4 => b"PermissionChange",
        5 => b"AgentRunStart",
        6 => b"Redaction",
        7 => b"Undo",
        8 => b"QuarantineDecision",
        9 => b"Attestation",
        _ => b"KeyChange",
    }
}

/// Captures exact signed ACW bytes and every warrant binding before mutation.
pub fn capture_warrant(
    warrant: &SignedRecord<AgentChangeWarrant>,
) -> Result<WarrantSnapshot, ProofSnapshotError> {
    let decoded = warrant.decode_record().map_err(|_| {
        ProofSnapshotError::Pcc(PccRefusal::new(
            RefusalCode::AcwMalformed,
            "warrant.signedAcwBytes",
        ))
    })?;
    let mut fields = WarrantRecordFields {
        present: true,
        schema: pqvcs_wire_proofs::change_proof::AGENT_CHANGE_WARRANT_SCHEMA.to_vec(),
        warrant_id: decoded.warrant_id.clone(),
        nonce: decoded.nonce.clone(),
        repository_id: decoded.repository.clone(),
        branch_or_target: decoded.branch_or_target.clone(),
        run_id: decoded.run.clone(),
        delegation_id: decoded.delegation.clone(),
        agent_key_id: decoded.agent_key.as_bytes().to_vec(),
        delegator_key_id: decoded.delegator_key.as_bytes().to_vec(),
        action: action_name(decoded.action.code()).to_vec(),
        action_code: decoded.action.code(),
        paths: decoded.paths.clone(),
        previous_revision: decoded.previous_revision.digest().to_vec(),
        previous_tree: decoded.previous_tree.digest().to_vec(),
        proposal_digest: decoded.proposal.digest().to_vec(),
        policy_digest: decoded.policy_digest.digest().to_vec(),
        policy_epoch: decoded.policy_epoch,
        not_before: decoded.not_before,
        expiry: decoded.expiry,
        maximum_one_use_window: decoded.maximum_one_use_window,
        use_key_id: decoded.use_key.digest().to_vec(),
        signed_acw_bytes: warrant.payload.clone(),
        device_signature_bytes: warrant.signature.bytes().to_vec(),
        warrant_digest: vec![0; DIGEST_LEN],
    };
    fields.warrant_digest =
        canonical_warrant_digest(&build_warrant_record(fields.clone())?)?.to_vec();
    let snapshot = WarrantSnapshot { fields };
    let _ = snapshot.record()?;
    Ok(snapshot)
}

/// Captures the canonical absent-warrant evidence for a device-signed human
/// change. The warrant record remains present in the PCC envelope so the
/// eight evidence categories retain their fixed shape, but every ACW binding
/// is empty or zero-filled and no signed ACW bytes are claimed.
pub fn capture_human_warrant() -> Result<WarrantSnapshot, ProofSnapshotError> {
    let mut fields = WarrantRecordFields {
        present: false,
        schema: Vec::new(),
        warrant_id: vec![0; DIGEST_LEN],
        nonce: vec![0; 16],
        repository_id: vec![0; 16],
        branch_or_target: Vec::new(),
        run_id: Vec::new(),
        delegation_id: vec![0; DIGEST_LEN],
        agent_key_id: vec![0; DIGEST_LEN],
        delegator_key_id: vec![0; DIGEST_LEN],
        action: Vec::new(),
        action_code: 0,
        paths: Vec::new(),
        previous_revision: vec![0; DIGEST_LEN],
        previous_tree: vec![0; DIGEST_LEN],
        proposal_digest: vec![0; DIGEST_LEN],
        policy_digest: vec![0; DIGEST_LEN],
        policy_epoch: 0,
        not_before: 0,
        expiry: 0,
        maximum_one_use_window: 0,
        use_key_id: vec![0; DIGEST_LEN],
        signed_acw_bytes: Vec::new(),
        device_signature_bytes: Vec::new(),
        warrant_digest: vec![0; DIGEST_LEN],
    };
    fields.warrant_digest =
        canonical_warrant_digest(&build_warrant_record(fields.clone())?)?.to_vec();
    let snapshot = WarrantSnapshot { fields };
    let _ = snapshot.record()?;
    Ok(snapshot)
}

/// Verifies that `signed_warrant` matches the delegation's delegator and agent
/// keys and carries a valid cryptographic signature under `delegator_key` for
/// `profile`.
pub fn verify_warrant_authority(
    signed_warrant: &SignedRecord<AgentChangeWarrant>,
    warrant: &WarrantSnapshot,
    delegator_key: &PublicKey,
    agent_key_id: &KeyId,
    profile: Profile,
) -> Result<(), PccRefusal> {
    if warrant.fields.delegator_key_id != delegator_key.key_id().as_bytes() {
        return Err(PccRefusal::new(
            RefusalCode::AcwKeyMismatch,
            "warrant.delegatorKeyId",
        ));
    }
    if warrant.fields.agent_key_id != agent_key_id.as_bytes() {
        return Err(PccRefusal::new(
            RefusalCode::AcwKeyMismatch,
            "warrant.agentKeyId",
        ));
    }
    verify_warrant_device_signature(signed_warrant, profile, delegator_key)
        .map_err(|_| PccRefusal::new(RefusalCode::AcwSignatureInvalid, "warrant.signature"))?;
    Ok(())
}

fn first_uncovered_path<'a>(required: &'a [Vec<u8>], allowed: &[Vec<u8>]) -> Option<&'a [u8]> {
    if is_strictly_ascending(required) && is_strictly_ascending(allowed) {
        first_uncovered_sorted(required, allowed)
    } else {
        let allowed_set: HashSet<&[u8]> = allowed.iter().map(Vec::as_slice).collect();
        required
            .iter()
            .map(Vec::as_slice)
            .find(|path| !allowed_set.contains(path))
    }
}

/// Checks exact pre-mutation warrant bindings and returns the first stable refusal.
pub fn validate_warrant_binding(
    warrant: &WarrantSnapshot,
    repository: &RepositorySnapshot,
    proposal: &ProposalSnapshot,
    policy: &PolicySnapshot,
) -> Result<(), PccRefusal> {
    let f = &warrant.fields;
    if f.repository_id != repository.repository_id {
        return Err(PccRefusal::new(
            RefusalCode::AcwRepositoryMismatch,
            "warrant.repositoryId",
        ));
    }
    if f.run_id
        != proposal
            .agent_run_id
            .map_or_else(Vec::new, |run| run.to_vec())
    {
        return Err(PccRefusal::new(
            RefusalCode::AcwRunMismatch,
            "warrant.runId",
        ));
    }
    if f.delegation_id != proposal.delegation_id.unwrap_or(ZERO_DELEGATION) {
        return Err(PccRefusal::new(
            RefusalCode::AcwDelegationMismatch,
            "warrant.delegationId",
        ));
    }
    if f.action != b"Land" || f.action_code != 1 {
        return Err(PccRefusal::new(
            RefusalCode::AcwActionMismatch,
            "warrant.action",
        ));
    }
    if let Some(path) = first_uncovered_path(&proposal.paths, &f.paths) {
        return Err(PccRefusal::at_path(
            RefusalCode::AcwScope,
            "warrant.paths",
            path,
        ));
    }
    if f.paths != proposal.paths {
        return Err(PccRefusal::new(
            RefusalCode::AcwPathSetMismatch,
            "warrant.paths",
        ));
    }
    if f.previous_revision != repository.previous_revision
        || f.previous_tree != repository.previous_tree
    {
        return Err(PccRefusal::new(
            RefusalCode::AcwPreviousMismatch,
            "warrant.previous",
        ));
    }
    if f.policy_digest != policy.fields.policy_digest || f.policy_epoch != policy.fields.epoch {
        return Err(PccRefusal::new(
            RefusalCode::AcwPolicyMismatch,
            "warrant.policy",
        ));
    }
    if f.proposal_digest != proposal.proposal_digest {
        return Err(PccRefusal::new(
            RefusalCode::AcwResultMismatch,
            "warrant.proposal",
        ));
    }
    let mut preimage = Vec::new();
    preimage.extend_from_slice(&repository.repository_id);
    preimage.extend_from_slice(&f.warrant_id);
    preimage.extend_from_slice(&proposal.proposal_digest);
    if f.use_key_id != HashAlgorithm::Sha384.digest(&preimage) {
        return Err(PccRefusal::new(
            RefusalCode::AcwUseKeyMismatch,
            "warrant.useKey",
        ));
    }
    if f.maximum_one_use_window == 0
        || f.not_before > f.expiry
        || f.expiry.saturating_sub(f.not_before) > f.maximum_one_use_window
    {
        return Err(PccRefusal::new(
            RefusalCode::AcwWindowInvalid,
            if f.maximum_one_use_window == 0 {
                "warrant.maximumOneUseWindow"
            } else {
                "warrant.notBefore"
            },
        ));
    }
    Ok(())
}

/// Machine-readable authorization decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationDecision {
    /// Authorization allows the exact action.
    Allow,
    /// Authorization denies the exact action.
    Deny,
}

/// Exact signed-action and delegation evidence supplied before mutation.
#[derive(Debug)]
pub struct AuthorizationEvidenceInput<'a> {
    /// Canonical signed action. Signing is evidence creation only; it mutates no repository state.
    pub action: &'a SignedRecord<ActionRecord>,
    /// Signer selected through the existing CLI key/agent path.
    pub signer: &'a Signer,
    /// Repository signature profile.
    pub profile: Profile,
    /// Replayed authorization decision.
    pub decision: AuthorizationDecision,
    /// Exact machine-readable reason set, including exact refusal causes for a denial.
    pub reasons: &'a [AuthorizationReason],
}

/// Canonical authorization evidence captured before mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationSnapshot {
    /// Canonical authorization record fields.
    pub fields: AuthorizationRecordFields,
    /// Typed signer/delegation/decision status retained for the M5-1.4 authorization decision.
    pub signer_status: PccAuthorizationFacts,
}

impl AuthorizationSnapshot {
    /// Builds the canonical PCC authorization record.
    pub fn record(&self) -> Result<ProofRecord, ProofSnapshotError> {
        Ok(build_authorization_record(self.fields.clone())?)
    }
}

fn digests(ids: &[ObjectId]) -> Vec<&[u8]> {
    ids.iter().map(|id| id.digest()).collect()
}

/// Captures signed action, delegation, signer status, decision and exact reasons before mutation.
pub fn capture_authorization(
    proposal: &ProposalSnapshot,
    input: AuthorizationEvidenceInput<'_>,
) -> Result<AuthorizationSnapshot, ProofSnapshotError> {
    let action = input.action.decode_record().map_err(|_| {
        ProofSnapshotError::Pcc(PccRefusal::new(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.signedActionBytes",
        ))
    })?;
    if input
        .action
        .verify(input.profile, input.signer.key().public())
        .is_err()
    {
        return Err(PccRefusal::new(
            RefusalCode::PccActionSignatureInvalid,
            "authorization.signature",
        )
        .into());
    }
    let signer_key = input.signer.key().key_id().as_bytes().to_vec();
    if action.actor.as_bytes() != signer_key.as_slice() {
        return Err(PccRefusal::new(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.action.actorKeyId",
        )
        .into());
    }
    let (run, delegation_id, delegation_bytes, delegation_valid) = match input.signer {
        Signer::Device(_) => (Vec::new(), ZERO_DELEGATION.to_vec(), Vec::new(), None),
        Signer::Agent {
            delegation,
            delegation_id,
            run,
            ..
        } => (
            run.to_vec(),
            delegation_id.clone(),
            StoredRecord::from_signed(delegation).encode()?,
            Some(true),
        ),
    };
    if run
        != proposal
            .agent_run_id
            .map_or_else(Vec::new, |id| id.to_vec())
        || delegation_id != proposal.delegation_id.unwrap_or(ZERO_DELEGATION)
        || action.agent_run.as_deref().unwrap_or(&[]) != run.as_slice()
        || action.delegation.as_deref().unwrap_or(&ZERO_DELEGATION) != delegation_id.as_slice()
    {
        return Err(PccRefusal::new(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.delegation",
        )
        .into());
    }
    let inputs = proposal
        .input_object_ids
        .iter()
        .map(<[u8; DIGEST_LEN]>::as_slice)
        .collect::<Vec<_>>();
    let outputs = proposal
        .output_object_ids
        .iter()
        .map(<[u8; DIGEST_LEN]>::as_slice)
        .collect::<Vec<_>>();
    if action.scope.paths != proposal.paths
        || digests(&action.inputs) != inputs
        || digests(&action.outputs) != outputs
    {
        return Err(PccRefusal::new(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.action",
        )
        .into());
    }
    let mut reasons = Vec::with_capacity(input.reasons.len());
    for reason in input.reasons {
        reasons.push(reason.frame()?);
    }
    if reasons.is_empty() {
        return Err(PccRefusal::new(
            RefusalCode::PccAuthorizationIncomplete,
            "authorization.reasonSet",
        )
        .into());
    }
    let mut fields = AuthorizationRecordFields {
        signed_action_bytes: input.action.payload.clone(),
        action_type: action_name(action.action_type.code()).to_vec(),
        action_code: action.action_type.code(),
        actor_key_id: action.actor.as_bytes().to_vec(),
        agent_run_id: run,
        delegation_id,
        paths: action.scope.paths.clone(),
        input_object_ids: action
            .inputs
            .iter()
            .map(|id| id.digest().to_vec())
            .collect(),
        output_object_ids: action
            .outputs
            .iter()
            .map(|id| id.digest().to_vec())
            .collect(),
        signer_key_id: signer_key,
        signature_algorithm: input.action.signature.alg().id().to_vec(),
        signature_bytes: input.action.signature.bytes().to_vec(),
        delegation_bytes,
        decision: match input.decision {
            AuthorizationDecision::Allow => b"allow".to_vec(),
            AuthorizationDecision::Deny => b"deny".to_vec(),
        },
        reason_set: reasons,
        authorization_digest: vec![0; DIGEST_LEN],
    };
    fields.authorization_digest =
        canonical_authorization_digest(&build_authorization_record(fields.clone())?)?.to_vec();
    let snapshot = AuthorizationSnapshot {
        fields,
        signer_status: PccAuthorizationFacts {
            action_signature_valid: true,
            delegation_valid,
            decision_allow: input.decision == AuthorizationDecision::Allow,
        },
    };
    let _ = snapshot.record()?;
    Ok(snapshot)
}
