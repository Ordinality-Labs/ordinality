use std::collections::BTreeSet;

use pqvcs_wire::rec_codec::{put_b, put_n};

use super::object_lookup::{EmptyObjectLookup, ObjectLookup};

use super::{
    bool_field, bytes_field, domain_digest, encode_record_body, explicit_human_warrant_absence,
    record_field, refusal, sha384, Digest384, DigestDomain, EvalFailure, MissingDependency,
    PccRefusal, ProofDigests, ProofEnvelope, ProofRecord, ProofVersion, RecordKind, RefusalCode,
    A_DELEGATION_BYTES, A_DELEGATION_ID, C_BYTES, D_DIGEST, I_DIGEST, PCC_RECORD_COUNT,
    POLICY_BYTES, PUB_DIGEST, P_DIGEST, P_INPUT_OBJECTS, P_OUTPUT_OBJECTS, W_DIGEST,
};

pub(super) fn digest_preimage_filtered(
    record: &ProofRecord,
    excluded_fields: &[u64],
) -> Result<Vec<u8>, PccRefusal> {
    let fields = record
        .fields
        .iter()
        .filter(|field| !excluded_fields.contains(&field.id))
        .cloned()
        .collect::<Vec<_>>();
    let reduced = ProofRecord {
        kind: record.kind,
        fields,
    };
    encode_record_body(&reduced)
}

pub(super) fn digest_preimage(
    record: &ProofRecord,
    digest_field: u64,
) -> Result<Vec<u8>, PccRefusal> {
    digest_preimage_filtered(record, &[digest_field])
}

#[doc(hidden)]
pub fn stored_digest(
    envelope: &ProofEnvelope,
    kind: RecordKind,
    digest_field: u64,
    logical_field: &'static str,
) -> Result<Digest384, PccRefusal> {
    let bytes = bytes_field(envelope, kind, digest_field, logical_field)?;
    let mut out = [0u8; 48];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Computes the domain preimage specified by the M5 design rather than a
/// generic hash of the whole record projection.  In particular, policy hashes
/// the canonical policy bytes, warrant hashes the warrant body but neither
/// signature byte string, and authorization hashes the signed action plus the
/// referenced delegation evidence.
#[doc(hidden)]
pub fn compute_evidence_digest(
    envelope: &ProofEnvelope,
    kind: RecordKind,
) -> Result<Digest384, PccRefusal> {
    compute_evidence_digest_with_policy(envelope, kind, None)
}

pub(super) fn compute_evidence_digest_with_policy(
    envelope: &ProofEnvelope,
    kind: RecordKind,
    policy_bytes_override: Option<&[u8]>,
) -> Result<Digest384, PccRefusal> {
    match kind {
        RecordKind::Policy => {
            let inline = bytes_field(envelope, kind, POLICY_BYTES, "policy.bytes")?;
            let bytes = if inline.is_empty() {
                policy_bytes_override
                    .ok_or_else(|| refusal(RefusalCode::PccPolicyMissing, "policy.bytes"))?
            } else {
                inline
            };
            Ok(domain_digest(DigestDomain::Policy, bytes))
        }
        RecordKind::Warrant => {
            let record = record_field(envelope, kind)?;
            let preimage = digest_preimage_filtered(record, &[23, 24, W_DIGEST])?;
            Ok(domain_digest(DigestDomain::Warrant, &preimage))
        }
        RecordKind::Authorization => {
            let mut preimage = Vec::new();
            put_b(
                &mut preimage,
                bytes_field(envelope, kind, 1, "authorization.signedActionBytes")?,
            )
            .map_err(|_| {
                refusal(
                    RefusalCode::PccResourceLimit,
                    "authorization.signedActionBytes",
                )
            })?;
            put_b(
                &mut preimage,
                bytes_field(
                    envelope,
                    kind,
                    A_DELEGATION_ID,
                    "authorization.delegationId",
                )?,
            )
            .map_err(|_| refusal(RefusalCode::PccResourceLimit, "authorization.delegationId"))?;
            put_b(
                &mut preimage,
                bytes_field(
                    envelope,
                    kind,
                    A_DELEGATION_BYTES,
                    "authorization.delegationBytes",
                )?,
            )
            .map_err(|_| {
                refusal(
                    RefusalCode::PccResourceLimit,
                    "authorization.delegationBytes",
                )
            })?;
            Ok(domain_digest(DigestDomain::Authorization, &preimage))
        }
        RecordKind::Proposal
        | RecordKind::Integration
        | RecordKind::Durability
        | RecordKind::Publication => {
            let (domain, digest_field) = match kind {
                RecordKind::Proposal => (DigestDomain::Proposal, P_DIGEST),
                RecordKind::Integration => (DigestDomain::Integration, I_DIGEST),
                RecordKind::Durability => (DigestDomain::Durability, D_DIGEST),
                RecordKind::Publication => (
                    if envelope.version == ProofVersion::V2 {
                        DigestDomain::PublicationV2
                    } else {
                        DigestDomain::Publication
                    },
                    PUB_DIGEST,
                ),
                _ => return Err(refusal(RefusalCode::PccNoncanonical, kind.as_str())),
            };
            let record = record_field(envelope, kind)?;
            let preimage = digest_preimage(record, digest_field)?;
            Ok(domain_digest(domain, &preimage))
        }
        RecordKind::Capsule => {
            let bytes = bytes_field(envelope, kind, C_BYTES, "capsule.bytes")?;
            Ok(sha384(bytes))
        }
        _ => Err(refusal(RefusalCode::PccNoncanonical, kind.as_str())),
    }
}

pub(super) fn check_evidence_digest(
    envelope: &ProofEnvelope,
    kind: RecordKind,
    domain: DigestDomain,
    digest_field: u64,
    logical_field: &'static str,
    mismatch_code: RefusalCode,
) -> Result<Digest384, PccRefusal> {
    check_evidence_digest_with_policy(
        envelope,
        kind,
        domain,
        digest_field,
        logical_field,
        mismatch_code,
        None,
    )
}

pub(super) fn check_evidence_digest_with_policy(
    envelope: &ProofEnvelope,
    kind: RecordKind,
    domain: DigestDomain,
    digest_field: u64,
    logical_field: &'static str,
    mismatch_code: RefusalCode,
    policy_bytes_override: Option<&[u8]>,
) -> Result<Digest384, PccRefusal> {
    let actual = compute_evidence_digest_with_policy(envelope, kind, policy_bytes_override)?;
    let stored = stored_digest(envelope, kind, digest_field, logical_field)?;
    let expected_domain = match kind {
        RecordKind::Proposal => DigestDomain::Proposal,
        RecordKind::Policy => DigestDomain::Policy,
        RecordKind::Warrant => DigestDomain::Warrant,
        RecordKind::Authorization => DigestDomain::Authorization,
        RecordKind::Integration => DigestDomain::Integration,
        RecordKind::Durability => DigestDomain::Durability,
        RecordKind::Publication => {
            if envelope.version == ProofVersion::V2 {
                DigestDomain::PublicationV2
            } else {
                DigestDomain::Publication
            }
        }
        RecordKind::Capsule => DigestDomain::Capsule,
        _ => domain,
    };
    if domain != expected_domain {
        return Err(refusal(RefusalCode::PccNoncanonical, logical_field));
    }
    if actual == stored {
        Ok(actual)
    } else {
        Err(refusal(mismatch_code, logical_field))
    }
}

#[doc(hidden)]
pub fn use_key(repository: &[u8], warrant_id: &[u8], proposal_digest: &[u8]) -> Digest384 {
    let mut preimage = Vec::with_capacity(
        repository
            .len()
            .saturating_add(warrant_id.len())
            .saturating_add(proposal_digest.len()),
    );
    preimage.extend_from_slice(repository);
    preimage.extend_from_slice(warrant_id);
    preimage.extend_from_slice(proposal_digest);
    sha384(&preimage)
}

fn capsule_section_dependencies(
    envelope: &ProofEnvelope,
    missing: &mut BTreeSet<MissingDependency>,
) {
    let Some(bytes) = record_field(envelope, RecordKind::Capsule)
        .ok()
        .and_then(|record| record.bytes(C_BYTES))
    else {
        return;
    };
    let Ok(capsule) = pqvcs_wire::capsule::decode(bytes) else {
        return;
    };
    for section in 1..=pqvcs_wire::capsule::SECTION_COUNT {
        let Ok(kind) = u64::try_from(section) else {
            continue;
        };
        if capsule
            .section(kind)
            .is_none_or(|section| section.items.is_empty())
        {
            missing.insert(MissingDependency::CapsuleSection(kind));
        }
    }
}

pub(super) fn intrinsic_missing_dependencies(
    envelope: &ProofEnvelope,
) -> BTreeSet<MissingDependency> {
    let mut missing = BTreeSet::new();
    let policy = record_field(envelope, RecordKind::Policy).ok();
    let policy_bytes_empty = policy
        .and_then(|record| record.bytes(POLICY_BYTES))
        .is_none_or(|bytes| bytes.is_empty());
    let policy_object_empty = policy
        .and_then(|record| record.bytes(5))
        .is_none_or(|bytes| bytes.is_empty());
    if policy_bytes_empty && policy_object_empty {
        missing.insert(MissingDependency::PolicyEvidence);
    }
    if let Ok(authorization) = record_field(envelope, RecordKind::Authorization)
        && (authorization.bytes(1).is_none_or(|bytes| bytes.is_empty())
            || (!explicit_human_warrant_absence(envelope)
                && authorization
                    .bytes(A_DELEGATION_BYTES)
                    .is_none_or(|bytes| bytes.is_empty())))
    {
        missing.insert(MissingDependency::AuthorizationEvidence);
    }
    if let Ok(durability) = record_field(envelope, RecordKind::Durability)
        && (durability.bytes(7).is_none_or(|bytes| bytes.is_empty())
            || durability.bool(12) != Some(true)
            || durability.bool(13) != Some(true))
    {
        missing.insert(MissingDependency::DurabilityEvidence);
    }
    if let Ok(publication) = record_field(envelope, RecordKind::Publication) {
        if publication.bytes(8).is_none_or(|bytes| bytes.is_empty())
            || publication.bool(9) != Some(true)
        {
            missing.insert(MissingDependency::PublicationEvidence);
        }
        let witness_absent = if envelope.version == ProofVersion::V2 {
            publication.bytes(13).is_none_or(|bytes| bytes.is_empty())
        } else {
            publication
                .bytes_list(13)
                .is_none_or(|items| items.is_empty())
        };
        if publication.bool(11) == Some(true) && witness_absent {
            missing.insert(MissingDependency::WitnessEvidence);
        }
    }
    capsule_section_dependencies(envelope, &mut missing);
    missing
}

fn insert_missing_object_list(
    envelope: &ProofEnvelope,
    kind: RecordKind,
    field_id: u64,
    field: &'static str,
    available_objects: &BTreeSet<Vec<u8>>,
    missing: &mut BTreeSet<MissingDependency>,
) {
    if let Some(items) = record_field(envelope, kind)
        .ok()
        .and_then(|record| record.bytes_list(field_id))
    {
        for object_id in items {
            if !available_objects.contains(object_id.as_slice()) {
                missing.insert(MissingDependency::Object {
                    field,
                    object_id: object_id.clone(),
                });
            }
        }
    }
}

/// Returns the SHA-384 object closure roots declared by a decoded proof envelope.
///
/// The set combines proposal input/output object IDs, an externally referenced
/// policy-evidence object, the SHA-384 CAS objects declared by the embedded
/// provenance capsule, and external evidence objects declared by a v2
/// witness-evidence descriptor. These are content-addressed object roots only:
/// callers that retain a portable proof set must supply the corresponding bytes
/// explicitly and must not treat diagnostic JSON or object-root names as proof
/// input. Malformed capsule or object-ID widths are ignored here because
/// semantic verification reports them through the authoritative refusal path.
/// Callers enforcing closure completeness outside `evaluate_at` should use
/// `checked_object_closure_roots` so non-SHA-384 capsule object IDs fail closed
/// instead of being omitted.
pub fn object_closure_roots(envelope: &ProofEnvelope) -> BTreeSet<[u8; 48]> {
    collect_object_closure_roots(envelope, false).unwrap_or_default()
}

/// Returns the SHA-384 object closure roots declared by a decoded proof
/// envelope, refusing any decodable capsule whose manifest declares a
/// non-SHA-384 object ID instead of omitting it from the closure set.
#[doc(hidden)]
pub fn checked_object_closure_roots(
    envelope: &ProofEnvelope,
) -> Result<BTreeSet<[u8; 48]>, PccRefusal> {
    collect_object_closure_roots(envelope, true)
}

fn collect_object_closure_roots(
    envelope: &ProofEnvelope,
    reject_non_sha384_capsule_objects: bool,
) -> Result<BTreeSet<[u8; 48]>, PccRefusal> {
    let mut roots = BTreeSet::new();
    if let Some(proposal) = envelope.record(RecordKind::Proposal) {
        for field_id in [P_INPUT_OBJECTS, P_OUTPUT_OBJECTS] {
            if let Some(items) = proposal.bytes_list(field_id) {
                for item in items {
                    if let Ok(object_id) = <[u8; 48]>::try_from(item.as_slice()) {
                        roots.insert(object_id);
                    }
                }
            }
        }
    }
    if let Some(policy) = envelope.record(RecordKind::Policy)
        && let Some(object_id) = policy.bytes(5)
        && let Ok(object_id) = <[u8; 48]>::try_from(object_id)
    {
        roots.insert(object_id);
    }
    if let Some(capsule_bytes) = envelope
        .record(RecordKind::Capsule)
        .and_then(|record| record.bytes(C_BYTES))
        && let Ok(capsule) = pqvcs_wire::capsule::decode(capsule_bytes)
    {
        for (algorithm, digest) in &capsule.manifest.objects {
            if algorithm != b"sha384" {
                if reject_non_sha384_capsule_objects {
                    return Err(refusal(
                        RefusalCode::PccCapsuleMismatch,
                        "capsule.manifest.objects",
                    ));
                }
                continue;
            }
            if let Ok(object_id) = <[u8; 48]>::try_from(digest.as_slice()) {
                roots.insert(object_id);
            } else if reject_non_sha384_capsule_objects {
                return Err(refusal(
                    RefusalCode::PccCapsuleMalformed,
                    "capsule.manifest.objects",
                ));
            }
        }
    }
    if envelope.version == ProofVersion::V2
        && let Some(descriptor_bytes) = envelope
            .record(RecordKind::Publication)
            .and_then(|record| record.bytes(13))
        && let Ok(descriptor) =
            crate::protected_proof::WitnessEvidenceDescriptor::decode(descriptor_bytes)
    {
        for object_id in descriptor.required_external_objects() {
            if let Ok(object_id) = <[u8; 48]>::try_from(object_id.as_slice()) {
                roots.insert(object_id);
            }
        }
    }
    Ok(roots)
}

/// Computes the typed missing-dependency state for a decoded envelope and a
/// caller-supplied set of locally available object identifiers.
///
/// The core performs no object-store I/O.  Callers provide the exact object
/// IDs their read-only object root can supply; every named but unavailable
/// proposal input/output becomes an [`MissingDependency::Object`].  Intrinsic
/// absent evidence (for example an empty capsule section or missing policy
/// bytes) is included independently of that external registry.
pub fn missing_dependencies(
    envelope: &ProofEnvelope,
    available_objects: &BTreeSet<Vec<u8>>,
) -> BTreeSet<MissingDependency> {
    let mut missing = intrinsic_missing_dependencies(envelope);
    insert_missing_object_list(
        envelope,
        RecordKind::Proposal,
        P_INPUT_OBJECTS,
        "proposal.inputObjectIds",
        available_objects,
        &mut missing,
    );
    insert_missing_object_list(
        envelope,
        RecordKind::Proposal,
        P_OUTPUT_OBJECTS,
        "proposal.outputObjectIds",
        available_objects,
        &mut missing,
    );
    let policy_needs_object = record_field(envelope, RecordKind::Policy)
        .ok()
        .and_then(|record| record.bytes(POLICY_BYTES))
        .is_none_or(|bytes| bytes.is_empty());
    if policy_needs_object
        && let Some(object_id) = record_field(envelope, RecordKind::Policy)
            .ok()
            .and_then(|record| record.bytes(5))
            .filter(|object_id| !object_id.is_empty())
        && !available_objects.contains(object_id)
    {
        missing.insert(MissingDependency::Object {
            field: "policy.evidenceObjectId",
            object_id: object_id.to_vec(),
        });
    }
    if envelope.version == ProofVersion::V2
        && let Some(descriptor_bytes) = record_field(envelope, RecordKind::Publication)
            .ok()
            .and_then(|record| record.bytes(13))
        && let Ok(descriptor) =
            crate::protected_proof::WitnessEvidenceDescriptor::decode(descriptor_bytes)
    {
        for object_id in descriptor.required_external_objects() {
            if !available_objects.contains(object_id.as_slice()) {
                missing.insert(MissingDependency::Object {
                    field: "publication.evidenceDescriptor",
                    object_id,
                });
            }
        }
    }
    missing
}

#[doc(hidden)]
pub fn check_witness_intake_reconciliation(
    evidence: &[u8],
    evaluation: Option<&crate::witness_intake_reconciliation::ProtectedWriteEvaluation>,
) -> Result<(), PccRefusal> {
    if evidence.is_empty() {
        return Err(refusal(
            RefusalCode::PccWitnessRequired,
            "publication.witnessIntakeReconciliation",
        ));
    }
    let Some(evaluation) = evaluation else {
        return Err(refusal(
            RefusalCode::PccWitnessRequired,
            "publication.witnessIntakeReconciliation",
        ));
    };
    if evaluation.write_allowed() {
        return Ok(());
    }
    if evaluation.pair_clock
        == crate::witness_intake_reconciliation::ReconciliationClockStatus::Stale
        || evaluation.check_clock
            == crate::witness_intake_reconciliation::ReconciliationClockStatus::Stale
    {
        return Err(refusal(
            RefusalCode::PccWitnessStale,
            "publication.witnessIntakeReconciliation",
        ));
    }
    if evaluation.refusals.contains(
        &crate::witness_intake_reconciliation::ProtectedWriteRefusal::QuorumIntersectionUnknown,
    ) {
        return Err(refusal(
            RefusalCode::PccWitnessIntersectionInsufficient,
            "publication.witnessIntakeReconciliation",
        ));
    }
    Err(refusal(
        RefusalCode::PccWitnessMismatch,
        "publication.witnessIntakeReconciliation",
    ))
}

pub(super) fn check_protected_v2_evidence(
    envelope: &ProofEnvelope,
    evaluation_time: Option<u64>,
    objects: Option<&dyn ObjectLookup>,
    witness: Option<&crate::protected_proof::WitnessReplayContext<'_>>,
) -> Result<(), EvalFailure> {
    if envelope.version != ProofVersion::V2 {
        return Ok(());
    }
    if !bool_field(
        envelope,
        RecordKind::Publication,
        11,
        "publication.witnessRequirement.required",
    )? {
        return Err(refusal(
            RefusalCode::PccWitnessMismatch,
            "publication.witnessRequirement.required",
        )
        .into());
    }
    let descriptor_bytes = bytes_field(
        envelope,
        RecordKind::Publication,
        13,
        "publication.evidenceDescriptor",
    )?;
    let strict_required = bool_field(
        envelope,
        RecordKind::Publication,
        12,
        "publication.witnessRequirement.strictRequired",
    )?;
    let descriptor = crate::protected_proof::WitnessEvidenceDescriptor::decode(descriptor_bytes)
        .map_err(|_| {
            refusal(
                RefusalCode::PccNoncanonical,
                "publication.evidenceDescriptor",
            )
        })?;
    let Some(witness_context) = witness else {
        return Err(refusal(
            RefusalCode::PccWitnessMismatch,
            crate::protected_proof::ProtectedEvidenceError::MissingTrustAnchors.field(),
        )
        .into());
    };
    let required = descriptor.required_external_objects();
    let empty = EmptyObjectLookup;
    let objects: &dyn ObjectLookup = objects.unwrap_or(&empty);
    let missing: BTreeSet<MissingDependency> = required
        .into_iter()
        .filter(|object_id| !objects.contains_object(object_id))
        .map(|object_id| MissingDependency::Object {
            field: "publication.evidenceDescriptor",
            object_id,
        })
        .collect();
    if !missing.is_empty() {
        return Err(EvalFailure::Incomplete(missing));
    }
    crate::protected_proof::replay_witness_evidence_with_lookup(
        &descriptor,
        objects,
        strict_required,
        witness_context,
    )
    .map_err(|error| match error {
        crate::protected_proof::ProtectedEvidenceError::MalformedDescriptor
        | crate::protected_proof::ProtectedEvidenceError::MalformedEvidence => {
            EvalFailure::Refusal(refusal(RefusalCode::PccNoncanonical, error.field()))
        }
        crate::protected_proof::ProtectedEvidenceError::MissingObject => {
            EvalFailure::Incomplete(BTreeSet::from([MissingDependency::WitnessEvidence]))
        }
        _ => EvalFailure::Refusal(refusal(RefusalCode::PccWitnessMismatch, error.field())),
    })?;

    let reconciliation = bytes_field(
        envelope,
        RecordKind::Publication,
        15,
        "publication.witnessIntakeReconciliation",
    )?;
    if reconciliation.is_empty() {
        return Err(refusal(
            RefusalCode::PccWitnessRequired,
            "publication.witnessIntakeReconciliation",
        )
        .into());
    }
    let Some(evaluation_time) = evaluation_time else {
        return Err(EvalFailure::Incomplete(BTreeSet::from([
            MissingDependency::WitnessEvidence,
        ])));
    };
    check_protected_v2_witness_time_inner(
        reconciliation,
        evaluation_time,
        descriptor.roster_digest,
        descriptor.epoch,
    )?;
    Ok(())
}

fn check_protected_v2_witness_time_inner(
    reconciliation: &[u8],
    evaluation_time: u64,
    roster_digest: Digest384,
    epoch: u64,
) -> Result<(), PccRefusal> {
    let now =
        pqvcs_wire::time::TimeIntervalMs::new(evaluation_time, evaluation_time).map_err(|_| {
            refusal(
                RefusalCode::PccWitnessMismatch,
                "publication.witnessIntakeReconciliation",
            )
        })?;
    let evaluation = crate::witness_intake_reconciliation::evaluate_canonical_state_bytes(
        reconciliation,
        now,
        roster_digest,
        epoch,
    )
    .map_err(|_| {
        refusal(
            RefusalCode::PccNoncanonical,
            "publication.witnessIntakeReconciliation",
        )
    })?;
    check_witness_intake_reconciliation(reconciliation, Some(&evaluation))
}

pub(crate) fn check_protected_v2_witness_time(
    envelope: &ProofEnvelope,
    evaluation_time: u64,
) -> Result<(), PccRefusal> {
    if envelope.version != ProofVersion::V2 {
        return Ok(());
    }
    let descriptor_bytes = bytes_field(
        envelope,
        RecordKind::Publication,
        13,
        "publication.evidenceDescriptor",
    )?;
    let descriptor = crate::protected_proof::WitnessEvidenceDescriptor::decode(descriptor_bytes)
        .map_err(|_| {
            refusal(
                RefusalCode::PccNoncanonical,
                "publication.evidenceDescriptor",
            )
        })?;
    let reconciliation = bytes_field(
        envelope,
        RecordKind::Publication,
        15,
        "publication.witnessIntakeReconciliation",
    )?;
    if reconciliation.is_empty() {
        return Err(refusal(
            RefusalCode::PccWitnessRequired,
            "publication.witnessIntakeReconciliation",
        ));
    }
    check_protected_v2_witness_time_inner(
        reconciliation,
        evaluation_time,
        descriptor.roster_digest,
        descriptor.epoch,
    )
}

/// Returns the exact canonical record body used as a digest preimage after
/// removing the digest field itself.  This exposes the wire preimage for
/// compatibility validation; it is not a hash and carries no outer `B` frame.
pub fn canonical_digest_preimage(
    record: &ProofRecord,
    digest_field: u64,
) -> Result<Vec<u8>, PccRefusal> {
    digest_preimage(record, digest_field)
}

/// Returns the exact framed wire prefix covered by the envelope digest.
///
/// For both versions the prefix is the tag, record count, and framed records
/// in canonical order through Capsule.  Result and the trailing transport
/// checksum are deliberately outside the prefix.
pub fn canonical_envelope_prefix(envelope: &ProofEnvelope) -> Result<Vec<u8>, PccRefusal> {
    let mut prefix = Vec::new();
    prefix.extend_from_slice(envelope.version.tag());
    put_n(&mut prefix, PCC_RECORD_COUNT)
        .map_err(|_| refusal(RefusalCode::PccResourceLimit, "envelope.recordCount"))?;
    for record in &envelope.records {
        let body = encode_record_body(record)?;
        put_b(&mut prefix, &body)
            .map_err(|_| refusal(RefusalCode::PccResourceLimit, record.kind.as_str()))?;
        if record.kind == RecordKind::Capsule {
            break;
        }
    }
    Ok(prefix)
}

/// Computes the versioned envelope digest projected by the result record.
///
/// v1 preserves its original transport-digest bytes exactly. v2 uses the
/// protected envelope-digest domain over the framed prefix through Capsule;
/// the trailing transport checksum remains plain SHA-384 in both versions.
pub fn projected_envelope_digest(envelope: &ProofEnvelope) -> Result<Digest384, PccRefusal> {
    if envelope.version == ProofVersion::V1 {
        return Ok(envelope.transport_digest);
    }
    let prefix = canonical_envelope_prefix(envelope)?;
    Ok(domain_digest(DigestDomain::ChangeProofEnvelopeV2, &prefix))
}

#[doc(hidden)]
pub fn recompute_proof_digests(
    envelope: &ProofEnvelope,
    policy_bytes_override: Option<&[u8]>,
) -> Result<ProofDigests, PccRefusal> {
    let envelope_digest = projected_envelope_digest(envelope)?;
    Ok(ProofDigests {
        change_proof_envelope: envelope_digest,
        proposal: compute_evidence_digest(envelope, RecordKind::Proposal)?,
        policy: compute_evidence_digest_with_policy(
            envelope,
            RecordKind::Policy,
            policy_bytes_override,
        )?,
        warrant: compute_evidence_digest(envelope, RecordKind::Warrant)?,
        authorization: compute_evidence_digest(envelope, RecordKind::Authorization)?,
        integration: compute_evidence_digest(envelope, RecordKind::Integration)?,
        durability: compute_evidence_digest(envelope, RecordKind::Durability)?,
        publication: compute_evidence_digest(envelope, RecordKind::Publication)?,
        capsule: sha384(bytes_field(
            envelope,
            RecordKind::Capsule,
            C_BYTES,
            "capsule.bytes",
        )?),
    })
}
