use std::collections::BTreeSet;

use super::{
    explicit_human_warrant_absence, record_field, refusal, MissingDependency, PccRefusal,
    ProofEnvelope, ProofVersion, RecordKind, RefusalCode, A_DELEGATION_BYTES, C_BYTES,
    POLICY_BYTES, P_INPUT_OBJECTS, P_OUTPUT_OBJECTS,
};

fn capsule_section_dependencies_from_capsule(
    capsule: &pqvcs_wire::capsule::Capsule<'_>,
    missing: &mut BTreeSet<MissingDependency>,
) {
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

fn capsule_section_dependencies_from_index(
    capsule: &crate::offline_bundle::OfflineCapsuleIndex,
    missing: &mut BTreeSet<MissingDependency>,
) {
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
    capsule_section_dependencies_from_capsule(&capsule, missing);
}

fn intrinsic_missing_dependencies_core(envelope: &ProofEnvelope) -> BTreeSet<MissingDependency> {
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
    missing
}

pub(super) fn intrinsic_missing_dependencies(
    envelope: &ProofEnvelope,
) -> BTreeSet<MissingDependency> {
    let mut missing = intrinsic_missing_dependencies_core(envelope);
    capsule_section_dependencies(envelope, &mut missing);
    missing
}

pub(super) fn intrinsic_missing_dependencies_with_capsule(
    envelope: &ProofEnvelope,
    capsule: &pqvcs_wire::capsule::Capsule<'_>,
) -> BTreeSet<MissingDependency> {
    let mut missing = intrinsic_missing_dependencies_core(envelope);
    capsule_section_dependencies_from_capsule(capsule, &mut missing);
    missing
}

fn intrinsic_missing_dependencies_with_capsule_index(
    envelope: &ProofEnvelope,
    capsule: &crate::offline_bundle::OfflineCapsuleIndex,
) -> BTreeSet<MissingDependency> {
    let mut missing = intrinsic_missing_dependencies_core(envelope);
    capsule_section_dependencies_from_index(capsule, &mut missing);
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

fn insert_missing_external_dependencies(
    envelope: &ProofEnvelope,
    available_objects: &BTreeSet<Vec<u8>>,
    missing: &mut BTreeSet<MissingDependency>,
) {
    insert_missing_object_list(
        envelope,
        RecordKind::Proposal,
        P_INPUT_OBJECTS,
        "proposal.inputObjectIds",
        available_objects,
        missing,
    );
    insert_missing_object_list(
        envelope,
        RecordKind::Proposal,
        P_OUTPUT_OBJECTS,
        "proposal.outputObjectIds",
        available_objects,
        missing,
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
    insert_missing_external_dependencies(envelope, available_objects, &mut missing);
    missing
}

/// Computes the typed missing-dependency state for a decoded envelope using an
/// already-scanned [`crate::offline_bundle::OfflineCapsuleIndex`] so the
/// embedded capsule is not decoded again.
pub fn missing_dependencies_with_capsule_index(
    envelope: &ProofEnvelope,
    capsule: &crate::offline_bundle::OfflineCapsuleIndex,
    available_objects: &BTreeSet<Vec<u8>>,
) -> BTreeSet<MissingDependency> {
    let mut missing = intrinsic_missing_dependencies_with_capsule_index(envelope, capsule);
    insert_missing_external_dependencies(envelope, available_objects, &mut missing);
    missing
}
