use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use crate::hosted_scope::HostedScopeService;
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, Reader, RecordError};
use pqvcs_server_proofs_change::change_proof::{
    evaluate_decoded_verified_with_object_lookup_and_times, extract_checked_object_closure_roots,
    ObjectLookup, ProofVerdict, RefusalCode,
};
use pqvcs_server_proofs_change::offline_bundle::ChangeProofBundleIndex;
use pqvcs_wire::hosted_enrollment::{EvidenceClass, HostedScope};
use pqvcs_wire::sha384;

use super::types::{
    checked_u64_add, u64_len, ArchiveObjectKind, ArchivedObject, ArchivedProofSet, DecodedExport,
    ExportArtifact, ExportedProofSet, HostedArchiveError, ProofSetInput,
};
use super::{
    ARCHIVE_PACKAGE_TAG, EXPORT_PACKAGE_TAG, MAX_ARCHIVE_NAME_BYTES, MAX_ARCHIVE_OBJECTS_PER_PROOF,
    MAX_ARCHIVE_REQUEST_BYTES, MAX_EXPORT_OBJECTS, MAX_SELECTED_PROOFS_PER_EXPORT,
};

pub(super) fn validate_target(target: &[u8]) -> Result<(), HostedArchiveError> {
    if target.is_empty() || target.len() > MAX_ARCHIVE_NAME_BYTES {
        Err(HostedArchiveError::MalformedInput("repository target"))
    } else {
        Ok(())
    }
}

pub(super) fn validate_name(name: &str) -> Result<(), HostedArchiveError> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_ARCHIVE_NAME_BYTES
        || bytes.contains(&0)
        || name.starts_with('/')
        || name.ends_with('/')
    {
        return Err(HostedArchiveError::MalformedInput("object name"));
    }
    for segment in name.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.len() > 255
            || !segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(HostedArchiveError::MalformedInput("object name"));
        }
    }
    Ok(())
}

pub(super) fn validate_names_sorted(input: &ProofSetInput) -> Result<(), HostedArchiveError> {
    validate_name(&input.proof_name)?;
    let mut previous: Option<&str> = None;
    let mut portable_names = BTreeSet::new();
    portable_names.insert(input.proof_name.to_ascii_lowercase());
    for object in &input.objects {
        validate_name(&object.name)?;
        if !portable_names.insert(object.name.to_ascii_lowercase()) {
            return Err(HostedArchiveError::MalformedInput("duplicate object name"));
        }
        if let Some(before) = previous
            && object.name.as_str() <= before
        {
            return Err(HostedArchiveError::MalformedInput("object name ordering"));
        }
        previous = Some(&object.name);
    }
    Ok(())
}

pub(super) fn validate_archive_request_budgets(
    input: &ProofSetInput,
) -> Result<(), HostedArchiveError> {
    let total_objects = input
        .objects
        .len()
        .checked_add(1)
        .ok_or(HostedArchiveError::ResourceLimit("archive object count"))?;
    if total_objects > MAX_ARCHIVE_OBJECTS_PER_PROOF {
        return Err(HostedArchiveError::ResourceLimit("archive object count"));
    }
    let aggregate =
        input
            .objects
            .iter()
            .try_fold(u64_len(input.proof_bytes.len())?, |total, object| {
                checked_u64_add(total, u64_len(object.bytes.len())?, "archive request bytes")
            })?;
    if aggregate > MAX_ARCHIVE_REQUEST_BYTES {
        return Err(HostedArchiveError::ResourceLimit("archive request bytes"));
    }
    Ok(())
}

/// Pre-validates structural, disclosure, clock, and closure invariants before intake hashing.
pub(super) fn prevalidate_proof_set_intake(
    input: &ProofSetInput,
    now_ms: u64,
    scope_service: &HostedScopeService,
    bundle: &ChangeProofBundleIndex,
) -> Result<BTreeSet<[u8; 48]>, HostedArchiveError> {
    validate_names_sorted(input)?;
    if input.object_roots.len() > 512 {
        return Err(HostedArchiveError::ResourceLimit("object roots"));
    }
    for root in &input.object_roots {
        validate_name(root)?;
    }
    if !scope_service.evidence_class_permitted(&input.scope, EvidenceClass::AcceptedProofBytes) {
        return Err(HostedArchiveError::MalformedInput(
            "proof evidence disclosure",
        ));
    }
    if let Some(caller_time) = input.evaluation_time_ms
        && caller_time < now_ms
    {
        return Err(HostedArchiveError::MalformedInput("evaluation time"));
    }
    let closure_roots =
        pqvcs_server_proofs_change::change_proof::object_closure_roots(&bundle.envelope);
    let mut supplied_closure = BTreeSet::new();
    for object in &input.objects {
        let unselected = (object.in_declared_closure && !closure_roots.contains(&object.object_id))
            || (!object.in_declared_closure && object.kind == ArchiveObjectKind::Dependency);
        if unselected {
            return Err(HostedArchiveError::MalformedInput(
                "unselected closure object",
            ));
        }
        if object.in_declared_closure {
            supplied_closure.insert(object.object_id);
        }
        if !scope_service.evidence_class_permitted(&input.scope, object.class) {
            return Err(HostedArchiveError::MalformedInput(
                "object evidence disclosure",
            ));
        }
        if object.kind == ArchiveObjectKind::Proof {
            return Err(HostedArchiveError::MalformedInput("duplicate proof object"));
        }
    }
    Ok(supplied_closure)
}

pub(super) struct PreparedProofSetMetadata {
    pub(super) proof_id: [u8; 48],
    pub(super) proof_digest: [u8; 48],
    pub(super) intake_time_ms: u64,
    pub(super) expires_at_ms: u64,
    pub(super) evaluation_time_ms: Option<u64>,
    pub(super) closure_roots: BTreeSet<[u8; 48]>,
}

pub(super) fn prepare_proof_set_metadata(
    input: &ProofSetInput,
    now_ms: u64,
    scope_service: &HostedScopeService,
    bundle: &ChangeProofBundleIndex,
    supplied_closure: BTreeSet<[u8; 48]>,
) -> Result<PreparedProofSetMetadata, HostedArchiveError> {
    let Some(trust_anchors) = scope_service.proof_trust_anchors(&input.scope) else {
        return Err(HostedArchiveError::ProofRefused(
            RefusalCode::AcwSignatureInvalid.as_str(),
        ));
    };
    let mut evaluation_objects: BTreeMap<[u8; 48], &[u8]> = BTreeMap::new();
    for object in &input.objects {
        if sha384(&object.bytes) != object.object_id {
            return Err(HostedArchiveError::MalformedInput("object content id"));
        }
        evaluation_objects.insert(object.object_id, object.bytes.as_slice());
    }
    let additional_time = input
        .evaluation_time_ms
        .filter(|&caller_time| caller_time > now_ms);
    let evaluation_lookup: &dyn ObjectLookup = &evaluation_objects;
    let proof_digest = match evaluate_decoded_verified_with_object_lookup_and_times(
        &bundle.envelope,
        now_ms,
        additional_time,
        evaluation_lookup,
        trust_anchors,
    ) {
        ProofVerdict::Accepted(accepted) => accepted.digests.change_proof_envelope,
        ProofVerdict::Refused(refusal) => {
            return Err(HostedArchiveError::ProofRefused(refusal.code_str()))
        }
        ProofVerdict::Incomplete(_) => return Err(HostedArchiveError::ProofIncomplete),
    };
    let closure_roots =
        pqvcs_server_proofs_change::change_proof::checked_object_closure_roots(&bundle.envelope)
            .map_err(|error| HostedArchiveError::ProofRefused(error.code_str()))?;
    if supplied_closure != closure_roots {
        return Err(HostedArchiveError::ProofIncomplete);
    }
    let terms = scope_service
        .retention_terms(&input.scope)
        .ok_or(HostedArchiveError::MalformedInput("retention terms"))?;
    let expires_at_ms = now_ms
        .checked_add(terms.retention_ms)
        .ok_or(HostedArchiveError::ResourceLimit("retention expiry"))?;
    Ok(PreparedProofSetMetadata {
        proof_id: bundle.envelope_digest,
        proof_digest,
        intake_time_ms: now_ms,
        expires_at_ms,
        evaluation_time_ms: Some(input.evaluation_time_ms.unwrap_or(now_ms)),
        closure_roots,
    })
}

fn closure_roots_incomplete(objects: &[ArchivedObject], required: &BTreeSet<[u8; 48]>) -> bool {
    if required.is_empty() {
        return false;
    }
    let supplied = objects
        .iter()
        .filter(|object| {
            object.kind != ArchiveObjectKind::Proof && required.contains(&object.object_id)
        })
        .map(|object| object.object_id)
        .collect::<BTreeSet<_>>();
    *required != supplied
}

#[doc(hidden)]
pub fn object_closure_incomplete(objects: &[ArchivedObject]) -> Result<bool, HostedArchiveError> {
    let Some(proof) = objects
        .iter()
        .find(|object| object.kind == ArchiveObjectKind::Proof)
    else {
        return Err(HostedArchiveError::MalformedInput("proof object ordering"));
    };
    let required = extract_checked_object_closure_roots(&proof.bytes)
        .map_err(|error| HostedArchiveError::ProofRefused(error.code_str()))?;
    Ok(closure_roots_incomplete(objects, &required))
}

pub(super) fn encode_object(out: &mut Vec<u8>, object: &ArchivedObject) -> Result<(), RecordError> {
    super::direct_encode::encode_borrowed_object(
        out,
        object.kind,
        object.class,
        &object.object_id,
        &object.name,
        &object.bytes,
    )
}

pub(super) fn encode_proof_set(
    out: &mut Vec<u8>,
    proof: &ArchivedProofSet,
    include_retention: bool,
) -> Result<(), RecordError> {
    proof.scope.encode(out)?;
    put_b(out, &proof.target)?;
    put_b(out, &proof.proof_id)?;
    put_b(out, &proof.proof_digest)?;
    put_u64(out, proof.inventory_revision);
    put_u64(out, proof.evaluation_time_ms.is_some() as u64);
    put_u64(out, proof.evaluation_time_ms.unwrap_or(0));
    put_n(out, proof.object_roots.len())?;
    for root in &proof.object_roots {
        put_b(out, root.as_bytes())?;
    }
    if include_retention {
        put_u64(out, proof.intake_time_ms);
        put_u64(out, proof.expires_at_ms);
    }
    put_n(out, proof.objects.len())?;
    for object in &proof.objects {
        encode_object(out, object)?;
    }
    Ok(())
}

#[doc(hidden)]
pub fn encode_archive_package(proof: &ArchivedProofSet) -> Result<Vec<u8>, HostedArchiveError> {
    let mut out = Vec::new();
    out.extend_from_slice(ARCHIVE_PACKAGE_TAG);
    encode_proof_set(&mut out, proof, true)?;
    Ok(out)
}

#[doc(hidden)]
pub fn encode_export_package(
    revision: u64,
    sets: &[ArchivedProofSet],
) -> Result<Vec<u8>, HostedArchiveError> {
    let mut out = Vec::new();
    out.extend_from_slice(EXPORT_PACKAGE_TAG);
    put_u64(&mut out, revision);
    put_n(&mut out, sets.len())?;
    for proof in sets {
        encode_proof_set(&mut out, proof, false)?;
    }
    Ok(out)
}

pub(super) fn decode_object(reader: &mut Reader<'_>) -> Result<ArchivedObject, HostedArchiveError> {
    super::ARCHIVE_OBJECT_DECODE_COUNT.with(|count| count.set(count.get().saturating_add(1)));
    let at = reader.pos();
    let kind = ArchiveObjectKind::from_code(reader.u64()?)
        .ok_or(HostedArchiveError::MalformedInput("object kind"))?;
    let class_at = reader.pos();
    let class = EvidenceClass::from_code(reader.u64()?, class_at)?;
    if at == usize::MAX {
        return Err(HostedArchiveError::MalformedInput("object offset"));
    }
    let object_id = reader.k()?;
    let name_bytes = reader.b_max(MAX_ARCHIVE_NAME_BYTES)?.bytes;
    let name = std::str::from_utf8(name_bytes)
        .map_err(|_| HostedArchiveError::MalformedInput("object name"))?
        .to_owned();
    validate_name(&name)?;
    let bytes = reader.b()?.bytes.to_vec();
    if sha384(&bytes) != object_id {
        return Err(HostedArchiveError::MalformedInput("object content id"));
    }
    Ok(ArchivedObject {
        name,
        kind,
        class,
        object_id,
        bytes,
    })
}

pub(super) fn decode_proof_set(
    reader: &mut Reader<'_>,
    include_retention: bool,
) -> Result<ExportedProofSet, HostedArchiveError> {
    let scope = HostedScope::decode(reader)?;
    let target = reader.b_max(MAX_ARCHIVE_NAME_BYTES)?.bytes.to_vec();
    validate_target(&target)?;
    let proof_id = reader.k()?;
    let proof_digest = reader.k()?;
    let _inventory_revision = reader.u64()?;
    let has_evaluation_time = reader.u64_range(0, 1)? == 1;
    let evaluation_time_raw = reader.u64()?;
    let evaluation_time_ms = has_evaluation_time.then_some(evaluation_time_raw);
    let roots_len = usize::try_from(reader.n()?)
        .map_err(|_| HostedArchiveError::ResourceLimit("object roots"))?;
    if roots_len > 512 {
        return Err(HostedArchiveError::ResourceLimit("object roots"));
    }
    let mut object_roots = Vec::new();
    for _ in 0..roots_len {
        let bytes = reader.b_max(MAX_ARCHIVE_NAME_BYTES)?.bytes;
        let root = std::str::from_utf8(bytes)
            .map_err(|_| HostedArchiveError::MalformedInput("object root"))?
            .to_owned();
        validate_name(&root)?;
        object_roots.push(root);
    }
    if include_retention {
        let _intake = reader.u64()?;
        let _expires = reader.u64()?;
    }
    let object_len = usize::try_from(reader.n()?)
        .map_err(|_| HostedArchiveError::ResourceLimit("export object count"))?;
    if object_len == 0 || object_len > MAX_EXPORT_OBJECTS {
        return Err(HostedArchiveError::ResourceLimit("export object count"));
    }
    let mut objects = Vec::new();
    let mut portable_names = BTreeSet::new();
    for _ in 0..object_len {
        let object = decode_object(reader)?;
        if !portable_names.insert(object.name.to_ascii_lowercase()) {
            return Err(HostedArchiveError::MalformedInput("duplicate object name"));
        }
        objects.push(object);
    }
    let proof_count = objects
        .iter()
        .filter(|object| object.kind == ArchiveObjectKind::Proof && object.object_id == proof_id)
        .count();
    if proof_count != 1 {
        return Err(HostedArchiveError::MalformedInput("proof object ordering"));
    }
    let mut previous: Option<&str> = None;
    for object in &objects {
        if let Some(before) = previous
            && object.name.as_str() <= before
        {
            return Err(HostedArchiveError::MalformedInput("object name ordering"));
        }
        previous = Some(&object.name);
    }
    if object_closure_incomplete(&objects)? {
        return Err(HostedArchiveError::ProofIncomplete);
    }
    Ok(ExportedProofSet {
        scope,
        target,
        proof_id,
        proof_digest,
        evaluation_time_ms,
        object_roots,
        objects,
    })
}

pub(super) fn decode_archived_proof_set(
    reader: &mut Reader<'_>,
) -> Result<ArchivedProofSet, HostedArchiveError> {
    decode_archived_proof_set_with_closure(reader, None)
}

fn decode_archived_proof_set_with_closure(
    reader: &mut Reader<'_>,
    cached_closure_roots: Option<&OnceLock<BTreeSet<[u8; 48]>>>,
) -> Result<ArchivedProofSet, HostedArchiveError> {
    let scope = HostedScope::decode(reader)?;
    let target = reader.b_max(MAX_ARCHIVE_NAME_BYTES)?.bytes.to_vec();
    validate_target(&target)?;
    let proof_id = reader.k()?;
    let proof_digest = reader.k()?;
    let inventory_revision = reader.u64()?;
    let has_evaluation_time = reader.u64_range(0, 1)? == 1;
    let evaluation_time_raw = reader.u64()?;
    let evaluation_time_ms = has_evaluation_time.then_some(evaluation_time_raw);
    let roots_len = usize::try_from(reader.n()?)
        .map_err(|_| HostedArchiveError::ResourceLimit("object roots"))?;
    if roots_len > 512 {
        return Err(HostedArchiveError::ResourceLimit("object roots"));
    }
    let mut object_roots = Vec::new();
    for _ in 0..roots_len {
        let bytes = reader.b_max(MAX_ARCHIVE_NAME_BYTES)?.bytes;
        let root = std::str::from_utf8(bytes)
            .map_err(|_| HostedArchiveError::MalformedInput("object root"))?
            .to_owned();
        validate_name(&root)?;
        object_roots.push(root);
    }
    let intake_time_ms = reader.u64()?;
    let expires_at_ms = reader.u64()?;
    let object_len = usize::try_from(reader.n()?)
        .map_err(|_| HostedArchiveError::ResourceLimit("archive object count"))?;
    if object_len == 0 || object_len > MAX_ARCHIVE_OBJECTS_PER_PROOF {
        return Err(HostedArchiveError::ResourceLimit("archive object count"));
    }
    let mut objects = Vec::new();
    let mut portable_names = BTreeSet::new();
    for _ in 0..object_len {
        let object = decode_object(reader)?;
        if !portable_names.insert(object.name.to_ascii_lowercase()) {
            return Err(HostedArchiveError::MalformedInput("duplicate object name"));
        }
        objects.push(object);
    }
    let proof_count = objects
        .iter()
        .filter(|object| object.kind == ArchiveObjectKind::Proof && object.object_id == proof_id)
        .count();
    if proof_count != 1 {
        return Err(HostedArchiveError::MalformedInput("proof object ordering"));
    }
    let mut previous: Option<&str> = None;
    for object in &objects {
        if let Some(before) = previous
            && object.name.as_str() <= before
        {
            return Err(HostedArchiveError::MalformedInput("object name ordering"));
        }
        previous = Some(&object.name);
    }
    match cached_closure_roots {
        Some(cache) => {
            if let Some(required) = cache.get() {
                if closure_roots_incomplete(&objects, required) {
                    return Err(HostedArchiveError::ProofIncomplete);
                }
            } else {
                let Some(proof) = objects
                    .iter()
                    .find(|object| object.kind == ArchiveObjectKind::Proof)
                else {
                    return Err(HostedArchiveError::MalformedInput("proof object ordering"));
                };
                let required = extract_checked_object_closure_roots(&proof.bytes)
                    .map_err(|error| HostedArchiveError::ProofRefused(error.code_str()))?;
                if closure_roots_incomplete(&objects, &required) {
                    return Err(HostedArchiveError::ProofIncomplete);
                }
                let _ = cache.set(required);
            }
        }
        None => {
            if object_closure_incomplete(&objects)? {
                return Err(HostedArchiveError::ProofIncomplete);
            }
        }
    }
    Ok(ArchivedProofSet {
        scope,
        target,
        proof_id,
        proof_digest,
        inventory_revision,
        intake_time_ms,
        expires_at_ms,
        evaluation_time_ms,
        object_roots,
        objects,
    })
}

pub(super) struct ScannedArchivePackage<'a> {
    pub(super) scope: HostedScope,
    pub(super) proof_id: [u8; 48],
    pub(super) inventory_revision: u64,
    pub(super) expires_at_ms: u64,
    pub(super) prefix_slice: &'a [u8],
    pub(super) objects_slice: &'a [u8],
    pub(super) object_count: usize,
    pub(super) aggregate_bytes: u64,
    pub(super) portable_names: BTreeSet<String>,
}

/// Validates framing, metadata, ordering, and closure completeness on an
/// already digest-verified archive package without copying object payloads or
/// recomputing per-object SHA-384 digests.
pub(super) fn scan_verified_archive_package_for_export<'a>(
    bytes: &'a [u8],
    cached_closure_roots: &OnceLock<BTreeSet<[u8; 48]>>,
) -> Result<ScannedArchivePackage<'a>, HostedArchiveError> {
    let mut reader = Reader::new(bytes);
    reader.tag(ARCHIVE_PACKAGE_TAG)?;
    let prefix_start = reader.pos();
    let scope = HostedScope::decode(&mut reader)?;
    validate_target(reader.b_max(MAX_ARCHIVE_NAME_BYTES)?.bytes)?;
    let proof_id = reader.k()?;
    let _proof_digest = reader.k()?;
    let inventory_revision = reader.u64()?;
    let _has_evaluation_time = reader.u64_range(0, 1)?;
    let _evaluation_time_raw = reader.u64()?;
    let roots_len = usize::try_from(reader.n()?)
        .map_err(|_| HostedArchiveError::ResourceLimit("object roots"))?;
    if roots_len > 512 {
        return Err(HostedArchiveError::ResourceLimit("object roots"));
    }
    for _ in 0..roots_len {
        let root_bytes = reader.b_max(MAX_ARCHIVE_NAME_BYTES)?.bytes;
        let root = std::str::from_utf8(root_bytes)
            .map_err(|_| HostedArchiveError::MalformedInput("object root"))?;
        validate_name(root)?;
    }
    let prefix_slice = reader.since(prefix_start);
    let _intake_time_ms = reader.u64()?;
    let expires_at_ms = reader.u64()?;
    let objects_start = reader.pos();
    let object_len = usize::try_from(reader.n()?)
        .map_err(|_| HostedArchiveError::ResourceLimit("archive object count"))?;
    if object_len == 0 || object_len > MAX_ARCHIVE_OBJECTS_PER_PROOF {
        return Err(HostedArchiveError::ResourceLimit("archive object count"));
    }
    let mut portable_names = BTreeSet::new();
    let mut previous: Option<&'a str> = None;
    let mut proof_count = 0_usize;
    let mut first_proof_bytes: Option<&'a [u8]> = None;
    let mut non_proof_ids = Vec::with_capacity(object_len.saturating_sub(1));
    let mut aggregate_bytes = 0_u64;
    for _ in 0..object_len {
        let at = reader.pos();
        let kind = ArchiveObjectKind::from_code(reader.u64()?)
            .ok_or(HostedArchiveError::MalformedInput("object kind"))?;
        let class_at = reader.pos();
        let _class = EvidenceClass::from_code(reader.u64()?, class_at)?;
        if at == usize::MAX {
            return Err(HostedArchiveError::MalformedInput("object offset"));
        }
        let object_id = reader.k()?;
        let name_bytes = reader.b_max(MAX_ARCHIVE_NAME_BYTES)?.bytes;
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| HostedArchiveError::MalformedInput("object name"))?;
        validate_name(name)?;
        let payload = reader.b()?.bytes;
        if !portable_names.insert(name.to_ascii_lowercase()) {
            return Err(HostedArchiveError::MalformedInput("duplicate object name"));
        }
        if let Some(before) = previous
            && name <= before
        {
            return Err(HostedArchiveError::MalformedInput("object name ordering"));
        }
        previous = Some(name);
        if kind == ArchiveObjectKind::Proof {
            if object_id == proof_id {
                proof_count = proof_count.saturating_add(1);
            }
            if first_proof_bytes.is_none() {
                first_proof_bytes = Some(payload);
            }
        } else {
            non_proof_ids.push(object_id);
        }
        aggregate_bytes = checked_u64_add(
            aggregate_bytes,
            u64_len(payload.len())?,
            "export aggregate bytes",
        )?;
    }
    let objects_slice = reader.since(objects_start);
    reader.finish()?;
    if proof_count != 1 {
        return Err(HostedArchiveError::MalformedInput("proof object ordering"));
    }
    let closure_missing = |required: &BTreeSet<[u8; 48]>| -> bool {
        if required.is_empty() {
            return false;
        }
        let supplied: BTreeSet<[u8; 48]> = non_proof_ids
            .iter()
            .copied()
            .filter(|id| required.contains(id))
            .collect();
        *required != supplied
    };
    if let Some(required) = cached_closure_roots.get() {
        if closure_missing(required) {
            return Err(HostedArchiveError::ProofIncomplete);
        }
    } else {
        let Some(proof_bytes) = first_proof_bytes else {
            return Err(HostedArchiveError::MalformedInput("proof object ordering"));
        };
        let required = extract_checked_object_closure_roots(proof_bytes)
            .map_err(|error| HostedArchiveError::ProofRefused(error.code_str()))?;
        if closure_missing(&required) {
            return Err(HostedArchiveError::ProofIncomplete);
        }
        let _ = cached_closure_roots.set(required);
    }
    Ok(ScannedArchivePackage {
        scope,
        proof_id,
        inventory_revision,
        expires_at_ms,
        prefix_slice,
        objects_slice,
        object_count: object_len,
        aggregate_bytes,
        portable_names,
    })
}

/// Strictly decodes an immutable archive package whose SHA-384 digest has
/// already been verified against a pinned `ArchiveEntry::package_digest`,
/// checking closure completeness against the entry's pinned (or lazily
/// populated) closure roots instead of re-decoding the proof bundle.
pub(super) fn decode_archive_package_with_cached_closure(
    bytes: &[u8],
    cached_closure_roots: &OnceLock<BTreeSet<[u8; 48]>>,
) -> Result<ArchivedProofSet, HostedArchiveError> {
    let mut reader = Reader::new(bytes);
    reader.tag(ARCHIVE_PACKAGE_TAG)?;
    let proof = decode_archived_proof_set_with_closure(&mut reader, Some(cached_closure_roots))?;
    reader.finish()?;
    Ok(proof)
}

/// Strictly decodes an immutable archive package. This validates inventory,
/// names and content identifiers; it does not re-evaluate the embedded proof.
pub fn decode_archive_package(bytes: &[u8]) -> Result<ArchivedProofSet, HostedArchiveError> {
    let mut reader = Reader::new(bytes);
    reader.tag(ARCHIVE_PACKAGE_TAG)?;
    let proof = decode_archived_proof_set(&mut reader)?;
    reader.finish()?;
    Ok(proof)
}

/// Re-encodes, strictly decodes and compares one retained proof-set inventory.
///
/// The round trip recomputes every object content identifier, portable-name
/// rule, ordering rule and dependency-closure rule before archived bytes are
/// read or copied into an export. The returned digest is the canonical archive
/// package digest bound to the validated inventory.
pub fn verify_archive_inventory(proof: &ArchivedProofSet) -> Result<[u8; 48], HostedArchiveError> {
    let package = encode_archive_package(proof)?;
    let decoded = decode_archive_package(&package)?;
    if decoded != *proof {
        return Err(HostedArchiveError::MalformedInput(
            "archive package canonical form",
        ));
    }
    Ok(sha384(&package))
}

/// Strictly decodes an immutable export package for local export handling.
/// This is transport decoding only; proof acceptance still belongs to the M5
/// verifier consuming the extracted `.ocp` bytes and explicit object roots.
pub fn decode_export_package(bytes: &[u8]) -> Result<DecodedExport, HostedArchiveError> {
    let mut reader = Reader::new(bytes);
    reader.tag(EXPORT_PACKAGE_TAG)?;
    let export_revision = reader.u64()?;
    let count = usize::try_from(reader.n()?)
        .map_err(|_| HostedArchiveError::ResourceLimit("selected proofs per export"))?;
    if count == 0 || count > MAX_SELECTED_PROOFS_PER_EXPORT {
        return Err(HostedArchiveError::ResourceLimit(
            "selected proofs per export",
        ));
    }
    let mut proof_sets = Vec::new();
    let mut proof_ids = Vec::new();
    let mut portable_names = BTreeSet::new();
    for _ in 0..count {
        let proof_set = decode_proof_set(&mut reader, false)?;
        for object in &proof_set.objects {
            if !portable_names.insert(object.name.to_ascii_lowercase()) {
                return Err(HostedArchiveError::MalformedInput("duplicate object name"));
            }
        }
        proof_ids.push(proof_set.proof_id);
        proof_sets.push(proof_set);
    }
    reader.finish()?;
    Ok(DecodedExport {
        export_revision,
        proof_ids,
        proof_sets,
    })
}

/// Recomputes and verifies every inventory fact pinned by an export receipt.
///
/// The strict package decoder checks object names, content identifiers and the
/// proof dependency closure. This helper additionally binds the decoded package
/// to the receipt revision, selected proof closure, aggregate byte count,
/// object count and exact SHA-384 package digest. Delivery paths use it on
/// every release so a rebuilt or otherwise false inventory fails closed instead
/// of being mistaken for the frozen portable exit artifact.
pub fn verify_export_inventory(
    artifact: &ExportArtifact,
) -> Result<DecodedExport, HostedArchiveError> {
    if sha384(&artifact.bytes) != artifact.receipt.export_digest {
        return Err(HostedArchiveError::MalformedInput("export package digest"));
    }
    let decoded = decode_export_package(&artifact.bytes)?;
    if decoded.export_revision != artifact.receipt.export_revision
        || decoded.proof_ids != artifact.receipt.proof_ids
    {
        return Err(HostedArchiveError::MalformedInput("export package binding"));
    }
    let mut aggregate_bytes = 0_u64;
    let mut object_count = 0_usize;
    for proof in &decoded.proof_sets {
        object_count = object_count
            .checked_add(proof.objects.len())
            .ok_or(HostedArchiveError::ResourceLimit("export object count"))?;
        for object in &proof.objects {
            aggregate_bytes = checked_u64_add(
                aggregate_bytes,
                u64_len(object.bytes.len())?,
                "export aggregate bytes",
            )?;
        }
    }
    if aggregate_bytes != artifact.receipt.aggregate_bytes
        || object_count != artifact.receipt.object_count
    {
        return Err(HostedArchiveError::MalformedInput("export inventory"));
    }
    Ok(decoded)
}
