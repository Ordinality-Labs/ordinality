use std::collections::BTreeSet;

use pqvcs_wire::capsule::{
    decode_manifest, KIND_PROVENANCE_RECEIPT, MAX_CAPSULE_BYTES, TAG as CAPSULE_TAG,
};
use pqvcs_wire::path::valid_wire_path;
use pqvcs_wire::rec_codec::Reader;

use super::codec::{decode_uint_payload, width_valid};
use super::schema::{field_spec, map_length_error, map_record_error, schema, structural_refusal};
use super::{
    refusal, sha384, PccRefusal, ProofVersion, RecordKind, RefusalCode, ValueKind,
    CHANGE_PROOF_TAG, CHANGE_PROOF_TAG_V2, C_BYTES, C_KIND, C_REQUESTED_PROFILE, PCC_MAX_BYTES,
    PCC_MAX_FRAMED_ITEMS, PCC_MAX_PROOF_WORK, PCC_RECORD_COUNT, PCC_V2_MAX_BYTES, P_INPUT_OBJECTS,
    P_OUTPUT_OBJECTS, STRICT_PROFILE,
};
use crate::offline_bundle::MAX_CAPSULE_MANIFEST_BYTES;

struct CapsuleHeaderRef<'a> {
    kind: Option<u64>,
    manifest_bytes: Option<&'a [u8]>,
    manifest_hash: Option<&'a [u8]>,
    capsule_bytes: Option<&'a [u8]>,
    requested_profile: Option<&'a [u8]>,
}

#[allow(clippy::too_many_arguments)]
fn scan_field_set_for_closure<'a>(
    kind: RecordKind,
    version: ProofVersion,
    bytes: &'a [u8],
    work: &mut usize,
    work_limit: usize,
    roots: &mut BTreeSet<[u8; 48]>,
    capsule_ref: &mut CapsuleHeaderRef<'a>,
    v2_descriptor_bytes: &mut Option<&'a [u8]>,
) -> Result<(), PccRefusal> {
    let mut reader = Reader::new(bytes);
    let count = reader
        .count(20)
        .map_err(|error| map_record_error(error, kind, kind.as_str()))?;
    if count > PCC_MAX_FRAMED_ITEMS {
        return Err(refusal(RefusalCode::PccResourceLimit, kind.as_str()));
    }
    if count > work_limit.saturating_sub(*work) {
        return Err(refusal(RefusalCode::PccResourceLimit, "envelope.proofWork"));
    }
    let specs = schema(kind, version);
    let mut previous = 0u64;
    let mut seen_count = 0usize;
    for index in 0..count {
        let id = reader
            .u64()
            .map_err(|error| map_record_error(error, kind, kind.as_str()))?;
        let declared = reader
            .u64()
            .map_err(|error| map_record_error(error, kind, kind.as_str()))?;
        let payload = reader
            .b()
            .map_err(|error| map_length_error(error, kind, kind.as_str()))?;
        if index != 0 && id <= previous {
            return Err(structural_refusal(kind, kind.as_str(), false));
        }
        previous = id;
        let Some(spec) = field_spec(kind, version, id) else {
            return Err(structural_refusal(kind, kind.as_str(), true));
        };
        *work = work.saturating_add(1);
        if *work > work_limit {
            return Err(refusal(RefusalCode::PccResourceLimit, "envelope.proofWork"));
        }
        let Some(declared_kind) = ValueKind::from_wire(declared) else {
            return Err(structural_refusal(kind, spec.name, false));
        };
        if declared_kind != spec.kind {
            return Err(structural_refusal(kind, spec.name, false));
        }
        match spec.kind {
            ValueKind::Uint => {
                let value = decode_uint_payload(payload.bytes)
                    .ok_or_else(|| structural_refusal(kind, spec.name, false))?;
                if kind == RecordKind::Capsule && id == C_KIND {
                    capsule_ref.kind = Some(value);
                }
            }
            ValueKind::Bool => match decode_uint_payload(payload.bytes) {
                Some(0) | Some(1) => {}
                _ => return Err(structural_refusal(kind, spec.name, false)),
            },
            ValueKind::Bytes => {
                if !width_valid(spec.width, payload.bytes.len()) {
                    return Err(structural_refusal(kind, spec.name, false));
                }
                match (kind, id) {
                    (RecordKind::Policy, 5) => {
                        if let Ok(object_id) = <[u8; 48]>::try_from(payload.bytes) {
                            roots.insert(object_id);
                        }
                    }
                    (RecordKind::Publication, 13) if version == ProofVersion::V2 => {
                        *v2_descriptor_bytes = Some(payload.bytes);
                    }
                    (RecordKind::Capsule, 2) => {
                        capsule_ref.manifest_bytes = Some(payload.bytes);
                    }
                    (RecordKind::Capsule, 3) => {
                        capsule_ref.manifest_hash = Some(payload.bytes);
                    }
                    (RecordKind::Capsule, id) if id == C_BYTES => {
                        capsule_ref.capsule_bytes = Some(payload.bytes);
                    }
                    (RecordKind::Capsule, id) if id == C_REQUESTED_PROFILE => {
                        capsule_ref.requested_profile = Some(payload.bytes);
                    }
                    _ => {}
                }
            }
            ValueKind::BytesList => {
                let mut list_reader = Reader::new(payload.bytes);
                let item_count = list_reader
                    .count(4)
                    .map_err(|error| map_record_error(error, kind, spec.name))?;
                if item_count > spec.max_items {
                    return Err(refusal(RefusalCode::PccResourceLimit, spec.name));
                }
                *work = work.saturating_add(item_count);
                if *work > work_limit {
                    return Err(refusal(RefusalCode::PccResourceLimit, "envelope.proofWork"));
                }
                let collect_objects = kind == RecordKind::Proposal
                    && (id == P_INPUT_OBJECTS || id == P_OUTPUT_OBJECTS);
                let mut prev_item: Option<&[u8]> = None;
                for _ in 0..item_count {
                    let item = list_reader
                        .b()
                        .map_err(|error| map_length_error(error, kind, spec.name))?;
                    if prev_item.is_some_and(|prior| prior >= item.bytes)
                        || (spec.path_list && !valid_wire_path(item.bytes))
                    {
                        return Err(structural_refusal(kind, spec.name, false));
                    }
                    prev_item = Some(item.bytes);
                    if collect_objects && let Ok(object_id) = <[u8; 48]>::try_from(item.bytes) {
                        roots.insert(object_id);
                    }
                }
                list_reader
                    .finish()
                    .map_err(|error| map_record_error(error, kind, spec.name))?;
            }
        }
        seen_count = seen_count.saturating_add(1);
    }
    reader
        .finish()
        .map_err(|error| map_record_error(error, kind, kind.as_str()))?;
    if seen_count != specs.len() {
        return Err(structural_refusal(kind, kind.as_str(), false));
    }
    Ok(())
}

/// Validates canonical envelope framing, `transport_digest`, and the embedded
/// capsule manifest header in one zero-copy pass and returns the checked
/// SHA-384 object closure roots without allocating a full `ProofEnvelope`,
/// scanning all twelve capsule sections, or computing `sha384(bytes)`.
#[doc(hidden)]
pub fn extract_checked_object_closure_roots(
    bytes: &[u8],
) -> Result<BTreeSet<[u8; 48]>, PccRefusal> {
    if bytes.len() > PCC_MAX_BYTES {
        return Err(refusal(RefusalCode::PccResourceLimit, "envelope.bytes"));
    }
    let version = if bytes.starts_with(CHANGE_PROOF_TAG) {
        ProofVersion::V1
    } else if bytes.starts_with(CHANGE_PROOF_TAG_V2) {
        ProofVersion::V2
    } else {
        return Err(refusal(RefusalCode::PccSchemaUnsupported, "header.schema"));
    };
    if version == ProofVersion::V2 && bytes.len() > PCC_V2_MAX_BYTES {
        return Err(refusal(RefusalCode::PccResourceLimit, "envelope.bytes"));
    }
    let mut reader = Reader::new(bytes);
    reader
        .tag(version.tag())
        .map_err(|error| map_record_error(error, RecordKind::Header, "header.schema"))?;
    let count = reader
        .count(1)
        .map_err(|error| map_record_error(error, RecordKind::Header, "envelope.recordCount"))?;
    if count != PCC_RECORD_COUNT {
        return Err(refusal(
            RefusalCode::PccSchemaUnsupported,
            "envelope.recordCount",
        ));
    }
    let mut roots = BTreeSet::new();
    let mut work = 0usize;
    let mut evidence_digest_end = 0usize;
    let mut capsule_ref = CapsuleHeaderRef {
        kind: None,
        manifest_bytes: None,
        manifest_hash: None,
        capsule_bytes: None,
        requested_profile: None,
    };
    let mut v2_descriptor_bytes: Option<&[u8]> = None;

    for expected in RecordKind::ORDER {
        let span = reader
            .b()
            .map_err(|error| map_length_error(error, expected, expected.as_str()))?;
        let mut record_reader = Reader::within(span);
        let number = record_reader
            .u64()
            .map_err(|error| map_record_error(error, expected, expected.as_str()))?;
        let Some(kind) = RecordKind::from_number(number) else {
            return Err(refusal(
                RefusalCode::PccSchemaUnsupported,
                "envelope.recordKind",
            ));
        };
        if kind != expected {
            return Err(refusal(
                RefusalCode::PccNoncanonical,
                "envelope.recordOrder",
            ));
        }
        let field_span = record_reader
            .b()
            .map_err(|error| map_length_error(error, kind, kind.as_str()))?;
        record_reader
            .finish()
            .map_err(|error| map_record_error(error, kind, kind.as_str()))?;
        scan_field_set_for_closure(
            kind,
            version,
            field_span.bytes,
            &mut work,
            PCC_MAX_PROOF_WORK,
            &mut roots,
            &mut capsule_ref,
            &mut v2_descriptor_bytes,
        )?;
        if kind == RecordKind::Capsule {
            evidence_digest_end = reader.pos();
        }
    }
    let digest_span = reader
        .b()
        .map_err(|error| map_length_error(error, RecordKind::Header, "header.transportDigest"))?;
    if digest_span.bytes.len() != 48 {
        return Err(PccRefusal::at_offset(
            RefusalCode::PccNoncanonical,
            "header.transportDigest",
            digest_span.prefix(),
        ));
    }
    let digest_prefix = digest_span.prefix();
    reader
        .finish()
        .map_err(|error| map_record_error(error, RecordKind::Header, "envelope.trailingBytes"))?;
    let covered = bytes
        .get(..evidence_digest_end)
        .ok_or_else(|| refusal(RefusalCode::PccTruncated, "header.transportDigest"))?;
    let expected_digest = sha384(covered);
    if digest_span.bytes != expected_digest.as_slice() {
        return Err(PccRefusal::at_offset(
            RefusalCode::PccDigestMismatch,
            "header.transportDigest",
            digest_prefix,
        ));
    }

    if capsule_ref.kind != Some(KIND_PROVENANCE_RECEIPT) {
        return Err(refusal(RefusalCode::PccCapsuleMismatch, "capsule.kind"));
    }
    if capsule_ref.requested_profile != Some(STRICT_PROFILE) {
        return Err(refusal(
            RefusalCode::PccCapsuleMismatch,
            "capsule.requestedProfile",
        ));
    }
    let Some(capsule_bytes) = capsule_ref.capsule_bytes else {
        return Err(refusal(RefusalCode::PccCapsuleMalformed, "capsule.bytes"));
    };
    if capsule_bytes.is_empty() || capsule_bytes.len() > MAX_CAPSULE_BYTES {
        return Err(refusal(RefusalCode::PccCapsuleMalformed, "capsule.bytes"));
    }
    let mut cap_reader = Reader::new(capsule_bytes);
    cap_reader
        .tag(CAPSULE_TAG)
        .map_err(|_| refusal(RefusalCode::PccCapsuleMalformed, "capsule.tag"))?;
    let cap_kind = cap_reader
        .u64()
        .map_err(|_| refusal(RefusalCode::PccCapsuleMalformed, "capsule.kind"))?;
    if cap_kind != KIND_PROVENANCE_RECEIPT {
        return Err(refusal(RefusalCode::PccCapsuleMalformed, "capsule.kind"));
    }
    let manifest_span = cap_reader
        .b_max(MAX_CAPSULE_MANIFEST_BYTES)
        .map_err(|_| refusal(RefusalCode::PccCapsuleMalformed, "capsule.manifest"))?;
    let manifest_hash = cap_reader
        .k()
        .map_err(|_| refusal(RefusalCode::PccCapsuleMalformed, "capsule.manifestHash"))?;
    if sha384(manifest_span.bytes) != manifest_hash {
        return Err(refusal(
            RefusalCode::PccCapsuleMismatch,
            "capsule.manifestHash",
        ));
    }
    if capsule_ref.manifest_bytes != Some(manifest_span.bytes) {
        return Err(refusal(
            RefusalCode::PccCapsuleMismatch,
            "capsule.manifestBytes",
        ));
    }
    if capsule_ref.manifest_hash != Some(manifest_hash.as_slice()) {
        return Err(refusal(
            RefusalCode::PccCapsuleMismatch,
            "capsule.manifestHash",
        ));
    }
    let manifest = decode_manifest(manifest_span.bytes, manifest_span.start)
        .map_err(|_| refusal(RefusalCode::PccCapsuleMalformed, "capsule.manifest"))?;
    for (algorithm, object_digest) in &manifest.objects {
        if algorithm != b"sha384" {
            return Err(refusal(
                RefusalCode::PccCapsuleMismatch,
                "capsule.manifest.objects",
            ));
        }
        if let Ok(object_id) = <[u8; 48]>::try_from(object_digest.as_slice()) {
            roots.insert(object_id);
        } else {
            return Err(refusal(
                RefusalCode::PccCapsuleMalformed,
                "capsule.manifest.objects",
            ));
        }
    }

    if version == ProofVersion::V2
        && let Some(descriptor_bytes) = v2_descriptor_bytes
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
