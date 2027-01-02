use aws_lc_rs::digest;
use pqvcs_wire::path::valid_wire_path;
use pqvcs_wire::rec_codec::{put_b, put_n, put_u64, Reader};

use super::schema::{
    field_spec, map_length_error, map_record_error, schema, structural_refusal, Width,
};
use super::{
    domain_digest, refusal, sha384, Digest384, DigestDomain, FieldSpec, PccField, PccRefusal,
    PccValue, ProofEnvelope, ProofRecord, ProofVersion, RecordKind, RefusalCode, ValueKind,
    CHANGE_PROOF_TAG, CHANGE_PROOF_TAG_V2, PCC_MAX_BYTES, PCC_MAX_FRAMED_ITEMS, PCC_MAX_PROOF_WORK,
    PCC_RECORD_COUNT, PCC_V2_MAX_BYTES,
};

fn encode_payload(value: &PccValue) -> Result<Vec<u8>, PccRefusal> {
    let mut out = Vec::new();
    match value {
        PccValue::Uint(v) => put_u64(&mut out, *v),
        PccValue::Bool(v) => put_u64(&mut out, u64::from(*v)),
        PccValue::Bytes(bytes) => out.extend_from_slice(bytes),
        PccValue::BytesList(items) => {
            put_n(&mut out, items.len())
                .map_err(|_| refusal(RefusalCode::PccResourceLimit, "field.listCount"))?;
            for item in items {
                put_b(&mut out, item)
                    .map_err(|_| refusal(RefusalCode::PccResourceLimit, "field.listItem"))?;
            }
        }
    }
    Ok(out)
}

fn encode_field(field: &PccField, out: &mut Vec<u8>) -> Result<(), PccRefusal> {
    put_u64(out, field.id);
    put_u64(out, field.value.kind().wire());
    let payload = encode_payload(&field.value)?;
    put_b(out, &payload).map_err(|_| refusal(RefusalCode::PccResourceLimit, "field.value"))?;
    Ok(())
}

pub(super) fn encode_field_set(fields: &[PccField]) -> Result<Vec<u8>, PccRefusal> {
    let mut out = Vec::new();
    put_n(&mut out, fields.len())
        .map_err(|_| refusal(RefusalCode::PccResourceLimit, "field.count"))?;
    for field in fields {
        encode_field(field, &mut out)?;
    }
    Ok(out)
}

#[doc(hidden)]
pub fn encode_record_body(record: &ProofRecord) -> Result<Vec<u8>, PccRefusal> {
    let mut out = Vec::new();
    put_u64(&mut out, record.kind.number());
    let field_set = encode_field_set(&record.fields)?;
    put_b(&mut out, &field_set)
        .map_err(|_| refusal(RefusalCode::PccResourceLimit, record.kind.as_str()))?;
    Ok(out)
}

pub(super) fn width_valid(width: Width, len: usize) -> bool {
    match width {
        Width::Any => true,
        Width::Exact(want) => len == want,
        Width::Range(min, max) => len >= min && len <= max,
    }
}

fn validate_value(kind: RecordKind, spec: &FieldSpec, value: &PccValue) -> Result<(), PccRefusal> {
    if value.kind() != spec.kind {
        return Err(structural_refusal(kind, spec.name, false));
    }
    match value {
        PccValue::Bytes(bytes) if !width_valid(spec.width, bytes.len()) => {
            Err(structural_refusal(kind, spec.name, false))
        }
        PccValue::BytesList(items) => {
            if items.len() > spec.max_items {
                return Err(refusal(RefusalCode::PccResourceLimit, spec.name));
            }
            let mut previous: Option<&[u8]> = None;
            for item in items {
                if previous.is_some_and(|prior| prior >= item.as_slice()) {
                    return Err(structural_refusal(kind, spec.name, false));
                }
                if spec.path_list && !valid_wire_path(item) {
                    return Err(structural_refusal(kind, spec.name, false));
                }
                previous = Some(item);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub(super) fn validate_record(
    record: &ProofRecord,
    version: ProofVersion,
) -> Result<(), PccRefusal> {
    let specs = schema(record.kind, version);
    let mut previous = 0u64;
    for (index, field) in record.fields.iter().enumerate() {
        if index != 0 && field.id <= previous {
            return Err(structural_refusal(record.kind, record.kind.as_str(), false));
        }
        previous = field.id;
        let Some(spec) = field_spec(record.kind, version, field.id) else {
            return Err(structural_refusal(record.kind, record.kind.as_str(), true));
        };
        validate_value(record.kind, spec, &field.value)?;
    }
    if record.fields.len() != specs.len() {
        return Err(structural_refusal(record.kind, record.kind.as_str(), false));
    }
    for spec in specs {
        if record.field(spec.id).is_none() {
            return Err(structural_refusal(record.kind, spec.name, false));
        }
    }
    Ok(())
}

pub(super) fn validate_envelope(envelope: &ProofEnvelope) -> Result<(), PccRefusal> {
    if envelope.records.len() != PCC_RECORD_COUNT {
        return Err(refusal(RefusalCode::PccNoncanonical, "envelope.records"));
    }
    for (record, expected) in envelope.records.iter().zip(RecordKind::ORDER) {
        if record.kind != expected {
            return Err(refusal(
                RefusalCode::PccNoncanonical,
                "envelope.recordOrder",
            ));
        }
        validate_record(record, envelope.version)?;
    }
    Ok(())
}

/// Encodes a validated envelope and appends its transport digest.
pub fn encode(envelope: &ProofEnvelope) -> Result<Vec<u8>, PccRefusal> {
    validate_envelope(envelope)?;
    let mut out = Vec::new();
    out.extend_from_slice(envelope.version.tag());
    put_n(&mut out, PCC_RECORD_COUNT)
        .map_err(|_| refusal(RefusalCode::PccResourceLimit, "envelope.recordCount"))?;
    let mut digest = [0u8; 48];
    for record in &envelope.records {
        let body = encode_record_body(record)?;
        put_b(&mut out, &body)
            .map_err(|_| refusal(RefusalCode::PccResourceLimit, record.kind.as_str()))?;
        if record.kind == RecordKind::Capsule {
            digest = sha384(&out);
        }
    }
    put_b(&mut out, &digest)
        .map_err(|_| refusal(RefusalCode::PccResourceLimit, "envelope.transportDigest"))?;
    let max_bytes = match envelope.version {
        ProofVersion::V1 => PCC_MAX_BYTES,
        ProofVersion::V2 => PCC_V2_MAX_BYTES,
    };
    if out.len() > max_bytes {
        return Err(refusal(RefusalCode::PccResourceLimit, "envelope.bytes"));
    }
    Ok(out)
}

pub(super) fn decode_uint_payload(bytes: &[u8]) -> Option<u64> {
    if bytes.len() != 8 {
        return None;
    }
    let mut raw = [0u8; 8];
    raw.copy_from_slice(bytes);
    Some(u64::from_be_bytes(raw))
}

fn decode_payload(
    kind: RecordKind,
    spec: &FieldSpec,
    declared: u64,
    payload: &[u8],
    work: &mut usize,
    work_limit: usize,
) -> Result<PccValue, PccRefusal> {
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
        ValueKind::Uint => decode_uint_payload(payload)
            .map(PccValue::Uint)
            .ok_or_else(|| structural_refusal(kind, spec.name, false)),
        ValueKind::Bool => match decode_uint_payload(payload) {
            Some(0) => Ok(PccValue::Bool(false)),
            Some(1) => Ok(PccValue::Bool(true)),
            _ => Err(structural_refusal(kind, spec.name, false)),
        },
        ValueKind::Bytes => {
            if !width_valid(spec.width, payload.len()) {
                return Err(structural_refusal(kind, spec.name, false));
            }
            Ok(PccValue::Bytes(payload.to_vec()))
        }
        ValueKind::BytesList => {
            let mut reader = Reader::new(payload);
            let count = reader
                .count(4)
                .map_err(|error| map_record_error(error, kind, spec.name))?;
            if count > spec.max_items {
                return Err(refusal(RefusalCode::PccResourceLimit, spec.name));
            }
            // Charge the entire framed list before allocating its slots or
            // copying any payload. Many individually valid lists must not
            // evade the aggregate proof-work budget.
            *work = work.saturating_add(count);
            if *work > work_limit {
                return Err(refusal(RefusalCode::PccResourceLimit, "envelope.proofWork"));
            }
            let mut items = Vec::with_capacity(count);
            let mut previous: Option<&[u8]> = None;
            for _ in 0..count {
                let item = reader
                    .b()
                    .map_err(|error| map_length_error(error, kind, spec.name))?;
                if previous.is_some_and(|prior| prior >= item.bytes)
                    || (spec.path_list && !valid_wire_path(item.bytes))
                {
                    return Err(structural_refusal(kind, spec.name, false));
                }
                previous = Some(item.bytes);
                items.push(item.bytes.to_vec());
            }
            reader
                .finish()
                .map_err(|error| map_record_error(error, kind, spec.name))?;
            Ok(PccValue::BytesList(items))
        }
    }
}

fn decode_field_set(
    kind: RecordKind,
    version: ProofVersion,
    bytes: &[u8],
    work: &mut usize,
    work_limit: usize,
) -> Result<Vec<PccField>, PccRefusal> {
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
    // A record can contain only the closed schema's fields. Unknown or
    // duplicate identifiers refuse before a push can exceed this capacity.
    let mut fields = Vec::with_capacity(count.min(specs.len()));
    let mut previous = 0u64;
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
        let value = decode_payload(kind, spec, declared, payload.bytes, work, work_limit)?;
        fields.push(PccField { id, value });
    }
    reader
        .finish()
        .map_err(|error| map_record_error(error, kind, kind.as_str()))?;
    if fields.len() != specs.len() {
        return Err(structural_refusal(kind, kind.as_str(), false));
    }
    for spec in specs {
        if fields.iter().all(|field| field.id != spec.id) {
            return Err(structural_refusal(kind, spec.name, false));
        }
    }
    Ok(fields)
}

/// Decodes the canonical envelope.  All structural failures are fail-closed
/// and are returned before any semantic evaluation can observe the evidence.
pub fn decode(bytes: &[u8]) -> Result<ProofEnvelope, PccRefusal> {
    decode_with_work_limit(bytes, PCC_MAX_PROOF_WORK)
}

struct ParsedEnvelopeFrame {
    version: ProofVersion,
    records: Vec<ProofRecord>,
    evidence_digest_end: usize,
    transport_digest: Digest384,
    digest_prefix: usize,
}

thread_local! {
    static CHANGE_PROOF_ENVELOPE_DECODE_COUNT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Total number of change-proof envelope frame decodes on the current thread.
/// Used by regression tests to ensure offline verifiers decode each `.ocp`
/// envelope at most once.
#[doc(hidden)]
pub fn change_proof_envelope_decode_count() -> u64 {
    CHANGE_PROOF_ENVELOPE_DECODE_COUNT.with(std::cell::Cell::get)
}

fn parse_envelope_frame(
    bytes: &[u8],
    work_limit: usize,
) -> Result<ParsedEnvelopeFrame, PccRefusal> {
    CHANGE_PROOF_ENVELOPE_DECODE_COUNT.with(|count| count.set(count.get().saturating_add(1)));
    if bytes.len() > PCC_MAX_BYTES {
        return Err(refusal(RefusalCode::PccResourceLimit, "envelope.bytes"));
    }
    if work_limit == 0 || work_limit > PCC_MAX_PROOF_WORK {
        return Err(refusal(RefusalCode::PccResourceLimit, "envelope.proofWork"));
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
    let mut records = Vec::with_capacity(PCC_RECORD_COUNT);
    let mut work = 0usize;
    let mut evidence_digest_end = 0usize;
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
        let fields = decode_field_set(kind, version, field_span.bytes, &mut work, work_limit)?;
        records.push(ProofRecord { kind, fields });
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
    let mut transport_digest = [0u8; 48];
    transport_digest.copy_from_slice(digest_span.bytes);
    Ok(ParsedEnvelopeFrame {
        version,
        records,
        evidence_digest_end,
        transport_digest,
        digest_prefix,
    })
}

/// Decoded canonical envelope together with its full-byte and projected
/// SHA-384 digests computed in a single streaming pass.
#[doc(hidden)]
#[derive(Debug)]
pub struct DecodedEnvelopeWithDigests {
    /// Decoded canonical envelope.
    pub envelope: ProofEnvelope,
    /// Full SHA-384 over all encoded envelope bytes.
    pub envelope_digest: Digest384,
    /// Versioned envelope digest projected by the result record.
    pub projected_envelope_digest: Digest384,
}

/// Decodes the canonical envelope while computing `transport_digest` and
/// `envelope_digest` in a single streaming SHA-384 pass (cloning the digest
/// state at `evidence_digest_end` to avoid hashing the covered prefix twice),
/// and computing `projected_envelope_digest` directly over the verified prefix
/// slice without re-encoding `canonical_envelope_prefix`.
#[doc(hidden)]
pub fn decode_with_work_limit_and_digests(
    bytes: &[u8],
    work_limit: usize,
) -> Result<DecodedEnvelopeWithDigests, PccRefusal> {
    let parsed = parse_envelope_frame(bytes, work_limit)?;
    let covered = bytes
        .get(..parsed.evidence_digest_end)
        .ok_or_else(|| refusal(RefusalCode::PccTruncated, "header.transportDigest"))?;
    let mut ctx = digest::Context::new(&digest::SHA384);
    ctx.update(covered);
    let mut full_ctx = ctx.clone();
    let expected_digest = ctx.finish();
    if parsed.transport_digest.as_slice() != expected_digest.as_ref() {
        return Err(PccRefusal::at_offset(
            RefusalCode::PccDigestMismatch,
            "header.transportDigest",
            parsed.digest_prefix,
        ));
    }
    let trailing = bytes
        .get(parsed.evidence_digest_end..)
        .ok_or_else(|| refusal(RefusalCode::PccTruncated, "envelope.bytes"))?;
    full_ctx.update(trailing);
    let full_digest = full_ctx.finish();
    let mut envelope_digest = [0u8; 48];
    envelope_digest.copy_from_slice(full_digest.as_ref());
    let projected_envelope_digest = match parsed.version {
        ProofVersion::V1 => parsed.transport_digest,
        ProofVersion::V2 => domain_digest(DigestDomain::ChangeProofEnvelopeV2, covered),
    };
    Ok(DecodedEnvelopeWithDigests {
        envelope: ProofEnvelope {
            version: parsed.version,
            records: parsed.records,
            transport_digest: parsed.transport_digest,
        },
        envelope_digest,
        projected_envelope_digest,
    })
}

/// Decodes the canonical envelope while applying a caller-selected cap to
/// structural field and list-item work. A lower limit never changes wire
/// semantics; it only refuses inputs before allocating their decoded values.
pub fn decode_with_work_limit(
    bytes: &[u8],
    work_limit: usize,
) -> Result<ProofEnvelope, PccRefusal> {
    let parsed = parse_envelope_frame(bytes, work_limit)?;
    let covered = bytes
        .get(..parsed.evidence_digest_end)
        .ok_or_else(|| refusal(RefusalCode::PccTruncated, "header.transportDigest"))?;
    let expected_digest = sha384(covered);
    if parsed.transport_digest != expected_digest {
        return Err(PccRefusal::at_offset(
            RefusalCode::PccDigestMismatch,
            "header.transportDigest",
            parsed.digest_prefix,
        ));
    }
    Ok(ProofEnvelope {
        version: parsed.version,
        records: parsed.records,
        transport_digest: parsed.transport_digest,
    })
}

#[doc(hidden)]
pub fn record_field(
    envelope: &ProofEnvelope,
    kind: RecordKind,
) -> Result<&ProofRecord, PccRefusal> {
    envelope
        .record(kind)
        .ok_or_else(|| refusal(RefusalCode::PccNoncanonical, kind.as_str()))
}

#[doc(hidden)]
pub fn bytes_field<'a>(
    envelope: &'a ProofEnvelope,
    kind: RecordKind,
    id: u64,
    field: &'static str,
) -> Result<&'a [u8], PccRefusal> {
    record_field(envelope, kind)?
        .bytes(id)
        .ok_or_else(|| refusal(RefusalCode::PccNoncanonical, field))
}

#[doc(hidden)]
pub fn uint_field(
    envelope: &ProofEnvelope,
    kind: RecordKind,
    id: u64,
    field: &'static str,
) -> Result<u64, PccRefusal> {
    record_field(envelope, kind)?
        .uint(id)
        .ok_or_else(|| refusal(RefusalCode::PccNoncanonical, field))
}

#[doc(hidden)]
pub fn bool_field(
    envelope: &ProofEnvelope,
    kind: RecordKind,
    id: u64,
    field: &'static str,
) -> Result<bool, PccRefusal> {
    record_field(envelope, kind)?
        .bool(id)
        .ok_or_else(|| refusal(RefusalCode::PccNoncanonical, field))
}

#[doc(hidden)]
pub fn list_field<'a>(
    envelope: &'a ProofEnvelope,
    kind: RecordKind,
    id: u64,
    field: &'static str,
) -> Result<&'a [Vec<u8>], PccRefusal> {
    record_field(envelope, kind)?
        .bytes_list(id)
        .ok_or_else(|| refusal(RefusalCode::PccNoncanonical, field))
}
