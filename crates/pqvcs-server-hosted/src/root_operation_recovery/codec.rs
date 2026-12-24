//! Private binary codec for durable root-operation recovery records.

use pqvcs_server_error::error::BackendErrorKind;
use pqvcs_server_foundation::id::{Digest48, SignRequestId};
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, Reader};
use pqvcs_server_identity::sign::{Remaining, RootKeyType, SignPurpose, VerifiedPackage};
use pqvcs_server_identity::strict_hss_l1::HSS_L1_LEAVES;

use super::{
    Head, HeadState, LeafSpan, LeafState, RootOperationError, RootOperationIntent,
    RootOperationOutcome,
};

pub(super) const HEAD_TAG: &[u8] = b"pqvcs/root-operation/head/v1\0";
pub(super) const HEAD_TAG_V2: &[u8] = b"pqvcs/root-operation/head/v2\0";
const HEAD_V2_FIXED_BYTES: usize = HEAD_TAG_V2.len() + 52 + 8 + 8 + 4 + 8 + 4;
const HEAD_V2_SPAN_BYTES: usize = 8 + 8 + 8 + 8 + 20 + 52;
const INTENT_TAG: &[u8] = b"pqvcs/root-operation/intent/v1\0";
const RESULT_TAG: &[u8] = b"pqvcs/root-operation/result/v1\0";
const NO_Q: u64 = u64::MAX;

pub(super) fn purpose_code(p: SignPurpose) -> u64 {
    match p {
        SignPurpose::LogKeyCertificate => 1,
        SignPurpose::WitnessConfiguration => 2,
        SignPurpose::AuthorityEraTransition => 3,
        SignPurpose::RootRevocation => 4,
        SignPurpose::ReleaseManifest => 5,
        SignPurpose::Checkpoint => 101,
        SignPurpose::LandReceipt => 102,
    }
}

fn purpose_decode(v: u64) -> Option<SignPurpose> {
    match v {
        1 => Some(SignPurpose::LogKeyCertificate),
        2 => Some(SignPurpose::WitnessConfiguration),
        3 => Some(SignPurpose::AuthorityEraTransition),
        4 => Some(SignPurpose::RootRevocation),
        5 => Some(SignPurpose::ReleaseManifest),
        101 => Some(SignPurpose::Checkpoint),
        102 => Some(SignPurpose::LandReceipt),
        _ => None,
    }
}

pub(super) fn key_code(k: RootKeyType) -> u64 {
    match k {
        RootKeyType::Composite => 1,
        RootKeyType::HssL1 => 2,
    }
}

fn key_decode(v: u64) -> Option<RootKeyType> {
    match v {
        1 => Some(RootKeyType::Composite),
        2 => Some(RootKeyType::HssL1),
        _ => None,
    }
}

pub(super) fn leaf_code(s: LeafState) -> u64 {
    match s {
        LeafState::Reserved => 1,
        LeafState::Issued => 2,
        LeafState::Burned => 3,
    }
}

fn leaf_decode(v: u64) -> Option<LeafState> {
    match v {
        1 => Some(LeafState::Reserved),
        2 => Some(LeafState::Issued),
        3 => Some(LeafState::Burned),
        _ => None,
    }
}

fn backend_code(k: BackendErrorKind) -> u64 {
    match k {
        BackendErrorKind::Unavailable => 1,
        BackendErrorKind::ProtocolViolation => 2,
        BackendErrorKind::CorruptedState => 3,
        BackendErrorKind::Rejected => 4,
        BackendErrorKind::CapacityExceeded => 5,
        BackendErrorKind::Unknown => 6,
    }
}

fn backend_decode(v: u64) -> Option<BackendErrorKind> {
    match v {
        1 => Some(BackendErrorKind::Unavailable),
        2 => Some(BackendErrorKind::ProtocolViolation),
        3 => Some(BackendErrorKind::CorruptedState),
        4 => Some(BackendErrorKind::Rejected),
        5 => Some(BackendErrorKind::CapacityExceeded),
        6 => Some(BackendErrorKind::Unknown),
        _ => None,
    }
}

pub(super) fn encode_head(
    root: &[u8; 48],
    key: RootKeyType,
    head: &Head,
) -> Result<Vec<u8>, RootOperationError> {
    let bad = || RootOperationError::MalformedStoredRecord("head");
    let (state, request) = match head.state.unwrap_or(HeadState::Idle) {
        HeadState::Idle => (0, None),
        HeadState::InFlight(id) => (1, Some(id)),
        HeadState::Quarantined => (2, None),
        HeadState::Exhausted => (3, None),
    };
    let request_len = if request.is_some() { 16 } else { 0 };
    let capacity = HEAD_V2_FIXED_BYTES
        .saturating_add(request_len)
        .saturating_add(head.spans.len().saturating_mul(HEAD_V2_SPAN_BYTES));
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(HEAD_TAG_V2);
    put_b(&mut out, root).map_err(|_| bad())?;
    put_u64(&mut out, key_code(key));
    put_u64(&mut out, state);
    match request {
        Some(id) => put_b(&mut out, id.as_bytes()).map_err(|_| bad())?,
        None => put_b(&mut out, &[]).map_err(|_| bad())?,
    }
    put_u64(&mut out, head.sequence);
    put_n(&mut out, head.spans.len()).map_err(|_| bad())?;
    for span in &head.spans {
        put_u64(&mut out, u64::from(span.start_q));
        put_u64(&mut out, u64::from(span.end_q));
        put_u64(&mut out, leaf_code(span.state));
        put_u64(&mut out, purpose_code(span.purpose));
        put_b(&mut out, span.request_id.as_bytes()).map_err(|_| bad())?;
        put_b(&mut out, &span.digest48).map_err(|_| bad())?;
    }
    Ok(out)
}

pub(super) fn decode_head(
    bytes: &[u8],
    root: &[u8; 48],
    key: RootKeyType,
) -> Result<Head, RootOperationError> {
    enum HeadFormat {
        V1,
        V2,
    }

    let bad = || RootOperationError::MalformedStoredRecord("head");
    let mut reader = Reader::new(bytes);
    let format = if reader.tag(HEAD_TAG_V2).is_ok() {
        HeadFormat::V2
    } else if reader.tag(HEAD_TAG).is_ok() {
        HeadFormat::V1
    } else {
        return Err(bad());
    };
    if reader.k().map_err(|_| bad())? != *root
        || key_decode(reader.u64().map_err(|_| bad())?) != Some(key)
    {
        return Err(RootOperationError::KeyMismatch);
    }
    let state_code = reader.u64().map_err(|_| bad())?;
    let id_bytes = reader.b().map_err(|_| bad())?;
    let request = if id_bytes.bytes.is_empty() {
        None
    } else {
        Some(SignRequestId::from_slice(id_bytes.bytes).map_err(|_| bad())?)
    };
    let state = match (state_code, request) {
        (0, None) => HeadState::Idle,
        (1, Some(id)) => HeadState::InFlight(id),
        (2, None) => HeadState::Quarantined,
        (3, None) => HeadState::Exhausted,
        _ => return Err(bad()),
    };
    let sequence = reader.u64().map_err(|_| bad())?;
    let mut spans: Vec<LeafSpan> = Vec::new();
    match format {
        HeadFormat::V1 => {
            let count = reader.count(1).map_err(|_| bad())?;
            for index in 0..count {
                let q64 = reader.u64().map_err(|_| bad())?;
                let q = u32::try_from(q64).map_err(|_| bad())?;
                if q != u32::try_from(index).map_err(|_| bad())? || q >= HSS_L1_LEAVES {
                    return Err(RootOperationError::LedgerInconsistent("non-contiguous q"));
                }
                let leaf_state = leaf_decode(reader.u64().map_err(|_| bad())?).ok_or_else(bad)?;
                let purpose = purpose_decode(reader.u64().map_err(|_| bad())?).ok_or_else(bad)?;
                let request_bytes = reader.b_exact(16).map_err(|_| bad())?;
                let request_id =
                    SignRequestId::from_slice(request_bytes.bytes).map_err(|_| bad())?;
                let digest_bytes = reader.b_exact(48).map_err(|_| bad())?;
                let mut digest48 = [0u8; 48];
                digest48.copy_from_slice(digest_bytes.bytes);
                if leaf_state == LeafState::Burned {
                    if let Some(last) = spans.last_mut() {
                        if last.state == LeafState::Burned
                            && last.purpose == purpose
                            && last.request_id == request_id
                            && last.digest48 == digest48
                        {
                            last.end_q = q;
                            continue;
                        }
                    }
                }
                spans.push(LeafSpan {
                    start_q: q,
                    end_q: q,
                    state: leaf_state,
                    purpose,
                    request_id,
                    digest48,
                });
            }
        }
        HeadFormat::V2 => {
            let count = reader.count(HEAD_V2_SPAN_BYTES).map_err(|_| bad())?;
            spans.reserve(count);
            let mut expected_q = 0u32;
            for _ in 0..count {
                let start_q64 = reader.u64().map_err(|_| bad())?;
                let end_q64 = reader.u64().map_err(|_| bad())?;
                let start_q = u32::try_from(start_q64).map_err(|_| bad())?;
                let end_q = u32::try_from(end_q64).map_err(|_| bad())?;
                if end_q < start_q {
                    return Err(RootOperationError::LedgerInconsistent("invalid span range"));
                }
                if end_q >= HSS_L1_LEAVES {
                    return Err(RootOperationError::LedgerInconsistent("span out of bounds"));
                }
                if start_q != expected_q {
                    return Err(RootOperationError::LedgerInconsistent(
                        "non-contiguous span",
                    ));
                }
                let leaf_state = leaf_decode(reader.u64().map_err(|_| bad())?).ok_or_else(bad)?;
                if leaf_state != LeafState::Burned && start_q != end_q {
                    return Err(RootOperationError::LedgerInconsistent(
                        "non-singleton active span",
                    ));
                }
                let purpose = purpose_decode(reader.u64().map_err(|_| bad())?).ok_or_else(bad)?;
                let request_bytes = reader.b_exact(16).map_err(|_| bad())?;
                let request_id =
                    SignRequestId::from_slice(request_bytes.bytes).map_err(|_| bad())?;
                let digest_bytes = reader.b_exact(48).map_err(|_| bad())?;
                let mut digest48 = [0u8; 48];
                digest48.copy_from_slice(digest_bytes.bytes);
                expected_q = end_q
                    .checked_add(1)
                    .ok_or(RootOperationError::LedgerInconsistent("span overflow"))?;
                spans.push(LeafSpan {
                    start_q,
                    end_q,
                    state: leaf_state,
                    purpose,
                    request_id,
                    digest48,
                });
            }
        }
    }
    reader.finish().map_err(|_| bad())?;
    let reserved = spans
        .iter()
        .filter(|span| span.state == LeafState::Reserved)
        .count();
    if reserved > 1 {
        return Err(RootOperationError::LedgerInconsistent(
            "multiple reservations",
        ));
    }
    if reserved == 1
        && spans
            .last()
            .is_none_or(|span| span.state != LeafState::Reserved)
    {
        return Err(RootOperationError::LedgerInconsistent(
            "non-trailing reservation",
        ));
    }
    match state {
        HeadState::Idle | HeadState::Exhausted if reserved != 0 => {
            return Err(RootOperationError::LedgerInconsistent("idle reservation"))
        }
        HeadState::InFlight(_) if key == RootKeyType::HssL1 && reserved != 1 => {
            return Err(RootOperationError::LedgerInconsistent(
                "missing reservation",
            ));
        }
        HeadState::InFlight(_) if key == RootKeyType::Composite && reserved != 0 => {
            return Err(RootOperationError::LedgerInconsistent(
                "composite reservation",
            ));
        }
        _ => {}
    }
    Ok(Head {
        sequence,
        state: Some(state),
        spans,
    })
}

pub(super) fn encode_intent(intent: &RootOperationIntent) -> Result<Vec<u8>, RootOperationError> {
    let bad = || RootOperationError::MalformedStoredRecord("intent");
    let mut out = Vec::new();
    out.extend_from_slice(INTENT_TAG);
    put_b(&mut out, &intent.root).map_err(|_| bad())?;
    put_b(&mut out, intent.request_id.as_bytes()).map_err(|_| bad())?;
    put_u64(&mut out, purpose_code(intent.purpose));
    put_b(&mut out, intent.digest48.as_bytes()).map_err(|_| bad())?;
    put_u64(&mut out, intent.reserved_q.map_or(NO_Q, u64::from));
    put_u64(&mut out, intent.old_generation);
    put_u64(&mut out, intent.old_fence);
    Ok(out)
}

pub(super) fn decode_intent(bytes: &[u8]) -> Result<RootOperationIntent, RootOperationError> {
    let bad = || RootOperationError::MalformedStoredRecord("intent");
    let mut reader = Reader::new(bytes);
    reader.tag(INTENT_TAG).map_err(|_| bad())?;
    let root = reader.k().map_err(|_| bad())?;
    let request_bytes = reader.b_exact(16).map_err(|_| bad())?;
    let request_id = SignRequestId::from_slice(request_bytes.bytes).map_err(|_| bad())?;
    let purpose = purpose_decode(reader.u64().map_err(|_| bad())?).ok_or_else(bad)?;
    let digest_bytes = reader.b_exact(48).map_err(|_| bad())?;
    let digest48 = Digest48::from_slice(digest_bytes.bytes).map_err(|_| bad())?;
    let q64 = reader.u64().map_err(|_| bad())?;
    let reserved_q = if q64 == NO_Q {
        None
    } else {
        Some(u32::try_from(q64).map_err(|_| bad())?)
    };
    let old_generation = reader.u64().map_err(|_| bad())?;
    let old_fence = reader.u64().map_err(|_| bad())?;
    reader.finish().map_err(|_| bad())?;
    Ok(RootOperationIntent {
        root,
        request_id,
        purpose,
        digest48,
        reserved_q,
        old_generation,
        old_fence,
    })
}

pub(super) fn encode_result(
    root: &[u8; 48],
    id: SignRequestId,
    purpose: SignPurpose,
    digest48: Digest48,
    outcome: &RootOperationOutcome,
) -> Result<Vec<u8>, RootOperationError> {
    let bad = || RootOperationError::MalformedStoredRecord("result");
    let mut out = Vec::new();
    out.extend_from_slice(RESULT_TAG);
    put_b(&mut out, root).map_err(|_| bad())?;
    put_b(&mut out, id.as_bytes()).map_err(|_| bad())?;
    put_u64(&mut out, purpose_code(purpose));
    put_b(&mut out, digest48.as_bytes()).map_err(|_| bad())?;
    match outcome {
        RootOperationOutcome::Success(package) => {
            put_u64(&mut out, 1);
            put_u64(&mut out, key_code(package.key_type()));
            put_u64(&mut out, package.one_time_index().map_or(NO_Q, u64::from));
            let (kind, count) = match package.remaining() {
                Remaining::Unlimited => (0, 0),
                Remaining::Count(count) => (1, count),
                Remaining::Unknown => (2, 0),
            };
            put_u64(&mut out, kind);
            put_u64(&mut out, count);
            put_b(&mut out, package.signature()).map_err(|_| bad())?;
            put_b(&mut out, package.verification_key()).map_err(|_| bad())?;
        }
        RootOperationOutcome::BackendError(kind) => {
            put_u64(&mut out, 2);
            put_u64(&mut out, backend_code(*kind));
        }
        RootOperationOutcome::Burned {
            last_burned_q,
            evidence_digest,
        } => {
            put_u64(&mut out, 3);
            put_u64(&mut out, u64::from(*last_burned_q));
            put_b(&mut out, evidence_digest).map_err(|_| bad())?;
        }
        RootOperationOutcome::Quarantined => put_u64(&mut out, 4),
        RootOperationOutcome::Exhausted => put_u64(&mut out, 5),
    }
    Ok(out)
}

pub(super) fn decode_result(
    bytes: &[u8],
) -> Result<
    (
        [u8; 48],
        SignRequestId,
        SignPurpose,
        Digest48,
        RootOperationOutcome,
    ),
    RootOperationError,
> {
    let bad = || RootOperationError::MalformedStoredRecord("result");
    let mut reader = Reader::new(bytes);
    reader.tag(RESULT_TAG).map_err(|_| bad())?;
    let root = reader.k().map_err(|_| bad())?;
    let request_bytes = reader.b_exact(16).map_err(|_| bad())?;
    let id = SignRequestId::from_slice(request_bytes.bytes).map_err(|_| bad())?;
    let purpose = purpose_decode(reader.u64().map_err(|_| bad())?).ok_or_else(bad)?;
    let digest_bytes = reader.b_exact(48).map_err(|_| bad())?;
    let digest48 = Digest48::from_slice(digest_bytes.bytes).map_err(|_| bad())?;
    let outcome = match reader.u64().map_err(|_| bad())? {
        1 => {
            let key_type = key_decode(reader.u64().map_err(|_| bad())?).ok_or_else(bad)?;
            let q64 = reader.u64().map_err(|_| bad())?;
            let q = if q64 == NO_Q { None } else { Some(q64) };
            let remaining_kind = reader.u64().map_err(|_| bad())?;
            let remaining_count = reader.u64().map_err(|_| bad())?;
            let remaining = match remaining_kind {
                0 if remaining_count == 0 => Remaining::Unlimited,
                1 => Remaining::Count(remaining_count),
                2 if remaining_count == 0 => Remaining::Unknown,
                _ => return Err(bad()),
            };
            let signature = reader.b().map_err(|_| bad())?.bytes.to_vec();
            let verification_key = reader.b().map_err(|_| bad())?.bytes.to_vec();
            let package = VerifiedPackage::new(pqvcs_server_identity::sign::VerifiedPackageParts {
                request_id: id,
                purpose,
                digest48,
                key_type,
                signature,
                verification_key,
                one_time_index: q,
                remaining,
            })
            .map_err(|_| RootOperationError::InvalidResultPackage)?;
            RootOperationOutcome::Success(Box::new(package))
        }
        2 => RootOperationOutcome::BackendError(
            backend_decode(reader.u64().map_err(|_| bad())?).ok_or_else(bad)?,
        ),
        3 => {
            let last = reader.u64().map_err(|_| bad())?;
            let evidence = reader.b_exact(48).map_err(|_| bad())?;
            let mut evidence_digest = [0u8; 48];
            evidence_digest.copy_from_slice(evidence.bytes);
            RootOperationOutcome::Burned {
                last_burned_q: u32::try_from(last).map_err(|_| bad())?,
                evidence_digest,
            }
        }
        4 => RootOperationOutcome::Quarantined,
        5 => RootOperationOutcome::Exhausted,
        _ => return Err(bad()),
    };
    reader.finish().map_err(|_| bad())?;
    Ok((root, id, purpose, digest48, outcome))
}
