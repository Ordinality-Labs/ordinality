use crate::proof_preimage::{
    encoded_typed_id, NativeHasher, PreimageErrorKind, PreimageForm, PreimageItem,
    ProofPreimageDictionary,
};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, HashAlg, Reader, TypedId};
use pqvcs_server_identity::authority_event::EventType;
use pqvcs_server_identity::endorsement::Package;
use pqvcs_server_ops_core::envelope_v2::NativeHash;
use pqvcs_wire::capsule::Capsule;
use pqvcs_wire::policy::Policy;

use super::types::{
    err, AuthorizationContext, HistoryAuthorization, HistoryError, HistoryErrorKind, HistoryInput,
    PolicyState, ReplayState, SuffixRow,
};
use super::MAX_SUFFIX_EVENTS;

pub(super) fn hash(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    bytes: &[u8],
    field: &'static str,
    seq: Option<u64>,
) -> Result<Vec<u8>, HistoryError> {
    hasher
        .hash(alg, bytes)
        .ok_or_else(|| err(HistoryErrorKind::NotEnabled, field, seq))
}

pub(super) fn counted(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = put_n(&mut out, parts.len());
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

pub(super) fn encode_typed_id(id: &TypedId) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = put_b(&mut out, id.alg.name());
    let _ = put_b(&mut out, &id.digest);
    out
}

#[doc(hidden)]
pub fn encode_id_list(ids: &[TypedId]) -> Vec<u8> {
    counted(&ids.iter().map(encode_typed_id).collect::<Vec<_>>())
}

pub(super) fn encode_package(package: &Package) -> Vec<u8> {
    let mut out = Vec::new();
    put_u64(&mut out, package.role.code());
    let _ = put_b(&mut out, package.signer.as_bytes());
    let _ = put_b(&mut out, &package.sig_alg);
    let _ = put_b(&mut out, &package.sig);
    out
}

#[doc(hidden)]
pub fn encode_package_list(packages: &[Package]) -> Vec<u8> {
    counted(&packages.iter().map(encode_package).collect::<Vec<_>>())
}

#[doc(hidden)]
pub fn evidence_preimage(evidence: &[TypedId], packages: &[Package]) -> Vec<u8> {
    let mut out = encode_id_list(evidence);
    out.extend_from_slice(&encode_package_list(packages));
    out
}

pub(super) fn record_kind(
    kind: pqvcs_server_foundation::rec_codec::RecordErrorKind,
) -> HistoryErrorKind {
    use pqvcs_server_foundation::rec_codec::RecordErrorKind as K;
    match kind {
        K::Truncated => HistoryErrorKind::Truncated,
        K::TrailingBytes => HistoryErrorKind::TrailingBytes,
        K::Malformed => HistoryErrorKind::Malformed,
        K::ScopeMismatch => HistoryErrorKind::ScopeMismatch,
        K::MonotonicityViolation => HistoryErrorKind::MonotonicityViolation,
        K::NotEnabled => HistoryErrorKind::NotEnabled,
        K::Incomplete => HistoryErrorKind::Incomplete,
        _ => HistoryErrorKind::InvalidValue,
    }
}

pub(super) fn wire_kind(kind: pqvcs_server_foundation::wire::WireErrorKind) -> HistoryErrorKind {
    use pqvcs_server_foundation::wire::WireErrorKind as K;
    match kind {
        K::Truncated => HistoryErrorKind::Truncated,
        K::TrailingBytes => HistoryErrorKind::TrailingBytes,
        K::Malformed => HistoryErrorKind::Malformed,
        K::ScopeMismatch => HistoryErrorKind::ScopeMismatch,
        K::MonotonicityViolation => HistoryErrorKind::MonotonicityViolation,
        K::NotEnabled => HistoryErrorKind::NotEnabled,
        _ => HistoryErrorKind::InvalidValue,
    }
}

pub(super) fn preimage_kind(kind: PreimageErrorKind) -> HistoryErrorKind {
    match kind {
        PreimageErrorKind::Truncated => HistoryErrorKind::Truncated,
        PreimageErrorKind::TrailingBytes => HistoryErrorKind::TrailingBytes,
        PreimageErrorKind::Malformed => HistoryErrorKind::Malformed,
        PreimageErrorKind::ScopeMismatch => HistoryErrorKind::ScopeMismatch,
        PreimageErrorKind::NotEnabled => HistoryErrorKind::NotEnabled,
        PreimageErrorKind::Incomplete | PreimageErrorKind::RegistryIncomplete => {
            HistoryErrorKind::Incomplete
        }
        _ => HistoryErrorKind::InvalidValue,
    }
}

pub(super) fn decode_suffix_row(
    item: &[u8],
    profiles: &ProfileSet,
) -> Result<SuffixRow, HistoryError> {
    let mut reader = Reader::new(item);
    let seq = reader
        .u64()
        .map_err(|e| HistoryError::new(record_kind(e.kind), "section5.seq", e.offset, None))?;
    let header = reader.b().map_err(|e| {
        HistoryError::new(record_kind(e.kind), "section5.header", e.offset, Some(seq))
    })?;
    reader.finish().map_err(|e| {
        HistoryError::new(
            HistoryErrorKind::TrailingBytes,
            "section5.row",
            e.offset,
            Some(seq),
        )
    })?;
    let event = pqvcs_server_identity::authority_event::decode(header.bytes, profiles)
        .map_err(|e| HistoryError::new(wire_kind(e.kind), e.field, e.offset, Some(seq)))?;
    if event.seq != seq {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "section5.seq",
            Some(seq),
        ));
    }
    Ok(SuffixRow {
        seq,
        header: header.bytes.to_vec(),
        event,
    })
}

pub(super) fn decode_rows(
    capsule: &Capsule<'_>,
    profiles: &ProfileSet,
) -> Result<Vec<SuffixRow>, HistoryError> {
    let section = capsule
        .section(5)
        .ok_or_else(|| err(HistoryErrorKind::Incomplete, "section5", None))?;
    let mut rows = Vec::with_capacity(section.items.len());
    let mut previous: Option<u64> = None;
    for item in &section.items {
        let row = decode_suffix_row(item, profiles)?;
        if previous.is_some_and(|prior| prior >= row.seq) {
            return Err(err(
                HistoryErrorKind::MonotonicityViolation,
                "section5.seq",
                Some(row.seq),
            ));
        }
        previous = Some(row.seq);
        rows.push(row);
    }
    if rows.len() > MAX_SUFFIX_EVENTS {
        return Err(err(
            HistoryErrorKind::ProofBudgetExceeded,
            "section5.rows",
            rows.last().map(|row| row.seq),
        ));
    }
    if rows.is_empty() {
        return Err(err(HistoryErrorKind::Incomplete, "section5.rows", None));
    }
    Ok(rows)
}

pub(super) fn decode_dictionary(
    capsule: &Capsule<'_>,
) -> Result<ProofPreimageDictionary, HistoryError> {
    let section6 = capsule
        .section(6)
        .ok_or_else(|| err(HistoryErrorKind::Incomplete, "section6", None))?;
    let section12 = capsule
        .section(12)
        .ok_or_else(|| err(HistoryErrorKind::Incomplete, "section12", None))?;
    let mut preimages = Vec::with_capacity(section6.items.len());
    let mut prior = None;
    for raw in &section6.items {
        let item = PreimageItem::decode(raw).map_err(|e| {
            HistoryError::new(preimage_kind(e.kind), "section6.item", e.offset, None)
        })?;
        let key = (
            item.seq,
            item.form.code(),
            encoded_typed_id(&item.subject).map_err(|e| {
                HistoryError::new(
                    preimage_kind(e.kind),
                    "section6.subject",
                    e.offset,
                    Some(item.seq),
                )
            })?,
        );
        if prior.as_ref().is_some_and(|old| *old >= key) {
            return Err(err(
                HistoryErrorKind::MonotonicityViolation,
                "section6.occurrence",
                Some(item.seq),
            ));
        }
        prior = Some(key);
        preimages.push(item);
    }
    let mut objects = Vec::with_capacity(section12.items.len());
    let mut prior_object: Option<Vec<u8>> = None;
    for raw in &section12.items {
        let item = pqvcs_server_ops_core::redacted::CapsuleItem::decode(raw).map_err(|e| {
            HistoryError::new(record_kind(e.kind), "section12.item", e.offset, None)
        })?;
        let encoded = encoded_typed_id(&item.original).map_err(|e| {
            HistoryError::new(preimage_kind(e.kind), "section12.object", e.offset, None)
        })?;
        if prior_object.as_ref().is_some_and(|old| *old >= encoded) {
            return Err(err(
                HistoryErrorKind::MonotonicityViolation,
                "section12.object",
                None,
            ));
        }
        prior_object = Some(encoded);
        objects.push(item);
    }
    Ok(ProofPreimageDictionary { preimages, objects })
}

#[doc(hidden)]
pub fn items_at(
    dictionary: &ProofPreimageDictionary,
    seq: u64,
    form: PreimageForm,
) -> &[PreimageItem] {
    let key = (seq, form.code());
    let start = dictionary
        .preimages
        .partition_point(|item| (item.seq, item.form.code()) < key);
    let tail = dictionary.preimages.get(start..).unwrap_or_default();
    let count = tail.partition_point(|item| (item.seq, item.form.code()) == key);
    let end = start
        .checked_add(count)
        .unwrap_or(dictionary.preimages.len());
    dictionary.preimages.get(start..end).unwrap_or_default()
}

#[doc(hidden)]
pub fn exactly_one<'a>(
    dictionary: &'a ProofPreimageDictionary,
    seq: u64,
    form: PreimageForm,
    field: &'static str,
) -> Result<&'a PreimageItem, HistoryError> {
    let matches = items_at(dictionary, seq, form);
    if matches.is_empty() {
        return Err(err(HistoryErrorKind::Incomplete, field, Some(seq)));
    }
    if matches.len() != 1 {
        return Err(err(HistoryErrorKind::InvalidValue, field, Some(seq)));
    }
    matches
        .first()
        .ok_or_else(|| err(HistoryErrorKind::Incomplete, field, Some(seq)))
}

pub(super) fn subject_tag(payload: &[u8]) -> &[u8] {
    let end = payload
        .iter()
        .position(|byte| *byte == 0)
        .map_or(payload.len(), |at| at.saturating_add(1));
    payload.get(..end).unwrap_or(&[])
}

pub(super) fn envelope_hash_kind(native: HashAlg) -> NativeHash {
    match native {
        HashAlg::Sha384 => NativeHash::Sha384,
        HashAlg::Sha512 => NativeHash::Sha512,
    }
}

pub(super) fn decode_policy(
    payload: &[u8],
    profiles: &ProfileSet,
    seq: Option<u64>,
) -> Result<Policy, HistoryError> {
    let policy = Policy::decode(payload)
        .map_err(|e| HistoryError::new(record_kind(e.kind), "policy/v1", e.offset, seq))?;
    policy.admit(profiles).map_err(|e| {
        HistoryError::new(
            HistoryErrorKind::NotEnabled,
            "policy/v1.profiles",
            e.offset,
            seq,
        )
    })?;
    Ok(policy)
}

#[doc(hidden)]
pub fn policy_state(
    payload: Vec<u8>,
    profiles: &ProfileSet,
    hasher: &dyn NativeHasher,
    native: HashAlg,
    seq: Option<u64>,
) -> Result<PolicyState, HistoryError> {
    let decoded = decode_policy(&payload, profiles, seq)?;
    let digest = hash(hasher, native, &payload, "policy/v1", seq)?;
    Ok(PolicyState {
        payload,
        digest,
        decoded,
    })
}

pub(super) fn current_policy(
    state: &ReplayState,
    repo: [u8; 16],
    seq: u64,
) -> Result<&PolicyState, HistoryError> {
    let scope = if repo == [0; 16] { None } else { Some(repo) };
    state
        .policies
        .get(&scope)
        .ok_or_else(|| err(HistoryErrorKind::Incomplete, "policy.state", Some(seq)))
}

pub(super) fn verify_packages(
    authorization: &dyn HistoryAuthorization,
    context: &AuthorizationContext<'_>,
    packages: &[Package],
    seq: u64,
) -> Result<(), HistoryError> {
    for package in packages {
        match authorization.verify_package(context, package) {
            Some(true) => {}
            Some(false) => {
                return Err(err(
                    HistoryErrorKind::ScopeMismatch,
                    "authorization.package",
                    Some(seq),
                ));
            }
            None => {
                return Err(err(
                    HistoryErrorKind::NotEnabled,
                    "authorization.package",
                    Some(seq),
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn auth_context<'a>(
    row: &'a SuffixRow,
    repo: Option<&'a [u8; 16]>,
    payload: &'a [u8],
    policy: &'a PolicyState,
    journal: &'a [u8; 16],
) -> AuthorizationContext<'a> {
    AuthorizationContext {
        domain: &row.event.domain,
        journal,
        seq: row.seq,
        event_type: row.event.event_type,
        repo,
        subject_payload: payload,
        subject_tag: subject_tag(payload),
        prior_header_digest: &row.event.prev_header_hash,
        old_policy_payload: &policy.payload,
        old_policy_digest: &policy.digest,
        policy_epoch: policy.decoded.epoch,
    }
}

pub(super) fn require_authorization(
    result: Option<bool>,
    field: &'static str,
    seq: u64,
) -> Result<(), HistoryError> {
    match result {
        Some(true) => Ok(()),
        Some(false) => Err(err(HistoryErrorKind::ScopeMismatch, field, Some(seq))),
        None => Err(err(HistoryErrorKind::NotEnabled, field, Some(seq))),
    }
}

pub(super) fn authorize_occurrence(
    row: &SuffixRow,
    item: &PreimageItem,
    dictionary: &ProofPreimageDictionary,
    input: &HistoryInput<'_>,
    context: &AuthorizationContext<'_>,
) -> Result<(), HistoryError> {
    verify_packages(input.authorization, context, &item.packages, row.seq)?;
    require_authorization(
        input.authorization.verify_event(
            context,
            &row.event,
            &item.packages,
            items_at(dictionary, row.seq, PreimageForm::Evidence),
        ),
        "authorization.event",
        row.seq,
    )?;
    if row.event.event_type == EventType::RootActivated {
        require_authorization(
            input
                .authorization
                .verify_root_activation(context, &row.event, &item.packages),
            "authorization.root-activation",
            row.seq,
        )?;
    }
    Ok(())
}
