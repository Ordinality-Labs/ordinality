use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::digest;

use pqvcs_server_foundation::rec_codec::{HashAlg, RecordError, RecordErrorKind, TypedId};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_identity::identity_replay::NativeDigest;
use pqvcs_server_identity::identity_v2::{self, IdentityKind, IdentityPin, Phase};
use pqvcs_server_identity::verify::{FreshnessStatus, WitnessQuorumStatus};
use pqvcs_server_ops_core::bound_time::{self, BoundTimeError};
use pqvcs_server_proofs_custody::external_pin::PinFile;
use pqvcs_server_proofs_custody::intake_fence::{
    verify_intake_quorum, verify_intake_response, verify_ticket, InclusionProof, IntakeChallenge,
    MonitorPins, QuorumStatus,
};
use pqvcs_wire::capsule::Capsule;
use pqvcs_wire::signer_roster::Roster;

use super::codec::{
    invalid, malformed, IntakeEvidence, PublicationNoteRole, TicketEvidence, TimeMaterial,
    VARIANT_INTAKE_EVIDENCE,
};
use super::parser::parse_publication_note;
use super::types::{
    FreshnessNeed, NoteSignatureVerifier, NoteTimeError, NoteTimeInput, TimeBinding,
    VerifiedPublicationNote,
};

pub(super) fn scope(field: &'static str, offset: usize) -> NoteTimeError {
    NoteTimeError::ScopeMismatch { field, offset }
}

pub(super) fn rebase_record_error(error: RecordError, base: usize) -> RecordError {
    RecordError::new(error.kind, base.saturating_add(error.offset))
}

pub(super) fn pin_hash_alg(pin: &PinFile) -> Result<HashAlg, NoteTimeError> {
    match pin.native_hash.as_slice() {
        b"sha384" => Ok(HashAlg::Sha384),
        b"sha512" => Ok(HashAlg::Sha512),
        _ => Err(scope("nativeHash", 0)),
    }
}

pub(super) fn native_digest(
    digester: &dyn NativeDigest,
    algorithm: HashAlg,
    bytes: &[u8],
) -> Result<Vec<u8>, NoteTimeError> {
    let digest = digester
        .digest(algorithm.name(), bytes)
        .ok_or(NoteTimeError::NativeHashUnavailable)?;
    if digest.len() == algorithm.width() {
        Ok(digest)
    } else {
        Err(NoteTimeError::NativeHashUnavailable)
    }
}

pub(super) fn capsule_stage_binding(
    capsule: &Capsule<'_>,
    algorithm: HashAlg,
    digester: &dyn NativeDigest,
) -> Result<TypedId, NoteTimeError> {
    let preimage =
        pqvcs_wire::capsule::stage_binding_preimage(capsule).map_err(NoteTimeError::Codec)?;
    let digest = native_digest(digester, algorithm, &preimage)?;
    Ok(TypedId {
        alg: algorithm,
        digest,
    })
}

pub(super) fn require_native_id(
    id: &TypedId,
    algorithm: HashAlg,
    field: &'static str,
    offset: usize,
) -> Result<(), NoteTimeError> {
    if id.alg == algorithm && id.digest.len() == algorithm.width() {
        Ok(())
    } else {
        Err(scope(field, offset))
    }
}

fn leaf_or_node_digest(
    digester: &dyn NativeDigest,
    algorithm: HashAlg,
    domain: u8,
    parts: &[&[u8]],
) -> Result<Vec<u8>, NoteTimeError> {
    let len = parts
        .iter()
        .fold(1usize, |acc, part| acc.saturating_add(part.len()));
    let mut input = Vec::with_capacity(len);
    input.push(domain);
    for part in parts {
        input.extend_from_slice(part);
    }
    native_digest(digester, algorithm, &input)
}

fn node_digest(
    digester: &dyn NativeDigest,
    algorithm: HashAlg,
    left: &[u8],
    right: &[u8],
) -> Result<Vec<u8>, NoteTimeError> {
    leaf_or_node_digest(digester, algorithm, 1, &[left, right])
}

/// RFC 9162 section 2.1.4.2 over width-checked digests.
#[doc(hidden)]
pub fn verify_consistency_math(
    digester: &dyn NativeDigest,
    algorithm: HashAlg,
    old_size: u64,
    new_size: u64,
    old_root: &[u8],
    new_root: &[u8],
    proof: &[Vec<u8>],
) -> Result<(), NoteTimeError> {
    if old_size == 0 {
        return Err(NoteTimeError::Codec(invalid(0)));
    }
    if old_size > new_size {
        return Err(NoteTimeError::Codec(RecordError::new(
            RecordErrorKind::MonotonicityViolation,
            0,
        )));
    }
    if old_root.len() != algorithm.width()
        || new_root.len() != algorithm.width()
        || proof.iter().any(|node| node.len() != algorithm.width())
    {
        return Err(NoteTimeError::Codec(malformed(0)));
    }
    if old_size == new_size {
        if !proof.is_empty() {
            return Err(NoteTimeError::Codec(invalid(0)));
        }
        return if old_root == new_root {
            Ok(())
        } else {
            Err(scope("consistencyRoot", 0))
        };
    }
    let mut path: Vec<&[u8]> = Vec::with_capacity(proof.len().saturating_add(1));
    if old_size.is_power_of_two() {
        path.push(old_root);
    }
    path.extend(proof.iter().map(Vec::as_slice));
    let mut f = old_size.saturating_sub(1);
    let mut s = new_size.saturating_sub(1);
    while !f.is_multiple_of(2) {
        f >>= 1;
        s >>= 1;
    }
    let Some((seed, rest)) = path.split_first() else {
        return Err(NoteTimeError::Codec(invalid(0)));
    };
    let mut fr = seed.to_vec();
    let mut sr = fr.clone();
    for node in rest {
        if s == 0 {
            return Err(NoteTimeError::Codec(invalid(0)));
        }
        if !f.is_multiple_of(2) || f == s {
            fr = node_digest(digester, algorithm, node, &fr)?;
            sr = node_digest(digester, algorithm, node, &sr)?;
            while f.is_multiple_of(2) && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            sr = node_digest(digester, algorithm, &sr, node)?;
        }
        f >>= 1;
        s >>= 1;
    }
    if s != 0 {
        return Err(NoteTimeError::Codec(invalid(0)));
    }
    if fr == old_root && sr == new_root {
        Ok(())
    } else {
        Err(scope("consistencyRoot", 0))
    }
}

pub(super) fn quorum_status(required: u64, seen: usize) -> WitnessQuorumStatus {
    let required16 = u16::try_from(required).unwrap_or(u16::MAX);
    let seen16 = u16::try_from(seen).unwrap_or(u16::MAX);
    if required <= u64::try_from(seen).unwrap_or(u64::MAX) {
        WitnessQuorumStatus::Met {
            required: required16,
            seen: seen16,
        }
    } else {
        WitnessQuorumStatus::NotMet {
            required: required16,
            seen: seen16,
        }
    }
}

pub(super) fn operator_note_key_map(roster: &Roster) -> BTreeMap<Vec<u8>, [u8; 16]> {
    let mut out = BTreeMap::new();
    for operator in &roster.operators {
        for key in &operator.note_keys {
            out.insert(key.clone(), operator.id);
        }
    }
    out
}

pub(super) fn verify_note(
    role: PublicationNoteRole,
    origin: &[u8],
    signed_note: &[u8],
    roster: &Roster,
    pin: &PinFile,
    verifier: &dyn NoteSignatureVerifier,
    note_base: usize,
) -> Result<VerifiedPublicationNote, NoteTimeError> {
    let note = parse_publication_note(signed_note, note_base)?;
    if origin != pin.origin || note.origin != pin.origin {
        return Err(scope("origin", 0));
    }
    let signers = verifier
        .verify_note_signers(&note.note_text, signed_note)
        .ok_or(NoteTimeError::InvalidNoteSignature)?;
    let mut unique = BTreeSet::new();
    for key in &signers {
        if !unique.insert(key.clone()) {
            return Err(NoteTimeError::DuplicateNoteSigner);
        }
    }
    if !unique.contains(&pin.publisher_note_key) {
        return Err(NoteTimeError::PublisherMissing);
    }
    let key_operators = operator_note_key_map(roster);
    for key in &unique {
        if key != &pin.publisher_note_key && !key_operators.contains_key(key) {
            return Err(NoteTimeError::UnknownNoteSigner);
        }
    }
    let mut operators = BTreeSet::new();
    for operator in &roster.operators {
        if operator.note_keys.iter().all(|key| unique.contains(key)) {
            operators.insert(operator.id);
        }
    }
    let quorum = quorum_status(roster.q, operators.len());
    Ok(VerifiedPublicationNote {
        role,
        note,
        operators,
        quorum,
    })
}

pub(super) fn quorum_is_met(status: WitnessQuorumStatus) -> bool {
    matches!(status, WitnessQuorumStatus::Met { .. })
}

pub(super) fn native_roster_digest(roster_bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, roster_bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

pub(super) fn validate_roster(
    roster_bytes: &[u8],
    input: &NoteTimeInput<'_>,
) -> Result<Roster, NoteTimeError> {
    if native_roster_digest(roster_bytes) != input.pin.roster {
        return Err(scope("roster", 0));
    }
    let roster = Roster::decode(roster_bytes).map_err(NoteTimeError::Roster)?;
    roster
        .admit(input.profiles)
        .map_err(NoteTimeError::Roster)?;
    roster
        .check_publisher(&input.pin.publisher_note_key)
        .map_err(NoteTimeError::Roster)?;
    if roster.origin != input.pin.origin {
        return Err(scope("origin", 0));
    }
    Ok(roster)
}

pub(super) fn check_time_material(
    binding_index: usize,
    binding: &TimeBinding,
    material: &TimeMaterial,
    time_ref: &[u8],
) -> Result<TimeIntervalMs, NoteTimeError> {
    if binding.time_ref != time_ref {
        return Err(scope("timeRef", binding_index));
    }
    if material.policy != binding.policy {
        return Err(scope("policy", binding_index));
    }
    if material.policy_epoch != binding.policy_epoch {
        return Err(scope("policyEpoch", binding_index));
    }
    bound_time::bracket(binding.predecessor_ms, binding.closing_ms)
        .map_err(NoteTimeError::BoundTime)?;
    let interval = bound_time::bracket(material.prev_ms, material.close_ms)
        .map_err(NoteTimeError::BoundTime)?;
    if material.prev_ms < binding.predecessor_ms || material.close_ms > binding.closing_ms {
        return Err(NoteTimeError::BoundTime(BoundTimeError::OutsideBracket));
    }
    Ok(interval)
}

pub(super) fn check_ticket_binding(
    evidence: &TicketEvidence,
    need: &FreshnessNeed,
    pins: &MonitorPins<'_>,
    input: &NoteTimeInput<'_>,
    algorithm: HashAlg,
) -> Result<(), NoteTimeError> {
    let signed = &evidence.ticket;
    let Some(valid) = input.monitor_signatures.verify_monitor_signature(
        &signed.payload_bytes,
        &signed.algorithm,
        &signed.signature,
    ) else {
        return Err(NoteTimeError::InvalidMonitorSignature);
    };
    if !valid {
        return Err(NoteTimeError::InvalidMonitorSignature);
    }
    let ticket = &signed.payload;
    if ticket.leaf != evidence.leaf {
        return Err(scope("ticketLeaf", 0));
    }
    if evidence.path.log != ticket.account {
        return Err(scope("path.log", 0));
    }
    if evidence.path.index != ticket.leaf.serial {
        return Err(scope("path.index", 0));
    }
    if evidence.path.size != ticket.new_size {
        return Err(scope("path.size", 0));
    }
    require_native_id(&evidence.leaf.stop_payload, algorithm, "stopPayload", 0)?;
    require_native_id(&evidence.leaf.issue_j_head, algorithm, "issueJHead", 0)?;
    require_native_id(&evidence.leaf.policy, algorithm, "policy", 0)?;
    if evidence.leaf.lineage != need.lineage {
        return Err(scope("leaf.lineage", 0));
    }
    if evidence.leaf.stop_payload != need.stop.stop_payload {
        return Err(scope("leaf.stopPayload", 0));
    }
    if evidence.leaf.issue_j_head != need.stop.issue_j_head {
        return Err(scope("leaf.issueJHead", 0));
    }
    if evidence.leaf.policy != need.stop.issue_policy {
        return Err(scope("leaf.policy", 0));
    }
    let stop_digest = native_digest(input.native, algorithm, &evidence.stop_payload)?;
    if stop_digest != evidence.leaf.stop_payload.digest {
        return Err(scope("stopPayload", 0));
    }
    let identity_pin = IdentityPin {
        domain: input.pin.domain,
        identity_log: need.stop.identity_log,
        expected_generation: Some(need.stop.expected_generation),
    };
    let request = identity_v2::decode(&evidence.stop_payload, input.profiles, &identity_pin)
        .map_err(|_| NoteTimeError::InvalidStopEvidence)?;
    if request.kind != IdentityKind::Suspend
        || request.phase != Phase::Apply
        || request.account != need.account
        || request.lineage != need.lineage
        || request.target_key_id != need.stop.target_key
    {
        return Err(NoteTimeError::InvalidStopEvidence);
    }
    if evidence.packages.is_empty()
        || !input.stop_requests.verify_stop_request(
            &evidence.stop_payload,
            &request,
            &evidence.packages,
            &need.stop,
            need.account,
            need.lineage,
        )
    {
        return Err(NoteTimeError::InvalidStopEvidence);
    }
    let proof = InclusionProof {
        path: evidence.path.siblings.clone(),
    };
    verify_ticket(ticket, pins, &proof, input.native, input.keys).map_err(NoteTimeError::Intake)
}

pub(super) fn check_intake_evidence(
    evidence: &IntakeEvidence,
    need: &FreshnessNeed,
    pins: &MonitorPins<'_>,
    input: &NoteTimeInput<'_>,
    algorithm: HashAlg,
    note_digest32: [u8; 32],
) -> Result<(), NoteTimeError> {
    let signed = &evidence.response;
    let Some(valid) = input.monitor_signatures.verify_monitor_signature(
        &signed.payload_bytes,
        &signed.algorithm,
        &signed.signature,
    ) else {
        return Err(NoteTimeError::InvalidMonitorSignature);
    };
    if !valid {
        return Err(NoteTimeError::InvalidMonitorSignature);
    }
    let challenge = IntakeChallenge {
        lineage: need.lineage,
        nonce: need.nonce,
        note_digest32,
        j_head: need.j_head.clone(),
        cut_size: need.cut_size,
        cut_root: need.cut_root.clone(),
        policy: need.policy.clone(),
        expires_ms: need.expires_ms,
    };
    require_native_id(&signed.payload.j_head, algorithm, "Jhead", 0)?;
    require_native_id(&signed.payload.cut_root, algorithm, "cutRoot", 0)?;
    require_native_id(&signed.payload.policy, algorithm, "policy", 0)?;
    verify_intake_response(
        &signed.payload,
        pins,
        &challenge,
        need.now_hi_ms,
        input.keys,
    )
    .map_err(NoteTimeError::Intake)?;
    require_native_id(&need.trusted_intake_root, algorithm, "trustedIntakeRoot", 0)?;
    if evidence.old_size != need.trusted_intake_size {
        return Err(scope("trustedIntakeSize", 0));
    }
    if evidence.old_root != need.trusted_intake_root.digest {
        return Err(scope("trustedIntakeRoot", 0));
    }
    if evidence.old_root.len() != algorithm.width() {
        return Err(scope("oldRoot", 0));
    }
    verify_consistency_math(
        input.native,
        algorithm,
        evidence.old_size,
        signed.payload.intake_size,
        &evidence.old_root,
        &signed.payload.intake_root.digest,
        &evidence.consistency_nodes,
    )?;
    if evidence.tickets.is_empty() {
        return Err(NoteTimeError::MissingStopEvidence);
    }
    for ticket in &evidence.tickets {
        check_ticket_binding(ticket, need, pins, input, algorithm)?;
        let signed_ticket = &ticket.ticket.payload;
        let head_at_old_cut = signed_ticket.new_size == evidence.old_size
            && signed_ticket.new_root.digest == evidence.old_root;
        let head_at_response = signed_ticket.new_size == signed.payload.intake_size
            && signed_ticket.new_root.digest == signed.payload.intake_root.digest;
        if !head_at_old_cut && !head_at_response {
            return Err(scope("ticketIntakeHead", 0));
        }
    }
    Ok(())
}

pub(super) fn evaluate_freshness(
    items: &[&IntakeEvidence],
    roster: &Roster,
    input: &NoteTimeInput<'_>,
    algorithm: HashAlg,
    note_digest32: [u8; 32],
) -> Result<FreshnessStatus, NoteTimeError> {
    let Some(need) = &input.freshness else {
        if items.is_empty() {
            return Ok(FreshnessStatus::NotEvaluated);
        }
        return Err(NoteTimeError::UnexpectedItem {
            variant: VARIANT_INTAKE_EVIDENCE,
        });
    };
    if items.is_empty() {
        return Ok(FreshnessStatus::Unknown);
    }
    let pins = MonitorPins {
        domain: input.pin.domain,
        account: need.account,
        roster,
        roster_epoch: roster.epoch,
        native_hash: algorithm,
        profiles: input.profiles,
    };
    let mut responses = Vec::with_capacity(items.len());
    for evidence in items {
        check_intake_evidence(evidence, need, &pins, input, algorithm, note_digest32)?;
        let response = &evidence.response.payload;
        if response.lo_ms <= need.now_hi_ms {
            responses.push(response.clone());
        }
    }
    let challenge = IntakeChallenge {
        lineage: need.lineage,
        nonce: need.nonce,
        note_digest32,
        j_head: need.j_head.clone(),
        cut_size: need.cut_size,
        cut_root: need.cut_root.clone(),
        policy: need.policy.clone(),
        expires_ms: need.expires_ms,
    };
    let quorum = verify_intake_quorum(&responses, &pins, &challenge, need.now_hi_ms, input.keys)
        .map_err(NoteTimeError::Intake)?;
    if quorum != QuorumStatus::WriteEnabling || need.now_lo_ms > need.now_hi_ms {
        return Ok(FreshnessStatus::Unknown);
    }
    let mut fresh_replies = 0u64;
    let mut possibly_fresh_replies = 0u64;
    for response in &responses {
        let Some(max_age) = need.now_hi_ms.checked_sub(response.lo_ms) else {
            continue;
        };
        let min_age = need.now_lo_ms.saturating_sub(response.hi_ms);
        if max_age <= need.max_age_ms {
            fresh_replies = fresh_replies.saturating_add(1);
        }
        if min_age <= need.max_age_ms {
            possibly_fresh_replies = possibly_fresh_replies.saturating_add(1);
        }
    }
    let usable = u64::try_from(responses.len()).unwrap_or(u64::MAX);
    if fresh_replies >= roster.q {
        Ok(FreshnessStatus::Fresh)
    } else if usable >= roster.q && possibly_fresh_replies < roster.q {
        Ok(FreshnessStatus::Stale)
    } else {
        Ok(FreshnessStatus::Unknown)
    }
}
