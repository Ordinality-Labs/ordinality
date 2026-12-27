//! Regional status proof for type-12 redaction markers (task 5.20).
//!
//! This verifier composes the task-5.15 marker evidence verifier with the
//! task-5.16 one-writer legal-hold/purge sequencer. The input marker must be
//! carried as a type-12 marker item, not as unlocated bytes. Verification then
//! binds the witnessed original commitment, the phase-1 authorization and every
//! tombstone status in the digest-chained generation through the covering
//! journal cut. The marker is compared with the replayed regional status at
//! that cut: logical, intent, complete, partial/unknown/canceled/superseded or
//! overriding hold.
//!
//! Success is a redaction-state commitment only. It is not raw-content
//! assurance, not proof of global erasure, and not a marker-based Tier-2
//! upgrade. A historic phase-5 result is reported only as complete at the
//! verified cut. A replacement generation must be authorized after the
//! witnessed phase-7 intent and must collect fresh generation-bound copy
//! outcomes; inherited partial outcomes are never completion receipts.
//!
//! The module is sans-I/O. Hashing and detached marker signature verification
//! are injected. Journal inclusion/consistency, certificate lifecycle, policy,
//! purpose/ACL and the completeness of the relevant authority-journal event
//! set remain owned by their respective replay boundaries. Destructive
//! redaction/status execution is not enabled here.

use std::collections::BTreeMap;
use std::fmt;

use crate::marker_verifier::{
    verify_marker_evidence, MarkerEvidence, MarkerExternalFacts, MarkerVerifierError,
    MarkerVerifierInput, MarkerVerifierPins, OriginalCommitmentEvidence, WitnessedPayload,
};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{HashAlg, RecordError, TypedId};
use pqvcs_server_foundation::wire::WireError;
use pqvcs_server_identity::authority_event::{self, Body, EventType, ProjectionBody};
use pqvcs_server_ops_core::legal_hold::LegalHold;
use pqvcs_server_ops_core::legal_hold_order::{
    EventPrestate, HumanAuthorizationFacts, LegalHoldEvent, LegalHoldOrderError,
    LegalHoldOrderSequencer, PurgeStatusFacts, RedactionEvent, RegionalScope,
};
use pqvcs_server_ops_core::redacted::{CapsuleItem, CapsuleVariant, Redacted};
use pqvcs_server_ops_core::redaction::Redaction;
use pqvcs_server_proofs_core::object_role_closure::{MarkerProofFacts, MarkerSignatureVerifier};
use pqvcs_server_proofs_core::proof_preimage::NativeHasher;

/// Why regional status proof verification failed.
///
/// Nested marker, codec, wire and ordering refusals are preserved exactly.
/// Variant field names are stable labels and never carry object bytes, key
/// material, signatures or proof payload text.
#[derive(Debug)]
pub enum RegionalStatusProofError {
    /// The type-12 item or nested record did not decode.
    Codec(RecordError),
    /// The authority-event wrapper did not decode.
    Wire(WireError),
    /// Marker evidence verification refused.
    MarkerEvidence(MarkerVerifierError),
    /// Legal-hold/purge ordering refused an event.
    Ordering(LegalHoldOrderError),
    /// The type-12 item is not a marker carrier usable for this privacy proof.
    Type12Carrier(&'static str),
    /// A capability or external predicate is unavailable.
    NotEnabled(&'static str),
    /// A discriminant, ordering, duplicate, shape or canonical value is invalid.
    InvalidValue(&'static str),
    /// A commitment, scope pin, generation or replay fact does not match.
    ScopeMismatch(&'static str),
    /// Journal event order moves backward or a later status contradicts the marker cut.
    MonotonicityViolation(&'static str),
    /// Required evidence is absent or outside the covering cut.
    Incomplete(&'static str),
    /// An input is not consumed by the exact relevant event set.
    UnusedInput(&'static str),
}

impl RegionalStatusProofError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Codec(_) => "ERR_REGIONAL_STATUS_CODEC",
            Self::Wire(_) => "ERR_REGIONAL_STATUS_WIRE",
            Self::MarkerEvidence(_) => "ERR_REGIONAL_STATUS_MARKER",
            Self::Ordering(_) => "ERR_REGIONAL_STATUS_ORDERING",
            Self::Type12Carrier(_) => "ERR_REGIONAL_STATUS_TYPE12_CARRIER",
            Self::NotEnabled(_) => "ERR_REGIONAL_STATUS_NOT_ENABLED",
            Self::InvalidValue(_) => "ERR_REGIONAL_STATUS_INVALID_VALUE",
            Self::ScopeMismatch(_) => "ERR_REGIONAL_STATUS_SCOPE_MISMATCH",
            Self::MonotonicityViolation(_) => "ERR_REGIONAL_STATUS_MONOTONICITY",
            Self::Incomplete(_) => "ERR_REGIONAL_STATUS_INCOMPLETE",
            Self::UnusedInput(_) => "ERR_REGIONAL_STATUS_UNUSED_INPUT",
        }
    }
}

impl fmt::Display for RegionalStatusProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(error) => write!(f, "{}: {error}", self.code()),
            Self::Wire(error) => write!(f, "{}: {error}", self.code()),
            Self::MarkerEvidence(error) => write!(f, "{}: {error}", self.code()),
            Self::Ordering(error) => write!(f, "{}: {error}", self.code()),
            Self::Type12Carrier(field)
            | Self::NotEnabled(field)
            | Self::InvalidValue(field)
            | Self::ScopeMismatch(field)
            | Self::MonotonicityViolation(field)
            | Self::Incomplete(field)
            | Self::UnusedInput(field) => write!(f, "{} at {field}", self.code()),
        }
    }
}

impl std::error::Error for RegionalStatusProofError {}

/// External predicates not derivable by this verifier.
///
/// `relevant_events_complete` is the caller's proof-bundle completeness fact:
/// after projection and native-path verification, `events` is the complete set
/// of redaction/legal-hold events relevant to the object through the pinned
/// cut. It is not a license to skip replay; every supplied event is still
/// decoded, hash-bound and ordered here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegionalProofExternalFacts {
    /// Marker signer certificate was valid at the evidenced use position.
    pub signer_certificate_valid: bool,
    /// Marker signer certificate has the redacted-marker usage bit.
    pub marker_usage_enrolled: bool,
    /// Redaction authorization satisfied the distinct-human rule.
    pub distinct_human_authorization: bool,
    /// Policy permits the redaction at the marker policy epoch.
    pub policy_permits_redaction: bool,
    /// Region, purpose and ACL permit this proof use.
    pub purpose_acl_permitted: bool,
    /// The supplied journal event set is complete for this object through the cut.
    pub relevant_events_complete: bool,
}

impl RegionalProofExternalFacts {
    /// All caller-owned predicates hold. This constructor creates no evidence.
    pub const PERMITTED: Self = Self {
        signer_certificate_valid: true,
        marker_usage_enrolled: true,
        distinct_human_authorization: true,
        policy_permits_redaction: true,
        purpose_acl_permitted: true,
        relevant_events_complete: true,
    };
}

/// One witnessed redaction or legal-hold authority event.
///
/// `journal_event` is the exact authority-event leaf and `subject_payload` the
/// exact projected `redaction/v1` or `legalhold/v1` payload. The verifier
/// recomputes the subject digest and compares it with the projection candidate.
/// `prestate` must be the exact pre-state at the event sequence. Human and
/// mechanical evidence facts are those required by the task-5.16 sequencer.
#[derive(Debug, Clone, Copy)]
pub struct RegionalStatusEvent<'a> {
    /// Exact authority-event journal leaf bytes.
    pub journal_event: &'a [u8],
    /// Exact projected redaction/legal-hold subject payload bytes.
    pub subject_payload: &'a [u8],
    /// Exact pre-state before this event.
    pub prestate: EventPrestate,
    /// Human-authorization evidence facts for authorization, cancellation,
    /// replacement, acquire or release.
    pub human_authorization: HumanAuthorizationFacts,
    /// Mechanical status evidence facts; ignored for legal-hold events.
    pub status_evidence: PurgeStatusFacts,
}

/// Input
/// Input to regional status proof verification.
pub struct RegionalStatusProofInput<'a> {
    /// Exact encoded type-12 capsule item (`ID(original)||U(variant)||B(content)`).
    pub type12_item: &'a [u8],
    /// Profiles active for signed payload and authority-event headers.
    pub profiles: &'a ProfileSet,
    /// External scope, native-hash, region and covering-cut pins.
    pub pins: MarkerVerifierPins<'a>,
    /// Native hash implementation boundary.
    pub hasher: &'a dyn NativeHasher,
    /// Detached marker signature verification boundary.
    pub marker_signatures: &'a dyn MarkerSignatureVerifier,
    /// External certificate/policy/ACL/completeness facts.
    pub external_facts: RegionalProofExternalFacts,
    /// Witnessed original immutable commitment evidence.
    pub original: Option<OriginalCommitmentEvidence<'a>>,
    /// Witnessed relevant redaction/legal-hold events in increasing journal order.
    pub events: &'a [RegionalStatusEvent<'a>],
}

impl fmt::Debug for RegionalStatusProofInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegionalStatusProofInput")
            .field("type12_item_len", &self.type12_item.len())
            .field("profiles", &self.profiles)
            .field("pins", &self.pins)
            .field("external_facts", &self.external_facts)
            .field("original_present", &self.original.is_some())
            .field("event_count", &self.events.len())
            .finish_non_exhaustive()
    }
}

/// Privacy status proven at the covering journal cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RegionalStatusAtCut {
    /// Phase 1: logically authorized/tombstoned, with no physical completion claim.
    Logical,
    /// Phase 2: unlink intent, with no physical completion claim.
    Intent,
    /// Phase 5 with every copy removed and no overriding hold at this cut only.
    CompleteAtCut,
    /// Partial, unknown, canceled, superseded or otherwise not certified complete.
    PartialUnknownOrCanceled,
    /// An overriding open legal hold controls the object at this cut.
    Held,
}

impl RegionalStatusAtCut {
    /// Marker status code assigned by the regional-deletion design.
    pub const fn marker_status(self) -> u64 {
        match self {
            Self::Logical => 1,
            Self::Intent => 2,
            Self::CompleteAtCut => 3,
            Self::PartialUnknownOrCanceled => 4,
            Self::Held => 5,
        }
    }
}

/// A verified regional status proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRegionalStatusProof {
    /// Original object named by the type-12 marker.
    pub original: TypedId,
    /// Tombstone generation proven for the object.
    pub generation: u64,
    /// Latest wire redaction phase in the generation chain.
    pub latest_phase: u64,
    /// Privacy status at the covering cut.
    pub status_at_cut: RegionalStatusAtCut,
    /// True only for historic phase-5 completion at this cut, never global erasure.
    pub complete_at_cut: bool,
    /// Whether an overriding hold is open at this cut.
    pub open_hold: bool,
    /// Replayed latest outcome for every copy in the generation inventory.
    pub copy_outcomes: BTreeMap<[u8; 16], u64>,
    /// Facts suitable for object role closure.
    pub proof_facts: MarkerProofFacts,
    /// Typed payload ID of the phase-1 authorization.
    pub authorization_payload: TypedId,
    /// Typed payload ID of the latest redaction status.
    pub latest_status_payload: TypedId,
    /// Number of witnessed authority events ordered for this proof.
    pub verified_events: usize,
}

fn require_external(valid: bool, field: &'static str) -> Result<(), RegionalStatusProofError> {
    if valid {
        Ok(())
    } else {
        Err(RegionalStatusProofError::ScopeMismatch(field))
    }
}

fn typed_payload_id(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    bytes: &[u8],
    field: &'static str,
) -> Result<TypedId, RegionalStatusProofError> {
    let digest = hasher
        .hash(alg, bytes)
        .filter(|digest| digest.len() == alg.width())
        .ok_or(RegionalStatusProofError::NotEnabled(field))?;
    Ok(TypedId { alg, digest })
}

fn decode_projection(
    input: &RegionalStatusProofInput<'_>,
    event: &RegionalStatusEvent<'_>,
) -> Result<(u64, EventType, ProjectionBody), RegionalStatusProofError> {
    let decoded = authority_event::decode(event.journal_event, input.profiles)
        .map_err(RegionalStatusProofError::Wire)?;
    if decoded.domain != input.pins.domain {
        return Err(RegionalStatusProofError::ScopeMismatch("event.domain"));
    }
    if decoded.seq >= input.pins.journal_cut_size {
        return Err(RegionalStatusProofError::Incomplete("journalCut"));
    }
    if event.prestate.journal_cut != decoded.seq {
        return Err(RegionalStatusProofError::ScopeMismatch(
            "prestate.journalCut",
        ));
    }
    if !matches!(
        decoded.event_type,
        EventType::RedactionCommitted | EventType::LegalHoldCommitted
    ) {
        return Err(RegionalStatusProofError::InvalidValue("event.type"));
    }
    let projection = match decoded.body {
        Body::Projection(projection) => projection,
        _ => return Err(RegionalStatusProofError::InvalidValue("event.body")),
    };
    if projection.journal_log != input.pins.journal_log {
        return Err(RegionalStatusProofError::ScopeMismatch("event.journalLog"));
    }
    if projection.repo != input.pins.repo {
        return Err(RegionalStatusProofError::ScopeMismatch("event.repo"));
    }
    let payload_id = typed_payload_id(
        input.hasher,
        input.pins.native_hash,
        event.subject_payload,
        "event.candidate",
    )?;
    if payload_id.digest != projection.candidate {
        return Err(RegionalStatusProofError::ScopeMismatch("event.candidate"));
    }
    Ok((decoded.seq, decoded.event_type, *projection))
}

struct ReplayedRedaction<'a> {
    payload_id: TypedId,
    record: Redaction,
    journal_event: &'a [u8],
    subject_payload: &'a [u8],
}

struct MarkerParts {
    original: TypedId,
    marker: Redacted,
    sig_alg: Vec<u8>,
    sig: Vec<u8>,
    original_jseq: u64,
    auth_jseq: u64,
    last_status_jseq: u64,
}

fn marker_parts(
    input: &RegionalStatusProofInput<'_>,
) -> Result<MarkerParts, RegionalStatusProofError> {
    let item = CapsuleItem::decode(input.type12_item).map_err(RegionalStatusProofError::Codec)?;
    let CapsuleVariant::Marker {
        marker,
        sig_alg,
        sig,
        original_jseq,
        auth_jseq,
        last_status_jseq,
    } = item.variant
    else {
        return Err(RegionalStatusProofError::Type12Carrier("rawContent"));
    };
    let decoded = Redacted::decode(&marker).map_err(RegionalStatusProofError::Codec)?;
    Ok(MarkerParts {
        original: item.original,
        marker: decoded,
        sig_alg,
        sig,
        original_jseq,
        auth_jseq,
        last_status_jseq,
    })
}

fn expected_status(
    snapshot: &pqvcs_server_ops_core::legal_hold_order::PurgeOrderSnapshot,
) -> RegionalStatusAtCut {
    if snapshot.open_hold {
        return RegionalStatusAtCut::Held;
    }
    match snapshot.phase {
        Some(1) => RegionalStatusAtCut::Logical,
        Some(2)
            if snapshot
                .copy_outcomes
                .values()
                .any(|outcome| matches!(*outcome, 3..=5)) =>
        {
            RegionalStatusAtCut::PartialUnknownOrCanceled
        }
        Some(2) => RegionalStatusAtCut::Intent,
        Some(5)
            if !snapshot.release_recheck_pending
                && snapshot.copy_outcomes.values().all(|outcome| *outcome == 2) =>
        {
            RegionalStatusAtCut::CompleteAtCut
        }
        _ => RegionalStatusAtCut::PartialUnknownOrCanceled,
    }
}

fn replay_events<'a>(
    input: &RegionalStatusProofInput<'a>,
    marker: &Redacted,
) -> Result<
    (
        LegalHoldOrderSequencer,
        BTreeMap<u64, ReplayedRedaction<'a>>,
    ),
    RegionalStatusProofError,
> {
    let mut sequencer = LegalHoldOrderSequencer::new(RegionalScope {
        domain: input.pins.domain,
        journal: input.pins.journal_log,
        repo: input.pins.repo,
        target_log: input.pins.target_log,
        region: input.pins.region.to_vec(),
    });
    let mut redactions = BTreeMap::new();
    let mut previous_seq = None;

    for event in input.events {
        let (seq, event_type, _) = decode_projection(input, event)?;
        if previous_seq.is_some_and(|previous| seq <= previous) {
            return Err(RegionalStatusProofError::MonotonicityViolation(
                "eventOrder",
            ));
        }
        previous_seq = Some(seq);
        let payload_id = typed_payload_id(
            input.hasher,
            input.pins.native_hash,
            event.subject_payload,
            "event.candidate",
        )?;

        match event_type {
            EventType::RedactionCommitted => {
                let redaction = Redaction::decode(event.subject_payload)
                    .map_err(RegionalStatusProofError::Codec)?;
                if redaction.original != marker.original
                    || redaction.original_seq != marker.original_jseq
                {
                    return Err(RegionalStatusProofError::UnusedInput(
                        "redactionEvent.target",
                    ));
                }
                sequencer
                    .apply_redaction(RedactionEvent {
                        redaction: &redaction,
                        payload_digest: &payload_id.digest,
                        prestate: event.prestate,
                        human_authorization: event.human_authorization,
                        status_evidence: event.status_evidence,
                    })
                    .map_err(RegionalStatusProofError::Ordering)?;
                redactions.insert(
                    seq,
                    ReplayedRedaction {
                        payload_id,
                        record: redaction,
                        journal_event: event.journal_event,
                        subject_payload: event.subject_payload,
                    },
                );
            }
            EventType::LegalHoldCommitted => {
                let hold = LegalHold::decode(event.subject_payload)
                    .map_err(RegionalStatusProofError::Codec)?;
                if !hold.targets.iter().any(|target| {
                    target.original == marker.original
                        && target.original_seq == marker.original_jseq
                }) {
                    return Err(RegionalStatusProofError::UnusedInput(
                        "legalHoldEvent.target",
                    ));
                }
                sequencer
                    .apply_hold(LegalHoldEvent {
                        hold: &hold,
                        acquire_record_digest: &payload_id.digest,
                        prestate: event.prestate,
                        human_authorization: event.human_authorization,
                    })
                    .map_err(RegionalStatusProofError::Ordering)?;
            }
            _ => unreachable!("decode_projection closes the event-type set"),
        }
    }

    Ok((sequencer, redactions))
}

/// Verifies a type-12 marker as a regional redaction-status proof.
///
/// The verifier never accepts a raw type-12 item here: raw bytes are a
/// different object-closure role and are not privacy status proof. Success
/// means the signed marker, original commitment, complete digest-chained
/// tombstone generation and legal-hold overlay agree through the pinned cut.
pub fn verify_regional_status_proof(
    input: &RegionalStatusProofInput<'_>,
) -> Result<VerifiedRegionalStatusProof, RegionalStatusProofError> {
    require_external(
        input.external_facts.signer_certificate_valid,
        "signerCertificate",
    )?;
    require_external(input.external_facts.marker_usage_enrolled, "markerUsage")?;
    require_external(
        input.external_facts.distinct_human_authorization,
        "distinctHumanAuthorization",
    )?;
    require_external(input.external_facts.policy_permits_redaction, "policy")?;
    require_external(input.external_facts.purpose_acl_permitted, "purposeAcl")?;
    if !input.external_facts.relevant_events_complete {
        return Err(RegionalStatusProofError::Incomplete("eventCompleteness"));
    }

    let MarkerParts {
        original: item_original,
        marker,
        sig_alg,
        sig,
        original_jseq,
        auth_jseq,
        last_status_jseq,
    } = marker_parts(input)?;
    if item_original != marker.original {
        return Err(RegionalStatusProofError::ScopeMismatch("type12.original"));
    }

    let (sequencer, redactions) = replay_events(input, &marker)?;
    let authorization = redactions
        .get(&auth_jseq)
        .ok_or(RegionalStatusProofError::Incomplete("redactionEvidence"))?;
    let latest = redactions
        .get(&last_status_jseq)
        .ok_or(RegionalStatusProofError::Incomplete("statusEvidence"))?;
    if redactions.keys().any(|seq| *seq > last_status_jseq) {
        return Err(RegionalStatusProofError::MonotonicityViolation(
            "latestStatusCut",
        ));
    }

    let snapshot = sequencer
        .snapshot(&marker.original, marker.original_jseq)
        .ok_or(RegionalStatusProofError::Incomplete("purgeState"))?;
    if snapshot.generation != marker.tombstone_generation {
        return Err(RegionalStatusProofError::ScopeMismatch(
            "tombstoneGeneration",
        ));
    }
    let status_at_cut = expected_status(&snapshot);
    if status_at_cut.marker_status() != marker.status {
        return Err(RegionalStatusProofError::ScopeMismatch("marker.status"));
    }
    let complete_at_cut = sequencer.complete_purge_permitted(
        &marker.original,
        marker.original_jseq,
        marker.tombstone_generation,
    ) && status_at_cut == RegionalStatusAtCut::CompleteAtCut;

    let marker_facts = MarkerExternalFacts {
        signer_certificate_valid: input.external_facts.signer_certificate_valid,
        marker_usage_enrolled: input.external_facts.marker_usage_enrolled,
        distinct_human_authorization: input.external_facts.distinct_human_authorization,
        policy_permits_redaction: input.external_facts.policy_permits_redaction,
        legalhold_permits_status: true,
        purge_events_replayed: true,
        purpose_acl_permitted: input.external_facts.purpose_acl_permitted,
    };
    let marker_bytes = marker.encode().map_err(RegionalStatusProofError::Codec)?;
    let marker_input = MarkerVerifierInput {
        marker: &marker_bytes,
        signature_algorithm: &sig_alg,
        signature: &sig,
        original_jseq,
        auth_jseq,
        last_status_jseq,
        profiles: input.profiles,
        pins: input.pins.clone(),
        hasher: input.hasher,
        marker_signatures: input.marker_signatures,
        external_facts: marker_facts,
        evidence: MarkerEvidence {
            original: input.original,
            authorization: Some(WitnessedPayload {
                journal_event: authorization.journal_event,
                subject_payload: authorization.subject_payload,
            }),
            latest_status: Some(WitnessedPayload {
                journal_event: latest.journal_event,
                subject_payload: latest.subject_payload,
            }),
        },
    };
    let verified =
        verify_marker_evidence(&marker_input).map_err(RegionalStatusProofError::MarkerEvidence)?;
    if verified.authorization_payload != authorization.payload_id
        || verified.latest_status_payload != latest.payload_id
    {
        return Err(RegionalStatusProofError::ScopeMismatch("payloadBinding"));
    }

    Ok(VerifiedRegionalStatusProof {
        original: marker.original.clone(),
        generation: marker.tombstone_generation,
        latest_phase: latest.record.phase,
        status_at_cut,
        complete_at_cut,
        open_hold: snapshot.open_hold,
        copy_outcomes: snapshot.copy_outcomes,
        proof_facts: verified.proof_facts,
        authorization_payload: verified.authorization_payload,
        latest_status_payload: verified.latest_status_payload,
        verified_events: input.events.len(),
    })
}
