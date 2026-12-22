//! Marker evidence verification for `redacted/v1` (task 5.15).
//!
//! A section-12 marker is proof of a redaction-state commitment only when it is
//! both a natively signed `redacted/v1` payload and accompanied by witnessed
//! evidence for the original object and the redaction journal entries it names.
//! A marker by itself, or a marker with missing evidence, is never promoted to
//! redacted proof: verification stops with [`MarkerVerifierErrorKind::Incomplete`].
//!
//! This verifier is sans-I/O and owns only the semantic evidence binding. Hashing
//! and marker signature verification are injected. Native Merkle inclusion and
//! consistency proofs are verified by `native_role_paths`; certificate lifecycle,
//! human authorization, policy, legal-hold/purge replay and purpose/ACL facts are
//! supplied by their replay owners. Success emits a [`MarkerProofFacts`] value
//! suitable for object role closure. It never claims raw-content assurance and
//! never claims global erasure.
//!
//! The original-object evidence is a type-2 repository acceptance event whose
//! projected payload is an `action/v2` record listing the marker's original ID
//! as an output. The redaction evidence items are type-5 events whose projected
//! payloads are `redaction/v1` records for the same object, generation, scope,
//! region and sequence. The exact original-header preimage is also required so
//! `originalHeader` is a witnessed commitment rather than an unbound identifier.
//! Phase-to-status ordering and replacement semantics are deliberately left to
//! the later phase-binding verifier; this task establishes the native signature
//! and witnessed-input boundary.

use std::fmt;

use crate::object_role_closure::{MarkerProofFacts, MarkerSignatureVerifier};
use crate::proof_preimage::NativeHasher;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{HashAlg, RecordError, RecordErrorKind, TypedId};
use pqvcs_server_foundation::wire::{WireError, WireErrorKind};
use pqvcs_server_identity::action_v2::{ActionV2, Expect as ActionExpect};
use pqvcs_server_identity::authority_event::{self, Body, EventType, ProjectionBody};
use pqvcs_server_ops::redacted::Redacted;
use pqvcs_server_ops::redaction::Redaction;

/// Why marker evidence verification was refused or remains incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MarkerVerifierErrorKind {
    /// The bytes do not belong to the expected nested grammar.
    UnknownRecord,
    /// A hash, signature algorithm, profile or required capability is not enabled.
    NotEnabled,
    /// Input ends inside a field.
    Truncated,
    /// Bytes remain after a complete value.
    TrailingBytes,
    /// A length, count or width is malformed or exceeds a bound.
    Malformed,
    /// A discriminant, ordering, duplicate, shape or canonical value is invalid.
    InvalidValue,
    /// A commitment, scope pin, signature or replay fact does not match.
    ScopeMismatch,
    /// A journal sequence moves backward or repeats where precedence is required.
    MonotonicityViolation,
    /// A required witness, payload or preimage is absent or outside the cut.
    Incomplete,
}

impl MarkerVerifierErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownRecord => "ERR_MARKER_VERIFIER_UNKNOWN_RECORD",
            Self::NotEnabled => "ERR_MARKER_VERIFIER_NOT_ENABLED",
            Self::Truncated => "ERR_MARKER_VERIFIER_TRUNCATED",
            Self::TrailingBytes => "ERR_MARKER_VERIFIER_TRAILING_BYTES",
            Self::Malformed => "ERR_MARKER_VERIFIER_MALFORMED",
            Self::InvalidValue => "ERR_MARKER_VERIFIER_INVALID_VALUE",
            Self::ScopeMismatch => "ERR_MARKER_VERIFIER_SCOPE_MISMATCH",
            Self::MonotonicityViolation => "ERR_MARKER_VERIFIER_MONOTONICITY",
            Self::Incomplete => "ERR_MARKER_VERIFIER_INCOMPLETE",
        }
    }
}

/// A marker-verification refusal. Byte offsets are preserved for codec failures;
/// semantic failures use offset zero and a stable field name, never payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkerVerifierError {
    /// Refusal label.
    pub kind: MarkerVerifierErrorKind,
    /// Byte offset for byte-backed failures, zero for state errors.
    pub offset: usize,
    /// Stable field or predicate name.
    pub field: &'static str,
}

impl MarkerVerifierError {
    fn new(kind: MarkerVerifierErrorKind, field: &'static str) -> Self {
        Self {
            kind,
            offset: 0,
            field,
        }
    }

    fn at(kind: MarkerVerifierErrorKind, field: &'static str, offset: usize) -> Self {
        Self {
            kind,
            offset,
            field,
        }
    }

    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for MarkerVerifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} in {} at byte {}",
            self.kind.code(),
            self.field,
            self.offset
        )
    }
}

impl std::error::Error for MarkerVerifierError {}

fn err(kind: MarkerVerifierErrorKind, field: &'static str) -> MarkerVerifierError {
    MarkerVerifierError::new(kind, field)
}

fn lift_record(error: RecordError, field: &'static str) -> MarkerVerifierError {
    let kind = match error.kind {
        RecordErrorKind::UnknownRecord => MarkerVerifierErrorKind::UnknownRecord,
        RecordErrorKind::NotEnabled => MarkerVerifierErrorKind::NotEnabled,
        RecordErrorKind::Truncated => MarkerVerifierErrorKind::Truncated,
        RecordErrorKind::TrailingBytes => MarkerVerifierErrorKind::TrailingBytes,
        RecordErrorKind::Malformed => MarkerVerifierErrorKind::Malformed,
        RecordErrorKind::InvalidValue => MarkerVerifierErrorKind::InvalidValue,
        RecordErrorKind::ScopeMismatch => MarkerVerifierErrorKind::ScopeMismatch,
        RecordErrorKind::MonotonicityViolation => MarkerVerifierErrorKind::MonotonicityViolation,
        RecordErrorKind::Incomplete => MarkerVerifierErrorKind::Incomplete,
    };
    MarkerVerifierError::at(kind, field, error.offset)
}

fn lift_wire(error: WireError, field: &'static str) -> MarkerVerifierError {
    let kind = match error.kind {
        WireErrorKind::UnknownRecord => MarkerVerifierErrorKind::UnknownRecord,
        WireErrorKind::NotEnabled => MarkerVerifierErrorKind::NotEnabled,
        WireErrorKind::Truncated => MarkerVerifierErrorKind::Truncated,
        WireErrorKind::TrailingBytes => MarkerVerifierErrorKind::TrailingBytes,
        WireErrorKind::Malformed => MarkerVerifierErrorKind::Malformed,
        WireErrorKind::InvalidValue | WireErrorKind::NonAdjacentSeal => {
            MarkerVerifierErrorKind::InvalidValue
        }
        WireErrorKind::ScopeMismatch => MarkerVerifierErrorKind::ScopeMismatch,
        WireErrorKind::MonotonicityViolation => MarkerVerifierErrorKind::MonotonicityViolation,
    };
    MarkerVerifierError::at(kind, field, error.offset)
}

/// External replay facts whose owners are outside this verifier.
///
/// Every fact must be established exactly for the evidenced use position. A
/// caller must not set these from the mere presence of a marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarkerExternalFacts {
    /// Signer certificate was valid at the evidenced use position.
    pub signer_certificate_valid: bool,
    /// Signer certificate has the redacted-marker usage bit.
    pub marker_usage_enrolled: bool,
    /// Authorization was performed by a distinct human as required by policy.
    pub distinct_human_authorization: bool,
    /// Policy permits this redaction at the marker policy epoch.
    pub policy_permits_redaction: bool,
    /// Legal-hold and purge replay permit the exact marker status through the covering cut.
    pub legalhold_permits_status: bool,
    /// Every relevant legal-hold/purge event through the covering cut was replayed.
    pub purge_events_replayed: bool,
    /// Region, purpose and ACL permit this export/import use.
    pub purpose_acl_permitted: bool,
}

impl MarkerExternalFacts {
    /// All external replay predicates hold.
    pub const PERMITTED: Self = Self {
        signer_certificate_valid: true,
        marker_usage_enrolled: true,
        distinct_human_authorization: true,
        policy_permits_redaction: true,
        legalhold_permits_status: true,
        purge_events_replayed: true,
        purpose_acl_permitted: true,
    };
}

/// Scope and cut pins for marker evidence verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkerVerifierPins<'a> {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Authority journal log.
    pub journal_log: [u8; 16],
    /// Repository whose acceptance event committed the original object.
    pub repo: [u8; 16],
    /// Target repository/artifact log named in the marker scope.
    pub target_log: [u8; 16],
    /// Native hash of the pinned journal and target log.
    pub native_hash: HashAlg,
    /// Exact regional tag.
    pub region: &'a [u8],
    /// Verified authority-journal cut size; all named positions must be below it.
    pub journal_cut_size: u64,
}

/// Exact journal leaf and projected subject payload for one witnessed event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessedPayload<'a> {
    /// Exact authority-event payload that is the journal Merkle leaf.
    pub journal_event: &'a [u8],
    /// Exact projected subject payload committed by the event.
    pub subject_payload: &'a [u8],
}

/// Witnessed original-object evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OriginalCommitmentEvidence<'a> {
    /// Type-2 repository acceptance event and its `action/v2` subject payload.
    pub witnessed: WitnessedPayload<'a>,
    /// Exact preimage of the marker's `originalHeader` typed ID, when supplied.
    pub original_header_preimage: Option<&'a [u8]>,
}

/// Evidence bundle required for redacted-marker proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MarkerEvidence<'a> {
    /// Original immutable commitment evidence at the outer `originalJSeq`.
    pub original: Option<OriginalCommitmentEvidence<'a>>,
    /// Redaction authorization evidence at the outer `authJSeq`.
    pub authorization: Option<WitnessedPayload<'a>>,
    /// Latest redaction status evidence at the outer `lastStatusJSeq`.
    pub latest_status: Option<WitnessedPayload<'a>>,
}

/// Input to marker evidence verification.
pub struct MarkerVerifierInput<'a> {
    /// Exact `redacted/v1` payload bytes.
    pub marker: &'a [u8],
    /// Detached signature algorithm bytes; must equal the marker signed header.
    pub signature_algorithm: &'a [u8],
    /// Detached signature bytes over the exact marker payload.
    pub signature: &'a [u8],
    /// Outer sequence of the original immutable commitment.
    pub original_jseq: u64,
    /// Outer sequence of the redaction authorization evidence.
    pub auth_jseq: u64,
    /// Outer sequence of the latest status transition evidence.
    pub last_status_jseq: u64,
    /// Profiles active for signed payload headers.
    pub profiles: &'a ProfileSet,
    /// External scope and cut pins.
    pub pins: MarkerVerifierPins<'a>,
    /// Native hash implementation boundary.
    pub hasher: &'a dyn NativeHasher,
    /// Detached marker signature verification boundary.
    pub marker_signatures: &'a dyn MarkerSignatureVerifier,
    /// External replay and authorization facts.
    pub external_facts: MarkerExternalFacts,
    /// Witnessed evidence bundle.
    pub evidence: MarkerEvidence<'a>,
}

impl fmt::Debug for MarkerVerifierInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MarkerVerifierInput")
            .field("marker_len", &self.marker.len())
            .field("signature_algorithm", &self.signature_algorithm)
            .field("signature_len", &self.signature.len())
            .field("original_jseq", &self.original_jseq)
            .field("auth_jseq", &self.auth_jseq)
            .field("last_status_jseq", &self.last_status_jseq)
            .field("profiles", &self.profiles)
            .field("pins", &self.pins)
            .field("external_facts", &self.external_facts)
            .field("evidence_present", &self.evidence_present())
            .finish_non_exhaustive()
    }
}

impl MarkerVerifierInput<'_> {
    fn evidence_present(&self) -> (bool, bool, bool) {
        (
            self.evidence.original.is_some(),
            self.evidence.authorization.is_some(),
            self.evidence.latest_status.is_some(),
        )
    }
}

/// A verified marker and the exact facts object role closure may consume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMarkerEvidence {
    /// Decoded marker payload.
    pub marker: Redacted,
    /// Facts proven by this verifier plus the explicitly injected owner facts.
    pub proof_facts: MarkerProofFacts,
    /// Typed payload ID of the original `action/v2` subject.
    pub original_action_payload: TypedId,
    /// Typed payload ID of the authorization `redaction/v1` subject.
    pub authorization_payload: TypedId,
    /// Typed payload ID of the latest-status `redaction/v1` subject.
    pub latest_status_payload: TypedId,
}

fn require(condition: bool, field: &'static str) -> Result<(), MarkerVerifierError> {
    if condition {
        Ok(())
    } else {
        Err(err(MarkerVerifierErrorKind::ScopeMismatch, field))
    }
}

fn require_id(
    actual: &TypedId,
    expected: &TypedId,
    field: &'static str,
) -> Result<(), MarkerVerifierError> {
    require(actual == expected, field)
}

fn typed_payload_id(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    bytes: &[u8],
    field: &'static str,
) -> Result<TypedId, MarkerVerifierError> {
    let digest = hasher
        .hash(alg, bytes)
        .filter(|digest| digest.len() == alg.width())
        .ok_or_else(|| err(MarkerVerifierErrorKind::NotEnabled, field))?;
    Ok(TypedId { alg, digest })
}

fn check_native_id(
    id: &TypedId,
    native: HashAlg,
    field: &'static str,
) -> Result<(), MarkerVerifierError> {
    if id.alg != native || id.digest.len() != native.width() {
        return Err(err(MarkerVerifierErrorKind::ScopeMismatch, field));
    }
    Ok(())
}

fn projection_event(
    bytes: &[u8],
    profiles: &ProfileSet,
    expected_type: EventType,
    expected_seq: u64,
    pins: &MarkerVerifierPins<'_>,
    field: &'static str,
) -> Result<ProjectionBody, MarkerVerifierError> {
    let event =
        authority_event::decode(bytes, profiles).map_err(|error| lift_wire(error, field))?;
    if event.event_type != expected_type {
        return Err(err(MarkerVerifierErrorKind::InvalidValue, field));
    }
    require(event.domain == pins.domain, "event.domain")?;
    require(event.seq == expected_seq, "event.seq")?;
    match event.body {
        Body::Projection(projection) => {
            require(
                projection.journal_log == pins.journal_log,
                "event.journalLog",
            )?;
            require(projection.repo == pins.repo, "event.repo")?;
            require(
                projection.candidate.len() == pins.native_hash.width(),
                "event.candidate",
            )?;
            Ok(*projection)
        }
        _ => Err(err(MarkerVerifierErrorKind::InvalidValue, field)),
    }
}

fn projected_payload_id(
    input: &MarkerVerifierInput<'_>,
    projection: &ProjectionBody,
    payload: &[u8],
    field: &'static str,
) -> Result<TypedId, MarkerVerifierError> {
    let id = typed_payload_id(input.hasher, input.pins.native_hash, payload, field)?;
    require(id.digest == projection.candidate, "event.candidate")?;
    Ok(id)
}

fn bind_redaction_scope(
    redaction: &Redaction,
    marker: &Redacted,
    pins: &MarkerVerifierPins<'_>,
    prefix: &'static str,
) -> Result<(), MarkerVerifierError> {
    require(redaction.ctx.domain == pins.domain, "redaction.domain")?;
    require(
        redaction.ctx.journal == pins.journal_log,
        "redaction.journal",
    )?;
    require(redaction.ctx.repo == Some(pins.repo), "redaction.repo")?;
    require(
        redaction.ctx.target_log == pins.target_log,
        "redaction.targetLog",
    )?;
    require(
        redaction.ctx.policy_epoch == marker.ctx.policy_epoch,
        "redaction.policyEpoch",
    )?;
    require_id(&redaction.original, &marker.original, "redaction.original")?;
    require(
        redaction.original_seq == marker.original_jseq,
        "redaction.originalSeq",
    )?;
    require(
        redaction.generation == marker.tombstone_generation,
        "redaction.generation",
    )?;
    require(redaction.region == marker.region, "redaction.region")?;
    require(redaction.region.as_slice() == pins.region, prefix)?;
    Ok(())
}

fn verify_original(
    input: &MarkerVerifierInput<'_>,
    marker: &Redacted,
    evidence: OriginalCommitmentEvidence<'_>,
) -> Result<TypedId, MarkerVerifierError> {
    let projection = projection_event(
        evidence.witnessed.journal_event,
        input.profiles,
        EventType::RepoAccepted,
        input.original_jseq,
        &input.pins,
        "originalEvidence.event",
    )?;
    let payload_id = projected_payload_id(
        input,
        &projection,
        evidence.witnessed.subject_payload,
        "originalEvidence.payload",
    )?;
    let expect = ActionExpect {
        domain: input.pins.domain,
        repo_log: input.pins.target_log,
        repo_id: input.pins.repo,
        native: input.pins.native_hash,
    };
    let action = ActionV2::decode(evidence.witnessed.subject_payload, &expect)
        .map_err(|error| lift_record(error, "originalEvidence.action"))?;
    action
        .admit(input.profiles)
        .map_err(|error| lift_record(error, "originalEvidence.action.profile"))?;
    require(
        action.outputs.iter().any(|id| id == &marker.original),
        "originalCommitment",
    )?;
    let header_preimage = evidence
        .original_header_preimage
        .ok_or_else(|| err(MarkerVerifierErrorKind::Incomplete, "originalHeader"))?;
    if header_preimage.is_empty() {
        return Err(err(MarkerVerifierErrorKind::InvalidValue, "originalHeader"));
    }
    let header_id = typed_payload_id(
        input.hasher,
        marker.original_header.alg,
        header_preimage,
        "originalHeader",
    )?;
    require_id(&header_id, &marker.original_header, "originalHeader")?;
    Ok(payload_id)
}

fn verify_redaction_payload(
    input: &MarkerVerifierInput<'_>,
    marker: &Redacted,
    evidence: WitnessedPayload<'_>,
    expected_seq: u64,
    event_field: &'static str,
    payload_field: &'static str,
) -> Result<(Redaction, TypedId), MarkerVerifierError> {
    let projection = projection_event(
        evidence.journal_event,
        input.profiles,
        EventType::RedactionCommitted,
        expected_seq,
        &input.pins,
        event_field,
    )?;
    let payload_id =
        projected_payload_id(input, &projection, evidence.subject_payload, payload_field)?;
    let redaction = Redaction::decode(evidence.subject_payload)
        .map_err(|error| lift_record(error, payload_field))?;
    redaction
        .header
        .admit(input.profiles)
        .map_err(|error| lift_record(error, payload_field))?;
    bind_redaction_scope(&redaction, marker, &input.pins, payload_field)?;
    Ok((redaction, payload_id))
}

fn require_external(facts: MarkerExternalFacts) -> Result<(), MarkerVerifierError> {
    require(facts.signer_certificate_valid, "signerCertificate")?;
    require(facts.marker_usage_enrolled, "markerUsage")?;
    require(
        facts.distinct_human_authorization,
        "distinctHumanAuthorization",
    )?;
    require(facts.policy_permits_redaction, "policy")?;
    require(facts.legalhold_permits_status, "legalhold")?;
    require(facts.purge_events_replayed, "purgeReplay")?;
    require(facts.purpose_acl_permitted, "purposeAcl")?;
    Ok(())
}

/// Verifies a native signed `redacted/v1` marker and its witnessed evidence.
///
/// Missing evidence is [`MarkerVerifierErrorKind::Incomplete`], not a partially
/// verified proof. On success, `original_commitment_witnessed` is set because
/// the original acceptance evidence was decoded, hashed and bound here. The
/// remaining booleans in [`MarkerProofFacts`] reflect the explicitly injected
/// owner facts and are checked before success.
pub fn verify_marker_evidence(
    input: &MarkerVerifierInput<'_>,
) -> Result<VerifiedMarkerEvidence, MarkerVerifierError> {
    if input.original_jseq >= input.auth_jseq || input.auth_jseq > input.last_status_jseq {
        return Err(err(
            MarkerVerifierErrorKind::MonotonicityViolation,
            "evidenceOrder",
        ));
    }
    if input.last_status_jseq >= input.pins.journal_cut_size {
        return Err(err(MarkerVerifierErrorKind::Incomplete, "journalCut"));
    }

    let marker = Redacted::decode(input.marker).map_err(|error| lift_record(error, "marker"))?;
    marker
        .header
        .admit(input.profiles)
        .map_err(|error| lift_record(error, "marker.profile"))?;
    require(marker.ctx.domain == input.pins.domain, "marker.domain")?;
    require(
        marker.ctx.journal == input.pins.journal_log,
        "marker.journal",
    )?;
    require(marker.ctx.repo == Some(input.pins.repo), "marker.repo")?;
    require(
        marker.ctx.target_log == input.pins.target_log,
        "marker.targetLog",
    )?;
    require(marker.region.as_slice() == input.pins.region, "region")?;
    require(
        input.signature_algorithm == marker.header.algorithm.as_slice(),
        "sigAlg",
    )?;
    require(
        marker.original_jseq == input.original_jseq,
        "marker.originalJseq",
    )?;
    check_native_id(&marker.original, input.pins.native_hash, "marker.original")?;
    check_native_id(
        &marker.original_header,
        input.pins.native_hash,
        "marker.originalHeader",
    )?;
    check_native_id(
        &marker.redaction_authorization,
        input.pins.native_hash,
        "marker.redactionAuthorization",
    )?;

    let original_evidence = input
        .evidence
        .original
        .ok_or_else(|| err(MarkerVerifierErrorKind::Incomplete, "originalEvidence"))?;
    let authorization_evidence = input
        .evidence
        .authorization
        .ok_or_else(|| err(MarkerVerifierErrorKind::Incomplete, "redactionEvidence"))?;
    let status_evidence = input
        .evidence
        .latest_status
        .ok_or_else(|| err(MarkerVerifierErrorKind::Incomplete, "statusEvidence"))?;

    let original_action_payload = verify_original(input, &marker, original_evidence)?;
    let (authorization, authorization_payload) = verify_redaction_payload(
        input,
        &marker,
        authorization_evidence,
        input.auth_jseq,
        "redactionEvidence.event",
        "redactionEvidence.payload",
    )?;
    require_id(
        &authorization_payload,
        &marker.redaction_authorization,
        "redactionAuthorization",
    )?;
    if authorization.phase != 1 {
        return Err(err(
            MarkerVerifierErrorKind::InvalidValue,
            "authorization.phase",
        ));
    }
    if authorization.generation == 1 {
        require(
            authorization.prev_status_digest.is_empty(),
            "authorization.prev",
        )?;
    } else {
        require(
            !authorization.prev_status_digest.is_empty(),
            "authorization.prev",
        )?;
    }
    require(
        authorization.auth_digest_ref.is_empty(),
        "authorization.authRef",
    )?;

    let (latest_status, latest_status_payload) = verify_redaction_payload(
        input,
        &marker,
        status_evidence,
        input.last_status_jseq,
        "statusEvidence.event",
        "statusEvidence.payload",
    )?;
    require(
        latest_status.reason == marker.reason_code,
        "statusEvidence.reason",
    )?;
    if input.auth_jseq == input.last_status_jseq {
        require(
            latest_status_payload == authorization_payload,
            "statusEvidence.payload",
        )?;
    } else if latest_status.phase == 1 {
        return Err(err(
            MarkerVerifierErrorKind::InvalidValue,
            "statusEvidence.phase",
        ));
    }

    require_external(input.external_facts)?;

    match input.marker_signatures.verify_marker_signature(
        &marker,
        input.marker,
        input.signature_algorithm,
        input.signature,
    ) {
        None => return Err(err(MarkerVerifierErrorKind::NotEnabled, "sigAlg")),
        Some(false) => return Err(err(MarkerVerifierErrorKind::ScopeMismatch, "sig")),
        Some(true) => {}
    }

    let proof_facts = MarkerProofFacts {
        original: marker.original.clone(),
        original_jseq: input.original_jseq,
        original_header: marker.original_header.clone(),
        redaction_authorization: marker.redaction_authorization.clone(),
        tombstone_generation: marker.tombstone_generation,
        status: marker.status,
        reason_code: marker.reason_code,
        policy_epoch: marker.ctx.policy_epoch,
        signer_key_ids: marker.header.key_ids.clone(),
        auth_jseq: input.auth_jseq,
        last_status_jseq: input.last_status_jseq,
        signer_certificate_valid: input.external_facts.signer_certificate_valid,
        marker_usage_enrolled: input.external_facts.marker_usage_enrolled,
        original_commitment_witnessed: true,
        distinct_human_authorization: input.external_facts.distinct_human_authorization,
        policy_permits_redaction: input.external_facts.policy_permits_redaction,
        legalhold_permits_status: input.external_facts.legalhold_permits_status,
        purge_events_replayed: input.external_facts.purge_events_replayed,
        purpose_acl_permitted: input.external_facts.purpose_acl_permitted,
    };

    Ok(VerifiedMarkerEvidence {
        marker,
        proof_facts,
        original_action_payload,
        authorization_payload,
        latest_status_payload,
    })
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property V-RED-01..07/AT-C03: a redacted marker
    // is proof only with a native signature and exact witnessed original and
    // redaction evidence; missing evidence is incomplete, never proof.
    use super::*;
    use aws_lc_rs::digest::{digest, SHA384, SHA512};
    use pqvcs_server_foundation::config::Profile;
    use pqvcs_server_foundation::rec_codec::{Ctx, SignedHeader};
    use pqvcs_wire_test_support::rec_codec as e;

    const DOMAIN: [u8; 16] = [1; 16];
    const JOURNAL_LOG: [u8; 16] = [2; 16];
    const REPO: [u8; 16] = [3; 16];
    const TARGET_LOG: [u8; 16] = [4; 16];
    const REGION: &[u8] = b"eu-west-1";
    const POLICY_EPOCH: u64 = 3;
    const ORIGINAL_JSEQ: u64 = 10;
    const AUTH_JSEQ: u64 = 20;
    const LAST_STATUS_JSEQ: u64 = 30;
    const JOURNAL_CUT: u64 = 64;
    const GENERATION: u64 = 1;
    const STATUS: u64 = 4;
    const REASON: u64 = 1;
    const SIG_ALG: &[u8] = b"ML-DSA-87";
    const VALID_SIG: &[u8] = b"valid-marker-signature";
    const ORIGINAL_PREIMAGE: &[u8] = b"original object commitment preimage";
    const HEADER_PREIMAGE: &[u8] = b"original object header preimage";

    fn native_hash(alg: HashAlg, bytes: &[u8]) -> Vec<u8> {
        match alg {
            HashAlg::Sha384 => digest(&SHA384, bytes).as_ref().to_vec(),
            HashAlg::Sha512 => digest(&SHA512, bytes).as_ref().to_vec(),
        }
    }

    #[derive(Debug)]
    struct TestHasher;

    impl NativeHasher for TestHasher {
        fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
            Some(native_hash(alg, bytes))
        }
    }

    #[derive(Debug)]
    struct NoHasher;

    impl NativeHasher for NoHasher {
        fn hash(&self, _alg: HashAlg, _bytes: &[u8]) -> Option<Vec<u8>> {
            None
        }
    }

    #[derive(Debug)]
    struct AcceptSignatures;

    impl MarkerSignatureVerifier for AcceptSignatures {
        fn verify_marker_signature(
            &self,
            marker: &Redacted,
            payload: &[u8],
            algorithm: &[u8],
            signature: &[u8],
        ) -> Option<bool> {
            Some(
                algorithm == SIG_ALG
                    && signature == VALID_SIG
                    && payload == marker.encode().unwrap().as_slice(),
            )
        }
    }

    #[derive(Debug)]
    struct RejectSignatures;

    impl MarkerSignatureVerifier for RejectSignatures {
        fn verify_marker_signature(
            &self,
            _marker: &Redacted,
            _payload: &[u8],
            _algorithm: &[u8],
            _signature: &[u8],
        ) -> Option<bool> {
            Some(false)
        }
    }

    static HASHER: TestHasher = TestHasher;
    static NO_HASHER: NoHasher = NoHasher;
    static ACCEPT: AcceptSignatures = AcceptSignatures;
    static REJECT: RejectSignatures = RejectSignatures;

    fn typed_id(bytes: &[u8]) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: native_hash(HashAlg::Sha384, bytes),
        }
    }

    fn strict_header() -> SignedHeader {
        SignedHeader {
            profile: Profile::Strict,
            algorithm: SIG_ALG.to_vec(),
            key_ids: vec![[0x4e; 48]],
            profile_offset: 0,
        }
    }

    fn ctx() -> Ctx {
        Ctx {
            domain: DOMAIN,
            journal: JOURNAL_LOG,
            repo: Some(REPO),
            target_log: TARGET_LOG,
            policy_epoch: POLICY_EPOCH,
        }
    }

    fn action_payload(original: &TypedId) -> Vec<u8> {
        ActionV2 {
            signed_header: strict_header(),
            domain: DOMAIN,
            repo_log: TARGET_LOG,
            action_type: 1,
            actor_key: [9; 48],
            device_or_workload: b"device".to_vec(),
            delegation: Vec::new(),
            run: Vec::new(),
            scope: pqvcs_server_identity::action_v2::Scope {
                repo_id: REPO,
                paths: Vec::new(),
            },
            base_index: 0,
            base_entry: Vec::new(),
            inputs: Vec::new(),
            outputs: vec![original.clone()],
            intent: None,
            client_time: 99,
        }
        .encode()
        .unwrap()
    }

    fn redaction_payload_with_generation(
        original: &TypedId,
        generation: u64,
        phase: u64,
        reason: u64,
        region: &[u8],
        prev_status_digest: Vec<u8>,
        auth_digest_ref: Vec<u8>,
    ) -> Vec<u8> {
        Redaction {
            header: strict_header(),
            ctx: ctx(),
            original: original.clone(),
            original_seq: ORIGINAL_JSEQ,
            generation,
            phase,
            reason,
            region: region.to_vec(),
            prev_status_digest,
            auth_digest_ref,
            observed_cut: JOURNAL_CUT,
            copy_rows: Vec::new(),
            phase_offset: 0,
        }
        .encode()
        .unwrap()
    }

    fn redaction_payload(
        original: &TypedId,
        phase: u64,
        reason: u64,
        region: &[u8],
        prev_status_digest: Vec<u8>,
        auth_digest_ref: Vec<u8>,
    ) -> Vec<u8> {
        redaction_payload_with_generation(
            original,
            GENERATION,
            phase,
            reason,
            region,
            prev_status_digest,
            auth_digest_ref,
        )
    }

    fn marker_payload(
        original: &TypedId,
        original_header: &TypedId,
        authorization: &TypedId,
    ) -> Vec<u8> {
        Redacted {
            header: strict_header(),
            ctx: ctx(),
            original: original.clone(),
            original_jseq: ORIGINAL_JSEQ,
            original_header: original_header.clone(),
            redaction_authorization: authorization.clone(),
            tombstone_generation: GENERATION,
            status: STATUS,
            reason_code: REASON,
            region: REGION.to_vec(),
            signer_key_offset: 0,
            original_alg_offset: 0,
        }
        .encode()
        .unwrap()
    }

    fn projection_event(event_type: EventType, seq: u64, subject_payload: &[u8]) -> Vec<u8> {
        let candidate = native_hash(HashAlg::Sha384, subject_payload);
        let zero = [0u8; 48];
        let (expected_head, new_head) = if event_type == EventType::RepoAccepted {
            ([0x71; 48], [0x72; 48])
        } else {
            (zero, zero)
        };
        [
            authority_event::TAG.to_vec(),
            e::u(event_type as u64),
            e::b(&DOMAIN),
            e::u(seq),
            e::b(&[0x70; 48]),
            e::b(&JOURNAL_LOG),
            e::b(&[0x52; 16]),
            e::b(&[0x53; 48]),
            e::b(&candidate),
            e::b(&REPO),
            e::b(&expected_head),
            e::b(&new_head),
            e::u(7),
            e::b(&[0x54; 48]),
            e::u(9),
            e::b(&[0x55; 48]),
            e::b(&[0x56; 48]),
            e::b(&[0x57; 48]),
            e::b(&[0x58; 48]),
            e::b(&[0x59; 48]),
            e::b(&[0x5a; 48]),
            e::u(1234),
        ]
        .concat()
    }

    struct Fixture {
        original: TypedId,
        original_header: TypedId,
        authorization_id: TypedId,
        action_payload: Vec<u8>,
        original_event: Vec<u8>,
        authorization_payload: Vec<u8>,
        authorization_event: Vec<u8>,
        status_payload: Vec<u8>,
        status_event: Vec<u8>,
        marker_payload: Vec<u8>,
    }

    impl Fixture {
        fn new() -> Self {
            let original = typed_id(ORIGINAL_PREIMAGE);
            let original_header = typed_id(HEADER_PREIMAGE);
            let action_payload = action_payload(&original);
            let original_event =
                projection_event(EventType::RepoAccepted, ORIGINAL_JSEQ, &action_payload);
            let authorization_payload =
                redaction_payload(&original, 1, REASON, REGION, Vec::new(), Vec::new());
            let authorization_id = typed_id(&authorization_payload);
            let authorization_event = projection_event(
                EventType::RedactionCommitted,
                AUTH_JSEQ,
                &authorization_payload,
            );
            let auth_digest = native_hash(HashAlg::Sha384, &authorization_payload);
            let status_payload = redaction_payload(
                &original,
                3,
                REASON,
                REGION,
                auth_digest.clone(),
                auth_digest,
            );
            let status_event = projection_event(
                EventType::RedactionCommitted,
                LAST_STATUS_JSEQ,
                &status_payload,
            );
            let marker_payload = marker_payload(&original, &original_header, &authorization_id);
            Self {
                original,
                original_header,
                authorization_id,
                action_payload,
                original_event,
                authorization_payload,
                authorization_event,
                status_payload,
                status_event,
                marker_payload,
            }
        }

        fn evidence(&self) -> MarkerEvidence<'_> {
            MarkerEvidence {
                original: Some(OriginalCommitmentEvidence {
                    witnessed: WitnessedPayload {
                        journal_event: &self.original_event,
                        subject_payload: &self.action_payload,
                    },
                    original_header_preimage: Some(HEADER_PREIMAGE),
                }),
                authorization: Some(WitnessedPayload {
                    journal_event: &self.authorization_event,
                    subject_payload: &self.authorization_payload,
                }),
                latest_status: Some(WitnessedPayload {
                    journal_event: &self.status_event,
                    subject_payload: &self.status_payload,
                }),
            }
        }

        fn input<'a>(&'a self, profiles: &'a ProfileSet) -> MarkerVerifierInput<'a> {
            MarkerVerifierInput {
                marker: &self.marker_payload,
                signature_algorithm: SIG_ALG,
                signature: VALID_SIG,
                original_jseq: ORIGINAL_JSEQ,
                auth_jseq: AUTH_JSEQ,
                last_status_jseq: LAST_STATUS_JSEQ,
                profiles,
                pins: MarkerVerifierPins {
                    domain: DOMAIN,
                    journal_log: JOURNAL_LOG,
                    repo: REPO,
                    target_log: TARGET_LOG,
                    native_hash: HashAlg::Sha384,
                    region: REGION,
                    journal_cut_size: JOURNAL_CUT,
                },
                hasher: &HASHER,
                marker_signatures: &ACCEPT,
                external_facts: MarkerExternalFacts::PERMITTED,
                evidence: self.evidence(),
            }
        }
    }

    fn refusal(
        result: Result<VerifiedMarkerEvidence, MarkerVerifierError>,
        kind: MarkerVerifierErrorKind,
        field: &'static str,
    ) {
        let error = result.expect_err("verification must refuse");
        assert_eq!(error.kind, kind);
        assert_eq!(error.field, field);
    }

    #[test]
    fn v_red_01_native_signed_marker_with_witnessed_evidence_verifies() {
        let fixture = Fixture::new();
        let profiles = ProfileSet::all();
        let verified = verify_marker_evidence(&fixture.input(&profiles)).unwrap();

        assert_eq!(verified.marker.original, fixture.original);
        assert_eq!(verified.authorization_payload, fixture.authorization_id);
        assert!(verified.proof_facts.original_commitment_witnessed);
        assert_eq!(verified.proof_facts.original_jseq, ORIGINAL_JSEQ);
        assert_eq!(verified.proof_facts.auth_jseq, AUTH_JSEQ);
        assert_eq!(verified.proof_facts.last_status_jseq, LAST_STATUS_JSEQ);
        assert_eq!(verified.proof_facts.signer_key_ids, vec![[0x4e; 48]]);
    }

    #[test]
    fn v_red_02_missing_input_is_incomplete_not_redacted_proof() {
        let fixture = Fixture::new();
        let profiles = ProfileSet::all();

        for (clear, field) in [
            (0u8, "originalEvidence"),
            (1u8, "redactionEvidence"),
            (2u8, "statusEvidence"),
        ] {
            let mut input = fixture.input(&profiles);
            match clear {
                0 => input.evidence.original = None,
                1 => input.evidence.authorization = None,
                _ => input.evidence.latest_status = None,
            }
            refusal(
                verify_marker_evidence(&input),
                MarkerVerifierErrorKind::Incomplete,
                field,
            );
        }

        let mut missing_header = fixture.input(&profiles);
        if let Some(original) = missing_header.evidence.original.as_mut() {
            original.original_header_preimage = None;
        }
        refusal(
            verify_marker_evidence(&missing_header),
            MarkerVerifierErrorKind::Incomplete,
            "originalHeader",
        );

        let mut short_cut = fixture.input(&profiles);
        short_cut.pins.journal_cut_size = LAST_STATUS_JSEQ;
        refusal(
            verify_marker_evidence(&short_cut),
            MarkerVerifierErrorKind::Incomplete,
            "journalCut",
        );
    }

    #[test]
    fn v_red_03_native_signature_profile_and_usage_are_required() {
        let fixture = Fixture::new();
        let profiles = ProfileSet::all();

        let mut wrong_algorithm = fixture.input(&profiles);
        wrong_algorithm.signature_algorithm = b"ML-DSA-44";
        refusal(
            verify_marker_evidence(&wrong_algorithm),
            MarkerVerifierErrorKind::ScopeMismatch,
            "sigAlg",
        );

        let mut bad_signature = fixture.input(&profiles);
        bad_signature.signature = b"not-the-valid-signature";
        refusal(
            verify_marker_evidence(&bad_signature),
            MarkerVerifierErrorKind::ScopeMismatch,
            "sig",
        );

        let mut rejecting = fixture.input(&profiles);
        rejecting.marker_signatures = &REJECT;
        refusal(
            verify_marker_evidence(&rejecting),
            MarkerVerifierErrorKind::ScopeMismatch,
            "sig",
        );

        for (mutate, field) in [
            (0u8, "signerCertificate"),
            (1u8, "markerUsage"),
            (2u8, "distinctHumanAuthorization"),
        ] {
            let mut input = fixture.input(&profiles);
            match mutate {
                0 => input.external_facts.signer_certificate_valid = false,
                1 => input.external_facts.marker_usage_enrolled = false,
                _ => input.external_facts.distinct_human_authorization = false,
            }
            refusal(
                verify_marker_evidence(&input),
                MarkerVerifierErrorKind::ScopeMismatch,
                field,
            );
        }

        let strict_only = ProfileSet::singleton(Profile::Default);
        refusal(
            verify_marker_evidence(&fixture.input(&strict_only)),
            MarkerVerifierErrorKind::NotEnabled,
            "marker.profile",
        );
    }

    #[test]
    fn v_red_04_original_evidence_mutants_fail_exactly() {
        let fixture = Fixture::new();
        let profiles = ProfileSet::all();

        let mut wrong_type = fixture.input(&profiles);
        if let Some(original) = wrong_type.evidence.original.as_mut() {
            original.witnessed.journal_event = &fixture.authorization_event;
        }
        refusal(
            verify_marker_evidence(&wrong_type),
            MarkerVerifierErrorKind::InvalidValue,
            "originalEvidence.event",
        );

        let wrong_seq_event = projection_event(
            EventType::RepoAccepted,
            ORIGINAL_JSEQ + 1,
            &fixture.action_payload,
        );
        let mut wrong_seq = fixture.input(&profiles);
        wrong_seq.evidence.original = Some(OriginalCommitmentEvidence {
            witnessed: WitnessedPayload {
                journal_event: &wrong_seq_event,
                subject_payload: &fixture.action_payload,
            },
            original_header_preimage: Some(HEADER_PREIMAGE),
        });
        refusal(
            verify_marker_evidence(&wrong_seq),
            MarkerVerifierErrorKind::ScopeMismatch,
            "event.seq",
        );

        let mut changed_action = fixture.action_payload.clone();
        let last = changed_action.len() - 1;
        changed_action[last] ^= 1;
        let mut wrong_candidate = fixture.input(&profiles);
        wrong_candidate.evidence.original = Some(OriginalCommitmentEvidence {
            witnessed: WitnessedPayload {
                journal_event: &fixture.original_event,
                subject_payload: &changed_action,
            },
            original_header_preimage: Some(HEADER_PREIMAGE),
        });
        refusal(
            verify_marker_evidence(&wrong_candidate),
            MarkerVerifierErrorKind::ScopeMismatch,
            "event.candidate",
        );

        let foreign_output = typed_id(b"not the original object");
        let foreign_action = action_payload(&foreign_output);
        let foreign_event =
            projection_event(EventType::RepoAccepted, ORIGINAL_JSEQ, &foreign_action);
        let mut wrong_output = fixture.input(&profiles);
        wrong_output.evidence.original = Some(OriginalCommitmentEvidence {
            witnessed: WitnessedPayload {
                journal_event: &foreign_event,
                subject_payload: &foreign_action,
            },
            original_header_preimage: Some(HEADER_PREIMAGE),
        });
        refusal(
            verify_marker_evidence(&wrong_output),
            MarkerVerifierErrorKind::ScopeMismatch,
            "originalCommitment",
        );

        let mut wrong_header = fixture.input(&profiles);
        wrong_header.evidence.original = Some(OriginalCommitmentEvidence {
            witnessed: WitnessedPayload {
                journal_event: &fixture.original_event,
                subject_payload: &fixture.action_payload,
            },
            original_header_preimage: Some(b"different header preimage"),
        });
        refusal(
            verify_marker_evidence(&wrong_header),
            MarkerVerifierErrorKind::ScopeMismatch,
            "originalHeader",
        );
    }

    #[test]
    fn v_red_05_redaction_authorization_mutants_fail_exactly() {
        let fixture = Fixture::new();
        let profiles = ProfileSet::all();

        let wrong_generation_payload = redaction_payload_with_generation(
            &fixture.original,
            GENERATION + 1,
            1,
            REASON,
            REGION,
            Vec::new(),
            Vec::new(),
        );
        let wrong_generation_event = projection_event(
            EventType::RedactionCommitted,
            AUTH_JSEQ,
            &wrong_generation_payload,
        );
        let mut wrong_generation = fixture.input(&profiles);
        wrong_generation.evidence.authorization = Some(WitnessedPayload {
            journal_event: &wrong_generation_event,
            subject_payload: &wrong_generation_payload,
        });
        refusal(
            verify_marker_evidence(&wrong_generation),
            MarkerVerifierErrorKind::ScopeMismatch,
            "redaction.generation",
        );

        let phase2 = redaction_payload(
            &fixture.original,
            2,
            REASON,
            REGION,
            vec![0x61; 48],
            vec![0x62; 48],
        );
        let phase2_event = projection_event(EventType::RedactionCommitted, AUTH_JSEQ, &phase2);
        let phase2_id = typed_id(&phase2);
        let phase2_marker_payload =
            marker_payload(&fixture.original, &fixture.original_header, &phase2_id);
        let mut wrong_phase = fixture.input(&profiles);
        wrong_phase.marker = &phase2_marker_payload;
        wrong_phase.evidence.authorization = Some(WitnessedPayload {
            journal_event: &phase2_event,
            subject_payload: &phase2,
        });
        refusal(
            verify_marker_evidence(&wrong_phase),
            MarkerVerifierErrorKind::InvalidValue,
            "authorization.phase",
        );

        let wrong_seq_event = projection_event(
            EventType::RedactionCommitted,
            AUTH_JSEQ + 1,
            &fixture.authorization_payload,
        );
        let mut wrong_seq = fixture.input(&profiles);
        wrong_seq.evidence.authorization = Some(WitnessedPayload {
            journal_event: &wrong_seq_event,
            subject_payload: &fixture.authorization_payload,
        });
        refusal(
            verify_marker_evidence(&wrong_seq),
            MarkerVerifierErrorKind::ScopeMismatch,
            "event.seq",
        );

        let unrelated_authorization = typed_id(b"unrelated authorization payload");
        let wrong_marker_payload = marker_payload(
            &fixture.original,
            &fixture.original_header,
            &unrelated_authorization,
        );
        let mut wrong_marker = fixture.input(&profiles);
        wrong_marker.marker = &wrong_marker_payload;
        refusal(
            verify_marker_evidence(&wrong_marker),
            MarkerVerifierErrorKind::ScopeMismatch,
            "redactionAuthorization",
        );
    }

    #[test]
    fn v_red_06_status_region_scope_and_owner_facts_fail_exactly() {
        let fixture = Fixture::new();
        let profiles = ProfileSet::all();
        let auth_digest = native_hash(HashAlg::Sha384, &fixture.authorization_payload);

        let wrong_region_payload = redaction_payload(
            &fixture.original,
            3,
            REASON,
            b"us-east-1",
            auth_digest.clone(),
            auth_digest.clone(),
        );
        let wrong_region_event = projection_event(
            EventType::RedactionCommitted,
            LAST_STATUS_JSEQ,
            &wrong_region_payload,
        );
        let mut wrong_region = fixture.input(&profiles);
        wrong_region.evidence.latest_status = Some(WitnessedPayload {
            journal_event: &wrong_region_event,
            subject_payload: &wrong_region_payload,
        });
        refusal(
            verify_marker_evidence(&wrong_region),
            MarkerVerifierErrorKind::ScopeMismatch,
            "redaction.region",
        );

        let wrong_reason_payload = redaction_payload(
            &fixture.original,
            3,
            REASON + 1,
            REGION,
            auth_digest.clone(),
            auth_digest,
        );
        let wrong_reason_event = projection_event(
            EventType::RedactionCommitted,
            LAST_STATUS_JSEQ,
            &wrong_reason_payload,
        );
        let mut wrong_reason = fixture.input(&profiles);
        wrong_reason.evidence.latest_status = Some(WitnessedPayload {
            journal_event: &wrong_reason_event,
            subject_payload: &wrong_reason_payload,
        });
        refusal(
            verify_marker_evidence(&wrong_reason),
            MarkerVerifierErrorKind::ScopeMismatch,
            "statusEvidence.reason",
        );

        for (mutate, field) in [
            (0u8, "policy"),
            (1u8, "legalhold"),
            (2u8, "purgeReplay"),
            (3u8, "purposeAcl"),
        ] {
            let mut input = fixture.input(&profiles);
            match mutate {
                0 => input.external_facts.policy_permits_redaction = false,
                1 => input.external_facts.legalhold_permits_status = false,
                2 => input.external_facts.purge_events_replayed = false,
                _ => input.external_facts.purpose_acl_permitted = false,
            }
            refusal(
                verify_marker_evidence(&input),
                MarkerVerifierErrorKind::ScopeMismatch,
                field,
            );
        }

        let mut wrong_order = fixture.input(&profiles);
        wrong_order.auth_jseq = LAST_STATUS_JSEQ + 1;
        wrong_order.last_status_jseq = LAST_STATUS_JSEQ;
        refusal(
            verify_marker_evidence(&wrong_order),
            MarkerVerifierErrorKind::MonotonicityViolation,
            "evidenceOrder",
        );

        let mut no_hash = fixture.input(&profiles);
        no_hash.hasher = &NO_HASHER;
        refusal(
            verify_marker_evidence(&no_hash),
            MarkerVerifierErrorKind::NotEnabled,
            "originalEvidence.payload",
        );
    }

    #[test]
    fn v_red_07_at_c03_exact_facts_are_required_for_closure_composition() {
        use crate::native_role_paths::{HistoricalInclusionNeed, HistoricalPathNeed};
        use crate::object_role_closure::{
            verify_object_role_closure, ObjectClosureErrorKind, ObjectClosureInput,
            ObjectClosurePins, VerifiedObjectRole,
        };
        use pqvcs_server_ops::redacted::{CapsuleItem, CapsuleVariant};
        use pqvcs_wire::capsule::{Capsule, Manifest, Section, SubjectKind};

        fn closure_error(
            result: Result<
                crate::object_role_closure::VerifiedObjectClosure,
                crate::object_role_closure::ObjectClosureError,
            >,
            kind: ObjectClosureErrorKind,
            field: &'static str,
        ) {
            let error = result.expect_err("closure must refuse");
            assert_eq!(error.kind, kind);
            assert_eq!(error.field, field);
        }

        let fixture = Fixture::new();
        let profiles = ProfileSet::all();
        let verified = verify_marker_evidence(&fixture.input(&profiles)).unwrap();
        let facts = vec![verified.proof_facts.clone()];

        let item = CapsuleItem {
            original: fixture.original.clone(),
            variant: CapsuleVariant::Marker {
                marker: fixture.marker_payload.clone(),
                sig_alg: SIG_ALG.to_vec(),
                sig: VALID_SIG.to_vec(),
                original_jseq: ORIGINAL_JSEQ,
                auth_jseq: AUTH_JSEQ,
                last_status_jseq: LAST_STATUS_JSEQ,
            },
        };
        let encoded_item = item.encode().unwrap();
        let section_items = [encoded_item];
        let manifest = Manifest {
            subject_kind: SubjectKind::Land,
            domain: DOMAIN,
            repo: REPO,
            subject: (b"sha384".to_vec(), vec![0x51; 48]),
            result: (b"sha384".to_vec(), vec![0x52; 48]),
            seq: 42,
            index: 7,
            objects: vec![(b"sha384".to_vec(), fixture.original.digest.clone())],
            statements: Vec::new(),
        };
        let capsule = Capsule {
            manifest_bytes: b"manifest",
            manifest,
            manifest_hash: [0; 48],
            manifest_hash_at: 0,
            sections: vec![Section {
                kind: crate::object_role_closure::OBJECT_SECTION,
                items: section_items.iter().map(Vec::as_slice).collect(),
            }],
        };
        let checkpoint = typed_id(b"journal checkpoint");
        let closure_pins = ObjectClosurePins {
            native_hash: HashAlg::Sha384,
            journal_log: JOURNAL_LOG,
            target_log: TARGET_LOG,
            region: REGION,
            regional_markers_enabled: true,
            journal_cut_size: JOURNAL_CUT,
            journal_checkpoint: checkpoint.clone(),
        };
        fn inclusion<'x>(
            checkpoint: &TypedId,
            index: u64,
            bytes: &'x [u8],
        ) -> HistoricalPathNeed<'x> {
            HistoricalPathNeed::Inclusion(HistoricalInclusionNeed {
                log: JOURNAL_LOG,
                head_payload: checkpoint.clone(),
                index,
                size: JOURNAL_CUT,
                leaf: bytes,
            })
        }

        fn make_closure_input<'x>(
            capsule: &'x Capsule<'x>,
            profiles: &'x ProfileSet,
            pins: ObjectClosurePins<'x>,
            facts: &'x [MarkerProofFacts],
            paths: &'x [HistoricalPathNeed<'x>],
        ) -> ObjectClosureInput<'x> {
            ObjectClosureInput {
                capsule,
                profiles,
                pins,
                export_permitted: true,
                hasher: &HASHER,
                marker_signatures: &ACCEPT,
                marker_facts: facts,
                historical_paths: paths,
            }
        }

        let paths = vec![
            inclusion(&checkpoint, ORIGINAL_JSEQ, &fixture.original_event),
            inclusion(&checkpoint, AUTH_JSEQ, &fixture.authorization_event),
            inclusion(&checkpoint, LAST_STATUS_JSEQ, &fixture.status_event),
        ];
        let closure_input =
            make_closure_input(&capsule, &profiles, closure_pins.clone(), &facts, &paths);
        let closure = verify_object_role_closure(&closure_input).unwrap();
        assert_eq!(closure.raw_count, 0);
        assert_eq!(closure.redacted_count, 1);
        assert_eq!(closure.objects.len(), 1);
        assert_eq!(
            closure.objects[0].role,
            VerifiedObjectRole::RedactedCommitment
        );
        assert_eq!(closure.objects[0].redaction_status, Some(STATUS));

        let mut wrong_generation = facts.clone();
        wrong_generation[0].tombstone_generation = GENERATION + 1;
        let bad_input = make_closure_input(
            &capsule,
            &profiles,
            closure_pins.clone(),
            &wrong_generation,
            &paths,
        );
        closure_error(
            verify_object_role_closure(&bad_input),
            ObjectClosureErrorKind::ScopeMismatch,
            "markerFacts.tombstoneGeneration",
        );

        let no_facts_input =
            make_closure_input(&capsule, &profiles, closure_pins.clone(), &[], &paths);
        closure_error(
            verify_object_role_closure(&no_facts_input),
            ObjectClosureErrorKind::Incomplete,
            "markerFacts",
        );

        let missing_status_witness = Vec::from(&paths[0..2]);
        let no_witness_input = make_closure_input(
            &capsule,
            &profiles,
            closure_pins.clone(),
            &facts,
            &missing_status_witness,
        );
        closure_error(
            verify_object_role_closure(&no_witness_input),
            ObjectClosureErrorKind::Incomplete,
            "witness",
        );
    }
}
