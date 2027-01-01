use std::fmt;

use pqvcs_server_foundation::rec_codec::{put_b, RecordError};
use pqvcs_server_proofs_change::change_proof::{
    self, Digest384, PccRefusal, ProofEnvelope, ProofRecord, RecordKind,
};

use super::{MAX_REVIEW_IDENTITY_BYTES, MAX_REVIEW_REPORT_BYTES};

pub(super) const ACTOR_SERVICE: &[u8] = b"hosted-review-service";
pub(super) const SUBJECT_DOMAIN: &[u8] = b"pqvcs/hosted-review-subject/v1\0";

pub(super) fn malformed(what: &'static str) -> HostedReviewError {
    HostedReviewError::MalformedInput(what)
}

pub(super) fn copy_digest48(
    bytes: &[u8],
    what: &'static str,
) -> Result<[u8; 48], HostedReviewError> {
    let mut out = [0u8; 48];
    if bytes.len() != 48 {
        return Err(malformed(what));
    }
    out.copy_from_slice(bytes);
    Ok(out)
}

pub(super) fn bounded(
    bytes: &[u8],
    maximum: usize,
    nonempty: bool,
    what: &'static str,
) -> Result<(), HostedReviewError> {
    if bytes.len() > maximum || (nonempty && bytes.is_empty()) {
        return Err(malformed(what));
    }
    Ok(())
}

pub(super) fn bounded_list(
    items: &[Vec<u8>],
    maximum_items: usize,
    maximum_bytes: usize,
    what: &'static str,
) -> Result<(), HostedReviewError> {
    if items.len() > maximum_items {
        return Err(malformed(what));
    }
    for item in items {
        bounded(item, maximum_bytes, false, what)?;
    }
    Ok(())
}

pub(super) fn append_length_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), RecordError> {
    put_b(out, bytes)
}

pub(super) fn subject_id(parts: &[&[u8]]) -> Result<[u8; 16], HostedReviewError> {
    let mut preimage = SUBJECT_DOMAIN.to_vec();
    for part in parts {
        append_length_prefixed(&mut preimage, part)?;
    }
    let digest = change_proof::sha384(&preimage);
    let prefix = digest
        .get(..16)
        .ok_or(HostedReviewError::MalformedInput("subject digest"))?;
    let mut out = [0u8; 16];
    out.copy_from_slice(prefix);
    Ok(out)
}

pub(super) fn record(
    envelope: &ProofEnvelope,
    kind: RecordKind,
) -> Result<&ProofRecord, HostedReviewError> {
    envelope
        .record(kind)
        .ok_or(HostedReviewError::MalformedInput("canonical proof record"))
}

pub(super) fn req_bytes(record: &ProofRecord, id: u64) -> Result<Vec<u8>, HostedReviewError> {
    record
        .bytes(id)
        .map(<[u8]>::to_vec)
        .ok_or(HostedReviewError::MalformedInput(
            "canonical proof byte field",
        ))
}

pub(super) fn req_digest(record: &ProofRecord, id: u64) -> Result<Digest384, HostedReviewError> {
    copy_digest48(
        record.bytes(id).ok_or(HostedReviewError::MalformedInput(
            "canonical proof digest field",
        ))?,
        "canonical proof digest field",
    )
}

pub(super) fn req_list(record: &ProofRecord, id: u64) -> Result<Vec<Vec<u8>>, HostedReviewError> {
    record
        .bytes_list(id)
        .map(<[Vec<u8>]>::to_vec)
        .ok_or(HostedReviewError::MalformedInput(
            "canonical proof list field",
        ))
}

pub(super) fn req_uint(record: &ProofRecord, id: u64) -> Result<u64, HostedReviewError> {
    record.uint(id).ok_or(HostedReviewError::MalformedInput(
        "canonical proof integer field",
    ))
}

pub(super) fn req_bool(record: &ProofRecord, id: u64) -> Result<bool, HostedReviewError> {
    record.bool(id).ok_or(HostedReviewError::MalformedInput(
        "canonical proof boolean field",
    ))
}

pub(super) fn optional_digest(
    bytes: &[u8],
    present: bool,
) -> Result<Option<Digest384>, HostedReviewError> {
    if present {
        Ok(Some(copy_digest48(bytes, "optional proof digest")?))
    } else {
        Ok(None)
    }
}

/// Exact policy pin used by queue filtering and review display.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReviewPolicyPin {
    /// Canonical policy identifier.
    pub policy_id: Digest384,
    /// Monotonic policy epoch.
    pub epoch: u64,
    /// Policy version within the epoch.
    pub version: u64,
    /// Canonical policy-evidence digest.
    pub digest: Digest384,
}

impl ReviewPolicyPin {
    /// Validates and constructs a policy pin.
    pub fn new(
        policy_id: Digest384,
        epoch: u64,
        version: u64,
        digest: Digest384,
    ) -> Result<Self, HostedReviewError> {
        if digest == [0u8; 48] {
            return Err(malformed("policy pin"));
        }
        Ok(Self {
            policy_id,
            epoch,
            version,
            digest,
        })
    }
}

/// Bounded service-side status shown beside proof and review state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceProjection {
    /// Archive/persistence status token.
    pub archive_status: Vec<u8>,
    /// Witness-service status token.
    pub witness_status: Vec<u8>,
    /// Policy-distribution status token.
    pub policy_status: Vec<u8>,
}

impl ServiceProjection {
    /// Validates and constructs a service projection.
    pub fn new(
        archive_status: Vec<u8>,
        witness_status: Vec<u8>,
        policy_status: Vec<u8>,
    ) -> Result<Self, HostedReviewError> {
        bounded(&archive_status, 256, true, "archive status")?;
        bounded(&witness_status, 256, true, "witness status")?;
        bounded(&policy_status, 256, true, "policy status")?;
        Ok(Self {
            archive_status,
            witness_status,
            policy_status,
        })
    }
}

/// Exact failure facts carried by a refusal report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailureProjection {
    /// Stable refusal or exception code.
    pub code: Vec<u8>,
    /// Exact field or path associated with the first failure.
    pub field: Vec<u8>,
    /// Expected allowed scope, when applicable.
    pub expected_scope: Vec<u8>,
    /// First uncovered or offending path, when applicable.
    pub first_uncovered_path: Vec<u8>,
    /// Operator-readable next action.
    pub next_action: Vec<u8>,
    /// Bounded provenance description supplied with the report.
    pub provenance: Vec<u8>,
}

impl FailureProjection {
    /// Validates and constructs failure facts.
    pub fn new(
        code: Vec<u8>,
        field: Vec<u8>,
        expected_scope: Vec<u8>,
        first_uncovered_path: Vec<u8>,
        next_action: Vec<u8>,
        provenance: Vec<u8>,
    ) -> Result<Self, HostedReviewError> {
        bounded(&code, 512, true, "failure code")?;
        bounded(&field, 2048, false, "failure field")?;
        bounded(&expected_scope, 2048, false, "failure expected scope")?;
        bounded(
            &first_uncovered_path,
            2048,
            false,
            "failure first uncovered path",
        )?;
        bounded(&next_action, 4096, true, "failure next action")?;
        bounded(&provenance, 4096, false, "failure provenance")?;
        Ok(Self {
            code,
            field,
            expected_scope,
            first_uncovered_path,
            next_action,
            provenance,
        })
    }
}

/// An independently reproduced local refusal verdict for a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReproducedFailure {
    /// Stable locally observed code.
    pub code: Vec<u8>,
    /// Exact locally observed field.
    pub field: Vec<u8>,
    /// Operator-readable local next action.
    pub next_action: Vec<u8>,
    /// Digest of the local reproduction transcript or evidence projection.
    pub evidence_digest: Digest384,
}

impl ReproducedFailure {
    /// Validates and constructs a reproduced failure verdict.
    pub fn new(
        code: Vec<u8>,
        field: Vec<u8>,
        next_action: Vec<u8>,
        evidence_digest: Digest384,
    ) -> Result<Self, HostedReviewError> {
        bounded(&code, 512, true, "reproduced failure code")?;
        bounded(&field, 2048, false, "reproduced failure field")?;
        bounded(&next_action, 4096, true, "reproduced failure next action")?;
        if evidence_digest == [0u8; 48] {
            return Err(malformed("reproduced failure evidence digest"));
        }
        Ok(Self {
            code,
            field,
            next_action,
            evidence_digest,
        })
    }
}

/// Proof input ingested by the queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofIngest {
    /// Unique delivery attempt identifier supplied by the adapter.
    pub attempt_id: Vec<u8>,
    /// Exact canonical `.ocp` bytes.
    pub proof_bytes: Vec<u8>,
    /// Bounded service status at intake.
    pub service: ServiceProjection,
    /// Logical service receipt time.
    pub logical_time_ms: u64,
}

impl ProofIngest {
    /// Validates and constructs proof input.
    pub fn new(
        attempt_id: Vec<u8>,
        proof_bytes: Vec<u8>,
        service: ServiceProjection,
        logical_time_ms: u64,
    ) -> Result<Self, HostedReviewError> {
        bounded(&attempt_id, MAX_REVIEW_IDENTITY_BYTES, true, "attempt id")?;
        if proof_bytes.is_empty() {
            return Err(malformed("proof bytes"));
        }
        Ok(Self {
            attempt_id,
            proof_bytes,
            service,
            logical_time_ms,
        })
    }
}

/// Report-only refusal input ingested by the queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusalReportSubmission {
    /// Unique sharing attempt identifier supplied by the adapter.
    pub attempt_id: Vec<u8>,
    /// Exact report bytes as shared; the queue stores them outside proof storage.
    pub report_bytes: Vec<u8>,
    /// Agent run identifier associated with the report.
    pub run_id: Vec<u8>,
    /// Delegation identifier associated with the report, if any.
    pub delegation_id: Vec<u8>,
    /// Scoped target ref associated with the report.
    pub target_ref: Vec<u8>,
    /// Policy pin active for the attempt.
    pub policy: ReviewPolicyPin,
    /// Typed failure facts.
    pub failure: FailureProjection,
    /// Changed paths reported by the client.
    pub changed_paths: Vec<Vec<u8>>,
    /// Bounded service status at intake.
    pub service: ServiceProjection,
    /// Logical service receipt time.
    pub logical_time_ms: u64,
}

impl RefusalReportSubmission {
    /// Validates and constructs report input.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        attempt_id: Vec<u8>,
        report_bytes: Vec<u8>,
        run_id: Vec<u8>,
        delegation_id: Vec<u8>,
        target_ref: Vec<u8>,
        policy: ReviewPolicyPin,
        failure: FailureProjection,
        changed_paths: Vec<Vec<u8>>,
        service: ServiceProjection,
        logical_time_ms: u64,
    ) -> Result<Self, HostedReviewError> {
        bounded(&attempt_id, MAX_REVIEW_IDENTITY_BYTES, true, "attempt id")?;
        bounded(&report_bytes, MAX_REVIEW_REPORT_BYTES, true, "report bytes")?;
        bounded(&run_id, 1024, true, "run id")?;
        bounded(&delegation_id, 1024, false, "delegation id")?;
        bounded(&target_ref, 2048, true, "target ref")?;
        bounded_list(&changed_paths, 256, 2048, "report changed paths")?;
        Ok(Self {
            attempt_id,
            report_bytes,
            run_id,
            delegation_id,
            target_ref,
            policy,
            failure,
            changed_paths,
            service,
            logical_time_ms,
        })
    }
}

/// Queue row kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum QueueItemKind {
    /// Locally evaluated and affirmatively accepted proof.
    AcceptedProof,
    /// Client-supplied refusal report; never an accepted artifact.
    RefusalReport,
    /// Proof-shaped evidence whose local evaluation is incomplete.
    IncompleteEvidence,
}

impl QueueItemKind {
    /// Stable machine-readable kind.
    pub const fn token(self) -> &'static str {
        match self {
            Self::AcceptedProof => "accepted-proof",
            Self::RefusalReport => "refusal-report",
            Self::IncompleteEvidence => "incomplete-evidence",
        }
    }
}

/// Verification outcome represented by a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum QueueOutcome {
    /// Proof evidence was independently accepted.
    Accepted,
    /// Failure was reported; no accepted artifact exists.
    Refused,
    /// Proof-shaped evidence is incomplete.
    Incomplete,
}

impl QueueOutcome {
    /// Stable machine-readable outcome.
    pub const fn token(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Refused => "refused",
            Self::Incomplete => "incomplete",
        }
    }
}

/// Distinction between verified proof evidence and report-only failure data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VerificationBasis {
    /// The queue decoded and evaluated the proof affirmatively.
    VerifiedProof,
    /// The queue decoded proof-shaped evidence but required dependencies are absent.
    IncompleteProof,
    /// A caller reported failure; the service has not reproduced it.
    ReportedFailure,
    /// A caller report is accompanied by a separately labeled local reproduction.
    ReportedFailureReproduced,
}

impl VerificationBasis {
    /// Stable machine-readable basis label.
    pub const fn token(self) -> &'static str {
        match self {
            Self::VerifiedProof => "verified-proof",
            Self::IncompleteProof => "incomplete-proof",
            Self::ReportedFailure => "reported-failure",
            Self::ReportedFailureReproduced => "reported-failure-reproduced",
        }
    }
}

/// Derived review lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReviewState {
    /// No reviewer has claimed the subject.
    New,
    /// A reviewer currently owns the subject.
    Claimed,
    /// The owner requested follow-up.
    FollowUpRequested,
    /// The owner marked review complete.
    Reviewed,
    /// A replacement proof made this subject historical.
    Superseded,
}

impl ReviewState {
    /// Stable machine-readable state.
    pub const fn token(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Claimed => "claimed",
            Self::FollowUpRequested => "follow-up-requested",
            Self::Reviewed => "reviewed",
            Self::Superseded => "superseded",
        }
    }
}

/// Audited review operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReviewOperation {
    /// Claim an unassigned subject.
    Claim,
    /// Request follow-up from the current owner.
    RequestFollowUp,
    /// Hand the subject to another reviewer.
    HandOff,
    /// Mark the subject reviewed.
    MarkReviewed,
    /// Attach a separately labeled reproduced failure verdict.
    RecordReproduction,
    /// Mark a subject superseded by replacement proof.
    Supersede,
}

impl ReviewOperation {
    /// Stable machine-readable operation.
    pub const fn token(self) -> &'static str {
        match self {
            Self::Claim => "claim",
            Self::RequestFollowUp => "request-follow-up",
            Self::HandOff => "hand-off",
            Self::MarkReviewed => "mark-reviewed",
            Self::RecordReproduction => "record-reproduction",
            Self::Supersede => "supersede",
        }
    }
}

/// Result recorded in a review audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReviewAuditResult {
    /// Mutation was applied.
    Applied,
    /// Mutation was rejected because the expected revision was stale.
    HostConflict,
}

impl ReviewAuditResult {
    /// Stable outcome token.
    pub const fn token(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::HostConflict => "host-conflict",
        }
    }
}

/// Exact hosted review queue failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostedReviewError {
    /// Canonical record encoding failed while deriving deterministic identifiers.
    Record(RecordError),
    /// Structurally valid input violates a semantic bound.
    MalformedInput(&'static str),
    /// Canonical proof bytes could not be decoded or validated structurally.
    ProofEvidence(PccRefusal),
    /// Proof-shaped bytes evaluated to a refusal and therefore cannot create
    /// either an accepted item or a report-only item. Use the explicit report path.
    ProofRefused(PccRefusal),
    /// A truncated deterministic subject identifier collision was detected.
    SubjectIdCollision,
    /// Subject identifier is unknown.
    SubjectNotFound,
    /// Subject exists outside the exact requested scope.
    ScopeMismatch,
    /// Optimistic-concurrency revision mismatch; the caller must reload.
    RevisionConflict {
        /// Revision supplied by the stale caller.
        expected_revision: u64,
        /// Current subject revision.
        current_revision: u64,
    },
    /// Current review state does not permit the operation.
    InvalidTransition(&'static str),
    /// Per-subject event capacity was reached.
    EventCapacity,
    /// No accepted proof artifact exists for the subject.
    NoAcceptedArtifact,
}

impl HostedReviewError {
    /// Stable machine-readable error or outcome token.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Record(error) => error.kind.code(),
            Self::MalformedInput(_) => "ERR_HOSTED_REVIEW_MALFORMED",
            Self::ProofEvidence(error) | Self::ProofRefused(error) => error.code.as_str(),
            Self::SubjectIdCollision => "ERR_HOSTED_REVIEW_SUBJECT_COLLISION",
            Self::SubjectNotFound => "ERR_HOSTED_REVIEW_SUBJECT_NOT_FOUND",
            Self::ScopeMismatch => "host-deny-scope",
            Self::RevisionConflict { .. } => "host-conflict",
            Self::InvalidTransition(_) => "ERR_HOSTED_REVIEW_INVALID_TRANSITION",
            Self::EventCapacity => "ERR_HOSTED_REVIEW_EVENT_CAPACITY",
            Self::NoAcceptedArtifact => "ERR_HOSTED_REVIEW_NO_ACCEPTED_ARTIFACT",
        }
    }
}

impl fmt::Display for HostedReviewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Record(error) => write!(f, "{error}"),
            Self::MalformedInput(what) => write!(f, "{} in {what}", self.code()),
            Self::ProofEvidence(error) => write!(f, "proof evidence error: {error}"),
            Self::ProofRefused(error) => write!(f, "proof refused before report intake: {error}"),
            Self::SubjectIdCollision
            | Self::SubjectNotFound
            | Self::ScopeMismatch
            | Self::RevisionConflict { .. }
            | Self::InvalidTransition(_)
            | Self::EventCapacity
            | Self::NoAcceptedArtifact => write!(f, "{}", self.code()),
        }
    }
}

impl std::error::Error for HostedReviewError {}

impl From<RecordError> for HostedReviewError {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}
