//! Shared hosted exception-review queue projection (M6 task 3.2).
//!
//! The queue is a sans-I/O reducer over exact proof and refusal-report inputs.
//! It never treats a caller's report as a verified proof: proof-shaped bytes are
//! decoded and evaluated locally before an accepted item exists, while refusal
//! reports remain report-only even when an independently reproduced verdict is
//! attached. Review state is derived metadata only; it never mutates verifier
//! status, consumes a warrant, merges a pull request, or moves a Git ref.
//!
//! As with the other hosted sans-I/O reducers, transport authentication and
//! reviewer-grant authorization are adapter responsibilities. Actor bytes are
//! authenticated identities supplied to this reducer for attribution; the queue
//! itself enforces exact scope, revision, state-transition and capacity rules.
//!
//! The reducer is deterministic. Exact proof/report redeliveries group by
//! content digest and scoped report identity, inventory filters sort by first receipt
//! and subject ID, and every review mutation uses an expected revision. A stale
//! mutation fails closed with `host-conflict` and is audited without overwriting
//! the newer state. A replacement proof for the same scoped target supersedes prior
//! proof-shaped subjects; the replacement starts unassigned and unreviewed.

mod queue;
mod trace;
mod types;
mod workflow;

pub use self::queue::{SharedExceptionQueue, VerifiedProofDelta};
pub use self::trace::{
    DurabilityTrace, ExceptionProjection, GitMappingTrace, IngestOutcome, IntegrationTrace,
    PolicyDecisionTrace, ProofTrace, PublicationTrace, QueueFilter, QueueIndexCounts, QueueItem,
    QueueItemSummary, ReviewAuditEvent, Subject, WarrantUseTrace, WitnessCoverage,
};
pub use self::types::{
    FailureProjection, HostedReviewError, ProofIngest, QueueItemKind, QueueOutcome,
    RefusalReportSubmission, ReproducedFailure, ReviewAuditResult, ReviewOperation,
    ReviewPolicyPin, ReviewState, ServiceProjection, VerificationBasis,
};

/// Maximum review/audit events retained for one subject.
pub const MAX_REVIEW_EVENTS_PER_SUBJECT: usize = 256;
/// Maximum inventory rows returned by one page.
pub const MAX_REVIEW_INVENTORY_PAGE: usize = 50;
/// Maximum bytes in an opaque attempt, actor, or reviewer identifier.
pub const MAX_REVIEW_IDENTITY_BYTES: usize = 128;
/// Maximum bytes in one free-form review note. Notes are audited by digest only.
pub const MAX_REVIEW_NOTE_BYTES: usize = 4096;
/// Maximum bytes in a refusal report or one report field.
pub const MAX_REVIEW_REPORT_BYTES: usize = 16384;
