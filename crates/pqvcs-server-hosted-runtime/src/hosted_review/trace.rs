use pqvcs_server_proofs_change::change_proof::{
    self, Digest384, MissingDependency, ProofEnvelope, RecordKind,
};
use pqvcs_wire::hosted_enrollment::HostedScope;

use super::types::{
    optional_digest, record, req_bool, req_bytes, req_digest, req_list, req_uint,
    FailureProjection, HostedReviewError, QueueItemKind, QueueOutcome, ReproducedFailure,
    ReviewAuditResult, ReviewOperation, ReviewPolicyPin, ReviewState, ServiceProjection,
    VerificationBasis,
};
use super::{MAX_REVIEW_EVENTS_PER_SUBJECT, MAX_REVIEW_INVENTORY_PAGE};

/// Exact Git/Ordinality mapping facts extracted from proof evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitMappingTrace {
    /// Git object-format name.
    pub object_format: Vec<u8>,
    /// Full Git ref/branch observed by the proof.
    pub reference: Vec<u8>,
    /// Git head before publication.
    pub before_git_head: Vec<u8>,
    /// Git commit after publication.
    pub after_git_commit: Vec<u8>,
    /// Published Git tree.
    pub git_tree: Vec<u8>,
    /// Canonical mapping-record digest.
    pub mapping_record: Digest384,
    /// Ordinality revision mapped to the observed Git head.
    pub ordinal_revision: Vec<u8>,
    /// Accepted Ordinality head/result.
    pub ordinal_head: Digest384,
    /// Conversion settings identifier.
    pub conversion: Vec<u8>,
}

/// Exact warrant-use facts extracted from proof evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarrantUseTrace {
    /// Whether a warrant was present.
    pub present: bool,
    /// Canonical warrant digest when present.
    pub warrant_digest: Option<Digest384>,
    /// Warrant identifier when present.
    pub warrant_id: Option<Digest384>,
    /// One-use key identifier when present.
    pub use_key_id: Option<Digest384>,
    /// Agent run identifier.
    pub run_id: Vec<u8>,
    /// Delegation identifier.
    pub delegation_id: Vec<u8>,
    /// Delegator key identifier when present.
    pub delegator_key_id: Option<Digest384>,
    /// Agent key identifier when present.
    pub agent_key_id: Option<Digest384>,
    /// Authorized action.
    pub action: Vec<u8>,
    /// Exact paths allowed by the warrant.
    pub allowed_paths: Vec<Vec<u8>>,
    /// Not-before logical time.
    pub not_before: u64,
    /// Expiry logical time.
    pub expiry: u64,
    /// Maximum one-use window.
    pub maximum_window: u64,
}

/// Exact policy decision facts extracted from proof evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDecisionTrace {
    /// Policy pin used for filtering.
    pub pin: ReviewPolicyPin,
    /// Policy evidence object identifier, when present.
    pub evidence_object_id: Vec<u8>,
    /// Exact framed rule decisions in canonical order.
    pub rule_decisions: Vec<Vec<u8>>,
}

/// Exact deterministic integration result facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationTrace {
    /// Merge engine identifier.
    pub engine_id: Vec<u8>,
    /// Merge engine version.
    pub engine_version: u64,
    /// Base tree.
    pub base_tree: Digest384,
    /// Mainline tree.
    pub main_tree: Digest384,
    /// Source tree.
    pub source_tree: Digest384,
    /// Exact conflict frames; empty means integrated.
    pub conflict_set: Vec<Vec<u8>>,
    /// Integrated result tree.
    pub integrated_tree: Digest384,
    /// Integrated result/change identifier.
    pub integrated_result_id: Digest384,
    /// Canonical integration evidence digest.
    pub integration_digest: Digest384,
}

/// Exact durable receipt facts extracted from proof evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurabilityTrace {
    /// Accepted operation identifier.
    pub operation_id: Digest384,
    /// Operation position.
    pub operation_position: u64,
    /// Durable object identifiers in canonical order.
    pub object_ids: Vec<Vec<u8>>,
    /// Append receipt operation identifier.
    pub append_operation_id: Digest384,
    /// Append receipt journal sequence.
    pub append_journal_sequence: u64,
    /// Digest of independently reread append bytes.
    pub append_reread: Digest384,
    /// Storage append status bytes.
    pub append_status: Vec<u8>,
    /// Generation/fence writer identity.
    pub generation_writer: Digest384,
    /// Compare-and-publish generation.
    pub generation: u64,
    /// Compare-and-publish fence.
    pub fence: u64,
    /// Whether generation/fence comparison occurred.
    pub compared: bool,
    /// Whether data synchronization completed.
    pub data_sync: bool,
    /// Whether directory synchronization completed.
    pub directory_sync: bool,
    /// Staged acceptance reread digest.
    pub staged_reread: Digest384,
    /// Published acceptance reread digest.
    pub published_reread: Digest384,
    /// Canonical durability evidence digest.
    pub durability_digest: Digest384,
}

/// Exact publication receipt and witness-input facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationTrace {
    /// Publication kind.
    pub kind: Vec<u8>,
    /// Target reference.
    pub target_ref: Vec<u8>,
    /// Exact publication receipt evidence.
    pub publication_receipt: Vec<u8>,
    /// Whether the publication was independently reread.
    pub publication_reread: bool,
    /// Stable publication status.
    pub publication_status: Vec<u8>,
    /// Canonical publication evidence digest.
    pub publication_digest: Digest384,
    /// Exact witness-intake reconciliation evidence, when present.
    pub witness_intake_reconciliation: Vec<u8>,
}

/// Witness coverage projection extracted from proof evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessCoverage {
    /// Whether witness evidence is required.
    pub required: bool,
    /// Whether strict witness evidence is required.
    pub strict_required: bool,
    /// Number of witness result frames.
    pub result_count: usize,
    /// SHA-384 digests of exact witness result frames in canonical order.
    pub result_digests: Vec<Digest384>,
}

/// Full review trace for proof-shaped evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofTrace {
    /// Canonical proof/envelope transport digest.
    pub proof_digest: Digest384,
    /// Plain SHA-384 content identifier of the exact original proof bytes.
    pub proof_id: Digest384,
    /// Canonical proposal/change identifier.
    pub change_id: Digest384,
    /// Canonical proposal evidence digest.
    pub proposal_digest: Digest384,
    /// Canonical authorization evidence digest.
    pub authorization_digest: Digest384,
    /// Capsule transport-byte digest.
    pub capsule_digest: Digest384,
    /// Agent run identifier.
    pub run_id: Vec<u8>,
    /// Delegation identifier.
    pub delegation_id: Vec<u8>,
    /// Changed repository-relative paths.
    pub changed_paths: Vec<Vec<u8>>,
    /// Warrant-use trace.
    pub warrant: WarrantUseTrace,
    /// Policy decision trace.
    pub policy: PolicyDecisionTrace,
    /// Integration result trace.
    pub integration: IntegrationTrace,
    /// Durable receipt trace.
    pub durability: DurabilityTrace,
    /// Publication receipt trace.
    pub publication: PublicationTrace,
    /// Git mapping trace.
    pub git: GitMappingTrace,
    /// Witness coverage projection.
    pub witness: WitnessCoverage,
}

pub(super) fn validate_proof_scope(
    envelope: &ProofEnvelope,
    scope: &HostedScope,
) -> Result<(), HostedReviewError> {
    crate::hosted_scope::validate_proof_scope(envelope, scope).map_err(|error| match error {
        crate::hosted_scope::ProofScopeValidationError::Mismatch => {
            HostedReviewError::ScopeMismatch
        }
        crate::hosted_scope::ProofScopeValidationError::MalformedInput(what) => {
            HostedReviewError::MalformedInput(what)
        }
    })
}

pub(super) fn proof_trace(
    envelope: &ProofEnvelope,
    proof_id: Digest384,
) -> Result<ProofTrace, HostedReviewError> {
    let repository = record(envelope, RecordKind::Repository)?;
    let proposal = record(envelope, RecordKind::Proposal)?;
    let policy = record(envelope, RecordKind::Policy)?;
    let warrant = record(envelope, RecordKind::Warrant)?;
    let authorization = record(envelope, RecordKind::Authorization)?;
    let integration = record(envelope, RecordKind::Integration)?;
    let durability = record(envelope, RecordKind::Durability)?;
    let publication = record(envelope, RecordKind::Publication)?;
    let capsule = record(envelope, RecordKind::Capsule)?;

    let warrant_present = req_bool(warrant, 1)?;
    let warrant_id_bytes = req_bytes(warrant, 3)?;
    let use_key_bytes = req_bytes(warrant, 22)?;
    let delegator_key_bytes = req_bytes(warrant, 10)?;
    let agent_key_bytes = req_bytes(warrant, 9)?;
    let witness_results = req_list(publication, 13)?;
    let policy_pin = ReviewPolicyPin::new(
        req_digest(policy, 1)?,
        req_uint(policy, 2)?,
        req_uint(policy, 3)?,
        req_digest(policy, 7)?,
    )?;

    Ok(ProofTrace {
        proof_digest: envelope.transport_digest,
        proof_id,
        change_id: req_digest(proposal, 1)?,
        proposal_digest: req_digest(proposal, 9)?,
        authorization_digest: req_digest(authorization, 16)?,
        capsule_digest: req_digest(capsule, 5)?,
        run_id: req_bytes(proposal, 7)?,
        delegation_id: req_bytes(proposal, 8)?,
        changed_paths: req_list(proposal, 3)?,
        warrant: WarrantUseTrace {
            present: warrant_present,
            warrant_digest: optional_digest(&req_bytes(warrant, 25)?, warrant_present)?,
            warrant_id: optional_digest(&warrant_id_bytes, warrant_present)?,
            use_key_id: optional_digest(&use_key_bytes, warrant_present)?,
            run_id: req_bytes(warrant, 7)?,
            delegation_id: req_bytes(warrant, 8)?,
            delegator_key_id: optional_digest(&delegator_key_bytes, warrant_present)?,
            agent_key_id: optional_digest(&agent_key_bytes, warrant_present)?,
            action: req_bytes(warrant, 11)?,
            allowed_paths: req_list(warrant, 13)?,
            not_before: req_uint(warrant, 19)?,
            expiry: req_uint(warrant, 20)?,
            maximum_window: req_uint(warrant, 21)?,
        },
        policy: PolicyDecisionTrace {
            pin: policy_pin,
            evidence_object_id: req_bytes(policy, 5)?,
            rule_decisions: req_list(policy, 6)?,
        },
        integration: IntegrationTrace {
            engine_id: req_bytes(integration, 1)?,
            engine_version: req_uint(integration, 2)?,
            base_tree: req_digest(integration, 4)?,
            main_tree: req_digest(integration, 5)?,
            source_tree: req_digest(integration, 6)?,
            conflict_set: req_list(integration, 7)?,
            integrated_tree: req_digest(integration, 8)?,
            integrated_result_id: req_digest(integration, 9)?,
            integration_digest: req_digest(integration, 10)?,
        },
        durability: DurabilityTrace {
            operation_id: req_digest(durability, 1)?,
            operation_position: req_uint(durability, 2)?,
            object_ids: req_list(durability, 3)?,
            append_operation_id: req_digest(durability, 4)?,
            append_journal_sequence: req_uint(durability, 5)?,
            append_reread: req_digest(durability, 6)?,
            append_status: req_bytes(durability, 7)?,
            generation_writer: req_digest(durability, 8)?,
            generation: req_uint(durability, 9)?,
            fence: req_uint(durability, 10)?,
            compared: req_bool(durability, 11)?,
            data_sync: req_bool(durability, 12)?,
            directory_sync: req_bool(durability, 13)?,
            staged_reread: req_digest(durability, 14)?,
            published_reread: req_digest(durability, 15)?,
            durability_digest: req_digest(durability, 16)?,
        },
        publication: PublicationTrace {
            kind: req_bytes(publication, 1)?,
            target_ref: req_bytes(publication, 2)?,
            publication_receipt: req_bytes(publication, 8)?,
            publication_reread: req_bool(publication, 9)?,
            publication_status: req_bytes(publication, 10)?,
            publication_digest: req_digest(publication, 14)?,
            witness_intake_reconciliation: req_bytes(publication, 15)?,
        },
        git: GitMappingTrace {
            object_format: req_bytes(repository, 10)?,
            reference: req_bytes(publication, 2)?,
            before_git_head: req_bytes(publication, 3)?,
            after_git_commit: req_bytes(publication, 4)?,
            git_tree: req_bytes(publication, 5)?,
            mapping_record: req_digest(publication, 7)?,
            ordinal_revision: req_bytes(repository, 14)?,
            ordinal_head: req_digest(publication, 6)?,
            conversion: req_bytes(repository, 15)?,
        },
        witness: WitnessCoverage {
            required: req_bool(publication, 11)?,
            strict_required: req_bool(publication, 12)?,
            result_count: witness_results.len(),
            result_digests: witness_results
                .iter()
                .map(|item| change_proof::sha384(item))
                .collect(),
        },
    })
}

/// One immutable audit event for a review subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewAuditEvent {
    /// Subject revision at which the event applies. Conflict events use the
    /// unchanged current revision.
    pub revision: u64,
    /// Exact subject identifier.
    pub subject_id: [u8; 16],
    /// Actor identity bytes supplied by the authenticated adapter.
    pub actor: Vec<u8>,
    /// Assignee affected by a claim or handoff, when applicable.
    pub assignee: Option<Vec<u8>>,
    /// Attempted operation.
    pub operation: ReviewOperation,
    /// Applied/conflict result token.
    pub result: ReviewAuditResult,
    /// Logical service time.
    pub logical_time_ms: u64,
    /// Digest of optional reviewer note bytes; raw notes are not retained.
    pub note_digest: Option<Digest384>,
}

/// First exception and remediation shown before full evidence is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExceptionProjection {
    /// Stable exception, refusal, or incomplete-evidence code.
    pub code: Vec<u8>,
    /// Exact failed binding, field, path, or missing-evidence categories.
    pub field: Vec<u8>,
    /// One clear next action.
    pub next_action: Vec<u8>,
}

/// A deterministic inventory row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueItemSummary {
    /// Exact review subject identifier.
    pub subject_id: [u8; 16],
    /// Complete team/repository/target scope for the row.
    pub scope: HostedScope,
    /// Row kind.
    pub kind: QueueItemKind,
    /// Verification outcome.
    pub outcome: QueueOutcome,
    /// Verified/report-only evidence basis.
    pub verification_basis: VerificationBasis,
    /// Derived review state.
    pub review_state: ReviewState,
    /// Run identifier filter/display field.
    pub run_id: Vec<u8>,
    /// Target ref filter/display field.
    pub target_ref: Vec<u8>,
    /// Policy pin filter/display field.
    pub policy: ReviewPolicyPin,
    /// Exact proof digest for proof-shaped rows; never present for reports.
    pub proof_digest: Option<Digest384>,
    /// Exact report digest for report rows.
    pub report_digest: Option<Digest384>,
    /// Current assignee, if any.
    pub assignee: Option<Vec<u8>>,
    /// Current optimistic-concurrency revision.
    pub revision: u64,
    /// Number of grouped duplicate deliveries after the first.
    pub duplicate_count: u64,
    /// First logical receipt time.
    pub first_received_ms: u64,
    /// First structured exception label when present.
    pub first_exception: Option<ExceptionProjection>,
    /// Clear next action.
    pub next_action: Vec<u8>,
    /// Replacement subject, when superseded.
    pub superseded_by: Option<[u8; 16]>,
}

/// Detailed queue item projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueItem {
    /// Inventory summary fields.
    pub summary: QueueItemSummary,
    /// First delivery/sharing attempt identifier. Exact redeliveries never replace it.
    pub intake_attempt_id: Vec<u8>,
    /// Delegation identifier associated with the evidence or report.
    pub delegation_id: Vec<u8>,
    /// Changed/claimed paths available to the reviewer.
    pub changed_paths: Vec<Vec<u8>>,
    /// Service projection beside proof/review state.
    pub service: ServiceProjection,
    /// Reported failure facts for report rows.
    pub failure: Option<FailureProjection>,
    /// Independently reproduced verdict for report rows.
    pub reproduced_failure: Option<ReproducedFailure>,
    /// Missing dependencies for incomplete proof-shaped rows.
    pub missing_dependencies: Vec<MissingDependency>,
    /// Exact proof trace for proof-shaped rows.
    pub proof_trace: Option<ProofTrace>,
    /// Prior subjects superseded by this replacement.
    pub supersedes: Vec<[u8; 16]>,
    /// Immutable audit events in insertion order.
    pub audit: Vec<ReviewAuditEvent>,
}

/// Inventory filtering and paging input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueFilter {
    /// Exact run identifier.
    pub run_id: Option<Vec<u8>>,
    /// Exact target ref.
    pub target_ref: Option<Vec<u8>>,
    /// Exact policy digest.
    pub policy_digest: Option<Digest384>,
    /// Exact policy epoch.
    pub policy_epoch: Option<u64>,
    /// Exact policy version.
    pub policy_version: Option<u64>,
    /// Exact outcome.
    pub outcome: Option<QueueOutcome>,
    /// Exact row kind.
    pub kind: Option<QueueItemKind>,
    /// Whether superseded rows are included. The default is false.
    pub include_superseded: bool,
    /// Zero-based deterministic row offset.
    pub offset: usize,
    /// Requested page limit, clamped to [`MAX_REVIEW_INVENTORY_PAGE`].
    pub limit: usize,
}

impl Default for QueueFilter {
    fn default() -> Self {
        Self {
            run_id: None,
            target_ref: None,
            policy_digest: None,
            policy_epoch: None,
            policy_version: None,
            outcome: None,
            kind: None,
            include_superseded: false,
            offset: 0,
            limit: MAX_REVIEW_INVENTORY_PAGE,
        }
    }
}

/// Result of ingesting proof or report input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestOutcome {
    /// A new review subject was created.
    NewSubject {
        /// New subject identifier.
        subject_id: [u8; 16],
        /// Existing subjects marked superseded by this replacement.
        superseded: Vec<[u8; 16]>,
    },
    /// Exact bytes were already grouped in an existing subject.
    Duplicate {
        /// Existing subject identifier.
        subject_id: [u8; 16],
        /// Number of duplicate deliveries after the first, including this one.
        duplicate_count: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ProofGroupKey {
    pub(super) scope: HostedScope,
    pub(super) proof_digest: Digest384,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ReportGroupKey {
    pub(super) scope: HostedScope,
    pub(super) report_digest: Digest384,
    pub(super) run_id: Vec<u8>,
    pub(super) target_ref: Vec<u8>,
    pub(super) policy_digest: Digest384,
}

#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct Subject {
    #[doc(hidden)]
    pub item: QueueItem,
    pub(super) evidence_bytes: Vec<u8>,
    pub(super) last_received_ms: u64,
}

impl Subject {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn push_event(
        &mut self,
        actor: &[u8],
        operation: ReviewOperation,
        result: ReviewAuditResult,
        revision: u64,
        logical_time_ms: u64,
        note_digest: Option<Digest384>,
        assignee: Option<Vec<u8>>,
    ) -> Result<(), HostedReviewError> {
        if self.item.audit.len() >= MAX_REVIEW_EVENTS_PER_SUBJECT {
            return Err(HostedReviewError::EventCapacity);
        }
        self.item.audit.push(ReviewAuditEvent {
            revision,
            subject_id: self.item.summary.subject_id,
            actor: actor.to_vec(),
            assignee,
            operation,
            result,
            logical_time_ms,
            note_digest,
        });
        Ok(())
    }
}

/// Read-only counts of secondary indexes in [`SharedExceptionQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueIndexCounts {
    /// Total subjects tracked in the queue.
    pub subjects: usize,
    /// Number of proof-group index entries.
    pub proof_groups: usize,
    /// Number of exact-bytes proof-group index entries.
    pub proof_bytes_groups: usize,
    /// Number of active proof-lane entries.
    pub active_proof_lanes: usize,
    /// Number of subjects indexed under the queried scope.
    pub scope_subjects: usize,
    /// Number of active subjects indexed under the queried scope.
    pub active_scope_subjects: usize,
}

impl Subject {
    pub(super) fn scope_matches(&self, scope: &HostedScope) -> bool {
        &self.item.summary.scope == scope
    }
}

pub(super) fn missing_exception(missing: &[MissingDependency]) -> Option<ExceptionProjection> {
    if missing.is_empty() {
        return None;
    }
    let mut field = Vec::new();
    let mut first = true;
    for dependency in missing {
        if first {
            first = false;
        } else {
            field.push(b',');
        }
        field.extend_from_slice(dependency.category().as_bytes());
    }
    Some(ExceptionProjection {
        code: b"incomplete-evidence".to_vec(),
        field,
        next_action: b"supply missing evidence and resubmit proof; do not mark verified".to_vec(),
    })
}

pub(super) fn next_action(item: &QueueItem) -> Vec<u8> {
    match item.summary.review_state {
        ReviewState::Superseded => b"no action; inspect replacement subject".to_vec(),
        ReviewState::Reviewed => b"no action; review complete".to_vec(),
        ReviewState::FollowUpRequested => b"resolve requested follow-up".to_vec(),
        ReviewState::Claimed => {
            b"assigned reviewer inspects evidence and completes review".to_vec()
        }
        ReviewState::New => match item.summary.kind {
            QueueItemKind::AcceptedProof => b"claim and review verified proof evidence".to_vec(),
            QueueItemKind::IncompleteEvidence => {
                b"supply missing evidence and resubmit proof; do not mark verified".to_vec()
            }
            QueueItemKind::RefusalReport => item.failure.as_ref().map_or_else(
                || b"inspect report and correct scope".to_vec(),
                |failure| failure.next_action.clone(),
            ),
        },
    }
}
