use std::collections::{BTreeMap, BTreeSet};

use pqvcs_server_proofs_change::change_proof::{
    self, IncompleteProof, PccRefusal, ProofTrustAnchors, ProofVerdict, RefusalCode,
};
use pqvcs_wire::hosted_enrollment::HostedScope;

use super::trace::{
    missing_exception, proof_trace, validate_proof_scope, ExceptionProjection, IngestOutcome,
    ProofGroupKey, QueueIndexCounts, QueueItem, QueueItemSummary, ReportGroupKey, Subject,
};
use super::types::{
    bounded, malformed, subject_id, HostedReviewError, ProofIngest, QueueItemKind, QueueOutcome,
    RefusalReportSubmission, ReviewState, VerificationBasis,
};
use super::{MAX_REVIEW_EVENTS_PER_SUBJECT, MAX_REVIEW_IDENTITY_BYTES, MAX_REVIEW_REPORT_BYTES};

/// Sans-I/O shared exception queue reducer.
#[derive(Debug, Clone, Default)]
pub struct SharedExceptionQueue {
    #[doc(hidden)]
    pub subjects: BTreeMap<[u8; 16], Subject>,
    pub(super) proof_groups: BTreeMap<ProofGroupKey, [u8; 16]>,
    pub(super) proof_bytes_groups: BTreeMap<ProofGroupKey, [u8; 16]>,
    pub(super) report_groups: BTreeMap<ReportGroupKey, [u8; 16]>,
    #[doc(hidden)]
    pub active_proof_lanes: BTreeMap<(HostedScope, Vec<u8>), BTreeSet<[u8; 16]>>,
    pub(super) scope_subjects: BTreeMap<HostedScope, BTreeSet<(u64, [u8; 16])>>,
    #[doc(hidden)]
    pub active_scope_subjects: BTreeMap<HostedScope, BTreeSet<(u64, [u8; 16])>>,
    pub(super) trust_anchors: BTreeMap<HostedScope, ProofTrustAnchors>,
}

impl SharedExceptionQueue {
    /// Creates an empty queue.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers cryptographic proof trust anchors for `scope`.
    ///
    /// Proof ingestion fails closed unless trust anchors are registered for the
    /// target scope.
    pub fn set_trust_anchors(
        &mut self,
        scope: HostedScope,
        anchors: ProofTrustAnchors,
    ) -> Result<(), HostedReviewError> {
        if anchors.is_empty() {
            return Err(malformed("trust anchors"));
        }
        self.trust_anchors.insert(scope, anchors);
        Ok(())
    }

    /// Returns the registered proof trust anchors for `scope`, if any.
    pub fn trust_anchors(&self, scope: &HostedScope) -> Option<&ProofTrustAnchors> {
        self.trust_anchors.get(scope)
    }

    /// Returns the number of distinct grouped subjects.
    pub fn subject_count(&self) -> usize {
        self.subjects.len()
    }

    /// Returns a read-only snapshot of secondary index counts for `scope`.
    pub fn index_counts(&self, scope: &HostedScope) -> QueueIndexCounts {
        QueueIndexCounts {
            subjects: self.subjects.len(),
            proof_groups: self.proof_groups.len(),
            proof_bytes_groups: self.proof_bytes_groups.len(),
            active_proof_lanes: self.active_proof_lanes.len(),
            scope_subjects: self.scope_subjects.get(scope).map_or(0, BTreeSet::len),
            active_scope_subjects: self
                .active_scope_subjects
                .get(scope)
                .map_or(0, BTreeSet::len),
        }
    }

    fn record_duplicate(
        &mut self,
        existing_id: [u8; 16],
        logical_time_ms: u64,
    ) -> Result<IngestOutcome, HostedReviewError> {
        let subject = self
            .subjects
            .get_mut(&existing_id)
            .ok_or(HostedReviewError::SubjectNotFound)?;
        subject.item.summary.duplicate_count =
            subject.item.summary.duplicate_count.saturating_add(1);
        subject.last_received_ms = logical_time_ms;
        Ok(IngestOutcome::Duplicate {
            subject_id: existing_id,
            duplicate_count: subject.item.summary.duplicate_count,
        })
    }

    /// Ingests exact proof-shaped bytes after independent local decoding and evaluation.
    pub fn ingest_proof(
        &mut self,
        scope: &HostedScope,
        input: &ProofIngest,
    ) -> Result<IngestOutcome, HostedReviewError> {
        bounded(
            &input.attempt_id,
            MAX_REVIEW_IDENTITY_BYTES,
            true,
            "attempt id",
        )?;
        let proof_bytes_digest = change_proof::sha384(&input.proof_bytes);
        let proof_bytes_key = ProofGroupKey {
            scope: scope.clone(),
            proof_digest: proof_bytes_digest,
        };
        if let Some(existing_id) = self.proof_bytes_groups.get(&proof_bytes_key).copied() {
            return self.record_duplicate(existing_id, input.logical_time_ms);
        }

        let envelope =
            change_proof::decode(&input.proof_bytes).map_err(HostedReviewError::ProofEvidence)?;
        validate_proof_scope(&envelope, scope)?;
        let Some(trust_anchors) = self.trust_anchors.get(scope) else {
            return Err(HostedReviewError::ProofRefused(PccRefusal::new(
                RefusalCode::AcwSignatureInvalid,
                "trustAnchors",
            )));
        };
        let (kind, outcome, basis, missing) = match change_proof::evaluate_verified(
            &input.proof_bytes,
            input.logical_time_ms,
            trust_anchors,
        ) {
            ProofVerdict::Accepted(_) => (
                QueueItemKind::AcceptedProof,
                QueueOutcome::Accepted,
                VerificationBasis::VerifiedProof,
                Vec::new(),
            ),
            ProofVerdict::Incomplete(IncompleteProof { missing }) => (
                QueueItemKind::IncompleteEvidence,
                QueueOutcome::Incomplete,
                VerificationBasis::IncompleteProof,
                missing.into_iter().collect(),
            ),
            ProofVerdict::Refused(refusal) => {
                return Err(HostedReviewError::ProofRefused(refusal));
            }
        };
        let trace = proof_trace(&envelope, proof_bytes_digest)?;
        let key = ProofGroupKey {
            scope: scope.clone(),
            proof_digest: trace.proof_digest,
        };
        if let Some(existing_id) = self.proof_groups.get(&key).copied() {
            let outcome = self.record_duplicate(existing_id, input.logical_time_ms)?;
            self.proof_bytes_groups.insert(proof_bytes_key, existing_id);
            return Ok(outcome);
        }

        let scope_bytes = scope.encode_vec()?;
        let id = subject_id(&[&scope_bytes, b"proof", &trace.proof_digest])?;
        let lane_members = if kind == QueueItemKind::AcceptedProof {
            self.active_proof_lane(scope, &trace.publication.target_ref)
        } else {
            Vec::new()
        };
        for lane_id in &lane_members {
            let lane_subject = self
                .subjects
                .get(lane_id)
                .ok_or(HostedReviewError::SubjectNotFound)?;
            if lane_subject.item.audit.len() >= MAX_REVIEW_EVENTS_PER_SUBJECT {
                return Err(HostedReviewError::EventCapacity);
            }
        }

        let missing_text = missing_exception(&missing);
        let target_ref = trace.publication.target_ref.clone();
        let item = QueueItem {
            summary: QueueItemSummary {
                subject_id: id,
                scope: scope.clone(),
                kind,
                outcome,
                verification_basis: basis,
                review_state: ReviewState::New,
                run_id: trace.run_id.clone(),
                target_ref: target_ref.clone(),
                policy: trace.policy.pin.clone(),
                proof_digest: Some(trace.proof_digest),
                report_digest: None,
                assignee: None,
                revision: 0,
                duplicate_count: 0,
                first_received_ms: input.logical_time_ms,
                first_exception: missing_text,
                next_action: Vec::new(),
                superseded_by: None,
            },
            intake_attempt_id: input.attempt_id.clone(),
            delegation_id: trace.delegation_id.clone(),
            changed_paths: trace.changed_paths.clone(),
            service: input.service.clone(),
            failure: None,
            reproduced_failure: None,
            missing_dependencies: missing,
            proof_trace: Some(trace),
            supersedes: lane_members.clone(),
            audit: Vec::new(),
        };
        if self.subjects.contains_key(&id) {
            return Err(HostedReviewError::SubjectIdCollision);
        }
        self.subjects.insert(
            id,
            Subject {
                item,
                evidence_bytes: input.proof_bytes.clone(),
                last_received_ms: input.logical_time_ms,
            },
        );
        self.proof_groups.insert(key, id);
        self.proof_bytes_groups.insert(proof_bytes_key, id);
        for lane_id in &lane_members {
            self.mark_superseded(*lane_id, id, input.logical_time_ms)?;
        }
        self.active_proof_lanes
            .entry((scope.clone(), target_ref))
            .or_default()
            .insert(id);
        let order_key = (input.logical_time_ms, id);
        self.scope_subjects
            .entry(scope.clone())
            .or_default()
            .insert(order_key);
        self.active_scope_subjects
            .entry(scope.clone())
            .or_default()
            .insert(order_key);
        Ok(IngestOutcome::NewSubject {
            subject_id: id,
            superseded: lane_members,
        })
    }

    /// Ingests a report-only refusal. Report bytes are never decoded as or
    /// promoted to proof bytes, and no accepted artifact is created.
    pub fn ingest_refusal_report(
        &mut self,
        scope: &HostedScope,
        input: &RefusalReportSubmission,
    ) -> Result<IngestOutcome, HostedReviewError> {
        bounded(
            &input.attempt_id,
            MAX_REVIEW_IDENTITY_BYTES,
            true,
            "attempt id",
        )?;
        bounded(
            &input.report_bytes,
            MAX_REVIEW_REPORT_BYTES,
            true,
            "report bytes",
        )?;
        let report_digest = change_proof::sha384(&input.report_bytes);
        let key = ReportGroupKey {
            scope: scope.clone(),
            report_digest,
            run_id: input.run_id.clone(),
            target_ref: input.target_ref.clone(),
            policy_digest: input.policy.digest,
        };
        if let Some(existing_id) = self.report_groups.get(&key).copied() {
            return self.record_duplicate(existing_id, input.logical_time_ms);
        }

        let scope_bytes = scope.encode_vec()?;
        let id = subject_id(&[
            &scope_bytes,
            b"refusal-report",
            &report_digest,
            &input.run_id,
            &input.target_ref,
            &input.policy.digest,
        ])?;
        let item = QueueItem {
            summary: QueueItemSummary {
                subject_id: id,
                scope: scope.clone(),
                kind: QueueItemKind::RefusalReport,
                outcome: QueueOutcome::Refused,
                verification_basis: VerificationBasis::ReportedFailure,
                review_state: ReviewState::New,
                run_id: input.run_id.clone(),
                target_ref: input.target_ref.clone(),
                policy: input.policy.clone(),
                proof_digest: None,
                report_digest: Some(report_digest),
                assignee: None,
                revision: 0,
                duplicate_count: 0,
                first_received_ms: input.logical_time_ms,
                first_exception: Some(ExceptionProjection {
                    code: input.failure.code.clone(),
                    field: input.failure.field.clone(),
                    next_action: input.failure.next_action.clone(),
                }),
                next_action: input.failure.next_action.clone(),
                superseded_by: None,
            },
            intake_attempt_id: input.attempt_id.clone(),
            delegation_id: input.delegation_id.clone(),
            changed_paths: input.changed_paths.clone(),
            service: input.service.clone(),
            failure: Some(input.failure.clone()),
            reproduced_failure: None,
            missing_dependencies: Vec::new(),
            proof_trace: None,
            supersedes: Vec::new(),
            audit: Vec::new(),
        };
        if self.subjects.contains_key(&id) {
            return Err(HostedReviewError::SubjectIdCollision);
        }
        self.subjects.insert(
            id,
            Subject {
                item,
                evidence_bytes: input.report_bytes.clone(),
                last_received_ms: input.logical_time_ms,
            },
        );
        self.report_groups.insert(key, id);
        let order_key = (input.logical_time_ms, id);
        self.scope_subjects
            .entry(scope.clone())
            .or_default()
            .insert(order_key);
        self.active_scope_subjects
            .entry(scope.clone())
            .or_default()
            .insert(order_key);
        Ok(IngestOutcome::NewSubject {
            subject_id: id,
            superseded: Vec::new(),
        })
    }
}
