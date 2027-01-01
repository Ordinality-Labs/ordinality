use std::collections::{BTreeMap, BTreeSet};

use pqvcs_server_proofs_change::change_proof::{
    self, IncompleteProof, PccRefusal, ProofEnvelope, ProofTrustAnchors, ProofVerdict, RefusalCode,
};
use pqvcs_wire::hosted_enrollment::HostedScope;

use super::trace::{
    missing_exception, proof_trace, validate_proof_scope, ExceptionProjection, IngestOutcome,
    ProofGroupKey, QueueIndexCounts, QueueItem, QueueItemSummary, ReportGroupKey, Subject,
};
use super::types::{
    bounded, malformed, subject_id, HostedReviewError, ProofIngest, QueueItemKind, QueueOutcome,
    RefusalReportSubmission, ReviewPolicyPin, ReviewState, VerificationBasis,
};
use super::{MAX_REVIEW_EVENTS_PER_SUBJECT, MAX_REVIEW_IDENTITY_BYTES, MAX_REVIEW_REPORT_BYTES};

/// Pre-verified queue mutation produced by a verified [`SharedExceptionQueue`]
/// proof ingest call in the same process.
///
/// All fields are private so callers cannot construct a delta without first
/// passing scope validation and trust-anchored cryptographic verification.
#[derive(Debug, Clone)]
pub struct VerifiedProofDelta {
    kind: VerifiedProofDeltaKind,
}

#[derive(Debug, Clone)]
struct NewSubjectDelta {
    subject_id: [u8; 16],
    subject: Subject,
    proof_key: ProofGroupKey,
    proof_bytes_key: ProofGroupKey,
    superseded: Vec<[u8; 16]>,
    scope: HostedScope,
    target_ref: Vec<u8>,
    logical_time_ms: u64,
}

#[derive(Debug, Clone)]
enum VerifiedProofDeltaKind {
    NewSubject(Box<NewSubjectDelta>),
    Duplicate {
        subject_id: [u8; 16],
        logical_time_ms: u64,
        proof_bytes_key: Option<Box<ProofGroupKey>>,
    },
}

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

    /// Returns the stored policy pin for an already-indexed exact-byte proof in
    /// `scope` without decoding `proof_bytes`.
    pub fn proof_bytes_policy_pin(
        &self,
        scope: &HostedScope,
        proof_bytes: &[u8],
    ) -> Option<&ReviewPolicyPin> {
        let proof_bytes_key = ProofGroupKey {
            scope: scope.clone(),
            proof_digest: change_proof::sha384(proof_bytes),
        };
        let existing_id = self.proof_bytes_groups.get(&proof_bytes_key)?;
        self.subjects
            .get(existing_id)
            .map(|subject| &subject.item.summary.policy)
    }

    /// Ingests exact proof-shaped bytes after independent local decoding and evaluation.
    pub fn ingest_proof(
        &mut self,
        scope: &HostedScope,
        input: &ProofIngest,
    ) -> Result<IngestOutcome, HostedReviewError> {
        let (outcome, _) = self.ingest_proof_inner(scope, input, None, false)?;
        Ok(outcome)
    }

    /// Ingests exact proof-shaped bytes and returns a pre-verified queue delta
    /// capturing the exact mutation for constant-time snapshot synchronization.
    pub fn ingest_proof_with_delta(
        &mut self,
        scope: &HostedScope,
        input: &ProofIngest,
    ) -> Result<(IngestOutcome, VerifiedProofDelta), HostedReviewError> {
        let (outcome, delta) = self.ingest_proof_inner(scope, input, None, true)?;
        let delta = delta.ok_or(HostedReviewError::MalformedInput("verified proof delta"))?;
        Ok((outcome, delta))
    }

    /// Ingests an already-decoded proof envelope after full scope validation
    /// and trust-anchored cryptographic verification while preserving the fast
    /// `proof_bytes_groups` duplicate check.
    pub fn ingest_decoded_proof(
        &mut self,
        scope: &HostedScope,
        input: &ProofIngest,
        envelope: &ProofEnvelope,
    ) -> Result<IngestOutcome, HostedReviewError> {
        let (outcome, _) = self.ingest_proof_inner(scope, input, Some(envelope), false)?;
        Ok(outcome)
    }

    /// Ingests an already-decoded proof envelope after full scope validation
    /// and trust-anchored cryptographic verification, returning a pre-verified
    /// queue delta for constant-time snapshot synchronization.
    pub fn ingest_decoded_proof_with_delta(
        &mut self,
        scope: &HostedScope,
        input: &ProofIngest,
        envelope: &ProofEnvelope,
    ) -> Result<(IngestOutcome, VerifiedProofDelta), HostedReviewError> {
        let (outcome, delta) = self.ingest_proof_inner(scope, input, Some(envelope), true)?;
        let delta = delta.ok_or(HostedReviewError::MalformedInput("verified proof delta"))?;
        Ok((outcome, delta))
    }

    /// Applies a pre-verified proof delta constructed by an in-process verified
    /// ingest call across all primary and secondary queue indexes in constant
    /// time without decoding or re-verifying proof bytes.
    pub fn apply_verified_proof_delta(
        &mut self,
        delta: VerifiedProofDelta,
    ) -> Result<(), HostedReviewError> {
        match delta.kind {
            VerifiedProofDeltaKind::Duplicate {
                subject_id,
                logical_time_ms,
                proof_bytes_key,
            } => {
                let _ = self.record_duplicate(subject_id, logical_time_ms)?;
                if let Some(proof_bytes_key) = proof_bytes_key {
                    self.proof_bytes_groups.insert(*proof_bytes_key, subject_id);
                }
                Ok(())
            }
            VerifiedProofDeltaKind::NewSubject(new_subject) => {
                let NewSubjectDelta {
                    subject_id,
                    subject,
                    proof_key,
                    proof_bytes_key,
                    superseded,
                    scope,
                    target_ref,
                    logical_time_ms,
                } = *new_subject;
                if self.subjects.contains_key(&subject_id) {
                    return Err(HostedReviewError::SubjectIdCollision);
                }
                for lane_id in &superseded {
                    let lane_subject = self
                        .subjects
                        .get(lane_id)
                        .ok_or(HostedReviewError::SubjectNotFound)?;
                    if lane_subject.item.audit.len() >= MAX_REVIEW_EVENTS_PER_SUBJECT {
                        return Err(HostedReviewError::EventCapacity);
                    }
                }
                self.subjects.insert(subject_id, subject);
                self.proof_groups.insert(proof_key, subject_id);
                self.proof_bytes_groups.insert(proof_bytes_key, subject_id);
                for lane_id in &superseded {
                    self.mark_superseded(*lane_id, subject_id, logical_time_ms)?;
                }
                self.active_proof_lanes
                    .entry((scope.clone(), target_ref))
                    .or_default()
                    .insert(subject_id);
                let order_key = (logical_time_ms, subject_id);
                self.scope_subjects
                    .entry(scope.clone())
                    .or_default()
                    .insert(order_key);
                self.active_scope_subjects
                    .entry(scope)
                    .or_default()
                    .insert(order_key);
                Ok(())
            }
        }
    }

    fn ingest_proof_inner(
        &mut self,
        scope: &HostedScope,
        input: &ProofIngest,
        pre_decoded: Option<&ProofEnvelope>,
        capture_delta: bool,
    ) -> Result<(IngestOutcome, Option<VerifiedProofDelta>), HostedReviewError> {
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
            let outcome = self.record_duplicate(existing_id, input.logical_time_ms)?;
            let delta = capture_delta.then_some(VerifiedProofDelta {
                kind: VerifiedProofDeltaKind::Duplicate {
                    subject_id: existing_id,
                    logical_time_ms: input.logical_time_ms,
                    proof_bytes_key: None,
                },
            });
            return Ok((outcome, delta));
        }

        let decoded_owned;
        let envelope = match pre_decoded {
            Some(envelope) => envelope,
            None => {
                decoded_owned = change_proof::decode(&input.proof_bytes)
                    .map_err(HostedReviewError::ProofEvidence)?;
                &decoded_owned
            }
        };
        validate_proof_scope(envelope, scope)?;
        let Some(trust_anchors) = self.trust_anchors.get(scope) else {
            return Err(HostedReviewError::ProofRefused(PccRefusal::new(
                RefusalCode::AcwSignatureInvalid,
                "trustAnchors",
            )));
        };
        let empty_objects = BTreeMap::new();
        let (kind, outcome, basis, missing) =
            match change_proof::evaluate_decoded_verified_with_objects(
                envelope,
                input.logical_time_ms,
                &empty_objects,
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
        let trace = proof_trace(envelope, proof_bytes_digest)?;
        let key = ProofGroupKey {
            scope: scope.clone(),
            proof_digest: trace.proof_digest,
        };
        if let Some(existing_id) = self.proof_groups.get(&key).copied() {
            let outcome = self.record_duplicate(existing_id, input.logical_time_ms)?;
            let delta = capture_delta.then(|| VerifiedProofDelta {
                kind: VerifiedProofDeltaKind::Duplicate {
                    subject_id: existing_id,
                    logical_time_ms: input.logical_time_ms,
                    proof_bytes_key: Some(Box::new(proof_bytes_key.clone())),
                },
            });
            self.proof_bytes_groups.insert(proof_bytes_key, existing_id);
            return Ok((outcome, delta));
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
        let subject = Subject {
            item,
            evidence_bytes: input.proof_bytes.clone(),
            last_received_ms: input.logical_time_ms,
        };
        let delta = capture_delta.then(|| VerifiedProofDelta {
            kind: VerifiedProofDeltaKind::NewSubject(Box::new(NewSubjectDelta {
                subject_id: id,
                subject: subject.clone(),
                proof_key: key.clone(),
                proof_bytes_key: proof_bytes_key.clone(),
                superseded: lane_members.clone(),
                scope: scope.clone(),
                target_ref: target_ref.clone(),
                logical_time_ms: input.logical_time_ms,
            })),
        });
        self.subjects.insert(id, subject);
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
        Ok((
            IngestOutcome::NewSubject {
                subject_id: id,
                superseded: lane_members,
            },
            delta,
        ))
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
