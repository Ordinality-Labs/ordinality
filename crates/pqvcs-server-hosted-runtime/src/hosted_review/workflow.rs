use pqvcs_server_proofs_change::change_proof;
use pqvcs_wire::hosted_enrollment::HostedScope;

use super::queue::SharedExceptionQueue;
use super::trace::{next_action, QueueFilter, QueueItem, QueueItemSummary, Subject};
use super::types::{
    bounded, HostedReviewError, QueueItemKind, ReproducedFailure, ReviewAuditResult,
    ReviewOperation, ReviewState, VerificationBasis, ACTOR_SERVICE,
};
use super::{
    MAX_REVIEW_EVENTS_PER_SUBJECT, MAX_REVIEW_IDENTITY_BYTES, MAX_REVIEW_INVENTORY_PAGE,
    MAX_REVIEW_NOTE_BYTES,
};

impl SharedExceptionQueue {
    /// Lists deterministic scoped inventory rows, filtered and bounded.
    pub fn list(&self, scope: &HostedScope, filter: &QueueFilter) -> Vec<QueueItemSummary> {
        let limit = filter.limit.min(MAX_REVIEW_INVENTORY_PAGE);
        if limit == 0 {
            return Vec::new();
        }
        let index = if filter.include_superseded {
            &self.scope_subjects
        } else {
            &self.active_scope_subjects
        };
        let Some(entries) = index.get(scope) else {
            return Vec::new();
        };
        entries
            .iter()
            .filter_map(|(_, id)| {
                let subject = self.subjects.get(id)?;
                let summary = &subject.item.summary;
                if !filter.include_superseded && summary.review_state == ReviewState::Superseded {
                    return None;
                }
                if filter
                    .run_id
                    .as_ref()
                    .is_some_and(|run| run != &summary.run_id)
                    || filter
                        .target_ref
                        .as_ref()
                        .is_some_and(|target| target != &summary.target_ref)
                    || filter
                        .policy_digest
                        .as_ref()
                        .is_some_and(|digest| digest != &summary.policy.digest)
                    || filter
                        .policy_epoch
                        .is_some_and(|epoch| epoch != summary.policy.epoch)
                    || filter
                        .policy_version
                        .is_some_and(|version| version != summary.policy.version)
                    || filter
                        .outcome
                        .is_some_and(|outcome| outcome != summary.outcome)
                    || filter.kind.is_some_and(|kind| kind != summary.kind)
                {
                    return None;
                }
                Some(subject)
            })
            .skip(filter.offset)
            .take(limit)
            .map(|subject| {
                let mut row = subject.item.summary.clone();
                row.next_action = next_action(&subject.item);
                row
            })
            .collect()
    }

    /// Returns a detailed exact-scope item projection.
    pub fn get(
        &self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
    ) -> Result<QueueItem, HostedReviewError> {
        let subject = self.subject(scope, subject_id_value)?;
        let mut item = subject.item.clone();
        item.summary.next_action = next_action(&item);
        Ok(item)
    }

    /// Claims an unassigned subject at the exact expected revision.
    pub fn claim(
        &mut self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
        actor: &[u8],
        expected_revision: u64,
        logical_time_ms: u64,
    ) -> Result<u64, HostedReviewError> {
        self.mutate_review(
            scope,
            subject_id_value,
            actor,
            expected_revision,
            logical_time_ms,
            ReviewOperation::Claim,
            None,
            None,
            None,
        )
    }

    /// Requests follow-up from the current assignee.
    pub fn request_follow_up(
        &mut self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
        actor: &[u8],
        expected_revision: u64,
        logical_time_ms: u64,
        note: &[u8],
    ) -> Result<u64, HostedReviewError> {
        self.mutate_review(
            scope,
            subject_id_value,
            actor,
            expected_revision,
            logical_time_ms,
            ReviewOperation::RequestFollowUp,
            None,
            Some(note),
            None,
        )
    }

    /// Hands a claimed subject from the current assignee to another reviewer.
    #[allow(clippy::too_many_arguments)]
    pub fn hand_off(
        &mut self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
        actor: &[u8],
        expected_revision: u64,
        logical_time_ms: u64,
        next_reviewer: &[u8],
        note: &[u8],
    ) -> Result<u64, HostedReviewError> {
        self.mutate_review(
            scope,
            subject_id_value,
            actor,
            expected_revision,
            logical_time_ms,
            ReviewOperation::HandOff,
            Some(next_reviewer),
            Some(note),
            None,
        )
    }

    /// Marks a claimed or follow-up subject reviewed by its current assignee.
    pub fn mark_reviewed(
        &mut self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
        actor: &[u8],
        expected_revision: u64,
        logical_time_ms: u64,
        note: &[u8],
    ) -> Result<u64, HostedReviewError> {
        self.mutate_review(
            scope,
            subject_id_value,
            actor,
            expected_revision,
            logical_time_ms,
            ReviewOperation::MarkReviewed,
            None,
            Some(note),
            None,
        )
    }

    /// Attaches an independently reproduced local verdict to a report while
    /// preserving its report-only basis and absence of an accepted artifact.
    pub fn record_reproduced_verdict(
        &mut self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
        actor: &[u8],
        expected_revision: u64,
        logical_time_ms: u64,
        reproduced: ReproducedFailure,
    ) -> Result<u64, HostedReviewError> {
        self.mutate_review(
            scope,
            subject_id_value,
            actor,
            expected_revision,
            logical_time_ms,
            ReviewOperation::RecordReproduction,
            None,
            None,
            Some(reproduced),
        )
    }

    /// Returns exact accepted proof bytes for an accepted-proof subject.
    /// Refusal reports and incomplete evidence fail closed because neither is
    /// an accepted artifact.
    pub fn accepted_artifact(
        &self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
    ) -> Result<Vec<u8>, HostedReviewError> {
        let subject = self.subject(scope, subject_id_value)?;
        if subject.item.summary.kind != QueueItemKind::AcceptedProof {
            return Err(HostedReviewError::NoAcceptedArtifact);
        }
        Ok(subject.evidence_bytes.clone())
    }

    /// Returns exact report bytes for a refusal-report subject through the
    /// report export path. This method never returns proof bytes.
    pub fn refusal_report_bytes(
        &self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
    ) -> Result<Vec<u8>, HostedReviewError> {
        let subject = self.subject(scope, subject_id_value)?;
        if subject.item.summary.kind != QueueItemKind::RefusalReport {
            return Err(HostedReviewError::MalformedInput("not a refusal report"));
        }
        Ok(subject.evidence_bytes.clone())
    }

    fn subject(
        &self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
    ) -> Result<&Subject, HostedReviewError> {
        let subject = self
            .subjects
            .get(&subject_id_value)
            .ok_or(HostedReviewError::SubjectNotFound)?;
        if !subject.scope_matches(scope) {
            return Err(HostedReviewError::ScopeMismatch);
        }
        Ok(subject)
    }

    pub(super) fn active_proof_lane(
        &self,
        scope: &HostedScope,
        target_ref: &[u8],
    ) -> Vec<[u8; 16]> {
        self.active_proof_lanes
            .get(&(scope.clone(), target_ref.to_vec()))
            .map(|ids| ids.iter().copied().collect())
            .unwrap_or_default()
    }

    #[doc(hidden)]
    pub fn mark_superseded(
        &mut self,
        old_id: [u8; 16],
        new_id: [u8; 16],
        logical_time_ms: u64,
    ) -> Result<(), HostedReviewError> {
        let (scope, target_ref, first_received_ms, kind) = {
            let subject = self
                .subjects
                .get_mut(&old_id)
                .ok_or(HostedReviewError::SubjectNotFound)?;
            if subject.item.audit.len() >= MAX_REVIEW_EVENTS_PER_SUBJECT {
                return Err(HostedReviewError::EventCapacity);
            }
            subject.item.summary.review_state = ReviewState::Superseded;
            subject.item.summary.superseded_by = Some(new_id);
            subject.item.summary.assignee = None;
            subject.item.summary.revision = subject.item.summary.revision.saturating_add(1);
            let revision = subject.item.summary.revision;
            subject.push_event(
                ACTOR_SERVICE,
                ReviewOperation::Supersede,
                ReviewAuditResult::Applied,
                revision,
                logical_time_ms,
                None,
                None,
            )?;
            (
                subject.item.summary.scope.clone(),
                subject.item.summary.target_ref.clone(),
                subject.item.summary.first_received_ms,
                subject.item.summary.kind,
            )
        };
        if matches!(
            kind,
            QueueItemKind::AcceptedProof | QueueItemKind::IncompleteEvidence
        ) {
            let lane_key = (scope.clone(), target_ref);
            if let Some(lane) = self.active_proof_lanes.get_mut(&lane_key) {
                lane.remove(&old_id);
                if lane.is_empty() {
                    self.active_proof_lanes.remove(&lane_key);
                }
            }
        }
        if let Some(active) = self.active_scope_subjects.get_mut(&scope) {
            active.remove(&(first_received_ms, old_id));
            if active.is_empty() {
                self.active_scope_subjects.remove(&scope);
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn mutate_review(
        &mut self,
        scope: &HostedScope,
        subject_id_value: [u8; 16],
        actor: &[u8],
        expected_revision: u64,
        logical_time_ms: u64,
        operation: ReviewOperation,
        next_reviewer: Option<&[u8]>,
        note: Option<&[u8]>,
        reproduced: Option<ReproducedFailure>,
    ) -> Result<u64, HostedReviewError> {
        bounded(actor, MAX_REVIEW_IDENTITY_BYTES, true, "review actor")?;
        if let Some(note_bytes) = note {
            bounded(note_bytes, MAX_REVIEW_NOTE_BYTES, false, "review note")?;
        }
        let subject = self
            .subjects
            .get_mut(&subject_id_value)
            .ok_or(HostedReviewError::SubjectNotFound)?;
        if !subject.scope_matches(scope) {
            return Err(HostedReviewError::ScopeMismatch);
        }
        let current_revision = subject.item.summary.revision;
        if current_revision != expected_revision {
            subject.push_event(
                actor,
                operation,
                ReviewAuditResult::HostConflict,
                current_revision,
                logical_time_ms,
                note.map(change_proof::sha384),
                None,
            )?;
            return Err(HostedReviewError::RevisionConflict {
                expected_revision,
                current_revision,
            });
        }

        if subject.item.audit.len() >= MAX_REVIEW_EVENTS_PER_SUBJECT {
            return Err(HostedReviewError::EventCapacity);
        }
        let summary = &subject.item.summary;
        if summary.review_state == ReviewState::Superseded {
            return Err(HostedReviewError::InvalidTransition("subject superseded"));
        }
        if summary.review_state == ReviewState::Reviewed
            && operation != ReviewOperation::RecordReproduction
        {
            return Err(HostedReviewError::InvalidTransition("subject reviewed"));
        }
        let assignee = summary.assignee.clone();
        match operation {
            ReviewOperation::Claim => {
                if summary.review_state != ReviewState::New || assignee.is_some() {
                    return Err(HostedReviewError::InvalidTransition(
                        "claim requires new subject",
                    ));
                }
            }
            ReviewOperation::HandOff => {
                let next =
                    next_reviewer.ok_or(HostedReviewError::MalformedInput("handoff target"))?;
                bounded(next, MAX_REVIEW_IDENTITY_BYTES, true, "handoff target")?;
                if next == actor {
                    return Err(HostedReviewError::InvalidTransition(
                        "handoff target is actor",
                    ));
                }
                if assignee.as_deref() != Some(actor)
                    || !matches!(
                        summary.review_state,
                        ReviewState::Claimed | ReviewState::FollowUpRequested
                    )
                {
                    return Err(HostedReviewError::InvalidTransition(
                        "handoff requires owner",
                    ));
                }
            }
            ReviewOperation::RequestFollowUp | ReviewOperation::MarkReviewed => {
                if assignee.as_deref() != Some(actor)
                    || !matches!(
                        summary.review_state,
                        ReviewState::Claimed | ReviewState::FollowUpRequested
                    )
                {
                    return Err(HostedReviewError::InvalidTransition(
                        "operation requires current assignee",
                    ));
                }
            }
            ReviewOperation::RecordReproduction => {
                if summary.kind != QueueItemKind::RefusalReport
                    || reproduced.is_none()
                    || subject.item.reproduced_failure.is_some()
                {
                    return Err(HostedReviewError::InvalidTransition(
                        "reproduction requires refusal report",
                    ));
                }
            }
            ReviewOperation::Supersede => {
                return Err(HostedReviewError::InvalidTransition(
                    "supersede is service-generated",
                ));
            }
        }

        let new_revision = current_revision.saturating_add(1);
        let note_digest = note.map(change_proof::sha384);
        let mut audit_assignee = None;
        match operation {
            ReviewOperation::Claim => {
                subject.item.summary.review_state = ReviewState::Claimed;
                subject.item.summary.assignee = Some(actor.to_vec());
                audit_assignee = Some(actor.to_vec());
            }
            ReviewOperation::HandOff => {
                let next =
                    next_reviewer.ok_or(HostedReviewError::MalformedInput("handoff target"))?;
                subject.item.summary.review_state = ReviewState::Claimed;
                subject.item.summary.assignee = Some(next.to_vec());
                audit_assignee = Some(next.to_vec());
            }
            ReviewOperation::RequestFollowUp => {
                subject.item.summary.review_state = ReviewState::FollowUpRequested;
            }
            ReviewOperation::MarkReviewed => {
                subject.item.summary.review_state = ReviewState::Reviewed;
            }
            ReviewOperation::RecordReproduction => {
                subject.item.reproduced_failure = reproduced;
                subject.item.summary.verification_basis =
                    VerificationBasis::ReportedFailureReproduced;
            }
            ReviewOperation::Supersede => {}
        }
        subject.item.summary.revision = new_revision;
        subject.push_event(
            actor,
            operation,
            ReviewAuditResult::Applied,
            new_revision,
            logical_time_ms,
            note_digest,
            audit_assignee,
        )?;
        Ok(new_revision)
    }
}
