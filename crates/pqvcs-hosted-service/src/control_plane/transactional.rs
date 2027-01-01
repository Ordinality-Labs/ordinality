use pqvcs_hosted_net::{HostedRequest, HostedResponse, TransportError};
use pqvcs_hosted_store::transaction::{
    CommitInput, FencedResolution, OperationIntent, OperationRequest, TransactionSuccess,
};
use pqvcs_hosted_store::HostedStateStore;
use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_hosted_ops::hosted_operations::{
    commit_scoped_mutation, AuditChain, AuditEventFact, HostedOperationsError, ScopedMutationFact,
};
use pqvcs_server_hosted_runtime::hosted_review::VerifiedProofDelta;
use pqvcs_server_proofs_change::change_proof::sha384;

use crate::control_plane::plane::Plane;
use crate::control_plane::service::ControlPlaneService;
use crate::control_plane::{
    decode_stored_result, encode_stored_result, event, journal_head, next_journal_chain_hash,
    read_delta_for, rej, retry_outcome, Evaluation, FencedOperationExecutor, IndexedEvent,
    MAX_EVENTS, SUBJECT,
};
use crate::control_plane_audit::{
    control_plane_effect_digest, hosted_scope_digest, operations_actor_alias,
    operations_audit_action, operations_audit_outcome, operations_audit_response,
    ControlPlaneAtomicCommitter,
};

struct PreparedMutation {
    kind: u64,
    outcome: String,
    result: Vec<u8>,
    evaluation_time_ms: Option<u64>,
    proof_delta: Option<VerifiedProofDelta>,
    next_count: usize,
    raw_event: Vec<u8>,
    next_chain_hash: [u8; 48],
    state: Vec<u8>,
    journal_backfill: Vec<Vec<u8>>,
    stored_result: Vec<u8>,
    expected_revision: u64,
    expected_fence: FenceToken,
    next_revision: u64,
    effect_digest: [u8; 48],
    scope_digest: [u8; 48],
    scope_chain: AuditChain,
    fact: AuditEventFact,
    mutation: ScopedMutationFact,
    speculative_token: u64,
}

enum PrepareOutcome {
    Done(HostedResponse),
    AbortAndReturn(HostedResponse),
    Ready(Box<PreparedMutation>),
}

impl<S: HostedStateStore + Send + 'static> ControlPlaneService<S> {
    /// Executes one transactional control-plane mutation with durable Postgres
    /// and custody I/O (`resolve_operation`, `abort_pending_operation`,
    /// `execute`) running completely outside `self.writer`.
    #[allow(clippy::too_many_lines)]
    pub(super) fn dispatch_transactional(
        &self,
        executor: &dyn FencedOperationExecutor,
        actor: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        let intent = OperationIntent {
            operation: request.operation.clone().into_bytes(),
            request_id: request.request_id.clone(),
            subject: SUBJECT.to_vec(),
            actor: Plane::<S>::transaction_actor(actor),
            request_digest: Plane::<S>::request_digest(&request),
        };
        let operation = request.operation.clone().into_bytes();
        let request_id = request.request_id.clone();

        let mut pending_fence = None;
        match executor.resolve_operation(&operation, &request_id) {
            Ok(FencedResolution::Committed {
                intent: stored,
                receipt,
            }) => {
                if stored != intent {
                    return HostedResponse::new(request.request_id, "host-conflict", Vec::new());
                }
                let (event_count, journal_chain_hash, revision, fence) = {
                    let plane = self
                        .writer
                        .lock()
                        .map_err(|_| rej("control-plane lock poisoned"))?;
                    if plane.durable_failure {
                        return HostedResponse::new(
                            request.request_id,
                            "host-unavailable",
                            Vec::new(),
                        );
                    }
                    (
                        plane.event_count,
                        plane.journal_chain_hash,
                        plane.revision,
                        plane.fence,
                    )
                };
                let state = journal_head(event_count as u64, journal_chain_hash);
                let audit =
                    Plane::<S>::transaction_audit(actor, &request, "host-acknowledged", &state);
                let tx_request = OperationRequest {
                    intent,
                    objects: Vec::new(),
                    commit: CommitInput {
                        expected_revision: revision,
                        expected_fence: FenceToken::new(fence),
                        state,
                        result: receipt.result.clone(),
                        audit,
                        outbox: Vec::new(),
                        quota: Vec::new(),
                        journal_entry: None,
                        journal_backfill: Vec::new(),
                    },
                };
                let success = match executor.execute(tx_request) {
                    Ok(success) => success,
                    Err(failure) => {
                        return Plane::<S>::transaction_failure_response(
                            request.request_id,
                            failure,
                        );
                    }
                };
                {
                    let mut plane = self
                        .writer
                        .lock()
                        .map_err(|_| rej("control-plane lock poisoned"))?;
                    if plane.revision < success.receipt.revision
                        || plane.fence < success.receipt.fence.get()
                        || plane.operations_audit.as_ref().is_some_and(|audit| {
                            audit
                                .chains
                                .values()
                                .map(AuditChain::event_count)
                                .sum::<u64>()
                                < success.receipt.revision
                        })
                    {
                        plane.reload_durable_state_and_audit()?;
                        self.sync_read_state(&mut plane)?;
                    }
                }
                let (stored_outcome, stored_result) =
                    decode_stored_result(&success.receipt.result)?;
                return HostedResponse::new(
                    request.request_id,
                    retry_outcome(stored_outcome),
                    stored_result,
                );
            }
            Ok(FencedResolution::Pending {
                intent: stored,
                reservation_fence,
            }) => {
                if stored != intent {
                    return HostedResponse::new(request.request_id, "host-conflict", Vec::new());
                }
                pending_fence = Some(reservation_fence);
            }
            Ok(FencedResolution::Absent) => {}
            Err(failure) => {
                return Plane::<S>::transaction_failure_response(request.request_id, failure);
            }
        }

        let prepared = match self.prepare_transactional_mutation(actor, &request)? {
            PrepareOutcome::Done(response) => return Ok(response),
            PrepareOutcome::AbortAndReturn(response) => {
                if let Some(reservation_fence) = pending_fence
                    && let Err(failure) =
                        executor.abort_pending_operation(&operation, &request_id, reservation_fence)
                {
                    return Plane::<S>::transaction_failure_response(request.request_id, failure);
                }
                return Ok(response);
            }
            PrepareOutcome::Ready(prepared) => *prepared,
        };

        let mut scope_chain = prepared.scope_chain;
        let expected_revision = prepared.expected_revision;
        let expected_fence = prepared.expected_fence;
        let next_revision = prepared.next_revision;
        let scope_digest = prepared.scope_digest;

        enum CommitOutcome {
            Accepted(TransactionSuccess),
            InertRetry(TransactionSuccess),
            Failed(HostedOperationsError),
        }
        let commit_outcome = {
            let mut committer = ControlPlaneAtomicCommitter {
                executor,
                intent,
                expected_revision,
                expected_fence,
                state: prepared.state,
                journal_entry: Some(prepared.raw_event),
                journal_backfill: prepared.journal_backfill,
                result: prepared.stored_result,
                effect_digest: prepared.effect_digest,
                success: None,
                inert_retry_success: None,
            };
            let commit_result = commit_scoped_mutation(
                &mut scope_chain,
                &mut committer,
                prepared.fact,
                prepared.mutation,
            );
            if let Some(inert_success) = committer.inert_retry_success.take() {
                CommitOutcome::InertRetry(inert_success)
            } else if let Err(error) = commit_result {
                CommitOutcome::Failed(error)
            } else {
                CommitOutcome::Accepted(
                    committer
                        .success
                        .take()
                        .expect("successful atomic commit returns success"),
                )
            }
        };

        match commit_outcome {
            CommitOutcome::Failed(error) => {
                if matches!(error, HostedOperationsError::AuditConflict) {
                    let mut plane = self
                        .writer
                        .lock()
                        .map_err(|_| rej("control-plane lock poisoned"))?;
                    plane.restore_authoritative_state();
                    self.sync_read_state(&mut plane)?;
                }
                operations_audit_response(request.request_id, error)
            }
            CommitOutcome::InertRetry(success) => {
                {
                    let mut plane = self
                        .writer
                        .lock()
                        .map_err(|_| rej("control-plane lock poisoned"))?;
                    plane.reload_durable_state_and_audit()?;
                    self.sync_read_state(&mut plane)?;
                }
                let (stored_outcome, stored_result) =
                    decode_stored_result(&success.receipt.result)?;
                HostedResponse::new(
                    request.request_id,
                    retry_outcome(stored_outcome),
                    stored_result,
                )
            }
            CommitOutcome::Accepted(success) => {
                let (stored_outcome, stored_result) =
                    decode_stored_result(&success.receipt.result)?;
                {
                    let mut plane = self
                        .writer
                        .lock()
                        .map_err(|_| rej("control-plane lock poisoned"))?;
                    if plane.revision == expected_revision
                        && plane.fence == expected_fence.get()
                        && plane.speculative_token == prepared.speculative_token
                    {
                        plane.state_dirty = false;
                        plane.event_count = prepared.next_count;
                        plane.journal_chain_hash = prepared.next_chain_hash;
                        plane.legacy_snapshot = false;
                        plane.pending_read_delta = read_delta_for(
                            prepared.kind,
                            actor,
                            &request.payload,
                            prepared.evaluation_time_ms,
                            prepared.proof_delta,
                        );
                        plane
                            .request_index
                            .entry((prepared.kind, request.request_id.clone()))
                            .or_insert(IndexedEvent {
                                payload: request.payload,
                                outcome: prepared.outcome,
                                result: prepared.result,
                            });
                        plane.revision = success.receipt.revision;
                        plane.fence = success.receipt.fence.get();
                        if let Some(audit_state) = plane.operations_audit.as_mut() {
                            audit_state.chains.insert(scope_digest, scope_chain);
                            audit_state.applied_revision = next_revision;
                        }
                    } else {
                        plane.reload_durable_state_and_audit()?;
                    }
                    self.sync_read_state(&mut plane)?;
                }
                HostedResponse::new(request.request_id, stored_outcome, stored_result)
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn prepare_transactional_mutation(
        &self,
        actor: &str,
        request: &HostedRequest,
    ) -> Result<PrepareOutcome, TransportError> {
        let mut plane = self
            .writer
            .lock()
            .map_err(|_| rej("control-plane lock poisoned"))?;
        if plane.durable_failure {
            return Ok(PrepareOutcome::Done(HostedResponse::new(
                request.request_id.clone(),
                "host-unavailable",
                Vec::new(),
            )?));
        }
        if plane.state_dirty && plane.reload_durable_state_and_audit().is_err() {
            plane.durable_failure = true;
            self.sync_read_state(&mut plane)?;
            return Ok(PrepareOutcome::Done(HostedResponse::new(
                request.request_id.clone(),
                "host-unavailable",
                Vec::new(),
            )?));
        }

        let evaluation = match plane.evaluate_inner(actor, request, false) {
            Ok(evaluation) => evaluation,
            Err(err) => {
                plane.state_dirty = true;
                return Err(err);
            }
        };
        let (kind, outcome, result, evaluation_time_ms, proof_delta) = match evaluation {
            Evaluation::Direct(response) => return Ok(PrepareOutcome::AbortAndReturn(response)),
            Evaluation::Mutation {
                kind: evaluated_kind,
                applied,
                evaluation_time_ms,
            } => {
                if !applied.journal {
                    return Ok(PrepareOutcome::AbortAndReturn(HostedResponse::new(
                        request.request_id.clone(),
                        applied.outcome,
                        applied.result,
                    )?));
                }
                (
                    evaluated_kind,
                    applied.outcome.to_owned(),
                    applied.result,
                    evaluation_time_ms,
                    applied.proof_delta,
                )
            }
        };

        plane.state_dirty = true;
        plane.speculative_token = plane.speculative_token.wrapping_add(1);
        let speculative_token = plane.speculative_token;

        if plane.event_count >= MAX_EVENTS {
            return Ok(PrepareOutcome::Done(HostedResponse::new(
                request.request_id.clone(),
                "host-unavailable",
                Vec::new(),
            )?));
        }
        let next_count = plane
            .event_count
            .checked_add(1)
            .ok_or(TransportError::FrameTooLarge)?;
        let raw_event = event(
            kind,
            actor,
            &request.request_id,
            &request.payload,
            &outcome,
            &result,
            evaluation_time_ms,
        );
        let next_chain_hash = next_journal_chain_hash(&plane.journal_chain_hash, &raw_event);
        let state = journal_head(next_count as u64, next_chain_hash);
        let journal_backfill = if plane.legacy_snapshot {
            match Plane::<S>::load_journal_events(&mut plane.store)? {
                loaded if loaded.legacy_snapshot => loaded.events,
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        };
        let stored_result = encode_stored_result(&outcome, &result);
        let next_revision = plane
            .revision
            .checked_add(1)
            .ok_or(TransportError::FrameTooLarge)?;
        let effect_digest = control_plane_effect_digest(&state, &stored_result);
        let audit_scope = plane.resolve_audit_scope(request)?;
        let scope_digest = hosted_scope_digest(&audit_scope)?;
        let action = operations_audit_action(kind)?;
        let audit_outcome = operations_audit_outcome(&outcome)?;
        let (scope_chain, event_time_ms) = {
            let audit_state = plane
                .operations_audit
                .as_ref()
                .ok_or_else(|| rej("control-plane operations audit chain absent"))?;
            let chain = match audit_state.chains.get(&scope_digest) {
                Some(chain) => chain.clone(),
                None => AuditChain::new(scope_digest)
                    .map_err(|_| rej("control-plane audit scope invalid"))?,
            };
            (chain, audit_state.binding.event_time_ms())
        };
        let fact = AuditEventFact {
            scope_digest,
            actor_alias: operations_actor_alias(&scope_digest, actor),
            request_digest: Plane::<S>::request_digest(request),
            action,
            subject_digest: sha384(SUBJECT),
            revision: next_revision,
            outcome: audit_outcome,
            time_ms: event_time_ms,
        };
        let mutation = ScopedMutationFact {
            subject_digest: fact.subject_digest,
            revision: next_revision,
            effect_digest,
        };
        Ok(PrepareOutcome::Ready(Box::new(PreparedMutation {
            kind,
            outcome,
            result,
            evaluation_time_ms,
            proof_delta,
            next_count,
            raw_event,
            next_chain_hash,
            state,
            journal_backfill,
            stored_result,
            expected_revision: plane.revision,
            expected_fence: FenceToken::new(plane.fence),
            next_revision,
            effect_digest,
            scope_digest,
            scope_chain,
            fact,
            mutation,
            speculative_token,
        })))
    }
}
