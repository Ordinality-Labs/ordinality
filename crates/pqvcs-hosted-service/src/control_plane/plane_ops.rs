use std::collections::HashMap;

use pqvcs_hosted_net::{HostedRequest, HostedResponse, TransportError};
use pqvcs_hosted_store::transaction::{
    CommitInput, FencedResolution, OperationIntent, OperationRequest, TransactionFailure,
    TransactionSuccess,
};
use pqvcs_hosted_store::{HostedStateStore, PendingResolution};
use pqvcs_server_foundation::rec_codec::{put_b, put_u64, Reader};
use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_hosted_ops::hosted_operations::{
    commit_scoped_mutation, AuditChain, AuditEventFact, HostedOperationsError, ScopedMutationFact,
};
use pqvcs_server_hosted_runtime::hosted_review::SharedExceptionQueue;
use pqvcs_server_hosted_runtime::hosted_scope::{HostOutcome, HostedScopeService};
use pqvcs_server_proofs_change::change_proof::sha384;
use pqvcs_wire::hosted_enrollment::{EnrollmentPreview, HostedScope as CoreScope};

use crate::control_plane::plane::Plane;
use crate::control_plane::{
    bad, decode_stored_result, encode_stored_result, event, journal_head, key, matches_wire,
    next_journal_chain_hash, outcome, parse_event, rb, read_delta_for, rej, retry_outcome, ru,
    store_err, ControlPlaneReadState, Evaluation, IndexedEvent, ReadStateDelta, EV_ENROLL,
    EV_POLICY, EV_REVIEW, MAX_EVENTS, R_CLAIM, R_GET, R_HANDOFF, R_LIST, R_PROOF, R_REPORT,
    R_REVIEWED, SUBJECT,
};
use crate::control_plane_audit::{
    control_plane_effect_digest, hosted_scope_digest, operations_actor_alias,
    operations_audit_action, operations_audit_outcome, operations_audit_response,
    reload_subject_audit_chains_incremental, AuditReplayError, ControlPlaneAtomicCommitter,
};

impl<S: HostedStateStore> Plane<S> {
    pub(super) fn restore_authoritative_state(&mut self) {
        if self.reload_durable_state_and_audit().is_err() {
            self.state_dirty = true;
        }
    }

    pub(super) fn transaction_actor(actor: &str) -> Vec<u8> {
        let mut preimage = b"pqvcs/hosted-control-plane-actor/v1\0".to_vec();
        preimage.extend_from_slice(actor.as_bytes());
        sha384(&preimage).to_vec()
    }

    pub(super) fn transaction_audit(
        actor: &str,
        request: &HostedRequest,
        outcome: &str,
        state: &[u8],
    ) -> Vec<u8> {
        let mut out = b"pqvcs/hosted-control-plane-transaction-audit/v1\0".to_vec();
        let _ = put_b(&mut out, Self::transaction_actor(actor).as_slice());
        let _ = put_b(&mut out, request.operation.as_bytes());
        let _ = put_b(&mut out, &request.request_id);
        let _ = put_b(&mut out, outcome.as_bytes());
        let _ = put_b(&mut out, &sha384(state));
        out
    }

    pub(super) fn transaction_failure_response(
        request_id: Vec<u8>,
        failure: TransactionFailure,
    ) -> Result<HostedResponse, TransportError> {
        match failure {
            TransactionFailure::Conflict(_) => {
                HostedResponse::new(request_id, "host-conflict", Vec::new())
            }
            TransactionFailure::Indeterminate => {
                HostedResponse::new(request_id, "host-indeterminate", Vec::new())
            }
            TransactionFailure::QuotaExceeded | TransactionFailure::Unavailable => {
                HostedResponse::new(request_id, "host-unavailable", Vec::new())
            }
            TransactionFailure::InvalidInput(detail) => Err(rej(format!(
                "fenced control-plane transaction input: {detail}"
            ))),
            TransactionFailure::Corrupted => Err(rej("fenced control-plane transaction corrupt")),
        }
    }

    pub(super) fn reload_durable_state_and_audit(&mut self) -> Result<(), TransportError> {
        let loaded = Self::load_journal_events(&mut self.store)?;
        let replayed_audit = if let Some(audit_state) = self.operations_audit.as_ref() {
            let executor = self
                .transaction_executor
                .as_ref()
                .ok_or_else(|| rej("transactional control-plane executor absent"))?;
            Some(
                reload_subject_audit_chains_incremental(
                    SUBJECT,
                    audit_state,
                    &**executor,
                    loaded.revision,
                )
                .map_err(|err| match err {
                    AuditReplayError::Store(e) => store_err(e),
                    AuditReplayError::Validation(msg) => rej(format!("control-plane {msg}")),
                })?,
            )
        } else {
            None
        };
        let original_scopes = std::mem::replace(&mut self.scopes, HostedScopeService::new());
        let original_queue = std::mem::replace(&mut self.queue, SharedExceptionQueue::new());
        let original_core_scopes = std::mem::take(&mut self.core_scopes);
        let mut new_index = HashMap::with_capacity(loaded.events.len());
        let mut replay_result = Ok(());
        for event in &loaded.events {
            match parse_event(event).and_then(
                |(kind, actor, request_id, payload, outcome, result, evaluation_time_ms)| {
                    self.apply(kind, &actor, &request_id, &payload, evaluation_time_ms)?;
                    new_index.entry((kind, request_id)).or_insert(IndexedEvent {
                        payload,
                        outcome,
                        result,
                    });
                    Ok(())
                },
            ) {
                Ok(()) => {}
                Err(error) => {
                    replay_result = Err(error);
                    break;
                }
            }
        }
        if let Err(error) = replay_result {
            self.scopes = original_scopes;
            self.queue = original_queue;
            self.core_scopes = original_core_scopes;
            return Err(error);
        }
        self.event_count = loaded.events.len();
        self.journal_chain_hash = loaded.chain_hash;
        self.legacy_snapshot = loaded.legacy_snapshot;
        self.state_dirty = false;
        self.request_index = new_index;
        self.revision = loaded.revision;
        self.fence = loaded.fence;
        if let (Some(audit_state), Some(replayed)) =
            (self.operations_audit.as_mut(), replayed_audit)
        {
            audit_state.chains = replayed.chains;
            audit_state.last_audit_id = replayed.last_audit_id;
            audit_state.applied_revision = replayed.applied_revision;
        }
        self.pending_read_delta = ReadStateDelta::FullSync;
        Ok(())
    }

    pub(super) fn resolve_audit_scope(
        &self,
        request: &HostedRequest,
    ) -> Result<CoreScope, TransportError> {
        let scope_key = key(&request.scope);
        if let Some(scope) = self.core_scopes.get(&scope_key) {
            return Ok(scope.clone());
        }
        if request.operation == "enroll" {
            let mut r = Reader::new(&request.payload);
            let preview_bytes = rb(&mut r)?;
            let preview = EnrollmentPreview::decode(&preview_bytes).map_err(|_| bad())?;
            if matches_wire(&request.scope, &preview.scope) {
                return Ok(preview.scope);
            }
        }
        Err(rej("control-plane audit scope unknown"))
    }
    #[allow(clippy::too_many_lines)]
    pub(super) fn handle_transactional(
        &mut self,
        actor: &str,
        request: HostedRequest,
        _kind: u64,
        allow_bootstrap_enroll: bool,
    ) -> Result<HostedResponse, TransportError> {
        if self.transaction_executor.is_none() {
            return Err(rej("transactional control-plane executor absent"));
        }
        let intent = OperationIntent {
            operation: request.operation.clone().into_bytes(),
            request_id: request.request_id.clone(),
            subject: SUBJECT.to_vec(),
            actor: Self::transaction_actor(actor),
            request_digest: Self::request_digest(&request),
        };
        let operation = request.operation.clone().into_bytes();
        let request_id = request.request_id.clone();
        let resolution = self
            .transaction_executor
            .as_ref()
            .expect("executor presence checked")
            .resolve_operation(&operation, &request_id);
        let mut pending_fence = None;
        match resolution {
            Ok(FencedResolution::Committed {
                intent: stored,
                receipt,
            }) => {
                if stored != intent {
                    return HostedResponse::new(request.request_id, "host-conflict", Vec::new());
                }
                // The committed resolution is final. Supply a valid deterministic
                // acknowledgement request; execute resolves the committed receipt
                // before using this input and still requires fresh custody coverage.
                let state = journal_head(self.event_count as u64, self.journal_chain_hash);
                let audit = Self::transaction_audit(actor, &request, "host-acknowledged", &state);
                let tx_request = OperationRequest {
                    intent,
                    objects: Vec::new(),
                    commit: CommitInput {
                        expected_revision: self.revision,
                        expected_fence: FenceToken::new(self.fence),
                        state,
                        result: receipt.result.clone(),
                        audit,
                        outbox: Vec::new(),
                        quota: Vec::new(),
                        journal_entry: None,
                        journal_backfill: Vec::new(),
                    },
                };
                let success = match self
                    .transaction_executor
                    .as_ref()
                    .expect("executor presence checked")
                    .execute(tx_request)
                {
                    Ok(success) => success,
                    Err(failure) => {
                        return Self::transaction_failure_response(request.request_id, failure)
                    }
                };
                if self.revision < success.receipt.revision
                    || self.fence < success.receipt.fence.get()
                    || self.operations_audit.as_ref().is_some_and(|audit| {
                        audit
                            .chains
                            .values()
                            .map(AuditChain::event_count)
                            .sum::<u64>()
                            < success.receipt.revision
                    })
                {
                    self.reload_durable_state_and_audit()?;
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
                return Self::transaction_failure_response(request.request_id, failure);
            }
        }

        let evaluation = self.evaluate_inner(actor, &request, allow_bootstrap_enroll)?;
        let (kind, outcome, result, evaluation_time_ms, proof_delta) = match evaluation {
            Evaluation::Direct(response) => {
                if let Some(reservation_fence) = pending_fence
                    && let Err(failure) = self
                        .transaction_executor
                        .as_ref()
                        .expect("executor presence checked")
                        .abort_pending_operation(&operation, &request_id, reservation_fence)
                {
                    return Self::transaction_failure_response(request.request_id, failure);
                }
                return Ok(response);
            }
            Evaluation::Mutation {
                kind: evaluated_kind,
                applied,
                evaluation_time_ms,
            } => {
                if !applied.journal {
                    if let Some(reservation_fence) = pending_fence
                        && let Err(failure) = self
                            .transaction_executor
                            .as_ref()
                            .expect("executor presence checked")
                            .abort_pending_operation(&operation, &request_id, reservation_fence)
                    {
                        return Self::transaction_failure_response(request.request_id, failure);
                    }
                    return HostedResponse::new(
                        request.request_id,
                        applied.outcome,
                        applied.result,
                    );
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

        if self.event_count >= MAX_EVENTS {
            self.restore_authoritative_state();
            return HostedResponse::new(request.request_id, "host-unavailable", Vec::new());
        }
        let next_count = match self.event_count.checked_add(1) {
            Some(count) => count,
            None => {
                self.restore_authoritative_state();
                return Err(TransportError::FrameTooLarge);
            }
        };
        let raw_event = event(
            kind,
            actor,
            &request.request_id,
            &request.payload,
            &outcome,
            &result,
            evaluation_time_ms,
        );
        let next_chain_hash = next_journal_chain_hash(&self.journal_chain_hash, &raw_event);
        let state = journal_head(next_count as u64, next_chain_hash);
        let journal_backfill = if self.legacy_snapshot {
            match Self::load_journal_events(&mut self.store) {
                Ok(loaded) if loaded.legacy_snapshot => loaded.events,
                Ok(_) => Vec::new(),
                Err(error) => {
                    self.restore_authoritative_state();
                    return Err(error);
                }
            }
        } else {
            Vec::new()
        };
        let stored_result = encode_stored_result(&outcome, &result);
        let next_revision = match self.revision.checked_add(1) {
            Some(revision) => revision,
            None => {
                self.restore_authoritative_state();
                return Err(TransportError::FrameTooLarge);
            }
        };
        let effect_digest = control_plane_effect_digest(&state, &stored_result);
        let audit_scope = match self.resolve_audit_scope(&request) {
            Ok(scope) => scope,
            Err(error) => {
                self.restore_authoritative_state();
                return Err(error);
            }
        };
        let scope_digest = match hosted_scope_digest(&audit_scope) {
            Ok(digest) => digest,
            Err(error) => {
                self.restore_authoritative_state();
                return Err(error);
            }
        };
        let action = match operations_audit_action(kind) {
            Ok(action) => action,
            Err(error) => {
                self.restore_authoritative_state();
                return Err(error);
            }
        };
        let audit_outcome = match operations_audit_outcome(&outcome) {
            Ok(audit_outcome) => audit_outcome,
            Err(error) => {
                self.restore_authoritative_state();
                return Err(error);
            }
        };
        let (mut scope_chain, event_time_ms) = {
            let Some(audit_state) = self.operations_audit.as_ref() else {
                self.restore_authoritative_state();
                return Err(rej("control-plane operations audit chain absent"));
            };
            let chain = match audit_state.chains.get(&scope_digest) {
                Some(chain) => chain.clone(),
                None => match AuditChain::new(scope_digest) {
                    Ok(chain) => chain,
                    Err(_) => {
                        self.restore_authoritative_state();
                        return Err(rej("control-plane audit scope invalid"));
                    }
                },
            };
            (chain, audit_state.binding.event_time_ms())
        };
        let fact = AuditEventFact {
            scope_digest,
            actor_alias: operations_actor_alias(&scope_digest, actor),
            request_digest: Self::request_digest(&request),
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
        enum CommitOutcome {
            Accepted(TransactionSuccess),
            InertRetry(TransactionSuccess),
            Failed(HostedOperationsError),
        }
        let commit_outcome = {
            let executor = self
                .transaction_executor
                .as_ref()
                .expect("executor presence checked");
            let mut committer = ControlPlaneAtomicCommitter {
                executor: &**executor,
                intent,
                expected_revision: self.revision,
                expected_fence: FenceToken::new(self.fence),
                state,
                journal_entry: Some(raw_event),
                journal_backfill,
                result: stored_result,
                effect_digest,
                success: None,
                inert_retry_success: None,
            };
            let commit_result =
                commit_scoped_mutation(&mut scope_chain, &mut committer, fact, mutation);
            if let Some(inert_success) = committer.inert_retry_success.take() {
                CommitOutcome::InertRetry(inert_success)
            } else if let Err(error) = commit_result {
                CommitOutcome::Failed(error)
            } else {
                if let Some(audit_state) = self.operations_audit.as_mut() {
                    audit_state.chains.insert(scope_digest, scope_chain);
                    audit_state.applied_revision = next_revision;
                }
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
                self.restore_authoritative_state();
                operations_audit_response(request.request_id, error)
            }
            CommitOutcome::InertRetry(success) => {
                self.reload_durable_state_and_audit()?;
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
                self.event_count = next_count;
                self.journal_chain_hash = next_chain_hash;
                self.legacy_snapshot = false;
                self.pending_read_delta = read_delta_for(
                    kind,
                    actor,
                    &request.payload,
                    evaluation_time_ms,
                    proof_delta,
                );
                self.request_index
                    .entry((kind, request.request_id.clone()))
                    .or_insert(IndexedEvent {
                        payload: request.payload,
                        outcome,
                        result,
                    });
                self.revision = success.receipt.revision;
                self.fence = success.receipt.fence.get();
                HostedResponse::new(request.request_id, stored_outcome, stored_result)
            }
        }
    }

    pub(super) fn evaluate_inner(
        &mut self,
        actor: &str,
        request: &HostedRequest,
        allow_bootstrap_enroll: bool,
    ) -> Result<Evaluation, TransportError> {
        let (kind, applied, evaluation_time_ms) = match request.operation.as_str() {
            "enroll" if !allow_bootstrap_enroll => {
                return Ok(Evaluation::Direct(HostedResponse::new(
                    request.request_id.clone(),
                    "host-deny-scope",
                    Vec::new(),
                )?));
            }
            "enroll" => {
                let mut r = Reader::new(&request.payload);
                let preview_bytes = rb(&mut r)?;
                let preview = EnrollmentPreview::decode(&preview_bytes).map_err(|_| bad())?;
                if !matches_wire(&request.scope, &preview.scope) {
                    return Ok(Evaluation::Direct(HostedResponse::new(
                        request.request_id.clone(),
                        "host-deny-scope",
                        Vec::new(),
                    )?));
                }
                if let Some((outcome, result)) = self.cached(EV_ENROLL, request) {
                    return Ok(Evaluation::Direct(HostedResponse::new(
                        request.request_id.clone(),
                        outcome,
                        result,
                    )?));
                }
                let applied = self.apply_enroll(actor, &request.request_id, &request.payload)?;
                (EV_ENROLL, applied, None)
            }
            "policy-publish" => {
                let mut r = Reader::new(&request.payload);
                let payload_key = rb(&mut r)?;
                if payload_key != key(&request.scope) {
                    return Ok(Evaluation::Direct(HostedResponse::new(
                        request.request_id.clone(),
                        "host-deny-scope",
                        Vec::new(),
                    )?));
                }
                if let Some((outcome, result)) = self.cached(EV_POLICY, request) {
                    return Ok(Evaluation::Direct(HostedResponse::new(
                        request.request_id.clone(),
                        outcome,
                        result,
                    )?));
                }
                let applied = self.apply_policy(actor, &request.request_id, &request.payload)?;
                (EV_POLICY, applied, None)
            }
            "policy-fetch" | "policy-sync" => {
                let Some(scope) = self.scope(&request.scope) else {
                    return Ok(Evaluation::Direct(HostedResponse::new(
                        request.request_id.clone(),
                        "host-incomplete",
                        Vec::new(),
                    )?));
                };
                let result = self.scopes.read_policy(Self::caller(actor, &scope), &scope);
                let bytes = match &result {
                    HostOutcome::Accepted(release) | HostOutcome::InertRetry(release) => {
                        release.bytes.clone()
                    }
                    _ => Vec::new(),
                };
                return Ok(Evaluation::Direct(HostedResponse::new(
                    request.request_id.clone(),
                    outcome(&result),
                    bytes,
                )?));
            }
            "review" => {
                let mut r = Reader::new(&request.payload);
                let op = ru(&mut r)?;
                let payload_key = rb(&mut r)?;
                if payload_key != key(&request.scope) {
                    return Ok(Evaluation::Direct(HostedResponse::new(
                        request.request_id.clone(),
                        "host-deny-scope",
                        Vec::new(),
                    )?));
                }
                if !matches!(op, R_GET | R_LIST)
                    && let Some((outcome, result)) = self.cached(EV_REVIEW, request)
                {
                    return Ok(Evaluation::Direct(HostedResponse::new(
                        request.request_id.clone(),
                        outcome,
                        result,
                    )?));
                }
                let evaluation_time_ms =
                    if matches!(op, R_PROOF | R_REPORT | R_CLAIM | R_HANDOFF | R_REVIEWED) {
                        Some(self.now_ms()?)
                    } else {
                        None
                    };
                let applied = self.apply_review(actor, &request.payload, evaluation_time_ms)?;
                if matches!(op, R_GET | R_LIST) {
                    return Ok(Evaluation::Direct(HostedResponse::new(
                        request.request_id.clone(),
                        applied.outcome,
                        applied.result,
                    )?));
                }
                (EV_REVIEW, applied, evaluation_time_ms)
            }
            _ => return Err(TransportError::UnknownFrame),
        };
        Ok(Evaluation::Mutation {
            kind,
            applied,
            evaluation_time_ms,
        })
    }

    pub(super) fn handle_inner(
        &mut self,
        actor: &str,
        request: HostedRequest,
        allow_bootstrap_enroll: bool,
    ) -> Result<HostedResponse, TransportError> {
        match self.evaluate_inner(actor, &request, allow_bootstrap_enroll)? {
            Evaluation::Direct(response) => Ok(response),
            Evaluation::Mutation {
                kind,
                applied,
                evaluation_time_ms,
            } => {
                let (outcome, result) =
                    self.persist(kind, actor, &request, applied, evaluation_time_ms)?;
                HostedResponse::new(request.request_id, outcome, result)
            }
        }
    }

    pub(super) fn durable_kind(
        &self,
        request: &HostedRequest,
        allow_bootstrap_enroll: bool,
    ) -> Result<Option<u64>, TransportError> {
        Self::durable_kind_for(request, allow_bootstrap_enroll)
    }

    pub(super) fn durable_kind_for(
        request: &HostedRequest,
        allow_bootstrap_enroll: bool,
    ) -> Result<Option<u64>, TransportError> {
        match request.operation.as_str() {
            "enroll" if allow_bootstrap_enroll => Ok(Some(EV_ENROLL)),
            "enroll" => Ok(None),
            "policy-publish" => Ok(Some(EV_POLICY)),
            "review" => {
                let mut r = Reader::new(&request.payload);
                let op = ru(&mut r)?;
                Ok((!matches!(op, R_GET | R_LIST)).then_some(EV_REVIEW))
            }
            _ => Ok(None),
        }
    }

    pub(super) fn build_read_state(&self) -> ControlPlaneReadState {
        ControlPlaneReadState::from_plane(self)
    }

    #[doc(hidden)]
    pub fn journal_entry(&self, kind: u64, request: &HostedRequest) -> Option<(String, Vec<u8>)> {
        let entry = self
            .request_index
            .get(&(kind, request.request_id.clone()))?;
        if entry.payload == request.payload {
            Some((entry.outcome.clone(), entry.result.clone()))
        } else {
            Some(("host-conflict".to_owned(), Vec::new()))
        }
    }

    pub(super) fn request_digest(request: &HostedRequest) -> [u8; 48] {
        let mut preimage = b"pqvcs/hosted-control-plane-request/v1\0".to_vec();
        for bytes in [
            request.operation.as_bytes(),
            request.request_id.as_slice(),
            request.payload.as_slice(),
        ] {
            put_u64(&mut preimage, bytes.len() as u64);
            preimage.extend_from_slice(bytes);
        }
        sha384(&preimage)
    }

    #[doc(hidden)]
    pub fn handle(
        &mut self,
        actor: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.handle_with_mode(actor, request, false)
    }

    #[doc(hidden)]
    pub fn enroll_bootstrap(
        &mut self,
        actor: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.handle_with_mode(actor, request, true)
    }

    pub(super) fn handle_with_mode(
        &mut self,
        actor: &str,
        request: HostedRequest,
        allow_bootstrap_enroll: bool,
    ) -> Result<HostedResponse, TransportError> {
        if self.durable_failure {
            return HostedResponse::new(request.request_id, "host-unavailable", Vec::new());
        }
        if self.state_dirty {
            self.reload_durable_state_and_audit()?;
        }
        let Some(kind) = self.durable_kind(&request, allow_bootstrap_enroll)? else {
            return self.handle_inner(actor, request, allow_bootstrap_enroll);
        };
        if self.transaction_executor.is_some() {
            return self.handle_transactional(actor, request, kind, allow_bootstrap_enroll);
        }
        let digest = Self::request_digest(&request);
        match self
            .store
            .resolve(request.operation.as_bytes(), &request.request_id)
            .map_err(store_err)?
        {
            PendingResolution::Completed {
                request_digest,
                result,
            } => {
                if request_digest != digest {
                    return HostedResponse::new(request.request_id, "host-conflict", Vec::new());
                }
                let (outcome, result) = decode_stored_result(&result)?;
                return HostedResponse::new(request.request_id, retry_outcome(outcome), result);
            }
            PendingResolution::Pending { request_digest } => {
                if request_digest != digest {
                    return HostedResponse::new(request.request_id, "host-conflict", Vec::new());
                }
                let Some((outcome, result)) = self.journal_entry(kind, &request) else {
                    return HostedResponse::new(
                        request.request_id,
                        "host-indeterminate",
                        Vec::new(),
                    );
                };
                let stored = encode_stored_result(&outcome, &result);
                let mut audit = Vec::new();
                let _ = put_b(&mut audit, b"recover-pending");
                self.store
                    .complete_pending(
                        request.operation.as_bytes(),
                        &request.request_id,
                        digest,
                        &stored,
                        &audit,
                        &[],
                    )
                    .map_err(store_err)?;
                return HostedResponse::new(request.request_id, retry_outcome(outcome), result);
            }
            PendingResolution::Absent => {}
        }
        self.store
            .reserve_pending(
                request.operation.as_bytes(),
                &request.request_id,
                SUBJECT,
                digest,
            )
            .map_err(store_err)?;
        let operation = request.operation.clone().into_bytes();
        let request_id = request.request_id.clone();
        let response = self.handle_inner(actor, request, allow_bootstrap_enroll)?;
        let stored = encode_stored_result(&response.outcome, &response.result);
        let mut audit = Vec::new();
        let _ = put_b(&mut audit, &operation);
        let _ = put_b(&mut audit, &request_id);
        self.store
            .complete_pending(&operation, &request_id, digest, &stored, &audit, &[])
            .map_err(store_err)?;
        Ok(response)
    }
}
