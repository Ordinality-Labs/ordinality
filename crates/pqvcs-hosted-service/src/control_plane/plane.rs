use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use pqvcs_hosted_net::{HostedRequest, HostedScope as WireScope, TransportError};
use pqvcs_hosted_store::HostedStateStore;
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, Reader};
use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_hosted_runtime::hosted_review::{
    HostedReviewError, ProofIngest, QueueFilter, QueueItemKind, QueueOutcome, SharedExceptionQueue,
};
use pqvcs_server_hosted_runtime::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_proofs_change::change_proof::{
    self, ProofSignatureVerifier, ProofTrustAnchors, TrustedProofKey,
};
use pqvcs_wire::hosted_enrollment::{EnrollmentPreview, HostedGrant, HostedScope as CoreScope};

use crate::control_plane::{
    bad, decode_wire_key, done, encode_ingest, encode_item, envelope_matches_active_release, event,
    fixed, journal_head, kernel_proof_verifier, key, next_journal_chain_hash, outcome, parse_event,
    parse_journal_head, parse_snap, policy_pin_matches_active_release, principal, rb,
    read_delta_for, read_opt, read_u64_opt, rej, report_input, retry_outcome, ru,
    service_projection, store_err, system_now_ms, verify_release, wire_scope, Applied,
    FencedOperationExecutor, IndexedEvent, LoadedJournal, ReadStateDelta, ServerClock, EV_ENROLL,
    EV_POLICY, EV_REVIEW, MAX_EVENTS, R_CLAIM, R_GET, R_HANDOFF, R_LIST, R_PROOF, R_REPORT,
    R_REVIEWED, R_TRUST_ANCHORS, SUBJECT, TAG,
};
use crate::control_plane_audit::ControlPlaneAuditState;

#[doc(hidden)]
pub struct Plane<S> {
    pub(super) store: S,
    pub(super) clock: ServerClock,
    pub(super) proof_verifier: Arc<dyn ProofSignatureVerifier>,
    #[doc(hidden)]
    pub scopes: HostedScopeService,
    #[doc(hidden)]
    pub queue: SharedExceptionQueue,
    #[doc(hidden)]
    pub core_scopes: BTreeMap<Vec<u8>, CoreScope>,
    pub(super) request_index: HashMap<(u64, Vec<u8>), IndexedEvent>,
    #[doc(hidden)]
    pub event_count: usize,
    pub(crate) journal_chain_hash: [u8; 48],
    pub(crate) legacy_snapshot: bool,
    pub(super) state_dirty: bool,
    pub(super) speculative_token: u64,
    pub(super) revision: u64,
    pub(super) fence: u64,
    pub(super) durable_failure: bool,
    pub(super) transaction_executor: Option<Arc<dyn FencedOperationExecutor + Send + Sync>>,
    pub(super) operations_audit: Option<ControlPlaneAuditState>,
    pub(super) pending_read_delta: ReadStateDelta,
}
impl<S: HostedStateStore> Plane<S> {
    pub(super) fn load_journal_events(store: &mut S) -> Result<LoadedJournal, TransportError> {
        let loaded = store.load_journal(SUBJECT).map_err(store_err)?;
        match loaded {
            None => Ok(LoadedJournal {
                revision: 0,
                fence: 0,
                events: Vec::new(),
                chain_hash: [0u8; 48],
                legacy_snapshot: false,
            }),
            Some(snapshot) => {
                let revision = snapshot.head.revision;
                let fence = snapshot.head.fence.get();
                if snapshot.entries.is_empty() {
                    if snapshot.head.bytes.starts_with(TAG) {
                        let events = parse_snap(&snapshot.head.bytes)?;
                        let mut chain_hash = [0u8; 48];
                        for raw_event in &events {
                            chain_hash = next_journal_chain_hash(&chain_hash, raw_event);
                        }
                        Ok(LoadedJournal {
                            revision,
                            fence,
                            events,
                            chain_hash,
                            legacy_snapshot: true,
                        })
                    } else {
                        let (count, head_hash) = parse_journal_head(&snapshot.head.bytes)?;
                        if count == 0 && head_hash.is_none_or(|hash| hash == [0u8; 48]) {
                            Ok(LoadedJournal {
                                revision,
                                fence,
                                events: Vec::new(),
                                chain_hash: [0u8; 48],
                                legacy_snapshot: false,
                            })
                        } else {
                            Err(bad())
                        }
                    }
                } else {
                    let (expected_count, head_hash) = parse_journal_head(&snapshot.head.bytes)?;
                    if expected_count != snapshot.entries.len() as u64 {
                        return Err(bad());
                    }
                    if snapshot.entries.len() > MAX_EVENTS {
                        return Err(TransportError::FrameTooLarge);
                    }
                    let mut last_seq = 0u64;
                    let mut chain_hash = [0u8; 48];
                    let mut events = Vec::with_capacity(snapshot.entries.len());
                    for entry in snapshot.entries {
                        if entry.sequence <= last_seq {
                            return Err(bad());
                        }
                        last_seq = entry.sequence;
                        chain_hash = next_journal_chain_hash(&chain_hash, &entry.payload);
                        events.push(entry.payload);
                    }
                    if let Some(expected_hash) = head_hash
                        && chain_hash != expected_hash
                    {
                        return Err(bad());
                    }
                    Ok(LoadedJournal {
                        revision,
                        fence,
                        events,
                        chain_hash,
                        legacy_snapshot: false,
                    })
                }
            }
        }
    }

    #[doc(hidden)]
    pub fn open(store: S) -> Result<Self, TransportError> {
        Self::open_with_clock(store, Arc::new(system_now_ms))
    }

    pub(crate) fn open_with_clock(store: S, clock: ServerClock) -> Result<Self, TransportError> {
        Self::open_with_clock_and_verifier(store, clock, kernel_proof_verifier())
    }

    pub(crate) fn open_with_clock_and_verifier(
        mut store: S,
        clock: ServerClock,
        proof_verifier: Arc<dyn ProofSignatureVerifier>,
    ) -> Result<Self, TransportError> {
        let loaded = Self::load_journal_events(&mut store)?;
        let mut plane = Self {
            store,
            clock,
            proof_verifier,
            scopes: HostedScopeService::new(),
            queue: SharedExceptionQueue::new(),
            core_scopes: BTreeMap::new(),
            request_index: HashMap::with_capacity(loaded.events.len()),
            event_count: 0,
            journal_chain_hash: loaded.chain_hash,
            legacy_snapshot: loaded.legacy_snapshot,
            state_dirty: false,
            speculative_token: 0,
            revision: loaded.revision,
            fence: loaded.fence,
            durable_failure: false,
            transaction_executor: None,
            operations_audit: None,
            pending_read_delta: ReadStateDelta::None,
        };
        for raw_event in loaded.events {
            let (kind, actor, request_id, payload, outcome, result, evaluation_time_ms) =
                parse_event(&raw_event)?;
            plane.apply(kind, &actor, &request_id, &payload, evaluation_time_ms)?;
            plane
                .request_index
                .entry((kind, request_id))
                .or_insert(IndexedEvent {
                    payload,
                    outcome,
                    result,
                });
            plane.event_count += 1;
        }
        Ok(plane)
    }
    pub(super) fn now_ms(&self) -> Result<u64, TransportError> {
        (self.clock)()
    }
    pub(super) fn scope(&self, wire: &WireScope) -> Option<CoreScope> {
        self.core_scopes.get(&key(wire)).cloned()
    }
    pub(super) fn caller(identity: &str, scope: &CoreScope) -> HostedCaller {
        HostedCaller::enrolled(scope.team_id, principal(identity))
    }
    pub(super) fn apply(
        &mut self,
        kind: u64,
        actor: &str,
        request_id: &[u8],
        payload: &[u8],
        evaluation_time_ms: Option<u64>,
    ) -> Result<Applied, TransportError> {
        match kind {
            EV_ENROLL => self.apply_enroll(actor, request_id, payload),
            EV_POLICY => self.apply_policy(actor, request_id, payload),
            EV_REVIEW => self.apply_review(actor, payload, evaluation_time_ms),
            _ => Err(bad()),
        }
    }
    pub(super) fn apply_enroll(
        &mut self,
        actor: &str,
        request_id: &[u8],
        payload: &[u8],
    ) -> Result<Applied, TransportError> {
        let mut r = Reader::new(payload);
        let preview_bytes = rb(&mut r)?;
        let count = usize::try_from(r.n().map_err(|_| bad())?).map_err(|_| bad())?;
        if count > 32 {
            return Err(bad());
        }
        let mut identities = BTreeSet::from([actor.to_owned()]);
        for _ in 0..count {
            let identity = String::from_utf8(rb(&mut r)?).map_err(|_| bad())?;
            if identity.is_empty() || identity.len() > 128 {
                return Err(bad());
            }
            identities.insert(identity);
        }
        done(&r, payload.len())?;
        let preview = EnrollmentPreview::decode(&preview_bytes).map_err(|_| bad())?;
        let grants = preview.requested_grants.clone();
        let initial = identities
            .iter()
            .map(|x| (principal(x), grants.clone()))
            .collect();
        let rid = HostedRequestId::new(request_id.to_vec()).map_err(|_| bad())?;
        let result = self
            .scopes
            .enroll(&rid, preview.clone(), initial)
            .map_err(|e| rej(e.to_string()))?;
        if matches!(
            result,
            HostOutcome::Accepted(_) | HostOutcome::InertRetry(_)
        ) {
            let wire = wire_scope(&preview.scope)?;
            self.core_scopes.insert(key(&wire), preview.scope.clone());
        }
        Ok(Applied::new(
            outcome(&result),
            Vec::new(),
            matches!(result, HostOutcome::Accepted(_)),
        ))
    }

    pub(super) fn apply_policy(
        &mut self,
        actor: &str,
        request_id: &[u8],
        payload: &[u8],
    ) -> Result<Applied, TransportError> {
        let mut r = Reader::new(payload);
        let scope_key = rb(&mut r)?;
        let key_bytes = rb(&mut r)?;
        let release_bytes = rb(&mut r)?;
        done(&r, payload.len())?;
        let wire = decode_wire_key(&scope_key)?;
        let Some(scope) = self.scope(&wire) else {
            return Ok(Applied::new("host-incomplete", Vec::new(), false));
        };
        let release = match verify_release(&scope, &key_bytes, &release_bytes) {
            Ok(x) => x,
            Err(code) => return Ok(Applied::new(code, Vec::new(), false)),
        };
        let rid = HostedRequestId::new(request_id.to_vec()).map_err(|_| bad())?;
        let result = self
            .scopes
            .publish_policy(Self::caller(actor, &scope), &scope, &rid, release)
            .map_err(|e| rej(e.to_string()))?;
        Ok(Applied::new(
            outcome(&result),
            Vec::new(),
            matches!(result, HostOutcome::Accepted(_)),
        ))
    }

    pub(super) fn apply_review(
        &mut self,
        actor: &str,
        payload: &[u8],
        evaluation_time_ms: Option<u64>,
    ) -> Result<Applied, TransportError> {
        let mut head = Reader::new(payload);
        let op = ru(&mut head)?;
        let wire = decode_wire_key(&rb(&mut head)?)?;
        let body = &payload[head.pos()..];
        let Some(scope) = self.scope(&wire) else {
            return Ok(Applied::new("host-incomplete", Vec::new(), false));
        };
        if !self
            .scopes
            .has_grant(&scope, principal(actor), HostedGrant::Reviewer)
        {
            return Ok(Applied::new("host-deny-scope", Vec::new(), false));
        }
        let mut r = Reader::new(body);
        match op {
            R_TRUST_ANCHORS => {
                let count = usize::try_from(r.n().map_err(|_| bad())?).map_err(|_| bad())?;
                if count == 0 || count > 32 {
                    return Err(bad());
                }
                let mut keys = Vec::with_capacity(count);
                for _ in 0..count {
                    let alg = rb(&mut r)?;
                    let pk = rb(&mut r)?;
                    let key = TrustedProofKey::new(alg, pk).map_err(|_| bad())?;
                    keys.push(key);
                }
                done(&r, body.len())?;
                let caller = principal(actor);
                if !self
                    .scopes
                    .has_grant(&scope, caller, HostedGrant::PolicyPublisher)
                    && !self
                        .scopes
                        .has_grant(&scope, caller, HostedGrant::RetentionAdministrator)
                {
                    return Ok(Applied::new("host-deny-scope", Vec::new(), false));
                }
                let anchors = ProofTrustAnchors::new(keys)
                    .map_err(|_| bad())?
                    .with_verifier(Arc::clone(&self.proof_verifier));
                self.scopes
                    .set_proof_trust_anchors(&scope, anchors.clone())
                    .map_err(|e| rej(e.to_string()))?;
                self.queue
                    .set_trust_anchors(scope, anchors)
                    .map_err(|e| rej(e.to_string()))?;
                Ok(Applied::new("host-accepted", Vec::new(), true))
            }
            R_PROOF => {
                let attempt_id = rb(&mut r)?;
                let proof_bytes = rb(&mut r)?;
                let service = service_projection(&mut r)?;
                let _client_time = ru(&mut r)?;
                done(&r, body.len())?;
                let eval_time = evaluation_time_ms.ok_or_else(bad)?;
                let input = ProofIngest::new(attempt_id, proof_bytes, service, eval_time)
                    .map_err(|_| bad())?;
                let active = self.scopes.active_policy_release(&scope);
                let (ingested, proof_delta) = if let Some(existing_pin) = self
                    .queue
                    .proof_bytes_policy_pin(&scope, &input.proof_bytes)
                {
                    if let Some(active) = active
                        && !policy_pin_matches_active_release(existing_pin, active)
                    {
                        return Ok(Applied::new("host-conflict", Vec::new(), false));
                    }
                    self.queue
                        .ingest_proof_with_delta(&scope, &input)
                        .map_err(|e| rej(e.to_string()))?
                } else {
                    let envelope = match change_proof::decode(&input.proof_bytes) {
                        Ok(envelope) => envelope,
                        Err(err) => {
                            if active.is_some() {
                                return Ok(Applied::new("host-conflict", Vec::new(), false));
                            }
                            return Err(rej(HostedReviewError::ProofEvidence(err).to_string()));
                        }
                    };
                    if let Some(active) = active
                        && !envelope_matches_active_release(&envelope, active)
                    {
                        return Ok(Applied::new("host-conflict", Vec::new(), false));
                    }
                    match self
                        .queue
                        .ingest_decoded_proof_with_delta(&scope, &input, &envelope)
                    {
                        Ok(x) => x,
                        Err(HostedReviewError::ProofRefused(_)) => {
                            return Ok(Applied::new("host-conflict", Vec::new(), false));
                        }
                        Err(e) => return Err(rej(e.to_string())),
                    }
                };
                Ok(Applied::with_proof_delta(
                    "host-accepted",
                    encode_ingest(&ingested),
                    true,
                    proof_delta,
                ))
            }
            R_REPORT => {
                let eval_time = evaluation_time_ms.ok_or_else(bad)?;
                let input = report_input(&mut r, eval_time)?;
                done(&r, body.len())?;
                let ingested = self
                    .queue
                    .ingest_refusal_report(&scope, &input)
                    .map_err(|e| rej(e.to_string()))?;
                Ok(Applied::new(
                    "host-accepted",
                    encode_ingest(&ingested),
                    true,
                ))
            }
            R_CLAIM | R_HANDOFF | R_REVIEWED => {
                let subject = fixed::<16>(&rb(&mut r)?)?;
                let expected = ru(&mut r)?;
                let _client_time = ru(&mut r)?;
                let time = evaluation_time_ms.ok_or_else(bad)?;
                let result = match op {
                    R_CLAIM => {
                        done(&r, body.len())?;
                        self.queue
                            .claim(&scope, subject, actor.as_bytes(), expected, time)
                    }
                    R_HANDOFF => {
                        let next = rb(&mut r)?;
                        let note = rb(&mut r)?;
                        done(&r, body.len())?;
                        self.queue.hand_off(
                            &scope,
                            subject,
                            actor.as_bytes(),
                            expected,
                            time,
                            &next,
                            &note,
                        )
                    }
                    _ => {
                        let note = rb(&mut r)?;
                        done(&r, body.len())?;
                        self.queue.mark_reviewed(
                            &scope,
                            subject,
                            actor.as_bytes(),
                            expected,
                            time,
                            &note,
                        )
                    }
                };
                match result {
                    Ok(revision) => {
                        let mut out = Vec::new();
                        put_u64(&mut out, revision);
                        Ok(Applied::new("host-accepted", out, true))
                    }
                    Err(
                        pqvcs_server_hosted_runtime::hosted_review::HostedReviewError::RevisionConflict {
                            ..
                        },
                    ) => Ok(Applied::new("host-conflict", Vec::new(), true)),
                    Err(_) => Ok(Applied::new("host-conflict", Vec::new(), false)),
                }
            }
            R_GET => {
                let subject = fixed::<16>(&rb(&mut r)?)?;
                done(&r, body.len())?;
                match self.queue.get(&scope, subject) {
                    Ok(item) => Ok(Applied::new("host-accepted", encode_item(&item), false)),
                    Err(_) => Ok(Applied::new("host-incomplete", Vec::new(), false)),
                }
            }
            R_LIST => {
                let run_id = read_opt(&mut r)?;
                let target_ref = read_opt(&mut r)?;
                let policy_digest = read_opt(&mut r)?.map(|x| fixed::<48>(&x)).transpose()?;
                let policy_epoch = read_u64_opt(&mut r)?;
                let policy_version = read_u64_opt(&mut r)?;
                let outcome = match ru(&mut r)? {
                    0 => None,
                    1 => Some(QueueOutcome::Accepted),
                    2 => Some(QueueOutcome::Refused),
                    3 => Some(QueueOutcome::Incomplete),
                    _ => return Err(bad()),
                };
                let kind = match ru(&mut r)? {
                    0 => None,
                    1 => Some(QueueItemKind::AcceptedProof),
                    2 => Some(QueueItemKind::RefusalReport),
                    3 => Some(QueueItemKind::IncompleteEvidence),
                    _ => return Err(bad()),
                };
                let include_superseded = match ru(&mut r)? {
                    0 => false,
                    1 => true,
                    _ => return Err(bad()),
                };
                let offset = usize::try_from(ru(&mut r)?).map_err(|_| bad())?;
                let limit = usize::try_from(ru(&mut r)?).map_err(|_| bad())?;
                done(&r, body.len())?;
                let filter = QueueFilter {
                    run_id,
                    target_ref,
                    policy_digest,
                    policy_epoch,
                    policy_version,
                    outcome,
                    kind,
                    include_superseded,
                    offset,
                    limit,
                };
                let summaries = self.queue.list(&scope, &filter);
                let mut items = Vec::new();
                for summary in summaries {
                    if let Ok(item) = self.queue.get(&scope, summary.subject_id) {
                        items.push(item);
                    }
                }
                let mut out = Vec::new();
                let _ = put_n(&mut out, items.len());
                for item in items {
                    let _ = put_b(&mut out, &encode_item(&item));
                }
                Ok(Applied::new("host-accepted", out, false))
            }
            _ => Err(bad()),
        }
    }

    #[doc(hidden)]
    pub fn cached(&self, kind: u64, request: &HostedRequest) -> Option<(String, Vec<u8>)> {
        let entry = self
            .request_index
            .get(&(kind, request.request_id.clone()))?;
        if entry.payload == request.payload {
            Some((retry_outcome(entry.outcome.clone()), entry.result.clone()))
        } else {
            Some(("host-conflict".to_owned(), Vec::new()))
        }
    }

    pub(super) fn persist(
        &mut self,
        kind: u64,
        actor: &str,
        request: &HostedRequest,
        applied: Applied,
        evaluation_time_ms: Option<u64>,
    ) -> Result<(String, Vec<u8>), TransportError> {
        if applied.journal {
            if self.event_count >= MAX_EVENTS {
                return Ok(("host-unavailable".to_owned(), Vec::new()));
            }
            let next_count = self
                .event_count
                .checked_add(1)
                .ok_or(TransportError::FrameTooLarge)?;
            let raw_event = event(
                kind,
                actor,
                &request.request_id,
                &request.payload,
                applied.outcome,
                &applied.result,
                evaluation_time_ms,
            );
            let next_chain_hash = next_journal_chain_hash(&self.journal_chain_hash, &raw_event);
            let head = journal_head(next_count as u64, next_chain_hash);
            let next_fence = self
                .fence
                .checked_add(1)
                .ok_or(TransportError::FrameTooLarge)?;
            let mut audit = Vec::new();
            let _ = put_b(&mut audit, request.operation.as_bytes());
            let _ = put_b(&mut audit, &request.request_id);
            let committed = self.store.append_journal(
                SUBJECT,
                self.revision,
                FenceToken::new(self.fence),
                FenceToken::new(next_fence),
                &head,
                &raw_event,
                &audit,
                &[],
            );
            match committed {
                Ok(commit) => {
                    self.revision = commit.revision;
                    self.fence = commit.fence.get();
                    self.event_count = next_count;
                    self.journal_chain_hash = next_chain_hash;
                    self.legacy_snapshot = false;
                    self.request_index
                        .entry((kind, request.request_id.clone()))
                        .or_insert(IndexedEvent {
                            payload: request.payload.clone(),
                            outcome: applied.outcome.to_owned(),
                            result: applied.result.clone(),
                        });
                    self.pending_read_delta = read_delta_for(
                        kind,
                        actor,
                        &request.payload,
                        evaluation_time_ms,
                        applied.proof_delta,
                    );
                }
                Err(error) => {
                    self.durable_failure = true;
                    return Err(store_err(error));
                }
            }
        }
        Ok((applied.outcome.to_owned(), applied.result))
    }
}
