//! Published read state and incremental delta sync for [`ControlPlaneService`].
//!
//! All admission checks, audit chain reads, policy fetches, and read-only
//! review queries (`R_GET`, `R_LIST`) are served under a shared `RwLock` read
//! guard without waiting on in-flight storage or custody I/O. Admission scopes
//! clone only `Arc<HostedScopeService>` and `Arc<BTreeMap<..>>` and drop the
//! read guard before invoking caller closures.
//!
//! After a durable commit succeeds, steady-state review mutations apply an
//! $O(1)$ delta directly to the published `SharedExceptionQueue` instead of
//! cloning the entire queue, preserving constant-time write scaling.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use pqvcs_hosted_net::{HostedRequest, HostedResponse, HostedScope as WireScope, TransportError};
use pqvcs_server_foundation::rec_codec::{put_b, put_n, Reader};
use pqvcs_server_hosted_ops::hosted_operations::AuditChain;
use pqvcs_server_hosted_runtime::hosted_review::{
    QueueFilter, QueueItemKind, QueueOutcome, SharedExceptionQueue, VerifiedProofDelta,
};
use pqvcs_server_hosted_runtime::hosted_scope::{HostOutcome, HostedCaller, HostedScopeService};
use pqvcs_wire::hosted_enrollment::{HostedGrant, HostedScope as CoreScope};

use crate::control_plane::plane::Plane;
use crate::control_plane::{
    bad, decode_wire_key, done, encode_item, fixed, key, outcome, principal, rb, read_opt,
    read_u64_opt, rej, report_input, ru, EV_REVIEW, R_CLAIM, R_GET, R_HANDOFF, R_LIST, R_PROOF,
    R_REPORT, R_REVIEWED, R_TRUST_ANCHORS,
};

#[derive(Default)]
pub(super) enum ReadStateDelta {
    #[default]
    None,
    VerifiedProof(VerifiedProofDelta),
    Review {
        actor: String,
        payload: Vec<u8>,
        evaluation_time_ms: Option<u64>,
    },
    ScopesOnly,
    FullSync,
}

pub(super) struct ControlPlaneReadState {
    pub(super) scopes: Arc<HostedScopeService>,
    pub(super) core_scopes: Arc<BTreeMap<Vec<u8>, CoreScope>>,
    pub(super) queue: SharedExceptionQueue,
    pub(super) audit_chains: Option<BTreeMap<[u8; 48], AuditChain>>,
    pub(super) durable_failure: bool,
    pub(super) state_dirty: bool,
}

impl ControlPlaneReadState {
    pub(super) fn from_plane<S>(plane: &Plane<S>) -> Self {
        Self {
            scopes: Arc::new(plane.scopes.clone()),
            core_scopes: Arc::new(plane.core_scopes.clone()),
            queue: plane.queue.clone(),
            audit_chains: plane
                .operations_audit
                .as_ref()
                .map(|state| state.chains.clone()),
            durable_failure: plane.durable_failure,
            state_dirty: plane.state_dirty,
        }
    }

    fn scope(&self, wire: &WireScope) -> Option<CoreScope> {
        self.core_scopes.get(&key(wire)).cloned()
    }

    fn caller(identity: &str, scope: &CoreScope) -> HostedCaller {
        HostedCaller::enrolled(scope.team_id, principal(identity))
    }

    pub(super) fn apply_review_delta(
        &mut self,
        actor: &str,
        payload: &[u8],
        evaluation_time_ms: Option<u64>,
    ) -> Result<(), TransportError> {
        let mut head = Reader::new(payload);
        let op = ru(&mut head)?;
        let wire = decode_wire_key(&rb(&mut head)?)?;
        let body = &payload[head.pos()..];
        let Some(scope) = self.scope(&wire) else {
            return Ok(());
        };
        if !self
            .scopes
            .has_grant(&scope, principal(actor), HostedGrant::Reviewer)
        {
            return Ok(());
        }
        let mut r = Reader::new(body);
        match op {
            R_PROOF => {
                return Err(rej(
                    "R_PROOF review delta requires pre-verified proof delta",
                ));
            }
            R_REPORT => {
                let eval_time = evaluation_time_ms.ok_or_else(bad)?;
                let input = report_input(&mut r, eval_time)?;
                done(&r, body.len())?;
                let _ = self.queue.ingest_refusal_report(&scope, &input);
            }
            R_CLAIM | R_HANDOFF | R_REVIEWED => {
                let subject = fixed::<16>(&rb(&mut r)?)?;
                let expected = ru(&mut r)?;
                let _client_time = ru(&mut r)?;
                let time = evaluation_time_ms.ok_or_else(bad)?;
                match op {
                    R_CLAIM => {
                        done(&r, body.len())?;
                        let _ = self
                            .queue
                            .claim(&scope, subject, actor.as_bytes(), expected, time);
                    }
                    R_HANDOFF => {
                        let next = rb(&mut r)?;
                        let note = rb(&mut r)?;
                        done(&r, body.len())?;
                        let _ = self.queue.hand_off(
                            &scope,
                            subject,
                            actor.as_bytes(),
                            expected,
                            time,
                            &next,
                            &note,
                        );
                    }
                    _ => {
                        let note = rb(&mut r)?;
                        done(&r, body.len())?;
                        let _ = self.queue.mark_reviewed(
                            &scope,
                            subject,
                            actor.as_bytes(),
                            expected,
                            time,
                            &note,
                        );
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) fn handle_read_only(
        &self,
        actor: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        match request.operation.as_str() {
            "enroll" => HostedResponse::new(request.request_id, "host-deny-scope", Vec::new()),
            "policy-fetch" | "policy-sync" => {
                let Some(scope) = self.scope(&request.scope) else {
                    return HostedResponse::new(request.request_id, "host-incomplete", Vec::new());
                };
                let result = self.scopes.read_policy(Self::caller(actor, &scope), &scope);
                let bytes = match &result {
                    HostOutcome::Accepted(release) | HostOutcome::InertRetry(release) => {
                        release.bytes.clone()
                    }
                    _ => Vec::new(),
                };
                HostedResponse::new(request.request_id, outcome(&result), bytes)
            }
            "review" => self.handle_review_read_only(actor, request),
            _ => Err(TransportError::UnknownFrame),
        }
    }

    fn handle_review_read_only(
        &self,
        actor: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        let mut head = Reader::new(&request.payload);
        let op = ru(&mut head)?;
        let payload_key = rb(&mut head)?;
        if payload_key != key(&request.scope) {
            return HostedResponse::new(request.request_id, "host-deny-scope", Vec::new());
        }
        let wire = decode_wire_key(&payload_key)?;
        let body = &request.payload[head.pos()..];
        let Some(scope) = self.scope(&wire) else {
            return HostedResponse::new(request.request_id, "host-incomplete", Vec::new());
        };
        if !self
            .scopes
            .has_grant(&scope, principal(actor), HostedGrant::Reviewer)
        {
            return HostedResponse::new(request.request_id, "host-deny-scope", Vec::new());
        }
        let mut r = Reader::new(body);
        match op {
            R_GET => {
                let subject = fixed::<16>(&rb(&mut r)?)?;
                done(&r, body.len())?;
                match self.queue.get(&scope, subject) {
                    Ok(item) => {
                        HostedResponse::new(request.request_id, "host-accepted", encode_item(&item))
                    }
                    Err(_) => {
                        HostedResponse::new(request.request_id, "host-incomplete", Vec::new())
                    }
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
                HostedResponse::new(request.request_id, "host-accepted", out)
            }
            _ => Err(bad()),
        }
    }

    pub(super) fn sync_from_plane<S>(
        lock: &RwLock<Self>,
        plane: &mut Plane<S>,
    ) -> Result<(), TransportError> {
        let delta = std::mem::take(&mut plane.pending_read_delta);
        if matches!(delta, ReadStateDelta::None) && !plane.durable_failure && !plane.state_dirty {
            return Ok(());
        }
        let chains = plane
            .operations_audit
            .as_ref()
            .map(|state| state.chains.clone());
        match delta {
            ReadStateDelta::None => {
                let mut rs = lock
                    .write()
                    .map_err(|_| rej("control-plane snapshot lock poisoned"))?;
                rs.durable_failure = plane.durable_failure;
                rs.state_dirty = plane.state_dirty;
            }
            ReadStateDelta::VerifiedProof(proof_delta) => {
                let mut rs = lock
                    .write()
                    .map_err(|_| rej("control-plane snapshot lock poisoned"))?;
                rs.queue
                    .apply_verified_proof_delta(proof_delta)
                    .map_err(|e| rej(e.to_string()))?;
                rs.audit_chains = chains;
                rs.durable_failure = plane.durable_failure;
                rs.state_dirty = plane.state_dirty;
            }
            ReadStateDelta::Review {
                actor,
                payload,
                evaluation_time_ms,
            } => {
                let mut rs = lock
                    .write()
                    .map_err(|_| rej("control-plane snapshot lock poisoned"))?;
                rs.apply_review_delta(&actor, &payload, evaluation_time_ms)?;
                rs.audit_chains = chains;
                rs.durable_failure = plane.durable_failure;
                rs.state_dirty = plane.state_dirty;
            }
            ReadStateDelta::ScopesOnly => {
                let scopes = Arc::new(plane.scopes.clone());
                let core_scopes = Arc::new(plane.core_scopes.clone());
                let mut rs = lock
                    .write()
                    .map_err(|_| rej("control-plane snapshot lock poisoned"))?;
                rs.scopes = scopes;
                rs.core_scopes = core_scopes;
                rs.audit_chains = chains;
                rs.durable_failure = plane.durable_failure;
                rs.state_dirty = plane.state_dirty;
            }
            ReadStateDelta::FullSync => {
                let next = Self::from_plane(plane);
                let mut rs = lock
                    .write()
                    .map_err(|_| rej("control-plane snapshot lock poisoned"))?;
                *rs = next;
            }
        }
        Ok(())
    }
}

pub(super) fn read_delta_for(
    kind: u64,
    actor: &str,
    payload: &[u8],
    evaluation_time_ms: Option<u64>,
    proof_delta: Option<VerifiedProofDelta>,
) -> ReadStateDelta {
    if let Some(proof_delta) = proof_delta {
        return ReadStateDelta::VerifiedProof(proof_delta);
    }
    if kind == EV_REVIEW {
        review_delta_for(actor, payload, evaluation_time_ms)
    } else {
        ReadStateDelta::ScopesOnly
    }
}

fn review_delta_for(
    actor: &str,
    payload: &[u8],
    evaluation_time_ms: Option<u64>,
) -> ReadStateDelta {
    let mut head = Reader::new(payload);
    match ru(&mut head) {
        Ok(R_TRUST_ANCHORS | R_PROOF) | Err(_) => ReadStateDelta::FullSync,
        Ok(_) => ReadStateDelta::Review {
            actor: actor.to_owned(),
            payload: payload.to_vec(),
            evaluation_time_ms,
        },
    }
}
