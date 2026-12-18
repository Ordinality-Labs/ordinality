//! M7 scoped control-plane dispatch over authenticated transport and durable state.
//!
//! The adapter binds `HostedScopeService` and `SharedExceptionQueue` to the real
//! M7 transport and the `HostedStateStore` port. Admitted reducer inputs are
//! canonically journaled in the state object and replayed in order after restart.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use aws_lc_rs::digest::{digest, SHA384};
use pqvcs_hosted_net::{
    current_peer_identity, HostedRequest, HostedResponse, HostedScope as WireScope, PeerRole,
    ServiceHandler, TransportError,
};
use pqvcs_hosted_store::{HostedStateStore, PendingResolution};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::{HostedPolicyRelease, PublicKeyFile, StoredRecord};
use pqvcs_server_core::hosted_enrollment::{
    EnrollmentPreview, HostedGrant, HostedScope as CoreScope,
};
use pqvcs_server_core::hosted_review::{
    FailureProjection, IngestOutcome, ProofIngest, QueueFilter, QueueItem, QueueItemKind,
    QueueOutcome, RefusalReportSubmission, ReviewPolicyPin, ServiceProjection,
    SharedExceptionQueue,
};
use pqvcs_server_core::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService, ScopedPolicyRelease,
};
use pqvcs_server_core::rec_codec::{put_b, put_n, put_u64, Reader};
use pqvcs_server_core::storage::FenceToken;

const SUBJECT: &[u8] = b"hosted-control-plane";
const TAG: &[u8] = b"pqvcs/hosted-control-plane/v1\0";
const MAX_EVENTS: usize = 65_536;
const EV_ENROLL: u64 = 1;
const EV_POLICY: u64 = 2;
const EV_REVIEW: u64 = 3;
const R_PROOF: u64 = 1;
const R_REPORT: u64 = 2;
const R_CLAIM: u64 = 3;
const R_HANDOFF: u64 = 4;
const R_REVIEWED: u64 = 5;
const R_GET: u64 = 20;
const R_LIST: u64 = 21;

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let d = digest(&SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    out
}
fn principal(identity: &str) -> [u8; 16] {
    let mut x = b"pqvcs/hosted-principal/v1\0".to_vec();
    x.extend_from_slice(identity.as_bytes());
    let d = sha384(&x);
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}
fn bad() -> TransportError {
    TransportError::MalformedFrame("control-plane payload")
}
fn rej(text: impl Into<String>) -> TransportError {
    TransportError::Rejected(text.into())
}
fn store_err(error: impl std::fmt::Display) -> TransportError {
    rej(format!("hosted state store: {error}"))
}
fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], TransportError> {
    bytes.try_into().map_err(|_| bad())
}
fn rb<'a>(r: &mut Reader<'a>) -> Result<Vec<u8>, TransportError> {
    Ok(r.b().map_err(|_| bad())?.bytes.to_vec())
}
fn ru(r: &mut Reader<'_>) -> Result<u64, TransportError> {
    r.u64().map_err(|_| bad())
}
fn done(r: &Reader<'_>, len: usize) -> Result<(), TransportError> {
    if r.pos() == len {
        Ok(())
    } else {
        Err(bad())
    }
}
fn outcome<T>(value: &HostOutcome<T>) -> &'static str {
    match value {
        HostOutcome::Accepted(_) => "host-accepted",
        HostOutcome::InertRetry(_) => "host-inert-retry",
        HostOutcome::Conflict => "host-conflict",
        HostOutcome::DenyScope => "host-deny-scope",
        HostOutcome::Incomplete => "host-incomplete",
        HostOutcome::Indeterminate => "host-indeterminate",
        HostOutcome::Unavailable => "host-unavailable",
        HostOutcome::RetentionExpired => "host-retention-expired",
    }
}
fn key(scope: &WireScope) -> Vec<u8> {
    let mut out = Vec::new();
    for x in [
        &scope.team[..],
        &scope.repository[..],
        &scope.authority_journal[..],
        &scope.target_log[..],
        scope.target.as_bytes(),
    ] {
        let _ = put_b(&mut out, x);
    }
    out
}
fn matches_wire(wire: &WireScope, core: &CoreScope) -> bool {
    wire.team == core.team_id
        && wire.repository == core.repository.repository_id
        && wire.authority_journal == core.authority_journal_id
        && wire.target_log == core.target_log_id
        && wire.target.as_bytes() == core.target.as_slice()
}
fn wire_scope(scope: &CoreScope) -> Result<WireScope, TransportError> {
    WireScope::new(
        scope.team_id,
        scope.repository.repository_id,
        scope.authority_journal_id,
        scope.target_log_id,
        String::from_utf8(scope.target.clone()).map_err(|_| bad())?,
    )
}
fn event(
    kind: u64,
    actor: &str,
    request_id: &[u8],
    payload: &[u8],
    outcome: &str,
    result: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    put_u64(&mut out, kind);
    let _ = put_b(&mut out, actor.as_bytes());
    let _ = put_b(&mut out, request_id);
    let _ = put_b(&mut out, payload);
    let _ = put_b(&mut out, outcome.as_bytes());
    let _ = put_b(&mut out, result);
    out
}
type EventFields = (u64, String, Vec<u8>, Vec<u8>, String, Vec<u8>);

fn parse_event(bytes: &[u8]) -> Result<EventFields, TransportError> {
    let mut r = Reader::new(bytes);
    let kind = ru(&mut r)?;
    let actor = String::from_utf8(rb(&mut r)?).map_err(|_| bad())?;
    let request = rb(&mut r)?;
    let payload = rb(&mut r)?;
    let outcome = String::from_utf8(rb(&mut r)?).map_err(|_| bad())?;
    let result = rb(&mut r)?;
    done(&r, bytes.len())?;
    Ok((kind, actor, request, payload, outcome, result))
}
fn snap(events: &[Vec<u8>]) -> Vec<u8> {
    let mut out = TAG.to_vec();
    let _ = put_n(&mut out, events.len());
    for event in events {
        let _ = put_b(&mut out, event);
    }
    out
}
fn parse_snap(bytes: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
    let mut r = Reader::new(bytes);
    r.tag(TAG).map_err(|_| bad())?;
    let count = usize::try_from(r.n().map_err(|_| bad())?).map_err(|_| bad())?;
    if count > MAX_EVENTS {
        return Err(TransportError::FrameTooLarge);
    }
    let mut events = Vec::with_capacity(count);
    for _ in 0..count {
        events.push(rb(&mut r)?);
    }
    done(&r, bytes.len())?;
    Ok(events)
}
fn encode_stored_result(outcome: &str, result: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = put_b(&mut out, outcome.as_bytes());
    let _ = put_b(&mut out, result);
    out
}

fn decode_stored_result(bytes: &[u8]) -> Result<(String, Vec<u8>), TransportError> {
    let mut r = Reader::new(bytes);
    let outcome = String::from_utf8(rb(&mut r)?).map_err(|_| bad())?;
    let result = rb(&mut r)?;
    done(&r, bytes.len())?;
    Ok((outcome, result))
}

fn retry_outcome(outcome: String) -> String {
    if outcome == "host-accepted" {
        "host-inert-retry".to_owned()
    } else {
        outcome
    }
}

struct Applied {
    outcome: &'static str,
    result: Vec<u8>,
    journal: bool,
}
impl Applied {
    fn new(outcome: &'static str, result: Vec<u8>, journal: bool) -> Self {
        Self {
            outcome,
            result,
            journal,
        }
    }
}
struct Plane<S> {
    store: S,
    scopes: HostedScopeService,
    queue: SharedExceptionQueue,
    core_scopes: BTreeMap<Vec<u8>, CoreScope>,
    events: Vec<Vec<u8>>,
    revision: u64,
    fence: u64,
    durable_failure: bool,
}
impl<S: HostedStateStore> Plane<S> {
    fn open(mut store: S) -> Result<Self, TransportError> {
        let loaded = store.load(SUBJECT).map_err(store_err)?;
        let (events, revision, fence) = match loaded {
            None => (Vec::new(), 0, 0),
            Some(s) => (parse_snap(&s.bytes)?, s.revision, s.fence.get()),
        };
        let mut plane = Self {
            store,
            scopes: HostedScopeService::new(),
            queue: SharedExceptionQueue::new(),
            core_scopes: BTreeMap::new(),
            events,
            revision,
            fence,
            durable_failure: false,
        };
        for event in plane.events.clone() {
            let (kind, actor, request, payload, _, _) = parse_event(&event)?;
            plane.apply(kind, &actor, &request, &payload)?;
        }
        Ok(plane)
    }
    fn scope(&self, wire: &WireScope) -> Option<CoreScope> {
        self.core_scopes.get(&key(wire)).cloned()
    }
    fn caller(identity: &str, scope: &CoreScope) -> HostedCaller {
        HostedCaller::enrolled(scope.team_id, principal(identity))
    }
    fn apply(
        &mut self,
        kind: u64,
        actor: &str,
        request_id: &[u8],
        payload: &[u8],
    ) -> Result<Applied, TransportError> {
        match kind {
            EV_ENROLL => self.apply_enroll(actor, request_id, payload),
            EV_POLICY => self.apply_policy(actor, request_id, payload),
            EV_REVIEW => self.apply_review(actor, payload),
            _ => Err(bad()),
        }
    }
    fn apply_enroll(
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

    fn apply_policy(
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

    fn apply_review(&mut self, actor: &str, payload: &[u8]) -> Result<Applied, TransportError> {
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
            R_PROOF => {
                let input = ProofIngest::new(
                    rb(&mut r)?,
                    rb(&mut r)?,
                    service_projection(&mut r)?,
                    ru(&mut r)?,
                )
                .map_err(|_| bad())?;
                done(&r, body.len())?;
                let ingested = match self.queue.ingest_proof(&scope, &input) {
                    Ok(x) => x,
                    Err(pqvcs_server_core::hosted_review::HostedReviewError::ProofRefused(_)) => {
                        return Ok(Applied::new("host-conflict", Vec::new(), false));
                    }
                    Err(e) => return Err(rej(e.to_string())),
                };
                Ok(Applied::new(
                    "host-accepted",
                    encode_ingest(&ingested),
                    true,
                ))
            }
            R_REPORT => {
                let input = report_input(&mut r)?;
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
                let time = ru(&mut r)?;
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
                        pqvcs_server_core::hosted_review::HostedReviewError::RevisionConflict {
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

    fn cached(
        &self,
        kind: u64,
        request: &HostedRequest,
    ) -> Result<Option<(String, Vec<u8>)>, TransportError> {
        for event in &self.events {
            let (event_kind, _, request_id, payload, outcome, result) = parse_event(event)?;
            if event_kind == kind && request_id == request.request_id {
                if payload == request.payload {
                    return Ok(Some((retry_outcome(outcome), result)));
                }
                return Ok(Some(("host-conflict".to_owned(), Vec::new())));
            }
        }
        Ok(None)
    }

    fn persist(
        &mut self,
        kind: u64,
        actor: &str,
        request: &HostedRequest,
        applied: Applied,
    ) -> Result<(String, Vec<u8>), TransportError> {
        if applied.journal {
            if self.events.len() >= MAX_EVENTS {
                return Ok(("host-unavailable".to_owned(), Vec::new()));
            }
            self.events.push(event(
                kind,
                actor,
                &request.request_id,
                &request.payload,
                applied.outcome,
                &applied.result,
            ));
            let bytes = snap(&self.events);
            let next_fence = self
                .fence
                .checked_add(1)
                .ok_or(TransportError::FrameTooLarge)?;
            let mut audit = Vec::new();
            let _ = put_b(&mut audit, request.operation.as_bytes());
            let _ = put_b(&mut audit, &request.request_id);
            let committed = self.store.commit(
                SUBJECT,
                self.revision,
                FenceToken::new(self.fence),
                FenceToken::new(next_fence),
                &bytes,
                &audit,
                &[],
            );
            match committed {
                Ok(commit) => {
                    self.revision = commit.revision;
                    self.fence = commit.fence.get();
                }
                Err(error) => {
                    self.events.pop();
                    self.durable_failure = true;
                    return Err(store_err(error));
                }
            }
        }
        Ok((applied.outcome.to_owned(), applied.result))
    }

    fn handle_inner(
        &mut self,
        actor: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        let (kind, applied) = match request.operation.as_str() {
            "enroll" => {
                let mut r = Reader::new(&request.payload);
                let preview_bytes = rb(&mut r)?;
                let preview = EnrollmentPreview::decode(&preview_bytes).map_err(|_| bad())?;
                if !matches_wire(&request.scope, &preview.scope) {
                    return HostedResponse::new(request.request_id, "host-deny-scope", Vec::new());
                }
                if let Some((outcome, result)) = self.cached(EV_ENROLL, &request)? {
                    return HostedResponse::new(request.request_id, outcome, result);
                }
                let applied = self.apply_enroll(actor, &request.request_id, &request.payload)?;
                (EV_ENROLL, applied)
            }
            "policy-publish" => {
                let mut r = Reader::new(&request.payload);
                let payload_key = rb(&mut r)?;
                if payload_key != key(&request.scope) {
                    return HostedResponse::new(request.request_id, "host-deny-scope", Vec::new());
                }
                if let Some((outcome, result)) = self.cached(EV_POLICY, &request)? {
                    return HostedResponse::new(request.request_id, outcome, result);
                }
                let applied = self.apply_policy(actor, &request.request_id, &request.payload)?;
                (EV_POLICY, applied)
            }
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
                return HostedResponse::new(request.request_id, outcome(&result), bytes);
            }
            "review" => {
                let mut r = Reader::new(&request.payload);
                let op = ru(&mut r)?;
                let payload_key = rb(&mut r)?;
                if payload_key != key(&request.scope) {
                    return HostedResponse::new(request.request_id, "host-deny-scope", Vec::new());
                }
                if !matches!(op, R_GET | R_LIST) {
                    if let Some((outcome, result)) = self.cached(EV_REVIEW, &request)? {
                        return HostedResponse::new(request.request_id, outcome, result);
                    }
                }
                let applied = self.apply_review(actor, &request.payload)?;
                if matches!(op, R_GET | R_LIST) {
                    return HostedResponse::new(
                        request.request_id,
                        applied.outcome,
                        applied.result,
                    );
                }
                (EV_REVIEW, applied)
            }
            _ => return Err(TransportError::UnknownFrame),
        };
        let (outcome, result) = self.persist(kind, actor, &request, applied)?;
        HostedResponse::new(request.request_id, outcome, result)
    }

    fn durable_kind(&self, request: &HostedRequest) -> Result<Option<u64>, TransportError> {
        match request.operation.as_str() {
            "enroll" => Ok(Some(EV_ENROLL)),
            "policy-publish" => Ok(Some(EV_POLICY)),
            "review" => {
                let mut r = Reader::new(&request.payload);
                let op = ru(&mut r)?;
                Ok((!matches!(op, R_GET | R_LIST)).then_some(EV_REVIEW))
            }
            _ => Ok(None),
        }
    }

    fn journal_entry(
        &self,
        kind: u64,
        request: &HostedRequest,
    ) -> Result<Option<(String, Vec<u8>)>, TransportError> {
        for event in &self.events {
            let (event_kind, _, request_id, payload, outcome, result) = parse_event(event)?;
            if event_kind == kind && request_id == request.request_id {
                return (payload == request.payload)
                    .then_some((outcome, result))
                    .map_or_else(
                        || Ok(Some(("host-conflict".to_owned(), Vec::new()))),
                        |value| Ok(Some(value)),
                    );
            }
        }
        Ok(None)
    }

    fn request_digest(request: &HostedRequest) -> [u8; 48] {
        let mut preimage = b"pqvcs/hosted-control-plane-request/v1 ".to_vec();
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

    fn handle(
        &mut self,
        actor: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        if self.durable_failure {
            return HostedResponse::new(request.request_id, "host-unavailable", Vec::new());
        }
        let Some(kind) = self.durable_kind(&request)? else {
            return self.handle_inner(actor, request);
        };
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
                let Some((outcome, result)) = self.journal_entry(kind, &request)? else {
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
        let response = self.handle_inner(actor, request)?;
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

/// Durable hosted control-plane service handler.
pub struct ControlPlaneService<S> {
    inner: Mutex<Plane<S>>,
}

impl<S: HostedStateStore + Send + 'static> ControlPlaneService<S> {
    /// Opens and replays the durable control-plane journal.
    pub fn open(store: S) -> Result<Self, TransportError> {
        Ok(Self {
            inner: Mutex::new(Plane::open(store)?),
        })
    }
}

impl<S: HostedStateStore + Send + 'static> ServiceHandler for ControlPlaneService<S> {
    fn handle(
        &self,
        _role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        let identity =
            current_peer_identity().ok_or_else(|| rej("missing authenticated peer identity"))?;
        self.inner
            .lock()
            .map_err(|_| rej("control-plane lock poisoned"))?
            .handle(&identity, request)
    }
}

fn decode_wire_key(bytes: &[u8]) -> Result<WireScope, TransportError> {
    let mut r = Reader::new(bytes);
    let team = fixed::<16>(&rb(&mut r)?)?;
    let repository = fixed::<16>(&rb(&mut r)?)?;
    let authority_journal = fixed::<16>(&rb(&mut r)?)?;
    let target_log = fixed::<16>(&rb(&mut r)?)?;
    let target = String::from_utf8(rb(&mut r)?).map_err(|_| bad())?;
    done(&r, bytes.len())?;
    WireScope::new(team, repository, authority_journal, target_log, target)
}

fn verify_release(
    scope: &CoreScope,
    key_bytes: &[u8],
    release_bytes: &[u8],
) -> Result<ScopedPolicyRelease, &'static str> {
    let deny = "host-deny-scope";
    let key_file = PublicKeyFile::decode(key_bytes).map_err(|_| deny)?;
    let profile = Profile::from_id(&scope.repository.signature_profile).ok_or(deny)?;
    let stored = StoredRecord::decode(release_bytes).map_err(|_| deny)?;
    let signed = stored
        .to_signed::<HostedPolicyRelease>()
        .map_err(|_| deny)?;
    let payload = signed.decode_payload().map_err(|_| deny)?;
    let expected = key_file
        .key
        .component_key_ids()
        .into_iter()
        .map(|(_, id)| id)
        .collect::<Vec<_>>();
    if payload.header.component_key_ids != expected {
        return Err(deny);
    }
    signed.verify(profile, &key_file.key).map_err(|_| deny)?;
    let record = payload.record;
    let team_id: [u8; 16] = record.team_id.try_into().map_err(|_| deny)?;
    let repository: [u8; 16] = record.repository.try_into().map_err(|_| deny)?;
    let policy_id: [u8; 48] = record.policy_id.try_into().map_err(|_| deny)?;
    let digest: [u8; 48] = record.policy_digest.try_into().map_err(|_| deny)?;
    let predecessor = if record.predecessor_policy_digest.is_empty() {
        None
    } else {
        Some(
            record
                .predecessor_policy_digest
                .try_into()
                .map_err(|_| deny)?,
        )
    };
    let mut signer = [0u8; 48];
    signer.copy_from_slice(key_file.key.key_id().as_bytes());
    Ok(ScopedPolicyRelease {
        scope: scope.clone(),
        team_id,
        repository,
        branch_or_target: record.branch_or_target,
        policy_id,
        epoch: record.epoch,
        version: record.version,
        digest,
        predecessor_policy_digest: predecessor,
        policy_bytes: record.policy_bytes,
        signer_key_id: signer,
        bytes: release_bytes.to_vec(),
    })
}

fn read_opt(r: &mut Reader<'_>) -> Result<Option<Vec<u8>>, TransportError> {
    match ru(r)? {
        0 => Ok(None),
        1 => Ok(Some(rb(r)?)),
        _ => Err(bad()),
    }
}

fn read_u64_opt(r: &mut Reader<'_>) -> Result<Option<u64>, TransportError> {
    match ru(r)? {
        0 => Ok(None),
        1 => Ok(Some(ru(r)?)),
        _ => Err(bad()),
    }
}

fn service_projection(r: &mut Reader<'_>) -> Result<ServiceProjection, TransportError> {
    ServiceProjection::new(rb(r)?, rb(r)?, rb(r)?).map_err(|_| bad())
}

fn report_input(r: &mut Reader<'_>) -> Result<RefusalReportSubmission, TransportError> {
    let attempt = rb(r)?;
    let report = rb(r)?;
    let run = rb(r)?;
    let delegation = rb(r)?;
    let target = rb(r)?;
    let policy = ReviewPolicyPin::new(fixed::<48>(&rb(r)?)?, ru(r)?, ru(r)?, fixed::<48>(&rb(r)?)?)
        .map_err(|_| bad())?;
    let code = rb(r)?;
    let field = rb(r)?;
    let next_action = rb(r)?;
    let failure = FailureProjection::new(
        code,
        field.clone(),
        Vec::new(),
        Vec::new(),
        next_action,
        b"shared refusal report".to_vec(),
    )
    .map_err(|_| bad())?;
    let service = service_projection(r)?;
    let time = ru(r)?;
    let paths = if field.is_empty() {
        Vec::new()
    } else {
        vec![field]
    };
    RefusalReportSubmission::new(
        attempt, report, run, delegation, target, policy, failure, paths, service, time,
    )
    .map_err(|_| bad())
}

fn encode_ingest(value: &IngestOutcome) -> Vec<u8> {
    let mut out = Vec::new();
    match value {
        IngestOutcome::NewSubject {
            subject_id,
            superseded,
        } => {
            put_u64(&mut out, 1);
            let _ = put_b(&mut out, subject_id);
            let _ = put_n(&mut out, superseded.len());
            for old in superseded {
                let _ = put_b(&mut out, old);
            }
        }
        IngestOutcome::Duplicate {
            subject_id,
            duplicate_count,
        } => {
            put_u64(&mut out, 2);
            let _ = put_b(&mut out, subject_id);
            put_u64(&mut out, *duplicate_count);
        }
    }
    out
}

fn opt(out: &mut Vec<u8>, value: Option<&[u8]>) {
    if let Some(value) = value {
        put_u64(out, 1);
        let _ = put_b(out, value);
    } else {
        put_u64(out, 0);
    }
}

fn encode_item(item: &QueueItem) -> Vec<u8> {
    let s = &item.summary;
    let mut out = Vec::new();
    let _ = put_b(&mut out, &s.subject_id);
    let _ = put_b(&mut out, s.kind.token().as_bytes());
    let _ = put_b(&mut out, s.outcome.token().as_bytes());
    let _ = put_b(&mut out, s.verification_basis.token().as_bytes());
    let _ = put_b(&mut out, s.review_state.token().as_bytes());
    let _ = put_b(&mut out, &s.run_id);
    let _ = put_b(&mut out, &s.target_ref);
    let _ = put_b(&mut out, &s.policy.digest);
    opt(&mut out, s.assignee.as_deref());
    put_u64(&mut out, s.revision);
    put_u64(&mut out, s.duplicate_count);
    put_u64(&mut out, s.first_received_ms);
    opt(&mut out, s.superseded_by.as_ref().map(|x| &x[..]));
    let _ = put_n(&mut out, item.audit.len());
    for event in &item.audit {
        put_u64(&mut out, event.revision);
        let _ = put_b(&mut out, &event.actor);
        opt(&mut out, event.assignee.as_deref());
        let _ = put_b(&mut out, event.operation.token().as_bytes());
        let _ = put_b(&mut out, event.result.token().as_bytes());
        put_u64(&mut out, event.logical_time_ms);
    }
    out
}

/// Canonical client payload builders for the hosted control-plane operations.
pub mod payload {
    use super::*;

    /// Encodes enrollment input from the canonical local preview and bootstrap identities.
    pub fn enroll(preview: &[u8], identities: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        let _ = put_b(&mut out, preview);
        let _ = put_n(&mut out, identities.len());
        for identity in identities {
            let _ = put_b(&mut out, identity.as_bytes());
        }
        out
    }

    /// Encodes a signed policy release and its publisher public-key file.
    pub fn policy(scope: &WireScope, key_file: &[u8], release: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let _ = put_b(&mut out, &key(scope));
        let _ = put_b(&mut out, key_file);
        let _ = put_b(&mut out, release);
        out
    }

    fn scoped(scope: &WireScope, op: u64, body: Vec<u8>) -> Vec<u8> {
        let mut out = Vec::new();
        put_u64(&mut out, op);
        let _ = put_b(&mut out, &key(scope));
        out.extend_from_slice(&body);
        out
    }

    /// Encodes proof ingestion.
    pub fn proof(scope: &WireScope, attempt: &[u8], proof: &[u8], time: u64) -> Vec<u8> {
        let mut body = Vec::new();
        let _ = put_b(&mut body, attempt);
        let _ = put_b(&mut body, proof);
        for x in [
            b"archived".as_slice(),
            b"witness-input-retained".as_slice(),
            b"policy-current".as_slice(),
        ] {
            let _ = put_b(&mut body, x);
        }
        put_u64(&mut body, time);
        scoped(scope, R_PROOF, body)
    }

    /// Encodes a bounded refusal report.
    #[allow(clippy::too_many_arguments)]
    pub fn report(
        scope: &WireScope,
        attempt: &[u8],
        report: &[u8],
        run: &[u8],
        target: &[u8],
        policy: ([u8; 48], u64, u64, [u8; 48]),
        code: &[u8],
        field: &[u8],
        next_action: &[u8],
        time: u64,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        for x in [attempt, report, run, b"".as_slice(), target] {
            let _ = put_b(&mut body, x);
        }
        let _ = put_b(&mut body, &policy.0);
        put_u64(&mut body, policy.1);
        put_u64(&mut body, policy.2);
        let _ = put_b(&mut body, &policy.3);
        for x in [code, field, next_action] {
            let _ = put_b(&mut body, x);
        }
        for x in [
            b"archived".as_slice(),
            b"witness-input-retained".as_slice(),
            b"policy-current".as_slice(),
        ] {
            let _ = put_b(&mut body, x);
        }
        put_u64(&mut body, time);
        scoped(scope, R_REPORT, body)
    }

    /// Encodes claim.
    pub fn claim(scope: &WireScope, subject: [u8; 16], expected: u64, time: u64) -> Vec<u8> {
        review_mutation(scope, R_CLAIM, subject, expected, time, &[], &[])
    }

    /// Encodes handoff.
    pub fn handoff(
        scope: &WireScope,
        subject: [u8; 16],
        expected: u64,
        time: u64,
        next: &[u8],
        note: &[u8],
    ) -> Vec<u8> {
        review_mutation(scope, R_HANDOFF, subject, expected, time, next, note)
    }

    /// Encodes mark-reviewed.
    pub fn reviewed(
        scope: &WireScope,
        subject: [u8; 16],
        expected: u64,
        time: u64,
        note: &[u8],
    ) -> Vec<u8> {
        review_mutation(scope, R_REVIEWED, subject, expected, time, &[], note)
    }

    fn review_mutation(
        scope: &WireScope,
        op: u64,
        subject: [u8; 16],
        expected: u64,
        time: u64,
        next: &[u8],
        note: &[u8],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        let _ = put_b(&mut body, &subject);
        put_u64(&mut body, expected);
        put_u64(&mut body, time);
        if op == R_HANDOFF {
            let _ = put_b(&mut body, next);
        }
        if op != R_CLAIM {
            let _ = put_b(&mut body, note);
        }
        scoped(scope, op, body)
    }

    /// Encodes a subject detail read.
    pub fn get(scope: &WireScope, subject: [u8; 16]) -> Vec<u8> {
        let mut body = Vec::new();
        let _ = put_b(&mut body, &subject);
        scoped(scope, R_GET, body)
    }

    /// Encodes a kind-filtered inventory read.
    pub fn list(
        scope: &WireScope,
        kind: u64,
        include_superseded: bool,
        offset: u64,
        limit: u64,
    ) -> Vec<u8> {
        list_filtered(
            scope,
            None,
            None,
            None,
            None,
            None,
            0,
            kind,
            include_superseded,
            offset,
            limit,
        )
    }

    /// Encodes an inventory read with exact run, target, policy, outcome and kind filters.
    #[allow(clippy::too_many_arguments)]
    pub fn list_filtered(
        scope: &WireScope,
        run_id: Option<&[u8]>,
        target_ref: Option<&[u8]>,
        policy_digest: Option<&[u8; 48]>,
        policy_epoch: Option<u64>,
        policy_version: Option<u64>,
        outcome: u64,
        kind: u64,
        include_superseded: bool,
        offset: u64,
        limit: u64,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        for value in [run_id, target_ref, policy_digest.map(|x| &x[..])] {
            match value {
                Some(bytes) => {
                    put_u64(&mut body, 1);
                    let _ = put_b(&mut body, bytes);
                }
                None => put_u64(&mut body, 0),
            }
        }
        for value in [policy_epoch, policy_version] {
            match value {
                Some(number) => {
                    put_u64(&mut body, 1);
                    put_u64(&mut body, number);
                }
                None => put_u64(&mut body, 0),
            }
        }
        put_u64(&mut body, outcome);
        put_u64(&mut body, kind);
        put_u64(&mut body, u64::from(include_superseded));
        put_u64(&mut body, offset);
        put_u64(&mut body, limit);
        scoped(scope, R_LIST, body)
    }

    /// Decoded ingestion response fields.
    pub type IngestResult = (bool, [u8; 16], u64, Vec<[u8; 16]>);

    /// Decodes an ingestion response.
    pub fn ingest_result(bytes: &[u8]) -> Result<IngestResult, TransportError> {
        let mut r = Reader::new(bytes);
        let new = match ru(&mut r)? {
            1 => true,
            2 => false,
            _ => return Err(bad()),
        };
        let subject = fixed::<16>(&rb(&mut r)?)?;
        if new {
            let count = usize::try_from(r.n().map_err(|_| bad())?).map_err(|_| bad())?;
            let mut superseded = Vec::new();
            for _ in 0..count {
                superseded.push(fixed::<16>(&rb(&mut r)?)?);
            }
            Ok((true, subject, 0, superseded))
        } else {
            Ok((false, subject, ru(&mut r)?, Vec::new()))
        }
    }

    /// Reads one bounded field from an item projection.
    pub fn item_field(bytes: &[u8], index: usize) -> Result<Vec<u8>, TransportError> {
        let mut r = Reader::new(bytes);
        for _ in 0..index {
            let _ = rb(&mut r)?;
        }
        rb(&mut r)
    }
}
