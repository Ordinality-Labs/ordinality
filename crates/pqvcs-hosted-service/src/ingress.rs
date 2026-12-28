//! M8-2.3 encrypted intake and fail-closed production dispatch.
//!
//! Wires mutually authenticated TLS 1.3 intake (`pqvcs-hosted-net::tls`) and
//! scoped service admission (`crate::admission`) ahead of payload decoding,
//! route dispatch, retry handling, background job dequeue, and durable storage.
//!
//! Security boundary:
//! - External production intake remains closed while G1 is closed.
//! - Unknown routes, missing identities, oversize payloads, reused nonces and
//!   denied admissions never invoke payload decoding or downstream storage.
//! - Decoded payload scope is checked against the admitted scope before any
//!   lookup, deduplication, staging or quota charge. Foreign copies receive
//!   uniform `host-deny-scope` with zero state delta.
//! - Retries and delayed jobs must re-check admission at their own boundary.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_hosted_net::tls::{EndpointLog, TlsServiceConfig, TlsServiceListener};
use pqvcs_hosted_net::{
    CancellationToken, HostedRequest, HostedResponse, HostedScope as WireScope, PeerRole,
    ServiceHandler, TransportError, MAX_PAYLOAD_BYTES,
};
use pqvcs_hosted_store::HostedStateStore;
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_hosted_runtime::hosted_scope::{
    HostedCaller, HostedOperation, HostedScopeService,
};
use pqvcs_server_proofs_change::change_proof::sha384;
use pqvcs_wire::hosted_enrollment::HostedScope as CoreScope;

use crate::admission::{
    ControlCredential, ScopedAdmissionReceipt, ScopedAdmissionRequest, ScopedServiceAdmission,
    ServiceAdmissionError,
};

/// Uniform public denial outcome returned before disclosure or effect.
pub const DENY_SCOPE_OUTCOME: &str = "host-deny-scope";
/// Maximum number of active redeemed nonce entries tracked in memory.
pub const MAX_INGRESS_NONCES: usize = 65_536;

fn principal_id(identity: &str) -> [u8; 16] {
    let mut preimage = b"pqvcs/hosted-principal/v1\0".to_vec();
    preimage.extend_from_slice(identity.as_bytes());
    let d = sha384(&preimage);
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// Computes the canonical 48-byte SHA-384 digest bound to a transport [`WireScope`].
pub fn canonical_scope_digest(scope: &WireScope) -> [u8; 48] {
    let mut preimage = b"pqvcs/hosted-ingress-scope/v1\0".to_vec();
    preimage.extend_from_slice(&scope.team);
    preimage.extend_from_slice(&scope.repository);
    preimage.extend_from_slice(&scope.authority_journal);
    preimage.extend_from_slice(&scope.target_log);
    preimage.extend_from_slice(&(scope.target.len() as u64).to_be_bytes());
    preimage.extend_from_slice(scope.target.as_bytes());
    sha384(&preimage)
}

fn scope_digest(scope: &WireScope) -> [u8; 48] {
    canonical_scope_digest(scope)
}

/// Maps a canonical hosted route name to its scoped `HostedOperation`.
/// Returns `None` for any route outside the canonical allowlist.
pub fn route_operation(operation: &str) -> Option<HostedOperation> {
    match operation {
        "policy-fetch" | "policy-sync" => Some(HostedOperation::ReadPolicy),
        "policy-publish" => Some(HostedOperation::PublishPolicy),
        "witness-submit" | "witness-status" => Some(HostedOperation::SubmitWitness),
        "archive" | "amend" => Some(HostedOperation::WriteEvidence),
        "download" | "status" => Some(HostedOperation::ReadEvidence),
        "export" => Some(HostedOperation::ExportEvidence),
        "review" => Some(HostedOperation::Review),
        "cancel" | "purge" => Some(HostedOperation::ChangeRetention),
        "restore" => Some(HostedOperation::ReadAudit),
        "revoke" => Some(HostedOperation::RevokeGrant),
        _ => None,
    }
}

/// Errors raised at the encrypted ingress dispatch boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngressError {
    /// Authenticated peer identity was absent or empty.
    MissingIdentity,
    /// Route name is not in the canonical allowlist.
    UnknownRoute,
    /// Request body exceeded the hard frame payload ceiling.
    PayloadTooLarge,
    /// The declared scope is not enrolled in this service.
    UnknownScope,
    /// A nonce was already redeemed for this identity/route/scope.
    NonceReused,
    /// The bounded nonce table is full.
    NonceCapacityExceeded,
    /// Admission denied the request before payload decoding or effect.
    Admission(ServiceAdmissionError),
    /// Decoded payload scope did not match the admitted scope.
    ScopeMismatch,
    /// Internal state lock was poisoned.
    InternalError,
}

impl IngressError {
    /// Stable diagnostic code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::MissingIdentity => "ERR_INGRESS_IDENTITY",
            Self::UnknownRoute => "ERR_INGRESS_ROUTE",
            Self::PayloadTooLarge => "ERR_INGRESS_PAYLOAD_LIMIT",
            Self::UnknownScope => "ERR_INGRESS_SCOPE",
            Self::NonceReused => "ERR_INGRESS_NONCE_REUSED",
            Self::NonceCapacityExceeded => "ERR_INGRESS_NONCE_CAPACITY",
            Self::Admission(err) => err.code(),
            Self::ScopeMismatch => "ERR_INGRESS_SCOPE_MISMATCH",
            Self::InternalError => "ERR_INGRESS_INTERNAL",
        }
    }

    /// Uniform public outcome safe to return to untrusted callers.
    pub const fn public_outcome(&self) -> &'static str {
        match self {
            Self::MissingIdentity
            | Self::UnknownScope
            | Self::NonceReused
            | Self::ScopeMismatch => DENY_SCOPE_OUTCOME,
            Self::Admission(err) => err.public_outcome(),
            Self::UnknownRoute => "host-deny-scope",
            Self::PayloadTooLarge => "host-unavailable",
            Self::NonceCapacityExceeded | Self::InternalError => "host-unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct NonceKey {
    peer_identity: String,
    route: String,
    scope_digest: [u8; 48],
    nonce: [u8; 16],
}

#[derive(Debug, Default)]
struct NonceGuardState {
    entries: HashMap<NonceKey, u64>,
    expiry: BinaryHeap<Reverse<(u64, NonceKey)>>,
}

impl NonceGuardState {
    fn prune_expired(&mut self, now_ms: u64) {
        while let Some(Reverse((expires_at_ms, _))) = self.expiry.peek() {
            if *expires_at_ms > now_ms {
                break;
            }
            if let Some(Reverse((exp, key))) = self.expiry.pop()
                && self
                    .entries
                    .get(&key)
                    .is_some_and(|&stored| stored == exp && stored <= now_ms)
            {
                self.entries.remove(&key);
            }
        }
    }
}

/// Bounded in-memory guard enforcing one-use identity-bound nonce redemption
/// at the dispatch layer in addition to transport-layer challenge checking.
#[derive(Debug, Clone)]
pub struct IdentityBoundNonceGuard {
    state: Arc<Mutex<NonceGuardState>>,
    max_entries: usize,
}

impl Default for IdentityBoundNonceGuard {
    fn default() -> Self {
        Self::new(MAX_INGRESS_NONCES)
    }
}

impl IdentityBoundNonceGuard {
    /// Creates a guard with the specified entry cap.
    pub fn new(max_entries: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(NonceGuardState::default())),
            max_entries: max_entries.min(MAX_INGRESS_NONCES),
        }
    }

    /// Atomically redeems `nonce` for `(peer_identity, route, scope)` until `expires_at_ms`.
    pub fn redeem(
        &self,
        peer_identity: &str,
        route: &str,
        scope: &WireScope,
        nonce: [u8; 16],
        now_ms: u64,
        expires_at_ms: u64,
    ) -> Result<(), IngressError> {
        if peer_identity.is_empty() {
            return Err(IngressError::MissingIdentity);
        }
        let key = NonceKey {
            peer_identity: peer_identity.to_owned(),
            route: route.to_owned(),
            scope_digest: scope_digest(scope),
            nonce,
        };
        let mut state = self.state.lock().map_err(|_| IngressError::InternalError)?;
        state.prune_expired(now_ms);
        if state.entries.contains_key(&key) {
            return Err(IngressError::NonceReused);
        }
        if state.entries.len() >= self.max_entries {
            return Err(IngressError::NonceCapacityExceeded);
        }
        state.entries.insert(key.clone(), expires_at_ms);
        state.expiry.push(Reverse((expires_at_ms, key)));
        Ok(())
    }

    /// Number of currently tracked active nonces.
    pub fn active_count(&self) -> usize {
        self.state.lock().map(|s| s.entries.len()).unwrap_or(0)
    }
}

/// Error produced when an admitted payload cannot yield a canonical embedded scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadScopeError {
    /// The embedded scope bytes are malformed or non-canonical.
    Malformed,
}

/// Optional callback that extracts the embedded scope from a request payload
/// *after* admission passes and *before* storage lookup.
pub trait PayloadScopeExtractor: Send + Sync + 'static {
    /// Returns `Ok(Some(scope))` if the payload embeds a scope, `Ok(None)` if
    /// the payload carries no separate scope header, or an error if malformed.
    fn extract_scope(
        &self,
        operation: &str,
        payload: &[u8],
    ) -> Result<Option<WireScope>, PayloadScopeError>;
}

/// Default extractor that defers payload-specific decoding to the downstream
/// control-plane handler while still preserving the pre-decode admission gate.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopScopeExtractor;

impl PayloadScopeExtractor for NoopScopeExtractor {
    fn extract_scope(
        &self,
        _operation: &str,
        _payload: &[u8],
    ) -> Result<Option<WireScope>, PayloadScopeError> {
        Ok(None)
    }
}

/// Counters proving admission-before-body, zero-disclosure refusal, and
/// per-boundary recheck enforcement.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IngressCounters {
    /// Requests admitted at intake and passed to payload decoding.
    pub admitted: u64,
    /// Requests rejected due to missing authenticated peer identity.
    pub denied_identity: u64,
    /// Requests rejected due to non-allowlisted route.
    pub denied_route: u64,
    /// Requests rejected due to payload size ceiling.
    pub denied_body_too_large: u64,
    /// Requests rejected due to unknown/unenrolled scope.
    pub denied_unknown_scope: u64,
    /// Requests rejected due to reused identity-bound nonce.
    pub denied_nonce: u64,
    /// Requests rejected by `ScopedServiceAdmission` before body load.
    pub denied_admission: u64,
    /// Requests rejected due to decoded payload scope mismatch before storage.
    pub denied_scope_mismatch: u64,
    /// Times the payload-decoding closure was actually entered.
    pub payload_loads: u64,
    /// Requests forwarded to the inner handler / storage adapter.
    pub dispatched_effects: u64,
    /// Pre-effect / retry rechecks admitted.
    pub recheck_admitted: u64,
    /// Pre-effect / retry rechecks denied.
    pub recheck_denied: u64,
    /// Delayed/background job dequeue rechecks admitted.
    pub job_recheck_admitted: u64,
    /// Delayed/background job dequeue rechecks denied.
    pub job_recheck_denied: u64,
}

/// Snapshot of live authorization, pin and clock facts for one operation boundary.
#[derive(Debug)]
pub struct IngressEvaluationSnapshot {
    /// Current scoped grant service.
    pub scope_service: HostedScopeService,
    /// Trust-domain credential selected by service configuration.
    pub credential: ControlCredential,
    /// Exact tenant pin.
    pub tenant_id: [u8; 16],
    /// Exact terms revision pin.
    pub terms_revision: u64,
    /// Exact terms digest pin.
    pub terms_digest: Option<[u8; 48]>,
    /// Exact build digest pin.
    pub build_digest: Option<[u8; 48]>,
    /// Checked trusted service-time interval; `None` denies as unknown time.
    pub trusted_time: Option<TimeIntervalMs>,
    /// Currently revoked signer keys.
    pub revoked_signer_keys: BTreeSet<[u8; 48]>,
    /// Enrolled wire-scope to core-scope mapping.
    pub enrolled_scopes: BTreeMap<WireScope, CoreScope>,
}

/// Borrowed view of live authorization, scope, pin, and clock facts for one
/// operation boundary.
#[derive(Debug)]
pub struct IngressEvaluationView<'a> {
    /// Current scoped grant service.
    pub scope_service: &'a HostedScopeService,
    /// Resolved core scope for the requested wire scope.
    pub core_scope: &'a CoreScope,
    /// Trust-domain credential selected by service configuration.
    pub credential: ControlCredential,
    /// Exact tenant pin.
    pub tenant_id: [u8; 16],
    /// Exact terms revision pin.
    pub terms_revision: u64,
    /// Exact terms digest pin.
    pub terms_digest: Option<[u8; 48]>,
    /// Exact build digest pin.
    pub build_digest: Option<[u8; 48]>,
    /// Checked trusted service-time interval; `None` denies as unknown time.
    pub trusted_time: Option<TimeIntervalMs>,
    /// Currently revoked signer keys.
    pub revoked_signer_keys: &'a BTreeSet<[u8; 48]>,
}

/// Borrowed admission pins and scope mapping for evaluating a control-plane scope.
#[derive(Debug, Clone, Copy)]
pub struct ControlPlaneAdmissionContext<'a> {
    /// Enrolled wire-scope to core-scope mapping from service configuration.
    pub configured_scopes: &'a BTreeMap<WireScope, CoreScope>,
    /// Trust-domain credential selected by service configuration.
    pub credential: ControlCredential,
    /// Exact tenant pin.
    pub tenant_id: [u8; 16],
    /// Exact terms revision pin.
    pub terms_revision: u64,
    /// Exact terms digest pin.
    pub terms_digest: Option<[u8; 48]>,
    /// Exact build digest pin.
    pub build_digest: Option<[u8; 48]>,
    /// Checked trusted service-time interval; `None` denies as unknown time.
    pub trusted_time: Option<TimeIntervalMs>,
    /// Currently revoked signer keys.
    pub revoked_signer_keys: &'a BTreeSet<[u8; 48]>,
}

/// Evaluates an admission closure against a [`crate::ControlPlaneService`] for `wire_scope`.
pub fn with_control_plane_scope_admission<S, R>(
    service: &crate::ControlPlaneService<S>,
    ctx: &ControlPlaneAdmissionContext<'_>,
    wire_scope: &WireScope,
    f: impl FnOnce(&IngressEvaluationView<'_>) -> Result<R, IngressError>,
) -> Result<R, IngressError>
where
    S: HostedStateStore + Send + 'static,
{
    service
        .with_admission_scope(wire_scope, |scope_service, replayed_core| {
            let core_scope = match (ctx.configured_scopes.get(wire_scope), replayed_core) {
                (Some(configured), Some(replayed)) if configured != replayed => {
                    return Err(IngressError::InternalError);
                }
                (Some(configured), _) => configured,
                (None, Some(replayed)) => replayed,
                (None, None) => return Err(IngressError::UnknownScope),
            };
            let view = IngressEvaluationView {
                scope_service,
                core_scope,
                credential: ctx.credential,
                tenant_id: ctx.tenant_id,
                terms_revision: ctx.terms_revision,
                terms_digest: ctx.terms_digest,
                build_digest: ctx.build_digest,
                trusted_time: ctx.trusted_time,
                revoked_signer_keys: ctx.revoked_signer_keys,
            };
            f(&view)
        })
        .map_err(|_| IngressError::InternalError)?
}

/// Supplies live admission context at every intake, retry, effect and job boundary.
pub trait IngressContextProvider: Send + Sync + 'static {
    /// Borrows the current admission evaluation snapshot without cloning it.
    fn with_snapshot<R>(
        &self,
        f: impl FnOnce(&IngressEvaluationSnapshot) -> Result<R, IngressError>,
    ) -> Result<R, IngressError>;

    /// Borrows the admission evaluation view for a single requested wire scope
    /// without requiring providers to clone full scope maps or `HostedScopeService`.
    fn with_scope_admission<R>(
        &self,
        wire_scope: &WireScope,
        f: impl FnOnce(&IngressEvaluationView<'_>) -> Result<R, IngressError>,
    ) -> Result<R, IngressError> {
        self.with_snapshot(|snap| {
            let core_scope = snap
                .enrolled_scopes
                .get(wire_scope)
                .ok_or(IngressError::UnknownScope)?;
            let view = IngressEvaluationView {
                scope_service: &snap.scope_service,
                core_scope,
                credential: snap.credential,
                tenant_id: snap.tenant_id,
                terms_revision: snap.terms_revision,
                terms_digest: snap.terms_digest,
                build_digest: snap.build_digest,
                trusted_time: snap.trusted_time,
                revoked_signer_keys: &snap.revoked_signer_keys,
            };
            f(&view)
        })
    }
}

/// Thread-safe mutable provider useful for local qualification and negative controls.
#[derive(Clone)]
pub struct DynamicIngressContext(Arc<Mutex<IngressEvaluationSnapshot>>);

impl DynamicIngressContext {
    /// Wraps an initial evaluation snapshot.
    pub fn new(initial: IngressEvaluationSnapshot) -> Self {
        Self(Arc::new(Mutex::new(initial)))
    }

    /// Mutates the snapshot atomically (e.g., to simulate revocation or clock skew).
    pub fn update(&self, f: impl FnOnce(&mut IngressEvaluationSnapshot)) {
        if let Ok(mut guard) = self.0.lock() {
            f(&mut guard);
        }
    }
}

impl IngressContextProvider for DynamicIngressContext {
    fn with_snapshot<R>(
        &self,
        f: impl FnOnce(&IngressEvaluationSnapshot) -> Result<R, IngressError>,
    ) -> Result<R, IngressError> {
        let guard = self.0.lock().map_err(|_| IngressError::InternalError)?;
        f(&guard)
    }
}

/// Fail-closed production ingress dispatcher enforcing:
/// 1. Authenticated identity presence
/// 2. Canonical allowlisted route
/// 3. Bounded payload size
/// 4. Enrolled declared scope
/// 5. Admission before payload access
/// 6. Decoded payload scope equality before storage
/// 7. Optional identity-bound nonce redemption
/// 8. Fresh admission recheck immediately before effect/retry/job dequeue
pub struct ProductionDispatcher<H, P, E = NoopScopeExtractor> {
    admission: ScopedServiceAdmission,
    provider: P,
    extractor: E,
    nonces: IdentityBoundNonceGuard,
    inner: H,
    counters: Arc<Mutex<IngressCounters>>,
    require_request_id_nonce: bool,
}

impl<H, P> ProductionDispatcher<H, P, NoopScopeExtractor> {
    /// Creates a dispatcher with the default scope extractor.
    pub fn new(admission: ScopedServiceAdmission, provider: P, inner: H) -> Self {
        Self::with_extractor(admission, provider, NoopScopeExtractor, inner)
    }
}

impl<H, P, E> ProductionDispatcher<H, P, E> {
    /// Creates a dispatcher with an explicit payload scope extractor.
    pub fn with_extractor(
        admission: ScopedServiceAdmission,
        provider: P,
        extractor: E,
        inner: H,
    ) -> Self {
        Self {
            admission,
            provider,
            extractor,
            nonces: IdentityBoundNonceGuard::default(),
            inner,
            counters: Arc::new(Mutex::new(IngressCounters::default())),
            require_request_id_nonce: false,
        }
    }

    /// Enables dispatch-layer identity-bound nonce redemption derived from the
    /// request ID (in addition to transport-layer challenge/nonce checking).
    pub fn with_nonce_guard(
        mut self,
        nonces: IdentityBoundNonceGuard,
        require_request_id_nonce: bool,
    ) -> Self {
        self.nonces = nonces;
        self.require_request_id_nonce = require_request_id_nonce;
        self
    }

    /// Returns a snapshot of redacted ingress enforcement counters.
    pub fn counters(&self) -> IngressCounters {
        self.counters.lock().map(|c| c.clone()).unwrap_or_default()
    }

    fn bump(&self, f: impl FnOnce(&mut IngressCounters)) {
        if let Ok(mut c) = self.counters.lock() {
            f(&mut c);
        }
    }
}

impl<H, P, E> ProductionDispatcher<H, P, E>
where
    P: IngressContextProvider,
{
    fn evaluate_admission(
        &self,
        identity: &str,
        operation: HostedOperation,
        wire_scope: &WireScope,
    ) -> Result<ScopedAdmissionReceipt, IngressError> {
        self.provider.with_scope_admission(wire_scope, |view| {
            let caller = HostedCaller {
                team_id: Some(view.core_scope.team_id),
                principal_id: principal_id(identity),
            };
            let req = ScopedAdmissionRequest {
                credential: view.credential,
                caller,
                scope: view.core_scope,
                operation,
                tenant_id: view.tenant_id,
                terms_revision: view.terms_revision,
                terms_digest: view.terms_digest,
                build_digest: view.build_digest,
                trusted_time: view.trusted_time,
                revoked_signer_keys: view.revoked_signer_keys,
            };
            let admitted = self
                .admission
                .admit_scoped_operation(view.scope_service, req, || ())
                .map_err(IngressError::Admission)?;
            Ok(*admitted.receipt())
        })
    }

    /// Rechecks admission immediately before committing an effect or serving a retry.
    pub fn recheck_before_effect(
        &self,
        identity: &str,
        route: &str,
        wire_scope: &WireScope,
    ) -> Result<ScopedAdmissionReceipt, IngressError> {
        if identity.is_empty() {
            self.bump(|c| c.recheck_denied = c.recheck_denied.saturating_add(1));
            return Err(IngressError::MissingIdentity);
        }
        let Some(operation) = route_operation(route) else {
            self.bump(|c| c.recheck_denied = c.recheck_denied.saturating_add(1));
            return Err(IngressError::UnknownRoute);
        };
        match self.evaluate_admission(identity, operation, wire_scope) {
            Ok(receipt) => {
                self.bump(|c| c.recheck_admitted = c.recheck_admitted.saturating_add(1));
                Ok(receipt)
            }
            Err(err) => {
                self.bump(|c| c.recheck_denied = c.recheck_denied.saturating_add(1));
                Err(err)
            }
        }
    }

    /// Rechecks admission before executing a delayed or background job.
    pub fn recheck_job(
        &self,
        identity: &str,
        route: &str,
        wire_scope: &WireScope,
    ) -> Result<ScopedAdmissionReceipt, IngressError> {
        if identity.is_empty() {
            self.bump(|c| c.job_recheck_denied = c.job_recheck_denied.saturating_add(1));
            return Err(IngressError::MissingIdentity);
        }
        let Some(operation) = route_operation(route) else {
            self.bump(|c| c.job_recheck_denied = c.job_recheck_denied.saturating_add(1));
            return Err(IngressError::UnknownRoute);
        };
        match self.evaluate_admission(identity, operation, wire_scope) {
            Ok(receipt) => {
                self.bump(|c| c.job_recheck_admitted = c.job_recheck_admitted.saturating_add(1));
                Ok(receipt)
            }
            Err(err) => {
                self.bump(|c| c.job_recheck_denied = c.job_recheck_denied.saturating_add(1));
                Err(err)
            }
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn deny_response(
    request_id: Vec<u8>,
    error: &IngressError,
) -> Result<HostedResponse, TransportError> {
    HostedResponse::new(request_id, error.public_outcome(), Vec::new())
}

impl<H, P, E> ServiceHandler for ProductionDispatcher<H, P, E>
where
    H: ServiceHandler,
    P: IngressContextProvider,
    E: PayloadScopeExtractor,
{
    fn handle(
        &self,
        _role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.bump(|c| c.denied_identity = c.denied_identity.saturating_add(1));
        deny_response(request.request_id, &IngressError::MissingIdentity)
    }

    fn handle_authenticated(
        &self,
        role: PeerRole,
        identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        // 1. Authenticated identity is mandatory.
        if identity.is_empty() {
            self.bump(|c| c.denied_identity = c.denied_identity.saturating_add(1));
            return deny_response(request.request_id, &IngressError::MissingIdentity);
        }

        // 2. Canonical allowlisted route check before touching payload.
        let Some(operation) = route_operation(request.operation.as_str()) else {
            self.bump(|c| c.denied_route = c.denied_route.saturating_add(1));
            return deny_response(request.request_id, &IngressError::UnknownRoute);
        };

        // 3. Enforce hard frame payload ceiling.
        if request.payload.len() > MAX_PAYLOAD_BYTES {
            self.bump(|c| c.denied_body_too_large = c.denied_body_too_large.saturating_add(1));
            return deny_response(request.request_id, &IngressError::PayloadTooLarge);
        }

        // 4. Resolve enrolled declared scope & 5. Admission BEFORE payload decoding or access.
        let counters = Arc::clone(&self.counters);
        let extractor = &self.extractor;
        let op_str = request.operation.as_str();
        let payload_ref = request.payload.as_slice();
        let decoded_scope = match self.provider.with_scope_admission(&request.scope, |view| {
            let caller = HostedCaller {
                team_id: Some(view.core_scope.team_id),
                principal_id: principal_id(identity),
            };
            let admission_req = ScopedAdmissionRequest {
                credential: view.credential,
                caller,
                scope: view.core_scope,
                operation,
                tenant_id: view.tenant_id,
                terms_revision: view.terms_revision,
                terms_digest: view.terms_digest,
                build_digest: view.build_digest,
                trusted_time: view.trusted_time,
                revoked_signer_keys: view.revoked_signer_keys,
            };
            let admitted = self
                .admission
                .admit_scoped_operation(view.scope_service, admission_req, || {
                    if let Ok(mut c) = counters.lock() {
                        c.payload_loads = c.payload_loads.saturating_add(1);
                    }
                    extractor.extract_scope(op_str, payload_ref)
                })
                .map_err(IngressError::Admission)?;
            Ok(admitted.into_payload())
        }) {
            Ok(res) => {
                self.bump(|c| c.admitted = c.admitted.saturating_add(1));
                res
            }
            Err(IngressError::UnknownScope) => {
                self.bump(|c| c.denied_unknown_scope = c.denied_unknown_scope.saturating_add(1));
                return deny_response(request.request_id, &IngressError::UnknownScope);
            }
            Err(err) => {
                self.bump(|c| c.denied_admission = c.denied_admission.saturating_add(1));
                return deny_response(request.request_id, &err);
            }
        };

        // 6. Decoded payload scope equality BEFORE storage lookup, dedup or quota.
        match decoded_scope {
            Ok(Some(embedded)) if embedded != request.scope => {
                self.bump(|c| c.denied_scope_mismatch = c.denied_scope_mismatch.saturating_add(1));
                return deny_response(request.request_id, &IngressError::ScopeMismatch);
            }
            Err(_) => {
                self.bump(|c| c.denied_scope_mismatch = c.denied_scope_mismatch.saturating_add(1));
                return deny_response(request.request_id, &IngressError::ScopeMismatch);
            }
            Ok(_) => {}
        }

        // 7. Optional identity-bound nonce redemption at dispatch layer.
        if self.require_request_id_nonce {
            let mut nonce = [0u8; 16];
            let digest = sha384(&request.request_id);
            nonce.copy_from_slice(&digest[..16]);
            let now = now_ms();
            if let Err(err) = self.nonces.redeem(
                identity,
                &request.operation,
                &request.scope,
                nonce,
                now,
                now.saturating_add(60_000),
            ) {
                self.bump(|c| c.denied_nonce = c.denied_nonce.saturating_add(1));
                return deny_response(request.request_id, &err);
            }
        }

        // 8. Re-check admission immediately before dispatching effect.
        if let Err(err) = self.recheck_before_effect(identity, &request.operation, &request.scope) {
            return deny_response(request.request_id, &err);
        }

        self.bump(|c| c.dispatched_effects = c.dispatched_effects.saturating_add(1));
        self.inner.handle_authenticated(role, identity, request)
    }
}

/// Encrypted TLS 1.3 listener wrapping [`ProductionDispatcher`].
pub struct EncryptedIntakeListener<H, P, E = NoopScopeExtractor> {
    listener: TlsServiceListener<ProductionDispatcher<H, P, E>>,
}

impl<H, P, E> EncryptedIntakeListener<H, P, E>
where
    H: ServiceHandler,
    P: IngressContextProvider,
    E: PayloadScopeExtractor,
{
    /// Binds a mutually authenticated TLS 1.3 listener ahead of `dispatcher`.
    pub fn bind(
        config: TlsServiceConfig,
        dispatcher: ProductionDispatcher<H, P, E>,
    ) -> Result<Self, TransportError> {
        Ok(Self {
            listener: TlsServiceListener::bind(config, dispatcher)?,
        })
    }

    /// Actual bound socket address.
    pub fn local_addr(&self) -> Result<std::net::SocketAddr, TransportError> {
        self.listener.local_addr()
    }

    /// Returns a cloneable handle for atomically reloading TLS peer pins, revocations, and credentials.
    pub fn reload_handle(&self) -> pqvcs_hosted_net::tls::TlsPeerReloadHandle {
        self.listener.reload_handle()
    }

    /// Attaches an explicit [`EndpointLog`] sink to this listener.
    pub fn with_observations(mut self, observations: EndpointLog) -> Self {
        self.listener = self.listener.with_observations(observations);
        self
    }

    /// Enables bounded observation capture with a ring buffer of `capacity` records.
    pub fn with_observation_capacity(mut self, capacity: usize) -> Self {
        self.listener = self.listener.with_observation_capacity(capacity);
        self
    }

    /// Redacted endpoint observations in connection order.
    pub fn observations(&self) -> EndpointLog {
        self.listener.observations()
    }

    /// Accepts and serves one TLS 1.3 connection.
    pub fn serve_once(&self) -> Result<(), TransportError> {
        self.listener.serve_once()
    }

    /// Runs until the cancellation token is set.
    pub fn serve_until(&self, cancel: &CancellationToken) -> Result<(), TransportError> {
        self.listener.serve_until(cancel)
    }
}
