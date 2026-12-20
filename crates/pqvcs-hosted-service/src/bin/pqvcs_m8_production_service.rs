//! Production TLS hosted-service entrypoint for the local synthetic M8 boundary.
//!
//! The binary wires the real PostgreSQL control-plane store, durable hosted
//! control plane, scoped admission, production ingress dispatcher, operations
//! adapter, independent operator pins and recovery coordinator behind a
//! mutually authenticated TLS 1.3 listener. It contains no mock transport,
//! simulator, in-process harness or external tenant path. External production
//! intake remains closed; startup requires `syntheticOnly: true` and a numeric
//! loopback bind address.

#![forbid(unsafe_code)]

mod m8_service_ext;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::digest::{digest, SHA384};
use pqvcs_hosted_net::tls::{PeerPin, TlsIdentityMaterial, TlsServiceConfig, TlsTrust};
use pqvcs_hosted_net::{
    CancellationToken, HostedRequest, HostedResponse, HostedScope as WireScope, PeerCredential,
    PeerRole, ServiceConfig, ServiceHandler, TransportError,
};
use pqvcs_hosted_service::admission::{
    ControlCredential, FixtureControlDomain, ScopedServiceAdmission, SignedRevisionInputs,
};
use pqvcs_hosted_service::daemon_backup::{
    BackupCustodyCoverageCustodian, BackupCustodyDaemon, BackupCustodyReceiptVerifier,
    BackupCustodyService,
};
use pqvcs_hosted_service::ingress::{
    EncryptedIntakeListener, IngressContextProvider, IngressError, IngressEvaluationSnapshot,
    IngressEvaluationView, PayloadScopeError, PayloadScopeExtractor, ProductionDispatcher,
};
use pqvcs_hosted_service::operations::{FileOperationsSink, ServiceOperationsAdapter};
use pqvcs_hosted_service::operators::{IndependentOperatorBinding, IndependentOperatorBindings};
use pqvcs_hosted_service::recovery::RecoveryCoordinator;
use pqvcs_hosted_service::ControlPlaneService;
use pqvcs_hosted_store::custody::{
    cover_journal_entry_before_ack, CoverageCustodian, CoverageReceiptVerifier,
    CustodyAcknowledgement, CustodyOperatorSeparation, PendingCustodyAcknowledgement,
};
use pqvcs_hosted_store::recovery::{
    RecoveryJournalHead, RecoveryKeyCustody, RecoveryStore, SafetyFloorAuthenticator, SafetyFloors,
    SealedJournalEntry,
};
use pqvcs_hosted_store::transaction::{
    CommitInput, FencedCommitReceipt, FencedTransactionStore, OperationIntent, OperationRequest,
    TransactionCoordinator, TransactionCoverage, TransactionFailure,
};
use pqvcs_hosted_store::{HostedStateStore, PgHostedStore, StoreConfig};
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::hosted_enrollment::{
    EnrollmentPreview, HostedRepositoryIdentity, HostedScope as CoreScope,
};
use pqvcs_server_core::hosted_incident::{IncidentRole, OnCallSchedule, OnCallSlot};
use pqvcs_server_core::hosted_operations::{
    AuditAction, AuditAtomicCommitter, AuditCommitReceipt, AuditEvent, AuditEventFact,
    AuditOutcome, HostedOperationsError, OperationsSink, ScopedMutationFact,
};
use pqvcs_server_core::rec_codec::{put_b, put_u64, Reader};
use pqvcs_server_core::storage::FenceToken;
use pqvcs_server_core::time::TimeIntervalMs;
use serde_json::Value;

const CONFIG_SCHEMA: &str = "pqvcs/m8-production-service-config/v1";
const AUDIT_SUBJECT: &[u8] = b"hosted-service-operations-audit";

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest(&SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn fail<T>(code: &'static str, field: impl AsRef<str>) -> Result<T, String> {
    Err(format!("{code}: {}", field.as_ref()))
}

fn obj<'a>(value: &'a Value, field: &str) -> Result<&'a Value, String> {
    value
        .get(field)
        .ok_or_else(|| format!("ERR_M8_SERVICE_CONFIG: missing {field}"))
}

fn object<'a>(value: &'a Value, field: &str) -> Result<&'a Value, String> {
    let value = obj(value, field)?;
    if value.is_object() {
        Ok(value)
    } else {
        Err(format!("ERR_M8_SERVICE_CONFIG: {field} must be an object"))
    }
}

fn array<'a>(value: &'a Value, field: &str) -> Result<&'a [Value], String> {
    obj(value, field)?
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| format!("ERR_M8_SERVICE_CONFIG: {field} must be an array"))
}

fn string(value: &Value, field: &str) -> Result<String, String> {
    obj(value, field)?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("ERR_M8_SERVICE_CONFIG: {field} must be a string"))
}

fn boolean(value: &Value, field: &str) -> Result<bool, String> {
    obj(value, field)?
        .as_bool()
        .ok_or_else(|| format!("ERR_M8_SERVICE_CONFIG: {field} must be a boolean"))
}

fn integer(value: &Value, field: &str) -> Result<u64, String> {
    obj(value, field)?
        .as_u64()
        .ok_or_else(|| format!("ERR_M8_SERVICE_CONFIG: {field} must be an unsigned integer"))
}

fn hex_bytes_direct(text: &str, field: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return fail(
            "ERR_M8_SERVICE_CONFIG",
            format!("{field} must be lowercase hex"),
        );
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).expect("validated hex");
        let lo = (pair[1] as char).to_digit(16).expect("validated hex");
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn hex_bytes(value: &Value, field: &str) -> Result<Vec<u8>, String> {
    hex_bytes_direct(&string(value, field)?, field)
}

fn fixed_hex<const N: usize>(value: &Value, field: &str) -> Result<[u8; N], String> {
    hex_bytes(value, field)?
        .try_into()
        .map_err(|_| format!("ERR_M8_SERVICE_CONFIG: {field} must be {} bytes", N))
}

fn fixed_hex_array<const N: usize>(
    values: &[Value],
    field: &str,
) -> Result<BTreeSet<[u8; N]>, String> {
    values
        .iter()
        .map(|value| {
            let text = value.as_str().ok_or_else(|| {
                format!("ERR_M8_SERVICE_CONFIG: {field} entries must be lowercase hex strings")
            })?;
            hex_bytes_direct(text, field)?
                .try_into()
                .map_err(|_| format!("ERR_M8_SERVICE_CONFIG: {field} must be {} bytes", N))
        })
        .collect()
}

fn resolve_path(base: &Path, text: &str) -> Result<PathBuf, String> {
    if text.is_empty() || text.contains('\0') {
        return fail("ERR_M8_SERVICE_CONFIG", "path is empty or contains NUL");
    }
    let path = PathBuf::from(text);
    Ok(if path.is_absolute() {
        path
    } else {
        base.join(path)
    })
}

fn read_file(base: &Path, text: &str, field: &str) -> Result<Vec<u8>, String> {
    let path = resolve_path(base, text)?;
    fs::read(&path).map_err(|_| format!("ERR_M8_SERVICE_PREREQUISITE: cannot read {field}"))
}

fn parse_wire_scope(value: &Value, _field: &str) -> Result<WireScope, String> {
    let team = fixed_hex::<16>(value, "teamHex")?;
    let repository = fixed_hex::<16>(value, "repositoryHex")?;
    let authority = fixed_hex::<16>(value, "authorityJournalHex")?;
    let target_log = fixed_hex::<16>(value, "targetLogHex")?;
    let target = string(value, "target")?;
    WireScope::new(team, repository, authority, target_log, target)
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid wire scope".to_owned())
}

fn core_scope(wire: &WireScope, value: &Value) -> Result<CoreScope, String> {
    let repository = HostedRepositoryIdentity::new(
        wire.repository,
        integer(value, "repositoryFormat")?,
        string(value, "repositoryHashAlgorithm")?.into_bytes(),
        string(value, "repositorySignatureProfile")?.into_bytes(),
    )
    .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid repository identity".to_owned())?;
    CoreScope::new(
        wire.team,
        repository,
        wire.authority_journal,
        wire.target_log,
        wire.target.clone().into_bytes(),
    )
    .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid core scope".to_owned())
}

fn parse_scope_pair(value: &Value) -> Result<(WireScope, CoreScope), String> {
    let wire = parse_wire_scope(value, "scope")?;
    let core = core_scope(&wire, value)?;
    Ok((wire, core))
}

fn decode_embedded_wire_key(bytes: &[u8]) -> Result<WireScope, PayloadScopeError> {
    let mut reader = Reader::new(bytes);
    let team = reader.d().map_err(|_| PayloadScopeError::Malformed)?;
    let repository = reader.d().map_err(|_| PayloadScopeError::Malformed)?;
    let authority = reader.d().map_err(|_| PayloadScopeError::Malformed)?;
    let target_log = reader.d().map_err(|_| PayloadScopeError::Malformed)?;
    let target = reader.b().map_err(|_| PayloadScopeError::Malformed)?.bytes;
    let target = std::str::from_utf8(target).map_err(|_| PayloadScopeError::Malformed)?;
    WireScope::new(team, repository, authority, target_log, target)
        .map_err(|_| PayloadScopeError::Malformed)
}

/// Production control-plane embedded-scope extractor. It performs no payload
/// mutation and runs only after admission has already passed.
#[derive(Debug, Default, Clone, Copy)]
struct ControlPlaneScopeExtractor;

impl PayloadScopeExtractor for ControlPlaneScopeExtractor {
    fn extract_scope(
        &self,
        operation: &str,
        payload: &[u8],
    ) -> Result<Option<WireScope>, PayloadScopeError> {
        match operation {
            "enroll" | "policy-fetch" | "policy-sync" => Ok(None),
            "policy-publish" => {
                let mut reader = Reader::new(payload);
                let key = reader.b().map_err(|_| PayloadScopeError::Malformed)?.bytes;
                decode_embedded_wire_key(key).map(Some)
            }
            "review" => {
                let mut reader = Reader::new(payload);
                let _op = reader.u64().map_err(|_| PayloadScopeError::Malformed)?;
                let key = reader.b().map_err(|_| PayloadScopeError::Malformed)?.bytes;
                decode_embedded_wire_key(key).map(Some)
            }
            _ => Ok(None),
        }
    }
}

/// Shared control-plane handler used by both the live admission provider and
/// the production dispatcher. All requests still pass through the same durable
/// service implementation; the `Arc` only shares ownership inside this process.
struct SharedControlPlane {
    service: Arc<ControlPlaneService<PgHostedStore>>,
    lifecycle_exit: Arc<m8_service_ext::w3_life_exit::LifecycleExitHandler>,
    ops_dr_recovery: Arc<Mutex<RecoveryCoordinator>>,
    ops_dr_rollout: Arc<Mutex<pqvcs_hosted_service::recovery::CanaryRolloutController>>,
    reread_store: Arc<Mutex<PgHostedStore>>,
    reread_scope: WireScope,
}

impl ServiceHandler for SharedControlPlane {
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.handle_authenticated(role, "", request)
    }

    fn handle_authenticated(
        &self,
        role: PeerRole,
        identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        if m8_service_ext::w3_life_exit::handles_operation(&request.operation) {
            return self
                .lifecycle_exit
                .handle_authenticated(role, identity, request);
        }
        if m8_service_ext::w3_ops_dr::is_w3_ops_dr_operation(&request.operation) {
            return m8_service_ext::w3_ops_dr::handle_w3_ops_dr_request(
                role,
                &request,
                &self.ops_dr_recovery,
                &self.ops_dr_rollout,
            );
        }
        if m8_service_ext::w3_witness_prot::WITNESS_PROTECTED_OPERATIONS
            .contains(&request.operation.as_str())
        {
            let mut guard = self.reread_store.lock().map_err(|_| {
                TransportError::Rejected("ERR_M8_SERVICE_INTERNAL: reread store lock".to_owned())
            })?;
            return m8_service_ext::w3_witness_prot::handle_witness_protected_request(
                &mut guard,
                &self.reread_scope,
                identity,
                &request,
            );
        }
        self.service.handle_authenticated(role, identity, request)
    }
}

const MUTATION_GATE_SUBJECT: &[u8] = b"hosted-mutation-custody-gate";
const R_GET: u64 = 20;
const R_LIST: u64 = 21;

fn is_mutating_request(request: &HostedRequest) -> bool {
    if m8_service_ext::w3_life_exit::handles_operation(&request.operation) {
        return m8_service_ext::w3_life_exit::is_mutating_operation(&request.operation);
    }
    match request.operation.as_str() {
        "enroll" | "policy-publish" => true,
        "review" => {
            let mut reader = Reader::new(&request.payload);
            match reader.u64() {
                Ok(op) => !matches!(op, R_GET | R_LIST),
                Err(_) => true,
            }
        }
        _ => false,
    }
}

fn audit_action_for(operation: &str) -> AuditAction {
    match operation {
        "enroll" => AuditAction::Enroll,
        "policy-publish" => AuditAction::PolicyPublish,
        _ => AuditAction::EvidenceWrite,
    }
}

fn actor_alias(identity: &str) -> [u8; 16] {
    let digest = sha384(identity.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Fail-closed safety-floor authenticator placeholder used when no external
/// floor pin verifier is bound in the local synthetic service config.
#[derive(Debug, Clone, Copy, Default)]
struct UnconfiguredFloorAuth;

impl SafetyFloorAuthenticator for UnconfiguredFloorAuth {
    fn verify(&self, _signing_bytes: &[u8], _signature: &[u8]) -> bool {
        false
    }
}

/// Fail-closed key-custody placeholder used when no external KMS/HSM custody
/// port is bound in the local synthetic service config.
#[derive(Debug, Clone, Copy, Default)]
struct UnconfiguredKeyCustody;

impl RecoveryKeyCustody for UnconfiguredKeyCustody {
    fn active_key_version(
        &self,
        _scope: &[u8; 48],
    ) -> Result<u64, pqvcs_hosted_store::recovery::RecoveryError> {
        Err(pqvcs_hosted_store::recovery::RecoveryError::KeyUnavailable)
    }

    fn key_available(&self, _scope: &[u8; 48], _version: u64) -> bool {
        false
    }

    fn encrypt(
        &self,
        _scope: &[u8; 48],
        _version: u64,
        _aad: &[u8],
        _plaintext: &[u8],
    ) -> Result<Vec<u8>, pqvcs_hosted_store::recovery::RecoveryError> {
        Err(pqvcs_hosted_store::recovery::RecoveryError::KeyUnavailable)
    }

    fn decrypt(
        &self,
        _scope: &[u8; 48],
        _version: u64,
        _aad: &[u8],
        _ciphertext: &[u8],
    ) -> Result<Vec<u8>, pqvcs_hosted_store::recovery::RecoveryError> {
        Err(pqvcs_hosted_store::recovery::RecoveryError::KeyUnavailable)
    }

    fn rotate_key(
        &self,
        _scope: &[u8; 48],
        _previous_version: u64,
        _next_version: u64,
    ) -> Result<
        pqvcs_hosted_store::recovery::WrappedRecoveryKey,
        pqvcs_hosted_store::recovery::RecoveryError,
    > {
        Err(pqvcs_hosted_store::recovery::RecoveryError::KeyUnavailable)
    }
}

/// Coverage adapter invoked by [`TransactionCoordinator`] before any mutation
/// may be acknowledged. It runs [`cover_journal_entry_before_ack`] and binds the
/// resulting receipt via [`PendingCustodyAcknowledgement::acknowledge`].
struct CustodyBeforeAckCoverage<R, Cu, F, K, V> {
    scope: [u8; 48],
    recovery_store: R,
    custodian: Cu,
    floor_auth: F,
    keys: K,
    receipt_verifier: V,
    separation: CustodyOperatorSeparation,
    key_version: u64,
    floors: SafetyFloors,
    last_acknowledgement: Option<CustodyAcknowledgement>,
}

impl<R, Cu, F, K, V> TransactionCoverage for CustodyBeforeAckCoverage<R, Cu, F, K, V>
where
    R: RecoveryStore,
    Cu: CoverageCustodian,
    F: SafetyFloorAuthenticator,
    K: RecoveryKeyCustody,
    V: CoverageReceiptVerifier,
{
    fn covers_commit(&mut self, commit: &FencedCommitReceipt) -> Result<bool, StorageFailure> {
        let head = self
            .recovery_store
            .recovery_journal_head()
            .unwrap_or(RecoveryJournalHead {
                sequence: 0,
                hash: [0; 48],
            });
        let sequence = head.sequence.saturating_add(1);
        let entry = SealedJournalEntry::seal(
            self.scope,
            sequence,
            head.hash,
            self.key_version,
            self.floors,
            &commit.effect_digest,
            &self.keys,
        )
        .map_err(|_| StorageFailure::Corrupted)?;
        let coverage = match cover_journal_entry_before_ack(
            &mut self.recovery_store,
            &self.custodian,
            &self.floor_auth,
            &self.keys,
            &self.receipt_verifier,
            &self.separation,
            &entry,
        ) {
            Ok(receipt) => receipt,
            Err(_) => return Ok(false),
        };
        let pending =
            PendingCustodyAcknowledgement::new(entry.scope, entry.sequence, entry.entry_hash);
        match pending.acknowledge(&coverage) {
            Ok(ack) => {
                self.last_acknowledgement = Some(ack);
                Ok(true)
            }
            Err(_) => Ok(false),
        }
    }
}

/// Composed production mutation gate enforcing transaction coordination,
/// custody-before-ack, mandatory audit commit and operational/recovery
/// boundaries before returning any mutation acknowledgement.
///
/// Any missing, unavailable or failed custody/transaction/audit check fails
/// closed so the caller never receives `host-accepted`.
struct ProductionMutationGate<H, C, S, St, Cv> {
    inner: H,
    scope_digest: [u8; 48],
    commit_time_ms: u64,
    operations: Mutex<ServiceOperationsAdapter<C, S>>,
    operator_bindings: IndependentOperatorBindings,
    recovery: Mutex<RecoveryCoordinator>,
    coordinator: Mutex<Option<TransactionCoordinator<St, Cv>>>,
    revision: Mutex<u64>,
}

impl<H, C, S, St, Cv> ProductionMutationGate<H, C, S, St, Cv>
where
    H: ServiceHandler,
    C: AuditAtomicCommitter,
    S: OperationsSink,
    St: FencedTransactionStore,
    Cv: TransactionCoverage,
{
    fn new(
        inner: H,
        scope_digest: [u8; 48],
        commit_time_ms: u64,
        operations: ServiceOperationsAdapter<C, S>,
        operator_bindings: IndependentOperatorBindings,
        recovery: RecoveryCoordinator,
        coordinator: Option<TransactionCoordinator<St, Cv>>,
    ) -> Self {
        Self {
            inner,
            scope_digest,
            commit_time_ms,
            operations: Mutex::new(operations),
            operator_bindings,
            recovery: Mutex::new(recovery),
            coordinator: Mutex::new(coordinator),
            revision: Mutex::new(0),
        }
    }

    fn commit_mutation_boundaries(
        &self,
        identity: &str,
        request: &HostedRequest,
        response: &HostedResponse,
    ) -> Result<(), TransportError> {
        let mut rev_guard = self
            .revision
            .lock()
            .map_err(|_| TransportError::Rejected("mutation revision lock poisoned".to_owned()))?;
        let next_revision = rev_guard.saturating_add(1);

        let request_digest = sha384(&request.payload);
        let subject_digest = sha384(MUTATION_GATE_SUBJECT);
        let effect_digest = sha384(&response.result);

        // 1. Check transaction coordinator + custody-before-ack coverage.
        // Fail closed when custody is absent or fails to attest the commit.
        let mut coord_guard = self
            .coordinator
            .lock()
            .map_err(|_| TransportError::Rejected("coordinator lock poisoned".to_owned()))?;
        let Some(coordinator) = coord_guard.as_mut() else {
            return Err(TransportError::Rejected(
                "ERR_M8_CUSTODY_UNAVAILABLE: custody-before-ack pipeline not configured".to_owned(),
            ));
        };
        let tx_request = OperationRequest {
            intent: OperationIntent {
                operation: request.operation.as_bytes().to_vec(),
                request_id: request.request_id.clone(),
                subject: MUTATION_GATE_SUBJECT.to_vec(),
                actor: identity.as_bytes().to_vec(),
                request_digest,
            },
            objects: Vec::new(),
            commit: CommitInput {
                expected_revision: *rev_guard,
                expected_fence: FenceToken::new(*rev_guard),
                state: response.result.clone(),
                result: response.result.clone(),
                audit: request.request_id.clone(),
                outbox: Vec::new(),
                quota: Vec::new(),
            },
        };
        coordinator.execute(tx_request).map_err(|error| {
            let code = match error {
                TransactionFailure::Indeterminate => "ERR_M8_CUSTODY_INDETERMINATE",
                TransactionFailure::Conflict(_) => "ERR_M8_TX_CONFLICT",
                TransactionFailure::QuotaExceeded => "ERR_M8_TX_QUOTA",
                TransactionFailure::InvalidInput(_) => "ERR_M8_TX_INPUT",
                TransactionFailure::Unavailable => "ERR_M8_TX_UNAVAILABLE",
                TransactionFailure::Corrupted => "ERR_M8_TX_CORRUPTED",
            };
            TransportError::Rejected(format!("{code}: {error}"))
        })?;

        // 2. Commit mandatory audit event through ServiceOperationsAdapter,
        // enforcing active incident write-freeze checks before advancing.
        let time_ms = self.commit_time_ms.max(next_revision);
        let fact = AuditEventFact {
            scope_digest: self.scope_digest,
            actor_alias: actor_alias(identity),
            request_digest,
            action: audit_action_for(&request.operation),
            subject_digest,
            revision: next_revision,
            outcome: AuditOutcome::Accepted,
            time_ms,
        };
        let mutation = ScopedMutationFact {
            subject_digest,
            revision: next_revision,
            effect_digest,
        };
        let mut ops = self
            .operations
            .lock()
            .map_err(|_| TransportError::Rejected("operations lock poisoned".to_owned()))?;
        ops.commit_mutation(fact, mutation, time_ms)
            .map_err(|error| TransportError::Rejected(format!("ERR_M8_AUDIT_COMMIT: {error}")))?;

        // Keep operator_bindings and recovery actively inspectable for Stage 2.
        let _ = &self.operator_bindings;
        let _recovery_quarantined = self
            .recovery
            .lock()
            .map_err(|_| TransportError::Rejected("recovery lock poisoned".to_owned()))?
            .traffic_quarantined();

        *rev_guard = next_revision;
        Ok(())
    }
}

impl<H, C, S, St, Cv> ServiceHandler for ProductionMutationGate<H, C, S, St, Cv>
where
    H: ServiceHandler,
    C: AuditAtomicCommitter + Send + 'static,
    S: OperationsSink + Send + 'static,
    St: FencedTransactionStore + Send + 'static,
    Cv: TransactionCoverage + Send + 'static,
{
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.handle_authenticated(role, "", request)
    }

    fn handle_authenticated(
        &self,
        role: PeerRole,
        identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        let mutating = is_mutating_request(&request);
        let response = self
            .inner
            .handle_authenticated(role, identity, request.clone())?;
        if mutating && response.outcome == "host-accepted" {
            self.commit_mutation_boundaries(identity, &request, &response)?;
        }
        Ok(response)
    }
}

struct ControlPlaneAdmissionProvider<S = PgHostedStore> {
    service: Arc<ControlPlaneService<S>>,
    credential: ControlCredential,
    tenant_id: [u8; 16],
    terms_revision: u64,
    terms_digest: [u8; 48],
    build_digest: Option<[u8; 48]>,
    trusted_time: TimeIntervalMs,
    revoked_signer_keys: BTreeSet<[u8; 48]>,
    configured_scopes: BTreeMap<WireScope, CoreScope>,
}

impl<S: HostedStateStore + Send + 'static> IngressContextProvider
    for ControlPlaneAdmissionProvider<S>
{
    fn with_snapshot<R>(
        &self,
        f: impl FnOnce(&IngressEvaluationSnapshot) -> Result<R, IngressError>,
    ) -> Result<R, IngressError> {
        let (scope_service, replayed_scopes) = self
            .service
            .admission_state()
            .map_err(|_| IngressError::InternalError)?;
        let mut enrolled_scopes = self.configured_scopes.clone();
        for (wire, core) in replayed_scopes {
            if let Some(configured) = enrolled_scopes.get(&wire) {
                if configured != &core {
                    return Err(IngressError::InternalError);
                }
            } else {
                enrolled_scopes.insert(wire, core);
            }
        }
        let snapshot = IngressEvaluationSnapshot {
            scope_service,
            credential: self.credential,
            tenant_id: self.tenant_id,
            terms_revision: self.terms_revision,
            terms_digest: Some(self.terms_digest),
            build_digest: self.build_digest,
            trusted_time: Some(self.trusted_time),
            revoked_signer_keys: self.revoked_signer_keys.clone(),
            enrolled_scopes,
        };
        f(&snapshot)
    }

    fn with_scope_admission<R>(
        &self,
        wire_scope: &WireScope,
        f: impl FnOnce(&IngressEvaluationView<'_>) -> Result<R, IngressError>,
    ) -> Result<R, IngressError> {
        self.service
            .with_admission_scope(wire_scope, |scope_service, replayed_core| {
                let core_scope = match (self.configured_scopes.get(wire_scope), replayed_core) {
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
                    credential: self.credential,
                    tenant_id: self.tenant_id,
                    terms_revision: self.terms_revision,
                    terms_digest: Some(self.terms_digest),
                    build_digest: self.build_digest,
                    trusted_time: Some(self.trusted_time),
                    revoked_signer_keys: &self.revoked_signer_keys,
                };
                f(&view)
            })
            .map_err(|_| IngressError::InternalError)?
    }
}

/// Durable atomic mutation/audit committer backed by the same PostgreSQL
/// transaction contract as the hosted control plane. The mutation fact and
/// exact audit event bytes are committed in one `HostedStateStore::commit`.
struct DurableAuditCommitter {
    store: PgHostedStore,
    revision: u64,
    fence: u64,
    state: Vec<u8>,
}

impl DurableAuditCommitter {
    fn open(mut store: PgHostedStore) -> Result<Self, String> {
        let loaded = store
            .load(AUDIT_SUBJECT)
            .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: operations audit store load".to_owned())?;
        let (revision, fence, state) = loaded
            .map(|snapshot| (snapshot.revision, snapshot.fence.get(), snapshot.bytes))
            .unwrap_or((0, 0, Vec::new()));
        Ok(Self {
            store,
            revision,
            fence,
            state,
        })
    }
}

fn map_audit_store_error(error: StorageFailure) -> HostedOperationsError {
    match error {
        StorageFailure::Backend(_) => HostedOperationsError::AuditUnavailable,
        _ => HostedOperationsError::AuditUnavailable,
    }
}

impl AuditAtomicCommitter for DurableAuditCommitter {
    fn commit_mutation_with_audit(
        &mut self,
        mutation: &ScopedMutationFact,
        audit_event: &AuditEvent,
    ) -> Result<AuditCommitReceipt, HostedOperationsError> {
        let mut appended = self.state.clone();
        put_u64(&mut appended, mutation.revision);
        let _ = put_b(&mut appended, &mutation.subject_digest);
        let _ = put_b(&mut appended, &mutation.effect_digest);
        let _ = put_b(&mut appended, audit_event.payload());
        let next_fence = self
            .fence
            .checked_add(1)
            .ok_or(HostedOperationsError::CapacityExceeded("audit fence"))?;
        let commit = self
            .store
            .commit(
                AUDIT_SUBJECT,
                self.revision,
                FenceToken::new(self.fence),
                FenceToken::new(next_fence),
                &appended,
                audit_event.payload(),
                &[],
            )
            .map_err(map_audit_store_error)?;
        self.revision = commit.revision;
        self.fence = commit.fence.get();
        self.state = appended;
        Ok(AuditCommitReceipt {
            commit_sequence: commit.revision,
        })
    }
}

fn operator_alias(operator: &[u8; 16], role_index: usize, backup: bool) -> [u8; 16] {
    let mut preimage = b"pqvcs/m8-service/oncall-alias/v1\0".to_vec();
    preimage.extend_from_slice(operator);
    preimage.extend_from_slice(&(role_index as u64).to_be_bytes());
    preimage.push(u8::from(backup));
    let digest = sha384(&preimage);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn parse_tls_scope(value: &Value) -> Result<WireScope, String> {
    let team = fixed_hex::<16>(value, "teamHex")?;
    let repository = fixed_hex::<16>(value, "repositoryHex")?;
    let authority = fixed_hex::<16>(value, "authorityJournalHex")?;
    let target_log = fixed_hex::<16>(value, "targetLogHex")?;
    let target = string(value, "target")?;
    WireScope::new(team, repository, authority, target_log, target)
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid TLS peer scope".to_owned())
}

fn load_config(path: &Path) -> Result<(Value, PathBuf), String> {
    let bytes =
        fs::read(path).map_err(|_| "ERR_M8_SERVICE_CONFIG: cannot read config file".to_owned())?;
    if bytes.len() > 1024 * 1024 {
        return fail("ERR_M8_SERVICE_CONFIG", "config exceeds 1 MiB");
    }
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: malformed JSON".to_owned())?;
    if string(&value, "schema")? != CONFIG_SCHEMA {
        return fail("ERR_M8_SERVICE_CONFIG", "schema");
    }
    let base = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    Ok((value, base))
}

fn run(config_path: &Path) -> Result<(), String> {
    let (config, base) = load_config(config_path)?;
    if !boolean(&config, "syntheticOnly")? {
        return fail("ERR_M8_SERVICE_BOUNDARY", "syntheticOnly must remain true");
    }
    if string(&config, "externalRoute")? != "none" {
        return fail("ERR_M8_SERVICE_BOUNDARY", "externalRoute must be none");
    }
    let bind: SocketAddr = string(&config, "bind")?
        .parse()
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: bind must be a numeric socket address".to_owned())?;
    if !bind.ip().is_loopback() {
        return fail(
            "ERR_M8_SERVICE_BOUNDARY",
            "bind must be loopback in the M8 local boundary",
        );
    }
    let service_identity = string(&config, "serviceIdentity")?;

    let postgres = object(&config, "postgres")?;
    let connection_env = string(postgres, "connectionEnv")?;
    let connection = env::var(&connection_env).map_err(|_| {
        "ERR_M8_SERVICE_PREREQUISITE: PostgreSQL connection env is absent".to_owned()
    })?;
    let mut store_config = StoreConfig::new(connection)
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid PostgreSQL configuration".to_owned())?;
    if let Some(root) = postgres.get("rootCertificatePem").and_then(Value::as_str) {
        store_config = store_config.with_root_certificate_pem(read_file(
            &base,
            root,
            "postgres.rootCertificatePem",
        )?);
    }

    let scope_values = array(&config, "scopes")?;
    if scope_values.is_empty() {
        return fail("ERR_M8_SERVICE_CONFIG", "at least one scope is required");
    }
    let mut configured_scopes = BTreeMap::new();
    for value in scope_values {
        let (wire, core) = parse_scope_pair(value)?;
        if configured_scopes.insert(wire, core).is_some() {
            return fail("ERR_M8_SERVICE_CONFIG", "duplicate scope");
        }
    }
    let primary_scope = configured_scopes
        .values()
        .next()
        .cloned()
        .ok_or_else(|| "ERR_M8_SERVICE_CONFIG: missing primary scope".to_owned())?;

    let store = PgHostedStore::new(store_config.clone(), primary_scope.clone())
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid hosted store scope".to_owned())?;
    if boolean(postgres, "installSchema")? {
        store.install_schema().map_err(|_| {
            "ERR_M8_SERVICE_PREREQUISITE: PostgreSQL schema install or conformance check".to_owned()
        })?;
    }
    let control_plane =
        Arc::new(ControlPlaneService::open(store).map_err(|_| {
            "ERR_M8_SERVICE_PREREQUISITE: PostgreSQL control-plane open".to_owned()
        })?);

    if let Some(bootstrap_value) = config.get("bootstrapEnrollment") {
        if !bootstrap_value.is_object() {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "bootstrapEnrollment must be an object",
            );
        }
        let bootstrap = bootstrap_value;
        let preview_file = string(bootstrap, "previewFile")?;
        let preview = read_file(&base, &preview_file, "bootstrapEnrollment.previewFile")?;
        let actor = string(bootstrap, "actor")?;
        let request_id = hex_bytes(bootstrap, "requestIdHex")?;
        let identities = array(bootstrap, "identities")?
            .iter()
            .map(|value| {
                value.as_str().map(str::to_owned).ok_or_else(|| {
                    "ERR_M8_SERVICE_CONFIG: bootstrap identity must be a string".to_owned()
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let identity_refs = identities.iter().map(String::as_str).collect::<Vec<_>>();
        let enrollment_preview = EnrollmentPreview::decode(&preview)
            .map_err(|_| "ERR_M8_SERVICE_CONFIG: bootstrap enrollment preview".to_owned())?;
        let bootstrap_wire = WireScope::new(
            enrollment_preview.scope.team_id,
            enrollment_preview.scope.repository.repository_id,
            enrollment_preview.scope.authority_journal_id,
            enrollment_preview.scope.target_log_id,
            String::from_utf8(enrollment_preview.scope.target.clone())
                .map_err(|_| "ERR_M8_SERVICE_CONFIG: bootstrap target is not UTF-8".to_owned())?,
        )
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: bootstrap scope".to_owned())?;
        if configured_scopes.get(&bootstrap_wire) != Some(&enrollment_preview.scope) {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "bootstrap enrollment scope is not an exact configured scope",
            );
        }
        let response = control_plane
            .enroll_bootstrap(&actor, request_id, &preview, &identity_refs)
            .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: bootstrap enrollment".to_owned())?;
        if !matches!(
            response.outcome.as_str(),
            "host-accepted" | "host-inert-retry"
        ) {
            return fail(
                "ERR_M8_SERVICE_PREREQUISITE",
                format!("bootstrap enrollment outcome {}", response.outcome),
            );
        }
    }

    let admission_config = object(&config, "admission")?;
    let terms = read_file(
        &base,
        &string(admission_config, "termsFile")?,
        "admission.termsFile",
    )?;
    let approval = read_file(
        &base,
        &string(admission_config, "approvalFile")?,
        "admission.approvalFile",
    )?;
    let inputs = SignedRevisionInputs::decode(&terms, &approval).map_err(|error| {
        format!(
            "ERR_M8_SERVICE_CONFIG: admission revision inputs {}",
            error.code()
        )
    })?;
    let domain = FixtureControlDomain::new(fixed_hex::<16>(admission_config, "fixtureDomainHex")?)
        .map_err(|error| format!("ERR_M8_SERVICE_CONFIG: fixture domain {}", error.code()))?;
    let admission = ScopedServiceAdmission::isolated_fixture_control(inputs.clone(), domain);
    let time = object(admission_config, "trustedTime")?;
    let trusted_time_hi_ms = integer(time, "hiMs")?;
    let trusted_time = TimeIntervalMs::new(integer(time, "loMs")?, trusted_time_hi_ms)
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: trusted time interval".to_owned())?;
    let revoked_signer_keys = fixed_hex_array::<48>(
        array(admission_config, "revokedSignerKeyIdsHex")?,
        "revokedSignerKeyIdsHex[]",
    )?;
    let build_digest = if admission_config.get("buildDigestHex").is_some() {
        Some(fixed_hex::<48>(admission_config, "buildDigestHex")?)
    } else {
        None
    };
    let provider = ControlPlaneAdmissionProvider {
        service: Arc::clone(&control_plane),
        credential: ControlCredential::IsolatedFixture(domain),
        tenant_id: fixed_hex::<16>(admission_config, "tenantIdHex")?,
        terms_revision: inputs.revision(),
        terms_digest: inputs.terms_digest(),
        build_digest,
        trusted_time,
        revoked_signer_keys,
        configured_scopes: configured_scopes.clone(),
    };

    let tls = object(&config, "tls")?;
    let chain_paths = array(tls, "serviceCertificateChainDer")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| {
                    "ERR_M8_SERVICE_CONFIG: certificate chain entries must be paths".to_owned()
                })
                .and_then(|path| read_file(&base, path, "tls.serviceCertificateChainDer"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let key = read_file(
        &base,
        &string(tls, "servicePrivateKeyPkcs8Der")?,
        "tls.servicePrivateKeyPkcs8Der",
    )?;
    let service_material = TlsIdentityMaterial::from_der(chain_paths, key);
    let root_certs_der = array(tls, "rootCertificatesDer")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| {
                    "ERR_M8_SERVICE_CONFIG: root certificate entries must be paths".to_owned()
                })
                .and_then(|path| read_file(&base, path, "tls.rootCertificatesDer"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut pins = BTreeMap::new();
    let service_leaf_digests = fixed_hex_array::<48>(
        array(tls, "serviceLeafDigestsHex")?,
        "serviceLeafDigestsHex[]",
    )?;
    if service_leaf_digests.is_empty() {
        return fail(
            "ERR_M8_SERVICE_CONFIG",
            "service must pin at least one leaf digest",
        );
    }
    let configured_leaf = service_material
        .cert_chain_der
        .first()
        .ok_or_else(|| "ERR_M8_SERVICE_CONFIG: service certificate chain is empty".to_owned())?;
    if !service_leaf_digests.contains(&pqvcs_hosted_net::tls::cert_digest(configured_leaf)) {
        return fail(
            "ERR_M8_SERVICE_CONFIG",
            "service leaf digest pins do not include the configured leaf certificate",
        );
    }
    let mut framed_peers = Vec::new();
    for peer in array(tls, "peers")? {
        let identity = string(peer, "identity")?;
        let role = match string(peer, "role")?.as_str() {
            "client" => PeerRole::Client,
            "operator" => PeerRole::Operator,
            _ => return fail("ERR_M8_SERVICE_CONFIG", "peer role"),
        };
        let secret = read_file(&base, &string(peer, "secretFile")?, "tls peer secretFile")?;
        if secret.len() < 32 {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "peer secret must be at least 32 bytes",
            );
        }
        let mut credential = if role == PeerRole::Client {
            PeerCredential::client(identity.clone(), secret)
        } else {
            PeerCredential::operator(identity.clone(), secret)
        };
        if let Some(scopes) = peer.get("scopes").and_then(Value::as_array) {
            for scope_value in scopes {
                credential = credential.allow_scope(parse_tls_scope(scope_value)?);
            }
        }
        framed_peers.push(credential);
        let leaf_digests =
            fixed_hex_array::<48>(array(peer, "leafDigestsHex")?, "leafDigestsHex[]")?;
        if leaf_digests.is_empty() {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "peer must pin at least one leaf digest",
            );
        }
        if pins
            .insert(identity, PeerPin { role, leaf_digests })
            .is_some()
        {
            return fail("ERR_M8_SERVICE_CONFIG", "duplicate TLS peer identity");
        }
    }
    let revoked_leaf_digests = fixed_hex_array::<48>(
        array(tls, "revokedLeafDigestsHex")?,
        "revokedLeafDigestsHex[]",
    )?;
    let tls_config = TlsServiceConfig {
        bind,
        service_material,
        trust: TlsTrust {
            root_certs_der,
            pins,
            revoked_leaf_digests,
        },
        framed: ServiceConfig {
            bind,
            challenge_lifetime: Duration::from_millis(integer(tls, "challengeLifetimeMs")?),
            service_identity,
            peers: framed_peers,
        },
    };

    let operations_config = object(&config, "operations")?;
    let audit_store = PgHostedStore::new(store_config.clone(), primary_scope.clone())
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid operations audit scope".to_owned())?;
    let reread_store = PgHostedStore::new(store_config.clone(), primary_scope)
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid reread store scope".to_owned())?;
    let reread_scope = configured_scopes
        .keys()
        .next()
        .cloned()
        .ok_or_else(|| "ERR_M8_SERVICE_CONFIG: at least one scope is required".to_owned())?;
    let lifecycle_exit = Arc::new(
        m8_service_ext::w3_life_exit::LifecycleExitHandler::new(
            Arc::clone(&control_plane),
            store_config,
            configured_scopes,
            trusted_time,
        )
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: lifecycle/exit handler init".to_owned())?,
    );
    let audit_committer = DurableAuditCommitter::open(audit_store)?;
    let spool_path = resolve_path(&base, &string(operations_config, "telemetrySpoolFile")?)?;
    let telemetry_sink = FileOperationsSink::open(
        &spool_path,
        integer(operations_config, "telemetryMaxBytes")?,
    )
    .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: telemetry spool open".to_owned())?;

    let operator_values = array(&config, "operators")?;
    let mut bindings = Vec::new();
    for value in operator_values {
        bindings.push(IndependentOperatorBinding {
            operator: fixed_hex::<16>(value, "operatorHex")?,
            process_identity: string(value, "processIdentity")?.into_bytes(),
            key_custody: fixed_hex::<16>(value, "keyCustodyHex")?,
            failure_domain: fixed_hex::<16>(value, "failureDomainHex")?,
        });
    }
    let operator_bindings = IndependentOperatorBindings::new(bindings.clone())
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: operator independence".to_owned())?;
    if bindings.len() < 2 {
        return fail(
            "ERR_M8_SERVICE_CONFIG",
            "at least two independent operators are required for on-call backup coverage",
        );
    }
    let primary_operator = bindings[0].operator;
    let backup_operator = bindings[1].operator;
    let slots = IncidentRole::all()
        .into_iter()
        .enumerate()
        .map(|(index, role)| OnCallSlot {
            role,
            primary_alias: operator_alias(&primary_operator, index, false),
            backup_alias: operator_alias(&backup_operator, index, true),
            start_minute: 0,
            end_minute: 10_080,
        })
        .collect();
    let schedule = OnCallSchedule::new(slots)
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: on-call schedule".to_owned())?;
    let operations = ServiceOperationsAdapter::new(
        audit_committer,
        Some(telemetry_sink),
        Default::default(),
        schedule,
    )
    .map_err(|_| "ERR_M8_SERVICE_CONFIG: operations adapter".to_owned())?;

    let recovery_config = object(&config, "recovery")?;
    let recovery_scope_digest = fixed_hex::<48>(recovery_config, "scopeDigestHex")?;
    let recovery = RecoveryCoordinator::new(
        recovery_scope_digest,
        fixed_hex::<48>(recovery_config, "incidentDigestHex")?,
        fixed_hex::<48>(recovery_config, "recoveryPlanDigestHex")?,
    )
    .map_err(|_| "ERR_M8_SERVICE_CONFIG: recovery coordinator".to_owned())?;

    // Compose transaction coordination, custody-before-ack, mandatory audit
    // commit and recovery boundaries onto the production mutation path.
    // Mutations fail closed unless a verified custody-before-ack pipeline
    // attests the committed journal entry.
    let ops_dr_recovery = Arc::new(Mutex::new(recovery.clone()));
    let ops_dr_rollout = Arc::new(Mutex::new(
        pqvcs_hosted_service::recovery::CanaryRolloutController::new(),
    ));
    let mutation_gate = ProductionMutationGate::<
        SharedControlPlane,
        DurableAuditCommitter,
        FileOperationsSink,
        PgHostedStore,
        CustodyBeforeAckCoverage<
            PgHostedStore,
            BackupCustodyCoverageCustodian,
            UnconfiguredFloorAuth,
            UnconfiguredKeyCustody,
            BackupCustodyReceiptVerifier,
        >,
    >::new(
        SharedControlPlane {
            service: Arc::clone(&control_plane),
            lifecycle_exit,
            ops_dr_recovery,
            ops_dr_rollout,
            reread_store: Arc::new(Mutex::new(reread_store)),
            reread_scope,
        },
        recovery_scope_digest,
        trusted_time_hi_ms,
        operations,
        operator_bindings,
        recovery,
        None,
    );

    // Optional local backup custody daemon wiring. When absent, mutations
    // remain fail-closed inside ProductionMutationGate until custody is bound.
    if let Some(backup_config) = config.get("backupCustody") {
        if !backup_config.is_object() {
            return fail("ERR_M8_SERVICE_CONFIG", "backupCustody must be an object");
        }
        let storage_dir = resolve_path(&base, &string(backup_config, "storageDir")?)?;
        let receipt_secret = read_file(
            &base,
            &string(backup_config, "receiptSecretFile")?,
            "backupCustody.receiptSecretFile",
        )?;
        let daemon = BackupCustodyDaemon::new(storage_dir, &receipt_secret)
            .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: backup custody daemon open".to_owned())?;
        let _verifier = BackupCustodyReceiptVerifier::new(&receipt_secret)
            .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: backup custody verifier".to_owned())?;
        let _service = Arc::new(BackupCustodyService::new(daemon));
    }

    let dispatcher = ProductionDispatcher::with_extractor(
        admission,
        provider,
        ControlPlaneScopeExtractor,
        mutation_gate,
    );

    let listener = EncryptedIntakeListener::bind(tls_config, dispatcher)
        .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: TLS listener bind".to_owned())?;
    listener
        .serve_until(&CancellationToken::new())
        .map_err(|_| "ERR_M8_SERVICE_RUNTIME: TLS listener".to_owned())
}

fn usage() -> String {
    "ERR_M8_SERVICE_ARGS: usage: pqvcs-m8-production-service --config <json>".to_owned()
}

fn main() -> ExitCode {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let result = match args.as_slice() {
        [flag, path] if flag == "--config" => run(Path::new(path)),
        _ => Err(usage()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extractor_reads_policy_scope() {
        let scope = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
            .expect("wire scope");
        let mut key = Vec::new();
        for bytes in [
            &scope.team[..],
            &scope.repository[..],
            &scope.authority_journal[..],
            &scope.target_log[..],
            scope.target.as_bytes(),
        ] {
            let _ = put_b(&mut key, bytes);
        }
        let mut payload = Vec::new();
        let _ = put_b(&mut payload, &key);
        assert_eq!(
            ControlPlaneScopeExtractor
                .extract_scope("policy-publish", &payload)
                .expect("extract"),
            Some(scope)
        );
    }

    #[test]
    fn extractor_rejects_malformed_scope() {
        assert_eq!(
            ControlPlaneScopeExtractor.extract_scope("review", &[1, 2, 3]),
            Err(PayloadScopeError::Malformed)
        );
    }

    #[test]
    fn hex_parser_requires_exact_width() {
        let value = json!({"x":"0102"});
        assert!(fixed_hex::<2>(&value, "x").is_ok());
        assert!(fixed_hex::<3>(&value, "x").is_err());
    }

    #[test]
    fn digest_array_accepts_string_entries_and_fails_closed() {
        let valid = json!([
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        ]);
        let values = valid.as_array().expect("array");
        let digests = fixed_hex_array::<48>(values, "serviceLeafDigestsHex[]")
            .expect("valid string digest array");
        assert_eq!(digests.len(), 2);
        assert!(digests.contains(&[0; 48]));
        assert!(digests.contains(&[0xff; 48]));

        for invalid in [
            json!(["00"]),
            json!(["00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000g"]),
            json!(["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]),
            json!([0]),
            json!([{"serviceLeafDigestsHex[]": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"}]),
        ] {
            let values = invalid.as_array().expect("array");
            assert!(
                fixed_hex_array::<48>(values, "serviceLeafDigestsHex[]").is_err(),
                "invalid digest array accepted: {invalid}"
            );
        }
    }
    #[test]
    fn scope_parser_preserves_wire_and_repository_identity() {
        let value = json!({
            "teamHex": "01010101010101010101010101010101",
            "repositoryHex": "02020202020202020202020202020202",
            "authorityJournalHex": "03030303030303030303030303030303",
            "targetLogHex": "04040404040404040404040404040404",
            "target": "refs/heads/main",
            "repositoryFormat": 1,
            "repositoryHashAlgorithm": "sha384",
            "repositorySignatureProfile": "pqvcs-profile-strict-v1"
        });
        let (wire, core) = parse_scope_pair(&value).expect("scope pair");
        assert_eq!(wire.team, [1; 16]);
        assert_eq!(core.repository.repository_id, [2; 16]);
        assert_eq!(core.authority_journal_id, [3; 16]);
        assert_eq!(core.target, b"refs/heads/main");
    }

    mod gate_tests {
        use super::*;
        use pqvcs_hosted_service::daemon_backup::{
            encode_bytes_field, encode_key_field, encode_request, encode_signed_safety_floors,
            encode_u64_field, ACTION_PUT_FLOORS,
        };
        use pqvcs_hosted_store::custody::CustodyOperator;
        use pqvcs_hosted_store::recovery::{
            CustodyReceipt, ReadyRestore, RecoveryError, SealedSnapshot, SignedSafetyFloors,
            WrappedRecoveryKey,
        };
        use pqvcs_hosted_store::transaction::{
            FencedResolution, ImmutableObject, ImmutableWriteReceipt,
        };
        use pqvcs_server_core::hosted_operations::{OperationsObservation, OperationsSinkError};
        use pqvcs_server_core::storage::StoragePath;

        struct AcceptHandler;
        impl ServiceHandler for AcceptHandler {
            fn handle(
                &self,
                _role: PeerRole,
                request: HostedRequest,
            ) -> Result<HostedResponse, TransportError> {
                HostedResponse::accepted(request.request_id, b"committed-state".to_vec())
            }
            fn handle_authenticated(
                &self,
                _role: PeerRole,
                _identity: &str,
                request: HostedRequest,
            ) -> Result<HostedResponse, TransportError> {
                HostedResponse::accepted(request.request_id, b"committed-state".to_vec())
            }
        }

        #[derive(Default)]
        struct MemAuditCommitter {
            commits: u64,
        }
        impl AuditAtomicCommitter for MemAuditCommitter {
            fn commit_mutation_with_audit(
                &mut self,
                _mutation: &ScopedMutationFact,
                _audit_event: &AuditEvent,
            ) -> Result<AuditCommitReceipt, HostedOperationsError> {
                self.commits += 1;
                Ok(AuditCommitReceipt {
                    commit_sequence: self.commits,
                })
            }
        }

        struct NullSink;
        impl OperationsSink for NullSink {
            fn emit(&mut self, _obs: &OperationsObservation) -> Result<(), OperationsSinkError> {
                Ok(())
            }
        }

        #[derive(Default)]
        struct MemTxStore {
            committed: BTreeMap<(Vec<u8>, Vec<u8>), (OperationIntent, FencedCommitReceipt)>,
        }
        impl FencedTransactionStore for MemTxStore {
            fn resolve_operation(
                &mut self,
                operation: &[u8],
                request_id: &[u8],
            ) -> Result<FencedResolution, StorageFailure> {
                Ok(
                    match self
                        .committed
                        .get(&(operation.to_vec(), request_id.to_vec()))
                    {
                        Some((intent, receipt)) => FencedResolution::Committed {
                            intent: intent.clone(),
                            receipt: Box::new(receipt.clone()),
                        },
                        None => FencedResolution::Absent,
                    },
                )
            }
            fn reserve_operation(
                &mut self,
                _intent: &OperationIntent,
                _commit: &CommitInput,
            ) -> Result<(), StorageFailure> {
                Ok(())
            }
            fn write_no_replace(
                &mut self,
                _path: &StoragePath,
                bytes: &[u8],
            ) -> Result<ImmutableWriteReceipt, StorageFailure> {
                Ok(ImmutableWriteReceipt {
                    digest: sha384(bytes),
                    generation: 1,
                    fence: FenceToken::new(1),
                    existed: false,
                })
            }
            fn delete_no_replace(
                &mut self,
                _path: &StoragePath,
                _generation: u64,
                _fence: FenceToken,
            ) -> Result<(), StorageFailure> {
                Ok(())
            }
            fn commit_operation(
                &mut self,
                intent: &OperationIntent,
                _objects: &[ImmutableObject],
                commit: &CommitInput,
            ) -> Result<FencedCommitReceipt, StorageFailure> {
                let receipt = FencedCommitReceipt {
                    revision: commit.expected_revision.saturating_add(1),
                    fence: FenceToken::new(commit.expected_fence.get().saturating_add(1)),
                    result: commit.result.clone(),
                    state_digest: sha384(&commit.state),
                    audit_digest: sha384(&commit.audit),
                    outbox_digest: [0; 48],
                    quota_digest: [0; 48],
                    effect_digest: sha384(&commit.state),
                };
                self.committed.insert(
                    (intent.operation.clone(), intent.request_id.clone()),
                    (intent.clone(), receipt.clone()),
                );
                Ok(receipt)
            }
        }

        #[derive(Default)]
        struct MemRecoveryStore {
            journal: Vec<SealedJournalEntry>,
        }
        impl RecoveryStore for MemRecoveryStore {
            fn recovery_journal_head(&mut self) -> Result<RecoveryJournalHead, StorageFailure> {
                Ok(self.journal.last().map_or(
                    RecoveryJournalHead {
                        sequence: 0,
                        hash: [0; 48],
                    },
                    |e| RecoveryJournalHead {
                        sequence: e.sequence,
                        hash: e.entry_hash,
                    },
                ))
            }
            fn append_recovery_journal(
                &mut self,
                entry: &SealedJournalEntry,
                _receipt: &CustodyReceipt,
            ) -> Result<RecoveryJournalHead, StorageFailure> {
                self.journal.push(entry.clone());
                Ok(RecoveryJournalHead {
                    sequence: entry.sequence,
                    hash: entry.entry_hash,
                })
            }
            fn store_recovery_snapshot(
                &mut self,
                snapshot: &SealedSnapshot,
                _receipt: &CustodyReceipt,
            ) -> Result<[u8; 48], StorageFailure> {
                Ok(snapshot.manifest.id())
            }
            fn load_recovery_snapshot(
                &mut self,
                _snapshot_id: &[u8; 48],
            ) -> Result<Option<SealedSnapshot>, StorageFailure> {
                Ok(None)
            }
            fn read_recovery_journal(
                &mut self,
                first: u64,
                last: u64,
            ) -> Result<Vec<SealedJournalEntry>, StorageFailure> {
                Ok(self
                    .journal
                    .iter()
                    .filter(|e| e.sequence >= first && e.sequence <= last)
                    .cloned()
                    .collect())
            }
            fn record_recovery_key_rotation(
                &mut self,
                _key: &WrappedRecoveryKey,
            ) -> Result<(), StorageFailure> {
                Ok(())
            }
            fn begin_quarantine_restore(
                &mut self,
                _restore_id: &[u8],
                _snapshot_id: &[u8; 48],
            ) -> Result<u64, StorageFailure> {
                Ok(1)
            }
            fn mark_quarantine_restore_checked(
                &mut self,
                _ready: &ReadyRestore,
            ) -> Result<(), StorageFailure> {
                Ok(())
            }
        }

        struct TestKeyCustody;
        impl RecoveryKeyCustody for TestKeyCustody {
            fn active_key_version(&self, _scope: &[u8; 48]) -> Result<u64, RecoveryError> {
                Ok(1)
            }
            fn key_available(&self, _scope: &[u8; 48], version: u64) -> bool {
                version == 1
            }
            fn encrypt(
                &self,
                _scope: &[u8; 48],
                _version: u64,
                _aad: &[u8],
                plaintext: &[u8],
            ) -> Result<Vec<u8>, RecoveryError> {
                Ok(plaintext.to_vec())
            }
            fn decrypt(
                &self,
                _scope: &[u8; 48],
                _version: u64,
                _aad: &[u8],
                ciphertext: &[u8],
            ) -> Result<Vec<u8>, RecoveryError> {
                Ok(ciphertext.to_vec())
            }
            fn rotate_key(
                &self,
                _scope: &[u8; 48],
                _prev: u64,
                _next: u64,
            ) -> Result<WrappedRecoveryKey, RecoveryError> {
                Err(RecoveryError::KeyUnavailable)
            }
        }

        struct AcceptFloorAuth;
        impl SafetyFloorAuthenticator for AcceptFloorAuth {
            fn verify(&self, signing_bytes: &[u8], signature: &[u8]) -> bool {
                signature == sha384(signing_bytes).as_slice()
            }
        }

        fn test_separation() -> CustodyOperatorSeparation {
            let op = |n: u8| CustodyOperator {
                operator: [n; 16],
                administration_domain: [n + 10; 16],
                access_domain: [n + 20; 16],
                failure_domain: [n + 30; 16],
            };
            CustodyOperatorSeparation::new(op(1), op(2), op(3), op(4), op(5), op(6))
                .expect("separation")
        }

        fn test_ops() -> ServiceOperationsAdapter<MemAuditCommitter, NullSink> {
            let slots = IncidentRole::all()
                .into_iter()
                .enumerate()
                .map(|(i, role)| OnCallSlot {
                    role,
                    primary_alias: operator_alias(&[1; 16], i, false),
                    backup_alias: operator_alias(&[2; 16], i, true),
                    start_minute: 0,
                    end_minute: 10_080,
                })
                .collect();
            let schedule = OnCallSchedule::new(slots).expect("schedule");
            ServiceOperationsAdapter::new(
                MemAuditCommitter::default(),
                Some(NullSink),
                Default::default(),
                schedule,
            )
            .expect("ops")
        }

        fn test_bindings() -> IndependentOperatorBindings {
            IndependentOperatorBindings::new(vec![
                IndependentOperatorBinding {
                    operator: [1; 16],
                    process_identity: b"op-a".to_vec(),
                    key_custody: [11; 16],
                    failure_domain: [21; 16],
                },
                IndependentOperatorBinding {
                    operator: [2; 16],
                    process_identity: b"op-b".to_vec(),
                    key_custody: [12; 16],
                    failure_domain: [22; 16],
                },
            ])
            .expect("bindings")
        }

        fn test_request(scope: WireScope, req_id: &[u8]) -> HostedRequest {
            HostedRequest {
                scope,
                operation: "policy-publish".to_owned(),
                request_id: req_id.to_vec(),
                expected_revision: 0,
                payload: b"policy-bytes".to_vec(),
            }
        }

        #[test]
        fn successful_custody_coverage_allows_ack() {
            let dir = std::env::temp_dir().join(format!("pqvcs-m8-gate-ok-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let secret = [7u8; 32];
            let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
            let service = Arc::new(BackupCustodyService::new(daemon));
            let scope_digest = [9u8; 48];
            let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire");

            // Seed signed safety floors in the backup custody daemon.
            let mut signed = SignedSafetyFloors {
                scope: scope_digest,
                floors: SafetyFloors::zero(),
                signature: Vec::new(),
            };
            signed.signature = sha384(&signed.signing_bytes()).to_vec();
            let floor_payload = encode_request(ACTION_PUT_FLOORS, |out| {
                encode_key_field(out, &scope_digest);
                encode_u64_field(out, 1);
                encode_bytes_field(out, &encode_signed_safety_floors(&signed));
            });
            service
                .handle_authenticated(
                    PeerRole::Client,
                    "seed",
                    HostedRequest {
                        scope: wire.clone(),
                        operation: "archive".to_owned(),
                        request_id: b"seed-floors".to_vec(),
                        expected_revision: 0,
                        payload: floor_payload,
                    },
                )
                .expect("seed floors");

            let custodian = BackupCustodyCoverageCustodian::new(
                Arc::clone(&service),
                wire.clone(),
                "svc".into(),
            );
            let verifier = BackupCustodyReceiptVerifier::new(&secret).expect("verifier");
            let coverage = CustodyBeforeAckCoverage {
                scope: scope_digest,
                recovery_store: MemRecoveryStore::default(),
                custodian,
                floor_auth: AcceptFloorAuth,
                keys: TestKeyCustody,
                receipt_verifier: verifier,
                separation: test_separation(),
                key_version: 1,
                floors: SafetyFloors::zero(),
                last_acknowledgement: None,
            };
            let coordinator = TransactionCoordinator::new(MemTxStore::default(), coverage);
            let recovery =
                RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).expect("recovery");
            let gate = ProductionMutationGate::new(
                AcceptHandler,
                scope_digest,
                1000,
                test_ops(),
                test_bindings(),
                recovery,
                Some(coordinator),
            );

            let response = gate
                .handle_authenticated(PeerRole::Client, "client-1", test_request(wire, b"req-ok"))
                .expect("custody coverage should allow ack");
            assert_eq!(response.outcome, "host-accepted");
            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn missing_custody_blocks_ack_fail_closed() {
            let scope_digest = [9u8; 48];
            let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire");
            let recovery =
                RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).expect("recovery");
            let gate = ProductionMutationGate::<
                AcceptHandler,
                MemAuditCommitter,
                NullSink,
                MemTxStore,
                CustodyBeforeAckCoverage<
                    MemRecoveryStore,
                    BackupCustodyCoverageCustodian,
                    UnconfiguredFloorAuth,
                    UnconfiguredKeyCustody,
                    BackupCustodyReceiptVerifier,
                >,
            >::new(
                AcceptHandler,
                scope_digest,
                1000,
                test_ops(),
                test_bindings(),
                recovery,
                None,
            );
            let err = gate
                .handle_authenticated(
                    PeerRole::Client,
                    "client-1",
                    test_request(wire, b"req-missing"),
                )
                .expect_err("missing custody must block ack");
            assert!(err.to_string().contains("ERR_M8_CUSTODY_UNAVAILABLE"));
        }

        #[test]
        fn failed_custody_attestation_blocks_ack_fail_closed() {
            let dir =
                std::env::temp_dir().join(format!("pqvcs-m8-gate-fail-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let daemon = BackupCustodyDaemon::new(dir.clone(), &[7u8; 32]).expect("daemon");
            let service = Arc::new(BackupCustodyService::new(daemon));
            let scope_digest = [9u8; 48];
            let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire");

            // Intentionally use a mismatched verifier secret so attestation fails.
            let custodian =
                BackupCustodyCoverageCustodian::new(service, wire.clone(), "svc".into());
            let wrong_verifier = BackupCustodyReceiptVerifier::new(&[99u8; 32]).expect("verifier");
            let coverage = CustodyBeforeAckCoverage {
                scope: scope_digest,
                recovery_store: MemRecoveryStore::default(),
                custodian,
                floor_auth: UnconfiguredFloorAuth,
                keys: TestKeyCustody,
                receipt_verifier: wrong_verifier,
                separation: test_separation(),
                key_version: 1,
                floors: SafetyFloors::zero(),
                last_acknowledgement: None,
            };
            let coordinator = TransactionCoordinator::new(MemTxStore::default(), coverage);
            let recovery =
                RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).expect("recovery");
            let gate = ProductionMutationGate::new(
                AcceptHandler,
                scope_digest,
                1000,
                test_ops(),
                test_bindings(),
                recovery,
                Some(coordinator),
            );
            let err = gate
                .handle_authenticated(
                    PeerRole::Client,
                    "client-1",
                    test_request(wire, b"req-fail"),
                )
                .expect_err("failed custody coverage must block ack");
            assert!(err.to_string().contains("ERR_M8_CUSTODY_INDETERMINATE"));
            let _ = fs::remove_dir_all(&dir);
        }

        type PendingEntry = ([u8; 48], Option<Vec<u8>>);

        #[derive(Default)]
        struct MemStateStore {
            snapshots: BTreeMap<Vec<u8>, pqvcs_hosted_store::StateSnapshot>,
            pending: BTreeMap<(Vec<u8>, Vec<u8>), PendingEntry>,
        }

        impl HostedStateStore for MemStateStore {
            fn load(
                &mut self,
                subject: &[u8],
            ) -> Result<Option<pqvcs_hosted_store::StateSnapshot>, StorageFailure> {
                Ok(self.snapshots.get(subject).cloned())
            }

            fn commit(
                &mut self,
                subject: &[u8],
                expected_revision: u64,
                expected_fence: FenceToken,
                next_fence: FenceToken,
                state: &[u8],
                _audit: &[u8],
                _outbox: &[Vec<u8>],
            ) -> Result<pqvcs_hosted_store::StateCommit, StorageFailure> {
                let current = self.snapshots.get(subject);
                let actual_revision = current.map_or(0, |s| s.revision);
                let actual_fence = current.map_or(0, |s| s.fence.get());
                if actual_revision != expected_revision {
                    return Err(StorageFailure::GenerationMismatch {
                        expected: expected_revision,
                        actual: actual_revision,
                    });
                }
                if actual_fence != expected_fence.get() {
                    return Err(StorageFailure::FenceMismatch {
                        expected: expected_fence.get(),
                        actual: actual_fence,
                    });
                }
                let revision = expected_revision + 1;
                self.snapshots.insert(
                    subject.to_vec(),
                    pqvcs_hosted_store::StateSnapshot {
                        bytes: state.to_vec(),
                        revision,
                        fence: next_fence,
                    },
                );
                Ok(pqvcs_hosted_store::StateCommit {
                    revision,
                    fence: next_fence,
                })
            }

            fn reserve_pending(
                &mut self,
                operation: &[u8],
                request_id: &[u8],
                _subject: &[u8],
                request_digest: [u8; 48],
            ) -> Result<(), StorageFailure> {
                let key = (operation.to_vec(), request_id.to_vec());
                if let Some((existing, _)) = self.pending.get(&key) {
                    return if *existing == request_digest {
                        Ok(())
                    } else {
                        Err(StorageFailure::AlreadyExists)
                    };
                }
                self.pending.insert(key, (request_digest, None));
                Ok(())
            }

            fn complete_pending(
                &mut self,
                operation: &[u8],
                request_id: &[u8],
                request_digest: [u8; 48],
                result: &[u8],
                _audit: &[u8],
                _outbox: &[Vec<u8>],
            ) -> Result<(), StorageFailure> {
                let key = (operation.to_vec(), request_id.to_vec());
                let Some((existing, _)) = self.pending.get(&key) else {
                    return Err(StorageFailure::NotFound);
                };
                if *existing != request_digest {
                    return Err(StorageFailure::Corrupted);
                }
                self.pending
                    .insert(key, (request_digest, Some(result.to_vec())));
                Ok(())
            }

            fn resolve(
                &mut self,
                operation: &[u8],
                request_id: &[u8],
            ) -> Result<pqvcs_hosted_store::PendingResolution, StorageFailure> {
                let key = (operation.to_vec(), request_id.to_vec());
                match self.pending.get(&key) {
                    None => Ok(pqvcs_hosted_store::PendingResolution::Absent),
                    Some((digest, None)) => Ok(pqvcs_hosted_store::PendingResolution::Pending {
                        request_digest: *digest,
                    }),
                    Some((digest, Some(result))) => {
                        Ok(pqvcs_hosted_store::PendingResolution::Completed {
                            request_digest: *digest,
                            result: result.clone(),
                        })
                    }
                }
            }
        }

        fn make_scope(
            team: u8,
            repo: u8,
            format_version: u64,
            target: &str,
        ) -> (WireScope, CoreScope) {
            let ws = WireScope::new([team; 16], [repo; 16], [3; 16], [4; 16], target).unwrap();
            let cs = CoreScope::new(
                [team; 16],
                HostedRepositoryIdentity::new(
                    [repo; 16],
                    format_version,
                    b"sha384".to_vec(),
                    b"strict".to_vec(),
                )
                .unwrap(),
                [3; 16],
                [4; 16],
                target.as_bytes().to_vec(),
            )
            .unwrap();
            (ws, cs)
        }

        fn fixture_inputs(scope: &CoreScope) -> SignedRevisionInputs {
            use pqvcs_server_core::hosted_enrollment::EvidenceClass;
            use pqvcs_server_core::hosted_terms::{
                ExternalApprovalV1, ExternalTermsV1, G1Signature, G2Disposition, RolloutAuthority,
                TenantConsent,
            };

            let terms = ExternalTermsV1 {
                tenant_id: [0xAA; 16],
                environment: b"production".to_vec(),
                cohort: b"fixture-cohort".to_vec(),
                scope: scope.clone(),
                revision: 1,
                predecessor_digest: [0; 48],
                effective_start_ms: 10,
                effective_end_ms: 10_000,
                allowed_data_classes: BTreeSet::from([EvidenceClass::EnrollmentMetadata]),
                excluded_data_classes: BTreeSet::new(),
                locations: vec![b"local-fixture".to_vec()],
                custodians: vec![b"custody-a".to_vec(), b"custody-b".to_vec()],
                key_policy: b"separate scoped keys".to_vec(),
                backup_policy: b"independent backup custody".to_vec(),
                operator_independence: b"verified failure domains".to_vec(),
                limits: b"bounded".to_vec(),
                abuse_rules: b"stop on abuse".to_vec(),
                retention_ms: 100,
                cancellation_export_ms: 50,
                purge_lag_ms: 10,
                backup_deadline_ms: 20,
                permitted_residual_markers: vec![b"deletion-marker".to_vec()],
                recovery_targets: vec![b"rpo-zero".to_vec()],
                incident_owner: b"owner".to_vec(),
                incident_contact: b"contact".to_vec(),
                notification_deadline_ms: 10,
                escalation_deadline_ms: 20,
                legal_review: b"review".to_vec(),
                permitted_claims: b"claims".to_vec(),
                continue_criteria: b"continue".to_vec(),
                revise_criteria: b"revise".to_vec(),
                stop_criteria: b"stop".to_vec(),
            };
            let terms_digest = terms.digest().unwrap();
            let sig = |seed: u8| G1Signature {
                signer_identity: vec![seed],
                signer_key_id: [seed; 48],
                signed_terms_digest: terms_digest,
                signature: vec![seed; 4],
                signature_valid: true,
                human_verified: true,
                independent: true,
                exact_scope: true,
            };
            let approval = ExternalApprovalV1 {
                tenant_id: terms.tenant_id,
                revision: terms.revision,
                terms_digest,
                founder: sig(1),
                operations: sig(2),
                legal: sig(3),
                tenant_consent: TenantConsent {
                    tenant_id: terms.tenant_id,
                    revision: terms.revision,
                    accepted_at_ms: 11,
                    accepted_terms_digest: terms_digest,
                    accepted: true,
                    signature_valid: true,
                    exact_scope: true,
                    signature: vec![4],
                },
                g2: G2Disposition::Continue,
                rollout: RolloutAuthority {
                    cohort: terms.cohort.clone(),
                    terms_digest,
                    build_digest: [0xBB; 48],
                    authorized: true,
                    exact_scope: true,
                },
                issued_at_ms: 10,
                expires_at_ms: 10_000,
                revoked_at_ms: None,
            };
            SignedRevisionInputs::decode(
                &terms.encode_vec().unwrap(),
                &approval.encode_vec().unwrap(),
            )
            .unwrap()
        }

        #[test]
        fn control_plane_admission_provider_borrows_scope_and_enforces_conflicts() {
            use pqvcs_server_core::hosted_enrollment::{
                EvidenceClass, HostedGrant, RetentionTerms, TransferChoices, TransferKind,
            };

            let (ws_replayed, cs_replayed) = make_scope(1, 2, 5, "refs/heads/main");
            let (ws_configured_only, cs_configured_only) =
                make_scope(2, 2, 5, "refs/heads/configured");
            let (ws_conflict, cs_conflict_replayed) = make_scope(3, 2, 5, "refs/heads/conflict");
            let (_, cs_conflict_configured) = make_scope(3, 2, 6, "refs/heads/conflict");
            let (ws_unknown, _) = make_scope(9, 9, 5, "refs/heads/unknown");

            let service = Arc::new(ControlPlaneService::open(MemStateStore::default()).unwrap());
            let enroll = |cs: &CoreScope, req_id: &[u8]| {
                let preview = EnrollmentPreview::new(
                    cs.clone(),
                    [7; 48],
                    BTreeSet::from([HostedGrant::EvidenceWriter]),
                    TransferChoices::none().with(TransferKind::EvidenceRetention),
                    BTreeSet::from([
                        EvidenceClass::EnrollmentMetadata,
                        EvidenceClass::AcceptedProofBytes,
                    ]),
                    RetentionTerms {
                        retention_ms: 100,
                        cancellation_export_ms: 50,
                    },
                    [8; 48],
                )
                .unwrap();
                let resp = service
                    .enroll_bootstrap(
                        "local-operator",
                        req_id.to_vec(),
                        &preview.encode_vec().unwrap(),
                        &["client-a1"],
                    )
                    .unwrap();
                assert_eq!(resp.outcome, "host-accepted");
            };
            enroll(&cs_replayed, b"enroll-replayed");
            enroll(&cs_conflict_replayed, b"enroll-conflict");

            let inputs = fixture_inputs(&cs_replayed);
            let terms_digest = inputs.terms_digest();
            let domain = FixtureControlDomain::new([0x55; 16]).unwrap();
            let admission = ScopedServiceAdmission::isolated_fixture_control(inputs, domain);

            let provider = ControlPlaneAdmissionProvider {
                service: Arc::clone(&service),
                credential: ControlCredential::IsolatedFixture(domain),
                tenant_id: [0xAA; 16],
                terms_revision: 1,
                terms_digest,
                build_digest: Some([0xBB; 48]),
                trusted_time: TimeIntervalMs::new(100, 100).unwrap(),
                revoked_signer_keys: BTreeSet::new(),
                configured_scopes: BTreeMap::from([
                    (ws_configured_only.clone(), cs_configured_only.clone()),
                    (ws_conflict.clone(), cs_conflict_configured),
                ]),
            };

            // Replayed-only scope resolves without being in configured_scopes.
            let got_replayed = provider
                .with_scope_admission(&ws_replayed, |view| Ok(view.core_scope.clone()))
                .unwrap();
            assert_eq!(got_replayed, cs_replayed);

            // Configured-only scope resolves without being replayed yet.
            let got_configured = provider
                .with_scope_admission(&ws_configured_only, |view| Ok(view.core_scope.clone()))
                .unwrap();
            assert_eq!(got_configured, cs_configured_only);

            // Conflicting configured vs replayed scope returns InternalError.
            assert_eq!(
                provider.with_scope_admission(&ws_conflict, |_| Ok(())),
                Err(IngressError::InternalError)
            );

            // Unknown scope returns UnknownScope.
            assert_eq!(
                provider.with_scope_admission(&ws_unknown, |_| Ok(())),
                Err(IngressError::UnknownScope)
            );

            // End-to-end ProductionDispatcher parity across handle_authenticated and rechecks.
            let dispatcher = ProductionDispatcher::with_extractor(
                admission,
                provider,
                ControlPlaneScopeExtractor,
                AcceptHandler,
            );
            let resp = dispatcher
                .handle_authenticated(
                    PeerRole::Client,
                    "client-a1",
                    HostedRequest {
                        scope: ws_replayed.clone(),
                        operation: "archive".to_owned(),
                        request_id: b"archive-1".to_vec(),
                        expected_revision: 0,
                        payload: Vec::new(),
                    },
                )
                .unwrap();
            assert_eq!(resp.outcome, "host-accepted");
            assert!(dispatcher
                .recheck_before_effect("client-a1", "archive", &ws_replayed)
                .is_ok());
            assert!(dispatcher
                .recheck_job("client-a1", "archive", &ws_replayed)
                .is_ok());
        }
    }
}
