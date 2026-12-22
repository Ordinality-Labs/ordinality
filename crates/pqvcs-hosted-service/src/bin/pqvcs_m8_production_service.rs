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

use aws_lc_rs::aead::{Aad, Nonce, RandomizedNonceKey, AES_256_GCM};
use aws_lc_rs::hmac;
use pqvcs_hosted_net::tls::{PeerPin, TlsIdentityMaterial, TlsServiceConfig, TlsTrust};
use pqvcs_hosted_net::{
    CancellationToken, HostedRequest, HostedResponse, HostedScope as WireScope, PeerCredential,
    PeerRole, ServiceConfig, ServiceHandler, TransportError,
};
use pqvcs_hosted_service::admission::{
    ControlCredential, FixtureControlDomain, PinnedApprovalKeys, ScopedServiceAdmission,
    SignedRevisionInputs,
};
use pqvcs_hosted_service::daemon_backup::{
    encode_bytes_field, encode_key_field, encode_request as encode_backup_request,
    encode_signed_safety_floors, encode_u64_field, BackupCustodyCoverageCustodian,
    BackupCustodyDaemon, BackupCustodyReceiptVerifier, BackupCustodyService, ACTION_PUT_FLOORS,
    ACTION_PUT_KEY, BACKUP_RESPONSE_TAG,
};
use pqvcs_hosted_service::ingress::{
    with_control_plane_scope_admission, ControlPlaneAdmissionContext, EncryptedIntakeListener,
    IngressContextProvider, IngressError, IngressEvaluationSnapshot, IngressEvaluationView,
    PayloadScopeError, PayloadScopeExtractor, ProductionDispatcher,
};
use pqvcs_hosted_service::operations::{FileOperationsSink, ServiceOperationsAdapter};
use pqvcs_hosted_service::operators::{IndependentOperatorBinding, IndependentOperatorBindings};
use pqvcs_hosted_service::recovery::RecoveryCoordinator;
use pqvcs_hosted_service::{
    hosted_scope_digest, ControlPlaneOperationsAudit, ControlPlaneService, ARCHIVE_STATE_SUBJECT,
};
use pqvcs_hosted_store::custody::{
    cover_journal_entry_before_ack, cover_journal_entry_before_ack_with_digest, CoverageCustodian,
    CoverageReceiptVerifier, CustodyAcknowledgement, CustodyOperator, CustodyOperatorSeparation,
    PendingCustodyAcknowledgement,
};
use pqvcs_hosted_store::recovery::{
    RecoveryKeyCustody, RecoveryStore, SafetyFloorAuthenticator, SafetyFloors, SealedJournalEntry,
    SignedSafetyFloors,
};
use pqvcs_hosted_store::transaction::{
    CommitInput, FencedCommitReceipt, FencedResolution, FencedTransactionStore, OperationIntent,
    OperationRequest, TransactionCoordinator, TransactionCoverage, TransactionDisposition,
    TransactionFailure,
};
use pqvcs_hosted_store::{HostedAuditReplay, HostedStateStore, PgHostedStore, StoreConfig};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_server_core::change_proof::sha384;
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::hosted_enrollment::{
    EnrollmentPreview, HostedRepositoryIdentity, HostedScope as CoreScope,
};
use pqvcs_server_core::hosted_incident::{IncidentRole, OnCallSchedule, OnCallSlot};
use pqvcs_server_core::hosted_operations::{
    AuditAction, AuditAtomicCommitter, AuditChain, AuditCommitReceipt, AuditEvent, AuditEventFact,
    AuditOutcome, HostedOperationsError, OperationsSink, ScopedMutationFact,
};
use pqvcs_server_core::rec_codec::{put_b, put_u64, Reader};
use pqvcs_server_core::storage::FenceToken;
use pqvcs_server_core::time::TimeIntervalMs;
use serde_json::Value;

const CONFIG_SCHEMA: &str = "pqvcs/m8-production-service-config/v1";
const AUDIT_SUBJECT: &[u8] = b"hosted-service-operations-audit";
const AUDIT_HEAD_TAG: &[u8] = b"pqvcs/hosted-service-operations-audit/v2\0";

fn audit_journal_head(entry_count: u64) -> Vec<u8> {
    let mut out = AUDIT_HEAD_TAG.to_vec();
    put_u64(&mut out, entry_count);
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
            "policy-fetch" | "policy-sync" => Ok(None),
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
        "policy-publish" => true,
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

fn control_plane_transactional_request(request: &HostedRequest) -> bool {
    match request.operation.as_str() {
        "enroll" | "policy-publish" => true,
        "review" => {
            let mut reader = Reader::new(&request.payload);
            match reader.u64() {
                Ok(op) => !matches!(op, R_GET | R_LIST),
                Err(_) => false,
            }
        }
        _ => false,
    }
}

fn audit_action_for(operation: &str) -> AuditAction {
    match operation {
        "enroll" => AuditAction::Enroll,
        "policy-publish" => AuditAction::PolicyPublish,
        "archive" => AuditAction::Archive,
        "export" => AuditAction::Export,
        "download" => AuditAction::Download,
        "cancel" => AuditAction::Lifecycle,
        "retire" => AuditAction::Retire,
        "purge" => AuditAction::Purge,
        _ => AuditAction::EvidenceWrite,
    }
}

fn audit_subject_for(operation: &str) -> &'static [u8] {
    if m8_service_ext::w3_life_exit::handles_operation(operation) {
        ARCHIVE_STATE_SUBJECT
    } else {
        MUTATION_GATE_SUBJECT
    }
}

fn actor_alias(scope_digest: &[u8; 48], identity: &str) -> [u8; 16] {
    let mut preimage = b"pqvcs/hosted-mutation-gate-actor/v1\0".to_vec();
    preimage.extend_from_slice(scope_digest);
    put_u64(&mut preimage, identity.len() as u64);
    preimage.extend_from_slice(identity.as_bytes());
    let digest = sha384(&preimage);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn mutation_gate_effect_digest(
    operation: &str,
    request_id: &[u8],
    request_digest: &[u8; 48],
    revision: u64,
) -> [u8; 48] {
    let mut preimage = b"pqvcs/hosted-mutation-gate-effect/v1\0".to_vec();
    put_u64(&mut preimage, operation.len() as u64);
    preimage.extend_from_slice(operation.as_bytes());
    put_u64(&mut preimage, request_id.len() as u64);
    preimage.extend_from_slice(request_id);
    preimage.extend_from_slice(request_digest);
    put_u64(&mut preimage, revision);
    sha384(&preimage)
}

fn decode_audit_payloads(payloads: &[Vec<u8>]) -> Result<Vec<AuditEvent>, String> {
    payloads
        .iter()
        .map(|payload| {
            AuditEvent::decode(payload)
                .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: operations audit decode".to_owned())
        })
        .collect()
}

/// Fail-closed safety-floor authenticator placeholder used when no external
/// floor pin verifier is bound in the local synthetic service config.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
struct UnconfiguredFloorAuth;

#[cfg(test)]
impl SafetyFloorAuthenticator for UnconfiguredFloorAuth {
    fn verify(&self, _signing_bytes: &[u8], _signature: &[u8]) -> bool {
        false
    }
}

/// Fail-closed key-custody placeholder used when no external KMS/HSM custody
/// port is bound in the local synthetic service config.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
struct UnconfiguredKeyCustody;

#[cfg(test)]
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

/// HMAC-authenticated safety-floor pins for the isolated synthetic custody
/// boundary. The verifier is still the established `SafetyFloorAuthenticator`
/// port; the symmetric fixture key never appears in logs or diagnostics.
struct HmacFloorAuth {
    key: hmac::Key,
}

impl HmacFloorAuth {
    fn new(secret: &[u8]) -> Result<Self, String> {
        if !(32..=256).contains(&secret.len()) {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "backupCustody.floorSecretFile must contain 32..=256 bytes",
            );
        }
        Ok(Self {
            key: hmac::Key::new(hmac::HMAC_SHA384, secret),
        })
    }

    fn sign(&self, bytes: &[u8]) -> Vec<u8> {
        hmac::sign(&self.key, bytes).as_ref().to_vec()
    }
}

impl SafetyFloorAuthenticator for HmacFloorAuth {
    fn verify(&self, signing_bytes: &[u8], signature: &[u8]) -> bool {
        hmac::verify(&self.key, signing_bytes, signature).is_ok()
    }
}

/// Scoped AES-256-GCM recovery-key custody for the synthetic local service.
/// The key bytes are loaded from operator-pinned disposable fixture material
/// and are never emitted. Unknown scopes/versions and rotation fail closed.
struct ScopedRecoveryKeyCustody {
    scope: [u8; 48],
    version: u64,
    key: [u8; 32],
}

impl ScopedRecoveryKeyCustody {
    fn new(scope: [u8; 48], version: u64, key_bytes: &[u8]) -> Result<Self, String> {
        if version == 0 {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "backupCustody.recoveryKeyVersion must be nonzero",
            );
        }
        let key: [u8; 32] = key_bytes.try_into().map_err(|_| {
            "ERR_M8_SERVICE_CONFIG: backupCustody.recoveryKeyFile must contain exactly 32 bytes"
                .to_owned()
        })?;
        Ok(Self {
            scope,
            version,
            key,
        })
    }

    fn available(&self, scope: &[u8; 48], version: u64) -> bool {
        *scope == self.scope && version == self.version
    }
}

impl RecoveryKeyCustody for ScopedRecoveryKeyCustody {
    fn active_key_version(
        &self,
        scope: &[u8; 48],
    ) -> Result<u64, pqvcs_hosted_store::recovery::RecoveryError> {
        if *scope == self.scope {
            Ok(self.version)
        } else {
            Err(pqvcs_hosted_store::recovery::RecoveryError::KeyUnavailable)
        }
    }

    fn key_available(&self, scope: &[u8; 48], version: u64) -> bool {
        self.available(scope, version)
    }

    fn encrypt(
        &self,
        scope: &[u8; 48],
        version: u64,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, pqvcs_hosted_store::recovery::RecoveryError> {
        use pqvcs_hosted_store::recovery::RecoveryError;
        if !self.available(scope, version) {
            return Err(RecoveryError::KeyUnavailable);
        }
        let key = RandomizedNonceKey::new(&AES_256_GCM, &self.key)
            .map_err(|_| RecoveryError::ProviderUnavailable)?;
        let mut in_out = plaintext.to_vec();
        let nonce = key
            .seal_in_place_append_tag(Aad::from(aad), &mut in_out)
            .map_err(|_| RecoveryError::ProviderUnavailable)?;
        let mut out = nonce.as_ref().to_vec();
        out.extend_from_slice(&in_out);
        Ok(out)
    }

    fn decrypt(
        &self,
        scope: &[u8; 48],
        version: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, pqvcs_hosted_store::recovery::RecoveryError> {
        use pqvcs_hosted_store::recovery::RecoveryError;
        if !self.available(scope, version) {
            return Err(RecoveryError::KeyUnavailable);
        }
        if ciphertext.len() <= 12 + AES_256_GCM.tag_len() {
            return Err(RecoveryError::Malformed("aead ciphertext"));
        }
        let key = RandomizedNonceKey::new(&AES_256_GCM, &self.key)
            .map_err(|_| RecoveryError::ProviderUnavailable)?;
        let nonce = Nonce::try_assume_unique_for_key(&ciphertext[..12])
            .map_err(|_| RecoveryError::Malformed("aead nonce"))?;
        let mut in_out = ciphertext[12..].to_vec();
        let opened = key
            .open_in_place(nonce, Aad::from(aad), &mut in_out)
            .map_err(|_| RecoveryError::KeyUnavailable)?;
        Ok(opened.to_vec())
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

fn load_public_key(
    base: &Path,
    path: &str,
    field: &str,
) -> Result<pqvcs_kernel::crypto::PublicKey, String> {
    let bytes = read_file(base, path, field)?;
    Ok(PublicKeyFile::decode(&bytes)
        .map_err(|_| format!("ERR_M8_SERVICE_CONFIG: {field} must be a canonical public key file"))?
        .key)
}

fn load_pinned_approval_keys(
    base: &Path,
    admission_config: &Value,
) -> Result<PinnedApprovalKeys, String> {
    let signer_paths = array(admission_config, "signerPublicKeyFiles")?;
    if signer_paths.is_empty() || signer_paths.len() > 32 {
        return fail(
            "ERR_M8_SERVICE_CONFIG",
            "admission.signerPublicKeyFiles must contain 1..=32 entries",
        );
    }
    let mut signer_keys = Vec::with_capacity(signer_paths.len());
    for value in signer_paths {
        let path = value.as_str().ok_or_else(|| {
            "ERR_M8_SERVICE_CONFIG: admission.signerPublicKeyFiles entries must be paths".to_owned()
        })?;
        signer_keys.push(load_public_key(
            base,
            path,
            "admission.signerPublicKeyFiles[]",
        )?);
    }
    let consent_key = load_public_key(
        base,
        &string(admission_config, "tenantConsentPublicKeyFile")?,
        "admission.tenantConsentPublicKeyFile",
    )?;
    Ok(PinnedApprovalKeys::new(signer_keys, consent_key))
}

fn parse_backup_response(response: &HostedResponse, expected_action: u64) -> Result<(), String> {
    if !matches!(
        response.outcome.as_str(),
        "host-accepted" | "host-inert-retry"
    ) {
        return fail(
            "ERR_M8_SERVICE_PREREQUISITE",
            format!("backup custody bootstrap outcome {}", response.outcome),
        );
    }
    let mut reader = Reader::new(&response.result);
    reader
        .tag(BACKUP_RESPONSE_TAG)
        .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: backup custody bootstrap response".to_owned())?;
    let action = reader
        .u64()
        .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: backup custody bootstrap action".to_owned())?;
    if action != expected_action {
        return fail(
            "ERR_M8_SERVICE_PREREQUISITE",
            "backup custody bootstrap action mismatch",
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn seed_backup_custody(
    service: &Arc<BackupCustodyService>,
    wire_scope: &WireScope,
    scope_digest: [u8; 48],
    key_version: u64,
    recovery_key: &[u8],
    floor_auth: &HmacFloorAuth,
    floor_revision: u64,
) -> Result<(), String> {
    if floor_revision == 0 {
        return fail(
            "ERR_M8_SERVICE_CONFIG",
            "backupCustody.floorRevision must be nonzero",
        );
    }
    let daemon_scope = pqvcs_hosted_service::ingress::canonical_scope_digest(wire_scope);
    let key_payload = encode_backup_request(ACTION_PUT_KEY, |out| {
        encode_key_field(out, &daemon_scope);
        encode_u64_field(out, key_version);
        encode_bytes_field(out, recovery_key);
    });
    let key_response = service
        .handle_authenticated(
            PeerRole::Client,
            "production-service-bootstrap",
            HostedRequest {
                scope: wire_scope.clone(),
                operation: "archive".to_owned(),
                request_id: b"backup-bootstrap-key-v1".to_vec(),
                expected_revision: 0,
                payload: key_payload,
            },
        )
        .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: backup custody key seed".to_owned())?;
    parse_backup_response(&key_response, ACTION_PUT_KEY)?;

    let mut signed = SignedSafetyFloors {
        scope: scope_digest,
        floors: SafetyFloors::zero(),
        signature: Vec::new(),
    };
    signed.signature = floor_auth.sign(&signed.signing_bytes());
    let floor_payload = encode_backup_request(ACTION_PUT_FLOORS, |out| {
        encode_key_field(out, &daemon_scope);
        encode_u64_field(out, floor_revision);
        encode_bytes_field(out, &encode_signed_safety_floors(&signed));
    });
    let floor_response = service
        .handle_authenticated(
            PeerRole::Client,
            "production-service-bootstrap",
            HostedRequest {
                scope: wire_scope.clone(),
                operation: "archive".to_owned(),
                request_id: b"backup-bootstrap-floors-v1".to_vec(),
                expected_revision: 0,
                payload: floor_payload,
            },
        )
        .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: backup custody floor seed".to_owned())?;
    parse_backup_response(&floor_response, ACTION_PUT_FLOORS)
}

fn validate_recovery_scope_key(
    recovery_scope: [u8; 48],
    store_scope_key: [u8; 48],
) -> Result<(), String> {
    if recovery_scope != store_scope_key {
        return fail(
            "ERR_M8_SERVICE_CONFIG",
            "recovery.scopeDigestHex must equal the primary hosted store scope key",
        );
    }
    Ok(())
}

fn custody_operator(value: &Value, index: usize) -> Result<CustodyOperator, String> {
    let field = |name: &str| format!("operators[{index}].{name}");
    Ok(CustodyOperator {
        operator: fixed_hex::<16>(value, &field("operatorHex"))?,
        administration_domain: fixed_hex::<16>(value, &field("administrationDomainHex"))?,
        access_domain: fixed_hex::<16>(value, &field("accessDomainHex"))?,
        failure_domain: fixed_hex::<16>(value, &field("failureDomainHex"))?,
    })
}

fn custody_separation(operator_values: &[Value]) -> Result<CustodyOperatorSeparation, String> {
    if operator_values.len() < 6 {
        return fail(
            "ERR_M8_SERVICE_CONFIG",
            "backup custody requires at least six independently configured operators",
        );
    }
    CustodyOperatorSeparation::new(
        custody_operator(&operator_values[0], 0)?,
        custody_operator(&operator_values[1], 1)?,
        custody_operator(&operator_values[2], 2)?,
        custody_operator(&operator_values[3], 3)?,
        custody_operator(&operator_values[4], 4)?,
        custody_operator(&operator_values[5], 5)?,
    )
    .map_err(|error| format!("ERR_M8_SERVICE_CONFIG: custody operator separation {error}"))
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
    last_covered_receipt: Option<FencedCommitReceipt>,
}

enum CoveredEntryLookup {
    Found {
        matched: Box<SealedJournalEntry>,
        head: Box<SealedJournalEntry>,
    },
    Absent,
    CorruptOrUnavailable,
}

fn commit_coverage_digest(commit: &FencedCommitReceipt) -> [u8; 48] {
    let mut preimage = Vec::from(b"pqvcs/m8/custody-commit-coverage/v1\0".as_slice());
    preimage.extend_from_slice(&commit.revision.to_be_bytes());
    preimage.extend_from_slice(&commit.fence.get().to_be_bytes());
    preimage.extend_from_slice(&commit.state_digest);
    preimage.extend_from_slice(&commit.audit_digest);
    preimage.extend_from_slice(&commit.outbox_digest);
    preimage.extend_from_slice(&commit.quota_digest);
    preimage.extend_from_slice(&commit.effect_digest);
    sha384(&preimage)
}

impl<R, Cu, F, K, V> CustodyBeforeAckCoverage<R, Cu, F, K, V>
where
    R: RecoveryStore,
    Cu: CoverageCustodian,
    F: SafetyFloorAuthenticator,
    K: RecoveryKeyCustody,
    V: CoverageReceiptVerifier,
{
    fn read_single_entry(
        &mut self,
        sequence: u64,
    ) -> Result<Option<SealedJournalEntry>, StorageFailure> {
        let entries = match self
            .recovery_store
            .read_recovery_journal(sequence, sequence)
        {
            Ok(entries) => entries,
            Err(StorageFailure::Corrupted) => return Ok(None),
            Err(err) => return Err(err),
        };
        let Ok([entry]): Result<[SealedJournalEntry; 1], _> = entries.try_into() else {
            return Ok(None);
        };
        if entry.sequence != sequence {
            return Ok(None);
        }
        Ok(Some(entry))
    }

    fn lookup_covered_entry(
        &mut self,
        local_head: pqvcs_hosted_store::recovery::RecoveryJournalHead,
        expected_digest: &[u8; 48],
    ) -> Result<CoveredEntryLookup, StorageFailure> {
        if local_head.sequence == 0 {
            return Ok(CoveredEntryLookup::Absent);
        }

        let lookup = self
            .recovery_store
            .lookup_recovery_journal_digest(expected_digest)?;

        if let Some(matched_seq) = lookup.matched_sequence {
            if matched_seq == 0 || matched_seq > local_head.sequence {
                return Ok(CoveredEntryLookup::CorruptOrUnavailable);
            }
            let Some(matched) = self.read_single_entry(matched_seq)? else {
                return Ok(CoveredEntryLookup::CorruptOrUnavailable);
            };
            let Ok(plaintext) = matched.open(&self.scope, &self.keys) else {
                return Ok(CoveredEntryLookup::CorruptOrUnavailable);
            };
            if plaintext.as_slice() != expected_digest.as_slice() {
                return Ok(CoveredEntryLookup::CorruptOrUnavailable);
            }
            let head = if matched_seq == local_head.sequence {
                if matched.entry_hash != local_head.hash {
                    return Ok(CoveredEntryLookup::CorruptOrUnavailable);
                }
                matched.clone()
            } else {
                let Some(head) = self.read_single_entry(local_head.sequence)? else {
                    return Ok(CoveredEntryLookup::CorruptOrUnavailable);
                };
                if head.sequence != local_head.sequence || head.entry_hash != local_head.hash {
                    return Ok(CoveredEntryLookup::CorruptOrUnavailable);
                }
                head
            };
            return Ok(CoveredEntryLookup::Found {
                matched: Box::new(matched),
                head: Box::new(head),
            });
        }

        let unindexed_end = match lookup.lowest_indexed_sequence {
            Some(1) => return Ok(CoveredEntryLookup::Absent),
            Some(0) => return Ok(CoveredEntryLookup::CorruptOrUnavailable),
            Some(min) if min > local_head.sequence => {
                return Ok(CoveredEntryLookup::CorruptOrUnavailable);
            }
            Some(min) => min - 1,
            None => local_head.sequence,
        };

        const CHUNK: u64 = 64;
        let mut end = unindexed_end;
        let mut head_entry: Option<SealedJournalEntry> = None;
        while end > 0 {
            let start = end.saturating_sub(CHUNK - 1).max(1);
            let entries = match self.recovery_store.read_recovery_journal(start, end) {
                Ok(entries) => entries,
                Err(StorageFailure::Corrupted) => {
                    return Ok(CoveredEntryLookup::CorruptOrUnavailable);
                }
                Err(err) => return Err(err),
            };
            let expected_len = usize::try_from(end - start + 1).unwrap_or(usize::MAX);
            if entries.len() != expected_len {
                return Ok(CoveredEntryLookup::CorruptOrUnavailable);
            }
            if head_entry.is_none() && end == local_head.sequence {
                let Some(last) = entries.last() else {
                    return Ok(CoveredEntryLookup::CorruptOrUnavailable);
                };
                if last.sequence != local_head.sequence || last.entry_hash != local_head.hash {
                    return Ok(CoveredEntryLookup::CorruptOrUnavailable);
                }
                head_entry = Some(last.clone());
            }
            let mut backfill = Vec::with_capacity(entries.len());
            for entry in entries.iter().rev() {
                let Ok(plaintext) = entry.open(&self.scope, &self.keys) else {
                    return Ok(CoveredEntryLookup::CorruptOrUnavailable);
                };
                if let Ok(digest) = <[u8; 48]>::try_from(plaintext.as_slice()) {
                    backfill.push((digest, entry.sequence));
                }
                if plaintext.as_slice() == expected_digest.as_slice() {
                    self.recovery_store
                        .record_recovery_journal_digests(&backfill)?;
                    let head = match head_entry {
                        Some(head) => head,
                        None => {
                            let Some(head) = self.read_single_entry(local_head.sequence)? else {
                                return Ok(CoveredEntryLookup::CorruptOrUnavailable);
                            };
                            if head.sequence != local_head.sequence
                                || head.entry_hash != local_head.hash
                            {
                                return Ok(CoveredEntryLookup::CorruptOrUnavailable);
                            }
                            head
                        }
                    };
                    return Ok(CoveredEntryLookup::Found {
                        matched: Box::new(entry.clone()),
                        head: Box::new(head),
                    });
                }
            }
            self.recovery_store
                .record_recovery_journal_digests(&backfill)?;
            end = start.saturating_sub(1);
        }
        Ok(CoveredEntryLookup::Absent)
    }

    fn verify_and_acknowledge(
        &mut self,
        commit: &FencedCommitReceipt,
        entry: &SealedJournalEntry,
        coverage_digest: Option<&[u8; 48]>,
    ) -> Result<bool, StorageFailure> {
        let coverage = match coverage_digest {
            Some(digest) => cover_journal_entry_before_ack_with_digest(
                &mut self.recovery_store,
                &self.custodian,
                &self.floor_auth,
                &self.keys,
                &self.receipt_verifier,
                &self.separation,
                entry,
                digest,
            ),
            None => cover_journal_entry_before_ack(
                &mut self.recovery_store,
                &self.custodian,
                &self.floor_auth,
                &self.keys,
                &self.receipt_verifier,
                &self.separation,
                entry,
            ),
        };
        let Ok(coverage) = coverage else {
            return Ok(false);
        };
        let pending =
            PendingCustodyAcknowledgement::new(entry.scope, entry.sequence, entry.entry_hash);
        match pending.acknowledge(&coverage) {
            Ok(ack) => {
                self.last_acknowledgement = Some(ack);
                self.last_covered_receipt = Some(commit.clone());
                Ok(true)
            }
            Err(_) => Ok(false),
        }
    }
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
        let expected_digest = commit_coverage_digest(commit);
        let local_head = self.recovery_store.recovery_journal_head()?;

        // Check durable local recovery journal first so retries after restart or
        // interleaved commits never append duplicate recovery-journal entries.
        match self.lookup_covered_entry(local_head, &expected_digest)? {
            CoveredEntryLookup::Found { matched, head } => {
                if matched.sequence < head.sequence {
                    let Ok(remote) = self.custodian.read_journal(
                        &self.scope,
                        matched.sequence,
                        matched.sequence,
                    ) else {
                        return Ok(false);
                    };
                    if remote.as_slice() != std::slice::from_ref(matched.as_ref()) {
                        return Ok(false);
                    }
                }
                return self.verify_and_acknowledge(commit, &head, None);
            }
            CoveredEntryLookup::CorruptOrUnavailable => return Ok(false),
            CoveredEntryLookup::Absent => {}
        }

        let independent_head = match self.custodian.journal_head(&self.scope) {
            Ok(head) => head,
            Err(_) => return Ok(false),
        };
        let Some(next_sequence) = local_head.sequence.checked_add(1) else {
            return Ok(false);
        };

        // If independent custody already holds the next entry from a prior
        // attempt that failed before local journal append, reuse that exact
        // sealed copy once its decrypted payload matches this commit instead of
        // re-sealing with a fresh random nonce.
        let entry = if independent_head.sequence == next_sequence {
            let Ok(remote_entries) =
                self.custodian
                    .read_journal(&self.scope, next_sequence, next_sequence)
            else {
                return Ok(false);
            };
            let [remote]: [SealedJournalEntry; 1] = match remote_entries.try_into() {
                Ok(pair) => pair,
                Err(_) => return Ok(false),
            };
            if remote.scope != self.scope
                || remote.sequence != next_sequence
                || remote.previous_hash != local_head.hash
                || remote.entry_hash != independent_head.hash
            {
                return Ok(false);
            }
            let Ok(plaintext) = remote.open(&self.scope, &self.keys) else {
                return Ok(false);
            };
            if plaintext.as_slice() != expected_digest.as_slice() {
                return Ok(false);
            }
            remote
        } else {
            SealedJournalEntry::seal(
                self.scope,
                next_sequence,
                local_head.hash,
                self.key_version,
                self.floors,
                &expected_digest,
                &self.keys,
            )
            .map_err(|_| StorageFailure::Corrupted)?
        };

        self.verify_and_acknowledge(commit, &entry, Some(&expected_digest))
    }
}

type ProductionCustodyCoverage = CustodyBeforeAckCoverage<
    PgHostedStore,
    BackupCustodyCoverageCustodian,
    HmacFloorAuth,
    ScopedRecoveryKeyCustody,
    BackupCustodyReceiptVerifier,
>;
type ProductionTransactionCoordinator =
    TransactionCoordinator<PgHostedStore, ProductionCustodyCoverage>;

type AuditChainSource =
    Arc<dyn Fn() -> Result<BTreeMap<[u8; 48], AuditChain>, TransportError> + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct DurableCoordinates {
    revision: u64,
    fence: u64,
}

fn map_tx_failure(error: TransactionFailure) -> TransportError {
    let code = match error {
        TransactionFailure::Indeterminate => "ERR_M8_CUSTODY_INDETERMINATE",
        TransactionFailure::Conflict(_) => "ERR_M8_TX_CONFLICT",
        TransactionFailure::QuotaExceeded => "ERR_M8_TX_QUOTA",
        TransactionFailure::InvalidInput(_) => "ERR_M8_TX_INPUT",
        TransactionFailure::Unavailable => "ERR_M8_TX_UNAVAILABLE",
        TransactionFailure::Corrupted => "ERR_M8_TX_CORRUPTED",
    };
    TransportError::Rejected(format!("{code}: {error}"))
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
    scope_digests: BTreeMap<WireScope, [u8; 48]>,
    commit_time_ms: u64,
    operations: Mutex<ServiceOperationsAdapter<C, S>>,
    audit_source: Option<AuditChainSource>,
    lifecycle_audit_source: Option<AuditChainSource>,
    operator_bindings: IndependentOperatorBindings,
    recovery: Mutex<RecoveryCoordinator>,
    coordinator: Mutex<Option<TransactionCoordinator<St, Cv>>>,
    coordinates: Mutex<DurableCoordinates>,
    inline_lifecycle_transactions: bool,
}

impl<H, C, S, St, Cv> ProductionMutationGate<H, C, S, St, Cv>
where
    H: ServiceHandler,
    C: AuditAtomicCommitter,
    S: OperationsSink,
    St: FencedTransactionStore,
    Cv: TransactionCoverage,
{
    #[cfg(test)]
    fn new(
        inner: H,
        scope_digest: [u8; 48],
        commit_time_ms: u64,
        operations: ServiceOperationsAdapter<C, S>,
        operator_bindings: IndependentOperatorBindings,
        recovery: RecoveryCoordinator,
        coordinator: Option<TransactionCoordinator<St, Cv>>,
    ) -> Self {
        Self::with_coordinates(
            inner,
            scope_digest,
            commit_time_ms,
            operations,
            operator_bindings,
            recovery,
            coordinator,
            DurableCoordinates::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_coordinates(
        inner: H,
        scope_digest: [u8; 48],
        commit_time_ms: u64,
        operations: ServiceOperationsAdapter<C, S>,
        operator_bindings: IndependentOperatorBindings,
        recovery: RecoveryCoordinator,
        coordinator: Option<TransactionCoordinator<St, Cv>>,
        coordinates: DurableCoordinates,
    ) -> Self {
        Self {
            inner,
            scope_digest,
            scope_digests: BTreeMap::new(),
            commit_time_ms,
            operations: Mutex::new(operations),
            audit_source: None,
            lifecycle_audit_source: None,
            operator_bindings,
            recovery: Mutex::new(recovery),
            coordinator: Mutex::new(coordinator),
            coordinates: Mutex::new(coordinates),
            inline_lifecycle_transactions: false,
        }
    }

    fn with_inline_lifecycle_transactions(mut self) -> Self {
        self.inline_lifecycle_transactions = true;
        self
    }

    fn with_configured_scopes(
        mut self,
        configured_scopes: &BTreeMap<WireScope, CoreScope>,
    ) -> Result<Self, TransportError> {
        let mut map = BTreeMap::new();
        for (wire, core) in configured_scopes {
            map.insert(wire.clone(), hosted_scope_digest(core)?);
        }
        self.scope_digests = map;
        Ok(self)
    }

    fn with_audit_source(mut self, source: AuditChainSource) -> Result<Self, TransportError> {
        self.audit_source = Some(source);
        self.sync_inline_audit_chains()?;
        Ok(self)
    }

    fn with_lifecycle_audit_source(
        mut self,
        source: AuditChainSource,
    ) -> Result<Self, TransportError> {
        self.lifecycle_audit_source = Some(source);
        self.sync_inline_lifecycle_audit_chains()?;
        Ok(self)
    }

    fn sync_inline_audit_chains(&self) -> Result<(), TransportError> {
        let Some(source) = self.audit_source.as_ref() else {
            return Ok(());
        };
        let chains = source()?;
        if chains.is_empty() {
            return Ok(());
        }
        let mut ops = self
            .operations
            .lock()
            .map_err(|_| TransportError::Rejected("operations lock poisoned".to_owned()))?;
        for chain in chains.into_values() {
            ops.sync_audit_chain(chain)
                .map_err(|error| TransportError::Rejected(format!("ERR_M8_AUDIT_SYNC: {error}")))?;
        }
        Ok(())
    }

    fn sync_inline_lifecycle_audit_chains(&self) -> Result<(), TransportError> {
        let Some(source) = self.lifecycle_audit_source.as_ref() else {
            return Ok(());
        };
        let chains = source()?;
        if chains.is_empty() {
            return Ok(());
        }
        let mut ops = self
            .operations
            .lock()
            .map_err(|_| TransportError::Rejected("operations lock poisoned".to_owned()))?;
        for chain in chains.into_values() {
            ops.sync_lifecycle_audit_chain(chain).map_err(|error| {
                TransportError::Rejected(format!("ERR_M8_LIFECYCLE_AUDIT_SYNC: {error}"))
            })?;
        }
        Ok(())
    }

    fn resolve_request_scope_digest(
        &self,
        request: &HostedRequest,
    ) -> Result<[u8; 48], TransportError> {
        if let Some(digest) = self.scope_digests.get(&request.scope) {
            return Ok(*digest);
        }
        if request.operation == "enroll" {
            let mut reader = Reader::new(&request.payload);
            if let Ok(preview_bytes) = reader.b() {
                if let Ok(preview) = EnrollmentPreview::decode(preview_bytes.bytes) {
                    if let Ok(target) = String::from_utf8(preview.scope.target.clone()) {
                        if let Ok(wire) = WireScope::new(
                            preview.scope.team_id,
                            preview.scope.repository.repository_id,
                            preview.scope.authority_journal_id,
                            preview.scope.target_log_id,
                            target,
                        ) {
                            if wire == request.scope {
                                return hosted_scope_digest(&preview.scope);
                            }
                        }
                    }
                }
            }
        }
        if self.scope_digests.is_empty() {
            return Ok(self.scope_digest);
        }
        Err(TransportError::Rejected(
            "ERR_M8_SCOPE_UNKNOWN: unconfigured request scope".to_owned(),
        ))
    }

    fn commit_lifecycle_mutation_boundaries(
        &self,
        identity: &str,
        request: &HostedRequest,
        request_scope_digest: [u8; 48],
    ) -> Result<(), TransportError> {
        let mut coords = self.coordinates.lock().map_err(|_| {
            TransportError::Rejected("mutation coordinates lock poisoned".to_owned())
        })?;
        let mut coord_guard = self
            .coordinator
            .lock()
            .map_err(|_| TransportError::Rejected("coordinator lock poisoned".to_owned()))?;
        let Some(coordinator) = coord_guard.as_mut() else {
            return Err(TransportError::Rejected(
                "ERR_M8_CUSTODY_UNAVAILABLE: custody-before-ack pipeline not configured".to_owned(),
            ));
        };

        let request_digest = sha384(&request.payload);
        let expected_intent = OperationIntent {
            operation: request.operation.as_bytes().to_vec(),
            request_id: request.request_id.clone(),
            subject: MUTATION_GATE_SUBJECT.to_vec(),
            actor: identity.as_bytes().to_vec(),
            request_digest,
        };

        match coordinator
            .resolve_operation(&expected_intent.operation, &expected_intent.request_id)
            .map_err(map_tx_failure)?
        {
            FencedResolution::Committed { intent, receipt } => {
                if intent != expected_intent {
                    return Err(TransportError::Rejected(
                        "ERR_M8_TX_CONFLICT: fenced transaction conflict: reservation identity changed"
                            .to_owned(),
                    ));
                }
                let retry_request = OperationRequest {
                    intent: expected_intent,
                    objects: Vec::new(),
                    commit: CommitInput {
                        expected_revision: coords.revision,
                        expected_fence: FenceToken::new(coords.fence),
                        state: receipt.state_digest.to_vec(),
                        result: receipt.result.clone(),
                        audit: receipt.audit_digest.to_vec(),
                        outbox: Vec::new(),
                        quota: Vec::new(),
                        journal_entry: None,
                        journal_backfill: Vec::new(),
                    },
                };
                let transaction = coordinator.execute(retry_request).map_err(map_tx_failure)?;
                if transaction.receipt.revision > coords.revision {
                    coords.revision = transaction.receipt.revision;
                    coords.fence = transaction.receipt.fence.get();
                } else if transaction.receipt.revision == coords.revision {
                    coords.fence = coords.fence.max(transaction.receipt.fence.get());
                }
                return Ok(());
            }
            FencedResolution::Pending { intent, .. } => {
                if intent != expected_intent {
                    return Err(TransportError::Rejected(
                        "ERR_M8_TX_CONFLICT: fenced transaction conflict: pending reservation identity changed"
                            .to_owned(),
                    ));
                }
            }
            FencedResolution::Absent => {}
        }

        let next_revision = coords.revision.checked_add(1).ok_or_else(|| {
            TransportError::Rejected("ERR_M8_TX_INPUT: mutation revision overflow".to_owned())
        })?;
        let subject_digest = sha384(audit_subject_for(&request.operation));
        let effect_digest = mutation_gate_effect_digest(
            &request.operation,
            &request.request_id,
            &request_digest,
            next_revision,
        );

        // 1. Commit mandatory audit event through ServiceOperationsAdapter
        // BEFORE mutating lifecycle state, enforcing active incident
        // write-freeze checks and failing closed on audit loss.
        let time_ms = self.commit_time_ms.max(next_revision);
        let fact = AuditEventFact {
            scope_digest: request_scope_digest,
            actor_alias: actor_alias(&request_scope_digest, identity),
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
        let committed_audit = {
            let mut ops = self
                .operations
                .lock()
                .map_err(|_| TransportError::Rejected("operations lock poisoned".to_owned()))?;
            ops.commit_mutation(fact, mutation, time_ms)
                .map_err(|error| {
                    TransportError::Rejected(format!("ERR_M8_AUDIT_COMMIT: {error}"))
                })?
        };

        // 2. Execute fenced transaction + custody-before-ack coverage using the
        // exact durable (revision, fence) coordinates before inner mutation.
        let tx_request = OperationRequest {
            intent: expected_intent,
            objects: Vec::new(),
            commit: CommitInput {
                expected_revision: coords.revision,
                expected_fence: FenceToken::new(coords.fence),
                state: committed_audit.audit_event.payload().to_vec(),
                result: committed_audit.audit_event.digest().to_vec(),
                audit: committed_audit.audit_event.payload().to_vec(),
                outbox: Vec::new(),
                quota: Vec::new(),
                journal_entry: None,
                journal_backfill: Vec::new(),
            },
        };
        let transaction = coordinator.execute(tx_request).map_err(map_tx_failure)?;
        if transaction.disposition == TransactionDisposition::Accepted
            || transaction.receipt.revision > coords.revision
        {
            coords.revision = transaction.receipt.revision;
            coords.fence = transaction.receipt.fence.get();
        }

        // Keep operator_bindings and recovery actively inspectable for Stage 2.
        let _ = &self.operator_bindings;
        let _recovery_quarantined = self
            .recovery
            .lock()
            .map_err(|_| TransportError::Rejected("recovery lock poisoned".to_owned()))?
            .traffic_quarantined();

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
        let request_scope_digest = if mutating {
            // A completely absent transaction/custody pipeline is a pre-dispatch
            // prerequisite failure. Check it before the inner service can commit
            // any business data; post-commit coverage failure remains indeterminate.
            let guard = self
                .coordinator
                .lock()
                .map_err(|_| TransportError::Rejected("coordinator lock poisoned".to_owned()))?;
            if guard.is_none() {
                return Err(TransportError::Rejected(
                    "ERR_M8_CUSTODY_UNAVAILABLE: custody-before-ack pipeline not configured"
                        .to_owned(),
                ));
            }
            drop(guard);
            let scope_digest = self.resolve_request_scope_digest(&request)?;
            let next_revision = self
                .coordinates
                .lock()
                .map_err(|_| {
                    TransportError::Rejected("mutation coordinates lock poisoned".to_owned())
                })?
                .revision
                .saturating_add(1);
            let check_time_ms = self.commit_time_ms.max(next_revision);
            let ops = self
                .operations
                .lock()
                .map_err(|_| TransportError::Rejected("operations lock poisoned".to_owned()))?;
            ops.check_scoped_write(scope_digest, check_time_ms)
                .map_err(|error| {
                    TransportError::Rejected(format!("ERR_M8_WRITE_FROZEN: {error}"))
                })?;
            Some(scope_digest)
        } else {
            None
        };
        if let Some(scope_digest) = request_scope_digest {
            let inline_lifecycle = self.inline_lifecycle_transactions
                && m8_service_ext::w3_life_exit::is_mutating_operation(&request.operation);
            if !control_plane_transactional_request(&request) && !inline_lifecycle {
                if request.operation == "purge" && role != PeerRole::Operator {
                    return Err(TransportError::ScopeDenied);
                }
                self.commit_lifecycle_mutation_boundaries(identity, &request, scope_digest)?;
            }
        }
        let response = self
            .inner
            .handle_authenticated(role, identity, request.clone())?;
        if mutating
            && matches!(
                response.outcome.as_str(),
                "host-accepted" | "host-inert-retry"
            )
        {
            if control_plane_transactional_request(&request) {
                self.sync_inline_audit_chains()?;
            } else if self.inline_lifecycle_transactions
                && m8_service_ext::w3_life_exit::is_mutating_operation(&request.operation)
            {
                self.sync_inline_lifecycle_audit_chains()?;
            }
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
        let mut enrolled_scopes = BTreeMap::new();
        for (wire, core) in replayed_scopes {
            if let Some(configured) = self.configured_scopes.get(&wire) {
                if configured != &core {
                    return Err(IngressError::InternalError);
                }
            }
            enrolled_scopes.insert(wire, core);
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
        let ctx = ControlPlaneAdmissionContext {
            configured_scopes: &self.configured_scopes,
            credential: self.credential,
            tenant_id: self.tenant_id,
            terms_revision: self.terms_revision,
            terms_digest: Some(self.terms_digest),
            build_digest: self.build_digest,
            trusted_time: Some(self.trusted_time),
            revoked_signer_keys: &self.revoked_signer_keys,
        };
        with_control_plane_scope_admission(&self.service, &ctx, wire_scope, f)
    }
}

/// Durable atomic mutation/audit committer backed by the same PostgreSQL
/// transaction contract as the hosted control plane. Each mutation fact and
/// exact audit event payload is appended as one journal entry in one
/// `HostedStateStore::append_journal` transaction.
struct DurableAuditCommitter<S = PgHostedStore> {
    store: S,
    revision: u64,
    fence: u64,
}

impl<S: HostedStateStore + HostedAuditReplay> DurableAuditCommitter<S> {
    fn open(mut store: S) -> Result<(Self, Vec<AuditEvent>), String> {
        let loaded = store
            .load(AUDIT_SUBJECT)
            .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: operations audit store load".to_owned())?;
        let (revision, fence) = loaded
            .map(|snapshot| (snapshot.revision, snapshot.fence.get()))
            .unwrap_or((0, 0));
        let payloads = store
            .read_audit_payloads(AUDIT_SUBJECT)
            .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: operations audit replay read".to_owned())?;
        let events = decode_audit_payloads(&payloads)?;
        if revision != events.len() as u64 {
            return Err(
                "ERR_M8_SERVICE_PREREQUISITE: operations audit revision mismatch".to_owned(),
            );
        }
        Ok((
            Self {
                store,
                revision,
                fence,
            },
            events,
        ))
    }
}

fn map_audit_store_error(error: StorageFailure) -> HostedOperationsError {
    match error {
        StorageFailure::Backend(_) => HostedOperationsError::AuditUnavailable,
        _ => HostedOperationsError::AuditUnavailable,
    }
}

impl<S: HostedStateStore> AuditAtomicCommitter for DurableAuditCommitter<S> {
    fn commit_mutation_with_audit(
        &mut self,
        mutation: &ScopedMutationFact,
        audit_event: &AuditEvent,
    ) -> Result<AuditCommitReceipt, HostedOperationsError> {
        let mut entry = Vec::new();
        put_u64(&mut entry, mutation.revision);
        let _ = put_b(&mut entry, &mutation.subject_digest);
        let _ = put_b(&mut entry, &mutation.effect_digest);
        let _ = put_b(&mut entry, audit_event.payload());
        let next_revision = self
            .revision
            .checked_add(1)
            .ok_or(HostedOperationsError::CapacityExceeded("audit revision"))?;
        let head = audit_journal_head(next_revision);
        let next_fence = self
            .fence
            .checked_add(1)
            .ok_or(HostedOperationsError::CapacityExceeded("audit fence"))?;
        let commit = self
            .store
            .append_journal(
                AUDIT_SUBJECT,
                self.revision,
                FenceToken::new(self.fence),
                FenceToken::new(next_fence),
                &head,
                &entry,
                audit_event.payload(),
                &[],
            )
            .map_err(map_audit_store_error)?;
        self.revision = commit.revision;
        self.fence = commit.fence.get();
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
    let store_scope_digest = store.scope_key();
    if boolean(postgres, "installSchema")? {
        store.install_schema().map_err(|_| {
            "ERR_M8_SERVICE_PREREQUISITE: PostgreSQL schema install or conformance check".to_owned()
        })?;
    }
    let primary_store_scope_key = store_scope_digest;
    let control_plane =
        Arc::new(ControlPlaneService::open(store).map_err(|_| {
            "ERR_M8_SERVICE_PREREQUISITE: PostgreSQL control-plane open".to_owned()
        })?);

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
    let pinned_approval_keys = load_pinned_approval_keys(&base, admission_config)?;
    let inputs = SignedRevisionInputs::decode_and_verify(&terms, &approval, &pinned_approval_keys)
        .map_err(|error| {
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
            service_identity: service_identity.clone(),
            peers: framed_peers,
        },
    };

    let operations_config = object(&config, "operations")?;
    let audit_store = PgHostedStore::new(store_config.clone(), primary_scope.clone())
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid operations audit scope".to_owned())?;
    let reread_store = PgHostedStore::new(store_config.clone(), primary_scope.clone())
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid reread store scope".to_owned())?;
    let reread_scope = configured_scopes
        .keys()
        .next()
        .cloned()
        .ok_or_else(|| "ERR_M8_SERVICE_CONFIG: at least one scope is required".to_owned())?;
    let lifecycle_exit = Arc::new(
        m8_service_ext::w3_life_exit::LifecycleExitHandler::new(
            Arc::clone(&control_plane),
            store_config.clone(),
            configured_scopes.clone(),
            trusted_time,
        )
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: lifecycle/exit handler init".to_owned())?,
    );
    let (audit_committer, replayed_audit_events) = DurableAuditCommitter::open(audit_store)?;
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
    let mut operations = ServiceOperationsAdapter::new(
        audit_committer,
        Some(telemetry_sink),
        Default::default(),
        schedule,
    )
    .map_err(|_| "ERR_M8_SERVICE_CONFIG: operations adapter".to_owned())?;
    operations
        .replay_scoped_audit_events(&replayed_audit_events)
        .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: operations audit replay".to_owned())?;

    let recovery_config = object(&config, "recovery")?;
    let recovery_scope_digest = fixed_hex::<48>(recovery_config, "scopeDigestHex")?;
    validate_recovery_scope_key(recovery_scope_digest, primary_store_scope_key)?;
    let recovery = RecoveryCoordinator::new(
        recovery_scope_digest,
        fixed_hex::<48>(recovery_config, "incidentDigestHex")?,
        fixed_hex::<48>(recovery_config, "recoveryPlanDigestHex")?,
    )
    .map_err(|_| "ERR_M8_SERVICE_CONFIG: recovery coordinator".to_owned())?;

    // Compose transaction coordination, custody-before-ack, mandatory audit
    // commit and recovery boundaries onto the production mutation path. When the
    // optional local custody daemon is not configured the coordinator remains
    // absent and every mutation fails closed before the inner service can write.
    let mut transaction_coordinator: Option<ProductionTransactionCoordinator> = None;
    let mut gate_coordinates = DurableCoordinates::default();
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
        let floor_secret = read_file(
            &base,
            &string(backup_config, "floorSecretFile")?,
            "backupCustody.floorSecretFile",
        )?;
        let recovery_key = read_file(
            &base,
            &string(backup_config, "recoveryKeyFile")?,
            "backupCustody.recoveryKeyFile",
        )?;
        let key_version = integer(backup_config, "recoveryKeyVersion")?;
        let floor_revision = integer(backup_config, "floorRevision")?;
        let floor_auth = HmacFloorAuth::new(&floor_secret)?;
        let separation = custody_separation(operator_values)?;
        let daemon = BackupCustodyDaemon::new(storage_dir, &receipt_secret)
            .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: backup custody daemon open".to_owned())?;
        let service = Arc::new(BackupCustodyService::new(daemon));
        seed_backup_custody(
            &service,
            &reread_scope,
            recovery_scope_digest,
            key_version,
            &recovery_key,
            &floor_auth,
            floor_revision,
        )?;
        let make_coverage =
            |recovery_store: PgHostedStore| -> Result<ProductionCustodyCoverage, String> {
                let verifier =
                    BackupCustodyReceiptVerifier::new(&receipt_secret).map_err(|_| {
                        "ERR_M8_SERVICE_PREREQUISITE: backup custody verifier".to_owned()
                    })?;
                let custodian = BackupCustodyCoverageCustodian::new(
                    Arc::clone(&service),
                    reread_scope.clone(),
                    service_identity.clone(),
                );
                Ok(CustodyBeforeAckCoverage {
                    scope: recovery_scope_digest,
                    recovery_store,
                    custodian,
                    floor_auth: HmacFloorAuth::new(&floor_secret)?,
                    keys: ScopedRecoveryKeyCustody::new(
                        recovery_scope_digest,
                        key_version,
                        &recovery_key,
                    )?,
                    receipt_verifier: verifier,
                    separation,
                    key_version,
                    floors: SafetyFloors::zero(),
                    last_acknowledgement: None,
                    last_covered_receipt: None,
                })
            };
        let control_recovery_store =
            PgHostedStore::new(store_config.clone(), primary_scope.clone()).map_err(|_| {
                "ERR_M8_SERVICE_CONFIG: invalid control-plane recovery journal scope".to_owned()
            })?;
        let control_transaction_store =
            PgHostedStore::new(store_config.clone(), primary_scope.clone()).map_err(|_| {
                "ERR_M8_SERVICE_CONFIG: invalid control-plane transaction store scope".to_owned()
            })?;
        let operations_audit = ControlPlaneOperationsAudit::new(
            store_scope_digest,
            trusted_time_hi_ms,
        )
        .map_err(|_| {
            "ERR_M8_SERVICE_CONFIG: invalid control-plane operations audit binding".to_owned()
        })?;
        control_plane
            .install_transaction_coordinator(
                control_transaction_store,
                make_coverage(control_recovery_store)?,
                operations_audit,
            )
            .map_err(|_| {
                "ERR_M8_SERVICE_PREREQUISITE: control-plane transaction coordinator".to_owned()
            })?;
        let lifecycle_recovery_store =
            PgHostedStore::new(store_config.clone(), primary_scope.clone()).map_err(|_| {
                "ERR_M8_SERVICE_CONFIG: invalid lifecycle recovery journal scope".to_owned()
            })?;
        let lifecycle_transaction_store =
            PgHostedStore::new(store_config.clone(), primary_scope.clone()).map_err(|_| {
                "ERR_M8_SERVICE_CONFIG: invalid lifecycle transaction store scope".to_owned()
            })?;
        let lifecycle_operations_audit =
            ControlPlaneOperationsAudit::new(store_scope_digest, trusted_time_hi_ms).map_err(
                |_| "ERR_M8_SERVICE_CONFIG: invalid lifecycle operations audit binding".to_owned(),
            )?;
        lifecycle_exit.install_transaction_coordinator(
            lifecycle_transaction_store,
            make_coverage(lifecycle_recovery_store)?,
            lifecycle_operations_audit,
        )?;
        let recovery_store = PgHostedStore::new(store_config.clone(), primary_scope.clone())
            .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid recovery journal scope".to_owned())?;
        let mut transaction_store = PgHostedStore::new(store_config.clone(), primary_scope.clone())
            .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid transaction store scope".to_owned())?;
        gate_coordinates = transaction_store
            .load(MUTATION_GATE_SUBJECT)
            .map_err(|_| {
                "ERR_M8_SERVICE_PREREQUISITE: mutation gate durable coordinate load".to_owned()
            })?
            .map(|snapshot| DurableCoordinates {
                revision: snapshot.revision,
                fence: snapshot.fence.get(),
            })
            .unwrap_or_default();
        transaction_coordinator = Some(TransactionCoordinator::new(
            transaction_store,
            make_coverage(recovery_store)?,
        ));
    }

    if transaction_coordinator.is_none() && config.get("bootstrapEnrollment").is_some() {
        return fail(
            "ERR_M8_SERVICE_PREREQUISITE",
            "bootstrap enrollment requires the configured custody transaction pipeline",
        );
    }

    let bootstrap_entries: Vec<&Value> = match config.get("bootstrapEnrollment") {
        None => Vec::new(),
        Some(value) if value.is_object() => vec![value],
        Some(value) if value.is_array() => {
            let items = value.as_array().expect("checked array");
            if items.iter().any(|item| !item.is_object()) {
                return fail(
                    "ERR_M8_SERVICE_CONFIG",
                    "bootstrapEnrollment entries must be objects",
                );
            }
            items.iter().collect()
        }
        Some(_) => {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "bootstrapEnrollment must be an object or array of objects",
            );
        }
    };
    for bootstrap in bootstrap_entries {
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
    let (_, enrolled_scopes) = control_plane
        .admission_state()
        .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: control-plane admission state".to_owned())?;
    ensure_configured_scopes_enrolled(&configured_scopes, &enrolled_scopes)?;

    let ops_dr_recovery = Arc::new(Mutex::new(recovery.clone()));
    let ops_dr_rollout = Arc::new(Mutex::new(
        pqvcs_hosted_service::recovery::CanaryRolloutController::new(),
    ));
    let audit_source_plane = Arc::clone(&control_plane);
    let audit_source_lifecycle = Arc::clone(&lifecycle_exit);
    let mutation_gate = ProductionMutationGate::<
        SharedControlPlane,
        DurableAuditCommitter,
        FileOperationsSink,
        PgHostedStore,
        ProductionCustodyCoverage,
    >::with_coordinates(
        SharedControlPlane {
            service: Arc::clone(&control_plane),
            lifecycle_exit,
            ops_dr_recovery,
            ops_dr_rollout,
            reread_store: Arc::new(Mutex::new(reread_store)),
            reread_scope,
        },
        store_scope_digest,
        trusted_time_hi_ms,
        operations,
        operator_bindings,
        recovery,
        transaction_coordinator,
        gate_coordinates,
    )
    .with_configured_scopes(&configured_scopes)
    .map_err(|_| "ERR_M8_SERVICE_CONFIG: mutation gate configured scopes".to_owned())?
    .with_inline_lifecycle_transactions()
    .with_audit_source(Arc::new(move || audit_source_plane.audit_chains()))
    .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: operations audit chain sync".to_owned())?
    .with_lifecycle_audit_source(Arc::new(move || audit_source_lifecycle.audit_chains()))
    .map_err(|_| "ERR_M8_SERVICE_PREREQUISITE: operations lifecycle audit chain sync".to_owned())?;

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

fn ensure_configured_scopes_enrolled(
    configured_scopes: &BTreeMap<WireScope, CoreScope>,
    enrolled_scopes: &BTreeMap<WireScope, CoreScope>,
) -> Result<(), String> {
    for (wire, core) in configured_scopes {
        if enrolled_scopes.get(wire) != Some(core) {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "every configured scope must be pre-enrolled or enrolled via bootstrapEnrollment",
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_hosted_store::transaction::ImmutableWriteReceipt;
    use pqvcs_server_core::storage::StoragePath;
    use serde_json::json;

    fn stub_write_no_replace(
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

    fn stub_delete_no_replace(
        _path: &StoragePath,
        _generation: u64,
        _fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        Ok(())
    }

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
    fn recovery_scope_key_mismatch_fails_closed() {
        assert!(validate_recovery_scope_key([1; 48], [1; 48]).is_ok());
        assert!(validate_recovery_scope_key([1; 48], [2; 48]).is_err());
    }

    #[test]
    fn hex_parser_requires_exact_width() {
        let value = json!({"x":"0102"});
        assert!(fixed_hex::<2>(&value, "x").is_ok());
        assert!(fixed_hex::<3>(&value, "x").is_err());
    }

    #[test]
    fn scoped_recovery_key_round_trips_and_fails_closed_for_wrong_scope() {
        let scope = [7u8; 48];
        let keys = ScopedRecoveryKeyCustody::new(scope, 1, &[3u8; 32]).expect("key custody");
        let ciphertext = keys
            .encrypt(&scope, 1, b"test-aad", b"sealed-journal")
            .expect("encrypt");
        assert_ne!(ciphertext, b"sealed-journal");
        assert_eq!(
            keys.decrypt(&scope, 1, b"test-aad", &ciphertext)
                .expect("decrypt"),
            b"sealed-journal"
        );
        assert!(!keys.key_available(&[8u8; 48], 1));
        assert!(keys
            .decrypt(&[8u8; 48], 1, b"test-aad", &ciphertext)
            .is_err());
    }

    #[test]
    fn backup_bootstrap_seeds_key_and_hmac_signed_floors() {
        let dir = std::env::temp_dir().join(format!("pqvcs-m8-bootstrap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let service = Arc::new(BackupCustodyService::new(
            BackupCustodyDaemon::new(dir.clone(), &[9u8; 32]).expect("daemon"),
        ));
        let wire =
            WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("wire");
        let floor_auth = HmacFloorAuth::new(&[5u8; 32]).expect("floor auth");
        seed_backup_custody(&service, &wire, [7u8; 48], 1, &[3u8; 32], &floor_auth, 1)
            .expect("seed backup custody");
        // Re-seeding the exact same disposable fixture is inert and must not
        // prevent a service restart.
        seed_backup_custody(&service, &wire, [7u8; 48], 1, &[3u8; 32], &floor_auth, 1)
            .expect("idempotent reseed");
        let _ = fs::remove_dir_all(&dir);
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
            CustodyReceipt, IndependentRecoveryCustodian, ReadyRestore, RecoveryError,
            RecoveryJournalHead, SealedSnapshot, SignedSafetyFloors, WrappedRecoveryKey,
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

        struct CountingAcceptHandler {
            calls: Arc<std::sync::atomic::AtomicU64>,
        }
        impl ServiceHandler for CountingAcceptHandler {
            fn handle(
                &self,
                role: PeerRole,
                request: HostedRequest,
            ) -> Result<HostedResponse, TransportError> {
                self.handle_authenticated(role, "", request)
            }
            fn handle_authenticated(
                &self,
                _role: PeerRole,
                _identity: &str,
                request: HostedRequest,
            ) -> Result<HostedResponse, TransportError> {
                self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                HostedResponse::accepted(request.request_id, b"committed-state".to_vec())
            }
        }

        #[derive(Clone, Default)]
        struct MemAuditCommitter {
            commits: Arc<std::sync::atomic::AtomicU64>,
        }
        impl MemAuditCommitter {
            fn commits(&self) -> u64 {
                self.commits.load(std::sync::atomic::Ordering::SeqCst)
            }
        }
        impl AuditAtomicCommitter for MemAuditCommitter {
            fn commit_mutation_with_audit(
                &mut self,
                _mutation: &ScopedMutationFact,
                _audit_event: &AuditEvent,
            ) -> Result<AuditCommitReceipt, HostedOperationsError> {
                let sequence = self
                    .commits
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    + 1;
                Ok(AuditCommitReceipt {
                    commit_sequence: sequence,
                })
            }
        }

        struct NullSink;
        impl OperationsSink for NullSink {
            fn emit(&mut self, _obs: &OperationsObservation) -> Result<(), OperationsSinkError> {
                Ok(())
            }
        }

        struct AcceptCoverage;
        impl TransactionCoverage for AcceptCoverage {
            fn covers_commit(
                &mut self,
                _commit: &FencedCommitReceipt,
            ) -> Result<bool, StorageFailure> {
                Ok(true)
            }
        }

        #[derive(Clone, Default)]
        struct MemTxStore {
            committed: BTreeMap<(Vec<u8>, Vec<u8>), (OperationIntent, FencedCommitReceipt)>,
            commit_count: Arc<std::sync::atomic::AtomicU64>,
        }

        impl MemTxStore {
            fn commits(&self) -> u64 {
                self.commit_count.load(std::sync::atomic::Ordering::SeqCst)
            }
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
                path: &StoragePath,
                bytes: &[u8],
            ) -> Result<ImmutableWriteReceipt, StorageFailure> {
                stub_write_no_replace(path, bytes)
            }
            fn delete_no_replace(
                &mut self,
                path: &StoragePath,
                generation: u64,
                fence: FenceToken,
            ) -> Result<(), StorageFailure> {
                stub_delete_no_replace(path, generation, fence)
            }
            fn commit_operation(
                &mut self,
                intent: &OperationIntent,
                _objects: &[ImmutableObject],
                commit: &CommitInput,
            ) -> Result<FencedCommitReceipt, StorageFailure> {
                self.commit_count
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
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
                        hash: pqvcs_hosted_store::recovery::recovery_genesis(&[9u8; 48]),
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

        fn test_ops_and_committer() -> (
            ServiceOperationsAdapter<MemAuditCommitter, NullSink>,
            MemAuditCommitter,
        ) {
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
            let committer = MemAuditCommitter::default();
            let handle = committer.clone();
            let adapter = ServiceOperationsAdapter::new(
                committer,
                Some(NullSink),
                Default::default(),
                schedule,
            )
            .expect("ops");
            (adapter, handle)
        }

        fn test_ops() -> ServiceOperationsAdapter<MemAuditCommitter, NullSink> {
            test_ops_and_committer().0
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
                operation: "archive".to_owned(),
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
            let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire");
            let scope_digest = [9u8; 48];
            let daemon_scope = pqvcs_hosted_service::ingress::canonical_scope_digest(&wire);

            // Seed signed safety floors in the backup custody daemon.
            let mut signed = SignedSafetyFloors {
                scope: scope_digest,
                floors: SafetyFloors::zero(),
                signature: Vec::new(),
            };
            signed.signature = sha384(&signed.signing_bytes()).to_vec();
            let floor_payload = encode_request(ACTION_PUT_FLOORS, |out| {
                encode_key_field(out, &daemon_scope);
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
                last_covered_receipt: None,
            };
            let tx_store = MemTxStore::default();
            let tx_commits = tx_store.clone();
            let coordinator = TransactionCoordinator::new(tx_store, coverage);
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
                .handle_authenticated(
                    PeerRole::Client,
                    "client-1",
                    test_request(wire.clone(), b"req-ok"),
                )
                .expect("custody coverage should allow ack");
            assert_eq!(response.outcome, "host-accepted");
            let retry = gate
                .handle_authenticated(
                    PeerRole::Client,
                    "client-1",
                    test_request(wire.clone(), b"req-ok"),
                )
                .expect("exact retry coverage should allow ack");
            assert_eq!(retry.outcome, "host-accepted");
            assert_eq!(
                tx_commits.commits(),
                1,
                "exact retry must not commit the transaction a second time"
            );
            let second = gate
                .handle_authenticated(
                    PeerRole::Client,
                    "client-1",
                    test_request(wire.clone(), b"req-next"),
                )
                .expect("second custody-covered commit should allow ack");
            assert_eq!(second.outcome, "host-accepted");
            assert_eq!(tx_commits.commits(), 2);
            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn inline_control_plane_mutation_is_not_appended_after_inner_commit() {
            let scope_digest = [9u8; 48];
            let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire");
            let recovery =
                RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).expect("recovery");
            let (operations, audit_commits) = test_ops_and_committer();
            let tx_store = MemTxStore::default();
            let tx_commits = tx_store.clone();
            let coordinator = TransactionCoordinator::new(tx_store, AcceptCoverage);
            let gate = ProductionMutationGate::new(
                AcceptHandler,
                scope_digest,
                1000,
                operations,
                test_bindings(),
                recovery,
                Some(coordinator),
            );
            let mut request = test_request(wire, b"req-inline");
            request.operation = "enroll".to_owned();

            let response = gate
                .handle_authenticated(PeerRole::Client, "client-1", request)
                .expect("inline control-plane ack");
            assert_eq!(response.outcome, "host-accepted");
            assert_eq!(
                audit_commits.commits(),
                0,
                "outer gate appended a post-commit operations audit event"
            );
            assert_eq!(
                tx_commits.commits(),
                0,
                "outer gate committed a second control-plane transaction"
            );
        }

        #[test]
        fn missing_custody_blocks_ack_fail_closed() {
            let scope_digest = [9u8; 48];
            let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire");
            let recovery =
                RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).expect("recovery");
            let calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let gate = ProductionMutationGate::<
                CountingAcceptHandler,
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
                CountingAcceptHandler {
                    calls: Arc::clone(&calls),
                },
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
            assert_eq!(
                calls.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "missing custody must be rejected before the inner service can commit"
            );
        }

        #[test]
        fn failed_custody_attestation_blocks_ack_fail_closed() {
            let dir =
                std::env::temp_dir().join(format!("pqvcs-m8-gate-fail-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let daemon = BackupCustodyDaemon::new(dir.clone(), &[7u8; 32]).expect("daemon");
            let service = Arc::new(BackupCustodyService::new(daemon));
            let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire");
            let scope_digest = [9u8; 48];
            let daemon_scope = pqvcs_hosted_service::ingress::canonical_scope_digest(&wire);

            let mut signed = SignedSafetyFloors {
                scope: scope_digest,
                floors: SafetyFloors::zero(),
                signature: Vec::new(),
            };
            signed.signature = sha384(&signed.signing_bytes()).to_vec();
            let floor_payload = encode_request(ACTION_PUT_FLOORS, |out| {
                encode_key_field(out, &daemon_scope);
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

            // Intentionally use a mismatched verifier secret so attestation fails
            // after journal write/reread and floor validation have succeeded.
            let custodian =
                BackupCustodyCoverageCustodian::new(service, wire.clone(), "svc".into());
            let wrong_verifier = BackupCustodyReceiptVerifier::new(&[99u8; 32]).expect("verifier");
            let coverage = CustodyBeforeAckCoverage {
                scope: scope_digest,
                recovery_store: MemRecoveryStore::default(),
                custodian,
                floor_auth: AcceptFloorAuth,
                keys: TestKeyCustody,
                receipt_verifier: wrong_verifier,
                separation: test_separation(),
                key_version: 1,
                floors: SafetyFloors::zero(),
                last_acknowledgement: None,
                last_covered_receipt: None,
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

        #[test]
        fn configured_scopes_require_bootstrap_or_pre_enrolled_state() {
            let repo =
                HostedRepositoryIdentity::new([2u8; 16], 1, b"strict".to_vec(), b"sha384".to_vec())
                    .expect("repo");
            let core_a = CoreScope::new(
                [1u8; 16],
                repo.clone(),
                [3u8; 16],
                [4u8; 16],
                b"refs/heads/main".to_vec(),
            )
            .expect("core_a");
            let wire_a = WireScope::new(
                [1u8; 16],
                [2u8; 16],
                [3u8; 16],
                [4u8; 16],
                "refs/heads/main",
            )
            .expect("wire_a");
            let core_b = CoreScope::new(
                [1u8; 16],
                repo,
                [3u8; 16],
                [5u8; 16],
                b"refs/heads/release".to_vec(),
            )
            .expect("core_b");
            let wire_b = WireScope::new(
                [1u8; 16],
                [2u8; 16],
                [3u8; 16],
                [5u8; 16],
                "refs/heads/release",
            )
            .expect("wire_b");

            let configured = BTreeMap::from([
                (wire_a.clone(), core_a.clone()),
                (wire_b.clone(), core_b.clone()),
            ]);

            // Empty enrolled state must be rejected.
            let empty = BTreeMap::new();
            let err = ensure_configured_scopes_enrolled(&configured, &empty)
                .expect_err("unenrolled configured scopes must fail startup");
            assert!(err.contains("ERR_M8_SERVICE_CONFIG"));

            // Partial enrollment (missing wire_b) must be rejected.
            let partial = BTreeMap::from([(wire_a.clone(), core_a.clone())]);
            let err = ensure_configured_scopes_enrolled(&configured, &partial)
                .expect_err("partially enrolled configured scopes must fail startup");
            assert!(err.contains("ERR_M8_SERVICE_CONFIG"));

            // All configured scopes enrolled must succeed.
            let full = BTreeMap::from([(wire_a, core_a), (wire_b, core_b)]);
            ensure_configured_scopes_enrolled(&configured, &full)
                .expect("fully enrolled configured scopes must pass");
        }
        #[derive(Clone, Default)]
        struct SharedMemRecoveryStore {
            inner: Arc<Mutex<Vec<SealedJournalEntry>>>,
            digests: Arc<Mutex<BTreeMap<[u8; 48], u64>>>,
            fail_next_append: Arc<std::sync::atomic::AtomicBool>,
            read_calls: Arc<std::sync::atomic::AtomicU64>,
            digest_lookup_calls: Arc<std::sync::atomic::AtomicU64>,
        }

        impl SharedMemRecoveryStore {
            fn len(&self) -> usize {
                self.inner.lock().unwrap().len()
            }

            fn read_call_count(&self) -> u64 {
                self.read_calls.load(std::sync::atomic::Ordering::SeqCst)
            }

            fn digest_lookup_count(&self) -> u64 {
                self.digest_lookup_calls
                    .load(std::sync::atomic::Ordering::SeqCst)
            }

            fn reset_counters(&self) {
                self.read_calls
                    .store(0, std::sync::atomic::Ordering::SeqCst);
                self.digest_lookup_calls
                    .store(0, std::sync::atomic::Ordering::SeqCst);
            }

            fn clear_digest_index(&self) {
                self.digests.lock().unwrap().clear();
            }

            fn insert_digest_entry(&self, digest: [u8; 48], sequence: u64) {
                self.digests.lock().unwrap().insert(digest, sequence);
            }
        }

        impl RecoveryStore for SharedMemRecoveryStore {
            fn recovery_journal_head(&mut self) -> Result<RecoveryJournalHead, StorageFailure> {
                let guard = self.inner.lock().unwrap();
                Ok(guard.last().map_or(
                    RecoveryJournalHead {
                        sequence: 0,
                        hash: pqvcs_hosted_store::recovery::recovery_genesis(&[9u8; 48]),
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
                if self
                    .fail_next_append
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
                {
                    return Err(StorageFailure::PermissionDenied);
                }
                self.inner.lock().unwrap().push(entry.clone());
                Ok(RecoveryJournalHead {
                    sequence: entry.sequence,
                    hash: entry.entry_hash,
                })
            }
            fn append_recovery_journal_with_digest(
                &mut self,
                entry: &SealedJournalEntry,
                receipt: &CustodyReceipt,
                coverage_digest: &[u8; 48],
            ) -> Result<RecoveryJournalHead, StorageFailure> {
                let head = self.append_recovery_journal(entry, receipt)?;
                self.digests
                    .lock()
                    .unwrap()
                    .entry(*coverage_digest)
                    .or_insert(entry.sequence);
                Ok(head)
            }
            fn lookup_recovery_journal_digest(
                &mut self,
                coverage_digest: &[u8; 48],
            ) -> Result<pqvcs_hosted_store::recovery::RecoveryJournalDigestLookup, StorageFailure>
            {
                self.digest_lookup_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let digests = self.digests.lock().unwrap();
                Ok(pqvcs_hosted_store::recovery::RecoveryJournalDigestLookup {
                    matched_sequence: digests.get(coverage_digest).copied(),
                    lowest_indexed_sequence: digests.values().copied().min(),
                })
            }
            fn record_recovery_journal_digests(
                &mut self,
                entries: &[([u8; 48], u64)],
            ) -> Result<(), StorageFailure> {
                let mut digests = self.digests.lock().unwrap();
                for (digest, sequence) in entries {
                    digests.entry(*digest).or_insert(*sequence);
                }
                Ok(())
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
                self.read_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let guard = self.inner.lock().unwrap();
                Ok(guard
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

        fn seed_test_floors(
            service: &Arc<BackupCustodyService>,
            wire: &WireScope,
            scope: [u8; 48],
        ) {
            let daemon_scope = pqvcs_hosted_service::ingress::canonical_scope_digest(wire);
            let mut signed = SignedSafetyFloors {
                scope,
                floors: SafetyFloors::zero(),
                signature: Vec::new(),
            };
            signed.signature = sha384(&signed.signing_bytes()).to_vec();
            let floor_payload = encode_request(ACTION_PUT_FLOORS, |out| {
                encode_key_field(out, &daemon_scope);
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
        }

        fn sample_receipt(revision: u64, tag: &[u8]) -> FencedCommitReceipt {
            FencedCommitReceipt {
                revision,
                fence: FenceToken::new(revision),
                result: b"ok".to_vec(),
                state_digest: sha384(tag),
                audit_digest: sha384(tag),
                outbox_digest: [0; 48],
                quota_digest: [0; 48],
                effect_digest: sha384(tag),
            }
        }

        #[test]
        fn restart_and_dual_custodian_reconcile_without_collision() {
            let dir = std::env::temp_dir()
                .join(format!("pqvcs-m8-gate-d1-restart-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let secret = [7u8; 32];
            let scope_digest = [9u8; 48];
            let key_bytes = [0x42u8; 32];
            let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire");
            let recovery_store = SharedMemRecoveryStore::default();
            let commit_1 = sample_receipt(1, b"req-ok");
            let commit_2 = sample_receipt(2, b"req-after-restart");

            // Run 1: commit req-ok using two in-process custodians sharing one BackupCustodyService.
            {
                let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
                let service = Arc::new(BackupCustodyService::new(daemon));
                seed_test_floors(&service, &wire, scope_digest);

                let custodian_a = BackupCustodyCoverageCustodian::new(
                    Arc::clone(&service),
                    wire.clone(),
                    "svc-a".into(),
                );
                let custodian_b = BackupCustodyCoverageCustodian::new(
                    Arc::clone(&service),
                    wire.clone(),
                    "svc-b".into(),
                );
                assert_eq!(custodian_b.journal_head(&scope_digest).unwrap().sequence, 0);

                let mut coverage = CustodyBeforeAckCoverage {
                    scope: scope_digest,
                    recovery_store: recovery_store.clone(),
                    custodian: custodian_a,
                    floor_auth: AcceptFloorAuth,
                    keys: ScopedRecoveryKeyCustody::new(scope_digest, 1, &key_bytes).unwrap(),
                    receipt_verifier: BackupCustodyReceiptVerifier::new(&secret).unwrap(),
                    separation: test_separation(),
                    key_version: 1,
                    floors: SafetyFloors::zero(),
                    last_acknowledgement: None,
                    last_covered_receipt: None,
                };
                assert!(coverage.covers_commit(&commit_1).unwrap());
                assert_eq!(custodian_b.journal_head(&scope_digest).unwrap().sequence, 1);
            }

            // Run 2 (simulated restart): drop and reconstruct daemon, service, and coverage.
            {
                let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
                let service = Arc::new(BackupCustodyService::new(daemon));
                let custodian = BackupCustodyCoverageCustodian::new(
                    Arc::clone(&service),
                    wire.clone(),
                    "svc-restarted".into(),
                );
                let mut coverage = CustodyBeforeAckCoverage {
                    scope: scope_digest,
                    recovery_store: recovery_store.clone(),
                    custodian: custodian.clone(),
                    floor_auth: AcceptFloorAuth,
                    keys: ScopedRecoveryKeyCustody::new(scope_digest, 1, &key_bytes).unwrap(),
                    receipt_verifier: BackupCustodyReceiptVerifier::new(&secret).unwrap(),
                    separation: test_separation(),
                    key_version: 1,
                    floors: SafetyFloors::zero(),
                    last_acknowledgement: None,
                    last_covered_receipt: None,
                };
                // Retry of req-ok after restart must succeed without JournalConflict or duplicate append.
                assert!(coverage.covers_commit(&commit_1).unwrap());
                assert_eq!(recovery_store.len(), 1);
                assert_eq!(custodian.journal_head(&scope_digest).unwrap().sequence, 1);

                // New commit after restart must succeed at seq=2 without retry-cache collision.
                assert!(coverage.covers_commit(&commit_2).unwrap());
                assert_eq!(recovery_store.len(), 2);
                assert_eq!(custodian.journal_head(&scope_digest).unwrap().sequence, 2);
            }

            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn mid_coverage_failure_reconciles_independent_copy_with_randomized_aead() {
            let dir = std::env::temp_dir()
                .join(format!("pqvcs-m8-gate-d4-reconcile-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let secret = [7u8; 32];
            let scope_digest = [9u8; 48];
            let key_bytes = [0x55u8; 32];
            let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire");
            let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
            let service = Arc::new(BackupCustodyService::new(daemon));
            seed_test_floors(&service, &wire, scope_digest);

            let recovery_store = SharedMemRecoveryStore::default();
            recovery_store
                .fail_next_append
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let custodian =
                BackupCustodyCoverageCustodian::new(Arc::clone(&service), wire, "svc".into());
            let mut coverage = CustodyBeforeAckCoverage {
                scope: scope_digest,
                recovery_store: recovery_store.clone(),
                custodian: custodian.clone(),
                floor_auth: AcceptFloorAuth,
                keys: ScopedRecoveryKeyCustody::new(scope_digest, 1, &key_bytes).unwrap(),
                receipt_verifier: BackupCustodyReceiptVerifier::new(&secret).unwrap(),
                separation: test_separation(),
                key_version: 1,
                floors: SafetyFloors::zero(),
                last_acknowledgement: None,
                last_covered_receipt: None,
            };

            let commit_1 = sample_receipt(1, b"req-crash-mid-coverage");
            let commit_other = sample_receipt(2, b"req-different");

            // Attempt 1: daemon persists seq=1 with randomized AES-GCM nonce, local append fails.
            assert!(!coverage.covers_commit(&commit_1).unwrap());
            assert_eq!(custodian.journal_head(&scope_digest).unwrap().sequence, 1);
            assert_eq!(recovery_store.len(), 0);

            // A different commit must NOT reconcile against commit_1's independent entry.
            assert!(!coverage.covers_commit(&commit_other).unwrap());
            assert_eq!(recovery_store.len(), 0);

            // Attempt 2: retrying commit_1 reconciles the existing independent seq=1 entry.
            assert!(coverage.covers_commit(&commit_1).unwrap());
            assert_eq!(custodian.journal_head(&scope_digest).unwrap().sequence, 1);
            assert_eq!(recovery_store.len(), 1);
            assert_eq!(
                custodian.journal_head(&scope_digest).unwrap(),
                recovery_store.clone().recovery_journal_head().unwrap()
            );

            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn interleaved_and_post_restart_retries_do_not_append_duplicate_journal_entries() {
            let dir =
                std::env::temp_dir().join(format!("pqvcs-m8-gate-d5-dedup-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let secret = [7u8; 32];
            let scope_digest = [9u8; 48];
            let key_bytes = [0x77u8; 32];
            let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire");
            let recovery_store = SharedMemRecoveryStore::default();
            let commit_1 = sample_receipt(1, b"req-1");
            let commit_2 = sample_receipt(2, b"req-2");

            {
                let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
                let service = Arc::new(BackupCustodyService::new(daemon));
                seed_test_floors(&service, &wire, scope_digest);
                let custodian = BackupCustodyCoverageCustodian::new(
                    Arc::clone(&service),
                    wire.clone(),
                    "svc".into(),
                );
                let mut coverage = CustodyBeforeAckCoverage {
                    scope: scope_digest,
                    recovery_store: recovery_store.clone(),
                    custodian: custodian.clone(),
                    floor_auth: AcceptFloorAuth,
                    keys: ScopedRecoveryKeyCustody::new(scope_digest, 1, &key_bytes).unwrap(),
                    receipt_verifier: BackupCustodyReceiptVerifier::new(&secret).unwrap(),
                    separation: test_separation(),
                    key_version: 1,
                    floors: SafetyFloors::zero(),
                    last_acknowledgement: None,
                    last_covered_receipt: None,
                };

                assert!(coverage.covers_commit(&commit_1).unwrap());
                assert!(coverage.covers_commit(&commit_2).unwrap());
                assert_eq!(recovery_store.len(), 2);
                assert_eq!(custodian.journal_head(&scope_digest).unwrap().sequence, 2);

                // In-process interleaved retry of req-1 must NOT append seq=3.
                assert!(coverage.covers_commit(&commit_1).unwrap());
                assert_eq!(recovery_store.len(), 2);
                assert_eq!(custodian.journal_head(&scope_digest).unwrap().sequence, 2);
            }

            // Reconstruct after restart and retry req-1 again: heads must remain at seq=2.
            {
                let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
                let service = Arc::new(BackupCustodyService::new(daemon));
                let custodian = BackupCustodyCoverageCustodian::new(
                    Arc::clone(&service),
                    wire,
                    "svc-restarted".into(),
                );
                let mut coverage = CustodyBeforeAckCoverage {
                    scope: scope_digest,
                    recovery_store: recovery_store.clone(),
                    custodian: custodian.clone(),
                    floor_auth: AcceptFloorAuth,
                    keys: ScopedRecoveryKeyCustody::new(scope_digest, 1, &key_bytes).unwrap(),
                    receipt_verifier: BackupCustodyReceiptVerifier::new(&secret).unwrap(),
                    separation: test_separation(),
                    key_version: 1,
                    floors: SafetyFloors::zero(),
                    last_acknowledgement: None,
                    last_covered_receipt: None,
                };

                assert!(coverage.covers_commit(&commit_1).unwrap());
                assert_eq!(recovery_store.len(), 2);
                assert_eq!(custodian.journal_head(&scope_digest).unwrap().sequence, 2);
            }

            let _ = fs::remove_dir_all(&dir);
        }

        struct CountingKeyCustody {
            inner: ScopedRecoveryKeyCustody,
            decrypt_calls: Arc<std::sync::atomic::AtomicU64>,
        }

        impl RecoveryKeyCustody for CountingKeyCustody {
            fn active_key_version(
                &self,
                scope: &[u8; 48],
            ) -> Result<u64, pqvcs_hosted_store::recovery::RecoveryError> {
                self.inner.active_key_version(scope)
            }
            fn key_available(&self, scope: &[u8; 48], key_version: u64) -> bool {
                self.inner.key_available(scope, key_version)
            }
            fn encrypt(
                &self,
                scope: &[u8; 48],
                key_version: u64,
                aad: &[u8],
                plaintext: &[u8],
            ) -> Result<Vec<u8>, pqvcs_hosted_store::recovery::RecoveryError> {
                self.inner.encrypt(scope, key_version, aad, plaintext)
            }
            fn decrypt(
                &self,
                scope: &[u8; 48],
                key_version: u64,
                aad: &[u8],
                ciphertext: &[u8],
            ) -> Result<Vec<u8>, pqvcs_hosted_store::recovery::RecoveryError> {
                self.decrypt_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.inner.decrypt(scope, key_version, aad, ciphertext)
            }
            fn rotate_key(
                &self,
                scope: &[u8; 48],
                previous_version: u64,
                new_version: u64,
            ) -> Result<WrappedRecoveryKey, pqvcs_hosted_store::recovery::RecoveryError>
            {
                self.inner.rotate_key(scope, previous_version, new_version)
            }
        }

        #[test]
        fn indexed_digest_lookup_avoids_full_journal_scan_on_new_commits_and_retries() {
            let dir = std::env::temp_dir()
                .join(format!("pqvcs-m8-digest-index-o1-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let secret = [7u8; 32];
            let scope_digest = [9u8; 48];
            let key_bytes = [0x61u8; 32];
            let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire");
            let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
            let service = Arc::new(BackupCustodyService::new(daemon));
            seed_test_floors(&service, &wire, scope_digest);
            let custodian =
                BackupCustodyCoverageCustodian::new(Arc::clone(&service), wire, "svc".into());
            let recovery_store = SharedMemRecoveryStore::default();
            let decrypt_calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let mut coverage = CustodyBeforeAckCoverage {
                scope: scope_digest,
                recovery_store: recovery_store.clone(),
                custodian: custodian.clone(),
                floor_auth: AcceptFloorAuth,
                keys: CountingKeyCustody {
                    inner: ScopedRecoveryKeyCustody::new(scope_digest, 1, &key_bytes).unwrap(),
                    decrypt_calls: Arc::clone(&decrypt_calls),
                },
                receipt_verifier: BackupCustodyReceiptVerifier::new(&secret).unwrap(),
                separation: test_separation(),
                key_version: 1,
                floors: SafetyFloors::zero(),
                last_acknowledgement: None,
                last_covered_receipt: None,
            };

            let commit_1 = sample_receipt(1, b"req-0001");
            assert!(coverage.covers_commit(&commit_1).unwrap());
            for seq in 2..=256u64 {
                let tag = format!("req-{seq:04}");
                let commit = sample_receipt(seq, tag.as_bytes());
                assert!(coverage.covers_commit(&commit).unwrap());
            }
            assert_eq!(recovery_store.len(), 256);

            // Measure a fresh commit (seq 257): must perform 1 digest lookup, 0 journal reads, 0 decryptions.
            recovery_store.reset_counters();
            decrypt_calls.store(0, std::sync::atomic::Ordering::SeqCst);
            let commit_257 = sample_receipt(257, b"req-0257");
            assert!(coverage.covers_commit(&commit_257).unwrap());
            assert_eq!(recovery_store.len(), 257);
            assert_eq!(recovery_store.digest_lookup_count(), 1);
            assert_eq!(recovery_store.read_call_count(), 0);
            assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

            // Measure an interleaved retry of sequence 1: at most 2 single-entry reads and 1 decryption.
            recovery_store.reset_counters();
            decrypt_calls.store(0, std::sync::atomic::Ordering::SeqCst);
            assert!(coverage.covers_commit(&commit_1).unwrap());
            assert_eq!(recovery_store.len(), 257);
            assert_eq!(recovery_store.digest_lookup_count(), 1);
            assert!(
                recovery_store.read_call_count() <= 2,
                "expected <= 2 single-entry reads, got {}",
                recovery_store.read_call_count()
            );
            assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

            // Measure retry of the current head (seq 257): only 1 single-entry read and 1 decryption.
            recovery_store.reset_counters();
            decrypt_calls.store(0, std::sync::atomic::Ordering::SeqCst);
            assert!(coverage.covers_commit(&commit_257).unwrap());
            assert_eq!(recovery_store.len(), 257);
            assert_eq!(recovery_store.digest_lookup_count(), 1);
            assert_eq!(recovery_store.read_call_count(), 1);
            assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn legacy_unindexed_journal_backfills_on_retry_then_resolves_in_o1() {
            let dir =
                std::env::temp_dir().join(format!("pqvcs-m8-digest-legacy-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let secret = [7u8; 32];
            let scope_digest = [9u8; 48];
            let key_bytes = [0x62u8; 32];
            let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire");
            let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
            let service = Arc::new(BackupCustodyService::new(daemon));
            seed_test_floors(&service, &wire, scope_digest);
            let custodian =
                BackupCustodyCoverageCustodian::new(Arc::clone(&service), wire, "svc".into());
            let recovery_store = SharedMemRecoveryStore::default();
            let decrypt_calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let mut coverage = CustodyBeforeAckCoverage {
                scope: scope_digest,
                recovery_store: recovery_store.clone(),
                custodian: custodian.clone(),
                floor_auth: AcceptFloorAuth,
                keys: CountingKeyCustody {
                    inner: ScopedRecoveryKeyCustody::new(scope_digest, 1, &key_bytes).unwrap(),
                    decrypt_calls: Arc::clone(&decrypt_calls),
                },
                receipt_verifier: BackupCustodyReceiptVerifier::new(&secret).unwrap(),
                separation: test_separation(),
                key_version: 1,
                floors: SafetyFloors::zero(),
                last_acknowledgement: None,
                last_covered_receipt: None,
            };

            let commit_1 = sample_receipt(1, b"legacy-1");
            let commit_5 = sample_receipt(5, b"legacy-5");
            for seq in 1..=10u64 {
                let tag = format!("legacy-{seq}");
                let commit = sample_receipt(seq, tag.as_bytes());
                assert!(coverage.covers_commit(&commit).unwrap());
            }
            assert_eq!(recovery_store.len(), 10);

            // Simulate upgrade from a pre-existing unindexed recovery journal.
            recovery_store.clear_digest_index();
            recovery_store.reset_counters();
            decrypt_calls.store(0, std::sync::atomic::Ordering::SeqCst);

            // First retry of legacy entry 5 scans unindexed tail (10..=5) and backfills it.
            assert!(coverage.covers_commit(&commit_5).unwrap());
            assert_eq!(recovery_store.len(), 10);
            assert!(recovery_store.read_call_count() >= 1);

            // Subsequent retry of legacy entry 5 resolves in O(1) via the backfilled index.
            recovery_store.reset_counters();
            decrypt_calls.store(0, std::sync::atomic::Ordering::SeqCst);
            assert!(coverage.covers_commit(&commit_5).unwrap());
            assert_eq!(recovery_store.digest_lookup_count(), 1);
            assert_eq!(recovery_store.read_call_count(), 2);
            assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

            // Retrying legacy entry 1 scans only the remaining unindexed range (4..=1) and backfills to seq 1.
            recovery_store.reset_counters();
            decrypt_calls.store(0, std::sync::atomic::Ordering::SeqCst);
            assert!(coverage.covers_commit(&commit_1).unwrap());
            assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 4);

            // Now lowest_indexed_sequence == Some(1), so a fresh commit performs 0 reads and 0 decryptions.
            recovery_store.reset_counters();
            decrypt_calls.store(0, std::sync::atomic::Ordering::SeqCst);
            let commit_11 = sample_receipt(11, b"post-upgrade-11");
            assert!(coverage.covers_commit(&commit_11).unwrap());
            assert_eq!(recovery_store.len(), 11);
            assert_eq!(recovery_store.digest_lookup_count(), 1);
            assert_eq!(recovery_store.read_call_count(), 0);
            assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn tampered_digest_index_fails_closed() {
            let dir =
                std::env::temp_dir().join(format!("pqvcs-m8-digest-tamper-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let secret = [7u8; 32];
            let scope_digest = [9u8; 48];
            let key_bytes = [0x63u8; 32];
            let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire");
            let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
            let service = Arc::new(BackupCustodyService::new(daemon));
            seed_test_floors(&service, &wire, scope_digest);
            let custodian =
                BackupCustodyCoverageCustodian::new(Arc::clone(&service), wire, "svc".into());
            let recovery_store = SharedMemRecoveryStore::default();
            let mut coverage = CustodyBeforeAckCoverage {
                scope: scope_digest,
                recovery_store: recovery_store.clone(),
                custodian,
                floor_auth: AcceptFloorAuth,
                keys: ScopedRecoveryKeyCustody::new(scope_digest, 1, &key_bytes).unwrap(),
                receipt_verifier: BackupCustodyReceiptVerifier::new(&secret).unwrap(),
                separation: test_separation(),
                key_version: 1,
                floors: SafetyFloors::zero(),
                last_acknowledgement: None,
                last_covered_receipt: None,
            };

            let commit_1 = sample_receipt(1, b"commit-1");
            let commit_2 = sample_receipt(2, b"commit-2");
            assert!(coverage.covers_commit(&commit_1).unwrap());
            assert!(coverage.covers_commit(&commit_2).unwrap());

            // Tamper index: point commit_1's digest to sequence 2 (wrong plaintext).
            let digest_1 = commit_coverage_digest(&commit_1);
            recovery_store.insert_digest_entry(digest_1, 2);
            assert!(!coverage.covers_commit(&commit_1).unwrap());

            // Tamper index: point commit_1's digest beyond local_head.sequence.
            recovery_store.insert_digest_entry(digest_1, 99);
            assert!(!coverage.covers_commit(&commit_1).unwrap());

            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn n512_100_consecutive_commits_run_in_o1_with_zero_decryptions() {
            let dir = std::env::temp_dir()
                .join(format!("pqvcs-m8-digest-bench-n512-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let secret = [7u8; 32];
            let scope_digest = [9u8; 48];
            let key_bytes = [0x64u8; 32];
            let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire");
            let daemon = BackupCustodyDaemon::new(dir.clone(), &secret).expect("daemon");
            let service = Arc::new(BackupCustodyService::new(daemon));
            seed_test_floors(&service, &wire, scope_digest);
            let custodian =
                BackupCustodyCoverageCustodian::new(Arc::clone(&service), wire, "svc".into());
            let recovery_store = SharedMemRecoveryStore::default();
            let decrypt_calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let mut coverage = CustodyBeforeAckCoverage {
                scope: scope_digest,
                recovery_store: recovery_store.clone(),
                custodian,
                floor_auth: AcceptFloorAuth,
                keys: CountingKeyCustody {
                    inner: ScopedRecoveryKeyCustody::new(scope_digest, 1, &key_bytes).unwrap(),
                    decrypt_calls: Arc::clone(&decrypt_calls),
                },
                receipt_verifier: BackupCustodyReceiptVerifier::new(&secret).unwrap(),
                separation: test_separation(),
                key_version: 1,
                floors: SafetyFloors::zero(),
                last_acknowledgement: None,
                last_covered_receipt: None,
            };

            // Seed N = 512 existing journal entries.
            for seq in 1..=512u64 {
                let tag = format!("seed-{seq:04}");
                let commit = sample_receipt(seq, tag.as_bytes());
                assert!(coverage.covers_commit(&commit).unwrap());
            }
            assert_eq!(recovery_store.len(), 512);

            // Measure 100 consecutive commits starting at N = 512.
            recovery_store.reset_counters();
            decrypt_calls.store(0, std::sync::atomic::Ordering::SeqCst);
            let started = std::time::Instant::now();
            for seq in 513..=612u64 {
                let tag = format!("bench-{seq:04}");
                let commit = sample_receipt(seq, tag.as_bytes());
                assert!(coverage.covers_commit(&commit).unwrap());
            }
            let elapsed = started.elapsed();

            assert_eq!(recovery_store.len(), 612);
            assert_eq!(recovery_store.digest_lookup_count(), 100);
            assert_eq!(recovery_store.read_call_count(), 0);
            assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
            eprintln!(
                "BENCH_N512_100_COMMITS: elapsed_ms={:.2} digest_lookups=100 journal_reads=0 decryptions=0",
                elapsed.as_secs_f64() * 1000.0
            );

            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn sev1_write_freeze_blocks_inline_enroll_and_audit_checkpoint_verifies_across_reopen() {
            use pqvcs_hosted_service::payload;
            use pqvcs_hosted_store::{
                HostedAuditReplay, PendingResolution, StateCommit, StateSnapshot,
            };
            use pqvcs_kernel::crypto::{KeyPair, Profile};
            use pqvcs_kernel::record::{HostedPolicyRelease, SignedRecord, StoredRecord};
            use pqvcs_server_core::change_proof::canonical_policy_digest;
            use pqvcs_server_core::hosted_enrollment::{
                EvidenceClass, HostedGrant, RetentionTerms, TransferChoices, TransferKind,
            };
            use pqvcs_server_core::hosted_incident::{IncidentTrigger, RecoveryApproval};
            use pqvcs_server_core::hosted_operations::AuditCheckpoint;

            type IntentKey = (Vec<u8>, Vec<u8>);
            type IntentEntry = (OperationIntent, Option<FencedCommitReceipt>);

            #[derive(Default)]
            struct InMemCpState {
                state: Option<(u64, u64, Vec<u8>)>,
                journal: BTreeMap<u64, Vec<u8>>,
                intents: BTreeMap<IntentKey, IntentEntry>,
                audits: Vec<Vec<u8>>,
                commits: usize,
            }

            #[derive(Clone, Default)]
            struct InMemCpStore(Arc<Mutex<InMemCpState>>);

            impl InMemCpStore {
                fn commits(&self) -> usize {
                    self.0.lock().unwrap().commits
                }
                fn audits(&self) -> usize {
                    self.0.lock().unwrap().audits.len()
                }
            }

            impl HostedStateStore for InMemCpStore {
                fn load(
                    &mut self,
                    _subject: &[u8],
                ) -> Result<Option<StateSnapshot>, StorageFailure> {
                    Ok(self
                        .0
                        .lock()
                        .unwrap()
                        .state
                        .as_ref()
                        .map(|(revision, fence, bytes)| StateSnapshot {
                            revision: *revision,
                            fence: FenceToken::new(*fence),
                            bytes: bytes.clone(),
                        }))
                }
                fn commit(
                    &mut self,
                    _subject: &[u8],
                    _expected_revision: u64,
                    _expected_fence: FenceToken,
                    _next_fence: FenceToken,
                    _bytes: &[u8],
                    _audit: &[u8],
                    _outbox: &[Vec<u8>],
                ) -> Result<StateCommit, StorageFailure> {
                    Err(StorageFailure::PermissionDenied)
                }
                fn load_journal(
                    &mut self,
                    subject: &[u8],
                ) -> Result<Option<pqvcs_hosted_store::JournalSnapshot>, StorageFailure>
                {
                    let entries = self
                        .0
                        .lock()
                        .unwrap()
                        .journal
                        .iter()
                        .map(|(sequence, payload)| pqvcs_hosted_store::JournalEntry {
                            sequence: *sequence,
                            payload: payload.clone(),
                        })
                        .collect();
                    Ok(self
                        .load(subject)?
                        .map(|head| pqvcs_hosted_store::JournalSnapshot { head, entries }))
                }
                fn append_journal(
                    &mut self,
                    _subject: &[u8],
                    _expected_revision: u64,
                    _expected_fence: FenceToken,
                    _next_fence: FenceToken,
                    _head: &[u8],
                    _event: &[u8],
                    _audit: &[u8],
                    _outbox: &[Vec<u8>],
                ) -> Result<StateCommit, StorageFailure> {
                    Err(StorageFailure::PermissionDenied)
                }
                fn resolve(
                    &mut self,
                    _operation: &[u8],
                    _request_id: &[u8],
                ) -> Result<PendingResolution, StorageFailure> {
                    Ok(PendingResolution::Absent)
                }
                fn reserve_pending(
                    &mut self,
                    _operation: &[u8],
                    _request_id: &[u8],
                    _subject: &[u8],
                    _request_digest: [u8; 48],
                ) -> Result<(), StorageFailure> {
                    Err(StorageFailure::PermissionDenied)
                }
                fn complete_pending(
                    &mut self,
                    _operation: &[u8],
                    _request_id: &[u8],
                    _request_digest: [u8; 48],
                    _result: &[u8],
                    _audit: &[u8],
                    _outbox: &[Vec<u8>],
                ) -> Result<(), StorageFailure> {
                    Err(StorageFailure::PermissionDenied)
                }
            }

            impl HostedAuditReplay for InMemCpStore {
                fn read_audit_payloads(
                    &mut self,
                    _subject: &[u8],
                ) -> Result<Vec<Vec<u8>>, StorageFailure> {
                    Ok(self.0.lock().unwrap().audits.clone())
                }
            }

            impl FencedTransactionStore for InMemCpStore {
                fn resolve_operation(
                    &mut self,
                    operation: &[u8],
                    request_id: &[u8],
                ) -> Result<pqvcs_hosted_store::transaction::FencedResolution, StorageFailure>
                {
                    let inner = self.0.lock().unwrap();
                    match inner
                        .intents
                        .get(&(operation.to_vec(), request_id.to_vec()))
                    {
                        None => Ok(pqvcs_hosted_store::transaction::FencedResolution::Absent),
                        Some((intent, None)) => {
                            Ok(pqvcs_hosted_store::transaction::FencedResolution::Pending {
                                intent: intent.clone(),
                                reservation_fence: 0,
                            })
                        }
                        Some((intent, Some(receipt))) => Ok(
                            pqvcs_hosted_store::transaction::FencedResolution::Committed {
                                intent: intent.clone(),
                                receipt: Box::new(receipt.clone()),
                            },
                        ),
                    }
                }
                fn reserve_operation(
                    &mut self,
                    intent: &OperationIntent,
                    _commit: &CommitInput,
                ) -> Result<(), StorageFailure> {
                    let mut inner = self.0.lock().unwrap();
                    inner.intents.insert(
                        (intent.operation.clone(), intent.request_id.clone()),
                        (intent.clone(), None),
                    );
                    Ok(())
                }
                fn write_no_replace(
                    &mut self,
                    _path: &pqvcs_server_core::storage::StoragePath,
                    bytes: &[u8],
                ) -> Result<pqvcs_hosted_store::transaction::ImmutableWriteReceipt, StorageFailure>
                {
                    Ok(pqvcs_hosted_store::transaction::ImmutableWriteReceipt {
                        generation: 1,
                        fence: FenceToken::new(1),
                        digest: sha384(bytes),
                        existed: false,
                    })
                }
                fn delete_no_replace(
                    &mut self,
                    _path: &pqvcs_server_core::storage::StoragePath,
                    _expected_generation: u64,
                    _expected_fence: FenceToken,
                ) -> Result<(), StorageFailure> {
                    Ok(())
                }
                fn commit_operation(
                    &mut self,
                    intent: &OperationIntent,
                    _objects: &[pqvcs_hosted_store::transaction::ImmutableObject],
                    commit: &CommitInput,
                ) -> Result<FencedCommitReceipt, StorageFailure> {
                    let mut inner = self.0.lock().unwrap();
                    let revision = commit.expected_revision + 1;
                    let fence = commit.expected_fence.get() + 1;
                    inner.state = Some((revision, fence, commit.state.clone()));
                    for (idx, legacy_entry) in commit.journal_backfill.iter().enumerate() {
                        inner.journal.insert((idx as u64) + 1, legacy_entry.clone());
                    }
                    if let Some(entry) = &commit.journal_entry {
                        inner.journal.insert(revision, entry.clone());
                    }
                    inner.audits.push(commit.audit.clone());
                    inner.commits += 1;
                    let receipt = FencedCommitReceipt {
                        revision,
                        fence: FenceToken::new(fence),
                        result: commit.result.clone(),
                        state_digest: sha384(&commit.state),
                        audit_digest: sha384(&commit.audit),
                        outbox_digest: sha384(b"outbox"),
                        quota_digest: sha384(b"quota"),
                        effect_digest: sha384(
                            &[&commit.state[..], &commit.result[..], &commit.audit[..]].concat(),
                        ),
                    };
                    inner.intents.insert(
                        (intent.operation.clone(), intent.request_id.clone()),
                        (intent.clone(), Some(receipt.clone())),
                    );
                    Ok(receipt)
                }
            }

            struct ArcControlPlane(Arc<ControlPlaneService<InMemCpStore>>);
            impl ServiceHandler for ArcControlPlane {
                fn handle(
                    &self,
                    role: PeerRole,
                    request: HostedRequest,
                ) -> Result<HostedResponse, TransportError> {
                    self.0.handle(role, request)
                }
                fn handle_authenticated(
                    &self,
                    role: PeerRole,
                    identity: &str,
                    request: HostedRequest,
                ) -> Result<HostedResponse, TransportError> {
                    self.0.handle_authenticated(role, identity, request)
                }
            }

            let core_scope = CoreScope::new(
                [1; 16],
                HostedRepositoryIdentity::new(
                    [2; 16],
                    1,
                    b"sha384".to_vec(),
                    Profile::Strict.id().to_vec(),
                )
                .unwrap(),
                [3; 16],
                [4; 16],
                b"refs/heads/main".to_vec(),
            )
            .unwrap();
            let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire");
            let scope_digest = hosted_scope_digest(&core_scope).expect("scope digest");
            let configured_scopes = BTreeMap::from([(wire.clone(), core_scope.clone())]);

            let key = KeyPair::generate(Profile::Strict).unwrap();
            let transfers = TransferChoices::none()
                .with(TransferKind::PolicyDistribution)
                .with(TransferKind::ReviewSharing);
            let preview = EnrollmentPreview::new(
                core_scope.clone(),
                *key.key_id().as_bytes(),
                BTreeSet::from([
                    HostedGrant::EnrolledReader,
                    HostedGrant::PolicyPublisher,
                    HostedGrant::Reviewer,
                ]),
                transfers,
                BTreeSet::from([
                    EvidenceClass::PolicyReleases,
                    EvidenceClass::AcceptedProofBytes,
                    EvidenceClass::RefusalReports,
                    EvidenceClass::ReviewEvents,
                ]),
                RetentionTerms {
                    retention_ms: 30_000,
                    cancellation_export_ms: 5_000,
                },
                [5; 48],
            )
            .unwrap()
            .encode_vec()
            .unwrap();
            let policy_bytes = b"sev1-policy-0".to_vec();
            let policy_digest = canonical_policy_digest(&policy_bytes);
            let policy_record = HostedPolicyRelease {
                team_id: core_scope.team_id.to_vec(),
                repository: core_scope.repository.repository_id.to_vec(),
                branch_or_target: core_scope.target.clone(),
                policy_id: vec![8; 48],
                epoch: 0,
                version: 0,
                policy_digest: policy_digest.to_vec(),
                predecessor_policy_digest: Vec::new(),
                policy_bytes,
            };
            let signed_policy = SignedRecord::sign(&policy_record, &key, Profile::Strict).unwrap();
            let policy_release = StoredRecord::from_signed(&signed_policy).encode().unwrap();
            let key_file = PublicKeyFile {
                key: key.public().clone(),
            }
            .encode()
            .unwrap();
            let policy_req = HostedRequest {
                scope: wire.clone(),
                operation: "policy-publish".to_owned(),
                request_id: b"req-sev1-policy".to_vec(),
                expected_revision: 0,
                payload: payload::policy(&wire, &key_file, &policy_release),
            };

            let store = InMemCpStore::default();
            let control_plane = Arc::new(ControlPlaneService::open(store.clone()).unwrap());
            control_plane
                .install_transaction_coordinator(
                    store.clone(),
                    AcceptCoverage,
                    ControlPlaneOperationsAudit::new(scope_digest, 1_500).expect("audit binding"),
                )
                .unwrap();
            let bootstrap_resp = control_plane
                .enroll_bootstrap(
                    "alice",
                    b"req-sev1-bootstrap".to_vec(),
                    &preview,
                    &["alice"],
                )
                .expect("bootstrap enroll");
            assert_eq!(bootstrap_resp.outcome, "host-accepted");
            assert_eq!(store.commits(), 1);
            assert_eq!(store.audits(), 1);

            let (mut ops, outer_audit_commits) = test_ops_and_committer();
            let incident_digest = [0x44; 48];
            let plan_digest = [0x55; 48];
            ops.route_incident(
                IncidentTrigger::RollbackEvidence,
                incident_digest,
                scope_digest,
                1_000,
            )
            .expect("route SEV1 write freeze");

            let cp_source = Arc::clone(&control_plane);
            let gate = ProductionMutationGate::new(
                ArcControlPlane(Arc::clone(&control_plane)),
                scope_digest,
                1_500,
                ops,
                test_bindings(),
                RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).unwrap(),
                Some(TransactionCoordinator::new(
                    MemTxStore::default(),
                    AcceptCoverage,
                )),
            )
            .with_configured_scopes(&configured_scopes)
            .unwrap()
            .with_audit_source(Arc::new(move || cp_source.audit_chains()))
            .unwrap();

            // 1. Active SEV1 write freeze must refuse inline policy-publish before any durable commit.
            let frozen_err = gate
                .handle_authenticated(PeerRole::Client, "alice", policy_req.clone())
                .expect_err("SEV1 write freeze must refuse inline policy-publish");
            assert!(
                frozen_err.to_string().contains("ERR_M8_WRITE_FROZEN"),
                "unexpected error: {frozen_err}"
            );
            assert_eq!(store.commits(), 1, "frozen mutation must not commit state");
            assert_eq!(store.audits(), 1, "frozen mutation must not commit audit");

            // 2. Lift write freeze with dual approval, then publish policy and capture AuditCheckpoint.
            let approvals = [
                RecoveryApproval {
                    incident_digest,
                    scope_digest,
                    recovery_plan_digest: plan_digest,
                    actor_alias: [0x11; 16],
                    role: IncidentRole::RecoveryOwner,
                    approval_digest: [0x21; 48],
                    not_before_ms: 1_000,
                    approved_at_ms: 1_100,
                    expires_at_ms: 5_000,
                    revoked: false,
                },
                RecoveryApproval {
                    incident_digest,
                    scope_digest,
                    recovery_plan_digest: plan_digest,
                    actor_alias: [0x12; 16],
                    role: IncidentRole::SecurityCustodyOwner,
                    approval_digest: [0x22; 48],
                    not_before_ms: 1_000,
                    approved_at_ms: 1_100,
                    expires_at_ms: 5_000,
                    revoked: false,
                },
            ];
            gate.operations
                .lock()
                .unwrap()
                .lift_write_freeze_with_dual_approval(
                    &approvals,
                    incident_digest,
                    scope_digest,
                    plan_digest,
                    1_200,
                )
                .expect("lift SEV1 write freeze");

            let accepted = gate
                .handle_authenticated(PeerRole::Client, "alice", policy_req)
                .expect("policy-publish after freeze lift");
            assert_eq!(accepted.outcome, "host-accepted");
            assert_eq!(store.commits(), 2);
            assert_eq!(store.audits(), 2);
            assert_eq!(outer_audit_commits.commits(), 0);

            let checkpoint = gate
                .operations
                .lock()
                .unwrap()
                .audit_checkpoint(scope_digest, 2_000)
                .expect("capture independent AuditCheckpoint after inline mutation");
            assert_eq!(checkpoint.scope_digest(), &scope_digest);
            assert_eq!(checkpoint.event_count(), 2);

            drop(gate);
            drop(control_plane);

            // 3. Reopen service and verify AuditCheckpoint passes and tampered checkpoint fails.
            let reopened_cp = Arc::new(ControlPlaneService::open(store.clone()).unwrap());
            reopened_cp
                .install_transaction_coordinator(
                    store,
                    AcceptCoverage,
                    ControlPlaneOperationsAudit::new(scope_digest, 1_500).expect("audit binding"),
                )
                .unwrap();
            let reopened_source = Arc::clone(&reopened_cp);
            let reopened_gate = ProductionMutationGate::new(
                ArcControlPlane(Arc::clone(&reopened_cp)),
                scope_digest,
                1_500,
                test_ops(),
                test_bindings(),
                RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).unwrap(),
                Some(TransactionCoordinator::new(
                    MemTxStore::default(),
                    AcceptCoverage,
                )),
            )
            .with_configured_scopes(&configured_scopes)
            .unwrap()
            .with_audit_source(Arc::new(move || reopened_source.audit_chains()))
            .unwrap();

            reopened_gate
                .operations
                .lock()
                .unwrap()
                .verify_independent_audit_checkpoint(&checkpoint)
                .expect("reopened ServiceOperationsAdapter must verify AuditCheckpoint");

            let mut tampered_bytes = checkpoint.payload().to_vec();
            let head_flip_index = tampered_bytes.len() - 17;
            tampered_bytes[head_flip_index] ^= 0xFF;
            let tampered = AuditCheckpoint::decode(&tampered_bytes)
                .expect("tampered checkpoint must decode structurally");
            assert_ne!(tampered.head_digest(), checkpoint.head_digest());
            assert!(
                reopened_gate
                    .operations
                    .lock()
                    .unwrap()
                    .verify_independent_audit_checkpoint(&tampered)
                    .is_err(),
                "tampered AuditCheckpoint must fail verification"
            );
        }

        #[derive(Default)]
        struct StrictFencedTxState {
            fence_seq: u64,
            state: BTreeMap<Vec<u8>, (u64, u64, Vec<u8>)>,
            pending: BTreeMap<(Vec<u8>, Vec<u8>), OperationIntent>,
            committed: BTreeMap<(Vec<u8>, Vec<u8>), (OperationIntent, FencedCommitReceipt)>,
            commits: u64,
        }

        #[derive(Clone, Default)]
        struct StrictFencedTxStore {
            inner: Arc<Mutex<StrictFencedTxState>>,
        }

        impl StrictFencedTxStore {
            fn load_coordinates(&self, subject: &[u8]) -> DurableCoordinates {
                let guard = self.inner.lock().expect("strict tx lock");
                guard
                    .state
                    .get(subject)
                    .map(|(revision, fence, _)| DurableCoordinates {
                        revision: *revision,
                        fence: *fence,
                    })
                    .unwrap_or_default()
            }

            fn commits(&self) -> u64 {
                self.inner.lock().expect("strict tx lock").commits
            }
        }

        impl FencedTransactionStore for StrictFencedTxStore {
            fn resolve_operation(
                &mut self,
                operation: &[u8],
                request_id: &[u8],
            ) -> Result<FencedResolution, StorageFailure> {
                let guard = self.inner.lock().expect("strict tx lock");
                let key = (operation.to_vec(), request_id.to_vec());
                if let Some((intent, receipt)) = guard.committed.get(&key) {
                    return Ok(FencedResolution::Committed {
                        intent: intent.clone(),
                        receipt: Box::new(receipt.clone()),
                    });
                }
                if let Some(intent) = guard.pending.get(&key) {
                    return Ok(FencedResolution::Pending {
                        intent: intent.clone(),
                        reservation_fence: guard.fence_seq,
                    });
                }
                Ok(FencedResolution::Absent)
            }

            fn reserve_operation(
                &mut self,
                intent: &OperationIntent,
                commit: &CommitInput,
            ) -> Result<(), StorageFailure> {
                let mut guard = self.inner.lock().expect("strict tx lock");
                let (current_rev, current_fence) = guard
                    .state
                    .get(&intent.subject)
                    .map(|(rev, fence, _)| (*rev, *fence))
                    .unwrap_or((0, 0));
                if current_rev != commit.expected_revision {
                    return Err(StorageFailure::GenerationMismatch {
                        expected: commit.expected_revision,
                        actual: current_rev,
                    });
                }
                if current_fence != commit.expected_fence.get() {
                    return Err(StorageFailure::FenceMismatch {
                        expected: commit.expected_fence.get(),
                        actual: current_fence,
                    });
                }
                let key = (intent.operation.clone(), intent.request_id.clone());
                if let Some(existing) = guard.pending.get(&key) {
                    if existing != intent {
                        return Err(StorageFailure::Corrupted);
                    }
                } else {
                    guard.pending.insert(key, intent.clone());
                }
                guard.fence_seq = guard
                    .fence_seq
                    .checked_add(1)
                    .ok_or(StorageFailure::Corrupted)?;
                Ok(())
            }

            fn write_no_replace(
                &mut self,
                path: &StoragePath,
                bytes: &[u8],
            ) -> Result<ImmutableWriteReceipt, StorageFailure> {
                stub_write_no_replace(path, bytes)
            }

            fn delete_no_replace(
                &mut self,
                path: &StoragePath,
                generation: u64,
                fence: FenceToken,
            ) -> Result<(), StorageFailure> {
                stub_delete_no_replace(path, generation, fence)
            }

            fn commit_operation(
                &mut self,
                intent: &OperationIntent,
                _objects: &[ImmutableObject],
                commit: &CommitInput,
            ) -> Result<FencedCommitReceipt, StorageFailure> {
                let mut guard = self.inner.lock().expect("strict tx lock");
                let (current_rev, current_fence) = guard
                    .state
                    .get(&intent.subject)
                    .map(|(rev, fence, _)| (*rev, *fence))
                    .unwrap_or((0, 0));
                if current_rev != commit.expected_revision {
                    return Err(StorageFailure::GenerationMismatch {
                        expected: commit.expected_revision,
                        actual: current_rev,
                    });
                }
                if current_fence != commit.expected_fence.get() {
                    return Err(StorageFailure::FenceMismatch {
                        expected: commit.expected_fence.get(),
                        actual: current_fence,
                    });
                }
                guard.fence_seq = guard
                    .fence_seq
                    .checked_add(1)
                    .ok_or(StorageFailure::Corrupted)?;
                let next_rev = current_rev + 1;
                let next_fence = guard.fence_seq;
                guard.state.insert(
                    intent.subject.clone(),
                    (next_rev, next_fence, commit.state.clone()),
                );
                guard.commits += 1;
                let receipt = FencedCommitReceipt {
                    revision: next_rev,
                    fence: FenceToken::new(next_fence),
                    result: commit.result.clone(),
                    state_digest: sha384(&commit.state),
                    audit_digest: sha384(&commit.audit),
                    outbox_digest: [0; 48],
                    quota_digest: [0; 48],
                    effect_digest: sha384(&commit.state),
                };
                let key = (intent.operation.clone(), intent.request_id.clone());
                guard.pending.remove(&key);
                guard
                    .committed
                    .insert(key, (intent.clone(), receipt.clone()));
                Ok(receipt)
            }
        }

        #[derive(Default)]
        struct DurableTestAuditState {
            payloads: Vec<Vec<u8>>,
            fail_next: bool,
        }

        #[derive(Clone, Default)]
        struct DurableTestAuditCommitter {
            inner: Arc<Mutex<DurableTestAuditState>>,
        }

        impl DurableTestAuditCommitter {
            fn inject_failure(&self) {
                self.inner.lock().expect("audit lock").fail_next = true;
            }

            fn payloads(&self) -> Vec<Vec<u8>> {
                self.inner.lock().expect("audit lock").payloads.clone()
            }
        }

        impl AuditAtomicCommitter for DurableTestAuditCommitter {
            fn commit_mutation_with_audit(
                &mut self,
                _mutation: &ScopedMutationFact,
                audit_event: &AuditEvent,
            ) -> Result<AuditCommitReceipt, HostedOperationsError> {
                let mut guard = self.inner.lock().expect("audit lock");
                if guard.fail_next {
                    guard.fail_next = false;
                    return Err(HostedOperationsError::AuditUnavailable);
                }
                guard.payloads.push(audit_event.payload().to_vec());
                Ok(AuditCommitReceipt {
                    commit_sequence: guard.payloads.len() as u64,
                })
            }
        }

        type RecordedWrites = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

        struct RecordingLifecycleHandler {
            writes: RecordedWrites,
        }

        impl ServiceHandler for RecordingLifecycleHandler {
            fn handle(
                &self,
                _role: PeerRole,
                request: HostedRequest,
            ) -> Result<HostedResponse, TransportError> {
                self.writes
                    .lock()
                    .expect("writes lock")
                    .push((request.operation, request.request_id.clone()));
                Ok(HostedResponse {
                    request_id: request.request_id,
                    outcome: "host-accepted".to_owned(),
                    result: b"lifecycle-ok".to_vec(),
                })
            }
        }

        fn lifecycle_request(wire: WireScope, operation: &str, request_id: &[u8]) -> HostedRequest {
            HostedRequest {
                request_id: request_id.to_vec(),
                scope: wire,
                operation: operation.to_owned(),
                expected_revision: 0,
                payload: format!(
                    "payload-{operation}-{}",
                    String::from_utf8_lossy(request_id)
                )
                .into_bytes(),
            }
        }

        fn make_lifecycle_gate(
            writes: RecordedWrites,
            scope_digest: [u8; 48],
            audit_committer: DurableTestAuditCommitter,
            tx_store: StrictFencedTxStore,
        ) -> ProductionMutationGate<
            RecordingLifecycleHandler,
            DurableTestAuditCommitter,
            NullSink,
            StrictFencedTxStore,
            AcceptCoverage,
        > {
            let replayed = decode_audit_payloads(&audit_committer.payloads())
                .expect("decode durable audit rows");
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
            let mut operations = ServiceOperationsAdapter::new(
                audit_committer,
                Some(NullSink),
                Default::default(),
                OnCallSchedule::new(slots).expect("schedule"),
            )
            .expect("operations");
            operations
                .replay_audit_events(scope_digest, &replayed)
                .expect("replay durable audit rows");
            let coords = tx_store.load_coordinates(MUTATION_GATE_SUBJECT);
            let coordinator = TransactionCoordinator::new(tx_store, AcceptCoverage);
            let recovery =
                RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).expect("recovery");
            ProductionMutationGate::with_coordinates(
                RecordingLifecycleHandler { writes },
                scope_digest,
                1000,
                operations,
                test_bindings(),
                recovery,
                Some(coordinator),
                coords,
            )
        }

        #[test]
        fn lifecycle_audit_fencing_rollback_and_restart_replay() {
            let scope_digest = [9u8; 48];
            let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire");
            let writes = Arc::new(Mutex::new(Vec::new()));
            let audit_committer = DurableTestAuditCommitter::default();
            let tx_store = StrictFencedTxStore::default();

            let gate = make_lifecycle_gate(
                Arc::clone(&writes),
                scope_digest,
                audit_committer.clone(),
                tx_store.clone(),
            );

            // 1st and 2nd "archive" writes succeed even though fence_seq
            // advances on both reserve and commit (fences 1->2, 3->4).
            let r1 = gate
                .handle_authenticated(
                    PeerRole::Client,
                    "client-1",
                    lifecycle_request(wire.clone(), "archive", b"req-arch-1"),
                )
                .expect("1st archive must succeed");
            assert_eq!(r1.outcome, "host-accepted");
            assert_eq!(
                tx_store.load_coordinates(MUTATION_GATE_SUBJECT),
                DurableCoordinates {
                    revision: 1,
                    fence: 2
                }
            );

            let r2 = gate
                .handle_authenticated(
                    PeerRole::Client,
                    "client-1",
                    lifecycle_request(wire.clone(), "archive", b"req-arch-2"),
                )
                .expect("2nd archive must succeed with monotonic reserve+commit fences");
            assert_eq!(r2.outcome, "host-accepted");
            assert_eq!(
                tx_store.load_coordinates(MUTATION_GATE_SUBJECT),
                DurableCoordinates {
                    revision: 2,
                    fence: 4
                }
            );
            assert_eq!(writes.lock().expect("writes").len(), 2);
            assert_eq!(tx_store.commits(), 2);
            assert_eq!(audit_committer.payloads().len(), 2);

            // Inject audit failure: must fail closed BEFORE any lifecycle state
            // or fenced transaction commit is persisted.
            audit_committer.inject_failure();
            let err = gate
                .handle_authenticated(
                    PeerRole::Client,
                    "client-1",
                    lifecycle_request(wire.clone(), "archive", b"req-arch-audit-fail"),
                )
                .expect_err("audit failure must reject lifecycle mutation");
            assert!(err.to_string().contains("ERR_M8_AUDIT_COMMIT"));
            assert_eq!(
                writes.lock().expect("writes").len(),
                2,
                "lifecycle state must not be persisted when audit commit fails"
            );
            assert_eq!(tx_store.commits(), 2);
            assert_eq!(audit_committer.payloads().len(), 2);

            // Simulate process restart: reconstruct ServiceOperationsAdapter
            // (replaying durable audit rows) and ProductionMutationGate
            // (reloading durable revision/fence coordinates).
            drop(gate);
            let restarted_gate = make_lifecycle_gate(
                Arc::clone(&writes),
                scope_digest,
                audit_committer.clone(),
                tx_store.clone(),
            );

            // 3rd "archive" after restart must chain onto the replayed tail and
            // commit with the reloaded (revision=2, fence=4) CAS coordinates.
            let r3 = restarted_gate
                .handle_authenticated(
                    PeerRole::Client,
                    "client-1",
                    lifecycle_request(wire.clone(), "archive", b"req-arch-3"),
                )
                .expect("3rd archive after restart must succeed");
            assert_eq!(r3.outcome, "host-accepted");
            assert_eq!(
                tx_store.load_coordinates(MUTATION_GATE_SUBJECT),
                DurableCoordinates {
                    revision: 3,
                    fence: 6
                }
            );

            // Exercise export, cancel, unauthorized purge (no state/audit write),
            // and authorized Operator purge.
            restarted_gate
                .handle_authenticated(
                    PeerRole::Client,
                    "client-1",
                    lifecycle_request(wire.clone(), "export", b"req-exp-1"),
                )
                .expect("export must succeed");
            restarted_gate
                .handle_authenticated(
                    PeerRole::Client,
                    "client-1",
                    lifecycle_request(wire.clone(), "cancel", b"req-can-1"),
                )
                .expect("cancel must succeed");
            let denied = restarted_gate
                .handle_authenticated(
                    PeerRole::Client,
                    "client-1",
                    lifecycle_request(wire.clone(), "purge", b"req-purge-denied"),
                )
                .expect_err("non-operator purge must be rejected before audit/state write");
            assert!(matches!(denied, TransportError::ScopeDenied));
            assert_eq!(audit_committer.payloads().len(), 5);
            assert_eq!(writes.lock().expect("writes").len(), 5);

            restarted_gate
                .handle_authenticated(
                    PeerRole::Operator,
                    "operator-1",
                    lifecycle_request(wire, "purge", b"req-purge-1"),
                )
                .expect("operator purge must succeed");

            // Replay all AUDIT_SUBJECT rows through AuditChain::replay and
            // verify unbroken linkage, actions, subject digest, and scoped alias.
            let events = decode_audit_payloads(&audit_committer.payloads()).expect("decode all");
            let chain = pqvcs_server_core::hosted_operations::AuditChain::replay(&events)
                .expect("AuditChain::replay must succeed over all AUDIT_SUBJECT rows");
            assert_eq!(chain.event_count(), 6);
            assert_eq!(chain.scope_digest(), &scope_digest);

            let actions: Vec<AuditAction> =
                events.iter().map(|event| event.fact().action).collect();
            assert_eq!(
                actions,
                vec![
                    AuditAction::Archive,
                    AuditAction::Archive,
                    AuditAction::Archive,
                    AuditAction::Export,
                    AuditAction::Lifecycle,
                    AuditAction::Purge,
                ]
            );
            let archive_subject_digest = sha384(ARCHIVE_STATE_SUBJECT);
            for event in &events {
                assert_eq!(event.fact().subject_digest, archive_subject_digest);
            }
            assert_eq!(
                events[0].fact().actor_alias,
                actor_alias(&scope_digest, "client-1")
            );
            assert_eq!(
                events[5].fact().actor_alias,
                actor_alias(&scope_digest, "operator-1")
            );
            assert_ne!(
                actor_alias(&scope_digest, "client-1"),
                actor_alias(&[0x55; 48], "client-1"),
                "actor alias must be bound to scope_digest"
            );
        }

        #[test]
        fn corrupted_audit_payload_fails_replay_closed() {
            let scope_digest = [9u8; 48];
            let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire");
            let writes = Arc::new(Mutex::new(Vec::new()));
            let audit_committer = DurableTestAuditCommitter::default();
            let tx_store = StrictFencedTxStore::default();
            let gate = make_lifecycle_gate(writes, scope_digest, audit_committer.clone(), tx_store);
            gate.handle_authenticated(
                PeerRole::Client,
                "client-1",
                lifecycle_request(wire, "archive", b"req-corrupt-1"),
            )
            .expect("archive must succeed");
            let mut corrupted = audit_committer.payloads();
            corrupted[0][0] ^= 0xff;
            assert!(
                decode_audit_payloads(&corrupted).is_err(),
                "corrupted audit row must fail closed on replay"
            );
        }

        #[test]
        fn f1_mixed_control_plane_and_lifecycle_and_multi_team_restart_preserves_scoped_checkpoints(
        ) {
            use pqvcs_hosted_service::operations::AuditChainStream;
            use pqvcs_hosted_service::payload;
            use pqvcs_hosted_store::{
                HostedAuditReplay, HostedStateStore, PendingResolution, StateCommit, StateSnapshot,
            };
            use pqvcs_kernel::crypto::{KeyPair, Profile};
            use pqvcs_kernel::record::{
                HostedPolicyRelease, PublicKeyFile, SignedRecord, StoredRecord,
            };
            use pqvcs_server_core::change_proof::canonical_policy_digest;
            use pqvcs_server_core::hosted_enrollment::{
                EvidenceClass, HostedGrant, HostedRepositoryIdentity, RetentionTerms,
                TransferChoices, TransferKind,
            };
            use pqvcs_server_core::hosted_operations::AuditCheckpoint;

            type IntentKey = (Vec<u8>, Vec<u8>);
            type IntentEntry = (OperationIntent, Option<FencedCommitReceipt>);

            #[derive(Default)]
            struct CpState {
                state: Option<(u64, u64, Vec<u8>)>,
                journal: BTreeMap<u64, Vec<u8>>,
                intents: BTreeMap<IntentKey, IntentEntry>,
                audits: Vec<Vec<u8>>,
            }

            #[derive(Clone, Default)]
            struct CpStore(Arc<Mutex<CpState>>);

            impl HostedStateStore for CpStore {
                fn load(
                    &mut self,
                    _subject: &[u8],
                ) -> Result<Option<StateSnapshot>, StorageFailure> {
                    Ok(self
                        .0
                        .lock()
                        .unwrap()
                        .state
                        .as_ref()
                        .map(|(rev, fence, bytes)| StateSnapshot {
                            revision: *rev,
                            fence: FenceToken::new(*fence),
                            bytes: bytes.clone(),
                        }))
                }
                fn commit(
                    &mut self,
                    _subject: &[u8],
                    _expected_revision: u64,
                    _expected_fence: FenceToken,
                    _next_fence: FenceToken,
                    _bytes: &[u8],
                    _audit: &[u8],
                    _outbox: &[Vec<u8>],
                ) -> Result<StateCommit, StorageFailure> {
                    Err(StorageFailure::PermissionDenied)
                }
                fn load_journal(
                    &mut self,
                    subject: &[u8],
                ) -> Result<Option<pqvcs_hosted_store::JournalSnapshot>, StorageFailure>
                {
                    let entries = self
                        .0
                        .lock()
                        .unwrap()
                        .journal
                        .iter()
                        .map(|(sequence, payload)| pqvcs_hosted_store::JournalEntry {
                            sequence: *sequence,
                            payload: payload.clone(),
                        })
                        .collect();
                    Ok(self
                        .load(subject)?
                        .map(|head| pqvcs_hosted_store::JournalSnapshot { head, entries }))
                }
                fn append_journal(
                    &mut self,
                    _subject: &[u8],
                    _expected_revision: u64,
                    _expected_fence: FenceToken,
                    _next_fence: FenceToken,
                    _head: &[u8],
                    _event: &[u8],
                    _audit: &[u8],
                    _outbox: &[Vec<u8>],
                ) -> Result<StateCommit, StorageFailure> {
                    Err(StorageFailure::PermissionDenied)
                }
                fn resolve(
                    &mut self,
                    _operation: &[u8],
                    _request_id: &[u8],
                ) -> Result<PendingResolution, StorageFailure> {
                    Ok(PendingResolution::Absent)
                }
                fn reserve_pending(
                    &mut self,
                    _operation: &[u8],
                    _request_id: &[u8],
                    _subject: &[u8],
                    _request_digest: [u8; 48],
                ) -> Result<(), StorageFailure> {
                    Err(StorageFailure::PermissionDenied)
                }
                fn complete_pending(
                    &mut self,
                    _operation: &[u8],
                    _request_id: &[u8],
                    _request_digest: [u8; 48],
                    _result: &[u8],
                    _audit: &[u8],
                    _outbox: &[Vec<u8>],
                ) -> Result<(), StorageFailure> {
                    Err(StorageFailure::PermissionDenied)
                }
            }

            impl HostedAuditReplay for CpStore {
                fn read_audit_payloads(
                    &mut self,
                    _subject: &[u8],
                ) -> Result<Vec<Vec<u8>>, StorageFailure> {
                    Ok(self.0.lock().unwrap().audits.clone())
                }
            }

            impl FencedTransactionStore for CpStore {
                fn resolve_operation(
                    &mut self,
                    operation: &[u8],
                    request_id: &[u8],
                ) -> Result<FencedResolution, StorageFailure> {
                    let inner = self.0.lock().unwrap();
                    match inner
                        .intents
                        .get(&(operation.to_vec(), request_id.to_vec()))
                    {
                        None => Ok(FencedResolution::Absent),
                        Some((intent, None)) => Ok(FencedResolution::Pending {
                            intent: intent.clone(),
                            reservation_fence: 0,
                        }),
                        Some((intent, Some(receipt))) => Ok(FencedResolution::Committed {
                            intent: intent.clone(),
                            receipt: Box::new(receipt.clone()),
                        }),
                    }
                }
                fn reserve_operation(
                    &mut self,
                    intent: &OperationIntent,
                    _commit: &CommitInput,
                ) -> Result<(), StorageFailure> {
                    self.0.lock().unwrap().intents.insert(
                        (intent.operation.clone(), intent.request_id.clone()),
                        (intent.clone(), None),
                    );
                    Ok(())
                }
                fn write_no_replace(
                    &mut self,
                    _path: &StoragePath,
                    bytes: &[u8],
                ) -> Result<ImmutableWriteReceipt, StorageFailure> {
                    Ok(ImmutableWriteReceipt {
                        generation: 1,
                        fence: FenceToken::new(1),
                        digest: sha384(bytes),
                        existed: false,
                    })
                }
                fn delete_no_replace(
                    &mut self,
                    _path: &StoragePath,
                    _expected_generation: u64,
                    _expected_fence: FenceToken,
                ) -> Result<(), StorageFailure> {
                    Ok(())
                }
                fn commit_operation(
                    &mut self,
                    intent: &OperationIntent,
                    _objects: &[ImmutableObject],
                    commit: &CommitInput,
                ) -> Result<FencedCommitReceipt, StorageFailure> {
                    let mut inner = self.0.lock().unwrap();
                    let revision = commit.expected_revision + 1;
                    let fence = commit.expected_fence.get() + 1;
                    inner.state = Some((revision, fence, commit.state.clone()));
                    for (idx, legacy_entry) in commit.journal_backfill.iter().enumerate() {
                        inner.journal.insert((idx as u64) + 1, legacy_entry.clone());
                    }
                    if let Some(entry) = &commit.journal_entry {
                        inner.journal.insert(revision, entry.clone());
                    }
                    if !commit.audit.is_empty() {
                        inner.audits.push(commit.audit.clone());
                    }
                    let receipt = FencedCommitReceipt {
                        revision,
                        fence: FenceToken::new(fence),
                        result: commit.result.clone(),
                        state_digest: sha384(&commit.state),
                        audit_digest: sha384(&commit.audit),
                        outbox_digest: [0; 48],
                        quota_digest: [0; 48],
                        effect_digest: sha384(&commit.state),
                    };
                    inner.intents.insert(
                        (intent.operation.clone(), intent.request_id.clone()),
                        (intent.clone(), Some(receipt.clone())),
                    );
                    Ok(receipt)
                }
            }

            struct MixedHandler {
                cp: Arc<ControlPlaneService<CpStore>>,
                lc_writes: Arc<Mutex<Vec<String>>>,
            }

            impl ServiceHandler for MixedHandler {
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
                    if control_plane_transactional_request(&request) {
                        self.cp.handle_authenticated(role, identity, request)
                    } else {
                        self.lc_writes
                            .lock()
                            .unwrap()
                            .push(request.operation.clone());
                        Ok(HostedResponse {
                            request_id: request.request_id,
                            outcome: "host-accepted".to_owned(),
                            result: Vec::new(),
                        })
                    }
                }
            }

            let make_scope = |team: u8| -> (CoreScope, WireScope, [u8; 48]) {
                let core = CoreScope::new(
                    [team; 16],
                    HostedRepositoryIdentity::new(
                        [team + 10; 16],
                        1,
                        b"sha384".to_vec(),
                        Profile::Strict.id().to_vec(),
                    )
                    .unwrap(),
                    [team + 40; 16],
                    [team + 50; 16],
                    b"refs/heads/main".to_vec(),
                )
                .unwrap();
                let wire = WireScope::new(
                    core.team_id,
                    core.repository.repository_id,
                    core.authority_journal_id,
                    core.target_log_id,
                    "refs/heads/main",
                )
                .unwrap();
                let digest = hosted_scope_digest(&core).unwrap();
                (core, wire, digest)
            };

            let make_enroll_preview = |core: &CoreScope, key: &KeyPair| -> Vec<u8> {
                let transfers = TransferChoices::none()
                    .with(TransferKind::PolicyDistribution)
                    .with(TransferKind::ReviewSharing);
                EnrollmentPreview::new(
                    core.clone(),
                    *key.key_id().as_bytes(),
                    BTreeSet::from([
                        HostedGrant::EnrolledReader,
                        HostedGrant::PolicyPublisher,
                        HostedGrant::Reviewer,
                    ]),
                    transfers,
                    BTreeSet::from([
                        EvidenceClass::PolicyReleases,
                        EvidenceClass::AcceptedProofBytes,
                        EvidenceClass::RefusalReports,
                        EvidenceClass::ReviewEvents,
                    ]),
                    RetentionTerms {
                        retention_ms: 30_000,
                        cancellation_export_ms: 5_000,
                    },
                    [5; 48],
                )
                .unwrap()
                .encode_vec()
                .unwrap()
            };

            let make_policy = |core: &CoreScope,
                               wire: &WireScope,
                               key: &KeyPair,
                               epoch: u64,
                               pred: Option<[u8; 48]>,
                               req_id: &[u8]|
             -> (HostedRequest, [u8; 48]) {
                let policy_bytes = format!("f1-policy-{epoch}").into_bytes();
                let digest = canonical_policy_digest(&policy_bytes);
                let record = HostedPolicyRelease {
                    team_id: core.team_id.to_vec(),
                    repository: core.repository.repository_id.to_vec(),
                    branch_or_target: core.target.clone(),
                    policy_id: vec![8; 48],
                    epoch,
                    version: epoch,
                    policy_digest: digest.to_vec(),
                    predecessor_policy_digest: pred.map_or_else(Vec::new, |d| d.to_vec()),
                    policy_bytes,
                };
                let signed = SignedRecord::sign(&record, key, Profile::Strict).unwrap();
                let release = StoredRecord::from_signed(&signed).encode().unwrap();
                let key_file = PublicKeyFile {
                    key: key.public().clone(),
                }
                .encode()
                .unwrap();
                (
                    HostedRequest {
                        scope: wire.clone(),
                        operation: "policy-publish".to_owned(),
                        request_id: req_id.to_vec(),
                        expected_revision: 0,
                        payload: payload::policy(wire, &key_file, &release),
                    },
                    digest,
                )
            };

            let (core1, wire1, digest1) = make_scope(1);
            let (core2, wire2, digest2) = make_scope(2);
            let mut configured_scopes = BTreeMap::new();
            configured_scopes.insert(wire1.clone(), core1.clone());
            configured_scopes.insert(wire2.clone(), core2.clone());

            let cp_store = CpStore::default();
            let audit_committer = DurableTestAuditCommitter::default();
            let tx_store = StrictFencedTxStore::default();
            let lc_writes = Arc::new(Mutex::new(Vec::new()));

            let open_gate = |cp_store: &CpStore,
                             audit_committer: &DurableTestAuditCommitter,
                             tx_store: &StrictFencedTxStore,
                             lc_writes: &Arc<Mutex<Vec<String>>>| {
                let cp = Arc::new(ControlPlaneService::open(cp_store.clone()).unwrap());
                cp.install_transaction_coordinator(
                    cp_store.clone(),
                    AcceptCoverage,
                    ControlPlaneOperationsAudit::new(digest1, 1_500).unwrap(),
                )
                .unwrap();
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
                let mut ops = ServiceOperationsAdapter::new(
                    audit_committer.clone(),
                    Some(NullSink),
                    Default::default(),
                    OnCallSchedule::new(slots).unwrap(),
                )
                .unwrap();
                let replayed = decode_audit_payloads(&audit_committer.payloads()).unwrap();
                ops.replay_scoped_audit_events(&replayed).unwrap();
                let coords = tx_store.load_coordinates(MUTATION_GATE_SUBJECT);
                let cp_source = Arc::clone(&cp);
                ProductionMutationGate::with_coordinates(
                    MixedHandler {
                        cp: Arc::clone(&cp),
                        lc_writes: Arc::clone(lc_writes),
                    },
                    digest1,
                    1_500,
                    ops,
                    test_bindings(),
                    RecoveryCoordinator::new(digest1, [8; 48], [6; 48]).unwrap(),
                    Some(TransactionCoordinator::new(
                        tx_store.clone(),
                        AcceptCoverage,
                    )),
                    coords,
                )
                .with_configured_scopes(&configured_scopes)
                .unwrap()
                .with_audit_source(Arc::new(move || cp_source.audit_chains()))
                .unwrap()
            };

            let key1 = KeyPair::generate(Profile::Strict).unwrap();
            let key2 = KeyPair::generate(Profile::Strict).unwrap();
            let gate = open_gate(&cp_store, &audit_committer, &tx_store, &lc_writes);

            // 1. Team 1 enroll (control-plane only so far): unqualified checkpoint works.
            let preview1 = make_enroll_preview(&core1, &key1);
            let r1 = gate
                .inner
                .cp
                .enroll_bootstrap("alice", b"req-t1-enroll".to_vec(), &preview1, &["alice"])
                .expect("team 1 enroll");
            assert_eq!(r1.outcome, "host-accepted");
            gate.sync_inline_audit_chains()
                .expect("sync team 1 enroll audit");
            let cp_t1_cp_initial = gate
                .operations
                .lock()
                .unwrap()
                .audit_checkpoint(digest1, 1_600)
                .expect("single-stream unqualified checkpoint must succeed");
            gate.operations
                .lock()
                .unwrap()
                .verify_independent_audit_checkpoint(&cp_t1_cp_initial)
                .expect("single-stream unqualified checkpoint must verify");

            // 2. Team 1 lifecycle archive (mixed stream on Team 1).
            let r2 = gate
                .handle_authenticated(
                    PeerRole::Client,
                    "alice",
                    lifecycle_request(wire1.clone(), "archive", b"req-t1-arch"),
                )
                .expect("team 1 archive");
            assert_eq!(r2.outcome, "host-accepted");

            // 3. Team 1 control-plane policy-publish after lifecycle archive must succeed.
            let (pol1_e0, pol1_d0) = make_policy(&core1, &wire1, &key1, 0, None, b"req-t1-pol-0");
            let r3 = gate
                .handle_authenticated(PeerRole::Client, "alice", pol1_e0)
                .expect("team 1 policy-publish after lifecycle archive must succeed");
            assert_eq!(r3.outcome, "host-accepted");

            // 4. Team 2 enroll + lifecycle archive + export (multi-team mixed + lifecycle).
            let preview2 = make_enroll_preview(&core2, &key2);
            let r4 = gate
                .inner
                .cp
                .enroll_bootstrap("alice", b"req-t2-enroll".to_vec(), &preview2, &["alice"])
                .expect("team 2 enroll");
            assert_eq!(r4.outcome, "host-accepted");
            gate.sync_inline_audit_chains()
                .expect("sync team 2 enroll audit");
            let r5 = gate
                .handle_authenticated(
                    PeerRole::Client,
                    "bob",
                    lifecycle_request(wire2.clone(), "archive", b"req-t2-arch"),
                )
                .expect("team 2 archive");
            assert_eq!(r5.outcome, "host-accepted");
            let r6 = gate
                .handle_authenticated(
                    PeerRole::Client,
                    "bob",
                    lifecycle_request(wire2.clone(), "export", b"req-t2-exp"),
                )
                .expect("team 2 export");
            assert_eq!(r6.outcome, "host-accepted");

            // On mixed-stream scopes, unqualified checkpoint APIs must fail closed
            // rather than silently choosing one stream or allowing cross-stream substitution.
            {
                let ops = gate.operations.lock().unwrap();
                assert!(
                    ops.audit_checkpoint(digest1, 2_000).is_err(),
                    "mixed-stream unqualified audit_checkpoint must fail closed"
                );
                assert!(
                    ops.verify_independent_audit_checkpoint(&cp_t1_cp_initial)
                        .is_err(),
                    "mixed-stream unqualified verification must fail closed"
                );
            }

            // Capture strict stream-bound checkpoints for both teams and both streams.
            let (cp_t1_synced, cp_t1_ops, cp_t2_synced, cp_t2_ops) = {
                let ops = gate.operations.lock().unwrap();
                let t1_s = ops
                    .audit_checkpoint_for_stream(AuditChainStream::Synced, digest1, 2_000)
                    .expect("team 1 synced checkpoint");
                let t1_o = ops
                    .audit_checkpoint_for_stream(AuditChainStream::Operations, digest1, 2_000)
                    .expect("team 1 operations checkpoint");
                let t2_s = ops
                    .audit_checkpoint_for_stream(AuditChainStream::Synced, digest2, 2_000)
                    .expect("team 2 synced checkpoint");
                let t2_o = ops
                    .audit_checkpoint_for_stream(AuditChainStream::Operations, digest2, 2_000)
                    .expect("team 2 operations checkpoint");
                assert_eq!(t1_s.event_count(), 2);
                assert_eq!(t1_o.event_count(), 1);
                assert_eq!(t2_s.event_count(), 1);
                assert_eq!(t2_o.event_count(), 2);
                (t1_s, t1_o, t2_s, t2_o)
            };

            // 5. Restart: both SUBJECT (control-plane) and AUDIT_SUBJECT (multi-team lifecycle)
            // replay cleanly without cross-stream linkage corruption.
            let restarted = open_gate(&cp_store, &audit_committer, &tx_store, &lc_writes);
            {
                let ops = restarted.operations.lock().unwrap();
                ops.verify_independent_audit_checkpoint_for_stream(
                    AuditChainStream::Synced,
                    &cp_t1_synced,
                )
                .expect("restarted team 1 synced checkpoint must verify");
                ops.verify_independent_audit_checkpoint_for_stream(
                    AuditChainStream::Operations,
                    &cp_t1_ops,
                )
                .expect("restarted team 1 operations checkpoint must verify");
                ops.verify_independent_audit_checkpoint_for_stream(
                    AuditChainStream::Synced,
                    &cp_t2_synced,
                )
                .expect("restarted team 2 synced checkpoint must verify");
                ops.verify_independent_audit_checkpoint_for_stream(
                    AuditChainStream::Operations,
                    &cp_t2_ops,
                )
                .expect("restarted team 2 operations checkpoint must verify");

                // Cross-stream substitution must fail closed.
                assert!(
                    ops.verify_independent_audit_checkpoint_for_stream(
                        AuditChainStream::Synced,
                        &cp_t1_ops,
                    )
                    .is_err(),
                    "operations checkpoint must not verify against synced stream"
                );
                assert!(
                    ops.verify_independent_audit_checkpoint_for_stream(
                        AuditChainStream::Operations,
                        &cp_t1_synced,
                    )
                    .is_err(),
                    "synced checkpoint must not verify against operations stream"
                );

                // Stale control-plane checkpoint from before policy-publish must fail closed.
                assert!(
                    ops.verify_independent_audit_checkpoint_for_stream(
                        AuditChainStream::Synced,
                        &cp_t1_cp_initial,
                    )
                    .is_err(),
                    "stale synced checkpoint must fail verification"
                );

                // Tampered checkpoint head must fail closed.
                let mut tampered_bytes = cp_t1_ops.payload().to_vec();
                let head_flip_index = tampered_bytes.len() - 17;
                tampered_bytes[head_flip_index] ^= 0xFF;
                let tampered = AuditCheckpoint::decode(&tampered_bytes).expect("decode tampered");
                assert!(
                    ops.verify_independent_audit_checkpoint_for_stream(
                        AuditChainStream::Operations,
                        &tampered,
                    )
                    .is_err(),
                    "tampered checkpoint must fail verification"
                );
            }

            // 6. Post-restart writes on both streams and both teams continue cleanly,
            // invalidating prior checkpoints on the advanced streams.
            let (pol1_e1, _) =
                make_policy(&core1, &wire1, &key1, 1, Some(pol1_d0), b"req-t1-pol-1");
            assert_eq!(
                restarted
                    .handle_authenticated(PeerRole::Client, "alice", pol1_e1)
                    .expect("post-restart team 1 policy-publish")
                    .outcome,
                "host-accepted"
            );
            assert_eq!(
                restarted
                    .handle_authenticated(
                        PeerRole::Client,
                        "alice",
                        lifecycle_request(wire1.clone(), "export", b"req-t1-exp"),
                    )
                    .expect("post-restart team 1 export")
                    .outcome,
                "host-accepted"
            );
            assert_eq!(
                restarted
                    .handle_authenticated(
                        PeerRole::Client,
                        "bob",
                        lifecycle_request(wire2.clone(), "cancel", b"req-t2-can"),
                    )
                    .expect("post-restart team 2 cancel")
                    .outcome,
                "host-accepted"
            );

            {
                let ops = restarted.operations.lock().unwrap();
                assert!(
                    ops.verify_independent_audit_checkpoint_for_stream(
                        AuditChainStream::Synced,
                        &cp_t1_synced,
                    )
                    .is_err(),
                    "advanced team 1 synced stream must reject stale checkpoint"
                );
                assert!(
                    ops.verify_independent_audit_checkpoint_for_stream(
                        AuditChainStream::Operations,
                        &cp_t1_ops,
                    )
                    .is_err(),
                    "advanced team 1 operations stream must reject stale checkpoint"
                );
                assert!(
                    ops.verify_independent_audit_checkpoint_for_stream(
                        AuditChainStream::Operations,
                        &cp_t2_ops,
                    )
                    .is_err(),
                    "advanced team 2 operations stream must reject stale checkpoint"
                );
                // Team 2's synced stream was untouched, so its checkpoint still verifies.
                ops.verify_independent_audit_checkpoint_for_stream(
                    AuditChainStream::Synced,
                    &cp_t2_synced,
                )
                .expect("unadvanced team 2 synced checkpoint must still verify");
            }
        }

        #[test]
        fn f1_multi_team_lifecycle_only_restart_replays_per_scope_and_rejects_broken_link() {
            use pqvcs_kernel::crypto::Profile;
            use pqvcs_server_core::hosted_enrollment::HostedRepositoryIdentity;

            let make_scope = |team: u8| -> (CoreScope, WireScope, [u8; 48]) {
                let core = CoreScope::new(
                    [team; 16],
                    HostedRepositoryIdentity::new(
                        [team + 10; 16],
                        1,
                        b"sha384".to_vec(),
                        Profile::Strict.id().to_vec(),
                    )
                    .unwrap(),
                    [team + 40; 16],
                    [team + 50; 16],
                    b"refs/heads/main".to_vec(),
                )
                .unwrap();
                let wire = WireScope::new(
                    core.team_id,
                    core.repository.repository_id,
                    core.authority_journal_id,
                    core.target_log_id,
                    "refs/heads/main",
                )
                .unwrap();
                let digest = hosted_scope_digest(&core).unwrap();
                (core, wire, digest)
            };

            let (core1, wire1, digest1) = make_scope(11);
            let (core2, wire2, digest2) = make_scope(12);
            let mut configured_scopes = BTreeMap::new();
            configured_scopes.insert(wire1.clone(), core1);
            configured_scopes.insert(wire2.clone(), core2);

            let writes = Arc::new(Mutex::new(Vec::new()));
            let audit_committer = DurableTestAuditCommitter::default();
            let tx_store = StrictFencedTxStore::default();

            let open_lc = |audit_committer: &DurableTestAuditCommitter,
                           tx_store: &StrictFencedTxStore| {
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
                let mut ops = ServiceOperationsAdapter::new(
                    audit_committer.clone(),
                    Some(NullSink),
                    Default::default(),
                    OnCallSchedule::new(slots).unwrap(),
                )
                .unwrap();
                let replayed = decode_audit_payloads(&audit_committer.payloads()).unwrap();
                ops.replay_scoped_audit_events(&replayed).unwrap();
                let coords = tx_store.load_coordinates(MUTATION_GATE_SUBJECT);
                ProductionMutationGate::with_coordinates(
                    RecordingLifecycleHandler {
                        writes: Arc::clone(&writes),
                    },
                    digest1,
                    1_000,
                    ops,
                    test_bindings(),
                    RecoveryCoordinator::new(digest1, [8; 48], [6; 48]).unwrap(),
                    Some(TransactionCoordinator::new(
                        tx_store.clone(),
                        AcceptCoverage,
                    )),
                    coords,
                )
                .with_configured_scopes(&configured_scopes)
                .unwrap()
            };

            let gate = open_lc(&audit_committer, &tx_store);
            assert_eq!(
                gate.handle_authenticated(
                    PeerRole::Client,
                    "t1-user",
                    lifecycle_request(wire1.clone(), "archive", b"req-mt-1"),
                )
                .expect("team 1 archive")
                .outcome,
                "host-accepted"
            );
            assert_eq!(
                gate.handle_authenticated(
                    PeerRole::Client,
                    "t2-user",
                    lifecycle_request(wire2.clone(), "archive", b"req-mt-2"),
                )
                .expect("team 2 archive")
                .outcome,
                "host-accepted"
            );
            assert_eq!(
                gate.handle_authenticated(
                    PeerRole::Client,
                    "t1-user",
                    lifecycle_request(wire1.clone(), "export", b"req-mt-3"),
                )
                .expect("team 1 export")
                .outcome,
                "host-accepted"
            );

            let cp1 = gate
                .operations
                .lock()
                .unwrap()
                .audit_checkpoint(digest1, 1_500)
                .expect("team 1 checkpoint");
            let cp2 = gate
                .operations
                .lock()
                .unwrap()
                .audit_checkpoint(digest2, 1_500)
                .expect("team 2 checkpoint");
            assert_eq!(cp1.event_count(), 2);
            assert_eq!(cp2.event_count(), 1);

            // Restart with multi-team AUDIT_SUBJECT rows must succeed and verify both checkpoints.
            let restarted = open_lc(&audit_committer, &tx_store);
            {
                let ops = restarted.operations.lock().unwrap();
                ops.verify_independent_audit_checkpoint(&cp1)
                    .expect("restarted team 1 checkpoint");
                ops.verify_independent_audit_checkpoint(&cp2)
                    .expect("restarted team 2 checkpoint");
            }

            // Dropping the first Team 1 row breaks Team 1's genesis link and must fail closed.
            let all_events = decode_audit_payloads(&audit_committer.payloads()).unwrap();
            let broken_events = all_events[1..].to_vec();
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
            let mut broken_ops = ServiceOperationsAdapter::new(
                DurableTestAuditCommitter::default(),
                Some(NullSink),
                Default::default(),
                OnCallSchedule::new(slots).unwrap(),
            )
            .unwrap();
            assert!(
                broken_ops
                    .replay_scoped_audit_events(&broken_events)
                    .is_err(),
                "broken per-scope genesis link must fail closed on replay"
            );
            assert!(
                broken_ops.audit_checkpoint(digest2, 1_500).is_err(),
                "failed multi-scope replay must not partially populate other scopes"
            );
        }

        #[test]
        fn inline_lifecycle_gate_denial_leaves_no_outer_audit_or_custody_and_missing_custody_blocks(
        ) {
            struct OutcomeHandler {
                outcome: &'static str,
                reject: bool,
                calls: Arc<std::sync::atomic::AtomicUsize>,
            }
            impl ServiceHandler for OutcomeHandler {
                fn handle(
                    &self,
                    _role: PeerRole,
                    request: HostedRequest,
                ) -> Result<HostedResponse, TransportError> {
                    self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if self.reject {
                        return Err(TransportError::Rejected(
                            "malformed lifecycle payload".into(),
                        ));
                    }
                    HostedResponse::new(request.request_id, self.outcome, Vec::new())
                }
            }

            let scope_digest = [9u8; 48];
            let wire = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire");

            for (outcome, reject, req_id) in [
                ("host-deny-scope", false, b"f2-deny-scope".as_slice()),
                ("host-retention-expired", false, b"f2-expired".as_slice()),
                ("host-conflict", false, b"f2-conflict".as_slice()),
                ("", true, b"f2-malformed".as_slice()),
            ] {
                let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let audit_committer = DurableTestAuditCommitter::default();
                let tx_store = StrictFencedTxStore::default();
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
                let operations = ServiceOperationsAdapter::new(
                    audit_committer.clone(),
                    Some(NullSink),
                    Default::default(),
                    OnCallSchedule::new(slots).expect("schedule"),
                )
                .expect("operations");
                let coordinator = TransactionCoordinator::new(tx_store.clone(), AcceptCoverage);
                let recovery =
                    RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).expect("recovery");
                let gate = ProductionMutationGate::new(
                    OutcomeHandler {
                        outcome,
                        reject,
                        calls: Arc::clone(&calls),
                    },
                    scope_digest,
                    1000,
                    operations,
                    test_bindings(),
                    recovery,
                    Some(coordinator),
                )
                .with_inline_lifecycle_transactions();

                let result = gate.handle_authenticated(
                    PeerRole::Client,
                    "client-1",
                    lifecycle_request(wire.clone(), "archive", req_id),
                );
                if reject {
                    assert!(result.is_err());
                } else {
                    assert_eq!(result.expect("denial response").outcome, outcome);
                }
                assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
                assert!(
                    audit_committer.payloads().is_empty(),
                    "denied/rejected lifecycle op must never commit outer Accepted audit"
                );
                assert_eq!(
                    tx_store.commits(),
                    0,
                    "denied/rejected lifecycle op must never commit outer mutation gate tx"
                );
            }

            // Missing custody still fails closed before inner handler runs.
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let recovery =
                RecoveryCoordinator::new(scope_digest, [8; 48], [6; 48]).expect("recovery");
            let no_custody_gate = ProductionMutationGate::<
                OutcomeHandler,
                MemAuditCommitter,
                NullSink,
                StrictFencedTxStore,
                AcceptCoverage,
            >::new(
                OutcomeHandler {
                    outcome: "host-accepted",
                    reject: false,
                    calls: Arc::clone(&calls),
                },
                scope_digest,
                1000,
                test_ops(),
                test_bindings(),
                recovery,
                None,
            )
            .with_inline_lifecycle_transactions();
            let err = no_custody_gate
                .handle_authenticated(
                    PeerRole::Client,
                    "client-1",
                    lifecycle_request(wire, "archive", b"f2-no-custody"),
                )
                .expect_err("missing custody must block inline lifecycle mutation");
            assert!(err.to_string().contains("ERR_M8_CUSTODY_UNAVAILABLE"));
            assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        }

        #[test]
        fn f1_f2_inline_lifecycle_and_control_plane_streams_reconcile_checkpoints_and_restart() {
            use pqvcs_hosted_service::operations::AuditChainStream;
            use pqvcs_server_core::hosted_operations::{
                commit_scoped_mutation, AuditAction, AuditEventFact, AuditOutcome,
                ScopedMutationFact,
            };

            let scope1 = [0x31u8; 48];
            let scope2 = [0x32u8; 48];
            let wire1 = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire1");
            let wire2 = WireScope::new([9; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main")
                .expect("wire2");

            let cp_chains: Arc<Mutex<BTreeMap<[u8; 48], AuditChain>>> =
                Arc::new(Mutex::new(BTreeMap::new()));
            let lc_chains: Arc<Mutex<BTreeMap<[u8; 48], AuditChain>>> =
                Arc::new(Mutex::new(BTreeMap::new()));

            let append_event = |chains: &Arc<Mutex<BTreeMap<[u8; 48], AuditChain>>>,
                                scope: [u8; 48],
                                action: AuditAction,
                                subject: &[u8],
                                rev: u64| {
                let mut guard = chains.lock().unwrap();
                let chain = guard
                    .entry(scope)
                    .or_insert_with(|| AuditChain::new(scope).expect("chain"));
                let mut committer = MemAuditCommitter {
                    commits: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                };
                let fact = AuditEventFact {
                    scope_digest: scope,
                    actor_alias: [rev as u8; 16],
                    request_digest: [rev as u8; 48],
                    action,
                    subject_digest: sha384(subject),
                    revision: rev,
                    outcome: AuditOutcome::Accepted,
                    time_ms: 1_000 + rev,
                };
                let mutation = ScopedMutationFact {
                    subject_digest: sha384(subject),
                    revision: rev,
                    effect_digest: [rev as u8; 48],
                };
                commit_scoped_mutation(chain, &mut committer, fact, mutation)
                    .expect("append synthetic audit event");
            };

            struct DualInlineHandler {
                wire1: WireScope,
                scope1: [u8; 48],
                scope2: [u8; 48],
                cp_chains: Arc<Mutex<BTreeMap<[u8; 48], AuditChain>>>,
                lc_chains: Arc<Mutex<BTreeMap<[u8; 48], AuditChain>>>,
            }

            impl ServiceHandler for DualInlineHandler {
                fn handle(
                    &self,
                    _role: PeerRole,
                    request: HostedRequest,
                ) -> Result<HostedResponse, TransportError> {
                    let scope = if request.scope == self.wire1 {
                        self.scope1
                    } else {
                        self.scope2
                    };
                    if control_plane_transactional_request(&request) {
                        let mut guard = self.cp_chains.lock().unwrap();
                        let chain = guard
                            .entry(scope)
                            .or_insert_with(|| AuditChain::new(scope).expect("cp chain"));
                        let rev = chain.event_count() + 1;
                        let mut committer = MemAuditCommitter {
                            commits: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                        };
                        commit_scoped_mutation(
                            chain,
                            &mut committer,
                            AuditEventFact {
                                scope_digest: scope,
                                actor_alias: [1; 16],
                                request_digest: sha384(&request.request_id),
                                action: AuditAction::PolicyPublish,
                                subject_digest: sha384(b"hosted-control-plane"),
                                revision: rev,
                                outcome: AuditOutcome::Accepted,
                                time_ms: 1_000 + rev,
                            },
                            ScopedMutationFact {
                                subject_digest: sha384(b"hosted-control-plane"),
                                revision: rev,
                                effect_digest: [1; 48],
                            },
                        )
                        .expect("cp commit");
                    } else {
                        let mut guard = self.lc_chains.lock().unwrap();
                        let chain = guard
                            .entry(scope)
                            .or_insert_with(|| AuditChain::new(scope).expect("lc chain"));
                        let rev = chain.event_count() + 1;
                        let mut committer = MemAuditCommitter {
                            commits: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                        };
                        commit_scoped_mutation(
                            chain,
                            &mut committer,
                            AuditEventFact {
                                scope_digest: scope,
                                actor_alias: [2; 16],
                                request_digest: sha384(&request.request_id),
                                action: AuditAction::Archive,
                                subject_digest: sha384(ARCHIVE_STATE_SUBJECT),
                                revision: rev,
                                outcome: AuditOutcome::Accepted,
                                time_ms: 1_000 + rev,
                            },
                            ScopedMutationFact {
                                subject_digest: sha384(ARCHIVE_STATE_SUBJECT),
                                revision: rev,
                                effect_digest: [2; 48],
                            },
                        )
                        .expect("lc commit");
                    }
                    HostedResponse::new(request.request_id, "host-accepted", Vec::new())
                }
            }

            let build_gate = || {
                let cp_src = Arc::clone(&cp_chains);
                let lc_src = Arc::clone(&lc_chains);
                let mut gate = ProductionMutationGate::new(
                    DualInlineHandler {
                        wire1: wire1.clone(),
                        scope1,
                        scope2,
                        cp_chains: Arc::clone(&cp_chains),
                        lc_chains: Arc::clone(&lc_chains),
                    },
                    scope1,
                    1_000,
                    test_ops(),
                    test_bindings(),
                    RecoveryCoordinator::new(scope1, [8; 48], [6; 48]).unwrap(),
                    Some(TransactionCoordinator::new(
                        StrictFencedTxStore::default(),
                        AcceptCoverage,
                    )),
                )
                .with_inline_lifecycle_transactions()
                .with_audit_source(Arc::new(move || Ok(cp_src.lock().unwrap().clone())))
                .expect("cp audit source")
                .with_lifecycle_audit_source(Arc::new(move || Ok(lc_src.lock().unwrap().clone())))
                .expect("lc audit source");
                gate.scope_digests.insert(wire1.clone(), scope1);
                gate.scope_digests.insert(wire2.clone(), scope2);
                gate
            };

            let gate = build_gate();
            // Team 1 performs both control-plane and inline lifecycle mutations.
            let mut cp_req = lifecycle_request(wire1.clone(), "policy-publish", b"f1f2-cp-1");
            cp_req.operation = "policy-publish".to_owned();
            assert_eq!(
                gate.handle_authenticated(PeerRole::Client, "t1", cp_req)
                    .expect("t1 policy")
                    .outcome,
                "host-accepted"
            );
            assert_eq!(
                gate.handle_authenticated(
                    PeerRole::Client,
                    "t1",
                    lifecycle_request(wire1.clone(), "archive", b"f1f2-lc-1"),
                )
                .expect("t1 archive")
                .outcome,
                "host-accepted"
            );
            // Team 2 performs only inline lifecycle mutation.
            assert_eq!(
                gate.handle_authenticated(
                    PeerRole::Client,
                    "t2",
                    lifecycle_request(wire2.clone(), "cancel", b"f1f2-lc-2"),
                )
                .expect("t2 cancel")
                .outcome,
                "host-accepted"
            );

            let (cp1_synced, cp1_lifecycle, cp2_unique) = {
                let ops = gate.operations.lock().unwrap();
                assert!(
                    ops.audit_checkpoint(scope1, 1_500).is_err(),
                    "mixed scope with Synced + Lifecycle streams must fail closed on unstreamed checkpoint"
                );
                let cp1_synced = ops
                    .audit_checkpoint_for_stream(AuditChainStream::Synced, scope1, 1_500)
                    .expect("scope1 synced checkpoint");
                let cp1_lifecycle = ops
                    .audit_checkpoint_for_stream(AuditChainStream::Lifecycle, scope1, 1_500)
                    .expect("scope1 lifecycle checkpoint");
                let cp2_unique = ops
                    .audit_checkpoint(scope2, 1_500)
                    .expect("scope2 unique lifecycle checkpoint");
                assert_eq!(cp1_synced.event_count(), 1);
                assert_eq!(cp1_lifecycle.event_count(), 1);
                assert_eq!(cp2_unique.event_count(), 1);
                assert_ne!(cp1_synced.head_digest(), cp1_lifecycle.head_digest());
                (cp1_synced, cp1_lifecycle, cp2_unique)
            };

            // Simulate restart: new gate re-syncs both streams from durable state and verifies all checkpoints.
            let restarted = build_gate();
            {
                let ops = restarted.operations.lock().unwrap();
                ops.verify_independent_audit_checkpoint_for_stream(
                    AuditChainStream::Synced,
                    &cp1_synced,
                )
                .expect("restarted scope1 synced checkpoint");
                ops.verify_independent_audit_checkpoint_for_stream(
                    AuditChainStream::Lifecycle,
                    &cp1_lifecycle,
                )
                .expect("restarted scope1 lifecycle checkpoint");
                ops.verify_independent_audit_checkpoint(&cp2_unique)
                    .expect("restarted scope2 lifecycle checkpoint");
            }
            // Silence helper unused warning if refactored later by exercising a second event.
            append_event(
                &lc_chains,
                scope2,
                AuditAction::Export,
                ARCHIVE_STATE_SUBJECT,
                2,
            );
            restarted
                .sync_inline_lifecycle_audit_chains()
                .expect("monotonic lifecycle sync");
            assert_eq!(
                restarted
                    .operations
                    .lock()
                    .unwrap()
                    .audit_checkpoint_for_stream(AuditChainStream::Lifecycle, scope2, 1_600)
                    .expect("updated scope2 lifecycle checkpoint")
                    .event_count(),
                2
            );
        }

        type PendingEntry = ([u8; 48], Option<Vec<u8>>);

        #[derive(Default)]
        struct MemStateStore {
            snapshots: BTreeMap<Vec<u8>, pqvcs_hosted_store::StateSnapshot>,
            journals: BTreeMap<Vec<u8>, Vec<pqvcs_hosted_store::JournalEntry>>,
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

            fn load_journal(
                &mut self,
                subject: &[u8],
            ) -> Result<Option<pqvcs_hosted_store::JournalSnapshot>, StorageFailure> {
                Ok(self.snapshots.get(subject).cloned().map(|head| {
                    pqvcs_hosted_store::JournalSnapshot {
                        head,
                        entries: self.journals.get(subject).cloned().unwrap_or_default(),
                    }
                }))
            }

            fn append_journal(
                &mut self,
                subject: &[u8],
                expected_revision: u64,
                expected_fence: FenceToken,
                next_fence: FenceToken,
                head: &[u8],
                event: &[u8],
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
                        bytes: head.to_vec(),
                        revision,
                        fence: next_fence,
                    },
                );
                self.journals.entry(subject.to_vec()).or_default().push(
                    pqvcs_hosted_store::JournalEntry {
                        sequence: revision,
                        payload: event.to_vec(),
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

        #[test]
        fn durable_audit_committer_appends_constant_bytes_past_16mib() {
            use pqvcs_hosted_store::{
                JournalEntry, JournalSnapshot, PendingResolution, StateCommit, StateSnapshot,
                MAX_RECORD_BYTES,
            };

            #[derive(Default)]
            struct BoundedAuditStore {
                head: Option<StateSnapshot>,
                journal: Vec<JournalEntry>,
                commit_calls: usize,
                append_sizes: Vec<(usize, usize)>,
            }

            impl HostedAuditReplay for BoundedAuditStore {
                fn read_audit_payloads(
                    &mut self,
                    _subject: &[u8],
                ) -> Result<Vec<Vec<u8>>, StorageFailure> {
                    Ok(Vec::new())
                }
            }

            impl HostedStateStore for BoundedAuditStore {
                fn load(
                    &mut self,
                    _subject: &[u8],
                ) -> Result<Option<StateSnapshot>, StorageFailure> {
                    Ok(self.head.clone())
                }

                fn commit(
                    &mut self,
                    _subject: &[u8],
                    _expected_revision: u64,
                    _expected_fence: FenceToken,
                    _next_fence: FenceToken,
                    _state: &[u8],
                    _audit: &[u8],
                    _outbox: &[Vec<u8>],
                ) -> Result<StateCommit, StorageFailure> {
                    self.commit_calls += 1;
                    Err(StorageFailure::Corrupted)
                }

                fn load_journal(
                    &mut self,
                    _subject: &[u8],
                ) -> Result<Option<JournalSnapshot>, StorageFailure> {
                    Ok(self.head.clone().map(|head| JournalSnapshot {
                        head,
                        entries: self.journal.clone(),
                    }))
                }

                fn append_journal(
                    &mut self,
                    _subject: &[u8],
                    expected_revision: u64,
                    expected_fence: FenceToken,
                    next_fence: FenceToken,
                    head: &[u8],
                    event: &[u8],
                    audit: &[u8],
                    _outbox: &[Vec<u8>],
                ) -> Result<StateCommit, StorageFailure> {
                    if head.is_empty()
                        || head.len() > MAX_RECORD_BYTES
                        || event.is_empty()
                        || event.len() > MAX_RECORD_BYTES
                        || audit.is_empty()
                        || audit.len() > MAX_RECORD_BYTES
                    {
                        return Err(StorageFailure::BoundsExceeded);
                    }
                    let actual_rev = self.head.as_ref().map_or(0, |s| s.revision);
                    let actual_fence = self.head.as_ref().map_or(0, |s| s.fence.get());
                    if actual_rev != expected_revision {
                        return Err(StorageFailure::GenerationMismatch {
                            expected: expected_revision,
                            actual: actual_rev,
                        });
                    }
                    if actual_fence != expected_fence.get() {
                        return Err(StorageFailure::FenceMismatch {
                            expected: expected_fence.get(),
                            actual: actual_fence,
                        });
                    }
                    let revision = expected_revision + 1;
                    self.head = Some(StateSnapshot {
                        bytes: head.to_vec(),
                        revision,
                        fence: next_fence,
                    });
                    self.journal.push(JournalEntry {
                        sequence: revision,
                        payload: event.to_vec(),
                    });
                    self.append_sizes.push((head.len(), event.len()));
                    Ok(StateCommit {
                        revision,
                        fence: next_fence,
                    })
                }

                fn reserve_pending(
                    &mut self,
                    _operation: &[u8],
                    _request_id: &[u8],
                    _subject: &[u8],
                    _request_digest: [u8; 48],
                ) -> Result<(), StorageFailure> {
                    Ok(())
                }

                fn complete_pending(
                    &mut self,
                    _operation: &[u8],
                    _request_id: &[u8],
                    _request_digest: [u8; 48],
                    _result: &[u8],
                    _audit: &[u8],
                    _outbox: &[Vec<u8>],
                ) -> Result<(), StorageFailure> {
                    Ok(())
                }

                fn resolve(
                    &mut self,
                    _operation: &[u8],
                    _request_id: &[u8],
                ) -> Result<PendingResolution, StorageFailure> {
                    Ok(PendingResolution::Absent)
                }
            }

            let (mut committer, replayed) =
                DurableAuditCommitter::open(BoundedAuditStore::default())
                    .expect("open audit committer");
            assert!(replayed.is_empty());
            // Build one canonical AuditEvent via AuditEvent::decode and commit
            // enough entries (~390 bytes each) to exceed 16 MiB (MAX_RECORD_BYTES)
            // of cumulative audit data.
            let mut raw_event = pqvcs_server_core::hosted_operations::AUDIT_EVENT_TAG.to_vec();
            let _ = put_b(&mut raw_event, &[1u8; 48]);
            let _ = put_b(&mut raw_event, &[2u8; 16]);
            let _ = put_b(&mut raw_event, &[3u8; 48]);
            put_u64(&mut raw_event, AuditAction::EvidenceWrite.code());
            let _ = put_b(&mut raw_event, &[4u8; 48]);
            put_u64(&mut raw_event, 1);
            put_u64(&mut raw_event, AuditOutcome::Accepted.code());
            put_u64(&mut raw_event, 1_000);
            let _ = put_b(&mut raw_event, &[0u8; 48]);
            let event = AuditEvent::decode(&raw_event).expect("canonical audit event");

            let commits = 45_000u64;
            for rev in 1..=commits {
                let mutation = ScopedMutationFact {
                    subject_digest: [4; 48],
                    revision: rev,
                    effect_digest: [5; 48],
                };
                let receipt = committer
                    .commit_mutation_with_audit(&mutation, &event)
                    .expect("append audit commit");
                assert_eq!(receipt.commit_sequence, rev);
            }
            assert_eq!(committer.store.commit_calls, 0);
            assert_eq!(committer.store.append_sizes.len(), commits as usize);
            let first = committer.store.append_sizes[0];
            let last = *committer.store.append_sizes.last().unwrap();
            assert_eq!(first.0, AUDIT_HEAD_TAG.len() + 8);
            assert_eq!(first.0, last.0, "audit head size must remain constant");
            assert_eq!(
                first.1, last.1,
                "audit entry size must remain constant O(B) per commit"
            );
            let total_entry_bytes: usize =
                committer.store.append_sizes.iter().map(|(_, e)| *e).sum();
            assert!(
                total_entry_bytes > MAX_RECORD_BYTES,
                "cumulative audit data ({total_entry_bytes} bytes) must exceed MAX_RECORD_BYTES ({MAX_RECORD_BYTES})"
            );
        }
    }
}
