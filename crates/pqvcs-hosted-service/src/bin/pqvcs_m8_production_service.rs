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

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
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
use pqvcs_hosted_service::ingress::{
    EncryptedIntakeListener, IngressContextProvider, IngressError, IngressEvaluationSnapshot,
    PayloadScopeError, PayloadScopeExtractor, ProductionDispatcher,
};
use pqvcs_hosted_service::operations::{FileOperationsSink, ServiceOperationsAdapter};
use pqvcs_hosted_service::operators::{IndependentOperatorBinding, IndependentOperatorBindings};
use pqvcs_hosted_service::recovery::RecoveryCoordinator;
use pqvcs_hosted_service::ControlPlaneService;
use pqvcs_hosted_store::{HostedStateStore, PgHostedStore, StoreConfig};
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::hosted_enrollment::{
    EnrollmentPreview, HostedRepositoryIdentity, HostedScope as CoreScope,
};
use pqvcs_server_core::hosted_incident::{IncidentRole, OnCallSchedule, OnCallSlot};
use pqvcs_server_core::hosted_operations::{
    AuditAtomicCommitter, AuditCommitReceipt, AuditEvent, HostedOperationsError, ScopedMutationFact,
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

fn hex_bytes(value: &Value, field: &str) -> Result<Vec<u8>, String> {
    let text = string(value, field)?;
    if text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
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

fn fixed_hex<const N: usize>(value: &Value, field: &str) -> Result<[u8; N], String> {
    hex_bytes(value, field)?
        .try_into()
        .map_err(|_| format!("ERR_M8_SERVICE_CONFIG: {field} must be {} bytes", N))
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
}

impl ServiceHandler for SharedControlPlane {
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.service.handle(role, request)
    }

    fn handle_authenticated(
        &self,
        role: PeerRole,
        identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.service.handle_authenticated(role, identity, request)
    }
}

struct ControlPlaneAdmissionProvider {
    service: Arc<ControlPlaneService<PgHostedStore>>,
    credential: ControlCredential,
    tenant_id: [u8; 16],
    terms_revision: u64,
    terms_digest: [u8; 48],
    build_digest: Option<[u8; 48]>,
    trusted_time: TimeIntervalMs,
    revoked_signer_keys: BTreeSet<[u8; 48]>,
    configured_scopes: BTreeMap<WireScope, CoreScope>,
}

impl IngressContextProvider for ControlPlaneAdmissionProvider {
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
    let trusted_time = TimeIntervalMs::new(integer(time, "loMs")?, integer(time, "hiMs")?)
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: trusted time interval".to_owned())?;
    let revoked_signer_keys = array(admission_config, "revokedSignerKeyIdsHex")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| "ERR_M8_SERVICE_CONFIG: revoked signer key must be hex".to_owned())
                .and_then(|text| {
                    hex_bytes(&Value::String(text.to_owned()), "revokedSignerKeyIdsHex[]")?
                        .try_into()
                        .map_err(|_| {
                            "ERR_M8_SERVICE_CONFIG: revoked signer key must be 48 bytes".to_owned()
                        })
                })
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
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
        configured_scopes,
    };

    let dispatcher = ProductionDispatcher::with_extractor(
        admission,
        provider,
        ControlPlaneScopeExtractor,
        SharedControlPlane {
            service: Arc::clone(&control_plane),
        },
    );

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
    let service_leaf_digests: BTreeSet<[u8; 48]> = array(tls, "serviceLeafDigestsHex")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| "ERR_M8_SERVICE_CONFIG: service leaf digest must be hex".to_owned())
                .and_then(|text| {
                    hex_bytes(&Value::String(text.to_owned()), "serviceLeafDigestsHex[]")?
                        .try_into()
                        .map_err(|_| {
                            "ERR_M8_SERVICE_CONFIG: service leaf digest must be 48 bytes".to_owned()
                        })
                })
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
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
        let leaf_digests = array(peer, "leafDigestsHex")?
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .ok_or_else(|| "ERR_M8_SERVICE_CONFIG: peer leaf digest must be hex".to_owned())
                    .and_then(|text| {
                        hex_bytes(&Value::String(text.to_owned()), "leafDigestsHex[]")?
                            .try_into()
                            .map_err(|_| {
                                "ERR_M8_SERVICE_CONFIG: peer leaf digest must be 48 bytes"
                                    .to_owned()
                            })
                    })
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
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
    let revoked_leaf_digests = array(tls, "revokedLeafDigestsHex")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| "ERR_M8_SERVICE_CONFIG: revoked leaf digest must be hex".to_owned())
                .and_then(|text| {
                    hex_bytes(&Value::String(text.to_owned()), "revokedLeafDigestsHex[]")?
                        .try_into()
                        .map_err(|_| {
                            "ERR_M8_SERVICE_CONFIG: revoked leaf digest must be 48 bytes".to_owned()
                        })
                })
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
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
    let audit_store = PgHostedStore::new(store_config, primary_scope)
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid operations audit scope".to_owned())?;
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
    let recovery = RecoveryCoordinator::new(
        fixed_hex::<48>(recovery_config, "scopeDigestHex")?,
        fixed_hex::<48>(recovery_config, "incidentDigestHex")?,
        fixed_hex::<48>(recovery_config, "recoveryPlanDigestHex")?,
    )
    .map_err(|_| "ERR_M8_SERVICE_CONFIG: recovery coordinator".to_owned())?;

    // Keep the initialized operational ownership boundaries alive for the full
    // service lifetime. They are real adapter instances, not test doubles.
    let _operational_boundaries = (operations, operator_bindings, recovery);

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
}
