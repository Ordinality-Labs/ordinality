use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::daemon_backup::{
    encode_key_field as backup_encode_key_field, encode_request as backup_encode_request,
    ACTION_JOURNAL_HEAD,
};
use crate::daemon_telemetry::{encode_request as telemetry_encode_request, ACTION_READ_STATUS};
use crate::ingress::canonical_scope_digest;
use aws_lc_rs::digest::{digest, SHA384};
use pqvcs_hosted_net::tls::{
    cert_digest, EndpointRecord, PeerPin, TlsClient, TlsIdentityMaterial, TlsOperatorClient,
    TlsPhase, TlsTrust, TLS13_PROTOCOL,
};
use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedResponse, HostedScope as WireScope,
    HostedTransport, OperatorTransport, PeerCredential, PeerRole, TransportError, MAX_FRAME_BYTES,
    MAX_PAYLOAD_BYTES,
};
use pqvcs_hosted_store::transaction::{
    FencedCommitReceipt, FencedTransactionStore, TransactionCoverage,
};
use pqvcs_hosted_store::{PgHostedStore, StoreConfig};
use pqvcs_server_error::StorageFailure;
use pqvcs_wire::hosted_enrollment::HostedScope as CoreScope;
use serde_json::{json, Map, Value};

use super::unsupported;

pub(crate) const BACKUP_CUSTODY_LOGICAL_ID: &str = "BACKUP-CUSTODY-01";

pub(crate) fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest(&SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

pub(crate) fn hex_decode(text: &str, field: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return error(
            "ERR_M8_ADAPTER_CONFIG",
            format!("{field} must be lowercase hex"),
        );
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let high = (pair[0] as char).to_digit(16).unwrap_or(0) as u8;
        let low = (pair[1] as char).to_digit(16).unwrap_or(0) as u8;
        out.push((high << 4) | low);
    }
    Ok(out)
}

pub(crate) fn fixed_hex<const N: usize>(text: &str, field: &str) -> Result<[u8; N], String> {
    hex_decode(text, field)?
        .try_into()
        .map_err(|_| format!("ERR_M8_ADAPTER_CONFIG: {field} must be {N} bytes"))
}

pub(crate) fn digest_text(bytes: &[u8]) -> String {
    format!("sha384:{}", hex_lower(&sha384(bytes)))
}

pub(crate) fn digest_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|_| {
        format!(
            "ERR_M8_ADAPTER_PREREQUISITE: cannot read pinned executable {}",
            path.display()
        )
    })?;
    Ok(digest_text(&bytes))
}

pub(crate) fn canonical_json(value: &Value) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value)
        .map_err(|_| "ERR_M8_ADAPTER_REQUEST: canonical JSON encoding".to_owned())
}

pub(crate) fn digest_json(value: &Value) -> Result<String, String> {
    Ok(digest_text(&canonical_json(value)?))
}

pub(crate) fn error<T>(code: &'static str, detail: impl AsRef<str>) -> Result<T, String> {
    Err(format!("{code}: {}", detail.as_ref()))
}

pub(crate) fn object<'a>(value: &'a Value, path: &str) -> Result<&'a Map<String, Value>, String> {
    value
        .as_object()
        .ok_or_else(|| format!("ERR_M8_ADAPTER_REQUEST: {path} must be an object"))
}

pub(crate) fn field<'a>(value: &'a Value, key: &str, path: &str) -> Result<&'a Value, String> {
    value
        .get(key)
        .ok_or_else(|| format!("ERR_M8_ADAPTER_REQUEST: missing {path}.{key}"))
}

pub(crate) fn string(value: &Value, key: &str, path: &str) -> Result<String, String> {
    field(value, key, path)?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("ERR_M8_ADAPTER_REQUEST: {path}.{key} must be a string"))
}

pub(crate) fn boolean(value: &Value, key: &str, path: &str) -> Result<bool, String> {
    field(value, key, path)?
        .as_bool()
        .ok_or_else(|| format!("ERR_M8_ADAPTER_REQUEST: {path}.{key} must be a boolean"))
}

pub(crate) fn array<'a>(value: &'a Value, key: &str, path: &str) -> Result<&'a [Value], String> {
    field(value, key, path)?
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| format!("ERR_M8_ADAPTER_REQUEST: {path}.{key} must be an array"))
}

pub(crate) fn digest_string(value: &Value, key: &str, path: &str) -> Result<String, String> {
    let text = string(value, key, path)?;
    if text.len() != 103 && !(text.starts_with("sha384:") && text.len() == 103) {
        // sha384: plus 96 lowercase hex characters is 103 bytes. Keep this
        // explicit because evidence validation depends on exact formatting.
    }
    if !text.starts_with("sha384:")
        || text.len() != 103
        || !text[7..]
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return error(
            "ERR_M8_ADAPTER_REQUEST",
            format!("{path}.{key} must be a lowercase sha384 digest"),
        );
    }
    Ok(text)
}

#[derive(Debug)]
pub(crate) struct ServiceRuntimePin {
    pub(crate) logical_id: String,
    pub(crate) pid_files: Vec<PathBuf>,
    pub(crate) binary_pin: String,
}

#[derive(Debug, Clone)]
pub(crate) struct PostgresRuntime {
    pub(crate) connection_env: String,
    pub(crate) root_certificate_pem: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub(crate) struct TlsClientBinding {
    pub(crate) binding_id: String,
    pub(crate) logical_id: String,
    pub(crate) role: PeerRole,
    pub(crate) identity: String,
    pub(crate) service_identity: String,
    pub(crate) secret_file: PathBuf,
    pub(crate) certificate_chain_der: Vec<PathBuf>,
    pub(crate) private_key_pkcs8_der: PathBuf,
    pub(crate) root_certificates_der: Vec<PathBuf>,
    pub(crate) service_leaf_digests: BTreeSet<[u8; 48]>,
    pub(crate) revoked_leaf_digests: BTreeSet<[u8; 48]>,
    pub(crate) negative_control: bool,
}

#[derive(Debug)]
pub(crate) struct RuntimeConfig {
    pub(crate) services: Vec<ServiceRuntimePin>,
    pub(crate) scope: Option<WireScope>,
    pub(crate) core_scope: Option<CoreScope>,
    pub(crate) postgres: Option<PostgresRuntime>,
    pub(crate) client_bindings: Vec<TlsClientBinding>,
    pub(crate) revoked_worker_binding_id: Option<String>,
}

#[derive(Debug)]
pub(crate) struct CaseExecution {
    pub(crate) before_state_digest: String,
    pub(crate) after_state_digest: String,
    pub(crate) durable_effect_count: u64,
    pub(crate) assertion_details: BTreeMap<String, String>,
    pub(crate) evidence_refs: Vec<Value>,
    pub(crate) authoritative_rereads: Vec<Value>,
    pub(crate) database_sequences: Vec<String>,
    pub(crate) custody_sequences: Vec<String>,
    pub(crate) state_before_after: Vec<String>,
    pub(crate) faults_injected: Vec<String>,
}

#[derive(Debug)]
pub(crate) struct ChannelObservation {
    pub(crate) logical_id: String,
    pub(crate) outcome: String,
    pub(crate) response_digest: String,
    pub(crate) endpoint_record_digest: String,
    pub(crate) endpoint_fact: String,
}

#[derive(Debug)]
pub(crate) struct PostgresObservation {
    pub(crate) resolution_digest: String,
    pub(crate) state_digest: String,
    pub(crate) fresh_fact: String,
    pub(crate) tls_endpoint_digest: String,
    pub(crate) tls_session_digest: String,
    pub(crate) tls_fact: String,
}

pub(crate) fn endpoint_socket(endpoint: &str) -> Result<SocketAddr, String> {
    let without_scheme = endpoint
        .split_once("://")
        .map(|(_, rest)| rest)
        .ok_or_else(|| "ERR_ENDPOINT_NOT_DISPOSABLE: endpoint has no explicit scheme".to_owned())?;
    let authority = without_scheme
        .split('/')
        .next()
        .ok_or_else(|| "ERR_ENDPOINT_NOT_DISPOSABLE: endpoint authority absent".to_owned())?;
    let socket: SocketAddr = authority.parse().map_err(|_| {
        "ERR_ENDPOINT_NOT_DISPOSABLE: endpoint is not a numeric host:port".to_owned()
    })?;
    if !socket.ip().is_loopback() {
        return error(
            "ERR_ENDPOINT_NOT_DISPOSABLE",
            "endpoint is not loopback in the M8 local boundary",
        );
    }
    Ok(socket)
}

pub(crate) fn endpoint_for_logical(request: &Value, logical: &str) -> Result<String, String> {
    let services = field(
        field(request, "operatorProfile", "$")?,
        "services",
        "$.operatorProfile",
    )?;
    for key in ["hostedService", "postgres", "backupCustody", "telemetry"] {
        if let Some(service) = services.get(key) {
            if service.get("logicalId").and_then(Value::as_str) == Some(logical) {
                return string(service, "endpoint", "$.operatorProfile.services");
            }
        }
    }
    if let Some(witnesses) = services.get("witnessOperators").and_then(Value::as_array) {
        for service in witnesses {
            if service.get("logicalId").and_then(Value::as_str) == Some(logical) {
                return string(
                    service,
                    "endpoint",
                    "$.operatorProfile.services.witnessOperators",
                );
            }
        }
    }
    error(
        "ERR_M8_ADAPTER_PREREQUISITE",
        format!("no operator endpoint for {logical}"),
    )
}

#[cfg_attr(not(unix), allow(unused_variables))]
pub(crate) fn read_runtime_file(
    path: &Path,
    private: bool,
    field: &str,
) -> Result<Vec<u8>, String> {
    let metadata = fs::metadata(path).map_err(|_| {
        format!(
            "ERR_M8_ADAPTER_PREREQUISITE: cannot stat {field} at {}",
            path.display()
        )
    })?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return error(
                "ERR_M8_ADAPTER_PREREQUISITE",
                format!("{field} is readable by group or others"),
            );
        }
    }
    #[cfg(not(unix))]
    let _ = (private, metadata);
    let bytes = fs::read(path).map_err(|_| {
        format!(
            "ERR_M8_ADAPTER_PREREQUISITE: cannot read {field} at {}",
            path.display()
        )
    })?;
    if bytes.is_empty() || bytes.len() > 1024 * 1024 {
        return error(
            "ERR_M8_ADAPTER_CONFIG",
            format!("{field} is empty or exceeds its bounded size"),
        );
    }
    Ok(bytes)
}

pub(crate) fn load_tls_material(binding: &TlsClientBinding) -> Result<TlsIdentityMaterial, String> {
    let chain = binding
        .certificate_chain_der
        .iter()
        .map(|path| read_runtime_file(path, false, "certificateChainDer"))
        .collect::<Result<Vec<_>, _>>()?;
    let key = read_runtime_file(&binding.private_key_pkcs8_der, true, "privateKeyPkcs8Der")?;
    Ok(TlsIdentityMaterial::from_der(chain, key))
}

pub(crate) fn tls_trust(
    binding: &TlsClientBinding,
    server_binding: &TlsClientBinding,
    wrong_service_pin: bool,
) -> Result<TlsTrust, String> {
    let chain = binding
        .certificate_chain_der
        .iter()
        .map(|path| read_runtime_file(path, false, "certificateChainDer"))
        .collect::<Result<Vec<_>, _>>()?;
    let own_leaf = chain
        .first()
        .ok_or_else(|| "ERR_M8_ADAPTER_CONFIG: empty client certificate chain".to_owned())?;
    let root_certs_der = binding
        .root_certificates_der
        .iter()
        .map(|path| read_runtime_file(path, false, "rootCertificatesDer"))
        .collect::<Result<Vec<_>, _>>()?;
    let service_leaf_digests = if wrong_service_pin {
        BTreeSet::from([sha384(b"m8-wrong-peer-pin-negative-control")])
    } else {
        server_binding.service_leaf_digests.clone()
    };
    let mut pins = BTreeMap::new();
    pins.insert(
        server_binding.service_identity.clone(),
        PeerPin {
            role: PeerRole::Client,
            leaf_digests: service_leaf_digests,
        },
    );
    pins.insert(
        binding.identity.clone(),
        PeerPin {
            role: binding.role,
            leaf_digests: BTreeSet::from([cert_digest(own_leaf)]),
        },
    );
    Ok(TlsTrust {
        root_certs_der,
        pins,
        revoked_leaf_digests: binding.revoked_leaf_digests.clone(),
    })
}

const MAX_CACHED_TLS_CLIENTS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct TlsClientCacheKey {
    endpoint: SocketAddr,
    binding_id: String,
    logical_id: String,
    role: u8,
    identity: String,
    service_identity: String,
    secret_file: PathBuf,
    certificate_chain_der: Vec<PathBuf>,
    private_key_pkcs8_der: PathBuf,
    root_certificates_der: Vec<PathBuf>,
    service_leaf_digests: BTreeSet<[u8; 48]>,
    revoked_leaf_digests: BTreeSet<[u8; 48]>,
}

impl TlsClientCacheKey {
    fn from_bindings(
        binding: &TlsClientBinding,
        endpoint: SocketAddr,
        server_binding: &TlsClientBinding,
    ) -> Self {
        Self {
            endpoint,
            binding_id: binding.binding_id.clone(),
            logical_id: binding.logical_id.clone(),
            role: match binding.role {
                PeerRole::Client => 0,
                PeerRole::Operator => 1,
            },
            identity: binding.identity.clone(),
            service_identity: server_binding.service_identity.clone(),
            secret_file: binding.secret_file.clone(),
            certificate_chain_der: binding.certificate_chain_der.clone(),
            private_key_pkcs8_der: binding.private_key_pkcs8_der.clone(),
            root_certificates_der: binding.root_certificates_der.clone(),
            service_leaf_digests: server_binding.service_leaf_digests.clone(),
            revoked_leaf_digests: binding.revoked_leaf_digests.clone(),
        }
    }
}

fn tls_client_cache() -> &'static Mutex<BTreeMap<TlsClientCacheKey, TlsClient>> {
    static CACHE: OnceLock<Mutex<BTreeMap<TlsClientCacheKey, TlsClient>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub(crate) fn tls_client(
    binding: &TlsClientBinding,
    endpoint: SocketAddr,
    wrong_service_pin: bool,
) -> Result<TlsClient, String> {
    tls_client_for_server(binding, endpoint, binding, wrong_service_pin)
}

pub(crate) fn tls_client_for_server(
    binding: &TlsClientBinding,
    endpoint: SocketAddr,
    server_binding: &TlsClientBinding,
    wrong_service_pin: bool,
) -> Result<TlsClient, String> {
    let cacheable = !wrong_service_pin && !binding.negative_control;
    let cache_key =
        cacheable.then(|| TlsClientCacheKey::from_bindings(binding, endpoint, server_binding));
    if let Some(key) = &cache_key {
        if let Ok(cache) = tls_client_cache().lock() {
            if let Some(cached) = cache.get(key) {
                return Ok(cached.with_fresh_observations());
            }
        }
    }
    let secret = read_runtime_file(&binding.secret_file, true, "secretFile")?;
    if secret.len() < 32 || secret.len() > 256 {
        return error(
            "ERR_M8_ADAPTER_CONFIG",
            "transport secret file is outside the bounded peer-secret size",
        );
    }
    let credential = match binding.role {
        PeerRole::Client => PeerCredential::client(binding.identity.clone(), secret),
        PeerRole::Operator => PeerCredential::operator(binding.identity.clone(), secret),
    };
    let material = load_tls_material(binding)?;
    let trust = tls_trust(binding, server_binding, wrong_service_pin)?;
    let client = TlsClient::new(
        endpoint,
        credential,
        &material,
        trust,
        &server_binding.service_identity,
    )
    .map_err(|error| format!("ERR_M8_ADAPTER_PREREQUISITE: TLS client pin invalid: {error}"))?;
    if let Some(key) = cache_key {
        if let Ok(mut cache) = tls_client_cache().lock() {
            if cache.len() >= MAX_CACHED_TLS_CLIENTS {
                cache.clear();
            }
            cache.insert(key, client.clone());
        }
    }
    Ok(client.with_fresh_observations())
}

pub(crate) fn endpoint_record_fact(logical_id: &str, record: &EndpointRecord) -> String {
    format!(
        "m8-endpoint-record/v1\0{logical_id}\0{:?}\0{}\0alpn={}\0role={:?}\0peer={}\0pin={}\0reached={:?}\0failure={:?}\0detail={}",
        record.end,
        record.protocol,
        record.alpn_match,
        record.role,
        record.peer_identity.as_deref().unwrap_or("<none>"),
        record.pin_match,
        record.reached,
        record.failure_phase,
        record.detail
    )
}

pub(crate) fn validate_positive_endpoint_record(
    logical_id: &str,
    records: &[EndpointRecord],
) -> Result<(String, String), String> {
    if records.len() != 1 {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!("{logical_id}: expected exactly one client endpoint record"),
        );
    }
    let record = &records[0];
    if record.protocol != TLS13_PROTOCOL
        || !record.alpn_match
        || !record.pin_match
        || record.failure_phase.is_some()
        || record.reached != TlsPhase::FrameExchange
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!(
                "{logical_id}: positive endpoint did not complete pinned TLS 1.3 frame exchange"
            ),
        );
    }
    let fact = endpoint_record_fact(logical_id, record);
    Ok((digest_text(fact.as_bytes()), fact))
}

pub(crate) fn case_wire_scope(base: &WireScope, label: &str) -> Result<WireScope, String> {
    let candidate = format!("{}/{label}", base.target);
    let target = if candidate.len() <= 256 {
        candidate
    } else {
        format!(
            "case/{}",
            hex_lower(&sha384(candidate.as_bytes()))[..32].to_owned()
        )
    };
    WireScope::new(
        base.team,
        base.repository,
        base.authority_journal,
        base.target_log,
        target,
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: invalid case scope: {err}"))
}

pub(crate) fn probe_payload(
    logical_id: &str,
    wire_scope: &WireScope,
) -> Result<(&'static str, Vec<u8>, &'static str), String> {
    match logical_id {
        "SVC-HOSTED-01" => Ok(("policy-fetch", Vec::new(), "hosted-control-plane-reread")),
        "BACKUP-CUSTODY-01" => {
            let scope = crate::ingress::canonical_scope_digest(wire_scope);
            Ok((
                "status",
                backup_encode_request(ACTION_JOURNAL_HEAD, |out| {
                    backup_encode_key_field(out, &scope);
                }),
                "backup-journal-head-reread",
            ))
        }
        "TELEMETRY-01" => Ok((
            "status",
            telemetry_encode_request(ACTION_READ_STATUS, |_out| {}),
            "telemetry-status-reread",
        )),
        "WITNESS-OP-01" | "WITNESS-OP-02" | "WITNESS-OP-03" | "WITNESS-OP-04" => {
            Ok(("witness-status", Vec::new(), "witness-status-reread"))
        }
        _ => error(
            "ERR_M8_ADAPTER_CASE",
            format!("{logical_id}: no TLS channel probe is registered"),
        ),
    }
}

pub(crate) fn profile_identity_digest(request: &Value, logical_id: &str) -> Result<String, String> {
    for pin in array(field(request, "profile", "$")?, "endpointPins", "$.profile")? {
        if pin.get("logicalId").and_then(Value::as_str) == Some(logical_id) {
            return digest_string(pin, "identityDigest", "$.profile.endpointPins[]");
        }
    }
    error(
        "ERR_M8_ADAPTER_PREREQUISITE",
        format!("profile has no endpoint identity pin for {logical_id}"),
    )
}

pub(crate) fn validate_binding_endpoint_pin(
    request: &Value,
    binding: &TlsClientBinding,
) -> Result<(), String> {
    let expected = profile_identity_digest(request, &binding.logical_id)?;
    let pinned = binding.service_leaf_digests.len() == 1
        && binding
            .service_leaf_digests
            .iter()
            .map(|digest| format!("sha384:{}", hex_lower(digest)))
            .any(|digest| digest == expected);
    if !pinned {
        return error(
            "ERR_M8_ADAPTER_PREREQUISITE",
            format!(
                "{} runtime TLS leaf pin does not include the immutable profile endpoint identity",
                binding.logical_id
            ),
        );
    }
    let expected_role = if binding.logical_id.starts_with("WITNESS-OP-") {
        PeerRole::Operator
    } else {
        PeerRole::Client
    };
    if binding.role != expected_role {
        return error(
            "ERR_M8_ADAPTER_CONFIG",
            format!(
                "{} client binding has the wrong transport role",
                binding.logical_id
            ),
        );
    }
    Ok(())
}

pub(crate) fn perform_channel_probe(
    runtime: &RuntimeConfig,
    request: &Value,
    case_id: &str,
    binding: &TlsClientBinding,
) -> Result<ChannelObservation, String> {
    validate_binding_endpoint_pin(request, binding)?;
    let endpoint = endpoint_socket(&endpoint_for_logical(request, &binding.logical_id)?)?;
    let scope = runtime.scope.clone().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
    })?;
    let (operation, payload, kind) = probe_payload(&binding.logical_id, &scope)?;
    let request_id = format!(
        "{case_id}-{}-{}",
        binding.logical_id,
        string(request, "runId", "$")?
    )
    .into_bytes();
    let hosted_request = HostedRequest {
        scope,
        operation: operation.to_owned(),
        request_id,
        expected_revision: 0,
        payload,
    };
    let client = tls_client(binding, endpoint, false)?;
    let deadline = Deadline::after(Duration::from_secs(5));
    let cancel = CancellationToken::new();
    let (response, records) = if binding.role == PeerRole::Operator {
        let client = TlsOperatorClient::new(client).map_err(|error| {
            format!("ERR_M8_ADAPTER_PREREQUISITE: operator client pin invalid: {error}")
        })?;
        let response = client
            .exchange_operator(hosted_request, deadline, &cancel)
            .map_err(|error| {
                format!(
                    "ERR_M8_ADAPTER_CASE: {} positive operator channel failed before response: {error}",
                    binding.logical_id
                )
            })?;
        (response, client.observations().records())
    } else {
        let response = client
            .exchange(hosted_request, deadline, &cancel)
            .map_err(|error| {
                format!(
                    "ERR_M8_ADAPTER_CASE: {} positive client channel failed before response: {error}",
                    binding.logical_id
                )
            })?;
        (response, client.observations().records())
    };
    let outcome_ok = if binding.logical_id == "SVC-HOSTED-01" {
        matches!(
            response.outcome.as_str(),
            "host-accepted" | "host-inert-retry" | "host-incomplete"
        )
    } else {
        response.outcome == "host-accepted"
    };
    if !outcome_ok {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!(
                "{} positive channel returned unexpected application outcome {}",
                binding.logical_id, response.outcome
            ),
        );
    }
    let (endpoint_record_digest, endpoint_fact) =
        validate_positive_endpoint_record(&binding.logical_id, &records)?;
    let mut response_fact =
        Vec::from(format!("m8-channel-response/v1\0{}\0{kind}\0", binding.logical_id).as_bytes());
    response_fact.extend_from_slice(response.outcome.as_bytes());
    response_fact.push(0);
    response_fact.extend_from_slice(&response.result);
    Ok(ChannelObservation {
        logical_id: binding.logical_id.clone(),
        outcome: response.outcome,
        response_digest: digest_text(&response_fact),
        endpoint_record_digest,
        endpoint_fact,
    })
}

pub(crate) fn probe_postgres(
    runtime: &RuntimeConfig,
    request: &Value,
    case_id: &str,
    phase: &str,
) -> Result<PostgresObservation, String> {
    let postgres = runtime.postgres.as_ref().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no PostgreSQL connection environment reference"
            .to_owned()
    })?;
    let scope = runtime.core_scope.clone().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted store scope".to_owned()
    })?;
    let connection = env::var(&postgres.connection_env).map_err(|_| {
        format!(
            "ERR_M8_ADAPTER_PREREQUISITE: PostgreSQL connection env {} is absent",
            postgres.connection_env
        )
    })?;
    let mut config = StoreConfig::new(connection)
        .map_err(|_| "ERR_M8_ADAPTER_CONFIG: invalid PostgreSQL store configuration".to_owned())?;
    if let Some(path) = &postgres.root_certificate_pem {
        config = config.with_root_certificate_pem(read_runtime_file(
            path,
            false,
            "postgres.rootCertificatePem",
        )?);
    }
    let mut store = PgHostedStore::new(config, scope)
        .map_err(|_| "ERR_M8_ADAPTER_CONFIG: invalid PostgreSQL hosted scope".to_owned())?;
    let endpoint_observation = store.probe_tls_endpoint().map_err(|error| {
        format!("ERR_M8_ADAPTER_CASE: PostgreSQL TLS endpoint probe failed: {error}")
    })?;
    let expected_leaf = profile_identity_digest(request, "STORE-PG-01")?;
    let actual_leaf = format!("sha384:{}", hex_lower(&endpoint_observation.leaf_digest));
    if actual_leaf != expected_leaf {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "PostgreSQL leaf certificate does not match the immutable endpoint identity pin",
        );
    }
    let session_observation = store.reread_tls_session().map_err(|error| {
        format!("ERR_M8_ADAPTER_CASE: PostgreSQL TLS session reread failed: {error}")
    })?;
    let operation = format!("m8-network-probe-{case_id}").into_bytes();
    let request_id = format!("{case_id}-scoped-reread").into_bytes();
    let resolution = store
        .resolve_operation(&operation, &request_id)
        .map_err(|error| {
            format!("ERR_M8_ADAPTER_CASE: PostgreSQL authoritative reread failed: {error}")
        })?;
    let resolution_kind = match resolution {
        pqvcs_hosted_store::transaction::FencedResolution::Absent => "absent",
        pqvcs_hosted_store::transaction::FencedResolution::Pending { .. } => "pending",
        pqvcs_hosted_store::transaction::FencedResolution::Committed { .. } => "committed",
    };
    if resolution_kind != "absent" {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "PostgreSQL network probe reservation unexpectedly exists",
        );
    }
    let state_fact = format!("m8-postgres-state/v1\0{case_id}\0scoped-reread\0{resolution_kind}");
    let fresh_fact =
        format!("m8-postgres-reread/v1\0{case_id}\0{phase}\0fresh-connection\0{resolution_kind}");
    let tls_fact = format!(
        "m8-postgres-tls/v1\0role=store\0leaf={}\0pinMatch=true\0failurePhase=none\0ssl={}\0protocol={}\0cipher={}",
        hex_lower(&endpoint_observation.leaf_digest),
        session_observation.ssl,
        session_observation.protocol_version,
        session_observation.cipher
    );
    let resolution_digest = digest_text(fresh_fact.as_bytes());
    Ok(PostgresObservation {
        resolution_digest,
        state_digest: digest_text(state_fact.as_bytes()),
        fresh_fact,
        tls_endpoint_digest: digest_text(
            format!(
                "m8-postgres-leaf/v1\0{}",
                hex_lower(&endpoint_observation.leaf_digest)
            )
            .as_bytes(),
        ),
        tls_session_digest: digest_text(tls_fact.as_bytes()),
        tls_fact,
    })
}

pub(crate) fn topology_refs(case: &Value) -> Result<Vec<String>, String> {
    array(case, "topologyRefs", "$.cases")?
        .iter()
        .map(|value| {
            value.as_str().map(str::to_owned).ok_or_else(|| {
                "ERR_M8_ADAPTER_REQUEST: topologyRefs entries must be strings".to_owned()
            })
        })
        .collect()
}

pub(crate) struct AllowCoverage;

impl TransactionCoverage for AllowCoverage {
    fn covers_commit(&mut self, _commit: &FencedCommitReceipt) -> Result<bool, StorageFailure> {
        Ok(true)
    }
}

pub(crate) struct LiveTopologyObservation {
    pub(crate) before_pg: PostgresObservation,
    pub(crate) channels: Vec<ChannelObservation>,
    pub(crate) after_pg: PostgresObservation,
}

pub(crate) fn require_live_runtime(runtime: &RuntimeConfig, suite: &str) -> Result<(), String> {
    if runtime.postgres.is_none()
        || runtime.scope.is_none()
        || runtime.core_scope.is_none()
        || runtime.client_bindings.is_empty()
    {
        return error(
            "ERR_M8_ADAPTER_PREREQUISITE",
            format!(
                "live {suite} execution requires postgres, hosted scope, core scope, and TLS client bindings"
            ),
        );
    }
    Ok(())
}

pub(crate) fn validate_distinct_endpoint_identities(
    request: &Value,
    refs: &[String],
) -> Result<(), String> {
    let mut endpoint_identities = BTreeSet::new();
    for logical in refs {
        if !endpoint_identities.insert(profile_identity_digest(request, logical)?) {
            return error(
                "ERR_M8_ADAPTER_CASE",
                "endpoint identities are not distinct across the pinned topology",
            );
        }
    }
    Ok(())
}

pub(crate) fn validate_required_topology_refs(
    refs: &[String],
    suite: &str,
    required_refs: &[&str],
) -> Result<(), String> {
    for required in required_refs {
        if !refs.iter().any(|logical| logical == required) {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!("{suite} case is missing required topology ref {required}"),
            );
        }
    }
    Ok(())
}

pub(crate) fn validate_backup_custody_separation(
    request: &Value,
    refs: &[String],
    suite: &str,
) -> Result<(), String> {
    if !refs
        .iter()
        .any(|logical| logical == BACKUP_CUSTODY_LOGICAL_ID)
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!("{suite} case must include BACKUP-CUSTODY-01 in topologyRefs"),
        );
    }
    validate_distinct_endpoint_identities(request, refs)?;
    let custody_digest = profile_identity_digest(request, BACKUP_CUSTODY_LOGICAL_ID)?;
    for logical in refs {
        if logical == BACKUP_CUSTODY_LOGICAL_ID {
            continue;
        }
        if profile_identity_digest(request, logical)? == custody_digest {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!(
                    "{BACKUP_CUSTODY_LOGICAL_ID} endpoint identity is not separate from {logical}"
                ),
            );
        }
    }
    Ok(())
}

pub(crate) fn find_binding<'a>(
    runtime: &'a RuntimeConfig,
    logical_id: &str,
) -> Result<&'a TlsClientBinding, String> {
    runtime
        .client_bindings
        .iter()
        .find(|binding| binding.logical_id == logical_id && !binding.negative_control)
        .ok_or_else(|| {
            format!("ERR_M8_ADAPTER_PREREQUISITE: no pinned client TLS binding for {logical_id}")
        })
}

pub(crate) fn probe_topology_channels(
    runtime: &RuntimeConfig,
    request: &Value,
    case_id: &str,
    refs: &[String],
    suite: &str,
) -> Result<Vec<ChannelObservation>, String> {
    let mut channels = Vec::new();
    for logical in refs {
        if logical == "STORE-PG-01" {
            continue;
        }
        let binding = find_binding(runtime, logical)?;
        channels.push(perform_channel_probe(runtime, request, case_id, binding)?);
    }
    if channels.is_empty() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!("{suite} case selected no TLS channel"),
        );
    }
    Ok(channels)
}

pub(crate) fn run_live_probes(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
    case_id: &str,
    suite: &str,
) -> Result<LiveTopologyObservation, String> {
    let refs = topology_refs(case)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, case_id, &refs, suite)?;
    let after_pg = probe_postgres(runtime, request, case_id, "after")?;
    Ok(LiveTopologyObservation {
        before_pg,
        channels,
        after_pg,
    })
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1_700_000_000_000)
        .max(1)
}

pub(crate) fn case_scope(
    runtime: &RuntimeConfig,
    label: &str,
) -> Result<(WireScope, [u8; 48]), String> {
    let base = runtime.scope.as_ref().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
    })?;
    let wire = case_wire_scope(base, label)?;
    let digest = canonical_scope_digest(&wire);
    Ok((wire, digest))
}

pub(crate) fn runtime_core_scope(runtime: &RuntimeConfig) -> Result<CoreScope, String> {
    runtime.core_scope.clone().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted store scope".to_owned()
    })
}

pub(crate) fn open_pg_store(
    runtime: &RuntimeConfig,
    scope: CoreScope,
) -> Result<PgHostedStore, String> {
    let postgres = runtime.postgres.as_ref().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no PostgreSQL connection environment reference"
            .to_owned()
    })?;
    let connection = env::var(&postgres.connection_env).map_err(|_| {
        format!(
            "ERR_M8_ADAPTER_PREREQUISITE: PostgreSQL connection env {} is absent",
            postgres.connection_env
        )
    })?;
    let mut config = StoreConfig::new(connection)
        .map_err(|_| "ERR_M8_ADAPTER_CONFIG: invalid PostgreSQL store configuration".to_owned())?;
    if let Some(path) = &postgres.root_certificate_pem {
        config = config.with_root_certificate_pem(read_runtime_file(
            path,
            false,
            "postgres.rootCertificatePem",
        )?);
    }
    PgHostedStore::new(config, scope)
        .map_err(|_| "ERR_M8_ADAPTER_CONFIG: invalid PostgreSQL hosted scope".to_owned())
}

pub(crate) fn foreign_scope_copy(scope: &WireScope) -> Result<WireScope, String> {
    let mut foreign_team = scope.team;
    foreign_team[0] ^= 0xff;
    let target = if scope.target.len() + "-beta-copy".len() <= 256 {
        format!("{}-beta-copy", scope.target)
    } else {
        "m8-beta-copy".to_owned()
    };
    WireScope::new(
        foreign_team,
        scope.repository,
        scope.authority_journal,
        scope.target_log,
        target,
    )
    .map_err(|_| "ERR_M8_ADAPTER_CASE: could not construct foreign scope copy".to_owned())
}

pub(crate) fn wrong_scope_probe(
    runtime: &RuntimeConfig,
    request: &Value,
    logical_id: &str,
    request_id: &[u8],
    error_label: &str,
    fact_prefix: &str,
) -> Result<String, String> {
    let binding = runtime
        .client_bindings
        .iter()
        .find(|binding| binding.logical_id == logical_id && !binding.negative_control)
        .ok_or_else(|| {
            format!("ERR_M8_ADAPTER_PREREQUISITE: no client TLS binding for {logical_id}")
        })?;
    validate_binding_endpoint_pin(request, binding)?;
    let endpoint = endpoint_socket(&endpoint_for_logical(request, logical_id)?)?;
    let scope = runtime.scope.clone().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
    })?;
    let foreign = foreign_scope_copy(&scope)?;
    let client = tls_client(binding, endpoint, false)?;
    let result = client.exchange(
        HostedRequest {
            scope: foreign,
            operation: "policy-fetch".to_owned(),
            request_id: request_id.to_vec(),
            expected_revision: 0,
            payload: Vec::new(),
        },
        Deadline::after(Duration::from_secs(3)),
        &CancellationToken::new(),
    );
    let outcome = match result {
        Ok(response) if response.outcome == "host-deny-scope" => "host-deny-scope",
        Err(TransportError::ScopeDenied) => "scope-denied",
        Err(TransportError::AuthenticationFailed) => "authentication-failed",
        Ok(response) => {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!("{error_label} unexpectedly returned {}", response.outcome),
            );
        }
        Err(transport_error) => {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!(
                    "{error_label} returned unexpected transport error {}",
                    transport_error.code()
                ),
            );
        }
    };
    let fact = format!("{fact_prefix}\0{logical_id}\0{outcome}");
    Ok(digest_text(fact.as_bytes()))
}

pub(crate) fn validate_frame_limit_bounds(
    scope: &WireScope,
    at_limit_request_id: &[u8],
    one_over_request_id: &[u8],
    fact_prefix: &str,
) -> Result<String, String> {
    if MAX_FRAME_BYTES != 1_048_576 || MAX_PAYLOAD_BYTES != MAX_FRAME_BYTES - 256 {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "pinned frame or payload limit constant does not match 1 MiB contract",
        );
    }
    let at_limit = HostedRequest {
        scope: scope.clone(),
        operation: "policy-fetch".to_owned(),
        request_id: at_limit_request_id.to_vec(),
        expected_revision: 0,
        payload: vec![0u8; MAX_PAYLOAD_BYTES],
    };
    let encoded_len = at_limit
        .encode()
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: at-limit frame encode failed: {err}"))?
        .len();
    if encoded_len > MAX_FRAME_BYTES {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "at-limit encoded frame exceeded MAX_FRAME_BYTES",
        );
    }
    let one_over = HostedRequest {
        scope: scope.clone(),
        operation: "policy-fetch".to_owned(),
        request_id: one_over_request_id.to_vec(),
        expected_revision: 0,
        payload: vec![0u8; MAX_PAYLOAD_BYTES + 1],
    };
    if one_over.encode().err() != Some(TransportError::MalformedFrame("request")) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "one-over-limit payload was not rejected before dispatch",
        );
    }
    let fact = format!(
        "{fact_prefix}\0max={MAX_FRAME_BYTES}\0payload={MAX_PAYLOAD_BYTES}\0encoded={encoded_len}"
    );
    Ok(digest_text(fact.as_bytes()))
}

pub(crate) fn send_service_action(
    runtime: &RuntimeConfig,
    request: &Value,
    logical_id: &str,
    wire_scope: &WireScope,
    request_id: &[u8],
    operation: &str,
    payload: Vec<u8>,
) -> Result<(HostedResponse, String), String> {
    let binding = find_binding(runtime, logical_id)?;
    validate_binding_endpoint_pin(request, binding)?;
    let endpoint = endpoint_socket(&endpoint_for_logical(request, logical_id)?)?;
    let client = tls_client(binding, endpoint, false)?;
    let response = client
        .exchange(
            HostedRequest {
                scope: wire_scope.clone(),
                operation: operation.to_owned(),
                request_id: request_id.to_vec(),
                expected_revision: 0,
                payload,
            },
            Deadline::after(Duration::from_secs(5)),
            &CancellationToken::new(),
        )
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: {logical_id} {operation} failed: {err}"))?;
    let records = client.observations().records();
    let (record_digest, _) = validate_positive_endpoint_record(logical_id, &records)?;
    Ok((response, record_digest))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn send_backup_expect_rejected(
    runtime: &RuntimeConfig,
    request: &Value,
    wire_scope: &WireScope,
    request_id: &[u8],
    operation: &str,
    payload: Vec<u8>,
    label: &str,
    fact_prefix: &str,
) -> Result<String, String> {
    let binding = find_binding(runtime, BACKUP_CUSTODY_LOGICAL_ID)?;
    validate_binding_endpoint_pin(request, binding)?;
    let endpoint = endpoint_socket(&endpoint_for_logical(request, BACKUP_CUSTODY_LOGICAL_ID)?)?;
    let client = tls_client(binding, endpoint, false)?;
    let result = client.exchange(
        HostedRequest {
            scope: wire_scope.clone(),
            operation: operation.to_owned(),
            request_id: request_id.to_vec(),
            expected_revision: 0,
            payload,
        },
        Deadline::after(Duration::from_secs(5)),
        &CancellationToken::new(),
    );
    match result {
        Err(err @ (TransportError::Rejected(_) | TransportError::MalformedFrame(_))) => {
            let fact = format!("{fact_prefix}\0{label}\0{}", err.code());
            Ok(digest_text(fact.as_bytes()))
        }
        Err(err) => error(
            "ERR_M8_ADAPTER_CASE",
            format!("{label}: unexpected transport failure {err}"),
        ),
        Ok(resp) => error(
            "ERR_M8_ADAPTER_CASE",
            format!(
                "{label}: negative control unexpectedly succeeded with {}",
                resp.outcome
            ),
        ),
    }
}

pub(crate) fn unsupported_assertion(
    suite: &str,
    id: &str,
) -> Result<BTreeMap<String, String>, String> {
    error(
        "ERR_M8_ADAPTER_UNSUPPORTED",
        format!("no real {suite} execution is registered for assertion {id}"),
    )
}

pub(crate) fn build_assertion_details(
    case: &Value,
    known: &BTreeMap<&'static str, String>,
    suite: &str,
) -> Result<BTreeMap<String, String>, String> {
    let mut details = BTreeMap::new();
    for assertion in array(case, "assertions", "$.cases")? {
        let id = string(assertion, "id", "$.cases.assertions[]")?;
        let Some(detail) = known.get(id.as_str()) else {
            return unsupported_assertion(suite, &id);
        };
        details.insert(id, detail.clone());
    }
    Ok(details)
}

pub(crate) fn map_assertions(
    case: &Value,
    resolved: &BTreeMap<&'static str, String>,
    suite: &str,
) -> Result<BTreeMap<String, String>, String> {
    let mut details = BTreeMap::new();
    for assertion in array(case, "assertions", "$.cases")? {
        let id = assertion
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "ERR_M8_ADAPTER_CASE: assertion id absent".to_owned())?;
        let Some(detail) = resolved.get(id) else {
            return unsupported_assertion(suite, id);
        };
        details.insert(id.to_owned(), detail.clone());
    }
    Ok(details)
}

pub(crate) fn extract_assertion_details(
    case: &Value,
    assertion_map: &BTreeMap<String, String>,
    suite: &str,
) -> Result<BTreeMap<String, String>, String> {
    let mut details = BTreeMap::new();
    for assertion in array(case, "assertions", "$.cases")? {
        let id = assertion
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "ERR_M8_ADAPTER_CASE: assertion id absent".to_owned())?;
        let Some(detail) = assertion_map.get(id) else {
            return unsupported_assertion(suite, id);
        };
        details.insert(id.to_owned(), detail.clone());
    }
    Ok(details)
}

pub(crate) enum CustodySequenceMode {
    BackupCustodyJournalHead,
    WitnessOperatorChannels,
    Explicit(Vec<String>),
}

pub(crate) struct CaseExecutionInput<'a> {
    pub(crate) before_pg: &'a PostgresObservation,
    pub(crate) after_pg: &'a PostgresObservation,
    pub(crate) channels: &'a [ChannelObservation],
    pub(crate) durable_effect_count: u64,
    pub(crate) assertion_details: BTreeMap<String, String>,
    pub(crate) extra_digests: Option<(&'static str, &'a [String])>,
    pub(crate) include_postgres_tls_refs: bool,
    pub(crate) custody_sequences: CustodySequenceMode,
    pub(crate) faults_injected: Vec<String>,
}

pub(crate) fn build_unified_case_execution(input: CaseExecutionInput<'_>) -> CaseExecution {
    let mut evidence_refs = Vec::new();
    let mut authoritative_rereads = vec![
        json!({"subjectDigest": input.before_pg.resolution_digest, "freshConnection": true}),
        json!({"subjectDigest": input.after_pg.resolution_digest, "freshConnection": true}),
    ];
    let custody_sequences = match input.custody_sequences {
        CustodySequenceMode::BackupCustodyJournalHead => input
            .channels
            .iter()
            .filter(|channel| channel.logical_id == BACKUP_CUSTODY_LOGICAL_ID)
            .map(|channel| format!("journal-head-reread:{}", channel.response_digest))
            .collect(),
        CustodySequenceMode::WitnessOperatorChannels => input
            .channels
            .iter()
            .filter(|channel| channel.logical_id.starts_with("WITNESS-OP-"))
            .map(|channel| format!("{}:{}", channel.logical_id, channel.response_digest))
            .collect(),
        CustodySequenceMode::Explicit(sequences) => sequences,
    };
    for channel in input.channels {
        evidence_refs
            .push(json!({"kind": "tls-endpoint-record", "digest": channel.endpoint_record_digest}));
        evidence_refs
            .push(json!({"kind": "application-reread", "digest": channel.response_digest}));
        authoritative_rereads
            .push(json!({"subjectDigest": channel.response_digest, "freshConnection": true}));
    }
    if let Some((kind, digests)) = input.extra_digests {
        for digest in digests {
            evidence_refs.push(json!({"kind": kind, "digest": digest}));
        }
    }
    evidence_refs.push(
        json!({"kind": "postgresql-authoritative-reread", "digest": input.before_pg.resolution_digest}),
    );
    evidence_refs.push(
        json!({"kind": "postgresql-authoritative-reread", "digest": input.after_pg.resolution_digest}),
    );
    if input.include_postgres_tls_refs {
        evidence_refs.push(
            json!({"kind": "postgresql-tls-endpoint-record", "digest": input.before_pg.tls_endpoint_digest}),
        );
        evidence_refs.push(
            json!({"kind": "postgresql-tls-session-record", "digest": input.before_pg.tls_session_digest}),
        );
    }
    CaseExecution {
        before_state_digest: input.before_pg.state_digest.clone(),
        after_state_digest: input.after_pg.state_digest.clone(),
        durable_effect_count: input.durable_effect_count,
        assertion_details: input.assertion_details,
        evidence_refs,
        authoritative_rereads,
        database_sequences: vec![
            format!("postgres-before:{}", input.before_pg.resolution_digest),
            format!("postgres-after:{}", input.after_pg.resolution_digest),
            format!(
                "postgres-tls-session:{}",
                input.before_pg.tls_session_digest
            ),
        ],
        custody_sequences,
        state_before_after: vec![
            format!("before:{}", input.before_pg.state_digest),
            format!("after:{}", input.after_pg.state_digest),
        ],
        faults_injected: input.faults_injected,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_case_execution(
    before_pg: &PostgresObservation,
    after_pg: &PostgresObservation,
    channels: &[ChannelObservation],
    durable_effect_count: u64,
    assertion_details: BTreeMap<String, String>,
    extra_evidence: Vec<Value>,
    extra_rereads: Vec<Value>,
    custody_sequences: Vec<String>,
    faults_injected: Vec<String>,
) -> CaseExecution {
    let mut evidence_refs = vec![
        json!({"kind": "postgresql-authoritative-reread", "digest": before_pg.resolution_digest}),
        json!({"kind": "postgresql-authoritative-reread", "digest": after_pg.resolution_digest}),
        json!({"kind": "postgresql-tls-endpoint-record", "digest": before_pg.tls_endpoint_digest}),
        json!({"kind": "postgresql-tls-session-record", "digest": before_pg.tls_session_digest}),
    ];
    evidence_refs.extend(extra_evidence);
    let mut authoritative_rereads = vec![
        json!({"subjectDigest": before_pg.resolution_digest, "freshConnection": true}),
        json!({"subjectDigest": after_pg.resolution_digest, "freshConnection": true}),
    ];
    authoritative_rereads.extend(extra_rereads);
    for ch in channels {
        evidence_refs
            .push(json!({"kind": "tls-endpoint-record", "digest": ch.endpoint_record_digest}));
        evidence_refs.push(json!({"kind": "application-reread", "digest": ch.response_digest}));
        authoritative_rereads
            .push(json!({"subjectDigest": ch.response_digest, "freshConnection": true}));
    }
    CaseExecution {
        before_state_digest: before_pg.state_digest.clone(),
        after_state_digest: after_pg.state_digest.clone(),
        durable_effect_count,
        assertion_details,
        evidence_refs,
        authoritative_rereads,
        database_sequences: vec![
            format!("pg-before:{}", before_pg.resolution_digest),
            format!("pg-after:{}", after_pg.resolution_digest),
        ],
        custody_sequences,
        state_before_after: vec![
            before_pg.state_digest.clone(),
            after_pg.state_digest.clone(),
        ],
        faults_injected,
    }
}

pub(crate) fn build_execution(
    case: &Value,
    obs: &LiveTopologyObservation,
    case_digest: &str,
    case_kind: &str,
    durable_effect_count: u64,
    assertion_details: BTreeMap<String, String>,
    faults_injected: Vec<String>,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    for assertion in array(case, "assertions", "$.cases")? {
        let id = assertion
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "ERR_M8_ADAPTER_REQUEST: assertion id absent".to_owned())?;
        if !assertion_details.contains_key(id) {
            return unsupported(&format!("{case_id}#{id}"), &suite);
        }
    }

    let mut evidence_refs = vec![json!({"kind": case_kind, "digest": case_digest})];
    let mut authoritative_rereads = Vec::new();
    let mut custody_sequences = vec![format!("{case_kind}:{case_digest}")];
    for channel in &obs.channels {
        evidence_refs
            .push(json!({"kind": "tls-endpoint-record", "digest": channel.endpoint_record_digest}));
        evidence_refs
            .push(json!({"kind": "application-reread", "digest": channel.response_digest}));
        authoritative_rereads
            .push(json!({"subjectDigest": channel.response_digest, "freshConnection": true}));
        if channel.logical_id == "BACKUP-CUSTODY-01" {
            custody_sequences.push(format!("journal-head-reread:{}", channel.response_digest));
        }
    }
    evidence_refs.push(
        json!({"kind": "postgresql-authoritative-reread", "digest": obs.before_pg.resolution_digest}),
    );
    evidence_refs.push(
        json!({"kind": "postgresql-authoritative-reread", "digest": obs.after_pg.resolution_digest}),
    );
    evidence_refs.push(
        json!({"kind": "postgresql-tls-endpoint-record", "digest": obs.before_pg.tls_endpoint_digest}),
    );
    evidence_refs.push(
        json!({"kind": "postgresql-tls-session-record", "digest": obs.before_pg.tls_session_digest}),
    );

    Ok(CaseExecution {
        before_state_digest: obs.before_pg.state_digest.clone(),
        after_state_digest: obs.after_pg.state_digest.clone(),
        durable_effect_count,
        assertion_details,
        evidence_refs,
        authoritative_rereads,
        database_sequences: vec![
            format!("postgres-before:{}", obs.before_pg.resolution_digest),
            format!("postgres-after:{}", obs.after_pg.resolution_digest),
            format!("postgres-tls-session:{}", obs.before_pg.tls_session_digest),
        ],
        custody_sequences,
        state_before_after: vec![
            format!("before:{}", obs.before_pg.state_digest),
            format!("after:{}", obs.after_pg.state_digest),
        ],
        faults_injected,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pg(prefix: &str) -> PostgresObservation {
        PostgresObservation {
            resolution_digest: format!("sha384:{prefix}-resolution"),
            state_digest: format!("sha384:{prefix}-state"),
            fresh_fact: format!("{prefix}-fresh"),
            tls_endpoint_digest: format!("sha384:{prefix}-tls-endpoint"),
            tls_session_digest: format!("sha384:{prefix}-tls-session"),
            tls_fact: format!("{prefix}-tls"),
        }
    }

    fn sample_channel(logical_id: &str, suffix: &str) -> ChannelObservation {
        ChannelObservation {
            logical_id: logical_id.to_owned(),
            outcome: "ok".to_owned(),
            response_digest: format!("sha384:{suffix}-resp"),
            endpoint_record_digest: format!("sha384:{suffix}-ep"),
            endpoint_fact: format!("{suffix}-fact"),
        }
    }

    #[test]
    fn unified_builder_standard_variant_preserves_order_and_tls_refs() {
        let before_pg = sample_pg("before");
        let after_pg = sample_pg("after");
        let channels = vec![
            sample_channel("SVC-HOSTED-01", "hosted"),
            sample_channel(BACKUP_CUSTODY_LOGICAL_ID, "backup"),
        ];
        let extra = vec!["sha384:extra-1".to_owned(), "sha384:extra-2".to_owned()];
        let mut details = BTreeMap::new();
        details.insert("A-1".to_owned(), "verified".to_owned());

        let exec = build_unified_case_execution(CaseExecutionInput {
            before_pg: &before_pg,
            after_pg: &after_pg,
            channels: &channels,
            durable_effect_count: 2,
            assertion_details: details.clone(),
            extra_digests: Some(("policy-activation-record", &extra)),
            include_postgres_tls_refs: true,
            custody_sequences: CustodySequenceMode::BackupCustodyJournalHead,
            faults_injected: vec!["fault-a".to_owned()],
        });

        assert_eq!(exec.before_state_digest, "sha384:before-state");
        assert_eq!(exec.after_state_digest, "sha384:after-state");
        assert_eq!(exec.durable_effect_count, 2);
        assert_eq!(exec.assertion_details, details);
        assert_eq!(
            exec.evidence_refs,
            vec![
                json!({"kind": "tls-endpoint-record", "digest": "sha384:hosted-ep"}),
                json!({"kind": "application-reread", "digest": "sha384:hosted-resp"}),
                json!({"kind": "tls-endpoint-record", "digest": "sha384:backup-ep"}),
                json!({"kind": "application-reread", "digest": "sha384:backup-resp"}),
                json!({"kind": "policy-activation-record", "digest": "sha384:extra-1"}),
                json!({"kind": "policy-activation-record", "digest": "sha384:extra-2"}),
                json!({"kind": "postgresql-authoritative-reread", "digest": "sha384:before-resolution"}),
                json!({"kind": "postgresql-authoritative-reread", "digest": "sha384:after-resolution"}),
                json!({"kind": "postgresql-tls-endpoint-record", "digest": "sha384:before-tls-endpoint"}),
                json!({"kind": "postgresql-tls-session-record", "digest": "sha384:before-tls-session"}),
            ]
        );
        assert_eq!(
            exec.authoritative_rereads,
            vec![
                json!({"subjectDigest": "sha384:before-resolution", "freshConnection": true}),
                json!({"subjectDigest": "sha384:after-resolution", "freshConnection": true}),
                json!({"subjectDigest": "sha384:hosted-resp", "freshConnection": true}),
                json!({"subjectDigest": "sha384:backup-resp", "freshConnection": true}),
            ]
        );
        assert_eq!(
            exec.database_sequences,
            vec![
                "postgres-before:sha384:before-resolution",
                "postgres-after:sha384:after-resolution",
                "postgres-tls-session:sha384:before-tls-session",
            ]
        );
        assert_eq!(
            exec.custody_sequences,
            vec!["journal-head-reread:sha384:backup-resp"]
        );
        assert_eq!(
            exec.state_before_after,
            vec!["before:sha384:before-state", "after:sha384:after-state"]
        );
        assert_eq!(exec.faults_injected, vec!["fault-a"]);
    }

    #[test]
    fn unified_builder_protected_variant_omits_pg_tls_refs_and_uses_witness_channels() {
        let before_pg = sample_pg("before");
        let after_pg = sample_pg("after");
        let channels = vec![
            sample_channel("SVC-HOSTED-01", "hosted"),
            sample_channel("WITNESS-OP-01", "wit1"),
            sample_channel("WITNESS-OP-02", "wit2"),
        ];

        let exec = build_unified_case_execution(CaseExecutionInput {
            before_pg: &before_pg,
            after_pg: &after_pg,
            channels: &channels,
            durable_effect_count: 1,
            assertion_details: BTreeMap::new(),
            extra_digests: None,
            include_postgres_tls_refs: false,
            custody_sequences: CustodySequenceMode::WitnessOperatorChannels,
            faults_injected: Vec::new(),
        });

        assert_eq!(
            exec.evidence_refs,
            vec![
                json!({"kind": "tls-endpoint-record", "digest": "sha384:hosted-ep"}),
                json!({"kind": "application-reread", "digest": "sha384:hosted-resp"}),
                json!({"kind": "tls-endpoint-record", "digest": "sha384:wit1-ep"}),
                json!({"kind": "application-reread", "digest": "sha384:wit1-resp"}),
                json!({"kind": "tls-endpoint-record", "digest": "sha384:wit2-ep"}),
                json!({"kind": "application-reread", "digest": "sha384:wit2-resp"}),
                json!({"kind": "postgresql-authoritative-reread", "digest": "sha384:before-resolution"}),
                json!({"kind": "postgresql-authoritative-reread", "digest": "sha384:after-resolution"}),
            ]
        );
        assert_eq!(
            exec.authoritative_rereads,
            vec![
                json!({"subjectDigest": "sha384:before-resolution", "freshConnection": true}),
                json!({"subjectDigest": "sha384:after-resolution", "freshConnection": true}),
                json!({"subjectDigest": "sha384:hosted-resp", "freshConnection": true}),
                json!({"subjectDigest": "sha384:wit1-resp", "freshConnection": true}),
                json!({"subjectDigest": "sha384:wit2-resp", "freshConnection": true}),
            ]
        );
        assert_eq!(
            exec.custody_sequences,
            vec![
                "WITNESS-OP-01:sha384:wit1-resp",
                "WITNESS-OP-02:sha384:wit2-resp",
            ]
        );
    }

    #[test]
    fn unified_builder_witness_variant_omits_pg_tls_refs_and_uses_explicit_custody() {
        let before_pg = sample_pg("before");
        let after_pg = sample_pg("after");
        let channels = vec![
            sample_channel("SVC-HOSTED-01", "hosted"),
            sample_channel("WITNESS-OP-01", "wit1"),
        ];

        let exec = build_unified_case_execution(CaseExecutionInput {
            before_pg: &before_pg,
            after_pg: &after_pg,
            channels: &channels,
            durable_effect_count: 0,
            assertion_details: BTreeMap::new(),
            extra_digests: None,
            include_postgres_tls_refs: false,
            custody_sequences: CustodySequenceMode::Explicit(vec![
                "WITNESS-OP-01:sha384:status-digest".to_owned(),
            ]),
            faults_injected: Vec::new(),
        });

        assert_eq!(
            exec.evidence_refs,
            vec![
                json!({"kind": "tls-endpoint-record", "digest": "sha384:hosted-ep"}),
                json!({"kind": "application-reread", "digest": "sha384:hosted-resp"}),
                json!({"kind": "tls-endpoint-record", "digest": "sha384:wit1-ep"}),
                json!({"kind": "application-reread", "digest": "sha384:wit1-resp"}),
                json!({"kind": "postgresql-authoritative-reread", "digest": "sha384:before-resolution"}),
                json!({"kind": "postgresql-authoritative-reread", "digest": "sha384:after-resolution"}),
            ]
        );
        assert_eq!(
            exec.authoritative_rereads,
            vec![
                json!({"subjectDigest": "sha384:before-resolution", "freshConnection": true}),
                json!({"subjectDigest": "sha384:after-resolution", "freshConnection": true}),
                json!({"subjectDigest": "sha384:hosted-resp", "freshConnection": true}),
                json!({"subjectDigest": "sha384:wit1-resp", "freshConnection": true}),
            ]
        );
        assert_eq!(
            exec.custody_sequences,
            vec!["WITNESS-OP-01:sha384:status-digest"]
        );
    }

    #[test]
    fn extract_assertion_details_validates_present_missing_id_and_unregistered() {
        let mut map = BTreeMap::new();
        map.insert("A-1".to_owned(), "ok".to_owned());

        let valid_case = json!({"assertions": [{"id": "A-1"}]});
        let extracted =
            extract_assertion_details(&valid_case, &map, "protected").expect("valid assertion");
        assert_eq!(extracted.get("A-1").map(String::as_str), Some("ok"));

        let missing_id_case = json!({"assertions": [{}]});
        let err = extract_assertion_details(&missing_id_case, &map, "protected")
            .expect_err("missing id must fail");
        assert_eq!(err, "ERR_M8_ADAPTER_CASE: assertion id absent");

        let unknown_case = json!({"assertions": [{"id": "A-999"}]});
        let err = extract_assertion_details(&unknown_case, &map, "witness")
            .expect_err("unknown assertion must fail");
        assert_eq!(
            err,
            "ERR_M8_ADAPTER_UNSUPPORTED: no real witness execution is registered for assertion A-999"
        );
    }
}
