use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use aws_lc_rs::digest::{digest, SHA384};
use pqvcs_hosted_net::tls::{
    cert_digest, EndpointRecord, PeerPin, TlsClient, TlsIdentityMaterial, TlsOperatorClient,
    TlsPhase, TlsTrust, TLS13_PROTOCOL,
};
use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedScope as WireScope, HostedTransport,
    OperatorTransport, PeerCredential, PeerRole,
};
use pqvcs_hosted_service::daemon_backup::{
    encode_key_field as backup_encode_key_field, encode_request as backup_encode_request,
    ACTION_JOURNAL_HEAD,
};
use pqvcs_hosted_service::daemon_telemetry::{
    encode_request as telemetry_encode_request, ACTION_READ_STATUS,
};
use pqvcs_hosted_store::transaction::FencedTransactionStore;
use pqvcs_hosted_store::{PgHostedStore, StoreConfig};
use pqvcs_server_core::hosted_enrollment::HostedScope as CoreScope;
use serde_json::{Map, Value};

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
            let scope = pqvcs_hosted_service::ingress::canonical_scope_digest(wire_scope);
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
