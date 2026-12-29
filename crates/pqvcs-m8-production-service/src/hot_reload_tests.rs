#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_net::tls::{
    cert_digest, PeerPin, TlsClient, TlsIdentityMaterial, TlsServiceConfig, TlsTrust,
};
use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedResponse, HostedScope as WireScope,
    HostedTransport, PeerCredential, PeerRole, ServiceConfig, ServiceHandler, TransportError,
};
use pqvcs_hosted_service::admission::{
    ControlCredential, FixtureControlDomain, SignedRevisionInputs,
};
use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, configure_oidc, exchange_oidc_token, generate_es256_signing_key,
    register_repository, revoke_user_credential, sign_es256_jwt, BootstrapOptions, OidcConfig,
    OidcGroupBinding, RegisterRepoOptions,
};
use pqvcs_hosted_service::ingress::{EncryptedIntakeListener, ProductionDispatcher};
use pqvcs_hosted_service::ControlPlaneService;
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_wire::hosted_enrollment::HostedScope as CoreScope;
use serde_json::{json, Value};

use crate::hot_reload::{
    parse_bootstrap_enrollments, parse_tls_peers_and_revocations, spawn_config_watcher,
    ConfigReloader, ConfigWatcherHandle, SharedConfiguredScopes, SharedScopeDigests,
};
use crate::m8_service_ext::concurrency_harness::ConcurrencyStore;
use crate::{
    array, fixed_hex, fixed_hex_array, integer, load_config, load_pinned_approval_keys,
    m8_service_ext, object, parse_scope_pair, read_file, string, ControlPlaneAdmissionProvider,
    ControlPlaneScopeExtractor,
};

struct EchoAdmittedHandler;

impl ServiceHandler for EchoAdmittedHandler {
    fn handle(
        &self,
        _role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        HostedResponse::new(request.request_id, "host-accepted", Vec::new())
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct RunningHotReloadStack {
    dir: PathBuf,
    service_config_path: PathBuf,
    addr: SocketAddr,
    service_identity: String,
    ca_cert_der: Vec<u8>,
    service_leaf_digest: [u8; 48],
    primary_wire: WireScope,
    shared_scopes: SharedConfiguredScopes,
    shared_digests: SharedScopeDigests,
    control_plane: Arc<ControlPlaneService<ConcurrencyStore>>,
    cancel: CancellationToken,
    _watcher: ConfigWatcherHandle,
    server_join: Option<thread::JoinHandle<()>>,
    _dir_guard: TempDirGuard,
}

impl RunningHotReloadStack {
    fn start(tag: &str) -> Self {
        let fixture = DirectReloaderFixture::new(tag);
        let addr = fixture.listener.local_addr().expect("local_addr");
        let watcher = spawn_config_watcher(fixture.reloader, Duration::from_millis(30), false)
            .expect("spawn watcher");

        let cancel = CancellationToken::new();
        let cancel_srv = cancel.clone();
        let listener = fixture.listener;
        let server_join = thread::spawn(move || {
            let _ = listener.serve_until(&cancel_srv);
        });

        Self {
            dir: fixture.dir,
            service_config_path: fixture.service_config_path,
            addr,
            service_identity: fixture.service_identity,
            ca_cert_der: fixture.ca_cert_der,
            service_leaf_digest: fixture.service_leaf_digest,
            primary_wire: fixture.primary_wire,
            shared_scopes: fixture.shared_scopes,
            shared_digests: fixture.shared_digests,
            control_plane: fixture.control_plane,
            cancel,
            _watcher: watcher,
            server_join: Some(server_join),
            _dir_guard: fixture._dir_guard,
        }
    }

    fn build_client(
        &self,
        identity: &str,
        role: PeerRole,
        secret: Vec<u8>,
        cert_der: Vec<u8>,
        key_der: Vec<u8>,
        scopes: &[WireScope],
    ) -> TlsClient {
        let mut cred = match role {
            PeerRole::Client => PeerCredential::client(identity.to_owned(), secret),
            PeerRole::Operator => PeerCredential::operator(identity.to_owned(), secret),
        };
        for scope in scopes {
            cred = cred.allow_scope(scope.clone());
        }
        let mut service_pins = BTreeMap::new();
        service_pins.insert(
            self.service_identity.clone(),
            PeerPin {
                role: PeerRole::Operator,
                leaf_digests: BTreeSet::from([self.service_leaf_digest]),
            },
        );
        let trust = TlsTrust {
            root_certs_der: vec![self.ca_cert_der.clone()],
            pins: service_pins,
            revoked_leaf_digests: BTreeSet::new(),
        };
        let material = TlsIdentityMaterial::from_der(vec![cert_der], key_der);
        TlsClient::new(self.addr, cred, &material, trust, &self.service_identity)
            .expect("TlsClient::new")
    }

    fn send_read_request(
        &self,
        client: &TlsClient,
        scope: &WireScope,
        req_id: &[u8],
    ) -> Result<HostedResponse, TransportError> {
        let req = HostedRequest {
            request_id: req_id.to_vec(),
            operation: "policy-fetch".to_owned(),
            scope: scope.clone(),
            expected_revision: 0,
            payload: Vec::new(),
        };
        client.exchange(
            req,
            Deadline::after(Duration::from_secs(3)),
            &CancellationToken::new(),
        )
    }
}

impl Drop for RunningHotReloadStack {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(join) = self.server_join.take() {
            let _ = join.join();
        }
    }
}

fn wait_until<F>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> bool,
{
    let start = std::time::Instant::now();
    while start.elapsed() < timeout {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(30));
    }
    false
}

fn parse_credentials_conf(conf: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut secret = Vec::new();
    let mut cert = Vec::new();
    let mut key = Vec::new();
    for line in conf.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            match k {
                "peer_secret_hex" => {
                    secret = crate::hex_bytes_direct(v, "peer_secret_hex").unwrap()
                }
                "cert_chain_der_hex" => {
                    cert = crate::hex_bytes_direct(v, "cert_chain_der_hex").unwrap()
                }
                "private_key_pkcs8_der_hex" => {
                    key = crate::hex_bytes_direct(v, "private_key_pkcs8_der_hex").unwrap()
                }
                _ => {}
            }
        }
    }
    (secret, cert, key)
}

fn read_bootstrap_client_material(dir: &Path) -> (String, Vec<u8>, Vec<u8>, Vec<u8>) {
    let cert_der = fs::read(dir.join("tls/client.der")).expect("client.der");
    let key_der = fs::read(dir.join("tls/client.key.der")).expect("client.key.der");
    let secret = fs::read(dir.join("secrets/client.secret")).expect("client.secret");
    (
        "cli-client.ordinality.local".to_owned(),
        secret,
        cert_der,
        key_der,
    )
}

#[test]
fn hot_reload_oidc_login_authenticates_without_restart() {
    let stack = RunningHotReloadStack::start("oidc-login");
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let now_ms = now_secs * 1000;

    let idp_key = generate_es256_signing_key().expect("idp key");
    let claims = json!({
        "iss": "https://idp.example.com",
        "aud": "ordinality-appliance",
        "sub": "alice@example.com",
        "email": "alice@example.com",
        "groups": ["engineering"],
        "iat": now_secs - 10,
        "exp": now_secs + 600,
    });
    let (jwt, jwk) = sign_es256_jwt(&idp_key, "k1", &claims).expect("jwt");
    let oidc_cfg = OidcConfig {
        issuer: "https://idp.example.com".to_owned(),
        audience: "ordinality-appliance".to_owned(),
        groups_claim: "groups".to_owned(),
        cert_ttl_secs: 1800,
        jwks: vec![jwk],
        jwks_uri: None,
        jwks_refresh_secs: 300,
        jwks_ca_cert_file: None,
        group_bindings: vec![OidcGroupBinding {
            group: "engineering".to_owned(),
            grants: vec!["enrolled-reader".to_owned()],
            repository_ids: Vec::new(),
        }],
    };
    configure_oidc(&stack.dir, oidc_cfg, now_ms).expect("configure_oidc");

    // Mint a new OIDC user client credential while the service is already running.
    let minted =
        exchange_oidc_token(&stack.dir, &jwt, None, now_ms + 1).expect("exchange_oidc_token");
    let (secret, cert_der, key_der) = parse_credentials_conf(&minted.credentials_conf);
    let client = stack.build_client(
        &minted.peer_identity,
        PeerRole::Client,
        secret,
        cert_der,
        key_der,
        std::slice::from_ref(&stack.primary_wire),
    );

    // Without restarting the listener, the background watcher hot-reloads the new peer
    // so full TLS 1.3 mTLS + framed challenge-response authentication succeeds.
    let mut last_err = None;
    let authenticated = wait_until(Duration::from_secs(3), || {
        match stack.send_read_request(&client, &stack.primary_wire, b"req-oidc-1") {
            Ok(_) => true,
            Err(err) => {
                last_err = Some(format!("{err:?}"));
                false
            }
        }
    });
    assert!(
        authenticated,
        "newly minted OIDC client cert must authenticate over mTLS without restart: {last_err:?}"
    );
}

#[test]
fn hot_reload_revoke_terminates_open_keepalive_and_new_handshakes() {
    let stack = RunningHotReloadStack::start("revoke-keepalive");
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let now_ms = now_secs * 1000;

    let idp_key = generate_es256_signing_key().expect("idp key");
    let claims = json!({
        "iss": "https://idp.example.com",
        "aud": "ordinality-appliance",
        "sub": "bob@example.com",
        "email": "bob@example.com",
        "groups": ["engineering"],
        "iat": now_secs - 10,
        "exp": now_secs + 600,
    });
    let (jwt, jwk) = sign_es256_jwt(&idp_key, "k1", &claims).expect("jwt");
    let oidc_cfg = OidcConfig {
        issuer: "https://idp.example.com".to_owned(),
        audience: "ordinality-appliance".to_owned(),
        groups_claim: "groups".to_owned(),
        cert_ttl_secs: 1800,
        jwks: vec![jwk],
        jwks_uri: None,
        jwks_refresh_secs: 300,
        jwks_ca_cert_file: None,
        group_bindings: vec![OidcGroupBinding {
            group: "engineering".to_owned(),
            grants: vec!["enrolled-reader".to_owned()],
            repository_ids: Vec::new(),
        }],
    };
    configure_oidc(&stack.dir, oidc_cfg, now_ms).expect("configure_oidc");

    let minted = exchange_oidc_token(&stack.dir, &jwt, None, now_ms + 1).expect("exchange");
    let (secret, cert_der, key_der) = parse_credentials_conf(&minted.credentials_conf);
    let keepalive_client = stack.build_client(
        &minted.peer_identity,
        PeerRole::Client,
        secret.clone(),
        cert_der.clone(),
        key_der.clone(),
        std::slice::from_ref(&stack.primary_wire),
    );

    // Wait for hot reload and establish an open keep-alive mTLS connection.
    assert!(
        wait_until(Duration::from_secs(3), || {
            stack
                .send_read_request(&keepalive_client, &stack.primary_wire, b"req-pre-revoke")
                .is_ok()
        }),
        "initial keep-alive frame must succeed"
    );

    // Revoke the user credential while the keep-alive mTLS connection is still open!
    revoke_user_credential(&stack.dir, &minted.peer_identity, now_ms + 100)
        .expect("revoke_user_credential");

    // Subsequent frames on the EXISTING keep-alive session must fail authentication.
    assert!(
        wait_until(Duration::from_secs(3), || {
            stack
                .send_read_request(&keepalive_client, &stack.primary_wire, b"req-post-revoke")
                .is_err()
        }),
        "subsequent frames on open keep-alive connection must fail after revocation"
    );

    // A brand-new mTLS handshake with the revoked certificate must also fail.
    let fresh_client = stack.build_client(
        &minted.peer_identity,
        PeerRole::Client,
        secret,
        cert_der,
        key_der,
        std::slice::from_ref(&stack.primary_wire),
    );
    assert!(
        stack
            .send_read_request(&fresh_client, &stack.primary_wire, b"req-new-handshake")
            .is_err(),
        "new mTLS handshake with revoked cert must fail"
    );
}

#[test]
fn hot_reload_register_repository_admits_new_scope_without_restart() {
    let stack = RunningHotReloadStack::start("register-repo");
    let now_ms = 1_750_000_001_000u64;

    // Register a second repository on the running service's appliance directory.
    let repo_opts = RegisterRepoOptions {
        repository_id: Some([0x77; 16]),
        authority_journal_id: Some([0x78; 16]),
        target_log_id: Some([0x79; 16]),
        now_ms,
        ..RegisterRepoOptions::default()
    };
    let registered = register_repository(&stack.dir, &repo_opts).expect("register_repository");

    let new_wire = WireScope::new(
        stack.primary_wire.team,
        [0x77; 16],
        [0x78; 16],
        [0x79; 16],
        registered.target.clone(),
    )
    .expect("new wire scope");

    let (id, secret, cert, key) = read_bootstrap_client_material(&stack.dir);
    let client = stack.build_client(
        &id,
        PeerRole::Client,
        secret,
        cert,
        key,
        &[stack.primary_wire.clone(), new_wire.clone()],
    );

    // Without restarting the service, the new repository scope must be hot-reloaded
    // into configured scopes, scope digests, control-plane enrollment, and mTLS peer scopes!
    let mut last_err = None;
    let admitted = wait_until(Duration::from_secs(3), || {
        if !stack.shared_scopes.snapshot().contains_key(&new_wire)
            || !stack.shared_digests.snapshot().contains_key(&new_wire)
        {
            return false;
        }
        let enrolled_ok = stack
            .control_plane
            .admission_state()
            .is_ok_and(|(_, enrolled)| enrolled.contains_key(&new_wire));
        if !enrolled_ok {
            return false;
        }
        // Over mTLS, the peer's updated allowed_scopes and control-plane admission
        // must accept the frame (no TransportError::ScopeDenied or host-deny-scope).
        match stack.send_read_request(&client, &new_wire, b"req-repo-2") {
            Ok(resp) if resp.outcome != "host-deny-scope" => true,
            Ok(resp) => {
                last_err = Some(format!("unexpected outcome: {}", resp.outcome));
                false
            }
            Err(err) => {
                last_err = Some(format!("{err:?}"));
                false
            }
        }
    });
    assert!(
        admitted,
        "newly registered repository scope must be admitted without restart: {last_err:?}"
    );
}

#[test]
fn hot_reload_rejects_malformed_or_unsafe_config_keeping_last_valid_snapshot() {
    let stack = RunningHotReloadStack::start("reject-bad");
    let (id, secret, cert, key) = read_bootstrap_client_material(&stack.dir);
    let client = stack.build_client(
        &id,
        PeerRole::Client,
        secret,
        cert,
        key,
        std::slice::from_ref(&stack.primary_wire),
    );

    // Baseline request succeeds.
    let base_resp = stack
        .send_read_request(&client, &stack.primary_wire, b"req-base")
        .expect("baseline request must succeed");
    assert_eq!(base_resp.outcome, "host-accepted");

    let original_bytes = fs::read(&stack.service_config_path).expect("read original");

    // 1. Malformed JSON must be rejected while keeping the last valid snapshot active.
    fs::write(&stack.service_config_path, b"{ not valid json").expect("write malformed");
    thread::sleep(Duration::from_millis(120));
    assert!(
        stack
            .send_read_request(&client, &stack.primary_wire, b"req-after-malformed")
            .is_ok_and(|r| r.outcome == "host-accepted"),
        "malformed config must not disrupt active snapshot"
    );

    // 2. Invalid serviceLeafDigestsHex must be rejected.
    let mut bad_leaf: Value = serde_json::from_slice(&original_bytes).expect("parse original");
    bad_leaf["tls"]["serviceLeafDigestsHex"] = json!(["00".repeat(48)]);
    fs::write(
        &stack.service_config_path,
        serde_json::to_vec(&bad_leaf).expect("ser"),
    )
    .expect("write bad leaf");
    thread::sleep(Duration::from_millis(120));
    assert!(
        stack
            .send_read_request(&client, &stack.primary_wire, b"req-after-bad-leaf")
            .is_ok_and(|r| r.outcome == "host-accepted"),
        "invalid serviceLeafDigestsHex must be rejected"
    );

    // 3. Removing required trust root must be rejected.
    let mut bad_roots: Value = serde_json::from_slice(&original_bytes).expect("parse original");
    bad_roots["tls"]["rootCertificatesDer"] = json!([]);
    fs::write(
        &stack.service_config_path,
        serde_json::to_vec(&bad_roots).expect("ser"),
    )
    .expect("write bad roots");
    thread::sleep(Duration::from_millis(120));
    assert!(
        stack
            .send_read_request(&client, &stack.primary_wire, b"req-after-bad-roots")
            .is_ok_and(|r| r.outcome == "host-accepted"),
        "removed trust root must be rejected"
    );
}

struct DirectReloaderFixture {
    dir: PathBuf,
    service_config_path: PathBuf,
    service_identity: String,
    ca_cert_der: Vec<u8>,
    service_leaf_digest: [u8; 48],
    primary_wire: WireScope,
    shared_scopes: SharedConfiguredScopes,
    shared_digests: SharedScopeDigests,
    control_plane: Arc<ControlPlaneService<ConcurrencyStore>>,
    reloader: ConfigReloader<ConcurrencyStore>,
    listener: EncryptedIntakeListener<
        EchoAdmittedHandler,
        crate::ControlPlaneAdmissionProvider<ConcurrencyStore>,
        ControlPlaneScopeExtractor,
    >,
    _dir_guard: TempDirGuard,
}

impl DirectReloaderFixture {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-m8-hot-reload-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let opts = BootstrapOptions {
            output_dir: dir.clone(),
            skip_db: true,
            service_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            local_evaluation_pilot: true,
            ..BootstrapOptions::default()
        };
        let out = bootstrap_appliance(&opts).expect("bootstrap_appliance");
        let service_config_path = out.service_config.clone();

        let (config, base) = load_config(&service_config_path).expect("load_config");
        let service_identity = string(&config, "serviceIdentity").expect("serviceIdentity");
        let mut configured_scopes: BTreeMap<WireScope, CoreScope> = BTreeMap::new();
        for value in array(&config, "scopes").expect("scopes") {
            let (wire, core) = parse_scope_pair(value).expect("parse_scope_pair");
            configured_scopes.insert(wire, core);
        }
        let primary_wire = configured_scopes
            .keys()
            .next()
            .cloned()
            .expect("primary wire");

        let store = ConcurrencyStore::default();
        let control_plane = Arc::new(ControlPlaneService::open(store).expect("open control plane"));
        let admission_config = object(&config, "admission").expect("admission");
        let terms = read_file(
            &base,
            &string(admission_config, "termsFile").unwrap(),
            "terms",
        )
        .expect("terms");
        let approval = read_file(
            &base,
            &string(admission_config, "approvalFile").unwrap(),
            "approval",
        )
        .expect("approval");
        let pinned_approval_keys =
            load_pinned_approval_keys(&base, admission_config).expect("pinned approval keys");
        let inputs =
            SignedRevisionInputs::decode_and_verify(&terms, &approval, &pinned_approval_keys)
                .expect("verify inputs");
        let domain = FixtureControlDomain::new(
            fixed_hex::<16>(admission_config, "fixtureDomainHex").unwrap(),
        )
        .expect("domain");
        let admission = m8_service_ext::admit(&inputs, domain, &base, &config).expect("admit");
        let time = object(admission_config, "trustedTime").expect("trustedTime");
        let trusted_time = TimeIntervalMs::new(
            integer(time, "loMs").unwrap(),
            integer(time, "hiMs").unwrap(),
        )
        .expect("trusted_time");
        let revoked_signer_keys = fixed_hex_array::<48>(
            array(admission_config, "revokedSignerKeyIdsHex").unwrap(),
            "revokedSignerKeyIdsHex[]",
        )
        .expect("revoked_signer_keys");
        let build_digest = admission_config
            .get("buildDigestHex")
            .map(|_| fixed_hex::<48>(admission_config, "buildDigestHex").unwrap());

        let bootstrap_specs =
            parse_bootstrap_enrollments(&config, &base, &configured_scopes).expect("bootstrap");
        let mut initial_enrolled = BTreeSet::new();
        for spec in &bootstrap_specs {
            let refs: Vec<&str> = spec.identities.iter().map(String::as_str).collect();
            let resp = control_plane
                .enroll_bootstrap(&spec.actor, spec.request_id.clone(), &spec.preview, &refs)
                .expect("enroll_bootstrap");
            assert!(matches!(
                resp.outcome.as_str(),
                "host-accepted" | "host-inert-retry"
            ));
            initial_enrolled.insert(spec.wire_scope.clone());
        }

        let shared_scopes = SharedConfiguredScopes::new(configured_scopes.clone());
        let shared_digests =
            SharedScopeDigests::from_configured_scopes(&configured_scopes).expect("scope digests");
        let provider = ControlPlaneAdmissionProvider {
            service: Arc::clone(&control_plane),
            credential: ControlCredential::IsolatedFixture(domain),
            tenant_id: fixed_hex::<16>(admission_config, "tenantIdHex").unwrap(),
            terms_revision: inputs.revision(),
            terms_digest: inputs.terms_digest(),
            build_digest,
            trusted_time,
            revoked_signer_keys,
            configured_scopes: shared_scopes.clone(),
        };

        let tls = object(&config, "tls").expect("tls");
        let chain_der: Vec<Vec<u8>> = array(tls, "serviceCertificateChainDer")
            .unwrap()
            .iter()
            .map(|v| read_file(&base, v.as_str().unwrap(), "chain").unwrap())
            .collect();
        let key_der = read_file(
            &base,
            &string(tls, "servicePrivateKeyPkcs8Der").unwrap(),
            "key",
        )
        .unwrap();
        let configured_leaf = chain_der[0].clone();
        let service_leaf_digest = cert_digest(&configured_leaf);
        let root_certs_der: Vec<Vec<u8>> = array(tls, "rootCertificatesDer")
            .unwrap()
            .iter()
            .map(|v| read_file(&base, v.as_str().unwrap(), "root").unwrap())
            .collect();
        let ca_cert_der = root_certs_der[0].clone();
        let (pins, revoked_leaf_digests, framed_peers) =
            parse_tls_peers_and_revocations(tls, &base).expect("parse tls peers");
        let tls_config = TlsServiceConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            service_material: TlsIdentityMaterial::from_der(chain_der, key_der),
            trust: TlsTrust {
                root_certs_der: root_certs_der.clone(),
                pins,
                revoked_leaf_digests,
            },
            framed: ServiceConfig {
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                challenge_lifetime: Duration::from_millis(
                    integer(tls, "challengeLifetimeMs").unwrap(),
                ),
                service_identity: service_identity.clone(),
                peers: framed_peers,
            },
        };

        let dispatcher = ProductionDispatcher::with_extractor(
            admission,
            provider,
            ControlPlaneScopeExtractor,
            EchoAdmittedHandler,
        );
        let listener = EncryptedIntakeListener::bind(tls_config, dispatcher).expect("bind tls");
        let reloader = ConfigReloader::new(
            service_config_path.clone(),
            &configured_leaf,
            &root_certs_der,
            listener.reload_handle(),
            shared_scopes.clone(),
            shared_digests.clone(),
            Arc::clone(&control_plane),
            initial_enrolled,
        );

        Self {
            dir: dir.clone(),
            service_config_path,
            service_identity,
            ca_cert_der,
            service_leaf_digest,
            primary_wire,
            shared_scopes,
            shared_digests,
            control_plane,
            reloader,
            listener,
            _dir_guard: TempDirGuard(dir),
        }
    }

    fn write_config_atomic(&self, value: &Value) {
        let bytes = serde_json::to_vec_pretty(value).expect("ser");
        atomic_write(&self.service_config_path, &bytes);
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) {
    pqvcs_kernel::atomic_rename::atomic_publish_file(
        path,
        bytes,
        pqvcs_kernel::atomic_rename::AtomicPublishOptions::default(),
    )
    .expect("atomic publish file");
}

#[test]
fn poll_once_metadata_gate_skips_idle_reads_and_reads_once_on_change() {
    let mut fixture = DirectReloaderFixture::new("meta-gate");

    // Idle polls perform zero config file reads when metadata is unchanged.
    for _ in 0..5 {
        assert!(!fixture.reloader.poll_once(false).expect("idle poll"));
    }
    assert_eq!(fixture.reloader.config_read_count(), 0);

    // Atomic rewrite with identical content reads once, sees matching digest, and updates stamp.
    let raw_bytes = fs::read(&fixture.service_config_path).expect("raw");
    let original: Value = serde_json::from_slice(&raw_bytes).expect("json");
    atomic_write(&fixture.service_config_path, &raw_bytes);
    assert!(!fixture.reloader.poll_once(false).expect("same content"));
    assert_eq!(fixture.reloader.config_read_count(), 1);
    assert!(!fixture.reloader.poll_once(false).expect("after stamp"));
    assert_eq!(fixture.reloader.config_read_count(), 1);

    // Adding a peer changes content: poll_once(false) reads service-config.json exactly once.
    let extra_secret = fixture.dir.join("secrets/extra-peer.secret");
    fs::write(&extra_secret, [0x5Au8; 40]).expect("write extra secret");
    let mut updated = original;
    updated["tls"]["peers"]
        .as_array_mut()
        .expect("peers")
        .push(json!({
            "identity": "extra-peer.ordinality.local",
            "role": "client",
            "secretFile": "secrets/extra-peer.secret",
            "leafDigestsHex": ["ab".repeat(48)],
            "scopes": []
        }));
    fixture.write_config_atomic(&updated);

    assert!(fixture.reloader.poll_once(false).expect("reload added"));
    assert_eq!(fixture.reloader.config_read_count(), 2);
    // Subsequent idle poll skips reads again.
    assert!(!fixture.reloader.poll_once(false).expect("post-reload idle"));
    assert_eq!(fixture.reloader.config_read_count(), 2);
}

#[test]
fn peer_secret_cache_hits_unchanged_invalidates_modified_and_prunes_after_swap() {
    let mut fixture = DirectReloaderFixture::new("secret-cache");
    let original: Value =
        serde_json::from_slice(&fs::read(&fixture.service_config_path).expect("read"))
            .expect("json");
    let initial_peer_count = original["tls"]["peers"].as_array().expect("peers").len() as u64;
    assert_eq!(
        fixture.reloader.secret_cache().len() as u64,
        initial_peer_count
    );

    // 1. Adding 1 peer to P existing peers reads only the 1 new peer's secretFile from disk.
    let extra_secret = fixture.dir.join("secrets/cached-peer.secret");
    fs::write(&extra_secret, [0x33u8; 32]).expect("write cached-peer secret");
    let mut with_extra = original.clone();
    with_extra["tls"]["peers"]
        .as_array_mut()
        .expect("peers")
        .push(json!({
            "identity": "cached-peer.ordinality.local",
            "role": "client",
            "secretFile": "secrets/cached-peer.secret",
            "leafDigestsHex": ["cd".repeat(48)],
            "scopes": []
        }));
    fixture.write_config_atomic(&with_extra);

    assert!(fixture.reloader.poll_once(false).expect("add peer"));
    assert_eq!(fixture.reloader.secret_cache().last_disk_reads(), 1);
    assert_eq!(
        fixture.reloader.secret_cache().last_cache_hits(),
        initial_peer_count
    );
    assert!(fixture.reloader.secret_cache().contains_path(&extra_secret));

    // 2. Modifying extra_secret metadata invalidates only that entry on next reload.
    atomic_write(&extra_secret, &[0x44u8; 48]);
    let mut rotated_cfg = with_extra.clone();
    rotated_cfg["tls"]["revokedLeafDigestsHex"] = json!(["ef".repeat(48)]);
    fixture.write_config_atomic(&rotated_cfg);

    assert!(fixture.reloader.poll_once(false).expect("reload rotated"));
    assert_eq!(fixture.reloader.secret_cache().last_disk_reads(), 1);
    assert_eq!(
        fixture.reloader.secret_cache().last_cache_hits(),
        initial_peer_count
    );

    // 3. A failing reload that removes extra_peer must NOT prune extra_secret from the cache.
    let mut invalid_removal = original.clone();
    invalid_removal["tls"]["serviceLeafDigestsHex"] = json!(["00".repeat(48)]);
    fixture.write_config_atomic(&invalid_removal);
    assert!(fixture.reloader.poll_once(false).is_err());
    assert!(
        fixture.reloader.secret_cache().contains_path(&extra_secret),
        "failed reload must not prune removed peer secret from cache"
    );

    // 4. A valid reload that removes extra_peer evicts its path after the atomic swap succeeds.
    fixture.write_config_atomic(&original);
    assert!(fixture.reloader.poll_once(false).expect("remove peer"));
    assert!(!fixture.reloader.secret_cache().contains_path(&extra_secret));
    assert_eq!(
        fixture.reloader.secret_cache().len() as u64,
        initial_peer_count
    );
    assert_eq!(fixture.reloader.secret_cache().last_disk_reads(), 0);
    assert_eq!(
        fixture.reloader.secret_cache().last_cache_hits(),
        initial_peer_count
    );
}

#[test]
fn forced_reload_bypasses_metadata_gate_and_refreshes_secrets() {
    let mut fixture = DirectReloaderFixture::new("forced-reload");
    let initial_peer_count = fixture.reloader.secret_cache().len() as u64;

    // Unchanged config is skipped by poll_once(false).
    assert!(!fixture.reloader.poll_once(false).expect("idle"));
    assert_eq!(fixture.reloader.config_read_count(), 0);

    // Forced reload (SIGHUP) bypasses both the config metadata gate and secret cache.
    assert!(fixture.reloader.poll_once(true).expect("forced"));
    assert_eq!(fixture.reloader.config_read_count(), 1);
    assert_eq!(
        fixture.reloader.secret_cache().last_disk_reads(),
        initial_peer_count
    );
    assert_eq!(fixture.reloader.secret_cache().last_cache_hits(), 0);
}
