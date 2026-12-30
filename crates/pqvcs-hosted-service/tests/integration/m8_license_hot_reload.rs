//! Integration tests for `LicenseTier::Team`, extensible `extra_quotas`,
//! enterprise daemon runtime license hot reload, and the authenticated
//! `GET /v1/admin/license-status` HTTPS endpoint.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_net::{
    HostedRequest, HostedResponse, HostedScope as WireScope, PeerRole, ServiceHandler,
    TransportError,
};
use pqvcs_hosted_service::appliance::{bootstrap_appliance, BootstrapOptions, OidcExchangeServer};
use pqvcs_hosted_service::daemon_license::{
    spawn_daemon_license_watcher, DaemonLicenseReloader, DaemonLicenseSpec, LicensedDaemonService,
    SharedDaemonLicense,
};
use pqvcs_hosted_service::license::{
    inspect_license_file_with_usage, ApplianceLicensePayload, DeploymentMode,
    EnterpriseEntitlement, LicenseError, LicenseTier, SignedApplianceLicense,
};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::Value;

const TENANT_A: [u8; 16] = [0x42; 16];
const TENANT_B: [u8; 16] = [0x99; 16];

fn ml_dsa_keypair() -> KeyPair {
    KeyPair::generate_exportable(Profile::Strict)
        .expect("strict ML-DSA-87 keygen")
        .0
}

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-license-hot-reload-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("mkdir temp dir");
    dir
}

struct DummyDaemonHandler;

impl ServiceHandler for DummyDaemonHandler {
    fn handle(
        &self,
        _role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        HostedResponse::accepted(request.request_id, b"ok".to_vec())
    }
}

fn dummy_request(operation: &str) -> HostedRequest {
    let scope = WireScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").unwrap();
    HostedRequest {
        scope,
        operation: operation.to_owned(),
        request_id: b"req-1".to_vec(),
        expected_revision: 0,
        payload: b"payload".to_vec(),
    }
}

#[test]
fn team_tier_parse_entitlements_and_mldsa87_roundtrip() {
    assert_eq!(LicenseTier::parse("team"), Ok(LicenseTier::Team));
    assert_eq!(LicenseTier::Team.as_str(), "team");
    assert!(LicenseTier::Team.is_commercial_enterprise());
    assert_eq!(
        LicenseTier::Team.default_entitlements(),
        EnterpriseEntitlement::team_set()
    );
    assert!(
        !EnterpriseEntitlement::team_set().contains(&EnterpriseEntitlement::EnterpriseSlaSupport)
    );
    assert_eq!(EnterpriseEntitlement::team_set().len(), 4);

    // Team license with enterprise-sla-support must be rejected by validate().
    let invalid_team = ApplianceLicensePayload {
        tenant_id: TENANT_A,
        tier: LicenseTier::Team,
        max_seats: 20,
        max_repos: 25,
        issued_at_ms: 1_750_000_000_000,
        expires_at_ms: 1_780_000_000_000,
        grace_window_ms: 7 * 24 * 60 * 60 * 1000,
        entitlements: EnterpriseEntitlement::all_set(),
        extra_quotas: BTreeMap::new(),
    };
    assert!(matches!(
        invalid_team.validate(),
        Err(LicenseError::Malformed(_))
    ));

    // Valid Team license round-trips with ML-DSA-87 signature verification.
    let issuer = ml_dsa_keypair();
    let payload = ApplianceLicensePayload {
        tenant_id: TENANT_A,
        tier: LicenseTier::Team,
        max_seats: 20,
        max_repos: 25,
        issued_at_ms: 1_750_000_000_000,
        expires_at_ms: 1_780_000_000_000,
        grace_window_ms: 7 * 24 * 60 * 60 * 1000,
        entitlements: EnterpriseEntitlement::team_set(),
        extra_quotas: BTreeMap::new(),
    };
    let signed = SignedApplianceLicense::sign(payload.clone(), &issuer).expect("sign team");
    let text = signed.encode_text().expect("encode team");
    assert!(text.contains("tier = team\n"));
    let decoded = SignedApplianceLicense::decode_text(&text).expect("decode team");
    let verified = decoded.verify(issuer.public()).expect("verify team");
    assert_eq!(verified.payload(), &payload);

    let now_ms = 1_760_000_000_000;
    for ent in EnterpriseEntitlement::TEAM {
        assert!(verified
            .authorize_entitlement_at(Some(TENANT_A), ent, now_ms)
            .is_ok());
    }
    assert_eq!(
        verified.authorize_entitlement_at(
            Some(TENANT_A),
            EnterpriseEntitlement::EnterpriseSlaSupport,
            now_ms
        ),
        Err(LicenseError::EntitlementMissing(
            EnterpriseEntitlement::EnterpriseSlaSupport
        ))
    );
}

#[test]
fn extensible_extra_quotas_roundtrip_and_v1_backward_compatibility() {
    let issuer = ml_dsa_keypair();

    // Legacy v1 license without extra_quotas emits no quota.* lines.
    let v1_payload = ApplianceLicensePayload {
        tenant_id: TENANT_A,
        tier: LicenseTier::Enterprise,
        max_seats: 50,
        max_repos: 50,
        issued_at_ms: 1_750_000_000_000,
        expires_at_ms: 1_780_000_000_000,
        grace_window_ms: 60_000,
        entitlements: EnterpriseEntitlement::all_set(),
        extra_quotas: BTreeMap::new(),
    };
    let v1_signed = SignedApplianceLicense::sign(v1_payload, &issuer).expect("sign v1");
    let v1_text = v1_signed.encode_text().expect("encode v1");
    assert!(!v1_text.contains("quota."));
    let v1_decoded = SignedApplianceLicense::decode_text(&v1_text).expect("decode v1");
    v1_decoded.verify(issuer.public()).expect("verify v1");

    // License with optional extra_quotas round-trips and is cryptographically bound.
    let mut extra_quotas = BTreeMap::new();
    extra_quotas.insert("max_storage_gb".to_owned(), 500);
    extra_quotas.insert("max_witnesses".to_owned(), 5);
    let ext_payload = ApplianceLicensePayload {
        tenant_id: TENANT_A,
        tier: LicenseTier::Team,
        max_seats: 25,
        max_repos: 30,
        issued_at_ms: 1_750_000_000_000,
        expires_at_ms: 1_780_000_000_000,
        grace_window_ms: 60_000,
        entitlements: EnterpriseEntitlement::team_set(),
        extra_quotas: extra_quotas.clone(),
    };
    let ext_signed = SignedApplianceLicense::sign(ext_payload, &issuer).expect("sign ext");
    let ext_text = ext_signed.encode_text().expect("encode ext");
    assert!(ext_text.contains("quota.max_storage_gb = 500\n"));
    assert!(ext_text.contains("quota.max_witnesses = 5\n"));

    let ext_decoded = SignedApplianceLicense::decode_text(&ext_text).expect("decode ext");
    let verified = ext_decoded.verify(issuer.public()).expect("verify ext");
    assert_eq!(verified.payload().extra_quotas, extra_quotas);

    // Tampering an extra quota value breaks ML-DSA-87 verification.
    let tampered_text = ext_text.replace("quota.max_witnesses = 5", "quota.max_witnesses = 99");
    let tampered = SignedApplianceLicense::decode_text(&tampered_text).expect("decode tampered");
    assert_eq!(
        tampered.verify(issuer.public()),
        Err(LicenseError::InvalidSignature)
    );
}

#[test]
fn daemon_runtime_license_hot_reload_and_invalid_candidate_preservation() {
    let dir = unique_temp_dir("daemon-reload");
    let issuer = ml_dsa_keypair();
    let lic_path = dir.join("license.txt");
    let pub_path = dir.join("issuer.pub");
    fs::write(
        &pub_path,
        PublicKeyFile {
            key: issuer.public().clone(),
        }
        .encode()
        .expect("encode pub"),
    )
    .expect("write pub");

    let now_ms = 1_760_000_000_000u64;
    let initial_payload = ApplianceLicensePayload {
        tenant_id: TENANT_A,
        tier: LicenseTier::EnterprisePilot,
        max_seats: 10,
        max_repos: 10,
        issued_at_ms: now_ms - 10_000,
        expires_at_ms: now_ms + 100_000,
        grace_window_ms: 10_000,
        entitlements: EnterpriseEntitlement::all_set(),
        extra_quotas: BTreeMap::new(),
    };
    let initial_signed = SignedApplianceLicense::sign(initial_payload, &issuer).expect("sign init");
    let initial_verified = initial_signed.verify(issuer.public()).expect("verify init");
    fs::write(&lic_path, initial_signed.encode_text().unwrap()).expect("write init");

    for (daemon_kind, write_op, read_op) in [
        ("witness-operator", "witness-submit", "witness-status"),
        ("backup-custody", "archive", "restore"),
        ("telemetry", "archive", "audit-read"),
    ] {
        // Reset file to initial Pilot license for each daemon kind.
        fs::write(&lic_path, initial_signed.encode_text().unwrap()).expect("write init");
        let spec = DaemonLicenseSpec {
            daemon: daemon_kind.to_owned(),
            license_path: lic_path.clone(),
            issuer_key_path: Some(pub_path.clone()),
            check_time_ms: Some(now_ms),
            deployment_mode: DeploymentMode::SelfHostedSingleTenant,
            pinned_roots: Some(vec![issuer.public().clone()]),
            expected_tenant_id: Some(TENANT_A),
        };
        let shared = SharedDaemonLicense::new(
            daemon_kind.to_owned(),
            initial_verified.clone(),
            Some(now_ms),
        );
        let service =
            LicensedDaemonService::new(DummyDaemonHandler, daemon_kind, Some(shared.clone()));
        assert!(service
            .handle(PeerRole::Operator, dummy_request(write_op))
            .is_ok());
        assert!(service
            .handle(PeerRole::Operator, dummy_request(read_op))
            .is_ok());

        // 1. Replace license.txt with a Team renewal expanding seats/repos via watcher thread.
        let _watcher =
            spawn_daemon_license_watcher(spec.clone(), shared.clone(), Duration::from_millis(20))
                .expect("spawn watcher");

        let team_payload = ApplianceLicensePayload {
            tenant_id: TENANT_A,
            tier: LicenseTier::Team,
            max_seats: 35,
            max_repos: 40,
            issued_at_ms: now_ms - 5_000,
            expires_at_ms: now_ms + 900_000,
            grace_window_ms: 60_000,
            entitlements: EnterpriseEntitlement::team_set(),
            extra_quotas: BTreeMap::new(),
        };
        let team_signed = SignedApplianceLicense::sign(team_payload, &issuer).expect("sign team");
        fs::write(&lic_path, team_signed.encode_text().unwrap()).expect("write team");

        let mut swapped = false;
        for _ in 0..40 {
            if shared.snapshot().payload().tier == LicenseTier::Team
                && shared.snapshot().payload().max_seats == 35
            {
                swapped = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            swapped,
            "{daemon_kind} watcher should hot-reload Team license"
        );
        drop(_watcher);

        // 2. Corrupt file preserves last valid Team license and surfaces ERR_LICENSE_MALFORMED.
        let mut reloader = DaemonLicenseReloader::new(spec.clone(), shared.clone());
        fs::write(&lic_path, "truncated-garbage").expect("write corrupt");
        let err = reloader
            .poll_once(false)
            .expect_err("corrupt file must be rejected");
        assert_eq!(err.code(), "ERR_LICENSE_MALFORMED");
        assert_eq!(shared.snapshot().payload().tier, LicenseTier::Team);
        assert_eq!(shared.snapshot().payload().max_seats, 35);

        // 3. Wrong-tenant license preserves last valid Team license and surfaces ERR_LICENSE_TENANT_MISMATCH.
        let wrong_tenant = ApplianceLicensePayload {
            tenant_id: TENANT_B,
            tier: LicenseTier::Team,
            max_seats: 50,
            max_repos: 50,
            issued_at_ms: now_ms - 5_000,
            expires_at_ms: now_ms + 900_000,
            grace_window_ms: 60_000,
            entitlements: EnterpriseEntitlement::team_set(),
            extra_quotas: BTreeMap::new(),
        };
        let wrong_signed =
            SignedApplianceLicense::sign(wrong_tenant, &issuer).expect("sign wrong tenant");
        fs::write(&lic_path, wrong_signed.encode_text().unwrap()).expect("write wrong tenant");
        let err = reloader
            .poll_once(false)
            .expect_err("wrong-tenant file must be rejected");
        assert_eq!(err.code(), "ERR_LICENSE_TENANT_MISMATCH");
        assert_eq!(shared.snapshot().payload().tenant_id, TENANT_A);

        // 4. Expired license fails closed on write ops while read-only ops stay unlocked.
        let expired_payload = ApplianceLicensePayload {
            tenant_id: TENANT_A,
            tier: LicenseTier::Team,
            max_seats: 35,
            max_repos: 40,
            issued_at_ms: now_ms - 500_000,
            expires_at_ms: now_ms - 200_000,
            grace_window_ms: 10_000,
            entitlements: BTreeSet::from_iter(EnterpriseEntitlement::team_set()),
            extra_quotas: BTreeMap::new(),
        };
        let expired_verified = SignedApplianceLicense::sign(expired_payload, &issuer)
            .unwrap()
            .verify(issuer.public())
            .unwrap();
        shared.replace(expired_verified);
        let write_err = service
            .handle(PeerRole::Operator, dummy_request(write_op))
            .expect_err("expired license must block daemon writes");
        assert!(write_err.to_string().contains("ERR_LICENSE_EXPIRED"));
        assert!(
            service
                .handle(PeerRole::Operator, dummy_request(read_op))
                .is_ok(),
            "{daemon_kind} read-only op `{read_op}` must remain permanently unlocked"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

fn https_request(
    addr: SocketAddr,
    ca_der: &[u8],
    method: &str,
    path: &str,
    auth_header: Option<&str>,
) -> (u16, Value) {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .expect("add CA");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = ServerName::try_from("localhost").unwrap();
    let conn = ClientConnection::new(Arc::new(cfg), server_name).unwrap();
    let tcp = TcpStream::connect(addr).expect("connect HTTPS");
    let mut tls = StreamOwned::new(conn, tcp);
    let auth_line = auth_header
        .map(|h| format!("Authorization: {h}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth_line}Connection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes()).expect("write request");
    tls.flush().expect("flush");
    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp);
    let text = String::from_utf8(resp).expect("utf8 response");
    let (head, body) = text.split_once("\r\n\r\n").expect("HTTP framing");
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let json: Value = serde_json::from_str(body).expect("JSON body");
    (status, json)
}

#[test]
fn admin_license_status_https_endpoint_requires_auth_and_matches_cli_json() {
    let dir = unique_temp_dir("admin-status");
    let opts = BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    };
    let out = bootstrap_appliance(&opts).expect("bootstrap");
    let ca_der = fs::read(dir.join("tls").join("ca.der")).expect("read ca.der");
    let operator_secret =
        fs::read(dir.join("secrets").join("operator.secret")).expect("read operator.secret");
    let operator_token = hex::encode(&operator_secret);

    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind OIDC/admin HTTPS server");
    let handle = server.spawn().expect("spawn server");

    // 1. Missing auth -> 401
    let (status, _) = https_request(
        handle.addr(),
        &ca_der,
        "GET",
        "/v1/admin/license-status",
        None,
    );
    assert_eq!(status, 401);

    // 2. Wrong bearer token -> 401
    let (status, _) = https_request(
        handle.addr(),
        &ca_der,
        "GET",
        "/v1/admin/license-status",
        Some("Bearer 00000000000000000000000000000000"),
    );
    assert_eq!(status, 401);

    // 3. Non-GET method -> 405
    let (status, _) = https_request(
        handle.addr(),
        &ca_der,
        "POST",
        "/v1/admin/license-status",
        Some(&format!("Bearer {operator_token}")),
    );
    assert_eq!(status, 405);

    // 4. Valid operator Bearer token -> 200 matching pqvcs-appliance license-status --json
    let (status, api_json) = https_request(
        handle.addr(),
        &ca_der,
        "GET",
        "/v1/admin/license-status",
        Some(&format!("Bearer {operator_token}")),
    );
    assert_eq!(status, 200);

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let cli_json = inspect_license_file_with_usage(
        &out.license_file,
        &out.license_issuer_public_key,
        Some(&dir),
        now_ms,
    )
    .to_json();

    assert_eq!(api_json["schema"], cli_json["schema"]);
    assert_eq!(api_json["signatureValid"], cli_json["signatureValid"]);
    assert_eq!(api_json["status"], cli_json["status"]);
    assert_eq!(api_json["tier"], cli_json["tier"]);
    assert_eq!(api_json["tenantIdHex"], cli_json["tenantIdHex"]);
    assert_eq!(api_json["activeSeats"], cli_json["activeSeats"]);
    assert_eq!(api_json["maxSeats"], cli_json["maxSeats"]);
    assert_eq!(api_json["activeRepos"], cli_json["activeRepos"]);
    assert_eq!(api_json["maxRepos"], cli_json["maxRepos"]);
    assert_eq!(api_json["expiresAtMs"], cli_json["expiresAtMs"]);
    assert_eq!(api_json["entitlements"], cli_json["entitlements"]);

    handle.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
