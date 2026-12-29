#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_net::tls::{TlsIdentityMaterial, TlsServiceConfig, TlsTrust};
use pqvcs_hosted_net::{
    HostedRequest, HostedResponse, PeerRole, ServiceConfig, ServiceHandler, TransportError,
};
use pqvcs_hosted_service::admission::{
    ControlCredential, FixtureControlDomain, SignedRevisionInputs,
};
use pqvcs_hosted_service::appliance::{bootstrap_appliance, BootstrapOptions};
use pqvcs_hosted_service::ingress::{EncryptedIntakeListener, ProductionDispatcher};
use pqvcs_hosted_service::license::{
    ApplianceLicensePayload, EnterpriseEntitlement, LicenseGate, LicenseTier, SharedLicenseGate,
    SignedApplianceLicense,
};
use pqvcs_hosted_service::ControlPlaneService;
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_server_foundation::time::TimeIntervalMs;

use crate::hot_reload::{
    parse_tls_peers_and_revocations, ConfigReloader, LicenseReloadConfig, SharedConfiguredScopes,
    SharedScopeDigests,
};
use crate::m8_service_ext::concurrency_harness::ConcurrencyStore;
use crate::{
    array, fixed_hex, integer, load_config, load_pinned_approval_keys, m8_service_ext, object,
    parse_scope_pair, read_file, string, ControlPlaneAdmissionProvider, ControlPlaneScopeExtractor,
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

#[test]
fn license_hot_reload_swaps_valid_team_license_and_preserves_last_valid_on_errors() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-m8-license-hot-reload-{}-{nanos}",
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
    let (config, base) = load_config(&out.service_config).expect("load_config");
    let admission_config = object(&config, "admission").expect("admission");
    let tenant_id = fixed_hex::<16>(admission_config, "tenantIdHex").expect("tenantIdHex");

    // Generate a test vendor ML-DSA-87 root keypair and pin it in LicenseReloadConfig.
    let (vendor_kp, _) = KeyPair::generate_exportable(Profile::Strict).expect("keygen");
    let vendor_pub = vendor_kp.public().clone();
    fs::write(
        &out.license_issuer_public_key,
        PublicKeyFile {
            key: vendor_pub.clone(),
        }
        .encode()
        .expect("encode issuer pub"),
    )
    .expect("write issuer pub");

    let now_ms = 1_760_000_000_000u64;
    let initial_payload = ApplianceLicensePayload {
        tenant_id,
        tier: LicenseTier::EnterprisePilot,
        max_seats: 15,
        max_repos: 15,
        issued_at_ms: now_ms - 10_000,
        expires_at_ms: now_ms + 100_000,
        grace_window_ms: 10_000,
        entitlements: EnterpriseEntitlement::all_set(),
        extra_quotas: BTreeMap::new(),
    };
    let initial_signed = SignedApplianceLicense::sign(initial_payload, &vendor_kp).expect("sign");
    let initial_verified = initial_signed.verify(&vendor_pub).expect("verify");
    fs::write(&out.license_file, initial_signed.encode_text().unwrap()).expect("write init");

    let shared_gate = SharedLicenseGate::new(LicenseGate::verified(initial_verified));
    let lic_cfg = LicenseReloadConfig::new(
        shared_gate.clone(),
        out.license_file.clone(),
        Some(out.license_issuer_public_key.clone()),
        true,
        Some(tenant_id),
    )
    .with_pinned_roots(vec![vendor_pub]);

    let scope_values = array(&config, "scopes").expect("scopes");
    let mut configured_scopes = BTreeMap::new();
    for value in scope_values {
        let (wire, core) = parse_scope_pair(value).expect("parse_scope_pair");
        configured_scopes.insert(wire, core);
    }
    let shared_scopes = SharedConfiguredScopes::new(configured_scopes.clone());
    let shared_digests =
        SharedScopeDigests::from_configured_scopes(&configured_scopes).expect("digests");
    let tls = object(&config, "tls").expect("tls");
    let service_cert = read_file(
        &base,
        array(tls, "serviceCertificateChainDer").unwrap()[0]
            .as_str()
            .unwrap(),
        "service cert",
    )
    .unwrap();
    let root_cert = read_file(
        &base,
        array(tls, "rootCertificatesDer").unwrap()[0]
            .as_str()
            .unwrap(),
        "root cert",
    )
    .unwrap();
    let service_key = read_file(
        &base,
        &string(tls, "servicePrivateKeyPkcs8Der").unwrap(),
        "service key",
    )
    .unwrap();
    let (pins, revoked_leaf_digests, framed_peers) =
        parse_tls_peers_and_revocations(tls, &base).unwrap();
    let control_plane = Arc::new(ControlPlaneService::open(ConcurrencyStore::default()).unwrap());
    let terms = read_file(
        &base,
        &string(admission_config, "termsFile").unwrap(),
        "terms",
    )
    .unwrap();
    let approval = read_file(
        &base,
        &string(admission_config, "approvalFile").unwrap(),
        "approval",
    )
    .unwrap();
    let pinned_approval_keys = load_pinned_approval_keys(&base, admission_config).unwrap();
    let inputs =
        SignedRevisionInputs::decode_and_verify(&terms, &approval, &pinned_approval_keys).unwrap();
    let domain =
        FixtureControlDomain::new(fixed_hex::<16>(admission_config, "fixtureDomainHex").unwrap())
            .unwrap();
    let admission = m8_service_ext::admit(&inputs, domain, &base, &config).unwrap();
    let time = object(admission_config, "trustedTime").unwrap();
    let trusted_time = TimeIntervalMs::new(
        integer(time, "loMs").unwrap(),
        integer(time, "hiMs").unwrap(),
    )
    .unwrap();
    let provider = ControlPlaneAdmissionProvider {
        service: Arc::clone(&control_plane),
        credential: ControlCredential::IsolatedFixture(domain),
        tenant_id,
        terms_revision: inputs.revision(),
        terms_digest: inputs.terms_digest(),
        build_digest: None,
        trusted_time,
        revoked_signer_keys: BTreeSet::new(),
        configured_scopes: shared_scopes.clone(),
    };
    let tls_cfg = TlsServiceConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        service_material: TlsIdentityMaterial::from_der(vec![service_cert.clone()], service_key),
        trust: TlsTrust {
            root_certs_der: vec![root_cert.clone()],
            pins,
            revoked_leaf_digests,
        },
        framed: ServiceConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            challenge_lifetime: Duration::from_secs(30),
            service_identity: string(&config, "serviceIdentity").unwrap(),
            peers: framed_peers,
        },
    };
    let dispatcher = ProductionDispatcher::with_extractor(
        admission,
        provider,
        ControlPlaneScopeExtractor,
        EchoAdmittedHandler,
    );
    let listener = EncryptedIntakeListener::bind(tls_cfg, dispatcher).expect("bind");
    let mut reloader = ConfigReloader::new(
        out.service_config.clone(),
        &service_cert,
        &[root_cert],
        listener.reload_handle(),
        shared_scopes,
        shared_digests,
        control_plane,
        BTreeSet::new(),
    )
    .with_license_reload(Some(lic_cfg));

    // 1. Replace license.txt with a paid Team license and hot-reload via poll_once(false).
    let team_payload = ApplianceLicensePayload {
        tenant_id,
        tier: LicenseTier::Team,
        max_seats: 30,
        max_repos: 40,
        issued_at_ms: now_ms - 5_000,
        expires_at_ms: now_ms + 900_000,
        grace_window_ms: 60_000,
        entitlements: EnterpriseEntitlement::team_set(),
        extra_quotas: BTreeMap::new(),
    };
    let team_signed = SignedApplianceLicense::sign(team_payload, &vendor_kp).expect("sign team");
    fs::write(&out.license_file, team_signed.encode_text().unwrap()).expect("write team");
    assert_eq!(reloader.poll_once(false), Ok(true));
    match shared_gate.snapshot().as_ref() {
        LicenseGate::Verified(v) => {
            assert_eq!(v.payload().tier, LicenseTier::Team);
            assert_eq!(v.payload().max_seats, 30);
            assert_eq!(v.payload().max_repos, 40);
        }
        other => panic!("expected verified Team license, got {other:?}"),
    }

    // 2. Corrupted candidate fails with ERR_LICENSE_MALFORMED and keeps Team license active.
    fs::write(&out.license_file, "truncated-license").expect("write corrupt");
    let err = reloader
        .reload_license_now()
        .expect_err("corrupt license must fail");
    assert!(err.contains("ERR_LICENSE_MALFORMED"), "got: {err}");
    match shared_gate.snapshot().as_ref() {
        LicenseGate::Verified(v) => assert_eq!(v.payload().max_seats, 30),
        other => panic!("last valid Team license must remain active, got {other:?}"),
    }

    // 3. Wrong-tenant candidate fails with ERR_LICENSE_TENANT_MISMATCH and keeps Team license active.
    let mut other_tenant = tenant_id;
    other_tenant[0] ^= 0xff;
    let wrong_tenant = ApplianceLicensePayload {
        tenant_id: other_tenant,
        tier: LicenseTier::Team,
        max_seats: 50,
        max_repos: 50,
        issued_at_ms: now_ms - 5_000,
        expires_at_ms: now_ms + 900_000,
        grace_window_ms: 60_000,
        entitlements: EnterpriseEntitlement::team_set(),
        extra_quotas: BTreeMap::new(),
    };
    let wrong_signed = SignedApplianceLicense::sign(wrong_tenant, &vendor_kp).unwrap();
    fs::write(&out.license_file, wrong_signed.encode_text().unwrap()).expect("write wrong tenant");
    let err = reloader
        .poll_once(true)
        .expect_err("wrong-tenant license must fail");
    assert!(err.contains("ERR_LICENSE_TENANT_MISMATCH"), "got: {err}");
    match shared_gate.snapshot().as_ref() {
        LicenseGate::Verified(v) => assert_eq!(v.payload().tenant_id, tenant_id),
        other => panic!("last valid Team license must remain active, got {other:?}"),
    }

    let _ = fs::remove_dir_all(&dir);
}
