use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use serde_json::{json, Value};

use super::bootstrap::bootstrap_appliance;
use super::iam::{
    configure_oidc, exchange_oidc_token, load_iam_state, load_service_config_json,
    shared_audit_exporter,
};
use super::iam_license::{license_verify_count_for, load_and_authorize_appliance_license};
use super::oidc::{generate_es256_signing_key, sign_es256_jwt, OidcConfig, OidcGroupBinding};
use super::{random_bytes, BootstrapOptions};
use crate::license::{
    ApplianceLicensePayload, EnterpriseEntitlement, LicenseError, LicenseTier,
    SignedApplianceLicense,
};

fn temp_appliance_dir(prefix: &str) -> PathBuf {
    let suffix = hex::encode(random_bytes::<8>().expect("rng"));
    std::env::temp_dir().join(format!("{prefix}-{suffix}"))
}

fn write_signed_license(
    license_path: &std::path::Path,
    issuer_pub_path: &std::path::Path,
    issuer: &KeyPair,
    payload: ApplianceLicensePayload,
) {
    let pub_bytes = PublicKeyFile {
        key: issuer.public().clone(),
    }
    .encode()
    .expect("encode issuer public key");
    fs::write(issuer_pub_path, pub_bytes).expect("write issuer public key");

    let signed = SignedApplianceLicense::sign(payload, issuer).expect("sign license");
    let text = signed.encode_text().expect("encode signed license");
    fs::write(license_path, text).expect("write license text");
}

#[test]
fn license_cache_verifies_once_across_logins_and_revalidates_on_disk_changes() {
    let dir = temp_appliance_dir("pqvcs-iam-license-cache");
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap should succeed");

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let now_ms = now_secs * 1000;

    let idp_key = generate_es256_signing_key().expect("es256 key");
    let claims = json!({
        "iss": "https://idp.example.com",
        "aud": "ordinality-appliance",
        "sub": "alice@example.com",
        "email": "alice@example.com",
        "groups": ["engineering"],
        "iat": now_secs.saturating_sub(10),
        "exp": now_secs + 600,
    });
    let (jwt, jwk) = sign_es256_jwt(&idp_key, "idp-key-1", &claims).expect("sign jwt");
    let oidc_cfg = OidcConfig {
        issuer: "https://idp.example.com".to_owned(),
        audience: "ordinality-appliance".to_owned(),
        groups_claim: "groups".to_owned(),
        cert_ttl_secs: 600,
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
    configure_oidc(&dir, oidc_cfg, now_ms).expect("configure_oidc");

    let iam_state = load_iam_state(&dir).expect("load iam state");
    let team_id: [u8; 16] = hex::decode(&iam_state.team_id_hex)
        .expect("team_id hex")
        .try_into()
        .expect("16 bytes");

    assert_eq!(license_verify_count_for(&dir), 0);

    // First login performs ML-DSA-87 verification once.
    exchange_oidc_token(&dir, &jwt, None, now_ms).expect("first login should succeed");
    assert_eq!(license_verify_count_for(&dir), 1);

    // Repeated logins rewrite service-config.json but leave license files unchanged;
    // ML-DSA-87 verification must NOT run again.
    exchange_oidc_token(&dir, &jwt, None, now_ms + 1_000).expect("second login should succeed");
    exchange_oidc_token(&dir, &jwt, None, now_ms + 2_000).expect("third login should succeed");
    assert_eq!(
        license_verify_count_for(&dir),
        1,
        "unchanged license files must reuse cached ML-DSA-87 verification across logins"
    );

    // Even on a cache hit, status_at must evaluate temporal validity on every call.
    let far_future_ms = now_ms + 365 * 24 * 60 * 60 * 1000;
    let expired_err = load_and_authorize_appliance_license(&dir, team_id, far_future_ms)
        .expect_err("far-future timestamp must fail status_at even on cache hit");
    assert!(matches!(expired_err, LicenseError::Expired { .. }));
    assert_eq!(
        license_verify_count_for(&dir),
        1,
        "expired status check on unchanged file must not re-verify ML-DSA-87"
    );

    // Replace license.txt in place with a newly signed enterprise license -> immediate re-verify.
    let issuer1 = KeyPair::generate_exportable(Profile::Strict)
        .expect("ml-dsa-87 keygen")
        .0;
    let renewed_payload = ApplianceLicensePayload {
        tenant_id: team_id,
        tier: LicenseTier::Enterprise,
        max_seats: 25,
        max_repos: 10,
        issued_at_ms: now_ms.saturating_sub(60_000),
        expires_at_ms: now_ms + 86_400_000,
        grace_window_ms: 86_400_000,
        entitlements: EnterpriseEntitlement::all_set(),
        extra_quotas: BTreeMap::new(),
    };
    write_signed_license(
        &out.license_file,
        &out.license_issuer_public_key,
        &issuer1,
        renewed_payload,
    );

    let verified = load_and_authorize_appliance_license(&dir, team_id, now_ms)
        .expect("renewed license should verify immediately");
    assert_eq!(verified.payload().max_seats, 25);
    assert_eq!(license_verify_count_for(&dir), 2);

    // Calling again hits the cache for the renewed license.
    let verified_again = load_and_authorize_appliance_license(&dir, team_id, now_ms + 1_000)
        .expect("renewed license cache hit");
    assert_eq!(verified_again.payload().max_seats, 25);
    assert_eq!(license_verify_count_for(&dir), 2);

    // Replace only the issuer public key with a different key -> must immediately fail closed.
    let wrong_issuer = KeyPair::generate_exportable(Profile::Strict)
        .expect("ml-dsa-87 keygen")
        .0;
    let wrong_pub = PublicKeyFile {
        key: wrong_issuer.public().clone(),
    }
    .encode()
    .expect("encode wrong issuer key");
    fs::write(&out.license_issuer_public_key, wrong_pub).expect("overwrite issuer key");
    let issuer_err = load_and_authorize_appliance_license(&dir, team_id, now_ms)
        .expect_err("swapping issuer public key must invalidate cache immediately");
    assert!(matches!(
        issuer_err,
        LicenseError::IssuerKeyMismatch | LicenseError::InvalidSignature
    ));

    // Point service-config.json to a fresh alternate license file -> must immediately pick it up.
    let alt_license = dir.join("license-alt.txt");
    let alt_issuer = dir.join("keys").join("license-issuer-alt.pub");
    let alt_payload = ApplianceLicensePayload {
        tenant_id: team_id,
        tier: LicenseTier::Enterprise,
        max_seats: 42,
        max_repos: 15,
        issued_at_ms: now_ms.saturating_sub(60_000),
        expires_at_ms: now_ms + 86_400_000,
        grace_window_ms: 86_400_000,
        entitlements: EnterpriseEntitlement::all_set(),
        extra_quotas: BTreeMap::new(),
    };
    write_signed_license(&alt_license, &alt_issuer, &wrong_issuer, alt_payload);

    let mut svc_cfg: Value = load_service_config_json(&dir).expect("load service-config.json");
    svc_cfg["license"] = json!({
        "file": "license-alt.txt",
        "issuerPublicKeyFile": "keys/license-issuer-alt.pub",
    });
    fs::write(
        dir.join("service-config.json"),
        serde_json::to_vec_pretty(&svc_cfg).expect("serialize service-config.json"),
    )
    .expect("write service-config.json");

    let alt_verified = load_and_authorize_appliance_license(&dir, team_id, now_ms)
        .expect("alternate license referenced by service-config.json should verify");
    assert_eq!(alt_verified.payload().max_seats, 42);
    assert_eq!(license_verify_count_for(&dir), 3);

    // Switching deploymentMode to self-hosted-single-tenant must immediately
    // invalidate the local-evaluation cache and reject the self-minted issuer.
    svc_cfg["deploymentMode"] = json!("self-hosted-single-tenant");
    fs::write(
        dir.join("service-config.json"),
        serde_json::to_vec_pretty(&svc_cfg).expect("serialize service-config.json"),
    )
    .expect("write service-config.json");
    let prod_err = load_and_authorize_appliance_license(&dir, team_id, now_ms)
        .expect_err("self-hosted-single-tenant must not reuse local-evaluation license cache");
    assert!(matches!(prod_err, LicenseError::IssuerKeyMismatch));

    // Verify shared_audit_exporter returns the same underlying tail-cached exporter instance.
    let exp1 = shared_audit_exporter(&dir, &iam_state.audit_jsonl_file).expect("shared exporter 1");
    let exp2 = shared_audit_exporter(&dir, &iam_state.audit_jsonl_file).expect("shared exporter 2");
    assert_eq!(exp1.path(), exp2.path());

    let _ = fs::remove_dir_all(&dir);
}
