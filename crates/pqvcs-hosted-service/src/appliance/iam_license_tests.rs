use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use serde_json::{json, Value};

use super::bootstrap::bootstrap_appliance;
use super::iam::{
    configure_oidc, exchange_oidc_token, load_iam_state, load_service_config_json,
    shared_audit_exporter,
};
use super::iam_license::{
    active_oidc_subjects, count_active_oidc_seats, license_verify_count_for,
    load_and_authorize_appliance_license,
};
use super::iam_types::{
    ApplianceIamState, IssuedUserCredential, ScimUserIdentityIndex, ScimUserRecord,
    DEFAULT_AUDIT_JSONL_REL, IAM_STATE_SCHEMA,
};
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

fn make_scim_user(
    id: &str,
    external_id: Option<&str>,
    user_name: &str,
    email: Option<&str>,
    active: bool,
) -> ScimUserRecord {
    ScimUserRecord {
        id: id.to_owned(),
        external_id: external_id.map(ToOwned::to_owned),
        user_name: user_name.to_owned(),
        display_name: None,
        email: email.map(ToOwned::to_owned),
        active,
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    }
}

fn make_cred(
    subject: &str,
    email: Option<&str>,
    idx: usize,
    expires_at_ms: u64,
    revoked: bool,
) -> IssuedUserCredential {
    IssuedUserCredential {
        subject: subject.to_owned(),
        email: email.map(ToOwned::to_owned),
        peer_identity: format!("peer-{idx}.ordinality.local"),
        leaf_digest_hex: format!("{idx:096x}"),
        secret_file: format!("secrets/peer-{idx}.key"),
        grants: vec!["enrolled-reader".to_owned()],
        repository_ids: Vec::new(),
        issued_at_ms: 1_000,
        expires_at_ms,
        revoked,
        revoked_at_ms: revoked.then_some(1_500),
    }
}

fn make_iam_state(
    scim_users: Vec<ScimUserRecord>,
    issued_credentials: Vec<IssuedUserCredential>,
) -> ApplianceIamState {
    ApplianceIamState {
        schema: IAM_STATE_SCHEMA.to_owned(),
        team_id_hex: "00112233445566778899aabbccddeeff".to_owned(),
        service_endpoint: "127.0.0.1:4443".to_owned(),
        service_identity: "appliance.ordinality.local".to_owned(),
        witness_roster_digest_hex: "0".repeat(96),
        next_cert_serial: 100,
        audit_jsonl_file: DEFAULT_AUDIT_JSONL_REL.to_owned(),
        repositories: Vec::new(),
        oidc: None,
        issued_credentials,
        scim_users,
        scim_groups: Vec::new(),
        saml: None,
    }
}

fn reference_active_oidc_subjects(state: &ApplianceIamState, now_ms: u64) -> BTreeSet<&str> {
    let mut subjects: BTreeSet<&str> = state
        .scim_users
        .iter()
        .filter(|user| user.active)
        .map(|user| user.id.as_str())
        .collect();
    for cred in &state.issued_credentials {
        if cred.revoked || cred.expires_at_ms <= now_ms {
            continue;
        }
        let matched_active_scim = state
            .scim_users
            .iter()
            .any(|u| u.active && u.matches_identity(&cred.subject, cred.email.as_deref()));
        if !matched_active_scim {
            subjects.insert(cred.subject.as_str());
        }
    }
    subjects
}

#[test]
fn scim_user_identity_index_matches_record_semantics() {
    let empty_index = ScimUserIdentityIndex::from_users(std::iter::empty());
    assert!(!empty_index.matches_identity("usr-1", Some("alice@example.com")));

    let users = vec![
        make_scim_user(
            "Usr-Exact-1",
            Some("Ext-Exact-1"),
            "Alice.Smith@Example.COM",
            Some("Alice.Primary@Example.COM"),
            true,
        ),
        make_scim_user("usr-minimal", None, "Bob.Minimal", None, true),
        make_scim_user(
            "usr-inactive",
            Some("ext-inactive"),
            "Inactive.User@Example.COM",
            Some("inactive.mail@example.com"),
            false,
        ),
    ];

    let all_index = ScimUserIdentityIndex::from_users(&users);
    let active_index = ScimUserIdentityIndex::from_users(users.iter().filter(|u| u.active));

    let probe_cases: &[(&str, Option<&str>)] = &[
        // Exact id match & wrong-case id non-match
        ("Usr-Exact-1", None),
        ("usr-exact-1", None),
        // Exact external_id match & wrong-case external_id non-match
        ("Ext-Exact-1", None),
        ("ext-exact-1", None),
        // Mixed-case user_name via subject and via email
        ("alice.smith@example.com", None),
        ("ALICE.SMITH@EXAMPLE.COM", None),
        ("unrelated-sub", Some("alice.smith@example.com")),
        // Mixed-case email via subject and via email
        ("alice.primary@example.com", None),
        ("unrelated-sub", Some("ALICE.PRIMARY@example.com")),
        // Email must NOT match id or external_id
        ("unrelated-sub", Some("Usr-Exact-1")),
        ("unrelated-sub", Some("Ext-Exact-1")),
        // Missing optional fields (external_id = None, email = None)
        ("usr-minimal", None),
        ("bob.minimal", None),
        ("unrelated-sub", Some("BOB.MINIMAL")),
        // Inactive user identifiers
        ("usr-inactive", None),
        ("ext-inactive", None),
        ("inactive.user@example.com", None),
        ("unrelated-sub", Some("INACTIVE.MAIL@EXAMPLE.COM")),
        // Non-matching credentials
        ("unknown-sub", None),
        ("unknown-sub", Some("unknown@example.com")),
    ];

    for &(subject, email) in probe_cases {
        let expected_all = users.iter().any(|u| u.matches_identity(subject, email));
        assert_eq!(
            all_index.matches_identity(subject, email),
            expected_all,
            "all-users index mismatch for subject={subject:?} email={email:?}"
        );

        let expected_active = users
            .iter()
            .any(|u| u.active && u.matches_identity(subject, email));
        assert_eq!(
            active_index.matches_identity(subject, email),
            expected_active,
            "active-only index mismatch for subject={subject:?} email={email:?}"
        );
    }
}

#[test]
fn active_oidc_subjects_preserves_exact_seat_counting_rules() {
    let now_ms = 10_000;
    let future_ms = 20_000;
    let past_ms = 5_000;

    let scim_users = vec![
        make_scim_user(
            "usr-1",
            Some("ext-1"),
            "Alice@Example.COM",
            Some("alice.mail@example.com"),
            true,
        ),
        make_scim_user("usr-2", None, "bob@example.com", None, true),
        make_scim_user(
            "usr-inactive",
            Some("ext-inactive"),
            "carol@example.com",
            Some("carol.mail@example.com"),
            false,
        ),
    ];

    let issued_credentials = vec![
        // Matches active user by exact id -> deduplicated against usr-1
        make_cred("usr-1", None, 1, future_ms, false),
        // Matches active user by exact external_id -> deduplicated against usr-1
        make_cred("ext-1", None, 2, future_ms, false),
        // Matches active user by mixed-case user_name -> deduplicated against usr-1
        make_cred("alice@example.com", None, 3, future_ms, false),
        // Matches active user by mixed-case email -> deduplicated against usr-1
        make_cred(
            "oidc-sub-alice",
            Some("ALICE.MAIL@EXAMPLE.COM"),
            4,
            future_ms,
            false,
        ),
        // Matches inactive SCIM user -> still counted as active OIDC subject
        make_cred(
            "carol-active-cred",
            Some("carol.mail@example.com"),
            5,
            future_ms,
            false,
        ),
        // Unprovisioned active credential -> counted
        make_cred(
            "legacy-sub",
            Some("legacy@example.com"),
            6,
            future_ms,
            false,
        ),
        // Revoked credential -> ignored
        make_cred("revoked-sub", None, 7, future_ms, true),
        // Expired credential -> ignored
        make_cred("expired-sub", None, 8, past_ms, false),
    ];

    let state = make_iam_state(scim_users, issued_credentials);
    let actual = active_oidc_subjects(&state, now_ms);
    let expected = reference_active_oidc_subjects(&state, now_ms);
    assert_eq!(actual, expected);
    assert_eq!(
        actual,
        BTreeSet::from(["usr-1", "usr-2", "carol-active-cred", "legacy-sub"])
    );
    assert_eq!(count_active_oidc_seats(&state, now_ms), 4);
}

#[test]
fn active_oidc_subjects_scales_linearly_on_large_directories() {
    let now_ms = 10_000;
    let future_ms = 20_000;

    let build_state = |n: usize| -> ApplianceIamState {
        let scim_users: Vec<ScimUserRecord> = (0..n)
            .map(|i| {
                make_scim_user(
                    &format!("usr-scale-{i:05}"),
                    Some(&format!("ext-scale-{i:05}")),
                    &format!("User.{i:05}@Example.COM"),
                    Some(&format!("mail.{i:05}@Example.COM")),
                    true,
                )
            })
            .collect();
        let mut creds: Vec<IssuedUserCredential> = (0..n)
            .map(|i| {
                make_cred(
                    &format!("unmatched-sub-{i:05}"),
                    Some(&format!("unmatched.{i:05}@example.com")),
                    i,
                    future_ms,
                    false,
                )
            })
            .collect();
        // Mix in matching credentials so both hit and miss paths are exercised.
        creds.push(make_cred(
            "oidc-match-email",
            Some("MAIL.00000@EXAMPLE.COM"),
            n + 1,
            future_ms,
            false,
        ));
        make_iam_state(scim_users, creds)
    };

    let state_large = build_state(2_500);

    let t_indexed = Instant::now();
    let indexed_subjects = active_oidc_subjects(&state_large, now_ms);
    let indexed_dur = t_indexed.elapsed();

    let t_quadratic = Instant::now();
    let reference_subjects = reference_active_oidc_subjects(&state_large, now_ms);
    let quadratic_dur = t_quadratic.elapsed();

    assert_eq!(indexed_subjects, reference_subjects);
    assert_eq!(indexed_subjects.len(), 5_000);
    assert!(
        indexed_dur * 5 < quadratic_dur,
        "expected O(U + C) indexed seat counting ({indexed_dur:?}) to be at least 5x faster than O(C * U) scan ({quadratic_dur:?})"
    );
}
