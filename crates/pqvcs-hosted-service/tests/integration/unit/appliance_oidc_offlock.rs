use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, configure_oidc, exchange_oidc_token, export_audit_jsonl,
    generate_es256_signing_key, load_iam_state, sign_es256_jwt, BootstrapOptions, OidcConfig,
    OidcGroupBinding,
};
use pqvcs_hosted_service::license::{
    ApplianceLicensePayload, EnterpriseEntitlement, LicenseTier, SignedApplianceLicense,
};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use serde_json::{json, Value};

use super::appliance::random_bytes;

fn setup_appliance(prefix: &str) -> (PathBuf, Vec<u8>, u64) {
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(random_bytes::<8>())));
    bootstrap_appliance(&BootstrapOptions {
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
    let idp_key = generate_es256_signing_key().expect("es256 key");
    let (_, jwk) = sign_es256_jwt(
        &idp_key,
        "idp-key-1",
        &json!({
            "iss": "https://idp.example.com",
            "aud": "ordinality-appliance",
            "sub": "probe@example.com",
            "iat": now_secs.saturating_sub(10),
            "exp": now_secs + 600,
        }),
    )
    .expect("sign probe jwt");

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
            grants: vec!["enrolled-reader".to_owned(), "evidence-writer".to_owned()],
            repository_ids: Vec::new(),
        }],
    };
    configure_oidc(&dir, oidc_cfg, now_secs * 1000).expect("configure_oidc");
    (dir, idp_key, now_secs * 1000)
}

fn sign_user_jwt(idp_key: &[u8], sub: &str, now_secs: u64) -> String {
    let claims = json!({
        "iss": "https://idp.example.com",
        "aud": "ordinality-appliance",
        "sub": sub,
        "email": sub,
        "groups": ["engineering"],
        "iat": now_secs.saturating_sub(10),
        "exp": now_secs + 600,
    });
    sign_es256_jwt(idp_key, "idp-key-1", &claims)
        .expect("sign jwt")
        .0
}

fn list_user_secret_files(appliance_dir: &Path) -> Vec<String> {
    let secrets_dir = appliance_dir.join("secrets").join("users");
    let Ok(entries) = fs::read_dir(&secrets_dir) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| name.ends_with(".secret"))
        .collect()
}

fn wait_for_secret_file_count(appliance_dir: &Path, expected: usize) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let files = list_user_secret_files(appliance_dir);
        if files.len() >= expected {
            return files;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {expected} pre-written secret files while .iam-state.lock was held (found {files:?})"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

fn verify_audit_chain_intact(appliance_dir: &Path) -> Vec<Value> {
    let jsonl = export_audit_jsonl(appliance_dir, None).expect("export SIEM JSONL");
    let records: Vec<Value> = jsonl
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSONL"))
        .collect();
    let mut expected_prev = hex::encode([0u8; 48]);
    for rec in &records {
        assert_eq!(rec["prev_digest"].as_str(), Some(expected_prev.as_str()));
        expected_prev = rec["event_digest"]
            .as_str()
            .expect("event_digest")
            .to_owned();
    }
    records
}

#[test]
fn oidc_locked_denials_clean_up_prewritten_secrets_and_do_not_mutate_service_config() {
    let (dir, idp_key, now_ms) = setup_appliance("pqvcs-oidc-offlock-deny");
    let now_secs = now_ms / 1000;

    // 1. Seed an active SCIM user so Phase 2 (unlocked) passes and writes a pre-minted secret.
    let state_path = dir.join("iam-state.json");
    let mut state_val: Value =
        serde_json::from_slice(&fs::read(&state_path).expect("read state")).expect("json");
    state_val["scim_users"] = json!([{
        "id": "scim-alice",
        "external_id": "ext-alice",
        "user_name": "alice@example.com",
        "display_name": "Alice",
        "email": "alice@example.com",
        "active": true,
        "created_at_ms": now_ms,
        "updated_at_ms": now_ms,
    }]);
    fs::write(&state_path, serde_json::to_vec(&state_val).expect("ser")).expect("write state");

    let alice_jwt = sign_user_jwt(&idp_key, "alice@example.com", now_secs);

    // Hold `.iam-state.lock` to simulate an external SCIM deactivation between pre-signing and commit.
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(dir.join(".iam-state.lock"))
        .expect("open lock");
    lock_file.lock().expect("lock .iam-state.lock");

    let dir_worker = dir.clone();
    let jwt_worker = alice_jwt.clone();
    let worker = thread::spawn(move || exchange_oidc_token(&dir_worker, &jwt_worker, None, now_ms));

    // Prove signing + secret write executed outside `.iam-state.lock`.
    let prewritten = wait_for_secret_file_count(&dir, 1);
    assert_eq!(prewritten.len(), 1);

    // Deactivate Alice on disk while still holding `.iam-state.lock`, then release the lock.
    state_val["scim_users"][0]["active"] = json!(false);
    fs::write(&state_path, serde_json::to_vec(&state_val).expect("ser")).expect("deactivate");
    drop(lock_file);

    let scim_err = worker
        .join()
        .expect("worker thread")
        .expect_err("deactivated SCIM user must be denied inside lock");
    assert_eq!(
        scim_err,
        "host-deny-scope: user is deactivated in SCIM directory"
    );
    assert!(
        list_user_secret_files(&dir).is_empty(),
        "SCIM denial must leave zero orphaned secrets/users/*.secret files"
    );
    let svc_cfg: Value =
        serde_json::from_slice(&fs::read(dir.join("service-config.json")).expect("read svc"))
            .expect("svc json");
    assert!(
        !svc_cfg["tls"]["peers"]
            .as_array()
            .expect("peers")
            .iter()
            .any(|p| p["identity"]
                .as_str()
                .is_some_and(|id| id.contains("alice"))),
        "SCIM denial must not add peer to service-config.json"
    );
    assert!(
        load_iam_state(&dir)
            .expect("load iam")
            .issued_credentials
            .is_empty(),
        "SCIM denial must not add credential to iam-state.json"
    );

    // 2. Test max_seats exhaustion occurring between pre-signing and locked commit.
    let iam_state = load_iam_state(&dir).expect("load iam");
    let team_id: [u8; 16] = hex::decode(&iam_state.team_id_hex)
        .expect("team_id")
        .try_into()
        .expect("16 bytes");
    let issuer = KeyPair::generate_exportable(Profile::Strict)
        .expect("ml-dsa-87")
        .0;
    let pub_bytes = PublicKeyFile {
        key: issuer.public().clone(),
    }
    .encode()
    .expect("encode issuer pub");
    fs::write(dir.join("keys").join("license-issuer.pub"), pub_bytes).expect("write issuer pub");
    let payload = ApplianceLicensePayload {
        tenant_id: team_id,
        tier: LicenseTier::Enterprise,
        max_seats: 1,
        max_repos: 10,
        issued_at_ms: now_ms.saturating_sub(60_000),
        expires_at_ms: now_ms + 86_400_000,
        grace_window_ms: 86_400_000,
        entitlements: EnterpriseEntitlement::all_set(),
        extra_quotas: BTreeMap::new(),
    };
    let signed = SignedApplianceLicense::sign(payload, &issuer).expect("sign license");
    fs::write(
        dir.join("license.txt"),
        signed.encode_text().expect("encode license"),
    )
    .expect("write license");

    let bob_jwt = sign_user_jwt(&idp_key, "bob@example.com", now_secs);
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(dir.join(".iam-state.lock"))
        .expect("open lock");
    lock_file.lock().expect("lock .iam-state.lock");

    let dir_worker = dir.clone();
    let worker = thread::spawn(move || exchange_oidc_token(&dir_worker, &bob_jwt, None, now_ms));

    let prewritten_bob = wait_for_secret_file_count(&dir, 1);
    assert_eq!(prewritten_bob.len(), 1);

    // Fill the single seat on disk before Bob enters the lock.
    let mut state_val: Value =
        serde_json::from_slice(&fs::read(&state_path).expect("read state")).expect("json");
    state_val["issued_credentials"] = json!([{
        "subject": "carol@example.com",
        "email": "carol@example.com",
        "peer_identity": "oidc-carol-99.appliance.ordinality.local",
        "leaf_digest_hex": format!("{:096x}", 99u64),
        "secret_file": "secrets/users/carol-existing.secret",
        "grants": ["enrolled-reader"],
        "repository_ids": [],
        "issued_at_ms": now_ms,
        "expires_at_ms": now_ms + 1_800_000,
        "revoked": false,
        "revoked_at_ms": null,
    }]);
    fs::write(&state_path, serde_json::to_vec(&state_val).expect("ser")).expect("fill seat");
    drop(lock_file);

    let seat_err = worker
        .join()
        .expect("bob worker")
        .expect_err("max_seats exhaustion must be denied inside lock");
    assert!(
        seat_err.contains("ERR_LICENSE_QUOTA_EXCEEDED"),
        "expected ERR_LICENSE_QUOTA_EXCEEDED, got: {seat_err}"
    );
    assert!(
        list_user_secret_files(&dir).is_empty(),
        "max_seats denial must leave zero orphaned secrets/users/*.secret files"
    );
    let svc_cfg: Value =
        serde_json::from_slice(&fs::read(dir.join("service-config.json")).expect("read svc"))
            .expect("svc json");
    assert!(
        !svc_cfg["tls"]["peers"]
            .as_array()
            .expect("peers")
            .iter()
            .any(|p| p["identity"].as_str().is_some_and(|id| id.contains("bob"))),
        "max_seats denial must not add peer to service-config.json"
    );

    let records = verify_audit_chain_intact(&dir);
    assert!(records
        .iter()
        .any(|r| r["outcome"].as_str() == Some("host-deny-scope")));
    assert!(records
        .iter()
        .any(|r| r["outcome"].as_str() == Some("host-deny-license")));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn oidc_cross_process_serial_collision_recovers_resigns_and_deletes_unused_secret() {
    let (dir, idp_key, now_ms) = setup_appliance("pqvcs-oidc-serial-collision");
    let now_secs = now_ms / 1000;
    let initial_serial = load_iam_state(&dir).expect("load iam").next_cert_serial;
    let external_next_serial = initial_serial + 5;

    let jwt = sign_user_jwt(&idp_key, "dev-collision@example.com", now_secs);

    // Hold `.iam-state.lock` while the worker reserves `initial_serial` and pre-signs off-lock.
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(dir.join(".iam-state.lock"))
        .expect("open lock");
    lock_file.lock().expect("lock .iam-state.lock");

    let dir_worker = dir.clone();
    let jwt_worker = jwt.clone();
    let worker = thread::spawn(move || exchange_oidc_token(&dir_worker, &jwt_worker, None, now_ms));

    // Wait until the worker has pre-signed and written its candidate secret file off-lock.
    let prewritten = wait_for_secret_file_count(&dir, 1);
    assert_eq!(prewritten.len(), 1);
    let unused_secret_name = prewritten[0].clone();

    // Simulate an external process advancing `next_cert_serial` on disk before commit.
    let state_path = dir.join("iam-state.json");
    let mut state_val: Value =
        serde_json::from_slice(&fs::read(&state_path).expect("read state")).expect("json");
    state_val["next_cert_serial"] = json!(external_next_serial);
    fs::write(&state_path, serde_json::to_vec(&state_val).expect("ser")).expect("write state");
    drop(lock_file);

    let res = worker
        .join()
        .expect("worker thread")
        .expect("login should recover from cross-process serial collision");

    // Must have re-signed with `external_next_serial`, not `initial_serial`.
    let expected_suffix = format!("-{external_next_serial}.appliance.ordinality.local");
    assert!(
        res.peer_identity.ends_with(&expected_suffix),
        "expected re-signed peer_identity ending in {expected_suffix}, got {}",
        res.peer_identity
    );

    // Unused pre-written secret file must be deleted; only the replacement secret remains.
    let remaining_secrets = list_user_secret_files(&dir);
    let expected_secret_name = format!("{}.secret", &res.leaf_digest_hex[..16]);
    assert_eq!(
        remaining_secrets,
        vec![expected_secret_name.clone()],
        "expected only replacement secret {expected_secret_name}, old unused secret was {unused_secret_name}"
    );
    assert_ne!(
        expected_secret_name, unused_secret_name,
        "re-signed cert must produce a distinct content-addressed secret filename"
    );

    // Final iam-state.json must have advanced next_cert_serial to external_next_serial + 1.
    let after_state = load_iam_state(&dir).expect("load iam after collision");
    assert_eq!(after_state.next_cert_serial, external_next_serial + 1);
    assert_eq!(after_state.issued_credentials.len(), 1);
    assert_eq!(
        after_state.issued_credentials[0].peer_identity,
        res.peer_identity
    );

    // service-config.json must reference only the replacement peer and its existing secret file.
    let svc_cfg: Value =
        serde_json::from_slice(&fs::read(dir.join("service-config.json")).expect("read svc"))
            .expect("svc json");
    let matching_peers: Vec<&Value> = svc_cfg["tls"]["peers"]
        .as_array()
        .expect("peers")
        .iter()
        .filter(|p| {
            p["identity"]
                .as_str()
                .is_some_and(|id| id.starts_with("oidc-"))
        })
        .collect();
    assert_eq!(matching_peers.len(), 1);
    assert_eq!(
        matching_peers[0]["identity"].as_str(),
        Some(res.peer_identity.as_str())
    );
    assert_eq!(
        matching_peers[0]["secretFile"].as_str(),
        Some(format!("secrets/users/{expected_secret_name}").as_str())
    );

    // Subsequent login must use the updated atomic counter (`external_next_serial + 1`) cleanly.
    let follow_up = exchange_oidc_token(&dir, &jwt, None, now_ms + 1_000).expect("follow-up login");
    let follow_up_suffix = format!("-{}.appliance.ordinality.local", external_next_serial + 1);
    assert!(
        follow_up.peer_identity.ends_with(&follow_up_suffix),
        "expected follow-up peer_identity ending in {follow_up_suffix}, got {}",
        follow_up.peer_identity
    );
    assert_eq!(
        load_iam_state(&dir).expect("load iam").next_cert_serial,
        external_next_serial + 2
    );

    verify_audit_chain_intact(&dir);
    let _ = fs::remove_dir_all(&dir);
}
