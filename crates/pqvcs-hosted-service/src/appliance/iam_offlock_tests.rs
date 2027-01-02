use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use super::bootstrap::bootstrap_appliance;
use super::iam::{
    configure_oidc, exchange_oidc_token, load_iam_state, load_service_config_json, save_iam_state,
    save_service_config_json,
};
use super::iam_cache::{
    ca_load_count_for, iam_state_parse_count_for, needs_serial_resign, read_lock_hold_stats,
    reserve_candidate_serial, reset_lock_hold_stats, service_config_parse_count_for,
};
use super::oidc::{generate_es256_signing_key, sign_es256_jwt, OidcConfig, OidcGroupBinding};
use super::{random_bytes, BootstrapOptions};

fn temp_appliance_dir(prefix: &str) -> PathBuf {
    let suffix = hex::encode(random_bytes::<8>().expect("rng"));
    std::env::temp_dir().join(format!("{prefix}-{suffix}"))
}

#[test]
fn iam_state_service_config_and_ca_caches_hit_on_steady_state_and_reload_on_external_write() {
    let dir = temp_appliance_dir("pqvcs-iam-state-cache");
    bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let now_ms = now_secs * 1000;

    let idp_key = generate_es256_signing_key().expect("es256 key");
    let claims = json!({
        "iss": "https://idp.example.com",
        "aud": "ordinality-appliance",
        "sub": "cache-user@example.com",
        "email": "cache-user@example.com",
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

    // Prime caches with one login.
    exchange_oidc_token(&dir, &jwt, None, now_ms).expect("first login");
    let iam_parses_after_first = iam_state_parse_count_for(&dir);
    let svc_parses_after_first = service_config_parse_count_for(&dir);
    let ca_loads_after_first = ca_load_count_for(&dir);
    assert_eq!(
        ca_loads_after_first, 1,
        "CA should load once on first login"
    );

    // Subsequent steady-state logins must hit the in-memory caches without reparsing JSON or CA.
    for step in 1..=5u64 {
        exchange_oidc_token(&dir, &jwt, None, now_ms + step * 1_000).expect("steady-state login");
    }
    assert_eq!(
        iam_state_parse_count_for(&dir),
        iam_parses_after_first,
        "steady-state logins must hit iam-state.json cache"
    );
    assert_eq!(
        service_config_parse_count_for(&dir),
        svc_parses_after_first,
        "steady-state logins must hit service-config.json cache"
    );
    assert_eq!(
        ca_load_count_for(&dir),
        ca_loads_after_first,
        "steady-state logins must hit ApplianceCa cache"
    );

    // Compact JSON check: saved iam-state.json and service-config.json have no pretty newlines.
    let raw_iam = fs::read_to_string(dir.join("iam-state.json")).expect("read iam-state.json");
    let raw_svc =
        fs::read_to_string(dir.join("service-config.json")).expect("read service-config.json");
    assert!(
        !raw_iam.contains('\n'),
        "iam-state.json must be compact JSON"
    );
    assert!(
        !raw_svc.contains('\n'),
        "service-config.json must be compact JSON"
    );

    // External modification to iam-state.json (same-path fs::write within racy mtime window)
    // must be detected immediately and trigger a reload.
    let mut iam_val: Value = serde_json::from_str(&raw_iam).expect("parse iam");
    let bumped_serial = iam_val["next_cert_serial"].as_u64().expect("serial") + 7;
    iam_val["next_cert_serial"] = json!(bumped_serial);
    fs::write(
        dir.join("iam-state.json"),
        serde_json::to_vec(&iam_val).expect("ser"),
    )
    .expect("external write iam-state.json");

    let reloaded_iam = load_iam_state(&dir).expect("reload iam-state.json");
    assert_eq!(reloaded_iam.next_cert_serial, bumped_serial);
    assert_eq!(
        iam_state_parse_count_for(&dir),
        iam_parses_after_first + 1,
        "external iam-state.json write must trigger immediate reload"
    );

    // External modification to service-config.json must also trigger immediate reload.
    let mut svc_val: Value = serde_json::from_str(&raw_svc).expect("parse svc");
    svc_val["externalTestMarker"] = json!("updated-by-other-process");
    fs::write(
        dir.join("service-config.json"),
        serde_json::to_vec(&svc_val).expect("ser"),
    )
    .expect("external write service-config.json");

    let reloaded_svc = load_service_config_json(&dir).expect("reload service-config.json");
    assert_eq!(
        reloaded_svc["externalTestMarker"].as_str(),
        Some("updated-by-other-process")
    );
    assert_eq!(
        service_config_parse_count_for(&dir),
        svc_parses_after_first + 1,
        "external service-config.json write must trigger immediate reload"
    );

    // Saving through save_iam_state / save_service_config_json updates the cache cleanly.
    save_iam_state(&dir, &reloaded_iam).expect("save_iam_state");
    save_service_config_json(&dir, &reloaded_svc).expect("save_service_config_json");
    let _ = load_iam_state(&dir).expect("cached iam after save");
    let _ = load_service_config_json(&dir).expect("cached svc after save");
    assert_eq!(iam_state_parse_count_for(&dir), iam_parses_after_first + 1);
    assert_eq!(
        service_config_parse_count_for(&dir),
        svc_parses_after_first + 1
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn oidc_8_worker_64_login_concurrency_benchmark_seeded_200_users() {
    const WORKERS: usize = 8;
    const TOTAL_LOGINS: usize = 64;
    const SEEDED_USERS: usize = 200;

    let dir = temp_appliance_dir("pqvcs-oidc-bench-8x64");
    bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let now_ms = now_secs * 1000;
    let future_ms = now_ms + 3_600_000;

    let idp_key = generate_es256_signing_key().expect("es256 key");
    let mut jwts = Vec::with_capacity(TOTAL_LOGINS);
    let mut jwk_opt = None;
    for i in 0..TOTAL_LOGINS {
        let user_idx = i % SEEDED_USERS;
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": "ordinality-appliance",
            "sub": format!("bench-user-{user_idx:04}@example.com"),
            "email": format!("bench-user-{user_idx:04}@example.com"),
            "groups": ["engineering"],
            "iat": now_secs.saturating_sub(10),
            "exp": now_secs + 600,
        });
        let (jwt, jwk) = sign_es256_jwt(&idp_key, "idp-key-1", &claims).expect("sign jwt");
        jwk_opt = Some(jwk);
        jwts.push(jwt);
    }

    let oidc_cfg = OidcConfig {
        issuer: "https://idp.example.com".to_owned(),
        audience: "ordinality-appliance".to_owned(),
        groups_claim: "groups".to_owned(),
        cert_ttl_secs: 1800,
        jwks: vec![jwk_opt.expect("jwk")],
        jwks_uri: None,
        jwks_refresh_secs: 300,
        jwks_ca_cert_file: None,
        group_bindings: vec![OidcGroupBinding {
            group: "engineering".to_owned(),
            grants: vec!["enrolled-reader".to_owned(), "evidence-writer".to_owned()],
            repository_ids: Vec::new(),
        }],
    };
    configure_oidc(&dir, oidc_cfg, now_ms).expect("configure_oidc");

    // Seed 200 active SCIM users and 200 active issued credentials + service-config peers.
    let state_path = dir.join("iam-state.json");
    let mut state_val: Value =
        serde_json::from_slice(&fs::read(&state_path).expect("read iam-state")).expect("json");
    let scim_users: Vec<Value> = (0..SEEDED_USERS)
        .map(|i| {
            json!({
                "id": format!("usr-bench-{i:04}"),
                "external_id": format!("ext-bench-{i:04}"),
                "user_name": format!("bench-user-{i:04}@example.com"),
                "display_name": format!("Bench User {i:04}"),
                "email": format!("bench-user-{i:04}@example.com"),
                "active": true,
                "created_at_ms": now_ms,
                "updated_at_ms": now_ms,
            })
        })
        .collect();
    let creds: Vec<Value> = (0..SEEDED_USERS)
        .map(|i| {
            json!({
                "subject": format!("bench-user-{i:04}@example.com"),
                "email": format!("bench-user-{i:04}@example.com"),
                "peer_identity": format!("oidc-bench-{i:04}.appliance.ordinality.local"),
                "leaf_digest_hex": format!("{:096x}", i + 1),
                "secret_file": format!("secrets/users/seed-{i:04}.secret"),
                "grants": ["enrolled-reader", "evidence-writer"],
                "repository_ids": [],
                "issued_at_ms": now_ms,
                "expires_at_ms": future_ms,
                "revoked": false,
                "revoked_at_ms": null,
            })
        })
        .collect();
    let obj = state_val.as_object_mut().expect("state object");
    obj.insert("scim_users".to_owned(), Value::Array(scim_users));
    obj.insert("issued_credentials".to_owned(), Value::Array(creds));
    fs::write(&state_path, serde_json::to_vec(&state_val).expect("ser")).expect("write state");

    let svc_path = dir.join("service-config.json");
    let mut svc_val: Value =
        serde_json::from_slice(&fs::read(&svc_path).expect("read svc")).expect("json");
    if let Some(peers) = svc_val
        .get_mut("tls")
        .and_then(|t| t.get_mut("peers"))
        .and_then(Value::as_array_mut)
    {
        for i in 0..SEEDED_USERS {
            peers.push(json!({
                "identity": format!("oidc-bench-{i:04}.appliance.ordinality.local"),
                "role": "client",
                "secretFile": format!("secrets/users/seed-{i:04}.secret"),
                "leafDigestsHex": [format!("{:096x}", i + 1)],
                "scopes": [],
            }));
        }
    }
    fs::write(&svc_path, serde_json::to_vec(&svc_val).expect("ser")).expect("write svc");

    // Warm up license verification once before timing the burst.
    let initial_serial = load_iam_state(&dir)
        .expect("load iam state")
        .next_cert_serial;
    reset_lock_hold_stats(&dir);

    let per_worker = TOTAL_LOGINS / WORKERS;
    let barrier = Arc::new(Barrier::new(WORKERS));
    let dir_arc = Arc::new(dir.clone());
    let jwts_arc = Arc::new(jwts);

    let wall_start = Instant::now();
    let handles: Vec<_> = (0..WORKERS)
        .map(|w| {
            let b = Arc::clone(&barrier);
            let d = Arc::clone(&dir_arc);
            let tokens = Arc::clone(&jwts_arc);
            thread::spawn(move || {
                b.wait();
                let mut issued = Vec::with_capacity(per_worker);
                for k in 0..per_worker {
                    let idx = w * per_worker + k;
                    let res = exchange_oidc_token(&d, &tokens[idx], None, now_ms)
                        .expect("benchmark OIDC login should succeed");
                    issued.push((res.peer_identity, res.leaf_digest_hex));
                }
                issued
            })
        })
        .collect();

    let mut identities = BTreeSet::new();
    let mut leaves = BTreeSet::new();
    for h in handles {
        for (id, leaf) in h.join().expect("worker") {
            assert!(identities.insert(id), "duplicate peer_identity");
            assert!(leaves.insert(leaf), "duplicate leaf_digest_hex");
        }
    }
    let wall_elapsed = wall_start.elapsed();
    let (lock_count, lock_total_ns) = read_lock_hold_stats(&dir);
    let avg_lock_ms = if lock_count > 0 {
        (lock_total_ns as f64) / (lock_count as f64) / 1_000_000.0
    } else {
        0.0
    };
    let logins_per_sec = (TOTAL_LOGINS as f64) / wall_elapsed.as_secs_f64();

    eprintln!(
        "[OIDC-BENCH] workers={WORKERS} logins={TOTAL_LOGINS} wall_ms={:.2} logins_per_sec={:.1} lock_acquisitions={lock_count} avg_lock_hold_ms={:.3}",
        wall_elapsed.as_secs_f64() * 1000.0,
        logins_per_sec,
        avg_lock_ms,
    );

    assert_eq!(identities.len(), TOTAL_LOGINS);
    assert_eq!(leaves.len(), TOTAL_LOGINS);
    let final_state = load_iam_state(&dir).expect("load final state");
    assert_eq!(
        final_state.next_cert_serial,
        initial_serial + TOTAL_LOGINS as u64
    );
    assert_eq!(
        final_state.issued_credentials.len(),
        SEEDED_USERS + TOTAL_LOGINS
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn needs_serial_resign_catches_dropped_lower_serials_at_seat_quota_boundary_and_keeps_headroom_offlock(
) {
    let dir = temp_appliance_dir("pqvcs-serial-resign-gap");
    fs::create_dir_all(&dir).expect("create temp appliance dir");

    let r100 = reserve_candidate_serial(&dir, 100);
    let r101 = reserve_candidate_serial(&dir, 100);
    let r102 = reserve_candidate_serial(&dir, 100);
    assert_eq!(r100.serial(), 100);
    assert_eq!(r101.serial(), 101);
    assert_eq!(r102.serial(), 102);

    // Lower-serial reservations are dropped without committing (e.g., denied or aborted).
    drop(r100);
    drop(r101);

    // With state_next_serial = 100, active_seats = 0, max_seats = 2, remaining_seats = 2,
    // committing candidate_serial = 102 would skip past 100 + 2 and advance next_cert_serial to 103.
    assert!(
        needs_serial_resign(&dir, r102.serial(), 100, false, 0, 2),
        "candidate serial 102 must resign when remaining_seats is 2 from state_next_serial 100"
    );

    // With ample seat headroom (max_seats = 10, active_seats = 0, in_flight.len() == 1 <= 10),
    // steady-state concurrent logins stay on the off-lock fast path without resigning.
    assert!(
        !needs_serial_resign(&dir, r102.serial(), 100, false, 0, 10),
        "candidate serial 102 should stay off-lock when max_seats has ample headroom"
    );

    drop(r102);
    let _ = fs::remove_dir_all(&dir);
}
