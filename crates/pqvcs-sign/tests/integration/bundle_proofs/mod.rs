//! Regression tests for embedded RFC 3161 timestamps, DSSE transparency log
//! proofs, and OIDC witnessed-time window enforcement in `.pqbundle` verifiers.

mod helpers;

use std::fs;

use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::json::JsonValue;

use helpers::{
    b64_std, b64_std_decode, build_rfc3161_resp, build_tlog_proof, keygen, now_secs, parse_json,
    run_attest_oidc, run_cli, sign_es256_jwt, temp_dir, TestP256Key,
};

#[test]
fn verify_bundle_enforces_embedded_rfc3161_timestamp_and_oidc_window() {
    let dir = temp_dir("bundle-rfc3161");
    let (key_path, key_id) = keygen(&dir, "ci.key");
    let artifact = dir.join("release.bin");
    fs::write(&artifact, b"timestamped bundle artifact").unwrap();

    assert!(run_cli(&[
        "sign",
        "--key-file",
        key_path.to_str().unwrap(),
        "--bundle",
        artifact.to_str().unwrap(),
    ])
    .status
    .success());
    let base_path = dir.join("release.bin.pqbundle");
    let base_text = fs::read_to_string(&base_path).unwrap();
    let sig_b64 = parse_json(&base_text)
        .unwrap()
        .as_object()
        .unwrap()
        .get("signature_b64")
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_owned();
    let sig_bytes = b64_std_decode(&sig_b64);

    let (tsa_key, untrusted_tsa) = (TestP256Key::generate(), TestP256Key::generate());
    let (tsa_pem, untrusted_pem) = (dir.join("tsa.pem"), dir.join("untrusted.pem"));
    fs::write(&tsa_pem, tsa_key.self_signed_pem("tsa.example")).unwrap();
    fs::write(
        &untrusted_pem,
        untrusted_tsa.self_signed_pem("rogue.example"),
    )
    .unwrap();

    // Non-OIDC bundle without embedded timestamp fails closed when --tsa-cert is passed.
    let no_ts = run_cli(&[
        "verify",
        "--bundle",
        base_path.to_str().unwrap(),
        "--key",
        &key_id,
        "--tsa-cert",
        tsa_pem.to_str().unwrap(),
        "--offline",
        artifact.to_str().unwrap(),
    ]);
    assert!(!no_ts.status.success());
    assert!(String::from_utf8_lossy(&no_ts.stderr).contains("no embedded RFC 3161"));

    // Valid embedded timestamp passes with trusted --tsa-cert and fails with untrusted cert.
    let now = now_secs();
    let good_tsr = build_rfc3161_resp(&tsa_key, &sig_bytes, now);
    let good_bundle = dir.join("good-ts.pqbundle");
    fs::write(
        &good_bundle,
        base_text.replacen(
            r#""verification_material":{}"#,
            &format!(
                r#""verification_material":{{"rfc3161_timestamp_b64":"{}"}}"#,
                b64_std(&good_tsr)
            ),
            1,
        ),
    )
    .unwrap();
    assert!(run_cli(&[
        "verify",
        "--bundle",
        good_bundle.to_str().unwrap(),
        "--key",
        &key_id,
        "--tsa-cert",
        tsa_pem.to_str().unwrap(),
        "--offline",
        artifact.to_str().unwrap(),
    ])
    .status
    .success());
    assert!(!run_cli(&[
        "verify",
        "--bundle",
        good_bundle.to_str().unwrap(),
        "--key",
        &key_id,
        "--tsa-cert",
        untrusted_pem.to_str().unwrap(),
        "--offline",
        artifact.to_str().unwrap(),
    ])
    .status
    .success());

    // Malformed DER and wrong imprint fail even without --tsa-cert.
    for (label, der) in [
        ("malformed", b"not-valid-der".to_vec()),
        (
            "wrong-imprint",
            build_rfc3161_resp(&tsa_key, b"other-bytes", now),
        ),
    ] {
        let p = dir.join(format!("{label}.pqbundle"));
        fs::write(
            &p,
            base_text.replacen(
                r#""verification_material":{}"#,
                &format!(
                    r#""verification_material":{{"rfc3161_timestamp_b64":"{}"}}"#,
                    b64_std(&der)
                ),
                1,
            ),
        )
        .unwrap();
        assert!(
            !run_cli(&[
                "verify",
                "--bundle",
                p.to_str().unwrap(),
                "--key",
                &key_id,
                "--offline",
                artifact.to_str().unwrap(),
            ])
            .status
            .success(),
            "{label} must fail without --tsa-cert"
        );
    }

    // OIDC mode rejects out-of-window embedded bundle RFC 3161 timestamp.
    let oidc_key = TestP256Key::generate();
    let jwks_path = dir.join("jwks.json");
    fs::write(
        &jwks_path,
        format!(r#"{{"keys":[{}]}}"#, oidc_key.jwk("k1")),
    )
    .unwrap();
    let jwt = sign_es256_jwt(
        &oidc_key,
        "k1",
        "https://token.actions.githubusercontent.com",
        "Ordinality-Labs/demo",
        &key_id,
        now.saturating_sub(60),
        now + 600,
    );
    let oidc_tsr = dir.join("oidc.tsr");
    fs::write(&oidc_tsr, build_rfc3161_resp(&tsa_key, jwt.as_bytes(), now)).unwrap();
    let oidc_att_path = dir.join("oidc.json");
    run_attest_oidc(&key_path, &jwt, Some(&oidc_tsr), &oidc_att_path);
    let oidc_att = fs::read_to_string(&oidc_att_path).unwrap();

    let late_bundle = dir.join("oidc-late-ts.pqbundle");
    fs::write(
        &late_bundle,
        base_text.replacen(
            r#""verification_material":{}"#,
            &format!(
                r#""verification_material":{{"oidc_attestation":{},"rfc3161_timestamp_b64":"{}"}}"#,
                oidc_att.trim(),
                b64_std(&build_rfc3161_resp(&tsa_key, &sig_bytes, now + 3600))
            ),
            1,
        ),
    )
    .unwrap();
    let late_out = run_cli(&[
        "verify",
        "--bundle",
        late_bundle.to_str().unwrap(),
        "--offline",
        "--oidc-repo",
        "Ordinality-Labs/demo",
        "--oidc-jwks",
        jwks_path.to_str().unwrap(),
        "--tsa-cert",
        tsa_pem.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(!late_out.status.success());
    assert!(String::from_utf8_lossy(&late_out.stderr).contains("bundle RFC 3161 timestamp"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_attestation_enforces_embedded_tlog_rfc3161_and_oidc_window() {
    let dir = temp_dir("dsse-proofs");
    let (key_path, key_id) = keygen(&dir, "ci.key");
    let artifact = dir.join("app.tar.gz");
    fs::write(&artifact, b"dsse embedded proofs artifact").unwrap();

    let base_path = dir.join("app.intoto.pqbundle");
    assert!(run_cli(&[
        "attest",
        "--key-file",
        key_path.to_str().unwrap(),
        "--out",
        base_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ])
    .status
    .success());
    let base_text = fs::read_to_string(&base_path).unwrap();
    let payload_b64 = parse_json(&base_text)
        .unwrap()
        .as_object()
        .unwrap()
        .get("dsse_envelope")
        .and_then(JsonValue::as_object)
        .unwrap()
        .get("payload")
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_owned();
    let payload_bytes = b64_std_decode(&payload_b64);
    let stmt_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &payload_bytes).to_string();

    let log_pair = KeyPair::generate(Profile::Default).unwrap();
    let log_key_id = hex::encode(log_pair.key_id().as_bytes());
    let other_log_key_id = hex::encode(
        KeyPair::generate(Profile::Default)
            .unwrap()
            .key_id()
            .as_bytes(),
    );
    let tsa_key = TestP256Key::generate();
    let tsa_pem = dir.join("tsa.pem");
    fs::write(&tsa_pem, tsa_key.self_signed_pem("tsa.example")).unwrap();

    // Missing embedded tlog_proof fails when --tlog-key is pinned.
    let missing_tlog = run_cli(&[
        "verify-attestation",
        "--bundle",
        base_path.to_str().unwrap(),
        "--key",
        &key_id,
        "--tlog-key",
        &log_key_id,
        "--offline",
        artifact.to_str().unwrap(),
    ]);
    assert!(!missing_tlog.status.success());
    assert!(String::from_utf8_lossy(&missing_tlog.stderr).contains("no embedded tlog proof"));

    // Non-OIDC DSSE bundle without embedded timestamp fails closed when --tsa-cert is passed.
    let missing_ts = run_cli(&[
        "verify-attestation",
        "--bundle",
        base_path.to_str().unwrap(),
        "--key",
        &key_id,
        "--tsa-cert",
        tsa_pem.to_str().unwrap(),
        "--offline",
        artifact.to_str().unwrap(),
    ]);
    assert!(!missing_ts.status.success());
    assert!(String::from_utf8_lossy(&missing_ts.stderr).contains("no embedded RFC 3161"));

    // Valid embedded tlog_proof + RFC 3161 pass with pinned --tlog-key, --tlog-root, and --tsa-cert.
    let now = now_secs();
    let (good_tlog, root_hex) = build_tlog_proof(&log_pair, &payload_bytes, &stmt_id, now * 1000);
    let good_tsr = build_rfc3161_resp(&tsa_key, &payload_bytes, now);
    let good_bundle = dir.join("good-dsse.pqbundle");
    fs::write(
        &good_bundle,
        base_text.replacen(
            r#""verification_material":{}"#,
            &format!(
                r#""verification_material":{{"tlog_proof":{},"rfc3161_timestamp_b64":"{}"}}"#,
                good_tlog.trim(),
                b64_std(&good_tsr)
            ),
            1,
        ),
    )
    .unwrap();
    let ok = run_cli(&[
        "verify-attestation",
        "--bundle",
        good_bundle.to_str().unwrap(),
        "--key",
        &key_id,
        "--tlog-key",
        &log_key_id,
        "--tlog-root",
        &root_hex,
        "--tsa-cert",
        tsa_pem.to_str().unwrap(),
        "--offline",
        artifact.to_str().unwrap(),
    ]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(!run_cli(&[
        "verify-attestation",
        "--bundle",
        good_bundle.to_str().unwrap(),
        "--key",
        &key_id,
        "--tlog-key",
        &other_log_key_id,
        "--offline",
        artifact.to_str().unwrap(),
    ])
    .status
    .success());

    // Tampered tlog_proof, malformed DER, and wrong-imprint RFC 3161 fail even without pins.
    for (label, vm_str) in [
        (
            "tampered-tlog",
            format!(
                r#""verification_material":{{"tlog_proof":{}}}"#,
                good_tlog.replacen(&stmt_id, "sha384:00", 1).trim()
            ),
        ),
        (
            "malformed-ts",
            format!(
                r#""verification_material":{{"rfc3161_timestamp_b64":"{}"}}"#,
                b64_std(b"not-der")
            ),
        ),
        (
            "wrong-imprint",
            format!(
                r#""verification_material":{{"rfc3161_timestamp_b64":"{}"}}"#,
                b64_std(&build_rfc3161_resp(&tsa_key, b"other-statement", now))
            ),
        ),
    ] {
        let p = dir.join(format!("dsse-{label}.pqbundle"));
        fs::write(
            &p,
            base_text.replacen(r#""verification_material":{}"#, &vm_str, 1),
        )
        .unwrap();
        assert!(
            !run_cli(&[
                "verify-attestation",
                "--bundle",
                p.to_str().unwrap(),
                "--key",
                &key_id,
                "--offline",
                artifact.to_str().unwrap(),
            ])
            .status
            .success(),
            "dsse {label} must fail without pins"
        );
    }

    // OIDC witnessed-time checks in verify-attestation (OIDC token TS, bundle TS, tlog time).
    let oidc_key = TestP256Key::generate();
    let jwks_path = dir.join("jwks.json");
    fs::write(
        &jwks_path,
        format!(r#"{{"keys":[{}]}}"#, oidc_key.jwk("k-dsse")),
    )
    .unwrap();
    let jwt = sign_es256_jwt(
        &oidc_key,
        "k-dsse",
        "https://token.actions.githubusercontent.com",
        "Ordinality-Labs/demo",
        &key_id,
        now.saturating_sub(60),
        now + 600,
    );
    let (good_oidc_tsr, late_oidc_tsr) = (dir.join("good-oidc.tsr"), dir.join("late-oidc.tsr"));
    fs::write(
        &good_oidc_tsr,
        build_rfc3161_resp(&tsa_key, jwt.as_bytes(), now),
    )
    .unwrap();
    fs::write(
        &late_oidc_tsr,
        build_rfc3161_resp(&tsa_key, jwt.as_bytes(), now + 3600),
    )
    .unwrap();
    let (good_att_p, late_att_p) = (dir.join("good-oidc.json"), dir.join("late-oidc.json"));
    run_attest_oidc(&key_path, &jwt, Some(&good_oidc_tsr), &good_att_p);
    run_attest_oidc(&key_path, &jwt, Some(&late_oidc_tsr), &late_att_p);
    let (good_att, late_att) = (
        fs::read_to_string(&good_att_p).unwrap(),
        fs::read_to_string(&late_att_p).unwrap(),
    );
    let (late_tlog, _) = build_tlog_proof(&log_pair, &payload_bytes, &stmt_id, (now + 3600) * 1000);
    let late_tsr = build_rfc3161_resp(&tsa_key, &payload_bytes, now + 3600);

    let all_good = dir.join("dsse-oidc-good.pqbundle");
    fs::write(
        &all_good,
        base_text.replacen(
            r#""verification_material":{}"#,
            &format!(
                r#""verification_material":{{"oidc_attestation":{},"tlog_proof":{},"rfc3161_timestamp_b64":"{}"}}"#,
                good_att.trim(),
                good_tlog.trim(),
                b64_std(&good_tsr)
            ),
            1,
        ),
    )
    .unwrap();
    let ok_oidc = run_cli(&[
        "verify-attestation",
        "--bundle",
        all_good.to_str().unwrap(),
        "--offline",
        "--oidc-repo",
        "Ordinality-Labs/demo",
        "--oidc-jwks",
        jwks_path.to_str().unwrap(),
        "--tlog-key",
        &log_key_id,
        "--tsa-cert",
        tsa_pem.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(
        ok_oidc.status.success(),
        "{}",
        String::from_utf8_lossy(&ok_oidc.stderr)
    );

    for (name, vm_str, needle) in [
        (
            "late-oidc-ts",
            format!(
                r#""verification_material":{{"oidc_attestation":{}}}"#,
                late_att.trim()
            ),
            "RFC 3161 timestamp",
        ),
        (
            "late-bundle-ts",
            format!(
                r#""verification_material":{{"oidc_attestation":{},"rfc3161_timestamp_b64":"{}"}}"#,
                good_att.trim(),
                b64_std(&late_tsr)
            ),
            "bundle RFC 3161 timestamp",
        ),
        (
            "late-tlog",
            format!(
                r#""verification_material":{{"oidc_attestation":{},"tlog_proof":{}}}"#,
                good_att.trim(),
                late_tlog.trim()
            ),
            "transparency log integrated_time",
        ),
    ] {
        let p = dir.join(format!("dsse-{name}.pqbundle"));
        fs::write(
            &p,
            base_text.replacen(r#""verification_material":{}"#, &vm_str, 1),
        )
        .unwrap();
        let out = run_cli(&[
            "verify-attestation",
            "--bundle",
            p.to_str().unwrap(),
            "--offline",
            "--oidc-repo",
            "Ordinality-Labs/demo",
            "--oidc-jwks",
            jwks_path.to_str().unwrap(),
            "--tsa-cert",
            tsa_pem.to_str().unwrap(),
            artifact.to_str().unwrap(),
        ]);
        assert!(!out.status.success(), "window case {name} must fail");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(needle),
            "window case {name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let _ = fs::remove_dir_all(&dir);
}
