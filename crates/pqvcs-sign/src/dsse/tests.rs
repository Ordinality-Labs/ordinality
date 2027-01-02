mod fixtures;

use std::fs;
use std::path::PathBuf;

use pqvcs_kernel::artifact::ArtifactDigest;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::hash::HashAlgorithm;

use self::fixtures::{
    assert_same_dsse_outcome, attach_oidc_rfc3161_timestamp, build_dsse_envelope,
    build_dsse_tlog_proof, build_rfc3161_resp, build_signed_dsse_envelope,
    build_signed_revocation_json, build_tsa_cert_pem, decode_envelope_payload, make_args,
    TestTsaKey,
};
use super::proofs;
use super::verify::verify_attestation_with_parallelism;
use super::{dsse_pae, INTOTO_PAYLOAD_TYPE, INTOTO_STATEMENT_TYPE_V1, SLSA_PROVENANCE_V1_TYPE};
use crate::base64::encode_standard;
use crate::bundle::{render_dsse_bundle_json, BundleVerificationMaterial, PqBundle};
use crate::display::escape;
use crate::json::{parse_json, write_json_object_field, JsonValue, JsonWriter};
use crate::verify::tests::{build_test_oidc_fixture, OIDC_POOL_TEST_LOCK};

#[test]
fn backend_verify_attestation_overlap_matches_serial_and_preserves_error_precedence() {
    let _pool_guard = OIDC_POOL_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-dsse-verify-overlap-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let issuer = "https://token.actions.githubusercontent.com";
    let repo = "Ordinality-Labs/demo";
    let eph = KeyPair::generate(Profile::Default).unwrap();
    let other_key = KeyPair::generate(Profile::Default).unwrap();
    let unrelated_key = KeyPair::generate(Profile::Default).unwrap();
    let tlog_key = KeyPair::generate(Profile::Default).unwrap();
    let tsa_key = TestTsaKey::generate();
    let tsa_cert_path = dir.join("tsa.pem");
    fs::write(&tsa_cert_path, build_tsa_cert_pem(&tsa_key)).unwrap();
    let now_ms = SystemClock.now();
    let now_secs = now_ms / 1000;
    let (jwks_json, att_json) = build_test_oidc_fixture(issuer, repo, &eph, now_ms);
    let jwks_path = dir.join("jwks.json");
    fs::write(&jwks_path, &jwks_json).unwrap();
    let att_val = parse_json(&att_json).unwrap();
    let att_tsa_val = attach_oidc_rfc3161_timestamp(&att_json, &eph, &tsa_key, now_secs);

    let unrelated_rev_json = build_signed_revocation_json(&unrelated_key, now_ms);
    let unrelated_rev_val = parse_json(&unrelated_rev_json).unwrap();
    let unrelated_rev_path = dir.join("unrelated-rev.json");
    fs::write(&unrelated_rev_path, &unrelated_rev_json).unwrap();

    let eph_rev_json = build_signed_revocation_json(&eph, now_ms);
    let eph_rev_val = parse_json(&eph_rev_json).unwrap();
    let eph_rev_path = dir.join("eph-rev.json");
    fs::write(&eph_rev_path, &eph_rev_json).unwrap();

    let bad_rev_path = dir.join("bad-rev.json");
    fs::write(&bad_rev_path, "{broken json").unwrap();
    let bad_json_obj = parse_json(r#"{"schema":"broken"}"#).unwrap();

    let write_dsse_bundle =
        |name: &str, env: JsonValue, vm: BundleVerificationMaterial| -> PathBuf {
            let b = PqBundle::from_dsse(env, vm);
            let p = dir.join(format!("{name}.intoto.pqbundle"));
            fs::write(&p, b.to_json_string()).unwrap();
            p
        };

    // 1. Valid pinned-key and OIDC attestations (SHA-384 and SHA-512), with revocations, tlog, and RFC 3161.
    for (label, alg) in [
        ("sha384", HashAlgorithm::Sha384),
        ("sha512", HashAlgorithm::Sha512),
    ] {
        let data = vec![0x42u8; 64 * 1024];
        let artifact = dir.join(format!("artifact-{label}.bin"));
        fs::write(&artifact, &data).unwrap();
        let env = build_dsse_envelope(&eph, &format!("artifact-{label}.bin"), &data, alg, false);
        let payload = decode_envelope_payload(&env);
        let tlog_val = build_dsse_tlog_proof(&payload, alg, &tlog_key, now_ms + 500);
        let tsr_b64 = encode_standard(&build_rfc3161_resp(&tsa_key, &payload, now_secs, false));

        // Pinned-key + embedded tlog + RFC 3161 + embedded rev + external rev
        let pinned_bundle = write_dsse_bundle(
            &format!("pinned-{label}"),
            env.clone(),
            BundleVerificationMaterial {
                tlog_proof: Some(tlog_val.clone()),
                rfc3161_timestamp_b64: Some(tsr_b64.clone()),
                revocation_manifest: Some(unrelated_rev_val.clone()),
                ..Default::default()
            },
        );
        let mut pinned_args = make_args(
            &artifact,
            &pinned_bundle,
            vec![eph.key_id()],
            None,
            None,
            None,
            Some(&unrelated_rev_path),
        );
        pinned_args.tlog_key = Some(pqvcs_sign_cli_schema::KeyIdArg(
            *tlog_key.key_id().as_bytes(),
        ));
        pinned_args.tsa_cert = Some(tsa_cert_path.clone());
        let seq = verify_attestation_with_parallelism(&pinned_args, 1);
        let par = verify_attestation_with_parallelism(&pinned_args, 4);
        assert!(seq.is_ok(), "{label} pinned seq failed: {seq:?}");
        assert_same_dsse_outcome(seq, par, &format!("dsse-pinned-{label}"));

        // OIDC + embedded tlog + RFC 3161 + embedded rev + external rev
        let oidc_bundle = write_dsse_bundle(
            &format!("oidc-{label}"),
            env,
            BundleVerificationMaterial {
                oidc_attestation: Some(att_tsa_val.clone()),
                tlog_proof: Some(tlog_val),
                rfc3161_timestamp_b64: Some(tsr_b64),
                revocation_manifest: Some(unrelated_rev_val.clone()),
            },
        );
        let mut oidc_args = make_args(
            &artifact,
            &oidc_bundle,
            Vec::new(),
            Some(issuer),
            Some(repo),
            Some(&jwks_path),
            Some(&unrelated_rev_path),
        );
        oidc_args.tlog_key = Some(pqvcs_sign_cli_schema::KeyIdArg(
            *tlog_key.key_id().as_bytes(),
        ));
        oidc_args.tsa_cert = Some(tsa_cert_path.clone());
        let seq = verify_attestation_with_parallelism(&oidc_args, 1);
        let par = verify_attestation_with_parallelism(&oidc_args, 4);
        assert!(seq.is_ok(), "{label} oidc seq failed: {seq:?}");
        assert_same_dsse_outcome(seq, par, &format!("dsse-oidc-{label}"));
    }

    let data = vec![0x55u8; 64 * 1024];
    let artifact = dir.join("subject.bin");
    fs::write(&artifact, &data).unwrap();
    let valid_env = build_dsse_envelope(&eph, "subject.bin", &data, HashAlgorithm::Sha384, false);
    let bad_sig_env = build_dsse_envelope(&eph, "subject.bin", &data, HashAlgorithm::Sha384, true);
    let wrong_key_env = build_dsse_envelope(
        &other_key,
        "subject.bin",
        &data,
        HashAlgorithm::Sha384,
        false,
    );

    // 2. OIDC key mismatch (DSSE signed by other_key, OIDC attests eph).
    let mm_bundle = write_dsse_bundle(
        "oidc-key-mismatch",
        wrong_key_env,
        BundleVerificationMaterial {
            oidc_attestation: Some(att_val.clone()),
            ..Default::default()
        },
    );
    let mm_args = make_args(
        &artifact,
        &mm_bundle,
        Vec::new(),
        Some(issuer),
        Some(repo),
        Some(&jwks_path),
        None,
    );
    let seq = verify_attestation_with_parallelism(&mm_args, 1);
    let par = verify_attestation_with_parallelism(&mm_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "attestation_error");
    assert_same_dsse_outcome(seq, par, "dsse-oidc-key-mismatch");

    // 3. Explicit --key pin mismatch in OIDC mode.
    let valid_oidc_bundle = write_dsse_bundle(
        "valid-oidc",
        valid_env.clone(),
        BundleVerificationMaterial {
            oidc_attestation: Some(att_val.clone()),
            ..Default::default()
        },
    );
    let pin_mm_args = make_args(
        &artifact,
        &valid_oidc_bundle,
        vec![other_key.key_id()],
        Some(issuer),
        Some(repo),
        Some(&jwks_path),
        None,
    );
    let seq = verify_attestation_with_parallelism(&pin_mm_args, 1);
    let par = verify_attestation_with_parallelism(&pin_mm_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "attestation_error");
    assert_same_dsse_outcome(seq, par, "dsse-oidc-explicit-pin-mismatch");

    // 4. Subject digest mismatch on tampered artifact.
    let tampered_artifact = dir.join("tampered.bin");
    fs::write(&tampered_artifact, b"wrong bytes").unwrap();
    let subj_mm_args = make_args(
        &tampered_artifact,
        &valid_oidc_bundle,
        Vec::new(),
        Some(issuer),
        Some(repo),
        Some(&jwks_path),
        None,
    );
    let seq = verify_attestation_with_parallelism(&subj_mm_args, 1);
    let par = verify_attestation_with_parallelism(&subj_mm_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "attestation_error");
    assert_same_dsse_outcome(seq, par, "dsse-subject-mismatch");

    // 5. Simultaneous multi-stage failures:
    //    OIDC > DSSE > embedded rev parse > embedded rev key > external rev parse > external rev key > predicateType > missing artifact.
    let missing_artifact = dir.join("missing.bin");

    // 5a. Bad OIDC (wrong repo) + bad DSSE + bad embedded rev + bad external rev + missing artifact -> OIDC wins.
    let all_bad_bundle = write_dsse_bundle(
        "all-bad",
        bad_sig_env,
        BundleVerificationMaterial {
            oidc_attestation: Some(att_val.clone()),
            revocation_manifest: Some(bad_json_obj.clone()),
            ..Default::default()
        },
    );
    let bad_oidc_args = make_args(
        &missing_artifact,
        &all_bad_bundle,
        Vec::new(),
        Some(issuer),
        Some("Ordinality-Labs/wrong-repo"),
        Some(&jwks_path),
        Some(&bad_rev_path),
    );
    let seq = verify_attestation_with_parallelism(&bad_oidc_args, 1);
    let par = verify_attestation_with_parallelism(&bad_oidc_args, 4);
    assert_eq!(
        seq.as_ref().unwrap_err().stable_kind(),
        "oidc_verification_failed"
    );
    assert_same_dsse_outcome(seq, par, "dsse-sim-oidc-wins");

    // 5b. Valid OIDC + bad DSSE + bad embedded rev + bad external rev + missing artifact -> DSSE wins.
    let bad_dsse_args = make_args(
        &missing_artifact,
        &all_bad_bundle,
        Vec::new(),
        Some(issuer),
        Some(repo),
        Some(&jwks_path),
        Some(&bad_rev_path),
    );
    let seq = verify_attestation_with_parallelism(&bad_dsse_args, 1);
    let par = verify_attestation_with_parallelism(&bad_dsse_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "attestation_error");
    assert_same_dsse_outcome(seq, par, "dsse-sim-dsse-wins");

    // 5c. Valid OIDC + valid DSSE + bad embedded rev + bad external rev + missing artifact -> embedded rev wins.
    let bad_emb_rev_bundle = write_dsse_bundle(
        "bad-emb-rev",
        valid_env.clone(),
        BundleVerificationMaterial {
            oidc_attestation: Some(att_val.clone()),
            revocation_manifest: Some(bad_json_obj),
            ..Default::default()
        },
    );
    let bad_emb_rev_args = make_args(
        &missing_artifact,
        &bad_emb_rev_bundle,
        Vec::new(),
        Some(issuer),
        Some(repo),
        Some(&jwks_path),
        Some(&bad_rev_path),
    );
    let seq = verify_attestation_with_parallelism(&bad_emb_rev_args, 1);
    let par = verify_attestation_with_parallelism(&bad_emb_rev_args, 4);
    assert_eq!(
        seq.as_ref().unwrap_err().stable_kind(),
        "revocation_manifest_error"
    );
    assert_same_dsse_outcome(seq, par, "dsse-sim-embedded-rev-parse-wins");

    // 5d. Valid OIDC + valid DSSE + revoked embedded rev + bad external rev + missing artifact -> key_revoked wins.
    let revoked_emb_bundle = write_dsse_bundle(
        "revoked-emb-rev",
        valid_env.clone(),
        BundleVerificationMaterial {
            oidc_attestation: Some(att_val.clone()),
            revocation_manifest: Some(eph_rev_val),
            ..Default::default()
        },
    );
    let revoked_emb_args = make_args(
        &missing_artifact,
        &revoked_emb_bundle,
        Vec::new(),
        Some(issuer),
        Some(repo),
        Some(&jwks_path),
        Some(&bad_rev_path),
    );
    let seq = verify_attestation_with_parallelism(&revoked_emb_args, 1);
    let par = verify_attestation_with_parallelism(&revoked_emb_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "key_revoked");
    assert_same_dsse_outcome(seq, par, "dsse-sim-embedded-key-revoked-wins");

    // 5e. Valid OIDC + valid DSSE + valid embedded rev + bad external rev + missing artifact -> external rev wins.
    let valid_emb_bundle = write_dsse_bundle(
        "valid-emb-rev",
        valid_env.clone(),
        BundleVerificationMaterial {
            oidc_attestation: Some(att_val.clone()),
            revocation_manifest: Some(unrelated_rev_val),
            ..Default::default()
        },
    );
    let bad_ext_rev_args = make_args(
        &missing_artifact,
        &valid_emb_bundle,
        Vec::new(),
        Some(issuer),
        Some(repo),
        Some(&jwks_path),
        Some(&bad_rev_path),
    );
    let seq = verify_attestation_with_parallelism(&bad_ext_rev_args, 1);
    let par = verify_attestation_with_parallelism(&bad_ext_rev_args, 4);
    assert_eq!(
        seq.as_ref().unwrap_err().stable_kind(),
        "revocation_manifest_error"
    );
    assert_same_dsse_outcome(seq, par, "dsse-sim-external-rev-parse-wins");

    // 5f. Valid OIDC + valid DSSE + valid embedded rev + revoked external rev + missing artifact -> key_revoked wins.
    let revoked_ext_args = make_args(
        &missing_artifact,
        &valid_emb_bundle,
        Vec::new(),
        Some(issuer),
        Some(repo),
        Some(&jwks_path),
        Some(&eph_rev_path),
    );
    let seq = verify_attestation_with_parallelism(&revoked_ext_args, 1);
    let par = verify_attestation_with_parallelism(&revoked_ext_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "key_revoked");
    assert_same_dsse_outcome(seq, par, "dsse-sim-external-key-revoked-wins");

    // 5g. Valid OIDC + valid DSSE + predicateType mismatch + missing artifact -> predicateType wins over io_error.
    let mut pred_mm_args = make_args(
        &missing_artifact,
        &valid_oidc_bundle,
        Vec::new(),
        Some(issuer),
        Some(repo),
        Some(&jwks_path),
        None,
    );
    pred_mm_args.predicate_type = Some("spdx".to_owned());
    let seq = verify_attestation_with_parallelism(&pred_mm_args, 1);
    let par = verify_attestation_with_parallelism(&pred_mm_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "attestation_error");
    assert_same_dsse_outcome(seq, par, "dsse-sim-predicate-type-before-missing-file");

    // 5h. Valid OIDC + valid DSSE + missing artifact -> io_error.
    let missing_file_args = make_args(
        &missing_artifact,
        &valid_oidc_bundle,
        Vec::new(),
        Some(issuer),
        Some(repo),
        Some(&jwks_path),
        None,
    );
    let seq = verify_attestation_with_parallelism(&missing_file_args, 1);
    let par = verify_attestation_with_parallelism(&missing_file_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "io_error");
    assert_same_dsse_outcome(seq, par, "dsse-missing-artifact");

    // 5i-5l. Embedded tlog, RFC 3161, and OIDC witnessed-time precedence and mismatches.
    let valid_payload = decode_envelope_payload(&valid_env);
    let valid_tlog = build_dsse_tlog_proof(
        &valid_payload,
        HashAlgorithm::Sha384,
        &tlog_key,
        now_ms + 500,
    );
    let wrong_stmt_tlog =
        build_dsse_tlog_proof(b"other-statement", HashAlgorithm::Sha384, &tlog_key, now_ms);
    let late_tlog = build_dsse_tlog_proof(
        &valid_payload,
        HashAlgorithm::Sha384,
        &tlog_key,
        now_ms + 3_600_000,
    );
    let valid_tsr = encode_standard(&build_rfc3161_resp(
        &tsa_key,
        &valid_payload,
        now_secs,
        false,
    ));
    let bad_sig_tsr = encode_standard(&build_rfc3161_resp(
        &tsa_key,
        &valid_payload,
        now_secs,
        true,
    ));
    let wrong_imprint_tsr = encode_standard(&build_rfc3161_resp(
        &tsa_key,
        b"other-statement",
        now_secs,
        false,
    ));
    let late_tsr = encode_standard(&build_rfc3161_resp(
        &tsa_key,
        &valid_payload,
        now_secs + 3600,
        false,
    ));

    // 5i. Bad tlog + bad RFC 3161 -> tlog wins; subject mismatch + bad tlog + bad RFC 3161 -> subject wins.
    let bad_proofs_bundle = write_dsse_bundle(
        "bad-tlog-and-ts",
        valid_env.clone(),
        BundleVerificationMaterial {
            oidc_attestation: Some(att_tsa_val.clone()),
            tlog_proof: Some(wrong_stmt_tlog),
            rfc3161_timestamp_b64: Some(bad_sig_tsr.clone()),
            revocation_manifest: None,
        },
    );
    let mut bad_tlog_args = make_args(
        &artifact,
        &bad_proofs_bundle,
        Vec::new(),
        Some(issuer),
        Some(repo),
        Some(&jwks_path),
        None,
    );
    bad_tlog_args.tlog_key = Some(pqvcs_sign_cli_schema::KeyIdArg(
        *tlog_key.key_id().as_bytes(),
    ));
    bad_tlog_args.tsa_cert = Some(tsa_cert_path.clone());
    let seq = verify_attestation_with_parallelism(&bad_tlog_args, 1);
    let par = verify_attestation_with_parallelism(&bad_tlog_args, 4);
    assert_eq!(
        seq.as_ref().unwrap_err().stable_kind(),
        "tlog_verification_failed"
    );
    assert_same_dsse_outcome(seq, par, "dsse-sim-tlog-beats-rfc3161");

    bad_tlog_args.file = tampered_artifact;
    let seq = verify_attestation_with_parallelism(&bad_tlog_args, 1);
    let par = verify_attestation_with_parallelism(&bad_tlog_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "attestation_error");
    assert_same_dsse_outcome(seq, par, "dsse-sim-subject-beats-tlog-and-ts");

    // 5j. Valid tlog + invalid RFC 3161 (corrupt TSA sig and wrong imprint) -> bundle_error.
    for (case_label, bad_tsr) in [
        ("corrupt-sig", bad_sig_tsr),
        ("wrong-imprint", wrong_imprint_tsr),
    ] {
        let bad_ts_bundle = write_dsse_bundle(
            &format!("bad-ts-{case_label}"),
            valid_env.clone(),
            BundleVerificationMaterial {
                oidc_attestation: Some(att_tsa_val.clone()),
                tlog_proof: Some(valid_tlog.clone()),
                rfc3161_timestamp_b64: Some(bad_tsr),
                revocation_manifest: None,
            },
        );
        let mut bad_ts_args = make_args(
            &artifact,
            &bad_ts_bundle,
            Vec::new(),
            Some(issuer),
            Some(repo),
            Some(&jwks_path),
            None,
        );
        bad_ts_args.tlog_key = Some(pqvcs_sign_cli_schema::KeyIdArg(
            *tlog_key.key_id().as_bytes(),
        ));
        bad_ts_args.tsa_cert = Some(tsa_cert_path.clone());
        let seq = verify_attestation_with_parallelism(&bad_ts_args, 1);
        let par = verify_attestation_with_parallelism(&bad_ts_args, 4);
        assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "bundle_error");
        assert_same_dsse_outcome(seq, par, &format!("dsse-bad-ts-{case_label}"));
    }

    // 5k-5l. Out-of-window tlog integrated_time and bundle RFC 3161 timestamp -> oidc_verification_failed.
    for (case_label, tlog_proof, ts_b64) in [
        ("late-tlog", late_tlog, valid_tsr.clone()),
        ("late-ts", valid_tlog.clone(), late_tsr),
    ] {
        let win_bundle = write_dsse_bundle(
            &format!("oidc-window-{case_label}"),
            valid_env.clone(),
            BundleVerificationMaterial {
                oidc_attestation: Some(att_tsa_val.clone()),
                tlog_proof: Some(tlog_proof),
                rfc3161_timestamp_b64: Some(ts_b64),
                revocation_manifest: None,
            },
        );
        let mut win_args = make_args(
            &artifact,
            &win_bundle,
            Vec::new(),
            Some(issuer),
            Some(repo),
            Some(&jwks_path),
            None,
        );
        win_args.tlog_key = Some(pqvcs_sign_cli_schema::KeyIdArg(
            *tlog_key.key_id().as_bytes(),
        ));
        win_args.tsa_cert = Some(tsa_cert_path.clone());
        let seq = verify_attestation_with_parallelism(&win_args, 1);
        let par = verify_attestation_with_parallelism(&win_args, 4);
        assert_eq!(
            seq.as_ref().unwrap_err().stable_kind(),
            "oidc_verification_failed"
        );
        assert_same_dsse_outcome(seq, par, &format!("dsse-oidc-window-{case_label}"));
    }

    // 6. Required-but-absent tlog proof and RFC 3161 timestamp fail closed identically.
    let plain_pinned_bundle = write_dsse_bundle(
        "plain-pinned-no-proofs",
        valid_env,
        BundleVerificationMaterial::default(),
    );
    let mut req_tlog_args = make_args(
        &artifact,
        &plain_pinned_bundle,
        vec![eph.key_id()],
        None,
        None,
        None,
        None,
    );
    req_tlog_args.tlog_key = Some(pqvcs_sign_cli_schema::KeyIdArg(
        *tlog_key.key_id().as_bytes(),
    ));
    let seq = verify_attestation_with_parallelism(&req_tlog_args, 1);
    let par = verify_attestation_with_parallelism(&req_tlog_args, 4);
    assert_eq!(
        seq.as_ref().unwrap_err().stable_kind(),
        "tlog_verification_failed"
    );
    assert_same_dsse_outcome(seq, par, "dsse-missing-required-tlog");

    let mut req_ts_args = make_args(
        &artifact,
        &plain_pinned_bundle,
        vec![eph.key_id()],
        None,
        None,
        None,
        None,
    );
    req_ts_args.tsa_cert = Some(tsa_cert_path.clone());
    let seq = verify_attestation_with_parallelism(&req_ts_args, 1);
    let par = verify_attestation_with_parallelism(&req_ts_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "bundle_error");
    assert_same_dsse_outcome(seq, par, "dsse-missing-required-ts");

    // 7. Multi-digest statement listing sha384 (non-matching) + sha512 (matching) exercises tlog alg fallback.
    let (sha512_digest, _) =
        ArtifactDigest::of_reader(HashAlgorithm::Sha512, &mut &data[..]).unwrap();
    let sha512_rendered = sha512_digest.render();
    let (_, sha512_hex) = sha512_rendered.split_once(':').unwrap();
    let mut multi_sw = JsonWriter::new();
    multi_sw.object(|obj| {
        obj.field_str("_type", INTOTO_STATEMENT_TYPE_V1);
        obj.field_array("subject", |arr| {
            arr.object(|s| {
                s.field_str("name", "subject.bin");
                s.field_object("digest", |d| {
                    d.field_str("sha384", &"0".repeat(96));
                    d.field_str("sha512", sha512_hex);
                });
            });
        });
        obj.field_str("predicateType", SLSA_PROVENANCE_V1_TYPE);
        obj.field_object("predicate", |_| {});
    });
    let multi_payload = multi_sw.into_string().into_bytes();
    let multi_env = build_signed_dsse_envelope(&eph, &multi_payload, false);
    let multi_tlog = build_dsse_tlog_proof(
        &multi_payload,
        HashAlgorithm::Sha512,
        &tlog_key,
        now_ms + 500,
    );
    let multi_tsr = encode_standard(&build_rfc3161_resp(
        &tsa_key,
        &multi_payload,
        now_secs,
        false,
    ));
    let multi_bundle = write_dsse_bundle(
        "multi-digest-sha512-fallback",
        multi_env,
        BundleVerificationMaterial {
            oidc_attestation: Some(att_tsa_val),
            tlog_proof: Some(multi_tlog),
            rfc3161_timestamp_b64: Some(multi_tsr),
            revocation_manifest: None,
        },
    );
    let mut multi_args = make_args(
        &artifact,
        &multi_bundle,
        Vec::new(),
        Some(issuer),
        Some(repo),
        Some(&jwks_path),
        None,
    );
    multi_args.tlog_key = Some(pqvcs_sign_cli_schema::KeyIdArg(
        *tlog_key.key_id().as_bytes(),
    ));
    multi_args.tsa_cert = Some(tsa_cert_path.clone());
    let seq = verify_attestation_with_parallelism(&multi_args, 1);
    let par = verify_attestation_with_parallelism(&multi_args, 4);
    assert!(seq.is_ok(), "multi-digest fallback seq failed: {seq:?}");
    assert_same_dsse_outcome(seq, par, "dsse-multi-digest-sha512-fallback");

    // 8. Invalid base64 payload with embedded proofs skips speculative proof threads cleanly.
    let bad_b64_env = parse_json(&format!(
        r#"{{"payloadType":"{INTOTO_PAYLOAD_TYPE}","payload":"!!!not-base64!!!","signatures":[]}}"#
    ))
    .unwrap();
    let bad_b64_bundle = write_dsse_bundle(
        "bad-b64-payload",
        bad_b64_env,
        BundleVerificationMaterial {
            tlog_proof: Some(valid_tlog),
            rfc3161_timestamp_b64: Some(valid_tsr),
            ..Default::default()
        },
    );
    let mut bad_b64_args = make_args(
        &artifact,
        &bad_b64_bundle,
        vec![eph.key_id()],
        None,
        None,
        None,
        None,
    );
    bad_b64_args.tlog_key = Some(pqvcs_sign_cli_schema::KeyIdArg(
        *tlog_key.key_id().as_bytes(),
    ));
    bad_b64_args.tsa_cert = Some(tsa_cert_path);
    let seq = verify_attestation_with_parallelism(&bad_b64_args, 1);
    let par = verify_attestation_with_parallelism(&bad_b64_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "attestation_error");
    assert_same_dsse_outcome(seq, par, "dsse-invalid-b64-payload");

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn verify_attestation_malformed_signed_payloads_preserve_utf8_and_json_errors() {
    let dir =
        std::env::temp_dir().join(format!("pqvcs-sign-dsse-malformed-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let key = KeyPair::generate(Profile::Default).unwrap();
    let artifact = dir.join("release.bin");
    fs::write(&artifact, b"release bytes\n").unwrap();

    for (name, raw_payload, expected_msg) in [
        (
            "bad-utf8",
            &[0xffu8, 0xfe, 0xfd][..],
            "DSSE payload is not valid UTF-8",
        ),
        (
            "bad-json",
            &b"{not-json"[..],
            "invalid in-toto statement JSON",
        ),
    ] {
        let pae = dsse_pae(INTOTO_PAYLOAD_TYPE, raw_payload);
        let sig = key.sign(&pae).unwrap();
        let env = parse_json(&format!(
            r#"{{"payload":"{}","payloadType":"{INTOTO_PAYLOAD_TYPE}","signatures":[{{"algorithm":"{}","keyid":"{}","publicKey":"{}","sig":"{}"}}]}}"#,
            encode_standard(raw_payload),
            escape(key.public().alg().id()),
            hex::encode(key.key_id().as_bytes()),
            hex::encode(key.public().encode()),
            encode_standard(sig.bytes()),
        ))
        .unwrap();
        let path = dir.join(format!("{name}.pqbundle"));
        fs::write(
            &path,
            PqBundle::from_dsse(env, BundleVerificationMaterial::default()).to_json_string(),
        )
        .unwrap();
        let args = make_args(&artifact, &path, vec![key.key_id()], None, None, None, None);
        let seq = verify_attestation_with_parallelism(&args, 1);
        let par = verify_attestation_with_parallelism(&args, 4);
        assert!(
            seq.as_ref().unwrap_err().to_string().contains(expected_msg),
            "case {name}: {seq:?}"
        );
        assert_same_dsse_outcome(seq, par, name);
    }

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn render_dsse_bundle_and_default_slsa_predicate_match_canonical_dom_output() {
    let mut streamed_pred = JsonWriter::new();
    streamed_pred.object(|pred| {
        proofs::write_default_slsa_predicate(
            pred,
            Some("Ordinality-Labs/ordinality"),
            Some("deadbeef"),
            Some("run-42"),
        );
    });
    let streamed_pred_str = streamed_pred.into_string();
    let reparsed_pred = parse_json(&streamed_pred_str).unwrap();
    let mut dom_pred = JsonWriter::new();
    dom_pred.object(|obj| write_json_object_field(obj, "predicate", &reparsed_pred));
    assert_eq!(
        format!(r#"{{"predicate":{streamed_pred_str}}}"#),
        dom_pred.into_string()
    );

    let vm = BundleVerificationMaterial {
        rfc3161_timestamp_b64: Some("AQID".to_owned()),
        ..Default::default()
    };
    let streamed_bundle = render_dsse_bundle_json(
        |env_obj| {
            env_obj.field_str("payload", "e30=");
            env_obj.field_str("payloadType", INTOTO_PAYLOAD_TYPE);
            env_obj.field_array("signatures", |sigs| {
                sigs.object(|s| {
                    s.field_str("algorithm", "ML-DSA-87");
                    s.field_str("keyid", "00");
                    s.field_str("publicKey", "11");
                    s.field_str("sig", "AA==");
                });
            });
        },
        &vm,
    );
    let env_dom = parse_json(r#"{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"keyid":"00","algorithm":"ML-DSA-87","publicKey":"11","sig":"AA=="}]}"#).unwrap();
    assert_eq!(
        streamed_bundle,
        PqBundle::from_dsse(env_dom, vm).to_json_string()
    );
}
