use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::artifact::ArtifactDigest;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile};
use pqvcs_kernel::hash::HashAlgorithm;

use super::verify::{verify_attestation_with_parallelism, VerifiedDsse};
use super::{
    dsse_pae, VerifyAttestationArgs, INTOTO_PAYLOAD_TYPE, INTOTO_STATEMENT_TYPE_V1,
    SLSA_PROVENANCE_V1_TYPE,
};
use crate::base64::encode_standard;
use crate::bundle::{BundleVerificationMaterial, PqBundle};
use crate::display::escape;
use crate::error::ToolError;
use crate::json::{parse_json, Json, JsonValue, JsonWriter};
use crate::revocation::{signing_payload, EntryKind, REVOCATION_SCHEMA};
use crate::verify::tests::{build_test_oidc_fixture, OIDC_POOL_TEST_LOCK};

fn assert_same_dsse_outcome(
    a: Result<VerifiedDsse, ToolError>,
    b: Result<VerifiedDsse, ToolError>,
    label: &str,
) {
    match (a, b) {
        (Ok(va), Ok(vb)) => assert_eq!(va, vb, "ok mismatch for {label}"),
        (Err(ea), Err(eb)) => {
            assert_eq!(
                ea.stable_kind(),
                eb.stable_kind(),
                "kind mismatch for {label}"
            );
            assert_eq!(ea.to_string(), eb.to_string(), "msg mismatch for {label}");
        }
        (a, b) => panic!("outcome mismatch for {label}: {a:?} vs {b:?}"),
    }
}

fn build_signed_revocation_json(revoked_key: &KeyPair, effective_at_ms: u64) -> String {
    let key_id = revoked_key.key_id();
    let reason = "key_compromise";
    let payload = signing_payload(EntryKind::Revoke, &key_id, None, reason, effective_at_ms);
    let sig = revoked_key.sign(&payload).unwrap();
    let entry = Json::Object(vec![
        ("kind", Json::text("revoke")),
        ("revoked_key_id", Json::text(hex::encode(key_id.as_bytes()))),
        ("replacement_key_id", Json::Null),
        ("reason", Json::text(reason)),
        ("effective_at_ms", Json::Number(effective_at_ms)),
        ("signer_key_id", Json::text(hex::encode(key_id.as_bytes()))),
        (
            "signer_algorithm",
            Json::text(escape(revoked_key.public().alg().id())),
        ),
        (
            "signer_public_key",
            Json::text(hex::encode(revoked_key.public().encode())),
        ),
        ("signature", Json::text(hex::encode(sig.bytes()))),
    ]);
    Json::Object(vec![
        ("schema", Json::text(REVOCATION_SCHEMA)),
        ("entries", Json::Array(vec![entry])),
    ])
    .render()
}

fn build_dsse_envelope(
    signer: &KeyPair,
    subject_name: &str,
    data: &[u8],
    alg: HashAlgorithm,
    corrupt_sig: bool,
) -> JsonValue {
    let (digest, _) = ArtifactDigest::of_reader(alg, &mut &data[..]).unwrap();
    let rendered = digest.render();
    let (alg_key, hex_part) = rendered.split_once(':').unwrap();

    let mut sw = JsonWriter::new();
    sw.object(|obj| {
        obj.field_str("_type", INTOTO_STATEMENT_TYPE_V1);
        obj.field_array("subject", |arr| {
            arr.object(|s| {
                s.field_str("name", subject_name);
                s.field_object("digest", |d| {
                    d.field_str(alg_key, hex_part);
                });
            });
        });
        obj.field_str("predicateType", SLSA_PROVENANCE_V1_TYPE);
        obj.field_object("predicate", |_| {});
    });
    let payload_bytes = sw.into_string().into_bytes();
    let pae = dsse_pae(INTOTO_PAYLOAD_TYPE, &payload_bytes);
    let mut sig_bytes = signer.sign(&pae).unwrap().bytes().to_vec();
    if corrupt_sig {
        sig_bytes[0] ^= 0xff;
    }

    let key_id_hex = hex::encode(signer.key_id().as_bytes());
    let alg_id = String::from_utf8(signer.public().alg().id().to_vec()).unwrap();
    let pk_hex = hex::encode(signer.public().encode());
    let mut ew = JsonWriter::new();
    ew.object(|obj| {
        obj.field_str("payloadType", INTOTO_PAYLOAD_TYPE);
        obj.field_str("payload", &encode_standard(&payload_bytes));
        obj.field_array("signatures", |arr| {
            arr.object(|s| {
                s.field_str("keyid", &key_id_hex);
                s.field_str("algorithm", &alg_id);
                s.field_str("publicKey", &pk_hex);
                s.field_str("sig", &encode_standard(&sig_bytes));
            });
        });
    });
    parse_json(&ew.into_string()).unwrap()
}

fn make_args(
    file: &Path,
    bundle: &Path,
    keys: Vec<KeyId>,
    oidc_issuer: Option<&str>,
    oidc_repo: Option<&str>,
    oidc_jwks: Option<&Path>,
    revocation_file: Option<&Path>,
) -> VerifyAttestationArgs {
    VerifyAttestationArgs {
        file: file.to_path_buf(),
        bundle: bundle.to_path_buf(),
        keys: keys
            .into_iter()
            .map(|k| pqvcs_sign_cli_schema::KeyIdArg(*k.as_bytes()))
            .collect(),
        key_files: Vec::new(),
        predicate_type: None,
        name: None,
        oidc_issuer: oidc_issuer.map(str::to_owned),
        oidc_repo: oidc_repo.map(str::to_owned),
        oidc_subject: None,
        oidc_jwks: oidc_jwks.map(Path::to_path_buf),
        oidc_attestation: None,
        offline: true,
        ca_bundle: None,
        tsa_cert: None,
        tlog_key: None,
        tlog_root: None,
        revocation_file: revocation_file.map(Path::to_path_buf),
        revocation_authorities: Vec::new(),
    }
}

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
    let now_ms = SystemClock.now();
    let (jwks_json, att_json) = build_test_oidc_fixture(issuer, repo, &eph, now_ms);
    let jwks_path = dir.join("jwks.json");
    fs::write(&jwks_path, &jwks_json).unwrap();
    let att_val = parse_json(&att_json).unwrap();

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

    // 1. Valid pinned-key and OIDC attestations (SHA-384 and SHA-512), with revocations.
    for (label, alg) in [
        ("sha384", HashAlgorithm::Sha384),
        ("sha512", HashAlgorithm::Sha512),
    ] {
        let data = vec![0x42u8; 64 * 1024];
        let artifact = dir.join(format!("artifact-{label}.bin"));
        fs::write(&artifact, &data).unwrap();
        let env = build_dsse_envelope(&eph, &format!("artifact-{label}.bin"), &data, alg, false);

        // Pinned-key + embedded rev + external rev
        let pinned_bundle = write_dsse_bundle(
            &format!("pinned-{label}"),
            env.clone(),
            BundleVerificationMaterial {
                revocation_manifest: Some(unrelated_rev_val.clone()),
                ..Default::default()
            },
        );
        let pinned_args = make_args(
            &artifact,
            &pinned_bundle,
            vec![eph.key_id()],
            None,
            None,
            None,
            Some(&unrelated_rev_path),
        );
        let seq = verify_attestation_with_parallelism(&pinned_args, 1);
        let par = verify_attestation_with_parallelism(&pinned_args, 4);
        assert!(seq.is_ok(), "{label} pinned seq failed: {seq:?}");
        assert_same_dsse_outcome(seq, par, &format!("dsse-pinned-{label}"));

        // OIDC + embedded rev + external rev
        let oidc_bundle = write_dsse_bundle(
            &format!("oidc-{label}"),
            env,
            BundleVerificationMaterial {
                oidc_attestation: Some(att_val.clone()),
                revocation_manifest: Some(unrelated_rev_val.clone()),
                ..Default::default()
            },
        );
        let oidc_args = make_args(
            &artifact,
            &oidc_bundle,
            Vec::new(),
            Some(issuer),
            Some(repo),
            Some(&jwks_path),
            Some(&unrelated_rev_path),
        );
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
        valid_env,
        BundleVerificationMaterial {
            oidc_attestation: Some(att_val),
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

    fs::remove_dir_all(&dir).unwrap();
}
