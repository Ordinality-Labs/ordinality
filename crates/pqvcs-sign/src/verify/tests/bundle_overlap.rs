use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile, Signature};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::merkle::leaf_hash;

use crate::bundle::{BundleVerificationMaterial, PqBundle};
use crate::display::escape;
use crate::json::{parse_json, Json, JsonValue};
use crate::revocation::{signing_payload, EntryKind, REVOCATION_SCHEMA};
use crate::tlog::{render_tlog_proof_json, tlog_checkpoint_payload, tlog_leaf_payload};

use super::super::{
    parallelism_probe_count, reset_parallelism_probe_count, verify_one, verify_one_with_parallelism,
};
use super::{
    assert_same_verify_outcome, build_test_oidc_fixture, make_test_jwks_resolver, make_verify_args,
    make_verify_ctx, OIDC_POOL_TEST_LOCK,
};

fn build_tlog_proof_value(
    sig_file: &SignatureFile,
    tlog_key: &KeyPair,
    integrated_time_ms: u64,
) -> JsonValue {
    let stmt_id = sig_file.statement_id().unwrap().to_string();
    let leaf_payload = tlog_leaf_payload(&sig_file.signed.payload, integrated_time_ms);
    let root = leaf_hash(HashAlgorithm::Sha384, &leaf_payload);
    let origin = "test.example/tlog";
    let cp_payload = tlog_checkpoint_payload(
        origin,
        1,
        HashAlgorithm::Sha384,
        &root,
        integrated_time_ms + 10,
    );
    let cp_sig = tlog_key.sign(&cp_payload).unwrap();
    let json = render_tlog_proof_json(
        &stmt_id,
        0,
        integrated_time_ms,
        &[],
        origin,
        1,
        HashAlgorithm::Sha384,
        &root,
        integrated_time_ms + 10,
        tlog_key.public(),
        &cp_sig,
    );
    parse_json(&json).unwrap()
}

fn build_signed_revocation_value(revoked_key: &KeyPair, effective_at_ms: u64) -> JsonValue {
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
    let doc = Json::Object(vec![
        ("schema", Json::text(REVOCATION_SCHEMA)),
        ("entries", Json::Array(vec![entry])),
    ]);
    parse_json(&doc.render()).unwrap()
}

#[test]
fn backend_verify_one_bundle_overlap_matches_serial_and_preserves_error_precedence() {
    let _pool_guard = OIDC_POOL_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-verify-bundle-overlap-{}",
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
    let now_ms = SystemClock.now();
    let (jwks_json, att_json) = build_test_oidc_fixture(issuer, repo, &eph, now_ms);
    let att_val = parse_json(&att_json).unwrap();
    let unrelated_rev_val = build_signed_revocation_value(&unrelated_key, now_ms);
    let eph_rev_val = build_signed_revocation_value(&eph, now_ms);
    let bad_json_obj = parse_json(r#"{"schema":"broken"}"#).unwrap();

    let sign_artifact = |name: &str, signer: &KeyPair, data: &[u8]| -> (PathBuf, SignatureFile) {
        let path = dir.join(name);
        fs::write(&path, data).unwrap();
        let (digest, length) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let sig_file = SignatureFile::sign(
            signer,
            digest,
            length,
            Claims::new(now_ms).with_name(name.as_bytes()),
        )
        .unwrap();
        (path, sig_file)
    };

    let write_bundle =
        |name: &str, sig_bytes: Vec<u8>, vm: BundleVerificationMaterial| -> PathBuf {
            let bundle = PqBundle::from_signature(sig_bytes, vm);
            let bundle_path = dir.join(format!("{name}.pqbundle"));
            fs::write(&bundle_path, bundle.to_json_string()).unwrap();
            bundle_path
        };

    let make_bundle_args = |path: &Path,
                            bundle_path: &Path,
                            keys: Vec<KeyId>,
                            tlog_key_id: Option<KeyId>,
                            oidc: bool| {
        let mut args = make_verify_args(
            vec![path.to_path_buf()],
            keys,
            tlog_key_id,
            oidc.then_some(issuer),
            oidc.then_some(repo),
        );
        args.bundle = Some(bundle_path.to_path_buf());
        args
    };

    // 1. Valid bundles across small (64 KiB) and large (300 KiB >= 256 KiB):
    //    plain, pinned+tlog+rev, OIDC-only, OIDC+tlog, OIDC+tlog+rev.
    for (label, size) in [
        ("bundle-small-64k", 64 * 1024usize),
        ("bundle-large-300k", 300 * 1024usize),
    ] {
        let data = vec![0x5au8; size];
        let (path, sig_file) = sign_artifact(&format!("{label}.bin"), &eph, &data);
        let sig_bytes = sig_file.encode().unwrap();
        let tlog_val = build_tlog_proof_value(&sig_file, &tlog_key, now_ms + 500);

        // Plain bundle (no OIDC, no tlog, no rev)
        let plain_bundle = write_bundle(
            &format!("{label}-plain"),
            sig_bytes.clone(),
            BundleVerificationMaterial::default(),
        );
        let plain_args = make_bundle_args(&path, &plain_bundle, vec![eph.key_id()], None, false);
        let plain_ctx = make_verify_ctx(vec![eph.key_id()], None, false, None);
        let seq = verify_one_with_parallelism(&path, &plain_ctx, &plain_args, 1);
        let par = verify_one_with_parallelism(&path, &plain_ctx, &plain_args, 4);
        assert!(seq.is_ok(), "{label} plain seq failed: {seq:?}");
        assert_same_verify_outcome(seq, par, &format!("{label}-plain"));

        // Pinned + tlog + embedded revocation (non-OIDC overlap)
        let pinned_full_bundle = write_bundle(
            &format!("{label}-pinned-full"),
            sig_bytes.clone(),
            BundleVerificationMaterial {
                oidc_attestation: None,
                tlog_proof: Some(tlog_val.clone()),
                rfc3161_timestamp_b64: None,
                revocation_manifest: Some(unrelated_rev_val.clone()),
            },
        );
        let pf_args = make_bundle_args(
            &path,
            &pinned_full_bundle,
            vec![eph.key_id()],
            Some(tlog_key.key_id()),
            false,
        );
        let pf_ctx = make_verify_ctx(vec![eph.key_id()], None, false, Some(tlog_key.key_id()));
        let seq = verify_one_with_parallelism(&path, &pf_ctx, &pf_args, 1);
        let par = verify_one_with_parallelism(&path, &pf_ctx, &pf_args, 4);
        assert!(seq.is_ok(), "{label} pinned-full seq failed: {seq:?}");
        assert_same_verify_outcome(seq, par, &format!("{label}-pinned-full"));

        // OIDC-only bundle
        let oidc_bundle = write_bundle(
            &format!("{label}-oidc"),
            sig_bytes.clone(),
            BundleVerificationMaterial {
                oidc_attestation: Some(att_val.clone()),
                ..Default::default()
            },
        );
        let oidc_args = make_bundle_args(&path, &oidc_bundle, Vec::new(), None, true);
        let oidc_ctx = make_verify_ctx(
            Vec::new(),
            Some(make_test_jwks_resolver(issuer, &jwks_json)),
            true,
            None,
        );
        let seq = verify_one_with_parallelism(&path, &oidc_ctx, &oidc_args, 1);
        let par = verify_one_with_parallelism(&path, &oidc_ctx, &oidc_args, 4);
        assert!(seq.is_ok(), "{label} oidc-only seq failed: {seq:?}");
        assert_same_verify_outcome(seq, par, &format!("{label}-oidc-only"));

        // OIDC + tlog + embedded revocation bundle
        let full_bundle = write_bundle(
            &format!("{label}-oidc-full"),
            sig_bytes,
            BundleVerificationMaterial {
                oidc_attestation: Some(att_val.clone()),
                tlog_proof: Some(tlog_val),
                rfc3161_timestamp_b64: None,
                revocation_manifest: Some(unrelated_rev_val.clone()),
            },
        );
        let full_args = make_bundle_args(
            &path,
            &full_bundle,
            Vec::new(),
            Some(tlog_key.key_id()),
            true,
        );
        let full_ctx = make_verify_ctx(
            Vec::new(),
            Some(make_test_jwks_resolver(issuer, &jwks_json)),
            true,
            Some(tlog_key.key_id()),
        );
        let seq = verify_one_with_parallelism(&path, &full_ctx, &full_args, 1);
        let par = verify_one_with_parallelism(&path, &full_ctx, &full_args, 4);
        assert!(seq.is_ok(), "{label} oidc-full seq failed: {seq:?}");
        assert_same_verify_outcome(seq, par, &format!("{label}-oidc-full"));
    }

    // 2. OIDC key mismatch: key_not_pinned when artifact exists; io_error when artifact missing.
    let mismatch_data = vec![0x6bu8; 64 * 1024];
    let (mm_path, mut mm_sig) = sign_artifact("bundle-mm.bin", &other_key, &mismatch_data);
    let mut bad_sig_bytes = mm_sig.signed.signature.bytes().to_vec();
    bad_sig_bytes[0] ^= 0xff;
    mm_sig.signed.signature = Signature::new(mm_sig.signed.signature.alg(), bad_sig_bytes);
    fs::write(&mm_path, b"tampered").unwrap();
    let mm_bundle = write_bundle(
        "bundle-mm",
        mm_sig.encode().unwrap(),
        BundleVerificationMaterial {
            oidc_attestation: Some(att_val.clone()),
            ..Default::default()
        },
    );
    let mm_args = make_bundle_args(&mm_path, &mm_bundle, Vec::new(), None, true);
    let mm_ctx = make_verify_ctx(
        Vec::new(),
        Some(make_test_jwks_resolver(issuer, &jwks_json)),
        true,
        None,
    );
    let seq = verify_one_with_parallelism(&mm_path, &mm_ctx, &mm_args, 1);
    let par = verify_one_with_parallelism(&mm_path, &mm_ctx, &mm_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "key_not_pinned");
    assert_same_verify_outcome(seq, par, "bundle-oidc-key-mismatch");

    // Explicit pin mismatch with valid OIDC
    let pin_mm_ctx = make_verify_ctx(
        vec![other_key.key_id()],
        Some(make_test_jwks_resolver(issuer, &jwks_json)),
        true,
        None,
    );
    let seq = verify_one_with_parallelism(&mm_path, &pin_mm_ctx, &mm_args, 1);
    let par = verify_one_with_parallelism(&mm_path, &pin_mm_ctx, &mm_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "key_not_pinned");
    assert_same_verify_outcome(seq, par, "bundle-oidc-explicit-pin-mismatch");

    // Missing artifact with OIDC key mismatch -> io_error
    fs::remove_file(&mm_path).unwrap();
    let seq = verify_one_with_parallelism(&mm_path, &mm_ctx, &mm_args, 1);
    let par = verify_one_with_parallelism(&mm_path, &mm_ctx, &mm_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "io_error");
    assert_same_verify_outcome(seq, par, "bundle-oidc-key-mismatch-missing-file");

    // 3. Malformed embedded .pqsig: malformed_signature when artifact exists; io_error when missing.
    let (mal_path, _) = sign_artifact("bundle-malformed.bin", &eph, b"payload");
    let mal_bundle = write_bundle(
        "bundle-malformed",
        b"not-a-valid-pqsig".to_vec(),
        BundleVerificationMaterial {
            oidc_attestation: Some(att_val.clone()),
            ..Default::default()
        },
    );
    let mal_args = make_bundle_args(&mal_path, &mal_bundle, Vec::new(), None, true);
    let seq = verify_one_with_parallelism(&mal_path, &mm_ctx, &mal_args, 1);
    let par = verify_one_with_parallelism(&mal_path, &mm_ctx, &mal_args, 4);
    assert_eq!(
        seq.as_ref().unwrap_err().stable_kind(),
        "malformed_signature"
    );
    assert_same_verify_outcome(seq, par, "bundle-malformed-pqsig");

    fs::remove_file(&mal_path).unwrap();
    let seq = verify_one_with_parallelism(&mal_path, &mm_ctx, &mal_args, 1);
    let par = verify_one_with_parallelism(&mal_path, &mm_ctx, &mal_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "io_error");
    assert_same_verify_outcome(seq, par, "bundle-malformed-pqsig-missing-file");

    // 4. Revoked signer key in embedded revocation manifest -> key_revoked.
    let (rev_path, rev_sig) = sign_artifact("bundle-revoked.bin", &eph, b"revoked-payload");
    let rev_tlog = build_tlog_proof_value(&rev_sig, &tlog_key, now_ms + 500);
    let revoked_bundle = write_bundle(
        "bundle-revoked",
        rev_sig.encode().unwrap(),
        BundleVerificationMaterial {
            oidc_attestation: Some(att_val.clone()),
            tlog_proof: Some(rev_tlog.clone()),
            rfc3161_timestamp_b64: None,
            revocation_manifest: Some(eph_rev_val.clone()),
        },
    );
    let rev_args = make_bundle_args(
        &rev_path,
        &revoked_bundle,
        Vec::new(),
        Some(tlog_key.key_id()),
        true,
    );
    let rev_ctx = make_verify_ctx(
        Vec::new(),
        Some(make_test_jwks_resolver(issuer, &jwks_json)),
        true,
        Some(tlog_key.key_id()),
    );
    let seq = verify_one_with_parallelism(&rev_path, &rev_ctx, &rev_args, 1);
    let par = verify_one_with_parallelism(&rev_path, &rev_ctx, &rev_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "key_revoked");
    assert_same_verify_outcome(seq, par, "bundle-revoked-signer");

    // 5. Simultaneous multi-stage failures: OIDC > tlog > embedded rev > artifact > key_revoked.
    let missing_path = dir.join("missing-artifact.bin");
    let sim_bad_all_bundle = write_bundle(
        "bundle-sim-bad-all",
        rev_sig.encode().unwrap(),
        BundleVerificationMaterial {
            oidc_attestation: Some(att_val.clone()),
            tlog_proof: Some(bad_json_obj.clone()),
            rfc3161_timestamp_b64: None,
            revocation_manifest: Some(bad_json_obj.clone()),
        },
    );
    let sim_args = make_bundle_args(
        &missing_path,
        &sim_bad_all_bundle,
        Vec::new(),
        Some(tlog_key.key_id()),
        true,
    );

    // 5a. Missing JWKS (OIDC error) wins over bad tlog, bad rev, missing artifact.
    let bad_oidc_ctx = make_verify_ctx(Vec::new(), None, true, Some(tlog_key.key_id()));
    let seq = verify_one_with_parallelism(&missing_path, &bad_oidc_ctx, &sim_args, 1);
    let par = verify_one_with_parallelism(&missing_path, &bad_oidc_ctx, &sim_args, 4);
    assert_eq!(
        seq.as_ref().unwrap_err().stable_kind(),
        "oidc_verification_failed"
    );
    assert_same_verify_outcome(seq, par, "bundle-sim-oidc-wins");

    // 5b. Valid OIDC + bad tlog + bad rev + missing artifact -> tlog wins.
    let seq = verify_one_with_parallelism(&missing_path, &rev_ctx, &sim_args, 1);
    let par = verify_one_with_parallelism(&missing_path, &rev_ctx, &sim_args, 4);
    assert_eq!(
        seq.as_ref().unwrap_err().stable_kind(),
        "tlog_verification_failed"
    );
    assert_same_verify_outcome(seq, par, "bundle-sim-tlog-wins");

    // 5c. Valid OIDC + valid tlog + bad rev + missing artifact -> revocation_manifest_error wins.
    let sim_bad_rev_bundle = write_bundle(
        "bundle-sim-bad-rev",
        rev_sig.encode().unwrap(),
        BundleVerificationMaterial {
            oidc_attestation: Some(att_val),
            tlog_proof: Some(rev_tlog),
            rfc3161_timestamp_b64: None,
            revocation_manifest: Some(bad_json_obj),
        },
    );
    let sim_rev_args = make_bundle_args(
        &missing_path,
        &sim_bad_rev_bundle,
        Vec::new(),
        Some(tlog_key.key_id()),
        true,
    );
    let seq = verify_one_with_parallelism(&missing_path, &rev_ctx, &sim_rev_args, 1);
    let par = verify_one_with_parallelism(&missing_path, &rev_ctx, &sim_rev_args, 4);
    assert_eq!(
        seq.as_ref().unwrap_err().stable_kind(),
        "revocation_manifest_error"
    );
    assert_same_verify_outcome(seq, par, "bundle-sim-rev-wins");

    // 5d. Valid OIDC + valid tlog + valid rev (revoking signer) + missing artifact -> io_error wins.
    let sim_missing_args = make_bundle_args(
        &missing_path,
        &revoked_bundle,
        Vec::new(),
        Some(tlog_key.key_id()),
        true,
    );
    let seq = verify_one_with_parallelism(&missing_path, &rev_ctx, &sim_missing_args, 1);
    let par = verify_one_with_parallelism(&missing_path, &rev_ctx, &sim_missing_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "io_error");
    assert_same_verify_outcome(seq, par, "bundle-sim-artifact-before-key-revoked");

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn verify_one_bundle_defers_available_parallelism_probe_for_plain_small_bundle() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-bundle-defer-probe-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let key = KeyPair::generate(Profile::Default).unwrap();
    let small_path = dir.join("small.txt");
    let data = b"hello bundle\n";
    fs::write(&small_path, data).unwrap();
    let (digest, length) =
        ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
    let sig_file = SignatureFile::sign(
        &key,
        digest,
        length,
        Claims::new(1_700_000_000_000).with_name(b"small.txt"),
    )
    .unwrap();
    let bundle = PqBundle::from_signature(
        sig_file.encode().unwrap(),
        BundleVerificationMaterial::default(),
    );
    let bundle_path = dir.join("small.txt.pqbundle");
    fs::write(&bundle_path, bundle.to_json_string()).unwrap();

    let mut args = make_verify_args(
        vec![small_path.clone()],
        vec![key.key_id()],
        None,
        None,
        None,
    );
    args.bundle = Some(bundle_path);
    let ctx = make_verify_ctx(vec![key.key_id()], None, false, None);

    reset_parallelism_probe_count();
    verify_one(&small_path, &ctx, &args).unwrap();
    assert_eq!(
        parallelism_probe_count(),
        0,
        "plain small .pqbundle without OIDC/tlog/revocation must not probe available_parallelism()"
    );

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn verify_one_bundle_explicit_oidc_attestation_overrides_embedded_and_handles_missing_embedded() {
    let _pool_guard = OIDC_POOL_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-bundle-oidc-override-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let issuer = "https://token.actions.githubusercontent.com";
    let repo = "Ordinality-Labs/demo";
    let eph = KeyPair::generate(Profile::Default).unwrap();
    let now_ms = SystemClock.now();
    let (jwks_json, att_json) = build_test_oidc_fixture(issuer, repo, &eph, now_ms);
    let att_path = dir.join("explicit.oidc.json");
    let bad_att_path = dir.join("broken.oidc.json");
    fs::write(&att_path, &att_json).unwrap();
    fs::write(&bad_att_path, "{not-valid-json").unwrap();

    let artifact = dir.join("artifact.bin");
    let data = b"explicit oidc override payload\n";
    fs::write(&artifact, data).unwrap();
    let (digest, length) =
        ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
    let sig_file = SignatureFile::sign(
        &eph,
        digest,
        length,
        Claims::new(now_ms).with_name(b"artifact.bin"),
    )
    .unwrap();
    let sig_bytes = sig_file.encode().unwrap();

    // 1. Bundle without embedded OIDC attestation succeeds with explicit --oidc-attestation.
    let no_oidc_bundle = dir.join("no-oidc.pqbundle");
    fs::write(
        &no_oidc_bundle,
        PqBundle::from_signature(sig_bytes.clone(), BundleVerificationMaterial::default())
            .to_json_string(),
    )
    .unwrap();

    let mut args = make_verify_args(vec![artifact.clone()], Vec::new(), None, None, None);
    args.bundle = Some(no_oidc_bundle);
    args.oidc_issuer = Some(issuer.to_owned());
    args.oidc_repo = Some(repo.to_owned());
    args.oidc_attestation = Some(att_path.clone());
    let mut ctx = make_verify_ctx(Vec::new(), None, false, None);
    ctx.oidc_mode = true;
    ctx.oidc_jwks = Some(make_test_jwks_resolver(issuer, &jwks_json));

    let seq = verify_one_with_parallelism(&artifact, &ctx, &args, 1);
    let par = verify_one_with_parallelism(&artifact, &ctx, &args, 4);
    assert!(seq.is_ok(), "explicit OIDC override failed: {seq:?}");
    assert_same_verify_outcome(seq, par, "bundle-explicit-oidc-no-embedded");

    // 2. Explicit --oidc-attestation overrides a broken embedded OIDC attestation.
    let broken_embedded_bundle = dir.join("broken-embedded.pqbundle");
    let broken_vm = BundleVerificationMaterial {
        oidc_attestation: Some(parse_json(r#"{"schema":"broken"}"#).unwrap()),
        ..Default::default()
    };
    fs::write(
        &broken_embedded_bundle,
        PqBundle::from_signature(sig_bytes, broken_vm).to_json_string(),
    )
    .unwrap();
    args.bundle = Some(broken_embedded_bundle);
    let seq = verify_one_with_parallelism(&artifact, &ctx, &args, 1);
    let par = verify_one_with_parallelism(&artifact, &ctx, &args, 4);
    assert!(
        seq.is_ok(),
        "explicit OIDC override over broken embedded failed: {seq:?}"
    );
    assert_same_verify_outcome(seq, par, "bundle-explicit-oidc-overrides-embedded");

    // 3. Malformed explicit --oidc-attestation preserves file path in parse error.
    args.oidc_attestation = Some(bad_att_path.clone());
    let err = verify_one_with_parallelism(&artifact, &ctx, &args, 1).unwrap_err();
    assert!(
        err.to_string()
            .contains(&bad_att_path.display().to_string()),
        "expected explicit attestation path in error, got: {err}"
    );

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn render_signature_bundle_json_matches_pqbundle_to_json_string_byte_for_byte() {
    let key = KeyPair::generate(Profile::Default).unwrap();
    let tlog_key = KeyPair::generate(Profile::Default).unwrap();
    let now_ms = SystemClock.now();
    let data = b"byte-identical bundle rendering\n";
    let (digest, length) =
        ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
    let sig_file = SignatureFile::sign(
        &key,
        digest,
        length,
        Claims::new(now_ms).with_name(b"item.bin"),
    )
    .unwrap();
    let sig_bytes = sig_file.encode().unwrap();
    let oidc_val = parse_json(r#"{"schema":"ordinality.oidc-attestation.v1","k":"v"}"#).unwrap();
    let tlog_val = build_tlog_proof_value(&sig_file, &tlog_key, now_ms);
    let rev_val = build_signed_revocation_value(&key, now_ms);
    let base_vm = BundleVerificationMaterial {
        oidc_attestation: Some(oidc_val),
        tlog_proof: None,
        rfc3161_timestamp_b64: Some("AQID".to_owned()),
        revocation_manifest: Some(rev_val),
    };
    let streamed =
        crate::bundle::render_signature_bundle_json(&sig_bytes, &base_vm, Some(&tlog_val));
    let mut full_vm = base_vm;
    full_vm.tlog_proof = Some(tlog_val);
    let expected = PqBundle::from_signature(sig_bytes, full_vm).to_json_string();
    assert_eq!(streamed, expected);
}
