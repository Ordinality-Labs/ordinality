use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile, Signature};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;

use crate::sign::SIGNATURE_SUFFIX;

use super::super::verify_one_with_parallelism;
use super::{
    assert_same_verify_outcome, build_test_oidc_fixture, make_test_jwks_resolver, make_verify_args,
    make_verify_ctx, write_test_tlog_proof, OIDC_POOL_TEST_LOCK,
};

#[test]
fn backend_verify_one_oidc_overlap_matches_serial_and_preserves_error_precedence() {
    let _pool_guard = OIDC_POOL_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-verify-one-oidc-overlap-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let issuer = "https://token.actions.githubusercontent.com";
    let repo = "Ordinality-Labs/demo";
    let eph = KeyPair::generate(Profile::Default).unwrap();
    let other_key = KeyPair::generate(Profile::Default).unwrap();
    let tlog_key = KeyPair::generate(Profile::Default).unwrap();
    let now_ms = SystemClock.now();
    let (jwks_json, att_json) = build_test_oidc_fixture(issuer, repo, &eph, now_ms);

    let write_signed =
        |name: &str, signer: &KeyPair, data: &[u8]| -> (PathBuf, PathBuf, SignatureFile) {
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
            let sig_path = dir.join(format!("{name}{SIGNATURE_SUFFIX}"));
            fs::write(&sig_path, sig_file.encode().unwrap()).unwrap();
            let mut att_path = sig_path.as_os_str().to_os_string();
            att_path.push(".oidc.json");
            fs::write(PathBuf::from(att_path), &att_json).unwrap();
            (path, sig_path, sig_file)
        };

    let make_args = |path: &Path, tlog_key_id: Option<KeyId>| {
        make_verify_args(
            vec![path.to_path_buf()],
            Vec::new(),
            tlog_key_id,
            Some(issuer),
            Some(repo),
        )
    };

    let make_ctx = |with_jwks: bool, tlog_key_id: Option<KeyId>| {
        make_verify_ctx(
            Vec::new(),
            with_jwks.then(|| make_test_jwks_resolver(issuer, &jwks_json)),
            true,
            tlog_key_id,
        )
    };

    // 1. Valid OIDC-only and OIDC + tlog (small 64 KiB and large 300 KiB >= 256 KiB).
    for (label, size) in [
        ("oidc-small-64k", 64 * 1024usize),
        ("oidc-large-300k", 300 * 1024usize),
    ] {
        let data = vec![0x5au8; size];
        let (path, sig_path, sig_file) = write_signed(&format!("{label}.bin"), &eph, &data);
        write_test_tlog_proof(&sig_path, &sig_file, &tlog_key, now_ms + 500);

        let oidc_args = make_args(&path, None);
        let oidc_ctx = make_ctx(true, None);
        let seq = verify_one_with_parallelism(&path, &oidc_ctx, &oidc_args, 1);
        let par = verify_one_with_parallelism(&path, &oidc_ctx, &oidc_args, 4);
        assert!(seq.is_ok(), "{label} oidc-only seq failed: {seq:?}");
        assert_same_verify_outcome(seq, par, &format!("{label}-oidc-only"));

        let tlog_args = make_args(&path, Some(tlog_key.key_id()));
        let tlog_ctx = make_ctx(true, Some(tlog_key.key_id()));
        let seq = verify_one_with_parallelism(&path, &tlog_ctx, &tlog_args, 1);
        let par = verify_one_with_parallelism(&path, &tlog_ctx, &tlog_args, 4);
        assert!(seq.is_ok(), "{label} oidc+tlog seq failed: {seq:?}");
        assert_same_verify_outcome(seq, par, &format!("{label}-oidc-tlog"));
    }

    // 2. OIDC key mismatch: KeyNotPinned wins over BadSignature/DigestMismatch; missing file wins over KeyNotPinned.
    let mismatch_data = vec![0x6bu8; 64 * 1024];
    let (mm_path, mm_sig_path, mut mm_sig) =
        write_signed("oidc-mismatch.bin", &other_key, &mismatch_data);
    let mut bad_sig_bytes = mm_sig.signed.signature.bytes().to_vec();
    bad_sig_bytes[0] ^= 0xff;
    mm_sig.signed.signature = Signature::new(mm_sig.signed.signature.alg(), bad_sig_bytes);
    fs::write(&mm_sig_path, mm_sig.encode().unwrap()).unwrap();
    fs::write(&mm_path, b"tampered").unwrap();

    let mm_args = make_args(&mm_path, None);
    let mm_ctx = make_ctx(true, None);
    let seq = verify_one_with_parallelism(&mm_path, &mm_ctx, &mm_args, 1);
    let par = verify_one_with_parallelism(&mm_path, &mm_ctx, &mm_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "key_not_pinned");
    assert_same_verify_outcome(seq, par, "oidc-key-mismatch");

    fs::remove_file(&mm_path).unwrap();
    let seq = verify_one_with_parallelism(&mm_path, &mm_ctx, &mm_args, 1);
    let par = verify_one_with_parallelism(&mm_path, &mm_ctx, &mm_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "io_error");
    assert_same_verify_outcome(seq, par, "oidc-key-mismatch-missing-file");

    // 3. Malformed .pqsig: Malformed wins when artifact exists; io_error wins when artifact is missing.
    let (mal_path, mal_sig_path, _) = write_signed("oidc-malformed.bin", &eph, b"payload");
    fs::write(&mal_sig_path, b"not-a-valid-pqsig").unwrap();
    let mal_args = make_args(&mal_path, None);
    let mal_ctx = make_ctx(true, None);
    let seq = verify_one_with_parallelism(&mal_path, &mal_ctx, &mal_args, 1);
    let par = verify_one_with_parallelism(&mal_path, &mal_ctx, &mal_args, 4);
    assert_eq!(
        seq.as_ref().unwrap_err().stable_kind(),
        "malformed_signature"
    );
    assert_same_verify_outcome(seq, par, "oidc-malformed-pqsig");

    fs::remove_file(&mal_path).unwrap();
    let seq = verify_one_with_parallelism(&mal_path, &mal_ctx, &mal_args, 1);
    let par = verify_one_with_parallelism(&mal_path, &mal_ctx, &mal_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "io_error");
    assert_same_verify_outcome(seq, par, "oidc-malformed-pqsig-missing-file");

    // 4. Simultaneous OIDC, tlog, and artifact failures: OIDC wins first, then tlog.
    let mut mm_tlog_path = mm_sig_path.as_os_str().to_os_string();
    mm_tlog_path.push(".tlog.json");
    fs::write(PathBuf::from(&mm_tlog_path), "{bad json").unwrap();

    let sim_args = make_args(&mm_path, Some(tlog_key.key_id()));
    let bad_oidc_ctx = make_ctx(false, Some(tlog_key.key_id()));
    let seq = verify_one_with_parallelism(&mm_path, &bad_oidc_ctx, &sim_args, 1);
    let par = verify_one_with_parallelism(&mm_path, &bad_oidc_ctx, &sim_args, 4);
    assert_eq!(
        seq.as_ref().unwrap_err().stable_kind(),
        "oidc_verification_failed"
    );
    assert_same_verify_outcome(seq, par, "simultaneous-oidc-tlog-artifact-oidc-wins");

    let valid_oidc_bad_tlog_ctx = make_ctx(true, Some(tlog_key.key_id()));
    let seq = verify_one_with_parallelism(&mm_path, &valid_oidc_bad_tlog_ctx, &sim_args, 1);
    let par = verify_one_with_parallelism(&mm_path, &valid_oidc_bad_tlog_ctx, &sim_args, 4);
    assert_eq!(
        seq.as_ref().unwrap_err().stable_kind(),
        "tlog_verification_failed"
    );
    assert_same_verify_outcome(
        seq,
        par,
        "simultaneous-valid-oidc-bad-tlog-artifact-tlog-wins",
    );

    fs::remove_dir_all(&dir).unwrap();
}
