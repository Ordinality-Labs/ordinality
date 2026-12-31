use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::merkle::leaf_hash;

use crate::sign::SIGNATURE_SUFFIX;
use crate::tlog::{render_tlog_proof_json, tlog_checkpoint_payload, tlog_leaf_payload};

use super::super::{
    parallelism_probe_count, reset_parallelism_probe_count, verify_one, BatchVerifyCache,
    VerifyArgs, VerifyContext,
};

#[test]
fn verify_one_defers_available_parallelism_probe_past_thresholds() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-verify-one-defer-probe-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let key = KeyPair::generate(Profile::Default).unwrap();
    let tlog_key = KeyPair::generate(Profile::Default).unwrap();

    let write_signed = |name: &str, data: &[u8]| -> (PathBuf, PathBuf, SignatureFile) {
        let path = dir.join(name);
        fs::write(&path, data).unwrap();
        let (digest, length) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let sig_file = SignatureFile::sign(
            &key,
            digest,
            length,
            Claims::new(1_700_000_000_000).with_name(name.as_bytes()),
        )
        .unwrap();
        let sig_path = dir.join(format!("{name}{SIGNATURE_SUFFIX}"));
        fs::write(&sig_path, sig_file.encode().unwrap()).unwrap();
        (path, sig_path, sig_file)
    };

    let (small_path, small_sig_path, small_sig_file) = write_signed("small.txt", b"hello world\n");
    let (large_path, _, _) = write_signed("large.bin", &vec![0x5au8; 300 * 1024]);

    let make_args = |path: &Path, tlog_key_id: Option<KeyId>, oidc_repo: Option<&str>| VerifyArgs {
        files: vec![path.to_path_buf()],
        keys: vec![pqvcs_sign_cli_schema::KeyIdArg(key.key_id().0)],
        key_files: Vec::new(),
        oidc_issuer: None,
        oidc_repo: oidc_repo.map(str::to_owned),
        oidc_subject: None,
        oidc_jwks: None,
        oidc_attestation: None,
        offline: true,
        ca_bundle: None,
        tlog_proof: None,
        tlog_key: tlog_key_id.map(|id| pqvcs_sign_cli_schema::KeyIdArg(id.0)),
        tlog_root: None,
        tsa_cert: None,
        revocation_file: None,
        revocation_authorities: Vec::new(),
        sig: None,
        sig_dir: None,
        bundle: None,
        digest: None,
        profile: None,
        name: None,
        repo: None,
        revision: None,
        tag: None,
        run: None,
    };

    let plain_ctx = VerifyContext {
        pins: vec![key.key_id()],
        revocations: None,
        oidc_jwks: None,
        oidc_mode: false,
        tsa_keys: None,
        tlog_key: None,
        tlog_root: None,
        require_tlog: false,
        batch_cache: BatchVerifyCache::default(),
    };

    // 1. Small plain file (< 256 KiB, OIDC off, no tlog anchor): zero probes.
    let small_args = make_args(&small_path, None, None);
    reset_parallelism_probe_count();
    verify_one(&small_path, &plain_ctx, &small_args).unwrap();
    assert_eq!(
        parallelism_probe_count(),
        0,
        "small plain verify_one must not probe available_parallelism()"
    );

    // 2. Large plain file (>= 256 KiB): probes available_parallelism() once.
    let large_args = make_args(&large_path, None, None);
    reset_parallelism_probe_count();
    verify_one(&large_path, &plain_ctx, &large_args).unwrap();
    assert_eq!(
        parallelism_probe_count(),
        1,
        "large verify_one must probe available_parallelism() once"
    );

    // 3. Small file with tlog anchor: probes available_parallelism() once.
    let stmt_id = small_sig_file.statement_id().unwrap().to_string();
    let integrated_time_ms = 1_700_000_000_500u64;
    let leaf_payload = tlog_leaf_payload(&small_sig_file.signed.payload, integrated_time_ms);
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
    let proof_json = render_tlog_proof_json(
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
    let mut proof_path = small_sig_path.as_os_str().to_os_string();
    proof_path.push(".tlog.json");
    fs::write(PathBuf::from(proof_path), proof_json).unwrap();

    let tlog_args = make_args(&small_path, Some(tlog_key.key_id()), None);
    let tlog_ctx = VerifyContext {
        pins: vec![key.key_id()],
        revocations: None,
        oidc_jwks: None,
        oidc_mode: false,
        tsa_keys: None,
        tlog_key: Some(tlog_key.key_id()),
        tlog_root: None,
        require_tlog: true,
        batch_cache: BatchVerifyCache::default(),
    };
    reset_parallelism_probe_count();
    verify_one(&small_path, &tlog_ctx, &tlog_args).unwrap();
    assert_eq!(
        parallelism_probe_count(),
        1,
        "tlog-anchored verify_one must probe available_parallelism() once"
    );

    // 4. Small file with OIDC mode enabled: probes available_parallelism() once.
    let oidc_args = make_args(&small_path, None, Some("owner/repo"));
    let oidc_ctx = VerifyContext {
        pins: Vec::new(),
        revocations: None,
        oidc_jwks: None,
        oidc_mode: true,
        tsa_keys: None,
        tlog_key: None,
        tlog_root: None,
        require_tlog: false,
        batch_cache: BatchVerifyCache::default(),
    };
    reset_parallelism_probe_count();
    let err = verify_one(&small_path, &oidc_ctx, &oidc_args).unwrap_err();
    assert_eq!(err.stable_kind(), "oidc_verification_failed");
    assert_eq!(
        parallelism_probe_count(),
        1,
        "OIDC verify_one must probe available_parallelism() once"
    );

    fs::remove_dir_all(&dir).unwrap();
}
