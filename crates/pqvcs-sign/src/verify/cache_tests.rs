use std::fs;
use std::path::PathBuf;

use super::*;
use crate::display::escape;

fn merkle_node_hash(alg: pqvcs_kernel::hash::HashAlgorithm, left: &[u8], right: &[u8]) -> Vec<u8> {
    alg.digest_slices(&[&[0x01], left, right])
}

/// Builds a complete power-of-two RFC 9162 Merkle tree and returns
/// `(root_hash, per_leaf_inclusion_proofs)`.
fn build_pow2_merkle_tree(
    alg: pqvcs_kernel::hash::HashAlgorithm,
    leaves: &[Vec<u8>],
) -> (Vec<u8>, Vec<Vec<Vec<u8>>>) {
    assert!(!leaves.is_empty() && leaves.len().is_power_of_two());
    let mut levels: Vec<Vec<Vec<u8>>> = vec![leaves.to_vec()];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let next: Vec<Vec<u8>> = prev
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[left, right]| merkle_node_hash(alg, left, right))
            .collect();
        levels.push(next);
    }
    let root = levels.last().unwrap()[0].clone();
    let mut proofs = Vec::with_capacity(leaves.len());
    for leaf_idx in 0..leaves.len() {
        let mut proof = Vec::new();
        let mut idx = leaf_idx;
        for level in &levels[..levels.len() - 1] {
            proof.push(level[idx ^ 1].clone());
            idx /= 2;
        }
        proofs.push(proof);
    }
    (root, proofs)
}

fn test_verify_args(files: Vec<PathBuf>, keys: Vec<KeyId>) -> VerifyArgs {
    VerifyArgs {
        files,
        keys,
        key_files: Vec::new(),
        oidc_issuer: None,
        oidc_repo: None,
        oidc_subject: None,
        oidc_jwks: None,
        oidc_attestation: None,
        offline: true,
        ca_bundle: None,
        tlog_proof: None,
        tlog_key: None,
        tlog_root: None,
        tsa_cert: None,
        revocation_file: None,
        revocation_authorities: Vec::new(),
        sig: None,
        sig_dir: None,
        digest: None,
        profile: None,
        name: None,
        repo: None,
        revision: None,
        tag: None,
        run: None,
    }
}

#[test]
fn single_flight_cache_runs_verifier_once_for_concurrent_misses_and_never_caches_errors() {
    use std::sync::{Arc, Barrier};

    let cache = Arc::new(BatchVerifyCache::default());
    let key = CheckpointCacheKey::compute(
        "ordinality.example/tlog/v1",
        32,
        pqvcs_kernel::hash::HashAlgorithm::Sha384,
        &[0x11; 48],
        1_700_000_000_000,
        &KeyId([0x22; 48]),
        pqvcs_kernel::crypto::SigAlgorithm::CompositeMlDsa87EcdsaP384,
        &[0x33; 64],
        &[0x44; 64],
    );
    let threads = 8usize;
    let barrier = Arc::new(Barrier::new(threads));

    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let barrier = Arc::clone(&barrier);
                scope.spawn(move || {
                    barrier.wait();
                    cache
                        .get_or_verify_checkpoint(key, || {
                            std::thread::sleep(std::time::Duration::from_millis(15));
                            Ok::<(), &'static str>(())
                        })
                        .unwrap();
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    });
    assert_eq!(cache.tlog_checkpoint_verifications(), 1);
    assert!(cache.contains_checkpoint(&key));

    // Errors must never be cached.
    let bad_key = CheckpointCacheKey::compute(
        "ordinality.example/tlog/v1",
        32,
        pqvcs_kernel::hash::HashAlgorithm::Sha384,
        &[0x99; 48],
        1_700_000_000_000,
        &KeyId([0x22; 48]),
        pqvcs_kernel::crypto::SigAlgorithm::CompositeMlDsa87EcdsaP384,
        &[0x33; 64],
        &[0x44; 64],
    );
    for expected_calls in 2..=4usize {
        let err = cache
            .get_or_verify_checkpoint(bad_key, || Err::<(), &'static str>("bad checkpoint"))
            .unwrap_err();
        assert_eq!(err, "bad checkpoint");
        assert!(!cache.contains_checkpoint(&bad_key));
        assert_eq!(cache.tlog_checkpoint_verifications(), expected_calls);
    }
}

#[test]
fn backend_batch_verify_shared_32_leaf_tlog_checkpoint_verifies_once() {
    use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::merkle::leaf_hash;

    use crate::tlog::{render_tlog_proof_json, tlog_checkpoint_payload, tlog_leaf_payload};

    let dir = std::env::temp_dir().join(format!("pqvcs-sign-tlog-batch-32-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let signer = KeyPair::generate(Profile::Default).unwrap();
    let log_key = KeyPair::generate(Profile::Default).unwrap();
    let file_count = 32usize;
    let integrated_time_ms = 1_750_000_000_000u64;
    let checkpoint_time_ms = integrated_time_ms + 100;
    let origin = "ordinality.example/tlog/v1";

    let mut files = Vec::with_capacity(file_count);
    let mut statement_ids = Vec::with_capacity(file_count);
    let mut leaves = Vec::with_capacity(file_count);
    for i in 0..file_count {
        let name = format!("artifact-{i:02}.bin");
        let path = dir.join(&name);
        let data = vec![u8::try_from(i).unwrap(); 1024 + i * 17];
        fs::write(&path, &data).unwrap();
        let (digest, length) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let sig_file = SignatureFile::sign(
            &signer,
            digest,
            length,
            Claims::new(integrated_time_ms).with_name(name.as_bytes()),
        )
        .unwrap();
        let stmt_id = sig_file.statement_id().unwrap().to_string();
        let leaf = leaf_hash(
            HashAlgorithm::Sha384,
            &tlog_leaf_payload(&sig_file.signed.payload, integrated_time_ms),
        );
        let sig_bytes = sig_file.encode().unwrap();
        fs::write(dir.join(format!("{name}.pqsig")), sig_bytes).unwrap();
        files.push(path);
        statement_ids.push(stmt_id);
        leaves.push(leaf);
    }

    let (root, proofs) = build_pow2_merkle_tree(HashAlgorithm::Sha384, &leaves);
    let root_hex = hex::encode(&root);
    let cp_payload = tlog_checkpoint_payload(
        origin,
        file_count as u64,
        HashAlgorithm::Sha384,
        &root,
        checkpoint_time_ms,
    );
    let cp_sig = log_key.sign(&cp_payload).unwrap();

    for (i, (stmt_id, proof)) in statement_ids.iter().zip(proofs.iter()).enumerate() {
        let proof_json = render_tlog_proof_json(
            stmt_id,
            i as u64,
            integrated_time_ms,
            proof,
            origin,
            file_count as u64,
            HashAlgorithm::Sha384,
            &root,
            checkpoint_time_ms,
            log_key.public(),
            &cp_sig,
        );
        fs::write(
            dir.join(format!("artifact-{i:02}.bin.pqsig.tlog.json")),
            proof_json,
        )
        .unwrap();
    }

    let mut args = test_verify_args(files.clone(), vec![signer.key_id()]);
    args.tlog_key = Some(log_key.key_id());
    args.tlog_root = Some(root_hex.clone());

    let ctx = VerifyContext {
        pins: vec![signer.key_id()],
        revocations: None,
        oidc_jwks: None,
        oidc_mode: false,
        tsa_keys: None,
        tlog_key: Some(log_key.key_id()),
        tlog_root: Some(root_hex.clone()),
        require_tlog: true,
        batch_cache: BatchVerifyCache::default(),
    };

    let outcomes = verify_batch_with_workers(&files, &ctx, &args, 4);
    assert_eq!(outcomes.len(), file_count);
    for (i, outcome) in outcomes.into_iter().enumerate() {
        let (_, _, _, tlog) = outcome.unwrap_or_else(|e| panic!("file {i} failed: {e}"));
        let tlog = tlog.expect("expected verified tlog proof");
        assert_eq!(tlog.log_index, i as u64);
        assert_eq!(tlog.tree_size, file_count as u64);
        assert_eq!(tlog.root_hash_hex, root_hex);
        assert_eq!(tlog.log_key_id, log_key.key_id());
    }
    assert_eq!(
        ctx.batch_cache.tlog_checkpoint_verifications(),
        1,
        "shared checkpoint signature must be verified exactly once across 32 files"
    );

    // Negative check 1: even with a pre-warmed cache hit, wrong --tlog-key and
    // wrong --tlog-root must still fail.
    let first_sig = fs::read(dir.join("artifact-00.bin.pqsig")).unwrap();
    let first_sf = SignatureFile::decode(&first_sig).unwrap();
    let first_stmt_id = first_sf.statement_id().unwrap();
    let first_tlog = dir.join("artifact-00.bin.pqsig.tlog.json");

    let wrong_key = KeyPair::generate(Profile::Default).unwrap().key_id();
    let err_key = verify_tlog_proof_file_cached(
        &first_tlog,
        &first_sig,
        &first_sf.signed.payload,
        &first_stmt_id,
        Some(&wrong_key),
        Some(&root_hex),
        &ctx.batch_cache,
    )
    .unwrap_err();
    assert_eq!(err_key.stable_kind(), "tlog_verification_failed");

    let err_root = verify_tlog_proof_file_cached(
        &first_tlog,
        &first_sig,
        &first_sf.signed.payload,
        &first_stmt_id,
        Some(&log_key.key_id()),
        Some(&"00".repeat(48)),
        &ctx.batch_cache,
    )
    .unwrap_err();
    assert_eq!(err_root.stable_kind(), "tlog_verification_failed");

    // Negative check 2: tamper checkpoint signature on file 7 and inclusion
    // proof on file 19; valid files still pass while affected files fail.
    let p7_path = dir.join("artifact-07.bin.pqsig.tlog.json");
    let p7_raw = fs::read_to_string(&p7_path).unwrap();
    let sig_hex = hex::encode(cp_sig.bytes());
    let mut bad_sig_bytes = cp_sig.bytes().to_vec();
    bad_sig_bytes[0] ^= 0xff;
    let bad_sig_hex = hex::encode(&bad_sig_bytes);
    fs::write(&p7_path, p7_raw.replace(&sig_hex, &bad_sig_hex)).unwrap();

    let p19_path = dir.join("artifact-19.bin.pqsig.tlog.json");
    let p19_raw = fs::read_to_string(&p19_path).unwrap();
    let orig_sib_hex = hex::encode(&proofs[19][0]);
    let mut bad_sib = proofs[19][0].clone();
    bad_sib[0] ^= 0xff;
    let bad_sib_hex = hex::encode(&bad_sib);
    fs::write(&p19_path, p19_raw.replace(&orig_sib_hex, &bad_sib_hex)).unwrap();

    let ctx2 = VerifyContext {
        pins: vec![signer.key_id()],
        revocations: None,
        oidc_jwks: None,
        oidc_mode: false,
        tsa_keys: None,
        tlog_key: Some(log_key.key_id()),
        tlog_root: Some(root_hex),
        require_tlog: true,
        batch_cache: BatchVerifyCache::default(),
    };
    let outcomes2 = verify_batch_with_workers(&files, &ctx2, &args, 4);
    for (i, outcome) in outcomes2.into_iter().enumerate() {
        match i {
            7 | 19 => {
                let err = outcome.unwrap_err();
                assert_eq!(err.stable_kind(), "tlog_verification_failed", "file {i}");
            }
            _ => {
                outcome.unwrap_or_else(|e| panic!("file {i} should succeed: {e}"));
            }
        }
    }
    // 1 valid checkpoint + 1 failed tampered checkpoint attempt (never cached).
    assert_eq!(ctx2.batch_cache.tlog_checkpoint_verifications(), 2);

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn backend_batch_verify_shared_oidc_attestation_verifies_once_and_enforces_window() {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_FIXED_SIGNING};
    use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::hash::HashAlgorithm;

    use crate::base64::encode_standard;
    use crate::json::Json;
    use crate::oidc::{OfflineJwks, OIDC_ATTESTATION_SCHEMA, OIDC_AUDIENCE_PREFIX};

    let encode_url_no_pad = |data: &[u8]| {
        encode_standard(data)
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_owned()
    };

    let dir = std::env::temp_dir().join(format!("pqvcs-sign-oidc-batch-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // Generate P-256 OIDC issuer key and offline JWKS.
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let oidc_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
    let pub_uncompressed = oidc_kp.public_key().as_ref();
    let x_b64 = encode_url_no_pad(&pub_uncompressed[1..33]);
    let y_b64 = encode_url_no_pad(&pub_uncompressed[33..65]);
    let jwks_json = format!(
        r#"{{"keys":[{{"kty":"EC","crv":"P-256","alg":"ES256","kid":"batch-kid","x":"{x_b64}","y":"{y_b64}"}}]}}"#
    );
    let offline_jwks = OfflineJwks::parse(&jwks_json).unwrap();
    let issuer = "https://oidc.example.test";
    let repo = "Ordinality-Labs/ordinality";

    // Generate ephemeral signing key and build shared oidc-attestation.json.
    let eph = KeyPair::generate(Profile::Default).unwrap();
    let eph_id_hex = hex::encode(eph.key_id().as_bytes());
    let nbf = 1_750_000_000u64;
    let exp = nbf + 600;

    let header_b64 = encode_url_no_pad(br#"{"alg":"ES256","kid":"batch-kid","typ":"JWT"}"#);
    let claims_json = format!(
        r#"{{"iss":"{issuer}","sub":"repo:{repo}:ref:refs/heads/main","aud":"{OIDC_AUDIENCE_PREFIX}{eph_id_hex}","repository":"{repo}","nbf":{nbf},"iat":{nbf},"exp":{exp}}}"#
    );
    let claims_b64 = encode_url_no_pad(claims_json.as_bytes());
    let signing_input = format!("{header_b64}.{claims_b64}");
    let jwt_sig = oidc_kp.sign(&rng, signing_input.as_bytes()).unwrap();
    let jwt = format!("{signing_input}.{}", encode_url_no_pad(jwt_sig.as_ref()));

    let created_at_ms = nbf * 1000;
    let mut binding = Vec::new();
    binding.extend_from_slice(b"pqvcs/oidc-attestation/v1\0");
    binding.extend_from_slice(&(eph.key_id().as_bytes().len() as u32).to_be_bytes());
    binding.extend_from_slice(eph.key_id().as_bytes());
    binding.extend_from_slice(&(jwt.len() as u32).to_be_bytes());
    binding.extend_from_slice(jwt.as_bytes());
    binding.extend_from_slice(&0u32.to_be_bytes());
    binding.extend_from_slice(&created_at_ms.to_be_bytes());
    let binding_sig = eph.sign(&binding).unwrap();

    let att_doc = Json::Object(vec![
        ("schema", Json::text(OIDC_ATTESTATION_SCHEMA)),
        ("ephemeral_key_id", Json::text(eph_id_hex)),
        ("ephemeral_algorithm", Json::text(escape(eph.alg().id()))),
        (
            "ephemeral_public_key",
            Json::text(hex::encode(eph.public().encode())),
        ),
        ("oidc_token", Json::text(jwt)),
        ("created_at_ms", Json::Number(created_at_ms)),
        (
            "binding_signature",
            Json::text(hex::encode(binding_sig.bytes())),
        ),
    ])
    .render();
    fs::write(dir.join("oidc-attestation.json"), att_doc).unwrap();

    // Sign 8 files: 7 inside the OIDC validity window, 1 outside (index 5).
    let mut files = Vec::new();
    for i in 0..8usize {
        let name = format!("oidc-item-{i:02}.bin");
        let path = dir.join(&name);
        let data = vec![u8::try_from(i + 1).unwrap(); 1024];
        fs::write(&path, &data).unwrap();
        let (digest, length) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let signing_time_ms = if i == 5 {
            (exp + 1000) * 1000 // Outside [nbf - 300s, exp + 300s]
        } else {
            (nbf + 60 + i as u64) * 1000
        };
        let sig = SignatureFile::sign(
            &eph,
            digest,
            length,
            Claims::new(signing_time_ms).with_name(name.as_bytes()),
        )
        .unwrap()
        .encode()
        .unwrap();
        fs::write(dir.join(format!("{name}.pqsig")), sig).unwrap();
        files.push(path);
    }

    let mut args = test_verify_args(files.clone(), Vec::new());
    args.oidc_issuer = Some(issuer.to_owned());
    args.oidc_repo = Some(repo.to_owned());

    let ctx = VerifyContext {
        pins: Vec::new(),
        revocations: None,
        oidc_jwks: Some(JwksResolver::from_offline_jwks(issuer, offline_jwks)),
        oidc_mode: true,
        tsa_keys: None,
        tlog_key: None,
        tlog_root: None,
        require_tlog: false,
        batch_cache: BatchVerifyCache::default(),
    };

    let outcomes = verify_batch_with_workers(&files, &ctx, &args, 4);
    assert_eq!(outcomes.len(), 8);
    for (i, outcome) in outcomes.into_iter().enumerate() {
        if i == 5 {
            let err = outcome.unwrap_err();
            assert_eq!(err.stable_kind(), "oidc_verification_failed");
            assert!(err.to_string().contains("signing_time"), "{err}");
        } else {
            let (_, _, att, _) = outcome.unwrap_or_else(|e| panic!("file {i} failed: {e}"));
            let att = att.expect("expected verified OIDC attestation");
            assert_eq!(att.key_id, eph.key_id());
            assert_eq!(att.repository.as_deref(), Some(repo));
        }
    }
    assert_eq!(
        ctx.batch_cache.oidc_attestation_verifications(),
        1,
        "shared OIDC attestation must be verified exactly once across all files"
    );

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn rekor_single_flight_cache_runs_verifier_once_for_concurrent_misses_and_never_caches_errors() {
    use std::sync::{Arc, Barrier};

    let cache = Arc::new(BatchVerifyCache::default());
    let sigs = vec![(
        "rekor.sigstore.dev".to_owned(),
        vec![0x01, 0x02, 0x03, 0x04, 0xaa, 0xbb],
    )];
    let key = RekorCheckpointCacheKey::compute(
        "rekor-log-id",
        16,
        &[0x11; 32],
        "rekor.sigstore.dev - 1\n16\nAAAA\n",
        &sigs,
        &[0x22; 32],
    );
    // Mutating note_body or signature bytes must change the cache key.
    let diff_note_key = RekorCheckpointCacheKey::compute(
        "rekor-log-id",
        16,
        &[0x11; 32],
        "rekor.sigstore.dev - 2\n16\nAAAA\n",
        &sigs,
        &[0x22; 32],
    );
    assert_ne!(key, diff_note_key);
    let diff_sig_key = RekorCheckpointCacheKey::compute(
        "rekor-log-id",
        16,
        &[0x11; 32],
        "rekor.sigstore.dev - 1\n16\nAAAA\n",
        &[(
            "rekor.sigstore.dev".to_owned(),
            vec![0x01, 0x02, 0x03, 0x04, 0xaa, 0xbc],
        )],
        &[0x22; 32],
    );
    assert_ne!(key, diff_sig_key);

    let threads = 8usize;
    let barrier = Arc::new(Barrier::new(threads));
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let barrier = Arc::clone(&barrier);
                scope.spawn(move || {
                    barrier.wait();
                    cache
                        .get_or_verify_rekor_checkpoint(key, || {
                            std::thread::sleep(std::time::Duration::from_millis(15));
                            Ok::<(), &'static str>(())
                        })
                        .unwrap();
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    });
    assert_eq!(cache.rekor_checkpoint_verifications(), 1);
    assert!(cache.contains_rekor_checkpoint(&key));

    for expected_calls in 2..=4usize {
        let err = cache
            .get_or_verify_rekor_checkpoint(diff_sig_key, || {
                Err::<(), &'static str>("bad rekor checkpoint")
            })
            .unwrap_err();
        assert_eq!(err, "bad rekor checkpoint");
        assert!(!cache.contains_rekor_checkpoint(&diff_sig_key));
        assert_eq!(cache.rekor_checkpoint_verifications(), expected_calls);
    }
}

fn build_pow2_rfc6962_tree(leaves: &[[u8; 32]]) -> ([u8; 32], Vec<Vec<Vec<u8>>>) {
    use crate::rekor::rfc6962_node_hash;

    assert!(!leaves.is_empty() && leaves.len().is_power_of_two());
    let mut levels: Vec<Vec<[u8; 32]>> = vec![leaves.to_vec()];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let next: Vec<[u8; 32]> = prev
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[left, right]| rfc6962_node_hash(left, right))
            .collect();
        levels.push(next);
    }
    let root = levels.last().unwrap()[0];
    let mut proofs = Vec::with_capacity(leaves.len());
    for leaf_idx in 0..leaves.len() {
        let mut proof = Vec::new();
        let mut idx = leaf_idx;
        for level in &levels[..levels.len() - 1] {
            proof.push(level[idx ^ 1].to_vec());
            idx /= 2;
        }
        proofs.push(proof);
    }
    (root, proofs)
}

fn run_rekor_batch_checkpoint_case(
    label: &str,
    pk_bytes: &[u8],
    sign_checkpoint: impl Fn(&[u8]) -> Vec<u8>,
) {
    use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
    use pqvcs_kernel::crypto::jws::sha256_digest;
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::hash::HashAlgorithm;

    use crate::base64::encode_standard;
    use crate::json::Json;
    use crate::rekor::{
        derive_rekor_key_id, rekor_log_id_for_public_key, rekor_set_payload, rfc6962_leaf_hash,
        REKOR_PROOF_SCHEMA,
    };

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-rekor-batch-{label}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let signer = KeyPair::generate(Profile::Default).unwrap();
    let file_count = 16usize;
    let integrated_time = 1_750_000_000u64;
    let origin = format!("rekor.example.test - {label}");
    let log_id = rekor_log_id_for_public_key(pk_bytes).unwrap();
    let log_key_id = derive_rekor_key_id(label, pk_bytes, &origin);

    let mut files = Vec::with_capacity(file_count);
    let mut stmt_ids = Vec::with_capacity(file_count);
    let mut bodies_b64 = Vec::with_capacity(file_count);
    let mut leaves = Vec::with_capacity(file_count);
    for i in 0..file_count {
        let name = format!("rekor-{i:02}.bin");
        let path = dir.join(&name);
        let data = vec![
            u8::try_from(i.saturating_add(1)).unwrap();
            512usize.saturating_add(i.saturating_mul(13))
        ];
        fs::write(&path, &data).unwrap();
        let (digest, length) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let sig_file = SignatureFile::sign(
            &signer,
            digest,
            length,
            Claims::new(integrated_time.saturating_mul(1000)).with_name(name.as_bytes()),
        )
        .unwrap();
        let stmt_id = sig_file.statement_id().unwrap().to_string();
        let stmt_sha256_hex = hex::encode(sha256_digest(&sig_file.signed.payload));
        let body_bytes = format!(
            r#"{{"apiVersion":"0.0.1","kind":"hashedrekord","spec":{{"data":{{"hash":{{"algorithm":"sha256","value":"{stmt_sha256_hex}"}}}}}}}}"#
        )
        .into_bytes();
        let leaf = rfc6962_leaf_hash(&body_bytes);
        let body_b64 = encode_standard(&body_bytes);
        fs::write(
            dir.join(format!("{name}.pqsig")),
            sig_file.encode().unwrap(),
        )
        .unwrap();
        files.push(path);
        stmt_ids.push(stmt_id);
        bodies_b64.push(body_b64);
        leaves.push(leaf);
    }

    let (root, proofs) = build_pow2_rfc6962_tree(&leaves);
    let root_hex = hex::encode(root);
    let note_body = format!("{origin}\n{file_count}\n{}\n", encode_standard(&root));
    let cp_sig = sign_checkpoint(note_body.as_bytes());
    let mut sig_with_hint = vec![0x01, 0x02, 0x03, 0x04];
    sig_with_hint.extend_from_slice(&cp_sig);
    let sig_b64 = encode_standard(&sig_with_hint);
    let checkpoint = format!("{note_body}\n\u{2014} rekor.example.test {sig_b64}\n");

    let render_proof = |i: usize, cp: &str, hashes: &[Vec<u8>]| -> String {
        let hashes_json: Vec<Json> = hashes.iter().map(|h| Json::text(hex::encode(h))).collect();
        let set_payload = rekor_set_payload(&bodies_b64[i], integrated_time, &log_id, i as u64);
        let set_b64 = encode_standard(&sign_checkpoint(&set_payload));
        Json::Object(vec![
            ("schema", Json::text(REKOR_PROOF_SCHEMA)),
            ("statement_id", Json::text(&stmt_ids[i])),
            ("uuid", Json::text(format!("uuid-{i:02}"))),
            ("log_id", Json::text(&log_id)),
            ("log_index", Json::Number(i as u64)),
            ("integrated_time", Json::Number(integrated_time)),
            ("body", Json::text(&bodies_b64[i])),
            ("signed_entry_timestamp", Json::text(set_b64)),
            ("checkpoint_key_algorithm", Json::text(label)),
            ("checkpoint_public_key", Json::text(hex::encode(pk_bytes))),
            (
                "inclusion_proof",
                Json::Object(vec![
                    ("log_index", Json::Number(i as u64)),
                    ("tree_size", Json::Number(file_count as u64)),
                    ("root_hash", Json::text(&root_hex)),
                    ("hashes", Json::Array(hashes_json)),
                    ("checkpoint", Json::text(cp)),
                ]),
            ),
        ])
        .render()
    };

    for (i, proof) in proofs.iter().enumerate() {
        fs::write(
            dir.join(format!("rekor-{i:02}.bin.pqsig.tlog.json")),
            render_proof(i, &checkpoint, proof),
        )
        .unwrap();
    }

    let mut args = test_verify_args(files.clone(), vec![signer.key_id()]);
    args.tlog_key = Some(log_key_id);
    args.tlog_root = Some(root_hex.clone());

    let ctx = VerifyContext {
        pins: vec![signer.key_id()],
        revocations: None,
        oidc_jwks: None,
        oidc_mode: false,
        tsa_keys: None,
        tlog_key: Some(log_key_id),
        tlog_root: Some(root_hex.clone()),
        require_tlog: true,
        batch_cache: BatchVerifyCache::default(),
    };

    let outcomes = verify_batch_with_workers(&files, &ctx, &args, 4);
    assert_eq!(outcomes.len(), file_count);
    for (i, outcome) in outcomes.into_iter().enumerate() {
        let (_, _, _, tlog) = outcome.unwrap_or_else(|e| panic!("{label} file {i} failed: {e}"));
        let tlog = tlog.expect("expected verified rekor proof");
        assert_eq!(tlog.log_index, i as u64);
        assert_eq!(tlog.tree_size, file_count as u64);
        assert_eq!(tlog.root_hash_hex, root_hex);
        assert_eq!(tlog.log_key_id, log_key_id);
    }
    assert_eq!(
        ctx.batch_cache.rekor_checkpoint_verifications(),
        1,
        "{label}: shared Rekor checkpoint signature must be verified exactly once across {file_count} files"
    );

    // Negative check 1: wrong --tlog-key and wrong --tlog-root must still fail on cache hit.
    let first_sig = fs::read(dir.join("rekor-00.bin.pqsig")).unwrap();
    let first_sf = SignatureFile::decode(&first_sig).unwrap();
    let first_stmt_id = first_sf.statement_id().unwrap();
    let first_tlog = dir.join("rekor-00.bin.pqsig.tlog.json");

    let wrong_key = KeyPair::generate(Profile::Default).unwrap().key_id();
    let err_key = verify_tlog_proof_file_cached(
        &first_tlog,
        &first_sig,
        &first_sf.signed.payload,
        &first_stmt_id,
        Some(&wrong_key),
        Some(&root_hex),
        &ctx.batch_cache,
    )
    .unwrap_err();
    assert_eq!(err_key.stable_kind(), "tlog_verification_failed");

    let err_root = verify_tlog_proof_file_cached(
        &first_tlog,
        &first_sig,
        &first_sf.signed.payload,
        &first_stmt_id,
        Some(&log_key_id),
        Some(&"00".repeat(32)),
        &ctx.batch_cache,
    )
    .unwrap_err();
    assert_eq!(err_root.stable_kind(), "tlog_verification_failed");

    // Negative check 2: tamper checkpoint signature on file 3 and inclusion proof on file 11.
    let mut bad_sig = sig_with_hint;
    if let Some(last) = bad_sig.last_mut() {
        *last ^= 0xff;
    }
    let bad_cp = format!(
        "{note_body}\n\u{2014} rekor.example.test {}\n",
        encode_standard(&bad_sig)
    );
    fs::write(
        dir.join("rekor-03.bin.pqsig.tlog.json"),
        render_proof(3, &bad_cp, &proofs[3]),
    )
    .unwrap();

    let mut bad_proof11 = proofs[11].clone();
    bad_proof11[0][0] ^= 0xff;
    fs::write(
        dir.join("rekor-11.bin.pqsig.tlog.json"),
        render_proof(11, &checkpoint, &bad_proof11),
    )
    .unwrap();

    let ctx2 = VerifyContext {
        pins: vec![signer.key_id()],
        revocations: None,
        oidc_jwks: None,
        oidc_mode: false,
        tsa_keys: None,
        tlog_key: Some(log_key_id),
        tlog_root: Some(root_hex),
        require_tlog: true,
        batch_cache: BatchVerifyCache::default(),
    };
    let outcomes2 = verify_batch_with_workers(&files, &ctx2, &args, 4);
    for (i, outcome) in outcomes2.into_iter().enumerate() {
        match i {
            3 | 11 => {
                let err = outcome.unwrap_err();
                assert_eq!(
                    err.stable_kind(),
                    "tlog_verification_failed",
                    "{label} file {i}"
                );
            }
            _ => {
                outcome.unwrap_or_else(|e| panic!("{label} file {i} should succeed: {e}"));
            }
        }
    }
    // 1 valid checkpoint + 1 failed tampered checkpoint attempt (never cached).
    assert_eq!(
        ctx2.batch_cache.rekor_checkpoint_verifications(),
        2,
        "{label}"
    );

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn backend_batch_verify_shared_rekor_checkpoint_verifies_once_ecdsa_p256_and_ed25519() {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
    use pqvcs_kernel::crypto::jws::Ed25519SigningKey;

    let rng = SystemRandom::new();
    let p256_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let p256_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, p256_pkcs8.as_ref()).unwrap();
    run_rekor_batch_checkpoint_case("ecdsa-p256", p256_kp.public_key().as_ref(), |msg| {
        p256_kp.sign(&rng, msg).unwrap().as_ref().to_vec()
    });

    let ed_kp = Ed25519SigningKey::generate().unwrap();
    run_rekor_batch_checkpoint_case("ed25519", &ed_kp.public_key_bytes(), |msg| {
        ed_kp.sign(msg).to_vec()
    });
}

#[test]
fn backend_batch_verify_checks_tlog_before_artifact_matching_single_file_order() {
    use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::merkle::leaf_hash;

    use crate::tlog::{render_tlog_proof_json, tlog_checkpoint_payload, tlog_leaf_payload};

    let dir = std::env::temp_dir().join(format!("pqvcs-sign-tlog-ord-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let (signer, unpinned, log_key) = (
        KeyPair::generate(Profile::Default).unwrap(),
        KeyPair::generate(Profile::Default).unwrap(),
        KeyPair::generate(Profile::Default).unwrap(),
    );
    let (file_count, integrated_ms, checkpoint_ms) =
        (4usize, 1_750_000_000_000u64, 1_750_000_000_100u64);
    let origin = "ordinality.example/tlog/v1";

    let (mut files, mut statement_ids, mut leaves) = (Vec::new(), Vec::new(), Vec::new());
    for i in 0..file_count {
        let name = format!("order-{i:02}.bin");
        let path = dir.join(&name);
        let data = vec![u8::try_from(i + 1).unwrap(); 1024 + i * 19];
        fs::write(&path, &data).unwrap();
        let (digest, len) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let sf = SignatureFile::sign(
            if i == 3 { &unpinned } else { &signer },
            digest,
            len,
            Claims::new(integrated_ms).with_name(name.as_bytes()),
        )
        .unwrap();
        statement_ids.push(sf.statement_id().unwrap().to_string());
        leaves.push(leaf_hash(
            HashAlgorithm::Sha384,
            &tlog_leaf_payload(&sf.signed.payload, integrated_ms),
        ));
        fs::write(dir.join(format!("{name}.pqsig")), sf.encode().unwrap()).unwrap();
        files.push(path);
    }

    let (root, proofs) = build_pow2_merkle_tree(HashAlgorithm::Sha384, &leaves);
    let root_hex = hex::encode(&root);
    let cp_payload = tlog_checkpoint_payload(
        origin,
        file_count as u64,
        HashAlgorithm::Sha384,
        &root,
        checkpoint_ms,
    );
    let cp_sig = log_key.sign(&cp_payload).unwrap();

    for (i, (stmt_id, proof)) in statement_ids.iter().zip(proofs.iter()).enumerate() {
        let json = render_tlog_proof_json(
            stmt_id,
            i as u64,
            integrated_ms,
            proof,
            origin,
            file_count as u64,
            HashAlgorithm::Sha384,
            &root,
            checkpoint_ms,
            log_key.public(),
            &cp_sig,
        );
        fs::write(dir.join(format!("order-{i:02}.bin.pqsig.tlog.json")), json).unwrap();
    }

    // File 1: tampered artifact + tampered inclusion proof.
    let mut d1 = fs::read(&files[1]).unwrap();
    d1[0] ^= 0xff;
    fs::write(&files[1], d1).unwrap();
    let p1 = dir.join("order-01.bin.pqsig.tlog.json");
    let mut bad_sib = proofs[1][0].clone();
    bad_sib[0] ^= 0xff;
    fs::write(
        &p1,
        fs::read_to_string(&p1)
            .unwrap()
            .replace(&hex::encode(&proofs[1][0]), &hex::encode(bad_sib)),
    )
    .unwrap();

    // File 2: tampered artifact + missing tlog proof.
    let mut d2 = fs::read(&files[2]).unwrap();
    d2[0] ^= 0xff;
    fs::write(&files[2], d2).unwrap();
    fs::remove_file(dir.join("order-02.bin.pqsig.tlog.json")).unwrap();

    // File 3: unpinned signer key + tampered checkpoint signature.
    let p3 = dir.join("order-03.bin.pqsig.tlog.json");
    let mut bad_sig = cp_sig.bytes().to_vec();
    bad_sig[0] ^= 0xff;
    fs::write(
        &p3,
        fs::read_to_string(&p3)
            .unwrap()
            .replace(&hex::encode(cp_sig.bytes()), &hex::encode(bad_sig)),
    )
    .unwrap();

    let mut args = test_verify_args(files.clone(), vec![signer.key_id()]);
    args.tlog_key = Some(log_key.key_id());
    args.tlog_root = Some(root_hex.clone());
    let make_ctx = || VerifyContext {
        pins: vec![signer.key_id()],
        revocations: None,
        oidc_jwks: None,
        oidc_mode: false,
        tsa_keys: None,
        tlog_key: Some(log_key.key_id()),
        tlog_root: Some(root_hex.clone()),
        require_tlog: true,
        batch_cache: BatchVerifyCache::default(),
    };

    for workers in [1usize, 2usize] {
        let ctx = make_ctx();
        let outcomes = verify_batch_with_workers(&files, &ctx, &args, workers);
        assert!(
            outcomes[0].is_ok(),
            "workers={workers}: valid file 0 should pass"
        );
        for (idx, outcome) in outcomes.into_iter().enumerate().skip(1) {
            let err = outcome.unwrap_err();
            assert_eq!(
                err.stable_kind(),
                "tlog_verification_failed",
                "workers={workers} file {idx}: {err}"
            );
        }
        assert_eq!(ctx.batch_cache.tlog_checkpoint_verifications(), 2);
    }

    let single_ctx = make_ctx();
    for parallelism in [1usize, 2usize] {
        for (idx, file) in files.iter().enumerate().skip(1) {
            let err =
                verify_one_with_parallelism(file, &single_ctx, &args, parallelism).unwrap_err();
            assert_eq!(
                err.stable_kind(),
                "tlog_verification_failed",
                "single p={parallelism} file {idx}: {err}"
            );
        }
    }

    fs::remove_dir_all(&dir).unwrap();
}
