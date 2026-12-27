use std::fs;

use super::*;

#[test]
fn key_file_parses_hex_comments_and_blank_lines() {
    let k1 = "01".repeat(48);
    let k2 = "AB".repeat(48);
    let content = format!(
        "# Release signing keys\n\n  {k1}  \r\n# inline comment below\n{k2} # 2026 key\n   \n"
    );
    let ids = parse_key_file_bytes(Path::new("keys.txt"), content.as_bytes()).unwrap();
    assert_eq!(ids, vec![KeyId([0x01; 48]), KeyId([0xab; 48])]);
}

#[test]
fn key_file_rejects_empty_and_comment_only_files() {
    for content in ["", "   \n\t\r\n", "# only a comment\n# and another\n"] {
        let err = parse_key_file_bytes(Path::new("keys.txt"), content.as_bytes()).unwrap_err();
        assert_eq!(err.stable_kind(), "key_file_error");
        assert!(err.to_string().contains("no Key_IDs"), "{err}");
    }
}

#[test]
fn key_file_rejects_malformed_hex_with_line_number() {
    let valid = "aa".repeat(48);
    let content = format!("# header\n{valid}\nnot-a-valid-key\n");
    let err = parse_key_file_bytes(Path::new("keys.txt"), content.as_bytes()).unwrap_err();
    assert_eq!(err.stable_kind(), "key_file_error");
    let msg = err.to_string();
    assert!(msg.contains("line 3"), "{msg}");
    assert!(msg.contains("96 hexadecimal characters"), "{msg}");
}

#[test]
fn key_file_rejects_invalid_utf8() {
    let err = parse_key_file_bytes(Path::new("keys.txt"), &[0xff, 0xfe]).unwrap_err();
    assert_eq!(err.stable_kind(), "key_file_error");
    assert!(err.to_string().contains("UTF-8"), "{err}");
}

#[test]
fn key_file_rejects_oversized_file() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-key-file-big-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("big.txt");
    fs::write(&path, vec![b'#'; MAX_KEY_FILE_LEN + 1]).unwrap();
    let err = load_key_file(&path).unwrap_err();
    assert_eq!(err.stable_kind(), "key_file_error");
    assert!(err.to_string().contains("64 KiB"), "{err}");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn key_file_handles_empty_and_exact_limit_files() {
    let dir =
        std::env::temp_dir().join(format!("pqvcs-sign-key-file-bounds-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let empty_path = dir.join("empty.txt");
    fs::write(&empty_path, b"").unwrap();
    let err = load_key_file(&empty_path).unwrap_err();
    assert_eq!(err.stable_kind(), "key_file_error");
    assert!(err.to_string().contains("no Key_IDs"), "{err}");

    let exact_path = dir.join("exact.txt");
    let key_hex = "ab".repeat(KeyId::LEN);
    let mut content = format!("{key_hex}\n# ");
    content.push_str(&"x".repeat(MAX_KEY_FILE_LEN - content.len() - 1));
    content.push('\n');
    assert_eq!(content.len(), MAX_KEY_FILE_LEN);
    fs::write(&exact_path, &content).unwrap();
    let ids = load_key_file(&exact_path).unwrap();
    assert_eq!(ids, vec![KeyId([0xab; KeyId::LEN])]);

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn validate_sig_dir_accepts_directory_and_rejects_missing_or_file() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-sig-dir-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    assert!(validate_sig_dir(&dir).is_ok());

    let missing = dir.join("missing");
    let err = validate_sig_dir(&missing).unwrap_err();
    assert_eq!(err.stable_kind(), "sig_dir_error");
    assert!(err.is_verify_setup_error());

    let file = dir.join("regular.txt");
    fs::write(&file, b"hello").unwrap();
    let err = validate_sig_dir(&file).unwrap_err();
    assert_eq!(err.stable_kind(), "sig_dir_error");
    assert!(err.is_verify_setup_error());
    assert!(err.to_string().contains("not a directory"), "{err}");

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn backend_batch_verify_single_and_multi_worker_match_for_mixed_inputs() {
    use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::hash::HashAlgorithm;

    let dir = std::env::temp_dir().join(format!("pqvcs-sign-batch-order-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let key = KeyPair::generate(Profile::Default).unwrap();
    let strict_key = KeyPair::generate(Profile::Strict).unwrap();
    let unpinned_key = KeyPair::generate(Profile::Default).unwrap();
    let pins = vec![key.key_id(), strict_key.key_id()];

    let mut files = Vec::new();
    for i in 0..12usize {
        let name = format!("item-{i:02}.bin");
        let path = dir.join(&name);
        let data = vec![u8::try_from(i).unwrap(); 2048 + i * 31];
        fs::write(&path, &data).unwrap();
        let (digest, length) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let sig_path = dir.join(format!("{name}.pqsig"));
        match i {
            // Missing signature file
            2 => {}
            // Malformed signature file
            5 => {
                fs::write(&sig_path, b"not a valid pqsig").unwrap();
            }
            // Unpinned signer key
            8 => {
                let sig = SignatureFile::sign(
                    &unpinned_key,
                    digest,
                    length,
                    Claims::new(100).with_name(name.as_bytes()),
                )
                .unwrap()
                .encode()
                .unwrap();
                fs::write(&sig_path, sig).unwrap();
            }
            // Tampered artifact bytes (digest mismatch)
            10 => {
                let sig = SignatureFile::sign(
                    &key,
                    digest,
                    length,
                    Claims::new(100).with_name(name.as_bytes()),
                )
                .unwrap()
                .encode()
                .unwrap();
                fs::write(&sig_path, sig).unwrap();
                let mut bad = data;
                bad[0] ^= 0xff;
                fs::write(&path, bad).unwrap();
            }
            // Valid composite or strict artifact
            _ => {
                let signer = if i % 2 == 0 { &key } else { &strict_key };
                let sig = SignatureFile::sign(
                    signer,
                    digest,
                    length,
                    Claims::new(100 + u64::try_from(i).unwrap()).with_name(name.as_bytes()),
                )
                .unwrap()
                .encode()
                .unwrap();
                fs::write(&sig_path, sig).unwrap();
            }
        }
        files.push(path);
    }

    let args = VerifyArgs {
        files: files.clone(),
        keys: pins.clone(),
        key_files: Vec::new(),
        oidc_issuer: None,
        oidc_repo: None,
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
    };
    let ctx = VerifyContext {
        pins,
        revocations: None,
        oidc_jwks: None,
        oidc_mode: false,
        tsa_cert: None,
        tlog_key: None,
        tlog_root: None,
        require_tlog: false,
        batch_cache: BatchVerifyCache::default(),
    };

    let seq = verify_batch_with_workers(&files, &ctx, &args, 1);
    let par = verify_batch_with_workers(&files, &ctx, &args, 4);
    assert_eq!(seq.len(), par.len());
    for (idx, (a, b)) in seq.into_iter().zip(par).enumerate() {
        match (a, b) {
            (Ok(va), Ok(vb)) => assert_eq!(va, vb, "mismatch at index {idx}"),
            (Err(ea), Err(eb)) => {
                assert_eq!(ea.stable_kind(), eb.stable_kind(), "kind mismatch at {idx}");
                assert_eq!(ea.to_string(), eb.to_string(), "msg mismatch at {idx}");
            }
            (a, b) => panic!("outcome mismatch at index {idx}: {a:?} vs {b:?}"),
        }
    }

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn batch_worker_count_enables_parallel_at_two_files() {
    let avail = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    assert_eq!(batch_worker_count(0), 1);
    assert_eq!(batch_worker_count(1), 1);
    assert_eq!(batch_worker_count(2), avail.min(2));
    assert_eq!(batch_worker_count(3), avail.min(3));
    assert_eq!(batch_worker_count(16), avail.min(16));
}

#[test]
fn lpt_order_sorts_descending_and_breaks_ties_by_original_index() {
    assert_eq!(lpt_order([]), Vec::<usize>::new());
    assert_eq!(lpt_order([42]), vec![0]);
    assert_eq!(
        lpt_order([100, 5_000, 100, 10_000, 5_000, 0]),
        vec![3, 1, 4, 0, 2, 5]
    );
    // Large files at the end move to the front while preserving tie order.
    assert_eq!(
        lpt_order([16, 16, 16, 1_000_000, 1_000_000]),
        vec![3, 4, 0, 1, 2]
    );
}

#[test]
fn size_hint_returns_len_for_regular_files_and_zero_otherwise() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-size-hint-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let regular = dir.join("regular.bin");
    fs::write(&regular, vec![0xabu8; 12_345]).unwrap();
    assert_eq!(size_hint(&regular), 12_345);

    let missing = dir.join("does-not-exist.bin");
    assert_eq!(size_hint(&missing), 0);

    let subdir = dir.join("subdir");
    fs::create_dir(&subdir).unwrap();
    assert_eq!(size_hint(&subdir), 0);

    #[cfg(unix)]
    {
        let link = dir.join("link-to-regular.bin");
        std::os::unix::fs::symlink(&regular, &link).unwrap();
        assert_eq!(
            size_hint(&link),
            0,
            "symlink_metadata must not follow symlinks"
        );
    }

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn backend_batch_verify_large_files_last_and_non_regular_match_single_worker() {
    use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::hash::HashAlgorithm;

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-verify-batch-lpt-order-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let key = KeyPair::generate(Profile::Default).unwrap();
    let pins = vec![key.key_id()];

    let sign_file = |path: &Path, data: &[u8]| {
        fs::write(path, data).unwrap();
        let (digest, length) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let name = path.file_name().unwrap().as_encoded_bytes();
        let sig = SignatureFile::sign(&key, digest, length, Claims::new(200).with_name(name))
            .unwrap()
            .encode()
            .unwrap();
        let mut sig_path = path.as_os_str().to_os_string();
        sig_path.push(SIGNATURE_SUFFIX);
        fs::write(PathBuf::from(sig_path), sig).unwrap();
    };

    let small_a = dir.join("a-small.bin");
    sign_file(&small_a, b"tiny-a");

    let missing = dir.join("b-missing.bin");
    let subdir = dir.join("c-dir");
    fs::create_dir(&subdir).unwrap();

    let small_d = dir.join("d-small.bin");
    sign_file(&small_d, b"tiny-d");

    let large_e = dir.join("e-large.bin");
    sign_file(&large_e, &vec![0x5au8; 128 * 1024]);

    let large_f = dir.join("f-large.bin");
    sign_file(&large_f, &vec![0xa5u8; 256 * 1024]);

    let files = vec![small_a, missing, subdir, small_d, large_e, large_f];
    let args = VerifyArgs {
        files: files.clone(),
        keys: pins.clone(),
        key_files: Vec::new(),
        oidc_issuer: None,
        oidc_repo: None,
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
    };

    let ctx = VerifyContext {
        pins,
        revocations: None,
        oidc_jwks: None,
        oidc_mode: false,
        tsa_cert: None,
        tlog_key: None,
        tlog_root: None,
        require_tlog: false,
        batch_cache: BatchVerifyCache::default(),
    };

    let seq = verify_batch_with_workers(&files, &ctx, &args, 1);
    let par = verify_batch_with_workers(&files, &ctx, &args, 4);
    assert_eq!(seq.len(), files.len());
    assert_eq!(seq.len(), par.len());
    for (idx, (a, b)) in seq.into_iter().zip(par).enumerate() {
        match (a, b) {
            (Ok(va), Ok(vb)) => assert_eq!(va, vb, "mismatch at index {idx}"),
            (Err(ea), Err(eb)) => {
                assert_eq!(ea.stable_kind(), eb.stable_kind(), "kind mismatch at {idx}");
                assert_eq!(ea.to_string(), eb.to_string(), "msg mismatch at {idx}");
            }
            (a, b) => panic!("outcome mismatch at index {idx}: {a:?} vs {b:?}"),
        }
    }

    fs::remove_dir_all(&dir).unwrap();
}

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
        tsa_cert: None,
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
        tsa_cert: None,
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
        tsa_cert: None,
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
