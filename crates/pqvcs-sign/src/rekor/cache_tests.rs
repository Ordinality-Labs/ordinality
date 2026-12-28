use super::*;

fn sign_test_pqsig(name: &str, payload: &[u8]) -> (SignatureFile, Vec<u8>, ObjectId) {
    use pqvcs_kernel::artifact::{ArtifactDigest, Claims};
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::hash::HashAlgorithm;

    let kp = KeyPair::generate(Profile::Default).unwrap();
    let (digest, length) =
        ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &payload[..]).unwrap();
    let sf = SignatureFile::sign(
        &kp,
        digest,
        length,
        Claims::new(1_750_000_000_000).with_name(name.as_bytes()),
    )
    .unwrap();
    let stmt_id = sf.statement_id().unwrap();
    let sig_bytes = sf.encode().unwrap();
    (sf, sig_bytes, stmt_id)
}

fn build_rekor_body_b64(sf: &SignatureFile) -> (String, Vec<u8>) {
    let stmt_sha256_hex = hex::encode(sha256_digest(&sf.signed.payload));
    let body_json = format!(
        r#"{{"apiVersion":"0.0.1","kind":"hashedrekord","spec":{{"data":{{"hash":{{"algorithm":"sha256","value":"{stmt_sha256_hex}"}}}}}}}}"#
    );
    let body_bytes = body_json.into_bytes();
    let body_b64 = encode_standard(&body_bytes);
    (body_b64, body_bytes)
}

#[allow(clippy::too_many_arguments)]
fn build_signed_rekor_proof_json(
    stmt_id: &ObjectId,
    log_id: &str,
    log_index: u64,
    tree_size: u64,
    body_b64: &str,
    root_hash: &[u8],
    hashes: &[Vec<u8>],
    checkpoint: &str,
    alg: &str,
    pk_bytes: &[u8],
    set_b64: &str,
) -> String {
    let hashes_json: Vec<Json> = hashes.iter().map(|h| Json::text(hex::encode(h))).collect();
    Json::Object(vec![
        ("schema", Json::text(REKOR_PROOF_SCHEMA)),
        ("statement_id", Json::text(stmt_id.to_string())),
        ("uuid", Json::text("uuid-test")),
        ("log_id", Json::text(log_id)),
        ("log_index", Json::Number(log_index)),
        ("integrated_time", Json::Number(1_750_000_000)),
        ("body", Json::text(body_b64)),
        ("signed_entry_timestamp", Json::text(set_b64)),
        ("checkpoint_key_algorithm", Json::text(alg)),
        ("checkpoint_public_key", Json::text(hex::encode(pk_bytes))),
        (
            "inclusion_proof",
            Json::Object(vec![
                ("log_index", Json::Number(log_index)),
                ("tree_size", Json::Number(tree_size)),
                ("root_hash", Json::text(hex::encode(root_hash))),
                ("hashes", Json::Array(hashes_json)),
                ("checkpoint", Json::text(checkpoint)),
            ]),
        ),
    ])
    .render()
}

#[test]
fn convert_rekor_response_to_proof_is_byte_identical_and_matches_parsed_json() {
    let pk_bytes = [0x11u8; 32];
    let pk_hex = hex::encode(pk_bytes);
    let log_id = rekor_log_id_for_public_key(&pk_bytes).unwrap();
    let root_hex = "ab".repeat(32);
    let h0_hex = "cd".repeat(32);
    let resp = format!(
        r#"{{"entry-uuid-1":{{"body":"eyJ0ZXN0IjoxfQ==","integratedTime":1750000001,"logID":"{log_id}","logIndex":7,"verification":{{"signedEntryTimestamp":"c2V0LWJ5dGVz","inclusionProof":{{"checkpoint":"rekor.sigstore.dev - 1\n8\nAAAA\n\n\u2014 rekor.sigstore.dev AAAAAAAA\n","hashes":["{h0_hex}"],"logIndex":7,"rootHash":"{root_hex}","treeSize":8}}}}}}}}"#
    );
    let (rendered, parsed) =
        convert_rekor_response_to_proof(&resp, "sha384:0123456789abcdef", &pk_bytes).unwrap();

    let expected = format!(
        concat!(
            r#"{{"schema":"ordinality.rekor-proof.v1","statement_id":"sha384:0123456789abcdef","#,
            r#""uuid":"entry-uuid-1","log_id":"{log_id}","log_index":7,"integrated_time":1750000001,"#,
            r#""body":"eyJ0ZXN0IjoxfQ==","signed_entry_timestamp":"c2V0LWJ5dGVz","#,
            r#""checkpoint_key_algorithm":"ed25519","checkpoint_public_key":"{pk_hex}","#,
            r#""inclusion_proof":{{"log_index":7,"tree_size":8,"root_hash":"{root_hex}","#,
            r#""hashes":["{h0_hex}"],"checkpoint":"rekor.sigstore.dev - 1\n8\nAAAA\n\n— rekor.sigstore.dev AAAAAAAA\n"}}}}"#
        ),
        log_id = log_id,
        pk_hex = pk_hex,
        root_hex = root_hex,
        h0_hex = h0_hex,
    );
    assert_eq!(rendered, expected);
    assert_eq!(parse_json(&rendered).unwrap(), parsed);
}

#[test]
fn verify_rekor_proof_parsed_caches_ecdsa_p256_and_ed25519_and_enforces_anchors() {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
    use pqvcs_kernel::crypto::jws::Ed25519SigningKey;

    let rng = SystemRandom::new();
    let p256_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let p256_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, p256_pkcs8.as_ref()).unwrap();
    let p256_pk = p256_kp.public_key().as_ref().to_vec();
    let ed_kp = Ed25519SigningKey::generate().unwrap();
    let ed_pk = ed_kp.public_key_bytes().to_vec();

    type TestCheckpointSigner<'a> = (&'a str, Vec<u8>, Box<dyn Fn(&[u8]) -> Vec<u8>>);

    let signers: Vec<TestCheckpointSigner<'_>> = vec![
        (
            "ecdsa-p256",
            p256_pk,
            Box::new(move |msg: &[u8]| p256_kp.sign(&rng, msg).unwrap().as_ref().to_vec()),
        ),
        (
            "ed25519",
            ed_pk,
            Box::new(move |msg: &[u8]| ed_kp.sign(msg).to_vec()),
        ),
    ];

    for (label, pk_bytes, sign_fn) in signers {
        let (sf0, sig0_bytes, stmt0_id) = sign_test_pqsig("a.bin", b"artifact-a");
        let (sf1, _sig1_bytes, stmt1_id) = sign_test_pqsig("b.bin", b"artifact-b");
        let (b0_b64, b0_bytes) = build_rekor_body_b64(&sf0);
        let (b1_b64, b1_bytes) = build_rekor_body_b64(&sf1);
        let l0 = rfc6962_leaf_hash(&b0_bytes);
        let l1 = rfc6962_leaf_hash(&b1_bytes);
        let root = rfc6962_node_hash(&l0, &l1);
        let root_hex = hex::encode(root);

        let origin = format!("rekor.example.test - {label}");
        let note_body = format!("{origin}\n2\n{}\n", encode_standard(&root));
        let sig = sign_fn(note_body.as_bytes());
        let mut sig_with_hint = vec![0x01, 0x02, 0x03, 0x04];
        sig_with_hint.extend_from_slice(&sig);
        let checkpoint = format!(
            "{note_body}\n\u{2014} rekor.example.test {}\n",
            encode_standard(&sig_with_hint)
        );
        let log_id = rekor_log_id_for_public_key(&pk_bytes).unwrap();
        let log_key_id = derive_rekor_key_id(label, &pk_bytes, &origin);
        let set0_b64 = encode_standard(&sign_fn(&rekor_set_payload(
            &b0_b64,
            1_750_000_000,
            &log_id,
            0,
        )));
        let set1_b64 = encode_standard(&sign_fn(&rekor_set_payload(
            &b1_b64,
            1_750_000_000,
            &log_id,
            1,
        )));

        let proof0_text = build_signed_rekor_proof_json(
            &stmt0_id,
            &log_id,
            0,
            2,
            &b0_b64,
            &root,
            &[l1.to_vec()],
            &checkpoint,
            label,
            &pk_bytes,
            &set0_b64,
        );
        let proof1_text = build_signed_rekor_proof_json(
            &stmt1_id,
            &log_id,
            1,
            2,
            &b1_b64,
            &root,
            &[l0.to_vec()],
            &checkpoint,
            label,
            &pk_bytes,
            &set1_b64,
        );
        let proof0_val = parse_json(&proof0_text).unwrap();
        let proof1_val = parse_json(&proof1_text).unwrap();

        let cache = BatchVerifyCache::default();
        let v0 = verify_rekor_proof_parsed(
            &proof0_val,
            &sf0.signed.payload,
            &stmt0_id,
            Some(&log_key_id),
            Some(&root_hex),
            true,
            Some(&cache),
        )
        .unwrap();
        let v1 = verify_rekor_proof_parsed(
            &proof1_val,
            &sf1.signed.payload,
            &stmt1_id,
            Some(&log_key_id),
            Some(&root_hex),
            true,
            Some(&cache),
        )
        .unwrap();
        assert_eq!(cache.rekor_checkpoint_verifications(), 1, "{label}");
        assert_eq!(v0.root_hash_hex, root_hex);
        assert_eq!(v1.log_index, 1);

        // Thin wrapper verify_rekor_proof_json matches verify_rekor_proof_parsed.
        let v0_uncached = verify_rekor_proof_json(
            &proof0_text,
            &sig0_bytes,
            Some(&log_key_id),
            Some(&root_hex),
            true,
        )
        .unwrap();
        assert_eq!(v0_uncached.root_hash_hex, v0.root_hash_hex);
        assert_eq!(v0_uncached.log_key_id, v0.log_key_id);

        // Cache hit must still enforce require_anchor, --tlog-key, and --tlog-root.
        assert!(verify_rekor_proof_parsed(
            &proof0_val,
            &sf0.signed.payload,
            &stmt0_id,
            None,
            None,
            true,
            Some(&cache),
        )
        .is_err());
        let wrong_key = KeyId([0x55; 48]);
        assert!(verify_rekor_proof_parsed(
            &proof0_val,
            &sf0.signed.payload,
            &stmt0_id,
            Some(&wrong_key),
            Some(&root_hex),
            true,
            Some(&cache),
        )
        .is_err());
        assert!(verify_rekor_proof_parsed(
            &proof0_val,
            &sf0.signed.payload,
            &stmt0_id,
            Some(&log_key_id),
            Some(&"00".repeat(32)),
            true,
            Some(&cache),
        )
        .is_err());

        // Tampered checkpoint signature must fail and must never be cached.
        let mut bad_sig = sig_with_hint.clone();
        if let Some(last) = bad_sig.last_mut() {
            *last ^= 0xff;
        }
        let bad_cp = format!(
            "{note_body}\n\u{2014} rekor.example.test {}\n",
            encode_standard(&bad_sig)
        );
        let bad_proof_val = parse_json(&build_signed_rekor_proof_json(
            &stmt0_id,
            &log_id,
            0,
            2,
            &b0_b64,
            &root,
            &[l1.to_vec()],
            &bad_cp,
            label,
            &pk_bytes,
            &set0_b64,
        ))
        .unwrap();
        for expected_count in 2..=3usize {
            assert!(verify_rekor_proof_parsed(
                &bad_proof_val,
                &sf0.signed.payload,
                &stmt0_id,
                Some(&log_key_id),
                Some(&root_hex),
                true,
                Some(&cache),
            )
            .is_err());
            assert_eq!(
                cache.rekor_checkpoint_verifications(),
                expected_count,
                "{label}"
            );
        }

        // Mutated origin in note_body must not match cached entry.
        let mutated_origin_cp = format!(
            "mutated.origin.test - {label}\n2\n{}\n\n\u{2014} rekor.example.test {}\n",
            encode_standard(&root),
            encode_standard(&sig_with_hint)
        );
        let mutated_val = parse_json(&build_signed_rekor_proof_json(
            &stmt0_id,
            &log_id,
            0,
            2,
            &b0_b64,
            &root,
            &[l1.to_vec()],
            &mutated_origin_cp,
            label,
            &pk_bytes,
            &set0_b64,
        ))
        .unwrap();
        assert!(verify_rekor_proof_parsed(
            &mutated_val,
            &sf0.signed.payload,
            &stmt0_id,
            None,
            Some(&root_hex),
            true,
            Some(&cache),
        )
        .is_err());
        assert_eq!(cache.rekor_checkpoint_verifications(), 4, "{label}");
    }
}

fn ed25519_rekor_pem(pk_bytes: &[u8]) -> String {
    let spki = rekor_spki_der(pk_bytes).unwrap();
    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        encode_standard(&spki)
    )
}

fn build_rekor_entry_response(
    sf: &SignatureFile,
    rekor_key: &pqvcs_kernel::crypto::jws::Ed25519SigningKey,
    origin: &str,
    corrupt_checkpoint_sig: bool,
) -> String {
    let pk_bytes = rekor_key.public_key_bytes();
    let log_id = rekor_log_id_for_public_key(&pk_bytes).unwrap();
    let (body_b64, body_bytes) = build_rekor_body_b64(sf);
    let root = rfc6962_leaf_hash(&body_bytes);
    let root_hex = hex::encode(root);
    let note_body = format!("{origin}\n1\n{}\n", encode_standard(&root));
    let mut sig = rekor_key.sign(note_body.as_bytes()).to_vec();
    if corrupt_checkpoint_sig && let Some(last) = sig.last_mut() {
        *last ^= 0xff;
    }
    let mut sig_with_hint = vec![0x01, 0x02, 0x03, 0x04];
    sig_with_hint.extend_from_slice(&sig);
    let checkpoint = format!(
        "{note_body}\n\u{2014} rekor.example.test {}\n",
        encode_standard(&sig_with_hint)
    );
    let checkpoint_escaped = checkpoint.replace('\n', "\\n");
    let integrated_time = 1_750_000_000u64;
    let set_payload = rekor_set_payload(&body_b64, integrated_time, &log_id, 0);
    let set_b64 = encode_standard(&rekor_key.sign(&set_payload));
    format!(
        r#"{{"uuid-rot":{{"body":"{body_b64}","integratedTime":{integrated_time},"logID":"{log_id}","logIndex":0,"verification":{{"signedEntryTimestamp":"{set_b64}","inclusionProof":{{"checkpoint":"{checkpoint_escaped}","hashes":[],"logIndex":0,"rootHash":"{root_hex}","treeSize":1}}}}}}}}"#
    )
}

#[test]
fn rekor_pubkey_cache_hit_and_url_normalization() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use pqvcs_kernel::crypto::jws::Ed25519SigningKey;

    let kp = Ed25519SigningKey::generate().unwrap();
    let pk_hex = hex::encode(kp.public_key_bytes());
    let pem = ed25519_rekor_pem(&kp.public_key_bytes());

    let cache = pubkey_cache::RekorPubkeyCache::default();
    let fetches = AtomicUsize::new(0);
    let ca = pubkey_cache::CaBundleIdentity::resolve_with_env(None, None, None);

    let key1 = pubkey_cache::RekorPubkeyCacheKey::new(
        "https://Rekor.Example.Test:443/api/v1/log/publicKey",
        ca.clone(),
    );
    let key2 = pubkey_cache::RekorPubkeyCacheKey::new(
        "https://rekor.example.test/api/v1/log/publicKey",
        ca,
    );
    assert_eq!(key1, key2);

    let (hex1, hit1) = cache
        .get_or_fetch(key1, || {
            fetches.fetch_add(1, Ordering::SeqCst);
            Ok(pem.clone())
        })
        .unwrap();
    assert_eq!(hex1, pk_hex);
    assert!(!hit1);
    assert_eq!(fetches.load(Ordering::SeqCst), 1);

    let (hex2, hit2) = cache
        .get_or_fetch(key2, || {
            fetches.fetch_add(1, Ordering::SeqCst);
            Ok(pem.clone())
        })
        .unwrap();
    assert_eq!(hex2, pk_hex);
    assert!(hit2);
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
}

#[test]
fn rekor_pubkey_cache_single_flight_deduplicates_concurrent_misses() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use std::time::Duration;

    use pqvcs_kernel::crypto::jws::Ed25519SigningKey;

    let kp = Ed25519SigningKey::generate().unwrap();
    let expected_hex = hex::encode(kp.public_key_bytes());
    let pem = Arc::new(ed25519_rekor_pem(&kp.public_key_bytes()));
    let cache = Arc::new(pubkey_cache::RekorPubkeyCache::default());
    let fetches = Arc::new(AtomicUsize::new(0));
    let workers = 8usize;
    let barrier = Arc::new(Barrier::new(workers));
    let key = pubkey_cache::RekorPubkeyCacheKey::new(
        "https://rekor.example.test/api/v1/log/publicKey",
        pubkey_cache::CaBundleIdentity::resolve_with_env(None, None, None),
    );

    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let cache = Arc::clone(&cache);
        let fetches = Arc::clone(&fetches);
        let barrier = Arc::clone(&barrier);
        let pem = Arc::clone(&pem);
        let key = key.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            cache
                .get_or_fetch(key, || {
                    fetches.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(25));
                    Ok((*pem).clone())
                })
                .unwrap()
        }));
    }

    let mut miss_count = 0usize;
    let mut hit_count = 0usize;
    for handle in handles {
        let (hex_key, from_cache) = handle.join().unwrap();
        assert_eq!(hex_key, expected_hex);
        if from_cache {
            hit_count = hit_count.saturating_add(1);
        } else {
            miss_count = miss_count.saturating_add(1);
        }
    }
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
    assert_eq!(miss_count, 1);
    assert_eq!(hit_count, workers.saturating_sub(1));
}

#[test]
fn rekor_pubkey_cache_does_not_cache_errors_or_invalid_pem() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use pqvcs_kernel::crypto::jws::Ed25519SigningKey;

    let kp = Ed25519SigningKey::generate().unwrap();
    let expected_hex = hex::encode(kp.public_key_bytes());
    let pem = ed25519_rekor_pem(&kp.public_key_bytes());

    let cache = pubkey_cache::RekorPubkeyCache::default();
    let fetches = AtomicUsize::new(0);
    let key = pubkey_cache::RekorPubkeyCacheKey::new(
        "https://rekor.example.test/api/v1/log/publicKey",
        pubkey_cache::CaBundleIdentity::resolve_with_env(None, None, None),
    );

    // Fetch failure must not be cached.
    let err = cache
        .get_or_fetch(key.clone(), || {
            fetches.fetch_add(1, Ordering::SeqCst);
            Err(ToolError::TlogVerification(
                "transient network error".to_owned(),
            ))
        })
        .unwrap_err();
    assert!(err.to_string().contains("transient network error"));
    assert_eq!(cache.len(), 0);

    // Invalid PEM payload must not be cached.
    let err = cache
        .get_or_fetch(key.clone(), || {
            fetches.fetch_add(1, Ordering::SeqCst);
            Ok("not a valid PEM payload".to_owned())
        })
        .unwrap_err();
    assert!(err.to_string().contains("PEM"));
    assert_eq!(cache.len(), 0);

    // Subsequent valid fetch succeeds and populates the cache.
    let (hex_key, from_cache) = cache
        .get_or_fetch(key.clone(), || {
            fetches.fetch_add(1, Ordering::SeqCst);
            Ok(pem.clone())
        })
        .unwrap();
    assert_eq!(hex_key, expected_hex);
    assert!(!from_cache);
    assert_eq!(cache.len(), 1);
    assert_eq!(fetches.load(Ordering::SeqCst), 3);

    // Next call hits cache without fetching.
    let (hex_key2, from_cache2) = cache
        .get_or_fetch(key, || {
            fetches.fetch_add(1, Ordering::SeqCst);
            Ok(pem.clone())
        })
        .unwrap();
    assert_eq!(hex_key2, expected_hex);
    assert!(from_cache2);
    assert_eq!(fetches.load(Ordering::SeqCst), 3);
}

#[test]
fn rekor_pubkey_cache_isolates_ca_bundles() {
    use std::ffi::OsStr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use pqvcs_kernel::crypto::jws::Ed25519SigningKey;

    let kp_a = Ed25519SigningKey::generate().unwrap();
    let kp_b = Ed25519SigningKey::generate().unwrap();
    let kp_env = Ed25519SigningKey::generate().unwrap();
    let kp_default = Ed25519SigningKey::generate().unwrap();

    let url = "https://rekor.example.test/api/v1/log/publicKey";
    let ca_a = pubkey_cache::CaBundleIdentity::resolve_with_env(
        Some(Path::new("/tmp/rekor-ca-a.pem")),
        None,
        None,
    );
    let ca_b = pubkey_cache::CaBundleIdentity::resolve_with_env(
        Some(Path::new("/tmp/rekor-ca-b.pem")),
        None,
        None,
    );
    let ca_env = pubkey_cache::CaBundleIdentity::resolve_with_env(
        None,
        Some(OsStr::new("/tmp/rekor-ca-a.pem")),
        None,
    );
    let ca_default = pubkey_cache::CaBundleIdentity::resolve_with_env(None, None, None);

    let cache = pubkey_cache::RekorPubkeyCache::default();
    let fetches = AtomicUsize::new(0);

    for (ca, kp) in [
        (ca_a.clone(), &kp_a),
        (ca_b.clone(), &kp_b),
        (ca_env.clone(), &kp_env),
        (ca_default.clone(), &kp_default),
    ] {
        let pem = ed25519_rekor_pem(&kp.public_key_bytes());
        let (got_hex, hit) = cache
            .get_or_fetch(pubkey_cache::RekorPubkeyCacheKey::new(url, ca), || {
                fetches.fetch_add(1, Ordering::SeqCst);
                Ok(pem)
            })
            .unwrap();
        assert!(!hit);
        assert_eq!(got_hex, hex::encode(kp.public_key_bytes()));
    }
    assert_eq!(fetches.load(Ordering::SeqCst), 4);
    assert_eq!(cache.len(), 4);

    // Re-querying each CA bundle identity hits its own isolated key.
    for (ca, kp) in [
        (ca_a, &kp_a),
        (ca_b, &kp_b),
        (ca_env, &kp_env),
        (ca_default, &kp_default),
    ] {
        let (got_hex, hit) = cache
            .get_or_fetch(pubkey_cache::RekorPubkeyCacheKey::new(url, ca), || {
                panic!("unexpected fetch on isolated CA cache hit")
            })
            .unwrap();
        assert!(hit);
        assert_eq!(got_hex, hex::encode(kp.public_key_bytes()));
    }
}

#[test]
fn rekor_pubkey_cache_evicts_and_retries_once_on_key_rotation() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use pqvcs_kernel::crypto::jws::Ed25519SigningKey;

    let key_old = Ed25519SigningKey::generate().unwrap();
    let key_new = Ed25519SigningKey::generate().unwrap();
    let pem_old = ed25519_rekor_pem(&key_old.public_key_bytes());
    let pem_new = ed25519_rekor_pem(&key_new.public_key_bytes());

    let origin = "rekor.example.test - rotation";
    let (sf1, _, stmt1_id) = sign_test_pqsig("art1.bin", b"artifact-1");
    let (sf2, _, stmt2_id) = sign_test_pqsig("art2.bin", b"artifact-2");
    let (sf3, _, stmt3_id) = sign_test_pqsig("art3.bin", b"artifact-3");
    let (sf4, _, stmt4_id) = sign_test_pqsig("art4.bin", b"artifact-4");

    let resp_old = build_rekor_entry_response(&sf1, &key_old, origin, false);
    let resp_new_1 = build_rekor_entry_response(&sf2, &key_new, origin, false);
    let resp_new_2 = build_rekor_entry_response(&sf3, &key_new, origin, false);
    let resp_bad_cp = build_rekor_entry_response(&sf4, &key_new, origin, true);

    let cache = pubkey_cache::RekorPubkeyCache::default();
    let cache_key = pubkey_cache::RekorPubkeyCacheKey::new(
        "https://rekor.example.test/api/v1/log/publicKey",
        pubkey_cache::CaBundleIdentity::resolve_with_env(None, None, None),
    );
    let fetches = AtomicUsize::new(0);

    // 1. Initial submission populates cache with key_old.
    let (_, verified1) = pubkey_cache::verify_rekor_submission_with_cache(
        &cache,
        cache_key.clone(),
        &resp_old,
        &sf1.signed.payload,
        &stmt1_id,
        || {
            fetches.fetch_add(1, Ordering::SeqCst);
            Ok(pem_old.clone())
        },
    )
    .unwrap();
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
    assert_eq!(
        verified1.log_key_id,
        derive_rekor_key_id(REKOR_ALG_ED25519, &key_old.public_key_bytes(), origin)
    );

    // 2. Server rotates to key_new: cached key_old fails logID check, evicts, fetches key_new once, succeeds.
    let (_, verified2) = pubkey_cache::verify_rekor_submission_with_cache(
        &cache,
        cache_key.clone(),
        &resp_new_1,
        &sf2.signed.payload,
        &stmt2_id,
        || {
            fetches.fetch_add(1, Ordering::SeqCst);
            Ok(pem_new.clone())
        },
    )
    .unwrap();
    assert_eq!(fetches.load(Ordering::SeqCst), 2);
    assert_eq!(
        verified2.log_key_id,
        derive_rekor_key_id(REKOR_ALG_ED25519, &key_new.public_key_bytes(), origin)
    );

    // 3. Subsequent submission with key_new hits the refreshed cache (no extra fetch).
    let (_, verified3) = pubkey_cache::verify_rekor_submission_with_cache(
        &cache,
        cache_key.clone(),
        &resp_new_2,
        &sf3.signed.payload,
        &stmt3_id,
        || {
            fetches.fetch_add(1, Ordering::SeqCst);
            Ok(pem_new.clone())
        },
    )
    .unwrap();
    assert_eq!(fetches.load(Ordering::SeqCst), 2);
    assert_eq!(verified3.log_key_id, verified2.log_key_id);

    // 4. Checkpoint signature failure on a cached key evicts and retries exactly once, then returns Err.
    let err = pubkey_cache::verify_rekor_submission_with_cache(
        &cache,
        cache_key,
        &resp_bad_cp,
        &sf4.signed.payload,
        &stmt4_id,
        || {
            fetches.fetch_add(1, Ordering::SeqCst);
            Ok(pem_new.clone())
        },
    )
    .unwrap_err();
    assert!(err
        .to_string()
        .contains("checkpoint signature verification failed"));
    assert_eq!(fetches.load(Ordering::SeqCst), 3);
}

#[test]
fn rekor_pubkey_cache_caps_entries_at_max() {
    use pqvcs_kernel::crypto::jws::Ed25519SigningKey;

    let kp = Ed25519SigningKey::generate().unwrap();
    let pem = ed25519_rekor_pem(&kp.public_key_bytes());
    let cache = pubkey_cache::RekorPubkeyCache::default();
    let ca = pubkey_cache::CaBundleIdentity::resolve_with_env(None, None, None);

    for i in 0..pubkey_cache::MAX_REKOR_PUBKEY_CACHE_ENTRIES {
        let key = pubkey_cache::RekorPubkeyCacheKey::new(
            &format!("https://rekor-{i}.example.test/api/v1/log/publicKey"),
            ca.clone(),
        );
        cache.get_or_fetch(key, || Ok(pem.clone())).unwrap();
    }
    assert_eq!(cache.len(), pubkey_cache::MAX_REKOR_PUBKEY_CACHE_ENTRIES);

    // Inserting one more distinct entry clears and stays within the 64-entry cap.
    let overflow_key = pubkey_cache::RekorPubkeyCacheKey::new(
        "https://rekor-overflow.example.test/api/v1/log/publicKey",
        ca,
    );
    cache.get_or_fetch(overflow_key, || Ok(pem)).unwrap();
    assert_eq!(cache.len(), 1);
}
