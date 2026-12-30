use super::{
    convert_rekor_response_to_proof, convert_rekor_root_to_proof, derive_rekor_key_id,
    encode_standard, extract_rekor_entry_log_id, key_cache, parse_json,
    rekor_log_id_for_public_key, rekor_set_payload, rekor_spki_der, rfc6962_leaf_hash,
    rfc6962_node_hash, sha256_digest, verify_rekor_proof_json, verify_rekor_proof_parsed,
    BatchVerifyCache, CachedRekorPublicKey, Canonical, Json, KeyId, ObjectId, Path,
    RekorKeyCacheKey, SignatureFile, TlogSubmissionContext, ToolError, REKOR_PROOF_SCHEMA,
};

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

fn make_ed25519_rekor_key() -> (
    pqvcs_kernel::crypto::jws::Ed25519SigningKey,
    CachedRekorPublicKey,
    String,
) {
    let kp = pqvcs_kernel::crypto::jws::Ed25519SigningKey::generate().unwrap();
    let pk = kp.public_key_bytes().to_vec();
    let spki = rekor_spki_der(&pk).unwrap();
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        encode_standard(&spki)
    );
    let cached = CachedRekorPublicKey::from_pem(&pem).unwrap();
    (kp, cached, pem)
}

#[test]
fn rekor_key_cache_key_normalizes_base_url_and_ca_bundle() {
    let k1 = RekorKeyCacheKey::new("https://rekor.example.test", None);
    let k2 = RekorKeyCacheKey::new("https://rekor.example.test/", None);
    let k3 = RekorKeyCacheKey::new("https://rekor.example.test/api/v1/log/entries", None);
    let k4 = RekorKeyCacheKey::new("  https://rekor.example.test/api/v1/log/entries/  ", None);
    assert_eq!(k1, k2);
    assert_eq!(k1, k3);
    assert_eq!(k1, k4);

    let k_other_host = RekorKeyCacheKey::new("https://other.example.test", None);
    assert_ne!(k1, k_other_host);

    let k_ca = RekorKeyCacheKey::new("https://rekor.example.test", Some(Path::new("/tmp/ca.pem")));
    assert_ne!(k1, k_ca);
}

#[test]
fn rekor_key_cache_coalesces_concurrent_cold_fetches() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    let (_kp, key1, _pem) = make_ed25519_rekor_key();
    let cache = Arc::new(key_cache::RekorPublicKeyCache::default());
    let cache_key = RekorKeyCacheKey::new("https://rekor.example.test/api/v1/log/entries", None);
    let fetch_count = Arc::new(AtomicUsize::new(0));
    let worker_count = 8usize;
    let barrier = Arc::new(Barrier::new(worker_count));

    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..worker_count)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let cache_key = cache_key.clone();
                let key1 = key1.clone();
                let fetch_count = Arc::clone(&fetch_count);
                let barrier = Arc::clone(&barrier);
                scope.spawn(move || {
                    barrier.wait();
                    cache
                        .resolve_and_verify(
                            cache_key,
                            &key1.log_id,
                            || {
                                fetch_count.fetch_add(1, Ordering::SeqCst);
                                std::thread::sleep(std::time::Duration::from_millis(25));
                                Ok::<_, String>(key1.clone())
                            },
                            |k| {
                                assert_eq!(k.log_id, key1.log_id);
                                Ok::<_, String>(k.log_id.clone())
                            },
                        )
                        .unwrap()
                })
            })
            .collect();
        for h in handles {
            assert_eq!(h.join().unwrap(), key1.log_id);
        }
    });

    assert_eq!(fetch_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        cache.cached_key(&cache_key).as_deref(),
        Some(&key1),
        "verified key must be cached"
    );
}

#[test]
fn rekor_key_cache_rotates_on_log_id_mismatch_and_checkpoint_failure() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (_kp1, key1, _pem1) = make_ed25519_rekor_key();
    let (_kp2, key2, _pem2) = make_ed25519_rekor_key();
    let (_kp3, key3, _pem3) = make_ed25519_rekor_key();

    let cache = key_cache::RekorPublicKeyCache::default();
    let cache_key = RekorKeyCacheKey::new("https://rekor.example.test", None);
    let fetches = AtomicUsize::new(0);

    // Cold fetch seeds Key 1.
    let out = cache
        .resolve_and_verify(
            cache_key.clone(),
            &key1.log_id,
            || {
                fetches.fetch_add(1, Ordering::SeqCst);
                Ok::<_, String>(key1.clone())
            },
            |k| Ok::<_, String>(k.log_id.clone()),
        )
        .unwrap();
    assert_eq!(out, key1.log_id);
    assert_eq!(fetches.load(Ordering::SeqCst), 1);

    // Warm hit reuses Key 1 without fetching.
    for _ in 0..16 {
        let out = cache
            .resolve_and_verify(
                cache_key.clone(),
                &key1.log_id,
                || {
                    fetches.fetch_add(1, Ordering::SeqCst);
                    Ok::<_, String>(key1.clone())
                },
                |k| Ok::<_, String>(k.log_id.clone()),
            )
            .unwrap();
        assert_eq!(out, key1.log_id);
    }
    assert_eq!(fetches.load(Ordering::SeqCst), 1);

    // Rotation on log_id mismatch: refreshes once to Key 2 and updates cache.
    let out = cache
        .resolve_and_verify(
            cache_key.clone(),
            &key2.log_id,
            || {
                fetches.fetch_add(1, Ordering::SeqCst);
                Ok::<_, String>(key2.clone())
            },
            |k| {
                if k.log_id == key2.log_id {
                    Ok::<_, String>(k.log_id.clone())
                } else {
                    Err("wrong key".to_owned())
                }
            },
        )
        .unwrap();
    assert_eq!(out, key2.log_id);
    assert_eq!(fetches.load(Ordering::SeqCst), 2);
    assert_eq!(cache.cached_key(&cache_key).as_deref(), Some(&key2));

    // Rotation on checkpoint signature failure (log_id matches cached Key 2,
    // but verification fails against Key 2 and succeeds after refreshing to Key 3).
    let out = cache
        .resolve_and_verify(
            cache_key.clone(),
            &key2.log_id,
            || {
                fetches.fetch_add(1, Ordering::SeqCst);
                Ok::<_, String>(key3.clone())
            },
            |k| {
                if k.raw_bytes == key3.raw_bytes {
                    Ok::<_, String>(k.log_id.clone())
                } else {
                    Err("checkpoint signature verification failed".to_owned())
                }
            },
        )
        .unwrap();
    assert_eq!(out, key3.log_id);
    assert_eq!(fetches.load(Ordering::SeqCst), 3);
    assert_eq!(cache.cached_key(&cache_key).as_deref(), Some(&key3));
}

#[test]
fn rekor_key_cache_never_caches_failed_fetch_invalid_pem_or_tampered_checkpoint() {
    let (_kp1, key1, _pem1) = make_ed25519_rekor_key();
    let (_kp2, key2, _pem2) = make_ed25519_rekor_key();

    let cache = key_cache::RekorPublicKeyCache::default();
    let cache_key = RekorKeyCacheKey::new("https://rekor.example.test", None);

    // 1. Failed HTTP fetch is never cached.
    let err = cache
        .resolve_and_verify(
            cache_key.clone(),
            &key1.log_id,
            || Err::<CachedRekorPublicKey, String>("network error".to_owned()),
            |_| Ok::<(), String>(()),
        )
        .unwrap_err();
    assert!(err.contains("network error"));
    assert!(cache.cached_key(&cache_key).is_none());

    // 2. Malformed PEM is never cached.
    let err = cache
        .resolve_and_verify(
            cache_key.clone(),
            &key1.log_id,
            || {
                CachedRekorPublicKey::from_pem(
                    "-----BEGIN PUBLIC KEY-----\n!!!\n-----END PUBLIC KEY-----",
                )
            },
            |_| Ok::<(), String>(()),
        )
        .unwrap_err();
    assert!(err.contains("base64"), "{err}");
    assert!(cache.cached_key(&cache_key).is_none());

    // 3. Valid PEM with tampered checkpoint (verify fails) is never cached.
    let err = cache
        .resolve_and_verify(
            cache_key.clone(),
            &key1.log_id,
            || Ok::<_, String>(key1.clone()),
            |_| Err::<(), String>("checkpoint signature verification failed".to_owned()),
        )
        .unwrap_err();
    assert!(err.contains("checkpoint signature"));
    assert!(cache.cached_key(&cache_key).is_none());

    // 4. Warm cache with valid Key 1 is NOT overwritten if a refresh fails verification.
    cache
        .resolve_and_verify(
            cache_key.clone(),
            &key1.log_id,
            || Ok::<_, String>(key1.clone()),
            |_| Ok::<(), String>(()),
        )
        .unwrap();
    assert_eq!(cache.cached_key(&cache_key).as_deref(), Some(&key1));

    let err = cache
        .resolve_and_verify(
            cache_key.clone(),
            &key2.log_id,
            || Ok::<_, String>(key2.clone()),
            |_| Err::<(), String>("tampered checkpoint".to_owned()),
        )
        .unwrap_err();
    assert!(err.contains("tampered checkpoint"));
    assert_eq!(cache.cached_key(&cache_key).as_deref(), Some(&key1));
}

#[test]
fn rekor_submission_context_deduplicates_identical_checkpoints_in_batch() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (rekor_kp, cached_key, _pem) = make_ed25519_rekor_key();
    let origin = "rekor.example.test - batch-dedup";
    let items: Vec<_> = (0..4usize)
        .map(|i| {
            let name = format!("release-{i}.bin");
            let payload = format!("payload-{i}");
            let (sf, _sig_bytes, stmt_id) = sign_test_pqsig(&name, payload.as_bytes());
            let (body_b64, body_bytes) = build_rekor_body_b64(&sf);
            let leaf = rfc6962_leaf_hash(&body_bytes);
            (sf, stmt_id, body_b64, leaf)
        })
        .collect();

    // 4-leaf RFC 6962 Merkle tree sharing one signed checkpoint.
    let n01 = rfc6962_node_hash(&items[0].3, &items[1].3);
    let n23 = rfc6962_node_hash(&items[2].3, &items[3].3);
    let root = rfc6962_node_hash(&n01, &n23);
    let root_hex = hex::encode(root);
    let note_body = format!("{origin}\n4\n{}\n", encode_standard(&root));
    let mut sig_with_hint = vec![0x01, 0x02, 0x03, 0x04];
    sig_with_hint.extend_from_slice(&rekor_kp.sign(note_body.as_bytes()));
    let checkpoint = format!(
        "{note_body}\n\u{2014} rekor.example.test {}\n",
        encode_standard(&sig_with_hint)
    );
    let checkpoint_escaped = checkpoint.replace('\n', "\\n");

    let siblings: [[Vec<u8>; 2]; 4] = [
        [items[1].3.to_vec(), n23.to_vec()],
        [items[0].3.to_vec(), n23.to_vec()],
        [items[3].3.to_vec(), n01.to_vec()],
        [items[2].3.to_vec(), n01.to_vec()],
    ];

    let ctx = TlogSubmissionContext::default();
    let cache_key = RekorKeyCacheKey::new("https://rekor.example.test/api/v1/log/entries", None);
    let fetches = AtomicUsize::new(0);

    for (idx, (sf, stmt_id, body_b64, _leaf)) in items.iter().enumerate() {
        let set_payload =
            rekor_set_payload(body_b64, 1_750_000_000, &cached_key.log_id, idx as u64);
        let set_b64 = encode_standard(&rekor_kp.sign(&set_payload));
        let h0 = hex::encode(&siblings[idx][0]);
        let h1 = hex::encode(&siblings[idx][1]);
        let resp_json = format!(
            r#"{{"uuid-{idx}":{{"body":"{body_b64}","integratedTime":1750000000,"logID":"{log_id}","logIndex":{idx},"verification":{{"signedEntryTimestamp":"{set_b64}","inclusionProof":{{"checkpoint":"{checkpoint_escaped}","hashes":["{h0}","{h1}"],"logIndex":{idx},"rootHash":"{root_hex}","treeSize":4}}}}}}}}"#,
            log_id = cached_key.log_id,
        );
        let resp_root = parse_json(&resp_json).unwrap();
        let entry_log_id = extract_rekor_entry_log_id(&resp_root).unwrap();
        let stmt_id_str = stmt_id.to_string();

        let (proof_json, verified) = ctx
            .rekor_keys()
            .resolve_and_verify(
                cache_key.clone(),
                entry_log_id,
                || {
                    fetches.fetch_add(1, Ordering::SeqCst);
                    Ok::<_, ToolError>(cached_key.clone())
                },
                |k| {
                    let (proof_json, parsed_proof) =
                        convert_rekor_root_to_proof(&resp_root, &stmt_id_str, k)?;
                    let verified = verify_rekor_proof_parsed(
                        &parsed_proof,
                        &sf.signed.payload,
                        stmt_id,
                        None,
                        None,
                        false,
                        Some(ctx.verify_cache()),
                    )?;
                    Ok((proof_json, verified))
                },
            )
            .unwrap();

        // Proof JSON is bit-for-bit identical to convert_rekor_response_to_proof.
        let (expected_json, _) =
            convert_rekor_response_to_proof(&resp_json, &stmt_id_str, &cached_key.raw_bytes)
                .unwrap();
        assert_eq!(proof_json, expected_json);
        assert_eq!(verified.log_index, idx as u64);
    }

    assert_eq!(fetches.load(Ordering::SeqCst), 1);
    assert_eq!(ctx.verify_cache().rekor_checkpoint_verifications(), 1);
}
