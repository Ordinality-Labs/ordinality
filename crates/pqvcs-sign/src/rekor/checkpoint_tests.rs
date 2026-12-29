use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
use pqvcs_kernel::crypto::jws::{sha256_digest, Ed25519SigningKey};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::hash::HashAlgorithm;

use super::{
    convert_rekor_response_to_proof, derive_rekor_key_id, encode_standard, parse_json,
    parse_rekor_public_key_pem, parse_sigstore_checkpoint, rekor_log_id_for_public_key,
    rekor_set_payload, rekor_spki_der, rfc6962_leaf_hash, verify_rekor_proof_json, Canonical, Json,
    JsonValue, REKOR_ALG_ECDSA_P256, REKOR_ALG_ED25519, REKOR_PROOF_SCHEMA,
};

fn make_signed_pqsig() -> (Vec<u8>, String, String) {
    let kp = KeyPair::generate(Profile::Default).unwrap();
    let data = b"rekor-checkpoint-binding-test-artifact";
    let (digest, len) = ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
    let sig_file = SignatureFile::sign(
        &kp,
        digest,
        len,
        Claims::new(1_700_000_000).with_name(b"artifact.bin"),
    )
    .unwrap();
    let stmt_id = sig_file.statement_id().unwrap().to_string();
    let stmt_sha256_hex = hex::encode(sha256_digest(&sig_file.signed.payload));
    let sig_bytes = sig_file.encode().unwrap();
    (sig_bytes, stmt_id, stmt_sha256_hex)
}

#[allow(clippy::too_many_arguments)]
fn build_rekor_proof_json(
    stmt_id: &str,
    stmt_sha256_hex: &str,
    origin: &str,
    log_id: &str,
    integrated_time: u64,
    checkpoint_alg: Option<&str>,
    checkpoint_pk_hex: Option<&str>,
    sig_payload_override: Option<Option<Vec<u8>>>,
    set_override: Option<Option<String>>,
    signing_key: &Ed25519SigningKey,
) -> (String, String) {
    let body = format!(
        r#"{{"apiVersion":"0.0.1","kind":"hashedrekord","spec":{{"data":{{"hash":{{"algorithm":"sha256","value":"{stmt_sha256_hex}"}}}}}}}}"#
    );
    let body_b64 = encode_standard(body.as_bytes());
    let root = rfc6962_leaf_hash(body.as_bytes());
    let root_hex = hex::encode(root);
    let note_body = format!("{origin}\n1\n{}\n", encode_standard(&root));

    let checkpoint = match sig_payload_override {
        Some(None) => format!("{note_body}\n"),
        Some(Some(raw)) => format!("{note_body}\n\u{2014} {origin} {}\n", encode_standard(&raw)),
        None => {
            let sig = signing_key.sign(note_body.as_bytes());
            let mut raw = vec![0x01, 0x02, 0x03, 0x04];
            raw.extend_from_slice(&sig);
            format!("{note_body}\n\u{2014} {origin} {}\n", encode_standard(&raw))
        }
    };

    let set_json = match set_override {
        Some(None) => Json::Null,
        Some(Some(s)) => Json::text(s),
        None => {
            let set_payload = rekor_set_payload(&body_b64, integrated_time, log_id, 0);
            let set_sig = signing_key.sign(&set_payload);
            Json::text(encode_standard(&set_sig))
        }
    };

    let mut fields = vec![
        ("schema", Json::text(REKOR_PROOF_SCHEMA)),
        ("statement_id", Json::text(stmt_id)),
        ("uuid", Json::text("uuid-test")),
        ("log_id", Json::text(log_id)),
        ("log_index", Json::Number(0)),
        ("integrated_time", Json::Number(integrated_time)),
        ("body", Json::text(body_b64)),
        ("signed_entry_timestamp", set_json),
    ];
    if let Some(alg) = checkpoint_alg {
        fields.push(("checkpoint_key_algorithm", Json::text(alg)));
    }
    if let Some(pk_hex) = checkpoint_pk_hex {
        fields.push(("checkpoint_public_key", Json::text(pk_hex)));
    }
    fields.push((
        "inclusion_proof",
        Json::Object(vec![
            ("log_index", Json::Number(0)),
            ("tree_size", Json::Number(1)),
            ("root_hash", Json::text(&root_hex)),
            ("hashes", Json::Array(Vec::new())),
            ("checkpoint", Json::text(checkpoint)),
        ]),
    ));
    (Json::Object(fields).render(), root_hex)
}

#[test]
fn rekor_public_key_pem_roundtrip_and_spki_log_id() {
    let key = Ed25519SigningKey::generate().unwrap();
    let pk = key.public_key_bytes();
    let spki = rekor_spki_der(&pk).unwrap();
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        encode_standard(&spki)
    );
    let parsed = parse_rekor_public_key_pem(&pem).unwrap();
    assert_eq!(parsed.as_slice(), pk.as_slice());
    assert_eq!(
        rekor_log_id_for_public_key(&parsed).unwrap(),
        hex::encode(sha256_digest(&spki))
    );
    assert!(parse_rekor_public_key_pem("not a pem").is_err());
}

#[test]
fn parse_sigstore_checkpoint_rejects_zero_signatures() {
    let root = [0xABu8; 32];
    let note = format!(
        "rekor.sigstore.dev - 12345\n1\n{}\n\n",
        encode_standard(&root)
    );
    let err = parse_sigstore_checkpoint(&note).unwrap_err();
    assert!(err.contains("no signatures"), "unexpected error: {err}");
}

#[test]
fn convert_rekor_response_validates_spki_log_id_and_emits_key_metadata() {
    let key = Ed25519SigningKey::generate().unwrap();
    let pk = key.public_key_bytes();
    let log_id = rekor_log_id_for_public_key(&pk).unwrap();
    let root_hex = "ab".repeat(32);
    let resp = format!(
        r#"{{"uuid-1":{{"body":"eyJ0ZXN0IjoxfQ==","integratedTime":1750000001,"logID":"{log_id}","logIndex":0,"verification":{{"signedEntryTimestamp":"c2V0LWJ5dGVz","inclusionProof":{{"checkpoint":"rekor.sigstore.dev - 1\n1\nAAAA\n\n\u2014 rekor.sigstore.dev AAAAAAAA\n","hashes":[],"logIndex":0,"rootHash":"{root_hex}","treeSize":1}}}}}}}}"#
    );
    let (rendered, parsed) =
        convert_rekor_response_to_proof(&resp, "sha384:0123456789abcdef", &pk).unwrap();
    assert_eq!(parse_json(&rendered).unwrap(), parsed);
    let obj = parsed.as_object().unwrap();
    assert_eq!(
        obj.get("checkpoint_key_algorithm")
            .and_then(JsonValue::as_str),
        Some(REKOR_ALG_ED25519)
    );
    assert_eq!(
        obj.get("checkpoint_public_key").and_then(JsonValue::as_str),
        Some(hex::encode(pk).as_str())
    );

    // Mismatched key SPKI vs logID must fail.
    let other_key = Ed25519SigningKey::generate().unwrap();
    let err = convert_rekor_response_to_proof(
        &resp,
        "sha384:0123456789abcdef",
        &other_key.public_key_bytes(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("logID"), "unexpected error: {err}");
}

#[test]
fn valid_rekor_proof_verifies_with_pinned_key_id() {
    let (sig_bytes, stmt_id, sha256_hex) = make_signed_pqsig();
    let rekor_key = Ed25519SigningKey::generate().unwrap();
    let pk = rekor_key.public_key_bytes();
    let pk_hex = hex::encode(pk);
    let origin = "rekor.sigstore.dev - 12345";
    let log_id = rekor_log_id_for_public_key(&pk).unwrap();
    let pinned_key = derive_rekor_key_id(REKOR_ALG_ED25519, &pk, origin);

    let (proof_json, root_hex) = build_rekor_proof_json(
        &stmt_id,
        &sha256_hex,
        origin,
        &log_id,
        1_700_000_010,
        Some(REKOR_ALG_ED25519),
        Some(&pk_hex),
        None,
        None,
        &rekor_key,
    );

    let verified =
        verify_rekor_proof_json(&proof_json, &sig_bytes, Some(&pinned_key), None, true).unwrap();
    assert_eq!(verified.log_key_id, pinned_key);
    assert_eq!(verified.origin, origin);
    assert_eq!(verified.integrated_time_ms, 1_700_000_010_000);

    // Also verifies in --tlog-root mode when all key/SET fields are valid.
    let verified_root =
        verify_rekor_proof_json(&proof_json, &sig_bytes, None, Some(&root_hex), true).unwrap();
    assert_eq!(verified_root.log_key_id, pinned_key);
}

#[test]
fn rejects_missing_checkpoint_public_key_or_algorithm_in_all_modes() {
    let (sig_bytes, stmt_id, sha256_hex) = make_signed_pqsig();
    let rekor_key = Ed25519SigningKey::generate().unwrap();
    let pk = rekor_key.public_key_bytes();
    let pk_hex = hex::encode(pk);
    let origin = "rekor.sigstore.dev - 12345";
    let log_id = rekor_log_id_for_public_key(&pk).unwrap();
    let pinned_key = derive_rekor_key_id(REKOR_ALG_ED25519, &pk, origin);

    // Missing checkpoint_public_key fails under --tlog-key, --tlog-root, and unpinned.
    let (no_pk_json, root_hex) = build_rekor_proof_json(
        &stmt_id,
        &sha256_hex,
        origin,
        &log_id,
        1_700_000_010,
        Some(REKOR_ALG_ED25519),
        None,
        None,
        None,
        &rekor_key,
    );
    for (k, r, req) in [
        (Some(&pinned_key), None, true),
        (None, Some(root_hex.as_str()), true),
        (None, None, false),
    ] {
        let err = verify_rekor_proof_json(&no_pk_json, &sig_bytes, k, r, req).unwrap_err();
        assert_eq!(err.stable_kind(), "tlog_verification_failed");
        assert!(
            err.to_string().contains("checkpoint_public_key"),
            "unexpected error: {err}"
        );
    }

    // Missing checkpoint_key_algorithm fails under both --tlog-key and --tlog-root.
    let (no_alg_json, root_hex) = build_rekor_proof_json(
        &stmt_id,
        &sha256_hex,
        origin,
        &log_id,
        1_700_000_010,
        None,
        Some(&pk_hex),
        None,
        None,
        &rekor_key,
    );
    let err = verify_rekor_proof_json(&no_alg_json, &sig_bytes, Some(&pinned_key), None, true)
        .unwrap_err();
    assert!(
        err.to_string().contains("checkpoint_key_algorithm"),
        "unexpected error: {err}"
    );
    let err_root =
        verify_rekor_proof_json(&no_alg_json, &sig_bytes, None, Some(&root_hex), true).unwrap_err();
    assert!(
        err_root.to_string().contains("checkpoint_key_algorithm"),
        "unexpected error: {err_root}"
    );

    // Mismatched algorithm vs key length fails closed.
    let (bad_alg_json, _) = build_rekor_proof_json(
        &stmt_id,
        &sha256_hex,
        origin,
        &log_id,
        1_700_000_010,
        Some(REKOR_ALG_ECDSA_P256),
        Some(&pk_hex),
        None,
        None,
        &rekor_key,
    );
    let err_mismatch =
        verify_rekor_proof_json(&bad_alg_json, &sig_bytes, Some(&pinned_key), None, true)
            .unwrap_err();
    assert_eq!(err_mismatch.stable_kind(), "tlog_verification_failed");
}

#[test]
fn rejects_invalid_or_missing_checkpoint_signature() {
    let (sig_bytes, stmt_id, sha256_hex) = make_signed_pqsig();
    let rekor_key = Ed25519SigningKey::generate().unwrap();
    let pk = rekor_key.public_key_bytes();
    let pk_hex = hex::encode(pk);
    let origin = "rekor.sigstore.dev - 12345";
    let log_id = rekor_log_id_for_public_key(&pk).unwrap();
    let pinned_key = derive_rekor_key_id(REKOR_ALG_ED25519, &pk, origin);

    // 5-byte zero signature with valid public key.
    let (bad_sig_json, root_hex) = build_rekor_proof_json(
        &stmt_id,
        &sha256_hex,
        origin,
        &log_id,
        1_700_000_010,
        Some(REKOR_ALG_ED25519),
        Some(&pk_hex),
        Some(Some(vec![0, 0, 0, 0, 0])),
        None,
        &rekor_key,
    );
    let err = verify_rekor_proof_json(&bad_sig_json, &sig_bytes, Some(&pinned_key), None, true)
        .unwrap_err();
    assert_eq!(err.stable_kind(), "tlog_verification_failed");
    assert!(
        err.to_string().contains("signature verification failed"),
        "unexpected error: {err}"
    );

    // Even in --tlog-root mode, an invalid checkpoint signature fails closed.
    let err_root = verify_rekor_proof_json(&bad_sig_json, &sig_bytes, None, Some(&root_hex), true)
        .unwrap_err();
    assert_eq!(err_root.stable_kind(), "tlog_verification_failed");

    // Empty signature section fails closed.
    let (empty_sig_json, _) = build_rekor_proof_json(
        &stmt_id,
        &sha256_hex,
        origin,
        &log_id,
        1_700_000_010,
        Some(REKOR_ALG_ED25519),
        Some(&pk_hex),
        Some(None),
        None,
        &rekor_key,
    );
    let err_empty =
        verify_rekor_proof_json(&empty_sig_json, &sig_bytes, Some(&pinned_key), None, true)
            .unwrap_err();
    assert_eq!(err_empty.stable_kind(), "tlog_verification_failed");
    assert!(
        err_empty.to_string().contains("no signatures"),
        "unexpected error: {err_empty}"
    );
}

#[test]
fn rejects_missing_or_tampered_signed_entry_timestamp_or_integrated_time() {
    let (sig_bytes, stmt_id, sha256_hex) = make_signed_pqsig();
    let rekor_key = Ed25519SigningKey::generate().unwrap();
    let pk = rekor_key.public_key_bytes();
    let pk_hex = hex::encode(pk);
    let origin = "rekor.sigstore.dev - 12345";
    let log_id = rekor_log_id_for_public_key(&pk).unwrap();
    let pinned_key = derive_rekor_key_id(REKOR_ALG_ED25519, &pk, origin);

    // 1. Null signed_entry_timestamp fails closed.
    let (no_set_json, _) = build_rekor_proof_json(
        &stmt_id,
        &sha256_hex,
        origin,
        &log_id,
        1_700_000_010,
        Some(REKOR_ALG_ED25519),
        Some(&pk_hex),
        None,
        Some(None),
        &rekor_key,
    );
    let err_no_set =
        verify_rekor_proof_json(&no_set_json, &sig_bytes, Some(&pinned_key), None, true)
            .unwrap_err();
    assert_eq!(err_no_set.stable_kind(), "tlog_verification_failed");
    assert!(
        err_no_set.to_string().contains("signed_entry_timestamp"),
        "unexpected error: {err_no_set}"
    );

    // 2. Tampered integrated_time (SET was signed over 1_700_000_010, proof claims 1_700_000_999).
    let (valid_json, root_hex) = build_rekor_proof_json(
        &stmt_id,
        &sha256_hex,
        origin,
        &log_id,
        1_700_000_010,
        Some(REKOR_ALG_ED25519),
        Some(&pk_hex),
        None,
        None,
        &rekor_key,
    );
    let tampered_time_json = valid_json.replace(
        r#""integrated_time":1700000010"#,
        r#""integrated_time":1700000999"#,
    );
    assert_ne!(valid_json, tampered_time_json);
    let err_time = verify_rekor_proof_json(
        &tampered_time_json,
        &sig_bytes,
        Some(&pinned_key),
        None,
        true,
    )
    .unwrap_err();
    assert_eq!(err_time.stable_kind(), "tlog_verification_failed");
    assert!(
        err_time
            .to_string()
            .contains("signed_entry_timestamp signature verification failed"),
        "unexpected error: {err_time}"
    );
    // Also fails in --tlog-root mode.
    let err_time_root =
        verify_rekor_proof_json(&tampered_time_json, &sig_bytes, None, Some(&root_hex), true)
            .unwrap_err();
    assert_eq!(err_time_root.stable_kind(), "tlog_verification_failed");
}

#[test]
fn rejects_attacker_keypair_copying_pinned_log_id_and_origin() {
    let (sig_bytes, stmt_id, sha256_hex) = make_signed_pqsig();
    let trusted_key = Ed25519SigningKey::generate().unwrap();
    let trusted_pk = trusted_key.public_key_bytes();
    let origin = "rekor.sigstore.dev - 12345";
    let trusted_log_id = rekor_log_id_for_public_key(&trusted_pk).unwrap();
    let pinned_key = derive_rekor_key_id(REKOR_ALG_ED25519, &trusted_pk, origin);

    let attacker_key = Ed25519SigningKey::generate().unwrap();
    let attacker_pk = attacker_key.public_key_bytes();
    let attacker_pk_hex = hex::encode(attacker_pk);
    let attacker_log_id = rekor_log_id_for_public_key(&attacker_pk).unwrap();

    // Case 1: Attacker copies trusted log_id & origin but signs with attacker keypair.
    let (copied_log_id_json, _) = build_rekor_proof_json(
        &stmt_id,
        &sha256_hex,
        origin,
        &trusted_log_id,
        1_700_000_010,
        Some(REKOR_ALG_ED25519),
        Some(&attacker_pk_hex),
        None,
        None,
        &attacker_key,
    );
    let err1 = verify_rekor_proof_json(
        &copied_log_id_json,
        &sig_bytes,
        Some(&pinned_key),
        None,
        true,
    )
    .unwrap_err();
    assert_eq!(err1.stable_kind(), "tlog_verification_failed");
    assert!(
        err1.to_string().contains("log_id"),
        "unexpected error: {err1}"
    );

    // Case 2: Attacker uses attacker's own log_id & copies origin; pinned --tlog-key rejects it.
    let (attacker_log_id_json, _) = build_rekor_proof_json(
        &stmt_id,
        &sha256_hex,
        origin,
        &attacker_log_id,
        1_700_000_010,
        Some(REKOR_ALG_ED25519),
        Some(&attacker_pk_hex),
        None,
        None,
        &attacker_key,
    );
    let err2 = verify_rekor_proof_json(
        &attacker_log_id_json,
        &sig_bytes,
        Some(&pinned_key),
        None,
        true,
    )
    .unwrap_err();
    assert_eq!(err2.stable_kind(), "tlog_verification_failed");
    assert!(
        err2.to_string().contains("--tlog-key"),
        "unexpected error: {err2}"
    );
}
