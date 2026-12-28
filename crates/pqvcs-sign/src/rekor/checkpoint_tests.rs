use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
use pqvcs_kernel::crypto::jws::{sha256_digest, Ed25519SigningKey};
use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;

use super::*;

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

fn build_rekor_proof_json(
    stmt_id: &str,
    stmt_sha256_hex: &str,
    origin: &str,
    log_id: &str,
    checkpoint_pk_hex: Option<&str>,
    sig_payload_override: Option<Option<Vec<u8>>>,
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

    let mut fields = vec![
        ("schema", Json::text(REKOR_PROOF_SCHEMA)),
        ("statement_id", Json::text(stmt_id)),
        ("uuid", Json::text("uuid-test")),
        ("log_id", Json::text(log_id)),
        ("log_index", Json::Number(0)),
        ("integrated_time", Json::Number(1_700_000_010)),
        ("body", Json::text(body_b64)),
        ("signed_entry_timestamp", Json::Null),
    ];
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
fn valid_rekor_proof_verifies_with_pinned_key_id() {
    let (sig_bytes, stmt_id, sha256_hex) = make_signed_pqsig();
    let rekor_key = Ed25519SigningKey::generate().unwrap();
    let pk = rekor_key.public_key_bytes();
    let pk_hex = hex::encode(pk);
    let origin = "rekor.sigstore.dev - 12345";
    let log_id = rekor_log_id_for_public_key(&pk).unwrap();
    let pinned_key = derive_rekor_key_id(&pk, origin);

    let (proof_json, _root_hex) = build_rekor_proof_json(
        &stmt_id,
        &sha256_hex,
        origin,
        &log_id,
        Some(&pk_hex),
        None,
        &rekor_key,
    );

    let verified =
        verify_rekor_proof_json(&proof_json, &sig_bytes, Some(&pinned_key), None, true).unwrap();
    assert_eq!(verified.log_key_id, pinned_key);
    assert_eq!(verified.origin, origin);
}

#[test]
fn rejects_missing_checkpoint_public_key_when_pinned_log_key_is_set() {
    let (sig_bytes, stmt_id, sha256_hex) = make_signed_pqsig();
    let rekor_key = Ed25519SigningKey::generate().unwrap();
    let pk = rekor_key.public_key_bytes();
    let origin = "rekor.sigstore.dev - 12345";
    let log_id = rekor_log_id_for_public_key(&pk).unwrap();
    let pinned_key = derive_rekor_key_id(&pk, origin);

    // Forged proof omitting checkpoint_public_key with 5-byte zero signature.
    let (forged_json, _root_hex) = build_rekor_proof_json(
        &stmt_id,
        &sha256_hex,
        origin,
        &log_id,
        None,
        Some(Some(vec![0, 0, 0, 0, 0])),
        &rekor_key,
    );

    let err = verify_rekor_proof_json(&forged_json, &sig_bytes, Some(&pinned_key), None, true)
        .unwrap_err();
    assert_eq!(err.stable_kind(), "tlog_verification_failed");
    assert!(
        err.to_string().contains("checkpoint_public_key"),
        "unexpected error: {err}"
    );

    // Also rejected when pinned_root_hex is absent even if require_anchor is false.
    let err_no_root =
        verify_rekor_proof_json(&forged_json, &sig_bytes, None, None, false).unwrap_err();
    assert_eq!(err_no_root.stable_kind(), "tlog_verification_failed");
}

#[test]
fn rejects_invalid_or_missing_checkpoint_signature() {
    let (sig_bytes, stmt_id, sha256_hex) = make_signed_pqsig();
    let rekor_key = Ed25519SigningKey::generate().unwrap();
    let pk = rekor_key.public_key_bytes();
    let pk_hex = hex::encode(pk);
    let origin = "rekor.sigstore.dev - 12345";
    let log_id = rekor_log_id_for_public_key(&pk).unwrap();
    let pinned_key = derive_rekor_key_id(&pk, origin);

    // 5-byte zero signature with valid public key.
    let (bad_sig_json, root_hex) = build_rekor_proof_json(
        &stmt_id,
        &sha256_hex,
        origin,
        &log_id,
        Some(&pk_hex),
        Some(Some(vec![0, 0, 0, 0, 0])),
        &rekor_key,
    );
    let err = verify_rekor_proof_json(&bad_sig_json, &sig_bytes, Some(&pinned_key), None, true)
        .unwrap_err();
    assert_eq!(err.stable_kind(), "tlog_verification_failed");
    assert!(
        err.to_string().contains("signature verification failed"),
        "unexpected error: {err}"
    );

    // Even in --tlog-root mode, an embedded checkpoint_public_key with an invalid signature fails closed.
    let err_root = verify_rekor_proof_json(&bad_sig_json, &sig_bytes, None, Some(&root_hex), true)
        .unwrap_err();
    assert_eq!(err_root.stable_kind(), "tlog_verification_failed");

    // Empty signature section fails closed.
    let (empty_sig_json, _) = build_rekor_proof_json(
        &stmt_id,
        &sha256_hex,
        origin,
        &log_id,
        Some(&pk_hex),
        Some(None),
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
fn rejects_attacker_keypair_copying_pinned_log_id_and_origin() {
    let (sig_bytes, stmt_id, sha256_hex) = make_signed_pqsig();
    let trusted_key = Ed25519SigningKey::generate().unwrap();
    let trusted_pk = trusted_key.public_key_bytes();
    let origin = "rekor.sigstore.dev - 12345";
    let trusted_log_id = rekor_log_id_for_public_key(&trusted_pk).unwrap();
    let pinned_key = derive_rekor_key_id(&trusted_pk, origin);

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
        Some(&attacker_pk_hex),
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
        Some(&attacker_pk_hex),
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

#[test]
fn root_only_mode_accepts_pinned_root_without_public_key_and_never_matches_key_id() {
    let (sig_bytes, stmt_id, sha256_hex) = make_signed_pqsig();
    let rekor_key = Ed25519SigningKey::generate().unwrap();
    let pk = rekor_key.public_key_bytes();
    let origin = "rekor.sigstore.dev - 12345";
    let log_id = rekor_log_id_for_public_key(&pk).unwrap();
    let pinned_key = derive_rekor_key_id(&pk, origin);

    let (root_only_json, root_hex) = build_rekor_proof_json(
        &stmt_id,
        &sha256_hex,
        origin,
        &log_id,
        None,
        None,
        &rekor_key,
    );

    let verified =
        verify_rekor_proof_json(&root_only_json, &sig_bytes, None, Some(&root_hex), true).unwrap();
    assert_ne!(verified.log_key_id, pinned_key);
    assert_ne!(
        verified.log_key_id,
        KeyId(pqvcs_kernel::crypto::jws::sha384_digest(
            format!("rekor-log-id/v1\0{log_id}\0{origin}").as_bytes()
        ))
    );
}
