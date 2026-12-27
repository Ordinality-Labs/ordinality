use std::fs;

use pqvcs_kernel::encoding::Canonical;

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
    };
    let ctx = VerifyContext {
        pins,
        revocations: None,
        oidc_jwks: None,
        oidc_mode: false,
        tsa_keys: None,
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
    };

    let ctx = VerifyContext {
        pins,
        revocations: None,
        oidc_jwks: None,
        oidc_mode: false,
        tsa_keys: None,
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

fn build_test_oidc_fixture(
    issuer: &str,
    repo: &str,
    eph: &pqvcs_kernel::crypto::KeyPair,
    now_ms: u64,
) -> (String, String) {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};

    use crate::base64::encode_standard;
    use crate::display::escape;
    use crate::json::Json;
    use crate::oidc::{OIDC_ATTESTATION_SCHEMA, OIDC_AUDIENCE_PREFIX};

    let b64_url = |input: &[u8]| {
        encode_standard(input)
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_owned()
    };

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let oidc_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
    let pub_raw = oidc_kp.public_key().as_ref();
    let jwk = format!(
        r#"{{"kty":"EC","crv":"P-256","kid":"batch-k1","use":"sig","alg":"ES256","x":"{}","y":"{}"}}"#,
        b64_url(&pub_raw[1..33]),
        b64_url(&pub_raw[33..65]),
    );
    let jwks_json = format!(r#"{{"keys":[{jwk}]}}"#);

    let eph_id = hex::encode(eph.key_id().as_bytes());
    let now_secs = now_ms / 1000;
    let header = r#"{"alg":"ES256","typ":"JWT","kid":"batch-k1"}"#;
    let payload = format!(
        r#"{{"iss":"{issuer}","sub":"repo:{repo}:ref:refs/heads/main","aud":"{OIDC_AUDIENCE_PREFIX}{eph_id}","repository":"{repo}","iat":{},"nbf":{},"exp":{}}}"#,
        now_secs.saturating_sub(60),
        now_secs.saturating_sub(60),
        now_secs + 600,
    );
    let signing_input = format!(
        "{}.{}",
        b64_url(header.as_bytes()),
        b64_url(payload.as_bytes())
    );
    let sig_der = oidc_kp.sign(&rng, signing_input.as_bytes()).unwrap();
    let der = sig_der.as_ref();
    let mut pos = 2;
    if der[1] & 0x80 != 0 {
        pos += (der[1] & 0x7f) as usize;
    }
    let r_len = der[pos + 1] as usize;
    let r = der[pos + 2..pos + 2 + r_len]
        .strip_prefix(&[0x00])
        .unwrap_or(&der[pos + 2..pos + 2 + r_len]);
    pos += 2 + r_len;
    let s_len = der[pos + 1] as usize;
    let s = der[pos + 2..pos + 2 + s_len]
        .strip_prefix(&[0x00])
        .unwrap_or(&der[pos + 2..pos + 2 + s_len]);
    let mut raw_sig = [0u8; 64];
    raw_sig[32 - r.len()..32].copy_from_slice(r);
    raw_sig[64 - s.len()..64].copy_from_slice(s);
    let jwt = format!("{signing_input}.{}", b64_url(&raw_sig));

    let mut bind_payload = Vec::new();
    bind_payload.extend_from_slice(b"pqvcs/oidc-attestation/v1\0");
    for part in [eph.key_id().as_bytes(), jwt.as_bytes(), b"".as_slice()] {
        bind_payload.extend_from_slice(&u32::try_from(part.len()).unwrap().to_be_bytes());
        bind_payload.extend_from_slice(part);
    }
    bind_payload.extend_from_slice(&now_ms.to_be_bytes());
    let bind_sig = eph.sign(&bind_payload).unwrap();
    let pk = eph.public();
    let att_json = Json::Object(vec![
        ("schema", Json::text(OIDC_ATTESTATION_SCHEMA)),
        ("ephemeral_key_id", Json::text(&eph_id)),
        ("ephemeral_algorithm", Json::text(escape(pk.alg().id()))),
        ("ephemeral_public_key", Json::text(hex::encode(pk.encode()))),
        ("oidc_token", Json::text(&jwt)),
        ("rfc3161_timestamp_token", Json::Null),
        ("created_at_ms", Json::Number(now_ms)),
        (
            "binding_signature",
            Json::text(hex::encode(bind_sig.bytes())),
        ),
    ])
    .render();
    (jwks_json, att_json)
}

/// Serializes unit tests that observe or dispatch to `OidcVerifyPool::global()`
/// so `cargo test`'s in-process test threads do not race on `dispatch_count()`.
static OIDC_POOL_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn make_test_jwks_resolver(issuer: &str, jwks_json: &str) -> JwksResolver {
    let jwks = crate::oidc::OfflineJwks::parse(jwks_json).unwrap();
    JwksResolver::from_offline_jwks(issuer, jwks)
}

#[test]
fn batch_workers_gt_one_keep_oidc_checks_inline_without_pool_dispatch() {
    use pqvcs_kernel::artifact::{Claims, SignatureFile};
    use pqvcs_kernel::clock::{Clock, SystemClock};
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::hash::HashAlgorithm;

    use crate::oidc_pool::OidcVerifyPool;

    let issuer = "https://token.actions.githubusercontent.com";
    let repo = "Ordinality-Labs/demo";
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-batch-oidc-inline-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let eph = KeyPair::generate(Profile::Default).unwrap();
    let now_ms = SystemClock.now();
    let (jwks_json, att_json) = build_test_oidc_fixture(issuer, repo, &eph, now_ms);
    let resolver = make_test_jwks_resolver(issuer, &jwks_json);

    let mut files = Vec::new();
    for i in 0..4 {
        let name = format!("batch-oidc-{i}.bin");
        let path = dir.join(&name);
        let data = format!("batch oidc payload {i}");
        fs::write(&path, data.as_bytes()).unwrap();
        let (digest, length) = ArtifactDigest::of_reader(
            HashAlgorithm::Sha384,
            &mut std::io::Cursor::new(data.as_bytes()),
        )
        .unwrap();
        let sig = SignatureFile::sign(
            &eph,
            digest,
            length,
            Claims::new(now_ms).with_name(name.as_bytes()),
        )
        .unwrap()
        .encode()
        .unwrap();
        let sig_path = dir.join(format!("batch-oidc-{i}.bin.pqsig"));
        fs::write(&sig_path, sig).unwrap();
        let att_path = dir.join(format!("batch-oidc-{i}.bin.pqsig.oidc.json"));
        fs::write(&att_path, &att_json).unwrap();
        files.push(path);
    }

    let args = make_verify_args(files.clone(), Vec::new(), None, Some(issuer), Some(repo));
    let ctx = make_verify_ctx(Vec::new(), Some(resolver), true, None);

    let _pool_guard = OIDC_POOL_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let before_par = OidcVerifyPool::global().dispatch_count();
    let par = verify_batch_with_workers(&files, &ctx, &args, 4);
    let after_par = OidcVerifyPool::global().dispatch_count();
    drop(_pool_guard);
    assert_eq!(
        after_par, before_par,
        "batch workers with workers > 1 must execute OIDC checks inline without dispatching to OidcVerifyPool"
    );
    assert_eq!(par.len(), files.len());
    for outcome in &par {
        assert!(outcome.is_ok(), "expected Ok, got {outcome:?}");
    }

    let seq = verify_batch_with_workers(&files, &ctx, &args, 1);
    assert_eq!(seq.len(), par.len());
    for (a, b) in seq.into_iter().zip(par) {
        assert_eq!(a.unwrap(), b.unwrap());
    }

    let _ = fs::remove_dir_all(&dir);
}

fn write_test_tlog_proof(
    sig_path: &Path,
    sig_file: &SignatureFile,
    tlog_key: &pqvcs_kernel::crypto::KeyPair,
    integrated_time_ms: u64,
) {
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::merkle::leaf_hash;

    use crate::tlog::{render_tlog_proof_json, tlog_checkpoint_payload, tlog_leaf_payload};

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
    let mut proof_path = sig_path.as_os_str().to_os_string();
    proof_path.push(".tlog.json");
    fs::write(PathBuf::from(proof_path), json).unwrap();
}

fn make_verify_args(
    files: Vec<PathBuf>,
    keys: Vec<KeyId>,
    tlog_key: Option<KeyId>,
    oidc_issuer: Option<&str>,
    oidc_repo: Option<&str>,
) -> VerifyArgs {
    VerifyArgs {
        files,
        keys,
        key_files: Vec::new(),
        oidc_issuer: oidc_issuer.map(str::to_owned),
        oidc_repo: oidc_repo.map(str::to_owned),
        oidc_subject: None,
        oidc_jwks: None,
        oidc_attestation: None,
        offline: true,
        ca_bundle: None,
        tlog_proof: None,
        tlog_key,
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

fn make_verify_ctx(
    pins: Vec<KeyId>,
    oidc_jwks: Option<JwksResolver>,
    oidc_mode: bool,
    tlog_key: Option<KeyId>,
) -> VerifyContext {
    VerifyContext {
        pins,
        revocations: None,
        oidc_jwks,
        oidc_mode,
        tsa_keys: None,
        tlog_key,
        tlog_root: None,
        require_tlog: tlog_key.is_some(),
        batch_cache: BatchVerifyCache::default(),
    }
}

fn assert_same_verify_outcome(a: FileVerifyOutcome, b: FileVerifyOutcome, label: &str) {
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

#[test]
fn backend_verify_one_parallel_matches_serial_and_preserves_error_precedence() {
    use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
    use pqvcs_kernel::crypto::{KeyPair, Profile, Signature};
    use pqvcs_kernel::hash::HashAlgorithm;

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-verify-one-overlap-{}",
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

    let make_args = |path: &Path, tlog_key_id: Option<KeyId>, oidc_repo: Option<&str>| {
        make_verify_args(
            vec![path.to_path_buf()],
            vec![key.key_id()],
            tlog_key_id,
            None,
            oidc_repo,
        )
    };

    // 1. Valid small (64 KiB) and large (300 KiB >= 256 KiB) files: plain and pinned+tlog.
    for (label, size) in [
        ("small-64k", 64 * 1024usize),
        ("large-300k", 300 * 1024usize),
    ] {
        let data = vec![0x3cu8; size];
        let (path, sig_path, sig_file) = write_signed(&format!("{label}.bin"), &data);
        write_test_tlog_proof(&sig_path, &sig_file, &tlog_key, 1_700_000_000_500);

        // Plain mode
        let plain_args = make_args(&path, None, None);
        let plain_ctx = make_verify_ctx(vec![key.key_id()], None, false, None);
        let seq = verify_one_with_parallelism(&path, &plain_ctx, &plain_args, 1);
        let par = verify_one_with_parallelism(&path, &plain_ctx, &plain_args, 4);
        assert!(seq.is_ok(), "{label} plain seq failed: {seq:?}");
        assert_same_verify_outcome(seq, par, &format!("{label}-plain"));

        // Pinned-key + tlog mode
        let tlog_args = make_args(&path, Some(tlog_key.key_id()), None);
        let tlog_ctx = make_verify_ctx(vec![key.key_id()], None, false, Some(tlog_key.key_id()));
        let seq = verify_one_with_parallelism(&path, &tlog_ctx, &tlog_args, 1);
        let par = verify_one_with_parallelism(&path, &tlog_ctx, &tlog_args, 4);
        assert!(seq.is_ok(), "{label} tlog seq failed: {seq:?}");
        assert_same_verify_outcome(seq, par, &format!("{label}-tlog"));
    }

    // 2. Simultaneous bad signature + tampered large artifact: BadSignature wins in both modes.
    let large_data = vec![0x7au8; 300 * 1024];
    let (bad_path, bad_sig_path, mut bad_sig_file) = write_signed("bad-sig-large.bin", &large_data);
    bad_sig_file.signed.signature = Signature::new(
        bad_sig_file.signed.signature.alg(),
        bad_sig_file
            .signed
            .signature
            .bytes()
            .iter()
            .enumerate()
            .map(|(i, b)| if i == 0 { b ^ 0xff } else { *b })
            .collect(),
    );
    fs::write(&bad_sig_path, bad_sig_file.encode().unwrap()).unwrap();
    let mut tampered = large_data.clone();
    tampered[0] ^= 0xff;
    fs::write(&bad_path, &tampered).unwrap();

    let plain_args = make_args(&bad_path, None, None);
    let plain_ctx = make_verify_ctx(vec![key.key_id()], None, false, None);
    let seq = verify_one_with_parallelism(&bad_path, &plain_ctx, &plain_args, 1);
    let par = verify_one_with_parallelism(&bad_path, &plain_ctx, &plain_args, 4);
    assert_eq!(seq.as_ref().unwrap_err().stable_kind(), "bad_signature");
    assert_same_verify_outcome(seq, par, "simultaneous-bad-sig-and-digest");

    // 3. Simultaneous bad tlog proof + bad signature + missing artifact: tlog error wins.
    let mut bad_tlog_path = bad_sig_path.as_os_str().to_os_string();
    bad_tlog_path.push(".tlog.json");
    fs::write(PathBuf::from(&bad_tlog_path), "{not valid json").unwrap();
    fs::remove_file(&bad_path).unwrap();

    let tlog_args = make_args(&bad_path, Some(tlog_key.key_id()), None);
    let tlog_ctx = make_verify_ctx(vec![key.key_id()], None, false, Some(tlog_key.key_id()));
    let seq = verify_one_with_parallelism(&bad_path, &tlog_ctx, &tlog_args, 1);
    let par = verify_one_with_parallelism(&bad_path, &tlog_ctx, &tlog_args, 4);
    assert_eq!(
        seq.as_ref().unwrap_err().stable_kind(),
        "tlog_verification_failed"
    );
    assert_same_verify_outcome(seq, par, "simultaneous-tlog-and-missing-artifact");

    // 4. Simultaneous OIDC failure + bad tlog proof + missing artifact: OIDC error wins.
    let oidc_args = make_args(&bad_path, Some(tlog_key.key_id()), Some("owner/repo"));
    let oidc_ctx = make_verify_ctx(vec![key.key_id()], None, true, Some(tlog_key.key_id()));
    let seq = verify_one_with_parallelism(&bad_path, &oidc_ctx, &oidc_args, 1);
    let par = verify_one_with_parallelism(&bad_path, &oidc_ctx, &oidc_args, 4);
    assert_eq!(
        seq.as_ref().unwrap_err().stable_kind(),
        "oidc_verification_failed"
    );
    assert_same_verify_outcome(seq, par, "simultaneous-oidc-and-tlog");

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn backend_verify_one_oidc_overlap_matches_serial_and_preserves_error_precedence() {
    use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
    use pqvcs_kernel::clock::{Clock, SystemClock};
    use pqvcs_kernel::crypto::{KeyPair, Profile, Signature};
    use pqvcs_kernel::hash::HashAlgorithm;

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

#[test]
fn verify_one_enforces_cryptographically_bound_rekor_checkpoint_signatures() {
    use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
    use pqvcs_kernel::crypto::jws::{sha256_digest, Ed25519SigningKey};
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::hash::HashAlgorithm;

    use crate::base64::encode_standard;
    use crate::json::Json;
    use crate::rekor::{
        derive_rekor_key_id, rekor_log_id_for_public_key, rfc6962_leaf_hash, REKOR_PROOF_SCHEMA,
    };

    let dir = std::env::temp_dir().join(format!("pqvcs-sign-rekor-bind-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let signer = KeyPair::generate(Profile::Default).unwrap();
    let artifact = dir.join("release.bin");
    let data = b"signed-release-payload";
    fs::write(&artifact, data).unwrap();
    let (digest, len) = ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
    let sig_file = SignatureFile::sign(
        &signer,
        digest,
        len,
        Claims::new(1_700_000_000).with_name(b"release.bin"),
    )
    .unwrap();
    let stmt_id = sig_file.statement_id().unwrap().to_string();
    let stmt_sha256_hex = hex::encode(sha256_digest(&sig_file.signed.payload));
    let sig_path = dir.join("release.bin.pqsig");
    fs::write(&sig_path, sig_file.encode().unwrap()).unwrap();

    let rekor_key = Ed25519SigningKey::generate().unwrap();
    let rekor_pk = rekor_key.public_key_bytes();
    let rekor_pk_hex = hex::encode(rekor_pk);
    let origin = "rekor.sigstore.dev - 1234567890";
    let rekor_log_id = rekor_log_id_for_public_key(&rekor_pk).unwrap();
    let pinned_tlog_key = derive_rekor_key_id(&rekor_pk, origin);

    let rekor_body = format!(
        r#"{{"apiVersion":"0.0.1","kind":"hashedrekord","spec":{{"data":{{"hash":{{"algorithm":"sha256","value":"{stmt_sha256_hex}"}}}}}}}}"#
    );
    let body_b64 = encode_standard(rekor_body.as_bytes());
    let root = rfc6962_leaf_hash(rekor_body.as_bytes());
    let root_hex = hex::encode(root);
    let note_body = format!("{origin}\n1\n{}\n", encode_standard(&root));

    let write_proof = |pk_hex: Option<&str>, log_id: &str, sig_raw: &[u8]| {
        let checkpoint = format!(
            "{note_body}\n\u{2014} {origin} {}\n",
            encode_standard(sig_raw)
        );
        let mut fields = vec![
            ("schema", Json::text(REKOR_PROOF_SCHEMA)),
            ("statement_id", Json::text(&stmt_id)),
            ("uuid", Json::text("uuid-1")),
            ("log_id", Json::text(log_id)),
            ("log_index", Json::Number(0)),
            ("integrated_time", Json::Number(1_700_000_005)),
            ("body", Json::text(&body_b64)),
        ];
        if let Some(pk) = pk_hex {
            fields.push(("checkpoint_public_key", Json::text(pk)));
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
        let proof_path = dir.join("release.bin.pqsig.tlog.json");
        fs::write(&proof_path, Json::Object(fields).render()).unwrap();
    };

    let make_verify_ctx = || VerifyContext {
        pins: vec![signer.key_id()],
        revocations: None,
        oidc_jwks: None,
        oidc_mode: false,
        tsa_keys: None,
        tlog_key: Some(pinned_tlog_key),
        tlog_root: None,
        require_tlog: true,
        batch_cache: BatchVerifyCache::default(),
    };
    let args = VerifyArgs {
        files: vec![artifact.clone()],
        keys: vec![signer.key_id()],
        key_files: Vec::new(),
        oidc_issuer: None,
        oidc_repo: None,
        oidc_subject: None,
        oidc_jwks: None,
        oidc_attestation: None,
        offline: true,
        ca_bundle: None,
        tlog_proof: None,
        tlog_key: Some(pinned_tlog_key),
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

    // 1. Valid signed checkpoint with matching pinned --tlog-key passes.
    let mut valid_sig = vec![0x01, 0x02, 0x03, 0x04];
    valid_sig.extend_from_slice(&rekor_key.sign(note_body.as_bytes()));
    write_proof(Some(&rekor_pk_hex), &rekor_log_id, &valid_sig);
    let (_, _, _, tlog) = verify_one(&artifact, &make_verify_ctx(), &args).unwrap();
    assert_eq!(tlog.unwrap().log_key_id, pinned_tlog_key);

    // 2. Omitting checkpoint_public_key with 5-byte zero signature fails closed.
    write_proof(None, &rekor_log_id, &[0, 0, 0, 0, 0]);
    let err = verify_one(&artifact, &make_verify_ctx(), &args).unwrap_err();
    assert_eq!(err.stable_kind(), "tlog_verification_failed");

    // 3. Invalid signature with checkpoint_public_key present fails closed.
    write_proof(Some(&rekor_pk_hex), &rekor_log_id, &[0, 0, 0, 0, 0]);
    let err = verify_one(&artifact, &make_verify_ctx(), &args).unwrap_err();
    assert_eq!(err.stable_kind(), "tlog_verification_failed");

    // 4. Attacker-controlled keypair copying pinned log_id and origin fails closed.
    let attacker = Ed25519SigningKey::generate().unwrap();
    let attacker_pk_hex = hex::encode(attacker.public_key_bytes());
    let mut attacker_sig = vec![0x01, 0x02, 0x03, 0x04];
    attacker_sig.extend_from_slice(&attacker.sign(note_body.as_bytes()));
    write_proof(Some(&attacker_pk_hex), &rekor_log_id, &attacker_sig);
    let err = verify_one(&artifact, &make_verify_ctx(), &args).unwrap_err();
    assert_eq!(err.stable_kind(), "tlog_verification_failed");

    fs::remove_dir_all(&dir).unwrap();
}
