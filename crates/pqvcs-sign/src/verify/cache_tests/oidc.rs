use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING,
};
use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use rcgen::{
    CertificateParams, PublicKeyData, SignatureAlgorithm, SigningKey, PKCS_ECDSA_P256_SHA256,
};

use super::super::{
    verify_batch_with_workers, verify_oidc_for_sig, BatchVerifyCache, JwksResolver, KeyId,
    OidcAttestationCacheKey, Path, RevocationManifest, TrustedTsaKeys, VerifyContext,
};
use super::test_verify_args;
use crate::base64::encode_standard;
use crate::display::escape;
use crate::json::Json;
use crate::oidc::{
    OfflineJwks, VerifiedOidcAttestation, OIDC_ATTESTATION_SCHEMA, OIDC_AUDIENCE_PREFIX,
};
use crate::rfc3161::parse_tsa_certificates;

fn encode_url_no_pad(data: &[u8]) -> String {
    encode_standard(data)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_owned()
}

struct OidcFixture {
    issuer: &'static str,
    repo: &'static str,
    subject: String,
    nbf: u64,
    exp: u64,
    eph: KeyPair,
    offline_jwks: OfflineJwks,
    att_doc: String,
}

impl OidcFixture {
    fn generate() -> Self {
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
        let subject = format!("repo:{repo}:ref:refs/heads/main");

        let eph = KeyPair::generate(Profile::Default).unwrap();
        let eph_id_hex = hex::encode(eph.key_id().as_bytes());
        let nbf = 1_750_000_000u64;
        let exp = nbf + 600;

        let header_b64 = encode_url_no_pad(br#"{"alg":"ES256","kid":"batch-kid","typ":"JWT"}"#);
        let claims_json = format!(
            r#"{{"iss":"{issuer}","sub":"{subject}","aud":"{OIDC_AUDIENCE_PREFIX}{eph_id_hex}","repository":"{repo}","nbf":{nbf},"iat":{nbf},"exp":{exp}}}"#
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

        Self {
            issuer,
            repo,
            subject,
            nbf,
            exp,
            eph,
            offline_jwks,
            att_doc,
        }
    }

    fn sign_artifact(
        &self,
        dir: &Path,
        name: &str,
        data: &[u8],
        signing_time_ms: u64,
    ) -> (PathBuf, PathBuf) {
        let path = dir.join(name);
        fs::write(&path, data).unwrap();
        let (digest, length) =
            ArtifactDigest::of_reader(HashAlgorithm::Sha384, &mut &data[..]).unwrap();
        let sig = SignatureFile::sign(
            &self.eph,
            digest,
            length,
            Claims::new(signing_time_ms).with_name(name.as_bytes()),
        )
        .unwrap()
        .encode()
        .unwrap();
        let sig_path = dir.join(format!("{name}.pqsig"));
        fs::write(&sig_path, sig).unwrap();
        (path, sig_path)
    }
}

fn generate_test_jwks(kid: &str) -> OfflineJwks {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
    let pub_bytes = kp.public_key().as_ref();
    let x = encode_url_no_pad(&pub_bytes[1..33]);
    let y = encode_url_no_pad(&pub_bytes[33..65]);
    let json = format!(
        r#"{{"keys":[{{"kty":"EC","crv":"P-256","alg":"ES256","kid":"{kid}","x":"{x}","y":"{y}"}}]}}"#
    );
    OfflineJwks::parse(&json).unwrap()
}

struct TestTsaSigner {
    kp: EcdsaKeyPair,
    pub_bytes: Vec<u8>,
}

impl TestTsaSigner {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
        let pub_bytes = kp.public_key().as_ref().to_vec();
        Self { kp, pub_bytes }
    }
}

impl PublicKeyData for TestTsaSigner {
    fn der_bytes(&self) -> &[u8] {
        &self.pub_bytes
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

impl SigningKey for TestTsaSigner {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let rng = SystemRandom::new();
        Ok(self.kp.sign(&rng, msg).unwrap().as_ref().to_vec())
    }
}

fn generate_test_tsa_keys(cn: &str) -> TrustedTsaKeys {
    let signer = TestTsaSigner::generate();
    let mut params = CertificateParams::new(vec![cn.to_owned()]).unwrap();
    params.serial_number = Some(1u64.into());
    let cert = params.self_signed(&signer).unwrap();
    parse_tsa_certificates(cert.der().as_ref()).unwrap()
}

#[test]
fn oidc_cache_key_distinguishes_payload_and_all_policy_inputs() {
    let payload = br#"{"schema":"ordinality.oidc-attestation.v1","k":1}"#;
    let payload_diff_byte = br#"{"schema":"ordinality.oidc-attestation.v1","k":2}"#;
    let payload_diff_ws = br#"{"schema":"ordinality.oidc-attestation.v1", "k":1}"#;

    let jwks_a = generate_test_jwks("kid-a");
    let jwks_b = generate_test_jwks("kid-b");
    let tsa_a = generate_test_tsa_keys("tsa-a.example.test");
    let tsa_b = generate_test_tsa_keys("tsa-b.example.test");

    let base_resolver = JwksResolver::from_policy_for_test(
        "https://oidc.example.test",
        true,
        true,
        Some(PathBuf::from("/ca/a.pem")),
        Some(PathBuf::from("/cache/a.jwks.json")),
        Some(jwks_a.clone()),
    );
    let base_key = OidcAttestationCacheKey::compute(
        payload,
        "https://oidc.example.test",
        Some("Ordinality-Labs/ordinality"),
        &base_resolver,
        Some(&tsa_a),
    );

    // Trailing-slash normalization on expected_issuer and resolver issuer must produce identical keys.
    let trailing_slash_resolver = JwksResolver::from_policy_for_test(
        "https://oidc.example.test/",
        true,
        true,
        Some(PathBuf::from("/ca/a.pem")),
        Some(PathBuf::from("/cache/a.jwks.json")),
        Some(jwks_a.clone()),
    );
    assert_eq!(
        base_key,
        OidcAttestationCacheKey::compute(
            payload,
            "https://oidc.example.test/",
            Some("Ordinality-Labs/ordinality"),
            &trailing_slash_resolver,
            Some(&tsa_a),
        )
    );

    // Mutating raw payload bytes (content or whitespace) must change key.
    assert_ne!(
        base_key,
        OidcAttestationCacheKey::compute(
            payload_diff_byte,
            "https://oidc.example.test",
            Some("Ordinality-Labs/ordinality"),
            &base_resolver,
            Some(&tsa_a),
        )
    );
    assert_ne!(
        base_key,
        OidcAttestationCacheKey::compute(
            payload_diff_ws,
            "https://oidc.example.test",
            Some("Ordinality-Labs/ordinality"),
            &base_resolver,
            Some(&tsa_a),
        )
    );

    // Mutating expected_issuer must change key.
    assert_ne!(
        base_key,
        OidcAttestationCacheKey::compute(
            payload,
            "https://other-oidc.example.test",
            Some("Ordinality-Labs/ordinality"),
            &base_resolver,
            Some(&tsa_a),
        )
    );

    // Mutating expected_repo (None vs Some("") vs distinct repo) must change key.
    let key_repo_none = OidcAttestationCacheKey::compute(
        payload,
        "https://oidc.example.test",
        None,
        &base_resolver,
        Some(&tsa_a),
    );
    let key_repo_empty = OidcAttestationCacheKey::compute(
        payload,
        "https://oidc.example.test",
        Some(""),
        &base_resolver,
        Some(&tsa_a),
    );
    let key_repo_other = OidcAttestationCacheKey::compute(
        payload,
        "https://oidc.example.test",
        Some("Ordinality-Labs/other"),
        &base_resolver,
        Some(&tsa_a),
    );
    assert_ne!(base_key, key_repo_none);
    assert_ne!(base_key, key_repo_empty);
    assert_ne!(key_repo_none, key_repo_empty);
    assert_ne!(base_key, key_repo_other);

    // Mutating each JwksResolver field must change key.
    let diff_issuer_resolver = JwksResolver::from_policy_for_test(
        "https://other.example.test",
        true,
        true,
        Some(PathBuf::from("/ca/a.pem")),
        Some(PathBuf::from("/cache/a.jwks.json")),
        Some(jwks_a.clone()),
    );
    assert_ne!(
        base_key,
        OidcAttestationCacheKey::compute(
            payload,
            "https://oidc.example.test",
            Some("Ordinality-Labs/ordinality"),
            &diff_issuer_resolver,
            Some(&tsa_a),
        )
    );

    let diff_offline_resolver = JwksResolver::from_policy_for_test(
        "https://oidc.example.test",
        false,
        true,
        Some(PathBuf::from("/ca/a.pem")),
        Some(PathBuf::from("/cache/a.jwks.json")),
        Some(jwks_a.clone()),
    );
    assert_ne!(
        base_key,
        OidcAttestationCacheKey::compute(
            payload,
            "https://oidc.example.test",
            Some("Ordinality-Labs/ordinality"),
            &diff_offline_resolver,
            Some(&tsa_a),
        )
    );

    let diff_explicit_resolver = JwksResolver::from_policy_for_test(
        "https://oidc.example.test",
        true,
        false,
        Some(PathBuf::from("/ca/a.pem")),
        Some(PathBuf::from("/cache/a.jwks.json")),
        Some(jwks_a.clone()),
    );
    assert_ne!(
        base_key,
        OidcAttestationCacheKey::compute(
            payload,
            "https://oidc.example.test",
            Some("Ordinality-Labs/ordinality"),
            &diff_explicit_resolver,
            Some(&tsa_a),
        )
    );

    let diff_ca_resolver = JwksResolver::from_policy_for_test(
        "https://oidc.example.test",
        true,
        true,
        Some(PathBuf::from("/ca/b.pem")),
        Some(PathBuf::from("/cache/a.jwks.json")),
        Some(jwks_a.clone()),
    );
    assert_ne!(
        base_key,
        OidcAttestationCacheKey::compute(
            payload,
            "https://oidc.example.test",
            Some("Ordinality-Labs/ordinality"),
            &diff_ca_resolver,
            Some(&tsa_a),
        )
    );

    let diff_cache_path_resolver = JwksResolver::from_policy_for_test(
        "https://oidc.example.test",
        true,
        true,
        Some(PathBuf::from("/ca/a.pem")),
        Some(PathBuf::from("/cache/b.jwks.json")),
        Some(jwks_a.clone()),
    );
    assert_ne!(
        base_key,
        OidcAttestationCacheKey::compute(
            payload,
            "https://oidc.example.test",
            Some("Ordinality-Labs/ordinality"),
            &diff_cache_path_resolver,
            Some(&tsa_a),
        )
    );

    let diff_jwks_resolver = JwksResolver::from_policy_for_test(
        "https://oidc.example.test",
        true,
        true,
        Some(PathBuf::from("/ca/a.pem")),
        Some(PathBuf::from("/cache/a.jwks.json")),
        Some(jwks_b),
    );
    assert_ne!(
        base_key,
        OidcAttestationCacheKey::compute(
            payload,
            "https://oidc.example.test",
            Some("Ordinality-Labs/ordinality"),
            &diff_jwks_resolver,
            Some(&tsa_a),
        )
    );

    let none_jwks_resolver = JwksResolver::from_policy_for_test(
        "https://oidc.example.test",
        true,
        true,
        Some(PathBuf::from("/ca/a.pem")),
        Some(PathBuf::from("/cache/a.jwks.json")),
        None,
    );
    assert_ne!(
        base_key,
        OidcAttestationCacheKey::compute(
            payload,
            "https://oidc.example.test",
            Some("Ordinality-Labs/ordinality"),
            &none_jwks_resolver,
            Some(&tsa_a),
        )
    );

    // Mutating TrustedTsaKeys (None vs Some(tsa_a) vs Some(tsa_b)) must change key.
    let key_tsa_none = OidcAttestationCacheKey::compute(
        payload,
        "https://oidc.example.test",
        Some("Ordinality-Labs/ordinality"),
        &base_resolver,
        None,
    );
    let key_tsa_b = OidcAttestationCacheKey::compute(
        payload,
        "https://oidc.example.test",
        Some("Ordinality-Labs/ordinality"),
        &base_resolver,
        Some(&tsa_b),
    );
    assert_ne!(base_key, key_tsa_none);
    assert_ne!(base_key, key_tsa_b);
    assert_ne!(key_tsa_none, key_tsa_b);
}

#[test]
fn oidc_single_flight_cache_runs_verifier_once_for_concurrent_misses_and_never_caches_errors() {
    let cache = Arc::new(BatchVerifyCache::default());
    let jwks = generate_test_jwks("sf-kid");
    let resolver = JwksResolver::from_offline_jwks("https://oidc.example.test", jwks);
    let key = OidcAttestationCacheKey::compute(
        br#"{"schema":"ordinality.oidc-attestation.v1","id":"ok"}"#,
        "https://oidc.example.test",
        Some("Ordinality-Labs/ordinality"),
        &resolver,
        None,
    );
    let sample = VerifiedOidcAttestation {
        key_id: KeyId([0x42; 48]),
        issuer: "https://oidc.example.test".to_owned(),
        repository: Some("Ordinality-Labs/ordinality".to_owned()),
        subject: Some("repo:Ordinality-Labs/ordinality:ref:refs/heads/main".to_owned()),
        email: None,
        unverified_email_ignored: false,
        workflow: None,
        sha: None,
        git_ref: None,
        not_before_secs: Some(1_750_000_000),
        expires_at_secs: Some(1_750_000_600),
        has_timestamp_token: false,
        verified_timestamp_secs: None,
    };

    let threads = 8usize;
    let barrier = Arc::new(Barrier::new(threads));
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let barrier = Arc::clone(&barrier);
                let sample = sample.clone();
                scope.spawn(move || {
                    barrier.wait();
                    let got = cache
                        .get_or_verify_oidc(key, || {
                            std::thread::sleep(std::time::Duration::from_millis(15));
                            Ok::<VerifiedOidcAttestation, &'static str>(sample)
                        })
                        .unwrap();
                    assert_eq!(got.key_id, KeyId([0x42; 48]));
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    });
    assert_eq!(cache.oidc_attestation_verifications(), 1);
    assert!(cache.contains_oidc_attestation(&key));

    let bad_key = OidcAttestationCacheKey::compute(
        br#"{"schema":"ordinality.oidc-attestation.v1","id":"bad"}"#,
        "https://oidc.example.test",
        Some("Ordinality-Labs/ordinality"),
        &resolver,
        None,
    );
    for expected_calls in 2..=4usize {
        let err = cache
            .get_or_verify_oidc(bad_key, || {
                Err::<VerifiedOidcAttestation, &'static str>("bad oidc")
            })
            .unwrap_err();
        assert_eq!(err, "bad oidc");
        assert!(!cache.contains_oidc_attestation(&bad_key));
        assert_eq!(cache.oidc_attestation_verifications(), expected_calls);
    }
}

#[test]
fn backend_batch_verify_shared_oidc_attestation_verifies_once_and_enforces_window() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-oidc-batch-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let fx = OidcFixture::generate();
    fs::write(dir.join("oidc-attestation.json"), &fx.att_doc).unwrap();

    // Sign 8 files: 7 inside the OIDC validity window, 1 outside (index 5).
    let mut files = Vec::new();
    for i in 0..8usize {
        let name = format!("oidc-item-{i:02}.bin");
        let data = vec![u8::try_from(i + 1).unwrap(); 1024];
        let signing_time_ms = if i == 5 {
            (fx.exp + 1000) * 1000 // Outside [nbf - 300s, exp + 300s]
        } else {
            (fx.nbf + 60 + i as u64) * 1000
        };
        let (path, _) = fx.sign_artifact(&dir, &name, &data, signing_time_ms);
        files.push(path);
    }

    let mut args = test_verify_args(files.clone(), Vec::new());
    args.oidc_issuer = Some(fx.issuer.to_owned());
    args.oidc_repo = Some(fx.repo.to_owned());

    let ctx = VerifyContext {
        pins: Vec::new(),
        revocations: None,
        oidc_jwks: Some(JwksResolver::from_offline_jwks(
            fx.issuer,
            fx.offline_jwks.clone(),
        )),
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
            assert_eq!(att.key_id, fx.eph.key_id());
            assert_eq!(att.repository.as_deref(), Some(fx.repo));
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
fn backend_batch_verify_per_file_identical_oidc_sidecars_verifies_once() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-oidc-per-file-batch-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let fx = OidcFixture::generate();
    let file_count = 12usize;
    let mut files = Vec::with_capacity(file_count);
    for i in 0..file_count {
        let name = format!("release-item-{i:02}.bin");
        let data = vec![u8::try_from(i + 1).unwrap(); 1024 + i * 19];
        let (path, sig_path) =
            fx.sign_artifact(&dir, &name, &data, (fx.nbf + 30 + i as u64) * 1000);
        // Emit a separate byte-identical <file>.pqsig.oidc.json sidecar per artifact.
        let mut sidecar = sig_path.as_os_str().to_os_string();
        sidecar.push(".oidc.json");
        fs::write(PathBuf::from(sidecar), &fx.att_doc).unwrap();
        files.push(path);
    }

    let mut args = test_verify_args(files.clone(), Vec::new());
    args.oidc_issuer = Some(fx.issuer.to_owned());
    args.oidc_repo = Some(fx.repo.to_owned());

    let ctx = VerifyContext {
        pins: Vec::new(),
        revocations: None,
        oidc_jwks: Some(JwksResolver::from_offline_jwks(
            fx.issuer,
            fx.offline_jwks.clone(),
        )),
        oidc_mode: true,
        tsa_keys: None,
        tlog_key: None,
        tlog_root: None,
        require_tlog: false,
        batch_cache: BatchVerifyCache::default(),
    };

    let outcomes = verify_batch_with_workers(&files, &ctx, &args, 4);
    assert_eq!(outcomes.len(), file_count);
    for (i, outcome) in outcomes.into_iter().enumerate() {
        let (_, _, att, _) = outcome.unwrap_or_else(|e| panic!("file {i} failed: {e}"));
        let att = att.expect("expected verified OIDC attestation");
        assert_eq!(att.key_id, fx.eph.key_id());
        assert_eq!(att.repository.as_deref(), Some(fx.repo));
    }
    assert_eq!(
        ctx.batch_cache.oidc_attestation_verifications(),
        1,
        "identical per-file OIDC sidecars must verify cryptographically exactly once"
    );

    // Reusing the same BatchVerifyCache with a different repo policy or JWKS
    // trust root must never hit the previously cached decision.
    let mut wrong_repo_args = test_verify_args(files.clone(), Vec::new());
    wrong_repo_args.oidc_issuer = Some(fx.issuer.to_owned());
    wrong_repo_args.oidc_repo = Some("Ordinality-Labs/wrong-repo".to_owned());
    let wrong_repo_err = verify_oidc_for_sig(
        &dir.join("release-item-00.bin.pqsig"),
        &ctx,
        &wrong_repo_args,
        true,
        false,
    )
    .unwrap_err();
    assert_eq!(wrong_repo_err.stable_kind(), "oidc_verification_failed");
    assert_eq!(ctx.batch_cache.oidc_attestation_verifications(), 2);

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn backend_batch_verify_per_file_oidc_tampered_sidecar_fails_only_tampered_without_caching_error() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-oidc-per-file-tamper-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let fx = OidcFixture::generate();
    let file_count = 8usize;
    let mut files = Vec::with_capacity(file_count);
    let mut tampered_json_sidecar = PathBuf::new();
    let mut tampered_sig_sidecar = PathBuf::new();
    for i in 0..file_count {
        let name = format!("tamper-item-{i:02}.bin");
        let data = vec![u8::try_from(i + 1).unwrap(); 1024];
        let (path, sig_path) =
            fx.sign_artifact(&dir, &name, &data, (fx.nbf + 40 + i as u64) * 1000);
        let mut sidecar = sig_path.as_os_str().to_os_string();
        sidecar.push(".oidc.json");
        let sidecar_path = PathBuf::from(sidecar);
        if i == 2 {
            // Invalid JSON sidecar: must preserve exact sidecar path in error.
            fs::write(&sidecar_path, "{not valid json").unwrap();
            tampered_json_sidecar = sidecar_path;
        } else if i == 5 {
            // Structurally valid JSON with tampered binding_signature.
            let tampered = fx.att_doc.replacen(
                &format!(r#""created_at_ms":{}"#, fx.nbf * 1000),
                &format!(r#""created_at_ms":{}"#, fx.nbf * 1000 + 1),
                1,
            );
            assert_ne!(tampered, fx.att_doc);
            fs::write(&sidecar_path, tampered).unwrap();
            tampered_sig_sidecar = sidecar_path;
        } else {
            fs::write(&sidecar_path, &fx.att_doc).unwrap();
        }
        files.push(path);
    }

    let mut args = test_verify_args(files.clone(), Vec::new());
    args.oidc_issuer = Some(fx.issuer.to_owned());
    args.oidc_repo = Some(fx.repo.to_owned());

    let ctx = VerifyContext {
        pins: Vec::new(),
        revocations: None,
        oidc_jwks: Some(JwksResolver::from_offline_jwks(
            fx.issuer,
            fx.offline_jwks.clone(),
        )),
        oidc_mode: true,
        tsa_keys: None,
        tlog_key: None,
        tlog_root: None,
        require_tlog: false,
        batch_cache: BatchVerifyCache::default(),
    };

    let outcomes = verify_batch_with_workers(&files, &ctx, &args, 4);
    for (i, outcome) in outcomes.into_iter().enumerate() {
        match i {
            2 => {
                let err = outcome.unwrap_err();
                assert_eq!(err.stable_kind(), "oidc_verification_failed");
                assert!(
                    err.to_string()
                        .contains(&tampered_json_sidecar.display().to_string()),
                    "parse error must include failing sidecar path: {err}"
                );
            }
            5 => {
                let err = outcome.unwrap_err();
                assert_eq!(err.stable_kind(), "oidc_verification_failed");
                assert!(
                    err.to_string().contains("binding signature invalid"),
                    "unexpected error for tampered binding: {err}"
                );
            }
            _ => {
                outcome.unwrap_or_else(|e| panic!("valid file {i} failed: {e}"));
            }
        }
    }
    // 1 valid verification + 2 failed verifications (neither error cached).
    assert_eq!(ctx.batch_cache.oidc_attestation_verifications(), 3);

    // Re-verifying the tampered sidecar must run verification again (not cached).
    let sig5 = dir.join("tamper-item-05.bin.pqsig");
    let err_again = verify_oidc_for_sig(&sig5, &ctx, &args, true, false).unwrap_err();
    assert_eq!(err_again.stable_kind(), "oidc_verification_failed");
    assert_eq!(ctx.batch_cache.oidc_attestation_verifications(), 4);
    assert!(tampered_sig_sidecar.is_file());

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn backend_batch_verify_per_file_oidc_cache_hit_enforces_subject_pins_revocations_and_window() {
    use crate::revocation::{sign_entry, EntryKind};

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-oidc-per-file-checks-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let fx = OidcFixture::generate();
    let (file0, sig0) = fx.sign_artifact(&dir, "check-00.bin", b"payload-0", (fx.nbf + 10) * 1000);
    let (file1, sig1) = fx.sign_artifact(&dir, "check-01.bin", b"payload-1", (fx.exp + 900) * 1000);
    for sp in [&sig0, &sig1] {
        let mut sidecar = sp.as_os_str().to_os_string();
        sidecar.push(".oidc.json");
        fs::write(PathBuf::from(sidecar), &fx.att_doc).unwrap();
    }

    let mut args = test_verify_args(vec![file0.clone(), file1.clone()], Vec::new());
    args.oidc_issuer = Some(fx.issuer.to_owned());
    args.oidc_repo = Some(fx.repo.to_owned());
    args.oidc_subject = Some(fx.subject.clone());

    let ctx = VerifyContext {
        pins: Vec::new(),
        revocations: None,
        oidc_jwks: Some(JwksResolver::from_offline_jwks(
            fx.issuer,
            fx.offline_jwks.clone(),
        )),
        oidc_mode: true,
        tsa_keys: None,
        tlog_key: None,
        tlog_root: None,
        require_tlog: false,
        batch_cache: BatchVerifyCache::default(),
    };

    // 1. Batch run: file0 passes, file1 hits the cache and still fails signing_time window.
    let outcomes = verify_batch_with_workers(&[file0, file1], &ctx, &args, 2);
    assert!(outcomes[0].is_ok());
    let err_window = outcomes[1].as_ref().unwrap_err();
    assert_eq!(err_window.stable_kind(), "oidc_verification_failed");
    assert!(
        err_window.to_string().contains("signing_time"),
        "{err_window}"
    );
    assert_eq!(ctx.batch_cache.oidc_attestation_verifications(), 1);

    // 2. Wrong oidc_subject still fails on a cache hit.
    let mut wrong_sub_args = test_verify_args(Vec::new(), Vec::new());
    wrong_sub_args.oidc_issuer = Some(fx.issuer.to_owned());
    wrong_sub_args.oidc_repo = Some(fx.repo.to_owned());
    wrong_sub_args.oidc_subject =
        Some("repo:Ordinality-Labs/ordinality:ref:refs/heads/other".to_owned());
    let err_sub = verify_oidc_for_sig(&sig0, &ctx, &wrong_sub_args, true, false).unwrap_err();
    assert_eq!(err_sub.stable_kind(), "oidc_verification_failed");
    assert!(
        err_sub.to_string().contains("OIDC subject mismatch"),
        "{err_sub}"
    );
    assert_eq!(ctx.batch_cache.oidc_attestation_verifications(), 1);

    // 3. Unpinned ephemeral key still fails on a cache hit (sharing the same batch_cache).
    let other_key = KeyPair::generate(Profile::Default).unwrap().key_id();
    let mut warm_ctx = VerifyContext {
        pins: Vec::new(),
        revocations: None,
        oidc_jwks: Some(JwksResolver::from_offline_jwks(
            fx.issuer,
            fx.offline_jwks.clone(),
        )),
        oidc_mode: true,
        tsa_keys: None,
        tlog_key: None,
        tlog_root: None,
        require_tlog: false,
        batch_cache: BatchVerifyCache::default(),
    };
    assert!(verify_oidc_for_sig(&sig0, &warm_ctx, &args, true, false).is_ok());
    assert_eq!(warm_ctx.batch_cache.oidc_attestation_verifications(), 1);

    warm_ctx.pins = vec![other_key];
    let err_pin = verify_oidc_for_sig(&sig0, &warm_ctx, &args, true, false).unwrap_err();
    assert_eq!(err_pin.stable_kind(), "key_not_pinned");
    assert_eq!(warm_ctx.batch_cache.oidc_attestation_verifications(), 1);

    // 4. Revoked ephemeral key still fails on a cache hit.
    let rev_entry = sign_entry(
        &fx.eph,
        EntryKind::Revoke,
        fx.eph.key_id(),
        None,
        "key_compromise".to_owned(),
        fx.nbf * 1000,
    )
    .unwrap();
    let parsed_manifest = RevocationManifest::from_entry_for_test(rev_entry);
    warm_ctx.pins.clear();
    warm_ctx.revocations = Some(parsed_manifest);
    let err_rev = verify_oidc_for_sig(&sig0, &warm_ctx, &args, true, false).unwrap_err();
    assert_eq!(err_rev.stable_kind(), "key_revoked");
    assert_eq!(warm_ctx.batch_cache.oidc_attestation_verifications(), 1);

    fs::remove_dir_all(&dir).unwrap();
}
