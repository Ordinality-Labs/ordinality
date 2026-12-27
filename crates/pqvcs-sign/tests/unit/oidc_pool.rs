use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair as _, RsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING,
    ECDSA_P384_SHA384_ASN1_SIGNING, RSA_PKCS1_SHA256,
};
use pqvcs_kernel::crypto::jws::sha256_digest;
use pqvcs_kernel::crypto::{KeyPair, Profile};
use rcgen::{
    CertificateParams, PublicKeyData, SignatureAlgorithm, SigningKey, PKCS_ECDSA_P256_SHA256,
};

use pqvcs_sign::base64::encode_standard;
use pqvcs_sign::display::escape;
use pqvcs_sign::json::Json;
use pqvcs_sign::oidc_jwks::{
    verify_oidc_attestation_with_tsa_keys_on_pool, JwksResolver, OfflineJwks,
    OIDC_ATTESTATION_SCHEMA, OIDC_AUDIENCE_PREFIX,
};
use pqvcs_sign::oidc_pool::OidcVerifyPool;
use pqvcs_sign::rfc3161::{
    parse_tsa_certificates, validate_rfc3161_der, verify_parsed_rfc3161_timestamp,
    verify_rfc3161_timestamp,
};

fn b64_url(input: &[u8]) -> String {
    encode_standard(input)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_owned()
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 0x80 {
        out.push(value.len() as u8);
    } else if value.len() <= 0xff {
        out.push(0x81);
        out.push(value.len() as u8);
    } else {
        out.push(0x82);
        out.push(((value.len() >> 8) & 0xff) as u8);
        out.push((value.len() & 0xff) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x31, &body)
}

fn der_ecdsa_to_raw(der: &[u8], coord_len: usize) -> Vec<u8> {
    let mut pos = 2;
    if der[1] & 0x80 != 0 {
        pos += (der[1] & 0x7f) as usize;
    }
    let r_len = der[pos + 1] as usize;
    let r = &der[pos + 2..pos + 2 + r_len];
    pos += 2 + r_len;
    let s_len = der[pos + 1] as usize;
    let s = &der[pos + 2..pos + 2 + s_len];
    let mut raw = vec![0u8; coord_len * 2];
    let r_trim = r.strip_prefix(&[0x00]).unwrap_or(r);
    let s_trim = s.strip_prefix(&[0x00]).unwrap_or(s);
    raw[coord_len - r_trim.len()..coord_len].copy_from_slice(r_trim);
    raw[2 * coord_len - s_trim.len()..2 * coord_len].copy_from_slice(s_trim);
    raw
}

struct TestP256Key {
    kp: EcdsaKeyPair,
    pub_bytes: Vec<u8>,
}

impl TestP256Key {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
        let pub_bytes = kp.public_key().as_ref().to_vec();
        Self { kp, pub_bytes }
    }

    fn sign_asn1(&self, msg: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        self.kp.sign(&rng, msg).unwrap().as_ref().to_vec()
    }

    fn jwk_json(&self, kid: &str) -> String {
        let x = b64_url(&self.pub_bytes[1..33]);
        let y = b64_url(&self.pub_bytes[33..65]);
        format!(
            r#"{{"kty":"EC","crv":"P-256","kid":"{kid}","use":"sig","alg":"ES256","x":"{x}","y":"{y}"}}"#
        )
    }

    fn sign_jwt(
        &self,
        kid: &str,
        issuer: &str,
        repo: &str,
        eph_id: &str,
        corrupt_sig: bool,
    ) -> String {
        let header = format!(r#"{{"alg":"ES256","typ":"JWT","kid":"{kid}"}}"#);
        let payload = format!(
            r#"{{"iss":"{issuer}","sub":"repo:{repo}:ref:refs/heads/main","aud":"{OIDC_AUDIENCE_PREFIX}{eph_id}","repository":"{repo}","iat":1700000000,"nbf":1700000000,"exp":1900000000}}"#
        );
        let signing_input = format!(
            "{}.{}",
            b64_url(header.as_bytes()),
            b64_url(payload.as_bytes())
        );
        let mut sig_raw = der_ecdsa_to_raw(&self.sign_asn1(signing_input.as_bytes()), 32);
        if corrupt_sig {
            sig_raw[0] ^= 0xff;
        }
        format!("{signing_input}.{}", b64_url(&sig_raw))
    }
}

impl PublicKeyData for TestP256Key {
    fn der_bytes(&self) -> &[u8] {
        &self.pub_bytes
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

impl SigningKey for TestP256Key {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.sign_asn1(msg))
    }
}

struct TestP384Key {
    kp: EcdsaKeyPair,
    pub_bytes: Vec<u8>,
}

impl TestP384Key {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
        let pub_bytes = kp.public_key().as_ref().to_vec();
        Self { kp, pub_bytes }
    }

    fn jwk_json(&self, kid: &str) -> String {
        let x = b64_url(&self.pub_bytes[1..49]);
        let y = b64_url(&self.pub_bytes[49..97]);
        format!(
            r#"{{"kty":"EC","crv":"P-384","kid":"{kid}","use":"sig","alg":"ES384","x":"{x}","y":"{y}"}}"#
        )
    }

    fn sign_jwt(&self, kid: &str, issuer: &str, repo: &str, eph_id: &str) -> String {
        let header = format!(r#"{{"alg":"ES384","typ":"JWT","kid":"{kid}"}}"#);
        let payload = format!(
            r#"{{"iss":"{issuer}","sub":"repo:{repo}:ref:refs/heads/main","aud":"{OIDC_AUDIENCE_PREFIX}{eph_id}","repository":"{repo}","iat":1700000000,"nbf":1700000000,"exp":1900000000}}"#
        );
        let signing_input = format!(
            "{}.{}",
            b64_url(header.as_bytes()),
            b64_url(payload.as_bytes())
        );
        let rng = SystemRandom::new();
        let sig_der = self
            .kp
            .sign(&rng, signing_input.as_bytes())
            .unwrap()
            .as_ref()
            .to_vec();
        let sig_raw = der_ecdsa_to_raw(&sig_der, 48);
        format!("{signing_input}.{}", b64_url(&sig_raw))
    }
}

struct TestRsaKey {
    kp: RsaKeyPair,
}

impl TestRsaKey {
    fn generate() -> Self {
        let priv_key = PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap();
        let pkcs8 = priv_key.as_der().unwrap();
        let kp = RsaKeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        Self { kp }
    }

    fn jwk_json(&self, kid: &str) -> String {
        let der = self.kp.public_key().as_ref();
        let read_len = |slice: &[u8]| -> (usize, usize) {
            if slice[1] & 0x80 == 0 {
                (slice[1] as usize, 2)
            } else {
                let cnt = (slice[1] & 0x7f) as usize;
                let mut len = 0usize;
                for &b in &slice[2..2 + cnt] {
                    len = (len << 8) | (b as usize);
                }
                (len, 2 + cnt)
            }
        };
        let (seq_len, seq_hdr) = read_len(der);
        let body = &der[seq_hdr..seq_hdr + seq_len];
        let (n_len, n_hdr) = read_len(body);
        let n_raw = &body[n_hdr..n_hdr + n_len];
        let rest = &body[n_hdr + n_len..];
        let (e_len, e_hdr) = read_len(rest);
        let e_raw = &rest[e_hdr..e_hdr + e_len];
        let n = b64_url(n_raw.strip_prefix(&[0x00]).unwrap_or(n_raw));
        let e = b64_url(e_raw.strip_prefix(&[0x00]).unwrap_or(e_raw));
        format!(r#"{{"kty":"RSA","kid":"{kid}","use":"sig","alg":"RS256","n":"{n}","e":"{e}"}}"#)
    }

    fn sign_jwt(&self, kid: &str, issuer: &str, repo: &str, eph_id: &str) -> String {
        let header = format!(r#"{{"alg":"RS256","typ":"JWT","kid":"{kid}"}}"#);
        let payload = format!(
            r#"{{"iss":"{issuer}","sub":"repo:{repo}:ref:refs/heads/main","aud":"{OIDC_AUDIENCE_PREFIX}{eph_id}","repository":"{repo}","iat":1700000000,"nbf":1700000000,"exp":1900000000}}"#
        );
        let signing_input = format!(
            "{}.{}",
            b64_url(header.as_bytes()),
            b64_url(payload.as_bytes())
        );
        let rng = SystemRandom::new();
        let mut sig = vec![0u8; self.kp.public_modulus_len()];
        self.kp
            .sign(&RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig)
            .unwrap();
        format!("{signing_input}.{}", b64_url(&sig))
    }
}

fn build_tsa_cert_der_and_pem(tsa_key: &TestP256Key) -> (Vec<u8>, Vec<u8>) {
    let mut params = CertificateParams::new(vec!["tsa.ordinality.example".to_owned()]).unwrap();
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&[7]));
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2040, 1, 1);
    let cert = params.self_signed(tsa_key).unwrap();
    let der = cert.der().to_vec();
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        encode_standard(&der)
    )
    .into_bytes();
    (der, pem)
}

fn build_rfc3161_resp(tsa_key: &TestP256Key, data: &[u8], corrupt_sig: bool) -> Vec<u8> {
    let oid_sha256 = der_tlv(
        0x06,
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
    );
    let oid_ecdsa_sha256 = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
    let oid_signed_data = der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02],
    );
    let oid_tst_info = der_tlv(
        0x06,
        &[
            0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
        ],
    );
    let oid_policy = der_tlv(0x06, &[0x2a, 0x03, 0x04]);

    let digest = sha256_digest(data);
    let hash_alg_id = der_seq(std::slice::from_ref(&oid_sha256));
    let msg_imprint = der_seq(&[hash_alg_id.clone(), der_tlv(0x04, &digest)]);
    let tst_info = der_seq(&[
        der_tlv(0x02, &[0x01]),
        oid_policy,
        msg_imprint,
        der_tlv(0x02, &[0x01]),
        der_tlv(0x18, b"20260101000000Z"),
    ]);

    let mut sig = tsa_key.sign_asn1(&tst_info);
    if corrupt_sig && let Some(last) = sig.last_mut() {
        *last ^= 0xff;
    }
    let signer_info = der_seq(&[
        der_tlv(0x02, &[0x01]),
        der_seq(&[der_seq(&[]), der_tlv(0x02, &[1])]),
        hash_alg_id.clone(),
        der_seq(&[oid_ecdsa_sha256]),
        der_tlv(0x04, &sig),
    ]);
    let encap = der_seq(&[oid_tst_info, der_tlv(0xa0, &der_tlv(0x04, &tst_info))]);
    let signed_data = der_seq(&[
        der_tlv(0x02, &[0x03]),
        der_set(&[hash_alg_id]),
        encap,
        der_set(&[signer_info]),
    ]);
    let content_info = der_seq(&[oid_signed_data, der_tlv(0xa0, &signed_data)]);
    let status = der_seq(&[der_tlv(0x02, &[0x00])]);
    der_seq(&[status, content_info])
}

fn write_attestation_file(
    dir: &std::path::Path,
    name: &str,
    eph: &KeyPair,
    oidc_token: &str,
    tsa_der: Option<&[u8]>,
    corrupt_binding: bool,
    omit_binding: bool,
) -> PathBuf {
    let key_id = eph.key_id();
    let key_id_hex = hex::encode(key_id.as_bytes());
    let rfc3161_b64 = tsa_der.map(encode_standard);
    let created_at_ms = 1_767_225_600_000u64;

    let mut payload = Vec::new();
    payload.extend_from_slice(b"pqvcs/oidc-attestation/v1\0");
    for part in [
        key_id.as_bytes(),
        oidc_token.as_bytes(),
        rfc3161_b64.as_deref().unwrap_or("").as_bytes(),
    ] {
        let len = u32::try_from(part.len()).unwrap();
        payload.extend_from_slice(&len.to_be_bytes());
        payload.extend_from_slice(part);
    }
    payload.extend_from_slice(&created_at_ms.to_be_bytes());

    let mut sig_bytes = eph.sign(&payload).unwrap().bytes().to_vec();
    if corrupt_binding {
        sig_bytes[0] ^= 0xff;
    }
    let pk = eph.public();
    let mut fields = vec![
        ("schema", Json::text(OIDC_ATTESTATION_SCHEMA)),
        ("ephemeral_key_id", Json::text(key_id_hex)),
        ("ephemeral_algorithm", Json::text(escape(pk.alg().id()))),
        ("ephemeral_public_key", Json::text(hex::encode(pk.encode()))),
        ("oidc_token", Json::text(oidc_token)),
        (
            "rfc3161_timestamp_token",
            Json::opt_text(rfc3161_b64.as_deref()),
        ),
        ("created_at_ms", Json::Number(created_at_ms)),
    ];
    if !omit_binding {
        fields.push(("binding_signature", Json::text(hex::encode(&sig_bytes))));
    }
    let path = dir.join(name);
    fs::write(&path, Json::Object(fields).render()).unwrap();
    path
}

fn temp_test_dir(tag: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("pqvcs-oidc-pool-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn parse_tsa_certificates_and_verify_parsed_match_legacy_wrapper() {
    let tsa_key = TestP256Key::generate();
    let (der_cert, pem_cert) = build_tsa_cert_der_and_pem(&tsa_key);
    let data = b"sample-oidc-jwt-payload";
    let tsr = build_rfc3161_resp(&tsa_key, data, false);
    let parsed = validate_rfc3161_der(&tsr).unwrap();

    let keys_from_pem = parse_tsa_certificates(&pem_cert).unwrap();
    let keys_from_der = parse_tsa_certificates(&der_cert).unwrap();

    let v_pem = verify_parsed_rfc3161_timestamp(&parsed, data, &keys_from_pem).unwrap();
    let v_der = verify_parsed_rfc3161_timestamp(&parsed, data, &keys_from_der).unwrap();
    let v_legacy = verify_rfc3161_timestamp(&tsr, data, &pem_cert).unwrap();
    assert_eq!(v_pem, v_legacy);
    assert_eq!(v_der, v_legacy);

    assert!(parse_tsa_certificates(b"not-a-cert").is_err());
}

#[test]
fn error_precedence_and_messages_match_inline_when_multiple_checks_fail() {
    let dir = temp_test_dir("precedence");
    let issuer = "https://token.actions.githubusercontent.com";
    let repo = "Ordinality-Labs/demo";
    let oidc_key = TestP256Key::generate();
    let tsa_key = TestP256Key::generate();
    let (_, tsa_pem) = build_tsa_cert_der_and_pem(&tsa_key);
    let tsa_keys = Arc::new(parse_tsa_certificates(&tsa_pem).unwrap());

    let jwks = OfflineJwks::parse(&format!(r#"{{"keys":[{}]}}"#, oidc_key.jwk_json("k1"))).unwrap();
    let resolver = JwksResolver::from_offline_jwks(issuer, jwks);
    let eph = KeyPair::generate(Profile::Default).unwrap();
    let eph_id = hex::encode(eph.key_id().as_bytes());

    let good_jwt = oidc_key.sign_jwt("k1", issuer, repo, &eph_id, false);
    let bad_sig_jwt = oidc_key.sign_jwt("k1", issuer, repo, &eph_id, true);
    let unknown_kid_jwt = oidc_key.sign_jwt("k-rotated", issuer, repo, &eph_id, false);

    let good_tsr = build_rfc3161_resp(&tsa_key, good_jwt.as_bytes(), false);
    let bad_sig_tsr_for_bad_jwt = build_rfc3161_resp(&tsa_key, bad_sig_jwt.as_bytes(), true);
    let wrong_imprint_tsr = build_rfc3161_resp(&tsa_key, b"wrong-data", false);
    let bad_tsr_for_malformed_jwt = build_rfc3161_resp(&tsa_key, b"not-a-jwt", true);
    let tsr_for_bad_jwt = build_rfc3161_resp(&tsa_key, bad_sig_jwt.as_bytes(), false);
    let tsr_for_unknown_kid = build_rfc3161_resp(&tsa_key, unknown_kid_jwt.as_bytes(), false);

    let pool = OidcVerifyPool::new(2);

    struct PrecedenceCase<'a> {
        name: &'a str,
        jwt: &'a str,
        tsr: Option<&'a [u8]>,
        corrupt_bind: bool,
        omit_bind: bool,
        expected_substr: &'a str,
    }

    let matrix = [
        PrecedenceCase {
            name: "c1.json",
            jwt: &bad_sig_jwt,
            tsr: Some(&bad_sig_tsr_for_bad_jwt),
            corrupt_bind: true,
            omit_bind: false,
            expected_substr: "RFC 3161 timestamp signature verification failed",
        },
        PrecedenceCase {
            name: "c2.json",
            jwt: &bad_sig_jwt,
            tsr: Some(&wrong_imprint_tsr),
            corrupt_bind: false,
            omit_bind: true,
            expected_substr: "RFC 3161 messageImprint does not match",
        },
        PrecedenceCase {
            name: "c3.json",
            jwt: "not-a-jwt",
            tsr: Some(&bad_tsr_for_malformed_jwt),
            corrupt_bind: true,
            omit_bind: false,
            expected_substr: "RFC 3161 timestamp signature verification failed",
        },
        PrecedenceCase {
            name: "c4.json",
            jwt: &bad_sig_jwt,
            tsr: Some(&tsr_for_bad_jwt),
            corrupt_bind: true,
            omit_bind: false,
            expected_substr: "ephemeral key binding signature invalid",
        },
        PrecedenceCase {
            name: "c5.json",
            jwt: &bad_sig_jwt,
            tsr: Some(&tsr_for_bad_jwt),
            corrupt_bind: false,
            omit_bind: true,
            expected_substr: "attestation missing binding_signature",
        },
        PrecedenceCase {
            name: "c6.json",
            jwt: &bad_sig_jwt,
            tsr: Some(&tsr_for_bad_jwt),
            corrupt_bind: false,
            omit_bind: false,
            expected_substr: "OIDC JWT signature verification failed against JWKS",
        },
        PrecedenceCase {
            name: "c7.json",
            jwt: &unknown_kid_jwt,
            tsr: Some(&tsr_for_unknown_kid),
            corrupt_bind: false,
            omit_bind: false,
            expected_substr: "no matching JWKS key found",
        },
    ];

    for case in matrix {
        let path = write_attestation_file(
            &dir,
            case.name,
            &eph,
            case.jwt,
            case.tsr,
            case.corrupt_bind,
            case.omit_bind,
        );
        let err_inline = verify_oidc_attestation_with_tsa_keys_on_pool(
            &path,
            &resolver,
            issuer,
            Some(repo),
            Some(&tsa_keys),
            false,
            &pool,
        )
        .unwrap_err();
        let err_parallel = verify_oidc_attestation_with_tsa_keys_on_pool(
            &path,
            &resolver,
            issuer,
            Some(repo),
            Some(&tsa_keys),
            true,
            &pool,
        )
        .unwrap_err();
        assert_eq!(
            err_inline.to_string(),
            err_parallel.to_string(),
            "error message mismatch on case {}",
            case.name
        );
        assert!(
            err_parallel.to_string().contains(case.expected_substr),
            "case {}: expected '{}', got '{}'",
            case.name,
            case.expected_substr,
            err_parallel
        );
    }

    let ok_path = write_attestation_file(
        &dir,
        "ok.json",
        &eph,
        &good_jwt,
        Some(&good_tsr),
        false,
        false,
    );
    let ok_inline = verify_oidc_attestation_with_tsa_keys_on_pool(
        &ok_path,
        &resolver,
        issuer,
        Some(repo),
        Some(&tsa_keys),
        false,
        &pool,
    )
    .unwrap();
    let ok_parallel = verify_oidc_attestation_with_tsa_keys_on_pool(
        &ok_path,
        &resolver,
        issuer,
        Some(repo),
        Some(&tsa_keys),
        true,
        &pool,
    )
    .unwrap();
    assert_eq!(ok_inline, ok_parallel);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn gating_keeps_rs256_without_tsa_and_inline_mode_off_worker_pool() {
    let dir = temp_test_dir("gating");
    let issuer = "https://token.actions.githubusercontent.com";
    let repo = "Ordinality-Labs/demo";
    let rsa_key = TestRsaKey::generate();
    let p256_key = TestP256Key::generate();
    let p384_key = TestP384Key::generate();
    let tsa_key = TestP256Key::generate();
    let (_, tsa_pem) = build_tsa_cert_der_and_pem(&tsa_key);
    let tsa_keys = Arc::new(parse_tsa_certificates(&tsa_pem).unwrap());

    let jwks = OfflineJwks::parse(&format!(
        r#"{{"keys":[{},{},{}]}}"#,
        rsa_key.jwk_json("rsa-1"),
        p256_key.jwk_json("p256-1"),
        p384_key.jwk_json("p384-1"),
    ))
    .unwrap();
    let resolver = JwksResolver::from_offline_jwks(issuer, jwks);
    let eph = KeyPair::generate(Profile::Default).unwrap();
    let eph_id = hex::encode(eph.key_id().as_bytes());

    let rs256_jwt = rsa_key.sign_jwt("rsa-1", issuer, repo, &eph_id);
    let es256_jwt = p256_key.sign_jwt("p256-1", issuer, repo, &eph_id, false);
    let es384_jwt = p384_key.sign_jwt("p384-1", issuer, repo, &eph_id);
    let rs256_tsr = build_rfc3161_resp(&tsa_key, rs256_jwt.as_bytes(), false);
    let es384_tsr = build_rfc3161_resp(&tsa_key, es384_jwt.as_bytes(), false);

    let rs256_no_tsa =
        write_attestation_file(&dir, "rs256.json", &eph, &rs256_jwt, None, false, false);
    let es256_no_tsa =
        write_attestation_file(&dir, "es256.json", &eph, &es256_jwt, None, false, false);
    let es384_no_tsa =
        write_attestation_file(&dir, "es384.json", &eph, &es384_jwt, None, false, false);
    let rs256_with_tsa = write_attestation_file(
        &dir,
        "rs256-tsa.json",
        &eph,
        &rs256_jwt,
        Some(&rs256_tsr),
        false,
        false,
    );
    let es384_with_tsa = write_attestation_file(
        &dir,
        "es384-tsa.json",
        &eph,
        &es384_jwt,
        Some(&es384_tsr),
        false,
        false,
    );

    let pool = OidcVerifyPool::new(2);

    // 1. RS256 without --tsa-cert MUST stay inline (0 dispatches).
    verify_oidc_attestation_with_tsa_keys_on_pool(
        &rs256_no_tsa,
        &resolver,
        issuer,
        Some(repo),
        None,
        true,
        &pool,
    )
    .unwrap();
    assert_eq!(
        pool.dispatch_count(),
        0,
        "RS256 without --tsa-cert must stay inline"
    );

    // 2. allow_parallel = false (batch worker with workers > 1) MUST stay inline.
    verify_oidc_attestation_with_tsa_keys_on_pool(
        &es384_with_tsa,
        &resolver,
        issuer,
        Some(repo),
        Some(&tsa_keys),
        false,
        &pool,
    )
    .unwrap();
    assert_eq!(
        pool.dispatch_count(),
        0,
        "allow_parallel=false must stay inline"
    );

    // 3. Single-core pool (0 background workers) MUST stay inline.
    let single_core_pool = OidcVerifyPool::new(0);
    verify_oidc_attestation_with_tsa_keys_on_pool(
        &es384_with_tsa,
        &resolver,
        issuer,
        Some(repo),
        Some(&tsa_keys),
        true,
        &single_core_pool,
    )
    .unwrap();
    assert_eq!(single_core_pool.dispatch_count(), 0);

    // 4. ES256 and ES384 without TSA dispatch 1 JWT job each.
    verify_oidc_attestation_with_tsa_keys_on_pool(
        &es256_no_tsa,
        &resolver,
        issuer,
        Some(repo),
        None,
        true,
        &pool,
    )
    .unwrap();
    assert_eq!(pool.dispatch_count(), 1);

    verify_oidc_attestation_with_tsa_keys_on_pool(
        &es384_no_tsa,
        &resolver,
        issuer,
        Some(repo),
        None,
        true,
        &pool,
    )
    .unwrap();
    assert_eq!(pool.dispatch_count(), 2);

    // 5. RS256 WITH TSA dispatches 2 jobs (TSA + cached-JWKS JWT).
    verify_oidc_attestation_with_tsa_keys_on_pool(
        &rs256_with_tsa,
        &resolver,
        issuer,
        Some(repo),
        Some(&tsa_keys),
        true,
        &pool,
    )
    .unwrap();
    assert_eq!(pool.dispatch_count(), 4);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn no_speculative_online_refresh_before_tsa_and_binding_succeed() {
    let dir = temp_test_dir("no-speculative-refresh");
    // Non-HTTPS issuer fails immediately in fetch_and_cache_jwks if online
    // refresh is ever entered.
    let issuer = "http://127.0.0.1:1";
    let repo = "Ordinality-Labs/demo";
    let oidc_key = TestP256Key::generate();
    let tsa_key = TestP256Key::generate();
    let (_, tsa_pem) = build_tsa_cert_der_and_pem(&tsa_key);
    let tsa_keys = Arc::new(parse_tsa_certificates(&tsa_pem).unwrap());

    let jwks = OfflineJwks::parse(&format!(r#"{{"keys":[{}]}}"#, oidc_key.jwk_json("k1"))).unwrap();
    let resolver = JwksResolver::from_cached_online_for_test(issuer, jwks);
    let eph = KeyPair::generate(Profile::Default).unwrap();
    let eph_id = hex::encode(eph.key_id().as_bytes());

    let rotated_jwt = oidc_key.sign_jwt("k-rotated", issuer, repo, &eph_id, false);
    let bad_tsr = build_rfc3161_resp(&tsa_key, rotated_jwt.as_bytes(), true);
    let good_tsr = build_rfc3161_resp(&tsa_key, rotated_jwt.as_bytes(), false);
    let pool = OidcVerifyPool::new(2);

    // 1. UnknownKid + bad TSA -> returns TSA error without attempting online refresh.
    let bad_tsa_path = write_attestation_file(
        &dir,
        "bad-tsa.json",
        &eph,
        &rotated_jwt,
        Some(&bad_tsr),
        false,
        false,
    );
    let err = verify_oidc_attestation_with_tsa_keys_on_pool(
        &bad_tsa_path,
        &resolver,
        issuer,
        Some(repo),
        Some(&tsa_keys),
        true,
        &pool,
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("RFC 3161 timestamp signature verification failed"),
        "unexpected error: {err}"
    );

    // 2. UnknownKid + bad binding -> returns binding error without attempting online refresh.
    let bad_bind_path = write_attestation_file(
        &dir,
        "bad-bind.json",
        &eph,
        &rotated_jwt,
        Some(&good_tsr),
        true,
        false,
    );
    let err = verify_oidc_attestation_with_tsa_keys_on_pool(
        &bad_bind_path,
        &resolver,
        issuer,
        Some(repo),
        Some(&tsa_keys),
        true,
        &pool,
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("ephemeral key binding signature invalid"),
        "unexpected error: {err}"
    );

    // 3. UnknownKid + valid TSA + valid binding -> NOW online refresh runs on calling thread.
    let valid_prefix_path = write_attestation_file(
        &dir,
        "valid-prefix.json",
        &eph,
        &rotated_jwt,
        Some(&good_tsr),
        false,
        false,
    );
    let err = verify_oidc_attestation_with_tsa_keys_on_pool(
        &valid_prefix_path,
        &resolver,
        issuer,
        Some(repo),
        Some(&tsa_keys),
        true,
        &pool,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("non-HTTPS"),
        "expected online refresh attempt after TSA and binding succeeded, got: {err}"
    );

    let _ = fs::remove_dir_all(&dir);
}
