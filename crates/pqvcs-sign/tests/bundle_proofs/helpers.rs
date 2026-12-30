//! Shared cryptographic test fixtures for `.pqbundle` embedded proof tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use pqvcs_kernel::crypto::jws::sha256_digest;
use pqvcs_kernel::crypto::KeyPair;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonValue, LeadingZeroPolicy, NumberMode, ParseOptions,
    SurrogatePolicy,
};
use pqvcs_kernel::merkle::leaf_hash;
use pqvcs_sign::tlog::{render_tlog_proof_json, tlog_checkpoint_payload, tlog_leaf_payload};
use rcgen::{
    CertificateParams, PublicKeyData, SignatureAlgorithm, SigningKey, PKCS_ECDSA_P256_SHA256,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) fn parse_json(s: &str) -> Result<JsonValue, String> {
    let opts = ParseOptions {
        max_depth: 32,
        duplicate_keys: DuplicateKeyPolicy::Overwrite,
        surrogates: SurrogatePolicy::Reject,
        leading_zeros: LeadingZeroPolicy::Allow,
        numbers: NumberMode::IntU64OrI64,
    };
    parse_with_options(s, opts).map_err(|e| format!("{e:?}"))
}

pub(crate) fn binary() -> PathBuf {
    std::env::var_os("NEXTEST_BIN_EXE_pqvcs-sign")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-sign"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_pqvcs-sign")))
}

pub(crate) fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-bundle-proofs-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

pub(crate) fn run_cli(args: &[&str]) -> Output {
    Command::new(binary())
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("execute pqvcs-sign")
}

pub(crate) fn keygen(dir: &Path, name: &str) -> (PathBuf, String) {
    let key_path = dir.join(name);
    let out = run_cli(&["keygen", "-o", key_path.to_str().unwrap(), "--json"]);
    assert!(
        out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = parse_json(&String::from_utf8(out.stdout).unwrap()).unwrap();
    let key_id = v
        .as_object()
        .and_then(|o| o.get("data"))
        .and_then(JsonValue::as_object)
        .and_then(|o| o.get("key_id"))
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_owned();
    (key_path, key_id)
}

pub(crate) struct TestP256Key {
    key_pair: EcdsaKeyPair,
    public_key: Vec<u8>,
}

impl TestP256Key {
    pub(crate) fn generate() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
        let public_key = key_pair.public_key().as_ref().to_vec();
        Self {
            key_pair,
            public_key,
        }
    }

    pub(crate) fn sign_asn1(&self, msg: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        self.key_pair.sign(&rng, msg).unwrap().as_ref().to_vec()
    }

    pub(crate) fn jwk(&self, kid: &str) -> String {
        let x = b64_url(&self.public_key[1..33]);
        let y = b64_url(&self.public_key[33..65]);
        format!(
            r#"{{"kty":"EC","crv":"P-256","kid":"{kid}","use":"sig","alg":"ES256","x":"{x}","y":"{y}"}}"#
        )
    }

    pub(crate) fn self_signed_pem(&self, cn: &str) -> String {
        let mut params = CertificateParams::new(vec![cn.to_owned()]).unwrap();
        params.serial_number = Some(1u64.into());
        let cert = params.self_signed(self).unwrap();
        let b64 = b64_std(cert.der().as_ref());
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        pem
    }
}

impl PublicKeyData for TestP256Key {
    fn der_bytes(&self) -> &[u8] {
        &self.public_key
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

pub(crate) fn b64_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    while i < input.len() {
        let (b0, b1, b2) = (
            input[i],
            input.get(i + 1).copied().unwrap_or(0),
            input.get(i + 2).copied().unwrap_or(0),
        );
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if i + 1 < input.len() {
            TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if i + 2 < input.len() {
            TABLE[(b2 & 0x3f) as usize] as char
        } else {
            '='
        });
        i += 3;
    }
    out
}

pub(crate) fn b64_url(input: &[u8]) -> String {
    b64_std(input)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_owned()
}

pub(crate) fn b64_std_decode(input: &str) -> Vec<u8> {
    let (mut out, mut buf, mut bits) = (Vec::new(), 0u32, 0u32);
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid base64 byte"),
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}

pub(crate) fn sign_es256_jwt(
    key: &TestP256Key,
    kid: &str,
    issuer: &str,
    repo: &str,
    eph_key_id: &str,
    iat: u64,
    exp: u64,
) -> String {
    let header = format!(r#"{{"alg":"ES256","typ":"JWT","kid":"{kid}"}}"#);
    let payload = format!(
        r#"{{"iss":"{issuer}","sub":"repo:{repo}:ref:refs/heads/main","aud":"pqvcs-sign:{eph_key_id}","repository":"{repo}","iat":{iat},"nbf":{iat},"exp":{exp}}}"#
    );
    let input = format!(
        "{}.{}",
        b64_url(header.as_bytes()),
        b64_url(payload.as_bytes())
    );
    let der = key.sign_asn1(input.as_bytes());
    let mut pos = 2 + if der[1] & 0x80 != 0 {
        (der[1] & 0x7f) as usize
    } else {
        0
    };
    let r_len = der[pos + 1] as usize;
    let r = der[pos + 2..pos + 2 + r_len]
        .strip_prefix(&[0x00])
        .unwrap_or(&der[pos + 2..pos + 2 + r_len]);
    pos += 2 + r_len;
    let s_len = der[pos + 1] as usize;
    let s = der[pos + 2..pos + 2 + s_len]
        .strip_prefix(&[0x00])
        .unwrap_or(&der[pos + 2..pos + 2 + s_len]);
    let mut raw = [0u8; 64];
    raw[32 - r.len()..32].copy_from_slice(r);
    raw[64 - s.len()..64].copy_from_slice(s);
    format!("{input}.{}", b64_url(&raw))
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 0x80 {
        out.push(value.len() as u8);
    } else if value.len() <= 0xff {
        out.extend_from_slice(&[0x81, value.len() as u8]);
    } else {
        out.extend_from_slice(&[
            0x82,
            ((value.len() >> 8) & 0xff) as u8,
            (value.len() & 0xff) as u8,
        ]);
    }
    out.extend_from_slice(value);
    out
}

fn der_wrap(tag: u8, parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(tag, &body)
}

fn format_generalized_time(unix_secs: u64) -> String {
    let (days, sod) = ((unix_secs / 86_400) as i64, unix_secs % 86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{year:04}{m:02}{d:02}{:02}{:02}{:02}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

pub(crate) fn build_rfc3161_resp(tsa_key: &TestP256Key, data: &[u8], unix_secs: u64) -> Vec<u8> {
    let oid_sha256 = der_tlv(
        0x06,
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
    );
    let oid_ecdsa = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
    let oid_sd = der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02],
    );
    let oid_tst = der_tlv(
        0x06,
        &[
            0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
        ],
    );
    let digest = sha256_digest(data);
    let hash_alg = der_wrap(0x30, std::slice::from_ref(&oid_sha256));
    let imprint = der_wrap(0x30, &[hash_alg.clone(), der_tlv(0x04, &digest)]);
    let gt = format_generalized_time(unix_secs);
    let tst_info = der_wrap(
        0x30,
        &[
            der_tlv(0x02, &[0x01]),
            der_tlv(0x06, &[0x2a, 0x03, 0x04]),
            imprint,
            der_tlv(0x02, &[0x01]),
            der_tlv(0x18, gt.as_bytes()),
        ],
    );
    let sig = tsa_key.sign_asn1(&tst_info);
    let signer_info = der_wrap(
        0x30,
        &[
            der_tlv(0x02, &[0x01]),
            der_wrap(0x30, &[der_wrap(0x30, &[]), der_tlv(0x02, &[1])]),
            hash_alg.clone(),
            der_wrap(0x30, &[oid_ecdsa]),
            der_tlv(0x04, &sig),
        ],
    );
    let encap = der_wrap(0x30, &[oid_tst, der_tlv(0xa0, &der_tlv(0x04, &tst_info))]);
    let sd = der_wrap(
        0x30,
        &[
            der_tlv(0x02, &[0x03]),
            der_wrap(0x31, &[hash_alg]),
            encap,
            der_wrap(0x31, &[signer_info]),
        ],
    );
    der_wrap(
        0x30,
        &[
            der_wrap(0x30, &[der_tlv(0x02, &[0x00])]),
            der_wrap(0x30, &[oid_sd, der_tlv(0xa0, &sd)]),
        ],
    )
}

pub(crate) fn build_tlog_proof(
    log_pair: &KeyPair,
    statement_bytes: &[u8],
    stmt_id: &str,
    integrated_time_ms: u64,
) -> (String, String) {
    let leaf = tlog_leaf_payload(statement_bytes, integrated_time_ms);
    let root = leaf_hash(HashAlgorithm::Sha384, &leaf);
    let cp_payload = tlog_checkpoint_payload(
        "ordinality.example/tlog/v1",
        1,
        HashAlgorithm::Sha384,
        &root,
        integrated_time_ms + 10,
    );
    let cp_sig = log_pair.sign(&cp_payload).unwrap();
    let json = render_tlog_proof_json(
        stmt_id,
        0,
        integrated_time_ms,
        &[],
        "ordinality.example/tlog/v1",
        1,
        HashAlgorithm::Sha384,
        &root,
        integrated_time_ms + 10,
        log_pair.public(),
        &cp_sig,
    );
    (json, hex::encode(&root))
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub(crate) fn run_attest_oidc(
    key_path: &Path,
    jwt: &str,
    tsr_path: Option<&Path>,
    out_path: &Path,
) {
    let mut cmd = Command::new(binary());
    cmd.args([
        "key",
        "attest-oidc",
        "--key-file",
        key_path.to_str().unwrap(),
        "--out",
        out_path.to_str().unwrap(),
    ]);
    if let Some(tsr) = tsr_path {
        cmd.args(["--timestamp-token", tsr.to_str().unwrap()]);
    }
    let out = cmd
        .env("NO_COLOR", "1")
        .env("PQVCS_OIDC_TOKEN", jwt)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "attest-oidc failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
