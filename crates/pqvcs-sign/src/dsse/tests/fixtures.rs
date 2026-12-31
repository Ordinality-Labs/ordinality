use std::path::Path;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use pqvcs_kernel::artifact::ArtifactDigest;
use pqvcs_kernel::crypto::jws::sha256_digest;
use pqvcs_kernel::crypto::{KeyId, KeyPair};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::merkle::leaf_hash;
use rcgen::{
    CertificateParams, PublicKeyData, SignatureAlgorithm, SigningKey, PKCS_ECDSA_P256_SHA256,
};

use super::super::verify::VerifiedDsse;
use super::super::{
    dsse_pae, VerifyAttestationArgs, INTOTO_PAYLOAD_TYPE, INTOTO_STATEMENT_TYPE_V1,
    SLSA_PROVENANCE_V1_TYPE,
};
use crate::base64::{decode_standard_whitespace, encode_standard};
use crate::display::escape;
use crate::error::ToolError;
use crate::json::{parse_json, Json, JsonValue, JsonWriter};
use crate::oidc::OIDC_ATTESTATION_SCHEMA;
use crate::revocation::{signing_payload, EntryKind, REVOCATION_SCHEMA};
use crate::tlog::{render_tlog_proof_json, tlog_checkpoint_payload, tlog_leaf_payload};

pub(super) fn assert_same_dsse_outcome(
    a: Result<VerifiedDsse, ToolError>,
    b: Result<VerifiedDsse, ToolError>,
    label: &str,
) {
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

pub(super) fn build_signed_revocation_json(revoked_key: &KeyPair, effective_at_ms: u64) -> String {
    let key_id = revoked_key.key_id();
    let reason = "key_compromise";
    let payload = signing_payload(EntryKind::Revoke, &key_id, None, reason, effective_at_ms);
    let sig = revoked_key.sign(&payload).unwrap();
    let entry = Json::Object(vec![
        ("kind", Json::text("revoke")),
        ("revoked_key_id", Json::text(hex::encode(key_id.as_bytes()))),
        ("replacement_key_id", Json::Null),
        ("reason", Json::text(reason)),
        ("effective_at_ms", Json::Number(effective_at_ms)),
        ("signer_key_id", Json::text(hex::encode(key_id.as_bytes()))),
        (
            "signer_algorithm",
            Json::text(escape(revoked_key.public().alg().id())),
        ),
        (
            "signer_public_key",
            Json::text(hex::encode(revoked_key.public().encode())),
        ),
        ("signature", Json::text(hex::encode(sig.bytes()))),
    ]);
    Json::Object(vec![
        ("schema", Json::text(REVOCATION_SCHEMA)),
        ("entries", Json::Array(vec![entry])),
    ])
    .render()
}

pub(super) struct TestTsaKey {
    kp: EcdsaKeyPair,
    pub_bytes: Vec<u8>,
}

impl TestTsaKey {
    pub(super) fn generate() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
        let pub_bytes = kp.public_key().as_ref().to_vec();
        Self { kp, pub_bytes }
    }

    fn sign_asn1(&self, msg: &[u8]) -> Vec<u8> {
        self.kp
            .sign(&SystemRandom::new(), msg)
            .unwrap()
            .as_ref()
            .to_vec()
    }
}

impl PublicKeyData for TestTsaKey {
    fn der_bytes(&self) -> &[u8] {
        &self.pub_bytes
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

impl SigningKey for TestTsaKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.sign_asn1(msg))
    }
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

pub(super) fn build_tsa_cert_pem(tsa_key: &TestTsaKey) -> Vec<u8> {
    let mut params = CertificateParams::new(vec!["tsa.ordinality.example".to_owned()]).unwrap();
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&[7]));
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2040, 1, 1);
    let cert = params.self_signed(tsa_key).unwrap();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        encode_standard(cert.der().as_ref())
    )
    .into_bytes()
}

pub(super) fn build_rfc3161_resp(
    tsa_key: &TestTsaKey,
    data: &[u8],
    unix_secs: u64,
    corrupt_sig: bool,
) -> Vec<u8> {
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
    let hash_alg = der_wrap(0x30, std::slice::from_ref(&oid_sha256));
    let imprint = der_wrap(
        0x30,
        &[hash_alg.clone(), der_tlv(0x04, &sha256_digest(data))],
    );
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
    let mut sig = tsa_key.sign_asn1(&tst_info);
    if corrupt_sig && let Some(last) = sig.last_mut() {
        *last ^= 0xff;
    }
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

pub(super) fn build_dsse_tlog_proof(
    payload_bytes: &[u8],
    stmt_hash_alg: HashAlgorithm,
    tlog_key: &KeyPair,
    integrated_time_ms: u64,
) -> JsonValue {
    let stmt_id = ObjectId::of_encoded(stmt_hash_alg, payload_bytes).to_string();
    let leaf_payload = tlog_leaf_payload(payload_bytes, integrated_time_ms);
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
    parse_json(&json).unwrap()
}

pub(super) fn decode_envelope_payload(env: &JsonValue) -> Vec<u8> {
    let b64 = env
        .as_object()
        .unwrap()
        .get("payload")
        .unwrap()
        .as_str()
        .unwrap();
    decode_standard_whitespace(b64).unwrap()
}

pub(super) fn build_signed_dsse_envelope(
    signer: &KeyPair,
    payload_bytes: &[u8],
    corrupt_sig: bool,
) -> JsonValue {
    let pae = dsse_pae(INTOTO_PAYLOAD_TYPE, payload_bytes);
    let mut sig_bytes = signer.sign(&pae).unwrap().bytes().to_vec();
    if corrupt_sig {
        sig_bytes[0] ^= 0xff;
    }
    let key_id_hex = hex::encode(signer.key_id().as_bytes());
    let alg_id = String::from_utf8(signer.public().alg().id().to_vec()).unwrap();
    let pk_hex = hex::encode(signer.public().encode());
    let mut ew = JsonWriter::new();
    ew.object(|obj| {
        obj.field_str("payloadType", INTOTO_PAYLOAD_TYPE);
        obj.field_str("payload", &encode_standard(payload_bytes));
        obj.field_array("signatures", |arr| {
            arr.object(|s| {
                s.field_str("keyid", &key_id_hex);
                s.field_str("algorithm", &alg_id);
                s.field_str("publicKey", &pk_hex);
                s.field_str("sig", &encode_standard(&sig_bytes));
            });
        });
    });
    parse_json(&ew.into_string()).unwrap()
}

pub(super) fn build_dsse_envelope(
    signer: &KeyPair,
    subject_name: &str,
    data: &[u8],
    alg: HashAlgorithm,
    corrupt_sig: bool,
) -> JsonValue {
    let (digest, _) = ArtifactDigest::of_reader(alg, &mut &data[..]).unwrap();
    let rendered = digest.render();
    let (alg_key, hex_part) = rendered.split_once(':').unwrap();

    let mut sw = JsonWriter::new();
    sw.object(|obj| {
        obj.field_str("_type", INTOTO_STATEMENT_TYPE_V1);
        obj.field_array("subject", |arr| {
            arr.object(|s| {
                s.field_str("name", subject_name);
                s.field_object("digest", |d| {
                    d.field_str(alg_key, hex_part);
                });
            });
        });
        obj.field_str("predicateType", SLSA_PROVENANCE_V1_TYPE);
        obj.field_object("predicate", |_| {});
    });
    build_signed_dsse_envelope(signer, sw.into_string().as_bytes(), corrupt_sig)
}

pub(super) fn attach_oidc_rfc3161_timestamp(
    att_json: &str,
    eph: &KeyPair,
    tsa_key: &TestTsaKey,
    unix_secs: u64,
) -> JsonValue {
    let val = parse_json(att_json).unwrap();
    let obj = val.as_object().unwrap();
    let oidc_token = obj.get("oidc_token").unwrap().as_str().unwrap();
    let created_at_ms = obj.get("created_at_ms").unwrap().as_u64().unwrap();
    let tsr_b64 = encode_standard(&build_rfc3161_resp(
        tsa_key,
        oidc_token.as_bytes(),
        unix_secs,
        false,
    ));

    let key_id = eph.key_id();
    let mut payload = Vec::new();
    payload.extend_from_slice(b"pqvcs/oidc-attestation/v1\0");
    for part in [key_id.as_bytes(), oidc_token.as_bytes(), tsr_b64.as_bytes()] {
        let len = u32::try_from(part.len()).unwrap();
        payload.extend_from_slice(&len.to_be_bytes());
        payload.extend_from_slice(part);
    }
    payload.extend_from_slice(&created_at_ms.to_be_bytes());
    let sig = eph.sign(&payload).unwrap();
    let pk = eph.public();
    let doc = Json::Object(vec![
        ("schema", Json::text(OIDC_ATTESTATION_SCHEMA)),
        (
            "ephemeral_key_id",
            Json::text(hex::encode(key_id.as_bytes())),
        ),
        ("ephemeral_algorithm", Json::text(escape(pk.alg().id()))),
        ("ephemeral_public_key", Json::text(hex::encode(pk.encode()))),
        ("oidc_token", Json::text(oidc_token)),
        ("rfc3161_timestamp_token", Json::text(&tsr_b64)),
        ("created_at_ms", Json::Number(created_at_ms)),
        ("binding_signature", Json::text(hex::encode(sig.bytes()))),
    ])
    .render();
    parse_json(&doc).unwrap()
}

pub(super) fn make_args(
    file: &Path,
    bundle: &Path,
    keys: Vec<KeyId>,
    oidc_issuer: Option<&str>,
    oidc_repo: Option<&str>,
    oidc_jwks: Option<&Path>,
    revocation_file: Option<&Path>,
) -> VerifyAttestationArgs {
    VerifyAttestationArgs {
        file: file.to_path_buf(),
        bundle: bundle.to_path_buf(),
        keys: keys
            .into_iter()
            .map(|k| pqvcs_sign_cli_schema::KeyIdArg(*k.as_bytes()))
            .collect(),
        key_files: Vec::new(),
        predicate_type: None,
        name: None,
        oidc_issuer: oidc_issuer.map(str::to_owned),
        oidc_repo: oidc_repo.map(str::to_owned),
        oidc_subject: None,
        oidc_jwks: oidc_jwks.map(Path::to_path_buf),
        oidc_attestation: None,
        offline: true,
        ca_bundle: None,
        tsa_cert: None,
        tlog_key: None,
        tlog_root: None,
        revocation_file: revocation_file.map(Path::to_path_buf),
        revocation_authorities: Vec::new(),
    }
}
