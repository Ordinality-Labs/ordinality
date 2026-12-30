//! Native cloud KMS [`SignerBackend`] implementations over `https.rs`:
//! - AWS KMS (`awskms://` / `kms://aws/...`): SigV4 (`AWS4-HMAC-SHA256`) signing
//!   against `TrentService.GetPublicKey` and `TrentService.Sign`.
//! - GCP Cloud KMS (`gcpkms://` / `kms://gcp/...`): OAuth2 bearer token or
//!   service-account RS256 JWT assertion against `GET .../publicKey` and
//!   `POST ...:asymmetricSign`.
//! - Azure Key Vault (`azurekms://` / `kms://azure/...`): Entra ID OAuth2 token
//!   or client-credentials grant against `GET /keys/...` and `POST /keys/.../sign`.
//!
//! `HttpsKmsSigner` (`PQVCS_KMS_ENDPOINT`) remains available as an explicit
//! custom proxy fallback.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::jws::{hmac_sha256, sha256_digest, sign_jws_rs256_pkcs8};
use pqvcs_kernel::crypto::{PublicKey, SigAlgorithm, Signature};
use pqvcs_kernel::{KernelError, SigError};
use pqvcs_keystore::{SignerBackend, SignerBackendKind};
use zeroize::Zeroizing;

use crate::base64::{decode_standard_whitespace, decode_url, encode_standard, encode_url};
use crate::error::ToolError;
use crate::https::{https_request_with_headers, HttpsUrl};
use crate::json::Json;
use crate::json::{parse_json, JsonValue};
use crate::regular_file::read_regular_file_bounded;

/// Maximum response size from remote KMS APIs (64 KiB).
const MAX_KMS_RESPONSE_BYTES: usize = 64 * 1024;
/// Maximum credential JSON file size (256 KiB).
const MAX_CRED_FILE_BYTES: u64 = 256 * 1024;

/// Opens a native KMS signer for `aws`, `gcp`, or `azure` (falling back to
/// `PQVCS_KMS_ENDPOINT` / `PQVCS_KMS_HELPER` when configured).
pub(crate) fn open_native_cloud_kms(
    provider: &str,
    key_id: &str,
    uri: &str,
    ca_bundle: Option<&Path>,
    env: impl Fn(&str) -> Option<OsString>,
) -> Result<Box<dyn SignerBackend>, ToolError> {
    match provider {
        "aws" => Ok(Box::new(AwsKmsSigner::open(key_id, uri, ca_bundle, env)?)),
        "gcp" => Ok(Box::new(GcpKmsSigner::open(key_id, uri, ca_bundle, env)?)),
        "azure" => Ok(Box::new(AzureKmsSigner::open(key_id, uri, ca_bundle, env)?)),
        other => Err(ToolError::SignerBackend(format!(
            "unsupported native cloud KMS provider '{other}' (expected aws, gcp, or azure; or set PQVCS_KMS_ENDPOINT / PQVCS_KMS_HELPER)"
        ))),
    }
}

fn env_string(env: &impl Fn(&str) -> Option<OsString>, name: &str) -> Option<String> {
    env(name)
        .filter(|v| !v.is_empty())
        .and_then(|v| v.into_string().ok())
}

fn env_secret(env: &impl Fn(&str) -> Option<OsString>, name: &str) -> Option<Zeroizing<String>> {
    env_string(env, name).map(Zeroizing::new)
}

/// Decodes a PEM block (e.g. `-----BEGIN PUBLIC KEY-----` or `-----BEGIN PRIVATE KEY-----`)
/// into DER bytes.
fn decode_pem_block(pem: &str) -> Result<Vec<u8>, String> {
    let mut in_block = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") && trimmed.ends_with("-----") {
            in_block = true;
            b64.clear();
            continue;
        }
        if trimmed.starts_with("-----END ") && trimmed.ends_with("-----") && in_block {
            return decode_standard_whitespace(&b64)
                .map_err(|e| format!("invalid PEM base64: {e}"));
        }
        if in_block {
            b64.push_str(trimmed);
        }
    }
    Err("no PEM block found".to_owned())
}

/// Extracts raw public key bytes from either an already-encoded `pqvcs` public
/// key or a DER SubjectPublicKeyInfo (`SEQUENCE { AlgorithmIdentifier, BIT STRING }`).
fn decode_kms_public_key(alg_hint: Option<&str>, raw: &[u8]) -> Result<PublicKey, ToolError> {
    if let Some(alg_str) = alg_hint
        && let Some(alg) = SigAlgorithm::from_id(alg_str.as_bytes())
        && let Ok(pk) = PublicKey::from_encoded(alg, raw)
    {
        return Ok(pk);
    }
    // Try ML-DSA-87 raw encoded key directly.
    if let Ok(pk) = PublicKey::from_encoded(SigAlgorithm::MlDsa87, raw) {
        return Ok(pk);
    }
    // Try composite default algorithm directly.
    if let Ok(pk) =
        PublicKey::from_encoded(pqvcs_kernel::crypto::default_composite_algorithm(), raw)
    {
        return Ok(pk);
    }
    // Try stripping SPKI wrapper (SEQUENCE { AlgorithmIdentifier, BIT STRING (0x00 || raw) }).
    if let Some(inner) = strip_spki_bit_string(raw) {
        if let Some(alg_str) = alg_hint
            && let Some(alg) = SigAlgorithm::from_id(alg_str.as_bytes())
            && let Ok(pk) = PublicKey::from_encoded(alg, inner)
        {
            return Ok(pk);
        }
        if let Ok(pk) = PublicKey::from_encoded(SigAlgorithm::MlDsa87, inner) {
            return Ok(pk);
        }
        if let Ok(pk) =
            PublicKey::from_encoded(pqvcs_kernel::crypto::default_composite_algorithm(), inner)
        {
            return Ok(pk);
        }
    }
    Err(ToolError::SignerBackend(
        "cloud KMS returned an unsupported or invalid public key encoding".to_owned(),
    ))
}

fn strip_spki_bit_string(der: &[u8]) -> Option<&[u8]> {
    let (tag, body, rest) = read_der_tlv(der)?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let (alg_tag, _alg_val, after_alg) = read_der_tlv(body)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (bit_tag, bit_val, _) = read_der_tlv(after_alg)?;
    if bit_tag != 0x03 || bit_val.first() != Some(&0x00) {
        return None;
    }
    bit_val.get(1..)
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let lb = *input.get(1)?;
    let (len, hdr) = if lb & 0x80 == 0 {
        (usize::from(lb), 2usize)
    } else {
        let n = usize::from(lb & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let slice = input.get(2..2usize.saturating_add(n))?;
        let mut len = 0usize;
        for &b in slice {
            len = (len << 8) | usize::from(b);
        }
        (len, 2usize.saturating_add(n))
    };
    let end = hdr.checked_add(len)?;
    let val = input.get(hdr..end)?;
    let rest = input.get(end..).unwrap_or_default();
    Some((tag, val, rest))
}

/// Formats UTC epoch seconds as `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` for AWS SigV4.
fn format_sigv4_timestamps(unix_secs: u64) -> (String, String) {
    let days = unix_secs / 86_400;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (y, m, d) = civil_from_days(days);
    let date_stamp = format!("{y:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
    (date_stamp, amz_date)
}

fn civil_from_days(days_since_epoch: u64) -> (i64, u32, u32) {
    let z = i64::try_from(days_since_epoch)
        .unwrap_or(0)
        .saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe
        .saturating_sub(doe / 1460)
        .saturating_add(doe / 36_524)
        .saturating_sub(doe / 146_096))
        / 365;
    let y = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe / 4)
            .saturating_sub(yoe / 100),
    );
    let mp = (doy.saturating_mul(5).saturating_add(2)) / 153;
    let d = doy
        .saturating_sub((mp.saturating_mul(153).saturating_add(2)) / 5)
        .saturating_add(1);
    let m = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let year = if m <= 2 { y.saturating_add(1) } else { y };
    (
        year,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

/// Computes an AWS Signature Version 4 `Authorization` header value.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_aws_sigv4_auth(
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    region: &str,
    service: &str,
    host: &str,
    target: &str,
    amz_date: &str,
    date_stamp: &str,
    payload: &[u8],
) -> String {
    let payload_hash = hex::encode(sha256_digest(payload));
    let mut canonical_headers =
        format!("content-type:application/x-amz-json-1.1\nhost:{host}\nx-amz-date:{amz_date}\n");
    let mut signed_headers = "content-type;host;x-amz-date".to_owned();
    if let Some(tok) = session_token {
        canonical_headers.push_str(&format!("x-amz-security-token:{tok}\n"));
        signed_headers.push_str(";x-amz-security-token");
    }
    canonical_headers.push_str(&format!("x-amz-target:{target}\n"));
    signed_headers.push_str(";x-amz-target");

    let canonical_request =
        format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let canonical_hash = hex::encode(sha256_digest(canonical_request.as_bytes()));
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_hash}");

    let k_secret = Zeroizing::new(format!("AWS4{secret_access_key}"));
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

fn aws_region_from_key_id(key_id: &str) -> Option<String> {
    let mut parts = key_id.split(':');
    if parts.next() == Some("arn")
        && parts.next().is_some()
        && parts.next() == Some("kms")
        && let Some(region) = parts.next()
        && !region.is_empty()
    {
        return Some(region.to_owned());
    }
    None
}

/// Native AWS KMS [`SignerBackend`] using SigV4 over `https.rs`.
#[derive(Debug)]
struct AwsKmsSigner {
    uri: String,
    key_id: String,
    region: String,
    endpoint: String,
    access_key_id: String,
    secret_access_key: Zeroizing<String>,
    session_token: Option<Zeroizing<String>>,
    ca_bundle: Option<PathBuf>,
    public: PublicKey,
}

impl AwsKmsSigner {
    fn open(
        key_id: &str,
        uri: &str,
        ca_bundle: Option<&Path>,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, ToolError> {
        let access_key_id = env_string(&env, "AWS_ACCESS_KEY_ID").ok_or_else(|| {
            ToolError::SignerBackend(
                "AWS KMS requires AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY".to_owned(),
            )
        })?;
        let secret_access_key = env_secret(&env, "AWS_SECRET_ACCESS_KEY").ok_or_else(|| {
            ToolError::SignerBackend(
                "AWS KMS requires AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY".to_owned(),
            )
        })?;
        let session_token = env_secret(&env, "AWS_SESSION_TOKEN");
        let region = env_string(&env, "AWS_REGION")
            .or_else(|| env_string(&env, "AWS_DEFAULT_REGION"))
            .or_else(|| aws_region_from_key_id(key_id))
            .ok_or_else(|| {
                ToolError::SignerBackend(
                    "AWS KMS requires AWS_REGION (or an ARN containing the region)".to_owned(),
                )
            })?;
        let endpoint = env_string(&env, "AWS_ENDPOINT_URL_KMS")
            .or_else(|| env_string(&env, "AWS_ENDPOINT_URL"))
            .unwrap_or_else(|| format!("https://kms.{region}.amazonaws.com"));

        let req_body = Json::Object(vec![("KeyId", Json::text(key_id))]).render();
        let resp_str = aws_kms_post(
            &endpoint,
            &region,
            &access_key_id,
            &secret_access_key,
            session_token.as_deref().map(String::as_str),
            "TrentService.GetPublicKey",
            &req_body,
            ca_bundle,
        )
        .map_err(|e| ToolError::SignerBackend(format!("AWS KMS GetPublicKey failed: {e}")))?;

        let root = parse_json(&resp_str).map_err(|e| {
            ToolError::SignerBackend(format!("AWS KMS GetPublicKey invalid JSON: {e}"))
        })?;
        let obj = root.as_object().ok_or_else(|| {
            ToolError::SignerBackend(
                "AWS KMS GetPublicKey response must be a JSON object".to_owned(),
            )
        })?;
        let pk_b64 = obj
            .get("PublicKey")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                ToolError::SignerBackend("AWS KMS GetPublicKey missing PublicKey".to_owned())
            })?;
        let pk_raw = decode_standard_whitespace(pk_b64).map_err(|e| {
            ToolError::SignerBackend(format!("AWS KMS GetPublicKey base64 error: {e}"))
        })?;
        let alg_hint = obj.get("Algorithm").and_then(JsonValue::as_str);
        let public = decode_kms_public_key(alg_hint, &pk_raw)?;

        Ok(Self {
            uri: uri.to_owned(),
            key_id: key_id.to_owned(),
            region,
            endpoint,
            access_key_id,
            secret_access_key,
            session_token,
            ca_bundle: ca_bundle.map(Path::to_path_buf),
            public,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn aws_kms_post(
    endpoint: &str,
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    target: &str,
    json_body: &str,
    ca_bundle: Option<&Path>,
) -> Result<String, String> {
    let parsed = HttpsUrl::parse(endpoint)?;
    let now_secs = SystemClock.now() / 1000;
    let (date_stamp, amz_date) = format_sigv4_timestamps(now_secs);
    let auth = compute_aws_sigv4_auth(
        access_key_id,
        secret_access_key,
        session_token,
        region,
        "kms",
        &parsed.host_header,
        target,
        &amz_date,
        &date_stamp,
        json_body.as_bytes(),
    );
    let mut headers: Vec<(&str, &str)> = vec![
        ("X-Amz-Date", &amz_date),
        ("X-Amz-Target", target),
        ("Authorization", &auth),
    ];
    if let Some(tok) = session_token {
        headers.push(("X-Amz-Security-Token", tok));
    }
    let body = https_request_with_headers(
        "POST",
        endpoint,
        Some(json_body.as_bytes()),
        Some("application/x-amz-json-1.1"),
        Some("application/x-amz-json-1.1"),
        &headers,
        MAX_KMS_RESPONSE_BYTES,
        ca_bundle,
        None,
    )?;
    String::from_utf8(body).map_err(|_| "AWS KMS response is not valid UTF-8".to_owned())
}

impl SignerBackend for AwsKmsSigner {
    fn kind(&self) -> SignerBackendKind {
        SignerBackendKind::CloudKms
    }

    fn describe(&self) -> String {
        format!("cloud-kms {} (aws:{})", self.uri, self.region)
    }

    fn public_key(&self) -> &PublicKey {
        &self.public
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, KernelError> {
        let alg_name = match self.public.alg() {
            SigAlgorithm::MlDsa87 => "ML_DSA_SHAKE_256",
            _ => "PQVCS_COMPOSITE",
        };
        let req_body = Json::Object(vec![
            ("KeyId", Json::text(&self.key_id)),
            ("Message", Json::text(encode_standard(message))),
            ("MessageType", Json::text("RAW")),
            ("SigningAlgorithm", Json::text(alg_name)),
        ])
        .render();
        let resp_str = aws_kms_post(
            &self.endpoint,
            &self.region,
            &self.access_key_id,
            &self.secret_access_key,
            self.session_token.as_deref().map(String::as_str),
            "TrentService.Sign",
            &req_body,
            self.ca_bundle.as_deref(),
        )
        .map_err(|_| KernelError::from(SigError::Malformed))?;
        let root = parse_json(&resp_str).map_err(|_| KernelError::from(SigError::Malformed))?;
        let sig_b64 = root
            .as_object()
            .and_then(|o| o.get("Signature"))
            .and_then(JsonValue::as_str)
            .ok_or_else(|| KernelError::from(SigError::Malformed))?;
        let sig_bytes = decode_standard_whitespace(sig_b64)
            .map_err(|_| KernelError::from(SigError::Malformed))?;
        Ok(Signature::new(self.public.alg(), sig_bytes))
    }
}

/// Native GCP KMS [`SignerBackend`] using OAuth2 over `https.rs`.
#[derive(Debug)]
struct GcpKmsSigner {
    uri: String,
    endpoint: String,
    key_version: String,
    access_token: Zeroizing<String>,
    ca_bundle: Option<PathBuf>,
    public: PublicKey,
}

fn acquire_gcp_access_token(
    env: &impl Fn(&str) -> Option<OsString>,
    ca_bundle: Option<&Path>,
) -> Result<Zeroizing<String>, ToolError> {
    for var in [
        "PQVCS_GCP_ACCESS_TOKEN",
        "GCP_ACCESS_TOKEN",
        "CLOUDSDK_AUTH_ACCESS_TOKEN",
    ] {
        if let Some(tok) = env_secret(env, var) {
            return Ok(tok);
        }
    }
    let creds_path = env_string(env, "GOOGLE_APPLICATION_CREDENTIALS").ok_or_else(|| {
        ToolError::SignerBackend(
            "GCP KMS requires GOOGLE_APPLICATION_CREDENTIALS or PQVCS_GCP_ACCESS_TOKEN".to_owned(),
        )
    })?;
    let bytes = read_regular_file_bounded(Path::new(&creds_path), MAX_CRED_FILE_BYTES)
        .map_err(|e| ToolError::SignerBackend(format!("failed to read GCP credentials: {e}")))?
        .ok_or_else(|| {
            ToolError::SignerBackend("GCP credentials file exceeds 256 KiB".to_owned())
        })?;
    let text = Zeroizing::new(String::from_utf8(bytes).map_err(|_| {
        ToolError::SignerBackend("GCP credentials file is not valid UTF-8".to_owned())
    })?);
    let root = parse_json(&text)
        .map_err(|e| ToolError::SignerBackend(format!("invalid GCP credentials JSON: {e}")))?;
    let obj = root.as_object().ok_or_else(|| {
        ToolError::SignerBackend("GCP credentials must be a JSON object".to_owned())
    })?;
    let client_email = obj
        .get("client_email")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::SignerBackend("GCP credentials missing client_email".to_owned())
        })?;
    let private_key_pem = obj
        .get("private_key")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::SignerBackend("GCP credentials missing private_key".to_owned())
        })?;
    let token_uri = obj
        .get("token_uri")
        .and_then(JsonValue::as_str)
        .unwrap_or("https://oauth2.googleapis.com/token");
    let pkcs8_der = Zeroizing::new(
        decode_pem_block(private_key_pem)
            .map_err(|e| ToolError::SignerBackend(format!("invalid GCP private_key PEM: {e}")))?,
    );
    let now_secs = SystemClock.now() / 1000;
    let exp_secs = now_secs.saturating_add(3600);
    let header_b64 = encode_url(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims_json = Json::Object(vec![
        ("iss", Json::text(client_email)),
        (
            "scope",
            Json::text("https://www.googleapis.com/auth/cloudkms"),
        ),
        ("aud", Json::text(token_uri)),
        ("iat", Json::Number(now_secs)),
        ("exp", Json::Number(exp_secs)),
    ])
    .render();
    let claims_b64 = encode_url(claims_json.as_bytes());
    let signing_input = format!("{header_b64}.{claims_b64}");
    let sig = sign_jws_rs256_pkcs8(&pkcs8_der, signing_input.as_bytes()).map_err(|_| {
        ToolError::SignerBackend("failed to sign GCP OAuth2 JWT assertion".to_owned())
    })?;
    let assertion = format!("{signing_input}.{}", encode_url(&sig));
    let form_body = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={assertion}"
    );
    let resp = https_request_with_headers(
        "POST",
        token_uri,
        Some(form_body.as_bytes()),
        Some("application/x-www-form-urlencoded"),
        Some("application/json"),
        &[],
        MAX_KMS_RESPONSE_BYTES,
        ca_bundle,
        None,
    )
    .map_err(|e| ToolError::SignerBackend(format!("GCP OAuth2 token exchange failed: {e}")))?;
    let resp_str = String::from_utf8(resp).map_err(|_| {
        ToolError::SignerBackend("GCP OAuth2 token response is not UTF-8".to_owned())
    })?;
    let token_root = parse_json(&resp_str)
        .map_err(|e| ToolError::SignerBackend(format!("invalid GCP OAuth2 token JSON: {e}")))?;
    let access_token = token_root
        .as_object()
        .and_then(|o| o.get("access_token"))
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::SignerBackend("GCP OAuth2 response missing access_token".to_owned())
        })?;
    Ok(Zeroizing::new(access_token.to_owned()))
}

impl GcpKmsSigner {
    fn open(
        key_version: &str,
        uri: &str,
        ca_bundle: Option<&Path>,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, ToolError> {
        let access_token = acquire_gcp_access_token(&env, ca_bundle)?;
        let endpoint = env_string(&env, "PQVCS_GCP_KMS_ENDPOINT")
            .or_else(|| env_string(&env, "CLOUDSDK_API_ENDPOINT_OVERRIDES_CLOUDKMS"))
            .unwrap_or_else(|| "https://cloudkms.googleapis.com".to_owned());
        let base = endpoint.trim_end_matches('/');
        let pk_url = format!("{base}/v1/{key_version}/publicKey");
        let resp = https_request_with_headers(
            "GET",
            &pk_url,
            None,
            None,
            Some("application/json"),
            &[],
            MAX_KMS_RESPONSE_BYTES,
            ca_bundle,
            Some(access_token.as_str()),
        )
        .map_err(|e| ToolError::SignerBackend(format!("GCP KMS getPublicKey failed: {e}")))?;
        let resp_str = String::from_utf8(resp)
            .map_err(|_| ToolError::SignerBackend("GCP KMS response is not UTF-8".to_owned()))?;
        let root = parse_json(&resp_str)
            .map_err(|e| ToolError::SignerBackend(format!("GCP KMS invalid JSON: {e}")))?;
        let obj = root.as_object().ok_or_else(|| {
            ToolError::SignerBackend("GCP KMS response must be a JSON object".to_owned())
        })?;
        let alg_hint = obj.get("algorithm").and_then(JsonValue::as_str);
        let pk_raw = if let Some(pem) = obj.get("pem").and_then(JsonValue::as_str) {
            decode_pem_block(pem).map_err(|e| {
                ToolError::SignerBackend(format!("GCP KMS invalid public key PEM: {e}"))
            })?
        } else if let Some(b64) = obj.get("publicKey").and_then(JsonValue::as_str) {
            decode_standard_whitespace(b64).map_err(|e| {
                ToolError::SignerBackend(format!("GCP KMS invalid publicKey base64: {e}"))
            })?
        } else {
            return Err(ToolError::SignerBackend(
                "GCP KMS response missing pem/publicKey".to_owned(),
            ));
        };
        let public = decode_kms_public_key(alg_hint, &pk_raw)?;

        Ok(Self {
            uri: uri.to_owned(),
            endpoint: base.to_owned(),
            key_version: key_version.to_owned(),
            access_token,
            ca_bundle: ca_bundle.map(Path::to_path_buf),
            public,
        })
    }
}

impl SignerBackend for GcpKmsSigner {
    fn kind(&self) -> SignerBackendKind {
        SignerBackendKind::CloudKms
    }

    fn describe(&self) -> String {
        format!("cloud-kms {} (gcp)", self.uri)
    }

    fn public_key(&self) -> &PublicKey {
        &self.public
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, KernelError> {
        let sign_url = format!("{}/v1/{}:asymmetricSign", self.endpoint, self.key_version);
        let req_body = Json::Object(vec![("data", Json::text(encode_standard(message)))]).render();
        let resp = https_request_with_headers(
            "POST",
            &sign_url,
            Some(req_body.as_bytes()),
            Some("application/json"),
            Some("application/json"),
            &[],
            MAX_KMS_RESPONSE_BYTES,
            self.ca_bundle.as_deref(),
            Some(self.access_token.as_str()),
        )
        .map_err(|_| KernelError::from(SigError::Malformed))?;
        let resp_str =
            String::from_utf8(resp).map_err(|_| KernelError::from(SigError::Malformed))?;
        let root = parse_json(&resp_str).map_err(|_| KernelError::from(SigError::Malformed))?;
        let sig_b64 = root
            .as_object()
            .and_then(|o| o.get("signature"))
            .and_then(JsonValue::as_str)
            .ok_or_else(|| KernelError::from(SigError::Malformed))?;
        let sig_bytes = decode_standard_whitespace(sig_b64)
            .map_err(|_| KernelError::from(SigError::Malformed))?;
        Ok(Signature::new(self.public.alg(), sig_bytes))
    }
}

/// Native Azure Key Vault [`SignerBackend`] using Entra ID OAuth2 over `https.rs`.
#[derive(Debug)]
struct AzureKmsSigner {
    uri: String,
    key_url: String,
    access_token: Zeroizing<String>,
    ca_bundle: Option<PathBuf>,
    public: PublicKey,
}

fn acquire_azure_access_token(
    env: &impl Fn(&str) -> Option<OsString>,
    ca_bundle: Option<&Path>,
) -> Result<Zeroizing<String>, ToolError> {
    for var in ["PQVCS_AZURE_ACCESS_TOKEN", "AZURE_ACCESS_TOKEN"] {
        if let Some(tok) = env_secret(env, var) {
            return Ok(tok);
        }
    }
    let tenant_id = env_string(env, "AZURE_TENANT_ID").ok_or_else(|| {
        ToolError::SignerBackend(
            "Azure Key Vault requires AZURE_TENANT_ID, AZURE_CLIENT_ID, and AZURE_CLIENT_SECRET (or PQVCS_AZURE_ACCESS_TOKEN)".to_owned(),
        )
    })?;
    let client_id = env_string(env, "AZURE_CLIENT_ID").ok_or_else(|| {
        ToolError::SignerBackend("Azure Key Vault requires AZURE_CLIENT_ID".to_owned())
    })?;
    let client_secret = env_secret(env, "AZURE_CLIENT_SECRET").ok_or_else(|| {
        ToolError::SignerBackend("Azure Key Vault requires AZURE_CLIENT_SECRET".to_owned())
    })?;
    let authority = env_string(env, "AZURE_AUTHORITY_HOST")
        .unwrap_or_else(|| "https://login.microsoftonline.com".to_owned());
    let token_url = format!(
        "{}/{tenant_id}/oauth2/v2.0/token",
        authority.trim_end_matches('/')
    );
    let form_body = format!(
        "grant_type=client_credentials&client_id={}&client_secret={}&scope=https%3A%2F%2Fvault.azure.net%2F.default",
        percent_encode_form(&client_id),
        percent_encode_form(&client_secret),
    );
    let resp = https_request_with_headers(
        "POST",
        &token_url,
        Some(form_body.as_bytes()),
        Some("application/x-www-form-urlencoded"),
        Some("application/json"),
        &[],
        MAX_KMS_RESPONSE_BYTES,
        ca_bundle,
        None,
    )
    .map_err(|e| ToolError::SignerBackend(format!("Azure Entra ID token request failed: {e}")))?;
    let resp_str = String::from_utf8(resp).map_err(|_| {
        ToolError::SignerBackend("Azure Entra ID token response is not UTF-8".to_owned())
    })?;
    let root = parse_json(&resp_str)
        .map_err(|e| ToolError::SignerBackend(format!("invalid Azure Entra ID token JSON: {e}")))?;
    let access_token = root
        .as_object()
        .and_then(|o| o.get("access_token"))
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::SignerBackend("Azure Entra ID response missing access_token".to_owned())
        })?;
    Ok(Zeroizing::new(access_token.to_owned()))
}

fn percent_encode_form(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl AzureKmsSigner {
    fn open(
        key_id: &str,
        uri: &str,
        ca_bundle: Option<&Path>,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, ToolError> {
        let access_token = acquire_azure_access_token(&env, ca_bundle)?;
        let key_url = if let Some(ep) = env_string(&env, "PQVCS_AZURE_KMS_ENDPOINT") {
            let trimmed_path = key_id.trim_start_matches('/');
            if trimmed_path.starts_with("keys/") {
                format!("{}/{}", ep.trim_end_matches('/'), trimmed_path)
            } else {
                format!("{}/keys/{}", ep.trim_end_matches('/'), trimmed_path)
            }
        } else if key_id.starts_with("https://") {
            key_id.trim_end_matches('/').to_owned()
        } else {
            format!("https://{}", key_id.trim_end_matches('/'))
        };
        let get_url = format!("{key_url}?api-version=7.4");
        let resp = https_request_with_headers(
            "GET",
            &get_url,
            None,
            None,
            Some("application/json"),
            &[],
            MAX_KMS_RESPONSE_BYTES,
            ca_bundle,
            Some(access_token.as_str()),
        )
        .map_err(|e| ToolError::SignerBackend(format!("Azure Key Vault getKey failed: {e}")))?;
        let resp_str = String::from_utf8(resp).map_err(|_| {
            ToolError::SignerBackend("Azure Key Vault response is not UTF-8".to_owned())
        })?;
        let root = parse_json(&resp_str)
            .map_err(|e| ToolError::SignerBackend(format!("Azure Key Vault invalid JSON: {e}")))?;
        let obj = root.as_object().ok_or_else(|| {
            ToolError::SignerBackend("Azure Key Vault response must be a JSON object".to_owned())
        })?;
        let key_obj = obj.get("key").and_then(JsonValue::as_object).unwrap_or(obj);
        let alg_hint = key_obj.get("alg").and_then(JsonValue::as_str);
        let pk_raw = if let Some(pub_b64u) = key_obj.get("pub").and_then(JsonValue::as_str) {
            decode_url(pub_b64u).map_err(|e| {
                ToolError::SignerBackend(format!("Azure Key Vault invalid pub base64url: {e}"))
            })?
        } else if let Some(pk_hex) = key_obj.get("public_key").and_then(JsonValue::as_str) {
            hex::decode(pk_hex).map_err(|_| {
                ToolError::SignerBackend("Azure Key Vault invalid public_key hex".to_owned())
            })?
        } else {
            return Err(ToolError::SignerBackend(
                "Azure Key Vault response missing key.pub/public_key".to_owned(),
            ));
        };
        let public = decode_kms_public_key(alg_hint, &pk_raw)?;

        Ok(Self {
            uri: uri.to_owned(),
            key_url,
            access_token,
            ca_bundle: ca_bundle.map(Path::to_path_buf),
            public,
        })
    }
}

impl SignerBackend for AzureKmsSigner {
    fn kind(&self) -> SignerBackendKind {
        SignerBackendKind::CloudKms
    }

    fn describe(&self) -> String {
        format!("cloud-kms {} (azure)", self.uri)
    }

    fn public_key(&self) -> &PublicKey {
        &self.public
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, KernelError> {
        let sign_url = format!("{}/sign?api-version=7.4", self.key_url);
        let alg_name = match self.public.alg() {
            SigAlgorithm::MlDsa87 => "ML-DSA-87",
            _ => "PQVCS-COMPOSITE",
        };
        let req_body = Json::Object(vec![
            ("alg", Json::text(alg_name)),
            ("value", Json::text(encode_url(message))),
        ])
        .render();
        let resp = https_request_with_headers(
            "POST",
            &sign_url,
            Some(req_body.as_bytes()),
            Some("application/json"),
            Some("application/json"),
            &[],
            MAX_KMS_RESPONSE_BYTES,
            self.ca_bundle.as_deref(),
            Some(self.access_token.as_str()),
        )
        .map_err(|_| KernelError::from(SigError::Malformed))?;
        let resp_str =
            String::from_utf8(resp).map_err(|_| KernelError::from(SigError::Malformed))?;
        let root = parse_json(&resp_str).map_err(|_| KernelError::from(SigError::Malformed))?;
        let val_b64u = root
            .as_object()
            .and_then(|o| o.get("value"))
            .and_then(JsonValue::as_str)
            .ok_or_else(|| KernelError::from(SigError::Malformed))?;
        let sig_bytes = decode_url(val_b64u).map_err(|_| KernelError::from(SigError::Malformed))?;
        Ok(Signature::new(self.public.alg(), sig_bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::{aws_region_from_key_id, compute_aws_sigv4_auth, format_sigv4_timestamps};

    #[test]
    fn aws_sigv4_formats_valid_authorization_header() {
        let (date_stamp, amz_date) = format_sigv4_timestamps(1_767_225_600);
        assert_eq!(date_stamp, "20260101");
        assert_eq!(amz_date, "20260101T000000Z");

        let auth = compute_aws_sigv4_auth(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            None,
            "us-east-1",
            "kms",
            "kms.us-east-1.amazonaws.com",
            "TrentService.GetPublicKey",
            &amz_date,
            &date_stamp,
            br#"{"KeyId":"alias/release"}"#,
        );
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/kms/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature="
        ));
        let sig_hex = auth.rsplit("Signature=").next().unwrap();
        assert_eq!(sig_hex.len(), 64);
    }

    #[test]
    fn aws_region_extracted_from_arn() {
        assert_eq!(
            aws_region_from_key_id("arn:aws:kms:us-west-2:123456789012:key/abcd").as_deref(),
            Some("us-west-2")
        );
        assert_eq!(aws_region_from_key_id("alias/release"), None);
    }
}
