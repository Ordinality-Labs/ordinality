//! GitHub OIDC ephemeral key attestation and verification
//! (`ordinality.oidc-attestation.v1`).
//!
//! In keyless CI mode, `actions/sign` generates an ephemeral key pair, requests
//! a GitHub OIDC JWT with `audience = "pqvcs-sign:<ephemeral_key_id>"`, and
//! calls `pqvcs-sign key attest-oidc` to write a signed attestation binding the
//! ephemeral post-quantum key to the OIDC JWT and an optional RFC 3161
//! timestamp token.
//!
//! Verification (`pqvcs-sign verify --oidc-repo <owner/name>`) supports both:
//! - Online HTTPS OIDC discovery (`<pinned_issuer>/.well-known/openid-configuration`
//!   -> `jwks_uri`) with atomic local caching under `<key_store>/oidc-cache/`
//!   and automatic refresh on key-ID (`kid`) rotation.
//! - Strictly offline verification (`--offline`, `--oidc-jwks`,
//!   `PQVCS_OIDC_JWKS_FILE`, or pre-populated `<key_store>/oidc-cache/` /
//!   `<key_store>/oidc-jwks.json`).

use std::path::{Path, PathBuf};

use pqvcs_kernel::crypto::jws::{verify_jws_es256, verify_jws_es384, verify_jws_rs256};
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::DomainTag;

use crate::base64::decode_url;
use crate::error::ToolError;
use crate::json::{parse_json, JsonValue};
pub(crate) use crate::oidc_jwks::{load_trusted_tsa_keys, JwksResolver};
use crate::output::OutputMode;
use crate::rfc3161;
use crate::verify::cache::{push_len_prefixed, push_opt_len_prefixed};

mod attest;
mod verify;

#[cfg(test)]
pub(crate) use verify::verify_oidc_attestation_with_tsa_keys_on_pool;
pub(crate) use verify::{
    verify_oidc_attestation_text_with_tsa_keys, verify_oidc_attestation_value_with_tsa_keys,
    verify_oidc_attestation_with_tsa_keys,
};

/// Schema identifier for OIDC ephemeral-key attestations.
pub const OIDC_ATTESTATION_SCHEMA: &str = "ordinality.oidc-attestation.v1";
/// Default GitHub Actions OIDC issuer URL.
pub const DEFAULT_GITHUB_OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";
/// Environment variable carrying the raw OIDC JWT for `key attest-oidc`.
pub const OIDC_TOKEN_VAR: &str = "PQVCS_OIDC_TOKEN";
/// Environment variable pointing to an offline OIDC JWKS JSON snapshot.
pub const OIDC_JWKS_FILE_VAR: &str = "PQVCS_OIDC_JWKS_FILE";
/// Environment variable pointing to a trusted RFC 3161 TSA certificate (PEM or DER).
pub const TSA_CERT_FILE_VAR: &str = "PQVCS_TSA_CERT_FILE";
/// Environment variable pointing to an HTTPS RFC 3161 Timestamp Authority URL.
pub const TSA_URL_VAR: &str = "PQVCS_TSA_URL";
/// Environment variable for the interactive OIDC issuer URL.
pub const OIDC_ISSUER_VAR: &str = "PQVCS_OIDC_ISSUER";
/// Environment variable for the interactive OIDC client ID.
pub const OIDC_CLIENT_ID_VAR: &str = "PQVCS_OIDC_CLIENT_ID";
/// Audience prefix binding an OIDC token to an ephemeral Key_ID.
pub const OIDC_AUDIENCE_PREFIX: &str = "pqvcs-sign:";
/// File suffix for per-signature OIDC attestation files.
pub const OIDC_ATTESTATION_SUFFIX: &str = ".oidc.json";
/// Fallback shared attestation filename inside a signature directory.
pub const OIDC_SHARED_ATTESTATION_NAME: &str = "oidc-attestation.json";
/// Subdirectory under the key store holding cached per-issuer JWKS files.
pub(crate) const OIDC_CACHE_DIR: &str = "oidc-cache";
/// Maximum size of an attestation or JWKS file in bytes (128 KiB).
pub(crate) const MAX_OIDC_FILE_LEN: usize = 128 * 1024;
/// Maximum clock skew allowance (seconds) when comparing signing_time to JWT validity window.
const JWT_TIME_SKEW_SECS: u64 = 300;

pub use pqvcs_sign_cli_schema::AttestOidcArgs;

/// Verified OIDC identity extracted from an attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOidcAttestation {
    /// The attested ephemeral Key_ID.
    pub key_id: KeyId,
    /// Verified `iss` claim.
    pub issuer: String,
    /// Verified `repository` claim (if present).
    pub repository: Option<String>,
    /// Verified `sub` claim (if present).
    pub subject: Option<String>,
    /// Verified `email` claim (populated only when `email_verified` is boolean `true`).
    pub email: Option<String>,
    /// True when the JWT carried an `email` claim without `email_verified: true`.
    pub(crate) unverified_email_ignored: bool,
    /// Verified `workflow`, `job_workflow_ref`, or `ci_config_ref_uri` claim (if present).
    pub workflow: Option<String>,
    /// Verified `sha` claim (if present).
    pub sha: Option<String>,
    /// Verified `ref` claim (if present).
    pub git_ref: Option<String>,
    /// JWT issued-at / not-before timestamp in seconds (if present).
    pub not_before_secs: Option<u64>,
    /// JWT expiration timestamp in seconds (if present).
    pub expires_at_secs: Option<u64>,
    /// Whether an RFC 3161 timestamp token was bound.
    pub has_timestamp_token: bool,
    /// Verified RFC 3161 `TSTInfo.genTime` (seconds since Unix epoch), when
    /// verified against a trusted TSA certificate.
    pub verified_timestamp_secs: Option<u64>,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedJwt {
    alg: String,
    kid: Option<String>,
    signing_input: Vec<u8>,
    signature: Vec<u8>,
    issuer: String,
    subject: Option<String>,
    email: Option<String>,
    unverified_email_ignored: bool,
    nonce: Option<String>,
    audiences: Vec<String>,
    repository: Option<String>,
    workflow: Option<String>,
    sha: Option<String>,
    git_ref: Option<String>,
    iat: Option<u64>,
    nbf: Option<u64>,
    exp: Option<u64>,
}

#[derive(Debug, Clone)]
enum JwkKey {
    Rsa {
        kid: Option<String>,
        n: Vec<u8>,
        e: Vec<u8>,
    },
    Ec {
        kid: Option<String>,
        crv: String,
        x: Vec<u8>,
        y: Vec<u8>,
    },
}

/// Offline JWKS key set loaded from a local JSON file.
#[derive(Debug, Clone)]
pub struct OfflineJwks {
    keys: Vec<JwkKey>,
}

#[derive(Debug)]
pub(crate) enum JwtVerifyErr {
    UnknownKid(String),
    BadSignature(String),
}

impl JwtVerifyErr {
    fn into_message(self) -> String {
        match self {
            Self::UnknownKid(msg) | Self::BadSignature(msg) => msg,
        }
    }
}

impl OfflineJwks {
    /// Appends canonical, length-prefixed policy key bytes for all loaded JWKs.
    pub(crate) fn append_policy_key_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.keys.len() as u64).to_be_bytes());
        for key in &self.keys {
            match key {
                JwkKey::Rsa { kid, n, e } => {
                    out.push(0);
                    push_opt_len_prefixed(out, kid.as_deref().map(str::as_bytes));
                    push_len_prefixed(out, n);
                    push_len_prefixed(out, e);
                }
                JwkKey::Ec { kid, crv, x, y } => {
                    out.push(1);
                    push_opt_len_prefixed(out, kid.as_deref().map(str::as_bytes));
                    push_len_prefixed(out, crv.as_bytes());
                    push_len_prefixed(out, x);
                    push_len_prefixed(out, y);
                }
            }
        }
    }

    /// Parses a JWKS JSON document (`{"keys": [...]}`).
    pub fn parse(text: &str) -> Result<Self, String> {
        let root = parse_json(text)?;
        let obj = root
            .as_object()
            .ok_or_else(|| "JWKS root must be a JSON object".to_owned())?;
        let keys_arr = obj
            .get("keys")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "JWKS missing keys array".to_owned())?;
        let mut keys = Vec::new();
        for item in keys_arr {
            let Some(kobj) = item.as_object() else {
                continue;
            };
            let Some(kty) = kobj.get("kty").and_then(JsonValue::as_str) else {
                continue;
            };
            let kid = kobj
                .get("kid")
                .and_then(JsonValue::as_str)
                .map(str::to_owned);
            match kty {
                "RSA" => {
                    let Some(n_b64) = kobj.get("n").and_then(JsonValue::as_str) else {
                        continue;
                    };
                    let Some(e_b64) = kobj.get("e").and_then(JsonValue::as_str) else {
                        continue;
                    };
                    let n = decode_url(n_b64).map_err(|e| format!("JWKS RSA n: {e}"))?;
                    let e = decode_url(e_b64).map_err(|e| format!("JWKS RSA e: {e}"))?;
                    keys.push(JwkKey::Rsa { kid, n, e });
                }
                "EC" => {
                    let Some(crv) = kobj.get("crv").and_then(JsonValue::as_str) else {
                        continue;
                    };
                    let Some(x_b64) = kobj.get("x").and_then(JsonValue::as_str) else {
                        continue;
                    };
                    let Some(y_b64) = kobj.get("y").and_then(JsonValue::as_str) else {
                        continue;
                    };
                    let x = decode_url(x_b64).map_err(|e| format!("JWKS EC x: {e}"))?;
                    let y = decode_url(y_b64).map_err(|e| format!("JWKS EC y: {e}"))?;
                    keys.push(JwkKey::Ec {
                        kid,
                        crv: crv.to_owned(),
                        x,
                        y,
                    });
                }
                _ => {}
            }
        }
        if keys.is_empty() {
            return Err("JWKS contains no supported RSA or EC keys".to_owned());
        }
        Ok(Self { keys })
    }

    pub(crate) fn verify_jwt_classified(&self, jwt: &ParsedJwt) -> Result<(), JwtVerifyErr> {
        let mut tried = false;
        for key in &self.keys {
            let key_kid = match key {
                JwkKey::Rsa { kid, .. } | JwkKey::Ec { kid, .. } => kid.as_deref(),
            };
            if let (Some(want), Some(have)) = (jwt.kid.as_deref(), key_kid)
                && want != have
            {
                continue;
            }
            let ok = match (jwt.alg.as_str(), key) {
                ("RS256", JwkKey::Rsa { n, e, .. }) => {
                    tried = true;
                    verify_jws_rs256(n, e, &jwt.signing_input, &jwt.signature).is_ok()
                }
                ("ES256", JwkKey::Ec { crv, x, y, .. }) if crv == "P-256" => {
                    tried = true;
                    verify_jws_es256(x, y, &jwt.signing_input, &jwt.signature).is_ok()
                }
                ("ES384", JwkKey::Ec { crv, x, y, .. }) if crv == "P-384" => {
                    tried = true;
                    verify_jws_es384(x, y, &jwt.signing_input, &jwt.signature).is_ok()
                }
                _ => false,
            };
            if ok {
                return Ok(());
            }
        }
        if !tried {
            return Err(JwtVerifyErr::UnknownKid(format!(
                "no matching JWKS key found for alg '{}' kid '{}'",
                jwt.alg,
                jwt.kid.as_deref().unwrap_or("(none)")
            )));
        }
        Err(JwtVerifyErr::BadSignature(
            "OIDC JWT signature verification failed against JWKS".to_owned(),
        ))
    }

    pub(crate) fn verify_jwt(&self, jwt: &ParsedJwt) -> Result<(), String> {
        self.verify_jwt_classified(jwt)
            .map_err(JwtVerifyErr::into_message)
    }
}

pub(crate) fn parse_jwt_compact(token: &str) -> Result<ParsedJwt, String> {
    let mut parts = token.trim().split('.');
    let header_b64 = parts.next().ok_or_else(|| "malformed JWT".to_owned())?;
    let payload_b64 = parts.next().ok_or_else(|| "malformed JWT".to_owned())?;
    let sig_b64 = parts.next().ok_or_else(|| "malformed JWT".to_owned())?;
    if parts.next().is_some()
        || header_b64.is_empty()
        || payload_b64.is_empty()
        || sig_b64.is_empty()
    {
        return Err("JWT must have exactly three dot-separated segments".to_owned());
    }
    let header_bytes = decode_url(header_b64).map_err(|e| format!("JWT header base64url: {e}"))?;
    let payload_bytes =
        decode_url(payload_b64).map_err(|e| format!("JWT payload base64url: {e}"))?;
    let signature = decode_url(sig_b64).map_err(|e| format!("JWT signature base64url: {e}"))?;

    let header_str =
        std::str::from_utf8(&header_bytes).map_err(|_| "JWT header is not UTF-8".to_owned())?;
    let payload_str =
        std::str::from_utf8(&payload_bytes).map_err(|_| "JWT payload is not UTF-8".to_owned())?;

    let header_val = parse_json(header_str).map_err(|e| format!("JWT header JSON: {e}"))?;
    let header_obj = header_val
        .as_object()
        .ok_or_else(|| "JWT header must be a JSON object".to_owned())?;
    let alg = header_obj
        .get("alg")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "JWT header missing alg".to_owned())?
        .to_owned();
    let kid = header_obj
        .get("kid")
        .and_then(JsonValue::as_str)
        .map(str::to_owned);

    let payload_val = parse_json(payload_str).map_err(|e| format!("JWT payload JSON: {e}"))?;
    let payload_obj = payload_val
        .as_object()
        .ok_or_else(|| "JWT payload must be a JSON object".to_owned())?;
    let issuer = payload_obj
        .get("iss")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "JWT payload missing iss claim".to_owned())?
        .to_owned();
    let subject = payload_obj
        .get("sub")
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let audiences = match payload_obj.get("aud") {
        Some(JsonValue::String(s)) => vec![s.clone()],
        Some(JsonValue::Array(items)) => items
            .iter()
            .filter_map(JsonValue::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    };
    let email_verified = payload_obj.get("email_verified") == Some(&JsonValue::Bool(true));
    let raw_email = payload_obj
        .get("email")
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let unverified_email_ignored = raw_email.is_some() && !email_verified;
    let email = if email_verified { raw_email } else { None };
    let nonce = payload_obj
        .get("nonce")
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let repository = payload_obj
        .get("repository")
        .or_else(|| payload_obj.get("project_path"))
        .or_else(|| payload_obj.get("pipeline_slug"))
        .or_else(|| payload_obj.get("repository_slug"))
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let workflow = payload_obj
        .get("job_workflow_ref")
        .or_else(|| payload_obj.get("workflow"))
        .or_else(|| payload_obj.get("ci_config_ref_uri"))
        .or_else(|| payload_obj.get("pipeline_slug"))
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let sha = payload_obj
        .get("sha")
        .or_else(|| payload_obj.get("commit_sha"))
        .or_else(|| payload_obj.get("commit"))
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let git_ref = payload_obj
        .get("ref")
        .or_else(|| payload_obj.get("ref_path"))
        .or_else(|| payload_obj.get("branch"))
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let iat = payload_obj.get("iat").and_then(JsonValue::as_u64);
    let nbf = payload_obj.get("nbf").and_then(JsonValue::as_u64);
    let exp = payload_obj.get("exp").and_then(JsonValue::as_u64);

    let mut signing_input = Vec::with_capacity(
        header_b64
            .len()
            .saturating_add(1)
            .saturating_add(payload_b64.len()),
    );
    signing_input.extend_from_slice(header_b64.as_bytes());
    signing_input.push(b'.');
    signing_input.extend_from_slice(payload_b64.as_bytes());

    Ok(ParsedJwt {
        alg,
        kid,
        signing_input,
        signature,
        issuer,
        subject,
        email,
        unverified_email_ignored,
        nonce,
        audiences,
        repository,
        workflow,
        sha,
        git_ref,
        iat,
        nbf,
        exp,
    })
}

fn push_len_bytes(out: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
}

/// Computes the canonical payload signed by an ephemeral key to bind it to an
/// OIDC JWT and optional RFC 3161 timestamp token.
pub fn binding_payload(
    ephemeral_key_id: &KeyId,
    oidc_token: &str,
    rfc3161_b64: Option<&str>,
    created_at_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(DomainTag::OIDC_ATTESTATION.name().as_bytes());
    out.push(0);
    push_len_bytes(&mut out, ephemeral_key_id.as_bytes());
    push_len_bytes(&mut out, oidc_token.as_bytes());
    push_len_bytes(&mut out, rfc3161_b64.unwrap_or("").as_bytes());
    out.extend_from_slice(&created_at_ms.to_be_bytes());
    out
}

/// Validates full ASN.1 DER CMS `SignedData` + `TSTInfo` structure of an RFC 3161 token.
fn validate_rfc3161_der(bytes: &[u8]) -> Result<(), String> {
    rfc3161::validate_rfc3161_der(bytes).map(|_| ())
}

/// Runs `pqvcs-sign key attest-oidc`: binds an ephemeral signing key to an
/// OIDC JWT supplied via `PQVCS_OIDC_TOKEN` (CI providers such as GitHub
/// Actions, GitLab CI, Buildkite) or interactive PKCE login (`--interactive`),
/// and an optional RFC 3161 timestamp token (local file or `--tsa-url`).
pub fn attest_oidc_with_mode(args: &AttestOidcArgs, mode: OutputMode) -> Result<(), ToolError> {
    attest::attest_oidc_with_mode(args, mode)
}

/// Resolves the OIDC attestation path for a signature file.
pub fn resolve_attestation_path(sig_path: &Path, explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    let mut per_sig = sig_path.as_os_str().to_os_string();
    per_sig.push(OIDC_ATTESTATION_SUFFIX);
    let per_sig_path = PathBuf::from(per_sig);
    if per_sig_path.is_file() {
        return per_sig_path;
    }
    if let Some(parent) = sig_path.parent() {
        let shared = parent.join(OIDC_SHARED_ATTESTATION_NAME);
        if shared.is_file() {
            return shared;
        }
    }
    per_sig_path
}

/// Verifies that the artifact's `signing_time_ms` falls within the OIDC
/// token's validity window (with bounded clock skew).
pub fn check_signing_time_within_oidc_window(
    signing_time_ms: u64,
    attested: &VerifiedOidcAttestation,
) -> Result<(), ToolError> {
    check_witnessed_time_within_oidc_window(signing_time_ms, attested, "artifact signing_time")
}

/// Verifies that a witnessed timestamp (transparency log `integrated_time_ms`,
/// RFC 3161 `TSTInfo.genTime`, or artifact `signing_time`) falls within the
/// OIDC token's validity window `[nbf - 300s, exp + 300s]`.
pub fn check_witnessed_time_within_oidc_window(
    witnessed_time_ms: u64,
    attested: &VerifiedOidcAttestation,
    label: &str,
) -> Result<(), ToolError> {
    let witnessed_secs = witnessed_time_ms / 1000;
    if let Some(nbf) = attested.not_before_secs
        && witnessed_secs < nbf.saturating_sub(JWT_TIME_SKEW_SECS)
    {
        return Err(ToolError::OidcVerification(format!(
            "{label} precedes OIDC token validity window"
        )));
    }
    if let Some(exp) = attested.expires_at_secs
        && witnessed_secs > exp.saturating_add(JWT_TIME_SKEW_SECS)
    {
        return Err(ToolError::OidcVerification(format!(
            "{label} is after OIDC token expiration"
        )));
    }
    Ok(())
}
