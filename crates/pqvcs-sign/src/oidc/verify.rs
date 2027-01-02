//! OIDC ephemeral key attestation verification entry points operating directly
//! on parsed [`JsonValue`] trees or UTF-8 JSON text.

use std::path::Path;
use std::sync::Arc;

use pqvcs_kernel::crypto::{verify_signature, PublicKey, SigAlgorithm, Signature};

use crate::base64::decode_standard_whitespace;
use crate::error::ToolError;
use crate::json::{parse_json, JsonValue};
use crate::oidc_jwks::{read_bounded_utf8, JwksResolver};
use crate::oidc_pool::{JwtJobHandle, OidcVerifyPool};
use crate::rfc3161::{self, TrustedTsaKeys};
use crate::verify::parse_key_id;

use super::{
    binding_payload, parse_jwt_compact, OfflineJwks, ParsedJwt, VerifiedOidcAttestation,
    OIDC_ATTESTATION_SCHEMA, OIDC_AUDIENCE_PREFIX,
};

enum JwtParallelState {
    Dispatched(Arc<ParsedJwt>, Arc<OfflineJwks>),
    NotDispatched(Box<Result<ParsedJwt, ToolError>>),
}

/// Verifies an OIDC attestation file using `resolver`, pre-parsed
/// [`TrustedTsaKeys`], and an `allow_parallel` gate controlling whether
/// independent signature checks may be overlapped on [`OidcVerifyPool`].
pub(crate) fn verify_oidc_attestation_with_tsa_keys(
    path: &Path,
    resolver: &JwksResolver,
    expected_issuer: &str,
    expected_repo: Option<&str>,
    tsa_keys: Option<&Arc<TrustedTsaKeys>>,
    allow_parallel: bool,
) -> Result<VerifiedOidcAttestation, ToolError> {
    verify_oidc_attestation_with_tsa_keys_on_pool(
        path,
        resolver,
        expected_issuer,
        expected_repo,
        tsa_keys,
        allow_parallel,
        OidcVerifyPool::global(),
    )
}

/// Verifies pre-read OIDC attestation UTF-8 `text` (loaded from `path`) using
/// `resolver`, pre-parsed [`TrustedTsaKeys`], and an `allow_parallel` gate.
pub(crate) fn verify_oidc_attestation_text_with_tsa_keys(
    path: &Path,
    text: &str,
    resolver: &JwksResolver,
    expected_issuer: &str,
    expected_repo: Option<&str>,
    tsa_keys: Option<&Arc<TrustedTsaKeys>>,
    allow_parallel: bool,
) -> Result<VerifiedOidcAttestation, ToolError> {
    verify_oidc_attestation_text_with_tsa_keys_on_pool(
        path,
        text,
        resolver,
        expected_issuer,
        expected_repo,
        tsa_keys,
        allow_parallel,
        OidcVerifyPool::global(),
    )
}

/// Verifies a pre-parsed OIDC attestation [`JsonValue`] using `resolver`,
/// pre-parsed [`TrustedTsaKeys`], and an `allow_parallel` gate.
pub(crate) fn verify_oidc_attestation_value_with_tsa_keys(
    root: &JsonValue,
    resolver: &JwksResolver,
    expected_issuer: &str,
    expected_repo: Option<&str>,
    tsa_keys: Option<&Arc<TrustedTsaKeys>>,
    allow_parallel: bool,
) -> Result<VerifiedOidcAttestation, ToolError> {
    verify_oidc_attestation_value_with_tsa_keys_on_pool(
        root,
        resolver,
        expected_issuer,
        expected_repo,
        tsa_keys,
        allow_parallel,
        OidcVerifyPool::global(),
    )
}

pub(crate) fn verify_oidc_attestation_with_tsa_keys_on_pool(
    path: &Path,
    resolver: &JwksResolver,
    expected_issuer: &str,
    expected_repo: Option<&str>,
    tsa_keys: Option<&Arc<TrustedTsaKeys>>,
    allow_parallel: bool,
    pool: &OidcVerifyPool,
) -> Result<VerifiedOidcAttestation, ToolError> {
    let text = read_bounded_utf8(path, "OIDC attestation")?;
    verify_oidc_attestation_text_with_tsa_keys_on_pool(
        path,
        &text,
        resolver,
        expected_issuer,
        expected_repo,
        tsa_keys,
        allow_parallel,
        pool,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_oidc_attestation_text_with_tsa_keys_on_pool(
    path: &Path,
    text: &str,
    resolver: &JwksResolver,
    expected_issuer: &str,
    expected_repo: Option<&str>,
    tsa_keys: Option<&Arc<TrustedTsaKeys>>,
    allow_parallel: bool,
    pool: &OidcVerifyPool,
) -> Result<VerifiedOidcAttestation, ToolError> {
    let root = parse_json(text).map_err(|e| {
        ToolError::OidcVerification(format!("invalid attestation {}: {e}", path.display()))
    })?;
    verify_oidc_attestation_value_with_tsa_keys_on_pool(
        &root,
        resolver,
        expected_issuer,
        expected_repo,
        tsa_keys,
        allow_parallel,
        pool,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_oidc_attestation_value_with_tsa_keys_on_pool(
    root: &JsonValue,
    resolver: &JwksResolver,
    expected_issuer: &str,
    expected_repo: Option<&str>,
    tsa_keys: Option<&Arc<TrustedTsaKeys>>,
    allow_parallel: bool,
    pool: &OidcVerifyPool,
) -> Result<VerifiedOidcAttestation, ToolError> {
    let obj = root.as_object().ok_or_else(|| {
        ToolError::OidcVerification("attestation root must be an object".to_owned())
    })?;

    let schema = obj
        .get("schema")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::OidcVerification("attestation missing schema".to_owned()))?;
    if schema != OIDC_ATTESTATION_SCHEMA {
        return Err(ToolError::OidcVerification(format!(
            "unsupported attestation schema '{schema}'"
        )));
    }

    let key_id_str = obj
        .get("ephemeral_key_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::OidcVerification("attestation missing ephemeral_key_id".to_owned())
        })?;
    let key_id = parse_key_id(key_id_str).map_err(ToolError::OidcVerification)?;
    let alg_str = obj
        .get("ephemeral_algorithm")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::OidcVerification("attestation missing ephemeral_algorithm".to_owned())
        })?;
    let alg = SigAlgorithm::from_id(alg_str.as_bytes()).ok_or_else(|| {
        ToolError::OidcVerification(format!("unsupported ephemeral_algorithm '{alg_str}'"))
    })?;
    let pk_hex = obj
        .get("ephemeral_public_key")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::OidcVerification("attestation missing ephemeral_public_key".to_owned())
        })?;
    let pk_bytes = hex::decode(pk_hex).map_err(|_| {
        ToolError::OidcVerification("invalid hex in ephemeral_public_key".to_owned())
    })?;
    let pk = PublicKey::from_encoded(alg, &pk_bytes)
        .map_err(|_| ToolError::OidcVerification("invalid ephemeral public key".to_owned()))?;
    if pk.key_id() != key_id {
        return Err(ToolError::OidcVerification(
            "ephemeral_key_id does not match ephemeral_public_key".to_owned(),
        ));
    }

    let oidc_token = obj
        .get("oidc_token")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::OidcVerification("attestation missing oidc_token".to_owned()))?;
    let created_at_ms = obj
        .get("created_at_ms")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| {
            ToolError::OidcVerification("attestation missing created_at_ms".to_owned())
        })?;
    let (rfc3161_b64, parsed_ts) = match obj.get("rfc3161_timestamp_token") {
        None | Some(JsonValue::Null) => {
            if tsa_keys.is_some() {
                return Err(ToolError::OidcVerification(
                    "--tsa-cert was specified but OIDC attestation contains no RFC 3161 timestamp token"
                        .to_owned(),
                ));
            }
            (None, None)
        }
        Some(v) => {
            let s = v.as_str().ok_or_else(|| {
                ToolError::OidcVerification("rfc3161_timestamp_token must be a string".to_owned())
            })?;
            let der = decode_standard_whitespace(s)
                .map_err(|e| ToolError::OidcVerification(format!("rfc3161 base64: {e}")))?;
            let parsed =
                rfc3161::validate_rfc3161_der(&der).map_err(ToolError::OidcVerification)?;
            (Some(s), Some(parsed))
        }
    };

    let binding_sig_res: Result<Signature, ToolError> = obj
        .get("binding_signature")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::OidcVerification("attestation missing binding_signature".to_owned())
        })
        .and_then(|binding_sig_hex| {
            hex::decode(binding_sig_hex).map_err(|_| {
                ToolError::OidcVerification("invalid hex in binding_signature".to_owned())
            })
        })
        .map(|bytes| Signature::new(alg, bytes));

    let jwt_res = parse_jwt_compact(oidc_token).map_err(ToolError::OidcVerification);

    let tsa_active = parsed_ts.is_some() && tsa_keys.is_some();
    let should_parallelize = allow_parallel
        && pool.bg_workers() > 0
        && (tsa_active
            || jwt_res
                .as_ref()
                .is_ok_and(|jwt| jwt.alg.as_str() != "RS256"));

    let (verified_timestamp_secs, jwt) = if !should_parallelize {
        let verified_secs = match (parsed_ts.as_ref(), tsa_keys) {
            (Some(ts), Some(keys)) => {
                let verified_ts =
                    rfc3161::verify_parsed_rfc3161_timestamp(ts, oidc_token.as_bytes(), keys)
                        .map_err(ToolError::OidcVerification)?;
                Some(verified_ts.gen_time_secs)
            }
            _ => None,
        };
        let binding_sig = binding_sig_res?;
        let payload = binding_payload(&key_id, oidc_token, rfc3161_b64, created_at_ms);
        verify_signature(&pk, &payload, &binding_sig).map_err(|e| {
            ToolError::OidcVerification(format!("ephemeral key binding signature invalid: {e}"))
        })?;
        let jwt = jwt_res?;
        resolver.verify_jwt(&jwt)?;
        (verified_secs, jwt)
    } else {
        let cached_jwks = resolver.cached_jwks().ok().flatten();
        let (tsa_handle, jwt_handle, jwt_state) = match (parsed_ts, tsa_keys, jwt_res, cached_jwks)
        {
            (Some(ts), Some(keys), Ok(jwt), Some(snapshot)) => {
                let jwt_arc = Arc::new(jwt);
                let (tsa_h, jwt_h) = pool.submit_tsa_and_jwt(
                    ts,
                    oidc_token.as_bytes().to_vec(),
                    Arc::clone(keys),
                    Arc::clone(&snapshot),
                    Arc::clone(&jwt_arc),
                );
                (
                    Some(tsa_h),
                    Some(jwt_h),
                    JwtParallelState::Dispatched(jwt_arc, snapshot),
                )
            }
            (Some(ts), Some(keys), other_jwt, _) => {
                let tsa_h = pool.submit_tsa(ts, oidc_token.as_bytes().to_vec(), Arc::clone(keys));
                (
                    Some(tsa_h),
                    None,
                    JwtParallelState::NotDispatched(Box::new(other_jwt)),
                )
            }
            (_, _, Ok(jwt), Some(snapshot)) => {
                let jwt_arc = Arc::new(jwt);
                let jwt_h = pool.submit_jwt(Arc::clone(&snapshot), Arc::clone(&jwt_arc));
                (
                    None,
                    Some(jwt_h),
                    JwtParallelState::Dispatched(jwt_arc, snapshot),
                )
            }
            (_, _, other_jwt, _) => (
                None,
                None,
                JwtParallelState::NotDispatched(Box::new(other_jwt)),
            ),
        };

        // Run the composite ephemeral-key binding signature check on the calling
        // thread while background worker(s) execute TSA and cached-JWKS JWT checks.
        let binding_res = binding_sig_res.and_then(|binding_sig| {
            let payload = binding_payload(&key_id, oidc_token, rfc3161_b64, created_at_ms);
            verify_signature(&pk, &payload, &binding_sig).map_err(|e| {
                ToolError::OidcVerification(format!("ephemeral key binding signature invalid: {e}"))
            })
        });

        let tsa_res = tsa_handle.map(|h| h.wait().map_err(ToolError::OidcVerification));
        let jwt_cached_res = jwt_handle.map(JwtJobHandle::wait);

        // Evaluate results in strict sequential order:
        // 1. TSA verification error
        let verified_secs = match tsa_res {
            Some(res) => Some(res?.gen_time_secs),
            None => None,
        };
        // 2. binding_signature parse or verify error
        binding_res?;
        // 3. JWT parse or verify error (with online HTTPS JWKS refresh on
        //    UnknownKid running on the calling thread only after TSA and binding pass)
        let jwt = match jwt_state {
            JwtParallelState::Dispatched(jwt_arc, snapshot) => {
                resolver.finish_jwt_verification(
                    jwt_arc.as_ref(),
                    Some(snapshot),
                    jwt_cached_res,
                )?;
                Arc::try_unwrap(jwt_arc).unwrap_or_else(|a| (*a).clone())
            }
            JwtParallelState::NotDispatched(jwt_res) => {
                let jwt = (*jwt_res)?;
                resolver.verify_jwt(&jwt)?;
                jwt
            }
        };
        (verified_secs, jwt)
    };

    let expected_aud = format!("{OIDC_AUDIENCE_PREFIX}{}", hex::encode(key_id.as_bytes()));
    let key_bound = jwt.audiences.iter().any(|a| a == &expected_aud)
        || jwt.nonce.as_deref() == Some(expected_aud.as_str());
    if !key_bound {
        return Err(ToolError::OidcVerification(format!(
            "OIDC JWT audience or nonce does not bind ephemeral key {}",
            hex::encode(key_id.as_bytes())
        )));
    }
    if jwt.issuer.trim_end_matches('/') != expected_issuer.trim_end_matches('/') {
        return Err(ToolError::OidcVerification(format!(
            "OIDC issuer mismatch: expected '{expected_issuer}', got '{}'",
            jwt.issuer
        )));
    }
    if let Some(want_repo) = expected_repo {
        match jwt.repository.as_deref() {
            Some(have) if have == want_repo => {}
            Some(have) => {
                return Err(ToolError::OidcVerification(format!(
                    "OIDC repository mismatch: expected '{want_repo}', got '{have}'"
                )));
            }
            None => {
                return Err(ToolError::OidcVerification(format!(
                    "OIDC token is missing repository claim (expected '{want_repo}')"
                )));
            }
        }
    }
    let not_before = jwt.nbf.or(jwt.iat);
    if let (Some(nbf), Some(exp)) = (not_before, jwt.exp)
        && exp < nbf
    {
        return Err(ToolError::OidcVerification(
            "OIDC token has exp earlier than nbf/iat".to_owned(),
        ));
    }

    Ok(VerifiedOidcAttestation {
        key_id,
        issuer: jwt.issuer,
        repository: jwt.repository,
        subject: jwt.subject,
        email: jwt.email,
        unverified_email_ignored: jwt.unverified_email_ignored,
        workflow: jwt.workflow,
        sha: jwt.sha,
        git_ref: jwt.git_ref,
        not_before_secs: not_before,
        expires_at_secs: jwt.exp,
        has_timestamp_token: rfc3161_b64.is_some(),
        verified_timestamp_secs,
    })
}
