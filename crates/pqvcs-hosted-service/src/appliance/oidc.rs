//! OIDC JWT verification (ES256/RS256 via `aws-lc-rs`), group-to-`HostedGrant`
//! RBAC mapping, and TLS 1.3 HTTPS token-exchange server for `ord hosted login`.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair as _, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED,
    ECDSA_P256_SHA256_FIXED_SIGNING, RSA_PKCS1_2048_8192_SHA256,
};
use pqvcs_wire::hosted_enrollment::HostedGrant;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};

use super::iam::exchange_oidc_token;

const MAX_HTTP_REQUEST_BYTES: usize = 65_536;
const DEFAULT_GROUPS_CLAIM: &str = "groups";

/// JSON Web Key entry (supports EC P-256 `ES256` and RSA `RS256`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwkKey {
    /// Optional JWK key identifier (`kid`).
    pub kid: Option<String>,
    /// Key type (`"EC"` or `"RSA"`).
    pub kty: String,
    /// Optional JWA algorithm hint (`"ES256"` or `"RS256"`).
    pub alg: Option<String>,
    /// EC curve name (`"P-256"`).
    pub crv: Option<String>,
    /// EC x-coordinate (base64url).
    pub x: Option<String>,
    /// EC y-coordinate (base64url).
    pub y: Option<String>,
    /// RSA modulus (base64url).
    pub n: Option<String>,
    /// RSA public exponent (base64url).
    pub e: Option<String>,
}

impl JwkKey {
    /// Serializes this JWK into a JSON object.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("kty".to_owned(), Value::String(self.kty.clone()));
        if let Some(kid) = &self.kid {
            map.insert("kid".to_owned(), Value::String(kid.clone()));
        }
        if let Some(alg) = &self.alg {
            map.insert("alg".to_owned(), Value::String(alg.clone()));
        }
        if let Some(crv) = &self.crv {
            map.insert("crv".to_owned(), Value::String(crv.clone()));
        }
        if let Some(x) = &self.x {
            map.insert("x".to_owned(), Value::String(x.clone()));
        }
        if let Some(y) = &self.y {
            map.insert("y".to_owned(), Value::String(y.clone()));
        }
        if let Some(n) = &self.n {
            map.insert("n".to_owned(), Value::String(n.clone()));
        }
        if let Some(e) = &self.e {
            map.insert("e".to_owned(), Value::String(e.clone()));
        }
        Value::Object(map)
    }

    /// Parses a JWK from a JSON object.
    pub fn from_json(val: &Value) -> Result<Self, String> {
        let obj = val
            .as_object()
            .ok_or_else(|| "JWK entry must be a JSON object".to_owned())?;
        let kty = obj
            .get("kty")
            .and_then(Value::as_str)
            .ok_or_else(|| "JWK missing kty".to_owned())?
            .to_owned();
        let opt_str = |k: &str| obj.get(k).and_then(Value::as_str).map(ToOwned::to_owned);
        Ok(Self {
            kid: opt_str("kid"),
            kty,
            alg: opt_str("alg"),
            crv: opt_str("crv"),
            x: opt_str("x"),
            y: opt_str("y"),
            n: opt_str("n"),
            e: opt_str("e"),
        })
    }
}

/// Maps an OIDC group name to a set of `HostedGrant` roles and optional
/// repository ID restrictions (empty = all registered repositories).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcGroupBinding {
    /// OIDC group claim value (e.g. `"engineering"` or `"security-admins"`).
    pub group: String,
    /// Granted `HostedGrant` names (e.g. `["enrolled-reader", "evidence-writer"]`).
    pub grants: Vec<String>,
    /// Optional list of 32-char hex repository IDs this binding applies to.
    /// When empty, applies to all repositories registered in the appliance.
    pub repository_ids: Vec<String>,
}

impl OidcGroupBinding {
    /// Serializes this group binding to JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "group": self.group,
            "grants": self.grants,
            "repository_ids": self.repository_ids,
        })
    }

    /// Parses a group binding from JSON.
    pub fn from_json(val: &Value) -> Result<Self, String> {
        let obj = val
            .as_object()
            .ok_or_else(|| "OIDC group binding must be a JSON object".to_owned())?;
        let group = obj
            .get("group")
            .and_then(Value::as_str)
            .ok_or_else(|| "OIDC group binding missing group".to_owned())?
            .to_owned();
        let grants = obj
            .get("grants")
            .and_then(Value::as_array)
            .ok_or_else(|| "OIDC group binding missing grants array".to_owned())?
            .iter()
            .map(|v| {
                v.as_str()
                    .map(ToOwned::to_owned)
                    .ok_or_else(|| "OIDC grant entry must be a string".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let repository_ids = match obj.get("repository_ids") {
            Some(Value::Array(arr)) => arr
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(ToOwned::to_owned)
                        .ok_or_else(|| "OIDC repository_ids entry must be a string".to_owned())
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => Vec::new(),
        };
        Ok(Self {
            group,
            grants,
            repository_ids,
        })
    }
}

/// Appliance OIDC identity provider and RBAC configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcConfig {
    /// Expected OIDC `iss` claim (e.g. `"https://idp.example.com"`).
    pub issuer: String,
    /// Expected OIDC `aud` claim (e.g. `"ordinality-appliance"`).
    pub audience: String,
    /// JWT claim name holding group memberships (defaults to `"groups"`).
    pub groups_claim: String,
    /// Lifetime in seconds for minted short-lived per-user mTLS client certificates.
    pub cert_ttl_secs: u64,
    /// Pinned public JWKs used to verify OIDC ID tokens offline (no unpinned runtime fetches).
    pub jwks: Vec<JwkKey>,
    /// OIDC group-to-`HostedGrant` RBAC mappings.
    pub group_bindings: Vec<OidcGroupBinding>,
}

impl OidcConfig {
    /// Validates the OIDC configuration fail-closed.
    pub fn validate(&self) -> Result<(), String> {
        if self.issuer.trim().is_empty() {
            return Err("OIDC issuer must not be empty".to_owned());
        }
        if self.audience.trim().is_empty() {
            return Err("OIDC audience must not be empty".to_owned());
        }
        if self.cert_ttl_secs == 0 || self.cert_ttl_secs > 7 * 24 * 60 * 60 {
            return Err("OIDC cert_ttl_secs must be between 1 and 604800 seconds".to_owned());
        }
        if self.jwks.is_empty() {
            return Err("OIDC config requires at least one JWK public key".to_owned());
        }
        if self.group_bindings.is_empty() {
            return Err("OIDC config requires at least one group_bindings mapping".to_owned());
        }
        for binding in &self.group_bindings {
            if binding.group.trim().is_empty() {
                return Err("OIDC group binding name must not be empty".to_owned());
            }
            if binding.grants.is_empty() {
                return Err(format!(
                    "OIDC group binding `{}` must grant at least one role",
                    binding.group
                ));
            }
            for grant_name in &binding.grants {
                parse_hosted_grant(grant_name)?;
            }
        }
        Ok(())
    }

    /// Serializes this OIDC configuration to JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "issuer": self.issuer,
            "audience": self.audience,
            "groups_claim": if self.groups_claim.is_empty() {
                DEFAULT_GROUPS_CLAIM
            } else {
                &self.groups_claim
            },
            "cert_ttl_secs": self.cert_ttl_secs,
            "jwks": self.jwks.iter().map(JwkKey::to_json).collect::<Vec<_>>(),
            "group_bindings": self
                .group_bindings
                .iter()
                .map(OidcGroupBinding::to_json)
                .collect::<Vec<_>>(),
        })
    }

    /// Parses an `OidcConfig` from JSON.
    pub fn from_json(val: &Value) -> Result<Self, String> {
        let obj = val
            .as_object()
            .ok_or_else(|| "OIDC config must be a JSON object".to_owned())?;
        let issuer = obj
            .get("issuer")
            .and_then(Value::as_str)
            .ok_or_else(|| "OIDC config missing issuer".to_owned())?
            .to_owned();
        let audience = obj
            .get("audience")
            .and_then(Value::as_str)
            .ok_or_else(|| "OIDC config missing audience".to_owned())?
            .to_owned();
        let groups_claim = obj
            .get("groups_claim")
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_GROUPS_CLAIM)
            .to_owned();
        let cert_ttl_secs = obj
            .get("cert_ttl_secs")
            .and_then(Value::as_u64)
            .unwrap_or(3600);
        let jwks = obj
            .get("jwks")
            .and_then(Value::as_array)
            .ok_or_else(|| "OIDC config missing jwks array".to_owned())?
            .iter()
            .map(JwkKey::from_json)
            .collect::<Result<Vec<_>, _>>()?;
        let group_bindings = obj
            .get("group_bindings")
            .and_then(Value::as_array)
            .ok_or_else(|| "OIDC config missing group_bindings array".to_owned())?
            .iter()
            .map(OidcGroupBinding::from_json)
            .collect::<Result<Vec<_>, _>>()?;
        let cfg = Self {
            issuer,
            audience,
            groups_claim,
            cert_ttl_secs,
            jwks,
            group_bindings,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

/// Verified claims extracted from an OIDC ID token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOidcClaims {
    /// Verified `iss` claim.
    pub issuer: String,
    /// Verified `sub` claim (principal subject).
    pub subject: String,
    /// Optional `email` claim.
    pub email: Option<String>,
    /// Verified group memberships from `groups_claim`.
    pub groups: Vec<String>,
    /// Optional `iat` claim (Unix seconds).
    pub issued_at_secs: Option<u64>,
    /// Verified `exp` claim (Unix seconds).
    pub expires_at_secs: u64,
}

/// Parses a kebab-case grant name into a [`HostedGrant`].
pub fn parse_hosted_grant(name: &str) -> Result<HostedGrant, String> {
    match name.trim().to_ascii_lowercase().as_str() {
        "enrolled-reader" | "reader" => Ok(HostedGrant::EnrolledReader),
        "policy-publisher" => Ok(HostedGrant::PolicyPublisher),
        "witness-submitter" => Ok(HostedGrant::WitnessSubmitter),
        "evidence-writer" => Ok(HostedGrant::EvidenceWriter),
        "evidence-reader" => Ok(HostedGrant::EvidenceReader),
        "exporter" => Ok(HostedGrant::Exporter),
        "reviewer" => Ok(HostedGrant::Reviewer),
        "retention-administrator" => Ok(HostedGrant::RetentionAdministrator),
        "audit-reader" => Ok(HostedGrant::AuditReader),
        other => Err(format!("unknown HostedGrant `{other}`")),
    }
}

/// Canonical kebab-case name for a [`HostedGrant`].
#[must_use]
pub fn hosted_grant_name(grant: HostedGrant) -> &'static str {
    match grant {
        HostedGrant::EnrolledReader => "enrolled-reader",
        HostedGrant::PolicyPublisher => "policy-publisher",
        HostedGrant::WitnessSubmitter => "witness-submitter",
        HostedGrant::EvidenceWriter => "evidence-writer",
        HostedGrant::EvidenceReader => "evidence-reader",
        HostedGrant::Exporter => "exporter",
        HostedGrant::Reviewer => "reviewer",
        HostedGrant::RetentionAdministrator => "retention-administrator",
        HostedGrant::AuditReader => "audit-reader",
    }
}

/// Resolves the union of `HostedGrant`s granted to a user's OIDC groups,
/// optionally scoped to a specific `requested_repo_id` (32-char hex).
pub fn resolve_grants_for_groups(
    config: &OidcConfig,
    groups: &[String],
    requested_repo_id: Option<&str>,
) -> Result<(BTreeSet<HostedGrant>, Vec<String>), String> {
    const NO_SCOPE_ERR: &str = "host-deny-scope: OIDC groups do not grant access to this scope";
    let mut grants = BTreeSet::new();
    let mut allowed_repos = BTreeSet::new();
    let mut unrestricted = false;

    if let Some(req_repo) = requested_repo_id {
        for binding in &config.group_bindings {
            if !groups.iter().any(|g| g == &binding.group) {
                continue;
            }
            let repo_matches = if binding.repository_ids.is_empty() {
                unrestricted = true;
                true
            } else {
                binding
                    .repository_ids
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(req_repo))
            };
            if repo_matches {
                for g in &binding.grants {
                    grants.insert(parse_hosted_grant(g)?);
                }
                for r in &binding.repository_ids {
                    allowed_repos.insert(r.to_ascii_lowercase());
                }
            }
        }
        if grants.is_empty() {
            return Err(NO_SCOPE_ERR.to_owned());
        }
    } else {
        let mut matched: Vec<(BTreeSet<String>, BTreeSet<HostedGrant>)> = Vec::new();
        for binding in &config.group_bindings {
            if !groups.iter().any(|g| g == &binding.group) {
                continue;
            }
            let mut binding_grants = BTreeSet::new();
            for g in &binding.grants {
                binding_grants.insert(parse_hosted_grant(g)?);
            }
            if binding_grants.is_empty() {
                continue;
            }
            let scope: BTreeSet<String> = binding
                .repository_ids
                .iter()
                .map(|r| r.to_ascii_lowercase())
                .collect();
            matched.push((scope, binding_grants));
        }
        let Some((first_scope, first_grants)) = matched.first() else {
            return Err(NO_SCOPE_ERR.to_owned());
        };
        let same_scope = matched.iter().all(|(scope, _)| scope == first_scope);
        let same_grants = matched.iter().all(|(_, g)| g == first_grants);
        if !same_scope && !same_grants {
            return Err(
                "host-deny-scope: OIDC groups span incompatible repository scopes; specify repository_id"
                    .to_owned(),
            );
        }
        for (scope, binding_grants) in matched {
            grants.extend(binding_grants);
            if scope.is_empty() {
                unrestricted = true;
            } else {
                allowed_repos.extend(scope);
            }
        }
    }

    let repo_list = if unrestricted {
        Vec::new()
    } else {
        allowed_repos.into_iter().collect()
    };
    Ok((grants, repo_list))
}

/// Verifies an OIDC JWT (`ES256` or `RS256`) against `config` at `now_secs`.
pub fn verify_oidc_jwt(
    token: &str,
    config: &OidcConfig,
    now_secs: u64,
) -> Result<VerifiedOidcClaims, String> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 {
        return Err("malformed JWT: expected 3 dot-separated segments".to_owned());
    }
    let header_bytes = base64url_decode(parts[0])?;
    let payload_bytes = base64url_decode(parts[1])?;
    let sig_bytes = base64url_decode(parts[2])?;

    let header: Value = serde_json::from_slice(&header_bytes)
        .map_err(|err| format!("invalid JWT header JSON: {err}"))?;
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| "JWT header missing alg".to_owned())?;
    let kid = header.get("kid").and_then(Value::as_str);
    if !matches!(alg, "ES256" | "RS256") {
        return Err(format!("unsupported JWT signature algorithm `{alg}`"));
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let mut verified = false;
    for jwk in &config.jwks {
        if let Some(req_kid) = kid
            && let Some(key_kid) = jwk.kid.as_deref()
            && key_kid != req_kid
        {
            continue;
        }
        if verify_jws_with_jwk(alg, jwk, signing_input.as_bytes(), &sig_bytes) {
            verified = true;
            break;
        }
    }
    if !verified {
        return Err("JWT signature verification failed against configured JWKs".to_owned());
    }

    let claims: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|err| format!("invalid JWT payload JSON: {err}"))?;
    let obj = claims
        .as_object()
        .ok_or_else(|| "JWT payload must be a JSON object".to_owned())?;

    let issuer = obj
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| "JWT missing iss claim".to_owned())?;
    if issuer != config.issuer {
        return Err(format!(
            "JWT issuer `{issuer}` does not match configured issuer `{}`",
            config.issuer
        ));
    }

    let aud_matches = match obj.get("aud") {
        Some(Value::String(s)) => s == &config.audience,
        Some(Value::Array(arr)) => arr
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s == config.audience)),
        _ => false,
    };
    if !aud_matches {
        return Err("JWT aud claim does not match configured audience".to_owned());
    }

    let subject = obj
        .get("sub")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "JWT missing non-empty sub claim".to_owned())?
        .to_owned();

    let exp = obj
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or_else(|| "JWT missing numeric exp claim".to_owned())?;
    if exp <= now_secs {
        return Err("JWT has expired".to_owned());
    }
    if let Some(nbf) = obj.get("nbf").and_then(Value::as_u64)
        && nbf > now_secs
    {
        return Err("JWT is not yet valid (nbf in future)".to_owned());
    }

    let groups_claim = if config.groups_claim.is_empty() {
        DEFAULT_GROUPS_CLAIM
    } else {
        &config.groups_claim
    };
    let groups = match obj.get(groups_claim) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(ToOwned::to_owned)
            .collect(),
        Some(Value::String(single)) => vec![single.clone()],
        _ => Vec::new(),
    };
    let email = obj
        .get("email")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let issued_at_secs = obj.get("iat").and_then(Value::as_u64);

    Ok(VerifiedOidcClaims {
        issuer: issuer.to_owned(),
        subject,
        email,
        groups,
        issued_at_secs,
        expires_at_secs: exp,
    })
}

fn verify_jws_with_jwk(alg: &str, jwk: &JwkKey, msg: &[u8], sig: &[u8]) -> bool {
    match (alg, jwk.kty.as_str()) {
        ("ES256", "EC") => {
            if jwk.crv.as_deref() != Some("P-256") {
                return false;
            }
            let (Some(x_b64), Some(y_b64)) = (jwk.x.as_deref(), jwk.y.as_deref()) else {
                return false;
            };
            let (Ok(x), Ok(y)) = (base64url_decode(x_b64), base64url_decode(y_b64)) else {
                return false;
            };
            if x.len() != 32 || y.len() != 32 {
                return false;
            }
            let mut point = Vec::with_capacity(65);
            point.push(0x04);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .verify(msg, sig)
                .is_ok()
        }
        ("RS256", "RSA") => {
            let (Some(n_b64), Some(e_b64)) = (jwk.n.as_deref(), jwk.e.as_deref()) else {
                return false;
            };
            let (Ok(n), Ok(e)) = (base64url_decode(n_b64), base64url_decode(e_b64)) else {
                return false;
            };
            let der = encode_rsa_public_key_der(&n, &e);
            UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, der)
                .verify(msg, sig)
                .is_ok()
        }
        _ => false,
    }
}

fn encode_rsa_public_key_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut seq_body = Vec::new();
    encode_der_integer(&mut seq_body, n);
    encode_der_integer(&mut seq_body, e);
    let mut out = vec![0x30];
    encode_der_len(&mut out, seq_body.len());
    out.extend_from_slice(&seq_body);
    out
}

fn encode_der_integer(out: &mut Vec<u8>, bytes: &[u8]) {
    let stripped = bytes
        .iter()
        .position(|b| *b != 0)
        .map_or(&bytes[bytes.len().saturating_sub(1)..], |i| &bytes[i..]);
    let needs_pad = stripped.first().is_some_and(|b| b & 0x80 != 0);
    out.push(0x02);
    encode_der_len(out, stripped.len() + usize::from(needs_pad));
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(stripped);
}

fn encode_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
}

/// Signs an `ES256` JWT using an ECDSA P-256 PKCS#8 DER private key and returns
/// `(jwt_compact_string, public_jwk)`. Useful for integration tests and local OIDC fixtures.
pub fn sign_es256_jwt(
    pkcs8_der: &[u8],
    kid: &str,
    claims: &Value,
) -> Result<(String, JwkKey), String> {
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_der)
        .map_err(|_| "invalid ECDSA P-256 PKCS#8 key for ES256 JWT".to_owned())?;
    let pub_bytes = key_pair.public_key().as_ref();
    if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
        return Err("unexpected P-256 uncompressed public key format".to_owned());
    }
    let jwk = JwkKey {
        kid: Some(kid.to_owned()),
        kty: "EC".to_owned(),
        alg: Some("ES256".to_owned()),
        crv: Some("P-256".to_owned()),
        x: Some(base64url_encode(&pub_bytes[1..33])),
        y: Some(base64url_encode(&pub_bytes[33..65])),
        n: None,
        e: None,
    };
    let header_json = json!({
        "alg": "ES256",
        "typ": "JWT",
        "kid": kid,
    });
    let header_b64 = base64url_encode(
        &serde_json::to_vec(&header_json).map_err(|err| format!("encode JWT header: {err}"))?,
    );
    let payload_b64 = base64url_encode(
        &serde_json::to_vec(claims).map_err(|err| format!("encode JWT claims: {err}"))?,
    );
    let signing_input = format!("{header_b64}.{payload_b64}");
    let rng = SystemRandom::new();
    let sig = key_pair
        .sign(&rng, signing_input.as_bytes())
        .map_err(|_| "ES256 JWT signing failed".to_owned())?;
    let sig_b64 = base64url_encode(sig.as_ref());
    Ok((format!("{signing_input}.{sig_b64}"), jwk))
}

/// Generates a fresh ECDSA P-256 PKCS#8 DER private key suitable for [`sign_es256_jwt`].
pub fn generate_es256_signing_key() -> Result<Vec<u8>, String> {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| "failed to generate ES256 signing key".to_owned())?;
    Ok(doc.as_ref().to_vec())
}

/// Encodes bytes using unpadded URL-safe Base64 (RFC 4648 Section 5).
#[must_use]
pub fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
    }
    out
}

/// Decodes URL-safe Base64 (RFC 4648 Section 5, with or without `=` padding).
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim_end_matches('=');
    let mut buf = Vec::with_capacity((trimmed.len() * 3) / 4);
    let mut val = 0u32;
    let mut bits = 0u8;
    for b in trimmed.bytes() {
        let digit = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return Err(format!("invalid base64url byte 0x{b:02x}")),
        };
        val = (val << 6) | u32::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            buf.push((val >> bits) as u8);
            val &= (1u32 << bits) - 1;
        }
    }
    Ok(buf)
}

/// TLS 1.3 HTTPS server exposing `/v1/oidc/exchange`, `/healthz`, and `/readyz`
/// for `ord hosted login`.
pub struct OidcExchangeServer {
    appliance_dir: PathBuf,
    listener: TcpListener,
    tls_config: Arc<ServerConfig>,
}

/// Handle to a running background [`OidcExchangeServer`].
pub struct OidcExchangeServerHandle {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl OidcExchangeServerHandle {
    /// Bound socket address of the OIDC HTTPS server.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Signals the background server to shut down and joins its thread.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for OidcExchangeServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100));
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl OidcExchangeServer {
    /// Binds a TLS 1.3 OIDC token-exchange HTTPS server using the appliance's
    /// `tls/service.der` and `tls/service.key.der`.
    pub fn bind(appliance_dir: PathBuf, bind_addr: SocketAddr) -> Result<Self, String> {
        let cert_der = std::fs::read(appliance_dir.join("tls").join("service.der"))
            .map_err(|err| format!("read tls/service.der: {err}"))?;
        let key_der = std::fs::read(appliance_dir.join("tls").join("service.key.der"))
            .map_err(|err| format!("read tls/service.key.der: {err}"))?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls_config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| format!("configure TLS 1.3 for OIDC server: {err}"))?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
            )
            .map_err(|err| format!("load OIDC server certificate: {err}"))?;
        let listener = TcpListener::bind(bind_addr)
            .map_err(|err| format!("bind OIDC server on {bind_addr}: {err}"))?;
        Ok(Self {
            appliance_dir,
            listener,
            tls_config: Arc::new(tls_config),
        })
    }

    /// Returns the local bound socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, String> {
        self.listener
            .local_addr()
            .map_err(|err| format!("local_addr: {err}"))
    }

    /// Spawns the server loop in a background thread.
    pub fn spawn(self) -> Result<OidcExchangeServerHandle, String> {
        let addr = self.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::spawn(move || {
            self.serve_loop(&stop_flag);
        });
        Ok(OidcExchangeServerHandle {
            addr,
            stop,
            join: Some(join),
        })
    }

    /// Runs the blocking accept loop until `stop` becomes `true`.
    pub fn serve_loop(self, stop: &AtomicBool) {
        let _ = self.listener.set_nonblocking(false);
        for incoming in self.listener.incoming() {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = incoming else {
                continue;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
            let Ok(conn) = ServerConnection::new(Arc::clone(&self.tls_config)) else {
                continue;
            };
            let mut tls = StreamOwned::new(conn, stream);
            let _ = handle_http_connection(&mut tls, &self.appliance_dir);
        }
    }
}

fn handle_http_connection<S: Read + Write>(
    stream: &mut S,
    appliance_dir: &std::path::Path,
) -> Result<(), String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_length = 0usize;

    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|err| format!("read OIDC request: {err}"))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_HTTP_REQUEST_BYTES {
            write_http_json(
                stream,
                413,
                "Payload Too Large",
                &json!({"error": "request too large"}),
            )?;
            return Ok(());
        }
        if header_end.is_none()
            && let Some(pos) = find_header_end(&buf)
        {
            header_end = Some(pos);
            let head_str = std::str::from_utf8(&buf[..pos]).unwrap_or("");
            for line in head_str.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                    && let Ok(len) = v.trim().parse::<usize>()
                {
                    content_length = len;
                }
            }
        }
        if let Some(pos) = header_end
            && buf.len() >= pos + 4 + content_length
        {
            break;
        }
    }

    let Some(pos) = header_end else {
        write_http_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "malformed HTTP request"}),
        )?;
        return Ok(());
    };
    let head_str = std::str::from_utf8(&buf[..pos]).unwrap_or("");
    let request_line = head_str.lines().next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let body = &buf[pos + 4..buf.len().min(pos + 4 + content_length)];

    match (method, path) {
        ("GET", "/healthz") => write_http_json(stream, 200, "OK", &json!({"status": "ok"})),
        ("GET", "/readyz") => write_http_json(stream, 200, "OK", &json!({"status": "ready"})),
        ("POST", "/v1/oidc/exchange") => {
            let parsed: Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(err) => {
                    return write_http_json(
                        stream,
                        400,
                        "Bad Request",
                        &json!({"error": format!("invalid JSON body: {err}")}),
                    );
                }
            };
            let Some(id_token) = parsed.get("id_token").and_then(Value::as_str) else {
                return write_http_json(
                    stream,
                    400,
                    "Bad Request",
                    &json!({"error": "missing id_token"}),
                );
            };
            let repo_id = parsed
                .get("repository_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            match exchange_oidc_token(appliance_dir, id_token, repo_id, now_ms) {
                Ok(result) => write_http_json(
                    stream,
                    200,
                    "OK",
                    &json!({
                        "schema": "pqvcs/oidc-exchange-response/v1",
                        "identity": result.peer_identity,
                        "subject": result.subject,
                        "expires_at_ms": result.expires_at_ms,
                        "leaf_digest_hex": result.leaf_digest_hex,
                        "grants": result.grants,
                        "repository_ids": result.repository_ids,
                        "credentials_conf": result.credentials_conf,
                    }),
                ),
                Err(err) => {
                    let (code, reason) = if err.contains("host-deny-scope") {
                        (403, "Forbidden")
                    } else {
                        (401, "Unauthorized")
                    };
                    write_http_json(stream, code, reason, &json!({"error": err}))
                }
            }
        }
        _ => write_http_json(stream, 404, "Not Found", &json!({"error": "not found"})),
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn write_http_json<S: Write>(
    stream: &mut S,
    status: u16,
    reason: &str,
    body: &Value,
) -> Result<(), String> {
    let payload = serde_json::to_vec(body).map_err(|err| format!("encode JSON: {err}"))?;
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        payload.len()
    );
    stream
        .write_all(resp.as_bytes())
        .and_then(|()| stream.write_all(&payload))
        .and_then(|()| stream.flush())
        .map_err(|err| format!("write OIDC response: {err}"))
}
