//! Signed HMAC-SHA256 customer portal bearer session tokens.

use std::borrow::Cow;
use std::fmt;

use aws_lc_rs::{constant_time, hmac};
use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{parse_tenant_id_hex, validate_email, BillingError};

const PORTAL_TOKEN_CLAIM_FIELDS: &[&str] =
    &["email", "tenant_id_hex", "exp_secs", "session_version"];

#[derive(Debug, Clone, PartialEq, Eq)]
struct PortalTokenClaims {
    email: String,
    tenant_id_hex: String,
    exp_secs: u64,
    session_version: u64,
}

impl Serialize for PortalTokenClaims {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("PortalTokenClaims", 4)?;
        state.serialize_field("email", &self.email)?;
        state.serialize_field("tenant_id_hex", &self.tenant_id_hex)?;
        state.serialize_field("exp_secs", &self.exp_secs)?;
        state.serialize_field("session_version", &self.session_version)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for PortalTokenClaims {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ClaimsVisitor;

        impl<'de> Visitor<'de> for ClaimsVisitor {
            type Value = PortalTokenClaims;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a portal token claims JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut email: Option<String> = None;
                let mut tenant_id_hex: Option<String> = None;
                let mut exp_secs: Option<u64> = None;
                let mut session_version: Option<u64> = None;

                while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                    match key.as_ref() {
                        "email" => {
                            if email.is_some() {
                                return Err(de::Error::duplicate_field("email"));
                            }
                            email = Some(map.next_value()?);
                        }
                        "tenant_id_hex" => {
                            if tenant_id_hex.is_some() {
                                return Err(de::Error::duplicate_field("tenant_id_hex"));
                            }
                            tenant_id_hex = Some(map.next_value()?);
                        }
                        "exp_secs" => {
                            if exp_secs.is_some() {
                                return Err(de::Error::duplicate_field("exp_secs"));
                            }
                            exp_secs = Some(map.next_value()?);
                        }
                        "session_version" => {
                            if session_version.is_some() {
                                return Err(de::Error::duplicate_field("session_version"));
                            }
                            session_version = Some(map.next_value()?);
                        }
                        unknown => {
                            return Err(de::Error::unknown_field(
                                unknown,
                                PORTAL_TOKEN_CLAIM_FIELDS,
                            ));
                        }
                    }
                }

                let email = email.ok_or_else(|| de::Error::missing_field("email"))?;
                let tenant_id_hex =
                    tenant_id_hex.ok_or_else(|| de::Error::missing_field("tenant_id_hex"))?;
                let exp_secs = exp_secs.ok_or_else(|| de::Error::missing_field("exp_secs"))?;
                let session_version =
                    session_version.ok_or_else(|| de::Error::missing_field("session_version"))?;

                Ok(PortalTokenClaims {
                    email,
                    tenant_id_hex,
                    exp_secs,
                    session_version,
                })
            }
        }

        deserializer.deserialize_map(ClaimsVisitor)
    }
}

/// Computes a domain-separated keyed HMAC-SHA256 digest for a portal challenge code.
pub(super) fn compute_challenge_mac(
    secret: &str,
    tenant_id_hex: &str,
    email: &str,
    normalized_code: &str,
) -> Vec<u8> {
    compute_scoped_challenge_mac(
        secret,
        b"pqvcs/portal-challenge/v1|",
        tenant_id_hex,
        email,
        normalized_code,
    )
}

/// Computes a domain-separated keyed HMAC-SHA256 digest for a Pilot work-email challenge code.
pub(super) fn compute_pilot_challenge_mac(
    secret: &str,
    tenant_id_hex: &str,
    email: &str,
    normalized_code: &str,
) -> Vec<u8> {
    compute_scoped_challenge_mac(
        secret,
        b"pqvcs/pilot-challenge/v1|",
        tenant_id_hex,
        email,
        normalized_code,
    )
}

fn compute_scoped_challenge_mac(
    secret: &str,
    domain: &[u8],
    tenant_id_hex: &str,
    email: &str,
    normalized_code: &str,
) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(domain);
    ctx.update(tenant_id_hex.as_bytes());
    ctx.update(b"|");
    ctx.update(email.as_bytes());
    ctx.update(b"|");
    ctx.update(normalized_code.as_bytes());
    ctx.sign().as_ref().to_vec()
}

/// Signs a stateless HMAC-SHA256 portal bearer token bound to
/// `(email, tenant, exp_secs, session_version)`.
pub(super) fn sign_portal_token(
    secret: &str,
    email: &str,
    tenant_id_hex: &str,
    exp_secs: u64,
    session_version: u64,
) -> String {
    let claims = PortalTokenClaims {
        email: email.to_owned(),
        tenant_id_hex: tenant_id_hex.to_owned(),
        exp_secs,
        session_version,
    };
    let payload_bytes =
        serde_json::to_vec(&claims).expect("PortalTokenClaims JSON serialization is infallible");
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let sig = hmac::sign(&key, &payload_bytes);
    format!(
        "{}.{}",
        hex::encode(&payload_bytes),
        hex::encode(sig.as_ref())
    )
}

/// Verifies a portal bearer token and returns `(email, tenant_id_hex, session_version)`.
pub(super) fn verify_portal_token(
    secret: &str,
    token: &str,
    now_secs: u64,
) -> Result<(String, String, u64), BillingError> {
    let trimmed = token
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| token.trim().strip_prefix("bearer "))
        .unwrap_or(token.trim())
        .trim();
    let Some((payload_hex, sig_hex)) = trimmed.split_once('.') else {
        return Err(BillingError::Unauthorized(
            "malformed portal session token".to_owned(),
        ));
    };
    let payload_bytes = hex::decode(payload_hex)
        .map_err(|_| BillingError::Unauthorized("invalid portal token payload".to_owned()))?;
    let sig_bytes = hex::decode(sig_hex)
        .map_err(|_| BillingError::Unauthorized("invalid portal token signature".to_owned()))?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let expected = hmac::sign(&key, &payload_bytes);
    if constant_time::verify_slices_are_equal(&sig_bytes, expected.as_ref()).is_err() {
        return Err(BillingError::Unauthorized(
            "portal session token signature invalid".to_owned(),
        ));
    }
    let claims: PortalTokenClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|_| BillingError::Unauthorized("invalid portal token claims".to_owned()))?;
    if now_secs > claims.exp_secs {
        return Err(BillingError::Unauthorized(
            "portal session token has expired".to_owned(),
        ));
    }
    let email = validate_email(&claims.email, false)
        .map_err(|_| BillingError::Unauthorized("invalid portal token email".to_owned()))?;
    if email != claims.email {
        return Err(BillingError::Unauthorized(
            "invalid portal token email".to_owned(),
        ));
    }
    let (_, tenant_id_hex) = parse_tenant_id_hex(&claims.tenant_id_hex)
        .map_err(|_| BillingError::Unauthorized("invalid portal token tenant".to_owned()))?;
    if tenant_id_hex != claims.tenant_id_hex {
        return Err(BillingError::Unauthorized(
            "invalid portal token tenant".to_owned(),
        ));
    }
    Ok((email, tenant_id_hex, claims.session_version))
}
