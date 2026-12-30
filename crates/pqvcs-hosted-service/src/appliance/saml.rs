//! Native SAML 2.0 Service Provider (SP) configuration, metadata rendering,
//! SP-initiated AuthnRequest generation, assertion verification, and bounded
//! assertion-ID replay protection.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock};

use aws_lc_rs::digest::{digest, SHA256};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::{json, Value};

use super::http_safety::{validate_saml_entity_id, validate_saml_http_url};
use super::oidc::{parse_hosted_grant, OidcGroupBinding};
use super::random_bytes;
use super::saml_xml::{
    base64_decode_standard, base64_encode_standard, canonicalize_element,
    extract_x509_spki_key_bytes, parse_xml_strict, verify_saml_xml_signature, XmlElement, DS_NS,
};

const DEFAULT_SAML_GROUPS_ATTR: &str = "groups";
const DEFAULT_SAML_EMAIL_ATTR: &str = "email";
const DEFAULT_SAML_CLOCK_SKEW_SECS: u64 = 60;
const SAML_STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const MAX_REPLAY_CACHE_ENTRIES: usize = 10_000;
const MAX_PENDING_AUTHN_REQUESTS: usize = 4_096;
const PENDING_AUTHN_REQUEST_TTL_SECS: u64 = 600;

/// Appliance SAML 2.0 Service Provider (SP) configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamlConfig {
    /// Service Provider EntityID URI (e.g. `https://appliance.example.com:8448/v1/saml/metadata`).
    pub sp_entity_id: String,
    /// Assertion Consumer Service URL (e.g. `https://appliance.example.com:8448/v1/saml/acs`).
    pub acs_url: String,
    /// Expected IdP EntityID (`<saml:Issuer>`).
    pub idp_entity_id: String,
    /// IdP Single Sign-On (HTTP-Redirect) URL for SP-initiated login.
    pub idp_sso_url: String,
    /// Pinned IdP X.509 signing certificate(s) in DER format.
    pub idp_signing_certs_der: Vec<Vec<u8>>,
    /// SAML Attribute name holding group memberships (defaults to `"groups"`).
    pub groups_attribute: String,
    /// SAML Attribute name holding email address (defaults to `"email"`).
    pub email_attribute: String,
    /// Lifetime in seconds for minted short-lived per-user mTLS client certificates.
    pub cert_ttl_secs: u64,
    /// Allowed clock skew in seconds for `NotBefore`/`NotOnOrAfter` checks (default `60`).
    pub clock_skew_secs: u64,
    /// Whether IdP-initiated assertions (no `InResponseTo`) are accepted.
    pub allow_idp_initiated: bool,
    /// Group-to-`HostedGrant` RBAC mappings (same structure as OIDC).
    pub group_bindings: Vec<OidcGroupBinding>,
}

impl SamlConfig {
    /// Validates the SAML 2.0 configuration fail-closed.
    pub fn validate(&self) -> Result<(), String> {
        validate_saml_entity_id("sp_entity_id", &self.sp_entity_id)?;
        validate_saml_http_url("acs_url", &self.acs_url)?;
        validate_saml_entity_id("idp_entity_id", &self.idp_entity_id)?;
        validate_saml_http_url("idp_sso_url", &self.idp_sso_url)?;
        if self.idp_signing_certs_der.is_empty() {
            return Err(
                "SAML config requires at least one IdP X.509 signing certificate".to_owned(),
            );
        }
        for cert in &self.idp_signing_certs_der {
            extract_x509_spki_key_bytes(cert)
                .map_err(|err| format!("invalid SAML IdP signing certificate DER: {err}"))?;
        }
        if self.cert_ttl_secs == 0 || self.cert_ttl_secs > 7 * 24 * 60 * 60 {
            return Err("SAML cert_ttl_secs must be between 1 and 604800 seconds".to_owned());
        }
        if self.clock_skew_secs > 600 {
            return Err("SAML clock_skew_secs must not exceed 600 seconds".to_owned());
        }
        if self.group_bindings.is_empty() {
            return Err("SAML config requires at least one group_bindings mapping".to_owned());
        }
        for binding in &self.group_bindings {
            if binding.group.trim().is_empty() {
                return Err("SAML group binding name must not be empty".to_owned());
            }
            if binding.grants.is_empty() {
                return Err(format!(
                    "SAML group binding `{}` must grant at least one role",
                    binding.group
                ));
            }
            for grant_name in &binding.grants {
                parse_hosted_grant(grant_name)?;
            }
        }
        Ok(())
    }

    /// Serializes this SAML configuration to JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let certs_b64: Vec<Value> = self
            .idp_signing_certs_der
            .iter()
            .map(|der| Value::String(base64_encode_standard(der)))
            .collect();
        json!({
            "sp_entity_id": self.sp_entity_id,
            "acs_url": self.acs_url,
            "idp_entity_id": self.idp_entity_id,
            "idp_sso_url": self.idp_sso_url,
            "idp_signing_certs_b64": certs_b64,
            "groups_attribute": if self.groups_attribute.is_empty() {
                DEFAULT_SAML_GROUPS_ATTR
            } else {
                &self.groups_attribute
            },
            "email_attribute": if self.email_attribute.is_empty() {
                DEFAULT_SAML_EMAIL_ATTR
            } else {
                &self.email_attribute
            },
            "cert_ttl_secs": self.cert_ttl_secs,
            "clock_skew_secs": self.clock_skew_secs,
            "allow_idp_initiated": self.allow_idp_initiated,
            "group_bindings": self
                .group_bindings
                .iter()
                .map(OidcGroupBinding::to_json)
                .collect::<Vec<_>>(),
        })
    }

    /// Parses a `SamlConfig` from JSON (accepting `idp_signing_certs_b64` or
    /// `idp_signing_certs_pem`).
    pub fn from_json(val: &Value) -> Result<Self, String> {
        let obj = val
            .as_object()
            .ok_or_else(|| "SAML config must be a JSON object".to_owned())?;
        let req_str = |k: &str| -> Result<String, String> {
            let raw = obj
                .get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("SAML config missing {k}"))?;
            if raw.chars().any(char::is_control) {
                return Err(format!("SAML {k} must not contain control characters"));
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(format!("SAML config missing {k}"));
            }
            Ok(trimmed.to_owned())
        };

        let mut certs_der = Vec::new();
        if let Some(arr) = obj.get("idp_signing_certs_b64").and_then(Value::as_array) {
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| "idp_signing_certs_b64 entries must be strings".to_owned())?;
                certs_der.push(parse_idp_cert_bytes(s.as_bytes())?);
            }
        }
        if let Some(arr) = obj.get("idp_signing_certs_pem").and_then(Value::as_array) {
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| "idp_signing_certs_pem entries must be strings".to_owned())?;
                certs_der.push(parse_idp_cert_bytes(s.as_bytes())?);
            }
        }

        let group_bindings = obj
            .get("group_bindings")
            .and_then(Value::as_array)
            .ok_or_else(|| "SAML config missing group_bindings array".to_owned())?
            .iter()
            .map(OidcGroupBinding::from_json)
            .collect::<Result<Vec<_>, _>>()?;

        let cfg = Self {
            sp_entity_id: req_str("sp_entity_id")?,
            acs_url: req_str("acs_url")?,
            idp_entity_id: req_str("idp_entity_id")?,
            idp_sso_url: req_str("idp_sso_url")?,
            idp_signing_certs_der: certs_der,
            groups_attribute: obj
                .get("groups_attribute")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_SAML_GROUPS_ATTR)
                .to_owned(),
            email_attribute: obj
                .get("email_attribute")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_SAML_EMAIL_ATTR)
                .to_owned(),
            cert_ttl_secs: obj
                .get("cert_ttl_secs")
                .and_then(Value::as_u64)
                .unwrap_or(3600),
            clock_skew_secs: obj
                .get("clock_skew_secs")
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_SAML_CLOCK_SKEW_SECS),
            allow_idp_initiated: obj
                .get("allow_idp_initiated")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            group_bindings,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

/// Parses an X.509 certificate from PEM (`-----BEGIN CERTIFICATE-----`),
/// raw DER, or base64-encoded DER.
pub(super) fn parse_idp_cert_bytes(raw: &[u8]) -> Result<Vec<u8>, String> {
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        if trimmed.contains("-----BEGIN CERTIFICATE-----") {
            let body: String = trimmed
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with("-----"))
                .collect();
            let der = base64_decode_standard(&body)?;
            extract_x509_spki_key_bytes(&der)?;
            return Ok(der);
        }
        if let Ok(der) = base64_decode_standard(trimmed)
            && extract_x509_spki_key_bytes(&der).is_ok()
        {
            return Ok(der);
        }
    }
    extract_x509_spki_key_bytes(raw)?;
    Ok(raw.to_vec())
}

/// Verified claims extracted from a signed SAML 2.0 Assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct VerifiedSamlClaims {
    pub(super) assertion_id: String,
    pub(super) subject: String,
    pub(super) email: Option<String>,
    pub(super) groups: Vec<String>,
    pub(super) not_on_or_after_secs: u64,
}

/// Renders RFC/OASIS SAML 2.0 SP XML metadata for `GET /v1/saml/metadata`.
#[must_use]
pub(super) fn render_sp_metadata_xml(config: &SamlConfig) -> String {
    let entity_id = xml_escape_attr(&config.sp_entity_id);
    let acs_url = xml_escape_attr(&config.acs_url);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"{entity_id}\">\n  \
           <md:SPSSODescriptor AuthnRequestsSigned=\"false\" WantAssertionsSigned=\"true\" protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">\n    \
             <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>\n    \
             <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>\n    \
             <md:AssertionConsumerService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"{acs_url}\" index=\"0\" isDefault=\"true\"/>\n  \
           </md:SPSSODescriptor>\n\
         </md:EntityDescriptor>\n"
    )
}

/// Builds a SAML 2.0 SP-initiated AuthnRequest redirect URL (HTTP-Redirect binding)
/// and registers the request ID in the bounded pending-request cache.
pub(super) fn build_sp_login_redirect(
    config: &SamlConfig,
    relay_state: Option<&str>,
    now_secs: u64,
) -> Result<(String, String), String> {
    validate_saml_http_url("idp_sso_url", &config.idp_sso_url)?;
    let req_id = format!("_ord{}", hex::encode(random_bytes::<16>()?));
    let issue_instant = format_unix_iso8601(now_secs);
    let authn_request_xml = format!(
        "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
         xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" \
         ID=\"{req_id}\" Version=\"2.0\" IssueInstant=\"{issue_instant}\" \
         Destination=\"{}\" AssertionConsumerServiceURL=\"{}\" \
         ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\">\
         <saml:Issuer>{}</saml:Issuer>\
         </samlp:AuthnRequest>",
        xml_escape_attr(&config.idp_sso_url),
        xml_escape_attr(&config.acs_url),
        xml_escape_attr(&config.sp_entity_id),
    );
    record_pending_authn_request(&req_id, now_secs)?;

    let deflated = deflate_raw_stored(authn_request_xml.as_bytes());
    let encoded = percent_encode_query(&base64_encode_standard(&deflated));
    let sep = if config.idp_sso_url.contains('?') {
        '&'
    } else {
        '?'
    };
    let mut location = format!("{}{sep}SAMLRequest={encoded}", config.idp_sso_url);
    if let Some(rs) = relay_state.filter(|s| !s.is_empty()) {
        location.push_str("&RelayState=");
        location.push_str(&percent_encode_query(rs));
    }
    Ok((req_id, location))
}

/// Verifies a Base64-encoded SAML 2.0 `SAMLResponse`, validates signature,
/// conditions, audience, recipient, `InResponseTo`, and enforces replay protection.
pub(super) fn verify_saml_response(
    saml_response_b64: &str,
    config: &SamlConfig,
    now_secs: u64,
) -> Result<VerifiedSamlClaims, String> {
    let xml_bytes = base64_decode_standard(saml_response_b64)
        .map_err(|err| format!("decode SAMLResponse base64: {err}"))?;
    let xml = std::str::from_utf8(&xml_bytes)
        .map_err(|_| "SAMLResponse XML is not valid UTF-8".to_owned())?;
    let root = parse_xml_strict(xml)?;

    // Verify cryptographic XML signature BEFORE trusting any claims.
    let verified_subtree = verify_saml_xml_signature(&root, &config.idp_signing_certs_der)?;
    let assertion = verified_subtree.assertion;

    // Verify SAML Status is Success (if present on Response).
    if let Some(status_code) = root
        .find_child_local("Status")
        .and_then(|s| s.find_child_local("StatusCode"))
        .and_then(|c| c.attr("Value"))
        && status_code != SAML_STATUS_SUCCESS
    {
        return Err(format!(
            "SAML Response status is not Success: `{status_code}`"
        ));
    }

    // Extract and validate Assertion ID.
    let assertion_id = assertion
        .attr("ID")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "SAML Assertion missing non-empty ID attribute".to_owned())?
        .to_owned();

    // Validate Issuer exclusively from the verified Assertion (or signed Response).
    let issuer = assertion
        .find_child_local("Issuer")
        .map(|el| el.text_content().trim().to_owned())
        .or_else(|| {
            if verified_subtree.response_signed {
                root.find_child_local("Issuer")
                    .map(|el| el.text_content().trim().to_owned())
            } else {
                None
            }
        })
        .ok_or_else(|| "SAML Assertion missing <Issuer>".to_owned())?;
    if issuer != config.idp_entity_id {
        return Err(format!(
            "SAML Issuer `{issuer}` does not match configured IdP `{}`",
            config.idp_entity_id
        ));
    }

    // Validate Conditions (NotBefore, NotOnOrAfter, AudienceRestriction).
    let conditions = assertion
        .find_child_local("Conditions")
        .ok_or_else(|| "SAML Assertion missing <Conditions>".to_owned())?;
    let skew = config.clock_skew_secs;
    if let Some(nb_str) = conditions.attr("NotBefore") {
        let nb = parse_iso8601_utc(nb_str)?;
        if now_secs.saturating_add(skew) < nb {
            return Err("SAML Assertion is not yet valid (NotBefore in future)".to_owned());
        }
    }
    let noa_str = conditions
        .attr("NotOnOrAfter")
        .ok_or_else(|| "SAML <Conditions> missing NotOnOrAfter".to_owned())?;
    let not_on_or_after_secs = parse_iso8601_utc(noa_str)?;
    if now_secs >= not_on_or_after_secs.saturating_add(skew) {
        return Err("SAML Assertion has expired (Conditions NotOnOrAfter)".to_owned());
    }

    let mut audience_ok = false;
    for ar in conditions.find_children_local("AudienceRestriction") {
        for aud in ar.find_children_local("Audience") {
            if aud.text_content().trim() == config.sp_entity_id {
                audience_ok = true;
            }
        }
    }
    if !audience_ok {
        return Err(format!(
            "SAML AudienceRestriction does not include configured SP `{}`",
            config.sp_entity_id
        ));
    }

    // Validate Subject, NameID, and SubjectConfirmationData (Recipient, NotOnOrAfter, InResponseTo).
    let subject_el = assertion
        .find_child_local("Subject")
        .ok_or_else(|| "SAML Assertion missing <Subject>".to_owned())?;
    let name_id = subject_el
        .find_child_local("NameID")
        .map(|el| el.text_content().trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "SAML <Subject> missing non-empty <NameID>".to_owned())?;

    let scd = subject_el
        .find_child_local("SubjectConfirmation")
        .and_then(|sc| sc.find_child_local("SubjectConfirmationData"))
        .ok_or_else(|| "SAML <Subject> missing <SubjectConfirmationData>".to_owned())?;
    let recipient = scd
        .attr("Recipient")
        .ok_or_else(|| "SAML <SubjectConfirmationData> missing Recipient".to_owned())?;
    if recipient != config.acs_url {
        return Err(format!(
            "SAML Recipient `{recipient}` does not match configured ACS URL `{}`",
            config.acs_url
        ));
    }
    if let Some(scd_noa) = scd.attr("NotOnOrAfter") {
        let scd_exp = parse_iso8601_utc(scd_noa)?;
        if now_secs >= scd_exp.saturating_add(skew) {
            return Err("SAML SubjectConfirmationData has expired".to_owned());
        }
    }

    let in_response_to = scd.attr("InResponseTo").or_else(|| {
        if verified_subtree.response_signed {
            root.attr("InResponseTo")
        } else {
            None
        }
    });
    match in_response_to {
        Some(req_id) => {
            if !consume_pending_authn_request(req_id, now_secs)? {
                return Err(format!(
                    "SAML InResponseTo `{req_id}` does not match an active SP AuthnRequest"
                ));
            }
        }
        None => {
            if !config.allow_idp_initiated {
                return Err(
                    "IdP-initiated SAML assertions are disabled (missing InResponseTo)".to_owned(),
                );
            }
        }
    }

    // Extract email & groups from <AttributeStatement>.
    let groups_attr_name = if config.groups_attribute.is_empty() {
        DEFAULT_SAML_GROUPS_ATTR
    } else {
        &config.groups_attribute
    };
    let email_attr_name = if config.email_attribute.is_empty() {
        DEFAULT_SAML_EMAIL_ATTR
    } else {
        &config.email_attribute
    };
    let (mut email, groups) = extract_saml_attributes(assertion, email_attr_name, groups_attr_name);
    if email.is_none() && name_id.contains('@') {
        email = Some(name_id.clone());
    }

    // Enforce bounded assertion-ID replay cache AFTER all other checks pass.
    record_assertion_id_or_reject(
        &assertion_id,
        not_on_or_after_secs.saturating_add(skew),
        now_secs,
    )?;

    Ok(VerifiedSamlClaims {
        assertion_id,
        subject: name_id,
        email,
        groups,
        not_on_or_after_secs,
    })
}

fn extract_saml_attributes(
    assertion: &XmlElement,
    email_attr_name: &str,
    groups_attr_name: &str,
) -> (Option<String>, Vec<String>) {
    let mut email: Option<String> = None;
    let mut groups: Vec<String> = Vec::new();
    for stmt in assertion.find_children_local("AttributeStatement") {
        for attr in stmt.find_children_local("Attribute") {
            let name = attr.attr_local("Name").unwrap_or("");
            let friendly = attr.attr_local("FriendlyName").unwrap_or("");
            let values: Vec<String> = attr
                .find_children_local("AttributeValue")
                .map(|v| v.text_content().trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
            if name.eq_ignore_ascii_case(groups_attr_name)
                || friendly.eq_ignore_ascii_case(groups_attr_name)
                || name == "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"
            {
                groups.extend(values);
            } else if email.is_none()
                && (name.eq_ignore_ascii_case(email_attr_name)
                    || friendly.eq_ignore_ascii_case(email_attr_name)
                    || name == "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress")
                && let Some(first) = values.into_iter().next()
            {
                email = Some(first);
            }
        }
    }
    (email, groups)
}

fn replay_cache() -> &'static Mutex<BTreeMap<String, u64>> {
    static CACHE: OnceLock<Mutex<BTreeMap<String, u64>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn record_assertion_id_or_reject(
    assertion_id: &str,
    expires_at_secs: u64,
    now_secs: u64,
) -> Result<(), String> {
    let mut guard = replay_cache()
        .lock()
        .map_err(|_| "SAML replay cache poisoned".to_owned())?;
    guard.retain(|_, exp| *exp > now_secs);
    if guard.contains_key(assertion_id) {
        return Err(format!(
            "SAML assertion replay detected for `{assertion_id}`"
        ));
    }
    if guard.len() >= MAX_REPLAY_CACHE_ENTRIES
        && let Some(oldest_key) = guard
            .iter()
            .min_by_key(|(_, exp)| **exp)
            .map(|(k, _)| k.clone())
    {
        guard.remove(&oldest_key);
    }
    guard.insert(assertion_id.to_owned(), expires_at_secs);
    Ok(())
}

fn pending_authn_requests() -> &'static Mutex<BTreeMap<String, u64>> {
    static PENDING: OnceLock<Mutex<BTreeMap<String, u64>>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn record_pending_authn_request(req_id: &str, now_secs: u64) -> Result<(), String> {
    let mut guard = pending_authn_requests()
        .lock()
        .map_err(|_| "SAML pending request cache poisoned".to_owned())?;
    guard.retain(|_, exp| *exp > now_secs);
    if guard.len() >= MAX_PENDING_AUTHN_REQUESTS
        && let Some(oldest_key) = guard
            .iter()
            .min_by_key(|(_, exp)| **exp)
            .map(|(k, _)| k.clone())
    {
        guard.remove(&oldest_key);
    }
    guard.insert(
        req_id.to_owned(),
        now_secs.saturating_add(PENDING_AUTHN_REQUEST_TTL_SECS),
    );
    Ok(())
}

fn consume_pending_authn_request(req_id: &str, now_secs: u64) -> Result<bool, String> {
    let mut guard = pending_authn_requests()
        .lock()
        .map_err(|_| "SAML pending request cache poisoned".to_owned())?;
    guard.retain(|_, exp| *exp > now_secs);
    Ok(guard.remove(req_id).is_some())
}

/// Signs a SAML 2.0 XML `<Response>` or `<Assertion>` (enveloped XML-DSig with
/// `ecdsa-sha256` and `exc-c14n`) using an ECDSA P-256 PKCS#8 private key.
/// Returns the Base64-encoded `SAMLResponse` suitable for `POST /v1/saml/acs`.
/// Useful for integration tests and local SAML IdP fixtures.
#[allow(clippy::too_many_arguments)]
pub fn sign_saml_response_ecdsa_p256(
    pkcs8_der: &[u8],
    cert_der: &[u8],
    idp_entity_id: &str,
    sp_entity_id: &str,
    acs_url: &str,
    name_id: &str,
    email: Option<&str>,
    groups: &[&str],
    assertion_id: &str,
    in_response_to: Option<&str>,
    now_secs: u64,
    sign_assertion: bool,
) -> Result<String, String> {
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_der)
        .map_err(|_| "invalid ECDSA P-256 PKCS#8 key for SAML signing".to_owned())?;
    let response_id = format!("_resp_{assertion_id}");
    let issue_instant = format_unix_iso8601(now_secs);
    let not_before = format_unix_iso8601(now_secs.saturating_sub(30));
    let not_on_or_after = format_unix_iso8601(now_secs.saturating_add(300));
    let irt_attr = match in_response_to {
        Some(id) => format!(" InResponseTo=\"{}\"", xml_escape_attr(id)),
        None => String::new(),
    };

    let mut attr_xml = String::new();
    if let Some(em) = email {
        attr_xml.push_str(&format!(
            "<saml:Attribute Name=\"email\"><saml:AttributeValue>{}</saml:AttributeValue></saml:Attribute>",
            xml_escape_attr(em)
        ));
    }
    if !groups.is_empty() {
        attr_xml.push_str("<saml:Attribute Name=\"groups\">");
        for g in groups {
            attr_xml.push_str(&format!(
                "<saml:AttributeValue>{}</saml:AttributeValue>",
                xml_escape_attr(g)
            ));
        }
        attr_xml.push_str("</saml:Attribute>");
    }
    let attr_stmt = if attr_xml.is_empty() {
        String::new()
    } else {
        format!("<saml:AttributeStatement>{attr_xml}</saml:AttributeStatement>")
    };

    let assertion_body = format!(
        "<saml:Issuer>{}</saml:Issuer>\
         <saml:Subject>\
           <saml:NameID>{}</saml:NameID>\
           <saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">\
             <saml:SubjectConfirmationData NotOnOrAfter=\"{not_on_or_after}\" Recipient=\"{}\"{irt_attr}/>\
           </saml:SubjectConfirmation>\
         </saml:Subject>\
         <saml:Conditions NotBefore=\"{not_before}\" NotOnOrAfter=\"{not_on_or_after}\">\
           <saml:AudienceRestriction><saml:Audience>{}</saml:Audience></saml:AudienceRestriction>\
         </saml:Conditions>\
         {attr_stmt}",
        xml_escape_attr(idp_entity_id),
        xml_escape_attr(name_id),
        xml_escape_attr(acs_url),
        xml_escape_attr(sp_entity_id),
    );

    let assertion_unsigned = format!(
        "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{}\" IssueInstant=\"{issue_instant}\" Version=\"2.0\">{assertion_body}</saml:Assertion>",
        xml_escape_attr(assertion_id),
    );
    let cert_b64 = base64_encode_standard(cert_der);

    let full_xml = if sign_assertion {
        let parsed_assertion = parse_xml_strict(&assertion_unsigned)?;
        let c14n_target = canonicalize_element(
            &parsed_assertion,
            &BTreeMap::new(),
            &BTreeSet::new(),
            None,
            false,
        );
        let sig_xml =
            build_xml_signature_ecdsa(&key_pair, &cert_b64, assertion_id, c14n_target.as_bytes())?;
        let signed_assertion = format!(
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{}\" IssueInstant=\"{issue_instant}\" Version=\"2.0\">{sig_xml}{assertion_body}</saml:Assertion>",
            xml_escape_attr(assertion_id),
        );
        format!(
            "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{}\" Version=\"2.0\" IssueInstant=\"{issue_instant}\" Destination=\"{}\"{irt_attr}>\
             <saml:Issuer>{}</saml:Issuer>\
             <samlp:Status><samlp:StatusCode Value=\"{SAML_STATUS_SUCCESS}\"/></samlp:Status>\
             {signed_assertion}\
             </samlp:Response>",
            xml_escape_attr(&response_id),
            xml_escape_attr(acs_url),
            xml_escape_attr(idp_entity_id),
        )
    } else {
        let response_unsigned = format!(
            "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{}\" Version=\"2.0\" IssueInstant=\"{issue_instant}\" Destination=\"{}\"{irt_attr}>\
             <saml:Issuer>{}</saml:Issuer>\
             <samlp:Status><samlp:StatusCode Value=\"{SAML_STATUS_SUCCESS}\"/></samlp:Status>\
             {assertion_unsigned}\
             </samlp:Response>",
            xml_escape_attr(&response_id),
            xml_escape_attr(acs_url),
            xml_escape_attr(idp_entity_id),
        );
        let parsed_resp = parse_xml_strict(&response_unsigned)?;
        let c14n_target = canonicalize_element(
            &parsed_resp,
            &BTreeMap::new(),
            &BTreeSet::new(),
            None,
            false,
        );
        let sig_xml =
            build_xml_signature_ecdsa(&key_pair, &cert_b64, &response_id, c14n_target.as_bytes())?;
        format!(
            "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{}\" Version=\"2.0\" IssueInstant=\"{issue_instant}\" Destination=\"{}\"{irt_attr}>\
             <saml:Issuer>{}</saml:Issuer>\
             {sig_xml}\
             <samlp:Status><samlp:StatusCode Value=\"{SAML_STATUS_SUCCESS}\"/></samlp:Status>\
             {assertion_unsigned}\
             </samlp:Response>",
            xml_escape_attr(&response_id),
            xml_escape_attr(acs_url),
            xml_escape_attr(idp_entity_id),
        )
    };

    Ok(base64_encode_standard(full_xml.as_bytes()))
}

fn build_xml_signature_ecdsa(
    key_pair: &EcdsaKeyPair,
    cert_b64: &str,
    target_id: &str,
    c14n_target_bytes: &[u8],
) -> Result<String, String> {
    let digest_b64 = base64_encode_standard(digest(&SHA256, c14n_target_bytes).as_ref());
    let signed_info_xml = format!(
        "<ds:SignedInfo xmlns:ds=\"{DS_NS}\">\
         <ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod>\
         <ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256\"></ds:SignatureMethod>\
         <ds:Reference URI=\"#{}\">\
         <ds:Transforms>\
         <ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform>\
         <ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Transform>\
         </ds:Transforms>\
         <ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>\
         <ds:DigestValue>{digest_b64}</ds:DigestValue>\
         </ds:Reference>\
         </ds:SignedInfo>",
        xml_escape_attr(target_id),
    );
    let parsed_si = parse_xml_strict(&signed_info_xml)?;
    let c14n_si = canonicalize_element(&parsed_si, &BTreeMap::new(), &BTreeSet::new(), None, false);
    let rng = SystemRandom::new();
    let sig = key_pair
        .sign(&rng, c14n_si.as_bytes())
        .map_err(|_| "ECDSA P-256 SAML XML signing failed".to_owned())?;
    let sig_b64 = base64_encode_standard(sig.as_ref());
    Ok(format!(
        "<ds:Signature xmlns:ds=\"{DS_NS}\">\
         {signed_info_xml}\
         <ds:SignatureValue>{sig_b64}</ds:SignatureValue>\
         <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>\
         </ds:Signature>"
    ))
}

/// Encodes `data` as a valid RFC 1951 raw DEFLATE stream using uncompressed
/// stored blocks (`BTYPE=00`), compatible with every standard SAML HTTP-Redirect
/// `inflateRaw` / `zlib` decoder with zero external dependencies.
fn deflate_raw_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 16);
    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
        return out;
    }
    let chunks: Vec<&[u8]> = data.chunks(65_535).collect();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_final = u8::from(idx + 1 == chunks.len());
        out.push(is_final);
        let len = chunk.len() as u16;
        let nlen = !len;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

fn xml_escape_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Parses an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.fff...]Z`) into Unix seconds.
fn parse_iso8601_utc(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    let without_z = trimmed
        .strip_suffix('Z')
        .or_else(|| trimmed.strip_suffix('z'))
        .ok_or_else(|| format!("SAML timestamp `{trimmed}` must be UTC (ending in Z)"))?;
    let core = match without_z.split_once('.') {
        Some((main, _frac)) => main,
        None => without_z,
    };
    let (date_part, time_part) = core
        .split_once('T')
        .ok_or_else(|| format!("malformed SAML timestamp `{trimmed}`"))?;
    let mut d = date_part.split('-');
    let year: i64 = d
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid year in `{trimmed}`"))?;
    let month: u32 = d
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid month in `{trimmed}`"))?;
    let day: u32 = d
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid day in `{trimmed}`"))?;
    let mut t = time_part.split(':');
    let hour: u32 = t
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid hour in `{trimmed}`"))?;
    let min: u32 = t
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid minute in `{trimmed}`"))?;
    let sec: u32 = t
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid second in `{trimmed}`"))?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return Err(format!("out-of-range SAML timestamp `{trimmed}`"));
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return Err(format!("SAML timestamp `{trimmed}` predates Unix epoch"));
    }
    Ok((days as u64) * 86_400 + u64::from(hour) * 3600 + u64::from(min) * 60 + u64::from(sec))
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn format_unix_iso8601(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}
