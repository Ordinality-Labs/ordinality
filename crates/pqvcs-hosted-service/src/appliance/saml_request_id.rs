//! Stateless HMAC-SHA256 SP-initiated SAML AuthnRequest IDs and bounded
//! post-verification replay protection for Assertion IDs and consumed
//! `InResponseTo` request IDs.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use aws_lc_rs::hmac;

use super::random_bytes;

const MAX_REPLAY_CACHE_ENTRIES: usize = 10_000;
pub(super) const PENDING_AUTHN_REQUEST_TTL_SECS: u64 = 600;
const AUTHN_REQUEST_ID_PREFIX: &str = "_ord_";
const AUTHN_REQUEST_HMAC_DOMAIN: &[u8] = b"pqvcs-saml-authn-req-v1\0";

fn replay_cache() -> &'static Mutex<BTreeMap<String, u64>> {
    static CACHE: OnceLock<Mutex<BTreeMap<String, u64>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub(super) fn record_replay_entries_or_reject(
    assertion_id: &str,
    assertion_expires_at_secs: u64,
    in_response_to: Option<(&str, u64)>,
    now_secs: u64,
) -> Result<(), String> {
    let mut guard = replay_cache()
        .lock()
        .map_err(|_| "SAML replay cache poisoned".to_owned())?;
    guard.retain(|_, exp| *exp > now_secs);

    let assertion_key = format!("assertion:{assertion_id}");
    if guard.contains_key(&assertion_key) {
        return Err(format!(
            "SAML assertion replay detected for `{assertion_id}`"
        ));
    }
    let req_entry = if let Some((req_id, req_expires_at_secs)) = in_response_to {
        let req_key = format!("authn-req:{req_id}");
        if guard.contains_key(&req_key) {
            return Err(format!(
                "SAML InResponseTo `{req_id}` has already been consumed"
            ));
        }
        Some((req_key, req_expires_at_secs))
    } else {
        None
    };

    let entries_to_insert = if req_entry.is_some() { 2 } else { 1 };
    while guard.len().saturating_add(entries_to_insert) > MAX_REPLAY_CACHE_ENTRIES {
        let Some(oldest_key) = guard
            .iter()
            .min_by_key(|(_, exp)| **exp)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        guard.remove(&oldest_key);
    }

    guard.insert(assertion_key, assertion_expires_at_secs);
    if let Some((req_key, req_expires_at_secs)) = req_entry {
        guard.insert(req_key, req_expires_at_secs);
    }
    Ok(())
}

fn authn_request_hmac_key() -> Result<&'static hmac::Key, String> {
    static KEY: OnceLock<hmac::Key> = OnceLock::new();
    if let Some(key) = KEY.get() {
        return Ok(key);
    }
    let raw = random_bytes::<32>()?;
    Ok(KEY.get_or_init(|| hmac::Key::new(hmac::HMAC_SHA256, &raw)))
}

fn authn_request_hmac_payload(issued_at_secs: u64, nonce: &[u8; 16]) -> [u8; 48] {
    let mut payload = [0u8; 48];
    let domain_len = AUTHN_REQUEST_HMAC_DOMAIN.len();
    payload[..domain_len].copy_from_slice(AUTHN_REQUEST_HMAC_DOMAIN);
    payload[domain_len..domain_len + 8].copy_from_slice(&issued_at_secs.to_be_bytes());
    payload[domain_len + 8..domain_len + 24].copy_from_slice(nonce);
    payload
}

pub(super) fn issue_authn_request_id(now_secs: u64) -> Result<String, String> {
    let key = authn_request_hmac_key()?;
    let nonce = random_bytes::<16>()?;
    let payload = authn_request_hmac_payload(now_secs, &nonce);
    let tag = hmac::sign(key, &payload);
    Ok(format!(
        "{AUTHN_REQUEST_ID_PREFIX}{now_secs:016x}_{}_{}",
        hex::encode(nonce),
        hex::encode(tag.as_ref()),
    ))
}

pub(super) fn verify_authn_request_id(
    req_id: &str,
    clock_skew_secs: u64,
    now_secs: u64,
) -> Result<u64, String> {
    let reject = || {
        Err(format!(
            "SAML InResponseTo `{req_id}` does not match an active SP AuthnRequest"
        ))
    };
    let Some(rest) = req_id.strip_prefix(AUTHN_REQUEST_ID_PREFIX) else {
        return reject();
    };
    let mut parts = rest.split('_');
    let (Some(issued_at_hex), Some(nonce_hex), Some(tag_hex), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return reject();
    };
    if issued_at_hex.len() != 16
        || nonce_hex.len() != 32
        || tag_hex.len() != 64
        || !is_lower_hex(issued_at_hex)
        || !is_lower_hex(nonce_hex)
        || !is_lower_hex(tag_hex)
    {
        return reject();
    }

    let Ok(issued_at_secs) = u64::from_str_radix(issued_at_hex, 16) else {
        return reject();
    };
    let mut nonce = [0u8; 16];
    if hex::decode_to_slice(nonce_hex, &mut nonce).is_err() {
        return reject();
    }
    let mut tag = [0u8; 32];
    if hex::decode_to_slice(tag_hex, &mut tag).is_err() {
        return reject();
    }

    let key = authn_request_hmac_key()?;
    let payload = authn_request_hmac_payload(issued_at_secs, &nonce);
    if hmac::verify(key, &payload, &tag).is_err() {
        return reject();
    }

    let expires_at_secs = issued_at_secs.saturating_add(PENDING_AUTHN_REQUEST_TTL_SECS);
    if issued_at_secs > now_secs.saturating_add(clock_skew_secs) || now_secs > expires_at_secs {
        return reject();
    }

    // Add 1 second so replay_cache()'s `*exp > now_secs` retains the consumed
    // entry through the exact boundary second `now_secs == expires_at_secs`.
    Ok(expires_at_secs.saturating_add(1))
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
