//! JSON serialization and deserialization for persistent [`BillingState`]
//! and compacted [`BillingSnapshot`] files.

use std::fs;
use std::path::Path;

use serde_json::{json, Value};

use super::gcs_store::{GcsReadOutcome, GcsStateClient};
use super::journal::{license_from_json, license_to_json};
use super::store::{BillingSnapshot, BillingState};
use super::{BillingError, CustomerSubscriptionRecord, PortalChallengeRecord};

pub(super) fn serialize_snapshot(snapshot: &BillingSnapshot) -> Value {
    let customers: Vec<Value> = snapshot
        .customers
        .values()
        .map(|c| {
            json!({
                "tenant_id_hex": c.tenant_id_hex,
                "billing_email": c.billing_email,
                "stripe_customer_id": c.stripe_customer_id,
                "stripe_subscription_id": c.stripe_subscription_id,
                "tier": c.tier,
                "subscription_status": c.subscription_status,
                "max_seats": c.max_seats,
                "max_repos": c.max_repos,
                "latest_license_id": c.latest_license_id,
                "session_version": c.session_version,
            })
        })
        .collect();
    let licenses: Vec<Value> = snapshot.licenses.values().map(license_to_json).collect();
    let portal_challenges: Vec<Value> = snapshot
        .portal_challenges
        .values()
        .map(challenge_to_json)
        .collect();
    let pilot_challenges: Vec<Value> = snapshot
        .pilot_challenges
        .values()
        .map(challenge_to_json)
        .collect();
    json!({
        "schema": "pqvcs/billing-state/v1",
        "next_seq": snapshot.next_seq,
        "processed_events": snapshot.processed_events,
        "pilot_by_email_ms": snapshot.pilot_by_email_ms,
        "pilot_by_tenant_ms": snapshot.pilot_by_tenant_ms,
        "customers": customers,
        "licenses": licenses,
        "portal_challenges": portal_challenges,
        "pilot_challenges": pilot_challenges,
    })
}

fn challenge_to_json(c: &PortalChallengeRecord) -> Value {
    json!({
        "tenant_id_hex": c.tenant_id_hex,
        "billing_email": c.billing_email,
        "code_mac_hex": c.code_mac_hex,
        "issued_at_secs": c.issued_at_secs,
        "expires_at_secs": c.expires_at_secs,
        "failed_attempts": c.failed_attempts,
    })
}

pub(super) enum GcsLoadOutcome {
    Loaded(Box<BillingState>),
    NotModified,
}

pub(super) fn load_gcs_state(client: &GcsStateClient) -> Result<BillingState, BillingError> {
    match load_gcs_state_if_changed(client, None)? {
        GcsLoadOutcome::Loaded(state) => Ok(*state),
        GcsLoadOutcome::NotModified => Ok(BillingState::default()),
    }
}

pub(super) fn load_gcs_state_if_changed(
    client: &GcsStateClient,
    if_none_match: Option<&str>,
) -> Result<GcsLoadOutcome, BillingError> {
    match client.read_state_if_changed(if_none_match)? {
        GcsReadOutcome::Modified {
            bytes,
            generation,
            etag,
        } => {
            let mut state = deserialize_state(&bytes)?;
            state.gcs_generation = generation;
            state.gcs_etag = etag;
            Ok(GcsLoadOutcome::Loaded(Box::new(state)))
        }
        GcsReadOutcome::NotModified => Ok(GcsLoadOutcome::NotModified),
        GcsReadOutcome::NotFound => Ok(GcsLoadOutcome::Loaded(Box::default())),
    }
}

pub(super) fn load_state_file(path: &Path) -> Result<BillingState, BillingError> {
    let bytes = fs::read(path)
        .map_err(|err| BillingError::Upstream(format!("read billing state: {err}")))?;
    deserialize_state(&bytes)
}

fn deserialize_state(bytes: &[u8]) -> Result<BillingState, BillingError> {
    let val: Value = serde_json::from_slice(bytes)
        .map_err(|err| BillingError::Upstream(format!("parse billing state: {err}")))?;
    let mut state = BillingState {
        next_seq: val.get("next_seq").and_then(Value::as_u64).unwrap_or(0),
        ..BillingState::default()
    };
    if let Some(obj) = val.get("processed_events").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                state.processed_events.insert(k.clone(), s.to_owned());
            }
        }
    }
    if let Some(obj) = val.get("pilot_by_email_ms").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(n) = v.as_u64() {
                state.pilot_by_email_ms.insert(k.clone(), n);
            }
        }
    }
    if let Some(obj) = val.get("pilot_by_tenant_ms").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(n) = v.as_u64() {
                state.pilot_by_tenant_ms.insert(k.clone(), n);
            }
        }
    }
    if let Some(arr) = val.get("customers").and_then(Value::as_array) {
        for item in arr {
            if let (Some(tenant), Some(email), Some(tier), Some(latest)) = (
                item.get("tenant_id_hex").and_then(Value::as_str),
                item.get("billing_email").and_then(Value::as_str),
                item.get("tier").and_then(Value::as_str),
                item.get("latest_license_id").and_then(Value::as_str),
            ) {
                state.upsert_customer(CustomerSubscriptionRecord {
                    tenant_id_hex: tenant.to_owned(),
                    billing_email: email.to_owned(),
                    stripe_customer_id: item
                        .get("stripe_customer_id")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    stripe_subscription_id: item
                        .get("stripe_subscription_id")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    tier: tier.to_owned(),
                    subscription_status: item
                        .get("subscription_status")
                        .and_then(Value::as_str)
                        .unwrap_or("active")
                        .to_owned(),
                    max_seats: item.get("max_seats").and_then(Value::as_u64).unwrap_or(1),
                    max_repos: item.get("max_repos").and_then(Value::as_u64).unwrap_or(1),
                    latest_license_id: latest.to_owned(),
                    session_version: item
                        .get("session_version")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                });
            }
        }
    }
    if let Some(arr) = val.get("licenses").and_then(Value::as_array) {
        for item in arr {
            if let Some(rec) = license_from_json(item) {
                state.upsert_license(rec);
            }
        }
    }
    if let Some(arr) = val.get("portal_challenges").and_then(Value::as_array) {
        for item in arr {
            if let Some(rec) = challenge_from_json(item) {
                state
                    .portal_challenges
                    .insert(rec.tenant_id_hex.clone(), rec);
            }
        }
    }
    if let Some(arr) = val.get("pilot_challenges").and_then(Value::as_array) {
        for item in arr {
            if let Some(rec) = challenge_from_json(item) {
                state
                    .pilot_challenges
                    .insert(rec.tenant_id_hex.clone(), rec);
            }
        }
    }
    Ok(state)
}

fn challenge_from_json(item: &Value) -> Option<PortalChallengeRecord> {
    let tenant = item.get("tenant_id_hex").and_then(Value::as_str)?;
    let email = item.get("billing_email").and_then(Value::as_str)?;
    let mac = item.get("code_mac_hex").and_then(Value::as_str)?;
    Some(PortalChallengeRecord {
        tenant_id_hex: tenant.to_owned(),
        billing_email: email.to_owned(),
        code_mac_hex: mac.to_owned(),
        issued_at_secs: item
            .get("issued_at_secs")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        expires_at_secs: item
            .get("expires_at_secs")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        failed_attempts: item
            .get("failed_attempts")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0),
    })
}
