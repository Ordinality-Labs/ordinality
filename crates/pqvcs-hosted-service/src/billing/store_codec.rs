//! JSON serialization and deserialization for persistent [`BillingState`].

use std::fs;
use std::path::Path;

use serde_json::{json, Value};

use super::gcs_store::GcsStateClient;
use super::store::BillingState;
use super::{BillingError, CustomerSubscriptionRecord, IssuedLicenseRecord, PortalChallengeRecord};

pub(super) fn serialize_state(state: &BillingState) -> Value {
    let customers: Vec<Value> = state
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
            })
        })
        .collect();
    let licenses: Vec<Value> = state
        .licenses
        .values()
        .map(|l| {
            json!({
                "license_id": l.license_id,
                "tenant_id_hex": l.tenant_id_hex,
                "billing_email": l.billing_email,
                "tier": l.tier,
                "max_seats": l.max_seats,
                "max_repos": l.max_repos,
                "issued_at_ms": l.issued_at_ms,
                "expires_at_ms": l.expires_at_ms,
                "source_event": l.source_event,
                "license_text": l.license_text,
            })
        })
        .collect();
    let portal_challenges: Vec<Value> = state
        .portal_challenges
        .values()
        .map(|c| {
            json!({
                "tenant_id_hex": c.tenant_id_hex,
                "billing_email": c.billing_email,
                "code_mac_hex": c.code_mac_hex,
                "issued_at_secs": c.issued_at_secs,
                "expires_at_secs": c.expires_at_secs,
                "failed_attempts": c.failed_attempts,
            })
        })
        .collect();
    json!({
        "schema": "pqvcs/billing-state/v1",
        "next_seq": state.next_seq,
        "processed_events": state.processed_events,
        "pilot_by_email_ms": state.pilot_by_email_ms,
        "pilot_by_tenant_ms": state.pilot_by_tenant_ms,
        "customers": customers,
        "licenses": licenses,
        "portal_challenges": portal_challenges,
    })
}

pub(super) fn load_gcs_state(client: &GcsStateClient) -> Result<BillingState, BillingError> {
    match client.read_state()? {
        Some((bytes, generation)) => {
            let mut state = deserialize_state(&bytes)?;
            state.gcs_generation = generation;
            Ok(state)
        }
        None => Ok(BillingState::default()),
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
                state.customers.insert(
                    tenant.to_owned(),
                    CustomerSubscriptionRecord {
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
                    },
                );
            }
        }
    }
    if let Some(arr) = val.get("licenses").and_then(Value::as_array) {
        for item in arr {
            if let (Some(id), Some(tenant), Some(email), Some(tier), Some(text)) = (
                item.get("license_id").and_then(Value::as_str),
                item.get("tenant_id_hex").and_then(Value::as_str),
                item.get("billing_email").and_then(Value::as_str),
                item.get("tier").and_then(Value::as_str),
                item.get("license_text").and_then(Value::as_str),
            ) {
                state.licenses.insert(
                    id.to_owned(),
                    IssuedLicenseRecord {
                        license_id: id.to_owned(),
                        tenant_id_hex: tenant.to_owned(),
                        billing_email: email.to_owned(),
                        tier: tier.to_owned(),
                        max_seats: item.get("max_seats").and_then(Value::as_u64).unwrap_or(1),
                        max_repos: item.get("max_repos").and_then(Value::as_u64).unwrap_or(1),
                        issued_at_ms: item
                            .get("issued_at_ms")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                        expires_at_ms: item
                            .get("expires_at_ms")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                        source_event: item
                            .get("source_event")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown")
                            .to_owned(),
                        license_text: text.to_owned(),
                    },
                );
            }
        }
    }
    if let Some(arr) = val.get("portal_challenges").and_then(Value::as_array) {
        for item in arr {
            if let (Some(tenant), Some(email), Some(mac)) = (
                item.get("tenant_id_hex").and_then(Value::as_str),
                item.get("billing_email").and_then(Value::as_str),
                item.get("code_mac_hex").and_then(Value::as_str),
            ) {
                state.portal_challenges.insert(
                    tenant.to_owned(),
                    PortalChallengeRecord {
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
                    },
                );
            }
        }
    }
    Ok(state)
}
