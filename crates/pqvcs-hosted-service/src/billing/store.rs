//! Persistent idempotency, customer subscription, issued license artifact,
//! Pilot rate-limiting, and signed portal session token store.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aws_lc_rs::constant_time;
use serde_json::{json, Value};

use crate::appliance::write_file_atomic;

use super::{
    BillingError, CustomerSubscriptionRecord, IssuedLicenseRecord, PortalChallengeRecord,
    PORTAL_AUTH_FAILED_MSG,
};

#[derive(Debug, Default)]
struct BillingState {
    /// Stripe webhook `event.id` -> issued `license_id` for idempotent retries.
    processed_events: BTreeMap<String, String>,
    /// `tenant_id_hex` -> customer/subscription binding.
    customers: BTreeMap<String, CustomerSubscriptionRecord>,
    /// `license_id` -> signed `license.txt` artifact.
    licenses: BTreeMap<String, IssuedLicenseRecord>,
    /// Normalized work email -> last Pilot issuance timestamp (ms).
    pilot_by_email_ms: BTreeMap<String, u64>,
    /// `tenant_id_hex` -> last Pilot issuance timestamp (ms).
    pilot_by_tenant_ms: BTreeMap<String, u64>,
    /// `tenant_id_hex` -> active single-use portal email challenge (keyed MAC only).
    portal_challenges: BTreeMap<String, PortalChallengeRecord>,
    /// Normalized email -> recent portal challenge request timestamps (secs).
    portal_challenge_requests_by_email_secs: BTreeMap<String, Vec<u64>>,
    /// `tenant_id_hex` -> recent portal challenge request timestamps (secs).
    portal_challenge_requests_by_tenant_secs: BTreeMap<String, Vec<u64>>,
    /// Normalized email -> recent portal auth verification attempt timestamps (secs).
    portal_auth_attempts_by_email_secs: BTreeMap<String, Vec<u64>>,
    /// `tenant_id_hex` -> recent portal auth verification attempt timestamps (secs).
    portal_auth_attempts_by_tenant_secs: BTreeMap<String, Vec<u64>>,
    /// Monotonic counter for deterministic unique license IDs.
    next_seq: u64,
}

/// Thread-safe store for billing state with optional atomic JSON persistence.
pub struct BillingStore {
    state_file: Option<PathBuf>,
    inner: Mutex<BillingState>,
}

impl BillingStore {
    /// Opens an in-memory or file-backed billing store.
    pub fn open(state_file: Option<PathBuf>) -> Result<Self, BillingError> {
        let state = match &state_file {
            Some(path) if path.is_file() => load_state_file(path)?,
            _ => BillingState::default(),
        };
        Ok(Self {
            state_file,
            inner: Mutex::new(state),
        })
    }

    pub(super) fn lookup_processed_event(&self, event_id: &str) -> Option<String> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.processed_events.get(event_id).cloned()
    }

    pub(super) fn check_pilot_rate_limit(
        &self,
        email: &str,
        tenant_id_hex: &str,
        now_ms: u64,
        cooldown_ms: u64,
    ) -> Result<(), BillingError> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(prev) = guard.pilot_by_email_ms.get(email)
            && now_ms.saturating_sub(*prev) < cooldown_ms
        {
            return Err(BillingError::RateLimited(
                "a 30-day Pilot license was already issued for this work email recently".to_owned(),
            ));
        }
        if let Some(prev) = guard.pilot_by_tenant_ms.get(tenant_id_hex)
            && now_ms.saturating_sub(*prev) < cooldown_ms
        {
            return Err(BillingError::RateLimited(
                "a 30-day Pilot license was already issued for this tenant ID recently".to_owned(),
            ));
        }
        if guard.customers.contains_key(tenant_id_hex) {
            return Err(BillingError::Conflict(
                "a billing record already exists for this tenant ID".to_owned(),
            ));
        }
        Ok(())
    }

    pub(super) fn next_license_id(&self, prefix: &str) -> String {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.next_seq = guard.next_seq.saturating_add(1);
        format!("lic_{prefix}_{:06}", guard.next_seq)
    }

    pub(super) fn record_pilot_issuance(
        &self,
        record: IssuedLicenseRecord,
        now_ms: u64,
    ) -> Result<(), BillingError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.customers.contains_key(&record.tenant_id_hex) {
            return Err(BillingError::Conflict(
                "a billing record already exists for this tenant ID".to_owned(),
            ));
        }
        guard
            .pilot_by_email_ms
            .insert(record.billing_email.clone(), now_ms);
        guard
            .pilot_by_tenant_ms
            .insert(record.tenant_id_hex.clone(), now_ms);
        let customer = CustomerSubscriptionRecord {
            tenant_id_hex: record.tenant_id_hex.clone(),
            billing_email: record.billing_email.clone(),
            stripe_customer_id: None,
            stripe_subscription_id: None,
            tier: record.tier.clone(),
            max_seats: record.max_seats,
            max_repos: record.max_repos,
            latest_license_id: record.license_id.clone(),
        };
        guard
            .customers
            .insert(record.tenant_id_hex.clone(), customer);
        guard.licenses.insert(record.license_id.clone(), record);
        self.persist_locked(&guard)
    }

    pub(super) fn record_stripe_issuance(
        &self,
        event_id: String,
        record: IssuedLicenseRecord,
        stripe_customer_id: Option<String>,
        stripe_subscription_id: Option<String>,
    ) -> Result<(), BillingError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev = guard.customers.get(&record.tenant_id_hex).cloned();
        let customer = CustomerSubscriptionRecord {
            tenant_id_hex: record.tenant_id_hex.clone(),
            billing_email: if record.billing_email.is_empty() {
                prev.as_ref()
                    .map(|p| p.billing_email.clone())
                    .unwrap_or_default()
            } else {
                record.billing_email.clone()
            },
            stripe_customer_id: stripe_customer_id
                .or_else(|| prev.as_ref().and_then(|p| p.stripe_customer_id.clone())),
            stripe_subscription_id: stripe_subscription_id
                .or_else(|| prev.as_ref().and_then(|p| p.stripe_subscription_id.clone())),
            tier: record.tier.clone(),
            max_seats: record.max_seats,
            max_repos: record.max_repos,
            latest_license_id: record.license_id.clone(),
        };
        guard
            .processed_events
            .insert(event_id, record.license_id.clone());
        guard
            .customers
            .insert(record.tenant_id_hex.clone(), customer);
        guard.licenses.insert(record.license_id.clone(), record);
        self.persist_locked(&guard)
    }

    pub(super) fn find_customer_by_tenant(
        &self,
        tenant_id_hex: &str,
    ) -> Option<CustomerSubscriptionRecord> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.customers.get(tenant_id_hex).cloned()
    }

    pub(super) fn find_customer_by_subscription(
        &self,
        subscription_id: &str,
    ) -> Option<CustomerSubscriptionRecord> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .customers
            .values()
            .find(|c| c.stripe_subscription_id.as_deref() == Some(subscription_id))
            .cloned()
    }

    pub(super) fn find_customer_by_stripe_id(
        &self,
        customer_id: &str,
    ) -> Option<CustomerSubscriptionRecord> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .customers
            .values()
            .find(|c| c.stripe_customer_id.as_deref() == Some(customer_id))
            .cloned()
    }

    pub(super) fn list_licenses_for_tenant(&self, tenant_id_hex: &str) -> Vec<IssuedLicenseRecord> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut items: Vec<_> = guard
            .licenses
            .values()
            .filter(|rec| rec.tenant_id_hex == tenant_id_hex)
            .cloned()
            .collect();
        items.sort_by(|a, b| {
            b.issued_at_ms
                .cmp(&a.issued_at_ms)
                .then(b.license_id.cmp(&a.license_id))
        });
        items
    }

    pub(super) fn get_license_for_tenant(
        &self,
        tenant_id_hex: &str,
        license_id: &str,
    ) -> Option<IssuedLicenseRecord> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .licenses
            .get(license_id)
            .filter(|rec| rec.tenant_id_hex == tenant_id_hex)
            .cloned()
    }

    pub(super) fn check_and_record_portal_challenge_request(
        &self,
        email: &str,
        tenant_id_hex: &str,
        now_secs: u64,
        window_secs: u64,
        max_requests: usize,
    ) -> Result<(), BillingError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let purged = purge_expired_portal_state(&mut guard, now_secs, window_secs);
        if rate_limit_exceeded(
            &guard.portal_challenge_requests_by_email_secs,
            email,
            max_requests,
        ) || rate_limit_exceeded(
            &guard.portal_challenge_requests_by_tenant_secs,
            tenant_id_hex,
            max_requests,
        ) {
            if purged {
                let _ = self.persist_locked(&guard);
            }
            return Err(BillingError::RateLimited(
                "too many portal authentication requests; please try again later".to_owned(),
            ));
        }
        guard
            .portal_challenge_requests_by_email_secs
            .entry(email.to_owned())
            .or_default()
            .push(now_secs);
        guard
            .portal_challenge_requests_by_tenant_secs
            .entry(tenant_id_hex.to_owned())
            .or_default()
            .push(now_secs);
        if purged {
            self.persist_locked(&guard)?;
        }
        Ok(())
    }

    pub(super) fn store_portal_challenge(
        &self,
        record: PortalChallengeRecord,
        now_secs: u64,
        window_secs: u64,
    ) -> Result<(), BillingError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        purge_expired_portal_state(&mut guard, now_secs, window_secs);
        guard
            .portal_challenges
            .insert(record.tenant_id_hex.clone(), record);
        self.persist_locked(&guard)
    }

    pub(super) fn remove_portal_challenge(&self, tenant_id_hex: &str) -> Result<(), BillingError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.portal_challenges.remove(tenant_id_hex).is_some() {
            self.persist_locked(&guard)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn verify_and_consume_portal_challenge(
        &self,
        tenant_id_hex: &str,
        email: &str,
        candidate_mac: &[u8],
        now_secs: u64,
        window_secs: u64,
        max_attempts_per_window: usize,
        max_failed_per_challenge: u32,
    ) -> Result<(), BillingError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let purged = purge_expired_portal_state(&mut guard, now_secs, window_secs);

        if rate_limit_exceeded(
            &guard.portal_auth_attempts_by_email_secs,
            email,
            max_attempts_per_window,
        ) || rate_limit_exceeded(
            &guard.portal_auth_attempts_by_tenant_secs,
            tenant_id_hex,
            max_attempts_per_window,
        ) {
            if purged {
                let _ = self.persist_locked(&guard);
            }
            return Err(BillingError::RateLimited(
                "too many portal authentication attempts; please try again later".to_owned(),
            ));
        }

        guard
            .portal_auth_attempts_by_email_secs
            .entry(email.to_owned())
            .or_default()
            .push(now_secs);
        guard
            .portal_auth_attempts_by_tenant_secs
            .entry(tenant_id_hex.to_owned())
            .or_default()
            .push(now_secs);

        let customer_matches = guard
            .customers
            .get(tenant_id_hex)
            .is_some_and(|c| c.billing_email == email);
        let dummy_mac = [0u8; 32];

        if !customer_matches {
            let _ = constant_time::verify_slices_are_equal(candidate_mac, &dummy_mac);
            if purged {
                let _ = self.persist_locked(&guard);
            }
            return Err(BillingError::Unauthorized(
                PORTAL_AUTH_FAILED_MSG.to_owned(),
            ));
        }

        let Some(challenge) = guard.portal_challenges.get_mut(tenant_id_hex) else {
            let _ = constant_time::verify_slices_are_equal(candidate_mac, &dummy_mac);
            if purged {
                let _ = self.persist_locked(&guard);
            }
            return Err(BillingError::Unauthorized(
                PORTAL_AUTH_FAILED_MSG.to_owned(),
            ));
        };

        if now_secs > challenge.expires_at_secs {
            guard.portal_challenges.remove(tenant_id_hex);
            let _ = self.persist_locked(&guard);
            return Err(BillingError::Unauthorized(
                PORTAL_AUTH_FAILED_MSG.to_owned(),
            ));
        }

        let stored_mac = hex::decode(&challenge.code_mac_hex).unwrap_or_default();
        let mac_ok = constant_time::verify_slices_are_equal(candidate_mac, &stored_mac).is_ok();
        let email_ok = challenge.billing_email == email;

        if mac_ok && email_ok {
            guard.portal_challenges.remove(tenant_id_hex);
            self.persist_locked(&guard)?;
            return Ok(());
        }

        challenge.failed_attempts = challenge.failed_attempts.saturating_add(1);
        if challenge.failed_attempts >= max_failed_per_challenge {
            guard.portal_challenges.remove(tenant_id_hex);
        }
        let _ = self.persist_locked(&guard);
        Err(BillingError::Unauthorized(
            PORTAL_AUTH_FAILED_MSG.to_owned(),
        ))
    }

    fn persist_locked(&self, state: &BillingState) -> Result<(), BillingError> {
        let Some(path) = &self.state_file else {
            return Ok(());
        };
        let payload = serialize_state(state);
        let bytes = serde_json::to_vec_pretty(&payload)
            .map_err(|err| BillingError::Upstream(format!("encode billing state: {err}")))?;
        write_file_atomic(path, &bytes, true)
            .map_err(|err| BillingError::Upstream(format!("persist billing state: {err}")))
    }
}

fn purge_expired_portal_state(state: &mut BillingState, now_secs: u64, window_secs: u64) -> bool {
    let before = state.portal_challenges.len();
    state
        .portal_challenges
        .retain(|_, rec| now_secs <= rec.expires_at_secs);
    let purged_challenges = state.portal_challenges.len() != before;
    prune_rate_limit_map(
        &mut state.portal_challenge_requests_by_email_secs,
        now_secs,
        window_secs,
    );
    prune_rate_limit_map(
        &mut state.portal_challenge_requests_by_tenant_secs,
        now_secs,
        window_secs,
    );
    prune_rate_limit_map(
        &mut state.portal_auth_attempts_by_email_secs,
        now_secs,
        window_secs,
    );
    prune_rate_limit_map(
        &mut state.portal_auth_attempts_by_tenant_secs,
        now_secs,
        window_secs,
    );
    purged_challenges
}

fn prune_rate_limit_map(map: &mut BTreeMap<String, Vec<u64>>, now_secs: u64, window_secs: u64) {
    map.retain(|_, timestamps| {
        timestamps.retain(|&ts| now_secs.saturating_sub(ts) < window_secs);
        !timestamps.is_empty()
    });
}

fn rate_limit_exceeded(map: &BTreeMap<String, Vec<u64>>, key: &str, max_requests: usize) -> bool {
    map.get(key).is_some_and(|ts| ts.len() >= max_requests)
}

fn serialize_state(state: &BillingState) -> Value {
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

fn load_state_file(path: &Path) -> Result<BillingState, BillingError> {
    let bytes = fs::read(path)
        .map_err(|err| BillingError::Upstream(format!("read billing state: {err}")))?;
    let val: Value = serde_json::from_slice(&bytes)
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
