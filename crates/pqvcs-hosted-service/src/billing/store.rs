//! Persistent idempotency, customer subscription, issued license artifact,
//! Pilot rate-limiting, and signed portal session token store.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aws_lc_rs::{constant_time, hmac};
use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{json, Value};

use crate::appliance::write_file_atomic;

use super::gcs_store::{GcsStateClient, GcsStoreConfig, GcsWriteOutcome};
use super::{
    parse_tenant_id_hex, validate_email, BillingError, CustomerSubscriptionRecord,
    IssuedLicenseRecord,
};

const MAX_GCS_CAS_ATTEMPTS: usize = 8;

#[derive(Debug, Default, Clone)]
struct BillingState {
    /// Stripe webhook `event.id` -> issued `license_id` (or `status:<state>`) for idempotent retries.
    processed_events: BTreeMap<String, String>,
    /// `tenant_id_hex` -> customer/subscription binding.
    customers: BTreeMap<String, CustomerSubscriptionRecord>,
    /// `license_id` -> signed `license.txt` artifact.
    licenses: BTreeMap<String, IssuedLicenseRecord>,
    /// Normalized work email -> last Pilot issuance timestamp (ms).
    pilot_by_email_ms: BTreeMap<String, u64>,
    /// `tenant_id_hex` -> last Pilot issuance timestamp (ms).
    pilot_by_tenant_ms: BTreeMap<String, u64>,
    /// Monotonic counter for deterministic unique license IDs.
    next_seq: u64,
    /// Last observed GCS object generation (`0` means object does not exist yet).
    gcs_generation: u64,
}

enum StoreBackend {
    Memory,
    File(PathBuf),
    Gcs(GcsStateClient),
}

/// Thread-safe store for billing state with optional atomic JSON file or durable GCS persistence.
pub struct BillingStore {
    backend: StoreBackend,
    inner: Mutex<BillingState>,
}

impl BillingStore {
    /// Opens an in-memory, file-backed, or GCS-backed billing store.
    pub fn open(
        state_file: Option<PathBuf>,
        gcs_store: Option<GcsStoreConfig>,
    ) -> Result<Self, BillingError> {
        let (backend, state) = if let Some(gcs_cfg) = gcs_store {
            let client = GcsStateClient::new(gcs_cfg)?;
            let state = load_gcs_state(&client)?;
            (StoreBackend::Gcs(client), state)
        } else if let Some(path) = state_file {
            let state = if path.is_file() {
                load_state_file(&path)?
            } else {
                BillingState::default()
            };
            (StoreBackend::File(path), state)
        } else {
            (StoreBackend::Memory, BillingState::default())
        };
        Ok(Self {
            backend,
            inner: Mutex::new(state),
        })
    }

    fn refresh_if_remote(&self, guard: &mut BillingState) {
        if let StoreBackend::Gcs(client) = &self.backend
            && let Ok(remote) = load_gcs_state(client)
        {
            *guard = remote;
        }
    }

    fn mutate_and_persist<F, T>(&self, mut mutate: F) -> Result<T, BillingError>
    where
        F: FnMut(&mut BillingState) -> Result<T, BillingError>,
    {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &self.backend {
            StoreBackend::Memory => mutate(&mut guard),
            StoreBackend::File(path) => {
                let mut candidate = guard.clone();
                let res = mutate(&mut candidate)?;
                let payload = serialize_state(&candidate);
                let bytes = serde_json::to_vec_pretty(&payload).map_err(|err| {
                    BillingError::Upstream(format!("encode billing state: {err}"))
                })?;
                write_file_atomic(path, &bytes, true).map_err(|err| {
                    BillingError::Upstream(format!("persist billing state: {err}"))
                })?;
                *guard = candidate;
                Ok(res)
            }
            StoreBackend::Gcs(client) => {
                for _ in 0..MAX_GCS_CAS_ATTEMPTS {
                    let mut candidate = load_gcs_state(client)?;
                    let expected_gen = candidate.gcs_generation;
                    let res = mutate(&mut candidate)?;
                    let payload = serialize_state(&candidate);
                    let bytes = serde_json::to_vec_pretty(&payload).map_err(|err| {
                        BillingError::Upstream(format!("encode billing state: {err}"))
                    })?;
                    match client.write_state_cas(&bytes, expected_gen)? {
                        GcsWriteOutcome::Written(new_gen) => {
                            candidate.gcs_generation = new_gen;
                            *guard = candidate;
                            return Ok(res);
                        }
                        GcsWriteOutcome::PreconditionFailed => continue,
                    }
                }
                Err(BillingError::Upstream(
                    "GCS billing state optimistic concurrency retries exhausted".to_owned(),
                ))
            }
        }
    }

    pub(super) fn lookup_processed_event(&self, event_id: &str) -> Option<String> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.refresh_if_remote(&mut guard);
        guard.processed_events.get(event_id).cloned()
    }

    pub(super) fn check_pilot_rate_limit(
        &self,
        email: &str,
        tenant_id_hex: &str,
        now_ms: u64,
        cooldown_ms: u64,
    ) -> Result<(), BillingError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.refresh_if_remote(&mut guard);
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
        self.refresh_if_remote(&mut guard);
        guard.next_seq = guard.next_seq.saturating_add(1);
        format!("lic_{prefix}_{:06}", guard.next_seq)
    }

    pub(super) fn record_pilot_issuance(
        &self,
        record: IssuedLicenseRecord,
        now_ms: u64,
    ) -> Result<(), BillingError> {
        self.mutate_and_persist(|state| {
            if state.customers.contains_key(&record.tenant_id_hex) {
                return Err(BillingError::Conflict(
                    "a billing record already exists for this tenant ID".to_owned(),
                ));
            }
            state.next_seq = state.next_seq.max(parse_license_seq(&record.license_id));
            state
                .pilot_by_email_ms
                .insert(record.billing_email.clone(), now_ms);
            state
                .pilot_by_tenant_ms
                .insert(record.tenant_id_hex.clone(), now_ms);
            let customer = CustomerSubscriptionRecord {
                tenant_id_hex: record.tenant_id_hex.clone(),
                billing_email: record.billing_email.clone(),
                stripe_customer_id: None,
                stripe_subscription_id: None,
                tier: record.tier.clone(),
                subscription_status: "trialing".to_owned(),
                max_seats: record.max_seats,
                max_repos: record.max_repos,
                latest_license_id: record.license_id.clone(),
            };
            state
                .customers
                .insert(record.tenant_id_hex.clone(), customer);
            state
                .licenses
                .insert(record.license_id.clone(), record.clone());
            Ok(())
        })
    }

    pub(super) fn record_stripe_issuance(
        &self,
        event_id: String,
        record: IssuedLicenseRecord,
        stripe_customer_id: Option<String>,
        stripe_subscription_id: Option<String>,
        subscription_status: &str,
    ) -> Result<(), BillingError> {
        self.mutate_and_persist(|state| {
            state.next_seq = state.next_seq.max(parse_license_seq(&record.license_id));
            let prev = state.customers.get(&record.tenant_id_hex).cloned();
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
                    .clone()
                    .or_else(|| prev.as_ref().and_then(|p| p.stripe_customer_id.clone())),
                stripe_subscription_id: stripe_subscription_id
                    .clone()
                    .or_else(|| prev.as_ref().and_then(|p| p.stripe_subscription_id.clone())),
                tier: record.tier.clone(),
                subscription_status: subscription_status.to_owned(),
                max_seats: record.max_seats,
                max_repos: record.max_repos,
                latest_license_id: record.license_id.clone(),
            };
            state
                .processed_events
                .insert(event_id.clone(), record.license_id.clone());
            state
                .customers
                .insert(record.tenant_id_hex.clone(), customer);
            state
                .licenses
                .insert(record.license_id.clone(), record.clone());
            Ok(())
        })
    }

    pub(super) fn record_subscription_status(
        &self,
        event_id: String,
        tenant_id_hex: &str,
        stripe_customer_id: Option<String>,
        stripe_subscription_id: Option<String>,
        subscription_status: &str,
    ) -> Result<(), BillingError> {
        self.mutate_and_persist(|state| {
            let prev = state.customers.get(tenant_id_hex).cloned();
            let customer = CustomerSubscriptionRecord {
                tenant_id_hex: tenant_id_hex.to_owned(),
                billing_email: prev
                    .as_ref()
                    .map(|p| p.billing_email.clone())
                    .unwrap_or_default(),
                stripe_customer_id: stripe_customer_id
                    .clone()
                    .or_else(|| prev.as_ref().and_then(|p| p.stripe_customer_id.clone())),
                stripe_subscription_id: stripe_subscription_id
                    .clone()
                    .or_else(|| prev.as_ref().and_then(|p| p.stripe_subscription_id.clone())),
                tier: prev
                    .as_ref()
                    .map(|p| p.tier.clone())
                    .unwrap_or_else(|| "team".to_owned()),
                subscription_status: subscription_status.to_owned(),
                max_seats: prev.as_ref().map(|p| p.max_seats).unwrap_or(0),
                max_repos: prev.as_ref().map(|p| p.max_repos).unwrap_or(0),
                latest_license_id: prev
                    .as_ref()
                    .map(|p| p.latest_license_id.clone())
                    .unwrap_or_default(),
            };
            state
                .processed_events
                .insert(event_id.clone(), format!("status:{subscription_status}"));
            state.customers.insert(tenant_id_hex.to_owned(), customer);
            Ok(())
        })
    }

    pub(super) fn find_customer_by_tenant(
        &self,
        tenant_id_hex: &str,
    ) -> Option<CustomerSubscriptionRecord> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.refresh_if_remote(&mut guard);
        guard.customers.get(tenant_id_hex).cloned()
    }

    pub(super) fn find_customer_by_subscription(
        &self,
        subscription_id: &str,
    ) -> Option<CustomerSubscriptionRecord> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.refresh_if_remote(&mut guard);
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
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.refresh_if_remote(&mut guard);
        guard
            .customers
            .values()
            .find(|c| c.stripe_customer_id.as_deref() == Some(customer_id))
            .cloned()
    }

    pub(super) fn list_licenses_for_tenant(&self, tenant_id_hex: &str) -> Vec<IssuedLicenseRecord> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.refresh_if_remote(&mut guard);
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
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.refresh_if_remote(&mut guard);
        guard
            .licenses
            .get(license_id)
            .filter(|rec| rec.tenant_id_hex == tenant_id_hex)
            .cloned()
    }
}

const PORTAL_TOKEN_CLAIM_FIELDS: &[&str] = &["email", "tenant_id_hex", "exp_secs"];

#[derive(Debug, Clone, PartialEq, Eq)]
struct PortalTokenClaims {
    email: String,
    tenant_id_hex: String,
    exp_secs: u64,
}

impl Serialize for PortalTokenClaims {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("PortalTokenClaims", 3)?;
        state.serialize_field("email", &self.email)?;
        state.serialize_field("tenant_id_hex", &self.tenant_id_hex)?;
        state.serialize_field("exp_secs", &self.exp_secs)?;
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

                Ok(PortalTokenClaims {
                    email,
                    tenant_id_hex,
                    exp_secs,
                })
            }
        }

        deserializer.deserialize_map(ClaimsVisitor)
    }
}

/// Signs a stateless HMAC-SHA256 portal bearer token bound to `(email, tenant, exp_secs)`.
pub(super) fn sign_portal_token(
    secret: &str,
    email: &str,
    tenant_id_hex: &str,
    exp_secs: u64,
) -> String {
    let claims = PortalTokenClaims {
        email: email.to_owned(),
        tenant_id_hex: tenant_id_hex.to_owned(),
        exp_secs,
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

/// Verifies a portal bearer token and returns `(email, tenant_id_hex)`.
pub(super) fn verify_portal_token(
    secret: &str,
    token: &str,
    now_secs: u64,
) -> Result<(String, String), BillingError> {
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
    Ok((email, tenant_id_hex))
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
    json!({
        "schema": "pqvcs/billing-state/v1",
        "next_seq": state.next_seq,
        "processed_events": state.processed_events,
        "pilot_by_email_ms": state.pilot_by_email_ms,
        "pilot_by_tenant_ms": state.pilot_by_tenant_ms,
        "customers": customers,
        "licenses": licenses,
    })
}

fn parse_license_seq(license_id: &str) -> u64 {
    license_id
        .rsplit('_')
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

fn load_gcs_state(client: &GcsStateClient) -> Result<BillingState, BillingError> {
    match client.read_state()? {
        Some((bytes, generation)) => {
            let mut state = deserialize_state(&bytes)?;
            state.gcs_generation = generation;
            Ok(state)
        }
        None => Ok(BillingState::default()),
    }
}

fn load_state_file(path: &Path) -> Result<BillingState, BillingError> {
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
    Ok(state)
}
