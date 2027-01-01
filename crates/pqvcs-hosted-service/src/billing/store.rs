//! Persistent idempotency, customer subscription, issued license artifact,
//! Pilot rate-limiting, and signed portal session token store.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError, RwLock};

use aws_lc_rs::{constant_time, hmac};
use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{json, Value};

use crate::appliance::write_file_atomic;

use super::journal::{
    append_journal_line, encode_journal_line, journal_path_for, license_from_json, license_to_json,
    replay_journal, truncate_journal, JournalRecord,
};
use super::{
    parse_tenant_id_hex, validate_email, BillingError, CustomerSubscriptionRecord,
    IssuedLicenseRecord, DEFAULT_JOURNAL_COMPACT_BYTES, DEFAULT_JOURNAL_COMPACT_ENTRIES,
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
    /// Monotonic counter for deterministic unique license IDs.
    next_seq: u64,
    /// Secondary index: `stripe_subscription_id` -> `tenant_id_hex`.
    customers_by_subscription: HashMap<String, String>,
    /// Secondary index: `stripe_customer_id` -> `tenant_id_hex`.
    customers_by_stripe_id: HashMap<String, String>,
    /// Secondary index: `tenant_id_hex` -> list of `license_id`s.
    licenses_by_tenant: HashMap<String, Vec<String>>,
}

/// Owned copy of persisted billing fields taken briefly under lock for
/// off-lock snapshot serialization and atomic compaction.
struct BillingSnapshot {
    processed_events: BTreeMap<String, String>,
    customers: BTreeMap<String, CustomerSubscriptionRecord>,
    licenses: BTreeMap<String, IssuedLicenseRecord>,
    pilot_by_email_ms: BTreeMap<String, u64>,
    pilot_by_tenant_ms: BTreeMap<String, u64>,
    next_seq: u64,
}

impl BillingState {
    fn to_snapshot(&self) -> BillingSnapshot {
        BillingSnapshot {
            processed_events: self.processed_events.clone(),
            customers: self.customers.clone(),
            licenses: self.licenses.clone(),
            pilot_by_email_ms: self.pilot_by_email_ms.clone(),
            pilot_by_tenant_ms: self.pilot_by_tenant_ms.clone(),
            next_seq: self.next_seq,
        }
    }

    fn upsert_customer(&mut self, customer: CustomerSubscriptionRecord) {
        let tenant = customer.tenant_id_hex.clone();
        if let Some(prev) = self.customers.get(&tenant) {
            if let Some(old_sub) = &prev.stripe_subscription_id
                && prev.stripe_subscription_id != customer.stripe_subscription_id
                && self.customers_by_subscription.get(old_sub) == Some(&tenant)
            {
                self.customers_by_subscription.remove(old_sub);
            }
            if let Some(old_cus) = &prev.stripe_customer_id
                && prev.stripe_customer_id != customer.stripe_customer_id
                && self.customers_by_stripe_id.get(old_cus) == Some(&tenant)
            {
                self.customers_by_stripe_id.remove(old_cus);
            }
        }
        if let Some(sub_id) = &customer.stripe_subscription_id {
            self.customers_by_subscription
                .insert(sub_id.clone(), tenant.clone());
        }
        if let Some(cus_id) = &customer.stripe_customer_id {
            self.customers_by_stripe_id
                .insert(cus_id.clone(), tenant.clone());
        }
        self.customers.insert(tenant, customer);
    }

    fn upsert_license(&mut self, record: IssuedLicenseRecord) {
        let license_id = record.license_id.clone();
        let tenant_id = record.tenant_id_hex.clone();
        let prev = self.licenses.insert(license_id.clone(), record);
        match prev {
            None => {
                self.licenses_by_tenant
                    .entry(tenant_id)
                    .or_default()
                    .push(license_id);
            }
            Some(old) if old.tenant_id_hex != tenant_id => {
                if let Some(ids) = self.licenses_by_tenant.get_mut(&old.tenant_id_hex) {
                    ids.retain(|id| id != &license_id);
                }
                self.licenses_by_tenant
                    .entry(tenant_id)
                    .or_default()
                    .push(license_id);
            }
            Some(_) => {}
        }
    }

    fn apply_pilot_issuance(&mut self, record: IssuedLicenseRecord, now_ms: u64, next_seq: u64) {
        self.next_seq = self.next_seq.max(next_seq);
        self.pilot_by_email_ms
            .insert(record.billing_email.clone(), now_ms);
        self.pilot_by_tenant_ms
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
        self.upsert_customer(customer);
        self.upsert_license(record);
    }

    fn apply_stripe_issuance(
        &mut self,
        event_id: String,
        record: IssuedLicenseRecord,
        stripe_customer_id: Option<String>,
        stripe_subscription_id: Option<String>,
        next_seq: u64,
    ) {
        self.next_seq = self.next_seq.max(next_seq);
        let prev = self.customers.get(&record.tenant_id_hex).cloned();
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
        self.processed_events
            .insert(event_id, record.license_id.clone());
        self.upsert_customer(customer);
        self.upsert_license(record);
    }

    fn apply_journal_record(&mut self, entry: JournalRecord) {
        match entry {
            JournalRecord::PilotIssuance {
                next_seq,
                now_ms,
                record,
            } => self.apply_pilot_issuance(record, now_ms, next_seq),
            JournalRecord::StripeIssuance {
                next_seq,
                event_id,
                stripe_customer_id,
                stripe_subscription_id,
                record,
            } => self.apply_stripe_issuance(
                event_id,
                record,
                stripe_customer_id,
                stripe_subscription_id,
                next_seq,
            ),
        }
    }
}

#[derive(Debug, Default)]
struct JournalWriterState {
    entries: usize,
    bytes: u64,
}

/// Thread-safe store for billing state backed by an append-only sibling
/// journal, periodic atomic JSON snapshot compaction, and `RwLock`-guarded
/// secondary indexes.
pub struct BillingStore {
    state_file: Option<PathBuf>,
    journal_file: Option<PathBuf>,
    compact_max_entries: usize,
    compact_max_bytes: u64,
    next_seq: AtomicU64,
    writer: Mutex<JournalWriterState>,
    state: RwLock<BillingState>,
}

impl BillingStore {
    /// Opens an in-memory or file-backed billing store with default compaction
    /// thresholds, loading any existing snapshot and replaying its sibling journal.
    #[allow(dead_code)]
    pub fn open(state_file: Option<PathBuf>) -> Result<Self, BillingError> {
        Self::open_with_compaction(
            state_file,
            DEFAULT_JOURNAL_COMPACT_ENTRIES,
            DEFAULT_JOURNAL_COMPACT_BYTES,
        )
    }

    /// Opens an in-memory or file-backed billing store with explicit journal
    /// compaction thresholds.
    pub(super) fn open_with_compaction(
        state_file: Option<PathBuf>,
        compact_max_entries: usize,
        compact_max_bytes: u64,
    ) -> Result<Self, BillingError> {
        let mut state = match &state_file {
            Some(path) if path.is_file() => load_state_file(path)?,
            _ => BillingState::default(),
        };
        let journal_file = state_file.as_deref().map(journal_path_for);
        let mut writer_state = JournalWriterState::default();
        if let Some(jpath) = &journal_file
            && jpath.is_file()
        {
            let replayed = replay_journal(jpath)?;
            for rec in replayed.records {
                state.apply_journal_record(rec);
            }
            writer_state.entries = replayed.entries;
            writer_state.bytes = replayed.bytes;
        }
        let next_seq = AtomicU64::new(state.next_seq);
        Ok(Self {
            state_file,
            journal_file,
            compact_max_entries,
            compact_max_bytes,
            next_seq,
            writer: Mutex::new(writer_state),
            state: RwLock::new(state),
        })
    }

    pub(super) fn lookup_processed_event(&self, event_id: &str) -> Option<String> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard.processed_events.get(event_id).cloned()
    }

    pub(super) fn check_pilot_rate_limit(
        &self,
        email: &str,
        tenant_id_hex: &str,
        now_ms: u64,
        cooldown_ms: u64,
    ) -> Result<(), BillingError> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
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
        let seq = self
            .next_seq
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        format!("lic_{prefix}_{seq:06}")
    }

    pub(super) fn record_pilot_issuance(
        &self,
        record: IssuedLicenseRecord,
        now_ms: u64,
    ) -> Result<(), BillingError> {
        let next_seq = self.next_seq.load(Ordering::Relaxed);
        let entry = JournalRecord::PilotIssuance {
            next_seq,
            now_ms,
            record,
        };
        self.persist_and_apply(entry)
    }

    pub(super) fn record_stripe_issuance(
        &self,
        event_id: String,
        record: IssuedLicenseRecord,
        stripe_customer_id: Option<String>,
        stripe_subscription_id: Option<String>,
    ) -> Result<(), BillingError> {
        let next_seq = self.next_seq.load(Ordering::Relaxed);
        let entry = JournalRecord::StripeIssuance {
            next_seq,
            event_id,
            stripe_customer_id,
            stripe_subscription_id,
            record,
        };
        self.persist_and_apply(entry)
    }

    pub(super) fn find_customer_by_tenant(
        &self,
        tenant_id_hex: &str,
    ) -> Option<CustomerSubscriptionRecord> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard.customers.get(tenant_id_hex).cloned()
    }

    pub(super) fn find_customer_by_subscription(
        &self,
        subscription_id: &str,
    ) -> Option<CustomerSubscriptionRecord> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let tenant_id = guard.customers_by_subscription.get(subscription_id)?;
        guard.customers.get(tenant_id).cloned()
    }

    pub(super) fn find_customer_by_stripe_id(
        &self,
        customer_id: &str,
    ) -> Option<CustomerSubscriptionRecord> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let tenant_id = guard.customers_by_stripe_id.get(customer_id)?;
        guard.customers.get(tenant_id).cloned()
    }

    pub(super) fn list_licenses_for_tenant(&self, tenant_id_hex: &str) -> Vec<IssuedLicenseRecord> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let Some(ids) = guard.licenses_by_tenant.get(tenant_id_hex) else {
            return Vec::new();
        };
        let mut items: Vec<_> = ids
            .iter()
            .filter_map(|id| guard.licenses.get(id).cloned())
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
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .licenses
            .get(license_id)
            .filter(|rec| rec.tenant_id_hex == tenant_id_hex)
            .cloned()
    }

    fn persist_and_apply(&self, entry: JournalRecord) -> Result<(), BillingError> {
        let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);

        if let JournalRecord::PilotIssuance { record, .. } = &entry {
            let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
            if guard.customers.contains_key(&record.tenant_id_hex) {
                return Err(BillingError::Conflict(
                    "a billing record already exists for this tenant ID".to_owned(),
                ));
            }
        }

        // 1. Serialize and durably append the incremental journal record BEFORE
        //    acquiring the RwLock write guard so readers never stall on disk I/O
        //    and failed writes never mutate in-memory state.
        if let Some(journal_path) = &self.journal_file {
            let line = encode_journal_line(&entry)?;
            append_journal_line(journal_path, &line)?;
            writer.entries = writer.entries.saturating_add(1);
            writer.bytes = writer.bytes.saturating_add(line.len() as u64);
        }

        // 2. Apply mutation in memory under a brief write guard, capturing an
        //    in-memory snapshot clone if compaction threshold was reached.
        let snapshot_to_compact = {
            let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
            guard.apply_journal_record(entry);
            if self.should_compact(&writer) {
                Some(guard.to_snapshot())
            } else {
                None
            }
        };

        // 3. Run compact JSON serialization, atomic snapshot rename, and journal
        //    truncation completely outside the RwLock (still serialized by `writer`).
        if let (Some(snapshot), Some(state_path), Some(journal_path)) =
            (snapshot_to_compact, &self.state_file, &self.journal_file)
            && compact_snapshot(&snapshot, state_path, journal_path).is_ok()
        {
            writer.entries = 0;
            writer.bytes = 0;
        }

        Ok(())
    }

    fn should_compact(&self, writer: &JournalWriterState) -> bool {
        if self.state_file.is_none() || self.journal_file.is_none() {
            return false;
        }
        let entries_hit =
            self.compact_max_entries > 0 && writer.entries >= self.compact_max_entries;
        let bytes_hit = self.compact_max_bytes > 0 && writer.bytes >= self.compact_max_bytes;
        entries_hit || bytes_hit
    }
}

fn compact_snapshot(
    snapshot: &BillingSnapshot,
    state_path: &Path,
    journal_path: &Path,
) -> Result<(), BillingError> {
    let payload = serialize_snapshot(snapshot);
    let bytes = serde_json::to_vec(&payload)
        .map_err(|err| BillingError::Upstream(format!("encode billing snapshot: {err}")))?;
    write_file_atomic(state_path, &bytes, true)
        .map_err(|err| BillingError::Upstream(format!("persist billing snapshot: {err}")))?;
    // Truncate the sibling journal ONLY after the atomic snapshot rename completes.
    truncate_journal(journal_path)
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

fn serialize_snapshot(snapshot: &BillingSnapshot) -> Value {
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
                "max_seats": c.max_seats,
                "max_repos": c.max_repos,
                "latest_license_id": c.latest_license_id,
            })
        })
        .collect();
    let licenses: Vec<Value> = snapshot.licenses.values().map(license_to_json).collect();
    json!({
        "schema": "pqvcs/billing-state/v1",
        "next_seq": snapshot.next_seq,
        "processed_events": snapshot.processed_events,
        "pilot_by_email_ms": snapshot.pilot_by_email_ms,
        "pilot_by_tenant_ms": snapshot.pilot_by_tenant_ms,
        "customers": customers,
        "licenses": licenses,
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
                    max_seats: item.get("max_seats").and_then(Value::as_u64).unwrap_or(1),
                    max_repos: item.get("max_repos").and_then(Value::as_u64).unwrap_or(1),
                    latest_license_id: latest.to_owned(),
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
    Ok(state)
}
