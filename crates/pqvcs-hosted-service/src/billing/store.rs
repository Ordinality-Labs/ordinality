//! Persistent idempotency, customer subscription, issued license artifact,
//! Pilot rate-limiting, and signed portal session token store.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError, RwLock};

use crate::appliance::write_file_atomic;

use super::gcs_store::{GcsStateClient, GcsStoreConfig, GcsWriteOutcome};
use super::journal::{
    append_journal_line, encode_journal_line, journal_path_for, replay_journal, truncate_journal,
    JournalRecord,
};
use super::portal_challenge::copy_ephemeral_rate_limits;
use super::store_codec::{load_gcs_state, load_state_file, serialize_snapshot};
use super::{
    BillingError, CustomerSubscriptionRecord, IssuedLicenseRecord, PortalChallengeRecord,
    DEFAULT_JOURNAL_COMPACT_BYTES, DEFAULT_JOURNAL_COMPACT_ENTRIES,
};

pub(super) const MAX_GCS_CAS_ATTEMPTS: usize = 8;

#[derive(Debug, Default, Clone)]
pub(super) struct BillingState {
    /// Stripe webhook `event.id` -> issued `license_id` (or `status:<state>`) for idempotent retries.
    pub(super) processed_events: BTreeMap<String, String>,
    /// `tenant_id_hex` -> customer/subscription binding.
    pub(super) customers: BTreeMap<String, CustomerSubscriptionRecord>,
    /// `license_id` -> signed `license.txt` artifact.
    pub(super) licenses: BTreeMap<String, IssuedLicenseRecord>,
    /// Normalized work email -> last Pilot issuance timestamp (ms).
    pub(super) pilot_by_email_ms: BTreeMap<String, u64>,
    /// `tenant_id_hex` -> last Pilot issuance timestamp (ms).
    pub(super) pilot_by_tenant_ms: BTreeMap<String, u64>,
    /// `tenant_id_hex` -> active single-use portal email challenge (keyed MAC only).
    pub(super) portal_challenges: BTreeMap<String, PortalChallengeRecord>,
    /// `tenant_id_hex` -> active single-use Pilot work-email challenge (keyed MAC only).
    pub(super) pilot_challenges: BTreeMap<String, PortalChallengeRecord>,
    /// Normalized email -> recent portal/pilot challenge request timestamps (secs).
    pub(super) portal_challenge_requests_by_email_secs: BTreeMap<String, Vec<u64>>,
    /// `tenant_id_hex` -> recent portal/pilot challenge request timestamps (secs).
    pub(super) portal_challenge_requests_by_tenant_secs: BTreeMap<String, Vec<u64>>,
    /// Client IP -> recent portal/pilot challenge request timestamps (secs).
    pub(super) portal_challenge_requests_by_ip_secs: BTreeMap<String, Vec<u64>>,
    /// Normalized email -> recent portal/pilot auth verification attempt timestamps (secs).
    pub(super) portal_auth_attempts_by_email_secs: BTreeMap<String, Vec<u64>>,
    /// `tenant_id_hex` -> recent portal/pilot auth verification attempt timestamps (secs).
    pub(super) portal_auth_attempts_by_tenant_secs: BTreeMap<String, Vec<u64>>,
    /// Client IP -> recent portal/pilot auth verification attempt timestamps (secs).
    pub(super) portal_auth_attempts_by_ip_secs: BTreeMap<String, Vec<u64>>,
    /// Monotonic counter for deterministic unique license IDs.
    pub(super) next_seq: u64,
    /// Last observed GCS object generation (`0` means object does not exist yet).
    pub(super) gcs_generation: u64,
    /// Secondary index: `stripe_subscription_id` -> `tenant_id_hex`.
    customers_by_subscription: HashMap<String, String>,
    /// Secondary index: `stripe_customer_id` -> `tenant_id_hex`.
    customers_by_stripe_id: HashMap<String, String>,
    /// Secondary index: `tenant_id_hex` -> list of `license_id`s.
    licenses_by_tenant: HashMap<String, Vec<String>>,
}

/// Owned copy of persisted billing fields taken briefly under lock for
/// off-lock snapshot serialization and atomic compaction.
pub(super) struct BillingSnapshot {
    pub(super) processed_events: BTreeMap<String, String>,
    pub(super) customers: BTreeMap<String, CustomerSubscriptionRecord>,
    pub(super) licenses: BTreeMap<String, IssuedLicenseRecord>,
    pub(super) pilot_by_email_ms: BTreeMap<String, u64>,
    pub(super) pilot_by_tenant_ms: BTreeMap<String, u64>,
    pub(super) portal_challenges: BTreeMap<String, PortalChallengeRecord>,
    pub(super) pilot_challenges: BTreeMap<String, PortalChallengeRecord>,
    pub(super) next_seq: u64,
}

impl BillingState {
    pub(super) fn to_snapshot(&self) -> BillingSnapshot {
        BillingSnapshot {
            processed_events: self.processed_events.clone(),
            customers: self.customers.clone(),
            licenses: self.licenses.clone(),
            pilot_by_email_ms: self.pilot_by_email_ms.clone(),
            pilot_by_tenant_ms: self.pilot_by_tenant_ms.clone(),
            portal_challenges: self.portal_challenges.clone(),
            pilot_challenges: self.pilot_challenges.clone(),
            next_seq: self.next_seq,
        }
    }

    pub(super) fn upsert_customer(&mut self, customer: CustomerSubscriptionRecord) {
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

    pub(super) fn upsert_license(&mut self, record: IssuedLicenseRecord) {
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
        self.next_seq = self
            .next_seq
            .max(next_seq)
            .max(parse_license_seq(&record.license_id));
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
            subscription_status: "trialing".to_owned(),
            max_seats: record.max_seats,
            max_repos: record.max_repos,
            latest_license_id: record.license_id.clone(),
            session_version: 0,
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
        subscription_status: String,
        next_seq: u64,
    ) {
        self.next_seq = self
            .next_seq
            .max(next_seq)
            .max(parse_license_seq(&record.license_id));
        let prev = self.customers.get(&record.tenant_id_hex).cloned();
        let billing_email = if record.billing_email.is_empty() {
            prev.as_ref()
                .map(|p| p.billing_email.clone())
                .unwrap_or_default()
        } else {
            record.billing_email.clone()
        };
        let session_version = match prev.as_ref() {
            Some(p) if !p.billing_email.is_empty() && p.billing_email != billing_email => {
                p.session_version.saturating_add(1)
            }
            Some(p) => p.session_version,
            None => 0,
        };
        let customer = CustomerSubscriptionRecord {
            tenant_id_hex: record.tenant_id_hex.clone(),
            billing_email,
            stripe_customer_id: stripe_customer_id
                .or_else(|| prev.as_ref().and_then(|p| p.stripe_customer_id.clone())),
            stripe_subscription_id: stripe_subscription_id
                .or_else(|| prev.as_ref().and_then(|p| p.stripe_subscription_id.clone())),
            tier: record.tier.clone(),
            subscription_status,
            max_seats: record.max_seats,
            max_repos: record.max_repos,
            latest_license_id: record.license_id.clone(),
            session_version,
        };
        self.processed_events
            .insert(event_id, record.license_id.clone());
        self.upsert_customer(customer);
        self.upsert_license(record);
    }

    fn apply_subscription_status(
        &mut self,
        event_id: String,
        tenant_id_hex: String,
        stripe_customer_id: Option<String>,
        stripe_subscription_id: Option<String>,
        subscription_status: String,
    ) {
        let prev = self.customers.get(&tenant_id_hex).cloned();
        let customer = CustomerSubscriptionRecord {
            tenant_id_hex,
            billing_email: prev
                .as_ref()
                .map(|p| p.billing_email.clone())
                .unwrap_or_default(),
            stripe_customer_id: stripe_customer_id
                .or_else(|| prev.as_ref().and_then(|p| p.stripe_customer_id.clone())),
            stripe_subscription_id: stripe_subscription_id
                .or_else(|| prev.as_ref().and_then(|p| p.stripe_subscription_id.clone())),
            tier: prev
                .as_ref()
                .map(|p| p.tier.clone())
                .unwrap_or_else(|| "team".to_owned()),
            subscription_status: subscription_status.clone(),
            max_seats: prev.as_ref().map(|p| p.max_seats).unwrap_or(0),
            max_repos: prev.as_ref().map(|p| p.max_repos).unwrap_or(0),
            latest_license_id: prev
                .as_ref()
                .map(|p| p.latest_license_id.clone())
                .unwrap_or_default(),
            session_version: prev.as_ref().map(|p| p.session_version).unwrap_or(0),
        };
        self.processed_events
            .insert(event_id, format!("status:{subscription_status}"));
        self.upsert_customer(customer);
    }

    fn apply_session_revoked(&mut self, tenant_id_hex: String, session_version: u64) {
        if let Some(customer) = self.customers.get_mut(&tenant_id_hex) {
            customer.session_version = customer.session_version.max(session_version);
        }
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
                subscription_status,
                record,
            } => self.apply_stripe_issuance(
                event_id,
                record,
                stripe_customer_id,
                stripe_subscription_id,
                subscription_status,
                next_seq,
            ),
            JournalRecord::SubscriptionStatus {
                event_id,
                tenant_id_hex,
                stripe_customer_id,
                stripe_subscription_id,
                subscription_status,
            } => self.apply_subscription_status(
                event_id,
                tenant_id_hex,
                stripe_customer_id,
                stripe_subscription_id,
                subscription_status,
            ),
            JournalRecord::SessionRevoked {
                tenant_id_hex,
                session_version,
            } => self.apply_session_revoked(tenant_id_hex, session_version),
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct JournalWriterState {
    pub(super) entries: usize,
    pub(super) bytes: u64,
}

pub(super) enum StoreBackend {
    Memory,
    File {
        state_file: PathBuf,
        journal_file: PathBuf,
    },
    Gcs(GcsStateClient),
}

/// Thread-safe store for billing state backed by an append-only sibling
/// journal (with periodic atomic JSON snapshot compaction), durable GCS
/// optimistic concurrency, and `RwLock`-guarded secondary indexes.
pub struct BillingStore {
    pub(super) backend: StoreBackend,
    compact_max_entries: usize,
    compact_max_bytes: u64,
    pub(super) next_seq: AtomicU64,
    pub(super) writer: Mutex<JournalWriterState>,
    pub(super) state: RwLock<BillingState>,
}

impl BillingStore {
    /// Opens an in-memory, file-backed, or GCS-backed billing store with
    /// default compaction thresholds.
    #[allow(dead_code)]
    pub fn open(
        state_file: Option<PathBuf>,
        gcs_store: Option<GcsStoreConfig>,
    ) -> Result<Self, BillingError> {
        Self::open_with_compaction(
            state_file,
            gcs_store,
            DEFAULT_JOURNAL_COMPACT_ENTRIES,
            DEFAULT_JOURNAL_COMPACT_BYTES,
        )
    }

    /// Opens an in-memory, file-backed, or GCS-backed billing store with
    /// explicit journal compaction thresholds.
    pub(super) fn open_with_compaction(
        state_file: Option<PathBuf>,
        gcs_store: Option<GcsStoreConfig>,
        compact_max_entries: usize,
        compact_max_bytes: u64,
    ) -> Result<Self, BillingError> {
        let mut writer_state = JournalWriterState::default();
        let (backend, mut state) = if let Some(gcs_cfg) = gcs_store {
            let client = GcsStateClient::new(gcs_cfg)?;
            let state = load_gcs_state(&client)?;
            (StoreBackend::Gcs(client), state)
        } else if let Some(path) = state_file {
            let state = if path.is_file() {
                load_state_file(&path)?
            } else {
                BillingState::default()
            };
            let journal_file = journal_path_for(&path);
            (
                StoreBackend::File {
                    state_file: path,
                    journal_file,
                },
                state,
            )
        } else {
            (StoreBackend::Memory, BillingState::default())
        };
        if let StoreBackend::File { journal_file, .. } = &backend
            && journal_file.is_file()
        {
            let replayed = replay_journal(journal_file)?;
            for rec in replayed.records {
                state.apply_journal_record(rec);
            }
            writer_state.entries = replayed.entries;
            writer_state.bytes = replayed.bytes;
        }
        let next_seq = AtomicU64::new(state.next_seq);
        Ok(Self {
            backend,
            compact_max_entries,
            compact_max_bytes,
            next_seq,
            writer: Mutex::new(writer_state),
            state: RwLock::new(state),
        })
    }

    pub(super) fn refresh_if_remote(&self) {
        if let StoreBackend::Gcs(client) = &self.backend
            && let Ok(mut remote) = load_gcs_state(client)
        {
            self.next_seq.fetch_max(remote.next_seq, Ordering::Relaxed);
            let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
            copy_ephemeral_rate_limits(&guard, &mut remote);
            *guard = remote;
        }
    }

    pub(super) fn lookup_processed_event(&self, event_id: &str) -> Option<String> {
        self.refresh_if_remote();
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
        self.refresh_if_remote();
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
        self.refresh_if_remote();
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
        subscription_status: &str,
    ) -> Result<(), BillingError> {
        let next_seq = self.next_seq.load(Ordering::Relaxed);
        let entry = JournalRecord::StripeIssuance {
            next_seq,
            event_id,
            stripe_customer_id,
            stripe_subscription_id,
            subscription_status: subscription_status.to_owned(),
            record,
        };
        self.persist_and_apply(entry)
    }

    pub(super) fn record_subscription_status(
        &self,
        event_id: String,
        tenant_id_hex: &str,
        stripe_customer_id: Option<String>,
        stripe_subscription_id: Option<String>,
        subscription_status: &str,
    ) -> Result<(), BillingError> {
        let entry = JournalRecord::SubscriptionStatus {
            event_id,
            tenant_id_hex: tenant_id_hex.to_owned(),
            stripe_customer_id,
            stripe_subscription_id,
            subscription_status: subscription_status.to_owned(),
        };
        self.persist_and_apply(entry)
    }

    pub(super) fn revoke_customer_sessions(
        &self,
        tenant_id_hex: &str,
        expected_email: &str,
    ) -> Result<u64, BillingError> {
        self.refresh_if_remote();
        let next_version = {
            let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
            let customer = guard.customers.get(tenant_id_hex).ok_or_else(|| {
                BillingError::Unauthorized("portal session has been revoked".to_owned())
            })?;
            if customer.billing_email != expected_email {
                return Err(BillingError::Unauthorized(
                    "portal session has been revoked".to_owned(),
                ));
            }
            customer.session_version.saturating_add(1)
        };
        let entry = JournalRecord::SessionRevoked {
            tenant_id_hex: tenant_id_hex.to_owned(),
            session_version: next_version,
        };
        self.persist_and_apply(entry)?;
        Ok(next_version)
    }

    pub(super) fn find_customer_by_tenant(
        &self,
        tenant_id_hex: &str,
    ) -> Option<CustomerSubscriptionRecord> {
        self.refresh_if_remote();
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard.customers.get(tenant_id_hex).cloned()
    }

    pub(super) fn find_customer_by_subscription(
        &self,
        subscription_id: &str,
    ) -> Option<CustomerSubscriptionRecord> {
        self.refresh_if_remote();
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let tenant_id = guard.customers_by_subscription.get(subscription_id)?;
        guard.customers.get(tenant_id).cloned()
    }

    pub(super) fn find_customer_by_stripe_id(
        &self,
        customer_id: &str,
    ) -> Option<CustomerSubscriptionRecord> {
        self.refresh_if_remote();
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let tenant_id = guard.customers_by_stripe_id.get(customer_id)?;
        guard.customers.get(tenant_id).cloned()
    }

    pub(super) fn list_licenses_for_tenant(&self, tenant_id_hex: &str) -> Vec<IssuedLicenseRecord> {
        self.refresh_if_remote();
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
        self.refresh_if_remote();
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .licenses
            .get(license_id)
            .filter(|rec| rec.tenant_id_hex == tenant_id_hex)
            .cloned()
    }

    fn persist_and_apply(&self, entry: JournalRecord) -> Result<(), BillingError> {
        let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);

        match &self.backend {
            StoreBackend::Memory => {
                let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
                check_pilot_conflict(&guard, &entry)?;
                guard.apply_journal_record(entry);
                Ok(())
            }
            StoreBackend::File {
                state_file,
                journal_file,
            } => {
                {
                    let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
                    check_pilot_conflict(&guard, &entry)?;
                }

                // 1. Serialize and durably append the incremental journal record BEFORE
                //    acquiring the RwLock write guard so readers never stall on disk I/O
                //    and failed writes never mutate in-memory state.
                let line = encode_journal_line(&entry)?;
                append_journal_line(journal_file, &line)?;
                writer.entries = writer.entries.saturating_add(1);
                writer.bytes = writer.bytes.saturating_add(line.len() as u64);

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
                if let Some(snapshot) = snapshot_to_compact
                    && compact_snapshot(&snapshot, state_file, journal_file).is_ok()
                {
                    writer.entries = 0;
                    writer.bytes = 0;
                }

                Ok(())
            }
            StoreBackend::Gcs(client) => {
                for _ in 0..MAX_GCS_CAS_ATTEMPTS {
                    let mut candidate = load_gcs_state(client)?;
                    {
                        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
                        copy_ephemeral_rate_limits(&guard, &mut candidate);
                    }
                    let expected_gen = candidate.gcs_generation;
                    check_pilot_conflict(&candidate, &entry)?;
                    candidate.apply_journal_record(entry.clone());
                    let payload = serialize_snapshot(&candidate.to_snapshot());
                    let bytes = serde_json::to_vec(&payload).map_err(|err| {
                        BillingError::Upstream(format!("encode billing state: {err}"))
                    })?;
                    match client.write_state_cas(&bytes, expected_gen)? {
                        GcsWriteOutcome::Written(new_gen) => {
                            candidate.gcs_generation = new_gen;
                            self.next_seq
                                .fetch_max(candidate.next_seq, Ordering::Relaxed);
                            let mut guard =
                                self.state.write().unwrap_or_else(PoisonError::into_inner);
                            *guard = candidate;
                            return Ok(());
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

    fn should_compact(&self, writer: &JournalWriterState) -> bool {
        let entries_hit =
            self.compact_max_entries > 0 && writer.entries >= self.compact_max_entries;
        let bytes_hit = self.compact_max_bytes > 0 && writer.bytes >= self.compact_max_bytes;
        entries_hit || bytes_hit
    }
}

fn check_pilot_conflict(state: &BillingState, entry: &JournalRecord) -> Result<(), BillingError> {
    if let JournalRecord::PilotIssuance { record, .. } = entry
        && state.customers.contains_key(&record.tenant_id_hex)
    {
        return Err(BillingError::Conflict(
            "a billing record already exists for this tenant ID".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn compact_snapshot(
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

fn parse_license_seq(license_id: &str) -> u64 {
    license_id
        .rsplit('_')
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}
