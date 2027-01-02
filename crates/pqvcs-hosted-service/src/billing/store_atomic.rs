//! Consolidated atomic CAS and single-refresh operations on [`BillingStore`]
//! for Pilot license issuance, customer portal reads/revocation, and Stripe
//! webhook processing.

use std::sync::atomic::Ordering;
use std::sync::PoisonError;

use super::gcs_store::GcsWriteOutcome;
use super::journal::{append_journal_line, encode_journal_line, JournalRecord};
use super::portal_challenge::evaluate_pilot_challenge_in_state;
use super::store::{
    check_pilot_rate_limit_in_state, check_stripe_tenant_ownership, compact_snapshot, BillingState,
    BillingStore, StoreBackend, MAX_GCS_CAS_ATTEMPTS,
};
use super::store_codec::serialize_snapshot;
use super::{
    BillingError, CustomerSubscriptionRecord, IssuedLicenseRecord, PORTAL_AUTH_FAILED_MSG,
};

/// Inputs for atomic Pilot challenge verification and license issuance.
pub(super) struct AtomicPilotIssuanceParams<'a> {
    pub(super) email: &'a str,
    pub(super) tenant_id_hex: &'a str,
    pub(super) candidate_mac: Option<&'a [u8]>,
    pub(super) client_ip: Option<&'a str>,
    pub(super) now_ms: u64,
    pub(super) pilot_rate_limit_ms: u64,
    pub(super) window_secs: u64,
    pub(super) max_attempts_per_window: usize,
    pub(super) max_attempts_per_ip_window: usize,
    pub(super) max_failed_per_challenge: u32,
    pub(super) tier: &'a str,
    pub(super) max_seats: u64,
    pub(super) max_repos: u64,
    pub(super) expires_at_ms: u64,
}

/// Inputs for atomic Stripe license issuance.
pub(super) struct AtomicStripeIssuanceParams {
    pub(super) event_id: String,
    pub(super) license_prefix: &'static str,
    pub(super) tenant_id_hex: String,
    pub(super) billing_email: String,
    pub(super) tier: String,
    pub(super) max_seats: u64,
    pub(super) max_repos: u64,
    pub(super) issued_at_ms: u64,
    pub(super) expires_at_ms: u64,
    pub(super) source_event: String,
    pub(super) license_text: String,
    pub(super) stripe_customer_id: Option<String>,
    pub(super) stripe_subscription_id: Option<String>,
    pub(super) subscription_status: String,
}

/// Result of atomic Stripe license issuance.
pub(super) enum StripeIssuanceOutcome {
    Issued(IssuedLicenseRecord),
    Duplicate(String),
}

impl BillingStore {
    /// Atomically checks Pilot rate limits, verifies and consumes the Pilot
    /// work-email challenge in constant time, signs the license outside any
    /// `RwLock` guard, allocates `next_seq`, and persists the issuance in a
    /// single GCS CAS cycle (at most 1 conditional GET + 1 CAS POST when warm).
    pub(super) fn issue_pilot_license_atomic<F>(
        &self,
        params: AtomicPilotIssuanceParams<'_>,
        mut sign_license: F,
    ) -> Result<IssuedLicenseRecord, BillingError>
    where
        F: FnMut() -> Result<String, BillingError>,
    {
        let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let now_secs = params.now_ms / 1000;

        match &self.backend {
            StoreBackend::Memory => {
                {
                    let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
                    validate_and_consume_pilot_challenge(&mut guard, &params, now_secs)?;
                }
                let license_text = sign_license()?;
                let seq = self
                    .next_seq
                    .fetch_add(1, Ordering::Relaxed)
                    .saturating_add(1);
                let record = build_pilot_record(&params, seq, license_text);
                let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
                guard.apply_pilot_issuance(record.clone(), params.now_ms, seq);
                Ok(record)
            }
            StoreBackend::File {
                state_file,
                journal_file,
            } => {
                {
                    let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
                    validate_and_consume_pilot_challenge(&mut guard, &params, now_secs)?;
                }
                let license_text = sign_license()?;
                let seq = self
                    .next_seq
                    .fetch_add(1, Ordering::Relaxed)
                    .saturating_add(1);
                let record = build_pilot_record(&params, seq, license_text);
                let entry = JournalRecord::PilotIssuance {
                    next_seq: seq,
                    now_ms: params.now_ms,
                    record: record.clone(),
                };
                let line = encode_journal_line(&entry)?;
                append_journal_line(journal_file, &line)?;
                writer.entries = writer.entries.saturating_add(1);
                writer.bytes = writer.bytes.saturating_add(line.len() as u64);

                let snapshot_to_compact = {
                    let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
                    guard.apply_journal_record(entry)?;
                    if self.should_compact(&writer) {
                        Some(guard.to_snapshot())
                    } else {
                        None
                    }
                };
                if let Some(snapshot) = snapshot_to_compact
                    && compact_snapshot(&snapshot, state_file, journal_file).is_ok()
                {
                    writer.entries = 0;
                    writer.bytes = 0;
                }
                Ok(record)
            }
            StoreBackend::Gcs(client) => {
                let mut cached_license_text: Option<String> = None;
                for attempt in 0..MAX_GCS_CAS_ATTEMPTS {
                    let mut candidate = self.load_gcs_candidate(client, attempt == 0)?;
                    let expected_gen = candidate.gcs_generation;

                    check_pilot_rate_limit_in_state(
                        &candidate,
                        params.email,
                        params.tenant_id_hex,
                        params.now_ms,
                        params.pilot_rate_limit_ms,
                    )?;
                    let Some(candidate_mac) = params.candidate_mac else {
                        return Err(BillingError::InvalidRequest(
                            "challenge_code is required for Pilot trial issuance".to_owned(),
                        ));
                    };

                    let (challenge_res, mutated_persistent) = evaluate_pilot_challenge_in_state(
                        &mut candidate,
                        params.tenant_id_hex,
                        params.email,
                        candidate_mac,
                        params.client_ip,
                        now_secs,
                        params.window_secs,
                        params.max_attempts_per_window,
                        params.max_attempts_per_ip_window,
                        params.max_failed_per_challenge,
                    );

                    if let Err(err) = challenge_res {
                        if mutated_persistent {
                            let payload = serialize_snapshot(&candidate.to_snapshot());
                            let bytes = serde_json::to_vec(&payload).map_err(|enc_err| {
                                BillingError::Upstream(format!("encode billing state: {enc_err}"))
                            })?;
                            match client.write_state_cas(&bytes, expected_gen) {
                                Ok(GcsWriteOutcome::Written { generation, etag }) => {
                                    candidate.gcs_generation = generation;
                                    candidate.gcs_etag = etag;
                                    let mut guard =
                                        self.state.write().unwrap_or_else(PoisonError::into_inner);
                                    *guard = candidate;
                                    return Err(err);
                                }
                                Ok(GcsWriteOutcome::PreconditionFailed) => continue,
                                Err(_) => {
                                    let mut guard =
                                        self.state.write().unwrap_or_else(PoisonError::into_inner);
                                    *guard = candidate;
                                    return Err(err);
                                }
                            }
                        } else {
                            let mut guard =
                                self.state.write().unwrap_or_else(PoisonError::into_inner);
                            *guard = candidate;
                            return Err(err);
                        }
                    }

                    // Challenge verified and consumed in `candidate`; sign ML-DSA-87
                    // license once outside any RwLock guard.
                    let license_text = match &cached_license_text {
                        Some(text) => text.clone(),
                        None => {
                            let signed = sign_license()?;
                            cached_license_text = Some(signed.clone());
                            signed
                        }
                    };
                    let seq = candidate
                        .next_seq
                        .max(self.next_seq.load(Ordering::Relaxed))
                        .saturating_add(1);
                    let record = build_pilot_record(&params, seq, license_text);
                    candidate.apply_pilot_issuance(record.clone(), params.now_ms, seq);

                    let payload = serialize_snapshot(&candidate.to_snapshot());
                    let bytes = serde_json::to_vec(&payload).map_err(|err| {
                        BillingError::Upstream(format!("encode billing state: {err}"))
                    })?;
                    match client.write_state_cas(&bytes, expected_gen)? {
                        GcsWriteOutcome::Written { generation, etag } => {
                            candidate.gcs_generation = generation;
                            candidate.gcs_etag = etag;
                            self.next_seq
                                .fetch_max(candidate.next_seq, Ordering::Relaxed);
                            let mut guard =
                                self.state.write().unwrap_or_else(PoisonError::into_inner);
                            *guard = candidate;
                            return Ok(record);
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

    /// Authorizes a portal bearer token and lists all licenses for the tenant
    /// after a single conditional remote refresh.
    pub(super) fn authorize_and_list_licenses(
        &self,
        email: &str,
        tenant_id_hex: &str,
        token_session_version: u64,
    ) -> Result<Vec<IssuedLicenseRecord>, BillingError> {
        self.refresh_if_remote();
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        authorize_customer_in_state(&guard, email, tenant_id_hex, token_session_version)?;
        let Some(ids) = guard.licenses_by_tenant.get(tenant_id_hex) else {
            return Ok(Vec::new());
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
        Ok(items)
    }

    /// Authorizes a portal bearer token and fetches a specific license for the
    /// tenant after a single conditional remote refresh.
    pub(super) fn authorize_and_get_license(
        &self,
        email: &str,
        tenant_id_hex: &str,
        token_session_version: u64,
        license_id: &str,
    ) -> Result<IssuedLicenseRecord, BillingError> {
        self.refresh_if_remote();
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        authorize_customer_in_state(&guard, email, tenant_id_hex, token_session_version)?;
        guard
            .licenses
            .get(license_id)
            .filter(|rec| rec.tenant_id_hex == tenant_id_hex)
            .cloned()
            .ok_or_else(|| BillingError::NotFound(format!("license `{license_id}` not found")))
    }

    /// Authorizes a portal bearer token and atomically revokes all active
    /// sessions for the tenant in a single CAS cycle.
    pub(super) fn authorize_and_revoke_sessions(
        &self,
        email: &str,
        tenant_id_hex: &str,
        token_session_version: u64,
    ) -> Result<u64, BillingError> {
        let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);

        match &self.backend {
            StoreBackend::Memory => {
                let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
                let customer = authorize_customer_in_state(
                    &guard,
                    email,
                    tenant_id_hex,
                    token_session_version,
                )?;
                let next_version = customer.session_version.saturating_add(1);
                guard.apply_journal_record(JournalRecord::SessionRevoked {
                    tenant_id_hex: tenant_id_hex.to_owned(),
                    session_version: next_version,
                })?;
                Ok(next_version)
            }
            StoreBackend::File {
                state_file,
                journal_file,
            } => {
                let next_version = {
                    let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
                    let customer = authorize_customer_in_state(
                        &guard,
                        email,
                        tenant_id_hex,
                        token_session_version,
                    )?;
                    customer.session_version.saturating_add(1)
                };
                let entry = JournalRecord::SessionRevoked {
                    tenant_id_hex: tenant_id_hex.to_owned(),
                    session_version: next_version,
                };
                let line = encode_journal_line(&entry)?;
                append_journal_line(journal_file, &line)?;
                writer.entries = writer.entries.saturating_add(1);
                writer.bytes = writer.bytes.saturating_add(line.len() as u64);

                let snapshot_to_compact = {
                    let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
                    guard.apply_journal_record(entry)?;
                    if self.should_compact(&writer) {
                        Some(guard.to_snapshot())
                    } else {
                        None
                    }
                };
                if let Some(snapshot) = snapshot_to_compact
                    && compact_snapshot(&snapshot, state_file, journal_file).is_ok()
                {
                    writer.entries = 0;
                    writer.bytes = 0;
                }
                Ok(next_version)
            }
            StoreBackend::Gcs(client) => {
                for attempt in 0..MAX_GCS_CAS_ATTEMPTS {
                    let mut candidate = self.load_gcs_candidate(client, attempt == 0)?;
                    let expected_gen = candidate.gcs_generation;
                    let customer = authorize_customer_in_state(
                        &candidate,
                        email,
                        tenant_id_hex,
                        token_session_version,
                    )?;
                    let next_version = customer.session_version.saturating_add(1);
                    candidate.apply_journal_record(JournalRecord::SessionRevoked {
                        tenant_id_hex: tenant_id_hex.to_owned(),
                        session_version: next_version,
                    })?;
                    let payload = serialize_snapshot(&candidate.to_snapshot());
                    let bytes = serde_json::to_vec(&payload).map_err(|err| {
                        BillingError::Upstream(format!("encode billing state: {err}"))
                    })?;
                    match client.write_state_cas(&bytes, expected_gen)? {
                        GcsWriteOutcome::Written { generation, etag } => {
                            candidate.gcs_generation = generation;
                            candidate.gcs_etag = etag;
                            let mut guard =
                                self.state.write().unwrap_or_else(PoisonError::into_inner);
                            *guard = candidate;
                            return Ok(next_version);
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

    /// Reads `processed_events` from the current in-memory state without
    /// triggering another remote refresh (caller already called `refresh_if_remote`).
    pub(super) fn lookup_processed_event_cached(&self, event_id: &str) -> Option<String> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard.processed_events.get(event_id).cloned()
    }

    /// Looks up a customer by Stripe subscription ID, Stripe customer ID, or
    /// tenant ID in a single read lock without triggering another remote refresh.
    pub(super) fn find_customer_cached(
        &self,
        sub_id: Option<&str>,
        cust_id: Option<&str>,
        tenant_id_hex: Option<&str>,
    ) -> Option<CustomerSubscriptionRecord> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(id) = sub_id
            && let Some(tenant) = guard.customers_by_subscription.get(id)
            && let Some(rec) = guard.customers.get(tenant)
        {
            return Some(rec.clone());
        }
        if let Some(id) = cust_id
            && let Some(tenant) = guard.customers_by_stripe_id.get(id)
            && let Some(rec) = guard.customers.get(tenant)
        {
            return Some(rec.clone());
        }
        if let Some(tenant) = tenant_id_hex
            && let Some(rec) = guard.customers.get(tenant)
        {
            return Some(rec.clone());
        }
        None
    }

    /// Atomically allocates `next_seq` and persists a Stripe license issuance.
    /// Expects the caller to have already called `refresh_if_remote()` once;
    /// on GCS attempt 0 writes directly against the refreshed generation and
    /// reloads on HTTP 412 (returning [`StripeIssuanceOutcome::Duplicate`] if
    /// another instance already processed `event_id`).
    pub(super) fn record_stripe_issuance_atomic(
        &self,
        params: AtomicStripeIssuanceParams,
    ) -> Result<StripeIssuanceOutcome, BillingError> {
        let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);

        match &self.backend {
            StoreBackend::Memory => {
                let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
                if let Some(existing) = guard.processed_events.get(&params.event_id) {
                    return Ok(StripeIssuanceOutcome::Duplicate(existing.clone()));
                }
                check_stripe_tenant_ownership(
                    &guard,
                    &params.tenant_id_hex,
                    &params.billing_email,
                )?;
                let seq = self
                    .next_seq
                    .fetch_add(1, Ordering::Relaxed)
                    .saturating_add(1);
                let record = build_stripe_record(&params, seq);
                guard.apply_journal_record(JournalRecord::StripeIssuance {
                    next_seq: seq,
                    event_id: params.event_id,
                    stripe_customer_id: params.stripe_customer_id,
                    stripe_subscription_id: params.stripe_subscription_id,
                    subscription_status: params.subscription_status,
                    record: record.clone(),
                })?;
                Ok(StripeIssuanceOutcome::Issued(record))
            }
            StoreBackend::File {
                state_file,
                journal_file,
            } => {
                {
                    let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
                    if let Some(existing) = guard.processed_events.get(&params.event_id) {
                        return Ok(StripeIssuanceOutcome::Duplicate(existing.clone()));
                    }
                    check_stripe_tenant_ownership(
                        &guard,
                        &params.tenant_id_hex,
                        &params.billing_email,
                    )?;
                }
                let seq = self
                    .next_seq
                    .fetch_add(1, Ordering::Relaxed)
                    .saturating_add(1);
                let record = build_stripe_record(&params, seq);
                let entry = JournalRecord::StripeIssuance {
                    next_seq: seq,
                    event_id: params.event_id,
                    stripe_customer_id: params.stripe_customer_id,
                    stripe_subscription_id: params.stripe_subscription_id,
                    subscription_status: params.subscription_status,
                    record: record.clone(),
                };
                let line = encode_journal_line(&entry)?;
                append_journal_line(journal_file, &line)?;
                writer.entries = writer.entries.saturating_add(1);
                writer.bytes = writer.bytes.saturating_add(line.len() as u64);

                let snapshot_to_compact = {
                    let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
                    guard.apply_journal_record(entry)?;
                    if self.should_compact(&writer) {
                        Some(guard.to_snapshot())
                    } else {
                        None
                    }
                };
                if let Some(snapshot) = snapshot_to_compact
                    && compact_snapshot(&snapshot, state_file, journal_file).is_ok()
                {
                    writer.entries = 0;
                    writer.bytes = 0;
                }
                Ok(StripeIssuanceOutcome::Issued(record))
            }
            StoreBackend::Gcs(client) => {
                for attempt in 0..MAX_GCS_CAS_ATTEMPTS {
                    let mut candidate = if attempt == 0 {
                        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
                        guard.clone()
                    } else {
                        self.load_gcs_candidate(client, false)?
                    };
                    if let Some(existing) = candidate.processed_events.get(&params.event_id) {
                        let dup = existing.clone();
                        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
                        *guard = candidate;
                        return Ok(StripeIssuanceOutcome::Duplicate(dup));
                    }
                    check_stripe_tenant_ownership(
                        &candidate,
                        &params.tenant_id_hex,
                        &params.billing_email,
                    )?;
                    let expected_gen = candidate.gcs_generation;
                    let seq = candidate
                        .next_seq
                        .max(self.next_seq.load(Ordering::Relaxed))
                        .saturating_add(1);
                    let record = build_stripe_record(&params, seq);
                    candidate.apply_journal_record(JournalRecord::StripeIssuance {
                        next_seq: seq,
                        event_id: params.event_id.clone(),
                        stripe_customer_id: params.stripe_customer_id.clone(),
                        stripe_subscription_id: params.stripe_subscription_id.clone(),
                        subscription_status: params.subscription_status.clone(),
                        record: record.clone(),
                    })?;
                    let payload = serialize_snapshot(&candidate.to_snapshot());
                    let bytes = serde_json::to_vec(&payload).map_err(|err| {
                        BillingError::Upstream(format!("encode billing state: {err}"))
                    })?;
                    match client.write_state_cas(&bytes, expected_gen)? {
                        GcsWriteOutcome::Written { generation, etag } => {
                            candidate.gcs_generation = generation;
                            candidate.gcs_etag = etag;
                            self.next_seq
                                .fetch_max(candidate.next_seq, Ordering::Relaxed);
                            let mut guard =
                                self.state.write().unwrap_or_else(PoisonError::into_inner);
                            *guard = candidate;
                            return Ok(StripeIssuanceOutcome::Issued(record));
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

    /// Records a Stripe subscription status update, skipping a redundant
    /// initial GCS GET when the caller already refreshed state.
    pub(super) fn record_subscription_status_cached(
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
        self.persist_and_apply(entry, true)
    }
}

fn validate_and_consume_pilot_challenge(
    state: &mut BillingState,
    params: &AtomicPilotIssuanceParams<'_>,
    now_secs: u64,
) -> Result<(), BillingError> {
    check_pilot_rate_limit_in_state(
        state,
        params.email,
        params.tenant_id_hex,
        params.now_ms,
        params.pilot_rate_limit_ms,
    )?;
    let Some(candidate_mac) = params.candidate_mac else {
        return Err(BillingError::InvalidRequest(
            "challenge_code is required for Pilot trial issuance".to_owned(),
        ));
    };
    let (res, _) = evaluate_pilot_challenge_in_state(
        state,
        params.tenant_id_hex,
        params.email,
        candidate_mac,
        params.client_ip,
        now_secs,
        params.window_secs,
        params.max_attempts_per_window,
        params.max_attempts_per_ip_window,
        params.max_failed_per_challenge,
    );
    res
}

fn authorize_customer_in_state<'a>(
    state: &'a BillingState,
    email: &str,
    tenant_id_hex: &str,
    token_session_version: u64,
) -> Result<&'a CustomerSubscriptionRecord, BillingError> {
    let customer = state
        .customers
        .get(tenant_id_hex)
        .ok_or_else(|| BillingError::Unauthorized(PORTAL_AUTH_FAILED_MSG.to_owned()))?;
    if customer.billing_email != email || customer.session_version != token_session_version {
        return Err(BillingError::Unauthorized(
            "portal session has been revoked or ownership changed".to_owned(),
        ));
    }
    Ok(customer)
}

fn build_pilot_record(
    params: &AtomicPilotIssuanceParams<'_>,
    seq: u64,
    license_text: String,
) -> IssuedLicenseRecord {
    IssuedLicenseRecord {
        license_id: format!("lic_pilot_{seq:06}"),
        tenant_id_hex: params.tenant_id_hex.to_owned(),
        billing_email: params.email.to_owned(),
        tier: params.tier.to_owned(),
        max_seats: params.max_seats,
        max_repos: params.max_repos,
        issued_at_ms: params.now_ms,
        expires_at_ms: params.expires_at_ms,
        source_event: "pilot-trial".to_owned(),
        license_text,
    }
}

fn build_stripe_record(params: &AtomicStripeIssuanceParams, seq: u64) -> IssuedLicenseRecord {
    IssuedLicenseRecord {
        license_id: format!("lic_{}_{seq:06}", params.license_prefix),
        tenant_id_hex: params.tenant_id_hex.clone(),
        billing_email: params.billing_email.clone(),
        tier: params.tier.clone(),
        max_seats: params.max_seats,
        max_repos: params.max_repos,
        issued_at_ms: params.issued_at_ms,
        expires_at_ms: params.expires_at_ms,
        source_event: params.source_event.clone(),
        license_text: params.license_text.clone(),
    }
}
