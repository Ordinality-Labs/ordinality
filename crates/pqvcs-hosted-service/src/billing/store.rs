//! Persistent idempotency, customer subscription, issued license artifact,
//! Pilot rate-limiting, and signed portal session token store.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

use aws_lc_rs::constant_time;

use crate::appliance::write_file_atomic;

use super::gcs_store::{GcsStateClient, GcsStoreConfig, GcsWriteOutcome};
use super::store_codec::{load_gcs_state, load_state_file, serialize_state};
use super::{
    BillingError, CustomerSubscriptionRecord, IssuedLicenseRecord, PortalChallengeRecord,
    PORTAL_AUTH_FAILED_MSG,
};

const MAX_GCS_CAS_ATTEMPTS: usize = 8;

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
    /// Normalized email -> recent portal challenge request timestamps (secs).
    pub(super) portal_challenge_requests_by_email_secs: BTreeMap<String, Vec<u64>>,
    /// `tenant_id_hex` -> recent portal challenge request timestamps (secs).
    pub(super) portal_challenge_requests_by_tenant_secs: BTreeMap<String, Vec<u64>>,
    /// Normalized email -> recent portal auth verification attempt timestamps (secs).
    pub(super) portal_auth_attempts_by_email_secs: BTreeMap<String, Vec<u64>>,
    /// `tenant_id_hex` -> recent portal auth verification attempt timestamps (secs).
    pub(super) portal_auth_attempts_by_tenant_secs: BTreeMap<String, Vec<u64>>,
    /// Monotonic counter for deterministic unique license IDs.
    pub(super) next_seq: u64,
    /// Last observed GCS object generation (`0` means object does not exist yet).
    pub(super) gcs_generation: u64,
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
            && let Ok(mut remote) = load_gcs_state(client)
        {
            copy_ephemeral_rate_limits(guard, &mut remote);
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
                    copy_ephemeral_rate_limits(&guard, &mut candidate);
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
        self.refresh_if_remote(&mut guard);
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
                let _ = self.persist_locked(&mut guard);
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
            self.persist_locked(&mut guard)?;
        }
        Ok(())
    }

    pub(super) fn store_portal_challenge(
        &self,
        record: PortalChallengeRecord,
        now_secs: u64,
        window_secs: u64,
    ) -> Result<(), BillingError> {
        self.mutate_and_persist(|state| {
            purge_expired_portal_state(state, now_secs, window_secs);
            state
                .portal_challenges
                .insert(record.tenant_id_hex.clone(), record.clone());
            Ok(())
        })
    }

    pub(super) fn remove_portal_challenge(&self, tenant_id_hex: &str) -> Result<(), BillingError> {
        self.mutate_and_persist(|state| {
            state.portal_challenges.remove(tenant_id_hex);
            Ok(())
        })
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
        self.refresh_if_remote(&mut guard);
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
                let _ = self.persist_locked(&mut guard);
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
                let _ = self.persist_locked(&mut guard);
            }
            return Err(BillingError::Unauthorized(
                PORTAL_AUTH_FAILED_MSG.to_owned(),
            ));
        }

        let Some(challenge) = guard.portal_challenges.get_mut(tenant_id_hex) else {
            let _ = constant_time::verify_slices_are_equal(candidate_mac, &dummy_mac);
            if purged {
                let _ = self.persist_locked(&mut guard);
            }
            return Err(BillingError::Unauthorized(
                PORTAL_AUTH_FAILED_MSG.to_owned(),
            ));
        };

        if now_secs > challenge.expires_at_secs {
            guard.portal_challenges.remove(tenant_id_hex);
            let _ = self.persist_locked(&mut guard);
            return Err(BillingError::Unauthorized(
                PORTAL_AUTH_FAILED_MSG.to_owned(),
            ));
        }

        let stored_mac = hex::decode(&challenge.code_mac_hex).unwrap_or_default();
        let mac_ok = constant_time::verify_slices_are_equal(candidate_mac, &stored_mac).is_ok();
        let email_ok = challenge.billing_email == email;

        if mac_ok && email_ok {
            guard.portal_challenges.remove(tenant_id_hex);
            self.persist_locked(&mut guard)?;
            return Ok(());
        }

        challenge.failed_attempts = challenge.failed_attempts.saturating_add(1);
        if challenge.failed_attempts >= max_failed_per_challenge {
            guard.portal_challenges.remove(tenant_id_hex);
        }
        let _ = self.persist_locked(&mut guard);
        Err(BillingError::Unauthorized(
            PORTAL_AUTH_FAILED_MSG.to_owned(),
        ))
    }

    fn persist_locked(&self, state: &mut BillingState) -> Result<(), BillingError> {
        match &self.backend {
            StoreBackend::Memory => Ok(()),
            StoreBackend::File(path) => {
                let payload = serialize_state(state);
                let bytes = serde_json::to_vec_pretty(&payload).map_err(|err| {
                    BillingError::Upstream(format!("encode billing state: {err}"))
                })?;
                write_file_atomic(path, &bytes, true)
                    .map_err(|err| BillingError::Upstream(format!("persist billing state: {err}")))
            }
            StoreBackend::Gcs(client) => {
                let payload = serialize_state(state);
                let bytes = serde_json::to_vec_pretty(&payload).map_err(|err| {
                    BillingError::Upstream(format!("encode billing state: {err}"))
                })?;
                match client.write_state_cas(&bytes, state.gcs_generation)? {
                    GcsWriteOutcome::Written(new_gen) => {
                        state.gcs_generation = new_gen;
                        Ok(())
                    }
                    GcsWriteOutcome::PreconditionFailed => Err(BillingError::Upstream(
                        "GCS billing state concurrent modification conflict".to_owned(),
                    )),
                }
            }
        }
    }
}

fn copy_ephemeral_rate_limits(src: &BillingState, dst: &mut BillingState) {
    dst.portal_challenge_requests_by_email_secs =
        src.portal_challenge_requests_by_email_secs.clone();
    dst.portal_challenge_requests_by_tenant_secs =
        src.portal_challenge_requests_by_tenant_secs.clone();
    dst.portal_auth_attempts_by_email_secs = src.portal_auth_attempts_by_email_secs.clone();
    dst.portal_auth_attempts_by_tenant_secs = src.portal_auth_attempts_by_tenant_secs.clone();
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

fn parse_license_seq(license_id: &str) -> u64 {
    license_id
        .rsplit('_')
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}
