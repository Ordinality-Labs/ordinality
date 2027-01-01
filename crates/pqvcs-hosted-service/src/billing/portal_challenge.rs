//! Portal email challenge persistence, constant-time MAC verification,
//! expired state purging, and sliding-window rate limiting on [`BillingStore`].

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::PoisonError;

use aws_lc_rs::constant_time;

use super::gcs_store::GcsWriteOutcome;
use super::store::{
    compact_snapshot, BillingState, BillingStore, JournalWriterState, StoreBackend,
    MAX_GCS_CAS_ATTEMPTS,
};
use super::store_codec::{load_gcs_state, serialize_snapshot};
use super::{BillingError, PortalChallengeRecord, PORTAL_AUTH_FAILED_MSG};

impl BillingStore {
    pub(super) fn check_and_record_portal_challenge_request(
        &self,
        email: &str,
        tenant_id_hex: &str,
        now_secs: u64,
        window_secs: u64,
        max_requests: usize,
    ) -> Result<(), BillingError> {
        let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        self.refresh_if_remote();

        let (snapshot_to_persist, exceeded) = {
            let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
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
                (purged.then(|| guard.to_snapshot()), true)
            } else {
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
                (purged.then(|| guard.to_snapshot()), false)
            }
        };

        if let Some(snapshot) = snapshot_to_persist {
            let res = self.persist_portal_snapshot(&snapshot, &mut writer);
            if !exceeded {
                res?;
            }
        }
        if exceeded {
            return Err(BillingError::RateLimited(
                "too many portal authentication requests; please try again later".to_owned(),
            ));
        }
        Ok(())
    }

    pub(super) fn store_portal_challenge(
        &self,
        record: PortalChallengeRecord,
        now_secs: u64,
        window_secs: u64,
    ) -> Result<(), BillingError> {
        self.mutate_portal_and_persist(|state| {
            purge_expired_portal_state(state, now_secs, window_secs);
            state
                .portal_challenges
                .insert(record.tenant_id_hex.clone(), record.clone());
            Ok(())
        })
    }

    pub(super) fn remove_portal_challenge(&self, tenant_id_hex: &str) -> Result<(), BillingError> {
        self.mutate_portal_and_persist(|state| {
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
        let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        self.refresh_if_remote();

        let (outcome, snapshot_to_persist) = {
            let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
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
                (
                    Err(BillingError::RateLimited(
                        "too many portal authentication attempts; please try again later"
                            .to_owned(),
                    )),
                    purged.then(|| guard.to_snapshot()),
                )
            } else {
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
                    (
                        Err(BillingError::Unauthorized(
                            PORTAL_AUTH_FAILED_MSG.to_owned(),
                        )),
                        purged.then(|| guard.to_snapshot()),
                    )
                } else if let Some(challenge) = guard.portal_challenges.get_mut(tenant_id_hex) {
                    if now_secs > challenge.expires_at_secs {
                        guard.portal_challenges.remove(tenant_id_hex);
                        (
                            Err(BillingError::Unauthorized(
                                PORTAL_AUTH_FAILED_MSG.to_owned(),
                            )),
                            Some(guard.to_snapshot()),
                        )
                    } else {
                        let stored_mac = hex::decode(&challenge.code_mac_hex).unwrap_or_default();
                        let mac_ok =
                            constant_time::verify_slices_are_equal(candidate_mac, &stored_mac)
                                .is_ok();
                        let email_ok = challenge.billing_email == email;

                        if mac_ok && email_ok {
                            guard.portal_challenges.remove(tenant_id_hex);
                            (Ok(()), Some(guard.to_snapshot()))
                        } else {
                            challenge.failed_attempts = challenge.failed_attempts.saturating_add(1);
                            if challenge.failed_attempts >= max_failed_per_challenge {
                                guard.portal_challenges.remove(tenant_id_hex);
                            }
                            (
                                Err(BillingError::Unauthorized(
                                    PORTAL_AUTH_FAILED_MSG.to_owned(),
                                )),
                                Some(guard.to_snapshot()),
                            )
                        }
                    }
                } else {
                    let _ = constant_time::verify_slices_are_equal(candidate_mac, &dummy_mac);
                    (
                        Err(BillingError::Unauthorized(
                            PORTAL_AUTH_FAILED_MSG.to_owned(),
                        )),
                        purged.then(|| guard.to_snapshot()),
                    )
                }
            }
        };

        if let Some(snapshot) = snapshot_to_persist {
            let persist_res = self.persist_portal_snapshot(&snapshot, &mut writer);
            if outcome.is_ok() {
                persist_res?;
            }
        }
        outcome
    }

    fn mutate_portal_and_persist<F, T>(&self, mut mutate: F) -> Result<T, BillingError>
    where
        F: FnMut(&mut BillingState) -> Result<T, BillingError>,
    {
        let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        match &self.backend {
            StoreBackend::Memory => {
                let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
                mutate(&mut guard)
            }
            StoreBackend::File {
                state_file,
                journal_file,
            } => {
                let (res, snapshot) = {
                    let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
                    let mut candidate = guard.clone();
                    let res = mutate(&mut candidate)?;
                    let snapshot = candidate.to_snapshot();
                    *guard = candidate;
                    (res, snapshot)
                };
                compact_snapshot(&snapshot, state_file, journal_file)?;
                writer.entries = 0;
                writer.bytes = 0;
                Ok(res)
            }
            StoreBackend::Gcs(client) => {
                for _ in 0..MAX_GCS_CAS_ATTEMPTS {
                    let mut candidate = load_gcs_state(client)?;
                    {
                        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
                        copy_ephemeral_rate_limits(&guard, &mut candidate);
                    }
                    let expected_gen = candidate.gcs_generation;
                    let res = mutate(&mut candidate)?;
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

    fn persist_portal_snapshot(
        &self,
        snapshot: &super::store::BillingSnapshot,
        writer: &mut JournalWriterState,
    ) -> Result<(), BillingError> {
        match &self.backend {
            StoreBackend::Memory => Ok(()),
            StoreBackend::File {
                state_file,
                journal_file,
            } => {
                compact_snapshot(snapshot, state_file, journal_file)?;
                writer.entries = 0;
                writer.bytes = 0;
                Ok(())
            }
            StoreBackend::Gcs(client) => {
                let expected_gen = {
                    let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
                    guard.gcs_generation
                };
                let payload = serialize_snapshot(snapshot);
                let bytes = serde_json::to_vec(&payload).map_err(|err| {
                    BillingError::Upstream(format!("encode billing state: {err}"))
                })?;
                match client.write_state_cas(&bytes, expected_gen)? {
                    GcsWriteOutcome::Written(new_gen) => {
                        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
                        guard.gcs_generation = new_gen;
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

pub(super) fn copy_ephemeral_rate_limits(src: &BillingState, dst: &mut BillingState) {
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
