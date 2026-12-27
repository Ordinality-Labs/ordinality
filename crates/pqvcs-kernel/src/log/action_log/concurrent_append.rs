//! Off-lock verification, identity signer-mirror lookup, and single-flight
//! delegation cache loading for [`ConcurrentActionLog`].

use std::sync::{Arc, Mutex};

use super::concurrent::{ConcurrentActionLog, DelegationLoadMap};
use super::waiter::{DelegationLoadFlight, VerifiedAppend};
use crate::crypto::sign::ParsedVerifyKey;
use crate::crypto::Signature;
use crate::error::{DelegationError, KernelError};
use crate::log::authorize::{
    authorize_decoded_delegation, authorize_decoded_direct_action, decode_identity_entry,
    decode_repo_entry, preverify_cached_delegated_action, verify_decoded_identity_with_key,
    verify_decoded_payload, verify_stored_delegation, DecodedIdentityEntry, DecodedRepoEntry,
    ParsedKeyCacheRef, PreverifiedIdentityEntry, VerifiedDelegation,
    DEFAULT_DELEGATION_CACHE_CAPACITY,
};
use crate::log::{KeyResolver, LogStorage, ServerEnvelope};
use crate::record::{SignedHeader, SignedRecord};

enum DelegationLookup {
    Verified(Arc<VerifiedDelegation>),
    FallbackExclusive,
}

/// Removes an in-flight delegation load slot and wakes all waiting peer callers
/// on drop (whether via error, fallback, or panic), preventing waiter hangs.
struct DelegationFlightGuard<'a> {
    loads: &'a Mutex<DelegationLoadMap>,
    delegation_id: Vec<u8>,
    flight: Arc<DelegationLoadFlight>,
    completed: bool,
}

impl<'a> DelegationFlightGuard<'a> {
    fn new(
        loads: &'a Mutex<DelegationLoadMap>,
        delegation_id: Vec<u8>,
        flight: Arc<DelegationLoadFlight>,
    ) -> Self {
        Self {
            loads,
            delegation_id,
            flight,
            completed: false,
        }
    }

    fn remove_slot(&self) {
        let mut loads = match self.loads.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if loads
            .get(&self.delegation_id)
            .is_some_and(|cur| Arc::ptr_eq(cur, &self.flight))
        {
            loads.remove(&self.delegation_id);
        }
    }

    fn finish_ok(mut self, del: Arc<VerifiedDelegation>) {
        self.remove_slot();
        self.flight.complete_ready(del);
        self.completed = true;
    }
}

impl Drop for DelegationFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.remove_slot();
            self.flight.complete_failed();
        }
    }
}

impl<S: LogStorage> ConcurrentActionLog<S> {
    /// Eagerly verifies and caches stored delegations (for example after
    /// [`super::ActionLog::open`]) using `keys` at `identity_position`.
    ///
    /// Verification runs outside the log lock. Stored delegations that cannot
    /// be verified with `keys` at `identity_position` are skipped rather than
    /// aborting warm-up; subsequent appends referencing them still verify and
    /// surface the exact error. Returns the number of delegations newly cached.
    pub fn warm_delegations(
        &self,
        keys: &dyn KeyResolver,
        identity_position: u64,
    ) -> Result<usize, KernelError> {
        if self.is_identity {
            return Ok(0);
        }

        let uncached = {
            let state = self.read_state()?;
            let mut uncached: Vec<(Vec<u8>, u64)> = state
                .delegation_indices
                .iter()
                .filter(|(id, _)| state.delegations.get(id).is_none())
                .cloned()
                .collect();
            if uncached.len() > DEFAULT_DELEGATION_CACHE_CAPACITY {
                let start = uncached
                    .len()
                    .saturating_sub(DEFAULT_DELEGATION_CACHE_CAPACITY);
                uncached.drain(..start);
            }
            uncached
        };

        if uncached.is_empty() {
            return Ok(0);
        }

        let to_verify = if let Some(ref reader) = self.reader {
            let mut entries = Vec::with_capacity(uncached.len());
            for (entry_id, index) in uncached {
                let stored = reader.get(index)?;
                entries.push((entry_id, stored));
            }
            entries
        } else {
            let storage = self.lock_storage()?;
            let mut entries = Vec::with_capacity(uncached.len());
            for (entry_id, index) in uncached {
                let stored = storage.get(index)?;
                entries.push((entry_id, stored));
            }
            entries
        };

        let mut verified = Vec::with_capacity(to_verify.len());
        let mut key_cache = ParsedKeyCacheRef::Shared(&self.parsed_keys);
        for (entry_id, stored) in to_verify {
            let signed = SignedRecord::from_parts(stored.payload, stored.signature);
            if let Ok(del) = verify_stored_delegation(
                &signed,
                self.profile,
                keys,
                identity_position,
                &mut key_cache,
            ) {
                verified.push((entry_id, del));
            }
        }

        let count = verified.len();
        if count > 0 {
            {
                let mut state = self.write_state()?;
                for (entry_id, del) in &verified {
                    state.delegations.insert(entry_id.clone(), Arc::clone(del));
                }
            }
            let mut cache = self.write_delegation_cache()?;
            for (entry_id, del) in verified {
                cache.insert(entry_id, del);
            }
        }
        Ok(count)
    }

    /// Appends a signed entry and returns its durable [`ServerEnvelope`].
    ///
    /// Never returns `Ok` until the entry's batch has been durably persisted
    /// by [`LogStorage::append_batch`] (or [`LogStorage::append`] on the
    /// sequential fallback path) and applied to in-memory log state.
    pub fn append(
        &self,
        payload: &[u8],
        sig: &Signature,
        keys: &dyn KeyResolver,
        identity_position: u64,
    ) -> Result<ServerEnvelope, KernelError> {
        if self.is_identity {
            return self.append_identity(payload, sig, keys, identity_position);
        }

        // 1. Single-pass tag, profile, header, and record decode outside the commit lock.
        let decoded = decode_repo_entry(self.profile, payload)?;

        // 2. Signature verification and authorization outside the commit lock.
        let mut key_cache = ParsedKeyCacheRef::Shared(&self.parsed_keys);
        let (delegated_action, verified_delegation) = match decoded {
            DecodedRepoEntry::Action { header, record } => match &record.delegation {
                None => {
                    authorize_decoded_direct_action(
                        &header,
                        &record,
                        self.profile,
                        payload,
                        sig,
                        keys,
                        identity_position,
                        &mut key_cache,
                    )?;
                    (None, None)
                }
                Some(delegation_id) => {
                    let del =
                        match self.resolve_delegation(delegation_id, keys, identity_position)? {
                            DelegationLookup::Verified(del) => del,
                            DelegationLookup::FallbackExclusive => {
                                return self.with_exclusive_log(|| {
                                    self.append_exclusive(payload, sig, keys, identity_position)
                                });
                            }
                        };
                    preverify_cached_delegated_action(
                        &header,
                        &record,
                        &del,
                        payload,
                        sig,
                        keys,
                        identity_position,
                    )?;
                    (Some((record, del)), None)
                }
            },
            DecodedRepoEntry::Delegation { header, record } => {
                let verified = Arc::new(authorize_decoded_delegation(
                    &header,
                    record,
                    self.profile,
                    payload,
                    sig,
                    keys,
                    identity_position,
                    &mut key_cache,
                )?);
                (None, Some(verified))
            }
        };

        // 3. Entry_ID hashing and signature hashing outside the commit lock.
        let entry_id = self.alg.digest(payload);
        let sig_hash = self.alg.digest(sig.bytes());

        self.submit_verified(VerifiedAppend {
            payload: payload.to_vec(),
            signature: sig.clone(),
            entry_id,
            sig_hash,
            identity_position,
            delegated_action,
            verified_delegation,
            identity_entry: None,
        })
    }

    fn append_identity(
        &self,
        payload: &[u8],
        sig: &Signature,
        keys: &dyn KeyResolver,
        identity_position: u64,
    ) -> Result<ServerEnvelope, KernelError> {
        // 1. Single-pass tag, profile, header, and record decode outside the commit lock.
        let decoded = decode_identity_entry(self.profile, payload)?;

        // 2. Signer resolution and signature verification outside the commit lock.
        let identity_entry = match decoded {
            DecodedIdentityEntry::Identity { header, record } => {
                let carried_matches = record
                    .change
                    .public_key()
                    .filter(|pk| SignedHeader::for_key(pk) == header);
                if let Some(pk) = carried_matches {
                    verify_decoded_payload(&header, self.profile, pk, payload, sig)?;
                    let signer = pk.key_id();
                    PreverifiedIdentityEntry::Identity { record, signer }
                } else {
                    let mirror_key = self.read_identity_signers()?.get(&header).cloned();
                    let Some(parsed_key) = mirror_key else {
                        let added_pk = record.change.public_key().cloned();
                        return self.with_exclusive_log(|| {
                            let res = self.append_exclusive(payload, sig, keys, identity_position);
                            if res.is_ok()
                                && let Some(pk) = added_pk
                            {
                                self.write_identity_signers()?.insert(
                                    SignedHeader::for_key(&pk),
                                    Arc::new(ParsedVerifyKey::from_public_key(&pk)),
                                );
                            }
                            res
                        });
                    };
                    verify_decoded_identity_with_key(&header, &parsed_key, payload, sig)?;
                    PreverifiedIdentityEntry::Identity {
                        record,
                        signer: parsed_key.key_id(),
                    }
                }
            }
            DecodedIdentityEntry::Approval { header, record } => {
                let mirror_key = self.read_identity_signers()?.get(&header).cloned();
                let Some(parsed_key) = mirror_key else {
                    return self.with_exclusive_log(|| {
                        self.append_exclusive(payload, sig, keys, identity_position)
                    });
                };
                verify_decoded_identity_with_key(&header, &parsed_key, payload, sig)?;
                PreverifiedIdentityEntry::Approval {
                    record,
                    approver: parsed_key.key_id(),
                }
            }
        };

        // 3. Entry_ID hashing and signature hashing outside the commit lock.
        let entry_id = self.alg.digest(payload);
        let sig_hash = self.alg.digest(sig.bytes());

        self.submit_verified(VerifiedAppend {
            payload: payload.to_vec(),
            signature: sig.clone(),
            entry_id,
            sig_hash,
            identity_position: 0,
            delegated_action: None,
            verified_delegation: None,
            identity_entry: Some(identity_entry),
        })
    }

    /// Resolves a delegation from the read-mostly cache, or coordinates a
    /// single-flight off-lock load and verification on a cache miss.
    fn resolve_delegation(
        &self,
        delegation_id: &[u8],
        keys: &dyn KeyResolver,
        identity_position: u64,
    ) -> Result<DelegationLookup, KernelError> {
        loop {
            if let Some(del) = self.read_delegation_cache()?.get(delegation_id) {
                return Ok(DelegationLookup::Verified(del));
            }

            let flight_or_wait = {
                let mut loads = self.lock_delegation_loads()?;
                if let Some(existing) = loads.get(delegation_id) {
                    Err(Arc::clone(existing))
                } else {
                    let flight = Arc::new(DelegationLoadFlight::new());
                    loads.insert(delegation_id.to_vec(), Arc::clone(&flight));
                    Ok(flight)
                }
            };

            let flight = match flight_or_wait {
                Err(existing) => {
                    if let Some(del) = existing.wait() {
                        return Ok(DelegationLookup::Verified(del));
                    }
                    // Loader failed or fell back; retry with our own KeyResolver
                    // and identity_position.
                    continue;
                }
                Ok(flight) => flight,
            };

            let guard =
                DelegationFlightGuard::new(&self.delegation_loads, delegation_id.to_vec(), flight);

            // Re-check cache after claiming the slot in case a previous loader
            // just finished right before we acquired `delegation_loads`.
            if let Some(del) = self.read_delegation_cache()?.get(delegation_id) {
                guard.finish_ok(Arc::clone(&del));
                return Ok(DelegationLookup::Verified(del));
            }

            // Briefly acquire the read-state lock to check committed state,
            // then read stored delegation bytes without holding `state` during I/O
            // or verification.
            enum StorageProbe {
                Cached(Arc<VerifiedDelegation>),
                Index(u64),
                Absent,
            }

            let probe = {
                let state = self.read_state()?;
                if let Some(del) = state.delegations.get(delegation_id) {
                    StorageProbe::Cached(del)
                } else if let Some(&index) = state.entry_ids.get(delegation_id) {
                    StorageProbe::Index(index)
                } else {
                    StorageProbe::Absent
                }
            };

            match probe {
                StorageProbe::Cached(del) => {
                    self.write_delegation_cache()?
                        .insert(delegation_id.to_vec(), Arc::clone(&del));
                    guard.finish_ok(Arc::clone(&del));
                    return Ok(DelegationLookup::Verified(del));
                }
                StorageProbe::Index(index) => {
                    let stored = self.get(index)?;
                    let signed = SignedRecord::from_parts(stored.payload, stored.signature);
                    let mut key_cache = ParsedKeyCacheRef::Shared(&self.parsed_keys);
                    let verified = verify_stored_delegation(
                        &signed,
                        self.profile,
                        keys,
                        identity_position,
                        &mut key_cache,
                    )?;
                    self.write_state()?
                        .delegations
                        .insert(delegation_id.to_vec(), Arc::clone(&verified));
                    self.write_delegation_cache()?
                        .insert(delegation_id.to_vec(), Arc::clone(&verified));
                    guard.finish_ok(Arc::clone(&verified));
                    return Ok(DelegationLookup::Verified(verified));
                }
                StorageProbe::Absent => {
                    let queue_active = {
                        let q = self.lock_queue()?;
                        q.leader_active || !q.pending.is_empty() || !q.exclusive_waiters.is_empty()
                    };
                    if queue_active {
                        // An in-flight delegation append may be committing;
                        // drop `guard` to wake any peer waiters and serialize
                        // through `with_exclusive_log`.
                        drop(guard);
                        return Ok(DelegationLookup::FallbackExclusive);
                    }
                    // If a concurrent delegation commit finished and released
                    // leadership between our `log` and `queue` checks, it is
                    // guaranteed to be in `delegation_cache` now.
                    if let Some(del) = self.read_delegation_cache()?.get(delegation_id) {
                        guard.finish_ok(Arc::clone(&del));
                        return Ok(DelegationLookup::Verified(del));
                    }
                    return Err(DelegationError::Missing.into());
                }
            }
        }
    }
}
