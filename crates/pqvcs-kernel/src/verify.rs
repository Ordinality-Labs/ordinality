//! The offline verifier (Requirements 9.9, 9.10, 9.15, 9.16, 11.10, 11.16,
//! 11.17, 12.2 to 12.4).
//!
//! A [`Verifier`] checks what an auditor holds, with no network access:
//!
//! - [`verify_identity_log`](Verifier::verify_identity_log) checks a whole
//!   Identity_Log under the organization's [`RecoveryPolicy`], verifying every
//!   signature, and rebuilds the [`KeyStateModel`] from the log's own records;
//! - [`verify_full_log`](Verifier::verify_full_log) checks a whole repository
//!   log against that model;
//! - [`verify_local_ops`](Verifier::verify_local_ops) checks a device's chain
//!   of local operation records.
//!
//! An auditor therefore trusts only the recovery policy and the expected
//! Merkle roots, never a key-state model handed to it.
//!
//! **Checks per log entry, in order.** Each entry is checked against the
//! entries before it; the first failure ends the check and is reported with
//! its index.
//!
//! 1. The envelope decodes ([`VerifyFailure::Envelope`]).
//! 2. Its index is the entry's position ([`VerifyFailure::Index`]).
//! 3. Its previous entry hash is the hash of the previous encoded envelope, or
//!    the zero hash for index 0 ([`VerifyFailure::PrevEntryHash`]).
//! 4. Its Entry_ID is the hash of the payload ([`VerifyFailure::EntryId`]).
//! 5. Its signature hash is the hash of the signature bytes
//!    ([`VerifyFailure::SigHash`]).
//! 6. It has no merge record, which M1 never writes
//!    ([`VerifyFailure::MergeRecord`]); in an Identity_Log its
//!    Identity_Position is its own index ([`VerifyFailure::IdentityPosition`]).
//! 7. No earlier entry has its Entry_ID ([`VerifyFailure::DuplicateEntry`]).
//! 8. The record type, profile, signature and authorization checks of the
//!    append steps, with the errors append returns
//!    ([`VerifyFailure::Rejected`]). They run on the same code as
//!    [`ActionLog::append`](crate::log::ActionLog::append), with the
//!    envelope's server time and Identity_Position. A delegation is looked up
//!    by Entry_ID among the entries already checked.
//!
//! If every entry passes and an expected root is given, the Merkle root over
//! all the envelopes must equal it; otherwise the failure is
//! [`VerifyFailure::RootMismatch`] at the last entry's index (Requirement
//! 9.16), or at 0 for an empty log.
//!
//! Compromise flags (Requirement 11.10) don't stop the check: every passing
//! entry signed by a key revoked with a suspected-compromise time is flagged
//! when its server time is after that time and its Identity_Position is not
//! after the revocation's index ([`FlagReason::SuspectedCompromise`]). In a
//! repository log, an agent action whose delegation entry is flagged is also
//! flagged ([`FlagReason::UnderFlaggedDelegation`]): a delegation made with
//! a stolen key hands its power to the agent.
use std::collections::HashMap;
use std::sync::Arc;

mod state;

use self::state::{
    compromise_flag, phase2_verify_failure, require_valid, verify_batch_size, Chain,
    ParsedIdentityKeyCache, PendingIdentityEntry, PendingRepoEntry, VerifiedDelegation,
    VerifiedKeyCache, MIN_VERIFY_BATCH_SIZE,
};
use crate::crypto::sign::{
    verify_entries_parallel, verify_signatures_parallel, EntryVerifyTask, ParsedVerifyKey, SigTask,
};
use crate::crypto::{KeyId, Profile, PublicKey};
use crate::error::{DecodeError, DelegationError, KernelError, SigError};
use crate::hash::HashAlgorithm;
use crate::identity::{
    delegation_covers, Approval, KeyStateModel, RecoveryPolicy, MAX_DELEGATION_MS,
};
use crate::log::authorize::{
    check_header_binding, decode_identity_entry, decode_repo_entry, DecodedIdentityEntry,
    DecodedRepoEntry, IdentityChangeToApply, IdentityState,
};
use crate::log::{KeyResolver, StoredEntry};
use crate::record::{previous_operation_hash, LocalOperationRecord, SignedRecord};

/// Why a log entry failed a full-log check (Requirement 9.10).
#[derive(thiserror::Error, Debug)]
pub enum VerifyFailure {
    /// The envelope bytes don't decode.
    #[error("envelope does not decode: {0}")]
    Envelope(DecodeError),
    /// The envelope's index is not the entry's position in the log.
    #[error("envelope names index {found}")]
    Index {
        /// The index the envelope names.
        found: u64,
    },
    /// The previous entry hash is not the hash of the previous envelope (or
    /// the zero hash for the first entry).
    #[error("previous entry hash does not match")]
    PrevEntryHash,
    /// The envelope's Entry_ID is not the hash of the payload.
    #[error("Entry_ID does not match the payload")]
    EntryId,
    /// The envelope's signature hash is not the hash of the signature bytes.
    #[error("signature hash does not match the signature bytes")]
    SigHash,
    /// The envelope carries a merge record, which M1 never writes.
    #[error("envelope carries a merge record")]
    MergeRecord,
    /// An Identity_Log envelope whose Identity_Position isn't its own index.
    #[error("identity log envelope names identity position {found}")]
    IdentityPosition {
        /// The Identity_Position the envelope names.
        found: u64,
    },
    /// An earlier entry has the same Entry_ID.
    #[error("Entry_ID already logged at index {first}")]
    DuplicateEntry {
        /// The index of the earlier entry.
        first: u64,
    },
    /// The entry fails one of the append steps' checks: record type, profile,
    /// signature, key state, delegation or authorization. The error is the
    /// one [`ActionLog::append`](crate::log::ActionLog::append) returns for
    /// the same entry.
    #[error("entry rejected: {0}")]
    Rejected(#[from] KernelError),
    /// Every entry passed, but the Merkle root over them is not the expected
    /// root (Requirement 9.16).
    #[error("Merkle root does not match the expected root")]
    RootMismatch,
}

/// Why a passing entry is flagged for review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlagReason {
    /// Signed by a key revoked with a suspected-compromise time, logged after
    /// that time and accepted at an Identity_Position not after the
    /// revocation (Requirement 11.10).
    SuspectedCompromise {
        /// The signing key.
        key: KeyId,
        /// The Identity_Log index of the revocation.
        revoked_at: u64,
        /// The suspected-compromise time.
        since: u64,
    },
    /// An agent action whose named delegation entry is itself flagged
    /// (Requirement 11.10).
    UnderFlaggedDelegation {
        /// The log index of the flagged delegation entry.
        delegation_index: u64,
    },
}

/// The result of a full-log check.
#[derive(Debug)]
pub struct LogVerificationReport {
    /// The number of entries that passed every check: on a failure at index
    /// `k` (other than a root mismatch) this is `k`.
    pub entries_checked: u64,
    /// The first failure and the index it was found at, if any.
    pub first_failure: Option<(u64, VerifyFailure)>,
    /// Passing entries flagged for review, by index, in log order.
    pub flagged: Vec<(u64, FlagReason)>,
}

impl LogVerificationReport {
    /// Whether every check passed. Flags don't count as failures.
    pub fn passed(&self) -> bool {
        self.first_failure.is_none()
    }
}

/// Checks logs and local operation chains offline, for one profile and hash
/// algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verifier {
    profile: Profile,
    alg: HashAlgorithm,
}

impl Verifier {
    /// A verifier for logs and records of `profile`, hashed with `alg`.
    pub fn new(profile: Profile, alg: HashAlgorithm) -> Self {
        Self { profile, alg }
    }

    /// The profile every checked entry must declare.
    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// The hash for Entry_IDs, envelope hashes and the Merkle tree.
    pub fn alg(&self) -> HashAlgorithm {
        self.alg
    }

    /// Checks a repository log's entries in order (Requirements 9.9, 9.10,
    /// 9.16, 11.10); see the module documentation for the checks.
    ///
    /// Signing keys are resolved through `keys`, and their state at each
    /// envelope's Identity_Position is taken from `identity`, the model
    /// [`verify_identity_log`](Self::verify_identity_log) rebuilt. Compromise
    /// flags also come from `identity`. An agent action is flagged by its
    /// own signing key, the agent key, and also, as
    /// [`FlagReason::UnderFlaggedDelegation`], when the delegation entry it
    /// names was flagged by its delegator's key. An entry with both flags
    /// lists its own key's first.
    pub fn verify_full_log(
        &self,
        entries: impl IntoIterator<Item = StoredEntry>,
        keys: &dyn KeyResolver,
        identity: &KeyStateModel,
        expected_root: Option<&[u8]>,
    ) -> LogVerificationReport {
        let mut chain = Chain::new(self.alg);
        let mut key_cache = VerifiedKeyCache::new();
        // The verified delegation entries already committed, by Entry_ID.
        let mut delegations: HashMap<Vec<u8>, VerifiedDelegation> = HashMap::new();
        // The flagged delegation entries already committed, by Entry_ID, with their indexes.
        let mut flagged_delegations: HashMap<Vec<u8>, u64> = HashMap::new();
        let mut flagged = Vec::new();
        let mut iter = entries.into_iter();
        let batch_limit = verify_batch_size();
        let initial_cap = iter
            .size_hint()
            .1
            .map_or(MIN_VERIFY_BATCH_SIZE, |upper| upper.min(batch_limit));
        let mut batch: Vec<PendingRepoEntry> = Vec::with_capacity(initial_cap);
        let mut batch_entry_ids: HashMap<Vec<u8>, u64> = HashMap::new();
        let mut batch_delegations: HashMap<Vec<u8>, VerifiedDelegation> = HashMap::new();
        let mut batch_flagged_delegations: HashMap<Vec<u8>, u64> = HashMap::new();

        loop {
            batch.clear();
            batch_entry_ids.clear();
            batch_delegations.clear();
            batch_flagged_delegations.clear();

            let mut next_index = chain.passed;
            let mut phase1_failure: Option<(u64, VerifyFailure)> = None;
            let mut exhausted = false;

            // Phase 1 (caller thread, sequential): envelope header checks,
            // tentative duplicate/delegation checks, single-pass decode, key
            // resolution, and header validation. Entry_ID and sig_hash digests
            // are deferred to Phase 2 on the happy path and checked inline on
            // any Check 6/7/8 Phase 1 failure to preserve exact precedence.
            while batch.len() < batch_limit {
                let Some(stored) = iter.next() else {
                    exhausted = true;
                    break;
                };
                let index = next_index;
                let prev_entry_hash = batch.last().map_or(chain.prev_entry_hash.as_slice(), |e| {
                    e.envelope_hash.as_slice()
                });
                let env = match Chain::check_envelope_header(&stored, index, prev_entry_hash) {
                    Ok(env) => env,
                    Err(failure) => {
                        phase1_failure = Some((index, failure));
                        break;
                    }
                };
                let prepared = chain
                    .check_envelope_constraints(&env, false, index, Some(&batch_entry_ids))
                    .and_then(|()| {
                        let decoded = decode_repo_entry(self.profile, &stored.payload)?;
                        match decoded {
                            DecodedRepoEntry::Action { header, record } => match &record.delegation
                            {
                                None => {
                                    let actor_key = key_cache.resolve(
                                        keys,
                                        identity,
                                        &record.actor,
                                        env.identity_position,
                                    )?;
                                    check_header_binding(&header, &actor_key, &stored.signature)?;
                                    let post_sig_error = require_valid(
                                        identity,
                                        &record.actor,
                                        env.identity_position,
                                    )
                                    .err();
                                    let own_flag = compromise_flag(
                                        identity,
                                        &record.actor,
                                        env.server_time,
                                        env.identity_position,
                                    );
                                    Ok((actor_key, post_sig_error, own_flag, None, None))
                                }
                                Some(delegation_id) => {
                                    let del = delegations
                                        .get(delegation_id)
                                        .or_else(|| batch_delegations.get(delegation_id))
                                        .ok_or_else(|| {
                                            KernelError::from(DelegationError::Missing)
                                        })?;
                                    let _delegator = key_cache.resolve(
                                        keys,
                                        identity,
                                        &del.delegator,
                                        env.identity_position,
                                    )?;
                                    require_valid(identity, &del.delegator, env.identity_position)?;
                                    if record.actor != del.agent_key.key_id() {
                                        return Err(KernelError::from(
                                            DelegationError::NotCovered {
                                                reason: "agent key",
                                            },
                                        )
                                        .into());
                                    }
                                    check_header_binding(
                                        &header,
                                        &del.agent_key,
                                        &stored.signature,
                                    )?;
                                    let post_sig_error =
                                        delegation_covers(&del.record, &record, env.server_time)
                                            .map_err(KernelError::from)
                                            .err();
                                    let own_flag = compromise_flag(
                                        identity,
                                        &record.actor,
                                        env.server_time,
                                        env.identity_position,
                                    );
                                    let under_flagged = flagged_delegations
                                        .get(delegation_id)
                                        .or_else(|| batch_flagged_delegations.get(delegation_id))
                                        .copied();
                                    Ok((
                                        Arc::clone(&del.agent_key),
                                        post_sig_error,
                                        own_flag,
                                        under_flagged,
                                        None,
                                    ))
                                }
                            },
                            DecodedRepoEntry::Delegation { header, record } => {
                                let delegator_key = key_cache.resolve(
                                    keys,
                                    identity,
                                    &record.delegator,
                                    env.identity_position,
                                )?;
                                check_header_binding(&header, &delegator_key, &stored.signature)?;
                                let post_sig_error = require_valid(
                                    identity,
                                    &record.delegator,
                                    env.identity_position,
                                )
                                .and_then(|()| {
                                    if record.expiry.saturating_sub(record.not_before)
                                        > MAX_DELEGATION_MS
                                    {
                                        Err(DelegationError::TooLong.into())
                                    } else {
                                        Ok(())
                                    }
                                })
                                .err();
                                let own_flag = compromise_flag(
                                    identity,
                                    &record.delegator,
                                    env.server_time,
                                    env.identity_position,
                                );
                                let agent_key = Arc::new(ParsedVerifyKey::from_public_key(
                                    &record.agent_public_key,
                                ));
                                let delegator = record.delegator;
                                let verified_del = VerifiedDelegation {
                                    record,
                                    delegator,
                                    agent_key,
                                };
                                Ok((
                                    delegator_key,
                                    post_sig_error,
                                    own_flag,
                                    None,
                                    Some(verified_del),
                                ))
                            }
                        }
                    });

                match prepared {
                    Ok((
                        verify_key,
                        post_sig_error,
                        own_flag,
                        under_flagged_delegation,
                        verified_delegation,
                    )) => {
                        let stop_batch = post_sig_error.is_some();
                        let envelope_hash = self.alg.digest(&stored.envelope);
                        let entry_id = env.entry_id;
                        let sig_hash = env.sig_hash;
                        batch_entry_ids.insert(entry_id.clone(), index);
                        if let Some(ref del) = verified_delegation {
                            if own_flag.is_some() {
                                batch_flagged_delegations.insert(entry_id.clone(), index);
                            }
                            batch_delegations.insert(entry_id.clone(), del.clone());
                        }
                        next_index = next_index.saturating_add(1);
                        batch.push(PendingRepoEntry {
                            index,
                            stored,
                            entry_id,
                            sig_hash,
                            envelope_hash,
                            verify_key,
                            post_sig_error,
                            own_flag,
                            under_flagged_delegation,
                            verified_delegation,
                        });
                        if stop_batch {
                            break;
                        }
                    }
                    Err(failure) => {
                        let failure = match chain.check_digests(&env, &stored) {
                            Ok(()) => failure,
                            Err(digest_failure) => digest_failure,
                        };
                        phase1_failure = Some((index, failure));
                        break;
                    }
                }
            }

            // Phase 2 (parallel): verify Entry_ID digest, sig_hash digest, and
            // signature in order across available cores via work-stealing.
            let entry_tasks: Vec<EntryVerifyTask<'_>> = batch
                .iter()
                .map(|item| EntryVerifyTask {
                    key: &item.verify_key,
                    payload: &item.stored.payload,
                    signature: &item.stored.signature,
                    expected_entry_id: &item.entry_id,
                    expected_sig_hash: &item.sig_hash,
                })
                .collect();
            let entry_results = verify_entries_parallel(self.alg, &entry_tasks);

            // Phase 3 (caller thread, exact index order): report digest and
            // signature errors before post-signature authorization errors,
            // commit passing entries using the cached envelope hash.
            for (item, entry_res) in batch.drain(..).zip(entry_results) {
                if let Err(entry_err) = entry_res {
                    return chain.report(
                        Some((item.index, phase2_verify_failure(entry_err))),
                        flagged,
                        None,
                    );
                }
                if let Some(post_err) = item.post_sig_error {
                    return chain.report(
                        Some((item.index, VerifyFailure::Rejected(post_err))),
                        flagged,
                        None,
                    );
                }
                let own_flagged = item.own_flag.is_some();
                if let Some(reason) = item.own_flag {
                    flagged.push((item.index, reason));
                }
                if let Some(delegation_index) = item.under_flagged_delegation {
                    flagged.push((
                        item.index,
                        FlagReason::UnderFlaggedDelegation { delegation_index },
                    ));
                }
                if let Some(del) = item.verified_delegation {
                    chain.accept(
                        item.entry_id.clone(),
                        &item.stored.envelope,
                        item.envelope_hash,
                    );
                    if own_flagged {
                        flagged_delegations.insert(item.entry_id.clone(), item.index);
                    }
                    delegations.insert(item.entry_id, del);
                } else {
                    chain.accept(item.entry_id, &item.stored.envelope, item.envelope_hash);
                }
            }

            if let Some(failure) = phase1_failure {
                return chain.report(Some(failure), flagged, None);
            }
            if exhausted {
                break;
            }
        }

        chain.report(None, flagged, expected_root)
    }

    /// Checks an Identity_Log's entries in order under `policy` (Requirements
    /// 9.15, 9.16, 11.2, 11.10, 11.12 to 11.17), verifying every signature,
    /// and returns the report with the [`KeyStateModel`] rebuilt from the
    /// entries that passed. That model is the one to pass to
    /// [`verify_full_log`](Self::verify_full_log).
    ///
    /// Signers are found by signed header, and identity and approval records
    /// are authorized by the same code as [`ActionLog::append`]. Compromise
    /// flags are computed with the rebuilt model once every entry is checked,
    /// so a revocation also flags the identity-log entries its key signed
    /// before it.
    ///
    /// [`ActionLog::append`]: crate::log::ActionLog::append
    pub fn verify_identity_log(
        &self,
        entries: impl IntoIterator<Item = StoredEntry>,
        policy: &RecoveryPolicy,
        expected_root: Option<&[u8]>,
    ) -> (LogVerificationReport, KeyStateModel) {
        let mut state = IdentityState::new(policy.clone());
        let mut key_cache = ParsedIdentityKeyCache::new(policy);
        let mut chain = Chain::new(self.alg);
        // (index, signer, server time, Identity_Position) of each passing entry.
        let mut signed = Vec::new();
        let mut failure = None;
        let mut iter = entries.into_iter();
        let batch_limit = verify_batch_size();
        let initial_cap = iter
            .size_hint()
            .1
            .map_or(MIN_VERIFY_BATCH_SIZE, |upper| upper.min(batch_limit));
        let mut batch: Vec<PendingIdentityEntry> = Vec::with_capacity(initial_cap);
        let mut batch_entry_ids: HashMap<Vec<u8>, u64> = HashMap::new();

        loop {
            batch.clear();
            batch_entry_ids.clear();

            let mut next_index = chain.passed;
            let mut phase1_failure: Option<(u64, VerifyFailure)> = None;
            let mut exhausted = false;

            // Phase 1 (caller thread, sequential): envelope header checks,
            // tentative duplicate/identity-position checks, single-pass decode,
            // cached key resolution, header binding, post-signature
            // authorization, and tentative state update with O(1) undo.
            // Entry_ID and sig_hash digests are deferred to Phase 2 on the happy
            // path and checked inline on any Check 6/7/8 Phase 1 failure.
            while batch.len() < batch_limit {
                let Some(stored) = iter.next() else {
                    exhausted = true;
                    break;
                };
                let index = next_index;
                let prev_entry_hash = batch.last().map_or(chain.prev_entry_hash.as_slice(), |e| {
                    e.envelope_hash.as_slice()
                });
                let env = match Chain::check_envelope_header(&stored, index, prev_entry_hash) {
                    Ok(env) => env,
                    Err(f) => {
                        phase1_failure = Some((index, f));
                        break;
                    }
                };
                let prepared = chain
                    .check_envelope_constraints(&env, true, index, Some(&batch_entry_ids))
                    .and_then(|()| {
                        let decoded = decode_identity_entry(self.profile, &stored.payload)?;
                        match decoded {
                            DecodedIdentityEntry::Identity { header, record } => {
                                let verify_key = key_cache.resolve(
                                    &state,
                                    &header,
                                    record.change.public_key(),
                                )?;
                                check_header_binding(&header, &verify_key, &stored.signature)?;
                                let signer = verify_key.key_id();
                                let post_sig_error = state
                                    .authorize_identity(index, &env.entry_id, &record, &signer)
                                    .err();
                                let change = if post_sig_error.is_none() {
                                    Some(IdentityChangeToApply::Record(record))
                                } else {
                                    None
                                };
                                Ok((verify_key, signer, post_sig_error, change))
                            }
                            DecodedIdentityEntry::Approval { header, record } => {
                                let verify_key = key_cache.resolve(&state, &header, None)?;
                                check_header_binding(&header, &verify_key, &stored.signature)?;
                                let approver = verify_key.key_id();
                                let post_sig_error =
                                    state.authorize_approval(index, &record, &approver).err();
                                let change = if post_sig_error.is_none() {
                                    Some(IdentityChangeToApply::Approval(
                                        record.approved.clone(),
                                        Approval { approver, record },
                                    ))
                                } else {
                                    None
                                };
                                Ok((verify_key, approver, post_sig_error, change))
                            }
                        }
                    });

                match prepared {
                    Ok((verify_key, signer, post_sig_error, change)) => {
                        let stop_batch = post_sig_error.is_some();
                        let undo = change.map(|c| state.apply_tentative(index, c));
                        let envelope_hash = self.alg.digest(&stored.envelope);
                        let entry_id = env.entry_id;
                        let sig_hash = env.sig_hash;
                        batch_entry_ids.insert(entry_id.clone(), index);
                        next_index = next_index.saturating_add(1);
                        batch.push(PendingIdentityEntry {
                            index,
                            stored,
                            entry_id,
                            sig_hash,
                            envelope_hash,
                            verify_key,
                            signer,
                            server_time: env.server_time,
                            identity_position: env.identity_position,
                            post_sig_error,
                            undo,
                        });
                        if stop_batch {
                            break;
                        }
                    }
                    Err(f) => {
                        let f = match chain.check_digests(&env, &stored) {
                            Ok(()) => f,
                            Err(digest_failure) => digest_failure,
                        };
                        phase1_failure = Some((index, f));
                        break;
                    }
                }
            }

            // Phase 2 (parallel): verify Entry_ID digest, sig_hash digest, and
            // signature in order across available cores via work-stealing.
            let entry_tasks: Vec<EntryVerifyTask<'_>> = batch
                .iter()
                .map(|item| EntryVerifyTask {
                    key: &item.verify_key,
                    payload: &item.stored.payload,
                    signature: &item.stored.signature,
                    expected_entry_id: &item.entry_id,
                    expected_sig_hash: &item.sig_hash,
                })
                .collect();
            let entry_results = verify_entries_parallel(self.alg, &entry_tasks);

            // Phase 3 (caller thread, exact index order): roll back speculative
            // state on any Phase 2 digest or signature failure, report digest
            // and signature errors before post-signature authorization errors,
            // and commit passing entries using the cached envelope hash.
            let mut pending = batch.drain(..);
            for entry_res in entry_results {
                let Some(item) = pending.next() else {
                    break;
                };
                if let Err(entry_err) = entry_res {
                    while let Some(later) = pending.next_back() {
                        if let Some(undo) = later.undo {
                            state.rollback(undo);
                        }
                    }
                    if let Some(undo) = item.undo {
                        state.rollback(undo);
                    }
                    failure = Some((item.index, phase2_verify_failure(entry_err)));
                    break;
                }
                if let Some(post_err) = item.post_sig_error {
                    failure = Some((item.index, VerifyFailure::Rejected(post_err)));
                    break;
                }
                signed.push((
                    item.index,
                    item.signer,
                    item.server_time,
                    item.identity_position,
                ));
                chain.accept(item.entry_id, &item.stored.envelope, item.envelope_hash);
            }
            drop(pending);

            if failure.is_some() {
                break;
            }
            if let Some(f) = phase1_failure {
                failure = Some(f);
                break;
            }
            if exhausted {
                break;
            }
        }

        let flagged = signed
            .into_iter()
            .filter_map(|(index, key, time, position)| {
                compromise_flag(&state.model, &key, time, position).map(|r| (index, r))
            })
            .collect();
        (chain.report(failure, flagged, expected_root), state.model)
    }

    /// Checks a chain of local operation records signed by `device_key`
    /// (Requirements 12.2 to 12.6).
    ///
    /// For each record in order: its previous-operation hash must be the hash
    /// of the previous record's signed payload, or the zero hash for the
    /// first ([`KernelError::BrokenChain`] with the record's position); its
    /// signer Key_ID must be `device_key`'s ([`SigError::KeyIdMismatch`]);
    /// and its signature must verify under `device_key`. The chain links
    /// payloads only, so a record re-signed with another valid signature
    /// still fits it.
    pub fn verify_local_ops(
        &self,
        ops: &[SignedRecord<LocalOperationRecord>],
        device_key: &PublicKey,
    ) -> Result<(), KernelError> {
        if ops.is_empty() {
            return Ok(());
        }
        let parsed_key = ParsedVerifyKey::from_public_key(device_key);
        let key_id = parsed_key.key_id();
        let mut previous: Option<&SignedRecord<LocalOperationRecord>> = None;
        let mut position: u64 = 0;

        let batch_size = verify_batch_size();
        for chunk in ops.chunks(batch_size) {
            let mut tasks: Vec<SigTask<'_>> = Vec::with_capacity(chunk.len());
            let mut phase1_err: Option<KernelError> = None;

            for op in chunk {
                let decoded = match op.decode_payload() {
                    Ok(p) => p,
                    Err(e) => {
                        phase1_err = Some(e.into());
                        break;
                    }
                };
                if decoded.record.previous != previous_operation_hash(previous, self.alg) {
                    phase1_err = Some(KernelError::BrokenChain { position });
                    break;
                }
                if decoded.record.signer != key_id {
                    phase1_err = Some(SigError::KeyIdMismatch.into());
                    break;
                }
                if decoded.header.profile != self.profile {
                    phase1_err = Some(KernelError::ProfileMismatch {
                        expected: self.profile,
                        found: decoded.header.profile.id().to_vec(),
                    });
                    break;
                }
                if let Err(e) = check_header_binding(&decoded.header, &parsed_key, &op.signature) {
                    phase1_err = Some(e);
                    break;
                }
                tasks.push(SigTask {
                    key: &parsed_key,
                    payload: &op.payload,
                    signature: &op.signature,
                });
                previous = Some(op);
                position = position.saturating_add(1);
            }

            let sig_results = verify_signatures_parallel(&tasks);
            for res in sig_results {
                res?;
            }
            if let Some(err) = phase1_err {
                return Err(err);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod backend_tests;
#[cfg(test)]
mod parallel_tests;
