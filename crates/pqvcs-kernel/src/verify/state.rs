use std::collections::HashMap;
use std::sync::Arc;

use crate::crypto::sign::{EntryVerifyError, ParsedVerifyKey};
use crate::crypto::{KeyId, PublicKey};
use crate::encoding::Canonical;
use crate::error::{KernelError, SigError};
use crate::hash::HashAlgorithm;
use crate::identity::{KeyState, KeyStateModel, RecoveryPolicy};
use crate::log::authorize::{IdentityState, IdentityUndo};
use crate::log::{KeyResolver, ServerEnvelope, StoredEntry};
use crate::merkle::MerkleTree;
use crate::record::{DelegationRecord, SignedHeader};

use super::{FlagReason, LogVerificationReport, VerifyFailure};

/// Minimum entries queued per parallel verification batch (used on single-core hosts).
pub(super) const MIN_VERIFY_BATCH_SIZE: usize = 128;
/// Target entries per worker thread in a parallel verification batch.
const VERIFY_BATCH_PER_WORKER: usize = 256;
/// Maximum number of entries queued per parallel verification batch, keeping
/// memory bounded for streaming iterators while allowing 1,000-entry logs to
/// run in a single parallel batch on 4+ core hosts.
const MAX_VERIFY_BATCH_SIZE: usize = 1024;

pub(super) fn verify_batch_size() -> usize {
    let workers = crate::store::host_parallelism();
    if workers <= 1 {
        MIN_VERIFY_BATCH_SIZE
    } else {
        workers
            .saturating_mul(VERIFY_BATCH_PER_WORKER)
            .clamp(MIN_VERIFY_BATCH_SIZE, MAX_VERIFY_BATCH_SIZE)
    }
}

pub(super) fn verify_batch_size_for_hint(upper_bound: Option<usize>) -> usize {
    if upper_bound.is_some_and(|upper| upper <= MIN_VERIFY_BATCH_SIZE) {
        return MIN_VERIFY_BATCH_SIZE;
    }
    verify_batch_size()
}

pub(super) fn phase2_verify_failure(err: EntryVerifyError) -> VerifyFailure {
    match err {
        EntryVerifyError::EntryId => VerifyFailure::EntryId,
        EntryVerifyError::SigHash => VerifyFailure::SigHash,
        EntryVerifyError::Signature(sig_err) => VerifyFailure::Rejected(sig_err.into()),
    }
}

/// The hash chain, Entry_ID set and Merkle tree over the entries that passed.
pub(super) struct Chain {
    alg: HashAlgorithm,
    /// The number of entries that passed, which is the next entry's index.
    pub(super) passed: u64,
    pub(super) prev_entry_hash: Vec<u8>,
    entry_ids: HashMap<Vec<u8>, u64>,
    merkle: MerkleTree,
}

impl Chain {
    pub(super) fn new(alg: HashAlgorithm) -> Self {
        Self {
            alg,
            passed: 0,
            prev_entry_hash: alg.zero(),
            entry_ids: HashMap::new(),
            merkle: MerkleTree::new(alg),
        }
    }

    /// Checks 1 to 3 (envelope decode, index, previous entry hash) at tentative
    /// position `index`.
    pub(super) fn check_envelope_header(
        stored: &StoredEntry,
        index: u64,
        prev_entry_hash: &[u8],
    ) -> Result<ServerEnvelope, VerifyFailure> {
        let env = ServerEnvelope::decode(&stored.envelope).map_err(VerifyFailure::Envelope)?;
        if env.index != index {
            return Err(VerifyFailure::Index { found: env.index });
        }
        if env.prev_entry_hash != prev_entry_hash {
            return Err(VerifyFailure::PrevEntryHash);
        }
        Ok(env)
    }

    /// Checks 4 and 5 (`Entry_ID` and signature hash digests). Run in Phase 2
    /// on the happy path and inline on the Phase 1 error path for Checks 6, 7,
    /// and Phase 1 of Check 8 to preserve exact error precedence.
    pub(super) fn check_digests(
        &self,
        env: &ServerEnvelope,
        stored: &StoredEntry,
    ) -> Result<(), VerifyFailure> {
        if env.entry_id != self.alg.digest(&stored.payload) {
            return Err(VerifyFailure::EntryId);
        }
        if env.sig_hash != self.alg.digest(stored.signature.bytes()) {
            return Err(VerifyFailure::SigHash);
        }
        Ok(())
    }

    /// Checks 6 and 7 (merge record, identity position, duplicate `Entry_ID`)
    /// at tentative position `index`, tentatively trusting `env.entry_id` until
    /// Phase 2 verifies it.
    pub(super) fn check_envelope_constraints(
        &self,
        env: &ServerEnvelope,
        identity_log: bool,
        index: u64,
        extra_entry_ids: Option<&HashMap<Vec<u8>, u64>>,
    ) -> Result<(), VerifyFailure> {
        if env.merge_record.is_some() {
            return Err(VerifyFailure::MergeRecord);
        }
        if identity_log && env.identity_position != index {
            return Err(VerifyFailure::IdentityPosition {
                found: env.identity_position,
            });
        }
        if let Some(&first) = self
            .entry_ids
            .get(&env.entry_id)
            .or_else(|| extra_entry_ids.and_then(|m| m.get(&env.entry_id)))
        {
            return Err(VerifyFailure::DuplicateEntry { first });
        }
        Ok(())
    }

    /// Records a passing entry, reusing the `envelope_hash` already computed in
    /// Phase 1 instead of hashing `envelope` a second time.
    pub(super) fn accept(&mut self, entry_id: Vec<u8>, envelope: &[u8], envelope_hash: Vec<u8>) {
        self.merkle.push(envelope);
        self.prev_entry_hash = envelope_hash;
        self.entry_ids.insert(entry_id, self.passed);
        // A log can't hold 2^64 entries; saturating keeps this panic-free.
        self.passed = self.passed.saturating_add(1);
    }

    /// The report, comparing the root with `expected_root` if every entry passed.
    pub(super) fn report(
        self,
        failure: Option<(u64, VerifyFailure)>,
        flagged: Vec<(u64, FlagReason)>,
        expected_root: Option<&[u8]>,
    ) -> LogVerificationReport {
        let first_failure = failure.or_else(|| {
            let expected = expected_root?;
            let root = self.merkle.root(self.merkle.len()).ok();
            if root.as_deref() == Some(expected) {
                None
            } else {
                Some((self.passed.saturating_sub(1), VerifyFailure::RootMismatch))
            }
        });
        LogVerificationReport {
            entries_checked: self.passed,
            first_failure,
            flagged,
        }
    }
}

/// Verification-scoped cache of resolved and parsed public keys, keyed by
/// `KeyId`. Avoids repeated `KeyResolver::public_key` clones, SHA-384 Key_ID
/// recomputation, and AWS-LC FFI key parsing across entries.
pub(super) struct VerifiedKeyCache {
    keys: HashMap<KeyId, Arc<ParsedVerifyKey>>,
}

impl VerifiedKeyCache {
    pub(super) fn new() -> Self {
        Self {
            keys: HashMap::new(),
        }
    }

    pub(super) fn resolve(
        &mut self,
        keys: &dyn KeyResolver,
        identity: &KeyStateModel,
        id: &KeyId,
        identity_position: u64,
    ) -> Result<Arc<ParsedVerifyKey>, KernelError> {
        if let Some(cached) = self.keys.get(id) {
            return Ok(Arc::clone(cached));
        }
        match keys.public_key(id) {
            Some(pk) if pk.key_id() == *id => {
                let parsed = Arc::new(ParsedVerifyKey::from_public_key(&pk));
                self.keys.insert(*id, Arc::clone(&parsed));
                Ok(parsed)
            }
            Some(_) => Err(SigError::KeyIdMismatch.into()),
            None => Err(KernelError::KeyState {
                key: *id,
                state: match identity.state(id, identity_position) {
                    // A key the resolver can't produce can't sign.
                    KeyState::Valid => KeyState::NotYetAdded,
                    other => other,
                },
            }),
        }
    }
}

/// [`KernelError::KeyState`] unless `id` is `Valid` at `identity_position`.
pub(super) fn require_valid(
    identity: &KeyStateModel,
    id: &KeyId,
    identity_position: u64,
) -> Result<(), KernelError> {
    match identity.state(id, identity_position) {
        KeyState::Valid => Ok(()),
        state => Err(KernelError::KeyState { key: *id, state }),
    }
}

/// A delegation entry whose signature and duration are verified as part of
/// `verify_full_log`, cached with its decoded record and pre-parsed agent key.
#[derive(Clone)]
pub(super) struct VerifiedDelegation {
    pub(super) record: DelegationRecord,
    pub(super) delegator: KeyId,
    pub(super) agent_key: Arc<ParsedVerifyKey>,
}

/// A repository-log entry prepared in Phase 1 and awaiting Phase 2 digest and
/// signature verification and Phase 3 ordered commitment.
pub(super) struct PendingRepoEntry {
    pub(super) index: u64,
    pub(super) stored: StoredEntry,
    pub(super) entry_id: Vec<u8>,
    pub(super) sig_hash: Vec<u8>,
    pub(super) envelope_hash: Vec<u8>,
    pub(super) verify_key: Arc<ParsedVerifyKey>,
    pub(super) post_sig_error: Option<KernelError>,
    pub(super) own_flag: Option<FlagReason>,
    pub(super) under_flagged_delegation: Option<u64>,
    pub(super) verified_delegation: Option<VerifiedDelegation>,
}

/// Verification-scoped cache of parsed identity-log signing keys, keyed by
/// `SignedHeader`. Seeded from `RecoveryPolicy::admin_keys` and populated on
/// first use of newly enrolled, added, or rotated keys.
pub(super) struct ParsedIdentityKeyCache {
    keys: HashMap<SignedHeader, Arc<ParsedVerifyKey>>,
}

impl ParsedIdentityKeyCache {
    pub(super) fn new(policy: &RecoveryPolicy) -> Self {
        let keys = policy
            .admin_keys()
            .map(|pk| {
                (
                    SignedHeader::for_key(pk),
                    Arc::new(ParsedVerifyKey::from_public_key(pk)),
                )
            })
            .collect();
        Self { keys }
    }

    pub(super) fn resolve(
        &mut self,
        state: &IdentityState,
        header: &SignedHeader,
        carried: Option<&PublicKey>,
    ) -> Result<Arc<ParsedVerifyKey>, KernelError> {
        if let Some(pk) = carried.filter(|pk| SignedHeader::for_key(pk) == *header) {
            if let Some(cached) = self.keys.get(header) {
                return Ok(Arc::clone(cached));
            }
            let parsed = Arc::new(ParsedVerifyKey::from_public_key(pk));
            self.keys.insert(header.clone(), Arc::clone(&parsed));
            return Ok(parsed);
        }
        let pk = state
            .key_by_header(header)
            .ok_or(KernelError::from(SigError::KeyIdMismatch))?;
        if let Some(cached) = self.keys.get(header) {
            return Ok(Arc::clone(cached));
        }
        let parsed = Arc::new(ParsedVerifyKey::from_public_key(pk));
        self.keys.insert(header.clone(), Arc::clone(&parsed));
        Ok(parsed)
    }
}

/// An identity-log entry prepared in Phase 1 and awaiting Phase 2 digest and
/// signature verification and Phase 3 ordered commitment.
pub(super) struct PendingIdentityEntry {
    pub(super) index: u64,
    pub(super) stored: StoredEntry,
    pub(super) entry_id: Vec<u8>,
    pub(super) sig_hash: Vec<u8>,
    pub(super) envelope_hash: Vec<u8>,
    pub(super) verify_key: Arc<ParsedVerifyKey>,
    pub(super) signer: KeyId,
    pub(super) server_time: u64,
    pub(super) identity_position: u64,
    pub(super) post_sig_error: Option<KernelError>,
    pub(super) undo: Option<IdentityUndo>,
}

/// The flag for an entry signed by `key` with this envelope, if any.
pub(super) fn compromise_flag(
    model: &KeyStateModel,
    key: &KeyId,
    server_time: u64,
    identity_position: u64,
) -> Option<FlagReason> {
    if !model.is_flagged(key, server_time, identity_position) {
        return None;
    }
    let (revoked_at, since) = model.compromise_since(key)?;
    Some(FlagReason::SuspectedCompromise {
        key: *key,
        revoked_at,
        since,
    })
}
