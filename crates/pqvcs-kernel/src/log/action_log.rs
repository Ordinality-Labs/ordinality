//! The action log: append checks, server envelopes, the Merkle tree and
//! reopening (Requirements 9.1 to 9.6, 9.11 to 9.14, 11.12).
//!
//! **Log kinds** (Requirement 9.11). A [`LogKind::Repo`] log accepts action
//! and delegation records. A [`LogKind::Identity`] log accepts identity and
//! approval records and owns a [`KeyStateModel`] and a [`RecoveryPolicy`].
//! Any other record type is rejected with [`DecodeError::UnknownRecord`].
//!
//! **Append steps**, in order. A rejected append changes nothing: not the
//! storage, the Entry_ID map, the key-state model or the tree.
//!
//! 1. The payload's tag must be allowed for the log kind, and its declared
//!    profile must be the log's ([`KernelError::ProfileMismatch`]).
//! 2. An Entry_ID already in the log is [`KernelError::DuplicateEntry`],
//!    carrying the existing entry's envelope.
//! 3. The server time is read from the clock once, for both the checks and the envelope.
//! 4. The signer is resolved and authorized:
//!    - *action, no delegation*: the actor key from the [`KeyResolver`]; the
//!      signature must verify, then the key must be `Valid` at the
//!      Identity_Position ([`KernelError::KeyState`]);
//!    - *action naming a delegation*: the delegation must be an earlier
//!      delegation entry of this log ([`DelegationError::Missing`]); its own
//!      signature must verify under the delegator key; the delegator key must
//!      be `Valid` at the Identity_Position; the actor Key_ID must be the
//!      Key_ID of the delegation's agent key; the action's signature must
//!      verify under that key; and the delegation must cover the action at
//!      the server time;
//!    - *delegation*: the delegator key from the [`KeyResolver`]; the
//!      signature must verify, the key must be `Valid` at the
//!      Identity_Position, and the delegation must last at most 7 days;
//!    - *identity record*: the signer is the key the signed header names
//!      (see below); the signature must verify, then
//!      [`KeyStateModel::authorize`] applies the authorization rules
//!      (Requirements 11.2, 11.12 to 11.14) with the record's Entry_ID and
//!      the approvals of that Entry_ID logged before it;
//!    - *approval*: the signer is the key the signed header names; the
//!      signature must verify; an org-admin approval must be signed by a
//!      policy admin key, and an account-device approval by a key `Valid` at
//!      the approval's index.
//! 5. The envelope is built, the [`StoredEntry`] persisted, and only then are
//!    the Merkle leaf, the Entry_ID map and the key-state model updated.
//!
//! **Signers of identity and approval records.** These records don't carry
//! their signer's Key_ID; the signed header names the signer by algorithm
//! and component Key_IDs. The signer is the key with exactly that header
//! among: the key the record itself carries (enrollment, addition,
//! rotation), the keys added by earlier accepted identity records, and the
//! policy's admin keys. No such key is [`SigError::KeyIdMismatch`]. For an
//! identity log, the `keys` and `identity_position` arguments of
//! [`ActionLog::append`] are not used: the log is its own key source, and an
//! entry's Identity_Position is the log's own length.
//!
//! **Reopening** (Requirement 9.14). [`ActionLog::open`] replays every stored
//! entry before accepting appends. It checks each envelope's index, previous
//! entry hash, Entry_ID and signature hash, and rebuilds the Entry_ID map, the
//! tree and, for identity logs, the key-state model. Signatures are not
//! re-verified; that is the Verifier's job. A stored entry that fails any of
//! these checks is [`KernelError::Corrupt`] with its index.
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

mod waiter;
use waiter::{
    notify_next_leader, CompletedAppend, DelegationLoadFlight, ExclusiveOutcome, ExclusiveWaiter,
    FollowerHandle, LeaderGuard, NextLeader, PendingAppend, QueueState, VerifiedAppend, Waiter,
    WaiterOutcome,
};

use super::authorize::{
    authorize_decoded_delegation, authorize_decoded_direct_action, check_profile,
    decode_identity_entry, decode_repo_entry, preverify_cached_delegated_action, record_type,
    verify_decoded_identity_with_key, verify_decoded_payload, verify_stored_delegation,
    DecodedIdentityEntry, DecodedRepoEntry, DelegationCache, IdentityChangeToApply, IdentityState,
    IdentityUndo, PreverifiedIdentityEntry, RecordType, VerifiedDelegation,
    DEFAULT_DELEGATION_CACHE_CAPACITY,
};
use super::checkpoint::Checkpoint;
use super::{LogStorage, ServerEnvelope, StoredEntry};
use crate::clock::Clock;
use crate::crypto::sign::ParsedVerifyKey;
use crate::crypto::{KeyId, KeyPair, Profile, PublicKey, Signature};
use crate::encoding::Canonical;
use crate::error::{DelegationError, KernelError};
use crate::hash::HashAlgorithm;
use crate::identity::{delegation_covers, Approval, KeyState, KeyStateModel, RecoveryPolicy};
use crate::merkle::MerkleTree;
use crate::record::{SignedHeader, SignedRecord};

/// Where an action log finds signing keys and their state.
pub trait KeyResolver {
    /// The public key with this Key_ID, if known.
    fn public_key(&self, key_id: &KeyId) -> Option<PublicKey>;
    /// The key's state at an Identity_Position (Requirement 11.9).
    fn key_state(&self, key_id: &KeyId, identity_position: u64) -> KeyState;
}

/// An identity log's key-state model resolves the keys its records added.
impl KeyResolver for KeyStateModel {
    fn public_key(&self, key_id: &KeyId) -> Option<PublicKey> {
        KeyStateModel::public_key(self, key_id).cloned()
    }

    fn key_state(&self, key_id: &KeyId, identity_position: u64) -> KeyState {
        self.state(key_id, identity_position)
    }
}

/// What a log accepts (Requirement 9.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogKind {
    /// A repository log: action and delegation records.
    Repo,
    /// An Identity_Log: identity and approval records, authorized under `policy`.
    Identity {
        /// The organization recovery policy.
        policy: RecoveryPolicy,
    },
}

/// A log's fixed parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogConfig {
    /// The log's ID, named in its checkpoints.
    pub log_id: Vec<u8>,
    /// What the log accepts.
    pub kind: LogKind,
    /// The profile every entry must declare (Requirement 9.5).
    pub profile: Profile,
    /// The hash for Entry_IDs, envelope hashes and the Merkle tree.
    pub alg: HashAlgorithm,
}

/// A newly verified delegation `(entry_id, Arc<VerifiedDelegation>)` ready to
/// sync into [`ConcurrentActionLog`]'s read-mostly cache mirror.
type CachedDelegation = (Vec<u8>, Arc<VerifiedDelegation>);

/// Read-mostly mirror of pre-parsed verification keys for identity and approval
/// records, keyed by `SignedHeader`.
type IdentitySignerMap = HashMap<SignedHeader, Arc<ParsedVerifyKey>>;

/// In-flight single-flight delegation loads keyed by delegation `Entry_ID`.
type DelegationLoadMap = HashMap<Vec<u8>, Arc<DelegationLoadFlight>>;

/// An append-only, hash-linked log of signed entries (Requirement 9).
pub struct ActionLog<S: LogStorage> {
    log_id: Vec<u8>,
    storage: S,
    clock: Box<dyn Clock>,
    state: LogState,
}

/// Everything a log derives from its stored entries.
#[derive(Debug, Clone)]
struct LogState {
    profile: Profile,
    alg: HashAlgorithm,
    entry_ids: HashMap<Vec<u8>, u64>,
    merkle: MerkleTree,
    /// The hash of the last encoded envelope, or the zero hash when empty.
    prev_entry_hash: Vec<u8>,
    /// Present exactly for identity logs.
    identity: Option<IdentityState>,
    /// Bounded cache of verified delegations keyed by Entry_ID (repo logs).
    delegations: DelegationCache,
    /// `(entry_id, index)` of stored delegation entries (repo logs), recorded
    /// during replay and on commit without re-verifying signatures on open.
    delegation_indices: Vec<(Vec<u8>, u64)>,
}

impl LogState {
    /// Updates the state for an entry that is now in storage.
    fn record_accepted(
        &mut self,
        index: u64,
        entry_id: Vec<u8>,
        envelope: &[u8],
        change: Option<IdentityChangeToApply>,
    ) {
        let envelope_hash = self.alg.digest(envelope);
        self.record_accepted_with_hash(index, entry_id, envelope, envelope_hash, change);
    }

    /// Updates the state for an entry that is now in storage using a
    /// precomputed `envelope_hash = self.alg.digest(envelope)`.
    fn record_accepted_with_hash(
        &mut self,
        index: u64,
        entry_id: Vec<u8>,
        envelope: &[u8],
        envelope_hash: Vec<u8>,
        change: Option<IdentityChangeToApply>,
    ) {
        self.merkle.push(envelope);
        self.prev_entry_hash = envelope_hash;
        self.entry_ids.insert(entry_id, index);
        if let (Some(state), Some(change)) = (self.identity.as_mut(), change) {
            state.apply(index, change);
        }
    }

    /// Replays the stored entry at `index` (see [`ActionLog::open`]).
    fn replay(&mut self, index: u64, stored: &StoredEntry) -> Result<(), KernelError> {
        let corrupt = KernelError::Corrupt { index };
        let env =
            ServerEnvelope::decode(&stored.envelope).map_err(|_| KernelError::Corrupt { index })?;
        let entry_id = self.alg.digest(&stored.payload);
        if env.index != index
            || env.prev_entry_hash != self.prev_entry_hash
            || env.entry_id != entry_id
            || env.sig_hash != self.alg.digest(stored.signature.bytes())
            || self.entry_ids.contains_key(&entry_id)
        {
            return Err(corrupt);
        }
        let Ok((kind, tag)) = record_type(self.identity.is_some(), &stored.payload) else {
            return Err(corrupt);
        };
        if check_profile(&stored.payload, tag, self.profile).is_err() {
            return Err(corrupt);
        }
        let change = match &self.identity {
            Some(state) => Some(
                state
                    .check(
                        kind,
                        index,
                        &entry_id,
                        self.profile,
                        &stored.payload,
                        &stored.signature,
                        false,
                    )
                    .map_err(|_| KernelError::Corrupt { index })?,
            ),
            None => None,
        };
        if kind == RecordType::Delegation {
            self.delegation_indices.push((entry_id.clone(), index));
        }
        self.record_accepted(index, entry_id, &stored.envelope, change);
        Ok(())
    }
}

impl<S: LogStorage> fmt::Debug for ActionLog<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionLog")
            .field("log_id", &self.log_id.escape_ascii().to_string())
            .field("identity", &self.state.identity.is_some())
            .field("profile", &self.state.profile)
            .field("alg", &self.state.alg)
            .field("len", &self.storage.len())
            .finish()
    }
}

impl<S: LogStorage> ActionLog<S> {
    /// Opens a log over `storage`, replaying any stored entries first
    /// (Requirement 9.14). An empty storage gives an empty log.
    ///
    /// [`KernelError::Corrupt`] with the index of the first stored entry that
    /// doesn't fit the log: a wrong index, previous entry hash, Entry_ID or
    /// signature hash, a repeated Entry_ID, a record type or profile the log
    /// doesn't accept, or (identity logs) a record the key-state rules reject.
    /// Storage errors are returned as they are.
    pub fn open(storage: S, config: LogConfig, clock: Box<dyn Clock>) -> Result<Self, KernelError> {
        let identity = match config.kind {
            LogKind::Repo => None,
            LogKind::Identity { policy } => Some(IdentityState::new(policy)),
        };
        let mut state = LogState {
            profile: config.profile,
            alg: config.alg,
            entry_ids: HashMap::new(),
            merkle: MerkleTree::new(config.alg),
            prev_entry_hash: config.alg.zero(),
            identity,
            delegations: DelegationCache::new(),
            delegation_indices: Vec::new(),
        };
        let mut index = 0u64;
        for stored in storage.iter() {
            state.replay(index, &stored?)?;
            index = index.checked_add(1).ok_or(KernelError::Corrupt { index })?;
        }
        if index != storage.len() {
            // The storage ended its iteration early without an error.
            return Err(KernelError::Corrupt { index });
        }
        Ok(Self {
            log_id: config.log_id,
            storage,
            clock,
            state,
        })
    }

    /// Appends a signed entry and returns its envelope (Requirements 9.1 to
    /// 9.5, 9.11 to 9.13, 11.12). See the module documentation for the checks
    /// and their order.
    ///
    /// `keys` resolves signing keys and `identity_position` is the
    /// Identity_Log size key state is evaluated at. An identity log uses
    /// neither: it resolves keys from its own records and policy, and its
    /// entries' Identity_Position is its own length.
    pub fn append(
        &mut self,
        payload: &[u8],
        sig: &Signature,
        keys: &dyn KeyResolver,
        identity_position: u64,
    ) -> Result<ServerEnvelope, KernelError> {
        self.append_inner(payload, sig, keys, identity_position).0
    }

    /// Core append implementation that also returns any newly verified
    /// delegation entry `(entry_id, Arc<VerifiedDelegation>)` cached during
    /// this call (either from a newly persisted delegation or lazy verification
    /// of a replayed delegation), so [`ConcurrentActionLog`] can sync its
    /// read-mostly mirror.
    fn append_inner(
        &mut self,
        payload: &[u8],
        sig: &Signature,
        keys: &dyn KeyResolver,
        identity_position: u64,
    ) -> (
        Result<ServerEnvelope, KernelError>,
        Option<CachedDelegation>,
    ) {
        // 1. Record type and profile.
        let (kind, tag) = match record_type(self.state.identity.is_some(), payload) {
            Ok(v) => v,
            Err(e) => return (Err(e.into()), None),
        };
        if let Err(e) = check_profile(payload, tag, self.state.profile) {
            return (Err(e), None);
        }
        // 2. Duplicates.
        let entry_id = self.state.alg.digest(payload);
        if let Some(&existing) = self.state.entry_ids.get(&entry_id) {
            let err = match self.envelope(existing) {
                Ok(env) => KernelError::DuplicateEntry {
                    entry_id: hex::encode(&entry_id),
                    existing: Box::new(env),
                },
                Err(e) => e,
            };
            return (Err(err), None);
        }
        // 3. One server time for the checks and the envelope.
        let server_time = self.clock.now();
        let index = self.storage.len();
        // 4. Signer and authorization.
        let profile = self.state.profile;
        let mut replayed_cached: Option<CachedDelegation> = None;
        let mut pending_delegation: Option<Arc<VerifiedDelegation>> = None;
        let (identity_position, change) = match &self.state.identity {
            Some(state) => match state.check(kind, index, &entry_id, profile, payload, sig, true) {
                Ok(c) => (index, Some(c)),
                Err(e) => return (Err(e), None),
            },
            None => {
                let decoded = match decode_repo_entry(profile, payload) {
                    Ok(d) => d,
                    Err(e) => return (Err(e), None),
                };
                match decoded {
                    DecodedRepoEntry::Action { header, record } => match &record.delegation {
                        None => {
                            if let Err(e) = authorize_decoded_direct_action(
                                &header,
                                &record,
                                profile,
                                payload,
                                sig,
                                keys,
                                identity_position,
                            ) {
                                return (Err(e), None);
                            }
                        }
                        Some(delegation_id) => {
                            let del = match self.state.delegations.get(delegation_id) {
                                Some(cached) => cached,
                                None => {
                                    let Some(&i) = self.state.entry_ids.get(delegation_id) else {
                                        return (Err(DelegationError::Missing.into()), None);
                                    };
                                    let stored = match self.storage.get(i) {
                                        Ok(s) => s,
                                        Err(e) => return (Err(e), None),
                                    };
                                    let signed =
                                        SignedRecord::from_parts(stored.payload, stored.signature);
                                    let verified = match verify_stored_delegation(
                                        &signed,
                                        profile,
                                        keys,
                                        identity_position,
                                    ) {
                                        Ok(v) => v,
                                        Err(e) => return (Err(e), None),
                                    };
                                    self.state
                                        .delegations
                                        .insert(delegation_id.clone(), Arc::clone(&verified));
                                    replayed_cached =
                                        Some((delegation_id.clone(), Arc::clone(&verified)));
                                    verified
                                }
                            };
                            if let Err(e) = preverify_cached_delegated_action(
                                &header,
                                &record,
                                &del,
                                payload,
                                sig,
                                keys,
                                identity_position,
                            ) {
                                return (Err(e), replayed_cached);
                            }
                            if let Err(e) = delegation_covers(&del.record, &record, server_time) {
                                return (Err(e.into()), replayed_cached);
                            }
                        }
                    },
                    DecodedRepoEntry::Delegation { header, record } => {
                        match authorize_decoded_delegation(
                            &header,
                            record,
                            profile,
                            payload,
                            sig,
                            keys,
                            identity_position,
                        ) {
                            Ok(verified) => pending_delegation = Some(Arc::new(verified)),
                            Err(e) => return (Err(e), None),
                        }
                    }
                }
                (identity_position, None)
            }
        };
        // 5. Envelope, persist, then the in-memory state.
        let envelope = ServerEnvelope {
            index,
            prev_entry_hash: self.state.prev_entry_hash.clone(),
            entry_id: entry_id.clone(),
            sig_hash: self.state.alg.digest(sig.bytes()),
            server_time,
            identity_position,
            merge_record: None,
        };
        let envelope_bytes = match envelope.encode() {
            Ok(b) => b,
            Err(e) => return (Err(e), replayed_cached),
        };
        if let Err(e) = self.storage.append(&StoredEntry {
            envelope: envelope_bytes.clone(),
            payload: payload.to_vec(),
            signature: sig.clone(),
        }) {
            return (Err(e), replayed_cached);
        }
        self.state
            .record_accepted(index, entry_id.clone(), &envelope_bytes, change);
        let newly_cached = if let Some(del) = pending_delegation {
            self.state
                .delegation_indices
                .push((entry_id.clone(), index));
            self.state
                .delegations
                .insert(entry_id.clone(), Arc::clone(&del));
            Some((entry_id, del))
        } else {
            replayed_cached
        };
        (Ok(envelope), newly_cached)
    }

    /// The number of entries.
    pub fn len(&self) -> u64 {
        self.storage.len()
    }

    /// Whether the log has no entries.
    pub fn is_empty(&self) -> bool {
        self.storage.is_empty()
    }

    /// The stored entry at `index`.
    pub fn get(&self, index: u64) -> Result<StoredEntry, KernelError> {
        self.storage.get(index)
    }

    /// The envelope of the entry at `index`.
    pub fn envelope(&self, index: u64) -> Result<ServerEnvelope, KernelError> {
        Ok(ServerEnvelope::decode(&self.storage.get(index)?.envelope)?)
    }

    /// The log index of the entry with this Entry_ID, if it is in the log.
    pub fn index_of(&self, entry_id: &[u8]) -> Option<u64> {
        self.state.entry_ids.get(entry_id).copied()
    }

    /// The Merkle tree over the encoded envelopes (Requirement 10.1).
    pub fn tree(&self) -> &MerkleTree {
        &self.state.merkle
    }

    /// The Merkle root over every entry.
    pub fn root(&self) -> Result<Vec<u8>, KernelError> {
        Ok(self.state.merkle.root(self.state.merkle.len())?)
    }

    /// The log's ID.
    pub fn log_id(&self) -> &[u8] {
        &self.log_id
    }

    /// The profile every entry declares.
    pub fn profile(&self) -> Profile {
        self.state.profile
    }

    /// The log's hash algorithm.
    pub fn alg(&self) -> HashAlgorithm {
        self.state.alg
    }

    /// For an identity log, the key-state model built from its records. It is
    /// a [`KeyResolver`] for repository logs.
    pub fn key_state_model(&self) -> Option<&KeyStateModel> {
        self.state.identity.as_ref().map(|s| &s.model)
    }

    /// For an identity log, its recovery policy.
    pub fn policy(&self) -> Option<&RecoveryPolicy> {
        self.state.identity.as_ref().map(|s| &s.policy)
    }

    /// The underlying storage.
    pub fn storage(&self) -> &S {
        &self.storage
    }

    /// The injected clock's current time.
    pub(crate) fn clock_now(&self) -> u64 {
        self.clock.now()
    }
}

/// Default maximum number of pre-verified entries coalesced into one group-commit batch.
const DEFAULT_MAX_BATCH_SIZE: usize = 64;

fn lock_poisoned() -> KernelError {
    KernelError::InvalidParams("concurrent action log lock poisoned")
}

fn clone_io_error(err: &io::Error) -> io::Error {
    io::Error::new(err.kind(), err.to_string())
}

/// Duplicates a `KernelError` for fanning out a batch storage error to every
/// caller in a failed group-commit batch.
fn clone_kernel_error(err: &KernelError) -> KernelError {
    match err {
        KernelError::Decode(e) => KernelError::Decode(e.clone()),
        KernelError::UnsupportedAlgorithm(s) => KernelError::UnsupportedAlgorithm(s.clone()),
        KernelError::NotFound(id) => KernelError::NotFound(id.clone()),
        KernelError::Integrity(id) => KernelError::Integrity(id.clone()),
        KernelError::InvalidParams(msg) => KernelError::InvalidParams(msg),
        KernelError::Signature(e) => KernelError::Signature(e.clone()),
        KernelError::ProfileMismatch { expected, found } => KernelError::ProfileMismatch {
            expected: *expected,
            found: found.clone(),
        },
        KernelError::DuplicateEntry { entry_id, existing } => KernelError::DuplicateEntry {
            entry_id: entry_id.clone(),
            existing: existing.clone(),
        },
        KernelError::KeyState { key, state } => KernelError::KeyState {
            key: *key,
            state: *state,
        },
        KernelError::Delegation(e) => KernelError::Delegation(e.clone()),
        KernelError::Proof(e) => KernelError::Proof(e.clone()),
        KernelError::Certificate(msg) => KernelError::Certificate(msg),
        KernelError::Policy(msg) => KernelError::Policy(msg),
        KernelError::BrokenChain { position } => KernelError::BrokenChain {
            position: *position,
        },
        KernelError::Corrupt { index } => KernelError::Corrupt { index: *index },
        KernelError::AppendRollbackUncertain { source, rollback } => {
            KernelError::AppendRollbackUncertain {
                source: clone_io_error(source),
                rollback: clone_io_error(rollback),
            }
        }
        KernelError::AppendStateUncertain => KernelError::AppendStateUncertain,
        KernelError::ProductionProfile => KernelError::ProductionProfile,
        KernelError::SecretKey(msg) => KernelError::SecretKey(msg),
        KernelError::Artifact(e) => KernelError::Io(io::Error::other(e.to_string())),
        KernelError::ContextUnavailable => KernelError::ContextUnavailable,
        KernelError::Io(e) => KernelError::Io(clone_io_error(e)),
    }
}

enum BatchItemOutcome {
    AlreadyCommittedError(KernelError),
    IntraBatchDuplicate {
        entry_id: String,
        existing: Box<ServerEnvelope>,
    },
    Accepted {
        envelope: ServerEnvelope,
        envelope_bytes: Vec<u8>,
        envelope_hash: Vec<u8>,
        entry_id: Vec<u8>,
        verified_delegation: Option<Arc<VerifiedDelegation>>,
    },
}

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

/// Thread-safe leader-follower group-commit wrapper around [`ActionLog`].
///
/// For both [`LogKind::Repo`] entries (direct actions, delegation records, and
/// delegated actions) and [`LogKind::Identity`] entries (identity and approval
/// records whose signer is carried or present in the identity signer mirror),
/// record decoding, profile checking, `entry_id` hashing, and signature
/// verification run outside the commit lock so multiple threads verify in
/// parallel across CPU cores. Waiting writers coalesce into one
/// [`LogStorage::append_batch`] flush led by one caller thread, with no
/// background OS threads.
///
/// Cold delegation cache misses coordinate via a per-`delegation_id`
/// single-flight loader that reads stored bytes briefly under the log lock and
/// verifies the delegation off-lock. Only in-flight delegation/key-addition
/// races serialize via the exclusive log path so they always observe an exact
/// durable prefix.
pub struct ConcurrentActionLog<S: LogStorage> {
    log_id: Vec<u8>,
    is_identity: bool,
    profile: Profile,
    alg: HashAlgorithm,
    max_batch_size: usize,
    log: Mutex<ActionLog<S>>,
    delegation_cache: RwLock<DelegationCache>,
    identity_signers: RwLock<IdentitySignerMap>,
    delegation_loads: Mutex<DelegationLoadMap>,
    queue: Mutex<QueueState>,
}

impl<S: LogStorage> fmt::Debug for ConcurrentActionLog<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConcurrentActionLog")
            .field("log_id", &self.log_id.escape_ascii().to_string())
            .field("identity", &self.is_identity)
            .field("profile", &self.profile)
            .field("alg", &self.alg)
            .field("max_batch_size", &self.max_batch_size)
            .finish()
    }
}

impl<S: LogStorage> ConcurrentActionLog<S> {
    /// Wraps `log` with the default group-commit batch limit.
    pub fn new(log: ActionLog<S>) -> Self {
        let delegation_cache = RwLock::new(log.state.delegations.clone());
        let identity_signers = RwLock::new(
            log.state
                .identity
                .as_ref()
                .map_or_else(HashMap::new, IdentityState::parsed_signers),
        );
        Self {
            log_id: log.log_id.clone(),
            is_identity: log.state.identity.is_some(),
            profile: log.state.profile,
            alg: log.state.alg,
            max_batch_size: DEFAULT_MAX_BATCH_SIZE,
            log: Mutex::new(log),
            delegation_cache,
            identity_signers,
            delegation_loads: Mutex::new(HashMap::new()),
            queue: Mutex::new(QueueState::default()),
        }
    }

    /// Eagerly verifies and caches stored delegations (for example after
    /// [`ActionLog::open`]) using `keys` at `identity_position`.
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

        let to_verify = {
            let log = self.lock_log()?;
            let mut uncached: Vec<(Vec<u8>, u64)> = log
                .state
                .delegation_indices
                .iter()
                .filter(|(id, _)| log.state.delegations.get(id).is_none())
                .cloned()
                .collect();
            if uncached.len() > DEFAULT_DELEGATION_CACHE_CAPACITY {
                let start = uncached
                    .len()
                    .saturating_sub(DEFAULT_DELEGATION_CACHE_CAPACITY);
                uncached.drain(..start);
            }
            let mut entries = Vec::with_capacity(uncached.len());
            for (entry_id, index) in uncached {
                let stored = log.storage.get(index)?;
                entries.push((entry_id, stored));
            }
            entries
        };

        if to_verify.is_empty() {
            return Ok(0);
        }

        let mut verified = Vec::with_capacity(to_verify.len());
        for (entry_id, stored) in to_verify {
            let signed = SignedRecord::from_parts(stored.payload, stored.signature);
            if let Ok(del) =
                verify_stored_delegation(&signed, self.profile, keys, identity_position)
            {
                verified.push((entry_id, del));
            }
        }

        let count = verified.len();
        if count > 0 {
            let mut log = self.lock_log()?;
            let mut cache = self.write_delegation_cache()?;
            for (entry_id, del) in verified {
                log.state
                    .delegations
                    .insert(entry_id.clone(), Arc::clone(&del));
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
                    )?;
                    (None, None)
                }
                Some(delegation_id) => {
                    let del =
                        match self.resolve_delegation(delegation_id, keys, identity_position)? {
                            DelegationLookup::Verified(del) => del,
                            DelegationLookup::FallbackExclusive => {
                                return self.with_exclusive_log(|log| {
                                    let (res, newly_cached) =
                                        log.append_inner(payload, sig, keys, identity_position);
                                    if let Some((id, verified)) = newly_cached {
                                        self.write_delegation_cache()?.insert(id, verified);
                                    }
                                    res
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
                        return self.with_exclusive_log(|log| {
                            let res = log.append(payload, sig, keys, identity_position);
                            if res.is_ok() {
                                if let Some(pk) = added_pk {
                                    self.write_identity_signers()?.insert(
                                        SignedHeader::for_key(&pk),
                                        Arc::new(ParsedVerifyKey::from_public_key(&pk)),
                                    );
                                }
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
                    return self.with_exclusive_log(|log| {
                        log.append(payload, sig, keys, identity_position)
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

            // Briefly acquire the log lock to check committed state and read
            // stored delegation bytes without holding the lock during verify.
            enum StorageProbe {
                Cached(Arc<VerifiedDelegation>),
                Stored(StoredEntry),
                Absent,
            }

            let probe = {
                let log = self.lock_log()?;
                if let Some(del) = log.state.delegations.get(delegation_id) {
                    StorageProbe::Cached(del)
                } else if let Some(&index) = log.state.entry_ids.get(delegation_id) {
                    StorageProbe::Stored(log.storage.get(index)?)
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
                StorageProbe::Stored(stored) => {
                    let signed = SignedRecord::from_parts(stored.payload, stored.signature);
                    let verified =
                        verify_stored_delegation(&signed, self.profile, keys, identity_position)?;
                    {
                        let mut log = self.lock_log()?;
                        log.state
                            .delegations
                            .insert(delegation_id.to_vec(), Arc::clone(&verified));
                        self.write_delegation_cache()?
                            .insert(delegation_id.to_vec(), Arc::clone(&verified));
                    }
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

    /// Closes a batch over the current durable prefix, signing the checkpoint
    /// outside the log lock so concurrent writers are not stalled during signing.
    pub fn close_batch(&self, log_key: &KeyPair) -> Result<SignedRecord<Checkpoint>, KernelError> {
        if log_key.profile() != self.profile {
            return Err(KernelError::ProfileMismatch {
                expected: self.profile,
                found: log_key.profile().id().to_vec(),
            });
        }
        let checkpoint = {
            let log = self.lock_log()?;
            log.snapshot_checkpoint(log_key)?
        };
        SignedRecord::sign(&checkpoint, log_key, self.profile)
    }

    /// Unwraps and returns the inner [`ActionLog`].
    pub fn into_inner(self) -> Result<ActionLog<S>, KernelError> {
        self.log.into_inner().map_err(|_| lock_poisoned())
    }

    /// The number of committed entries.
    pub fn len(&self) -> Result<u64, KernelError> {
        Ok(self.lock_log()?.len())
    }

    /// Whether the log has no committed entries.
    pub fn is_empty(&self) -> Result<bool, KernelError> {
        Ok(self.lock_log()?.is_empty())
    }

    /// The stored entry at `index`.
    pub fn get(&self, index: u64) -> Result<StoredEntry, KernelError> {
        self.lock_log()?.get(index)
    }

    /// The envelope of the entry at `index`.
    pub fn envelope(&self, index: u64) -> Result<ServerEnvelope, KernelError> {
        self.lock_log()?.envelope(index)
    }

    /// The log index of the entry with this Entry_ID, if it is in the log.
    pub fn index_of(&self, entry_id: &[u8]) -> Result<Option<u64>, KernelError> {
        Ok(self.lock_log()?.index_of(entry_id))
    }

    /// The Merkle root over every committed entry.
    pub fn root(&self) -> Result<Vec<u8>, KernelError> {
        self.lock_log()?.root()
    }

    /// The log's ID.
    pub fn log_id(&self) -> &[u8] {
        &self.log_id
    }

    /// The profile every entry declares.
    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// The log's hash algorithm.
    pub fn alg(&self) -> HashAlgorithm {
        self.alg
    }

    /// The configured maximum batch size for group commits.
    pub fn max_batch_size(&self) -> usize {
        self.max_batch_size
    }

    fn lock_queue(&self) -> Result<MutexGuard<'_, QueueState>, KernelError> {
        self.queue.lock().map_err(|_| lock_poisoned())
    }

    fn lock_log(&self) -> Result<MutexGuard<'_, ActionLog<S>>, KernelError> {
        self.log.lock().map_err(|_| lock_poisoned())
    }

    fn finish_leadership(
        &self,
        guard: &mut LeaderGuard<'_>,
        prefer_exclusive: bool,
    ) -> Result<NextLeader, KernelError> {
        let mut q = self.lock_queue()?;
        let next = q.select_next_leader(prefer_exclusive);
        guard.disarm();
        drop(q);
        Ok(next)
    }

    fn read_delegation_cache(&self) -> Result<RwLockReadGuard<'_, DelegationCache>, KernelError> {
        self.delegation_cache.read().map_err(|_| lock_poisoned())
    }

    fn write_delegation_cache(&self) -> Result<RwLockWriteGuard<'_, DelegationCache>, KernelError> {
        self.delegation_cache.write().map_err(|_| lock_poisoned())
    }

    fn read_identity_signers(&self) -> Result<RwLockReadGuard<'_, IdentitySignerMap>, KernelError> {
        self.identity_signers.read().map_err(|_| lock_poisoned())
    }

    fn write_identity_signers(
        &self,
    ) -> Result<RwLockWriteGuard<'_, IdentitySignerMap>, KernelError> {
        self.identity_signers.write().map_err(|_| lock_poisoned())
    }

    fn lock_delegation_loads(&self) -> Result<MutexGuard<'_, DelegationLoadMap>, KernelError> {
        self.delegation_loads.lock().map_err(|_| lock_poisoned())
    }

    fn with_exclusive_log<R>(
        &self,
        f: impl FnOnce(&mut ActionLog<S>) -> Result<R, KernelError>,
    ) -> Result<R, KernelError> {
        let waiter = {
            let mut q = self.lock_queue()?;
            if q.poisoned {
                return Err(lock_poisoned());
            }
            if !q.leader_active && q.pending.is_empty() && q.exclusive_waiters.is_empty() {
                q.leader_active = true;
                None
            } else {
                let w = Arc::new(ExclusiveWaiter::new());
                q.exclusive_waiters.push_back(Arc::clone(&w));
                Some(w)
            }
        };

        if let Some(w) = waiter {
            match w.wait() {
                ExclusiveOutcome::Granted => {}
                ExclusiveOutcome::Poisoned => return Err(lock_poisoned()),
            }
        }

        let mut guard = LeaderGuard::new(&self.queue);
        let result = {
            let mut log = self.lock_log()?;
            f(&mut log)
        };

        let next = self.finish_leadership(&mut guard, false)?;
        notify_next_leader(next);
        result
    }

    fn submit_verified(&self, item: VerifiedAppend) -> Result<ServerEnvelope, KernelError> {
        let queued = {
            let mut q = self.lock_queue()?;
            if q.poisoned {
                return Err(lock_poisoned());
            }

            // Fast path: uncontended caller becomes leader immediately without
            // allocating a waiter or waking another thread.
            if !q.leader_active && q.pending.is_empty() && q.exclusive_waiters.is_empty() {
                q.leader_active = true;
                Err(item)
            } else {
                let w = Arc::new(Waiter::new());
                q.pending.push_back(PendingAppend {
                    waiter: Arc::clone(&w),
                    item,
                });
                Ok(w)
            }
        };

        let item = match queued {
            Ok(w) => return self.await_queued_append(w),
            Err(item) => item,
        };

        let mut guard = LeaderGuard::new(&self.queue);
        let completed = self.commit_batch(vec![(None, item)])?;

        let next = self.finish_leadership(&mut guard, true)?;
        notify_next_leader(next);

        completed.into_iter().next().map_or_else(
            || Err(KernelError::InvalidParams("missing leader commit result")),
            |(_, res)| res,
        )
    }

    fn await_queued_append(&self, my_waiter: Arc<Waiter>) -> Result<ServerEnvelope, KernelError> {
        match my_waiter.wait() {
            WaiterOutcome::Completed(res) => res,
            WaiterOutcome::Poisoned => Err(lock_poisoned()),
            WaiterOutcome::PromoteToLeader => {
                let mut guard = LeaderGuard::new(&self.queue);
                let batch = {
                    let mut q = self.lock_queue()?;
                    if q.poisoned {
                        return Err(lock_poisoned());
                    }
                    let count = q.pending.len().min(self.max_batch_size);
                    let mut batch = Vec::with_capacity(count);
                    for _ in 0..count {
                        if let Some(entry) = q.pending.pop_front() {
                            if Arc::ptr_eq(&entry.waiter, &my_waiter) {
                                batch.push((None, entry.item));
                            } else {
                                batch.push((Some(FollowerHandle::new(entry.waiter)), entry.item));
                            }
                        }
                    }
                    batch
                };

                let completed = self.commit_batch(batch)?;
                let next = self.finish_leadership(&mut guard, true)?;
                notify_next_leader(next);

                let mut my_result = None;
                for (follower, res) in completed {
                    match follower {
                        None => my_result = Some(res),
                        Some(handle) => handle.complete(res),
                    }
                }
                my_result.unwrap_or(Err(KernelError::InvalidParams(
                    "missing leader commit result",
                )))
            }
        }
    }

    fn commit_batch(
        &self,
        batch: Vec<(Option<FollowerHandle>, VerifiedAppend)>,
    ) -> Result<Vec<CompletedAppend>, KernelError> {
        let mut log = self.lock_log()?;
        let mut next_index = log.storage.len();
        let mut prev_entry_hash = log.state.prev_entry_hash.clone();
        let mut batch_envelopes: HashMap<Vec<u8>, ServerEnvelope> =
            HashMap::with_capacity(batch.len());
        let mut to_persist: Vec<StoredEntry> = Vec::with_capacity(batch.len());
        let mut outcomes: Vec<(Option<FollowerHandle>, BatchItemOutcome)> =
            Vec::with_capacity(batch.len());
        let mut identity_undos: Vec<IdentityUndo> = Vec::new();
        let mut added_identity_keys: Vec<(SignedHeader, PublicKey)> = Vec::new();

        for (id, item) in batch {
            if let Some(&existing_index) = log.state.entry_ids.get(&item.entry_id) {
                let err = match log.envelope(existing_index) {
                    Ok(existing) => KernelError::DuplicateEntry {
                        entry_id: hex::encode(&item.entry_id),
                        existing: Box::new(existing),
                    },
                    Err(e) => e,
                };
                outcomes.push((id, BatchItemOutcome::AlreadyCommittedError(err)));
                continue;
            }
            if let Some(existing) = batch_envelopes.get(&item.entry_id) {
                outcomes.push((
                    id,
                    BatchItemOutcome::IntraBatchDuplicate {
                        entry_id: hex::encode(&item.entry_id),
                        existing: Box::new(existing.clone()),
                    },
                ));
                continue;
            }

            let Some(incremented) = next_index.checked_add(1) else {
                outcomes.push((
                    id,
                    BatchItemOutcome::AlreadyCommittedError(KernelError::InvalidParams(
                        "log index overflow",
                    )),
                ));
                continue;
            };

            let server_time = log.clock.now();
            if let Some((ref action, ref del)) = item.delegated_action {
                if let Err(err) = delegation_covers(&del.record, action, server_time) {
                    outcomes.push((id, BatchItemOutcome::AlreadyCommittedError(err.into())));
                    continue;
                }
            }

            let (identity_position, tentative_change, added_key) = match item.identity_entry {
                Some(entry) => {
                    let Some(id_state) = log.state.identity.as_ref() else {
                        outcomes.push((
                            id,
                            BatchItemOutcome::AlreadyCommittedError(KernelError::InvalidParams(
                                "not an identity log",
                            )),
                        ));
                        continue;
                    };
                    match entry {
                        PreverifiedIdentityEntry::Identity { record, signer } => {
                            if let Err(err) = id_state.authorize_identity(
                                next_index,
                                &item.entry_id,
                                &record,
                                &signer,
                            ) {
                                outcomes.push((id, BatchItemOutcome::AlreadyCommittedError(err)));
                                continue;
                            }
                            let added_key = record
                                .change
                                .public_key()
                                .map(|pk| (SignedHeader::for_key(pk), pk.clone()));
                            (
                                next_index,
                                Some(IdentityChangeToApply::Record(record)),
                                added_key,
                            )
                        }
                        PreverifiedIdentityEntry::Approval { record, approver } => {
                            if let Err(err) =
                                id_state.authorize_approval(next_index, &record, &approver)
                            {
                                outcomes.push((id, BatchItemOutcome::AlreadyCommittedError(err)));
                                continue;
                            }
                            let approved = record.approved.clone();
                            (
                                next_index,
                                Some(IdentityChangeToApply::Approval(
                                    approved,
                                    Approval { approver, record },
                                )),
                                None,
                            )
                        }
                    }
                }
                None => (item.identity_position, None, None),
            };

            let envelope = ServerEnvelope {
                index: next_index,
                prev_entry_hash: prev_entry_hash.clone(),
                entry_id: item.entry_id.clone(),
                sig_hash: item.sig_hash,
                server_time,
                identity_position,
                merge_record: None,
            };
            let envelope_bytes = match envelope.encode() {
                Ok(bytes) => bytes,
                Err(e) => {
                    outcomes.push((id, BatchItemOutcome::AlreadyCommittedError(e)));
                    continue;
                }
            };

            if let Some(change) = tentative_change {
                if let Some(id_state) = log.state.identity.as_mut() {
                    let undo = id_state.apply_tentative(next_index, change);
                    identity_undos.push(undo);
                }
                if let Some(added) = added_key {
                    added_identity_keys.push(added);
                }
            }

            let envelope_hash = log.state.alg.digest(&envelope_bytes);
            prev_entry_hash = envelope_hash.clone();
            next_index = incremented;
            batch_envelopes.insert(item.entry_id.clone(), envelope.clone());
            to_persist.push(StoredEntry {
                envelope: envelope_bytes.clone(),
                payload: item.payload,
                signature: item.signature,
            });
            outcomes.push((
                id,
                BatchItemOutcome::Accepted {
                    envelope,
                    envelope_bytes,
                    envelope_hash,
                    entry_id: item.entry_id,
                    verified_delegation: item.verified_delegation,
                },
            ));
        }

        let persist_result = if to_persist.is_empty() {
            Ok(())
        } else {
            log.storage.append_batch(&to_persist)
        };

        let mut completed = Vec::with_capacity(outcomes.len());
        match persist_result {
            Ok(()) => {
                let mut newly_cached: Vec<CachedDelegation> = Vec::new();
                for (id, outcome) in outcomes {
                    let res = match outcome {
                        BatchItemOutcome::Accepted {
                            envelope,
                            envelope_bytes,
                            envelope_hash,
                            entry_id,
                            verified_delegation,
                        } => {
                            if let Some(del) = verified_delegation {
                                log.state
                                    .delegation_indices
                                    .push((entry_id.clone(), envelope.index));
                                log.state
                                    .delegations
                                    .insert(entry_id.clone(), Arc::clone(&del));
                                newly_cached.push((entry_id.clone(), del));
                            }
                            log.state.record_accepted_with_hash(
                                envelope.index,
                                entry_id,
                                &envelope_bytes,
                                envelope_hash,
                                None,
                            );
                            Ok(envelope)
                        }
                        BatchItemOutcome::IntraBatchDuplicate { entry_id, existing } => {
                            Err(KernelError::DuplicateEntry { entry_id, existing })
                        }
                        BatchItemOutcome::AlreadyCommittedError(err) => Err(err),
                    };
                    completed.push((id, res));
                }
                if !newly_cached.is_empty() {
                    let mut cache = self.write_delegation_cache()?;
                    for (entry_id, del) in newly_cached {
                        cache.insert(entry_id, del);
                    }
                }
                if !added_identity_keys.is_empty() {
                    let mut signers = self.write_identity_signers()?;
                    for (header, pk) in added_identity_keys {
                        signers.insert(header, Arc::new(ParsedVerifyKey::from_public_key(&pk)));
                    }
                }
            }
            Err(storage_err) => {
                if let Some(id_state) = log.state.identity.as_mut() {
                    for undo in identity_undos.into_iter().rev() {
                        id_state.rollback(undo);
                    }
                }
                for (id, outcome) in outcomes {
                    let res = match outcome {
                        BatchItemOutcome::Accepted { .. }
                        | BatchItemOutcome::IntraBatchDuplicate { .. } => {
                            Err(clone_kernel_error(&storage_err))
                        }
                        BatchItemOutcome::AlreadyCommittedError(err) => Err(err),
                    };
                    completed.push((id, res));
                }
            }
        }
        Ok(completed)
    }
}

#[cfg(test)]
mod backend_tests;
