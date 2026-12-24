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
    notify_next_leader, CompletedAppend, ExclusiveOutcome, ExclusiveWaiter, FollowerHandle,
    LeaderGuard, NextLeader, PendingAppend, QueueState, VerifiedAppend, Waiter, WaiterOutcome,
};

use super::authorize::{
    authorize_decoded_delegation, authorize_decoded_direct_action, check_profile,
    decode_repo_entry, preverify_cached_delegated_action, record_type, verify_stored_delegation,
    DecodedRepoEntry, DelegationCache, IdentityChangeToApply, IdentityState, VerifiedDelegation,
};
use super::checkpoint::Checkpoint;
use super::{LogStorage, ServerEnvelope, StoredEntry};
use crate::clock::Clock;
use crate::crypto::{KeyId, KeyPair, Profile, PublicKey, Signature};
use crate::encoding::Canonical;
use crate::error::{DelegationError, KernelError};
use crate::hash::HashAlgorithm;
use crate::identity::{delegation_covers, KeyState, KeyStateModel, RecoveryPolicy};
use crate::merkle::MerkleTree;
use crate::record::SignedRecord;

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
        self.merkle.push(envelope);
        self.prev_entry_hash = self.alg.digest(envelope);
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
        entry_id: Vec<u8>,
        verified_delegation: Option<Arc<VerifiedDelegation>>,
    },
}

/// Thread-safe leader-follower group-commit wrapper around [`ActionLog`].
///
/// For [`LogKind::Repo`] entries (direct actions, delegation records, and
/// delegated actions whose delegation is present in the verified cache),
/// record decoding, profile checking, `entry_id` hashing, and signature
/// verification run outside the commit lock so multiple threads verify in
/// parallel across CPU cores. Waiting writers coalesce into one
/// [`LogStorage::append_batch`] flush led by one caller thread, with no
/// background OS threads.
///
/// Delegated actions on a delegation cache miss, [`LogKind::Identity`] entries,
/// and [`close_batch`](Self::close_batch) serialize cleanly with committed
/// batches so they always observe an exact durable prefix.
pub struct ConcurrentActionLog<S: LogStorage> {
    log_id: Vec<u8>,
    is_identity: bool,
    profile: Profile,
    alg: HashAlgorithm,
    max_batch_size: usize,
    state: RwLock<LogState>,
    storage: Mutex<S>,
    clock: Mutex<Box<dyn Clock>>,
    delegation_cache: RwLock<DelegationCache>,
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
        let ActionLog {
            log_id,
            storage,
            clock,
            state,
        } = log;
        let is_identity = state.identity.is_some();
        let profile = state.profile;
        let alg = state.alg;
        let delegation_cache = RwLock::new(state.delegations.clone());
        Self {
            log_id,
            is_identity,
            profile,
            alg,
            max_batch_size: DEFAULT_MAX_BATCH_SIZE,
            state: RwLock::new(state),
            storage: Mutex::new(storage),
            clock: Mutex::new(clock),
            delegation_cache,
            queue: Mutex::new(QueueState::default()),
        }
    }

    /// Appends a signed entry and returns its durable [`ServerEnvelope`].
    ///
    /// Never returns `Ok` until the entry's batch has been durably persisted
    /// by [`LogStorage::append_batch`] (or [`LogStorage::append`] on the
    /// sequential path) and applied to in-memory log state.
    pub fn append(
        &self,
        payload: &[u8],
        sig: &Signature,
        keys: &dyn KeyResolver,
        identity_position: u64,
    ) -> Result<ServerEnvelope, KernelError> {
        if self.is_identity {
            return self.with_exclusive_log(|| {
                self.append_exclusive(payload, sig, keys, identity_position)
            });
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
                    let cached = self.read_delegation_cache()?.get(delegation_id);
                    let Some(del) = cached else {
                        return self.with_exclusive_log(|| {
                            self.append_exclusive(payload, sig, keys, identity_position)
                        });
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
        })
    }

    /// Closes a batch over the current durable prefix, snapshotting from the
    /// durable read state without acquiring the storage lock and signing the
    /// checkpoint outside all locks so concurrent writers are not stalled.
    pub fn close_batch(&self, log_key: &KeyPair) -> Result<SignedRecord<Checkpoint>, KernelError> {
        if log_key.profile() != self.profile {
            return Err(KernelError::ProfileMismatch {
                expected: self.profile,
                found: log_key.profile().id().to_vec(),
            });
        }
        let checkpoint = {
            let state = self.read_state()?;
            let tree_size = state.merkle.len();
            let root_hash = state.merkle.root(tree_size)?;
            let time = self.clock_now()?;
            Checkpoint {
                log_id: self.log_id.clone(),
                tree_size,
                root_hash,
                time,
                log_key_id: log_key.key_id(),
            }
        };
        SignedRecord::sign(&checkpoint, log_key, self.profile)
    }

    /// Unwraps and returns the inner [`ActionLog`].
    pub fn into_inner(self) -> Result<ActionLog<S>, KernelError> {
        let state = self.state.into_inner().map_err(|_| lock_poisoned())?;
        let storage = self.storage.into_inner().map_err(|_| lock_poisoned())?;
        let clock = self.clock.into_inner().map_err(|_| lock_poisoned())?;
        Ok(ActionLog {
            log_id: self.log_id,
            storage,
            clock,
            state,
        })
    }

    /// The number of committed entries.
    pub fn len(&self) -> Result<u64, KernelError> {
        Ok(self.read_state()?.merkle.len())
    }

    /// Whether the log has no committed entries.
    pub fn is_empty(&self) -> Result<bool, KernelError> {
        Ok(self.read_state()?.merkle.len() == 0)
    }

    /// The stored entry at `index`.
    pub fn get(&self, index: u64) -> Result<StoredEntry, KernelError> {
        self.lock_storage()?.get(index)
    }

    /// The envelope of the entry at `index`.
    pub fn envelope(&self, index: u64) -> Result<ServerEnvelope, KernelError> {
        Ok(ServerEnvelope::decode(
            &self.lock_storage()?.get(index)?.envelope,
        )?)
    }

    /// The log index of the entry with this Entry_ID, if it is in the log.
    pub fn index_of(&self, entry_id: &[u8]) -> Result<Option<u64>, KernelError> {
        Ok(self.read_state()?.entry_ids.get(entry_id).copied())
    }

    /// The Merkle root over every committed entry.
    pub fn root(&self) -> Result<Vec<u8>, KernelError> {
        let state = self.read_state()?;
        Ok(state.merkle.root(state.merkle.len())?)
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

    fn read_state(&self) -> Result<RwLockReadGuard<'_, LogState>, KernelError> {
        self.state.read().map_err(|_| lock_poisoned())
    }

    fn write_state(&self) -> Result<RwLockWriteGuard<'_, LogState>, KernelError> {
        self.state.write().map_err(|_| lock_poisoned())
    }

    fn lock_storage(&self) -> Result<MutexGuard<'_, S>, KernelError> {
        self.storage.lock().map_err(|_| lock_poisoned())
    }

    fn clock_now(&self) -> Result<u64, KernelError> {
        Ok(self.clock.lock().map_err(|_| lock_poisoned())?.now())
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

    fn with_exclusive_log<R>(
        &self,
        f: impl FnOnce() -> Result<R, KernelError>,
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
        let result = f();

        let next = self.finish_leadership(&mut guard, false)?;
        notify_next_leader(next);
        result
    }

    /// Runs a single sequential append while holding exclusive leadership from
    /// `self.queue`. Releases `state` before calling `storage.append` and
    /// publishes in-memory state updates only after `storage.append` returns
    /// `Ok(())`.
    fn append_exclusive(
        &self,
        payload: &[u8],
        sig: &Signature,
        keys: &dyn KeyResolver,
        identity_position: u64,
    ) -> Result<ServerEnvelope, KernelError> {
        // 1. Record type and profile.
        let (kind, tag) = record_type(self.is_identity, payload)?;
        check_profile(payload, tag, self.profile)?;

        // 2. Duplicates and durable prefix metadata under a brief read lock.
        let entry_id = self.alg.digest(payload);
        let (existing_index, index, prev_entry_hash) = {
            let state = self.read_state()?;
            (
                state.entry_ids.get(&entry_id).copied(),
                state.merkle.len(),
                state.prev_entry_hash.clone(),
            )
        };
        if let Some(existing) = existing_index {
            let env = self.envelope(existing)?;
            return Err(KernelError::DuplicateEntry {
                entry_id: hex::encode(&entry_id),
                existing: Box::new(env),
            });
        }

        // 3. One server time for the checks and the envelope.
        let server_time = self.clock_now()?;

        // 4. Signer and authorization.
        let mut pending_delegation: Option<Arc<VerifiedDelegation>> = None;
        let (identity_position, change) = if self.is_identity {
            let change = {
                let state = self.read_state()?;
                let id_state = state
                    .identity
                    .as_ref()
                    .ok_or(KernelError::InvalidParams("missing identity state"))?;
                id_state.check(kind, index, &entry_id, self.profile, payload, sig, true)?
            };
            (index, Some(change))
        } else {
            let decoded = decode_repo_entry(self.profile, payload)?;
            match decoded {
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
                    }
                    Some(delegation_id) => {
                        let cached = self.read_state()?.delegations.get(delegation_id);
                        let del = match cached {
                            Some(del) => del,
                            None => {
                                let i = self
                                    .read_state()?
                                    .entry_ids
                                    .get(delegation_id)
                                    .copied()
                                    .ok_or(DelegationError::Missing)?;
                                let stored = self.get(i)?;
                                let signed =
                                    SignedRecord::from_parts(stored.payload, stored.signature);
                                let verified = verify_stored_delegation(
                                    &signed,
                                    self.profile,
                                    keys,
                                    identity_position,
                                )?;
                                self.write_state()?
                                    .delegations
                                    .insert(delegation_id.clone(), Arc::clone(&verified));
                                self.write_delegation_cache()?
                                    .insert(delegation_id.clone(), Arc::clone(&verified));
                                verified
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
                        delegation_covers(&del.record, &record, server_time)?;
                    }
                },
                DecodedRepoEntry::Delegation { header, record } => {
                    let verified = authorize_decoded_delegation(
                        &header,
                        record,
                        self.profile,
                        payload,
                        sig,
                        keys,
                        identity_position,
                    )?;
                    pending_delegation = Some(Arc::new(verified));
                }
            }
            (identity_position, None)
        };

        // 5. Envelope, durable persistence (without holding `state`), then in-memory state.
        let envelope = ServerEnvelope {
            index,
            prev_entry_hash,
            entry_id: entry_id.clone(),
            sig_hash: self.alg.digest(sig.bytes()),
            server_time,
            identity_position,
            merge_record: None,
        };
        let envelope_bytes = envelope.encode()?;
        {
            let mut storage = self.lock_storage()?;
            storage.append(&StoredEntry {
                envelope: envelope_bytes.clone(),
                payload: payload.to_vec(),
                signature: sig.clone(),
            })?;
        }
        {
            let mut state = self.write_state()?;
            state.record_accepted(index, entry_id.clone(), &envelope_bytes, change);
            if let Some(ref del) = pending_delegation {
                state.delegations.insert(entry_id.clone(), Arc::clone(del));
            }
        }
        if let Some(del) = pending_delegation {
            self.write_delegation_cache()?.insert(entry_id, del);
        }
        Ok(envelope)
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

                let mut my_result = None;
                for (follower, res) in completed {
                    match follower {
                        None => my_result = Some(res),
                        Some(handle) => handle.complete(res),
                    }
                }

                let next = self.finish_leadership(&mut guard, true)?;
                notify_next_leader(next);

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
        let (mut next_index, mut prev_entry_hash, existing_dups) = {
            let state = self.read_state()?;
            let next_index = state.merkle.len();
            let prev_entry_hash = state.prev_entry_hash.clone();
            let mut existing_dups: Vec<Option<u64>> = Vec::with_capacity(batch.len());
            for (_, item) in &batch {
                existing_dups.push(state.entry_ids.get(&item.entry_id).copied());
            }
            (next_index, prev_entry_hash, existing_dups)
        };
        let mut batch_envelopes: HashMap<Vec<u8>, ServerEnvelope> =
            HashMap::with_capacity(batch.len());
        let mut to_persist: Vec<StoredEntry> = Vec::with_capacity(batch.len());
        let mut outcomes: Vec<(Option<FollowerHandle>, BatchItemOutcome)> =
            Vec::with_capacity(batch.len());

        for ((id, item), existing_index) in batch.into_iter().zip(existing_dups) {
            if let Some(existing_index) = existing_index {
                let err = match self.envelope(existing_index) {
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

            let server_time = self.clock_now()?;
            if let Some((ref action, ref del)) = item.delegated_action {
                if let Err(err) = delegation_covers(&del.record, action, server_time) {
                    outcomes.push((id, BatchItemOutcome::AlreadyCommittedError(err.into())));
                    continue;
                }
            }
            let envelope = ServerEnvelope {
                index: next_index,
                prev_entry_hash: prev_entry_hash.clone(),
                entry_id: item.entry_id.clone(),
                sig_hash: item.sig_hash,
                server_time,
                identity_position: item.identity_position,
                merge_record: None,
            };
            let envelope_bytes = match envelope.encode() {
                Ok(bytes) => bytes,
                Err(e) => {
                    outcomes.push((id, BatchItemOutcome::AlreadyCommittedError(e)));
                    continue;
                }
            };

            prev_entry_hash = self.alg.digest(&envelope_bytes);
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
                    entry_id: item.entry_id,
                    verified_delegation: item.verified_delegation,
                },
            ));
        }

        let persist_result = if to_persist.is_empty() {
            Ok(())
        } else {
            let mut storage = self.lock_storage()?;
            storage.append_batch(&to_persist)
        };

        let mut completed = Vec::with_capacity(outcomes.len());
        match persist_result {
            Ok(()) => {
                let mut newly_cached: Vec<CachedDelegation> = Vec::new();
                {
                    let mut state = self.write_state()?;
                    for (id, outcome) in outcomes {
                        let res = match outcome {
                            BatchItemOutcome::Accepted {
                                envelope,
                                envelope_bytes,
                                entry_id,
                                verified_delegation,
                            } => {
                                if let Some(del) = verified_delegation {
                                    state.delegations.insert(entry_id.clone(), Arc::clone(&del));
                                    newly_cached.push((entry_id.clone(), del));
                                }
                                state.record_accepted(
                                    envelope.index,
                                    entry_id,
                                    &envelope_bytes,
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
                }
                if !newly_cached.is_empty() {
                    let mut cache = self.write_delegation_cache()?;
                    for (entry_id, del) in newly_cached {
                        cache.insert(entry_id, del);
                    }
                }
            }
            Err(storage_err) => {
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
