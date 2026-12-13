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

use crate::crypto::{KeyId, Profile, PublicKey};
use crate::encoding::Canonical;
use crate::error::{DecodeError, KernelError, SigError};
use crate::hash::HashAlgorithm;
use crate::identity::{KeyState, KeyStateModel, RecoveryPolicy};
use crate::log::authorize::{
    authorize_repo_entry, check_profile, record_type, IdentityState, RecordType,
};
use crate::log::{KeyResolver, ServerEnvelope, StoredEntry};
use crate::merkle::MerkleTree;
use crate::record::{
    previous_operation_hash, ActionRecord, DelegationRecord, LocalOperationRecord, Payload,
    SignedRecord,
};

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

/// The hash chain, Entry_ID set and Merkle tree over the entries that passed.
struct Chain {
    alg: HashAlgorithm,
    /// The number of entries that passed, which is the next entry's index.
    passed: u64,
    prev_entry_hash: Vec<u8>,
    entry_ids: HashMap<Vec<u8>, u64>,
    merkle: MerkleTree,
}

impl Chain {
    fn new(alg: HashAlgorithm) -> Self {
        Self {
            alg,
            passed: 0,
            prev_entry_hash: alg.zero(),
            entry_ids: HashMap::new(),
            merkle: MerkleTree::new(alg),
        }
    }

    /// Checks 1 to 7 for the next entry; returns its envelope and Entry_ID.
    fn check(
        &self,
        stored: &StoredEntry,
        identity_log: bool,
    ) -> Result<(ServerEnvelope, Vec<u8>), VerifyFailure> {
        let index = self.passed;
        let env = ServerEnvelope::decode(&stored.envelope).map_err(VerifyFailure::Envelope)?;
        if env.index != index {
            return Err(VerifyFailure::Index { found: env.index });
        }
        if env.prev_entry_hash != self.prev_entry_hash {
            return Err(VerifyFailure::PrevEntryHash);
        }
        let entry_id = self.alg.digest(&stored.payload);
        if env.entry_id != entry_id {
            return Err(VerifyFailure::EntryId);
        }
        if env.sig_hash != self.alg.digest(stored.signature.bytes()) {
            return Err(VerifyFailure::SigHash);
        }
        if env.merge_record.is_some() {
            return Err(VerifyFailure::MergeRecord);
        }
        if identity_log && env.identity_position != index {
            return Err(VerifyFailure::IdentityPosition {
                found: env.identity_position,
            });
        }
        if let Some(&first) = self.entry_ids.get(&entry_id) {
            return Err(VerifyFailure::DuplicateEntry { first });
        }
        Ok((env, entry_id))
    }

    /// Records a passing entry.
    fn accept(&mut self, entry_id: Vec<u8>, envelope: &[u8]) {
        self.merkle.push(envelope);
        self.prev_entry_hash = self.alg.digest(envelope);
        self.entry_ids.insert(entry_id, self.passed);
        // A log can't hold 2^64 entries; saturating keeps this panic-free.
        self.passed = self.passed.saturating_add(1);
    }

    /// The report, comparing the root with `expected_root` if every entry passed.
    fn report(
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

/// Public keys from the caller's resolver, key state from the Identity_Log's
/// model. A resolved key must still have the Key_ID asked for, so any key
/// source will do; key state is only ever taken from the model.
struct IdentityKeys<'a> {
    keys: &'a dyn KeyResolver,
    identity: &'a KeyStateModel,
}

impl KeyResolver for IdentityKeys<'_> {
    fn public_key(&self, key_id: &KeyId) -> Option<PublicKey> {
        self.keys.public_key(key_id)
    }

    fn key_state(&self, key_id: &KeyId, identity_position: u64) -> KeyState {
        self.identity.state(key_id, identity_position)
    }
}

/// The flag for an entry signed by `key` with this envelope, if any.
fn compromise_flag(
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
        let resolver = IdentityKeys { keys, identity };
        let mut chain = Chain::new(self.alg);
        // The delegation entries already checked, by Entry_ID.
        let mut delegations: HashMap<Vec<u8>, SignedRecord<DelegationRecord>> = HashMap::new();
        // The flagged delegation entries, by Entry_ID, with their indexes.
        let mut flagged_delegations: HashMap<Vec<u8>, u64> = HashMap::new();
        let mut flagged = Vec::new();
        for stored in entries {
            let index = chain.passed;
            let checked = chain.check(&stored, false).and_then(|(env, entry_id)| {
                let (kind, tag) = record_type(false, &stored.payload).map_err(KernelError::from)?;
                check_profile(&stored.payload, tag, self.profile)?;
                let lookup = |id: &[u8]| Ok(delegations.get(id).cloned());
                let signer = authorize_repo_entry(
                    kind,
                    self.profile,
                    &stored.payload,
                    &stored.signature,
                    &resolver,
                    env.identity_position,
                    env.server_time,
                    &lookup,
                )?;
                Ok((env, entry_id, kind, signer))
            });
            let (env, entry_id, kind, signer) = match checked {
                Ok(c) => c,
                Err(failure) => return chain.report(Some((index, failure)), flagged, None),
            };
            let own_flag =
                compromise_flag(identity, &signer, env.server_time, env.identity_position);
            let own_flagged = own_flag.is_some();
            if let Some(reason) = own_flag {
                flagged.push((index, reason));
            }
            if kind == RecordType::Action {
                // The action decoded during authorization; a named delegation
                // passed earlier, or the action would have been rejected.
                let named = Payload::<ActionRecord>::decode(&stored.payload)
                    .ok()
                    .and_then(|p| p.record.delegation);
                if let Some(&delegation_index) = named.and_then(|id| flagged_delegations.get(&id)) {
                    flagged.push((
                        index,
                        FlagReason::UnderFlaggedDelegation { delegation_index },
                    ));
                }
            }
            chain.accept(entry_id.clone(), &stored.envelope);
            if kind == RecordType::Delegation {
                if own_flagged {
                    flagged_delegations.insert(entry_id.clone(), index);
                }
                delegations.insert(
                    entry_id,
                    SignedRecord::from_parts(stored.payload, stored.signature),
                );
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
        let mut chain = Chain::new(self.alg);
        // (index, signer, server time, Identity_Position) of each passing entry.
        let mut signed = Vec::new();
        let mut failure = None;
        for stored in entries {
            let index = chain.passed;
            let checked = chain.check(&stored, true).and_then(|(env, entry_id)| {
                let (kind, tag) = record_type(true, &stored.payload).map_err(KernelError::from)?;
                check_profile(&stored.payload, tag, self.profile)?;
                let change = state.check(
                    kind,
                    index,
                    &entry_id,
                    self.profile,
                    &stored.payload,
                    &stored.signature,
                    true,
                )?;
                Ok((env, entry_id, change))
            });
            match checked {
                Ok((env, entry_id, change)) => {
                    signed.push((
                        index,
                        *change.signer(),
                        env.server_time,
                        env.identity_position,
                    ));
                    state.apply(index, change);
                    chain.accept(entry_id, &stored.envelope);
                }
                Err(f) => {
                    failure = Some((index, f));
                    break;
                }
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
        let key_id = device_key.key_id();
        let mut previous = None;
        for (position, op) in (0u64..).zip(ops) {
            let record = op.decode_record()?;
            if record.previous != previous_operation_hash(previous, self.alg) {
                return Err(KernelError::BrokenChain { position });
            }
            if record.signer != key_id {
                return Err(SigError::KeyIdMismatch.into());
            }
            op.verify(self.profile, device_key)?;
            previous = Some(op);
        }
        Ok(())
    }
}

#[cfg(test)]
mod backend_tests {
    use std::sync::Arc;

    use super::*;
    use crate::clock::{Clock, FixedClock};
    use crate::crypto::{KeyPair, Signature};
    use crate::error::DelegationError;
    use crate::identity::MAX_DELEGATION_MS;
    use crate::log::{ActionLog, LogConfig, LogKind, LogStorage, MemoryLogStorage};
    use crate::record::{
        ActionRecord, ActionScope, ActionType, ApprovalRecord, ApproverRole, DelegationScope,
        IdentityChange, IdentityRecord, Signable,
    };

    const P: Profile = Profile::Default;
    const ALG: HashAlgorithm = HashAlgorithm::Sha384;
    const T0: u64 = 1_000_000;

    fn key() -> KeyPair {
        KeyPair::generate(P).unwrap()
    }

    fn signed<T: Signable>(rec: &T, k: &KeyPair) -> SignedRecord<T> {
        SignedRecord::sign(rec, k, P).unwrap()
    }

    fn verifier() -> Verifier {
        Verifier::new(P, ALG)
    }

    fn clock() -> (Arc<FixedClock>, Box<dyn Clock>) {
        let c = Arc::new(FixedClock::new(T0));
        (c.clone(), Box::new(c))
    }

    fn open(kind: LogKind) -> (ActionLog<MemoryLogStorage>, Arc<FixedClock>) {
        let (c, boxed) = clock();
        let config = LogConfig {
            log_id: b"log".to_vec(),
            kind,
            profile: P,
            alg: ALG,
        };
        (
            ActionLog::open(MemoryLogStorage::new(), config, boxed).unwrap(),
            c,
        )
    }

    fn entries<S: LogStorage>(log: &ActionLog<S>) -> Vec<StoredEntry> {
        (0..log.len()).map(|i| log.get(i).unwrap()).collect()
    }

    fn identity_rec(account: &[u8], subject: &KeyPair, change: IdentityChange) -> IdentityRecord {
        IdentityRecord {
            account: account.to_vec(),
            subject: subject.key_id(),
            change,
            client_time: 0,
        }
    }

    fn approval(entry_id: &[u8], role: ApproverRole) -> ApprovalRecord {
        ApprovalRecord {
            approved: entry_id.to_vec(),
            role,
            client_time: 0,
        }
    }

    fn action(actor: KeyId, delegation: Option<Vec<u8>>, path: &[u8], t: u64) -> ActionRecord {
        ActionRecord {
            action_type: ActionType::Land,
            actor,
            // An agent acts for the delegation's workload (Requirement 11.18).
            device: if delegation.is_some() {
                b"ci".to_vec()
            } else {
                b"laptop".to_vec()
            },
            agent_run: delegation.as_ref().map(|_| b"run".to_vec()),
            delegation,
            scope: ActionScope {
                repository: b"acme/widgets".to_vec(),
                paths: vec![path.to_vec()],
            },
            base: None,
            inputs: vec![],
            outputs: vec![],
            intent: None,
            client_time: t,
        }
    }

    fn delegation(delegator: &KeyPair, agent: &KeyPair, length: u64) -> DelegationRecord {
        DelegationRecord {
            delegator: delegator.key_id(),
            agent_public_key: agent.public().clone(),
            workload: b"ci".to_vec(),
            agent_run: b"run".to_vec(),
            scopes: vec![DelegationScope {
                repository: b"acme/widgets".to_vec(),
                patterns: vec![b"src/**".to_vec()],
                actions: vec![ActionType::Land],
            }],
            not_before: T0,
            expiry: T0 + length,
        }
    }

    /// Stored entries for `items` (payload, signature, server time,
    /// Identity_Position) with envelopes that chain correctly, as a log owner
    /// who skipped the append checks would write them.
    fn chained(items: &[(Vec<u8>, Signature, u64, u64)]) -> Vec<StoredEntry> {
        let mut prev = ALG.zero();
        let mut out = Vec::new();
        for (i, (payload, signature, server_time, identity_position)) in items.iter().enumerate() {
            let env = ServerEnvelope {
                index: i as u64,
                prev_entry_hash: prev,
                entry_id: ALG.digest(payload),
                sig_hash: ALG.digest(signature.bytes()),
                server_time: *server_time,
                identity_position: *identity_position,
                merge_record: None,
            }
            .encode()
            .unwrap();
            prev = ALG.digest(&env);
            out.push(StoredEntry {
                envelope: env,
                payload: payload.clone(),
                signature: signature.clone(),
            });
        }
        out
    }

    fn item<T>(s: &SignedRecord<T>, t: u64, position: u64) -> (Vec<u8>, Signature, u64, u64) {
        (s.payload.clone(), s.signature.clone(), t, position)
    }

    /// Entries re-read as (payload, signature, server time, Identity_Position).
    fn items(entries: &[StoredEntry]) -> Vec<(Vec<u8>, Signature, u64, u64)> {
        entries
            .iter()
            .map(|e| {
                let env = ServerEnvelope::decode(&e.envelope).unwrap();
                (
                    e.payload.clone(),
                    e.signature.clone(),
                    env.server_time,
                    env.identity_position,
                )
            })
            .collect()
    }

    /// An identity log with two admins (threshold 2) and alice enrolled at index 0.
    struct World {
        identity: ActionLog<MemoryLogStorage>,
        policy: RecoveryPolicy,
        alice: KeyPair,
        admins: [KeyPair; 2],
        /// The identity log's clock.
        clock: Arc<FixedClock>,
    }

    fn world() -> World {
        let admins = [key(), key()];
        let policy = RecoveryPolicy::new(
            &[admins[0].public().clone(), admins[1].public().clone()],
            2,
            false,
        )
        .unwrap();
        let (mut identity, clock) = open(LogKind::Identity {
            policy: policy.clone(),
        });
        let alice = key();
        let enroll = identity_rec(
            b"alice",
            &alice,
            IdentityChange::FirstDeviceEnrollment {
                public_key: alice.public().clone(),
            },
        );
        let s = signed(&enroll, &alice);
        identity
            .append(&s.payload, &s.signature, &KeyStateModel::new(), 0)
            .unwrap();
        World {
            identity,
            policy,
            alice,
            admins,
            clock,
        }
    }

    impl World {
        fn append<T>(&mut self, s: &SignedRecord<T>) -> ServerEnvelope {
            self.identity
                .append(&s.payload, &s.signature, &KeyStateModel::new(), 0)
                .unwrap()
        }

        fn model(&self) -> &KeyStateModel {
            self.identity.key_state_model().unwrap()
        }
    }

    fn failure(report: &LogVerificationReport) -> (u64, &VerifyFailure) {
        let (i, f) = report.first_failure.as_ref().expect("a failure");
        (*i, f)
    }

    #[test]
    fn honest_logs_pass_with_their_roots() {
        let mut w = world();
        // Identity log: a device added by alice, then an approval.
        let phone = key();
        let add = identity_rec(
            b"alice",
            &phone,
            IdentityChange::DeviceAddition {
                public_key: phone.public().clone(),
            },
        );
        w.append(&signed(&add, &w.alice));
        w.append(&signed(
            &approval(&[5; 48], ApproverRole::OrgAdmin),
            &w.admins[0],
        ));
        let root = w.identity.root().unwrap();
        let (report, model) =
            verifier().verify_identity_log(entries(&w.identity), &w.policy, Some(&root));
        assert!(report.passed(), "{report:?}");
        assert_eq!(report.entries_checked, 3);
        assert!(report.flagged.is_empty());
        assert_eq!(&model, w.model());

        // Repo log: a delegation, an agent action under it, a device action.
        let (mut repo, c) = open(LogKind::Repo);
        let agent = key();
        let pos = w.identity.len();
        let d = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
        let d_env = repo
            .append(&d.payload, &d.signature, w.model(), pos)
            .unwrap();
        c.advance(10);
        let a = signed(
            &action(agent.key_id(), Some(d_env.entry_id), b"src/a", 1),
            &agent,
        );
        repo.append(&a.payload, &a.signature, w.model(), pos)
            .unwrap();
        let b = signed(&action(phone.key_id(), None, b"docs/b", 2), &phone);
        repo.append(&b.payload, &b.signature, w.model(), pos)
            .unwrap();

        let root = repo.root().unwrap();
        let v = verifier();
        let report = v.verify_full_log(entries(&repo), &model, &model, Some(&root));
        assert!(report.passed(), "{report:?}");
        assert_eq!(report.entries_checked, 3);
        // Without a root, and with the wrong one.
        assert!(v
            .verify_full_log(entries(&repo), &model, &model, None)
            .passed());
        let report = v.verify_full_log(entries(&repo), &model, &model, Some(&[0; 48]));
        assert!(matches!(failure(&report), (2, VerifyFailure::RootMismatch)));
        assert_eq!(report.entries_checked, 3);
        // An empty log's root is H("").
        let empty = v.verify_full_log(Vec::new(), &model, &model, Some(&ALG.digest(b"")));
        assert!(empty.passed());
        let empty = v.verify_full_log(Vec::new(), &model, &model, Some(&root));
        assert!(matches!(failure(&empty), (0, VerifyFailure::RootMismatch)));
        // Another profile or hash algorithm doesn't verify it.
        let strict = Verifier::new(Profile::Strict, ALG);
        let report = strict.verify_full_log(entries(&repo), &model, &model, None);
        assert!(matches!(
            failure(&report),
            (
                0,
                VerifyFailure::Rejected(KernelError::ProfileMismatch { .. })
            )
        ));
        let sha512 = Verifier::new(P, HashAlgorithm::Sha512);
        let report = sha512.verify_full_log(entries(&repo), &model, &model, None);
        assert!(matches!(
            failure(&report),
            (0, VerifyFailure::PrevEntryHash)
        ));
    }

    #[test]
    fn repo_entries_fail_with_the_append_errors() {
        let mut w = world();
        let agent = key();
        let v = verifier();
        let pos = 1;
        let d = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
        let did = ALG.digest(&d.payload);
        let covered = signed(
            &action(agent.key_id(), Some(did.clone()), b"src/a", 1),
            &agent,
        );
        let check = |items: &[(Vec<u8>, Signature, u64, u64)], model: &KeyStateModel| {
            v.verify_full_log(chained(items), model, model, None)
        };

        // The honest pair passes.
        let honest = [item(&d, T0, pos), item(&covered, T0 + 1, pos)];
        assert!(check(&honest, w.model()).passed());
        // The same delegation, claimed by another agent run: not covered.
        let mut rec = action(agent.key_id(), Some(did.clone()), b"src/a", 1);
        rec.agent_run = Some(b"run-2".to_vec());
        let other_run = signed(&rec, &agent);
        let r = check(
            &[item(&d, T0, pos), item(&other_run, T0 + 1, pos)],
            w.model(),
        );
        assert!(matches!(
            failure(&r),
            (
                1,
                VerifyFailure::Rejected(KernelError::Delegation(DelegationError::NotCovered {
                    reason: "agent run"
                }))
            )
        ));
        // The agent action before its delegation: Missing.
        let r = check(&[item(&covered, T0, pos), item(&d, T0, pos)], w.model());
        assert!(matches!(
            failure(&r),
            (
                0,
                VerifyFailure::Rejected(KernelError::Delegation(DelegationError::Missing))
            )
        ));
        assert_eq!(r.entries_checked, 0);
        // An action naming an earlier entry that isn't a delegation: Missing.
        let plain = signed(&action(w.alice.key_id(), None, b"src/p", 3), &w.alice);
        let names_plain = signed(
            &action(
                agent.key_id(),
                Some(ALG.digest(&plain.payload)),
                b"src/q",
                4,
            ),
            &agent,
        );
        let r = check(
            &[item(&plain, T0, pos), item(&names_plain, T0, pos)],
            w.model(),
        );
        assert!(matches!(
            failure(&r),
            (
                1,
                VerifyFailure::Rejected(KernelError::Delegation(DelegationError::Missing))
            )
        ));
        // Outside the delegation's window at the envelope's server time.
        let r = check(
            &[item(&d, T0, pos), item(&covered, T0 + 1_001, pos)],
            w.model(),
        );
        assert!(matches!(
            failure(&r),
            (
                1,
                VerifyFailure::Rejected(KernelError::Delegation(DelegationError::OutsideWindow))
            )
        ));
        // A delegation longer than 7 days.
        let long = signed(
            &delegation(&w.alice, &agent, MAX_DELEGATION_MS + 1),
            &w.alice,
        );
        let r = check(&[item(&long, T0, pos)], w.model());
        assert!(matches!(
            failure(&r),
            (
                0,
                VerifyFailure::Rejected(KernelError::Delegation(DelegationError::TooLong))
            )
        ));
        // A key not yet added at the envelope's Identity_Position.
        let r = check(&[item(&plain, T0, 0)], w.model());
        assert!(matches!(
            failure(&r),
            (
                0,
                VerifyFailure::Rejected(KernelError::KeyState {
                    state: KeyState::NotYetAdded,
                    ..
                })
            )
        ));
        // A repeated Entry_ID.
        let r = check(&[item(&plain, T0, pos), item(&plain, T0, pos)], w.model());
        assert!(matches!(
            failure(&r),
            (1, VerifyFailure::DuplicateEntry { first: 0 })
        ));
        // An identity record in a repo log.
        let idrec = w.identity.get(0).unwrap();
        let r = check(&items(&[idrec]), w.model());
        assert!(matches!(
            failure(&r),
            (
                0,
                VerifyFailure::Rejected(KernelError::Decode(DecodeError::UnknownRecord { .. }))
            )
        ));

        // The delegator revoked at index 1: its delegation is still valid at
        // position 1, and no longer at position 2.
        let revoke = identity_rec(
            b"alice",
            &w.alice,
            IdentityChange::Revocation {
                suspected_compromise: None,
            },
        );
        w.append(&signed(&revoke, &w.alice));
        assert!(check(&honest, w.model()).passed());
        let r = check(&[item(&d, T0, 1), item(&covered, T0 + 1, 2)], w.model());
        assert!(matches!(
            failure(&r),
            (
                1,
                VerifyFailure::Rejected(KernelError::KeyState {
                    state: KeyState::Revoked,
                    ..
                })
            )
        ));
    }

    #[test]
    fn key_state_comes_from_the_identity_model_not_the_resolver() {
        let w = world();
        let s = signed(&action(w.alice.key_id(), None, b"src/a", 1), &w.alice);
        // A resolver that knows the key, with a model that never added it.
        let report = verifier().verify_full_log(
            chained(&[item(&s, T0, 1)]),
            w.model(),
            &KeyStateModel::new(),
            None,
        );
        assert!(matches!(
            failure(&report),
            (
                0,
                VerifyFailure::Rejected(KernelError::KeyState {
                    state: KeyState::NotYetAdded,
                    ..
                })
            )
        ));
    }

    #[test]
    fn envelopes_are_checked_field_by_field() {
        let w = world();
        let v = verifier();
        let model = w.model();
        let s0 = signed(&action(w.alice.key_id(), None, b"src/a", 1), &w.alice);
        let s1 = signed(&action(w.alice.key_id(), None, b"src/b", 2), &w.alice);
        let good = chained(&[item(&s0, T0, 1), item(&s1, T0, 1)]);
        let run = |change: &dyn Fn(&mut Vec<StoredEntry>)| {
            let mut e = good.clone();
            change(&mut e);
            v.verify_full_log(e, model, model, None)
        };
        let reenvelope = |e: &mut StoredEntry, f: &dyn Fn(&mut ServerEnvelope)| {
            let mut env = ServerEnvelope::decode(&e.envelope).unwrap();
            f(&mut env);
            e.envelope = env.encode().unwrap();
        };
        assert!(run(&|_| {}).passed());
        let r = run(&|e| e[1].envelope.push(0));
        assert!(matches!(
            failure(&r),
            (1, VerifyFailure::Envelope(DecodeError::TrailingBytes))
        ));
        let r = run(&|e| reenvelope(&mut e[1], &|env| env.index = 7));
        assert!(matches!(
            failure(&r),
            (1, VerifyFailure::Index { found: 7 })
        ));
        let r = run(&|e| reenvelope(&mut e[0], &|env| env.prev_entry_hash = vec![1; 48]));
        assert!(matches!(failure(&r), (0, VerifyFailure::PrevEntryHash)));
        let r = run(&|e| e[1].payload = s0.payload.clone());
        assert!(matches!(failure(&r), (1, VerifyFailure::EntryId)));
        let r = run(&|e| e[1].signature = s0.signature.clone());
        assert!(matches!(failure(&r), (1, VerifyFailure::SigHash)));
        let r = run(&|e| reenvelope(&mut e[0], &|env| env.merge_record = Some(b"m".to_vec())));
        assert!(matches!(failure(&r), (0, VerifyFailure::MergeRecord)));
        // A changed server time passes at its own index; the next envelope's
        // previous hash catches it.
        let r = run(&|e| reenvelope(&mut e[0], &|env| env.server_time += 1));
        assert!(matches!(failure(&r), (1, VerifyFailure::PrevEntryHash)));
        assert_eq!(r.entries_checked, 1);
    }

    #[test]
    fn identity_log_envelopes_name_their_own_index_as_identity_position() {
        let w = world();
        let mut it = items(&entries(&w.identity));
        it[0].3 = 5;
        let (report, model) = verifier().verify_identity_log(chained(&it), &w.policy, None);
        assert!(matches!(
            failure(&report),
            (0, VerifyFailure::IdentityPosition { found: 5 })
        ));
        assert_eq!(model, KeyStateModel::new());
    }

    #[test]
    fn an_identity_log_with_a_forged_approval_signature_fails_at_that_index() {
        let mut w = world();
        // A device self-signed by its new key, approved by both admins.
        let laptop = key();
        let add = signed(
            &identity_rec(
                b"alice",
                &laptop,
                IdentityChange::DeviceAddition {
                    public_key: laptop.public().clone(),
                },
            ),
            &laptop,
        );
        let id = ALG.digest(&add.payload);
        for i in 0..2 {
            let a = signed(&approval(&id, ApproverRole::OrgAdmin), &w.admins[i]);
            w.append(&a);
        }
        w.append(&add);
        let honest = entries(&w.identity);
        let (report, _) = verifier().verify_identity_log(honest.clone(), &w.policy, None);
        assert!(report.passed(), "{report:?}");

        // The second approval names admin 1 in its header, but someone else
        // signed it. The log owner re-chains the envelopes to match.
        let mut forged = items(&honest);
        forged[2].1 = key().sign(&forged[2].0).unwrap();
        let forged = chained(&forged);
        // Opening doesn't verify signatures, so the log opens...
        let mut storage = MemoryLogStorage::new();
        for e in &forged {
            storage.append(e).unwrap();
        }
        let config = LogConfig {
            log_id: b"log".to_vec(),
            kind: LogKind::Identity {
                policy: w.policy.clone(),
            },
            profile: P,
            alg: ALG,
        };
        let reopened = ActionLog::open(storage, config, clock().1).unwrap();
        assert_eq!(reopened.key_state_model(), w.identity.key_state_model());
        // ...but the Verifier fails it at the approval's index, and the model
        // it returns has only what came before.
        let (report, model) = verifier().verify_identity_log(forged, &w.policy, None);
        assert!(matches!(
            failure(&report),
            (2, VerifyFailure::Rejected(KernelError::Signature(_)))
        ));
        assert_eq!(report.entries_checked, 2);
        assert_eq!(model.state(&laptop.key_id(), 5), KeyState::NotYetAdded);
        assert_eq!(model.state(&w.alice.key_id(), 5), KeyState::Valid);
    }

    #[test]
    fn identity_entries_fail_with_the_append_errors() {
        let w = world();
        let v = verifier();
        let enroll = items(&entries(&w.identity)).remove(0);
        let check = |extra: Vec<(Vec<u8>, Signature, u64, u64)>| {
            let mut all = vec![enroll.clone()];
            all.extend(extra);
            v.verify_identity_log(chained(&all), &w.policy, None).0
        };
        // An org-admin approval from a device key.
        let a = signed(&approval(&[1; 48], ApproverRole::OrgAdmin), &w.alice);
        assert!(matches!(
            failure(&check(vec![item(&a, T0, 1)])),
            (1, VerifyFailure::Rejected(KernelError::Policy(_)))
        ));
        // An account-device approval from an admin key.
        let a = signed(
            &approval(&[1; 48], ApproverRole::AccountDevice),
            &w.admins[0],
        );
        assert!(matches!(
            failure(&check(vec![item(&a, T0, 1)])),
            (
                1,
                VerifyFailure::Rejected(KernelError::KeyState {
                    state: KeyState::NotYetAdded,
                    ..
                })
            )
        ));
        // A record whose header names no known key.
        let stranger = key();
        let r = identity_rec(
            b"alice",
            &key(),
            IdentityChange::Revocation {
                suspected_compromise: None,
            },
        );
        assert!(matches!(
            failure(&check(vec![item(&signed(&r, &stranger), T0, 1)])),
            (
                1,
                VerifyFailure::Rejected(KernelError::Signature(SigError::KeyIdMismatch))
            )
        ));
        // A device addition nobody authorized.
        let laptop = key();
        let add = identity_rec(
            b"alice",
            &laptop,
            IdentityChange::DeviceAddition {
                public_key: laptop.public().clone(),
            },
        );
        assert!(matches!(
            failure(&check(vec![item(&signed(&add, &laptop), T0, 1)])),
            (1, VerifyFailure::Rejected(KernelError::Policy(_)))
        ));
    }

    #[test]
    fn suspected_compromise_flags_entries_without_failing() {
        let mut w = world();
        let (mut repo, c) = open(LogKind::Repo);
        // Two actions by alice at Identity_Position 1, at T0 and T0 + 100.
        let a0 = signed(&action(w.alice.key_id(), None, b"src/a", 1), &w.alice);
        repo.append(&a0.payload, &a0.signature, w.model(), 1)
            .unwrap();
        c.advance(100);
        let a1 = signed(&action(w.alice.key_id(), None, b"src/b", 2), &w.alice);
        repo.append(&a1.payload, &a1.signature, w.model(), 1)
            .unwrap();
        // Alice revokes her key at index 1, suspecting compromise since T0 + 50.
        let revoke = identity_rec(
            b"alice",
            &w.alice,
            IdentityChange::Revocation {
                suspected_compromise: Some(T0 + 50),
            },
        );
        w.clock.advance(101);
        let revoke = signed(&revoke, &w.alice);
        w.append(&revoke);

        let (id_report, model) =
            verifier().verify_identity_log(entries(&w.identity), &w.policy, None);
        assert!(id_report.passed());
        // The enrollment is at T0 (not after T0 + 50); the revocation is
        // signed by the key, logged after T0 + 50, at index 1: flagged.
        let flag = FlagReason::SuspectedCompromise {
            key: w.alice.key_id(),
            revoked_at: 1,
            since: T0 + 50,
        };
        assert_eq!(id_report.flagged, vec![(1, flag.clone())]);
        let report = verifier().verify_full_log(entries(&repo), &model, &model, None);
        assert!(report.passed(), "{report:?}");
        assert_eq!(report.flagged, vec![(1, flag)]);
    }

    /// A repo log of alice's delegation to `agent`, logged at `delegated_at`,
    /// and three agent actions under it at T0 + 70, 80 and 90, all at
    /// Identity_Position 1 (or 2 with `agent_enrolled`). Then alice's key,
    /// and with `agent_enrolled` also the agent key, enrolled as bob's
    /// device, are revoked with a suspected-compromise time of T0 + 50.
    /// Returns the full-log report and the two Key_IDs.
    fn under_delegation(
        delegated_at: u64,
        agent_enrolled: bool,
    ) -> (LogVerificationReport, KeyId, KeyId) {
        let mut w = world();
        let agent = key();
        if agent_enrolled {
            let enroll = identity_rec(
                b"bob",
                &agent,
                IdentityChange::FirstDeviceEnrollment {
                    public_key: agent.public().clone(),
                },
            );
            w.append(&signed(&enroll, &agent));
        }
        let pos = w.identity.len();
        let (mut repo, c) = open(LogKind::Repo);
        c.set(delegated_at);
        let d = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
        let did = repo
            .append(&d.payload, &d.signature, w.model(), pos)
            .unwrap()
            .entry_id;
        for (i, t) in [70, 80, 90].into_iter().enumerate() {
            c.set(T0 + t);
            let path = format!("src/{i}");
            let a = signed(
                &action(agent.key_id(), Some(did.clone()), path.as_bytes(), i as u64),
                &agent,
            );
            repo.append(&a.payload, &a.signature, w.model(), pos)
                .unwrap();
        }
        let revoke = |k: &KeyPair, account: &[u8]| {
            identity_rec(
                account,
                k,
                IdentityChange::Revocation {
                    suspected_compromise: Some(T0 + 50),
                },
            )
        };
        w.append(&signed(&revoke(&w.alice, b"alice"), &w.alice));
        if agent_enrolled {
            w.append(&signed(&revoke(&agent, b"bob"), &agent));
        }
        let (id_report, model) =
            verifier().verify_identity_log(entries(&w.identity), &w.policy, None);
        assert!(id_report.passed(), "{id_report:?}");
        let report = verifier().verify_full_log(entries(&repo), &model, &model, None);
        assert!(report.passed(), "{report:?}");
        (report, w.alice.key_id(), agent.key_id())
    }

    #[test]
    fn a_delegation_logged_after_the_suspected_compromise_flags_every_agent_action_under_it() {
        let (report, alice, _) = under_delegation(T0 + 60, false);
        let under = FlagReason::UnderFlaggedDelegation {
            delegation_index: 0,
        };
        assert_eq!(
            report.flagged,
            vec![
                (
                    0,
                    FlagReason::SuspectedCompromise {
                        key: alice,
                        revoked_at: 1,
                        since: T0 + 50,
                    }
                ),
                (1, under.clone()),
                (2, under.clone()),
                (3, under),
            ]
        );
    }

    #[test]
    fn a_delegation_logged_before_the_suspected_compromise_flags_no_agent_action() {
        // The agent actions are logged after T0 + 50, but signed by the
        // agent key under a delegation logged before it.
        let (report, _, _) = under_delegation(T0 + 40, false);
        assert_eq!(report.flagged, vec![]);
        let (report, _, _) = under_delegation(T0 + 50, false);
        assert_eq!(report.flagged, vec![], "not after the compromise time");
    }

    #[test]
    fn an_agent_action_is_flagged_by_its_own_key_and_by_its_delegation() {
        let (report, alice, agent) = under_delegation(T0 + 60, true);
        let own = |key| FlagReason::SuspectedCompromise {
            key,
            revoked_at: if key == alice { 2 } else { 3 },
            since: T0 + 50,
        };
        let under = FlagReason::UnderFlaggedDelegation {
            delegation_index: 0,
        };
        let mut expected = vec![(0, own(alice))];
        for i in 1..=3 {
            expected.push((i, own(agent)));
            expected.push((i, under.clone()));
        }
        assert_eq!(report.flagged, expected);
    }

    #[test]
    fn the_first_local_operation_has_a_zero_previous_hash() {
        let device = key();
        let op = |previous: Vec<u8>, n: u64| LocalOperationRecord {
            operation_type: 1,
            repository: b"acme/widgets".to_vec(),
            signer: device.key_id(),
            delegation: None,
            agent_run: None,
            previous,
            inputs: vec![],
            outputs: vec![],
            client_time: n,
        };
        let first = signed(&op(ALG.zero(), 0), &device);
        assert_eq!(first.decode_record().unwrap().previous, vec![0u8; 48]);
        let second = signed(&op(ALG.digest(&first.payload), 1), &device);
        let v = verifier();
        v.verify_local_ops(&[first.clone(), second.clone()], device.public())
            .unwrap();
        v.verify_local_ops(&[], device.public()).unwrap();
        // A first operation with any other previous hash breaks the chain at 0.
        let not_zero = signed(&op(vec![1; 48], 0), &device);
        assert!(matches!(
            v.verify_local_ops(&[not_zero], device.public()),
            Err(KernelError::BrokenChain { position: 0 })
        ));
        // Out of order: broken at 0.
        assert!(matches!(
            v.verify_local_ops(&[second.clone(), first.clone()], device.public()),
            Err(KernelError::BrokenChain { position: 0 })
        ));
        // Another device's key.
        assert!(matches!(
            v.verify_local_ops(std::slice::from_ref(&first), key().public()),
            Err(KernelError::Signature(SigError::KeyIdMismatch))
        ));
        // A changed signature byte.
        let mut bad = second;
        let mut bytes = bad.signature.bytes().to_vec();
        bytes[3] ^= 1;
        bad.signature = Signature::new(bad.signature.alg(), bytes);
        assert!(matches!(
            v.verify_local_ops(&[first, bad], device.public()),
            Err(KernelError::Signature(_))
        ));
    }
}
