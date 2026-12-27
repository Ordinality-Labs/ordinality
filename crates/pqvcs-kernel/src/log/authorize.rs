#![allow(missing_debug_implementations)]
//! Signer resolution and authorization checks shared by [`ActionLog`] appends
//! and reopening and by the offline [`Verifier`] (design.md, "Action log",
//! append step 3, and "Verifier").
//!
//! Keeping one copy means an entry the log accepts is an entry the Verifier
//! accepts, with the same errors for the same faults.
//!
//! - [`record_type`] and [`check_profile`]: the record type allowed for the
//!   log kind and the declared profile.
//! - [`decode_repo_entry`], [`authorize_decoded_direct_action`],
//!   [`authorize_decoded_delegation`], [`verify_stored_delegation`], and
//!   [`preverify_cached_delegated_action`]: the signer and authorization checks
//!   for action and delegation records in a repository log.
//! - [`IdentityState`]: an Identity_Log's policy and key-state model, the
//!   signer-by-header lookup (Requirement 11.16) and the identity and approval
//!   rules (Requirements 11.2, 11.12 to 11.14, 11.17).
//!
//! [`ActionLog`]: super::ActionLog
//! [`Verifier`]: crate::verify::Verifier
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::KeyResolver;
use crate::crypto::sign::{ParsedVerifyKey, VerifyScratch};
use crate::crypto::verify_pool::{VerifyTask, VerifyWorkerPool};
use crate::crypto::{verify_signature, KeyId, Profile, PublicKey, Signature};
use crate::encoding::{Canonical, Decoder, DomainTag};
use crate::error::{DecodeError, DelegationError, KernelError, SigError};
pub(crate) use crate::identity::VerifiedDelegation;
use crate::identity::{
    validate_decoded_delegation_pre_sig, Approval, KeyState, KeyStateModel, KeyStateUndo,
    RecoveryPolicy, MAX_DELEGATION_MS,
};
use crate::record::{
    verify_payload, ActionRecord, ApprovalRecord, ApproverRole, DelegationRecord, IdentityRecord,
    Payload, Signable, SignedHeader, SignedRecord,
};

/// Default maximum number of verified delegations cached in memory per log.
pub(crate) const DEFAULT_DELEGATION_CACHE_CAPACITY: usize = 1024;

#[derive(Debug)]
struct CacheEntry {
    delegation: Arc<VerifiedDelegation>,
    referenced: AtomicBool,
}

impl Clone for CacheEntry {
    fn clone(&self) -> Self {
        Self {
            delegation: Arc::clone(&self.delegation),
            referenced: AtomicBool::new(self.referenced.load(Ordering::Relaxed)),
        }
    }
}

/// Bounded, deterministic second-chance clock cache of verified delegations
/// keyed by Entry_ID.
///
/// Lookups take `&self` and mark the entry's reference bit via an atomic store
/// so concurrent readers can share a read lock without acquiring a write lock.
/// Evicted entries fall back to storage lookup and re-verification.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct DelegationCache {
    capacity: usize,
    entries: HashMap<Vec<u8>, CacheEntry>,
    order: VecDeque<Vec<u8>>,
}

impl DelegationCache {
    pub(crate) fn new() -> Self {
        Self::with_capacity(DEFAULT_DELEGATION_CACHE_CAPACITY)
    }

    #[doc(hidden)]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub(crate) fn get(&self, entry_id: &[u8]) -> Option<Arc<VerifiedDelegation>> {
        let entry = self.entries.get(entry_id)?;
        entry.referenced.store(true, Ordering::Relaxed);
        Some(Arc::clone(&entry.delegation))
    }

    pub(crate) fn insert(&mut self, entry_id: Vec<u8>, delegation: Arc<VerifiedDelegation>) {
        if self.capacity == 0 || self.entries.contains_key(&entry_id) {
            return;
        }
        while self.entries.len() >= self.capacity {
            let Some(candidate) = self.order.pop_front() else {
                break;
            };
            if self
                .entries
                .get(&candidate)
                .is_some_and(|entry| entry.referenced.swap(false, Ordering::Relaxed))
            {
                self.order.push_back(candidate);
            } else {
                self.entries.remove(&candidate);
            }
        }
        self.order.push_back(entry_id.clone());
        self.entries.insert(
            entry_id,
            CacheEntry {
                delegation,
                referenced: AtomicBool::new(false),
            },
        );
    }

    #[doc(hidden)]
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[doc(hidden)]
    pub fn contains_key(&self, entry_id: &[u8]) -> bool {
        self.entries.contains_key(entry_id)
    }
}

/// The record types a log can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum RecordType {
    Action,
    Delegation,
    Identity,
    Approval,
}

/// An identity log's key state.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct IdentityState {
    pub(crate) policy: RecoveryPolicy,
    #[doc(hidden)]
    pub model: KeyStateModel,
    /// Every key a header can name: added keys and policy admin keys.
    by_header: HashMap<SignedHeader, PublicKey>,
    /// Accepted approvals, by the Entry_ID they approve.
    approvals: HashMap<Vec<u8>, Vec<Approval>>,
}

/// What an accepted identity-log entry changes, applied after it is persisted.
#[doc(hidden)]
pub enum IdentityChangeToApply {
    /// An identity record to commit to the key-state model.
    Record(Box<IdentityRecord>),
    Approval(Vec<u8>, Approval),
}

/// An identity-log entry whose payload was decoded and whose signature was
/// verified off-lock, ready for in-order authorization inside `commit_batch`.
pub(crate) enum PreverifiedIdentityEntry {
    Identity {
        record: Box<IdentityRecord>,
        signer: KeyId,
    },
    Approval {
        record: ApprovalRecord,
        approver: KeyId,
    },
}

/// O(1) rollback payload for a tentative [`IdentityChangeToApply::Record`].
#[derive(Debug)]
#[doc(hidden)]
pub struct RecordUndo {
    model_undo: KeyStateUndo,
    by_header: Option<(SignedHeader, Option<PublicKey>)>,
}

/// O(1) rollback record for a tentative [`IdentityState::apply_tentative`] call.
#[derive(Debug)]
#[doc(hidden)]
pub enum IdentityUndo {
    Record(Box<RecordUndo>),
    Approval { approved: Vec<u8> },
}

impl IdentityState {
    pub(crate) fn new(policy: RecoveryPolicy) -> Self {
        let by_header = policy
            .admin_keys()
            .map(|pk| (SignedHeader::for_key(pk), pk.clone()))
            .collect();
        Self {
            policy,
            model: KeyStateModel::new(),
            by_header,
            approvals: HashMap::new(),
        }
    }

    /// Looks up a known key (policy admin key or previously added key) by header.
    pub(crate) fn key_by_header(&self, header: &SignedHeader) -> Option<&PublicKey> {
        self.by_header.get(header)
    }

    /// Builds a read-mostly map of pre-parsed verification handles for every
    /// known signer (policy admin keys and previously added keys).
    pub(crate) fn parsed_signers(&self) -> HashMap<SignedHeader, Arc<ParsedVerifyKey>> {
        self.by_header
            .iter()
            .map(|(header, pk)| {
                (
                    header.clone(),
                    Arc::new(ParsedVerifyKey::from_public_key(pk)),
                )
            })
            .collect()
    }

    /// Runs post-signature authorization for an identity record at `index`.
    pub(crate) fn authorize_identity(
        &self,
        index: u64,
        entry_id: &[u8],
        record: &IdentityRecord,
        signer: &KeyId,
    ) -> Result<(), KernelError> {
        let approvals = self.approvals.get(entry_id).map_or(&[][..], Vec::as_slice);
        self.model
            .authorize(index, entry_id, record, signer, approvals, &self.policy)
    }

    /// Runs post-signature role authorization for an approval record at `index`.
    pub(crate) fn authorize_approval(
        &self,
        index: u64,
        record: &ApprovalRecord,
        approver: &KeyId,
    ) -> Result<(), KernelError> {
        match record.role {
            ApproverRole::OrgAdmin => {
                if self.policy.admin_key(approver).is_none() {
                    return Err(KernelError::Policy(
                        "org-admin approval is not signed by a policy admin key",
                    ));
                }
            }
            ApproverRole::AccountDevice => {
                let state = self.model.state(approver, index);
                if state != KeyState::Valid {
                    return Err(KernelError::KeyState {
                        key: *approver,
                        state,
                    });
                }
            }
        }
        Ok(())
    }

    /// The key the header names: `carried` if it has exactly that header,
    /// otherwise a known key.
    fn signer(
        &self,
        header: &SignedHeader,
        carried: Option<&PublicKey>,
    ) -> Result<PublicKey, KernelError> {
        carried
            .filter(|pk| SignedHeader::for_key(pk) == *header)
            .or_else(|| self.by_header.get(header))
            .cloned()
            .ok_or(SigError::KeyIdMismatch.into())
    }

    /// Checks an identity-log entry at `index`. With `verify`, the signature
    /// is checked too; on replay it is not.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check(
        &self,
        kind: RecordType,
        index: u64,
        entry_id: &[u8],
        profile: Profile,
        payload: &[u8],
        sig: &Signature,
        verify: bool,
    ) -> Result<IdentityChangeToApply, KernelError> {
        match kind {
            RecordType::Identity => {
                let p = Payload::<IdentityRecord>::decode(payload)?;
                let signer = self.signer(&p.header, p.record.change.public_key())?;
                if verify {
                    verify_payload(DomainTag::IDENTITY, profile, &signer, payload, sig)?;
                }
                let signer = signer.key_id();
                let approvals = self.approvals.get(entry_id).map_or(&[][..], Vec::as_slice);
                self.model.authorize(
                    index,
                    entry_id,
                    &p.record,
                    &signer,
                    approvals,
                    &self.policy,
                )?;
                Ok(IdentityChangeToApply::Record(Box::new(p.record)))
            }
            RecordType::Approval => {
                let p = Payload::<ApprovalRecord>::decode(payload)?;
                let signer = self.signer(&p.header, None)?;
                if verify {
                    verify_payload(DomainTag::APPROVAL, profile, &signer, payload, sig)?;
                }
                let approver = signer.key_id();
                match p.record.role {
                    ApproverRole::OrgAdmin => {
                        if self.policy.admin_key(&approver).is_none() {
                            return Err(KernelError::Policy(
                                "org-admin approval is not signed by a policy admin key",
                            ));
                        }
                    }
                    ApproverRole::AccountDevice => {
                        let state = self.model.state(&approver, index);
                        if state != KeyState::Valid {
                            return Err(KernelError::KeyState {
                                key: approver,
                                state,
                            });
                        }
                    }
                }
                Ok(IdentityChangeToApply::Approval(
                    p.record.approved.clone(),
                    Approval {
                        approver,
                        record: p.record,
                    },
                ))
            }
            RecordType::Action | RecordType::Delegation => Err(KernelError::InvalidParams(
                "not an identity log record type",
            )),
        }
    }

    pub(crate) fn apply(&mut self, index: u64, change: IdentityChangeToApply) {
        match change {
            IdentityChangeToApply::Record(rec) => {
                self.model.commit(index, &rec);
                if let Some(pk) = rec.change.public_key() {
                    self.by_header.insert(SignedHeader::for_key(pk), pk.clone());
                }
            }
            IdentityChangeToApply::Approval(approved, approval) => {
                self.approvals.entry(approved).or_default().push(approval);
            }
        }
    }

    /// Tentatively applies `change` at `index` and returns an O(1)
    /// [`IdentityUndo`] record to revert it on mid-batch verification failure.
    pub(crate) fn apply_tentative(
        &mut self,
        index: u64,
        change: IdentityChangeToApply,
    ) -> IdentityUndo {
        match change {
            IdentityChangeToApply::Record(rec) => {
                let model_undo = self.model.commit_with_undo(index, &rec);
                let by_header = rec.change.public_key().map(|pk| {
                    let header = SignedHeader::for_key(pk);
                    let prev = self.by_header.insert(header.clone(), pk.clone());
                    (header, prev)
                });
                IdentityUndo::Record(Box::new(RecordUndo {
                    model_undo,
                    by_header,
                }))
            }
            IdentityChangeToApply::Approval(approved, approval) => {
                self.approvals
                    .entry(approved.clone())
                    .or_default()
                    .push(approval);
                IdentityUndo::Approval { approved }
            }
        }
    }

    /// Reverts a tentative [`apply_tentative`](Self::apply_tentative) mutation in O(1).
    pub(crate) fn rollback(&mut self, undo: IdentityUndo) {
        match undo {
            IdentityUndo::Record(record_undo) => {
                let RecordUndo {
                    model_undo,
                    by_header,
                } = *record_undo;
                self.model.rollback(model_undo);
                if let Some((header, prev)) = by_header {
                    match prev {
                        Some(pk) => {
                            self.by_header.insert(header, pk);
                        }
                        None => {
                            self.by_header.remove(&header);
                        }
                    }
                }
            }
            IdentityUndo::Approval { approved } => {
                if let Some(list) = self.approvals.get_mut(&approved) {
                    list.pop();
                    if list.is_empty() {
                        self.approvals.remove(&approved);
                    }
                }
            }
        }
    }
}

/// The record type of `payload` among those `identity` logs (or repo logs) allow.
///
/// [`DecodeError::UnknownRecord`] for any other tag. If the input is cut off
/// inside an allowed tag, that error ([`DecodeError::Truncated`]) is reported.
#[doc(hidden)]
pub fn record_type(identity: bool, payload: &[u8]) -> Result<(RecordType, DomainTag), DecodeError> {
    let allowed: [(DomainTag, RecordType); 2] = if identity {
        [
            (DomainTag::IDENTITY, RecordType::Identity),
            (DomainTag::APPROVAL, RecordType::Approval),
        ]
    } else {
        [
            (DomainTag::ACTION, RecordType::Action),
            (DomainTag::DELEGATION, RecordType::Delegation),
        ]
    };
    let mut unknown = None;
    for (tag, kind) in allowed {
        match Decoder::new(payload, tag) {
            Ok(_) => return Ok((kind, tag)),
            Err(e @ DecodeError::UnknownRecord { .. }) => unknown = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(unknown.unwrap_or(DecodeError::Truncated))
}

/// A repository log payload decoded in a single pass.
#[doc(hidden)]
pub enum DecodedRepoEntry {
    Action {
        header: SignedHeader,
        record: ActionRecord,
    },
    Delegation {
        header: SignedHeader,
        record: DelegationRecord,
    },
}

/// Inspects the domain tag, validates the declared profile, and decodes the
/// header and record of a repository-log payload in a single pass.
///
/// Preserves the exact error precedence of [`record_type`], [`check_profile`],
/// and [`Payload::decode`].
#[doc(hidden)]
pub fn decode_repo_entry(
    profile: Profile,
    payload: &[u8],
) -> Result<DecodedRepoEntry, KernelError> {
    let (kind, mut d) = match Decoder::new(payload, DomainTag::ACTION) {
        Ok(d) => (RecordType::Action, d),
        Err(DecodeError::UnknownRecord { .. }) => (
            RecordType::Delegation,
            Decoder::new(payload, DomainTag::DELEGATION)?,
        ),
        Err(e) => return Err(e.into()),
    };
    let declared_profile = d.bytes()?;
    if declared_profile != profile.id() {
        return Err(KernelError::ProfileMismatch {
            expected: profile,
            found: declared_profile.to_vec(),
        });
    }
    let header = SignedHeader::decode_after_profile(profile, &mut d)?;
    match kind {
        RecordType::Action => {
            let record = ActionRecord::decode_fields(&mut d)?;
            d.finish()?;
            record.check_header(&header)?;
            Ok(DecodedRepoEntry::Action { header, record })
        }
        RecordType::Delegation => {
            let record = DelegationRecord::decode_fields(&mut d)?;
            d.finish()?;
            record.check_header(&header)?;
            Ok(DecodedRepoEntry::Delegation { header, record })
        }
        RecordType::Identity | RecordType::Approval => Err(KernelError::InvalidParams(
            "not a repository log record type",
        )),
    }
}

/// An identity log payload decoded in a single pass.
#[doc(hidden)]
pub enum DecodedIdentityEntry {
    Identity {
        header: SignedHeader,
        record: Box<IdentityRecord>,
    },
    Approval {
        header: SignedHeader,
        record: ApprovalRecord,
    },
}

/// Inspects the domain tag, validates the declared profile, and decodes the
/// header and record of an identity-log payload in a single pass.
///
/// Preserves the exact error precedence of [`record_type`], [`check_profile`],
/// and [`Payload::decode`].
#[doc(hidden)]
pub fn decode_identity_entry(
    profile: Profile,
    payload: &[u8],
) -> Result<DecodedIdentityEntry, KernelError> {
    let (kind, mut d) = match Decoder::new(payload, DomainTag::IDENTITY) {
        Ok(d) => (RecordType::Identity, d),
        Err(DecodeError::UnknownRecord { .. }) => (
            RecordType::Approval,
            Decoder::new(payload, DomainTag::APPROVAL)?,
        ),
        Err(e) => return Err(e.into()),
    };
    let declared_profile = d.bytes()?;
    if declared_profile != profile.id() {
        return Err(KernelError::ProfileMismatch {
            expected: profile,
            found: declared_profile.to_vec(),
        });
    }
    let header = SignedHeader::decode_after_profile(profile, &mut d)?;
    match kind {
        RecordType::Identity => {
            let record = IdentityRecord::decode_fields(&mut d)?;
            d.finish()?;
            record.check_header(&header)?;
            Ok(DecodedIdentityEntry::Identity {
                header,
                record: Box::new(record),
            })
        }
        RecordType::Approval => {
            let record = ApprovalRecord::decode_fields(&mut d)?;
            d.finish()?;
            record.check_header(&header)?;
            Ok(DecodedIdentityEntry::Approval { header, record })
        }
        RecordType::Action | RecordType::Delegation => Err(KernelError::InvalidParams(
            "not an identity log record type",
        )),
    }
}

/// Checks that `header` binds `sig` and `key`, matching steps 3 and 4 of
/// [`verify_payload`] without re-decoding the payload or re-hashing key IDs.
#[doc(hidden)]
pub fn check_header_binding(
    header: &SignedHeader,
    key: &ParsedVerifyKey,
    sig: &Signature,
) -> Result<(), KernelError> {
    if header.alg != sig.alg() {
        return Err(SigError::AlgorithmMismatch.into());
    }
    if !key.matches_component_key_ids(&header.component_key_ids) {
        return Err(SigError::KeyIdMismatch.into());
    }
    Ok(())
}

/// Verifies an already-decoded identity or approval payload against a
/// pre-parsed signer key from the read-mostly identity signer mirror.
pub(crate) fn verify_decoded_identity_with_key(
    header: &SignedHeader,
    key: &ParsedVerifyKey,
    payload: &[u8],
    sig: &Signature,
) -> Result<(), KernelError> {
    check_header_binding(header, key, sig)?;
    let mut scratch = VerifyScratch::new()?;
    key.verify_signature(&mut scratch, payload, sig)?;
    Ok(())
}

/// Checks the declared profile ID right after the tag (Requirement 9.5).
#[doc(hidden)]
pub fn check_profile(payload: &[u8], tag: DomainTag, profile: Profile) -> Result<(), KernelError> {
    let mut d = Decoder::new(payload, tag)?;
    let declared = d.bytes()?;
    if declared == profile.id() {
        Ok(())
    } else {
        Err(KernelError::ProfileMismatch {
            expected: profile,
            found: declared.to_vec(),
        })
    }
}

/// The key a resolver holds for `id`, or the key's state as the error.
fn resolve(
    keys: &dyn KeyResolver,
    id: &KeyId,
    identity_position: u64,
) -> Result<PublicKey, KernelError> {
    match keys.public_key(id) {
        Some(pk) if pk.key_id() == *id => Ok(pk),
        Some(_) => Err(SigError::KeyIdMismatch.into()),
        None => Err(KernelError::KeyState {
            key: *id,
            state: match keys.key_state(id, identity_position) {
                // A key the resolver can't produce can't sign.
                KeyState::Valid => KeyState::NotYetAdded,
                other => other,
            },
        }),
    }
}

/// [`KernelError::KeyState`] unless `id` is `Valid` at `identity_position`.
fn require_valid(
    keys: &dyn KeyResolver,
    id: &KeyId,
    identity_position: u64,
) -> Result<(), KernelError> {
    match keys.key_state(id, identity_position) {
        KeyState::Valid => Ok(()),
        state => Err(KernelError::KeyState { key: *id, state }),
    }
}

/// Verifies an already-decoded signed header's algorithm and component Key_ID
/// binding against `pk` and `sig`, then verifies `sig` over `payload`.
///
/// Matches steps 3-5 of [`verify_payload`] without re-decoding the payload;
/// callers must already have checked the domain tag and profile (for example
/// via [`decode_repo_entry`] or [`decode_identity_entry`]).
pub(crate) fn verify_decoded_payload(
    header: &SignedHeader,
    profile: Profile,
    pk: &PublicKey,
    payload: &[u8],
    sig: &Signature,
) -> Result<(), KernelError> {
    if header.alg != sig.alg() || sig.alg().profile() != profile {
        return Err(SigError::AlgorithmMismatch.into());
    }
    let expected_ids = pk.component_key_ids();
    if header.component_key_ids.len() != expected_ids.len()
        || header
            .component_key_ids
            .iter()
            .zip(&expected_ids)
            .any(|(declared, (_, id))| declared != id)
    {
        return Err(SigError::KeyIdMismatch.into());
    }
    verify_signature(pk, payload, sig)?;
    Ok(())
}

/// Authorizes a decoded direct (non-delegated) action record.
#[doc(hidden)]
pub fn authorize_decoded_direct_action(
    header: &SignedHeader,
    action: &ActionRecord,
    profile: Profile,
    payload: &[u8],
    sig: &Signature,
    keys: &dyn KeyResolver,
    identity_position: u64,
) -> Result<(), KernelError> {
    let pk = resolve(keys, &action.actor, identity_position)?;
    verify_decoded_payload(header, profile, &pk, payload, sig)?;
    require_valid(keys, &action.actor, identity_position)?;
    Ok(())
}

/// Authorizes a decoded delegation record and returns a [`VerifiedDelegation`]
/// ready to be cached once durably persisted.
#[doc(hidden)]
pub fn authorize_decoded_delegation(
    header: &SignedHeader,
    delegation: DelegationRecord,
    profile: Profile,
    payload: &[u8],
    sig: &Signature,
    keys: &dyn KeyResolver,
    identity_position: u64,
) -> Result<VerifiedDelegation, KernelError> {
    let pk = resolve(keys, &delegation.delegator, identity_position)?;
    verify_decoded_payload(header, profile, &pk, payload, sig)?;
    require_valid(keys, &delegation.delegator, identity_position)?;
    if delegation.expiry.saturating_sub(delegation.not_before) > MAX_DELEGATION_MS {
        return Err(DelegationError::TooLong.into());
    }
    Ok(VerifiedDelegation::from_verified(
        delegation, profile, payload,
    ))
}

/// Decodes and verifies a stored delegation entry on a cache miss (for example,
/// on first lookup after [`ActionLog::open`](super::ActionLog::open) replay or
/// after cache eviction).
#[doc(hidden)]
pub fn verify_stored_delegation(
    signed: &SignedRecord<DelegationRecord>,
    profile: Profile,
    keys: &dyn KeyResolver,
    identity_position: u64,
) -> Result<Arc<VerifiedDelegation>, KernelError> {
    // An earlier entry of another record type is not a delegation.
    let decoded = signed
        .decode_payload()
        .map_err(|_| KernelError::from(DelegationError::Missing))?;
    let delegator = resolve(keys, &decoded.record.delegator, identity_position)?;
    let parsed = ParsedVerifyKey::from_public_key(&delegator);
    validate_decoded_delegation_pre_sig(
        &decoded.header,
        &decoded.record,
        &signed.signature,
        profile,
        &parsed,
    )?;
    VerifyWorkerPool::verify_one(
        &parsed,
        &signed.payload,
        signed.signature.alg(),
        signed.signature.bytes(),
    )
    .map_err(|_| DelegationError::BadSignature)?;
    if decoded
        .record
        .expiry
        .saturating_sub(decoded.record.not_before)
        > MAX_DELEGATION_MS
    {
        return Err(DelegationError::TooLong.into());
    }
    Ok(Arc::new(VerifiedDelegation::from_verified(
        decoded.record,
        profile,
        &signed.payload,
    )))
}

/// Decodes and batch-verifies stored delegation records using
/// [`VerifyWorkerPool::global()`], deduplicating delegator [`ParsedVerifyKey`]
/// instances across the batch.
///
/// Returns `(index, verified)` for every record in `records` that passes all
/// decode, key resolution, metadata, duration, and signature checks; records
/// that fail any check are skipped without aborting the batch.
#[doc(hidden)]
pub fn verify_stored_delegations_batch(
    records: &[SignedRecord<DelegationRecord>],
    profile: Profile,
    keys: &dyn KeyResolver,
    identity_position: u64,
) -> Vec<(usize, Arc<VerifiedDelegation>)> {
    if records.is_empty() {
        return Vec::new();
    }

    struct Candidate {
        index: usize,
        delegator_id: KeyId,
        record: DelegationRecord,
    }

    let mut parsed_keys: HashMap<KeyId, Option<ParsedVerifyKey>> = HashMap::new();
    let mut candidates = Vec::with_capacity(records.len());

    for (index, signed) in records.iter().enumerate() {
        let Ok(decoded) = signed.decode_payload() else {
            continue;
        };
        if decoded
            .record
            .expiry
            .saturating_sub(decoded.record.not_before)
            > MAX_DELEGATION_MS
        {
            continue;
        }
        let delegator_id = decoded.record.delegator;
        let Some(parsed) = parsed_keys
            .entry(delegator_id)
            .or_insert_with(|| {
                resolve(keys, &delegator_id, identity_position)
                    .ok()
                    .map(|pk| ParsedVerifyKey::from_public_key(&pk))
            })
            .as_ref()
        else {
            continue;
        };
        if validate_decoded_delegation_pre_sig(
            &decoded.header,
            &decoded.record,
            &signed.signature,
            profile,
            parsed,
        )
        .is_err()
        {
            continue;
        }
        candidates.push(Candidate {
            index,
            delegator_id,
            record: decoded.record,
        });
    }

    if candidates.is_empty() {
        return Vec::new();
    }

    let mut tasks = Vec::with_capacity(candidates.len());
    for cand in &candidates {
        let Some(Some(key)) = parsed_keys.get(&cand.delegator_id) else {
            continue;
        };
        let Some(signed) = records.get(cand.index) else {
            continue;
        };
        tasks.push(VerifyTask::new(
            key,
            &signed.payload,
            signed.signature.alg(),
            signed.signature.bytes(),
        ));
    }

    let results = VerifyWorkerPool::global().verify_batch(&tasks);
    let mut agent_keys: HashMap<KeyId, Arc<ParsedVerifyKey>> = HashMap::new();
    let mut verified = Vec::with_capacity(candidates.len());
    for (cand, res) in candidates.into_iter().zip(results) {
        if res.is_ok()
            && let Some(signed) = records.get(cand.index)
        {
            let agent_id = cand.record.agent_public_key.key_id();
            let agent_key = Arc::clone(agent_keys.entry(agent_id).or_insert_with(|| {
                Arc::new(ParsedVerifyKey::from_public_key(
                    &cand.record.agent_public_key,
                ))
            }));
            verified.push((
                cand.index,
                Arc::new(VerifiedDelegation::from_verified_with_agent_key(
                    cand.record,
                    profile,
                    &signed.payload,
                    agent_key,
                )),
            ));
        }
    }
    verified
}

/// Runs all server-time-independent checks for a delegated action against a
/// cached [`VerifiedDelegation`]: delegator resolution and validity at
/// `identity_position`, agent Key_ID matching, signed header binding, and
/// agent signature verification using [`ParsedVerifyKey::verify_signature`]
/// with [`VerifyScratch`].
///
/// Callers must still run [`crate::identity::delegation_covers`] against the
/// exact `server_time` written into [`super::ServerEnvelope`].
#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn preverify_cached_delegated_action(
    header: &SignedHeader,
    action: &ActionRecord,
    delegation: &VerifiedDelegation,
    payload: &[u8],
    sig: &Signature,
    keys: &dyn KeyResolver,
    identity_position: u64,
) -> Result<(), KernelError> {
    let delegator_id = delegation.delegator();
    let _delegator = resolve(keys, &delegator_id, identity_position)?;
    require_valid(keys, &delegator_id, identity_position)?;
    if action.actor != delegation.agent_key_id() {
        return Err(DelegationError::NotCovered {
            reason: "agent key",
        }
        .into());
    }
    let agent_key = delegation.agent_verify_key();
    check_header_binding(header, agent_key, sig)?;
    let mut scratch = VerifyScratch::new()?;
    agent_key.verify_signature(&mut scratch, payload, sig)?;
    Ok(())
}
