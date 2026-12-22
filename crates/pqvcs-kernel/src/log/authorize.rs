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
use std::sync::Arc;

use super::KeyResolver;
use crate::crypto::sign::{ParsedVerifyKey, VerifyScratch};
use crate::crypto::{verify_signature, KeyId, Profile, PublicKey, Signature};
use crate::encoding::{Canonical, Decoder, DomainTag};
use crate::error::{DecodeError, DelegationError, KernelError, SigError};
use crate::identity::{
    verify_delegation, Approval, KeyState, KeyStateModel, RecoveryPolicy, MAX_DELEGATION_MS,
};
use crate::record::{
    verify_payload, ActionRecord, ApprovalRecord, ApproverRole, DelegationRecord, IdentityRecord,
    Payload, Signable, SignedHeader, SignedRecord,
};

/// Default maximum number of verified delegations cached in memory per log.
pub(crate) const DEFAULT_DELEGATION_CACHE_CAPACITY: usize = 1024;

/// A delegation entry whose signature and duration have been verified, cached
/// with its decoded record, delegator Key_ID, and pre-parsed agent verify key.
#[derive(Debug, Clone)]
pub(crate) struct VerifiedDelegation {
    pub(crate) record: DelegationRecord,
    pub(crate) delegator: KeyId,
    pub(crate) agent_key: Arc<ParsedVerifyKey>,
}

impl VerifiedDelegation {
    /// Builds a cached entry from a verified [`DelegationRecord`], parsing its
    /// agent public key once for repeated signature verification.
    pub(crate) fn new(record: DelegationRecord) -> Self {
        let delegator = record.delegator;
        let agent_key = Arc::new(ParsedVerifyKey::from_public_key(&record.agent_public_key));
        Self {
            record,
            delegator,
            agent_key,
        }
    }
}

/// Bounded, deterministic FIFO cache of verified delegations keyed by Entry_ID.
///
/// Lookups take `&self` so concurrent readers can share a read lock without
/// mutation. Evicted entries fall back to storage lookup and re-verification.
#[derive(Debug, Clone)]
pub(crate) struct DelegationCache {
    capacity: usize,
    entries: HashMap<Vec<u8>, Arc<VerifiedDelegation>>,
    order: VecDeque<Vec<u8>>,
}

impl DelegationCache {
    pub(crate) fn new() -> Self {
        Self::with_capacity(DEFAULT_DELEGATION_CACHE_CAPACITY)
    }

    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub(crate) fn get(&self, entry_id: &[u8]) -> Option<Arc<VerifiedDelegation>> {
        self.entries.get(entry_id).cloned()
    }

    pub(crate) fn insert(&mut self, entry_id: Vec<u8>, delegation: Arc<VerifiedDelegation>) {
        if self.capacity == 0 || self.entries.contains_key(&entry_id) {
            return;
        }
        while self.entries.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(entry_id.clone());
        self.entries.insert(entry_id, delegation);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn contains_key(&self, entry_id: &[u8]) -> bool {
        self.entries.contains_key(entry_id)
    }
}

/// The record types a log can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordType {
    Action,
    Delegation,
    Identity,
    Approval,
}

/// An identity log's key state.
#[derive(Debug, Clone)]
pub(crate) struct IdentityState {
    pub(crate) policy: RecoveryPolicy,
    pub(crate) model: KeyStateModel,
    /// Every key a header can name: added keys and policy admin keys.
    by_header: HashMap<SignedHeader, PublicKey>,
    /// Accepted approvals, by the Entry_ID they approve.
    approvals: HashMap<Vec<u8>, Vec<Approval>>,
}

/// What an accepted identity-log entry changes, applied after it is persisted.
pub(crate) enum IdentityChangeToApply {
    /// An identity record and the Key_ID of the key that signed it.
    Record(Box<IdentityRecord>, KeyId),
    Approval(Vec<u8>, Approval),
}

impl IdentityChangeToApply {
    /// The Key_ID of the key that signed the entry.
    pub(crate) fn signer(&self) -> &KeyId {
        match self {
            Self::Record(_, signer) => signer,
            Self::Approval(_, approval) => &approval.approver,
        }
    }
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
                Ok(IdentityChangeToApply::Record(Box::new(p.record), signer))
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
            IdentityChangeToApply::Record(rec, _) => {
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
}

/// The record type of `payload` among those `identity` logs (or repo logs) allow.
///
/// [`DecodeError::UnknownRecord`] for any other tag. If the input is cut off
/// inside an allowed tag, that error ([`DecodeError::Truncated`]) is reported.
pub(crate) fn record_type(
    identity: bool,
    payload: &[u8],
) -> Result<(RecordType, DomainTag), DecodeError> {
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
pub(crate) enum DecodedRepoEntry {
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
pub(crate) fn decode_repo_entry(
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

/// Checks that `header` binds `sig` and `key`, matching steps 3 and 4 of
/// [`verify_payload`] without re-decoding the payload or re-hashing key IDs.
pub(crate) fn check_header_binding(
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

/// Checks the declared profile ID right after the tag (Requirement 9.5).
pub(crate) fn check_profile(
    payload: &[u8],
    tag: DomainTag,
    profile: Profile,
) -> Result<(), KernelError> {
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
/// via [`decode_repo_entry`]).
fn verify_decoded_payload(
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
pub(crate) fn authorize_decoded_direct_action(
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
pub(crate) fn authorize_decoded_delegation(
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
    Ok(VerifiedDelegation::new(delegation))
}

/// Decodes and verifies a stored delegation entry on a cache miss (for example,
/// on first lookup after [`ActionLog::open`](super::ActionLog::open) replay or
/// after cache eviction).
pub(crate) fn verify_stored_delegation(
    signed: &SignedRecord<DelegationRecord>,
    profile: Profile,
    keys: &dyn KeyResolver,
    identity_position: u64,
) -> Result<Arc<VerifiedDelegation>, KernelError> {
    // An earlier entry of another record type is not a delegation.
    let named = signed
        .decode_record()
        .map_err(|_| KernelError::from(DelegationError::Missing))?;
    let delegator = resolve(keys, &named.delegator, identity_position)?;
    let d = verify_delegation(signed, profile, &delegator)?;
    Ok(Arc::new(VerifiedDelegation::new(d)))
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
pub(crate) fn preverify_cached_delegated_action(
    header: &SignedHeader,
    action: &ActionRecord,
    delegation: &VerifiedDelegation,
    payload: &[u8],
    sig: &Signature,
    keys: &dyn KeyResolver,
    identity_position: u64,
) -> Result<(), KernelError> {
    let _delegator = resolve(keys, &delegation.delegator, identity_position)?;
    require_valid(keys, &delegation.delegator, identity_position)?;
    if action.actor != delegation.agent_key.key_id() {
        return Err(DelegationError::NotCovered {
            reason: "agent key",
        }
        .into());
    }
    check_header_binding(header, &delegation.agent_key, sig)?;
    let mut scratch = VerifyScratch::new()?;
    delegation
        .agent_key
        .verify_signature(&mut scratch, payload, sig)?;
    Ok(())
}
