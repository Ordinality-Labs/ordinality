//! Signer resolution and authorization checks shared by [`ActionLog`] appends
//! and reopening and by the offline [`Verifier`] (design.md, "Action log",
//! append step 3, and "Verifier").
//!
//! Keeping one copy means an entry the log accepts is an entry the Verifier
//! accepts, with the same errors for the same faults.
//!
//! - [`record_type`] and [`check_profile`]: the record type allowed for the
//!   log kind and the declared profile.
//! - [`authorize_repo_entry`]: the signer and authorization checks for action
//!   and delegation records in a repository log.
//! - [`IdentityState`]: an Identity_Log's policy and key-state model, the
//!   signer-by-header lookup (Requirement 11.16) and the identity and approval
//!   rules (Requirements 11.2, 11.12 to 11.14, 11.17).
//!
//! [`ActionLog`]: super::ActionLog
//! [`Verifier`]: crate::verify::Verifier
use std::collections::HashMap;

use super::KeyResolver;
use crate::crypto::sign::ParsedVerifyKey;
use crate::crypto::{KeyId, Profile, PublicKey, Signature};
use crate::encoding::{Canonical, Decoder, DomainTag};
use crate::error::{DecodeError, DelegationError, KernelError, SigError};
use crate::identity::{
    delegation_covers, verify_delegation, Approval, KeyState, KeyStateModel, KeyStateUndo,
    RecoveryPolicy, MAX_DELEGATION_MS,
};
use crate::record::{
    verify_payload, ActionRecord, ApprovalRecord, ApproverRole, DelegationRecord, IdentityRecord,
    Payload, Signable, SignedHeader, SignedRecord,
};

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
    /// An identity record to commit to the key-state model.
    Record(Box<IdentityRecord>),
    Approval(Vec<u8>, Approval),
}

/// O(1) rollback payload for a tentative [`IdentityChangeToApply::Record`].
#[derive(Debug)]
pub(crate) struct RecordUndo {
    model_undo: KeyStateUndo,
    by_header: Option<(SignedHeader, Option<PublicKey>)>,
}

/// O(1) rollback record for a tentative [`IdentityState::apply_tentative`] call.
#[derive(Debug)]
pub(crate) enum IdentityUndo {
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

/// An identity log payload decoded in a single pass.
pub(crate) enum DecodedIdentityEntry {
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
pub(crate) fn decode_identity_entry(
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

/// Looks up the earlier entry of the same log with this Entry_ID, read as a
/// signed delegation. `None` if no earlier entry has it.
pub(crate) type DelegationLookup<'a> =
    dyn Fn(&[u8]) -> Result<Option<SignedRecord<DelegationRecord>>, KernelError> + 'a;

/// Append step 3 for repository logs: resolves the signer of an action or
/// delegation record and authorizes it, at `identity_position` and
/// `server_time`. Returns the Key_ID of the key that signed the entry.
///
/// `delegation` finds a named delegation among the log's earlier entries.
#[allow(clippy::too_many_arguments)]
pub(crate) fn authorize_repo_entry(
    kind: RecordType,
    profile: Profile,
    payload: &[u8],
    sig: &Signature,
    keys: &dyn KeyResolver,
    identity_position: u64,
    server_time: u64,
    delegation: &DelegationLookup<'_>,
) -> Result<KeyId, KernelError> {
    match kind {
        RecordType::Action => {
            let action = Payload::<ActionRecord>::decode(payload)?.record;
            match &action.delegation {
                None => {
                    let pk = resolve(keys, &action.actor, identity_position)?;
                    verify_payload(DomainTag::ACTION, profile, &pk, payload, sig)?;
                    require_valid(keys, &action.actor, identity_position)?;
                    Ok(action.actor)
                }
                Some(delegation_id) => {
                    let signed = delegation(delegation_id)?
                        .ok_or(KernelError::from(DelegationError::Missing))?;
                    authorize_agent_action(
                        &action,
                        &signed,
                        profile,
                        payload,
                        sig,
                        keys,
                        identity_position,
                        server_time,
                    )?;
                    Ok(action.actor)
                }
            }
        }
        RecordType::Delegation => {
            let d = Payload::<DelegationRecord>::decode(payload)?.record;
            let pk = resolve(keys, &d.delegator, identity_position)?;
            verify_payload(DomainTag::DELEGATION, profile, &pk, payload, sig)?;
            require_valid(keys, &d.delegator, identity_position)?;
            if d.expiry.saturating_sub(d.not_before) > MAX_DELEGATION_MS {
                return Err(DelegationError::TooLong.into());
            }
            Ok(d.delegator)
        }
        RecordType::Identity | RecordType::Approval => Err(KernelError::InvalidParams(
            "not a repository log record type",
        )),
    }
}

/// The agent-action checks (Requirements 9.12, 9.13, 11.7, 11.18), given the earlier
/// entry the action names as its delegation.
#[allow(clippy::too_many_arguments)]
fn authorize_agent_action(
    action: &ActionRecord,
    signed: &SignedRecord<DelegationRecord>,
    profile: Profile,
    payload: &[u8],
    sig: &Signature,
    keys: &dyn KeyResolver,
    identity_position: u64,
    server_time: u64,
) -> Result<(), KernelError> {
    // An earlier entry of another record type is not a delegation.
    let named = signed
        .decode_record()
        .map_err(|_| KernelError::from(DelegationError::Missing))?;
    let delegator = resolve(keys, &named.delegator, identity_position)?;
    let d = verify_delegation(signed, profile, &delegator)?;
    require_valid(keys, &d.delegator, identity_position)?;
    if action.actor != d.agent_public_key.key_id() {
        return Err(DelegationError::NotCovered {
            reason: "agent key",
        }
        .into());
    }
    verify_payload(
        DomainTag::ACTION,
        profile,
        &d.agent_public_key,
        payload,
        sig,
    )?;
    delegation_covers(&d, action, server_time)?;
    Ok(())
}
