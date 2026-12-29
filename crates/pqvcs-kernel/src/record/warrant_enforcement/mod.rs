//! Pure M5 Agent Change Warrant enforcement (requirements R19 and R20).
//!
//! This module has no clock, storage, or process-global state. Callers supply
//! the authoritative evaluation time and, when retrying, the prior durable
//! use record.

use std::collections::HashMap;
use std::ops::Deref;
use std::sync::Arc;

use crate::crypto::sign::ParsedVerifyKey;
use crate::crypto::verify_pool::{VerifyTask, VerifyWorkerPool};
use crate::crypto::{KeyId, Profile, PublicKey, Signature};
use crate::encoding::Decoder;
use crate::error::{DelegationError, KernelError, SigError};
use crate::hash::{HashAlgorithm, ObjectId};
use crate::identity::{
    delegation_covers, validate_decoded_delegation_pre_sig, validate_delegation_duration,
    VerifiedDelegation,
};
use crate::record::{
    ActionRecord, ActionType, AgentChangeWarrant, DelegationRecord, Signable, SignedHeader,
    SignedRecord,
};

mod types;

pub use types::{
    AcceptedWarrantUse, VerifiedWarrantContext, WarrantContext, WarrantEnforcementError,
    WarrantEnforcementResult, WarrantUseState,
};

fn check<T>(result: Result<T, KernelError>, action: bool) -> Result<T, WarrantEnforcementError> {
    result.map_err(|error| {
        if action {
            WarrantEnforcementError::ActionSignature(error.to_string())
        } else {
            WarrantEnforcementError::DeviceSignature(error.to_string())
        }
    })
}

fn first_uncovered_sorted<'a>(required: &'a [Vec<u8>], allowed: &[Vec<u8>]) -> Option<&'a [u8]> {
    let mut allowed_iter = allowed.iter().peekable();
    for item in required {
        while allowed_iter
            .next_if(|candidate| *candidate < item)
            .is_some()
        {}
        if allowed_iter
            .next_if(|candidate| *candidate == item)
            .is_none()
        {
            return Some(item.as_slice());
        }
    }
    None
}

#[derive(Clone, Copy)]
enum DelegationInput<'a> {
    Signed(&'a SignedRecord<DelegationRecord>),
    Verified(&'a VerifiedDelegation),
}

#[cfg(debug_assertions)]
#[doc(hidden)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EnforcementTestCounters {
    /// Number of full delegation payload signature verifications performed.
    #[doc(hidden)]
    pub delegation_verifications: usize,
    /// Number of device/delegator public-key parses performed.
    #[doc(hidden)]
    pub device_key_parses: usize,
    /// Number of agent public-key parses performed.
    #[doc(hidden)]
    pub agent_key_parses: usize,
    /// Number of delegation entry-ID hashes computed.
    #[doc(hidden)]
    pub delegation_entry_id_hashes: usize,
    /// Number of `VerifyWorkerPool::global().verify_batch_into` dispatches performed.
    #[doc(hidden)]
    pub verify_batch_calls: usize,
}

#[cfg(debug_assertions)]
std::thread_local! {
    static ENFORCEMENT_TEST_COUNTERS: std::cell::Cell<EnforcementTestCounters> =
        const {
            std::cell::Cell::new(EnforcementTestCounters {
                delegation_verifications: 0,
                device_key_parses: 0,
                agent_key_parses: 0,
                delegation_entry_id_hashes: 0,
                verify_batch_calls: 0,
            })
        };
}

/// Resets thread-local warrant enforcement test counters.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn reset_enforcement_test_counters() {
    ENFORCEMENT_TEST_COUNTERS.with(|counters| counters.set(EnforcementTestCounters::default()));
}

/// Returns a snapshot of thread-local warrant enforcement test counters.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn enforcement_test_counters() -> EnforcementTestCounters {
    ENFORCEMENT_TEST_COUNTERS.with(std::cell::Cell::get)
}

#[cfg(debug_assertions)]
fn bump_enforcement_test_counter(update: impl FnOnce(&mut EnforcementTestCounters)) {
    ENFORCEMENT_TEST_COUNTERS.with(|counters| {
        let mut current = counters.get();
        update(&mut current);
        counters.set(current);
    });
}

struct CommonWarrantContext<'a> {
    profile: Profile,
    device_key: &'a PublicKey,
    agent_key: &'a PublicKey,
    delegation: DelegationInput<'a>,
    action: &'a SignedRecord<ActionRecord>,
    repository: &'a [u8],
    hash_algorithm: HashAlgorithm,
    branch_or_target: &'a [u8],
    previous_revision: &'a ObjectId,
    previous_tree: &'a ObjectId,
    proposal: &'a ObjectId,
    policy_digest: &'a ObjectId,
    policy_epoch: u64,
    evaluation_time: u64,
    use_state: &'a WarrantUseState,
}

impl<'a> CommonWarrantContext<'a> {
    fn from_uncached(context: &'a WarrantContext<'a>) -> Self {
        Self {
            profile: context.profile,
            device_key: context.device_key,
            agent_key: context.agent_key,
            delegation: DelegationInput::Signed(context.delegation),
            action: context.action,
            repository: context.repository,
            hash_algorithm: context.hash_algorithm,
            branch_or_target: context.branch_or_target,
            previous_revision: context.previous_revision,
            previous_tree: context.previous_tree,
            proposal: context.proposal,
            policy_digest: context.policy_digest,
            policy_epoch: context.policy_epoch,
            evaluation_time: context.evaluation_time,
            use_state: context.use_state,
        }
    }

    fn from_verified(context: &'a VerifiedWarrantContext<'a>) -> Self {
        Self {
            profile: context.profile,
            device_key: context.device_key,
            agent_key: context.agent_key,
            delegation: DelegationInput::Verified(context.delegation),
            action: context.action,
            repository: context.repository,
            hash_algorithm: context.hash_algorithm,
            branch_or_target: context.branch_or_target,
            previous_revision: context.previous_revision,
            previous_tree: context.previous_tree,
            proposal: context.proposal,
            policy_digest: context.policy_digest,
            policy_epoch: context.policy_epoch,
            evaluation_time: context.evaluation_time,
            use_state: context.use_state,
        }
    }
}

enum KeyHandle<'a> {
    Borrowed(&'a ParsedVerifyKey),
    Owned(Box<ParsedVerifyKey>),
    Shared(Arc<ParsedVerifyKey>),
}

impl Deref for KeyHandle<'_> {
    type Target = ParsedVerifyKey;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Borrowed(key) => key,
            Self::Owned(key) => key,
            Self::Shared(key) => key,
        }
    }
}

fn parse_or_lookup_key<'a>(
    pk: &PublicKey,
    key_cache: &mut Option<&mut HashMap<KeyId, Arc<ParsedVerifyKey>>>,
    _is_device_key: bool,
) -> KeyHandle<'a> {
    if let Some(cache) = key_cache.as_deref_mut() {
        let key_id = pk.key_id();
        if let Some(cached) = cache.get(&key_id)
            && cached.alg() == pk.alg()
        {
            return KeyHandle::Shared(Arc::clone(cached));
        }
        #[cfg(debug_assertions)]
        bump_enforcement_test_counter(|c| {
            if _is_device_key {
                c.device_key_parses = c.device_key_parses.saturating_add(1);
            } else {
                c.agent_key_parses = c.agent_key_parses.saturating_add(1);
            }
        });
        let parsed = Arc::new(ParsedVerifyKey::from_public_key(pk));
        cache.insert(key_id, Arc::clone(&parsed));
        return KeyHandle::Shared(parsed);
    }

    #[cfg(debug_assertions)]
    bump_enforcement_test_counter(|c| {
        if _is_device_key {
            c.device_key_parses = c.device_key_parses.saturating_add(1);
        } else {
            c.agent_key_parses = c.agent_key_parses.saturating_add(1);
        }
    });
    KeyHandle::Owned(Box::new(ParsedVerifyKey::from_public_key(pk)))
}

fn resolve_device_key<'a>(
    context: &CommonWarrantContext<'a>,
    key_cache: &mut Option<&mut HashMap<KeyId, Arc<ParsedVerifyKey>>>,
) -> KeyHandle<'a> {
    if let DelegationInput::Verified(verified) = context.delegation {
        let cached = verified.delegator_verify_key();
        if context.device_key.key_id() == cached.key_id()
            && context.device_key.alg() == cached.alg()
        {
            return KeyHandle::Borrowed(cached.as_ref());
        }
    }
    parse_or_lookup_key(context.device_key, key_cache, true)
}

fn resolve_agent_key<'a>(
    context: &CommonWarrantContext<'a>,
    key_cache: &mut Option<&mut HashMap<KeyId, Arc<ParsedVerifyKey>>>,
) -> KeyHandle<'a> {
    if let DelegationInput::Verified(verified) = context.delegation
        && context.agent_key == &verified.record().agent_public_key
    {
        return KeyHandle::Borrowed(verified.agent_verify_key().as_ref());
    }
    parse_or_lookup_key(context.agent_key, key_cache, false)
}

fn validate_decoded_signed_record_pre_sig(
    header: &SignedHeader,
    profile: Profile,
    key: &ParsedVerifyKey,
    sig: &Signature,
) -> Result<(), KernelError> {
    if header.profile != profile {
        return Err(KernelError::ProfileMismatch {
            expected: profile,
            found: header.profile.id().to_vec(),
        });
    }
    if header.alg != sig.alg() || sig.alg().profile() != profile {
        return Err(SigError::AlgorithmMismatch.into());
    }
    if !key.matches_component_key_ids(&header.component_key_ids) {
        return Err(SigError::KeyIdMismatch.into());
    }
    Ok(())
}

fn prepare_action_header<'a>(
    signed: &'a SignedRecord<ActionRecord>,
    profile: Profile,
    agent_key: &ParsedVerifyKey,
) -> Result<Decoder<'a>, WarrantEnforcementError> {
    let mut d = check(
        Decoder::new(&signed.payload, ActionRecord::TAG).map_err(KernelError::from),
        true,
    )?;
    let declared_profile = check(d.bytes().map_err(KernelError::from), true)?;
    if declared_profile != profile.id() {
        return Err(WarrantEnforcementError::ActionSignature(
            KernelError::ProfileMismatch {
                expected: profile,
                found: declared_profile.to_vec(),
            }
            .to_string(),
        ));
    }
    let declared_alg = check(d.bytes().map_err(KernelError::from), true)?;
    if declared_alg != signed.signature.alg().id() || signed.signature.alg().profile() != profile {
        return Err(WarrantEnforcementError::ActionSignature(
            KernelError::from(SigError::AlgorithmMismatch).to_string(),
        ));
    }
    let declared_ids = check(
        d.list(Decoder::MIN_BYTES_LEN, |d| d.bytes())
            .map_err(KernelError::from),
        true,
    )?;
    if !agent_key.matches_component_key_id_slices(&declared_ids) {
        return Err(WarrantEnforcementError::ActionSignature(
            KernelError::from(SigError::KeyIdMismatch).to_string(),
        ));
    }
    Ok(d)
}

fn finish_decode_action(mut d: Decoder<'_>) -> Result<ActionRecord, WarrantEnforcementError> {
    let action = ActionRecord::decode_fields(&mut d)
        .map_err(|error| WarrantEnforcementError::ActionSignature(error.to_string()))?;
    d.finish()
        .map_err(|error| WarrantEnforcementError::ActionSignature(error.to_string()))?;
    Ok(action)
}

fn map_delegation_kernel_error(error: KernelError) -> WarrantEnforcementError {
    match error {
        KernelError::Delegation(reason) => WarrantEnforcementError::DelegationRejected(reason),
        other => WarrantEnforcementError::DeviceSignature(other.to_string()),
    }
}

enum DelegationPrecheckError {
    Decode(WarrantEnforcementError),
    PreSig(WarrantEnforcementError),
}

struct PreparedWarrantItem<'a> {
    signed_warrant: &'a SignedRecord<AgentChangeWarrant>,
    context: CommonWarrantContext<'a>,
    device_key: KeyHandle<'a>,
    agent_key: KeyHandle<'a>,
    warrant: AgentChangeWarrant,
    action_decoder: Result<Decoder<'a>, WarrantEnforcementError>,
    prepared_delegation_record: Option<DelegationRecord>,
    prepared_delegation_err: Option<DelegationPrecheckError>,
}

impl<'a> PreparedWarrantItem<'a> {
    fn warrant_task(&self) -> VerifyTask<'_> {
        VerifyTask::new(
            &self.device_key,
            &self.signed_warrant.payload,
            self.signed_warrant.signature.alg(),
            self.signed_warrant.signature.bytes(),
        )
    }

    fn action_task(&self) -> Option<VerifyTask<'_>> {
        self.action_decoder.as_ref().ok().map(|_| {
            VerifyTask::new(
                &self.agent_key,
                &self.context.action.payload,
                self.context.action.signature.alg(),
                self.context.action.signature.bytes(),
            )
        })
    }

    fn delegation_task(&self) -> Option<VerifyTask<'_>> {
        match (self.context.delegation, &self.prepared_delegation_record) {
            (DelegationInput::Signed(signed_delegation), Some(_)) => Some(VerifyTask::new(
                &self.device_key,
                &signed_delegation.payload,
                signed_delegation.signature.alg(),
                signed_delegation.signature.bytes(),
            )),
            _ => None,
        }
    }
}

/// Stage 1: decode warrant, resolve verification keys, and validate pre-signature headers.
fn prepare_warrant_item<'a>(
    signed_warrant: &'a SignedRecord<AgentChangeWarrant>,
    context: CommonWarrantContext<'a>,
    key_cache: &mut Option<&mut HashMap<KeyId, Arc<ParsedVerifyKey>>>,
) -> Result<PreparedWarrantItem<'a>, WarrantEnforcementError> {
    let warrant_payload = check(
        signed_warrant.decode_payload().map_err(KernelError::from),
        false,
    )?;
    if context.device_key.key_id() != warrant_payload.record.delegator_key {
        return Err(WarrantEnforcementError::DeviceSignature(
            KernelError::from(SigError::KeyIdMismatch).to_string(),
        ));
    }

    let device_key = resolve_device_key(&context, key_cache);
    check(
        validate_decoded_signed_record_pre_sig(
            &warrant_payload.header,
            context.profile,
            &device_key,
            &signed_warrant.signature,
        ),
        false,
    )?;
    let warrant = warrant_payload.record;

    let agent_key = resolve_agent_key(&context, key_cache);
    let action_decoder = prepare_action_header(context.action, context.profile, &agent_key);

    let skip_delegation_batch = context.use_state.accepted.as_ref().is_some_and(|previous| {
        previous.repository == warrant.repository
            && (previous.warrant_id == warrant.warrant_id || previous.nonce == warrant.nonce)
    });

    let (prepared_delegation_record, prepared_delegation_err) = match context.delegation {
        DelegationInput::Signed(signed_delegation)
            if action_decoder.is_ok() && !skip_delegation_batch =>
        {
            match signed_delegation.decode_payload() {
                Ok(decoded) => match validate_decoded_delegation_pre_sig(
                    &decoded.header,
                    &decoded.record,
                    &signed_delegation.signature,
                    context.profile,
                    &device_key,
                ) {
                    Ok(()) => (Some(decoded.record), None),
                    Err(error) => (
                        None,
                        Some(DelegationPrecheckError::PreSig(
                            map_delegation_kernel_error(error),
                        )),
                    ),
                },
                Err(error) => (
                    None,
                    Some(DelegationPrecheckError::Decode(
                        WarrantEnforcementError::DeviceSignature(
                            KernelError::from(error).to_string(),
                        ),
                    )),
                ),
            }
        }
        _ => (None, None),
    };

    Ok(PreparedWarrantItem {
        signed_warrant,
        context,
        device_key,
        agent_key,
        warrant,
        action_decoder,
        prepared_delegation_record,
        prepared_delegation_err,
    })
}

/// Stage 3: apply post-signature binding, one-use retry/conflict, and delegation checks.
fn finalize_prepared_item(
    prepared: PreparedWarrantItem<'_>,
    warrant_sig_result: Result<(), SigError>,
    action_sig_result: Option<Result<(), SigError>>,
    delegation_sig_result: Option<Result<(), SigError>>,
) -> Result<WarrantEnforcementResult, WarrantEnforcementError> {
    let PreparedWarrantItem {
        signed_warrant,
        context,
        device_key,
        agent_key,
        warrant,
        action_decoder,
        prepared_delegation_record,
        prepared_delegation_err,
    } = prepared;

    check(warrant_sig_result.map_err(KernelError::from), false)?;
    let action_decoder = action_decoder?;
    check(
        action_sig_result
            .unwrap_or(Err(SigError::Malformed))
            .map_err(KernelError::from),
        true,
    )?;
    let action = finish_decode_action(action_decoder)?;

    if warrant.repository != context.repository {
        return Err(WarrantEnforcementError::RepositoryMismatch);
    }
    if warrant.branch_or_target != context.branch_or_target {
        return Err(WarrantEnforcementError::BranchMismatch);
    }
    if warrant.run.as_slice() != action.agent_run.as_deref().unwrap_or_default() {
        return Err(WarrantEnforcementError::RunMismatch);
    }
    let delegation_id_matches = match context.delegation {
        DelegationInput::Signed(signed_delegation) => {
            #[cfg(debug_assertions)]
            bump_enforcement_test_counter(|c| {
                c.delegation_entry_id_hashes = c.delegation_entry_id_hashes.saturating_add(1);
            });
            signed_delegation
                .entry_id(context.hash_algorithm)
                .as_slice()
                == warrant.delegation.as_slice()
        }
        DelegationInput::Verified(verified) => {
            verified.entry_id(context.hash_algorithm) == warrant.delegation.as_slice()
        }
    };
    if action.delegation.as_deref() != Some(warrant.delegation.as_slice()) || !delegation_id_matches
    {
        return Err(WarrantEnforcementError::DelegationMismatch);
    }
    if warrant.agent_key != agent_key.key_id()
        || action.actor != agent_key.key_id()
        || warrant.delegator_key != device_key.key_id()
    {
        return Err(WarrantEnforcementError::KeyMismatch);
    }
    if warrant.action != ActionType::Land || action.action_type != ActionType::Land {
        return Err(WarrantEnforcementError::ActionMismatch);
    }
    let expected_intent = ObjectId::of_encoded(context.hash_algorithm, &signed_warrant.payload);
    if action.intent.as_ref() != Some(&expected_intent) {
        return Err(WarrantEnforcementError::ResultMismatch);
    }
    if action.scope.repository != context.repository {
        return Err(WarrantEnforcementError::RepositoryMismatch);
    }
    if !action
        .scope
        .paths
        .iter()
        .zip(action.scope.paths.iter().skip(1))
        .all(|(left, right)| left < right)
    {
        return Err(WarrantEnforcementError::PathSetMismatch);
    }
    if let Some(path) = first_uncovered_sorted(&action.scope.paths, &warrant.paths) {
        return Err(WarrantEnforcementError::Scope {
            path: path.to_vec(),
        });
    }
    if warrant.paths.len() != action.scope.paths.len() {
        return Err(WarrantEnforcementError::PathSetMismatch);
    }
    if let Some(previous) = &context.use_state.accepted
        && previous.repository == warrant.repository
        && (previous.warrant_id == warrant.warrant_id || previous.nonce == warrant.nonce)
    {
        let same = previous.proposal == *context.proposal
            && previous.branch_or_target == context.branch_or_target
            && previous.policy_digest == *context.policy_digest
            && previous.policy_epoch == context.policy_epoch
            && previous.previous_revision == *context.previous_revision
            && previous.previous_tree == *context.previous_tree
            && previous.paths == action.scope.paths
            && previous.warrant_payload == signed_warrant.payload
            && previous.action_payload == context.action.payload;
        return if same {
            Ok(WarrantEnforcementResult::ExactRetry {
                receipt: previous.receipt.clone(),
            })
        } else {
            Err(WarrantEnforcementError::AlreadyUsed)
        };
    }
    if warrant.previous_revision != *context.previous_revision
        || warrant.previous_tree != *context.previous_tree
    {
        return Err(WarrantEnforcementError::PreviousMismatch);
    }
    if warrant.policy_digest != *context.policy_digest
        || warrant.policy_epoch != context.policy_epoch
    {
        return Err(WarrantEnforcementError::PolicyMismatch);
    }
    if warrant.proposal != *context.proposal {
        return Err(WarrantEnforcementError::ResultMismatch);
    }
    if crate::record::compute_use_key(
        context.hash_algorithm,
        &warrant.repository,
        &warrant.warrant_id,
        &warrant.proposal,
    )
    .map_err(|_| WarrantEnforcementError::UseKeyMismatch)?
        != warrant.use_key
    {
        return Err(WarrantEnforcementError::UseKeyMismatch);
    }
    if warrant.maximum_one_use_window == 0
        || warrant.not_before > warrant.expiry
        || warrant.expiry.saturating_sub(warrant.not_before) > warrant.maximum_one_use_window
    {
        return Err(WarrantEnforcementError::WindowInvalid);
    }
    if context.evaluation_time < warrant.not_before {
        return Err(WarrantEnforcementError::NotYetValid);
    }
    if context.evaluation_time > warrant.expiry {
        return Err(WarrantEnforcementError::Expired);
    }

    let decoded_delegation;
    let (delegation, delegation_agent_key_id): (&DelegationRecord, _) = match context.delegation {
        DelegationInput::Signed(signed_delegation) => {
            if let Some(err) = prepared_delegation_err {
                match err {
                    DelegationPrecheckError::Decode(err) => return Err(err),
                    DelegationPrecheckError::PreSig(err) => {
                        #[cfg(debug_assertions)]
                        bump_enforcement_test_counter(|c| {
                            c.delegation_verifications =
                                c.delegation_verifications.saturating_add(1);
                        });
                        return Err(err);
                    }
                }
            }
            decoded_delegation = if let Some(record) = prepared_delegation_record {
                #[cfg(debug_assertions)]
                bump_enforcement_test_counter(|c| {
                    c.delegation_verifications = c.delegation_verifications.saturating_add(1);
                });
                if !matches!(delegation_sig_result, Some(Ok(()))) {
                    return Err(WarrantEnforcementError::DelegationRejected(
                        DelegationError::BadSignature,
                    ));
                }
                validate_delegation_duration(&record).map_err(map_delegation_kernel_error)?;
                record
            } else {
                let decoded = signed_delegation.decode_payload().map_err(|error| {
                    WarrantEnforcementError::DeviceSignature(KernelError::from(error).to_string())
                })?;
                #[cfg(debug_assertions)]
                bump_enforcement_test_counter(|c| {
                    c.delegation_verifications = c.delegation_verifications.saturating_add(1);
                });
                validate_decoded_delegation_pre_sig(
                    &decoded.header,
                    &decoded.record,
                    &signed_delegation.signature,
                    context.profile,
                    &device_key,
                )
                .map_err(map_delegation_kernel_error)?;
                if VerifyWorkerPool::verify_one(
                    &device_key,
                    &signed_delegation.payload,
                    signed_delegation.signature.alg(),
                    signed_delegation.signature.bytes(),
                )
                .is_err()
                {
                    return Err(WarrantEnforcementError::DelegationRejected(
                        DelegationError::BadSignature,
                    ));
                }
                validate_delegation_duration(&decoded.record)
                    .map_err(map_delegation_kernel_error)?;
                decoded.record
            };
            (
                &decoded_delegation,
                decoded_delegation.agent_public_key.key_id(),
            )
        }
        DelegationInput::Verified(verified) => {
            if verified.delegator() != device_key.key_id() {
                return Err(WarrantEnforcementError::DelegationRejected(
                    DelegationError::BadSignature,
                ));
            }
            if verified.profile() != context.profile {
                return Err(WarrantEnforcementError::DeviceSignature(
                    KernelError::ProfileMismatch {
                        expected: context.profile,
                        found: verified.profile().id().to_vec(),
                    }
                    .to_string(),
                ));
            }
            (verified.record(), verified.agent_key_id())
        }
    };

    if delegation.agent_run != warrant.run
        || delegation.workload != action.device
        || delegation_agent_key_id != warrant.agent_key
    {
        return Err(WarrantEnforcementError::KeyMismatch);
    }
    delegation_covers(delegation, &action, context.evaluation_time)
        .map_err(WarrantEnforcementError::DelegationRejected)?;
    if warrant.not_before < delegation.not_before || warrant.expiry > delegation.expiry {
        return Err(WarrantEnforcementError::WindowInvalid);
    }

    Ok(WarrantEnforcementResult::Admitted)
}

fn enforce_warrant_inner<'a>(
    signed_warrant: &'a SignedRecord<AgentChangeWarrant>,
    context: CommonWarrantContext<'a>,
) -> Result<WarrantEnforcementResult, WarrantEnforcementError> {
    let prepared = prepare_warrant_item(signed_warrant, context, &mut None)?;

    let (warrant_sig_result, action_sig_result, delegation_sig_result) = {
        let warrant_task = prepared.warrant_task();
        let action_task = prepared.action_task();
        let delegation_task = prepared.delegation_task();
        #[cfg(debug_assertions)]
        bump_enforcement_test_counter(|c| {
            c.verify_batch_calls = c.verify_batch_calls.saturating_add(1);
        });
        match (action_task, delegation_task) {
            (Some(action_task), Some(delegation_task)) => {
                let tasks = [warrant_task, action_task, delegation_task];
                let mut results = [
                    Err(SigError::Malformed),
                    Err(SigError::Malformed),
                    Err(SigError::Malformed),
                ];
                VerifyWorkerPool::global().verify_batch_into(&tasks, &mut results);
                let [warrant_res, action_res, delegation_res] = results;
                (warrant_res, Some(action_res), Some(delegation_res))
            }
            (Some(action_task), None) => {
                let tasks = [warrant_task, action_task];
                let mut results = [Err(SigError::Malformed), Err(SigError::Malformed)];
                VerifyWorkerPool::global().verify_batch_into(&tasks, &mut results);
                let [warrant_res, action_res] = results;
                (warrant_res, Some(action_res), None)
            }
            (None, _) => {
                let tasks = [warrant_task];
                let mut results = [Err(SigError::Malformed)];
                VerifyWorkerPool::global().verify_batch_into(&tasks, &mut results);
                let [warrant_res] = results;
                (warrant_res, None, None)
            }
        }
    };

    finalize_prepared_item(
        prepared,
        warrant_sig_result,
        action_sig_result,
        delegation_sig_result,
    )
}

type BatchTaskIndices = Option<(usize, Option<usize>, Option<usize>)>;

fn enforce_warrants_inner<'a>(
    items: impl Iterator<
        Item = (
            &'a SignedRecord<AgentChangeWarrant>,
            CommonWarrantContext<'a>,
        ),
    >,
    item_count: usize,
    mut key_cache: Option<&mut HashMap<KeyId, Arc<ParsedVerifyKey>>>,
) -> Vec<Result<WarrantEnforcementResult, WarrantEnforcementError>> {
    // Stage 1: pre-signature decode, key resolution, and header validation.
    let mut prepared_slots: Vec<Result<PreparedWarrantItem<'a>, WarrantEnforcementError>> =
        Vec::with_capacity(item_count);
    for (signed_warrant, context) in items {
        prepared_slots.push(prepare_warrant_item(
            signed_warrant,
            context,
            &mut key_cache,
        ));
    }

    // Stage 2: collect all eligible signature tasks and dispatch in one pool call.
    let mut task_indices: Vec<BatchTaskIndices> = Vec::with_capacity(prepared_slots.len());
    let mut sig_results: Vec<Result<(), SigError>> = Vec::new();
    {
        let mut tasks: Vec<VerifyTask<'_>> =
            Vec::with_capacity(prepared_slots.len().saturating_mul(3));
        for slot in &prepared_slots {
            match slot {
                Ok(prepared) => {
                    let warrant_idx = tasks.len();
                    tasks.push(prepared.warrant_task());
                    let action_idx = prepared.action_task().map(|task| {
                        let idx = tasks.len();
                        tasks.push(task);
                        idx
                    });
                    let delegation_idx = prepared.delegation_task().map(|task| {
                        let idx = tasks.len();
                        tasks.push(task);
                        idx
                    });
                    task_indices.push(Some((warrant_idx, action_idx, delegation_idx)));
                }
                Err(_) => task_indices.push(None),
            }
        }
        if !tasks.is_empty() {
            sig_results.resize(tasks.len(), Err(SigError::Malformed));
            #[cfg(debug_assertions)]
            bump_enforcement_test_counter(|c| {
                c.verify_batch_calls = c.verify_batch_calls.saturating_add(1);
            });
            VerifyWorkerPool::global().verify_batch_into(&tasks, &mut sig_results);
        }
    }

    // Stage 3: post-signature binding and delegation validation in exact input order.
    let mut outputs = Vec::with_capacity(prepared_slots.len());
    for (slot, indices) in prepared_slots.into_iter().zip(task_indices) {
        let outcome = match (slot, indices) {
            (Ok(prepared), Some((warrant_idx, action_idx, delegation_idx))) => {
                let warrant_sig = sig_results
                    .get(warrant_idx)
                    .cloned()
                    .unwrap_or(Err(SigError::Malformed));
                let action_sig = action_idx.map(|idx| {
                    sig_results
                        .get(idx)
                        .cloned()
                        .unwrap_or(Err(SigError::Malformed))
                });
                let delegation_sig = delegation_idx.map(|idx| {
                    sig_results
                        .get(idx)
                        .cloned()
                        .unwrap_or(Err(SigError::Malformed))
                });
                finalize_prepared_item(prepared, warrant_sig, action_sig, delegation_sig)
            }
            (Err(err), _) => Err(err),
            (Ok(_), None) => Err(WarrantEnforcementError::DeviceSignature(
                KernelError::from(SigError::Malformed).to_string(),
            )),
        };
        outputs.push(outcome);
    }
    outputs
}

/// Verify the warrant, signed action, delegation, and every prepared binding.
/// This function is deterministic for the same inputs and performs no writes.
pub fn enforce_warrant(
    signed_warrant: &SignedRecord<AgentChangeWarrant>,
    context: &WarrantContext<'_>,
) -> Result<WarrantEnforcementResult, WarrantEnforcementError> {
    enforce_warrant_inner(signed_warrant, CommonWarrantContext::from_uncached(context))
}

/// Verify the warrant, signed action, and every prepared binding using an
/// already-verified [`VerifiedDelegation`].
///
/// Bypasses delegation decoding, `Entry_ID` hashing, and delegation signature
/// re-verification, and reuses the cached parsed delegator and agent
/// verification keys when `context.device_key` and `context.agent_key` match
/// the delegation's keys. Still enforces `Entry_ID` equality with
/// `warrant.delegation`, delegator `KeyId` equality with `context.device_key`,
/// profile equality, `agent_key` equality, [`delegation_covers`], and validity
/// window bounds.
pub fn enforce_warrant_with_verified_delegation(
    signed_warrant: &SignedRecord<AgentChangeWarrant>,
    context: &VerifiedWarrantContext<'_>,
) -> Result<WarrantEnforcementResult, WarrantEnforcementError> {
    enforce_warrant_inner(signed_warrant, CommonWarrantContext::from_verified(context))
}

/// Verify a batch of signed warrants, signed actions, uncached delegations,
/// and prepared bindings in one [`VerifyWorkerPool`] dispatch.
///
/// Deduplicates repeated `device_key` and `agent_key` parses within the batch
/// by `KeyId`, skips signature verification for items that fail pre-signature
/// checks, and returns each item's exact [`enforce_warrant`] outcome in input
/// order without aborting other items.
pub fn enforce_warrants(
    items: &[(&SignedRecord<AgentChangeWarrant>, &WarrantContext<'_>)],
) -> Vec<Result<WarrantEnforcementResult, WarrantEnforcementError>> {
    match items {
        [] => Vec::new(),
        [(signed_warrant, context)] => vec![enforce_warrant(signed_warrant, context)],
        _ => {
            let mut key_cache = HashMap::new();
            enforce_warrants_inner(
                items
                    .iter()
                    .map(|(warrant, ctx)| (*warrant, CommonWarrantContext::from_uncached(ctx))),
                items.len(),
                Some(&mut key_cache),
            )
        }
    }
}

/// Verify a batch of signed warrants, signed actions, and prepared bindings
/// using pre-verified [`VerifiedDelegation`] instances in one
/// [`VerifyWorkerPool`] dispatch.
///
/// Reuses cached delegator and agent verification keys when they match each
/// item's [`VerifiedDelegation`], skips signature verification for items that
/// fail pre-signature checks, and returns each item's exact
/// [`enforce_warrant_with_verified_delegation`] outcome in input order without
/// aborting other items.
pub fn enforce_warrants_with_verified_delegation(
    items: &[(
        &SignedRecord<AgentChangeWarrant>,
        &VerifiedWarrantContext<'_>,
    )],
) -> Vec<Result<WarrantEnforcementResult, WarrantEnforcementError>> {
    match items {
        [] => Vec::new(),
        [(signed_warrant, context)] => vec![enforce_warrant_with_verified_delegation(
            signed_warrant,
            context,
        )],
        _ => enforce_warrants_inner(
            items
                .iter()
                .map(|(warrant, ctx)| (*warrant, CommonWarrantContext::from_verified(ctx))),
            items.len(),
            None,
        ),
    }
}
