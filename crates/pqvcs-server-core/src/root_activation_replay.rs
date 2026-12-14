//! Replay of witnessed authority root activations (M4 task 2.29).
//!
//! A transition is committed only when its predecessor and successor root
//! packages verify, the old policy threshold is met, and the exact journal
//! event is witnessed. Bound repository roots are returned as one atomic
//! cohort update. A transition without a predecessor halts replay.

use std::collections::BTreeMap;
use std::fmt;

use crate::authority_event::{AuthorityEvent, Body, EventType};
use crate::root_transition::{self, AuthDigest, RootSigCheck, TransitionR};

/// One prior-policy approval already verified over the exact activation event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedRootApproval {
    /// Distinct prior-policy administrator account.
    pub account: [u8; 16],
    /// Event sequence covered by the verified approval.
    pub event_seq: u64,
    /// Prior policy digest under which it was verified.
    pub prior_policy: [u8; 48],
    /// Exact parent header digest covered by the approval.
    pub parent: [u8; 48],
    /// Whether signature verification succeeded for the full type-11 payload.
    pub signature_valid: bool,
}

/// Exact witness and policy evidence for one root activation.
#[derive(Debug, Clone, Copy)]
pub struct RootActivationEvidence<'a> {
    /// ID of the witnessed journal head immediately before the activation.
    pub prior_head: (&'a [u8], &'a [u8]),
    /// ID of this type-11 event's header as independently witnessed.
    pub witnessed_event: (&'a [u8], &'a [u8]),
    /// ID recomputed from the exact type-11 event bytes.
    pub event_header_id: (&'a [u8], &'a [u8]),
    /// Old policy digest at the activation pre-state.
    pub prior_policy: [u8; 48],
    /// Required distinct prior-policy admin threshold.
    pub threshold: usize,
    /// Verified detached admin approvals.
    pub approvals: &'a [VerifiedRootApproval],
}

/// Current replay state for the authority root and its bound repository cohort.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootActivationState {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Authority journal.
    pub journal: [u8; 16],
    /// Current root Key_ID.
    pub root: [u8; 48],
    /// Current root epoch.
    pub epoch: u64,
    /// Repository IDs and the root each is currently bound to.
    pub bound_repositories: BTreeMap<[u8; 16], [u8; 48]>,
    /// Once set, this state cannot accept later root activations.
    pub halted: bool,
}

/// Complete atomic cohort switch produced by a verified activation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootActivation {
    /// Event sequence that activated the new root.
    pub event_seq: u64,
    /// Previous root.
    pub old_root: [u8; 48],
    /// Activated root.
    pub new_root: [u8; 48],
    /// New epoch.
    pub epoch: u64,
    /// Every bound repository, all switched to `new_root`.
    pub repositories: BTreeMap<[u8; 16], [u8; 48]>,
}

/// Why an activation could not be replayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootActivationError {
    /// The journal is halted after an activation without a usable predecessor.
    Halted,
    /// No predecessor root was available.
    MissingPredecessor,
    /// Event type, domain, journal, sequence or parent differs from replay state.
    EventScope,
    /// The transition does not name the current root or next epoch.
    TransitionMismatch,
    /// The prior witnessed head or exact activation witness is missing/mismatched.
    WitnessMismatch,
    /// The successor key bytes do not derive the declared root Key_ID.
    NewRootIdMismatch,
    /// The two-root signature packages or package commitment are invalid.
    RootSignaturesInvalid,
    /// The prior-policy admin threshold is not met by distinct scoped approvals.
    MissingPriorThreshold,
    /// At least one bound repository does not belong to the predecessor cohort.
    CohortMismatch,
}

impl RootActivationError {
    /// Stable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Halted => "ERR_ROOT_ACTIVATION_HALTED",
            Self::MissingPredecessor => "ERR_ROOT_ACTIVATION_NO_PREDECESSOR",
            Self::EventScope => "ERR_ROOT_ACTIVATION_EVENT_SCOPE",
            Self::TransitionMismatch => "ERR_ROOT_ACTIVATION_TRANSITION_MISMATCH",
            Self::WitnessMismatch => "ERR_ROOT_ACTIVATION_WITNESS_MISMATCH",
            Self::NewRootIdMismatch => "ERR_ROOT_ACTIVATION_NEW_ROOT_ID_MISMATCH",
            Self::RootSignaturesInvalid => "ERR_ROOT_ACTIVATION_SIGNATURES_INVALID",
            Self::MissingPriorThreshold => "ERR_ROOT_ACTIVATION_PRIOR_THRESHOLD",
            Self::CohortMismatch => "ERR_ROOT_ACTIVATION_COHORT_MISMATCH",
        }
    }
}

impl fmt::Display for RootActivationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for RootActivationError {}

#[cfg(test)]
mod tests;

fn root_id_input(alg: &[u8], key: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(8 + alg.len() + key.len());
    bytes.extend_from_slice(&(alg.len() as u32).to_be_bytes());
    bytes.extend_from_slice(alg);
    bytes.extend_from_slice(&(key.len() as u32).to_be_bytes());
    bytes.extend_from_slice(key);
    bytes
}

fn package_bytes(pkg: &crate::authority_event::RootPackage) -> Vec<u8> {
    let mut bytes = Vec::new();
    for part in [&pkg.alg, &pkg.index, &pkg.sig] {
        bytes.extend_from_slice(&(part.len() as u32).to_be_bytes());
        bytes.extend_from_slice(part);
    }
    bytes
}

fn auth_digest_input(old: &[u8], new: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&2u32.to_be_bytes());
    bytes.extend_from_slice(old);
    bytes.extend_from_slice(new);
    bytes
}

fn approvals_meet_threshold(event: &AuthorityEvent, evidence: &RootActivationEvidence<'_>) -> bool {
    if evidence.threshold == 0 {
        return false;
    }
    let Some(parent) = <[u8; 48]>::try_from(event.prev_header_hash.as_slice()).ok() else {
        return false;
    };
    let mut accounts = std::collections::BTreeSet::new();
    for approval in evidence.approvals {
        if approval.signature_valid
            && approval.event_seq == event.seq
            && approval.prior_policy == evidence.prior_policy
            && approval.parent == parent
            && approval.account != [0; 16]
        {
            accounts.insert(approval.account);
        }
    }
    accounts.len() >= evidence.threshold
}

/// Replays one witnessed type-11 activation and returns its all-or-none cohort update.
///
/// The input state is not modified on refusal. The caller applies the returned
/// repository map and root/epoch together in its durable transaction.
pub fn replay_root_activation(
    state: &mut RootActivationState,
    event: &AuthorityEvent,
    evidence: &RootActivationEvidence<'_>,
    hasher: &dyn AuthDigest,
    signatures: &dyn RootSigCheck,
) -> Result<RootActivation, RootActivationError> {
    if state.halted {
        return Err(RootActivationError::Halted);
    }
    if state.root == [0; 48] {
        state.halted = true;
        return Err(RootActivationError::MissingPredecessor);
    }
    let Body::RootActivated(body) = &event.body else {
        return Err(RootActivationError::EventScope);
    };
    if event.event_type != EventType::RootActivated
        || event.domain != state.domain
        || body.journal != state.journal
    {
        return Err(RootActivationError::EventScope);
    }
    if body.old_root != state.root || body.next_epoch != state.epoch.saturating_add(1) {
        return Err(RootActivationError::TransitionMismatch);
    }
    let Ok(parent) = <[u8; 48]>::try_from(event.prev_header_hash.as_slice()) else {
        return Err(RootActivationError::WitnessMismatch);
    };
    if evidence.prior_head.0 != b"sha384"
        || evidence.prior_head.1 != parent
        || body.last_witnessed_j.0.as_slice() != evidence.prior_head.0
        || body.last_witnessed_j.1.as_slice() != evidence.prior_head.1
        || evidence.witnessed_event != evidence.event_header_id
        || evidence.witnessed_event.0 != b"sha384"
        || evidence.witnessed_event.1.len() != 48
    {
        return Err(RootActivationError::WitnessMismatch);
    }
    if hasher.sha384(&root_id_input(&body.new_alg, &body.new_key)) != body.new_root {
        return Err(RootActivationError::NewRootIdMismatch);
    }
    let transition = TransitionR {
        domain: event.domain,
        old_root: body.old_root,
        new_alg: body.new_alg.clone(),
        new_key: body.new_key.clone(),
        new_root: body.new_root,
        next_epoch: body.next_epoch,
        last_witnessed_j: body.last_witnessed_j.clone(),
        region: body.region.clone(),
    };
    let digest = root_transition::digest_input(&transition)
        .map_err(|_| RootActivationError::TransitionMismatch)?;
    let old_package = package_bytes(&body.old_root_package);
    let new_package = package_bytes(&body.new_root_package);
    if hasher.sha384(&auth_digest_input(&old_package, &new_package)) != body.auth_digest
        || root_transition::check_packages(
            &transition,
            &digest,
            &body.old_root_package,
            &body.new_root_package,
            signatures,
        )
        .is_err()
    {
        return Err(RootActivationError::RootSignaturesInvalid);
    }
    if !approvals_meet_threshold(event, evidence) {
        return Err(RootActivationError::MissingPriorThreshold);
    }
    if state
        .bound_repositories
        .values()
        .any(|root| *root != state.root)
    {
        return Err(RootActivationError::CohortMismatch);
    }
    let repositories = state
        .bound_repositories
        .keys()
        .map(|repo| (*repo, body.new_root))
        .collect();
    Ok(RootActivation {
        event_seq: event.seq,
        old_root: state.root,
        new_root: body.new_root,
        epoch: body.next_epoch,
        repositories,
    })
}
