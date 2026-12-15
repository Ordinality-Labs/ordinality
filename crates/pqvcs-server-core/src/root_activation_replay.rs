//! Replay of witnessed authority root activations (M4 task 2.29).
//!
//! A transition is committed only when its predecessor and successor root
//! packages verify, the old policy threshold is met, and the exact journal
//! event is witnessed. Bound repository roots are returned as one atomic
//! cohort update. A transition without a predecessor halts replay.

use std::collections::BTreeMap;
use std::fmt;

use crate::authority_event::{AuthorityEvent, Body, EventType};
use crate::certificate_lifecycle::root_key_id_for_profile;
use crate::config::Profile;
use crate::root_transition::{self, AuthDigest, RootSigCheck, TransitionR};

/// One prior-policy approval already verified over the exact activation event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRootApproval {
    /// Distinct prior-policy administrator account.
    pub account: [u8; 16],
    /// Event sequence covered by the verified approval.
    pub event_seq: u64,
    /// Prior policy digest under which it was verified.
    pub prior_policy: [u8; 48],
    /// Exact parent header digest covered by the approval.
    pub parent: Vec<u8>,
    /// Whether signature verification succeeded for the full type-11 payload.
    pub signature_valid: bool,
}

/// Exact witness and policy evidence for one root activation.
#[derive(Debug, Clone, Copy)]
pub struct RootActivationEvidence<'a> {
    /// ID of the witnessed journal head immediately before the activation.
    pub prior_head: (&'a [u8], &'a [u8]),
    /// Immediate parent header independently verified by the journal replay.
    pub immediate_parent: (&'a [u8], &'a [u8]),
    /// ID of this type-11 event's header as independently witnessed.
    pub witnessed_event: (&'a [u8], &'a [u8]),
    /// ID recomputed from the exact type-11 event bytes.
    pub event_header_id: (&'a [u8], &'a [u8]),
    /// Complete type-11 payload proven to be included in the witnessed journal cut.
    pub witnessed_payload: &'a [u8],
    /// Immediate journal predecessor sequence, supplied by validated replay.
    pub prior_position: u64,
    /// Current journal position of this event.
    pub event_position: u64,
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
    pub root: Option<[u8; 48]>,
    /// Current root epoch.
    pub epoch: u64,
    /// Pinned profile for the authority root.
    pub profile: Profile,
    /// Repository IDs and the root each is currently bound to.
    pub bound_repositories: BTreeMap<[u8; 16], [u8; 48]>,
    /// Once set, this state cannot accept later root activations.
    pub halted: bool,
}

/// Complete atomic cohort switch produced by a verified activation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootActivation {
    /// Authority domain named by the verified event.
    pub domain: [u8; 16],
    /// Authority journal named by the verified event.
    pub journal: [u8; 16],
    /// Event sequence that activated the new root.
    pub event_seq: u64,
    /// Previous root.
    pub old_root: [u8; 48],
    /// Activated root.
    pub new_root: [u8; 48],
    /// Activated root algorithm.
    pub new_alg: Vec<u8>,
    /// Activated root public key bytes.
    pub new_key: Vec<u8>,
    /// Verified old-root package.
    pub old_root_package: crate::authority_event::RootPackage,
    /// Verified new-root package.
    pub new_root_package: crate::authority_event::RootPackage,
    /// Canonical root-transition digest signed by both roots.
    pub transition_digest: Vec<u8>,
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
    /// A root package reused an HSS leaf already assigned to another digest.
    RootQConflict,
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
            Self::RootQConflict => "ERR_ROOT_ACTIVATION_Q_CONFLICT",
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

fn approvals_meet_threshold(event: &AuthorityEvent, evidence: &RootActivationEvidence<'_>) -> bool {
    if evidence.threshold == 0 {
        return false;
    }
    let parent = &event.prev_header_hash;
    let mut accounts = std::collections::BTreeSet::new();
    for approval in evidence.approvals {
        if approval.signature_valid
            && approval.event_seq == event.seq
            && approval.prior_policy == evidence.prior_policy
            && approval.parent.as_slice() == parent
            && approval.account != [0; 16]
        {
            accounts.insert(approval.account);
        }
    }
    accounts.len() >= evidence.threshold
}

/// Replays one witnessed type-11 activation and returns its all-or-none cohort update.
///
/// The input state is not modified on refusal except that missing predecessor
/// evidence sets the halt latch. The caller applies the returned cohort and
/// root/epoch together in its durable transaction.
pub fn replay_root_activation(
    state: &mut RootActivationState,
    event: &AuthorityEvent,
    evidence: &RootActivationEvidence<'_>,
    hasher: &dyn AuthDigest,
    signatures: &dyn RootSigCheck,
    ledger: &mut crate::certificate_lifecycle::RootQLedger,
) -> Result<RootActivation, RootActivationError> {
    if state.halted {
        return Err(RootActivationError::Halted);
    }
    let Some(current_root) = state.root else {
        state.halted = true;
        return Err(RootActivationError::MissingPredecessor);
    };
    let Body::RootActivated(body) = &event.body else {
        return Err(RootActivationError::EventScope);
    };
    if event.event_type != EventType::RootActivated
        || event.domain != state.domain
        || body.journal != state.journal
    {
        return Err(RootActivationError::EventScope);
    }
    if body.old_root != current_root || state.epoch.checked_add(1) != Some(body.next_epoch) {
        return Err(RootActivationError::TransitionMismatch);
    }
    if !valid_id(evidence.prior_head)
        || !valid_id(evidence.immediate_parent)
        || evidence.immediate_parent.0 != evidence.prior_head.0
        || evidence.immediate_parent.1 != event.prev_header_hash
        || evidence.event_position != event.seq
        || evidence.prior_position.checked_add(1) != Some(evidence.event_position)
        || evidence.witnessed_payload.is_empty()
        || body.last_witnessed_j.0.as_slice() != evidence.prior_head.0
        || body.last_witnessed_j.1.as_slice() != evidence.prior_head.1
        || evidence.witnessed_event != evidence.event_header_id
        || !valid_id(evidence.witnessed_event)
    {
        return Err(RootActivationError::WitnessMismatch);
    }
    let expected_root = root_key_id_for_profile(state.profile, &body.new_alg, &body.new_key)
        .map_err(|_| RootActivationError::NewRootIdMismatch)?;
    if expected_root != body.new_root {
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
    let old_package = root_transition::root_package_bytes(&body.old_root_package)
        .map_err(|_| RootActivationError::RootSignaturesInvalid)?;
    let new_package = root_transition::root_package_bytes(&body.new_root_package)
        .map_err(|_| RootActivationError::RootSignaturesInvalid)?;
    if hasher.sha384(&root_transition::package_list_bytes(
        &old_package,
        &new_package,
    )) != body.auth_digest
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
    // The proof provider supplies the committed leaf payload. A matching header
    // alone is insufficient because the authority header omits the type-11 body.
    let witnessed = crate::authority_event::decode(
        evidence.witnessed_payload,
        &crate::config::ProfileSet::all(),
    )
    .map_err(|_| RootActivationError::WitnessMismatch)?;
    if witnessed != *event {
        return Err(RootActivationError::WitnessMismatch);
    }
    if state.profile == Profile::Strict {
        let old_q = package_q(&body.old_root_package.index)?;
        let new_q = package_q(&body.new_root_package.index)?;
        let digest48 = hasher.sha384(&digest);
        let old_package = root_transition::root_package_bytes(&body.old_root_package)
            .map_err(|_| RootActivationError::RootSignaturesInvalid)?;
        let new_package = root_transition::root_package_bytes(&body.new_root_package)
            .map_err(|_| RootActivationError::RootSignaturesInvalid)?;
        for (root, q, package) in [
            (body.old_root, old_q, old_package.as_slice()),
            (body.new_root, new_q, new_package.as_slice()),
        ] {
            if ledger.record_use(root, q, digest48, package).is_err() {
                state.halted = true;
                return Err(RootActivationError::RootQConflict);
            }
        }
    }
    if state
        .bound_repositories
        .values()
        .any(|root| *root != current_root)
    {
        return Err(RootActivationError::CohortMismatch);
    }
    let repositories = state
        .bound_repositories
        .keys()
        .map(|repo| (*repo, body.new_root))
        .collect();
    Ok(RootActivation {
        domain: event.domain,
        journal: body.journal,
        event_seq: event.seq,
        old_root: current_root,
        new_root: body.new_root,
        new_alg: body.new_alg.clone(),
        new_key: body.new_key.clone(),
        old_root_package: body.old_root_package.clone(),
        new_root_package: body.new_root_package.clone(),
        transition_digest: hasher.sha384(&digest).to_vec(),
        epoch: body.next_epoch,
        repositories,
    })
}

fn package_q(index: &[u8]) -> Result<u32, RootActivationError> {
    let bytes: [u8; 4] = index
        .try_into()
        .map_err(|_| RootActivationError::RootSignaturesInvalid)?;
    Ok(u32::from_be_bytes(bytes))
}

fn valid_id(id: (&[u8], &[u8])) -> bool {
    matches!((id.0, id.1.len()), (b"sha384", 48) | (b"sha512", 64))
}
