//! Public input and result types for pure M5 Agent Change Warrant enforcement.

use crate::crypto::{Profile, PublicKey};
use crate::error::DelegationError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::identity::VerifiedDelegation;
use crate::record::{ActionRecord, DelegationRecord, SignedRecord};

/// The immutable bindings recorded by the owner after consuming a warrant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedWarrantUse {
    /// Repository that consumed the warrant.
    pub repository: Vec<u8>,
    /// Warrant identifier.
    pub warrant_id: Vec<u8>,
    /// Nonce consumed by this warrant.
    pub nonce: Vec<u8>,
    /// Exact proposal/result digest.
    pub proposal: ObjectId,
    /// Target branch or log.
    pub branch_or_target: Vec<u8>,
    /// Policy digest and epoch.
    pub policy_digest: ObjectId,
    /// Policy epoch.
    pub policy_epoch: u64,
    /// Previous authoritative revision.
    pub previous_revision: ObjectId,
    /// Previous authoritative tree.
    pub previous_tree: ObjectId,
    /// Exact canonical path set.
    pub paths: Vec<Vec<u8>>,
    /// Exact signed warrant payload bytes.
    pub warrant_payload: Vec<u8>,
    /// Exact signed agent action payload bytes.
    pub action_payload: Vec<u8>,
    /// Opaque original durable receipt returned for an exact retry.
    pub receipt: Vec<u8>,
}

/// Existing durable one-use state, if this warrant has already been accepted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WarrantUseState {
    /// Previously accepted use, if any.
    pub accepted: Option<AcceptedWarrantUse>,
}

/// Bindings supplied by the caller for one prepared change.
#[derive(Debug)]
pub struct WarrantContext<'a> {
    /// Configured signature profile.
    pub profile: Profile,
    /// Delegator device public key.
    pub device_key: &'a PublicKey,
    /// Agent public key from the verified run/delegation.
    pub agent_key: &'a PublicKey,
    /// Signed delegation named by the action.
    pub delegation: &'a SignedRecord<DelegationRecord>,
    /// Agent-signed action that carries the warrant object ID in intent.
    pub action: &'a SignedRecord<ActionRecord>,
    /// Current repository ID.
    pub repository: &'a [u8],
    /// Repository's configured object hash algorithm.
    pub hash_algorithm: HashAlgorithm,
    /// Current target branch or log.
    pub branch_or_target: &'a [u8],
    /// Current previous authoritative revision.
    pub previous_revision: &'a ObjectId,
    /// Current previous authoritative tree.
    pub previous_tree: &'a ObjectId,
    /// Prepared proposal/result digest.
    pub proposal: &'a ObjectId,
    /// Evaluated policy digest.
    pub policy_digest: &'a ObjectId,
    /// Policy epoch.
    pub policy_epoch: u64,
    /// Authoritative evaluation time in milliseconds since Unix epoch.
    pub evaluation_time: u64,
    /// Existing durable one-use index entry.
    pub use_state: &'a WarrantUseState,
}

/// Bindings supplied by the caller for one prepared change using a
/// pre-verified [`VerifiedDelegation`].
#[derive(Debug)]
pub struct VerifiedWarrantContext<'a> {
    /// Configured signature profile.
    pub profile: Profile,
    /// Delegator device public key.
    pub device_key: &'a PublicKey,
    /// Agent public key from the verified run/delegation.
    pub agent_key: &'a PublicKey,
    /// Pre-verified delegation named by the action.
    pub delegation: &'a VerifiedDelegation,
    /// Agent-signed action that carries the warrant object ID in intent.
    pub action: &'a SignedRecord<ActionRecord>,
    /// Current repository ID.
    pub repository: &'a [u8],
    /// Repository's configured object hash algorithm.
    pub hash_algorithm: HashAlgorithm,
    /// Current target branch or log.
    pub branch_or_target: &'a [u8],
    /// Current previous authoritative revision.
    pub previous_revision: &'a ObjectId,
    /// Current previous authoritative tree.
    pub previous_tree: &'a ObjectId,
    /// Prepared proposal/result digest.
    pub proposal: &'a ObjectId,
    /// Evaluated policy digest.
    pub policy_digest: &'a ObjectId,
    /// Policy epoch.
    pub policy_epoch: u64,
    /// Authoritative evaluation time in milliseconds since Unix epoch.
    pub evaluation_time: u64,
    /// Existing durable one-use index entry.
    pub use_state: &'a WarrantUseState,
}

/// Stable semantic refusals from pure warrant enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarrantEnforcementError {
    /// Invalid device signature or profile.
    DeviceSignature(String),
    /// Invalid agent action signature or profile.
    ActionSignature(String),
    /// Warrant belongs to another repository.
    RepositoryMismatch,
    /// Warrant names another target.
    BranchMismatch,
    /// Warrant does not name the signed action's run.
    RunMismatch,
    /// Warrant and action do not name the same delegation.
    DelegationMismatch,
    /// Warrant, delegation, action, or supplied key identities differ.
    KeyMismatch,
    /// M5 accepts Land warrants only.
    ActionMismatch,
    /// The first byte-wise proposed path missing from warrant scope.
    Scope {
        /// First uncovered path in byte-wise order.
        path: Vec<u8>,
    },
    /// Warrant contains extra paths beyond the exact proposal.
    PathSetMismatch,
    /// Previous authoritative state differs.
    PreviousMismatch,
    /// Policy digest or epoch differs.
    PolicyMismatch,
    /// Proposal/result digest differs.
    ResultMismatch,
    /// The one-use key is not bound to this repository, warrant, and proposal.
    UseKeyMismatch,
    /// Warrant or one-use window is invalid.
    WindowInvalid,
    /// Evaluation time precedes not-before.
    NotYetValid,
    /// Evaluation time exceeds expiry.
    Expired,
    /// Delegation rejects the action or time.
    DelegationRejected(DelegationError),
    /// Warrant was consumed by a different payload.
    AlreadyUsed,
}

impl std::fmt::Display for WarrantEnforcementError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DeviceSignature(msg) => {
                write!(f, "warrant device signature verification failed: {msg}")
            }
            Self::ActionSignature(msg) => {
                write!(f, "agent action signature verification failed: {msg}")
            }
            Self::RepositoryMismatch => f.write_str("warrant repository mismatch"),
            Self::BranchMismatch => f.write_str("warrant branch or target mismatch"),
            Self::RunMismatch => f.write_str("warrant run mismatch"),
            Self::DelegationMismatch => f.write_str("warrant delegation mismatch"),
            Self::KeyMismatch => f.write_str("warrant key binding mismatch"),
            Self::ActionMismatch => f.write_str("warrant action is not Land"),
            Self::Scope { path } => write!(f, "proposed path is outside warrant scope: {path:?}"),
            Self::PathSetMismatch => f.write_str("warrant path set differs from the proposal"),
            Self::PreviousMismatch => f.write_str("warrant previous state mismatch"),
            Self::PolicyMismatch => f.write_str("warrant policy mismatch"),
            Self::ResultMismatch => f.write_str("warrant result mismatch"),
            Self::UseKeyMismatch => f.write_str("warrant one-use key mismatch"),
            Self::WindowInvalid => f.write_str("warrant validity window is invalid"),
            Self::NotYetValid => f.write_str("warrant is not yet valid"),
            Self::Expired => f.write_str("warrant has expired"),
            Self::DelegationRejected(err) => write!(f, "delegation rejected the action: {err}"),
            Self::AlreadyUsed => f.write_str("warrant was already used for a different payload"),
        }
    }
}

impl std::error::Error for WarrantEnforcementError {}

/// Successful pure decision. Exact retries carry the original durable receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarrantEnforcementResult {
    /// All bindings pass and the caller may proceed to integration/acceptance.
    Admitted,
    /// All bindings pass and the existing exact-retry receipt is returned.
    ExactRetry {
        /// Original durable receipt.
        receipt: Vec<u8>,
    },
}
