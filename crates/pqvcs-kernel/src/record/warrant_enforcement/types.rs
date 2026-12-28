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
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WarrantEnforcementError {
    /// Invalid device signature or profile.
    #[error("warrant device signature verification failed: {0}")]
    DeviceSignature(String),
    /// Invalid agent action signature or profile.
    #[error("agent action signature verification failed: {0}")]
    ActionSignature(String),
    /// Warrant belongs to another repository.
    #[error("warrant repository mismatch")]
    RepositoryMismatch,
    /// Warrant names another target.
    #[error("warrant branch or target mismatch")]
    BranchMismatch,
    /// Warrant does not name the signed action's run.
    #[error("warrant run mismatch")]
    RunMismatch,
    /// Warrant and action do not name the same delegation.
    #[error("warrant delegation mismatch")]
    DelegationMismatch,
    /// Warrant, delegation, action, or supplied key identities differ.
    #[error("warrant key binding mismatch")]
    KeyMismatch,
    /// M5 accepts Land warrants only.
    #[error("warrant action is not Land")]
    ActionMismatch,
    /// The first byte-wise proposed path missing from warrant scope.
    #[error("proposed path is outside warrant scope: {path:?}")]
    Scope {
        /// First uncovered path in byte-wise order.
        path: Vec<u8>,
    },
    /// Warrant contains extra paths beyond the exact proposal.
    #[error("warrant path set differs from the proposal")]
    PathSetMismatch,
    /// Previous authoritative state differs.
    #[error("warrant previous state mismatch")]
    PreviousMismatch,
    /// Policy digest or epoch differs.
    #[error("warrant policy mismatch")]
    PolicyMismatch,
    /// Proposal/result digest differs.
    #[error("warrant result mismatch")]
    ResultMismatch,
    /// The one-use key is not bound to this repository, warrant, and proposal.
    #[error("warrant one-use key mismatch")]
    UseKeyMismatch,
    /// Warrant or one-use window is invalid.
    #[error("warrant validity window is invalid")]
    WindowInvalid,
    /// Evaluation time precedes not-before.
    #[error("warrant is not yet valid")]
    NotYetValid,
    /// Evaluation time exceeds expiry.
    #[error("warrant has expired")]
    Expired,
    /// Delegation rejects the action or time.
    #[error("delegation rejected the action: {0}")]
    DelegationRejected(DelegationError),
    /// Warrant was consumed by a different payload.
    #[error("warrant was already used for a different payload")]
    AlreadyUsed,
}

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
