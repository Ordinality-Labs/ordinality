//! Recovery authorization for atomic `identity/v2` kind-8 transactions.
//!
//! This module is the identity verifier's sans-I/O authorization predicate.
//! It decides whether a decoded recovery transaction is authorized at one exact
//! replayed pre-state and composes that decision with
//! [`crate::recovery_claim::plan_redeem`]. It deliberately does not mutate
//! lineage state, delete stop edges or install replacement lineages; the
//! returned authorization and redemption plan must be applied atomically by the
//! caller. The split keeps authorization evidence exact and makes every refusal
//! non-mutating by construction.
//!
//! Cryptographic signature verification is also outside this crate. Every
//! [`VerifiedRecoverySignature`] must already have been checked against the
//! exact `ord/auth/1` signing input, the complete immutable transaction bytes,
//! the signer key and the detached endorsement role. This module then enforces
//! the authorization semantics that a signature alone cannot establish:
//!
//! * the transaction is the exact kind-8 apply payload named by the evidence;
//! * domain, identity log, journal ancestry, prior policy and policy epoch are
//!   the exact old pre-state values;
//! * the recovery-policy digest, credential owner and one-use counter are the
//!   exact consumed pre-state values;
//! * personal recovery uses the already pinned offline recovery credential and
//!   rotates atomically to a fresh credential with a separate new-credential
//!   proof of possession;
//! * managed recovery uses at least two distinct pre-state admin accounts whose
//!   pinned keys are active human keys with the recovery purpose for the
//!   complete acceptance interval;
//! * approvers are never the proposer, target or successor, never pending,
//!   suspended, expired, revoked, service or artifact keys, and never overlap a
//!   subject key by a composite component;
//! * a replacement device key and a replacement notice key each prove
//!   possession separately over the same transaction; and
//! * repeated presentation after the counter has been consumed is a refusal,
//!   never a second redemption.
//!
//! No target proof of possession is counted as independent authority. A
//! signature that is valid elsewhere, or over only a hash chosen by the client,
//! is not evidence here.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::approval_basis::AcceptanceWindow;
use crate::endorsement::Role;
use crate::epoch_zero_policy::components;
use crate::identity_v2::{IdentityKind, IdentityV2, Phase, PRINCIPAL_HUMAN};
use crate::lineage_stop::LineageStatus;
use crate::recovery_claim::{
    plan_redeem, ClaimEdge, ClaimError, InstalledState, LineageInfo, RedeemPlan,
};
use pqvcs_server_error::error::ErrorClass;
use pqvcs_server_foundation::rec_codec::Reader;
use pqvcs_server_foundation::wire::{ALG_COMPOSITE_INTERIM, ALG_COMPOSITE_RFC, ALG_STRICT};

/// Caller-supplied Key_ID derivation.
pub trait KeyIdDerivation {
    /// Derives the fixed-width Key_ID for a typed public key.
    fn key_id(&self, algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]>;
}

impl<F: Fn(&[u8], &[u8]) -> Option<[u8; 48]>> KeyIdDerivation for F {
    fn key_id(&self, algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
        self(algorithm, public)
    }
}

/// Owned projection of the recovery state at one replayed pre-state.
///
/// The projection is owned so callers can pass it across an authorization
/// boundary without borrowing the replay reducer. Use [`Self::as_installed`]
/// to obtain the exact borrowed view consumed by
/// [`crate::recovery_claim::plan_redeem`] and recovery authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayedRecoveryState {
    /// Next unconsumed recovery counter for the account.
    pub counter: u64,
    /// Recovery-relevant lineage facts in the projected account scope.
    pub lineages: BTreeMap<[u8; 16], LineageInfo>,
    /// Live directed stop edges in the projected account scope.
    pub stop_edges: BTreeMap<ClaimEdge, u64>,
    /// Every lineage identifier allocated in the replayed domain.
    pub used_lineages: BTreeSet<[u8; 16]>,
    /// Every Key_ID ever installed, including retired credentials.
    pub used_keys: BTreeSet<[u8; 48]>,
    /// Current rotated personal recovery credential, if replay has observed one.
    pub personal_credential: Option<Vec<u8>>,
    /// Current rotated notice key, if replay has observed one.
    pub notice_key: Option<Vec<u8>>,
}

impl ReplayedRecoveryState {
    /// Borrows this owned projection in the form required by recovery planning.
    pub fn as_installed(&self) -> InstalledState<'_> {
        InstalledState {
            counter: self.counter,
            lineages: &self.lineages,
            stop_edges: &self.stop_edges,
            used_lineages: &self.used_lineages,
            used_keys: &self.used_keys,
        }
    }
}

/// Largest recovery-admin roster evaluated by this predicate.
///
/// The roster is policy bytes, not client input. The explicit bound keeps a
/// malformed or hostile policy from turning authorization into unbounded work;
/// independent-account recovery is not meaningful at unbounded roster sizes.
pub const MAX_RECOVERY_ADMINS: usize = 64;

/// Identity purpose bit required on a managed recovery-approval key.
pub const PURPOSE_RECOVERY: u64 = 64;

/// Recovery mode pinned at the exact pre-state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecoveryMode {
    /// One offline personal recovery credential, consumed exactly once.
    Personal,
    /// A threshold of distinct independently enrolled admin accounts.
    Managed,
}

/// Exact detached-scope facts authenticated by a verified signature.
///
/// The journal ancestry and prior-policy digest are variable-width native
/// digests. The caller must copy them from the replayed pre-state, never from
/// the candidate transaction or from client-supplied convenience fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryScope {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Authority journal.
    pub journal: [u8; 16],
    /// Identity projection log.
    pub identity_log: [u8; 16],
    /// Exact old policy epoch.
    pub policy_epoch: u64,
    /// Exact prior journal-header digest at the authorization pre-state.
    pub parent: Vec<u8>,
    /// Exact digest of the prior signed policy payload.
    pub prior_policy: Vec<u8>,
}

/// One signature whose cryptographic verification has already succeeded.
///
/// The lifetime-bound `subject_payload` must be the complete immutable
/// `identity/v2` payload, not a digest or a client-selected subset. `scope`
/// must be the exact scope recovered from the verified signing input. This
/// type is evidence of verification; constructing it is not itself proof, in
/// the same way that a verified decision witness is represented in
/// `hard_authorization`.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedRecoverySignature<'a> {
    /// Detached endorsement role that was verified.
    pub role: Role,
    /// Fixed-width Key_ID of the signing key.
    pub signer: [u8; 48],
    /// Exact scope recovered from the verified signing input.
    pub scope: &'a RecoveryScope,
    /// Complete transaction bytes covered by the verified signature.
    pub subject_payload: &'a [u8],
}

/// Pinned personal recovery credential at the exact pre-state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryCredential {
    /// Typed public key bytes (`B(algorithm)||B(public)`).
    pub typed_pk: Vec<u8>,
}

/// One managed recovery admin pinned by the exact prior recovery policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedAdmin {
    /// Distinct admin account.
    pub account: [u8; 16],
    /// Typed public key bytes (`B(algorithm)||B(public)`) pinned for that account.
    pub typed_pk: Vec<u8>,
}

/// Replayed lifecycle facts for one exact current Key_ID.
///
/// Retired predecessor keys must not be present in this input, even when their
/// historical signatures remain verifiable. Presence means the key is the
/// current successor key of its replayed lineage at the exact pre-state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FactorState {
    /// Current Key_ID.
    pub key: [u8; 48],
    /// Account that owns the key.
    pub account: [u8; 16],
    /// Lifecycle state at the exact pre-state.
    pub status: LineageStatus,
    /// Signed principal kind.
    pub principal_kind: u64,
    /// Signed purpose bitset.
    pub purposes: u64,
    /// Exclusive end of the signed validity interval.
    pub not_after_ms: u64,
}

/// Involvement exclusions for independent recovery approval.
///
/// The caller derives these slices from the replayed pre-state and transaction:
/// proposer, target and successor accounts/keys, including typed successor keys
/// when those bytes are known. Composite overlap is checked on public-key
/// components, so two different composite keys sharing either half are not
/// independent factors.
#[derive(Debug, Clone, Copy)]
pub struct RecoveryExclusions<'a> {
    /// Involved accounts whose approval can never be independent.
    pub accounts: &'a [[u8; 16]],
    /// Involved Key_IDs whose approval can never be independent.
    pub keys: &'a [[u8; 48]],
    /// Typed keys used for composite-component overlap checks.
    pub typed_keys: &'a [Vec<u8>],
}

/// Exact recovery pre-state and policy facts.
#[derive(Debug, Clone)]
pub struct RecoveryPrestate<'a> {
    /// Exact authorization scope at the old state.
    pub scope: RecoveryScope,
    /// Digest pinned as the current recovery policy.
    pub recovery_policy: [u8; 48],
    /// Borrowed installed lineage/stop-edge state redeemed by the suffix. Its
    /// counter is the next unconsumed recovery counter. The caller must project
    /// this view for the same account scope as `credential_owner`; rows naming
    /// lineage state outside that exact view are incomplete rather than
    /// authorized.
    pub installed: InstalledState<'a>,
    /// Recovery mode.
    pub mode: RecoveryMode,
    /// Account that owns the recovery credential or admin recovery policy.
    pub credential_owner: [u8; 16],
    /// Personal offline credential. Required in personal mode and absent in
    /// managed mode.
    pub personal_credential: Option<&'a RecoveryCredential>,
    /// Current notice key pinned at this pre-state, when configured.
    pub notice_key: Option<&'a [u8]>,
    /// Managed threshold. It must be at least two in managed mode.
    pub managed_threshold: u64,
    /// Exact prior managed-admin roster.
    pub managed_admins: &'a [ManagedAdmin],
    /// Replayed key facts at the same pre-state.
    pub factor_states: &'a [FactorState],
    /// Explicit configured maximum number of detached signatures examined.
    pub max_signatures: usize,
}

/// Authorization input for one immutable transaction payload.
#[derive(Debug, Clone)]
pub struct RecoveryAuthorizationInput<'a> {
    /// Exact replayed pre-state.
    pub prestate: RecoveryPrestate<'a>,
    /// Decoded transaction.
    pub transaction: &'a IdentityV2,
    /// Complete canonical bytes from which the transaction was decoded.
    pub subject_payload: &'a [u8],
    /// Signatures already cryptographically verified over that exact payload.
    pub signatures: &'a [VerifiedRecoverySignature<'a>],
    /// Involvement exclusions.
    pub exclusions: RecoveryExclusions<'a>,
    /// Final acceptance interval used for key validity.
    pub acceptance: AcceptanceWindow,
}

/// Successful recovery authorization.
///
/// `next_counter` is checked arithmetic. The applier must persist it in the
/// same atomic transition as the recovery effects; presenting the same payload
/// again then fails because its embedded counter is the old consumed value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryAuthorization {
    /// Recovery mode that authorized the transition.
    pub mode: RecoveryMode,
    /// Counter consumed by this transaction.
    pub consumed_counter: u64,
    /// Counter that must be installed atomically.
    pub next_counter: u64,
    /// Exact atomic redemption plan validated for the same suffix and state.
    pub redemption_plan: RedeemPlan,
    /// Personal credential consumed, when in personal mode.
    pub consumed_credential: Option<[u8; 48]>,
    /// Fresh personal credential admitted, when in personal mode.
    pub next_credential: Option<[u8; 48]>,
    /// Distinct managed admin accounts counted toward threshold.
    pub counted_admins: Vec<[u8; 16]>,
    /// Replacement device key that proved possession, when present.
    pub replacement_key: Option<[u8; 48]>,
    /// Next notice key that proved possession, when present.
    pub next_notice_key: Option<[u8; 48]>,
    bound_subject: Vec<u8>,
    bound_owner: [u8; 16],
    bound_scope: RecoveryScope,
    acceptance: AcceptanceWindow,
    bound_prestate: ReplayedRecoveryState,
}

impl RecoveryAuthorization {
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn matches_replay(
        &self,
        subject: &[u8],
        owner: &[u8; 16],
        domain: [u8; 16],
        journal: [u8; 16],
        identity_log: [u8; 16],
        epoch: u64,
        parent: &[u8],
        prior_policy: &[u8],
        at_ms: u64,
        prestate: &ReplayedRecoveryState,
    ) -> bool {
        self.bound_subject == subject
            && self.bound_owner == *owner
            && self.bound_scope.domain == domain
            && self.bound_scope.journal == journal
            && self.bound_scope.identity_log == identity_log
            && self.bound_scope.policy_epoch == epoch
            && self.bound_scope.parent == parent
            && self.bound_scope.prior_policy == prior_policy
            && self.acceptance.lower_ms <= at_ms
            && at_ms <= self.acceptance.upper_ms
            && self.bound_prestate == *prestate
    }

    #[cfg(test)]
    pub(crate) fn test_replay_witness(
        subject: &[u8],
        owner: [u8; 16],
        scope: RecoveryScope,
        prestate: ReplayedRecoveryState,
    ) -> Self {
        Self {
            mode: RecoveryMode::Personal,
            consumed_counter: prestate.counter,
            next_counter: prestate.counter.saturating_add(1),
            redemption_plan: crate::recovery_claim::RedeemPlan {
                new_counter: prestate.counter.saturating_add(1),
                revoked_lineages: Vec::new(),
                restored_lineages: Vec::new(),
                edges_to_delete: Vec::new(),
                replacement_to_install: None,
            },
            consumed_credential: None,
            next_credential: None,
            counted_admins: Vec::new(),
            replacement_key: None,
            next_notice_key: None,
            bound_subject: subject.to_vec(),
            bound_owner: owner,
            bound_scope: scope,
            acceptance: AcceptanceWindow {
                lower_ms: 0,
                upper_ms: u64::MAX,
            },
            bound_prestate: prestate,
        }
    }
}

/// Why recovery authorization refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAuthorizationErrorKind {
    /// The payload is not a kind-8 atomic apply transition.
    NotRecovery,
    /// The decoded transaction lacks its required recovery suffix.
    MissingRecoverySuffix,
    /// The transaction or evidence names another domain, log, ancestry or policy.
    ScopeMismatch,
    /// The transaction epoch is not the exact old policy epoch.
    StaleEpoch,
    /// `currentRecoveryPolicy` is not the pinned pre-state recovery policy.
    RecoveryPolicyMismatch,
    /// `credentialOwner` is not the pinned credential/policy owner.
    CredentialOwnerMismatch,
    /// The final acceptance interval is inverted.
    InvalidWindow,
    /// The pinned recovery policy is internally unsatisfiable.
    InvalidPolicy,
    /// The pinned recovery credential or roster key is not usable typed-key bytes.
    MalformedTypedKey,
    /// The caller's pinned Key_ID derivation did not accept a typed key.
    KeyDerivationFailed,
    /// More detached signatures were offered than the configured maximum.
    TooManySignatures,
    /// The same signer offered the same role more than once.
    DuplicateSignature,
    /// A signature does not bind the exact transaction and old scope.
    SignatureScopeMismatch,
    /// A signature role cannot authorize the requested mode or proof.
    UnexpectedRole,
    /// The old personal recovery credential did not sign the transaction.
    MissingCurrentRecoveryApproval,
    /// The fresh personal recovery credential did not prove possession.
    MissingNewRecoveryPop,
    /// Personal mode did not rotate to a fresh independent recovery credential.
    NonFreshRecoveryCredential,
    /// Managed mode attempted to replace the threshold with one credential.
    ManagedRecoveryRotation,
    /// No pinned prior admin key matches an approval signer.
    UnknownAdminKey,
    /// A replayed key belongs to a different account than the pinned admin roster.
    KeyAccountMismatch,
    /// A signing key is absent, non-current, inactive or expired in the interval.
    KeyNotValid,
    /// A signing key is not a human principal.
    NonHumanPrincipal,
    /// The signer is the proposer, target or successor, or overlaps one.
    ExcludedApprover,
    /// Two pinned recovery factors overlap by key or component.
    OverlappingRecoveryFactor,
    /// Fewer distinct eligible admin accounts signed than the pinned threshold.
    InsufficientAdminApprovals,
    /// Exact prior lineage/stop-edge redemption state rejected the suffix.
    Redemption(ClaimError),
    /// The replacement device key did not prove possession.
    MissingReplacementPop,
    /// The next notice key did not prove possession.
    MissingNewNoticePop,
}

impl RecoveryAuthorizationErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotRecovery => "ERR_RECOVERY_NOT_RECOVERY",
            Self::MissingRecoverySuffix => "ERR_RECOVERY_MISSING_SUFFIX",
            Self::ScopeMismatch => "ERR_RECOVERY_SCOPE_MISMATCH",
            Self::StaleEpoch => "ERR_RECOVERY_STALE_EPOCH",
            Self::RecoveryPolicyMismatch => "ERR_RECOVERY_POLICY_MISMATCH",
            Self::CredentialOwnerMismatch => "ERR_RECOVERY_CREDENTIAL_OWNER_MISMATCH",
            Self::InvalidWindow => "ERR_RECOVERY_INVALID_WINDOW",
            Self::InvalidPolicy => "ERR_RECOVERY_INVALID_POLICY",
            Self::MalformedTypedKey => "ERR_RECOVERY_MALFORMED_TYPED_KEY",
            Self::KeyDerivationFailed => "ERR_RECOVERY_KEY_DERIVATION_FAILED",
            Self::TooManySignatures => "ERR_RECOVERY_TOO_MANY_SIGNATURES",
            Self::DuplicateSignature => "ERR_RECOVERY_DUPLICATE_SIGNATURE",
            Self::SignatureScopeMismatch => "ERR_RECOVERY_SIGNATURE_SCOPE_MISMATCH",
            Self::UnexpectedRole => "ERR_RECOVERY_UNEXPECTED_ROLE",
            Self::MissingCurrentRecoveryApproval => "ERR_RECOVERY_MISSING_CURRENT_POP",
            Self::MissingNewRecoveryPop => "ERR_RECOVERY_MISSING_NEW_POP",
            Self::NonFreshRecoveryCredential => "ERR_RECOVERY_NONFRESH_CREDENTIAL",
            Self::ManagedRecoveryRotation => "ERR_RECOVERY_MANAGED_ROTATION",
            Self::UnknownAdminKey => "ERR_RECOVERY_UNKNOWN_ADMIN_KEY",
            Self::KeyAccountMismatch => "ERR_RECOVERY_KEY_ACCOUNT_MISMATCH",
            Self::KeyNotValid => "ERR_RECOVERY_KEY_NOT_VALID",
            Self::NonHumanPrincipal => "ERR_RECOVERY_NON_HUMAN_PRINCIPAL",
            Self::ExcludedApprover => "ERR_RECOVERY_EXCLUDED_APPROVER",
            Self::OverlappingRecoveryFactor => "ERR_RECOVERY_OVERLAPPING_FACTOR",
            Self::InsufficientAdminApprovals => "ERR_RECOVERY_INSUFFICIENT_ADMINS",
            Self::Redemption(error) => error.code(),
            Self::MissingReplacementPop => "ERR_RECOVERY_MISSING_REPLACEMENT_POP",
            Self::MissingNewNoticePop => "ERR_RECOVERY_MISSING_NOTICE_POP",
        }
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        match self {
            Self::NotRecovery
            | Self::MissingRecoverySuffix
            | Self::InvalidWindow
            | Self::InvalidPolicy
            | Self::MalformedTypedKey
            | Self::KeyDerivationFailed => ErrorClass::InvalidInput,
            Self::TooManySignatures => ErrorClass::ResourceExhausted,
            Self::DuplicateSignature => ErrorClass::Conflict,
            _ => ErrorClass::Authorization,
        }
    }
}

/// Exact recovery-authorization refusal.
///
/// `position` is the zero-based signature, roster or key index relevant to the
/// refusal. It is zero for transaction-wide failures. The error text never
/// exposes account or key bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryAuthorizationError {
    kind: RecoveryAuthorizationErrorKind,
    position: usize,
}

impl RecoveryAuthorizationError {
    const fn new(kind: RecoveryAuthorizationErrorKind, position: usize) -> Self {
        Self { kind, position }
    }

    /// The refusal kind.
    pub const fn kind(self) -> RecoveryAuthorizationErrorKind {
        self.kind
    }

    /// The zero-based item index relevant to the refusal.
    pub const fn position(self) -> usize {
        self.position
    }

    /// Exact recovery-redemption planner failure, when that layer refused.
    pub const fn redemption_error(self) -> Option<ClaimError> {
        match self.kind {
            RecoveryAuthorizationErrorKind::Redemption(error) => Some(error),
            _ => None,
        }
    }

    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        self.kind.code()
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        self.kind.class()
    }
}

impl fmt::Display for RecoveryAuthorizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(error) = self.redemption_error() {
            write!(f, "{} at item {}: {error}", self.code(), self.position)
        } else {
            write!(f, "{} at item {}", self.code(), self.position)
        }
    }
}

impl std::error::Error for RecoveryAuthorizationError {}

type RecoveryResult<T> = Result<T, RecoveryAuthorizationError>;
type AdminRoster = BTreeMap<[u8; 16], (Vec<u8>, [u8; 48])>;
type PopKeys = (Option<[u8; 48]>, Option<[u8; 48]>);

fn error<T>(kind: RecoveryAuthorizationErrorKind, position: usize) -> RecoveryResult<T> {
    Err(RecoveryAuthorizationError::new(kind, position))
}

fn typed_parts(typed_pk: &[u8], position: usize) -> RecoveryResult<(&[u8], &[u8])> {
    let malformed = |_| {
        RecoveryAuthorizationError::new(RecoveryAuthorizationErrorKind::MalformedTypedKey, position)
    };
    let mut reader = Reader::new(typed_pk);
    let algorithm = reader.b().map_err(malformed)?;
    let public = reader.b().map_err(malformed)?;
    reader.finish().map_err(malformed)?;
    let valid = if algorithm.bytes == ALG_STRICT {
        public.bytes.len() == 2_592
    } else if algorithm.bytes == ALG_COMPOSITE_RFC || algorithm.bytes == ALG_COMPOSITE_INTERIM {
        public.bytes.len() == 2_689
    } else {
        false
    };
    if !valid {
        return error(RecoveryAuthorizationErrorKind::MalformedTypedKey, position);
    }
    Ok((algorithm.bytes, public.bytes))
}

fn key_id<K: KeyIdDerivation + ?Sized>(
    typed_pk: &[u8],
    keys: &K,
    position: usize,
) -> RecoveryResult<[u8; 48]> {
    let (algorithm, public) = typed_parts(typed_pk, position)?;
    keys.key_id(algorithm, public).ok_or_else(|| {
        RecoveryAuthorizationError::new(
            RecoveryAuthorizationErrorKind::KeyDerivationFailed,
            position,
        )
    })
}

fn key_components(typed_pk: &[u8], position: usize) -> RecoveryResult<Vec<Vec<u8>>> {
    typed_parts(typed_pk, position)?;
    components(typed_pk, position).map_err(|_| {
        RecoveryAuthorizationError::new(RecoveryAuthorizationErrorKind::MalformedTypedKey, position)
    })
}

fn overlap(left: &[u8], right: &[u8], position: usize) -> RecoveryResult<bool> {
    let left = key_components(left, position)?;
    let right = key_components(right, position)?;
    Ok(left.iter().any(|part| right.contains(part)))
}

fn excluded_by_typed_key(
    typed_pk: &[u8],
    exclusions: RecoveryExclusions<'_>,
    position: usize,
) -> RecoveryResult<bool> {
    for excluded in exclusions.typed_keys {
        if overlap(typed_pk, excluded, position)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn key_excluded(
    key: [u8; 48],
    typed_pk: &[u8],
    exclusions: RecoveryExclusions<'_>,
    position: usize,
) -> RecoveryResult<bool> {
    if exclusions.keys.contains(&key) {
        return Ok(true);
    }
    excluded_by_typed_key(typed_pk, exclusions, position)
}

fn scope_matches(signature: VerifiedRecoverySignature<'_>, expected: &RecoveryScope) -> bool {
    signature.scope.domain == expected.domain
        && signature.scope.journal == expected.journal
        && signature.scope.identity_log == expected.identity_log
        && signature.scope.policy_epoch == expected.policy_epoch
        && signature.scope.parent == expected.parent
        && signature.scope.prior_policy == expected.prior_policy
}

fn signature_roles_closed(role: Role) -> bool {
    matches!(
        role,
        Role::AdminApprove
            | Role::SubjectPop
            | Role::CurrentRecovery
            | Role::NewRecoveryPop
            | Role::NewNoticePop
    )
}

fn check_signatures<'a>(input: &RecoveryAuthorizationInput<'a>) -> RecoveryResult<()> {
    if input.prestate.max_signatures == 0 || input.signatures.len() > input.prestate.max_signatures
    {
        return error(RecoveryAuthorizationErrorKind::TooManySignatures, 0);
    }
    let mut seen = BTreeSet::new();
    for (index, signature) in input.signatures.iter().copied().enumerate() {
        if !signature_roles_closed(signature.role) {
            return error(RecoveryAuthorizationErrorKind::UnexpectedRole, index);
        }
        if !seen.insert((signature.role, signature.signer)) {
            return error(RecoveryAuthorizationErrorKind::DuplicateSignature, index);
        }
        if signature.subject_payload != input.subject_payload
            || !scope_matches(signature, &input.prestate.scope)
        {
            return error(
                RecoveryAuthorizationErrorKind::SignatureScopeMismatch,
                index,
            );
        }
    }
    Ok(())
}

fn has_signature(
    signatures: &[VerifiedRecoverySignature<'_>],
    role: Role,
    signer: [u8; 48],
) -> bool {
    signatures
        .iter()
        .any(|signature| signature.role == role && signature.signer == signer)
}

fn excluded(
    account: [u8; 16],
    key: [u8; 48],
    typed_pk: &[u8],
    exclusions: RecoveryExclusions<'_>,
    position: usize,
) -> RecoveryResult<bool> {
    if exclusions.accounts.contains(&account) || exclusions.keys.contains(&key) {
        return Ok(true);
    }
    excluded_by_typed_key(typed_pk, exclusions, position)
}

fn replacement_key_id<K: KeyIdDerivation + ?Sized>(
    transaction: &IdentityV2,
    keys: &K,
) -> RecoveryResult<Option<[u8; 48]>> {
    let Some(suffix) = transaction.recovery.as_ref() else {
        return error(RecoveryAuthorizationErrorKind::MissingRecoverySuffix, 0);
    };
    suffix
        .replacement
        .as_ref()
        .map(|replacement| key_id(&replacement.typed_pk, keys, 0))
        .transpose()
}

fn exact_target_or_successor_key<K: KeyIdDerivation + ?Sized>(
    transaction: &IdentityV2,
    key: [u8; 48],
    keys: &K,
) -> RecoveryResult<bool> {
    let Some(suffix) = transaction.recovery.as_ref() else {
        return error(RecoveryAuthorizationErrorKind::MissingRecoverySuffix, 0);
    };
    Ok(transaction.target_key_id == key
        || suffix.rows.iter().any(|row| row.current_key == key)
        || replacement_key_id(transaction, keys)? == Some(key))
}

fn validate_personal<K: KeyIdDerivation + ?Sized>(
    input: &RecoveryAuthorizationInput<'_>,
    keys: &K,
) -> RecoveryResult<([u8; 48], [u8; 48])> {
    let prestate = &input.prestate;
    let Some(credential) = prestate.personal_credential else {
        return error(RecoveryAuthorizationErrorKind::InvalidPolicy, 0);
    };
    if !prestate.managed_admins.is_empty() || prestate.managed_threshold != 0 {
        return error(RecoveryAuthorizationErrorKind::InvalidPolicy, 0);
    }
    let old_key = key_id(&credential.typed_pk, keys, 0)?;
    if key_excluded(old_key, &credential.typed_pk, input.exclusions, 0)?
        || exact_target_or_successor_key(input.transaction, old_key, keys)?
    {
        return error(RecoveryAuthorizationErrorKind::ExcludedApprover, 0);
    }
    if !has_signature(input.signatures, Role::CurrentRecovery, old_key) {
        return error(
            RecoveryAuthorizationErrorKind::MissingCurrentRecoveryApproval,
            0,
        );
    }
    if input.transaction.recovery_new_pk.is_empty() {
        return error(
            RecoveryAuthorizationErrorKind::NonFreshRecoveryCredential,
            0,
        );
    }
    let new_key = key_id(&input.transaction.recovery_new_pk, keys, 0)?;
    if new_key == old_key
        || overlap(&credential.typed_pk, &input.transaction.recovery_new_pk, 0)?
        || key_excluded(
            new_key,
            &input.transaction.recovery_new_pk,
            input.exclusions,
            0,
        )?
        || exact_target_or_successor_key(input.transaction, new_key, keys)?
    {
        return error(
            RecoveryAuthorizationErrorKind::NonFreshRecoveryCredential,
            0,
        );
    }
    if !has_signature(input.signatures, Role::NewRecoveryPop, new_key) {
        return error(RecoveryAuthorizationErrorKind::MissingNewRecoveryPop, 0);
    }
    for (index, signature) in input.signatures.iter().enumerate() {
        if signature.role == Role::AdminApprove {
            return error(RecoveryAuthorizationErrorKind::UnexpectedRole, index);
        }
    }
    Ok((old_key, new_key))
}

fn derived_admin_roster<K: KeyIdDerivation + ?Sized>(
    input: &RecoveryAuthorizationInput<'_>,
    keys: &K,
) -> RecoveryResult<AdminRoster> {
    let admins = input.prestate.managed_admins;
    if admins.is_empty() || admins.len() > MAX_RECOVERY_ADMINS {
        return error(RecoveryAuthorizationErrorKind::InvalidPolicy, 0);
    }
    let mut roster = BTreeMap::new();
    for (index, admin) in admins.iter().enumerate() {
        let key = key_id(&admin.typed_pk, keys, index)?;
        if roster
            .insert(admin.account, (admin.typed_pk.clone(), key))
            .is_some()
        {
            return error(RecoveryAuthorizationErrorKind::InvalidPolicy, index);
        }
    }
    let threshold = input.prestate.managed_threshold;
    let roster_len = u64::try_from(roster.len()).unwrap_or(u64::MAX);
    if threshold < 2 || threshold > roster_len {
        return error(RecoveryAuthorizationErrorKind::InvalidPolicy, 0);
    }
    for (index, (left_account, (left_typed, left_key))) in roster.iter().enumerate() {
        for (right_account, (right_typed, right_key)) in roster.iter().skip(index.saturating_add(1))
        {
            if left_key == right_key || overlap(left_typed, right_typed, index)? {
                let _ = (left_account, right_account);
                return error(
                    RecoveryAuthorizationErrorKind::OverlappingRecoveryFactor,
                    index,
                );
            }
        }
    }
    Ok(roster)
}

fn validate_factor(
    input: &RecoveryAuthorizationInput<'_>,
    account: [u8; 16],
    key: [u8; 48],
    signature_index: usize,
) -> RecoveryResult<()> {
    let Some(factor) = input
        .prestate
        .factor_states
        .iter()
        .find(|factor| factor.key == key)
    else {
        return error(RecoveryAuthorizationErrorKind::KeyNotValid, signature_index);
    };
    if factor.account != account {
        return error(
            RecoveryAuthorizationErrorKind::KeyAccountMismatch,
            signature_index,
        );
    }
    if factor.status != LineageStatus::Active || factor.not_after_ms <= input.acceptance.upper_ms {
        return error(RecoveryAuthorizationErrorKind::KeyNotValid, signature_index);
    }
    if factor.principal_kind != PRINCIPAL_HUMAN {
        return error(
            RecoveryAuthorizationErrorKind::NonHumanPrincipal,
            signature_index,
        );
    }
    if factor.purposes & PURPOSE_RECOVERY != PURPOSE_RECOVERY {
        return error(RecoveryAuthorizationErrorKind::KeyNotValid, signature_index);
    }
    Ok(())
}

fn validate_managed<K: KeyIdDerivation + ?Sized>(
    input: &RecoveryAuthorizationInput<'_>,
    keys: &K,
) -> RecoveryResult<Vec<[u8; 16]>> {
    if input.prestate.personal_credential.is_some() {
        return error(RecoveryAuthorizationErrorKind::InvalidPolicy, 0);
    }
    if !input.transaction.recovery_new_pk.is_empty() {
        return error(RecoveryAuthorizationErrorKind::ManagedRecoveryRotation, 0);
    }
    let roster = derived_admin_roster(input, keys)?;
    let mut counted = BTreeSet::new();
    for (index, signature) in input.signatures.iter().copied().enumerate() {
        match signature.role {
            Role::AdminApprove => {}
            Role::CurrentRecovery | Role::NewRecoveryPop => {
                return error(RecoveryAuthorizationErrorKind::UnexpectedRole, index);
            }
            Role::SubjectPop | Role::NewNoticePop => continue,
            _ => return error(RecoveryAuthorizationErrorKind::UnexpectedRole, index),
        }
        let Some((account, (typed_pk, pinned_key))) = roster
            .iter()
            .find(|(_, (_, key))| *key == signature.signer)
            .map(|(account, (typed, key))| (*account, (typed, *key)))
        else {
            return error(RecoveryAuthorizationErrorKind::UnknownAdminKey, index);
        };
        if account == input.transaction.account
            || input.transaction.header.key_ids.contains(&pinned_key)
            || exact_target_or_successor_key(input.transaction, pinned_key, keys)?
            || excluded(account, pinned_key, typed_pk, input.exclusions, index)?
        {
            return error(RecoveryAuthorizationErrorKind::ExcludedApprover, index);
        }
        validate_factor(input, account, pinned_key, index)?;
        counted.insert(account);
    }
    let count = u64::try_from(counted.len()).unwrap_or(u64::MAX);
    if count < input.prestate.managed_threshold {
        return error(
            RecoveryAuthorizationErrorKind::InsufficientAdminApprovals,
            0,
        );
    }
    Ok(counted.into_iter().collect())
}

fn validate_replacement_and_notice<K: KeyIdDerivation + ?Sized>(
    input: &RecoveryAuthorizationInput<'_>,
    keys: &K,
) -> RecoveryResult<PopKeys> {
    let suffix = input.transaction.recovery.as_ref().ok_or_else(|| {
        RecoveryAuthorizationError::new(RecoveryAuthorizationErrorKind::MissingRecoverySuffix, 0)
    })?;
    let replacement_key = if let Some(replacement) = suffix.replacement.as_ref() {
        let key = key_id(&replacement.typed_pk, keys, 0)?;
        if input.prestate.installed.used_keys.contains(&key) {
            return error(
                RecoveryAuthorizationErrorKind::NonFreshRecoveryCredential,
                0,
            );
        }
        if replacement.not_before_ms > input.acceptance.lower_ms
            || input.acceptance.upper_ms >= replacement.not_after_ms
        {
            return error(RecoveryAuthorizationErrorKind::KeyNotValid, 0);
        }
        if !has_signature(input.signatures, Role::SubjectPop, key) {
            return error(RecoveryAuthorizationErrorKind::MissingReplacementPop, 0);
        }
        Some(key)
    } else {
        None
    };
    let next_notice_key = if suffix.next_notice_pk.is_empty() {
        None
    } else {
        let key = key_id(&suffix.next_notice_pk, keys, 0)?;
        if !has_signature(input.signatures, Role::NewNoticePop, key) {
            return error(RecoveryAuthorizationErrorKind::MissingNewNoticePop, 0);
        }
        Some(key)
    };
    Ok((replacement_key, next_notice_key))
}

/// Authorizes one decoded kind-8 transaction at the exact old pre-state.
///
/// This predicate is deterministic and non-mutating. The caller remains
/// responsible for replaying the journal, cryptographically verifying every
/// supplied signature before constructing witnesses, and atomically installing
/// [`RecoveryAuthorization::redemption_plan`] and its rotated recovery
/// credential state.
pub fn authorize_recovery<K: KeyIdDerivation + ?Sized>(
    input: RecoveryAuthorizationInput<'_>,
    keys: &K,
) -> RecoveryResult<RecoveryAuthorization> {
    if input.acceptance.lower_ms > input.acceptance.upper_ms {
        return error(RecoveryAuthorizationErrorKind::InvalidWindow, 0);
    }
    let transaction = input.transaction;
    if transaction.kind != IdentityKind::Recover || transaction.phase != Phase::Apply {
        return error(RecoveryAuthorizationErrorKind::NotRecovery, 0);
    }
    let suffix = transaction.recovery.as_ref().ok_or_else(|| {
        RecoveryAuthorizationError::new(RecoveryAuthorizationErrorKind::MissingRecoverySuffix, 0)
    })?;
    let scope = &input.prestate.scope;
    if transaction.domain != scope.domain || transaction.identity_log != scope.identity_log {
        return error(RecoveryAuthorizationErrorKind::ScopeMismatch, 0);
    }
    if transaction.epoch != scope.policy_epoch {
        return error(RecoveryAuthorizationErrorKind::StaleEpoch, 0);
    }
    if suffix.current_recovery_policy != input.prestate.recovery_policy {
        return error(RecoveryAuthorizationErrorKind::RecoveryPolicyMismatch, 0);
    }
    if suffix.credential_owner != input.prestate.credential_owner {
        return error(RecoveryAuthorizationErrorKind::CredentialOwnerMismatch, 0);
    }
    check_signatures(&input)?;
    let redemption_plan = plan_redeem(&input.prestate.installed, suffix).map_err(|error| {
        RecoveryAuthorizationError::new(RecoveryAuthorizationErrorKind::Redemption(error), 0)
    })?;
    let (consumed_credential, next_credential, counted_admins) = match input.prestate.mode {
        RecoveryMode::Personal => {
            let (old_key, new_key) = validate_personal(&input, keys)?;
            (Some(old_key), Some(new_key), Vec::new())
        }
        RecoveryMode::Managed => (None, None, validate_managed(&input, keys)?),
    };
    let (replacement_key, next_notice_key) = validate_replacement_and_notice(&input, keys)?;
    let next_counter = redemption_plan.new_counter;
    Ok(RecoveryAuthorization {
        mode: input.prestate.mode,
        consumed_counter: input.prestate.installed.counter,
        next_counter,
        redemption_plan,
        consumed_credential,
        next_credential,
        counted_admins,
        replacement_key,
        next_notice_key,
        bound_subject: input.subject_payload.to_vec(),
        bound_owner: input.prestate.credential_owner,
        bound_scope: input.prestate.scope.clone(),
        acceptance: input.acceptance,
        bound_prestate: ReplayedRecoveryState {
            counter: input.prestate.installed.counter,
            lineages: input.prestate.installed.lineages.clone(),
            stop_edges: input.prestate.installed.stop_edges.clone(),
            used_lineages: input.prestate.installed.used_lineages.clone(),
            used_keys: input.prestate.installed.used_keys.clone(),
            personal_credential: input
                .prestate
                .personal_credential
                .map(|credential| credential.typed_pk.clone()),
            notice_key: input.prestate.notice_key.map(ToOwned::to_owned),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN: [u8; 16] = [0xd0; 16];
    const JOURNAL: [u8; 16] = [0x10; 16];
    const ACCOUNT: [u8; 16] = [0xac; 16];

    #[test]
    fn recovery_scope_replay_binding_is_exact() {
        let identity_log = [0x33; 16];
        let scope = RecoveryScope {
            domain: DOMAIN,
            journal: JOURNAL,
            identity_log,
            policy_epoch: 7,
            parent: b"parent".to_vec(),
            prior_policy: b"policy".to_vec(),
        };
        let prestate = ReplayedRecoveryState {
            counter: 4,
            lineages: BTreeMap::new(),
            stop_edges: BTreeMap::new(),
            used_lineages: BTreeSet::new(),
            used_keys: BTreeSet::new(),
            personal_credential: None,
            notice_key: None,
        };
        let authorization = RecoveryAuthorization::test_replay_witness(
            b"subject",
            ACCOUNT,
            scope.clone(),
            prestate.clone(),
        );
        assert!(authorization.matches_replay(
            b"subject",
            &ACCOUNT,
            DOMAIN,
            JOURNAL,
            identity_log,
            7,
            &scope.parent,
            &scope.prior_policy,
            50,
            &prestate,
        ));
        assert!(!authorization.matches_replay(
            b"mutated",
            &ACCOUNT,
            DOMAIN,
            JOURNAL,
            identity_log,
            7,
            &scope.parent,
            &scope.prior_policy,
            50,
            &prestate,
        ));
    }
}
