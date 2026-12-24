//! Conflict retention, remote sidecar presentation and merge-resolution authorization.
//!
//! A conflicted remote merge produces one or more structured
//! `merge-conflict/v1` objects. Those exact bytes are the authoritative input
//! to every later resolution. This module therefore retains each conflict as a
//! canonical object, its exact encoding and its recomputed fingerprint before
//! any user-interface presentation is considered.
//!
//! A remote merge conflict is never substituted with a local M2
//! `conflict/v1` object. M2 conflicts require an origin, and the format
//! currently represents only undo-run conflicts; even a single-path,
//! single-base remote merge therefore remains a structured remote sidecar.
//! Presentation classification never discards the authoritative remote bytes.
//!
//! Resolution authorization is deliberately sans-I/O. The caller supplies the
//! exact policy preimage and resolver facts projected at the pre-state. This
//! module recomputes the conflict fingerprint, compares the whole pre-state
//! shape (context, actual main, source, sorted maximal bases, policy and
//! conflict terms), rejects cross-path or differently chosen results, checks
//! the signed-header component list against the replayed signer facts, and
//! evaluates the exact conflicted path against scoped k=1 land grants. The
//! signer must be an eligible human key or an agent key covered by an exact
//! scoped Land delegation from such a key. Signature verification, DAG/tree
//! loading and journal mutation remain outside this pure boundary. The output
//! is evidence that may be referenced by a later successful merge; it never
//! moves main by itself.

use std::error::Error;
use std::fmt;

use crate::merge_resolution::{
    HashAlgorithm as ResolutionHashAlgorithm, MergeMode, MergeResolution,
    ObjectId as ResolutionObjectId,
};
use pqvcs_server_error::error::{DomainError, ErrorClass, RefusalReason};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{Ctx, HashAlg, TypedId};
use pqvcs_server_identity::delegation_v2::{ActionType as DelegationActionType, MAX_WINDOW_MS};
use pqvcs_server_identity::identity_replay::PURPOSE_LAND;
use pqvcs_server_identity::identity_v2::PRINCIPAL_HUMAN;
use pqvcs_server_identity::run_delegation_guard::{path_pattern_matches, valid_guard_path};
use pqvcs_server_ops::merge::{MergeConflictSet, PathMergeConflict};
use pqvcs_server_ops::merge_conflict::{
    ConflictMode, ConflictSide, ConflictTerm, MergeConflict, MergeConflictHash,
};
use pqvcs_wire::policy::{Policy, Rule};

/// Why conflict projection or resolution authorization failed closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConflictResolutionErrorKind {
    /// Input was structurally inconsistent before authority evaluation.
    MalformedInput,
    /// A canonical conflict object could not be encoded or fingerprinted.
    ConflictNotCanonical,
    /// The canonical API conflict list repeated an object.
    DuplicateConflict,
    /// Classification was requested for an empty conflict list.
    NoConflicts,
    /// The merge path cannot be represented by the approved v1 wire grammar.
    UnsupportedPath,
    /// The resolution does not name the recomputed remote-conflict fingerprint.
    StaleConflict,
    /// The resolution context, path, merge terms or heads do not match the exact pre-state.
    StalePrestate,
    /// The sorted maximal base set changed after the conflict was issued.
    StaleBase,
    /// The resolution path is not the path inside the retained conflict.
    CrossPathResolution,
    /// The resolution mode or object digest is not the recomputed chosen result.
    ChosenResultMismatch,
    /// The signed-header components do not match the replayed resolver key facts.
    SignerMismatch,
    /// The resolver key is inactive or does not cover the acceptance interval.
    ResolverKeyNotValid,
    /// The resolver key lacks the land purpose bit.
    ResolverPurposeMissing,
    /// The resolver is not an eligible human or scoped agent.
    ResolverPrincipalIneligible,
    /// A scoped-agent delegation is inactive, outside its validity window,
    /// bound to another context, or lacks the Land action.
    ResolverDelegationInvalid,
    /// A scoped-agent delegation does not cover the conflicted path.
    ResolverDelegationScope,
    /// The signed-header profile is inactive at the target log.
    InactiveProfile,
    /// The supplied policy preimage is for another domain, repository or epoch.
    PolicyScopeMismatch,
    /// The signed policy contains an invalid grant effect.
    InvalidPolicy,
    /// No scoped grant allows the resolver account to resolve the conflicted path.
    PolicyDefaultDeny,
    /// A scoped hard-deny grant refuses the conflicted path.
    PolicyHardDeny,
}

impl ConflictResolutionErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MalformedInput => "ERR_CONFLICT_RESOLUTION_MALFORMED",
            Self::ConflictNotCanonical => "ERR_CONFLICT_NOT_CANONICAL",
            Self::DuplicateConflict => "ERR_CONFLICT_DUPLICATE",
            Self::NoConflicts => "ERR_CONFLICT_NONE",
            Self::UnsupportedPath => "ERR_CONFLICT_UNSUPPORTED_PATH",
            Self::StaleConflict => "ERR_CONFLICT_STALE_FINGERPRINT",
            Self::StalePrestate => "ERR_CONFLICT_STALE_PRESTATE",
            Self::StaleBase => "ERR_CONFLICT_STALE_BASE",
            Self::CrossPathResolution => "ERR_CONFLICT_CROSS_PATH",
            Self::ChosenResultMismatch => "ERR_CONFLICT_RESULT_MISMATCH",
            Self::SignerMismatch => "ERR_CONFLICT_SIGNER_MISMATCH",
            Self::ResolverKeyNotValid => "ERR_CONFLICT_RESOLVER_KEY_INVALID",
            Self::ResolverPurposeMissing => "ERR_CONFLICT_RESOLVER_PURPOSE",
            Self::ResolverPrincipalIneligible => "ERR_CONFLICT_RESOLVER_PRINCIPAL",
            Self::ResolverDelegationInvalid => "ERR_CONFLICT_DELEGATION_INVALID",
            Self::ResolverDelegationScope => "ERR_CONFLICT_DELEGATION_SCOPE",
            Self::InactiveProfile => "ERR_CONFLICT_PROFILE_INACTIVE",
            Self::PolicyScopeMismatch => "ERR_CONFLICT_POLICY_SCOPE",
            Self::InvalidPolicy => "ERR_CONFLICT_INVALID_POLICY",
            Self::PolicyDefaultDeny => "ERR_CONFLICT_DEFAULT_DENY",
            Self::PolicyHardDeny => "ERR_CONFLICT_HARD_DENY",
        }
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        match self {
            Self::MalformedInput
            | Self::ConflictNotCanonical
            | Self::DuplicateConflict
            | Self::NoConflicts
            | Self::UnsupportedPath
            | Self::ChosenResultMismatch => ErrorClass::InvalidInput,
            Self::StaleConflict
            | Self::StalePrestate
            | Self::StaleBase
            | Self::CrossPathResolution
            | Self::SignerMismatch
            | Self::PolicyScopeMismatch => ErrorClass::Conflict,
            Self::ResolverKeyNotValid
            | Self::ResolverPurposeMissing
            | Self::ResolverPrincipalIneligible
            | Self::ResolverDelegationInvalid
            | Self::ResolverDelegationScope => ErrorClass::Authorization,
            Self::InactiveProfile
            | Self::InvalidPolicy
            | Self::PolicyDefaultDeny
            | Self::PolicyHardDeny => ErrorClass::Policy,
        }
    }
}

/// A deterministic conflict-resolution refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConflictResolutionError {
    kind: ConflictResolutionErrorKind,
    position: usize,
}

impl ConflictResolutionError {
    #[doc(hidden)]
    pub const fn new(kind: ConflictResolutionErrorKind, position: usize) -> Self {
        Self { kind, position }
    }

    /// Machine-readable failure kind.
    pub const fn kind(self) -> ConflictResolutionErrorKind {
        self.kind
    }

    /// Conflict-list or evidence position associated with the failure.
    pub const fn position(self) -> usize {
        self.position
    }

    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for ConflictResolutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at position {}", self.kind.code(), self.position)
    }
}

impl Error for ConflictResolutionError {}

impl From<ConflictResolutionError> for DomainError {
    fn from(error: ConflictResolutionError) -> Self {
        if matches!(
            error.kind,
            ConflictResolutionErrorKind::StaleConflict
                | ConflictResolutionErrorKind::StalePrestate
                | ConflictResolutionErrorKind::StaleBase
        ) {
            return Self::Conflict(pqvcs_server_error::error::ConflictKind::StaleMergeResolution);
        }
        let reason = match error.kind.class() {
            ErrorClass::Authorization => RefusalReason::MissingV2Grant,
            ErrorClass::Policy => RefusalReason::CapabilityUnavailable,
            _ => RefusalReason::MalformedInput,
        };
        DomainError::refused(reason)
    }
}

fn fail<T>(
    kind: ConflictResolutionErrorKind,
    position: usize,
) -> Result<T, ConflictResolutionError> {
    Err(ConflictResolutionError::new(kind, position))
}

fn resolution_algorithm(algorithm: HashAlg) -> ResolutionHashAlgorithm {
    match algorithm {
        HashAlg::Sha384 => ResolutionHashAlgorithm::Sha384,
        HashAlg::Sha512 => ResolutionHashAlgorithm::Sha512,
    }
}

#[doc(hidden)]
pub fn resolution_id(id: &TypedId) -> ResolutionObjectId {
    ResolutionObjectId {
        algorithm: resolution_algorithm(id.alg),
        digest: id.digest.clone(),
    }
}

fn ids_equal(left: &ResolutionObjectId, right: &TypedId) -> bool {
    left.algorithm == resolution_algorithm(right.alg) && left.digest == right.digest
}

fn resolution_ctx(ctx: &Ctx) -> Result<crate::merge_resolution::Ctx, ConflictResolutionError> {
    let Some(repo) = ctx.repo else {
        return fail(ConflictResolutionErrorKind::MalformedInput, 0);
    };
    Ok(crate::merge_resolution::Ctx {
        domain: ctx.domain,
        journal: ctx.journal,
        repo,
        target_log: ctx.target_log,
        policy_epoch: ctx.policy_epoch,
    })
}

/// One retained remote structured conflict.
///
/// The three parts are constructed together and cannot be substituted
/// independently: `encoding` is the canonical encoding of `conflict`, and
/// `fingerprint` is recomputed over exactly those bytes with the pinned native
/// hash. Accessors are read-only so a caller cannot retain one conflict while
/// presenting the fingerprint of another.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct RetainedConflict {
    conflict: MergeConflict,
    encoding: Vec<u8>,
    fingerprint: TypedId,
}

impl RetainedConflict {
    /// Structured conflict object.
    #[doc(hidden)]
    pub const fn conflict(&self) -> &MergeConflict {
        &self.conflict
    }

    /// Exact canonical conflict bytes for transmission or sidecar retention.
    #[doc(hidden)]
    pub fn encoding(&self) -> &[u8] {
        &self.encoding
    }

    /// Recomputed fingerprint a resolution must sign.
    #[doc(hidden)]
    pub const fn fingerprint(&self) -> &TypedId {
        &self.fingerprint
    }
}

/// Retains one structured remote conflict without projecting or moving main.
#[doc(hidden)]
pub fn retain_conflict<H: MergeConflictHash + ?Sized>(
    conflict: MergeConflict,
    algorithm: HashAlg,
    hash: &H,
) -> Result<RetainedConflict, ConflictResolutionError> {
    if !pqvcs_server_ops::path::valid_exact_path(&conflict.path) {
        return fail(ConflictResolutionErrorKind::ConflictNotCanonical, 0);
    }
    if !pqvcs_server_ops::path::valid_wire_path(&conflict.path) {
        return fail(ConflictResolutionErrorKind::UnsupportedPath, 0);
    }
    let encoding = conflict.encode().map_err(|_| {
        ConflictResolutionError::new(ConflictResolutionErrorKind::ConflictNotCanonical, 0)
    })?;
    let fingerprint = conflict.fingerprint(algorithm, hash).map_err(|_| {
        ConflictResolutionError::new(ConflictResolutionErrorKind::ConflictNotCanonical, 0)
    })?;
    if fingerprint.digest.len() != algorithm.width() {
        return fail(ConflictResolutionErrorKind::MalformedInput, 0);
    }
    Ok(RetainedConflict {
        conflict,
        encoding,
        fingerprint,
    })
}

/// Retains a canonical API result list in strict encoded-byte order.
///
/// Duplicate conflict objects are refused because a duplicate cannot add
/// authority and would make positional resolution evidence ambiguous.
#[doc(hidden)]
pub fn retain_conflicts<H: MergeConflictHash + ?Sized>(
    conflicts: Vec<MergeConflict>,
    algorithm: HashAlg,
    hash: &H,
) -> Result<Vec<RetainedConflict>, ConflictResolutionError> {
    let mut retained = Vec::with_capacity(conflicts.len());
    for conflict in conflicts {
        retained.push(retain_conflict(conflict, algorithm, hash)?);
    }
    retained.sort_by(|left, right| left.encoding.cmp(&right.encoding));
    let duplicate = retained
        .iter()
        .zip(retained.iter().skip(1))
        .position(|(left, right)| left.encoding == right.encoding);
    if let Some(position) = duplicate {
        return fail(ConflictResolutionErrorKind::DuplicateConflict, position);
    }
    Ok(retained)
}

/// Repository and merge identity needed to bind path conflicts into records.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct RemoteConflictShape {
    /// Repository-scoped record context.
    pub ctx: Ctx,
    /// Actual main before the merge.
    pub main: TypedId,
    /// Source merged into main.
    pub source: TypedId,
    /// Sorted unique maximal base IDs recomputed independently.
    pub bases: Vec<TypedId>,
    /// Exact signed policy object under which the merge ran.
    pub policy: TypedId,
}

/// Builds the complete structured remote records for a merge conflict set.
///
/// This helper performs no journal mutation. It merely preserves the merge
/// engine's exact per-path terms in the versioned wire object used as
/// resolution evidence.
#[doc(hidden)]
pub fn remote_conflicts_from_merge(
    conflicts: &MergeConflictSet,
    shape: &RemoteConflictShape,
) -> Vec<MergeConflict> {
    conflicts
        .conflicts()
        .iter()
        .map(|path_conflict: &PathMergeConflict| MergeConflict {
            ctx: shape.ctx.clone(),
            main: shape.main.clone(),
            source: shape.source.clone(),
            bases: shape.bases.clone(),
            path: path_conflict.path.clone(),
            terms: path_conflict.terms.clone(),
            policy: shape.policy.clone(),
        })
        .collect()
}

/// Builds and retains the complete structured remote sidecar for a conflicted merge.
///
/// Every path conflict is represented in its versioned remote form and the
/// canonical result list is retained in exact encoded-byte order.
#[doc(hidden)]
pub fn retain_merge_conflicts<H: MergeConflictHash + ?Sized>(
    conflicts: &MergeConflictSet,
    shape: &RemoteConflictShape,
    algorithm: HashAlg,
    hash: &H,
) -> Result<Vec<RetainedConflict>, ConflictResolutionError> {
    retain_conflicts(
        remote_conflicts_from_merge(conflicts, shape),
        algorithm,
        hash,
    )
}

/// Why a remote conflict remains a structured sidecar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub enum SidecarReason {
    /// The merge produced zero or more than one conflicted path record.
    NotExactlyOnePath,
    /// The conflict does not have exactly one maximal base.
    NotExactlyOneBase,
    /// Mode 0 carries an object digest, so absence cannot be distinguished
    /// losslessly from an empty object whose kind is unknown.
    AmbiguousAbsentOrEmpty,
    /// A term digest does not have the pinned repository hash width.
    DigestWidthMismatch,
    /// M2 has no origin value for a remote merge, so even an otherwise
    /// representable three-sided conflict cannot become a valid M2 object.
    MergeOriginNotRepresentable,
}

/// Structured remote sidecar shown instead of a lossy local object.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct RemoteConflictSidecar {
    /// Exact retained remote conflict objects in canonical byte order.
    pub remote_conflicts: Vec<RetainedConflict>,
    /// Why this evidence is presented as a sidecar.
    pub reason: SidecarReason,
}

fn find_term(conflict: &MergeConflict, side: ConflictSide) -> Option<&ConflictTerm> {
    conflict.terms.iter().find(|term| term.side == side)
}

fn term_projection_loss(term: &ConflictTerm, algorithm: HashAlg) -> Option<SidecarReason> {
    match term.mode {
        ConflictMode::AbsentOrEmpty if term.object_digest.is_empty() => None,
        ConflictMode::AbsentOrEmpty => Some(SidecarReason::AmbiguousAbsentOrEmpty),
        _ if term.object_digest.len() != algorithm.width() => {
            Some(SidecarReason::DigestWidthMismatch)
        }
        _ => None,
    }
}

/// Classifies remote conflict evidence for presentation without manufacturing
/// a local object.
///
/// The input list must already be canonical, normally the output of
/// [`retain_conflicts`]. Every successful result is a structured remote
/// sidecar because current M2 `conflict/v1` cannot truthfully identify a
/// remote-merge origin.
#[doc(hidden)]
pub fn classify_conflict_list(
    retained: &[RetainedConflict],
    algorithm: HashAlg,
) -> Result<RemoteConflictSidecar, ConflictResolutionError> {
    if retained.is_empty() {
        return fail(ConflictResolutionErrorKind::NoConflicts, 0);
    }
    let sidecar = |reason| RemoteConflictSidecar {
        remote_conflicts: retained.to_vec(),
        reason,
    };
    if retained.len() != 1 {
        return Ok(sidecar(SidecarReason::NotExactlyOnePath));
    }
    let Some(remote) = retained.first() else {
        return fail(ConflictResolutionErrorKind::NoConflicts, 0);
    };
    let conflict = remote.conflict();
    if conflict.bases.len() != 1 {
        return Ok(sidecar(SidecarReason::NotExactlyOneBase));
    }
    let (Some(base), Some(main), Some(source)) = (
        find_term(conflict, ConflictSide::Base),
        find_term(conflict, ConflictSide::Main),
        find_term(conflict, ConflictSide::Source),
    ) else {
        return fail(ConflictResolutionErrorKind::MalformedInput, 0);
    };
    let reason = [base, main, source]
        .into_iter()
        .find_map(|term| term_projection_loss(term, algorithm))
        .unwrap_or(SidecarReason::MergeOriginNotRepresentable);
    Ok(sidecar(reason))
}

/// Inclusive acceptance interval at the exact pre-state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct AcceptanceWindow {
    /// Lower bound in milliseconds.
    pub lower_ms: u64,
    /// Upper bound in milliseconds. A key expiring at or before this instant
    /// does not cover the interval.
    pub upper_ms: u64,
}

/// Exact pre-state shape against which a resolution is authorized.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ResolutionPrestate {
    /// Repository merge context.
    pub ctx: crate::merge_resolution::Ctx,
    /// Actual main immediately before the original merge.
    pub main: TypedId,
    /// Current source whose merge is being authorized.
    pub source: TypedId,
    /// Current independently recomputed sorted maximal bases.
    pub bases: Vec<TypedId>,
    /// Server-recomputed byte-sorted conflict terms for the current merge.
    pub terms: Vec<ConflictTerm>,
    /// Independently recomputed conflicted path.
    pub path: Vec<u8>,
    /// Exact policy object ID at the pre-state.
    pub policy: TypedId,
    /// Server-recomputed mode of the chosen result at the conflicted path.
    pub chosen_mode: MergeMode,
    /// Server-recomputed digest of the chosen result at the conflicted path.
    pub chosen_object_digest: Vec<u8>,
    /// Acceptance interval.
    pub window: AcceptanceWindow,
}

/// Exact facts for the human authority key behind a resolution.
///
/// `active_at_prestate` must use the same replay semantics as
/// `identity_replay::ReplayedKey::active`: it is false for pending replacement
/// keys whose not-before instant has not been reached, as well as suspended,
/// expired and revoked lineages. That replayed fact therefore covers the lower
/// side of the acceptance interval. `account_frozen_at_prestate` must carry the
/// separate replayed account freeze latch enforced by identity replay;
/// `not_after_ms` is the remaining wall-clock bound and must cover the interval
/// upper bound.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct HumanKeyFacts {
    /// Account that owns the signing lineage.
    pub account: [u8; 16],
    /// Replayed principal kind. Only `PRINCIPAL_HUMAN` is eligible.
    pub principal_kind: u64,
    /// Whether the lineage is active at this exact pre-state.
    pub active_at_prestate: bool,
    /// Whether the owning account is frozen at this exact pre-state.
    pub account_frozen_at_prestate: bool,
    /// Replayed purpose bitset.
    pub purposes: u64,
    /// Exclusive key expiry in milliseconds.
    pub not_after_ms: u64,
}

/// Exact facts for a directly signing human resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct HumanResolverFacts {
    /// Replayed human key facts.
    pub key: HumanKeyFacts,
    /// Exact signed-header component Key_ID list for that key at the pre-state.
    /// For a composite key both component IDs must match the signed header exactly.
    pub signed_header_key_ids: Vec<[u8; 48]>,
}

/// Exact scoped facts projected from one validated `delegation/v2` record.
///
/// `active_at_prestate` is true only when the grant is ordered before the
/// resolution pre-state and no matching revocation is ordered before that
/// pre-state. The path patterns and action types are the exact decoded scope,
/// not client-supplied resolution claims.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct DelegationScopeFacts {
    /// Repository context bound into the delegation.
    pub ctx: pqvcs_server_identity::delegation_v2::Ctx,
    /// Exact path patterns in the delegation's single repository scope.
    pub path_patterns: Vec<Vec<u8>>,
    /// Exact action types in that scope.
    pub action_types: Vec<pqvcs_server_identity::delegation_v2::ActionType>,
    /// Inclusive delegation start in milliseconds.
    pub not_before_ms: u64,
    /// Exclusive delegation expiry in milliseconds.
    pub expiry_ms: u64,
    /// Whether the exact grant is ordered and unrevoked at this pre-state.
    pub active_at_prestate: bool,
}

/// Exact facts for a resolution signed by a scoped agent key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ScopedAgentResolverFacts {
    /// Exact signed-header component Key_ID list derived from the delegated
    /// agent key. This is not an enrollment claim.
    pub agent_signed_header_key_ids: Vec<[u8; 48]>,
    /// Replayed facts for the human delegator key. The delegator account is
    /// also the account evaluated against signed-policy land grants.
    pub delegator: HumanKeyFacts,
    /// Exact scope and validity facts for the delegation.
    pub delegation: DelegationScopeFacts,
}

/// Exact resolver facts projected from the replayed pre-state.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum ResolverFacts {
    /// The resolution is signed directly by an eligible human key.
    Human(HumanResolverFacts),
    /// The resolution is signed by an agent key inside an exact scoped Land delegation.
    ScopedAgent(ScopedAgentResolverFacts),
}

/// Input to pure resolution authorization.
#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct AuthorizeResolutionInput<'a> {
    /// Profiles active on the target log.
    pub active_profiles: &'a ProfileSet,
    /// Retained remote structured conflict.
    pub remote: &'a RetainedConflict,
    /// Signed candidate resolution whose signature was verified by the caller.
    pub resolution: &'a MergeResolution,
    /// Exact recomputed pre-state and chosen result.
    pub expected: &'a ResolutionPrestate,
    /// Exact replayed resolver facts.
    pub resolver: &'a ResolverFacts,
    /// Exact signed policy preimage named by the pre-state.
    pub policy: &'a Policy,
}

/// Successful authorization evidence for one exact path resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedResolution {
    /// Recomputed remote-conflict fingerprint.
    pub conflict_fingerprint: TypedId,
    /// Exact conflicted path.
    pub path: Vec<u8>,
    /// Chosen mode.
    pub mode: MergeMode,
    /// Chosen object digest.
    pub object_digest: Vec<u8>,
    /// Resolver account whose scoped grant authorized the path.
    pub resolver_account: [u8; 16],
}

#[doc(hidden)]
pub fn check_scoped_grant(
    policy: &Policy,
    account: [u8; 16],
    path: &[u8],
) -> Result<(), ConflictResolutionError> {
    let mut allow = false;
    let mut deny = false;
    for (index, rule) in policy.rules.iter().enumerate() {
        let Rule::Grant {
            purpose,
            account: granted,
            pattern,
            effect,
        } = rule
        else {
            continue;
        };
        if !matches!(*effect, 1 | 2) {
            return fail(ConflictResolutionErrorKind::InvalidPolicy, index);
        }
        if *purpose != PURPOSE_LAND
            || *granted != account
            || !pqvcs_server_identity::hard_authorization::endpoint_matches(pattern, path)
        {
            continue;
        }
        if *effect == 2 {
            deny = true;
        } else {
            allow = true;
        }
    }
    if deny {
        return fail(ConflictResolutionErrorKind::PolicyHardDeny, 0);
    }
    if !allow {
        return fail(ConflictResolutionErrorKind::PolicyDefaultDeny, 0);
    }
    Ok(())
}

fn check_prestate(
    conflict: &MergeConflict,
    expected: &ResolutionPrestate,
) -> Result<(), ConflictResolutionError> {
    if conflict.main != expected.main
        || conflict.source != expected.source
        || conflict.policy != expected.policy
        || conflict.terms != expected.terms
        || conflict.path != expected.path
    {
        return fail(ConflictResolutionErrorKind::StalePrestate, 0);
    }
    if conflict.bases != expected.bases {
        return fail(ConflictResolutionErrorKind::StaleBase, 0);
    }
    Ok(())
}

fn check_human_key(
    facts: &HumanKeyFacts,
    window: AcceptanceWindow,
) -> Result<(), ConflictResolutionError> {
    if facts.principal_kind != PRINCIPAL_HUMAN {
        return fail(ConflictResolutionErrorKind::ResolverPrincipalIneligible, 0);
    }
    if !facts.active_at_prestate
        || facts.account_frozen_at_prestate
        || window.upper_ms >= facts.not_after_ms
    {
        return fail(ConflictResolutionErrorKind::ResolverKeyNotValid, 0);
    }
    if facts.purposes & PURPOSE_LAND != PURPOSE_LAND {
        return fail(ConflictResolutionErrorKind::ResolverPurposeMissing, 0);
    }
    Ok(())
}

fn check_delegation(
    delegation: &DelegationScopeFacts,
    expected_ctx: &crate::merge_resolution::Ctx,
    window: AcceptanceWindow,
    path: &[u8],
) -> Result<(), ConflictResolutionError> {
    let valid_window = delegation
        .expiry_ms
        .checked_sub(delegation.not_before_ms)
        .is_some_and(|width| width > 0 && width <= MAX_WINDOW_MS);
    if !delegation.active_at_prestate
        || !valid_window
        || delegation.ctx != *expected_ctx
        || delegation.not_before_ms > window.lower_ms
        || window.upper_ms >= delegation.expiry_ms
        || !delegation
            .action_types
            .contains(&DelegationActionType::Land)
        || !delegation
            .path_patterns
            .iter()
            .all(|pattern| valid_guard_path(pattern, true))
    {
        return fail(ConflictResolutionErrorKind::ResolverDelegationInvalid, 0);
    }
    if !delegation
        .path_patterns
        .iter()
        .any(|pattern| path_pattern_matches(pattern, path))
    {
        return fail(ConflictResolutionErrorKind::ResolverDelegationScope, 0);
    }
    Ok(())
}

fn check_resolver(
    resolution: &MergeResolution,
    facts: &ResolverFacts,
    window: AcceptanceWindow,
    expected_ctx: &crate::merge_resolution::Ctx,
    path: &[u8],
) -> Result<[u8; 16], ConflictResolutionError> {
    if window.lower_ms > window.upper_ms {
        return fail(ConflictResolutionErrorKind::MalformedInput, 0);
    }
    match facts {
        ResolverFacts::Human(human) => {
            if resolution.signed_header.key_ids != human.signed_header_key_ids {
                return fail(ConflictResolutionErrorKind::SignerMismatch, 0);
            }
            check_human_key(&human.key, window)?;
            Ok(human.key.account)
        }
        ResolverFacts::ScopedAgent(agent) => {
            if resolution.signed_header.key_ids != agent.agent_signed_header_key_ids {
                return fail(ConflictResolutionErrorKind::SignerMismatch, 0);
            }
            check_human_key(&agent.delegator, window)?;
            check_delegation(&agent.delegation, expected_ctx, window, path)?;
            Ok(agent.delegator.account)
        }
    }
}

/// Authorizes one signed resolution against exact retained remote evidence.
///
/// This function is total and deterministic. It does not mutate state, append
/// a journal record, move main, verify the cryptographic signature or treat a
/// resolution as an affirmative review approval. The caller must perform
/// signature verification over the canonical resolution bytes before using
/// this result as evidence in a successful merge.
#[doc(hidden)]
pub fn authorize_resolution(
    input: AuthorizeResolutionInput<'_>,
) -> Result<AuthorizedResolution, ConflictResolutionError> {
    input.resolution.encode().map_err(|_| {
        ConflictResolutionError::new(ConflictResolutionErrorKind::MalformedInput, 0)
    })?;
    input.resolution.admit(input.active_profiles).map_err(|_| {
        ConflictResolutionError::new(ConflictResolutionErrorKind::InactiveProfile, 0)
    })?;

    let conflict = input.remote.conflict();
    let conflict_ctx = resolution_ctx(&conflict.ctx)?;
    if conflict_ctx != input.expected.ctx || input.resolution.ctx != input.expected.ctx {
        return fail(ConflictResolutionErrorKind::StalePrestate, 0);
    }
    check_prestate(conflict, input.expected)?;

    if !ids_equal(&input.resolution.conflict, input.remote.fingerprint()) {
        return fail(ConflictResolutionErrorKind::StaleConflict, 0);
    }
    if input.resolution.path != input.expected.path {
        return fail(ConflictResolutionErrorKind::CrossPathResolution, 0);
    }
    if input.resolution.mode != input.expected.chosen_mode
        || input.resolution.object_digest != input.expected.chosen_object_digest
    {
        return fail(ConflictResolutionErrorKind::ChosenResultMismatch, 0);
    }
    if input.policy.domain != input.expected.ctx.domain
        || input.policy.repo != Some(input.expected.ctx.repo)
        || input.policy.epoch != input.expected.ctx.policy_epoch
    {
        return fail(ConflictResolutionErrorKind::PolicyScopeMismatch, 0);
    }

    let resolver_account = check_resolver(
        input.resolution,
        input.resolver,
        input.expected.window,
        &input.expected.ctx,
        &conflict.path,
    )?;
    check_scoped_grant(input.policy, resolver_account, &conflict.path)?;

    Ok(AuthorizedResolution {
        conflict_fingerprint: input.remote.fingerprint().clone(),
        path: conflict.path.clone(),
        mode: input.resolution.mode,
        object_digest: input.resolution.object_digest.clone(),
        resolver_account,
    })
}
