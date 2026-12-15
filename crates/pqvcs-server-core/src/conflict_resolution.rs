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

use crate::config::ProfileSet;
use crate::delegation_v2::{ActionType as DelegationActionType, MAX_WINDOW_MS};
use crate::error::{DomainError, ErrorClass, RefusalReason};
use crate::identity_replay::PURPOSE_LAND;
use crate::identity_v2::PRINCIPAL_HUMAN;
use crate::merge::{MergeConflictSet, PathMergeConflict};
use crate::merge_conflict::{
    ConflictMode, ConflictSide, ConflictTerm, MergeConflict, MergeConflictHash,
};
use crate::merge_resolution::{
    HashAlgorithm as ResolutionHashAlgorithm, MergeMode, MergeResolution,
    ObjectId as ResolutionObjectId,
};
use crate::policy::{Policy, Rule};
use crate::rec_codec::{Ctx, HashAlg, TypedId};
use crate::run_delegation_guard::{path_pattern_matches, valid_guard_path};

/// Why conflict projection or resolution authorization failed closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConflictResolutionErrorKind {
    /// Input was structurally inconsistent before authority evaluation.
    MalformedInput,
    /// A canonical conflict object could not be encoded or fingerprinted.
    ConflictNotCanonical,
    /// The merge outcome's base identities differ from the supplied wire IDs.
    BaseIdentityMismatch,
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
            Self::BaseIdentityMismatch => "ERR_CONFLICT_BASE_IDENTITY_MISMATCH",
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
            | Self::BaseIdentityMismatch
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
    const fn new(kind: ConflictResolutionErrorKind, position: usize) -> Self {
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
            return Self::Conflict(crate::error::ConflictKind::StaleMergeResolution);
        }
        let reason = match error.kind {
            ConflictResolutionErrorKind::PolicyDefaultDeny => RefusalReason::PolicyDefaultDeny,
            ConflictResolutionErrorKind::PolicyHardDeny => RefusalReason::PolicyHardDeny,
            kind if kind.class() == ErrorClass::Authorization => RefusalReason::MissingV2Grant,
            kind if kind.class() == ErrorClass::Policy => RefusalReason::CapabilityUnavailable,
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

#[cfg(test)]
fn resolution_id(id: &TypedId) -> ResolutionObjectId {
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
pub struct RetainedConflict {
    conflict: MergeConflict,
    encoding: Vec<u8>,
    fingerprint: TypedId,
}

impl RetainedConflict {
    /// Structured conflict object.
    pub const fn conflict(&self) -> &MergeConflict {
        &self.conflict
    }

    /// Exact canonical conflict bytes for transmission or sidecar retention.
    pub fn encoding(&self) -> &[u8] {
        &self.encoding
    }

    /// Recomputed fingerprint a resolution must sign.
    pub const fn fingerprint(&self) -> &TypedId {
        &self.fingerprint
    }
}

/// Retains one structured remote conflict without projecting or moving main.
pub fn retain_conflict<H: MergeConflictHash + ?Sized>(
    conflict: MergeConflict,
    algorithm: HashAlg,
    hash: &H,
) -> Result<RetainedConflict, ConflictResolutionError> {
    if !crate::path::valid_exact_path(&conflict.path) {
        return fail(ConflictResolutionErrorKind::ConflictNotCanonical, 0);
    }
    if !crate::path::valid_wire_path(&conflict.path) {
        return fail(ConflictResolutionErrorKind::UnsupportedPath, 0);
    }
    let encoding = conflict.encode().map_err(|_| {
        ConflictResolutionError::new(ConflictResolutionErrorKind::ConflictNotCanonical, 0)
    })?;
    let fingerprint =
        crate::merge_conflict::fingerprint_canonical_bytes(&encoding, algorithm, hash);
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
pub fn remote_conflicts_from_merge(
    conflicts: &MergeConflictSet,
    shape: &RemoteConflictShape,
) -> Result<Vec<MergeConflict>, ConflictResolutionError> {
    if conflicts.base_entry_ids().len() != shape.bases.len()
        || conflicts
            .base_entry_ids()
            .iter()
            .zip(&shape.bases)
            .any(|(engine_id, wire_id)| engine_id != &wire_id.digest)
    {
        return fail(ConflictResolutionErrorKind::BaseIdentityMismatch, 0);
    }
    Ok(conflicts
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
        .collect())
}

/// Builds and retains the complete structured remote sidecar for a conflicted merge.
///
/// Every path conflict is represented in its versioned remote form and the
/// canonical result list is retained in exact encoded-byte order.
pub fn retain_merge_conflicts<H: MergeConflictHash + ?Sized>(
    conflicts: &MergeConflictSet,
    shape: &RemoteConflictShape,
    algorithm: HashAlg,
    hash: &H,
) -> Result<Vec<RetainedConflict>, ConflictResolutionError> {
    retain_conflicts(
        remote_conflicts_from_merge(conflicts, shape)?,
        algorithm,
        hash,
    )
}

/// Why a remote conflict remains a structured sidecar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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
pub struct AcceptanceWindow {
    /// Lower bound in milliseconds.
    pub lower_ms: u64,
    /// Upper bound in milliseconds. A key expiring at or before this instant
    /// does not cover the interval.
    pub upper_ms: u64,
}

/// Exact pre-state shape against which a resolution is authorized.
#[derive(Debug, Clone, PartialEq, Eq)]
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
pub struct DelegationScopeFacts {
    /// Repository context bound into the delegation.
    pub ctx: crate::delegation_v2::Ctx,
    /// Exact path patterns in the delegation's single repository scope.
    pub path_patterns: Vec<Vec<u8>>,
    /// Exact action types in that scope.
    pub action_types: Vec<crate::delegation_v2::ActionType>,
    /// Inclusive delegation start in milliseconds.
    pub not_before_ms: u64,
    /// Exclusive delegation expiry in milliseconds.
    pub expiry_ms: u64,
    /// Whether the exact grant is ordered and unrevoked at this pre-state.
    pub active_at_prestate: bool,
}

/// Exact facts for a resolution signed by a scoped agent key.
#[derive(Debug, Clone, PartialEq, Eq)]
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
pub enum ResolverFacts {
    /// The resolution is signed directly by an eligible human key.
    Human(HumanResolverFacts),
    /// The resolution is signed by an agent key inside an exact scoped Land delegation.
    ScopedAgent(ScopedAgentResolverFacts),
}

/// Input to pure resolution authorization.
#[derive(Debug, Clone, Copy)]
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

fn check_scoped_grant(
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
            || !crate::hard_authorization::endpoint_matches(pattern, path)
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

fn delegation_ctx_matches(
    ctx: &crate::delegation_v2::Ctx,
    expected: &crate::merge_resolution::Ctx,
) -> bool {
    ctx.domain == expected.domain
        && ctx.journal == expected.journal
        && ctx.repo == expected.repo
        && ctx.target_log == expected.target_log
        && ctx.policy_epoch == expected.policy_epoch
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
        || !delegation_ctx_matches(&delegation.ctx, expected_ctx)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Profile;
    use crate::merge_conflict::{ConflictMode, ConflictSide, ConflictTerm};
    use crate::merge_resolution::{MergeMode, SignatureAlgorithm, SignedHeader};
    use crate::policy::Voter;
    use aws_lc_rs::digest::{digest, SHA384, SHA512};

    const DOMAIN: [u8; 16] = [0xd0; 16];
    const JOURNAL: [u8; 16] = [0x10; 16];
    const REPO: [u8; 16] = [0x20; 16];
    const TARGET_LOG: [u8; 16] = [0x30; 16];
    const ACCOUNT: [u8; 16] = [0xa0; 16];
    const KEY: [u8; 48] = [0x44; 48];
    const PATH: &[u8] = b"src/conflicted.txt";

    struct NativeHash;

    impl MergeConflictHash for NativeHash {
        fn sha384(&self, bytes: &[u8]) -> [u8; 48] {
            let digest = digest(&SHA384, bytes);
            let mut out = [0; 48];
            out.copy_from_slice(digest.as_ref());
            out
        }

        fn sha512(&self, bytes: &[u8]) -> [u8; 64] {
            let digest = digest(&SHA512, bytes);
            let mut out = [0; 64];
            out.copy_from_slice(digest.as_ref());
            out
        }
    }

    fn id(fill: u8) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: vec![fill; 48],
        }
    }

    fn ctx() -> Ctx {
        Ctx {
            domain: DOMAIN,
            journal: JOURNAL,
            repo: Some(REPO),
            target_log: TARGET_LOG,
            policy_epoch: 7,
        }
    }

    fn resolution_ctx() -> crate::merge_resolution::Ctx {
        crate::merge_resolution::Ctx {
            domain: DOMAIN,
            journal: JOURNAL,
            repo: REPO,
            target_log: TARGET_LOG,
            policy_epoch: 7,
        }
    }

    fn term(side: ConflictSide, ordinal: u64, mode: ConflictMode, fill: u8) -> ConflictTerm {
        let object_digest = if mode == ConflictMode::AbsentOrEmpty {
            Vec::new()
        } else {
            vec![fill; 48]
        };
        ConflictTerm {
            side,
            base_ordinal: ordinal,
            mode,
            object_digest,
        }
    }

    fn conflict() -> MergeConflict {
        MergeConflict {
            ctx: ctx(),
            main: id(0x20),
            source: id(0x21),
            bases: vec![id(0x30)],
            path: PATH.to_vec(),
            terms: vec![
                term(ConflictSide::Base, 1, ConflictMode::Blob, 0x41),
                term(ConflictSide::Main, 0, ConflictMode::Executable, 0x42),
                term(ConflictSide::Source, 0, ConflictMode::Symlink, 0x43),
            ],
            policy: id(0x77),
        }
    }

    fn retained() -> RetainedConflict {
        retain_conflict(conflict(), HashAlg::Sha384, &NativeHash).unwrap()
    }

    fn resolution(path: &[u8]) -> MergeResolution {
        let remote = retained();
        MergeResolution {
            signed_header: SignedHeader {
                profile: Profile::Strict,
                algorithm: SignatureAlgorithm::MlDsa87,
                key_ids: vec![KEY],
            },
            ctx: resolution_ctx(),
            conflict: resolution_id(remote.fingerprint()),
            path: path.to_vec(),
            mode: MergeMode::Blob,
            object_digest: vec![0x55; 48],
        }
    }

    fn expected() -> ResolutionPrestate {
        ResolutionPrestate {
            ctx: resolution_ctx(),
            main: id(0x20),
            source: id(0x21),
            bases: vec![id(0x30)],
            terms: conflict().terms,
            path: PATH.to_vec(),
            policy: id(0x77),
            chosen_mode: MergeMode::Blob,
            chosen_object_digest: vec![0x55; 48],
            window: AcceptanceWindow {
                lower_ms: 10,
                upper_ms: 20,
            },
        }
    }

    fn human_key() -> HumanKeyFacts {
        HumanKeyFacts {
            account: ACCOUNT,
            principal_kind: PRINCIPAL_HUMAN,
            active_at_prestate: true,
            account_frozen_at_prestate: false,
            purposes: PURPOSE_LAND,
            not_after_ms: 100,
        }
    }

    fn resolver() -> ResolverFacts {
        ResolverFacts::Human(HumanResolverFacts {
            key: human_key(),
            signed_header_key_ids: vec![KEY],
        })
    }

    fn human_facts_mut(facts: &mut ResolverFacts) -> &mut HumanResolverFacts {
        match facts {
            ResolverFacts::Human(facts) => facts,
            ResolverFacts::ScopedAgent(_) => panic!("expected direct human resolver facts"),
        }
    }

    fn delegation_ctx() -> crate::delegation_v2::Ctx {
        crate::delegation_v2::Ctx {
            domain: DOMAIN,
            journal: JOURNAL,
            repo: REPO,
            target_log: TARGET_LOG,
            policy_epoch: 7,
        }
    }

    fn scoped_agent() -> ResolverFacts {
        ResolverFacts::ScopedAgent(ScopedAgentResolverFacts {
            agent_signed_header_key_ids: vec![KEY],
            delegator: human_key(),
            delegation: DelegationScopeFacts {
                ctx: delegation_ctx(),
                path_patterns: vec![PATH.to_vec()],
                action_types: vec![DelegationActionType::Land],
                not_before_ms: 10,
                expiry_ms: 100,
                active_at_prestate: true,
            },
        })
    }

    fn scoped_facts_mut(facts: &mut ResolverFacts) -> &mut ScopedAgentResolverFacts {
        match facts {
            ResolverFacts::ScopedAgent(facts) => facts,
            ResolverFacts::Human(_) => panic!("expected scoped-agent resolver facts"),
        }
    }

    fn grant(effect: u64, pattern: &[u8]) -> Rule {
        Rule::Grant {
            purpose: PURPOSE_LAND,
            account: ACCOUNT,
            pattern: pattern.to_vec(),
            effect,
        }
    }

    fn policy(rules: Vec<Rule>) -> Policy {
        Policy {
            domain: DOMAIN,
            repo: Some(REPO),
            epoch: 7,
            previous: vec![0x66; 48],
            proposer_account: [0x99; 16],
            proposer_key: [0x99; 48],
            update_threshold: 1,
            voters: vec![Voter {
                account: [0x98; 16],
                typed_pk: vec![1; 2_596],
                role: 1,
            }],
            e5_human: 4,
            e5_agent: 4,
            wait_enabled: false,
            max_requests: 1,
            request_lifetime_ms: 1_000,
            rules,
        }
    }

    fn authorizing_policy() -> Policy {
        policy(vec![
            grant(1, PATH),
            crate::policy::Rule::Merge {
                pattern: b"**".to_vec(),
                mode: 2,
            },
        ])
    }

    fn merge_with_base_id(
        base: &crate::merge::TreeSnapshot,
        main: &crate::merge::TreeSnapshot,
        source: &crate::merge::TreeSnapshot,
        base_id: &TypedId,
        policy: &Policy,
    ) -> crate::merge::MergeOutcome {
        let bases = [crate::merge::BaseSnapshot {
            entry_id: base_id.digest.clone(),
            tree: base.clone(),
        }];
        crate::merge::merge_base_set(crate::merge::MergeInput {
            bases: &bases,
            main,
            source,
            policy,
            engine_version: crate::merge::MERGE_ENGINE_VERSION,
            limits: crate::merge::MergeLimits::interface_default(),
        })
        .unwrap()
    }

    fn input<'a>(
        remote: &'a RetainedConflict,
        resolution: &'a MergeResolution,
        expected: &'a ResolutionPrestate,
        resolver: &'a ResolverFacts,
        policy: &'a Policy,
        profiles: &'a ProfileSet,
    ) -> AuthorizeResolutionInput<'a> {
        AuthorizeResolutionInput {
            active_profiles: profiles,
            remote,
            resolution,
            expected,
            resolver,
            policy,
        }
    }

    #[test]
    fn retention_preserves_exact_remote_bytes_and_recomputed_fingerprint() {
        let object = conflict();
        let canonical = object.encode().unwrap();
        let remote = retain_conflict(object.clone(), HashAlg::Sha384, &NativeHash).unwrap();
        assert_eq!(remote.conflict(), &object);
        assert_eq!(remote.encoding(), canonical.as_slice());
        assert_eq!(remote.fingerprint().alg, HashAlg::Sha384);
        assert_eq!(remote.fingerprint().digest.len(), 48);
        for algorithm in [HashAlg::Sha384, HashAlg::Sha512] {
            let retained = retain_conflict(object.clone(), algorithm, &NativeHash).unwrap();
            assert_eq!(
                retained.fingerprint(),
                &object.fingerprint(algorithm, &NativeHash).unwrap()
            );
        }

        let mut changed = object;
        changed.path = b"other.txt".to_vec();
        let other = retain_conflict(changed, HashAlg::Sha384, &NativeHash).unwrap();
        assert_ne!(remote.fingerprint(), other.fingerprint());
        assert_ne!(remote.encoding(), other.encoding());
    }

    #[test]
    fn retained_result_list_is_canonical_and_duplicates_are_refused() {
        let mut first_path = conflict();
        first_path.path = b"z.txt".to_vec();
        let mut second_path = conflict();
        second_path.path = b"a.txt".to_vec();
        let list =
            retain_conflicts(vec![first_path, second_path], HashAlg::Sha384, &NativeHash).unwrap();
        assert_eq!(list.len(), 2);
        assert!(list[0].encoding() < list[1].encoding());

        let duplicate = conflict();
        let error = retain_conflicts(
            vec![duplicate.clone(), duplicate],
            HashAlg::Sha384,
            &NativeHash,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ConflictResolutionErrorKind::DuplicateConflict);
    }

    #[test]
    fn remote_conflict_shape_preserves_every_merge_term() {
        let object = |fill: u8, bytes: &[u8]| {
            crate::merge::TreeEntry::new(
                crate::merge::TreeObjectMode::Blob,
                vec![fill; 48],
                bytes.to_vec(),
            )
            .unwrap()
        };
        let snapshot = |fill: u8, bytes: &[u8]| {
            let directory = crate::merge::TreeEntry::new(
                crate::merge::TreeObjectMode::Directory,
                vec![0xdd; 48],
                Vec::new(),
            )
            .unwrap();
            crate::merge::TreeSnapshot::new(vec![
                (b"src".to_vec(), directory),
                (PATH.to_vec(), object(fill, bytes)),
            ])
            .unwrap()
        };
        let base = snapshot(0x41, b"one\ntwo\n");
        let main = snapshot(0x42, b"one\nmain\n");
        let source = snapshot(0x43, b"one\nsource\n");
        let base_id = id(0x30);
        let outcome = merge_with_base_id(&base, &main, &source, &base_id, &authorizing_policy());
        let crate::merge::MergeOutcome::Conflict(conflicts) = outcome else {
            panic!("overlapping text edits must conflict");
        };
        let shape = RemoteConflictShape {
            ctx: ctx(),
            main: id(0x20),
            source: id(0x21),
            bases: vec![base_id],
            policy: id(0x77),
        };
        let records = remote_conflicts_from_merge(&conflicts, &shape).unwrap();
        assert_eq!(records.len(), 1);
        let record = records.first().unwrap();
        assert_eq!(record.path, PATH);
        assert_eq!(record.bases, shape.bases);
        assert_eq!(record.terms.len(), 3);
        assert_eq!(record.terms, conflicts.conflicts().first().unwrap().terms);
        let retained =
            retain_merge_conflicts(&conflicts, &shape, HashAlg::Sha384, &NativeHash).unwrap();
        assert_eq!(retained.len(), 1);
        assert_eq!(
            retained[0].encoding(),
            retained[0].conflict().encode().unwrap()
        );

        let mut mismatched_shape = shape;
        mismatched_shape.bases = vec![id(0x31)];
        assert_eq!(
            remote_conflicts_from_merge(&conflicts, &mismatched_shape)
                .unwrap_err()
                .kind(),
            ConflictResolutionErrorKind::BaseIdentityMismatch
        );
    }

    #[test]
    fn single_base_single_path_remains_remote_sidecar_without_merge_origin() {
        let remote = retained();
        let presentation =
            classify_conflict_list(std::slice::from_ref(&remote), HashAlg::Sha384).unwrap();
        let sidecar = presentation;
        assert_eq!(sidecar.reason, SidecarReason::MergeOriginNotRepresentable);
        assert_eq!(sidecar.remote_conflicts, vec![remote]);
    }

    #[test]
    fn deletion_gitlink_and_directory_terms_remain_remote_sidecar() {
        let mut object = conflict();
        object.terms = vec![
            term(ConflictSide::Base, 1, ConflictMode::AbsentOrEmpty, 0),
            term(ConflictSide::Main, 0, ConflictMode::GitLink, 0x42),
            term(ConflictSide::Source, 0, ConflictMode::Directory, 0x43),
        ];
        let remote = retain_conflict(object, HashAlg::Sha384, &NativeHash).unwrap();
        let presentation =
            classify_conflict_list(std::slice::from_ref(&remote), HashAlg::Sha384).unwrap();
        assert_eq!(
            presentation,
            RemoteConflictSidecar {
                remote_conflicts: vec![remote],
                reason: SidecarReason::MergeOriginNotRepresentable,
            }
        );
    }

    #[test]
    fn multiple_bases_remain_structured_remote_sidecar() {
        let mut object = conflict();
        object.bases = vec![id(0x30), id(0x31)];
        object
            .terms
            .insert(1, term(ConflictSide::Base, 2, ConflictMode::Blob, 0x44));
        let remote = retain_conflict(object, HashAlg::Sha384, &NativeHash).unwrap();
        let presentation =
            classify_conflict_list(std::slice::from_ref(&remote), HashAlg::Sha384).unwrap();
        assert_eq!(
            presentation,
            RemoteConflictSidecar {
                remote_conflicts: vec![remote],
                reason: SidecarReason::NotExactlyOneBase,
            }
        );
    }

    #[test]
    fn multiple_paths_are_never_collapsed_into_one_m2_conflict() {
        let mut second_object = conflict();
        second_object.path = b"docs/other.txt".to_vec();
        let list = retain_conflicts(
            vec![conflict(), second_object],
            HashAlg::Sha384,
            &NativeHash,
        )
        .unwrap();
        let presentation = classify_conflict_list(&list, HashAlg::Sha384).unwrap();
        let sidecar = presentation;
        assert_eq!(sidecar.reason, SidecarReason::NotExactlyOnePath);
        assert_eq!(sidecar.remote_conflicts, list);
    }

    #[test]
    fn ambiguous_empty_object_and_foreign_digest_width_are_not_lossy_projected() {
        let mut ambiguous = conflict();
        let base = ambiguous.terms.first_mut().unwrap();
        base.mode = ConflictMode::AbsentOrEmpty;
        base.object_digest = vec![0x41; 48];
        let remote = retain_conflict(ambiguous, HashAlg::Sha384, &NativeHash).unwrap();
        let presentation = classify_conflict_list(&[remote], HashAlg::Sha384).unwrap();
        assert!(matches!(
            presentation,
            RemoteConflictSidecar {
                reason: SidecarReason::AmbiguousAbsentOrEmpty,
                ..
            }
        ));

        let mut foreign = conflict();
        foreign.terms.first_mut().unwrap().object_digest = vec![0x41; 47];
        let foreign_remote = retain_conflict(foreign, HashAlg::Sha384, &NativeHash).unwrap();
        assert!(matches!(
            classify_conflict_list(&[foreign_remote], HashAlg::Sha384).unwrap(),
            RemoteConflictSidecar {
                reason: SidecarReason::DigestWidthMismatch,
                ..
            }
        ));
    }

    #[test]
    fn zero_base_conflict_remains_remote_structured_sidecar() {
        let mut object = conflict();
        object.bases = Vec::new();
        object.terms.retain(|term| term.side != ConflictSide::Base);
        let remote = retain_conflict(object, HashAlg::Sha384, &NativeHash).unwrap();
        let presentation =
            classify_conflict_list(std::slice::from_ref(&remote), HashAlg::Sha384).unwrap();
        assert!(matches!(
            presentation,
            RemoteConflictSidecar {
                reason: SidecarReason::NotExactlyOneBase,
                ..
            }
        ));
    }

    #[test]
    fn composite_signer_is_one_logical_key_with_exact_component_order() {
        let remote = retained();
        let mut resolution = resolution(PATH);
        resolution.signed_header.profile = Profile::Default;
        resolution.signed_header.algorithm = SignatureAlgorithm::CompositeMlDsa87EcdsaP384;
        resolution.signed_header.key_ids = vec![KEY, [0x45; 48]];
        let expected = expected();
        let mut resolver = resolver();
        human_facts_mut(&mut resolver).signed_header_key_ids = vec![KEY, [0x45; 48]];
        let policy = authorizing_policy();
        let profiles = ProfileSet::all();
        assert!(authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &resolver,
            &policy,
            &profiles,
        ))
        .is_ok());

        human_facts_mut(&mut resolver)
            .signed_header_key_ids
            .reverse();
        let error = authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &resolver,
            &policy,
            &profiles,
        ))
        .unwrap_err();
        assert_eq!(error.kind(), ConflictResolutionErrorKind::SignerMismatch);
    }

    #[test]
    fn positive_exact_scoped_resolution_is_authorized() {
        let remote = retained();
        let resolution = resolution(PATH);
        let expected = expected();
        let resolver = resolver();
        let policy = authorizing_policy();
        let profiles = ProfileSet::all();
        let output = authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &resolver,
            &policy,
            &profiles,
        ))
        .unwrap();
        assert_eq!(output.conflict_fingerprint, *remote.fingerprint());
        assert_eq!(output.path, PATH);
        assert_eq!(output.mode, MergeMode::Blob);
        assert_eq!(output.object_digest, vec![0x55; 48]);
        assert_eq!(output.resolver_account, ACCOUNT);
    }

    #[test]
    fn scoped_agent_inside_exact_land_delegation_is_authorized() {
        let remote = retained();
        let resolution = resolution(PATH);
        let expected = expected();
        let resolver = scoped_agent();
        let policy = authorizing_policy();
        let profiles = ProfileSet::all();
        let output = authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &resolver,
            &policy,
            &profiles,
        ))
        .unwrap();
        assert_eq!(output.resolver_account, ACCOUNT);
    }

    #[test]
    fn wrong_fingerprint_is_stale_even_when_shape_matches() {
        let remote = retained();
        let mut resolution = resolution(PATH);
        resolution.conflict.digest.reverse();
        let expected = expected();
        let resolver = resolver();
        let policy = authorizing_policy();
        let profiles = ProfileSet::all();
        let error = authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &resolver,
            &policy,
            &profiles,
        ))
        .unwrap_err();
        assert_eq!(error.kind(), ConflictResolutionErrorKind::StaleConflict);
    }

    #[test]
    fn changed_base_set_is_rejected_as_stale_base() {
        let remote = retained();
        let resolution = resolution(PATH);
        let mut expected = expected();
        expected.bases = vec![id(0x31)];
        let resolver = resolver();
        let policy = authorizing_policy();
        let profiles = ProfileSet::all();
        let error = authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &resolver,
            &policy,
            &profiles,
        ))
        .unwrap_err();
        assert_eq!(error.kind(), ConflictResolutionErrorKind::StaleBase);
    }

    #[test]
    fn moved_main_or_policy_epoch_is_stale_prestate() {
        let remote = retained();
        let first_resolution = resolution(PATH);
        let resolver = resolver();
        let policy = authorizing_policy();
        let profiles = ProfileSet::all();
        for mutate in [0u8, 1] {
            let mut expected = expected();
            if mutate == 0 {
                expected.main = id(0x22);
            } else {
                expected.policy = id(0x78);
            }
            let error = authorize_resolution(input(
                &remote,
                &first_resolution,
                &expected,
                &resolver,
                &policy,
                &profiles,
            ))
            .unwrap_err();
            assert_eq!(error.kind(), ConflictResolutionErrorKind::StalePrestate);
        }

        let mut wrong_epoch_resolution = resolution(b"src/conflicted.txt");
        wrong_epoch_resolution.ctx.policy_epoch = 8;
        let expected = expected();
        let error = authorize_resolution(input(
            &remote,
            &wrong_epoch_resolution,
            &expected,
            &resolver,
            &policy,
            &profiles,
        ))
        .unwrap_err();
        assert_eq!(error.kind(), ConflictResolutionErrorKind::StalePrestate);
    }

    #[test]
    fn changed_source_or_terms_are_stale_prestate() {
        let remote = retained();
        let resolution = resolution(PATH);
        let resolver = resolver();
        let policy = authorizing_policy();
        let profiles = ProfileSet::all();
        for mutate in [0u8, 1] {
            let mut expected = expected();
            if mutate == 0 {
                expected.source = id(0x22);
            } else {
                expected.terms.first_mut().unwrap().object_digest = vec![0x99; 48];
            }
            let error = authorize_resolution(input(
                &remote,
                &resolution,
                &expected,
                &resolver,
                &policy,
                &profiles,
            ))
            .unwrap_err();
            assert_eq!(error.kind(), ConflictResolutionErrorKind::StalePrestate);
        }
    }

    #[test]
    fn identical_terms_cannot_bind_another_conflicted_path_result() {
        let remote = retained();
        let mut other_conflict = conflict();
        other_conflict.path = b"src/other.txt".to_vec();
        let other_remote = retain_conflict(other_conflict, HashAlg::Sha384, &NativeHash).unwrap();
        assert_eq!(remote.conflict().terms, other_remote.conflict().terms);
        let mut resolution = resolution(PATH);
        let mut expected = expected();
        expected.path = other_remote.conflict().path.clone();
        expected.chosen_object_digest = vec![0x66; 48];
        // The candidate names the first path, but borrows the second path's
        // result. Matching terms and a matching chosen digest cannot bind it.
        resolution.object_digest = expected.chosen_object_digest.clone();
        let error = authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &resolver(),
            &authorizing_policy(),
            &ProfileSet::all(),
        ))
        .unwrap_err();
        assert_eq!(error.kind(), ConflictResolutionErrorKind::StalePrestate);

        resolution.path = expected.path.clone();
        resolution.conflict = resolution_id(other_remote.fingerprint());
        let policy_for_both_paths = policy(vec![
            grant(1, b"**"),
            crate::policy::Rule::Merge {
                pattern: b"**".to_vec(),
                mode: 2,
            },
        ]);
        assert!(authorize_resolution(input(
            &other_remote,
            &resolution,
            &expected,
            &resolver(),
            &policy_for_both_paths,
            &ProfileSet::all(),
        ))
        .is_ok());
    }

    #[test]
    fn stale_resolution_errors_keep_the_conflict_domain_class() {
        for kind in [
            ConflictResolutionErrorKind::StaleConflict,
            ConflictResolutionErrorKind::StalePrestate,
            ConflictResolutionErrorKind::StaleBase,
        ] {
            let domain = DomainError::from(ConflictResolutionError::new(kind, 0));
            assert_eq!(domain.class(), crate::error::ErrorClass::Conflict);
            assert_eq!(domain.code(), "ERR_CONFLICT_STALE_RESOLUTION");
        }
        let malformed = DomainError::from(ConflictResolutionError::new(
            ConflictResolutionErrorKind::MalformedInput,
            0,
        ));
        assert_eq!(malformed.class(), crate::error::ErrorClass::InvalidInput);
    }

    #[test]
    fn policy_denials_keep_their_domain_reason() {
        for (kind, code) in [
            (
                ConflictResolutionErrorKind::PolicyDefaultDeny,
                "ERR_CONFLICT_DEFAULT_DENY",
            ),
            (
                ConflictResolutionErrorKind::PolicyHardDeny,
                "ERR_CONFLICT_HARD_DENY",
            ),
        ] {
            let domain = DomainError::from(ConflictResolutionError::new(kind, 0));
            assert_eq!(domain.class(), crate::error::ErrorClass::Policy);
            assert_eq!(domain.code(), code);
        }
        let inactive = DomainError::from(ConflictResolutionError::new(
            ConflictResolutionErrorKind::InactiveProfile,
            0,
        ));
        assert_eq!(inactive.class(), crate::error::ErrorClass::Policy);
        assert_eq!(inactive.code(), "ERR_CAPABILITY_UNAVAILABLE");
    }

    #[test]
    fn cross_path_resolution_is_rejected_before_grant_evaluation() {
        let remote = retained();
        let resolution = resolution(b"src/other.txt");
        let expected = expected();
        let mut facts = resolver();
        human_facts_mut(&mut facts).key.account = [0xee; 16];
        let policy = policy(vec![grant(1, b"**")]);
        let profiles = ProfileSet::all();
        let error = authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &facts,
            &policy,
            &profiles,
        ))
        .unwrap_err();
        assert_eq!(
            error.kind(),
            ConflictResolutionErrorKind::CrossPathResolution
        );
    }

    #[test]
    fn wrong_chosen_mode_or_digest_is_rejected() {
        let remote = retained();
        let resolver = resolver();
        let policy = authorizing_policy();
        let profiles = ProfileSet::all();
        let mut wrong_mode = resolution(PATH);
        wrong_mode.mode = MergeMode::Executable;
        let expected = expected();
        let error = authorize_resolution(input(
            &remote,
            &wrong_mode,
            &expected,
            &resolver,
            &policy,
            &profiles,
        ))
        .unwrap_err();
        assert_eq!(
            error.kind(),
            ConflictResolutionErrorKind::ChosenResultMismatch
        );

        let mut wrong_digest = resolution(PATH);
        wrong_digest.object_digest = vec![0x56; 48];
        let error = authorize_resolution(input(
            &remote,
            &wrong_digest,
            &expected,
            &resolver,
            &policy,
            &profiles,
        ))
        .unwrap_err();
        assert_eq!(
            error.kind(),
            ConflictResolutionErrorKind::ChosenResultMismatch
        );
    }

    #[test]
    fn resolver_components_must_match_replayed_prestate_exactly() {
        let remote = retained();
        let resolution = resolution(PATH);
        let expected = expected();
        let mut facts = resolver();
        human_facts_mut(&mut facts).signed_header_key_ids = vec![[0x45; 48]];
        let policy = authorizing_policy();
        let profiles = ProfileSet::all();
        let error = authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &facts,
            &policy,
            &profiles,
        ))
        .unwrap_err();
        assert_eq!(error.kind(), ConflictResolutionErrorKind::SignerMismatch);
    }

    #[test]
    fn inactive_expired_or_wrong_purpose_resolver_is_rejected() {
        let remote = retained();
        let resolution = resolution(PATH);
        let expected = expected();
        let policy = authorizing_policy();
        let profiles = ProfileSet::all();
        for mutate in [0u8, 1, 2] {
            let mut facts = resolver();
            match mutate {
                0 => human_facts_mut(&mut facts).key.active_at_prestate = false,
                1 => human_facts_mut(&mut facts).key.not_after_ms = 20,
                _ => human_facts_mut(&mut facts).key.purposes = 0,
            }
            let error = authorize_resolution(input(
                &remote,
                &resolution,
                &expected,
                &facts,
                &policy,
                &profiles,
            ))
            .unwrap_err();
            let expected_kind = if mutate == 2 {
                ConflictResolutionErrorKind::ResolverPurposeMissing
            } else {
                ConflictResolutionErrorKind::ResolverKeyNotValid
            };
            assert_eq!(error.kind(), expected_kind);
        }
    }

    #[test]
    fn non_human_resolver_principal_is_rejected() {
        let remote = retained();
        let resolution = resolution(PATH);
        let expected = expected();
        let policy = authorizing_policy();
        let profiles = ProfileSet::all();
        for principal_kind in [
            crate::identity_v2::PRINCIPAL_SERVICE,
            crate::identity_v2::PRINCIPAL_ARTIFACT_SIGNER,
        ] {
            let mut facts = resolver();
            human_facts_mut(&mut facts).key.principal_kind = principal_kind;
            let error = authorize_resolution(input(
                &remote,
                &resolution,
                &expected,
                &facts,
                &policy,
                &profiles,
            ))
            .unwrap_err();
            assert_eq!(
                error.kind(),
                ConflictResolutionErrorKind::ResolverPrincipalIneligible
            );
        }
    }

    #[test]
    fn scoped_agent_must_have_active_exact_land_delegation_for_the_path() {
        let remote = retained();
        let resolution = resolution(PATH);
        let expected = expected();
        let policy = authorizing_policy();
        let profiles = ProfileSet::all();
        for (mutate, expected_kind) in [
            (0u8, ConflictResolutionErrorKind::ResolverDelegationInvalid),
            (1u8, ConflictResolutionErrorKind::ResolverDelegationInvalid),
            (2u8, ConflictResolutionErrorKind::ResolverDelegationInvalid),
            (3u8, ConflictResolutionErrorKind::ResolverDelegationInvalid),
            (4u8, ConflictResolutionErrorKind::ResolverDelegationScope),
        ] {
            let mut facts = scoped_agent();
            {
                let scoped = scoped_facts_mut(&mut facts);
                match mutate {
                    0 => scoped.delegation.active_at_prestate = false,
                    1 => scoped.delegation.action_types = vec![DelegationActionType::Review],
                    2 => scoped.delegation.ctx.policy_epoch = 8,
                    3 => scoped.delegation.expiry_ms = 20,
                    _ => scoped.delegation.path_patterns = vec![b"docs/**".to_vec()],
                }
            }
            let error = authorize_resolution(input(
                &remote,
                &resolution,
                &expected,
                &facts,
                &policy,
                &profiles,
            ))
            .unwrap_err();
            assert_eq!(error.kind(), expected_kind);
        }
    }

    #[test]
    fn inactive_resolution_profile_is_never_authorized() {
        let remote = retained();
        let resolution = resolution(PATH);
        let expected = expected();
        let resolver = resolver();
        let policy = authorizing_policy();
        let profiles = ProfileSet::singleton(Profile::Default);
        let error = authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &resolver,
            &policy,
            &profiles,
        ))
        .unwrap_err();
        assert_eq!(error.kind(), ConflictResolutionErrorKind::InactiveProfile);
    }

    #[test]
    fn policy_scope_must_be_the_exact_repo_and_epoch() {
        let remote = retained();
        let resolution = resolution(PATH);
        let expected = expected();
        let resolver = resolver();
        let profiles = ProfileSet::all();
        for mutate in [0u8, 1, 2] {
            let mut policy = authorizing_policy();
            match mutate {
                0 => policy.domain = [0xd1; 16],
                1 => policy.repo = Some([0x21; 16]),
                _ => policy.epoch = 8,
            }
            let error = authorize_resolution(input(
                &remote,
                &resolution,
                &expected,
                &resolver,
                &policy,
                &profiles,
            ))
            .unwrap_err();
            assert_eq!(
                error.kind(),
                ConflictResolutionErrorKind::PolicyScopeMismatch
            );
        }
    }

    #[test]
    fn scoped_exact_subtree_and_catchall_grants_allow_only_their_path_scope() {
        let remote = retained();
        let resolution = resolution(PATH);
        let expected = expected();
        let resolver = resolver();
        let profiles = ProfileSet::all();
        for pattern in [PATH.to_vec(), b"src/**".to_vec(), b"**".to_vec()] {
            let policy = policy(vec![grant(1, &pattern)]);
            assert!(authorize_resolution(input(
                &remote,
                &resolution,
                &expected,
                &resolver,
                &policy,
                &profiles,
            ))
            .is_ok());
        }
        let policy = policy(vec![grant(1, b"docs/**")]);
        let error = authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &resolver,
            &policy,
            &profiles,
        ))
        .unwrap_err();
        assert_eq!(error.kind(), ConflictResolutionErrorKind::PolicyDefaultDeny);
    }

    #[test]
    fn hard_deny_wins_over_overlapping_allow() {
        let remote = retained();
        let resolution = resolution(PATH);
        let expected = expected();
        let resolver = resolver();
        let policy = policy(vec![grant(1, b"**"), grant(2, b"src/**")]);
        let profiles = ProfileSet::all();
        let error = authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &resolver,
            &policy,
            &profiles,
        ))
        .unwrap_err();
        assert_eq!(error.kind(), ConflictResolutionErrorKind::PolicyHardDeny);
    }

    #[test]
    fn multi_base_remote_conflict_can_still_be_resolved_exactly() {
        let mut object = conflict();
        object.bases = vec![id(0x30), id(0x31)];
        object.terms.insert(
            1,
            term(ConflictSide::Base, 2, ConflictMode::AbsentOrEmpty, 0),
        );
        let remote = retain_conflict(object, HashAlg::Sha384, &NativeHash).unwrap();
        assert!(matches!(
            classify_conflict_list(std::slice::from_ref(&remote), HashAlg::Sha384).unwrap(),
            RemoteConflictSidecar { .. }
        ));

        let mut resolution = resolution(PATH);
        resolution.conflict = resolution_id(remote.fingerprint());
        let mut expected = expected();
        expected.bases = vec![id(0x30), id(0x31)];
        expected.terms = remote.conflict().terms.clone();
        let resolver = resolver();
        let policy = authorizing_policy();
        let profiles = ProfileSet::all();
        assert!(authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &resolver,
            &policy,
            &profiles,
        ))
        .is_ok());
    }
    #[test]
    fn non_w3_merge_paths_cannot_be_retained_as_v1_evidence() {
        for path in [b"my file.txt".as_slice(), &[0xff, b'a'][..]] {
            let object = |fill: u8, bytes: &[u8]| {
                crate::merge::TreeEntry::new(
                    crate::merge::TreeObjectMode::Blob,
                    vec![fill; 48],
                    bytes.to_vec(),
                )
                .unwrap()
            };
            let snapshot = |fill: u8, bytes: &[u8]| {
                crate::merge::TreeSnapshot::new(vec![(path.to_vec(), object(fill, bytes))]).unwrap()
            };
            let base = snapshot(0x41, b"base\n");
            let main = snapshot(0x42, b"main\n");
            let source = snapshot(0x43, b"source\n");
            let base_id = id(0x30);
            let outcome =
                merge_with_base_id(&base, &main, &source, &base_id, &authorizing_policy());
            let crate::merge::MergeOutcome::Conflict(conflicts) = outcome else {
                panic!("overlapping opaque edits must conflict");
            };
            assert_eq!(conflicts.conflicts()[0].path, path);
            let shape = RemoteConflictShape {
                ctx: ctx(),
                main: id(0x20),
                source: id(0x21),
                bases: vec![base_id],
                policy: id(0x77),
            };
            let error = retain_merge_conflicts(&conflicts, &shape, HashAlg::Sha384, &NativeHash)
                .unwrap_err();
            assert_eq!(error.kind(), ConflictResolutionErrorKind::UnsupportedPath);
            assert!(resolution(path).encode().is_err());
        }
    }

    #[test]
    fn subtree_grants_cover_descendants_but_not_the_directory_entry() {
        let allow = policy(vec![grant(1, b"src/**")]);
        assert!(check_scoped_grant(&allow, ACCOUNT, b"src/file.rs").is_ok());
        assert_eq!(
            check_scoped_grant(&allow, ACCOUNT, b"src")
                .unwrap_err()
                .kind(),
            ConflictResolutionErrorKind::PolicyDefaultDeny
        );

        let deny = policy(vec![grant(1, b"src"), grant(2, b"src/**")]);
        assert!(check_scoped_grant(&deny, ACCOUNT, b"src").is_ok());
        assert_eq!(
            check_scoped_grant(&deny, ACCOUNT, b"src/file.rs")
                .unwrap_err()
                .kind(),
            ConflictResolutionErrorKind::PolicyHardDeny
        );
    }

    #[test]
    fn frozen_resolver_account_is_rejected() {
        let remote = retained();
        let resolution = resolution(PATH);
        let expected = expected();
        let mut facts = resolver();
        human_facts_mut(&mut facts).key.account_frozen_at_prestate = true;
        let policy = authorizing_policy();
        let profiles = ProfileSet::all();
        let error = authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &facts,
            &policy,
            &profiles,
        ))
        .unwrap_err();
        assert_eq!(
            error.kind(),
            ConflictResolutionErrorKind::ResolverKeyNotValid
        );
    }
}
