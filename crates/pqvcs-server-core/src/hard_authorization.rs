//! Hard authorization over a replayed policy and roster (task 2.10).
//!
//! This module is deliberately sans-I/O. The caller must have replayed the
//! authority journal to the exact pre-state, must supply the exact signed prior
//! policy decoded as [`Policy`], and must supply the actual merged tree delta
//! recomputed by the server. Client scope claims, requested path lists and
//! rename/source claims are never consulted as a substitute for that delta.
//!
//! The evaluator is conservative:
//!
//! - policy scope, domain, repository and epoch must match the exact pre-state;
//! - proposer accounts are excluded from the prior update committee before
//!   distinct accounts are counted;
//! - every key is projected from [`Prestate`], must belong to the claimed
//!   account, must be active, and must cover the whole acceptance interval;
//! - grant patterns are byte comparisons only; absence denies and a hard deny
//!   wins over every overlapping allow;
//! - both rename endpoints, symlinks, gitlinks and reserved path names are part
//!   of the actual delta, never hidden behind a client-declared scope;
//! - detector rules and detector service trust are unsupported in this core and
//!   deny rather than passing vacuously. Mandatory review likewise remains a
//!   denial outside the review companion; only task-5.1 review admission may
//!   evaluate review-purpose decisions for such a policy;
//! - a delegated agent, service, artifact-signer or unknown attribution can
//!   never be counted as a human decision, regardless of signature validity;
//! - signature quorum is reported separately from human-presence assurance. An
//!   isolated-human requirement is therefore never satisfied by ordinary device
//!   signatures.
//!
//! Signature verification itself is intentionally out of scope here. A
//! [`DecisionWitness`] is evidence whose signature and exact signed subject must
//! already have been verified by the endorsement/authority-event layer. This
//! module decides whether that verified evidence carries authority at the exact
//! replayed pre-state. Policy-update votes additionally must use the exact
//! voter `typedPK` key pinned by the prior signed policy and the admin approval
//! endorsement role; an otherwise valid account key is not a substitute.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::approval_basis::{
    evaluate_approval_basis, ApprovalBasisErrorKind, ApprovalBasisInput, ApprovalBasisReport,
    AssuranceEvidence, DecisionBasis,
};
pub use crate::approval_basis::{ApprovalAssurance, AssuranceLevel};
use crate::endorsement::Role;
use crate::error::ErrorClass;
use crate::identity_replay::{KeyIdDerivation, Prestate, ReplayedKey, PURPOSE_LAND};
use crate::identity_v2::PRINCIPAL_HUMAN;
use crate::metadata_admission::valid_path;
use crate::policy::{Policy, Rule};
use crate::rec_codec::{Reader, RecordErrorKind, TypedId};

/// Purpose bit for review decisions.
pub const PURPOSE_REVIEW_BIT: u64 = 4;
/// Purpose bit for hold decisions.
pub const PURPOSE_HOLD_BIT: u64 = 8;
/// Purpose bit for policy-update decisions.
pub const PURPOSE_POLICY_BIT: u64 = 16;

/// Why hard authorization refused or could not establish authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuthorizationErrorKind {
    /// The supplied tree delta is structurally inconsistent or contains a
    /// reserved/non-canonical path.
    MalformedDelta,
    /// The acceptance interval is inverted.
    InvalidWindow,
    /// The key is absent from the replayed roster.
    UnknownKey,
    /// The key is inactive, expired during the acceptance interval, or lacks a
    /// required purpose.
    KeyNotValid,
    /// The replayed key belongs to a different account.
    KeyAccountMismatch,
    /// A decision requires a human principal but the replayed key is a service
    /// or artifact-signer principal.
    NonHumanPrincipal,
    /// No matching grant allows the path: policy absence denies.
    DefaultDeny,
    /// A matching hard-deny grant denies the path.
    HardDeny,
    /// The typed policy is internally unsatisfiable or ambiguous even though it
    /// decoded.
    InvalidPolicy,
    /// The policy uses a feature this core cannot evaluate; the feature denies
    /// rather than passing vacuously.
    UnsupportedPolicyFeature,
    /// The policy epoch or successor chain is stale for the exact pre-state.
    StalePolicy,
    /// The policy domain or repository does not match the requested scope.
    PolicyScopeMismatch,
    /// A proposer, candidate author or relevant delegator attempted to approve
    /// its own subject.
    SelfApproval,
    /// A delegated agent, service, artifact-signer or unknown attribution was
    /// presented as a human decision.
    NonHumanDecision,
    /// A decision account is outside the eligible set replayed from prior
    /// policy.
    IneligibleApprover,
    /// The verified endorsement role does not match the decision purpose.
    WrongDecisionRole,
    /// The decision requirement is not present in the signed prior policy.
    RequirementMismatch,
    /// Fewer distinct eligible accounts approved than the signed threshold.
    InsufficientApprovals,
    /// A decision is not bound to the exact decision subject presented for
    /// evaluation.
    DecisionBindingMismatch,
    /// Assurance evidence is malformed, conflicts or is not bound to the exact
    /// decision, subject, key role and policy epoch.
    InvalidAssuranceEvidence,
    /// The evidence cannot establish the assurance required by policy.
    InsufficientAssurance,
}

impl AuthorizationErrorKind {
    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MalformedDelta => "ERR_AUTHZ_MALFORMED_DELTA",
            Self::InvalidWindow => "ERR_AUTHZ_INVALID_WINDOW",
            Self::UnknownKey => "ERR_AUTHZ_UNKNOWN_KEY",
            Self::KeyNotValid => "ERR_AUTHZ_KEY_NOT_VALID",
            Self::KeyAccountMismatch => "ERR_AUTHZ_KEY_ACCOUNT_MISMATCH",
            Self::NonHumanPrincipal => "ERR_AUTHZ_NON_HUMAN_PRINCIPAL",
            Self::DefaultDeny => "ERR_AUTHZ_DEFAULT_DENY",
            Self::HardDeny => "ERR_AUTHZ_HARD_DENY",
            Self::InvalidPolicy => "ERR_AUTHZ_INVALID_POLICY",
            Self::UnsupportedPolicyFeature => "ERR_AUTHZ_UNSUPPORTED_POLICY_FEATURE",
            Self::StalePolicy => "ERR_AUTHZ_STALE_POLICY",
            Self::PolicyScopeMismatch => "ERR_AUTHZ_POLICY_SCOPE_MISMATCH",
            Self::SelfApproval => "ERR_AUTHZ_SELF_APPROVAL",
            Self::NonHumanDecision => "ERR_AUTHZ_NON_HUMAN_DECISION",
            Self::IneligibleApprover => "ERR_AUTHZ_INELIGIBLE_APPROVER",
            Self::WrongDecisionRole => "ERR_AUTHZ_WRONG_DECISION_ROLE",
            Self::RequirementMismatch => "ERR_AUTHZ_REQUIREMENT_MISMATCH",
            Self::InsufficientApprovals => "ERR_AUTHZ_INSUFFICIENT_APPROVALS",
            Self::DecisionBindingMismatch => "ERR_AUTHZ_DECISION_BINDING",
            Self::InvalidAssuranceEvidence => "ERR_AUTHZ_INVALID_ASSURANCE_EVIDENCE",
            Self::InsufficientAssurance => "ERR_AUTHZ_INSUFFICIENT_ASSURANCE",
        }
    }

    /// The broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        match self {
            Self::MalformedDelta | Self::InvalidWindow | Self::InvalidPolicy => {
                ErrorClass::InvalidInput
            }
            Self::UnknownKey
            | Self::KeyNotValid
            | Self::KeyAccountMismatch
            | Self::NonHumanPrincipal
            | Self::SelfApproval
            | Self::NonHumanDecision
            | Self::IneligibleApprover
            | Self::WrongDecisionRole
            | Self::RequirementMismatch
            | Self::InsufficientApprovals
            | Self::DecisionBindingMismatch
            | Self::InvalidAssuranceEvidence
            | Self::InsufficientAssurance => ErrorClass::Authorization,
            Self::DefaultDeny
            | Self::HardDeny
            | Self::UnsupportedPolicyFeature
            | Self::StalePolicy
            | Self::PolicyScopeMismatch => ErrorClass::Policy,
        }
    }
}

/// Exact hard-authorization refusal.
///
/// `position` is the zero-based delta-entry, rule or decision index relevant to
/// the refusal. It is zero for scope-wide failures. No path, key material or
/// account bytes are exposed in the error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AuthorizationError {
    kind: AuthorizationErrorKind,
    position: usize,
}

impl AuthorizationError {
    const fn new(kind: AuthorizationErrorKind, position: usize) -> Self {
        Self { kind, position }
    }

    /// The refusal kind.
    pub const fn kind(self) -> AuthorizationErrorKind {
        self.kind
    }

    /// The zero-based item index relevant to the refusal, or zero for a
    /// scope-wide failure.
    pub const fn position(self) -> usize {
        self.position
    }

    /// The broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        self.kind.class()
    }

    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at item {}", self.code(), self.position)
    }
}

impl std::error::Error for AuthorizationError {}

/// Half-open acceptance interval in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AcceptanceWindow {
    /// Lower bound.
    pub lower_ms: u64,
    /// Upper bound. A key whose `not_after` is less than or equal to this
    /// value does not cover the interval.
    pub upper_ms: u64,
}

impl AcceptanceWindow {
    pub(crate) fn validate(self) -> Result<(), AuthorizationError> {
        if self.lower_ms > self.upper_ms {
            return Err(AuthorizationError::new(
                AuthorizationErrorKind::InvalidWindow,
                0,
            ));
        }
        Ok(())
    }
}

/// The exact pre-state policy scope expected by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PolicyScope {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Repository log, or `None` for a domain policy.
    pub repo: Option<[u8; 16]>,
    /// Policy epoch at the exact replayed pre-state.
    pub epoch: u64,
}

pub(crate) fn check_policy_scope(
    policy: &Policy,
    scope: PolicyScope,
) -> Result<(), AuthorizationError> {
    if policy.domain != scope.domain || policy.repo != scope.repo {
        return Err(AuthorizationError::new(
            AuthorizationErrorKind::PolicyScopeMismatch,
            0,
        ));
    }
    if policy.epoch != scope.epoch {
        return Err(AuthorizationError::new(
            AuthorizationErrorKind::StalePolicy,
            0,
        ));
    }
    Ok(())
}

/// Object type in the actual merged delta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TreeObjectKind {
    /// No object exists at that side of the change.
    Absent,
    /// Regular file bytes.
    Blob,
    /// Executable file.
    Executable,
    /// Symbolic link.
    Symlink,
    /// Gitlink/submodule entry.
    Gitlink,
    /// Directory entry.
    Directory,
}

impl TreeObjectKind {
    const fn absent(self) -> bool {
        matches!(self, Self::Absent)
    }
}

/// The kind of change represented by one actual delta entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeltaChange {
    /// Object added.
    Add,
    /// Existing object modified in place.
    Modify,
    /// Existing object deleted.
    Delete,
    /// Existing object renamed; both endpoints are evaluated.
    Rename,
}

/// One entry of the server-recomputed merged tree delta.
///
/// `path` is the post-image path, or the deletion path for a delete. For a
/// rename, `rename_source` is the exact pre-image path and both endpoints are
/// authorization subjects. `before_kind` and `after_kind` expose symlink and
/// gitlink entries even when the object is removed. The scan/evidence booleans
/// are typed facts produced by the server pipeline; they are not client scope
/// claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeDeltaEntry {
    /// Post-image path, or deletion path.
    pub path: Vec<u8>,
    /// Object kind before the change.
    pub before_kind: TreeObjectKind,
    /// Object kind after the change.
    pub after_kind: TreeObjectKind,
    /// Change kind.
    pub change: DeltaChange,
    /// Exact rename source. Present exactly for [`DeltaChange::Rename`].
    pub rename_source: Option<Vec<u8>>,
    /// Whether this entry is part of a backward/rewrite result.
    pub rewrite: bool,
    /// Whether required Tier-A secret evidence classified this entry positive.
    pub tier_a_secret: bool,
    /// Whether evidence required for this entry is missing.
    pub required_evidence_missing: bool,
}

/// The server-recomputed actual merged delta.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TreeDelta {
    /// Entries. Duplicate post-image paths are invalid.
    pub entries: Vec<TreeDeltaEntry>,
}

pub(crate) fn endpoint_matches(pattern: &[u8], path: &[u8]) -> bool {
    if pattern == b"**" {
        return true;
    }
    if let Some(directory) = pattern.strip_suffix(b"/**") {
        return path.len() > directory.len()
            && path.starts_with(directory)
            && path.get(directory.len()) == Some(&b'/');
    }
    pattern == path
}

fn entry_has_match(entry: &TreeDeltaEntry, pattern: &[u8]) -> bool {
    endpoint_matches(pattern, &entry.path)
        || entry
            .rename_source
            .as_ref()
            .is_some_and(|source| endpoint_matches(pattern, source))
}

pub(crate) fn validate_delta(delta: &TreeDelta) -> Result<(), AuthorizationError> {
    let mut paths = BTreeSet::new();
    for (index, entry) in delta.entries.iter().enumerate() {
        if !valid_path(&entry.path, false) || !paths.insert(entry.path.as_slice()) {
            return Err(AuthorizationError::new(
                AuthorizationErrorKind::MalformedDelta,
                index,
            ));
        }
        let rename = entry.change == DeltaChange::Rename;
        if rename != entry.rename_source.is_some() {
            return Err(AuthorizationError::new(
                AuthorizationErrorKind::MalformedDelta,
                index,
            ));
        }
        if let Some(source) = entry.rename_source.as_ref() {
            if !valid_path(source, false) || source == &entry.path {
                return Err(AuthorizationError::new(
                    AuthorizationErrorKind::MalformedDelta,
                    index,
                ));
            }
        }
        let shape = match entry.change {
            DeltaChange::Add => entry.before_kind.absent() && !entry.after_kind.absent(),
            DeltaChange::Modify => !entry.before_kind.absent() && !entry.after_kind.absent(),
            DeltaChange::Delete => !entry.before_kind.absent() && entry.after_kind.absent(),
            DeltaChange::Rename => !entry.before_kind.absent() && !entry.after_kind.absent(),
        };
        if !shape {
            return Err(AuthorizationError::new(
                AuthorizationErrorKind::MalformedDelta,
                index,
            ));
        }
    }
    Ok(())
}

/// Whether detector rules are rejected here or have already been evaluated by
/// the crate-internal quarantine composition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DetectorRuleMode {
    /// Detector rules are not supported by the caller.
    Unsupported,
    /// Every detector rule is evaluated by the quarantine-trigger composition
    /// before this authorization evaluator runs.
    EvaluatedExternally,
}

pub(crate) fn check_supported_policy(
    policy: &Policy,
    detector_mode: DetectorRuleMode,
    allow_mandatory_review: bool,
) -> Result<(), AuthorizationError> {
    let invalid = |_| AuthorizationError::new(AuthorizationErrorKind::InvalidPolicy, 0);
    let encoded = policy.encode().map_err(invalid)?;
    let decoded = Policy::decode(&encoded).map_err(invalid)?;
    if decoded != *policy {
        return Err(AuthorizationError::new(
            AuthorizationErrorKind::InvalidPolicy,
            0,
        ));
    }
    for (index, rule) in policy.rules.iter().enumerate() {
        let unsupported_detector =
            matches!(rule, Rule::Detector { .. }) && detector_mode == DetectorRuleMode::Unsupported;
        if unsupported_detector
            || matches!(rule, Rule::Service { usage: 3, .. })
            || (!allow_mandatory_review
                && matches!(
                    rule,
                    Rule::Hold {
                        review_required: true,
                        ..
                    }
                ))
        {
            return Err(AuthorizationError::new(
                AuthorizationErrorKind::UnsupportedPolicyFeature,
                index,
            ));
        }
    }
    policy
        .check_installable(detector_mode == DetectorRuleMode::EvaluatedExternally)
        .map_err(|error| {
            let kind = if error.kind == RecordErrorKind::NotEnabled {
                AuthorizationErrorKind::UnsupportedPolicyFeature
            } else {
                AuthorizationErrorKind::InvalidPolicy
            };
            AuthorizationError::new(kind, 0)
        })
}

pub(crate) fn valid_key(
    prestate: &Prestate,
    account: [u8; 16],
    key: [u8; 48],
    purpose_mask: u64,
    window: AcceptanceWindow,
    require_human: bool,
    position: usize,
) -> Result<ReplayedKey, AuthorizationError> {
    let facts = prestate
        .replayed_key(&key)
        .ok_or_else(|| AuthorizationError::new(AuthorizationErrorKind::UnknownKey, position))?;
    if facts.account != account {
        return Err(AuthorizationError::new(
            AuthorizationErrorKind::KeyAccountMismatch,
            position,
        ));
    }
    if require_human && facts.principal_kind != PRINCIPAL_HUMAN {
        return Err(AuthorizationError::new(
            AuthorizationErrorKind::NonHumanPrincipal,
            position,
        ));
    }
    if !facts.active
        || window.upper_ms >= facts.not_after_ms
        || facts.purposes & purpose_mask != purpose_mask
    {
        return Err(AuthorizationError::new(
            AuthorizationErrorKind::KeyNotValid,
            position,
        ));
    }
    Ok(facts)
}

/// Merge mode selected by policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MergeMode {
    /// UTF-8 text merge.
    TextUtf8,
    /// Opaque binary merge.
    BinaryOpaque,
    /// Always produce a conflict.
    ConflictAlways,
}

impl MergeMode {
    const fn from_u64(value: u64) -> Option<Self> {
        Some(match value {
            1 => Self::TextUtf8,
            2 => Self::BinaryOpaque,
            3 => Self::ConflictAlways,
            _ => return None,
        })
    }
}

/// The merge mode for one actual touched path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PathMergeMode {
    /// Actual touched path.
    pub path: Vec<u8>,
    /// Most specific applicable merge mode.
    pub mode: MergeMode,
}

fn merge_specificity(pattern: &[u8]) -> (u64, usize) {
    if pattern == b"**" {
        return (0, 0);
    }
    if let Some(directory) = pattern.strip_suffix(b"/**") {
        return (1, directory.len());
    }
    (2, pattern.len())
}

fn merge_mode_for(rules: &[Rule], path: &[u8]) -> Result<(MergeMode, usize), AuthorizationError> {
    let mut best: Option<(u64, usize, MergeMode, usize)> = None;
    let mut ambiguous = false;
    for (rule_index, rule) in rules.iter().enumerate() {
        let Rule::Merge { pattern, mode } = rule else {
            continue;
        };
        if !endpoint_matches(pattern, path) {
            continue;
        }
        let Some(mode) = MergeMode::from_u64(*mode) else {
            return Err(AuthorizationError::new(
                AuthorizationErrorKind::InvalidPolicy,
                rule_index,
            ));
        };
        let (class, width) = merge_specificity(pattern);
        let candidate = (class, width, mode, rule_index);
        if let Some((best_class, best_width, best_mode, _)) = best {
            if (class, width) > (best_class, best_width) {
                best = Some(candidate);
                ambiguous = false;
            } else if (class, width) == (best_class, best_width) && mode != best_mode {
                ambiguous = true;
            }
        } else {
            best = Some(candidate);
        }
    }
    if ambiguous {
        return Err(AuthorizationError::new(
            AuthorizationErrorKind::InvalidPolicy,
            0,
        ));
    }
    best.map(|(_, _, mode, rule_index)| (mode, rule_index))
        .ok_or_else(|| AuthorizationError::new(AuthorizationErrorKind::DefaultDeny, 0))
}

fn all_touched_paths(delta: &TreeDelta) -> BTreeSet<Vec<u8>> {
    let mut paths = BTreeSet::new();
    for entry in &delta.entries {
        paths.insert(entry.path.clone());
        if let Some(source) = entry.rename_source.as_ref() {
            paths.insert(source.clone());
        }
    }
    paths
}

fn merge_modes(
    rules: &[Rule],
    delta: &TreeDelta,
) -> Result<Vec<PathMergeMode>, AuthorizationError> {
    let mut out = Vec::new();
    for path in all_touched_paths(delta) {
        let (mode, _) = merge_mode_for(rules, &path)?;
        out.push(PathMergeMode { path, mode });
    }
    Ok(out)
}

fn check_grants(
    rules: &[Rule],
    account: [u8; 16],
    delta: &TreeDelta,
) -> Result<(), AuthorizationError> {
    for (entry_index, entry) in delta.entries.iter().enumerate() {
        let mut paths = Vec::with_capacity(2);
        paths.push(entry.path.as_slice());
        if let Some(source) = entry.rename_source.as_ref() {
            paths.push(source.as_slice());
        }
        for path in paths {
            let mut allow = false;
            let mut deny = false;
            for rule in rules {
                let Rule::Grant {
                    purpose,
                    account: granted,
                    pattern,
                    effect,
                } = rule
                else {
                    continue;
                };
                if *purpose != PURPOSE_LAND
                    || *granted != account
                    || !endpoint_matches(pattern, path)
                {
                    continue;
                }
                if *effect == 2 {
                    deny = true;
                } else if *effect == 1 {
                    allow = true;
                }
            }
            if deny {
                return Err(AuthorizationError::new(
                    AuthorizationErrorKind::HardDeny,
                    entry_index,
                ));
            }
            if !allow {
                return Err(AuthorizationError::new(
                    AuthorizationErrorKind::DefaultDeny,
                    entry_index,
                ));
            }
        }
    }
    Ok(())
}

/// Hold trigger defined by policy rule kind 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HoldTrigger {
    /// Actual deleted-entry count reached the configured positive parameter.
    MassDelete,
    /// A protected path was touched.
    ProtectedPath,
    /// A CI path was touched.
    CiPath,
    /// Backward/rewrite content was present.
    Rewrite,
    /// Tier-A secret evidence was present.
    Secret,
    /// Required evidence was missing.
    MissingEvidence,
}

impl HoldTrigger {
    pub(crate) const fn from_u64(value: u64) -> Option<Self> {
        Some(match value {
            1 => Self::MassDelete,
            2 => Self::ProtectedPath,
            3 => Self::CiPath,
            4 => Self::Rewrite,
            5 => Self::Secret,
            6 => Self::MissingEvidence,
            _ => return None,
        })
    }
}

/// One hold rule that fired against the actual delta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldRequirement {
    /// Zero-based policy rule index.
    pub rule_index: usize,
    /// Trigger that fired.
    pub trigger: HoldTrigger,
    /// Required distinct eligible-account threshold for this rule.
    pub threshold: u64,
    /// Eligible accounts copied from the signed prior policy.
    pub eligible: Vec<[u8; 16]>,
    /// Required assurance.
    pub assurance: AssuranceLevel,
    /// Rule time-to-live in milliseconds.
    pub ttl_ms: u64,
    /// Whether review is mandatory.
    pub review_required: bool,
    /// Actual matched paths, including both rename endpoints when applicable.
    pub matched_paths: Vec<Vec<u8>>,
}

fn matched_paths(entry: &TreeDeltaEntry, pattern: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if endpoint_matches(pattern, &entry.path) {
        out.push(entry.path.clone());
    }
    if let Some(source) = entry.rename_source.as_ref() {
        if endpoint_matches(pattern, source) {
            out.push(source.clone());
        }
    }
    out
}

fn hold_fires(
    trigger: HoldTrigger,
    pattern: &[u8],
    parameter: u64,
    delta: &TreeDelta,
) -> Option<Vec<Vec<u8>>> {
    let mut matched = BTreeSet::new();
    if trigger == HoldTrigger::MassDelete {
        let mut count = 0u64;
        for entry in &delta.entries {
            if entry.change == DeltaChange::Delete && endpoint_matches(pattern, &entry.path) {
                count = count.saturating_add(1);
                matched.insert(entry.path.clone());
            }
        }
        return (count >= parameter).then(|| matched.into_iter().collect());
    }
    for entry in &delta.entries {
        let fires = match trigger {
            HoldTrigger::MassDelete => false,
            HoldTrigger::ProtectedPath | HoldTrigger::CiPath => entry_has_match(entry, pattern),
            HoldTrigger::Rewrite => entry.rewrite && entry_has_match(entry, pattern),
            HoldTrigger::Secret => entry.tier_a_secret && entry_has_match(entry, pattern),
            HoldTrigger::MissingEvidence => {
                entry.required_evidence_missing && entry_has_match(entry, pattern)
            }
        };
        if fires {
            for path in matched_paths(entry, pattern) {
                matched.insert(path);
            }
        }
    }
    (!matched.is_empty()).then(|| matched.into_iter().collect())
}

fn evaluate_holds(
    rules: &[Rule],
    delta: &TreeDelta,
) -> Result<Vec<HoldRequirement>, AuthorizationError> {
    let mut out = Vec::new();
    for (rule_index, rule) in rules.iter().enumerate() {
        let Rule::Hold {
            trigger,
            pattern,
            parameter,
            threshold,
            eligible,
            assurance,
            ttl_ms,
            review_required,
        } = rule
        else {
            continue;
        };
        let Some(trigger) = HoldTrigger::from_u64(*trigger) else {
            return Err(AuthorizationError::new(
                AuthorizationErrorKind::InvalidPolicy,
                rule_index,
            ));
        };
        let Some(assurance) = AssuranceLevel::from_u64(*assurance) else {
            return Err(AuthorizationError::new(
                AuthorizationErrorKind::InvalidPolicy,
                rule_index,
            ));
        };
        if let Some(paths) = hold_fires(trigger, pattern, *parameter, delta) {
            out.push(HoldRequirement {
                rule_index,
                trigger,
                threshold: *threshold,
                eligible: eligible.clone(),
                assurance,
                ttl_ms: *ttl_ms,
                review_required: *review_required,
                matched_paths: paths,
            });
        }
    }
    Ok(out)
}

/// Policy decision for one actual merged delta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    /// Every actual touched endpoint is authorized and no hold trigger fired.
    Allowed {
        /// Most-specific merge mode for each touched path.
        merge_modes: Vec<PathMergeMode>,
    },
    /// Every endpoint is grant-authorized, but one or more hold triggers fired.
    /// Multiple triggers are conjunctive: each requirement must be satisfied by
    /// its own threshold before release.
    Held {
        /// Every fired rule.
        requirements: Vec<HoldRequirement>,
        /// Strongest required assurance across all fired rules.
        assurance: AssuranceLevel,
        /// Earliest expiry duration across all fired rules.
        ttl_ms: u64,
        /// Whether any fired rule requires review.
        review_required: bool,
        /// Lowest-numbered triggered reason, for deterministic receipt encoding.
        reason: HoldTrigger,
        /// Most-specific merge mode for each touched path.
        merge_modes: Vec<PathMergeMode>,
    },
}

/// Input for land authorization.
#[derive(Debug, Clone, Copy)]
pub struct LandAuthorizationInput<'a> {
    /// Exact replayed journal/roster pre-state.
    pub prestate: &'a Prestate,
    /// Exact signed prior policy preimage.
    pub policy: &'a Policy,
    /// Expected pre-state domain/repo/epoch binding.
    pub scope: PolicyScope,
    /// Account exercising the land grant.
    pub actor_account: [u8; 16],
    /// Key exercising the land grant.
    pub actor_key: [u8; 48],
    /// Acceptance interval.
    pub window: AcceptanceWindow,
    /// Server-recomputed actual merged delta.
    pub delta: &'a TreeDelta,
}

fn strongest_hold_decision(
    requirements: Vec<HoldRequirement>,
    merge_modes: Vec<PathMergeMode>,
) -> Result<PolicyDecision, AuthorizationError> {
    let mut assurance: Option<AssuranceLevel> = None;
    let mut ttl_ms: Option<u64> = None;
    let mut review_required = false;
    let mut reason: Option<HoldTrigger> = None;
    for requirement in &requirements {
        assurance =
            Some(assurance.map_or(requirement.assurance, |old| old.max(requirement.assurance)));
        ttl_ms = Some(ttl_ms.map_or(requirement.ttl_ms, |old| old.min(requirement.ttl_ms)));
        review_required |= requirement.review_required;
        reason = Some(reason.map_or(requirement.trigger, |old| old.min(requirement.trigger)));
    }
    let (Some(assurance), Some(ttl_ms), Some(reason)) = (assurance, ttl_ms, reason) else {
        return Err(AuthorizationError::new(
            AuthorizationErrorKind::InvalidPolicy,
            0,
        ));
    };
    Ok(PolicyDecision::Held {
        requirements,
        assurance,
        ttl_ms,
        review_required,
        reason,
        merge_modes,
    })
}

fn evaluate_land_authorization_impl(
    input: LandAuthorizationInput<'_>,
    detector_mode: DetectorRuleMode,
) -> Result<PolicyDecision, AuthorizationError> {
    input.window.validate()?;
    check_policy_scope(input.policy, input.scope)?;
    check_supported_policy(input.policy, detector_mode, false)?;
    validate_delta(input.delta)?;
    valid_key(
        input.prestate,
        input.actor_account,
        input.actor_key,
        PURPOSE_LAND,
        input.window,
        false,
        0,
    )?;
    check_grants(
        input.policy.rules.as_slice(),
        input.actor_account,
        input.delta,
    )?;
    let merge_modes = merge_modes(input.policy.rules.as_slice(), input.delta)?;
    let requirements = evaluate_holds(input.policy.rules.as_slice(), input.delta)?;
    if requirements.is_empty() {
        Ok(PolicyDecision::Allowed { merge_modes })
    } else {
        strongest_hold_decision(requirements, merge_modes)
    }
}

/// Evaluates land authorization using only the replayed prior policy/roster
/// and the actual merged delta. Detector rules remain unsupported at this
/// boundary: callers must use the quarantine-trigger composition rather than
/// treating an unevaluated detector as clean.
pub fn evaluate_land_authorization(
    input: LandAuthorizationInput<'_>,
) -> Result<PolicyDecision, AuthorizationError> {
    evaluate_land_authorization_impl(input, DetectorRuleMode::Unsupported)
}

/// Evaluates land authorization after the crate-internal quarantine-trigger
/// composition has evaluated every detector rule. This is deliberately not
/// public: an external caller cannot use it to bypass detector evaluation.
pub(crate) fn evaluate_land_authorization_with_evaluated_detectors(
    input: LandAuthorizationInput<'_>,
) -> Result<PolicyDecision, AuthorizationError> {
    evaluate_land_authorization_impl(input, DetectorRuleMode::EvaluatedExternally)
}

/// Attribution carried by verified authorship/delegation ancestry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DecisionAttribution {
    /// Direct human-device authorship.
    Human,
    /// Delegated-agent authorship; the account is the relevant delegator.
    Agent {
        /// Relevant delegator account.
        delegator_account: [u8; 16],
    },
    /// Service-principal authorship.
    Service,
    /// Artifact-signer authorship.
    ArtifactSigner,
    /// Unknown or ambiguous authorship. It is never treated as human.
    Unknown,
}

/// One signature-verified affirmative decision witness.
///
/// The signature itself, exact subject bytes, generation and event scope must
/// already have been verified. This type carries only the facts needed for the
/// authority decision.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DecisionWitness {
    /// Account asserted by the verified decision.
    pub account: [u8; 16],
    /// Key that signed the decision.
    pub key: [u8; 48],
    /// Endorsement role verified for the exact signed subject.
    pub role: Role,
    /// Verified authorship/delegation ancestry.
    pub attribution: DecisionAttribution,
    /// Typed ID of the exact signed approval/decision payload.
    pub decision_id: TypedId,
    /// Typed ID of the exact decision subject.
    pub subject_id: TypedId,
}

/// Decision purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DecisionPurpose {
    /// Review decision.
    Review,
    /// Hold release decision.
    Hold,
    /// Policy-update decision.
    Policy,
}

impl DecisionPurpose {
    /// The identity/v2 purpose bit required on the signing key.
    pub const fn bit(self) -> u64 {
        match self {
            Self::Review => PURPOSE_REVIEW_BIT,
            Self::Hold => PURPOSE_HOLD_BIT,
            Self::Policy => PURPOSE_POLICY_BIT,
        }
    }

    /// Endorsement role required for this decision purpose.
    pub const fn required_role(self) -> Role {
        match self {
            Self::Review | Self::Hold => Role::OriginalSubject,
            Self::Policy => Role::AdminApprove,
        }
    }
}

/// A decision requirement derived from signed prior policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionRequirement {
    /// Distinct eligible-account threshold.
    pub threshold: u64,
    /// Eligible accounts.
    pub eligible: Vec<[u8; 16]>,
    /// Required assurance.
    pub assurance: AssuranceLevel,
    /// Required key purpose.
    pub purpose: DecisionPurpose,
}

/// Involvement facts used to exclude self-approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Involvement {
    /// Account that proposed the subject.
    pub proposer_account: [u8; 16],
    /// Account that authored the subject. For unknown or ambiguous authorship
    /// the caller must use the most conservative possible author/delegator
    /// account rather than omitting the exclusion.
    pub author_account: [u8; 16],
    /// Relevant delegator account, when delegation ancestry exists.
    pub delegator_account: Option<[u8; 16]>,
}

impl Involvement {
    pub(crate) fn includes(&self, account: [u8; 16]) -> bool {
        account == self.proposer_account
            || account == self.author_account
            || self.delegator_account == Some(account)
    }
}

/// Input for evaluating affirmative human decisions.
#[derive(Debug, Clone)]
pub struct DecisionEvaluationInput<'a> {
    /// Exact replayed journal/roster pre-state.
    pub prestate: &'a Prestate,
    /// Exact signed prior policy preimage.
    pub policy: &'a Policy,
    /// Expected pre-state domain/repo/epoch binding.
    pub scope: PolicyScope,
    /// Requirement derived from that exact policy.
    pub requirement: &'a DecisionRequirement,
    /// Involvement exclusions.
    pub involvement: Involvement,
    /// Acceptance interval.
    pub window: AcceptanceWindow,
    /// Typed ID of the exact subject all decisions must approve.
    pub subject_id: TypedId,
    /// Signature-verified affirmative decisions.
    pub decisions: &'a [DecisionWitness],
    /// Exact authenticated assurance-evidence closure for these decisions.
    /// Ordinary signatures need no entry here; entries are required only for
    /// isolated-device evidence. Branch-B independent-account assurance uses
    /// the already authority-filtered distinct-account facts.
    pub assurance_evidence: &'a [AssuranceEvidence],
}

/// A successful human-decision evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionOutcome {
    /// Distinct eligible accounts replayed from prior policy.
    pub eligible_accounts: Vec<[u8; 16]>,
    /// Distinct eligible accounts counted toward quorum.
    pub counted_accounts: Vec<[u8; 16]>,
    /// Assurance established by the evidence, reported independently of the
    /// numerical quorum.
    pub approval_assurance: ApprovalAssurance,
}

/// Detailed human-decision evaluation. Unlike [`DecisionOutcome`], this form
/// remains available when the assurance floor is unmet, so callers can report
/// the lower supported outcome distinctly from authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionEvaluation {
    /// Numerical quorum and eligibility outcome.
    pub outcome: DecisionOutcome,
    /// Evidence-bound assurance basis and satisfaction.
    pub basis: ApprovalBasisReport,
}

fn usize_as_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

struct DecisionSetInput<'a> {
    prestate: &'a Prestate,
    requirement: &'a DecisionRequirement,
    involvement: Involvement,
    window: AcceptanceWindow,
    policy_epoch: u64,
    subject_id: &'a TypedId,
    decisions: &'a [DecisionWitness],
    assurance_evidence: &'a [AssuranceEvidence],
    allow_carried_review: bool,
    pinned_keys: Option<&'a BTreeMap<[u8; 16], BTreeSet<[u8; 48]>>>,
}

fn evaluate_decision_set(
    input: DecisionSetInput<'_>,
) -> Result<DecisionEvaluation, AuthorizationError> {
    let prestate = input.prestate;
    let requirement = input.requirement;
    let involvement = input.involvement;
    let window = input.window;
    let decisions = input.decisions;
    let pinned_keys = input.pinned_keys;
    let mut eligible_set = BTreeSet::new();
    for account in &requirement.eligible {
        eligible_set.insert(*account);
    }
    if requirement.threshold == 0 || usize_as_u64(eligible_set.len()) < requirement.threshold {
        return Err(AuthorizationError::new(
            AuthorizationErrorKind::InvalidPolicy,
            0,
        ));
    }

    let mut counted = BTreeSet::new();
    for (index, decision) in decisions.iter().enumerate() {
        if decision.role != requirement.purpose.required_role() {
            return Err(AuthorizationError::new(
                AuthorizationErrorKind::WrongDecisionRole,
                index,
            ));
        }
        if decision.attribution != DecisionAttribution::Human {
            return Err(AuthorizationError::new(
                AuthorizationErrorKind::NonHumanDecision,
                index,
            ));
        }
        if involvement.includes(decision.account) {
            return Err(AuthorizationError::new(
                AuthorizationErrorKind::SelfApproval,
                index,
            ));
        }
        if !eligible_set.contains(&decision.account) {
            return Err(AuthorizationError::new(
                AuthorizationErrorKind::IneligibleApprover,
                index,
            ));
        }
        valid_key(
            prestate,
            decision.account,
            decision.key,
            requirement.purpose.bit(),
            window,
            true,
            index,
        )?;
        if let Some(pinned) = pinned_keys {
            let eligible_keys = pinned.get(&decision.account).ok_or_else(|| {
                AuthorizationError::new(AuthorizationErrorKind::IneligibleApprover, index)
            })?;
            if !eligible_keys.contains(&decision.key) {
                return Err(AuthorizationError::new(
                    AuthorizationErrorKind::IneligibleApprover,
                    index,
                ));
            }
        }
        counted.insert(decision.account);
    }
    if usize_as_u64(counted.len()) < requirement.threshold {
        return Err(AuthorizationError::new(
            AuthorizationErrorKind::InsufficientApprovals,
            0,
        ));
    }
    let decision_basis: Vec<DecisionBasis> = decisions
        .iter()
        .map(|decision| DecisionBasis {
            account: decision.account,
            key: decision.key,
            key_role: decision.role,
            decision_id: decision.decision_id.clone(),
            subject_id: decision.subject_id.clone(),
        })
        .collect();
    let evaluate_basis = if input.allow_carried_review {
        crate::approval_basis::evaluate_carried_review_basis
    } else {
        evaluate_approval_basis
    };
    let basis = evaluate_basis(ApprovalBasisInput {
        subject_id: input.subject_id,
        policy_epoch: input.policy_epoch,
        threshold: requirement.threshold,
        required: requirement.assurance,
        decisions: decision_basis.as_slice(),
        evidence: input.assurance_evidence,
    })
    .map_err(approval_basis_authorization_error)?;
    let approval_assurance = basis.established;
    Ok(DecisionEvaluation {
        outcome: DecisionOutcome {
            eligible_accounts: eligible_set.into_iter().collect(),
            counted_accounts: counted.into_iter().collect(),
            approval_assurance,
        },
        basis,
    })
}

pub(crate) fn approval_basis_authorization_error(
    error: crate::approval_basis::ApprovalBasisError,
) -> AuthorizationError {
    let kind = match error.kind {
        ApprovalBasisErrorKind::DecisionBindingMismatch => {
            AuthorizationErrorKind::DecisionBindingMismatch
        }
        ApprovalBasisErrorKind::InvalidInput => AuthorizationErrorKind::InvalidPolicy,
        ApprovalBasisErrorKind::MalformedEvidence
        | ApprovalBasisErrorKind::EvidenceBindingMismatch => {
            AuthorizationErrorKind::InvalidAssuranceEvidence
        }
    };
    AuthorizationError::new(kind, error.position)
}

pub(crate) fn requirement_in_policy(policy: &Policy, requirement: &DecisionRequirement) -> bool {
    if requirement.purpose == DecisionPurpose::Policy {
        return false;
    }
    policy.rules.iter().any(|rule| {
        let Rule::Hold {
            threshold,
            eligible,
            assurance,
            review_required,
            ..
        } = rule
        else {
            return false;
        };
        (*review_required == (requirement.purpose == DecisionPurpose::Review))
            && *threshold == requirement.threshold
            && eligible == &requirement.eligible
            && *assurance == requirement.assurance.as_u64()
    })
}

/// Evaluates affirmative decisions against a requirement that must be present
/// verbatim in the signed prior policy. Policy-update quorum uses
/// [`authorize_policy_update`], whose committee derivation is separate.
pub fn evaluate_human_decision_basis(
    input: DecisionEvaluationInput<'_>,
) -> Result<DecisionEvaluation, AuthorizationError> {
    evaluate_human_decision_basis_impl(input, false)
}

// Only the gated journal reducer may accept mandatory review or carried subjects.
pub(crate) fn evaluate_review_decision_basis(
    input: DecisionEvaluationInput<'_>,
) -> Result<DecisionEvaluation, AuthorizationError> {
    evaluate_human_decision_basis_impl(input, true)
}

fn evaluate_human_decision_basis_impl(
    input: DecisionEvaluationInput<'_>,
    allow_review: bool,
) -> Result<DecisionEvaluation, AuthorizationError> {
    input.window.validate()?;
    check_policy_scope(input.policy, input.scope)?;
    check_supported_policy(input.policy, DetectorRuleMode::Unsupported, allow_review)?;
    if !requirement_in_policy(input.policy, input.requirement) {
        return Err(AuthorizationError::new(
            AuthorizationErrorKind::RequirementMismatch,
            0,
        ));
    }
    evaluate_decision_set(DecisionSetInput {
        prestate: input.prestate,
        requirement: input.requirement,
        involvement: input.involvement,
        window: input.window,
        policy_epoch: input.scope.epoch,
        subject_id: &input.subject_id,
        decisions: input.decisions,
        assurance_evidence: input.assurance_evidence,
        allow_carried_review: allow_review,
        pinned_keys: None,
    })
}

/// Evaluates affirmative decisions and refuses when the signed assurance floor
/// is unmet. Use [`evaluate_human_decision_basis`] when the caller needs the
/// lower supported outcome for a policy receipt, CLI or JSON report.
pub fn evaluate_human_decisions(
    input: DecisionEvaluationInput<'_>,
) -> Result<DecisionOutcome, AuthorizationError> {
    let evaluation = evaluate_human_decision_basis(input)?;
    if !evaluation.basis.satisfaction.is_satisfied() {
        return Err(AuthorizationError::new(
            AuthorizationErrorKind::InsufficientAssurance,
            0,
        ));
    }
    Ok(evaluation.outcome)
}

/// Input for authorizing a policy successor.
#[derive(Debug, Clone)]
pub struct PolicyUpdateInput<'a> {
    /// Exact replayed journal/roster pre-state.
    pub prestate: &'a Prestate,
    /// Exact signed prior policy preimage.
    pub prior_policy: &'a Policy,
    /// Expected pre-state domain/repo/epoch binding.
    pub scope: PolicyScope,
    /// Candidate successor policy.
    pub candidate: &'a Policy,
    /// Native hash of the exact prior policy payload, supplied by the caller's
    /// pinned hash implementation.
    pub prior_policy_digest: &'a [u8],
    /// Acceptance interval.
    pub window: AcceptanceWindow,
    /// Typed ID of the exact candidate policy subject being approved.
    pub subject_id: TypedId,
    /// Signature-verified affirmative policy decisions.
    pub decisions: &'a [DecisionWitness],
}

fn voter_key_id<K: KeyIdDerivation + ?Sized>(
    typed_pk: &[u8],
    keys: &K,
    position: usize,
) -> Result<[u8; 48], AuthorizationError> {
    let invalid = |_| AuthorizationError::new(AuthorizationErrorKind::InvalidPolicy, position);
    let mut reader = Reader::new(typed_pk);
    let algorithm = reader.b().map_err(invalid)?;
    let public = reader.b().map_err(invalid)?;
    reader.finish().map_err(invalid)?;
    keys.key_id(algorithm.bytes, public.bytes)
        .ok_or_else(|| AuthorizationError::new(AuthorizationErrorKind::InvalidPolicy, position))
}

fn governance_eligible<K: KeyIdDerivation + ?Sized>(
    prior: &Policy,
    proposer: [u8; 16],
    keys: &K,
) -> Result<BTreeMap<[u8; 16], BTreeSet<[u8; 48]>>, AuthorizationError> {
    let mut accounts: BTreeMap<[u8; 16], BTreeSet<[u8; 48]>> = BTreeMap::new();
    for (index, voter) in prior.voters.iter().enumerate() {
        if voter.role != 1 || voter.account == proposer {
            continue;
        }
        let key_id = voter_key_id(&voter.typed_pk, keys, index)?;
        accounts.entry(voter.account).or_default().insert(key_id);
    }
    Ok(accounts)
}

/// Authorizes a policy successor using only the signed prior policy and the
/// pre-state roster. The candidate's own voter list never contributes votes.
pub fn authorize_policy_update<K: KeyIdDerivation + ?Sized>(
    input: PolicyUpdateInput<'_>,
    keys: &K,
) -> Result<DecisionOutcome, AuthorizationError> {
    input.window.validate()?;
    check_policy_scope(input.prior_policy, input.scope)?;
    check_supported_policy(input.prior_policy, DetectorRuleMode::Unsupported, false)?;
    check_supported_policy(input.candidate, DetectorRuleMode::Unsupported, false)?;
    input
        .candidate
        .check_successor(input.prior_policy, input.prior_policy_digest)
        .map_err(|error| {
            let kind = match error.kind {
                RecordErrorKind::MonotonicityViolation => AuthorizationErrorKind::StalePolicy,
                RecordErrorKind::ScopeMismatch => AuthorizationErrorKind::PolicyScopeMismatch,
                _ => AuthorizationErrorKind::InvalidPolicy,
            };
            AuthorizationError::new(kind, 0)
        })?;

    let proposer = input.candidate.proposer_account;
    valid_key(
        input.prestate,
        proposer,
        input.candidate.proposer_key,
        PURPOSE_POLICY_BIT,
        input.window,
        true,
        0,
    )?;
    let pinned = governance_eligible(input.prior_policy, proposer, keys)?;
    let eligible = pinned.keys().copied().collect();
    let requirement = DecisionRequirement {
        threshold: input.prior_policy.update_threshold,
        eligible,
        assurance: AssuranceLevel::Cooperative,
        purpose: DecisionPurpose::Policy,
    };
    let involvement = Involvement {
        proposer_account: proposer,
        author_account: proposer,
        delegator_account: None,
    };
    let evaluation = evaluate_decision_set(DecisionSetInput {
        prestate: input.prestate,
        requirement: &requirement,
        involvement,
        window: input.window,
        policy_epoch: input.scope.epoch,
        subject_id: &input.subject_id,
        decisions: input.decisions,
        assurance_evidence: &[],
        allow_carried_review: false,
        pinned_keys: Some(&pinned),
    })?;
    Ok(evaluation.outcome)
}

#[cfg(test)]
pub(crate) mod tests {
    // Feature: m4-server-core, Property AT-14/AT-15/AT-16/AT-A-HUM: hard authorization
    use super::*;
    use crate::authority_event;
    use crate::config::ProfileSet;
    use crate::id::AuthorityDomainId;
    use crate::identity_replay::{replay_prefix, IdentityDelta, JournalEventInput, ReplayConfig};
    use crate::identity_v2::{self, PRINCIPAL_SERVICE};
    use crate::policy::Voter;
    use crate::wire::testenc as e;

    const DOMAIN: [u8; 16] = [0xd0; 16];
    const JLOG: [u8; 16] = [0x10; 16];
    const ILOG: [u8; 16] = [0x1d; 16];
    const REPO: [u8; 16] = [0x20; 16];
    const SHA384: &[u8] = b"sha384";
    const PROPOSER: u8 = 0xac;
    const VOTER1: u8 = 0xb1;
    const VOTER2: u8 = 0xb2;
    const SERVICE: u8 = 0x51;

    pub(crate) fn account(seed: u8) -> [u8; 16] {
        [seed; 16]
    }

    pub(crate) fn key(seed: u8) -> [u8; 48] {
        [seed; 48]
    }

    fn h(data: &[u8]) -> Vec<u8> {
        let mut out = [0u8; 48];
        for (index, byte) in data.iter().enumerate() {
            let slot = index % 48;
            out[slot] = out[slot]
                .wrapping_add(*byte)
                .wrapping_add((index % 251) as u8)
                .wrapping_add(1);
        }
        out.to_vec()
    }

    fn digest(algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
        (algorithm == SHA384).then(|| h(bytes))
    }

    fn key_id(_algorithm: &[u8], public: &[u8]) -> Option<[u8; 48]> {
        if public.len() < 48 {
            return None;
        }
        let mut out = [0u8; 48];
        out.copy_from_slice(&public[..48]);
        Some(out)
    }

    fn merkle(leaves: &[&[u8]]) -> Vec<u8> {
        match leaves.len() {
            0 => h(b""),
            1 => {
                let mut input = vec![0u8];
                input.extend_from_slice(leaves[0]);
                h(&input)
            }
            n => {
                let mut split = 1usize;
                while split * 2 < n {
                    split *= 2;
                }
                let mut input = vec![1u8];
                input.extend_from_slice(&merkle(&leaves[..split]));
                input.extend_from_slice(&merkle(&leaves[split..]));
                h(&input)
            }
        }
    }

    fn typed_inner(public: &[u8]) -> Vec<u8> {
        [e::b(b"ML-DSA-87"), e::b(public)].concat()
    }

    fn typed(public: &[u8]) -> Vec<u8> {
        e::b(&typed_inner(public))
    }

    fn nested_recovery() -> Vec<u8> {
        [
            e::u(1),
            e::u(0),
            e::u(0),
            e::list(&[]),
            e::b(b""),
            e::b(b""),
        ]
        .concat()
    }

    fn nested_roster() -> Vec<u8> {
        [
            e::d(0x44),
            e::b(b"publication-origin"),
            e::u(0),
            e::u(0),
            e::u(1),
            e::list(&[]),
        ]
        .concat()
    }

    fn genesis_event() -> Vec<u8> {
        [
            authority_event::TAG.to_vec(),
            e::u(0),
            e::d(0xd0),
            e::u(0),
            e::b(b""),
            e::d(0x10),
            e::d(0x1d),
            e::b(b"pqvcs-profile-strict-v1"),
            e::b(SHA384),
            e::b(b"pqvcs-profile-strict-v1"),
            e::b(b"ML-DSA-87"),
            e::b(&[0x77; 48]),
            e::k(0x99),
            e::b(b"test-region"),
            e::b(&nested_recovery()),
            e::b(b"initial-policy"),
            e::list(&[]),
            e::b(b"publication-origin"),
            e::k(0x77),
            e::u(2),
            e::list(&[]),
            e::u(100),
            e::d(0xac),
            e::k(0x99),
            typed(&[0x99; 48]),
            e::u(0),
            e::b(&nested_roster()),
            e::u(1),
        ]
        .concat()
    }

    fn enroll_subject(
        account_seed: u8,
        lineage_seed: u8,
        key_seed: u8,
        purposes: u64,
        principal: u64,
    ) -> Vec<u8> {
        [
            identity_v2::TAG.to_vec(),
            e::sh_strict(key_seed),
            e::d(0xd0),
            e::d(0x1d),
            e::d(account_seed),
            e::d(lineage_seed),
            e::u(0),
            e::u(1),
            e::u(2),
            e::u(0),
            e::k(key_seed),
            typed(&key(key_seed)),
            e::u(principal),
            e::u(purposes),
            e::u(9_000),
            e::b(b""),
            e::b(b""),
            e::list(&[]),
            vec![0],
        ]
        .concat()
    }

    fn projection_prefix(event_type: u64, seq: u64, prev: &[u8]) -> Vec<u8> {
        [
            authority_event::TAG.to_vec(),
            e::u(event_type),
            e::d(0xd0),
            e::u(seq),
            e::b(prev),
        ]
        .concat()
    }

    fn identity_event(
        seq: u64,
        prev: &[u8],
        subject: &[u8],
        leaf: &[u8],
        identity_size: u64,
        identity_root: &[u8],
    ) -> Vec<u8> {
        [
            projection_prefix(1, seq, prev),
            e::d(0x10),
            e::d(0x01),
            e::k(0x0a),
            e::b(&h(subject)),
            e::d(0),
            e::b(&[0u8; 48]),
            e::b(&[0u8; 48]),
            e::u(identity_size),
            e::b(&h(leaf)),
            e::u(identity_size),
            e::b(identity_root),
            e::b(&h(b"policy")),
            e::b(&h(b"decision")),
            e::b(&h(b"evidence")),
            e::b(&h(b"objects")),
            e::k(0x77),
            e::u(100),
        ]
        .concat()
    }

    fn header_digest(payload: &[u8]) -> Vec<u8> {
        h(&payload[..113])
    }

    struct RosterFixture {
        events: Vec<Vec<u8>>,
        subjects: Vec<Vec<u8>>,
        leaves: Vec<Vec<u8>>,
    }

    fn roster_fixture() -> RosterFixture {
        let specs = [
            (
                PROPOSER,
                0x11,
                PROPOSER,
                PURPOSE_LAND | PURPOSE_POLICY_BIT | PURPOSE_HOLD_BIT | PURPOSE_REVIEW_BIT,
                identity_v2::PRINCIPAL_HUMAN,
            ),
            (
                VOTER1,
                0x21,
                VOTER1,
                PURPOSE_POLICY_BIT | PURPOSE_HOLD_BIT | PURPOSE_REVIEW_BIT,
                identity_v2::PRINCIPAL_HUMAN,
            ),
            (
                VOTER2,
                0x22,
                VOTER2,
                PURPOSE_POLICY_BIT | PURPOSE_HOLD_BIT | PURPOSE_REVIEW_BIT,
                identity_v2::PRINCIPAL_HUMAN,
            ),
            (
                SERVICE,
                0x31,
                SERVICE,
                PURPOSE_POLICY_BIT | PURPOSE_HOLD_BIT | PURPOSE_REVIEW_BIT,
                PRINCIPAL_SERVICE,
            ),
        ];
        let genesis = genesis_event();
        let mut events = vec![genesis.clone()];
        let mut subjects = Vec::new();
        let mut leaves = Vec::new();
        let mut leaf_data: Vec<Vec<u8>> = Vec::new();
        let mut identity_root = h(b"");
        let mut previous = header_digest(&genesis);
        for (offset, (account_seed, lineage_seed, key_seed, purposes, principal)) in
            specs.iter().enumerate()
        {
            let subject = enroll_subject(
                *account_seed,
                *lineage_seed,
                *key_seed,
                *purposes,
                *principal,
            );
            let leaf = vec![*key_seed; 13];
            let seq = u64::try_from(offset).expect("small") + 1;
            let event = identity_event(
                seq,
                &previous,
                &subject,
                &leaf,
                u64::try_from(offset).expect("small"),
                &identity_root,
            );
            previous = header_digest(&event);
            events.push(event);
            leaf_data.push(leaf.clone());
            let refs: Vec<&[u8]> = leaf_data.iter().map(Vec::as_slice).collect();
            identity_root = merkle(&refs);
            subjects.push(subject);
            leaves.push(leaf);
        }
        RosterFixture {
            events,
            subjects,
            leaves,
        }
    }

    pub(crate) fn prestate() -> Prestate {
        let fixture = roster_fixture();
        let inputs: Vec<JournalEventInput<'_>> = fixture
            .events
            .iter()
            .enumerate()
            .map(|(index, payload)| {
                let identity_delta = if index == 0 {
                    None
                } else {
                    Some(IdentityDelta {
                        leaf: Some(&fixture.leaves[index - 1]),
                        subject: Some(&fixture.subjects[index - 1]),
                        approval_pin: None,
                        recovery_authorization: None,
                    })
                };
                JournalEventInput {
                    payload,
                    identity_delta,
                    action: None,
                }
            })
            .collect();
        let enabled = ProfileSet::all();
        let config = ReplayConfig {
            domain: AuthorityDomainId::from_array(DOMAIN),
            journal_log: JLOG,
            identity_log: ILOG,
            enabled: &enabled,
            genesis_rootdigest: None,
        };
        let cut = u64::try_from(fixture.events.len()).expect("small");
        replay_prefix(&config, &inputs, cut, &digest, &key_id).expect("valid replay")
    }

    pub(crate) fn voter(seed: u8) -> Voter {
        Voter {
            account: account(seed),
            typed_pk: typed_inner(&vec![seed; 2592]),
            role: 1,
        }
    }

    pub(crate) fn grant(seed: u8, pattern: &[u8], effect: u64) -> Rule {
        Rule::Grant {
            purpose: PURPOSE_LAND,
            account: account(seed),
            pattern: pattern.to_vec(),
            effect,
        }
    }

    pub(crate) fn merge(pattern: &[u8], mode: u64) -> Rule {
        Rule::Merge {
            pattern: pattern.to_vec(),
            mode,
        }
    }

    pub(crate) fn hold(trigger: u64, pattern: &[u8], parameter: u64) -> Rule {
        Rule::Hold {
            trigger,
            pattern: pattern.to_vec(),
            parameter,
            threshold: 1,
            eligible: vec![account(VOTER1)],
            assurance: 1,
            ttl_ms: 500,
            review_required: false,
        }
    }

    pub(crate) fn policy_with_rules(epoch: u64, rules: Vec<Rule>) -> Policy {
        Policy {
            domain: DOMAIN,
            repo: Some(REPO),
            epoch,
            previous: vec![0x77; 48],
            proposer_account: account(PROPOSER),
            proposer_key: key(PROPOSER),
            update_threshold: 2,
            voters: vec![voter(VOTER1), voter(VOTER2)],
            e5_human: 4,
            e5_agent: 4,
            wait_enabled: false,
            max_requests: 1,
            request_lifetime_ms: 1_000,
            rules,
        }
    }

    fn base_policy() -> Policy {
        policy_with_rules(3, vec![grant(PROPOSER, b"src/**", 1), merge(b"**", 1)])
    }

    pub(crate) fn scope(epoch: u64) -> PolicyScope {
        PolicyScope {
            domain: DOMAIN,
            repo: Some(REPO),
            epoch,
        }
    }

    pub(crate) fn window() -> AcceptanceWindow {
        AcceptanceWindow {
            lower_ms: 10,
            upper_ms: 20,
        }
    }

    pub(crate) fn entry(path: &[u8]) -> TreeDeltaEntry {
        TreeDeltaEntry {
            path: path.to_vec(),
            before_kind: TreeObjectKind::Blob,
            after_kind: TreeObjectKind::Blob,
            change: DeltaChange::Modify,
            rename_source: None,
            rewrite: false,
            tier_a_secret: false,
            required_evidence_missing: false,
        }
    }

    pub(crate) fn delete_entry(path: &[u8]) -> TreeDeltaEntry {
        let mut entry = entry(path);
        entry.before_kind = TreeObjectKind::Blob;
        entry.after_kind = TreeObjectKind::Absent;
        entry.change = DeltaChange::Delete;
        entry
    }

    pub(crate) fn delta(entries: Vec<TreeDeltaEntry>) -> TreeDelta {
        TreeDelta { entries }
    }

    pub(crate) fn land_input<'a>(
        prestate: &'a Prestate,
        policy: &'a Policy,
        delta: &'a TreeDelta,
    ) -> LandAuthorizationInput<'a> {
        LandAuthorizationInput {
            prestate,
            policy,
            scope: scope(policy.epoch),
            actor_account: account(PROPOSER),
            actor_key: key(PROPOSER),
            window: window(),
            delta,
        }
    }

    fn typed_id(seed: u8) -> TypedId {
        TypedId {
            alg: crate::rec_codec::HashAlg::Sha384,
            digest: vec![seed; 48],
        }
    }

    fn witness_role(seed: u8, role: Role) -> DecisionWitness {
        DecisionWitness {
            account: account(seed),
            key: key(seed),
            role,
            attribution: DecisionAttribution::Human,
            decision_id: typed_id(seed),
            subject_id: typed_id(0x90),
        }
    }

    fn witness(seed: u8) -> DecisionWitness {
        witness_role(seed, Role::OriginalSubject)
    }

    fn admin_witness(seed: u8) -> DecisionWitness {
        let mut witness = witness_role(seed, Role::AdminApprove);
        witness.decision_id = witness.subject_id.clone();
        witness
    }

    fn error_kind<T: fmt::Debug>(
        result: Result<T, AuthorizationError>,
    ) -> (AuthorizationErrorKind, usize) {
        match result {
            Ok(value) => panic!("expected refusal, got {value:?}"),
            Err(error) => (error.kind(), error.position()),
        }
    }

    #[test]
    fn positive_land_authorization_uses_actual_delta() {
        let prestate = prestate();
        let policy = base_policy();
        let delta = delta(vec![entry(b"src/lib.rs")]);
        let decision = evaluate_land_authorization(land_input(&prestate, &policy, &delta))
            .expect("authorized land");
        let PolicyDecision::Allowed { merge_modes } = decision else {
            panic!("expected allow");
        };
        assert_eq!(merge_modes.len(), 1);
        assert_eq!(merge_modes[0].path, b"src/lib.rs");
        assert_eq!(merge_modes[0].mode, MergeMode::TextUtf8);
    }

    #[test]
    fn positive_hold_evaluation_checks_actual_ci_path() {
        let prestate = prestate();
        let policy = policy_with_rules(
            3,
            vec![
                grant(PROPOSER, b".github/**", 1),
                merge(b"**", 1),
                hold(3, b".github/**", 0),
            ],
        );
        let delta = delta(vec![entry(b".github/workflows/ci.yml")]);
        let decision = evaluate_land_authorization(land_input(&prestate, &policy, &delta))
            .expect("grant authorized hold");
        let PolicyDecision::Held {
            requirements,
            assurance,
            ttl_ms,
            reason,
            ..
        } = decision
        else {
            panic!("expected hold");
        };
        assert_eq!(reason, HoldTrigger::CiPath);
        assert_eq!(assurance, AssuranceLevel::Cooperative);
        assert_eq!(ttl_ms, 500);
        assert_eq!(requirements.len(), 1);
        assert_eq!(
            requirements[0].matched_paths,
            vec![b".github/workflows/ci.yml".to_vec()]
        );
    }

    #[test]
    fn rename_source_endpoint_cannot_be_hidden_by_destination_grant() {
        let prestate = prestate();
        let policy = base_policy();
        let mut rename = entry(b"src/lib.rs");
        rename.change = DeltaChange::Rename;
        rename.rename_source = Some(b"old.txt".to_vec());
        let delta = delta(vec![rename]);
        assert_eq!(
            error_kind(evaluate_land_authorization(land_input(
                &prestate, &policy, &delta
            ))),
            (AuthorizationErrorKind::DefaultDeny, 0)
        );
    }

    #[test]
    fn hard_deny_wins_over_overlapping_allow() {
        let prestate = prestate();
        let policy = policy_with_rules(
            3,
            vec![
                grant(PROPOSER, b"src/**", 1),
                grant(PROPOSER, b"src/lib.rs", 2),
                merge(b"**", 1),
            ],
        );
        let delta = delta(vec![entry(b"src/lib.rs")]);
        assert_eq!(
            error_kind(evaluate_land_authorization(land_input(
                &prestate, &policy, &delta
            ))),
            (AuthorizationErrorKind::HardDeny, 0)
        );
    }

    #[test]
    fn absence_of_a_grant_default_denies() {
        let prestate = prestate();
        let policy = base_policy();
        let delta = delta(vec![entry(b"docs/readme.md")]);
        assert_eq!(
            error_kind(evaluate_land_authorization(land_input(
                &prestate, &policy, &delta
            ))),
            (AuthorizationErrorKind::DefaultDeny, 0)
        );
    }

    #[test]
    fn symlink_and_gitlink_kinds_are_evaluated_in_actual_delta() {
        let prestate = prestate();
        let policy = policy_with_rules(3, vec![grant(PROPOSER, b"**", 1), merge(b"**", 1)]);
        let mut link = entry(b"src/link");
        link.before_kind = TreeObjectKind::Symlink;
        link.after_kind = TreeObjectKind::Symlink;
        let mut gitlink = entry(b"vendor/repo");
        gitlink.before_kind = TreeObjectKind::Gitlink;
        gitlink.after_kind = TreeObjectKind::Gitlink;
        let delta = delta(vec![link, gitlink]);
        let decision = evaluate_land_authorization(land_input(&prestate, &policy, &delta))
            .expect("both object kinds authorized by explicit grants");
        assert!(matches!(decision, PolicyDecision::Allowed { .. }));
    }

    #[test]
    fn reserved_path_names_are_refused_in_actual_delta() {
        let prestate = prestate();
        let policy = policy_with_rules(3, vec![grant(PROPOSER, b"**", 1), merge(b"**", 1)]);
        let delta = delta(vec![entry(b".git/config")]);
        assert_eq!(
            error_kind(evaluate_land_authorization(land_input(
                &prestate, &policy, &delta
            ))),
            (AuthorizationErrorKind::MalformedDelta, 0)
        );
    }

    #[test]
    fn detector_feature_default_denies() {
        let prestate = prestate();
        let policy = policy_with_rules(
            3,
            vec![
                grant(PROPOSER, b"src/**", 1),
                merge(b"**", 1),
                Rule::Detector {
                    engine: [1; 48],
                    rule_set: [2; 48],
                },
            ],
        );
        let delta = delta(vec![entry(b"src/lib.rs")]);
        assert_eq!(
            error_kind(evaluate_land_authorization(land_input(
                &prestate, &policy, &delta
            ))),
            (AuthorizationErrorKind::UnsupportedPolicyFeature, 2)
        );
    }

    #[test]
    fn mandatory_review_is_unsupported_without_enabled_capability() {
        let prestate = prestate();
        let mut required = hold(2, b"src/**", 0);
        let Rule::Hold {
            review_required, ..
        } = &mut required
        else {
            panic!("hold");
        };
        *review_required = true;
        let policy = policy_with_rules(
            3,
            vec![grant(PROPOSER, b"src/**", 1), merge(b"**", 1), required],
        );
        let delta = delta(vec![entry(b"src/lib.rs")]);
        assert_eq!(
            error_kind(evaluate_land_authorization(land_input(
                &prestate, &policy, &delta
            ))),
            (AuthorizationErrorKind::UnsupportedPolicyFeature, 2)
        );
    }

    #[test]
    fn stale_policy_epoch_is_refused() {
        let prestate = prestate();
        let policy = base_policy();
        let delta = delta(vec![entry(b"src/lib.rs")]);
        let mut input = land_input(&prestate, &policy, &delta);
        input.scope.epoch = 4;
        assert_eq!(
            error_kind(evaluate_land_authorization(input)),
            (AuthorizationErrorKind::StalePolicy, 0)
        );
    }

    fn candidate_policy(prior: &Policy) -> Policy {
        let mut candidate = prior.clone();
        candidate.epoch = 4;
        candidate.previous = vec![0x88; 48];
        candidate.proposer_account = account(PROPOSER);
        candidate.proposer_key = key(PROPOSER);
        candidate.voters.retain(|v| v.account != account(PROPOSER));
        candidate
    }

    fn prior_with_current_proposer_voter() -> Policy {
        let mut prior = base_policy();
        prior.proposer_account = account(0x90);
        prior.proposer_key = key(0x90);
        prior.voters = vec![voter(PROPOSER), voter(VOTER1), voter(VOTER2)];
        prior
    }

    fn policy_update_input<'a>(
        prestate: &'a Prestate,
        prior: &'a Policy,
        candidate: &'a Policy,
        decisions: &'a [DecisionWitness],
    ) -> PolicyUpdateInput<'a> {
        PolicyUpdateInput {
            prestate,
            prior_policy: prior,
            scope: scope(prior.epoch),
            candidate,
            prior_policy_digest: &[0x88; 48],
            window: window(),
            subject_id: typed_id(0x90),
            decisions,
        }
    }

    #[test]
    fn every_hold_trigger_uses_actual_delta_facts() {
        let prestate = prestate();
        for trigger in 1..=6 {
            let parameter = if trigger == 1 { 2 } else { 0 };
            let policy = policy_with_rules(
                3,
                vec![
                    grant(PROPOSER, b"src/**", 1),
                    merge(b"**", 1),
                    hold(trigger, b"src/**", parameter),
                ],
            );
            let entries = if trigger == 1 {
                vec![delete_entry(b"src/a"), delete_entry(b"src/b")]
            } else {
                let mut changed = entry(b"src/lib.rs");
                changed.rewrite = trigger == 4;
                changed.tier_a_secret = trigger == 5;
                changed.required_evidence_missing = trigger == 6;
                vec![changed]
            };
            let delta = delta(entries);
            let decision = evaluate_land_authorization(land_input(&prestate, &policy, &delta))
                .expect("triggering land is grant-authorized");
            let PolicyDecision::Held { reason, .. } = decision else {
                panic!("expected hold for trigger {trigger}");
            };
            assert_eq!(reason, HoldTrigger::from_u64(trigger).expect("trigger"));
        }
    }

    #[test]
    fn conjunctive_holds_use_strongest_assurance_and_earliest_expiry() {
        let prestate = prestate();
        let mut first = hold(2, b"src/**", 0);
        let Rule::Hold {
            ttl_ms: first_ttl, ..
        } = &mut first
        else {
            panic!("hold");
        };
        *first_ttl = 1_000;
        let mut second = hold(3, b"src/**", 0);
        let Rule::Hold {
            assurance: second_assurance,
            ttl_ms: second_ttl,
            ..
        } = &mut second
        else {
            panic!("hold");
        };
        *second_assurance = 2;
        *second_ttl = 500;
        let policy = policy_with_rules(
            3,
            vec![
                grant(PROPOSER, b"src/**", 1),
                merge(b"**", 1),
                first,
                second,
            ],
        );
        let delta = delta(vec![entry(b"src/lib.rs")]);
        let decision = evaluate_land_authorization(land_input(&prestate, &policy, &delta))
            .expect("triggering land is grant-authorized");
        let PolicyDecision::Held {
            requirements,
            assurance,
            ttl_ms,
            reason,
            ..
        } = decision
        else {
            panic!("expected hold");
        };
        assert_eq!(requirements.len(), 2);
        assert_eq!(reason, HoldTrigger::ProtectedPath);
        assert_eq!(assurance, AssuranceLevel::IndependentAccount);
        assert_eq!(ttl_ms, 500);
    }

    #[test]
    fn merge_mode_uses_exact_then_longest_subtree_then_catchall() {
        let prestate = prestate();
        let policy = policy_with_rules(
            3,
            vec![
                grant(PROPOSER, b"src/**", 1),
                merge(b"**", 2),
                merge(b"src/**", 3),
                merge(b"src/lib.rs", 1),
            ],
        );
        let delta = delta(vec![entry(b"src/lib.rs"), entry(b"src/other.rs")]);
        let decision = evaluate_land_authorization(land_input(&prestate, &policy, &delta))
            .expect("authorized land");
        let PolicyDecision::Allowed { merge_modes } = decision else {
            panic!("expected allow");
        };
        assert_eq!(merge_modes.len(), 2);
        assert_eq!(merge_modes[0].mode, MergeMode::TextUtf8);
        assert_eq!(merge_modes[1].mode, MergeMode::ConflictAlways);
    }

    #[test]
    fn key_must_cover_the_final_acceptance_instant() {
        let prestate = prestate();
        let policy = base_policy();
        let delta = delta(vec![entry(b"src/lib.rs")]);
        let mut input = land_input(&prestate, &policy, &delta);
        input.window.upper_ms = 9_000;
        assert_eq!(
            error_kind(evaluate_land_authorization(input)),
            (AuthorizationErrorKind::KeyNotValid, 0)
        );
    }

    #[test]
    fn positive_policy_update_uses_prior_committee_and_reports_cooperative_only() {
        let prestate = prestate();
        let prior = prior_with_current_proposer_voter();
        let candidate = candidate_policy(&prior);
        let decisions = vec![admin_witness(VOTER1), admin_witness(VOTER2)];
        let outcome = authorize_policy_update(
            policy_update_input(&prestate, &prior, &candidate, &decisions),
            &key_id,
        )
        .expect("prior committee authorizes");
        assert_eq!(
            outcome.counted_accounts,
            vec![account(VOTER1), account(VOTER2)]
        );
        assert!(!outcome.eligible_accounts.contains(&account(PROPOSER)));
        assert_eq!(
            outcome.approval_assurance,
            ApprovalAssurance::CooperativeDeviceAttribution
        );
    }

    #[test]
    fn self_approval_is_refused_even_when_proposer_was_a_prior_voter() {
        let prestate = prestate();
        let prior = prior_with_current_proposer_voter();
        let candidate = candidate_policy(&prior);
        let decisions = vec![admin_witness(VOTER1), admin_witness(PROPOSER)];
        assert_eq!(
            error_kind(authorize_policy_update(
                policy_update_input(&prestate, &prior, &candidate, &decisions),
                &key_id,
            )),
            (AuthorizationErrorKind::SelfApproval, 1)
        );
    }

    #[test]
    fn policy_approval_requires_admin_endorsement_role() {
        let prestate = prestate();
        let prior = prior_with_current_proposer_voter();
        let candidate = candidate_policy(&prior);
        let decisions = vec![witness(VOTER1), admin_witness(VOTER2)];
        assert_eq!(
            error_kind(authorize_policy_update(
                policy_update_input(&prestate, &prior, &candidate, &decisions),
                &key_id,
            )),
            (AuthorizationErrorKind::WrongDecisionRole, 0)
        );
    }

    #[test]
    fn policy_approval_requires_the_key_pinned_by_prior_policy() {
        let prestate = prestate();
        let mut prior = prior_with_current_proposer_voter();
        let Some(voter1) = prior
            .voters
            .iter_mut()
            .find(|voter| voter.account == account(VOTER1))
        else {
            panic!("voter");
        };
        voter1.typed_pk = typed_inner(&vec![0x99; 2592]);
        let candidate = candidate_policy(&prior);
        let decisions = vec![admin_witness(VOTER1), admin_witness(VOTER2)];
        assert_eq!(
            error_kind(authorize_policy_update(
                policy_update_input(&prestate, &prior, &candidate, &decisions),
                &key_id,
            )),
            (AuthorizationErrorKind::IneligibleApprover, 0)
        );
    }

    #[test]
    fn stale_policy_successor_chain_is_refused() {
        let prestate = prestate();
        let prior = base_policy();
        let mut candidate = candidate_policy(&prior);
        candidate.epoch = 5;
        let decisions = vec![admin_witness(VOTER1), admin_witness(VOTER2)];
        assert_eq!(
            error_kind(authorize_policy_update(
                policy_update_input(&prestate, &prior, &candidate, &decisions),
                &key_id,
            )),
            (AuthorizationErrorKind::StalePolicy, 0)
        );
    }

    #[test]
    fn unsupported_candidate_feature_denies_policy_update() {
        let prestate = prestate();
        let prior = base_policy();
        let mut candidate = candidate_policy(&prior);
        candidate.rules.push(Rule::Detector {
            engine: [1; 48],
            rule_set: [2; 48],
        });
        let decisions = vec![admin_witness(VOTER1), admin_witness(VOTER2)];
        assert_eq!(
            error_kind(authorize_policy_update(
                policy_update_input(&prestate, &prior, &candidate, &decisions),
                &key_id,
            )),
            (AuthorizationErrorKind::UnsupportedPolicyFeature, 2)
        );
    }

    fn hold_requirement(threshold: u64, assurance: AssuranceLevel) -> DecisionRequirement {
        DecisionRequirement {
            threshold,
            eligible: vec![account(VOTER1), account(VOTER2)],
            assurance,
            purpose: DecisionPurpose::Hold,
        }
    }

    fn decision_policy(requirement: &DecisionRequirement) -> Policy {
        policy_with_rules(
            3,
            vec![
                grant(PROPOSER, b"src/**", 1),
                merge(b"**", 1),
                Rule::Hold {
                    trigger: 2,
                    pattern: b"src/**".to_vec(),
                    parameter: 0,
                    threshold: requirement.threshold,
                    eligible: requirement.eligible.clone(),
                    assurance: requirement.assurance.as_u64(),
                    ttl_ms: 500,
                    review_required: false,
                },
            ],
        )
    }

    fn decision_input<'a>(
        prestate: &'a Prestate,
        policy: &'a Policy,
        requirement: &'a DecisionRequirement,
        decisions: &'a [DecisionWitness],
    ) -> DecisionEvaluationInput<'a> {
        DecisionEvaluationInput {
            prestate,
            policy,
            scope: scope(policy.epoch),
            requirement,
            involvement: Involvement {
                proposer_account: account(PROPOSER),
                author_account: account(PROPOSER),
                delegator_account: None,
            },
            window: window(),
            subject_id: typed_id(0x90),
            decisions,
            assurance_evidence: &[],
        }
    }

    #[test]
    fn agent_service_artifact_and_unknown_attributions_are_never_human_decisions() {
        let prestate = prestate();
        let requirement = hold_requirement(1, AssuranceLevel::Cooperative);
        let policy = decision_policy(&requirement);
        let attributions = [
            DecisionAttribution::Agent {
                delegator_account: account(PROPOSER),
            },
            DecisionAttribution::Service,
            DecisionAttribution::ArtifactSigner,
            DecisionAttribution::Unknown,
        ];
        for attribution in attributions {
            let mut decision = witness(VOTER1);
            decision.attribution = attribution;
            assert_eq!(
                error_kind(evaluate_human_decisions(decision_input(
                    &prestate,
                    &policy,
                    &requirement,
                    &[decision],
                ))),
                (AuthorizationErrorKind::NonHumanDecision, 0)
            );
        }
    }

    #[test]
    fn service_principal_key_cannot_satisfy_human_gate_even_when_claimed_human() {
        let prestate = prestate();
        let mut requirement = hold_requirement(1, AssuranceLevel::Cooperative);
        requirement.eligible.push(account(SERVICE));
        requirement.eligible.sort();
        let policy = decision_policy(&requirement);
        let decisions = vec![witness(VOTER1), witness(SERVICE)];
        let input = decision_input(&prestate, &policy, &requirement, &decisions);
        assert_eq!(
            error_kind(evaluate_human_decisions(input)),
            (AuthorizationErrorKind::NonHumanPrincipal, 1)
        );
    }

    #[test]
    fn decision_requirement_must_be_present_in_signed_prior_policy() {
        let prestate = prestate();
        let policy = base_policy();
        let requirement = hold_requirement(1, AssuranceLevel::Cooperative);
        let decisions = vec![witness(VOTER1)];
        assert_eq!(
            error_kind(evaluate_human_decisions(decision_input(
                &prestate,
                &policy,
                &requirement,
                &decisions,
            ))),
            (AuthorizationErrorKind::RequirementMismatch, 0)
        );
    }

    #[test]
    fn duplicate_decisions_from_one_account_count_once() {
        let prestate = prestate();
        let requirement = hold_requirement(2, AssuranceLevel::Cooperative);
        let policy = decision_policy(&requirement);
        let decisions = vec![witness(VOTER1), witness(VOTER1)];
        assert_eq!(
            error_kind(evaluate_human_decisions(decision_input(
                &prestate,
                &policy,
                &requirement,
                &decisions,
            ))),
            (AuthorizationErrorKind::InsufficientApprovals, 0)
        );
    }

    #[test]
    fn branch_b_distinct_accounts_report_independent_account_not_human_presence() {
        let prestate = prestate();
        let requirement = hold_requirement(2, AssuranceLevel::IndependentAccount);
        let policy = decision_policy(&requirement);
        let decisions = vec![witness(VOTER1), witness(VOTER2)];
        let outcome =
            evaluate_human_decisions(decision_input(&prestate, &policy, &requirement, &decisions))
                .expect("branch-B independent-account quorum");
        assert_eq!(
            outcome.approval_assurance,
            ApprovalAssurance::IndependentAccount
        );
    }

    #[test]
    fn one_account_never_overrides_the_independent_account_floor() {
        let prestate = prestate();
        let requirement = hold_requirement(1, AssuranceLevel::IndependentAccount);
        let policy = decision_policy(&requirement);
        let decisions = vec![witness(VOTER1)];
        let evaluation = evaluate_human_decision_basis(decision_input(
            &prestate,
            &policy,
            &requirement,
            &decisions,
        ))
        .expect("ordinary signature still produces a lower report");
        assert_eq!(
            evaluation.outcome.approval_assurance,
            ApprovalAssurance::CooperativeDeviceAttribution
        );
        assert!(!evaluation.basis.satisfaction.is_satisfied());
        assert_eq!(
            error_kind(evaluate_human_decisions(decision_input(
                &prestate,
                &policy,
                &requirement,
                &decisions,
            ))),
            (AuthorizationErrorKind::InsufficientAssurance, 0)
        );
    }

    #[test]
    fn decision_subject_must_match_the_exact_evaluated_subject() {
        let prestate = prestate();
        let requirement = hold_requirement(1, AssuranceLevel::Cooperative);
        let policy = decision_policy(&requirement);
        let mut decision = witness(VOTER1);
        decision.subject_id = typed_id(0x99);
        let decisions = vec![decision];
        assert_eq!(
            error_kind(evaluate_human_decisions(decision_input(
                &prestate,
                &policy,
                &requirement,
                &decisions,
            ))),
            (AuthorizationErrorKind::DecisionBindingMismatch, 0)
        );
    }

    #[test]
    fn malformed_evaluation_subject_is_invalid_policy_not_evidence() {
        let prestate = prestate();
        let requirement = hold_requirement(1, AssuranceLevel::Cooperative);
        let policy = decision_policy(&requirement);
        let decisions = vec![witness(VOTER1)];
        let mut input = decision_input(&prestate, &policy, &requirement, &decisions);
        input.subject_id.digest.pop();
        assert_eq!(
            error_kind(evaluate_human_decisions(input)),
            (AuthorizationErrorKind::InvalidPolicy, 0)
        );
    }

    #[test]
    fn isolated_human_requirement_is_not_met_by_ordinary_signatures() {
        let prestate = prestate();
        let requirement = hold_requirement(2, AssuranceLevel::IsolatedHuman);
        let policy = decision_policy(&requirement);
        let decisions = vec![witness(VOTER1), witness(VOTER2)];
        let evaluation = evaluate_human_decision_basis(decision_input(
            &prestate,
            &policy,
            &requirement,
            &decisions,
        ))
        .expect("distinct accounts still produce a lower report");
        assert_eq!(
            evaluation.outcome.approval_assurance,
            ApprovalAssurance::IndependentAccount
        );
        assert!(!evaluation.basis.satisfaction.is_satisfied());
        assert_eq!(
            error_kind(evaluate_human_decisions(decision_input(
                &prestate,
                &policy,
                &requirement,
                &decisions,
            ))),
            (AuthorizationErrorKind::InsufficientAssurance, 0)
        );
    }
}
