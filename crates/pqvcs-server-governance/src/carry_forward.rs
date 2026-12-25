//! Carry-forward replay for review approvals (task 5.2).
//!
//! This module decides whether a review signed for one immutable candidate may
//! be carried to another candidate. It does not trust a client-supplied
//! relation claim: both candidates must already have been replayed by the
//! server into exact base/result tree snapshots, and this reducer recomputes
//! the logical change represented by each transition.
//!
//! Three relations can be established:
//!
//! - `EXACT`: the typed candidate ID and replayed transition are identical;
//! - `NO_CODE_CHANGE`: distinct candidate metadata produced the same exact
//!   result tree, when policy permits that carry mode;
//! - `TRIVIAL_REBASE`: distinct candidates apply the same nonempty logical
//!   change to unchanged input context, when the runtime opt-in is enabled and
//!   no touched endpoint is protected by policy.
//!
//! Everything else is `Changed`. A changed relation is evidence for re-review,
//! never for release. Expiry, key validity, eligible-account quorum, self-review
//! exclusion and human-assurance evidence remain enforced by
//! [`crate::review_admission::ReviewAdmission`]; this module never widens those
//! gates. In particular, a relation produced here only makes an approval
//! eligible for the task-5.1 evaluation path — it cannot revive an expired
//! approval or substitute signatures for independent human evidence.
//!
//! Candidate payload authentication, object availability and signature checks
//! are outside this sans-I/O boundary. The caller must supply the exact
//! server-replayed snapshots bound to each candidate preimage; inconsistent
//! snapshots for one content ID are refused rather than reconciled.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::review_admission::ReviewCarryRelation;
use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_identity::hard_authorization::{
    check_policy_scope, check_supported_policy, endpoint_matches, AuthorizationError,
    DetectorRuleMode, PolicyScope,
};
use pqvcs_server_ops::merge::{TreeEntry, TreeObjectMode, TreeSnapshot};
use pqvcs_server_ops::review_verdict::Relation;
use pqvcs_wire::policy::{Policy, Rule};

/// One server-replayed candidate transition.
///
/// `base` is the exact tree the candidate started from and `result` is the
/// exact merged result tree evaluated for that candidate. These are logical
/// snapshots, not client scope claims. The caller remains responsible for
/// binding them to the signed candidate preimage identified by `candidate`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ReplayedCandidate {
    /// Typed ID of the exact signed candidate preimage.
    pub candidate: TypedId,
    /// Exact pre-image tree against which the candidate was evaluated.
    pub base: TreeSnapshot,
    /// Exact result tree produced by server replay of the candidate.
    pub result: TreeSnapshot,
}

/// Inputs for carry-forward replay.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct CarryForwardInput<'a> {
    /// Candidate originally reviewed.
    pub source: &'a ReplayedCandidate,
    /// Candidate now being evaluated for release.
    pub target: &'a ReplayedCandidate,
    /// Exact signed prior policy preimage.
    pub policy: &'a Policy,
    /// Expected pre-state domain/repo/epoch binding.
    pub scope: PolicyScope,
    /// Whether signed policy permits `NO_CODE_CHANGE` carry.
    pub no_code_change_enabled: bool,
    /// Whether the deployment/profile opt-in permits `TRIVIAL_REBASE` carry.
    pub trivial_rebase_enabled: bool,
}

/// Exact carry-forward replay refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum CarryForwardError {
    /// The signed prior policy or its exact scope could not be replayed.
    Authorization(AuthorizationError),
    /// A typed candidate identifier is not well formed for its hash algorithm.
    InvalidCandidateId,
    /// The same content-addressed candidate was supplied with two different
    /// replayed transitions.
    InconsistentExactReplay,
    /// The relation requires `NO_CODE_CHANGE`, but that carry mode is not
    /// permitted.
    NoCodeChangeNotPermitted,
    /// The relation requires `TRIVIAL_REBASE`, but that carry mode is not
    /// enabled.
    TrivialRebaseNotPermitted,
    /// A trivial rebase touched a policy-protected endpoint and therefore
    /// cannot carry approval even when the global opt-in is enabled.
    ProtectedTrivialRebase,
}

impl CarryForwardError {
    /// Stable machine-readable refusal code.
    #[doc(hidden)]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Authorization(_) => "ERR_CARRY_FORWARD_AUTHORIZATION",
            Self::InvalidCandidateId => "ERR_CARRY_FORWARD_INVALID_CANDIDATE_ID",
            Self::InconsistentExactReplay => "ERR_CARRY_FORWARD_INCONSISTENT_EXACT_REPLAY",
            Self::NoCodeChangeNotPermitted => "ERR_CARRY_FORWARD_NO_CODE_CHANGE_NOT_PERMITTED",
            Self::TrivialRebaseNotPermitted => "ERR_CARRY_FORWARD_TRIVIAL_REBASE_NOT_PERMITTED",
            Self::ProtectedTrivialRebase => "ERR_CARRY_FORWARD_PROTECTED_TRIVIAL_REBASE",
        }
    }
}

impl fmt::Display for CarryForwardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authorization(error) => write!(f, "{} {error}", self.code()),
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for CarryForwardError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LogicalEndpoint<'a> {
    mode: TreeObjectMode,
    bytes: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LogicalChange<'a> {
    before: Option<LogicalEndpoint<'a>>,
    after: Option<LogicalEndpoint<'a>>,
}

fn logical_endpoint(entry: &TreeEntry) -> LogicalEndpoint<'_> {
    LogicalEndpoint {
        mode: entry.mode,
        bytes: &entry.bytes,
    }
}

fn valid_candidate_id(id: &TypedId) -> bool {
    id.digest.len() == id.alg.width()
}

fn same_logical_entry(left: &TreeEntry, right: &TreeEntry) -> bool {
    if left.mode != right.mode {
        return false;
    }
    if left.mode == TreeObjectMode::Directory {
        // Directory object digests are recursive evidence and necessarily move
        // when descendants move. Directory existence and mode are compared here;
        // every descendant is still compared exactly at its own path.
        return true;
    }
    left.bytes == right.bytes
}

fn logical_diff<'a>(
    base: &'a TreeSnapshot,
    result: &'a TreeSnapshot,
) -> BTreeMap<Vec<u8>, LogicalChange<'a>> {
    let mut paths = BTreeSet::new();
    for path in base.entries().keys() {
        paths.insert(path.clone());
    }
    for path in result.entries().keys() {
        paths.insert(path.clone());
    }

    let mut out = BTreeMap::new();
    for path in paths {
        let before = base.get(&path);
        let after = result.get(&path);
        let unchanged = match (before, after) {
            (Some(before), Some(after)) => same_logical_entry(before, after),
            (None, None) => true,
            _ => false,
        };
        if unchanged {
            continue;
        }
        out.insert(
            path,
            LogicalChange {
                before: before.map(logical_endpoint),
                after: after.map(logical_endpoint),
            },
        );
    }
    out
}

fn touches_protected_path(policy: &Policy, delta: &BTreeMap<Vec<u8>, LogicalChange<'_>>) -> bool {
    policy.rules.iter().any(|rule| {
        let Rule::Hold {
            trigger: 2,
            pattern,
            ..
        } = rule
        else {
            return false;
        };
        delta
            .keys()
            .any(|path| endpoint_matches(pattern, path.as_slice()))
    })
}

fn replay_impl(input: &CarryForwardInput<'_>) -> Result<ReviewCarryRelation, CarryForwardError> {
    check_policy_scope(input.policy, input.scope).map_err(CarryForwardError::Authorization)?;
    check_supported_policy(input.policy, DetectorRuleMode::Unsupported, true)
        .map_err(CarryForwardError::Authorization)?;
    if !valid_candidate_id(&input.source.candidate) || !valid_candidate_id(&input.target.candidate)
    {
        return Err(CarryForwardError::InvalidCandidateId);
    }

    let relation = if input.source.candidate == input.target.candidate {
        if input.source.base != input.target.base || input.source.result != input.target.result {
            return Err(CarryForwardError::InconsistentExactReplay);
        }
        Relation::Exact
    } else if input.source.result == input.target.result {
        let source_delta = logical_diff(&input.source.base, &input.source.result);
        let target_delta = logical_diff(&input.target.base, &input.target.result);
        if source_delta != target_delta {
            Relation::Changed
        } else if !input.no_code_change_enabled {
            return Err(CarryForwardError::NoCodeChangeNotPermitted);
        } else {
            Relation::NoCodeChange
        }
    } else {
        let source_delta = logical_diff(&input.source.base, &input.source.result);
        let target_delta = logical_diff(&input.target.base, &input.target.result);
        if source_delta == target_delta && !source_delta.is_empty() {
            if !input.trivial_rebase_enabled {
                return Err(CarryForwardError::TrivialRebaseNotPermitted);
            }
            if touches_protected_path(input.policy, &source_delta) {
                return Err(CarryForwardError::ProtectedTrivialRebase);
            }
            Relation::TrivialRebase
        } else {
            Relation::Changed
        }
    };

    Ok(ReviewCarryRelation::from_replay(
        input.source.candidate.clone(),
        input.target.candidate.clone(),
        input.scope,
        relation,
    ))
}

/// Replays the exact source/target transition and derives the strongest
/// justified carry relation. Detector policy rules remain fail-closed here;
/// the quarantine composition can use the crate-internal evaluated-detector
/// form after it has actually evaluated those rules.
#[doc(hidden)]
pub fn replay_carry_forward(
    input: &CarryForwardInput<'_>,
) -> Result<ReviewCarryRelation, CarryForwardError> {
    replay_impl(input)
}
