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
pub(crate) struct ReplayedCandidate {
    /// Typed ID of the exact signed candidate preimage.
    pub candidate: TypedId,
    /// Exact pre-image tree against which the candidate was evaluated.
    pub base: TreeSnapshot,
    /// Exact result tree produced by server replay of the candidate.
    pub result: TreeSnapshot,
}

/// Inputs for carry-forward replay.
#[derive(Debug, Clone)]
pub(crate) struct CarryForwardInput<'a> {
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
pub(crate) enum CarryForwardError {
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
    pub(crate) fn code(&self) -> &'static str {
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
pub(crate) fn replay_carry_forward(
    input: &CarryForwardInput<'_>,
) -> Result<ReviewCarryRelation, CarryForwardError> {
    replay_impl(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_foundation::rec_codec::HashAlg;
    use pqvcs_server_identity::approval_basis::AssuranceLevel;
    use pqvcs_server_ops::merge::TreeObjectMode;
    use pqvcs_wire::policy::Voter;

    // Feature: m4-server-core, Property AT-14/AT-15/AT-A-HUM: carry-forward replay

    const DOMAIN: [u8; 16] = [0xd0; 16];
    const REPO: [u8; 16] = [0x20; 16];

    fn id(seed: u8) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: vec![seed; 48],
        }
    }

    fn object(seed: u8, bytes: &[u8]) -> TreeEntry {
        TreeEntry::new(TreeObjectMode::Blob, vec![seed; 48], bytes.to_vec()).unwrap()
    }

    fn executable(seed: u8, bytes: &[u8]) -> TreeEntry {
        TreeEntry::new(TreeObjectMode::Executable, vec![seed; 48], bytes.to_vec()).unwrap()
    }

    fn directory(seed: u8) -> TreeEntry {
        TreeEntry::new(TreeObjectMode::Directory, vec![seed; 48], Vec::new()).unwrap()
    }

    fn tree(entries: Vec<(&[u8], TreeEntry)>) -> TreeSnapshot {
        TreeSnapshot::new(
            entries
                .into_iter()
                .map(|(path, entry)| (path.to_vec(), entry))
                .collect(),
        )
        .unwrap()
    }

    fn base_tree() -> TreeSnapshot {
        tree(vec![
            (b"docs", directory(0xd0)),
            (b"docs/readme", object(0x10, b"old docs")),
            (b"src", directory(0xd1)),
            (b"src/main.rs", object(0x11, b"old code")),
        ])
    }

    fn rebased_tree() -> TreeSnapshot {
        tree(vec![
            (b"docs", directory(0xd0)),
            (b"docs/readme", object(0x12, b"new docs")),
            (b"src", directory(0xd1)),
            (b"src/main.rs", object(0x11, b"old code")),
        ])
    }

    fn replace_entry(snapshot: &TreeSnapshot, path: &[u8], replacement: TreeEntry) -> TreeSnapshot {
        let mut entries: Vec<(Vec<u8>, TreeEntry)> = snapshot
            .entries()
            .iter()
            .map(|(path, entry)| (path.clone(), entry.clone()))
            .collect();
        entries.retain(|(old_path, _)| old_path != path);
        entries.push((path.to_vec(), replacement));
        TreeSnapshot::new(entries).unwrap()
    }

    fn changed_result(base: &TreeSnapshot) -> TreeSnapshot {
        replace_entry(base, b"src/main.rs", object(0x13, b"new code"))
    }

    fn candidate(seed: u8, base: TreeSnapshot, result: TreeSnapshot) -> ReplayedCandidate {
        ReplayedCandidate {
            candidate: id(seed),
            base,
            result,
        }
    }

    fn voter(seed: u8) -> Voter {
        let typed_public = [
            pqvcs_wire_test_support::rec_codec::b(b"ML-DSA-87"),
            pqvcs_wire_test_support::rec_codec::b(&vec![seed; 2592]),
        ]
        .concat();
        Voter {
            account: [seed; 16],
            typed_pk: typed_public,
            role: 1,
        }
    }

    fn policy(protected_pattern: Option<&[u8]>) -> Policy {
        let mut rules = vec![Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 2,
        }];
        if let Some(pattern) = protected_pattern {
            rules.push(Rule::Hold {
                trigger: 2,
                pattern: pattern.to_vec(),
                parameter: 0,
                threshold: 1,
                eligible: vec![[0xb1; 16]],
                assurance: AssuranceLevel::Cooperative.as_u64(),
                ttl_ms: 500,
                review_required: true,
            });
        }
        Policy {
            domain: DOMAIN,
            repo: Some(REPO),
            epoch: 3,
            previous: vec![0x77; 48],
            proposer_account: [0xac; 16],
            proposer_key: [0xac; 48],
            update_threshold: 1,
            voters: vec![voter(0xb1)],
            e5_human: 4,
            e5_agent: 4,
            wait_enabled: false,
            max_requests: 1,
            request_lifetime_ms: 1_000,
            rules,
        }
    }

    fn input<'a>(
        source: &'a ReplayedCandidate,
        target: &'a ReplayedCandidate,
        policy: &'a Policy,
    ) -> CarryForwardInput<'a> {
        CarryForwardInput {
            source,
            target,
            policy,
            scope: PolicyScope {
                domain: DOMAIN,
                repo: Some(REPO),
                epoch: 3,
            },
            no_code_change_enabled: true,
            trivial_rebase_enabled: true,
        }
    }

    fn relation(
        source: &ReplayedCandidate,
        target: &ReplayedCandidate,
        policy: &Policy,
    ) -> Result<Relation, CarryForwardError> {
        replay_carry_forward(&input(source, target, policy)).map(|carry| carry.relation())
    }

    #[test]
    fn exact_and_no_code_change_replay_establish_only_their_own_relations() {
        let policy = policy(Some(b"protected/**"));
        let base = base_tree();
        let result = changed_result(&base);
        let source = candidate(0xc1, base.clone(), result.clone());
        let exact_target = candidate(0xc1, base.clone(), result.clone());
        assert_eq!(
            relation(&source, &exact_target, &policy),
            Ok(Relation::Exact)
        );

        let no_code_target = candidate(0xc2, base, result);
        assert_eq!(
            relation(&source, &no_code_target, &policy),
            Ok(Relation::NoCodeChange)
        );

        // Object identifiers are evidence, not part of logical file state.
        let digest_variant = replace_entry(&base_tree(), b"src/main.rs", object(0x99, b"new code"));
        let digest_source_base = base_tree();
        let digest_source = candidate(
            0xc1,
            digest_source_base.clone(),
            changed_result(&digest_source_base),
        );
        let digest_target = candidate(0xc2, base_tree(), digest_variant);
        assert_eq!(
            relation(&digest_source, &digest_target, &policy),
            Ok(Relation::TrivialRebase)
        );
        let mut disabled = input(&source, &no_code_target, &policy);
        disabled.no_code_change_enabled = false;
        assert_eq!(
            replay_carry_forward(&disabled),
            Err(CarryForwardError::NoCodeChangeNotPermitted)
        );

        let inconsistent = candidate(0xc1, base_tree(), base_tree());
        assert_eq!(
            relation(&source, &inconsistent, &policy),
            Err(CarryForwardError::InconsistentExactReplay)
        );
    }

    #[test]
    fn equal_results_with_a_new_protected_deletion_are_changed() {
        let policy = policy(Some(b"protected/**"));
        let source_base = base_tree();
        let shared_result = base_tree();
        let target_base = protected_base(0x10, b"old docs", b"protected/secret");
        let source = candidate(0xc1, source_base, shared_result.clone());
        let target = candidate(0xc2, target_base, shared_result);
        assert_eq!(relation(&source, &target, &policy), Ok(Relation::Changed));
    }

    #[test]
    fn off_protected_trivial_rebase_replays_the_same_logical_change() {
        let policy = policy(Some(b"protected/**"));
        let source_base = base_tree();
        let target_base = rebased_tree();
        let source = candidate(0xc1, source_base.clone(), changed_result(&source_base));
        let target = candidate(0xc2, target_base.clone(), changed_result(&target_base));
        let carry = replay_carry_forward(&input(&source, &target, &policy)).unwrap();
        assert_eq!(carry.source_candidate(), &id(0xc1));
        assert_eq!(carry.relation(), Relation::TrivialRebase);

        let source_base = base_tree();
        let source_result = replace_entry(&source_base, b"src/main.rs", object(0x51, b"same edit"));
        let target_base = rebased_tree();
        let target_result = replace_entry(&target_base, b"src/main.rs", object(0x52, b"same edit"));
        let source = candidate(0xc1, source_base, source_result);
        let target = candidate(0xc2, target_base, target_result);
        assert_eq!(
            relation(&source, &target, &policy),
            Ok(Relation::TrivialRebase)
        );

        let mut disabled = input(&source, &target, &policy);
        disabled.trivial_rebase_enabled = false;
        assert_eq!(
            replay_carry_forward(&disabled),
            Err(CarryForwardError::TrivialRebaseNotPermitted)
        );
    }

    fn delete_entry(snapshot: &TreeSnapshot, path: &[u8]) -> TreeSnapshot {
        let entries: Vec<(Vec<u8>, TreeEntry)> = snapshot
            .entries()
            .iter()
            .filter(|(old_path, _)| old_path.as_slice() != path)
            .map(|(path, entry)| (path.clone(), entry.clone()))
            .collect();
        TreeSnapshot::new(entries).unwrap()
    }

    fn protected_base(docs_seed: u8, docs_bytes: &[u8], protected_path: &[u8]) -> TreeSnapshot {
        tree(vec![
            (b"docs", directory(0xd0)),
            (b"docs/readme", object(docs_seed, docs_bytes)),
            (b"protected", directory(0xe0)),
            (protected_path, object(0x21, b"old protected")),
        ])
    }

    fn executable_base(docs_seed: u8, docs_bytes: &[u8]) -> TreeSnapshot {
        tree(vec![
            (b"docs", directory(0xd0)),
            (b"docs/readme", object(docs_seed, docs_bytes)),
            (b"src", directory(0xd1)),
            (b"src/run", executable(0x41, b"old executable")),
        ])
    }

    #[test]
    fn protected_endpoint_and_overlapping_rebase_never_carry_as_trivial() {
        let protected_policy = policy(Some(b"protected/**"));
        for protected_path in [
            b"protected/config".as_slice(),
            b"protected/other".as_slice(),
        ] {
            let source_base = protected_base(0x10, b"old docs", protected_path);
            let target_base = protected_base(0x12, b"new docs", protected_path);
            let source_result =
                replace_entry(&source_base, protected_path, object(0x22, b"new protected"));
            let target_result =
                replace_entry(&target_base, protected_path, object(0x22, b"new protected"));
            let source = candidate(0xc1, source_base, source_result);
            let target = candidate(0xc2, target_base, target_result);
            assert_eq!(
                relation(&source, &target, &protected_policy),
                Err(CarryForwardError::ProtectedTrivialRebase)
            );
        }

        let policy = policy(Some(b"protected/**"));
        let source_base = base_tree();
        let source = candidate(0xc1, source_base.clone(), changed_result(&source_base));
        let overlapping_base = replace_entry(
            &rebased_tree(),
            b"src/main.rs",
            object(0x31, b"upstream moved same file"),
        );
        let overlapping_target = candidate(
            0xc2,
            overlapping_base.clone(),
            changed_result(&overlapping_base),
        );
        assert_eq!(
            relation(&source, &overlapping_target, &policy),
            Ok(Relation::Changed)
        );

        let target_base = rebased_tree();
        let mut extra_result_entries: Vec<(Vec<u8>, TreeEntry)> = changed_result(&target_base)
            .entries()
            .iter()
            .map(|(path, entry)| (path.clone(), entry.clone()))
            .collect();
        extra_result_entries.push((b"extra.txt".to_vec(), object(0x32, b"extra")));
        let extra_result = TreeSnapshot::new(extra_result_entries).unwrap();
        let extra_target = candidate(0xc2, target_base, extra_result);
        assert_eq!(
            relation(&source, &extra_target, &policy),
            Ok(Relation::Changed)
        );
    }

    #[test]
    fn executable_mode_bytes_and_deletions_are_exact_replay_inputs() {
        let policy = policy(None);
        let source_base = executable_base(0x10, b"old docs");
        let target_base = executable_base(0x12, b"new docs");
        let source_result = replace_entry(
            &source_base,
            b"src/run",
            executable(0x42, b"new executable"),
        );
        let target_result = replace_entry(
            &target_base,
            b"src/run",
            executable(0x42, b"new executable"),
        );
        let source = candidate(0xc1, source_base, source_result);
        let target = candidate(0xc2, target_base.clone(), target_result);
        assert_eq!(
            relation(&source, &target, &policy),
            Ok(Relation::TrivialRebase)
        );

        let mode_mismatch_result =
            replace_entry(&target_base, b"src/run", object(0x42, b"new executable"));
        let mode_mismatch = candidate(0xc2, target_base.clone(), mode_mismatch_result);
        assert_eq!(
            relation(&source, &mode_mismatch, &policy),
            Ok(Relation::Changed)
        );

        let delete_source_base = executable_base(0x10, b"old docs");
        let delete_target_base = executable_base(0x12, b"new docs");
        let deleted_source = candidate(
            0xc1,
            delete_source_base.clone(),
            delete_entry(&delete_source_base, b"src/run"),
        );
        let deleted_target = candidate(
            0xc2,
            delete_target_base.clone(),
            delete_entry(&delete_target_base, b"src/run"),
        );
        assert_eq!(
            relation(&deleted_source, &deleted_target, &policy),
            Ok(Relation::TrivialRebase)
        );
    }

    #[test]
    fn empty_changed_and_policy_or_id_failures_fail_closed() {
        let policy = policy(None);
        let base = base_tree();
        let empty_source = candidate(0xc1, base.clone(), base.clone());
        let changed_target = candidate(0xc2, base.clone(), changed_result(&base));
        assert_eq!(
            relation(&empty_source, &changed_target, &policy),
            Ok(Relation::Changed)
        );

        let mut bad_id_target = changed_target.clone();
        bad_id_target.candidate.digest.pop();
        assert_eq!(
            relation(&empty_source, &bad_id_target, &policy),
            Err(CarryForwardError::InvalidCandidateId)
        );

        let source = candidate(0xc1, base.clone(), changed_result(&base));
        let target_base = rebased_tree();
        let target = candidate(0xc2, target_base.clone(), changed_result(&target_base));
        let mut bad_input = input(&source, &target, &policy);
        bad_input.scope.epoch = 4;
        assert!(matches!(
            replay_carry_forward(&bad_input),
            Err(CarryForwardError::Authorization(error))
                if error.kind() == pqvcs_server_identity::hard_authorization::AuthorizationErrorKind::StalePolicy
        ));
    }
}
