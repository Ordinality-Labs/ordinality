use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_identity::endorsement::Role;
use pqvcs_server_identity::identity_replay::{Prestate, PURPOSE_LAND};
use pqvcs_wire::policy::{Policy, Rule};
use std::fmt;

// Feature: m4-server-core, Property AT-14/AT-15/AT-16/AT-A-HUM: hard authorization
pub(crate) use pqvcs_server_identity::governance_test_fixtures::{account, key, prestate, voter};
use pqvcs_server_identity::governance_test_fixtures::{
    key_id, typed_inner, DOMAIN, PROPOSER, REPO, SERVICE, VOTER1, VOTER2,
};
use pqvcs_server_identity::hard_authorization::{
    authorize_policy_update, evaluate_human_decision_basis, evaluate_human_decisions,
    evaluate_land_authorization, AcceptanceWindow, ApprovalAssurance, AssuranceLevel,
    AuthorizationError, AuthorizationErrorKind, DecisionAttribution, DecisionEvaluationInput,
    DecisionPurpose, DecisionRequirement, DecisionWitness, DeltaChange, HoldTrigger, Involvement,
    LandAuthorizationInput, MergeMode, PolicyDecision, PolicyScope, PolicyUpdateInput, TreeDelta,
    TreeDeltaEntry, TreeObjectKind,
};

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
        alg: pqvcs_server_foundation::rec_codec::HashAlg::Sha384,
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
    let evaluation =
        evaluate_human_decision_basis(decision_input(&prestate, &policy, &requirement, &decisions))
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
    let evaluation =
        evaluate_human_decision_basis(decision_input(&prestate, &policy, &requirement, &decisions))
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
