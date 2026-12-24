// Feature: m4-server-core, Property AT-14/AT-15/AT-A-HUM: review admission
use super::*;
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{RecordErrorKind, SignedHeader};
use pqvcs_server_identity::governance_test_fixtures::{
    account, header_digest, identity_event, key, merkle, prestate, replay_fixture, roster_fixture,
    roster_fixture_with_voter1_expiry, voter, DOMAIN, JLOG, PROPOSER, REPO, SERVICE, VOTER1,
    VOTER2,
};
use pqvcs_server_identity::hard_authorization::{AssuranceLevel, DecisionAttribution};
use pqvcs_server_identity::identity_v2;
use pqvcs_server_ops::review_verdict::{Carry, Relation};
use pqvcs_wire::policy::Rule;
use pqvcs_wire_test_support::wire as e;

fn revocation_prestate() -> Prestate {
    let mut fixture = roster_fixture();
    let subject = [
        identity_v2::TAG.to_vec(),
        e::sh_strict(VOTER1),
        e::d(0xd0),
        e::d(0x1d),
        e::d(VOTER1),
        e::d(0x21),
        e::u(0),
        e::u(6),
        e::u(1),
        e::u(1),
        e::k(VOTER1),
        e::b(b""),
        e::u(0),
        e::u(0),
        e::u(0),
        e::b(b""),
        e::b(b""),
        e::list(&[]),
        vec![0],
    ]
    .concat();
    let leaf = vec![0x66; 13];
    let refs: Vec<&[u8]> = fixture.leaves.iter().map(Vec::as_slice).collect();
    let event = identity_event(
        fixture.events.len() as u64,
        &header_digest(fixture.events.last().expect("genesis")),
        &subject,
        &leaf,
        fixture.leaves.len() as u64,
        &merkle(&refs),
    );
    fixture.events.push(event);
    fixture.subjects.push(subject);
    fixture.leaves.push(leaf);
    replay_fixture(&fixture)
}

fn review_policy(threshold: u64, eligible: &[[u8; 16]], assurance: AssuranceLevel) -> Policy {
    Policy {
        domain: DOMAIN,
        repo: Some(REPO),
        epoch: 3,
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
        rules: vec![
            Rule::Merge {
                pattern: b"**".to_vec(),
                mode: 2,
            },
            Rule::Hold {
                trigger: 2,
                pattern: b"**".to_vec(),
                parameter: 0,
                threshold,
                eligible: eligible.to_vec(),
                assurance: assurance.as_u64(),
                ttl_ms: 500,
                review_required: true,
            },
        ],
    }
}

fn decision_requirement(
    threshold: u64,
    eligible: &[[u8; 16]],
    assurance: AssuranceLevel,
) -> DecisionRequirement {
    DecisionRequirement {
        threshold,
        eligible: eligible.to_vec(),
        assurance,
        purpose: DecisionPurpose::Review,
    }
}

fn scope() -> PolicyScope {
    PolicyScope {
        domain: DOMAIN,
        repo: Some(REPO),
        epoch: 3,
    }
}

fn window() -> AcceptanceWindow {
    AcceptanceWindow {
        lower_ms: 10,
        upper_ms: 20,
    }
}

fn involvement() -> Involvement {
    Involvement {
        proposer_account: account(PROPOSER),
        author_account: account(PROPOSER),
        delegator_account: None,
    }
}

fn ctx() -> Ctx {
    Ctx {
        domain: DOMAIN,
        journal: JLOG,
        repo: Some(REPO),
        target_log: REPO,
        policy_epoch: 3,
    }
}

fn header(seed: u8) -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: b"ML-DSA-87".to_vec(),
        key_ids: vec![key(seed)],
        profile_offset: 0,
    }
}

fn verdict(seed: u8, action: Verdict) -> ReviewVerdict {
    ReviewVerdict {
        header: header(seed),
        ctx: ctx(),
        candidate: TypedId::sha384_filled(0xc1),
        generation: 7,
        account: account(seed),
        verdict: action,
        carry: Carry::Exact,
        involvement: 0,
        expires_ms: 30,
    }
}

fn verified(seed: u8) -> VerifiedReview {
    VerifiedReview {
        key: key(seed),
        role: Role::OriginalSubject,
        signer_class: SignerClass::HumanDevice,
        attribution: DecisionAttribution::Human,
        decision_id: TypedId::sha384_filled(seed.wrapping_add(0x40)),
    }
}

fn admission_input<'a>(
    prestate: &'a Prestate,
    policy: &'a Policy,
    requirement: &'a DecisionRequirement,
    active: &'a ProfileSet,
) -> ReviewAdmissionInput<'a> {
    ReviewAdmissionInput {
        prestate,
        policy,
        scope: scope(),
        expected_ctx: ctx(),
        requirement,
        involvement: involvement(),
        window: window(),
        active,
        capability_enabled: true,
        review_vote_validity_ms: Some(1_000),
        no_code_change_enabled: false,
        trivial_rebase_enabled: false,
        team_policy: true,
        signed_at_ms: 10,
        open_generation: 7,
        relation: Relation::Exact,
    }
}

fn evaluation_input<'a>(
    prestate: &'a Prestate,
    policy: &'a Policy,
    requirement: &'a DecisionRequirement,
) -> ReviewEvaluationInput<'a> {
    ReviewEvaluationInput {
        expected_ctx: ctx(),
        carry_relations: &[],
        no_code_change_enabled: false,
        trivial_rebase_enabled: false,
        prestate,
        policy,
        scope: scope(),
        requirement,
        involvement: involvement(),
        window: window(),
        capability_enabled: true,
    }
}

#[test]
// Feature: m4-server-core, Property AT-14: veto and withdrawal are journal state
fn approve_veto_withdraw_and_veto_history_are_journal_derived() {
    let prestate = prestate();
    let eligible = vec![account(VOTER1), account(VOTER2)];
    let policy = review_policy(2, &eligible, AssuranceLevel::Cooperative);
    let requirement = decision_requirement(2, &eligible, AssuranceLevel::Cooperative);
    let active = ProfileSet::all();
    let input = admission_input(&prestate, &policy, &requirement, &active);
    let mut reviews = ReviewAdmission::new();

    let approve = verdict(VOTER1, Verdict::Approve);
    let approve_facts = verified(VOTER1);
    let outcome = reviews
        .admit(&input, &approve, &approve_facts)
        .expect("eligible human approval");
    assert_eq!(outcome.effect, ReviewEffect::ApproveInstalled);
    assert!(!outcome.duplicate);
    assert_eq!(
        reviews.current_verdict_id(&ctx(), &TypedId::sha384_filled(0xc1), 7, &account(VOTER1)),
        Some(&approve_facts.decision_id)
    );

    let duplicate = reviews
        .admit(&input, &approve, &approve_facts)
        .expect("byte-identical retry");
    assert!(duplicate.duplicate);
    assert_eq!(
        reviews
            .history(&ctx(), &TypedId::sha384_filled(0xc1), 7)
            .map(<[_]>::len),
        Some(1)
    );

    let veto = verdict(VOTER2, Verdict::Veto);
    let veto_facts = verified(VOTER2);
    reviews
        .admit(&input, &veto, &veto_facts)
        .expect("eligible human veto");
    let evaluation_input = evaluation_input(&prestate, &policy, &requirement);
    let vetoed = reviews
        .evaluate(&evaluation_input, &TypedId::sha384_filled(0xc1), 7, &[])
        .expect("veto evaluation");
    assert_eq!(vetoed.status, ReviewEvaluationStatus::Vetoed);
    assert_eq!(vetoed.current_vetoes, vec![veto_facts.decision_id.clone()]);

    let withdraw = verdict(VOTER2, Verdict::Withdraw);
    let mut withdraw_facts = verified(VOTER2);
    withdraw_facts.decision_id = TypedId::sha384_filled(0x92);
    let outcome = reviews
        .admit(&input, &withdraw, &withdraw_facts)
        .expect("same-account withdrawal");
    assert_eq!(outcome.effect, ReviewEffect::Withdrawn);
    assert_eq!(
        reviews.current_verdict_id(&ctx(), &TypedId::sha384_filled(0xc1), 7, &account(VOTER2)),
        None
    );
    let pending = reviews
        .evaluate(&evaluation_input, &TypedId::sha384_filled(0xc1), 7, &[])
        .expect("post-withdrawal evaluation");
    assert_eq!(pending.status, ReviewEvaluationStatus::Pending);
    let history = reviews
        .history(&ctx(), &TypedId::sha384_filled(0xc1), 7)
        .expect("journal history");
    assert_eq!(
        history
            .iter()
            .map(|entry| entry.verdict)
            .collect::<Vec<_>>(),
        vec![Verdict::Approve, Verdict::Veto, Verdict::Withdraw]
    );
}

#[test]
// Feature: m4-server-core, Property AT-15/AT-A-HUM: non-human and self review fail closed
fn nonhuman_ineligible_involved_and_capability_fail_closed_without_mutation() {
    let prestate = prestate();
    let eligible = vec![account(VOTER1)];
    let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
    let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
    let active = ProfileSet::all();
    let input = admission_input(&prestate, &policy, &requirement, &active);
    let mut reviews = ReviewAdmission::new();
    let approve = verdict(VOTER1, Verdict::Approve);

    let mut disabled = input.clone();
    disabled.capability_enabled = false;
    let error = reviews
        .admit(&disabled, &approve, &verified(VOTER1))
        .expect_err("companion must be enabled");
    assert!(matches!(
        error,
        ReviewAdmissionError::Codec(codec) if codec.kind == RecordErrorKind::NotEnabled
    ));

    let mut agent_facts = verified(VOTER1);
    agent_facts.signer_class = SignerClass::Agent;
    assert!(matches!(
        reviews.admit(&input, &approve, &agent_facts),
        Err(ReviewAdmissionError::Codec(codec)) if codec.kind == RecordErrorKind::NotEnabled
    ));

    let mut unknown_facts = verified(VOTER1);
    unknown_facts.attribution = DecisionAttribution::Unknown;
    assert_eq!(
        reviews.admit(&input, &approve, &unknown_facts),
        Err(ReviewAdmissionError::NonHumanDecision)
    );

    let service_verdict = verdict(SERVICE, Verdict::Approve);
    let mut service_facts = verified(SERVICE);
    service_facts.signer_class = SignerClass::Service;
    service_facts.attribution = DecisionAttribution::Service;
    assert!(matches!(
        reviews.admit(&input, &service_verdict, &service_facts),
        Err(ReviewAdmissionError::Codec(codec)) if codec.kind == RecordErrorKind::NotEnabled
    ));

    let mut wrong_role = verified(VOTER1);
    wrong_role.role = Role::Proposer;
    assert_eq!(
        reviews.admit(&input, &approve, &wrong_role),
        Err(ReviewAdmissionError::WrongDecisionRole)
    );

    let ineligible = verdict(VOTER2, Verdict::Approve);
    assert_eq!(
        reviews.admit(&input, &ineligible, &verified(VOTER2)),
        Err(ReviewAdmissionError::IneligibleReviewer)
    );
    assert_eq!(
        reviews.history(&ctx(), &TypedId::sha384_filled(0xc1), 7),
        None
    );

    let self_eligible = vec![account(PROPOSER)];
    let self_policy = review_policy(1, &self_eligible, AssuranceLevel::Cooperative);
    let self_requirement = decision_requirement(1, &self_eligible, AssuranceLevel::Cooperative);
    let self_input = admission_input(&prestate, &self_policy, &self_requirement, &active);
    let self_verdict = verdict(PROPOSER, Verdict::Approve);
    assert_eq!(
        reviews.admit(&self_input, &self_verdict, &verified(PROPOSER)),
        Err(ReviewAdmissionError::SelfReview)
    );
    assert_eq!(
        reviews.history(&ctx(), &TypedId::sha384_filled(0xc1), 7),
        None
    );
}

#[test]
// Feature: m4-server-core, Property AT-14: binding, carry and validity are exact
fn generation_carry_context_expiry_and_fd09_validity_are_exact() {
    let prestate = prestate();
    let eligible = vec![account(VOTER1)];
    let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
    let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
    let active = ProfileSet::all();
    let input = admission_input(&prestate, &policy, &requirement, &active);
    let mut reviews = ReviewAdmission::new();
    let approve = verdict(VOTER1, Verdict::Approve);
    let facts = verified(VOTER1);

    let mut stale_input = input.clone();
    stale_input.open_generation = 6;
    assert!(matches!(
        reviews.admit(&stale_input, &approve, &facts),
        Err(ReviewAdmissionError::Codec(_))
    ));

    let mut changed_input = input.clone();
    changed_input.relation = Relation::Changed;
    assert!(matches!(
        reviews.admit(&changed_input, &approve, &facts),
        Err(ReviewAdmissionError::Codec(_))
    ));

    let mut no_validity = input.clone();
    no_validity.review_vote_validity_ms = None;
    assert_eq!(
        reviews.admit(&no_validity, &approve, &facts),
        Err(ReviewAdmissionError::ValidityUnavailable)
    );

    let mut too_long = approve.clone();
    too_long.expires_ms = 2_000;
    assert_eq!(
        reviews.admit(&input, &too_long, &facts),
        Err(ReviewAdmissionError::InvalidValidityPeriod)
    );

    let mut expired = approve.clone();
    expired.expires_ms = 19;
    assert_eq!(
        reviews.admit(&input, &expired, &facts),
        Err(ReviewAdmissionError::ExpiredVerdict)
    );

    let mut wrong_context = approve.clone();
    wrong_context.ctx.policy_epoch = 2;
    assert_eq!(
        reviews.admit(&input, &wrong_context, &facts),
        Err(ReviewAdmissionError::ScopeMismatch)
    );

    let mut carry = approve.clone();
    carry.carry = Carry::NoCodeChange;
    let mut no_code_input = input.clone();
    no_code_input.relation = Relation::NoCodeChange;
    assert_eq!(
        reviews.admit(&no_code_input, &carry, &facts),
        Err(ReviewAdmissionError::CarryNotPermitted)
    );
    no_code_input.no_code_change_enabled = true;
    reviews
        .admit(&no_code_input, &carry, &facts)
        .expect("policy-permitted NO_CODE_CHANGE carry");
    assert_eq!(
        reviews
            .history(&ctx(), &TypedId::sha384_filled(0xc1), 7)
            .map(<[_]>::len),
        Some(1)
    );
}

#[test]
// Feature: m4-server-core, Property AT-15/AT-A-HUM: quorum uses distinct eligible accounts
fn independent_account_quorum_is_counted_by_distinct_accounts() {
    let prestate = prestate();
    let eligible = vec![account(VOTER1), account(VOTER2)];
    let policy = review_policy(2, &eligible, AssuranceLevel::IndependentAccount);
    let requirement = decision_requirement(2, &eligible, AssuranceLevel::IndependentAccount);
    let active = ProfileSet::all();
    let input = admission_input(&prestate, &policy, &requirement, &active);
    let mut reviews = ReviewAdmission::new();

    reviews
        .admit(
            &input,
            &verdict(VOTER1, Verdict::Approve),
            &verified(VOTER1),
        )
        .expect("first approval");
    let evaluation_input = evaluation_input(&prestate, &policy, &requirement);
    let pending = reviews
        .evaluate(&evaluation_input, &TypedId::sha384_filled(0xc1), 7, &[])
        .expect("one approval cannot meet a two-account floor");
    assert_eq!(pending.status, ReviewEvaluationStatus::Pending);
    assert_eq!(pending.counted_accounts, vec![account(VOTER1)]);

    let mut second_facts = verified(VOTER1);
    second_facts.decision_id = TypedId::sha384_filled(0x91);
    reviews
        .admit(&input, &verdict(VOTER1, Verdict::Approve), &second_facts)
        .expect("same-account replacement");
    let still_pending = reviews
        .evaluate(&evaluation_input, &TypedId::sha384_filled(0xc1), 7, &[])
        .expect("same account is not a second account");
    assert_eq!(still_pending.status, ReviewEvaluationStatus::Pending);

    reviews
        .admit(
            &input,
            &verdict(VOTER2, Verdict::Approve),
            &verified(VOTER2),
        )
        .expect("second distinct approval");
    let approved = reviews
        .evaluate(&evaluation_input, &TypedId::sha384_filled(0xc1), 7, &[])
        .expect("two distinct eligible accounts");
    assert_eq!(approved.status, ReviewEvaluationStatus::Approved);
    assert_eq!(
        approved.approval_assurance,
        Some(ApprovalAssurance::IndependentAccount)
    );
    assert_eq!(
        approved.counted_accounts,
        vec![account(VOTER1), account(VOTER2)]
    );
}

#[test]
// Feature: m4-server-core, Property AT-A-HUM: stronger assurance never silently downgrades
fn stronger_assurance_fails_without_independent_evidence() {
    let prestate = prestate();
    let eligible = vec![account(VOTER1)];
    let policy = review_policy(1, &eligible, AssuranceLevel::IsolatedHuman);
    let requirement = decision_requirement(1, &eligible, AssuranceLevel::IsolatedHuman);
    let active = ProfileSet::all();
    let input = admission_input(&prestate, &policy, &requirement, &active);
    let mut reviews = ReviewAdmission::new();
    reviews
        .admit(
            &input,
            &verdict(VOTER1, Verdict::Approve),
            &verified(VOTER1),
        )
        .expect("admission is independent of later quorum evaluation");

    let error = reviews
        .evaluate(
            &evaluation_input(&prestate, &policy, &requirement),
            &TypedId::sha384_filled(0xc1),
            7,
            &[],
        )
        .expect_err("missing isolated evidence must fail closed");
    match error {
        ReviewAdmissionError::InsufficientAssurance {
            required,
            established,
            accounts_below_required,
        } => {
            assert_eq!(required, AssuranceLevel::IsolatedHuman);
            assert_ne!(established, ApprovalAssurance::IsolatedDeviceApproval);
            assert_eq!(accounts_below_required, vec![account(VOTER1)]);
        }
        other => panic!("unexpected error {other}"),
    }
}

#[test]
// Feature: m4-server-core, Property AT-15: signed involvement is verified, not trusted away
fn signed_nonzero_involvement_is_not_counted_and_team_policy_refuses_it() {
    let prestate = prestate();
    let eligible = vec![account(VOTER1)];
    let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
    let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
    let active = ProfileSet::all();
    let input = admission_input(&prestate, &policy, &requirement, &active);
    let mut involved = verdict(VOTER1, Verdict::Approve);
    involved.involvement = 1;
    let facts = verified(VOTER1);

    let mut team_reviews = ReviewAdmission::new();
    assert!(matches!(
        team_reviews.admit(&input, &involved, &facts),
        Err(ReviewAdmissionError::Codec(_))
    ));
    assert_eq!(
        team_reviews.history(&ctx(), &TypedId::sha384_filled(0xc1), 7),
        None
    );

    let mut solo_input = input.clone();
    solo_input.team_policy = false;
    let mut solo_reviews = ReviewAdmission::new();
    solo_reviews
        .admit(&solo_input, &involved, &facts)
        .expect("solo policy may journal a signed involvement claim");
    let evaluation = solo_reviews
        .evaluate(
            &evaluation_input(&prestate, &policy, &requirement),
            &TypedId::sha384_filled(0xc1),
            7,
            &[],
        )
        .expect("non-countable involved review");
    assert_eq!(evaluation.status, ReviewEvaluationStatus::Pending);
    assert_eq!(evaluation.counted_accounts, Vec::<[u8; 16]>::new());
}

#[test]
// Feature: m4-server-core, Property AT-14: withdrawal is exact and non-mutating on failure
fn withdraw_requires_same_accounts_existing_current_verdict() {
    let prestate = prestate();
    let eligible = vec![account(VOTER1)];
    let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
    let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
    let active = ProfileSet::all();
    let input = admission_input(&prestate, &policy, &requirement, &active);
    let mut reviews = ReviewAdmission::new();
    let withdraw = verdict(VOTER1, Verdict::Withdraw);
    let withdraw_facts = verified(VOTER1);
    assert_eq!(
        reviews.admit(&input, &withdraw, &withdraw_facts),
        Err(ReviewAdmissionError::NoExistingVerdict)
    );
    assert_eq!(
        reviews.history(&ctx(), &TypedId::sha384_filled(0xc1), 7),
        None
    );

    reviews
        .admit(
            &input,
            &verdict(VOTER1, Verdict::Approve),
            &verified(VOTER1),
        )
        .expect("approval");
    let mut distinct_withdraw_facts = verified(VOTER1);
    distinct_withdraw_facts.decision_id = TypedId::sha384_filled(0x93);
    reviews
        .admit(&input, &withdraw, &distinct_withdraw_facts)
        .expect("withdraw own current verdict");
    let evaluation = reviews
        .evaluate(
            &evaluation_input(&prestate, &policy, &requirement),
            &TypedId::sha384_filled(0xc1),
            7,
            &[],
        )
        .expect("withdrawn quorum is absent");
    assert_eq!(evaluation.status, ReviewEvaluationStatus::Pending);
    assert_eq!(evaluation.journal_entries, 2);
}

fn isolation_evidence(seed: u8, subject_id: TypedId) -> Vec<AssuranceEvidence> {
    use pqvcs_server_identity::approval_basis::EvidenceBinding;
    let binding = EvidenceBinding {
        decision_id: verified(seed).decision_id,
        subject_id,
        account: account(seed),
        key: key(seed),
        key_role: Role::OriginalSubject,
        policy_epoch: 3,
    };
    vec![
        AssuranceEvidence::IsolatedKeyProvisioning {
            evidence_id: TypedId::sha384_filled(seed.wrapping_add(0x30)),
            binding: binding.clone(),
        },
        AssuranceEvidence::TrustedConfirmation {
            evidence_id: TypedId::sha384_filled(seed.wrapping_add(0x20)),
            binding,
        },
    ]
}

#[test]
fn signed_context_is_immutable_across_admission_evaluation_and_retries() {
    let prestate = prestate();
    let eligible = vec![account(VOTER1)];
    let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
    let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
    let active = ProfileSet::all();
    for action in [Verdict::Approve, Verdict::Veto] {
        let mut reviews = ReviewAdmission::new();
        let input = admission_input(&prestate, &policy, &requirement, &active);
        let vote = verdict(VOTER1, action);
        let facts = verified(VOTER1);
        reviews.admit(&input, &vote, &facts).unwrap();
        let original = reviews.clone();
        let eval = evaluation_input(&prestate, &policy, &requirement);
        for field in 0..5 {
            let mut changed_ctx = ctx();
            let mut changed_policy = policy.clone();
            let mut changed_scope = scope();
            match field {
                0 => {
                    changed_ctx.policy_epoch += 1;
                    changed_policy.epoch += 1;
                    changed_scope.epoch += 1;
                }
                1 => changed_ctx.target_log = [0x42; 16],
                2 => changed_ctx.journal = [0x43; 16],
                3 => {
                    changed_ctx.repo = Some([0x44; 16]);
                    changed_policy.repo = changed_ctx.repo;
                    changed_scope.repo = changed_ctx.repo;
                }
                _ => {
                    changed_ctx.domain = [0x45; 16];
                    changed_policy.domain = changed_ctx.domain;
                    changed_scope.domain = changed_ctx.domain;
                }
            }
            let mut changed_eval = eval.clone();
            changed_eval.expected_ctx = changed_ctx.clone();
            changed_eval.policy = &changed_policy;
            changed_eval.scope = changed_scope;
            assert_eq!(
                reviews.evaluate(&changed_eval, &TypedId::sha384_filled(0xc1), 7, &[]),
                Err(ReviewAdmissionError::ScopeMismatch)
            );
            let mut changed_input = input.clone();
            changed_input.expected_ctx = changed_ctx.clone();
            changed_input.policy = &changed_policy;
            changed_input.scope = changed_scope;
            assert_eq!(
                reviews.admit(&changed_input, &vote, &facts),
                Err(ReviewAdmissionError::ScopeMismatch)
            );
            let mut changed_vote = vote.clone();
            changed_vote.ctx = changed_ctx;
            let mut changed_facts = facts.clone();
            changed_facts.decision_id = TypedId::sha384_filled(0x99);
            assert_eq!(
                reviews.admit(&changed_input, &changed_vote, &changed_facts),
                Err(ReviewAdmissionError::ScopeMismatch)
            );
        }
        assert_eq!(reviews, original);
        assert_eq!(
            reviews
                .history(&ctx(), &TypedId::sha384_filled(0xc1), 7)
                .map(<[_]>::len),
            Some(1)
        );
        let mut other_log = ctx();
        other_log.target_log = [0x55; 16];
        assert_eq!(
            reviews.history(&other_log, &TypedId::sha384_filled(0xc1), 7),
            None
        );
        // Retries remain idempotent even when their old generation/expiry is no longer live.
        let mut retry = input.clone();
        retry.open_generation += 1;
        retry.signed_at_ms = 100;
        assert!(reviews.admit(&retry, &vote, &facts).unwrap().duplicate);
        retry.capability_enabled = false;
        assert!(
            matches!(reviews.admit(&retry, &vote, &facts), Err(ReviewAdmissionError::Codec(error)) if error.kind == RecordErrorKind::NotEnabled)
        );
        assert_eq!(reviews, original);
    }
}

#[test]
fn carried_reviews_apply_to_distinct_targets_with_original_evidence_binding() {
    let prestate = prestate();
    let eligible = vec![account(VOTER1)];
    let active = ProfileSet::all();
    for (carry, relation) in [
        (Carry::NoCodeChange, Relation::NoCodeChange),
        (Carry::TrivialRebase, Relation::TrivialRebase),
    ] {
        for action in [Verdict::Approve, Verdict::Veto] {
            let policy = review_policy(1, &eligible, AssuranceLevel::IsolatedHuman);
            let requirement = decision_requirement(1, &eligible, AssuranceLevel::IsolatedHuman);
            let mut input = admission_input(&prestate, &policy, &requirement, &active);
            input.no_code_change_enabled = true;
            input.trivial_rebase_enabled = true;
            let mut vote = verdict(VOTER1, action);
            vote.carry = carry;
            let mut reviews = ReviewAdmission::new();
            reviews.admit(&input, &vote, &verified(VOTER1)).unwrap();
            let relations = [ReviewCarryRelation::from_replay(
                vote.candidate.clone(),
                TypedId::sha384_filled(0xc2),
                scope(),
                relation,
            )];
            let mut eval = evaluation_input(&prestate, &policy, &requirement);
            eval.carry_relations = &relations;
            eval.no_code_change_enabled = true;
            eval.trivial_rebase_enabled = true;
            let evidence = if action == Verdict::Approve {
                isolation_evidence(VOTER1, vote.candidate.clone())
            } else {
                vec![]
            };
            let expected = if action == Verdict::Approve {
                ReviewEvaluationStatus::Approved
            } else {
                ReviewEvaluationStatus::Vetoed
            };
            assert_eq!(
                reviews
                    .evaluate(&eval, &TypedId::sha384_filled(0xc2), 7, &evidence)
                    .unwrap()
                    .status,
                expected
            );
            if action == Verdict::Approve {
                let wrong_evidence = isolation_evidence(VOTER1, TypedId::sha384_filled(0xc2));
                assert!(
                    matches!(reviews.evaluate(&eval, &TypedId::sha384_filled(0xc2), 7, &wrong_evidence), Err(ReviewAdmissionError::Authorization(error)) if error.kind() == AuthorizationErrorKind::InvalidAssuranceEvidence)
                );
            }
            assert_eq!(
                reviews
                    .evaluate(&eval, &TypedId::sha384_filled(0xc2), 8, &[])
                    .unwrap()
                    .status,
                ReviewEvaluationStatus::Pending
            );
            eval.carry_relations = &[];
            assert_eq!(
                reviews
                    .evaluate(&eval, &TypedId::sha384_filled(0xc2), 7, &[])
                    .unwrap()
                    .status,
                ReviewEvaluationStatus::Pending
            );
            eval.carry_relations = &relations;
            eval.no_code_change_enabled = false;
            eval.trivial_rebase_enabled = false;
            assert_eq!(
                reviews
                    .evaluate(&eval, &TypedId::sha384_filled(0xc2), 7, &[])
                    .unwrap()
                    .status,
                ReviewEvaluationStatus::Pending
            );
        }
    }
}

#[test]
fn exact_carry_and_changed_relations_never_authorize_replacements() {
    let prestate = prestate();
    let eligible = vec![account(VOTER1)];
    let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
    let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
    let active = ProfileSet::all();
    let mut reviews = ReviewAdmission::new();
    reviews
        .admit(
            &admission_input(&prestate, &policy, &requirement, &active),
            &verdict(VOTER1, Verdict::Approve),
            &verified(VOTER1),
        )
        .unwrap();
    for relation in [
        Relation::NoCodeChange,
        Relation::TrivialRebase,
        Relation::Changed,
    ] {
        let relations = [ReviewCarryRelation::from_replay(
            TypedId::sha384_filled(0xc1),
            TypedId::sha384_filled(0xc2),
            scope(),
            relation,
        )];
        let mut eval = evaluation_input(&prestate, &policy, &requirement);
        eval.carry_relations = &relations;
        eval.no_code_change_enabled = true;
        eval.trivial_rebase_enabled = true;
        assert_eq!(
            reviews
                .evaluate(&eval, &TypedId::sha384_filled(0xc2), 7, &[])
                .unwrap()
                .status,
            ReviewEvaluationStatus::Pending
        );
    }
}

#[test]
// Feature: m4-server-core, Property AT-14/AT-A-HUM: an expired carried approval cannot release
fn expired_carried_approval_cannot_release_a_distinct_target() {
    let prestate = prestate();
    let eligible = vec![account(VOTER1)];
    let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
    let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
    let active = ProfileSet::all();
    let mut input = admission_input(&prestate, &policy, &requirement, &active);
    input.no_code_change_enabled = true;
    let mut vote = verdict(VOTER1, Verdict::Approve);
    vote.carry = Carry::NoCodeChange;
    let mut reviews = ReviewAdmission::new();
    reviews.admit(&input, &vote, &verified(VOTER1)).unwrap();

    let relations = [ReviewCarryRelation::from_replay(
        vote.candidate.clone(),
        TypedId::sha384_filled(0xc2),
        scope(),
        Relation::NoCodeChange,
    )];
    let mut eval = evaluation_input(&prestate, &policy, &requirement);
    eval.carry_relations = &relations;
    eval.no_code_change_enabled = true;
    assert_eq!(
        reviews.evaluate(&eval, &TypedId::sha384_filled(0xc3), 7, &[]),
        Err(ReviewAdmissionError::CarryNotPermitted)
    );
    let wrong_scope = [ReviewCarryRelation::from_replay(
        vote.candidate.clone(),
        TypedId::sha384_filled(0xc2),
        PolicyScope {
            epoch: 4,
            ..scope()
        },
        Relation::NoCodeChange,
    )];
    eval.carry_relations = &wrong_scope;
    assert_eq!(
        reviews.evaluate(&eval, &TypedId::sha384_filled(0xc2), 7, &[]),
        Err(ReviewAdmissionError::CarryNotPermitted)
    );
    eval.carry_relations = &relations;
    eval.window = AcceptanceWindow {
        lower_ms: 20,
        upper_ms: 30,
    };
    assert_eq!(
        reviews
            .evaluate(&eval, &TypedId::sha384_filled(0xc2), 7, &[])
            .unwrap()
            .status,
        ReviewEvaluationStatus::Approved
    );

    eval.window.upper_ms = 31;
    let expired = reviews
        .evaluate(&eval, &TypedId::sha384_filled(0xc2), 7, &[])
        .unwrap();
    assert_eq!(expired.status, ReviewEvaluationStatus::Pending);
    assert_eq!(expired.counted_accounts, Vec::<[u8; 16]>::new());
}

#[test]
fn public_decision_evaluators_cannot_bypass_mandatory_review_gate() {
    let prestate = prestate();
    let eligible = vec![account(VOTER1)];
    let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
    let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
    let decision = DecisionWitness {
        account: account(VOTER1),
        key: key(VOTER1),
        role: Role::OriginalSubject,
        attribution: DecisionAttribution::Human,
        decision_id: verified(VOTER1).decision_id,
        subject_id: TypedId::sha384_filled(0xc1),
    };
    let decisions = [decision];
    let input = DecisionEvaluationInput {
        prestate: &prestate,
        policy: &policy,
        scope: scope(),
        requirement: &requirement,
        involvement: involvement(),
        window: window(),
        subject_id: TypedId::sha384_filled(0xc1),
        decisions: &decisions,
        assurance_evidence: &[],
    };
    assert_eq!(
        pqvcs_server_identity::hard_authorization::evaluate_human_decision_basis(input.clone())
            .unwrap_err()
            .kind(),
        AuthorizationErrorKind::UnsupportedPolicyFeature
    );
    assert_eq!(
        pqvcs_server_identity::hard_authorization::evaluate_human_decisions(input)
            .unwrap_err()
            .kind(),
        AuthorizationErrorKind::UnsupportedPolicyFeature
    );
    let active = ProfileSet::all();
    let mut reviews = ReviewAdmission::new();
    reviews
        .admit(
            &admission_input(&prestate, &policy, &requirement, &active),
            &verdict(VOTER1, Verdict::Approve),
            &verified(VOTER1),
        )
        .unwrap();
    let mut eval = evaluation_input(&prestate, &policy, &requirement);
    assert_eq!(
        reviews
            .evaluate(&eval, &TypedId::sha384_filled(0xc1), 7, &[])
            .unwrap()
            .status,
        ReviewEvaluationStatus::Approved
    );
    eval.capability_enabled = false;
    assert!(
        matches!(reviews.evaluate(&eval, &TypedId::sha384_filled(0xc1), 7, &[]), Err(ReviewAdmissionError::Codec(error)) if error.kind == RecordErrorKind::NotEnabled)
    );
}

#[test]
fn veto_expiry_must_precede_the_entire_acceptance_interval() {
    let prestate = prestate();
    let eligible = vec![account(VOTER1), account(VOTER2)];
    let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
    let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
    let active = ProfileSet::all();
    let input = admission_input(&prestate, &policy, &requirement, &active);
    let mut reviews = ReviewAdmission::new();
    reviews
        .admit(&input, &verdict(VOTER1, Verdict::Veto), &verified(VOTER1))
        .unwrap();
    let mut approve = verdict(VOTER2, Verdict::Approve);
    approve.expires_ms = 100;
    reviews.admit(&input, &approve, &verified(VOTER2)).unwrap();
    let mut eval = evaluation_input(&prestate, &policy, &requirement);
    for lower in [20, 30] {
        eval.window = AcceptanceWindow {
            lower_ms: lower,
            upper_ms: 40,
        };
        assert_eq!(
            reviews
                .evaluate(&eval, &TypedId::sha384_filled(0xc1), 7, &[])
                .unwrap()
                .status,
            ReviewEvaluationStatus::Vetoed
        );
    }
    eval.window.lower_ms = 31;
    assert_eq!(
        reviews
            .evaluate(&eval, &TypedId::sha384_filled(0xc1), 7, &[])
            .unwrap()
            .status,
        ReviewEvaluationStatus::Approved
    );
}

#[test]
fn ordinary_hold_cannot_supply_a_mandatory_review_requirement() {
    let prestate = prestate();
    let eligible = vec![account(VOTER1)];
    let mut policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
    let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
    let mut ordinary = policy.rules[1].clone();
    if let Rule::Hold {
        review_required,
        eligible,
        ..
    } = &mut ordinary
    {
        *review_required = false;
        *eligible = vec![account(VOTER2)];
    }
    policy.rules.push(ordinary);
    let wrong_requirement =
        decision_requirement(1, &[account(VOTER2)], AssuranceLevel::Cooperative);
    let active = ProfileSet::all();
    let mut reviews = ReviewAdmission::new();
    assert_eq!(
        reviews.admit(
            &admission_input(&prestate, &policy, &wrong_requirement, &active),
            &verdict(VOTER2, Verdict::Approve),
            &verified(VOTER2)
        ),
        Err(ReviewAdmissionError::RequirementMismatch)
    );
    assert_eq!(
        reviews.evaluate(
            &evaluation_input(&prestate, &policy, &wrong_requirement),
            &TypedId::sha384_filled(0xc1),
            7,
            &[]
        ),
        Err(ReviewAdmissionError::RequirementMismatch)
    );
    reviews
        .admit(
            &admission_input(&prestate, &policy, &requirement, &active),
            &verdict(VOTER1, Verdict::Approve),
            &verified(VOTER1),
        )
        .unwrap();
    assert_eq!(
        reviews
            .evaluate(
                &evaluation_input(&prestate, &policy, &requirement),
                &TypedId::sha384_filled(0xc1),
                7,
                &[]
            )
            .unwrap()
            .status,
        ReviewEvaluationStatus::Approved
    );
}

#[test]
fn stale_authority_does_not_block_fresh_quorum_and_malformed_evidence_is_refused() {
    let prestate = prestate();
    let revoked = revocation_prestate();
    assert!(!revoked.replayed_key(&key(VOTER1)).unwrap().active);
    let eligible = vec![account(VOTER1), account(VOTER2)];
    let policy = review_policy(1, &eligible, AssuranceLevel::IsolatedHuman);
    let requirement = decision_requirement(1, &eligible, AssuranceLevel::IsolatedHuman);
    let active = ProfileSet::all();
    for action in [Verdict::Approve, Verdict::Veto] {
        let input = admission_input(&prestate, &policy, &requirement, &active);
        let mut reviews = ReviewAdmission::new();
        reviews
            .admit(&input, &verdict(VOTER1, action), &verified(VOTER1))
            .unwrap();
        reviews
            .admit(
                &input,
                &verdict(VOTER2, Verdict::Approve),
                &verified(VOTER2),
            )
            .unwrap();
        let mut evidence = isolation_evidence(VOTER2, TypedId::sha384_filled(0xc1));
        if action == Verdict::Approve {
            evidence.extend(isolation_evidence(VOTER1, TypedId::sha384_filled(0xc1)));
        }
        let eval = evaluation_input(&revoked, &policy, &requirement);
        let result = reviews
            .evaluate(&eval, &TypedId::sha384_filled(0xc1), 7, &evidence)
            .unwrap();
        assert_eq!(result.status, ReviewEvaluationStatus::Approved);
        assert_eq!(result.counted_accounts, vec![account(VOTER2)]);
        assert_eq!(
            reviews
                .history(&ctx(), &TypedId::sha384_filled(0xc1), 7)
                .unwrap()
                .len(),
            2
        );
        let mut policy = policy.clone();
        if let Rule::Hold { eligible, .. } = &mut policy.rules[1] {
            *eligible = vec![account(VOTER2)];
        }
        let requirement =
            decision_requirement(1, &[account(VOTER2)], AssuranceLevel::IsolatedHuman);
        let mut eval = evaluation_input(&prestate, &policy, &requirement);
        assert_eq!(
            reviews
                .evaluate(&eval, &TypedId::sha384_filled(0xc1), 7, &evidence)
                .unwrap()
                .status,
            ReviewEvaluationStatus::Approved
        );
        eval.involvement.delegator_account = Some(account(VOTER1));
        assert_eq!(
            reviews
                .evaluate(&eval, &TypedId::sha384_filled(0xc1), 7, &evidence)
                .unwrap()
                .status,
            ReviewEvaluationStatus::Approved
        );
        if action == Verdict::Approve {
            if let AssuranceEvidence::TrustedConfirmation { binding, .. } =
                evidence.last_mut().unwrap()
            {
                binding.policy_epoch += 1;
            }
            assert!(
                matches!(reviews.evaluate(&eval, &TypedId::sha384_filled(0xc1), 7, &evidence), Err(ReviewAdmissionError::Authorization(error)) if error.kind() == AuthorizationErrorKind::InvalidAssuranceEvidence)
            );
        }
    }
}

#[test]
fn reversed_windows_fail_before_any_admission_or_evaluation_result() {
    let prestate = prestate();
    let eligible = vec![account(VOTER1)];
    let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
    let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
    let active = ProfileSet::all();
    let invalid = AcceptanceWindow {
        lower_ms: 25,
        upper_ms: 20,
    };
    for action in [None, Some(Verdict::Approve), Some(Verdict::Veto)] {
        let mut reviews = ReviewAdmission::new();
        let mut input = admission_input(&prestate, &policy, &requirement, &active);
        if let Some(action) = action {
            reviews
                .admit(&input, &verdict(VOTER1, action), &verified(VOTER1))
                .unwrap();
        }
        let before = reviews.clone();
        input.window = invalid;
        assert!(
            matches!(reviews.admit(&input, &verdict(VOTER1, Verdict::Approve), &verified(VOTER1)), Err(ReviewAdmissionError::Authorization(error)) if error.kind() == AuthorizationErrorKind::InvalidWindow)
        );
        assert_eq!(reviews, before);
        let mut eval = evaluation_input(&prestate, &policy, &requirement);
        eval.window = invalid;
        assert!(
            matches!(reviews.evaluate(&eval, &TypedId::sha384_filled(0xc1), 7, &[]), Err(ReviewAdmissionError::Authorization(error)) if error.kind() == AuthorizationErrorKind::InvalidWindow)
        );
    }
}

#[test]
fn carried_and_target_reviews_share_quorum_and_latest_withdrawals_win() {
    let prestate = prestate();
    let eligible = vec![account(VOTER1), account(VOTER2)];
    let policy = review_policy(2, &eligible, AssuranceLevel::IndependentAccount);
    let requirement = decision_requirement(2, &eligible, AssuranceLevel::IndependentAccount);
    let active = ProfileSet::all();
    let input = admission_input(&prestate, &policy, &requirement, &active);
    let mut source = verdict(VOTER1, Verdict::Approve);
    source.carry = Carry::NoCodeChange;
    let mut carry_input = input.clone();
    carry_input.no_code_change_enabled = true;
    let mut reviews = ReviewAdmission::new();
    reviews
        .admit(&carry_input, &source, &verified(VOTER1))
        .unwrap();
    let mut target = verdict(VOTER2, Verdict::Approve);
    target.candidate = TypedId::sha384_filled(0xc2);
    reviews.admit(&input, &target, &verified(VOTER2)).unwrap();
    let relations = [ReviewCarryRelation::from_replay(
        TypedId::sha384_filled(0xc1),
        TypedId::sha384_filled(0xc2),
        scope(),
        Relation::NoCodeChange,
    )];
    let mut eval = evaluation_input(&prestate, &policy, &requirement);
    eval.carry_relations = &relations;
    eval.no_code_change_enabled = true;
    let result = reviews
        .evaluate(&eval, &TypedId::sha384_filled(0xc2), 7, &[])
        .unwrap();
    assert_eq!(result.status, ReviewEvaluationStatus::Approved);
    assert_eq!(result.counted_accounts, eligible);
    // A direct target verdict supersedes the carried verdict by journal order.
    let mut replacement = source.clone();
    replacement.candidate = TypedId::sha384_filled(0xc2);
    replacement.carry = Carry::Exact;
    replacement.verdict = Verdict::Veto;
    let mut facts = verified(VOTER1);
    facts.decision_id = TypedId::sha384_filled(0x81);
    reviews.admit(&input, &replacement, &facts).unwrap();
    assert_eq!(
        reviews
            .evaluate(&eval, &TypedId::sha384_filled(0xc2), 7, &[])
            .unwrap()
            .status,
        ReviewEvaluationStatus::Vetoed
    );
    replacement.verdict = Verdict::Withdraw;
    facts.decision_id = TypedId::sha384_filled(0x82);
    reviews.admit(&input, &replacement, &facts).unwrap();
    let result = reviews
        .evaluate(&eval, &TypedId::sha384_filled(0xc2), 7, &[])
        .unwrap();
    assert_eq!(result.status, ReviewEvaluationStatus::Pending);
    assert_eq!(result.counted_accounts, vec![account(VOTER2)]);
    assert_eq!(
        reviews.current_verdict_id(&ctx(), &TypedId::sha384_filled(0xc2), 7, &account(VOTER1)),
        None
    );
    // A withdrawal of the original subject also invalidates carry from it.
    let mut withdrawn = source;
    withdrawn.verdict = Verdict::Withdraw;
    facts.decision_id = TypedId::sha384_filled(0x83);
    reviews.admit(&carry_input, &withdrawn, &facts).unwrap();
    assert_eq!(
        reviews.evaluate(&eval, &TypedId::sha384_filled(0xc3), 7, &[]),
        Err(ReviewAdmissionError::CarryNotPermitted)
    );
    assert_eq!(
        reviews
            .history(&ctx(), &TypedId::sha384_filled(0xc1), 7)
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn expired_signing_keys_invalidate_vetoes_and_do_not_poison_approval_quorum() {
    let prestate = replay_fixture(&roster_fixture_with_voter1_expiry(200));
    let eligible = vec![account(VOTER1), account(VOTER2)];
    let policy = review_policy(1, &eligible, AssuranceLevel::Cooperative);
    let requirement = decision_requirement(1, &eligible, AssuranceLevel::Cooperative);
    let active = ProfileSet::all();
    let input = admission_input(&prestate, &policy, &requirement, &active);
    for action in [Verdict::Veto, Verdict::Approve] {
        let mut reviews = ReviewAdmission::new();
        let mut vote = verdict(VOTER1, action);
        vote.expires_ms = 500;
        reviews.admit(&input, &vote, &verified(VOTER1)).unwrap();
        let mut fresh = verdict(VOTER2, Verdict::Approve);
        fresh.expires_ms = 500;
        reviews.admit(&input, &fresh, &verified(VOTER2)).unwrap();
        let mut eval = evaluation_input(&prestate, &policy, &requirement);
        eval.window = AcceptanceWindow {
            lower_ms: 190,
            upper_ms: 210,
        };
        let result = reviews
            .evaluate(&eval, &TypedId::sha384_filled(0xc1), 7, &[])
            .unwrap();
        assert_eq!(result.status, ReviewEvaluationStatus::Approved);
        assert_eq!(result.counted_accounts, vec![account(VOTER2)]);
        assert_eq!(result.journal_entries, 2);
    }
}
