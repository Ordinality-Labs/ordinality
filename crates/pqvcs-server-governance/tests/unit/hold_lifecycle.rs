use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_identity::approval_basis::{ApprovalAssurance, AssuranceEvidence};
use pqvcs_server_identity::hard_authorization::{
    AcceptanceWindow, DecisionWitness, HoldRequirement, Involvement, PolicyScope,
};
use pqvcs_server_identity::identity_replay::Prestate;
use pqvcs_server_ops::hold_approval::{HoldApproval, Vote};
use pqvcs_server_ops::hold_subject::HoldSubject;
use pqvcs_wire::policy::Policy;

// Feature: m4-server-core, Property AT-C03/AT-14/AT-15/AT-A-HUM: hold lifecycle
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{Ctx, HashAlg, SignedHeader};
use pqvcs_server_governance::hold_lifecycle::{
    HoldError, HoldLifecycle, OpenHoldInput, OpenedHold, ReceiptClass, ReleaseContext,
    ReleaseVoteWitness, TerminalOutcome, TransitionEffect,
};
use pqvcs_server_identity::endorsement::Role;
use pqvcs_server_identity::governance_test_fixtures::{
    account, key, prestate, voter, DOMAIN, JLOG, PROPOSER, REPO, SERVICE, VOTER1, VOTER2,
};
use pqvcs_server_identity::hard_authorization::{AssuranceLevel, DecisionAttribution, HoldTrigger};
use pqvcs_server_identity::identity_replay::PURPOSE_LAND;
use pqvcs_server_ops::policy_receipt::Provenance;
use pqvcs_wire::policy::Rule;

fn grant(seed: u8, pattern: &[u8], effect: u64) -> Rule {
    Rule::Grant {
        purpose: PURPOSE_LAND,
        account: account(seed),
        pattern: pattern.to_vec(),
        effect,
    }
}

fn merge(pattern: &[u8], mode: u64) -> Rule {
    Rule::Merge {
        pattern: pattern.to_vec(),
        mode,
    }
}

fn hold_with_assurance(trigger: u64, pattern: &[u8], parameter: u64, assurance: u64) -> Rule {
    Rule::Hold {
        trigger,
        pattern: pattern.to_vec(),
        parameter,
        threshold: 1,
        eligible: vec![account(VOTER1)],
        assurance,
        ttl_ms: 500,
        review_required: false,
    }
}

fn policy_with_rules(epoch: u64, rules: Vec<Rule>) -> Policy {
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

fn scope(epoch: u64) -> PolicyScope {
    PolicyScope {
        domain: DOMAIN,
        repo: Some(REPO),
        epoch,
    }
}

fn window() -> AcceptanceWindow {
    AcceptanceWindow {
        lower_ms: 10,
        upper_ms: 20,
    }
}

fn id(seed: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![seed; 48],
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

fn subject() -> HoldSubject {
    HoldSubject {
        ctx: ctx(),
        request: account(0xee),
        candidate: id(0xc1),
        main: id(0xa0),
        result_tree: id(0xa1),
        policy: id(0x77),
        generation: 7,
        reason: 2,
        deadline_ms: 500,
        evidence: vec![id(0xe1)],
    }
}

fn requirement() -> HoldRequirement {
    HoldRequirement {
        rule_index: 2,
        trigger: HoldTrigger::ProtectedPath,
        threshold: 1,
        eligible: vec![account(VOTER1)],
        assurance: AssuranceLevel::Cooperative,
        ttl_ms: 500,
        review_required: false,
        matched_paths: vec![b"src/protected".to_vec()],
    }
}

fn requirement_with_assurance(assurance: AssuranceLevel) -> HoldRequirement {
    let mut requirement = requirement();
    requirement.assurance = assurance;
    requirement
}

fn independent_pair_requirement() -> HoldRequirement {
    let mut requirement = requirement_with_assurance(AssuranceLevel::IndependentAccount);
    requirement.threshold = 2;
    requirement.eligible = vec![account(VOTER1), account(VOTER2)];
    requirement
}

fn open() -> OpenedHold {
    open_with_requirement(requirement())
}

fn open_with_requirement(requirement: HoldRequirement) -> OpenedHold {
    open_with_requirements(vec![requirement])
}

fn open_with_requirements(requirements: Vec<HoldRequirement>) -> OpenedHold {
    let subject = subject();
    let subject_id = id(0x5b);
    HoldLifecycle::open(OpenHoldInput {
        subject,
        subject_id: subject_id.clone(),
        subject_digest: subject_id.digest.clone(),
        requirements,
        excluded_voters: vec![account(PROPOSER)],
        proposer_account: account(PROPOSER),
        provenance: Provenance::Generated,
    })
    .expect("valid open")
}

fn header(seed: u8) -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: b"ML-DSA-87".to_vec(),
        key_ids: vec![key(seed)],
        profile_offset: 0,
    }
}

fn approval(seed: u8, vote: Vote) -> HoldApproval {
    let opened = open();
    HoldApproval {
        header: header(seed),
        ctx: ctx(),
        subject: opened.lifecycle.subject_id().clone(),
        generation: 7,
        account: account(seed),
        vote,
    }
}

fn policy() -> Policy {
    policy_with_assurance(1)
}

fn policy_with_assurance(assurance: u64) -> Policy {
    policy_with_rules(
        3,
        vec![
            grant(PROPOSER, b"src/**", 1),
            merge(b"**", 1),
            hold_with_assurance(2, b"src/**", 0, assurance),
        ],
    )
}

fn independent_pair_policy() -> Policy {
    let mut hold = hold_with_assurance(2, b"src/**", 0, 2);
    let Rule::Hold {
        threshold,
        eligible,
        ..
    } = &mut hold
    else {
        panic!("hold rule");
    };
    *threshold = 2;
    *eligible = vec![account(VOTER1), account(VOTER2)];
    policy_with_rules(
        3,
        vec![grant(PROPOSER, b"src/**", 1), merge(b"**", 1), hold],
    )
}

fn involvement() -> Involvement {
    Involvement {
        proposer_account: account(PROPOSER),
        author_account: account(PROPOSER),
        delegator_account: None,
    }
}

fn release_input<'a>(
    prestate: &'a Prestate,
    policy: &'a Policy,
    witnesses: &'a [ReleaseVoteWitness],
) -> ReleaseContext<'a> {
    ReleaseContext {
        prestate,
        policy,
        scope: scope(3),
        involvement: involvement(),
        window: window(),
        candidate: id(0xc1),
        witnesses,
        assurance_evidence: &[],
        safety_denied: false,
    }
}

fn witness_pair(seed: u8, vote_id: &TypedId) -> ReleaseVoteWitness {
    ReleaseVoteWitness {
        vote_id: vote_id.clone(),
        witness: DecisionWitness {
            account: account(seed),
            key: key(seed),
            role: Role::OriginalSubject,
            attribution: DecisionAttribution::Human,
            decision_id: vote_id.clone(),
            subject_id: id(0x5b),
        },
    }
}

#[test]
fn positive_open_emits_generated_held_receipt() {
    let opened = open();
    assert_eq!(opened.opening_receipt.decision.result, 2);
    assert_eq!(opened.opening_receipt.decision.reason, 2);
    assert_eq!(opened.opening_receipt.decision.generation, 7);
    assert!(opened.opening_receipt.decision.used_votes.is_empty());
    assert!(opened.lifecycle.terminal().is_none());
}

#[test]
fn positive_valid_approval_release_reenters_prepare_never_accepts() {
    let prestate = prestate();
    let policy = policy();
    let mut lifecycle = open().lifecycle;
    let vote = approval(VOTER1, Vote::Approve);
    let vote_id = id(0x71);
    lifecycle.apply_vote(&vote, vote_id.clone()).expect("vote");
    let witnesses = vec![witness_pair(VOTER1, &vote_id)];
    let transition = lifecycle
        .release(release_input(&prestate, &policy, &witnesses))
        .expect("release authorized");
    assert_eq!(transition.outcome, TerminalOutcome::Eligible);
    assert_eq!(transition.effect, TransitionEffect::ReenterPrepare);
    assert_eq!(transition.receipt.decision.result, 3);
    assert_ne!(transition.receipt.decision.result, 1);
    assert_eq!(transition.receipt.decision.used_votes, vec![vote_id]);
    assert_eq!(
        transition.approval_assurance,
        Some(ApprovalAssurance::CooperativeDeviceAttribution)
    );
    assert_eq!(
        lifecycle.verify_receipt(&transition.receipt),
        Ok(ReceiptClass::Terminal(TerminalOutcome::Eligible))
    );
}

#[test]
fn one_terminal_per_generation_duplicate_noops_conflict_refuses() {
    let mut lifecycle = open().lifecycle;
    let first = lifecycle.cancel(account(PROPOSER)).expect("cancel");
    let again = lifecycle
        .cancel(account(PROPOSER))
        .expect("exact duplicate");
    assert!(again.duplicate);
    assert_eq!(again.receipt, first.receipt);
    assert_eq!(
        lifecycle.supersede(&id(0xc2)),
        Err(HoldError::TerminalAlready {
            existing: TerminalOutcome::Canceled,
            requested: TerminalOutcome::Superseded,
        })
    );
}

#[test]
fn exact_subject_and_generation_binding_reject_substituted_vote() {
    let mut lifecycle = open().lifecycle;
    let mut wrong_subject = approval(VOTER1, Vote::Approve);
    wrong_subject.subject = id(0x99);
    assert_eq!(
        lifecycle.apply_vote(&wrong_subject, id(0x71)),
        Err(HoldError::SubjectMismatch)
    );
    let mut wrong_generation = approval(VOTER1, Vote::Approve);
    wrong_generation.generation = 8;
    assert_eq!(
        lifecycle.apply_vote(&wrong_generation, id(0x71)),
        Err(HoldError::StaleGeneration)
    );
    let mut wrong_ctx = approval(VOTER1, Vote::Approve);
    wrong_ctx.ctx.policy_epoch = 4;
    assert_eq!(
        lifecycle.apply_vote(&wrong_ctx, id(0x71)),
        Err(HoldError::SubjectMismatch)
    );
}

#[test]
fn subject_author_or_proposer_cannot_approve_own_release() {
    let mut lifecycle = open().lifecycle;
    assert_eq!(
        lifecycle.apply_vote(&approval(PROPOSER, Vote::Approve), id(0x71)),
        Err(HoldError::IneligibleVoter)
    );
}

#[test]
fn latest_vote_controls_withdraw_and_veto_terminal() {
    let mut lifecycle = open().lifecycle;
    lifecycle
        .apply_vote(&approval(VOTER1, Vote::Approve), id(0x71))
        .expect("approve");
    lifecycle
        .apply_vote(&approval(VOTER1, Vote::Withdraw), id(0x72))
        .expect("withdraw replaces approve");
    assert_eq!(
        lifecycle.apply_vote(&approval(VOTER1, Vote::Withdraw), id(0x73)),
        Err(HoldError::NoExistingVote)
    );
    lifecycle
        .apply_vote(&approval(VOTER1, Vote::Veto), id(0x74))
        .expect("veto");
    let transition = lifecycle.decide_veto().expect("veto outcome");
    assert_eq!(transition.outcome, TerminalOutcome::Vetoed);
    assert_eq!(transition.effect, TransitionEffect::Reject);
    assert_eq!(transition.receipt.decision.result, 4);
    assert_eq!(transition.receipt.decision.reason, 9);
}

#[test]
fn candidate_change_supersedes_and_old_votes_cannot_be_reused() {
    let prestate = prestate();
    let policy = policy();
    let mut lifecycle = open().lifecycle;
    let vote = approval(VOTER1, Vote::Approve);
    lifecycle.apply_vote(&vote, id(0x71)).expect("vote");
    let transition = lifecycle.supersede(&id(0xc2)).expect("supersede");
    assert_eq!(transition.outcome, TerminalOutcome::Superseded);
    assert_eq!(transition.receipt.decision.reason, 8);
    let witnesses = vec![witness_pair(VOTER1, &id(0x71))];
    assert!(matches!(
        lifecycle.release(release_input(&prestate, &policy, &witnesses)),
        Err(HoldError::TerminalAlready { .. })
    ));
}

#[test]
fn expiry_is_terminal_and_never_accepts_even_with_valid_vote() {
    let prestate = prestate();
    let policy = policy();
    let mut lifecycle = open().lifecycle;
    let vote = approval(VOTER1, Vote::Approve);
    let vote_id = id(0x71);
    lifecycle.apply_vote(&vote, vote_id.clone()).expect("vote");
    let witnesses = [witness_pair(VOTER1, &vote_id)];
    let mut input = release_input(&prestate, &policy, &witnesses);
    input.window = AcceptanceWindow {
        lower_ms: 500,
        upper_ms: 510,
    };
    let transition = lifecycle.release(input).expect("expiry decision");
    assert_eq!(transition.outcome, TerminalOutcome::Expired);
    assert_eq!(transition.effect, TransitionEffect::Reject);
    assert_eq!(transition.receipt.decision.result, 5);
    assert_eq!(transition.receipt.decision.reason, 11);
}

#[test]
fn at_a_hum_stronger_policy_holds_without_downgrade_and_rejects_at_expiry() {
    let prestate = prestate();
    let policy = policy_with_assurance(2);
    let mut lifecycle = open_with_requirement(requirement_with_assurance(
        AssuranceLevel::IndependentAccount,
    ))
    .lifecycle;
    let vote = approval(VOTER1, Vote::Approve);
    let vote_id = id(0x71);
    lifecycle.apply_vote(&vote, vote_id.clone()).expect("vote");
    let witnesses = vec![witness_pair(VOTER1, &vote_id)];
    let before = lifecycle.clone();
    let error = lifecycle
        .release(release_input(&prestate, &policy, &witnesses))
        .expect_err("ordinary signatures cannot satisfy independent assurance");
    assert_eq!(
        error,
        HoldError::InsufficientAssurance {
            required: AssuranceLevel::IndependentAccount,
            established: ApprovalAssurance::CooperativeDeviceAttribution,
            accounts_below_required: vec![account(VOTER1)],
        }
    );
    assert_eq!(lifecycle, before);
    assert!(lifecycle.terminal().is_none());

    let mut input = release_input(&prestate, &policy, &witnesses);
    input.window = AcceptanceWindow {
        lower_ms: 500,
        upper_ms: 510,
    };
    let transition = lifecycle.release(input).expect("expiry rejection");
    assert_eq!(transition.outcome, TerminalOutcome::Expired);
    assert_eq!(transition.effect, TransitionEffect::Reject);
    assert_eq!(transition.receipt.decision.result, 5);
    assert_eq!(transition.receipt.decision.reason, 11);
}

#[test]
fn at_a_hum_branch_b_second_account_releases_without_claiming_human_presence() {
    let prestate = prestate();
    let policy = independent_pair_policy();
    let mut lifecycle = open_with_requirement(independent_pair_requirement()).lifecycle;
    let vote1 = approval(VOTER1, Vote::Approve);
    let vote1_id = id(0x71);
    let vote2 = approval(VOTER2, Vote::Approve);
    let vote2_id = id(0x72);
    lifecycle
        .apply_vote(&vote1, vote1_id.clone())
        .expect("vote one");
    lifecycle
        .apply_vote(&vote2, vote2_id.clone())
        .expect("vote two");
    let witnesses = vec![
        witness_pair(VOTER1, &vote1_id),
        witness_pair(VOTER2, &vote2_id),
    ];
    let transition = lifecycle
        .release(release_input(&prestate, &policy, &witnesses))
        .expect("distinct eligible accounts satisfy branch-B independent-account assurance");
    assert_eq!(transition.outcome, TerminalOutcome::Eligible);
    assert_eq!(
        transition.approval_assurance,
        Some(ApprovalAssurance::IndependentAccount)
    );
}

#[test]
fn conjunctive_release_reports_the_weakest_satisfied_assurance() {
    let prestate = prestate();
    let mut cooperative_rule = hold_with_assurance(2, b"src/**", 0, 1);
    let Rule::Hold {
        eligible: cooperative_eligible,
        ..
    } = &mut cooperative_rule
    else {
        panic!("hold rule");
    };
    *cooperative_eligible = vec![account(VOTER1), account(VOTER2)];
    let mut independent_rule = hold_with_assurance(2, b"src/**", 0, 2);
    let Rule::Hold {
        threshold,
        eligible,
        ..
    } = &mut independent_rule
    else {
        panic!("hold rule");
    };
    *threshold = 2;
    *eligible = vec![account(VOTER1), account(VOTER2)];
    let policy = policy_with_rules(
        3,
        vec![
            grant(PROPOSER, b"src/**", 1),
            merge(b"**", 1),
            cooperative_rule,
            independent_rule,
        ],
    );
    let mut cooperative_requirement = requirement();
    cooperative_requirement.eligible = vec![account(VOTER1), account(VOTER2)];
    let mut independent_requirement = independent_pair_requirement();
    independent_requirement.rule_index = 3;
    let mut lifecycle =
        open_with_requirements(vec![cooperative_requirement, independent_requirement]).lifecycle;
    let vote1 = approval(VOTER1, Vote::Approve);
    let vote1_id = id(0x71);
    let vote2 = approval(VOTER2, Vote::Approve);
    let vote2_id = id(0x72);
    lifecycle
        .apply_vote(&vote1, vote1_id.clone())
        .expect("vote one");
    lifecycle
        .apply_vote(&vote2, vote2_id.clone())
        .expect("vote two");
    let witnesses = vec![
        witness_pair(VOTER1, &vote1_id),
        witness_pair(VOTER2, &vote2_id),
    ];
    let transition = lifecycle
        .release(release_input(&prestate, &policy, &witnesses))
        .expect("both conjunctive requirements are satisfied");
    assert_eq!(transition.outcome, TerminalOutcome::Eligible);
    assert_eq!(
        transition.approval_assurance,
        Some(ApprovalAssurance::CooperativeDeviceAttribution)
    );
}

#[test]
fn at_a_hum_isolated_release_requires_provisioning_and_trusted_confirmation() {
    let prestate = prestate();
    let policy = policy_with_assurance(3);
    let mut lifecycle =
        open_with_requirement(requirement_with_assurance(AssuranceLevel::IsolatedHuman)).lifecycle;
    let vote = approval(VOTER1, Vote::Approve);
    let vote_id = id(0x71);
    lifecycle.apply_vote(&vote, vote_id.clone()).expect("vote");
    let witnesses = vec![witness_pair(VOTER1, &vote_id)];
    let witness = &witnesses[0].witness;
    let binding = pqvcs_server_identity::approval_basis::EvidenceBinding {
        decision_id: witness.decision_id.clone(),
        subject_id: witness.subject_id.clone(),
        account: witness.account,
        key: witness.key,
        key_role: witness.role,
        policy_epoch: 3,
    };
    let mut wrong_epoch = binding.clone();
    wrong_epoch.policy_epoch = 4;
    let wrong_evidence = vec![
        AssuranceEvidence::IsolatedKeyProvisioning {
            evidence_id: id(0xe3),
            binding: wrong_epoch.clone(),
        },
        AssuranceEvidence::TrustedConfirmation {
            evidence_id: id(0xe4),
            binding: wrong_epoch,
        },
    ];
    let before = lifecycle.clone();
    let mut input = release_input(&prestate, &policy, &witnesses);
    input.assurance_evidence = &wrong_evidence;
    let error = lifecycle
        .release(input)
        .expect_err("wrong epoch evidence must not strengthen the vote");
    assert_eq!(lifecycle, before);
    let HoldError::Authorization(error) = error else {
        panic!("wrong epoch evidence must be an authorization refusal");
    };
    assert_eq!(
        error.kind(),
        pqvcs_server_identity::hard_authorization::AuthorizationErrorKind::InvalidAssuranceEvidence
    );
    assert_eq!(error.position(), 0);

    let evidence = vec![
        AssuranceEvidence::IsolatedKeyProvisioning {
            evidence_id: id(0xe3),
            binding: binding.clone(),
        },
        AssuranceEvidence::TrustedConfirmation {
            evidence_id: id(0xe4),
            binding,
        },
    ];
    let mut input = release_input(&prestate, &policy, &witnesses);
    input.assurance_evidence = &evidence;
    let transition = lifecycle
        .release(input)
        .expect("paired isolated evidence satisfies isolated-human policy");
    assert_eq!(transition.outcome, TerminalOutcome::Eligible);
    assert_eq!(
        transition.approval_assurance,
        Some(ApprovalAssurance::IsolatedDeviceApproval)
    );
}

#[test]
fn uncertain_expiry_boundary_causes_no_mutation() {
    let mut lifecycle = open().lifecycle;
    let before = lifecycle.clone();
    assert_eq!(
        lifecycle.expire(AcceptanceWindow {
            lower_ms: 499,
            upper_ms: 500,
        }),
        Err(HoldError::TimeIndeterminate)
    );
    assert_eq!(lifecycle, before);
    assert_eq!(
        lifecycle.expire(AcceptanceWindow {
            lower_ms: 10,
            upper_ms: 20,
        }),
        Err(HoldError::NotExpired)
    );
}

#[test]
fn safety_stop_is_non_vetoable_even_with_valid_approval() {
    let prestate = prestate();
    let policy = policy();
    let mut lifecycle = open().lifecycle;
    let vote = approval(VOTER1, Vote::Approve);
    let vote_id = id(0x71);
    lifecycle.apply_vote(&vote, vote_id.clone()).expect("vote");
    let witnesses = vec![witness_pair(VOTER1, &vote_id)];
    let mut input = release_input(&prestate, &policy, &witnesses);
    input.safety_denied = true;
    let transition = lifecycle.release(input).expect("safety stop");
    assert_eq!(transition.outcome, TerminalOutcome::SafetyDenied);
    assert_eq!(transition.effect, TransitionEffect::Reject);
    assert_eq!(transition.receipt.decision.result, 4);
    assert_eq!(transition.receipt.decision.reason, 2);
    assert!(transition.receipt.decision.used_votes.is_empty());
    assert!(matches!(
        lifecycle.cancel(account(PROPOSER)),
        Err(HoldError::TerminalAlready { .. })
    ));
}

#[test]
fn hard_authorization_rejects_service_or_missing_vote_evidence() {
    let prestate = prestate();
    let policy = policy();
    let mut lifecycle = open().lifecycle;
    let vote = approval(VOTER1, Vote::Approve);
    let vote_id = id(0x71);
    lifecycle.apply_vote(&vote, vote_id.clone()).expect("vote");
    assert_eq!(
        lifecycle.release(release_input(&prestate, &policy, &[])),
        Err(HoldError::VoteWitnessMismatch)
    );
    let service_vote = approval(SERVICE, Vote::Approve);
    let service_vote_id = id(0x81);
    lifecycle
        .apply_vote(&service_vote, service_vote_id.clone())
        .expect("service-shaped vote is exact but not authoritative");
    let bad = witness_pair(SERVICE, &service_vote_id);
    let witnesses = vec![witness_pair(VOTER1, &vote_id), bad];
    assert!(matches!(
        lifecycle.release(release_input(&prestate, &policy, &witnesses)),
        Err(HoldError::Authorization(_))
    ));
}

#[test]
fn receipt_mutants_direct_accept_wrong_digest_and_wrong_reason_fail() {
    let mut lifecycle = open().lifecycle;
    let transition = lifecycle.cancel(account(PROPOSER)).expect("cancel");
    assert_eq!(
        lifecycle.verify_receipt(&transition.receipt),
        Ok(ReceiptClass::Terminal(TerminalOutcome::Canceled))
    );

    let mut direct = transition.receipt.clone();
    direct.decision.result = 1;
    direct.decision.reason = 0;
    assert_eq!(
        lifecycle.verify_receipt(&direct),
        Err(HoldError::DirectAcceptance)
    );

    let mut wrong_digest = transition.receipt.clone();
    wrong_digest.decision.hold_subject = vec![0x99; 48];
    assert_eq!(
        lifecycle.verify_receipt(&wrong_digest),
        Err(HoldError::SubjectMismatch)
    );

    let mut wrong_reason = transition.receipt.clone();
    wrong_reason.decision.reason = 11;
    assert_eq!(
        lifecycle.verify_receipt(&wrong_reason),
        Err(HoldError::InvalidReceipt)
    );

    let mut wrong_generation = transition.receipt.clone();
    wrong_generation.decision.generation = 8;
    assert_eq!(
        lifecycle.verify_receipt(&wrong_generation),
        Err(HoldError::StaleGeneration)
    );
}

#[test]
fn client_supplied_subject_and_digest_substitution_refuse_open() {
    let subject = subject();
    let subject_id = id(0x5b);
    let mut input = OpenHoldInput {
        subject,
        subject_id: subject_id.clone(),
        subject_digest: subject_id.digest.clone(),
        requirements: vec![requirement()],
        excluded_voters: vec![account(PROPOSER)],
        proposer_account: account(PROPOSER),
        provenance: Provenance::ClientSupplied,
    };
    assert_eq!(
        HoldLifecycle::open(input.clone()).map(|_| ()),
        Err(HoldError::ClientSupplied)
    );
    input.provenance = Provenance::Generated;
    input.subject_digest = vec![0x99; 48];
    assert_eq!(
        HoldLifecycle::open(input).map(|_| ()),
        Err(HoldError::InvalidOpenBinding)
    );
}
