use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_identity::endorsement::Role;

// Feature: m4-server-core, Property AT-A-HUM: evidence-bound approval basis
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_identity::approval_basis::{
    evaluate_approval_basis, ApprovalAssurance, ApprovalBasisError, ApprovalBasisErrorKind,
    ApprovalBasisInput, ApprovalBasisReport, AssuranceEvidence, AssuranceLevel,
    AssuranceSatisfaction, DecisionBasis, EvidenceBinding,
};

fn id(seed: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![seed; 48],
    }
}

fn account(seed: u8) -> [u8; 16] {
    [seed; 16]
}

fn key(seed: u8) -> [u8; 48] {
    [seed; 48]
}

fn decision(seed: u8, subject: &TypedId) -> DecisionBasis {
    DecisionBasis {
        account: account(seed),
        key: key(seed),
        key_role: Role::OriginalSubject,
        decision_id: id(seed),
        subject_id: subject.clone(),
    }
}

fn binding(decision: &DecisionBasis, epoch: u64) -> EvidenceBinding {
    EvidenceBinding {
        decision_id: decision.decision_id.clone(),
        subject_id: decision.subject_id.clone(),
        account: decision.account,
        key: decision.key,
        key_role: decision.key_role,
        policy_epoch: epoch,
    }
}

fn provisioning(seed: u8, binding: EvidenceBinding) -> AssuranceEvidence {
    AssuranceEvidence::IsolatedKeyProvisioning {
        evidence_id: id(seed),
        binding,
    }
}

fn confirmation(seed: u8, binding: EvidenceBinding) -> AssuranceEvidence {
    AssuranceEvidence::TrustedConfirmation {
        evidence_id: id(seed),
        binding,
    }
}

fn input<'a>(
    subject: &'a TypedId,
    threshold: u64,
    required: AssuranceLevel,
    decisions: &'a [DecisionBasis],
    evidence: &'a [AssuranceEvidence],
) -> ApprovalBasisInput<'a> {
    ApprovalBasisInput {
        subject_id: subject,
        policy_epoch: 7,
        threshold,
        required,
        decisions,
        evidence,
    }
}

fn err_kind(
    result: Result<ApprovalBasisReport, ApprovalBasisError>,
) -> (ApprovalBasisErrorKind, usize) {
    let error = result.expect_err("basis must refuse");
    (error.kind, error.position)
}

#[test]
fn positive_cooperative_quorum_is_distinct_from_authorization() {
    let subject = id(90);
    let decisions = vec![decision(1, &subject), decision(2, &subject)];
    let report = evaluate_approval_basis(input(
        &subject,
        2,
        AssuranceLevel::Cooperative,
        &decisions,
        &[],
    ))
    .expect("cooperative quorum");
    assert_eq!(
        report.established,
        ApprovalAssurance::CooperativeDeviceAttribution
    );
    assert!(report.satisfaction.is_satisfied());
    assert_eq!(report.accounts.len(), 2);
}

#[test]
fn branch_b_distinct_accounts_are_independent_account_never_human_presence() {
    let subject = id(90);
    let decisions = vec![decision(1, &subject), decision(2, &subject)];
    let report = evaluate_approval_basis(input(
        &subject,
        2,
        AssuranceLevel::IndependentAccount,
        &decisions,
        &[],
    ))
    .expect("branch-B independent-account quorum");
    assert_eq!(report.established, ApprovalAssurance::IndependentAccount);
    assert!(report.satisfaction.is_satisfied());
}

#[test]
fn shared_subject_endorsements_are_identified_by_signer() {
    let subject = id(90);
    let mut first = decision(1, &subject);
    let mut second = decision(2, &subject);
    first.decision_id = subject.clone();
    second.decision_id = subject.clone();
    let decisions = vec![first, second];
    let evidence = vec![
        provisioning(41, binding(&decisions[1], 7)),
        confirmation(51, binding(&decisions[1], 7)),
    ];
    let report = evaluate_approval_basis(input(
        &subject,
        1,
        AssuranceLevel::IsolatedHuman,
        &decisions,
        &evidence,
    ))
    .expect("shared-subject endorsements evaluate by signer");
    assert_eq!(
        report.established,
        ApprovalAssurance::IsolatedDeviceApproval
    );
    assert_eq!(
        report.accounts[0].assurance,
        ApprovalAssurance::CooperativeDeviceAttribution
    );
    assert_eq!(
        report.accounts[1].assurance,
        ApprovalAssurance::IsolatedDeviceApproval
    );
}

#[test]
fn one_account_never_satisfies_independent_account_even_at_threshold_one() {
    let subject = id(90);
    let decisions = vec![decision(1, &subject)];
    let report = evaluate_approval_basis(input(
        &subject,
        1,
        AssuranceLevel::IndependentAccount,
        &decisions,
        &[],
    ))
    .expect("single account still produces a lower report");
    assert_eq!(
        report.established,
        ApprovalAssurance::CooperativeDeviceAttribution
    );
    assert_eq!(
        report.satisfaction,
        AssuranceSatisfaction::MissingEvidence {
            required: AssuranceLevel::IndependentAccount,
            established: ApprovalAssurance::CooperativeDeviceAttribution,
            accounts_below_required: vec![account(1)],
        }
    );
}

#[test]
fn distinct_accounts_under_a_cooperative_rule_stay_cooperative() {
    let subject = id(90);
    let decisions = vec![decision(1, &subject), decision(2, &subject)];
    let report = evaluate_approval_basis(input(
        &subject,
        2,
        AssuranceLevel::Cooperative,
        &decisions,
        &[],
    ))
    .expect("cooperative branch-A report");
    assert_eq!(
        report.established,
        ApprovalAssurance::CooperativeDeviceAttribution
    );
    assert!(report.satisfaction.is_satisfied());
}

#[test]
fn second_account_is_lower_supported_outcome_until_isolation_qualifies() {
    let subject = id(90);
    let decisions = vec![decision(1, &subject), decision(2, &subject)];
    let report = evaluate_approval_basis(input(
        &subject,
        2,
        AssuranceLevel::IsolatedHuman,
        &decisions,
        &[],
    ))
    .expect("ordinary distinct accounts produce a lower report");
    assert_eq!(report.established, ApprovalAssurance::IndependentAccount);
    assert!(!report.satisfaction.is_satisfied());
}

#[test]
fn positive_isolated_device_approval_requires_provisioning_and_confirmation() {
    let subject = id(90);
    let decisions = vec![decision(1, &subject), decision(2, &subject)];
    let mut evidence = Vec::new();
    for (offset, item) in decisions.iter().enumerate() {
        let seed = u8::try_from(offset).expect("small fixture");
        evidence.push(provisioning(41 + seed, binding(item, 7)));
        evidence.push(confirmation(51 + seed, binding(item, 7)));
    }
    let report = evaluate_approval_basis(input(
        &subject,
        2,
        AssuranceLevel::IsolatedHuman,
        &decisions,
        &evidence,
    ))
    .expect("isolated approval evidence quorum");
    assert_eq!(
        report.established,
        ApprovalAssurance::IsolatedDeviceApproval
    );
    assert!(report.satisfaction.is_satisfied());
}

#[test]
fn provisioning_or_confirmation_alone_is_not_isolated_evidence() {
    let subject = id(90);
    let decisions = vec![decision(1, &subject)];
    for evidence in [
        vec![provisioning(41, binding(&decisions[0], 7))],
        vec![confirmation(51, binding(&decisions[0], 7))],
    ] {
        let report = evaluate_approval_basis(input(
            &subject,
            1,
            AssuranceLevel::IsolatedHuman,
            &decisions,
            &evidence,
        ))
        .expect("single-sided evidence reports lower outcome");
        assert_eq!(
            report.established,
            ApprovalAssurance::CooperativeDeviceAttribution
        );
        assert!(!report.satisfaction.is_satisfied());
    }
}

#[test]
fn approval_credential_is_never_its_own_isolation_evidence() {
    let subject = id(90);
    let decisions = vec![decision(1, &subject)];
    let evidence = vec![provisioning(1, binding(&decisions[0], 7))];
    assert_eq!(
        err_kind(evaluate_approval_basis(input(
            &subject,
            1,
            AssuranceLevel::IndependentAccount,
            &decisions,
            &evidence,
        ))),
        (ApprovalBasisErrorKind::MalformedEvidence, 0)
    );
}

#[test]
fn evidence_mutants_wrong_subject_epoch_account_key_and_role_fail_exactly() {
    let subject = id(90);
    let decisions = vec![decision(1, &subject)];
    for position in [0, 1, 2, 3, 4] {
        let mut bound = binding(&decisions[0], 7);
        match position {
            0 => bound.subject_id = id(99),
            1 => bound.policy_epoch = 8,
            2 => bound.account = account(9),
            3 => bound.key = key(9),
            _ => bound.key_role = Role::AdminApprove,
        }
        let evidence = vec![provisioning(31, bound)];
        assert_eq!(
            err_kind(evaluate_approval_basis(input(
                &subject,
                1,
                AssuranceLevel::IndependentAccount,
                &decisions,
                &evidence,
            ))),
            (ApprovalBasisErrorKind::EvidenceBindingMismatch, 0)
        );
    }
}

#[test]
fn evidence_naming_an_unknown_decision_or_conflicting_duplicate_is_refused() {
    let subject = id(90);
    let decisions = vec![decision(1, &subject)];
    let mut unknown = binding(&decisions[0], 7);
    unknown.decision_id = id(77);
    let evidence = vec![provisioning(31, unknown)];
    assert_eq!(
        err_kind(evaluate_approval_basis(input(
            &subject,
            1,
            AssuranceLevel::IndependentAccount,
            &decisions,
            &evidence,
        ))),
        (ApprovalBasisErrorKind::MalformedEvidence, 0)
    );

    let first = provisioning(31, binding(&decisions[0], 7));
    let mut conflicting_binding = binding(&decisions[0], 7);
    conflicting_binding.policy_epoch = 8;
    let conflicting = provisioning(31, conflicting_binding);
    let evidence = vec![first, conflicting];
    assert_eq!(
        err_kind(evaluate_approval_basis(input(
            &subject,
            1,
            AssuranceLevel::IndependentAccount,
            &decisions,
            &evidence,
        ))),
        (ApprovalBasisErrorKind::MalformedEvidence, 1)
    );
}

#[test]
fn distinct_same_kind_evidence_for_one_decision_is_refused() {
    let subject = id(90);
    let decisions = vec![decision(1, &subject)];
    for evidence in [
        vec![
            provisioning(41, binding(&decisions[0], 7)),
            provisioning(42, binding(&decisions[0], 7)),
        ],
        vec![
            confirmation(51, binding(&decisions[0], 7)),
            confirmation(52, binding(&decisions[0], 7)),
        ],
    ] {
        assert_eq!(
            err_kind(evaluate_approval_basis(input(
                &subject,
                1,
                AssuranceLevel::IsolatedHuman,
                &decisions,
                &evidence,
            ))),
            (ApprovalBasisErrorKind::MalformedEvidence, 1)
        );
    }
}

#[test]
fn exact_duplicate_evidence_is_idempotent_but_pair_collision_is_not() {
    let subject = id(90);
    let decisions = vec![decision(1, &subject)];
    let exact_provisioning = provisioning(31, binding(&decisions[0], 7));
    let exact_confirmation = confirmation(51, binding(&decisions[0], 7));
    let evidence = vec![
        exact_provisioning.clone(),
        exact_confirmation,
        exact_provisioning,
    ];
    let report = evaluate_approval_basis(input(
        &subject,
        1,
        AssuranceLevel::IsolatedHuman,
        &decisions,
        &evidence,
    ))
    .expect("exact redelivery is idempotent");
    assert_eq!(
        report.established,
        ApprovalAssurance::IsolatedDeviceApproval
    );

    let evidence = vec![
        provisioning(41, binding(&decisions[0], 7)),
        confirmation(41, binding(&decisions[0], 7)),
    ];
    assert_eq!(
        err_kind(evaluate_approval_basis(input(
            &subject,
            1,
            AssuranceLevel::IsolatedHuman,
            &decisions,
            &evidence,
        ))),
        (ApprovalBasisErrorKind::MalformedEvidence, 1)
    );
}

#[test]
fn decision_credentials_and_conflicting_duplicate_decisions_are_refused() {
    let subject = id(90);
    let mut decisions = vec![decision(1, &subject), decision(2, &subject)];
    let evidence = vec![AssuranceEvidence::IsolatedKeyProvisioning {
        evidence_id: decisions[1].decision_id.clone(),
        binding: binding(&decisions[0], 7),
    }];
    assert_eq!(
        err_kind(evaluate_approval_basis(input(
            &subject,
            2,
            AssuranceLevel::IndependentAccount,
            &decisions,
            &evidence,
        ))),
        (ApprovalBasisErrorKind::MalformedEvidence, 0)
    );

    decisions[1].decision_id = decisions[0].decision_id.clone();
    assert_eq!(
        err_kind(evaluate_approval_basis(input(
            &subject,
            2,
            AssuranceLevel::Cooperative,
            &decisions,
            &[],
        ))),
        (ApprovalBasisErrorKind::DecisionBindingMismatch, 1)
    );
}

#[test]
fn isolated_evidence_cannot_be_combined_across_different_decisions() {
    let subject = id(90);
    let first = decision(1, &subject);
    let mut second = first.clone();
    second.decision_id = id(2);
    let decisions = vec![first, second];
    let evidence = vec![
        provisioning(41, binding(&decisions[0], 7)),
        confirmation(51, binding(&decisions[1], 7)),
    ];
    let report = evaluate_approval_basis(input(
        &subject,
        1,
        AssuranceLevel::IsolatedHuman,
        &decisions,
        &evidence,
    ))
    .expect("split evidence still evaluates as a lower outcome");
    assert_eq!(
        report.established,
        ApprovalAssurance::CooperativeDeviceAttribution
    );
    assert!(!report.satisfaction.is_satisfied());
}

#[test]
fn stronger_evidence_is_reported_even_when_policy_requires_only_cooperative() {
    let subject = id(90);
    let decisions = vec![decision(1, &subject)];
    let evidence = vec![
        provisioning(41, binding(&decisions[0], 7)),
        confirmation(51, binding(&decisions[0], 7)),
    ];
    let report = evaluate_approval_basis(input(
        &subject,
        1,
        AssuranceLevel::Cooperative,
        &decisions,
        &evidence,
    ))
    .expect("stronger evidence is reported truthfully");
    assert_eq!(
        report.established,
        ApprovalAssurance::IsolatedDeviceApproval
    );
    assert!(report.satisfaction.is_satisfied());
}
