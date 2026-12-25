use super::*;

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
    target.candidate = id(0xc2);
    reviews.admit(&input, &target, &verified(VOTER2)).unwrap();
    let relations = [ReviewCarryRelation::from_replay(
        id(0xc1),
        id(0xc2),
        scope(),
        Relation::NoCodeChange,
    )];
    let mut eval = evaluation_input(&prestate, &policy, &requirement);
    eval.carry_relations = &relations;
    eval.no_code_change_enabled = true;
    let result = reviews.evaluate(&eval, &id(0xc2), 7, &[]).unwrap();
    assert_eq!(result.status, ReviewEvaluationStatus::Approved);
    assert_eq!(result.counted_accounts, eligible);
    // A direct target verdict supersedes the carried verdict by journal order.
    let mut replacement = source.clone();
    replacement.candidate = id(0xc2);
    replacement.carry = Carry::Exact;
    replacement.verdict = Verdict::Veto;
    let mut facts = verified(VOTER1);
    facts.decision_id = id(0x81);
    reviews.admit(&input, &replacement, &facts).unwrap();
    assert_eq!(
        reviews.evaluate(&eval, &id(0xc2), 7, &[]).unwrap().status,
        ReviewEvaluationStatus::Vetoed
    );
    replacement.verdict = Verdict::Withdraw;
    facts.decision_id = id(0x82);
    reviews.admit(&input, &replacement, &facts).unwrap();
    let result = reviews.evaluate(&eval, &id(0xc2), 7, &[]).unwrap();
    assert_eq!(result.status, ReviewEvaluationStatus::Pending);
    assert_eq!(result.counted_accounts, vec![account(VOTER2)]);
    assert_eq!(
        reviews.current_verdict_id(&ctx(), &id(0xc2), 7, &account(VOTER1)),
        None
    );
    // A withdrawal of the original subject also invalidates carry from it.
    let mut withdrawn = source;
    withdrawn.verdict = Verdict::Withdraw;
    facts.decision_id = id(0x83);
    reviews.admit(&carry_input, &withdrawn, &facts).unwrap();
    assert_eq!(
        reviews.evaluate(&eval, &id(0xc3), 7, &[]),
        Err(ReviewAdmissionError::CarryNotPermitted)
    );
    assert_eq!(reviews.history(&ctx(), &id(0xc1), 7).unwrap().len(), 2);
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
        let result = reviews.evaluate(&eval, &id(0xc1), 7, &[]).unwrap();
        assert_eq!(result.status, ReviewEvaluationStatus::Approved);
        assert_eq!(result.counted_accounts, vec![account(VOTER2)]);
        assert_eq!(result.journal_entries, 2);
    }
}
