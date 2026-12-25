use super::*;

#[test]
fn recovery_scope_replay_binding_is_exact() {
    let identity_log = [0x33; 16];
    let scope = RecoveryScope {
        domain: DOMAIN,
        journal: JOURNAL,
        identity_log,
        policy_epoch: 7,
        parent: b"parent".to_vec(),
        prior_policy: b"policy".to_vec(),
    };
    let prestate = ReplayedRecoveryState {
        counter: 4,
        lineages: BTreeMap::new(),
        stop_edges: BTreeMap::new(),
        used_lineages: BTreeSet::new(),
        used_keys: BTreeSet::new(),
        personal_credential: None,
        notice_key: None,
    };
    let authorization = RecoveryAuthorization::test_replay_witness(
        b"subject",
        ACCOUNT,
        scope.clone(),
        prestate.clone(),
    );
    assert!(authorization.matches_replay(
        b"subject",
        &ACCOUNT,
        DOMAIN,
        JOURNAL,
        identity_log,
        7,
        &scope.parent,
        &scope.prior_policy,
        50,
        &prestate,
    ));
    assert!(!authorization.matches_replay(
        b"mutated",
        &ACCOUNT,
        DOMAIN,
        JOURNAL,
        identity_log,
        7,
        &scope.parent,
        &scope.prior_policy,
        50,
        &prestate,
    ));
}
