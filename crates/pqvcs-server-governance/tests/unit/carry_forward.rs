use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_identity::hard_authorization::PolicyScope;
use pqvcs_server_ops::merge::{TreeEntry, TreeSnapshot};
use pqvcs_server_ops::review_verdict::Relation;
use pqvcs_wire::policy::{Policy, Rule};

use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_governance::carry_forward::{
    replay_carry_forward, CarryForwardError, CarryForwardInput, ReplayedCandidate,
};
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
