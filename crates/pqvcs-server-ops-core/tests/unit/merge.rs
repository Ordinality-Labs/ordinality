use pqvcs_server_ops_core::merge_conflict::ConflictSide;
use pqvcs_wire::policy::{Policy, Rule};

use pqvcs_server_foundation::rec_codec::{Ctx, HashAlg, TypedId};
use pqvcs_server_ops_core::merge::{
    merge3, merge_base_set, merge_mode_for_path, BaseSnapshot, MergeConflictReason,
    MergeConflictSet, MergeErrorKind, MergeInput, MergeLimits, MergeOutcome, PolicyMergeMode,
    TreeEntry, TreeObjectMode, TreeSnapshot, MERGE_ENGINE_VERSION,
};
use pqvcs_wire::policy::Voter;

fn object(mode: TreeObjectMode, seed: u8, bytes: &[u8]) -> TreeEntry {
    TreeEntry::new(mode, vec![seed; 48], bytes.to_vec()).unwrap()
}

fn blob(seed: u8, bytes: &[u8]) -> TreeEntry {
    object(TreeObjectMode::Blob, seed, bytes)
}

fn dir(seed: u8) -> TreeEntry {
    object(TreeObjectMode::Directory, seed, b"")
}

fn snapshot(entries: Vec<(&[u8], TreeEntry)>) -> TreeSnapshot {
    TreeSnapshot::new(
        entries
            .into_iter()
            .map(|(path, entry)| (path.to_vec(), entry))
            .collect(),
    )
    .unwrap()
}

fn policy_with_rules(rules: Vec<Rule>) -> Policy {
    Policy {
        domain: [9; 16],
        repo: Some([8; 16]),
        epoch: 1,
        previous: vec![0; 48],
        proposer_account: [1; 16],
        proposer_key: [2; 48],
        update_threshold: 1,
        voters: vec![Voter {
            account: [3; 16],
            typed_pk: b"typed-test-key".to_vec(),
            role: 1,
        }],
        e5_human: 4,
        e5_agent: 4,
        wait_enabled: false,
        max_requests: 1,
        request_lifetime_ms: 1,
        rules,
    }
}

fn text_policy() -> Policy {
    policy_with_rules(vec![Rule::Merge {
        pattern: b"**".to_vec(),
        mode: 1,
    }])
}

fn policy_with_mode(path: &[u8], mode: u64) -> Policy {
    policy_with_rules(vec![
        Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 1,
        },
        Rule::Merge {
            pattern: path.to_vec(),
            mode,
        },
    ])
}

fn merge_default(
    base: &TreeSnapshot,
    main: &TreeSnapshot,
    source: &TreeSnapshot,
    policy: &Policy,
) -> MergeOutcome {
    merge3(base, main, source, policy, MergeLimits::interface_default()).unwrap()
}

fn merged_bytes(outcome: &MergeOutcome, path: &[u8]) -> Vec<u8> {
    let MergeOutcome::Merged(tree) = outcome else {
        panic!("expected merged outcome: {outcome:?}");
    };
    tree.get(path).unwrap().bytes.clone()
}

fn conflict(outcome: MergeOutcome) -> MergeConflictSet {
    let MergeOutcome::Conflict(conflicts) = outcome else {
        panic!("expected conflict outcome: {outcome:?}");
    };
    conflicts
}

fn base_snapshot(id: u8, tree: TreeSnapshot) -> BaseSnapshot {
    BaseSnapshot {
        entry_id: vec![id],
        tree,
    }
}

#[test]
fn one_sided_source_text_change_is_byte_exact() {
    let policy = text_policy();
    let base = snapshot(vec![(b"a.txt", blob(1, b"one\r\ntwo\n"))]);
    let main = base.clone();
    let source = snapshot(vec![(b"a.txt", blob(2, b"one\r\ntwo\nthree\r\n"))]);

    let outcome = merge_default(&base, &main, &source, &policy);

    assert_eq!(
        merged_bytes(&outcome, b"a.txt"),
        b"one\r\ntwo\nthree\r\n".to_vec()
    );
}

#[test]
fn separated_text_edits_merge_without_line_or_unicode_normalization() {
    let policy = text_policy();
    let base = snapshot(vec![(
        b"a.txt",
        blob(1, "one\r\ntwo\nhéllo\r\nfour\n".as_bytes()),
    )]);
    let main = snapshot(vec![(
        b"a.txt",
        blob(2, "ONE\r\ntwo\nhéllo\r\nfour\n".as_bytes()),
    )]);
    let source = snapshot(vec![(
        b"a.txt",
        blob(3, "one\r\ntwo\nhéllo\r\nFOUR\n".as_bytes()),
    )]);

    let first = merge_default(&base, &main, &source, &policy);
    let second = merge_default(&base, &main, &source, &policy);

    assert_eq!(first, second);
    assert_eq!(
        merged_bytes(&first, b"a.txt"),
        "ONE\r\ntwo\nhéllo\r\nFOUR\n".as_bytes().to_vec()
    );
}

#[test]
fn adjacent_nonoverlapping_replacements_and_bare_cr_lines_merge() {
    let policy = text_policy();
    let base = snapshot(vec![(b"a.txt", blob(1, b"a\rb\r"))]);
    let main = snapshot(vec![(b"a.txt", blob(2, b"A\rb\r"))]);
    let source = snapshot(vec![(b"a.txt", blob(3, b"a\rB\r"))]);

    let outcome = merge_default(&base, &main, &source, &policy);

    assert_eq!(merged_bytes(&outcome, b"a.txt"), b"A\rB\r".to_vec());
}

#[test]
fn separated_insertions_and_deletions_merge_byte_exactly() {
    let policy = text_policy();
    let base = snapshot(vec![(b"a.txt", blob(1, b"a\nx\nb\ny\nc"))]);
    let inserted_main = snapshot(vec![(b"a.txt", blob(2, b"a\nmain\nx\nb\ny\nc"))]);
    let inserted_source = snapshot(vec![(b"a.txt", blob(3, b"a\nx\nb\nsource\ny\nc"))]);
    let outcome = merge_default(&base, &inserted_main, &inserted_source, &policy);
    assert_eq!(
        merged_bytes(&outcome, b"a.txt"),
        b"a\nmain\nx\nb\nsource\ny\nc".to_vec()
    );

    let deleted_main = snapshot(vec![(b"a.txt", blob(4, b"a\nb\ny\nc"))]);
    let deleted_source = snapshot(vec![(b"a.txt", blob(5, b"a\nx\nb\nc"))]);
    let outcome = merge_default(&base, &deleted_main, &deleted_source, &policy);
    assert_eq!(merged_bytes(&outcome, b"a.txt"), b"a\nb\nc".to_vec());
}

#[test]
fn identical_text_change_is_not_a_conflict() {
    let policy = text_policy();
    let base = snapshot(vec![(b"a.txt", blob(1, b"one\ntwo\n"))]);
    let main = snapshot(vec![(b"a.txt", blob(2, b"one\nTWO\n"))]);
    let source = main.clone();

    let outcome = merge_default(&base, &main, &source, &policy);

    assert_eq!(merged_bytes(&outcome, b"a.txt"), b"one\nTWO\n".to_vec());
}

#[test]
fn overlapping_text_edits_conflict_and_carry_base_main_source_terms() {
    let policy = text_policy();
    let base = snapshot(vec![(b"a.txt", blob(1, b"one\ntwo\n"))]);
    let main = snapshot(vec![(b"a.txt", blob(2, b"one\nMAIN\n"))]);
    let source = snapshot(vec![(b"a.txt", blob(3, b"one\nSOURCE\n"))]);

    let conflicts = conflict(merge_default(&base, &main, &source, &policy));

    assert_eq!(conflicts.len(), 1);
    let item = conflicts.conflicts().first().unwrap();
    assert_eq!(item.path, b"a.txt".to_vec());
    assert_eq!(item.reason, MergeConflictReason::TextConflict);
    assert_eq!(item.terms.len(), 3);
    assert_eq!(item.terms[0].side, ConflictSide::Base);
    assert_eq!(item.terms[0].base_ordinal, 1);
    assert_eq!(item.terms[0].object_digest, vec![1; 48]);
    assert_eq!(item.terms[1].side, ConflictSide::Main);
    assert_eq!(item.terms[1].object_digest, vec![2; 48]);
    assert_eq!(item.terms[2].side, ConflictSide::Source);
    assert_eq!(item.terms[2].object_digest, vec![3; 48]);
}

#[test]
fn conflict_terms_encode_as_merge_conflict_v1_without_modification() {
    let policy = text_policy();
    let base = snapshot(vec![(b"a.txt", blob(1, b"one\ntwo\n"))]);
    let main = snapshot(vec![(b"a.txt", blob(2, b"one\nMAIN\n"))]);
    let source = snapshot(vec![(b"a.txt", blob(3, b"one\nSOURCE\n"))]);
    let conflicts = conflict(merge_default(&base, &main, &source, &policy));
    let item = conflicts.conflicts().first().unwrap();
    let typed = |seed: u8| TypedId {
        alg: HashAlg::Sha384,
        digest: vec![seed; 48],
    };
    let wire = pqvcs_server_ops_core::merge_conflict::MergeConflict {
        ctx: Ctx {
            domain: [1; 16],
            journal: [2; 16],
            repo: Some([3; 16]),
            target_log: [4; 16],
            policy_epoch: 1,
        },
        main: typed(0x21),
        source: typed(0x22),
        bases: vec![typed(0x20)],
        path: item.path.clone(),
        terms: item.terms.clone(),
        policy: typed(0x23),
    };

    let encoded = wire.encode().unwrap();
    let decoded = pqvcs_server_ops_core::merge_conflict::MergeConflict::decode(&encoded).unwrap();

    assert_eq!(decoded.terms, item.terms);
}

#[test]
fn binary_opaque_one_sided_change_is_exact_and_divergent_change_conflicts() {
    let policy = policy_with_mode(b"data.bin", 2);
    let base = snapshot(vec![(b"data.bin", blob(1, &[0, 159, 255, 13]))]);
    let main = base.clone();
    let source = snapshot(vec![(b"data.bin", blob(2, &[0, 159, 255, 14]))]);

    let outcome = merge_default(&base, &main, &source, &policy);
    assert_eq!(merged_bytes(&outcome, b"data.bin"), vec![0, 159, 255, 14]);

    let main_changed = snapshot(vec![(b"data.bin", blob(3, &[1, 159, 255, 13]))]);
    let conflicts = conflict(merge_default(&base, &main_changed, &source, &policy));
    assert_eq!(
        conflicts.conflicts().first().unwrap().reason,
        MergeConflictReason::BinaryOpaque
    );
}

#[test]
fn gitlink_is_opaque_even_when_policy_selects_text() {
    let policy = text_policy();
    let base = snapshot(vec![(
        b"sub",
        object(TreeObjectMode::GitLink, 1, b"commit-base"),
    )]);
    let main = snapshot(vec![(
        b"sub",
        object(TreeObjectMode::GitLink, 2, b"commit-main"),
    )]);
    let source = snapshot(vec![(
        b"sub",
        object(TreeObjectMode::GitLink, 3, b"commit-source"),
    )]);

    let conflicts = conflict(merge_default(&base, &main, &source, &policy));

    assert_eq!(
        conflicts.conflicts().first().unwrap().reason,
        MergeConflictReason::GitLinkOpaque
    );
}

#[test]
fn symlink_targets_are_exact_and_never_text_merged() {
    let policy = text_policy();
    let base = snapshot(vec![(
        b"link",
        object(TreeObjectMode::Symlink, 1, b"target\r\nbase"),
    )]);
    let main = snapshot(vec![(
        b"link",
        object(TreeObjectMode::Symlink, 2, b"target\r\nmain"),
    )]);
    let source = snapshot(vec![(
        b"link",
        object(TreeObjectMode::Symlink, 3, b"target\r\nsource"),
    )]);

    let conflicts = conflict(merge_default(&base, &main, &source, &policy));

    assert_eq!(
        conflicts.conflicts().first().unwrap().reason,
        MergeConflictReason::SymlinkOpaque
    );
}

#[test]
fn mode_conflict_and_file_directory_path_conflict_are_distinct() {
    let policy = text_policy();
    let base = snapshot(vec![(b"x", blob(1, b"base\n"))]);
    let mode_main = snapshot(vec![(
        b"x",
        object(TreeObjectMode::Executable, 2, b"base\n"),
    )]);
    let mode_source = snapshot(vec![(b"x", blob(3, b"source\n"))]);
    let conflicts = conflict(merge_default(&base, &mode_main, &mode_source, &policy));
    assert_eq!(
        conflicts.conflicts().first().unwrap().reason,
        MergeConflictReason::ModeConflict
    );

    let dir_main = snapshot(vec![(b"x", dir(4))]);
    let conflicts = conflict(merge_default(&base, &dir_main, &mode_source, &policy));
    assert_eq!(
        conflicts.conflicts().first().unwrap().reason,
        MergeConflictReason::PathConflict
    );
}

#[test]
fn nested_text_merge_is_not_blocked_by_changed_directory_digests() {
    let policy = text_policy();
    let base = snapshot(vec![
        (b"a", dir(1)),
        (b"a/x.txt", blob(1, b"one\ntwo\nthree\n")),
    ]);
    let main = snapshot(vec![
        (b"a", dir(2)),
        (b"a/x.txt", blob(2, b"ONE\ntwo\nthree\n")),
    ]);
    let source = snapshot(vec![
        (b"a", dir(3)),
        (b"a/x.txt", blob(3, b"one\ntwo\nTHREE\n")),
    ]);

    let outcome = merge_default(&base, &main, &source, &policy);

    assert_eq!(
        merged_bytes(&outcome, b"a/x.txt"),
        b"ONE\ntwo\nTHREE\n".to_vec()
    );
}

#[test]
fn deleting_an_unchanged_directory_is_clean() {
    let policy = text_policy();
    let base = snapshot(vec![(b"a", dir(1)), (b"a/x.txt", blob(1, b"base\n"))]);
    let main = TreeSnapshot::empty();
    let source = base.clone();

    let outcome = merge_default(&base, &main, &source, &policy);
    let MergeOutcome::Merged(tree) = outcome else {
        panic!("expected clean directory deletion");
    };
    assert!(tree.is_empty());
}

#[test]
fn directory_delete_versus_nested_add_is_a_structured_conflict() {
    let policy = text_policy();
    let base = snapshot(vec![(b"a", dir(1))]);
    let main = TreeSnapshot::empty();
    let source = snapshot(vec![(b"a", dir(2)), (b"a/x.txt", blob(3, b"nested\n"))]);

    let conflicts = conflict(merge_default(&base, &main, &source, &policy));
    let item = conflicts.conflicts().first().unwrap();

    assert_eq!(item.path, b"a".to_vec());
    assert_eq!(item.reason, MergeConflictReason::DeleteModify);
}

#[test]
fn delete_modify_and_add_add_are_conflicts() {
    let policy = text_policy();
    let base = snapshot(vec![(b"x", blob(1, b"base\n"))]);
    let deleted = TreeSnapshot::empty();
    let modified = snapshot(vec![(b"x", blob(2, b"modified\n"))]);
    let conflicts = conflict(merge_default(&base, &deleted, &modified, &policy));
    assert_eq!(
        conflicts.conflicts().first().unwrap().reason,
        MergeConflictReason::DeleteModify
    );

    let empty = TreeSnapshot::empty();
    let main_add = snapshot(vec![(b"x", blob(3, b"main\n"))]);
    let source_add = snapshot(vec![(b"x", blob(4, b"source\n"))]);
    let conflicts = conflict(merge_default(&empty, &main_add, &source_add, &policy));
    assert_eq!(
        conflicts.conflicts().first().unwrap().reason,
        MergeConflictReason::AddAdd
    );
}

#[test]
fn conflict_always_rejects_even_a_one_sided_incoming_change() {
    let policy = policy_with_mode(b"locked.txt", 3);
    let base = snapshot(vec![(b"locked.txt", blob(1, b"base\n"))]);
    let main = base.clone();
    let source = snapshot(vec![(b"locked.txt", blob(2, b"source\n"))]);

    let conflicts = conflict(merge_default(&base, &main, &source, &policy));

    assert_eq!(
        conflicts.conflicts().first().unwrap().reason,
        MergeConflictReason::ForcedByPolicy
    );
}

#[test]
fn non_text_bytes_conflict_without_normalization_and_copy_exactly_when_one_sided() {
    let policy = text_policy();
    let base = snapshot(vec![(b"a.txt", blob(1, b"base\n"))]);
    let main = snapshot(vec![(b"a.txt", blob(2, b"main\n"))]);
    let source = snapshot(vec![(b"a.txt", blob(3, &[0xff, b'\n']))]);

    let conflicts = conflict(merge_default(&base, &main, &source, &policy));
    assert_eq!(
        conflicts.conflicts().first().unwrap().reason,
        MergeConflictReason::TextIneligible
    );

    let one_sided = merge_default(&base, &base, &source, &policy);
    assert_eq!(merged_bytes(&one_sided, b"a.txt"), vec![0xff, b'\n']);

    let nul_base = snapshot(vec![(b"n.txt", blob(4, b"base\n"))]);
    let nul_main = snapshot(vec![(b"n.txt", blob(5, b"main\n"))]);
    let nul_source = snapshot(vec![(b"n.txt", blob(6, b"source\0\n"))]);
    let conflicts = conflict(merge_default(&nul_base, &nul_main, &nul_source, &policy));
    assert_eq!(
        conflicts.conflicts().first().unwrap().reason,
        MergeConflictReason::TextIneligible
    );
}

#[test]
fn unicode_and_non_utf8_paths_are_exact_and_never_folded() {
    let policy = text_policy();
    let base = TreeSnapshot::empty();
    let main = TreeSnapshot::empty();
    let nfc = "caf\u{e9}".as_bytes().to_vec();
    let nfd = "cafe\u{301}".as_bytes().to_vec();
    let non_utf8 = vec![0xff, b'a'];
    let source = TreeSnapshot::new(vec![
        (nfc.clone(), blob(1, b"nfc")),
        (nfd.clone(), blob(2, b"nfd")),
        (non_utf8.clone(), blob(3, b"raw")),
    ])
    .unwrap();

    let outcome = merge_default(&base, &main, &source, &policy);
    let MergeOutcome::Merged(tree) = outcome else {
        panic!("expected merge");
    };

    assert_eq!(tree.get(&nfc).unwrap().bytes, b"nfc".to_vec());
    assert_eq!(tree.get(&nfd).unwrap().bytes, b"nfd".to_vec());
    assert_eq!(tree.get(&non_utf8).unwrap().bytes, b"raw".to_vec());
    assert_eq!(tree.len(), 3);
}

#[test]
fn malformed_path_segments_are_refused_not_normalized() {
    for path in [b"a/./b".as_slice(), b"a//b".as_slice(), b"..".as_slice()] {
        let error = TreeSnapshot::new(vec![(path.to_vec(), blob(1, b"x"))]).unwrap_err();
        assert_eq!(error.kind(), MergeErrorKind::InvalidPath);
    }
}

#[test]
fn missing_and_ambiguous_signed_modes_fail_closed() {
    let missing_policy = policy_with_rules(vec![Rule::Merge {
        pattern: b"other.txt".to_vec(),
        mode: 1,
    }]);
    let error = merge_mode_for_path(&missing_policy, b"a.txt").unwrap_err();
    assert_eq!(error.kind(), MergeErrorKind::MissingMergeMode);

    let ambiguous_policy = policy_with_rules(vec![
        Rule::Merge {
            pattern: b"a.txt".to_vec(),
            mode: 1,
        },
        Rule::Merge {
            pattern: b"a.txt".to_vec(),
            mode: 2,
        },
    ]);
    let error = merge_mode_for_path(&ambiguous_policy, b"a.txt").unwrap_err();
    assert_eq!(error.kind(), MergeErrorKind::AmbiguousMergeMode);
}

#[test]
fn mode_specificity_is_exact_then_longest_subtree_then_catchall() {
    let policy = policy_with_rules(vec![
        Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 2,
        },
        Rule::Merge {
            pattern: b"docs/**".to_vec(),
            mode: 3,
        },
        Rule::Merge {
            pattern: b"docs/a.txt".to_vec(),
            mode: 1,
        },
    ]);

    assert_eq!(
        merge_mode_for_path(&policy, b"docs/a.txt").unwrap(),
        PolicyMergeMode::TextUtf8
    );
    assert_eq!(
        merge_mode_for_path(&policy, b"docs/other.txt").unwrap(),
        PolicyMergeMode::ConflictAlways
    );
    assert_eq!(
        merge_mode_for_path(&policy, b"src/main.rs").unwrap(),
        PolicyMergeMode::BinaryOpaque
    );
    assert_eq!(
        merge_mode_for_path(&policy, b"docs").unwrap(),
        PolicyMergeMode::BinaryOpaque
    );
}

#[test]
fn divergent_bases_conflict_and_terms_cover_every_base() {
    let policy = text_policy();
    let base_one = base_snapshot(1, snapshot(vec![(b"x", blob(1, b"one\n"))]));
    let base_two = base_snapshot(2, snapshot(vec![(b"x", blob(2, b"two\n"))]));
    let bases = vec![base_one, base_two];
    let main = snapshot(vec![(b"x", blob(3, b"main\n"))]);
    let source = snapshot(vec![(b"x", blob(4, b"source\n"))]);

    let outcome = merge_base_set(MergeInput {
        bases: &bases,
        main: &main,
        source: &source,
        policy: &policy,
        engine_version: MERGE_ENGINE_VERSION,
        limits: MergeLimits::interface_default(),
    })
    .unwrap();
    let conflicts = conflict(outcome);
    let item = conflicts.conflicts().first().unwrap();

    assert_eq!(item.reason, MergeConflictReason::DivergentBases);
    assert_eq!(item.terms.len(), 4);
    assert_eq!(item.terms[0].base_ordinal, 1);
    assert_eq!(item.terms[1].base_ordinal, 2);
    assert_eq!(item.terms[0].object_digest, vec![1; 48]);
    assert_eq!(item.terms[1].object_digest, vec![2; 48]);
}

#[test]
fn unsorted_or_duplicate_bases_are_refused() {
    let policy = text_policy();
    let tree = TreeSnapshot::empty();
    let bases = vec![
        base_snapshot(2, tree.clone()),
        base_snapshot(1, tree.clone()),
    ];
    let error = merge_base_set(MergeInput {
        bases: &bases,
        main: &tree,
        source: &tree,
        policy: &policy,
        engine_version: MERGE_ENGINE_VERSION,
        limits: MergeLimits::interface_default(),
    })
    .unwrap_err();
    assert_eq!(error.kind(), MergeErrorKind::InvalidBaseOrdering);
}

#[test]
fn unsupported_engine_version_is_refused() {
    let policy = text_policy();
    let tree = TreeSnapshot::empty();
    for version in [0, 3] {
        let error = merge_base_set(MergeInput {
            bases: &[],
            main: &tree,
            source: &tree,
            policy: &policy,
            engine_version: version,
            limits: MergeLimits::interface_default(),
        })
        .unwrap_err();
        assert_eq!(error.kind(), MergeErrorKind::UnsupportedEngineVersion);
    }
}

#[test]
fn path_byte_diff_work_and_conflict_budgets_fail_closed() {
    let policy = text_policy();
    let base = snapshot(vec![(b"a", blob(1, b"1\n")), (b"b", blob(2, b"x\n"))]);
    let main = snapshot(vec![(b"a", blob(3, b"A\n")), (b"b", blob(4, b"y\n"))]);
    let source = snapshot(vec![(b"a", blob(5, b"C\n")), (b"b", blob(6, b"z\n"))]);

    let mut limits = MergeLimits::interface_default();
    limits.max_work_units = 1;
    let error = merge3(&base, &main, &source, &policy, limits).unwrap_err();
    assert_eq!(error.kind(), MergeErrorKind::WorkBudgetExceeded);

    let mut limits = MergeLimits::interface_default();
    limits.max_diff_cells = 2;
    let error = merge3(&base, &main, &source, &policy, limits).unwrap_err();
    assert_eq!(error.kind(), MergeErrorKind::DiffBudgetExceeded);

    let mut limits = MergeLimits::interface_default();
    limits.max_conflicts = 1;
    let error = merge3(&base, &main, &source, &policy, limits).unwrap_err();
    assert_eq!(error.kind(), MergeErrorKind::ConflictBudgetExceeded);

    let mut limits = MergeLimits::interface_default();
    limits.max_paths_per_snapshot = 1;
    let error = merge3(&base, &main, &source, &policy, limits).unwrap_err();
    assert_eq!(error.kind(), MergeErrorKind::PathBudgetExceeded);

    let mut limits = MergeLimits::interface_default();
    limits.max_file_bytes = 1;
    let error = merge3(&base, &main, &source, &policy, limits).unwrap_err();
    assert_eq!(error.kind(), MergeErrorKind::ByteBudgetExceeded);
}

#[test]
fn clean_output_path_order_and_bytes_are_deterministic() {
    let policy = text_policy();
    let base = TreeSnapshot::empty();
    let main = TreeSnapshot::empty();
    let source = TreeSnapshot::new(vec![
        (b"z".to_vec(), blob(1, b"z\r\n")),
        (b"A".to_vec(), blob(2, b"A\n")),
        (b"a".to_vec(), blob(3, b"a\n")),
    ])
    .unwrap();

    let first = merge_default(&base, &main, &source, &policy);
    let second = merge_default(&base, &main, &source, &policy);
    assert_eq!(first, second);
    let MergeOutcome::Merged(tree) = first else {
        panic!("expected merge");
    };
    let paths: Vec<Vec<u8>> = tree.entries().keys().cloned().collect();
    assert_eq!(paths, vec![b"A".to_vec(), b"a".to_vec(), b"z".to_vec()]);
    assert_eq!(tree.get(b"z").unwrap().bytes, b"z\r\n".to_vec());
}
