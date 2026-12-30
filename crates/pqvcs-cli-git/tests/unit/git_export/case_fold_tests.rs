use super::{
    blob, config, entry, load, mapping, op_type, plan_refs, record, store, tree, BTreeMap, Change,
    EntryKind, ExportReport, GitId, GitState, GitSyncRecord, HashMap, HeadState, RefStorage,
    Scratch, Tree, View, FORMAT, MAIN_REF,
};
use pqvcs_cli_git::git::drift::ref_for_branch;

#[test]
fn plan_refs_allows_case_only_branch_rename_and_preserves_head_on_ignorecase_files() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let tree1 = tree(
        repo,
        vec![entry(b"a.txt", EntryKind::File, blob(repo, b"one\n"))],
    );
    let rev1 = scratch.revision(1, &tree1, &[]);
    let view1 = scratch.save(&rev1, &[(b"Foo", &rev1)]);
    let git1 = GitId::new(FORMAT, &[1; 20]).unwrap();
    let sync1 = GitSyncRecord::new(
        FORMAT,
        HeadState::Attached(b"refs/heads/Foo".to_vec()),
        vec![(b"refs/heads/Foo".to_vec(), git1.clone())],
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    scratch.record_sync(op_type::GIT_EXPORT, &view1, &sync1);

    // Rename Foo -> foo in Ordinality.
    let view2 = scratch.save(&rev1, &[(b"foo", &rev1)]);
    let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let mut cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
    cfg.ref_storage = RefStorage::Files;
    cfg.ignorecase = true;

    let mut observed_refs = BTreeMap::new();
    observed_refs.insert(b"refs/heads/Foo".to_vec(), git1.clone());
    let mut report = ExportReport {
        observed: GitState {
            head: HeadState::Attached(b"refs/heads/Foo".to_vec()),
            head_commit: Some(git1.clone()),
            refs: observed_refs,
            raw_tag_oids: BTreeMap::new(),
            skipped_non_commit_tags: Vec::new(),
        },
        updates: Vec::new(),
        peeled_targets: BTreeMap::new(),
        head: None,
        head_commit: None,
        commits: Vec::new(),
        warnings: Vec::new(),
        verified_stats: None,
    };
    let wc: Change = load(&scratch.fixture.repo, &view2.working_copy).unwrap();
    let mut resolved = HashMap::new();
    resolved.insert(rev1.clone(), Ok(git1.clone()));
    plan_refs(
        &scratch.fixture.repo,
        &scratch.fixture.idx,
        &mapping,
        &cfg,
        &view2,
        wc.parents.first(),
        &resolved,
        None,
        &mut report,
    )
    .unwrap();

    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert!(
        report.updates.iter().any(|u| u.name == b"refs/heads/Foo"
            && u.old.as_ref() == Some(&git1)
            && u.new.is_none()),
        "expected delete of refs/heads/Foo: {:?}",
        report.updates
    );
    assert!(
        report.updates.iter().any(|u| u.name == b"refs/heads/foo"
            && u.old.is_none()
            && u.new.as_ref() == Some(&git1)),
        "expected create of refs/heads/foo: {:?}",
        report.updates
    );
    assert_eq!(
        report.head,
        Some(HeadState::Attached(b"refs/heads/foo".to_vec())),
        "HEAD should stay attached to renamed branch refs/heads/foo"
    );
}

#[test]
fn plan_refs_allows_case_only_tag_rename_on_ignorecase_files() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let tree1 = tree(
        repo,
        vec![entry(b"a.txt", EntryKind::File, blob(repo, b"one\n"))],
    );
    let rev1 = scratch.revision(1, &tree1, &[]);
    let empty = store(repo, &Tree::empty()).unwrap();
    let wc1 = scratch.revision(91, &empty, std::slice::from_ref(&rev1));
    let view1 = View::new_with_workspaces(
        wc1.clone(),
        vec![(b"main".to_vec(), rev1.clone())],
        vec![(b"V1".to_vec(), rev1.clone())],
        Vec::new(),
    )
    .unwrap();
    record(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        op_type::SAVE,
        &view1,
        &[rev1.clone(), wc1],
        None,
    )
    .unwrap();

    let git1 = GitId::new(FORMAT, &[1; 20]).unwrap();
    let sync1 = GitSyncRecord::new(
        FORMAT,
        HeadState::Attached(b"refs/heads/main".to_vec()),
        vec![
            (b"refs/heads/main".to_vec(), git1.clone()),
            (b"refs/tags/V1".to_vec(), git1.clone()),
        ],
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    scratch.record_sync(op_type::GIT_EXPORT, &view1, &sync1);

    let wc2 = scratch.revision(92, &empty, std::slice::from_ref(&rev1));
    let view2 = View::new_with_workspaces(
        wc2.clone(),
        vec![(b"main".to_vec(), rev1.clone())],
        vec![(b"v1".to_vec(), rev1.clone())],
        Vec::new(),
    )
    .unwrap();
    record(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        op_type::SAVE,
        &view2,
        &[rev1.clone(), wc2],
        None,
    )
    .unwrap();

    let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let mut cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
    cfg.ref_storage = RefStorage::Files;
    cfg.ignorecase = true;

    let mut observed_refs = BTreeMap::new();
    observed_refs.insert(b"refs/heads/main".to_vec(), git1.clone());
    observed_refs.insert(b"refs/tags/V1".to_vec(), git1.clone());
    let mut report = ExportReport {
        observed: GitState {
            head: HeadState::Attached(b"refs/heads/main".to_vec()),
            head_commit: Some(git1.clone()),
            refs: observed_refs,
            raw_tag_oids: BTreeMap::new(),
            skipped_non_commit_tags: Vec::new(),
        },
        updates: Vec::new(),
        peeled_targets: BTreeMap::new(),
        head: None,
        head_commit: None,
        commits: Vec::new(),
        warnings: Vec::new(),
        verified_stats: None,
    };
    let wc: Change = load(&scratch.fixture.repo, &view2.working_copy).unwrap();
    let mut resolved = HashMap::new();
    resolved.insert(rev1.clone(), Ok(git1.clone()));
    plan_refs(
        &scratch.fixture.repo,
        &scratch.fixture.idx,
        &mapping,
        &cfg,
        &view2,
        wc.parents.first(),
        &resolved,
        None,
        &mut report,
    )
    .unwrap();

    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert!(
        report
            .updates
            .iter()
            .any(|u| u.name == b"refs/tags/V1" && u.new.is_none()),
        "{:?}",
        report.updates
    );
    assert!(
        report
            .updates
            .iter()
            .any(|u| u.name == b"refs/tags/v1" && u.new.as_ref() == Some(&git1)),
        "{:?}",
        report.updates
    );
}

#[test]
fn plan_refs_allows_case_mismatched_df_swap_on_ignorecase_files() {
    for (old_branch, new_branch) in [
        (b"Foo".as_slice(), b"foo/bar".as_slice()),
        (b"foo/bar", b"Foo"),
    ] {
        let mut scratch = Scratch::new();
        let repo = &scratch.fixture.repo;
        let tree1 = tree(
            repo,
            vec![entry(b"a.txt", EntryKind::File, blob(repo, b"one\n"))],
        );
        let rev1 = scratch.revision(1, &tree1, &[]);
        let view1 = scratch.save(&rev1, &[(old_branch, &rev1)]);
        let git1 = GitId::new(FORMAT, &[1; 20]).unwrap();
        let old_ref = ref_for_branch(old_branch);
        let new_ref = ref_for_branch(new_branch);
        let sync1 = GitSyncRecord::new(
            FORMAT,
            HeadState::Attached(old_ref.clone()),
            vec![(old_ref.clone(), git1.clone())],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        scratch.record_sync(op_type::GIT_EXPORT, &view1, &sync1);

        let view2 = scratch.save(&rev1, &[(new_branch, &rev1)]);
        let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
        let mut cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
        cfg.ref_storage = RefStorage::Files;
        cfg.ignorecase = true;

        let mut observed_refs = BTreeMap::new();
        observed_refs.insert(old_ref.clone(), git1.clone());
        let mut report = ExportReport {
            observed: GitState {
                head: HeadState::Attached(old_ref.clone()),
                head_commit: Some(git1.clone()),
                refs: observed_refs,
                raw_tag_oids: BTreeMap::new(),
                skipped_non_commit_tags: Vec::new(),
            },
            updates: Vec::new(),
            peeled_targets: BTreeMap::new(),
            head: None,
            head_commit: None,
            commits: Vec::new(),
            warnings: Vec::new(),
            verified_stats: None,
        };
        let wc: Change = load(&scratch.fixture.repo, &view2.working_copy).unwrap();
        let mut resolved = HashMap::new();
        resolved.insert(rev1.clone(), Ok(git1.clone()));
        plan_refs(
            &scratch.fixture.repo,
            &scratch.fixture.idx,
            &mapping,
            &cfg,
            &view2,
            wc.parents.first(),
            &resolved,
            None,
            &mut report,
        )
        .unwrap();

        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert!(
            report
                .updates
                .iter()
                .any(|u| u.name == old_ref && u.new.is_none()),
            "{:?}",
            report.updates
        );
        assert!(
            report
                .updates
                .iter()
                .any(|u| u.name == new_ref && u.new.as_ref() == Some(&git1)),
            "{:?}",
            report.updates
        );
    }
}

#[test]
fn plan_refs_skips_simultaneous_folded_df_colliding_refs_on_ignorecase_files() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let tree1 = tree(
        repo,
        vec![entry(b"a.txt", EntryKind::File, blob(repo, b"one\n"))],
    );
    let tree2 = tree(
        repo,
        vec![entry(b"a.txt", EntryKind::File, blob(repo, b"two\n"))],
    );
    let rev1 = scratch.revision(1, &tree1, &[]);
    let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
    scratch.save(&rev2, &[(b"Foo", &rev1), (b"foo/bar", &rev2)]);

    let mapping = mapping::Mapping::empty();
    let view: View = load(
        &scratch.fixture.repo,
        scratch.fixture.idx.current_view().unwrap(),
    )
    .unwrap();
    let wc: Change = load(&scratch.fixture.repo, &view.working_copy).unwrap();
    let git1 = GitId::new(FORMAT, &[1; 20]).unwrap();
    let git2 = GitId::new(FORMAT, &[2; 20]).unwrap();
    let mut resolved = HashMap::new();
    resolved.insert(rev1.clone(), Ok(git1.clone()));
    resolved.insert(rev2.clone(), Ok(git2.clone()));

    let mut cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
    cfg.ref_storage = RefStorage::Files;
    cfg.ignorecase = true;
    let mut report = ExportReport {
        observed: GitState {
            head: HeadState::Unborn(MAIN_REF.to_vec()),
            head_commit: None,
            refs: BTreeMap::new(),
            raw_tag_oids: BTreeMap::new(),
            skipped_non_commit_tags: Vec::new(),
        },
        updates: Vec::new(),
        peeled_targets: BTreeMap::new(),
        head: None,
        head_commit: None,
        commits: Vec::new(),
        warnings: Vec::new(),
        verified_stats: None,
    };
    plan_refs(
        &scratch.fixture.repo,
        &scratch.fixture.idx,
        &mapping,
        &cfg,
        &view,
        wc.parents.first(),
        &resolved,
        None,
        &mut report,
    )
    .unwrap();

    assert_eq!(report.updates.len(), 1, "{:?}", report.updates);
    assert_eq!(report.updates[0].name, b"refs/heads/Foo");
    assert!(
        report.warnings.iter().any(|w| {
            w.contains("refs/heads/foo/bar")
                && w.contains("refs/heads/Foo")
                && w.contains("case collision")
        }),
        "{:?}",
        report.warnings
    );

    // When refs/heads/foo/bar already exists in Git and is not scheduled for deletion,
    // it must win over the new refs/heads/Foo.
    let mut observed_refs = BTreeMap::new();
    observed_refs.insert(b"refs/heads/foo/bar".to_vec(), git2.clone());
    let mut existing_wins_report = ExportReport {
        observed: GitState {
            head: HeadState::Attached(b"refs/heads/foo/bar".to_vec()),
            head_commit: Some(git2.clone()),
            refs: observed_refs,
            raw_tag_oids: BTreeMap::new(),
            skipped_non_commit_tags: Vec::new(),
        },
        updates: Vec::new(),
        peeled_targets: BTreeMap::new(),
        head: None,
        head_commit: None,
        commits: Vec::new(),
        warnings: Vec::new(),
        verified_stats: None,
    };
    plan_refs(
        &scratch.fixture.repo,
        &scratch.fixture.idx,
        &mapping,
        &cfg,
        &view,
        wc.parents.first(),
        &resolved,
        None,
        &mut existing_wins_report,
    )
    .unwrap();

    assert!(
        existing_wins_report.updates.is_empty(),
        "{:?}",
        existing_wins_report.updates
    );
    assert!(
        existing_wins_report.warnings.iter().any(|w| {
            w.contains("refs/heads/Foo")
                && w.contains("refs/heads/foo/bar")
                && w.contains("case collision")
        }),
        "{:?}",
        existing_wins_report.warnings
    );

    // Case-sensitive files backend and reftable backend keep both refs.
    for (storage, ignorecase) in [(RefStorage::Files, false), (RefStorage::Reftable, true)] {
        cfg.ref_storage = storage;
        cfg.ignorecase = ignorecase;
        let mut exact_report = ExportReport {
            observed: GitState {
                head: HeadState::Unborn(MAIN_REF.to_vec()),
                head_commit: None,
                refs: BTreeMap::new(),
                raw_tag_oids: BTreeMap::new(),
                skipped_non_commit_tags: Vec::new(),
            },
            updates: Vec::new(),
            peeled_targets: BTreeMap::new(),
            head: None,
            head_commit: None,
            commits: Vec::new(),
            warnings: Vec::new(),
            verified_stats: None,
        };
        plan_refs(
            &scratch.fixture.repo,
            &scratch.fixture.idx,
            &mapping,
            &cfg,
            &view,
            wc.parents.first(),
            &resolved,
            None,
            &mut exact_report,
        )
        .unwrap();
        assert_eq!(exact_report.updates.len(), 2);
        assert!(exact_report.warnings.is_empty());
    }
}

#[test]
fn plan_refs_does_not_skip_exact_case_df_collisions_on_ignorecase_files() {
    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let tree1 = tree(
        repo,
        vec![entry(b"a.txt", EntryKind::File, blob(repo, b"one\n"))],
    );
    let rev1 = scratch.revision(1, &tree1, &[]);
    let empty = store(repo, &Tree::empty()).unwrap();
    let wc1 = scratch.revision(91, &empty, std::slice::from_ref(&rev1));
    let view = View::new_with_workspaces(
        wc1.clone(),
        vec![(b"main".to_vec(), rev1.clone())],
        vec![
            (b"v1".to_vec(), rev1.clone()),
            (b"v1/rc1".to_vec(), rev1.clone()),
        ],
        Vec::new(),
    )
    .unwrap();
    record(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        op_type::SAVE,
        &view,
        &[rev1.clone(), wc1],
        None,
    )
    .unwrap();

    let mapping = mapping::Mapping::empty();
    let wc: Change = load(&scratch.fixture.repo, &view.working_copy).unwrap();
    let git1 = GitId::new(FORMAT, &[1; 20]).unwrap();
    let mut resolved = HashMap::new();
    resolved.insert(rev1.clone(), Ok(git1.clone()));

    let mut cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
    cfg.ref_storage = RefStorage::Files;
    cfg.ignorecase = true;

    // 1. Existing exact-case parent ref `refs/tags/v1` vs new `refs/tags/v1/rc1`.
    let mut observed_parent = BTreeMap::new();
    observed_parent.insert(b"refs/heads/main".to_vec(), git1.clone());
    observed_parent.insert(b"refs/tags/v1".to_vec(), git1.clone());
    let mut parent_report = ExportReport {
        observed: GitState {
            head: HeadState::Attached(b"refs/heads/main".to_vec()),
            head_commit: Some(git1.clone()),
            refs: observed_parent,
            raw_tag_oids: BTreeMap::new(),
            skipped_non_commit_tags: Vec::new(),
        },
        updates: Vec::new(),
        peeled_targets: BTreeMap::new(),
        head: None,
        head_commit: None,
        commits: Vec::new(),
        warnings: Vec::new(),
        verified_stats: None,
    };
    plan_refs(
        &scratch.fixture.repo,
        &scratch.fixture.idx,
        &mapping,
        &cfg,
        &view,
        wc.parents.first(),
        &resolved,
        None,
        &mut parent_report,
    )
    .unwrap();
    assert!(
        parent_report.warnings.is_empty(),
        "exact-case D/F collision must not be warned/skipped as case collision: {:?}",
        parent_report.warnings
    );
    assert!(
        parent_report
            .updates
            .iter()
            .any(|u| u.name == b"refs/tags/v1/rc1" && u.new.as_ref() == Some(&git1)),
        "expected refs/tags/v1/rc1 update to remain planned: {:?}",
        parent_report.updates
    );

    // 2. Existing exact-case child ref `refs/tags/v1/rc1` vs new `refs/tags/v1`.
    let mut observed_child = BTreeMap::new();
    observed_child.insert(b"refs/heads/main".to_vec(), git1.clone());
    observed_child.insert(b"refs/tags/v1/rc1".to_vec(), git1.clone());
    let mut child_report = ExportReport {
        observed: GitState {
            head: HeadState::Attached(b"refs/heads/main".to_vec()),
            head_commit: Some(git1.clone()),
            refs: observed_child,
            raw_tag_oids: BTreeMap::new(),
            skipped_non_commit_tags: Vec::new(),
        },
        updates: Vec::new(),
        peeled_targets: BTreeMap::new(),
        head: None,
        head_commit: None,
        commits: Vec::new(),
        warnings: Vec::new(),
        verified_stats: None,
    };
    plan_refs(
        &scratch.fixture.repo,
        &scratch.fixture.idx,
        &mapping,
        &cfg,
        &view,
        wc.parents.first(),
        &resolved,
        None,
        &mut child_report,
    )
    .unwrap();
    assert!(
        child_report.warnings.is_empty(),
        "exact-case D/F collision must not be warned/skipped as case collision: {:?}",
        child_report.warnings
    );
    assert!(
        child_report
            .updates
            .iter()
            .any(|u| u.name == b"refs/tags/v1" && u.new.as_ref() == Some(&git1)),
        "expected refs/tags/v1 update to remain planned: {:?}",
        child_report.updates
    );

    // 3. Both `refs/tags/v1` and `refs/tags/v1/rc1` are new in the same export.
    let mut observed_neither = BTreeMap::new();
    observed_neither.insert(b"refs/heads/main".to_vec(), git1.clone());
    let mut both_new_report = ExportReport {
        observed: GitState {
            head: HeadState::Attached(b"refs/heads/main".to_vec()),
            head_commit: Some(git1.clone()),
            refs: observed_neither,
            raw_tag_oids: BTreeMap::new(),
            skipped_non_commit_tags: Vec::new(),
        },
        updates: Vec::new(),
        peeled_targets: BTreeMap::new(),
        head: None,
        head_commit: None,
        commits: Vec::new(),
        warnings: Vec::new(),
        verified_stats: None,
    };
    plan_refs(
        &scratch.fixture.repo,
        &scratch.fixture.idx,
        &mapping,
        &cfg,
        &view,
        wc.parents.first(),
        &resolved,
        None,
        &mut both_new_report,
    )
    .unwrap();
    assert!(
        both_new_report.warnings.is_empty(),
        "simultaneous exact-case D/F collision must not be skipped: {:?}",
        both_new_report.warnings
    );
    assert!(
        both_new_report
            .updates
            .iter()
            .any(|u| u.name == b"refs/tags/v1" && u.new.as_ref() == Some(&git1)),
        "{:?}",
        both_new_report.updates
    );
    assert!(
        both_new_report
            .updates
            .iter()
            .any(|u| u.name == b"refs/tags/v1/rc1" && u.new.as_ref() == Some(&git1)),
        "{:?}",
        both_new_report.updates
    );
}

#[test]
fn plan_refs_filters_normalization_colliding_branches_and_resolves_head() {
    use pqvcs_cli_core::wc::portable::Normalization;

    let nfc_branch = "caf\u{00e9}".as_bytes();
    let nfd_branch = "cafe\u{0301}".as_bytes();
    let nfc_ref = ref_for_branch(nfc_branch);
    let nfd_ref = ref_for_branch(nfd_branch);

    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let tree1 = tree(
        repo,
        vec![entry(b"a.txt", EntryKind::File, blob(repo, b"one\n"))],
    );
    let tree2 = tree(
        repo,
        vec![entry(b"a.txt", EntryKind::File, blob(repo, b"two\n"))],
    );
    let rev1 = scratch.revision(1, &tree1, &[]);
    let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
    let view = scratch.save(&rev1, &[(nfc_branch, &rev1), (nfd_branch, &rev2)]);

    let mapping = mapping::Mapping::empty();
    let wc: Change = load(&scratch.fixture.repo, &view.working_copy).unwrap();
    let git1 = GitId::new(FORMAT, &[1; 20]).unwrap();
    let git2 = GitId::new(FORMAT, &[2; 20]).unwrap();
    let mut resolved = HashMap::new();
    resolved.insert(rev1.clone(), Ok(git1.clone()));
    resolved.insert(rev2.clone(), Ok(git2.clone()));

    let mut cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
    cfg.ref_storage = RefStorage::Files;

    for norm in [Normalization::Canonical, Normalization::Hfs] {
        for ignorecase in [false, true] {
            cfg.normalization = norm;
            cfg.ignorecase = ignorecase;
            let mut report = ExportReport {
                observed: GitState {
                    head: HeadState::Unborn(MAIN_REF.to_vec()),
                    head_commit: None,
                    refs: BTreeMap::new(),
                    raw_tag_oids: BTreeMap::new(),
                    skipped_non_commit_tags: Vec::new(),
                },
                updates: Vec::new(),
                peeled_targets: BTreeMap::new(),
                head: None,
                head_commit: None,
                commits: Vec::new(),
                warnings: Vec::new(),
                verified_stats: None,
            };
            plan_refs(
                &scratch.fixture.repo,
                &scratch.fixture.idx,
                &mapping,
                &cfg,
                &view,
                wc.parents.first(),
                &resolved,
                None,
                &mut report,
            )
            .unwrap();

            // Only one of the NFC/NFD pair is exported, with a collision warning.
            assert_eq!(
                report.updates.len(),
                1,
                "norm={norm:?} ignorecase={ignorecase}: {:?}",
                report.updates
            );
            let expected_label = if ignorecase {
                "case collision"
            } else {
                "normalization collision"
            };
            assert!(
                report.warnings.iter().any(|w| w.contains(expected_label)),
                "expected '{expected_label}' warning for norm={norm:?} ignorecase={ignorecase}: {:?}",
                report.warnings
            );
        }
    }

    // Reftable keeps both NFC and NFD branches even when normalization is set.
    cfg.ref_storage = RefStorage::Reftable;
    cfg.ignorecase = false;
    cfg.normalization = Normalization::Canonical;
    let mut reftable_report = ExportReport {
        observed: GitState {
            head: HeadState::Unborn(MAIN_REF.to_vec()),
            head_commit: None,
            refs: BTreeMap::new(),
            raw_tag_oids: BTreeMap::new(),
            skipped_non_commit_tags: Vec::new(),
        },
        updates: Vec::new(),
        peeled_targets: BTreeMap::new(),
        head: None,
        head_commit: None,
        commits: Vec::new(),
        warnings: Vec::new(),
        verified_stats: None,
    };
    plan_refs(
        &scratch.fixture.repo,
        &scratch.fixture.idx,
        &mapping,
        &cfg,
        &view,
        wc.parents.first(),
        &resolved,
        None,
        &mut reftable_report,
    )
    .unwrap();
    assert_eq!(reftable_report.updates.len(), 2);
    assert!(reftable_report.warnings.is_empty());

    // Export HEAD resolution: rename NFD -> NFC branch in Ordinality while sync_point
    // and observed HEAD point to NFD -> export deletes NFD, creates NFC, and keeps HEAD
    // attached to NFC.
    let nfd_view = scratch.save(&rev1, &[(nfd_branch, &rev1)]);
    let nfd_sync = GitSyncRecord::new(
        FORMAT,
        HeadState::Attached(nfd_ref.clone()),
        vec![(nfd_ref.clone(), git1.clone())],
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    scratch.record_sync(op_type::GIT_EXPORT, &nfd_view, &nfd_sync);

    let nfc_view = scratch.save(&rev1, &[(nfc_branch, &rev1)]);
    let nfc_mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let nfc_wc: Change = load(&scratch.fixture.repo, &nfc_view.working_copy).unwrap();
    cfg.ref_storage = RefStorage::Files;
    cfg.ignorecase = false;
    cfg.normalization = Normalization::Canonical;

    let mut observed_refs = BTreeMap::new();
    observed_refs.insert(nfd_ref.clone(), git1.clone());
    let mut head_report = ExportReport {
        observed: GitState {
            head: HeadState::Attached(nfd_ref.clone()),
            head_commit: Some(git1.clone()),
            refs: observed_refs,
            raw_tag_oids: BTreeMap::new(),
            skipped_non_commit_tags: Vec::new(),
        },
        updates: Vec::new(),
        peeled_targets: BTreeMap::new(),
        head: None,
        head_commit: None,
        commits: Vec::new(),
        warnings: Vec::new(),
        verified_stats: None,
    };
    plan_refs(
        &scratch.fixture.repo,
        &scratch.fixture.idx,
        &nfc_mapping,
        &cfg,
        &nfc_view,
        nfc_wc.parents.first(),
        &resolved,
        None,
        &mut head_report,
    )
    .unwrap();
    assert!(
        head_report.warnings.is_empty(),
        "{:?}",
        head_report.warnings
    );
    assert!(
        head_report
            .updates
            .iter()
            .any(|u| u.name == nfd_ref && u.new.is_none()),
        "expected delete of NFD ref: {:?}",
        head_report.updates
    );
    assert!(
        head_report
            .updates
            .iter()
            .any(|u| u.name == nfc_ref && u.new.as_ref() == Some(&git1)),
        "expected create of NFC ref: {:?}",
        head_report.updates
    );
    assert_eq!(
        head_report.head,
        Some(HeadState::Attached(nfc_ref)),
        "export HEAD should follow the NFC branch matching the NFD observed HEAD"
    );
}
