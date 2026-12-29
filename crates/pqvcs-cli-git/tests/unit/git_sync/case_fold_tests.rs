use super::{
    config, detect_interference, empty_marker, fault, interrupt_export_at, op_type, record,
    split_df_swap_deletions, store, BTreeMap, Change, ChangeId, Git, GitId, GitState,
    GitSyncRecord, HeadState, ObjectFormat, ObjectId, RefUpdate, Scratch, Tree, View,
};

#[test]
fn split_df_swap_deletions_splits_folded_renames_and_df_swaps_only_on_ignorecase_files() {
    let git1 = GitId::new(ObjectFormat::Sha1, &[1; 20]).unwrap();
    let scratch = Scratch::new();
    let git = Git::find(scratch.fixture.repo.root()).unwrap();
    let base_cfg = config::read(&git, &scratch.fixture.repo).unwrap();

    let case_only_rename = vec![
        RefUpdate {
            name: b"refs/heads/Foo".to_vec(),
            old: Some(git1.clone()),
            new: None,
        },
        RefUpdate {
            name: b"refs/heads/foo".to_vec(),
            old: None,
            new: Some(git1.clone()),
        },
    ];
    let folded_df_file_to_dir = vec![
        RefUpdate {
            name: b"refs/heads/Foo".to_vec(),
            old: Some(git1.clone()),
            new: None,
        },
        RefUpdate {
            name: b"refs/heads/foo/bar".to_vec(),
            old: None,
            new: Some(git1.clone()),
        },
    ];
    let folded_df_dir_to_file = vec![
        RefUpdate {
            name: b"refs/heads/foo/bar".to_vec(),
            old: Some(git1.clone()),
            new: None,
        },
        RefUpdate {
            name: b"refs/heads/Foo".to_vec(),
            old: None,
            new: Some(git1.clone()),
        },
    ];
    let exact_df = vec![
        RefUpdate {
            name: b"refs/heads/foo".to_vec(),
            old: Some(git1.clone()),
            new: None,
        },
        RefUpdate {
            name: b"refs/heads/foo/bar".to_vec(),
            old: None,
            new: Some(git1.clone()),
        },
    ];

    let mut files_ignorecase = base_cfg.clone();
    files_ignorecase.ref_storage = pqvcs_cli_git::git::config::RefStorage::Files;
    files_ignorecase.ignorecase = true;

    for (label, updates, expected_del, expected_cre) in [
        (
            "case-only rename",
            &case_only_rename,
            b"refs/heads/Foo".as_slice(),
            b"refs/heads/foo".as_slice(),
        ),
        (
            "folded D/F file->dir",
            &folded_df_file_to_dir,
            b"refs/heads/Foo".as_slice(),
            b"refs/heads/foo/bar".as_slice(),
        ),
        (
            "folded D/F dir->file",
            &folded_df_dir_to_file,
            b"refs/heads/foo/bar".as_slice(),
            b"refs/heads/Foo".as_slice(),
        ),
    ] {
        let (deletes, rest) = split_df_swap_deletions(&files_ignorecase, updates)
            .unwrap_or_else(|| panic!("expected split for {label}"));
        assert_eq!(deletes.len(), 1, "{label}");
        assert_eq!(deletes[0].name, expected_del, "{label}");
        assert_eq!(rest.len(), 1, "{label}");
        assert_eq!(rest[0].name, expected_cre, "{label}");
    }

    for (storage, ignorecase) in [
        (pqvcs_cli_git::git::config::RefStorage::Files, false),
        (pqvcs_cli_git::git::config::RefStorage::Reftable, true),
    ] {
        let mut cfg = base_cfg.clone();
        cfg.ref_storage = storage;
        cfg.ignorecase = ignorecase;
        assert!(split_df_swap_deletions(&cfg, &case_only_rename).is_none());
        assert!(split_df_swap_deletions(&cfg, &folded_df_file_to_dir).is_none());
        assert!(split_df_swap_deletions(&cfg, &folded_df_dir_to_file).is_none());
        let (deletes, rest) =
            split_df_swap_deletions(&cfg, &exact_df).expect("exact D/F must still split");
        assert_eq!(deletes.len(), 1);
        assert_eq!(deletes[0].name, b"refs/heads/foo");
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].name, b"refs/heads/foo/bar");
    }
}

#[test]
fn export_case_only_rename_and_folded_df_swap_with_ignorecase_files() {
    let mut scratch = Scratch::new();
    scratch.git(&["config", "core.ignorecase", "true"]);

    // Create initial revision on branch Foo and export it.
    let tree = store(&scratch.fixture.repo, &Tree::empty()).unwrap();
    let tip = store(
        &scratch.fixture.repo,
        &Change {
            id: ChangeId([11; 16]),
            parents: vec![],
            predecessors: vec![],
            tree,
            description: b"initial Foo\n".to_vec(),
            time: 1_700_000_000_000,
        },
    )
    .unwrap();
    let save_only_branch = |scratch: &mut Scratch, tag: u8, branch: &[u8]| {
        let wc = store(
            &scratch.fixture.repo,
            &Change {
                id: ChangeId([tag; 16]),
                parents: vec![tip.clone()],
                predecessors: vec![],
                tree: store(&scratch.fixture.repo, &Tree::empty()).unwrap(),
                description: b"working copy\n".to_vec(),
                time: 1_700_000_000_000,
            },
        )
        .unwrap();
        let view = View::new(wc.clone(), vec![(branch.to_vec(), tip.clone())]).unwrap();
        record(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
            op_type::SAVE,
            &view,
            &[tip.clone(), wc],
            None,
        )
        .unwrap();
    };

    scratch.git(&["symbolic-ref", "HEAD", "refs/heads/Foo"]);
    save_only_branch(&mut scratch, 21, b"Foo");
    scratch.export().unwrap();
    assert_eq!(
        String::from_utf8(scratch.git(&["symbolic-ref", "HEAD"]))
            .unwrap()
            .trim(),
        "refs/heads/Foo"
    );

    // Rename Foo -> foo and export: old ref deleted, new ref created, HEAD stays attached to foo.
    save_only_branch(&mut scratch, 22, b"foo");
    scratch.export().unwrap();
    assert_eq!(
        String::from_utf8(scratch.git(&["symbolic-ref", "HEAD"]))
            .unwrap()
            .trim(),
        "refs/heads/foo"
    );
    let refs_after_rename =
        String::from_utf8(scratch.git(&["for-each-ref", "--format=%(refname)", "refs/heads"]))
            .unwrap();
    assert_eq!(refs_after_rename.trim(), "refs/heads/foo");

    // Case-mismatched D/F swap: foo -> Foo/bar.
    save_only_branch(&mut scratch, 23, b"Foo/bar");
    scratch.export().unwrap();
    let refs_after_file_to_dir =
        String::from_utf8(scratch.git(&["for-each-ref", "--format=%(refname)", "refs/heads"]))
            .unwrap();
    assert_eq!(refs_after_file_to_dir.trim(), "refs/heads/Foo/bar");

    // Reverse case-mismatched D/F swap: Foo/bar -> foo.
    save_only_branch(&mut scratch, 24, b"foo");
    scratch.export().unwrap();
    let refs_after_dir_to_file =
        String::from_utf8(scratch.git(&["for-each-ref", "--format=%(refname)", "refs/heads"]))
            .unwrap();
    assert_eq!(refs_after_dir_to_file.trim(), "refs/heads/foo");
}

#[test]
fn recovery_does_not_flag_unborn_head_after_prerequisite_delete_as_interference() {
    let git1 = GitId::new(ObjectFormat::Sha1, &[1; 20]).unwrap();
    let planned = GitSyncRecord::new(
        ObjectFormat::Sha1,
        HeadState::Attached(b"refs/heads/foo".to_vec()),
        vec![(b"refs/heads/foo".to_vec(), git1.clone())],
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let mut marker =
        empty_marker(ObjectId::of(pqvcs_kernel::hash::HashAlgorithm::Sha384, &planned).unwrap());
    marker.before_head = Some(HeadState::Attached(b"refs/heads/Foo".to_vec()));
    marker.before_refs = Some(BTreeMap::from([
        (b"refs/heads/Foo".to_vec(), Some(git1.clone())),
        (b"refs/heads/foo".to_vec(), None),
    ]));

    // Simulate state right after prerequisite deletion of refs/heads/Foo and before creation of refs/heads/foo.
    let current = GitState {
        head: HeadState::Unborn(b"refs/heads/Foo".to_vec()),
        head_commit: None,
        refs: BTreeMap::new(),
        raw_tag_oids: BTreeMap::new(),
        skipped_non_commit_tags: Vec::new(),
    };
    let interference = detect_interference(&current, None, &marker, &planned);
    assert!(interference.refs.is_empty(), "{:?}", interference.refs);
    assert!(
        !interference.head,
        "HEAD pointing to deleted branch Foo between split transactions must not be flagged as interference"
    );
}

#[test]
fn export_exact_case_df_swaps_succeed_for_both_ignorecase_modes() {
    for ignorecase in [false, true] {
        let mut scratch = Scratch::new();
        scratch.git(&[
            "config",
            "core.ignorecase",
            if ignorecase { "true" } else { "false" },
        ]);

        let tree = store(&scratch.fixture.repo, &Tree::empty()).unwrap();
        let tip = store(
            &scratch.fixture.repo,
            &Change {
                id: ChangeId([31; 16]),
                parents: vec![],
                predecessors: vec![],
                tree,
                description: b"initial exact-case df\n".to_vec(),
                time: 1_700_000_000_000,
            },
        )
        .unwrap();
        let save_only_branch = |scratch: &mut Scratch, tag: u8, branch: &[u8]| {
            let wc = store(
                &scratch.fixture.repo,
                &Change {
                    id: ChangeId([tag; 16]),
                    parents: vec![tip.clone()],
                    predecessors: vec![],
                    tree: store(&scratch.fixture.repo, &Tree::empty()).unwrap(),
                    description: b"working copy\n".to_vec(),
                    time: 1_700_000_000_000,
                },
            )
            .unwrap();
            let view = View::new(wc.clone(), vec![(branch.to_vec(), tip.clone())]).unwrap();
            record(
                &scratch.fixture.repo,
                &mut scratch.fixture.idx,
                &scratch.fixture.device,
                op_type::SAVE,
                &view,
                &[tip.clone(), wc],
                None,
            )
            .unwrap();
        };

        scratch.git(&["symbolic-ref", "HEAD", "refs/heads/foo/bar"]);
        save_only_branch(&mut scratch, 32, b"foo/bar");
        scratch.export().unwrap();
        let refs_initial =
            String::from_utf8(scratch.git(&["for-each-ref", "--format=%(refname)", "refs/heads"]))
                .unwrap();
        assert_eq!(refs_initial.trim(), "refs/heads/foo/bar");

        // Exact-case D/F swap: foo/bar -> foo.
        save_only_branch(&mut scratch, 33, b"foo");
        scratch.export().unwrap();
        let refs_parent =
            String::from_utf8(scratch.git(&["for-each-ref", "--format=%(refname)", "refs/heads"]))
                .unwrap();
        assert_eq!(
            refs_parent.trim(),
            "refs/heads/foo",
            "ignorecase={ignorecase}"
        );
        assert!(
            scratch.git_dir().join("logs/refs/heads/foo").is_file(),
            "reflog file for refs/heads/foo must exist (ignorecase={ignorecase})"
        );

        // Reverse exact-case D/F swap: foo -> foo/bar.
        save_only_branch(&mut scratch, 34, b"foo/bar");
        scratch.export().unwrap();
        let refs_child =
            String::from_utf8(scratch.git(&["for-each-ref", "--format=%(refname)", "refs/heads"]))
                .unwrap();
        assert_eq!(
            refs_child.trim(),
            "refs/heads/foo/bar",
            "ignorecase={ignorecase}"
        );
    }
}

#[test]
fn resume_export_completes_interrupted_exact_case_df_swap() {
    let mut scratch = Scratch::new();
    scratch.git(&["config", "core.ignorecase", "false"]);

    let tree = store(&scratch.fixture.repo, &Tree::empty()).unwrap();
    let tip = store(
        &scratch.fixture.repo,
        &Change {
            id: ChangeId([41; 16]),
            parents: vec![],
            predecessors: vec![],
            tree,
            description: b"initial resume df\n".to_vec(),
            time: 1_700_000_000_000,
        },
    )
    .unwrap();
    let save_only_branch = |scratch: &mut Scratch, tag: u8, branch: &[u8]| {
        let wc = store(
            &scratch.fixture.repo,
            &Change {
                id: ChangeId([tag; 16]),
                parents: vec![tip.clone()],
                predecessors: vec![],
                tree: store(&scratch.fixture.repo, &Tree::empty()).unwrap(),
                description: b"working copy\n".to_vec(),
                time: 1_700_000_000_000,
            },
        )
        .unwrap();
        let view = View::new(wc.clone(), vec![(branch.to_vec(), tip.clone())]).unwrap();
        record(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
            op_type::SAVE,
            &view,
            &[tip.clone(), wc],
            None,
        )
        .unwrap();
    };

    scratch.git(&["symbolic-ref", "HEAD", "refs/heads/foo/bar"]);
    save_only_branch(&mut scratch, 42, b"foo/bar");
    scratch.export().unwrap();

    // Save replacement branch `foo` and interrupt export right after writing the pending marker.
    save_only_branch(&mut scratch, 43, b"foo");
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    let pending_path = scratch.fixture.repo.root().join(".ord/git/export-pending");
    assert!(
        pending_path.is_file(),
        "export-pending marker must exist after interrupted export"
    );

    // Resuming the interrupted export must complete the D/F swap and remove export-pending.
    scratch.resume().unwrap();
    assert!(
        !pending_path.exists(),
        "export-pending marker must be removed after resume_export"
    );
    let refs_after_resume =
        String::from_utf8(scratch.git(&["for-each-ref", "--format=%(refname)", "refs/heads"]))
            .unwrap();
    assert_eq!(refs_after_resume.trim(), "refs/heads/foo");
}
