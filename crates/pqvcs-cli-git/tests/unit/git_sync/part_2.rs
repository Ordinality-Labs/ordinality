use super::*;

#[test]
fn recovery_uses_observed_values_for_refs_outside_the_transaction() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    scratch.git(&["branch", "topic"]);
    pqvcs_cli_git::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();

    let root = scratch.fixture.repo.root().to_path_buf();
    let moved = Arc::new(Mutex::new(String::new()));
    let seen = moved.clone();
    fault::set(move |point| match point {
        fault::Point::IndexDone => {
            if seen.lock().unwrap().is_empty() {
                let commit = commit_on_ref_in(
                    &root,
                    "refs/heads/topic",
                    "topic interference outside the transaction",
                );
                *seen.lock().unwrap() = commit;
            }
            false
        }
        fault::Point::OperationRecorded => true,
        _ => false,
    });
    assert!(scratch.export().is_err());
    fault::clear();
    let raced = moved.lock().unwrap().clone();
    assert!(!raced.is_empty(), "the interference commit was injected");

    scratch.resume().unwrap();
    let (idx, _) = OpIndex::open(&scratch.fixture.repo).unwrap();
    scratch.fixture.idx = idx;
    scratch.export().unwrap();

    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/heads/topic"]))
            .unwrap()
            .trim(),
        raced,
        "a Git-only move outside the transaction must be imported, not treated as drift"
    );
    let parked = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/ord/parked/topic/1"],
    );
    assert!(
        !parked.status.success(),
        "the untouched Repository branch must not park the Git-only move: {parked:?}"
    );
}

#[test]
fn repeated_ref_moves_retry_three_imports_then_report_git_busy() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let exports_before = scratch.export_operations();
    let sync_before = scratch.fixture.idx.git_syncs().last().cloned();
    scratch.save_empty(2);
    let raced = install_race_commits(&scratch, usize::MAX);

    let error = scratch.export().unwrap_err();
    fault::clear();

    assert!(matches!(error, CliError::GitBusy), "{error:?}");
    let raced = raced.lock().unwrap().clone();
    assert_eq!(
        raced.len(),
        4,
        "the first failure plus three re-imported replans are attempted"
    );
    assert_eq!(scratch.main().as_deref(), raced.last().map(String::as_str));
    assert_eq!(
        scratch.export_operations(),
        exports_before,
        "no export Operation is recorded for the failed transaction"
    );
    assert_eq!(
        scratch.fixture.idx.git_syncs().last(),
        sync_before.as_ref(),
        "retry exhaustion must keep the original Sync_Point ID"
    );
    let view_id = scratch.fixture.idx.current_view().unwrap();
    let view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
    assert!(
        view.branches()
            .iter()
            .any(|(name, _)| name == b"parked:main:3"),
        "the last successful re-import still parks the Git-side commit"
    );
}

#[test]
fn recovery_keeps_a_git_reset_made_after_the_export_was_recorded() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let before = scratch.main().unwrap();
    scratch.save_empty(2);
    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();
    scratch.export().unwrap();
    fs::remove_file(&lock).unwrap();
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert!(
        marker.exported.is_some(),
        "index work is pending after the export"
    );
    assert_ne!(scratch.main().as_ref(), Some(&before));
    assert_eq!(scratch.export_operations(), 2);

    scratch.git(&["reset", "-q", "--hard", &before]);
    scratch.resume().unwrap();
    assert_eq!(scratch.main().as_ref(), Some(&before));
    assert_eq!(scratch.export_operations(), 2);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn restaging_after_a_pending_reset_is_rescued_before_the_retry() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let lock = scratch.git_dir().join("index.lock");
    let hook_lock = lock.clone();
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured) {
            fs::write(&hook_lock, b"").unwrap();
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();
    fs::remove_file(&lock).unwrap();
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    let pending = marker.index.unwrap();
    assert_eq!(pending.stage, PendingStage::Reset);
    assert!(pending.staged.is_some());
    let rescues = rescue_operations(&scratch).len();

    fs::write(scratch.fixture.repo.root().join("staged.txt"), b"staged\n").unwrap();
    scratch.git(&["add", "staged.txt"]);
    scratch.resume().unwrap();

    let rescued = rescue_operations(&scratch);
    assert_eq!(rescued.len(), rescues + 1, "the new staging is rescued");
    let change: Change = load(&scratch.fixture.repo, rescued.last().unwrap()).unwrap();
    let tree: Tree = load(&scratch.fixture.repo, &change.tree).unwrap();
    assert!(tree.get(b"staged.txt").is_some());
    assert_eq!(scratch.git(&["ls-files"]), b"");
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_waits_for_a_merge_started_after_an_interrupted_export() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let before = scratch.main().unwrap();
    scratch.save_empty(2);
    fault::set(|point| matches!(point, fault::Point::MarkerWritten));
    let interrupted = scratch.export();
    fault::clear();
    assert!(interrupted.is_err());
    let merge_head = scratch.git_dir().join("MERGE_HEAD");
    fs::write(&merge_head, format!("{before}\n")).unwrap();

    scratch.resume().unwrap();
    assert_eq!(scratch.main().as_ref(), Some(&before));
    assert!(marker_path(&scratch.fixture.repo).exists());
    scratch.export().unwrap();
    assert_eq!(
        scratch.main().as_ref(),
        Some(&before),
        "a fresh export also leaves the merging branch alone"
    );

    fs::remove_file(&merge_head).unwrap();
    scratch.resume().unwrap();
    scratch.export().unwrap();
    assert_ne!(scratch.main().as_ref(), Some(&before));
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn pending_empty_reset_leaves_another_unborn_branch_alone() {
    let mut scratch = Scratch::new();
    let save = scratch.save_file(1, b"notes.txt", b"notes\n");
    scratch.export().unwrap();
    undo(&mut scratch.fixture, &save);
    let lock = scratch.git_dir().join("index.lock");
    let hook_lock = lock.clone();
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured) {
            fs::write(&hook_lock, b"").unwrap();
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();
    fs::remove_file(&lock).unwrap();
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(marker.index.unwrap().target, Some(ResetTarget::Empty));

    scratch.git(&["symbolic-ref", "HEAD", "refs/heads/other"]);
    scratch.resume().unwrap();
    assert_eq!(scratch.git(&["ls-files"]), b"notes.txt\n");
}

#[test]
fn index_reset_skipped_during_a_bisect_is_retried_afterwards() {
    let mut scratch = Scratch::new();
    scratch.save_file(1, b"a.txt", b"one\n");
    scratch.export().unwrap();
    scratch.save_file(2, b"a.txt", b"two\n");
    fault::set(|point| matches!(point, fault::Point::RefsWritten));
    let interrupted = scratch.export();
    fault::clear();
    assert!(interrupted.is_err());
    let bisect = scratch.git_dir().join("BISECT_LOG");
    fs::write(&bisect, b"").unwrap();

    scratch.resume().unwrap();
    scratch.export().unwrap();
    let head_tree = scratch.git(&["rev-parse", "HEAD^{tree}"]);
    assert_ne!(
        scratch.git(&["write-tree"]),
        head_tree,
        "the index waits for the bisect"
    );

    fs::remove_file(&bisect).unwrap();
    scratch.resume().unwrap();
    assert_eq!(scratch.git(&["write-tree"]), head_tree);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

fn save_two_dir_tree(scratch: &mut Scratch, tag: u8, a_data: &[u8], b_data: &[u8]) -> ObjectId {
    let repo = &scratch.fixture.repo;
    let a_blob = store_file(
        repo.store(),
        repo.config().hash,
        a_data,
        &ChunkerParams::default(),
    )
    .unwrap();
    let b_blob = store_file(
        repo.store(),
        repo.config().hash,
        b_data,
        &ChunkerParams::default(),
    )
    .unwrap();
    let dir1 = store(
        repo,
        &Tree::new(vec![TreeEntry {
            name: b"a.txt".to_vec(),
            kind: EntryKind::File,
            target: a_blob,
        }])
        .unwrap(),
    )
    .unwrap();
    let dir2 = store(
        repo,
        &Tree::new(vec![TreeEntry {
            name: b"b.txt".to_vec(),
            kind: EntryKind::File,
            target: b_blob,
        }])
        .unwrap(),
    )
    .unwrap();
    let root = Tree::new(vec![
        TreeEntry {
            name: b"dir1".to_vec(),
            kind: EntryKind::Directory,
            target: dir1,
        },
        TreeEntry {
            name: b"dir2".to_vec(),
            kind: EntryKind::Directory,
            target: dir2,
        },
    ])
    .unwrap();
    scratch.save_tree(tag, &root)
}

#[test]
fn recorded_pending_reset_survives_resume_and_export_during_bisect() {
    let mut scratch = Scratch::new();
    save_two_dir_tree(&mut scratch, 1, b"a1\n", b"b1\n");
    scratch.export().unwrap();

    let root = scratch.fixture.repo.root().to_path_buf();
    let sparse = real_git(&root, &["sparse-checkout", "set", "dir1"]);
    if !sparse.status.success() {
        return;
    }
    let before_marks = String::from_utf8(scratch.git(&["ls-files", "-t"])).unwrap();
    assert!(
        before_marks.contains("S dir2/b.txt"),
        "expected sparse skip-worktree mark before export: {before_marks}"
    );

    save_two_dir_tree(&mut scratch, 2, b"a2\n", b"b1\n");
    fs::write(root.join("staged.txt"), b"staged\n").unwrap();
    scratch.git(&["add", "staged.txt"]);

    let lock = scratch.git_dir().join("index.lock");
    let hook_lock = lock.clone();
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured) {
            fs::write(&hook_lock, b"").unwrap();
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();
    fs::remove_file(&lock).unwrap();

    let marker_before = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    let pending_before = marker_before
        .index
        .as_ref()
        .expect("recorded pending reset marker");
    assert!(marker_before.exported.is_some());
    assert_eq!(pending_before.stage, PendingStage::Reset);
    assert!(
        pending_before.sparse.iter().any(|p| p == b"dir2/b.txt"),
        "captured sparse paths missing: {:?}",
        pending_before.sparse
    );
    assert!(pending_before.staged.is_some());
    assert!(marker_before.rescue.is_some());
    let exports_before = scratch.export_operations();
    let rescues_before = rescue_operations(&scratch).len();
    assert_eq!(rescues_before, 1);

    let bisect = scratch.git_dir().join("BISECT_LOG");
    fs::write(&bisect, b"").unwrap();

    scratch.resume().unwrap();
    scratch.export().unwrap();

    let marker_after = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(marker_after.index, marker_before.index);
    assert_eq!(marker_after.rescue, marker_before.rescue);
    assert_eq!(marker_after.exported, marker_before.exported);
    assert_eq!(
        scratch.export_operations(),
        exports_before,
        "deferred export during bisect must not append a GIT_EXPORT operation"
    );
    assert_eq!(
        rescue_operations(&scratch).len(),
        rescues_before,
        "deferred export during bisect must not duplicate RESCUE"
    );

    fs::remove_file(&bisect).unwrap();
    scratch.resume().unwrap();

    let head_tree = scratch.git(&["rev-parse", "HEAD^{tree}"]);
    assert_eq!(scratch.git(&["write-tree"]), head_tree);
    let after_marks = String::from_utf8(scratch.git(&["ls-files", "-t"])).unwrap();
    assert!(
        after_marks.contains("S dir2/b.txt"),
        "captured sparse skip-worktree mark must survive after bisect ends: {after_marks}"
    );
    assert_eq!(
        rescue_operations(&scratch).len(),
        rescues_before,
        "resuming after bisect must not duplicate RESCUE"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn unrecorded_refs_written_marker_survives_resume_and_export_during_merge() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let before = scratch.main().unwrap();
    scratch.save_empty(2);
    fault::set(|point| matches!(point, fault::Point::RefsWritten));
    let interrupted = scratch.export();
    fault::clear();
    assert!(interrupted.is_err());

    let marker_before = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert!(marker_before.exported.is_none());
    assert!(marker_before.before_head.is_some());
    assert!(marker_before.before_refs.is_some());
    assert!(marker_before.operation_cursor.is_some());
    let exports_before = scratch.export_operations();

    let merge_head = scratch.git_dir().join("MERGE_HEAD");
    fs::write(&merge_head, format!("{before}\n")).unwrap();

    scratch.resume().unwrap();
    scratch.export().unwrap();

    let marker_after = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(marker_after.sync, marker_before.sync);
    assert_eq!(marker_after.before_head, marker_before.before_head);
    assert_eq!(marker_after.before_refs, marker_before.before_refs);
    assert_eq!(
        marker_after.operation_cursor,
        marker_before.operation_cursor
    );
    assert!(marker_after.exported.is_none());
    assert_eq!(
        scratch.export_operations(),
        exports_before,
        "deferred export during merge must not append a GIT_EXPORT operation"
    );

    fs::remove_file(&merge_head).unwrap();
    scratch.resume().unwrap();
    assert!(!marker_path(&scratch.fixture.repo).exists());
    assert_eq!(scratch.export_operations(), exports_before + 1);
}

#[test]
fn superseding_lock_deferred_marker_carries_forward_index_and_rescue() {
    let mut scratch = Scratch::new();
    save_two_dir_tree(&mut scratch, 1, b"a1\n", b"b1\n");
    scratch.export().unwrap();

    let root = scratch.fixture.repo.root().to_path_buf();
    let sparse = real_git(&root, &["sparse-checkout", "set", "dir1"]);
    if !sparse.status.success() {
        return;
    }

    save_two_dir_tree(&mut scratch, 2, b"a2\n", b"b1\n");
    fs::write(root.join("staged.txt"), b"staged\n").unwrap();
    scratch.git(&["add", "staged.txt"]);

    let lock = scratch.git_dir().join("index.lock");
    let hook_lock = lock.clone();
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured) {
            fs::write(&hook_lock, b"").unwrap();
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();
    fs::remove_file(&lock).unwrap();

    let marker_before = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    let pending_before = marker_before.index.as_ref().expect("pending reset marker");
    assert_eq!(pending_before.stage, PendingStage::Reset);
    assert!(pending_before.sparse.iter().any(|p| p == b"dir2/b.txt"));
    assert!(marker_before.rescue.is_some());
    let rescues_before = rescue_operations(&scratch).len();

    // Supersede the lock-deferred marker with a new export without calling resume first.
    save_two_dir_tree(&mut scratch, 3, b"a3\n", b"b1\n");
    scratch.export().unwrap();

    let head_tree = scratch.git(&["rev-parse", "HEAD^{tree}"]);
    assert_eq!(scratch.git(&["write-tree"]), head_tree);
    let after_marks = String::from_utf8(scratch.git(&["ls-files", "-t"])).unwrap();
    assert!(
        after_marks.contains("S dir2/b.txt"),
        "carried-forward sparse skip-worktree mark must survive superseding export: {after_marks}"
    );
    assert_eq!(
        rescue_operations(&scratch).len(),
        rescues_before,
        "carried-forward rescue must prevent duplicate RESCUE"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn restaging_during_a_deferred_reset_is_rescued_again() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let root = scratch.fixture.repo.root().to_path_buf();
    fs::write(root.join("first.txt"), b"first\n").unwrap();
    scratch.git(&["add", "first.txt"]);
    let bisect = scratch.git_dir().join("BISECT_LOG");
    let hook_bisect = bisect.clone();
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured) {
            fs::write(&hook_bisect, b"").unwrap();
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();
    assert!(marker_path(&scratch.fixture.repo).exists());
    fs::remove_file(&bisect).unwrap();

    fs::write(root.join("second.txt"), b"second\n").unwrap();
    scratch.git(&["add", "second.txt"]);
    scratch.resume().unwrap();

    let rescued = rescue_operations(&scratch);
    let change: Change = load(&scratch.fixture.repo, rescued.last().unwrap()).unwrap();
    let tree: Tree = load(&scratch.fixture.repo, &change.tree).unwrap();
    assert!(
        tree.get(b"second.txt").is_some(),
        "the new staging is rescued"
    );
    assert_eq!(scratch.git(&["ls-files"]), b"");
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_after_refs_written_replays_the_pending_head_move() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.git(&["symbolic-ref", "HEAD", "refs/heads/other"]);
    interrupt_export_at(&mut scratch, fault::Point::RefsWritten);
    let expected = planned_main_commit(&scratch);
    let expected_hex = format!("{}\n", hex::encode(expected.bytes()));
    assert_eq!(
        scratch.git(&["rev-parse", "refs/heads/main"]),
        expected_hex.as_bytes(),
        "the ref transaction committed before the crash"
    );
    assert_eq!(
        scratch.git(&["symbolic-ref", "HEAD"]),
        b"refs/heads/other\n"
    );

    scratch.resume().unwrap();

    assert_main_head_at(&scratch, &expected);
    assert_eq!(scratch.export_operations(), 1);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_after_head_written_can_replay_a_head_reset_to_its_observed_state() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.git(&["symbolic-ref", "HEAD", "refs/heads/other"]);
    interrupt_export_at(&mut scratch, fault::Point::HeadWritten);
    let expected = planned_main_commit(&scratch);
    assert_main_head_at(&scratch, &expected);

    scratch.git(&["symbolic-ref", "HEAD", "refs/heads/other"]);
    scratch.resume().unwrap();

    assert_main_head_at(&scratch, &expected);
    assert_eq!(scratch.export_operations(), 1);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_rescues_an_index_restaged_after_the_rescue_was_recorded() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    let path = scratch.fixture.repo.root().join("staged.txt");
    fs::write(&path, b"first").unwrap();
    scratch.git(&["add", "staged.txt"]);
    interrupt_export_at(&mut scratch, fault::Point::RescueRecorded);
    let first = rescue_operations(&scratch);
    assert_eq!(first.len(), 1);
    assert_eq!(rescued_file(&scratch, &first[0], b"staged.txt"), b"first");

    fs::write(&path, b"second").unwrap();
    scratch.git(&["add", "staged.txt"]);
    scratch.resume().unwrap();

    let rescues = rescue_operations(&scratch);
    assert_eq!(rescues.len(), 2, "the restaged tree needs its own rescue");
    assert_eq!(rescues[0], first[0]);
    assert_eq!(
        rescued_file(&scratch, &rescues[1], b"staged.txt"),
        b"second"
    );
    assert_eq!(scratch.git(&["ls-files"]), b"", "index reset to HEAD");
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_reuses_the_rescue_when_the_index_is_unchanged() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    fs::write(scratch.fixture.repo.root().join("staged.txt"), b"first").unwrap();
    scratch.git(&["add", "staged.txt"]);
    interrupt_export_at(&mut scratch, fault::Point::RescueRecorded);
    let first = rescue_operations(&scratch);
    scratch.resume().unwrap();
    assert_eq!(rescue_operations(&scratch), first);
    assert_eq!(scratch.git(&["ls-files"]), b"");
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn first_export_recovery_finishes_an_untouched_transaction() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(marker.from, None);
    assert_eq!(
        marker.before_head,
        Some(HeadState::Unborn(b"refs/heads/main".to_vec()))
    );
    assert_eq!(
        marker.before_refs,
        Some(BTreeMap::from([(b"refs/heads/main".to_vec(), None)]))
    );

    scratch.resume().unwrap();
    assert_eq!(scratch.git(&["symbolic-ref", "HEAD"]), b"refs/heads/main\n");
    scratch.git(&["rev-parse", "--verify", "refs/heads/main"]);
    assert_eq!(scratch.export_operations(), 1);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn a_corrupt_marker_stops_resume_before_refs_are_touched() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let before = scratch.main().unwrap();
    scratch.save_empty(2);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    let path = marker_path(&scratch.fixture.repo);
    let mut marker = fs::read_to_string(&path).unwrap();
    marker.push_str("broken\n");
    fs::write(&path, marker).unwrap();

    let result = scratch.resume();

    assert!(
        matches!(
            result,
            Err(CliError::GitData("malformed export marker line"))
        ),
        "corrupt marker did not fail resume: {result:?}"
    );
    assert_eq!(scratch.main().as_deref(), Some(before.as_str()));
    assert!(path.exists());
}

#[test]
fn legacy_first_export_recovery_replays_refs_without_a_previous_sync() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    make_marker_legacy(&scratch);
    let expected = planned_main_commit(&scratch);

    scratch.resume().unwrap();

    assert_main_head_at(&scratch, &expected);
    assert_eq!(scratch.export_operations(), 1);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn legacy_recovery_replays_a_ref_still_at_the_previous_sync_point() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let before = scratch.main().unwrap();
    scratch.save_empty(2);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    make_marker_legacy(&scratch);
    let expected = planned_main_commit(&scratch);

    scratch.resume().unwrap();

    assert_ne!(scratch.main().as_deref(), Some(before.as_str()));
    assert_main_head_at(&scratch, &expected);
    assert_eq!(scratch.export_operations(), 2);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn legacy_recovery_keeps_a_ref_git_moved() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    make_marker_legacy(&scratch);
    scratch.git(&["commit", "-q", "--allow-empty", "-m", "made in Git"]);
    let moved = scratch.main().unwrap();

    scratch.resume().unwrap();

    assert_eq!(
        scratch.main().as_deref(),
        Some(moved.as_str()),
        "a legacy recovery must not overwrite a ref moved in Git"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn first_export_recovery_keeps_a_branch_git_created() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    scratch.git(&["commit", "-q", "--allow-empty", "-m", "made in Git"]);
    let git_main = scratch.git(&["rev-parse", "refs/heads/main"]);

    scratch.resume().unwrap();
    assert_eq!(scratch.git(&["rev-parse", "refs/heads/main"]), git_main);
    assert_eq!(scratch.export_operations(), 1);
    let view_id = scratch.fixture.idx.current_view().unwrap();
    let view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
    assert!(
        view.branches()
            .iter()
            .any(|(name, _)| name == b"parked:main:1"),
        "the Git-side branch is imported as a parked branch"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn legacy_first_export_recovery_imports_a_branch_git_created() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    make_marker_legacy(&scratch);
    scratch.git(&["commit", "-q", "--allow-empty", "-m", "made in Git"]);
    scratch.git(&["branch", "topic"]);
    scratch.git(&["update-ref", "-d", "refs/heads/main"]);
    let git_topic = scratch.git(&["rev-parse", "refs/heads/topic"]);

    scratch.resume().unwrap();

    assert_eq!(scratch.git(&["rev-parse", "refs/heads/topic"]), git_topic);
    let view_id = scratch.fixture.idx.current_view().unwrap();
    let view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
    assert!(
        view.branches().iter().any(|(name, _)| name == b"topic"),
        "a legacy recovery must import a Git-side branch outside the export transaction"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_leaves_head_off_a_branch_git_created() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.git(&["symbolic-ref", "HEAD", "refs/heads/other"]);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(
        marker.before_head,
        Some(HeadState::Unborn(b"refs/heads/other".to_vec()))
    );
    scratch.git(&["commit", "-q", "--allow-empty", "-m", "made in Git"]);
    let git_commit = scratch.git(&["rev-parse", "refs/heads/other"]);
    let git_commit = String::from_utf8(git_commit).unwrap();
    scratch.git(&["update-ref", "refs/heads/main", git_commit.trim()]);
    scratch.git(&["update-ref", "-d", "refs/heads/other"]);

    scratch.resume().unwrap();
    assert_eq!(
        scratch.git(&["symbolic-ref", "HEAD"]),
        b"refs/heads/other\n"
    );
    assert_eq!(
        scratch.git(&["rev-parse", "refs/heads/main"]),
        git_commit.as_bytes()
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn first_export_recovery_keeps_a_head_git_moved() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    scratch.git(&["symbolic-ref", "HEAD", "refs/heads/topic"]);

    scratch.resume().unwrap();
    assert_eq!(
        scratch.git(&["symbolic-ref", "HEAD"]),
        b"refs/heads/topic\n"
    );
    scratch.git(&["rev-parse", "--verify", "refs/heads/main"]);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn index_reset_retries_when_lock_releases_within_backoff() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);

    let lock = scratch.git_dir().join("index.lock");
    let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hook_fired = std::sync::Arc::clone(&fired);
    let hook_lock = lock.clone();
    let release_lock = lock.clone();
    let mut waits = 0usize;
    let _wait_guard = IndexRetryWaitGuard::new(move |_| {
        waits += 1;
        if waits == 2 {
            let _ = fs::remove_file(&release_lock);
        }
    });
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured)
            && !hook_fired.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            fs::write(&hook_lock, b"").unwrap();
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();
    assert!(!marker_path(&scratch.fixture.repo).exists());
    assert_eq!(scratch.git(&["diff", "--cached", "--name-only"]), b"");
}

#[test]
fn staging_completed_after_capture_is_rescued_before_reset() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let rescues_before = rescue_operations(&scratch).len();

    let root = scratch.fixture.repo.root().to_path_buf();
    let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hook_fired = std::sync::Arc::clone(&fired);
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured)
            && !hook_fired.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            fs::write(root.join("late-staged.txt"), b"staged after capture\n").unwrap();
            let out = real_git(&root, &["add", "late-staged.txt"]);
            assert!(out.status.success(), "git add: {out:?}");
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();

    let rescued = rescue_operations(&scratch);
    assert_eq!(
        rescued.len(),
        rescues_before + 1,
        "staging completed between capture and reset must be rescued"
    );
    let change: Change = load(&scratch.fixture.repo, rescued.last().unwrap()).unwrap();
    let tree: Tree = load(&scratch.fixture.repo, &change.tree).unwrap();
    assert!(tree.get(b"late-staged.txt").is_some());
    assert_eq!(scratch.git(&["ls-files"]), b"");
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn constant_restaging_exhausts_export_retries_and_is_rescued_on_resume() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let root = scratch.fixture.repo.root().to_path_buf();
    let hook_root = root.clone();
    let generation = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hook_generation = std::sync::Arc::clone(&generation);
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured) {
            let next = hook_generation.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            restage_changing_file(&hook_root, next);
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();

    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    let pending = marker
        .index
        .expect("constant restaging leaves a pending reset");
    assert_eq!(pending.stage, PendingStage::Reset);
    assert!(pending.staged.is_some());
    assert!(marker.exported.is_some());
    let final_generation = generation.load(std::sync::atomic::Ordering::SeqCst);
    assert!(final_generation > 5, "the retry loop was not exercised");

    scratch.resume().unwrap();

    let rescued = rescue_operations(&scratch);
    assert_eq!(
        rescued_file(&scratch, rescued.last().unwrap(), b"changing.txt"),
        format!("generation {final_generation}\n").into_bytes(),
        "resume must rescue the latest staged tree before resetting"
    );
    assert_eq!(scratch.git(&["ls-files"]), b"");
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn constant_restaging_exhausts_resume_retries_and_is_rescued_later() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let lock = scratch.git_dir().join("index.lock");
    let hook_lock = lock.clone();
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured) {
            fs::write(&hook_lock, b"").unwrap();
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();
    fs::remove_file(&lock).unwrap();
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(marker.index.unwrap().stage, PendingStage::Reset);

    let root = scratch.fixture.repo.root().to_path_buf();
    let hook_root = root.clone();
    let generation = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hook_generation = std::sync::Arc::clone(&generation);
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured) {
            let next = hook_generation.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            restage_changing_file(&hook_root, next);
        }
        false
    });
    scratch.resume().unwrap();
    fault::clear();

    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    let pending = marker
        .index
        .expect("constant restaging leaves the reset pending");
    assert_eq!(pending.stage, PendingStage::Reset);
    assert!(pending.staged.is_some());
    let final_generation = generation.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        final_generation > 5,
        "the resume retry loop was not exercised"
    );

    scratch.resume().unwrap();

    let rescued = rescue_operations(&scratch);
    assert_eq!(
        rescued_file(&scratch, rescued.last().unwrap(), b"changing.txt"),
        format!("generation {final_generation}\n").into_bytes(),
        "the later resume must rescue the latest staged tree before resetting"
    );
    assert_eq!(scratch.git(&["ls-files"]), b"");
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_rehydrates_pruned_commits_before_replaying_refs() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    let planned: GitSyncRecord = load(&scratch.fixture.repo, &marker.sync).unwrap();
    let expected_tip = planned
        .refs()
        .iter()
        .find(|(name, _)| name == b"refs/heads/main")
        .map(|(_, id)| id.clone())
        .expect("planned main target");

    scratch.git(&["gc", "--prune=now", "-q"]);
    let expected_hex = hex::encode(expected_tip.bytes());
    let check_missing = real_git(
        scratch.fixture.repo.root(),
        &["cat-file", "-e", &expected_hex],
    );
    assert!(
        !check_missing.status.success(),
        "git gc --prune=now should prune the unreferenced tip"
    );

    scratch.resume().unwrap();
    assert!(!marker_path(&scratch.fixture.repo).exists());
    assert_eq!(
        scratch.main().as_deref(),
        Some(expected_hex.as_str()),
        "recovery rehydrated the pruned commit and updated refs/heads/main"
    );
}

#[test]
fn index_retry_does_not_overwrite_newer_git_checkout() {
    let mut scratch = Scratch::new();
    scratch.save_file(1, b"main.txt", b"main v1\n");
    scratch.export().unwrap();

    scratch.git(&["checkout", "-q", "-b", "other"]);
    fs::write(scratch.fixture.repo.root().join("other.txt"), b"other\n").unwrap();
    scratch.git(&["add", "other.txt"]);
    scratch.git(&["commit", "-q", "-m", "other branch commit"]);
    scratch.git(&["checkout", "-q", "main"]);

    scratch.save_file(2, b"main.txt", b"main v2\n");
    let root = scratch.fixture.repo.root().to_path_buf();
    let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hook_fired = std::sync::Arc::clone(&fired);
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured)
            && !hook_fired.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            let out = real_git(&root, &["checkout", "-q", "other"]);
            assert!(out.status.success(), "git checkout: {out:?}");
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();

    assert_eq!(
        scratch.git(&["symbolic-ref", "HEAD"]),
        b"refs/heads/other\n"
    );
    assert_eq!(
        scratch.git(&["diff", "--cached", "--name-only"]),
        b"",
        "index retry must not stage the old export target onto the newly checked-out branch"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn drift_import_and_export_avoids_case_colliding_parked_ref_on_ignorecase_files_backend() {
    let mut scratch = Scratch::new();
    let git_str =
        |s: &Scratch, args: &[&str]| String::from_utf8(s.git(args)).unwrap().trim().to_owned();
    scratch.git(&["config", "core.ignorecase", "true"]);

    // Verify the test repo is using the case-insensitive `files` ref backend.
    let git = Git::find(scratch.fixture.repo.root()).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    assert!(matches!(cfg.ref_storage, config::RefStorage::Files) && cfg.ignorecase);

    // Initial ord save + export establishes `refs/heads/main`.
    scratch.save_file(1, b"a.txt", b"base\n");
    scratch.export().unwrap();

    // Pre-populate an existing parked ref with differing branch casing.
    let base_tree = git_str(&scratch, &["rev-parse", "main^{tree}"]);
    let old_parked_oid = git_str(
        &scratch,
        &["commit-tree", &base_tree, "-m", "older parked commit"],
    );
    scratch.git(&["update-ref", "refs/ord/parked/Main/1", &old_parked_oid]);

    // Drift `main` on both sides: an ord save and a divergent Git commit.
    scratch.save_file(2, b"a.txt", b"ord-side\n");
    scratch.git(&["commit", "--allow-empty", "-qm", "git-side drift"]);
    let git_drift_oid = scratch.main().unwrap();

    // Import parks the displaced commit under slot 2 rather than colliding with `Main/1`.
    pqvcs_cli_git::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();

    let view: View = load(
        &scratch.fixture.repo,
        scratch.fixture.idx.current_view().unwrap(),
    )
    .unwrap();
    let branches = view.branches();
    assert!(
        branches.iter().any(|(n, _)| n == b"parked:main:2"),
        "{branches:?}"
    );
    assert!(
        !branches.iter().any(|(n, _)| n == b"parked:main:1"),
        "{branches:?}"
    );

    // Export writes `refs/ord/parked/main/2` with zero case-collision warnings.
    let map = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let exported = export(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &map,
    )
    .unwrap();
    assert!(exported.warnings.is_empty(), "{:?}", exported.warnings);
    assert!(
        exported
            .updates
            .iter()
            .any(|u| u.name == b"refs/ord/parked/main/2"),
        "{:?}",
        exported.updates
    );

    // Confirm both refs resolve in Git to their distinct commits.
    let resolved_old = git_str(&scratch, &["rev-parse", "refs/ord/parked/Main/1"]);
    let resolved_new = git_str(&scratch, &["rev-parse", "refs/ord/parked/main/2"]);
    assert_eq!(resolved_old, old_parked_oid);
    assert_eq!(resolved_new, git_drift_oid);
    assert_ne!(resolved_new, resolved_old);
}
