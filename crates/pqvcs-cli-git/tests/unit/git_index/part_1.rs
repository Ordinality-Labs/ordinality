#[cfg(unix)]
use super::debug_entry;
use super::{
    bridge_marked, cached_index_tree, capture_staged_with, capture_with_write_tree_output,
    commit_file, empty_tree, find_git, fs, git_ok, head_id, head_tree, in_progress, init_scratch,
    is_index_temp_name, is_lock_contention, isolate_git_env, logging_git, ls_files_t, mark_with,
    output_text, parse_ls_files_t, reset_to_head, reset_with, retry_pending_reset, run_git,
    snapshot_index, sparse_paths, status_porcelain, test_config, write_tree, CaptureOutcome,
    CliError, EnvGuard, HashAlgorithm, MarkOutcome, ObjectFormat, OwnedIndexLock, Path,
    PendingReset, Profile, Repo, ResetOutcome, ResetPlan, ResetTarget, Scratch, TempIndex, FAST,
    INDEX_LOCK_OWNER_MAGIC,
};

#[test]
fn in_progress_reports_each_marker() {
    let scratch = Scratch::new("markers");
    let git_dir = scratch.work.join("gitdir");
    fs::create_dir_all(&git_dir).unwrap();
    assert_eq!(in_progress(&git_dir).unwrap(), None);

    for (name, is_dir, operation) in [
        ("rebase-merge", true, "rebase"),
        ("rebase-apply", true, "rebase"),
        ("MERGE_HEAD", false, "merge"),
        ("CHERRY_PICK_HEAD", false, "cherry-pick"),
        ("REVERT_HEAD", false, "revert"),
        ("BISECT_LOG", false, "bisect"),
        ("sequencer", true, "sequencer"),
    ] {
        let path = git_dir.join(name);
        if is_dir {
            fs::create_dir(&path).unwrap();
        } else {
            fs::write(&path, b"0123456789012345678901234567890123456789\n").unwrap();
        }
        assert_eq!(
            in_progress(&git_dir).unwrap(),
            Some(operation),
            "marker {name}"
        );
        if is_dir {
            fs::remove_dir(&path).unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
        assert_eq!(in_progress(&git_dir).unwrap(), None, "cleared {name}");
    }

    // A file where a directory is expected is not an operation.
    fs::write(git_dir.join("rebase-merge"), b"x").unwrap();
    assert_eq!(in_progress(&git_dir).unwrap(), None);
    fs::remove_file(git_dir.join("rebase-merge")).unwrap();

    // A rebase that stopped at a merge conflict leaves both rebase-merge/
    // and MERGE_HEAD; the operation is the rebase.
    fs::create_dir(git_dir.join("rebase-merge")).unwrap();
    fs::write(git_dir.join("MERGE_HEAD"), b"x").unwrap();
    assert_eq!(in_progress(&git_dir).unwrap(), Some("rebase"));
}

#[test]
fn capture_is_clean_when_staged_matches_head() {
    let Some(scratch) = init_scratch("capture-clean") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let tree = head_tree(&scratch);
    let outcome = capture_staged_with(&git, Some(&tree), None, &FAST).unwrap();
    assert!(matches!(outcome, CaptureOutcome::Clean(_)), "{outcome:?}");
}

#[test]
fn capture_is_clean_for_empty_index_on_unborn_head() {
    let Some(scratch) = init_scratch("capture-unborn-empty") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    assert_eq!(output_text(&git_ok(&scratch, &["ls-files"])), "");
    let outcome = capture_staged_with(&git, None, None, &FAST).unwrap();
    match outcome {
        CaptureOutcome::Clean(captured) => {
            assert_eq!(captured.staged, empty_tree(captured.staged.format()));
        }
        other => panic!("expected clean empty unborn index, got {other:?}"),
    }
}

#[test]
fn capture_rescues_staged_tree_differing_from_both() {
    let Some(scratch) = init_scratch("capture-rescue") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let tree = head_tree(&scratch);
    fs::write(scratch.work.join("a.txt"), "two\n").unwrap();
    git_ok(&scratch, &["add", "a.txt"]);
    let staged = write_tree(&scratch);
    assert_ne!(staged, tree);
    let outcome = capture_staged_with(&git, Some(&tree), None, &FAST).unwrap();
    match outcome {
        CaptureOutcome::Rescue(captured) => assert_eq!(captured.staged, staged),
        other => panic!("expected rescue, got {other:?}"),
    }
}

#[test]
fn capture_is_clean_when_staged_matches_working_copy() {
    let Some(scratch) = init_scratch("capture-wc") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let tree = head_tree(&scratch);
    fs::write(scratch.work.join("a.txt"), "two\n").unwrap();
    git_ok(&scratch, &["add", "a.txt"]);
    // The working copy's Clean_Conversion holds the same content as the
    // index: the staged work is already snapshotted, nothing to rescue.
    let staged = write_tree(&scratch);
    let outcome = capture_staged_with(&git, Some(&tree), Some(&staged), &FAST).unwrap();
    assert!(matches!(outcome, CaptureOutcome::Clean(_)), "{outcome:?}");
}

#[test]
fn malformed_write_tree_output_is_a_hard_git_data_error() {
    for (name, output) in [("nonhex", "zz"), ("short", &"a".repeat(20)), ("empty", "")] {
        let result = capture_with_write_tree_output(name, output);
        assert!(
            matches!(
                result,
                Err(CliError::GitData("malformed git write-tree output"))
            ),
            "{name}: {result:?}"
        );
    }
}

#[test]
fn write_tree_output_accepts_a_sha256_length_id() {
    let result = capture_with_write_tree_output("sha256", &"a".repeat(64)).unwrap();
    match result {
        CaptureOutcome::Rescue(captured) => {
            assert_eq!(captured.staged.format(), ObjectFormat::Sha256);
            assert_eq!(captured.staged.bytes(), &[0xaa; 32]);
        }
        other => panic!("expected rescue, got {other:?}"),
    }
}

#[test]
fn reset_makes_git_status_clean() {
    let Some(scratch) = init_scratch("reset-clean") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    commit_file(&scratch, "a.txt", "two\n");
    let head = head_id(&scratch);
    // Diverge the index from HEAD, as a HEAD change would leave it.
    let previous = output_text(&git_ok(&scratch, &["rev-parse", "HEAD~1"]));
    git_ok(&scratch, &["read-tree", &previous]);
    assert_ne!(status_porcelain(&scratch), "");

    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(head.clone()),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    assert_eq!(
        status_porcelain(&scratch),
        "",
        "git status must be clean after the reset"
    );
}

#[test]
fn sparse_marks_survive_reset() {
    let Some(scratch) = init_scratch("reset-sparse") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    fs::create_dir_all(scratch.work.join("dir1")).unwrap();
    fs::create_dir_all(scratch.work.join("dir2")).unwrap();
    commit_file(&scratch, "dir1/a.txt", "a\n");
    commit_file(&scratch, "dir2/b.txt", "b\n");
    let sparse = run_git(&scratch, &["sparse-checkout", "set", "dir1"]);
    if !sparse.status.success() {
        eprintln!("skipping sparse test: {sparse:?}");
        return;
    }
    let before = ls_files_t(&scratch);
    assert!(
        before.contains("S dir2/b.txt"),
        "setup sparse marks: {before}"
    );

    let head = head_id(&scratch);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(true),
        &ResetTarget::Commit(head.clone()),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    let after = ls_files_t(&scratch);
    assert!(
        after.contains("S dir2/b.txt"),
        "skip-worktree mark must survive the reset: {after}"
    );
    assert_eq!(
        status_porcelain(&scratch),
        "",
        "git status must stay clean in the sparse checkout"
    );
}

#[test]
fn lock_makes_reset_pending_and_retry_remembers_sparse() {
    let Some(scratch) = init_scratch("reset-pending") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    fs::create_dir_all(scratch.work.join("dir1")).unwrap();
    fs::create_dir_all(scratch.work.join("dir2")).unwrap();
    commit_file(&scratch, "dir1/a.txt", "a\n");
    commit_file(&scratch, "dir2/b.txt", "b\n");
    let sparse = run_git(&scratch, &["sparse-checkout", "set", "dir1"]);
    if !sparse.status.success() {
        eprintln!("skipping sparse test: {sparse:?}");
        return;
    }
    let head = head_id(&scratch);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();

    let outcome = reset_with(
        &git,
        &test_config(true),
        &ResetTarget::Commit(head.clone()),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    let ResetOutcome::Pending(pending) = outcome else {
        panic!("locked index must be pending: {outcome:?}");
    };
    assert_eq!(pending.target, ResetTarget::Commit(head.clone()));
    assert!(
        pending.sparse.iter().any(|p| p == b"dir2/b.txt"),
        "the sparse marks must be captured in the pending state: {:?}",
        pending.sparse
    );

    fs::remove_file(&lock).unwrap();
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = retry_pending_reset(&git, &test_config(true), &pending, &expected, None).unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    let after = ls_files_t(&scratch);
    assert!(
        after.contains("S dir2/b.txt"),
        "the retried reset must re-apply the remembered sparse marks: {after}"
    );
    assert_eq!(status_porcelain(&scratch), "");
}

#[test]
fn reset_goes_pending_instead_of_waiting_for_the_index_lock() {
    let Some(scratch) = init_scratch("reset-no-wait") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    commit_file(&scratch, "a.txt", "two\n");
    let target = ResetTarget::Commit(head_id(&scratch));
    let previous = output_text(&git_ok(&scratch, &["rev-parse", "HEAD~1"]));
    git_ok(&scratch, &["read-tree", &previous]);
    let before = ls_files_t(&scratch);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();

    let outcome = reset_to_head(&git, &test_config(false), &target, &expected, None).unwrap();
    fs::remove_file(&lock).unwrap();

    assert_eq!(
        outcome,
        ResetOutcome::Pending(PendingReset {
            target,
            sparse: Vec::new(),
        })
    );
    assert_eq!(
        snapshot_index(&scratch.git_dir()).unwrap(),
        expected,
        "the index bytes must be untouched"
    );
    assert_eq!(ls_files_t(&scratch), before, "the index must be untouched");
}

#[test]
fn bridge_owned_lock_is_unique_and_explicitly_removable() {
    let scratch = Scratch::new("owned-lock");
    let git_dir = scratch.git_dir();
    fs::create_dir_all(&git_dir).unwrap();

    let first = OwnedIndexLock::acquire(&git_dir).unwrap().unwrap();
    assert!(fs::read(git_dir.join("index.lock"))
        .unwrap()
        .starts_with(INDEX_LOCK_OWNER_MAGIC));
    assert!(OwnedIndexLock::acquire(&git_dir).unwrap().is_none());

    first.remove().unwrap();
    assert!(!git_dir.join("index.lock").exists());
    assert!(OwnedIndexLock::acquire(&git_dir).unwrap().is_some());
}

#[test]
fn crashed_bridge_lock_and_temp_files_are_recovered_before_reset() {
    let _real_fsync = pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter();
    let Some(scratch) = init_scratch("recover-owned-index-artifacts") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let target = ResetTarget::Commit(head_id(&scratch));
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    // Forgetting the guard reproduces the artifacts a process exit leaves:
    // the owned lock remains, and no destructor removes temporary files.
    let crashed = OwnedIndexLock::acquire(&scratch.git_dir())
        .unwrap()
        .unwrap();
    std::mem::forget(crashed);
    let temps = [
        "ord-index.999999.0.tmp",
        "ord-index.999999.0.tmp.lock",
        "ord-index-lock.999999.0.tmp",
        concat!("s", "or-index.999999.0.tmp"),
        concat!("s", "or-index.999999.0.tmp.lock"),
        concat!("s", "or-index-lock.999999.0.tmp"),
    ];
    for name in temps {
        fs::write(scratch.git_dir().join(name), b"interrupted").unwrap();
    }
    let decoys = ["ord-index-notes", concat!("s", "or-index-notes")];
    for name in decoys {
        fs::write(scratch.git_dir().join(name), b"not a temporary index").unwrap();
    }
    // Alternate GIT_INDEX_FILE indexes that share either the current or legacy
    // prefix and suffix but not the exact generated pid.seq grammar are user-owned.
    let alternates = [
        "ord-index.backup.tmp",
        "ord-index.backup.tmp.lock",
        "ord-index.1.tmp",
        "ord-index.1.2.3.tmp",
        "ord-index-lock.mine.tmp",
        "ord-index-lock.999999.0.tmp.lock",
        concat!("s", "or-index.backup.tmp"),
        concat!("s", "or-index.backup.tmp.lock"),
        concat!("s", "or-index.1.tmp"),
        concat!("s", "or-index.1.2.3.tmp"),
        concat!("s", "or-index-lock.mine.tmp"),
        concat!("s", "or-index-lock.999999.0.tmp.lock"),
    ];
    for name in alternates {
        fs::write(scratch.git_dir().join(name), b"user staging").unwrap();
    }

    let outcome = reset_to_head(&git, &test_config(false), &target, &expected, None).unwrap();

    assert_eq!(outcome, ResetOutcome::Updated);
    assert!(
        !scratch.git_dir().join("index.lock").exists(),
        "the crashed bridge lock was not recovered"
    );
    for name in temps {
        assert!(
            !scratch.git_dir().join(name).exists(),
            "interrupted temporary file {name} was not removed"
        );
    }
    for name in decoys {
        assert_eq!(
            fs::read(scratch.git_dir().join(name)).unwrap(),
            b"not a temporary index",
            "decoy {name} was modified or deleted"
        );
    }
    for name in alternates {
        assert_eq!(
            fs::read(scratch.git_dir().join(name)).unwrap(),
            b"user staging",
            "alternate index {name} was deleted"
        );
    }
    assert_eq!(status_porcelain(&scratch), "");
}

#[test]
fn temp_index_uses_ord_prefix_and_matcher_accepts_only_strict_ord_and_legacy_names() {
    let scratch = Scratch::new("temp-index-name");
    let temp = TempIndex::new(&scratch.git_dir());
    let name = temp.path.file_name().unwrap().to_str().unwrap();
    assert!(
        name.starts_with(&format!("ord-index.{}.", std::process::id())),
        "expected ord-index.<pid>.<seq>.tmp, got {name}"
    );
    assert!(name.ends_with(".tmp"));
    assert!(is_index_temp_name(name));

    for valid in [
        "ord-index.123.0.tmp",
        "ord-index.123.0.tmp.lock",
        "ord-index-lock.123.0.tmp",
        concat!("s", "or-index.123.0.tmp"),
        concat!("s", "or-index.123.0.tmp.lock"),
        concat!("s", "or-index-lock.123.0.tmp"),
    ] {
        assert!(is_index_temp_name(valid), "{valid} should match");
    }
    for invalid in [
        "ord-index-notes",
        concat!("s", "or-index-notes"),
        "ord-index.backup.tmp",
        "ord-index.1.tmp",
        "ord-index.1.2.3.tmp",
        "ord-index-lock.123.0.tmp.lock",
        concat!("s", "or-index.backup.tmp"),
        concat!("s", "or-index.1.tmp"),
        concat!("s", "or-index.1.2.3.tmp"),
        concat!("s", "or-index-lock.123.0.tmp.lock"),
        "index.lock",
    ] {
        assert!(!is_index_temp_name(invalid), "{invalid} should not match");
    }
}

#[test]
fn reset_reports_changed_without_overwriting_newly_staged_content() {
    let Some(scratch) = init_scratch("reset-changed") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    commit_file(&scratch, "a.txt", "two\n");
    let head = head_id(&scratch);
    let previous = output_text(&git_ok(&scratch, &["rev-parse", "HEAD~1"]));
    git_ok(&scratch, &["read-tree", &previous]);

    let captured = snapshot_index(&scratch.git_dir()).unwrap();
    fs::write(scratch.work.join("staged.txt"), "brand new hunk\n").unwrap();
    git_ok(&scratch, &["add", "staged.txt"]);
    let staged_tree = write_tree(&scratch);

    let outcome = reset_to_head(
        &git,
        &test_config(false),
        &ResetTarget::Commit(head),
        &captured,
        None,
    )
    .unwrap();
    assert!(matches!(outcome, ResetOutcome::Changed(_)), "{outcome:?}");
    assert_eq!(
        write_tree(&scratch),
        staged_tree,
        "newly staged content must remain untouched"
    );
}

#[test]
fn lock_makes_capture_pending_then_succeeds() {
    let Some(scratch) = init_scratch("capture-pending") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let tree = head_tree(&scratch);
    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();
    let outcome = capture_staged_with(&git, Some(&tree), None, &FAST).unwrap();
    assert_eq!(outcome, CaptureOutcome::Pending);
    fs::remove_file(&lock).unwrap();
    let outcome = capture_staged_with(&git, Some(&tree), None, &FAST).unwrap();
    assert!(matches!(outcome, CaptureOutcome::Clean(_)), "{outcome:?}");
}

#[test]
fn in_progress_leaves_everything_alone() {
    let Some(scratch) = init_scratch("in-progress") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    fs::write(scratch.work.join("a.txt"), "two\n").unwrap();
    git_ok(&scratch, &["add", "a.txt"]);
    fs::write(
        scratch.git_dir().join("MERGE_HEAD"),
        b"0123456789012345678901234567890123456789\n",
    )
    .unwrap();
    let before = ls_files_t(&scratch);

    let capture = capture_staged_with(&git, None, None, &FAST).unwrap();
    assert_eq!(capture, CaptureOutcome::InProgress("merge"));
    let head = head_id(&scratch);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let reset = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(head.clone()),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(reset, ResetOutcome::InProgress("merge"));

    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let mark = mark_with(&git, &repo, &[b"a.txt".to_vec()], &[], &FAST).unwrap();
    assert_eq!(mark, MarkOutcome::InProgress("merge"));

    assert_eq!(
        ls_files_t(&scratch),
        before,
        "the index must be untouched while an operation is in progress"
    );
    assert!(
        bridge_marked(&repo).unwrap().is_empty(),
        "no bridge state may be written while an operation is in progress"
    );
}

#[test]
fn mark_and_unmark_roundtrip_with_state_file() {
    let Some(scratch) = init_scratch("mark-roundtrip") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    commit_file(&scratch, "b.txt", "two\n");
    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();

    let outcome = mark_with(&git, &repo, &[b"a.txt".to_vec()], &[], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    let tags = ls_files_t(&scratch);
    assert!(tags.contains("S a.txt"), "a.txt must be marked: {tags}");
    assert!(tags.contains("H b.txt"), "b.txt must stay normal: {tags}");
    assert_eq!(
        bridge_marked(&repo).unwrap(),
        [b"a.txt".to_vec()].into_iter().collect()
    );

    let outcome = mark_with(&git, &repo, &[], &[b"a.txt".to_vec()], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    let tags = ls_files_t(&scratch);
    assert!(tags.contains("H a.txt"), "a.txt must be unmarked: {tags}");
    assert!(bridge_marked(&repo).unwrap().is_empty());
}

#[test]
fn mark_drops_paths_missing_from_the_index() {
    let Some(scratch) = init_scratch("mark-missing") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();

    // `git update-index --skip-worktree` fails on paths outside the
    // index; the bridge drops them instead.
    let outcome = mark_with(&git, &repo, &[b"gone.txt".to_vec()], &[], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    assert!(bridge_marked(&repo).unwrap().is_empty());
    let tags = ls_files_t(&scratch);
    assert!(!tags.contains("S "), "nothing may be marked: {tags}");
}

#[test]
fn lock_makes_mark_pending_then_succeeds() {
    let Some(scratch) = init_scratch("mark-pending") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();
    let outcome = mark_with(&git, &repo, &[b"a.txt".to_vec()], &[], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Pending);
    assert!(
        bridge_marked(&repo).unwrap().is_empty(),
        "a pending marking must not write state yet"
    );
    fs::remove_file(&lock).unwrap();
    let outcome = mark_with(&git, &repo, &[b"a.txt".to_vec()], &[], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    assert!(ls_files_t(&scratch).contains("S a.txt"));
}

#[test]
fn sparse_listing_starts_no_git_process_when_sparse_is_off() {
    let Some(scratch) = init_scratch("sparse-noop") else {
        return;
    };
    let log = scratch.root.join("git-invocations.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        eprintln!("skipping shim test: no real git on PATH");
        return;
    };
    let mut guard = EnvGuard::new();
    isolate_git_env(&mut guard, &scratch.home);
    guard.set("ORD_GIT", &shim);

    let Some(git) = find_git(&scratch) else {
        return;
    };
    // The construction runs `git version`; the log measurement starts now.
    let _ = fs::remove_file(&log);

    let cfg = test_config(false);
    let paths = sparse_paths(&git, &cfg).unwrap();
    assert!(paths.is_empty());
    assert!(
        !log.exists(),
        "no Git process may start when sparse checkout is off: {:?}",
        fs::read_to_string(&log).unwrap_or_default()
    );

    // With sparse checkout configured, the listing does run.
    let cfg = test_config(true);
    let _ = sparse_paths(&git, &cfg).unwrap();
    assert!(
        log.exists(),
        "sparse checkout on must list the marks through Git"
    );

    // Same when only `.git/info/sparse-checkout` exists. The empty
    // `--template=` init never made the info directory.
    let _ = fs::remove_file(&log);
    fs::create_dir_all(scratch.git_dir().join("info")).unwrap();
    fs::write(
        scratch.git_dir().join("info").join("sparse-checkout"),
        b"/*\n",
    )
    .unwrap();
    let cfg = test_config(false);
    let _ = sparse_paths(&git, &cfg).unwrap();
    assert!(
        log.exists(),
        "an info/sparse-checkout file must list the marks through Git"
    );
}

#[test]
fn update_index_stdin_accepts_multiple_nul_paths() {
    let Some(scratch) = init_scratch("mark-multi") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    commit_file(&scratch, "b.txt", "two\n");
    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let outcome = mark_with(
        &git,
        &repo,
        &[b"a.txt".to_vec(), b"b.txt".to_vec()],
        &[],
        &FAST,
    )
    .unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    let tags = ls_files_t(&scratch);
    assert!(tags.contains("S a.txt"), "{tags}");
    assert!(tags.contains("S b.txt"), "{tags}");
}

#[cfg(unix)]
#[test]
fn reset_preserves_the_stat_cache_for_unchanged_entries() {
    use std::os::unix::fs::PermissionsExt;

    let Some(scratch) = init_scratch("reset-stat-cache") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    commit_file(&scratch, "b.txt", "two\n");
    let first = output_text(&git_ok(&scratch, &["rev-parse", "HEAD~1"]));
    let head = head_id(&scratch);
    git_ok(&scratch, &["read-tree", &first]);
    git_ok(&scratch, &["update-index", "--refresh", "--", "a.txt"]);
    let before = debug_entry(&scratch, "a.txt");
    assert!(!before.contains("ctime: 0:0"), "{before}");

    let file = scratch.work.join("a.txt");
    let original = fs::metadata(&file).unwrap().permissions();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    let unreadable = fs::read(&file).is_err();
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(head),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    fs::set_permissions(&file, original).unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    if !unreadable {
        eprintln!("running with permission to read mode-000 files; stat assertion is weaker");
    }

    let after = debug_entry(&scratch, "a.txt");
    assert!(
        !after.contains("ctime: 0:0"),
        "the unchanged entry's stat cache was not preserved: before {before}, after {after}"
    );
}

#[test]
fn capture_reuses_the_last_index_cache_and_git_add_invalidates_it() {
    let Some(scratch) = init_scratch("capture-index-cache") else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let head = head_id(&scratch);
    let tree = head_tree(&scratch);
    let log = scratch.root.join("git-invocations.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        eprintln!("skipping shim test: no real git on PATH");
        return;
    };
    let mut guard = EnvGuard::new();
    isolate_git_env(&mut guard, &scratch.home);
    guard.set("ORD_GIT", &shim);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let _ = fs::remove_file(&log);

    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(head.clone()),
        &expected,
        ResetPlan::Fresh,
        Some(&tree),
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    let _ = fs::remove_file(&log);

    let outcome = capture_staged_with(&git, Some(&tree), None, &FAST).unwrap();
    assert!(matches!(outcome, CaptureOutcome::Clean(_)), "{outcome:?}");
    let starts = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !starts.lines().any(|line| line.contains("write-tree")),
        "clean capture spawned write-tree: {starts}"
    );

    let state = scratch.work.join(".ord/git/last-index-state");
    let text = fs::read_to_string(&state).unwrap();
    let value = text
        .lines()
        .find_map(|l| l.strip_prefix("tree = "))
        .unwrap();
    let tampered = text.replacen(value, &"0".repeat(value.len()), 1);
    assert_ne!(tampered, text);
    fs::write(&state, tampered).unwrap();
    let snap = snapshot_index(&scratch.git_dir()).unwrap();
    assert!(cached_index_tree(&git, &snap, Some(&tree)).is_none());
    let _ = fs::remove_file(&log);
    let outcome = capture_staged_with(&git, Some(&tree), None, &FAST).unwrap();
    assert!(matches!(outcome, CaptureOutcome::Clean(_)), "{outcome:?}");
    let starts = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !starts.lines().any(|line| line.contains("write-tree")),
        "unexpected write-tree: {starts}"
    );

    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(head),
        &snapshot_index(&scratch.git_dir()).unwrap(),
        ResetPlan::Fresh,
        Some(&tree),
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);

    fs::write(scratch.work.join("a.txt"), "staged\n").unwrap();
    git_ok(&scratch, &["add", "a.txt"]);
    let mutated_snap = snapshot_index(&scratch.git_dir()).unwrap();
    assert!(
        cached_index_tree(&git, &mutated_snap, Some(&tree)).is_none(),
        "git add must invalidate the last-index cache"
    );
    let _ = fs::remove_file(&log);
    let outcome = capture_staged_with(&git, Some(&tree), None, &FAST).unwrap();
    assert!(matches!(outcome, CaptureOutcome::Rescue(_)), "{outcome:?}");
    let starts = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !starts.lines().any(|line| line.contains("write-tree")),
        "DIRC v2/v3 rescue should not spawn write-tree: {starts}"
    );
}

#[test]
fn parse_ls_files_t_output() {
    let output = b"H a.txt\0S dir2/b.txt\0H root.txt\0";
    assert_eq!(
        parse_ls_files_t(output).unwrap(),
        vec![b"dir2/b.txt".to_vec()]
    );
    assert!(parse_ls_files_t(b"").unwrap().is_empty());
    assert!(parse_ls_files_t(b"no-space-here\0").is_err());
    assert!(parse_ls_files_t(b"S \0").is_err());
}

#[test]
fn git_failure_is_lock_contention_only_with_lock_evidence() {
    let git_dir = Path::new("nonexistent-git-dir");
    let error = CliError::Git {
        command: "write-tree".into(),
        status: Some(128),
        stderr: "fatal: some other problem".into(),
    };
    assert!(!is_lock_contention(git_dir, &error));
    let locked = CliError::Git {
        command: "read-tree".into(),
        status: Some(128),
        stderr: "fatal: Unable to create '/x/.git/index.lock': File exists.".into(),
    };
    assert!(is_lock_contention(git_dir, &locked));
}
