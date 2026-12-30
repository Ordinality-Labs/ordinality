#[cfg(windows)]
use super::batch_path;
#[cfg(unix)]
use super::Git;
use super::{
    bridge_marked, commit_file, fake_git, find_git, fs, git_ok, head_id, init_scratch,
    isolate_git_env, ls_files_t, mark_with, reset_with, run_git, snapshot_index, state_path,
    test_config, which_git, Duration, EnvGuard, HashAlgorithm, MarkOutcome, Profile, Repo,
    ResetOutcome, ResetPlan, ResetTarget, FAST,
};

#[test]
fn reset_drops_sparse_paths_removed_from_target_tree() {
    let Some(scratch) = init_scratch("reset-removed-sparse") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    fs::create_dir_all(scratch.work.join("dir1")).unwrap();
    fs::create_dir_all(scratch.work.join("dir2")).unwrap();
    commit_file(&scratch, "dir1/a.txt", "a\n");
    let first = head_id(&scratch);
    commit_file(&scratch, "dir2/b.txt", "b\n");
    let sparse = run_git(&scratch, &["sparse-checkout", "set", "dir1"]);
    if !sparse.status.success() {
        eprintln!("skipping sparse test: {sparse:?}");
        return;
    }
    assert!(ls_files_t(&scratch).contains("S dir2/b.txt"));

    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(true),
        &ResetTarget::Commit(first.clone()),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    let after = ls_files_t(&scratch);
    assert!(!after.contains("dir2/b.txt"), "{after}");

    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let resumed = reset_with(
        &git,
        &test_config(true),
        &ResetTarget::Commit(first),
        &expected,
        ResetPlan::Resume(&[b"dir2/b.txt".to_vec()]),
        None,
    )
    .unwrap();
    assert_eq!(resumed, ResetOutcome::Updated);
}

#[test]
fn mark_skip_worktree_noop_does_not_rewrite_state_file() {
    let Some(scratch) = init_scratch("mark-noop-mtime") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "a\n");
    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let state = state_path(&repo);
    fs::create_dir_all(state.parent().unwrap()).unwrap();
    fs::write(&state, b"").unwrap();
    let past = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    fs::File::options()
        .write(true)
        .open(&state)
        .unwrap()
        .set_modified(past)
        .unwrap();
    let before = fs::metadata(&state).unwrap().modified().unwrap();

    let outcome = mark_with(&git, &repo, &[], &[], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    let after = fs::metadata(&state).unwrap().modified().unwrap();
    assert_eq!(
        before, after,
        "no-op mark_skip_worktree must not rewrite .ord/git/skip-worktree"
    );
}

#[cfg(unix)]
#[test]
fn reset_refreshes_dirc_v2_v3_in_process_and_reports_dirty_edits() {
    let Some(scratch) = init_scratch("reset-targeted-refresh") else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    commit_file(&scratch, "b.txt", "two\n");
    let first_head = head_id(&scratch);
    commit_file(&scratch, "a.txt", "three\n");
    let second_head = head_id(&scratch);
    // Point index back to first_head while working tree holds second_head's content.
    let reset = run_git(
        &scratch,
        &["read-tree", "--reset", &hex::encode(first_head.bytes())],
    );
    assert!(reset.status.success(), "{reset:?}");

    let log_path = scratch.root.join("index-spawns.log");
    let real_git_path = pqvcs_cli_git::git::binary::find_on_path().unwrap();
    let _bin_dir =
        pqvcs_cli_git::git::binary::test_support::TestDir::new_executable("index-spawns-log");
    let wrapper = pqvcs_cli_git::git::binary::test_support::fake_git(
        _bin_dir.path(),
        "git-index-log",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
            pqvcs_cli_git::git::binary::test_support::shell_quote(&log_path),
            pqvcs_cli_git::git::binary::test_support::shell_quote(&real_git_path),
        ),
        "",
    );
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);
    let git = Git::find(&scratch.work).unwrap();
    fs::write(&log_path, b"").unwrap();

    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(second_head.clone()),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);

    let spawns = fs::read_to_string(&log_path).unwrap();
    assert!(
        !spawns.contains("update-index"),
        "DIRC v2/v3 targeted refresh should skip git update-index -q --refresh: {spawns}"
    );
    let status = run_git(&scratch, &["status", "--porcelain"]);
    assert!(status.status.success(), "{status:?}");
    assert!(
        status.stdout.is_empty(),
        "expected clean working tree, got: {}",
        String::from_utf8_lossy(&status.stdout)
    );

    // Dirtying a tracked file must never be marked stat-clean.
    fs::write(scratch.work.join("a.txt"), "dirty\n").unwrap();
    let reset = run_git(
        &scratch,
        &["read-tree", "--reset", &hex::encode(first_head.bytes())],
    );
    assert!(reset.status.success(), "{reset:?}");
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(second_head),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    let status = run_git(&scratch, &["status", "--porcelain"]);
    assert!(status.status.success(), "{status:?}");
    let text = String::from_utf8_lossy(&status.stdout);
    assert!(
        text.contains(" M a.txt"),
        "expected dirty a.txt, got: {text}"
    );
}

#[cfg(unix)]
#[test]
fn reset_falls_back_to_git_refresh_for_dirc_v4_and_filtered_repos() {
    let Some(scratch) = init_scratch("reset-fallback-v4-filter") else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let first_head = head_id(&scratch);
    commit_file(&scratch, "a.txt", "two\n");
    let second_head = head_id(&scratch);

    let log_path = scratch.root.join("fallback-spawns.log");
    let real_git_path = pqvcs_cli_git::git::binary::find_on_path().unwrap();
    let _bin_dir =
        pqvcs_cli_git::git::binary::test_support::TestDir::new_executable("index-fallback-log");
    let wrapper = pqvcs_cli_git::git::binary::test_support::fake_git(
        _bin_dir.path(),
        "git-fallback-log",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
            pqvcs_cli_git::git::binary::test_support::shell_quote(&log_path),
            pqvcs_cli_git::git::binary::test_support::shell_quote(&real_git_path),
        ),
        "",
    );
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);
    let git = Git::find(&scratch.work).unwrap();

    // Case 1: DIRC v4 index resets and refreshes in process without spawning
    // `git update-index -q --refresh` and preserves DIRC v4.
    let v4 = run_git(&scratch, &["update-index", "--index-version", "4"]);
    assert!(v4.status.success(), "{v4:?}");
    let reset = run_git(
        &scratch,
        &["read-tree", "--reset", &hex::encode(first_head.bytes())],
    );
    assert!(reset.status.success(), "{reset:?}");
    fs::write(&log_path, b"").unwrap();
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(second_head.clone()),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    let spawns = fs::read_to_string(&log_path).unwrap();
    assert!(
        !spawns.contains("read-tree") && !spawns.contains("update-index"),
        "DIRC v4 index must reset and refresh in process without git read-tree/update-index: {spawns}"
    );
    let v4_after = fs::read(scratch.git_dir().join("index")).unwrap();
    assert_eq!(
        &v4_after[4..8],
        &4u32.to_be_bytes(),
        "DIRC v4 version must be preserved after in-process reset"
    );
    let status = run_git(&scratch, &["status", "--porcelain"]);
    assert!(status.stdout.is_empty(), "{status:?}");

    // Case 1b: split-index falls back to git update-index -q --refresh.
    let split = run_git(&scratch, &["update-index", "--split-index"]);
    assert!(split.status.success(), "{split:?}");
    let reset = run_git(
        &scratch,
        &["read-tree", "--reset", &hex::encode(first_head.bytes())],
    );
    assert!(reset.status.success(), "{reset:?}");
    fs::write(&log_path, b"").unwrap();
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(second_head.clone()),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    let spawns = fs::read_to_string(&log_path).unwrap();
    assert!(
        spawns.contains("update-index -q --refresh"),
        "split-index must fall back to git update-index -q --refresh: {spawns}"
    );
    let status = run_git(&scratch, &["status", "--porcelain"]);
    assert!(status.stdout.is_empty(), "{status:?}");
    let no_split = run_git(&scratch, &["update-index", "--no-split-index"]);
    assert!(no_split.status.success(), "{no_split:?}");

    // Case 2: DIRC v2 index with `*.txt text` in `.gitattributes` refreshes in
    // process without spawning `git update-index -q --refresh`.
    let v2 = run_git(&scratch, &["update-index", "--index-version", "2"]);
    assert!(v2.status.success(), "{v2:?}");
    commit_file(&scratch, ".gitattributes", "*.txt text\n");
    commit_file(&scratch, "a.txt", "three\n");
    let third_head = head_id(&scratch);
    let reset = run_git(
        &scratch,
        &["read-tree", "--reset", &hex::encode(second_head.bytes())],
    );
    assert!(reset.status.success(), "{reset:?}");
    fs::write(&log_path, b"").unwrap();
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(third_head.clone()),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    let spawns = fs::read_to_string(&log_path).unwrap();
    assert!(
        !spawns.contains("update-index"),
        "non-delegated .gitattributes repo should refresh in process: {spawns}"
    );
    let status = run_git(&scratch, &["status", "--porcelain"]);
    assert!(status.stdout.is_empty(), "{status:?}");

    // Case 3: delegated filter uses targeted hash-object, not full-tree update-index.
    commit_file(
        &scratch,
        ".gitattributes",
        "*.txt text\n*.filt filter=custom\n",
    );
    commit_file(&scratch, "f.filt", "filtered\n");
    let fourth_head = head_id(&scratch);
    let reset = run_git(
        &scratch,
        &["read-tree", "--reset", &hex::encode(third_head.bytes())],
    );
    assert!(reset.status.success(), "{reset:?}");
    fs::write(&log_path, b"").unwrap();
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(fourth_head),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    let spawns = fs::read_to_string(&log_path).unwrap();
    assert!(
        !spawns.contains("update-index") && spawns.contains("hash-object --stdin-paths"),
        "expected targeted hash-object without update-index: {spawns}"
    );
    assert!(run_git(&scratch, &["status", "--porcelain"])
        .stdout
        .is_empty());
}

#[test]
fn unmark_retains_tracking_on_lock_contention_and_clears_on_retry() {
    let Some(scratch) = init_scratch("unmark-lock-retry") else {
        return;
    };
    let Some(real_git_bin) = which_git() else {
        eprintln!("skipping shim test: no real git on PATH");
        return;
    };
    let Some(real_git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    commit_file(&scratch, "b.txt", "two\n");
    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();

    // First mark a.txt as skip-worktree.
    let outcome = mark_with(&real_git, &repo, &[b"a.txt".to_vec()], &[], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    assert!(ls_files_t(&scratch).contains("S a.txt"));
    assert_eq!(
        bridge_marked(&repo).unwrap(),
        [b"a.txt".to_vec()].into_iter().collect()
    );

    // Use split-index so `mark_with` exercises the Git fallback path where
    // `update-index --no-skip-worktree` fails with an index.lock contention
    // error after `mark_with` has already entered the retry closure and written
    // its pre-update tracking file.
    git_ok(&scratch, &["update-index", "--split-index"]);
    #[cfg(not(windows))]
    let unix = format!(
        "#!/bin/sh\nfor arg in \"$@\"; do\n  if [ \"$arg\" = \"--no-skip-worktree\" ]; then\n    echo \"fatal: Unable to create '.git/index.lock': File exists.\" >&2\n    exit 128\n  fi\ndone\nexec {} \"$@\"\n",
        pqvcs_cli_git::git::binary::test_support::shell_quote(&real_git_bin)
    );
    #[cfg(not(windows))]
    let windows = String::new();
    #[cfg(windows)]
    let unix = String::new();
    #[cfg(windows)]
    let windows = format!(
        "@echo off\r\necho %* | findstr /C:\"--no-skip-worktree\" >nul\r\nif not errorlevel 1 (\r\n  echo fatal: Unable to create '.git/index.lock': File exists. 1>&2\r\n  exit /b 128\r\n)\r\n\"{}\" %*\r\nexit /b %ERRORLEVEL%\r\n",
        batch_path(&real_git_bin)
    );
    let _bin_dir =
        pqvcs_cli_git::git::binary::test_support::TestDir::new_executable("index-lock-unmark");
    let shim = fake_git(_bin_dir.path(), "git-lock-unmark", &unix, &windows);
    let mut guard = EnvGuard::new();
    isolate_git_env(&mut guard, &scratch.home);
    guard.set("ORD_GIT", &shim);
    let Some(shimmed_git) = find_git(&scratch) else {
        return;
    };

    let outcome = mark_with(
        &shimmed_git,
        &repo,
        &[b"b.txt".to_vec()],
        &[b"a.txt".to_vec()],
        &FAST,
    )
    .unwrap();
    assert_eq!(outcome, MarkOutcome::Pending);
    // `a.txt` must remain in `bridge_marked` so the retry still knows to unmark it,
    // and `b.txt` is overstated safely.
    let remembered = bridge_marked(&repo).unwrap();
    assert!(
        remembered.contains(b"a.txt".as_slice()),
        "unmark path must remain tracked after --no-skip-worktree lock contention: {remembered:?}"
    );
    assert!(
        remembered.contains(b"b.txt".as_slice()),
        "mark path must be recorded before update-index: {remembered:?}"
    );
    assert!(
        ls_files_t(&scratch).contains("S a.txt"),
        "a.txt must still have skip-worktree set in Git"
    );

    // Retry with the real Git binary: `a.txt` is unmarked and dropped from tracking,
    // and `b.txt` is marked and kept in tracking.
    drop(guard);
    let outcome = mark_with(
        &real_git,
        &repo,
        &[b"b.txt".to_vec()],
        &[b"a.txt".to_vec()],
        &FAST,
    )
    .unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    let tags = ls_files_t(&scratch);
    assert!(tags.contains("H a.txt"), "a.txt must be unmarked: {tags}");
    assert!(tags.contains("S b.txt"), "b.txt must be marked: {tags}");
    assert_eq!(
        bridge_marked(&repo).unwrap(),
        [b"b.txt".to_vec()].into_iter().collect()
    );
}
