use super::*;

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

    // Case 1: DIRC v4 index must fall back to git update-index -q --refresh.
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
        spawns.contains("update-index -q --refresh"),
        "DIRC v4 index must fall back to git update-index -q --refresh: {spawns}"
    );
    let status = run_git(&scratch, &["status", "--porcelain"]);
    assert!(status.stdout.is_empty(), "{status:?}");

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

    // Case 3: DIRC v2 index with a delegated filter on a zeroed path must fall
    // back to `git update-index -q --refresh`.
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
        spawns.contains("update-index -q --refresh"),
        "delegated filter repo must fall back to git update-index -q --refresh: {spawns}"
    );
    let status = run_git(&scratch, &["status", "--porcelain"]);
    assert!(status.stdout.is_empty(), "{status:?}");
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

    // Shim Git so `update-index --no-skip-worktree` fails with an index.lock contention
    // error after `mark_with` has already entered the retry closure and written its pre-update
    // tracking file.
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
