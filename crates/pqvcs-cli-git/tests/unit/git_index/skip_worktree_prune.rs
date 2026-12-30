use super::{
    bridge_marked, commit_file, find_git, fs, git_ok, init_scratch, ls_files_t, mark_with, run_git,
    HashAlgorithm, MarkOutcome, Profile, Repo, FAST,
};

#[test]
fn unmark_prunes_deleted_path_from_state_and_preserves_later_sparse_mark() {
    let Some(scratch) = init_scratch("unmark-deleted-prune") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    fs::create_dir_all(scratch.work.join("dir1")).unwrap();
    fs::create_dir_all(scratch.work.join("dir2")).unwrap();
    commit_file(&scratch, "dir1/keep.txt", "keep\n");
    commit_file(&scratch, "dir2/gone.txt", "gone\n");
    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();

    // Mark dir2/gone.txt via the bridge.
    let outcome = mark_with(&git, &repo, &[b"dir2/gone.txt".to_vec()], &[], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    assert!(ls_files_t(&scratch).contains("S dir2/gone.txt"));
    assert_eq!(
        bridge_marked(&repo).unwrap(),
        [b"dir2/gone.txt".to_vec()].into_iter().collect()
    );

    // Delete dir2/gone.txt from the Git index so `git ls-files` no longer lists it.
    git_ok(
        &scratch,
        &["update-index", "--force-remove", "dir2/gone.txt"],
    );
    let _ = fs::remove_file(scratch.work.join("dir2/gone.txt"));
    git_ok(&scratch, &["commit", "--quiet", "-m", "remove gone.txt"]);

    // Before pruning, sync sees a mismatch between bridge_marked and WcState.
    assert!(
        pqvcs_cli_git::git::sync::marks_need_update_with_cache(&repo, None, None).unwrap(),
        "stale bridge_marked entry should report marks_need_update = true"
    );

    // Pruning a stale-only unmark must not acquire `.git/index.lock` and must
    // remove the deleted path from `.ord/git/skip-worktree`.
    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();
    let outcome = mark_with(&git, &repo, &[], &[b"dir2/gone.txt".to_vec()], &FAST).unwrap();
    fs::remove_file(&lock).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    assert!(
        bridge_marked(&repo).unwrap().is_empty(),
        "deleted path must be pruned from .ord/git/skip-worktree"
    );
    assert!(
        !pqvcs_cli_git::git::sync::marks_need_update_with_cache(&repo, None, None).unwrap(),
        "pruning deleted path must restore marks_need_update = false for NoWrite fast path"
    );

    // If the path later returns and Git's own sparse-checkout marks it, the
    // bridge no longer remembers it and must not clear Git's sparse mark.
    fs::create_dir_all(scratch.work.join("dir2")).unwrap();
    commit_file(&scratch, "dir2/gone.txt", "returned\n");
    let sparse = run_git(&scratch, &["sparse-checkout", "set", "dir1"]);
    if !sparse.status.success() {
        eprintln!("skipping sparse-checkout return check: {sparse:?}");
        return;
    }
    assert!(
        ls_files_t(&scratch).contains("S dir2/gone.txt"),
        "setup: Git sparse-checkout should mark dir2/gone.txt"
    );
    assert!(!pqvcs_cli_git::git::sync::marks_need_update_with_cache(&repo, None, None).unwrap());
    let outcome = mark_with(&git, &repo, &[], &[], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    assert!(
        ls_files_t(&scratch).contains("S dir2/gone.txt"),
        "Git sparse-checkout mark on returned path must remain intact"
    );
}

#[test]
fn unmark_prunes_deleted_path_alongside_indexed_updates_and_lock_retry() {
    let Some(scratch) = init_scratch("unmark-deleted-mixed") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "a\n");
    commit_file(&scratch, "b.txt", "b\n");
    commit_file(&scratch, "gone.txt", "gone\n");
    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();

    let outcome = mark_with(
        &git,
        &repo,
        &[b"a.txt".to_vec(), b"gone.txt".to_vec()],
        &[],
        &FAST,
    )
    .unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);

    git_ok(&scratch, &["update-index", "--force-remove", "gone.txt"]);
    let _ = fs::remove_file(scratch.work.join("gone.txt"));
    git_ok(&scratch, &["commit", "--quiet", "-m", "remove gone.txt"]);

    // With index.lock held and real index work pending, mark_with returns Pending
    // and keeps tracking intact for retry.
    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();
    let outcome = mark_with(
        &git,
        &repo,
        &[b"b.txt".to_vec()],
        &[b"a.txt".to_vec(), b"gone.txt".to_vec()],
        &FAST,
    )
    .unwrap();
    assert_eq!(outcome, MarkOutcome::Pending);
    let remembered = bridge_marked(&repo).unwrap();
    assert!(remembered.contains(b"a.txt".as_slice()));
    assert!(remembered.contains(b"gone.txt".as_slice()));

    // Once the lock clears, retry unmarks a.txt, marks b.txt, and prunes both
    // a.txt and gone.txt from `.ord/git/skip-worktree`.
    fs::remove_file(&lock).unwrap();
    let outcome = mark_with(
        &git,
        &repo,
        &[b"b.txt".to_vec()],
        &[b"a.txt".to_vec(), b"gone.txt".to_vec()],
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
