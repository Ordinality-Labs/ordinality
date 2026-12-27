#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::Path;
use std::process::Command;

use pqvcs_kernel::git::{HeadState, ObjectFormat};

use super::{
    commit_file, git_ok, git_version_at_least, init_repo, init_scratch, isolate, test_config,
    Scratch,
};
#[cfg(not(windows))]
use pqvcs_cli_git::git::binary::test_support::shell_quote;
use pqvcs_cli_git::git::binary::test_support::{fake_git, EnvGuard, TestDir};
use pqvcs_cli_git::git::binary::{find_on_path, Git};
use pqvcs_cli_git::git::config::RefStorage;
use pqvcs_cli_git::git::refs::barriers::file_sync_log;
use pqvcs_cli_git::git::refs::{
    files_state_scan_count, flush_barriers, parse_git_id, read_head_and_commit, read_state,
    read_state_fallback, reset_files_state_scan_count, transaction, HeadUpdate, RefUpdate,
};

fn run_git_in(scratch: &Scratch, dir: &Path, args: &[&str]) -> String {
    let mut command = Command::new("git");
    command.current_dir(dir).args(args);
    isolate(&mut command, scratch);
    let out = command.output().unwrap();
    assert!(out.status.success(), "git {args:?} in {dir:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[cfg(windows)]
fn batch_path(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
    text.strip_prefix(r"\\?\")
        .map_or_else(|| text.clone(), str::to_owned)
}

fn logging_git_wrapper(bin_dir: &Path, log_path: &Path) -> std::path::PathBuf {
    let real_git = find_on_path().unwrap();
    #[cfg(not(windows))]
    let unix = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
        shell_quote(log_path),
        shell_quote(&real_git),
    );
    #[cfg(not(windows))]
    let windows = String::new();
    #[cfg(windows)]
    let unix = String::new();
    #[cfg(windows)]
    let windows = format!(
        "@echo off\r\necho %* >> \"{}\"\r\n\"{}\" %*\r\nexit /b %ERRORLEVEL%\r\n",
        batch_path(log_path),
        batch_path(&real_git),
    );
    fake_git(bin_dir, "git-wrap", &unix, &windows)
}

#[test]
fn linked_worktree_reads_head_from_git_dir_and_shared_refs_from_common_dir_without_git() {
    let scratch = init_scratch("linked-worktree-files-reader");
    let main_commit = commit_file(&scratch, "a.txt", "main commit");
    git_ok(&scratch, &["checkout", "-q", "-b", "feat"]);
    let feat_commit = commit_file(&scratch, "b.txt", "feat commit");
    git_ok(&scratch, &["checkout", "-q", "main"]);
    git_ok(&scratch, &["pack-refs", "--all"]);

    // Create a loose lightweight tag and a loose annotated tag in common_dir.
    git_ok(&scratch, &["tag", "light-v1", "HEAD"]);
    git_ok(
        &scratch,
        &["tag", "-a", "ann-v1", "-m", "annotated tag", "feat"],
    );

    // Add a linked worktree checked out on `feat`.
    let wt_dir = scratch.work.parent().unwrap().join("linked-wt");
    git_ok(
        &scratch,
        &["worktree", "add", "-q", wt_dir.to_str().unwrap(), "feat"],
    );

    let bin_dir = TestDir::new_executable("refs-wt-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);

    let git = Git::find(&wt_dir).unwrap();
    assert_ne!(
        git.git_dir(),
        git.common_dir(),
        "linked worktree must have distinct git_dir and common_dir"
    );
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);

    // Clear log after Git::find's version check.
    fs::write(&log_path, "").unwrap();
    reset_files_state_scan_count();

    let state = read_state(git.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        files_state_scan_count(),
        1,
        "linked worktree must use in-process Files ref reader"
    );
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "read_state_with_known_commits in linked worktree must not spawn git; got:\n{logged}"
    );
    assert_eq!(state.head, HeadState::Attached(b"refs/heads/feat".to_vec()));
    assert_eq!(state.head_commit(), Some(&feat_commit));
    assert_eq!(
        state.refs.get(b"refs/heads/main".as_slice()),
        Some(&main_commit)
    );
    assert_eq!(
        state.refs.get(b"refs/heads/feat".as_slice()),
        Some(&feat_commit)
    );
    assert_eq!(
        state.refs.get(b"refs/tags/light-v1".as_slice()),
        Some(&main_commit)
    );
    assert_eq!(
        state.refs.get(b"refs/tags/ann-v1".as_slice()),
        Some(&feat_commit)
    );
    assert!(
        state
            .raw_tag_oids
            .contains_key(b"refs/tags/ann-v1".as_slice()),
        "loose annotated tag object must be read from common_dir/objects"
    );

    // Verify exact parity with read_state_fallback.
    let fallback = read_state_fallback(git.git_dir(), &cfg, &git).unwrap();
    assert_eq!(state.head, fallback.head);
    assert_eq!(state.refs, fallback.refs);
    assert_eq!(state.raw_tag_oids, fallback.raw_tag_oids);

    // Advance `feat` so `common_dir/refs/heads/feat` is a loose ref, then verify
    // `read_head_and_commit` resolves HEAD from git_dir and refs/heads/feat from
    // common_dir with 0 git spawns.
    run_git_in(
        &scratch,
        &wt_dir,
        &[
            "-c",
            "maintenance.auto=false",
            "commit",
            "--allow-empty",
            "-qm",
            "feat tip",
        ],
    );
    let feat_tip = parse_git_id(
        ObjectFormat::Sha1,
        run_git_in(&scratch, &wt_dir, &["rev-parse", "HEAD"]).as_bytes(),
    )
    .unwrap();
    assert!(
        git.common_dir().join("refs/heads/feat").is_file(),
        "expected loose ref in common_dir"
    );

    fs::write(&log_path, "").unwrap();
    let (head, commit) = read_head_and_commit(git.git_dir(), &cfg, &git).unwrap();
    assert_eq!(head, HeadState::Attached(b"refs/heads/feat".to_vec()));
    assert_eq!(commit, Some(feat_tip.clone()));
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "read_head_and_commit in linked worktree must not spawn git for loose managed ref; got:\n{logged}"
    );

    // Detached HEAD in linked worktree also runs with 0 git spawns.
    run_git_in(&scratch, &wt_dir, &["checkout", "-q", "--detach", "HEAD"]);
    fs::write(&log_path, "").unwrap();
    let detached = read_state(git.git_dir(), &cfg, &git).unwrap();
    assert_eq!(detached.head, HeadState::Detached(feat_tip.clone()));
    let (det_head, det_commit) = read_head_and_commit(git.git_dir(), &cfg, &git).unwrap();
    assert_eq!(det_head, HeadState::Detached(feat_tip.clone()));
    assert_eq!(det_commit, Some(feat_tip));
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "detached HEAD in linked worktree must not spawn git; got:\n{logged}"
    );
}

#[test]
fn linked_worktree_files_barriers_sync_common_dir_and_head() {
    let scratch = init_scratch("linked-worktree-files-barriers");
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "a.txt", "second");
    git_ok(&scratch, &["branch", "feat", &hex::encode(second.bytes())]);
    git_ok(&scratch, &["branch", "other", &hex::encode(first.bytes())]);
    git_ok(&scratch, &["pack-refs", "--all"]);

    let wt_dir = scratch.work.parent().unwrap().join("linked-files-wt");
    git_ok(
        &scratch,
        &["worktree", "add", "-q", wt_dir.to_str().unwrap(), "feat"],
    );

    let git = Git::find(&wt_dir).unwrap();
    assert_ne!(git.git_dir(), git.common_dir());
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let packed_path = git.common_dir().join("packed-refs");
    assert!(packed_path.is_file());

    // Pure branch update: syncs loose ref under common_dir, skips unchanged packed-refs.
    file_sync_log::take();
    let update = [RefUpdate {
        name: b"refs/heads/feat".to_vec(),
        new: Some(first.clone()),
        old: Some(second),
    }];
    transaction(&cfg, &git, &update, None, "linked worktree update").unwrap();
    let synced = file_sync_log::take();
    assert!(
        synced.contains(&git.common_dir().join("refs/heads/feat")),
        "updated loose ref under common_dir must be fsynced: {synced:?}"
    );
    assert!(
        !synced.contains(&packed_path),
        "unchanged common_dir/packed-refs must not be fsynced on pure branch update: {synced:?}"
    );
    assert!(
        !synced.iter().any(|p| p.starts_with(git.git_dir())),
        "pure branch update must not fsync files under git_dir: {synced:?}"
    );

    // Packed ref deletion: syncs common_dir/packed-refs.
    file_sync_log::take();
    let delete = [RefUpdate {
        name: b"refs/heads/other".to_vec(),
        new: None,
        old: Some(first),
    }];
    transaction(&cfg, &git, &delete, None, "linked worktree delete").unwrap();
    let synced = file_sync_log::take();
    assert!(
        synced.contains(&packed_path),
        "common_dir/packed-refs must be fsynced on ref deletion: {synced:?}"
    );

    // Recovery flush_barriers without snapshot: syncs common_dir/packed-refs,
    // common_dir loose ref, and git_dir/HEAD.
    file_sync_log::take();
    flush_barriers(&cfg, &git, [b"refs/heads/feat".as_slice()], true).unwrap();
    let synced = file_sync_log::take();
    assert!(
        synced.contains(&packed_path),
        "recovery flush_barriers must fsync common_dir/packed-refs: {synced:?}"
    );
    assert!(
        synced.contains(&git.common_dir().join("refs/heads/feat")),
        "recovery flush_barriers must fsync common_dir loose ref: {synced:?}"
    );
    assert!(
        synced.contains(&git.git_dir().join("HEAD")),
        "recovery flush_barriers must fsync git_dir/HEAD: {synced:?}"
    );
}

fn reftable_entries(reftable_dir: &Path) -> BTreeSet<OsString> {
    fs::read_dir(reftable_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name())
        .filter(|name| name != OsStr::new("tables.list"))
        .collect()
}

#[test]
fn linked_worktree_reftable_barriers_sync_common_and_worktree_reftables() {
    if !git_version_at_least(2, 45) {
        eprintln!(
            "skipping linked-worktree reftable barrier test: installed git is older than 2.45"
        );
        return;
    }

    let scratch = init_repo(
        "linked-worktree-reftable-barriers",
        &["--ref-format=reftable"],
    );
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "a.txt", "second");
    git_ok(&scratch, &["branch", "feat", &hex::encode(second.bytes())]);

    let wt_dir = scratch.work.parent().unwrap().join("linked-reftable-wt");
    git_ok(
        &scratch,
        &["worktree", "add", "-q", wt_dir.to_str().unwrap(), "feat"],
    );

    let git = Git::find(&wt_dir).unwrap();
    assert_ne!(git.git_dir(), git.common_dir());
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);

    let common_reftable = git.common_dir().join("reftable");
    let worktree_reftable = git.git_dir().join("reftable");
    assert!(common_reftable.join("tables.list").is_file());
    assert!(worktree_reftable.join("tables.list").is_file());

    // 1. Shared ref update without HEAD update: syncs common_dir/reftable, skips unchanged
    //    historical tables, and does not sync git_dir/reftable.
    let before_common = reftable_entries(&common_reftable);
    assert!(!before_common.is_empty());

    file_sync_log::take();
    let update = [RefUpdate {
        name: b"refs/heads/feat".to_vec(),
        new: Some(first.clone()),
        old: Some(second),
    }];
    transaction(&cfg, &git, &update, None, "linked reftable ref update").unwrap();
    let synced = file_sync_log::take();
    let after_common = reftable_entries(&common_reftable);

    assert!(
        synced.contains(&common_reftable.join("tables.list")),
        "common_dir/reftable/tables.list must be fsynced: {synced:?}"
    );
    for historical in before_common.intersection(&after_common) {
        let path = common_reftable.join(historical);
        assert!(
            !synced.contains(&path),
            "unchanged historical common reftable {path:?} must not be fsynced: {synced:?}"
        );
    }
    for created in after_common.difference(&before_common) {
        let path = common_reftable.join(created);
        assert!(
            synced.contains(&path),
            "newly created common reftable {path:?} must be fsynced: {synced:?}"
        );
    }
    assert!(
        !synced.iter().any(|p| p.starts_with(&worktree_reftable)),
        "shared ref update without HEAD change must not fsync git_dir/reftable: {synced:?}"
    );

    // 2. Per-worktree HEAD update without shared ref updates: syncs git_dir/reftable and
    //    git_dir/HEAD, skips unchanged historical worktree tables, and does not sync
    //    common_dir/reftable.
    let before_wt = reftable_entries(&worktree_reftable);
    assert!(!before_wt.is_empty());

    file_sync_log::take();
    let head_update = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/feat".to_vec()),
        new: HeadState::Detached(first),
    };
    transaction(
        &cfg,
        &git,
        &[],
        Some(&head_update),
        "linked reftable HEAD detach",
    )
    .unwrap();
    let synced = file_sync_log::take();
    let after_wt = reftable_entries(&worktree_reftable);

    assert!(
        synced.contains(&worktree_reftable.join("tables.list")),
        "git_dir/reftable/tables.list must be fsynced on HEAD update: {synced:?}"
    );
    assert!(
        synced.contains(&git.git_dir().join("HEAD")),
        "git_dir/HEAD must be fsynced on HEAD update: {synced:?}"
    );
    for historical in before_wt.intersection(&after_wt) {
        let path = worktree_reftable.join(historical);
        assert!(
            !synced.contains(&path),
            "unchanged historical worktree reftable {path:?} must not be fsynced: {synced:?}"
        );
    }
    for created in after_wt.difference(&before_wt) {
        let path = worktree_reftable.join(created);
        assert!(
            synced.contains(&path),
            "newly created worktree reftable {path:?} must be fsynced: {synced:?}"
        );
    }
    assert!(
        !synced.iter().any(|p| p.starts_with(&common_reftable)),
        "per-worktree HEAD update must not fsync common_dir/reftable: {synced:?}"
    );

    // 3. Recovery flush_barriers without snapshot: syncs both common_dir/reftable and
    //    git_dir/reftable plus git_dir/HEAD.
    file_sync_log::take();
    flush_barriers(&cfg, &git, [b"refs/heads/feat".as_slice()], true).unwrap();
    let synced = file_sync_log::take();
    assert!(
        synced.contains(&common_reftable.join("tables.list")),
        "recovery flush_barriers must fsync common_dir/reftable/tables.list: {synced:?}"
    );
    for table in reftable_entries(&common_reftable) {
        assert!(
            synced.contains(&common_reftable.join(&table)),
            "recovery flush_barriers must fsync common_dir/reftable/{table:?}: {synced:?}"
        );
    }
    assert!(
        synced.contains(&worktree_reftable.join("tables.list")),
        "recovery flush_barriers must fsync git_dir/reftable/tables.list: {synced:?}"
    );
    for table in reftable_entries(&worktree_reftable) {
        assert!(
            synced.contains(&worktree_reftable.join(&table)),
            "recovery flush_barriers must fsync git_dir/reftable/{table:?}: {synced:?}"
        );
    }
    assert!(
        synced.contains(&git.git_dir().join("HEAD")),
        "recovery flush_barriers must fsync git_dir/HEAD: {synced:?}"
    );
}
