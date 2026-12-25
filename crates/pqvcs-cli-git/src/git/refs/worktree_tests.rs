#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::Path;
use std::process::Command;

use pqvcs_kernel::git::{HeadState, ObjectFormat};

use super::tests::{commit_file, git_ok, init_scratch, isolate, test_config, Scratch};
use super::{
    files_state_scan_count, read_head_and_commit, read_state_fallback,
    read_state_with_known_commits, reset_files_state_scan_count,
};
#[cfg(not(windows))]
use crate::git::binary::test_support::shell_quote;
use crate::git::binary::test_support::{fake_git, EnvGuard, TestDir};
use crate::git::binary::{find_on_path, Git};
use crate::git::config::RefStorage;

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

    let state = read_state_with_known_commits(git.git_dir(), &cfg, &git, None, None).unwrap();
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
    let feat_tip = super::parse_git_id(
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
    let detached = read_state_with_known_commits(git.git_dir(), &cfg, &git, None, None).unwrap();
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
