//! Integration tests for `ord branch {list, set, delete}` and `ord switch`,
//! local `.ord/head` state, `ord save` branch advancement, `ord undo`/`redo`,
//! `--dry-run`, `ordinality.cli.v1` JSON envelopes, and colocated Git sync.

use std::fs;
use std::process::Output;

use pqvcs_cli::head::{self, LocalHead};
use pqvcs_cli::repo::{LockMode, Repo};

use pqvcs_cli_test_support::git::{
    colocated_repo, git_ok, git_text, ok_ord_in_process, run_ord_in_process,
    run_ord_in_process_with_env,
};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn run_ord(ord: &OrdHarness, args: &[&str]) -> Output {
    run_ord_in_process(ord, args)
}

fn read_local_head(ord: &OrdHarness) -> Option<LocalHead> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    head::read(&repo).unwrap()
}

#[test]
fn standalone_branch_and_switch_lifecycle() {
    let ord = OrdHarness::shared("branch-switch-standalone");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("app.txt"), b"base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base commit"]);

    // Invalid branch names are rejected.
    for bad in [
        "-leading-dash",
        "a..b",
        "has space",
        "bad.lock",
        "a//b",
        "HEAD",
        "@",
    ] {
        let out = run_ord(&ord, &["branch", "set", "--", bad]);
        assert_eq!(out.status.code(), Some(1), "expected {bad} to fail");
        assert!(
            stderr(&out).contains("invalid branch name"),
            "{bad}: {}",
            stderr(&out)
        );
    }

    // Pointing a branch at `@` is refused.
    let at_err = run_ord(&ord, &["branch", "set", "feat/at", "-r", "@"]);
    assert_eq!(at_err.status.code(), Some(1));
    assert!(
        stderr(&at_err).contains("working-copy"),
        "{}",
        stderr(&at_err)
    );

    // Create a branch at `@-` (default).
    let set_out = ok_ord_in_process(&ord, &["branch", "set", "feat/auth"]);
    assert!(
        stdout(&set_out).contains("created branch feat/auth"),
        "{}",
        stdout(&set_out)
    );

    // Path-prefix collisions are rejected in both directions.
    for colliding in ["feat", "feat/auth/sub"] {
        let out = run_ord(&ord, &["branch", "set", colliding]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected {colliding} to collide"
        );
        assert!(
            stderr(&out).contains("conflicts with existing branch"),
            "{colliding}: {}",
            stderr(&out)
        );
    }

    // Duplicate without --force fails.
    let dup = run_ord(&ord, &["branch", "set", "feat/auth"]);
    assert_eq!(dup.status.code(), Some(1));
    assert!(stderr(&dup).contains("already exists"), "{}", stderr(&dup));

    // Create and switch to a new feature branch.
    let sw_create = ok_ord_in_process(&ord, &["switch", "-c", "feat/payments"]);
    assert!(
        stdout(&sw_create).contains("switched to new branch feat/payments"),
        "{}",
        stdout(&sw_create)
    );
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feat/payments".to_vec()))
    );

    // `ord op show` displays branch deltas for the switch -c op.
    let latest_op = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = pqvcs_cli::ops::OpIndex::open_read_only(&repo).unwrap();
        idx.ops().last().unwrap().op_id.render()
    };
    let op_show = ok_ord_in_process(&ord, &["op", "show", &latest_op]);
    assert!(
        stdout(&op_show).contains("feat/payments"),
        "{}",
        stdout(&op_show)
    );

    // Editing and saving now advances `feat/payments`, leaving `main` at base.
    fs::write(ord.work().join("app.txt"), b"payments v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "add payments"]);

    let log_all = ok_ord_in_process(&ord, &["log", "--all"]);
    let log_text = stdout(&log_all);
    assert!(log_text.contains("feat/payments"), "{log_text}");
    assert!(log_text.contains("main"), "{log_text}");
    assert!(log_text.contains("add payments"), "{log_text}");
    assert!(log_text.contains("base commit"), "{log_text}");

    // `ord branch list` marks the active branch with `* `.
    let list_out = ok_ord_in_process(&ord, &["branch", "list"]);
    let list_text = stdout(&list_out);
    assert!(list_text.contains("* feat/payments"), "{list_text}");
    assert!(list_text.contains("  main"), "{list_text}");
    assert!(list_text.contains("  feat/auth"), "{list_text}");

    // Moving an existing branch with `--force` works.
    let move_out = ok_ord_in_process(
        &ord,
        &[
            "branch",
            "set",
            "feat/auth",
            "-r",
            "feat/payments",
            "--force",
        ],
    );
    assert!(
        stdout(&move_out).contains("moved branch feat/auth"),
        "{}",
        stdout(&move_out)
    );

    // Deleting the currently active branch without `--force` is refused.
    let del_active = run_ord(&ord, &["branch", "delete", "feat/payments"]);
    assert_eq!(del_active.status.code(), Some(1));
    assert!(
        stderr(&del_active).contains("currently active branch"),
        "{}",
        stderr(&del_active)
    );

    // Deleting the active branch with `--force` succeeds and detaches HEAD.
    let del_force = ok_ord_in_process(&ord, &["branch", "delete", "feat/payments", "--force"]);
    assert!(
        stdout(&del_force).contains("HEAD is now detached"),
        "{}",
        stdout(&del_force)
    );
    assert_eq!(read_local_head(&ord), Some(LocalHead::Detached));

    // Saving while detached does not advance `main` or `feat/auth`.
    fs::write(ord.work().join("app.txt"), b"detached work\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "detached commit"]);
    let show_main = ok_ord_in_process(&ord, &["file", "show", "-r", "main", "app.txt"]);
    assert_eq!(stdout(&show_main), "base\n");
    let show_auth = ok_ord_in_process(&ord, &["file", "show", "-r", "feat/auth", "app.txt"]);
    assert_eq!(stdout(&show_auth), "payments v1\n");

    // Switching back to `main` restores `main`'s working tree and attaches HEAD.
    let sw_main = ok_ord_in_process(&ord, &["switch", "main"]);
    assert!(
        stdout(&sw_main).contains("switched to branch main"),
        "{}",
        stdout(&sw_main)
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("app.txt")).unwrap(),
        "base\n"
    );
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"main".to_vec()))
    );

    // Deleting a non-active branch succeeds without `--force`.
    let del_auth = ok_ord_in_process(&ord, &["branch", "delete", "feat/auth"]);
    assert!(
        stdout(&del_auth).contains("deleted branch feat/auth"),
        "{}",
        stdout(&del_auth)
    );

    // Repository verifies cleanly offline.
    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn undo_and_redo_restore_branches_working_tree_and_head() {
    let ord = OrdHarness::shared("branch-switch-undo");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("file.txt"), b"main-v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "main v1"]);

    // 1. Undo/redo `ord branch set`.
    ok_ord_in_process(&ord, &["branch", "set", "topic"]);
    assert!(stdout(&ok_ord_in_process(&ord, &["branch", "list"])).contains("topic"));
    ok_ord_in_process(&ord, &["undo"]);
    assert!(!stdout(&ok_ord_in_process(&ord, &["branch", "list"])).contains("topic"));
    ok_ord_in_process(&ord, &["redo"]);
    assert!(stdout(&ok_ord_in_process(&ord, &["branch", "list"])).contains("topic"));

    // 2. Switch to `topic`, advance it, then edit unsaved file and switch back to `main`.
    ok_ord_in_process(&ord, &["switch", "topic"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"topic".to_vec()))
    );
    fs::write(ord.work().join("file.txt"), b"topic-v2\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "topic v2"]);

    // Make an unsaved edit before switching back to `main`: default switch refuses, `--discard` succeeds.
    fs::write(ord.work().join("file.txt"), b"topic-unsaved\n").unwrap();
    let refused = run_ord(&ord, &["switch", "main"]);
    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(
        fs::read_to_string(ord.work().join("file.txt")).unwrap(),
        "topic-unsaved\n"
    );
    ok_ord_in_process(&ord, &["switch", "main", "--discard"]);
    assert_eq!(
        fs::read_to_string(ord.work().join("file.txt")).unwrap(),
        "main-v1\n"
    );
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"main".to_vec()))
    );

    // Undo `ord switch main`: restores working tree (including snapshotted edits) and `.ord/head`.
    ok_ord_in_process(&ord, &["undo"]);
    assert_eq!(
        fs::read_to_string(ord.work().join("file.txt")).unwrap(),
        "topic-unsaved\n"
    );
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"topic".to_vec()))
    );

    // Redo restores `main` and its working tree.
    ok_ord_in_process(&ord, &["redo"]);
    assert_eq!(
        fs::read_to_string(ord.work().join("file.txt")).unwrap(),
        "main-v1\n"
    );
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"main".to_vec()))
    );

    // 3. Undo `ord switch -c temp` removes `temp` and restores `.ord/head` to `main`.
    ok_ord_in_process(&ord, &["switch", "-c", "temp"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"temp".to_vec()))
    );
    ok_ord_in_process(&ord, &["undo"]);
    assert!(!stdout(&ok_ord_in_process(&ord, &["branch", "list"])).contains("temp"));
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"main".to_vec()))
    );

    // 4. Undo `ord branch delete --force` restores the deleted active branch AND `.ord/head`.
    ok_ord_in_process(&ord, &["switch", "topic"]);
    ok_ord_in_process(&ord, &["branch", "delete", "topic", "--force"]);
    assert_eq!(read_local_head(&ord), Some(LocalHead::Detached));
    ok_ord_in_process(&ord, &["undo"]);
    assert!(stdout(&ok_ord_in_process(&ord, &["branch", "list"])).contains("* topic"));
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"topic".to_vec()))
    );

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn switch_dry_run_and_json_envelopes() {
    let ord = OrdHarness::shared("branch-switch-dry-run-json");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("hello.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "v1"]);

    let set_json = ok_ord_in_process(&ord, &["branch", "set", "feat/x", "--json"]);
    let set_text = stdout(&set_json);
    assert!(
        set_text.contains("\"schema\":\"ordinality.cli.v1\""),
        "{set_text}"
    );
    assert!(
        set_text.contains("\"command\":\"branch set\""),
        "{set_text}"
    );
    assert!(set_text.contains("\"name\":\"feat/x\""), "{set_text}");
    assert!(set_text.contains("\"created\":true"), "{set_text}");

    let sw_json = ok_ord_in_process(&ord, &["switch", "feat/x", "--json"]);
    let sw_text = stdout(&sw_json);
    assert!(
        sw_text.contains("\"schema\":\"ordinality.cli.v1\""),
        "{sw_text}"
    );
    assert!(sw_text.contains("\"command\":\"switch\""), "{sw_text}");
    assert!(sw_text.contains("\"dry_run\":false"), "{sw_text}");
    assert!(sw_text.contains("\"branch\":\"feat/x\""), "{sw_text}");

    fs::write(ord.work().join("hello.txt"), b"v2-on-feat\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "v2"]);

    let list_json = ok_ord_in_process(&ord, &["branch", "list", "--json"]);
    let list_text = stdout(&list_json);
    assert!(
        list_text.contains("\"schema\":\"ordinality.cli.v1\""),
        "{list_text}"
    );
    assert!(
        list_text.contains("\"command\":\"branch list\""),
        "{list_text}"
    );
    assert!(list_text.contains("\"branch\":\"feat/x\""), "{list_text}");
    assert!(list_text.contains("\"active\":true"), "{list_text}");

    // Snapshot `.ord/oplog`, `.ord/head`, and working copy before dry-run.
    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();
    let head_before = fs::read(ord.work().join(".ord/head")).unwrap();
    let file_before = fs::read(ord.work().join("hello.txt")).unwrap();

    let dry_text = stdout(&ok_ord_in_process(&ord, &["switch", "main", "--dry-run"]));
    assert!(
        dry_text.contains("would switch to branch main"),
        "{dry_text}"
    );
    assert!(dry_text.contains("revert hello.txt"), "{dry_text}");

    let dry_json = stdout(&ok_ord_in_process(
        &ord,
        &["switch", "main", "--dry-run", "--json"],
    ));
    assert!(
        dry_json.contains("\"schema\":\"ordinality.cli.v1\""),
        "{dry_json}"
    );
    assert!(dry_json.contains("\"command\":\"switch\""), "{dry_json}");
    assert!(dry_json.contains("\"dry_run\":true"), "{dry_json}");
    assert!(dry_json.contains("\"path\":\"hello.txt\""), "{dry_json}");

    // Dry-run must not mutate `.ord/` or the working copy.
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );
    assert_eq!(fs::read(ord.work().join(".ord/head")).unwrap(), head_before);
    assert_eq!(fs::read(ord.work().join("hello.txt")).unwrap(), file_before);

    // JSON error envelope on invalid command invocation.
    let err_json = run_ord(&ord, &["switch", "nonexistent", "--json"]);
    assert_eq!(err_json.status.code(), Some(1));
    assert!(
        stderr(&err_json).contains("\"ok\":false"),
        "{}",
        stderr(&err_json)
    );
    assert!(
        stderr(&err_json).contains("\"kind\":\"switch_error\""),
        "{}",
        stderr(&err_json)
    );

    let del_json = ok_ord_in_process(&ord, &["branch", "delete", "main", "--json"]);
    let del_text = stdout(&del_json);
    assert!(
        del_text.contains("\"command\":\"branch delete\""),
        "{del_text}"
    );
    assert!(del_text.contains("\"name\":\"main\""), "{del_text}");
}

#[test]
fn colocated_git_switch_and_branch_sync_without_parked_commits() {
    let ord = colocated_repo("branch-switch-colocated");

    fs::write(ord.work().join("code.txt"), b"main-v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "main v1"]);

    // Create and switch to `feat/ui` via `ord switch -c`.
    ok_ord_in_process(&ord, &["switch", "-c", "feat/ui"]);
    assert_eq!(
        git_text(&ord, &["symbolic-ref", "HEAD"]).trim(),
        "refs/heads/feat/ui"
    );
    assert!(
        git_text(&ord, &["for-each-ref", "refs/ord/parked/"])
            .trim()
            .is_empty(),
        "no parked commits should be created"
    );

    // Save a commit on `feat/ui`.
    fs::write(ord.work().join("code.txt"), b"ui-v2\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "ui change"]);
    assert_eq!(
        git_text(&ord, &["symbolic-ref", "HEAD"]).trim(),
        "refs/heads/feat/ui"
    );

    // Switch back to `main` via `ord switch main`.
    ok_ord_in_process(&ord, &["switch", "main"]);
    assert_eq!(
        fs::read_to_string(ord.work().join("code.txt")).unwrap(),
        "main-v1\n"
    );
    assert_eq!(
        git_text(&ord, &["symbolic-ref", "HEAD"]).trim(),
        "refs/heads/main"
    );
    let git_status = git_text(&ord, &["status", "--short", "--branch"]);
    assert!(
        git_status.starts_with("## main"),
        "unexpected git status: {git_status}"
    );
    assert_eq!(
        git_status.lines().count(),
        1,
        "working tree should be clean in git status: {git_status}"
    );
    assert!(
        git_text(&ord, &["for-each-ref", "refs/ord/parked/"])
            .trim()
            .is_empty(),
        "ord switch must not create parked commits"
    );

    // Undo `ord switch main` restores Git HEAD to `feat/ui` and its working tree.
    ok_ord_in_process(&ord, &["undo"]);
    assert_eq!(
        git_text(&ord, &["symbolic-ref", "HEAD"]).trim(),
        "refs/heads/feat/ui"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("code.txt")).unwrap(),
        "ui-v2\n"
    );

    // Active Git merge refuses `ord switch` without `--force`.
    let head_sha = git_text(&ord, &["rev-parse", "HEAD"]).trim().to_owned();
    let merge_head = ord.work().join(".git/MERGE_HEAD");
    fs::write(&merge_head, format!("{head_sha}\n")).unwrap();
    let blocked = run_ord(&ord, &["switch", "main"]);
    assert_eq!(blocked.status.code(), Some(1));
    assert!(
        stderr(&blocked).contains("merge is in progress"),
        "{}",
        stderr(&blocked)
    );
    fs::remove_file(&merge_head).unwrap();

    // `ord switch --detach main` detaches Git HEAD.
    ok_ord_in_process(&ord, &["switch", "--detach", "main"]);
    assert_eq!(read_local_head(&ord), Some(LocalHead::Detached));
    let sym = std::process::Command::new("git")
        .current_dir(ord.work())
        .args(["symbolic-ref", "HEAD"])
        .output()
        .unwrap();
    assert!(!sym.status.success(), "Git HEAD should be detached");

    // Deleting a branch in Git and switching in Git reconciles `.ord/head` on import.
    ok_ord_in_process(&ord, &["switch", "feat/ui"]);
    git_ok(&ord, &["checkout", "-q", "main"]);
    git_ok(&ord, &["branch", "-D", "feat/ui"]);
    ok_ord_in_process(&ord, &["status"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"main".to_vec()))
    );

    // `ord branch delete` removes the ref in Git too.
    ok_ord_in_process(&ord, &["branch", "set", "temp-del"]);
    assert!(!git_text(&ord, &["for-each-ref", "refs/heads/temp-del"])
        .trim()
        .is_empty());
    ok_ord_in_process(&ord, &["branch", "delete", "temp-del"]);
    assert!(git_text(&ord, &["for-each-ref", "refs/heads/temp-del"])
        .trim()
        .is_empty());

    ok_ord_in_process(&ord, &["verify"]);
}

fn ord_without_git(ord: &OrdHarness, args: &[&str]) -> Output {
    let missing_git = std::env::temp_dir().join("ord-nonexistent-git-binary");
    let out = run_ord_in_process_with_env(
        ord,
        &ord.work(),
        args,
        &[("ORD_GIT", Some(missing_git.as_os_str()))],
    );
    assert!(out.status.success(), "ord {args:?}: {out:?}");
    out
}

#[test]
fn colocated_drift_preserves_local_head_and_reattaches_git_head_on_export() {
    let ord = colocated_repo("branch-drift-preserves-head");

    fs::write(ord.work().join("code.txt"), b"main-v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "main v1"]);

    ok_ord_in_process(&ord, &["switch", "-c", "feature"]);
    fs::write(ord.work().join("feat.txt"), b"feat-v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "feat v1"]);

    // Return to `main` so the sync point has Git HEAD on `main`.
    ok_ord_in_process(&ord, &["switch", "main"]);
    assert_eq!(
        git_text(&ord, &["symbolic-ref", "HEAD"]).trim(),
        "refs/heads/main"
    );

    // Ordinality switches to and commits on `feature` while the Git bridge is offline.
    ord_without_git(&ord, &["switch", "feature"]);
    fs::write(ord.work().join("feat.txt"), b"feat-v2\n").unwrap();
    ord_without_git(&ord, &["save", "-m", "feat v2"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feature".to_vec()))
    );

    // Meanwhile Git advances `main` independently (creating HEAD drift).
    fs::write(ord.work().join("main-only.txt"), b"main-v2\n").unwrap();
    git_ok(&ord, &["add", "main-only.txt"]);
    git_ok(&ord, &["commit", "-m", "main drift"]);

    // Colocated import must preserve `.ord/head` as `Attached("feature")`.
    ok_ord_in_process(&ord, &["status"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feature".to_vec()))
    );

    // Subsequent export attaches Git HEAD to `refs/heads/feature`.
    ok_ord_in_process(&ord, &["git", "sync"]);
    assert_eq!(
        git_text(&ord, &["symbolic-ref", "HEAD"]).trim(),
        "refs/heads/feature"
    );
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feature".to_vec()))
    );

    // A later `ord save` advances `feature` rather than detaching or moving `main`.
    fs::write(ord.work().join("feat.txt"), b"feat-v3\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "feat v3"]);
    assert_eq!(
        git_text(&ord, &["symbolic-ref", "HEAD"]).trim(),
        "refs/heads/feature"
    );
    assert_eq!(
        git_text(&ord, &["log", "-1", "--format=%s", "refs/heads/feature"]).trim(),
        "feat v3"
    );

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn colocated_unrelated_git_ref_update_preserves_local_head() {
    let ord = colocated_repo("branch-unrelated-ref-head");

    fs::write(ord.work().join("code.txt"), b"main-v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "main v1"]);

    // Ordinality creates and advances `feature` without exporting to Git, so
    // Git HEAD stays on `main` (matching the last sync point).
    ord_without_git(&ord, &["switch", "-c", "feature"]);
    fs::write(ord.work().join("feat.txt"), b"feat-v1\n").unwrap();
    ord_without_git(&ord, &["save", "-m", "feat v1"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feature".to_vec()))
    );

    // Git creates a tag and a non-HEAD branch without moving Git HEAD.
    git_ok(&ord, &["tag", "v1.0"]);
    git_ok(&ord, &["branch", "side-branch"]);

    // Import runs for the new Git refs, but `git_head_changed` is false, so
    // `.ord/head` must remain attached to `feature`.
    ok_ord_in_process(&ord, &["status"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feature".to_vec()))
    );

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn colocated_same_commit_git_switch_and_detach_update_local_head() {
    let ord = colocated_repo("branch-same-commit-switch");

    fs::write(ord.work().join("code.txt"), b"main-v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "main v1"]);
    ok_ord_in_process(&ord, &["branch", "set", "other"]);
    ok_ord_in_process(&ord, &["switch", "main"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"main".to_vec()))
    );

    // Switching in Git to another branch pointing at the same commit must
    // adopt Git HEAD and update `.ord/head`.
    git_ok(&ord, &["switch", "-q", "other"]);
    ok_ord_in_process(&ord, &["status"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"other".to_vec()))
    );

    // Detaching Git HEAD at the same commit must also update `.ord/head`.
    git_ok(&ord, &["checkout", "-q", "--detach"]);
    ok_ord_in_process(&ord, &["status"]);
    assert_eq!(read_local_head(&ord), Some(LocalHead::Detached));

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn colocated_deleted_branch_during_non_adopting_import_reconciles_local_head() {
    let ord = colocated_repo("branch-deleted-drift-reconcile");

    fs::write(ord.work().join("code.txt"), b"main-v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "main v1"]);

    ok_ord_in_process(&ord, &["switch", "-c", "feature"]);
    fs::write(ord.work().join("feat.txt"), b"feat-v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "feat v1"]);

    // Return to `main` so Git HEAD is on `main` while `feature` points to `feat v1`.
    ok_ord_in_process(&ord, &["switch", "main"]);

    // Ordinality switches to `feature` while Git bridge is offline (so `working_copy`
    // parent is `feat v1` and `.ord/head` is `Attached("feature")`, while Git HEAD
    // remains on `main`).
    ord_without_git(&ord, &["switch", "feature"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feature".to_vec()))
    );

    // Git deletes `feature` without moving Git HEAD (`git_head_changed == false`).
    git_ok(&ord, &["branch", "-D", "feature"]);

    // Non-adopting import removes `feature` from `prepared.view` while keeping
    // `working_copy` on `feat v1`, so `.ord/head` must reconcile to `Detached`
    // rather than remaining a dangling `Attached("feature")`.
    ok_ord_in_process(&ord, &["status"]);
    assert_eq!(read_local_head(&ord), Some(LocalHead::Detached));

    // Undoing the `GIT_IMPORT` op restores the recorded `.ord/head` transition.
    ok_ord_in_process(&ord, &["undo"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feature".to_vec()))
    );

    ok_ord_in_process(&ord, &["verify"]);
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[test]
fn branch_presentation_styling_time_quiet_escaping_and_json_parity() {
    let ord = OrdHarness::shared("branch-presentation");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("app.txt"), b"v1\n").unwrap();
    let hostile_desc = "desc \x1b[31mred\nline";
    ok_ord_in_process(&ord, &["save", "-m", hostile_desc]);
    ok_ord_in_process(&ord, &["branch", "set", "feat/styled"]);

    // `--color=always` emits ANSI SGR and matches `--color=never` after stripping.
    let colored = ok_ord_in_process(
        &ord,
        &[
            "--color=always",
            "--time=utc",
            "--no-pager",
            "branch",
            "list",
        ],
    );
    let plain = ok_ord_in_process(
        &ord,
        &[
            "--color=never",
            "--time=utc",
            "--no-pager",
            "branch",
            "list",
        ],
    );
    let colored_text = stdout(&colored);
    let plain_text = stdout(&plain);
    assert!(
        colored_text.contains("\x1b[1;32m*\x1b[0m"),
        "{colored_text:?}"
    );
    assert!(colored_text.contains("\x1b[1;36m"), "{colored_text:?}");
    assert!(colored_text.contains("\x1b[1;35m"), "{colored_text:?}");
    assert!(colored_text.contains("\x1b[1;34m"), "{colored_text:?}");
    assert!(colored_text.contains("\x1b[36m"), "{colored_text:?}");
    assert!(!plain_text.contains('\x1b'), "{plain_text:?}");
    assert_eq!(strip_ansi(&colored_text), plain_text);
    // Untrusted control bytes in descriptions are escaped before styling.
    assert!(
        plain_text.contains("desc \\x1b[31mred\\x0aline"),
        "{plain_text}"
    );

    // `--time=relative` vs `--time=utc`.
    let rel = stdout(&ok_ord_in_process(
        &ord,
        &["--color=never", "--time=relative", "branch", "list"],
    ));
    assert!(rel.contains("just now") || rel.contains("ago"), "{rel}");
    assert!(
        plain_text.contains('T') && plain_text.contains('Z'),
        "{plain_text}"
    );

    // `--quiet` suppresses list stdout.
    let quiet_list = ok_ord_in_process(&ord, &["--quiet", "branch", "list"]);
    assert!(stdout(&quiet_list).is_empty(), "{}", stdout(&quiet_list));

    // Mutation styling parity and `--quiet` suppression of stdout and snapshot warnings.
    let set_colored = ok_ord_in_process(&ord, &["--color=always", "branch", "set", "feat/color"]);
    let set_colored_text = stdout(&set_colored);
    assert!(
        set_colored_text.contains("\x1b[1;32mcreated\x1b[0m"),
        "{set_colored_text:?}"
    );
    assert!(
        strip_ansi(&set_colored_text).contains("created branch feat/color -> "),
        "{set_colored_text:?}"
    );

    // Trigger a snapshot warning via a tracked directory turned into a nested `.git` repo.
    fs::create_dir_all(ord.work().join("nested")).unwrap();
    fs::write(ord.work().join("nested/keep.txt"), b"x\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "track nested"]);
    fs::create_dir_all(ord.work().join("nested/.git")).unwrap();
    let warn_normal = ok_ord_in_process(&ord, &["branch", "set", "feat/warn"]);
    assert!(
        stderr(&warn_normal).contains("ord: warning:"),
        "{}",
        stderr(&warn_normal)
    );
    let warn_quiet = ok_ord_in_process(&ord, &["--quiet", "branch", "delete", "feat/warn"]);
    assert!(stdout(&warn_quiet).is_empty(), "{}", stdout(&warn_quiet));
    assert!(stderr(&warn_quiet).is_empty(), "{}", stderr(&warn_quiet));

    // `--json` output stays uncolored even with `--color=always`.
    let json_colored = stdout(&ok_ord_in_process(
        &ord,
        &["--color=always", "branch", "list", "--json"],
    ));
    let json_plain = stdout(&ok_ord_in_process(
        &ord,
        &["--color=never", "branch", "list", "--json"],
    ));
    assert!(!json_colored.contains('\x1b'), "{json_colored:?}");
    assert_eq!(json_colored, json_plain);
}

#[test]
fn single_file_switch_appends_wc_state_journal_without_rewriting_base() {
    let ord = OrdHarness::shared("switch-delta-journal");
    ok_ord_in_process(&ord, &["init", "--no-git"]);
    for i in 0..60usize {
        fs::write(
            ord.work().join(format!("f{i:03}.txt")),
            format!("v1-{i:03}\n"),
        )
        .unwrap();
    }
    ok_ord_in_process(&ord, &["save", "-m", "v1"]);
    ok_ord_in_process(&ord, &["switch", "-c", "v2"]);
    fs::write(ord.work().join("f000.txt"), b"v2-000\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "v2"]);

    let base_path = ord.work().join(".ord/wc-state");
    let jpath = ord.work().join(".ord/wc-state.journal");
    let base_bytes = fs::read(&base_path).unwrap();
    let jlen_before = fs::metadata(&jpath).map(|m| m.len()).unwrap_or(0);

    ok_ord_in_process(&ord, &["switch", "main"]);
    assert_eq!(fs::read(ord.work().join("f000.txt")).unwrap(), b"v1-000\n");
    assert_eq!(
        fs::read(&base_path).unwrap(),
        base_bytes,
        "single-file ord switch must not rewrite base .ord/wc-state"
    );
    assert!(
        jpath.exists(),
        "single-file ord switch must keep/append .ord/wc-state.journal"
    );
    assert!(
        fs::metadata(&jpath).unwrap().len() > jlen_before,
        "single-file ord switch must append a delta frame to .ord/wc-state.journal"
    );
    ok_ord_in_process(&ord, &["status"]);
    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn branch_list_shared_revisions_head_states_warning_and_upstream_json_parity() {
    let ord = colocated_repo("branch-list-shared-rev");
    fs::write(ord.work().join("app.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "shared commit"]);

    // Point multiple branches at the same revision as `main`, plus one on a second revision.
    ok_ord_in_process(&ord, &["branch", "set", "alias/a"]);
    ok_ord_in_process(&ord, &["branch", "set", "alias/b"]);
    ok_ord_in_process(&ord, &["switch", "-c", "other"]);
    fs::write(ord.work().join("app.txt"), b"v2\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "other commit"]);
    ok_ord_in_process(&ord, &["switch", "main"]);

    // Configure an upstream tracking branch for `main`.
    let main_sha = git_text(&ord, &["rev-parse", "refs/heads/main"])
        .trim()
        .to_owned();
    git_ok(&ord, &["update-ref", "refs/remotes/origin/main", &main_sha]);
    git_ok(
        &ord,
        &[
            "config",
            "remote.origin.url",
            "https://example.invalid/repo.git",
        ],
    );
    git_ok(
        &ord,
        &[
            "config",
            "remote.origin.fetch",
            "+refs/heads/*:refs/remotes/origin/*",
        ],
    );
    git_ok(&ord, &["config", "branch.main.remote", "origin"]);
    git_ok(&ord, &["config", "branch.main.merge", "refs/heads/main"]);

    // Attached HEAD: human (`-v`) and `--json` parity.
    let human = stdout(&ok_ord_in_process(
        &ord,
        &["--color=never", "branch", "list", "-v"],
    ));
    assert!(human.contains("* main"), "{human}");
    assert!(human.contains("[origin/main]"), "{human}");
    assert!(human.contains("  alias/a"), "{human}");
    assert!(human.contains("  alias/b"), "{human}");
    assert!(human.contains("  other"), "{human}");
    assert_eq!(human.matches("shared commit").count(), 3, "{human}");
    assert_eq!(human.matches("other commit").count(), 1, "{human}");

    let attached_json = stdout(&ok_ord_in_process(&ord, &["branch", "list", "--json"]));
    assert!(
        attached_json.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"branch list\",\"ok\":true,\"data\":{\"head\":{\"state\":\"attached\",\"branch\":\"main\"},\"branches\":["
        ),
        "{attached_json}"
    );
    assert!(
        attached_json.contains(
            "\"upstream\":{\"name\":\"origin/main\",\"ahead\":0,\"behind\":0,\"gone\":false}"
        ),
        "{attached_json}"
    );
    assert!(!attached_json.contains("\"warning\":"), "{attached_json}");
    let marker = "\"name\":\"alias/a\",";
    let rest = &attached_json[attached_json.find(marker).expect("alias/a entry") + marker.len()..];
    let shared_ids = &rest[..rest.find(",\"active\":").expect("active field")];
    assert_eq!(
        attached_json.matches(shared_ids).count(),
        3,
        "{attached_json}"
    );

    // Detached HEAD: `head.state == "detached"`, `head.branch == null`, no active marker.
    ok_ord_in_process(&ord, &["switch", "--detach", "main"]);
    let detached_human = stdout(&ok_ord_in_process(
        &ord,
        &["--color=never", "branch", "list"],
    ));
    assert!(!detached_human.contains("* "), "{detached_human}");
    assert_eq!(
        detached_human.matches("shared commit").count(),
        3,
        "{detached_human}"
    );

    let detached_json = stdout(&ok_ord_in_process(&ord, &["branch", "list", "--json"]));
    assert!(
        detached_json.contains("\"head\":{\"state\":\"detached\",\"branch\":null},\"branches\":["),
        "{detached_json}"
    );
    assert!(
        !detached_json.contains("\"active\":true"),
        "{detached_json}"
    );
    assert!(!detached_json.contains("\"warning\":"), "{detached_json}");

    // Corrupt `.ord/head`: emits `warning` after `branches` in JSON and stderr warning in human mode.
    fs::write(ord.work().join(".ord/head"), b"corrupt-head-bytes").unwrap();
    let warn_human = ok_ord_in_process(&ord, &["--color=never", "branch", "list"]);
    assert!(
        stderr(&warn_human).contains("showing local branches without an active marker"),
        "{}",
        stderr(&warn_human)
    );
    assert_eq!(
        stdout(&warn_human).matches("shared commit").count(),
        3,
        "{}",
        stdout(&warn_human)
    );

    let warn_json = stdout(&ok_ord_in_process(&ord, &["branch", "list", "--json"]));
    assert!(
        warn_json.contains("\"head\":{\"state\":\"detached\",\"branch\":null},\"branches\":["),
        "{warn_json}"
    );
    assert!(warn_json.contains("],\"warning\":\""), "{warn_json}");
    assert!(
        warn_json.contains("showing local branches without an active marker"),
        "{warn_json}"
    );
}
