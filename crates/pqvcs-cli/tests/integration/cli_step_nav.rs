//! Integration tests for `ord next`, `ord prev`, and `ord switch -`.

use std::fs;
use std::process::Output;

use pqvcs_cli::head::{self, LocalHead};
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};

use pqvcs_cli_test_support::git::{ok_ord_in_process, run_ord_in_process};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn run_ord(ord: &OrdHarness, args: &[&str]) -> Output {
    run_ord_in_process(ord, args)
}

fn read_local_head(ord: &OrdHarness) -> Option<LocalHead> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    head::read(&repo).unwrap()
}

fn op_count(ord: &OrdHarness) -> usize {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().len()
}

#[test]
fn linear_stack_prev_next_offsets_head_reattach_and_undo() {
    let ord = OrdHarness::shared("step-linear-stack");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    for (n, text) in [(1, "v1\n"), (2, "v2\n"), (3, "v3\n"), (4, "v4\n")] {
        fs::write(ord.work().join("f.txt"), text).unwrap();
        ok_ord_in_process(&ord, &["save", "-m", &format!("commit {n}")]);
    }
    // Create a unique branch on commit 2 so stepping onto commit 2 re-attaches.
    ok_ord_in_process(&ord, &["branch", "set", "mid", "-r", "@---"]);

    // Invalid offsets are rejected without mutating `.ord/`.
    let ops_before = op_count(&ord);
    for bad in [
        &["prev", "0"][..],
        &["prev", "-1"],
        &["next", "0"],
        &["next", "-2"],
    ] {
        let out = run_ord(&ord, bad);
        assert_eq!(out.status.code(), Some(1), "expected {bad:?} to fail");
        assert!(
            stderr(&out).contains("positive integer"),
            "{bad:?}: {}",
            stderr(&out)
        );
    }
    assert_eq!(op_count(&ord), ops_before);

    // Tip has no child -> `ord next` fails cleanly without mutating `.ord/`.
    let tip_err = run_ord(&ord, &["next"]);
    assert_eq!(tip_err.status.code(), Some(1));
    assert!(
        stderr(&tip_err).contains("no child revision"),
        "{}",
        stderr(&tip_err)
    );
    assert_eq!(op_count(&ord), ops_before);

    // `ord prev` steps from commit 4 to commit 3 (no branch -> detached).
    let prev1 = ok_ord_in_process(&ord, &["prev"]);
    assert!(
        stdout(&prev1).contains("HEAD is now detached"),
        "{}",
        stdout(&prev1)
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("f.txt")).unwrap(),
        "v3\n"
    );
    assert_eq!(read_local_head(&ord), Some(LocalHead::Detached));

    // `ord prev` steps from commit 3 to commit 2 (unique branch `mid` -> attached).
    let prev2 = ok_ord_in_process(&ord, &["prev"]);
    assert!(
        stdout(&prev2).contains("switched to branch mid"),
        "{}",
        stdout(&prev2)
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("f.txt")).unwrap(),
        "v2\n"
    );
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"mid".to_vec()))
    );

    // `ord next 2` jumps from commit 2 to commit 4 (unique branch `main` -> attached).
    let next2 = ok_ord_in_process(&ord, &["next", "2"]);
    assert!(
        stdout(&next2).contains("switched to branch main"),
        "{}",
        stdout(&next2)
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("f.txt")).unwrap(),
        "v4\n"
    );
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"main".to_vec()))
    );

    // `ord undo` restores commit 2 and attached `mid`.
    ok_ord_in_process(&ord, &["undo"]);
    assert_eq!(
        fs::read_to_string(ord.work().join("f.txt")).unwrap(),
        "v2\n"
    );
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"mid".to_vec()))
    );

    // `ord redo` restores commit 4 and attached `main`.
    ok_ord_in_process(&ord, &["redo"]);
    assert_eq!(
        fs::read_to_string(ord.work().join("f.txt")).unwrap(),
        "v4\n"
    );
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"main".to_vec()))
    );

    // Add a second branch on commit 2 -> stepping to commit 2 detaches HEAD.
    ok_ord_in_process(&ord, &["branch", "set", "mid-dup", "-r", "@---"]);
    let prev_dup = ok_ord_in_process(&ord, &["prev", "2"]);
    assert!(
        stdout(&prev_dup).contains("HEAD is now detached"),
        "{}",
        stdout(&prev_dup)
    );
    assert_eq!(read_local_head(&ord), Some(LocalHead::Detached));

    // Step to root (commit 1), then verify `ord prev` at root fails cleanly.
    ok_ord_in_process(&ord, &["prev"]);
    assert_eq!(
        fs::read_to_string(ord.work().join("f.txt")).unwrap(),
        "v1\n"
    );
    let ops_at_root = op_count(&ord);
    let root_err = run_ord(&ord, &["prev"]);
    assert_eq!(root_err.status.code(), Some(1));
    assert!(
        stderr(&root_err).contains("no parent"),
        "{}",
        stderr(&root_err)
    );
    assert_eq!(op_count(&ord), ops_at_root);
}

#[test]
fn fork_and_merge_refuse_with_candidate_list_without_mutation() {
    let ord = OrdHarness::shared("step-fork-merge");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("base.txt"), "base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    // Create 6 child branches from base so `ord next` tests the 5-candidate cap.
    for i in 1..=6 {
        ok_ord_in_process(&ord, &["switch", "-c", &format!("child-{i}"), "-r", "main"]);
        fs::write(ord.work().join(format!("c{i}.txt")), format!("c{i}\n")).unwrap();
        ok_ord_in_process(&ord, &["save", "-m", &format!("child commit {i}")]);
    }

    // Switch back to `main` (which has 6 children) and run `ord next`.
    ok_ord_in_process(&ord, &["switch", "main"]);
    let ops_before_fork = op_count(&ord);
    let fork_err = run_ord(&ord, &["next"]);
    assert_eq!(fork_err.status.code(), Some(1));
    let fork_msg = stderr(&fork_err);
    assert!(fork_msg.contains("multiple children"), "{fork_msg}");
    assert!(fork_msg.contains("... and 1 more"), "{fork_msg}");
    assert!(fork_msg.contains("ord switch --detach <rev>"), "{fork_msg}");
    assert_eq!(op_count(&ord), ops_before_fork);

    // Create a merge commit from child-1 and child-2, then run `ord prev`.
    ok_ord_in_process(&ord, &["switch", "child-1"]);
    ok_ord_in_process(&ord, &["merge", "child-2", "-m", "merge c1 and c2"]);
    let ops_before_merge = op_count(&ord);
    let merge_err = run_ord(&ord, &["prev"]);
    assert_eq!(merge_err.status.code(), Some(1));
    let merge_msg = stderr(&merge_err);
    assert!(merge_msg.contains("multiple parents"), "{merge_msg}");
    assert!(
        merge_msg.contains("ord switch --detach <rev>"),
        "{merge_msg}"
    );
    assert_eq!(op_count(&ord), ops_before_merge);
}

#[test]
fn next_and_prev_conflict_traversal() {
    let ord = OrdHarness::shared("step-conflict");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("shared.txt"), "base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    // Create feature branch with a conflicting edit + a clean child on top.
    ok_ord_in_process(&ord, &["switch", "-c", "feat"]);
    fs::write(ord.work().join("shared.txt"), "feat side\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "feat edit"]);
    fs::write(ord.work().join("other.txt"), "clean child\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "feat clean child"]);

    // Advance `main` with a conflicting edit on `shared.txt`.
    ok_ord_in_process(&ord, &["switch", "main"]);
    fs::write(ord.work().join("shared.txt"), "main side\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "main edit"]);

    // Rebase `feat` stack onto `main`, preserving the conflict in `feat edit`.
    ok_ord_in_process(&ord, &["rebase", "-s", "feat-", "-d", "main"]);

    // From `main`, `ord next --conflict` jumps to the conflicted revision.
    ok_ord_in_process(&ord, &["switch", "main"]);
    ok_ord_in_process(&ord, &["next", "--conflict"]);
    assert_eq!(read_local_head(&ord), Some(LocalHead::Detached));
    let status_out = ok_ord_in_process(&ord, &["status"]);
    assert!(
        stdout(&status_out).contains("conflict") || stdout(&status_out).contains("shared.txt"),
        "{}",
        stdout(&status_out)
    );

    // From `feat` tip (clean child above conflict), `ord prev --conflict` jumps back to conflict.
    ok_ord_in_process(&ord, &["switch", "feat"]);
    ok_ord_in_process(&ord, &["prev", "--conflict"]);
    assert_eq!(read_local_head(&ord), Some(LocalHead::Detached));

    // From `main`, `ord prev --conflict` finds no conflicted ancestor and fails cleanly.
    ok_ord_in_process(&ord, &["switch", "main"]);
    let no_conflict_err = run_ord(&ord, &["prev", "--conflict"]);
    assert_eq!(no_conflict_err.status.code(), Some(1));
    assert!(
        stderr(&no_conflict_err).contains("no conflicted ancestor"),
        "{}",
        stderr(&no_conflict_err)
    );
}

#[test]
fn switch_dash_toggles_skips_deleted_and_supports_dry_run_json_undo() {
    let ord = OrdHarness::shared("switch-dash-lifecycle");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("app.txt"), "base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    // Before any switch, `ord switch -` fails cleanly.
    let no_hist = run_ord(&ord, &["switch", "-"]);
    assert_eq!(no_hist.status.code(), Some(1));
    assert!(
        stderr(&no_hist).contains("no previous branch"),
        "{}",
        stderr(&no_hist)
    );

    // Create and switch to `feat-a`, commit, then toggle back to `main` with `ord switch -`.
    ok_ord_in_process(&ord, &["switch", "-c", "feat-a"]);
    fs::write(ord.work().join("app.txt"), "feat-a\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "feat-a commit"]);

    // Dry-run + JSON on `ord switch -` does not mutate `.ord/`.
    let ops_before_dry = op_count(&ord);
    let dry_json = ok_ord_in_process(&ord, &["switch", "-", "--dry-run", "--json"]);
    let dry_text = stdout(&dry_json);
    assert!(dry_text.contains("\"command\":\"switch\""), "{dry_text}");
    assert!(dry_text.contains("\"dry_run\":true"), "{dry_text}");
    assert!(dry_text.contains("\"branch\":\"main\""), "{dry_text}");
    assert_eq!(op_count(&ord), ops_before_dry);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feat-a".to_vec()))
    );

    // Execute `ord switch -` -> switches to `main`.
    ok_ord_in_process(&ord, &["switch", "-"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"main".to_vec()))
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("app.txt")).unwrap(),
        "base\n"
    );

    // Execute `ord switch -` again -> toggles back to `feat-a`.
    ok_ord_in_process(&ord, &["switch", "-"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feat-a".to_vec()))
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("app.txt")).unwrap(),
        "feat-a\n"
    );

    // `ord undo` restores `main` and its working copy.
    ok_ord_in_process(&ord, &["undo"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"main".to_vec()))
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("app.txt")).unwrap(),
        "base\n"
    );

    // Create `feat-b`, switch to `main`, delete `feat-b`, then `ord switch -` skips deleted `feat-b` and lands on `feat-a`.
    ok_ord_in_process(&ord, &["switch", "-c", "feat-b"]);
    ok_ord_in_process(&ord, &["switch", "main"]);
    ok_ord_in_process(&ord, &["branch", "delete", "feat-b"]);
    ok_ord_in_process(&ord, &["switch", "-"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feat-a".to_vec()))
    );
}

#[test]
fn step_dirty_guards_dry_run_json_and_workspace_lock() {
    let ord = OrdHarness::shared("step-dirty-and-ws-lock");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("a.txt"), "one\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "one"]);
    fs::write(ord.work().join("a.txt"), "two\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "two"]);

    // `--dry-run --json` on `ord prev` emits structured JSON without mutating `.ord/`.
    let ops_before = op_count(&ord);
    let prev_dry = ok_ord_in_process(&ord, &["prev", "--dry-run", "--json"]);
    let prev_dry_text = stdout(&prev_dry);
    assert!(
        prev_dry_text.contains("\"command\":\"prev\""),
        "{prev_dry_text}"
    );
    assert!(
        prev_dry_text.contains("\"dry_run\":true"),
        "{prev_dry_text}"
    );
    assert_eq!(op_count(&ord), ops_before);

    // Dirty working copy refuses `ord prev` without mutating `.ord/` or files.
    fs::write(ord.work().join("a.txt"), "unsaved edit\n").unwrap();
    let dirty_err = run_ord(&ord, &["prev"]);
    assert_eq!(dirty_err.status.code(), Some(1));
    assert!(
        stderr(&dirty_err).contains("unsaved edits"),
        "{}",
        stderr(&dirty_err)
    );
    assert_eq!(op_count(&ord), ops_before);
    assert_eq!(
        fs::read_to_string(ord.work().join("a.txt")).unwrap(),
        "unsaved edit\n"
    );

    // `--discard` succeeds cleanly.
    let discard_json = ok_ord_in_process(&ord, &["prev", "--discard", "--json"]);
    let discard_text = stdout(&discard_json);
    assert!(
        discard_text.contains("\"command\":\"prev\""),
        "{discard_text}"
    );
    assert!(discard_text.contains("\"dry_run\":false"), "{discard_text}");
    assert_eq!(
        fs::read_to_string(ord.work().join("a.txt")).unwrap(),
        "one\n"
    );

    // `--carry` carries unsaved edits on `ord next`.
    fs::write(ord.work().join("extra.txt"), "carried\n").unwrap();
    let next_carry = ok_ord_in_process(&ord, &["next", "--carry", "--json"]);
    let next_carry_text = stdout(&next_carry);
    assert!(
        next_carry_text.contains("\"command\":\"next\""),
        "{next_carry_text}"
    );
    assert!(
        next_carry_text.contains("\"carried_edits\":true"),
        "{next_carry_text}"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("extra.txt")).unwrap(),
        "carried\n"
    );
    ok_ord_in_process(&ord, &["restore", "extra.txt"]);

    // Multi-workspace lock: attach secondary workspace to `main`, step primary back,
    // then `ord next` refuses re-attaching to `main` unless `--force` is passed.
    ok_ord_in_process(&ord, &["prev"]);
    let ws_path = ord.work().parent().unwrap().join("ws-step-lock");
    ok_ord_in_process(
        &ord,
        &["workspace", "add", ws_path.to_str().unwrap(), "-r", "main"],
    );
    ok_ord_in_process(&ord, &["-C", ws_path.to_str().unwrap(), "switch", "main"]);

    let locked_err = run_ord(&ord, &["next"]);
    assert_eq!(locked_err.status.code(), Some(1));
    assert!(
        stderr(&locked_err).contains("already checked out in workspace"),
        "{}",
        stderr(&locked_err)
    );

    ok_ord_in_process(&ord, &["next", "--force"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"main".to_vec()))
    );
}
