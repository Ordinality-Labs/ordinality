//! Colocated Git sync integration tests for partial `ord save` and
//! commit-reshaping commands (`ord describe`, `ord squash`, `ord split`, `ord abandon`).

use pqvcs_kernel::history::Change;

use crate::cli_git_colocate::git_ok;
use pqvcs_cli_test_support::git::colocated_repo;
use pqvcs_cli_test_support::{
    current_view, inspect_read_only, load_change, ok_output as ok, text, write_work,
};

fn obj_hex(id: &pqvcs_kernel::hash::ObjectId) -> String {
    hex::encode(id.digest())
}

#[test]
fn colocated_git_stays_in_sync_across_partial_save_and_reshape_commands() {
    let ord = colocated_repo("colocated-reshape");

    // 1. Base save.
    write_work(&ord, "a.txt", b"a1\n");
    write_work(&ord, "b.txt", b"b1\n");
    ok(ord.run(["save", "-m", "base"]));
    ok(ord.run(["verify"]));

    // 2. Partial save.
    write_work(&ord, "a.txt", b"a2\n");
    write_work(&ord, "b.txt", b"b2\n");
    ok(ord.run(["save", "-m", "partial-a", "a.txt"]));
    ok(ord.run(["verify"]));
    let log_after_partial = text(&git_ok(&ord, &["log", "-1", "--format=%s"]));
    assert_eq!(log_after_partial.trim(), "partial-a");

    // Save remaining b.txt so we have two commits on top of base.
    ok(ord.run(["save", "-m", "part-b"]));
    ok(ord.run(["verify"]));

    // 3. Describe @-.
    ok(ord.run(["describe", "-r", "@-", "-m", "part-b-renamed"]));
    ok(ord.run(["verify"]));
    let log_after_describe = text(&git_ok(&ord, &["log", "-1", "--format=%s"]));
    assert_eq!(log_after_describe.trim(), "part-b-renamed");

    // 4. Squash @- into @--.
    ok(ord.run(["squash", "-r", "@-", "-m", "combined-ab"]));
    ok(ord.run(["verify"]));
    let log_after_squash = text(&git_ok(&ord, &["log", "-1", "--format=%s"]));
    assert_eq!(log_after_squash.trim(), "combined-ab");

    // 5. Split @- back into a.txt and b.txt.
    ok(ord.run(["split", "-r", "@-", "-m", "split-a", "a.txt"]));
    ok(ord.run(["verify"]));
    let log_after_split = text(&git_ok(&ord, &["log", "-2", "--format=%s"]));
    let subjects: Vec<&str> = log_after_split.lines().collect();
    assert_eq!(subjects, vec!["combined-ab", "split-a"]);

    // 6. Abandon top saved commit @-.
    let top_id = inspect_read_only(&ord, |repo, idx| {
        let view = current_view(repo, idx);
        let wc: Change = load_change(repo, view.default_working_copy());
        wc.parents[0].clone()
    });
    ok(ord.run(["abandon", &obj_hex(&top_id)[..12]]));
    ok(ord.run(["verify"]));
    let log_after_abandon = text(&git_ok(&ord, &["log", "-1", "--format=%s"]));
    assert_eq!(log_after_abandon.trim(), "split-a");

    // 7. Undo abandon and verify Git sync + ord verify.
    ok(ord.run(["undo"]));
    ok(ord.run(["verify"]));
    let log_after_undo = text(&git_ok(&ord, &["log", "-1", "--format=%s"]));
    assert_eq!(log_after_undo.trim(), "combined-ab");
}

#[test]
fn colocated_git_absorb_respects_remote_branch_boundary_into_override_and_undoes() {
    let ord = colocated_repo("colocated-absorb-remote");

    // Set up a local bare remote and push trunk commit so origin/main is tracked.
    let bare = ord.work().parent().unwrap().join("absorb-remote.git");
    let init_bare = std::process::Command::new("git")
        .args(["init", "--bare"])
        .arg(&bare)
        .output()
        .unwrap();
    assert!(init_bare.status.success());

    pqvcs_cli_test_support::write_work(&ord, "stack.txt", b"trunk-1\ntrunk-2\ntrunk-3\n");
    ok(ord.run(["save", "-m", "trunk commit"]));
    git_ok(&ord, &["remote", "add", "origin", bare.to_str().unwrap()]);
    let branch_name = text(&git_ok(&ord, &["symbolic-ref", "--short", "HEAD"]))
        .trim()
        .to_owned();
    ok(ord.run(["git", "push", "origin", &branch_name]));

    // Local unpushed commit on top of trunk.
    pqvcs_cli_test_support::write_work(
        &ord,
        "stack.txt",
        b"trunk-1\ntrunk-2\ntrunk-3\nlocal-1\nlocal-2\nlocal-3\n",
    );
    ok(ord.run(["save", "-m", "local stack commit"]));

    // Edit both a trunk line and a local line in @.
    pqvcs_cli_test_support::write_work(
        &ord,
        "stack.txt",
        b"trunk-1\ntrunk-2-fixed\ntrunk-3\nlocal-1\nlocal-2-fixed\nlocal-3\n",
    );

    // Default absorb skips the remote-tracked trunk commit and folds only the local hunk.
    let res = ok(ord.run(["absorb", "--json"]));
    let json_out = pqvcs_cli_test_support::stdout(&res);
    assert!(json_out.contains("\"absorbed_hunk_count\":1"), "{json_out}");
    assert!(json_out.contains("\"skipped_hunk_count\":1"), "{json_out}");
    assert!(
        json_out.contains("\"reason\":\"immutable_target\""),
        "{json_out}"
    );
    ok(ord.run(["verify"]));

    // Capture Git HEAD before absorb undo; undo restores exact pre-absorb colocated Git state.
    let git_head_after_absorb = text(&git_ok(&ord, &["rev-parse", "HEAD"]));
    ok(ord.run(["undo"]));
    ok(ord.run(["verify"]));
    let git_head_after_undo = text(&git_ok(&ord, &["rev-parse", "HEAD"]));
    assert_ne!(
        git_head_after_absorb.trim(),
        git_head_after_undo.trim(),
        "undo should restore pre-absorb colocated Git commit"
    );

    // Overriding the boundary with `--into 'ancestors(@-)'` absorbs both hunks.
    let res_into = ok(ord.run(["absorb", "--into", "ancestors(@-)", "--json"]));
    let json_into = pqvcs_cli_test_support::stdout(&res_into);
    assert!(
        json_into.contains("\"absorbed_hunk_count\":2"),
        "{json_into}"
    );
    assert!(
        json_into.contains("\"skipped_hunk_count\":0"),
        "{json_into}"
    );
    ok(ord.run(["verify"]));
}
