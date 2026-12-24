//! Colocated Git sync integration tests for partial `ord save` and
//! commit-reshaping commands (`ord describe`, `ord squash`, `ord split`, `ord abandon`).

use pqvcs_kernel::history::Change;

use crate::cli_git_colocate::git_ok;
use pqvcs_cli_test_support::common::git::colocated_repo;
use pqvcs_cli_test_support::common::{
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
        let wc: Change = load_change(repo, &view.working_copy);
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
