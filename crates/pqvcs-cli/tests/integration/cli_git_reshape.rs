//! Colocated Git sync integration tests for partial `ord save` and
//! commit-reshaping commands (`ord describe`, `ord squash`, `ord split`, `ord abandon`).

use pqvcs_kernel::history::Change;

use crate::cli_git_colocate::git_ok;
use crate::in_process_runner::ok_ord_in_process as ok_ord;
use pqvcs_cli_test_support::git::{colocated_repo, colocated_with_bare_origin};
use pqvcs_cli_test_support::{current_view, inspect_read_only, load_change, text, write_work};

fn obj_hex(id: &pqvcs_kernel::hash::ObjectId) -> String {
    hex::encode(id.digest())
}

#[test]
fn colocated_git_stays_in_sync_across_partial_save_and_reshape_commands() {
    let ord = colocated_repo("colocated-reshape");

    // 1. Base save.
    write_work(&ord, "a.txt", b"a1\n");
    write_work(&ord, "b.txt", b"b1\n");
    ok_ord(&ord, &["save", "-m", "base"]);
    ok_ord(&ord, &["verify"]);

    // 2. Partial save.
    write_work(&ord, "a.txt", b"a2\n");
    write_work(&ord, "b.txt", b"b2\n");
    ok_ord(&ord, &["save", "-m", "partial-a", "a.txt"]);
    ok_ord(&ord, &["verify"]);
    let log_after_partial = text(&git_ok(&ord, &["log", "-1", "--format=%s"]));
    assert_eq!(log_after_partial.trim(), "partial-a");

    // Save remaining b.txt so we have two commits on top of base.
    ok_ord(&ord, &["save", "-m", "part-b"]);
    ok_ord(&ord, &["verify"]);

    // 3. Describe @-.
    ok_ord(&ord, &["describe", "-r", "@-", "-m", "part-b-renamed"]);
    ok_ord(&ord, &["verify"]);
    let log_after_describe = text(&git_ok(&ord, &["log", "-1", "--format=%s"]));
    assert_eq!(log_after_describe.trim(), "part-b-renamed");

    // 4. Squash @- into @--.
    ok_ord(&ord, &["squash", "-r", "@-", "-m", "combined-ab"]);
    ok_ord(&ord, &["verify"]);
    let log_after_squash = text(&git_ok(&ord, &["log", "-1", "--format=%s"]));
    assert_eq!(log_after_squash.trim(), "combined-ab");

    // 5. Split @- back into a.txt and b.txt.
    ok_ord(&ord, &["split", "-r", "@-", "-m", "split-a", "a.txt"]);
    ok_ord(&ord, &["verify"]);
    let log_after_split = text(&git_ok(&ord, &["log", "-2", "--format=%s"]));
    let subjects: Vec<&str> = log_after_split.lines().collect();
    assert_eq!(subjects, vec!["combined-ab", "split-a"]);

    // 6. Abandon top saved commit @-.
    let top_id = inspect_read_only(&ord, |repo, idx| {
        let view = current_view(repo, idx);
        let wc: Change = load_change(repo, &view.working_copy);
        wc.parents[0].clone()
    });
    ok_ord(&ord, &["abandon", &obj_hex(&top_id)[..12]]);
    ok_ord(&ord, &["verify"]);
    let log_after_abandon = text(&git_ok(&ord, &["log", "-1", "--format=%s"]));
    assert_eq!(log_after_abandon.trim(), "split-a");

    // 7. Undo abandon and verify Git sync + ord verify.
    ok_ord(&ord, &["undo"]);
    ok_ord(&ord, &["verify"]);
    let log_after_undo = text(&git_ok(&ord, &["log", "-1", "--format=%s"]));
    assert_eq!(log_after_undo.trim(), "combined-ab");
}

#[test]
fn colocated_git_absorb_respects_remote_branch_boundary_into_override_and_undoes() {
    let (ord, _bare) = colocated_with_bare_origin("colocated-absorb-remote");

    // Push a trunk commit so origin/main tracks it as an immutable remote boundary.
    pqvcs_cli_test_support::write_work(&ord, "stack.txt", b"trunk-1\ntrunk-2\ntrunk-3\n");
    ok_ord(&ord, &["save", "-m", "trunk commit"]);
    ok_ord(&ord, &["git", "push", "origin", "main"]);

    // Local unpushed commit on top of trunk.
    pqvcs_cli_test_support::write_work(
        &ord,
        "stack.txt",
        b"trunk-1\ntrunk-2\ntrunk-3\nlocal-1\nlocal-2\nlocal-3\n",
    );
    ok_ord(&ord, &["save", "-m", "local stack commit"]);

    // Edit both a trunk line and a local line in @.
    pqvcs_cli_test_support::write_work(
        &ord,
        "stack.txt",
        b"trunk-1\ntrunk-2-fixed\ntrunk-3\nlocal-1\nlocal-2-fixed\nlocal-3\n",
    );

    // Default absorb skips the remote-tracked trunk commit and folds only the local hunk.
    let res = ok_ord(&ord, &["absorb", "--json"]);
    let json_out = pqvcs_cli_test_support::stdout(&res);
    assert!(json_out.contains("\"absorbed_hunk_count\":1"), "{json_out}");
    assert!(json_out.contains("\"skipped_hunk_count\":1"), "{json_out}");
    assert!(
        json_out.contains("\"reason\":\"immutable_target\""),
        "{json_out}"
    );
    ok_ord(&ord, &["verify"]);

    // Capture Git HEAD before absorb undo; undo restores exact pre-absorb colocated Git state.
    let git_head_after_absorb = text(&git_ok(&ord, &["rev-parse", "HEAD"]));
    ok_ord(&ord, &["undo"]);
    ok_ord(&ord, &["verify"]);
    let git_head_after_undo = text(&git_ok(&ord, &["rev-parse", "HEAD"]));
    assert_ne!(
        git_head_after_absorb.trim(),
        git_head_after_undo.trim(),
        "undo should restore pre-absorb colocated Git commit"
    );

    // Overriding the boundary with `--into 'ancestors(@-)'` absorbs both hunks.
    let res_into = ok_ord(&ord, &["absorb", "--into", "ancestors(@-)", "--json"]);
    let json_into = pqvcs_cli_test_support::stdout(&res_into);
    assert!(
        json_into.contains("\"absorbed_hunk_count\":2"),
        "{json_into}"
    );
    assert!(
        json_into.contains("\"skipped_hunk_count\":0"),
        "{json_into}"
    );
    ok_ord(&ord, &["verify"]);
}

#[test]
fn colocated_git_branch_refs_match_remapped_view_after_mid_stack_save_amend() {
    let ord = colocated_repo("colocated-mid-stack-save-amend");

    write_work(&ord, "base.txt", b"base v1\n");
    ok_ord(&ord, &["save", "-m", "base"]);
    let base_rev = inspect_read_only(&ord, |repo, idx| {
        current_view(repo, idx).branch(b"main").unwrap().clone()
    });

    ok_ord(&ord, &["branch", "create", "feat-stack"]);
    ok_ord(&ord, &["switch", "feat-stack"]);
    write_work(&ord, "feat.txt", b"feat v1\n");
    ok_ord(&ord, &["save", "-m", "feat commit"]);

    let git_feat_before = text(&git_ok(&ord, &["rev-parse", "refs/heads/feat-stack"]));
    let git_main_before = text(&git_ok(&ord, &["rev-parse", "refs/heads/main"]));

    // Checkout base detached and amend mid-stack.
    ok_ord(&ord, &["switch", "--detach", &obj_hex(&base_rev)[..12]]);
    write_work(&ord, "base.txt", b"base v2\n");
    ok_ord(&ord, &["save", "--amend"]);
    ok_ord(&ord, &["verify"]);

    let git_feat_after = text(&git_ok(&ord, &["rev-parse", "refs/heads/feat-stack"]));
    let git_main_after = text(&git_ok(&ord, &["rev-parse", "refs/heads/main"]));
    assert_ne!(git_feat_after.trim(), git_feat_before.trim());
    assert_ne!(git_main_after.trim(), git_main_before.trim());

    // In Git, `feat-stack`'s parent is now the amended `main` commit and its tree has `base v2`.
    let feat_parent = text(&git_ok(&ord, &["rev-parse", "refs/heads/feat-stack^"]));
    assert_eq!(feat_parent.trim(), git_main_after.trim());
    let feat_base_blob = text(&git_ok(&ord, &["show", "refs/heads/feat-stack:base.txt"]));
    assert_eq!(feat_base_blob, "base v2\n");
    let feat_blob = text(&git_ok(&ord, &["show", "refs/heads/feat-stack:feat.txt"]));
    assert_eq!(feat_blob, "feat v1\n");

    // Single undo restores both Git branch refs to their exact prior commits.
    ok_ord(&ord, &["undo"]);
    ok_ord(&ord, &["verify"]);
    assert_eq!(
        text(&git_ok(&ord, &["rev-parse", "refs/heads/feat-stack"])).trim(),
        git_feat_before.trim()
    );
    assert_eq!(
        text(&git_ok(&ord, &["rev-parse", "refs/heads/main"])).trim(),
        git_main_before.trim()
    );
}
