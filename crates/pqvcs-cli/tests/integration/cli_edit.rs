//! Integration tests for `ord edit`, mid-stack snapshot auto-replay,
//! `ord next --edit` / `ord prev --edit`, and interactive `ord resolve -r`.

use std::fs;
use std::process::{Command, Output};

use pqvcs_cli::head::{self, LocalHead};
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::git::{ok_ord_in_process, run_ord_in_process};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn run_ord(ord: &OrdHarness, args: &[&str]) -> Output {
    run_ord_in_process(ord, args)
}

fn read_local_head(ord: &OrdHarness) -> Option<LocalHead> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    head::read(&repo).unwrap()
}

fn current_view(ord: &OrdHarness) -> View {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap()
}

fn read_change(ord: &OrdHarness, id: &pqvcs_kernel::hash::ObjectId) -> Change {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    Change::decode(&repo.store().get(id).unwrap()).unwrap()
}

#[test]
fn ord_edit_positions_wc_in_place_replays_descendants_verifies_and_undoes() {
    let ord = OrdHarness::shared("edit-mid-stack-replay");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("a.txt"), "base-a\n").unwrap();
    fs::write(ord.work().join("b.txt"), "base-b\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "c1"]);

    // Work on a mutable feature branch `feat` (`main` is in `immutable()` by default).
    ok_ord_in_process(&ord, &["switch", "-c", "feat"]);
    fs::write(ord.work().join("a.txt"), "c2-a\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "c2"]);

    fs::write(ord.work().join("b.txt"), "c3-b\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "c3"]);

    // Remember c2's revision ID and Change_ID before `ord edit`.
    let view_before_edit = current_view(&ord);
    let c3_id = view_before_edit
        .branches()
        .iter()
        .find(|(name, _)| name == b"feat")
        .map(|(_, target)| target.clone())
        .unwrap();
    let c3_before = read_change(&ord, &c3_id);
    let c2_id = c3_before.parents.first().unwrap().clone();
    let c2_before = read_change(&ord, &c2_id);

    // Dry-run does not mutate anything.
    let dry = ok_ord_in_process(&ord, &["edit", "@--", "--dry-run", "--json"]);
    assert!(
        stdout(&dry).contains("\"dry_run\":true"),
        "{}",
        stdout(&dry)
    );
    assert_eq!(
        current_view(&ord).working_copy,
        view_before_edit.working_copy
    );

    // `ord edit @--` positions `@` directly on c2 without creating a child Change.
    let edit_out = ok_ord_in_process(&ord, &["edit", "@--", "--json"]);
    assert!(
        stdout(&edit_out).contains("\"ok\":true"),
        "{}",
        stdout(&edit_out)
    );
    assert_eq!(read_local_head(&ord), Some(LocalHead::Detached));
    let view_after_edit = current_view(&ord);
    assert_eq!(
        view_after_edit.working_copy, c2_id,
        "ord edit must place @ directly on c2 without allocating a child Change"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("a.txt")).unwrap(),
        "c2-a\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("b.txt")).unwrap(),
        "base-b\n"
    );

    // Modify `a.txt` on disk while `@` is on c2 -> next command (`ord status`)
    // snapshots c2 in place and auto-replays c3 + remaps `feat`.
    fs::write(ord.work().join("a.txt"), "c2-a-edited\n").unwrap();
    ok_ord_in_process(&ord, &["status"]);

    let view_after_snap = current_view(&ord);
    assert_ne!(view_after_snap.working_copy, c2_id);
    let c2_after = read_change(&ord, &view_after_snap.working_copy);
    assert_eq!(c2_after.id, c2_before.id, "Change_ID must be preserved");
    assert_eq!(c2_after.predecessors, vec![c2_id.clone()]);

    let new_feat_id = view_after_snap
        .branches()
        .iter()
        .find(|(name, _)| name == b"feat")
        .map(|(_, target)| target.clone())
        .unwrap();
    assert_ne!(new_feat_id, c3_id);
    let c3_after = read_change(&ord, &new_feat_id);
    assert_eq!(c3_after.id, c3_before.id);
    assert_eq!(c3_after.parents, vec![view_after_snap.working_copy.clone()]);

    // Verify `feat` got the edited `a.txt` while keeping `b.txt = "c3-b\n"`.
    let show_a = ok_ord_in_process(&ord, &["file", "show", "-r", "feat", "a.txt"]);
    let show_b = ok_ord_in_process(&ord, &["file", "show", "-r", "feat", "b.txt"]);
    assert_eq!(stdout(&show_a), "c2-a-edited\n");
    assert_eq!(stdout(&show_b), "c3-b\n");

    // Repository passes `ord verify`.
    ok_ord_in_process(&ord, &["verify"]);

    // One `ord undo` reverses the mid-stack snapshot + replay completely.
    ok_ord_in_process(&ord, &["undo"]);
    let view_after_undo = current_view(&ord);
    assert_eq!(view_after_undo.working_copy, c2_id);
    let restored_feat = view_after_undo
        .branches()
        .iter()
        .find(|(name, _)| name == b"feat")
        .map(|(_, target)| target.clone())
        .unwrap();
    assert_eq!(restored_feat, c3_id);
    assert_eq!(
        fs::read_to_string(ord.work().join("a.txt")).unwrap(),
        "c2-a\n"
    );
    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn ord_edit_dirty_tree_guards_carry_and_discard() {
    let ord = OrdHarness::shared("edit-dirty-guards");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("f.txt"), "base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    ok_ord_in_process(&ord, &["switch", "-c", "feat"]);
    fs::write(ord.work().join("f.txt"), "v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "c1"]);
    fs::write(ord.work().join("f.txt"), "v2\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "c2"]);

    // Create uncommitted working-copy edit.
    fs::write(ord.work().join("dirty.txt"), "uncommitted\n").unwrap();

    // Without --carry or --discard, `ord edit` refuses.
    let err = run_ord(&ord, &["edit", "@--"]);
    assert_eq!(err.status.code(), Some(1));
    assert!(
        stderr(&err).contains("working copy has unsaved edits"),
        "{}",
        stderr(&err)
    );

    // With --carry, uncommitted edit is preserved on disk.
    ok_ord_in_process(&ord, &["edit", "@--", "--carry"]);
    assert_eq!(
        fs::read_to_string(ord.work().join("dirty.txt")).unwrap(),
        "uncommitted\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("f.txt")).unwrap(),
        "v1\n"
    );

    // Switch back to `feat` cleanly with `--discard`, then test `ord edit --discard`.
    ok_ord_in_process(&ord, &["switch", "feat", "--discard"]);
    fs::write(ord.work().join("scratch.txt"), "drop-me\n").unwrap();
    ok_ord_in_process(&ord, &["edit", "@--", "--discard"]);
    assert!(!ord.work().join("scratch.txt").exists());
    assert_eq!(
        fs::read_to_string(ord.work().join("f.txt")).unwrap(),
        "v1\n"
    );
}

#[test]
fn ord_edit_and_step_edit_refuse_immutable_revisions_without_force() {
    let ord = OrdHarness::shared("edit-immutable-guard");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("f.txt"), "v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "c1"]);
    // Tag c1 so it is part of `immutable()`.
    ok_ord_in_process(&ord, &["tag", "set", "v1.0", "-r", "@-"]);

    ok_ord_in_process(&ord, &["switch", "-c", "feat"]);
    fs::write(ord.work().join("f.txt"), "v2\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "c2"]);

    // `ord edit v1.0` refuses without `--force`.
    let err = run_ord(&ord, &["edit", "v1.0"]);
    assert_eq!(err.status.code(), Some(1));
    assert!(
        stderr(&err).contains("immutable") && stderr(&err).contains("--force"),
        "{}",
        stderr(&err)
    );

    // `ord prev --edit` onto v1.0 also refuses without `--force`.
    let step_err = run_ord(&ord, &["prev", "--edit"]);
    assert_eq!(step_err.status.code(), Some(1));
    assert!(
        stderr(&step_err).contains("immutable"),
        "{}",
        stderr(&step_err)
    );

    // `ord edit v1.0 --force` succeeds.
    ok_ord_in_process(&ord, &["edit", "v1.0", "--force"]);
    assert_eq!(
        fs::read_to_string(ord.work().join("f.txt")).unwrap(),
        "v1\n"
    );
}

#[test]
fn ord_next_and_prev_with_edit_and_conflict_flags() {
    let ord = OrdHarness::shared("step-edit-conflict");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("f.txt"), "base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    // Create a diverged branch `other` that modifies `f.txt`.
    ok_ord_in_process(&ord, &["switch", "-c", "other"]);
    fs::write(ord.work().join("f.txt"), "other-change\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "other change"]);

    // Create a mutable stack on `topic` where commit 1 conflicts with `other` and commit 2 is clean.
    ok_ord_in_process(&ord, &["switch", "main"]);
    ok_ord_in_process(&ord, &["switch", "-c", "topic"]);
    fs::write(ord.work().join("f.txt"), "topic-change\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "topic change"]);
    fs::write(ord.work().join("extra.txt"), "clean-child\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "clean child"]);

    // Rebase `topic`'s stack onto `other` -> produces conflict in commit 1 (and propagated to commit 2).
    ok_ord_in_process(&ord, &["rebase", "-b", "topic", "-d", "other"]);

    // `ord prev --conflict --edit` lands directly on the conflicted revision in place.
    let prev_out = ok_ord_in_process(&ord, &["prev", "--conflict", "--edit"]);
    assert!(
        stdout(&prev_out).contains("editing"),
        "{}",
        stdout(&prev_out)
    );
    assert_eq!(read_local_head(&ord), Some(LocalHead::Detached));

    // Step forward in place with `ord next --edit`.
    let mid_rev = current_view(&ord).working_copy;
    let next_out = ok_ord_in_process(&ord, &["next", "--edit"]);
    assert!(
        stdout(&next_out).contains("editing"),
        "{}",
        stdout(&next_out)
    );
    let tip_rev = current_view(&ord).working_copy;
    assert_ne!(tip_rev, mid_rev);
    let tip_change = read_change(&ord, &tip_rev);
    assert_eq!(tip_change.parents, vec![mid_rev]);
}

#[test]
fn colocated_git_head_stays_detached_and_branch_refs_sync_after_mid_stack_replay() {
    let ord = OrdHarness::shared("edit-colocated-git");
    ok_ord_in_process(&ord, &["init"]);

    fs::write(ord.work().join("base.txt"), "base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    ok_ord_in_process(&ord, &["switch", "-c", "feat"]);
    fs::write(ord.work().join("a.txt"), "v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "c1"]);
    fs::write(ord.work().join("b.txt"), "v2\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "c2"]);

    let git_rev = |spec: &str| -> String {
        let out = Command::new("git")
            .args(["rev-parse", spec])
            .current_dir(ord.work())
            .output()
            .unwrap();
        assert!(out.status.success(), "git rev-parse {spec} failed");
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let git_head_symbolic = || -> bool {
        Command::new("git")
            .args(["symbolic-ref", "-q", "HEAD"])
            .current_dir(ord.work())
            .output()
            .unwrap()
            .status
            .success()
    };

    let feat_before = git_rev("refs/heads/feat");

    // `ord edit @--` puts `@` on c1 with Git HEAD detached.
    ok_ord_in_process(&ord, &["edit", "@--"]);
    assert!(
        !git_head_symbolic(),
        "colocated Git HEAD must be detached when editing mid-stack revision"
    );

    // Edit `a.txt` on disk and trigger snapshot + replay via `ord status`.
    fs::write(ord.work().join("a.txt"), "v1-replayed\n").unwrap();
    ok_ord_in_process(&ord, &["status"]);

    // Git HEAD stays detached, and `refs/heads/feat` updated to the replayed commit.
    assert!(
        !git_head_symbolic(),
        "colocated Git HEAD must remain detached after mid-stack snapshot replay"
    );
    let feat_after = git_rev("refs/heads/feat");
    assert_ne!(
        feat_after, feat_before,
        "colocated Git refs/heads/feat must sync after mid-stack snapshot replay"
    );
    ok_ord_in_process(&ord, &["verify"]);
}
