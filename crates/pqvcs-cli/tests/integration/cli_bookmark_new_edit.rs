//! CLI integration tests for `ord bookmark`, `ord new`, and `ord edit`.

use std::fs;
use std::process::Output;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::cli_git_colocate::{git_ok, ok as git_sor_ok, sor_command};
use crate::common::Sor;
use crate::git_common::{git, init_git};

fn ok(out: Output) -> Output {
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    out
}

fn fail(out: Output) -> String {
    assert_ne!(
        out.status.code(),
        Some(0),
        "expected failure, got stdout: {}",
        String::from_utf8_lossy(&out.stdout),
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn write(sor: &Sor, path: &str, bytes: &[u8]) {
    let full = sor.work().join(path);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, bytes).unwrap();
}

fn read(sor: &Sor, path: &str) -> Vec<u8> {
    fs::read(sor.work().join(path)).unwrap()
}

fn inspect<T>(sor: &Sor, f: impl FnOnce(&Repo, &OpIndex) -> T) -> T {
    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    f(&repo, &idx)
}

fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> T {
    T::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn current_view_and_wc(sor: &Sor) -> (View, Change) {
    inspect(sor, |repo, idx| {
        let view_id = idx.current_view().unwrap();
        let view: View = load(repo, view_id);
        let wc: Change = load(repo, &view.working_copy);
        (view, wc)
    })
}

#[test]
fn bookmark_lifecycle_list_readonly_validation_and_undo() {
    let sor = Sor::new("bookmark-lifecycle");
    ok(sor.run(["init", "--no-git"]));

    write(&sor, "a.txt", b"v1\n");
    ok(sor.run(["save", "-m", "first"]));
    write(&sor, "a.txt", b"v2\n");
    ok(sor.run(["save", "-m", "second"]));

    // Create bookmark at @ (default).
    let out = ok(sor.run(["bookmark", "create", "topic"]));
    assert!(stdout(&out).contains("created bookmark topic"));

    // Duplicate create is refused.
    let err = fail(sor.run(["bookmark", "create", "topic"]));
    assert!(err.contains("already exists"), "{err}");

    // `bookmark list` is strictly read-only even with dirty files on disk.
    write(&sor, "dirty.txt", b"unrecorded\n");
    let ops_before = inspect(&sor, |_, idx| idx.ops().len());
    let listed = stdout(&ok(sor.run(["bookmark", "list"])));
    let ops_after = inspect(&sor, |_, idx| idx.ops().len());
    assert_eq!(ops_before, ops_after, "bookmark list must not snapshot");
    assert!(listed.contains("main:"), "{listed}");
    assert!(listed.contains("topic:"), "{listed}");

    // Invalid bookmark names are refused before snapshotting.
    for bad in [
        "", "@", "HEAD", "-flag", "a..b", "a.lock", "a b", "dir/.dot",
    ] {
        let before = inspect(&sor, |_, idx| idx.ops().len());
        let err = fail(sor.run(["bookmark", "create", "--", bad]));
        assert!(err.contains("invalid bookmark name"), "{bad}: {err}");
        let after = inspect(&sor, |_, idx| idx.ops().len());
        assert_eq!(before, after, "invalid name {bad} must not snapshot");
    }

    // Move bookmark to @-.
    let moved = ok(sor.run(["bookmark", "set", "topic", "-r", "@-"]));
    assert!(stdout(&moved).contains("moved bookmark topic"));
    let (view, wc) = current_view_and_wc(&sor);
    assert_eq!(view.branch(b"topic"), wc.parents.first());

    // Delete bookmark, then undo delete to restore it.
    let deleted = ok(sor.run(["bookmark", "delete", "topic"]));
    assert!(stdout(&deleted).contains("deleted bookmark topic"));
    let (view_after_del, _) = current_view_and_wc(&sor);
    assert!(view_after_del.branch(b"topic").is_none());

    // Deleting an unknown bookmark fails.
    let err = fail(sor.run(["bookmark", "delete", "topic"]));
    assert!(err.contains("unknown bookmark"), "{err}");

    // Undo restores the deleted bookmark.
    ok(sor.run(["undo"]));
    let (view_after_undo, _) = current_view_and_wc(&sor);
    assert!(view_after_undo.branch(b"topic").is_some());

    // `ord log --ops` renders the bookmark label and `ord verify` passes.
    let ops_log = stdout(&ok(sor.run(["log", "--ops"])));
    assert!(ops_log.contains("bookmark"), "{ops_log}");
    ok(sor.run(["verify"]));
}

#[test]
fn new_creates_parallel_change_preserves_prior_work_and_undoes() {
    let sor = Sor::new("new-workflow");
    ok(sor.run(["init", "--no-git"]));

    write(&sor, "shared.txt", b"base\n");
    ok(sor.run(["save", "-m", "base"]));
    let base_rev = current_view_and_wc(&sor).0.branch(b"main").unwrap().clone();

    write(&sor, "shared.txt", b"feature-a\n");
    write(&sor, "only_a.txt", b"from a\n");
    ok(sor.run(["save", "-m", "feature a"]));
    let a_rev = current_view_and_wc(&sor).0.branch(b"main").unwrap().clone();
    ok(sor.run(["bookmark", "create", "feat-a", "-r", "@-"]));
    ok(sor.run(["bookmark", "set", "main", "-r", &base_rev.render()]));

    // Make uncommitted edits on top of feat-a, then start a new change off `main`.
    write(&sor, "wip.txt", b"uncommitted wip\n");
    let new_out = ok(sor.run(["new", "main", "-m", "feature b"]));
    assert!(stdout(&new_out).contains("working copy now at"));

    // Working tree reflects `main` (base), not feat-a or wip.
    assert_eq!(read(&sor, "shared.txt"), b"base\n");
    assert!(!sor.work().join("only_a.txt").exists());
    assert!(!sor.work().join("wip.txt").exists());

    // New working copy change is parented on `base_rev`.
    let (_, wc) = current_view_and_wc(&sor);
    assert_eq!(wc.parents, vec![base_rev.clone()]);
    assert_eq!(wc.description, b"feature b");

    // Multi-parent `ord new` records both parents.
    ok(sor.run(["new", "main", "feat-a"]));
    let (_, merge_wc) = current_view_and_wc(&sor);
    assert_eq!(merge_wc.parents, vec![base_rev, a_rev]);

    // Default `ord new` (no args) parents on previous `@`.
    let prev_wc_rev = current_view_and_wc(&sor).0.working_copy;
    ok(sor.run(["new"]));
    let (_, default_wc) = current_view_and_wc(&sor);
    assert_eq!(default_wc.parents, vec![prev_wc_rev]);

    // Undo restores the multi-parent working copy, then undo again, then undo to wip.
    ok(sor.run(["undo"]));
    ok(sor.run(["undo"]));
    ok(sor.run(["undo"]));
    assert_eq!(read(&sor, "wip.txt"), b"uncommitted wip\n");
    assert_eq!(read(&sor, "only_a.txt"), b"from a\n");

    let ops_log = stdout(&ok(sor.run(["log", "--ops"])));
    assert!(ops_log.contains("new"), "{ops_log}");
    assert!(
        inspect(&sor, |_, idx| idx
            .ops()
            .iter()
            .any(|op| op.op_type == op_type::NEW)),
        "expected NEW op in oplog"
    );
    ok(sor.run(["verify"]));
}

#[test]
fn edit_switches_working_copy_and_undo_restores_files() {
    let sor = Sor::new("edit-workflow");
    ok(sor.run(["init", "--no-git"]));

    write(&sor, "file.txt", b"v1\n");
    ok(sor.run(["save", "-m", "first"]));
    let first_rev = current_view_and_wc(&sor).0.branch(b"main").unwrap().clone();
    ok(sor.run(["bookmark", "create", "v1", "-r", "@-"]));

    write(&sor, "file.txt", b"v2\n");
    write(&sor, "extra.txt", b"extra\n");
    ok(sor.run(["save", "-m", "second"]));

    write(&sor, "file.txt", b"v3-wip\n");
    let edit_out = ok(sor.run(["edit", "v1"]));
    assert!(stdout(&edit_out).contains("working copy now at"));

    let (view, _) = current_view_and_wc(&sor);
    assert_eq!(view.working_copy, first_rev);
    assert_eq!(read(&sor, "file.txt"), b"v1\n");
    assert!(!sor.work().join("extra.txt").exists());

    // `ord undo` restores the previous working copy and files.
    ok(sor.run(["undo"]));
    assert_eq!(read(&sor, "file.txt"), b"v3-wip\n");
    assert_eq!(read(&sor, "extra.txt"), b"extra\n");

    let ops_log = stdout(&ok(sor.run(["log", "--ops"])));
    assert!(ops_log.contains("edit"), "{ops_log}");
    assert!(
        inspect(&sor, |_, idx| idx
            .ops()
            .iter()
            .any(|op| op.op_type == op_type::EDIT)),
        "expected EDIT op in oplog"
    );
    ok(sor.run(["verify"]));
}

#[test]
fn colocated_bookmarks_export_and_git_in_progress_guard() {
    let sor = Sor::new("colocated-bookmark-new-edit");
    init_git(&sor, "false");
    git_sor_ok(sor_command(&sor, &["init"]));

    write(&sor, "note.txt", b"one\n");
    git_sor_ok(sor_command(&sor, &["save", "-m", "one"]));
    let commit_one = String::from_utf8(git_ok(&sor, &["rev-parse", "refs/heads/main"]))
        .unwrap()
        .trim()
        .to_owned();

    write(&sor, "note.txt", b"two\n");
    git_sor_ok(sor_command(&sor, &["save", "-m", "two"]));
    let commit_two = String::from_utf8(git_ok(&sor, &["rev-parse", "refs/heads/main"]))
        .unwrap()
        .trim()
        .to_owned();
    assert_ne!(commit_one, commit_two);

    // Create bookmark `topic` at `@-` (commit two) -> exported to refs/heads/topic.
    git_sor_ok(sor_command(
        &sor,
        &["bookmark", "create", "topic", "-r", "@-"],
    ));
    let git_topic = String::from_utf8(git_ok(&sor, &["rev-parse", "refs/heads/topic"]))
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(git_topic, commit_two);

    // Find the first saved revision and move `topic` to it -> refs/heads/topic updates.
    let first_rev = inspect(&sor, |_, idx| {
        idx.ops()
            .iter()
            .find(|op| op.op_type == op_type::SAVE)
            .unwrap()
            .created
            .first()
            .unwrap()
            .clone()
    });
    git_sor_ok(sor_command(
        &sor,
        &["bookmark", "set", "topic", "-r", &first_rev.render()],
    ));
    let git_topic_moved = String::from_utf8(git_ok(&sor, &["rev-parse", "refs/heads/topic"]))
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(git_topic_moved, commit_one);

    // Delete `topic` -> refs/heads/topic is deleted in Git.
    git_sor_ok(sor_command(&sor, &["bookmark", "delete", "topic"]));
    let check_ref = git(
        &sor,
        ["show-ref", "--verify", "--quiet", "refs/heads/topic"],
    );
    assert!(
        !check_ref.status.success(),
        "refs/heads/topic should be deleted in Git"
    );

    // Simulate an in-progress Git merge: `ord new` and `ord edit` refuse without `--force`.
    let merge_head = sor.work().join(".git/MERGE_HEAD");
    fs::write(&merge_head, format!("{commit_one}\n")).unwrap();

    let new_err = fail(sor_command(&sor, &["new", "main"]).output().unwrap());
    assert!(new_err.contains("in progress"), "{new_err}");
    let edit_err = fail(
        sor_command(&sor, &["edit", &first_rev.render()])
            .output()
            .unwrap(),
    );
    assert!(edit_err.contains("in progress"), "{edit_err}");

    // With `--force`, both `ord new` and `ord edit` proceed.
    git_sor_ok(sor_command(&sor, &["new", "main", "--force"]));
    git_sor_ok(sor_command(&sor, &["edit", &first_rev.render(), "--force"]));
    assert_eq!(read(&sor, "note.txt"), b"one\n");

    fs::remove_file(&merge_head).unwrap();
    git_sor_ok(sor_command(&sor, &["verify"]));
}
