//! CLI integration tests for `ord revert` (and its `ord backout` alias).

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use pqvcs_cli_test_support::fixture::Hist;
use pqvcs_cli_test_support::{
    current_view, inspect_read_only, load_change as load_change_from_repo, read_work, text,
    write_work, OrdHarness,
};

fn init_repo(ord: &OrdHarness) {
    let mut hist = Hist::for_ord(ord);
    hist.init_wc();
    hist.close();
}

fn save_repo(ord: &OrdHarness, message: &str) {
    let mut hist = Hist::open_ord(ord);
    hist.save_worktree(message);
    hist.close();
}

fn load_view(ord: &OrdHarness) -> View {
    inspect_read_only(ord, current_view)
}

fn load_change(ord: &OrdHarness, id: &ObjectId) -> Change {
    inspect_read_only(ord, |repo, _| load_change_from_repo(repo, id))
}

fn set_branch_and_wc(
    ord: &OrdHarness,
    branch_name: &[u8],
    tip: ObjectId,
    new_wc_parent: Option<ObjectId>,
) -> ObjectId {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = KeyStore::file(ord.key_dir());
    let signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let mut branches = view.branches().to_vec();
    branches.retain(|(n, _)| n.as_slice() != branch_name);
    branches.push((branch_name.to_vec(), tip));
    let (wc_id, created) = if let Some(parent_id) = new_wc_parent {
        let parent_change = Change::decode(&repo.store().get(&parent_id).unwrap()).unwrap();
        let wc = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![parent_id],
            predecessors: Vec::new(),
            tree: parent_change.tree,
            description: Vec::new(),
            time: SystemClock.now(),
        };
        let wc_id = repo.store().put(&wc.encode().unwrap()).unwrap();
        (wc_id.clone(), vec![wc_id])
    } else {
        let cur = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        let wc = Change {
            id: cur.id,
            parents: cur.parents,
            predecessors: vec![view.working_copy.clone()],
            tree: cur.tree,
            description: cur.description,
            time: SystemClock.now(),
        };
        let wc_id = repo.store().put(&wc.encode().unwrap()).unwrap();
        (wc_id.clone(), vec![wc_id])
    };
    let next_view = View::new(wc_id.clone(), branches).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &next_view,
        &created,
        None,
    )
    .unwrap();
    let old_wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    let new_wc = Change::decode(&repo.store().get(&wc_id).unwrap()).unwrap();
    if old_wc.tree != new_wc.tree {
        pqvcs_cli::wc::checkout::begin(&repo, &old_wc.tree, &new_wc.tree).unwrap();
        pqvcs_cli::wc::checkout::checkout(&repo, &mut idx, &signer, &old_wc.tree, &new_wc.tree)
            .unwrap();
    }
    wc_id
}

fn create_commit(
    ord: &OrdHarness,
    parents: Vec<ObjectId>,
    files: &[(&[u8], EntryKind, &[u8])],
    description: &str,
) -> ObjectId {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let mut flat = std::collections::BTreeMap::new();
    for &(path, kind, content) in files {
        let target = store_file(
            repo.store(),
            repo.config().hash,
            content,
            &ChunkerParams::default(),
        )
        .unwrap();
        flat.insert(path.to_vec(), pqvcs_cli::wc::state::Entry { kind, target });
    }
    let tree = pqvcs_cli::wc::build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents,
        predecessors: Vec::new(),
        tree,
        description: description.as_bytes().to_vec(),
        time: SystemClock.now(),
    };
    repo.store().put(&change.encode().unwrap()).unwrap()
}

fn verify_ok(ord: &OrdHarness) {
    let out = ord.run_in_process(["verify"]);
    assert!(
        out.status.success(),
        "ord verify failed:\nstdout: {}\nstderr: {}",
        text(&out.stdout),
        text(&out.stderr)
    );
}

#[test]
fn revert_and_backout_alias_create_inverse_commit_advance_branch_and_undo() {
    let ord = OrdHarness::shared("revert-single");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");

    write_work(&ord, "bad.txt", b"faulty feature\n");
    save_repo(&ord, "add faulty feature");
    let bad_id = load_view(&ord).branch(b"main").unwrap().clone();
    let bad_change = load_change(&ord, &bad_id);

    write_work(&ord, "good.txt", b"keep this\n");
    save_repo(&ord, "add good feature");
    let main_before = load_view(&ord).branch(b"main").unwrap().clone();

    let out = ord.run_in_process(["revert", &bad_id.render()]);
    assert!(out.status.success(), "revert failed: {}", text(&out.stderr));
    assert!(
        text(&out.stdout).contains("reverted "),
        "unexpected stdout: {}",
        text(&out.stdout)
    );

    assert_eq!(read_work(&ord, "base.txt"), b"base\n");
    assert_eq!(read_work(&ord, "good.txt"), b"keep this\n");
    assert!(!ord.work().join("bad.txt").exists());

    let after_view = load_view(&ord);
    let new_main = after_view.branch(b"main").unwrap().clone();
    assert_ne!(new_main, main_before);
    let revert_change = load_change(&ord, &new_main);
    assert_eq!(revert_change.parents, vec![main_before.clone()]);
    assert_ne!(revert_change.id, bad_change.id);
    let desc = String::from_utf8(revert_change.description.clone()).unwrap();
    assert!(
        desc.starts_with("Revert \"add faulty feature\""),
        "unexpected description: {desc}"
    );
    assert!(
        desc.contains(&bad_id.render()),
        "description should mention reverted revision id: {desc}"
    );

    // Fresh clean `@` sits on top of the inverse commit.
    let wc_change = load_change(&ord, &after_view.working_copy);
    assert_eq!(wc_change.parents, vec![new_main.clone()]);
    assert!(wc_change.description.is_empty());
    assert_eq!(wc_change.tree, revert_change.tree);

    // Undo restores prior branch tip and working copy.
    let undo_out = ord.run_in_process(["undo"]);
    assert!(
        undo_out.status.success(),
        "undo failed: {}",
        text(&undo_out.stderr)
    );
    assert_eq!(load_view(&ord).branch(b"main"), Some(&main_before));
    assert_eq!(read_work(&ord, "bad.txt"), b"faulty feature\n");

    // `ord backout` alias invokes the exact same command.
    let alias_out = ord.run_in_process(["backout", &bad_id.render()]);
    assert!(
        alias_out.status.success(),
        "backout alias failed: {}",
        text(&alias_out.stderr)
    );
    assert!(text(&alias_out.stdout).contains("reverted "));
    assert!(!ord.work().join("bad.txt").exists());
    assert_eq!(read_work(&ord, "good.txt"), b"keep this\n");
    verify_ok(&ord);
}

#[test]
fn revert_onto_dirty_working_copy_and_detached_head() {
    let ord = OrdHarness::shared("revert-dirty-detached");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");

    write_work(&ord, "bad.txt", b"bad\n");
    save_repo(&ord, "bad commit");
    let bad_id = load_view(&ord).branch(b"main").unwrap().clone();

    // Dirty working copy: revert builds onto `@` and keeps dirty edits.
    write_work(&ord, "wip.txt", b"work in progress\n");
    let out = ord.run_in_process(["revert", &bad_id.render()]);
    assert!(
        out.status.success(),
        "dirty revert failed: {}",
        text(&out.stderr)
    );
    assert_eq!(read_work(&ord, "wip.txt"), b"work in progress\n");
    assert!(!ord.work().join("bad.txt").exists());
    let dirty_view = load_view(&ord);
    let wc_after_dirty = load_change(&ord, &dirty_view.working_copy);
    assert!(wc_after_dirty.description.is_empty());

    // Undo back to clean main, detach HEAD, and revert without moving main.
    assert!(ord.run_in_process(["undo"]).status.success());
    assert!(ord.run_in_process(["restore", "wip.txt"]).status.success());
    let main_tip = load_view(&ord).branch(b"main").unwrap().clone();
    assert!(ord
        .run_in_process(["switch", "--detach", "main"])
        .status
        .success());

    let detached = ord.run_in_process(["revert", &bad_id.render()]);
    assert!(
        detached.status.success(),
        "detached revert failed: {}",
        text(&detached.stderr)
    );
    assert!(!ord.work().join("bad.txt").exists());
    assert_eq!(load_view(&ord).branch(b"main"), Some(&main_tip));
    verify_ok(&ord);
}

#[test]
fn revert_multiple_revisions_preserves_conflicts_and_reports_text_and_json() {
    let ord = OrdHarness::shared("revert-multi-conflict");
    init_repo(&ord);

    write_work(&ord, "shared.txt", b"line 1\n");
    save_repo(&ord, "initial");

    write_work(&ord, "shared.txt", b"line 1\nfrom rev1\n");
    write_work(&ord, "a.txt", b"a\n");
    save_repo(&ord, "rev1");
    let rev1 = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "b.txt", b"b\n");
    save_repo(&ord, "rev2");
    let rev2 = load_view(&ord).branch(b"main").unwrap().clone();

    // Modify the same region of shared.txt so reverting rev1 conflicts.
    write_work(&ord, "shared.txt", b"line 1\nconflicting edit\n");
    save_repo(&ord, "rev3");

    let out = ord.run_in_process(["revert", "--json", &rev2.render(), &rev1.render()]);
    assert!(
        out.status.success(),
        "multi-revert failed: {}",
        text(&out.stderr)
    );
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("\"command\":\"revert\",\"ok\":true"),
        "{stdout}"
    );
    assert!(
        stdout.contains("\"schema\":\"pqvcs/revert/v1\""),
        "{stdout}"
    );
    assert!(stdout.contains("\"dry_run\":false"), "{stdout}");
    assert!(stdout.contains("\"no_commit\":false"), "{stdout}");
    assert!(stdout.contains("\"advanced_branch\":\"main\""), "{stdout}");
    assert!(stdout.contains("\"paths\":[\"shared.txt\"]"), "{stdout}");

    // rev2's b.txt was reverted cleanly, rev1's a.txt was reverted cleanly,
    // and shared.txt has conflict markers.
    assert!(!ord.work().join("b.txt").exists());
    assert!(!ord.work().join("a.txt").exists());
    let shared = String::from_utf8_lossy(&read_work(&ord, "shared.txt")).into_owned();
    assert!(
        shared.contains("<<<<<<<"),
        "expected conflict markers: {shared}"
    );

    // Undo and verify text output also reports conflicted paths.
    assert!(ord.run_in_process(["undo"]).status.success());
    let text_out = ord.run_in_process(["revert", &rev2.render(), &rev1.render()]);
    assert!(
        text_out.status.success(),
        "text multi-revert failed: {}",
        text(&text_out.stderr)
    );
    let text_stdout = text(&text_out.stdout);
    assert!(text_stdout.contains("conflicts:"), "{text_stdout}");
    assert!(text_stdout.contains("shared.txt"), "{text_stdout}");
    assert!(text_stdout.contains("ord resolve"), "{text_stdout}");
    verify_ok(&ord);
}

#[test]
fn revert_merge_revision_requires_parent_and_validates_bounds() {
    let ord = OrdHarness::shared("revert-merge");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");

    assert!(ord
        .run_in_process(["branch", "create", "side"])
        .status
        .success());
    write_work(&ord, "p1.txt", b"from p1\n");
    assert!(ord
        .run_in_process(["save", "-m", "parent one"])
        .status
        .success());

    assert!(ord.run_in_process(["switch", "side"]).status.success());
    write_work(&ord, "p2.txt", b"from p2\n");
    assert!(ord
        .run_in_process(["save", "-m", "parent two"])
        .status
        .success());

    assert!(ord.run_in_process(["switch", "main"]).status.success());
    let merge_out = ord.run_in_process(["merge", "side", "-m", "merge p1 and p2"]);
    assert!(
        merge_out.status.success(),
        "merge failed: {}",
        text(&merge_out.stderr)
    );
    let merge_id = load_view(&ord).branch(b"main").unwrap().clone();
    assert_eq!(load_change(&ord, &merge_id).parents.len(), 2);

    // Missing --parent must fail with valid range 1..=2.
    let missing = ord.run_in_process(["revert", &merge_id.render()]);
    assert!(!missing.status.success());
    let missing_err = text(&missing.stderr);
    assert!(missing_err.contains("--parent"), "{missing_err}");
    assert!(missing_err.contains("1..=2"), "{missing_err}");

    // Out-of-range parent index must fail.
    let bad_zero = ord.run_in_process(["revert", "--parent", "0", &merge_id.render()]);
    assert!(!bad_zero.status.success());
    assert!(text(&bad_zero.stderr).contains("out of range"));

    let bad_three = ord.run_in_process(["revert", "-m", "3", &merge_id.render()]);
    assert!(!bad_three.status.success());
    assert!(text(&bad_three.stderr).contains("out of range"));

    // Reverting against parent 1 drops p2.txt and keeps p1.txt.
    let ok_p1 = ord.run_in_process(["revert", "--parent", "1", &merge_id.render()]);
    assert!(
        ok_p1.status.success(),
        "revert --parent 1 failed: {}",
        text(&ok_p1.stderr)
    );
    assert_eq!(read_work(&ord, "p1.txt"), b"from p1\n");
    assert!(!ord.work().join("p2.txt").exists());

    // Undo and test short flag `-m 2`: drops p1.txt and keeps p2.txt.
    assert!(ord.run_in_process(["undo"]).status.success());
    let ok_p2 = ord.run_in_process(["revert", "-m", "2", &merge_id.render()]);
    assert!(
        ok_p2.status.success(),
        "revert -m 2 failed: {}",
        text(&ok_p2.stderr)
    );
    assert_eq!(read_work(&ord, "p2.txt"), b"from p2\n");
    assert!(!ord.work().join("p1.txt").exists());
    verify_ok(&ord);
}

#[test]
fn revert_no_commit_and_dry_run_preserve_expected_state() {
    let ord = OrdHarness::shared("revert-no-commit-dry-run");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");

    write_work(&ord, "feat.txt", b"feature\n");
    save_repo(&ord, "add feature");
    let feat_id = load_view(&ord).branch(b"main").unwrap().clone();

    let op_count_before = inspect_read_only(&ord, |_, idx| idx.ops().len());

    // Dry-run text and JSON perform zero writes.
    let dry_text = ord.run_in_process(["revert", "--dry-run", &feat_id.render()]);
    assert!(
        dry_text.status.success(),
        "dry-run failed: {}",
        text(&dry_text.stderr)
    );
    assert!(
        text(&dry_text.stdout).contains("would revert "),
        "{}",
        text(&dry_text.stdout)
    );

    let dry_json = ord.run_in_process(["revert", "-n", "--json", &feat_id.render()]);
    assert!(
        dry_json.status.success(),
        "dry-run json failed: {}",
        text(&dry_json.stderr)
    );
    let dry_stdout = text(&dry_json.stdout);
    assert!(
        dry_stdout.contains("\"command\":\"revert\",\"ok\":true"),
        "{dry_stdout}"
    );
    assert!(
        dry_stdout.contains("\"schema\":\"pqvcs/revert/v1\""),
        "{dry_stdout}"
    );
    assert!(dry_stdout.contains("\"dry_run\":true"), "{dry_stdout}");
    assert_eq!(
        inspect_read_only(&ord, |_, idx| idx.ops().len()),
        op_count_before,
        "dry-run must not append any oplog entries"
    );
    assert_eq!(read_work(&ord, "feat.txt"), b"feature\n");

    // --no-commit updates `@` in place without creating commits or moving branches.
    let wc_before = load_view(&ord).working_copy;
    let wc_change_before = load_change(&ord, &wc_before);
    let no_commit = ord.run_in_process(["revert", "--no-commit", &feat_id.render()]);
    assert!(
        no_commit.status.success(),
        "revert --no-commit failed: {}",
        text(&no_commit.stderr)
    );
    assert!(
        text(&no_commit.stdout).contains("into working copy"),
        "{}",
        text(&no_commit.stdout)
    );
    assert!(!ord.work().join("feat.txt").exists());

    let view_after = load_view(&ord);
    assert_eq!(view_after.branch(b"main"), Some(&feat_id));
    let wc_change_after = load_change(&ord, &view_after.working_copy);
    assert_eq!(wc_change_after.id, wc_change_before.id);
    assert_eq!(wc_change_after.parents, wc_change_before.parents);

    // Check recorded op type is RESTORE for --no-commit.
    let last_op_type =
        inspect_read_only(&ord, |_, idx| idx.ops().last().map(|entry| entry.op_type));
    assert_eq!(last_op_type, Some(op_type::RESTORE));
    verify_ok(&ord);
}

#[test]
fn revert_refuses_existing_conflicts_and_active_git_or_bisect_ops() {
    let ord = OrdHarness::shared("revert-guards");
    init_repo(&ord);

    write_work(&ord, "f.txt", b"base\n");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "f.txt", b"side a\n");
    save_repo(&ord, "side a");
    let side_a = load_view(&ord).branch(b"main").unwrap().clone();

    let side_b = create_commit(
        &ord,
        vec![base_id],
        &[(b"f.txt", EntryKind::File, b"side b\n")],
        "side b",
    );
    set_branch_and_wc(&ord, b"other", side_b, None);

    // Create a conflicted merge commit.
    let merge_out = ord.run_in_process(["merge", "other"]);
    assert!(merge_out.status.success());
    let conflicted_rev = load_view(&ord).working_copy;

    // Refuses to revert a revision with existing unresolved conflicts.
    let conflict_err = ord.run_in_process(["revert", "--parent", "1", &conflicted_rev.render()]);
    assert!(!conflict_err.status.success());
    let stderr = text(&conflict_err.stderr);
    assert!(
        stderr.contains("unresolved conflict"),
        "expected conflict refusal: {stderr}"
    );

    // Undo the conflicted merge so we can test the Git-operation guard.
    assert!(ord.run_in_process(["undo"]).status.success());

    // Simulate an active Git merge operation.
    let git_dir = ord.work().join(".git");
    if git_dir.is_dir() {
        fs::write(
            git_dir.join("MERGE_HEAD"),
            b"0000000000000000000000000000000000000000\n",
        )
        .unwrap();
        let blocked = ord.run_in_process(["revert", &side_a.render()]);
        assert!(!blocked.status.success());

        // --force overrides the Git-operation guard.
        let forced = ord.run_in_process(["revert", "--force", &side_a.render()]);
        assert!(
            forced.status.success(),
            "revert --force failed: {}",
            text(&forced.stderr)
        );
        let _ = fs::remove_file(git_dir.join("MERGE_HEAD"));
    }
    verify_ok(&ord);
}
