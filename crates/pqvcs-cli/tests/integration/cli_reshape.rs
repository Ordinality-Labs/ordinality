//! CLI integration tests for partial `ord save [PATHS...]` and commit-reshaping
//! commands (`ord describe`, `ord squash`, `ord split`, `ord abandon`).

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::Repo;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::{
    current_view, init_repo_with_snapshot as init_repo, inspect, load as get, ok_output as ok,
    op_types, read_work, set_case_insensitive, stderr, stdout, with_write_repo,
    write_work as write, OrdHarness,
};

const FROZEN_MAX_OP_TYPE: u64 = 27;

fn current_change(repo: &Repo, idx: &OpIndex) -> Change {
    get(repo, &current_view(repo, idx).working_copy)
}

fn tree_entry(
    repo: &Repo,
    root: &ObjectId,
    path: &str,
) -> Option<pqvcs_kernel::history::TreeEntry> {
    let mut tree = root.clone();
    let mut parts = path.split('/');
    let mut part = parts.next().unwrap();
    loop {
        let decoded: Tree = get(repo, &tree);
        let entry = decoded.get(part.as_bytes())?.clone();
        if let Some(next) = parts.next() {
            if entry.kind != EntryKind::Directory {
                return None;
            }
            tree = entry.target;
            part = next;
        } else {
            return Some(entry);
        }
    }
}

fn verify_ok(ord: &OrdHarness) {
    ok(ord.run_in_process(["verify"]));
}

fn assert_all_ops_frozen(ord: &OrdHarness) {
    for op in op_types(ord) {
        assert!(
            op <= FROZEN_MAX_OP_TYPE,
            "unexpected non-frozen op_type {op} (must be <= {FROZEN_MAX_OP_TYPE})"
        );
    }
}

fn op_count(ord: &OrdHarness) -> usize {
    inspect(ord, |_, idx| idx.ops().len())
}

fn change_id_hex(id: &ChangeId) -> String {
    id.render()
}

fn obj_hex(id: &ObjectId) -> String {
    hex::encode(id.digest())
}

#[test]
fn partial_save_commits_selected_paths_preserves_rest_and_undoes() {
    let ord = OrdHarness::shared("partial-save-basic");
    init_repo(&ord);

    write(&ord, "a.txt", b"a-v1\n");
    write(&ord, "b.txt", b"b-v1\n");
    write(&ord, "sub/c.txt", b"c-v1\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    // Modify three files, then save only a.txt.
    write(&ord, "a.txt", b"a-v2\n");
    write(&ord, "b.txt", b"b-v2\n");
    write(&ord, "sub/c.txt", b"c-v2\n");

    ok(ord.run_in_process(["save", "-m", "only a", "a.txt"]));

    // Disk contents must be completely untouched.
    assert_eq!(read_work(&ord, "a.txt"), b"a-v2\n");
    assert_eq!(read_work(&ord, "b.txt"), b"b-v2\n");
    assert_eq!(read_work(&ord, "sub/c.txt"), b"c-v2\n");

    // Saved revision (@-) has a-v2, b-v1, c-v1; @ has a-v2, b-v2, c-v2.
    inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        let saved: Change = get(repo, &wc.parents[0]);
        assert_eq!(saved.description, b"only a");
        assert_ne!(
            tree_entry(repo, &saved.tree, "a.txt").unwrap().target,
            tree_entry(repo, &get::<Change>(repo, &saved.parents[0]).tree, "a.txt")
                .unwrap()
                .target
        );
        assert_eq!(
            tree_entry(repo, &saved.tree, "b.txt").unwrap().target,
            tree_entry(repo, &get::<Change>(repo, &saved.parents[0]).tree, "b.txt")
                .unwrap()
                .target
        );
        assert_ne!(
            tree_entry(repo, &wc.tree, "b.txt").unwrap().target,
            tree_entry(repo, &saved.tree, "b.txt").unwrap().target
        );
        assert_eq!(
            idx.ops().last().unwrap().op_type,
            op_type::SAVE,
            "partial save must use op_type::SAVE"
        );
    });

    verify_ok(&ord);

    // Save directory prefix `sub`.
    ok(ord.run_in_process(["save", "-m", "only sub", "sub"]));

    inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        let saved: Change = get(repo, &wc.parents[0]);
        assert_eq!(saved.description, b"only sub");
        // sub/c.txt is now equal between saved and wc, while b.txt still differs.
        assert_eq!(
            tree_entry(repo, &wc.tree, "sub/c.txt").unwrap().target,
            tree_entry(repo, &saved.tree, "sub/c.txt").unwrap().target
        );
        assert_ne!(
            tree_entry(repo, &wc.tree, "b.txt").unwrap().target,
            tree_entry(repo, &saved.tree, "b.txt").unwrap().target
        );
    });
    verify_ok(&ord);

    // Undo the directory partial save atomically.
    ok(ord.run_in_process(["undo"]));
    inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        let parent: Change = get(repo, &wc.parents[0]);
        assert_eq!(parent.description, b"only a");
    });
    verify_ok(&ord);
    assert_all_ops_frozen(&ord);
}

#[test]
fn partial_save_path_validation_and_case_folding() {
    let ord = OrdHarness::shared("partial-save-paths");
    init_repo(&ord);

    write(&ord, "a.txt", b"a-v1\n");
    write(&ord, "unchanged.txt", b"same\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    write(&ord, "a.txt", b"a-v2\n");

    // Nonexistent path returns clear error.
    let missing = ord.run_in_process(["save", "-m", "bad", "no_such_file.txt"]);
    assert!(
        !missing.status.success(),
        "saving nonexistent path must fail"
    );
    assert!(
        stderr(&missing).contains("no_such_file.txt"),
        "error should mention missing path: {}",
        stderr(&missing)
    );

    // Existing unchanged path returns nothing-to-save error.
    let unchanged = ord.run_in_process(["save", "-m", "noop", "unchanged.txt"]);
    assert!(
        !unchanged.status.success(),
        "saving unchanged path must fail"
    );
    assert!(
        stderr(&unchanged)
            .to_lowercase()
            .contains("nothing to save"),
        "error should mention nothing to save: {}",
        stderr(&unchanged)
    );

    // Case-insensitive resolution matches `A.TXT` -> `a.txt`.
    set_case_insensitive(&ord, true);
    ok(ord.run_in_process(["save", "-m", "folded", "A.TXT"]));
    verify_ok(&ord);
}

#[test]
fn partial_save_under_scoped_agent_ignores_unrelated_wc_edits() {
    let ord = OrdHarness::shared("partial-save-agent-scope");
    init_repo(&ord);

    write(&ord, "docs/other.md", b"doc-v1\n");
    write(&ord, "src/lib.rs", b"pub fn a() {}\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    // Pre-existing human edit outside agent scope.
    write(&ord, "docs/other.md", b"doc-human-wip\n");
    // Agent edit inside scope.
    write(&ord, "src/lib.rs", b"pub fn a() -> i32 { 1 }\n");

    let ord_bin = pqvcs_cli_test_support::binary();
    let ord_bin = ord_bin.to_str().unwrap();

    // Saving the in-scope path succeeds despite unrelated out-of-scope edits in @.
    ok(ord.run([
        "agent",
        "--scope",
        "src/**",
        "--",
        ord_bin,
        "save",
        "-m",
        "agent partial save",
        "src/lib.rs",
    ]));
    verify_ok(&ord);

    // Unrelated edit is preserved in working copy.
    assert_eq!(read_work(&ord, "docs/other.md"), b"doc-human-wip\n");

    // Attempting to save the out-of-scope path under the same scope is refused.
    let denied = ord.run([
        "agent",
        "--scope",
        "src/**",
        "--",
        ord_bin,
        "save",
        "-m",
        "should fail",
        "docs/other.md",
    ]);
    assert!(
        !denied.status.success(),
        "saving out-of-scope path under scoped agent must fail"
    );
    assert!(
        stderr(&denied).contains("scope") || stderr(&denied).contains("docs/other.md"),
        "expected scope error, got: {}",
        stderr(&denied)
    );
    verify_ok(&ord);
    assert_all_ops_frozen(&ord);
}

#[test]
fn describe_updates_message_preserves_change_id_replays_descendants_and_undoes() {
    let ord = OrdHarness::shared("reshape-describe");
    init_repo(&ord);

    write(&ord, "a.txt", b"one\n");
    ok(ord.run_in_process(["save", "-m", "c1"]));
    let (c1_id, c1_change_id) = inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        let c1_id = wc.parents[0].clone();
        let c1: Change = get(repo, &c1_id);
        (c1_id, c1.id)
    });

    write(&ord, "b.txt", b"two\n");
    ok(ord.run_in_process(["save", "-m", "c2"]));

    // Dry-run must not mutate .ord/.
    let before_ops = op_count(&ord);
    let dry = ok(ord.run_in_process([
        "describe",
        "-r",
        &obj_hex(&c1_id)[..12],
        "-m",
        "c1 updated",
        "--dry-run",
    ]));
    assert!(stdout(&dry).contains("would describe"));
    assert_eq!(op_count(&ord), before_ops);

    // Real describe on ancestor c1.
    ok(ord.run_in_process(["describe", "-r", &obj_hex(&c1_id)[..12], "-m", "c1 updated"]));

    inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        let c2: Change = get(repo, &wc.parents[0]);
        let new_c1: Change = get(repo, &c2.parents[0]);
        assert_eq!(new_c1.description, b"c1 updated");
        assert_eq!(new_c1.id, c1_change_id, "ChangeId must be preserved");
        assert_eq!(new_c1.predecessors, vec![c1_id.clone()]);
        assert_eq!(idx.ops().last().unwrap().op_type, op_type::REBASE);
    });

    // evolog shows the predecessor.
    let evolog = ok(ord.run_in_process(["evolog", "-r", &change_id_hex(&c1_change_id)[..12]]));
    assert!(stdout(&evolog).contains("c1 updated"));
    assert!(stdout(&evolog).contains("c1"));

    verify_ok(&ord);

    // Describe @ directly (default revision).
    ok(ord.run_in_process(["describe", "-m", "wip"]));
    inspect(&ord, |repo, idx| {
        assert_eq!(current_change(repo, idx).description, b"wip");
    });
    verify_ok(&ord);

    // Undo restores previous state atomically.
    ok(ord.run_in_process(["undo"]));
    inspect(&ord, |repo, idx| {
        assert_eq!(current_change(repo, idx).description, b"");
    });
    verify_ok(&ord);
    assert_all_ops_frozen(&ord);
}

#[test]
fn squash_full_partial_descendants_conflicts_dry_run_and_undo() {
    let ord = OrdHarness::shared("reshape-squash");
    init_repo(&ord);

    write(&ord, "a.txt", b"a1\n");
    write(&ord, "b.txt", b"b1\n");
    ok(ord.run_in_process(["save", "-m", "c1"]));
    let c1_id = inspect(&ord, |repo, idx| {
        current_change(repo, idx).parents[0].clone()
    });

    write(&ord, "a.txt", b"a2\n");
    write(&ord, "b.txt", b"b2\n");
    ok(ord.run_in_process(["save", "-m", "c2"]));
    let c2_id = inspect(&ord, |repo, idx| {
        current_change(repo, idx).parents[0].clone()
    });

    write(&ord, "c.txt", b"c1\n");
    ok(ord.run_in_process(["save", "-m", "c3"]));

    // Dry-run partial squash of a.txt from c2 into c1.
    let before_ops = op_count(&ord);
    ok(ord.run_in_process([
        "squash",
        "--from",
        &obj_hex(&c2_id)[..12],
        "--into",
        &obj_hex(&c1_id)[..12],
        "-m",
        "c1+a",
        "--dry-run",
        "a.txt",
    ]));
    assert_eq!(op_count(&ord), before_ops);

    // Real partial squash of a.txt from c2 into c1.
    ok(ord.run_in_process([
        "squash",
        "--from",
        &obj_hex(&c2_id)[..12],
        "--into",
        &obj_hex(&c1_id)[..12],
        "-m",
        "c1+a",
        "a.txt",
    ]));

    inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        let c3: Change = get(repo, &wc.parents[0]);
        let new_c2: Change = get(repo, &c3.parents[0]);
        let new_c1: Change = get(repo, &new_c2.parents[0]);
        assert_eq!(new_c1.description, b"c1+a");
        assert_eq!(new_c1.predecessors, vec![c1_id.clone(), c2_id.clone()]);
        // a.txt is now equal in new_c1 and new_c2; b.txt still differs.
        assert_eq!(
            tree_entry(repo, &new_c1.tree, "a.txt").unwrap().target,
            tree_entry(repo, &new_c2.tree, "a.txt").unwrap().target
        );
        assert_ne!(
            tree_entry(repo, &new_c1.tree, "b.txt").unwrap().target,
            tree_entry(repo, &new_c2.tree, "b.txt").unwrap().target
        );
        assert_eq!(idx.ops().last().unwrap().op_type, op_type::REBASE);
    });
    verify_ok(&ord);

    // Undo partial squash, then do a full squash of @ into @-.
    ok(ord.run_in_process(["undo"]));
    write(&ord, "d.txt", b"d1\n");
    ok(ord.run_in_process(["squash", "-m", "c3+d"]));
    inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        let dest: Change = get(repo, &wc.parents[0]);
        assert_eq!(dest.description, b"c3+d");
        assert_eq!(dest.predecessors.len(), 2);
        assert!(tree_entry(repo, &dest.tree, "d.txt").is_some());
    });
    verify_ok(&ord);
    assert_all_ops_frozen(&ord);
}

#[test]
fn split_partitions_revision_preserves_first_change_id_replays_descendants_and_undoes() {
    let ord = OrdHarness::shared("reshape-split");
    init_repo(&ord);

    write(&ord, "a.txt", b"a1\n");
    write(&ord, "b.txt", b"b1\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    write(&ord, "a.txt", b"a2\n");
    write(&ord, "b.txt", b"b2\n");
    ok(ord.run_in_process(["save", "-m", "both"]));
    let (both_id, both_change_id) = inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        let id = wc.parents[0].clone();
        let ch: Change = get(repo, &id);
        (id, ch.id)
    });

    write(&ord, "c.txt", b"c1\n");
    ok(ord.run_in_process(["save", "-m", "after"]));

    // Dry-run split.
    let before_ops = op_count(&ord);
    ok(ord.run_in_process([
        "split",
        "-r",
        &obj_hex(&both_id)[..12],
        "-m",
        "only a",
        "--dry-run",
        "a.txt",
    ]));
    assert_eq!(op_count(&ord), before_ops);

    // Real split.
    ok(ord.run_in_process([
        "split",
        "-r",
        &obj_hex(&both_id)[..12],
        "-m",
        "only a",
        "a.txt",
    ]));

    inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        let after: Change = get(repo, &wc.parents[0]);
        let second: Change = get(repo, &after.parents[0]);
        let first: Change = get(repo, &second.parents[0]);
        let base: Change = get(repo, &first.parents[0]);

        assert_eq!(first.id, both_change_id, "first keeps original ChangeId");
        assert_ne!(second.id, both_change_id, "second gets new ChangeId");
        assert_eq!(first.predecessors, vec![both_id.clone()]);
        assert_eq!(second.predecessors, vec![both_id.clone()]);
        assert_eq!(first.description, b"only a");
        assert_eq!(second.description, b"both");

        // first has a2 and b1; second has a2 and b2.
        assert_ne!(
            tree_entry(repo, &first.tree, "a.txt").unwrap().target,
            tree_entry(repo, &base.tree, "a.txt").unwrap().target
        );
        assert_eq!(
            tree_entry(repo, &first.tree, "b.txt").unwrap().target,
            tree_entry(repo, &base.tree, "b.txt").unwrap().target
        );
        assert_ne!(
            tree_entry(repo, &second.tree, "b.txt").unwrap().target,
            tree_entry(repo, &first.tree, "b.txt").unwrap().target
        );
        assert_eq!(idx.ops().last().unwrap().op_type, op_type::REBASE);
    });
    verify_ok(&ord);

    // Undo split atomically.
    ok(ord.run_in_process(["undo"]));
    inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        let after: Change = get(repo, &wc.parents[0]);
        assert_eq!(after.parents[0], both_id);
    });
    verify_ok(&ord);
    assert_all_ops_frozen(&ord);
}

#[test]
fn abandon_middle_working_copy_and_leaf_with_conflicts_dry_run_and_undo() {
    let ord = OrdHarness::shared("reshape-abandon");
    init_repo(&ord);

    write(&ord, "f.txt", b"line1\n");
    ok(ord.run_in_process(["save", "-m", "c1"]));
    let c1_id = inspect(&ord, |repo, idx| {
        current_change(repo, idx).parents[0].clone()
    });

    write(&ord, "f.txt", b"line2\n");
    ok(ord.run_in_process(["save", "-m", "c2"]));
    let c2_id = inspect(&ord, |repo, idx| {
        current_change(repo, idx).parents[0].clone()
    });

    write(&ord, "f.txt", b"line3\n");
    ok(ord.run_in_process(["save", "-m", "c3"]));

    // Dry-run abandon of middle revision c2.
    let before_ops = op_count(&ord);
    ok(ord.run_in_process(["abandon", &obj_hex(&c2_id)[..12], "--dry-run"]));
    assert_eq!(op_count(&ord), before_ops);

    // Abandon middle revision c2; c3 replays onto c1 with conflict preserved.
    ok(ord.run_in_process(["abandon", &obj_hex(&c2_id)[..12]]));
    inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        let new_c3: Change = get(repo, &wc.parents[0]);
        assert_eq!(new_c3.parents, vec![c1_id.clone()]);
        assert_eq!(
            tree_entry(repo, &new_c3.tree, "f.txt").unwrap().kind,
            EntryKind::Conflict,
            "replaying c3 onto c1 after dropping c2 should preserve conflict"
        );
        assert_eq!(idx.ops().last().unwrap().op_type, op_type::REBASE);
    });
    verify_ok(&ord);

    // Undo middle abandon so working tree is clean again.
    ok(ord.run_in_process(["undo"]));
    verify_ok(&ord);

    // Modify @ and abandon @ (default): working copy should be checked out back to c3's tree.
    write(&ord, "f.txt", b"dirty-wip\n");
    write(&ord, "extra.txt", b"temp\n");
    ok(ord.run_in_process(["abandon"]));
    assert_eq!(read_work(&ord, "f.txt"), b"line3\n");
    assert!(
        !ord.work().join("extra.txt").exists(),
        "extra.txt should be removed on @ abandon checkout"
    );
    verify_ok(&ord);

    // Create a side branch with a leaf revision and abandon that leaf revision
    // (no descendants; exercises CreatedCount::AtLeast(1) predecessor-linked @).
    let (leaf_parent, leaf_id) = with_write_repo(&ord, |repo, idx, signer| {
        let view = current_view(repo, idx);
        let wc: Change = get(repo, &view.working_copy);
        let parent_id = wc.parents[0].clone();
        let parent_change: Change = get(repo, &parent_id);
        let leaf = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![parent_id.clone()],
            predecessors: Vec::new(),
            tree: parent_change.tree,
            description: b"side-leaf".to_vec(),
            time: SystemClock.now(),
        };
        let leaf_id = repo.store().put(&leaf.encode().unwrap()).unwrap();
        let mut branches = view.branches().to_vec();
        branches.push((b"side".to_vec(), leaf_id.clone()));
        let next_view = View::new(view.working_copy.clone(), branches).unwrap();
        record(
            repo,
            idx,
            signer,
            op_type::RESTORE,
            &next_view,
            std::slice::from_ref(&leaf_id),
            None,
        )
        .unwrap();
        (parent_id, leaf_id)
    });

    ok(ord.run_in_process(["abandon", &obj_hex(&leaf_id)[..12]]));
    inspect(&ord, |repo, idx| {
        let view: View = current_view(repo, idx);
        let side_tip = view
            .branches()
            .iter()
            .find(|(name, _)| name.as_slice() == b"side")
            .map(|(_, tip)| tip.clone())
            .expect("side branch should still exist");
        assert_eq!(side_tip, leaf_parent);
    });
    verify_ok(&ord);

    // Undo leaf abandon.
    ok(ord.run_in_process(["undo"]));
    verify_ok(&ord);
    assert_all_ops_frozen(&ord);
    let _ = fs::metadata(ord.work());
}
