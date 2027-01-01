//! CLI integration tests for conservative blame-routed `ord absorb`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::path::Path;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::Repo;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::history::{Change, EntryKind, Tree};
use pqvcs_kernel::record::op_type;

use pqvcs_cli_test_support::{
    current_view, init_repo_with_snapshot as init_repo, inspect, load as get, ok_output as ok,
    op_types, read_work, stderr, stdout, write_work as write, OrdHarness,
};

const FROZEN_MAX_OP_TYPE: u64 = 27;

fn current_change(repo: &Repo, idx: &OpIndex) -> Change {
    get(repo, &current_view(repo, idx).working_copy)
}

fn read_tree_file(repo: &Repo, root: &pqvcs_kernel::hash::ObjectId, path: &str) -> Vec<u8> {
    let mut tree_id = root.clone();
    let mut parts = path.split('/');
    let mut part = parts.next().unwrap();
    loop {
        let tree: Tree = get(repo, &tree_id);
        let entry = tree
            .get(part.as_bytes())
            .unwrap_or_else(|| panic!("missing path {path} in tree"));
        if let Some(next) = parts.next() {
            assert_eq!(entry.kind, EntryKind::Directory);
            tree_id = entry.target.clone();
            part = next;
        } else {
            return read_file(repo.store(), &entry.target).unwrap();
        }
    }
}

fn count_files_recursively(dir: &Path) -> usize {
    if !dir.exists() {
        return 0;
    }
    let mut count = 0usize;
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            count += count_files_recursively(&path);
        } else {
            count += 1;
        }
    }
    count
}

fn op_count(ord: &OrdHarness) -> usize {
    inspect(ord, |_, idx| idx.ops().len())
}

fn assert_all_ops_frozen(ord: &OrdHarness) {
    for op in op_types(ord) {
        assert!(
            op <= FROZEN_MAX_OP_TYPE,
            "unexpected non-frozen op_type {op} (must be <= {FROZEN_MAX_OP_TYPE})"
        );
    }
}

#[test]
fn absorb_folds_multi_commit_hunks_replays_descendants_and_undoes_in_one_step() {
    let ord = OrdHarness::shared("absorb-multi-commit");
    init_repo(&ord);

    // Commit A: introduces section A in app.txt and base in other.txt.
    write(&ord, "app.txt", b"alpha-1\nalpha-2\nalpha-3\n");
    write(&ord, "other.txt", b"other-a1\nother-a2\nother-a3\n");
    ok(ord.run_in_process(["save", "-m", "commit A"]));

    // Commit B: appends section B to app.txt.
    write(
        &ord,
        "app.txt",
        b"alpha-1\nalpha-2\nalpha-3\nbeta-1\nbeta-2\nbeta-3\n",
    );
    ok(ord.run_in_process(["save", "-m", "commit B"]));

    // Commit C: appends section C to app.txt and section C to other.txt.
    write(
        &ord,
        "app.txt",
        b"alpha-1\nalpha-2\nalpha-3\nbeta-1\nbeta-2\nbeta-3\ngamma-1\ngamma-2\ngamma-3\n",
    );
    write(
        &ord,
        "other.txt",
        b"other-a1\nother-a2\nother-a3\nother-c1\nother-c2\nother-c3\n",
    );
    ok(ord.run_in_process(["save", "-m", "commit C"]));

    // Edit lines originating from A, B, and C in working copy (@).
    let edited_app = b"alpha-1\nalpha-2-fixed\nalpha-3\nbeta-1\nbeta-2-fixed\nbeta-3\ngamma-1\ngamma-2-fixed\ngamma-3\n";
    let edited_other = b"other-a1\nother-a2-fixed\nother-a3\nother-c1\nother-c2\nother-c3\n";
    write(&ord, "app.txt", edited_app);
    write(&ord, "other.txt", edited_other);

    // Snapshot counts before --dry-run to prove --dry-run is strictly read-only.
    let ops_before_dry = op_count(&ord);
    let objects_before_dry = count_files_recursively(&ord.work().join(".ord/objects"));
    let wc_state_before = fs::read(ord.work().join(".ord/wc-state")).unwrap();

    let dry = ok(ord.run_in_process(["absorb", "--dry-run"]));
    let dry_out = stdout(&dry);
    assert!(
        dry_out.contains("would absorb 4 hunks into 3 revisions"),
        "unexpected dry-run output:\n{dry_out}"
    );
    assert_eq!(op_count(&ord), ops_before_dry);
    assert_eq!(
        count_files_recursively(&ord.work().join(".ord/objects")),
        objects_before_dry
    );
    assert_eq!(
        fs::read(ord.work().join(".ord/wc-state")).unwrap(),
        wc_state_before
    );
    assert_eq!(read_work(&ord, "app.txt"), edited_app);
    assert_eq!(read_work(&ord, "other.txt"), edited_other);

    // Capture pre-absorb view (after snapshotting via status) for undo verification.
    ok(ord.run_in_process(["status"]));
    let pre_absorb_view = inspect(&ord, current_view);
    let ops_before_write = op_count(&ord);

    // Run ord absorb.
    let res = ok(ord.run_in_process(["absorb"]));
    let out = stdout(&res);
    assert!(
        out.contains("absorbed 4 hunks into 3 revisions (4 revisions rewritten)"),
        "unexpected absorb output:\n{out}"
    );

    // Exactly one op_type::REBASE operation was recorded (M8 1.0 format freeze).
    assert_eq!(op_count(&ord), ops_before_write + 1);
    assert_eq!(*op_types(&ord).last().unwrap(), op_type::REBASE);
    assert_all_ops_frozen(&ord);

    // Working copy is clean and still holds the final edited contents.
    assert_eq!(read_work(&ord, "app.txt"), edited_app);
    assert_eq!(read_work(&ord, "other.txt"), edited_other);
    let diff_after = ok(ord.run_in_process(["diff"]));
    assert!(
        stdout(&diff_after).trim().is_empty(),
        "expected clean @ after full absorb, got:\n{}",
        stdout(&diff_after)
    );

    // Verify each ancestor commit received its exact absorbed hunks.
    inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        let c: Change = get(repo, &wc.parents[0]);
        let b: Change = get(repo, &c.parents[0]);
        let a: Change = get(repo, &b.parents[0]);

        assert_eq!(wc.tree, c.tree, "@ should match rewritten commit C");
        assert_eq!(
            read_tree_file(repo, &a.tree, "app.txt"),
            b"alpha-1\nalpha-2-fixed\nalpha-3\n"
        );
        assert_eq!(
            read_tree_file(repo, &a.tree, "other.txt"),
            b"other-a1\nother-a2-fixed\nother-a3\n"
        );
        assert_eq!(
            read_tree_file(repo, &b.tree, "app.txt"),
            b"alpha-1\nalpha-2-fixed\nalpha-3\nbeta-1\nbeta-2-fixed\nbeta-3\n"
        );
        assert_eq!(read_tree_file(repo, &c.tree, "app.txt"), edited_app);
        assert_eq!(read_tree_file(repo, &c.tree, "other.txt"), edited_other);
    });

    ok(ord.run_in_process(["verify"]));

    // Single `ord undo` restores exact pre-absorb view and working copy.
    ok(ord.run_in_process(["undo"]));
    let post_undo_view = inspect(&ord, current_view);
    assert_eq!(post_undo_view.working_copy, pre_absorb_view.working_copy);
    assert_eq!(read_work(&ord, "app.txt"), edited_app);
    assert_eq!(read_work(&ord, "other.txt"), edited_other);
    ok(ord.run_in_process(["verify"]));
}

#[test]
fn absorb_json_envelope_covers_dry_run_write_and_noop() {
    let ord = OrdHarness::shared("absorb-json");
    init_repo(&ord);

    write(&ord, "doc.txt", b"line1\nline2\nline3\n");
    ok(ord.run_in_process(["save", "-m", "initial"]));

    // No changes yet -> noop JSON.
    let noop_out = stdout(&ok(ord.run_in_process(["absorb", "--json"])));
    assert!(
        noop_out.contains("\"schema\":\"ordinality.cli.v1\""),
        "{noop_out}"
    );
    assert!(noop_out.contains("\"command\":\"absorb\""), "{noop_out}");
    assert!(noop_out.contains("\"ok\":true"), "{noop_out}");
    assert!(
        noop_out.contains("\"schema\":\"pqvcs/absorb/v1\""),
        "{noop_out}"
    );
    assert!(noop_out.contains("\"dry_run\":false"), "{noop_out}");
    assert!(noop_out.contains("\"noop\":true"), "{noop_out}");
    assert!(noop_out.contains("\"op_id\":null"), "{noop_out}");

    // Modify line2 and check --dry-run --json.
    write(&ord, "doc.txt", b"line1\nline2-edited\nline3\n");
    let dry_json = stdout(&ok(ord.run_in_process(["absorb", "--dry-run", "--json"])));
    assert!(
        dry_json.contains("\"schema\":\"ordinality.cli.v1\""),
        "{dry_json}"
    );
    assert!(
        dry_json.contains("\"schema\":\"pqvcs/absorb/v1\""),
        "{dry_json}"
    );
    assert!(dry_json.contains("\"dry_run\":true"), "{dry_json}");
    assert!(dry_json.contains("\"noop\":false"), "{dry_json}");
    assert!(dry_json.contains("\"op_id\":null"), "{dry_json}");
    assert!(dry_json.contains("\"absorbed_hunk_count\":1"), "{dry_json}");
    assert!(
        dry_json.contains("\"new_target_revision\":null"),
        "{dry_json}"
    );

    // Perform write with --json.
    let write_json = stdout(&ok(ord.run_in_process(["absorb", "--json"])));
    assert!(
        write_json.contains("\"schema\":\"ordinality.cli.v1\""),
        "{write_json}"
    );
    assert!(
        write_json.contains("\"schema\":\"pqvcs/absorb/v1\""),
        "{write_json}"
    );
    assert!(write_json.contains("\"dry_run\":false"), "{write_json}");
    assert!(write_json.contains("\"noop\":false"), "{write_json}");
    assert!(!write_json.contains("\"op_id\":null"), "{write_json}");
    assert!(
        write_json.contains("\"absorbed_hunk_count\":1"),
        "{write_json}"
    );
    assert!(write_json.contains("\"rewritten_count\":2"), "{write_json}");
    assert!(write_json.contains("\"role\":\"target\""), "{write_json}");
    assert!(write_json.contains("\"role\":\"source\""), "{write_json}");
}

#[test]
fn absorb_skips_ambiguous_multi_owner_binary_new_and_deleted_leaving_them_in_source() {
    let ord = OrdHarness::shared("absorb-skips");
    init_repo(&ord);

    // Commit 1: creates text.txt (section 1), delete_me.txt, bin.dat.
    write(&ord, "text.txt", b"a1\na2\na3\n");
    write(&ord, "delete_me.txt", b"to be deleted\n");
    write(&ord, "bin.dat", b"\x00\x01\x02\x03");
    ok(ord.run_in_process(["save", "-m", "c1"]));

    // Commit 2: appends section 2 to text.txt.
    write(&ord, "text.txt", b"a1\na2\na3\nb1\nb2\nb3\n");
    ok(ord.run_in_process(["save", "-m", "c2"]));

    // In @:
    // - Edit a2 -> a2-fixed (unambiguous -> c1)
    // - Insert a line right between a3 (c1) and b1 (c2) -> ambiguous insertion
    // - Replace a3+b1 together -> multi_owner (or test both separately!)
    // Let's test:
    // 1. text.txt: edit a1 -> a1-fixed (c1), insert "ambig\n" between a3 (c1) and b1 (c2), edit b3 -> b3-fixed (c2).
    write(
        &ord,
        "text.txt",
        b"a1-fixed\na2\na3\nambig\nb1\nb2\nb3-fixed\n",
    );
    // 2. multi.txt: created in c1/c2 for multi_owner test.
    // 3. new_file.txt: newly created
    write(&ord, "new_file.txt", b"brand new\n");
    // 4. delete_me.txt: deleted
    fs::remove_file(ord.work().join("delete_me.txt")).unwrap();
    // 5. bin.dat: binary modified
    write(&ord, "bin.dat", b"\x00\x01\x02\xff");

    let json_out = stdout(&ok(ord.run_in_process(["absorb", "--json"])));
    assert!(json_out.contains("\"absorbed_hunk_count\":2"), "{json_out}");
    assert!(json_out.contains("\"skipped_hunk_count\":4"), "{json_out}");
    assert!(json_out.contains("\"reason\":\"ambiguous\""), "{json_out}");
    assert!(json_out.contains("\"reason\":\"new_file\""), "{json_out}");
    assert!(
        json_out.contains("\"reason\":\"deleted_file\""),
        "{json_out}"
    );
    assert!(
        json_out.contains("\"reason\":\"binary_file\""),
        "{json_out}"
    );

    // Verify absorbed hunks landed in c1 and c2, and skipped hunks stayed in @.
    inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        let c2: Change = get(repo, &wc.parents[0]);
        let c1: Change = get(repo, &c2.parents[0]);

        assert_eq!(
            read_tree_file(repo, &c1.tree, "text.txt"),
            b"a1-fixed\na2\na3\n"
        );
        assert_eq!(
            read_tree_file(repo, &c2.tree, "text.txt"),
            b"a1-fixed\na2\na3\nb1\nb2\nb3-fixed\n"
        );
        assert_eq!(
            read_tree_file(repo, &wc.tree, "text.txt"),
            b"a1-fixed\na2\na3\nambig\nb1\nb2\nb3-fixed\n"
        );
    });
    assert_eq!(read_work(&ord, "new_file.txt"), b"brand new\n");
    assert!(!ord.work().join("delete_me.txt").exists());
    assert_eq!(read_work(&ord, "bin.dat"), b"\x00\x01\x02\xff");

    // Now test multi_owner hunk: edit a3 and b1 together in one contiguous hunk.
    write(
        &ord,
        "text.txt",
        b"a1-fixed\na2\ncombined-a3-b1\nb2\nb3-fixed\n",
    );
    let multi_json = stdout(&ok(ord.run_in_process([
        "absorb",
        "--dry-run",
        "--json",
        "text.txt",
    ])));
    assert!(multi_json.contains("\"noop\":true"), "{multi_json}");
    assert!(
        multi_json.contains("\"reason\":\"multi_owner\""),
        "{multi_json}"
    );
}

#[test]
fn absorb_supports_from_and_paths_filter_and_refuses_conflicts() {
    let ord = OrdHarness::shared("absorb-from-paths-conflicts");
    init_repo(&ord);

    write(&ord, "f1.txt", b"f1-a\nf1-b\n");
    write(&ord, "f2.txt", b"f2-a\nf2-b\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    // Edit both f1.txt and f2.txt, save as a fixup commit, then create a child commit.
    write(&ord, "f1.txt", b"f1-a-fix\nf1-b\n");
    write(&ord, "f2.txt", b"f2-a-fix\nf2-b\n");
    ok(ord.run_in_process(["save", "-m", "fixup"]));

    // Absorb only f1.txt from @- (the fixup commit), leaving f2.txt in @-.
    let out = stdout(&ok(ord.run_in_process(["absorb", "--from", "@-", "f1.txt"])));
    assert!(out.contains("absorbed 1 hunk into 1 revision"), "{out}");

    inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        let fixup: Change = get(repo, &wc.parents[0]);
        let base: Change = get(repo, &fixup.parents[0]);
        assert_eq!(
            read_tree_file(repo, &base.tree, "f1.txt"),
            b"f1-a-fix\nf1-b\n"
        );
        assert_eq!(read_tree_file(repo, &base.tree, "f2.txt"), b"f2-a\nf2-b\n");
        assert_eq!(
            read_tree_file(repo, &fixup.tree, "f2.txt"),
            b"f2-a-fix\nf2-b\n"
        );
    });

    // Create a conflict in @ via merge/rebase and verify `ord absorb` refuses it.
    let ord2 = OrdHarness::shared("absorb-conflict-guard");
    init_repo(&ord2);
    write(&ord2, "c.txt", b"base\n");
    ok(ord2.run_in_process(["save", "-m", "base"]));
    let base_rev = inspect(&ord2, |repo, idx| {
        let wc = current_change(repo, idx);
        hex::encode(wc.parents[0].digest())
    });

    write(&ord2, "c.txt", b"side-a\n");
    ok(ord2.run_in_process(["save", "-m", "side-a"]));
    let side_a = inspect(&ord2, |repo, idx| {
        let wc = current_change(repo, idx);
        hex::encode(wc.parents[0].digest())
    });

    ok(ord2.run_in_process(["switch", "--detach", &base_rev[..12]]));
    write(&ord2, "c.txt", b"side-b\n");
    ok(ord2.run_in_process(["save", "-m", "side-b"]));
    // Rebase side-b onto side-a to produce a single-parent conflicted commit,
    // then check that `ord absorb` refuses to absorb from a conflicted ancestor/source.
    ok(ord2.run_in_process(["rebase", "-s", "@-", "-d", &side_a[..12]]));

    let failed = ord2.run_in_process(["absorb"]);
    assert!(
        !failed.status.success(),
        "absorb must refuse conflicted revision"
    );
    let err = stderr(&failed);
    assert!(
        err.contains("unresolved conflict"),
        "expected unresolved conflict error, got: {err}"
    );
}

#[test]
fn absorb_refuses_conflicted_blamed_target_when_source_is_clean() {
    let ord = OrdHarness::shared("absorb-conflicted-blamed-target");
    init_repo(&ord);

    // Base commit with two files: c.txt (will conflict) and clean.txt.
    write(&ord, "c.txt", b"base\n");
    write(&ord, "clean.txt", b"clean-1\nclean-2\nclean-3\n");
    ok(ord.run_in_process(["save", "-m", "base"]));
    let base_rev = inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        hex::encode(wc.parents[0].digest())
    });

    // Side A edits c.txt.
    write(&ord, "c.txt", b"side-a\n");
    ok(ord.run_in_process(["save", "-m", "side-a"]));
    let side_a = inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        hex::encode(wc.parents[0].digest())
    });

    // Side B branches from base, edits c.txt (conflicts with side-a) and clean.txt.
    ok(ord.run_in_process(["switch", "--detach", &base_rev[..12]]));
    write(&ord, "c.txt", b"side-b\n");
    write(&ord, "clean.txt", b"clean-1\nclean-2-b\nclean-3\n");
    ok(ord.run_in_process(["save", "-m", "side-b"]));

    // Rebase side-b onto side-a so side-b has an unresolved conflict in c.txt.
    ok(ord.run_in_process(["rebase", "-s", "@-", "-d", &side_a[..12]]));

    // Resolve c.txt in @ so @ itself is clean while its parent (side-b) remains conflicted.
    ok(ord.run_in_process(["resolve", "--take", "ours", "c.txt"]));
    write(&ord, "clean.txt", b"clean-1\nclean-2-b-fixed\nclean-3\n");

    let failed = ord.run_in_process(["absorb"]);
    assert!(
        !failed.status.success(),
        "absorb must refuse when a blamed mutable target has an unresolved conflict"
    );
    let err = stderr(&failed);
    assert!(
        err.contains("cannot absorb into revision") && err.contains("unresolved conflict"),
        "expected 'cannot absorb into revision ... unresolved conflict', got: {err}"
    );
}

#[test]
fn absorb_enforces_into_revset_and_skips_out_of_scope_hunks() {
    let ord = OrdHarness::shared("absorb-into-scope");
    init_repo(&ord);

    write(&ord, "doc.txt", b"a1\na2\na3\n");
    ok(ord.run_in_process(["save", "-m", "commit A"]));

    write(&ord, "doc.txt", b"a1\na2\na3\nb1\nb2\nb3\n");
    ok(ord.run_in_process(["save", "-m", "commit B"]));

    // Edit lines from both A and B, but restrict --into to @- (commit B only).
    write(&ord, "doc.txt", b"a1\na2-fix\na3\nb1\nb2-fix\nb3\n");
    let json_out = stdout(&ok(ord.run_in_process(["absorb", "--into", "@-", "--json"])));
    assert!(json_out.contains("\"absorbed_hunk_count\":1"), "{json_out}");
    assert!(json_out.contains("\"skipped_hunk_count\":1"), "{json_out}");
    assert!(
        json_out.contains("\"reason\":\"out_of_scope\""),
        "{json_out}"
    );

    inspect(&ord, |repo, idx| {
        let wc = current_change(repo, idx);
        let b: Change = get(repo, &wc.parents[0]);
        let a: Change = get(repo, &b.parents[0]);
        // Commit A was out of scope and remains untouched.
        assert_eq!(read_tree_file(repo, &a.tree, "doc.txt"), b"a1\na2\na3\n");
        // Commit B absorbed its hunk.
        assert_eq!(
            read_tree_file(repo, &b.tree, "doc.txt"),
            b"a1\na2\na3\nb1\nb2-fix\nb3\n"
        );
        // Working copy retains only the unabsorbed edit to A's line.
        assert_eq!(
            read_tree_file(repo, &wc.tree, "doc.txt"),
            b"a1\na2-fix\na3\nb1\nb2-fix\nb3\n"
        );
    });
}
