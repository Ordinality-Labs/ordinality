//! Integration tests for automatic descendant replay on mid-stack `ord save --amend`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::ffi::OsStr;
use std::io::Cursor;
use std::path::PathBuf;
use std::process::Output;

use pqvcs_cli::commands::save::{save_with_terminal_and_input_for_test, SaveArgs};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::{
    current_view, init_repo_with_snapshot, inspect, load as get, ok_output, stderr, stdout,
    write_work as write, OrdHarness,
};

fn init_repo(name: &str) -> OrdHarness {
    let ord = OrdHarness::shared(name);
    init_repo_with_snapshot(&ord);
    ord
}

fn ok<I, S>(ord: &OrdHarness, args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    ok_output(ord.run_in_process(args))
}

fn blob_at(repo: &pqvcs_cli::repo::Repo, tree_id: &ObjectId, name: &str) -> Option<Vec<u8>> {
    let tree: Tree = get(repo, tree_id);
    let entry = tree.get(name.as_bytes())?;
    if entry.kind != EntryKind::File {
        return None;
    }
    let raw = repo.store().get(&entry.target).unwrap();
    let mut dec =
        pqvcs_kernel::encoding::Decoder::new(&raw, pqvcs_kernel::encoding::DomainTag::BLOB)
            .unwrap();
    let bytes = dec.bytes().unwrap().to_vec();
    dec.finish().unwrap();
    Some(bytes)
}

fn entry_kind_at(
    repo: &pqvcs_cli::repo::Repo,
    tree_id: &ObjectId,
    name: &str,
) -> Option<EntryKind> {
    let tree: Tree = get(repo, tree_id);
    tree.get(name.as_bytes()).map(|e| e.kind)
}

fn snapshot_ord_dir(ord: &OrdHarness) -> Vec<(PathBuf, Vec<u8>)> {
    fn walk(root: &std::path::Path, dir: &std::path::Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap())
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let rel = path.strip_prefix(root).unwrap().to_path_buf();
                let bytes = std::fs::read(&path).unwrap();
                out.push((rel, bytes));
            }
        }
    }
    let mut out = Vec::new();
    walk(ord.dir(), ord.dir(), &mut out);
    out
}

#[test]
fn mid_stack_save_amend_replays_descendants_advances_branches_and_single_undo_restores() {
    let ord = init_repo("amend-replay-linear-and-branching");

    // Base commit on `main`.
    write(&ord, "base.txt", b"base v1\n");
    ok(&ord, ["save", "-m", "base"]);
    let base_rev = inspect(&ord, |repo, idx| {
        current_view(repo, idx).branch(b"main").unwrap().clone()
    });

    // Stack branch 1: base -> child1 (branch `feat-a`) -> grandchild1 (branch `feat-b`).
    ok(&ord, ["branch", "create", "feat-a"]);
    ok(&ord, ["switch", "feat-a"]);
    write(&ord, "a.txt", b"from child1\n");
    ok(&ord, ["save", "-m", "child1"]);

    ok(&ord, ["branch", "create", "feat-b"]);
    ok(&ord, ["switch", "feat-b"]);
    write(&ord, "b.txt", b"from grandchild1\n");
    ok(&ord, ["save", "-m", "grandchild1"]);

    // Stack branch 2 (branching stack): base -> sibling (branch `feat-c`).
    ok(
        &ord,
        ["switch", "--detach", &hex::encode(base_rev.digest())[..12]],
    );
    ok(&ord, ["branch", "create", "feat-c"]);
    ok(&ord, ["switch", "feat-c"]);
    write(&ord, "c.txt", b"from sibling\n");
    ok(&ord, ["save", "-m", "sibling"]);

    // Check out base detached, edit base.txt, and amend mid-stack.
    ok(
        &ord,
        ["switch", "--detach", &hex::encode(base_rev.digest())[..12]],
    );
    let view_before = inspect(&ord, current_view);

    write(&ord, "base.txt", b"base v2\n");
    let amend_out = ok(&ord, ["save", "--amend"]);
    let amend_text = stdout(&amend_out);
    assert!(amend_text.contains("amended "), "{amend_text}");
    assert!(
        amend_text.contains("replayed 3 descendants"),
        "{amend_text}"
    );
    assert!(amend_text.contains("moved branch feat-a"), "{amend_text}");
    assert!(amend_text.contains("moved branch feat-b"), "{amend_text}");
    assert!(amend_text.contains("moved branch feat-c"), "{amend_text}");
    assert!(amend_text.contains("moved branch main"), "{amend_text}");

    // Verify all created revisions (amended + new wc + 3 descendants = 5) were recorded in one SAVE op.
    inspect(&ord, |repo, idx| {
        let save_op = idx
            .ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::SAVE)
            .unwrap();
        assert_eq!(
            save_op.created.len(),
            5,
            "expected amended + wc + 3 descendants"
        );

        let view = current_view(repo, idx);
        let amended_rev = &save_op.created[0];
        let wc_rev = &save_op.created[1];
        assert_eq!(&view.working_copy, wc_rev);
        assert_eq!(view.branch(b"main"), Some(amended_rev));

        let feat_a_rev = view.branch(b"feat-a").unwrap();
        let feat_b_rev = view.branch(b"feat-b").unwrap();
        let feat_c_rev = view.branch(b"feat-c").unwrap();
        assert_ne!(Some(feat_a_rev), view_before.branch(b"feat-a"));
        assert_ne!(Some(feat_b_rev), view_before.branch(b"feat-b"));
        assert_ne!(Some(feat_c_rev), view_before.branch(b"feat-c"));

        let feat_a: Change = get(repo, feat_a_rev);
        let feat_b: Change = get(repo, feat_b_rev);
        let feat_c: Change = get(repo, feat_c_rev);
        assert_eq!(feat_a.parents, vec![amended_rev.clone()]);
        assert_eq!(feat_b.parents, vec![feat_a_rev.clone()]);
        assert_eq!(feat_c.parents, vec![amended_rev.clone()]);

        // Every replayed descendant carries the amended base.txt content alongside its own file.
        assert_eq!(
            blob_at(repo, &feat_a.tree, "base.txt").as_deref(),
            Some(&b"base v2\n"[..])
        );
        assert_eq!(
            blob_at(repo, &feat_a.tree, "a.txt").as_deref(),
            Some(&b"from child1\n"[..])
        );
        assert_eq!(
            blob_at(repo, &feat_b.tree, "base.txt").as_deref(),
            Some(&b"base v2\n"[..])
        );
        assert_eq!(
            blob_at(repo, &feat_b.tree, "b.txt").as_deref(),
            Some(&b"from grandchild1\n"[..])
        );
        assert_eq!(
            blob_at(repo, &feat_c.tree, "base.txt").as_deref(),
            Some(&b"base v2\n"[..])
        );
        assert_eq!(
            blob_at(repo, &feat_c.tree, "c.txt").as_deref(),
            Some(&b"from sibling\n"[..])
        );
    });

    // One `ord undo` restores @-, @, all descendants, and all branch pointers.
    ok(&ord, ["undo"]);
    let view_after_undo = inspect(&ord, current_view);
    assert_eq!(view_after_undo.branches(), view_before.branches());
    let wc_after_undo: Change = inspect(&ord, |repo, idx| {
        get(repo, &current_view(repo, idx).working_copy)
    });
    assert_eq!(wc_after_undo.parents, vec![base_rev]);
    ok(&ord, ["verify"]);
}

#[test]
fn mid_stack_save_amend_preserves_conflicts_and_reports_summary_in_human_and_json() {
    let ord = init_repo("amend-replay-conflict");

    write(&ord, "shared.txt", b"line 1\n");
    ok(&ord, ["save", "-m", "base"]);
    let base_rev = inspect(&ord, |repo, idx| {
        current_view(repo, idx).branch(b"main").unwrap().clone()
    });

    // Child modifies the same line of shared.txt.
    write(&ord, "shared.txt", b"child change\n");
    ok(&ord, ["save", "-m", "child"]);

    // Checkout base detached and make a conflicting edit to shared.txt.
    ok(
        &ord,
        ["switch", "--detach", &hex::encode(base_rev.digest())[..12]],
    );
    write(&ord, "shared.txt", b"base conflicting edit\n");

    let out = ok(&ord, ["save", "--amend"]);
    let text = stdout(&out);
    assert!(text.contains("amended "), "{text}");
    assert!(text.contains("replayed 1 descendant"), "{text}");
    assert!(text.contains("conflicts:"), "{text}");
    assert!(text.contains("shared.txt"), "{text}");
    assert!(text.contains("ord resolve -r"), "{text}");

    // Verify conflict marker entry is stored in the replayed child revision on `main`.
    inspect(&ord, |repo, idx| {
        let view = current_view(repo, idx);
        let child_rev = view.branch(b"main").unwrap();
        let child_change: Change = get(repo, child_rev);
        assert_eq!(
            entry_kind_at(repo, &child_change.tree, "shared.txt"),
            Some(EntryKind::Conflict)
        );
    });

    // Undo and re-run with `--json` to verify additive JSON fields.
    ok(&ord, ["undo"]);
    let json_out = ok(&ord, ["save", "--amend", "--json"]);
    let json_text = stdout(&json_out);
    for needle in [
        "\"schema\":\"pqvcs/save/v1\"",
        "\"dry_run\":false",
        "\"replayed_descendants\":1",
        "\"moved_branches\":[\"main\"]",
        "\"conflicts\":[{\"revision\":\"",
        "\"paths\":[\"shared.txt\"]",
    ] {
        assert!(
            json_text.contains(needle),
            "missing {needle} in {json_text}"
        );
    }
    ok(&ord, ["verify"]);
}

#[test]
fn partial_mid_stack_save_amend_with_path_and_patch_keeps_remaining_edits_in_wc() {
    // 1. Path-scoped partial amend.
    let ord = init_repo("amend-replay-partial-path");
    write(&ord, "a.txt", b"a1\n");
    write(&ord, "b.txt", b"b1\n");
    ok(&ord, ["save", "-m", "base"]);
    let base_rev = inspect(&ord, |repo, idx| {
        current_view(repo, idx).branch(b"main").unwrap().clone()
    });

    write(&ord, "c.txt", b"c1\n");
    ok(&ord, ["save", "-m", "child"]);

    ok(
        &ord,
        ["switch", "--detach", &hex::encode(base_rev.digest())[..12]],
    );
    write(&ord, "a.txt", b"a2\n");
    write(&ord, "b.txt", b"b2\n");

    let out = ok(&ord, ["save", "--amend", "a.txt"]);
    assert!(
        stdout(&out).contains("replayed 1 descendant"),
        "{}",
        stdout(&out)
    );

    inspect(&ord, |repo, idx| {
        let view = current_view(repo, idx);
        let wc: Change = get(repo, &view.working_copy);
        let amended_rev = &wc.parents[0];
        let amended: Change = get(repo, amended_rev);
        let child_rev = view.branch(b"main").unwrap();
        let child: Change = get(repo, child_rev);

        // Amended @- has a2 and b1; working copy @ still has b2; child has a2, b1, c1.
        assert_eq!(
            blob_at(repo, &amended.tree, "a.txt").as_deref(),
            Some(&b"a2\n"[..])
        );
        assert_eq!(
            blob_at(repo, &amended.tree, "b.txt").as_deref(),
            Some(&b"b1\n"[..])
        );
        assert_eq!(
            blob_at(repo, &wc.tree, "b.txt").as_deref(),
            Some(&b"b2\n"[..])
        );
        assert_eq!(child.parents, vec![amended_rev.clone()]);
        assert_eq!(
            blob_at(repo, &child.tree, "a.txt").as_deref(),
            Some(&b"a2\n"[..])
        );
        assert_eq!(
            blob_at(repo, &child.tree, "b.txt").as_deref(),
            Some(&b"b1\n"[..])
        );
        assert_eq!(
            blob_at(repo, &child.tree, "c.txt").as_deref(),
            Some(&b"c1\n"[..])
        );
    });

    // 2. Interactive `-p` partial amend.
    let ord_p = init_repo("amend-replay-partial-patch");
    write(&ord_p, "p1.txt", b"one\n");
    write(&ord_p, "p2.txt", b"two\n");
    ok(&ord_p, ["save", "-m", "base"]);
    let base_p = inspect(&ord_p, |repo, idx| {
        current_view(repo, idx).branch(b"main").unwrap().clone()
    });
    write(&ord_p, "child.txt", b"child\n");
    ok(&ord_p, ["save", "-m", "child"]);

    ok(
        &ord_p,
        ["switch", "--detach", &hex::encode(base_p.digest())[..12]],
    );
    write(&ord_p, "p1.txt", b"one-amended\n");
    write(&ord_p, "p2.txt", b"two-kept-in-wc\n");

    let args = SaveArgs {
        message: Default::default(),
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: true,
        fixup: None,
        squash: None,
        no_rebase: false,
        verbose: false,
        patch: true,
        dry_run: false,
        paths: Vec::new(),
    };
    let ctx = ord_p.run_context();
    let ks = ctx.key_store().unwrap();
    // Accept first file (p1.txt), decline second file (p2.txt).
    let mut input = Cursor::new(b"y\nn\n".as_slice());
    save_with_terminal_and_input_for_test(&args, &ctx, &ks, true, &mut input).unwrap();

    inspect(&ord_p, |repo, idx| {
        let view = current_view(repo, idx);
        let wc: Change = get(repo, &view.working_copy);
        let amended_rev = &wc.parents[0];
        let amended: Change = get(repo, amended_rev);
        let child_rev = view.branch(b"main").unwrap();
        let child: Change = get(repo, child_rev);

        assert_eq!(
            blob_at(repo, &amended.tree, "p1.txt").as_deref(),
            Some(&b"one-amended\n"[..])
        );
        assert_eq!(
            blob_at(repo, &amended.tree, "p2.txt").as_deref(),
            Some(&b"two\n"[..])
        );
        assert_eq!(
            blob_at(repo, &wc.tree, "p2.txt").as_deref(),
            Some(&b"two-kept-in-wc\n"[..])
        );
        assert_eq!(child.parents, vec![amended_rev.clone()]);
        assert_eq!(
            blob_at(repo, &child.tree, "p1.txt").as_deref(),
            Some(&b"one-amended\n"[..])
        );
        assert_eq!(
            blob_at(repo, &child.tree, "child.txt").as_deref(),
            Some(&b"child\n"[..])
        );
    });
}

#[test]
fn save_amend_no_rebase_preserves_fork_and_rejects_without_amend() {
    let ord = init_repo("amend-no-rebase");

    write(&ord, "base.txt", b"v1\n");
    ok(&ord, ["save", "-m", "base"]);
    let base_rev = inspect(&ord, |repo, idx| {
        current_view(repo, idx).branch(b"main").unwrap().clone()
    });

    write(&ord, "child.txt", b"child\n");
    ok(&ord, ["save", "-m", "child"]);
    let child_rev = inspect(&ord, |repo, idx| {
        current_view(repo, idx).branch(b"main").unwrap().clone()
    });

    // --no-rebase without --amend is rejected by clap.
    let bad = ord.run_in_process(["save", "--no-rebase", "-m", "bad"]);
    assert_ne!(bad.status.code(), Some(0));
    assert!(
        stderr(&bad).contains("--amend") || stderr(&bad).contains("--no-rebase"),
        "{}",
        stderr(&bad)
    );

    // Checkout base detached and amend with --no-rebase.
    ok(
        &ord,
        ["switch", "--detach", &hex::encode(base_rev.digest())[..12]],
    );
    write(&ord, "base.txt", b"v2\n");
    let out = ok(&ord, ["save", "--amend", "--no-rebase"]);
    let text = stdout(&out);
    assert!(text.contains("amended "), "{text}");
    assert!(!text.contains("replayed"), "{text}");

    inspect(&ord, |repo, idx| {
        let view = current_view(repo, idx);
        // `main` still points to the untouched child whose parent is the old base_rev.
        assert_eq!(view.branch(b"main"), Some(&child_rev));
        let child: Change = get(repo, &child_rev);
        assert_eq!(child.parents, vec![base_rev.clone()]);
        // `@-` is the new amended revision, forked from `base_rev`.
        let wc: Change = get(repo, &view.working_copy);
        assert_ne!(wc.parents[0], base_rev);
    });
}

#[test]
fn mid_stack_save_amend_dry_run_reports_descendants_branches_and_conflicts_without_mutating() {
    let ord = init_repo("amend-replay-dry-run");

    write(&ord, "shared.txt", b"line 1\n");
    ok(&ord, ["save", "-m", "base"]);
    let base_rev = inspect(&ord, |repo, idx| {
        current_view(repo, idx).branch(b"main").unwrap().clone()
    });

    ok(&ord, ["branch", "create", "feat-tip"]);
    ok(&ord, ["switch", "feat-tip"]);
    write(&ord, "shared.txt", b"child conflicting\n");
    ok(&ord, ["save", "-m", "child"]);

    ok(
        &ord,
        ["switch", "--detach", &hex::encode(base_rev.digest())[..12]],
    );
    write(&ord, "shared.txt", b"base conflicting\n");

    let ord_before = snapshot_ord_dir(&ord);

    let human = ok(&ord, ["save", "--amend", "--dry-run"]);
    let human_text = stdout(&human);
    assert!(human_text.contains("would amend "), "{human_text}");
    assert!(
        human_text.contains("would replay 1 descendant"),
        "{human_text}"
    );
    assert!(
        human_text.contains("would move branch feat-tip"),
        "{human_text}"
    );
    assert!(
        human_text.contains("would move branch main"),
        "{human_text}"
    );
    assert!(human_text.contains("conflicts:"), "{human_text}");
    assert!(human_text.contains("shared.txt"), "{human_text}");
    assert_eq!(snapshot_ord_dir(&ord), ord_before);

    let json = ok(&ord, ["save", "--amend", "--dry-run", "--json"]);
    let json_text = stdout(&json);
    for needle in [
        "\"schema\":\"pqvcs/save/v1\"",
        "\"dry_run\":true",
        "\"action\":\"amend\"",
        "\"replayed_descendants\":1",
        "\"moved_branches\":[\"feat-tip\",\"main\"]",
        "\"conflicts\":[{\"revision\":null,\"paths\":[\"shared.txt\"]}]",
    ] {
        assert!(
            json_text.contains(needle),
            "missing {needle} in {json_text}"
        );
    }
    assert_eq!(snapshot_ord_dir(&ord), ord_before);

    // Dry-run with --no-rebase reports 0 replayed descendants and no conflicts.
    let no_rebase_json = ok(
        &ord,
        ["save", "--amend", "--no-rebase", "--dry-run", "--json"],
    );
    let nr_text = stdout(&no_rebase_json);
    assert!(nr_text.contains("\"replayed_descendants\":0"), "{nr_text}");
    assert!(nr_text.contains("\"conflicts\":[]"), "{nr_text}");
    assert_eq!(snapshot_ord_dir(&ord), ord_before);
}
