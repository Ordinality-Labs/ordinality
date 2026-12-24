//! CLI integration tests for `ord apply`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};

use pqvcs_kernel::history::{Change, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;

use crate::common::{
    binary, init_repo_with_snapshot as init_repo, inspect, load as get, ok_output as ok,
    read_work as read, stdout, write_work as write, OrdHarness,
};

fn run_stdin(ord: &OrdHarness, args: &[&str], input: &[u8]) -> Output {
    let mut child = ord
        .command(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn snapshot_tree_bytes(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    collect_files(dir, dir, &mut out);
    out
}

fn collect_files(root: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
    let Ok(entries) = fs::read_dir(cur) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, out);
        } else if path.is_file() {
            let rel = path.strip_prefix(root).unwrap().to_path_buf();
            out.insert(rel, fs::read(&path).unwrap());
        }
    }
}

#[test]
fn apply_file_and_stdin_modify_create_delete_strip_and_reverse() {
    let ord = OrdHarness::new("apply-basic");
    init_repo(&ord);
    write(&ord, "src/app.txt", b"line1\nline2\nline3\n");
    write(&ord, "obsolete.txt", b"old line\n");
    ok(ord.run_in_process(["save", "-m", "initial"]));

    let patch_path = ord.dir().join("changes.patch");
    let patch = "\
diff --git a/src/app.txt b/src/app.txt
--- a/src/app.txt
+++ b/src/app.txt
@@ -1,3 +1,4 @@
 line1
-line2
+line2 updated
+line2 extra
 line3
diff --git a/added.txt b/added.txt
new file mode 100644
--- /dev/null
+++ b/added.txt
@@ -0,0 +1,2 @@
+hello
+world
diff --git a/obsolete.txt b/obsolete.txt
deleted file mode 100644
--- a/obsolete.txt
+++ /dev/null
@@ -1 +0,0 @@
-old line
";
    fs::write(&patch_path, patch).unwrap();

    // Apply from file.
    let out = ok(ord.run_in_process(["apply", patch_path.to_str().unwrap()]));
    let text = stdout(&out);
    assert!(text.contains("applied patch to 3 files"), "{text}");
    assert_eq!(
        read(&ord, "src/app.txt"),
        b"line1\nline2 updated\nline2 extra\nline3\n"
    );
    assert_eq!(read(&ord, "added.txt"), b"hello\nworld\n");
    assert!(!ord.work().join("obsolete.txt").exists());

    // Reverse via stdin (`-`).
    let rev_out = ok(run_stdin(
        &ord,
        &["apply", "--reverse", "-"],
        patch.as_bytes(),
    ));
    let rev_text = stdout(&rev_out);
    assert!(rev_text.contains("applied patch to 3 files"), "{rev_text}");
    assert_eq!(read(&ord, "src/app.txt"), b"line1\nline2\nline3\n");
    assert!(!ord.work().join("added.txt").exists());
    assert_eq!(read(&ord, "obsolete.txt"), b"old line\n");

    // Apply with `-p 0` from stdin (omitting patch argument).
    let p0_patch = "\
--- src/app.txt
+++ src/app.txt
@@ -1,3 +1,3 @@
 line1
-line2
+line2 p0
 line3
";
    ok(run_stdin(&ord, &["apply", "-p", "0"], p0_patch.as_bytes()));
    assert_eq!(read(&ord, "src/app.txt"), b"line1\nline2 p0\nline3\n");
}

#[test]
fn apply_check_and_dry_run_leave_repo_and_working_copy_byte_identical() {
    let ord = OrdHarness::new("apply-dry-run");
    init_repo(&ord);
    write(&ord, "file.txt", b"alpha\nbeta\ngamma\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    let patch = "\
--- a/file.txt
+++ b/file.txt
@@ -1,3 +1,3 @@
 alpha
-beta
+BETA
 gamma
";
    let before_all = snapshot_tree_bytes(&ord.work());

    let check_out = ok(run_stdin(
        &ord,
        &["apply", "--check", "-"],
        patch.as_bytes(),
    ));
    let check_text = stdout(&check_out);
    assert!(check_text.contains("check ok"), "{check_text}");
    assert!(check_text.contains("modified file.txt"), "{check_text}");
    assert_eq!(snapshot_tree_bytes(&ord.work()), before_all);

    let dry_out = ok(run_stdin(
        &ord,
        &["apply", "--dry-run", "--json", "-"],
        patch.as_bytes(),
    ));
    let dry_text = stdout(&dry_out);
    assert!(dry_text.contains("\"command\":\"apply\""), "{dry_text}");
    assert!(dry_text.contains("\"ok\":true"), "{dry_text}");
    assert!(dry_text.contains("\"mode\":\"dry_run\""), "{dry_text}");
    assert!(dry_text.contains("\"op_id\":null"), "{dry_text}");
    assert_eq!(snapshot_tree_bytes(&ord.work()), before_all);
}

#[test]
fn apply_exact_mismatch_fails_closed_without_mutating_repo_or_disk() {
    let ord = OrdHarness::new("apply-mismatch");
    init_repo(&ord);
    write(&ord, "doc.txt", b"one\ntwo_drifted\nthree\n");
    ok(ord.run_in_process(["save", "-m", "drifted"]));

    let patch = "\
--- a/doc.txt
+++ b/doc.txt
@@ -1,3 +1,3 @@
 one
-two_expected
+two_patched
 three
";
    let before_all = snapshot_tree_bytes(&ord.work());

    let out = run_stdin(&ord, &["apply", "--json", "-"], patch.as_bytes());
    assert!(!out.status.success(), "expected failure on drifted hunk");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("\"command\":\"apply\""), "{err}");
    assert!(err.contains("\"ok\":false"), "{err}");
    assert!(err.contains("\"kind\":\"apply_error\""), "{err}");
    assert!(err.contains("doc.txt"), "{err}");
    assert!(err.contains("@@ -1,3 +1,3 @@"), "{err}");

    assert_eq!(snapshot_tree_bytes(&ord.work()), before_all);
    assert!(!ord.work().join("doc.txt.rej").exists());
    assert!(!ord.work().join("doc.txt.orig").exists());
}

#[test]
fn apply_three_way_records_conflict_entry_resolvable_by_ord_resolve() {
    let ord = OrdHarness::new("apply-3way");
    init_repo(&ord);
    write(&ord, "doc.txt", b"top\nmiddle_ours\nbottom\n");
    ok(ord.run_in_process(["save", "-m", "ours"]));

    let drifted_patch = "\
--- a/doc.txt
+++ b/doc.txt
@@ -1,3 +1,3 @@
 top
-middle_base
+middle_theirs
 bottom
";

    let out = ok(run_stdin(
        &ord,
        &["apply", "--3way", "--json", "-"],
        drifted_patch.as_bytes(),
    ));
    let text = stdout(&out);
    assert!(text.contains("\"command\":\"apply\""), "{text}");
    assert!(text.contains("\"three_way\":true"), "{text}");
    assert!(text.contains("\"conflicts\":[\"doc.txt\"]"), "{text}");

    // Zero .rej or .orig files on disk.
    assert!(!ord.work().join("doc.txt.rej").exists());
    assert!(!ord.work().join("doc.txt.orig").exists());

    // Tree entry is a first-class EntryKind::Conflict.
    inspect(&ord, |repo, idx| {
        let view: View = get(repo, idx.current_view().unwrap());
        let wc: Change = get(repo, &view.working_copy);
        let tree: Tree = get(repo, &wc.tree);
        let entry = tree
            .entries()
            .iter()
            .find(|e| e.name == b"doc.txt")
            .expect("doc.txt in tree");
        assert_eq!(entry.kind, EntryKind::Conflict);
    });

    // `ord resolve --list` reports doc.txt and `ord resolve --theirs doc.txt` resolves it.
    let list_out = ok(ord.run_in_process(["resolve", "--list"]));
    let list_text = stdout(&list_out);
    assert!(list_text.contains("doc.txt"), "{list_text}");

    ok(ord.run_in_process(["resolve", "--take", "theirs", "doc.txt"]));
    assert_eq!(read(&ord, "doc.txt"), b"top\nmiddle_theirs\nbottom\n");
}

#[test]
fn apply_rejects_unsafe_paths_before_mutation() {
    let ord = OrdHarness::new("apply-security");
    init_repo(&ord);
    write(&ord, "ok.txt", b"safe\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    let before_all = snapshot_tree_bytes(&ord.work());

    let cases = [
        "--- /dev/null\n+++ a/../escape.txt\n@@ -0,0 +1 @@\n+bad\n",
        "--- /dev/null\n+++ /etc/passwd\n@@ -0,0 +1 @@\n+bad\n",
        "--- /dev/null\n+++ a/.ord/config\n@@ -0,0 +1 @@\n+bad\n",
        "--- /dev/null\n+++ a/.git/HEAD\n@@ -0,0 +1 @@\n+bad\n",
        "--- /dev/null\n+++ a/CON.txt\n@@ -0,0 +1 @@\n+bad\n",
    ];

    for patch in cases {
        let out = run_stdin(&ord, &["apply", "-"], patch.as_bytes());
        assert!(!out.status.success(), "expected rejection for:\n{patch}");
    }

    assert_eq!(snapshot_tree_bytes(&ord.work()), before_all);
}

#[test]
fn apply_enforces_agent_delegation_scope_before_any_mutation() {
    let ord = OrdHarness::new("apply-agent-scope");
    init_repo(&ord);
    write(&ord, "docs/guide.md", b"hello\n");
    write(&ord, "src/secret.rs", b"secret\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    let bad_patch_path = ord.dir().join("out-of-scope.patch");
    fs::write(
        &bad_patch_path,
        "\
--- a/src/secret.rs
+++ b/src/secret.rs
@@ -1 +1 @@
-secret
+leaked
",
    )
    .unwrap();

    let ord_bin = binary();
    let out = ord.run([
        "agent",
        "--name",
        "patch-bot",
        "--scope",
        "docs/**",
        "--",
        ord_bin.to_str().unwrap(),
        "apply",
        bad_patch_path.to_str().unwrap(),
    ]);
    assert!(
        !out.status.success(),
        "expected out-of-scope agent apply to fail"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("out of delegation scope"), "{err}");
    assert_eq!(read(&ord, "src/secret.rs"), b"secret\n");

    // In-scope patch succeeds under the same delegation scope.
    let ok_patch_path = ord.dir().join("in-scope.patch");
    fs::write(
        &ok_patch_path,
        "\
--- a/docs/guide.md
+++ b/docs/guide.md
@@ -1 +1 @@
-hello
+hello agent
",
    )
    .unwrap();

    ok(ord.run([
        "agent",
        "--name",
        "patch-bot",
        "--scope",
        "docs/**",
        "--",
        ord_bin.to_str().unwrap(),
        "apply",
        ok_patch_path.to_str().unwrap(),
    ]));
    assert_eq!(read(&ord, "docs/guide.md"), b"hello agent\n");
}

#[test]
fn apply_save_and_undo_restores_repo_and_working_copy() {
    let ord = OrdHarness::new("apply-save-undo");
    init_repo(&ord);
    write(&ord, "notes.txt", b"v1\n");
    ok(ord.run_in_process(["save", "-m", "v1"]));

    let view_before = inspect(&ord, |repo, idx| {
        let view: View = get(repo, idx.current_view().unwrap());
        view
    });

    let patch = "\
--- a/notes.txt
+++ b/notes.txt
@@ -1 +1 @@
-v1
+v2
";
    let out = ok(run_stdin(
        &ord,
        &["apply", "--save", "-m", "Apply v2", "--json", "-"],
        patch.as_bytes(),
    ));
    let text = stdout(&out);
    assert!(text.contains("\"saved\":true"), "{text}");
    assert!(text.contains("\"mode\":\"apply\""), "{text}");
    assert_eq!(read(&ord, "notes.txt"), b"v2\n");

    // Confirm a signed SAVE operation with description "Apply v2" was recorded.
    inspect(&ord, |repo, idx| {
        let last = idx.ops().last().unwrap();
        assert_eq!(last.op_type, op_type::SAVE);
        let saved: Change = get(repo, &last.created[0]);
        assert_eq!(saved.description, b"Apply v2");
    });

    // Single `ord undo` restores both repository state and working-copy file.
    ok(ord.run_in_process(["undo"]));
    assert_eq!(read(&ord, "notes.txt"), b"v1\n");
    inspect(&ord, |repo, idx| {
        let view_after: View = get(repo, idx.current_view().unwrap());
        assert_eq!(view_after.branches(), view_before.branches());
        let wc_after: Change = get(repo, &view_after.working_copy);
        let wc_before: Change = get(repo, &view_before.working_copy);
        assert_eq!(wc_after.tree, wc_before.tree);
    });
}

#[test]
fn apply_preserves_global_r_flag_and_refuses_agent_no_verify() {
    let ord = OrdHarness::new("apply-flags");
    init_repo(&ord);
    write(&ord, "a.txt", b"hello\n");
    ok(ord.run_in_process(["save", "-m", "init"]));

    let patch = "\
--- a/a.txt
+++ b/a.txt
@@ -1 +1 @@
-hello
+world
";
    let patch_path = ord.dir().join("p.patch");
    fs::write(&patch_path, patch).unwrap();

    // Global -R targets the repository while --reverse inverts the patch.
    ok(ord.run_in_process([
        "-R",
        ord.work().to_str().unwrap(),
        "apply",
        patch_path.to_str().unwrap(),
    ]));
    assert_eq!(read(&ord, "a.txt"), b"world\n");

    ok(ord.run_in_process([
        "-R",
        ord.work().to_str().unwrap(),
        "apply",
        "--reverse",
        patch_path.to_str().unwrap(),
    ]));
    assert_eq!(read(&ord, "a.txt"), b"hello\n");

    // Agent session refuses `--save --no-verify`.
    let ord_bin = binary();
    let out = ord.run([
        "agent",
        "--name",
        "patch-bot",
        "--",
        ord_bin.to_str().unwrap(),
        "apply",
        "--save",
        "--no-verify",
        "-m",
        "bypass",
        patch_path.to_str().unwrap(),
    ]);
    assert!(!out.status.success(), "expected agent --no-verify refusal");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--no-verify"), "{err}");
    assert_eq!(read(&ord, "a.txt"), b"hello\n");
}
