//! CLI integration tests for `ord apply` `--include`, `--exclude`, and `--directory` scoping.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use pqvcs_cli_test_support::{
    binary, init_repo_with_snapshot as init_repo, ok_output as ok, read_work as read, stdout,
    write_work as write, OrdHarness,
};

fn run_stdin(ord: &OrdHarness, args: &[&str], input: &[u8]) -> Output {
    ord.run_in_process_with_stdin(args, input)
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
fn apply_include_exclude_and_precedence_across_check_dry_run_apply_and_save() {
    let ord = OrdHarness::shared("apply-scope-include-exclude");
    init_repo(&ord);
    write(&ord, "src/a.rs", b"a1\n");
    write(&ord, "src/secret.rs", b"s1\n");
    write(&ord, "docs/guide.md", b"d1\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    let patch = b"\
diff --git a/src/a.rs b/src/a.rs
--- a/src/a.rs
+++ b/src/a.rs
@@ -1 +1 @@
-a1
+a2
diff --git a/src/secret.rs b/src/secret.rs
--- a/src/secret.rs
+++ b/src/secret.rs
@@ -1 +1 @@
-s1
+s2
diff --git a/docs/guide.md b/docs/guide.md
--- a/docs/guide.md
+++ b/docs/guide.md
@@ -1 +1 @@
-d1
+d2
";

    let before = snapshot_tree_bytes(&ord.work());

    // `--check --json` and `--dry-run --json` emit identical filtered files and scoping metadata.
    for (flag, mode) in [("--check", "check"), ("--dry-run", "dry_run")] {
        let out = ok(run_stdin(
            &ord,
            &[
                "apply",
                flag,
                "--include",
                "src/**",
                "--exclude",
                "**/secret.rs",
                "--json",
                "-",
            ],
            patch,
        ));
        let text = stdout(&out);
        assert!(text.contains(&format!("\"mode\":\"{mode}\"")), "{text}");
        assert!(text.contains("\"include\":[\"src/**\"]"), "{text}");
        assert!(text.contains("\"exclude\":[\"**/secret.rs\"]"), "{text}");
        assert!(text.contains("\"path\":\"src/a.rs\""), "{text}");
        assert!(!text.contains("\"path\":\"src/secret.rs\""), "{text}");
        assert!(!text.contains("\"path\":\"docs/guide.md\""), "{text}");
        assert!(
            text.contains("\"skipped_files\":[\"docs/guide.md\",\"src/secret.rs\"]"),
            "{text}"
        );
        assert_eq!(snapshot_tree_bytes(&ord.work()), before);
    }

    // Apply with `--save --json` modifies only `src/a.rs` and saves the change.
    let save_out = ok(run_stdin(
        &ord,
        &[
            "apply",
            "--include",
            "src/**",
            "--exclude",
            "**/secret.rs",
            "--save",
            "-m",
            "scoped apply",
            "--json",
            "-",
        ],
        patch,
    ));
    let save_text = stdout(&save_out);
    assert!(save_text.contains("\"mode\":\"apply\""), "{save_text}");
    assert!(save_text.contains("\"saved\":true"), "{save_text}");
    assert!(
        save_text.contains("\"include\":[\"src/**\"]"),
        "{save_text}"
    );
    assert!(
        save_text.contains("\"exclude\":[\"**/secret.rs\"]"),
        "{save_text}"
    );
    assert!(save_text.contains("\"path\":\"src/a.rs\""), "{save_text}");
    assert!(
        save_text.contains("\"skipped_files\":[\"docs/guide.md\",\"src/secret.rs\"]"),
        "{save_text}"
    );

    assert_eq!(read(&ord, "src/a.rs"), b"a2\n");
    assert_eq!(read(&ord, "src/secret.rs"), b"s1\n");
    assert_eq!(read(&ord, "docs/guide.md"), b"d1\n");
}

#[test]
fn apply_directory_prefix_with_reverse_and_json_metadata() {
    let ord = OrdHarness::shared("apply-scope-directory");
    init_repo(&ord);
    write(&ord, "packages/core/src/lib.rs", b"v1\n");
    write(&ord, "packages/core/README.md", b"doc1\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    let patch = b"\
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1 +1 @@
-v1
+v2
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1 +1 @@
-doc1
+doc2
";

    // Forward apply with trailing slash on `--directory` and `--include`.
    let out = ok(run_stdin(
        &ord,
        &[
            "apply",
            "--directory",
            "packages/core/",
            "--include",
            "packages/core/src/**",
            "--json",
            "-",
        ],
        patch,
    ));
    let text = stdout(&out);
    assert!(text.contains("\"directory\":\"packages/core\""), "{text}");
    assert!(
        text.contains("\"path\":\"packages/core/src/lib.rs\""),
        "{text}"
    );
    assert!(
        text.contains("\"skipped_files\":[\"packages/core/README.md\"]"),
        "{text}"
    );
    assert_eq!(read(&ord, "packages/core/src/lib.rs"), b"v2\n");
    assert_eq!(read(&ord, "packages/core/README.md"), b"doc1\n");

    // Reverse apply with the same `--directory` and `--include` restores `packages/core/src/lib.rs`.
    let rev_out = ok(run_stdin(
        &ord,
        &[
            "apply",
            "--reverse",
            "--directory",
            "packages/core",
            "--include",
            "packages/core/src/**",
            "--json",
            "-",
        ],
        patch,
    ));
    let rev_text = stdout(&rev_out);
    assert!(rev_text.contains("\"reverse\":true"), "{rev_text}");
    assert!(
        rev_text.contains("\"directory\":\"packages/core\""),
        "{rev_text}"
    );
    assert_eq!(read(&ord, "packages/core/src/lib.rs"), b"v1\n");
    assert_eq!(read(&ord, "packages/core/README.md"), b"doc1\n");
}

#[test]
fn apply_empty_filtered_set_is_clean_noop_across_modes() {
    let ord = OrdHarness::shared("apply-scope-empty-noop");
    init_repo(&ord);
    write(&ord, "src/lib.rs", b"hello\n");
    std::thread::sleep(std::time::Duration::from_millis(5));
    ok(ord.run_in_process(["save", "-m", "base"]));

    let patch = b"\
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1 +1 @@
-hello
+world
";

    let before = snapshot_tree_bytes(&ord.work());

    for (args, expected_mode) in [
        (
            vec!["apply", "--check", "--exclude", "**", "--json", "-"],
            "check",
        ),
        (
            vec!["apply", "--dry-run", "--exclude", "**", "--json", "-"],
            "dry_run",
        ),
        (vec!["apply", "--exclude", "**", "--json", "-"], "apply"),
        (
            vec![
                "apply",
                "--save",
                "-m",
                "should not save",
                "--include",
                "docs/**",
                "--json",
                "-",
            ],
            "apply",
        ),
    ] {
        let out = ok(run_stdin(&ord, &args, patch));
        let text = stdout(&out);
        assert!(
            text.contains(&format!("\"mode\":\"{expected_mode}\"")),
            "{text}"
        );
        assert!(text.contains("\"saved\":false"), "{text}");
        assert!(text.contains("\"op_id\":null"), "{text}");
        assert!(text.contains("\"files\":[]"), "{text}");
        assert!(
            text.contains("\"skipped_files\":[\"src/lib.rs\"]"),
            "{text}"
        );
        assert_eq!(snapshot_tree_bytes(&ord.work()), before);
    }
}

#[test]
fn apply_rejects_invalid_scope_flags_before_mutation() {
    let ord = OrdHarness::shared("apply-scope-invalid-flags");
    init_repo(&ord);
    write(&ord, "src/lib.rs", b"hello\n");
    std::thread::sleep(std::time::Duration::from_millis(5));
    ok(ord.run_in_process(["save", "-m", "base"]));

    let patch = b"\
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1 +1 @@
-hello
+world
";
    let before = snapshot_tree_bytes(&ord.work());

    for bad_args in [
        vec!["apply", "--include", "", "-"],
        vec!["apply", "--exclude", "", "-"],
        vec!["apply", "--directory", "../out", "-"],
        vec!["apply", "--directory", "/abs", "-"],
        vec!["apply", "--directory", "C:/dir", "-"],
        vec!["apply", "--directory", ".git", "-"],
    ] {
        let out = run_stdin(&ord, &bad_args, patch);
        assert!(
            !out.status.success(),
            "expected failure for args {bad_args:?}"
        );
        assert_eq!(snapshot_tree_bytes(&ord.work()), before);
    }
}

#[test]
fn apply_agent_scope_allows_patch_when_out_of_scope_files_are_excluded() {
    let ord = OrdHarness::shared("apply-scope-agent-exclude");
    init_repo(&ord);
    write(&ord, "src/lib.rs", b"pub fn a() {}\n");
    write(&ord, "src/secrets/key.txt", b"top-secret\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    let patch_path = ord.dir().join("mixed.patch");
    fs::write(
        &patch_path,
        "\
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1 +1 @@
-pub fn a() {}
+pub fn a() { /* updated */ }
diff --git a/src/secrets/key.txt b/src/secrets/key.txt
--- a/src/secrets/key.txt
+++ b/src/secrets/key.txt
@@ -1 +1 @@
-top-secret
+leaked
",
    )
    .unwrap();

    let ord_bin = binary();

    // Without `--exclude`, the agent delegation denies `src/secrets/key.txt`.
    let denied = ord.run([
        "agent",
        "--name",
        "scope-bot",
        "--scope",
        "src/**",
        "--deny-path",
        "src/secrets/**",
        "--allow-read",
        ord.dir().to_str().unwrap(),
        "--",
        ord_bin.to_str().unwrap(),
        "apply",
        patch_path.to_str().unwrap(),
    ]);
    assert!(
        !denied.status.success(),
        "expected unfiltered patch to fail delegation scope"
    );
    let err = String::from_utf8_lossy(&denied.stderr);
    assert!(err.contains("out of delegation scope"), "{err}");
    assert_eq!(read(&ord, "src/lib.rs"), b"pub fn a() {}\n");
    assert_eq!(read(&ord, "src/secrets/key.txt"), b"top-secret\n");

    // With `--exclude src/secrets/**`, only `src/lib.rs` reaches scope enforcement and apply succeeds.
    let allowed = ok(ord.run([
        "agent",
        "--name",
        "scope-bot",
        "--scope",
        "src/**",
        "--deny-path",
        "src/secrets/**",
        "--allow-read",
        ord.dir().to_str().unwrap(),
        "--",
        ord_bin.to_str().unwrap(),
        "apply",
        "--exclude",
        "src/secrets/**",
        patch_path.to_str().unwrap(),
    ]));
    let text = stdout(&allowed);
    assert!(text.contains("applied patch to 1 file"), "{text}");
    assert_eq!(read(&ord, "src/lib.rs"), b"pub fn a() { /* updated */ }\n");
    assert_eq!(read(&ord, "src/secrets/key.txt"), b"top-secret\n");
}
