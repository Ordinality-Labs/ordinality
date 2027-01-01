//! Integration tests for non-interactive `--hunk` and `--expected-tree` flags
//! across `ord split`, `ord squash`, and `ord restore` with `--json`, `--dry-run`,
//! and `Stdio::null()`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::process::{Command, Stdio};

use pqvcs_cli_test_support::{
    binary, init_repo_with_snapshot as init_repo, ok_output as ok, read_work as read,
    write_work as write, OrdHarness,
};

fn base_ten_lines() -> String {
    (1..=10).map(|i| format!("line {i}\n")).collect::<String>()
}

fn run_ord_null_stdin(ord: &OrdHarness, args: &[&str]) -> std::process::Output {
    Command::new(binary())
        .current_dir(ord.work())
        .env("PQVCS_KEY_DIR", ord.key_dir())
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn ord with Stdio::null()")
}

fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle)? + needle.len();
    let bytes = json.as_bytes();
    let mut out = String::new();
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if i + 1 < bytes.len() => {
                match bytes[i + 1] {
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    other => out.push(other as char),
                }
                i += 2;
            }
            b'"' => return Some(out),
            b => {
                out.push(b as char);
                i += 1;
            }
        }
    }
    None
}

fn diff_to_tree(ord: &OrdHarness, extra: &[&str]) -> String {
    let mut args = vec!["diff", "--json"];
    args.extend_from_slice(extra);
    let out = run_ord_null_stdin(ord, &args);
    assert!(
        out.status.success(),
        "ord diff --json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("\"ok\":true"), "{text}");
    extract_json_string(&text, "to_tree")
        .unwrap_or_else(|| panic!("ord diff --json must emit data.to_tree: {text}"))
}

#[test]
fn restore_hunk_flag_dry_run_apply_and_expected_tree_guard() {
    let ord = OrdHarness::shared("restore-hunk-flag");
    init_repo(&ord);

    let base = base_ten_lines();
    write(&ord, "notes.txt", base.as_bytes());
    ok(ord.run_in_process(["save", "-m", "base"]));

    // Edit line 1 (hunk #1) and line 10 (hunk #2).
    let edited = base
        .replacen("line 1\n", "LINE ONE\n", 1)
        .replacen("line 10\n", "LINE TEN\n", 1);
    write(&ord, "notes.txt", edited.as_bytes());

    let to_tree = diff_to_tree(&ord, &[]);

    // Stale --expected-tree must fail with a refresh hint and leave working copy untouched.
    let stale = run_ord_null_stdin(
        &ord,
        &[
            "restore",
            "--hunk",
            "notes.txt:1",
            "--expected-tree",
            "sha384:000000000000000000000000000000000000000000000000",
            "--json",
        ],
    );
    assert!(!stale.status.success());
    let stale_err = String::from_utf8_lossy(&stale.stderr);
    assert!(stale_err.contains("\"ok\":false"), "{stale_err}");
    assert!(
        stale_err.contains("changed since preview"),
        "unexpected error: {stale_err}"
    );
    assert_eq!(String::from_utf8_lossy(&read(&ord, "notes.txt")), edited);

    // Dry-run under Stdio::null() emits preview_diff and does not mutate disk.
    let dry = run_ord_null_stdin(
        &ord,
        &[
            "restore",
            "--hunk",
            "notes.txt:1",
            "--expected-tree",
            &to_tree,
            "--dry-run",
            "--json",
        ],
    );
    assert!(
        dry.status.success(),
        "restore --hunk --dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_text = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_text.contains("\"ok\":true"), "{dry_text}");
    assert!(dry_text.contains("\"dry_run\":true"), "{dry_text}");
    let preview = extract_json_string(&dry_text, "preview_diff")
        .unwrap_or_else(|| panic!("restore dry-run should include preview_diff: {dry_text}"));
    assert!(preview.contains("LINE ONE"), "{preview}");
    assert_eq!(String::from_utf8_lossy(&read(&ord, "notes.txt")), edited);

    // Apply restores only hunk #1; hunk #2 remains modified on disk.
    let apply = run_ord_null_stdin(
        &ord,
        &[
            "restore",
            "--hunk",
            "notes.txt:1",
            "--expected-tree",
            &to_tree,
            "--json",
        ],
    );
    assert!(
        apply.status.success(),
        "restore --hunk apply failed: {}",
        String::from_utf8_lossy(&apply.stderr)
    );
    let apply_text = String::from_utf8_lossy(&apply.stdout);
    assert!(apply_text.contains("\"ok\":true"), "{apply_text}");

    let after = String::from_utf8_lossy(&read(&ord, "notes.txt")).into_owned();
    assert!(
        after.contains("line 1\n"),
        "hunk 1 should be reverted: {after}"
    );
    assert!(
        after.contains("LINE TEN\n"),
        "hunk 2 should remain edited: {after}"
    );
}

#[test]
fn split_hunk_flag_dry_run_apply_and_expected_tree_guard() {
    let ord = OrdHarness::shared("split-hunk-flag");
    init_repo(&ord);

    let base = base_ten_lines();
    write(&ord, "notes.txt", base.as_bytes());
    ok(ord.run_in_process(["save", "-m", "base"]));

    let edited = base
        .replacen("line 1\n", "LINE ONE\n", 1)
        .replacen("line 10\n", "LINE TEN\n", 1);
    write(&ord, "notes.txt", edited.as_bytes());
    ok(ord.run_in_process(["save", "-m", "both hunks"]));

    let to_tree = diff_to_tree(&ord, &["-r", "@-"]);

    // Stale --expected-tree fails cleanly.
    let stale = run_ord_null_stdin(
        &ord,
        &[
            "split",
            "-r",
            "@-",
            "--hunk",
            "notes.txt:1",
            "--expected-tree",
            "sha384:deadbeef",
            "--json",
        ],
    );
    assert!(!stale.status.success());

    // Dry-run emits preview_diff and does not rewrite history.
    let dry = run_ord_null_stdin(
        &ord,
        &[
            "split",
            "-r",
            "@-",
            "-m",
            "first hunk",
            "--hunk",
            "notes.txt:1",
            "--expected-tree",
            &to_tree,
            "--dry-run",
            "--json",
        ],
    );
    assert!(
        dry.status.success(),
        "split --hunk --dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_text = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_text.contains("\"ok\":true"), "{dry_text}");
    assert!(dry_text.contains("\"dry_run\":true"), "{dry_text}");
    let preview = extract_json_string(&dry_text, "preview_diff")
        .unwrap_or_else(|| panic!("split dry-run should include preview_diff: {dry_text}"));
    assert!(preview.contains("LINE ONE"), "{preview}");

    // Apply splits @- into two revisions: first has hunk #1 only, second has both.
    let apply = run_ord_null_stdin(
        &ord,
        &[
            "split",
            "-r",
            "@-",
            "-m",
            "first hunk",
            "--hunk",
            "notes.txt:1",
            "--expected-tree",
            &to_tree,
            "--json",
        ],
    );
    assert!(
        apply.status.success(),
        "split --hunk apply failed: {}",
        String::from_utf8_lossy(&apply.stderr)
    );
    let apply_text = String::from_utf8_lossy(&apply.stdout);
    assert!(apply_text.contains("\"ok\":true"), "{apply_text}");

    let first_diff = run_ord_null_stdin(&ord, &["diff", "-r", "@--", "--json"]);
    assert!(first_diff.status.success());
    let first_patch = extract_json_string(&String::from_utf8_lossy(&first_diff.stdout), "patch")
        .unwrap_or_default();
    assert!(first_patch.contains("LINE ONE"), "{first_patch}");
    assert!(!first_patch.contains("LINE TEN"), "{first_patch}");

    let second_diff = run_ord_null_stdin(&ord, &["diff", "-r", "@-", "--json"]);
    assert!(second_diff.status.success());
    let second_patch = extract_json_string(&String::from_utf8_lossy(&second_diff.stdout), "patch")
        .unwrap_or_default();
    assert!(second_patch.contains("LINE TEN"), "{second_patch}");
    assert!(!second_patch.contains("LINE ONE"), "{second_patch}");
}

#[test]
fn squash_hunk_flag_dry_run_apply_and_expected_tree_guard() {
    let ord = OrdHarness::shared("squash-hunk-flag");
    init_repo(&ord);

    let base = base_ten_lines();
    write(&ord, "notes.txt", base.as_bytes());
    ok(ord.run_in_process(["save", "-m", "base"]));

    let edited = base
        .replacen("line 1\n", "LINE ONE\n", 1)
        .replacen("line 10\n", "LINE TEN\n", 1);
    write(&ord, "notes.txt", edited.as_bytes());

    let to_tree = diff_to_tree(&ord, &[]);

    // Stale --expected-tree fails cleanly.
    let stale = run_ord_null_stdin(
        &ord,
        &[
            "squash",
            "--from",
            "@",
            "--into",
            "@-",
            "--hunk",
            "notes.txt:1",
            "--expected-tree",
            "sha384:badtree",
            "--json",
        ],
    );
    assert!(!stale.status.success());

    // Dry-run emits preview_diff and leaves working copy intact.
    let dry = run_ord_null_stdin(
        &ord,
        &[
            "squash",
            "--from",
            "@",
            "--into",
            "@-",
            "--hunk",
            "notes.txt:1",
            "--expected-tree",
            &to_tree,
            "--dry-run",
            "--json",
        ],
    );
    assert!(
        dry.status.success(),
        "squash --hunk --dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_text = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_text.contains("\"ok\":true"), "{dry_text}");
    assert!(dry_text.contains("\"dry_run\":true"), "{dry_text}");
    let preview = extract_json_string(&dry_text, "preview_diff")
        .unwrap_or_else(|| panic!("squash dry-run should include preview_diff: {dry_text}"));
    assert!(preview.contains("LINE ONE"), "{preview}");

    // Apply moves hunk #1 into @- and leaves hunk #2 in @.
    let apply = run_ord_null_stdin(
        &ord,
        &[
            "squash",
            "--from",
            "@",
            "--into",
            "@-",
            "--hunk",
            "notes.txt:1",
            "--expected-tree",
            &to_tree,
            "--json",
        ],
    );
    assert!(
        apply.status.success(),
        "squash --hunk apply failed: {}",
        String::from_utf8_lossy(&apply.stderr)
    );
    let apply_text = String::from_utf8_lossy(&apply.stdout);
    assert!(apply_text.contains("\"ok\":true"), "{apply_text}");

    let wc_diff = run_ord_null_stdin(&ord, &["diff", "--json"]);
    assert!(wc_diff.status.success());
    let wc_patch =
        extract_json_string(&String::from_utf8_lossy(&wc_diff.stdout), "patch").unwrap_or_default();
    assert!(wc_patch.contains("LINE TEN"), "{wc_patch}");
    assert!(
        !wc_patch.contains("LINE ONE"),
        "hunk 1 should have been squashed into @-: {wc_patch}"
    );
}
