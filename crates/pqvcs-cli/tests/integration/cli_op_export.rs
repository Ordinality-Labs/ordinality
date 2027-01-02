//! Integration tests for `ord op log --format` and `ord log --ops --format`
//! (`text`, `dot`, `mermaid`, `html`) parity, filtering, conflicts, and read-only guarantees.

use std::fs;
use std::path::Path;

use crate::in_process_runner::OrdHarnessInProcessExt;
use pqvcs_cli_test_support::OrdHarness;

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn ok(out: std::process::Output, context: &str) -> String {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{context} failed:\nstdout:\n{}\nstderr:\n{}",
        stdout(&out),
        stderr(&out),
    );
    stdout(&out)
}

fn snapshot_dir_entries(root: &Path) -> Vec<(String, u64)> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<(String, u64)>) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(base, &path, out);
                } else if let Ok(meta) = entry.metadata() {
                    let rel = path
                        .strip_prefix(base)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .into_owned();
                    out.push((rel, meta.len()));
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

#[test]
fn op_log_and_log_ops_format_exports_parity_filters_and_conflicts() {
    let ord = OrdHarness::shared("op-log-export-parity");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    let help = ok(ord.run_in_process(["op", "log", "--help"]), "op log --help");
    assert!(
        help.contains("--format"),
        "expected op log --help to document --format:\n{help}"
    );

    fs::write(ord.work().join("a.txt"), b"alpha\n").unwrap();
    ok(
        ord.run_in_process(["save", "-m", "add alpha"]),
        "save alpha",
    );
    ok(
        ord.run_in_process(["branch", "create", "feat"]),
        "branch create feat",
    );
    fs::write(ord.work().join("b.txt"), b"beta\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "add beta"]), "save beta");
    ok(ord.run_in_process(["undo", "--yes"]), "undo last save");

    // Find the first op_id so we can test `op restore` too.
    let ops_json = ok(ord.run_in_process(["op", "log", "--json"]), "op log --json");
    assert!(ops_json.contains("\"op_type\":\"undo\""), "{ops_json}");

    let before_ord = snapshot_dir_entries(&ord.work().join(".ord"));

    // 1. Byte-identical parity across all 4 formats (unfiltered and filtered).
    for fmt in ["text", "dot", "mermaid", "html"] {
        let via_op = ok(
            ord.run_in_process(["op", "log", "--format", fmt]),
            &format!("op log --format {fmt}"),
        );
        let via_log = ok(
            ord.run_in_process(["log", "--ops", "--format", fmt]),
            &format!("log --ops --format {fmt}"),
        );
        assert_eq!(
            via_op, via_log,
            "expected byte-identical output for --format {fmt}"
        );

        // Filtered query parity (`-n 2 --reverse`).
        let via_op_filtered = ok(
            ord.run_in_process(["op", "log", "-n", "2", "--reverse", "--format", fmt]),
            &format!("op log -n 2 --reverse --format {fmt}"),
        );
        let via_log_filtered = ok(
            ord.run_in_process(["log", "--ops", "-n", "2", "--reverse", "--format", fmt]),
            &format!("log --ops -n 2 --reverse --format {fmt}"),
        );
        assert_eq!(
            via_op_filtered, via_log_filtered,
            "expected byte-identical filtered output for --format {fmt}"
        );

        // Empty result parity (`-n 0`).
        let via_op_empty = ok(
            ord.run_in_process(["op", "log", "-n", "0", "--format", fmt]),
            &format!("op log -n 0 --format {fmt}"),
        );
        let via_log_empty = ok(
            ord.run_in_process(["log", "--ops", "-n", "0", "--format", fmt]),
            &format!("log --ops -n 0 --format {fmt}"),
        );
        assert_eq!(via_op_empty, via_log_empty, "empty parity for {fmt}");
    }

    // 2. Verify DOT, Mermaid, and HTML contents include undo edge & branch deltas.
    let dot = ok(
        ord.run_in_process(["op", "log", "--format", "dot"]),
        "op log --format dot",
    );
    assert!(dot.starts_with("digraph ord_op_log {\n"), "{dot}");
    assert!(dot.contains("style=dashed, label=\"undo target\""), "{dot}");
    assert!(dot.contains("[undone]"), "{dot}");

    let mermaid = ok(
        ord.run_in_process(["op", "log", "--format", "mermaid"]),
        "op log --format mermaid",
    );
    assert!(mermaid.starts_with("flowchart TD\n"), "{mermaid}");
    assert!(mermaid.contains("-. \"undo target\" .->"), "{mermaid}");

    let html = ok(
        ord.run_in_process(["op", "log", "--format", "html"]),
        "op log --format html",
    );
    assert!(html.starts_with("<!DOCTYPE html>\n"), "{html}");
    assert!(html.contains("<h1 class=\"brand-title\">Ordinality Operation Timeline</h1>"));
    assert!(
        html.contains("\"secondInputLabel\":\"undo target\""),
        "{html}"
    );
    assert!(
        html.contains("\"name\":\"feat\",\"kind\":\"added\""),
        "{html}"
    );
    assert!(html.contains("ord op show "), "{html}");
    assert!(html.contains("ord op diff --from "), "{html}");
    assert!(html.contains("ord op restore "), "{html}");
    assert!(html.contains("ord undo --run "), "{html}");

    // 3. Respect --op-type, --author, --since, --until filters.
    let only_save_dot = ok(
        ord.run_in_process(["op", "log", "--op-type", "save", "--format", "dot"]),
        "op log --op-type save --format dot",
    );
    assert!(only_save_dot.contains("save"), "{only_save_dot}");
    assert!(!only_save_dot.contains("branch"), "{only_save_dot}");

    let future_empty_html = ok(
        ord.run_in_process(["op", "log", "--since", "2099-01-01", "--format", "html"]),
        "op log --since 2099-01-01 --format html",
    );
    assert!(
        future_empty_html.contains("No operations to display"),
        "{future_empty_html}"
    );

    let past_empty_dot = ok(
        ord.run_in_process(["op", "log", "--until", "2000-01-01", "--format", "dot"]),
        "op log --until 2000-01-01 --format dot",
    );
    assert_eq!(past_empty_dot, "digraph ord_op_log {\n  rankdir=TB;\n}\n");

    let author_no_match = ok(
        ord.run_in_process([
            "op",
            "log",
            "--author",
            "nonexistent-signer-xyz",
            "--format",
            "mermaid",
        ]),
        "op log --author miss --format mermaid",
    );
    assert_eq!(author_no_match, "flowchart TD\n");

    // 4. Reject --json combined with non-default --format on both commands.
    for fmt in ["dot", "mermaid", "html"] {
        let op_conflict = ord.run_in_process(["op", "log", "--json", "--format", fmt]);
        assert_eq!(
            op_conflict.status.code(),
            Some(2),
            "expected clap conflict for op log --json --format {fmt}: stderr={}",
            stderr(&op_conflict)
        );
        let log_conflict = ord.run_in_process(["log", "--ops", "--json", "--format", fmt]);
        assert_ne!(
            log_conflict.status.code(),
            Some(0),
            "expected error for log --ops --json --format {fmt}"
        );
    }

    // 5. Read-only invariant: `.ord/` was not modified.
    let after_ord = snapshot_dir_entries(&ord.work().join(".ord"));
    assert_eq!(
        before_ord, after_ord,
        "export commands must remain read-only"
    );
}
