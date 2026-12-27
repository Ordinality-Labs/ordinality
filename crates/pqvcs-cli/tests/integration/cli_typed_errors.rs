//! Integration tests for typed user-input `CliError` diagnostics and
//! `ordinality.cli.v1` JSON error envelopes.

use pqvcs_cli_test_support::{set_case_insensitive, stderr, OrdHarness};

fn assert_no_bug_report_or_kernel_error(err: &str, context: &str) {
    assert!(
        !err.contains("please report a bug"),
        "{context}: must not emit bug-report hint: {err}"
    );
    assert!(
        !err.contains("\"kind\":\"kernel_error\""),
        "{context}: must not emit kernel_error kind: {err}"
    );
}

fn assert_json_error_envelope(err: &str, command: &str, expected_kind: &str) {
    assert!(
        err.starts_with(&format!(
            "{{\"schema\":\"ordinality.cli.v1\",\"command\":\"{command}\",\"ok\":false,\"error\":{{\"kind\":\"{expected_kind}\","
        )),
        "unexpected JSON envelope for {command} (expected kind {expected_kind}): {err}"
    );
    assert!(
        err.contains("\"hint\":\""),
        "JSON envelope for {command} must include a recovery hint: {err}"
    );
    assert_no_bug_report_or_kernel_error(err, command);
}

#[test]
fn reproduced_user_input_errors_emit_actionable_hints_and_non_kernel_json_kinds() {
    let ord = OrdHarness::shared("typed-cli-errors");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Create a tracked subdirectory so `ord file show subdir` targets a directory.
    std::fs::create_dir_all(ord.work().join("subdir")).unwrap();
    std::fs::write(ord.work().join("subdir/hello.txt"), b"hello\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "add subdir"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // 1. `ord log --json --format dot`
    let out = ord.run_in_process(["log", "--json", "--format", "dot"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_json_error_envelope(&stderr(&out), "log", "invalid_usage");

    // 2. `ord op show deadbeef`
    let out = ord.run_in_process(["op", "show", "deadbeef"]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("unknown operation deadbeef"), "{err}");
    assert!(err.contains("ord op log"), "{err}");
    assert_no_bug_report_or_kernel_error(&err, "op show deadbeef");

    // 3. `ord op show deadbeef --json`
    let out = ord.run_in_process(["op", "show", "deadbeef", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_json_error_envelope(&stderr(&out), "op show", "unknown_operation");
    assert!(stderr(&out).contains("ord op log"), "{}", stderr(&out));

    // 4. `ord save ../outside.txt`
    let out = ord.run_in_process(["save", "../outside.txt"]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("outside the repository"), "{err}");
    assert!(err.contains("hint:"), "{err}");
    assert_no_bug_report_or_kernel_error(&err, "save ../outside.txt");

    // 5. `ord save ../outside.txt -m msg --json`
    let out = ord.run_in_process(["save", "../outside.txt", "-m", "msg", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_json_error_envelope(&stderr(&out), "save", "invalid_path");

    // 6. `ord file show subdir` (and `ord file annotate subdir --json`)
    let out = ord.run_in_process(["file", "show", "subdir"]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("path is not a file: subdir"), "{err}");
    assert!(err.contains("ord file list"), "{err}");
    assert_no_bug_report_or_kernel_error(&err, "file show subdir");

    let out = ord.run_in_process(["file", "annotate", "subdir", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_json_error_envelope(&stderr(&out), "file annotate", "not_a_file");

    // 7. `ord range-diff`
    let out = ord.run_in_process(["range-diff"]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("range-diff requires"), "{err}");
    assert!(err.contains("hint:"), "{err}");
    assert_no_bug_report_or_kernel_error(&err, "range-diff");

    // 8. `ord range-diff --json`
    let out = ord.run_in_process(["range-diff", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_json_error_envelope(&stderr(&out), "range-diff", "invalid_usage");

    // 9. `ord git clone -- -bad` (and `--json`)
    let out = ord.run_in_process(["git", "clone", "--", "-bad"]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("clone URL"), "{err}");
    assert!(err.contains("hint:"), "{err}");
    assert_no_bug_report_or_kernel_error(&err, "git clone -- -bad");

    let out = ord.run_in_process(["git", "clone", "--json", "--", "-bad"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_json_error_envelope(&stderr(&out), "git clone", "invalid_usage");
}

#[test]
fn ambiguous_case_folded_path_emits_ambiguous_path_kind_and_spelling_hint() {
    let ord = OrdHarness::shared("typed-cli-ambiguous-path");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Only run the two-case-siblings filesystem setup on case-sensitive filesystems.
    std::fs::write(ord.work().join("README.md"), b"upper\n").unwrap();
    std::fs::write(ord.work().join("Readme.md"), b"mixed\n").unwrap();
    let upper = std::fs::read(ord.work().join("README.md")).unwrap();
    if upper != b"upper\n" {
        return;
    }

    let save = ord.run_in_process(["save", "-m", "add case siblings"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Switch repository config to case-insensitive to exercise ambiguous lookup.
    set_case_insensitive(&ord, true);

    let human = ord.run_in_process(["file", "show", "readme.md"]);
    assert_eq!(human.status.code(), Some(1));
    let err = stderr(&human);
    assert!(
        err.contains("ambiguous path differing only in case"),
        "{err}"
    );
    assert!(err.contains("exact spelling"), "{err}");
    assert_no_bug_report_or_kernel_error(&err, "file show readme.md");

    let json = ord.run_in_process(["file", "annotate", "readme.md", "--json"]);
    assert_eq!(json.status.code(), Some(1));
    assert!(json.stdout.is_empty());
    assert_json_error_envelope(&stderr(&json), "file annotate", "ambiguous_path");
}
