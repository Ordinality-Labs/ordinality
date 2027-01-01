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

fn assert_invalid_usage_human(err: &str, expected_msg: &str, context: &str) {
    assert!(
        err.contains(expected_msg),
        "{context}: expected message '{expected_msg}' in stderr: {err}"
    );
    assert!(
        err.contains("check the command flags and arguments, or run 'ord --help' for valid usage"),
        "{context}: expected usage hint in stderr: {err}"
    );
    assert_no_bug_report_or_kernel_error(err, context);
}

#[test]
fn cli_validation_errors_emit_invalid_usage_hint_and_json_kind() {
    let ord = OrdHarness::shared("typed-cli-invalid-usage");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    std::fs::write(ord.work().join("hello.txt"), b"hello\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial file"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Commands that validate in both text and --json modes:
    // (human_args, json_args, json_command, expected_msg)
    let cases: &[(&[&str], &[&str], &str, &str)] = &[
        // 1. ord op abandon (missing selector, conflicting selectors, empty range, non-prefix range)
        (
            &["op", "abandon"],
            &["op", "abandon", "--json"],
            "op abandon",
            "specify an operation range, --before <DATE>, or --keep <COUNT>",
        ),
        (
            &["op", "abandon", "--keep", "1", "--before", "1d"],
            &["op", "abandon", "--keep", "1", "--before", "1d", "--json"],
            "op abandon",
            "specify only one of RANGE, --before <DATE>, or --keep <COUNT>",
        ),
        (
            &["op", "abandon", ""],
            &["op", "abandon", "", "--json"],
            "op abandon",
            "operation range cannot be empty",
        ),
        (
            &["op", "abandon", "@..@"],
            &["op", "abandon", "@..@", "--json"],
            "op abandon",
            "only prefix ranges starting at the beginning of the operation log can be abandoned",
        ),
        // 2. ord diff (--width and --overflow without --side-by-side)
        (
            &["diff", "--width", "120"],
            &["diff", "--width", "120", "--json"],
            "diff",
            "--width requires --side-by-side or diff.layout=side-by-side",
        ),
        (
            &["diff", "--overflow", "wrap"],
            &["diff", "--overflow", "wrap", "--json"],
            "diff",
            "--overflow requires --side-by-side or diff.layout=side-by-side",
        ),
        // 4. ord show (--width and --overflow without --side-by-side)
        (
            &["show", "--width", "120"],
            &["show", "--width", "120", "--json"],
            "show",
            "--width requires --side-by-side or diff.layout=side-by-side",
        ),
        (
            &["show", "--overflow", "wrap"],
            &["show", "--overflow", "wrap", "--json"],
            "show",
            "--overflow requires --side-by-side or diff.layout=side-by-side",
        ),
        // 4. ord sparse (empty path)
        (
            &["git", "sparse", "set", ""],
            &["git", "sparse", "set", "", "--json"],
            "git sparse set",
            "sparse path must be non-empty and contain no NUL bytes",
        ),
        (
            &["git", "sparse", "add", ""],
            &["git", "sparse", "add", "", "--json"],
            "git sparse add",
            "sparse path must be non-empty and contain no NUL bytes",
        ),
        // 5. ord git clone (invalid --filter spec)
        (
            &[
                "git",
                "clone",
                "--filter=-bad",
                "https://example.com/repo.git",
            ],
            &[
                "git",
                "clone",
                "--filter=-bad",
                "https://example.com/repo.git",
                "--json",
            ],
            "git clone",
            "filter spec must be non-empty, not start with '-', and contain no whitespace",
        ),
    ];

    for &(human_args, json_args, json_cmd, expected_msg) in cases {
        let context = human_args.join(" ");
        let human = ord.run_in_process(human_args.iter().copied());
        assert_eq!(
            human.status.code(),
            Some(1),
            "{context}: expected exit code 1, stderr: {}",
            stderr(&human)
        );
        assert_invalid_usage_human(&stderr(&human), expected_msg, &context);

        let json = ord.run_in_process(json_args.iter().copied());
        assert_eq!(
            json.status.code(),
            Some(1),
            "{context} --json: expected exit code 1, stderr: {}",
            stderr(&json)
        );
        assert!(json.stdout.is_empty(), "{context} --json: stdout not empty");
        let json_err = stderr(&json);
        assert_json_error_envelope(&json_err, json_cmd, "invalid_usage");
        assert!(
            json_err.contains(expected_msg),
            "{context} --json: expected message '{expected_msg}' in stderr: {json_err}"
        );
    }

    // 6. ord completions (invalid --command-name; command does not support --json)
    let out = ord.run_in_process(["completions", "bash", "--command-name", "bad!name"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_invalid_usage_human(
        &stderr(&out),
        "command name must be non-empty ASCII alphanumeric, '-', or '_'",
        "completions bash --command-name bad!name",
    );

    // 7. ord save --no-rebase (without --amend)
    for args in [
        &["save", "--no-rebase"][..],
        &["save", "--no-rebase", "--dry-run"][..],
    ] {
        let context = args.join(" ");
        let human = ord.run_in_process(args.iter().copied());
        assert_ne!(human.status.code(), Some(0));
        assert_no_bug_report_or_kernel_error(&stderr(&human), &context);

        let mut json_args: Vec<&str> = args.to_vec();
        json_args.push("--json");
        let json = ord.run_in_process(json_args.iter().copied());
        assert_ne!(json.status.code(), Some(0));
        assert!(json.stdout.is_empty(), "{context} --json: stdout not empty");
        let json_err = stderr(&json);
        assert!(
            json_err.starts_with(
                "{\"schema\":\"ordinality.cli.v1\",\"command\":\"save\",\"ok\":false,\"error\":{\"kind\":\"invalid_usage\","
            ),
            "{context} --json: unexpected JSON envelope: {json_err}"
        );
        assert_no_bug_report_or_kernel_error(&json_err, &context);
    }

    // 8. ord file search (--json combined with -C/-A/-B or -l/-c)
    let file_search_cases: &[(&[&str], &str)] = &[
        (
            &["file", "search", "--json", "-C", "2", "hello"],
            "--json cannot be combined with context flags (-C, -A, -B)",
        ),
        (
            &["file", "search", "--json", "-l", "hello"],
            "--json cannot be combined with -l/--files-with-matches or -c/--count",
        ),
        (
            &["file", "search", "--json", "-c", "hello"],
            "--json cannot be combined with -l/--files-with-matches or -c/--count",
        ),
    ];
    for &(args, expected_msg) in file_search_cases {
        let context = args.join(" ");
        let out = ord.run_in_process(args.iter().copied());
        assert_eq!(
            out.status.code(),
            Some(1),
            "{context}: expected exit code 1, stderr: {}",
            stderr(&out)
        );
        assert!(out.stdout.is_empty(), "{context}: stdout not empty");
        let json_err = stderr(&out);
        assert_json_error_envelope(&json_err, "file search", "invalid_usage");
        assert!(
            json_err.contains(expected_msg),
            "{context}: expected message '{expected_msg}' in stderr: {json_err}"
        );
    }
}
