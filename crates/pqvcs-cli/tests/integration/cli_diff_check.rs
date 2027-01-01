//! Integration tests for `ord diff --exit-code`, `ord diff --check`, and
//! additive JSON check diagnostics.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

#[test]
fn diff_exit_code_across_output_modes_and_whitespace_filtering() {
    let ord = OrdHarness::shared("diff-exit-code-modes");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    fs::write(ord.work().join("alpha.txt"), b"one\ntwo\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "initial"]).status.code(),
        Some(0)
    );

    // Clean tree exits with 0 across default patch, --stat, --name-only, --name-status, and --json.
    for args in [
        vec!["diff", "--exit-code"],
        vec!["diff", "--exit-code", "--stat"],
        vec!["diff", "--exit-code", "--name-only"],
        vec!["diff", "--exit-code", "--name-status"],
        vec!["diff", "--exit-code", "--json"],
        vec!["diff", "--exit-code", "--stat", "--json"],
    ] {
        let out = ord.run_in_process(args.clone());
        assert_eq!(
            out.status.code(),
            Some(0),
            "clean tree should exit 0 for {args:?}; stderr={}",
            stderr(&out)
        );
        assert!(
            out.stderr.is_empty(),
            "clean tree should not write stderr for {args:?}: {}",
            stderr(&out)
        );
    }

    // Pure whitespace edit: `--exit-code` exits 1, while `-w --exit-code` exits 0.
    fs::write(ord.work().join("alpha.txt"), b"one  \ntwo\n").unwrap();
    let ws_default = ord.run_in_process(["diff", "--exit-code"]);
    assert_eq!(ws_default.status.code(), Some(1), "{}", stderr(&ws_default));
    assert!(ws_default.stderr.is_empty(), "{}", stderr(&ws_default));

    for args in [
        vec!["diff", "-w", "--exit-code"],
        vec!["diff", "-w", "--exit-code", "--stat"],
        vec!["diff", "-w", "--exit-code", "--name-only"],
        vec!["diff", "-w", "--exit-code", "--name-status"],
        vec!["diff", "-w", "--exit-code", "--json"],
    ] {
        let out = ord.run_in_process(args.clone());
        assert_eq!(
            out.status.code(),
            Some(0),
            "ignored whitespace should exit 0 for {args:?}; stderr={}",
            stderr(&out)
        );
        assert!(out.stderr.is_empty(), "{}", stderr(&out));
    }

    // Real content change exits with 1 across all modes without writing stderr.
    fs::write(ord.work().join("alpha.txt"), b"one\ntwo changed\n").unwrap();
    for args in [
        vec!["diff", "--exit-code"],
        vec!["diff", "--exit-code", "--stat"],
        vec!["diff", "--exit-code", "--name-only"],
        vec!["diff", "--exit-code", "--name-status"],
        vec!["diff", "--exit-code", "--json"],
        vec!["diff", "--exit-code", "--stat", "--json"],
    ] {
        let out = ord.run_in_process(args.clone());
        assert_eq!(
            out.status.code(),
            Some(1),
            "changed tree should exit 1 for {args:?}; stderr={}",
            stderr(&out)
        );
        assert!(
            out.stderr.is_empty(),
            "changed tree should not write stderr for {args:?}: {}",
            stderr(&out)
        );
        assert!(
            !stdout(&out).is_empty(),
            "expected normal diff output for {args:?}"
        );
    }

    // Plain `ord diff` without `--exit-code` continues to exit with 0.
    let plain = ord.run_in_process(["diff"]);
    assert_eq!(plain.status.code(), Some(0), "{}", stderr(&plain));
}

#[test]
fn diff_check_detects_whitespace_and_conflict_markers_and_skips_binary() {
    let ord = OrdHarness::shared("diff-check-hygiene");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    // Pre-existing trailing whitespace on line 1 (unchanged) must NOT be flagged.
    fs::write(
        ord.work().join("hygiene.txt"),
        b"preexisting trailing   \nkeep\n",
    )
    .unwrap();
    fs::write(ord.work().join("notes.md"), b"Title\n=======\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "base"]).status.code(),
        Some(0)
    );

    // Add trailing whitespace, space-before-tab indent, Ordinality conflict markers,
    // a Markdown setext heading (must not false-positive), and a binary file with
    // marker-like bytes (must be skipped).
    fs::write(
        ord.work().join("hygiene.txt"),
        b"preexisting trailing   \nkeep\ntrailing space \n \tspace_before_tab\n<<<<<<< ours\n||||||| base\n>>>>>>> theirs\n",
    )
    .unwrap();
    fs::write(
        ord.work().join("notes.md"),
        b"Title\n=======\nNew Heading\n=======\n",
    )
    .unwrap();
    fs::write(
        ord.work().join("blob.bin"),
        b"\x00\x01<<<<<<< ours \n \t\x00trailing \n",
    )
    .unwrap();

    let check = ord.run_in_process(["diff", "--check"]);
    assert_eq!(check.status.code(), Some(2), "{}", stderr(&check));
    assert!(check.stderr.is_empty(), "{}", stderr(&check));
    let text = stdout(&check);

    // Must not emit patch hunks in human --check mode.
    assert!(!text.contains("diff --ord"), "{text}");
    assert!(!text.contains("@@ "), "{text}");

    // Must report exact 1-based line numbers for added lines only.
    assert!(
        text.contains("hygiene.txt:3: trailing whitespace\n"),
        "{text}"
    );
    assert!(
        text.contains("hygiene.txt:4: space before tab in indent\n"),
        "{text}"
    );
    assert!(
        text.contains("hygiene.txt:5: leftover conflict marker\n"),
        "{text}"
    );
    assert!(
        text.contains("hygiene.txt:6: leftover conflict marker\n"),
        "{text}"
    );
    assert!(
        text.contains("hygiene.txt:7: leftover conflict marker\n"),
        "{text}"
    );
    // Unchanged line 1, Markdown setext heading, and binary file must not appear.
    assert!(!text.contains("hygiene.txt:1:"), "{text}");
    assert!(!text.contains("notes.md"), "{text}");
    assert!(!text.contains("blob.bin"), "{text}");
}

#[test]
fn diff_check_json_envelope_and_combined_exit_code_precedence() {
    let ord = OrdHarness::shared("diff-check-json-and-combined");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    fs::write(ord.work().join("code.rs"), b"fn main() {}\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "base"]).status.code(),
        Some(0)
    );

    // Clean tree with `--check --exit-code` exits with 0.
    let clean = ord.run_in_process(["diff", "--check", "--exit-code"]);
    assert_eq!(clean.status.code(), Some(0), "{}", stderr(&clean));
    assert!(stdout(&clean).is_empty(), "{}", stdout(&clean));
    assert!(clean.stderr.is_empty(), "{}", stderr(&clean));

    // Clean change (no hygiene issues):
    // - `--check` exits 0
    // - `--check --exit-code` exits 1
    // - `--json` without `--check` omits `check_issues` and `check_summary`
    // - `--check --json` includes empty `check_issues` and `{"issues":0}`
    fs::write(
        ord.work().join("code.rs"),
        b"fn main() {\n    println!(\"ok\");\n}\n",
    )
    .unwrap();

    let clean_check = ord.run_in_process(["diff", "--check"]);
    assert_eq!(
        clean_check.status.code(),
        Some(0),
        "{}",
        stderr(&clean_check)
    );
    assert!(stdout(&clean_check).is_empty(), "{}", stdout(&clean_check));

    let clean_both = ord.run_in_process(["diff", "--check", "--exit-code"]);
    assert_eq!(clean_both.status.code(), Some(1), "{}", stderr(&clean_both));
    assert!(clean_both.stderr.is_empty(), "{}", stderr(&clean_both));

    let plain_json = ord.run_in_process(["diff", "--json"]);
    assert_eq!(plain_json.status.code(), Some(0), "{}", stderr(&plain_json));
    let plain_json_text = stdout(&plain_json);
    assert!(
        !plain_json_text.contains("\"check_issues\""),
        "{plain_json_text}"
    );
    assert!(
        !plain_json_text.contains("\"check_summary\""),
        "{plain_json_text}"
    );

    let clean_check_json = ord.run_in_process(["diff", "--check", "--json"]);
    assert_eq!(
        clean_check_json.status.code(),
        Some(0),
        "{}",
        stderr(&clean_check_json)
    );
    assert!(clean_check_json.stderr.is_empty());
    let clean_json_text = stdout(&clean_check_json);
    assert!(
        clean_json_text
            .contains("\"schema\":\"ordinality.cli.v1\",\"command\":\"diff\",\"ok\":true"),
        "{clean_json_text}"
    );
    assert!(
        clean_json_text.contains("\"check_issues\":[],\"check_summary\":{\"issues\":0}"),
        "{clean_json_text}"
    );

    // Dirty change with hygiene issues:
    // - `--check --json` exits 2 with structured envelope on stdout and empty stderr
    // - `--check --exit-code` exits 2 (check issues take precedence over exit-code 1)
    fs::write(
        ord.work().join("code.rs"),
        b"fn main() {\n    let x = 1;  \n<<<<<<< current\n}\n",
    )
    .unwrap();

    let dirty_json = ord.run_in_process(["diff", "--check", "--json"]);
    assert_eq!(dirty_json.status.code(), Some(2), "{}", stderr(&dirty_json));
    assert!(
        dirty_json.stderr.is_empty(),
        "JSON --check must not write stderr: {}",
        stderr(&dirty_json)
    );
    let dirty_json_text = stdout(&dirty_json);
    assert!(
        dirty_json_text
            .contains("\"schema\":\"ordinality.cli.v1\",\"command\":\"diff\",\"ok\":true"),
        "{dirty_json_text}"
    );
    assert!(dirty_json_text.contains("\"from\":"), "{dirty_json_text}");
    assert!(dirty_json_text.contains("\"to\":"), "{dirty_json_text}");
    assert!(
        dirty_json_text.contains("\"to_tree\":"),
        "{dirty_json_text}"
    );
    assert!(dirty_json_text.contains("\"files\":["), "{dirty_json_text}");
    assert!(
        dirty_json_text.contains("\"summary\":{"),
        "{dirty_json_text}"
    );
    assert!(
        dirty_json_text.contains("{\"path\":\"code.rs\",\"line\":2,\"kind\":\"trailing_whitespace\",\"message\":\"trailing whitespace\"}"),
        "{dirty_json_text}"
    );
    assert!(
        dirty_json_text.contains("{\"path\":\"code.rs\",\"line\":3,\"kind\":\"conflict_marker\",\"message\":\"leftover conflict marker\"}"),
        "{dirty_json_text}"
    );
    assert!(
        dirty_json_text.contains("\"check_summary\":{\"issues\":2}"),
        "{dirty_json_text}"
    );

    let dirty_both = ord.run_in_process(["diff", "--check", "--exit-code"]);
    assert_eq!(dirty_both.status.code(), Some(2), "{}", stderr(&dirty_both));
    assert!(dirty_both.stderr.is_empty(), "{}", stderr(&dirty_both));
}

#[test]
fn diff_check_and_exit_code_reject_incompatible_flags() {
    let ord = OrdHarness::shared("diff-check-conflicts");
    for bad in [
        vec!["diff", "--check", "--tool", "vimdiff"],
        vec!["diff", "--check", "--stat"],
        vec!["diff", "--check", "--name-only"],
        vec!["diff", "--check", "--name-status"],
        vec!["diff", "--check", "--word-diff"],
        vec!["diff", "--check", "--side-by-side"],
        vec!["diff", "--exit-code", "--tool", "vimdiff"],
    ] {
        let out = ord.run_in_process(bad.clone());
        assert_ne!(
            out.status.code(),
            Some(0),
            "expected parse-time rejection for {bad:?}"
        );
        let err = stderr(&out);
        assert!(
            err.contains("cannot be used with"),
            "expected clap conflict diagnostic for {bad:?}, got: {err}"
        );
    }
}
