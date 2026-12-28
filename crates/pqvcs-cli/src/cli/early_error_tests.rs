use std::ffi::OsString;

use super::early_error::infer_command;
use super::run_in_process;

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn assert_json_error_envelope(stderr_bytes: &[u8], expected_command: &str, expected_kind: &str) {
    let text = String::from_utf8(stderr_bytes.to_vec()).expect("stderr must be UTF-8");
    assert!(
        text.ends_with('\n'),
        "envelope must end with newline: {text:?}"
    );
    let line = text.trim_end_matches('\n');
    assert!(
        !line.contains('\n'),
        "envelope must be single-line minified JSON: {text:?}"
    );
    assert!(
        !line.contains('\x1b'),
        "JSON error envelope must not contain ANSI escapes: {line:?}"
    );
    let prefix = format!(
        "{{\"schema\":\"ordinality.cli.v1\",\"command\":\"{expected_command}\",\"ok\":false,\"error\":{{\"kind\":\"{expected_kind}\",\"message\":"
    );
    assert!(
        line.starts_with(&prefix),
        "expected prefix {prefix}\ngot: {line}"
    );
    assert!(line.ends_with("}}"), "expected closing braces: {line}");
}

#[test]
fn infer_command_handles_top_nested_aliases_and_fallback() {
    assert_eq!(infer_command(&os_args(&["ord", "--json"])), "ord");
    assert_eq!(
        infer_command(&os_args(&["ord", "--json", "--unknown-flag"])),
        "ord"
    );
    assert_eq!(
        infer_command(&os_args(&["ord", "--json", "not-a-command"])),
        "ord"
    );
    assert_eq!(
        infer_command(&os_args(&["ord", "--json", "status", "--bogus"])),
        "status"
    );
    assert_eq!(
        infer_command(&os_args(&["ord", "--json", "proof", "verify", "--bogus"])),
        "proof verify"
    );
    assert_eq!(
        infer_command(&os_args(&[
            "ord", "--json", "bookmark", "create", "--bogus"
        ])),
        "branch create"
    );
    assert_eq!(
        infer_command(&os_args(&["ord", "--json", "checkout", "--bogus"])),
        "switch"
    );
    assert_eq!(
        infer_command(&os_args(&["ord", "--json", "blame", "--bogus"])),
        "file annotate"
    );
}

#[test]
fn run_in_process_json_early_parse_and_conflict_errors_emit_envelopes() {
    let cwd = std::env::temp_dir();

    // Missing subcommand with --json -> exit 2, command "ord", invalid_usage.
    let missing_sub = run_in_process(&cwd, ["--json"]);
    assert_eq!(missing_sub.exit_code, 2);
    assert!(missing_sub.stdout.is_empty());
    assert_json_error_envelope(&missing_sub.stderr, "ord", "invalid_usage");

    // Unknown global flag with --json -> exit 2, command "ord", invalid_usage.
    let bad_flag = run_in_process(&cwd, ["--json", "--definitely-unknown-flag"]);
    assert_eq!(bad_flag.exit_code, 2);
    assert!(bad_flag.stdout.is_empty());
    assert_json_error_envelope(&bad_flag.stderr, "ord", "invalid_usage");

    // Unknown subcommand with --json -> exit 2, command "ord", invalid_usage.
    let bad_sub = run_in_process(&cwd, ["--json", "definitely-unknown-cmd"]);
    assert_eq!(bad_sub.exit_code, 2);
    assert!(bad_sub.stdout.is_empty());
    assert_json_error_envelope(&bad_sub.stderr, "ord", "invalid_usage");

    // Subcommand usage error with --json and --color=always -> exit 2, ANSI stripped.
    let sub_flag = run_in_process(&cwd, ["--json", "--color=always", "status", "--bogus"]);
    assert_eq!(sub_flag.exit_code, 2);
    assert!(sub_flag.stdout.is_empty());
    assert_json_error_envelope(&sub_flag.stderr, "status", "invalid_usage");

    // `ord proof verify` usage error with --json -> exit 64, command "proof verify".
    let pv_err = run_in_process(&cwd, ["proof", "verify", "--json", "--bogus"]);
    assert_eq!(pv_err.exit_code, 64);
    assert!(pv_err.stdout.is_empty());
    assert_json_error_envelope(&pv_err.stderr, "proof verify", "invalid_usage");

    // `ord proof verify` usage error in human mode -> exit 64, plain stderr.
    let pv_human = run_in_process(&cwd, ["proof", "verify", "--bogus"]);
    assert_eq!(pv_human.exit_code, 64);
    assert!(pv_human.stdout.is_empty());
    assert!(
        !String::from_utf8_lossy(&pv_human.stderr).starts_with('{'),
        "human mode should remain plain text"
    );

    // `--json --quiet` conflict -> exit 2, parsed command name.
    let conflict = run_in_process(&cwd, ["--json", "--quiet", "status"]);
    assert_eq!(conflict.exit_code, 2);
    assert!(conflict.stdout.is_empty());
    assert_json_error_envelope(&conflict.stderr, "status", "invalid_usage");
    assert!(
        String::from_utf8_lossy(&conflict.stderr).contains("--json can't be combined with --quiet")
    );
}

#[test]
fn run_in_process_json_help_and_version_stay_non_errors_on_stdout() {
    let cwd = std::env::temp_dir();

    let help = run_in_process(&cwd, ["--json", "--help"]);
    assert_eq!(help.exit_code, 0);
    assert!(help.stderr.is_empty());
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage: ord"));

    let sub_help = run_in_process(&cwd, ["status", "--json", "--help"]);
    assert_eq!(sub_help.exit_code, 0);
    assert!(sub_help.stderr.is_empty());
    assert!(String::from_utf8_lossy(&sub_help.stdout).contains("Usage: ord status"));

    let version = run_in_process(&cwd, ["--json", "--version"]);
    assert_eq!(version.exit_code, 0);
    assert!(version.stderr.is_empty());
    assert!(String::from_utf8_lossy(&version.stdout).contains("ord "));
}
