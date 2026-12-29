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

#[test]
fn curated_git_verb_hints_cover_top_level_and_ord_git_with_color_and_json_rules() {
    use pqvcs_cli_core::env::EnvGuard;

    let mut env = EnvGuard::new();
    env.remove("NO_COLOR");
    env.remove("TERM");
    env.remove("CLICOLOR");
    env.remove("CLICOLOR_FORCE");

    let cwd = std::env::temp_dir();

    let expected_mappings = [
        ("commit", "ord save -m \"<message>\""),
        ("add", "snapshots working-copy edits automatically"),
        ("rm", "ord file untrack <path>"),
        ("mv", "move or rename files normally"),
        ("grep", "ord file search <pattern>"),
        ("reset", "ord restore <path>"),
        ("worktree", "ord workspace"),
        ("remote", "ord git remote"),
        ("reflog", "ord op log"),
        ("cherry", "ord cherry-pick <rev>"),
    ];

    for (verb, expected_hint) in expected_mappings {
        // Top-level unknown Git verb.
        let top = run_in_process(&cwd, [verb]);
        assert_eq!(top.exit_code, 2, "expected exit code 2 for `ord {verb}`");
        assert!(top.stdout.is_empty());
        let stderr = String::from_utf8(top.stderr).unwrap();
        assert!(
            !stderr.contains('\x1b'),
            "non-TTY stderr for `ord {verb}` must have zero ANSI bytes: {stderr:?}"
        );
        assert!(
            stderr.contains(&format!("unrecognized subcommand '{verb}'")),
            "missing unrecognized subcommand header for `ord {verb}`: {stderr}"
        );
        assert!(
            stderr.contains(expected_hint),
            "missing curated hint {expected_hint:?} for `ord {verb}`: {stderr}"
        );
        assert!(
            stderr.contains("ord help git-migration"),
            "missing git-migration pointer for `ord {verb}`: {stderr}"
        );
        assert!(
            !stderr.contains("bugreport") && !stderr.contains("a similar subcommand exists"),
            "must not fall back to raw clap edit-distance guess for `ord {verb}`: {stderr}"
        );

        // Nested `ord git <verb>` (for verbs that are not valid `ord git` subcommands).
        if verb != "remote" {
            let nested = run_in_process(&cwd, ["git", verb]);
            assert_eq!(
                nested.exit_code, 2,
                "expected exit code 2 for `ord git {verb}`"
            );
            assert!(nested.stdout.is_empty());
            let nested_stderr = String::from_utf8(nested.stderr).unwrap();
            assert!(
                nested_stderr.contains(expected_hint),
                "missing curated hint {expected_hint:?} for `ord git {verb}`: {nested_stderr}"
            );
            assert!(nested_stderr.contains("ord help git-migration"));
        }
    }

    // --color=always emits ANSI, while --color=never / NO_COLOR / TERM=dumb emit zero ANSI bytes.
    let always = run_in_process(&cwd, ["--color=always", "commit"]);
    assert_eq!(always.exit_code, 2);
    let always_stderr = String::from_utf8(always.stderr).unwrap();
    assert!(always_stderr.contains('\x1b'));
    assert!(always_stderr.contains("ord save -m"));

    let never = run_in_process(&cwd, ["--color=never", "commit"]);
    assert_eq!(never.exit_code, 2);
    assert!(!String::from_utf8(never.stderr).unwrap().contains('\x1b'));

    env.set("NO_COLOR", "1");
    let no_color = run_in_process(&cwd, ["grep"]);
    assert_eq!(no_color.exit_code, 2);
    assert!(!String::from_utf8(no_color.stderr).unwrap().contains('\x1b'));
    env.remove("NO_COLOR");

    env.set("TERM", "dumb");
    let dumb = run_in_process(&cwd, ["remote"]);
    assert_eq!(dumb.exit_code, 2);
    assert!(!String::from_utf8(dumb.stderr).unwrap().contains('\x1b'));
    env.remove("TERM");

    // --json preserves ordinality.cli.v1 error envelope with curated hint in message.
    let json_commit = run_in_process(&cwd, ["--json", "commit"]);
    assert_eq!(json_commit.exit_code, 2);
    assert!(json_commit.stdout.is_empty());
    assert_json_error_envelope(&json_commit.stderr, "ord", "invalid_usage");
    let json_text = String::from_utf8(json_commit.stderr).unwrap();
    assert!(json_text.contains("ord save -m"));
    assert!(json_text.contains("ord help git-migration"));
}
