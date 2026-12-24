//! FD-17's stable JSON envelope and exit-code contract examples.

use crate::common::{stderr, stdout, OrdHarness};

#[test]
fn version_identifies_ordinality_in_text_and_json() {
    let ord = OrdHarness::shared("json-version");
    let human = ord.run(["version"]);
    assert_eq!(human.status.code(), Some(0));
    assert_eq!(stdout(&human), "ord 0.1.0 (Ordinality)\n");

    let json = ord.run(["version", "--json"]);
    assert_eq!(json.status.code(), Some(0));
    assert_eq!(
        stdout(&json),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"version\",\"ok\":true,\"data\":{\"product\":\"Ordinality\",\"binary\":\"ord\",\"version\":\"0.1.0\",\"package\":\"pqvcs-cli\"}}\n"
    );
    assert!(json.stderr.is_empty());
}

#[test]
fn verify_json_has_the_stable_counts_schema() {
    let ord = OrdHarness::shared("json-verify");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let out = ord.run(["verify", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"verify\",\"ok\":true,\"data\":{"
        ),
        "{text}"
    );
    for member in [
        "\"operations\":1",
        "\"signers\":[{\"key_id\":\"",
        "\"kind\":\"device\"",
        "\"objects\":3",
        "\"unknown_kind_objects\":0",
        "\"operation_log\":{\"unrecovered_tail_bytes\":0,\"unrecovered_tail_offset\":",
    ] {
        assert!(text.contains(member), "missing {member}: {text}");
    }
    assert!(text.ends_with("}}\n"), "{text}");
    assert!(out.stderr.is_empty(), "{}", stderr(&out));
    assert!(!text.contains("object_counts"), "{text}");
    assert!(!text.contains("delegator"), "{text}");
}

#[test]
fn git_mapping_json_is_an_empty_entries_list_before_any_bridge_sync() {
    let ord = OrdHarness::shared("json-mapping");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let out = ord.run(["git", "mapping", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"git mapping\",\"ok\":true,\"data\":{\"entries\":[]}}\n"
    );
}

#[test]
fn json_runtime_errors_are_enveloped_on_stderr_with_exit_one() {
    let ord = OrdHarness::shared("json-error");
    let out = ord.run(["verify", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stdout, b"");
    assert_eq!(
        stderr(&out),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"verify\",\"ok\":false,\"error\":{\"kind\":\"no_repository\",\"message\":\"not in an ord repository (no .ord directory here or above)\",\"hint\":\"run 'ord init' to create a repository here, or pass '-C <dir>' to target an existing repository\"}}\n"
    );
}

#[test]
fn json_and_usage_failures_keep_their_distinct_exit_codes() {
    let ord = OrdHarness::shared("json-exit-codes");
    let runtime = ord.run(["verify", "--json"]);
    assert_eq!(runtime.status.code(), Some(1));
    let usage = ord.run(["verify", "--json", "--no-such-flag"]);
    assert_eq!(usage.status.code(), Some(2));
}

#[test]
fn json_output_is_byte_stable_when_color_is_forced() {
    let ord = OrdHarness::shared("json-no-color");
    let plain = ord.run(["version", "--json"]);
    let mut forced_command = ord.command(["version", "--json"]);
    forced_command
        .env("CLICOLOR_FORCE", "1")
        .env("TERM", "xterm-256color")
        .env_remove("NO_COLOR");
    let forced = forced_command.output().unwrap();
    assert_eq!(forced.status.code(), Some(0));
    assert_eq!(forced.stdout, plain.stdout);
    assert!(!forced.stdout.contains(&0x1b));
    assert!(forced.stderr.is_empty());

    let plain_error = ord.run(["verify", "--json"]);
    let mut forced_error_command = ord.command(["verify", "--json"]);
    forced_error_command
        .env("CLICOLOR_FORCE", "1")
        .env("TERM", "xterm-256color")
        .env_remove("NO_COLOR");
    let forced_error = forced_error_command.output().unwrap();
    assert_eq!(forced_error.status.code(), Some(1));
    assert_eq!(forced_error.stdout, plain_error.stdout);
    assert_eq!(forced_error.stderr, plain_error.stderr);
    assert!(!forced_error.stderr.contains(&0x1b));
}

#[test]
fn status_json_reports_clean_and_modified_working_copies() {
    let ord = OrdHarness::shared("json-status");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let clean = ord.run(["status", "--json"]);
    assert_eq!(clean.status.code(), Some(0), "{}", stderr(&clean));
    assert!(clean.stderr.is_empty(), "{}", stderr(&clean));
    let clean_text = stdout(&clean);
    assert!(
        clean_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"status\",\"ok\":true,\"data\":{"
        ),
        "{clean_text}"
    );
    for member in [
        "\"working_copy\":\"",
        "\"parent\":null",
        "\"changes\":[]",
        "\"conflicts\":[]",
        "\"rescues\":[]",
        "\"portability_warnings\":[]",
        "\"git\":null",
    ] {
        assert!(
            clean_text.contains(member),
            "missing {member}: {clean_text}"
        );
    }
    assert!(clean_text.ends_with("}}\n"), "{clean_text}");

    std::fs::write(ord.work().join("hello.txt"), b"hello\n").unwrap();
    let dirty = ord.run(["status", "--json"]);
    assert_eq!(dirty.status.code(), Some(0), "{}", stderr(&dirty));
    assert!(dirty.stderr.is_empty(), "{}", stderr(&dirty));
    let dirty_text = stdout(&dirty);
    assert!(
        dirty_text.contains("\"changes\":[{\"path\":\"hello.txt\",\"kind\":\"added\"}]"),
        "{dirty_text}"
    );
}

#[test]
fn status_json_outside_repository_emits_error_envelope_on_stderr() {
    let ord = OrdHarness::shared("json-status-error");
    let out = ord.run(["status", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stdout, b"");
    assert_eq!(
        stderr(&out),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"status\",\"ok\":false,\"error\":{\"kind\":\"no_repository\",\"message\":\"not in an ord repository (no .ord directory here or above)\",\"hint\":\"run 'ord init' to create a repository here, or pass '-C <dir>' to target an existing repository\"}}\n"
    );

    let human = ord.run(["status"]);
    assert_eq!(human.status.code(), Some(1));
    assert_eq!(human.stdout, b"");
    assert_eq!(
        stderr(&human),
        "ord: not in an ord repository (no .ord directory here or above)\nhint: run 'ord init' to create a repository here, or pass '-C <dir>' to target an existing repository\n"
    );
}

#[test]
fn verbs_without_stable_json_do_not_advertise_or_accept_it() {
    let ord = OrdHarness::shared("json-inactive-verbs");
    for args in [vec!["save", "--help"], vec!["log", "--help"]] {
        let help = ord.run(args);
        assert_eq!(help.status.code(), Some(0));
        assert!(
            !String::from_utf8_lossy(&help.stdout).contains("--json"),
            "help unexpectedly advertises JSON: {}",
            String::from_utf8_lossy(&help.stdout)
        );
    }

    let out = ord.run(["save", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(out.stdout, b"");
    assert!(String::from_utf8_lossy(&out.stderr).contains("--json"));
}
