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
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"verify\",\"ok\":false,\"error\":{\"kind\":\"no_repository\",\"message\":\"not in an ord repository (no .ord directory here or above)\"}}\n"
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
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"status\",\"ok\":false,\"error\":{\"kind\":\"no_repository\",\"message\":\"not in an ord repository (no .ord directory here or above)\"}}\n"
    );
}

fn assert_valid_envelope(text: &str, expected_command: &str, expected_ok: bool) {
    assert!(
        text.ends_with('\n'),
        "envelope must end with newline: {text:?}"
    );
    let trimmed = text.trim_end_matches('\n');
    assert!(
        !trimmed.contains('\n'),
        "envelope must be single-line minified JSON: {text:?}"
    );
    let expected_prefix = format!(
        "{{\"schema\":\"ordinality.cli.v1\",\"command\":\"{expected_command}\",\"ok\":{expected_ok},"
    );
    assert!(
        trimmed.starts_with(&expected_prefix),
        "expected prefix {expected_prefix:?}, got: {trimmed}"
    );
    assert!(
        !trimmed.contains('\x1b'),
        "JSON output must not contain ANSI escapes: {trimmed}"
    );
}

#[test]
fn global_json_flag_works_before_and_after_subcommands_and_with_aliases() {
    let ord = OrdHarness::shared("json-global-flag");
    let init = ord.run(["--json", "init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    assert!(init.stderr.is_empty(), "{}", stderr(&init));
    assert_valid_envelope(&stdout(&init), "init", true);

    let before = ord.run(["--json", "status"]);
    let after = ord.run(["status", "--json"]);
    assert_eq!(before.status.code(), Some(0), "{}", stderr(&before));
    assert_eq!(after.status.code(), Some(0), "{}", stderr(&after));
    assert_eq!(before.stdout, after.stdout);
    assert!(before.stderr.is_empty());
    assert!(after.stderr.is_empty());
    assert_valid_envelope(&stdout(&before), "status", true);

    let ver_before = ord.run(["--json", "version"]);
    let ver_after = ord.run(["version", "--json"]);
    assert_eq!(ver_before.stdout, ver_after.stdout);
    assert_valid_envelope(&stdout(&ver_before), "version", true);

    // Configure a user alias and verify `ord --json <alias>` expands cleanly.
    let set_alias = ord.run(["config", "set", "alias.st", "status"]);
    assert_eq!(set_alias.status.code(), Some(0), "{}", stderr(&set_alias));
    let alias_before = ord.run(["--json", "st"]);
    let alias_after = ord.run(["st", "--json"]);
    assert_eq!(
        alias_before.status.code(),
        Some(0),
        "{}",
        stderr(&alias_before)
    );
    assert_eq!(
        alias_after.status.code(),
        Some(0),
        "{}",
        stderr(&alias_after)
    );
    assert_eq!(alias_before.stdout, before.stdout);
    assert_eq!(alias_after.stdout, before.stdout);
}

#[test]
fn unsupported_commands_emit_structured_json_unsupported_error() {
    let ord = OrdHarness::shared("json-unsupported-verbs");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    std::fs::write(ord.work().join("raw.bin"), b"\x00\x01\x02").unwrap();
    assert_eq!(ord.run(["save", "-m", "add raw"]).status.code(), Some(0));

    let file_show = ord.run(["--json", "file", "show", "raw.bin"]);
    assert_eq!(file_show.status.code(), Some(1));
    assert!(file_show.stdout.is_empty(), "{}", stdout(&file_show));
    let err_text = stderr(&file_show);
    assert_valid_envelope(&err_text, "file show", false);
    assert!(
        err_text.contains("\"kind\":\"json_unsupported\""),
        "{err_text}"
    );

    let agent_pass = ord.run(["--json", "agent", "--", "echo", "hi"]);
    assert_eq!(agent_pass.status.code(), Some(1));
    assert!(agent_pass.stdout.is_empty(), "{}", stdout(&agent_pass));
    let agent_err = stderr(&agent_pass);
    assert_valid_envelope(&agent_err, "agent", false);
    assert!(
        agent_err.contains("\"kind\":\"json_unsupported\""),
        "{agent_err}"
    );
}

#[test]
fn proof_verify_missing_file_in_json_mode_emits_io_error_exit_1() {
    let ord = OrdHarness::shared("json-proof-verify-io");
    let out = ord.run(["proof", "verify", "--json", "does-not-exist.ocp"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "{}", stdout(&out));
    let err_text = stderr(&out);
    assert_valid_envelope(&err_text, "proof verify", false);
    assert!(err_text.contains("\"kind\":\"io\""), "{err_text}");
}

#[test]
fn proof_legacy_env_switch_restores_legacy_schemas() {
    let ord = OrdHarness::shared("json-proof-legacy");
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));
    std::fs::write(ord.work().join("hello.txt"), b"hello\n").unwrap();

    let mut create_cmd = ord.command(["proof", "create", "--json", "-m", "legacy"]);
    create_cmd.env("ORD_LEGACY_PROOF_JSON", "1");
    let create = create_cmd.output().unwrap();
    assert_eq!(create.status.code(), Some(0), "{}", stderr(&create));
    let create_text = stdout(&create);
    assert!(
        create_text.contains("\"schema\":\"pqvcs/proof-create-result/v1\""),
        "{create_text}"
    );
    let marker = "\"proof_path\":\"";
    let start = create_text.find(marker).unwrap() + marker.len();
    let end = create_text[start..].find('"').unwrap() + start;
    let proof_path = &create_text[start..end];

    let mut verify_cmd = ord.command(["proof", "verify", proof_path, "--json"]);
    verify_cmd.env("ORD_LEGACY_PROOF_JSON", "1");
    let verify = verify_cmd.output().unwrap();
    assert_eq!(verify.status.code(), Some(0), "{}", stderr(&verify));
    let verify_text = stdout(&verify);
    assert!(
        verify_text.contains("\"schema\":\"pqvcs/proof-verify-result/v1\""),
        "{verify_text}"
    );
}

#[test]
fn provenance_format_json_matches_global_json() {
    let ord = OrdHarness::shared("json-provenance-alias");
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));
    std::fs::write(ord.work().join("a.txt"), b"a\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "add a"]).status.code(), Some(0));

    let via_format = ord.run(["provenance", "--format", "json", "@"]);
    let via_global = ord.run(["--json", "provenance", "@"]);
    assert_eq!(via_format.status.code(), Some(0), "{}", stderr(&via_format));
    assert_eq!(via_global.status.code(), Some(0), "{}", stderr(&via_global));
    assert!(via_format.stderr.is_empty(), "{}", stderr(&via_format));
    assert!(via_global.stderr.is_empty(), "{}", stderr(&via_global));
    assert_eq!(via_format.stdout, via_global.stdout);
    assert_valid_envelope(&stdout(&via_global), "provenance", true);
}

#[test]
fn core_workflow_commands_emit_unified_ordinality_cli_v1_json() {
    let ord = OrdHarness::shared("json-core-workflows");

    let init = ord.run(["--json", "init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    assert!(init.stderr.is_empty(), "{}", stderr(&init));
    assert_valid_envelope(&stdout(&init), "init", true);

    let who = ord.run(["--json", "who"]);
    assert_eq!(who.status.code(), Some(0), "{}", stderr(&who));
    assert!(who.stderr.is_empty(), "{}", stderr(&who));
    assert_valid_envelope(&stdout(&who), "who", true);

    std::fs::write(ord.work().join("file.txt"), b"one\n").unwrap();
    let save = ord.run(["save", "--json", "-m", "first"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));
    assert!(save.stderr.is_empty(), "{}", stderr(&save));
    let save_text = stdout(&save);
    assert_valid_envelope(&save_text, "save", true);
    assert!(save_text.contains("\"op_id\":\""), "{save_text}");

    let log_revs = ord.run(["log", "--json"]);
    assert_eq!(log_revs.status.code(), Some(0), "{}", stderr(&log_revs));
    assert!(log_revs.stderr.is_empty(), "{}", stderr(&log_revs));
    let log_text = stdout(&log_revs);
    assert_valid_envelope(&log_text, "log", true);
    assert!(log_text.contains("\"mode\":\"revisions\""), "{log_text}");

    let log_ops = ord.run(["log", "--ops", "--json"]);
    assert_eq!(log_ops.status.code(), Some(0), "{}", stderr(&log_ops));
    assert!(log_ops.stderr.is_empty(), "{}", stderr(&log_ops));
    let ops_text = stdout(&log_ops);
    assert_valid_envelope(&ops_text, "log", true);
    assert!(ops_text.contains("\"mode\":\"ops\""), "{ops_text}");

    let who_file = ord.run(["who", "file.txt", "--json"]);
    assert_eq!(who_file.status.code(), Some(0), "{}", stderr(&who_file));
    assert!(who_file.stderr.is_empty(), "{}", stderr(&who_file));
    assert_valid_envelope(&stdout(&who_file), "who", true);

    std::fs::write(ord.work().join("file.txt"), b"two\n").unwrap();
    let restore = ord.run(["restore", "file.txt", "--json"]);
    assert_eq!(restore.status.code(), Some(0), "{}", stderr(&restore));
    assert!(restore.stderr.is_empty(), "{}", stderr(&restore));
    assert_valid_envelope(&stdout(&restore), "restore", true);

    let duplicate = ord.run(["duplicate", "@-", "--json"]);
    assert_eq!(duplicate.status.code(), Some(0), "{}", stderr(&duplicate));
    assert!(duplicate.stderr.is_empty(), "{}", stderr(&duplicate));
    assert_valid_envelope(&stdout(&duplicate), "duplicate", true);

    let undo = ord.run(["undo", "--json"]);
    assert_eq!(undo.status.code(), Some(0), "{}", stderr(&undo));
    assert!(undo.stderr.is_empty(), "{}", stderr(&undo));
    assert_valid_envelope(&stdout(&undo), "undo", true);

    let redo = ord.run(["redo", "--json"]);
    assert_eq!(redo.status.code(), Some(0), "{}", stderr(&redo));
    assert!(redo.stderr.is_empty(), "{}", stderr(&redo));
    assert_valid_envelope(&stdout(&redo), "redo", true);

    let resolve_list = ord.run(["resolve", "--list", "--json"]);
    assert_eq!(
        resolve_list.status.code(),
        Some(0),
        "{}",
        stderr(&resolve_list)
    );
    assert!(resolve_list.stderr.is_empty(), "{}", stderr(&resolve_list));
    let resolve_text = stdout(&resolve_list);
    assert_valid_envelope(&resolve_text, "resolve", true);
    assert!(resolve_text.contains("\"conflicts\":[]"), "{resolve_text}");
}
