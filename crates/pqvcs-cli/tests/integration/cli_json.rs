//! FD-17's stable JSON envelope and exit-code contract examples.

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

#[test]
fn version_identifies_ordinality_in_text_and_json() {
    let ord = OrdHarness::shared("json-version");
    let human = ord.run_in_process(["version"]);
    assert_eq!(human.status.code(), Some(0));
    assert_eq!(stdout(&human), "ord 0.1.0 (Ordinality)\n");

    let json = ord.run_in_process(["version", "--json"]);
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
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let out = ord.run_in_process(["verify", "--json"]);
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
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let out = ord.run_in_process(["git", "mapping", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"git mapping\",\"ok\":true,\"data\":{\"entries\":[]}}\n"
    );
}

#[test]
fn json_runtime_errors_are_enveloped_on_stderr_with_exit_one() {
    let ord = OrdHarness::shared("json-error");
    let out = ord.run_in_process(["verify", "--json"]);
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
    let runtime = ord.run_in_process(["verify", "--json"]);
    assert_eq!(runtime.status.code(), Some(1));
    let usage = ord.run_in_process(["verify", "--json", "--no-such-flag"]);
    assert_eq!(usage.status.code(), Some(2));
}

#[test]
fn json_output_is_byte_stable_when_color_is_forced() {
    let ord = OrdHarness::shared("json-no-color");
    let plain = ord.run_in_process(["version", "--json"]);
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

    let plain_error = ord.run_in_process(["verify", "--json"]);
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
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let clean = ord.run_in_process(["status", "--json"]);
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
    let dirty = ord.run_in_process(["status", "--json"]);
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
    let out = ord.run_in_process(["status", "--json"]);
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
fn excluded_commands_reject_json_at_parse_time() {
    let ord = OrdHarness::shared("json-excluded-verbs");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    std::fs::write(ord.work().join("raw.bin"), b"\x00\x01\x02").unwrap();
    assert_eq!(ord.run(["save", "-m", "add raw"]).status.code(), Some(0));

    for args in [
        &["--json", "file", "show", "raw.bin"][..],
        &["file", "show", "--json", "raw.bin"],
        &["--json", "agent", "--", "echo", "hi"],
        &["agent", "--json", "--", "echo", "hi"],
        &["--json", "completions", "bash"],
        &["completions", "bash", "--json"],
        &["--json", "git", "lfs", "status"],
        &["git", "lfs", "status", "--json"],
        &["--json", "git", "submodule", "status"],
        &["git", "submodule", "status", "--json"],
    ] {
        let out = ord.run(args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected parse-time exit code 2 for {args:?}, stdout={}, stderr={}",
            stdout(&out),
            stderr(&out),
        );
        assert!(out.stdout.is_empty(), "{}", stdout(&out));
        let err_text = stderr(&out);
        assert!(
            err_text.contains("--json"),
            "expected parse error mentioning --json for {args:?}, got: {err_text}"
        );
    }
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

    let signers = ord.work().join(".ord").join("signers");
    let mut verify_cmd = ord.command([
        "proof",
        "verify",
        proof_path,
        "--trust-anchors",
        signers.to_str().unwrap(),
        "--json",
    ]);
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
    assert!(ops_text.contains("\"mode\":\"operations\""), "{ops_text}");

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

#[test]
fn init_save_log_and_provenance_json_contracts() {
    let ord = OrdHarness::shared("json-tier1-core");

    let init = ord.run(["init", "--no-git", "--json"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    assert!(init.stderr.is_empty(), "{}", stderr(&init));
    let init_text = stdout(&init);
    for member in [
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"init\",\"ok\":true,\"data\":{",
        "\"schema\":\"pqvcs/init/v1\"",
        "\"colocated\":false",
        "\"git_colocation\":\"off_no_git\"",
        "\"device_key_id\":\"",
        "\"op_id\":\"",
    ] {
        assert!(
            init_text.contains(member),
            "missing {member} in {init_text}"
        );
    }

    // `save --json` without `-m` refuses to open an interactive editor.
    let save_no_msg = ord.run(["save", "--json"]);
    assert_eq!(save_no_msg.status.code(), Some(1));
    assert!(save_no_msg.stdout.is_empty());
    let save_err = stderr(&save_no_msg);
    assert!(
        save_err.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"save\",\"ok\":false,\"error\":{\"kind\":\"editor_error\","
        ),
        "{save_err}"
    );

    std::fs::write(ord.work().join("hello.txt"), b"hello\nworld\n").unwrap();
    let save = ord.run(["save", "-m", "first change", "--json"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));
    assert!(save.stderr.is_empty(), "{}", stderr(&save));
    let save_text = stdout(&save);
    for member in [
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"save\",\"ok\":true,\"data\":{",
        "\"schema\":\"pqvcs/save/v1\"",
        "\"op_id\":\"",
        "\"revision\":\"",
        "\"working_copy\":\"",
        "\"description\":\"first change\"",
        "\"added\":[\"hello.txt\"]",
    ] {
        assert!(
            save_text.contains(member),
            "missing {member} in {save_text}"
        );
    }

    // `log --json` revision mode, `--stat`, `--name-status`, and `--ops`.
    let log = ord.run(["log", "--json"]);
    assert_eq!(log.status.code(), Some(0), "{}", stderr(&log));
    assert!(log.stderr.is_empty(), "{}", stderr(&log));
    let log_text = stdout(&log);
    for member in [
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"log\",\"ok\":true,\"data\":{",
        "\"schema\":\"pqvcs/log/v1\"",
        "\"mode\":\"revisions\"",
        "\"revisions\":[",
        "\"description\":\"first change\"",
    ] {
        assert!(log_text.contains(member), "missing {member} in {log_text}");
    }

    let log_stat = ord.run(["log", "--stat", "--json"]);
    assert_eq!(log_stat.status.code(), Some(0), "{}", stderr(&log_stat));
    let log_stat_text = stdout(&log_stat);
    for member in [
        "\"files\":[{\"path\":\"hello.txt\",\"status\":\"added\",\"code\":\"A\",\"binary\":false,\"insertions\":2,\"deletions\":0}]",
        "\"stat\":{\"files_changed\":1,\"insertions\":2,\"deletions\":0}",
    ] {
        assert!(
            log_stat_text.contains(member),
            "missing {member} in {log_stat_text}"
        );
    }

    let log_ns = ord.run(["log", "--name-status", "--json"]);
    assert_eq!(log_ns.status.code(), Some(0), "{}", stderr(&log_ns));
    assert!(
        stdout(&log_ns).contains("\"path\":\"hello.txt\",\"status\":\"added\",\"code\":\"A\""),
        "{}",
        stdout(&log_ns)
    );

    let log_ops = ord.run(["log", "--ops", "--json"]);
    assert_eq!(log_ops.status.code(), Some(0), "{}", stderr(&log_ops));
    assert!(log_ops.stderr.is_empty(), "{}", stderr(&log_ops));
    let log_ops_text = stdout(&log_ops);
    for member in [
        "\"schema\":\"pqvcs/log/v1\"",
        "\"mode\":\"operations\"",
        "\"operations\":[",
        "\"op_type\":\"save\"",
    ] {
        assert!(
            log_ops_text.contains(member),
            "missing {member} in {log_ops_text}"
        );
    }

    // Conflicting log presentation flags fail cleanly.
    let log_conflict = ord.run(["log", "--json", "--template", "{description}"]);
    assert_eq!(log_conflict.status.code(), Some(2));
    let log_fmt_err = ord.run(["log", "--json", "--format", "dot"]);
    assert_eq!(log_fmt_err.status.code(), Some(1));
    assert!(stderr(&log_fmt_err).contains("\"command\":\"log\",\"ok\":false"));

    // `provenance --json` matches `--format json` and conflicts with `--format`.
    let prov_json = ord.run(["provenance", "@-", "--json"]);
    assert_eq!(prov_json.status.code(), Some(0), "{}", stderr(&prov_json));
    let prov_fmt = ord.run(["provenance", "@-", "--format", "json"]);
    assert_eq!(prov_fmt.status.code(), Some(0), "{}", stderr(&prov_fmt));
    assert_eq!(stdout(&prov_json), stdout(&prov_fmt));
    assert!(stdout(&prov_json).contains("\"command\":\"provenance\",\"ok\":true"));

    let prov_conflict = ord.run(["provenance", "@-", "--json", "--format", "text"]);
    assert_eq!(prov_conflict.status.code(), Some(2));
}

#[test]
fn resolve_json_modes_and_refusals() {
    let ord = OrdHarness::shared("json-resolve");
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));

    std::fs::write(ord.work().join("conflict.txt"), b"base\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "base"]).status.code(), Some(0));
    assert_eq!(ord.run(["tag", "set", "base"]).status.code(), Some(0));

    // Create left revision on top of base, then tag it.
    std::fs::write(ord.work().join("conflict.txt"), b"left\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "left edit"]).status.code(), Some(0));
    assert_eq!(ord.run(["tag", "set", "left"]).status.code(), Some(0));

    // Rebase working copy back to base, edit conflict.txt to create diverging right revision.
    assert_eq!(
        ord.run(["rebase", "-r", "@", "-d", "base"]).status.code(),
        Some(0)
    );
    std::fs::write(ord.work().join("conflict.txt"), b"right\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "right edit"]).status.code(), Some(0));

    // Dry-run merge + apply merge with `--json`.
    let merge_dry = ord.run(["merge", "@-", "left", "--dry-run", "--json"]);
    assert_eq!(merge_dry.status.code(), Some(0), "{}", stderr(&merge_dry));
    assert!(
        stdout(&merge_dry).contains("\"schema\":\"pqvcs/merge/v1\",\"dry_run\":true"),
        "{}",
        stdout(&merge_dry)
    );
    assert!(
        stdout(&merge_dry).contains("\"paths\":[\"conflict.txt\"]"),
        "{}",
        stdout(&merge_dry)
    );

    let merge = ord.run(["merge", "@-", "left", "-m", "merge left", "--json"]);
    assert_eq!(merge.status.code(), Some(0), "{}", stderr(&merge));
    assert!(merge.stderr.is_empty(), "{}", stderr(&merge));
    let merge_text = stdout(&merge);
    for member in [
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"merge\",\"ok\":true,\"data\":{",
        "\"schema\":\"pqvcs/merge/v1\"",
        "\"dry_run\":false",
        "\"up_to_date\":false",
        "\"paths\":[\"conflict.txt\"]",
    ] {
        assert!(
            merge_text.contains(member),
            "missing {member} in {merge_text}"
        );
    }

    // Bare `resolve --json` refuses interactive mode (exit 1 JSON error).
    let bare = ord.run(["resolve", "--json"]);
    assert_eq!(bare.status.code(), Some(1));
    assert!(bare.stdout.is_empty());
    assert!(stderr(&bare).contains("\"command\":\"resolve\",\"ok\":false"));

    // `resolve --tool ... --json` is a usage error (exit 2).
    let tool_conflict = ord.run(["resolve", "--tool", "vimdiff", "--json"]);
    assert_eq!(tool_conflict.status.code(), Some(2));

    // `--list --json`
    let list = ord.run(["resolve", "--list", "--json"]);
    assert_eq!(list.status.code(), Some(0), "{}", stderr(&list));
    assert!(list.stderr.is_empty(), "{}", stderr(&list));
    let list_text = stdout(&list);
    for member in [
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"resolve\",\"ok\":true,\"data\":{",
        "\"schema\":\"pqvcs/resolve/v1\"",
        "\"mode\":\"list\"",
        "\"path\":\"conflict.txt\"",
        "\"kind\":\"text\"",
        "\"origin\":\"merge\"",
    ] {
        assert!(
            list_text.contains(member),
            "missing {member} in {list_text}"
        );
    }

    // `--show --json`
    let show = ord.run(["resolve", "--show", "conflict.txt", "--json"]);
    assert_eq!(show.status.code(), Some(0), "{}", stderr(&show));
    let show_text = stdout(&show);
    assert!(show_text.contains("\"mode\":\"show\""), "{show_text}");
    assert!(show_text.contains("\"preview\":\""), "{show_text}");

    // `--extract --json`
    let extracted = ord.dir().join("extracted-ours.txt");
    let extract = ord.run([
        "resolve",
        "--extract",
        extracted.to_str().unwrap(),
        "--side",
        "ours",
        "conflict.txt",
        "--json",
    ]);
    assert_eq!(extract.status.code(), Some(0), "{}", stderr(&extract));
    let extract_text = stdout(&extract);
    for member in [
        "\"mode\":\"extract\"",
        "\"path\":\"conflict.txt\"",
        "\"side\":\"ours\"",
        "\"kind\":\"file\"",
    ] {
        assert!(
            extract_text.contains(member),
            "missing {member} in {extract_text}"
        );
    }

    // `--take --json`
    let take = ord.run(["resolve", "--take", "ours", "conflict.txt", "--json"]);
    assert_eq!(take.status.code(), Some(0), "{}", stderr(&take));
    assert!(take.stderr.is_empty(), "{}", stderr(&take));
    let take_text = stdout(&take);
    for member in [
        "\"schema\":\"pqvcs/resolve/v1\"",
        "\"mode\":\"take\"",
        "\"resolved\":[{\"path\":\"conflict.txt\",\"action\":\"took ours\"}]",
    ] {
        assert!(
            take_text.contains(member),
            "missing {member} in {take_text}"
        );
    }

    // Undo the resolution so we can also test `--mark-resolved --json`.
    assert_eq!(ord.run(["undo"]).status.code(), Some(0));
    std::fs::write(ord.work().join("conflict.txt"), b"resolved manually\n").unwrap();
    let mark = ord.run(["resolve", "--mark-resolved", "conflict.txt", "--json"]);
    assert_eq!(mark.status.code(), Some(0), "{}", stderr(&mark));
    let mark_text = stdout(&mark);
    for member in [
        "\"schema\":\"pqvcs/resolve/v1\"",
        "\"mode\":\"mark_resolved\"",
        "\"resolved\":[{\"path\":\"conflict.txt\",\"action\":\"marked resolved\"}]",
    ] {
        assert!(
            mark_text.contains(member),
            "missing {member} in {mark_text}"
        );
    }
}

#[test]
fn tier2_mutation_and_who_json_contracts() {
    let ord = OrdHarness::shared("json-tier2-mutations");
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));

    std::fs::write(ord.work().join("a.txt"), b"v0\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "v0"]).status.code(), Some(0));
    assert_eq!(ord.run(["tag", "set", "v0"]).status.code(), Some(0));
    std::fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "v1"]).status.code(), Some(0));
    std::fs::write(ord.work().join("b.txt"), b"v2\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "v2"]).status.code(), Some(0));

    // `who --json` (key mode + path mode)
    let who_key = ord.run(["who", "--json"]);
    assert_eq!(who_key.status.code(), Some(0), "{}", stderr(&who_key));
    let who_key_text = stdout(&who_key);
    assert!(
        who_key_text.contains("\"schema\":\"pqvcs/who/v1\",\"mode\":\"key\""),
        "{who_key_text}"
    );
    let who_path = ord.run(["who", "a.txt", "--json"]);
    assert_eq!(who_path.status.code(), Some(0), "{}", stderr(&who_path));
    let who_path_text = stdout(&who_path);
    assert!(
        who_path_text.contains("\"schema\":\"pqvcs/who/v1\",\"mode\":\"path\",\"path\":\"a.txt\""),
        "{who_path_text}"
    );

    // `duplicate --dry-run --json` and `duplicate --json`
    let dup_dry = ord.run(["duplicate", "@-", "--dry-run", "--json"]);
    assert_eq!(dup_dry.status.code(), Some(0), "{}", stderr(&dup_dry));
    assert!(
        stdout(&dup_dry).contains("\"schema\":\"pqvcs/duplicate/v1\",\"dry_run\":true"),
        "{}",
        stdout(&dup_dry)
    );
    let dup = ord.run(["duplicate", "@-", "--json"]);
    assert_eq!(dup.status.code(), Some(0), "{}", stderr(&dup));
    assert!(
        stdout(&dup).contains("\"schema\":\"pqvcs/duplicate/v1\",\"dry_run\":false"),
        "{}",
        stdout(&dup)
    );

    // `rebase --dry-run --json` and `rebase --json`
    let reb_dry = ord.run(["rebase", "-r", "@-", "-d", "v0", "--dry-run", "--json"]);
    assert_eq!(reb_dry.status.code(), Some(0), "{}", stderr(&reb_dry));
    assert!(
        stdout(&reb_dry).contains("\"schema\":\"pqvcs/rebase/v1\",\"dry_run\":true"),
        "{}",
        stdout(&reb_dry)
    );
    let reb = ord.run(["rebase", "-r", "@-", "-d", "v0", "--json"]);
    assert_eq!(reb.status.code(), Some(0), "{}", stderr(&reb));
    assert!(
        stdout(&reb).contains("\"schema\":\"pqvcs/rebase/v1\",\"dry_run\":false"),
        "{}",
        stdout(&reb)
    );

    // `restore --dry-run --json` and `restore --json`
    std::fs::write(ord.work().join("a.txt"), b"dirty\n").unwrap();
    let res_dry = ord.run(["restore", "a.txt", "--dry-run", "--json"]);
    assert_eq!(res_dry.status.code(), Some(0), "{}", stderr(&res_dry));
    assert!(
        stdout(&res_dry).contains("\"schema\":\"pqvcs/restore/v1\",\"dry_run\":true"),
        "{}",
        stdout(&res_dry)
    );
    let res = ord.run(["restore", "a.txt", "--json"]);
    assert_eq!(res.status.code(), Some(0), "{}", stderr(&res));
    assert!(
        stdout(&res).contains("\"schema\":\"pqvcs/restore/v1\",\"dry_run\":false"),
        "{}",
        stdout(&res)
    );

    // `undo --dry-run --json`, `undo --json`, and `redo --dry-run --json` / `redo --json`
    let undo_dry = ord.run(["undo", "--dry-run", "--json"]);
    assert_eq!(undo_dry.status.code(), Some(0), "{}", stderr(&undo_dry));
    assert!(
        stdout(&undo_dry).contains("\"schema\":\"pqvcs/undo/v1\",\"mode\":\"op\",\"dry_run\":true"),
        "{}",
        stdout(&undo_dry)
    );
    let undo = ord.run(["undo", "--json"]);
    assert_eq!(undo.status.code(), Some(0), "{}", stderr(&undo));
    assert!(
        stdout(&undo).contains("\"schema\":\"pqvcs/undo/v1\",\"mode\":\"op\",\"dry_run\":false"),
        "{}",
        stdout(&undo)
    );

    let redo_dry = ord.run(["redo", "--dry-run", "--json"]);
    assert_eq!(redo_dry.status.code(), Some(0), "{}", stderr(&redo_dry));
    assert!(
        stdout(&redo_dry).contains("\"schema\":\"pqvcs/redo/v1\",\"dry_run\":true"),
        "{}",
        stdout(&redo_dry)
    );
    let redo = ord.run(["redo", "--json"]);
    assert_eq!(redo.status.code(), Some(0), "{}", stderr(&redo));
    assert!(
        stdout(&redo).contains("\"schema\":\"pqvcs/redo/v1\",\"dry_run\":false"),
        "{}",
        stdout(&redo)
    );

    // `undo --op ... --selective --json` without `--yes` fails with `needs_yes`.
    let ops_out = ord.run(["log", "--ops", "--json"]);
    assert_eq!(ops_out.status.code(), Some(0));
    let ops_text = stdout(&ops_out);
    let op_marker = "\"op_id\":\"";
    let start = ops_text.find(op_marker).unwrap() + op_marker.len();
    let end = start + ops_text[start..].find('"').unwrap();
    let latest_op = &ops_text[start..end];

    let sel_no_yes = ord.run(["undo", "--op", latest_op, "--selective", "--json"]);
    assert_eq!(sel_no_yes.status.code(), Some(1));
    assert!(sel_no_yes.stdout.is_empty());
    assert!(
        stderr(&sel_no_yes).contains("\"kind\":\"confirmation_required\""),
        "{}",
        stderr(&sel_no_yes)
    );
}

#[test]
fn git_bridge_commands_emit_json_envelopes() {
    let ord = OrdHarness::shared("json-git-bridge");
    let bare = ord.dir().join("remote.git");

    let mut git_init_bare = std::process::Command::new("git");
    pqvcs_cli_test_support::git::isolate_git(&mut git_init_bare, &ord);
    assert!(git_init_bare
        .args([
            "init",
            "--quiet",
            "--template=",
            "--bare",
            bare.to_str().unwrap()
        ])
        .status()
        .unwrap()
        .success());
    pqvcs_cli_test_support::git::disable_git_maintenance_at(&bare);

    pqvcs_cli_test_support::git::init_git_on_branch(&ord, "main");

    std::fs::write(ord.work().join("README.md"), b"hello\n").unwrap();
    for args in [
        vec!["add", "README.md"],
        vec!["commit", "-m", "initial"],
        vec!["remote", "add", "origin", bare.to_str().unwrap()],
    ] {
        let mut cmd = std::process::Command::new("git");
        pqvcs_cli_test_support::git::isolate_git(&mut cmd, &ord);
        assert!(cmd
            .current_dir(ord.work())
            .args(args)
            .status()
            .unwrap()
            .success());
    }

    // `ord init --no-git` then `ord git colocate --json`
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));

    let mut colocate_cmd = ord.command(["git", "colocate", "--json"]);
    pqvcs_cli_test_support::git::isolate_git(&mut colocate_cmd, &ord);
    let colocate = colocate_cmd.output().unwrap();
    assert_eq!(colocate.status.code(), Some(0), "{}", stderr(&colocate));
    assert!(colocate.stderr.is_empty(), "{}", stderr(&colocate));
    let colocate_text = stdout(&colocate);
    for member in [
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"git colocate\",\"ok\":true,\"data\":{",
        "\"schema\":\"pqvcs/git-colocate/v1\"",
        "\"already_colocated\":false",
        "\"colocated\":true",
    ] {
        assert!(
            colocate_text.contains(member),
            "missing {member} in {colocate_text}"
        );
    }

    // `ord git sync --json`
    let mut sync_cmd = ord.command(["git", "sync", "--json"]);
    pqvcs_cli_test_support::git::isolate_git(&mut sync_cmd, &ord);
    let sync = sync_cmd.output().unwrap();
    assert_eq!(sync.status.code(), Some(0), "{}", stderr(&sync));
    assert!(sync.stderr.is_empty(), "{}", stderr(&sync));
    assert!(
        stdout(&sync).contains(
            "\"command\":\"git sync\",\"ok\":true,\"data\":{\"schema\":\"pqvcs/git-sync/v1\""
        ),
        "{}",
        stdout(&sync)
    );

    // `ord git push --dry-run --json` and `ord git push --json`
    let mut push_dry_cmd = ord.command(["git", "push", "origin", "main", "--dry-run", "--json"]);
    pqvcs_cli_test_support::git::isolate_git(&mut push_dry_cmd, &ord);
    let push_dry = push_dry_cmd.output().unwrap();
    assert_eq!(push_dry.status.code(), Some(0), "{}", stderr(&push_dry));
    assert!(
        stdout(&push_dry).contains("\"command\":\"git push\",\"ok\":true,\"data\":{\"schema\":\"pqvcs/git-push/v1\",\"dry_run\":true"),
        "{}",
        stdout(&push_dry)
    );

    let mut push_cmd = ord.command(["git", "push", "origin", "main", "--json"]);
    pqvcs_cli_test_support::git::isolate_git(&mut push_cmd, &ord);
    let push = push_cmd.output().unwrap();
    assert_eq!(push.status.code(), Some(0), "{}", stderr(&push));
    assert!(push.stderr.is_empty(), "{}", stderr(&push));
    assert!(
        stdout(&push).contains("\"command\":\"git push\",\"ok\":true,\"data\":{\"schema\":\"pqvcs/git-push/v1\",\"dry_run\":false"),
        "{}",
        stdout(&push)
    );

    // `ord git fetch --json`
    let mut fetch_cmd = ord.command(["git", "fetch", "origin", "--json"]);
    pqvcs_cli_test_support::git::isolate_git(&mut fetch_cmd, &ord);
    let fetch = fetch_cmd.output().unwrap();
    assert_eq!(fetch.status.code(), Some(0), "{}", stderr(&fetch));
    assert!(fetch.stderr.is_empty(), "{}", stderr(&fetch));
    assert!(
        stdout(&fetch).contains(
            "\"command\":\"git fetch\",\"ok\":true,\"data\":{\"schema\":\"pqvcs/git-fetch/v1\""
        ),
        "{}",
        stdout(&fetch)
    );
}

#[test]
fn history_reshaping_and_op_restore_json_envelopes() {
    let ord = OrdHarness::shared("json-reshape-and-op-restore");
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));

    std::fs::write(ord.work().join("a.txt"), "one\n").unwrap();
    std::fs::write(ord.work().join("b.txt"), "two\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "initial"]).status.code(), Some(0));

    // `ord describe --json` without `-m` refuses to spawn an editor.
    let desc_no_msg = ord.run(["describe", "--json"]);
    assert_eq!(desc_no_msg.status.code(), Some(1));
    assert!(desc_no_msg.stdout.is_empty(), "{}", stdout(&desc_no_msg));
    assert_valid_envelope(&stderr(&desc_no_msg), "describe", false);

    // `ord describe --json -m ...` (dry-run and real)
    let desc_dry = ord.run([
        "describe",
        "-r",
        "@-",
        "-m",
        "renamed",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(desc_dry.status.code(), Some(0), "{}", stderr(&desc_dry));
    let desc_dry_text = stdout(&desc_dry);
    assert_valid_envelope(&desc_dry_text, "describe", true);
    assert!(
        desc_dry_text.contains("\"dry_run\":true"),
        "{desc_dry_text}"
    );

    let desc = ord.run(["describe", "-r", "@-", "-m", "renamed", "--json"]);
    assert_eq!(desc.status.code(), Some(0), "{}", stderr(&desc));
    let desc_text = stdout(&desc);
    assert_valid_envelope(&desc_text, "describe", true);
    assert!(desc_text.contains("\"dry_run\":false"), "{desc_text}");
    assert!(desc_text.contains("\"op_id\":\""), "{desc_text}");

    // `ord split --json`
    let split = ord.run(["split", "-r", "@-", "-m", "only a", "--json", "a.txt"]);
    assert_eq!(split.status.code(), Some(0), "{}", stderr(&split));
    let split_text = stdout(&split);
    assert_valid_envelope(&split_text, "split", true);
    assert!(split_text.contains("\"dry_run\":false"), "{split_text}");
    assert!(split_text.contains("\"op_id\":\""), "{split_text}");

    // `ord squash --json`
    let squash = ord.run(["squash", "-r", "@-", "-m", "squashed", "--json"]);
    assert_eq!(squash.status.code(), Some(0), "{}", stderr(&squash));
    let squash_text = stdout(&squash);
    assert_valid_envelope(&squash_text, "squash", true);
    assert!(squash_text.contains("\"dry_run\":false"), "{squash_text}");
    assert!(squash_text.contains("\"op_id\":\""), "{squash_text}");

    // `ord abandon --json`
    std::fs::write(ord.work().join("c.txt"), "three\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "to abandon"]).status.code(), Some(0));
    let abandon = ord.run(["abandon", "@-", "--json"]);
    assert_eq!(abandon.status.code(), Some(0), "{}", stderr(&abandon));
    let abandon_text = stdout(&abandon);
    assert_valid_envelope(&abandon_text, "abandon", true);
    assert!(abandon_text.contains("\"dry_run\":false"), "{abandon_text}");

    // `ord op restore --dry-run --json` and `ord op restore --json`
    let op_marker = "\"op_id\":\"";
    let op_start = squash_text.find(op_marker).unwrap() + op_marker.len();
    let op_end = squash_text[op_start..].find('"').unwrap() + op_start;
    let target_op_id = &squash_text[op_start..op_end];

    let op_restore_dry = ord.run(["op", "restore", target_op_id, "--dry-run", "--json"]);
    assert_eq!(
        op_restore_dry.status.code(),
        Some(0),
        "{}",
        stderr(&op_restore_dry)
    );
    let op_restore_dry_text = stdout(&op_restore_dry);
    assert_valid_envelope(&op_restore_dry_text, "op restore", true);
    assert!(
        op_restore_dry_text.contains("\"dry_run\":true"),
        "{op_restore_dry_text}"
    );

    let op_restore = ord.run(["op", "restore", target_op_id, "--json"]);
    assert_eq!(op_restore.status.code(), Some(0), "{}", stderr(&op_restore));
    let op_restore_text = stdout(&op_restore);
    assert_valid_envelope(&op_restore_text, "op restore", true);
    assert!(
        op_restore_text.contains("\"dry_run\":false"),
        "{op_restore_text}"
    );
    assert!(
        op_restore_text.contains("\"op_id\":\""),
        "{op_restore_text}"
    );
}

#[test]
fn stash_tag_and_key_mutations_json_envelopes() {
    let ord = OrdHarness::shared("json-stash-tag-key");
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));
    std::fs::write(ord.work().join("file.txt"), "base\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "base"]).status.code(), Some(0));

    // `ord stash push --json`, `ord stash pop --dry-run --json`, `ord stash pop --json`, `ord stash drop --json`
    std::fs::write(ord.work().join("file.txt"), "stashed 1\n").unwrap();
    let push1 = ord.run(["stash", "push", "-m", "first stash", "--json"]);
    assert_eq!(push1.status.code(), Some(0), "{}", stderr(&push1));
    let push1_text = stdout(&push1);
    assert_valid_envelope(&push1_text, "stash push", true);
    assert!(push1_text.contains("\"op_id\":\""), "{push1_text}");

    let pop_dry = ord.run(["stash", "pop", "--dry-run", "--json"]);
    assert_eq!(pop_dry.status.code(), Some(0), "{}", stderr(&pop_dry));
    let pop_dry_text = stdout(&pop_dry);
    assert_valid_envelope(&pop_dry_text, "stash pop", true);
    assert!(pop_dry_text.contains("\"dry_run\":true"), "{pop_dry_text}");

    let pop = ord.run(["stash", "pop", "--json"]);
    assert_eq!(pop.status.code(), Some(0), "{}", stderr(&pop));
    let pop_text = stdout(&pop);
    assert_valid_envelope(&pop_text, "stash pop", true);
    assert!(pop_text.contains("\"dry_run\":false"), "{pop_text}");

    let push2 = ord.run(["stash", "push", "-m", "second stash", "--json"]);
    assert_eq!(push2.status.code(), Some(0), "{}", stderr(&push2));
    let drop = ord.run(["stash", "drop", "--json"]);
    assert_eq!(drop.status.code(), Some(0), "{}", stderr(&drop));
    let drop_text = stdout(&drop);
    assert_valid_envelope(&drop_text, "stash drop", true);
    assert!(drop_text.contains("\"dropped_op_id\":\""), "{drop_text}");

    // `ord tag set --json` and `ord tag delete --json`
    let tag_set = ord.run(["tag", "set", "v1.0", "--json"]);
    assert_eq!(tag_set.status.code(), Some(0), "{}", stderr(&tag_set));
    let tag_set_text = stdout(&tag_set);
    assert_valid_envelope(&tag_set_text, "tag set", true);
    assert!(tag_set_text.contains("\"name\":\"v1.0\""), "{tag_set_text}");
    assert!(tag_set_text.contains("\"created\":true"), "{tag_set_text}");

    let tag_del = ord.run(["tag", "delete", "v1.0", "--json"]);
    assert_eq!(tag_del.status.code(), Some(0), "{}", stderr(&tag_del));
    let tag_del_text = stdout(&tag_del);
    assert_valid_envelope(&tag_del_text, "tag delete", true);
    assert!(tag_del_text.contains("\"name\":\"v1.0\""), "{tag_del_text}");

    // `ord key export --json` (inline and `-o`), `key label`, `key trust`, `key untrust`
    let export_inline = ord.run(["key", "export", "--json"]);
    assert_eq!(
        export_inline.status.code(),
        Some(0),
        "{}",
        stderr(&export_inline)
    );
    let export_inline_text = stdout(&export_inline);
    assert_valid_envelope(&export_inline_text, "key export", true);
    assert!(
        export_inline_text.contains("\"public_key_hex\":\""),
        "{export_inline_text}"
    );
    let marker = "\"key_id\":\"";
    let start = export_inline_text.find(marker).unwrap() + marker.len();
    let end = export_inline_text[start..].find('"').unwrap() + start;
    let key_id = export_inline_text[start..end].to_owned();

    let key_file = ord.work().join("exported.pub");
    let export_file = ord.run(["key", "export", "-o", key_file.to_str().unwrap(), "--json"]);
    assert_eq!(
        export_file.status.code(),
        Some(0),
        "{}",
        stderr(&export_file)
    );
    let export_file_text = stdout(&export_file);
    assert_valid_envelope(&export_file_text, "key export", true);
    assert!(key_file.is_file());

    let label = ord.run(["key", "label", &key_id, "alice", "--local", "--json"]);
    assert_eq!(label.status.code(), Some(0), "{}", stderr(&label));
    let label_text = stdout(&label);
    assert_valid_envelope(&label_text, "key label", true);
    assert!(label_text.contains("\"label\":\"alice\""), "{label_text}");

    let trust = ord.run([
        "key",
        "trust",
        key_file.to_str().unwrap(),
        "--local",
        "--json",
    ]);
    assert_eq!(trust.status.code(), Some(0), "{}", stderr(&trust));
    let trust_text = stdout(&trust);
    assert_valid_envelope(&trust_text, "key trust", true);
    assert!(trust_text.contains("\"trusted\":true"), "{trust_text}");

    let untrust = ord.run(["key", "untrust", &key_id, "--local", "--json"]);
    assert_eq!(untrust.status.code(), Some(0), "{}", stderr(&untrust));
    let untrust_text = stdout(&untrust);
    assert_valid_envelope(&untrust_text, "key untrust", true);
    assert!(untrust_text.contains("\"trusted\":false"), "{untrust_text}");
}

#[test]
fn hosted_local_mutations_and_proof_protect_json_envelopes() {
    let ord = OrdHarness::shared("json-hosted-and-proof-protect");
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));

    // Export device key to use as a valid `pqvcs/publickey/v1` publisher key file.
    let key_file = ord.work().join("publisher.pub");
    let exported = ord.run(["key", "export", "-o", key_file.to_str().unwrap(), "--json"]);
    assert_eq!(exported.status.code(), Some(0), "{}", stderr(&exported));

    let trust_pub = ord.run([
        "hosted",
        "trust-publisher",
        key_file.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(trust_pub.status.code(), Some(0), "{}", stderr(&trust_pub));
    let trust_pub_text = stdout(&trust_pub);
    assert_valid_envelope(&trust_pub_text, "hosted trust-publisher", true);
    assert!(
        trust_pub_text.contains("\"installed\":true"),
        "{trust_pub_text}"
    );

    let team = "11".repeat(16);
    let journal = "22".repeat(16);
    let target_log = "33".repeat(16);
    let publisher = "44".repeat(48);
    let roster = "55".repeat(48);
    let preview_file = ord.work().join("preview.bin");

    let preview = ord.run([
        "hosted",
        "preview",
        "--team",
        &team,
        "--authority-journal",
        &journal,
        "--target-log",
        &target_log,
        "--target",
        "main",
        "--trusted-policy-publisher",
        &publisher,
        "--witness-roster-digest",
        &roster,
        "--grant",
        "enrolled-reader",
        "--transfer",
        "policy-distribution",
        "--evidence",
        "policy-releases",
        "--retention-ms",
        "86400000",
        "--cancellation-export-ms",
        "86400000",
        "--out",
        preview_file.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(preview.status.code(), Some(0), "{}", stderr(&preview));
    let preview_text = stdout(&preview);
    let marker = "\"preview_digest\":\"";
    let start = preview_text.find(marker).unwrap() + marker.len();
    let end = preview_text[start..].find('"').unwrap() + start;
    let digest = &preview_text[start..end];

    let enroll = ord.run([
        "hosted",
        "enroll",
        "--from-preview",
        preview_file.to_str().unwrap(),
        "--approve-digest",
        digest,
        "--json",
    ]);
    assert_eq!(enroll.status.code(), Some(0), "{}", stderr(&enroll));
    let enroll_text = stdout(&enroll);
    assert_valid_envelope(&enroll_text, "hosted enroll", true);
    assert!(enroll_text.contains("\"enrolled\":true"), "{enroll_text}");

    let disable = ord.run(["hosted", "disable-sync", "--json"]);
    assert_eq!(disable.status.code(), Some(0), "{}", stderr(&disable));
    let disable_text = stdout(&disable);
    assert_valid_envelope(&disable_text, "hosted disable-sync", true);
    assert!(
        disable_text.contains("\"sync_enabled\":false"),
        "{disable_text}"
    );

    let enable = ord.run(["hosted", "enable-sync", "--json"]);
    assert_eq!(enable.status.code(), Some(0), "{}", stderr(&enable));
    let enable_text = stdout(&enable);
    assert_valid_envelope(&enable_text, "hosted enable-sync", true);
    assert!(
        enable_text.contains("\"sync_enabled\":true"),
        "{enable_text}"
    );

    let unenroll = ord.run(["hosted", "unenroll", "--yes", "--json"]);
    assert_eq!(unenroll.status.code(), Some(0), "{}", stderr(&unenroll));
    let unenroll_text = stdout(&unenroll);
    assert_valid_envelope(&unenroll_text, "hosted unenroll", true);
    assert!(
        unenroll_text.contains("\"enrolled\":false"),
        "{unenroll_text}"
    );

    // `ord proof protect --json` is accepted by the parser and emits a
    // structured JSON envelope (error envelope here since input files are missing).
    let protect = ord.run([
        "proof",
        "protect",
        "missing.ocp",
        "--descriptor",
        "missing.desc",
        "--reconciliation",
        "missing.rec",
        "--evaluation-time",
        "100",
        "--trust-anchors",
        key_file.to_str().unwrap(),
        "-o",
        ord.work().join("protected.ocp").to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(protect.status.code(), Some(1));
    assert!(protect.stdout.is_empty(), "{}", stdout(&protect));
    let protect_err = stderr(&protect);
    assert_valid_envelope(&protect_err, "proof protect", false);
    assert!(protect_err.contains("\"kind\":\"io\""), "{protect_err}");
}
