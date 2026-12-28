//! FD-17's stable JSON envelope and exit-code contract examples.

use std::ffi::OsStr;

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

#[test]
fn version_identifies_ordinality_in_text_and_json() {
    let ord = OrdHarness::shared("json-version");
    let human = ord.run_in_process(["version"]);
    assert_eq!(human.status.code(), Some(0));
    let banner = stdout(&human);
    assert_eq!(
        banner,
        format!("{}\n", pqvcs_cli::commands::version::VERSION_BANNER)
    );
    assert!(banner.starts_with(&format!("ord {} (", env!("CARGO_PKG_VERSION"))));
    assert!(banner.ends_with(", Ordinality)\n"));

    let json = ord.run_in_process(["version", "--json"]);
    assert_eq!(json.status.code(), Some(0));
    let json_out = stdout(&json);
    assert!(
        json_out.starts_with(&format!(
            "{{\"schema\":\"ordinality.cli.v1\",\"command\":\"version\",\"ok\":true,\"data\":{{\"product\":\"Ordinality\",\"binary\":\"ord\",\"version\":\"{}\",\"package\":\"pqvcs-cli\",\"commit\":\"",
            env!("CARGO_PKG_VERSION")
        )),
        "{json_out}"
    );
    assert!(json_out.ends_with("\"}}\n"), "{json_out}");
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
    let color_env = [
        ("CLICOLOR_FORCE", Some(OsStr::new("1"))),
        ("TERM", Some(OsStr::new("xterm-256color"))),
        ("NO_COLOR", None),
    ];
    let plain = ord.run_in_process(["version", "--json"]);
    let forced = ord.run_in_process_with_env(&ord.work(), ["version", "--json"], &color_env);
    assert_eq!(forced.status.code(), Some(0));
    assert_eq!(forced.stdout, plain.stdout);
    assert!(!forced.stdout.contains(&0x1b));
    assert!(forced.stderr.is_empty());

    let plain_error = ord.run_in_process(["verify", "--json"]);
    let forced_error = ord.run_in_process_with_env(&ord.work(), ["verify", "--json"], &color_env);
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

    let human = ord.run_in_process(["status"]);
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
    let init = ord.run_in_process(["--json", "init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    assert!(init.stderr.is_empty(), "{}", stderr(&init));
    assert_valid_envelope(&stdout(&init), "init", true);

    let before = ord.run_in_process(["--json", "status"]);
    let after = ord.run_in_process(["status", "--json"]);
    assert_eq!(before.status.code(), Some(0), "{}", stderr(&before));
    assert_eq!(after.status.code(), Some(0), "{}", stderr(&after));
    assert_eq!(before.stdout, after.stdout);
    assert!(before.stderr.is_empty());
    assert!(after.stderr.is_empty());
    assert_valid_envelope(&stdout(&before), "status", true);

    let ver_before = ord.run_in_process(["--json", "version"]);
    let ver_after = ord.run_in_process(["version", "--json"]);
    assert_eq!(ver_before.stdout, ver_after.stdout);
    assert_valid_envelope(&stdout(&ver_before), "version", true);

    // Configure a user alias and verify `ord --json <alias>` expands cleanly.
    let set_alias = ord.run_in_process(["config", "set", "alias.st", "status"]);
    assert_eq!(set_alias.status.code(), Some(0), "{}", stderr(&set_alias));
    let alias_before = ord.run_in_process(["--json", "st"]);
    let alias_after = ord.run_in_process(["st", "--json"]);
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
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    std::fs::write(ord.work().join("raw.bin"), b"\x00\x01\x02").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "add raw"]).status.code(),
        Some(0)
    );

    let file_show = ord.run_in_process(["--json", "file", "show", "raw.bin"]);
    assert_eq!(file_show.status.code(), Some(1));
    assert!(file_show.stdout.is_empty(), "{}", stdout(&file_show));
    let err_text = stderr(&file_show);
    assert_valid_envelope(&err_text, "file show", false);
    assert!(
        err_text.contains("\"kind\":\"json_unsupported\""),
        "{err_text}"
    );

    let agent_pass = ord.run_in_process(["--json", "agent", "--", "echo", "hi"]);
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
fn proof_verify_missing_file_in_json_mode_exits_74_without_verdict_json() {
    let ord = OrdHarness::shared("json-proof-verify-io");
    let out = ord.run_in_process(["proof", "verify", "--json", "does-not-exist.ocp"]);
    assert_eq!(out.status.code(), Some(74));
    assert!(out.stdout.is_empty(), "{}", stdout(&out));
    let err_text = stderr(&out);
    assert!(
        !err_text.trim().is_empty(),
        "expected stderr I/O diagnostic"
    );
    assert!(
        !err_text.contains("\"schema\":\"pqvcs/proof-refusal/v1\""),
        "unexpected verdict JSON on I/O error: {err_text}"
    );
}

#[test]
fn proof_legacy_env_switch_restores_legacy_schemas() {
    let ord = OrdHarness::shared("json-proof-legacy");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );
    std::fs::write(ord.work().join("hello.txt"), b"hello\n").unwrap();

    let create = ord.run_in_process_with_env(
        &ord.work(),
        ["proof", "create", "--json", "-m", "legacy"],
        &[("ORD_LEGACY_PROOF_JSON", Some(OsStr::new("1")))],
    );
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
    let verify = ord.run_in_process_with_env(
        &ord.work(),
        [
            "proof",
            "verify",
            proof_path,
            "--trust-anchors",
            signers.to_str().unwrap(),
            "--json",
        ],
        &[("ORD_LEGACY_PROOF_JSON", Some(OsStr::new("1")))],
    );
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
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );
    std::fs::write(ord.work().join("a.txt"), b"a\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "add a"]).status.code(),
        Some(0)
    );

    let via_format = ord.run_in_process(["provenance", "--format", "json", "@"]);
    let via_global = ord.run_in_process(["--json", "provenance", "@"]);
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

    let init = ord.run_in_process(["--json", "init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    assert!(init.stderr.is_empty(), "{}", stderr(&init));
    assert_valid_envelope(&stdout(&init), "init", true);

    let who = ord.run_in_process(["--json", "who"]);
    assert_eq!(who.status.code(), Some(0), "{}", stderr(&who));
    assert!(who.stderr.is_empty(), "{}", stderr(&who));
    assert_valid_envelope(&stdout(&who), "who", true);

    std::fs::write(ord.work().join("file.txt"), b"one\n").unwrap();
    let save = ord.run_in_process(["save", "--json", "-m", "first"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));
    assert!(save.stderr.is_empty(), "{}", stderr(&save));
    let save_text = stdout(&save);
    assert_valid_envelope(&save_text, "save", true);
    assert!(save_text.contains("\"op_id\":\""), "{save_text}");

    let log_revs = ord.run_in_process(["log", "--json"]);
    assert_eq!(log_revs.status.code(), Some(0), "{}", stderr(&log_revs));
    assert!(log_revs.stderr.is_empty(), "{}", stderr(&log_revs));
    let log_text = stdout(&log_revs);
    assert_valid_envelope(&log_text, "log", true);
    assert!(log_text.contains("\"mode\":\"revisions\""), "{log_text}");

    let log_ops = ord.run_in_process(["log", "--ops", "--json"]);
    assert_eq!(log_ops.status.code(), Some(0), "{}", stderr(&log_ops));
    assert!(log_ops.stderr.is_empty(), "{}", stderr(&log_ops));
    let ops_text = stdout(&log_ops);
    assert_valid_envelope(&ops_text, "log", true);
    assert!(ops_text.contains("\"mode\":\"operations\""), "{ops_text}");

    let who_file = ord.run_in_process(["who", "file.txt", "--json"]);
    assert_eq!(who_file.status.code(), Some(0), "{}", stderr(&who_file));
    assert!(who_file.stderr.is_empty(), "{}", stderr(&who_file));
    assert_valid_envelope(&stdout(&who_file), "who", true);

    std::fs::write(ord.work().join("file.txt"), b"two\n").unwrap();
    let restore = ord.run_in_process(["restore", "file.txt", "--json"]);
    assert_eq!(restore.status.code(), Some(0), "{}", stderr(&restore));
    assert!(restore.stderr.is_empty(), "{}", stderr(&restore));
    assert_valid_envelope(&stdout(&restore), "restore", true);

    let duplicate = ord.run_in_process(["duplicate", "@-", "--json"]);
    assert_eq!(duplicate.status.code(), Some(0), "{}", stderr(&duplicate));
    assert!(duplicate.stderr.is_empty(), "{}", stderr(&duplicate));
    assert_valid_envelope(&stdout(&duplicate), "duplicate", true);

    let undo = ord.run_in_process(["undo", "--json"]);
    assert_eq!(undo.status.code(), Some(0), "{}", stderr(&undo));
    assert!(undo.stderr.is_empty(), "{}", stderr(&undo));
    assert_valid_envelope(&stdout(&undo), "undo", true);

    let redo = ord.run_in_process(["redo", "--json"]);
    assert_eq!(redo.status.code(), Some(0), "{}", stderr(&redo));
    assert!(redo.stderr.is_empty(), "{}", stderr(&redo));
    assert_valid_envelope(&stdout(&redo), "redo", true);

    let resolve_list = ord.run_in_process(["resolve", "--list", "--json"]);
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

    let init = ord.run_in_process(["init", "--no-git", "--json"]);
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
    let save_no_msg = ord.run_in_process(["save", "--json"]);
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
    let save = ord.run_in_process(["save", "-m", "first change", "--json"]);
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
    let log = ord.run_in_process(["log", "--json"]);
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

    let log_stat = ord.run_in_process(["log", "--stat", "--json"]);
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

    let log_ns = ord.run_in_process(["log", "--name-status", "--json"]);
    assert_eq!(log_ns.status.code(), Some(0), "{}", stderr(&log_ns));
    assert!(
        stdout(&log_ns).contains("\"path\":\"hello.txt\",\"status\":\"added\",\"code\":\"A\""),
        "{}",
        stdout(&log_ns)
    );

    let log_ops = ord.run_in_process(["log", "--ops", "--json"]);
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
    let log_conflict = ord.run_in_process(["log", "--json", "--template", "{description}"]);
    assert_eq!(log_conflict.status.code(), Some(2));
    let log_fmt_err = ord.run_in_process(["log", "--json", "--format", "dot"]);
    assert_eq!(log_fmt_err.status.code(), Some(1));
    assert!(stderr(&log_fmt_err).contains("\"command\":\"log\",\"ok\":false"));

    // `provenance --json` matches `--format json` and conflicts with `--format`.
    let prov_json = ord.run_in_process(["provenance", "@-", "--json"]);
    assert_eq!(prov_json.status.code(), Some(0), "{}", stderr(&prov_json));
    let prov_fmt = ord.run_in_process(["provenance", "@-", "--format", "json"]);
    assert_eq!(prov_fmt.status.code(), Some(0), "{}", stderr(&prov_fmt));
    assert_eq!(stdout(&prov_json), stdout(&prov_fmt));
    assert!(stdout(&prov_json).contains("\"command\":\"provenance\",\"ok\":true"));

    let prov_conflict = ord.run_in_process(["provenance", "@-", "--json", "--format", "text"]);
    assert_eq!(prov_conflict.status.code(), Some(2));
}

#[test]
fn resolve_json_modes_and_refusals() {
    let ord = OrdHarness::shared("json-resolve");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    std::fs::write(ord.work().join("conflict.txt"), b"base\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "base"]).status.code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["tag", "set", "base"]).status.code(),
        Some(0)
    );

    // Create left revision on top of base, then tag it.
    std::fs::write(ord.work().join("conflict.txt"), b"left\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "left edit"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["tag", "set", "left"]).status.code(),
        Some(0)
    );

    // Rebase working copy back to base, edit conflict.txt to create diverging right revision.
    assert_eq!(
        ord.run_in_process(["rebase", "-r", "@", "-d", "base"])
            .status
            .code(),
        Some(0)
    );
    std::fs::write(ord.work().join("conflict.txt"), b"right\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "right edit"])
            .status
            .code(),
        Some(0)
    );

    // Dry-run merge + apply merge with `--json`.
    let merge_dry = ord.run_in_process(["merge", "@-", "left", "--dry-run", "--json"]);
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

    let merge = ord.run_in_process(["merge", "@-", "left", "-m", "merge left", "--json"]);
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
    let bare = ord.run_in_process(["resolve", "--json"]);
    assert_eq!(bare.status.code(), Some(1));
    assert!(bare.stdout.is_empty());
    assert!(stderr(&bare).contains("\"command\":\"resolve\",\"ok\":false"));

    // `resolve --tool ... --json` is a usage error (exit 2).
    let tool_conflict = ord.run_in_process(["resolve", "--tool", "vimdiff", "--json"]);
    assert_eq!(tool_conflict.status.code(), Some(2));

    // `--list --json`
    let list = ord.run_in_process(["resolve", "--list", "--json"]);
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
    let show = ord.run_in_process(["resolve", "--show", "conflict.txt", "--json"]);
    assert_eq!(show.status.code(), Some(0), "{}", stderr(&show));
    let show_text = stdout(&show);
    assert!(show_text.contains("\"mode\":\"show\""), "{show_text}");
    assert!(show_text.contains("\"preview\":\""), "{show_text}");

    // `--extract --json`
    let extracted = ord.dir().join("extracted-ours.txt");
    let extract = ord.run_in_process([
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
    let take = ord.run_in_process(["resolve", "--take", "ours", "conflict.txt", "--json"]);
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
    assert_eq!(ord.run_in_process(["undo"]).status.code(), Some(0));
    std::fs::write(ord.work().join("conflict.txt"), b"resolved manually\n").unwrap();
    let mark = ord.run_in_process(["resolve", "--mark-resolved", "conflict.txt", "--json"]);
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
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    std::fs::write(ord.work().join("a.txt"), b"v0\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "v0"]).status.code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["tag", "set", "v0"]).status.code(),
        Some(0)
    );
    std::fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "v1"]).status.code(),
        Some(0)
    );
    std::fs::write(ord.work().join("b.txt"), b"v2\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "v2"]).status.code(),
        Some(0)
    );

    // `who --json` (key mode + path mode)
    let who_key = ord.run_in_process(["who", "--json"]);
    assert_eq!(who_key.status.code(), Some(0), "{}", stderr(&who_key));
    let who_key_text = stdout(&who_key);
    assert!(
        who_key_text.contains("\"schema\":\"pqvcs/who/v1\",\"mode\":\"key\""),
        "{who_key_text}"
    );
    let who_path = ord.run_in_process(["who", "a.txt", "--json"]);
    assert_eq!(who_path.status.code(), Some(0), "{}", stderr(&who_path));
    let who_path_text = stdout(&who_path);
    assert!(
        who_path_text.contains("\"schema\":\"pqvcs/who/v1\",\"mode\":\"path\",\"path\":\"a.txt\""),
        "{who_path_text}"
    );

    // `duplicate --dry-run --json` and `duplicate --json`
    let dup_dry = ord.run_in_process(["duplicate", "@-", "--dry-run", "--json"]);
    assert_eq!(dup_dry.status.code(), Some(0), "{}", stderr(&dup_dry));
    assert!(
        stdout(&dup_dry).contains("\"schema\":\"pqvcs/duplicate/v1\",\"dry_run\":true"),
        "{}",
        stdout(&dup_dry)
    );
    let dup = ord.run_in_process(["duplicate", "@-", "--json"]);
    assert_eq!(dup.status.code(), Some(0), "{}", stderr(&dup));
    assert!(
        stdout(&dup).contains("\"schema\":\"pqvcs/duplicate/v1\",\"dry_run\":false"),
        "{}",
        stdout(&dup)
    );

    // `rebase --dry-run --json` and `rebase --json`
    let reb_dry = ord.run_in_process(["rebase", "-r", "@-", "-d", "v0", "--dry-run", "--json"]);
    assert_eq!(reb_dry.status.code(), Some(0), "{}", stderr(&reb_dry));
    assert!(
        stdout(&reb_dry).contains("\"schema\":\"pqvcs/rebase/v1\",\"dry_run\":true"),
        "{}",
        stdout(&reb_dry)
    );
    let reb = ord.run_in_process(["rebase", "-r", "@-", "-d", "v0", "--json"]);
    assert_eq!(reb.status.code(), Some(0), "{}", stderr(&reb));
    assert!(
        stdout(&reb).contains("\"schema\":\"pqvcs/rebase/v1\",\"dry_run\":false"),
        "{}",
        stdout(&reb)
    );

    // `restore --dry-run --json` and `restore --json`
    std::fs::write(ord.work().join("a.txt"), b"dirty\n").unwrap();
    let res_dry = ord.run_in_process(["restore", "a.txt", "--dry-run", "--json"]);
    assert_eq!(res_dry.status.code(), Some(0), "{}", stderr(&res_dry));
    assert!(
        stdout(&res_dry).contains("\"schema\":\"pqvcs/restore/v1\",\"dry_run\":true"),
        "{}",
        stdout(&res_dry)
    );
    let res = ord.run_in_process(["restore", "a.txt", "--json"]);
    assert_eq!(res.status.code(), Some(0), "{}", stderr(&res));
    assert!(
        stdout(&res).contains("\"schema\":\"pqvcs/restore/v1\",\"dry_run\":false"),
        "{}",
        stdout(&res)
    );

    // `undo --dry-run --json`, `undo --json`, and `redo --dry-run --json` / `redo --json`
    let undo_dry = ord.run_in_process(["undo", "--dry-run", "--json"]);
    assert_eq!(undo_dry.status.code(), Some(0), "{}", stderr(&undo_dry));
    assert!(
        stdout(&undo_dry).contains("\"schema\":\"pqvcs/undo/v1\",\"mode\":\"op\",\"dry_run\":true"),
        "{}",
        stdout(&undo_dry)
    );
    let undo = ord.run_in_process(["undo", "--json"]);
    assert_eq!(undo.status.code(), Some(0), "{}", stderr(&undo));
    assert!(
        stdout(&undo).contains("\"schema\":\"pqvcs/undo/v1\",\"mode\":\"op\",\"dry_run\":false"),
        "{}",
        stdout(&undo)
    );

    let redo_dry = ord.run_in_process(["redo", "--dry-run", "--json"]);
    assert_eq!(redo_dry.status.code(), Some(0), "{}", stderr(&redo_dry));
    assert!(
        stdout(&redo_dry).contains("\"schema\":\"pqvcs/redo/v1\",\"dry_run\":true"),
        "{}",
        stdout(&redo_dry)
    );
    let redo = ord.run_in_process(["redo", "--json"]);
    assert_eq!(redo.status.code(), Some(0), "{}", stderr(&redo));
    assert!(
        stdout(&redo).contains("\"schema\":\"pqvcs/redo/v1\",\"dry_run\":false"),
        "{}",
        stdout(&redo)
    );

    // `undo --op ... --selective --json` without `--yes` fails with `needs_yes`.
    let ops_out = ord.run_in_process(["log", "--ops", "--json"]);
    assert_eq!(ops_out.status.code(), Some(0));
    let ops_text = stdout(&ops_out);
    let op_marker = "\"op_id\":\"";
    let start = ops_text.find(op_marker).unwrap() + op_marker.len();
    let end = start + ops_text[start..].find('"').unwrap();
    let latest_op = &ops_text[start..end];

    let sel_no_yes = ord.run_in_process(["undo", "--op", latest_op, "--selective", "--json"]);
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
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    let colocate =
        pqvcs_cli_test_support::git::run_ord_in_process(&ord, &["git", "colocate", "--json"]);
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
    let sync = pqvcs_cli_test_support::git::run_ord_in_process(&ord, &["git", "sync", "--json"]);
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
    let push_dry = pqvcs_cli_test_support::git::run_ord_in_process(
        &ord,
        &["git", "push", "origin", "main", "--dry-run", "--json"],
    );
    assert_eq!(push_dry.status.code(), Some(0), "{}", stderr(&push_dry));
    assert!(
        stdout(&push_dry).contains("\"command\":\"git push\",\"ok\":true,\"data\":{\"schema\":\"pqvcs/git-push/v1\",\"dry_run\":true"),
        "{}",
        stdout(&push_dry)
    );

    let push = pqvcs_cli_test_support::git::run_ord_in_process(
        &ord,
        &["git", "push", "origin", "main", "--json"],
    );
    assert_eq!(push.status.code(), Some(0), "{}", stderr(&push));
    assert!(push.stderr.is_empty(), "{}", stderr(&push));
    assert!(
        stdout(&push).contains("\"command\":\"git push\",\"ok\":true,\"data\":{\"schema\":\"pqvcs/git-push/v1\",\"dry_run\":false"),
        "{}",
        stdout(&push)
    );

    // `ord git fetch --json`
    let fetch = pqvcs_cli_test_support::git::run_ord_in_process(
        &ord,
        &["git", "fetch", "origin", "--json"],
    );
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
fn stash_subcommands_emit_json_envelopes() {
    let ord = OrdHarness::shared("json-stash-all");
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));
    std::fs::write(ord.work().join("a.txt"), b"base\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "base"]).status.code(), Some(0));

    let stash_ok = |sub: &str, extra: &str, needle: &str| {
        let line = format!("stash {sub} {extra} --json");
        let out = ord.run(line.split_whitespace());
        assert_eq!(out.status.code(), Some(0), "{line}: {}", stderr(&out));
        assert!(out.stderr.is_empty(), "{line}: {}", stderr(&out));
        let text = stdout(&out);
        assert_valid_envelope(&text, &format!("stash {sub}"), true);
        assert!(text.contains(needle), "missing {needle} in {text}");
    };

    std::fs::write(ord.work().join("a.txt"), b"wip\n").unwrap();
    for (sub, extra, needle) in [
        ("push", "-m wip --dry-run", "\"dry_run\":true"),
        ("push", "-m wip", "\"dry_run\":false"),
        ("apply", "--dry-run", "\"dry_run\":true"),
        ("apply", "", "\"dropped\":false"),
    ] {
        stash_ok(sub, extra, needle);
    }
    assert_eq!(ord.run(["restore", "a.txt"]).status.code(), Some(0));
    for (sub, extra, needle) in [
        ("pop", "--dry-run", "\"would_drop\":true"),
        ("pop", "", "\"dropped\":true"),
        ("clear", "", "\"cleared\":0"),
    ] {
        stash_ok(sub, extra, needle);
    }

    std::fs::write(ord.work().join("a.txt"), b"wip2\n").unwrap();
    stash_ok("push", "", "\"dry_run\":false");
    stash_ok("drop", "--dry-run", "\"dropped\":false");
    stash_ok("drop", "", "\"dropped\":true");

    std::fs::write(ord.work().join("a.txt"), b"wip3\n").unwrap();
    stash_ok("push", "", "\"dry_run\":false");
    stash_ok("clear", "--dry-run", "\"cleared\":1");
    stash_ok("clear", "", "\"cleared\":1");

    for (sub, extra, needle) in [
        ("drop", "", "\"ok\":false"),
        ("push", "--patch", "\"kind\":\"interactive_required\""),
    ] {
        let line = format!("stash {sub} {extra} --json");
        let out = ord.run(line.split_whitespace());
        assert_eq!(out.status.code(), Some(1), "{line}: {}", stderr(&out));
        assert!(out.stdout.is_empty(), "{line}: {}", stdout(&out));
        let err = stderr(&out);
        assert_valid_envelope(&err, &format!("stash {sub}"), false);
        assert!(err.contains(needle), "missing {needle} in {err}");
    }
}
