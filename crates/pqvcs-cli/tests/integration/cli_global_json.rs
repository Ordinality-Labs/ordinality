//! Integration tests for global `--json` flag, universal `ordinality.cli.v1`
//! command envelopes, clap/alias JSON error envelopes, and `--format` conflict
//! checks.

use std::fs;

use crate::common::{stderr, stdout, OrdHarness};

fn assert_json_success(out: &std::process::Output, command: &str) -> String {
    assert_eq!(
        out.status.code(),
        Some(0),
        "expected exit 0 for `{command}`\nstdout: {}\nstderr: {}",
        stdout(out),
        stderr(out)
    );
    assert!(
        out.stderr.is_empty(),
        "expected empty stderr for `{command}`, got: {}",
        stderr(out)
    );
    let text = stdout(out);
    assert_eq!(
        text.lines().count(),
        1,
        "expected single-line minified JSON for `{command}`, got: {text}"
    );
    let prefix = format!(
        "{{\"schema\":\"ordinality.cli.v1\",\"command\":\"{command}\",\"ok\":true,\"data\":"
    );
    assert!(
        text.starts_with(&prefix),
        "expected prefix `{prefix}`, got: {text}"
    );
    assert!(text.ends_with("}\n"), "expected trailing `}}\\n`: {text}");
    text
}

fn assert_json_usage_error(out: &std::process::Output, command: &str) -> String {
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected exit 2 for `{command}`\nstdout: {}\nstderr: {}",
        stdout(out),
        stderr(out)
    );
    assert!(
        out.stdout.is_empty(),
        "expected empty stdout on JSON usage error for `{command}`, got: {}",
        stdout(out)
    );
    let text = stderr(out);
    assert_eq!(
        text.lines().count(),
        1,
        "expected single-line minified JSON error on stderr for `{command}`, got: {text}"
    );
    let prefix = format!(
        "{{\"schema\":\"ordinality.cli.v1\",\"command\":\"{command}\",\"ok\":false,\"error\":{{\"kind\":\"invalid_arguments\",\"message\":"
    );
    assert!(
        text.starts_with(&prefix),
        "expected prefix `{prefix}`, got: {text}"
    );
    assert!(
        text.ends_with("}}\n"),
        "expected trailing `}}}}\\n`: {text}"
    );
    text
}

#[test]
fn global_json_flag_positions_emit_identical_envelopes() {
    let ord = OrdHarness::shared("global-json-positions");

    let before = ord.run(["--json", "version"]);
    let after = ord.run(["version", "--json"]);
    assert_eq!(
        assert_json_success(&before, "version"),
        assert_json_success(&after, "version")
    );

    let init = ord.run(["--json", "init", "--no-git"]);
    let init_text = assert_json_success(&init, "init");
    assert!(
        init_text.contains("\"git_colocation\":\"off (skipped with --no-git)\""),
        "{init_text}"
    );

    let status_before = ord.run(["--json", "status"]);
    let status_after = ord.run(["status", "--json"]);
    assert_eq!(
        assert_json_success(&status_before, "status"),
        assert_json_success(&status_after, "status")
    );

    let cfg_before = ord.run(["--json", "config", "list"]);
    let cfg_between = ord.run(["config", "--json", "list"]);
    let cfg_after = ord.run(["config", "list", "--json"]);
    let t1 = assert_json_success(&cfg_before, "config list");
    let t2 = assert_json_success(&cfg_between, "config list");
    let t3 = assert_json_success(&cfg_after, "config list");
    assert_eq!(t1, t2);
    assert_eq!(t2, t3);
}

#[test]
fn clap_parse_errors_with_json_emit_invalid_arguments_envelope_and_exit_2() {
    let ord = OrdHarness::shared("global-json-clap-errors");

    let bad_flag_before = ord.run(["--json", "status", "--no-such-flag"]);
    assert_json_usage_error(&bad_flag_before, "status");

    let bad_flag_after = ord.run(["status", "--json", "--no-such-flag"]);
    assert_json_usage_error(&bad_flag_after, "status");

    let missing_arg = ord.run(["--json", "config", "get"]);
    assert_json_usage_error(&missing_arg, "config get");

    let bad_subcmd = ord.run(["--json", "definitely-not-a-command"]);
    assert_json_usage_error(&bad_subcmd, "ord");

    // Without --json, parse errors remain plain text with exit code 2.
    let plain_err = ord.run(["status", "--no-such-flag"]);
    assert_eq!(plain_err.status.code(), Some(2));
    assert!(plain_err.stdout.is_empty());
    assert!(!stderr(&plain_err).starts_with('{'));
}

#[test]
fn alias_expansion_errors_with_json_emit_invalid_arguments_envelope_and_exit_2() {
    let ord = OrdHarness::shared("global-json-alias-errors");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Configure a cyclic alias `a -> b -> a`.
    assert_eq!(
        ord.run(["config", "set", "alias.a", "b"]).status.code(),
        Some(0)
    );
    assert_eq!(
        ord.run(["config", "set", "alias.b", "a"]).status.code(),
        Some(0)
    );

    let json_cycle = ord.run(["--json", "a"]);
    assert_eq!(json_cycle.status.code(), Some(2));
    assert!(json_cycle.stdout.is_empty());
    let err_text = stderr(&json_cycle);
    assert_eq!(err_text.lines().count(), 1, "{err_text}");
    assert!(
        err_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"ord\",\"ok\":false,\"error\":{\"kind\":\"invalid_config\",\"message\":"
        ),
        "{err_text}"
    );
    assert!(err_text.contains("cycle"), "{err_text}");

    let json_cycle_after = ord.run(["a", "--json"]);
    assert_eq!(json_cycle_after.status.code(), Some(2));
    assert!(json_cycle_after.stdout.is_empty());
    assert_eq!(stderr(&json_cycle_after), err_text);

    // Without --json, alias errors stay plain text on stderr with exit code 1.
    let plain_cycle = ord.run(["a"]);
    assert_eq!(plain_cycle.status.code(), Some(1));
    assert!(plain_cycle.stdout.is_empty());
    assert!(!stderr(&plain_cycle).starts_with('{'));
}

#[test]
fn help_and_version_display_remain_unchanged() {
    let ord = OrdHarness::shared("global-json-help-version");

    let help = ord.run(["--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(stdout(&help).contains("--json"));

    let help_with_json = ord.run(["--json", "--help"]);
    assert_eq!(help_with_json.status.code(), Some(0));
    assert_eq!(help_with_json.stdout, help.stdout);

    let version = ord.run(["--version"]);
    assert_eq!(version.status.code(), Some(0));
    assert!(stdout(&version).starts_with("ord "));

    let version_with_json = ord.run(["--json", "--version"]);
    assert_eq!(version_with_json.status.code(), Some(0));
    assert_eq!(version_with_json.stdout, version.stdout);
}

#[test]
fn conflicting_format_with_json_is_rejected_and_provenance_format_json_stays_compatible() {
    let ord = OrdHarness::shared("global-json-format-conflict");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let log_dot = ord.run(["log", "--json", "--format", "dot"]);
    assert_json_usage_error(&log_dot, "log");

    let prov_md = ord.run(["provenance", "--json", "--format", "markdown", "@"]);
    assert_json_usage_error(&prov_md, "provenance");

    let prov_compat = ord.run(["provenance", "--format", "json", "@"]);
    let compat_text = assert_json_success(&prov_compat, "provenance");

    let prov_both = ord.run(["provenance", "--json", "--format", "json", "@"]);
    let both_text = assert_json_success(&prov_both, "provenance");
    assert_eq!(compat_text, both_text);
}

#[test]
fn newly_json_enabled_core_commands_emit_valid_envelopes() {
    let ord = OrdHarness::shared("global-json-core-commands");

    let init = ord.run(["init", "--no-git", "--json"]);
    assert_json_success(&init, "init");

    fs::write(ord.work().join("hello.txt"), "hello world\n").unwrap();
    fs::write(ord.work().join("bin.dat"), [0_u8, 1, 2, 255]).unwrap();

    let save = ord.run(["save", "-m", "initial commit", "--json"]);
    let save_text = assert_json_success(&save, "save");
    assert!(
        save_text.contains("\"description\":\"initial commit\""),
        "{save_text}"
    );
    assert!(
        save_text.contains("\"added\":[\"bin.dat\",\"hello.txt\"]"),
        "{save_text}"
    );

    let log = ord.run(["log", "--json"]);
    let log_text = assert_json_success(&log, "log");
    assert!(log_text.contains("\"mode\":\"revisions\""), "{log_text}");
    assert!(log_text.contains("initial commit"), "{log_text}");

    let log_ops = ord.run(["log", "--ops", "--json"]);
    let log_ops_text = assert_json_success(&log_ops, "log");
    assert!(log_ops_text.contains("\"mode\":\"ops\""), "{log_ops_text}");

    let who_key = ord.run(["who", "--json"]);
    let who_key_text = assert_json_success(&who_key, "who");
    assert!(who_key_text.contains("\"mode\":\"key\""), "{who_key_text}");

    let who_path = ord.run(["who", "hello.txt", "--json"]);
    let who_path_text = assert_json_success(&who_path, "who");
    assert!(
        who_path_text.contains("\"mode\":\"path\""),
        "{who_path_text}"
    );

    let show_utf8 = ord.run(["file", "show", "hello.txt", "--json"]);
    let show_utf8_text = assert_json_success(&show_utf8, "file show");
    assert!(
        show_utf8_text.contains("\"encoding\":\"utf-8\""),
        "{show_utf8_text}"
    );
    assert!(
        show_utf8_text.contains("hello world\\n"),
        "{show_utf8_text}"
    );

    let show_bin = ord.run(["file", "show", "bin.dat", "--json"]);
    let show_bin_text = assert_json_success(&show_bin, "file show");
    assert!(
        show_bin_text.contains("\"encoding\":\"hex\""),
        "{show_bin_text}"
    );
    assert!(
        show_bin_text.contains("\"content\":\"000102ff\""),
        "{show_bin_text}"
    );

    let tag_set = ord.run(["tag", "set", "v1", "--json"]);
    let tag_set_text = assert_json_success(&tag_set, "tag set");
    assert!(tag_set_text.contains("\"name\":\"v1\""), "{tag_set_text}");

    let tag_del = ord.run(["tag", "delete", "v1", "--json"]);
    let tag_del_text = assert_json_success(&tag_del, "tag delete");
    assert!(tag_del_text.contains("\"name\":\"v1\""), "{tag_del_text}");

    let key_export = ord.run(["key", "export", "--json"]);
    let key_export_text = assert_json_success(&key_export, "key export");
    assert!(
        key_export_text.contains("\"key_id\":\""),
        "{key_export_text}"
    );

    fs::write(ord.work().join("hello.txt"), "modified\n").unwrap();
    let restore_dry = ord.run(["restore", "--dry-run", "hello.txt", "--json"]);
    let restore_dry_text = assert_json_success(&restore_dry, "restore");
    assert!(
        restore_dry_text.contains("\"dry_run\":true"),
        "{restore_dry_text}"
    );

    let restore = ord.run(["restore", "hello.txt", "--json"]);
    let restore_text = assert_json_success(&restore, "restore");
    assert!(restore_text.contains("\"dry_run\":false"), "{restore_text}");

    let undo_dry = ord.run(["undo", "--dry-run", "--json"]);
    let undo_dry_text = assert_json_success(&undo_dry, "undo");
    assert!(
        undo_dry_text.contains("\"dry_run\":true"),
        "{undo_dry_text}"
    );

    let undo = ord.run(["undo", "--json"]);
    let undo_text = assert_json_success(&undo, "undo");
    assert!(undo_text.contains("\"dry_run\":false"), "{undo_text}");

    let redo_dry = ord.run(["redo", "--dry-run", "--json"]);
    let redo_dry_text = assert_json_success(&redo_dry, "redo");
    assert!(
        redo_dry_text.contains("\"dry_run\":true"),
        "{redo_dry_text}"
    );

    let redo = ord.run(["redo", "--json"]);
    let redo_text = assert_json_success(&redo, "redo");
    assert!(redo_text.contains("\"dry_run\":false"), "{redo_text}");

    let merge_dry = ord.run(["merge", "@-", "--dry-run", "--json"]);
    let merge_dry_text = assert_json_success(&merge_dry, "merge");
    assert!(
        merge_dry_text.contains("\"dry_run\":true"),
        "{merge_dry_text}"
    );
    assert!(
        merge_dry_text.contains("\"up_to_date\":true"),
        "{merge_dry_text}"
    );

    let dup_dry = ord.run(["duplicate", "@-", "--dry-run", "--json"]);
    let dup_dry_text = assert_json_success(&dup_dry, "duplicate");
    assert!(dup_dry_text.contains("\"dry_run\":true"), "{dup_dry_text}");

    let dup = ord.run(["duplicate", "@-", "--json"]);
    let dup_text = assert_json_success(&dup, "duplicate");
    assert!(dup_text.contains("\"dry_run\":false"), "{dup_text}");

    let resolve_list = ord.run(["resolve", "--list", "--json"]);
    let resolve_list_text = assert_json_success(&resolve_list, "resolve");
    assert!(
        resolve_list_text.contains("\"mode\":\"list\""),
        "{resolve_list_text}"
    );
    assert!(
        resolve_list_text.contains("\"conflicts\":[]"),
        "{resolve_list_text}"
    );

    let disable_sync = ord.run(["hosted", "disable-sync", "--json"]);
    assert_eq!(disable_sync.status.code(), Some(1));
    assert!(disable_sync.stdout.is_empty());
    let disable_err = stderr(&disable_sync);
    assert!(
        disable_err.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"hosted disable-sync\",\"ok\":false,\"error\":{\"kind\":\"hosted_enrollment_failed\","
        ),
        "{disable_err}"
    );
}

#[cfg(unix)]
#[test]
fn agent_run_with_json_prevents_child_stdout_from_corrupting_envelope() {
    let ord = OrdHarness::shared("global-json-agent-run");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let out = ord.run([
        "agent",
        "--json",
        "--name",
        "noisy-bot",
        "--",
        "sh",
        "-c",
        "echo 'NOISY CHILD STDOUT LINE 1'; echo 'NOISY CHILD STDOUT LINE 2'",
    ]);
    let text = assert_json_success(&out, "agent");
    assert!(text.contains("\"exit_code\":0"), "{text}");
    assert!(!text.contains("NOISY CHILD STDOUT"), "{text}");
}
