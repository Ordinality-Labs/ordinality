//! JSON envelope tests for core mutations, recovery, stash, tag, key commands,
//! and `ord agent --result-json <PATH>`.

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

use super::cli_json::assert_valid_envelope;

fn extract_json_str_field<'a>(json: &'a str, field: &str) -> &'a str {
    let needle = format!("\"{field}\":\"");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing field {field} in {json}"))
        + needle.len();
    let end = json[start..]
        .find('"')
        .unwrap_or_else(|| panic!("unterminated field {field} in {json}"))
        + start;
    &json[start..end]
}

fn op_log_count(ord: &OrdHarness) -> usize {
    let out = ord.run(["op", "log", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    stdout(&out).matches("\"op_id\":\"").count()
}

#[test]
fn agent_result_json_writes_summary_file_preserving_child_streams_and_exit_code() {
    let ord = OrdHarness::shared("json-agent-result-file");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let result_path = ord.work().join("agent-result.json");
    let result_arg = result_path.to_str().unwrap().to_owned();
    let ord_bin = pqvcs_cli_test_support::binary();
    let bin_str = ord_bin.to_str().unwrap();

    // Success run using portable `ord version` child.
    let run_ok = ord.run([
        "agent",
        "--name",
        "bot",
        "--scope",
        "src/**",
        "--result-json",
        &result_arg,
        "--",
        bin_str,
        "version",
    ]);
    assert_eq!(run_ok.status.code(), Some(0), "{}", stderr(&run_ok));
    assert_eq!(stdout(&run_ok), "ord 0.1.0 (Ordinality)\n");
    assert!(run_ok.stderr.is_empty(), "{}", stderr(&run_ok));

    let ok_json = std::fs::read_to_string(&result_path).unwrap();
    assert_valid_envelope(&ok_json, "agent", true);
    for member in [
        "\"run_id\":\"",
        "\"workload\":\"local:bot\"",
        "\"status\":\"ended\"",
        "\"started_at\":\"",
        "\"ended_at\":\"",
        "\"start_op\":\"",
        "\"end_op\":\"",
        "\"operations\":",
        "\"exit_code\":0",
        "\"delegation_expired\":false",
        "\"scope\":[\"src/**\"]",
        "\"deny_paths\":[]",
        "\"changed_paths\":[]",
    ] {
        assert!(ok_json.contains(member), "missing {member} in {ok_json}");
    }

    // Non-zero exit code and live stdout/stderr passthrough + changed_paths.
    #[cfg(unix)]
    {
        std::fs::create_dir_all(ord.work().join("src")).unwrap();
        let fail_path = ord.work().join("agent-fail-result.json");
        let fail_arg = fail_path.to_str().unwrap().to_owned();
        let run_fail = ord.run([
            "agent",
            "--name",
            "bot",
            "--scope",
            "src/**",
            "--result-json",
            &fail_arg,
            "--",
            "/bin/sh",
            "-c",
            "printf 'live-stdout\\n'; printf 'live-stderr\\n' >&2; printf 'hello\\n' > src/a.txt; exit 7",
        ]);
        assert_eq!(run_fail.status.code(), Some(7), "{}", stderr(&run_fail));
        assert_eq!(stdout(&run_fail), "live-stdout\n");
        assert_eq!(stderr(&run_fail), "live-stderr\n");

        let fail_json = std::fs::read_to_string(&fail_path).unwrap();
        assert_valid_envelope(&fail_json, "agent", true);
        for member in [
            "\"status\":\"ended\"",
            "\"exit_code\":7",
            "\"delegation_expired\":false",
            "\"changed_paths\":[\"src/a.txt\"]",
        ] {
            assert!(
                fail_json.contains(member),
                "missing {member} in {fail_json}"
            );
        }
    }
}

#[test]
fn core_reshape_commands_emit_json_and_dry_run_and_guard_interactive_prompts() {
    let ord = OrdHarness::shared("json-reshape-commands");
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));

    std::fs::write(ord.work().join("a.txt"), b"a1\n").unwrap();
    std::fs::write(ord.work().join("b.txt"), b"b1\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "initial"]).status.code(), Some(0));

    // Interactive prompt guards under --json.
    let describe_no_msg = ord.run(["--json", "describe"]);
    assert_eq!(describe_no_msg.status.code(), Some(1));
    assert!(describe_no_msg.stdout.is_empty());
    assert_valid_envelope(&stderr(&describe_no_msg), "describe", false);

    let squash_patch = ord.run(["--json", "squash", "-p"]);
    assert_eq!(squash_patch.status.code(), Some(1));
    assert!(squash_patch.stdout.is_empty());
    assert_valid_envelope(&stderr(&squash_patch), "squash", false);

    let split_patch = ord.run(["--json", "split", "-p"]);
    assert_eq!(split_patch.status.code(), Some(1));
    assert!(split_patch.stdout.is_empty());
    assert_valid_envelope(&stderr(&split_patch), "split", false);

    // `describe --dry-run --json` performs no writes and returns dry_run: true.
    let ops_before = op_log_count(&ord);
    let desc_dry = ord.run([
        "--json",
        "describe",
        "--dry-run",
        "-r",
        "@-",
        "-m",
        "renamed",
    ]);
    assert_eq!(desc_dry.status.code(), Some(0), "{}", stderr(&desc_dry));
    assert!(desc_dry.stderr.is_empty(), "{}", stderr(&desc_dry));
    let desc_dry_text = stdout(&desc_dry);
    assert_valid_envelope(&desc_dry_text, "describe", true);
    assert!(
        desc_dry_text.contains("\"dry_run\":true"),
        "{desc_dry_text}"
    );
    assert!(desc_dry_text.contains("\"op_id\":null"), "{desc_dry_text}");
    assert_eq!(op_log_count(&ord), ops_before);

    // `describe --json`
    let desc = ord.run(["--json", "describe", "-r", "@-", "-m", "renamed"]);
    assert_eq!(desc.status.code(), Some(0), "{}", stderr(&desc));
    assert!(desc.stderr.is_empty(), "{}", stderr(&desc));
    let desc_text = stdout(&desc);
    assert_valid_envelope(&desc_text, "describe", true);
    for member in [
        "\"dry_run\":false",
        "\"op_id\":\"",
        "\"working_copy\":\"",
        "\"created_revisions\":[\"",
        "\"conflicts\":[]",
    ] {
        assert!(
            desc_text.contains(member),
            "missing {member} in {desc_text}"
        );
    }

    // `split --dry-run --json` performs no writes.
    let ops_before = op_log_count(&ord);
    let split_dry = ord.run([
        "--json",
        "split",
        "--dry-run",
        "-r",
        "@-",
        "-m",
        "only a",
        "a.txt",
    ]);
    assert_eq!(split_dry.status.code(), Some(0), "{}", stderr(&split_dry));
    assert!(split_dry.stderr.is_empty(), "{}", stderr(&split_dry));
    let split_dry_text = stdout(&split_dry);
    assert_valid_envelope(&split_dry_text, "split", true);
    assert!(
        split_dry_text.contains("\"dry_run\":true"),
        "{split_dry_text}"
    );
    assert_eq!(op_log_count(&ord), ops_before);

    // `split --json`
    let split = ord.run(["--json", "split", "-r", "@-", "-m", "only a", "a.txt"]);
    assert_eq!(split.status.code(), Some(0), "{}", stderr(&split));
    assert!(split.stderr.is_empty(), "{}", stderr(&split));
    let split_text = stdout(&split);
    assert_valid_envelope(&split_text, "split", true);
    assert!(split_text.contains("\"dry_run\":false"), "{split_text}");
    assert!(split_text.contains("\"op_id\":\""), "{split_text}");

    // `squash --dry-run --json` performs no writes.
    let ops_before = op_log_count(&ord);
    let squash_dry = ord.run([
        "--json",
        "squash",
        "--dry-run",
        "-r",
        "@-",
        "-m",
        "combined",
    ]);
    assert_eq!(squash_dry.status.code(), Some(0), "{}", stderr(&squash_dry));
    assert!(squash_dry.stderr.is_empty(), "{}", stderr(&squash_dry));
    let squash_dry_text = stdout(&squash_dry);
    assert_valid_envelope(&squash_dry_text, "squash", true);
    assert!(
        squash_dry_text.contains("\"dry_run\":true"),
        "{squash_dry_text}"
    );
    assert_eq!(op_log_count(&ord), ops_before);

    // `squash --json`
    let squash = ord.run(["--json", "squash", "-r", "@-", "-m", "combined"]);
    assert_eq!(squash.status.code(), Some(0), "{}", stderr(&squash));
    assert!(squash.stderr.is_empty(), "{}", stderr(&squash));
    let squash_text = stdout(&squash);
    assert_valid_envelope(&squash_text, "squash", true);
    assert!(squash_text.contains("\"dry_run\":false"), "{squash_text}");
    assert!(squash_text.contains("\"op_id\":\""), "{squash_text}");

    // `abandon --dry-run --json` performs no writes.
    let ops_before = op_log_count(&ord);
    let abandon_dry = ord.run(["--json", "abandon", "--dry-run", "@-"]);
    assert_eq!(
        abandon_dry.status.code(),
        Some(0),
        "{}",
        stderr(&abandon_dry)
    );
    assert!(abandon_dry.stderr.is_empty(), "{}", stderr(&abandon_dry));
    let abandon_dry_text = stdout(&abandon_dry);
    assert_valid_envelope(&abandon_dry_text, "abandon", true);
    assert!(
        abandon_dry_text.contains("\"dry_run\":true"),
        "{abandon_dry_text}"
    );
    assert_eq!(op_log_count(&ord), ops_before);

    // `abandon --json`
    let abandon = ord.run(["--json", "abandon", "@-"]);
    assert_eq!(abandon.status.code(), Some(0), "{}", stderr(&abandon));
    assert!(abandon.stderr.is_empty(), "{}", stderr(&abandon));
    let abandon_text = stdout(&abandon);
    assert_valid_envelope(&abandon_text, "abandon", true);
    assert!(abandon_text.contains("\"dry_run\":false"), "{abandon_text}");
    assert!(abandon_text.contains("\"op_id\":\""), "{abandon_text}");
}

#[test]
fn op_restore_and_stash_commands_emit_json_and_dry_run() {
    let ord = OrdHarness::shared("json-op-restore-stash");
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));

    std::fs::write(ord.work().join("f.txt"), b"v1\n").unwrap();
    let save1 = ord.run(["save", "--json", "-m", "v1"]);
    assert_eq!(save1.status.code(), Some(0), "{}", stderr(&save1));
    let save1_op = extract_json_str_field(&stdout(&save1), "op_id").to_owned();

    // Create local change and stash push --json.
    std::fs::write(ord.work().join("f.txt"), b"stashed\n").unwrap();
    let push = ord.run(["--json", "stash", "push", "-m", "wip"]);
    assert_eq!(push.status.code(), Some(0), "{}", stderr(&push));
    assert!(push.stderr.is_empty(), "{}", stderr(&push));
    let push_text = stdout(&push);
    assert_valid_envelope(&push_text, "stash push", true);
    for member in [
        "\"op_id\":\"",
        "\"revision\":\"",
        "\"change_id\":\"",
        "\"working_copy\":\"",
        "\"message\":\"wip\"",
    ] {
        assert!(
            push_text.contains(member),
            "missing {member} in {push_text}"
        );
    }

    // `stash pop --dry-run --json` performs no writes.
    let ops_before = op_log_count(&ord);
    let pop_dry = ord.run(["--json", "stash", "pop", "--dry-run"]);
    assert_eq!(pop_dry.status.code(), Some(0), "{}", stderr(&pop_dry));
    assert!(pop_dry.stderr.is_empty(), "{}", stderr(&pop_dry));
    let pop_dry_text = stdout(&pop_dry);
    assert_valid_envelope(&pop_dry_text, "stash pop", true);
    assert!(pop_dry_text.contains("\"dry_run\":true"), "{pop_dry_text}");
    assert!(pop_dry_text.contains("\"op_id\":null"), "{pop_dry_text}");
    assert_eq!(op_log_count(&ord), ops_before);

    // `stash pop --json`
    let pop = ord.run(["--json", "stash", "pop"]);
    assert_eq!(pop.status.code(), Some(0), "{}", stderr(&pop));
    assert!(pop.stderr.is_empty(), "{}", stderr(&pop));
    let pop_text = stdout(&pop);
    assert_valid_envelope(&pop_text, "stash pop", true);
    assert!(pop_text.contains("\"dry_run\":false"), "{pop_text}");
    assert!(pop_text.contains("\"conflicts\":[]"), "{pop_text}");

    // Push again and `stash drop --json`.
    let push2 = ord.run(["--json", "stash", "push", "-m", "to-drop"]);
    assert_eq!(push2.status.code(), Some(0), "{}", stderr(&push2));
    let drop = ord.run(["--json", "stash", "drop"]);
    assert_eq!(drop.status.code(), Some(0), "{}", stderr(&drop));
    assert!(drop.stderr.is_empty(), "{}", stderr(&drop));
    let drop_text = stdout(&drop);
    assert_valid_envelope(&drop_text, "stash drop", true);
    assert!(drop_text.contains("\"name\":\"stash@{0}\""), "{drop_text}");
    assert!(drop_text.contains("\"op_id\":\""), "{drop_text}");

    // `op restore --dry-run --json` performs no writes.
    let ops_before = op_log_count(&ord);
    let restore_dry = ord.run(["--json", "op", "restore", "--dry-run", &save1_op]);
    assert_eq!(
        restore_dry.status.code(),
        Some(0),
        "{}",
        stderr(&restore_dry)
    );
    assert!(restore_dry.stderr.is_empty(), "{}", stderr(&restore_dry));
    let restore_dry_text = stdout(&restore_dry);
    assert_valid_envelope(&restore_dry_text, "op restore", true);
    assert!(
        restore_dry_text.contains("\"dry_run\":true"),
        "{restore_dry_text}"
    );
    assert!(
        restore_dry_text.contains("\"op_id\":null"),
        "{restore_dry_text}"
    );
    assert_eq!(op_log_count(&ord), ops_before);

    // `op restore --json`
    let restore = ord.run(["--json", "op", "restore", &save1_op]);
    assert_eq!(restore.status.code(), Some(0), "{}", stderr(&restore));
    assert!(restore.stderr.is_empty(), "{}", stderr(&restore));
    let restore_text = stdout(&restore);
    assert_valid_envelope(&restore_text, "op restore", true);
    assert!(restore_text.contains("\"dry_run\":false"), "{restore_text}");
    assert!(
        restore_text.contains(&format!("\"restored_op\":\"{save1_op}\"")),
        "{restore_text}"
    );
}

#[test]
fn tag_and_key_commands_emit_json_without_exposing_secrets() {
    let ord = OrdHarness::shared("json-tag-key");
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));
    std::fs::write(ord.work().join("hello.txt"), b"hello\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "first"]).status.code(), Some(0));

    // `tag set --json` (create + overwrite with --force) and `tag delete --json`.
    let tag_create = ord.run(["--json", "tag", "set", "v1"]);
    assert_eq!(tag_create.status.code(), Some(0), "{}", stderr(&tag_create));
    assert!(tag_create.stderr.is_empty(), "{}", stderr(&tag_create));
    let tag_create_text = stdout(&tag_create);
    assert_valid_envelope(&tag_create_text, "tag set", true);
    for member in [
        "\"name\":\"v1\"",
        "\"created\":true",
        "\"previous_revision\":null",
        "\"op_id\":\"",
    ] {
        assert!(
            tag_create_text.contains(member),
            "missing {member} in {tag_create_text}"
        );
    }

    let tag_overwrite = ord.run(["--json", "tag", "set", "v1", "--force"]);
    assert_eq!(
        tag_overwrite.status.code(),
        Some(0),
        "{}",
        stderr(&tag_overwrite)
    );
    assert!(tag_overwrite.stderr.is_empty());
    let tag_overwrite_text = stdout(&tag_overwrite);
    assert_valid_envelope(&tag_overwrite_text, "tag set", true);
    assert!(
        tag_overwrite_text.contains("\"created\":false"),
        "{tag_overwrite_text}"
    );

    let tag_del = ord.run(["--json", "tag", "delete", "v1"]);
    assert_eq!(tag_del.status.code(), Some(0), "{}", stderr(&tag_del));
    assert!(tag_del.stderr.is_empty(), "{}", stderr(&tag_del));
    let tag_del_text = stdout(&tag_del);
    assert_valid_envelope(&tag_del_text, "tag delete", true);
    assert!(tag_del_text.contains("\"name\":\"v1\""), "{tag_del_text}");
    assert!(
        tag_del_text.contains("\"previous_revision\":\""),
        "{tag_del_text}"
    );

    // `key export --json` (stdout) and `key export -o <PATH> --json` (file).
    let export_stdout = ord.run(["--json", "key", "export"]);
    assert_eq!(
        export_stdout.status.code(),
        Some(0),
        "{}",
        stderr(&export_stdout)
    );
    assert!(export_stdout.stderr.is_empty());
    let export_stdout_text = stdout(&export_stdout);
    assert_valid_envelope(&export_stdout_text, "key export", true);
    assert!(
        export_stdout_text.contains("\"output_path\":null"),
        "{export_stdout_text}"
    );
    assert!(
        export_stdout_text.contains("\"public_key\":\"pqvcs/publickey/v1"),
        "{export_stdout_text}"
    );
    assert!(
        !export_stdout_text.contains("secret"),
        "must not expose secret key material: {export_stdout_text}"
    );
    let key_id = extract_json_str_field(&export_stdout_text, "key_id").to_owned();
    assert_eq!(key_id.len(), 96, "expected 96-hex key_id: {key_id}");

    let exported_file = ord.work().join("device.pub");
    let export_file = ord.run([
        "--json",
        "key",
        "export",
        "-o",
        exported_file.to_str().unwrap(),
    ]);
    assert_eq!(
        export_file.status.code(),
        Some(0),
        "{}",
        stderr(&export_file)
    );
    assert!(export_file.stderr.is_empty());
    let export_file_text = stdout(&export_file);
    assert_valid_envelope(&export_file_text, "key export", true);
    assert!(
        export_file_text.contains("\"public_key\":null"),
        "{export_file_text}"
    );
    assert!(
        export_file_text.contains("\"output_path\":\""),
        "{export_file_text}"
    );
    assert!(exported_file.is_file());

    // `key label --json`, `key trust --json`, `key untrust --json`.
    let label = ord.run(["--json", "key", "label", &key_id, "alice", "--local"]);
    assert_eq!(label.status.code(), Some(0), "{}", stderr(&label));
    assert!(label.stderr.is_empty());
    let label_text = stdout(&label);
    assert_valid_envelope(&label_text, "key label", true);
    for member in ["\"label\":\"alice\"", "\"scope\":\"local\""] {
        assert!(
            label_text.contains(member),
            "missing {member} in {label_text}"
        );
    }

    let trust = ord.run([
        "--json",
        "key",
        "trust",
        exported_file.to_str().unwrap(),
        "--label",
        "alice-trusted",
        "--local",
    ]);
    assert_eq!(trust.status.code(), Some(0), "{}", stderr(&trust));
    assert!(trust.stderr.is_empty());
    let trust_text = stdout(&trust);
    assert_valid_envelope(&trust_text, "key trust", true);
    for member in [
        "\"trusted\":true",
        "\"label\":\"alice-trusted\"",
        "\"scope\":\"local\"",
        "\"installed_in_repository\":true",
    ] {
        assert!(
            trust_text.contains(member),
            "missing {member} in {trust_text}"
        );
    }

    let untrust = ord.run(["--json", "key", "untrust", &key_id, "--local"]);
    assert_eq!(untrust.status.code(), Some(0), "{}", stderr(&untrust));
    assert!(untrust.stderr.is_empty());
    let untrust_text = stdout(&untrust);
    assert_valid_envelope(&untrust_text, "key untrust", true);
    for member in ["\"trusted\":false", "\"scope\":\"local\""] {
        assert!(
            untrust_text.contains(member),
            "missing {member} in {untrust_text}"
        );
    }
}
