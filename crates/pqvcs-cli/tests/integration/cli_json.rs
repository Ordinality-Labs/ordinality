//! FD-17's stable JSON envelope and M4 typed exit-code contract tests.

use std::fs;
use std::process::Stdio;

use pqvcs_cli::repo::{LockMode, Repo};

use crate::common::git::{git, isolate_git};
use crate::common::{binary, Sor};

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn assert_single_line_json_ok(out: &std::process::Output, command: &str) -> String {
    assert_eq!(
        out.status.code(),
        Some(0),
        "expected exit 0 for {command}, stderr: {}",
        stderr(out)
    );
    let text = stdout(out);
    assert!(text.ends_with('\n'), "missing trailing newline: {text}");
    assert_eq!(
        text.matches('\n').count(),
        1,
        "expected exactly one line on stdout: {text}"
    );
    let prefix = format!(
        "{{\"schema\":\"ordinality.cli.v1\",\"command\":\"{command}\",\"ok\":true,\"data\":{{"
    );
    assert!(text.starts_with(&prefix), "unexpected prefix: {text}");
    assert!(text.ends_with("}}\n"), "unexpected suffix: {text}");
    text
}

fn assert_json_error(out: &std::process::Output, command: &str, kind: &str, exit_code: i32) {
    assert_eq!(
        out.status.code(),
        Some(exit_code),
        "expected exit {exit_code} for {command}/{kind}, stdout: {}, stderr: {}",
        stdout(out),
        stderr(out)
    );
    assert!(
        out.stdout.is_empty(),
        "expected empty stdout on error, got: {}",
        stdout(out)
    );
    let err = stderr(out);
    let line = err.lines().last().unwrap_or("");
    let prefix = format!(
        "{{\"schema\":\"ordinality.cli.v1\",\"command\":\"{command}\",\"ok\":false,\"error\":{{\"kind\":\"{kind}\",\"message\":"
    );
    assert!(
        line.starts_with(&prefix),
        "unexpected error envelope: {err}"
    );
    let suffix = format!(",\"exit_code\":{exit_code}}}}}");
    assert!(
        line.ends_with(&suffix),
        "missing exit_code in error envelope: {err}"
    );
}

#[test]
fn version_identifies_ordinality_in_text_and_json() {
    let sor = Sor::new("json-version");
    let human = sor.run(["version"]);
    assert_eq!(human.status.code(), Some(0));
    assert_eq!(stdout(&human), "ord 0.1.0 (Ordinality)\n");

    let json = sor.run(["version", "--json"]);
    assert_eq!(json.status.code(), Some(0));
    assert_eq!(
        stdout(&json),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"version\",\"ok\":true,\"data\":{\"product\":\"Ordinality\",\"binary\":\"ord\",\"version\":\"0.1.0\",\"package\":\"pqvcs-cli\"}}\n"
    );
    assert!(json.stderr.is_empty());
}

#[test]
fn verify_json_has_the_stable_counts_schema() {
    let sor = Sor::new("json-verify");
    let init = sor.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let out = sor.run(["verify", "--json"]);
    let text = assert_single_line_json_ok(&out, "verify");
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
}

#[test]
fn git_mapping_json_is_an_empty_entries_list_before_any_bridge_sync() {
    let sor = Sor::new("json-mapping");
    let init = sor.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let out = sor.run(["git", "mapping", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"git mapping\",\"ok\":true,\"data\":{\"entries\":[]}}\n"
    );
}

#[test]
fn json_runtime_errors_are_enveloped_on_stderr_with_exit_one() {
    let sor = Sor::new("json-error");
    let out = sor.run(["verify", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stdout, b"");
    assert_eq!(
        stderr(&out),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"verify\",\"ok\":false,\"error\":{\"kind\":\"no_repository\",\"message\":\"not in a ord repository (no .sor directory here or above)\",\"exit_code\":1}}\n"
    );
}

#[test]
fn json_and_usage_failures_keep_their_distinct_exit_codes() {
    let sor = Sor::new("json-exit-codes");
    let runtime = sor.run(["verify", "--json"]);
    assert_eq!(runtime.status.code(), Some(1));
    let usage = sor.run(["verify", "--json", "--no-such-flag"]);
    assert_eq!(usage.status.code(), Some(2));
}

#[test]
fn json_output_is_byte_stable_when_color_is_forced() {
    let sor = Sor::new("json-no-color");
    let plain = sor.run(["version", "--json"]);
    let mut forced_command = sor.command(["version", "--json"]);
    forced_command
        .env("CLICOLOR_FORCE", "1")
        .env("TERM", "xterm-256color")
        .env_remove("NO_COLOR");
    let forced = forced_command.output().unwrap();
    assert_eq!(forced.status.code(), Some(0));
    assert_eq!(forced.stdout, plain.stdout);
    assert!(!forced.stdout.contains(&0x1b));
    assert!(forced.stderr.is_empty());

    let plain_error = sor.run(["verify", "--json"]);
    let mut forced_error_command = sor.command(["verify", "--json"]);
    forced_error_command
        .env("CLICOLOR_FORCE", "1")
        .env("TERM", "xterm-256color")
        .env_remove("NO_COLOR");
    let forced_error = forced_error_command.output().unwrap();
    assert_eq!(forced_error.status.code(), Some(1));
    assert_eq!(forced_error.stdout, plain_error.stdout);
    assert_eq!(forced_error.stderr, plain_error.stderr);
    assert!(!forced_error.stderr.contains(&0x1b));

    let init = sor.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    let plain_status = sor.run(["status", "--json"]);
    let mut forced_status_cmd = sor.command(["status", "--json"]);
    forced_status_cmd
        .env("CLICOLOR_FORCE", "1")
        .env("TERM", "xterm-256color")
        .env_remove("NO_COLOR");
    let forced_status = forced_status_cmd.output().unwrap();
    assert_eq!(forced_status.status.code(), Some(0));
    assert_eq!(forced_status.stdout, plain_status.stdout);
    assert!(!forced_status.stdout.contains(&0x1b));
}

#[test]
fn all_scriptable_commands_advertise_json_and_agent_does_not() {
    let sor = Sor::new("json-help-surface");
    for args in [
        vec!["init", "--help"],
        vec!["status", "--help"],
        vec!["save", "--help"],
        vec!["restore", "--help"],
        vec!["undo", "--help"],
        vec!["log", "--help"],
        vec!["who", "--help"],
        vec!["verify", "--help"],
        vec!["version", "--help"],
        vec!["git", "colocate", "--help"],
        vec!["git", "sync", "--help"],
        vec!["git", "mapping", "--help"],
    ] {
        let help = sor.run(&args);
        assert_eq!(help.status.code(), Some(0), "help failed for {args:?}");
        assert!(
            String::from_utf8_lossy(&help.stdout).contains("--json"),
            "help for {args:?} does not advertise --json: {}",
            String::from_utf8_lossy(&help.stdout)
        );
    }

    let agent_help = sor.run(["agent", "--help"]);
    assert_eq!(agent_help.status.code(), Some(0));
    assert!(
        !String::from_utf8_lossy(&agent_help.stdout).contains("--json"),
        "agent --help unexpectedly advertises --json: {}",
        String::from_utf8_lossy(&agent_help.stdout)
    );

    let agent_json = sor.run(["agent", "--json", "--", "true"]);
    assert_eq!(agent_json.status.code(), Some(2));
    assert!(agent_json.stdout.is_empty());
    assert!(String::from_utf8_lossy(&agent_json.stderr).contains("--json"));
}

#[test]
fn local_workflow_commands_emit_stable_json_envelopes() {
    let sor = Sor::new("json-local-workflow");

    let init = sor.run(["init", "--no-git", "--json"]);
    let init_text = assert_single_line_json_ok(&init, "init");
    for member in [
        "\"hash\":\"sha384\"",
        "\"profile\":\"default\"",
        "\"revision\":\"",
        "\"operation_id\":\"",
        "\"change_id\":\"",
        "\"git_colocated\":false",
        "\"warnings\":[]",
    ] {
        assert!(
            init_text.contains(member),
            "init missing {member}: {init_text}"
        );
    }

    fs::write(sor.work().join("hello.txt"), b"hello\n").unwrap();

    let status = sor.run(["status", "--json"]);
    let status_text = assert_single_line_json_ok(&status, "status");
    for member in [
        "\"working_copy\":{\"change_id\":\"",
        "\"changes\":[{\"path\":\"hello.txt\",\"status\":\"added\"}]",
        "\"conflicts\":[]",
        "\"unmaterialized\":[]",
        "\"pending\":[]",
        "\"too_large\":[]",
        "\"rescues\":[]",
    ] {
        assert!(
            status_text.contains(member),
            "status missing {member}: {status_text}"
        );
    }

    let save = sor.run(["save", "-m", "first save", "--json"]);
    let save_text = assert_single_line_json_ok(&save, "save");
    for member in [
        "\"operation_id\":\"",
        "\"saved_revision\":\"",
        "\"working_copy_revision\":\"",
        "\"description\":\"first save\"",
        "\"warnings\":[]",
    ] {
        assert!(
            save_text.contains(member),
            "save missing {member}: {save_text}"
        );
    }

    let log_revs = sor.run(["log", "-n", "10", "--json"]);
    let log_revs_text = assert_single_line_json_ok(&log_revs, "log");
    for member in [
        "\"mode\":\"revisions\"",
        "\"revisions\":[",
        "\"is_working_copy\":true",
        "\"description\":\"first save\"",
    ] {
        assert!(
            log_revs_text.contains(member),
            "log revisions missing {member}: {log_revs_text}"
        );
    }

    let log_ops = sor.run(["log", "--ops", "--json"]);
    let log_ops_text = assert_single_line_json_ok(&log_ops, "log");
    for member in [
        "\"mode\":\"operations\"",
        "\"operations\":[",
        "\"type\":\"save\"",
        "\"undone\":false",
    ] {
        assert!(
            log_ops_text.contains(member),
            "log ops missing {member}: {log_ops_text}"
        );
    }

    let who_key = sor.run(["who", "--json"]);
    let who_key_text = assert_single_line_json_ok(&who_key, "who");
    for member in [
        "\"mode\":\"identity\"",
        "\"key_id\":\"",
        "\"profile\":\"default\"",
        "\"run_id\":null",
    ] {
        assert!(
            who_key_text.contains(member),
            "who key missing {member}: {who_key_text}"
        );
    }

    let who_path = sor.run(["who", "hello.txt", "--json"]);
    let who_path_text = assert_single_line_json_ok(&who_path, "who");
    for member in [
        "\"mode\":\"path\"",
        "\"path\":\"hello.txt\"",
        "\"entries\":[{\"change\":\"added\"",
        "\"signer\":{\"kind\":\"device\"",
    ] {
        assert!(
            who_path_text.contains(member),
            "who path missing {member}: {who_path_text}"
        );
    }

    fs::write(sor.work().join("hello.txt"), b"changed\n").unwrap();
    let restore = sor.run(["restore", "--json"]);
    let restore_text = assert_single_line_json_ok(&restore, "restore");
    for member in [
        "\"operation_id\":\"",
        "\"source_revision\":\"",
        "\"revision\":\"",
        "\"all_paths\":true",
    ] {
        assert!(
            restore_text.contains(member),
            "restore missing {member}: {restore_text}"
        );
    }
    assert_eq!(fs::read(sor.work().join("hello.txt")).unwrap(), b"hello\n");

    let undo = sor.run(["undo", "--json"]);
    let undo_text = assert_single_line_json_ok(&undo, "undo");
    for member in [
        "\"mode\":\"operation\"",
        "\"operation_id\":\"",
        "\"undone_operation_id\":\"",
        "\"revision\":\"",
    ] {
        assert!(
            undo_text.contains(member),
            "undo missing {member}: {undo_text}"
        );
    }
}

#[test]
fn undo_run_json_never_prompts_and_succeeds_with_yes() {
    let sor = Sor::new("json-undo-run");
    let init = sor.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(sor.work().join("agent.txt"), b"v1\n").unwrap();
    let save1 = sor.run(["save", "-m", "v1", "--json"]);
    let save1_text = assert_single_line_json_ok(&save1, "save");
    let rev_marker = "\"saved_revision\":\"";
    let rev_start = save1_text.find(rev_marker).unwrap() + rev_marker.len();
    let rev_end = save1_text[rev_start..].find('"').unwrap() + rev_start;
    let v1_rev = &save1_text[rev_start..rev_end];

    fs::write(sor.work().join("agent.txt"), b"v2\n").unwrap();
    let save2 = sor.run(["save", "-m", "v2"]);
    assert_eq!(save2.status.code(), Some(0), "{}", stderr(&save2));

    // Running `ord restore --from <v1>` inside `ord agent` modifies `agent.txt`
    // during the agent run in a cross-platform way without requiring a shell.
    let bin = binary();
    let agent = sor.run([
        "agent",
        "--",
        bin.to_str().unwrap(),
        "restore",
        "--from",
        v1_rev,
    ]);
    assert_eq!(agent.status.code(), Some(0), "{}", stderr(&agent));

    let ops = sor.run(["log", "--ops", "--json"]);
    let ops_text = assert_single_line_json_ok(&ops, "log");
    let marker = "\"run_id\":\"";
    let start = ops_text
        .find(marker)
        .expect("expected agent run_id in log --ops --json")
        + marker.len();
    let end = ops_text[start..].find('"').unwrap() + start;
    let run_hex = &ops_text[start..end];
    let prefix = &run_hex[..12];

    let mut no_yes_cmd = sor.command(["undo", "--run", prefix, "--json"]);
    no_yes_cmd.stdin(Stdio::null());
    let no_yes = no_yes_cmd.output().unwrap();
    assert_json_error(&no_yes, "undo", "confirmation_required", 2);

    let with_yes = sor.run(["undo", "--run", prefix, "--yes", "--json"]);
    let with_yes_text = assert_single_line_json_ok(&with_yes, "undo");
    for member in [
        "\"mode\":\"run\"",
        &format!("\"run_id\":\"{run_hex}\""),
        "\"operation_id\":\"",
        "\"actions\":[",
    ] {
        assert!(
            with_yes_text.contains(member),
            "undo --run missing {member}: {with_yes_text}"
        );
    }
}

#[test]
fn git_colocate_and_sync_emit_stable_json_envelopes() {
    let sor = Sor::new("json-git-bridge");
    let git_init = git(&sor, ["init"]);
    assert_eq!(git_init.status.code(), Some(0), "{}", stderr(&git_init));
    fs::write(sor.work().join("README.md"), b"hello git\n").unwrap();
    let git_add = git(&sor, ["add", "README.md"]);
    assert_eq!(git_add.status.code(), Some(0), "{}", stderr(&git_add));
    let git_commit = git(&sor, ["commit", "-m", "initial git commit"]);
    assert_eq!(git_commit.status.code(), Some(0), "{}", stderr(&git_commit));

    let init = sor.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let mut colocate_cmd = sor.command(["git", "colocate", "--json"]);
    isolate_git(&mut colocate_cmd, &sor);
    let colocate = colocate_cmd.output().unwrap();
    let colocate_text = assert_single_line_json_ok(&colocate, "git colocate");
    for member in [
        "\"already_colocated\":false",
        "\"colocated\":true",
        "\"operation_id\":\"",
        "\"revision\":\"",
        "\"warnings\":[]",
    ] {
        assert!(
            colocate_text.contains(member),
            "git colocate missing {member}: {colocate_text}"
        );
    }

    let mut sync_cmd = sor.command(["git", "sync", "--json"]);
    isolate_git(&mut sync_cmd, &sor);
    let sync = sync_cmd.output().unwrap();
    let sync_text = assert_single_line_json_ok(&sync, "git sync");
    for member in ["\"colocated\":true", "\"revision\":\"", "\"warnings\":[]"] {
        assert!(
            sync_text.contains(member),
            "git sync missing {member}: {sync_text}"
        );
    }
}

#[test]
fn typed_exit_codes_match_m4_contract_and_error_envelope() {
    // Exit 3: git_in_progress
    let sor_git = Sor::new("json-exit-3");
    let git_init = git(&sor_git, ["init"]);
    assert_eq!(git_init.status.code(), Some(0));
    fs::write(sor_git.work().join("a.txt"), b"a\n").unwrap();
    assert_eq!(git(&sor_git, ["add", "a.txt"]).status.code(), Some(0));
    assert_eq!(
        git(&sor_git, ["commit", "-m", "init"]).status.code(),
        Some(0)
    );
    let mut init_cmd = sor_git.command(["init"]);
    isolate_git(&mut init_cmd, &sor_git);
    assert_eq!(init_cmd.output().unwrap().status.code(), Some(0));
    fs::write(sor_git.work().join(".git/MERGE_HEAD"), b"deadbeef\n").unwrap();
    let mut merge_undo = sor_git.command(["undo", "--json"]);
    isolate_git(&mut merge_undo, &sor_git);
    assert_json_error(&merge_undo.output().unwrap(), "undo", "git_in_progress", 3);

    // Exit 5: key_store_in_working_copy and agent_environment
    let sor_auth = Sor::new("json-exit-5");
    let mut bad_keys = sor_auth.command(["init", "--no-git", "--json"]);
    bad_keys.env("PQVCS_KEY_DIR", sor_auth.work().join("keys"));
    assert_json_error(
        &bad_keys.output().unwrap(),
        "init",
        "key_store_in_working_copy",
        5,
    );

    assert_eq!(sor_auth.run(["init", "--no-git"]).status.code(), Some(0));
    let mut bad_agent_env = sor_auth.command(["status", "--json"]);
    bad_agent_env.env("ORD_AGENT_RUN", "0123456789abcdef0123456789abcdef");
    assert_json_error(
        &bad_agent_env.output().unwrap(),
        "status",
        "agent_environment",
        5,
    );

    // Exit 6: locked
    let sor_lock = Sor::new("json-exit-6");
    assert_eq!(sor_lock.run(["init", "--no-git"]).status.code(), Some(0));
    let _held = Repo::open(&sor_lock.work(), LockMode::Write).unwrap();
    let locked = sor_lock.run(["status", "--json"]);
    assert_json_error(&locked, "status", "locked", 6);
    drop(_held);

    // Exit 7: verification_failed
    let sor_verify = Sor::new("json-exit-7");
    assert_eq!(sor_verify.run(["init", "--no-git"]).status.code(), Some(0));
    let mut stack = vec![sor_verify.work().join(".sor/objects")];
    let mut corrupted = false;
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                let mut bytes = fs::read(&path).unwrap();
                if let Some(first) = bytes.first_mut() {
                    *first ^= 0xff;
                }
                fs::write(&path, bytes).unwrap();
                corrupted = true;
                break;
            }
        }
        if corrupted {
            break;
        }
    }
    assert!(corrupted, "expected at least one object to corrupt");
    let bad_verify = sor_verify.run(["verify", "--json"]);
    assert_json_error(&bad_verify, "verify", "verification_failed", 7);
}
