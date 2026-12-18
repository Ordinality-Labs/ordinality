//! FD-17's stable JSON envelope and exit-code contract examples.

use pqvcs_cli::repo::{LockMode, Repo, LOCK_WAIT_ENV};

use crate::common::Sor;

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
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
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"verify\",\"ok\":false,\"error\":{\"kind\":\"no_repository\",\"message\":\"not in an ord repository (no .sor directory here or above); run 'ord init' to create one\"}}\n"
    );
}

#[test]
fn lock_wait_notice_is_emitted_in_text_mode_and_suppressed_in_json_mode() {
    let sor = Sor::new("json-lock-wait");
    let init = sor.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let held = Repo::open(&sor.work(), LockMode::Write).unwrap();
    let lock_path = sor.work().join(".sor").join("lock");
    let expected_lock = pqvcs_cli::display::escape(lock_path.as_os_str().as_encoded_bytes());

    let mut text_cmd = sor.command(["verify"]);
    text_cmd.env(LOCK_WAIT_ENV, "700");
    let text_out = text_cmd.output().unwrap();
    assert_eq!(text_out.status.code(), Some(1));
    let text_err = stderr(&text_out);
    let notice_lines: Vec<&str> = text_err
        .lines()
        .filter(|line| line.starts_with("ord: waiting for repository lock at "))
        .collect();
    assert_eq!(notice_lines.len(), 1, "{text_err}");
    assert!(notice_lines[0].contains(&expected_lock), "{text_err}");
    #[cfg(not(windows))]
    assert!(
        notice_lines[0].contains(&format!("held by PID {}", std::process::id())),
        "{text_err}"
    );
    assert!(
        text_err.contains("ord: the repository is locked by another ord process"),
        "{text_err}"
    );
    assert!(
        text_err.contains("wait for that process to finish or stop it and retry"),
        "{text_err}"
    );

    let mut json_cmd = sor.command(["verify", "--json"]);
    json_cmd.env(LOCK_WAIT_ENV, "700");
    let json_out = json_cmd.output().unwrap();
    assert_eq!(json_out.status.code(), Some(1));
    assert_eq!(json_out.stdout, b"");
    let json_err = stderr(&json_out);
    assert_eq!(json_err.lines().count(), 1, "{json_err}");
    assert!(
        !json_err.contains("waiting for repository lock"),
        "{json_err}"
    );
    assert!(
        json_err.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"verify\",\"ok\":false,\"error\":{\"kind\":\"locked\",\"message\":\""
        ),
        "{json_err}"
    );
    assert!(json_err.ends_with("\"}}\n"), "{json_err}");
    drop(held);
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
}

#[test]
fn verbs_without_stable_json_do_not_advertise_or_accept_it() {
    let sor = Sor::new("json-inactive-verbs");
    for args in [
        vec!["status", "--help"],
        vec!["save", "--help"],
        vec!["log", "--help"],
    ] {
        let help = sor.run(args);
        assert_eq!(help.status.code(), Some(0));
        assert!(
            !String::from_utf8_lossy(&help.stdout).contains("--json"),
            "help unexpectedly advertises JSON: {}",
            String::from_utf8_lossy(&help.stdout)
        );
    }

    let out = sor.run(["status", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(out.stdout, b"");
    assert!(String::from_utf8_lossy(&out.stderr).contains("--json"));
}
