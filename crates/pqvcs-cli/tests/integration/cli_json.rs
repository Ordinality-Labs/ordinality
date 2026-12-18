//! FD-17's stable JSON envelope and exit-code contract examples.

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
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"verify\",\"ok\":false,\"error\":{\"kind\":\"no_repository\",\"message\":\"not in a ord repository (no .sor directory here or above)\"}}\n"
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
}

#[test]
fn verbs_without_stable_json_do_not_advertise_or_accept_it() {
    let sor = Sor::new("json-inactive-verbs");
    let help = sor.run(["agent", "--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(
        !String::from_utf8_lossy(&help.stdout).contains("--json"),
        "help unexpectedly advertises JSON: {}",
        String::from_utf8_lossy(&help.stdout)
    );

    let out = sor.run(["agent", "--json", "--", "true"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(out.stdout, b"");
    assert!(String::from_utf8_lossy(&out.stderr).contains("--json"));
}

#[test]
fn daily_ord_commands_emit_stable_json_success_and_error_envelopes() {
    let sor = Sor::new("json-daily-loop");

    // status outside repo -> JSON error envelope
    let status_err = sor.run(["status", "--json"]);
    assert_eq!(status_err.status.code(), Some(1));
    assert_eq!(status_err.stdout, b"");
    assert!(
        stderr(&status_err).starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"status\",\"ok\":false,\"error\":{\"kind\":\"no_repository\","
        ),
        "{}",
        stderr(&status_err)
    );

    // init --no-git --json
    let init = sor.run(["init", "--no-git", "--json"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    assert!(init.stderr.is_empty(), "{}", stderr(&init));
    let init_out = stdout(&init);
    assert!(
        init_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"init\",\"ok\":true,\"data\":{"
        ),
        "{init_out}"
    );
    for field in [
        "\"path\":\"",
        "\"git_colocated\":false",
        "\"hash\":\"sha384\"",
        "\"profile\":\"default\"",
    ] {
        assert!(init_out.contains(field), "missing {field}: {init_out}");
    }

    // init again -> repository_exists JSON error envelope
    let init_again = sor.run(["init", "--no-git", "--json"]);
    assert_eq!(init_again.status.code(), Some(1));
    assert_eq!(init_again.stdout, b"");
    assert!(
        stderr(&init_again).contains(
            "\"command\":\"init\",\"ok\":false,\"error\":{\"kind\":\"repository_exists\","
        ),
        "{}",
        stderr(&init_again)
    );

    // Create a file and inspect status --json
    std::fs::write(sor.work().join("notes.txt"), "hello\n").unwrap();
    let status = sor.run(["status", "--json"]);
    assert_eq!(status.status.code(), Some(0), "{}", stderr(&status));
    assert!(status.stderr.is_empty(), "{}", stderr(&status));
    let status_out = stdout(&status);
    assert!(
        status_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"status\",\"ok\":true,\"data\":{"
        ),
        "{status_out}"
    );
    for field in [
        "\"working_copy\":\"",
        "\"changes\":[{\"path\":\"notes.txt\",\"kind\":\"added\"}]",
        "\"conflicts\":[]",
    ] {
        assert!(status_out.contains(field), "missing {field}: {status_out}");
    }

    // save --json
    let save = sor.run(["save", "-m", "first note", "--json"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));
    assert!(save.stderr.is_empty(), "{}", stderr(&save));
    let save_out = stdout(&save);
    assert!(
        save_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"save\",\"ok\":true,\"data\":{"
        ),
        "{save_out}"
    );
    for field in [
        "\"change_id\":\"",
        "\"revision\":\"",
        "\"op_id\":\"",
        "\"description\":\"first note\"",
    ] {
        assert!(save_out.contains(field), "missing {field}: {save_out}");
    }

    // log --json and log --ops --json
    let log = sor.run(["log", "--json"]);
    assert_eq!(log.status.code(), Some(0), "{}", stderr(&log));
    assert!(log.stderr.is_empty(), "{}", stderr(&log));
    let log_out = stdout(&log);
    assert!(
        log_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"log\",\"ok\":true,\"data\":{\"mode\":\"revisions\",\"entries\":[{"
        ),
        "{log_out}"
    );
    assert!(
        log_out.contains("\"description\":\"first note\""),
        "{log_out}"
    );

    let log_ops = sor.run(["log", "--ops", "--json"]);
    assert_eq!(log_ops.status.code(), Some(0), "{}", stderr(&log_ops));
    assert!(log_ops.stderr.is_empty(), "{}", stderr(&log_ops));
    let log_ops_out = stdout(&log_ops);
    assert!(
        log_ops_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"log\",\"ok\":true,\"data\":{\"mode\":\"ops\",\"entries\":[{"
        ),
        "{log_ops_out}"
    );
    assert!(log_ops_out.contains("\"op_type\":\""), "{log_ops_out}");

    // who --json and who notes.txt --json
    let who = sor.run(["who", "--json"]);
    assert_eq!(who.status.code(), Some(0), "{}", stderr(&who));
    assert!(who.stderr.is_empty(), "{}", stderr(&who));
    let who_out = stdout(&who);
    assert!(
        who_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"who\",\"ok\":true,\"data\":{\"mode\":\"key\","
        ),
        "{who_out}"
    );
    assert!(who_out.contains("\"key_id\":\""), "{who_out}");

    let who_file = sor.run(["who", "notes.txt", "--json"]);
    assert_eq!(who_file.status.code(), Some(0), "{}", stderr(&who_file));
    assert!(who_file.stderr.is_empty(), "{}", stderr(&who_file));
    let who_file_out = stdout(&who_file);
    assert!(
        who_file_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"who\",\"ok\":true,\"data\":{\"mode\":\"path\",\"path\":\"notes.txt\","
        ),
        "{who_file_out}"
    );

    // Edit file, restore --json
    std::fs::write(sor.work().join("notes.txt"), "modified\n").unwrap();
    let restore = sor.run(["restore", "--json"]);
    assert_eq!(restore.status.code(), Some(0), "{}", stderr(&restore));
    assert!(restore.stderr.is_empty(), "{}", stderr(&restore));
    let restore_out = stdout(&restore);
    assert!(
        restore_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"restore\",\"ok\":true,\"data\":{"
        ),
        "{restore_out}"
    );
    assert!(
        restore_out.contains("\"from\":\"")
            && restore_out.contains("\"op_id\":\"")
            && restore_out.contains("\"all_paths\":true"),
        "{restore_out}"
    );
    assert_eq!(
        std::fs::read_to_string(sor.work().join("notes.txt")).unwrap(),
        "hello\n"
    );

    let restore_err = sor.run(["restore", "--from", "no-such-revision", "--json"]);
    assert_eq!(restore_err.status.code(), Some(1));
    assert_eq!(restore_err.stdout, b"");
    assert!(
        stderr(&restore_err).contains("\"command\":\"restore\",\"ok\":false,\"error\":{\"kind\":"),
        "{}",
        stderr(&restore_err)
    );

    // undo --json
    let undo = sor.run(["undo", "--json"]);
    assert_eq!(undo.status.code(), Some(0), "{}", stderr(&undo));
    assert!(undo.stderr.is_empty(), "{}", stderr(&undo));
    let undo_out = stdout(&undo);
    assert!(
        undo_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"undo\",\"ok\":true,\"data\":{\"mode\":\"op\","
        ),
        "{undo_out}"
    );
    assert!(
        undo_out.contains("\"op_id\":\"") && undo_out.contains("\"undone_op_id\":\""),
        "{undo_out}"
    );

    // git sync without colocation -> colocated: false
    let sync_no_git = sor.run(["git", "sync", "--json"]);
    assert_eq!(
        sync_no_git.status.code(),
        Some(0),
        "{}",
        stderr(&sync_no_git)
    );
    assert!(sync_no_git.stderr.is_empty(), "{}", stderr(&sync_no_git));
    assert_eq!(
        stdout(&sync_no_git),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"git sync\",\"ok\":true,\"data\":{\"colocated\":false,\"synced\":false}}\n"
    );
}

#[test]
fn git_colocate_and_sync_emit_stable_json() {
    let sor = Sor::new("json-git-colocate");
    let git_init = std::process::Command::new("git")
        .args(["init", "-q", "-b", "main"])
        .current_dir(sor.work())
        .status()
        .unwrap();
    assert!(git_init.success());
    for (k, v) in [
        ("user.name", "Json Tester"),
        ("user.email", "json@example.invalid"),
    ] {
        let status = std::process::Command::new("git")
            .args(["config", k, v])
            .current_dir(sor.work())
            .status()
            .unwrap();
        assert!(status.success());
    }

    let init = sor.run(["init", "--no-git", "--json"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let colocate = sor.run(["git", "colocate", "--json"]);
    assert_eq!(colocate.status.code(), Some(0), "{}", stderr(&colocate));
    assert!(colocate.stderr.is_empty(), "{}", stderr(&colocate));
    assert_eq!(
        stdout(&colocate),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"git colocate\",\"ok\":true,\"data\":{\"colocated\":true,\"already_colocated\":false}}\n"
    );

    let colocate_again = sor.run(["git", "colocate", "--json"]);
    assert_eq!(
        colocate_again.status.code(),
        Some(0),
        "{}",
        stderr(&colocate_again)
    );
    assert_eq!(
        stdout(&colocate_again),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"git colocate\",\"ok\":true,\"data\":{\"colocated\":true,\"already_colocated\":true}}\n"
    );

    std::fs::write(sor.work().join("bridge.txt"), "from git\n").unwrap();
    assert!(std::process::Command::new("git")
        .args(["add", "bridge.txt"])
        .current_dir(sor.work())
        .status()
        .unwrap()
        .success());
    assert!(std::process::Command::new("git")
        .args(["commit", "-q", "-m", "git commit"])
        .current_dir(sor.work())
        .status()
        .unwrap()
        .success());

    let sync = sor.run(["git", "sync", "--json"]);
    assert_eq!(sync.status.code(), Some(0), "{}", stderr(&sync));
    assert!(sync.stderr.is_empty(), "{}", stderr(&sync));
    assert_eq!(
        stdout(&sync),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"git sync\",\"ok\":true,\"data\":{\"colocated\":true,\"synced\":true}}\n"
    );
}
