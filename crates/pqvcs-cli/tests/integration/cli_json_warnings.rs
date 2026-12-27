//! Regression tests for buffering stderr warnings into `data.warnings` in `--json` mode.

use std::fs;

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn assert_single_line_envelope(text: &str, command: &str, ok: bool) {
    assert!(
        text.ends_with('\n'),
        "envelope must end with newline: {text:?}"
    );
    let trimmed = text.trim_end_matches('\n');
    assert!(
        !trimmed.contains('\n'),
        "envelope must be single-line minified JSON: {text:?}"
    );
    let prefix =
        format!("{{\"schema\":\"ordinality.cli.v1\",\"command\":\"{command}\",\"ok\":{ok},");
    assert!(
        trimmed.starts_with(&prefix),
        "expected prefix {prefix:?}, got: {trimmed}"
    );
}

#[test]
fn save_json_buffers_snapshot_warnings_into_data_warnings_with_empty_stderr() {
    let ord = OrdHarness::shared("json-warn-save");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::create_dir_all(ord.work().join("nested_repo")).unwrap();
    fs::write(ord.work().join("nested_repo/tracked.txt"), b"tracked\n").unwrap();
    let baseline = ord.run_in_process(["save", "-m", "track nested"]);
    assert_eq!(baseline.status.code(), Some(0), "{}", stderr(&baseline));

    fs::create_dir_all(ord.work().join("nested_repo/.ord")).unwrap();
    fs::write(ord.work().join("small.txt"), b"ok\n").unwrap();

    let out = ord.run_in_process(["save", "-m", "with warning", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        out.stderr.is_empty(),
        "expected empty stderr in --json mode, got: {}",
        stderr(&out)
    );
    let text = stdout(&out);
    assert_single_line_envelope(&text, "save", true);
    assert_eq!(text.matches("\"warnings\"").count(), 1, "{text}");
    assert!(
        text.contains("\"warnings\":[") && text.contains("nested_repo"),
        "expected nested_repo warning in data.warnings: {text}"
    );

    // Human mode still emits the warning to stderr.
    fs::write(ord.work().join("small.txt"), b"ok2\n").unwrap();
    let human = ord.run_in_process(["save", "-m", "human warning"]);
    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    let human_err = stderr(&human);
    assert!(
        human_err.contains("ord: warning:") && human_err.contains("nested_repo"),
        "expected human stderr warning, got: {human_err}"
    );
}

#[test]
fn workspace_commands_json_buffer_snapshot_warnings_into_data_warnings() {
    let ord = OrdHarness::shared("json-warn-workspace");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::create_dir_all(ord.work().join("nested_ws")).unwrap();
    fs::write(ord.work().join("nested_ws/tracked.txt"), b"tracked\n").unwrap();
    let baseline = ord.run_in_process(["save", "-m", "track nested"]);
    assert_eq!(baseline.status.code(), Some(0), "{}", stderr(&baseline));

    fs::create_dir_all(ord.work().join("nested_ws/.ord")).unwrap();
    fs::write(ord.work().join("small.txt"), b"ok\n").unwrap();

    let ws_path = ord.work().parent().unwrap().join("ws2-json-warn");
    let add = ord.run_in_process([
        "workspace",
        "add",
        "--name",
        "ws2",
        ws_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(add.status.code(), Some(0), "{}", stderr(&add));
    assert!(
        add.stderr.is_empty(),
        "expected empty stderr for workspace add --json, got: {}",
        stderr(&add)
    );
    let add_text = stdout(&add);
    assert_single_line_envelope(&add_text, "workspace add", true);
    assert_eq!(add_text.matches("\"warnings\"").count(), 1, "{add_text}");
    assert!(
        add_text.contains("\"warnings\":[") && add_text.contains("nested_ws"),
        "expected snapshot warning in workspace add data.warnings: {add_text}"
    );

    let forget = ord.run_in_process(["workspace", "forget", "ws2", "--json"]);
    assert_eq!(forget.status.code(), Some(0), "{}", stderr(&forget));
    assert!(
        forget.stderr.is_empty(),
        "expected empty stderr for workspace forget --json, got: {}",
        stderr(&forget)
    );
    let forget_text = stdout(&forget);
    assert_single_line_envelope(&forget_text, "workspace forget", true);
    assert_eq!(
        forget_text.matches("\"warnings\"").count(),
        1,
        "{forget_text}"
    );
    assert!(
        forget_text.contains("\"warnings\":[") && forget_text.contains("nested_ws"),
        "expected snapshot warning in workspace forget data.warnings: {forget_text}"
    );
}

#[test]
fn file_search_json_buffers_conflicted_path_warnings_into_data_warnings() {
    let ord = OrdHarness::shared("json-warn-file-search");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("conflict.txt"), b"base\n").unwrap();
    fs::write(ord.work().join("clean.txt"), b"needle line\n").unwrap();
    let s1 = ord.run_in_process(["save", "-m", "base"]);
    assert_eq!(s1.status.code(), Some(0), "{}", stderr(&s1));

    let br = ord.run_in_process(["branch", "create", "side"]);
    assert_eq!(br.status.code(), Some(0), "{}", stderr(&br));

    fs::write(ord.work().join("conflict.txt"), b"main edit\n").unwrap();
    let s2 = ord.run_in_process(["save", "-m", "main edit"]);
    assert_eq!(s2.status.code(), Some(0), "{}", stderr(&s2));

    let sw = ord.run_in_process(["switch", "side"]);
    assert_eq!(sw.status.code(), Some(0), "{}", stderr(&sw));

    fs::write(ord.work().join("conflict.txt"), b"side edit\n").unwrap();
    let s3 = ord.run_in_process(["save", "-m", "side edit"]);
    assert_eq!(s3.status.code(), Some(0), "{}", stderr(&s3));

    let merge = ord.run_in_process(["merge", "main"]);
    assert_eq!(merge.status.code(), Some(0), "{}", stderr(&merge));

    let search = ord.run_in_process(["file", "search", "--json", "needle"]);
    assert_eq!(search.status.code(), Some(0), "{}", stderr(&search));
    assert!(
        search.stderr.is_empty(),
        "expected empty stderr for file search --json, got: {}",
        stderr(&search)
    );
    let text = stdout(&search);
    assert_single_line_envelope(&text, "file search", true);
    assert!(text.contains("\"path\":\"clean.txt\""), "{text}");
    assert_eq!(text.matches("\"warnings\"").count(), 1, "{text}");
    assert!(
        text.contains("\"warnings\":[")
            && text.contains("conflict.txt")
            && text.contains("conflicted"),
        "expected conflicted path warning in file search data.warnings: {text}"
    );
}

#[test]
fn log_json_buffers_unreadable_device_key_warning_and_discards_on_error() {
    let ord = OrdHarness::new("json-warn-log-key");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    let saved = ord.run_in_process(["save", "-m", "first"]);
    assert_eq!(saved.status.code(), Some(0), "{}", stderr(&saved));

    // Corrupt all device key files in the isolated key directory so Listing triggers
    // warn_unreadable_key without blocking read-only log execution.
    let mut corrupted = 0usize;
    for entry in fs::read_dir(ord.key_dir()).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            fs::write(entry.path(), b"not a valid device key").unwrap();
            corrupted += 1;
        }
    }
    assert!(corrupted > 0, "expected at least one device key file");

    let ok_log = ord.run_in_process(["log", "--json"]);
    assert_eq!(ok_log.status.code(), Some(0), "{}", stderr(&ok_log));
    assert!(
        ok_log.stderr.is_empty(),
        "expected empty stderr for log --json, got: {}",
        stderr(&ok_log)
    );
    let ok_text = stdout(&ok_log);
    assert_single_line_envelope(&ok_text, "log", true);
    assert_eq!(ok_text.matches("\"warnings\"").count(), 1, "{ok_text}");
    assert!(
        ok_text.contains("\"warnings\":[") && ok_text.contains("device key"),
        "expected unreadable device key warning in log data.warnings: {ok_text}"
    );

    // When the --json command fails after buffering the warning, stderr must contain
    // ONLY the single-line ordinality.cli.v1 error envelope.
    let err_log = ord.run_in_process(["log", "--json", "-r", "no-such-revision"]);
    assert_eq!(err_log.status.code(), Some(1));
    assert!(
        err_log.stdout.is_empty(),
        "expected empty stdout on --json error, got: {}",
        stdout(&err_log)
    );
    let err_text = stderr(&err_log);
    assert_single_line_envelope(&err_text, "log", false);
    assert!(
        !err_text.contains("ord: warning:") && !err_text.contains("device key"),
        "buffered warning leaked onto error stderr: {err_text}"
    );
}
