//! Integration tests for direct `ord agent` exit summaries, `--json` output,
//! `--run-id-file`, `--quiet` suppression, `--isolated` promotion hints, and
//! non-zero / expired child exits.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use pqvcs_cli::commands::agent::test_hook::{AgentChildGuard, AgentChildOutcome};
use pqvcs_cli_test_support::{init_repo, OrdHarness};

fn stdout_str(out: &std::process::Output) -> String {
    String::from_utf8(out.stdout.clone()).expect("stdout utf-8")
}

fn stderr_str(out: &std::process::Output) -> String {
    String::from_utf8(out.stderr.clone()).expect("stderr utf-8")
}

fn extract_json_str<'a>(json: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\":\"");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing string key {key} in {json}"))
        + needle.len();
    let rest = &json[start..];
    let end = rest
        .find('"')
        .unwrap_or_else(|| panic!("unterminated string for {key} in {json}"));
    &rest[..end]
}

#[test]
fn direct_agent_emits_stderr_summary_run_id_file_and_respects_quiet() {
    let ord = OrdHarness::shared("agent-summary-default-quiet");
    init_repo(&ord);

    let run_id_path = ord.work().join("run-id.txt");
    let _guard = AgentChildGuard::install(|_ctx| {
        AgentChildOutcome::with_output(0, b"child-stdout-line\n", b"")
    });

    let out = ord.run_in_process([
        "agent",
        "--sandbox",
        "off",
        "--run-id-file",
        run_id_path.to_str().unwrap(),
        "--",
        "fake-agent",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_str(&out));
    // Non-JSON runs keep child stdout completely untouched.
    assert_eq!(stdout_str(&out), "child-stdout-line\n");

    let written_id = fs::read_to_string(&run_id_path).expect("run-id-file written");
    assert!(
        written_id.ends_with('\n'),
        "run-id-file should end with newline: {written_id:?}"
    );
    let run_id = written_id.trim_end_matches('\n');
    assert_eq!(run_id.len(), 32, "expected 32-char hex run ID: {run_id:?}");
    assert!(
        run_id.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected hex run ID: {run_id:?}"
    );
    let prefix = &run_id[..8];

    let err = stderr_str(&out);
    assert!(
        err.contains(&format!("agent run {prefix} (ended)")),
        "missing run header in stderr: {err}"
    );
    assert!(err.contains(&format!("ord agent show {prefix}")), "{err}");
    assert!(err.contains(&format!("ord agent diff {prefix}")), "{err}");
    assert!(err.contains(&format!("ord undo --run {prefix}")), "{err}");
    assert!(!err.contains("promote:"), "{err}");

    // `--quiet` suppresses the stderr summary while keeping child stdout intact.
    let quiet = ord.run_in_process(["--quiet", "agent", "--sandbox", "off", "--", "fake-agent"]);
    assert_eq!(quiet.status.code(), Some(0), "{}", stderr_str(&quiet));
    assert_eq!(stdout_str(&quiet), "child-stdout-line\n");
    assert!(
        stderr_str(&quiet).is_empty(),
        "expected quiet stderr to be empty: {}",
        stderr_str(&quiet)
    );
}

#[test]
fn direct_agent_isolated_emits_promote_hint_in_text_and_json() {
    let ord = OrdHarness::shared("agent-summary-isolated");
    init_repo(&ord);
    fs::write(ord.work().join("a.txt"), b"base\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "base"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr_str(&save));

    let _guard = AgentChildGuard::install(|_ctx| {
        AgentChildOutcome::with_output(0, b"isolated-child-out\n", b"")
    });

    // Text mode: stderr includes workspace and promote command.
    let id_file = ord.work().join("iso-id.txt");
    let text_out = ord.run_in_process([
        "agent",
        "--sandbox",
        "off",
        "--isolated",
        "--run-id-file",
        id_file.to_str().unwrap(),
        "--",
        "fake-agent",
    ]);
    assert_eq!(text_out.status.code(), Some(0), "{}", stderr_str(&text_out));
    assert_eq!(stdout_str(&text_out), "isolated-child-out\n");
    let run_id = fs::read_to_string(&id_file).unwrap();
    let prefix = &run_id.trim()[..8];
    let err = stderr_str(&text_out);
    assert!(
        err.contains(&format!("agent run {prefix} (ended)")),
        "{err}"
    );
    assert!(
        err.contains(&format!("promote: ord agent promote {prefix}")),
        "{err}"
    );
    assert!(err.contains(&format!("agent-{prefix}")), "{err}");

    // JSON mode: stdout is one valid envelope with isolated workspace & promote fields;
    // child stdout is redirected to stderr.
    let json_out = ord.run_in_process([
        "agent",
        "--sandbox",
        "off",
        "--isolated",
        "--json",
        "--",
        "fake-agent",
    ]);
    assert_eq!(json_out.status.code(), Some(0), "{}", stderr_str(&json_out));
    let out = stdout_str(&json_out);
    assert_eq!(
        out.lines().count(),
        1,
        "expected single minified JSON line: {out}"
    );
    assert!(out.starts_with(
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"agent\",\"ok\":true,\"data\":{"
    ));
    assert!(out.contains("\"isolated\":true"), "{out}");
    let json_prefix = extract_json_str(&out, "run_prefix");
    assert_eq!(json_prefix.len(), 8);
    assert!(
        out.contains(&format!("\"workspace\":\"agent-{json_prefix}\"")),
        "{out}"
    );
    assert!(
        out.contains(&format!("\"promote\":\"ord agent promote {json_prefix}\"")),
        "{out}"
    );
    assert!(
        stderr_str(&json_out).contains("isolated-child-out\n"),
        "expected child stdout redirected to stderr: {}",
        stderr_str(&json_out)
    );
}

#[test]
fn run_id_file_unwritable_fails_fast_without_spawning_child() {
    let ord = OrdHarness::shared("agent-run-id-file-fail-fast");
    init_repo(&ord);

    let spawned = Arc::new(AtomicBool::new(false));
    let spawned_flag = Arc::clone(&spawned);
    let _guard = AgentChildGuard::install(move |_ctx| {
        spawned_flag.store(true, Ordering::SeqCst);
        AgentChildOutcome::ok()
    });

    let bad_path = ord.work().join("nonexistent-dir").join("run.id");
    let out = ord.run_in_process([
        "agent",
        "--sandbox",
        "off",
        "--json",
        "--run-id-file",
        bad_path.to_str().unwrap(),
        "--",
        "fake-agent",
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        !spawned.load(Ordering::SeqCst),
        "child must not be spawned when --run-id-file cannot be created"
    );
    assert!(stdout_str(&out).is_empty(), "{}", stdout_str(&out));
    let err = stderr_str(&out);
    assert!(
        err.contains("\"schema\":\"ordinality.cli.v1\"")
            && err.contains("\"ok\":false")
            && err.contains("\"kind\":\"io\""),
        "expected io JSON error envelope on stderr: {err}"
    );
}

#[test]
fn direct_agent_subprocess_json_and_text_preserve_nonzero_exit_and_redirect_stdout() {
    let ord = OrdHarness::shared("agent-summary-subprocess-nonzero");
    init_repo(&ord);

    // Subprocess --json with exit 0: child stdout goes to stderr, stdout is pure JSON.
    #[cfg(unix)]
    let (ok_args, fail_args, ok_marker, fail_marker) = (
        vec!["sh", "-c", "printf 'child-%s\\n' 'ok-marker'"],
        vec!["sh", "-c", "printf 'child-%s\\n' 'fail-marker'; exit 7"],
        "child-ok-marker",
        "child-fail-marker",
    );
    #[cfg(windows)]
    let (ok_args, fail_args, ok_marker, fail_marker) = (
        vec!["cmd", "/C", "set M=ok-marker&& call echo child-%M%"],
        vec![
            "cmd",
            "/C",
            "set M=fail-marker&& call echo child-%M%& exit /B 7",
        ],
        "child-ok-marker",
        "child-fail-marker",
    );

    let mut json_ok_cmd = vec!["agent", "--sandbox", "off", "--json", "--"];
    json_ok_cmd.extend(ok_args.iter().copied());
    let ok_out = ord.run(json_ok_cmd);
    assert_eq!(ok_out.status.code(), Some(0), "{}", stderr_str(&ok_out));
    let ok_stdout = stdout_str(&ok_out);
    assert_eq!(ok_stdout.lines().count(), 1, "{ok_stdout}");
    assert!(
        ok_stdout.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"agent\",\"ok\":true,\"data\":{"
        ),
        "{ok_stdout}"
    );
    assert!(ok_stdout.contains("\"exit_code\":0"), "{ok_stdout}");
    assert!(ok_stdout.contains("\"status\":\"ended\""), "{ok_stdout}");
    assert!(
        !ok_stdout.contains(ok_marker),
        "child stdout leaked into JSON stdout: {ok_stdout}"
    );
    assert!(
        stderr_str(&ok_out).contains(ok_marker),
        "expected child stdout on stderr: {}",
        stderr_str(&ok_out)
    );

    // Subprocess --json with exit 7: preserves exit code 7 and emits valid JSON envelope.
    let mut json_fail_cmd = vec!["agent", "--sandbox", "off", "--json", "--"];
    json_fail_cmd.extend(fail_args.iter().copied());
    let fail_out = ord.run(json_fail_cmd);
    assert_eq!(fail_out.status.code(), Some(7), "{}", stderr_str(&fail_out));
    let fail_stdout = stdout_str(&fail_out);
    assert_eq!(fail_stdout.lines().count(), 1, "{fail_stdout}");
    assert!(
        fail_stdout.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"agent\",\"ok\":true,\"data\":{"
        ),
        "{fail_stdout}"
    );
    assert!(fail_stdout.contains("\"exit_code\":7"), "{fail_stdout}");
    assert!(
        !fail_stdout.contains(fail_marker),
        "child stdout leaked into JSON stdout: {fail_stdout}"
    );
    assert!(
        stderr_str(&fail_out).contains(fail_marker),
        "expected child stdout on stderr: {}",
        stderr_str(&fail_out)
    );

    // Subprocess non-JSON with exit 7: preserves exit code 7, keeps child stdout on stdout,
    // and prints failed(7) summary to stderr.
    let mut text_fail_cmd = vec!["agent", "--sandbox", "off", "--"];
    text_fail_cmd.extend(fail_args.iter().copied());
    let text_fail = ord.run(text_fail_cmd);
    assert_eq!(
        text_fail.status.code(),
        Some(7),
        "{}",
        stderr_str(&text_fail)
    );
    assert!(
        stdout_str(&text_fail).contains(fail_marker),
        "child stdout should remain on stdout in non-JSON mode: {}",
        stdout_str(&text_fail)
    );
    let text_err = stderr_str(&text_fail);
    assert!(text_err.contains("(failed(7))"), "{text_err}");
    assert!(text_err.contains("ord undo --run "), "{text_err}");
}

#[test]
fn direct_agent_allow_expired_exit_emits_json_and_stderr_summary_gracefully() {
    let ord = OrdHarness::shared("agent-summary-expired-exit");
    init_repo(&ord);

    let _guard = AgentChildGuard::install(|_ctx| {
        std::thread::sleep(std::time::Duration::from_millis(1100));
        AgentChildOutcome::exit(0)
    });

    // The 1s TTL expires before the child exits, leaving RUN_END unrecorded
    // while `--allow-expired-exit` preserves exit status 0.
    let out = ord.run_in_process([
        "agent",
        "--sandbox",
        "off",
        "--ttl",
        "1s",
        "--allow-expired-exit",
        "--json",
        "--",
        "fake-agent",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_str(&out));
    let json_text = stdout_str(&out);
    assert_eq!(json_text.lines().count(), 1, "{json_text}");
    assert!(
        json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"agent\",\"ok\":true,\"data\":{"
        ),
        "{json_text}"
    );
    assert!(json_text.contains("\"status\":\"dead\""), "{json_text}");
    assert!(json_text.contains("\"end_op\":null"), "{json_text}");
    assert!(json_text.contains("\"exit_code\":0"), "{json_text}");

    let text_out = ord.run_in_process([
        "agent",
        "--sandbox",
        "off",
        "--ttl",
        "1s",
        "--allow-expired-exit",
        "--",
        "fake-agent",
    ]);
    assert_eq!(text_out.status.code(), Some(0), "{}", stderr_str(&text_out));
    let err = stderr_str(&text_out);
    assert!(err.contains("(dead)"), "{err}");
    assert!(err.contains("ord undo --run "), "{err}");
}
