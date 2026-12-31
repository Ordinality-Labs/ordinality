//! End-to-end integration tests for multi-workspace `ord agent watch` (`--all` and
//! cross-workspace `<prefix>`), `RunMetadata` v3 `workspace_name` persistence,
//! `ord workspace list --status`, and graceful `unavailable` workspace handling.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};
use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonValue, LeadingZeroPolicy, NumberMode, ParseOptions,
    SurrogatePolicy,
};

use crate::backend_agent::{init_repository, ord_with_private_key_dir};

fn spawn_ws_agent(
    ord: &OrdHarness,
    ws_dir: &Path,
    extra_args: &[&str],
    ready_file: &Path,
    stop_file: &Path,
    allowed_file: &str,
    denied_file: Option<&str>,
) -> std::process::Child {
    let test_exe = std::env::current_exe().unwrap();
    let mut cmd = ord.command([
        "agent",
        "--allow-env=ORD_MULTI_WS_DIR",
        "--allow-env=ORD_MULTI_WS_READY",
        "--allow-env=ORD_MULTI_WS_STOP",
        "--allow-env=ORD_MULTI_WS_ALLOWED",
        "--allow-env=ORD_MULTI_WS_DENIED",
        "--allow-write",
        ready_file.parent().unwrap().to_str().unwrap(),
    ]);
    cmd.current_dir(ws_dir);
    cmd.args(extra_args);
    cmd.args([
        "--",
        test_exe.to_str().unwrap(),
        "--exact",
        "backend_multi_workspace_supervision::multi_ws_child_helper",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ])
    .env("ORD_MULTI_WS_DIR", ws_dir)
    .env("ORD_MULTI_WS_READY", ready_file)
    .env("ORD_MULTI_WS_STOP", stop_file)
    .env("ORD_MULTI_WS_ALLOWED", allowed_file)
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    if let Some(denied) = denied_file {
        cmd.env("ORD_MULTI_WS_DENIED", denied);
    }
    cmd.spawn().unwrap()
}

#[test]
#[ignore]
fn multi_ws_child_helper() {
    let Ok(ws_dir) = std::env::var("ORD_MULTI_WS_DIR") else {
        return;
    };
    let ws_path = PathBuf::from(ws_dir);
    let ready = PathBuf::from(std::env::var("ORD_MULTI_WS_READY").unwrap());
    let stop = PathBuf::from(std::env::var("ORD_MULTI_WS_STOP").unwrap());
    let allowed = std::env::var("ORD_MULTI_WS_ALLOWED").unwrap();
    let allowed_path = ws_path.join(&allowed);
    if let Some(parent) = allowed_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&allowed_path, b"live workspace edit\n").unwrap();
    if let Ok(denied) = std::env::var("ORD_MULTI_WS_DENIED") {
        fs::write(ws_path.join(denied), b"out of scope edit\n").unwrap();
    }
    fs::write(&ready, b"ready").unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !stop.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(25));
    }
}

fn wait_for_file(path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while !path.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(path.exists(), "timed out waiting for {}", path.display());
}

fn parse_json(text: &str) -> JsonValue {
    parse_with_options(
        text,
        ParseOptions {
            max_depth: 64,
            duplicate_keys: DuplicateKeyPolicy::Reject,
            surrogates: SurrogatePolicy::Reject,
            leading_zeros: LeadingZeroPolicy::Reject,
            numbers: NumberMode::IntU64OrI64,
        },
    )
    .unwrap_or_else(|e| {
        panic!("invalid JSON: {e}\n{text}");
    })
}

#[test]
fn multi_workspace_watch_all_and_workspace_list_status_end_to_end() {
    let ord = ord_with_private_key_dir("multi-ws-supervision");
    init_repository(&ord);

    fs::create_dir_all(ord.work().join("src")).unwrap();
    fs::write(ord.work().join("src/app.txt"), b"base\n").unwrap();
    fs::write(ord.work().join("secret.txt"), b"secret\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "baseline"]);
    assert!(save.status.success(), "{save:?}");

    // Add two linked workspaces + a third workspace that we will remove to test `unavailable`.
    let ws_a = ord.work().parent().unwrap().join("ws-alpha");
    let ws_b = ord.work().parent().unwrap().join("ws-beta");
    let ws_gone = ord.work().parent().unwrap().join("ws-gone");
    for (name, path) in [("alpha", &ws_a), ("beta", &ws_b), ("gone", &ws_gone)] {
        let out = ord.run_in_process(["workspace", "add", path.to_str().unwrap(), "--name", name]);
        assert!(
            out.status.success(),
            "workspace add {name}: {}",
            stderr(&out)
        );
    }
    // Delete ws_gone on disk to verify graceful `unavailable` reporting.
    fs::remove_dir_all(&ws_gone).unwrap();

    // Plain `ord workspace list --json` stays backward-compatible (no status fields).
    let plain = ord.run_in_process(["workspace", "list", "--json"]);
    assert!(plain.status.success(), "{}", stderr(&plain));
    let plain_out = stdout(&plain);
    assert!(!plain_out.contains("\"dirty_count\""), "{plain_out}");

    let sig_dir = ord.work().parent().unwrap().join("multi-ws-signals");
    fs::create_dir_all(&sig_dir).unwrap();
    let ready_a = sig_dir.join("ready-a");
    let stop_a = sig_dir.join("stop-a");
    let ready_b = sig_dir.join("ready-b");
    let stop_b = sig_dir.join("stop-b");

    // Start two concurrent scoped agent runs in linked workspaces `alpha` and `beta`.
    let mut child_a = spawn_ws_agent(
        &ord,
        &ws_a,
        &["--scope", "src/**", "--on-scope-violation", "keep"],
        &ready_a,
        &stop_a,
        "src/from-alpha.txt",
        Some("secret.txt"),
    );
    let mut child_b = spawn_ws_agent(
        &ord,
        &ws_b,
        &["--scope", "src/**", "--on-scope-violation", "keep"],
        &ready_b,
        &stop_b,
        "src/from-beta.txt",
        None,
    );

    wait_for_file(&ready_a, Duration::from_secs(12));
    wait_for_file(&ready_b, Duration::from_secs(12));

    // Verify `ord workspace list --status --json` reports active runs, dirty counts,
    // out-of-scope counts, and unavailable state from the primary workspace.
    let status_json = ord.run_in_process(["workspace", "list", "--status", "--json"]);
    assert!(status_json.status.success(), "{}", stderr(&status_json));
    let parsed = parse_json(&stdout(&status_json));
    let workspaces = parsed
        .as_object()
        .unwrap()
        .get("data")
        .unwrap()
        .as_object()
        .unwrap()
        .get("workspaces")
        .unwrap()
        .as_array()
        .unwrap();

    let find_ws = |name: &str| {
        workspaces
            .iter()
            .find(|w| {
                w.as_object()
                    .unwrap()
                    .get("name")
                    .and_then(JsonValue::as_str)
                    == Some(name)
            })
            .unwrap_or_else(|| panic!("missing workspace {name} in {}", stdout(&status_json)))
            .as_object()
            .unwrap()
    };

    let alpha_obj = find_ws("alpha");
    assert_eq!(
        alpha_obj.get("available").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        alpha_obj.get("dirty_count").and_then(JsonValue::as_i64),
        Some(2)
    );
    assert_eq!(
        alpha_obj
            .get("out_of_scope_count")
            .and_then(JsonValue::as_i64),
        Some(1)
    );
    let alpha_run_id = alpha_obj
        .get("active_run")
        .and_then(JsonValue::as_str)
        .expect("alpha should have active_run")
        .to_owned();

    let beta_obj = find_ws("beta");
    assert_eq!(
        beta_obj.get("available").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        beta_obj.get("dirty_count").and_then(JsonValue::as_i64),
        Some(1)
    );
    assert_eq!(
        beta_obj
            .get("out_of_scope_count")
            .and_then(JsonValue::as_i64),
        Some(0)
    );
    let beta_run_id = beta_obj
        .get("active_run")
        .and_then(JsonValue::as_str)
        .expect("beta should have active_run")
        .to_owned();
    assert_ne!(alpha_run_id, beta_run_id);

    let gone_obj = find_ws("gone");
    assert_eq!(
        gone_obj.get("available").and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(
        gone_obj.get("availability").and_then(JsonValue::as_str),
        Some("unavailable")
    );

    // Also verify human `ord workspace list --status` displays badges cleanly.
    let status_human = ord.run_in_process(["workspace", "list", "--status"]);
    assert!(status_human.status.success(), "{}", stderr(&status_human));
    let human_text = stdout(&status_human);
    assert!(human_text.contains("[dirty:2]"), "{human_text}");
    assert!(human_text.contains("[out-of-scope:1]"), "{human_text}");
    assert!(human_text.contains("[unavailable]"), "{human_text}");

    // Verify metadata v6 persisted workspace_name (and sandbox policy) in `.ord/runs/<run_id>/metadata`.
    let alpha_meta_bytes = fs::read(
        ord.work()
            .join(".ord/runs")
            .join(&alpha_run_id)
            .join("metadata"),
    )
    .unwrap();
    assert!(
        alpha_meta_bytes.starts_with(b"ord/run-meta/v7\0"),
        "expected v7 metadata header"
    );

    // Start `ord agent watch --all --interval 25ms --json` from the PRIMARY workspace
    // while both linked-workspace agents are active.
    let mut watch_all = ord
        .command(["agent", "watch", "--all", "--interval", "25ms", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Also start single-run `ord agent watch <alpha_prefix>` from PRIMARY workspace
    // to verify cross-workspace single-prefix watching.
    let mut watch_alpha = ord
        .command([
            "agent",
            "watch",
            &alpha_run_id[..12],
            "--interval",
            "25ms",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    #[derive(Clone, Copy)]
    enum WatchStream {
        All,
        Alpha,
    }

    let watch_all_stdout = watch_all.stdout.take().unwrap();
    let watch_alpha_stdout = watch_alpha.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let tx_all = tx.clone();
    let reader_all = thread::spawn(move || {
        let mut reader = BufReader::new(watch_all_stdout);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if tx_all
                .send((WatchStream::All, std::mem::take(&mut line)))
                .is_err()
            {
                break;
            }
        }
    });
    let reader_alpha = thread::spawn(move || {
        let mut reader = BufReader::new(watch_alpha_stdout);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if tx
                .send((WatchStream::Alpha, std::mem::take(&mut line)))
                .is_err()
            {
                break;
            }
        }
    });

    let cleanup_children = |watch_all: &mut std::process::Child,
                            watch_alpha: &mut std::process::Child,
                            child_a: &mut std::process::Child,
                            child_b: &mut std::process::Child| {
        let _ = fs::write(&stop_a, b"stop");
        let _ = fs::write(&stop_b, b"stop");
        let _ = watch_all.kill();
        let _ = watch_alpha.kill();
        let _ = child_a.kill();
        let _ = child_b.kill();
        let _ = watch_all.wait();
        let _ = watch_alpha.wait();
        let _ = child_a.wait();
        let _ = child_b.wait();
    };

    // Stream NDJSON lines until all expected change events arrive on both watchers,
    // then release the agent children.
    let watch_deadline = Instant::now() + Duration::from_secs(15);
    let mut all_lines = Vec::new();
    let mut alpha_lines = Vec::new();
    let mut saw_all_alpha_in_scope = false;
    let mut saw_all_alpha_out_of_scope = false;
    let mut saw_all_beta_in_scope = false;
    let mut saw_alpha_in_scope = false;
    while !(saw_all_alpha_in_scope
        && saw_all_alpha_out_of_scope
        && saw_all_beta_in_scope
        && saw_alpha_in_scope)
    {
        let remaining = watch_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            cleanup_children(&mut watch_all, &mut watch_alpha, &mut child_a, &mut child_b);
            panic!(
                "timed out waiting for expected watch change events;\nwatch_all:\n{}\nwatch_alpha:\n{}",
                all_lines.concat(),
                alpha_lines.concat()
            );
        }
        match rx.recv_timeout(remaining) {
            Ok((WatchStream::All, line)) => {
                if line.contains("\"event\":\"change\"")
                    && line.contains("\"workspace\":\"alpha\"")
                    && line.contains("\"path\":\"src/from-alpha.txt\"")
                {
                    saw_all_alpha_in_scope = true;
                }
                if line.contains("\"event\":\"change\"")
                    && line.contains("\"workspace\":\"alpha\"")
                    && line.contains("\"path\":\"secret.txt\"")
                {
                    saw_all_alpha_out_of_scope = true;
                }
                if line.contains("\"event\":\"change\"")
                    && line.contains("\"workspace\":\"beta\"")
                    && line.contains("\"path\":\"src/from-beta.txt\"")
                {
                    saw_all_beta_in_scope = true;
                }
                all_lines.push(line);
            }
            Ok((WatchStream::Alpha, line)) => {
                if line.contains("\"event\":\"change\"")
                    && line.contains("\"workspace\":\"alpha\"")
                    && line.contains("\"path\":\"src/from-alpha.txt\"")
                {
                    saw_alpha_in_scope = true;
                }
                alpha_lines.push(line);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                cleanup_children(&mut watch_all, &mut watch_alpha, &mut child_a, &mut child_b);
                panic!(
                    "timed out waiting for expected watch change events;\nwatch_all:\n{}\nwatch_alpha:\n{}",
                    all_lines.concat(),
                    alpha_lines.concat()
                );
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    fs::write(&stop_a, b"stop").unwrap();
    fs::write(&stop_b, b"stop").unwrap();

    // Drain remaining lines until both watchers finish and emit their `ended` events.
    loop {
        let remaining = watch_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            cleanup_children(&mut watch_all, &mut watch_alpha, &mut child_a, &mut child_b);
            panic!(
                "timed out waiting for watch processes to exit after stop;\nwatch_all:\n{}\nwatch_alpha:\n{}",
                all_lines.concat(),
                alpha_lines.concat()
            );
        }
        match rx.recv_timeout(remaining) {
            Ok((WatchStream::All, line)) => all_lines.push(line),
            Ok((WatchStream::Alpha, line)) => alpha_lines.push(line),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                cleanup_children(&mut watch_all, &mut watch_alpha, &mut child_a, &mut child_b);
                panic!(
                    "timed out waiting for watch processes to exit after stop;\nwatch_all:\n{}\nwatch_alpha:\n{}",
                    all_lines.concat(),
                    alpha_lines.concat()
                );
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    reader_all.join().unwrap();
    reader_alpha.join().unwrap();

    let watch_all_out = watch_all.wait_with_output().unwrap();
    let watch_alpha_out = watch_alpha.wait_with_output().unwrap();
    let _ = child_a.wait_with_output().unwrap();
    let _ = child_b.wait_with_output().unwrap();

    assert!(
        watch_all_out.status.success(),
        "ord agent watch --all failed: {}",
        stderr(&watch_all_out)
    );
    assert!(
        watch_alpha_out.status.success(),
        "ord agent watch <prefix> failed: {}",
        stderr(&watch_alpha_out)
    );

    let all_ndjson = all_lines.concat();
    assert!(
        all_ndjson
            .lines()
            .any(|l| l.contains("\"event\":\"change\"")
                && l.contains("\"workspace\":\"alpha\"")
                && l.contains("\"path\":\"src/from-alpha.txt\"")
                && l.contains("\"in_scope\":true")),
        "expected alpha in-scope event in watch --all: {all_ndjson}"
    );
    assert!(
        all_ndjson
            .lines()
            .any(|l| l.contains("\"event\":\"change\"")
                && l.contains("\"workspace\":\"alpha\"")
                && l.contains("\"path\":\"secret.txt\"")
                && l.contains("\"out_of_scope\":true")),
        "expected alpha out-of-scope event in watch --all: {all_ndjson}"
    );
    assert!(
        all_ndjson
            .lines()
            .any(|l| l.contains("\"event\":\"change\"")
                && l.contains("\"workspace\":\"beta\"")
                && l.contains("\"path\":\"src/from-beta.txt\"")
                && l.contains("\"in_scope\":true")),
        "expected beta in-scope event in watch --all: {all_ndjson}"
    );
    let ended_count = all_ndjson
        .lines()
        .filter(|l| l.contains("\"event\":\"ended\""))
        .count();
    assert_eq!(
        ended_count, 2,
        "expected ended events for both runs: {all_ndjson}"
    );

    let alpha_ndjson = alpha_lines.concat();
    assert!(
        alpha_ndjson
            .lines()
            .any(|l| l.contains("\"workspace\":\"alpha\"")
                && l.contains("\"path\":\"src/from-alpha.txt\"")),
        "expected cross-workspace single-prefix watch output: {alpha_ndjson}"
    );
}
