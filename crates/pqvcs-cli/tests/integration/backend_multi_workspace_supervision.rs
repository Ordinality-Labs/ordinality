//! End-to-end integration tests for multi-workspace `ord agent watch` (`--all` and
//! cross-workspace `<prefix>`), `RunMetadata` v3 `workspace_name` persistence,
//! `ord workspace list --status`, and graceful `unavailable` workspace handling.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use pqvcs_cli::test_env::EnvGuard;
use pqvcs_cli_agent::commands::agent::test_hook::{AgentChildGuard, AgentChildOutcome};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};
use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonValue, LeadingZeroPolicy, NumberMode, ParseOptions,
    SurrogatePolicy,
};

use crate::backend_agent::{init_repository, ord_with_private_key_dir};

fn bind_ord_env(key_dir: &Path, sign_key_dir: &Path, config_home: &Path) -> EnvGuard {
    let mut env = EnvGuard::new();
    env.remove("ORD_DEVICE_KEY_DIR");
    env.set("PQVCS_KEY_DIR", key_dir);
    env.set("PQVCS_SIGN_KEY_DIR", sign_key_dir);
    env.set("ORD_CONFIG_HOME", config_home);
    env.remove("ORD_AGENT_RUN");
    env.remove("ORD_AGENT_KEY");
    env
}

fn spawn_ws_agent(
    ord: &OrdHarness,
    ws_dir: &Path,
    extra_args: &[&str],
    allowed_file: &str,
    denied_file: Option<&str>,
) -> (
    mpsc::Receiver<()>,
    mpsc::Sender<()>,
    thread::JoinHandle<pqvcs_cli::InProcessOutput>,
) {
    let key_dir = ord.key_dir().to_path_buf();
    let sign_key_dir = ord.sign_key_dir().to_path_buf();
    let config_home = ord.dir().join("config-home");
    let ws_dir = ws_dir.to_path_buf();
    let extra_args: Vec<String> = extra_args.iter().map(|s| (*s).to_owned()).collect();
    let allowed_file = allowed_file.to_owned();
    let denied_file = denied_file.map(ToOwned::to_owned);
    let (ready_tx, ready_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = mpsc::channel();

    let handle = thread::spawn(move || {
        let _env = bind_ord_env(&key_dir, &sign_key_dir, &config_home);
        let _guard = AgentChildGuard::install(move |ctx| {
            let allowed_path = ctx.work_dir.join(&allowed_file);
            if let Some(parent) = allowed_path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&allowed_path, b"live workspace edit\n").unwrap();
            if let Some(denied) = &denied_file {
                fs::write(ctx.work_dir.join(denied), b"out of scope edit\n").unwrap();
            }
            let _ = ready_tx.send(());
            let _ = stop_rx.recv_timeout(Duration::from_secs(20));
            AgentChildOutcome::exit(0)
        });
        let mut args: Vec<String> = vec!["agent".to_owned()];
        args.extend(extra_args);
        args.push("--".to_owned());
        args.push("in-process-ws-agent".to_owned());
        pqvcs_cli::run_in_process(&ws_dir, args.iter().map(OsStr::new))
    });

    (ready_rx, stop_tx, handle)
}

type SharedBuf = Arc<Mutex<Vec<u8>>>;

fn spawn_in_process_watch(
    ord: &OrdHarness,
    args: Vec<String>,
) -> (SharedBuf, SharedBuf, thread::JoinHandle<i32>) {
    let key_dir = ord.key_dir().to_path_buf();
    let sign_key_dir = ord.sign_key_dir().to_path_buf();
    let config_home = ord.dir().join("config-home");
    let work_dir = ord.work().to_path_buf();
    let stdout_shared = Arc::new(Mutex::new(Vec::<u8>::new()));
    let stderr_shared = Arc::new(Mutex::new(Vec::<u8>::new()));
    let stdout_buf = Arc::clone(&stdout_shared);
    let stderr_buf = Arc::clone(&stderr_shared);
    let handle = thread::spawn(move || {
        let _env = bind_ord_env(&key_dir, &sign_key_dir, &config_home);
        pqvcs_cli::run_in_process_with_buffers(
            &work_dir,
            args.iter().map(OsStr::new),
            stdout_buf,
            stderr_buf,
        )
    });
    (stdout_shared, stderr_shared, handle)
}

fn snapshot_buffer(buf: &Arc<Mutex<Vec<u8>>>) -> String {
    String::from_utf8_lossy(&buf.lock().unwrap_or_else(|e| e.into_inner())).into_owned()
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

    // Start two concurrent scoped agent runs in linked workspaces `alpha` and `beta`.
    let (ready_a, stop_a, child_a) = spawn_ws_agent(
        &ord,
        &ws_a,
        &["--scope", "src/**", "--on-scope-violation", "keep"],
        "src/from-alpha.txt",
        Some("secret.txt"),
    );
    let (ready_b, stop_b, child_b) = spawn_ws_agent(
        &ord,
        &ws_b,
        &["--scope", "src/**", "--on-scope-violation", "keep"],
        "src/from-beta.txt",
        None,
    );

    ready_a
        .recv_timeout(Duration::from_secs(12))
        .expect("timed out waiting for alpha agent ready");
    ready_b
        .recv_timeout(Duration::from_secs(12))
        .expect("timed out waiting for beta agent ready");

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
    let (watch_all_out_buf, watch_all_err_buf, watch_all) = spawn_in_process_watch(
        &ord,
        vec![
            "agent".to_owned(),
            "watch".to_owned(),
            "--all".to_owned(),
            "--interval".to_owned(),
            "25ms".to_owned(),
            "--json".to_owned(),
        ],
    );

    // Also start single-run `ord agent watch <alpha_prefix>` from PRIMARY workspace
    // to verify cross-workspace single-prefix watching.
    let (watch_alpha_out_buf, watch_alpha_err_buf, watch_alpha) = spawn_in_process_watch(
        &ord,
        vec![
            "agent".to_owned(),
            "watch".to_owned(),
            alpha_run_id[..12].to_owned(),
            "--interval".to_owned(),
            "25ms".to_owned(),
            "--json".to_owned(),
        ],
    );

    // Poll the shared NDJSON buffers until all expected change events arrive on both watchers,
    // then release the agent children.
    let watch_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let all_ndjson = snapshot_buffer(&watch_all_out_buf);
        let alpha_ndjson = snapshot_buffer(&watch_alpha_out_buf);
        let saw_all_alpha_in_scope = all_ndjson.lines().any(|line| {
            line.contains("\"event\":\"change\"")
                && line.contains("\"workspace\":\"alpha\"")
                && line.contains("\"path\":\"src/from-alpha.txt\"")
        });
        let saw_all_alpha_out_of_scope = all_ndjson.lines().any(|line| {
            line.contains("\"event\":\"change\"")
                && line.contains("\"workspace\":\"alpha\"")
                && line.contains("\"path\":\"secret.txt\"")
        });
        let saw_all_beta_in_scope = all_ndjson.lines().any(|line| {
            line.contains("\"event\":\"change\"")
                && line.contains("\"workspace\":\"beta\"")
                && line.contains("\"path\":\"src/from-beta.txt\"")
        });
        let saw_alpha_in_scope = alpha_ndjson.lines().any(|line| {
            line.contains("\"event\":\"change\"")
                && line.contains("\"workspace\":\"alpha\"")
                && line.contains("\"path\":\"src/from-alpha.txt\"")
        });
        if saw_all_alpha_in_scope
            && saw_all_alpha_out_of_scope
            && saw_all_beta_in_scope
            && saw_alpha_in_scope
        {
            break;
        }
        if Instant::now() >= watch_deadline {
            let _ = stop_a.send(());
            let _ = stop_b.send(());
            panic!(
                "timed out waiting for expected watch change events;\nwatch_all:\n{all_ndjson}\nwatch_alpha:\n{alpha_ndjson}"
            );
        }
        thread::sleep(Duration::from_millis(10));
    }

    let _ = stop_a.send(());
    let _ = stop_b.send(());

    let watch_all_code = watch_all.join().unwrap();
    let watch_alpha_code = watch_alpha.join().unwrap();
    let _ = child_a.join().unwrap();
    let _ = child_b.join().unwrap();

    assert_eq!(
        watch_all_code,
        0,
        "ord agent watch --all failed: {}",
        snapshot_buffer(&watch_all_err_buf)
    );
    assert_eq!(
        watch_alpha_code,
        0,
        "ord agent watch <prefix> failed: {}",
        snapshot_buffer(&watch_alpha_err_buf)
    );

    let all_ndjson = snapshot_buffer(&watch_all_out_buf);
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

    let alpha_ndjson = snapshot_buffer(&watch_alpha_out_buf);
    assert!(
        alpha_ndjson
            .lines()
            .any(|l| l.contains("\"workspace\":\"alpha\"")
                && l.contains("\"path\":\"src/from-alpha.txt\"")),
        "expected cross-workspace single-prefix watch output: {alpha_ndjson}"
    );
}
