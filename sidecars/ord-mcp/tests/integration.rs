//! End-to-end stdio integration tests for `ord-mcp` against a real `.ord` repository.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("ord-mcp-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn ord_binary() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("sidecars/ord-mcp is two levels below repo root");
    let exe_name = if cfg!(windows) { "ord.exe" } else { "ord" };
    let debug_bin = repo_root.join("target").join("debug").join(exe_name);
    assert!(
        debug_bin.is_file(),
        "expected built ord binary at {} (run `cargo build --locked -p pqvcs-cli --bin ord`)",
        debug_bin.display()
    );
    debug_bin
}

fn ord_mcp_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ord-mcp"))
}

fn run_ord(ord: &Path, cwd: &Path, key_dir: &Path, args: &[&str]) -> String {
    let out = Command::new(ord)
        .current_dir(cwd)
        .env("PQVCS_KEY_DIR", key_dir)
        .args(args)
        .output()
        .expect("spawn ord");
    assert!(
        out.status.success(),
        "ord {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

struct McpSession {
    child: Child,
    stdin: Option<std::process::ChildStdin>,
    stdout: BufReader<std::process::ChildStdout>,
}

impl McpSession {
    fn spawn(ord_bin: &Path, repo_dir: &Path, extra_env: &[(&str, &str)]) -> Self {
        let mut cmd = Command::new(ord_mcp_binary());
        cmd.arg("--repo")
            .arg(repo_dir)
            .arg("--ord-bin")
            .arg(ord_bin)
            .arg("--lock-timeout")
            .arg("5s")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn ord-mcp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Self {
            child,
            stdin: Some(stdin),
            stdout,
        }
    }

    fn send(&mut self, msg: &Value) {
        let line = serde_json::to_string(msg).expect("serialize request");
        let stdin = self.stdin.as_mut().expect("stdin still open");
        writeln!(stdin, "{line}").expect("write stdin");
        stdin.flush().expect("flush stdin");
    }

    fn recv(&mut self) -> Value {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read stdout");
        assert!(n > 0, "unexpected EOF from ord-mcp stdout");
        serde_json::from_str(line.trim()).expect("valid JSON-RPC frame on stdout")
    }

    fn close_and_wait(mut self) -> (std::process::ExitStatus, String) {
        drop(self.stdin.take());
        let status = self.child.wait().expect("wait ord-mcp");
        let mut stderr_str = String::new();
        if let Some(mut stderr) = self.child.stderr.take() {
            use std::io::Read;
            let _ = stderr.read_to_string(&mut stderr_str);
        }
        (status, stderr_str)
    }
}

fn parse_tool_payload(resp: &Value) -> (Value, bool) {
    let result = resp.get("result").expect("JSON-RPC result");
    let is_error = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let text = result["content"][0]["text"]
        .as_str()
        .expect("text content in tool result");
    let parsed: Value = serde_json::from_str(text).expect("structured JSON inside tool text");
    (parsed, is_error)
}

#[test]
fn stdio_lifecycle_tools_list_reads_and_writes_against_real_repo() {
    let ord = ord_binary();
    let base = unique_temp_dir("e2e");
    let repo = base.join("repo");
    let key_dir = base.join("keys");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&key_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("hello.txt"), "hello world\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "initial commit"]);

    let key_dir_str = key_dir.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn(&ord, &repo, &[("PQVCS_KEY_DIR", &key_dir_str)]);

    // 1. initialize
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "test-client", "version": "0.1.0" }
        }
    }));
    let init_resp = mcp.recv();
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "ord-mcp");
    assert!(
        init_resp["result"]["capabilities"]["resources"].is_object(),
        "expected capabilities.resources to be advertised: {init_resp}"
    );

    // 2. notifications/initialized
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }));

    // 3. tools/list — verify valid JSON Schema + explicit annotations
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list"
    }));
    let list_resp = mcp.recv();
    assert_eq!(list_resp["id"], 2);
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_eq!(tools.len(), 19);
    for tool in tools {
        assert!(tool["name"].as_str().is_some());
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert!(tool["inputSchema"]["properties"].is_object());
        let ann = &tool["annotations"];
        assert!(ann["readOnlyHint"].is_boolean());
        assert!(ann["destructiveHint"].is_boolean());
        assert!(ann["idempotentHint"].is_boolean());
        assert_eq!(ann["openWorldHint"], false);
    }

    // 4. Read-only tool calls
    for (id, name, args) in [
        (10, "ord_status", json!({})),
        (11, "ord_log", json!({ "limit": 5 })),
        (12, "ord_diff", json!({})),
        (13, "ord_show", json!({ "revision": "@-", "stat": true })),
        (14, "ord_branch_list", json!({})),
        (15, "ord_agent_list", json!({})),
        (16, "ord_doctor", json!({})),
        (17, "ord_verify", json!({})),
        (18, "ord_rehearse_plan", json!({ "base": "@-" })),
        (
            19,
            "ord_context",
            json!({ "max_bytes": 16384, "log_limit": 5 }),
        ),
    ] {
        mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        }));
        let resp = mcp.recv();
        assert_eq!(resp["id"], id);
        let (payload, is_error) = parse_tool_payload(&resp);
        assert!(
            !is_error,
            "expected {name} to succeed, got error: {payload}"
        );
        assert_eq!(payload["schema"], "ordinality.cli.v1");
        assert_eq!(payload["ok"], true);
        if name == "ord_context" {
            assert_eq!(payload["command"], "context");
            assert!(payload["data"]["budget"]["used_bytes"].as_u64().unwrap() <= 16384);
            for section in [
                "status",
                "diffstat",
                "branches",
                "log",
                "agent",
                "workspaces",
            ] {
                assert!(
                    payload["data"].get(section).is_some(),
                    "missing section {section} in ord_context response: {payload}"
                );
            }
        }
    }

    // 4b. resources/list & resources/read for ord://context
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 190,
        "method": "resources/list"
    }));
    let res_list = mcp.recv();
    assert_eq!(res_list["id"], 190);
    let resources = res_list["result"]["resources"]
        .as_array()
        .expect("resources array");
    assert!(
        resources
            .iter()
            .any(|r| r["uri"] == "ord://context" && r["mimeType"] == "application/json"),
        "expected ord://context resource in resources/list: {res_list}"
    );

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 191,
        "method": "resources/read",
        "params": { "uri": "ord://context" }
    }));
    let res_read = mcp.recv();
    assert_eq!(res_read["id"], 191);
    let contents = res_read["result"]["contents"]
        .as_array()
        .expect("contents array");
    assert_eq!(contents.len(), 1);
    assert_eq!(contents[0]["uri"], "ord://context");
    assert_eq!(contents[0]["mimeType"], "application/json");
    let ctx_text = contents[0]["text"].as_str().expect("resource text");
    let ctx_payload: Value = serde_json::from_str(ctx_text).expect("valid JSON packet");
    assert_eq!(ctx_payload["schema"], "ordinality.cli.v1");
    assert_eq!(ctx_payload["command"], "context");
    assert_eq!(ctx_payload["ok"], true);
    assert!(ctx_payload["data"]["budget"]["max_bytes"]
        .as_u64()
        .is_some());

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 192,
        "method": "resources/read",
        "params": { "uri": "ord://nonexistent" }
    }));
    let res_missing = mcp.recv();
    assert_eq!(res_missing["id"], 192);
    assert_eq!(res_missing["error"]["code"], -32002);

    // 5. Write tool calls: ord_save, ord_describe, ord_branch_create, ord_switch, ord_undo, ord_redo
    fs::write(repo.join("hello.txt"), "hello world\nsecond line\n").unwrap();
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/call",
        "params": { "name": "ord_save", "arguments": { "message": "mcp saved edit" } }
    }));
    let (save_payload, save_err) = parse_tool_payload(&mcp.recv());
    assert!(!save_err, "ord_save failed: {save_payload}");
    assert_eq!(save_payload["ok"], true);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 21,
        "method": "tools/call",
        "params": { "name": "ord_describe", "arguments": { "revision": "@-", "message": "mcp described edit" } }
    }));
    let (desc_payload, desc_err) = parse_tool_payload(&mcp.recv());
    assert!(!desc_err, "ord_describe failed: {desc_payload}");
    assert_eq!(desc_payload["ok"], true);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 22,
        "method": "tools/call",
        "params": { "name": "ord_branch_create", "arguments": { "name": "feature-mcp" } }
    }));
    let (br_payload, br_err) = parse_tool_payload(&mcp.recv());
    assert!(!br_err, "ord_branch_create failed: {br_payload}");
    assert_eq!(br_payload["ok"], true);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 23,
        "method": "tools/call",
        "params": { "name": "ord_switch", "arguments": { "target": "feature-mcp" } }
    }));
    let (sw_payload, sw_err) = parse_tool_payload(&mcp.recv());
    assert!(!sw_err, "ord_switch failed: {sw_payload}");
    assert_eq!(sw_payload["ok"], true);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 24,
        "method": "tools/call",
        "params": { "name": "ord_undo", "arguments": {} }
    }));
    let (undo_payload, undo_err) = parse_tool_payload(&mcp.recv());
    assert!(!undo_err, "ord_undo failed: {undo_payload}");
    assert_eq!(undo_payload["ok"], true);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 25,
        "method": "tools/call",
        "params": { "name": "ord_redo", "arguments": {} }
    }));
    let (redo_payload, redo_err) = parse_tool_payload(&mcp.recv());
    assert!(!redo_err, "ord_redo failed: {redo_payload}");
    assert_eq!(redo_payload["ok"], true);

    let (status, _stderr) = mcp.close_and_wait();
    assert!(status.success());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn failing_ord_command_returns_structured_cli_v1_error_with_hint() {
    let ord = ord_binary();
    let base = unique_temp_dir("missing-repo");
    let not_a_repo = base.join("empty");
    fs::create_dir_all(&not_a_repo).unwrap();

    let mut mcp = McpSession::spawn(&ord, &not_a_repo, &[]);
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": "err-1",
        "method": "tools/call",
        "params": { "name": "ord_status", "arguments": {} }
    }));
    let resp = mcp.recv();
    assert_eq!(resp["id"], "err-1");
    let (payload, is_error) = parse_tool_payload(&resp);
    assert!(is_error, "expected isError: true");
    assert_eq!(payload["schema"], "ordinality.cli.v1");
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["error"]["kind"], "no_repository");
    assert!(payload["error"]["message"]
        .as_str()
        .is_some_and(|m| !m.is_empty()));
    assert!(payload["error"]["hint"]
        .as_str()
        .is_some_and(|h| h.contains("ord init")));

    let (status, _) = mcp.close_and_wait();
    assert!(status.success());
    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
fn process_is_alive(pid: u32) -> bool {
    // `kill -0 <pid>` returns 0 if process exists and is not yet reaped.
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(unix)]
fn wait_for_pid_file(path: &Path, timeout: Duration) -> u32 {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(path)
            && let Ok(pid) = text.trim().parse::<u32>()
        {
            return pid;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for pid file {}", path.display());
}

#[cfg(unix)]
fn wait_until_dead(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !process_is_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    !process_is_alive(pid)
}

#[cfg(unix)]
#[test]
fn cancellation_and_stdin_eof_terminate_and_reap_child_processes() {
    use std::os::unix::fs::PermissionsExt;

    let base = unique_temp_dir("cancel");
    let pid_file_1 = base.join("child1.pid");
    let pid_file_2 = base.join("child2.pid");
    let fake_ord = base.join("fake-ord.sh");

    fs::write(
        &fake_ord,
        "#!/bin/sh\necho $$ > \"$FAKE_ORD_PID_FILE\"\nexec sleep 60\n",
    )
    .unwrap();
    fs::set_permissions(&fake_ord, fs::Permissions::from_mode(0o755)).unwrap();

    // Case 1: explicit notifications/cancelled terminates and reaps the child.
    let pid1_str = pid_file_1.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn(&fake_ord, &base, &[("FAKE_ORD_PID_FILE", &pid1_str)]);
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": { "name": "ord_status", "arguments": {} }
    }));
    let child_pid_1 = wait_for_pid_file(&pid_file_1, Duration::from_secs(5));
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": 99, "reason": "user aborted" }
    }));
    assert!(
        wait_until_dead(child_pid_1, Duration::from_secs(5)),
        "child process {child_pid_1} survived cancellation"
    );

    // Server remains healthy and responsive after cancellation.
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 100,
        "method": "ping"
    }));
    let ping_resp = mcp.recv();
    assert_eq!(ping_resp["id"], 100);
    let (status1, _) = mcp.close_and_wait();
    assert!(status1.success());

    // Case 2: closing stdin (EOF) terminates and reaps in-flight child processes.
    let pid2_str = pid_file_2.to_string_lossy().into_owned();
    let mut mcp2 = McpSession::spawn(&fake_ord, &base, &[("FAKE_ORD_PID_FILE", &pid2_str)]);
    mcp2.send(&json!({
        "jsonrpc": "2.0",
        "id": 200,
        "method": "tools/call",
        "params": { "name": "ord_status", "arguments": {} }
    }));
    let child_pid_2 = wait_for_pid_file(&pid_file_2, Duration::from_secs(5));
    let (status2, _) = mcp2.close_and_wait();
    assert!(status2.success());
    assert!(
        wait_until_dead(child_pid_2, Duration::from_secs(5)),
        "child process {child_pid_2} survived stdin EOF"
    );

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn delegated_agent_env_signs_ord_save_without_prompts_or_secret_leaks() {
    use std::os::unix::fs::PermissionsExt;

    let ord = ord_binary();
    let base = unique_temp_dir("delegated");
    let repo = base.join("repo");
    let key_dir = base.join("keys");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&key_dir).unwrap();
    fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).unwrap();

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("notes.txt"), "initial\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "initial commit"]);

    // Helper script run inside `ord agent` that modifies notes.txt and drives ord-mcp
    // over stdio, keeping stdin open until the JSON-RPC response arrives.
    let driver = base.join("agent-driver.py");
    let mcp_out = base.join("mcp-stdout.jsonl");
    let mcp_err = base.join("mcp-stderr.log");
    let key_capture = base.join("agent-key-value.txt");
    let script = format!(
        r#"import json, os, pathlib, subprocess, sys

pathlib.Path({key_capture:?}).write_text(os.environ.get("ORD_AGENT_KEY", ""))
with open(os.path.join({repo:?}, "notes.txt"), "a", encoding="utf-8") as f:
    f.write("delegated edit\n")

proc = subprocess.Popen(
    [{mcp_bin:?}, "--repo", {repo:?}, "--ord-bin", {ord_bin:?}, "--lock-timeout", "5s"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
)
req = json.dumps({{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {{"name": "ord_save", "arguments": {{"message": "delegated mcp save"}}}},
}})
proc.stdin.write(req + "\n")
proc.stdin.flush()
resp_line = proc.stdout.readline()
proc.stdin.close()
stderr_text = proc.stderr.read()
rc = proc.wait()
pathlib.Path({mcp_out:?}).write_text(resp_line)
pathlib.Path({mcp_err:?}).write_text(stderr_text)
sys.exit(rc)
"#,
        key_capture = key_capture.to_str().unwrap(),
        repo = repo.to_str().unwrap(),
        mcp_bin = ord_mcp_binary().to_str().unwrap(),
        ord_bin = ord.to_str().unwrap(),
        mcp_out = mcp_out.to_str().unwrap(),
        mcp_err = mcp_err.to_str().unwrap(),
    );
    fs::write(&driver, script).unwrap();

    run_ord(
        &ord,
        &repo,
        &key_dir,
        &[
            "agent",
            "--name",
            "mcp-agent",
            "-m",
            "delegated mcp run",
            "--",
            "python3",
            driver.to_str().unwrap(),
        ],
    );

    let stdout_text = fs::read_to_string(&mcp_out).expect("read mcp stdout");
    let stderr_text = fs::read_to_string(&mcp_err).expect("read mcp stderr");
    let captured_key = fs::read_to_string(&key_capture).expect("read captured key");
    assert!(
        !captured_key.is_empty(),
        "ORD_AGENT_KEY must be set by ord agent"
    );
    assert!(
        !stdout_text.contains(&captured_key),
        "ORD_AGENT_KEY leaked to stdout!"
    );
    assert!(
        !stderr_text.contains(&captured_key),
        "ORD_AGENT_KEY leaked to stderr!"
    );

    let resp: Value = serde_json::from_str(stdout_text.trim()).expect("valid JSON-RPC response");
    let (payload, is_error) = parse_tool_payload(&resp);
    assert!(!is_error, "delegated ord_save failed: {payload}");
    assert_eq!(payload["ok"], true);

    // Verify via `ord agent list --json` that the run recorded operations.
    let agent_list_json = run_ord(&ord, &repo, &key_dir, &["agent", "list", "--json"]);
    let agent_list: Value = serde_json::from_str(agent_list_json.trim()).unwrap();
    let runs = agent_list["data"]["runs"].as_array().expect("runs array");
    assert_eq!(runs.len(), 1);
    assert!(
        runs[0]["workload"]
            .as_str()
            .is_some_and(|w| w.contains("mcp-agent")),
        "expected workload containing mcp-agent, got {}",
        runs[0]
    );
    assert!(
        runs[0]["operations"].as_u64().unwrap_or(0) >= 1,
        "expected delegated run to record at least 1 signed operation, got {}",
        runs[0]
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn large_ord_diff_exceeding_stdout_budget_returns_structured_budget_exceeded_error() {
    use ord_mcp::client::OrdClient;
    use ord_mcp::server::McpServer;

    let ord = ord_binary();
    let base = unique_temp_dir("budget_exceeded");
    let repo = base.join("repo");
    let key_dir = base.join("keys");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&key_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    // Create a ~64 KiB file so `ord diff --json` exceeds a 4 KiB stdout cap.
    let line = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\n";
    let content = line.repeat(1000);
    fs::write(repo.join("large.txt"), &content).unwrap();

    let client = OrdClient::new(ord, repo.clone(), "10s".to_owned()).with_max_stdout_bytes(4096);
    let server = McpServer::new(client);

    struct SharedWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct ChannelReader {
        rx: std::sync::mpsc::Receiver<Vec<u8>>,
        cur: std::io::Cursor<Vec<u8>>,
    }
    impl std::io::Read for ChannelReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            loop {
                let n = self.cur.read(buf)?;
                if n > 0 {
                    return Ok(n);
                }
                match self.rx.recv() {
                    Ok(chunk) => self.cur = std::io::Cursor::new(chunk),
                    Err(_) => return Ok(0),
                }
            }
        }
    }

    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let output_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let writer = SharedWriter(std::sync::Arc::clone(&output_buf));
    let reader = std::io::BufReader::new(ChannelReader {
        rx,
        cur: std::io::Cursor::new(Vec::new()),
    });

    let server_handle = std::thread::spawn(move || server.run(reader, writer));

    for msg in [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "0.1.0" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "ord_diff", "arguments": {} }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "ord_diff", "arguments": { "stat": true } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "ord_context", "arguments": { "max_bytes": 2048 } }
        }),
    ] {
        let mut line = serde_json::to_string(&msg).unwrap();
        line.push('\n');
        tx.send(line.into_bytes()).unwrap();
    }

    // Wait until all 4 JSON-RPC responses (ids 1, 2, 3, 4) have been written.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let count = {
            let bytes = output_buf.lock().unwrap();
            bytes.iter().filter(|&&b| b == b'\n').count()
        };
        if count >= 4 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for MCP responses"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    drop(tx);
    server_handle.join().unwrap().expect("server run");

    let output = output_buf.lock().unwrap().clone();
    let responses: Vec<Value> = String::from_utf8(output)
        .expect("utf8 output")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid json-rpc response"))
        .collect();

    let diff_resp = responses
        .iter()
        .find(|r| r["id"] == 2)
        .expect("ord_diff response");
    let (payload, is_error) = parse_tool_payload(diff_resp);
    assert!(is_error, "expected budget_exceeded error, got: {payload}");
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["error"]["kind"], "budget_exceeded");
    let hint = payload["error"]["hint"]
        .as_str()
        .expect("budget_exceeded must include recovery hint");
    assert!(
        hint.contains("ord_context") && hint.contains("stat"),
        "expected recovery hint to advise ord_context and stat: true, got: {hint}"
    );

    let stat_resp = responses
        .iter()
        .find(|r| r["id"] == 3)
        .expect("ord_diff stat response");
    let (stat_payload, stat_err) = parse_tool_payload(stat_resp);
    assert!(!stat_err, "expected stat: true to succeed: {stat_payload}");
    assert_eq!(stat_payload["ok"], true);

    let ctx_resp = responses
        .iter()
        .find(|r| r["id"] == 4)
        .expect("ord_context response");
    let (ctx_payload, ctx_err) = parse_tool_payload(ctx_resp);
    assert!(!ctx_err, "expected ord_context to succeed: {ctx_payload}");
    assert_eq!(ctx_payload["ok"], true);
    assert!(
        ctx_payload["data"]["budget"]["used_bytes"]
            .as_u64()
            .unwrap()
            <= 2048
    );

    let _ = fs::remove_dir_all(&base);
}
