//! End-to-end stdio integration tests for MCP 2025-06-18 roots discovery,
//! resource subscriptions (`resources/subscribe` + `notifications/resources/updated`),
//! and progress notifications (`_meta.progressToken` + `notifications/progress`).

#[allow(dead_code)]
mod common;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use serde_json::{json, Value};

use common::{
    init_repo_and_keys, ord_binary, ord_mcp_binary, parse_tool_payload, run_ord, unique_temp_dir,
};
use ord_mcp::roots::path_to_file_uri;

struct RawMcpSession {
    child: Child,
    stdin: Option<std::process::ChildStdin>,
    stdout: BufReader<std::process::ChildStdout>,
}

impl RawMcpSession {
    fn spawn(ord_bin: &Path, cwd: &Path, extra_args: &[&str], extra_env: &[(&str, &str)]) -> Self {
        let mut cmd = Command::new(ord_mcp_binary());
        cmd.current_dir(cwd)
            .arg("--ord-bin")
            .arg(ord_bin)
            .arg("--lock-timeout")
            .arg("5s")
            .args(extra_args)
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
        let line = serde_json::to_string(msg).expect("serialize message");
        let stdin = self.stdin.as_mut().expect("stdin open");
        writeln!(stdin, "{line}").expect("write stdin");
        stdin.flush().expect("flush stdin");
    }

    fn recv(&mut self) -> Value {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read stdout");
        assert!(n > 0, "unexpected EOF from ord-mcp stdout");
        serde_json::from_str(line.trim()).expect("valid JSON-RPC frame")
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

#[test]
fn mcp_roots_discovery_list_changed_and_multi_root_resolution() {
    let ord = ord_binary();
    let (base_a, repo_a, key_dir) = init_repo_and_keys("roots-a");
    let repo_b = base_a.join("repo-b");
    let neutral_cwd = base_a.join("neutral");
    fs::create_dir_all(&repo_b).unwrap();
    fs::create_dir_all(&neutral_cwd).unwrap();

    run_ord(&ord, &repo_a, &key_dir, &["init", "--no-git"]);
    fs::write(repo_a.join("alpha.txt"), "from repo a\n").unwrap();

    run_ord(&ord, &repo_b, &key_dir, &["init", "--no-git"]);
    fs::write(repo_b.join("beta.txt"), "from repo b\n").unwrap();

    let uri_a = path_to_file_uri(&repo_a);
    let uri_b = path_to_file_uri(&repo_b);

    let key_dir_str = key_dir.to_string_lossy().into_owned();
    // Launch WITHOUT --repo from a neutral (non-repo) CWD.
    let mut mcp = RawMcpSession::spawn(&ord, &neutral_cwd, &[], &[("PQVCS_KEY_DIR", &key_dir_str)]);

    // 1. Initialize advertising capabilities.roots
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": { "roots": { "listChanged": true } },
            "clientInfo": { "name": "roots-test", "version": "0.1.0" }
        }
    }));
    let init_resp = mcp.recv();
    assert_eq!(init_resp["id"], 1);
    assert_eq!(
        init_resp["result"]["capabilities"]["resources"]["subscribe"],
        true
    );

    // 2. Send notifications/initialized -> server initiates roots/list
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }));
    let roots_req = mcp.recv();
    assert_eq!(roots_req["method"], "roots/list");
    let req_id = roots_req["id"].clone();

    // Reply with single root (repo_a)
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "roots": [{ "uri": uri_a, "name": "repo-a" }]
        }
    }));

    // 3. Call ord_status without root -> executes in repo_a
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "ord_status", "arguments": {} }
    }));
    let status_a = mcp.recv();
    assert_eq!(status_a["id"], 2);
    let (payload_a, is_err_a) = parse_tool_payload(&status_a);
    assert!(!is_err_a, "expected repo_a status to succeed: {payload_a}");
    assert!(
        payload_a["data"].to_string().contains("alpha.txt"),
        "expected alpha.txt in repo_a status: {payload_a}"
    );

    // 4. Send notifications/roots/list_changed -> server re-queries roots/list
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/roots/list_changed"
    }));
    let roots_req2 = mcp.recv();
    assert_eq!(roots_req2["method"], "roots/list");
    let req_id2 = roots_req2["id"].clone();

    // Reply with two roots (repo_a and repo_b)
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": req_id2,
        "result": {
            "roots": [
                { "uri": uri_a, "name": "repo-a" },
                { "uri": uri_b, "name": "repo-b" }
            ]
        }
    }));

    // 5. Multi-root call omitting `root` -> structured error listing both URIs
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "ord_status", "arguments": {} }
    }));
    let ambig = mcp.recv();
    assert_eq!(ambig["id"], 3);
    let (ambig_payload, is_err_ambig) = parse_tool_payload(&ambig);
    assert!(is_err_ambig, "expected error for ambiguous multi-root");
    assert_eq!(ambig_payload["error"]["kind"], "ambiguous_root");
    let listed_roots = ambig_payload["error"]["details"]["roots"]
        .as_array()
        .expect("discovered roots array");
    assert_eq!(listed_roots.len(), 2);

    // 6. Multi-root call WITH `root: uri_b` -> executes in repo_b
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": "ord_status", "arguments": { "root": uri_b } }
    }));
    let status_b = mcp.recv();
    assert_eq!(status_b["id"], 4);
    let (payload_b, is_err_b) = parse_tool_payload(&status_b);
    assert!(!is_err_b, "expected repo_b status to succeed: {payload_b}");
    assert!(
        payload_b["data"].to_string().contains("beta.txt"),
        "expected beta.txt in repo_b status: {payload_b}"
    );

    let (exit_status, stderr) = mcp.close_and_wait();
    assert!(exit_status.success(), "ord-mcp exited non-zero: {stderr}");
    let _ = fs::remove_dir_all(&base_a);
}

#[test]
fn resource_subscriptions_notify_on_mutation_and_external_changes() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("subs-e2e");
    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("file.txt"), "v1\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "initial"]);

    let key_dir_str = key_dir.to_string_lossy().into_owned();
    let mut mcp = RawMcpSession::spawn(
        &ord,
        &repo,
        &["--repo", repo.to_str().unwrap()],
        &[
            ("PQVCS_KEY_DIR", &key_dir_str),
            ("ORD_MCP_POLL_INTERVAL_MS", "100"),
        ],
    );

    // Subscribe to ord://status
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "resources/subscribe",
        "params": { "uri": "ord://status" }
    }));
    let sub_resp = mcp.recv();
    assert_eq!(sub_resp["id"], 1);
    assert_eq!(sub_resp["result"], json!({}));

    // Read ord://status once to seed baseline immediately
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "resources/read",
        "params": { "uri": "ord://status" }
    }));
    let read_resp = mcp.recv();
    assert_eq!(read_resp["id"], 2);
    assert!(read_resp["result"]["contents"].is_array());

    // 1. Trigger a mutating tool call (ord_save) -> immediate notifications/resources/updated
    fs::write(repo.join("file.txt"), "v2\n").unwrap();
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "ord_save",
            "arguments": { "message": "second save" }
        }
    }));

    let mut got_save_resp = false;
    let mut got_mutation_notif = false;
    while !(got_save_resp && got_mutation_notif) {
        let frame = mcp.recv();
        if frame.get("id") == Some(&json!(3)) {
            let (payload, is_err) = parse_tool_payload(&frame);
            assert!(!is_err, "ord_save failed: {payload}");
            got_save_resp = true;
        } else if frame.get("method") == Some(&json!("notifications/resources/updated")) {
            assert_eq!(frame["params"]["uri"], "ord://status");
            got_mutation_notif = true;
        }
    }

    // Re-read ord://status to seed post-mutation hash deterministically
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "resources/read",
        "params": { "uri": "ord://status" }
    }));
    loop {
        let frame = mcp.recv();
        if frame.get("id") == Some(&json!(4)) {
            break;
        }
    }

    // 2. Make an external repository change -> background poller emits notifications/resources/updated
    fs::write(repo.join("external.txt"), "external change\n").unwrap();
    let ext_notif = mcp.recv();
    assert_eq!(ext_notif["method"], "notifications/resources/updated");
    assert_eq!(ext_notif["params"]["uri"], "ord://status");

    // 3. Unsubscribe succeeds with empty object
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "resources/unsubscribe",
        "params": { "uri": "ord://status" }
    }));
    loop {
        let frame = mcp.recv();
        if frame.get("id") == Some(&json!(5)) {
            assert_eq!(frame["result"], json!({}));
            break;
        }
    }

    let (exit_status, stderr) = mcp.close_and_wait();
    assert!(exit_status.success(), "ord-mcp exited non-zero: {stderr}");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn progress_token_streams_notifications_before_final_tool_response() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("progress-e2e");
    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("hello.txt"), "hello\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "initial"]);

    let key_dir_str = key_dir.to_string_lossy().into_owned();
    let mut mcp = RawMcpSession::spawn(
        &ord,
        &repo,
        &["--repo", repo.to_str().unwrap(), "--toolset", "inspect"],
        &[
            ("PQVCS_KEY_DIR", &key_dir_str),
            ("ORD_MCP_PROGRESS_HEARTBEAT_MS", "50"),
        ],
    );

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "ord_verify",
            "arguments": {},
            "_meta": {
                "progressToken": "verify-tok-1"
            }
        }
    }));

    let mut progress_frames = Vec::new();
    let final_resp = loop {
        let frame = mcp.recv();
        if frame.get("method") == Some(&json!("notifications/progress")) {
            assert_eq!(frame["params"]["progressToken"], "verify-tok-1");
            progress_frames.push(frame);
        } else {
            break frame;
        }
    };

    assert_eq!(final_resp["id"], 10);
    let (payload, is_err) = parse_tool_payload(&final_resp);
    assert!(!is_err, "ord_verify failed: {payload}");
    assert!(
        progress_frames.len() >= 2,
        "expected at least start + completion progress frames, got: {progress_frames:?}"
    );
    assert_eq!(progress_frames[0]["params"]["progress"], 0);
    let last = progress_frames.last().unwrap();
    assert!(
        last["params"]["total"].is_number(),
        "expected completion progress frame to include total: {last}"
    );

    let (exit_status, stderr) = mcp.close_and_wait();
    assert!(exit_status.success(), "ord-mcp exited non-zero: {stderr}");
    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn progress_token_streams_incremental_stderr_lines_from_subprocess() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_temp_dir("progress-stderr");
    let fake_ord = dir.join("fake-ord.sh");
    fs::write(
        &fake_ord,
        "#!/bin/sh\necho 'checking step 1' >&2\nsleep 0.05\necho 'checking step 2' >&2\nprintf '{\"schema\":\"ordinality.cli.v1\",\"command\":\"verify\",\"ok\":true,\"data\":{\"verified\":true}}\\n'\n",
    )
    .unwrap();
    fs::set_permissions(&fake_ord, fs::Permissions::from_mode(0o755)).unwrap();

    let mut mcp = RawMcpSession::spawn(
        &fake_ord,
        &dir,
        &["--repo", dir.to_str().unwrap(), "--toolset", "inspect"],
        &[("ORD_MCP_PROGRESS_HEARTBEAT_MS", "500")],
    );

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/call",
        "params": {
            "name": "ord_verify",
            "arguments": {},
            "_meta": {
                "progressToken": 42
            }
        }
    }));

    let mut messages = Vec::new();
    let final_resp = loop {
        let frame = mcp.recv();
        if frame.get("method") == Some(&json!("notifications/progress")) {
            assert_eq!(frame["params"]["progressToken"], 42);
            if let Some(msg) = frame["params"]["message"].as_str() {
                messages.push(msg.to_owned());
            }
        } else {
            break frame;
        }
    };

    assert_eq!(final_resp["id"], 20);
    assert!(
        messages.iter().any(|m| m.contains("checking step 1")),
        "expected stderr line 1 in progress messages: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("checking step 2")),
        "expected stderr line 2 in progress messages: {messages:?}"
    );

    let (exit_status, stderr) = mcp.close_and_wait();
    assert!(exit_status.success(), "ord-mcp exited non-zero: {stderr}");
    let _ = fs::remove_dir_all(&dir);
}
