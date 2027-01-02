//! End-to-end stdio integration tests for `ord-mcp` against a real `.ord` repository.

use std::fs;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::common::{
    init_repo_and_keys, ord_binary, ord_mcp_binary, parse_tool_payload, run_ord, unique_temp_dir,
    McpSession,
};

const OPEN_WORLD_TOOLS: &[&str] = &[
    "ord_bisect_run",
    "ord_fix",
    "ord_pr_status",
    "ord_pr_view",
    "ord_pr_comments",
    "ord_pr_checks",
    "ord_pr_list",
    "ord_pr_diff",
    "ord_pr_create",
    "ord_pr_review",
    "ord_pr_reply",
    "ord_pr_resolve_thread",
    "ord_pr_sync",
    "ord_pr_merge",
    "ord_pr_ready",
    "ord_pr_edit",
    "ord_pr_close",
    "ord_pr_reopen",
    "ord_pr_checkout",
    "ord_fetch",
    "ord_pull",
    "ord_push",
];

#[test]
fn stdio_lifecycle_tools_list_reads_and_writes_against_real_repo() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("e2e");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("hello.txt"), "hello world\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "initial commit"]);

    let key_dir_str = key_dir.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn_full(&ord, &repo, &[("PQVCS_KEY_DIR", &key_dir_str)]);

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
    assert_eq!(tools.len(), 99);
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert!(tool["inputSchema"]["properties"].is_object());
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        let ann = &tool["annotations"];
        assert!(ann["readOnlyHint"].is_boolean());
        assert!(ann["destructiveHint"].is_boolean());
        assert!(ann["idempotentHint"].is_boolean());
        let expected_open_world = OPEN_WORLD_TOOLS.contains(&name);
        assert_eq!(ann["openWorldHint"], expected_open_world);
    }

    // 4. Read-only tool calls (including new status, policy, resolve list, workspace list)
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
        (20, "ord_agent_policy", json!({})),
        (21, "ord_workspace_list", json!({})),
        (22, "ord_resolve_list", json!({})),
    ] {
        let resp = mcp.call_tool(id, name, args);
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

    // 5. Verify ord_agent_list accepts all four CLI RunStatus values and rejects completed/failed
    for (idx, status) in ["active", "ended", "closed", "dead"].iter().enumerate() {
        let resp = mcp.call_tool(
            30 + idx as i64,
            "ord_agent_list",
            json!({ "status": status }),
        );
        let (payload, is_error) = parse_tool_payload(&resp);
        assert!(
            !is_error,
            "ord_agent_list status={status} failed: {payload}"
        );
        assert_eq!(payload["ok"], true);
    }
    for (idx, bad_status) in ["completed", "failed"].iter().enumerate() {
        let resp = mcp.call_tool(
            40 + idx as i64,
            "ord_agent_list",
            json!({ "status": bad_status }),
        );
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected INVALID_PARAMS for status={bad_status}, got {resp}"
        );
        assert!(
            resp["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("active, ended, closed, or dead")),
            "expected clear enum hint for {bad_status}, got {resp}"
        );
    }

    // 6. Verify PR tool argument validation over JSON-RPC
    for (id, name, bad_args) in [
        (50, "ord_pr_status", json!({ "base": "main" })),
        (51, "ord_pr_view", json!({ "unresolved": true })),
        (52, "ord_pr_comments", json!({ "forge": "unknown" })),
        (53, "ord_pr_checks", json!({ "number": 1, "stack": true })),
        (54, "ord_pr_check", json!({ "head": "a", "stack": true })),
    ] {
        let resp = mcp.call_tool(id, name, bad_args);
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected INVALID_PARAMS for {name}, got {resp}"
        );
    }

    // 7. Write tool calls: ord_save, ord_describe, ord_branch_create, ord_switch, ord_undo, ord_redo
    fs::write(repo.join("hello.txt"), "hello world\nsecond line\n").unwrap();
    let (save_payload, save_err) =
        parse_tool_payload(&mcp.call_tool(60, "ord_save", json!({ "message": "mcp saved edit" })));
    assert!(!save_err, "ord_save failed: {save_payload}");
    assert_eq!(save_payload["ok"], true);

    let (desc_payload, desc_err) = parse_tool_payload(&mcp.call_tool(
        61,
        "ord_describe",
        json!({ "revision": "@-", "message": "mcp described edit" }),
    ));
    assert!(!desc_err, "ord_describe failed: {desc_payload}");
    assert_eq!(desc_payload["ok"], true);

    let (br_payload, br_err) = parse_tool_payload(&mcp.call_tool(
        62,
        "ord_branch_create",
        json!({ "name": "feature-mcp" }),
    ));
    assert!(!br_err, "ord_branch_create failed: {br_payload}");
    assert_eq!(br_payload["ok"], true);

    let (sw_payload, sw_err) =
        parse_tool_payload(&mcp.call_tool(63, "ord_switch", json!({ "target": "feature-mcp" })));
    assert!(!sw_err, "ord_switch failed: {sw_payload}");
    assert_eq!(sw_payload["ok"], true);

    let (undo_payload, undo_err) = parse_tool_payload(&mcp.call_tool(64, "ord_undo", json!({})));
    assert!(!undo_err, "ord_undo failed: {undo_payload}");
    assert_eq!(undo_payload["ok"], true);

    let (redo_payload, redo_err) = parse_tool_payload(&mcp.call_tool(65, "ord_redo", json!({})));
    assert!(!redo_err, "ord_redo failed: {redo_payload}");
    assert_eq!(redo_payload["ok"], true);

    let (pr_check_payload, pr_check_err) = parse_tool_payload(&mcp.call_tool(
        66,
        "ord_pr_check",
        json!({ "head": "feature-mcp", "base": "main", "local_trust_only": true }),
    ));
    assert!(!pr_check_err, "ord_pr_check failed: {pr_check_payload}");
    assert_eq!(pr_check_payload["ok"], true);

    let (status, _stderr) = mcp.close_and_wait();
    assert!(status.success());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn conflict_inspect_list_show_and_resolve_apply_workflow() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("conflict");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("conflict.txt"), "line1\nbase-line\nline3\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "base commit"]);

    run_ord(&ord, &repo, &key_dir, &["switch", "-c", "side-branch"]);
    fs::write(repo.join("conflict.txt"), "line1\nother-line\nline3\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "side edit"]);

    run_ord(&ord, &repo, &key_dir, &["switch", "main"]);
    fs::write(repo.join("conflict.txt"), "line1\nmain-line\nline3\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "main edit"]);

    run_ord(&ord, &repo, &key_dir, &["merge", "side-branch"]);

    let key_dir_str = key_dir.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn_full(&ord, &repo, &[("PQVCS_KEY_DIR", &key_dir_str)]);

    // 1. Inspect conflicted paths with ord_resolve_list
    let (list_payload, list_err) =
        parse_tool_payload(&mcp.call_tool(1, "ord_resolve_list", json!({})));
    assert!(!list_err, "ord_resolve_list failed: {list_payload}");
    assert_eq!(list_payload["ok"], true);
    let list_str = list_payload["data"].to_string();
    assert!(
        list_str.contains("conflict.txt"),
        "expected conflict.txt in ord_resolve_list: {list_payload}"
    );

    // 2. Inspect bounded diff3 hunks with ord_resolve_show
    let (show_payload, show_err) = parse_tool_payload(&mcp.call_tool(
        2,
        "ord_resolve_show",
        json!({ "paths": ["conflict.txt"] }),
    ));
    assert!(!show_err, "ord_resolve_show failed: {show_payload}");
    assert_eq!(show_payload["ok"], true);
    let show_str = show_payload["data"].to_string();
    assert!(
        show_str.contains("conflict.txt")
            && show_str.contains("main-line")
            && show_str.contains("other-line"),
        "expected diff3 preview for conflict.txt in ord_resolve_show: {show_payload}"
    );

    // 3. Apply resolution via ord_resolve_apply
    let (apply_payload, apply_err) = parse_tool_payload(&mcp.call_tool(
        3,
        "ord_resolve_apply",
        json!({ "take": "ours", "paths": ["conflict.txt"] }),
    ));
    assert!(!apply_err, "ord_resolve_apply failed: {apply_payload}");
    assert_eq!(apply_payload["ok"], true);

    // 4. Confirm conflict list is now empty
    let (after_payload, after_err) =
        parse_tool_payload(&mcp.call_tool(4, "ord_resolve_list", json!({})));
    assert!(
        !after_err,
        "ord_resolve_list after resolve failed: {after_payload}"
    );
    assert_eq!(
        after_payload["data"]["conflicts"].as_array().map(Vec::len),
        Some(0),
        "expected 0 conflicts after resolve: {after_payload}"
    );
    assert_eq!(
        fs::read_to_string(repo.join("conflict.txt")).unwrap(),
        "line1\nmain-line\nline3\n"
    );

    let (status, _) = mcp.close_and_wait();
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
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("delegated");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("notes.txt"), "initial\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "initial commit"]);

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
            "--allow-write",
            base.to_str().unwrap(),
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
    assert!(!captured_key.is_empty(), "ORD_AGENT_KEY must be set");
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

    let agent_list_json = run_ord(&ord, &repo, &key_dir, &["agent", "list", "--json"]);
    let agent_list: Value = serde_json::from_str(agent_list_json.trim()).unwrap();
    let runs = agent_list["data"]["runs"].as_array().expect("runs array");
    assert_eq!(runs.len(), 1);
    assert!(runs[0]["workload"]
        .as_str()
        .is_some_and(|w| w.contains("mcp-agent")));
    assert!(runs[0]["operations"].as_u64().unwrap_or(0) >= 1);

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn agent_self_supervision_checkpoint_rollback_diff_compare_and_promote() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("supervision");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("work.txt"), "v0\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "initial"]);

    // Run 1: inside `ord agent`, drive policy -> checkpoint -> risky edit -> list -> rollback -> good edit
    let driver = base.join("supervision-driver.py");
    let out_file = base.join("supervision-out.jsonl");
    let script = format!(
        r#"import json, os, pathlib, subprocess, sys

proc = subprocess.Popen(
    [{mcp_bin:?}, "--repo", {repo:?}, "--ord-bin", {ord_bin:?}, "--toolset", "full", "--lock-timeout", "5s"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
)
responses = []
def call(req_id, name, args):
    req = json.dumps({{"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {{"name": name, "arguments": args}}}})
    proc.stdin.write(req + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    responses.append(line.strip())
    return json.loads(line)

call(1, "ord_agent_policy", {{}})
call(2, "ord_agent_checkpoint", {{"name": "cp-base", "message": "before risky edit"}})
pathlib.Path(os.path.join({repo:?}, "work.txt")).write_text("bad-edit\n")
call(3, "ord_save", {{"message": "risky edit"}})
call(4, "ord_agent_checkpoint_list", {{}})
call(5, "ord_agent_rollback", {{"name": "cp-base"}})
restored = pathlib.Path(os.path.join({repo:?}, "work.txt")).read_text()
assert restored == "v0\n", f"expected v0 after rollback, got {{restored!r}}"
pathlib.Path(os.path.join({repo:?}, "work.txt")).write_text("good-edit-a\n")
call(6, "ord_save", {{"message": "good edit a"}})

proc.stdin.close()
rc = proc.wait()
pathlib.Path({out_file:?}).write_text("\n".join(responses) + "\n")
sys.exit(rc)
"#,
        mcp_bin = ord_mcp_binary().to_str().unwrap(),
        repo = repo.to_str().unwrap(),
        ord_bin = ord.to_str().unwrap(),
        out_file = out_file.to_str().unwrap(),
    );
    fs::write(&driver, script).unwrap();

    run_ord(
        &ord,
        &repo,
        &key_dir,
        &[
            "agent",
            "--name",
            "agent-a",
            "--allow-write",
            base.to_str().unwrap(),
            "-m",
            "run a",
            "--",
            "python3",
            driver.to_str().unwrap(),
        ],
    );

    let lines = fs::read_to_string(&out_file).expect("read driver output");
    let responses: Vec<Value> = lines
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid json"))
        .collect();
    assert_eq!(responses.len(), 6);
    for (idx, resp) in responses.iter().enumerate() {
        let (payload, is_error) = parse_tool_payload(resp);
        assert!(!is_error, "step {} failed: {payload}", idx + 1);
        assert_eq!(payload["ok"], true);
    }
    assert!(responses[3].to_string().contains("cp-base"));

    // Run 2: second ended run so we can exercise ord_agent_compare and ord_agent_promote
    let driver_b = base.join("driver-b.py");
    fs::write(
        &driver_b,
        format!(
            "import pathlib, subprocess\npathlib.Path({work:?}).write_text('good-edit-b\\n')\nsubprocess.check_call([{ord:?}, 'save', '-m', 'good edit b'], cwd={repo:?})\n",
            work = repo.join("work.txt").to_str().unwrap(),
            ord = ord.to_str().unwrap(),
            repo = repo.to_str().unwrap(),
        ),
    )
    .unwrap();
    run_ord(
        &ord,
        &repo,
        &key_dir,
        &[
            "agent",
            "--name",
            "agent-b",
            "-m",
            "run b",
            "--",
            "python3",
            driver_b.to_str().unwrap(),
        ],
    );

    let key_dir_str = key_dir.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn_full(&ord, &repo, &[("PQVCS_KEY_DIR", &key_dir_str)]);

    let (ended_payload, ended_err) =
        parse_tool_payload(&mcp.call_tool(1, "ord_agent_list", json!({ "status": "ended" })));
    assert!(!ended_err, "ord_agent_list(ended) failed: {ended_payload}");
    let runs = ended_payload["data"]["runs"]
        .as_array()
        .expect("runs array");
    assert_eq!(runs.len(), 2, "expected 2 ended runs: {ended_payload}");
    let run_a = runs
        .iter()
        .find(|r| {
            r["workload"]
                .as_str()
                .is_some_and(|w| w.contains("agent-a"))
        })
        .expect("agent-a run")["run_id"]
        .as_str()
        .expect("run_a id")
        .to_owned();
    let run_b = runs
        .iter()
        .find(|r| {
            r["workload"]
                .as_str()
                .is_some_and(|w| w.contains("agent-b"))
        })
        .expect("agent-b run")["run_id"]
        .as_str()
        .expect("run_b id")
        .to_owned();

    let (cp_payload, cp_err) =
        parse_tool_payload(&mcp.call_tool(2, "ord_agent_checkpoint_list", json!({ "run": run_a })));
    assert!(!cp_err, "ord_agent_checkpoint_list failed: {cp_payload}");
    assert!(cp_payload["data"].to_string().contains("cp-base"));

    let (diff_payload, diff_err) = parse_tool_payload(&mcp.call_tool(
        3,
        "ord_agent_diff",
        json!({ "run": run_a, "stat": true }),
    ));
    assert!(!diff_err, "ord_agent_diff failed: {diff_payload}");
    assert_eq!(diff_payload["ok"], true);

    let (cmp_payload, cmp_err) = parse_tool_payload(&mcp.call_tool(
        4,
        "ord_agent_compare",
        json!({ "runs": [run_a, run_b], "stat": true }),
    ));
    assert!(!cmp_err, "ord_agent_compare failed: {cmp_payload}");
    assert_eq!(cmp_payload["ok"], true);

    let (prom_payload, prom_err) = parse_tool_payload(&mcp.call_tool(
        5,
        "ord_agent_promote",
        json!({ "run": run_a, "dry_run": true }),
    ));
    assert!(
        !prom_err,
        "ord_agent_promote(dry_run) failed: {prom_payload}"
    );
    assert_eq!(prom_payload["ok"], true);

    let (status, _) = mcp.close_and_wait();
    assert!(status.success());
    let _ = fs::remove_dir_all(&base);
}
