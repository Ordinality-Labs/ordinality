//! End-to-end integration tests for per-call MCP workspace selection and workspace resource templates.

mod common;

use std::collections::HashMap;
use std::fs;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use common::{
    init_repo_and_keys, ord_binary, parse_tool_payload, run_ord, unique_temp_dir, McpSession,
};

#[test]
fn secondary_workspace_tools_resources_conflicts_and_stale_refresh() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("ws-e2e");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("shared.txt"), "line1\nbase\nline3\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "initial"]);

    let key_dir_str = key_dir.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn_with_args(
        &ord,
        &repo,
        &["--toolset", "full"],
        &[("PQVCS_KEY_DIR", &key_dir_str)],
    );

    // 1. Add secondary workspace via MCP
    let ws2_dir = base.join("ws2");
    let (add_payload, add_err) = parse_tool_payload(&mcp.call_tool(
        1,
        "ord_workspace_add",
        json!({ "path": ws2_dir.to_string_lossy(), "name": "ws2" }),
    ));
    assert!(!add_err, "ord_workspace_add failed: {add_payload}");
    assert_eq!(add_payload["ok"], true);

    // 2. Edit a file only inside ws2 and verify primary vs ws2 status & diff isolation
    fs::write(ws2_dir.join("ws2_only.txt"), "hello from ws2\n").unwrap();

    let (primary_status, ps_err) = parse_tool_payload(&mcp.call_tool(2, "ord_status", json!({})));
    assert!(!ps_err, "primary ord_status failed: {primary_status}");
    assert!(
        !primary_status["data"].to_string().contains("ws2_only.txt"),
        "primary status must not see ws2_only.txt: {primary_status}"
    );

    let (ws2_status, ws2_err) =
        parse_tool_payload(&mcp.call_tool(3, "ord_status", json!({ "workspace": "ws2" })));
    assert!(!ws2_err, "ws2 ord_status failed: {ws2_status}");
    assert!(
        ws2_status["data"].to_string().contains("ws2_only.txt"),
        "ws2 status must see ws2_only.txt: {ws2_status}"
    );

    let (ws2_diff, diff_err) = parse_tool_payload(&mcp.call_tool(
        4,
        "ord_diff",
        json!({ "workspace": "ws2", "stat": true }),
    ));
    assert!(!diff_err, "ws2 ord_diff failed: {ws2_diff}");
    assert!(
        ws2_diff["data"].to_string().contains("ws2_only.txt"),
        "ws2 diff must see ws2_only.txt: {ws2_diff}"
    );

    // 3. Save changes inside ws2 via MCP and verify primary working copy stays clean
    let (ws2_save, save_err) = parse_tool_payload(&mcp.call_tool(
        5,
        "ord_save",
        json!({ "workspace": "ws2", "message": "save in ws2" }),
    ));
    assert!(!save_err, "ws2 ord_save failed: {ws2_save}");
    assert_eq!(ws2_save["ok"], true);
    assert!(
        !repo.join("ws2_only.txt").exists(),
        "primary working copy should not contain ws2_only.txt"
    );

    // 4. Exercise resources/templates/list and workspace-scoped resources/read
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "resources/templates/list"
    }));
    let tmpl_resp = mcp.recv();
    assert_eq!(tmpl_resp["id"], 10);
    let templates = tmpl_resp["result"]["resourceTemplates"]
        .as_array()
        .expect("resourceTemplates array");
    assert_eq!(templates.len(), 6);
    let uri_templates: Vec<&str> = templates
        .iter()
        .map(|t| t["uriTemplate"].as_str().expect("uriTemplate"))
        .collect();
    for expected in [
        "ord://workspace/{workspace}/context",
        "ord://workspace/{workspace}/status",
        "ord://workspace/{workspace}/branches",
        "ord://workspace/{workspace}/conflicts",
        "ord://workspace/{workspace}/agent/policy",
        "ord://workspace/{workspace}/log/recent",
    ] {
        assert!(
            uri_templates.contains(&expected),
            "missing resource template {expected}"
        );
    }

    fs::write(ws2_dir.join("ws2_resource_probe.txt"), "probe\n").unwrap();
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "resources/read",
        "params": { "uri": "ord://workspace/ws2/status" }
    }));
    let ws2_res = mcp.recv();
    assert_eq!(ws2_res["id"], 11);
    let ws2_res_text = ws2_res["result"]["contents"][0]["text"]
        .as_str()
        .expect("resource text");
    let ws2_res_json: Value = serde_json::from_str(ws2_res_text).expect("valid json");
    assert_eq!(ws2_res_json["ok"], true);
    assert!(
        ws2_res_json["data"]
            .to_string()
            .contains("ws2_resource_probe.txt"),
        "expected ws2 resource status to reflect ws2_resource_probe.txt: {ws2_res_json}"
    );
    fs::remove_file(ws2_dir.join("ws2_resource_probe.txt")).unwrap();

    // 5. Create a conflict inside ws2 and resolve it via ord_resolve_apply with workspace: "ws2"
    run_ord(&ord, &ws2_dir, &key_dir, &["switch", "-c", "ws2-main"]);
    run_ord(&ord, &ws2_dir, &key_dir, &["switch", "-c", "ws2-side"]);
    fs::write(ws2_dir.join("shared.txt"), "line1\nws2-side\nline3\n").unwrap();
    run_ord(&ord, &ws2_dir, &key_dir, &["save", "-m", "ws2 side edit"]);

    run_ord(&ord, &ws2_dir, &key_dir, &["switch", "ws2-main"]);
    fs::write(ws2_dir.join("shared.txt"), "line1\nws2-main\nline3\n").unwrap();
    run_ord(&ord, &ws2_dir, &key_dir, &["save", "-m", "ws2 main edit"]);
    run_ord(&ord, &ws2_dir, &key_dir, &["merge", "ws2-side"]);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "resources/read",
        "params": { "uri": "ord://workspace/ws2/conflicts" }
    }));
    let conflicts_res = mcp.recv();
    let conflicts_json: Value = serde_json::from_str(
        conflicts_res["result"]["contents"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert!(
        conflicts_json["data"].to_string().contains("shared.txt"),
        "expected shared.txt conflict in ws2: {conflicts_json}"
    );

    let (resolve_payload, resolve_err) = parse_tool_payload(&mcp.call_tool(
        13,
        "ord_resolve_apply",
        json!({ "workspace": "ws2", "take": "ours", "paths": ["shared.txt"] }),
    ));
    assert!(
        !resolve_err,
        "ws2 ord_resolve_apply failed: {resolve_payload}"
    );
    assert_eq!(resolve_payload["ok"], true);
    assert_eq!(
        fs::read_to_string(ws2_dir.join("shared.txt")).unwrap(),
        "line1\nws2-main\nline3\n"
    );

    // 6. Rewrite ws2's revision from primary to make ws2 stale, then refresh via ord_workspace_update_stale
    run_ord(
        &ord,
        &repo,
        &key_dir,
        &["describe", "-r", "ws2@", "-m", "rewritten from primary"],
    );
    let (stale_payload, stale_err) = parse_tool_payload(&mcp.call_tool(
        14,
        "ord_workspace_update_stale",
        json!({ "workspace": "ws2" }),
    ));
    assert!(
        !stale_err,
        "ws2 ord_workspace_update_stale failed: {stale_payload}"
    );
    assert_eq!(stale_payload["ok"], true);

    let (status, stderr) = mcp.close_and_wait();
    assert!(status.success(), "ord-mcp exited abnormally: {stderr}");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn concurrent_calls_targeting_different_workspaces_stay_isolated() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("ws-concurrent");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("root.txt"), "root\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "initial"]);

    let ws_a = base.join("ws-a");
    let ws_b = base.join("ws-b");
    run_ord(
        &ord,
        &repo,
        &key_dir,
        &["workspace", "add", "--name", "ws-a", ws_a.to_str().unwrap()],
    );
    run_ord(
        &ord,
        &repo,
        &key_dir,
        &["workspace", "add", "--name", "ws-b", ws_b.to_str().unwrap()],
    );

    fs::write(ws_a.join("only_a.txt"), "from a\n").unwrap();
    fs::write(ws_b.join("only_b.txt"), "from b\n").unwrap();

    let key_dir_str = key_dir.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn(&ord, &repo, &[("PQVCS_KEY_DIR", &key_dir_str)]);

    // Pipeline two concurrent tool calls without waiting for the first to finish.
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 101,
        "method": "tools/call",
        "params": { "name": "ord_status", "arguments": { "workspace": "ws-a" } }
    }));
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 102,
        "method": "tools/call",
        "params": { "name": "ord_status", "arguments": { "workspace": "ws-b" } }
    }));

    let mut responses: HashMap<i64, Value> = HashMap::new();
    for _ in 0..2 {
        let resp = mcp.recv();
        let id = resp["id"].as_i64().expect("numeric id");
        responses.insert(id, resp);
    }

    let (payload_a, err_a) = parse_tool_payload(responses.get(&101).unwrap());
    let (payload_b, err_b) = parse_tool_payload(responses.get(&102).unwrap());
    assert!(!err_a, "ws-a call failed: {payload_a}");
    assert!(!err_b, "ws-b call failed: {payload_b}");

    let str_a = payload_a["data"].to_string();
    let str_b = payload_b["data"].to_string();
    assert!(str_a.contains("only_a.txt") && !str_a.contains("only_b.txt"));
    assert!(str_b.contains("only_b.txt") && !str_b.contains("only_a.txt"));

    let (status, stderr) = mcp.close_and_wait();
    assert!(status.success(), "ord-mcp exited abnormally: {stderr}");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn invalid_unknown_and_unavailable_workspaces_return_structured_errors_without_running_target() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("ws-errors");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("base.txt"), "base\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "initial"]);

    let ghost_dir = base.join("ws-ghost");
    run_ord(
        &ord,
        &repo,
        &key_dir,
        &[
            "workspace",
            "add",
            "--name",
            "ws-ghost",
            ghost_dir.to_str().unwrap(),
        ],
    );
    // Delete the secondary workspace directory so it becomes unavailable.
    fs::remove_dir_all(&ghost_dir).unwrap();

    let key_dir_str = key_dir.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn(&ord, &repo, &[("PQVCS_KEY_DIR", &key_dir_str)]);

    // 1. Path traversal rejected before spawning target command
    let (trav_payload, trav_err) =
        parse_tool_payload(&mcp.call_tool(1, "ord_status", json!({ "workspace": "../other" })));
    assert!(trav_err, "expected isError: true for path traversal");
    assert_eq!(trav_payload["error"]["kind"], "invalid_workspace");
    assert!(trav_payload["error"]["hint"]
        .as_str()
        .is_some_and(|h| !h.is_empty()));

    // 2. Unknown workspace rejected with hint
    let (unk_payload, unk_err) = parse_tool_payload(&mcp.call_tool(
        2,
        "ord_status",
        json!({ "workspace": "does-not-exist" }),
    ));
    assert!(unk_err, "expected isError: true for unknown workspace");
    assert_eq!(unk_payload["error"]["kind"], "workspace_not_found");
    assert!(unk_payload["error"]["hint"]
        .as_str()
        .is_some_and(|h| h.contains("ord_workspace_list")));

    // 3. Unavailable workspace rejected with hint
    let (unavail_payload, unavail_err) =
        parse_tool_payload(&mcp.call_tool(3, "ord_status", json!({ "workspace": "ws-ghost" })));
    assert!(
        unavail_err,
        "expected isError: true for unavailable workspace"
    );
    assert_eq!(unavail_payload["error"]["kind"], "workspace_unavailable");
    assert!(unavail_payload["error"]["hint"]
        .as_str()
        .is_some_and(|h| h.contains("ord_workspace_prune")));

    // 4. Repo-wide tool rejects `workspace` with INVALID_PARAMS (-32602)
    let repo_wide_resp = mcp.call_tool(4, "ord_workspace_list", json!({ "workspace": "ws-ghost" }));
    assert_eq!(repo_wide_resp["error"]["code"], -32602);

    // 5. Unexpected property on workspace-scoped tool returns INVALID_PARAMS (-32602)
    let extra_resp = mcp.call_tool(5, "ord_status", json!({ "bogus": 1 }));
    assert_eq!(extra_resp["error"]["code"], -32602);

    // 6. Resource read with invalid/unknown workspace returns structured JSON-RPC error with hint
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "resources/read",
        "params": { "uri": "ord://workspace/../other/status" }
    }));
    let res_trav = mcp.recv();
    assert_eq!(res_trav["id"], 6);
    assert_eq!(res_trav["error"]["data"]["kind"], "invalid_workspace");
    assert!(res_trav["error"]["data"]["hint"]
        .as_str()
        .is_some_and(|h| !h.is_empty()));

    let (status, stderr) = mcp.close_and_wait();
    assert!(status.success(), "ord-mcp exited abnormally: {stderr}");
    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn omitting_workspace_makes_no_extra_workspace_list_subprocess() {
    use std::os::unix::fs::PermissionsExt;

    let base = unique_temp_dir("no-extra-lookup");
    let log_file = base.join("invocations.log");
    let fake_ord = base.join("fake-ord.sh");
    fs::write(
        &fake_ord,
        r#"#!/bin/sh
echo "$@" >> "$FAKE_ORD_LOG"
echo '{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{"changes":[]}}'
"#,
    )
    .unwrap();
    fs::set_permissions(&fake_ord, fs::Permissions::from_mode(0o755)).unwrap();

    let log_str = log_file.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn(&fake_ord, &base, &[("FAKE_ORD_LOG", &log_str)]);
    let (payload, is_err) = parse_tool_payload(&mcp.call_tool(1, "ord_status", json!({})));
    assert!(!is_err);
    assert_eq!(payload["ok"], true);

    let (status, _) = mcp.close_and_wait();
    assert!(status.success());

    let recorded = fs::read_to_string(&log_file).expect("read invocation log");
    let lines: Vec<&str> = recorded.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "expected exactly 1 ord subprocess when workspace is omitted, got: {lines:?}"
    );
    assert!(
        !lines[0].contains("workspace list"),
        "unexpected workspace list lookup when workspace is omitted: {}",
        lines[0]
    );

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
fn cancellation_during_workspace_lookup_kills_and_reaps_subprocess() {
    use std::os::unix::fs::PermissionsExt;

    let base = unique_temp_dir("ws-cancel");
    let pid_file = base.join("lookup.pid");
    let fake_ord = base.join("fake-ord-cancel.sh");

    fs::write(
        &fake_ord,
        "#!/bin/sh\necho $$ > \"$FAKE_ORD_PID_FILE\"\nexec sleep 60\n",
    )
    .unwrap();
    fs::set_permissions(&fake_ord, fs::Permissions::from_mode(0o755)).unwrap();

    let pid_str = pid_file.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn(&fake_ord, &base, &[("FAKE_ORD_PID_FILE", &pid_str)]);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 77,
        "method": "tools/call",
        "params": { "name": "ord_status", "arguments": { "workspace": "ws2" } }
    }));

    let child_pid = wait_for_pid_file(&pid_file, Duration::from_secs(5));
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": 77, "reason": "aborted during workspace lookup" }
    }));
    assert!(
        wait_until_dead(child_pid, Duration::from_secs(5)),
        "workspace lookup child {child_pid} survived cancellation"
    );

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 78,
        "method": "ping"
    }));
    let ping = mcp.recv();
    assert_eq!(ping["id"], 78);

    let (status, _) = mcp.close_and_wait();
    assert!(status.success());
    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn workspace_scoped_tool_uses_workspace_resolve_and_never_workspace_list_status() {
    use std::os::unix::fs::PermissionsExt;

    let base = unique_temp_dir("resolve-regression");
    let ws2_dir = base.join("ws2");
    fs::create_dir_all(&ws2_dir).unwrap();
    let log_file = base.join("invocations.log");
    let fake_ord = base.join("fake-ord-resolve.sh");

    fs::write(
        &fake_ord,
        format!(
            r#"#!/bin/sh
echo "$@" >> "$FAKE_ORD_LOG"
case "$*" in
  *"workspace list"*"--status"*)
    echo '{{"schema":"ordinality.cli.v1","command":"workspace list","ok":false,"error":{{"kind":"unexpected_list_status","message":"workspace list --status must not be called"}}}}'
    exit 1
    ;;
  *"workspace resolve ws2"*)
    echo '{{"schema":"ordinality.cli.v1","command":"workspace resolve","ok":true,"data":{{"name":"ws2","found":true,"path":"{}","available":true,"stale":false,"unavailable_reason":null,"registered_workspaces":[]}}}}'
    ;;
  *)
    echo '{{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{{"changes":[]}}}}'
    ;;
esac
"#,
            ws2_dir.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_ord, fs::Permissions::from_mode(0o755)).unwrap();

    let log_str = log_file.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn(&fake_ord, &base, &[("FAKE_ORD_LOG", &log_str)]);
    let (payload, is_err) =
        parse_tool_payload(&mcp.call_tool(1, "ord_status", json!({ "workspace": "ws2" })));
    assert!(
        !is_err,
        "expected ord_status with workspace ws2 to succeed: {payload}"
    );
    assert_eq!(payload["ok"], true);

    let (status, stderr) = mcp.close_and_wait();
    assert!(status.success(), "ord-mcp exited abnormally: {stderr}");

    let recorded = fs::read_to_string(&log_file).expect("read invocation log");
    let lines: Vec<&str> = recorded.lines().collect();
    assert_eq!(
        lines.len(),
        2,
        "expected exactly 2 ord subprocesses (resolve + status), got: {lines:?}"
    );
    assert!(
        lines[0].contains("workspace resolve ws2"),
        "expected first invocation to be `workspace resolve ws2`, got: {}",
        lines[0]
    );
    for line in &lines {
        assert!(
            !line.contains("workspace list"),
            "workspace-scoped lookup must never invoke `workspace list --status`: {line}"
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn workspace_beyond_max_status_scans_64_resolves_and_executes_cleanly() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("ws-over-64");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("base.txt"), "base\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "initial"]);

    // Create 65 secondary workspaces (so with "default" there are 66 total, well past MAX_STATUS_SCANS = 64).
    let mut last_ws_dir = base.join("ws-65");
    for i in 1..=65 {
        let name = format!("ws-{i:02}");
        let ws_dir = base.join(&name);
        run_ord(
            &ord,
            &repo,
            &key_dir,
            &[
                "workspace",
                "add",
                "--name",
                &name,
                ws_dir.to_str().unwrap(),
            ],
        );
        if i == 65 {
            last_ws_dir = ws_dir;
        }
    }

    fs::write(last_ws_dir.join("ws65_marker.txt"), "hello from ws-65\n").unwrap();

    let key_dir_str = key_dir.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn(&ord, &repo, &[("PQVCS_KEY_DIR", &key_dir_str)]);

    let (status_payload, is_err) =
        parse_tool_payload(&mcp.call_tool(1, "ord_status", json!({ "workspace": "ws-65" })));
    assert!(
        !is_err,
        "expected ws-65 (beyond MAX_STATUS_SCANS=64) to resolve and execute cleanly: {status_payload}"
    );
    assert_eq!(status_payload["ok"], true);
    assert!(
        status_payload["data"]
            .to_string()
            .contains("ws65_marker.txt"),
        "expected ws-65 status to reflect ws65_marker.txt: {status_payload}"
    );

    let (status, stderr) = mcp.close_and_wait();
    assert!(status.success(), "ord-mcp exited abnormally: {stderr}");
    let _ = fs::remove_dir_all(&base);
}
