//! End-to-end integration tests for `--read-only` / `--local-only` capability
//! gates, agent guardrail flags, and newly wrapped JSON-capable CLI tools.

use std::fs;

use serde_json::{json, Value};

use crate::common::{
    init_repo_and_keys, ord_binary, parse_tool_payload, run_ord, unique_temp_dir, McpSession,
};

fn list_tools(mcp: &mut McpSession, id: i64) -> Vec<Value> {
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/list"
    }));
    let resp = mcp.recv();
    assert_eq!(resp["id"], id);
    resp["result"]["tools"]
        .as_array()
        .expect("tools array")
        .clone()
}

#[test]
fn capability_gates_filter_tools_list_and_block_calls_without_spawning_ord() {
    let base = unique_temp_dir("capability-gates");
    let repo = base.join("repo");
    fs::create_dir_all(&repo).unwrap();
    let marker = base.join("ord-was-spawned.marker");

    // Use a sentinel binary that creates a marker file if ever invoked.
    #[cfg(unix)]
    let sentinel_ord = {
        use std::os::unix::fs::PermissionsExt;
        let path = base.join("sentinel-ord.sh");
        fs::write(
            &path,
            format!(
                "#!/bin/sh\necho spawned > {:?}\nexit 99\n",
                marker.to_str().unwrap()
            ),
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    };
    #[cfg(not(unix))]
    let sentinel_ord = base.join("nonexistent-ord-binary");

    let full_catalog_len = ord_mcp::tools::catalog().len();

    // 1. --read-only omits all mutating tools and blocks mutating tools/call.
    {
        let mut mcp = McpSession::spawn_with_args(
            &sentinel_ord,
            &repo,
            &["--toolset", "full", "--read-only"],
            &[],
        );
        let tools = list_tools(&mut mcp, 1);
        assert!(!tools.is_empty());
        assert!(tools.len() < full_catalog_len);
        for tool in &tools {
            assert_eq!(
                tool["annotations"]["readOnlyHint"], true,
                "mutating tool {} leaked in --read-only mode",
                tool["name"]
            );
        }
        assert!(tools.iter().any(|t| t["name"] == "ord_pr_status"));
        for ro_stash in ["ord_stash_list", "ord_stash_show"] {
            let tool = tools
                .iter()
                .find(|t| t["name"] == ro_stash)
                .unwrap_or_else(|| panic!("{ro_stash} must be exposed in --read-only mode"));
            assert_eq!(tool["annotations"]["readOnlyHint"], true);
            assert_eq!(tool["annotations"]["destructiveHint"], false);
        }
        assert!(!tools.iter().any(|t| t["name"] == "ord_stash"));
        assert!(!tools.iter().any(|t| t["name"] == "ord_save"));
        assert!(!tools.iter().any(|t| t["name"] == "ord_branch_delete"));

        let blocked = mcp.call_tool(2, "ord_save", json!({ "message": "should block" }));
        assert_eq!(blocked["error"]["code"], -32602);
        let msg = blocked["error"]["message"].as_str().unwrap();
        assert!(msg.contains("ord_save"), "expected tool name in: {msg}");
        assert!(msg.contains("--read-only"), "expected mode in: {msg}");

        let blocked_stash = mcp.call_tool(3, "ord_stash", json!({ "action": "push" }));
        assert_eq!(blocked_stash["error"]["code"], -32602);
        let stash_msg = blocked_stash["error"]["message"].as_str().unwrap();
        assert!(stash_msg.contains("ord_stash"));
        assert!(stash_msg.contains("--read-only"));

        let (status, _) = mcp.close_and_wait();
        assert!(status.success());
    }

    // 2. --local-only omits all open-world tools and blocks open-world tools/call.
    {
        let mut mcp = McpSession::spawn_with_args(
            &sentinel_ord,
            &repo,
            &["--toolset", "full", "--local-only"],
            &[],
        );
        let tools = list_tools(&mut mcp, 1);
        assert!(!tools.is_empty());
        assert!(tools.len() < full_catalog_len);
        for tool in &tools {
            assert_eq!(
                tool["annotations"]["openWorldHint"], false,
                "open-world tool {} leaked in --local-only mode",
                tool["name"]
            );
        }
        assert!(tools.iter().any(|t| t["name"] == "ord_save"));
        assert!(!tools.iter().any(|t| t["name"] == "ord_pr_status"));
        assert!(!tools.iter().any(|t| t["name"] == "ord_push"));
        assert!(!tools.iter().any(|t| t["name"] == "ord_bisect_run"));

        let blocked = mcp.call_tool(2, "ord_pr_status", json!({}));
        assert_eq!(blocked["error"]["code"], -32602);
        let msg = blocked["error"]["message"].as_str().unwrap();
        assert!(
            msg.contains("ord_pr_status"),
            "expected tool name in: {msg}"
        );
        assert!(msg.contains("--local-only"), "expected mode in: {msg}");

        let blocked_bisect =
            mcp.call_tool(3, "ord_bisect_run", json!({ "command": ["echo", "hi"] }));
        assert_eq!(blocked_bisect["error"]["code"], -32602);
        let bisect_msg = blocked_bisect["error"]["message"].as_str().unwrap();
        assert!(bisect_msg.contains("ord_bisect_run"));
        assert!(bisect_msg.contains("--local-only"));

        let (status, _) = mcp.close_and_wait();
        assert!(status.success());
    }

    // 3. --read-only --local-only exposes only read-only local tools and blocks both classes.
    {
        let mut mcp = McpSession::spawn_with_args(
            &sentinel_ord,
            &repo,
            &["--toolset", "full", "--read-only", "--local-only"],
            &[],
        );
        let tools = list_tools(&mut mcp, 1);
        assert!(!tools.is_empty());
        for tool in &tools {
            assert_eq!(
                tool["annotations"]["readOnlyHint"], true,
                "mutating tool {} leaked in combined mode",
                tool["name"]
            );
            assert_eq!(
                tool["annotations"]["openWorldHint"], false,
                "open-world tool {} leaked in combined mode",
                tool["name"]
            );
        }
        assert!(tools.iter().any(|t| t["name"] == "ord_range_diff"));
        assert!(tools.iter().any(|t| t["name"] == "ord_provenance"));
        assert!(tools.iter().any(|t| t["name"] == "ord_rehearse_package"));
        assert!(tools.iter().any(|t| t["name"] == "ord_bisect_status"));
        assert!(tools.iter().any(|t| t["name"] == "ord_stash_list"));
        assert!(tools.iter().any(|t| t["name"] == "ord_stash_show"));
        assert!(!tools.iter().any(|t| t["name"] == "ord_stash"));
        assert!(!tools.iter().any(|t| t["name"] == "ord_bisect_run"));

        let blocked_push = mcp.call_tool(2, "ord_push", json!({}));
        assert_eq!(blocked_push["error"]["code"], -32602);
        let msg = blocked_push["error"]["message"].as_str().unwrap();
        assert!(msg.contains("ord_push"));
        assert!(msg.contains("--read-only --local-only"));

        let blocked_bisect =
            mcp.call_tool(5, "ord_bisect_run", json!({ "command": ["echo", "hi"] }));
        assert_eq!(blocked_bisect["error"]["code"], -32602);
        let bisect_msg = blocked_bisect["error"]["message"].as_str().unwrap();
        assert!(bisect_msg.contains("ord_bisect_run"));
        assert!(bisect_msg.contains("--read-only --local-only"));

        let blocked_save = mcp.call_tool(3, "ord_save", json!({ "message": "nope" }));
        assert_eq!(blocked_save["error"]["code"], -32602);
        let save_msg = blocked_save["error"]["message"].as_str().unwrap();
        assert!(save_msg.contains("ord_save"));
        assert!(save_msg.contains("--read-only"));

        let blocked_pr = mcp.call_tool(4, "ord_pr_list", json!({}));
        assert_eq!(blocked_pr["error"]["code"], -32602);
        let pr_msg = blocked_pr["error"]["message"].as_str().unwrap();
        assert!(pr_msg.contains("ord_pr_list"));
        assert!(pr_msg.contains("--local-only"));

        let (status, _) = mcp.close_and_wait();
        assert!(status.success());
    }

    assert!(
        !marker.exists(),
        "blocked tools/call must not spawn the ord binary"
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn new_json_tools_and_agent_policy_check_paths_work_against_real_repo() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("new-tools");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("app.txt"), "v1\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "v1 good"]);
    run_ord(&ord, &repo, &key_dir, &["branch", "create", "v1-good"]);

    fs::write(repo.join("app.txt"), "v2\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "v2 mid"]);

    fs::write(repo.join("app.txt"), "v3-bug\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "v3 bad"]);

    let key_dir_str = key_dir.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn_with_args(
        &ord,
        &repo,
        &["--toolset", "full"],
        &[("PQVCS_KEY_DIR", &key_dir_str)],
    );

    // 1. ord_agent_policy with check_paths
    let (policy_p, policy_err) = parse_tool_payload(&mcp.call_tool(
        1,
        "ord_agent_policy",
        json!({ "check_paths": ["app.txt", "Cargo.toml"] }),
    ));
    assert!(!policy_err, "ord_agent_policy failed: {policy_p}");
    assert_eq!(policy_p["ok"], true);
    let checks = policy_p["data"]["path_checks"]
        .as_array()
        .expect("path_checks array");
    assert_eq!(checks.len(), 2);

    // 2. ord_provenance
    let (prov_p, prov_err) = parse_tool_payload(&mcp.call_tool(
        2,
        "ord_provenance",
        json!({ "revset": "v1-good..@-", "local_trust_only": true }),
    ));
    assert!(!prov_err, "ord_provenance failed: {prov_p}");
    assert_eq!(prov_p["ok"], true);
    assert_eq!(prov_p["command"], "provenance");

    // 3. ord_range_diff
    let (rd_p, rd_err) = parse_tool_payload(&mcp.call_tool(
        3,
        "ord_range_diff",
        json!({ "specs": ["v1-good..@--", "v1-good..@-"], "no_patch": true }),
    ));
    assert!(!rd_err, "ord_range_diff failed: {rd_p}");
    assert_eq!(rd_p["ok"], true);
    assert_eq!(rd_p["command"], "range-diff");

    // 4. ord_branch_set, ord_branch_rename, ord_branch_delete
    let (set_p, set_err) = parse_tool_payload(&mcp.call_tool(
        4,
        "ord_branch_set",
        json!({ "name": "tmp-branch", "revision": "@-", "force": true }),
    ));
    assert!(!set_err, "ord_branch_set failed: {set_p}");
    assert_eq!(set_p["ok"], true);

    let (ren_p, ren_err) = parse_tool_payload(&mcp.call_tool(
        5,
        "ord_branch_rename",
        json!({ "old": "tmp-branch", "new": "tmp-branch-2" }),
    ));
    assert!(!ren_err, "ord_branch_rename failed: {ren_p}");
    assert_eq!(ren_p["ok"], true);

    let (del_p, del_err) = parse_tool_payload(&mcp.call_tool(
        6,
        "ord_branch_delete",
        json!({ "name": "tmp-branch-2" }),
    ));
    assert!(!del_err, "ord_branch_delete failed: {del_p}");
    assert_eq!(del_p["ok"], true);

    // 5. ord_bisect_start, ord_bisect_status, ord_bisect_good, ord_bisect_reset
    let (bs_p, bs_err) = parse_tool_payload(&mcp.call_tool(
        7,
        "ord_bisect_start",
        json!({ "good": ["v1-good"], "bad": "@-", "no_checkout": true }),
    ));
    assert!(!bs_err, "ord_bisect_start failed: {bs_p}");
    assert_eq!(bs_p["ok"], true);

    let (bst_p, bst_err) = parse_tool_payload(&mcp.call_tool(8, "ord_bisect_status", json!({})));
    assert!(!bst_err, "ord_bisect_status failed: {bst_p}");
    assert_eq!(bst_p["ok"], true);

    let (bg_p, bg_err) = parse_tool_payload(&mcp.call_tool(9, "ord_bisect_good", json!({})));
    assert!(!bg_err, "ord_bisect_good failed: {bg_p}");
    assert_eq!(bg_p["ok"], true);

    let (br_p, br_err) = parse_tool_payload(&mcp.call_tool(10, "ord_bisect_reset", json!({})));
    assert!(!br_err, "ord_bisect_reset failed: {br_p}");
    assert_eq!(br_p["ok"], true);

    let (status, stderr) = mcp.close_and_wait();
    assert!(status.success(), "ord-mcp exited abnormally: {stderr}");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn prompts_and_read_only_stash_tools_respect_server_policy_end_to_end() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("policy-prompts-stash");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("notes.txt"), "v1\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "v1"]);
    fs::write(repo.join("notes.txt"), "v1\nwip\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["stash", "push", "-m", "audit wip"]);

    let key_dir_str = key_dir.to_string_lossy().into_owned();

    // 1. --read-only allows ord_stash_list and ord_stash_show and adapts prompts.
    {
        let mut mcp = McpSession::spawn_with_args(
            &ord,
            &repo,
            &["--toolset", "full", "--read-only"],
            &[("PQVCS_KEY_DIR", &key_dir_str)],
        );

        let (list_p, list_err) = parse_tool_payload(&mcp.call_tool(1, "ord_stash_list", json!({})));
        assert!(!list_err, "ord_stash_list failed: {list_p}");
        assert_eq!(list_p["ok"], true);

        let (show_p, show_err) =
            parse_tool_payload(&mcp.call_tool(2, "ord_stash_show", json!({ "stat": true })));
        assert!(!show_err, "ord_stash_show failed: {show_p}");
        assert_eq!(show_p["ok"], true);

        mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "prompts/get",
            "params": { "name": "resolve_conflicts" }
        }));
        let ro_conflicts = mcp.recv();
        let text = ro_conflicts["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap();
        assert!(!text.contains("ord_resolve_apply"));

        mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "prompts/get",
            "params": { "name": "review_agent_run", "arguments": { "run": "deadbeef" } }
        }));
        let ro_review = mcp.recv();
        let review_text = ro_review["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap();
        assert!(!review_text.contains("ord_agent_promote"));
        assert!(!review_text.contains("ord_agent_rollback"));
        assert!(!review_text.contains("ord_undo"));

        mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "prompts/get",
            "params": { "name": "check_pr_readiness" }
        }));
        let ro_pr = mcp.recv();
        let pr_text = ro_pr["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap();
        assert!(pr_text.contains("ord_pr_status"));
        assert!(!pr_text.contains("ord_pr_create"));

        let (status, stderr) = mcp.close_and_wait();
        assert!(status.success(), "ord-mcp exited abnormally: {stderr}");
    }

    // 2. --local-only omits forge tools from check_pr_readiness.
    {
        let mut mcp = McpSession::spawn_with_args(
            &ord,
            &repo,
            &["--toolset", "full", "--local-only"],
            &[("PQVCS_KEY_DIR", &key_dir_str)],
        );
        mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "prompts/get",
            "params": { "name": "check_pr_readiness" }
        }));
        let local_pr = mcp.recv();
        let pr_text = local_pr["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap();
        assert!(pr_text.contains("ord_pr_check"));
        assert!(!pr_text.contains("ord_pr_status"));
        assert!(!pr_text.contains("ord_pr_checks"));
        assert!(!pr_text.contains("ord_pr_create"));

        let (status, stderr) = mcp.close_and_wait();
        assert!(status.success(), "ord-mcp exited abnormally: {stderr}");
    }

    // 3. --read-only --local-only omits both mutating and forge tools from prompts.
    {
        let mut mcp = McpSession::spawn_with_args(
            &ord,
            &repo,
            &["--toolset", "full", "--read-only", "--local-only"],
            &[("PQVCS_KEY_DIR", &key_dir_str)],
        );
        mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "prompts/get",
            "params": { "name": "check_pr_readiness" }
        }));
        let both_pr = mcp.recv();
        let pr_text = both_pr["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap();
        assert!(pr_text.contains("ord_pr_check"));
        assert!(!pr_text.contains("ord_pr_status"));
        assert!(!pr_text.contains("ord_pr_checks"));
        assert!(!pr_text.contains("ord_pr_create"));

        let (status, stderr) = mcp.close_and_wait();
        assert!(status.success(), "ord-mcp exited abnormally: {stderr}");
    }

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn ord_agent_policy_reports_live_blast_radius_usage_and_headroom_in_active_run() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("mcp-agent-policy-live-usage");
    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    let key_dir_str = key_dir.to_string_lossy().into_owned();

    // Start a real delegated agent run via `ord agent` that modifies a file
    // and queries `ord agent policy --json` before closing, then verify
    // `ord_agent_policy` over MCP JSON-RPC surfaces live `usage`, `headroom`,
    // and `exceeded` fields.
    let snap_path = base.join("policy_snapshot.json");
    let out = std::process::Command::new(&ord)
        .current_dir(&repo)
        .env("PQVCS_KEY_DIR", &key_dir)
        .env("ORD_ALLOW_UNENCRYPTED_KEY", "1")
        .env("TEST_ORD_BIN", &ord)
        .env("TEST_SNAP_PATH", &snap_path)
        .args([
            "agent",
            "--sandbox",
            "off",
            "--max-files",
            "2",
            "--max-lines",
            "10",
            "--",
            "sh",
            "-c",
            "printf 'a\\nb\\n' > live_one.txt && \"$TEST_ORD_BIN\" agent policy --json > \"$TEST_SNAP_PATH\"",
        ])
        .output()
        .expect("run ord agent");
    assert!(
        out.status.success(),
        "ord agent failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let snap: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&snap_path).expect("policy_snapshot.json"))
            .expect("valid policy snapshot json");
    assert_eq!(snap["data"]["active_run"], true);
    assert_eq!(snap["data"]["usage"]["files"], 1);
    assert_eq!(snap["data"]["usage"]["lines"], 2);
    assert!(snap["data"]["usage"]["bytes"].as_u64().unwrap_or(0) > 0);
    assert_eq!(snap["data"]["headroom"]["files"], 1);
    assert_eq!(snap["data"]["headroom"]["lines"], 8);
    assert!(snap["data"]["headroom"]["bytes"].is_null());
    assert_eq!(snap["data"]["exceeded"], false);

    // Verify MCP tools/list description documents live blast-radius usage and
    // headroom, and that calling ord_agent_policy inside an active run returns
    // those fields over MCP JSON-RPC.
    let run_id = snap["data"]["run_id"].as_str().expect("run_id").to_owned();
    fs::write(repo.join("live_two.txt"), "c\nd\ne\n").unwrap();
    let mut mcp = McpSession::spawn_with_args(
        &ord,
        &repo,
        &["--toolset", "full"],
        &[
            ("PQVCS_KEY_DIR", &key_dir_str),
            ("ORD_AGENT_RUN", &run_id),
            ("ORD_AGENT_MAX_FILES", "2"),
            ("ORD_AGENT_MAX_LINES", "10"),
        ],
    );
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    }));
    let list_resp = mcp.recv();
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    let policy_tool = tools
        .iter()
        .find(|t| t["name"] == "ord_agent_policy")
        .expect("ord_agent_policy tool");
    let desc = policy_tool["description"].as_str().unwrap_or_default();
    assert!(
        desc.contains("blast-radius") && desc.contains("headroom"),
        "expected ord_agent_policy description to document live blast-radius usage & headroom: {desc}"
    );

    let (payload, is_err) = parse_tool_payload(&mcp.call_tool(2, "ord_agent_policy", json!({})));
    assert!(!is_err, "ord_agent_policy failed: {payload}");
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["data"]["active_run"], true);
    assert_eq!(payload["data"]["usage"]["files"], 1);
    assert_eq!(payload["data"]["usage"]["lines"], 3);
    assert!(payload["data"]["usage"]["bytes"].as_u64().unwrap_or(0) > 0);
    assert_eq!(payload["data"]["headroom"]["files"], 1);
    assert_eq!(payload["data"]["headroom"]["lines"], 7);
    assert!(payload["data"]["headroom"]["bytes"].is_null());
    assert_eq!(payload["data"]["exceeded"], false);

    let (status, stderr) = mcp.close_and_wait();
    assert!(status.success(), "ord-mcp exited abnormally: {stderr}");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn read_only_mode_blocks_rehearse_out_writes_and_allows_without_out() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("readonly-rehearse-out");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("a.txt"), "base\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "base"]);
    run_ord(&ord, &repo, &key_dir, &["switch", "-c", "feat-a"]);
    fs::write(repo.join("a.txt"), "feat-a\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "feat a"]);
    run_ord(&ord, &repo, &key_dir, &["switch", "main"]);

    let canary_pairs = base.join("canary-pairs.json");
    fs::write(&canary_pairs, "CANARY-UNTOUCHED\n").unwrap();
    let canary_plan_dir = base.join("new-subdir");
    let canary_plan = canary_plan_dir.join("canary-plan.json");

    let key_dir_str = key_dir.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn_with_args(
        &ord,
        &repo,
        &["--toolset", "inspect", "--read-only"],
        &[("PQVCS_KEY_DIR", &key_dir_str)],
    );

    // 1. Reject `out` even before `tools/list` is ever called.
    let pairs_blocked = mcp.call_tool(
        1,
        "ord_rehearse_pairs",
        json!({ "out": canary_pairs.to_string_lossy() }),
    );
    assert_eq!(pairs_blocked["error"]["code"], -32602);
    let pairs_msg = pairs_blocked["error"]["message"].as_str().unwrap();
    assert!(pairs_msg.contains("--read-only"), "msg: {pairs_msg}");
    assert!(pairs_msg.contains("ord_rehearse_pairs"), "msg: {pairs_msg}");
    assert_eq!(pairs_blocked["error"]["data"]["argument"], "out");

    let plan_blocked = mcp.call_tool(
        2,
        "ord_rehearse_plan",
        json!({ "out": canary_plan.to_string_lossy() }),
    );
    assert_eq!(plan_blocked["error"]["code"], -32602);
    let plan_msg = plan_blocked["error"]["message"].as_str().unwrap();
    assert!(plan_msg.contains("--read-only"), "msg: {plan_msg}");
    assert!(plan_msg.contains("ord_rehearse_plan"), "msg: {plan_msg}");
    assert_eq!(plan_blocked["error"]["data"]["argument"], "out");

    // Also reject repository-relative `out` in `--read-only` mode.
    let rel_blocked = mcp.call_tool(3, "ord_rehearse_plan", json!({ "out": "inside.json" }));
    assert_eq!(rel_blocked["error"]["code"], -32602);
    assert!(!repo.join("inside.json").exists());

    // Target files and subdirectories must remain untouched.
    assert_eq!(
        fs::read_to_string(&canary_pairs).unwrap(),
        "CANARY-UNTOUCHED\n"
    );
    assert!(!canary_plan_dir.exists());
    assert!(!canary_plan.exists());

    // 2. `tools/list` still exposes both tools, without `out` in their schemas.
    let tools = list_tools(&mut mcp, 4);
    for name in ["ord_rehearse_pairs", "ord_rehearse_plan"] {
        let tool = tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("{name} must remain available in --read-only mode"));
        assert!(
            tool["inputSchema"]["properties"].get("out").is_none(),
            "{name} must not advertise `out` in --read-only mode"
        );
    }

    // 3. Both tools succeed with `out` omitted and with `out: null`.
    let (pairs_ok, pairs_is_err) = parse_tool_payload(&mcp.call_tool(
        5,
        "ord_rehearse_pairs",
        json!({ "base": "main", "candidates": ["feat-a"] }),
    ));
    assert!(!pairs_is_err, "ord_rehearse_pairs failed: {pairs_ok}");
    assert_eq!(pairs_ok["ok"], true);

    let (plan_ok, plan_is_err) = parse_tool_payload(&mcp.call_tool(
        6,
        "ord_rehearse_plan",
        json!({ "base": "main", "candidates": ["feat-a"], "out": null }),
    ));
    assert!(
        !plan_is_err,
        "ord_rehearse_plan with out:null failed: {plan_ok}"
    );
    assert_eq!(plan_ok["ok"], true);

    let (status, stderr) = mcp.close_and_wait();
    assert!(status.success(), "ord-mcp exited abnormally: {stderr}");
    let _ = fs::remove_dir_all(&base);
}
