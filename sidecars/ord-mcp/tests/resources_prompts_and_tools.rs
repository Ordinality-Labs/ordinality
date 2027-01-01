//! End-to-end integration tests for MCP resources, prompts, and expanded workflow tools.

mod common;

use std::fs;

use serde_json::{json, Value};

use common::{init_repo_and_keys, ord_binary, parse_tool_payload, run_ord, McpSession};

#[test]
fn resources_list_and_read_work_against_real_repo() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("resources");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("notes.txt"), "line one\nline two\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "initial notes"]);

    let key_dir_str = key_dir.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn(&ord, &repo, &[("PQVCS_KEY_DIR", &key_dir_str)]);

    // 1. initialize advertises resources and prompts capabilities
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
    let init = mcp.recv();
    assert!(init["result"]["capabilities"]["resources"].is_object());
    assert!(init["result"]["capabilities"]["prompts"].is_object());

    // 2. resources/list returns all 6 read-only URIs
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "resources/list"
    }));
    let list = mcp.recv();
    let resources = list["result"]["resources"]
        .as_array()
        .expect("resources array");
    assert_eq!(resources.len(), 6);
    let uris: Vec<&str> = resources
        .iter()
        .map(|r| r["uri"].as_str().expect("uri"))
        .collect();
    for expected in [
        "ord://context",
        "ord://status",
        "ord://branches",
        "ord://conflicts",
        "ord://agent/policy",
        "ord://log/recent",
    ] {
        assert!(uris.contains(&expected), "missing resource URI {expected}");
    }

    // 3. resources/read returns valid ordinality.cli.v1 JSON envelopes for each URI
    for (idx, uri) in [
        "ord://context",
        "ord://status",
        "ord://branches",
        "ord://conflicts",
        "ord://agent/policy",
        "ord://log/recent",
    ]
    .iter()
    .enumerate()
    {
        let id = 10 + idx as i64;
        mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "resources/read",
            "params": { "uri": uri }
        }));
        let resp = mcp.recv();
        assert_eq!(resp["id"], id);
        let contents = resp["result"]["contents"]
            .as_array()
            .expect("contents array");
        assert_eq!(contents.len(), 1);
        assert_eq!(contents[0]["uri"], *uri);
        assert_eq!(contents[0]["mimeType"], "application/json");
        let parsed: Value =
            serde_json::from_str(contents[0]["text"].as_str().expect("text")).expect("valid JSON");
        assert_eq!(parsed["schema"], "ordinality.cli.v1");
        assert_eq!(parsed["ok"], true);
    }

    // 4. Unknown resource URI returns RESOURCE_NOT_FOUND (-32002)
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "resources/read",
        "params": { "uri": "ord://nonexistent" }
    }));
    let err_resp = mcp.recv();
    assert_eq!(err_resp["error"]["code"], -32002);

    let (status, stderr) = mcp.close_and_wait();
    assert!(status.success(), "ord-mcp exited abnormally: {stderr}");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn prompts_list_and_get_render_guided_workflows() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("prompts");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    let key_dir_str = key_dir.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn_with_args(
        &ord,
        &repo,
        &["--toolset", "full"],
        &[("PQVCS_KEY_DIR", &key_dir_str)],
    );

    // 1. prompts/list
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "prompts/list"
    }));
    let list = mcp.recv();
    let prompts = list["result"]["prompts"].as_array().expect("prompts array");
    assert_eq!(prompts.len(), 3);

    // 2. prompts/get for each workflow
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "prompts/get",
        "params": { "name": "resolve_conflicts", "arguments": { "path": "src/main.rs" } }
    }));
    let r1 = mcp.recv();
    assert!(r1["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap()
        .contains("src/main.rs"));

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "prompts/get",
        "params": { "name": "review_agent_run", "arguments": { "run": "abcd1234" } }
    }));
    let r2 = mcp.recv();
    assert!(r2["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap()
        .contains("abcd1234"));

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "prompts/get",
        "params": { "name": "check_pr_readiness", "arguments": { "base": "main", "head": "feat" } }
    }));
    let r3 = mcp.recv();
    let text3 = r3["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap();
    assert!(text3.contains("main"));
    assert!(text3.contains("feat"));

    // 3. Missing required argument or unknown prompt returns INVALID_PARAMS (-32602)
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "prompts/get",
        "params": { "name": "review_agent_run" }
    }));
    assert_eq!(mcp.recv()["error"]["code"], -32602);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "prompts/get",
        "params": { "name": "no_such_prompt" }
    }));
    assert_eq!(mcp.recv()["error"]["code"], -32602);

    let (status, stderr) = mcp.close_and_wait();
    assert!(status.success(), "ord-mcp exited abnormally: {stderr}");
    let _ = fs::remove_dir_all(base);
}

#[test]
fn expanded_file_workspace_and_history_tools_work_against_real_repo() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("expanded-tools");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("alpha.txt"), "alpha one\nneedle here\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "add alpha"]);

    let key_dir_str = key_dir.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn_with_args(
        &ord,
        &repo,
        &["--toolset", "full"],
        &[("PQVCS_KEY_DIR", &key_dir_str)],
    );

    // File inspection tools: ord_file_list, ord_file_search, ord_file_annotate
    let (list_p, list_err) = parse_tool_payload(&mcp.call_tool(1, "ord_file_list", json!({})));
    assert!(!list_err, "ord_file_list failed: {list_p}");
    assert_eq!(list_p["ok"], true);

    let (search_p, search_err) = parse_tool_payload(&mcp.call_tool(
        2,
        "ord_file_search",
        json!({ "pattern": "needle", "fixed_strings": true }),
    ));
    assert!(!search_err, "ord_file_search failed: {search_p}");
    assert_eq!(search_p["ok"], true);

    let (ann_p, ann_err) = parse_tool_payload(&mcp.call_tool(
        3,
        "ord_file_annotate",
        json!({ "path": "alpha.txt", "lines": "1,2" }),
    ));
    assert!(!ann_err, "ord_file_annotate failed: {ann_p}");
    assert_eq!(ann_p["ok"], true);

    // Working-copy tools: ord_stash (push, list, pop) and ord_restore
    fs::write(
        repo.join("alpha.txt"),
        "alpha one\nneedle here\ntemp edit\n",
    )
    .unwrap();
    let (stash_push, sp_err) = parse_tool_payload(&mcp.call_tool(
        4,
        "ord_stash",
        json!({ "action": "push", "message": "wip edit" }),
    ));
    assert!(!sp_err, "ord_stash push failed: {stash_push}");
    assert_eq!(stash_push["ok"], true);

    let (stash_list, sl_err) = parse_tool_payload(&mcp.call_tool(5, "ord_stash_list", json!({})));
    assert!(!sl_err, "ord_stash_list failed: {stash_list}");
    assert_eq!(stash_list["ok"], true);

    let (stash_show, ss_err) =
        parse_tool_payload(&mcp.call_tool(12, "ord_stash_show", json!({ "stat": true })));
    assert!(!ss_err, "ord_stash_show failed: {stash_show}");
    assert_eq!(stash_show["ok"], true);

    let (stash_pop, pop_err) =
        parse_tool_payload(&mcp.call_tool(6, "ord_stash", json!({ "action": "pop" })));
    assert!(!pop_err, "ord_stash pop failed: {stash_pop}");
    assert_eq!(stash_pop["ok"], true);

    let (restore_p, rest_err) =
        parse_tool_payload(&mcp.call_tool(7, "ord_restore", json!({ "paths": ["alpha.txt"] })));
    assert!(!rest_err, "ord_restore failed: {restore_p}");
    assert_eq!(restore_p["ok"], true);

    // Workspace lifecycle tools: ord_workspace_add, ord_workspace_prune (dry_run), ord_workspace_remove
    let ws2_dir = base.join("ws2");
    let (ws_add, ws_add_err) = parse_tool_payload(&mcp.call_tool(
        8,
        "ord_workspace_add",
        json!({ "path": ws2_dir.to_string_lossy(), "name": "ws2" }),
    ));
    assert!(!ws_add_err, "ord_workspace_add failed: {ws_add}");
    assert_eq!(ws_add["ok"], true);

    let (ws_prune, ws_prune_err) =
        parse_tool_payload(&mcp.call_tool(9, "ord_workspace_prune", json!({ "dry_run": true })));
    assert!(!ws_prune_err, "ord_workspace_prune failed: {ws_prune}");
    assert_eq!(ws_prune["ok"], true);

    let (ws_rm, ws_rm_err) =
        parse_tool_payload(&mcp.call_tool(10, "ord_workspace_remove", json!({ "name": "ws2" })));
    assert!(!ws_rm_err, "ord_workspace_remove failed: {ws_rm}");
    assert_eq!(ws_rm["ok"], true);

    // History editing dry-runs: ord_absorb
    let (absorb_p, absorb_err) =
        parse_tool_payload(&mcp.call_tool(11, "ord_absorb", json!({ "dry_run": true })));
    assert!(!absorb_err, "ord_absorb dry_run failed: {absorb_p}");
    assert_eq!(absorb_p["ok"], true);

    let (status, stderr) = mcp.close_and_wait();
    assert!(status.success(), "ord-mcp exited abnormally: {stderr}");
    let _ = fs::remove_dir_all(base);
}
