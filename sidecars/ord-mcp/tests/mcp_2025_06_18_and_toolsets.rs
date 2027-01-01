//! End-to-end integration tests for `ord_file_show`, composable `--toolset`
//! profiles, MCP `2025-06-18` `structuredContent`, and `resources/read` error mapping.

mod common;

use std::fs;

use serde_json::{json, Value};

use common::{
    init_repo_and_keys, ord_binary, parse_tool_payload, run_ord, unique_temp_dir, McpSession,
};

fn initialize_with_version(mcp: &mut McpSession, id: i64, version: &str) -> Value {
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "initialize",
        "params": {
            "protocolVersion": version,
            "capabilities": {},
            "clientInfo": { "name": "test-client", "version": "0.1.0" }
        }
    }));
    let resp = mcp.recv();
    assert_eq!(resp["id"], id);
    assert_eq!(resp["result"]["protocolVersion"], version);
    resp
}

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
fn ord_file_show_and_structured_content_work_across_protocol_versions() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("file-show-structured");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("notes.txt"), "version-one\nline-two\n").unwrap();
    fs::write(repo.join("blob.bin"), [0x00u8, 0x01, 0x02, 0xff]).unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "v1 files"]);

    // Modify working copy so `@-` and `@` differ.
    fs::write(repo.join("notes.txt"), "working-copy-edit\n").unwrap();

    let key_dir_str = key_dir.to_string_lossy().into_owned();

    // 1. MCP 2025-06-18 includes structuredContent on both success and isError: true.
    {
        let mut mcp = McpSession::spawn(&ord, &repo, &[("PQVCS_KEY_DIR", &key_dir_str)]);
        initialize_with_version(&mut mcp, 1, "2025-06-18");

        // Read historical revision `@-` text file.
        let show_resp = mcp.call_tool(
            2,
            "ord_file_show",
            json!({ "path": "notes.txt", "revision": "@-" }),
        );
        let (payload, is_err) = parse_tool_payload(&show_resp);
        assert!(!is_err, "ord_file_show failed: {payload}");
        assert_eq!(payload["ok"], true);
        assert_eq!(payload["command"], "file show");
        assert_eq!(payload["data"]["path"], "notes.txt");
        assert_eq!(payload["data"]["encoding"], "utf8");
        assert_eq!(payload["data"]["content"], "version-one\nline-two\n");
        assert_eq!(payload["data"]["size"], 21);
        assert_eq!(payload["data"]["truncated"], false);
        assert_eq!(
            show_resp["result"]["structuredContent"], payload,
            "structuredContent must match parsed JSON envelope"
        );

        // Read binary file at `@-` -> base64.
        let bin_resp = mcp.call_tool(
            3,
            "ord_file_show",
            json!({ "path": "blob.bin", "revision": "@-" }),
        );
        let (bin_payload, bin_err) = parse_tool_payload(&bin_resp);
        assert!(!bin_err, "ord_file_show binary failed: {bin_payload}");
        assert_eq!(bin_payload["data"]["encoding"], "base64");
        assert_eq!(bin_payload["data"]["content"], "AAEC/w==");
        assert_eq!(bin_payload["data"]["size"], 4);
        assert_eq!(bin_resp["result"]["structuredContent"], bin_payload);

        // Bounded read with max_bytes.
        let trunc_resp = mcp.call_tool(
            4,
            "ord_file_show",
            json!({ "path": "notes.txt", "revision": "@-", "max_bytes": 11 }),
        );
        let (trunc_payload, trunc_err) = parse_tool_payload(&trunc_resp);
        assert!(
            !trunc_err,
            "ord_file_show truncated failed: {trunc_payload}"
        );
        assert_eq!(trunc_payload["data"]["content"], "version-one");
        assert_eq!(trunc_payload["data"]["truncated"], true);
        assert_eq!(trunc_payload["data"]["size"], 21);
        assert_eq!(trunc_payload["data"]["returned_bytes"], 11);

        // Missing path returns isError: true AND structuredContent under 2025-06-18.
        let missing_resp = mcp.call_tool(
            5,
            "ord_file_show",
            json!({ "path": "does-not-exist.txt", "revision": "@-" }),
        );
        let (missing_payload, missing_err) = parse_tool_payload(&missing_resp);
        assert!(missing_err, "expected isError: true for missing path");
        assert_eq!(missing_payload["error"]["kind"], "path_not_found");
        assert_eq!(missing_resp["result"]["structuredContent"], missing_payload);

        // Unknown revision returns isError: true AND structuredContent.
        let bad_rev_resp = mcp.call_tool(
            6,
            "ord_file_show",
            json!({ "path": "notes.txt", "revision": "no_such_rev_xyz" }),
        );
        let (bad_rev_payload, bad_rev_err) = parse_tool_payload(&bad_rev_resp);
        assert!(bad_rev_err, "expected isError: true for unknown revision");
        assert_eq!(bad_rev_payload["error"]["kind"], "unknown_revision");
        assert_eq!(bad_rev_resp["result"]["structuredContent"], bad_rev_payload);

        // Working copy was not touched.
        assert_eq!(
            fs::read_to_string(repo.join("notes.txt")).unwrap(),
            "working-copy-edit\n"
        );

        let (status, stderr) = mcp.close_and_wait();
        assert!(status.success(), "ord-mcp exited abnormally: {stderr}");
    }

    // 2. MCP 2024-11-05 omits structuredContent on both success and error.
    {
        let mut mcp = McpSession::spawn(&ord, &repo, &[("PQVCS_KEY_DIR", &key_dir_str)]);
        initialize_with_version(&mut mcp, 1, "2024-11-05");

        let ok_resp = mcp.call_tool(
            2,
            "ord_file_show",
            json!({ "path": "notes.txt", "revision": "@-" }),
        );
        assert!(
            ok_resp["result"].get("structuredContent").is_none(),
            "2024-11-05 must omit structuredContent on success: {ok_resp}"
        );

        let err_resp = mcp.call_tool(
            3,
            "ord_file_show",
            json!({ "path": "missing.txt", "revision": "@-" }),
        );
        assert_eq!(err_resp["result"]["isError"], true);
        assert!(
            err_resp["result"].get("structuredContent").is_none(),
            "2024-11-05 must omit structuredContent on error: {err_resp}"
        );

        let (status, stderr) = mcp.close_and_wait();
        assert!(status.success(), "ord-mcp exited abnormally: {stderr}");
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn toolset_profiles_filter_tools_list_and_reject_excluded_tools() {
    let base = unique_temp_dir("toolset-profiles");
    let repo = base.join("repo");
    fs::create_dir_all(&repo).unwrap();
    let bogus_ord = base.join("nonexistent-ord-binary");

    // 1. --toolset core exposes fewer than 20 tools including ord_file_show, rejects ord_pr_list.
    {
        let mut mcp = McpSession::spawn_with_args(&bogus_ord, &repo, &["--toolset", "core"], &[]);
        let tools = list_tools(&mut mcp, 1);
        assert!(!tools.is_empty());
        assert!(
            tools.len() < 20,
            "expected core toolset to have < 20 tools, got {}",
            tools.len()
        );
        assert!(tools.iter().any(|t| t["name"] == "ord_file_show"));
        assert!(tools.iter().any(|t| t["name"] == "ord_status"));
        assert!(tools.iter().any(|t| t["name"] == "ord_save"));
        assert!(!tools.iter().any(|t| t["name"] == "ord_pr_list"));
        assert!(!tools.iter().any(|t| t["name"] == "ord_agent_promote"));

        let blocked = mcp.call_tool(2, "ord_pr_list", json!({}));
        assert_eq!(blocked["error"]["code"], -32602);
        let msg = blocked["error"]["message"].as_str().unwrap();
        assert!(msg.contains("ord_pr_list"), "got: {msg}");
        assert!(msg.contains("--toolset core"), "got: {msg}");

        let (status, _) = mcp.close_and_wait();
        assert!(status.success());
    }

    // 2. Composable --toolset core,pr --read-only combines toolset and capability filters.
    {
        let mut mcp = McpSession::spawn_with_args(
            &bogus_ord,
            &repo,
            &["--toolset", "core,pr", "--read-only"],
            &[],
        );
        let tools = list_tools(&mut mcp, 1);
        assert!(tools.iter().any(|t| t["name"] == "ord_file_show"));
        assert!(tools.iter().any(|t| t["name"] == "ord_pr_list"));
        assert!(!tools.iter().any(|t| t["name"] == "ord_save"));
        assert!(!tools.iter().any(|t| t["name"] == "ord_pr_create"));

        let blocked_save = mcp.call_tool(2, "ord_save", json!({ "message": "blocked" }));
        assert_eq!(blocked_save["error"]["code"], -32602);
        assert!(blocked_save["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--read-only"));

        let (status, _) = mcp.close_and_wait();
        assert!(status.success());
    }

    let _ = fs::remove_dir_all(&base);
}

fn list_prompts(mcp: &mut McpSession, id: i64) -> Vec<Value> {
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "prompts/list"
    }));
    let resp = mcp.recv();
    assert_eq!(resp["id"], id);
    resp["result"]["prompts"]
        .as_array()
        .expect("prompts array")
        .clone()
}

fn get_prompt_rpc(mcp: &mut McpSession, id: i64, name: &str, args: Option<Value>) -> Value {
    let mut params = json!({ "name": name });
    if let Some(a) = args {
        params["arguments"] = a;
    }
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "prompts/get",
        "params": params
    }));
    let resp = mcp.recv();
    assert_eq!(resp["id"], id);
    resp
}

#[test]
fn toolset_profiles_gate_prompts_list_and_prompts_get() {
    let base = unique_temp_dir("toolset-prompts");
    let repo = base.join("repo");
    fs::create_dir_all(&repo).unwrap();
    let bogus_ord = base.join("nonexistent-ord-binary");

    // 1. --toolset core hides all prompts and rejects prompts/get with -32602.
    {
        let mut mcp = McpSession::spawn_with_args(&bogus_ord, &repo, &["--toolset", "core"], &[]);
        let prompts = list_prompts(&mut mcp, 1);
        assert!(
            prompts.is_empty(),
            "expected empty prompt catalog under --toolset core, got: {prompts:?}"
        );

        for (idx, name) in [
            "resolve_conflicts",
            "review_agent_run",
            "check_pr_readiness",
        ]
        .iter()
        .enumerate()
        {
            let resp = get_prompt_rpc(&mut mcp, 10 + idx as i64, name, None);
            assert_eq!(resp["error"]["code"], -32602, "prompt {name}: {resp}");
            let msg = resp["error"]["message"].as_str().unwrap();
            assert!(msg.contains(name), "got: {msg}");
            assert!(msg.contains("--toolset core"), "got: {msg}");
        }

        let (status, _) = mcp.close_and_wait();
        assert!(status.success());
    }

    // 2. --toolset inspect exposes only resolve_conflicts without ord_resolve_apply.
    {
        let mut mcp =
            McpSession::spawn_with_args(&bogus_ord, &repo, &["--toolset", "inspect"], &[]);
        let prompts = list_prompts(&mut mcp, 1);
        let names: Vec<&str> = prompts
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["resolve_conflicts"]);

        let rendered = get_prompt_rpc(&mut mcp, 2, "resolve_conflicts", None);
        let text = rendered["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap();
        assert!(text.contains("ord_resolve_show"));
        assert!(!text.contains("ord_resolve_apply"));

        let blocked = get_prompt_rpc(
            &mut mcp,
            3,
            "review_agent_run",
            Some(json!({ "run": "deadbeef" })),
        );
        assert_eq!(blocked["error"]["code"], -32602);
        assert!(blocked["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--toolset inspect"));

        let (status, _) = mcp.close_and_wait();
        assert!(status.success());
    }

    // 3. --toolset agent exposes only review_agent_run without ord_verify or ord_undo.
    {
        let mut mcp = McpSession::spawn_with_args(&bogus_ord, &repo, &["--toolset", "agent"], &[]);
        let prompts = list_prompts(&mut mcp, 1);
        let names: Vec<&str> = prompts
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["review_agent_run"]);

        let rendered = get_prompt_rpc(
            &mut mcp,
            2,
            "review_agent_run",
            Some(json!({ "run": "deadbeef" })),
        );
        let text = rendered["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap();
        assert!(text.contains("ord_agent_show"));
        assert!(text.contains("ord_agent_diff"));
        assert!(!text.contains("ord_verify"));
        assert!(!text.contains("ord_undo"));

        let (status, _) = mcp.close_and_wait();
        assert!(status.success());
    }

    // 4. --toolset pr exposes only check_pr_readiness.
    {
        let mut mcp = McpSession::spawn_with_args(&bogus_ord, &repo, &["--toolset", "pr"], &[]);
        let prompts = list_prompts(&mut mcp, 1);
        let names: Vec<&str> = prompts
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["check_pr_readiness"]);

        let rendered = get_prompt_rpc(&mut mcp, 2, "check_pr_readiness", None);
        let text = rendered["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap();
        assert!(text.contains("ord_pr_check"));
        assert!(text.contains("ord://status"));
        assert!(text.contains("ord://conflicts"));

        let (status, _) = mcp.close_and_wait();
        assert!(status.success());
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn resources_read_classifies_domain_and_spawn_errors() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("resource-error-codes");
    let non_repo = base.join("not-a-repo");
    fs::create_dir_all(&non_repo).unwrap();

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    let key_dir_str = key_dir.to_string_lossy().into_owned();

    // 1. Reading ord://status outside a repository returns -32002 RESOURCE_NOT_FOUND.
    {
        let mut mcp = McpSession::spawn(&ord, &non_repo, &[("PQVCS_KEY_DIR", &key_dir_str)]);
        mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "resources/read",
            "params": { "uri": "ord://status" }
        }));
        let resp = mcp.recv();
        assert_eq!(resp["id"], 1);
        assert_eq!(
            resp["error"]["code"], -32002,
            "expected RESOURCE_NOT_FOUND: {resp}"
        );
        assert_eq!(resp["error"]["data"]["kind"], "no_repository");
        assert!(resp["error"]["data"]["hint"]
            .as_str()
            .is_some_and(|h| !h.is_empty()));
        let (status, _) = mcp.close_and_wait();
        assert!(status.success());
    }

    // 2. Reading ord://workspace/nonexistent/status returns -32002 RESOURCE_NOT_FOUND,
    //    and ord://workspace/../escape/status returns -32602 INVALID_PARAMS.
    {
        let mut mcp = McpSession::spawn(&ord, &repo, &[("PQVCS_KEY_DIR", &key_dir_str)]);
        mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/read",
            "params": { "uri": "ord://workspace/nonexistent/status" }
        }));
        let missing = mcp.recv();
        assert_eq!(
            missing["error"]["code"], -32002,
            "expected RESOURCE_NOT_FOUND: {missing}"
        );
        assert_eq!(missing["error"]["data"]["kind"], "workspace_not_found");
        assert!(missing["error"]["data"]["hint"]
            .as_str()
            .is_some_and(|h| h.contains("ord_workspace_list")));

        mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/read",
            "params": { "uri": "ord://workspace/../escape/status" }
        }));
        let invalid = mcp.recv();
        assert_eq!(
            invalid["error"]["code"], -32602,
            "expected INVALID_PARAMS: {invalid}"
        );
        assert_eq!(invalid["error"]["data"]["kind"], "invalid_workspace");
        assert!(invalid["error"]["data"]["hint"]
            .as_str()
            .is_some_and(|h| !h.is_empty()));

        let (status, _) = mcp.close_and_wait();
        assert!(status.success());
    }

    // 3. Spawn failure still returns -32603 INTERNAL_ERROR.
    {
        let missing_bin = base.join("no-such-ord-binary");
        let mut mcp = McpSession::spawn(&missing_bin, &repo, &[]);
        mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "resources/read",
            "params": { "uri": "ord://status" }
        }));
        let spawn_err = mcp.recv();
        assert_eq!(
            spawn_err["error"]["code"], -32603,
            "expected INTERNAL_ERROR for spawn failure: {spawn_err}"
        );
        assert_eq!(spawn_err["error"]["data"]["kind"], "spawn_failed");
        let (status, _) = mcp.close_and_wait();
        assert!(status.success());
    }

    let _ = fs::remove_dir_all(&base);
}
