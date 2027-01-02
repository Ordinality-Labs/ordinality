use std::fs;

use crate::common::{
    init_repo_and_keys, ord_binary, parse_tool_payload, run_ord, unique_temp_dir, McpSession,
};
use ord_mcp::toolsets::CORE_TOOLS;
use serde_json::{json, Value};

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

#[test]
fn default_toolset_is_core_and_blocked_calls_return_structured_recovery_hints() {
    let base = unique_temp_dir("default-core-policy");
    let repo = base.join("repo");
    fs::create_dir_all(&repo).unwrap();
    let bogus_ord = base.join("nonexistent-ord-binary");

    // 1. Omitting --toolset defaults to the 14-tool core profile.
    {
        let mut mcp = McpSession::spawn(&bogus_ord, &repo, &[]);
        let tools = list_tools(&mut mcp, 1);
        let names: Vec<&str> = tools
            .iter()
            .map(|t| t["name"].as_str().expect("tool name"))
            .collect();
        assert_eq!(
            names.len(),
            CORE_TOOLS.len(),
            "default tools/list must expose exactly the {} core tools, got: {names:?}",
            CORE_TOOLS.len()
        );
        for core_tool in CORE_TOOLS {
            assert!(
                names.contains(core_tool),
                "default core profile missing expected tool {core_tool}"
            );
        }

        // Blocked tool with resource alternative: ord_resolve_list -> ord://conflicts
        let blocked_resolve = mcp.call_tool(2, "ord_resolve_list", json!({}));
        assert_eq!(blocked_resolve["error"]["code"], -32602);
        let msg = blocked_resolve["error"]["message"].as_str().unwrap();
        assert!(msg.contains("ord_resolve_list"), "msg: {msg}");
        assert!(msg.contains("--toolset core"), "msg: {msg}");
        assert!(msg.contains("--toolset inspect"), "msg: {msg}");
        assert!(msg.contains("ord://conflicts"), "msg: {msg}");
        let data = &blocked_resolve["error"]["data"];
        assert_eq!(data["tool"], "ord_resolve_list");
        assert_eq!(data["active_flags"], json!(["--toolset core"]));
        assert_eq!(data["active_toolsets"], json!(["core"]));
        assert_eq!(data["required_toolsets"], json!(["inspect"]));
        assert_eq!(data["resource_alternative"], "ord://conflicts");
        assert!(data["recovery_hints"]
            .as_array()
            .is_some_and(|h| !h.is_empty()));

        // Blocked tool with resource alternative: ord_agent_policy -> ord://agent/policy
        let blocked_agent = mcp.call_tool(3, "ord_agent_policy", json!({}));
        assert_eq!(blocked_agent["error"]["code"], -32602);
        let agent_data = &blocked_agent["error"]["data"];
        assert_eq!(agent_data["tool"], "ord_agent_policy");
        assert_eq!(agent_data["required_toolsets"], json!(["agent"]));
        assert_eq!(agent_data["resource_alternative"], "ord://agent/policy");

        // Blocked tool without resource alternative: ord_pr_create
        let blocked_pr = mcp.call_tool(4, "ord_pr_create", json!({ "title": "t" }));
        assert_eq!(blocked_pr["error"]["code"], -32602);
        let pr_data = &blocked_pr["error"]["data"];
        assert_eq!(pr_data["tool"], "ord_pr_create");
        assert_eq!(pr_data["required_toolsets"], json!(["pr"]));
        assert!(pr_data.get("resource_alternative").is_none());

        // Blocked mutating tool: ord_branch_delete -> mutate
        let blocked_del = mcp.call_tool(5, "ord_branch_delete", json!({ "name": "feat" }));
        assert_eq!(blocked_del["error"]["code"], -32602);
        assert_eq!(
            blocked_del["error"]["data"]["required_toolsets"],
            json!(["mutate"])
        );

        // Prompts are hidden under default core and prompts/get explains enabling --toolset.
        assert!(list_prompts(&mut mcp, 6).is_empty());
        mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "prompts/get",
            "params": { "name": "resolve_conflicts" }
        }));
        let blocked_prompt = mcp.recv();
        assert_eq!(blocked_prompt["error"]["code"], -32602);
        let pmsg = blocked_prompt["error"]["message"].as_str().unwrap();
        assert!(pmsg.contains("--toolset core"), "pmsg: {pmsg}");
        assert!(pmsg.contains("--toolset inspect"), "pmsg: {pmsg}");

        let (status, _) = mcp.close_and_wait();
        assert!(status.success());
    }

    // 2. --toolset full exposes the full catalog including ord_rehearse_inventory and ord_rehearse_pairs.
    {
        let mut mcp = McpSession::spawn_full(&bogus_ord, &repo, &[]);
        let tools = list_tools(&mut mcp, 1);
        assert_eq!(tools.len(), ord_mcp::tools::catalog().len());
        for expected in [
            "ord_rehearse_inventory",
            "ord_rehearse_pairs",
            "ord_rehearse_plan",
            "ord_rehearse_package",
        ] {
            let tool = tools
                .iter()
                .find(|t| t["name"] == expected)
                .unwrap_or_else(|| panic!("{expected} missing from full catalog"));
            assert_eq!(tool["annotations"]["readOnlyHint"], true);
            assert_eq!(tool["annotations"]["openWorldHint"], false);
            assert_eq!(tool["annotations"]["destructiveHint"], false);
        }

        let (status, _) = mcp.close_and_wait();
        assert!(status.success());
    }

    // 3. --toolset inspect renders resolve_conflicts without blocked ord_* names
    //    and names `--toolset mutate`; --toolset inspect --read-only names `--read-only`.
    {
        let mut mcp =
            McpSession::spawn_with_args(&bogus_ord, &repo, &["--toolset", "inspect"], &[]);
        mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "prompts/get",
            "params": { "name": "resolve_conflicts" }
        }));
        let resp = mcp.recv();
        let text = resp["result"]["messages"][0]["content"]["text"]
            .as_str()
            .expect("rendered prompt text");
        assert!(text.contains("ord_resolve_show"));
        assert!(!text.contains("ord_resolve_apply"));
        assert!(text.contains("--toolset mutate"), "text: {text}");

        let (status, _) = mcp.close_and_wait();
        assert!(status.success());
    }
    {
        let mut mcp = McpSession::spawn_with_args(
            &bogus_ord,
            &repo,
            &["--toolset", "inspect", "--read-only"],
            &[],
        );
        mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "prompts/get",
            "params": { "name": "resolve_conflicts" }
        }));
        let resp = mcp.recv();
        let text = resp["result"]["messages"][0]["content"]["text"]
            .as_str()
            .expect("rendered prompt text");
        assert!(text.contains("ord_resolve_show"));
        assert!(!text.contains("ord_resolve_apply"));
        assert!(text.contains("--read-only"), "text: {text}");

        let (status, _) = mcp.close_and_wait();
        assert!(status.success());
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn mcp_rehearse_inventory_pairs_plan_out_and_from_rehearsal_roundtrip() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("mcp-rehearse-roundtrip");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join(".gitignore"), "rehearsal/\n").unwrap();
    fs::write(repo.join("shared.txt"), "base line\n").unwrap();
    fs::write(repo.join("clean_a.txt"), "a0\n").unwrap();
    fs::write(repo.join("clean_b.txt"), "b0\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "base"]);

    // feat-a modifies clean_a.txt (clean wave 1)
    run_ord(&ord, &repo, &key_dir, &["switch", "-c", "feat-a"]);
    fs::write(repo.join("clean_a.txt"), "a1\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "feat a"]);

    // feat-b modifies shared.txt (clean wave 1 alongside feat-a, conflicts with feat-c)
    run_ord(&ord, &repo, &key_dir, &["switch", "main"]);
    run_ord(&ord, &repo, &key_dir, &["switch", "-c", "feat-b"]);
    fs::write(repo.join("shared.txt"), "feat-b change\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "feat b"]);

    // feat-c modifies shared.txt differently (conflicts with feat-b -> wave 2)
    run_ord(&ord, &repo, &key_dir, &["switch", "main"]);
    run_ord(&ord, &repo, &key_dir, &["switch", "-c", "feat-c"]);
    fs::write(repo.join("shared.txt"), "feat-c change\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "feat c"]);

    run_ord(&ord, &repo, &key_dir, &["switch", "main"]);

    let key_dir_str = key_dir.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn_with_args(
        &ord,
        &repo,
        &["--toolset", "core,inspect,mutate"],
        &[("PQVCS_KEY_DIR", &key_dir_str)],
    );

    // 1. ord_rehearse_inventory
    let (inv_p, inv_err) = parse_tool_payload(&mcp.call_tool(
        1,
        "ord_rehearse_inventory",
        json!({ "candidates": ["feat-a", "feat-b", "feat-c"], "limit": 10 }),
    ));
    assert!(!inv_err, "ord_rehearse_inventory failed: {inv_p}");
    assert_eq!(inv_p["ok"], true);
    assert_eq!(inv_p["command"], "rehearse inventory");

    // 2. ord_rehearse_pairs with repository-relative `out`
    let pairs_out = repo.join("rehearsal").join("pairs.json");
    let (pairs_p, pairs_err) = parse_tool_payload(&mcp.call_tool(
        2,
        "ord_rehearse_pairs",
        json!({
            "base": "main",
            "candidates": ["feat-a", "feat-b", "feat-c"],
            "overlay_cap_mib": 64,
            "out": "rehearsal/pairs.json"
        }),
    ));
    assert!(!pairs_err, "ord_rehearse_pairs failed: {pairs_p}");
    assert_eq!(pairs_p["ok"], true);
    assert_eq!(pairs_p["command"], "rehearse pairs");
    let saved_pairs: Value =
        serde_json::from_str(&fs::read_to_string(&pairs_out).expect("pairs.json written"))
            .expect("valid pairs JSON");
    assert_eq!(saved_pairs, pairs_p);

    // 3. ord_rehearse_plan with repository-relative `out` and planning knobs
    let plan_out = repo.join("rehearsal").join("plan.json");
    let (plan_p, plan_err) = parse_tool_payload(&mcp.call_tool(
        3,
        "ord_rehearse_plan",
        json!({
            "base": "main",
            "candidates": ["feat-a", "feat-b", "feat-c"],
            "limit": 10,
            "overlay_cap_mib": 64,
            "group_size": 3,
            "orders": 2,
            "max_groups": 10,
            "out": "rehearsal/plan.json"
        }),
    ));
    assert!(!plan_err, "ord_rehearse_plan failed: {plan_p}");
    assert_eq!(plan_p["ok"], true);
    assert_eq!(plan_p["command"], "rehearse plan");
    let saved_plan: Value =
        serde_json::from_str(&fs::read_to_string(&plan_out).expect("plan.json written"))
            .expect("valid plan JSON");
    assert_eq!(saved_plan, plan_p);

    // 4. Reject writing inside .ord/, absolute paths, `..` traversal, and escaping symlinks
    let bad_out = repo.join(".ord").join("evil.json");
    let (bad_p, bad_err) = parse_tool_payload(&mcp.call_tool(
        4,
        "ord_rehearse_plan",
        json!({
            "base": "main",
            "candidates": ["feat-a", "feat-b"],
            "out": ".ord/evil.json"
        }),
    ));
    assert!(bad_err, "expected .ord/ out path to fail: {bad_p}");
    assert!(!bad_out.exists(), "must not create file inside .ord/");

    let outside_abs = base.join("outside-abs.json");
    let abs_resp = mcp.call_tool(
        40,
        "ord_rehearse_pairs",
        json!({
            "base": "main",
            "candidates": ["feat-a", "feat-b"],
            "out": outside_abs.to_string_lossy()
        }),
    );
    assert_eq!(abs_resp["error"]["code"], -32602);
    assert!(!outside_abs.exists(), "must not write absolute out path");

    let outside_rel = base.join("outside-rel.json");
    let rel_resp = mcp.call_tool(
        41,
        "ord_rehearse_plan",
        json!({
            "base": "main",
            "candidates": ["feat-a", "feat-b"],
            "out": "../outside-rel.json"
        }),
    );
    assert_eq!(rel_resp["error"]["code"], -32602);
    assert!(
        !outside_rel.exists(),
        "must not write .. traversal out path"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let escape_dir = base.join("escape-target");
        fs::create_dir_all(&escape_dir).unwrap();
        let canary = escape_dir.join("canary.json");
        fs::write(&canary, "untouched\n").unwrap();
        symlink(&escape_dir, repo.join("escape-link")).unwrap();

        let (sym_p, sym_err) = parse_tool_payload(&mcp.call_tool(
            42,
            "ord_rehearse_plan",
            json!({
                "base": "main",
                "candidates": ["feat-a", "feat-b"],
                "out": "escape-link/canary.json"
            }),
        ));
        assert!(
            sym_err,
            "expected escaping symlink out path to fail: {sym_p}"
        );
        assert_eq!(fs::read_to_string(&canary).unwrap(), "untouched\n");
        fs::remove_file(repo.join("escape-link")).unwrap();
    }

    // 5. Pass saved plan via from_rehearsal into ord_rehearse_package and ord_merge (dry_run)
    let (pkg_p, pkg_err) = parse_tool_payload(&mcp.call_tool(
        5,
        "ord_rehearse_package",
        json!({
            "candidate": "ord-branch:feat-c",
            "from_rehearsal": plan_out.to_string_lossy()
        }),
    ));
    assert!(!pkg_err, "ord_rehearse_package failed: {pkg_p}");
    assert_eq!(pkg_p["ok"], true);

    let (merge_p, merge_err) = parse_tool_payload(&mcp.call_tool(
        6,
        "ord_merge",
        json!({
            "from_rehearsal": plan_out.to_string_lossy(),
            "wave": 1,
            "dry_run": true
        }),
    ));
    assert!(!merge_err, "ord_merge --from-rehearsal failed: {merge_p}");
    assert_eq!(merge_p["ok"], true);

    let (status, stderr) = mcp.close_and_wait();
    assert!(status.success(), "ord-mcp exited abnormally: {stderr}");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn mcp_branch_and_workspace_dry_run_previews_without_mutating() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("mcp-branch-ws-dry-run");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("file.txt"), "v1\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "v1"]);
    run_ord(&ord, &repo, &key_dir, &["branch", "create", "feat-a"]);
    fs::write(repo.join("file.txt"), "v2\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "v2"]);
    run_ord(&ord, &repo, &key_dir, &["branch", "create", "feat-b"]);

    let ws2_dir = base.join("ws2");
    run_ord(
        &ord,
        &repo,
        &key_dir,
        &[
            "workspace",
            "add",
            ws2_dir.to_str().unwrap(),
            "--name",
            "ws2",
        ],
    );

    let key_dir_str = key_dir.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn_full(&ord, &repo, &[("PQVCS_KEY_DIR", &key_dir_str)]);

    let (branches_before, _) = parse_tool_payload(&mcp.call_tool(1, "ord_branch_list", json!({})));
    let (ws_before, _) = parse_tool_payload(&mcp.call_tool(2, "ord_workspace_list", json!({})));
    let (ops_before, _) =
        parse_tool_payload(&mcp.call_tool(3, "ord_log", json!({ "ops": true, "limit": 5 })));

    // 1. ord_branch_set dry_run
    let (set_p, set_err) = parse_tool_payload(&mcp.call_tool(
        4,
        "ord_branch_set",
        json!({ "name": "feat-a", "revision": "feat-b", "force": true, "dry_run": true }),
    ));
    assert!(!set_err, "ord_branch_set dry_run failed: {set_p}");
    assert_eq!(set_p["data"]["dry_run"], true);
    assert!(set_p["data"]["op_id"].is_null());

    // 2. ord_branch_rename dry_run
    let (ren_p, ren_err) = parse_tool_payload(&mcp.call_tool(
        5,
        "ord_branch_rename",
        json!({ "old": "feat-a", "new": "feat-renamed", "dry_run": true }),
    ));
    assert!(!ren_err, "ord_branch_rename dry_run failed: {ren_p}");
    assert_eq!(ren_p["data"]["dry_run"], true);
    assert_eq!(ren_p["data"]["old_name"], "feat-a");
    assert_eq!(ren_p["data"]["new_name"], "feat-renamed");
    assert!(ren_p["data"]["op_id"].is_null());

    // 3. ord_branch_delete dry_run
    let (del_p, del_err) = parse_tool_payload(&mcp.call_tool(
        6,
        "ord_branch_delete",
        json!({ "name": "feat-a", "dry_run": true }),
    ));
    assert!(!del_err, "ord_branch_delete dry_run failed: {del_p}");
    assert_eq!(del_p["data"]["dry_run"], true);
    assert_eq!(del_p["data"]["name"], "feat-a");
    assert!(del_p["data"]["op_id"].is_null());

    // 4. ord_workspace_remove dry_run
    let (ws_rem_p, ws_rem_err) = parse_tool_payload(&mcp.call_tool(
        7,
        "ord_workspace_remove",
        json!({ "name": "ws2", "dry_run": true }),
    ));
    assert!(
        !ws_rem_err,
        "ord_workspace_remove dry_run failed: {ws_rem_p}"
    );
    assert_eq!(ws_rem_p["data"]["dry_run"], true);
    assert_eq!(ws_rem_p["data"]["name"], "ws2");
    assert!(ws_rem_p["data"]["operation"].is_null());

    // Verify nothing mutated: branches, workspaces, oplog, and ws2 dir are unchanged.
    let (branches_after, _) = parse_tool_payload(&mcp.call_tool(8, "ord_branch_list", json!({})));
    let (ws_after, _) = parse_tool_payload(&mcp.call_tool(9, "ord_workspace_list", json!({})));
    let (ops_after, _) =
        parse_tool_payload(&mcp.call_tool(10, "ord_log", json!({ "ops": true, "limit": 5 })));
    assert_eq!(branches_before["data"], branches_after["data"]);
    assert_eq!(ws_before["data"], ws_after["data"]);
    assert_eq!(ops_before["data"], ops_after["data"]);
    assert!(
        ws2_dir.exists(),
        "ws2 directory must not be deleted on dry-run"
    );

    let (status, stderr) = mcp.close_and_wait();
    assert!(status.success(), "ord-mcp exited abnormally: {stderr}");
    let _ = fs::remove_dir_all(&base);
}
