//! End-to-end stdio integration tests for `ord_context` path scoping and
//! parameter validation.

mod common;

use std::fs;

use serde_json::json;

use common::{init_repo_and_keys, ord_binary, parse_tool_payload, run_ord, McpSession};

#[test]
fn ord_context_paths_scopes_status_and_diffstat_and_rejects_invalid_paths() {
    let ord = ord_binary();
    let (base, repo, key_dir) = init_repo_and_keys("context-paths");

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::create_dir_all(repo.join("scoped")).unwrap();
    fs::create_dir_all(repo.join("unrelated")).unwrap();
    fs::write(repo.join("scoped/keep.rs"), "pub fn a() {}\n").unwrap();
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "initial"]);

    fs::write(
        repo.join("scoped/keep.rs"),
        "pub fn a() {}\npub fn b() {}\n",
    )
    .unwrap();
    for i in 0..120usize {
        fs::write(
            repo.join(format!("unrelated/noise_{i:03}.rs")),
            format!("pub fn n_{i}() -> usize {{ {i} }}\n"),
        )
        .unwrap();
    }

    let key_dir_str = key_dir.to_string_lossy().into_owned();
    let mut mcp = McpSession::spawn(&ord, &repo, &[("PQVCS_KEY_DIR", &key_dir_str)]);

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
    let _ = mcp.recv();
    mcp.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));

    let resp = mcp.call_tool(
        2,
        "ord_context",
        json!({ "max_bytes": 4096, "paths": ["scoped"] }),
    );
    let (payload, is_error) = parse_tool_payload(&resp);
    assert!(!is_error, "ord_context failed: {payload}");
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["data"]["status"]["summary"]["changes_count"], 1);
    assert_eq!(
        payload["data"]["status"]["changes"][0]["path"],
        "scoped/keep.rs"
    );
    assert_eq!(payload["data"]["diffstat"]["summary"]["files_changed"], 1);
    assert_eq!(
        payload["data"]["diffstat"]["files"][0]["path"],
        "scoped/keep.rs"
    );
    for section in ["branches", "log", "workspaces"] {
        assert!(
            payload["data"].get(section).is_some(),
            "expected `{section}` to be preserved: {payload}"
        );
    }

    for (id, bad_paths) in [(3, json!("scoped")), (4, json!([42])), (5, json!([""]))] {
        let err_resp = mcp.call_tool(id, "ord_context", json!({ "paths": bad_paths }));
        assert_eq!(
            err_resp["error"]["code"], -32602,
            "expected INVALID_PARAMS for paths={bad_paths}, got {err_resp}"
        );
    }

    let (status, _) = mcp.close_and_wait();
    assert!(status.success());
    let _ = fs::remove_dir_all(&base);
}
