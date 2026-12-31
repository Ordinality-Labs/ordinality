use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::json;

use crate::tools::{build_tool_invocation, catalog, ToolArgsError};
use crate::workspace::{
    is_workspace_scoped_tool, resolve_workspace_from_resolve_payload, validate_workspace_name,
    REPO_WIDE_WORKSPACE_TOOLS,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ord-mcp-ws-unit-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn catalog_adds_optional_workspace_to_all_workspace_scoped_tools_only() {
    let tools = catalog();
    assert_eq!(tools.len(), 71);

    let mut repo_wide_count = 0usize;
    let mut scoped_count = 0usize;

    for tool in &tools {
        assert_eq!(
            tool.input_schema["additionalProperties"], false,
            "tool {} must keep additionalProperties: false",
            tool.name
        );
        let props = tool.input_schema["properties"]
            .as_object()
            .expect("properties object");

        if REPO_WIDE_WORKSPACE_TOOLS.contains(&tool.name.as_str()) {
            repo_wide_count += 1;
            assert!(
                !is_workspace_scoped_tool(&tool.name),
                "{} should not be workspace-scoped",
                tool.name
            );
            assert!(
                !props.contains_key("workspace"),
                "repo-wide tool {} must not accept workspace",
                tool.name
            );
        } else {
            scoped_count += 1;
            assert!(
                is_workspace_scoped_tool(&tool.name),
                "{} should be workspace-scoped",
                tool.name
            );
            let ws_schema = props.get("workspace").unwrap_or_else(|| {
                panic!(
                    "workspace-scoped tool {} missing workspace schema",
                    tool.name
                )
            });
            assert_eq!(ws_schema["type"], "string");
            assert_eq!(ws_schema["minLength"], 1);
            // workspace must always be optional
            if let Some(required) = tool.input_schema.get("required").and_then(|r| r.as_array()) {
                assert!(
                    !required.iter().any(|r| r == "workspace"),
                    "workspace must be optional on {}",
                    tool.name
                );
            }
        }
    }

    assert_eq!(repo_wide_count, 4);
    assert_eq!(scoped_count, 67);
}

#[test]
fn build_tool_invocation_extracts_workspace_and_enforces_additional_properties() {
    let inv =
        build_tool_invocation("ord_status", Some(&json!({ "workspace": "agent-a" }))).unwrap();
    assert_eq!(inv.args, vec!["status", "--no-snapshot"]);
    assert_eq!(inv.workspace.as_deref(), Some("agent-a"));

    let inv_stale = build_tool_invocation(
        "ord_workspace_update_stale",
        Some(&json!({ "workspace": "agent-b" })),
    )
    .unwrap();
    assert_eq!(inv_stale.args, vec!["workspace", "update-stale"]);
    assert_eq!(inv_stale.workspace.as_deref(), Some("agent-b"));

    let inv_none = build_tool_invocation("ord_status", Some(&json!({}))).unwrap();
    assert_eq!(inv_none.workspace, None);

    // Non-string workspace fails with InvalidParams.
    let err = build_tool_invocation("ord_status", Some(&json!({ "workspace": 42 }))).unwrap_err();
    assert!(matches!(err, ToolArgsError::InvalidParams(_)));

    // Unexpected keys on any tool fail with InvalidParams (additionalProperties: false).
    let err =
        build_tool_invocation("ord_status", Some(&json!({ "unexpected": true }))).unwrap_err();
    assert!(
        matches!(err, ToolArgsError::InvalidParams(ref m) if m.contains("unknown argument `unexpected`")),
        "unexpected error: {err:?}"
    );

    // Repo-wide registry tools reject `workspace` with InvalidParams.
    for repo_wide in REPO_WIDE_WORKSPACE_TOOLS {
        let err = build_tool_invocation(repo_wide, Some(&json!({ "workspace": "ws2" })))
            .expect_err("repo-wide tool must reject workspace parameter");
        assert!(
            matches!(err, ToolArgsError::InvalidParams(ref m) if m.contains("unknown argument `workspace`")),
            "unexpected error for {repo_wide}: {err:?}"
        );
    }
}

#[test]
fn validate_workspace_name_accepts_valid_names_and_rejects_paths() {
    for valid in ["default", "agent-a", "ws_2", "worker.1", "feature-x"] {
        validate_workspace_name(valid, "status")
            .unwrap_or_else(|e| panic!("expected `{valid}` to be valid, got {e:?}"));
    }

    for invalid in [
        "",
        ".",
        "..",
        "../other",
        "a/../b",
        "/tmp/repo",
        "dir/sub",
        "dir\\sub",
        "C:drive",
        "has space",
        "bad\nname",
        "bad\0name",
        "glob*",
        "what?",
        "quote\"",
    ] {
        let err = validate_workspace_name(invalid, "status")
            .expect_err(&format!("expected `{invalid}` to be rejected"));
        assert_eq!(err.kind(), "invalid_workspace");
        assert!(err.hint().is_some_and(|h| h.contains("ord_workspace_list")));
    }
}

#[test]
fn resolve_workspace_from_resolve_payload_validates_availability_staleness_and_canonical_dir() {
    let base = temp_dir("resolve");
    let ws_dir = base.join("ws-one");
    fs::create_dir_all(&ws_dir).unwrap();
    let canonical_ws = fs::canonicalize(&ws_dir).unwrap();
    let not_a_dir = base.join("plain-file.txt");
    fs::write(&not_a_dir, "hello").unwrap();
    let missing_dir = base.join("deleted-ws");

    // Exact match with found=true, available=true, and existing directory succeeds.
    let ok_payload = json!({
        "name": "ws-one",
        "found": true,
        "path": ws_dir.to_string_lossy(),
        "available": true,
        "stale": false,
        "unavailable_reason": null,
        "registered_workspaces": []
    });
    let resolved =
        resolve_workspace_from_resolve_payload(&ok_payload, "ws-one", "status", false).unwrap();
    assert_eq!(resolved, canonical_ws);

    // Stale workspace is rejected for normal tools with a recovery hint, but allowed for update-stale.
    let stale_payload = json!({
        "name": "ws-stale-working-copy",
        "found": true,
        "path": ws_dir.to_string_lossy(),
        "available": false,
        "stale": true,
        "unavailable_reason": "working copy is stale; run `ord workspace update-stale`",
        "registered_workspaces": []
    });
    let err = resolve_workspace_from_resolve_payload(
        &stale_payload,
        "ws-stale-working-copy",
        "status",
        false,
    )
    .unwrap_err();
    assert_eq!(err.kind(), "workspace_unavailable");
    assert!(err
        .hint()
        .is_some_and(|h| h.contains("ord_workspace_update_stale")));
    let recovered = resolve_workspace_from_resolve_payload(
        &stale_payload,
        "ws-stale-working-copy",
        "workspace",
        true,
    )
    .unwrap();
    assert_eq!(recovered, canonical_ws);

    // Missing directory is still rejected even when allow_stale is true.
    let missing_payload = json!({
        "name": "ws-stale-missing",
        "found": true,
        "path": missing_dir.to_string_lossy(),
        "available": false,
        "stale": false,
        "unavailable_reason": "workspace root does not exist",
        "registered_workspaces": []
    });
    let err = resolve_workspace_from_resolve_payload(
        &missing_payload,
        "ws-stale-missing",
        "workspace",
        true,
    )
    .unwrap_err();
    assert_eq!(err.kind(), "workspace_unavailable");

    // Unregistered workspace returns workspace_not_found with registered_workspaces hint.
    let not_found_payload = json!({
        "name": "ws",
        "found": false,
        "path": null,
        "available": false,
        "stale": false,
        "unavailable_reason": null,
        "registered_workspaces": ["default", "ws-one"]
    });
    let err = resolve_workspace_from_resolve_payload(&not_found_payload, "ws", "status", false)
        .unwrap_err();
    assert_eq!(err.kind(), "workspace_not_found");
    assert!(err.hint().is_some_and(|h| h.contains("ws-one")));

    // Path traversal is rejected as invalid_workspace.
    let err = resolve_workspace_from_resolve_payload(&ok_payload, "../other", "status", false)
        .unwrap_err();
    assert_eq!(err.kind(), "invalid_workspace");
    assert!(err.hint().is_some());

    // Unavailable workspace is rejected with workspace_unavailable and hint.
    let err = resolve_workspace_from_resolve_payload(
        &missing_payload,
        "ws-stale-missing",
        "status",
        false,
    )
    .unwrap_err();
    assert_eq!(err.kind(), "workspace_unavailable");
    assert!(err.message().contains("workspace root does not exist"));
    assert!(err
        .hint()
        .is_some_and(|h| h.contains("ord_workspace_prune")));

    // Registered path that is a file instead of a directory is rejected.
    let file_payload = json!({
        "name": "ws-file",
        "found": true,
        "path": not_a_dir.to_string_lossy(),
        "available": true,
        "stale": false,
        "unavailable_reason": null,
        "registered_workspaces": []
    });
    let err = resolve_workspace_from_resolve_payload(&file_payload, "ws-file", "status", false)
        .unwrap_err();
    assert_eq!(err.kind(), "workspace_unavailable");
    assert!(err.message().contains("not a directory"));

    // Non-absolute registered path is rejected.
    let rel_payload = json!({
        "name": "ws-relative",
        "found": true,
        "path": "relative/path",
        "available": true,
        "stale": false,
        "unavailable_reason": null,
        "registered_workspaces": []
    });
    let err = resolve_workspace_from_resolve_payload(&rel_payload, "ws-relative", "status", false)
        .unwrap_err();
    assert_eq!(err.kind(), "workspace_unavailable");
    assert!(err.message().contains("not absolute"));

    // Missing `found` field returns protocol error.
    let err =
        resolve_workspace_from_resolve_payload(&json!({}), "ws-one", "status", false).unwrap_err();
    assert_eq!(err.kind(), "protocol_error");

    let _ = fs::remove_dir_all(&base);
}
