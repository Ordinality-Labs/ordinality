use std::collections::HashSet;

use serde_json::{json, Value};

use crate::tools::{build_tool_invocation, catalog, find_tool, ToolArgsError};

fn invocation_args(name: &str, raw_args: Option<&Value>) -> Result<Vec<String>, ToolArgsError> {
    build_tool_invocation(name, raw_args).map(|inv| inv.args)
}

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
fn catalog_contains_expected_read_and_write_tools_with_valid_schemas() {
    let tools = catalog();
    assert_eq!(tools.len(), 99);

    let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    let unique: HashSet<&str> = names.iter().copied().collect();
    assert_eq!(unique.len(), names.len(), "duplicate tool names in catalog");

    for required in [
        "ord_context",
        "ord_status",
        "ord_diff",
        "ord_log",
        "ord_show",
        "ord_branch_list",
        "ord_agent_list",
        "ord_agent_show",
        "ord_agent_policy",
        "ord_agent_checkpoint",
        "ord_agent_checkpoint_list",
        "ord_agent_rollback",
        "ord_agent_diff",
        "ord_agent_compare",
        "ord_agent_promote",
        "ord_agent_close",
        "ord_rehearse_inventory",
        "ord_rehearse_pairs",
        "ord_rehearse_plan",
        "ord_rehearse_package",
        "ord_range_diff",
        "ord_provenance",
        "ord_bisect_status",
        "ord_bisect_start",
        "ord_bisect_good",
        "ord_bisect_bad",
        "ord_bisect_skip",
        "ord_bisect_run",
        "ord_bisect_reset",
        "ord_doctor",
        "ord_doctor_fix",
        "ord_verify",
        "ord_proof_show",
        "ord_resolve_list",
        "ord_resolve_show",
        "ord_workspace_list",
        "ord_workspace_add",
        "ord_workspace_remove",
        "ord_workspace_prune",
        "ord_workspace_update_stale",
        "ord_pr_check",
        "ord_pr_status",
        "ord_pr_view",
        "ord_pr_comments",
        "ord_pr_checks",
        "ord_pr_list",
        "ord_pr_create",
        "ord_file_show",
        "ord_file_list",
        "ord_file_search",
        "ord_file_annotate",
        "ord_fetch",
        "ord_pull",
        "ord_push",
        "ord_rebase",
        "ord_squash",
        "ord_absorb",
        "ord_merge",
        "ord_stash_list",
        "ord_stash_show",
        "ord_stash",
        "ord_restore",
        "ord_save",
        "ord_describe",
        "ord_switch",
        "ord_undo",
        "ord_redo",
        "ord_resolve_apply",
        "ord_branch_create",
        "ord_branch_set",
        "ord_branch_rename",
        "ord_branch_track",
        "ord_branch_untrack",
        "ord_branch_delete",
    ] {
        assert!(names.contains(&required), "missing tool {required}");
    }

    // Commands excluded from --json support or human-only must never be exposed.
    for forbidden in [
        "ord_op_abandon",
        "ord_completions",
        "ord_agent",
        "ord_git_lfs",
        "ord_git_submodule",
        "ord_proof_protect",
        "ord_hosted_enroll",
        "ord_key_create",
    ] {
        assert!(!names.contains(&forbidden), "forbidden tool {forbidden}");
    }

    for tool in &tools {
        assert_eq!(tool.input_schema["type"], "object");
        assert_eq!(
            tool.input_schema["additionalProperties"], false,
            "tool {} must set additionalProperties: false",
            tool.name
        );
        let expected_open_world = OPEN_WORLD_TOOLS.contains(&tool.name.as_str());
        assert_eq!(
            tool.annotations.open_world_hint, expected_open_world,
            "unexpected openWorldHint for {}",
            tool.name
        );
        if tool.annotations.read_only_hint {
            assert!(!tool.annotations.destructive_hint);
            assert!(tool.annotations.idempotent_hint);
        }
    }

    let agent_list = tools
        .iter()
        .find(|t| t.name == "ord_agent_list")
        .expect("ord_agent_list present");
    assert_eq!(
        agent_list.input_schema["properties"]["status"]["enum"],
        json!(["active", "ended", "closed", "dead"])
    );
}

#[test]
fn agent_list_validates_run_status_enum() {
    for valid in ["active", "ended", "closed", "dead"] {
        let args = invocation_args("ord_agent_list", Some(&json!({ "status": valid }))).unwrap();
        assert_eq!(args, vec!["agent", "list", "--status", valid]);
    }
    for invalid in ["completed", "failed", "running", ""] {
        let err = invocation_args("ord_agent_list", Some(&json!({ "status": invalid })))
            .expect_err("invalid status must be rejected");
        assert!(
            matches!(err, ToolArgsError::InvalidParams(ref msg) if msg.contains("active, ended, closed, or dead")),
            "unexpected error for {invalid}: {err:?}"
        );
    }
}

#[test]
fn resolve_list_and_show_build_expected_args() {
    assert_eq!(
        invocation_args("ord_resolve_list", Some(&json!({}))).unwrap(),
        vec!["resolve", "--list"]
    );
    assert_eq!(
        invocation_args("ord_resolve_list", Some(&json!({ "revision": "@-" }))).unwrap(),
        vec!["resolve", "--list", "-r", "@-"]
    );

    assert_eq!(
        invocation_args("ord_resolve_show", Some(&json!({}))).unwrap(),
        vec!["resolve", "--show", "--all"]
    );
    assert_eq!(
        invocation_args(
            "ord_resolve_show",
            Some(&json!({ "revision": "@", "paths": ["a.txt", "b.txt"] }))
        )
        .unwrap(),
        vec!["resolve", "-r", "@", "--show", "--", "a.txt", "b.txt"]
    );
    assert!(invocation_args(
        "ord_resolve_show",
        Some(&json!({ "all": true, "paths": ["a.txt"] }))
    )
    .is_err());
    assert!(invocation_args("ord_resolve_show", Some(&json!({ "all": false }))).is_err());
}

#[test]
fn agent_self_supervision_arg_builders_validate_and_format() {
    assert_eq!(
        invocation_args("ord_agent_policy", Some(&json!({}))).unwrap(),
        vec!["agent", "policy"]
    );
    assert_eq!(
        invocation_args("ord_agent_policy", Some(&json!({ "profile": "strict" }))).unwrap(),
        vec!["agent", "policy", "--profile", "strict"]
    );
    assert_eq!(
        invocation_args(
            "ord_agent_policy",
            Some(&json!({ "check_paths": ["src/a.rs", "Cargo.toml"] }))
        )
        .unwrap(),
        vec![
            "agent",
            "policy",
            "--check-path",
            "src/a.rs",
            "--check-path",
            "Cargo.toml"
        ]
    );
    assert!(invocation_args("ord_agent_policy", Some(&json!({ "check_paths": [""] }))).is_err());

    assert_eq!(
        invocation_args(
            "ord_agent_checkpoint",
            Some(&json!({ "name": "before-refactor", "message": "safe state" }))
        )
        .unwrap(),
        vec![
            "agent",
            "checkpoint",
            "-m",
            "safe state",
            "--",
            "before-refactor"
        ]
    );
    assert!(invocation_args("ord_agent_checkpoint", Some(&json!({}))).is_err());

    assert_eq!(
        invocation_args("ord_agent_checkpoint_list", Some(&json!({ "run": "abcd" }))).unwrap(),
        vec!["agent", "checkpoint", "list", "--run", "abcd"]
    );

    assert_eq!(
        invocation_args(
            "ord_agent_rollback",
            Some(&json!({ "name": "cp1", "run": "abcd", "dry_run": true }))
        )
        .unwrap(),
        vec![
            "agent",
            "rollback",
            "--run",
            "abcd",
            "--dry-run",
            "--",
            "cp1"
        ]
    );
    assert_eq!(
        invocation_args(
            "ord_agent_rollback",
            Some(&json!({ "name": "cp1", "run": "abcd" }))
        )
        .unwrap(),
        vec!["agent", "rollback", "--run", "abcd", "--yes", "--", "cp1"]
    );
    assert_eq!(
        invocation_args(
            "ord_agent_rollback",
            Some(&json!({ "to_start": true, "force": true }))
        )
        .unwrap(),
        vec!["agent", "rollback", "--to-start", "--yes", "--force"]
    );
    assert!(invocation_args("ord_agent_rollback", Some(&json!({}))).is_err());
    assert!(invocation_args(
        "ord_agent_rollback",
        Some(&json!({ "name": "cp1", "to_start": true }))
    )
    .is_err());

    assert_eq!(
        invocation_args(
            "ord_agent_diff",
            Some(&json!({ "run": "abcd", "stat": true, "paths": ["src/lib.rs"] }))
        )
        .unwrap(),
        vec!["agent", "diff", "--stat", "--", "abcd", "src/lib.rs"]
    );

    assert_eq!(
        invocation_args(
            "ord_agent_compare",
            Some(&json!({ "runs": ["aa11", "bb22"], "stat": true, "paths": ["src"] }))
        )
        .unwrap(),
        vec!["agent", "compare", "--stat", "--path", "src", "--", "aa11", "bb22"]
    );
    assert!(invocation_args("ord_agent_compare", Some(&json!({ "runs": ["aa11"] }))).is_err());

    assert_eq!(
        invocation_args(
            "ord_agent_promote",
            Some(&json!({
                "run": "aa11",
                "save": true,
                "message": "promote winner",
                "discard": ["bb22"]
            }))
        )
        .unwrap(),
        vec![
            "agent",
            "promote",
            "--save",
            "-m",
            "promote winner",
            "--discard",
            "bb22",
            "--",
            "aa11"
        ]
    );
    assert!(invocation_args(
        "ord_agent_promote",
        Some(&json!({ "run": "aa11", "save": true }))
    )
    .is_err());
    assert_eq!(
        invocation_args(
            "ord_agent_promote",
            Some(&json!({ "run": "aa11", "save": true, "dry_run": true, "keep_workspaces": true }))
        )
        .unwrap(),
        vec![
            "agent",
            "promote",
            "--save",
            "--dry-run",
            "--keep-workspaces",
            "--",
            "aa11"
        ]
    );
}

#[test]
fn workspace_and_pr_arg_builders_validate_and_format() {
    assert_eq!(
        invocation_args("ord_workspace_list", Some(&json!({}))).unwrap(),
        vec!["workspace", "list", "--status"]
    );
    assert_eq!(
        invocation_args("ord_workspace_list", Some(&json!({ "status": false }))).unwrap(),
        vec!["workspace", "list"]
    );

    assert_eq!(
        invocation_args(
            "ord_pr_check",
            Some(&json!({
                "head": "feat",
                "base": "main",
                "against": ["other"],
                "require_trusted": true,
                "local_trust_only": true,
                "overlay_cap_mib": 64
            }))
        )
        .unwrap(),
        vec![
            "pr",
            "check",
            "--head",
            "feat",
            "--base",
            "main",
            "--against",
            "other",
            "--overlay-cap-mib",
            "64",
            "--require-trusted",
            "--local-trust-only"
        ]
    );
    assert!(invocation_args(
        "ord_pr_check",
        Some(&json!({ "head": "feat", "stack": true }))
    )
    .is_err());
    assert!(invocation_args(
        "ord_pr_check",
        Some(&json!({ "compare": "@--", "predecessors": true }))
    )
    .is_err());

    assert_eq!(
        invocation_args(
            "ord_pr_status",
            Some(&json!({ "stack": true, "base": "main", "forge": "github", "repo": "org/repo" }))
        )
        .unwrap(),
        vec![
            "pr", "status", "--stack", "--base", "main", "--forge", "github", "--repo", "org/repo"
        ]
    );
    assert!(invocation_args("ord_pr_status", Some(&json!({ "base": "main" }))).is_err());
    assert!(invocation_args("ord_pr_status", Some(&json!({ "forge": "bitbucket" }))).is_err());

    assert_eq!(
        invocation_args(
            "ord_pr_view",
            Some(&json!({ "number": 42, "no_diff": true, "comments": true, "unresolved": true }))
        )
        .unwrap(),
        vec![
            "pr",
            "view",
            "--no-diff",
            "--comments",
            "--unresolved",
            "42"
        ]
    );
    assert!(invocation_args("ord_pr_view", Some(&json!({ "unresolved": true }))).is_err());

    assert_eq!(
        invocation_args(
            "ord_pr_comments",
            Some(&json!({ "number": 7, "unresolved": true, "remote": "upstream" }))
        )
        .unwrap(),
        vec![
            "pr",
            "comments",
            "--unresolved",
            "--remote",
            "upstream",
            "7"
        ]
    );

    assert_eq!(
        invocation_args(
            "ord_pr_checks",
            Some(&json!({
                "number": 9,
                "required": true,
                "failed_logs": true,
                "max_log_bytes": 4096
            }))
        )
        .unwrap(),
        vec![
            "pr",
            "checks",
            "--required",
            "--failed-logs",
            "--max-log-bytes",
            "4096",
            "9"
        ]
    );
    assert!(invocation_args(
        "ord_pr_checks",
        Some(&json!({ "number": 9, "stack": true }))
    )
    .is_err());
    assert!(invocation_args("ord_pr_checks", Some(&json!({ "base": "main" }))).is_err());
    assert!(invocation_args("ord_pr_checks", Some(&json!({ "max_log_bytes": 0 }))).is_err());
}

#[test]
fn undo_passes_yes_only_for_confirmable_non_dry_run_modes() {
    let plain = invocation_args("ord_undo", Some(&json!({}))).unwrap();
    assert_eq!(plain, vec!["undo"]);

    let run_dry =
        invocation_args("ord_undo", Some(&json!({"run": "abc", "dry_run": true}))).unwrap();
    assert_eq!(run_dry, vec!["undo", "--run", "abc", "--dry-run"]);

    let run_apply = invocation_args("ord_undo", Some(&json!({"run": "abc"}))).unwrap();
    assert_eq!(run_apply, vec!["undo", "--run", "abc", "--yes"]);

    let op_apply = invocation_args("ord_undo", Some(&json!({"op": "abc"}))).unwrap();
    assert_eq!(op_apply, vec!["undo", "--op", "abc", "--yes"]);

    let op_dry = invocation_args("ord_undo", Some(&json!({"op": "abc", "dry_run": true}))).unwrap();
    assert_eq!(op_dry, vec!["undo", "--op", "abc", "--dry-run"]);

    let restore_apply = invocation_args("ord_op_restore", Some(&json!({"op": "abc"}))).unwrap();
    assert_eq!(restore_apply, vec!["op", "restore", "--yes", "--", "abc"]);

    let restore_dry = invocation_args(
        "ord_op_restore",
        Some(&json!({"op": "abc", "dry_run": true})),
    )
    .unwrap();
    assert_eq!(restore_dry, vec!["op", "restore", "--dry-run", "--", "abc"]);
}

#[test]
fn resolve_apply_validates_mutually_exclusive_modes() {
    assert!(invocation_args("ord_resolve_apply", Some(&json!({"all": true}))).is_err());
    assert!(invocation_args(
        "ord_resolve_apply",
        Some(&json!({"take": "ours", "mark_resolved": true, "all": true}))
    )
    .is_err());
    let args = invocation_args(
        "ord_resolve_apply",
        Some(&json!({"take": "ours", "paths": ["a.txt"], "dry_run": true})),
    )
    .unwrap();
    assert_eq!(
        args,
        vec!["resolve", "--take", "ours", "--dry-run", "--", "a.txt"]
    );
}

#[test]
fn workspace_mutate_and_agent_close_arg_builders_validate_and_format() {
    assert_eq!(
        invocation_args(
            "ord_workspace_add",
            Some(&json!({ "path": "../ws2", "name": "ws2", "revision": "@-" }))
        )
        .unwrap(),
        vec![
            "workspace",
            "add",
            "--name",
            "ws2",
            "-r",
            "@-",
            "--",
            "../ws2"
        ]
    );
    assert!(invocation_args("ord_workspace_add", Some(&json!({}))).is_err());

    assert_eq!(
        invocation_args(
            "ord_workspace_remove",
            Some(&json!({ "name": "ws2", "force": true }))
        )
        .unwrap(),
        vec!["workspace", "remove", "--force", "--", "ws2"]
    );
    assert_eq!(
        invocation_args("ord_workspace_prune", Some(&json!({ "dry_run": true }))).unwrap(),
        vec!["workspace", "prune", "--dry-run"]
    );
    assert_eq!(
        invocation_args("ord_workspace_update_stale", Some(&json!({}))).unwrap(),
        vec!["workspace", "update-stale"]
    );

    assert_eq!(
        invocation_args(
            "ord_agent_close",
            Some(&json!({ "run": "deadbeef", "snapshot": true }))
        )
        .unwrap(),
        vec!["agent", "close", "--snapshot", "--", "deadbeef"]
    );
    assert_eq!(
        invocation_args("ord_agent_close", Some(&json!({ "all": true }))).unwrap(),
        vec!["agent", "close", "--all"]
    );
    assert!(invocation_args("ord_agent_close", Some(&json!({}))).is_err());
    assert!(invocation_args(
        "ord_agent_close",
        Some(&json!({ "run": "abc", "all": true }))
    )
    .is_err());
}

#[test]
fn remote_and_pr_new_arg_builders_validate_and_format() {
    assert_eq!(
        invocation_args(
            "ord_fetch",
            Some(&json!({ "remote": "origin", "refspecs": ["main"], "prune": true }))
        )
        .unwrap(),
        vec!["fetch", "--prune", "--", "origin", "main"]
    );
    assert!(invocation_args(
        "ord_fetch",
        Some(&json!({ "all": true, "remote": "origin" }))
    )
    .is_err());
    assert!(invocation_args("ord_fetch", Some(&json!({ "refspecs": ["main"] }))).is_err());

    assert_eq!(
        invocation_args(
            "ord_pull",
            Some(&json!({ "remote": "origin", "branch": "main", "rebase": true, "dry_run": true }))
        )
        .unwrap(),
        vec!["pull", "--rebase", "--dry-run", "--", "origin", "main"]
    );
    assert!(invocation_args("ord_pull", Some(&json!({ "rebase": true, "merge": true }))).is_err());

    assert_eq!(
        invocation_args(
            "ord_push",
            Some(&json!({ "stack": true, "include_trunk": true, "dry_run": true }))
        )
        .unwrap(),
        vec!["push", "--stack", "--dry-run", "--include-trunk"]
    );
    assert!(invocation_args("ord_push", Some(&json!({ "include_trunk": true }))).is_err());

    assert_eq!(
        invocation_args(
            "ord_pr_list",
            Some(&json!({ "state": "open", "limit": 10, "draft": true, "labels": ["ci"] }))
        )
        .unwrap(),
        vec!["pr", "list", "--state", "open", "--limit", "10", "--label", "ci", "--draft"]
    );
    assert!(invocation_args("ord_pr_list", Some(&json!({ "state": "invalid" }))).is_err());

    assert_eq!(
        invocation_args(
            "ord_pr_create",
            Some(&json!({ "title": "Add MCP", "draft": true, "dry_run": true, "labels": ["mcp"] }))
        )
        .unwrap(),
        vec![
            "pr",
            "create",
            "--title",
            "Add MCP",
            "--draft",
            "--dry-run",
            "--label",
            "mcp"
        ]
    );
    assert!(invocation_args(
        "ord_pr_create",
        Some(&json!({ "head": "feat", "stack": true }))
    )
    .is_err());
}

#[test]
fn history_and_file_arg_builders_validate_and_format() {
    assert_eq!(
        invocation_args(
            "ord_rebase",
            Some(&json!({ "source": "@", "destination": ["main"], "dry_run": true }))
        )
        .unwrap(),
        vec!["rebase", "-s", "@", "-d", "main", "--dry-run"]
    );
    assert!(invocation_args("ord_rebase", Some(&json!({}))).is_err());
    assert!(invocation_args(
        "ord_rebase",
        Some(&json!({ "destination": ["main"], "abort": true }))
    )
    .is_err());

    assert_eq!(
        invocation_args(
            "ord_squash",
            Some(&json!({ "from": "@", "into": "@-", "message": "fold", "dry_run": true }))
        )
        .unwrap(),
        vec![
            "squash",
            "--from",
            "@",
            "--into",
            "@-",
            "-m",
            "fold",
            "--dry-run"
        ]
    );
    assert!(invocation_args(
        "ord_squash",
        Some(&json!({ "revision": "@", "from": "@-" }))
    )
    .is_err());

    assert_eq!(
        invocation_args(
            "ord_absorb",
            Some(&json!({ "from": "@", "dry_run": true, "paths": ["src/lib.rs"] }))
        )
        .unwrap(),
        vec!["absorb", "--from", "@", "--dry-run", "--", "src/lib.rs"]
    );

    assert_eq!(
        invocation_args(
            "ord_merge",
            Some(&json!({ "revisions": ["feat-a", "feat-b"], "no_ff": true, "dry_run": true }))
        )
        .unwrap(),
        vec!["merge", "--no-ff", "--dry-run", "--", "feat-a", "feat-b"]
    );
    assert!(invocation_args("ord_merge", Some(&json!({}))).is_err());

    assert_eq!(
        invocation_args("ord_stash_list", Some(&json!({}))).unwrap(),
        vec!["stash", "list"]
    );
    let list_ws = build_tool_invocation("ord_stash_list", Some(&json!({ "workspace": "ws2" })))
        .expect("ord_stash_list accepts workspace");
    assert_eq!(list_ws.args, vec!["stash", "list"]);
    assert_eq!(list_ws.workspace.as_deref(), Some("ws2"));
    assert!(invocation_args("ord_stash_list", Some(&json!({ "force": true }))).is_err());

    assert_eq!(
        invocation_args("ord_stash_show", Some(&json!({}))).unwrap(),
        vec!["stash", "show"]
    );
    let show_ws = build_tool_invocation(
        "ord_stash_show",
        Some(&json!({ "stash": "wip", "stat": true, "context": 3, "workspace": "ws2" })),
    )
    .expect("ord_stash_show accepts workspace");
    assert_eq!(
        show_ws.args,
        vec!["stash", "show", "--stat", "-U", "3", "--", "wip"]
    );
    assert_eq!(show_ws.workspace.as_deref(), Some("ws2"));
    assert!(invocation_args("ord_stash_show", Some(&json!({ "stash": "" }))).is_err());

    assert_eq!(
        invocation_args(
            "ord_stash",
            Some(&json!({ "action": "push", "name": "wip", "paths": ["a.txt"] }))
        )
        .unwrap(),
        vec!["stash", "push", "--name", "wip", "--", "a.txt"]
    );
    assert!(invocation_args("ord_stash", Some(&json!({ "action": "list" }))).is_err());
    assert!(invocation_args("ord_stash", Some(&json!({ "action": "show" }))).is_err());
    assert!(invocation_args(
        "ord_stash",
        Some(&json!({ "action": "push", "stat": true }))
    )
    .is_err());

    for name in ["ord_stash_list", "ord_stash_show"] {
        let tool = find_tool(name).expect("read-only stash tool present");
        assert!(tool.annotations.read_only_hint);
        assert!(!tool.annotations.destructive_hint);
        assert!(!tool.annotations.open_world_hint);
        assert!(tool.input_schema["properties"].get("workspace").is_some());
    }
    let stash = find_tool("ord_stash").expect("ord_stash present");
    assert!(!stash.annotations.read_only_hint);
    assert!(stash.annotations.destructive_hint);
    assert_eq!(
        stash.input_schema["properties"]["action"]["enum"],
        json!(["push", "pop", "apply", "drop", "clear"])
    );

    assert_eq!(
        invocation_args(
            "ord_restore",
            Some(&json!({ "from": "@-", "dry_run": true, "paths": ["a.txt"] }))
        )
        .unwrap(),
        vec!["restore", "--from", "@-", "--dry-run", "--", "a.txt"]
    );
}
