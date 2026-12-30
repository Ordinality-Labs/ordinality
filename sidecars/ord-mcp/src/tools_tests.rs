use std::collections::HashSet;

use serde_json::json;

use crate::tools::{build_ord_args, catalog, ToolArgsError};

const OPEN_WORLD_TOOLS: &[&str] = &[
    "ord_pr_status",
    "ord_pr_view",
    "ord_pr_comments",
    "ord_pr_checks",
];

#[test]
fn catalog_contains_expected_read_and_write_tools_with_valid_schemas() {
    let tools = catalog();
    assert_eq!(tools.len(), 34);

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
        "ord_rehearse_plan",
        "ord_doctor",
        "ord_verify",
        "ord_proof_show",
        "ord_resolve_list",
        "ord_resolve_show",
        "ord_workspace_list",
        "ord_pr_check",
        "ord_pr_status",
        "ord_pr_view",
        "ord_pr_comments",
        "ord_pr_checks",
        "ord_save",
        "ord_describe",
        "ord_switch",
        "ord_undo",
        "ord_redo",
        "ord_resolve_apply",
        "ord_branch_create",
    ] {
        assert!(names.contains(&required), "missing tool {required}");
    }

    // Commands excluded from --json support must never be exposed.
    for forbidden in [
        "ord_split",
        "ord_file_show",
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
        let args = build_ord_args("ord_agent_list", Some(&json!({ "status": valid }))).unwrap();
        assert_eq!(args, vec!["agent", "list", "--status", valid]);
    }
    for invalid in ["completed", "failed", "running", ""] {
        let err = build_ord_args("ord_agent_list", Some(&json!({ "status": invalid })))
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
        build_ord_args("ord_resolve_list", Some(&json!({}))).unwrap(),
        vec!["resolve", "--list"]
    );
    assert_eq!(
        build_ord_args("ord_resolve_list", Some(&json!({ "revision": "@-" }))).unwrap(),
        vec!["resolve", "--list", "-r", "@-"]
    );

    assert_eq!(
        build_ord_args("ord_resolve_show", Some(&json!({}))).unwrap(),
        vec!["resolve", "--show", "--all"]
    );
    assert_eq!(
        build_ord_args(
            "ord_resolve_show",
            Some(&json!({ "revision": "@", "paths": ["a.txt", "b.txt"] }))
        )
        .unwrap(),
        vec!["resolve", "-r", "@", "--show", "--", "a.txt", "b.txt"]
    );
    assert!(build_ord_args(
        "ord_resolve_show",
        Some(&json!({ "all": true, "paths": ["a.txt"] }))
    )
    .is_err());
    assert!(build_ord_args("ord_resolve_show", Some(&json!({ "all": false }))).is_err());
}

#[test]
fn agent_self_supervision_arg_builders_validate_and_format() {
    assert_eq!(
        build_ord_args("ord_agent_policy", Some(&json!({}))).unwrap(),
        vec!["agent", "policy"]
    );
    assert_eq!(
        build_ord_args("ord_agent_policy", Some(&json!({ "profile": "strict" }))).unwrap(),
        vec!["agent", "policy", "--profile", "strict"]
    );

    assert_eq!(
        build_ord_args(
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
    assert!(build_ord_args("ord_agent_checkpoint", Some(&json!({}))).is_err());

    assert_eq!(
        build_ord_args("ord_agent_checkpoint_list", Some(&json!({ "run": "abcd" }))).unwrap(),
        vec!["agent", "checkpoint", "list", "--run", "abcd"]
    );

    assert_eq!(
        build_ord_args(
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
        build_ord_args(
            "ord_agent_rollback",
            Some(&json!({ "to_start": true, "force": true }))
        )
        .unwrap(),
        vec!["agent", "rollback", "--to-start", "--force"]
    );
    assert!(build_ord_args("ord_agent_rollback", Some(&json!({}))).is_err());
    assert!(build_ord_args(
        "ord_agent_rollback",
        Some(&json!({ "name": "cp1", "to_start": true }))
    )
    .is_err());

    assert_eq!(
        build_ord_args(
            "ord_agent_diff",
            Some(&json!({ "run": "abcd", "stat": true, "paths": ["src/lib.rs"] }))
        )
        .unwrap(),
        vec!["agent", "diff", "--stat", "--", "abcd", "src/lib.rs"]
    );

    assert_eq!(
        build_ord_args(
            "ord_agent_compare",
            Some(&json!({ "runs": ["aa11", "bb22"], "stat": true, "paths": ["src"] }))
        )
        .unwrap(),
        vec!["agent", "compare", "--stat", "--path", "src", "--", "aa11", "bb22"]
    );
    assert!(build_ord_args("ord_agent_compare", Some(&json!({ "runs": ["aa11"] }))).is_err());

    assert_eq!(
        build_ord_args(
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
    assert!(build_ord_args(
        "ord_agent_promote",
        Some(&json!({ "run": "aa11", "save": true }))
    )
    .is_err());
    assert_eq!(
        build_ord_args(
            "ord_agent_promote",
            Some(&json!({ "run": "aa11", "save": true, "dry_run": true }))
        )
        .unwrap(),
        vec!["agent", "promote", "--save", "--dry-run", "--", "aa11"]
    );
}

#[test]
fn workspace_and_pr_arg_builders_validate_and_format() {
    assert_eq!(
        build_ord_args("ord_workspace_list", Some(&json!({}))).unwrap(),
        vec!["workspace", "list", "--status"]
    );
    assert_eq!(
        build_ord_args("ord_workspace_list", Some(&json!({ "status": false }))).unwrap(),
        vec!["workspace", "list"]
    );

    assert_eq!(
        build_ord_args(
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
    assert!(build_ord_args(
        "ord_pr_check",
        Some(&json!({ "head": "feat", "stack": true }))
    )
    .is_err());
    assert!(build_ord_args(
        "ord_pr_check",
        Some(&json!({ "compare": "@--", "predecessors": true }))
    )
    .is_err());

    assert_eq!(
        build_ord_args(
            "ord_pr_status",
            Some(&json!({ "stack": true, "base": "main", "forge": "github", "repo": "org/repo" }))
        )
        .unwrap(),
        vec![
            "pr", "status", "--stack", "--base", "main", "--forge", "github", "--repo", "org/repo"
        ]
    );
    assert!(build_ord_args("ord_pr_status", Some(&json!({ "base": "main" }))).is_err());
    assert!(build_ord_args("ord_pr_status", Some(&json!({ "forge": "bitbucket" }))).is_err());

    assert_eq!(
        build_ord_args(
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
    assert!(build_ord_args("ord_pr_view", Some(&json!({ "unresolved": true }))).is_err());

    assert_eq!(
        build_ord_args(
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
        build_ord_args(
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
    assert!(build_ord_args(
        "ord_pr_checks",
        Some(&json!({ "number": 9, "stack": true }))
    )
    .is_err());
    assert!(build_ord_args("ord_pr_checks", Some(&json!({ "base": "main" }))).is_err());
    assert!(build_ord_args("ord_pr_checks", Some(&json!({ "max_log_bytes": 0 }))).is_err());
}

#[test]
fn undo_passes_yes_only_for_confirmable_non_dry_run_modes() {
    let plain = build_ord_args("ord_undo", Some(&json!({}))).unwrap();
    assert_eq!(plain, vec!["undo"]);

    let run_dry =
        build_ord_args("ord_undo", Some(&json!({"run": "abc", "dry_run": true}))).unwrap();
    assert_eq!(run_dry, vec!["undo", "--run", "abc", "--dry-run"]);

    let run_apply = build_ord_args("ord_undo", Some(&json!({"run": "abc"}))).unwrap();
    assert_eq!(run_apply, vec!["undo", "--run", "abc", "--yes"]);
}

#[test]
fn resolve_apply_validates_mutually_exclusive_modes() {
    assert!(build_ord_args("ord_resolve_apply", Some(&json!({"all": true}))).is_err());
    assert!(build_ord_args(
        "ord_resolve_apply",
        Some(&json!({"take": "ours", "mark_resolved": true, "all": true}))
    )
    .is_err());
    let args = build_ord_args(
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
fn context_builds_expected_cli_args() {
    let args = build_ord_args(
        "ord_context",
        Some(&json!({
            "max_bytes": 4096,
            "log_limit": 5,
            "sections": ["status", "diffstat"],
            "profile": "strict"
        })),
    )
    .unwrap();
    assert_eq!(
        args,
        vec![
            "context",
            "--max-bytes",
            "4096",
            "--log-limit",
            "5",
            "--section",
            "status",
            "--section",
            "diffstat",
            "--profile",
            "strict",
        ]
    );
}
