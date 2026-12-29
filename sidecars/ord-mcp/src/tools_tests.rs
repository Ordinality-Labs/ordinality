use serde_json::json;

use crate::tools::{build_ord_args, catalog};

#[test]
fn catalog_contains_expected_read_and_write_tools_with_valid_schemas() {
    let tools = catalog();
    assert_eq!(tools.len(), 19);

    let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    for required in [
        "ord_context",
        "ord_status",
        "ord_diff",
        "ord_log",
        "ord_show",
        "ord_branch_list",
        "ord_agent_list",
        "ord_agent_show",
        "ord_rehearse_plan",
        "ord_doctor",
        "ord_verify",
        "ord_proof_show",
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
        assert!(!tool.annotations.open_world_hint);
        if tool.annotations.read_only_hint {
            assert!(!tool.annotations.destructive_hint);
        }
    }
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
