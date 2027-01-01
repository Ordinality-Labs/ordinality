use serde_json::{json, Value};

use crate::tools::{build_tool_invocation, find_tool, ToolArgsError};

fn invocation_args(name: &str, raw_args: Option<&Value>) -> Result<Vec<String>, ToolArgsError> {
    build_tool_invocation(name, raw_args).map(|inv| inv.args)
}

#[test]
fn evolution_and_op_tools_validate_and_format_args() {
    // ord_evolog
    assert_eq!(
        invocation_args("ord_evolog", Some(&json!({}))).unwrap(),
        vec!["evolog"]
    );
    assert_eq!(
        invocation_args(
            "ord_evolog",
            Some(&json!({ "revision": "@-", "count": 5, "stat": true, "patch": true }))
        )
        .unwrap(),
        vec!["evolog", "-r", "@-", "-n", "5", "--stat", "--patch"]
    );
    assert!(invocation_args("ord_evolog", Some(&json!({ "count": 0 }))).is_err());
    assert!(invocation_args("ord_evolog", Some(&json!({ "revision": "" }))).is_err());
    assert!(invocation_args("ord_evolog", Some(&json!({ "format": "dot" }))).is_err());

    // ord_op_log
    assert_eq!(
        invocation_args("ord_op_log", Some(&json!({}))).unwrap(),
        vec!["op", "log"]
    );
    assert_eq!(
        invocation_args(
            "ord_op_log",
            Some(&json!({
                "count": 10,
                "op_type": "rebase",
                "author": "alice",
                "since": "7d",
                "until": "2026-12-31",
                "reverse": true
            }))
        )
        .unwrap(),
        vec![
            "op",
            "log",
            "-n",
            "10",
            "--op-type",
            "rebase",
            "--author",
            "alice",
            "--since",
            "7d",
            "--until",
            "2026-12-31",
            "--reverse"
        ]
    );
    assert!(invocation_args("ord_op_log", Some(&json!({ "count": 0 }))).is_err());
    assert!(invocation_args("ord_op_log", Some(&json!({ "op_type": "" }))).is_err());

    // ord_op_show
    assert_eq!(
        invocation_args(
            "ord_op_show",
            Some(&json!({ "op": "@", "stat": true, "patch": true }))
        )
        .unwrap(),
        vec!["op", "show", "--stat", "--patch", "--", "@"]
    );
    assert!(invocation_args("ord_op_show", Some(&json!({}))).is_err());
    assert!(invocation_args("ord_op_show", Some(&json!({ "op": "" }))).is_err());

    // ord_op_diff
    assert_eq!(
        invocation_args(
            "ord_op_diff",
            Some(&json!({ "from": "aa11", "to": "bb22", "stat": true, "patch": true }))
        )
        .unwrap(),
        vec!["op", "diff", "--from", "aa11", "--to", "bb22", "--stat", "--patch"]
    );
    assert_eq!(
        invocation_args("ord_op_diff", Some(&json!({ "from": "aa11" }))).unwrap(),
        vec!["op", "diff", "--from", "aa11"]
    );
    assert!(invocation_args("ord_op_diff", Some(&json!({}))).is_err());
    assert!(invocation_args("ord_op_diff", Some(&json!({ "from": "aa11", "to": "" }))).is_err());

    // ord_op_restore
    assert_eq!(
        invocation_args(
            "ord_op_restore",
            Some(&json!({
                "op": "aa11",
                "dry_run": true,
                "force": true,
                "stat": true,
                "patch": true
            }))
        )
        .unwrap(),
        vec![
            "op",
            "restore",
            "--dry-run",
            "--force",
            "--stat",
            "--patch",
            "--",
            "aa11"
        ]
    );
    assert!(invocation_args("ord_op_restore", Some(&json!({}))).is_err());
    assert!(invocation_args("ord_op_restore", Some(&json!({ "op": "" }))).is_err());

    for name in ["ord_evolog", "ord_op_log", "ord_op_show", "ord_op_diff"] {
        let tool = find_tool(name).expect("read-only evolution/op tool present");
        assert!(tool.annotations.read_only_hint);
        assert!(!tool.annotations.destructive_hint);
        assert!(!tool.annotations.open_world_hint);
        assert!(tool.input_schema["properties"].get("workspace").is_some());
    }
    let op_restore = find_tool("ord_op_restore").expect("ord_op_restore present");
    assert!(!op_restore.annotations.read_only_hint);
    assert!(op_restore.annotations.destructive_hint);
    assert!(!op_restore.annotations.open_world_hint);
    assert!(op_restore.input_schema["properties"]
        .get("workspace")
        .is_some());
}

#[test]
fn history_shaping_and_stack_tools_validate_and_format_args() {
    // ord_split
    assert_eq!(
        invocation_args(
            "ord_split",
            Some(&json!({
                "revision": "@",
                "message": "part 1",
                "hunks": ["src/lib.rs:1,3", "src/main.rs:2-4"],
                "expected_tree": "deadbeef",
                "paths": ["src/lib.rs"],
                "dry_run": true,
                "force": true
            }))
        )
        .unwrap(),
        vec![
            "split",
            "-r",
            "@",
            "-m",
            "part 1",
            "--hunk",
            "src/lib.rs:1,3",
            "--hunk",
            "src/main.rs:2-4",
            "--expected-tree",
            "deadbeef",
            "--dry-run",
            "--force",
            "--",
            "src/lib.rs"
        ]
    );
    assert!(invocation_args("ord_split", Some(&json!({ "patch": true }))).is_err());
    assert!(invocation_args("ord_split", Some(&json!({ "interactive": true }))).is_err());
    assert!(invocation_args("ord_split", Some(&json!({ "hunks": [""] }))).is_err());

    // ord_fix
    assert_eq!(
        invocation_args(
            "ord_fix",
            Some(&json!({
                "source": ["main..@"],
                "tool": ["rustfmt", "taplo"],
                "include_unchanged_files": true,
                "dry_run": true,
                "force": true
            }))
        )
        .unwrap(),
        vec![
            "fix",
            "-s",
            "main..@",
            "--tool",
            "rustfmt",
            "--tool",
            "taplo",
            "--include-unchanged-files",
            "--dry-run",
            "--force"
        ]
    );
    assert_eq!(
        invocation_args("ord_fix", Some(&json!({ "revset": ["@", "@-"] }))).unwrap(),
        vec!["fix", "-r", "@", "-r", "@-"]
    );
    let err = invocation_args(
        "ord_fix",
        Some(&json!({ "source": ["@"], "revset": ["@-"] })),
    )
    .expect_err("source and revset must be mutually exclusive");
    assert!(matches!(err, ToolArgsError::InvalidParams(ref m) if m.contains("mutually exclusive")));

    // ord_cherry_pick
    assert_eq!(
        invocation_args(
            "ord_cherry_pick",
            Some(&json!({
                "revisions": ["feat-a", "feat-b"],
                "no_commit": true,
                "no_reuse_resolutions": true,
                "dry_run": true,
                "force": true
            }))
        )
        .unwrap(),
        vec![
            "cherry-pick",
            "--no-commit",
            "--no-reuse-resolutions",
            "--dry-run",
            "--force",
            "--",
            "feat-a",
            "feat-b"
        ]
    );
    assert!(invocation_args("ord_cherry_pick", Some(&json!({}))).is_err());
    assert!(invocation_args("ord_cherry_pick", Some(&json!({ "revisions": [] }))).is_err());
    assert!(invocation_args("ord_cherry_pick", Some(&json!({ "revisions": [""] }))).is_err());

    // ord_abandon
    assert_eq!(
        invocation_args("ord_abandon", Some(&json!({}))).unwrap(),
        vec!["abandon"]
    );
    assert_eq!(
        invocation_args(
            "ord_abandon",
            Some(&json!({ "revisions": ["draft-1", "draft-2"], "dry_run": true, "force": true }))
        )
        .unwrap(),
        vec![
            "abandon",
            "--dry-run",
            "--force",
            "--",
            "draft-1",
            "draft-2"
        ]
    );
    assert!(invocation_args("ord_abandon", Some(&json!({ "revisions": [""] }))).is_err());

    // ord_revert
    assert_eq!(
        invocation_args(
            "ord_revert",
            Some(&json!({
                "revisions": ["bad-1"],
                "parent": 2,
                "no_commit": true,
                "no_reuse_resolutions": true,
                "dry_run": true,
                "force": true
            }))
        )
        .unwrap(),
        vec![
            "revert",
            "--parent",
            "2",
            "--no-commit",
            "--no-reuse-resolutions",
            "--dry-run",
            "--force",
            "--",
            "bad-1"
        ]
    );
    assert!(invocation_args("ord_revert", Some(&json!({}))).is_err());
    assert!(invocation_args("ord_revert", Some(&json!({ "revisions": [] }))).is_err());
    assert!(invocation_args(
        "ord_revert",
        Some(&json!({ "revisions": ["bad-1"], "parent": 0 }))
    )
    .is_err());

    // Annotations & workspace attachment checks
    let fix = find_tool("ord_fix").expect("ord_fix present");
    assert!(!fix.annotations.read_only_hint);
    assert!(fix.annotations.destructive_hint);
    assert!(fix.annotations.open_world_hint);
    assert!(fix.input_schema["properties"].get("workspace").is_some());

    for name in ["ord_split", "ord_cherry_pick", "ord_abandon", "ord_revert"] {
        let tool = find_tool(name).expect("local stack mutation tool present");
        assert!(!tool.annotations.read_only_hint);
        assert!(tool.annotations.destructive_hint);
        assert!(!tool.annotations.open_world_hint);
        assert!(tool.input_schema["properties"].get("workspace").is_some());
    }

    let split_ws = build_tool_invocation(
        "ord_split",
        Some(&json!({ "hunks": ["a.rs:1"], "workspace": "ws2" })),
    )
    .expect("ord_split accepts workspace");
    assert_eq!(split_ws.args, vec!["split", "--hunk", "a.rs:1"]);
    assert_eq!(split_ws.workspace.as_deref(), Some("ws2"));
}
