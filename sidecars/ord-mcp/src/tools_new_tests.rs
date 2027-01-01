use serde_json::{json, Value};

use crate::server::CapabilityPolicy;
use crate::tools::{build_tool_invocation, catalog, find_tool, ToolArgsError};

fn invocation_args(name: &str, raw_args: Option<&Value>) -> Result<Vec<String>, ToolArgsError> {
    build_tool_invocation(name, raw_args).map(|inv| inv.args)
}

#[test]
fn new_read_only_tools_validate_and_format_args() {
    // ord_range_diff
    assert_eq!(
        invocation_args(
            "ord_range_diff",
            Some(&json!({
                "revision": "@-",
                "stat": true,
                "no_patch": true,
                "context": 2,
                "ignore_all_space": true,
                "ignore_space_change": true,
                "ignore_blank_lines": true
            }))
        )
        .unwrap(),
        vec![
            "range-diff",
            "-r",
            "@-",
            "--stat",
            "--no-patch",
            "-U",
            "2",
            "--ignore-all-space",
            "--ignore-space-change",
            "--ignore-blank-lines"
        ]
    );
    assert_eq!(
        invocation_args(
            "ord_range_diff",
            Some(&json!({ "specs": ["-rev1", "rev2"] }))
        )
        .unwrap(),
        vec!["range-diff", "--", "-rev1", "rev2"]
    );
    assert_eq!(
        invocation_args(
            "ord_range_diff",
            Some(&json!({ "specs": ["base", "r1", "r2"] }))
        )
        .unwrap(),
        vec!["range-diff", "--", "base", "r1", "r2"]
    );
    assert!(invocation_args("ord_range_diff", Some(&json!({}))).is_err());
    assert!(invocation_args("ord_range_diff", Some(&json!({ "specs": ["only-one"] }))).is_err());
    assert!(invocation_args(
        "ord_range_diff",
        Some(&json!({ "revision": "@", "specs": ["a", "b"] }))
    )
    .is_err());
    assert!(invocation_args(
        "ord_range_diff",
        Some(&json!({ "revision": "@", "unexpected": true }))
    )
    .is_err());

    // ord_provenance
    assert_eq!(
        invocation_args(
            "ord_provenance",
            Some(&json!({
                "revset": "main..@",
                "require_trusted": true,
                "fail_on_revoked": true,
                "local_trust_only": true
            }))
        )
        .unwrap(),
        vec![
            "provenance",
            "--require-trusted",
            "--fail-on-revoked",
            "--local-trust-only",
            "--",
            "main..@"
        ]
    );
    assert!(invocation_args("ord_provenance", Some(&json!({}))).is_err());
    assert!(invocation_args(
        "ord_provenance",
        Some(&json!({ "revset": "@", "format": "markdown" }))
    )
    .is_err());

    // ord_rehearse_package (local-only: rejects remote forge flags)
    assert_eq!(
        invocation_args(
            "ord_rehearse_package",
            Some(&json!({
                "candidate": "feat-a",
                "from_rehearsal": "plan.json",
                "checks": ["cargo test"],
                "base": "main",
                "limit": 16,
                "overlay_cap_mib": 128,
                "group_size": 4,
                "orders": 8,
                "max_groups": 64
            }))
        )
        .unwrap(),
        vec![
            "rehearse",
            "package",
            "--candidate",
            "feat-a",
            "--from-rehearsal",
            "plan.json",
            "--check",
            "cargo test",
            "--base",
            "main",
            "--limit",
            "16",
            "--overlay-cap-mib",
            "128",
            "--group-size",
            "4",
            "--orders",
            "8",
            "--max-groups",
            "64"
        ]
    );
    assert!(invocation_args("ord_rehearse_package", Some(&json!({}))).is_err());
    assert!(invocation_args(
        "ord_rehearse_package",
        Some(&json!({ "candidate": "feat-a", "github": "org/repo" }))
    )
    .is_err());
    assert!(invocation_args(
        "ord_rehearse_package",
        Some(&json!({ "candidate": "feat-a", "forge": true }))
    )
    .is_err());
    assert!(invocation_args(
        "ord_rehearse_package",
        Some(&json!({ "candidate": "feat-a", "group_size": 2 }))
    )
    .is_err());
}

#[test]
fn bisect_tools_validate_and_format_args() {
    assert_eq!(
        invocation_args("ord_bisect_status", Some(&json!({}))).unwrap(),
        vec!["bisect", "status"]
    );
    assert!(invocation_args("ord_bisect_status", Some(&json!({ "extra": 1 }))).is_err());

    assert_eq!(
        invocation_args(
            "ord_bisect_start",
            Some(&json!({
                "good": ["v1", "v2"],
                "bad": "@",
                "no_checkout": true
            }))
        )
        .unwrap(),
        vec![
            "bisect",
            "start",
            "--bad",
            "@",
            "--good",
            "v1",
            "--good",
            "v2",
            "--no-checkout"
        ]
    );
    assert!(invocation_args("ord_bisect_start", Some(&json!({}))).is_err());
    assert!(invocation_args("ord_bisect_start", Some(&json!({ "good": [] }))).is_err());

    assert_eq!(
        invocation_args("ord_bisect_good", Some(&json!({}))).unwrap(),
        vec!["bisect", "good"]
    );
    assert_eq!(
        invocation_args("ord_bisect_good", Some(&json!({ "revision": "-rev" }))).unwrap(),
        vec!["bisect", "good", "--", "-rev"]
    );
    assert_eq!(
        invocation_args("ord_bisect_bad", Some(&json!({ "revision": "@-" }))).unwrap(),
        vec!["bisect", "bad", "--", "@-"]
    );

    assert_eq!(
        invocation_args("ord_bisect_skip", Some(&json!({}))).unwrap(),
        vec!["bisect", "skip"]
    );
    assert_eq!(
        invocation_args(
            "ord_bisect_skip",
            Some(&json!({ "revisions": ["r1", "r2"] }))
        )
        .unwrap(),
        vec!["bisect", "skip", "--", "r1", "r2"]
    );

    assert_eq!(
        invocation_args(
            "ord_bisect_run",
            Some(&json!({ "command": ["cargo", "test", "--quiet"], "isolated": true }))
        )
        .unwrap(),
        vec![
            "bisect",
            "run",
            "--isolated",
            "--",
            "cargo",
            "test",
            "--quiet"
        ]
    );
    assert!(invocation_args("ord_bisect_run", Some(&json!({ "command": [] }))).is_err());

    assert_eq!(
        invocation_args("ord_bisect_reset", Some(&json!({ "force": true }))).unwrap(),
        vec!["bisect", "reset", "--force"]
    );
}

#[test]
fn branch_mutation_tools_validate_and_format_args() {
    assert_eq!(
        invocation_args(
            "ord_branch_set",
            Some(&json!({ "name": "-feat", "revision": "@-", "force": true }))
        )
        .unwrap(),
        vec!["branch", "set", "-r", "@-", "--force", "--", "-feat"]
    );
    assert!(invocation_args("ord_branch_set", Some(&json!({}))).is_err());

    assert_eq!(
        invocation_args(
            "ord_branch_rename",
            Some(&json!({ "old": "old-b", "new": "new-b", "force": true }))
        )
        .unwrap(),
        vec!["branch", "rename", "--force", "--", "old-b", "new-b"]
    );
    assert_eq!(
        invocation_args("ord_branch_rename", Some(&json!({ "new": "renamed" }))).unwrap(),
        vec!["branch", "rename", "--", "renamed"]
    );
    assert!(invocation_args("ord_branch_rename", Some(&json!({ "old": "only-old" }))).is_err());

    assert_eq!(
        invocation_args(
            "ord_branch_track",
            Some(&json!({ "upstream": "origin/main", "branch": "main" }))
        )
        .unwrap(),
        vec!["branch", "track", "--", "origin/main", "main"]
    );
    assert_eq!(
        invocation_args(
            "ord_branch_track",
            Some(&json!({ "upstream": "origin/main" }))
        )
        .unwrap(),
        vec!["branch", "track", "--", "origin/main"]
    );

    assert_eq!(
        invocation_args("ord_branch_untrack", Some(&json!({}))).unwrap(),
        vec!["branch", "untrack"]
    );
    assert_eq!(
        invocation_args("ord_branch_untrack", Some(&json!({ "branch": "feat" }))).unwrap(),
        vec!["branch", "untrack", "--", "feat"]
    );

    assert_eq!(
        invocation_args(
            "ord_branch_delete",
            Some(&json!({ "name": "-weird", "force": true }))
        )
        .unwrap(),
        vec!["branch", "delete", "--force", "--", "-weird"]
    );
    assert!(matches!(
        invocation_args(
            "ord_branch_delete",
            Some(&json!({ "name": "feat", "extra": 1 }))
        ),
        Err(ToolArgsError::InvalidParams(_))
    ));
}

#[test]
fn new_tools_have_expected_safety_annotations_and_capability_filtering() {
    for name in [
        "ord_range_diff",
        "ord_provenance",
        "ord_rehearse_package",
        "ord_bisect_status",
    ] {
        let tool = find_tool(name).expect("read-only tool present");
        assert!(tool.annotations.read_only_hint, "{name} must be read-only");
        assert!(!tool.annotations.open_world_hint, "{name} must be local");
        assert!(!tool.annotations.destructive_hint);
    }

    for name in [
        "ord_bisect_reset",
        "ord_branch_set",
        "ord_branch_rename",
        "ord_branch_delete",
    ] {
        let tool = find_tool(name).expect("destructive local tool present");
        assert!(!tool.annotations.read_only_hint);
        assert!(!tool.annotations.open_world_hint);
        assert!(
            tool.annotations.destructive_hint,
            "{name} must be marked destructive"
        );
    }

    let bisect_run = find_tool("ord_bisect_run").expect("ord_bisect_run present");
    assert!(!bisect_run.annotations.read_only_hint);
    assert!(bisect_run.annotations.destructive_hint);
    assert!(bisect_run.annotations.open_world_hint);

    for name in [
        "ord_bisect_start",
        "ord_bisect_good",
        "ord_bisect_bad",
        "ord_bisect_skip",
        "ord_branch_track",
        "ord_branch_untrack",
    ] {
        let tool = find_tool(name).expect("non-destructive mutating tool present");
        assert!(!tool.annotations.read_only_hint);
        assert!(!tool.annotations.open_world_hint);
        assert!(!tool.annotations.destructive_hint);
    }

    let all = catalog();
    let ro_policy = CapabilityPolicy {
        read_only: true,
        local_only: false,
        ..CapabilityPolicy::default()
    };
    let local_policy = CapabilityPolicy {
        read_only: false,
        local_only: true,
        ..CapabilityPolicy::default()
    };
    let both_policy = CapabilityPolicy {
        read_only: true,
        local_only: true,
        ..CapabilityPolicy::default()
    };

    for tool in &all {
        assert_eq!(
            ro_policy.allows(&tool.name, &tool.annotations),
            tool.annotations.read_only_hint
        );
        assert_eq!(
            local_policy.allows(&tool.name, &tool.annotations),
            !tool.annotations.open_world_hint
        );
        assert_eq!(
            both_policy.allows(&tool.name, &tool.annotations),
            tool.annotations.read_only_hint && !tool.annotations.open_world_hint
        );
    }

    let push_tool = find_tool("ord_push").unwrap();
    let reason = both_policy
        .block_reason("ord_push", &push_tool.annotations)
        .expect("ord_push blocked in combined mode");
    assert!(reason.contains("ord_push"));
    assert!(reason.contains("--read-only --local-only"));
}

#[test]
fn context_builds_expected_cli_args() {
    let args = invocation_args(
        "ord_context",
        Some(&json!({
            "max_bytes": 4096,
            "log_limit": 5,
            "sections": ["status", "diffstat"],
            "profile": "strict",
            "paths": ["crates/a", "crates/b"]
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
            "--path",
            "crates/a",
            "--path",
            "crates/b",
        ]
    );

    for bad_paths in [json!("crates/a"), json!([123]), json!([""])] {
        let err = invocation_args("ord_context", Some(&json!({ "paths": bad_paths })))
            .expect_err("invalid paths must be rejected");
        assert!(
            matches!(err, ToolArgsError::InvalidParams(_)),
            "expected InvalidParams for {bad_paths}, got {err:?}"
        );
    }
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
