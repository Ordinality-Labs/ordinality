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
        toolsets: crate::toolsets::ToolsetMask::FULL,
    };
    let local_policy = CapabilityPolicy {
        read_only: false,
        local_only: true,
        toolsets: crate::toolsets::ToolsetMask::FULL,
    };
    let both_policy = CapabilityPolicy {
        read_only: true,
        local_only: true,
        toolsets: crate::toolsets::ToolsetMask::FULL,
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
fn agent_promote_tool_documents_drift_merge_and_forwards_force() {
    assert_eq!(
        invocation_args(
            "ord_agent_promote",
            Some(&json!({ "run": "aa11", "force": true }))
        )
        .unwrap(),
        vec!["agent", "promote", "--force", "--", "aa11"]
    );
    let promote_tool =
        crate::tools::find_tool("ord_agent_promote").expect("ord_agent_promote tool definition");
    assert!(promote_tool.description.contains("3-way merging"));
    assert!(
        promote_tool.input_schema["properties"]["force"]["description"]
            .as_str()
            .unwrap()
            .contains("3-way drift merge")
    );
}

#[test]
fn undo_builds_path_filters_parent_stat_and_patch_and_validates_constraints() {
    let run_filtered = invocation_args(
        "ord_undo",
        Some(&json!({
            "run": "abc123",
            "dry_run": true,
            "stat": true,
            "patch": true,
            "exclude": ["target", "docs/tmp.md"],
            "paths": ["src/lib.rs", "src/main.rs"]
        })),
    )
    .unwrap();
    assert_eq!(
        run_filtered,
        vec![
            "undo",
            "--run",
            "abc123",
            "--dry-run",
            "--stat",
            "--patch",
            "--exclude",
            "target",
            "--exclude",
            "docs/tmp.md",
            "--",
            "src/lib.rs",
            "src/main.rs",
        ]
    );

    let rev_parent = invocation_args(
        "ord_undo",
        Some(&json!({
            "revision": "@-",
            "parent": 2,
            "stat": true,
            "exclude": ["Cargo.lock"],
            "paths": ["src/"]
        })),
    )
    .unwrap();
    assert_eq!(
        rev_parent,
        vec![
            "undo",
            "-r",
            "@-",
            "--parent",
            "2",
            "--yes",
            "--stat",
            "--exclude",
            "Cargo.lock",
            "--",
            "src/",
        ]
    );

    let plain_stat = invocation_args(
        "ord_undo",
        Some(&json!({ "dry_run": true, "stat": true, "patch": true })),
    )
    .unwrap();
    assert_eq!(plain_stat, vec!["undo", "--dry-run", "--stat", "--patch"]);

    // Invalid combinations rejected before invoking `ord`.
    for (label, payload) in [
        ("parent without revision", json!({ "parent": 1 })),
        ("parent with run", json!({ "run": "abc", "parent": 1 })),
        ("parent zero", json!({ "revision": "@-", "parent": 0 })),
        ("parent negative", json!({ "revision": "@-", "parent": -1 })),
        (
            "paths without run or revision",
            json!({ "paths": ["a.rs"] }),
        ),
        (
            "exclude without run or revision",
            json!({ "exclude": ["a.rs"] }),
        ),
        (
            "paths with op",
            json!({ "op": "deadbeef", "paths": ["a.rs"] }),
        ),
        (
            "exclude with op",
            json!({ "op": "deadbeef", "exclude": ["a.rs"] }),
        ),
        (
            "empty path string",
            json!({ "run": "abc", "paths": ["a.rs", ""] }),
        ),
        (
            "empty exclude string",
            json!({ "revision": "@-", "exclude": [""] }),
        ),
    ] {
        let err = invocation_args("ord_undo", Some(&payload))
            .expect_err(&format!("{label} must be rejected"));
        assert!(
            matches!(err, ToolArgsError::InvalidParams(_)),
            "expected InvalidParams for {label}, got {err:?}"
        );
    }
}

#[test]
fn doctor_fix_builds_args_requires_dry_run_or_yes_and_keeps_doctor_read_only() {
    let doctor = find_tool("ord_doctor").expect("ord_doctor present");
    assert!(doctor.annotations.read_only_hint);
    assert!(!doctor.annotations.destructive_hint);
    assert!(!doctor.annotations.open_world_hint);
    assert!(invocation_args("ord_doctor", Some(&json!({ "fix": true }))).is_err());
    assert!(invocation_args("ord_doctor", Some(&json!({ "dry_run": true }))).is_err());
    assert!(invocation_args("ord_doctor", Some(&json!({ "yes": true }))).is_err());
    assert_eq!(
        invocation_args("ord_doctor", Some(&json!({ "strict": true }))).unwrap(),
        vec!["doctor", "--strict"]
    );

    let doctor_fix = find_tool("ord_doctor_fix").expect("ord_doctor_fix present");
    assert!(!doctor_fix.annotations.read_only_hint);
    assert!(doctor_fix.annotations.destructive_hint);
    assert!(doctor_fix.annotations.idempotent_hint);
    assert!(!doctor_fix.annotations.open_world_hint);
    assert_eq!(doctor_fix.input_schema["additionalProperties"], false);

    assert_eq!(
        invocation_args("ord_doctor_fix", Some(&json!({ "dry_run": true }))).unwrap(),
        vec!["doctor", "--fix", "--dry-run"]
    );
    assert_eq!(
        invocation_args(
            "ord_doctor_fix",
            Some(&json!({ "dry_run": true, "strict": true }))
        )
        .unwrap(),
        vec!["doctor", "--fix", "--strict", "--dry-run"]
    );
    assert_eq!(
        invocation_args("ord_doctor_fix", Some(&json!({ "yes": true }))).unwrap(),
        vec!["doctor", "--fix", "--yes"]
    );
    assert_eq!(
        invocation_args(
            "ord_doctor_fix",
            Some(&json!({ "yes": true, "strict": true }))
        )
        .unwrap(),
        vec!["doctor", "--fix", "--strict", "--yes"]
    );
    assert_eq!(
        invocation_args(
            "ord_doctor_fix",
            Some(&json!({ "dry_run": true, "yes": true }))
        )
        .unwrap(),
        vec!["doctor", "--fix", "--dry-run", "--yes"]
    );

    for payload in [
        json!({}),
        json!({ "strict": true }),
        json!({ "dry_run": false, "yes": false }),
    ] {
        let err = invocation_args("ord_doctor_fix", Some(&payload))
            .expect_err("ord_doctor_fix without dry_run or yes must be rejected");
        assert!(
            matches!(err, ToolArgsError::InvalidParams(ref msg) if msg.contains("dry_run") && msg.contains("yes")),
            "unexpected error for {payload}: {err:?}"
        );
    }
}

#[test]
fn file_list_search_and_annotate_validate_and_format_args() {
    assert_eq!(
        invocation_args(
            "ord_file_list",
            Some(&json!({ "revision": "@-", "paths": ["src"] }))
        )
        .unwrap(),
        vec!["file", "list", "-r", "@-", "--", "src"]
    );
    assert_eq!(
        invocation_args(
            "ord_file_search",
            Some(&json!({ "pattern": "hello", "fixed_strings": true, "ignore_case": true }))
        )
        .unwrap(),
        vec!["file", "search", "-F", "-i", "--", "hello"]
    );
    assert!(invocation_args(
        "ord_file_search",
        Some(&json!({ "pattern": "x", "files_with_matches": true, "count": true }))
    )
    .is_err());

    assert_eq!(
        invocation_args(
            "ord_file_annotate",
            Some(&json!({ "path": "src/lib.rs", "lines": "1,10", "find_renames": 60 }))
        )
        .unwrap(),
        vec![
            "file",
            "annotate",
            "-L",
            "1,10",
            "--find-renames=60",
            "--",
            "src/lib.rs"
        ]
    );
    assert!(invocation_args(
        "ord_file_annotate",
        Some(&json!({ "path": "a.rs", "find_renames": 101 }))
    )
    .is_err());
}
