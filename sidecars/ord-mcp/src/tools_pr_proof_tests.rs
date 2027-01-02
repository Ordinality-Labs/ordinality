//! Unit tests for the 11 expanded `ord pr` tools and `ord_proof_create` / `ord_proof_verify`.

use serde_json::{json, Value};

use crate::server::CapabilityPolicy;
use crate::tools::{build_tool_invocation, catalog, find_tool, ToolArgsError};
use crate::toolsets::{Toolset, ToolsetMask, CORE_TOOLS, INSPECT_TOOLS, MUTATE_TOOLS, PR_TOOLS};

fn invocation_args(name: &str, raw_args: Option<&Value>) -> Result<Vec<String>, ToolArgsError> {
    build_tool_invocation(name, raw_args).map(|inv| inv.args)
}

const ALL_PR_TOOLS: &[&str] = &[
    "ord_pr_check",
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
];

const NEW_MUTATING_PR_TOOLS: &[&str] = &[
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
];

#[test]
fn catalog_and_toolsets_expose_all_18_pr_tools_and_proof_tools() {
    let tools = catalog();
    for name in ALL_PR_TOOLS {
        assert!(
            tools.iter().any(|t| t.name == *name),
            "catalog missing PR tool `{name}`"
        );
        assert!(PR_TOOLS.contains(name), "PR_TOOLS missing PR tool `{name}`");
    }
    assert_eq!(PR_TOOLS.len(), 18);
    assert_eq!(CORE_TOOLS.len(), 14);

    assert!(tools.iter().any(|t| t.name == "ord_proof_show"));
    assert!(tools.iter().any(|t| t.name == "ord_proof_verify"));
    assert!(tools.iter().any(|t| t.name == "ord_proof_create"));
    assert!(!tools.iter().any(|t| t.name == "ord_proof_protect"));

    assert!(INSPECT_TOOLS.contains(&"ord_proof_show"));
    assert!(INSPECT_TOOLS.contains(&"ord_proof_verify"));
    assert!(MUTATE_TOOLS.contains(&"ord_proof_create"));

    // Every mutating PR tool exposes `dry_run`, omits `web`, and is workspace+root scoped.
    for name in NEW_MUTATING_PR_TOOLS {
        let tool = find_tool(name).expect("tool present");
        let props = tool.input_schema["properties"].as_object().unwrap();
        assert!(
            props.contains_key("dry_run"),
            "{name} must expose `dry_run`"
        );
        assert!(!props.contains_key("web"), "{name} must not expose `--web`");
        assert!(
            props.contains_key("workspace"),
            "{name} must be workspace-scoped"
        );
        assert!(props.contains_key("root"), "{name} must be root-scoped");
        assert_eq!(tool.input_schema["additionalProperties"], false);
    }

    // Read-only PR diff and proof tools are also workspace+root scoped.
    for name in ["ord_pr_diff", "ord_proof_verify", "ord_proof_create"] {
        let tool = find_tool(name).expect("tool present");
        let props = tool.input_schema["properties"].as_object().unwrap();
        assert!(
            props.contains_key("workspace"),
            "{name} must be workspace-scoped"
        );
        assert!(props.contains_key("root"), "{name} must be root-scoped");
        assert_eq!(tool.input_schema["additionalProperties"], false);
    }
}

#[test]
fn capability_policy_gates_new_pr_and_proof_tools_with_recovery_hints() {
    let read_only_policy = CapabilityPolicy {
        read_only: true,
        local_only: false,
        toolsets: ToolsetMask::FULL,
    };

    for allowed in ["ord_pr_diff", "ord_proof_verify"] {
        let tool = find_tool(allowed).unwrap();
        assert!(
            read_only_policy.allows(&tool.name, &tool.annotations),
            "`{allowed}` must be allowed under --read-only"
        );
    }

    for blocked in NEW_MUTATING_PR_TOOLS
        .iter()
        .copied()
        .chain(std::iter::once("ord_proof_create"))
    {
        let tool = find_tool(blocked).unwrap();
        assert!(
            !read_only_policy.allows(&tool.name, &tool.annotations),
            "`{blocked}` must be blocked under --read-only"
        );
        let detail = read_only_policy
            .block_detail(&tool.name, &tool.annotations)
            .expect("structured block detail");
        assert!(detail.message.contains("--read-only"));
        let hints = detail.data["recovery_hints"].as_array().unwrap();
        assert!(!hints.is_empty());
        assert!(hints
            .iter()
            .any(|h| h.as_str().unwrap_or("").contains("--read-only")));
    }

    let local_only_policy = CapabilityPolicy {
        read_only: false,
        local_only: true,
        toolsets: ToolsetMask::FULL,
    };

    for allowed in ["ord_proof_create", "ord_proof_verify"] {
        let tool = find_tool(allowed).unwrap();
        assert!(
            local_only_policy.allows(&tool.name, &tool.annotations),
            "`{allowed}` must be allowed under --local-only"
        );
    }

    for blocked in NEW_MUTATING_PR_TOOLS
        .iter()
        .copied()
        .chain(std::iter::once("ord_pr_diff"))
    {
        let tool = find_tool(blocked).unwrap();
        assert!(
            !local_only_policy.allows(&tool.name, &tool.annotations),
            "`{blocked}` must be blocked under --local-only"
        );
        let detail = local_only_policy
            .block_detail(&tool.name, &tool.annotations)
            .expect("structured block detail");
        assert!(detail.message.contains("--local-only"));
        let hints = detail.data["recovery_hints"].as_array().unwrap();
        assert!(!hints.is_empty());
        assert!(hints
            .iter()
            .any(|h| h.as_str().unwrap_or("").contains("--local-only")));
    }

    // Toolset isolation check: --toolset core blocks all 13 new tools with required profile hints.
    let core_policy = CapabilityPolicy {
        read_only: false,
        local_only: false,
        toolsets: ToolsetMask::from_toolsets(&[Toolset::Core]),
    };
    for name in NEW_MUTATING_PR_TOOLS.iter().copied().chain([
        "ord_pr_diff",
        "ord_proof_verify",
        "ord_proof_create",
    ]) {
        let tool = find_tool(name).unwrap();
        assert!(!core_policy.allows(&tool.name, &tool.annotations));
        let detail = core_policy
            .block_detail(&tool.name, &tool.annotations)
            .unwrap();
        assert!(detail.message.contains("--toolset core"));
        assert!(!detail.data["required_toolsets"]
            .as_array()
            .unwrap()
            .is_empty());
    }
}

#[test]
fn pr_diff_reply_and_resolve_thread_build_args_and_validate() {
    // ord_pr_diff
    assert_eq!(
        invocation_args(
            "ord_pr_diff",
            Some(&json!({ "number": 42, "forge": "github", "repo": "acme/demo" }))
        )
        .unwrap(),
        vec![
            "pr",
            "diff",
            "--forge",
            "github",
            "--repo",
            "acme/demo",
            "42"
        ]
    );
    assert_eq!(
        invocation_args("ord_pr_diff", Some(&json!({}))).unwrap(),
        vec!["pr", "diff"]
    );
    assert!(invocation_args("ord_pr_diff", Some(&json!({ "number": 0 }))).is_err());
    assert!(invocation_args("ord_pr_diff", Some(&json!({ "forge": "bitbucket" }))).is_err());
    assert!(invocation_args("ord_pr_diff", Some(&json!({ "extra": true }))).is_err());

    // ord_pr_reply
    assert_eq!(
        invocation_args(
            "ord_pr_reply",
            Some(&json!({
                "number": 12,
                "thread": "PRRT_abc",
                "body": "Fixed in latest revision.",
                "dry_run": true,
                "remote": "upstream"
            }))
        )
        .unwrap(),
        vec![
            "pr",
            "reply",
            "--thread",
            "PRRT_abc",
            "--body",
            "Fixed in latest revision.",
            "--dry-run",
            "--remote",
            "upstream",
            "12"
        ]
    );
    assert!(invocation_args("ord_pr_reply", Some(&json!({ "thread": "PRRT_1" }))).is_err());
    assert!(invocation_args(
        "ord_pr_reply",
        Some(&json!({ "thread": "PRRT_1", "body": "   " }))
    )
    .is_err());
    assert!(invocation_args("ord_pr_reply", Some(&json!({ "body": "hi" }))).is_err());

    // ord_pr_resolve_thread
    assert_eq!(
        invocation_args(
            "ord_pr_resolve_thread",
            Some(&json!({
                "number": 12,
                "thread": "PRRT_abc",
                "undo": true,
                "dry_run": true
            }))
        )
        .unwrap(),
        vec![
            "pr",
            "resolve-thread",
            "--thread",
            "PRRT_abc",
            "--undo",
            "--dry-run",
            "12"
        ]
    );
    assert!(invocation_args("ord_pr_resolve_thread", Some(&json!({}))).is_err());
    assert!(invocation_args("ord_pr_resolve_thread", Some(&json!({ "thread": "" }))).is_err());
}

#[test]
fn pr_review_builds_args_and_enforces_mutual_exclusions() {
    // Approve + inline comments + dry_run
    assert_eq!(
        invocation_args(
            "ord_pr_review",
            Some(&json!({
                "number": 7,
                "approve": true,
                "body": "LGTM",
                "comments": ["src/lib.rs:10:nice"],
                "dry_run": true
            }))
        )
        .unwrap(),
        vec![
            "pr",
            "review",
            "7",
            "--approve",
            "--comment=src/lib.rs:10:nice",
            "--body",
            "LGTM",
            "--dry-run"
        ]
    );

    // Comment-only review places PR number before bare `--comment`
    assert_eq!(
        invocation_args(
            "ord_pr_review",
            Some(&json!({ "number": 9, "comment": true, "body": "Needs test" }))
        )
        .unwrap(),
        vec!["pr", "review", "9", "--comment", "--body", "Needs test"]
    );

    // Legacy inline comment (--path + --line + --body)
    assert_eq!(
        invocation_args(
            "ord_pr_review",
            Some(&json!({
                "request_changes": true,
                "path": "src/main.rs",
                "line": 42,
                "body": "Handle error"
            }))
        )
        .unwrap(),
        vec![
            "pr",
            "review",
            "--request-changes",
            "--body",
            "Handle error",
            "--path",
            "src/main.rs",
            "--line",
            "42"
        ]
    );

    // Thread reply + resolve
    assert_eq!(
        invocation_args(
            "ord_pr_review",
            Some(&json!({
                "reply_to": "PRRT_1",
                "resolve": "PRRT_1",
                "body": "Addressed"
            }))
        )
        .unwrap(),
        vec![
            "pr",
            "review",
            "--body",
            "Addressed",
            "--reply-to",
            "PRRT_1",
            "--resolve=PRRT_1"
        ]
    );

    // Invalid / mutually exclusive combinations
    for bad in [
        json!({}),
        json!({ "approve": true, "request_changes": true }),
        json!({ "approve": true, "comment": true, "body": "hi" }),
        json!({ "comment": true }),
        json!({ "comment": true, "body": "   " }),
        json!({ "resolve": "T1", "unresolve": "T1" }),
        json!({ "path": "a.rs", "body": "hi" }),
        json!({ "line": 5, "body": "hi" }),
        json!({ "path": "a.rs", "line": 0, "body": "hi" }),
        json!({ "path": "a.rs", "line": 5 }),
        json!({ "path": "a.rs", "line": 5, "body": "hi", "comments": ["b.rs:1:x"] }),
        json!({ "reply_to": "T1" }),
        json!({ "reply_to": "T1", "body": "hi", "comments": ["b.rs:1:x"] }),
        json!({ "comments_file": "-" }),
        json!({ "comments_file": "" }),
    ] {
        assert!(
            matches!(
                invocation_args("ord_pr_review", Some(&bad)),
                Err(ToolArgsError::InvalidParams(_))
            ),
            "expected InvalidParams for ord_pr_review({bad})"
        );
    }
}

#[test]
fn pr_sync_and_merge_build_args_and_validate() {
    // ord_pr_sync
    assert_eq!(
        invocation_args(
            "ord_pr_sync",
            Some(&json!({
                "base": "main",
                "no_push": true,
                "dry_run": true,
                "no_reuse_resolutions": true,
                "refresh_provenance": true,
                "local_trust_only": true,
                "forge": "gitlab"
            }))
        )
        .unwrap(),
        vec![
            "pr",
            "sync",
            "--base",
            "main",
            "--no-push",
            "--dry-run",
            "--no-reuse-resolutions",
            "--refresh-provenance",
            "--local-trust-only",
            "--forge",
            "gitlab"
        ]
    );
    assert!(invocation_args("ord_pr_sync", Some(&json!({ "base": "" }))).is_err());

    // ord_pr_merge (single PR)
    assert_eq!(
        invocation_args(
            "ord_pr_merge",
            Some(&json!({
                "number": 55,
                "squash": true,
                "delete_branch": true,
                "auto": true,
                "dry_run": true
            }))
        )
        .unwrap(),
        vec![
            "pr",
            "merge",
            "--squash",
            "--delete-branch",
            "--auto",
            "--dry-run",
            "55"
        ]
    );

    // ord_pr_merge (stack mode)
    assert_eq!(
        invocation_args(
            "ord_pr_merge",
            Some(&json!({
                "stack": true,
                "upto": "feat-2",
                "base": "main",
                "skip_checks": true,
                "skip_reviews": true,
                "rebase": true,
                "queue": true,
                "no_wait": true,
                "poll_interval": 5,
                "timeout": 600,
                "dry_run": true
            }))
        )
        .unwrap(),
        vec![
            "pr",
            "merge",
            "--stack",
            "--upto",
            "feat-2",
            "--base",
            "main",
            "--skip-checks",
            "--skip-reviews",
            "--rebase",
            "--queue",
            "--no-wait",
            "--poll-interval",
            "5",
            "--timeout",
            "600",
            "--dry-run"
        ]
    );

    for bad in [
        json!({ "number": 1, "stack": true }),
        json!({ "upto": "feat-1" }),
        json!({ "base": "main" }),
        json!({ "skip_checks": true }),
        json!({ "skip_reviews": true }),
        json!({ "no_wait": true }),
        json!({ "poll_interval": 5 }),
        json!({ "timeout": 300 }),
        json!({ "stack": true, "poll_interval": 0 }),
        json!({ "stack": true, "timeout": 0 }),
        json!({ "merge": true, "squash": true }),
        json!({ "squash": true, "rebase": true }),
    ] {
        assert!(
            matches!(
                invocation_args("ord_pr_merge", Some(&bad)),
                Err(ToolArgsError::InvalidParams(_))
            ),
            "expected InvalidParams for ord_pr_merge({bad})"
        );
    }
}

#[test]
fn pr_ready_edit_close_reopen_checkout_build_args_and_validate() {
    // ord_pr_ready
    assert_eq!(
        invocation_args(
            "ord_pr_ready",
            Some(&json!({ "number": 3, "undo": true, "dry_run": true }))
        )
        .unwrap(),
        vec!["pr", "ready", "--undo", "--dry-run", "3"]
    );

    // ord_pr_edit
    assert_eq!(
        invocation_args(
            "ord_pr_edit",
            Some(&json!({
                "number": 8,
                "title": "New title",
                "body": "Updated body",
                "base": "develop",
                "add_labels": ["bug"],
                "remove_labels": ["wip"],
                "add_reviewers": ["alice"],
                "remove_reviewers": ["bob"],
                "add_assignees": ["carol"],
                "remove_assignees": ["dave"],
                "milestone": "v1.0",
                "dry_run": true
            }))
        )
        .unwrap(),
        vec![
            "pr",
            "edit",
            "--title",
            "New title",
            "--base",
            "develop",
            "--milestone",
            "v1.0",
            "--body",
            "Updated body",
            "--add-label",
            "bug",
            "--remove-label",
            "wip",
            "--add-reviewer",
            "alice",
            "--remove-reviewer",
            "bob",
            "--add-assignee",
            "carol",
            "--remove-assignee",
            "dave",
            "--dry-run",
            "8"
        ]
    );
    assert!(invocation_args("ord_pr_edit", Some(&json!({ "number": 8 }))).is_err());
    assert!(invocation_args("ord_pr_edit", Some(&json!({ "web": true }))).is_err());
    assert!(invocation_args("ord_pr_edit", Some(&json!({ "title": "" }))).is_err());

    // ord_pr_close
    assert_eq!(
        invocation_args(
            "ord_pr_close",
            Some(&json!({
                "number": 11,
                "comment": "Superseded",
                "delete_branch": true,
                "dry_run": true
            }))
        )
        .unwrap(),
        vec![
            "pr",
            "close",
            "--comment",
            "Superseded",
            "--delete-branch",
            "--dry-run",
            "11"
        ]
    );
    assert!(invocation_args("ord_pr_close", Some(&json!({ "comment": "" }))).is_err());

    // ord_pr_reopen
    assert_eq!(
        invocation_args(
            "ord_pr_reopen",
            Some(&json!({ "number": 11, "comment": "Reopening", "dry_run": true }))
        )
        .unwrap(),
        vec!["pr", "reopen", "--comment", "Reopening", "--dry-run", "11"]
    );
    assert!(invocation_args("ord_pr_reopen", Some(&json!({ "comment": "" }))).is_err());

    // ord_pr_checkout (supports both MCP `workspace` selector and CLI `workspace_path`)
    let inv = build_tool_invocation(
        "ord_pr_checkout",
        Some(&json!({
            "number": 21,
            "workspace": "review-ws",
            "root": "/repo",
            "workspace_path": "/tmp/pr-21",
            "force": true,
            "dry_run": true
        })),
    )
    .unwrap();
    assert_eq!(inv.workspace.as_deref(), Some("review-ws"));
    assert_eq!(inv.root.as_deref(), Some("/repo"));
    assert_eq!(
        inv.args,
        vec![
            "pr",
            "checkout",
            "--workspace",
            "/tmp/pr-21",
            "--force",
            "--dry-run",
            "21"
        ]
    );

    assert_eq!(
        invocation_args(
            "ord_pr_checkout",
            Some(&json!({ "number": 22, "isolated": true }))
        )
        .unwrap(),
        vec!["pr", "checkout", "--isolated", "22"]
    );
    assert!(invocation_args("ord_pr_checkout", Some(&json!({}))).is_err());
    assert!(invocation_args("ord_pr_checkout", Some(&json!({ "number": 0 }))).is_err());
    assert!(invocation_args(
        "ord_pr_checkout",
        Some(&json!({ "number": 22, "workspace_path": "/tmp/x", "isolated": true }))
    )
    .is_err());
}

#[test]
fn proof_create_and_verify_build_args_and_validate() {
    // ord_proof_create (saved revision export)
    assert_eq!(
        invocation_args(
            "ord_proof_create",
            Some(&json!({ "revision": "@-", "output": "change.ocp" }))
        )
        .unwrap(),
        vec![
            "proof",
            "create",
            "--revision",
            "@-",
            "--output",
            "change.ocp"
        ]
    );

    // ord_proof_create (agent run export)
    assert_eq!(
        invocation_args(
            "ord_proof_create",
            Some(&json!({ "run": "deadbeef", "output": "run.ocp" }))
        )
        .unwrap(),
        vec!["proof", "create", "--run", "deadbeef", "--output", "run.ocp"]
    );

    // ord_proof_create (working copy with message + warrant)
    assert_eq!(
        invocation_args(
            "ord_proof_create",
            Some(&json!({
                "message": "Ship feature",
                "warrant": "run.acw",
                "output": "out.ocp"
            }))
        )
        .unwrap(),
        vec![
            "proof",
            "create",
            "--message",
            "Ship feature",
            "--warrant",
            "run.acw",
            "--output",
            "out.ocp"
        ]
    );

    for bad in [
        json!({ "revision": "@-", "run": "abc" }),
        json!({ "revision": "@-", "message": "msg" }),
        json!({ "revision": "@-", "warrant": "w.acw" }),
        json!({ "run": "abc", "message": "msg" }),
        json!({ "run": "abc", "warrant": "w.acw" }),
        json!({ "revision": "" }),
        json!({ "output": "" }),
        json!({ "unknown": true }),
    ] {
        assert!(
            matches!(
                invocation_args("ord_proof_create", Some(&bad)),
                Err(ToolArgsError::InvalidParams(_))
            ),
            "expected InvalidParams for ord_proof_create({bad})"
        );
    }

    // ord_proof_verify
    assert_eq!(
        invocation_args(
            "ord_proof_verify",
            Some(&json!({
                "path": "change.ocp",
                "repo": "/repo",
                "no_auto_repo": true,
                "trust_anchors": [".ord/signers", "extra.pub"],
                "object_roots": ["/objects"],
                "witness_trust_anchors": "witness.anchors",
                "evaluation_time": 1_700_000_000_000u64
            }))
        )
        .unwrap(),
        vec![
            "proof",
            "verify",
            "--repo",
            "/repo",
            "--no-auto-repo",
            "--trust-anchors",
            ".ord/signers",
            "--trust-anchors",
            "extra.pub",
            "--object-root",
            "/objects",
            "--witness-trust-anchors",
            "witness.anchors",
            "--evaluation-time",
            "1700000000000",
            "--",
            "change.ocp"
        ]
    );

    for bad in [
        json!({}),
        json!({ "path": "" }),
        json!({ "path": "a.ocp", "repo": "" }),
        json!({ "path": "a.ocp", "trust_anchors": [""] }),
        json!({ "path": "a.ocp", "object_roots": [""] }),
        json!({ "path": "a.ocp", "witness_trust_anchors": "" }),
        json!({ "path": "a.ocp", "unknown": 1 }),
    ] {
        assert!(
            matches!(
                invocation_args("ord_proof_verify", Some(&bad)),
                Err(ToolArgsError::InvalidParams(_))
            ),
            "expected InvalidParams for ord_proof_verify({bad})"
        );
    }
}
