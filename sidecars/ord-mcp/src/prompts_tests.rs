use serde_json::json;

use crate::prompts::{catalog, get_prompt, PromptError};
use crate::server::CapabilityPolicy;
use crate::tools::find_tool;

fn extract_ord_tool_refs(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('`') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('`') else {
            break;
        };
        let token = &rest[..end];
        if token.starts_with("ord_") {
            out.push(token);
        }
        rest = &rest[end + 1..];
    }
    out
}

#[test]
fn catalog_lists_three_guided_prompts() {
    let items = catalog(CapabilityPolicy::default());
    let names: Vec<&str> = items.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "resolve_conflicts",
            "review_agent_run",
            "check_pr_readiness"
        ]
    );
}

#[test]
fn get_prompt_renders_all_templates_and_validates_args() {
    let policy = CapabilityPolicy::default();
    let conflicts = get_prompt(
        "resolve_conflicts",
        Some(&json!({ "path": "src/lib.rs" })),
        policy,
    )
    .expect("resolve_conflicts renders");
    let conflict_text = &conflicts.messages[0].content.text;
    assert!(conflict_text.contains("src/lib.rs"));
    assert!(conflict_text.contains("ord_resolve_apply"));
    assert!(conflict_text.contains("take"));
    assert!(conflict_text.contains("mark_resolved: true"));
    assert!(
        !conflict_text.contains("write merged content via `ord_resolve_apply`"),
        "resolve_conflicts must not instruct writing merged content via ord_resolve_apply"
    );

    assert!(matches!(
        get_prompt("review_agent_run", None, policy),
        Err(PromptError::InvalidParams(_))
    ));
    let review = get_prompt(
        "review_agent_run",
        Some(&json!({ "run": "deadbeef" })),
        policy,
    )
    .expect("review_agent_run renders");
    assert!(review.messages[0].content.text.contains("deadbeef"));

    let pr = get_prompt(
        "check_pr_readiness",
        Some(&json!({ "base": "main", "head": "feat/mcp" })),
        policy,
    )
    .expect("check_pr_readiness renders");
    assert!(pr.messages[0].content.text.contains("feat/mcp"));
    assert!(pr.messages[0].content.text.contains("main"));

    assert!(matches!(
        get_prompt("unknown_prompt", None, policy),
        Err(PromptError::UnknownPrompt(_))
    ));
}

#[test]
fn prompts_adapt_to_capability_policy_and_never_reference_blocked_tools() {
    let policies = [
        CapabilityPolicy {
            read_only: false,
            local_only: false,
            ..CapabilityPolicy::default()
        },
        CapabilityPolicy {
            read_only: true,
            local_only: false,
            ..CapabilityPolicy::default()
        },
        CapabilityPolicy {
            read_only: false,
            local_only: true,
            ..CapabilityPolicy::default()
        },
        CapabilityPolicy {
            read_only: true,
            local_only: true,
            ..CapabilityPolicy::default()
        },
    ];

    for policy in policies {
        let defs = catalog(policy);
        assert_eq!(defs.len(), 3);
        for def in &defs {
            for tool_name in extract_ord_tool_refs(&def.description) {
                let tool = find_tool(tool_name).unwrap_or_else(|| {
                    panic!("prompt {} references unknown tool {tool_name}", def.name)
                });
                assert!(
                    policy.allows(&tool.name, &tool.annotations),
                    "prompt {} description references blocked tool {tool_name} under {policy:?}",
                    def.name
                );
            }
        }

        let prompts_and_args = [
            ("resolve_conflicts", json!({ "path": "src/lib.rs" })),
            ("review_agent_run", json!({ "run": "deadbeef" })),
            (
                "check_pr_readiness",
                json!({ "base": "main", "head": "feat/mcp" }),
            ),
        ];

        for (name, args) in prompts_and_args {
            let rendered = get_prompt(name, Some(&args), policy)
                .unwrap_or_else(|err| panic!("prompt {name} failed under {policy:?}: {err:?}"));
            let text = &rendered.messages[0].content.text;
            let refs = extract_ord_tool_refs(text);
            assert!(
                !refs.is_empty(),
                "prompt {name} should reference allowed ord_* tools under {policy:?}"
            );
            for tool_name in refs {
                let tool = find_tool(tool_name)
                    .unwrap_or_else(|| panic!("prompt {name} references unknown tool {tool_name}"));
                assert!(
                    policy.allows(&tool.name, &tool.annotations),
                    "prompt {name} references blocked tool `{tool_name}` under {policy:?}:\n{text}"
                );
            }
        }
    }

    // Explicit mode-specific checks.
    let ro = CapabilityPolicy {
        read_only: true,
        local_only: false,
        ..CapabilityPolicy::default()
    };
    let ro_conflicts = get_prompt("resolve_conflicts", None, ro).unwrap();
    assert!(!ro_conflicts.messages[0]
        .content
        .text
        .contains("ord_resolve_apply"));
    let ro_review = get_prompt("review_agent_run", Some(&json!({ "run": "abcd" })), ro).unwrap();
    for forbidden in ["ord_agent_promote", "ord_agent_rollback", "ord_undo"] {
        assert!(!ro_review.messages[0].content.text.contains(forbidden));
    }
    let ro_pr = get_prompt("check_pr_readiness", None, ro).unwrap();
    assert!(ro_pr.messages[0].content.text.contains("ord_pr_status"));
    assert!(ro_pr.messages[0].content.text.contains("ord_pr_checks"));
    assert!(!ro_pr.messages[0].content.text.contains("ord_pr_create"));

    let local = CapabilityPolicy {
        read_only: false,
        local_only: true,
        ..CapabilityPolicy::default()
    };
    let local_pr = get_prompt("check_pr_readiness", None, local).unwrap();
    let local_pr_text = &local_pr.messages[0].content.text;
    assert!(local_pr_text.contains("ord_pr_check"));
    assert!(local_pr_text.contains("ord://status"));
    assert!(local_pr_text.contains("ord://conflicts"));
    for forbidden in ["ord_pr_status", "ord_pr_checks", "ord_pr_create"] {
        assert!(!local_pr_text.contains(forbidden));
    }

    let both = CapabilityPolicy {
        read_only: true,
        local_only: true,
        ..CapabilityPolicy::default()
    };
    let both_defs = catalog(both);
    assert!(both_defs
        .iter()
        .find(|d| d.name == "check_pr_readiness")
        .unwrap()
        .description
        .contains("read-only offline"));
}
