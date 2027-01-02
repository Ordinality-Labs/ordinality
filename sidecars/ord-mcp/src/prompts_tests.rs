use serde_json::json;

use crate::prompts::{catalog, get_prompt, PromptError};
use crate::server::CapabilityPolicy;
use crate::tools::find_tool;
use crate::toolsets::{Toolset, ToolsetMask, PR_TOOLS};

fn extract_ord_tool_refs(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"ord_") {
            let start = i;
            i += 4;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let prev_is_ident =
                start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
            if !prev_is_ident {
                out.push(&text[start..i]);
            }
        } else {
            i += 1;
        }
    }
    out
}

fn full_policy() -> CapabilityPolicy {
    CapabilityPolicy {
        toolsets: ToolsetMask::FULL,
        ..CapabilityPolicy::default()
    }
}

#[test]
fn catalog_lists_three_guided_prompts() {
    let items = catalog(full_policy());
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
    let policy = full_policy();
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
            toolsets: ToolsetMask::FULL,
        },
        CapabilityPolicy {
            read_only: true,
            local_only: false,
            toolsets: ToolsetMask::FULL,
        },
        CapabilityPolicy {
            read_only: false,
            local_only: true,
            toolsets: ToolsetMask::FULL,
        },
        CapabilityPolicy {
            read_only: true,
            local_only: true,
            toolsets: ToolsetMask::FULL,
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
        toolsets: ToolsetMask::FULL,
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
    assert!(ro_pr.messages[0].content.text.contains("ord_pr_diff"));
    assert!(ro_pr.messages[0].content.text.contains("ord_proof_verify"));
    assert!(!ro_pr.messages[0].content.text.contains("ord_pr_create"));
    assert!(!ro_pr.messages[0].content.text.contains("ord_proof_create"));
    assert!(!ro_pr.messages[0].content.text.contains("ord_pr_merge"));

    let local = CapabilityPolicy {
        read_only: false,
        local_only: true,
        toolsets: ToolsetMask::FULL,
    };
    let local_pr = get_prompt("check_pr_readiness", None, local).unwrap();
    let local_pr_text = &local_pr.messages[0].content.text;
    assert!(local_pr_text.contains("ord_pr_check"));
    assert!(local_pr_text.contains("ord_proof_create"));
    assert!(local_pr_text.contains("ord_proof_verify"));
    assert!(local_pr_text.contains("ord://status"));
    assert!(local_pr_text.contains("ord://conflicts"));
    for forbidden in [
        "ord_pr_status",
        "ord_pr_checks",
        "ord_pr_diff",
        "ord_pr_create",
        "ord_pr_review",
        "ord_pr_sync",
        "ord_pr_merge",
    ] {
        assert!(!local_pr_text.contains(forbidden));
    }

    let both = CapabilityPolicy {
        read_only: true,
        local_only: true,
        toolsets: ToolsetMask::FULL,
    };
    let both_defs = catalog(both);
    assert!(both_defs
        .iter()
        .find(|d| d.name == "check_pr_readiness")
        .unwrap()
        .description
        .contains("read-only offline"));
}

#[test]
fn prompts_respect_all_toolset_and_capability_combinations() {
    let toolset_masks = [
        ToolsetMask::from_toolsets(&[Toolset::Core]),
        ToolsetMask::from_toolsets(&[Toolset::Inspect]),
        ToolsetMask::from_toolsets(&[Toolset::Mutate]),
        ToolsetMask::from_toolsets(&[Toolset::Agent]),
        ToolsetMask::from_toolsets(&[Toolset::Pr]),
        ToolsetMask::from_toolsets(&[Toolset::Full]),
        ToolsetMask::from_toolsets(&[Toolset::Core, Toolset::Pr]),
        ToolsetMask::from_toolsets(&[Toolset::Inspect, Toolset::Mutate]),
        ToolsetMask::from_toolsets(&[Toolset::Agent, Toolset::Inspect]),
        ToolsetMask::from_toolsets(&[Toolset::Agent, Toolset::Core]),
    ];

    let all_prompts = [
        ("resolve_conflicts", json!({ "path": "src/lib.rs" })),
        ("review_agent_run", json!({ "run": "deadbeef" })),
        (
            "check_pr_readiness",
            json!({ "base": "main", "head": "feat/mcp" }),
        ),
    ];

    for toolsets in toolset_masks {
        for read_only in [false, true] {
            for local_only in [false, true] {
                let policy = CapabilityPolicy {
                    read_only,
                    local_only,
                    toolsets,
                };
                let defs = catalog(policy);
                let listed_names: Vec<&str> = defs.iter().map(|d| d.name.as_str()).collect();

                for def in &defs {
                    for tool_name in extract_ord_tool_refs(&def.description) {
                        let tool = find_tool(tool_name).unwrap_or_else(|| {
                            panic!("prompt {} references unknown tool {tool_name}", def.name)
                        });
                        assert!(
                            policy.allows(&tool.name, &tool.annotations),
                            "prompt {} description references blocked tool `{tool_name}` under {policy:?}",
                            def.name
                        );
                    }
                }

                for (name, args) in &all_prompts {
                    if listed_names.contains(name) {
                        let rendered = get_prompt(name, Some(args), policy).unwrap_or_else(|err| {
                            panic!("listed prompt {name} failed under {policy:?}: {err:?}")
                        });
                        let text = &rendered.messages[0].content.text;
                        let refs = extract_ord_tool_refs(text);
                        assert!(
                            !refs.is_empty(),
                            "listed prompt {name} should reference at least one allowed ord_* tool under {policy:?}"
                        );
                        for tool_name in refs {
                            let tool = find_tool(tool_name).unwrap_or_else(|| {
                                panic!("prompt {name} references unknown tool {tool_name}")
                            });
                            assert!(
                                policy.allows(&tool.name, &tool.annotations),
                                "prompt {name} references blocked tool `{tool_name}` under {policy:?}:\n{text}"
                            );
                        }
                    } else {
                        let err = get_prompt(name, Some(args), policy)
                            .expect_err("unlisted prompt must fail in get_prompt");
                        match err {
                            PromptError::InvalidParams(msg) => {
                                assert!(
                                    msg.contains(name),
                                    "expected prompt name `{name}` in error: {msg}"
                                );
                                assert!(
                                    msg.contains(&format!("--toolset {}", toolsets.describe())),
                                    "expected active toolset mode in error under {policy:?}: {msg}"
                                );
                            }
                            other => panic!(
                                "expected InvalidParams for blocked prompt {name} under {policy:?}, got {other:?}"
                            ),
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn focused_toolset_profiles_expose_matching_prompts_and_adapt_steps() {
    // 1. --toolset core exposes no prompts and rejects all with --toolset core reason.
    let core_policy = CapabilityPolicy {
        toolsets: ToolsetMask::from_toolsets(&[Toolset::Core]),
        ..CapabilityPolicy::default()
    };
    assert!(catalog(core_policy).is_empty());
    for name in [
        "resolve_conflicts",
        "review_agent_run",
        "check_pr_readiness",
    ] {
        let Err(PromptError::InvalidParams(msg)) = get_prompt(name, None, core_policy) else {
            panic!("expected InvalidParams for {name} under --toolset core");
        };
        assert!(msg.contains("--toolset core"), "got: {msg}");
    }

    // 2. --toolset mutate exposes no prompts.
    let mutate_policy = CapabilityPolicy {
        toolsets: ToolsetMask::from_toolsets(&[Toolset::Mutate]),
        ..CapabilityPolicy::default()
    };
    assert!(catalog(mutate_policy).is_empty());

    // 3. --toolset inspect exposes only resolve_conflicts without ord_resolve_apply.
    let inspect_policy = CapabilityPolicy {
        toolsets: ToolsetMask::from_toolsets(&[Toolset::Inspect]),
        ..CapabilityPolicy::default()
    };
    let inspect_defs = catalog(inspect_policy);
    assert_eq!(inspect_defs.len(), 1);
    assert_eq!(inspect_defs[0].name, "resolve_conflicts");
    assert!(inspect_defs[0].description.contains("read-only"));

    let inspect_conflicts = get_prompt("resolve_conflicts", None, inspect_policy).unwrap();
    let inspect_text = &inspect_conflicts.messages[0].content.text;
    assert!(inspect_text.contains("ord_resolve_show"));
    assert!(inspect_text.contains("ord_resolve_list"));
    assert!(inspect_text.contains("ord_status"));
    assert!(inspect_text.contains("ord_verify"));
    assert!(inspect_text.contains("ord://conflicts"));
    assert!(inspect_text.contains("ord://status"));
    assert!(!inspect_text.contains("ord_resolve_apply"));
    assert!(matches!(
        get_prompt(
            "review_agent_run",
            Some(&json!({ "run": "deadbeef" })),
            inspect_policy
        ),
        Err(PromptError::InvalidParams(_))
    ));
    assert!(matches!(
        get_prompt("check_pr_readiness", None, inspect_policy),
        Err(PromptError::InvalidParams(_))
    ));

    // 4. --toolset agent exposes only review_agent_run without ord_verify or ord_undo.
    let agent_policy = CapabilityPolicy {
        toolsets: ToolsetMask::from_toolsets(&[Toolset::Agent]),
        ..CapabilityPolicy::default()
    };
    let agent_defs = catalog(agent_policy);
    assert_eq!(agent_defs.len(), 1);
    assert_eq!(agent_defs[0].name, "review_agent_run");
    assert!(!agent_defs[0]
        .description
        .contains("cryptographic signatures"));

    let agent_review = get_prompt(
        "review_agent_run",
        Some(&json!({ "run": "deadbeef" })),
        agent_policy,
    )
    .unwrap();
    let agent_text = &agent_review.messages[0].content.text;
    assert!(agent_text.contains("ord_agent_show"));
    assert!(agent_text.contains("ord_agent_diff"));
    assert!(agent_text.contains("ord_agent_policy"));
    assert!(agent_text.contains("ord_agent_promote"));
    assert!(agent_text.contains("ord_agent_rollback"));
    assert!(agent_text.contains("ord://agent/policy"));
    assert!(!agent_text.contains("ord_verify"));
    assert!(!agent_text.contains("ord_undo"));

    // 5. --toolset pr exposes only check_pr_readiness referencing only PR_TOOLS and read-only resources.
    let pr_policy = CapabilityPolicy {
        toolsets: ToolsetMask::from_toolsets(&[Toolset::Pr]),
        ..CapabilityPolicy::default()
    };
    let pr_defs = catalog(pr_policy);
    assert_eq!(pr_defs.len(), 1);
    assert_eq!(pr_defs[0].name, "check_pr_readiness");

    let pr_rendered = get_prompt("check_pr_readiness", None, pr_policy).unwrap();
    let pr_text = &pr_rendered.messages[0].content.text;
    assert!(pr_text.contains("ord://status"));
    assert!(pr_text.contains("ord://conflicts"));
    for tool_name in extract_ord_tool_refs(pr_text) {
        assert!(
            PR_TOOLS.contains(&tool_name),
            "check_pr_readiness under --toolset pr referenced non-PR tool `{tool_name}`"
        );
    }
}
