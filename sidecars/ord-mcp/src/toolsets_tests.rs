//! Unit tests for composable toolset profiles, `ord_file_show` args,
//! MCP `2025-06-18` `structuredContent`, and `resources/read` error classification.

use std::collections::HashSet;

use serde_json::json;

use crate::client::{ClientError, EnvelopeError, OrdSuccess, ENVELOPE_SCHEMA};
use crate::protocol::{
    supports_structured_content, ToolCallResult, DOMAIN_ERROR, INTERNAL_ERROR, INVALID_PARAMS,
    PROTOCOL_VERSION_2025_06_18, RESOURCE_NOT_FOUND,
};
use crate::server::{classify_resource_read_error, CapabilityPolicy};
use crate::tools::{build_tool_invocation, catalog, ToolArgsError};
use crate::toolsets::{
    Toolset, ToolsetMask, AGENT_TOOLS, CORE_TOOLS, INSPECT_TOOLS, MUTATE_TOOLS, PR_TOOLS,
};

#[test]
fn toolset_profiles_cover_full_catalog_without_stale_names() {
    let all_tools = catalog();
    let catalog_names: HashSet<&str> = all_tools.iter().map(|t| t.name.as_str()).collect();

    for (label, list) in [
        ("core", CORE_TOOLS),
        ("inspect", INSPECT_TOOLS),
        ("mutate", MUTATE_TOOLS),
        ("agent", AGENT_TOOLS),
        ("pr", PR_TOOLS),
    ] {
        for &name in list {
            assert!(
                catalog_names.contains(name),
                "toolset `{label}` references unknown tool `{name}`"
            );
        }
    }

    assert_eq!(
        CORE_TOOLS.len(),
        14,
        "core profile should stay at 14 tools, got {}",
        CORE_TOOLS.len()
    );
    assert!(
        CORE_TOOLS.len() < 20,
        "core profile should stay focused (< 20 tools), got {}",
        CORE_TOOLS.len()
    );
    assert!(CORE_TOOLS.contains(&"ord_file_show"));

    for inspect_tool in ["ord_evolog", "ord_op_log", "ord_op_show", "ord_op_diff"] {
        assert!(
            INSPECT_TOOLS.contains(&inspect_tool),
            "INSPECT_TOOLS missing `{inspect_tool}`"
        );
    }
    for mutate_tool in [
        "ord_op_restore",
        "ord_split",
        "ord_fix",
        "ord_cherry_pick",
        "ord_abandon",
        "ord_revert",
    ] {
        assert!(
            MUTATE_TOOLS.contains(&mutate_tool),
            "MUTATE_TOOLS missing `{mutate_tool}`"
        );
    }

    // Union of focused profiles covers every catalog tool.
    let combined = ToolsetMask::from_toolsets(&[
        Toolset::Inspect,
        Toolset::Mutate,
        Toolset::Agent,
        Toolset::Pr,
    ]);
    for name in &catalog_names {
        assert!(
            combined.allows_tool(name),
            "catalog tool `{name}` is missing from inspect|mutate|agent|pr"
        );
    }
}

#[test]
fn capability_policy_composes_toolsets_with_read_only_and_local_only() {
    let tools = catalog();
    let core_policy = CapabilityPolicy {
        read_only: false,
        local_only: false,
        toolsets: ToolsetMask::from_toolsets(&[Toolset::Core]),
    };
    let core_names: Vec<&str> = tools
        .iter()
        .filter(|t| core_policy.allows(&t.name, &t.annotations))
        .map(|t| t.name.as_str())
        .collect();
    assert_eq!(core_names.len(), CORE_TOOLS.len());
    assert!(core_names.contains(&"ord_file_show"));
    assert!(!core_names.contains(&"ord_pr_create"));

    let pr_create = tools.iter().find(|t| t.name == "ord_pr_create").unwrap();
    let reason = core_policy
        .block_reason(&pr_create.name, &pr_create.annotations)
        .expect("ord_pr_create should be blocked under core");
    assert!(reason.contains("--toolset core"), "got: {reason}");

    let core_ro_policy = CapabilityPolicy {
        read_only: true,
        local_only: false,
        toolsets: ToolsetMask::from_toolsets(&[Toolset::Core]),
    };
    let save_tool = tools.iter().find(|t| t.name == "ord_save").unwrap();
    assert!(!core_ro_policy.allows(&save_tool.name, &save_tool.annotations));
    assert!(core_ro_policy
        .block_reason(&save_tool.name, &save_tool.annotations)
        .unwrap()
        .contains("--read-only"));

    let new_inspect = ["ord_evolog", "ord_op_log", "ord_op_show", "ord_op_diff"];
    let new_local_mutate = [
        "ord_op_restore",
        "ord_split",
        "ord_cherry_pick",
        "ord_abandon",
        "ord_revert",
    ];
    let new_all_mutate = [
        "ord_op_restore",
        "ord_split",
        "ord_fix",
        "ord_cherry_pick",
        "ord_abandon",
        "ord_revert",
    ];

    let read_only_policy = CapabilityPolicy {
        read_only: true,
        local_only: false,
        toolsets: ToolsetMask::FULL,
    };
    for name in new_inspect {
        let tool = tools.iter().find(|t| t.name == name).unwrap();
        assert!(read_only_policy.allows(&tool.name, &tool.annotations));
    }
    for name in new_all_mutate {
        let tool = tools.iter().find(|t| t.name == name).unwrap();
        assert!(!read_only_policy.allows(&tool.name, &tool.annotations));
        assert!(read_only_policy
            .block_reason(&tool.name, &tool.annotations)
            .unwrap()
            .contains("--read-only"));
    }

    let local_only_policy = CapabilityPolicy {
        read_only: false,
        local_only: true,
        toolsets: ToolsetMask::FULL,
    };
    for name in new_inspect.into_iter().chain(new_local_mutate) {
        let tool = tools.iter().find(|t| t.name == name).unwrap();
        assert!(local_only_policy.allows(&tool.name, &tool.annotations));
    }
    let fix_tool = tools.iter().find(|t| t.name == "ord_fix").unwrap();
    assert!(!local_only_policy.allows(&fix_tool.name, &fix_tool.annotations));
    assert!(local_only_policy
        .block_reason(&fix_tool.name, &fix_tool.annotations)
        .unwrap()
        .contains("--local-only"));

    let inspect_only = CapabilityPolicy {
        read_only: false,
        local_only: false,
        toolsets: ToolsetMask::from_toolsets(&[Toolset::Inspect]),
    };
    for name in new_inspect {
        let tool = tools.iter().find(|t| t.name == name).unwrap();
        assert!(inspect_only.allows(&tool.name, &tool.annotations));
    }
    for name in new_all_mutate {
        let tool = tools.iter().find(|t| t.name == name).unwrap();
        assert!(!inspect_only.allows(&tool.name, &tool.annotations));
        assert!(inspect_only
            .block_reason(&tool.name, &tool.annotations)
            .unwrap()
            .contains("--toolset inspect"));
    }

    let mutate_only = CapabilityPolicy {
        read_only: false,
        local_only: false,
        toolsets: ToolsetMask::from_toolsets(&[Toolset::Mutate]),
    };
    for name in new_all_mutate {
        let tool = tools.iter().find(|t| t.name == name).unwrap();
        assert!(mutate_only.allows(&tool.name, &tool.annotations));
    }
    for name in new_inspect {
        let tool = tools.iter().find(|t| t.name == name).unwrap();
        assert!(!mutate_only.allows(&tool.name, &tool.annotations));
    }

    let doctor = tools.iter().find(|t| t.name == "ord_doctor").unwrap();
    let doctor_fix = tools.iter().find(|t| t.name == "ord_doctor_fix").unwrap();

    assert!(inspect_only.allows(&doctor.name, &doctor.annotations));
    assert!(!inspect_only.allows(&doctor_fix.name, &doctor_fix.annotations));
    assert!(inspect_only
        .block_reason(&doctor_fix.name, &doctor_fix.annotations)
        .unwrap()
        .contains("--toolset inspect"));

    assert!(read_only_policy.allows(&doctor.name, &doctor.annotations));
    assert!(!read_only_policy.allows(&doctor_fix.name, &doctor_fix.annotations));
    assert!(read_only_policy
        .block_reason(&doctor_fix.name, &doctor_fix.annotations)
        .unwrap()
        .contains("--read-only"));

    let mutate_local_policy = CapabilityPolicy {
        read_only: false,
        local_only: true,
        toolsets: ToolsetMask::from_toolsets(&[Toolset::Mutate]),
    };
    assert!(mutate_local_policy.allows(&doctor_fix.name, &doctor_fix.annotations));
}

#[test]
fn ord_file_show_builds_expected_cli_args_and_validates_inputs() {
    assert_eq!(
        build_tool_invocation(
            "ord_file_show",
            Some(&json!({ "path": "src/lib.rs", "revision": "@-", "max_bytes": 4096 }))
        )
        .map(|inv| inv.args),
        Ok(vec![
            "file".to_owned(),
            "show".to_owned(),
            "-r".to_owned(),
            "@-".to_owned(),
            "--max-bytes".to_owned(),
            "4096".to_owned(),
            "--".to_owned(),
            "src/lib.rs".to_owned(),
        ])
    );

    assert!(matches!(
        build_tool_invocation("ord_file_show", Some(&json!({}))),
        Err(ToolArgsError::InvalidParams(_))
    ));
    assert!(matches!(
        build_tool_invocation(
            "ord_file_show",
            Some(&json!({ "path": "a.txt", "max_bytes": 0 }))
        ),
        Err(ToolArgsError::InvalidParams(_))
    ));
}

#[test]
fn ord_agent_checkpoint_show_and_diff_build_args_and_are_read_only_agent_tools() {
    assert!(AGENT_TOOLS.contains(&"ord_agent_checkpoint_show"));
    assert!(AGENT_TOOLS.contains(&"ord_agent_checkpoint_diff"));

    let tools = catalog();
    let agent_ro = CapabilityPolicy {
        read_only: true,
        local_only: true,
        toolsets: ToolsetMask::from_toolsets(&[Toolset::Agent]),
    };
    for name in ["ord_agent_checkpoint_show", "ord_agent_checkpoint_diff"] {
        let def = tools.iter().find(|t| t.name == name).unwrap();
        assert!(
            agent_ro.allows(&def.name, &def.annotations),
            "{name} should be allowed under read-only agent toolset"
        );
    }

    assert_eq!(
        build_tool_invocation(
            "ord_agent_checkpoint_show",
            Some(&json!({
                "name": "step-1",
                "run": "abcd1234",
                "stat": true,
                "patch": true
            }))
        )
        .map(|inv| inv.args),
        Ok(vec![
            "agent".to_owned(),
            "checkpoint".to_owned(),
            "show".to_owned(),
            "--run".to_owned(),
            "abcd1234".to_owned(),
            "--stat".to_owned(),
            "--patch".to_owned(),
            "--".to_owned(),
            "step-1".to_owned(),
        ])
    );

    assert_eq!(
        build_tool_invocation(
            "ord_agent_checkpoint_diff",
            Some(&json!({
                "from": "step-1",
                "to": "step-2",
                "run": "abcd1234",
                "stat": true,
                "paths": ["src/lib.rs"]
            }))
        )
        .map(|inv| inv.args),
        Ok(vec![
            "agent".to_owned(),
            "checkpoint".to_owned(),
            "diff".to_owned(),
            "--run".to_owned(),
            "abcd1234".to_owned(),
            "--stat".to_owned(),
            "step-1".to_owned(),
            "step-2".to_owned(),
            "--".to_owned(),
            "src/lib.rs".to_owned(),
        ])
    );

    assert_eq!(
        build_tool_invocation(
            "ord_agent_checkpoint_diff",
            Some(&json!({ "from": "step-1", "paths": ["a.txt"] }))
        )
        .map(|inv| inv.args),
        Ok(vec![
            "agent".to_owned(),
            "checkpoint".to_owned(),
            "diff".to_owned(),
            "step-1".to_owned(),
            "--".to_owned(),
            "a.txt".to_owned(),
        ])
    );

    assert!(matches!(
        build_tool_invocation("ord_agent_checkpoint_show", Some(&json!({}))),
        Err(ToolArgsError::InvalidParams(_))
    ));
    assert!(matches!(
        build_tool_invocation(
            "ord_agent_checkpoint_diff",
            Some(&json!({ "from": "step-1", "to": "" }))
        ),
        Err(ToolArgsError::InvalidParams(_))
    ));
    assert!(matches!(
        build_tool_invocation(
            "ord_agent_checkpoint_diff",
            Some(&json!({ "from": "step-1", "paths": [""] }))
        ),
        Err(ToolArgsError::InvalidParams(_))
    ));
}

#[test]
fn structured_content_is_emitted_only_for_mcp_2025_06_18() {
    assert!(!supports_structured_content("2024-11-05"));
    assert!(!supports_structured_content("2025-03-26"));
    assert!(supports_structured_content(PROTOCOL_VERSION_2025_06_18));

    let success = OrdSuccess {
        schema: ENVELOPE_SCHEMA,
        command: "status".to_owned(),
        ok: true,
        data: json!({ "changes": [] }),
    };
    let legacy = serde_json::to_value(ToolCallResult::from_success_with_structured(
        &success, false,
    ))
    .unwrap();
    assert!(legacy.get("structuredContent").is_none());

    let modern =
        serde_json::to_value(ToolCallResult::from_success_with_structured(&success, true)).unwrap();
    assert_eq!(modern["structuredContent"]["ok"], true);
    assert_eq!(modern["structuredContent"]["command"], "status");
    assert_eq!(modern["isError"], false);

    let err = ClientError::Envelope {
        command: "file show".to_owned(),
        error: EnvelopeError {
            kind: "path_not_found".to_owned(),
            message: "path not found".to_owned(),
            hint: Some("check path".to_owned()),
        },
    };
    let err_legacy = serde_json::to_value(ToolCallResult::from_client_error_with_structured(
        &err, false,
    ))
    .unwrap();
    assert!(err_legacy.get("structuredContent").is_none());

    let err_modern = serde_json::to_value(ToolCallResult::from_client_error_with_structured(
        &err, true,
    ))
    .unwrap();
    assert_eq!(err_modern["isError"], true);
    assert_eq!(err_modern["structuredContent"]["ok"], false);
    assert_eq!(
        err_modern["structuredContent"]["error"]["kind"],
        "path_not_found"
    );
}

#[test]
fn classify_resource_read_error_maps_domain_and_transport_failures() {
    let mk_env = |kind: &str| ClientError::Envelope {
        command: "status".to_owned(),
        error: EnvelopeError {
            kind: kind.to_owned(),
            message: "msg".to_owned(),
            hint: Some("hint".to_owned()),
        },
    };

    for kind in [
        "workspace_not_found",
        "workspace_unavailable",
        "no_repository",
        "path_not_found",
        "unknown_revision",
    ] {
        assert_eq!(
            classify_resource_read_error(&mk_env(kind)),
            RESOURCE_NOT_FOUND,
            "expected RESOURCE_NOT_FOUND for {kind}"
        );
    }

    for kind in [
        "invalid_workspace",
        "invalid_path",
        "invalid_revset",
        "invalid_usage",
    ] {
        assert_eq!(
            classify_resource_read_error(&mk_env(kind)),
            INVALID_PARAMS,
            "expected INVALID_PARAMS for {kind}"
        );
    }

    assert_eq!(
        classify_resource_read_error(&mk_env("locked")),
        DOMAIN_ERROR
    );
    assert_eq!(
        classify_resource_read_error(&ClientError::BudgetExceeded {
            command: "status".to_owned(),
            limit_bytes: 1024,
            hint: "narrow".to_owned(),
        }),
        DOMAIN_ERROR
    );

    assert_eq!(
        classify_resource_read_error(&ClientError::Spawn {
            binary: "ord".to_owned(),
            detail: "not found".to_owned(),
        }),
        INTERNAL_ERROR
    );
    assert_eq!(
        classify_resource_read_error(&ClientError::Protocol {
            command: "status".to_owned(),
            detail: "bad json".to_owned(),
        }),
        INTERNAL_ERROR
    );
}

#[test]
fn rehearse_read_only_policy_omits_out_schema_and_blocks_non_null_out() {
    use crate::tools::catalog_for_policy;

    let ro_policy = CapabilityPolicy {
        read_only: true,
        local_only: false,
        toolsets: ToolsetMask::FULL,
    };
    let rw_policy = CapabilityPolicy {
        read_only: false,
        local_only: false,
        toolsets: ToolsetMask::FULL,
    };

    let ro_tools = catalog_for_policy(ro_policy);
    let rw_tools = catalog_for_policy(rw_policy);
    for name in ["ord_rehearse_pairs", "ord_rehearse_plan"] {
        let ro_tool = ro_tools.iter().find(|t| t.name == name).expect("ro tool");
        let rw_tool = rw_tools.iter().find(|t| t.name == name).expect("rw tool");
        assert!(
            ro_tool.input_schema["properties"].get("out").is_none(),
            "{name} must omit `out` in --read-only tools/list"
        );
        assert!(
            rw_tool.input_schema["properties"].get("out").is_some(),
            "{name} must advertise `out` in writable tools/list"
        );

        let block = ro_policy
            .block_argument_detail(name, Some(&json!({ "out": "plan.json" })))
            .expect("non-null out must be blocked in --read-only");
        assert!(block.message.contains("--read-only"));
        assert!(block.message.contains(name));
        assert_eq!(block.data["argument"], "out");
        assert_eq!(block.data["active_flags"], json!(["--read-only"]));

        assert!(ro_policy
            .block_argument_detail(name, Some(&json!({ "out": null })))
            .is_none());
        assert!(ro_policy
            .block_argument_detail(name, Some(&json!({})))
            .is_none());
        assert!(rw_policy
            .block_argument_detail(name, Some(&json!({ "out": "plan.json" })))
            .is_none());
    }
}

#[test]
fn rehearse_out_validates_repo_relative_paths_and_containment() {
    use crate::tools::{validate_rehearse_out_in_repo, ToolArgsError};

    for tool in ["ord_rehearse_pairs", "ord_rehearse_plan"] {
        assert!(build_tool_invocation(tool, Some(&json!({ "out": null }))).is_ok());
        assert!(build_tool_invocation(tool, Some(&json!({ "out": "rehearsal/out.json" }))).is_ok());
        for bad in [
            "/tmp/escape.json",
            "../escape.json",
            "a/../../b.json",
            "",
            ".",
            "a\0b",
        ] {
            assert!(
                matches!(
                    build_tool_invocation(tool, Some(&json!({ "out": bad }))),
                    Err(ToolArgsError::InvalidParams(_))
                ),
                "expected {tool} to reject out={bad:?}"
            );
        }
    }

    let base = std::env::temp_dir().join(format!("ord-mcp-out-unit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let outside = base.join("outside");
    std::fs::create_dir_all(repo.join(".ord")).unwrap();
    std::fs::create_dir_all(repo.join("sub")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    assert!(validate_rehearse_out_in_repo(&repo, "pairs.json", "rehearse pairs").is_ok());
    assert!(validate_rehearse_out_in_repo(&repo, "nested/plan.json", "rehearse plan").is_ok());
    assert!(validate_rehearse_out_in_repo(&repo, ".ord/evil.json", "rehearse plan").is_err());
    assert!(validate_rehearse_out_in_repo(&repo, "sub", "rehearse plan").is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&outside, repo.join("escape_dir")).unwrap();
        symlink(outside.join("missing.json"), repo.join("dangling_out.json")).unwrap();
        symlink(repo.join(".ord"), repo.join("ord_link")).unwrap();
        symlink(repo.join("sub"), repo.join("ok_link")).unwrap();

        assert!(
            validate_rehearse_out_in_repo(&repo, "escape_dir/canary.json", "rehearse pairs")
                .is_err()
        );
        assert!(validate_rehearse_out_in_repo(
            &repo,
            "escape_dir/new/canary.json",
            "rehearse plan"
        )
        .is_err());
        assert!(
            validate_rehearse_out_in_repo(&repo, "dangling_out.json", "rehearse plan").is_err()
        );
        assert!(
            validate_rehearse_out_in_repo(&repo, "ord_link/evil.json", "rehearse plan").is_err()
        );
        assert!(
            validate_rehearse_out_in_repo(&repo, "ok_link/inside.json", "rehearse plan").is_ok()
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}
