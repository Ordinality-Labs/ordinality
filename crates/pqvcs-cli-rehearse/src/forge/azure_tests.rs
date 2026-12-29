use super::azure::{parse_az_pr_list_json, AzureDevOpsAdapter};
use super::{
    CreateChangeRequest, ForgeAdapter, ForgeKind, ForgeTarget, MergeMethod, MergeRequestOptions,
    PlannedForgeOp,
};

#[test]
fn plans_az_commands_and_enforces_capabilities() {
    let target = ForgeTarget {
        kind: ForgeKind::AzureDevOps,
        host: None,
        repo: "contoso/platform/core".to_owned(),
    };
    let create = CreateChangeRequest {
        title: "Add AzDO".to_owned(),
        body: "Details".to_owned(),
        base_ref: "main".to_owned(),
        head_ref: "feat/az".to_owned(),
        draft: true,
        reviewers: vec!["alice@contoso.com".to_owned()],
        web: true,
        ..CreateChangeRequest::default()
    };
    assert_eq!(
        AzureDevOpsAdapter.plan_command(&target, PlannedForgeOp::Create(&create)),
        vec![
            "az",
            "repos",
            "pr",
            "create",
            "--org",
            "https://dev.azure.com/contoso",
            "--project",
            "platform",
            "--repository",
            "core",
            "--source-branch",
            "feat/az",
            "--target-branch",
            "main",
            "--title",
            "Add AzDO",
            "--description",
            "Details",
            "--output",
            "json",
            "--draft",
            "true",
            "--reviewers",
            "alice@contoso.com",
            "--open"
        ]
    );

    let merge = MergeRequestOptions {
        number: 99,
        method: MergeMethod::Squash,
        delete_branch: true,
        auto: true,
        queue: false,
    };
    assert_eq!(
        AzureDevOpsAdapter.plan_command(&target, PlannedForgeOp::Merge(&merge)),
        vec![
            "az",
            "repos",
            "pr",
            "update",
            "--id",
            "99",
            "--org",
            "https://dev.azure.com/contoso",
            "--output",
            "json",
            "--auto-complete",
            "true",
            "--squash",
            "true",
            "--delete-source-branch",
            "true"
        ]
    );

    let err = AzureDevOpsAdapter.checks(&target, 99, false).unwrap_err();
    assert!(err.to_string().contains("not supported"), "{err}");
    let err = AzureDevOpsAdapter.reviews(&target, 99).unwrap_err();
    assert!(err.to_string().contains("not supported"), "{err}");
    let queue_merge = MergeRequestOptions {
        queue: true,
        ..merge
    };
    let approval =
        pqvcs_cli_runtime::RunContext::without_directory(crate::term::Presentation::plain())
            .without_agent_credentials()
            .authorize_remote_action(None, "ord pr merge", "test")
            .unwrap();
    let err = AzureDevOpsAdapter
        .merge(&target, &queue_merge, &approval)
        .unwrap_err();
    assert!(err.to_string().contains("merge queue"), "{err}");
}

#[test]
fn parses_az_pr_list_and_view_json() {
    let json = r#"[{"pullRequestId":42,"title":"Ship it","status":"active","createdBy":{"uniqueName":"alice@contoso.com"},"targetRefName":"refs/heads/main","sourceRefName":"refs/heads/feat/x","lastMergeSourceCommit":{"commitId":"DEADBE"},"url":"https://dev.azure.com/contoso/platform/_git/core/pullrequest/42","description":"Body","isDraft":true}]"#;
    let items = parse_az_pr_list_json(json).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].number, 42);
    assert_eq!(items[0].state, "OPEN");
    assert_eq!(items[0].base_ref, "main");
    assert_eq!(items[0].head_ref, "feat/x");
    assert_eq!(items[0].head_oid, "deadbe");
}
