use super::tea::{parse_tea_pr_list_json, TeaAdapter};
use super::{
    CreateChangeRequest, ForgeAdapter, ForgeKind, ForgeTarget, MergeMethod, MergeRequestOptions,
    PlannedForgeOp,
};

#[test]
fn plans_tea_commands_and_enforces_capabilities() {
    let target = ForgeTarget {
        kind: ForgeKind::Forgejo,
        host: Some("forgejo.corp.example".to_owned()),
        repo: "acme/app".to_owned(),
    };
    let adapter = TeaAdapter {
        kind: ForgeKind::Forgejo,
    };
    let create = CreateChangeRequest {
        title: "Add feature".to_owned(),
        body: "Details".to_owned(),
        base_ref: "main".to_owned(),
        head_ref: "feat/x".to_owned(),
        assignees: vec!["alice".to_owned()],
        labels: vec!["bug".to_owned()],
        milestone: Some("v1".to_owned()),
        ..CreateChangeRequest::default()
    };
    assert_eq!(
        adapter.plan_command(&target, PlannedForgeOp::Create(&create)),
        vec![
            "tea",
            "pulls",
            "create",
            "--base",
            "main",
            "--head",
            "feat/x",
            "--title",
            "Add feature",
            "--description",
            "Details",
            "--repo",
            "acme/app",
            "--login",
            "forgejo.corp.example",
            "--assignees",
            "alice",
            "--labels",
            "bug",
            "--milestone",
            "v1"
        ]
    );

    let merge = MergeRequestOptions {
        number: 7,
        method: MergeMethod::Squash,
        delete_branch: false,
        auto: false,
        queue: false,
    };
    assert_eq!(
        adapter.plan_command(&target, PlannedForgeOp::Merge(&merge)),
        vec![
            "tea",
            "pulls",
            "merge",
            "7",
            "--style",
            "squash",
            "--repo",
            "acme/app",
            "--login",
            "forgejo.corp.example"
        ]
    );

    let err = adapter.checks(&target, 7, false).unwrap_err();
    assert!(err.to_string().contains("not supported"), "{err}");
    let err = adapter.diff(&target, 7).unwrap_err();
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
    let err = adapter.merge(&target, &queue_merge, &approval).unwrap_err();
    assert!(err.to_string().contains("merge queue"), "{err}");
}

#[test]
fn parses_tea_pr_list_and_view_json() {
    let json = r#"[{"index":12,"title":"Fix parser","state":"open","user":{"login":"alice"},"base":{"ref":"main"},"head":{"ref":"fix/p","sha":"AABB"},"html_url":"https://codeberg.org/acme/app/pulls/12","body":"Body"}]"#;
    let items = parse_tea_pr_list_json(json).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].number, 12);
    assert_eq!(items[0].head_ref, "fix/p");
    assert_eq!(items[0].head_oid, "aabb");
}
