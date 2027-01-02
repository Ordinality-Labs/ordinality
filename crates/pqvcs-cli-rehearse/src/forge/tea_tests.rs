use super::tea::{build_reviews_args, parse_tea_pr_list_json, parse_tea_reviews_json, TeaAdapter};
use super::{
    CreateChangeRequest, EditChangeRequest, ForgeAdapter, ForgeCapabilities, ForgeKind,
    ForgeTarget, MergeMethod, MergeRequestOptions, PlannedForgeOp, ReadyChangeRequest,
    ResolveThreadRequest, ReviewAction, ReviewRequest, ThreadReplyRequest,
};

#[test]
fn plans_tea_commands_and_enforces_capabilities() {
    let mut env = crate::env::EnvGuard::new();
    for var in [
        "ORD_FORGEJO_TOKEN",
        "FORGEJO_TOKEN",
        "ORD_GITEA_TOKEN",
        "GITEA_TOKEN",
    ] {
        env.remove(var);
    }
    env.set("ORD_DISABLE_GIT_CREDENTIAL_HELPER", "1");

    let target = ForgeTarget {
        kind: ForgeKind::Forgejo,
        host: Some("forgejo.corp.example".to_owned()),
        repo: "acme/app".to_owned(),
    };
    let adapter = TeaAdapter {
        kind: ForgeKind::Forgejo,
    };

    // Without native HTTP credentials, TeaAdapter advertises `tea` CLI fallback capabilities.
    assert_eq!(
        adapter.capabilities(&target),
        ForgeCapabilities {
            checks: false,
            reviews: true,
            inline_comments: false,
            thread_actions: false,
            merge_queue: false,
            draft_toggle: false,
            diff: false,
            edit: false,
        }
    );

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
        adapter
            .plan_command(&target, PlannedForgeOp::Create(&create))
            .unwrap(),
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
        adapter
            .plan_command(&target, PlannedForgeOp::Merge(&merge))
            .unwrap(),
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

    assert_eq!(
        build_reviews_args(&target, 7),
        vec![
            "pulls",
            "7",
            "--comments",
            "--output",
            "json",
            "--repo",
            "acme/app",
            "--login",
            "forgejo.corp.example"
        ]
    );

    // Without native credentials, unsupported CLI fallback operations fail fast.
    let edit_req = EditChangeRequest {
        number: 7,
        title: Some("New".to_owned()),
        ..EditChangeRequest::default()
    };
    let edit_err = adapter
        .plan_command(&target, PlannedForgeOp::Edit(&edit_req))
        .unwrap_err();
    assert!(
        edit_err
            .to_string()
            .contains("pr edit is not supported by the forgejo adapter"),
        "{edit_err}"
    );

    let ready_req = ReadyChangeRequest {
        number: 7,
        undo: false,
    };
    let ready_err = adapter
        .plan_command(&target, PlannedForgeOp::Ready(&ready_req))
        .unwrap_err();
    assert!(
        ready_err
            .to_string()
            .contains("pr ready is not supported by the forgejo adapter"),
        "{ready_err}"
    );

    let reply_req = ThreadReplyRequest {
        number: 7,
        thread_id: "1".to_owned(),
        body: "hi".to_owned(),
    };
    let reply_err = adapter
        .plan_command(&target, PlannedForgeOp::ReplyThread(&reply_req))
        .unwrap_err();
    assert!(
        reply_err
            .to_string()
            .contains("pr reply is not supported by the forgejo adapter"),
        "{reply_err}"
    );

    let resolve_req = ResolveThreadRequest {
        number: 7,
        thread_id: "1".to_owned(),
        resolved: true,
    };
    let resolve_err = adapter
        .plan_command(&target, PlannedForgeOp::ResolveThread(&resolve_req))
        .unwrap_err();
    assert!(
        resolve_err
            .to_string()
            .contains("pr resolve-thread is not supported by the forgejo adapter"),
        "{resolve_err}"
    );

    let inline_review = ReviewRequest {
        number: 7,
        action: ReviewAction::Comment,
        body: Some("Nit".to_owned()),
        path: Some("src/lib.rs".to_owned()),
        line: Some(10),
        comments: Vec::new(),
        reply_to: None,
        resolve: None,
        unresolve: None,
    };
    let inline_err = adapter
        .plan_command(&target, PlannedForgeOp::Review(&inline_review))
        .unwrap_err();
    assert!(
        inline_err.to_string().contains("inline review comments"),
        "{inline_err}"
    );

    let err = adapter.checks(&target, 7, false).unwrap_err();
    assert!(err.to_string().contains("not supported"), "{err}");
    let err = adapter.diff(&target, 7).unwrap_err();
    assert!(err.to_string().contains("not supported"), "{err}");

    // With native HTTP credentials, full REST v1 capabilities are unlocked (except merge queue)
    // when native HTTPS (`forge-https`) or a loopback `http://` API base override is active.
    env.set("FORGEJO_TOKEN", "forgejo-test-token");
    #[cfg(not(feature = "forge-https"))]
    {
        env.remove("ORD_FORGE_API_BASE");
        assert_eq!(
            adapter.capabilities(&target),
            ForgeCapabilities {
                checks: false,
                reviews: true,
                inline_comments: false,
                thread_actions: false,
                merge_queue: false,
                draft_toggle: false,
                diff: false,
                edit: false,
            }
        );
        env.set("ORD_FORGE_API_BASE", "http://127.0.0.1:18080");
    }
    assert_eq!(
        adapter.capabilities(&target),
        ForgeCapabilities {
            checks: true,
            reviews: true,
            inline_comments: true,
            thread_actions: true,
            merge_queue: false,
            draft_toggle: true,
            diff: true,
            edit: true,
        }
    );

    let edit_plan = adapter
        .plan_command(&target, PlannedForgeOp::Edit(&edit_req))
        .unwrap();
    assert_eq!(edit_plan[0], "HTTP");
    assert_eq!(edit_plan[1], "PATCH");
    assert!(edit_plan[2].contains("/pulls/7"), "{edit_plan:?}");

    let ready_plan = adapter
        .plan_command(&target, PlannedForgeOp::Ready(&ready_req))
        .unwrap();
    assert_eq!(ready_plan[0], "HTTP");
    assert_eq!(ready_plan[1], "PATCH");

    let reply_plan = adapter
        .plan_command(&target, PlannedForgeOp::ReplyThread(&reply_req))
        .unwrap();
    assert_eq!(reply_plan[0], "HTTP");
    assert_eq!(reply_plan[1], "POST");

    let resolve_plan = adapter
        .plan_command(&target, PlannedForgeOp::ResolveThread(&resolve_req))
        .unwrap();
    assert_eq!(resolve_plan[0], "HTTP");

    let inline_plan = adapter
        .plan_command(&target, PlannedForgeOp::Review(&inline_review))
        .unwrap();
    assert_eq!(inline_plan[0], "HTTP");
    assert_eq!(inline_plan[1], "POST");

    let queue_merge = MergeRequestOptions {
        queue: true,
        ..merge
    };
    let queue_plan_err = adapter
        .plan_command(&target, PlannedForgeOp::Merge(&queue_merge))
        .unwrap_err();
    assert!(
        queue_plan_err.to_string().contains("merge queue"),
        "{queue_plan_err}"
    );
    let approval =
        pqvcs_cli_runtime::RunContext::without_directory(crate::term::Presentation::plain())
            .without_agent_credentials()
            .authorize_remote_action(None, "ord pr merge", "test")
            .unwrap();
    env.remove("FORGEJO_TOKEN");
    let err = adapter.merge(&target, &queue_merge, &approval).unwrap_err();
    assert!(err.to_string().contains("merge queue"), "{err}");
}

#[test]
fn parses_tea_pr_list_and_reviews_json() {
    let json = r#"[{"index":12,"title":"Fix parser","state":"open","user":{"login":"alice"},"base":{"ref":"main"},"head":{"ref":"fix/p","sha":"AABB"},"html_url":"https://codeberg.org/acme/app/pulls/12","body":"Body"}]"#;
    let items = parse_tea_pr_list_json(json).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].number, 12);
    assert_eq!(items[0].head_ref, "fix/p");
    assert_eq!(items[0].head_oid, "aabb");

    let reviews_json = r#"{
        "index": 12,
        "reviews": [
            {"user": {"login": "bob"}, "state": "APPROVED", "body": "LGTM", "submitted_at": "2026-01-02T00:00:00Z"}
        ],
        "comments": [
            {"poster": {"username": "carol"}, "body": "Nice work", "created_at": "2026-01-02T01:00:00Z"}
        ]
    }"#;
    let feedback = parse_tea_reviews_json(reviews_json).unwrap();
    assert_eq!(feedback.review_decision.as_deref(), Some("APPROVED"));
    assert_eq!(feedback.reviews.len(), 1);
    assert_eq!(feedback.reviews[0].author, "bob");
    assert_eq!(feedback.comments.len(), 1);
    assert_eq!(feedback.comments[0].author, "carol");
    assert_eq!(feedback.comments[0].body, "Nice work");
}

#[test]
fn review_args_terminate_options_before_positional_arguments() {
    let target = ForgeTarget {
        kind: ForgeKind::Gitea,
        host: Some("gitea.corp.example".to_owned()),
        repo: "owner/repo".to_owned(),
    };
    let adapter = TeaAdapter {
        kind: ForgeKind::Gitea,
    };
    let make_request = |action, body: Option<&str>| ReviewRequest {
        number: 42,
        action,
        body: body.map(str::to_owned),
        path: None,
        line: None,
        comments: Vec::new(),
        reply_to: None,
        resolve: None,
        unresolve: None,
    };

    let approve = make_request(ReviewAction::Approve, Some("--repo=injected/target"));
    assert_eq!(
        adapter
            .plan_command(&target, PlannedForgeOp::Review(&approve))
            .unwrap(),
        vec![
            "tea",
            "pulls",
            "approve",
            "--repo",
            "owner/repo",
            "--login",
            "gitea.corp.example",
            "--",
            "42",
            "--repo=injected/target",
        ]
    );

    let reject = make_request(ReviewAction::RequestChanges, Some("--repo=injected/target"));
    assert_eq!(
        adapter
            .plan_command(&target, PlannedForgeOp::Review(&reject))
            .unwrap(),
        vec![
            "tea",
            "pulls",
            "reject",
            "--repo",
            "owner/repo",
            "--login",
            "gitea.corp.example",
            "--",
            "42",
            "--repo=injected/target",
        ]
    );

    let comment = make_request(ReviewAction::Comment, Some("--repo=injected/target"));
    assert_eq!(
        adapter
            .plan_command(&target, PlannedForgeOp::Review(&comment))
            .unwrap(),
        vec![
            "tea",
            "comment",
            "--repo",
            "owner/repo",
            "--login",
            "gitea.corp.example",
            "--",
            "42",
            "--repo=injected/target",
        ]
    );

    // Empty and None bodies remain omitted after the PR number.
    let target_no_host = ForgeTarget {
        kind: ForgeKind::Gitea,
        host: None,
        repo: "owner/repo".to_owned(),
    };
    let no_body = make_request(ReviewAction::Approve, None);
    assert_eq!(
        adapter
            .plan_command(&target_no_host, PlannedForgeOp::Review(&no_body))
            .unwrap(),
        vec![
            "tea",
            "pulls",
            "approve",
            "--repo",
            "owner/repo",
            "--",
            "42"
        ]
    );
    let empty_body = make_request(ReviewAction::Approve, Some(""));
    assert_eq!(
        adapter
            .plan_command(&target_no_host, PlannedForgeOp::Review(&empty_body))
            .unwrap(),
        vec![
            "tea",
            "pulls",
            "approve",
            "--repo",
            "owner/repo",
            "--",
            "42"
        ]
    );
}
