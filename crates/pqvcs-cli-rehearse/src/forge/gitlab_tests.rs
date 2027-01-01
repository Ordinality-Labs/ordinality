//! Unit tests for GitLab list filters, create/edit metadata, thread actions, merge trains, and required checks.

use super::gitlab::{build_list_args, GitLabAdapter};
use super::gitlab_parse::{parse_mr_checks_json, parse_mr_list_json, parse_mr_view_json};
use super::{
    CreateChangeRequest, ForgeAdapter, ForgeTarget, ListChangeRequestFilters, MergeMethod,
    MergeRequestOptions, PlannedForgeOp, ReviewAction, ReviewRequest,
};

#[test]
fn builds_gitlab_list_args_with_all_filters() {
    let target = ForgeTarget {
        kind: crate::forge::ForgeKind::GitLab,
        host: None,
        repo: "acme/app".to_owned(),
    };
    let filters = ListChangeRequestFilters {
        author: Some("@alice".to_owned()),
        assignee: Some("bob".to_owned()),
        labels: vec!["bug".to_owned(), "p1".to_owned()],
        base: Some("main".to_owned()),
        head: Some("feat/x".to_owned()),
        draft: true,
        search: Some("fix parser".to_owned()),
    };
    let args = build_list_args(&target, "open", 20, &filters);
    assert!(args.windows(2).any(|w| w == ["--author", "@alice"]));
    assert!(args.windows(2).any(|w| w == ["--assignee", "bob"]));
    assert!(args.windows(2).any(|w| w == ["--label", "bug"]));
    assert!(args.windows(2).any(|w| w == ["--label", "p1"]));
    assert!(args.windows(2).any(|w| w == ["--target-branch", "main"]));
    assert!(args.windows(2).any(|w| w == ["--source-branch", "feat/x"]));
    assert!(args.iter().any(|a| a == "--draft"));
    assert!(args.windows(2).any(|w| w == ["--search", "fix parser"]));
}

#[test]
fn plans_gitlab_metadata_thread_actions_and_merge_train() {
    let target = ForgeTarget {
        kind: crate::forge::ForgeKind::GitLab,
        host: Some("gitlab.corp.example".to_owned()),
        repo: "team/app".to_owned(),
    };
    let create = CreateChangeRequest {
        title: "MR 1".to_owned(),
        body: "Desc".to_owned(),
        base_ref: "main".to_owned(),
        head_ref: "feat/a".to_owned(),
        draft: false,
        reviewers: vec!["@alice".to_owned()],
        assignees: vec!["bob".to_owned()],
        labels: vec!["backend".to_owned()],
        milestone: Some("m1".to_owned()),
        web: true,
        fill: false,
    };
    let create_cmd = GitLabAdapter
        .plan_command(&target, PlannedForgeOp::Create(&create))
        .unwrap();
    assert!(create_cmd.windows(2).any(|w| w == ["--reviewer", "@alice"]));
    assert!(create_cmd.windows(2).any(|w| w == ["--assignee", "bob"]));
    assert!(create_cmd.windows(2).any(|w| w == ["--label", "backend"]));
    assert!(create_cmd.windows(2).any(|w| w == ["--milestone", "m1"]));
    assert!(create_cmd.iter().any(|a| a == "--web"));

    let reply = ReviewRequest {
        number: 9,
        action: ReviewAction::Comment,
        body: Some("Addressed".to_owned()),
        path: None,
        line: None,
        comments: Vec::new(),
        reply_to: Some("disc123".to_owned()),
        resolve: None,
        unresolve: None,
    };
    let reply_cmd = GitLabAdapter
        .plan_command(&target, PlannedForgeOp::Review(&reply))
        .unwrap();
    assert!(reply_cmd
        .iter()
        .any(|a| a == "projects/team%2Fapp/merge_requests/9/discussions/disc123/notes"));

    let resolve = ReviewRequest {
        number: 9,
        action: ReviewAction::Comment,
        body: None,
        path: None,
        line: None,
        comments: Vec::new(),
        reply_to: None,
        resolve: Some("disc123".to_owned()),
        unresolve: None,
    };
    let resolve_cmd = GitLabAdapter
        .plan_command(&target, PlannedForgeOp::Review(&resolve))
        .unwrap();
    assert!(resolve_cmd
        .iter()
        .any(|a| a == "projects/team%2Fapp/merge_requests/9/discussions/disc123"));
    assert!(resolve_cmd.iter().any(|a| a == "resolved=true"));

    let queue = MergeRequestOptions {
        number: 9,
        method: MergeMethod::Squash,
        delete_branch: true,
        auto: false,
        queue: true,
    };
    let queue_cmd = GitLabAdapter
        .plan_command(&target, PlannedForgeOp::Merge(&queue))
        .unwrap();
    assert!(queue_cmd.iter().any(|a| a == "--auto-merge"));

    let checks = parse_mr_checks_json(
        r#"{"iid":9,"head_pipeline":{"id":501,"status":"failed","jobs":[{"name":"unit","status":"success","allow_failure":false},{"name":"optional-lint","status":"failed","allow_failure":true}]}}"#,
    )
    .unwrap();
    assert_eq!(checks.len(), 2);
    assert_eq!(checks[0].required, Some(true));
    assert_eq!(checks[1].required, Some(false));
}

#[test]
fn parses_gitlab_mr_list_and_view_json() {
    let list_json = r#"[{"iid":17,"title":"Add GitLab adapter","state":"opened","author":{"username":"bob"},"target_branch":"main","source_branch":"feat/gitlab","sha":"ABCDEF1234","web_url":"https://gitlab.com/acme/sub/repo/-/merge_requests/17"}]"#;
    let list = parse_mr_list_json(list_json).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].number, 17);
    assert_eq!(list[0].state, "OPEN");
    assert_eq!(list[0].author, "bob");
    assert_eq!(list[0].base_ref, "main");
    assert_eq!(list[0].head_ref, "feat/gitlab");
    assert_eq!(list[0].head_oid, "abcdef1234");

    let view_json = r#"{"iid":17,"title":"Add GitLab adapter","state":"opened","author":{"username":"bob"},"target_branch":"main","source_branch":"feat/gitlab","sha":"ABCDEF1234","web_url":"https://gitlab.com/acme/sub/repo/-/merge_requests/17","description":"Body text","draft":true}"#;
    let view = parse_mr_view_json(view_json).unwrap();
    assert_eq!(view.number, 17);
    assert_eq!(view.body, "Body text");
    assert!(view.is_draft);
}

#[test]
fn plans_gitlab_commands_for_dry_run() {
    let target = ForgeTarget {
        kind: crate::forge::ForgeKind::GitLab,
        host: Some("gitlab.corp.example".to_owned()),
        repo: "team/app".to_owned(),
    };
    let req = CreateChangeRequest {
        title: "MR 1".to_owned(),
        body: "Desc".to_owned(),
        base_ref: "main".to_owned(),
        head_ref: "feat/a".to_owned(),
        draft: false,
        ..CreateChangeRequest::default()
    };
    assert_eq!(
        GitLabAdapter
            .plan_command(&target, PlannedForgeOp::Create(&req))
            .unwrap(),
        vec![
            "glab",
            "mr",
            "create",
            "--repo",
            "gitlab.corp.example/team/app",
            "--source-branch",
            "feat/a",
            "--target-branch",
            "main",
            "--title",
            "MR 1",
            "--description",
            "Desc",
            "--yes"
        ]
    );

    let inline = ReviewRequest {
        number: 9,
        action: ReviewAction::Comment,
        body: Some("Check bounds".to_owned()),
        path: Some("src/main.rs".to_owned()),
        line: Some(15),
        comments: Vec::new(),
        reply_to: None,
        resolve: None,
        unresolve: None,
    };
    assert_eq!(
        GitLabAdapter
            .plan_command(&target, PlannedForgeOp::Review(&inline))
            .unwrap(),
        vec![
            "glab",
            "api",
            "--hostname",
            "gitlab.corp.example",
            "projects/team%2Fapp/merge_requests/9/discussions",
            "--method",
            "POST",
            "-f",
            "body=Check bounds",
            "-f",
            "position[position_type]=text",
            "-f",
            "position[new_path]=src/main.rs",
            "-F",
            "position[new_line]=15"
        ]
    );

    let checks = parse_mr_checks_json(
        r#"{"iid":9,"head_pipeline":{"id":501,"status":"success","web_url":"https://gitlab.corp.example/team/app/-/pipelines/501"}}"#,
    )
    .unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].name, "pipeline #501");
    assert_eq!(checks[0].bucket, "pass");
}
