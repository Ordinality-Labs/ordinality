//! Unit tests for GitHub list filters, create/edit metadata, thread actions, and merge queue.

use super::parse::{parse_pr_checks, parse_pr_list, parse_pr_status_json};
use super::{build_list_args, GitHubAdapter};
use crate::forge::{
    CreateChangeRequest, EditChangeRequest, ForgeAdapter, ForgeTarget, ListChangeRequestFilters,
    MergeMethod, MergeRequestOptions, PlannedForgeOp, ReviewAction, ReviewRequest,
};

#[test]
fn builds_github_list_args_with_all_filters() {
    let target = ForgeTarget {
        kind: crate::forge::ForgeKind::GitHub,
        host: None,
        repo: "acme/widgets".to_owned(),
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
    let args = build_list_args(&target, "open", 25, &filters);
    assert!(args.windows(2).any(|w| w == ["--author", "@alice"]));
    assert!(args.windows(2).any(|w| w == ["--assignee", "bob"]));
    assert!(args.windows(2).any(|w| w == ["--label", "bug"]));
    assert!(args.windows(2).any(|w| w == ["--label", "p1"]));
    assert!(args.windows(2).any(|w| w == ["--base", "main"]));
    assert!(args.windows(2).any(|w| w == ["--head", "feat/x"]));
    assert!(args.iter().any(|a| a == "--draft"));
    assert!(args.windows(2).any(|w| w == ["--search", "fix parser"]));
}

#[test]
fn plans_github_metadata_thread_actions_and_merge_queue() {
    let target = ForgeTarget {
        kind: crate::forge::ForgeKind::GitHub,
        host: Some("ghe.corp.example".to_owned()),
        repo: "acme/widgets".to_owned(),
    };
    let create = CreateChangeRequest {
        title: "Feat".to_owned(),
        body: "Body".to_owned(),
        base_ref: "main".to_owned(),
        head_ref: "feat/x".to_owned(),
        draft: false,
        reviewers: vec!["@alice".to_owned()],
        assignees: vec!["bob".to_owned()],
        labels: vec!["enhancement".to_owned()],
        milestone: Some("v2.0".to_owned()),
        web: true,
        fill: false,
    };
    let create_cmd = GitHubAdapter
        .plan_command(&target, PlannedForgeOp::Create(&create))
        .unwrap();
    assert!(create_cmd.windows(2).any(|w| w == ["--reviewer", "@alice"]));
    assert!(create_cmd.windows(2).any(|w| w == ["--assignee", "bob"]));
    assert!(create_cmd
        .windows(2)
        .any(|w| w == ["--label", "enhancement"]));
    assert!(create_cmd.windows(2).any(|w| w == ["--milestone", "v2.0"]));
    assert!(create_cmd.iter().any(|a| a == "--web"));

    let edit = EditChangeRequest {
        number: 7,
        title: Some("New title".to_owned()),
        body: None,
        base_ref: None,
        add_reviewers: vec!["@carol".to_owned()],
        add_assignees: vec!["dave".to_owned()],
        add_labels: vec!["urgent".to_owned()],
        milestone: Some("v2.1".to_owned()),
        ..EditChangeRequest::default()
    };
    let edit_cmd = GitHubAdapter
        .plan_command(&target, PlannedForgeOp::Edit(&edit))
        .unwrap();
    assert!(edit_cmd
        .windows(2)
        .any(|w| w == ["--add-reviewer", "@carol"]));
    assert!(edit_cmd.windows(2).any(|w| w == ["--add-assignee", "dave"]));
    assert!(edit_cmd.windows(2).any(|w| w == ["--add-label", "urgent"]));
    assert!(edit_cmd.windows(2).any(|w| w == ["--milestone", "v2.1"]));

    let reply = ReviewRequest {
        number: 7,
        action: ReviewAction::Comment,
        body: Some("Done!".to_owned()),
        path: None,
        line: None,
        comments: Vec::new(),
        reply_to: Some("PRRT_kwDO123".to_owned()),
        resolve: None,
        unresolve: None,
    };
    let reply_cmd = GitHubAdapter
        .plan_command(&target, PlannedForgeOp::Review(&reply))
        .unwrap();
    assert!(reply_cmd.iter().any(|a| a == "graphql"));
    assert!(reply_cmd
        .iter()
        .any(|a| a.contains("addPullRequestReviewThreadReply")));
    assert!(reply_cmd.iter().any(|a| a == "threadId=PRRT_kwDO123"));

    let resolve = ReviewRequest {
        number: 7,
        action: ReviewAction::Comment,
        body: None,
        path: None,
        line: None,
        comments: Vec::new(),
        reply_to: None,
        resolve: Some("PRRT_kwDO123".to_owned()),
        unresolve: None,
    };
    let resolve_cmd = GitHubAdapter
        .plan_command(&target, PlannedForgeOp::Review(&resolve))
        .unwrap();
    assert!(resolve_cmd
        .iter()
        .any(|a| a.contains("resolveReviewThread")));

    let queue = MergeRequestOptions {
        number: 7,
        method: MergeMethod::Squash,
        delete_branch: false,
        auto: false,
        queue: true,
    };
    let queue_cmd = GitHubAdapter
        .plan_command(&target, PlannedForgeOp::Merge(&queue))
        .unwrap();
    assert!(queue_cmd.iter().any(|a| a.contains("enqueuePullRequest")));
    assert!(queue_cmd.iter().any(|a| a == "pullRequestId=<PR#7>"));
}

#[test]
fn plans_github_commands_for_dry_run() {
    let target = ForgeTarget {
        kind: crate::forge::ForgeKind::GitHub,
        host: None,
        repo: "acme/widgets".to_owned(),
    };
    let create = CreateChangeRequest {
        title: "Stack 1".to_owned(),
        body: "Details".to_owned(),
        base_ref: "main".to_owned(),
        head_ref: "feat/one".to_owned(),
        draft: true,
        ..CreateChangeRequest::default()
    };
    let cmd = GitHubAdapter
        .plan_command(&target, PlannedForgeOp::Create(&create))
        .unwrap();
    assert_eq!(
        cmd,
        vec![
            "gh",
            "pr",
            "create",
            "--repo",
            "acme/widgets",
            "--base",
            "main",
            "--head",
            "feat/one",
            "--title",
            "Stack 1",
            "--body",
            "Details",
            "--draft"
        ]
    );

    let merge = MergeRequestOptions {
        number: 42,
        method: MergeMethod::Squash,
        delete_branch: true,
        auto: true,
        queue: false,
    };
    let merge_cmd = GitHubAdapter
        .plan_command(&target, PlannedForgeOp::Merge(&merge))
        .unwrap();
    assert_eq!(
        merge_cmd,
        vec![
            "gh",
            "pr",
            "merge",
            "42",
            "--repo",
            "acme/widgets",
            "--squash",
            "--delete-branch",
            "--auto"
        ]
    );
}

#[test]
fn parses_legacy_three_column_and_full_tsv_list() {
    let legacy = parse_pr_list("7\tABCDEF\tfeat/one\n").unwrap();
    assert_eq!(legacy.len(), 1);
    assert_eq!(legacy[0].number, 7);
    assert_eq!(legacy[0].head_oid, "abcdef");
    assert_eq!(legacy[0].head_ref, "feat/one");

    let full = parse_pr_list(
        "42\tAdd PRs\tOPEN\talice\tmain\tfeat/pr\t1234AB\thttps://github.com/a/b/pull/42\n",
    )
    .unwrap();
    assert_eq!(full[0].number, 42);
    assert_eq!(full[0].title, "Add PRs");
    assert_eq!(full[0].base_ref, "main");
    assert_eq!(full[0].head_ref, "feat/pr");
    assert_eq!(full[0].body, None);

    let with_body = parse_pr_list(
        "42\tAdd PRs\tOPEN\talice\tmain\tfeat/pr\t1234AB\thttps://github.com/a/b/pull/42\tBody\\nline 2\n",
    )
    .unwrap();
    assert_eq!(with_body[0].body.as_deref(), Some("Body\nline 2"));
}

#[test]
fn parses_github_checks_and_status_and_plans_inline_review() {
    let checks = parse_pr_checks(
        r#"[{"name":"ci/build","state":"SUCCESS","bucket":"pass","link":"https://github.com/a/b/actions/1"}]"#,
    )
    .unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].name, "ci/build");
    assert_eq!(checks[0].bucket, "pass");

    let status = parse_pr_status_json(
        r#"{"currentBranch":{"number":5,"title":"Feat","state":"OPEN","baseRefName":"main","headRefName":"feat/x","headRefOid":"abcd","url":"https://github.com/a/b/pull/5"},"createdBy":[],"needsReview":[]}"#,
    )
    .unwrap();
    assert_eq!(status.current_branch.as_ref().map(|c| c.number), Some(5));

    let target = ForgeTarget {
        kind: crate::forge::ForgeKind::GitHub,
        host: Some("ghe.corp.example".to_owned()),
        repo: "acme/widgets".to_owned(),
    };
    let inline = ReviewRequest {
        number: 12,
        action: ReviewAction::Comment,
        body: Some("Nit: rename".to_owned()),
        path: Some("src/lib.rs".to_owned()),
        line: Some(42),
        comments: Vec::new(),
        reply_to: None,
        resolve: None,
        unresolve: None,
    };
    let cmd = GitHubAdapter
        .plan_command(&target, PlannedForgeOp::Review(&inline))
        .unwrap();
    assert_eq!(
        cmd,
        vec![
            "gh",
            "api",
            "--hostname",
            "ghe.corp.example",
            "repos/acme/widgets/pulls/12/reviews",
            "--method",
            "POST",
            "-f",
            "event=COMMENT",
            "-f",
            "comments[][path]=src/lib.rs",
            "-F",
            "comments[][line]=42",
            "-f",
            "comments[][side]=RIGHT",
            "-f",
            "comments[][body]=Nit: rename"
        ]
    );
}
