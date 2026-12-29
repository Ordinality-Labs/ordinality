//! Unit tests for normalized GitHub and GitLab review feedback parsing.

use crate::forge::github::parse::{parse_pr_review_threads_json, parse_pr_reviews_view_json};
use crate::forge::gitlab_reviews::{
    build_approvals_api_args, build_discussions_api_args, parse_gitlab_reviews,
};
use crate::forge::{ForgeKind, ForgeTarget, ReviewFeedback};

#[test]
fn parses_github_reviews_decision_comments_and_graphql_threads() {
    let view_json = r#"{
        "reviewDecision": "CHANGES_REQUESTED",
        "reviews": [
            {"author": {"login": "alice"}, "state": "CHANGES_REQUESTED", "body": "Please add a test.", "submittedAt": "2026-12-20T10:00:00Z"},
            {"author": {"login": "bob"}, "state": "COMMENTED", "body": "Looks promising", "submittedAt": "2026-12-20T10:05:00Z"}
        ],
        "comments": [
            {"author": {"login": "carol"}, "body": "Checking CI now.", "createdAt": "2026-12-20T09:50:00Z"}
        ]
    }"#;
    let (decision, reviews, comments) = parse_pr_reviews_view_json(view_json).unwrap();
    assert_eq!(decision.as_deref(), Some("CHANGES_REQUESTED"));
    assert_eq!(reviews.len(), 2);
    assert_eq!(reviews[0].author, "alice");
    assert_eq!(reviews[0].state, "CHANGES_REQUESTED");
    assert_eq!(comments.len(), 1);
    assert_eq!(comments[0].author, "carol");

    let threads_json = r#"{
        "data": {
            "repository": {
                "pullRequest": {
                    "reviewThreads": {
                        "nodes": [
                            {
                                "id": "PRRT_done_1",
                                "isResolved": true,
                                "path": "src/z.rs",
                                "line": 10,
                                "comments": {
                                    "nodes": [
                                        {"id": "PRRC_1", "author": {"login": "alice"}, "body": "Resolved nit", "createdAt": "2026-12-20T10:01:00Z"}
                                    ]
                                }
                            },
                            {
                                "id": "PRRT_open_2",
                                "isResolved": false,
                                "path": "src/a.rs",
                                "line": 42,
                                "comments": {
                                    "nodes": [
                                        {"id": "PRRC_2", "author": {"login": "alice"}, "body": "Guard empty input", "createdAt": "2026-12-20T10:02:00Z"},
                                        {"id": "PRRC_3", "author": {"login": "dev"}, "body": "Will fix", "createdAt": "2026-12-20T10:03:00Z"}
                                    ]
                                }
                            }
                        ]
                    }
                }
            }
        }
    }"#;
    let threads = parse_pr_review_threads_json(threads_json).unwrap();
    assert_eq!(threads.len(), 2);
    assert_eq!(threads[0].id.as_deref(), Some("PRRT_open_2"));
    assert_eq!(threads[0].path, "src/a.rs");
    assert_eq!(threads[0].line, Some(42));
    assert!(!threads[0].is_resolved);
    assert_eq!(threads[0].comments.len(), 2);
    assert_eq!(threads[0].comments[0].id.as_deref(), Some("PRRC_2"));
    assert_eq!(threads[0].comments[1].id.as_deref(), Some("PRRC_3"));
    assert_eq!(threads[1].id.as_deref(), Some("PRRT_done_1"));
    assert_eq!(threads[1].path, "src/z.rs");
    assert!(threads[1].is_resolved);

    let feedback = ReviewFeedback {
        review_decision: decision,
        reviews,
        comments,
        threads,
    };
    assert_eq!(feedback.unresolved_thread_count(), 1);
    let unresolved = feedback.sorted_threads(true);
    assert_eq!(unresolved.len(), 1);
    assert_eq!(unresolved[0].path, "src/a.rs");
}

#[test]
fn derives_github_decision_when_review_decision_is_empty() {
    let view_json = r#"{
        "reviewDecision": "",
        "reviews": [
            {"author": {"login": "alice"}, "state": "CHANGES_REQUESTED", "body": "Fix", "submittedAt": "2026-12-20T10:00:00Z"},
            {"author": {"login": "alice"}, "state": "APPROVED", "body": "LGTM", "submittedAt": "2026-12-20T11:00:00Z"}
        ],
        "comments": []
    }"#;
    let (decision, _, _) = parse_pr_reviews_view_json(view_json).unwrap();
    assert_eq!(decision.as_deref(), Some("APPROVED"));
}

#[test]
fn parses_gitlab_approvals_and_discussions_filtering_system_notes() {
    let target = ForgeTarget {
        kind: ForgeKind::GitLab,
        host: Some("gitlab.corp.example".to_owned()),
        repo: "team/sub/app".to_owned(),
    };
    assert_eq!(
        build_approvals_api_args(&target, 19),
        vec![
            "api",
            "--hostname",
            "gitlab.corp.example",
            "projects/team%2Fsub%2Fapp/merge_requests/19/approvals"
        ]
    );
    assert_eq!(
        build_discussions_api_args(&target, 19),
        vec![
            "api",
            "--hostname",
            "gitlab.corp.example",
            "projects/team%2Fsub%2Fapp/merge_requests/19/discussions"
        ]
    );

    let approvals_json = r#"{
        "approved": true,
        "approvals_left": 0,
        "approved_by": [
            {"user": {"username": "alice"}}
        ]
    }"#;
    let discussions_json = r#"[
        {
            "id": "sys-1",
            "notes": [
                {"system": true, "author": {"username": "gitlab"}, "body": "approved this merge request"}
            ]
        },
        {
            "id": "top-1",
            "notes": [
                {"system": false, "author": {"username": "bob"}, "body": "Top-level feedback", "created_at": "2026-12-20T08:00:00Z"}
            ]
        },
        {
            "id": "diff-1",
            "notes": [
                {
                    "id": 101,
                    "system": false,
                    "author": {"username": "alice"},
                    "body": "Check overflow here",
                    "created_at": "2026-12-20T09:00:00Z",
                    "resolvable": true,
                    "resolved": false,
                    "position": {"new_path": "src/lib.rs", "new_line": 88}
                },
                {
                    "id": 102,
                    "system": false,
                    "author": {"username": "dev"},
                    "body": "Switched to checked_add",
                    "created_at": "2026-12-20T09:10:00Z",
                    "resolvable": true,
                    "resolved": false
                }
            ]
        },
        {
            "id": "diff-2",
            "notes": [
                {
                    "system": false,
                    "author": {"username": "carol"},
                    "body": "Typo fixed",
                    "created_at": "2026-12-20T09:20:00Z",
                    "resolvable": true,
                    "resolved": true,
                    "position": {"old_path": "README.md", "old_line": 5}
                }
            ]
        }
    ]"#;

    let feedback = parse_gitlab_reviews(approvals_json, discussions_json).unwrap();
    assert_eq!(feedback.review_decision.as_deref(), Some("APPROVED"));
    assert_eq!(feedback.reviews.len(), 1);
    assert_eq!(feedback.reviews[0].author, "alice");
    assert_eq!(feedback.comments.len(), 1);
    assert_eq!(feedback.comments[0].author, "bob");
    assert_eq!(feedback.threads.len(), 2);
    assert_eq!(feedback.threads[0].id.as_deref(), Some("diff-2"));
    assert_eq!(feedback.threads[0].path, "README.md");
    assert_eq!(feedback.threads[0].line, Some(5));
    assert!(feedback.threads[0].is_resolved);
    assert_eq!(feedback.threads[1].id.as_deref(), Some("diff-1"));
    assert_eq!(feedback.threads[1].path, "src/lib.rs");
    assert_eq!(feedback.threads[1].line, Some(88));
    assert!(!feedback.threads[1].is_resolved);
    assert_eq!(feedback.threads[1].comments.len(), 2);
    assert_eq!(feedback.threads[1].comments[0].id.as_deref(), Some("101"));
    assert_eq!(feedback.threads[1].comments[1].id.as_deref(), Some("102"));
}
