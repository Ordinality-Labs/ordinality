//! Mock HTTP and CLI-runner tests verifying multi-comment batch review and verdict submission
//! (`Approve` and `RequestChanges`) across all six forge families (HTTP and CLI adapters).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use pqvcs_kernel::json::JsonValue;

use super::http_util::JsonExt as _;
use super::native_http_tests::{clear_all_forge_tokens, test_approval, MockServer};
use super::runner::test_hook::{ForgeCommandGuard, ForgeCommandOutput};
use super::{
    adapter_for, parse_forge_json, ForgeKind, ForgeTarget, ReviewAction, ReviewComment,
    ReviewRequest,
};

fn sample_comments() -> Vec<ReviewComment> {
    vec![
        ReviewComment {
            path: "src/lib.rs".to_owned(),
            line: 12,
            body: "Check error path".to_owned(),
        },
        ReviewComment {
            path: "src/main.rs".to_owned(),
            line: 45,
            body: "Avoid unwrap".to_owned(),
        },
    ]
}

fn batch_request(action: ReviewAction, summary: Option<&str>) -> ReviewRequest {
    ReviewRequest {
        number: 42,
        action,
        body: summary.map(str::to_owned),
        path: None,
        line: None,
        comments: sample_comments(),
        reply_to: None,
        resolve: None,
        unresolve: None,
    }
}

#[test]
fn github_http_submits_atomic_multi_comment_review_for_approve_and_request_changes() {
    let pr_json = r#"{"number":42,"title":"PR","state":"open","draft":false,"user":{"login":"alice"},"base":{"ref":"main"},"head":{"ref":"feat","sha":"deadbeef1234"},"html_url":"https://github.com/acme/app/pull/42","body":"desc"}"#;
    let server = MockServer::start(move |req| match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/repos/acme/app/pulls/42") => (200, "application/json", pr_json.to_owned()),
        ("POST", "/repos/acme/app/pulls/42/reviews") => {
            (200, "application/json", r#"{"id":1}"#.to_owned())
        }
        other => panic!("unexpected GitHub request: {other:?}"),
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set("GITHUB_TOKEN", "gh-token");
    env.set("ORD_FORGE_API_BASE", &server.base_url);

    let target = ForgeTarget {
        kind: ForgeKind::GitHub,
        host: None,
        repo: "acme/app".to_owned(),
    };
    let adapter = adapter_for(ForgeKind::GitHub);
    let approval = test_approval();

    for (action, expected_event) in [
        (ReviewAction::Approve, "APPROVE"),
        (ReviewAction::RequestChanges, "REQUEST_CHANGES"),
    ] {
        let before = server.recorded().len();
        adapter
            .review(
                &target,
                &batch_request(action, Some("Overall summary")),
                &approval,
            )
            .expect("github review");
        let after = server.recorded();
        let new_reqs = &after[before..];
        let posts: Vec<_> = new_reqs.iter().filter(|r| r.method == "POST").collect();
        assert_eq!(
            posts.len(),
            1,
            "expected one atomic POST /reviews: {posts:?}"
        );
        assert_eq!(posts[0].path, "/repos/acme/app/pulls/42/reviews");

        let payload = parse_forge_json(&posts[0].body).expect("valid JSON");
        assert_eq!(
            payload.get("event").and_then(JsonValue::as_str),
            Some(expected_event)
        );
        assert_eq!(
            payload.get("body").and_then(JsonValue::as_str),
            Some("Overall summary")
        );
        assert_eq!(
            payload.get("commit_id").and_then(JsonValue::as_str),
            Some("deadbeef1234")
        );
        let comments = payload
            .get("comments")
            .and_then(JsonValue::as_array)
            .expect("comments array");
        assert_eq!(comments.len(), 2);
        assert_eq!(
            comments[0].get("path").and_then(JsonValue::as_str),
            Some("src/lib.rs")
        );
        assert_eq!(
            comments[0].get("line").and_then(JsonValue::as_u64),
            Some(12)
        );
        assert_eq!(
            comments[0].get("side").and_then(JsonValue::as_str),
            Some("RIGHT")
        );
        assert_eq!(
            comments[0].get("body").and_then(JsonValue::as_str),
            Some("Check error path")
        );
        assert_eq!(
            comments[1].get("path").and_then(JsonValue::as_str),
            Some("src/main.rs")
        );
        assert_eq!(
            comments[1].get("line").and_then(JsonValue::as_u64),
            Some(45)
        );
        assert_eq!(
            comments[1].get("body").and_then(JsonValue::as_str),
            Some("Avoid unwrap")
        );
    }
}

#[test]
fn github_cli_submits_atomic_multi_comment_review_with_verdicts() {
    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);

    let captured = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let cap_bg = Arc::clone(&captured);
    let _guard = ForgeCommandGuard::install(move |tool, args| {
        assert_eq!(tool, "gh");
        cap_bg.lock().unwrap().push(args.to_vec());
        ForgeCommandOutput::ok(b"{}")
    });

    let target = ForgeTarget {
        kind: ForgeKind::GitHub,
        host: None,
        repo: "acme/app".to_owned(),
    };
    let adapter = adapter_for(ForgeKind::GitHub);
    let approval = test_approval();

    adapter
        .review(
            &target,
            &batch_request(ReviewAction::Approve, Some("LGTM summary")),
            &approval,
        )
        .expect("gh cli approve");
    adapter
        .review(
            &target,
            &batch_request(ReviewAction::RequestChanges, Some("Fix two items")),
            &approval,
        )
        .expect("gh cli request-changes");

    let calls = captured.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert!(calls[0].contains(&"event=APPROVE".to_owned()));
    assert!(calls[0].contains(&"body=LGTM summary".to_owned()));
    assert!(calls[0].contains(&"comments[][path]=src/lib.rs".to_owned()));
    assert!(calls[0].contains(&"comments[][path]=src/main.rs".to_owned()));
    assert!(calls[1].contains(&"event=REQUEST_CHANGES".to_owned()));
    assert!(calls[1].contains(&"body=Fix two items".to_owned()));
}

#[test]
fn gitea_http_submits_atomic_multi_comment_review_without_duplicating_body() {
    let server = MockServer::start(|req| match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/api/v1/repos/acme/app/pulls/42/reviews") => {
            (200, "application/json", r#"{"id":1}"#.to_owned())
        }
        other => panic!("unexpected Gitea request: {other:?}"),
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set("GITEA_TOKEN", "gt-token");
    env.set("ORD_FORGE_API_BASE", format!("{}/api/v1", server.base_url));

    let target = ForgeTarget {
        kind: ForgeKind::Gitea,
        host: Some("gitea.example".to_owned()),
        repo: "acme/app".to_owned(),
    };
    let adapter = adapter_for(ForgeKind::Gitea);
    let approval = test_approval();

    for (action, expected_event) in [
        (ReviewAction::Approve, "APPROVED"),
        (ReviewAction::RequestChanges, "REQUEST_CHANGES"),
    ] {
        let before = server.recorded().len();
        adapter
            .review(
                &target,
                &batch_request(action, Some("Distinct summary")),
                &approval,
            )
            .expect("gitea review");
        let after = server.recorded();
        let posts = &after[before..];
        assert_eq!(posts.len(), 1);
        let payload = parse_forge_json(&posts[0].body).expect("valid JSON");
        assert_eq!(
            payload.get("event").and_then(JsonValue::as_str),
            Some(expected_event)
        );
        assert_eq!(
            payload.get("body").and_then(JsonValue::as_str),
            Some("Distinct summary")
        );
        let comments = payload
            .get("comments")
            .and_then(JsonValue::as_array)
            .expect("comments array");
        assert_eq!(comments.len(), 2);
        assert_eq!(
            comments[0].get("path").and_then(JsonValue::as_str),
            Some("src/lib.rs")
        );
        assert_eq!(
            comments[0].get("new_position").and_then(JsonValue::as_u64),
            Some(12)
        );
        assert_eq!(
            comments[0].get("body").and_then(JsonValue::as_str),
            Some("Check error path")
        );
        assert_eq!(
            comments[1].get("path").and_then(JsonValue::as_str),
            Some("src/main.rs")
        );
        assert_eq!(
            comments[1].get("new_position").and_then(JsonValue::as_u64),
            Some(45)
        );
        assert_eq!(
            comments[1].get("body").and_then(JsonValue::as_str),
            Some("Avoid unwrap")
        );
    }
}

#[test]
fn tea_cli_fallback_rejects_non_empty_comments_vector() {
    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);

    let target = ForgeTarget {
        kind: ForgeKind::Forgejo,
        host: Some("codeberg.org".to_owned()),
        repo: "acme/app".to_owned(),
    };
    let adapter = adapter_for(ForgeKind::Forgejo);
    let err = adapter
        .review(
            &target,
            &batch_request(ReviewAction::Approve, None),
            &test_approval(),
        )
        .unwrap_err();
    assert!(err.to_string().contains("inline review comments"), "{err}");
    assert!(err.to_string().contains("FORGEJO_TOKEN"), "{err}");
}

#[test]
fn gitlab_http_posts_comments_summary_and_verdict_and_reports_partial_failure() {
    let fail_on_verdict = Arc::new(AtomicUsize::new(0));
    let fail_bg = Arc::clone(&fail_on_verdict);
    let server = MockServer::start(move |req| {
        if fail_bg.load(Ordering::SeqCst) == 1 && req.path.ends_with("/approve") {
            return (500, "application/json", r#"{"message":"boom"}"#.to_owned());
        }
        (200, "application/json", r#"{"id":1}"#.to_owned())
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set("GITLAB_TOKEN", "gl-token");
    env.set("ORD_FORGE_API_BASE", format!("{}/api/v4", server.base_url));

    let target = ForgeTarget {
        kind: ForgeKind::GitLab,
        host: None,
        repo: "team/app".to_owned(),
    };
    let adapter = adapter_for(ForgeKind::GitLab);
    let approval = test_approval();

    for (action, verdict_suffix) in [
        (ReviewAction::Approve, "/approve"),
        (ReviewAction::RequestChanges, "/unapprove"),
    ] {
        let before = server.recorded().len();
        adapter
            .review(
                &target,
                &batch_request(action, Some("Summary note")),
                &approval,
            )
            .expect("gitlab review");
        let after = server.recorded();
        let reqs = &after[before..];
        assert_eq!(reqs.len(), 4, "2 inline + 1 summary + 1 verdict: {reqs:?}");
        assert!(reqs[0].path.ends_with("/merge_requests/42/discussions"));
        assert!(reqs[1].path.ends_with("/merge_requests/42/discussions"));
        assert!(reqs[2].path.ends_with("/merge_requests/42/notes"));
        assert!(reqs[3].path.ends_with(verdict_suffix));
    }

    fail_on_verdict.store(1, Ordering::SeqCst);
    let err = adapter
        .review(
            &target,
            &batch_request(ReviewAction::Approve, None),
            &approval,
        )
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("2 of 2 inline comment(s) succeeded"),
        "{err}"
    );
}

#[test]
fn gitlab_cli_posts_all_comments_summary_and_verdict() {
    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);

    let captured = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let cap_bg = Arc::clone(&captured);
    let _guard = ForgeCommandGuard::install(move |tool, args| {
        assert_eq!(tool, "glab");
        cap_bg.lock().unwrap().push(args.to_vec());
        ForgeCommandOutput::ok(b"{}")
    });

    let target = ForgeTarget {
        kind: ForgeKind::GitLab,
        host: None,
        repo: "team/app".to_owned(),
    };
    let adapter = adapter_for(ForgeKind::GitLab);
    let approval = test_approval();

    adapter
        .review(
            &target,
            &batch_request(ReviewAction::Approve, Some("GL summary")),
            &approval,
        )
        .expect("glab approve");
    adapter
        .review(
            &target,
            &batch_request(ReviewAction::RequestChanges, None),
            &approval,
        )
        .expect("glab revoke");

    let calls = captured.lock().unwrap();
    assert_eq!(calls.len(), 7);
    assert!(calls[0]
        .iter()
        .any(|a| a.contains("position[new_path]=src/lib.rs")));
    assert!(calls[1]
        .iter()
        .any(|a| a.contains("position[new_path]=src/main.rs")));
    assert_eq!(&calls[2][..2], &["mr", "note"]);
    assert_eq!(&calls[3][..2], &["mr", "approve"]);
    assert_eq!(&calls[6][..2], &["mr", "revoke"]);
}

#[test]
fn azure_http_posts_threads_summary_and_votes_and_reports_partial_failure() {
    let fail_second = Arc::new(AtomicUsize::new(0));
    let fail_bg = Arc::clone(&fail_second);
    let call_num = Arc::new(AtomicUsize::new(0));
    let num_bg = Arc::clone(&call_num);
    let server = MockServer::start(move |_req| {
        let n = num_bg.fetch_add(1, Ordering::SeqCst);
        if fail_bg.load(Ordering::SeqCst) == 1 && n == 1 {
            return (500, "application/json", r#"{"message":"boom"}"#.to_owned());
        }
        (200, "application/json", r#"{"id":1}"#.to_owned())
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set("AZURE_DEVOPS_EXT_PAT", "az-pat");
    env.set("ORD_FORGE_API_BASE", &server.base_url);

    let target = ForgeTarget {
        kind: ForgeKind::AzureDevOps,
        host: None,
        repo: "org/proj/repo".to_owned(),
    };
    let adapter = adapter_for(ForgeKind::AzureDevOps);
    let approval = test_approval();

    for (action, expected_vote) in [
        (ReviewAction::Approve, r#"{"vote":10}"#),
        (ReviewAction::RequestChanges, r#"{"vote":-10}"#),
    ] {
        let before = server.recorded().len();
        adapter
            .review(
                &target,
                &batch_request(action, Some("AzDO summary")),
                &approval,
            )
            .expect("azure review");
        let after = server.recorded();
        let reqs = &after[before..];
        assert_eq!(reqs.len(), 4, "2 inline + 1 summary + 1 vote: {reqs:?}");
        assert_eq!(reqs[0].method, "POST");
        assert!(reqs[0].body.contains("/src/lib.rs"));
        assert_eq!(reqs[1].method, "POST");
        assert!(reqs[1].body.contains("/src/main.rs"));
        assert_eq!(reqs[2].method, "POST");
        assert!(reqs[2].body.contains("AzDO summary"));
        assert_eq!(reqs[3].method, "PUT");
        assert!(reqs[3].path.contains("/reviewers/me"));
        assert_eq!(reqs[3].body, expected_vote);
    }

    call_num.store(0, Ordering::SeqCst);
    fail_second.store(1, Ordering::SeqCst);
    let err = adapter
        .review(
            &target,
            &batch_request(ReviewAction::Approve, None),
            &approval,
        )
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("1 of 2 inline comment(s) succeeded"),
        "{err}"
    );
}

#[test]
fn azure_cli_posts_all_threads_summary_and_votes() {
    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);

    let captured = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let cap_bg = Arc::clone(&captured);
    let _guard = ForgeCommandGuard::install(move |tool, args| {
        assert_eq!(tool, "az");
        cap_bg.lock().unwrap().push(args.to_vec());
        ForgeCommandOutput::ok(b"{}")
    });

    let target = ForgeTarget {
        kind: ForgeKind::AzureDevOps,
        host: None,
        repo: "org/proj/repo".to_owned(),
    };
    let adapter = adapter_for(ForgeKind::AzureDevOps);
    let approval = test_approval();

    adapter
        .review(
            &target,
            &batch_request(ReviewAction::Approve, Some("Summary")),
            &approval,
        )
        .expect("az approve");
    adapter
        .review(
            &target,
            &batch_request(ReviewAction::RequestChanges, None),
            &approval,
        )
        .expect("az reject");

    let calls = captured.lock().unwrap();
    assert_eq!(calls.len(), 7);
    assert!(calls[0].contains(&"pullRequestThreads".to_owned()));
    assert!(calls[1].contains(&"pullRequestThreads".to_owned()));
    assert!(calls[2].contains(&"pullRequestThreads".to_owned()));
    assert!(calls[3].contains(&"set-vote".to_owned()));
    assert!(calls[3].contains(&"approve".to_owned()));
    assert!(calls[6].contains(&"set-vote".to_owned()));
    assert!(calls[6].contains(&"reject".to_owned()));
}

#[test]
fn bitbucket_cloud_posts_comments_summary_and_verdicts_with_partial_failure() {
    let fail_verdict = Arc::new(AtomicUsize::new(0));
    let fail_bg = Arc::clone(&fail_verdict);
    let server = MockServer::start(move |req| {
        if fail_bg.load(Ordering::SeqCst) == 1 && req.path.ends_with("/request-changes") {
            return (500, "application/json", r#"{"error":"boom"}"#.to_owned());
        }
        (200, "application/json", r#"{"id":1}"#.to_owned())
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set("BITBUCKET_TOKEN", "bb-token");
    env.set("ORD_FORGE_API_BASE", format!("{}/2.0", server.base_url));

    let target = ForgeTarget {
        kind: ForgeKind::Bitbucket,
        host: None,
        repo: "ws/repo".to_owned(),
    };
    let adapter = adapter_for(ForgeKind::Bitbucket);
    let approval = test_approval();

    for (action, verdict_suffix) in [
        (ReviewAction::Approve, "/approve"),
        (ReviewAction::RequestChanges, "/request-changes"),
    ] {
        let before = server.recorded().len();
        adapter
            .review(
                &target,
                &batch_request(action, Some("BB summary")),
                &approval,
            )
            .expect("bitbucket review");
        let after = server.recorded();
        let reqs = &after[before..];
        assert_eq!(reqs.len(), 4);
        assert!(reqs[0].path.ends_with("/pullrequests/42/comments"));
        assert!(reqs[0].body.contains("src/lib.rs"));
        assert!(reqs[1].path.ends_with("/pullrequests/42/comments"));
        assert!(reqs[1].body.contains("src/main.rs"));
        assert!(reqs[2].path.ends_with("/pullrequests/42/comments"));
        assert!(reqs[2].body.contains("BB summary"));
        assert!(reqs[3].path.ends_with(verdict_suffix));
    }

    fail_verdict.store(1, Ordering::SeqCst);
    let err = adapter
        .review(
            &target,
            &batch_request(ReviewAction::RequestChanges, None),
            &approval,
        )
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("2 of 2 inline comment(s) succeeded"),
        "{err}"
    );
}

#[test]
fn bitbucket_dc_posts_comments_summary_and_verdicts_with_partial_failure() {
    let fail_verdict = Arc::new(AtomicUsize::new(0));
    let fail_bg = Arc::clone(&fail_verdict);
    let server = MockServer::start(move |req| {
        if fail_bg.load(Ordering::SeqCst) == 1 && req.path.ends_with("/participants/me") {
            return (500, "application/json", r#"{"errors":[]}"#.to_owned());
        }
        (200, "application/json", r#"{"id":1}"#.to_owned())
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set("BITBUCKET_DC_TOKEN", "bbdc-token");
    env.set("ORD_FORGE_API_BASE", &server.base_url);

    let target = ForgeTarget {
        kind: ForgeKind::BitbucketDataCenter,
        host: Some("stash.corp.example".to_owned()),
        repo: "PROJ/repo".to_owned(),
    };
    let adapter = adapter_for(ForgeKind::BitbucketDataCenter);
    let approval = test_approval();

    let before = server.recorded().len();
    adapter
        .review(
            &target,
            &batch_request(ReviewAction::Approve, Some("DC summary")),
            &approval,
        )
        .expect("bbdc approve");
    let after = server.recorded();
    let reqs = &after[before..];
    assert_eq!(reqs.len(), 4);
    assert!(reqs[0].path.ends_with("/pull-requests/42/comments"));
    assert!(reqs[0].body.contains("src/lib.rs"));
    assert!(reqs[1].path.ends_with("/pull-requests/42/comments"));
    assert!(reqs[1].body.contains("src/main.rs"));
    assert!(reqs[2].path.ends_with("/pull-requests/42/comments"));
    assert!(reqs[2].body.contains("DC summary"));
    assert_eq!(reqs[3].method, "POST");
    assert!(reqs[3].path.ends_with("/pull-requests/42/approve"));

    let before_rc = server.recorded().len();
    adapter
        .review(
            &target,
            &batch_request(ReviewAction::RequestChanges, None),
            &approval,
        )
        .expect("bbdc request-changes");
    let after_rc = server.recorded();
    let reqs_rc = &after_rc[before_rc..];
    assert_eq!(reqs_rc.len(), 3);
    assert_eq!(reqs_rc[2].method, "PUT");
    assert!(reqs_rc[2]
        .path
        .ends_with("/pull-requests/42/participants/me"));
    assert_eq!(reqs_rc[2].body, r#"{"status":"NEEDS_WORK"}"#);

    fail_verdict.store(1, Ordering::SeqCst);
    let err = adapter
        .review(
            &target,
            &batch_request(ReviewAction::RequestChanges, None),
            &approval,
        )
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("2 of 2 inline comment(s) succeeded"),
        "{err}"
    );
}
