//! Mock HTTP/1.1 integration tests for Bitbucket Cloud, Bitbucket Data Center,
//! CLI fallback behavior, token redaction, and plaintext non-loopback rejection.

use super::http::ForgeHttpClient;
use super::native_http_tests::{clear_all_forge_tokens, exercise_full_lifecycle, MockServer};
use super::{adapter_for, CreateChangeRequest, ForgeKind, ForgeTarget, PlannedForgeOp};

#[test]
fn bitbucket_cloud_native_http_full_lifecycle() {
    let pr_json = r#"{"id":42,"title":"Add native HTTP","state":"OPEN","author":{"nickname":"alice"},"destination":{"branch":{"name":"main"}},"source":{"branch":{"name":"feat/http"},"commit":{"hash":"deadbeef"}},"links":{"html":{"href":"https://bitbucket.org/acme/app/pull-requests/42"}},"description":"Body text","participants":[{"user":{"nickname":"bob"},"approved":true}]}"#;
    let server = MockServer::start(move |req| {
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer bb-cloud-secret")
        );
        match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/2.0/repositories/acme/app/pullrequests") => {
                (201, "application/json", pr_json.to_owned())
            }
            ("GET", p) if p.starts_with("/2.0/repositories/acme/app/pullrequests?") => {
                (200, "application/json", format!(r#"{{"values":[{pr_json}]}}"#))
            }
            ("GET", "/2.0/repositories/acme/app/pullrequests/42") => {
                (200, "application/json", pr_json.to_owned())
            }
            ("GET", "/2.0/repositories/acme/app/pullrequests/42/diff") => {
                (200, "text/plain", "diff --git a/a b/a\n+hi\n".to_owned())
            }
            ("PUT", "/2.0/repositories/acme/app/pullrequests/42") => {
                (200, "application/json", pr_json.to_owned())
            }
            ("GET", p) if p.starts_with("/2.0/repositories/acme/app/pullrequests/42/statuses") => (
                200,
                "application/json",
                r#"{"values":[{"name":"pipelines","state":"SUCCESSFUL","url":"https://bitbucket.org/build/1"}]}"#.to_owned(),
            ),
            ("POST", "/2.0/repositories/acme/app/pullrequests/42/approve") => {
                (200, "application/json", r#"{"approved":true}"#.to_owned())
            }
            ("POST", "/2.0/repositories/acme/app/pullrequests/42/comments") => {
                (201, "application/json", r#"{"id":9}"#.to_owned())
            }
            ("GET", p) if p.starts_with("/2.0/repositories/acme/app/pullrequests/42/comments") => (
                200,
                "application/json",
                r#"{"values":[{"id":9,"user":{"nickname":"bob"},"content":{"raw":"LGTM"},"created_on":"2026-01-01T00:00:00Z"}]}"#.to_owned(),
            ),
            ("POST", "/2.0/repositories/acme/app/pullrequests/42/tasks") => {
                (201, "application/json", r#"{"id":1}"#.to_owned())
            }
            ("POST", "/2.0/repositories/acme/app/pullrequests/42/comments/9/resolve") => {
                (200, "application/json", r#"{"id":9,"resolution":{"type":"comment_resolution"}}"#.to_owned())
            }
            ("POST", "/2.0/repositories/acme/app/pullrequests/42/merge") => {
                (200, "application/json", pr_json.to_owned())
            }
            other => panic!("unexpected Bitbucket Cloud request: {other:?}"),
        }
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set("BITBUCKET_TOKEN", "bb-cloud-secret");
    env.set("ORD_FORGE_API_BASE", format!("{}/2.0", server.base_url));

    let target = ForgeTarget {
        kind: ForgeKind::Bitbucket,
        host: None,
        repo: "acme/app".to_owned(),
    };
    exercise_full_lifecycle(&target, "9");
}

#[test]
fn bitbucket_data_center_native_http_full_lifecycle() {
    let pr_json = r#"{"id":42,"version":3,"title":"Add native HTTP","state":"OPEN","author":{"user":{"slug":"alice"}},"toRef":{"displayId":"main"},"fromRef":{"displayId":"feat/http","latestCommit":"deadbeef"},"links":{"self":[{"href":"https://bb.corp.example/projects/PROJ/repos/app/pull-requests/42"}]},"description":"Body text","reviewers":[{"user":{"slug":"bob"},"status":"APPROVED"}]}"#;
    let server = MockServer::start(move |req| {
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer bbdc-secret")
        );
        match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/rest/api/1.0/projects/PROJ/repos/app/pull-requests") => {
                (201, "application/json", pr_json.to_owned())
            }
            ("GET", p) if p.starts_with("/rest/api/1.0/projects/PROJ/repos/app/pull-requests?") => {
                (200, "application/json", format!(r#"{{"values":[{pr_json}]}}"#))
            }
            ("GET", "/rest/api/1.0/projects/PROJ/repos/app/pull-requests/42") => {
                (200, "application/json", pr_json.to_owned())
            }
            ("GET", "/rest/api/1.0/projects/PROJ/repos/app/pull-requests/42.diff") => {
                (200, "text/plain", "diff --git a/a b/a\n+hi\n".to_owned())
            }
            ("PUT", "/rest/api/1.0/projects/PROJ/repos/app/pull-requests/42") => {
                (200, "application/json", pr_json.to_owned())
            }
            ("GET", "/rest/build-status/1.0/commits/deadbeef") => (
                200,
                "application/json",
                r#"{"values":[{"name":"jenkins","state":"SUCCESSFUL","url":"https://jenkins.corp/1"}]}"#.to_owned(),
            ),
            ("POST", "/rest/api/1.0/projects/PROJ/repos/app/pull-requests/42/approve") => {
                (200, "application/json", r#"{"approved":true}"#.to_owned())
            }
            ("POST", "/rest/api/1.0/projects/PROJ/repos/app/pull-requests/42/comments") => {
                (201, "application/json", r#"{"id":15}"#.to_owned())
            }
            ("GET", p)
                if p.starts_with(
                    "/rest/api/1.0/projects/PROJ/repos/app/pull-requests/42/activities",
                ) =>
            {
                (
                    200,
                    "application/json",
                    r#"{"values":[{"action":"COMMENTED","comment":{"id":15,"version":1,"text":"Looks good","author":{"slug":"bob"},"createdDate":1700000000}}]}"#.to_owned(),
                )
            }
            ("GET", "/rest/api/1.0/projects/PROJ/repos/app/pull-requests/42/comments/15") => (
                200,
                "application/json",
                r#"{"id":15,"version":1,"text":"Looks good","state":"OPEN"}"#.to_owned(),
            ),
            ("PUT", "/rest/api/1.0/projects/PROJ/repos/app/pull-requests/42/comments/15") => (
                200,
                "application/json",
                r#"{"id":15,"version":2,"text":"Looks good","state":"RESOLVED"}"#.to_owned(),
            ),
            ("POST", p)
                if p.starts_with(
                    "/rest/api/1.0/projects/PROJ/repos/app/pull-requests/42/merge",
                ) =>
            {
                (200, "application/json", pr_json.to_owned())
            }
            other => panic!("unexpected Bitbucket DC request: {other:?}"),
        }
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set("BITBUCKET_DC_TOKEN", "bbdc-secret");
    env.set("ORD_FORGE_API_BASE", &server.base_url);

    let target = ForgeTarget {
        kind: ForgeKind::BitbucketDataCenter,
        host: Some("bb.corp.example".to_owned()),
        repo: "PROJ/app".to_owned(),
    };
    exercise_full_lifecycle(&target, "15");
}

#[test]
fn cli_fallback_is_used_when_native_credentials_are_absent() {
    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    // Point ORD_GH to a nonexistent executable to prove GitHubAdapter falls back to `gh`
    // rather than attempting native HTTP when no token or git credential is present.
    env.set("ORD_GH", "/nonexistent/fake-gh-binary");

    let target = ForgeTarget {
        kind: ForgeKind::GitHub,
        host: None,
        repo: "acme/app".to_owned(),
    };
    let err = adapter_for(ForgeKind::GitHub)
        .view(&target, 1)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("gh could not be started"),
        "expected gh CLI fallback error, got: {err}"
    );
}

#[test]
fn tokens_are_never_leaked_in_errors_or_plans_and_plaintext_non_loopback_is_rejected() {
    let secret = "super-secret-token-987654321";
    let server = MockServer::start(move |_req| {
        (
            401,
            "application/json",
            r#"{"message":"Bad credentials"}"#.to_owned(),
        )
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set("BITBUCKET_TOKEN", secret);
    env.set("ORD_FORGE_API_BASE", &server.base_url);

    let target = ForgeTarget {
        kind: ForgeKind::Bitbucket,
        host: None,
        repo: "acme/app".to_owned(),
    };
    let adapter = adapter_for(ForgeKind::Bitbucket);

    let err = adapter.view(&target, 42).unwrap_err().to_string();
    assert!(!err.contains(secret), "secret leaked in error: {err}");
    assert!(err.contains("401"), "{err}");

    let plan = adapter
        .plan_command(
            &target,
            PlannedForgeOp::Create(&CreateChangeRequest {
                title: "t".to_owned(),
                body: "b".to_owned(),
                base_ref: "main".to_owned(),
                head_ref: "feat/x".to_owned(),
                ..Default::default()
            }),
        )
        .unwrap();
    assert!(
        !plan.join(" ").contains(secret),
        "secret leaked in dry-run plan: {plan:?}"
    );

    let plain_err = ForgeHttpClient
        .get_text(
            "http://bitbucket.org/2.0/test",
            None,
            "*/*",
            &[],
            "Bitbucket",
        )
        .unwrap_err()
        .to_string();
    assert!(
        plain_err.contains("refusing plaintext HTTP"),
        "expected plaintext HTTP rejection, got: {plain_err}"
    );
}
