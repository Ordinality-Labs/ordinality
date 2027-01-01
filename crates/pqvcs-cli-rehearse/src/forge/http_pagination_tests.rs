//! Multi-page pagination integration tests across all 7 forge adapters:
//! GitHub (`Link` `rel="next"` + `per_page=100`), GitLab (`X-Next-Page`),
//! Bitbucket Cloud (JSON `next`), Bitbucket Data Center (`isLastPage`/`nextPageStart`),
//! Gitea & Forgejo (`Link` / `X-Next-Page`), and Azure DevOps (`x-ms-continuationtoken`).

use super::native_http_tests::{clear_all_forge_tokens, MockServer};
use super::{adapter_for, ForgeKind, ForgeTarget, ListChangeRequestFilters};

#[test]
fn github_paginates_list_checks_and_reviews_with_per_page_100() {
    let pr1 = r#"{"number":1,"title":"PR 1","state":"open","user":{"login":"a"},"base":{"ref":"main"},"head":{"ref":"b1","sha":"aaa"},"html_url":"https://github.com/acme/app/pull/1"}"#;
    let pr2 = r#"{"number":2,"title":"PR 2","state":"open","user":{"login":"b"},"base":{"ref":"main"},"head":{"ref":"b2","sha":"bbb"},"html_url":"https://github.com/acme/app/pull/2"}"#;
    let pr3 = r#"{"number":3,"title":"PR 3","state":"open","user":{"login":"c"},"base":{"ref":"main"},"head":{"ref":"b3","sha":"ccc"},"html_url":"https://github.com/acme/app/pull/3"}"#;

    let server = MockServer::start_with_headers(move |req| {
        match req.path.as_str() {
        p if p.starts_with("/repos/acme/app/pulls?") && !p.contains("page=2") => (
            200,
            vec![(
                "Link".to_owned(),
                r#"</repos/acme/app/pulls?state=open&per_page=100&page=2>; rel="next""#.to_owned(),
            )],
            format!("[{pr1},{pr2}]"),
        ),
        p if p.starts_with("/repos/acme/app/pulls?") && p.contains("page=2") => {
            (200, vec![], format!("[{pr3}]"))
        }
        "/repos/acme/app/pulls/1" => (200, vec![], pr1.to_owned()),
        p if p.starts_with("/repos/acme/app/commits/aaa/check-runs") && !p.contains("page=2") => {
            assert!(
                p.contains("per_page=100"),
                "GitHub checks() must request per_page=100: {p}"
            );
            (
                200,
                vec![(
                    "Link".to_owned(),
                    r#"</repos/acme/app/commits/aaa/check-runs?per_page=100&page=2>; rel="next""#
                        .to_owned(),
                )],
                r#"{"check_runs":[{"id":1,"name":"c1","status":"completed","conclusion":"success","html_url":"https://github.com/r/1"}]}"#.to_owned(),
            )
        }
        p if p.starts_with("/repos/acme/app/commits/aaa/check-runs") && p.contains("page=2") => (
            200,
            vec![],
            r#"{"check_runs":[{"id":2,"name":"c2","status":"completed","conclusion":"success","html_url":"https://github.com/r/2"}]}"#.to_owned(),
        ),
        p if p.starts_with("/repos/acme/app/pulls/1/reviews") && !p.contains("page=2") => {
            assert!(
                p.contains("per_page=100"),
                "GitHub reviews() must request per_page=100: {p}"
            );
            (
                200,
                vec![(
                    "Link".to_owned(),
                    r#"</repos/acme/app/pulls/1/reviews?per_page=100&page=2>; rel="next""#
                        .to_owned(),
                )],
                r#"[{"user":{"login":"r1"},"state":"COMMENTED","body":"one","submitted_at":"2026-01-01T00:00:00Z"}]"#.to_owned(),
            )
        }
        p if p.starts_with("/repos/acme/app/pulls/1/reviews") && p.contains("page=2") => (
            200,
            vec![],
            r#"[{"user":{"login":"r2"},"state":"APPROVED","body":"two","submitted_at":"2026-01-02T00:00:00Z"}]"#.to_owned(),
        ),
        p if p.starts_with("/repos/acme/app/issues/1/comments") && !p.contains("page=2") => {
            assert!(
                p.contains("per_page=100"),
                "GitHub issue comments must request per_page=100: {p}"
            );
            (
                200,
                vec![(
                    "Link".to_owned(),
                    r#"</repos/acme/app/issues/1/comments?per_page=100&page=2>; rel="next""#
                        .to_owned(),
                )],
                r#"[{"user":{"login":"u1"},"body":"c1","created_at":"2026-01-01T00:00:00Z"}]"#
                    .to_owned(),
            )
        }
        p if p.starts_with("/repos/acme/app/issues/1/comments") && p.contains("page=2") => (
            200,
            vec![],
            r#"[{"user":{"login":"u2"},"body":"c2","created_at":"2026-01-02T00:00:00Z"}]"#
                .to_owned(),
        ),
        "/graphql" => (
            200,
            vec![],
            r#"{"data":{"repository":{"pullRequest":{"reviewThreads":{"nodes":[]}}}}}"#.to_owned(),
        ),
        other => panic!("unexpected GitHub pagination path: {other}"),
    }
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set("GITHUB_TOKEN", "gh-page-tok");
    env.set("ORD_FORGE_API_BASE", &server.base_url);
    env.set("ORD_DISABLE_GIT_PROXY", "1");

    let target = ForgeTarget {
        kind: ForgeKind::GitHub,
        host: None,
        repo: "acme/app".to_owned(),
    };
    let adapter = adapter_for(ForgeKind::GitHub);

    let list = adapter
        .list(&target, "open", 250, &ListChangeRequestFilters::default())
        .unwrap();
    assert_eq!(list.len(), 3);
    assert_eq!(list[2].number, 3);

    let checks = adapter.checks(&target, 1, false).unwrap();
    assert_eq!(checks.len(), 2);
    assert_eq!(checks[1].name, "c2");

    let fb = adapter.reviews(&target, 1).unwrap();
    assert_eq!(fb.reviews.len(), 2);
    assert_eq!(fb.comments.len(), 2);
}

#[test]
fn gitlab_paginates_list_checks_and_reviews_via_x_next_page() {
    let mr1 = r#"{"iid":1,"title":"MR 1","state":"opened","author":{"username":"a"},"target_branch":"main","source_branch":"b1","sha":"aaa","web_url":"https://gitlab.com/acme/app/-/merge_requests/1","head_pipeline":{"id":55,"status":"success"}}"#;
    let mr2 = r#"{"iid":2,"title":"MR 2","state":"opened","author":{"username":"b"},"target_branch":"main","source_branch":"b2","sha":"bbb","web_url":"https://gitlab.com/acme/app/-/merge_requests/2"}"#;

    let server = MockServer::start_with_headers(move |req| {
        match req.path.as_str() {
        p if p.starts_with("/api/v4/projects/acme%2Fapp/merge_requests?")
            && !p.contains("page=2") =>
        {
            (
                200,
                vec![("X-Next-Page".to_owned(), "2".to_owned())],
                format!("[{mr1}]"),
            )
        }
        p if p.starts_with("/api/v4/projects/acme%2Fapp/merge_requests?")
            && p.contains("page=2") =>
        {
            (
                200,
                vec![("X-Next-Page".to_owned(), String::new())],
                format!("[{mr2}]"),
            )
        }
        "/api/v4/projects/acme%2Fapp/merge_requests/1" => (200, vec![], mr1.to_owned()),
        p if p.starts_with("/api/v4/projects/acme%2Fapp/pipelines/55/jobs")
            && !p.contains("page=2") =>
        {
            (
                200,
                vec![("X-Next-Page".to_owned(), "2".to_owned())],
                r#"[{"id":1,"name":"build","status":"success","web_url":"https://gitlab.com/j/1"}]"#.to_owned(),
            )
        }
        p if p.starts_with("/api/v4/projects/acme%2Fapp/pipelines/55/jobs")
            && p.contains("page=2") =>
        {
            (
                200,
                vec![],
                r#"[{"id":2,"name":"lint","status":"success","web_url":"https://gitlab.com/j/2"}]"#
                    .to_owned(),
            )
        }
        "/api/v4/projects/acme%2Fapp/merge_requests/1/approvals" => {
            (200, vec![], r#"{"approved":true,"approved_by":[]}"#.to_owned())
        }
        p if p.starts_with("/api/v4/projects/acme%2Fapp/merge_requests/1/discussions")
            && !p.contains("page=2") =>
        {
            (
                200,
                vec![("X-Next-Page".to_owned(), "2".to_owned())],
                r#"[{"id":"d1","notes":[{"id":1,"author":{"username":"a"},"body":"n1","created_at":"2026-01-01"}]}]"#.to_owned(),
            )
        }
        p if p.starts_with("/api/v4/projects/acme%2Fapp/merge_requests/1/discussions")
            && p.contains("page=2") =>
        {
            (
                200,
                vec![],
                r#"[{"id":"d2","notes":[{"id":2,"author":{"username":"b"},"body":"n2","created_at":"2026-01-02"}]}]"#.to_owned(),
            )
        }
        other => panic!("unexpected GitLab pagination path: {other}"),
    }
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set("GITLAB_TOKEN", "gl-page-tok");
    env.set("ORD_FORGE_API_BASE", format!("{}/api/v4", server.base_url));
    env.set("ORD_DISABLE_GIT_PROXY", "1");

    let target = ForgeTarget {
        kind: ForgeKind::GitLab,
        host: None,
        repo: "acme/app".to_owned(),
    };
    let adapter = adapter_for(ForgeKind::GitLab);

    assert_eq!(
        adapter
            .list(&target, "open", 200, &ListChangeRequestFilters::default())
            .unwrap()
            .len(),
        2
    );
    assert_eq!(adapter.checks(&target, 1, false).unwrap().len(), 2);
    assert_eq!(adapter.reviews(&target, 1).unwrap().comments.len(), 2);
}

#[test]
fn bitbucket_cloud_and_dc_paginate_list_checks_and_reviews() {
    // Bitbucket Cloud (JSON `next`)
    let bb_pr1 = r#"{"id":1,"title":"BB 1","state":"OPEN","author":{"nickname":"a"},"destination":{"branch":{"name":"main"}},"source":{"branch":{"name":"b1"},"commit":{"hash":"aaa"}},"links":{"html":{"href":"https://bitbucket.org/acme/app/pull-requests/1"}}}"#;
    let bb_pr2 = r#"{"id":2,"title":"BB 2","state":"OPEN","author":{"nickname":"b"},"destination":{"branch":{"name":"main"}},"source":{"branch":{"name":"b2"},"commit":{"hash":"bbb"}},"links":{"html":{"href":"https://bitbucket.org/acme/app/pull-requests/2"}}}"#;
    let bb_server = MockServer::start(move |req| {
        match req.path.as_str() {
        p if p.starts_with("/2.0/repositories/acme/app/pullrequests?") && !p.contains("page=2") => (
            200,
            "application/json",
            format!(
                r#"{{"values":[{bb_pr1}],"next":"/2.0/repositories/acme/app/pullrequests?page=2"}}"#
            ),
        ),
        "/2.0/repositories/acme/app/pullrequests?page=2" => {
            (200, "application/json", format!(r#"{{"values":[{bb_pr2}]}}"#))
        }
        "/2.0/repositories/acme/app/pullrequests/1" => (200, "application/json", bb_pr1.to_owned()),
        p if p.starts_with("/2.0/repositories/acme/app/pullrequests/1/statuses")
            && !p.contains("page=2") =>
        {
            (
                200,
                "application/json",
                r#"{"values":[{"name":"s1","state":"SUCCESSFUL","url":"https://bb/1"}],"next":"/2.0/repositories/acme/app/pullrequests/1/statuses?page=2"}"#.to_owned(),
            )
        }
        "/2.0/repositories/acme/app/pullrequests/1/statuses?page=2" => (
            200,
            "application/json",
            r#"{"values":[{"name":"s2","state":"SUCCESSFUL","url":"https://bb/2"}]}"#.to_owned(),
        ),
        p if p.starts_with("/2.0/repositories/acme/app/pullrequests/1/comments")
            && !p.contains("page=2") =>
        {
            (
                200,
                "application/json",
                r#"{"values":[{"id":1,"user":{"nickname":"a"},"content":{"raw":"c1"},"created_on":"2026-01-01"}],"next":"/2.0/repositories/acme/app/pullrequests/1/comments?page=2"}"#.to_owned(),
            )
        }
        "/2.0/repositories/acme/app/pullrequests/1/comments?page=2" => (
            200,
            "application/json",
            r#"{"values":[{"id":2,"user":{"nickname":"b"},"content":{"raw":"c2"},"created_on":"2026-01-02"}]}"#.to_owned(),
        ),
        other => panic!("unexpected Bitbucket Cloud path: {other}"),
    }
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set("BITBUCKET_TOKEN", "bb-tok");
    env.set("ORD_FORGE_API_BASE", format!("{}/2.0", bb_server.base_url));
    env.set("ORD_DISABLE_GIT_PROXY", "1");

    let bb_target = ForgeTarget {
        kind: ForgeKind::Bitbucket,
        host: None,
        repo: "acme/app".to_owned(),
    };
    let bb = adapter_for(ForgeKind::Bitbucket);
    assert_eq!(
        bb.list(
            &bb_target,
            "open",
            200,
            &ListChangeRequestFilters::default()
        )
        .unwrap()
        .len(),
        2
    );
    assert_eq!(bb.checks(&bb_target, 1, false).unwrap().len(), 2);
    assert_eq!(bb.reviews(&bb_target, 1).unwrap().comments.len(), 2);

    // Bitbucket Data Center (`isLastPage` / `nextPageStart`)
    let dc_pr1 = r#"{"id":1,"version":1,"title":"DC 1","state":"OPEN","author":{"user":{"slug":"a"}},"toRef":{"displayId":"main"},"fromRef":{"displayId":"b1","latestCommit":"aaa"},"links":{"self":[{"href":"https://bb.corp/1"}]}}"#;
    let dc_pr2 = r#"{"id":2,"version":1,"title":"DC 2","state":"OPEN","author":{"user":{"slug":"b"}},"toRef":{"displayId":"main"},"fromRef":{"displayId":"b2","latestCommit":"bbb"},"links":{"self":[{"href":"https://bb.corp/2"}]}}"#;
    let dc_server = MockServer::start(move |req| {
        match req.path.as_str() {
        p if p.starts_with("/rest/api/1.0/projects/P/repos/r/pull-requests?")
            && !p.contains("start=1") =>
        {
            (
                200,
                "application/json",
                format!(r#"{{"values":[{dc_pr1}],"isLastPage":false,"nextPageStart":1}}"#),
            )
        }
        p if p.starts_with("/rest/api/1.0/projects/P/repos/r/pull-requests?")
            && p.contains("start=1") =>
        {
            (
                200,
                "application/json",
                format!(r#"{{"values":[{dc_pr2}],"isLastPage":true}}"#),
            )
        }
        "/rest/api/1.0/projects/P/repos/r/pull-requests/1" => {
            (200, "application/json", dc_pr1.to_owned())
        }
        p if p.starts_with("/rest/build-status/1.0/commits/aaa") && !p.contains("start=1") => (
            200,
            "application/json",
            r#"{"values":[{"name":"j1","state":"SUCCESSFUL","url":"https://j/1"}],"isLastPage":false,"nextPageStart":1}"#.to_owned(),
        ),
        p if p.starts_with("/rest/build-status/1.0/commits/aaa") && p.contains("start=1") => (
            200,
            "application/json",
            r#"{"values":[{"name":"j2","state":"SUCCESSFUL","url":"https://j/2"}],"isLastPage":true}"#.to_owned(),
        ),
        p if p.starts_with("/rest/api/1.0/projects/P/repos/r/pull-requests/1/activities")
            && !p.contains("start=1") =>
        {
            (
                200,
                "application/json",
                r#"{"values":[{"action":"COMMENTED","comment":{"id":1,"text":"a1","author":{"slug":"a"},"createdDate":1}}],"isLastPage":false,"nextPageStart":1}"#.to_owned(),
            )
        }
        p if p.starts_with("/rest/api/1.0/projects/P/repos/r/pull-requests/1/activities")
            && p.contains("start=1") =>
        {
            (
                200,
                "application/json",
                r#"{"values":[{"action":"COMMENTED","comment":{"id":2,"text":"a2","author":{"slug":"b"},"createdDate":2}}],"isLastPage":true}"#.to_owned(),
            )
        }
        other => panic!("unexpected Bitbucket DC path: {other}"),
    }
    });

    env.set("BITBUCKET_DC_TOKEN", "bbdc-tok");
    env.set("ORD_FORGE_API_BASE", &dc_server.base_url);
    let dc_target = ForgeTarget {
        kind: ForgeKind::BitbucketDataCenter,
        host: Some("bb.corp.example".to_owned()),
        repo: "P/r".to_owned(),
    };
    let dc = adapter_for(ForgeKind::BitbucketDataCenter);
    assert_eq!(
        dc.list(
            &dc_target,
            "open",
            200,
            &ListChangeRequestFilters::default()
        )
        .unwrap()
        .len(),
        2
    );
    assert_eq!(dc.checks(&dc_target, 1, false).unwrap().len(), 2);
    assert_eq!(dc.reviews(&dc_target, 1).unwrap().comments.len(), 2);
}

#[test]
fn gitea_forgejo_and_azure_devops_paginate_list_checks_and_reviews() {
    // Gitea / Forgejo
    let g_pr1 = r#"{"number":1,"title":"G1","state":"open","user":{"login":"a"},"base":{"ref":"main"},"head":{"ref":"b1","sha":"aaa"},"html_url":"https://gitea.example/acme/app/pulls/1"}"#;
    let g_pr2 = r#"{"number":2,"title":"G2","state":"open","user":{"login":"b"},"base":{"ref":"main"},"head":{"ref":"b2","sha":"bbb"},"html_url":"https://gitea.example/acme/app/pulls/2"}"#;
    let g_server = MockServer::start_with_headers(move |req| match req.path.as_str() {
        p if p.starts_with("/api/v1/repos/acme/app/pulls?") && !p.contains("page=2") => (
            200,
            vec![(
                "Link".to_owned(),
                r#"</api/v1/repos/acme/app/pulls?state=open&limit=50&page=2>; rel="next""#
                    .to_owned(),
            )],
            format!("[{g_pr1}]"),
        ),
        p if p.starts_with("/api/v1/repos/acme/app/pulls?") && p.contains("page=2") => {
            (200, vec![], format!("[{g_pr2}]"))
        }
        "/api/v1/repos/acme/app/pulls/1" => (200, vec![], g_pr1.to_owned()),
        p if p.starts_with("/api/v1/repos/acme/app/commits/aaa/statuses")
            && !p.contains("page=2") =>
        {
            (
                200,
                vec![("X-Next-Page".to_owned(), "2".to_owned())],
                r#"[{"context":"c1","status":"success","target_url":"https://ci/1"}]"#.to_owned(),
            )
        }
        p if p.starts_with("/api/v1/repos/acme/app/commits/aaa/statuses")
            && p.contains("page=2") =>
        {
            (
                200,
                vec![],
                r#"[{"context":"c2","status":"success","target_url":"https://ci/2"}]"#.to_owned(),
            )
        }
        p if p.starts_with("/api/v1/repos/acme/app/pulls/1/reviews") && !p.contains("page=2") => (
            200,
            vec![("X-Next-Page".to_owned(), "2".to_owned())],
            r#"[{"id":1,"user":{"login":"a"},"state":"APPROVED","body":"ok1"}]"#.to_owned(),
        ),
        p if p.starts_with("/api/v1/repos/acme/app/pulls/1/reviews") && p.contains("page=2") => (
            200,
            vec![],
            r#"[{"id":2,"user":{"login":"b"},"state":"COMMENT","body":"ok2"}]"#.to_owned(),
        ),
        "/api/v1/repos/acme/app/issues/1/comments" => (200, vec![], "[]".to_owned()),
        other => panic!("unexpected Gitea path: {other}"),
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set("GITEA_TOKEN", "tea-tok");
    env.set("FORGEJO_TOKEN", "tea-tok");
    env.set(
        "ORD_FORGE_API_BASE",
        format!("{}/api/v1", g_server.base_url),
    );
    env.set("ORD_DISABLE_GIT_PROXY", "1");

    for kind in [ForgeKind::Gitea, ForgeKind::Forgejo] {
        let target = ForgeTarget {
            kind,
            host: Some("gitea.example".to_owned()),
            repo: "acme/app".to_owned(),
        };
        let adapter = adapter_for(kind);
        assert_eq!(
            adapter
                .list(&target, "open", 200, &ListChangeRequestFilters::default())
                .unwrap()
                .len(),
            2
        );
        assert_eq!(adapter.checks(&target, 1, false).unwrap().len(), 2);
        assert_eq!(adapter.reviews(&target, 1).unwrap().reviews.len(), 2);
    }

    // Azure DevOps (`x-ms-continuationtoken`)
    let az_pr1 = r#"{"pullRequestId":1,"title":"AZ 1","status":"active","createdBy":{"uniqueName":"a@c.com"},"targetRefName":"refs/heads/main","sourceRefName":"refs/heads/b1","lastMergeSourceCommit":{"commitId":"aaa"},"url":"https://dev.azure.com/1"}"#;
    let az_pr2 = r#"{"pullRequestId":2,"title":"AZ 2","status":"active","createdBy":{"uniqueName":"b@c.com"},"targetRefName":"refs/heads/main","sourceRefName":"refs/heads/b2","lastMergeSourceCommit":{"commitId":"bbb"},"url":"https://dev.azure.com/2"}"#;
    let az_server = MockServer::start_with_headers(move |req| {
        match req.path.as_str() {
        p if p.contains("/pullrequests?") && !p.contains("continuationToken=tok2") => (
            200,
            vec![("x-ms-continuationtoken".to_owned(), "tok2".to_owned())],
            format!(r#"{{"value":[{az_pr1}]}}"#),
        ),
        p if p.contains("/pullrequests?") && p.contains("continuationToken=tok2") => {
            (200, vec![], format!(r#"{{"value":[{az_pr2}]}}"#))
        }
        p if p.contains("/statuses?") && !p.contains("continuationToken=st2") => (
            200,
            vec![("x-ms-continuationtoken".to_owned(), "st2".to_owned())],
            r#"{"value":[{"state":"succeeded","context":{"name":"b1"},"targetUrl":"https://az/1"}]}"#.to_owned(),
        ),
        p if p.contains("/statuses?") && p.contains("continuationToken=st2") => (
            200,
            vec![],
            r#"{"value":[{"state":"succeeded","context":{"name":"b2"},"targetUrl":"https://az/2"}]}"#.to_owned(),
        ),
        p if p.contains("/reviewers?") && !p.contains("continuationToken=rv2") => (
            200,
            vec![("x-ms-continuationtoken".to_owned(), "rv2".to_owned())],
            r#"{"value":[{"uniqueName":"a@c.com","vote":10}]}"#.to_owned(),
        ),
        p if p.contains("/reviewers?") && p.contains("continuationToken=rv2") => (
            200,
            vec![],
            r#"{"value":[{"uniqueName":"b@c.com","vote":10}]}"#.to_owned(),
        ),
        p if p.contains("/threads?") && !p.contains("continuationToken=th2") => (
            200,
            vec![("x-ms-continuationtoken".to_owned(), "th2".to_owned())],
            r#"{"value":[{"id":1,"status":"active","comments":[{"id":1,"author":{"uniqueName":"a@c.com"},"content":"m1","publishedDate":"2026-01-01"}]}]}"#.to_owned(),
        ),
        p if p.contains("/threads?") && p.contains("continuationToken=th2") => (
            200,
            vec![],
            r#"{"value":[{"id":2,"status":"active","comments":[{"id":2,"author":{"uniqueName":"b@c.com"},"content":"m2","publishedDate":"2026-01-02"}]}]}"#.to_owned(),
        ),
        other => panic!("unexpected Azure DevOps path: {other}"),
    }
    });

    env.set("AZURE_DEVOPS_EXT_PAT", "az-tok");
    env.set("ORD_FORGE_API_BASE", &az_server.base_url);
    let az_target = ForgeTarget {
        kind: ForgeKind::AzureDevOps,
        host: None,
        repo: "contoso/plat/core".to_owned(),
    };
    let az = adapter_for(ForgeKind::AzureDevOps);
    assert_eq!(
        az.list(
            &az_target,
            "open",
            200,
            &ListChangeRequestFilters::default()
        )
        .unwrap()
        .len(),
        2
    );
    assert_eq!(az.checks(&az_target, 1, false).unwrap().len(), 2);
    let az_fb = az.reviews(&az_target, 1).unwrap();
    assert_eq!(az_fb.reviews.len(), 2);
    assert_eq!(az_fb.comments.len(), 2);
}
