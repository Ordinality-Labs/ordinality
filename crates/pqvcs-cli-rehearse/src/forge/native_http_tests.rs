//! Mock HTTP/1.1 integration tests for native forge transports across all 7 forges,
//! credential resolution, CLI fallback, Azure DevOps in-memory mutations, and token redaction.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use super::{
    adapter_for, CreateChangeRequest, EditChangeRequest, ForgeKind, ForgeTarget,
    ListChangeRequestFilters, MergeMethod, MergeOutcome, MergeRequestOptions, ResolveThreadRequest,
    ReviewAction, ReviewRequest, ThreadReplyRequest,
};

#[derive(Debug, Clone)]
pub(super) struct RecordedRequest {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) headers: BTreeMap<String, String>,
    pub(super) body: String,
}

pub(super) struct MockServer {
    pub(super) base_url: String,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockServer {
    pub(super) fn start<F>(handler: F) -> Self
    where
        F: Fn(&RecordedRequest) -> (u16, &'static str, String) + Send + Sync + 'static,
    {
        Self::start_with_headers(move |req| {
            let (status, content_type, body) = handler(req);
            (
                status,
                vec![("Content-Type".to_owned(), content_type.to_owned())],
                body,
            )
        })
    }

    pub(super) fn start_with_headers<F>(handler: F) -> Self
    where
        F: Fn(&RecordedRequest) -> (u16, Vec<(String, String)>, String) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock server");
        listener.set_nonblocking(true).expect("set nonblocking");
        let addr = listener.local_addr().expect("local addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let reqs_bg = Arc::clone(&requests);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        if let Some(req) = read_http_request(&mut stream) {
                            let (status, extra_headers, body) = handler(&req);
                            reqs_bg.lock().unwrap().push(req);
                            let mut resp = format!("HTTP/1.1 {status} OK\r\n");
                            for (k, v) in extra_headers {
                                resp.push_str(&format!("{k}: {v}\r\n"));
                            }
                            resp.push_str(&format!(
                                "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            ));
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            base_url: format!("http://{addr}"),
            requests,
            stop,
            handle: Some(handle),
        }
    }

    pub(super) fn recorded(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> Option<RecordedRequest> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();

    let mut headers = BTreeMap::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }
    let mut body_bytes = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body_bytes).ok()?;
    }
    let body = String::from_utf8_lossy(&body_bytes).into_owned();
    Some(RecordedRequest {
        method,
        path,
        headers,
        body,
    })
}

pub(super) fn test_approval() -> pqvcs_cli_runtime::RemoteActionApproval {
    pqvcs_cli_runtime::RunContext::without_directory(crate::term::Presentation::plain())
        .without_agent_credentials()
        .authorize_remote_action(None, "ord pr test", "unit test")
        .unwrap()
}

pub(super) fn clear_all_forge_tokens(env: &mut crate::env::EnvGuard) {
    for var in [
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GITLAB_TOKEN",
        "GL_TOKEN",
        "GITEA_TOKEN",
        "FORGEJO_TOKEN",
        "AZURE_DEVOPS_EXT_PAT",
        "AZDO_PAT",
        "BITBUCKET_TOKEN",
        "BITBUCKET_DC_TOKEN",
        "BITBUCKET_USERNAME",
        "BITBUCKET_APP_PASSWORD",
    ] {
        env.remove(var);
    }
    env.set("ORD_DISABLE_GIT_CREDENTIAL_HELPER", "1");
}

pub(super) fn exercise_full_lifecycle(target: &ForgeTarget, thread_id: &str) {
    let adapter = adapter_for(target.kind);
    let approval = test_approval();

    let created = adapter
        .create(
            target,
            &CreateChangeRequest {
                title: "Add native HTTP".to_owned(),
                body: "Body text".to_owned(),
                base_ref: "main".to_owned(),
                head_ref: "feat/http".to_owned(),
                ..Default::default()
            },
            &approval,
        )
        .expect("create");
    assert_eq!(created.number, 42);

    let listed = adapter
        .list(target, "open", 10, &ListChangeRequestFilters::default())
        .expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].number, 42);

    let viewed = adapter.view(target, 42).expect("view");
    assert_eq!(viewed.number, 42);
    assert_eq!(viewed.head_ref, "feat/http");

    let diff = adapter.diff(target, 42).expect("diff");
    assert!(diff.contains("diff --git"), "{diff}");

    let edited = adapter
        .edit(
            target,
            &EditChangeRequest {
                number: 42,
                title: Some("Updated title".to_owned()),
                body: Some("Updated body".to_owned()),
                ..Default::default()
            },
            &approval,
        )
        .expect("edit");
    assert_eq!(edited.number, 42);

    let checks = adapter.checks(target, 42, false).expect("checks");
    assert!(!checks.is_empty(), "expected at least one check");

    adapter
        .review(
            target,
            &ReviewRequest {
                number: 42,
                action: ReviewAction::Approve,
                body: Some("LGTM".to_owned()),
                path: None,
                line: None,
                comments: Vec::new(),
                reply_to: None,
                resolve: None,
                unresolve: None,
            },
            &approval,
        )
        .expect("review");

    let feedback = adapter.reviews(target, 42).expect("reviews");
    assert!(
        !feedback.reviews.is_empty()
            || !feedback.comments.is_empty()
            || !feedback.threads.is_empty(),
        "expected review feedback: {feedback:?}"
    );

    adapter
        .reply_thread(
            target,
            &ThreadReplyRequest {
                number: 42,
                thread_id: thread_id.to_owned(),
                body: "Fixed!".to_owned(),
            },
            &approval,
        )
        .expect("reply_thread");

    adapter
        .set_thread_resolved(
            target,
            &ResolveThreadRequest {
                number: 42,
                thread_id: thread_id.to_owned(),
                resolved: true,
            },
            &approval,
        )
        .expect("set_thread_resolved");

    adapter
        .merge(
            target,
            &MergeRequestOptions {
                number: 42,
                method: MergeMethod::Squash,
                delete_branch: false,
                auto: false,
                queue: false,
            },
            &approval,
        )
        .expect("merge");
}

#[test]
fn github_native_http_full_lifecycle() {
    let pr_json = r#"{"number":42,"title":"Add native HTTP","state":"open","draft":false,"user":{"login":"alice"},"base":{"ref":"main"},"head":{"ref":"feat/http","sha":"deadbeef"},"html_url":"https://github.com/acme/app/pull/42","body":"Body text"}"#;
    let server = MockServer::start(move |req| {
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer gh-secret-token")
        );
        match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/repos/acme/app/pulls") => (201, "application/json", pr_json.to_owned()),
            ("GET", p) if p.starts_with("/repos/acme/app/pulls?") => {
                (200, "application/json", format!("[{pr_json}]"))
            }
            ("GET", "/repos/acme/app/pulls/42") => {
                if req
                    .headers
                    .get("accept")
                    .is_some_and(|a| a.contains("v3.diff"))
                {
                    (200, "text/plain", "diff --git a/a b/a\n+hi\n".to_owned())
                } else {
                    (200, "application/json", pr_json.to_owned())
                }
            }
            ("PATCH", "/repos/acme/app/pulls/42") => (200, "application/json", pr_json.to_owned()),
            ("GET", p) if p.contains("/check-runs") => (
                200,
                "application/json",
                r#"{"check_runs":[{"id":10,"name":"ci","status":"completed","conclusion":"success","html_url":"https://github.com/acme/app/runs/10"}]}"#.to_owned(),
            ),
            ("GET", p) if p.ends_with("/status") => {
                (200, "application/json", r#"{"statuses":[]}"#.to_owned())
            }
            ("POST", "/repos/acme/app/pulls/42/reviews") => {
                (200, "application/json", r#"{"id":1}"#.to_owned())
            }
            ("GET", p) if p.starts_with("/repos/acme/app/pulls/42/reviews") => (
                200,
                "application/json",
                r#"[{"user":{"login":"bob"},"state":"APPROVED","body":"LGTM","submitted_at":"2026-01-01T00:00:00Z"}]"#.to_owned(),
            ),
            ("GET", p) if p.starts_with("/repos/acme/app/issues/42/comments") => {
                (200, "application/json", "[]".to_owned())
            }
            ("POST", "/graphql") => {
                if req.body.contains("reviewThreads") {
                    (
                        200,
                        "application/json",
                        r#"{"data":{"repository":{"pullRequest":{"reviewThreads":{"nodes":[]}}}}}"#
                            .to_owned(),
                    )
                } else {
                    (200, "application/json", r#"{"data":{"ok":true}}"#.to_owned())
                }
            }
            ("PUT", "/repos/acme/app/pulls/42/merge") => {
                (200, "application/json", r#"{"merged":true}"#.to_owned())
            }
            other => panic!("unexpected GitHub request: {other:?}"),
        }
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set("GITHUB_TOKEN", "gh-secret-token");
    env.set("ORD_FORGE_API_BASE", &server.base_url);

    let target = ForgeTarget {
        kind: ForgeKind::GitHub,
        host: None,
        repo: "acme/app".to_owned(),
    };
    exercise_full_lifecycle(&target, "PRRT_kwDO123");
    assert!(server.recorded().len() >= 10);
}

#[test]
fn gitlab_native_http_full_lifecycle() {
    let mr_json = r#"{"iid":42,"title":"Add native HTTP","state":"opened","draft":false,"author":{"username":"alice"},"target_branch":"main","source_branch":"feat/http","sha":"deadbeef","web_url":"https://gitlab.com/acme/app/-/merge_requests/42","description":"Body text","head_pipeline":{"id":99,"status":"success","web_url":"https://gitlab.com/acme/app/-/pipelines/99"}}"#;
    let server = MockServer::start(move |req| {
        assert_eq!(
            req.headers.get("private-token").map(String::as_str),
            Some("gl-secret-token")
        );
        match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/api/v4/projects/acme%2Fapp/merge_requests") => {
                (201, "application/json", mr_json.to_owned())
            }
            ("GET", p) if p.starts_with("/api/v4/projects/acme%2Fapp/merge_requests?") => {
                (200, "application/json", format!("[{mr_json}]"))
            }
            ("GET", "/api/v4/projects/acme%2Fapp/merge_requests/42") => {
                (200, "application/json", mr_json.to_owned())
            }
            ("GET", "/api/v4/projects/acme%2Fapp/merge_requests/42/changes") => (
                200,
                "application/json",
                r#"{"changes":[{"old_path":"a.rs","new_path":"a.rs","diff":"@@ -1 +1 @@\n+hi\n"}]}"#
                    .to_owned(),
            ),
            ("PUT", "/api/v4/projects/acme%2Fapp/merge_requests/42") => {
                (200, "application/json", mr_json.to_owned())
            }
            ("GET", "/api/v4/projects/acme%2Fapp/merge_requests/42/pipelines") => (
                200,
                "application/json",
                r#"[{"id":99,"status":"success","web_url":"https://gitlab.com/acme/app/-/pipelines/99"}]"#
                    .to_owned(),
            ),
            ("GET", p) if p.starts_with("/api/v4/projects/acme%2Fapp/pipelines/99/jobs") => (
                200,
                "application/json",
                r#"[{"id":7,"name":"test","status":"success","web_url":"https://gitlab.com/acme/app/-/jobs/7"}]"#.to_owned(),
            ),
            ("POST", "/api/v4/projects/acme%2Fapp/merge_requests/42/approve") => {
                (201, "application/json", r#"{"approved":true}"#.to_owned())
            }
            ("POST", "/api/v4/projects/acme%2Fapp/merge_requests/42/notes") => {
                (201, "application/json", r#"{"id":1}"#.to_owned())
            }
            ("GET", "/api/v4/projects/acme%2Fapp/merge_requests/42/approvals") => (
                200,
                "application/json",
                r#"{"approved":true,"approved_by":[{"user":{"username":"bob"}}]}"#.to_owned(),
            ),
            ("GET", p) if p.starts_with("/api/v4/projects/acme%2Fapp/merge_requests/42/discussions") => {
                (200, "application/json", "[]".to_owned())
            }
            ("POST", "/api/v4/projects/acme%2Fapp/merge_requests/42/discussions/disc1/notes") => {
                (201, "application/json", r#"{"id":2}"#.to_owned())
            }
            ("PUT", "/api/v4/projects/acme%2Fapp/merge_requests/42/discussions/disc1") => {
                (200, "application/json", r#"{"id":"disc1"}"#.to_owned())
            }
            ("PUT", "/api/v4/projects/acme%2Fapp/merge_requests/42/merge") => {
                (200, "application/json", mr_json.to_owned())
            }
            other => panic!("unexpected GitLab request: {other:?}"),
        }
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set("GITLAB_TOKEN", "gl-secret-token");
    env.set("ORD_FORGE_API_BASE", format!("{}/api/v4", server.base_url));

    let target = ForgeTarget {
        kind: ForgeKind::GitLab,
        host: None,
        repo: "acme/app".to_owned(),
    };
    exercise_full_lifecycle(&target, "disc1");
}

fn run_gitea_family_lifecycle(kind: ForgeKind, token_env: &str) {
    let pr_json = r#"{"number":42,"title":"Add native HTTP","state":"open","draft":false,"user":{"login":"alice"},"base":{"ref":"main"},"head":{"ref":"feat/http","sha":"deadbeef"},"html_url":"https://gitea.example/acme/app/pulls/42","body":"Body text"}"#;
    let server = MockServer::start(move |req| {
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("token tea-secret-token")
        );
        match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/api/v1/repos/acme/app/pulls") => {
                (201, "application/json", pr_json.to_owned())
            }
            ("GET", p) if p.starts_with("/api/v1/repos/acme/app/pulls?") => {
                (200, "application/json", format!("[{pr_json}]"))
            }
            ("GET", "/api/v1/repos/acme/app/pulls/42") => {
                (200, "application/json", pr_json.to_owned())
            }
            ("GET", "/api/v1/repos/acme/app/pulls/42.diff") => {
                (200, "text/plain", "diff --git a/a b/a\n+hi\n".to_owned())
            }
            ("PATCH", "/api/v1/repos/acme/app/pulls/42") => {
                (200, "application/json", pr_json.to_owned())
            }
            ("GET", "/api/v1/repos/acme/app/commits/deadbeef/statuses") => (
                200,
                "application/json",
                r#"[{"context":"ci/build","status":"success","target_url":"https://ci.example/1"}]"#
                    .to_owned(),
            ),
            ("POST", "/api/v1/repos/acme/app/pulls/42/reviews") => {
                (200, "application/json", r#"{"id":100}"#.to_owned())
            }
            ("GET", "/api/v1/repos/acme/app/pulls/42/reviews") => (
                200,
                "application/json",
                r#"[{"id":100,"user":{"login":"bob"},"state":"APPROVED","body":"LGTM","submitted_at":"2026-01-01T00:00:00Z"}]"#.to_owned(),
            ),
            ("GET", "/api/v1/repos/acme/app/pulls/42/reviews/100/comments") => {
                (200, "application/json", "[]".to_owned())
            }
            ("GET", "/api/v1/repos/acme/app/issues/42/comments") => {
                (200, "application/json", "[]".to_owned())
            }
            ("POST", "/api/v1/repos/acme/app/issues/42/comments") => {
                (201, "application/json", r#"{"id":5}"#.to_owned())
            }
            ("POST", "/api/v1/repos/acme/app/pulls/42/reviews/100/dismissals") => {
                (200, "application/json", r#"{"id":100}"#.to_owned())
            }
            ("POST", "/api/v1/repos/acme/app/pulls/42/merge") => {
                (200, "application/json", "{}".to_owned())
            }
            other => panic!("unexpected Gitea/Forgejo request: {other:?}"),
        }
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set(token_env, "tea-secret-token");
    env.set("ORD_FORGE_API_BASE", format!("{}/api/v1", server.base_url));

    let target = ForgeTarget {
        kind,
        host: Some("gitea.example".to_owned()),
        repo: "acme/app".to_owned(),
    };
    exercise_full_lifecycle(&target, "100");
}

#[test]
fn gitea_and_forgejo_native_http_full_lifecycle() {
    run_gitea_family_lifecycle(ForgeKind::Gitea, "GITEA_TOKEN");
    run_gitea_family_lifecycle(ForgeKind::Forgejo, "FORGEJO_TOKEN");
}

#[test]
fn azure_devops_native_http_full_lifecycle_without_temp_files() {
    let pr_json = r#"{"pullRequestId":42,"title":"Add native HTTP","status":"active","isDraft":false,"createdBy":{"uniqueName":"alice@contoso.com"},"targetRefName":"refs/heads/main","sourceRefName":"refs/heads/feat/http","lastMergeSourceCommit":{"commitId":"deadbeef"},"url":"https://dev.azure.com/contoso/plat/_git/core/pullrequest/42","description":"Body text","reviewers":[{"uniqueName":"bob@contoso.com","vote":10}]}"#;
    let server = MockServer::start(move |req| {
        assert!(
            req.headers
                .get("authorization")
                .is_some_and(|v| v.starts_with("Basic ")),
            "expected Basic auth header: {:?}",
            req.headers
        );
        match (req.method.as_str(), req.path.as_str()) {
            ("POST", p) if p.contains("/pullrequests?") && !p.contains("/42") => {
                (201, "application/json", pr_json.to_owned())
            }
            ("GET", p) if p.contains("/pullrequests?") => {
                (200, "application/json", format!(r#"{{"value":[{pr_json}]}}"#))
            }
            ("GET", p) if p.contains("/pullrequests/42?") => {
                (200, "application/json", pr_json.to_owned())
            }
            ("PATCH", p) if p.contains("/pullrequests/42?") => {
                (200, "application/json", pr_json.to_owned())
            }
            ("GET", p) if p.contains("/iterations?") => (
                200,
                "application/json",
                r#"{"value":[{"id":1,"sourceRefCommit":{"commitId":"deadbeef"}}]}"#.to_owned(),
            ),
            ("GET", p) if p.contains("/iterations/1/changes") => (
                200,
                "application/json",
                r#"{"changeEntries":[{"changeType":"edit","item":{"path":"/src/lib.rs"}}]}"#
                    .to_owned(),
            ),
            ("GET", p) if p.contains("/statuses?") => (
                200,
                "application/json",
                r#"{"value":[{"state":"succeeded","description":"CI","context":{"name":"build"},"targetUrl":"https://dev.azure.com/build/1"}]}"#.to_owned(),
            ),
            ("GET", p) if p.contains("/policy/evaluations") => {
                (200, "application/json", r#"{"value":[]}"#.to_owned())
            }
            ("GET", p) if p.contains("/_apis/connectionData") => (
                200,
                "application/json",
                r#"{"authenticatedUser":{"id":"user-123"}}"#.to_owned(),
            ),
            ("GET", p) if p.contains("/reviewers?") => (
                200,
                "application/json",
                r#"{"value":[{"uniqueName":"bob@contoso.com","vote":10}]}"#.to_owned(),
            ),
            ("PUT", p) if p.contains("/reviewers/") => {
                (200, "application/json", r#"{"vote":10}"#.to_owned())
            }
            ("POST", p) if p.contains("/threads?") => {
                (200, "application/json", r#"{"id":77}"#.to_owned())
            }
            ("GET", p) if p.contains("/threads?") => (
                200,
                "application/json",
                r#"{"value":[{"id":77,"status":"active","comments":[{"id":1,"author":{"uniqueName":"bob@contoso.com"},"content":"Nice","publishedDate":"2026-01-01T00:00:00Z"}]}]}"#.to_owned(),
            ),
            ("POST", p) if p.contains("/threads/77/comments") => {
                (200, "application/json", r#"{"id":2}"#.to_owned())
            }
            ("PATCH", p) if p.contains("/threads/77?") => {
                (200, "application/json", r#"{"id":77,"status":"fixed"}"#.to_owned())
            }
            other => panic!("unexpected Azure DevOps request: {other:?}"),
        }
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set("AZURE_DEVOPS_EXT_PAT", "azdo-pat-secret");
    env.set("ORD_FORGE_API_BASE", &server.base_url);

    let before_temp: Vec<_> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("ord-azdo-"))
        .collect();

    let target = ForgeTarget {
        kind: ForgeKind::AzureDevOps,
        host: None,
        repo: "contoso/plat/core".to_owned(),
    };
    exercise_full_lifecycle(&target, "77");

    let after_temp: Vec<_> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("ord-azdo-"))
        .collect();
    assert_eq!(
        before_temp, after_temp,
        "Azure DevOps must not create temp files"
    );
}

#[test]
fn native_http_merge_classifies_merged_queued_and_auto_merge_outcomes() {
    let server = MockServer::start(|req| match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/repos/acme/widgets/pulls/42") => (
            200,
            "application/json",
            r#"{"node_id":"PR_kwDO42"}"#.to_owned(),
        ),
        ("POST", "/graphql") => (
            200,
            "application/json",
            r#"{"data":{"enqueuePullRequest":{"mergeQueueEntry":{"id":"MQE_1"}}}}"#.to_owned(),
        ),
        ("PUT", "/repos/acme/widgets/pulls/42/merge") => {
            (200, "application/json", r#"{"merged":true}"#.to_owned())
        }
        ("PUT", "/repos/acme/widgets/pulls/43/merge") => {
            (200, "application/json", r#"{"merged":false}"#.to_owned())
        }
        ("PUT", "/projects/org%2Fwidgets/merge_requests/10/merge") => {
            (200, "application/json", r#"{"state":"merged"}"#.to_owned())
        }
        ("PUT", "/projects/org%2Fwidgets/merge_requests/11/merge") => {
            (200, "application/json", r#"{"state":"opened"}"#.to_owned())
        }
        other => panic!("unexpected merge outcome request: {other:?}"),
    });

    let mut env = crate::env::EnvGuard::new();
    clear_all_forge_tokens(&mut env);
    env.set("GITHUB_TOKEN", "ghp-test-token");
    env.set("GITLAB_TOKEN", "glpat-test-token");
    env.set("ORD_FORGE_API_BASE", &server.base_url);

    let approval = test_approval();
    let gh_target = ForgeTarget {
        kind: ForgeKind::GitHub,
        host: None,
        repo: "acme/widgets".to_owned(),
    };
    let gh = adapter_for(ForgeKind::GitHub);
    assert_eq!(
        gh.merge(
            &gh_target,
            &MergeRequestOptions {
                number: 42,
                method: MergeMethod::Squash,
                delete_branch: false,
                auto: false,
                queue: true,
            },
            &approval,
        )
        .unwrap(),
        MergeOutcome::Queued
    );
    assert_eq!(
        gh.merge(
            &gh_target,
            &MergeRequestOptions {
                number: 42,
                method: MergeMethod::Squash,
                delete_branch: false,
                auto: false,
                queue: false,
            },
            &approval,
        )
        .unwrap(),
        MergeOutcome::Merged
    );
    assert_eq!(
        gh.merge(
            &gh_target,
            &MergeRequestOptions {
                number: 43,
                method: MergeMethod::Squash,
                delete_branch: false,
                auto: true,
                queue: false,
            },
            &approval,
        )
        .unwrap(),
        MergeOutcome::AutoMergeScheduled
    );

    let gl_target = ForgeTarget {
        kind: ForgeKind::GitLab,
        host: None,
        repo: "org/widgets".to_owned(),
    };
    let gl = adapter_for(ForgeKind::GitLab);
    assert_eq!(
        gl.merge(
            &gl_target,
            &MergeRequestOptions {
                number: 10,
                method: MergeMethod::Squash,
                delete_branch: false,
                auto: false,
                queue: false,
            },
            &approval,
        )
        .unwrap(),
        MergeOutcome::Merged
    );
    assert_eq!(
        gl.merge(
            &gl_target,
            &MergeRequestOptions {
                number: 11,
                method: MergeMethod::Squash,
                delete_branch: false,
                auto: false,
                queue: true,
            },
            &approval,
        )
        .unwrap(),
        MergeOutcome::Queued
    );
    assert_eq!(
        gl.merge(
            &gl_target,
            &MergeRequestOptions {
                number: 11,
                method: MergeMethod::Squash,
                delete_branch: false,
                auto: true,
                queue: false,
            },
            &approval,
        )
        .unwrap(),
        MergeOutcome::AutoMergeScheduled
    );
}
