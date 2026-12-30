//! Unit tests for thread ID validation, GitHub/GitLab thread mutation planning,
//! check run/job ID extraction, and failed log truncation.

use crate::commands::pr::checks::truncate_log_output;
use crate::forge::github::parse::{extract_github_actions_ids, parse_pr_checks};
use crate::forge::github::GitHubAdapter;
use crate::forge::gitlab::GitLabAdapter;
use crate::forge::gitlab_reviews::{build_job_trace_args, extract_gitlab_job_id_from_url};
use crate::forge::{
    validate_numeric_id, validate_thread_id, ForgeAdapter, ForgeKind, ForgeTarget, PlannedForgeOp,
    ResolveThreadRequest, ThreadReplyRequest,
};

#[test]
fn validates_thread_and_numeric_ids_rejecting_injection() {
    assert!(validate_thread_id("PRRT_kwDOAbc123=").is_ok());
    assert!(validate_thread_id("6a9c1750b37f513a1a2b3c4d").is_ok());
    assert!(validate_thread_id("thread-1_a:b+c").is_ok());

    assert!(validate_thread_id("").is_err());
    assert!(validate_thread_id("--flag").is_err());
    assert!(validate_thread_id("../evil").is_err());
    assert!(validate_thread_id("id with space").is_err());
    assert!(validate_thread_id("id/slash").is_err());
    assert!(validate_thread_id("id?query=1").is_err());
    assert!(validate_thread_id("id\nnewline").is_err());

    assert!(validate_numeric_id("job", "123456").is_ok());
    assert!(validate_numeric_id("job", "0").is_err());
    assert!(validate_numeric_id("job", "").is_err());
    assert!(validate_numeric_id("job", "-12").is_err());
    assert!(validate_numeric_id("job", "12/34").is_err());
    assert!(validate_numeric_id("job", "12abc").is_err());
}

#[test]
fn plans_github_thread_reply_and_resolve_commands() {
    let target = ForgeTarget {
        kind: ForgeKind::GitHub,
        host: Some("ghe.corp.example".to_owned()),
        repo: "acme/widgets".to_owned(),
    };
    let reply = ThreadReplyRequest {
        number: 42,
        thread_id: "PRRT_kwDO123".to_owned(),
        body: "Fixed in latest revision.".to_owned(),
    };
    let reply_cmd = GitHubAdapter
        .plan_command(&target, PlannedForgeOp::ReplyThread(&reply))
        .unwrap();
    assert_eq!(reply_cmd.first().map(String::as_str), Some("gh"));
    assert_eq!(reply_cmd.get(1).map(String::as_str), Some("api"));
    assert_eq!(reply_cmd.get(2).map(String::as_str), Some("--hostname"));
    assert_eq!(
        reply_cmd.get(3).map(String::as_str),
        Some("ghe.corp.example")
    );
    assert_eq!(reply_cmd.get(4).map(String::as_str), Some("graphql"));
    assert!(reply_cmd
        .iter()
        .any(|arg| arg.contains("addPullRequestReviewThreadReply")));
    assert!(reply_cmd.iter().any(|arg| arg == "threadId=PRRT_kwDO123"));
    assert!(reply_cmd
        .iter()
        .any(|arg| arg == "body=Fixed in latest revision."));

    let resolve = ResolveThreadRequest {
        number: 42,
        thread_id: "PRRT_kwDO123".to_owned(),
        resolved: true,
    };
    let resolve_cmd = GitHubAdapter
        .plan_command(&target, PlannedForgeOp::ResolveThread(&resolve))
        .unwrap();
    assert!(resolve_cmd
        .iter()
        .any(|arg| arg.contains("resolveReviewThread")));
    assert!(resolve_cmd.iter().any(|arg| arg == "threadId=PRRT_kwDO123"));

    let unresolve = ResolveThreadRequest {
        number: 42,
        thread_id: "PRRT_kwDO123".to_owned(),
        resolved: false,
    };
    let unresolve_cmd = GitHubAdapter
        .plan_command(&target, PlannedForgeOp::ResolveThread(&unresolve))
        .unwrap();
    assert!(unresolve_cmd
        .iter()
        .any(|arg| arg.contains("unresolveReviewThread")));
}

#[test]
fn plans_gitlab_thread_reply_resolve_and_job_trace_commands() {
    let target = ForgeTarget {
        kind: ForgeKind::GitLab,
        host: Some("gitlab.corp.example".to_owned()),
        repo: "team/sub/app".to_owned(),
    };
    let reply = ThreadReplyRequest {
        number: 19,
        thread_id: "disc123abc".to_owned(),
        body: "Addressed!".to_owned(),
    };
    let reply_cmd = GitLabAdapter
        .plan_command(&target, PlannedForgeOp::ReplyThread(&reply))
        .unwrap();
    assert_eq!(
        reply_cmd,
        vec![
            "glab",
            "api",
            "--hostname",
            "gitlab.corp.example",
            "projects/team%2Fsub%2Fapp/merge_requests/19/discussions/disc123abc/notes",
            "--method",
            "POST",
            "-f",
            "body=Addressed!",
        ]
    );

    let resolve = ResolveThreadRequest {
        number: 19,
        thread_id: "disc123abc".to_owned(),
        resolved: true,
    };
    let resolve_cmd = GitLabAdapter
        .plan_command(&target, PlannedForgeOp::ResolveThread(&resolve))
        .unwrap();
    assert_eq!(
        resolve_cmd,
        vec![
            "glab",
            "api",
            "--hostname",
            "gitlab.corp.example",
            "projects/team%2Fsub%2Fapp/merge_requests/19/discussions/disc123abc",
            "--method",
            "PUT",
            "-F",
            "resolved=true",
        ]
    );

    let unresolve = ResolveThreadRequest {
        number: 19,
        thread_id: "disc123abc".to_owned(),
        resolved: false,
    };
    let unresolve_cmd = GitLabAdapter
        .plan_command(&target, PlannedForgeOp::ResolveThread(&unresolve))
        .unwrap();
    assert_eq!(
        unresolve_cmd.last().map(String::as_str),
        Some("resolved=false")
    );

    assert_eq!(
        build_job_trace_args(&target, "9001"),
        vec![
            "api",
            "--hostname",
            "gitlab.corp.example",
            "projects/team%2Fsub%2Fapp/jobs/9001/trace",
        ]
    );
}

#[test]
fn extracts_github_and_gitlab_check_run_and_job_ids() {
    assert_eq!(
        extract_github_actions_ids("https://github.com/acme/widgets/actions/runs/555/job/777"),
        (Some("555".to_owned()), Some("777".to_owned()))
    );
    assert_eq!(
        extract_github_actions_ids("https://github.com/acme/widgets/actions/runs/555?check=1"),
        (Some("555".to_owned()), None)
    );
    assert_eq!(
        extract_gitlab_job_id_from_url("https://gitlab.com/team/app/-/jobs/8889"),
        Some("8889".to_owned())
    );

    let parsed = parse_pr_checks(
        r#"[{"name":"ci/test","state":"FAILURE","bucket":"fail","link":"https://github.com/acme/widgets/actions/runs/555/job/777"}]"#,
    )
    .unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(
        parsed.first().and_then(|c| c.run_id.as_deref()),
        Some("555")
    );
    assert_eq!(
        parsed.first().and_then(|c| c.job_id.as_deref()),
        Some("777")
    );
}

#[test]
fn truncates_logs_on_utf8_char_boundaries_with_metadata() {
    let short = truncate_log_output("line 1\nline 2\n", 64);
    assert!(!short.truncated);
    assert_eq!(short.original_bytes, 14);
    assert_eq!(short.returned_bytes, 14);
    assert_eq!(short.content, "line 1\nline 2\n");

    // Multi-byte UTF-8 character 'é' (2 bytes) straddling the cap must not split mid-codepoint.
    let multi = truncate_log_output("abcédef", 4);
    assert!(multi.truncated);
    assert_eq!(multi.content, "abc");
    assert_eq!(multi.returned_bytes, 3);
    assert_eq!(multi.original_bytes, 8);
}
