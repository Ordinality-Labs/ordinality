use super::azure::AzureDevOpsAdapter;
use super::azure_api::{
    build_log_content_args, build_logs_list_args, build_policy_list_args,
    build_pr_iteration_changes_args, build_pr_iterations_args, build_pr_statuses_args,
    build_pr_threads_list_args, build_reviewer_list_args, inline_thread_payload,
    reply_thread_payload, resolve_thread_payload, TempPayloadFile,
};
use super::azure_parse::{
    extract_build_id_from_url, parse_az_build_log_content, parse_az_iteration_changes_to_diff,
    parse_az_latest_build_log_id, parse_az_latest_iteration_id, parse_az_policy_checks_json,
    parse_az_pr_list_json, parse_az_pr_statuses_json, parse_az_reviews,
};
use super::{
    CreateChangeRequest, ForgeAdapter, ForgeCapabilities, ForgeKind, ForgeTarget, MergeMethod,
    MergeRequestOptions, PlannedForgeOp, ResolveThreadRequest, ReviewAction, ReviewRequest,
    ThreadReplyRequest,
};

fn sample_target() -> ForgeTarget {
    ForgeTarget {
        kind: ForgeKind::AzureDevOps,
        host: None,
        repo: "contoso/platform/core".to_owned(),
    }
}

#[test]
fn plans_az_commands_and_enforces_capabilities() {
    let target = sample_target();
    assert_eq!(
        AzureDevOpsAdapter.capabilities(),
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

    let create = CreateChangeRequest {
        title: "Add AzDO".to_owned(),
        body: "Details".to_owned(),
        base_ref: "main".to_owned(),
        head_ref: "feat/az".to_owned(),
        draft: true,
        reviewers: vec!["alice@contoso.com".to_owned()],
        web: true,
        ..CreateChangeRequest::default()
    };
    assert_eq!(
        AzureDevOpsAdapter
            .plan_command(&target, PlannedForgeOp::Create(&create))
            .unwrap(),
        vec![
            "az",
            "repos",
            "pr",
            "create",
            "--org",
            "https://dev.azure.com/contoso",
            "--project",
            "platform",
            "--repository",
            "core",
            "--source-branch",
            "feat/az",
            "--target-branch",
            "main",
            "--title",
            "Add AzDO",
            "--description",
            "Details",
            "--output",
            "json",
            "--draft",
            "true",
            "--reviewers",
            "alice@contoso.com",
            "--open"
        ]
    );

    let merge = MergeRequestOptions {
        number: 99,
        method: MergeMethod::Squash,
        delete_branch: true,
        auto: true,
        queue: false,
    };
    assert_eq!(
        AzureDevOpsAdapter
            .plan_command(&target, PlannedForgeOp::Merge(&merge))
            .unwrap(),
        vec![
            "az",
            "repos",
            "pr",
            "update",
            "--id",
            "99",
            "--org",
            "https://dev.azure.com/contoso",
            "--output",
            "json",
            "--auto-complete",
            "true",
            "--squash",
            "true",
            "--delete-source-branch",
            "true"
        ]
    );

    let reply = ThreadReplyRequest {
        number: 99,
        thread_id: "17".to_owned(),
        body: "Fixed!".to_owned(),
    };
    let reply_cmd = AzureDevOpsAdapter
        .plan_command(&target, PlannedForgeOp::ReplyThread(&reply))
        .unwrap();
    assert!(reply_cmd.contains(&"devops".to_owned()), "{reply_cmd:?}");
    assert!(reply_cmd.contains(&"invoke".to_owned()), "{reply_cmd:?}");
    assert!(
        reply_cmd.contains(&"pullRequestThreadComments".to_owned()),
        "{reply_cmd:?}"
    );
    assert!(reply_cmd.contains(&"POST".to_owned()), "{reply_cmd:?}");
    assert!(!reply_cmd.contains(&"show".to_owned()), "{reply_cmd:?}");

    let resolve = ResolveThreadRequest {
        number: 99,
        thread_id: "17".to_owned(),
        resolved: true,
    };
    let resolve_cmd = AzureDevOpsAdapter
        .plan_command(&target, PlannedForgeOp::ResolveThread(&resolve))
        .unwrap();
    assert!(
        resolve_cmd.contains(&"pullRequestThreads".to_owned()),
        "{resolve_cmd:?}"
    );
    assert!(resolve_cmd.contains(&"PATCH".to_owned()), "{resolve_cmd:?}");
    assert!(!resolve_cmd.contains(&"show".to_owned()), "{resolve_cmd:?}");

    let inline_review = ReviewRequest {
        number: 99,
        action: ReviewAction::Comment,
        body: Some("Nit".to_owned()),
        path: Some("src/lib.rs".to_owned()),
        line: Some(12),
        reply_to: None,
        resolve: None,
        unresolve: None,
    };
    let inline_cmd = AzureDevOpsAdapter
        .plan_command(&target, PlannedForgeOp::Review(&inline_review))
        .unwrap();
    assert!(
        inline_cmd.contains(&"pullRequestThreads".to_owned()),
        "{inline_cmd:?}"
    );
    assert!(inline_cmd.contains(&"POST".to_owned()), "{inline_cmd:?}");

    let queue_merge = MergeRequestOptions {
        queue: true,
        ..merge
    };
    let queue_plan_err = AzureDevOpsAdapter
        .plan_command(&target, PlannedForgeOp::Merge(&queue_merge))
        .unwrap_err();
    assert!(
        queue_plan_err.to_string().contains("merge queue"),
        "{queue_plan_err}"
    );
    let invalid_target = ForgeTarget {
        kind: ForgeKind::AzureDevOps,
        host: None,
        repo: "missing-repo-segment/only-two".to_owned(),
    };
    let invalid_err = AzureDevOpsAdapter
        .plan_command(&invalid_target, PlannedForgeOp::Create(&create))
        .unwrap_err();
    assert!(
        invalid_err.to_string().contains("ORG/PROJECT/REPO"),
        "{invalid_err}"
    );
    let approval =
        pqvcs_cli_runtime::RunContext::without_directory(crate::term::Presentation::plain())
            .without_agent_credentials()
            .authorize_remote_action(None, "ord pr merge", "test")
            .unwrap();
    let err = AzureDevOpsAdapter
        .merge(&target, &queue_merge, &approval)
        .unwrap_err();
    assert!(err.to_string().contains("merge queue"), "{err}");
}

#[test]
fn builds_az_invoke_and_subcommand_args_for_checks_reviews_diff_and_logs() {
    let target = sample_target();
    let policy_args = build_policy_list_args(&target, 42).unwrap();
    assert_eq!(
        policy_args,
        vec![
            "repos",
            "pr",
            "policy",
            "list",
            "--id",
            "42",
            "--org",
            "https://dev.azure.com/contoso",
            "--output",
            "json"
        ]
    );
    let status_args = build_pr_statuses_args(&target, 42).unwrap();
    assert!(status_args.contains(&"pullRequestStatuses".to_owned()));
    assert!(status_args.contains(&"pullRequestId=42".to_owned()));

    let reviewer_args = build_reviewer_list_args(&target, 42).unwrap();
    assert_eq!(
        reviewer_args,
        vec![
            "repos",
            "pr",
            "reviewer",
            "list",
            "--id",
            "42",
            "--org",
            "https://dev.azure.com/contoso",
            "--output",
            "json"
        ]
    );
    let threads_args = build_pr_threads_list_args(&target, 42).unwrap();
    assert!(threads_args.contains(&"pullRequestThreads".to_owned()));

    let iter_args = build_pr_iterations_args(&target, 42).unwrap();
    assert!(iter_args.contains(&"pullRequestIterations".to_owned()));
    let changes_args = build_pr_iteration_changes_args(&target, 42, 3).unwrap();
    assert!(changes_args.contains(&"pullRequestIterationChanges".to_owned()));
    assert!(changes_args.contains(&"iterationId=3".to_owned()));

    let logs_list = build_logs_list_args(&target, "555").unwrap();
    assert!(logs_list.contains(&"build".to_owned()));
    assert!(logs_list.contains(&"buildId=555".to_owned()));
    let log_content = build_log_content_args(&target, "555", 9).unwrap();
    assert!(log_content.contains(&"logId=9".to_owned()));

    assert!(reply_thread_payload("hello \"world\"").contains(r#"\"world\""#));
    assert_eq!(resolve_thread_payload(true), r#"{"status":"fixed"}"#);
    assert_eq!(resolve_thread_payload(false), r#"{"status":"active"}"#);
    let inline = inline_thread_payload("src/main.rs", 14, "Check this");
    assert!(inline.contains(r#""filePath":"/src/main.rs""#), "{inline}");
    assert!(inline.contains(r#""line":14"#), "{inline}");
}

#[test]
fn parses_az_pr_list_and_view_json() {
    let json = r#"[{"pullRequestId":42,"title":"Ship it","status":"active","createdBy":{"uniqueName":"alice@contoso.com"},"targetRefName":"refs/heads/main","sourceRefName":"refs/heads/feat/x","lastMergeSourceCommit":{"commitId":"DEADBE"},"url":"https://dev.azure.com/contoso/platform/_git/core/pullrequest/42","description":"Body","isDraft":true}]"#;
    let items = parse_az_pr_list_json(json).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].number, 42);
    assert_eq!(items[0].state, "OPEN");
    assert_eq!(items[0].base_ref, "main");
    assert_eq!(items[0].head_ref, "feat/x");
    assert_eq!(items[0].head_oid, "deadbe");
}

#[test]
fn parses_az_policy_checks_and_statuses_json() {
    let policies = r#"[
        {"evaluationId":"e1","status":"approved","configuration":{"isBlocking":true,"settings":{"displayName":"CI Build"},"type":{"displayName":"Build"}},"context":{"buildId":901},"url":"https://dev.azure.com/contoso/platform/_build/results?buildId=901"},
        {"evaluationId":"e2","status":"rejected","configuration":{"isBlocking":false,"type":{"displayName":"Optional Lint"}},"context":{"buildId":902}}
    ]"#;
    let parsed_policies = parse_az_policy_checks_json(policies).unwrap();
    assert_eq!(parsed_policies.len(), 2);
    assert_eq!(parsed_policies[0].name, "CI Build");
    assert_eq!(parsed_policies[0].bucket, "pass");
    assert_eq!(parsed_policies[0].required, Some(true));
    assert_eq!(parsed_policies[0].run_id.as_deref(), Some("901"));
    assert_eq!(parsed_policies[1].name, "Optional Lint");
    assert_eq!(parsed_policies[1].bucket, "fail");
    assert_eq!(parsed_policies[1].required, Some(false));

    let statuses = r#"{"value":[{"state":"succeeded","context":{"genre":"ci","name":"unit"},"targetUrl":"https://dev.azure.com/contoso/platform/_build/results?buildId=777&view=logs"}]}"#;
    let parsed_statuses = parse_az_pr_statuses_json(statuses).unwrap();
    assert_eq!(parsed_statuses.len(), 1);
    assert_eq!(parsed_statuses[0].name, "ci/unit");
    assert_eq!(parsed_statuses[0].bucket, "pass");
    assert_eq!(parsed_statuses[0].run_id.as_deref(), Some("777"));
    assert_eq!(
        extract_build_id_from_url("https://dev.azure.com/c/p/_build/results?buildId=777#log"),
        Some("777".to_owned())
    );
}

#[test]
fn parses_az_reviewers_and_threads_json() {
    let reviewers = r#"[
        {"uniqueName":"alice@contoso.com","vote":10,"isRequired":true},
        {"uniqueName":"bob@contoso.com","vote":0,"isRequired":false}
    ]"#;
    let threads = r#"{"value":[
        {"id":10,"status":"active","threadContext":{"filePath":"/src/lib.rs","rightFileStart":{"line":25}},"comments":[{"id":1,"author":{"uniqueName":"alice@contoso.com"},"content":"Use saturating_add","publishedDate":"2026-01-01T00:00:00Z","commentType":"text"}]},
        {"id":11,"status":"fixed","threadContext":{"filePath":"/src/a.rs","rightFileStart":{"line":4}},"comments":[{"id":2,"author":{"uniqueName":"bob@contoso.com"},"content":"Looks good","publishedDate":"2026-01-01T00:01:00Z","commentType":"text"}]},
        {"id":12,"status":"active","threadContext":null,"comments":[{"id":3,"author":{"uniqueName":"alice@contoso.com"},"content":"Top-level note","publishedDate":"2026-01-01T00:02:00Z","commentType":"text"},{"id":4,"author":{"uniqueName":"sys"},"content":"System event","commentType":"system"}]}
    ]}"#;
    let feedback = parse_az_reviews(reviewers, threads).unwrap();
    assert_eq!(feedback.review_decision.as_deref(), Some("APPROVED"));
    assert_eq!(feedback.reviews.len(), 2);
    assert_eq!(feedback.comments.len(), 1);
    assert_eq!(feedback.comments[0].body, "Top-level note");
    assert_eq!(feedback.threads.len(), 2);
    assert_eq!(feedback.threads[0].path, "src/a.rs");
    assert!(feedback.threads[0].is_resolved);
    assert_eq!(feedback.threads[1].path, "src/lib.rs");
    assert_eq!(feedback.threads[1].line, Some(25));
    assert!(!feedback.threads[1].is_resolved);
    assert_eq!(feedback.threads[1].id.as_deref(), Some("10"));
}

#[test]
fn parses_az_iterations_diff_and_build_logs() {
    let iters = r#"{"value":[{"id":1},{"id":3},{"id":2}]}"#;
    assert_eq!(parse_az_latest_iteration_id(iters).unwrap(), 3);

    let changes = r#"{"changeEntries":[{"changeType":"add","item":{"path":"/src/new.rs"}},{"changeType":"edit","item":{"path":"/src/lib.rs"}}]}"#;
    let diff = parse_az_iteration_changes_to_diff(changes).unwrap();
    assert!(
        diff.contains("diff --git a/src/new.rs b/src/new.rs"),
        "{diff}"
    );
    assert!(diff.contains("--- /dev/null"), "{diff}");
    assert!(
        diff.contains("diff --git a/src/lib.rs b/src/lib.rs"),
        "{diff}"
    );

    let logs_list = r#"{"value":[{"id":4},{"id":12},{"id":8}]}"#;
    assert_eq!(parse_az_latest_build_log_id(logs_list).unwrap(), 12);

    let log_json = r#"{"value":["line 1","error: test failed"]}"#;
    assert_eq!(
        parse_az_build_log_content(log_json).unwrap(),
        "line 1\nerror: test failed\n"
    );
}

#[test]
fn temp_payload_file_uses_private_randomized_dir_and_cleans_up_on_drop() {
    let first_body = r#"{"comments":[{"content":"first"}]}"#;
    let second_body = r#"{"comments":[{"content":"second"}]}"#;

    let first = TempPayloadFile::create(first_body).unwrap();
    let second = TempPayloadFile::create(second_body).unwrap();

    let first_path = std::path::PathBuf::from(first.as_str());
    let second_path = std::path::PathBuf::from(second.as_str());
    let first_dir = first_path.parent().unwrap().to_path_buf();
    let second_dir = second_path.parent().unwrap().to_path_buf();

    assert_eq!(first_path.file_name().unwrap(), "payload.json");
    assert_eq!(second_path.file_name().unwrap(), "payload.json");
    assert_ne!(first_dir, second_dir);
    assert_ne!(first_path, second_path);

    let pid_prefix = format!("ord-az-payload-{}-", std::process::id());
    let first_dir_name = first_dir.file_name().unwrap().to_string_lossy();
    let second_dir_name = second_dir.file_name().unwrap().to_string_lossy();
    assert!(first_dir_name.starts_with(&pid_prefix), "{first_dir_name}");
    assert!(
        second_dir_name.starts_with(&pid_prefix),
        "{second_dir_name}"
    );
    assert_eq!(first_dir_name.len(), pid_prefix.len() + 32);
    assert_eq!(second_dir_name.len(), pid_prefix.len() + 32);

    assert_eq!(std::fs::read_to_string(&first_path).unwrap(), first_body);
    assert_eq!(std::fs::read_to_string(&second_path).unwrap(), second_body);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let first_dir_mode = std::fs::metadata(&first_dir).unwrap().permissions().mode() & 0o777;
        let first_file_mode = std::fs::metadata(&first_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(first_dir_mode, 0o700);
        assert_eq!(first_file_mode, 0o600);
    }

    drop(first);
    assert!(!first_path.exists());
    assert!(!first_dir.exists());
    assert!(second_path.exists());
    assert!(second_dir.exists());

    drop(second);
    assert!(!second_path.exists());
    assert!(!second_dir.exists());
}

#[cfg(unix)]
#[test]
fn temp_payload_file_does_not_follow_predictable_symlink() {
    use std::os::unix::fs::symlink;

    struct CleanupFile(std::path::PathBuf);
    impl Drop for CleanupFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    struct CleanupDir(std::path::PathBuf);
    impl Drop for CleanupDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let pid = std::process::id();
    let canary_dir =
        std::env::temp_dir().join(format!("ord-az-canary-{pid}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&canary_dir);
    std::fs::create_dir_all(&canary_dir).unwrap();
    let _canary_dir_guard = CleanupDir(canary_dir.clone());

    let canary_file = canary_dir.join("canary.txt");
    std::fs::write(&canary_file, "ORIGINAL_CANARY_CONTENT").unwrap();

    let predictable_link = std::env::temp_dir().join(format!("ord-az-payload-{pid}-0.json"));
    let _ = std::fs::remove_file(&predictable_link);
    symlink(&canary_file, &predictable_link).unwrap();
    let _link_guard = CleanupFile(predictable_link.clone());

    let payload = TempPayloadFile::create("CANARY_OVERWRITE_MARKER").unwrap();
    let payload_path = std::path::PathBuf::from(payload.as_str());

    assert_ne!(payload_path, predictable_link);
    assert_eq!(
        std::fs::read_to_string(&canary_file).unwrap(),
        "ORIGINAL_CANARY_CONTENT"
    );
    assert_eq!(
        std::fs::read_to_string(&payload_path).unwrap(),
        "CANARY_OVERWRITE_MARKER"
    );
}
