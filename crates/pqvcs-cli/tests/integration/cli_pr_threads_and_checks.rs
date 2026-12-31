//! End-to-end integration tests for `ord pr comments` thread/comment IDs,
//! `ord pr reply`, `ord pr resolve-thread [--undo]`, and `ord pr checks`
//! (`--watch`, `--stack`, `--failed-logs`, `--max-log-bytes`) across GitHub and GitLab.

#[cfg(unix)]
mod unix_pr_threads_and_checks_tests {
    use std::ffi::OsStr;
    use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use pqvcs_cli_test_support::forge::{mock_forge_commands, ForgeCommandOutput};
    use pqvcs_cli_test_support::git::{
        colocated_with_remote, colocated_with_two_branch_stack_bare_origin, git_ok,
        run_ord_in_process_with_env,
    };
    use pqvcs_cli_test_support::{stdout, OrdHarness};

    fn run_ord_with_env(
        ord: &OrdHarness,
        args: &[&str],
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> std::process::Output {
        run_ord_in_process_with_env(ord, &ord.work(), args, extra_env)
    }

    #[test]
    fn cli_pr_comments_emits_thread_and_comment_ids_for_github_and_gitlab() {
        // GitHub
        let gh_ord = colocated_with_remote("pr-thread-ids-gh", "git@github.com:acme/widgets.git");
        {
            let _forge = mock_forge_commands(|tool, args| {
                assert_eq!(tool, "gh");
                match (
                    args.first().map(String::as_str),
                    args.get(1).map(String::as_str),
                ) {
                    (Some("pr"), Some("view")) => ForgeCommandOutput::ok(
                        r#"{"reviewDecision":"COMMENTED","reviews":[],"comments":[]}"#,
                    ),
                    (Some("api"), Some("graphql")) => ForgeCommandOutput::ok(
                        r#"{"data":{"repository":{"pullRequest":{"reviewThreads":{"nodes":[{"id":"PRRT_kwDO_abc","isResolved":false,"path":"src/lib.rs","line":42,"comments":{"nodes":[{"id":"PRRC_kwDO_123","author":{"login":"alice"},"body":"Handle empty slice","createdAt":"2026-12-20T10:02:00Z"}]}}]}}}}}"#,
                    ),
                    _ => ForgeCommandOutput::err(
                        1,
                        format!("unexpected gh args: {}", args.join(" ")),
                    ),
                }
            });

            let gh_json_out = run_ord_with_env(&gh_ord, &["pr", "comments", "42", "--json"], &[]);
            assert!(gh_json_out.status.success(), "{gh_json_out:?}");
            let gh_json = stdout(&gh_json_out);
            assert!(gh_json.contains("\"id\":\"PRRT_kwDO_abc\""), "{gh_json}");
            assert!(gh_json.contains("\"id\":\"PRRC_kwDO_123\""), "{gh_json}");

            let gh_human_out = run_ord_with_env(&gh_ord, &["pr", "comments", "42"], &[]);
            assert!(gh_human_out.status.success(), "{gh_human_out:?}");
            let gh_human = stdout(&gh_human_out);
            assert!(gh_human.contains("(id: PRRT_kwDO_abc)"), "{gh_human}");
        }

        // GitLab
        let gl_ord = colocated_with_remote("pr-thread-ids-gl", "git@gitlab.com:acme/widgets.git");
        let _forge = mock_forge_commands(|tool, args| {
            assert_eq!(tool, "glab");
            match (
                args.first().map(String::as_str),
                args.get(1).map(String::as_str),
            ) {
                (Some("api"), Some(endpoint)) if endpoint.ends_with("/approvals") => {
                    ForgeCommandOutput::ok(
                        r#"{"approved":true,"approved_by":[{"user":{"username":"bob"}}]}"#,
                    )
                }
                (Some("api"), Some(endpoint)) if endpoint.ends_with("/discussions") => {
                    ForgeCommandOutput::ok(
                        r#"[{"id":"disc-abc123","notes":[{"id":501,"author":{"username":"alice"},"body":"Check nil case","created_at":"2026-12-20T10:00:00Z","system":false,"resolvable":true,"resolved":false,"position":{"new_path":"src/main.rs","new_line":17}}]}]"#,
                    )
                }
                _ => {
                    ForgeCommandOutput::err(1, format!("unexpected glab args: {}", args.join(" ")))
                }
            }
        });

        let gl_json_out = run_ord_with_env(&gl_ord, &["pr", "comments", "99", "--json"], &[]);
        assert!(gl_json_out.status.success(), "{gl_json_out:?}");
        let gl_json = stdout(&gl_json_out);
        assert!(gl_json.contains("\"id\":\"disc-abc123\""), "{gl_json}");
        assert!(gl_json.contains("\"id\":\"501\""), "{gl_json}");

        let gl_human_out = run_ord_with_env(&gl_ord, &["pr", "comments", "99"], &[]);
        assert!(gl_human_out.status.success(), "{gl_human_out:?}");
        let gl_human = stdout(&gl_human_out);
        assert!(gl_human.contains("(id: disc-abc123)"), "{gl_human}");
    }

    #[test]
    fn cli_pr_reply_and_resolve_thread_work_for_github_and_gitlab() {
        // GitHub
        let gh_ord = colocated_with_remote("pr-threads-gh", "git@github.com:acme/widgets.git");
        let gh_calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        {
            let calls_hook = Arc::clone(&gh_calls);
            let _forge = mock_forge_commands(move |tool, args| {
                assert_eq!(tool, "gh");
                calls_hook.lock().unwrap().push(args.join(" "));
                if (
                    args.first().map(String::as_str),
                    args.get(1).map(String::as_str),
                ) == (Some("api"), Some("graphql"))
                {
                    return ForgeCommandOutput::ok(r#"{"data":{"ok":true}}"#);
                }
                ForgeCommandOutput::err(1, format!("unexpected gh args: {}", args.join(" ")))
            });

            // 1. Dry-run reply must not invoke fake gh.
            let gh_reply_dry = run_ord_with_env(
                &gh_ord,
                &[
                    "pr",
                    "reply",
                    "42",
                    "--thread",
                    "PRRT_kwDO_abc",
                    "--body",
                    "Fixed",
                    "--dry-run",
                    "--json",
                ],
                &[],
            );
            assert!(gh_reply_dry.status.success(), "{gh_reply_dry:?}");
            let gh_reply_dry_json = stdout(&gh_reply_dry);
            assert!(
                gh_reply_dry_json.contains("\"dry_run\":true"),
                "{gh_reply_dry_json}"
            );
            assert!(
                gh_reply_dry_json.contains("addPullRequestReviewThreadReply"),
                "{gh_reply_dry_json}"
            );
            assert!(gh_calls.lock().unwrap().is_empty());

            // 2. Live reply
            let gh_reply = run_ord_with_env(
                &gh_ord,
                &[
                    "pr",
                    "reply",
                    "42",
                    "--thread",
                    "PRRT_kwDO_abc",
                    "--body",
                    "Fixed",
                    "--json",
                ],
                &[],
            );
            assert!(gh_reply.status.success(), "{gh_reply:?}");
            let gh_reply_json = stdout(&gh_reply);
            assert!(
                gh_reply_json.contains("\"thread_id\":\"PRRT_kwDO_abc\""),
                "{gh_reply_json}"
            );
            assert!(
                gh_reply_json.contains("\"dry_run\":false"),
                "{gh_reply_json}"
            );

            // 3. Resolve and unresolve (--undo)
            let gh_resolve = run_ord_with_env(
                &gh_ord,
                &[
                    "pr",
                    "resolve-thread",
                    "42",
                    "--thread",
                    "PRRT_kwDO_abc",
                    "--json",
                ],
                &[],
            );
            assert!(gh_resolve.status.success(), "{gh_resolve:?}");
            assert!(stdout(&gh_resolve).contains("\"resolved\":true"));

            let gh_unresolve = run_ord_with_env(
                &gh_ord,
                &[
                    "pr",
                    "resolve-thread",
                    "42",
                    "--thread",
                    "PRRT_kwDO_abc",
                    "--undo",
                    "--json",
                ],
                &[],
            );
            assert!(gh_unresolve.status.success(), "{gh_unresolve:?}");
            assert!(stdout(&gh_unresolve).contains("\"resolved\":false"));
        }

        let gh_log = gh_calls.lock().unwrap().join("\n");
        assert!(
            gh_log.contains("addPullRequestReviewThreadReply"),
            "{gh_log}"
        );
        assert!(gh_log.contains("resolveReviewThread"), "{gh_log}");
        assert!(gh_log.contains("unresolveReviewThread"), "{gh_log}");

        // GitLab
        let gl_ord = colocated_with_remote("pr-threads-gl", "git@gitlab.com:acme/widgets.git");
        let gl_calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        {
            let calls_hook = Arc::clone(&gl_calls);
            let _forge = mock_forge_commands(move |tool, args| {
                assert_eq!(tool, "glab");
                calls_hook.lock().unwrap().push(args.join(" "));
                if args.first().map(String::as_str) == Some("api") {
                    return ForgeCommandOutput::ok("{}\n");
                }
                ForgeCommandOutput::err(1, format!("unexpected glab args: {}", args.join(" ")))
            });

            let gl_reply_dry = run_ord_with_env(
                &gl_ord,
                &[
                    "pr",
                    "reply",
                    "99",
                    "--thread",
                    "disc-abc123",
                    "--body",
                    "Updated",
                    "--dry-run",
                    "--json",
                ],
                &[],
            );
            assert!(gl_reply_dry.status.success(), "{gl_reply_dry:?}");
            assert!(stdout(&gl_reply_dry).contains("discussions/disc-abc123/notes"));
            assert!(gl_calls.lock().unwrap().is_empty());

            let gl_reply = run_ord_with_env(
                &gl_ord,
                &[
                    "pr",
                    "reply",
                    "99",
                    "--thread",
                    "disc-abc123",
                    "--body",
                    "Updated",
                    "--json",
                ],
                &[],
            );
            assert!(gl_reply.status.success(), "{gl_reply:?}");

            let gl_resolve = run_ord_with_env(
                &gl_ord,
                &[
                    "pr",
                    "resolve-thread",
                    "99",
                    "--thread",
                    "disc-abc123",
                    "--json",
                ],
                &[],
            );
            assert!(gl_resolve.status.success(), "{gl_resolve:?}");
            assert!(stdout(&gl_resolve).contains("\"resolved\":true"));

            let gl_unresolve = run_ord_with_env(
                &gl_ord,
                &[
                    "pr",
                    "resolve-thread",
                    "99",
                    "--thread",
                    "disc-abc123",
                    "--undo",
                    "--json",
                ],
                &[],
            );
            assert!(gl_unresolve.status.success(), "{gl_unresolve:?}");
            assert!(stdout(&gl_unresolve).contains("\"resolved\":false"));
        }

        let gl_log = gl_calls.lock().unwrap().join("\n");
        assert!(
            gl_log.contains("discussions/disc-abc123/notes") && gl_log.contains("body=Updated"),
            "{gl_log}"
        );
        assert!(gl_log.contains("resolved=true"), "{gl_log}");
        assert!(gl_log.contains("resolved=false"), "{gl_log}");
    }

    #[test]
    fn cli_pr_checks_watch_handles_pass_fail_and_timeout_exit_codes() {
        const MODE_PASS: u8 = 0;
        const MODE_FAIL: u8 = 1;
        const MODE_TIMEOUT: u8 = 2;

        let ord = colocated_with_remote("pr-watch-gh", "git@github.com:acme/widgets.git");
        let counter = Arc::new(AtomicUsize::new(0));
        let mode = Arc::new(AtomicU8::new(MODE_PASS));
        let counter_hook = Arc::clone(&counter);
        let mode_hook = Arc::clone(&mode);
        let _forge = mock_forge_commands(move |tool, args| {
            assert_eq!(tool, "gh");
            let count = counter_hook.fetch_add(1, Ordering::SeqCst) + 1;
            let current_mode = mode_hook.load(Ordering::SeqCst);
            if (
                args.first().map(String::as_str),
                args.get(1).map(String::as_str),
            ) == (Some("pr"), Some("checks"))
            {
                if current_mode == MODE_TIMEOUT || count < 2 {
                    return ForgeCommandOutput::ok(
                        r#"[{"name":"ci/test","state":"IN_PROGRESS","bucket":"pending","link":"https://github.com/acme/widgets/actions/runs/7001/job/8001"}]"#,
                    );
                }
                if current_mode == MODE_PASS {
                    return ForgeCommandOutput::ok(
                        r#"[{"name":"ci/test","state":"SUCCESS","bucket":"pass","link":"https://github.com/acme/widgets/actions/runs/7001/job/8001"}]"#,
                    );
                }
                return ForgeCommandOutput::ok(
                    r#"[{"name":"ci/test","state":"FAILURE","bucket":"fail","link":"https://github.com/acme/widgets/actions/runs/7001/job/8001"}]"#,
                );
            }
            ForgeCommandOutput::err(1, format!("unexpected gh args: {}", args.join(" ")))
        });

        // 1. pending -> pass (exit 0)
        mode.store(MODE_PASS, Ordering::SeqCst);
        counter.store(0, Ordering::SeqCst);
        let pass_out = run_ord_with_env(
            &ord,
            &[
                "pr",
                "checks",
                "42",
                "--watch",
                "--interval",
                "1",
                "--timeout",
                "5",
                "--json",
            ],
            &[("ORD_TEST_PR_WATCH_INTERVAL_MS", Some(OsStr::new("10")))],
        );
        assert_eq!(pass_out.status.code(), Some(0), "{pass_out:?}");
        let pass_json = stdout(&pass_out);
        assert!(pass_json.contains("\"watched\":true"), "{pass_json}");
        assert!(pass_json.contains("\"timed_out\":false"), "{pass_json}");
        assert!(pass_json.contains("\"polls\":2"), "{pass_json}");

        // 2. pending -> fail (exit 1)
        mode.store(MODE_FAIL, Ordering::SeqCst);
        counter.store(0, Ordering::SeqCst);
        let fail_out = run_ord_with_env(
            &ord,
            &[
                "pr",
                "checks",
                "42",
                "--watch",
                "--interval",
                "1",
                "--timeout",
                "5",
                "--json",
            ],
            &[("ORD_TEST_PR_WATCH_INTERVAL_MS", Some(OsStr::new("10")))],
        );
        assert_eq!(fail_out.status.code(), Some(1), "{fail_out:?}");
        let fail_json = stdout(&fail_out);
        assert!(fail_json.contains("\"watched\":true"), "{fail_json}");
        assert!(fail_json.contains("\"timed_out\":false"), "{fail_json}");

        // 3. always pending -> timeout (exit 124)
        mode.store(MODE_TIMEOUT, Ordering::SeqCst);
        counter.store(0, Ordering::SeqCst);
        let timeout_out = run_ord_with_env(
            &ord,
            &[
                "pr",
                "checks",
                "42",
                "--watch",
                "--interval",
                "1",
                "--timeout",
                "1",
                "--json",
            ],
            &[
                ("ORD_TEST_PR_WATCH_INTERVAL_MS", Some(OsStr::new("10"))),
                ("ORD_TEST_PR_WATCH_TIMEOUT_MS", Some(OsStr::new("25"))),
            ],
        );
        assert_eq!(timeout_out.status.code(), Some(124), "{timeout_out:?}");
        let timeout_json = stdout(&timeout_out);
        assert!(timeout_json.contains("\"watched\":true"), "{timeout_json}");
        assert!(
            timeout_json.contains("\"timed_out\":true"),
            "{timeout_json}"
        );
    }

    #[test]
    fn cli_pr_checks_stack_and_failed_logs_work_for_github_and_gitlab() {
        // GitHub stacked branches: main -> feat/base (#10 pass) -> feat/top (#11 fail with log)
        let (ord, _bare) = colocated_with_two_branch_stack_bare_origin("pr-checks-stack-gh");

        let gh_calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        {
            let calls_hook = Arc::clone(&gh_calls);
            let _forge = mock_forge_commands(move |tool, args| {
                assert_eq!(tool, "gh");
                let joined = args.join(" ");
                calls_hook.lock().unwrap().push(joined.clone());
                match (args.first().map(String::as_str), args.get(1).map(String::as_str)) {
                    (Some("pr"), Some("list")) if joined.contains("feat/base") => {
                        ForgeCommandOutput::ok(
                            "10\tBase PR\tOPEN\tdev\tmain\tfeat/base\taaaa1111\thttps://github.com/acme/widgets/pull/10\tfalse\n",
                        )
                    }
                    (Some("pr"), Some("list")) if joined.contains("feat/top") => {
                        ForgeCommandOutput::ok(
                            "11\tTop PR\tOPEN\tdev\tfeat/base\tfeat/top\tbbbb2222\thttps://github.com/acme/widgets/pull/11\tfalse\n",
                        )
                    }
                    (Some("pr"), Some("checks")) if args.get(2).map(String::as_str) == Some("10") => {
                        ForgeCommandOutput::ok(
                            r#"[{"name":"ci/lint","state":"SUCCESS","bucket":"pass","link":"https://github.com/acme/widgets/actions/runs/7000/job/8000"}]"#,
                        )
                    }
                    (Some("pr"), Some("checks")) if args.get(2).map(String::as_str) == Some("11") => {
                        ForgeCommandOutput::ok(
                            r#"[{"name":"ci/unit","state":"FAILURE","bucket":"fail","link":"https://github.com/acme/widgets/actions/runs/7001/job/8002"}]"#,
                        )
                    }
                    (Some("run"), Some("view")) if args.get(2).map(String::as_str) == Some("7001") => {
                        ForgeCommandOutput::ok(
                            "ERROR: assertion failed in test_alpha_beta_gamma_delta_epsilon_zeta_eta\n",
                        )
                    }
                    _ => ForgeCommandOutput::err(1, format!("unexpected gh args: {joined}")),
                }
            });

            let stack_json_out = run_ord_with_env(
                &ord,
                &[
                    "pr",
                    "checks",
                    "--stack",
                    "--failed-logs",
                    "--max-log-bytes",
                    "24",
                    "--forge",
                    "github",
                    "--repo",
                    "acme/widgets",
                    "--json",
                ],
                &[],
            );
            assert_eq!(stack_json_out.status.code(), Some(0), "{stack_json_out:?}");
            let stack_json = stdout(&stack_json_out);
            let pos_base = stack_json.find("\"head_ref\":\"feat/base\"").unwrap();
            let pos_top = stack_json.find("\"head_ref\":\"feat/top\"").unwrap();
            assert!(
                pos_base < pos_top,
                "expected bottom-to-top order: {stack_json}"
            );
            assert!(stack_json.contains("\"job_id\":\"8002\""), "{stack_json}");
            assert!(stack_json.contains("\"run_id\":\"7001\""), "{stack_json}");
            assert!(stack_json.contains("\"truncated\":true"), "{stack_json}");
            assert!(stack_json.contains("\"returned_bytes\":24"), "{stack_json}");
            let calls = gh_calls.lock().unwrap().join("\n");
            assert!(
                calls.contains("run view 7001 --repo acme/widgets --job 8002 --log-failed"),
                "{calls}"
            );
            assert!(
                !calls.contains("7000") && !calls.contains("8000"),
                "must not fetch logs for passing checks: {calls}"
            );

            let stack_human_out = run_ord_with_env(
                &ord,
                &[
                    "pr",
                    "checks",
                    "--stack",
                    "--failed-logs",
                    "--max-log-bytes",
                    "24",
                    "--forge",
                    "github",
                    "--repo",
                    "acme/widgets",
                ],
                &[],
            );
            assert!(stack_human_out.status.success(), "{stack_human_out:?}");
            let stack_human = stdout(&stack_human_out);
            assert!(
                stack_human.contains("--- failed log (ci/unit) ---"),
                "{stack_human}"
            );
            assert!(
                stack_human.contains("[truncated: showing 24 of"),
                "{stack_human}"
            );
        }

        // GitLab failed job trace
        let gl_ord = colocated_with_remote("pr-logs-gl", "git@gitlab.com:acme/widgets.git");
        let _forge = mock_forge_commands(|tool, args| {
            assert_eq!(tool, "glab");
            match (args.first().map(String::as_str), args.get(1).map(String::as_str)) {
                (Some("mr"), Some("view")) => ForgeCommandOutput::ok(
                    r#"{"iid":99,"head_pipeline":{"id":400,"status":"failed","jobs":[{"id":9001,"name":"cargo-test","status":"failed","web_url":"https://gitlab.com/acme/widgets/-/jobs/9001"}]}}"#,
                ),
                (Some("api"), Some("projects/acme%2Fwidgets/jobs/9001/trace")) => {
                    ForgeCommandOutput::ok(
                        "FAILED: integration test panic with a very long error message beyond limit\n",
                    )
                }
                _ => ForgeCommandOutput::err(
                    1,
                    format!("unexpected glab args: {}", args.join(" ")),
                ),
            }
        });

        let gl_out = run_ord_with_env(
            &gl_ord,
            &[
                "pr",
                "checks",
                "99",
                "--failed-logs",
                "--max-log-bytes",
                "20",
                "--json",
            ],
            &[],
        );
        assert!(gl_out.status.success(), "{gl_out:?}");
        let gl_json = stdout(&gl_out);
        assert!(gl_json.contains("\"job_id\":\"9001\""), "{gl_json}");
        assert!(gl_json.contains("\"run_id\":\"400\""), "{gl_json}");
        assert!(gl_json.contains("\"truncated\":true"), "{gl_json}");
        assert!(gl_json.contains("\"returned_bytes\":20"), "{gl_json}");
    }

    #[test]
    fn cli_pr_reply_and_resolve_thread_infer_pr_number_from_branch() {
        let ord = colocated_with_remote("pr-threads-infer", "git@github.com:acme/widgets.git");
        git_ok(&ord, &["checkout", "-b", "feat/infer-threads"]);
        let calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let calls_hook = Arc::clone(&calls);
        let _forge = mock_forge_commands(move |tool, args| {
            assert_eq!(tool, "gh");
            calls_hook.lock().unwrap().push(args.join(" "));
            match (args.first().map(String::as_str), args.get(1).map(String::as_str)) {
                (Some("pr"), Some("list")) => ForgeCommandOutput::ok(
                    "77\tInfer thread PR\tOPEN\talice\tmain\tfeat/infer-threads\tabcd1234\thttps://github.com/acme/widgets/pull/77\n",
                ),
                (Some("api"), Some("graphql")) => ForgeCommandOutput::ok(r#"{"data":{"ok":true}}"#),
                _ => ForgeCommandOutput::err(
                    1,
                    format!("unexpected gh args: {}", args.join(" ")),
                ),
            }
        });

        let reply_dry = run_ord_with_env(
            &ord,
            &[
                "pr",
                "reply",
                "--thread",
                "PRRT_kwDO_inf",
                "--body",
                "Inferred reply",
                "--dry-run",
                "--json",
            ],
            &[],
        );
        assert!(reply_dry.status.success(), "{reply_dry:?}");
        let reply_dry_json = stdout(&reply_dry);
        assert!(reply_dry_json.contains("\"number\":77"), "{reply_dry_json}");
        assert!(
            reply_dry_json.contains("\"dry_run\":true"),
            "{reply_dry_json}"
        );
        assert!(
            reply_dry_json.contains("addPullRequestReviewThreadReply"),
            "{reply_dry_json}"
        );

        let reply_live = run_ord_with_env(
            &ord,
            &[
                "pr",
                "reply",
                "--thread",
                "PRRT_kwDO_inf",
                "--body",
                "Inferred reply",
                "--json",
            ],
            &[],
        );
        assert!(reply_live.status.success(), "{reply_live:?}");
        assert!(stdout(&reply_live).contains("\"number\":77"));

        let resolve_live = run_ord_with_env(
            &ord,
            &[
                "pr",
                "resolve-thread",
                "--thread",
                "PRRT_kwDO_inf",
                "--json",
            ],
            &[],
        );
        assert!(resolve_live.status.success(), "{resolve_live:?}");
        let resolve_json = stdout(&resolve_live);
        assert!(resolve_json.contains("\"number\":77"), "{resolve_json}");
        assert!(resolve_json.contains("\"resolved\":true"), "{resolve_json}");

        let unresolve_live = run_ord_with_env(
            &ord,
            &[
                "pr",
                "resolve-thread",
                "--thread",
                "PRRT_kwDO_inf",
                "--undo",
                "--json",
            ],
            &[],
        );
        assert!(unresolve_live.status.success(), "{unresolve_live:?}");
        let unresolve_json = stdout(&unresolve_live);
        assert!(unresolve_json.contains("\"number\":77"), "{unresolve_json}");
        assert!(
            unresolve_json.contains("\"resolved\":false"),
            "{unresolve_json}"
        );

        let log = calls.lock().unwrap().join("\n");
        assert!(log.contains("--head feat/infer-threads"), "{log}");
        assert!(log.contains("addPullRequestReviewThreadReply"), "{log}");
        assert!(log.contains("resolveReviewThread"), "{log}");
        assert!(log.contains("unresolveReviewThread"), "{log}");
    }
}
