//! End-to-end integration tests for daily PR workflows:
//! - Current-branch PR inference when `<NUMBER>` is omitted
//! - `ord pr checks --watch --interval --fail-fast --required`
//! - `ord pr create` / `edit` metadata flags, `--fill`, and PR templates
//! - `ord pr list` filters
//! - Review thread IDs and `--reply-to` / `--resolve` / `--unresolve`
//! - `ord pr merge --queue` (GitHub Merge Queue and GitLab merge trains)
//! - Gitea/Forgejo (`tea`) and Azure DevOps (`az`) adapters + capabilities

#[cfg(unix)]
mod unix_pr_daily_workflow_tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use pqvcs_cli_test_support::forge::{mock_forge_commands, ForgeCommandOutput};
    use pqvcs_cli_test_support::git::{
        colocated_with_remote, git_ok, run_ord_in_process, run_ord_in_process_with_env,
    };
    use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

    fn run_ord_with_env(
        ord: &OrdHarness,
        args: &[&str],
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> std::process::Output {
        run_ord_in_process_with_env(ord, &ord.work(), args, extra_env)
    }

    #[test]
    fn cli_pr_branch_inference_unique_zero_and_ambiguous() {
        let ord = colocated_with_remote("pr-branch-infer", "git@github.com:acme/widgets.git");

        // Switch to feature branch `feat/infer`.
        let switch = run_ord_in_process(&ord, &["branch", "create", "feat/infer"]);
        assert!(switch.status.success(), "{switch:?}");
        let sw = run_ord_in_process(&ord, &["switch", "feat/infer"]);
        assert!(sw.status.success(), "{sw:?}");

        let mode: Arc<Mutex<String>> = Arc::new(Mutex::new("one".to_owned()));
        let mode_inner = Arc::clone(&mode);
        let _forge = mock_forge_commands(move |tool, args| {
            assert_eq!(tool, "gh");
            match (
                args.first().map(String::as_str),
                args.get(1).map(String::as_str),
            ) {
                (Some("pr"), Some("list")) => match mode_inner.lock().unwrap().as_str() {
                    "zero" => ForgeCommandOutput::ok(""),
                    "two" => ForgeCommandOutput::ok(
                        "42\tPR A\tOPEN\talice\tmain\tfeat/infer\taaaa\thttps://github.com/acme/widgets/pull/42\n\
                         43\tPR B\tOPEN\talice\tmain\tfeat/infer\tbbbb\thttps://github.com/acme/widgets/pull/43\n",
                    ),
                    _ => ForgeCommandOutput::ok(
                        "42\tPR A\tOPEN\talice\tmain\tfeat/infer\taaaa\thttps://github.com/acme/widgets/pull/42\n",
                    ),
                },
                (Some("pr"), Some("view")) => ForgeCommandOutput::ok(
                    "42\tPR A\tOPEN\talice\tmain\tfeat/infer\taaaa\thttps://github.com/acme/widgets/pull/42\tBody\tfalse\n",
                ),
                (Some("pr"), Some("checks")) => ForgeCommandOutput::ok(
                    "[{\"name\":\"ci/test\",\"state\":\"SUCCESS\",\"bucket\":\"pass\",\"link\":\"https://github.com/acme/widgets/runs/1\"}]\n",
                ),
                _ => ForgeCommandOutput::ok(""),
            }
        });

        // Unique open PR: `ord pr view --no-diff` and `ord pr checks` succeed without <NUMBER>.
        *mode.lock().unwrap() = "one".to_owned();
        let view = run_ord_with_env(&ord, &["pr", "view", "--no-diff"], &[]);
        assert!(view.status.success(), "{view:?}");
        assert!(stdout(&view).contains("PR #42: PR A"), "{}", stdout(&view));

        let checks = run_ord_with_env(&ord, &["pr", "checks"], &[]);
        assert!(checks.status.success(), "{checks:?}");
        assert!(stdout(&checks).contains("ci/test"), "{}", stdout(&checks));

        // Zero open PRs: clear error.
        *mode.lock().unwrap() = "zero".to_owned();
        let none = run_ord_with_env(&ord, &["pr", "view", "--no-diff"], &[]);
        assert!(!none.status.success(), "{none:?}");
        assert!(
            stderr(&none).contains("no open PR found for current branch"),
            "{}",
            stderr(&none)
        );

        // Multiple open PRs: clear error listing matching IDs.
        *mode.lock().unwrap() = "two".to_owned();
        let multi = run_ord_with_env(&ord, &["pr", "view", "--no-diff"], &[]);
        assert!(!multi.status.success(), "{multi:?}");
        assert!(
            stderr(&multi).contains("multiple open PRs found"),
            "{}",
            stderr(&multi)
        );
        assert!(stderr(&multi).contains("#42, #43"), "{}", stderr(&multi));
    }

    #[test]
    fn cli_pr_checks_watch_polls_and_fail_fast_exits_nonzero() {
        let ord = colocated_with_remote("pr-checks-watch", "git@github.com:acme/widgets.git");
        let count = Arc::new(AtomicUsize::new(0));
        let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let count_inner = Arc::clone(&count);
        let log_inner = Arc::clone(&log);

        let _forge = mock_forge_commands(move |tool, args| {
            assert_eq!(tool, "gh");
            log_inner.lock().unwrap().push(args.join(" "));
            let n = count_inner.fetch_add(1, Ordering::SeqCst) + 1;
            match n {
                1 => ForgeCommandOutput::ok(
                    "[{\"name\":\"ci/build\",\"state\":\"IN_PROGRESS\",\"bucket\":\"pending\",\"link\":\"\"}]\n",
                ),
                2 => ForgeCommandOutput::ok(
                    "[{\"name\":\"ci/build\",\"state\":\"SUCCESS\",\"bucket\":\"pass\",\"link\":\"\"}]\n",
                ),
                _ => ForgeCommandOutput::ok(
                    "[{\"name\":\"ci/build\",\"state\":\"FAILURE\",\"bucket\":\"fail\",\"link\":\"\"},{\"name\":\"ci/slow\",\"state\":\"IN_PROGRESS\",\"bucket\":\"pending\",\"link\":\"\"}]\n",
                ),
            }
        });

        // Two polls: pending -> pass -> exit 0, passes --required to gh.
        let ok = run_ord_with_env(
            &ord,
            &[
                "pr",
                "checks",
                "10",
                "--watch",
                "--interval",
                "1",
                "--required",
            ],
            &[("ORD_TEST_PR_WATCH_INTERVAL_MS", Some(OsStr::new("10")))],
        );
        assert!(ok.status.success(), "{ok:?}");
        assert!(log.lock().unwrap().join("\n").contains("--required"));

        // Third poll returns a failure + pending: --fail-fast exits non-zero immediately.
        let fail = run_ord_with_env(
            &ord,
            &[
                "pr",
                "checks",
                "10",
                "--watch",
                "--interval",
                "5",
                "--fail-fast",
            ],
            &[],
        );
        assert!(!fail.status.success(), "{fail:?}");
        assert_eq!(count.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn cli_pr_create_edit_list_filters_thread_actions_and_merge_queue() {
        let ord = colocated_with_remote("pr-workflows-gh", "git@github.com:acme/widgets.git");

        // Add a PR template in the working copy.
        fs::create_dir_all(ord.work().join(".github")).unwrap();
        fs::write(
            ord.work().join(".github/PULL_REQUEST_TEMPLATE.md"),
            "## Checklist\n- [ ] Tested",
        )
        .unwrap();

        let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let log_inner = Arc::clone(&log);
        let _forge = mock_forge_commands(move |tool, args| {
            assert_eq!(tool, "gh");
            let joined = args.join(" ");
            log_inner.lock().unwrap().push(joined.clone());
            match (
                args.first().map(String::as_str),
                args.get(1).map(String::as_str),
            ) {
                (Some("pr"), Some("list")) => ForgeCommandOutput::ok(
                    "7\tFix parser\tOPEN\talice\tmain\tfeat/p\tabcd\thttps://github.com/acme/widgets/pull/7\n",
                ),
                (Some("pr"), Some("create")) => {
                    ForgeCommandOutput::ok("https://github.com/acme/widgets/pull/77\n")
                }
                (Some("pr"), Some("edit")) => ForgeCommandOutput::ok(""),
                (Some("pr"), Some("view")) => {
                    if joined.contains("--json id") {
                        ForgeCommandOutput::ok("PR_kwDO77\n")
                    } else {
                        ForgeCommandOutput::ok(
                            "{\"reviewDecision\":\"APPROVED\",\"reviews\":[],\"comments\":[]}\n",
                        )
                    }
                }
                (Some("api"), Some("graphql")) => {
                    if joined.contains("reviewThreads") {
                        ForgeCommandOutput::ok(
                            "{\"data\":{\"repository\":{\"pullRequest\":{\"reviewThreads\":{\"nodes\":[{\"id\":\"PRRT_kwDO99\",\"isResolved\":false,\"path\":\"src/lib.rs\",\"line\":12,\"comments\":{\"nodes\":[{\"author\":{\"login\":\"bob\"},\"body\":\"Please rename\",\"createdAt\":\"2026-01-01T00:00:00Z\"}]}}]}}}}}\n",
                        )
                    } else {
                        ForgeCommandOutput::ok("{\"data\":{\"ok\":true}}\n")
                    }
                }
                _ => ForgeCommandOutput::ok(""),
            }
        });

        // 1. `ord pr list` with all filters
        let list = run_ord_with_env(
            &ord,
            &[
                "pr",
                "list",
                "--author",
                "@me",
                "--assignee",
                "bob",
                "--label",
                "bug",
                "--base",
                "main",
                "--head",
                "feat/p",
                "--draft",
                "--search",
                "parser",
            ],
            &[],
        );
        assert!(list.status.success(), "{list:?}");

        // 2. `ord pr create` with metadata + template auto-loading
        let create = run_ord_with_env(
            &ord,
            &[
                "pr",
                "create",
                "--title",
                "My PR",
                "--base",
                "main",
                "--head",
                "feat/p",
                "--reviewer",
                "alice",
                "--assignee",
                "bob",
                "--label",
                "bug",
                "--milestone",
                "v1",
                "--web",
            ],
            &[],
        );
        assert!(create.status.success(), "{create:?}");

        // 3. `ord pr edit` with metadata flags
        let edit = run_ord_with_env(
            &ord,
            &[
                "pr",
                "edit",
                "7",
                "--reviewer",
                "carol",
                "--label",
                "p1",
                "--milestone",
                "v2",
            ],
            &[],
        );
        assert!(edit.status.success(), "{edit:?}");

        // 4. `ord pr comments` shows thread ID in text and JSON
        let comments = run_ord_with_env(&ord, &["pr", "comments", "7"], &[]);
        assert!(comments.status.success(), "{comments:?}");
        assert!(
            stdout(&comments).contains("(id: PRRT_kwDO99)"),
            "{}",
            stdout(&comments)
        );

        let comments_json = run_ord_with_env(&ord, &["pr", "comments", "7", "--json"], &[]);
        assert!(comments_json.status.success(), "{comments_json:?}");
        assert!(
            stdout(&comments_json).contains("\"id\":\"PRRT_kwDO99\""),
            "{}",
            stdout(&comments_json)
        );

        // 5. `ord pr review --reply-to ... --resolve`
        let reply = run_ord_with_env(
            &ord,
            &[
                "pr",
                "review",
                "7",
                "--reply-to",
                "PRRT_kwDO99",
                "--body",
                "Renamed",
                "--resolve",
            ],
            &[],
        );
        assert!(reply.status.success(), "{reply:?}");

        // 6. `ord pr merge --queue` (live and dry-run)
        let dry_q = run_ord_with_env(&ord, &["pr", "merge", "7", "--queue", "--dry-run"], &[]);
        assert!(dry_q.status.success(), "{dry_q:?}");
        assert!(
            stdout(&dry_q).contains("enqueuePullRequest"),
            "{}",
            stdout(&dry_q)
        );

        let live_q = run_ord_with_env(&ord, &["pr", "merge", "7", "--queue"], &[]);
        assert!(live_q.status.success(), "{live_q:?}");

        let log_text = log.lock().unwrap().join("\n");
        assert!(log_text.contains("--author @me"), "{log_text}");
        assert!(log_text.contains("--search parser"), "{log_text}");
        assert!(log_text.contains("## Checklist"), "{log_text}");
        assert!(log_text.contains("--reviewer alice"), "{log_text}");
        assert!(log_text.contains("--add-reviewer carol"), "{log_text}");
        assert!(
            log_text.contains("addPullRequestReviewThreadReply"),
            "{log_text}"
        );
        assert!(log_text.contains("resolveReviewThread"), "{log_text}");
        assert!(log_text.contains("enqueuePullRequest"), "{log_text}");
        assert!(log_text.contains("pullRequestId=PR_kwDO77"), "{log_text}");
    }

    #[test]
    fn cli_pr_forgejo_and_azure_devops_adapters_and_capabilities() {
        // Forgejo (`tea`)
        let ord_fg = colocated_with_remote("pr-forgejo", "https://codeberg.org/acme/app.git");
        {
            let _forge = mock_forge_commands(|tool, args| {
                assert_eq!(tool, "tea");
                if args.first().map(String::as_str) == Some("pulls")
                    && args.get(1).map(String::as_str) == Some("list")
                {
                    return ForgeCommandOutput::ok(
                        "[{\"index\":5,\"title\":\"Forgejo PR\",\"state\":\"open\",\"user\":{\"login\":\"alice\"},\"base\":{\"ref\":\"main\"},\"head\":{\"ref\":\"feat/fg\",\"sha\":\"1122\"},\"html_url\":\"https://codeberg.org/acme/app/pulls/5\",\"body\":\"Desc\"}]\n",
                    );
                }
                ForgeCommandOutput::err(1, format!("unexpected tea args: {}\n", args.join(" ")))
            });

            let list_fg = run_ord_with_env(&ord_fg, &["pr", "list", "--json"], &[]);
            assert!(list_fg.status.success(), "{list_fg:?}");
            assert!(
                stdout(&list_fg).contains("\"forge\":\"forgejo\""),
                "{}",
                stdout(&list_fg)
            );
            assert!(
                stdout(&list_fg).contains("\"number\":5"),
                "{}",
                stdout(&list_fg)
            );

            // Capability fast-fail on unsupported checks
            let checks_fg = run_ord_with_env(&ord_fg, &["pr", "checks", "5"], &[]);
            assert!(!checks_fg.status.success(), "{checks_fg:?}");
            assert!(
                stderr(&checks_fg).contains("not supported"),
                "{}",
                stderr(&checks_fg)
            );
        }

        // Azure DevOps (`az`)
        let ord_az = colocated_with_remote(
            "pr-azdo",
            "https://dev.azure.com/contoso/platform/_git/core",
        );
        let _forge = mock_forge_commands(|tool, args| {
            assert_eq!(tool, "az");
            if args.first().map(String::as_str) == Some("repos")
                && args.get(1).map(String::as_str) == Some("pr")
                && args.get(2).map(String::as_str) == Some("list")
            {
                return ForgeCommandOutput::ok(
                    "[{\"pullRequestId\":19,\"title\":\"AzDO PR\",\"status\":\"active\",\"createdBy\":{\"uniqueName\":\"bob@contoso.com\"},\"targetRefName\":\"refs/heads/main\",\"sourceRefName\":\"refs/heads/feat/az\",\"lastMergeSourceCommit\":{\"commitId\":\"ccdd\"},\"url\":\"https://dev.azure.com/contoso/platform/_git/core/pullrequest/19\",\"description\":\"Body\",\"isDraft\":false}]\n",
                );
            }
            ForgeCommandOutput::err(1, format!("unexpected az args: {}\n", args.join(" ")))
        });

        let list_az = run_ord_with_env(&ord_az, &["pr", "list", "--json"], &[]);
        assert!(list_az.status.success(), "{list_az:?}");
        assert!(
            stdout(&list_az).contains("\"forge\":\"azure-devops\""),
            "{}",
            stdout(&list_az)
        );
        assert!(
            stdout(&list_az).contains("\"number\":19"),
            "{}",
            stdout(&list_az)
        );

        let queue_az = run_ord_with_env(&ord_az, &["pr", "merge", "19", "--queue"], &[]);
        assert!(!queue_az.status.success(), "{queue_az:?}");
        assert!(
            stderr(&queue_az).contains("merge queue"),
            "{}",
            stderr(&queue_az)
        );
    }

    #[test]
    fn cli_pr_gitea_and_forgejo_fail_fast_before_dry_run_and_approval() {
        let ord = colocated_with_remote("pr-tea-fast-fail", "https://codeberg.org/acme/app.git");
        git_ok(&ord, &["checkout", "-b", "feat/tea-fail-fast"]);
        let set_deny = run_ord_with_env(
            &ord,
            &["config", "set", "--local", "agent.remote_actions", "deny"],
            &[],
        );
        assert!(set_deny.status.success(), "{set_deny:?}");

        let tea_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let tea_log_inner = Arc::clone(&tea_log);
        let _forge = mock_forge_commands(move |_tool, args| {
            let line = args.join(" ");
            tea_log_inner.lock().unwrap().push(line.clone());
            ForgeCommandOutput::err(
                99,
                format!("tea must not be invoked for unsupported capabilities: {line}\n"),
            )
        });
        let env = [("ORD_AGENT_RUN", Some(std::ffi::OsStr::new("1")))];

        for forge in ["gitea", "forgejo"] {
            let cases: &[(&str, Vec<&str>)] = &[
                (
                    "pr edit",
                    vec![
                        "pr",
                        "edit",
                        "--title",
                        "New title",
                        "--forge",
                        forge,
                        "--repo",
                        "acme/app",
                    ],
                ),
                (
                    "pr ready",
                    vec!["pr", "ready", "--forge", forge, "--repo", "acme/app"],
                ),
                (
                    "pr reply",
                    vec![
                        "pr", "reply", "--thread", "t1", "--body", "Done", "--forge", forge,
                        "--repo", "acme/app",
                    ],
                ),
                (
                    "pr resolve-thread",
                    vec![
                        "pr",
                        "resolve-thread",
                        "--thread",
                        "t1",
                        "--forge",
                        forge,
                        "--repo",
                        "acme/app",
                    ],
                ),
            ];

            for (op, base_args) in cases {
                let expected = format!("{op} is not supported by the {forge} adapter");
                // Dry run must exit non-zero with capability error and emit no placeholder command.
                let mut dry_args = base_args.clone();
                dry_args.extend(["--dry-run", "--json"]);
                let dry_out = run_ord_with_env(&ord, &dry_args, &env);
                assert!(
                    !dry_out.status.success(),
                    "expected dry-run failure for {op} on {forge}: {dry_out:?}"
                );
                let dry_combined = format!("{}\n{}", stdout(&dry_out), stderr(&dry_out));
                assert!(dry_combined.contains(&expected), "{dry_combined}");
                assert!(
                    !dry_combined.contains("# unsupported"),
                    "must not emit placeholder command: {dry_combined}"
                );

                // Live run must fail with capability error before authorize_remote_action.
                let mut live_args = base_args.clone();
                live_args.push("--json");
                let live_out = run_ord_with_env(&ord, &live_args, &env);
                assert!(
                    !live_out.status.success(),
                    "expected live failure for {op} on {forge}: {live_out:?}"
                );
                let live_combined = format!("{}\n{}", stdout(&live_out), stderr(&live_out));
                assert!(live_combined.contains(&expected), "{live_combined}");
                assert!(
                    !live_combined.contains("agent_remote_action_blocked"),
                    "must fail before authorize_remote_action: {live_combined}"
                );
            }
        }

        let recorded = tea_log.lock().unwrap().join("\n");
        assert!(
            recorded.is_empty(),
            "tea must not be invoked before capability check: {recorded}"
        );
    }
}
