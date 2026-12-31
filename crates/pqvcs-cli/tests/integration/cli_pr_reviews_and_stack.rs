//! End-to-end integration tests for `ord pr comments`, `ord pr view --comments`,
//! `ord pr sync` stack/proof refreshes, `ord pr status --stack`, and `ord pr merge --stack`.

#[cfg(unix)]
mod unix_pr_reviews_and_stack_tests {
    use std::collections::BTreeMap;
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use pqvcs_cli::term::strip_ansi;
    use pqvcs_cli_test_support::forge::{arg_value, mock_forge_commands, ForgeCommandOutput};
    use pqvcs_cli_test_support::git::{
        colocated_with_bare_origin, colocated_with_remote, git_ok, run_ord_in_process,
        run_ord_in_process_with_env,
    };
    use pqvcs_cli_test_support::{stderr, stdout, OrdHarness, TestDir};

    use crate::unix_pty::run_ord_in_pty_with_env;

    fn run_ord(ord: &OrdHarness, args: &[&str]) -> std::process::Output {
        run_ord_in_process(ord, args)
    }

    fn run_ord_with_env(
        ord: &OrdHarness,
        args: &[&str],
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> std::process::Output {
        let mut env = vec![("NO_COLOR", None), ("CLICOLOR_FORCE", None)];
        env.extend_from_slice(extra_env);
        run_ord_in_process_with_env(ord, &ord.work(), args, &env)
    }

    fn write_executable(dir: &TestDir, name: &str, script: &str) -> PathBuf {
        let path = dir.path().join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn read_log(path: &Path) -> String {
        fs::read_to_string(path).unwrap_or_default()
    }

    #[test]
    fn cli_pr_comments_and_view_comments_work_for_github_and_gitlab() {
        // GitHub stand-in tests
        let gh_ord = colocated_with_remote("pr-comments-gh", "git@github.com:acme/widgets.git");
        let gh_calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        {
            let calls_hook = Arc::clone(&gh_calls);
            let _forge = mock_forge_commands(move |tool, args| {
                assert_eq!(tool, "gh");
                let joined = args.join(" ");
                calls_hook.lock().unwrap().push(joined.clone());
                match (args.first().map(String::as_str), args.get(1).map(String::as_str)) {
                    (Some("pr"), Some("view")) if joined.contains("reviewDecision") => {
                        ForgeCommandOutput::ok(
                            r#"{"reviewDecision":"CHANGES_REQUESTED","reviews":[{"author":{"login":"alice"},"state":"CHANGES_REQUESTED","body":"Add bounds check","submittedAt":"2026-12-20T10:00:00Z"}],"comments":[{"author":{"login":"bob"},"body":"Running tests","createdAt":"2026-12-20T09:00:00Z"}]}"#,
                        )
                    }
                    (Some("pr"), Some("view")) => ForgeCommandOutput::ok(
                        "42\tAdd parser\tOPEN\tdev\tmain\tfeat/parser\tabcd1234\thttps://github.com/acme/widgets/pull/42\tPR body\tfalse\n",
                    ),
                    (Some("api"), Some("graphql")) => ForgeCommandOutput::ok(
                        r#"{"data":{"repository":{"pullRequest":{"reviewThreads":{"nodes":[{"isResolved":true,"path":"src/done.rs","line":5,"comments":{"nodes":[{"author":{"login":"alice"},"body":"Resolved nit","createdAt":"2026-12-20T10:01:00Z"}]}},{"isResolved":false,"path":"src/lib.rs","line":42,"comments":{"nodes":[{"author":{"login":"alice"},"body":"Handle empty slice","createdAt":"2026-12-20T10:02:00Z"}]}}]}}}}}"#,
                    ),
                    _ => ForgeCommandOutput::err(1, format!("unexpected gh args: {joined}")),
                }
            });

            // 1. Backward-compatible `ord pr view 42 --no-diff --json` must not query reviews.
            let view_plain =
                run_ord_with_env(&gh_ord, &["pr", "view", "42", "--no-diff", "--json"], &[]);
            assert!(view_plain.status.success(), "{view_plain:?}");
            let plain_json = stdout(&view_plain);
            assert!(!plain_json.contains("review_decision"), "{plain_json}");
            assert!(!gh_calls.lock().unwrap().join("\n").contains("api graphql"));

            // 2. `ord pr comments 42` human output
            let comments_human = run_ord_with_env(&gh_ord, &["pr", "comments", "42"], &[]);
            assert!(comments_human.status.success(), "{comments_human:?}");
            let human_text = stdout(&comments_human);
            assert!(
                human_text.contains("Review decision: CHANGES_REQUESTED"),
                "{human_text}"
            );
            assert!(
                human_text.contains("src/done.rs:5 [resolved]"),
                "{human_text}"
            );
            assert!(
                human_text.contains("src/lib.rs:42 [unresolved]"),
                "{human_text}"
            );

            // 3. `ord pr comments 42 --unresolved --json`
            let comments_json_out = run_ord_with_env(
                &gh_ord,
                &["pr", "comments", "42", "--unresolved", "--json"],
                &[],
            );
            assert!(comments_json_out.status.success(), "{comments_json_out:?}");
            let comments_json = stdout(&comments_json_out);
            assert!(
                comments_json.contains("\"command\":\"pr comments\""),
                "{comments_json}"
            );
            assert!(
                comments_json.contains("\"unresolved_only\":true"),
                "{comments_json}"
            );
            assert!(comments_json.contains("src/lib.rs"), "{comments_json}");
            assert!(!comments_json.contains("src/done.rs"), "{comments_json}");

            // 4. `ord pr view 42 --no-diff --comments --unresolved --json`
            let view_comments = run_ord_with_env(
                &gh_ord,
                &[
                    "pr",
                    "view",
                    "42",
                    "--no-diff",
                    "--comments",
                    "--unresolved",
                    "--json",
                ],
                &[],
            );
            assert!(view_comments.status.success(), "{view_comments:?}");
            let vc_json = stdout(&view_comments);
            assert!(
                vc_json.contains("\"review_decision\":\"CHANGES_REQUESTED\""),
                "{vc_json}"
            );
            assert!(vc_json.contains("Handle empty slice"), "{vc_json}");
            assert!(!vc_json.contains("Resolved nit"), "{vc_json}");
        }

        // GitLab stand-in tests
        let gl_ord = colocated_with_remote("pr-comments-gl", "git@gitlab.com:team/sub/app.git");
        let _forge = mock_forge_commands(|tool, args| {
            assert_eq!(tool, "glab");
            match (
                args.first().map(String::as_str),
                args.get(1).map(String::as_str),
            ) {
                (Some("mr"), Some("view")) => ForgeCommandOutput::ok(
                    r#"{"iid":19,"title":"GitLab MR","state":"opened","author":{"username":"dev"},"target_branch":"main","source_branch":"feat/gl","sha":"1234abcd","web_url":"https://gitlab.com/team/sub/app/-/merge_requests/19","description":"MR desc","draft":false}"#,
                ),
                (Some("api"), Some(endpoint)) if endpoint.ends_with("/approvals") => {
                    ForgeCommandOutput::ok(
                        r#"{"approved":true,"approvals_left":0,"approved_by":[{"user":{"username":"carol"}}]}"#,
                    )
                }
                (Some("api"), Some(endpoint)) if endpoint.ends_with("/discussions") => {
                    ForgeCommandOutput::ok(
                        r#"[{"id":"d1","notes":[{"system":true,"author":{"username":"gitlab"},"body":"approved"},{"system":false,"author":{"username":"dave"},"body":"Looks great","created_at":"2026-12-20T08:00:00Z"}]},{"id":"d2","notes":[{"system":false,"author":{"username":"carol"},"body":"Unresolved note","created_at":"2026-12-20T08:05:00Z","resolvable":true,"resolved":false,"position":{"new_path":"src/gl.rs","new_line":14}}]},{"id":"d3","notes":[{"system":false,"author":{"username":"carol"},"body":"Done note","created_at":"2026-12-20T08:06:00Z","resolvable":true,"resolved":true,"position":{"new_path":"src/old.rs","new_line":3}}]}]"#,
                    )
                }
                _ => {
                    ForgeCommandOutput::err(1, format!("unexpected glab args: {}", args.join(" ")))
                }
            }
        });

        let gl_comments = run_ord_with_env(
            &gl_ord,
            &["pr", "comments", "19", "--unresolved", "--json"],
            &[],
        );
        assert!(gl_comments.status.success(), "{gl_comments:?}");
        let gl_json = stdout(&gl_comments);
        assert!(gl_json.contains("\"forge\":\"gitlab\""), "{gl_json}");
        assert!(
            gl_json.contains("\"review_decision\":\"APPROVED\""),
            "{gl_json}"
        );
        assert!(gl_json.contains("src/gl.rs"), "{gl_json}");
        assert!(!gl_json.contains("src/old.rs"), "{gl_json}");
        assert!(!gl_json.contains("\"body\":\"approved\""), "{gl_json}");

        let gl_view = run_ord_with_env(
            &gl_ord,
            &["pr", "view", "19", "--no-diff", "--comments"],
            &[],
        );
        assert!(gl_view.status.success(), "{gl_view:?}");
        let gl_view_text = stdout(&gl_view);
        assert!(
            gl_view_text.contains("Review decision: APPROVED"),
            "{gl_view_text}"
        );
        assert!(
            gl_view_text.contains("src/gl.rs:14 [unresolved]"),
            "{gl_view_text}"
        );
    }

    #[test]
    fn cli_pr_sync_refreshes_stack_links_and_proof_in_single_edit_call() {
        let (ord, _bare) = colocated_with_bare_origin("pr-sync-refresh");

        // Create a 3-branch stack: feat/one -> feat/two -> feat/three.
        assert!(run_ord(&ord, &["switch", "-c", "feat/one"])
            .status
            .success());
        fs::write(ord.work().join("one.txt"), "one\n").unwrap();
        assert!(run_ord(&ord, &["save", "-m", "Layer one"]).status.success());

        assert!(run_ord(&ord, &["switch", "-c", "feat/two"])
            .status
            .success());
        fs::write(ord.work().join("two.txt"), "two\n").unwrap();
        let proof_out = run_ord(&ord, &["proof", "create"]);
        assert!(proof_out.status.success(), "{proof_out:?}");
        let _ = run_ord(&ord, &["save", "-m", "Layer two"]);

        assert!(run_ord(&ord, &["switch", "-c", "feat/three"])
            .status
            .success());
        fs::write(ord.work().join("three.txt"), "three\n").unwrap();
        assert!(run_ord(&ord, &["save", "-m", "Layer three"])
            .status
            .success());

        git_ok(
            &ord,
            &["push", "-u", "origin", "feat/one", "feat/two", "feat/three"],
        );
        // Simulate upstream merge of feat/one into origin/main.
        git_ok(&ord, &["push", "origin", "feat/one:main"]);

        let calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let edits: Arc<Mutex<BTreeMap<String, String>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let calls_hook = Arc::clone(&calls);
        let edits_hook = Arc::clone(&edits);
        let _forge = mock_forge_commands(move |tool, args| {
            assert_eq!(tool, "gh");
            let joined = args.join(" ");
            calls_hook.lock().unwrap().push(joined.clone());
            match (args.first().map(String::as_str), args.get(1).map(String::as_str)) {
                (Some("pr"), Some("list")) => match arg_value(args, "--head") {
                    Some("feat/one") => ForgeCommandOutput::ok(
                        "10\tLayer one\tMERGED\talice\tmain\tfeat/one\taaaa\thttps://github.com/acme/widgets/pull/10\tOne\n",
                    ),
                    Some("feat/two") => ForgeCommandOutput::ok(
                        "11\tLayer two\tOPEN\talice\tfeat/one\tfeat/two\tbbbb\thttps://github.com/acme/widgets/pull/11\tTwo\\n\\n<!-- ord-stack:begin -->\\n### Stack\\n1. [#10](https://github.com/acme/widgets/pull/10) `feat/one` <- `main`\\n2. **[#11](https://github.com/acme/widgets/pull/11) `feat/two`** <- `feat/one` (this PR)\\n<!-- ord-stack:end -->\\n\\n<!-- ord-proof:begin -->\\n---\\nOrdinality Proof Receipt (.ocp)\\nProof Digest: sha384:stale\\n<!-- ord-proof:end -->\n",
                    ),
                    Some("feat/three") => ForgeCommandOutput::ok(
                        "12\tLayer three\tOPEN\talice\tfeat/two\tfeat/three\tcccc\thttps://github.com/acme/widgets/pull/12\tThree\\n\\n<!-- ord-stack:begin -->\\n### Stack\\n1. [#10](https://github.com/acme/widgets/pull/10) `feat/one` <- `main`\\n2. [#11](https://github.com/acme/widgets/pull/11) `feat/two` <- `feat/one`\\n3. **[#12](https://github.com/acme/widgets/pull/12) `feat/three`** <- `feat/two` (this PR)\\n<!-- ord-stack:end -->\n",
                    ),
                    _ => ForgeCommandOutput::ok(""),
                },
                (Some("pr"), Some("edit")) => {
                    let pr_num = args.get(2).map(String::as_str).unwrap_or_default().to_owned();
                    let base_val = arg_value(args, "--base").unwrap_or_default();
                    let body_val = arg_value(args, "--body").unwrap_or_default();
                    edits_hook
                        .lock()
                        .unwrap()
                        .insert(pr_num, format!("BASE={base_val}\n{body_val}"));
                    ForgeCommandOutput::ok("")
                }
                _ => ForgeCommandOutput::err(1, format!("unexpected gh args: {joined}")),
            }
        });

        let out = run_ord_with_env(
            &ord,
            &[
                "pr",
                "sync",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
                "--json",
            ],
            &[],
        );
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let json_text = stdout(&out);
        assert!(
            json_text.contains("\"retargeted\":[{\"number\":11"),
            "{json_text}"
        );
        assert!(
            json_text.contains("\"refreshed_descriptions\":["),
            "{json_text}"
        );
        assert!(json_text.contains("\"stack_updated\":true"), "{json_text}");
        assert!(
            json_text.contains("\"proof_digest\":\"sha384:"),
            "{json_text}"
        );

        // PR #11 must have been edited ONCE (combining `--base main` and `--body`).
        let log = calls.lock().unwrap().join("\n");
        assert_eq!(
            log.lines().filter(|l| l.starts_with("pr edit 11 ")).count(),
            1,
            "expected a single combined edit call for PR #11:\n{log}"
        );
        assert_eq!(
            log.lines().filter(|l| l.starts_with("pr edit 12 ")).count(),
            1,
            "expected a single description refresh edit call for PR #12:\n{log}"
        );

        let edits_map = edits.lock().unwrap();
        let pr11 = edits_map.get("11").unwrap();
        assert!(pr11.starts_with("BASE=main\n"), "{pr11}");
        assert!(
            !pr11.contains("feat/one"),
            "merged PR #10 should be removed from stack:\n{pr11}"
        );
        assert!(pr11.contains("`feat/two`** <- `main`"), "{pr11}");
        assert!(pr11.contains("`feat/three` <- `feat/two`"), "{pr11}");
        assert!(
            !pr11.contains("sha384:stale"),
            "proof digest should be refreshed:\n{pr11}"
        );
        assert!(pr11.contains("Status: verified offline"), "{pr11}");

        let pr12 = edits_map.get("12").unwrap();
        assert!(
            pr12.starts_with("BASE=\n"),
            "PR #12 base did not change:\n{pr12}"
        );
        assert!(!pr12.contains("feat/one"), "{pr12}");
        assert!(pr12.contains("`feat/three`** <- `feat/two`"), "{pr12}");
    }

    #[test]
    fn cli_pr_status_stack_shows_topology_ci_buckets_and_reviews() {
        let ord = colocated_with_remote("pr-status-stack", "git@github.com:acme/widgets.git");
        assert!(run_ord(&ord, &["switch", "-c", "feat/one"])
            .status
            .success());
        fs::write(ord.work().join("one.txt"), "1\n").unwrap();
        assert!(run_ord(&ord, &["save", "-m", "One"]).status.success());

        assert!(run_ord(&ord, &["switch", "-c", "feat/two"])
            .status
            .success());
        fs::write(ord.work().join("two.txt"), "2\n").unwrap();
        assert!(run_ord(&ord, &["save", "-m", "Two"]).status.success());

        let _forge = mock_forge_commands(|tool, args| {
            assert_eq!(tool, "gh");
            let joined = args.join(" ");
            match (args.first().map(String::as_str), args.get(1).map(String::as_str)) {
                (Some("pr"), Some("list")) => match arg_value(args, "--head") {
                    Some("feat/one") => ForgeCommandOutput::ok(
                        "10\tOne\tOPEN\talice\tmain\tfeat/one\taaaa\thttps://github.com/acme/widgets/pull/10\t\n",
                    ),
                    Some("feat/two") => ForgeCommandOutput::ok(
                        "11\tTwo\tOPEN\talice\tfeat/one\tfeat/two\tbbbb\thttps://github.com/acme/widgets/pull/11\t\n",
                    ),
                    _ => ForgeCommandOutput::ok(""),
                },
                (Some("pr"), Some("view")) => {
                    let num = args.get(2).map(String::as_str).unwrap_or_default();
                    if joined.contains("reviewDecision") {
                        if num == "10" {
                            ForgeCommandOutput::ok(
                                r#"{"reviewDecision":"APPROVED","reviews":[],"comments":[]}"#,
                            )
                        } else {
                            ForgeCommandOutput::ok(
                                r#"{"reviewDecision":"CHANGES_REQUESTED","reviews":[],"comments":[]}"#,
                            )
                        }
                    } else if num == "10" {
                        ForgeCommandOutput::ok(
                            "10\tOne\tOPEN\talice\tmain\tfeat/one\taaaa\thttps://github.com/acme/widgets/pull/10\tBody 1\tfalse\n",
                        )
                    } else {
                        ForgeCommandOutput::ok(
                            "11\tTwo\tOPEN\talice\tfeat/one\tfeat/two\tbbbb\thttps://github.com/acme/widgets/pull/11\tBody 2\tfalse\n",
                        )
                    }
                }
                (Some("pr"), Some("checks")) => {
                    if args.get(2).map(String::as_str) == Some("10") {
                        ForgeCommandOutput::ok(
                            r#"[{"name":"ci/test","state":"SUCCESS","bucket":"pass","link":""}]"#,
                        )
                    } else {
                        ForgeCommandOutput::ok(
                            r#"[{"name":"ci/test","state":"FAILURE","bucket":"fail","link":""},{"name":"ci/lint","state":"PENDING","bucket":"pending","link":""}]"#,
                        )
                    }
                }
                (Some("api"), Some("graphql")) => ForgeCommandOutput::ok(
                    r#"{"data":{"repository":{"pullRequest":{"reviewThreads":{"nodes":[]}}}}}"#,
                ),
                _ => ForgeCommandOutput::err(1, format!("unexpected gh args: {joined}")),
            }
        });

        let human = run_ord_with_env(&ord, &["pr", "status", "--stack"], &[]);
        assert!(human.status.success(), "{human:?}");
        let human_text = stdout(&human);
        assert!(human_text.contains("1. feat/one -> main | PR #10 [OPEN] One | checks: pass (pass=1 fail=0 pending=0) | review: APPROVED"), "{human_text}");
        assert!(human_text.contains("*2. feat/two -> feat/one | PR #11 [OPEN] Two | checks: fail (pass=0 fail=1 pending=1) | review: CHANGES_REQUESTED"), "{human_text}");

        let json_out = run_ord_with_env(&ord, &["pr", "status", "--stack", "--json"], &[]);
        assert!(json_out.status.success(), "{json_out:?}");
        let json_text = stdout(&json_out);
        assert!(json_text.contains("\"stack\":true"), "{json_text}");
        assert!(json_text.contains("\"ready\":true"), "{json_text}");
        assert!(json_text.contains("\"ready\":false"), "{json_text}");
    }

    #[test]
    fn cli_pr_merge_stack_enforces_preflight_plans_dry_run_and_lands_bottom_to_top() {
        let ord = colocated_with_remote("pr-merge-stack", "git@github.com:acme/widgets.git");
        assert!(run_ord(&ord, &["switch", "-c", "feat/one"])
            .status
            .success());
        fs::write(ord.work().join("one.txt"), "1\n").unwrap();
        assert!(run_ord(&ord, &["save", "-m", "One"]).status.success());

        assert!(run_ord(&ord, &["switch", "-c", "feat/two"])
            .status
            .success());
        fs::write(ord.work().join("two.txt"), "2\n").unwrap();
        assert!(run_ord(&ord, &["save", "-m", "Two"]).status.success());

        assert!(run_ord(&ord, &["switch", "-c", "feat/three"])
            .status
            .success());
        fs::write(ord.work().join("three.txt"), "3\n").unwrap();
        assert!(run_ord(&ord, &["save", "-m", "Three"]).status.success());

        let calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let blocked_mode = Arc::new(AtomicBool::new(true));
        let edits: Arc<Mutex<BTreeMap<String, String>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let calls_hook = Arc::clone(&calls);
        let blocked_hook = Arc::clone(&blocked_mode);
        let edits_hook = Arc::clone(&edits);
        let _forge = mock_forge_commands(move |tool, args| {
            assert_eq!(tool, "gh");
            let joined = args.join(" ");
            calls_hook.lock().unwrap().push(joined.clone());
            let is_blocked = blocked_hook.load(Ordering::SeqCst);
            match (args.first().map(String::as_str), args.get(1).map(String::as_str)) {
                (Some("pr"), Some("list")) => match arg_value(args, "--head") {
                    Some("feat/one") => ForgeCommandOutput::ok(
                        "10\tOne\tOPEN\talice\tmain\tfeat/one\taaaa\thttps://github.com/acme/widgets/pull/10\t\n",
                    ),
                    Some("feat/two") => ForgeCommandOutput::ok(
                        "11\tTwo\tOPEN\talice\tfeat/one\tfeat/two\tbbbb\thttps://github.com/acme/widgets/pull/11\t\n",
                    ),
                    Some("feat/three") => ForgeCommandOutput::ok(
                        "12\tThree\tOPEN\talice\tfeat/two\tfeat/three\tcccc\thttps://github.com/acme/widgets/pull/12\t\n",
                    ),
                    _ => ForgeCommandOutput::ok(""),
                },
                (Some("pr"), Some("view")) => {
                    let num = args.get(2).map(String::as_str).unwrap_or_default();
                    if joined.contains("reviewDecision") {
                        if is_blocked && num == "11" {
                            ForgeCommandOutput::ok(
                                r#"{"reviewDecision":"REVIEW_REQUIRED","reviews":[],"comments":[]}"#,
                            )
                        } else {
                            ForgeCommandOutput::ok(
                                r#"{"reviewDecision":"APPROVED","reviews":[],"comments":[]}"#,
                            )
                        }
                    } else if num == "10" {
                        ForgeCommandOutput::ok(
                            "10\tOne\tOPEN\talice\tmain\tfeat/one\taaaa\thttps://github.com/acme/widgets/pull/10\tBody 1\tfalse\n",
                        )
                    } else if num == "11" {
                        let draft = if is_blocked { "true" } else { "false" };
                        ForgeCommandOutput::ok(format!(
                            "11\tTwo\tOPEN\talice\tfeat/one\tfeat/two\tbbbb\thttps://github.com/acme/widgets/pull/11\tBody 2\t{draft}\n"
                        ))
                    } else {
                        ForgeCommandOutput::ok(
                            "12\tThree\tOPEN\talice\tfeat/two\tfeat/three\tcccc\thttps://github.com/acme/widgets/pull/12\tBody 3\\n\\n<!-- ord-stack:begin -->\\n### Stack\\n1. [#10](https://github.com/acme/widgets/pull/10) `feat/one` <- `main`\\n2. [#11](https://github.com/acme/widgets/pull/11) `feat/two` <- `feat/one`\\n3. **[#12](https://github.com/acme/widgets/pull/12) `feat/three`** <- `feat/two` (this PR)\\n<!-- ord-stack:end -->\tfalse\n",
                        )
                    }
                }
                (Some("pr"), Some("checks")) => {
                    if is_blocked && args.get(2).map(String::as_str) == Some("11") {
                        ForgeCommandOutput::ok(
                            r#"[{"name":"ci/test","state":"FAILURE","bucket":"fail","link":""}]"#,
                        )
                    } else {
                        ForgeCommandOutput::ok(
                            r#"[{"name":"ci/test","state":"SUCCESS","bucket":"pass","link":""}]"#,
                        )
                    }
                }
                (Some("api"), Some("graphql")) => ForgeCommandOutput::ok(
                    r#"{"data":{"repository":{"pullRequest":{"reviewThreads":{"nodes":[]}}}}}"#,
                ),
                (Some("pr"), Some("merge")) => ForgeCommandOutput::ok(""),
                (Some("pr"), Some("edit")) => {
                    let pr_num = args.get(2).map(String::as_str).unwrap_or_default().to_owned();
                    let base_val = arg_value(args, "--base").unwrap_or_default();
                    let body_val = arg_value(args, "--body").unwrap_or_default();
                    edits_hook
                        .lock()
                        .unwrap()
                        .insert(pr_num, format!("BASE={base_val}\n{body_val}"));
                    ForgeCommandOutput::ok("")
                }
                _ => ForgeCommandOutput::err(1, format!("unexpected gh args: {joined}")),
            }
        });

        // 1. Preflight failure must refuse before executing ANY merge.
        let blocked =
            run_ord_with_env(&ord, &["pr", "merge", "--stack", "--upto", "feat/two"], &[]);
        assert!(!blocked.status.success());
        let err = String::from_utf8_lossy(&blocked.stderr);
        assert!(err.contains("stack merge preflight failed"), "{err}");
        assert!(err.contains("marked as draft"), "{err}");
        assert!(err.contains("failing CI checks"), "{err}");
        assert!(!calls.lock().unwrap().join("\n").contains("pr merge"));

        // Switch stand-in to ready mode and reset log.
        blocked_mode.store(false, Ordering::SeqCst);
        calls.lock().unwrap().clear();

        // 2. `--dry-run` plans all ordered merge, retarget, and refresh commands without executing them.
        let dry_run = run_ord_with_env(
            &ord,
            &[
                "pr",
                "merge",
                "--stack",
                "--upto",
                "feat/two",
                "--squash",
                "--delete-branch",
                "--dry-run",
                "--json",
            ],
            &[],
        );
        assert!(dry_run.status.success(), "{dry_run:?}");
        let dry_json = stdout(&dry_run);
        assert!(dry_json.contains("\"dry_run\":true"), "{dry_json}");
        assert!(
            dry_json.contains("\"action\":\"merge\",\"number\":10"),
            "{dry_json}"
        );
        assert!(
            dry_json.contains("\"action\":\"retarget\",\"number\":11"),
            "{dry_json}"
        );
        assert!(
            dry_json.contains("\"action\":\"merge\",\"number\":11"),
            "{dry_json}"
        );
        assert!(
            dry_json.contains("\"action\":\"retarget-and-refresh\",\"number\":12"),
            "{dry_json}"
        );
        let dry_log = calls.lock().unwrap().join("\n");
        assert!(!dry_log.contains("pr merge"));
        assert!(!dry_log.contains("pr edit"));

        // 3. Live execution merges bottom-to-top, retargets child to trunk, and refreshes surviving #12.
        calls.lock().unwrap().clear();
        let live = run_ord_with_env(
            &ord,
            &[
                "pr",
                "merge",
                "--stack",
                "--upto",
                "11",
                "--squash",
                "--delete-branch",
                "--json",
            ],
            &[],
        );
        assert!(
            live.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&live.stdout),
            String::from_utf8_lossy(&live.stderr)
        );
        let live_json = stdout(&live);
        assert!(live_json.contains("\"dry_run\":false"), "{live_json}");
        assert!(live_json.contains("\"merged\":[{\"number\":10,\"head_ref\":\"feat/one\"},{\"number\":11,\"head_ref\":\"feat/two\"}]"), "{live_json}");

        let log_content = calls.lock().unwrap().join("\n");
        let mut_ops: Vec<&str> = log_content
            .lines()
            .filter(|l| l.starts_with("pr merge ") || l.starts_with("pr edit "))
            .collect();
        assert_eq!(mut_ops.len(), 4, "{mut_ops:?}");
        assert!(mut_ops[0].starts_with("pr merge 10 "), "{mut_ops:?}");
        assert!(
            mut_ops[1].starts_with("pr edit 11 ") && mut_ops[1].contains("--base main"),
            "{mut_ops:?}"
        );
        assert!(mut_ops[2].starts_with("pr merge 11 "), "{mut_ops:?}");
        assert!(
            mut_ops[3].starts_with("pr edit 12 ") && mut_ops[3].contains("--base main"),
            "{mut_ops:?}"
        );

        let edits_map = edits.lock().unwrap();
        let pr12 = edits_map.get("12").unwrap();
        assert!(pr12.starts_with("BASE=main\n"), "{pr12}");
        assert!(!pr12.contains("feat/one"), "{pr12}");
        assert!(!pr12.contains("feat/two"), "{pr12}");
        assert!(pr12.contains("`feat/three`** <- `main`"), "{pr12}");
    }

    #[test]
    fn cli_pr_comments_renders_multiline_bodies_sanitizes_controls_and_styles_github_and_gitlab() {
        let gh_ord = colocated_with_remote(
            "pr-comments-multiline-gh",
            "git@github.com:acme/widgets.git",
        );
        {
            let _forge = mock_forge_commands(|tool, args| {
                assert_eq!(tool, "gh");
                let joined = args.join(" ");
                match (args.first().map(String::as_str), args.get(1).map(String::as_str)) {
                    (Some("pr"), Some("view")) if joined.contains("reviewDecision") => {
                        ForgeCommandOutput::ok(
                            r#"{"reviewDecision":"CHANGES_REQUESTED","reviews":[{"author":{"login":"alice"},"state":"CHANGES_REQUESTED","body":"Review line 1\r\n\tReview line 2\n\nReview para 2","submittedAt":"2026-12-20T10:00:00Z"}],"comments":[{"author":{"login":"bob"},"body":"Top line 1\r\nEsc \u001b[31mred\u001b[0m\rbare\nBidi \u202eend","createdAt":"2026-12-20T09:00:00Z"}]}"#,
                        )
                    }
                    (Some("pr"), Some("view")) => ForgeCommandOutput::ok(
                        "42\tAdd parser\tOPEN\tdev\tmain\tfeat/parser\tabcd1234\thttps://github.com/acme/widgets/pull/42\tPR body\tfalse\n",
                    ),
                    (Some("api"), Some("graphql")) => ForgeCommandOutput::ok(
                        r#"{"data":{"repository":{"pullRequest":{"reviewThreads":{"nodes":[{"isResolved":true,"path":"src/done.rs","line":5,"comments":{"nodes":[{"author":{"login":"alice"},"body":"Resolved line 1\nResolved line 2","createdAt":"2026-12-20T10:01:00Z"}]}},{"isResolved":false,"path":"src/lib.rs","line":42,"comments":{"nodes":[{"author":{"login":"alice"},"body":"Inline line 1\r\n\tInline code\r\n\u001b[31mboom\rmid","createdAt":"2026-12-20T10:02:00Z"}]}}]}}}}}"#,
                    ),
                    _ => ForgeCommandOutput::err(1, format!("unexpected gh args: {joined}")),
                }
            });

            let gh_plain =
                run_ord_with_env(&gh_ord, &["--color=never", "pr", "comments", "42"], &[]);
            assert!(gh_plain.status.success(), "{}", stderr(&gh_plain));
            let plain_text = stdout(&gh_plain);
            assert!(!plain_text.as_bytes().contains(&0x1b), "{plain_text}");
            assert!(!plain_text.contains("\\x0a"), "{plain_text}");
            assert!(!plain_text.contains("Review line 1\\x0d"), "{plain_text}");
            assert!(!plain_text.contains("Inline line 1\\x0d"), "{plain_text}");
            assert!(
                plain_text.contains(
                    "  [CHANGES_REQUESTED] @alice: Review line 1\n    \tReview line 2\n\n    Review para 2\n"
                ),
                "{plain_text}"
            );
            assert!(
                plain_text.contains(
                    "  @bob: Top line 1\n    Esc \\x1b[31mred\\x1b[0m\\x0dbare\n    Bidi \\xe2\\x80\\xaeend\n"
                ),
                "{plain_text}"
            );
            assert!(
                plain_text.contains(
                    "    @alice: Inline line 1\n      \tInline code\n      \\x1b[31mboom\\x0dmid\n"
                ),
                "{plain_text}"
            );

            let gh_colored = run_ord_with_env(
                &gh_ord,
                &["--color=always", "pr", "comments", "42"],
                &[("TERM", Some(OsStr::new("xterm-256color")))],
            );
            assert!(gh_colored.status.success(), "{}", stderr(&gh_colored));
            let colored_text = stdout(&gh_colored);
            assert!(colored_text.as_bytes().contains(&0x1b), "{colored_text}");
            assert_eq!(strip_ansi(&colored_text), plain_text);
            assert!(colored_text.contains("\x1b[1;32m[resolved]\x1b[0m"));
            assert!(colored_text.contains("\x1b[1;33m[unresolved]\x1b[0m"));

            let gh_no_color = run_ord_with_env(
                &gh_ord,
                &["pr", "comments", "42"],
                &[
                    ("NO_COLOR", Some(OsStr::new("1"))),
                    ("CLICOLOR_FORCE", Some(OsStr::new("1"))),
                ],
            );
            assert!(gh_no_color.status.success(), "{}", stderr(&gh_no_color));
            assert!(!gh_no_color.stdout.contains(&0x1b));

            let view_plain = run_ord_with_env(
                &gh_ord,
                &[
                    "--color=never",
                    "pr",
                    "view",
                    "42",
                    "--no-diff",
                    "--comments",
                ],
                &[],
            );
            let view_colored = run_ord_with_env(
                &gh_ord,
                &[
                    "--color=always",
                    "pr",
                    "view",
                    "42",
                    "--no-diff",
                    "--comments",
                ],
                &[("TERM", Some(OsStr::new("xterm-256color")))],
            );
            assert!(view_plain.status.success() && view_colored.status.success());
            let (vp, vc) = (stdout(&view_plain), stdout(&view_colored));
            assert!(!vp.as_bytes().contains(&0x1b) && vc.as_bytes().contains(&0x1b));
            assert!(vp.contains("Review line 1\n    \tReview line 2"));
            assert_eq!(strip_ansi(&vc), vp);
        }

        let gl_ord = colocated_with_remote(
            "pr-comments-multiline-gl",
            "git@gitlab.com:team/sub/app.git",
        );
        let _forge = mock_forge_commands(|tool, args| {
            assert_eq!(tool, "glab");
            match (
                args.first().map(String::as_str),
                args.get(1).map(String::as_str),
            ) {
                (Some("api"), Some(endpoint)) if endpoint.ends_with("/approvals") => {
                    ForgeCommandOutput::ok(
                        r#"{"approved":true,"approvals_left":0,"approved_by":[{"user":{"username":"carol"}}]}"#,
                    )
                }
                (Some("api"), Some(endpoint)) if endpoint.ends_with("/discussions") => {
                    ForgeCommandOutput::ok(
                        r#"[{"id":"d1","notes":[{"system":false,"author":{"username":"dave"},"body":"GL top 1\r\nGL top 2","created_at":"2026-12-20T08:00:00Z"}]},{"id":"d2","notes":[{"system":false,"author":{"username":"carol"},"body":"GL inline 1\nGL inline 2","created_at":"2026-12-20T08:05:00Z","resolvable":true,"resolved":false,"position":{"new_path":"src/gl.rs","new_line":14}}]}]"#,
                    )
                }
                _ => {
                    ForgeCommandOutput::err(1, format!("unexpected glab args: {}", args.join(" ")))
                }
            }
        });

        let gl_plain = run_ord_with_env(&gl_ord, &["--color=never", "pr", "comments", "19"], &[]);
        assert!(gl_plain.status.success(), "{}", stderr(&gl_plain));
        let gl_text = stdout(&gl_plain);
        assert!(!gl_text.contains("\\x0a") && !gl_text.contains("\\x0d"));
        assert!(gl_text.contains("  @dave: GL top 1\n    GL top 2\n"));
        assert!(gl_text.contains("    @carol: GL inline 1\n      GL inline 2\n"));
    }

    #[test]
    fn cli_pr_status_stack_styles_colors_and_shows_gitlab_no_mr_label() {
        let gl_ord = colocated_with_remote("pr-stack-gl", "git@gitlab.com:team/sub/app.git");
        for (branch, file, msg) in [
            ("feat/one", "one.txt", "One"),
            ("feat/two", "two.txt", "Two"),
        ] {
            assert!(run_ord(&gl_ord, &["switch", "-c", branch]).status.success());
            fs::write(gl_ord.work().join(file), format!("{msg}\n")).unwrap();
            assert!(run_ord(&gl_ord, &["save", "-m", msg]).status.success());
        }

        let _forge = mock_forge_commands(|tool, args| {
            assert_eq!(tool, "glab");
            let joined = args.join(" ");
            match (
                args.first().map(String::as_str),
                args.get(1).map(String::as_str),
            ) {
                (Some("mr"), Some("list")) if joined.contains("feat/one") => {
                    ForgeCommandOutput::ok(
                        r#"[{"iid":7,"title":"Layer one","state":"opened","author":{"username":"carol"},"target_branch":"main","source_branch":"feat/one","sha":"aaaa","web_url":"https://gitlab.com/team/sub/app/-/merge_requests/7","draft":false}]"#,
                    )
                }
                (Some("mr"), Some("list")) => ForgeCommandOutput::ok("[]\n"),
                (Some("mr"), Some("view")) => ForgeCommandOutput::ok(
                    r#"{"iid":7,"title":"Layer one","state":"opened","author":{"username":"carol"},"target_branch":"main","source_branch":"feat/one","sha":"aaaa","web_url":"https://gitlab.com/team/sub/app/-/merge_requests/7","description":"desc","draft":false,"head_pipeline":{"id":101,"status":"success","web_url":"https://gitlab.com/p/101"}}"#,
                ),
                (Some("api"), Some(endpoint)) if endpoint.ends_with("/approvals") => {
                    ForgeCommandOutput::ok(
                        r#"{"approved":true,"approvals_left":0,"approved_by":[{"user":{"username":"carol"}}]}"#,
                    )
                }
                (Some("api"), Some(endpoint)) if endpoint.ends_with("/discussions") => {
                    ForgeCommandOutput::ok("[]\n")
                }
                _ => ForgeCommandOutput::err(1, format!("unexpected glab args: {joined}")),
            }
        });

        let plain = run_ord_with_env(&gl_ord, &["--color=never", "pr", "status", "--stack"], &[]);
        let colored = run_ord_with_env(
            &gl_ord,
            &["--color=always", "pr", "status", "--stack"],
            &[("TERM", Some(OsStr::new("xterm-256color")))],
        );
        assert!(plain.status.success(), "{}", stderr(&plain));
        assert!(colored.status.success(), "{}", stderr(&colored));
        let (plain_text, colored_text) = (stdout(&plain), stdout(&colored));
        assert!(!plain_text.as_bytes().contains(&0x1b), "{plain_text}");
        assert!(colored_text.as_bytes().contains(&0x1b), "{colored_text}");
        assert_eq!(strip_ansi(&colored_text), plain_text);
        assert!(
            plain_text.contains("1. feat/one -> main | MR #7 [OPEN] Layer one | checks: pass (pass=1 fail=0 pending=0) | review: APPROVED"),
            "{plain_text}"
        );
        assert!(
            plain_text.contains("*2. feat/two -> feat/one | (no MR) | checks: none | review: none"),
            "{plain_text}"
        );
        assert!(!plain_text.contains("(no PR)"), "{plain_text}");
    }

    #[test]
    fn cli_pr_comments_and_status_stack_honor_pager_and_no_pager() {
        let ord =
            colocated_with_remote("pr-comments-stack-pager", "git@github.com:acme/widgets.git");
        assert!(run_ord(&ord, &["switch", "-c", "feat/one"])
            .status
            .success());
        fs::write(ord.work().join("one.txt"), "1\n").unwrap();
        assert!(run_ord(&ord, &["save", "-m", "One"]).status.success());

        let tools = TestDir::new_executable("pr-comments-stack-pager-tools");
        let gh = write_executable(
            &tools,
            "fake-gh-pager.sh",
            r#"#!/bin/sh
set -eu
case "$1:$2:$*" in
  pr:list:*) printf '10\tOne\tOPEN\talice\tmain\tfeat/one\taaaa\thttps://github.com/acme/widgets/pull/10\t\n' ;;
  pr:view:*reviewDecision*) printf '%s\n' '{"reviewDecision":"APPROVED","reviews":[],"comments":[]}' ;;
  pr:view:*) printf '10\tOne\tOPEN\talice\tmain\tfeat/one\taaaa\thttps://github.com/acme/widgets/pull/10\tBody\tfalse\n' ;;
  pr:checks:*) printf '%s\n' '[{"name":"ci/test","state":"SUCCESS","bucket":"pass","link":""}]' ;;
  api:graphql:*) printf '%s\n' '{"data":{"repository":{"pullRequest":{"reviewThreads":{"nodes":[]}}}}}' ;;
  *) echo "unexpected gh args: $*" >&2; exit 1 ;;
esac
"#,
        );

        let pager_log = tools.path().join("pager.log");
        let fake_pager = write_executable(
            &tools,
            "fake-pager.sh",
            &format!(
                "#!/bin/sh\nprintf 'PAGED\\n' >> \"{}\"\ncat\n",
                pager_log.display()
            ),
        );
        let config_home = tools.path().join("config-home");
        fs::create_dir_all(&config_home).unwrap();
        let cfg = run_ord_with_env(
            &ord,
            &[
                "config",
                "set",
                "--global",
                "ui.pager",
                fake_pager.to_str().unwrap(),
            ],
            &[("ORD_CONFIG_HOME", Some(config_home.as_os_str()))],
        );
        assert!(cfg.status.success(), "{}", stderr(&cfg));

        let env_pairs: Vec<(&str, Option<&OsStr>)> = vec![
            ("ORD_GH", Some(gh.as_os_str())),
            ("ORD_CONFIG_HOME", Some(config_home.as_os_str())),
            ("TERM", Some(OsStr::new("xterm-256color"))),
        ];
        for args in [
            &["pr", "comments", "10"][..],
            &["pr", "status", "--stack"][..],
        ] {
            let _ = fs::remove_file(&pager_log);
            let paged = run_ord_in_pty_with_env(&ord, args, &env_pairs, b"");
            assert!(
                paged.status.success(),
                "{args:?} PTY failed: {}",
                paged.text
            );
            assert!(
                read_log(&pager_log).contains("PAGED"),
                "{args:?} did not page"
            );

            let _ = fs::remove_file(&pager_log);
            let mut no_pager_args = vec!["--no-pager"];
            no_pager_args.extend_from_slice(args);
            let unpaged = run_ord_in_pty_with_env(&ord, &no_pager_args, &env_pairs, b"");
            assert!(
                unpaged.status.success(),
                "{args:?} --no-pager failed: {}",
                unpaged.text
            );
            assert!(!pager_log.exists(), "{args:?} --no-pager invoked pager");
        }
    }
}
