//! End-to-end integration tests for `ord pr` pre-push export, head-filtered
//! stack updates, `ord pr sync`, daily lifecycle subcommands, and inline reviews.

#[cfg(unix)]
mod unix_pr_lifecycle_tests {
    use std::collections::BTreeMap;
    use std::ffi::OsStr;
    use std::fs;
    use std::sync::{Arc, Mutex, OnceLock};

    use pqvcs_cli_test_support::fixture::copy_dir_linking_objects;
    use pqvcs_cli_test_support::forge::{arg_value, mock_forge_commands, ForgeCommandOutput};
    use pqvcs_cli_test_support::git::{
        append_git_config_at, colocated_with_bare_origin, colocated_with_remote,
        colocated_with_two_branch_stack_bare_origin, disable_git_maintenance_at, git_in_dir,
        git_text, ok_ord_in_process, rewrite_origin_url, run_ord_in_process,
        run_ord_in_process_with_env, RepoTemplate,
    };
    use pqvcs_cli_test_support::{shared_keys, stdout, OrdHarness, TestDir};

    fn run_ord(ord: &OrdHarness, args: &[&str]) -> std::process::Output {
        run_ord_in_process(ord, args)
    }

    fn run_ord_with_env(
        ord: &OrdHarness,
        args: &[&str],
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> std::process::Output {
        run_ord_in_process_with_env(ord, &ord.work(), args, extra_env)
    }

    static PR_SYNC_PREMERGED_TEMPLATE: OnceLock<RepoTemplate> = OnceLock::new();

    fn instantiate_pr_sync_premerged(name: &str) -> OrdHarness {
        let template = PR_SYNC_PREMERGED_TEMPLATE.get_or_init(|| {
            RepoTemplate::sharing_keys("shared-pr-sync-premerged", shared_keys(), |ord| {
                let (seeded, seeded_bare) =
                    colocated_with_two_branch_stack_bare_origin("pr-sync-seed");
                copy_dir_linking_objects(&seeded.work(), &ord.work());
                let bare = ord.dir().join("origin.git");
                copy_dir_linking_objects(&seeded_bare, &bare);
                rewrite_origin_url(&ord.work(), &bare);

                // Simulate PR #10 (`feat/base`) merged into `main` on the bare remote via a temp clone.
                let merge_dir = TestDir::new("pr-sync-template-merge");
                let clone_path = merge_dir.path().join("clone");
                git_in_dir(
                    merge_dir.path(),
                    ord,
                    &[
                        "-c",
                        "maintenance.auto=false",
                        "-c",
                        "gc.auto=0",
                        "clone",
                        "--quiet",
                        "--template=",
                        bare.to_str().unwrap(),
                        clone_path.to_str().unwrap(),
                    ],
                );
                disable_git_maintenance_at(&clone_path);
                append_git_config_at(
                    &clone_path,
                    "\n[user]\n\tname = Merger\n\temail = merger@example.com\n",
                );
                git_in_dir(&clone_path, ord, &["checkout", "-q", "main"]);
                git_in_dir(
                    &clone_path,
                    ord,
                    &[
                        "merge",
                        "--no-ff",
                        "-q",
                        "origin/feat/base",
                        "-m",
                        "Merge PR #10",
                    ],
                );
                fs::write(clone_path.join("upstream.txt"), "from upstream\n").unwrap();
                git_in_dir(&clone_path, ord, &["add", "upstream.txt"]);
                git_in_dir(
                    &clone_path,
                    ord,
                    &["commit", "-q", "-m", "Upstream main advance"],
                );
                git_in_dir(&clone_path, ord, &["push", "-q", "origin", "main"]);
            })
        });
        let ord = template.instantiate(name);
        let bare = ord.dir().join("origin.git");
        copy_dir_linking_objects(&template.ord().dir().join("origin.git"), &bare);
        rewrite_origin_url(&ord.work(), &bare);
        ord
    }

    #[test]
    fn cli_pr_create_push_exports_stale_ordinality_commits_before_pushing() {
        let (ord, bare) = colocated_with_bare_origin("pr-push-export");

        // Create a feature branch, then record an Ordinality commit while Git is
        // unavailable so `refs/heads/feat/stale-export` remains stale at `main`.
        ok_ord_in_process(&ord, &["switch", "-c", "feat/stale-export"]);
        let main_sha = git_text(&ord, &["rev-parse", "main"]).trim().to_owned();
        fs::write(ord.work().join("export_me.txt"), "fresh commit\n").unwrap();
        let missing_git = ord.dir().join("missing-git");
        let save_out = run_ord_with_env(
            &ord,
            &["save", "-m", "Add unexported work"],
            &[("ORD_GIT", Some(missing_git.as_os_str()))],
        );
        assert!(save_out.status.success(), "{save_out:?}");
        assert_eq!(
            git_text(&ord, &["rev-parse", "feat/stale-export"]).trim(),
            main_sha,
            "Git ref should still be stale before `ord pr create --push`"
        );

        let _forge = mock_forge_commands(|tool, args| {
            assert_eq!(tool, "gh");
            match (
                args.first().map(String::as_str),
                args.get(1).map(String::as_str),
            ) {
                (Some("pr"), Some("list")) => ForgeCommandOutput::ok(""),
                (Some("pr"), Some("create")) => {
                    ForgeCommandOutput::ok("https://github.com/acme/widgets/pull/77\n")
                }
                _ => {
                    ForgeCommandOutput::err(1, format!("unexpected gh args: {}\n", args.join(" ")))
                }
            }
        });

        let out = run_ord_with_env(
            &ord,
            &[
                "pr",
                "create",
                "--push",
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

        // The stale local Git branch must have been re-exported before pushing,
        // and the bare remote must now contain `export_me.txt`.
        let remote_sha = std::process::Command::new("git")
            .args([
                "--git-dir",
                bare.to_str().unwrap(),
                "rev-parse",
                "refs/heads/feat/stale-export",
            ])
            .output()
            .unwrap();
        assert!(remote_sha.status.success(), "{remote_sha:?}");
        let remote_head = String::from_utf8_lossy(&remote_sha.stdout)
            .trim()
            .to_owned();
        assert_ne!(
            remote_head, main_sha,
            "expected exported Ordinality commit to be pushed, not stale main"
        );
        let remote_file = std::process::Command::new("git")
            .args([
                "--git-dir",
                bare.to_str().unwrap(),
                "show",
                "refs/heads/feat/stale-export:export_me.txt",
            ])
            .output()
            .unwrap();
        assert!(remote_file.status.success(), "{remote_file:?}");
        assert_eq!(
            String::from_utf8_lossy(&remote_file.stdout),
            "fresh commit\n"
        );
    }

    #[test]
    fn cli_pr_create_stack_uses_head_filter_and_refreshes_stack_links_and_proof() {
        let ord = colocated_with_remote("pr-stack-refresh", "git@github.com:acme/widgets.git");

        assert!(run_ord(&ord, &["switch", "-c", "feat/base"])
            .status
            .success());
        fs::write(ord.work().join("base.txt"), "layer 1\n").unwrap();
        assert!(
            run_ord(&ord, &["save", "-m", "Add base layer\n\nBase body"])
                .status
                .success()
        );

        assert!(run_ord(&ord, &["switch", "-c", "feat/top"])
            .status
            .success());
        fs::write(ord.work().join("top.txt"), "layer 2\n").unwrap();
        // Create an offline `.ocp` proof bundle for `--attach-proof`.
        let proof_out = run_ord(&ord, &["proof", "create"]);
        assert!(proof_out.status.success(), "{proof_out:?}");
        let _ = run_ord(&ord, &["save", "-m", "Add top layer\n\nTop body"]);

        let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let bodies: Arc<Mutex<BTreeMap<String, String>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let log_inner = Arc::clone(&log);
        let bodies_inner = Arc::clone(&bodies);

        let _forge = mock_forge_commands(move |tool, args| {
            assert_eq!(tool, "gh");
            log_inner.lock().unwrap().push(args.join(" "));
            match (
                args.first().map(String::as_str),
                args.get(1).map(String::as_str),
            ) {
                (Some("pr"), Some("list")) => match arg_value(args, "--head") {
                    Some("feat/base") => ForgeCommandOutput::ok(
                        "10\tAdd base layer\tOPEN\talice\tmain\tfeat/base\taaaa\thttps://github.com/acme/widgets/pull/10\tBase body\n",
                    ),
                    Some("feat/top") => ForgeCommandOutput::ok(
                        "11\tAdd top layer\tOPEN\talice\tfeat/base\tfeat/top\tbbbb\thttps://github.com/acme/widgets/pull/11\tTop body\n",
                    ),
                    None => ForgeCommandOutput::ok(
                        "10\tAdd base layer\tOPEN\talice\tmain\tfeat/base\taaaa\thttps://github.com/acme/widgets/pull/10\tBase body\n\
                         11\tAdd top layer\tOPEN\talice\tfeat/base\tfeat/top\tbbbb\thttps://github.com/acme/widgets/pull/11\tTop body\n",
                    ),
                    _ => ForgeCommandOutput::ok(""),
                },
                (Some("pr"), Some("edit")) => {
                    if let (Some(pr_num), Some(body)) = (args.get(2), arg_value(args, "--body")) {
                        bodies_inner
                            .lock()
                            .unwrap()
                            .insert(pr_num.clone(), body.to_owned());
                    }
                    ForgeCommandOutput::ok("")
                }
                _ => ForgeCommandOutput::err(
                    1,
                    format!("unexpected gh args: {}\n", args.join(" ")),
                ),
            }
        });

        let out = run_ord_with_env(
            &ord,
            &["pr", "create", "--stack", "--attach-proof", "--json"],
            &[],
        );
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let json_text = stdout(&out);
        assert!(json_text.contains("\"action\":\"updated\""), "{json_text}");

        // Verify a single batched `pr list --state open --limit 100` lookup was used
        // instead of per-branch `--head` queries when fewer than 100 PRs are open.
        let log_text = log.lock().unwrap().join("\n");
        assert!(log_text.contains("--limit 100"), "{log_text}");
        assert!(!log_text.contains("--head feat/base"), "{log_text}");
        assert!(!log_text.contains("--head feat/top"), "{log_text}");
        assert_eq!(
            log_text
                .lines()
                .filter(|l| l.starts_with("pr list"))
                .count(),
            1,
            "{log_text}"
        );

        // Verify both PR bodies received the deterministic stack navigation block
        // and the `.ocp` proof summary markers.
        let body_map = bodies.lock().unwrap();
        let body10 = &body_map["10"];
        let body11 = &body_map["11"];
        for (label, body) in [("pr_10", body10), ("pr_11", body11)] {
            assert!(
                body.contains("<!-- ord-stack:begin -->"),
                "{label} missing stack begin: {body}"
            );
            assert!(
                body.contains("<!-- ord-stack:end -->"),
                "{label} missing stack end: {body}"
            );
            assert!(
                body.contains("#10") && body.contains("#11"),
                "{label} missing stack links: {body}"
            );
            assert!(
                body.contains("<!-- ord-proof:begin -->"),
                "{label} missing proof begin: {body}"
            );
            assert!(
                body.contains("Proof Digest: sha384:"),
                "{label} missing proof digest: {body}"
            );
        }
    }

    fn run_pr_sync_prunes_merged_rebases_pushes_and_retargets(forge: &str, repo_spec: &str) {
        let ord = instantiate_pr_sync_premerged(&format!("pr-sync-{forge}"));
        let is_github = forge == "github";
        let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let log_inner = Arc::clone(&log);

        let _forge = mock_forge_commands(move |tool, args| {
            log_inner.lock().unwrap().push(args.join(" "));
            let a0 = args.first().map(String::as_str);
            let a1 = args.get(1).map(String::as_str);
            if is_github {
                assert_eq!(tool, "gh");
                match (a0, a1) {
                    (Some("pr"), Some("list")) => match arg_value(args, "--head") {
                        Some("feat/base") => ForgeCommandOutput::ok(
                            "10\tAdd base\tMERGED\talice\tmain\tfeat/base\taaaa\thttps://github.com/acme/widgets/pull/10\t\n",
                        ),
                        Some("feat/top") => ForgeCommandOutput::ok(
                            "11\tAdd top\tOPEN\talice\tfeat/base\tfeat/top\tbbbb\thttps://github.com/acme/widgets/pull/11\t\n",
                        ),
                        _ => ForgeCommandOutput::ok(""),
                    },
                    (Some("pr"), Some("edit")) => ForgeCommandOutput::ok(""),
                    _ => ForgeCommandOutput::err(
                        1,
                        format!("unexpected gh args: {}\n", args.join(" ")),
                    ),
                }
            } else {
                assert_eq!(tool, "glab");
                match (a0, a1) {
                    (Some("mr"), Some("list")) => match arg_value(args, "--source-branch") {
                        Some("feat/base") => ForgeCommandOutput::ok(
                            "[{\"iid\":10,\"title\":\"Add base\",\"state\":\"merged\",\"author\":{\"username\":\"alice\"},\"target_branch\":\"main\",\"source_branch\":\"feat/base\",\"sha\":\"aaaa\",\"web_url\":\"https://gitlab.com/org/widgets/-/merge_requests/10\",\"description\":\"\"}]\n",
                        ),
                        Some("feat/top") => ForgeCommandOutput::ok(
                            "[{\"iid\":11,\"title\":\"Add top\",\"state\":\"opened\",\"author\":{\"username\":\"alice\"},\"target_branch\":\"feat/base\",\"source_branch\":\"feat/top\",\"sha\":\"bbbb\",\"web_url\":\"https://gitlab.com/org/widgets/-/merge_requests/11\",\"description\":\"\"}]\n",
                        ),
                        _ => ForgeCommandOutput::ok("[]\n"),
                    },
                    (Some("mr"), Some("update")) => ForgeCommandOutput::ok(""),
                    _ => ForgeCommandOutput::err(
                        1,
                        format!("unexpected glab args: {}\n", args.join(" ")),
                    ),
                }
            }
        });

        // 1. `--dry-run` must not call the forge CLI.
        let dry = run_ord_with_env(
            &ord,
            &[
                "pr",
                "sync",
                "--forge",
                forge,
                "--repo",
                repo_spec,
                "--dry-run",
                "--json",
            ],
            &[],
        );
        assert!(dry.status.success(), "{dry:?}");
        assert!(
            log.lock().unwrap().is_empty(),
            "dry-run must not invoke {forge}"
        );
        let dry_json = stdout(&dry);
        assert!(dry_json.contains("\"command\":\"pr sync\""), "{dry_json}");
        assert!(dry_json.contains("\"dry_run\":true"), "{dry_json}");

        // 2. Live `ord pr sync` prunes feat/base, rebases feat/top onto new main,
        // pushes feat/top, and retargets PR/MR #11 to `main`.
        let live = run_ord_with_env(
            &ord,
            &[
                "pr", "sync", "--forge", forge, "--repo", repo_spec, "--json",
            ],
            &[],
        );
        assert!(
            live.status.success(),
            "forge={forge} stdout={} stderr={}",
            String::from_utf8_lossy(&live.stdout),
            String::from_utf8_lossy(&live.stderr)
        );
        let live_json = stdout(&live);
        assert!(
            live_json.contains("\"pruned_branches\":[\"feat/base\"]"),
            "{live_json}"
        );
        assert!(
            live_json.contains("\"rebased_branches\":[\"feat/top\"]"),
            "{live_json}"
        );
        assert!(
            live_json.contains("\"pushed_branches\":[\"feat/top\"]"),
            "{live_json}"
        );
        assert!(live_json.contains("\"base_ref\":\"main\""), "{live_json}");

        // Working copy on `feat/top` now has both `upstream.txt` and `top.txt`.
        assert!(ord.work().join("upstream.txt").exists());
        assert!(ord.work().join("top.txt").exists());

        // Verify forge retarget call.
        let log_text = log.lock().unwrap().join("\n");
        if is_github {
            assert!(
                log_text.contains("pr edit 11 --repo acme/widgets --base main"),
                "{log_text}"
            );
        } else {
            assert!(
                log_text.contains("mr update 11 --repo org/widgets --target-branch main"),
                "{log_text}"
            );
        }
    }

    #[test]
    fn cli_pr_sync_prunes_merged_rebases_pushes_and_retargets_github() {
        run_pr_sync_prunes_merged_rebases_pushes_and_retargets("github", "acme/widgets");
    }

    #[test]
    fn cli_pr_sync_prunes_merged_rebases_pushes_and_retargets_gitlab() {
        run_pr_sync_prunes_merged_rebases_pushes_and_retargets("gitlab", "org/widgets");
    }

    #[test]
    fn cli_pr_daily_lifecycle_subcommands_github_including_dry_run_and_validation() {
        let gh_ord = colocated_with_remote("pr-life-gh", "git@github.com:acme/widgets.git");
        let gh_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let gh_log_inner = Arc::clone(&gh_log);

        let _forge = mock_forge_commands(move |tool, args| {
            assert_eq!(tool, "gh");
            gh_log_inner.lock().unwrap().push(args.join(" "));
            match (
                args.first().map(String::as_str),
                args.get(1).map(String::as_str),
            ) {
                (Some("pr"), Some("checks")) => ForgeCommandOutput::ok(
                    "ci/build\tpass\t12s\thttps://github.com/acme/widgets/runs/1\n",
                ),
                (Some("pr"), Some("diff")) => {
                    ForgeCommandOutput::ok("diff --git a/README.md b/README.md\n+hello\n")
                }
                (Some("pr"), Some("status")) => ForgeCommandOutput::ok(
                    "{\"currentBranch\":{\"number\":42,\"title\":\"Current\",\"state\":\"OPEN\",\"baseRefName\":\"main\",\"headRefName\":\"feat/a\",\"url\":\"https://github.com/acme/widgets/pull/42\"},\"createdBy\":[],\"needsReview\":[]}\n",
                ),
                (Some("pr"), _) => ForgeCommandOutput::ok(""),
                _ => ForgeCommandOutput::err(
                    1,
                    format!("unexpected gh args: {}\n", args.join(" ")),
                ),
            }
        });

        // Dry-run mutating lifecycle commands must not invoke `gh`.
        for args in [
            vec!["pr", "checkout", "42", "--dry-run", "--json"],
            vec![
                "pr",
                "edit",
                "42",
                "--title",
                "New title",
                "--add-label",
                "bug",
                "--dry-run",
                "--json",
            ],
            vec![
                "pr",
                "close",
                "42",
                "--comment",
                "closing",
                "--delete-branch",
                "--dry-run",
                "--json",
            ],
            vec!["pr", "reopen", "42", "--dry-run", "--json"],
            vec!["pr", "ready", "42", "--undo", "--dry-run", "--json"],
        ] {
            let out = run_ord_with_env(&gh_ord, &args, &[]);
            assert!(out.status.success(), "args={args:?} out={out:?}");
            assert!(stdout(&out).contains("\"dry_run\":true"));
        }
        assert!(
            gh_log.lock().unwrap().is_empty(),
            "dry-run commands must not invoke gh"
        );

        // Live GitHub lifecycle commands (JSON & human).
        let checks = run_ord_with_env(&gh_ord, &["pr", "checks", "42", "--json"], &[]);
        assert!(checks.status.success(), "{checks:?}");
        assert!(stdout(&checks).contains("\"name\":\"ci/build\""));

        let diff = run_ord_with_env(&gh_ord, &["pr", "diff", "42"], &[]);
        assert!(diff.status.success(), "{diff:?}");
        assert!(stdout(&diff).contains("diff --git a/README.md"));

        let status = run_ord_with_env(&gh_ord, &["pr", "status", "--json"], &[]);
        assert!(status.status.success(), "{status:?}");
        assert!(stdout(&status).contains("\"command\":\"pr status\""));
        assert!(stdout(&status).contains("\"number\":42"));

        for args in [
            vec!["pr", "checkout", "42"],
            vec![
                "pr",
                "edit",
                "42",
                "--title",
                "Updated",
                "--body",
                "Body",
                "--base",
                "main",
                "--add-label",
                "ready",
                "--remove-label",
                "wip",
            ],
            vec!["pr", "close", "42", "--comment", "Done", "--delete-branch"],
            vec!["pr", "reopen", "42", "--comment", "Reopened"],
            vec!["pr", "ready", "42"],
        ] {
            let out = run_ord_with_env(&gh_ord, &args, &[]);
            assert!(out.status.success(), "args={args:?} out={out:?}");
        }
        let log = gh_log.lock().unwrap().join("\n");
        assert!(log.contains("pr checkout 42 --repo acme/widgets"), "{log}");
        assert!(
            log.contains("pr edit 42 --repo acme/widgets --base main --title Updated --body Body --add-label ready --remove-label wip"),
            "{log}"
        );
        assert!(
            log.contains("pr close 42 --repo acme/widgets --comment Done --delete-branch"),
            "{log}"
        );
        assert!(
            log.contains("pr reopen 42 --repo acme/widgets --comment Reopened"),
            "{log}"
        );
        assert!(log.contains("pr ready 42 --repo acme/widgets"), "{log}");

        // Validation: reject flag-injection on labels and empty `edit`.
        let bad_label = run_ord_with_env(
            &gh_ord,
            &["pr", "edit", "42", "--add-label=--evil", "--json"],
            &[],
        );
        assert!(!bad_label.status.success());

        let empty_edit = run_ord_with_env(&gh_ord, &["pr", "edit", "42", "--json"], &[]);
        assert!(!empty_edit.status.success());
    }

    #[test]
    fn cli_pr_daily_lifecycle_subcommands_gitlab_including_dry_run_and_validation() {
        let gl_ord =
            colocated_with_remote("pr-life-gl", "https://gitlab.com/org/platform/widgets.git");
        let glab_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let glab_log_inner = Arc::clone(&glab_log);

        let _forge = mock_forge_commands(move |tool, args| {
            assert_eq!(tool, "glab");
            glab_log_inner.lock().unwrap().push(args.join(" "));
            match (
                args.first().map(String::as_str),
                args.get(1).map(String::as_str),
            ) {
                (Some("mr"), Some("view")) => ForgeCommandOutput::ok(
                    "{\"iid\":7,\"head_pipeline\":{\"id\":99,\"status\":\"success\",\"web_url\":\"https://gitlab.com/org/platform/widgets/-/pipelines/99\"}}\n",
                ),
                (Some("mr"), Some("diff")) => {
                    ForgeCommandOutput::ok("diff --git a/README.md b/README.md\n+gitlab\n")
                }
                (Some("mr"), Some("list")) => ForgeCommandOutput::ok(
                    "[{\"iid\":7,\"title\":\"GL MR\",\"state\":\"opened\",\"author\":{\"username\":\"bob\"},\"target_branch\":\"main\",\"source_branch\":\"feat/gl\",\"sha\":\"1122\",\"web_url\":\"https://gitlab.com/org/platform/widgets/-/merge_requests/7\"}]\n",
                ),
                (Some("mr"), _) => ForgeCommandOutput::ok(""),
                _ => ForgeCommandOutput::err(
                    1,
                    format!("unexpected glab args: {}\n", args.join(" ")),
                ),
            }
        });

        let gl_checks = run_ord_with_env(&gl_ord, &["pr", "checks", "7", "--json"], &[]);
        assert!(gl_checks.status.success(), "{gl_checks:?}");
        assert!(stdout(&gl_checks).contains("\"name\":\"pipeline #99\""));

        let gl_status = run_ord_with_env(&gl_ord, &["pr", "status", "--json"], &[]);
        assert!(gl_status.status.success(), "{gl_status:?}");
        assert!(stdout(&gl_status).contains("\"forge\":\"gitlab\""));

        for args in [
            vec!["pr", "checkout", "7"],
            vec![
                "pr",
                "edit",
                "7",
                "--title",
                "GL Updated",
                "--add-label",
                "bug",
            ],
            vec!["pr", "close", "7"],
            vec!["pr", "reopen", "7"],
            vec!["pr", "ready", "7", "--undo"],
        ] {
            let out = run_ord_with_env(&gl_ord, &args, &[]);
            assert!(out.status.success(), "args={args:?} out={out:?}");
        }
        let glog = glab_log.lock().unwrap().join("\n");
        assert!(
            glog.contains("mr checkout 7 --repo org/platform/widgets"),
            "{glog}"
        );
        assert!(
            glog.contains("mr update 7 --repo org/platform/widgets --title GL Updated --label bug"),
            "{glog}"
        );
        assert!(
            glog.contains("mr close 7 --repo org/platform/widgets"),
            "{glog}"
        );
        assert!(
            glog.contains("mr reopen 7 --repo org/platform/widgets"),
            "{glog}"
        );
        assert!(
            glog.contains("mr update 7 --repo org/platform/widgets --draft"),
            "{glog}"
        );
    }

    #[test]
    fn cli_pr_inline_review_comments_github_including_dry_run_and_validation() {
        let gh_ord = colocated_with_remote("pr-inline-gh", "git@github.com:acme/widgets.git");
        let gh_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let gh_log_inner = Arc::clone(&gh_log);

        let _forge = mock_forge_commands(move |tool, args| {
            assert_eq!(tool, "gh");
            gh_log_inner.lock().unwrap().push(args.join(" "));
            ForgeCommandOutput::ok("")
        });

        let gh_dry = run_ord_with_env(
            &gh_ord,
            &[
                "pr",
                "review",
                "42",
                "--comment",
                "--path",
                "src/lib.rs",
                "--line",
                "12",
                "--body",
                "Consider helper",
                "--dry-run",
                "--json",
            ],
            &[],
        );
        assert!(gh_dry.status.success(), "{gh_dry:?}");
        assert!(gh_log.lock().unwrap().is_empty());
        let gh_dry_json = stdout(&gh_dry);
        assert!(
            gh_dry_json.contains("\"path\":\"src/lib.rs\""),
            "{gh_dry_json}"
        );
        assert!(gh_dry_json.contains("\"line\":12"), "{gh_dry_json}");

        let gh_live = run_ord_with_env(
            &gh_ord,
            &[
                "pr",
                "review",
                "42",
                "--comment",
                "--path",
                "src/lib.rs",
                "--line",
                "12",
                "--body",
                "Consider helper",
            ],
            &[],
        );
        assert!(gh_live.status.success(), "{gh_live:?}");
        let log = gh_log.lock().unwrap().join("\n");
        assert!(
            log.contains("api repos/acme/widgets/pulls/42/reviews --method POST"),
            "{log}"
        );
        assert!(log.contains("comments[][path]=src/lib.rs"), "{log}");
        assert!(log.contains("comments[][line]=12"), "{log}");

        // Validation: reject missing pair, line 0, traversal path, and flag-injection path.
        for bad_args in [
            vec!["pr", "review", "42", "--path", "src/lib.rs", "--body", "hi"],
            vec!["pr", "review", "42", "--line", "5", "--body", "hi"],
            vec![
                "pr",
                "review",
                "42",
                "--path",
                "src/lib.rs",
                "--line",
                "0",
                "--body",
                "hi",
            ],
            vec![
                "pr",
                "review",
                "42",
                "--path",
                "../secret.txt",
                "--line",
                "5",
                "--body",
                "hi",
            ],
            vec![
                "pr",
                "review",
                "42",
                "--path=--evil",
                "--line",
                "5",
                "--body",
                "hi",
            ],
        ] {
            let out = run_ord_with_env(&gh_ord, &bad_args, &[]);
            assert!(!out.status.success(), "expected failure for {bad_args:?}");
        }
    }

    #[test]
    fn cli_pr_inline_review_comments_gitlab_including_dry_run_and_validation() {
        let gl_ord = colocated_with_remote(
            "pr-inline-gl",
            "https://gitlab.com/org/platform/widgets.git",
        );
        let glab_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let glab_log_inner = Arc::clone(&glab_log);

        let _forge = mock_forge_commands(move |tool, args| {
            assert_eq!(tool, "glab");
            glab_log_inner.lock().unwrap().push(args.join(" "));
            match (
                args.first().map(String::as_str),
                args.get(1).map(String::as_str),
            ) {
                (Some("mr"), Some("view")) => ForgeCommandOutput::ok(
                    "{\"iid\":7,\"diff_refs\":{\"base_sha\":\"aaaa\",\"head_sha\":\"bbbb\",\"start_sha\":\"cccc\"}}\n",
                ),
                (Some("api"), _) => ForgeCommandOutput::ok(""),
                _ => ForgeCommandOutput::err(
                    1,
                    format!("unexpected glab args: {}\n", args.join(" ")),
                ),
            }
        });

        let gl_live = run_ord_with_env(
            &gl_ord,
            &[
                "pr",
                "review",
                "7",
                "--comment",
                "--path",
                "src/main.rs",
                "--line",
                "20",
                "--body",
                "Nit",
                "--json",
            ],
            &[],
        );
        assert!(gl_live.status.success(), "{gl_live:?}");
        let glog = glab_log.lock().unwrap().join("\n");
        assert!(
            glog.contains("api projects/org%2Fplatform%2Fwidgets/merge_requests/7/discussions"),
            "{glog}"
        );
        assert!(glog.contains("position[new_path]=src/main.rs"), "{glog}");
        assert!(glog.contains("position[new_line]=20"), "{glog}");
    }
}
