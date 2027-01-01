//! End-to-end integration tests for Azure DevOps (`az`) and Gitea/Forgejo
//! (`tea`) CLI-backed forge adapters and capability-aware stacked workflows.

#[cfg(unix)]
mod unix_pr_multi_forge_stack_tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use crate::in_process_runner::run_ord_with_env;
    use pqvcs_cli_test_support::forge::{
        arg_value, current_stdin, has_flag, mock_forge_commands, ForgeCommandOutput,
    };
    use pqvcs_cli_test_support::git::{
        colocated_with_two_branch_stack_bare_origin, rewrite_origin_url,
    };
    use pqvcs_cli_test_support::stdout;

    #[derive(Clone)]
    struct SimplePr {
        head: String,
        base: String,
        status: String,
    }

    #[test]
    fn azure_devops_stack_status_reviews_threads_diff_and_merge() {
        let (ord, _bare) = colocated_with_two_branch_stack_bare_origin("pr-az-stack");
        rewrite_origin_url(
            &ord.work(),
            Path::new("https://dev.azure.com/acme/proj/_git/widgets"),
        );

        let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let prs: Arc<Mutex<BTreeMap<u64, SimplePr>>> = Arc::new(Mutex::new(BTreeMap::from([
            (
                50,
                SimplePr {
                    head: "feat/base".to_owned(),
                    base: "main".to_owned(),
                    status: "active".to_owned(),
                },
            ),
            (
                51,
                SimplePr {
                    head: "feat/top".to_owned(),
                    base: "feat/base".to_owned(),
                    status: "active".to_owned(),
                },
            ),
        ])));

        let log_inner = Arc::clone(&log);
        let prs_inner = Arc::clone(&prs);
        let _forge = mock_forge_commands(move |tool, args| {
            assert_eq!(tool, "az");
            log_inner.lock().unwrap().push(args.join(" "));

            let pr_json = |id: u64, map: &BTreeMap<u64, SimplePr>| -> String {
                let pr = &map[&id];
                format!(
                    "{{\"pullRequestId\":{id},\"title\":\"Layer {id}\",\"status\":\"{}\",\"isDraft\":false,\"sourceRefName\":\"refs/heads/{}\",\"targetRefName\":\"refs/heads/{}\",\"createdBy\":{{\"uniqueName\":\"alice\"}},\"description\":\"Body {id}\",\"repository\":{{\"id\":\"repo-uuid-1\",\"webUrl\":\"https://dev.azure.com/acme/proj/_git/widgets\"}},\"lastMergeSourceCommit\":{{\"commitId\":\"src{id}\"}},\"lastMergeTargetCommit\":{{\"commitId\":\"tgt{id}\"}},\"reviewers\":[{{\"uniqueName\":\"bob\",\"vote\":10,\"isRequired\":true}}]}}",
                    pr.status, pr.head, pr.base
                )
            };

            let a0 = args.first().map(String::as_str);
            let a1 = args.get(1).map(String::as_str);
            let a2 = args.get(2).map(String::as_str);
            if a0 == Some("repos") && a1 == Some("pr") {
                match a2 {
                    Some("list") => {
                        let map = prs_inner.lock().unwrap();
                        return match arg_value(args, "--source-branch") {
                            Some("feat/base") => {
                                ForgeCommandOutput::ok(format!("[{}]\n", pr_json(50, &map)))
                            }
                            Some("feat/top") => {
                                ForgeCommandOutput::ok(format!("[{}]\n", pr_json(51, &map)))
                            }
                            _ => ForgeCommandOutput::ok("[]\n"),
                        };
                    }
                    Some("show") => {
                        let id: u64 = arg_value(args, "--id")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                        let map = prs_inner.lock().unwrap();
                        return ForgeCommandOutput::ok(format!("{}\n", pr_json(id, &map)));
                    }
                    Some("policy") => {
                        return ForgeCommandOutput::ok(
                            "[{\"evaluationId\":\"ev-1\",\"status\":\"approved\",\"configuration\":{\"isBlocking\":true,\"type\":{\"displayName\":\"Build Validation\"},\"settings\":{\"displayName\":\"CI Build\"}}}]\n",
                        );
                    }
                    Some("reviewer") => {
                        return ForgeCommandOutput::ok(
                            "[{\"uniqueName\":\"bob\",\"vote\":10,\"isRequired\":true}]\n",
                        );
                    }
                    Some("update") => {
                        let id: u64 = arg_value(args, "--id")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                        let mut map = prs_inner.lock().unwrap();
                        if let Some(pr) = map.get_mut(&id) {
                            if let Some(base) = arg_value(args, "--target-branch") {
                                pr.base = base.to_owned();
                            }
                            if let Some(status) = arg_value(args, "--status") {
                                pr.status = status.to_owned();
                            }
                        }
                        return ForgeCommandOutput::ok(format!("{}\n", pr_json(id, &map)));
                    }
                    Some("complete") => {
                        let id: u64 = arg_value(args, "--id")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                        let mut map = prs_inner.lock().unwrap();
                        map.get_mut(&id).unwrap().status = "completed".to_owned();
                        return ForgeCommandOutput::ok(format!("{}\n", pr_json(id, &map)));
                    }
                    _ => {}
                }
            }

            if a0 == Some("devops") && a1 == Some("invoke") {
                let resource = arg_value(args, "--resource").unwrap_or("");
                let method = arg_value(args, "--http-method").unwrap_or("GET");
                if let Some(in_file) = arg_value(args, "--in-file") {
                    if in_file == "-" {
                        if let Some(payload) = current_stdin() {
                            log_inner.lock().unwrap().push(format!("PAYLOAD:{payload}"));
                        }
                    } else if let Ok(payload) = fs::read_to_string(in_file) {
                        log_inner.lock().unwrap().push(format!("PAYLOAD:{payload}"));
                    }
                }
                return match (resource, method) {
                    ("pullRequestStatuses", "GET") => ForgeCommandOutput::ok(
                        "{\"value\":[{\"id\":1,\"state\":\"succeeded\",\"description\":\"lint\",\"context\":{\"name\":\"ci/lint\"}}]}\n",
                    ),
                    ("pullRequestThreads", "GET") => ForgeCommandOutput::ok(
                        "{\"value\":[{\"id\":900,\"status\":\"active\",\"isDeleted\":false,\"threadContext\":{\"filePath\":\"/src/lib.rs\",\"rightFileStart\":{\"line\":12}},\"comments\":[{\"id\":1,\"author\":{\"uniqueName\":\"bob\"},\"content\":\"Please tighten check\",\"commentType\":\"text\",\"publishedDate\":\"2026-01-01T00:00:00Z\",\"isDeleted\":false}]}]}\n",
                    ),
                    ("pullRequestThreadComments", "POST") => {
                        ForgeCommandOutput::ok("{\"id\":2,\"content\":\"ok\"}\n")
                    }
                    ("pullRequestThreads", "PATCH") => {
                        ForgeCommandOutput::ok("{\"id\":900,\"status\":\"fixed\"}\n")
                    }
                    ("pullRequestIterations", "GET") => ForgeCommandOutput::ok(
                        "{\"value\":[{\"id\":1,\"sourceRefCommit\":{\"commitId\":\"src50\"},\"targetRefCommit\":{\"commitId\":\"tgt50\"}}]}\n",
                    ),
                    ("pullRequestIterationChanges", "GET") => ForgeCommandOutput::ok(
                        "{\"changeEntries\":[{\"changeType\":\"edit\",\"item\":{\"path\":\"/src/lib.rs\"}}]}\n",
                    ),
                    _ => ForgeCommandOutput::err(
                        1,
                        format!("unexpected az args: {}\n", args.join(" ")),
                    ),
                };
            }

            ForgeCommandOutput::err(1, format!("unexpected az args: {}\n", args.join(" ")))
        });

        // 1. Stack status reports live checks + reviewer approvals.
        let status = run_ord_with_env(&ord, &["pr", "status", "--stack", "--json"], &[]);
        assert!(
            status.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&status.stderr)
        );
        let status_json = stdout(&status);
        assert!(
            status_json.contains("\"checks_supported\":true"),
            "{status_json}"
        );
        assert!(
            status_json.contains("\"reviews_supported\":true"),
            "{status_json}"
        );
        assert!(
            status_json.contains("\"summary\":\"pass\""),
            "{status_json}"
        );
        assert!(
            status_json.contains("\"review_decision\":\"APPROVED\""),
            "{status_json}"
        );
        assert!(status_json.contains("\"ready\":true"), "{status_json}");

        // 2. Comments, reply, resolve-thread, and diff work via az devops invoke.
        let comments = run_ord_with_env(&ord, &["pr", "comments", "50", "--json"], &[]);
        assert!(
            comments.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&comments.stderr)
        );
        let comments_json = stdout(&comments);
        assert!(
            comments_json.contains("Please tighten check"),
            "{comments_json}"
        );
        assert!(comments_json.contains("src/lib.rs"), "{comments_json}");

        let reply = run_ord_with_env(
            &ord,
            &["pr", "reply", "50", "--thread", "900", "--body", "Fixed"],
            &[],
        );
        assert!(
            reply.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&reply.stderr)
        );

        let resolve = run_ord_with_env(
            &ord,
            &["pr", "resolve-thread", "50", "--thread", "900"],
            &[],
        );
        assert!(
            resolve.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&resolve.stderr)
        );

        let diff = run_ord_with_env(&ord, &["pr", "diff", "50"], &[]);
        assert!(
            diff.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&diff.stderr)
        );
        assert!(stdout(&diff).contains("src/lib.rs"), "{}", stdout(&diff));

        // 3. Stack merge executes bottom-to-top, restacks against local bare origin, retargets
        //    child PR #51, and completes both.
        rewrite_origin_url(&ord.work(), _bare.as_path());
        let merge = run_ord_with_env(
            &ord,
            &[
                "pr",
                "merge",
                "--forge",
                "azure-devops",
                "--repo",
                "acme/proj/widgets",
                "--stack",
                "--squash",
                "--json",
            ],
            &[],
        );
        assert!(
            merge.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&merge.stderr)
        );
        let merge_json = stdout(&merge);
        assert!(
            merge_json.contains("\"number\":50")
                && merge_json.contains("\"number\":51")
                && merge_json.contains("\"retargeted\":[{\"number\":51"),
            "{merge_json}"
        );
        {
            let map = prs.lock().unwrap();
            assert_eq!(map[&50].status, "completed");
            assert_eq!(map[&51].status, "completed");
            assert_eq!(map[&51].base, "main");
        }
        let log_text = log.lock().unwrap().join("\n");
        assert!(log_text.contains("pullRequestThreadComments"), "{log_text}");
        assert!(log_text.contains("\"status\":\"fixed\""), "{log_text}");
    }

    #[test]
    fn tea_forgejo_stack_workflows_respect_capabilities_and_fail_closed() {
        let (ord, _bare) = colocated_with_two_branch_stack_bare_origin("pr-tea-stack");

        let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let prs: Arc<Mutex<BTreeMap<u64, SimplePr>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let log_inner = Arc::clone(&log);
        let prs_inner = Arc::clone(&prs);

        let _forge = mock_forge_commands(move |tool, args| {
            assert_eq!(tool, "tea");
            log_inner.lock().unwrap().push(args.join(" "));

            let tea_pr_json = |id: u64, pr: &SimplePr| -> String {
                format!(
                    "{{\"index\":{id},\"title\":\"Layer {id}\",\"state\":\"{}\",\"user\":{{\"login\":\"alice\"}},\"base\":{{\"ref\":\"{}\"}},\"head\":{{\"ref\":\"{}\",\"sha\":\"sha{id}\"}},\"url\":\"https://codeberg.org/acme/widgets/pulls/{id}\",\"body\":\"Body {id}\"}}",
                    pr.status, pr.base, pr.head
                )
            };

            if args.first().map(String::as_str) == Some("pulls") {
                match args.get(1).map(String::as_str) {
                    Some("list") => {
                        let map = prs_inner.lock().unwrap();
                        let items: Vec<String> = [60u64, 61u64]
                            .into_iter()
                            .filter_map(|id| map.get(&id).map(|pr| tea_pr_json(id, pr)))
                            .collect();
                        return ForgeCommandOutput::ok(format!("[{}]\n", items.join(",")));
                    }
                    Some("create") => {
                        let head = arg_value(args, "--head").unwrap_or("");
                        let base = arg_value(args, "--base").unwrap_or("main");
                        let id = match head {
                            "feat/base" => 60,
                            "feat/top" => 61,
                            _ => 62,
                        };
                        prs_inner.lock().unwrap().insert(
                            id,
                            SimplePr {
                                head: head.to_owned(),
                                base: base.to_owned(),
                                status: "open".to_owned(),
                            },
                        );
                        return ForgeCommandOutput::ok(format!(
                            "https://codeberg.org/acme/widgets/pulls/{id}\n"
                        ));
                    }
                    Some("merge") => {
                        let id: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
                        prs_inner.lock().unwrap().get_mut(&id).unwrap().status =
                            "merged".to_owned();
                        return ForgeCommandOutput::ok("");
                    }
                    Some("60" | "61") => {
                        let id: u64 = args[1].parse().unwrap();
                        let map = prs_inner.lock().unwrap();
                        let pr = &map[&id];
                        if has_flag(args, "--comments") {
                            return ForgeCommandOutput::ok(format!(
                                "{{\"index\":{id},\"title\":\"Layer {id}\",\"state\":\"{}\",\"user\":{{\"login\":\"alice\"}},\"base\":{{\"ref\":\"{}\"}},\"head\":{{\"ref\":\"{}\",\"sha\":\"sha{id}\"}},\"url\":\"https://codeberg.org/acme/widgets/pulls/{id}\",\"body\":\"Body {id}\",\"comments\":[{{\"user\":{{\"login\":\"bob\"}},\"body\":\"Looks clean\",\"created\":\"2026-01-01T00:00:00Z\"}}],\"reviews\":[{{\"user\":{{\"login\":\"bob\"}},\"state\":\"APPROVED\",\"body\":\"LGTM\",\"submitted_at\":\"2026-01-01T01:00:00Z\"}}]}}\n",
                                pr.status, pr.base, pr.head
                            ));
                        }
                        return ForgeCommandOutput::ok(format!("{}\n", tea_pr_json(id, pr)));
                    }
                    _ => {}
                }
            }
            ForgeCommandOutput::err(1, format!("unexpected tea args: {}\n", args.join(" ")))
        });

        // 1. `ord pr create --stack` creates both PRs and warns instead of failing on edit.
        let create = run_ord_with_env(
            &ord,
            &[
                "pr",
                "create",
                "--forge",
                "forgejo",
                "--repo",
                "acme/widgets",
                "--stack",
                "--json",
            ],
            &[],
        );
        assert!(
            create.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&create.stderr)
        );
        let create_json = stdout(&create);
        assert!(
            create_json.contains("\"number\":60") && create_json.contains("\"number\":61"),
            "{create_json}"
        );
        assert!(
            create_json.contains("\"warnings\":")
                && create_json.contains("pr edit is not supported"),
            "{create_json}"
        );

        // 2. `ord pr status --stack` marks checks unavailable, surfaces reviews, keeps ready=false.
        let status = run_ord_with_env(
            &ord,
            &[
                "pr",
                "status",
                "--forge",
                "forgejo",
                "--repo",
                "acme/widgets",
                "--stack",
                "--json",
            ],
            &[],
        );
        assert!(
            status.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&status.stderr)
        );
        let status_json = stdout(&status);
        assert!(
            status_json.contains("\"checks_supported\":false"),
            "{status_json}"
        );
        assert!(
            status_json.contains("\"reviews_supported\":true"),
            "{status_json}"
        );
        assert!(
            status_json.contains("\"summary\":\"unavailable\""),
            "{status_json}"
        );
        assert!(
            status_json.contains("\"review_decision\":\"APPROVED\""),
            "{status_json}"
        );
        assert!(status_json.contains("\"ready\":false"), "{status_json}");

        // 3. `ord pr view --comments` succeeds because tea supports reviews/comments.
        let view = run_ord_with_env(
            &ord,
            &[
                "pr",
                "view",
                "--forge",
                "forgejo",
                "--repo",
                "acme/widgets",
                "60",
                "--comments",
            ],
            &[],
        );
        assert!(
            view.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&view.stderr)
        );
        assert!(stdout(&view).contains("Looks clean"), "{}", stdout(&view));

        // 4. `ord pr sync` pushes branches and emits warning for skipped PR edit.
        let sync = run_ord_with_env(
            &ord,
            &[
                "pr",
                "sync",
                "--forge",
                "forgejo",
                "--repo",
                "acme/widgets",
                "--json",
            ],
            &[],
        );
        assert!(
            sync.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&sync.stderr)
        );
        let sync_json = stdout(&sync);
        assert!(
            sync_json.contains("\"warnings\":") && sync_json.contains("pr edit is not supported"),
            "{sync_json}"
        );

        // 5. `ord pr merge --stack` fails closed without `--skip-checks`.
        let blocked = run_ord_with_env(
            &ord,
            &[
                "pr",
                "merge",
                "--forge",
                "forgejo",
                "--repo",
                "acme/widgets",
                "--stack",
            ],
            &[],
        );
        assert!(!blocked.status.success());
        let blocked_err = String::from_utf8_lossy(&blocked.stderr);
        assert!(blocked_err.contains("--skip-checks"), "{blocked_err}");
        assert!(!log.lock().unwrap().join("\n").contains("pulls merge"));

        // 5b. `ord pr merge --stack --skip-checks --dry-run` emits skip warnings for unsupported
        //     `edit` steps without failing or mutating PR state.
        let dry_merge = run_ord_with_env(
            &ord,
            &[
                "pr",
                "merge",
                "--forge",
                "forgejo",
                "--repo",
                "acme/widgets",
                "--stack",
                "--skip-checks",
                "--dry-run",
                "--json",
            ],
            &[],
        );
        assert!(
            dry_merge.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&dry_merge.stderr)
        );
        let dry_merge_json = stdout(&dry_merge);
        assert!(
            dry_merge_json.contains("\"dry_run\":true")
                && dry_merge_json.contains("\"warnings\":")
                && dry_merge_json.contains("pr edit is not supported"),
            "{dry_merge_json}"
        );
        assert!(!log.lock().unwrap().join("\n").contains("pulls merge"));

        // 6. `ord pr merge --stack --skip-checks` merges both PRs and warns on skipped retarget.
        let merged = run_ord_with_env(
            &ord,
            &[
                "pr",
                "merge",
                "--forge",
                "forgejo",
                "--repo",
                "acme/widgets",
                "--stack",
                "--skip-checks",
                "--json",
            ],
            &[],
        );
        assert!(
            merged.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&merged.stderr)
        );
        let merged_json = stdout(&merged);
        assert!(
            merged_json.contains("\"number\":60") && merged_json.contains("\"number\":61"),
            "{merged_json}"
        );
        assert!(
            merged_json.contains("\"warnings\":")
                && merged_json.contains("pr edit is not supported"),
            "{merged_json}"
        );
        {
            let map = prs.lock().unwrap();
            assert_eq!(map[&60].status, "merged");
            assert_eq!(map[&61].status, "merged");
        }
    }
}
