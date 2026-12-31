//! Regression and latency tests for batched PR/MR lookups and bounded parallel
//! forge operations in `ord pr create --stack` and `ord pr sync`.

#[cfg(unix)]
mod unix_pr_stack_batching_tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier, Mutex};

    use pqvcs_cli_test_support::forge::{arg_value, mock_forge_commands, ForgeCommandOutput};
    use pqvcs_cli_test_support::git::{
        colocated_with_three_branch_stack_bare_origin, git_ok, ok_ord_in_process,
        rewrite_origin_url, run_ord_in_process_with_env,
    };
    use pqvcs_cli_test_support::{stdout, OrdHarness};

    fn run_ord_with_env(
        ord: &OrdHarness,
        args: &[&str],
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> std::process::Output {
        run_ord_in_process_with_env(ord, &ord.work(), args, extra_env)
    }

    struct ConcurrencyPhase {
        active: AtomicUsize,
        peak: AtomicUsize,
        calls: AtomicUsize,
        entered: AtomicUsize,
        barrier: Barrier,
    }

    impl ConcurrencyPhase {
        fn new() -> Self {
            Self {
                active: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
                calls: AtomicUsize::new(0),
                entered: AtomicUsize::new(0),
                barrier: Barrier::new(2),
            }
        }

        fn enter(&self) {
            let cur = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(cur, Ordering::SeqCst);
            if self.entered.fetch_add(1, Ordering::SeqCst) < 2 {
                self.barrier.wait();
            }
            self.peak
                .fetch_max(self.active.load(Ordering::SeqCst), Ordering::SeqCst);
            self.active.fetch_sub(1, Ordering::SeqCst);
            self.calls.fetch_add(1, Ordering::SeqCst);
        }

        fn stats(&self) -> (usize, usize) {
            (
                self.peak.load(Ordering::SeqCst),
                self.calls.load(Ordering::SeqCst),
            )
        }
    }

    #[test]
    fn cli_pr_create_stack_batches_list_and_falls_back_only_for_unmatched_when_100_open() {
        for (forge, remote_url) in [
            ("github", "git@github.com:acme/widgets.git"),
            ("gitlab", "https://gitlab.com/org/widgets.git"),
        ] {
            let (ord, _bare) =
                colocated_with_three_branch_stack_bare_origin(&format!("pr-batch-{forge}"));
            rewrite_origin_url(&ord.work(), Path::new(remote_url));

            let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let saturate_100 = Arc::new(AtomicBool::new(false));
            let is_github = forge == "github";
            let log_inner = Arc::clone(&log);
            let saturate_inner = Arc::clone(&saturate_100);

            let _forge = mock_forge_commands(move |tool, args| {
                log_inner.lock().unwrap().push(args.join(" "));
                let a0 = args.first().map(String::as_str);
                let a1 = args.get(1).map(String::as_str);
                if is_github {
                    assert_eq!(tool, "gh");
                    if a0 == Some("pr") && a1 == Some("list") {
                        let head_arg = arg_value(args, "--head");
                        if head_arg.is_none() {
                            if saturate_inner.load(Ordering::SeqCst) {
                                let mut out = String::from(
                                    "101\tLayer 1\tOPEN\talice\tmain\tfeat/s1\taaaa\thttps://github.com/acme/widgets/pull/101\tBody 1\n",
                                );
                                for i in 2..=100 {
                                    out.push_str(&format!(
                                        "{i}\tOther {i}\tOPEN\talice\tmain\tother/b{i}\taaaa\thttps://github.com/acme/widgets/pull/{i}\t\n"
                                    ));
                                }
                                return ForgeCommandOutput::ok(out);
                            }
                            return ForgeCommandOutput::ok(
                                "101\tLayer 1\tOPEN\talice\tmain\tfeat/s1\taaaa\thttps://github.com/acme/widgets/pull/101\tBody 1\n\
                                 102\tLayer 2\tOPEN\talice\tfeat/s1\tfeat/s2\tbbbb\thttps://github.com/acme/widgets/pull/102\tBody 2\n\
                                 103\tLayer 3\tOPEN\talice\tfeat/s2\tfeat/s3\tcccc\thttps://github.com/acme/widgets/pull/103\tBody 3\n",
                            );
                        }
                        if head_arg == Some("feat/s2") {
                            return ForgeCommandOutput::ok(
                                "102\tLayer 2\tOPEN\talice\tfeat/s1\tfeat/s2\tbbbb\thttps://github.com/acme/widgets/pull/102\tBody 2\n",
                            );
                        }
                        return ForgeCommandOutput::ok("");
                    }
                    if a0 == Some("pr") && a1 == Some("create") {
                        return ForgeCommandOutput::ok(
                            "https://github.com/acme/widgets/pull/103\n",
                        );
                    }
                    if a0 == Some("pr") && a1 == Some("edit") {
                        return ForgeCommandOutput::ok("");
                    }
                } else {
                    assert_eq!(tool, "glab");
                    if a0 == Some("mr") && a1 == Some("list") {
                        let src_arg = arg_value(args, "--source-branch");
                        if src_arg.is_none() {
                            if saturate_inner.load(Ordering::SeqCst) {
                                let mut out = String::from(
                                    "[{\"iid\":101,\"title\":\"Layer 1\",\"state\":\"opened\",\"author\":{\"username\":\"alice\"},\"target_branch\":\"main\",\"source_branch\":\"feat/s1\",\"sha\":\"aaaa\",\"web_url\":\"https://gitlab.com/org/widgets/-/merge_requests/101\",\"description\":\"Body 1\"}",
                                );
                                for i in 2..=100 {
                                    out.push_str(&format!(
                                        ",{{\"iid\":{i},\"title\":\"Other {i}\",\"state\":\"opened\",\"author\":{{\"username\":\"alice\"}},\"target_branch\":\"main\",\"source_branch\":\"other/b{i}\",\"sha\":\"aaaa\",\"web_url\":\"https://gitlab.com/org/widgets/-/merge_requests/{i}\",\"description\":\"\"}}"
                                    ));
                                }
                                out.push_str("]\n");
                                return ForgeCommandOutput::ok(out);
                            }
                            return ForgeCommandOutput::ok(
                                "[{\"iid\":101,\"title\":\"Layer 1\",\"state\":\"opened\",\"author\":{\"username\":\"alice\"},\"target_branch\":\"main\",\"source_branch\":\"feat/s1\",\"sha\":\"aaaa\",\"web_url\":\"https://gitlab.com/org/widgets/-/merge_requests/101\",\"description\":\"Body 1\"},\
                                  {\"iid\":102,\"title\":\"Layer 2\",\"state\":\"opened\",\"author\":{\"username\":\"alice\"},\"target_branch\":\"feat/s1\",\"source_branch\":\"feat/s2\",\"sha\":\"bbbb\",\"web_url\":\"https://gitlab.com/org/widgets/-/merge_requests/102\",\"description\":\"Body 2\"},\
                                  {\"iid\":103,\"title\":\"Layer 3\",\"state\":\"opened\",\"author\":{\"username\":\"alice\"},\"target_branch\":\"feat/s2\",\"source_branch\":\"feat/s3\",\"sha\":\"cccc\",\"web_url\":\"https://gitlab.com/org/widgets/-/merge_requests/103\",\"description\":\"Body 3\"}]\n",
                            );
                        }
                        if src_arg == Some("feat/s2") {
                            return ForgeCommandOutput::ok(
                                "[{\"iid\":102,\"title\":\"Layer 2\",\"state\":\"opened\",\"author\":{\"username\":\"alice\"},\"target_branch\":\"feat/s1\",\"source_branch\":\"feat/s2\",\"sha\":\"bbbb\",\"web_url\":\"https://gitlab.com/org/widgets/-/merge_requests/102\",\"description\":\"Body 2\"}]\n",
                            );
                        }
                        return ForgeCommandOutput::ok("[]\n");
                    }
                    if a0 == Some("mr") && a1 == Some("create") {
                        return ForgeCommandOutput::ok(
                            "https://gitlab.com/org/widgets/-/merge_requests/103\n",
                        );
                    }
                    if a0 == Some("mr") && a1 == Some("update") {
                        return ForgeCommandOutput::ok("");
                    }
                }
                ForgeCommandOutput::err(1, format!("unexpected {tool} args: {}\n", args.join(" ")))
            });

            // Case 1: fewer than 100 open PRs/MRs -> exactly 1 list call, 0 per-head calls.
            let under_limit = run_ord_with_env(&ord, &["pr", "create", "--stack", "--json"], &[]);
            assert!(
                under_limit.status.success(),
                "forge={forge} stdout={} stderr={}",
                String::from_utf8_lossy(&under_limit.stdout),
                String::from_utf8_lossy(&under_limit.stderr)
            );
            let log1 = log.lock().unwrap().join("\n");
            let list_prefix = if is_github { "pr list" } else { "mr list" };
            let head_flag = if is_github {
                "--head"
            } else {
                "--source-branch"
            };
            let list_calls_1: Vec<&str> = log1
                .lines()
                .filter(|l| l.starts_with(list_prefix))
                .collect();
            assert_eq!(list_calls_1.len(), 1, "forge={forge} log={log1}");
            assert!(
                !log1.contains(head_flag),
                "unexpected per-head lookup when <100 open: forge={forge} log={log1}"
            );

            // Case 2: 100 open PRs/MRs where feat/s1 is in the page, feat/s2 exists outside the
            // page, and feat/s3 does not exist yet -> 1 batched list + find_by_head ONLY for
            // feat/s2 and feat/s3 (never feat/s1), and only feat/s3 is created (no duplicate for s2).
            log.lock().unwrap().clear();
            saturate_100.store(true, Ordering::SeqCst);
            let at_limit = run_ord_with_env(&ord, &["pr", "create", "--stack", "--json"], &[]);
            assert!(
                at_limit.status.success(),
                "forge={forge} stdout={} stderr={}",
                String::from_utf8_lossy(&at_limit.stdout),
                String::from_utf8_lossy(&at_limit.stderr)
            );
            let log2 = log.lock().unwrap().join("\n");
            let list_calls_2: Vec<&str> = log2
                .lines()
                .filter(|l| l.starts_with(list_prefix))
                .collect();
            assert_eq!(
                list_calls_2.len(),
                3,
                "expected 1 batched list + 2 fallback lookups (s2, s3): forge={forge} log={log2}"
            );
            assert!(
                !log2.contains(&format!("{head_flag} feat/s1")),
                "already-matched feat/s1 must not trigger fallback lookup: {log2}"
            );
            assert!(
                log2.contains(&format!("{head_flag} feat/s2")),
                "unmatched feat/s2 must trigger fallback lookup: {log2}"
            );
            assert!(
                log2.contains(&format!("{head_flag} feat/s3")),
                "unmatched feat/s3 must trigger fallback lookup: {log2}"
            );
            let create_prefix = if is_github { "pr create" } else { "mr create" };
            let create_calls: Vec<&str> = log2
                .lines()
                .filter(|l| l.starts_with(create_prefix))
                .collect();
            assert_eq!(
                create_calls.len(),
                1,
                "only missing feat/s3 should be created (no duplicate for feat/s2): {log2}"
            );
            assert!(
                create_calls[0].contains("feat/s3"),
                "expected feat/s3 creation: {log2}"
            );
        }
    }

    #[test]
    fn cli_pr_create_stack_and_sync_achieve_parallel_speedup_on_five_branch_stack() {
        let (ord, _bare) = colocated_with_three_branch_stack_bare_origin("pr-speedup");
        for i in 4..=5 {
            let branch = format!("feat/s{i}");
            ok_ord_in_process(&ord, &["switch", "-c", &branch]);
            fs::write(ord.work().join(format!("s{i}.txt")), format!("layer {i}\n")).unwrap();
            ok_ord_in_process(&ord, &["save", "-m", &format!("Add layer {i}\n\nBody {i}")]);
        }
        git_ok(&ord, &["push", "-q", "origin", "feat/s4", "feat/s5"]);

        // Verify bounded parallel execution (2..=4 overlapping workers) without
        // sleeps using an in-process std::sync::Barrier per phase.
        let create_phase = Arc::new(ConcurrencyPhase::new());
        let edit_phase = Arc::new(ConcurrencyPhase::new());
        let create_phase_inner = Arc::clone(&create_phase);
        let edit_phase_inner = Arc::clone(&edit_phase);

        let create_out = {
            let _forge = mock_forge_commands(move |tool, args| {
                assert_eq!(tool, "gh");
                match (
                    args.first().map(String::as_str),
                    args.get(1).map(String::as_str),
                ) {
                    (Some("pr"), Some("list")) => ForgeCommandOutput::ok(""),
                    (Some("pr"), Some("create")) => {
                        create_phase_inner.enter();
                        let head = arg_value(args, "--head").unwrap_or("");
                        let num: String = head.chars().filter(|c| c.is_ascii_digit()).collect();
                        ForgeCommandOutput::ok(format!(
                            "https://github.com/acme/widgets/pull/10{num}\n"
                        ))
                    }
                    (Some("pr"), Some("edit")) => {
                        edit_phase_inner.enter();
                        ForgeCommandOutput::ok("")
                    }
                    _ => ForgeCommandOutput::err(
                        1,
                        format!("unexpected gh args: {}\n", args.join(" ")),
                    ),
                }
            });
            run_ord_with_env(
                &ord,
                &[
                    "pr",
                    "create",
                    "--stack",
                    "--forge",
                    "github",
                    "--repo",
                    "acme/widgets",
                    "--json",
                ],
                &[],
            )
        };
        assert!(
            create_out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&create_out.stdout),
            String::from_utf8_lossy(&create_out.stderr)
        );
        let create_json = stdout(&create_out);
        let positions: Vec<usize> = (1..=5)
            .map(|i| {
                create_json
                    .find(&format!("\"head_ref\":\"feat/s{i}\""))
                    .unwrap()
            })
            .collect();
        assert!(
            positions.windows(2).all(|w| w[0] < w[1]),
            "expected deterministic bottom-to-top JSON order: {create_json}"
        );
        let (create_peak, create_calls) = create_phase.stats();
        assert_eq!(create_calls, 5, "expected 5 parallel pr create calls");
        assert!(
            (2..=4).contains(&create_peak),
            "expected pr create peak concurrency in 2..=4, got {create_peak}"
        );
        let (edit_peak, edit_calls) = edit_phase.stats();
        assert_eq!(edit_calls, 5, "expected 5 parallel pr edit calls");
        assert!(
            (2..=4).contains(&edit_peak),
            "expected pr create stack-link edit peak concurrency in 2..=4, got {edit_peak}"
        );

        // Now test `ord pr sync` on the 5-branch stack where s1 is MERGED and s2..s5 all have
        // drifted base_ref on the forge (5 parallel find_by_head + 4 parallel update_base).
        let sync_list_phase = Arc::new(ConcurrencyPhase::new());
        let sync_edit_phase = Arc::new(ConcurrencyPhase::new());
        let sync_list_inner = Arc::clone(&sync_list_phase);
        let sync_edit_inner = Arc::clone(&sync_edit_phase);

        let sync_out = {
            let _forge = mock_forge_commands(move |tool, args| {
                assert_eq!(tool, "gh");
                match (
                    args.first().map(String::as_str),
                    args.get(1).map(String::as_str),
                ) {
                    (Some("pr"), Some("list")) => {
                        let head = arg_value(args, "--head");
                        if head.is_some() {
                            sync_list_inner.enter();
                        }
                        let line = match head {
                            Some("feat/s1") => "101\tLayer 1\tMERGED\talice\tmain\tfeat/s1\taaaa\thttps://github.com/acme/widgets/pull/101\t\n",
                            Some("feat/s2") => "102\tLayer 2\tOPEN\talice\tfeat/s1\tfeat/s2\taaaa\thttps://github.com/acme/widgets/pull/102\t\n",
                            Some("feat/s3") => "103\tLayer 3\tOPEN\talice\tmain\tfeat/s3\taaaa\thttps://github.com/acme/widgets/pull/103\t\n",
                            Some("feat/s4") => "104\tLayer 4\tOPEN\talice\tmain\tfeat/s4\taaaa\thttps://github.com/acme/widgets/pull/104\t\n",
                            Some("feat/s5") => "105\tLayer 5\tOPEN\talice\tmain\tfeat/s5\taaaa\thttps://github.com/acme/widgets/pull/105\t\n",
                            _ => "",
                        };
                        ForgeCommandOutput::ok(line)
                    }
                    (Some("pr"), Some("edit")) => {
                        sync_edit_inner.enter();
                        ForgeCommandOutput::ok("")
                    }
                    _ => ForgeCommandOutput::err(
                        1,
                        format!("unexpected gh args: {}\n", args.join(" ")),
                    ),
                }
            });
            run_ord_with_env(
                &ord,
                &[
                    "pr",
                    "sync",
                    "--no-push",
                    "--forge",
                    "github",
                    "--repo",
                    "acme/widgets",
                    "--json",
                ],
                &[],
            )
        };
        assert!(
            sync_out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&sync_out.stdout),
            String::from_utf8_lossy(&sync_out.stderr)
        );
        let sync_json = stdout(&sync_out);
        assert!(
            sync_json.contains("\"pruned_branches\":[\"feat/s1\"]"),
            "{sync_json}"
        );
        let retarget_positions: Vec<usize> = (2..=5)
            .map(|i| {
                sync_json
                    .find(&format!("\"head_ref\":\"feat/s{i}\""))
                    .unwrap()
            })
            .collect();
        assert!(
            retarget_positions.windows(2).all(|w| w[0] < w[1]),
            "expected deterministic retarget order in JSON: {sync_json}"
        );
        let (sync_list_peak, sync_list_calls) = sync_list_phase.stats();
        assert_eq!(
            sync_list_calls, 5,
            "expected 5 parallel pr list --head calls"
        );
        assert!(
            (2..=4).contains(&sync_list_peak),
            "expected pr sync list peak concurrency in 2..=4, got {sync_list_peak}"
        );
        let (sync_edit_peak, sync_edit_calls) = sync_edit_phase.stats();
        assert_eq!(sync_edit_calls, 4, "expected 4 parallel pr edit calls");
        assert!(
            (2..=4).contains(&sync_edit_peak),
            "expected pr sync edit peak concurrency in 2..=4, got {sync_edit_peak}"
        );
    }
}
