//! End-to-end integration tests for unified stack navigation updates in
//! `ord pr sync` and preflight-checked bottom-to-top merges in `ord pr merge --stack`
//! across GitHub (`gh`) and GitLab (`glab`) in-process forge adapters.

#[cfg(unix)]
mod unix_pr_stack_merge_tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use crate::in_process_runner::run_ord_with_env;
    use pqvcs_cli_test_support::forge::{
        arg_value, json_escape, mock_forge_commands, ForgeCommandGuard, ForgeCommandOutput,
    };
    use pqvcs_cli_test_support::git::colocated_with_three_branch_stack_bare_origin;
    use pqvcs_cli_test_support::stdout;

    #[derive(Clone)]
    struct PrState {
        head: String,
        state: String,
        base: String,
        body: String,
        draft: bool,
        check: String,
        missing: bool,
    }

    #[derive(Default)]
    struct StackMockState {
        log: Vec<String>,
        prs: BTreeMap<u64, PrState>,
        fail_merge_num: Option<u64>,
    }

    impl StackMockState {
        fn log_text(&self) -> String {
            self.log.join("\n")
        }
    }

    fn install_stack_sync_mock(
        forge: &str,
        url_prefix: &str,
        state: Arc<Mutex<StackMockState>>,
    ) -> ForgeCommandGuard {
        let is_github = forge == "github";
        let url_prefix = url_prefix.to_owned();
        mock_forge_commands(move |tool, args| {
            let mut st = state.lock().unwrap();
            st.log.push(args.join(" "));
            let a0 = args.first().map(String::as_str);
            let a1 = args.get(1).map(String::as_str);

            if is_github {
                assert_eq!(tool, "gh");
                if a0 == Some("pr") && a1 == Some("list") {
                    let head = arg_value(args, "--head").unwrap_or("");
                    let num = match head {
                        "feat/s1" => Some(20),
                        "feat/s2" => Some(21),
                        "feat/s3" => Some(22),
                        _ => None,
                    };
                    if let Some(num) = num
                        && let Some(pr) = st.prs.get(&num)
                    {
                        let body_esc = json_escape(&pr.body);
                        return ForgeCommandOutput::ok(format!(
                            "[{{\"number\":{num},\"title\":\"Layer {num}\",\"state\":\"{}\",\"author\":{{\"login\":\"alice\"}},\"baseRefName\":\"{}\",\"headRefName\":\"{head}\",\"headRefOid\":\"aaaa\",\"url\":\"{url_prefix}/{num}\",\"body\":\"{body_esc}\"}}]\n",
                            pr.state, pr.base
                        ));
                    }
                    return ForgeCommandOutput::ok("[]\n");
                }
                if a0 == Some("pr") && a1 == Some("edit") {
                    let num: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
                    if let Some(pr) = st.prs.get_mut(&num) {
                        if let Some(base) = arg_value(args, "--base") {
                            pr.base = base.to_owned();
                        }
                        if let Some(body) = arg_value(args, "--body") {
                            pr.body = body.to_owned();
                        }
                    }
                    return ForgeCommandOutput::ok(format!("{url_prefix}/{num}\n"));
                }
            } else {
                assert_eq!(tool, "glab");
                if a0 == Some("mr") && a1 == Some("list") {
                    let src = arg_value(args, "--source-branch").unwrap_or("");
                    let num = match src {
                        "feat/s1" => Some(20),
                        "feat/s2" => Some(21),
                        "feat/s3" => Some(22),
                        _ => None,
                    };
                    if let Some(num) = num
                        && let Some(pr) = st.prs.get(&num)
                    {
                        let gl_state = match pr.state.as_str() {
                            "OPEN" | "open" => "opened".to_owned(),
                            "MERGED" | "merged" => "merged".to_owned(),
                            "CLOSED" | "closed" => "closed".to_owned(),
                            other => other.to_ascii_lowercase(),
                        };
                        let body_esc = json_escape(&pr.body);
                        return ForgeCommandOutput::ok(format!(
                            "[{{\"iid\":{num},\"title\":\"Layer {num}\",\"state\":\"{gl_state}\",\"author\":{{\"username\":\"alice\"}},\"target_branch\":\"{}\",\"source_branch\":\"{src}\",\"sha\":\"aaaa\",\"web_url\":\"{url_prefix}/{num}\",\"description\":\"{body_esc}\"}}]\n",
                            pr.base
                        ));
                    }
                    return ForgeCommandOutput::ok("[]\n");
                }
                if a0 == Some("mr") && a1 == Some("update") {
                    let num: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
                    if let Some(pr) = st.prs.get_mut(&num) {
                        if let Some(base) = arg_value(args, "--target-branch") {
                            pr.base = base.to_owned();
                        }
                        if let Some(body) = arg_value(args, "--description") {
                            pr.body = body.to_owned();
                        }
                    }
                    return ForgeCommandOutput::ok(format!("{url_prefix}/{num}\n"));
                }
            }
            ForgeCommandOutput::err(1, format!("unexpected args: {}\n", args.join(" ")))
        })
    }

    fn run_pr_sync_updates_and_removes_stack_nav_and_is_idempotent(forge: &str, repo_spec: &str) {
        let (ord, _bare) =
            colocated_with_three_branch_stack_bare_origin(&format!("pr-sync-nav-{forge}"));

        let url_prefix = if forge == "github" {
            "https://github.com/acme/widgets/pull"
        } else {
            "https://gitlab.com/org/widgets/-/merge_requests"
        };
        let initial_nav_s2 = format!(
            "Body 2\n\n<!-- ord-stack:begin -->\n### Stack\n1. [#20]({url_prefix}/20) `feat/s1` <- `main`\n2. **[#21]({url_prefix}/21) `feat/s2`** <- `feat/s1` (this PR)\n3. [#22]({url_prefix}/22) `feat/s3` <- `feat/s2`\n<!-- ord-stack:end -->"
        );
        let initial_nav_s3 = format!(
            "Body 3\n\n<!-- ord-stack:begin -->\n### Stack\n1. [#20]({url_prefix}/20) `feat/s1` <- `main`\n2. [#21]({url_prefix}/21) `feat/s2` <- `feat/s1`\n3. **[#22]({url_prefix}/22) `feat/s3`** <- `feat/s2` (this PR)\n<!-- ord-stack:end -->"
        );

        let state = Arc::new(Mutex::new(StackMockState::default()));
        {
            let mut st = state.lock().unwrap();
            st.prs.insert(
                20,
                PrState {
                    head: "feat/s1".to_owned(),
                    state: "MERGED".to_owned(),
                    base: "main".to_owned(),
                    body: String::new(),
                    draft: false,
                    check: String::new(),
                    missing: false,
                },
            );
            st.prs.insert(
                21,
                PrState {
                    head: "feat/s2".to_owned(),
                    state: "OPEN".to_owned(),
                    base: "feat/s1".to_owned(),
                    body: initial_nav_s2,
                    draft: false,
                    check: String::new(),
                    missing: false,
                },
            );
            st.prs.insert(
                22,
                PrState {
                    head: "feat/s3".to_owned(),
                    state: "OPEN".to_owned(),
                    base: "feat/s2".to_owned(),
                    body: initial_nav_s3,
                    draft: false,
                    check: String::new(),
                    missing: false,
                },
            );
        }

        let _forge = install_stack_sync_mock(forge, url_prefix, Arc::clone(&state));

        // 1. First sync: prunes feat/s1, retargets #21 -> main + updates nav on #21 and #22.
        let sync1 = run_ord_with_env(
            &ord,
            &[
                "pr",
                "sync",
                "--no-push",
                "--forge",
                forge,
                "--repo",
                repo_spec,
                "--json",
            ],
            &[],
        );
        assert!(
            sync1.status.success(),
            "forge={forge} stdout={} stderr={}",
            String::from_utf8_lossy(&sync1.stdout),
            String::from_utf8_lossy(&sync1.stderr)
        );
        let json1 = stdout(&sync1);
        assert!(
            json1.contains("\"pruned_branches\":[\"feat/s1\"]"),
            "{json1}"
        );
        assert!(json1.contains("\"refreshed_descriptions\":["), "{json1}");
        assert!(json1.contains("\"stack_updated\":true"), "{json1}");

        let body21 = state.lock().unwrap().prs[&21].body.clone();
        let body22 = state.lock().unwrap().prs[&22].body.clone();
        assert!(
            !body21.contains("#20"),
            "merged #20 must be removed: {body21}"
        );
        assert!(
            body21.contains("`feat/s2`** <- `main`"),
            "new base main must appear: {body21}"
        );
        assert!(
            !body22.contains("#20"),
            "merged #20 must be removed: {body22}"
        );
        assert!(
            body22.contains("`feat/s3`** <- `feat/s2`"),
            "feat/s3 base must stay feat/s2: {body22}"
        );

        let edit_prefix = if forge == "github" {
            "pr edit"
        } else {
            "mr update"
        };
        let log1 = state.lock().unwrap().log_text();
        let edit_count_1 = log1
            .lines()
            .filter(|line| line.starts_with(edit_prefix))
            .count();
        assert_eq!(
            edit_count_1, 2,
            "expected exactly 1 combined edit per surviving PR: forge={forge} log={log1}"
        );

        // 2. Second sync with no stack changes: ZERO edit/update calls.
        state.lock().unwrap().log.clear();
        let sync2 = run_ord_with_env(
            &ord,
            &[
                "pr",
                "sync",
                "--no-push",
                "--forge",
                forge,
                "--repo",
                repo_spec,
                "--json",
            ],
            &[],
        );
        assert!(sync2.status.success(), "{sync2:?}");
        let log2 = state.lock().unwrap().log_text();
        let edit_count_2 = log2
            .lines()
            .filter(|line| line.starts_with(edit_prefix))
            .count();
        assert_eq!(
            edit_count_2, 0,
            "idempotent second sync must perform zero edits: forge={forge} log={log2}"
        );

        // 3. Mark #21 MERGED -> only #22 survives: retarget to main and remove stack nav block.
        {
            let mut st = state.lock().unwrap();
            st.prs.get_mut(&21).unwrap().state = "MERGED".to_owned();
            st.log.clear();
        }
        let sync3 = run_ord_with_env(
            &ord,
            &[
                "pr",
                "sync",
                "--no-push",
                "--forge",
                forge,
                "--repo",
                repo_spec,
                "--json",
            ],
            &[],
        );
        assert!(sync3.status.success(), "{sync3:?}");
        let json3 = stdout(&sync3);
        assert!(json3.contains("\"refreshed_descriptions\":["), "{json3}");
        assert!(json3.contains("\"stack_updated\":true"), "{json3}");
        let final_body22 = state.lock().unwrap().prs[&22].body.clone();
        assert_eq!(
            final_body22, "Body 3",
            "stack section must be removed when 1 PR remains: {final_body22}"
        );
        assert_eq!(state.lock().unwrap().prs[&22].base, "main");
    }

    #[test]
    fn cli_pr_sync_updates_and_removes_stack_nav_and_is_idempotent_github() {
        run_pr_sync_updates_and_removes_stack_nav_and_is_idempotent("github", "acme/widgets");
    }

    #[test]
    fn cli_pr_sync_updates_and_removes_stack_nav_and_is_idempotent_gitlab() {
        run_pr_sync_updates_and_removes_stack_nav_and_is_idempotent("gitlab", "org/widgets");
    }

    fn format_gh_pr_json(num: u64, pr: &PrState, url_prefix: &str) -> String {
        let body_esc = json_escape(&pr.body);
        format!(
            "{{\"number\":{num},\"title\":\"Layer {num}\",\"state\":\"{}\",\"author\":{{\"login\":\"alice\"}},\"baseRefName\":\"{}\",\"headRefName\":\"{}\",\"headRefOid\":\"aaaa\",\"url\":\"{url_prefix}/{num}\",\"body\":\"{body_esc}\",\"isDraft\":{}}}",
            pr.state, pr.base, pr.head, pr.draft
        )
    }

    fn format_gl_mr_json(num: u64, pr: &PrState, url_prefix: &str) -> String {
        let gl_state = match pr.state.as_str() {
            "OPEN" | "open" => "opened".to_owned(),
            "MERGED" | "merged" => "merged".to_owned(),
            "CLOSED" | "closed" => "closed".to_owned(),
            other => other.to_ascii_lowercase(),
        };
        let pipe_id = 900 + num;
        let body_esc = json_escape(&pr.body);
        format!(
            "{{\"iid\":{num},\"title\":\"Layer {num}\",\"state\":\"{gl_state}\",\"author\":{{\"username\":\"alice\"}},\"target_branch\":\"{}\",\"source_branch\":\"{}\",\"sha\":\"aaaa\",\"web_url\":\"{url_prefix}/{num}\",\"description\":\"{body_esc}\",\"draft\":{},\"head_pipeline\":{{\"id\":{pipe_id},\"status\":\"{}\",\"web_url\":\"https://gitlab.com/org/widgets/-/pipelines/{pipe_id}\",\"jobs\":[{{\"name\":\"ci/test\",\"status\":\"{}\",\"web_url\":\"\"}}]}}}}",
            pr.base, pr.head, pr.draft, pr.check, pr.check
        )
    }

    fn install_stack_merge_mock(
        forge: &str,
        state: Arc<Mutex<StackMockState>>,
    ) -> ForgeCommandGuard {
        let is_github = forge == "github";
        let url_prefix = if is_github {
            "https://github.com/acme/widgets/pull"
        } else {
            "https://gitlab.com/org/widgets/-/merge_requests"
        };
        mock_forge_commands(move |tool, args| {
            let mut st = state.lock().unwrap();
            st.log.push(args.join(" "));
            let a0 = args.first().map(String::as_str);
            let a1 = args.get(1).map(String::as_str);

            if is_github {
                assert_eq!(tool, "gh");
                match (a0, a1) {
                    (Some("pr"), Some("list")) => {
                        let head = arg_value(args, "--head").unwrap_or("");
                        let num = match head {
                            "feat/s1" => Some(30),
                            "feat/s2" => Some(31),
                            "feat/s3" => Some(32),
                            _ => None,
                        };
                        if let Some(num) = num
                            && let Some(pr) = st.prs.get(&num)
                            && !pr.missing
                        {
                            return ForgeCommandOutput::ok(format!(
                                "[{}]\n",
                                format_gh_pr_json(num, pr, url_prefix)
                            ));
                        }
                        ForgeCommandOutput::ok("[]\n")
                    }
                    (Some("pr"), Some("view")) => {
                        let num: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
                        if args.iter().any(|a| a.contains("reviewDecision")) {
                            return ForgeCommandOutput::ok(
                                "{\"reviewDecision\":\"APPROVED\",\"reviews\":[],\"comments\":[]}\n",
                            );
                        }
                        let pr = &st.prs[&num];
                        ForgeCommandOutput::ok(format!(
                            "{}\n",
                            format_gh_pr_json(num, pr, url_prefix)
                        ))
                    }
                    (Some("api"), Some("graphql")) => ForgeCommandOutput::ok(
                        "{\"data\":{\"repository\":{\"pullRequest\":{\"reviewThreads\":{\"nodes\":[]}}}}}\n",
                    ),
                    (Some("pr"), Some("checks")) => {
                        let num: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
                        let bucket = st.prs[&num].check.as_str();
                        let state_str = if bucket == "pass" { "SUCCESS" } else { "FAILURE" };
                        ForgeCommandOutput::ok(format!(
                            "[{{\"name\":\"ci/test\",\"state\":\"{state_str}\",\"bucket\":\"{bucket}\",\"link\":\"\"}}]\n"
                        ))
                    }
                    (Some("pr"), Some("edit")) => {
                        let num: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
                        if let Some(pr) = st.prs.get_mut(&num) {
                            if let Some(base) = arg_value(args, "--base") {
                                pr.base = base.to_owned();
                            }
                            if let Some(body) = arg_value(args, "--body") {
                                pr.body = body.to_owned();
                            }
                        }
                        ForgeCommandOutput::ok(format!("{url_prefix}/{num}\n"))
                    }
                    (Some("pr"), Some("merge")) => {
                        let num: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
                        if st.fail_merge_num == Some(num) {
                            return ForgeCommandOutput::err(
                                1,
                                "branch is out of date and requires rebase\n",
                            );
                        }
                        st.prs.get_mut(&num).unwrap().state = "MERGED".to_owned();
                        ForgeCommandOutput::ok("")
                    }
                    _ => ForgeCommandOutput::err(
                        1,
                        format!("unexpected args: {}\n", args.join(" ")),
                    ),
                }
            } else {
                assert_eq!(tool, "glab");
                match (a0, a1) {
                    (Some("mr"), Some("list")) => {
                        let src = arg_value(args, "--source-branch").unwrap_or("");
                        let num = match src {
                            "feat/s1" => Some(30),
                            "feat/s2" => Some(31),
                            "feat/s3" => Some(32),
                            _ => None,
                        };
                        if let Some(num) = num
                            && let Some(pr) = st.prs.get(&num)
                            && !pr.missing
                        {
                            return ForgeCommandOutput::ok(format!(
                                "[{}]\n",
                                format_gl_mr_json(num, pr, url_prefix)
                            ));
                        }
                        ForgeCommandOutput::ok("[]\n")
                    }
                    (Some("mr"), Some("view")) => {
                        let num: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
                        let pr = &st.prs[&num];
                        ForgeCommandOutput::ok(format!(
                            "{}\n",
                            format_gl_mr_json(num, pr, url_prefix)
                        ))
                    }
                    (Some("api"), _) => {
                        let endpoint = args.last().map(String::as_str).unwrap_or("");
                        if endpoint.ends_with("/approvals") {
                            ForgeCommandOutput::ok(
                                "{\"approved\":true,\"approved_by\":[{\"user\":{\"username\":\"bob\"}}]}\n",
                            )
                        } else if endpoint.ends_with("/discussions") {
                            ForgeCommandOutput::ok("[]\n")
                        } else {
                            ForgeCommandOutput::ok("{}\n")
                        }
                    }
                    (Some("mr"), Some("update")) => {
                        let num: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
                        if let Some(pr) = st.prs.get_mut(&num) {
                            if let Some(base) = arg_value(args, "--target-branch") {
                                pr.base = base.to_owned();
                            }
                            if let Some(body) = arg_value(args, "--description") {
                                pr.body = body.to_owned();
                            }
                        }
                        ForgeCommandOutput::ok(format!("{url_prefix}/{num}\n"))
                    }
                    (Some("mr"), Some("merge")) => {
                        let num: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
                        if st.fail_merge_num == Some(num) {
                            return ForgeCommandOutput::err(
                                1,
                                "merge request needs rebase before merge\n",
                            );
                        }
                        st.prs.get_mut(&num).unwrap().state = "MERGED".to_owned();
                        ForgeCommandOutput::ok("")
                    }
                    _ => {
                        ForgeCommandOutput::err(1, format!("unexpected args: {}\n", args.join(" ")))
                    }
                }
            }
        })
    }

    fn seed_three_pr_state(state: &Mutex<StackMockState>, forge: &str) {
        let url_prefix = if forge == "github" {
            "https://github.com/acme/widgets/pull"
        } else {
            "https://gitlab.com/org/widgets/-/merge_requests"
        };
        let pass_check = if forge == "github" { "pass" } else { "success" };
        let mut st = state.lock().unwrap();
        st.fail_merge_num = None;
        for (num, head, base, body_text) in [
            (30, "feat/s1", "main", "Body 1"),
            (31, "feat/s2", "feat/s1", "Body 2"),
            (32, "feat/s3", "feat/s2", "Body 3"),
        ] {
            let nav = format!(
                "{body_text}\n\n<!-- ord-stack:begin -->\n### Stack\n1. [#30]({url_prefix}/30) `feat/s1` <- `main`\n2. [#31]({url_prefix}/31) `feat/s2` <- `feat/s1`\n3. [#32]({url_prefix}/32) `feat/s3` <- `feat/s2`\n<!-- ord-stack:end -->"
            );
            st.prs.insert(
                num,
                PrState {
                    head: head.to_owned(),
                    state: "OPEN".to_owned(),
                    base: base.to_owned(),
                    body: nav,
                    draft: false,
                    check: pass_check.to_owned(),
                    missing: false,
                },
            );
        }
    }

    fn run_pr_merge_stack_dry_run_preflight_up_to_and_skip_checks(forge: &str, repo_spec: &str) {
        let (ord, _bare) =
            colocated_with_three_branch_stack_bare_origin(&format!("pr-merge-pre-{forge}"));

        let state = Arc::new(Mutex::new(StackMockState::default()));
        seed_three_pr_state(&state, forge);
        let _forge = install_stack_merge_mock(forge, Arc::clone(&state));

        let merge_prefix = if forge == "github" {
            "pr merge"
        } else {
            "mr merge"
        };
        let edit_prefix = if forge == "github" {
            "pr edit"
        } else {
            "mr update"
        };

        // 1. `--stack --dry-run --json` prints bottom-to-top plan & commands without mutating.
        let dry = run_ord_with_env(
            &ord,
            &[
                "pr",
                "merge",
                "--forge",
                forge,
                "--repo",
                repo_spec,
                "--stack",
                "--squash",
                "--dry-run",
                "--json",
            ],
            &[],
        );
        assert!(
            dry.status.success(),
            "forge={forge} stdout={} stderr={}",
            String::from_utf8_lossy(&dry.stdout),
            String::from_utf8_lossy(&dry.stderr)
        );
        let dry_json = stdout(&dry);
        assert!(dry_json.contains("\"stack\":true"), "{dry_json}");
        assert!(dry_json.contains("\"dry_run\":true"), "{dry_json}");
        let p1 = dry_json.find("\"head_ref\":\"feat/s1\"").unwrap();
        let p2 = dry_json.find("\"head_ref\":\"feat/s2\"").unwrap();
        let p3 = dry_json.find("\"head_ref\":\"feat/s3\"").unwrap();
        assert!(
            p1 < p2 && p2 < p3,
            "expected bottom-to-top order: {dry_json}"
        );
        let dry_log = state.lock().unwrap().log_text();
        assert!(
            !dry_log.contains(merge_prefix) && !dry_log.contains(edit_prefix),
            "dry-run must not mutate forge: {dry_log}"
        );

        // 2. Draft upper PR (#32) blocks entire stack merge before any mutation.
        {
            let mut st = state.lock().unwrap();
            st.prs.get_mut(&32).unwrap().draft = true;
            st.log.clear();
        }
        let draft_blocked = run_ord_with_env(
            &ord,
            &[
                "pr", "merge", "--forge", forge, "--repo", repo_spec, "--stack",
            ],
            &[],
        );
        assert!(!draft_blocked.status.success());
        let draft_err = String::from_utf8_lossy(&draft_blocked.stderr);
        assert!(
            draft_err.contains("#32") && draft_err.contains("draft"),
            "{draft_err}"
        );
        assert!(!state.lock().unwrap().log_text().contains(merge_prefix));

        // 3. Failing checks on #32 block unless `--skip-checks` or `--up-to` is used.
        {
            let mut st = state.lock().unwrap();
            st.prs.get_mut(&32).unwrap().draft = false;
            st.prs.get_mut(&32).unwrap().check =
                if forge == "github" { "fail" } else { "failed" }.to_owned();
            st.log.clear();
        }
        let check_blocked = run_ord_with_env(
            &ord,
            &[
                "pr", "merge", "--forge", forge, "--repo", repo_spec, "--stack",
            ],
            &[],
        );
        assert!(!check_blocked.status.success());
        let check_err = String::from_utf8_lossy(&check_blocked.stderr);
        assert!(
            check_err.contains("#32") && check_err.contains("ci/test"),
            "{check_err}"
        );
        assert!(!state.lock().unwrap().log_text().contains(merge_prefix));

        // 4. `--skip-checks --dry-run` succeeds despite failing checks on #32.
        let skip_ok = run_ord_with_env(
            &ord,
            &[
                "pr",
                "merge",
                "--forge",
                forge,
                "--repo",
                repo_spec,
                "--stack",
                "--skip-checks",
                "--dry-run",
            ],
            &[],
        );
        assert!(skip_ok.status.success(), "{skip_ok:?}");

        // 5. `--up-to feat/s2` lands #30 and #31 despite #32 failing checks,
        //    retargets #32 -> main, and removes #32's stack nav section.
        state.lock().unwrap().log.clear();
        let up_to_ok = run_ord_with_env(
            &ord,
            &[
                "pr", "merge", "--forge", forge, "--repo", repo_spec, "--stack", "--up-to",
                "feat/s2", "--json",
            ],
            &[],
        );
        assert!(
            up_to_ok.status.success(),
            "forge={forge} stdout={} stderr={}",
            String::from_utf8_lossy(&up_to_ok.stdout),
            String::from_utf8_lossy(&up_to_ok.stderr)
        );
        let up_to_json = stdout(&up_to_ok);
        assert!(up_to_json.contains("\"upto\":\"feat/s2\""), "{up_to_json}");
        assert!(
            up_to_json.contains("\"head_ref\":\"feat/s1\""),
            "{up_to_json}"
        );
        assert!(
            up_to_json.contains("\"head_ref\":\"feat/s2\""),
            "{up_to_json}"
        );
        {
            let st = state.lock().unwrap();
            assert_eq!(st.prs[&30].state, "MERGED");
            assert_eq!(st.prs[&31].state, "MERGED");
            assert_eq!(st.prs[&32].state, "OPEN");
            assert_eq!(st.prs[&32].base, "main");
            let body32 = &st.prs[&32].body;
            assert!(!body32.contains("#30"), "{body32}");
            assert!(!body32.contains("#31"), "{body32}");
            assert!(body32.contains("`feat/s3`** <- `main`"), "{body32}");
        }
    }

    #[test]
    fn cli_pr_merge_stack_dry_run_preflight_up_to_and_skip_checks_github() {
        run_pr_merge_stack_dry_run_preflight_up_to_and_skip_checks("github", "acme/widgets");
    }

    #[test]
    fn cli_pr_merge_stack_dry_run_preflight_up_to_and_skip_checks_gitlab() {
        run_pr_merge_stack_dry_run_preflight_up_to_and_skip_checks("gitlab", "org/widgets");
    }

    fn run_pr_merge_stack_full_and_mid_stack_failure(forge: &str, repo_spec: &str) {
        let (ord, _bare) =
            colocated_with_three_branch_stack_bare_origin(&format!("pr-merge-mid-{forge}"));

        let state = Arc::new(Mutex::new(StackMockState::default()));
        seed_three_pr_state(&state, forge);
        let _forge = install_stack_merge_mock(forge, Arc::clone(&state));

        // 1. Mid-stack failure on #31 stops immediately, reports #30 merged and #31/#32 remaining,
        //    advises `ord pr sync`, and leaves #31/#32 descriptions consistent (without #30).
        state.lock().unwrap().fail_merge_num = Some(31);
        let mid_fail = run_ord_with_env(
            &ord,
            &[
                "pr", "merge", "--forge", forge, "--repo", repo_spec, "--stack", "--squash",
            ],
            &[],
        );
        assert!(!mid_fail.status.success());
        let fail_err = String::from_utf8_lossy(&mid_fail.stderr);
        assert!(fail_err.contains("#30 (feat/s1)"), "{fail_err}");
        assert!(fail_err.contains("#31 (feat/s2)"), "{fail_err}");
        assert!(fail_err.contains("#32 (feat/s3)"), "{fail_err}");
        assert!(fail_err.contains("ord pr sync"), "{fail_err}");
        {
            let st = state.lock().unwrap();
            assert_eq!(st.prs[&30].state, "MERGED");
            assert_eq!(st.prs[&31].state, "OPEN");
            assert_eq!(st.prs[&32].state, "OPEN");
            assert_eq!(st.prs[&31].base, "main");
        }

        // 2. Full ready 3-PR stack merge lands #30 -> #31 -> #32 bottom to top.
        let (ord_full, _bare_full) =
            colocated_with_three_branch_stack_bare_origin(&format!("pr-merge-full-{forge}"));
        seed_three_pr_state(&state, forge);
        state.lock().unwrap().log.clear();
        let full_ok = run_ord_with_env(
            &ord_full,
            &[
                "pr",
                "merge",
                "--forge",
                forge,
                "--repo",
                repo_spec,
                "--stack",
                "--squash",
                "--delete-branch",
                "--json",
            ],
            &[],
        );
        assert!(
            full_ok.status.success(),
            "forge={forge} stdout={} stderr={}",
            String::from_utf8_lossy(&full_ok.stdout),
            String::from_utf8_lossy(&full_ok.stderr)
        );
        let full_log = state.lock().unwrap().log_text();
        let m30 = full_log.find("merge 30").unwrap();
        let m31 = full_log.find("merge 31").unwrap();
        let m32 = full_log.find("merge 32").unwrap();
        assert!(
            m30 < m31 && m31 < m32,
            "expected strict bottom-to-top merge sequence: {full_log}"
        );
        {
            let st = state.lock().unwrap();
            assert_eq!(st.prs[&30].state, "MERGED");
            assert_eq!(st.prs[&31].state, "MERGED");
            assert_eq!(st.prs[&32].state, "MERGED");
        }
    }

    #[test]
    fn cli_pr_merge_stack_full_and_mid_stack_failure_github() {
        run_pr_merge_stack_full_and_mid_stack_failure("github", "acme/widgets");
    }

    #[test]
    fn cli_pr_merge_stack_full_and_mid_stack_failure_gitlab() {
        run_pr_merge_stack_full_and_mid_stack_failure("gitlab", "org/widgets");
    }
}
