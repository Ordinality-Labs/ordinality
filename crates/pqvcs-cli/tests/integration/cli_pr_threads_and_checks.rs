//! End-to-end integration tests for `ord pr comments` thread/comment IDs,
//! `ord pr reply`, `ord pr resolve-thread [--undo]`, and `ord pr checks`
//! (`--watch`, `--stack`, `--failed-logs`, `--max-log-bytes`) across GitHub and GitLab.

#[cfg(unix)]
mod unix_pr_threads_and_checks_tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use pqvcs_cli_test_support::git::{
        git_ok, init_git, ok_ord_in_process, run_ord_in_process_with_env,
    };
    use pqvcs_cli_test_support::{shared_keys, stdout, OrdHarness, TestDir};

    fn run_ord_with_env(
        ord: &OrdHarness,
        args: &[&str],
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> std::process::Output {
        run_ord_in_process_with_env(ord, &ord.work(), args, extra_env)
    }

    fn make_colocated_with_remote(name: &str, remote_url: &str) -> OrdHarness {
        let ord = OrdHarness::sharing_keys(name, shared_keys());
        init_git(&ord, "false");
        ok_ord_in_process(&ord, &["init"]);
        fs::write(ord.work().join("README.md"), "hello\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "initial"]);
        git_ok(&ord, &["remote", "add", "origin", remote_url]);
        ord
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

    fn init_bare_remote(dir: &TestDir, name: &str) -> PathBuf {
        let bare = dir.path().join(name);
        fs::create_dir_all(&bare).unwrap();
        let status = std::process::Command::new("git")
            .args(["init", "--bare", "--initial-branch=main"])
            .current_dir(&bare)
            .status()
            .unwrap();
        assert!(status.success(), "git init --bare failed");
        bare
    }

    #[test]
    fn cli_pr_comments_emits_thread_and_comment_ids_for_github_and_gitlab() {
        // GitHub
        let gh_ord =
            make_colocated_with_remote("pr-thread-ids-gh", "git@github.com:acme/widgets.git");
        let gh_tools = TestDir::new_executable("pr-thread-ids-gh-tools");
        let gh = write_executable(
            &gh_tools,
            "fake-gh.sh",
            r#"#!/bin/sh
set -eu
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  printf '%s\n' '{"reviewDecision":"COMMENTED","reviews":[],"comments":[]}'
  exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "graphql" ]; then
  printf '%s\n' '{"data":{"repository":{"pullRequest":{"reviewThreads":{"nodes":[{"id":"PRRT_kwDO_abc","isResolved":false,"path":"src/lib.rs","line":42,"comments":{"nodes":[{"id":"PRRC_kwDO_123","author":{"login":"alice"},"body":"Handle empty slice","createdAt":"2026-12-20T10:02:00Z"}]}}]}}}}}'
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
        );

        let gh_json_out = run_ord_with_env(
            &gh_ord,
            &["pr", "comments", "42", "--json"],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(gh_json_out.status.success(), "{gh_json_out:?}");
        let gh_json = stdout(&gh_json_out);
        assert!(gh_json.contains("\"id\":\"PRRT_kwDO_abc\""), "{gh_json}");
        assert!(gh_json.contains("\"id\":\"PRRC_kwDO_123\""), "{gh_json}");

        let gh_human_out = run_ord_with_env(
            &gh_ord,
            &["pr", "comments", "42"],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(gh_human_out.status.success(), "{gh_human_out:?}");
        let gh_human = stdout(&gh_human_out);
        assert!(gh_human.contains("(id: PRRT_kwDO_abc)"), "{gh_human}");

        // GitLab
        let gl_ord =
            make_colocated_with_remote("pr-thread-ids-gl", "git@gitlab.com:acme/widgets.git");
        let gl_tools = TestDir::new_executable("pr-thread-ids-gl-tools");
        let gl = write_executable(
            &gl_tools,
            "fake-glab.sh",
            r#"#!/bin/sh
set -eu
if [ "$1" = "api" ]; then
  case "$2" in
    */approvals)
      printf '%s\n' '{"approved":true,"approved_by":[{"user":{"username":"bob"}}]}'
      exit 0
      ;;
    */discussions)
      printf '%s\n' '[{"id":"disc-abc123","notes":[{"id":501,"author":{"username":"alice"},"body":"Check nil case","created_at":"2026-12-20T10:00:00Z","system":false,"resolvable":true,"resolved":false,"position":{"new_path":"src/main.rs","new_line":17}}]}]'
      exit 0
      ;;
  esac
fi
echo "unexpected glab args: $*" >&2
exit 1
"#,
        );

        let gl_json_out = run_ord_with_env(
            &gl_ord,
            &["pr", "comments", "99", "--json"],
            &[("ORD_GLAB", Some(gl.as_os_str()))],
        );
        assert!(gl_json_out.status.success(), "{gl_json_out:?}");
        let gl_json = stdout(&gl_json_out);
        assert!(gl_json.contains("\"id\":\"disc-abc123\""), "{gl_json}");
        assert!(gl_json.contains("\"id\":\"501\""), "{gl_json}");

        let gl_human_out = run_ord_with_env(
            &gl_ord,
            &["pr", "comments", "99"],
            &[("ORD_GLAB", Some(gl.as_os_str()))],
        );
        assert!(gl_human_out.status.success(), "{gl_human_out:?}");
        let gl_human = stdout(&gl_human_out);
        assert!(gl_human.contains("(id: disc-abc123)"), "{gl_human}");
    }

    #[test]
    fn cli_pr_reply_and_resolve_thread_work_for_github_and_gitlab() {
        // GitHub
        let gh_ord = make_colocated_with_remote("pr-threads-gh", "git@github.com:acme/widgets.git");
        let gh_tools = TestDir::new_executable("pr-threads-gh-tools");
        let gh_log = gh_tools.path().join("gh.log");
        let gh = write_executable(
            &gh_tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "api" ] && [ "$2" = "graphql" ]; then
  printf '%s\n' '{{"data":{{"ok":true}}}}'
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                log = gh_log.display()
            ),
        );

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
            &[("ORD_GH", Some(gh.as_os_str()))],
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
        assert!(read_log(&gh_log).is_empty());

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
            &[("ORD_GH", Some(gh.as_os_str()))],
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
            &[("ORD_GH", Some(gh.as_os_str()))],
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
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(gh_unresolve.status.success(), "{gh_unresolve:?}");
        assert!(stdout(&gh_unresolve).contains("\"resolved\":false"));

        let gh_calls = read_log(&gh_log);
        assert!(
            gh_calls.contains("addPullRequestReviewThreadReply"),
            "{gh_calls}"
        );
        assert!(gh_calls.contains("resolveReviewThread"), "{gh_calls}");
        assert!(gh_calls.contains("unresolveReviewThread"), "{gh_calls}");

        // GitLab
        let gl_ord = make_colocated_with_remote("pr-threads-gl", "git@gitlab.com:acme/widgets.git");
        let gl_tools = TestDir::new_executable("pr-threads-gl-tools");
        let gl_log = gl_tools.path().join("glab.log");
        let gl = write_executable(
            &gl_tools,
            "fake-glab.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "api" ]; then
  printf '%s\n' '{{}}'
  exit 0
fi
echo "unexpected glab args: $*" >&2
exit 1
"#,
                log = gl_log.display()
            ),
        );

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
            &[("ORD_GLAB", Some(gl.as_os_str()))],
        );
        assert!(gl_reply_dry.status.success(), "{gl_reply_dry:?}");
        assert!(stdout(&gl_reply_dry).contains("discussions/disc-abc123/notes"));
        assert!(read_log(&gl_log).is_empty());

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
            &[("ORD_GLAB", Some(gl.as_os_str()))],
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
            &[("ORD_GLAB", Some(gl.as_os_str()))],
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
            &[("ORD_GLAB", Some(gl.as_os_str()))],
        );
        assert!(gl_unresolve.status.success(), "{gl_unresolve:?}");
        assert!(stdout(&gl_unresolve).contains("\"resolved\":false"));

        let gl_calls = read_log(&gl_log);
        assert!(
            gl_calls.contains("discussions/disc-abc123/notes") && gl_calls.contains("body=Updated"),
            "{gl_calls}"
        );
        assert!(gl_calls.contains("resolved=true"), "{gl_calls}");
        assert!(gl_calls.contains("resolved=false"), "{gl_calls}");
    }

    #[test]
    fn cli_pr_checks_watch_handles_pass_fail_and_timeout_exit_codes() {
        let ord = make_colocated_with_remote("pr-watch-gh", "git@github.com:acme/widgets.git");
        let tools = TestDir::new_executable("pr-watch-gh-tools");
        let counter_file = tools.path().join("count.txt");
        let mode_file = tools.path().join("mode.txt");

        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
COUNT=0
if [ -f "{counter}" ]; then
  COUNT=$(cat "{counter}")
fi
COUNT=$((COUNT + 1))
printf '%s' "$COUNT" > "{counter}"
MODE=$(cat "{mode}")
if [ "$1" = "pr" ] && [ "$2" = "checks" ]; then
  if [ "$MODE" = "timeout" ] || [ "$COUNT" -lt 2 ]; then
    printf '%s\n' '[{{"name":"ci/test","state":"IN_PROGRESS","bucket":"pending","link":"https://github.com/acme/widgets/actions/runs/7001/job/8001"}}]'
    exit 0
  fi
  if [ "$MODE" = "pass" ]; then
    printf '%s\n' '[{{"name":"ci/test","state":"SUCCESS","bucket":"pass","link":"https://github.com/acme/widgets/actions/runs/7001/job/8001"}}]'
    exit 0
  fi
  printf '%s\n' '[{{"name":"ci/test","state":"FAILURE","bucket":"fail","link":"https://github.com/acme/widgets/actions/runs/7001/job/8001"}}]'
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                counter = counter_file.display(),
                mode = mode_file.display()
            ),
        );

        // 1. pending -> pass (exit 0)
        fs::write(&mode_file, "pass").unwrap();
        let _ = fs::remove_file(&counter_file);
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
            &[
                ("ORD_GH", Some(gh.as_os_str())),
                ("ORD_TEST_PR_WATCH_INTERVAL_MS", Some(OsStr::new("10"))),
            ],
        );
        assert_eq!(pass_out.status.code(), Some(0), "{pass_out:?}");
        let pass_json = stdout(&pass_out);
        assert!(pass_json.contains("\"watched\":true"), "{pass_json}");
        assert!(pass_json.contains("\"timed_out\":false"), "{pass_json}");
        assert!(pass_json.contains("\"polls\":2"), "{pass_json}");

        // 2. pending -> fail (exit 1)
        fs::write(&mode_file, "fail").unwrap();
        let _ = fs::remove_file(&counter_file);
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
            &[
                ("ORD_GH", Some(gh.as_os_str())),
                ("ORD_TEST_PR_WATCH_INTERVAL_MS", Some(OsStr::new("10"))),
            ],
        );
        assert_eq!(fail_out.status.code(), Some(1), "{fail_out:?}");
        let fail_json = stdout(&fail_out);
        assert!(fail_json.contains("\"watched\":true"), "{fail_json}");
        assert!(fail_json.contains("\"timed_out\":false"), "{fail_json}");

        // 3. always pending -> timeout (exit 124)
        fs::write(&mode_file, "timeout").unwrap();
        let _ = fs::remove_file(&counter_file);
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
                ("ORD_GH", Some(gh.as_os_str())),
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
        let ord = OrdHarness::sharing_keys("pr-checks-stack-gh", shared_keys());
        init_git(&ord, "false");
        ok_ord_in_process(&ord, &["init"]);
        fs::write(ord.work().join("README.md"), "base\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "initial"]);

        let remote_dir = TestDir::new("pr-checks-stack-gh-remote");
        let bare = init_bare_remote(&remote_dir, "origin.git");
        git_ok(&ord, &["remote", "add", "origin", bare.to_str().unwrap()]);
        git_ok(&ord, &["push", "-u", "origin", "main"]);

        git_ok(&ord, &["checkout", "-b", "feat/base"]);
        fs::write(ord.work().join("base.txt"), "one\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "base commit"]);
        git_ok(&ord, &["checkout", "-b", "feat/top"]);
        fs::write(ord.work().join("top.txt"), "two\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "top commit"]);

        let tools = TestDir::new_executable("pr-checks-stack-gh-tools");
        let gh_log = tools.path().join("gh.log");
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  case "$*" in
    *feat/base*)
      printf '10\tBase PR\tOPEN\tdev\tmain\tfeat/base\taaaa1111\thttps://github.com/acme/widgets/pull/10\tfalse\n'
      exit 0
      ;;
    *feat/top*)
      printf '11\tTop PR\tOPEN\tdev\tfeat/base\tfeat/top\tbbbb2222\thttps://github.com/acme/widgets/pull/11\tfalse\n'
      exit 0
      ;;
  esac
fi
if [ "$1" = "pr" ] && [ "$2" = "checks" ]; then
  case "$3" in
    10)
      printf '%s\n' '[{{"name":"ci/lint","state":"SUCCESS","bucket":"pass","link":"https://github.com/acme/widgets/actions/runs/7000/job/8000"}}]'
      exit 0
      ;;
    11)
      printf '%s\n' '[{{"name":"ci/unit","state":"FAILURE","bucket":"fail","link":"https://github.com/acme/widgets/actions/runs/7001/job/8002"}}]'
      exit 0
      ;;
  esac
fi
if [ "$1" = "run" ] && [ "$2" = "view" ] && [ "$3" = "7001" ]; then
  printf 'ERROR: assertion failed in test_alpha_beta_gamma_delta_epsilon_zeta_eta\n'
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                log = gh_log.display()
            ),
        );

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
            &[("ORD_GH", Some(gh.as_os_str()))],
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
        let calls = read_log(&gh_log);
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
            &[("ORD_GH", Some(gh.as_os_str()))],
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

        // GitLab failed job trace
        let gl_ord = make_colocated_with_remote("pr-logs-gl", "git@gitlab.com:acme/widgets.git");
        let gl_tools = TestDir::new_executable("pr-logs-gl-tools");
        let gl = write_executable(
            &gl_tools,
            "fake-glab.sh",
            r#"#!/bin/sh
set -eu
if [ "$1" = "mr" ] && [ "$2" = "view" ]; then
  printf '%s\n' '{"iid":99,"head_pipeline":{"id":400,"status":"failed","jobs":[{"id":9001,"name":"cargo-test","status":"failed","web_url":"https://gitlab.com/acme/widgets/-/jobs/9001"}]}}'
  exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "projects/acme%2Fwidgets/jobs/9001/trace" ]; then
  printf 'FAILED: integration test panic with a very long error message beyond limit\n'
  exit 0
fi
echo "unexpected glab args: $*" >&2
exit 1
"#,
        );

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
            &[("ORD_GLAB", Some(gl.as_os_str()))],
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
        let ord = make_colocated_with_remote("pr-threads-infer", "git@github.com:acme/widgets.git");
        git_ok(&ord, &["checkout", "-b", "feat/infer-threads"]);
        let tools = TestDir::new_executable("pr-threads-infer-tools");
        let log = tools.path().join("gh.log");
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  printf '77\tInfer thread PR\tOPEN\talice\tmain\tfeat/infer-threads\tabcd1234\thttps://github.com/acme/widgets/pull/77\n'
  exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "graphql" ]; then
  printf '%s\n' '{{"data":{{"ok":true}}}}'
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                log = log.display()
            ),
        );

        let reply_dry = ord_command(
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
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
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

        let reply_live = ord_command(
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
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(reply_live.status.success(), "{reply_live:?}");
        assert!(stdout(&reply_live).contains("\"number\":77"));

        let resolve_live = ord_command(
            &ord,
            &[
                "pr",
                "resolve-thread",
                "--thread",
                "PRRT_kwDO_inf",
                "--json",
            ],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(resolve_live.status.success(), "{resolve_live:?}");
        let resolve_json = stdout(&resolve_live);
        assert!(resolve_json.contains("\"number\":77"), "{resolve_json}");
        assert!(resolve_json.contains("\"resolved\":true"), "{resolve_json}");

        let unresolve_live = ord_command(
            &ord,
            &[
                "pr",
                "resolve-thread",
                "--thread",
                "PRRT_kwDO_inf",
                "--undo",
                "--json",
            ],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(unresolve_live.status.success(), "{unresolve_live:?}");
        let unresolve_json = stdout(&unresolve_live);
        assert!(unresolve_json.contains("\"number\":77"), "{unresolve_json}");
        assert!(
            unresolve_json.contains("\"resolved\":false"),
            "{unresolve_json}"
        );

        let calls = read_log(&log);
        assert!(calls.contains("--head feat/infer-threads"), "{calls}");
        assert!(calls.contains("addPullRequestReviewThreadReply"), "{calls}");
        assert!(calls.contains("resolveReviewThread"), "{calls}");
        assert!(calls.contains("unresolveReviewThread"), "{calls}");
    }
}
