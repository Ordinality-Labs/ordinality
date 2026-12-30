//! End-to-end integration tests for daily PR workflows:
//! - Current-branch PR inference when `<NUMBER>` is omitted
//! - `ord pr checks --watch --interval --fail-fast --required`
//! - `ord pr create` / `edit` metadata flags, `--fill`, and PR templates
//! - `ord pr list` filters
//! - Review thread IDs and `--reply-to` / `--resolve` / `--unresolve`
//! - `ord pr merge --queue` (GitHub Merge Queue and GitLab merge trains)
//! - Gitea/Forgejo (`ORD_TEA`) and Azure DevOps (`ORD_AZ`) adapters + capabilities

#[cfg(unix)]
mod unix_pr_daily_workflow_tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use pqvcs_cli_test_support::git::{
        colocated_with_remote, git_ok, run_ord_in_process, run_ord_in_process_with_env,
    };
    use pqvcs_cli_test_support::{stderr, stdout, OrdHarness, TestDir};

    fn run_ord_with_env(
        ord: &OrdHarness,
        args: &[&str],
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> std::process::Output {
        run_ord_in_process_with_env(ord, &ord.work(), args, extra_env)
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
    fn cli_pr_branch_inference_unique_zero_and_ambiguous() {
        let ord = colocated_with_remote("pr-branch-infer", "git@github.com:acme/widgets.git");
        let tools = TestDir::new_executable("pr-branch-infer-tools");
        let mode_file = tools.path().join("mode.txt");
        let log_file = tools.path().join("gh.log");

        // Switch to feature branch `feat/infer`.
        let switch = run_ord_in_process(&ord, &["branch", "create", "feat/infer"]);
        assert!(switch.status.success(), "{switch:?}");
        let sw = run_ord_in_process(&ord, &["switch", "feat/infer"]);
        assert!(sw.status.success(), "{sw:?}");

        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
MODE="$(cat "{mode}" 2>/dev/null || echo one)"
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  if [ "$MODE" = "zero" ]; then
    exit 0
  elif [ "$MODE" = "two" ]; then
    printf '42\tPR A\tOPEN\talice\tmain\tfeat/infer\taaaa\thttps://github.com/acme/widgets/pull/42\n'
    printf '43\tPR B\tOPEN\talice\tmain\tfeat/infer\tbbbb\thttps://github.com/acme/widgets/pull/43\n'
    exit 0
  else
    printf '42\tPR A\tOPEN\talice\tmain\tfeat/infer\taaaa\thttps://github.com/acme/widgets/pull/42\n'
    exit 0
  fi
fi
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  printf '42\tPR A\tOPEN\talice\tmain\tfeat/infer\taaaa\thttps://github.com/acme/widgets/pull/42\tBody\tfalse\n'
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "checks" ]; then
  printf '[{{"name":"ci/test","state":"SUCCESS","bucket":"pass","link":"https://github.com/acme/widgets/runs/1"}}]\n'
  exit 0
fi
exit 0
"#,
                log = log_file.display(),
                mode = mode_file.display()
            ),
        );

        // Unique open PR: `ord pr view --no-diff` and `ord pr checks` succeed without <NUMBER>.
        fs::write(&mode_file, "one").unwrap();
        let view = run_ord_with_env(
            &ord,
            &["pr", "view", "--no-diff"],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(view.status.success(), "{view:?}");
        assert!(stdout(&view).contains("PR #42: PR A"), "{}", stdout(&view));

        let checks = run_ord_with_env(&ord, &["pr", "checks"], &[("ORD_GH", Some(gh.as_os_str()))]);
        assert!(checks.status.success(), "{checks:?}");
        assert!(stdout(&checks).contains("ci/test"), "{}", stdout(&checks));

        // Zero open PRs: clear error.
        fs::write(&mode_file, "zero").unwrap();
        let none = run_ord_with_env(
            &ord,
            &["pr", "view", "--no-diff"],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(!none.status.success(), "{none:?}");
        assert!(
            stderr(&none).contains("no open PR found for current branch"),
            "{}",
            stderr(&none)
        );

        // Multiple open PRs: clear error listing matching IDs.
        fs::write(&mode_file, "two").unwrap();
        let multi = run_ord_with_env(
            &ord,
            &["pr", "view", "--no-diff"],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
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
        let tools = TestDir::new_executable("pr-checks-watch-tools");
        let count_file = tools.path().join("count.txt");
        let log_file = tools.path().join("gh.log");

        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
N="$(cat "{cnt}" 2>/dev/null || echo 0)"
N=$((N + 1))
printf '%s' "$N" > "{cnt}"
if [ "$N" -eq 1 ]; then
  printf '[{{"name":"ci/build","state":"IN_PROGRESS","bucket":"pending","link":""}}]\n'
elif [ "$N" -eq 2 ]; then
  printf '[{{"name":"ci/build","state":"SUCCESS","bucket":"pass","link":""}}]\n'
else
  printf '[{{"name":"ci/build","state":"FAILURE","bucket":"fail","link":""}},{{"name":"ci/slow","state":"IN_PROGRESS","bucket":"pending","link":""}}]\n'
fi
"#,
                log = log_file.display(),
                cnt = count_file.display()
            ),
        );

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
            &[
                ("ORD_GH", Some(gh.as_os_str())),
                ("ORD_TEST_PR_WATCH_INTERVAL_MS", Some(OsStr::new("10"))),
            ],
        );
        assert!(ok.status.success(), "{ok:?}");
        assert!(read_log(&log_file).contains("--required"));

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
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(!fail.status.success(), "{fail:?}");
        assert_eq!(fs::read_to_string(&count_file).unwrap(), "3");
    }

    #[test]
    fn cli_pr_create_edit_list_filters_thread_actions_and_merge_queue() {
        let ord = colocated_with_remote("pr-workflows-gh", "git@github.com:acme/widgets.git");
        let tools = TestDir::new_executable("pr-workflows-gh-tools");
        let log_file = tools.path().join("gh.log");

        // Add a PR template in the working copy.
        fs::create_dir_all(ord.work().join(".github")).unwrap();
        fs::write(
            ord.work().join(".github/PULL_REQUEST_TEMPLATE.md"),
            "## Checklist\n- [ ] Tested",
        )
        .unwrap();

        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  printf '7\tFix parser\tOPEN\talice\tmain\tfeat/p\tabcd\thttps://github.com/acme/widgets/pull/7\n'
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then
  printf 'https://github.com/acme/widgets/pull/77\n'
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "edit" ]; then
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  if printf '%s' "$*" | grep -q -- '--json id'; then
    printf 'PR_kwDO77\n'
    exit 0
  fi
  printf '{{"reviewDecision":"APPROVED","reviews":[],"comments":[]}}\n'
  exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "graphql" ]; then
  if printf '%s' "$*" | grep -q 'reviewThreads'; then
    printf '{{"data":{{"repository":{{"pullRequest":{{"reviewThreads":{{"nodes":[{{"id":"PRRT_kwDO99","isResolved":false,"path":"src/lib.rs","line":12,"comments":{{"nodes":[{{"author":{{"login":"bob"}},"body":"Please rename","createdAt":"2026-01-01T00:00:00Z"}}]}}}}]}}}}}}}}}}\n'
    exit 0
  fi
  printf '{{"data":{{"ok":true}}}}\n'
  exit 0
fi
exit 0
"#,
                log = log_file.display()
            ),
        );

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
            &[("ORD_GH", Some(gh.as_os_str()))],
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
            &[("ORD_GH", Some(gh.as_os_str()))],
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
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(edit.status.success(), "{edit:?}");

        // 4. `ord pr comments` shows thread ID in text and JSON
        let comments = run_ord_with_env(
            &ord,
            &["pr", "comments", "7"],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(comments.status.success(), "{comments:?}");
        assert!(
            stdout(&comments).contains("(id: PRRT_kwDO99)"),
            "{}",
            stdout(&comments)
        );

        let comments_json = run_ord_with_env(
            &ord,
            &["pr", "comments", "7", "--json"],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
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
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(reply.status.success(), "{reply:?}");

        // 6. `ord pr merge --queue` (live and dry-run)
        let dry_q = run_ord_with_env(
            &ord,
            &["pr", "merge", "7", "--queue", "--dry-run"],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(dry_q.status.success(), "{dry_q:?}");
        assert!(
            stdout(&dry_q).contains("enqueuePullRequest"),
            "{}",
            stdout(&dry_q)
        );

        let live_q = run_ord_with_env(
            &ord,
            &["pr", "merge", "7", "--queue"],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(live_q.status.success(), "{live_q:?}");

        let log = read_log(&log_file);
        assert!(log.contains("--author @me"), "{log}");
        assert!(log.contains("--search parser"), "{log}");
        assert!(log.contains("## Checklist"), "{log}");
        assert!(log.contains("--reviewer alice"), "{log}");
        assert!(log.contains("--add-reviewer carol"), "{log}");
        assert!(log.contains("addPullRequestReviewThreadReply"), "{log}");
        assert!(log.contains("resolveReviewThread"), "{log}");
        assert!(log.contains("enqueuePullRequest"), "{log}");
        assert!(log.contains("pullRequestId=PR_kwDO77"), "{log}");
    }

    #[test]
    fn cli_pr_forgejo_and_azure_devops_adapters_and_capabilities() {
        // Forgejo (`tea` / `ORD_TEA`)
        let ord_fg = colocated_with_remote("pr-forgejo", "https://codeberg.org/acme/app.git");
        let tools_fg = TestDir::new_executable("pr-forgejo-tools");
        let tea = write_executable(
            &tools_fg,
            "fake-tea.sh",
            r#"#!/bin/sh
set -eu
if [ "$1" = "pulls" ] && [ "$2" = "list" ]; then
  printf '[{"index":5,"title":"Forgejo PR","state":"open","user":{"login":"alice"},"base":{"ref":"main"},"head":{"ref":"feat/fg","sha":"1122"},"html_url":"https://codeberg.org/acme/app/pulls/5","body":"Desc"}]\n'
  exit 0
fi
echo "unexpected tea args: $*" >&2
exit 1
"#,
        );
        let list_fg = run_ord_with_env(
            &ord_fg,
            &["pr", "list", "--json"],
            &[("ORD_TEA", Some(tea.as_os_str()))],
        );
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
        let checks_fg = run_ord_with_env(
            &ord_fg,
            &["pr", "checks", "5"],
            &[("ORD_TEA", Some(tea.as_os_str()))],
        );
        assert!(!checks_fg.status.success(), "{checks_fg:?}");
        assert!(
            stderr(&checks_fg).contains("not supported"),
            "{}",
            stderr(&checks_fg)
        );

        // Azure DevOps (`az` / `ORD_AZ`)
        let ord_az = colocated_with_remote(
            "pr-azdo",
            "https://dev.azure.com/contoso/platform/_git/core",
        );
        let tools_az = TestDir::new_executable("pr-azdo-tools");
        let az = write_executable(
            &tools_az,
            "fake-az.sh",
            r#"#!/bin/sh
set -eu
if [ "$1" = "repos" ] && [ "$2" = "pr" ] && [ "$3" = "list" ]; then
  printf '[{"pullRequestId":19,"title":"AzDO PR","status":"active","createdBy":{"uniqueName":"bob@contoso.com"},"targetRefName":"refs/heads/main","sourceRefName":"refs/heads/feat/az","lastMergeSourceCommit":{"commitId":"ccdd"},"url":"https://dev.azure.com/contoso/platform/_git/core/pullrequest/19","description":"Body","isDraft":false}]\n'
  exit 0
fi
echo "unexpected az args: $*" >&2
exit 1
"#,
        );
        let list_az = run_ord_with_env(
            &ord_az,
            &["pr", "list", "--json"],
            &[("ORD_AZ", Some(az.as_os_str()))],
        );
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

        let queue_az = run_ord_with_env(
            &ord_az,
            &["pr", "merge", "19", "--queue"],
            &[("ORD_AZ", Some(az.as_os_str()))],
        );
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

        let tools = TestDir::new_executable("pr-tea-fast-fail-tools");
        let tea_log = tools.path().join("tea.log");
        let tea = write_executable(
            &tools,
            "fake-tea.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
echo "tea must not be invoked for unsupported capabilities: $*" >&2
exit 99
"#,
                log = tea_log.display()
            ),
        );
        let env = [
            ("ORD_TEA", Some(tea.as_os_str())),
            ("ORD_AGENT_RUN", Some(std::ffi::OsStr::new("1"))),
        ];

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

        assert!(
            read_log(&tea_log).is_empty(),
            "tea must not be invoked before capability check: {}",
            read_log(&tea_log)
        );
    }
}
