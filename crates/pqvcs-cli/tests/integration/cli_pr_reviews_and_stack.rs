//! End-to-end integration tests for `ord pr comments`, `ord pr view --comments`,
//! `ord pr sync` stack/proof refreshes, `ord pr status --stack`, and `ord pr merge --stack`.

#[cfg(unix)]
mod unix_pr_reviews_and_stack_tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use pqvcs_cli_test_support::git::{git_ok, init_git, ok_ord_in_process, ord_command};
    use pqvcs_cli_test_support::{shared_keys, stdout, OrdHarness, TestDir};

    fn make_colocated_with_remote(name: &str, remote_url: &str) -> OrdHarness {
        let ord = OrdHarness::sharing_keys(name, shared_keys());
        init_git(&ord, "false");
        ok_ord_in_process(&ord, &["init"]);
        fs::write(ord.work().join("README.md"), "hello\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "initial"]);
        git_ok(&ord, &["remote", "add", "origin", remote_url]);
        ord
    }

    fn run_ord(ord: &OrdHarness, args: &[&str]) -> std::process::Output {
        ord_command(ord, args).output().unwrap()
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
    fn cli_pr_comments_and_view_comments_work_for_github_and_gitlab() {
        // GitHub stand-in tests
        let gh_ord =
            make_colocated_with_remote("pr-comments-gh", "git@github.com:acme/widgets.git");
        let gh_tools = TestDir::new_executable("pr-comments-gh-tools");
        let gh_log = gh_tools.path().join("gh.log");
        let gh = write_executable(
            &gh_tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  case "$*" in
    *reviewDecision*)
      printf '%s\n' '{{"reviewDecision":"CHANGES_REQUESTED","reviews":[{{"author":{{"login":"alice"}},"state":"CHANGES_REQUESTED","body":"Add bounds check","submittedAt":"2026-12-20T10:00:00Z"}}],"comments":[{{"author":{{"login":"bob"}},"body":"Running tests","createdAt":"2026-12-20T09:00:00Z"}}]}}'
      exit 0
      ;;
    *)
      printf '42\tAdd parser\tOPEN\tdev\tmain\tfeat/parser\tabcd1234\thttps://github.com/acme/widgets/pull/42\tPR body\tfalse\n'
      exit 0
      ;;
  esac
fi
if [ "$1" = "api" ] && [ "$2" = "graphql" ]; then
  printf '%s\n' '{{"data":{{"repository":{{"pullRequest":{{"reviewThreads":{{"nodes":[{{"isResolved":true,"path":"src/done.rs","line":5,"comments":{{"nodes":[{{"author":{{"login":"alice"}},"body":"Resolved nit","createdAt":"2026-12-20T10:01:00Z"}}]}}}},{{"isResolved":false,"path":"src/lib.rs","line":42,"comments":{{"nodes":[{{"author":{{"login":"alice"}},"body":"Handle empty slice","createdAt":"2026-12-20T10:02:00Z"}}]}}}}]}}}}}}}}}}'
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                log = gh_log.display()
            ),
        );

        // 1. Backward-compatible `ord pr view 42 --no-diff --json` must not query reviews.
        let view_plain = ord_command(&gh_ord, &["pr", "view", "42", "--no-diff", "--json"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(view_plain.status.success(), "{view_plain:?}");
        let plain_json = stdout(&view_plain);
        assert!(!plain_json.contains("review_decision"), "{plain_json}");
        assert!(!read_log(&gh_log).contains("api graphql"));

        // 2. `ord pr comments 42` human output
        let comments_human = ord_command(&gh_ord, &["pr", "comments", "42"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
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
        let comments_json_out =
            ord_command(&gh_ord, &["pr", "comments", "42", "--unresolved", "--json"])
                .env("ORD_GH", &gh)
                .output()
                .unwrap();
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
        let view_comments = ord_command(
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
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(view_comments.status.success(), "{view_comments:?}");
        let vc_json = stdout(&view_comments);
        assert!(
            vc_json.contains("\"review_decision\":\"CHANGES_REQUESTED\""),
            "{vc_json}"
        );
        assert!(vc_json.contains("Handle empty slice"), "{vc_json}");
        assert!(!vc_json.contains("Resolved nit"), "{vc_json}");

        // GitLab stand-in tests
        let gl_ord =
            make_colocated_with_remote("pr-comments-gl", "git@gitlab.com:team/sub/app.git");
        let gl_tools = TestDir::new_executable("pr-comments-gl-tools");
        let glab = write_executable(
            &gl_tools,
            "fake-glab.sh",
            r#"#!/bin/sh
set -eu
if [ "$1" = "mr" ] && [ "$2" = "view" ]; then
  printf '%s\n' '{"iid":19,"title":"GitLab MR","state":"opened","author":{"username":"dev"},"target_branch":"main","source_branch":"feat/gl","sha":"1234abcd","web_url":"https://gitlab.com/team/sub/app/-/merge_requests/19","description":"MR desc","draft":false}'
  exit 0
fi
if [ "$1" = "api" ]; then
  case "$2" in
    */approvals)
      printf '%s\n' '{"approved":true,"approvals_left":0,"approved_by":[{"user":{"username":"carol"}}]}'
      exit 0
      ;;
    */discussions)
      printf '%s\n' '[{"id":"d1","notes":[{"system":true,"author":{"username":"gitlab"},"body":"approved"},{"system":false,"author":{"username":"dave"},"body":"Looks great","created_at":"2026-12-20T08:00:00Z"}]},{"id":"d2","notes":[{"system":false,"author":{"username":"carol"},"body":"Unresolved note","created_at":"2026-12-20T08:05:00Z","resolvable":true,"resolved":false,"position":{"new_path":"src/gl.rs","new_line":14}}]},{"id":"d3","notes":[{"system":false,"author":{"username":"carol"},"body":"Done note","created_at":"2026-12-20T08:06:00Z","resolvable":true,"resolved":true,"position":{"new_path":"src/old.rs","new_line":3}}]}]'
      exit 0
      ;;
  esac
fi
echo "unexpected glab args: $*" >&2
exit 1
"#,
        );

        let gl_comments = ord_command(&gl_ord, &["pr", "comments", "19", "--unresolved", "--json"])
            .env("ORD_GLAB", &glab)
            .output()
            .unwrap();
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

        let gl_view = ord_command(&gl_ord, &["pr", "view", "19", "--no-diff", "--comments"])
            .env("ORD_GLAB", &glab)
            .output()
            .unwrap();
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
        let remote_dir = TestDir::new("pr-sync-refresh-remote");
        let bare = init_bare_remote(&remote_dir, "origin.git");
        let ord = make_colocated_with_remote("pr-sync-refresh", bare.to_str().unwrap());
        git_ok(&ord, &["push", "-u", "origin", "main"]);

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

        let tools = TestDir::new_executable("pr-sync-refresh-tools");
        let log_file = tools.path().join("gh.log");
        let edit_dir = tools.path().join("edits");
        fs::create_dir_all(&edit_dir).unwrap();
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  head_arg=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--head" ]; then
      head_arg="$2"
      shift 2
      continue
    fi
    shift
  done
  if [ "$head_arg" = "feat/one" ]; then
    printf '10\tLayer one\tMERGED\talice\tmain\tfeat/one\taaaa\thttps://github.com/acme/widgets/pull/10\tOne\n'
  elif [ "$head_arg" = "feat/two" ]; then
    printf '11\tLayer two\tOPEN\talice\tfeat/one\tfeat/two\tbbbb\thttps://github.com/acme/widgets/pull/11\tTwo\\n\\n<!-- ord-stack:begin -->\\n### Stack\\n1. [#10](https://github.com/acme/widgets/pull/10) `feat/one` <- `main`\\n2. **[#11](https://github.com/acme/widgets/pull/11) `feat/two`** <- `feat/one` (this PR)\\n<!-- ord-stack:end -->\\n\\n<!-- ord-proof:begin -->\\n---\\nOrdinality Proof Receipt (.ocp)\\nProof Digest: sha384:stale\\n<!-- ord-proof:end -->\n'
  elif [ "$head_arg" = "feat/three" ]; then
    printf '12\tLayer three\tOPEN\talice\tfeat/two\tfeat/three\tcccc\thttps://github.com/acme/widgets/pull/12\tThree\\n\\n<!-- ord-stack:begin -->\\n### Stack\\n1. [#10](https://github.com/acme/widgets/pull/10) `feat/one` <- `main`\\n2. [#11](https://github.com/acme/widgets/pull/11) `feat/two` <- `feat/one`\\n3. **[#12](https://github.com/acme/widgets/pull/12) `feat/three`** <- `feat/two` (this PR)\\n<!-- ord-stack:end -->\n'
  fi
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "edit" ]; then
  pr_num="$3"
  shift 3
  base_val=""
  body_val=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--base" ]; then
      base_val="$2"
      shift 2
      continue
    fi
    if [ "$1" = "--body" ]; then
      body_val="$2"
      shift 2
      continue
    fi
    shift
  done
  printf 'BASE=%s\n%s' "$base_val" "$body_val" > "{edits}/pr_${{pr_num}}.txt"
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                log = log_file.display(),
                edits = edit_dir.display()
            ),
        );

        let out = ord_command(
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
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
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
        let log = read_log(&log_file);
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

        let pr11 = fs::read_to_string(edit_dir.join("pr_11.txt")).unwrap();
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

        let pr12 = fs::read_to_string(edit_dir.join("pr_12.txt")).unwrap();
        assert!(
            pr12.starts_with("BASE=\n"),
            "PR #12 base did not change:\n{pr12}"
        );
        assert!(!pr12.contains("feat/one"), "{pr12}");
        assert!(pr12.contains("`feat/three`** <- `feat/two`"), "{pr12}");
    }

    #[test]
    fn cli_pr_status_stack_shows_topology_ci_buckets_and_reviews() {
        let ord = make_colocated_with_remote("pr-status-stack", "git@github.com:acme/widgets.git");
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

        let tools = TestDir::new_executable("pr-status-stack-tools");
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            r#"#!/bin/sh
set -eu
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  case "$*" in
    *"--head feat/one"*)
      printf '10\tOne\tOPEN\talice\tmain\tfeat/one\taaaa\thttps://github.com/acme/widgets/pull/10\t\n'
      ;;
    *"--head feat/two"*)
      printf '11\tTwo\tOPEN\talice\tfeat/one\tfeat/two\tbbbb\thttps://github.com/acme/widgets/pull/11\t\n'
      ;;
  esac
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  num="$3"
  case "$*" in
    *reviewDecision*)
      if [ "$num" = "10" ]; then
        printf '%s\n' '{"reviewDecision":"APPROVED","reviews":[],"comments":[]}'
      else
        printf '%s\n' '{"reviewDecision":"CHANGES_REQUESTED","reviews":[],"comments":[]}'
      fi
      ;;
    *)
      if [ "$num" = "10" ]; then
        printf '10\tOne\tOPEN\talice\tmain\tfeat/one\taaaa\thttps://github.com/acme/widgets/pull/10\tBody 1\tfalse\n'
      else
        printf '11\tTwo\tOPEN\talice\tfeat/one\tfeat/two\tbbbb\thttps://github.com/acme/widgets/pull/11\tBody 2\tfalse\n'
      fi
      ;;
  esac
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "checks" ]; then
  if [ "$3" = "10" ]; then
    printf '%s\n' '[{"name":"ci/test","state":"SUCCESS","bucket":"pass","link":""}]'
  else
    printf '%s\n' '[{"name":"ci/test","state":"FAILURE","bucket":"fail","link":""},{"name":"ci/lint","state":"PENDING","bucket":"pending","link":""}]'
  fi
  exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "graphql" ]; then
  printf '%s\n' '{"data":{"repository":{"pullRequest":{"reviewThreads":{"nodes":[]}}}}}'
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
        );

        let human = ord_command(&ord, &["pr", "status", "--stack"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(human.status.success(), "{human:?}");
        let human_text = stdout(&human);
        assert!(human_text.contains("1. feat/one -> main | PR #10 [OPEN] One | checks: pass (pass=1 fail=0 pending=0) | review: APPROVED"), "{human_text}");
        assert!(human_text.contains("*2. feat/two -> feat/one | PR #11 [OPEN] Two | checks: fail (pass=0 fail=1 pending=1) | review: CHANGES_REQUESTED"), "{human_text}");

        let json_out = ord_command(&ord, &["pr", "status", "--stack", "--json"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(json_out.status.success(), "{json_out:?}");
        let json_text = stdout(&json_out);
        assert!(json_text.contains("\"stack\":true"), "{json_text}");
        assert!(json_text.contains("\"ready\":true"), "{json_text}");
        assert!(json_text.contains("\"ready\":false"), "{json_text}");
    }

    #[test]
    fn cli_pr_merge_stack_enforces_preflight_plans_dry_run_and_lands_bottom_to_top() {
        let ord = make_colocated_with_remote("pr-merge-stack", "git@github.com:acme/widgets.git");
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

        let tools = TestDir::new_executable("pr-merge-stack-tools");
        let log_file = tools.path().join("gh.log");
        let mode_file = tools.path().join("mode.txt");
        fs::write(&mode_file, "blocked").unwrap();
        let edit_dir = tools.path().join("edits");
        fs::create_dir_all(&edit_dir).unwrap();

        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
mode="$(cat "{mode}")"
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  case "$*" in
    *"--head feat/one"*)
      printf '10\tOne\tOPEN\talice\tmain\tfeat/one\taaaa\thttps://github.com/acme/widgets/pull/10\t\n'
      ;;
    *"--head feat/two"*)
      printf '11\tTwo\tOPEN\talice\tfeat/one\tfeat/two\tbbbb\thttps://github.com/acme/widgets/pull/11\t\n'
      ;;
    *"--head feat/three"*)
      printf '12\tThree\tOPEN\talice\tfeat/two\tfeat/three\tcccc\thttps://github.com/acme/widgets/pull/12\t\n'
      ;;
  esac
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  num="$3"
  case "$*" in
    *reviewDecision*)
      if [ "$mode" = "blocked" ] && [ "$num" = "11" ]; then
        printf '%s\n' '{{"reviewDecision":"REVIEW_REQUIRED","reviews":[],"comments":[]}}'
      else
        printf '%s\n' '{{"reviewDecision":"APPROVED","reviews":[],"comments":[]}}'
      fi
      ;;
    *)
      if [ "$num" = "10" ]; then
        printf '10\tOne\tOPEN\talice\tmain\tfeat/one\taaaa\thttps://github.com/acme/widgets/pull/10\tBody 1\tfalse\n'
      elif [ "$num" = "11" ]; then
        draft="false"
        if [ "$mode" = "blocked" ]; then draft="true"; fi
        printf '11\tTwo\tOPEN\talice\tfeat/one\tfeat/two\tbbbb\thttps://github.com/acme/widgets/pull/11\tBody 2\t%s\n' "$draft"
      else
        printf '12\tThree\tOPEN\talice\tfeat/two\tfeat/three\tcccc\thttps://github.com/acme/widgets/pull/12\tBody 3\\n\\n<!-- ord-stack:begin -->\\n### Stack\\n1. [#10](https://github.com/acme/widgets/pull/10) `feat/one` <- `main`\\n2. [#11](https://github.com/acme/widgets/pull/11) `feat/two` <- `feat/one`\\n3. **[#12](https://github.com/acme/widgets/pull/12) `feat/three`** <- `feat/two` (this PR)\\n<!-- ord-stack:end -->\tfalse\n'
      fi
      ;;
  esac
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "checks" ]; then
  if [ "$mode" = "blocked" ] && [ "$3" = "11" ]; then
    printf '%s\n' '[{{"name":"ci/test","state":"FAILURE","bucket":"fail","link":""}}]'
  else
    printf '%s\n' '[{{"name":"ci/test","state":"SUCCESS","bucket":"pass","link":""}}]'
  fi
  exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "graphql" ]; then
  printf '%s\n' '{{"data":{{"repository":{{"pullRequest":{{"reviewThreads":{{"nodes":[]}}}}}}}}}}'
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "merge" ]; then
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "edit" ]; then
  pr_num="$3"
  shift 3
  base_val=""
  body_val=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--base" ]; then
      base_val="$2"
      shift 2
      continue
    fi
    if [ "$1" = "--body" ]; then
      body_val="$2"
      shift 2
      continue
    fi
    shift
  done
  printf 'BASE=%s\n%s' "$base_val" "$body_val" > "{edits}/pr_${{pr_num}}.txt"
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                log = log_file.display(),
                mode = mode_file.display(),
                edits = edit_dir.display()
            ),
        );

        // 1. Preflight failure must refuse before executing ANY merge.
        let blocked = ord_command(&ord, &["pr", "merge", "--stack", "--upto", "feat/two"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(!blocked.status.success());
        let err = String::from_utf8_lossy(&blocked.stderr);
        assert!(err.contains("stack merge preflight failed"), "{err}");
        assert!(err.contains("marked as draft"), "{err}");
        assert!(err.contains("failing CI checks"), "{err}");
        assert!(!read_log(&log_file).contains("pr merge"));

        // Switch stand-in to ready mode and reset log.
        fs::write(&mode_file, "ready").unwrap();
        fs::write(&log_file, "").unwrap();

        // 2. `--dry-run` plans all ordered merge, retarget, and refresh commands without executing them.
        let dry_run = ord_command(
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
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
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
        assert!(!read_log(&log_file).contains("pr merge"));
        assert!(!read_log(&log_file).contains("pr edit"));

        // 3. Live execution merges bottom-to-top, retargets child to trunk, and refreshes surviving #12.
        fs::write(&log_file, "").unwrap();
        let live = ord_command(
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
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(
            live.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&live.stdout),
            String::from_utf8_lossy(&live.stderr)
        );
        let live_json = stdout(&live);
        assert!(live_json.contains("\"dry_run\":false"), "{live_json}");
        assert!(live_json.contains("\"merged\":[{\"number\":10,\"head_ref\":\"feat/one\"},{\"number\":11,\"head_ref\":\"feat/two\"}]"), "{live_json}");

        let log_content = read_log(&log_file);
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

        let pr12 = fs::read_to_string(edit_dir.join("pr_12.txt")).unwrap();
        assert!(pr12.starts_with("BASE=main\n"), "{pr12}");
        assert!(!pr12.contains("feat/one"), "{pr12}");
        assert!(!pr12.contains("feat/two"), "{pr12}");
        assert!(pr12.contains("`feat/three`** <- `main`"), "{pr12}");
    }
}
