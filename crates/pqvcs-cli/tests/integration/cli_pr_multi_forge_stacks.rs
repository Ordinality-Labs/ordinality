//! End-to-end integration tests for Azure DevOps (`ORD_AZ`) and Gitea/Forgejo
//! (`ORD_TEA`) CLI-backed forge adapters and capability-aware stacked workflows.

#[cfg(unix)]
mod unix_pr_multi_forge_stack_tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use pqvcs_cli_test_support::git::{
        colocated_with_bare_origin, colocated_with_remote, ok_ord_in_process,
        run_ord_in_process_with_env,
    };
    use pqvcs_cli_test_support::{stdout, OrdHarness, TestDir};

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

    fn build_two_branch_stack(ord: &OrdHarness, prefix: &str) {
        for (idx, file) in [(1, "s1.txt"), (2, "s2.txt")] {
            let branch = format!("feat/{prefix}{idx}");
            let msg = format!("Layer {idx}\n\nBody {idx}");
            ok_ord_in_process(ord, &["switch", "-c", &branch]);
            fs::write(ord.work().join(file), format!("{branch}\n")).unwrap();
            ok_ord_in_process(ord, &["save", "-m", &msg]);
        }
    }

    fn write_az_stub(tools: &TestDir, log_file: &Path, state_dir: &Path) -> PathBuf {
        let script = format!(
            r#"#!/bin/sh
set -eu
LOG_FILE='{log}'
STATE_DIR='{state}'
printf '%s\n' "$*" >> "$LOG_FILE"

read_f() {{
  if [ -f "$STATE_DIR/$1" ]; then
    IFS= read -r _v < "$STATE_DIR/$1" || :
    printf '%s' "$_v"
  else
    printf '%s' "$2"
  fi
}}

pr_json() {{
  id="$1"
  head=$(read_f "$id.head" "feat/a1")
  base=$(read_f "$id.base" "main")
  status=$(read_f "$id.status" "active")
  printf '{{"pullRequestId":%s,"title":"Layer %s","status":"%s","isDraft":false,"sourceRefName":"refs/heads/%s","targetRefName":"refs/heads/%s","createdBy":{{"uniqueName":"alice"}},"description":"Body %s","repository":{{"id":"repo-uuid-1","webUrl":"https://dev.azure.com/acme/proj/_git/widgets"}},"lastMergeSourceCommit":{{"commitId":"src%s"}},"lastMergeTargetCommit":{{"commitId":"tgt%s"}},"reviewers":[{{"uniqueName":"bob","vote":10,"isRequired":true}}]}}' \
    "$id" "$id" "$status" "$head" "$base" "$id" "$id" "$id"
}}

if [ "${{1:-}}" = "repos" ] && [ "${{2:-}}" = "pr" ]; then
  sub="${{3:-}}"
  shift 3
  case "$sub" in
    list)
      src=""
      while [ "$#" -gt 0 ]; do
        if [ "$1" = "--source-branch" ]; then src="$2"; shift 2; continue; fi
        shift
      done
      case "$src" in
        feat/a1) printf '['; pr_json 50; printf ']\n' ;;
        feat/a2) printf '['; pr_json 51; printf ']\n' ;;
        *) printf '[]\n' ;;
      esac
      exit 0
      ;;
    show)
      id=""
      while [ "$#" -gt 0 ]; do
        if [ "$1" = "--id" ]; then id="$2"; shift 2; continue; fi
        shift
      done
      pr_json "$id"
      printf '\n'
      exit 0
      ;;
    policy)
      # az repos pr policy list --id <n> ...
      printf '[{{"evaluationId":"ev-1","status":"approved","configuration":{{"isBlocking":true,"type":{{"displayName":"Build Validation"}},"settings":{{"displayName":"CI Build"}}}}}}]\n'
      exit 0
      ;;
    reviewer)
      # az repos pr reviewer list --id <n> ...
      printf '[{{"uniqueName":"bob","vote":10,"isRequired":true}}]\n'
      exit 0
      ;;
    update)
      id=""
      while [ "$#" -gt 0 ]; do
        case "$1" in
          --id) id="$2"; shift 2 ;;
          --target-branch) printf '%s' "$2" > "$STATE_DIR/$id.base"; shift 2 ;;
          --description) printf '%s' "$2" > "$STATE_DIR/$id.body"; shift 2 ;;
          --status) printf '%s' "$2" > "$STATE_DIR/$id.status"; shift 2 ;;
          *) shift ;;
        esac
      done
      pr_json "$id"
      printf '\n'
      exit 0
      ;;
    complete)
      id=""
      while [ "$#" -gt 0 ]; do
        if [ "$1" = "--id" ]; then id="$2"; shift 2; continue; fi
        shift
      done
      printf 'completed' > "$STATE_DIR/$id.status"
      pr_json "$id"
      printf '\n'
      exit 0
      ;;
  esac
fi

if [ "${{1:-}}" = "devops" ] && [ "${{2:-}}" = "invoke" ]; then
  shift 2
  resource=""
  method="GET"
  in_file=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --resource) resource="$2"; shift 2 ;;
      --http-method) method="$2"; shift 2 ;;
      --in-file) in_file="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  if [ "$in_file" = "-" ]; then
    printf 'PAYLOAD:%s\n' "$(cat)" >> "$LOG_FILE"
  elif [ -n "$in_file" ] && [ -f "$in_file" ]; then
    printf 'PAYLOAD:%s\n' "$(cat "$in_file")" >> "$LOG_FILE"
  fi
  case "$resource:$method" in
    pullRequestStatuses:GET)
      printf '{{"value":[{{"id":1,"state":"succeeded","description":"lint","context":{{"name":"ci/lint"}}}}]}}\n'
      exit 0
      ;;
    pullRequestThreads:GET)
      printf '{{"value":[{{"id":900,"status":"active","isDeleted":false,"threadContext":{{"filePath":"/src/lib.rs","rightFileStart":{{"line":12}}}},"comments":[{{"id":1,"author":{{"uniqueName":"bob"}},"content":"Please tighten check","commentType":"text","publishedDate":"2026-01-01T00:00:00Z","isDeleted":false}}]}}]}}\n'
      exit 0
      ;;
    pullRequestThreadComments:POST)
      printf '{{"id":2,"content":"ok"}}\n'
      exit 0
      ;;
    pullRequestThreads:PATCH)
      printf '{{"id":900,"status":"fixed"}}\n'
      exit 0
      ;;
    pullRequestIterations:GET)
      printf '{{"value":[{{"id":1,"sourceRefCommit":{{"commitId":"src50"}},"targetRefCommit":{{"commitId":"tgt50"}}}}]}}\n'
      exit 0
      ;;
    pullRequestIterationChanges:GET)
      printf '{{"changeEntries":[{{"changeType":"edit","item":{{"path":"/src/lib.rs"}}}}]}}\n'
      exit 0
      ;;
  esac
fi

printf 'unexpected az args: %s\n' "$*" >&2
exit 1
"#,
            log = log_file.display(),
            state = state_dir.display(),
        );
        write_executable(tools, "fake-az.sh", &script)
    }

    fn write_tea_stub(tools: &TestDir, log_file: &Path, state_dir: &Path) -> PathBuf {
        let script = format!(
            r#"#!/bin/sh
set -eu
LOG_FILE='{log}'
STATE_DIR='{state}'
printf '%s\n' "$*" >> "$LOG_FILE"

read_f() {{
  if [ -f "$STATE_DIR/$1" ]; then
    IFS= read -r _v < "$STATE_DIR/$1" || :
    printf '%s' "$_v"
  else
    printf '%s' "$2"
  fi
}}

tea_pr_json() {{
  id="$1"
  head=$(read_f "$id.head" "feat/t1")
  base=$(read_f "$id.base" "main")
  state=$(read_f "$id.state" "open")
  printf '{{"index":%s,"title":"Layer %s","state":"%s","user":{{"login":"alice"}},"base":{{"ref":"%s"}},"head":{{"ref":"%s","sha":"sha%s"}},"url":"https://codeberg.org/acme/widgets/pulls/%s","body":"Body %s"}}' \
    "$id" "$id" "$state" "$base" "$head" "$id" "$id" "$id"
}}

if [ "${{1:-}}" = "pulls" ]; then
  sub="${{2:-}}"
  case "$sub" in
    list)
      first=1
      printf '['
      for id in 60 61; do
        if [ -f "$STATE_DIR/$id.head" ]; then
          if [ "$first" -eq 0 ]; then printf ','; fi
          tea_pr_json "$id"
          first=0
        fi
      done
      printf ']\n'
      exit 0
      ;;
    create)
      head=""
      base="main"
      shift 2
      while [ "$#" -gt 0 ]; do
        case "$1" in
          --head) head="$2"; shift 2 ;;
          --base) base="$2"; shift 2 ;;
          *) shift ;;
        esac
      done
      case "$head" in
        feat/t1) id=60 ;;
        feat/t2) id=61 ;;
        *) id=62 ;;
      esac
      printf '%s' "$head" > "$STATE_DIR/$id.head"
      printf '%s' "$base" > "$STATE_DIR/$id.base"
      printf 'open' > "$STATE_DIR/$id.state"
      printf 'https://codeberg.org/acme/widgets/pulls/%s\n' "$id"
      exit 0
      ;;
    merge)
      id="$3"
      printf 'merged' > "$STATE_DIR/$id.state"
      exit 0
      ;;
    60|61)
      id="$sub"
      has_comments=0
      for a in "$@"; do
        if [ "$a" = "--comments" ]; then has_comments=1; fi
      done
      head=$(read_f "$id.head" "feat/t1")
      base=$(read_f "$id.base" "main")
      state=$(read_f "$id.state" "open")
      if [ "$has_comments" -eq 1 ]; then
        printf '{{"index":%s,"title":"Layer %s","state":"%s","user":{{"login":"alice"}},"base":{{"ref":"%s"}},"head":{{"ref":"%s","sha":"sha%s"}},"url":"https://codeberg.org/acme/widgets/pulls/%s","body":"Body %s","comments":[{{"user":{{"login":"bob"}},"body":"Looks clean","created":"2026-01-01T00:00:00Z"}}],"reviews":[{{"user":{{"login":"bob"}},"state":"APPROVED","body":"LGTM","submitted_at":"2026-01-01T01:00:00Z"}}]}}\n' \
          "$id" "$id" "$state" "$base" "$head" "$id" "$id" "$id"
      else
        tea_pr_json "$id"
        printf '\n'
      fi
      exit 0
      ;;
  esac
fi

printf 'unexpected tea args: %s\n' "$*" >&2
exit 1
"#,
            log = log_file.display(),
            state = state_dir.display(),
        );
        write_executable(tools, "fake-tea.sh", &script)
    }

    #[test]
    fn azure_devops_stack_status_reviews_threads_diff_and_merge() {
        let ord = colocated_with_remote(
            "pr-az-stack",
            "https://dev.azure.com/acme/proj/_git/widgets",
        );
        build_two_branch_stack(&ord, "a");

        let tools = TestDir::new_executable("pr-az-stack-tools");
        let log_file = tools.path().join("az.log");
        let state_dir = tools.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        fs::write(state_dir.join("50.head"), "feat/a1").unwrap();
        fs::write(state_dir.join("50.base"), "main").unwrap();
        fs::write(state_dir.join("50.status"), "active").unwrap();
        fs::write(state_dir.join("51.head"), "feat/a2").unwrap();
        fs::write(state_dir.join("51.base"), "feat/a1").unwrap();
        fs::write(state_dir.join("51.status"), "active").unwrap();

        let az_bin = write_az_stub(&tools, &log_file, &state_dir);
        let env = [("ORD_AZ", Some(az_bin.as_os_str()))];

        // 1. Stack status reports live checks + reviewer approvals.
        let status = run_ord_with_env(&ord, &["pr", "status", "--stack", "--json"], &env);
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
        let comments = run_ord_with_env(&ord, &["pr", "comments", "50", "--json"], &env);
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
            &env,
        );
        assert!(
            reply.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&reply.stderr)
        );

        let resolve = run_ord_with_env(
            &ord,
            &["pr", "resolve-thread", "50", "--thread", "900"],
            &env,
        );
        assert!(
            resolve.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&resolve.stderr)
        );

        let diff = run_ord_with_env(&ord, &["pr", "diff", "50"], &env);
        assert!(
            diff.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&diff.stderr)
        );
        assert!(stdout(&diff).contains("src/lib.rs"), "{}", stdout(&diff));

        // 3. Stack merge executes bottom-to-top, retargets child PR #51, and completes both.
        let merge = run_ord_with_env(
            &ord,
            &["pr", "merge", "--stack", "--squash", "--json"],
            &env,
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
        assert_eq!(
            fs::read_to_string(state_dir.join("50.status")).unwrap(),
            "completed"
        );
        assert_eq!(
            fs::read_to_string(state_dir.join("51.status")).unwrap(),
            "completed"
        );
        assert_eq!(
            fs::read_to_string(state_dir.join("51.base")).unwrap(),
            "main"
        );
        let log = read_log(&log_file);
        assert!(log.contains("pullRequestThreadComments"), "{log}");
        assert!(log.contains("\"status\":\"fixed\""), "{log}");
    }

    #[test]
    fn tea_forgejo_stack_workflows_respect_capabilities_and_fail_closed() {
        let (ord, _bare) = colocated_with_bare_origin("pr-tea-stack");
        build_two_branch_stack(&ord, "t");

        let tools = TestDir::new_executable("pr-tea-stack-tools");
        let log_file = tools.path().join("tea.log");
        let state_dir = tools.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let tea_bin = write_tea_stub(&tools, &log_file, &state_dir);
        let env = [("ORD_TEA", Some(tea_bin.as_os_str()))];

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
            &env,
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
            &env,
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
            &env,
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
            &env,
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
            &env,
        );
        assert!(!blocked.status.success());
        let blocked_err = String::from_utf8_lossy(&blocked.stderr);
        assert!(blocked_err.contains("--skip-checks"), "{blocked_err}");
        assert!(!read_log(&log_file).contains("pulls merge"));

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
            &env,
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
        assert!(!read_log(&log_file).contains("pulls merge"));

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
            &env,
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
        assert_eq!(
            fs::read_to_string(state_dir.join("60.state")).unwrap(),
            "merged"
        );
        assert_eq!(
            fs::read_to_string(state_dir.join("61.state")).unwrap(),
            "merged"
        );
    }
}
