//! End-to-end integration tests for unified stack navigation updates in
//! `ord pr sync` and preflight-checked bottom-to-top merges in `ord pr merge --stack`
//! across GitHub (`ORD_GH`) and GitLab (`ORD_GLAB`) stub adapters.

#[cfg(unix)]
mod unix_pr_stack_merge_tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use pqvcs_cli_test_support::git::{
        colocated_with_bare_origin, colocated_with_remote, git_ok, ok_ord_in_process,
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

    fn build_three_branch_stack(ord: &OrdHarness) {
        for (branch, file, msg) in [
            ("feat/s1", "s1.txt", "Layer 1\n\nBody 1"),
            ("feat/s2", "s2.txt", "Layer 2\n\nBody 2"),
            ("feat/s3", "s3.txt", "Layer 3\n\nBody 3"),
        ] {
            ok_ord_in_process(ord, &["switch", "-c", branch]);
            fs::write(ord.work().join(file), format!("{branch}\n")).unwrap();
            ok_ord_in_process(ord, &["save", "-m", msg]);
        }
    }

    const POSIX_STUB_HELPERS: &str = r#"
read_f() {
  if [ -f "$STATE_DIR/$1" ]; then
    IFS= read -r _val < "$STATE_DIR/$1" || :
    printf '%s' "$_val"
  else
    printf '%s' "$2"
  fi
}

json_escape_file() {
  if [ ! -f "$1" ] || [ ! -s "$1" ]; then
    return 0
  fi
  (cat "$1"; printf 'X') | awk '
    function esc(s) {
      gsub(/\\/, "\\\\", s)
      gsub(/"/, "\\\"", s)
      gsub(/\t/, "\\t", s)
      gsub(/\r/, "\\r", s)
      return s
    }
    NR > 1 { printf "%s\\n", esc(prev) }
    { prev = $0 }
    END {
      sub(/X$/, "", prev)
      printf "%s", esc(prev)
    }
  '
}
"#;

    fn write_stack_sync_stub(
        tools: &TestDir,
        forge: &str,
        log_file: &Path,
        state_dir: &Path,
        url_prefix: &str,
    ) -> PathBuf {
        let header = format!(
            "#!/bin/sh\nset -eu\nLOG_FILE='{log}'\nSTATE_DIR='{state}'\nURL_PREFIX='{url_prefix}'\nprintf '%s\\n' \"$*\" >> \"$LOG_FILE\"\n{helpers}",
            log = log_file.display(),
            state = state_dir.display(),
            url_prefix = url_prefix,
            helpers = POSIX_STUB_HELPERS,
        );
        let body = if forge == "github" {
            r#"
if [ "${1:-}" = "pr" ] && [ "${2:-}" = "list" ]; then
  head=""
  shift 2
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--head" ]; then
      head="$2"
      shift 2
      continue
    fi
    shift
  done
  case "$head" in
    feat/s1) num=20 ;;
    feat/s2) num=21 ;;
    feat/s3) num=22 ;;
    *) num="" ;;
  esac
  if [ -n "$num" ]; then
    st=$(read_f "$num.state" "OPEN")
    base=$(read_f "$num.base" "main")
    printf '[{"number":%s,"title":"Layer %s","state":"%s","author":{"login":"alice"},"baseRefName":"%s","headRefName":"%s","headRefOid":"aaaa","url":"%s/%s","body":"' \
      "$num" "$num" "$st" "$base" "$head" "$URL_PREFIX" "$num"
    json_escape_file "$STATE_DIR/$num.body"
    printf '"}]\n'
  else
    printf '[]\n'
  fi
  exit 0
fi
if [ "${1:-}" = "pr" ] && [ "${2:-}" = "edit" ]; then
  num="$3"
  shift 3
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --base)
        printf '%s' "$2" > "$STATE_DIR/$num.base"
        shift 2
        ;;
      --body)
        printf '%s' "$2" > "$STATE_DIR/$num.body"
        shift 2
        ;;
      *)
        shift
        ;;
    esac
  done
  printf '%s/%s\n' "$URL_PREFIX" "$num"
  exit 0
fi
printf 'unexpected args: %s\n' "$*" >&2
exit 1
"#
        } else {
            r#"
if [ "${1:-}" = "mr" ] && [ "${2:-}" = "list" ]; then
  src=""
  shift 2
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--source-branch" ]; then
      src="$2"
      shift 2
      continue
    fi
    shift
  done
  case "$src" in
    feat/s1) num=20 ;;
    feat/s2) num=21 ;;
    feat/s3) num=22 ;;
    *) num="" ;;
  esac
  if [ -n "$num" ]; then
    st=$(read_f "$num.state" "OPEN")
    case "$st" in
      OPEN|open) st="opened" ;;
      MERGED|merged) st="merged" ;;
      CLOSED|closed) st="closed" ;;
      *) st=$(printf '%s' "$st" | tr 'A-Z' 'a-z') ;;
    esac
    base=$(read_f "$num.base" "main")
    printf '[{"iid":%s,"title":"Layer %s","state":"%s","author":{"username":"alice"},"target_branch":"%s","source_branch":"%s","sha":"aaaa","web_url":"%s/%s","description":"' \
      "$num" "$num" "$st" "$base" "$src" "$URL_PREFIX" "$num"
    json_escape_file "$STATE_DIR/$num.body"
    printf '"}]\n'
  else
    printf '[]\n'
  fi
  exit 0
fi
if [ "${1:-}" = "mr" ] && [ "${2:-}" = "update" ]; then
  num="$3"
  shift 3
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --target-branch)
        printf '%s' "$2" > "$STATE_DIR/$num.base"
        shift 2
        ;;
      --description)
        printf '%s' "$2" > "$STATE_DIR/$num.body"
        shift 2
        ;;
      *)
        shift
        ;;
    esac
  done
  printf '%s/%s\n' "$URL_PREFIX" "$num"
  exit 0
fi
printf 'unexpected args: %s\n' "$*" >&2
exit 1
"#
        };
        let script = format!("{header}{body}");
        write_executable(tools, "fake-forge.sh", &script)
    }

    fn run_pr_sync_updates_and_removes_stack_nav_and_is_idempotent(
        forge: &str,
        env_key: &str,
        repo_spec: &str,
    ) {
        let (ord, _bare) = colocated_with_bare_origin(&format!("pr-sync-nav-{forge}"));
        build_three_branch_stack(&ord);
        git_ok(&ord, &["push", "origin", "feat/s1", "feat/s2", "feat/s3"]);

        let tools = TestDir::new_executable(&format!("pr-sync-nav-{forge}-tools"));
        let log_file = tools.path().join("forge.log");
        let state_dir = tools.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();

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
        fs::write(state_dir.join("20.state"), "MERGED").unwrap();
        fs::write(state_dir.join("21.state"), "OPEN").unwrap();
        fs::write(state_dir.join("21.base"), "feat/s1").unwrap();
        fs::write(state_dir.join("21.body"), &initial_nav_s2).unwrap();
        fs::write(state_dir.join("22.state"), "OPEN").unwrap();
        fs::write(state_dir.join("22.base"), "feat/s2").unwrap();
        fs::write(state_dir.join("22.body"), &initial_nav_s3).unwrap();

        // Stateful POSIX shell stub so we can verify exact edited bodies and zero edits on rerun.
        let tool_bin = write_stack_sync_stub(&tools, forge, &log_file, &state_dir, url_prefix);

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
            &[(env_key, Some(tool_bin.as_os_str()))],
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

        let body21 = fs::read_to_string(state_dir.join("21.body")).unwrap();
        let body22 = fs::read_to_string(state_dir.join("22.body")).unwrap();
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
        let log1 = read_log(&log_file);
        let edit_count_1 = log1
            .lines()
            .filter(|line| line.starts_with(edit_prefix))
            .count();
        assert_eq!(
            edit_count_1, 2,
            "expected exactly 1 combined edit per surviving PR: forge={forge} log={log1}"
        );

        // 2. Second sync with no stack changes: ZERO edit/update calls.
        fs::remove_file(&log_file).unwrap();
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
            &[(env_key, Some(tool_bin.as_os_str()))],
        );
        assert!(sync2.status.success(), "{sync2:?}");
        let log2 = read_log(&log_file);
        let edit_count_2 = log2
            .lines()
            .filter(|line| line.starts_with(edit_prefix))
            .count();
        assert_eq!(
            edit_count_2, 0,
            "idempotent second sync must perform zero edits: forge={forge} log={log2}"
        );

        // 3. Mark #21 MERGED -> only #22 survives: retarget to main and remove stack nav block.
        fs::write(state_dir.join("21.state"), "MERGED").unwrap();
        fs::remove_file(&log_file).unwrap();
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
            &[(env_key, Some(tool_bin.as_os_str()))],
        );
        assert!(sync3.status.success(), "{sync3:?}");
        let json3 = stdout(&sync3);
        assert!(json3.contains("\"refreshed_descriptions\":["), "{json3}");
        assert!(json3.contains("\"stack_updated\":true"), "{json3}");
        let final_body22 = fs::read_to_string(state_dir.join("22.body")).unwrap();
        assert_eq!(
            final_body22, "Body 3",
            "stack section must be removed when 1 PR remains: {final_body22}"
        );
        assert_eq!(
            fs::read_to_string(state_dir.join("22.base")).unwrap(),
            "main"
        );
    }

    #[test]
    fn cli_pr_sync_updates_and_removes_stack_nav_and_is_idempotent_github() {
        run_pr_sync_updates_and_removes_stack_nav_and_is_idempotent(
            "github",
            "ORD_GH",
            "acme/widgets",
        );
    }

    #[test]
    fn cli_pr_sync_updates_and_removes_stack_nav_and_is_idempotent_gitlab() {
        run_pr_sync_updates_and_removes_stack_nav_and_is_idempotent(
            "gitlab",
            "ORD_GLAB",
            "org/widgets",
        );
    }

    fn write_stack_merge_stub(
        tools: &TestDir,
        forge: &str,
        log_file: &Path,
        state_dir: &Path,
    ) -> PathBuf {
        let url_prefix = if forge == "github" {
            "https://github.com/acme/widgets/pull"
        } else {
            "https://gitlab.com/org/widgets/-/merge_requests"
        };
        let header = format!(
            "#!/bin/sh\nset -eu\nLOG_FILE='{log}'\nSTATE_DIR='{state}'\nURL_PREFIX='{url_prefix}'\nprintf '%s\\n' \"$*\" >> \"$LOG_FILE\"\n{helpers}",
            log = log_file.display(),
            state = state_dir.display(),
            url_prefix = url_prefix,
            helpers = POSIX_STUB_HELPERS,
        );
        let body = if forge == "github" {
            r#"
make_gh_obj() {
  case "$1" in
    30) head="feat/s1" ;;
    31) head="feat/s2" ;;
    32) head="feat/s3" ;;
    *) head="" ;;
  esac
  st=$(read_f "$1.state" "OPEN")
  base=$(read_f "$1.base" "main")
  draft=$(read_f "$1.draft" "false")
  if [ "$draft" = "true" ]; then
    is_draft="true"
  else
    is_draft="false"
  fi
  printf '{"number":%s,"title":"Layer %s","state":"%s","author":{"login":"alice"},"baseRefName":"%s","headRefName":"%s","headRefOid":"aaaa","url":"%s/%s","body":"' \
    "$1" "$1" "$st" "$base" "$head" "$URL_PREFIX" "$1"
  json_escape_file "$STATE_DIR/$1.body"
  printf '","isDraft":%s}' "$is_draft"
}

if [ "${1:-}" = "pr" ] && [ "${2:-}" = "list" ]; then
  head=""
  shift 2
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--head" ]; then
      head="$2"
      shift 2
      continue
    fi
    shift
  done
  case "$head" in
    feat/s1) num=30 ;;
    feat/s2) num=31 ;;
    feat/s3) num=32 ;;
    *) num="" ;;
  esac
  if [ -n "$num" ] && [ "$(read_f "$num.missing" "false")" != "true" ]; then
    printf '['
    make_gh_obj "$num"
    printf ']\n'
  else
    printf '[]\n'
  fi
  exit 0
fi
if [ "${1:-}" = "pr" ] && [ "${2:-}" = "view" ]; then
  num="$3"
  has_review_decision=0
  for a in "$@"; do
    case "$a" in
      *reviewDecision*)
        has_review_decision=1
        break
        ;;
    esac
  done
  if [ "$has_review_decision" -eq 1 ]; then
    printf '{"reviewDecision":"APPROVED","reviews":[],"comments":[]}\n'
  else
    make_gh_obj "$num"
    printf '\n'
  fi
  exit 0
fi
if [ "${1:-}" = "api" ] && [ "${2:-}" = "graphql" ]; then
  printf '{"data":{"repository":{"pullRequest":{"reviewThreads":{"nodes":[]}}}}}\n'
  exit 0
fi
if [ "${1:-}" = "pr" ] && [ "${2:-}" = "checks" ]; then
  num="$3"
  st=$(read_f "$num.check" "pass")
  if [ "$st" = "pass" ]; then
    state="SUCCESS"
  else
    state="FAILURE"
  fi
  printf '[{"name":"ci/test","state":"%s","bucket":"%s","link":""}]\n' "$state" "$st"
  exit 0
fi
if [ "${1:-}" = "pr" ] && [ "${2:-}" = "edit" ]; then
  num="$3"
  shift 3
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --base)
        printf '%s' "$2" > "$STATE_DIR/$num.base"
        shift 2
        ;;
      --body)
        printf '%s' "$2" > "$STATE_DIR/$num.body"
        shift 2
        ;;
      *)
        shift
        ;;
    esac
  done
  printf '%s/%s\n' "$URL_PREFIX" "$num"
  exit 0
fi
if [ "${1:-}" = "pr" ] && [ "${2:-}" = "merge" ]; then
  num="$3"
  if [ "${FAIL_MERGE_NUM:-}" = "$num" ]; then
    printf 'branch is out of date and requires rebase\n' >&2
    exit 1
  fi
  printf '%s' "MERGED" > "$STATE_DIR/$num.state"
  exit 0
fi
printf 'unexpected args: %s\n' "$*" >&2
exit 1
"#
        } else {
            r#"
make_gl_obj() {
  case "$1" in
    30) head="feat/s1" ;;
    31) head="feat/s2" ;;
    32) head="feat/s3" ;;
    *) head="" ;;
  esac
  st=$(read_f "$1.state" "OPEN")
  case "$st" in
    OPEN|open) st="opened" ;;
    MERGED|merged) st="merged" ;;
    CLOSED|closed) st="closed" ;;
    *) st=$(printf '%s' "$st" | tr 'A-Z' 'a-z') ;;
  esac
  base=$(read_f "$1.base" "main")
  draft=$(read_f "$1.draft" "false")
  if [ "$draft" = "true" ]; then
    is_draft="true"
  else
    is_draft="false"
  fi
  checks=$(read_f "$1.check" "success")
  pipe_id=$((900 + $1))
  printf '{"iid":%s,"title":"Layer %s","state":"%s","author":{"username":"alice"},"target_branch":"%s","source_branch":"%s","sha":"aaaa","web_url":"%s/%s","description":"' \
    "$1" "$1" "$st" "$base" "$head" "$URL_PREFIX" "$1"
  json_escape_file "$STATE_DIR/$1.body"
  printf '","draft":%s,"head_pipeline":{"id":%s,"status":"%s","web_url":"https://gitlab.com/org/widgets/-/pipelines/%s","jobs":[{"name":"ci/test","status":"%s","web_url":""}]}}' \
    "$is_draft" "$pipe_id" "$checks" "$pipe_id" "$checks"
}

if [ "${1:-}" = "mr" ] && [ "${2:-}" = "list" ]; then
  src=""
  shift 2
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--source-branch" ]; then
      src="$2"
      shift 2
      continue
    fi
    shift
  done
  case "$src" in
    feat/s1) num=30 ;;
    feat/s2) num=31 ;;
    feat/s3) num=32 ;;
    *) num="" ;;
  esac
  if [ -n "$num" ] && [ "$(read_f "$num.missing" "false")" != "true" ]; then
    printf '['
    make_gl_obj "$num"
    printf ']\n'
  else
    printf '[]\n'
  fi
  exit 0
fi
if [ "${1:-}" = "mr" ] && [ "${2:-}" = "view" ]; then
  num="$3"
  make_gl_obj "$num"
  printf '\n'
  exit 0
fi
if [ "${1:-}" = "api" ]; then
  endpoint=""
  for a in "$@"; do
    endpoint="$a"
  done
  case "$endpoint" in
    */approvals)
      printf '{"approved":true,"approved_by":[{"user":{"username":"bob"}}]}\n'
      ;;
    */discussions)
      printf '[]\n'
      ;;
    *)
      printf '{}\n'
      ;;
  esac
  exit 0
fi
if [ "${1:-}" = "mr" ] && [ "${2:-}" = "update" ]; then
  num="$3"
  shift 3
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --target-branch)
        printf '%s' "$2" > "$STATE_DIR/$num.base"
        shift 2
        ;;
      --description)
        printf '%s' "$2" > "$STATE_DIR/$num.body"
        shift 2
        ;;
      *)
        shift
        ;;
    esac
  done
  printf '%s/%s\n' "$URL_PREFIX" "$num"
  exit 0
fi
if [ "${1:-}" = "mr" ] && [ "${2:-}" = "merge" ]; then
  num="$3"
  if [ "${FAIL_MERGE_NUM:-}" = "$num" ]; then
    printf 'merge request needs rebase before merge\n' >&2
    exit 1
  fi
  printf '%s' "MERGED" > "$STATE_DIR/$num.state"
  exit 0
fi
printf 'unexpected args: %s\n' "$*" >&2
exit 1
"#
        };
        let script = format!("{header}{body}");
        write_executable(tools, "fake-forge.sh", &script)
    }

    fn seed_three_pr_state(state_dir: &Path, forge: &str) {
        let url_prefix = if forge == "github" {
            "https://github.com/acme/widgets/pull"
        } else {
            "https://gitlab.com/org/widgets/-/merge_requests"
        };
        let pass_check = if forge == "github" { "pass" } else { "success" };
        for (num, head, base, body_text) in [
            ("30", "feat/s1", "main", "Body 1"),
            ("31", "feat/s2", "feat/s1", "Body 2"),
            ("32", "feat/s3", "feat/s2", "Body 3"),
        ] {
            let nav = format!(
                "{body_text}\n\n<!-- ord-stack:begin -->\n### Stack\n1. [#30]({url_prefix}/30) `feat/s1` <- `main`\n2. [#31]({url_prefix}/31) `feat/s2` <- `feat/s1`\n3. [#32]({url_prefix}/32) `feat/s3` <- `feat/s2`\n<!-- ord-stack:end -->"
            );
            fs::write(state_dir.join(format!("{num}.state")), "OPEN").unwrap();
            fs::write(state_dir.join(format!("{num}.base")), base).unwrap();
            fs::write(state_dir.join(format!("{num}.body")), nav).unwrap();
            fs::write(state_dir.join(format!("{num}.draft")), "false").unwrap();
            fs::write(state_dir.join(format!("{num}.check")), pass_check).unwrap();
            fs::write(state_dir.join(format!("{num}.missing")), "false").unwrap();
            let _ = head;
        }
    }

    fn run_pr_merge_stack_dry_run_preflight_up_to_and_skip_checks(
        forge: &str,
        env_key: &str,
        remote_url: &str,
    ) {
        let ord = colocated_with_remote(&format!("pr-merge-pre-{forge}"), remote_url);
        build_three_branch_stack(&ord);

        let tools = TestDir::new_executable(&format!("pr-merge-pre-{forge}-tools"));
        let log_file = tools.path().join("forge.log");
        let state_dir = tools.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        seed_three_pr_state(&state_dir, forge);
        let tool_bin = write_stack_merge_stub(&tools, forge, &log_file, &state_dir);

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
            &["pr", "merge", "--stack", "--squash", "--dry-run", "--json"],
            &[(env_key, Some(tool_bin.as_os_str()))],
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
        let dry_log = read_log(&log_file);
        assert!(
            !dry_log.contains(merge_prefix) && !dry_log.contains(edit_prefix),
            "dry-run must not mutate forge: {dry_log}"
        );

        // 2. Draft upper PR (#32) blocks entire stack merge before any mutation.
        fs::write(state_dir.join("32.draft"), "true").unwrap();
        fs::remove_file(&log_file).unwrap();
        let draft_blocked = run_ord_with_env(
            &ord,
            &["pr", "merge", "--stack"],
            &[(env_key, Some(tool_bin.as_os_str()))],
        );
        assert!(!draft_blocked.status.success());
        let draft_err = String::from_utf8_lossy(&draft_blocked.stderr);
        assert!(
            draft_err.contains("#32") && draft_err.contains("draft"),
            "{draft_err}"
        );
        assert!(!read_log(&log_file).contains(merge_prefix));

        // 3. Failing checks on #32 block unless `--skip-checks` or `--up-to` is used.
        fs::write(state_dir.join("32.draft"), "false").unwrap();
        let fail_check = if forge == "github" { "fail" } else { "failed" };
        fs::write(state_dir.join("32.check"), fail_check).unwrap();
        fs::remove_file(&log_file).unwrap();
        let check_blocked = run_ord_with_env(
            &ord,
            &["pr", "merge", "--stack"],
            &[(env_key, Some(tool_bin.as_os_str()))],
        );
        assert!(!check_blocked.status.success());
        let check_err = String::from_utf8_lossy(&check_blocked.stderr);
        assert!(
            check_err.contains("#32") && check_err.contains("ci/test"),
            "{check_err}"
        );
        assert!(!read_log(&log_file).contains(merge_prefix));

        // 4. `--skip-checks --dry-run` succeeds despite failing checks on #32.
        let skip_ok = run_ord_with_env(
            &ord,
            &["pr", "merge", "--stack", "--skip-checks", "--dry-run"],
            &[(env_key, Some(tool_bin.as_os_str()))],
        );
        assert!(skip_ok.status.success(), "{skip_ok:?}");

        // 5. `--up-to feat/s2` lands #30 and #31 despite #32 failing checks,
        //    retargets #32 -> main, and removes #32's stack nav section.
        fs::remove_file(&log_file).unwrap();
        let up_to_ok = run_ord_with_env(
            &ord,
            &["pr", "merge", "--stack", "--up-to", "feat/s2", "--json"],
            &[(env_key, Some(tool_bin.as_os_str()))],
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
        assert_eq!(
            fs::read_to_string(state_dir.join("30.state")).unwrap(),
            "MERGED"
        );
        assert_eq!(
            fs::read_to_string(state_dir.join("31.state")).unwrap(),
            "MERGED"
        );
        assert_eq!(
            fs::read_to_string(state_dir.join("32.state")).unwrap(),
            "OPEN"
        );
        assert_eq!(
            fs::read_to_string(state_dir.join("32.base")).unwrap(),
            "main"
        );
        let body32 = fs::read_to_string(state_dir.join("32.body")).unwrap();
        assert!(!body32.contains("#30"), "{body32}");
        assert!(!body32.contains("#31"), "{body32}");
        assert!(body32.contains("`feat/s3`** <- `main`"), "{body32}");
    }

    #[test]
    fn cli_pr_merge_stack_dry_run_preflight_up_to_and_skip_checks_github() {
        run_pr_merge_stack_dry_run_preflight_up_to_and_skip_checks(
            "github",
            "ORD_GH",
            "git@github.com:acme/widgets.git",
        );
    }

    #[test]
    fn cli_pr_merge_stack_dry_run_preflight_up_to_and_skip_checks_gitlab() {
        run_pr_merge_stack_dry_run_preflight_up_to_and_skip_checks(
            "gitlab",
            "ORD_GLAB",
            "https://gitlab.com/org/widgets.git",
        );
    }

    fn run_pr_merge_stack_full_and_mid_stack_failure(forge: &str, env_key: &str, remote_url: &str) {
        let ord = colocated_with_remote(&format!("pr-merge-full-{forge}"), remote_url);
        build_three_branch_stack(&ord);

        let tools = TestDir::new_executable(&format!("pr-merge-full-{forge}-tools"));
        let log_file = tools.path().join("forge.log");
        let state_dir = tools.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        seed_three_pr_state(&state_dir, forge);
        let tool_bin = write_stack_merge_stub(&tools, forge, &log_file, &state_dir);

        // 1. Mid-stack failure on #31 stops immediately, reports #30 merged and #31/#32 remaining,
        //    advises `ord pr sync`, and leaves #31/#32 descriptions consistent (without #30).
        let mid_fail = run_ord_with_env(
            &ord,
            &["pr", "merge", "--stack", "--squash"],
            &[
                (env_key, Some(tool_bin.as_os_str())),
                ("FAIL_MERGE_NUM", Some(OsStr::new("31"))),
            ],
        );
        assert!(!mid_fail.status.success());
        let fail_err = String::from_utf8_lossy(&mid_fail.stderr);
        assert!(fail_err.contains("#30 (feat/s1)"), "{fail_err}");
        assert!(fail_err.contains("#31 (feat/s2)"), "{fail_err}");
        assert!(fail_err.contains("#32 (feat/s3)"), "{fail_err}");
        assert!(fail_err.contains("ord pr sync"), "{fail_err}");
        assert_eq!(
            fs::read_to_string(state_dir.join("30.state")).unwrap(),
            "MERGED"
        );
        assert_eq!(
            fs::read_to_string(state_dir.join("31.state")).unwrap(),
            "OPEN"
        );
        assert_eq!(
            fs::read_to_string(state_dir.join("32.state")).unwrap(),
            "OPEN"
        );
        assert_eq!(
            fs::read_to_string(state_dir.join("31.base")).unwrap(),
            "main"
        );

        // 2. Full ready 3-PR stack merge lands #30 -> #31 -> #32 bottom to top.
        seed_three_pr_state(&state_dir, forge);
        fs::remove_file(&log_file).unwrap();
        let full_ok = run_ord_with_env(
            &ord,
            &[
                "pr",
                "merge",
                "--stack",
                "--squash",
                "--delete-branch",
                "--json",
            ],
            &[(env_key, Some(tool_bin.as_os_str()))],
        );
        assert!(
            full_ok.status.success(),
            "forge={forge} stdout={} stderr={}",
            String::from_utf8_lossy(&full_ok.stdout),
            String::from_utf8_lossy(&full_ok.stderr)
        );
        let full_log = read_log(&log_file);
        let m30 = full_log.find("merge 30").unwrap();
        let m31 = full_log.find("merge 31").unwrap();
        let m32 = full_log.find("merge 32").unwrap();
        assert!(
            m30 < m31 && m31 < m32,
            "expected strict bottom-to-top merge sequence: {full_log}"
        );
        assert_eq!(
            fs::read_to_string(state_dir.join("30.state")).unwrap(),
            "MERGED"
        );
        assert_eq!(
            fs::read_to_string(state_dir.join("31.state")).unwrap(),
            "MERGED"
        );
        assert_eq!(
            fs::read_to_string(state_dir.join("32.state")).unwrap(),
            "MERGED"
        );
    }

    #[test]
    fn cli_pr_merge_stack_full_and_mid_stack_failure_github() {
        run_pr_merge_stack_full_and_mid_stack_failure(
            "github",
            "ORD_GH",
            "git@github.com:acme/widgets.git",
        );
    }

    #[test]
    fn cli_pr_merge_stack_full_and_mid_stack_failure_gitlab() {
        run_pr_merge_stack_full_and_mid_stack_failure(
            "gitlab",
            "ORD_GLAB",
            "https://gitlab.com/org/widgets.git",
        );
    }
}
