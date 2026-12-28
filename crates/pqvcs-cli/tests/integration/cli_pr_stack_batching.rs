//! Regression and latency tests for batched PR/MR lookups and bounded parallel
//! forge operations in `ord pr create --stack` and `ord pr sync`.

#[cfg(unix)]
mod unix_pr_stack_batching_tests {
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

    fn prepare_barrier_dir(parent: &Path, name: &str) -> PathBuf {
        let dir = parent.join(name);
        fs::create_dir_all(dir.join("active")).unwrap();
        dir
    }

    fn read_peak_concurrency(phase_dir: &Path) -> (usize, usize) {
        let contents = read_log(&phase_dir.join("counts.log"));
        let counts: Vec<usize> = contents
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                line.trim()
                    .parse::<usize>()
                    .unwrap_or_else(|e| panic!("invalid count {line:?} in {phase_dir:?}: {e}"))
            })
            .collect();
        let peak = counts.iter().copied().max().unwrap_or(0);
        (peak, counts.len())
    }

    fn build_five_branch_stack(ord: &OrdHarness) {
        for i in 1..=5 {
            let branch = format!("feat/s{i}");
            ok_ord_in_process(ord, &["switch", "-c", &branch]);
            fs::write(ord.work().join(format!("s{i}.txt")), format!("layer {i}\n")).unwrap();
            ok_ord_in_process(ord, &["save", "-m", &format!("Add layer {i}\n\nBody {i}")]);
        }
    }

    #[test]
    fn cli_pr_create_stack_batches_list_and_falls_back_only_for_unmatched_when_100_open() {
        for (forge, env_key, remote_url) in [
            ("github", "ORD_GH", "git@github.com:acme/widgets.git"),
            ("gitlab", "ORD_GLAB", "https://gitlab.com/org/widgets.git"),
        ] {
            let ord = colocated_with_remote(&format!("pr-batch-{forge}"), remote_url);

            // 3-branch stack: main -> feat/s1 -> feat/s2 -> feat/s3.
            for i in 1..=3 {
                let branch = format!("feat/s{i}");
                ok_ord_in_process(&ord, &["switch", "-c", &branch]);
                fs::write(ord.work().join(format!("s{i}.txt")), format!("layer {i}\n")).unwrap();
                ok_ord_in_process(&ord, &["save", "-m", &format!("Layer {i}\n\nBody {i}")]);
            }

            let tools = TestDir::new_executable(&format!("pr-batch-{forge}-tools"));
            let log_file = tools.path().join("forge.log");
            let script = if forge == "github" {
                format!(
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
  if [ -z "$head_arg" ]; then
    if [ "${{SATURATE_100:-0}}" = "1" ]; then
      # Return 100 open PRs including feat/s1, but omitting feat/s2 and feat/s3.
      printf '101\tLayer 1\tOPEN\talice\tmain\tfeat/s1\taaaa\thttps://github.com/acme/widgets/pull/101\tBody 1\n'
      i=2
      while [ "$i" -le 100 ]; do
        printf '%s\tOther %s\tOPEN\talice\tmain\tother/b%s\taaaa\thttps://github.com/acme/widgets/pull/%s\t\n' "$i" "$i" "$i" "$i"
        i=$((i + 1))
      done
    else
      printf '101\tLayer 1\tOPEN\talice\tmain\tfeat/s1\taaaa\thttps://github.com/acme/widgets/pull/101\tBody 1\n'
      printf '102\tLayer 2\tOPEN\talice\tfeat/s1\tfeat/s2\tbbbb\thttps://github.com/acme/widgets/pull/102\tBody 2\n'
      printf '103\tLayer 3\tOPEN\talice\tfeat/s2\tfeat/s3\tcccc\thttps://github.com/acme/widgets/pull/103\tBody 3\n'
    fi
    exit 0
  fi
  if [ "$head_arg" = "feat/s2" ]; then
    printf '102\tLayer 2\tOPEN\talice\tfeat/s1\tfeat/s2\tbbbb\thttps://github.com/acme/widgets/pull/102\tBody 2\n'
  fi
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then
  printf 'https://github.com/acme/widgets/pull/103\n'
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "edit" ]; then
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                    log = log_file.display()
                )
            } else {
                format!(
                    r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "mr" ] && [ "$2" = "list" ]; then
  src_arg=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--source-branch" ]; then
      src_arg="$2"
      shift 2
      continue
    fi
    shift
  done
  if [ -z "$src_arg" ]; then
    if [ "${{SATURATE_100:-0}}" = "1" ]; then
      printf '['
      printf '{{"iid":101,"title":"Layer 1","state":"opened","author":{{"username":"alice"}},"target_branch":"main","source_branch":"feat/s1","sha":"aaaa","web_url":"https://gitlab.com/org/widgets/-/merge_requests/101","description":"Body 1"}}'
      i=2
      while [ "$i" -le 100 ]; do
        printf ',{{"iid":%s,"title":"Other %s","state":"opened","author":{{"username":"alice"}},"target_branch":"main","source_branch":"other/b%s","sha":"aaaa","web_url":"https://gitlab.com/org/widgets/-/merge_requests/%s","description":""}}' "$i" "$i" "$i" "$i"
        i=$((i + 1))
      done
      printf ']\n'
    else
      printf '[{{"iid":101,"title":"Layer 1","state":"opened","author":{{"username":"alice"}},"target_branch":"main","source_branch":"feat/s1","sha":"aaaa","web_url":"https://gitlab.com/org/widgets/-/merge_requests/101","description":"Body 1"}},{{"iid":102,"title":"Layer 2","state":"opened","author":{{"username":"alice"}},"target_branch":"feat/s1","source_branch":"feat/s2","sha":"bbbb","web_url":"https://gitlab.com/org/widgets/-/merge_requests/102","description":"Body 2"}},{{"iid":103,"title":"Layer 3","state":"opened","author":{{"username":"alice"}},"target_branch":"feat/s2","source_branch":"feat/s3","sha":"cccc","web_url":"https://gitlab.com/org/widgets/-/merge_requests/103","description":"Body 3"}}]\n'
    fi
    exit 0
  fi
  if [ "$src_arg" = "feat/s2" ]; then
    printf '[{{"iid":102,"title":"Layer 2","state":"opened","author":{{"username":"alice"}},"target_branch":"feat/s1","source_branch":"feat/s2","sha":"bbbb","web_url":"https://gitlab.com/org/widgets/-/merge_requests/102","description":"Body 2"}}]\n'
  else
    printf '[]\n'
  fi
  exit 0
fi
if [ "$1" = "mr" ] && [ "$2" = "create" ]; then
  printf 'https://gitlab.com/org/widgets/-/merge_requests/103\n'
  exit 0
fi
if [ "$1" = "mr" ] && [ "$2" = "update" ]; then
  exit 0
fi
echo "unexpected glab args: $*" >&2
exit 1
"#,
                    log = log_file.display()
                )
            };
            let tool_bin = write_executable(&tools, "fake-forge.sh", &script);

            // Case 1: fewer than 100 open PRs/MRs -> exactly 1 list call, 0 per-head calls.
            let under_limit = run_ord_with_env(
                &ord,
                &["pr", "create", "--stack", "--json"],
                &[(env_key, Some(tool_bin.as_os_str()))],
            );
            assert!(
                under_limit.status.success(),
                "forge={forge} stdout={} stderr={}",
                String::from_utf8_lossy(&under_limit.stdout),
                String::from_utf8_lossy(&under_limit.stderr)
            );
            let log1 = read_log(&log_file);
            let list_prefix = if forge == "github" {
                "pr list"
            } else {
                "mr list"
            };
            let head_flag = if forge == "github" {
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
            fs::remove_file(&log_file).unwrap();
            let at_limit = run_ord_with_env(
                &ord,
                &["pr", "create", "--stack", "--json"],
                &[
                    (env_key, Some(tool_bin.as_os_str())),
                    ("SATURATE_100", Some(OsStr::new("1"))),
                ],
            );
            assert!(
                at_limit.status.success(),
                "forge={forge} stdout={} stderr={}",
                String::from_utf8_lossy(&at_limit.stdout),
                String::from_utf8_lossy(&at_limit.stderr)
            );
            let log2 = read_log(&log_file);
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
            let create_prefix = if forge == "github" {
                "pr create"
            } else {
                "mr create"
            };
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
        let (ord, _bare) = colocated_with_bare_origin("pr-speedup");
        build_five_branch_stack(&ord);
        git_ok(
            &ord,
            &[
                "push", "origin", "feat/s1", "feat/s2", "feat/s3", "feat/s4", "feat/s5",
            ],
        );

        // Verify bounded parallel execution (2..=4 overlapping workers) without
        // artificial sleeps using a deterministic per-phase directory barrier.
        let tools = TestDir::new_executable("pr-speedup-tools");
        let create_phase = prepare_barrier_dir(tools.path(), "create-phase");
        let edit_phase = prepare_barrier_dir(tools.path(), "edit-phase");
        let gh_create = write_executable(
            &tools,
            "fake-gh-create.sh",
            &format!(
                r#"#!/bin/sh
set -eu
barrier_phase() {{
  phase_dir="$1"
  worker_dir="$phase_dir/active/worker.$$"
  mkdir "$worker_dir"
  trap 'rm -rf "$worker_dir"' EXIT INT TERM
  max_n=0
  ticks=0
  while :; do
    n=0
    for d in "$phase_dir"/active/worker.*; do
      [ -d "$d" ] && n=$((n + 1))
    done
    if [ "$n" -gt "$max_n" ]; then
      max_n="$n"
    fi
    if [ "$n" -ge 2 ]; then
      : > "$phase_dir/gate"
      break
    fi
    if [ -f "$phase_dir/gate" ]; then
      break
    fi
    if [ "$ticks" -ge 100 ]; then
      : > "$phase_dir/gate"
      break
    fi
    ticks=$((ticks + 1))
    sleep 0.01
  done
  printf '%s\n' "$max_n" >> "$phase_dir/counts.log"
}}
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then
  barrier_phase "{create_phase}"
  head_arg=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--head" ]; then
      head_arg="$2"
      shift 2
      continue
    fi
    shift
  done
  num=$(printf '%s' "$head_arg" | tr -cd '0-9')
  printf 'https://github.com/acme/widgets/pull/10%s\n' "$num"
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "edit" ]; then
  barrier_phase "{edit_phase}"
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                create_phase = create_phase.display(),
                edit_phase = edit_phase.display(),
            ),
        );

        let create_out = run_ord_with_env(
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
            &[("ORD_GH", Some(gh_create.as_os_str()))],
        );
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
        let (create_peak, create_calls) = read_peak_concurrency(&create_phase);
        assert_eq!(create_calls, 5, "expected 5 parallel pr create calls");
        assert!(
            (2..=4).contains(&create_peak),
            "expected pr create peak concurrency in 2..=4, got {create_peak}"
        );
        let (edit_peak, edit_calls) = read_peak_concurrency(&edit_phase);
        assert_eq!(edit_calls, 5, "expected 5 parallel pr edit calls");
        assert!(
            (2..=4).contains(&edit_peak),
            "expected pr create stack-link edit peak concurrency in 2..=4, got {edit_peak}"
        );

        // Now test `ord pr sync` on the 5-branch stack where s1 is MERGED and s2..s5 all have
        // drifted base_ref on the forge (5 parallel find_by_head + 4 parallel update_base).
        let sync_list_phase = prepare_barrier_dir(tools.path(), "sync-list-phase");
        let sync_edit_phase = prepare_barrier_dir(tools.path(), "sync-edit-phase");
        let gh_sync = write_executable(
            &tools,
            "fake-gh-sync.sh",
            &format!(
                r#"#!/bin/sh
set -eu
barrier_phase() {{
  phase_dir="$1"
  worker_dir="$phase_dir/active/worker.$$"
  mkdir "$worker_dir"
  trap 'rm -rf "$worker_dir"' EXIT INT TERM
  max_n=0
  ticks=0
  while :; do
    n=0
    for d in "$phase_dir"/active/worker.*; do
      [ -d "$d" ] && n=$((n + 1))
    done
    if [ "$n" -gt "$max_n" ]; then
      max_n="$n"
    fi
    if [ "$n" -ge 2 ]; then
      : > "$phase_dir/gate"
      break
    fi
    if [ -f "$phase_dir/gate" ]; then
      break
    fi
    if [ "$ticks" -ge 100 ]; then
      : > "$phase_dir/gate"
      break
    fi
    ticks=$((ticks + 1))
    sleep 0.01
  done
  printf '%s\n' "$max_n" >> "$phase_dir/counts.log"
}}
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
  if [ -n "$head_arg" ]; then
    barrier_phase "{sync_list_phase}"
  fi
  case "$head_arg" in
    feat/s1) printf '101\tLayer 1\tMERGED\talice\tmain\tfeat/s1\taaaa\thttps://github.com/acme/widgets/pull/101\t\n' ;;
    feat/s2) printf '102\tLayer 2\tOPEN\talice\tfeat/s1\tfeat/s2\taaaa\thttps://github.com/acme/widgets/pull/102\t\n' ;;
    feat/s3) printf '103\tLayer 3\tOPEN\talice\tmain\tfeat/s3\taaaa\thttps://github.com/acme/widgets/pull/103\t\n' ;;
    feat/s4) printf '104\tLayer 4\tOPEN\talice\tmain\tfeat/s4\taaaa\thttps://github.com/acme/widgets/pull/104\t\n' ;;
    feat/s5) printf '105\tLayer 5\tOPEN\talice\tmain\tfeat/s5\taaaa\thttps://github.com/acme/widgets/pull/105\t\n' ;;
  esac
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "edit" ]; then
  barrier_phase "{sync_edit_phase}"
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                sync_list_phase = sync_list_phase.display(),
                sync_edit_phase = sync_edit_phase.display(),
            ),
        );

        let sync_out = run_ord_with_env(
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
            &[("ORD_GH", Some(gh_sync.as_os_str()))],
        );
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
        let (sync_list_peak, sync_list_calls) = read_peak_concurrency(&sync_list_phase);
        assert_eq!(
            sync_list_calls, 5,
            "expected 5 parallel pr list --head calls"
        );
        assert!(
            (2..=4).contains(&sync_list_peak),
            "expected pr sync list peak concurrency in 2..=4, got {sync_list_peak}"
        );
        let (sync_edit_peak, sync_edit_calls) = read_peak_concurrency(&sync_edit_phase);
        assert_eq!(sync_edit_calls, 4, "expected 4 parallel pr edit calls");
        assert!(
            (2..=4).contains(&sync_edit_peak),
            "expected pr sync edit peak concurrency in 2..=4, got {sync_edit_peak}"
        );
    }
}
