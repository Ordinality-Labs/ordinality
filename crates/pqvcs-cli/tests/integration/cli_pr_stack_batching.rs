//! Regression and latency tests for batched PR/MR lookups and bounded parallel
//! forge operations in `ord pr create --stack` and `ord pr sync`.

#[cfg(unix)]
mod unix_pr_stack_batching_tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::time::Instant;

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

    fn build_five_branch_stack(ord: &OrdHarness) {
        for i in 1..=5 {
            let branch = format!("feat/s{i}");
            assert!(run_ord(ord, &["switch", "-c", &branch]).status.success());
            fs::write(ord.work().join(format!("s{i}.txt")), format!("layer {i}\n")).unwrap();
            assert!(
                run_ord(ord, &["save", "-m", &format!("Add layer {i}\n\nBody {i}")])
                    .status
                    .success()
            );
        }
    }

    #[test]
    fn cli_pr_create_stack_batches_list_and_falls_back_only_for_unmatched_when_100_open() {
        for (forge, env_key, remote_url) in [
            ("github", "ORD_GH", "git@github.com:acme/widgets.git"),
            ("gitlab", "ORD_GLAB", "https://gitlab.com/org/widgets.git"),
        ] {
            let ord = make_colocated_with_remote(&format!("pr-batch-{forge}"), remote_url);

            // 3-branch stack: main -> feat/s1 -> feat/s2 -> feat/s3.
            for i in 1..=3 {
                let branch = format!("feat/s{i}");
                assert!(run_ord(&ord, &["switch", "-c", &branch]).status.success());
                fs::write(ord.work().join(format!("s{i}.txt")), format!("layer {i}\n")).unwrap();
                assert!(
                    run_ord(&ord, &["save", "-m", &format!("Layer {i}\n\nBody {i}")])
                        .status
                        .success()
                );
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
            let under_limit = ord_command(&ord, &["pr", "create", "--stack", "--json"])
                .env(env_key, &tool_bin)
                .output()
                .unwrap();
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
            let at_limit = ord_command(&ord, &["pr", "create", "--stack", "--json"])
                .env(env_key, &tool_bin)
                .env("SATURATE_100", "1")
                .output()
                .unwrap();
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
        let remote_dir = TestDir::new("pr-speedup-remote");
        let bare = init_bare_remote(&remote_dir, "origin.git");
        let ord = make_colocated_with_remote("pr-speedup", bare.to_str().unwrap());
        git_ok(&ord, &["push", "-u", "origin", "main"]);
        build_five_branch_stack(&ord);
        git_ok(
            &ord,
            &[
                "push", "origin", "feat/s1", "feat/s2", "feat/s3", "feat/s4", "feat/s5",
            ],
        );

        // Simulated per-call latency: 200 ms.
        // Serial baseline for `pr create --stack` on 5 branches:
        //   5 find_by_head + 5 create + 5 edit = 15 calls * 200 ms = 3000 ms.
        // With batched list (1) + 4-worker parallel create (2 waves) + 4-worker parallel edit (2 waves):
        //   5 waves * 200 ms = ~1000 ms (>= 2.5x faster than 3000 ms).
        let tools = TestDir::new_executable("pr-speedup-tools");
        let gh_create = write_executable(
            &tools,
            "fake-gh-create.sh",
            r#"#!/bin/sh
set -eu
sleep 0.2
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then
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
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
        );

        let create_start = Instant::now();
        let create_out = ord_command(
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
        )
        .env("ORD_GH", &gh_create)
        .output()
        .unwrap();
        let create_elapsed = create_start.elapsed();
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
        let create_serial_ms = 15.0 * 200.0;
        let create_speedup = create_serial_ms / create_elapsed.as_secs_f64() / 1000.0;
        assert!(
            create_speedup >= 2.5,
            "expected >= 2.5x speedup for pr create --stack, got {create_speedup:.2}x (elapsed={create_elapsed:?})"
        );

        // Now test `ord pr sync` on the 5-branch stack where s1 is MERGED and s2..s5 all have
        // drifted base_ref on the forge (so 5 find_by_head + 4 update_base = 9 serial calls = 1800 ms;
        // with 4 workers: 2 waves of find_by_head + 1 wave of update_base = 3 waves = ~600 ms -> ~3x).
        let gh_sync = write_executable(
            &tools,
            "fake-gh-sync.sh",
            r#"#!/bin/sh
set -eu
sleep 0.2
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
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
        );

        let sync_start = Instant::now();
        let sync_out = ord_command(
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
        )
        .env("ORD_GH", &gh_sync)
        .output()
        .unwrap();
        let sync_elapsed = sync_start.elapsed();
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
        let sync_serial_ms = 9.0 * 200.0;
        let sync_speedup = sync_serial_ms / sync_elapsed.as_secs_f64() / 1000.0;
        assert!(
            sync_speedup >= 2.5,
            "expected >= 2.5x speedup for pr sync, got {sync_speedup:.2}x (elapsed={sync_elapsed:?})"
        );
    }
}
