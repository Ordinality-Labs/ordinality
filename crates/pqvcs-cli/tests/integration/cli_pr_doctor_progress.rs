//! Integration tests verifying `ProgressReporter` wiring, TTY output,
//! prompt clearing before `confirm_fix`, `--json`/`--quiet` suppression, and
//! unchanged exit codes across `ord pr sync`, `ord pr create`, `ord pr check`,
//! and `ord doctor` / `ord doctor --fix`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_inspect::commands::verify::verify_repo_with_progress;
use pqvcs_cli_test_support::OrdHarness;

fn assert_no_progress_on_stderr(stderr: &[u8], label: &str) {
    let text = String::from_utf8_lossy(stderr);
    assert!(
        !text.contains("ord: "),
        "{label}: unexpected progress text on stderr:\n{text}"
    );
    assert!(
        !text.contains('\x1b'),
        "{label}: unexpected ANSI escape bytes on stderr:\n{text}"
    );
}

#[test]
fn verify_repo_with_progress_is_public_and_reports_lowercase_phases() {
    let ord = OrdHarness::shared("verify-repo-with-progress-pub");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert!(init.status.success(), "{init:?}");
    fs::write(ord.work().join("hello.txt"), b"hello\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert!(save.status.success(), "{save:?}");

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let mut phases: Vec<(String, Option<u64>)> = Vec::new();
    let summary = verify_repo_with_progress(&repo, false, &mut |step, count| {
        phases.push((step.to_owned(), count));
    })
    .unwrap();
    assert!(summary.operations >= 2);
    let labels: Vec<&str> = phases.iter().map(|(s, _)| s.as_str()).collect();
    assert_eq!(
        labels,
        vec![
            "verifying operation log...",
            "loading signers...",
            "verifying signatures and objects...",
            "verifying git bridge...",
        ]
    );
}

#[test]
fn verify_small_repo_does_not_probe_worker_budget_or_init_verify_pool() {
    const CHILD_REPO_ENV: &str = "PQVCS_VERIFY_SMALL_REPO_NO_PROBE_DIR";
    if let Some(repo_dir) = std::env::var_os(CHILD_REPO_ENV) {
        assert!(!pqvcs_kernel::store::is_host_parallelism_initialized());
        assert!(!pqvcs_kernel::crypto::VerifyWorkerPool::is_global_initialized());

        let repo = Repo::open(std::path::Path::new(&repo_dir), LockMode::Read).unwrap();
        let summary = verify_repo_with_progress(&repo, false, &mut |_, _| {}).unwrap();
        assert!(
            summary.operations < 16,
            "expected small repo (< OVERLAP_OP_THRESHOLD), got {} ops",
            summary.operations
        );
        assert!(
            !pqvcs_kernel::store::is_host_parallelism_initialized(),
            "run_overlapped_checks() must not probe worker_budget() when ops.len() < OVERLAP_OP_THRESHOLD"
        );
        assert!(
            !pqvcs_kernel::crypto::VerifyWorkerPool::is_global_initialized(),
            "small-repo verify must not initialize VerifyWorkerPool::global()"
        );
        return;
    }

    let ord = OrdHarness::shared("verify-small-repo-no-probe");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert!(init.status.success(), "{init:?}");
    fs::write(ord.work().join("hello.txt"), b"commit 1\n").unwrap();
    let save1 = ord.run_in_process(["save", "-m", "c1"]);
    assert!(save1.status.success(), "{save1:?}");
    fs::write(ord.work().join("hello.txt"), b"commit 2\n").unwrap();
    let save2 = ord.run_in_process(["save", "-m", "c2"]);
    assert!(save2.status.success(), "{save2:?}");

    let exe = std::env::current_exe().expect("locate current test executable");
    let output = std::process::Command::new(exe)
        .args([
            "--exact",
            "cli_pr_doctor_progress::verify_small_repo_does_not_probe_worker_budget_or_init_verify_pool",
            "--nocapture",
        ])
        .env(CHILD_REPO_ENV, ord.work())
        .env_remove("NEXTEST")
        .env_remove("ORD_TEST_WORKERS")
        .output()
        .expect("spawn isolated small-repo verify regression test");
    assert!(
        output.status.success(),
        "isolated child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn doctor_json_and_quiet_suppress_progress_and_preserve_exit_codes() {
    let ord = OrdHarness::shared("doctor-progress-suppression");
    assert!(ord.run_in_process(["init", "--no-git"]).status.success());
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    assert!(ord
        .run_in_process(["save", "-m", "initial"])
        .status
        .success());

    let doc_json = ord.run_in_process(["doctor", "--json"]);
    assert_eq!(doc_json.status.code(), Some(0), "{doc_json:?}");
    assert_no_progress_on_stderr(&doc_json.stderr, "doctor --json");

    let doc_quiet = ord.run_in_process(["--quiet", "doctor"]);
    assert_eq!(doc_quiet.status.code(), Some(0), "{doc_quiet:?}");
    assert_no_progress_on_stderr(&doc_quiet.stderr, "--quiet doctor");

    // Remove `.ord/lock` to trigger a repairable issue and verify `--strict`
    // exit code 1 + `--fix --yes` exit code 0 under `--json` and `--quiet`.
    fs::remove_file(ord.work().join(".ord").join("lock")).unwrap();

    let strict_json = ord.run_in_process(["doctor", "--strict", "--json"]);
    assert_eq!(strict_json.status.code(), Some(1), "{strict_json:?}");
    assert_no_progress_on_stderr(&strict_json.stderr, "doctor --strict --json");

    let fix_json = ord.run_in_process(["doctor", "--fix", "--yes", "--json"]);
    assert_eq!(fix_json.status.code(), Some(0), "{fix_json:?}");
    assert_no_progress_on_stderr(&fix_json.stderr, "doctor --fix --yes --json");

    fs::remove_file(ord.work().join(".ord").join("lock")).unwrap();
    let fix_quiet = ord.run_in_process(["--quiet", "doctor", "--fix", "--yes"]);
    assert_eq!(fix_quiet.status.code(), Some(0), "{fix_quiet:?}");
    assert_no_progress_on_stderr(&fix_quiet.stderr, "--quiet doctor --fix --yes");
}

#[cfg(unix)]
mod unix_pty_progress_tests {
    use std::ffi::OsStr;
    use std::fs;

    use crate::in_process_runner::{run_ord_in_process, OrdHarnessInProcessExt};
    use pqvcs_cli_test_support::git::colocated_with_two_branch_stack_bare_origin;
    use pqvcs_cli_test_support::{write_executable, OrdHarness, TestDir};

    use super::assert_no_progress_on_stderr;
    use crate::unix_pty::{run_ord_in_pty, run_ord_in_pty_with_env};

    fn setup_stacked_repo(name: &str) -> OrdHarness {
        let (ord, _bare) = colocated_with_two_branch_stack_bare_origin(name);
        ord
    }

    #[test]
    fn pr_check_json_and_quiet_suppress_progress_and_preserve_exit_codes() {
        let ord = setup_stacked_repo("pr-check-progress-suppress");

        let check_json = run_ord_in_process(&ord, &["pr", "check", "--stack", "--json"]);
        assert_eq!(check_json.status.code(), Some(0), "{check_json:?}");
        assert_no_progress_on_stderr(&check_json.stderr, "pr check --stack --json");

        let check_quiet = run_ord_in_process(&ord, &["--quiet", "pr", "check", "--stack"]);
        assert_eq!(check_quiet.status.code(), Some(0), "{check_quiet:?}");
        assert_no_progress_on_stderr(&check_quiet.stderr, "--quiet pr check --stack");

        // Missing required proof must still exit non-zero (blocked = 1) with zero progress bytes.
        let blocked_json = run_ord_in_process(
            &ord,
            &["pr", "check", "--stack", "--require-proof", "--json"],
        );
        assert_eq!(blocked_json.status.code(), Some(1), "{blocked_json:?}");
        assert_no_progress_on_stderr(&blocked_json.stderr, "pr check blocked --json");
    }

    #[test]
    fn pr_create_and_sync_emit_tty_progress_and_suppress_under_json_and_quiet() {
        let ord = setup_stacked_repo("pr-create-sync-tty-progress");
        let tools = TestDir::new_executable("pr-create-sync-tty-tools");
        let fake_gh = write_executable(
            &tools,
            "fake-gh.sh",
            r#"#!/bin/sh
set -eu
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  # Return empty for open list during create; return OPEN PRs during sync head lookup.
  case "$*" in
    *"--head feat/base"*)
      printf '10\tAdd base\tOPEN\talice\tmain\tfeat/base\tdeadbeef01\thttps://github.com/acme/widgets/pull/10\n'
      ;;
    *"--head feat/top"*)
      printf '11\tAdd top\tOPEN\talice\tfeat/base\tfeat/top\tdeadbeef02\thttps://github.com/acme/widgets/pull/11\n'
      ;;
  esac
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then
  case "$*" in
    *"--head feat/base"*)
      printf 'https://github.com/acme/widgets/pull/10\n'
      ;;
    *)
      printf 'https://github.com/acme/widgets/pull/11\n'
      ;;
  esac
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "edit" ]; then
  printf 'https://github.com/acme/widgets/pull/10\n'
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
        );
        let immediate_progress_env: &[(&str, Option<&OsStr>)] = &[
            ("ORD_GH", Some(fake_gh.as_os_str())),
            ("ORD_TEST_PROGRESS_DELAY_MS", Some(OsStr::new("0"))),
            ("NO_COLOR", Some(OsStr::new("1"))),
        ];
        let fast_env: &[(&str, Option<&OsStr>)] = &[
            ("ORD_GH", Some(fake_gh.as_os_str())),
            ("ORD_TEST_PROGRESS_DELAY_MS", Some(OsStr::new("0"))),
            ("NO_COLOR", Some(OsStr::new("1"))),
        ];

        // 1. Interactive TTY `ord pr create --stack` emits lowercase phases with counts.
        let create_tty = run_ord_in_pty_with_env(
            &ord,
            &[
                "pr",
                "create",
                "--stack",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            immediate_progress_env,
            b"",
        );
        assert!(create_tty.status.success(), "{}", create_tty.text);
        assert!(
            create_tty.text.contains("ord: creating pull requests...")
                || create_tty
                    .text
                    .contains("ord: checking existing pull requests...")
                || create_tty.text.contains("ord: updating pull requests..."),
            "expected lowercase progress phase in TTY output:\n{}",
            create_tty.text
        );

        // 2. `--json` and `--quiet` emit zero progress bytes on a TTY.
        let create_json_tty = run_ord_in_pty_with_env(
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
            fast_env,
            b"",
        );
        assert!(create_json_tty.status.success(), "{}", create_json_tty.text);
        assert!(
            !create_json_tty.text.contains("ord: "),
            "pr create --json must emit zero progress on TTY:\n{}",
            create_json_tty.text
        );

        let create_quiet_tty = run_ord_in_pty_with_env(
            &ord,
            &[
                "--quiet",
                "pr",
                "create",
                "--stack",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            fast_env,
            b"",
        );
        assert!(
            create_quiet_tty.status.success(),
            "{}",
            create_quiet_tty.text
        );
        assert!(
            !create_quiet_tty.text.contains("ord: "),
            "--quiet pr create must emit zero progress on TTY:\n{}",
            create_quiet_tty.text
        );

        // 3. Interactive TTY `ord pr sync` emits lowercase forge lookup phase.
        let sync_tty = run_ord_in_pty_with_env(
            &ord,
            &[
                "pr",
                "sync",
                "--no-push",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            immediate_progress_env,
            b"",
        );
        assert!(sync_tty.status.success(), "{}", sync_tty.text);
        assert!(
            sync_tty
                .text
                .contains("ord: querying forge pull requests..."),
            "expected forge lookup progress phase in TTY output:\n{}",
            sync_tty.text
        );

        // 4. `ord pr sync --json` and `--quiet` emit zero progress bytes on a TTY.
        let sync_json_tty = run_ord_in_pty_with_env(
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
            fast_env,
            b"",
        );
        assert!(sync_json_tty.status.success(), "{}", sync_json_tty.text);
        assert!(
            !sync_json_tty.text.contains("ord: "),
            "pr sync --json must emit zero progress on TTY:\n{}",
            sync_json_tty.text
        );

        let sync_quiet_tty = run_ord_in_pty_with_env(
            &ord,
            &[
                "--quiet",
                "pr",
                "sync",
                "--no-push",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            fast_env,
            b"",
        );
        assert!(sync_quiet_tty.status.success(), "{}", sync_quiet_tty.text);
        assert!(
            !sync_quiet_tty.text.contains("ord: "),
            "--quiet pr sync must emit zero progress on TTY:\n{}",
            sync_quiet_tty.text
        );
    }

    #[test]
    fn doctor_fix_interactive_tty_prompt_clears_progress_and_repairs_cleanly() {
        let ord = OrdHarness::shared("doctor-fix-tty-prompt");
        assert!(ord.run_in_process(["init", "--no-git"]).status.success());
        fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
        assert!(ord
            .run_in_process(["save", "-m", "initial"])
            .status
            .success());

        // Trigger a safe repairable issue: missing `.ord/lock`.
        let lock_path = ord.work().join(".ord").join("lock");
        fs::remove_file(&lock_path).unwrap();

        // Cancel at interactive prompt (`n`).
        let cancel_out = run_ord_in_pty(&ord, &["--no-pager", "doctor", "--fix"], b"n\n");
        assert!(cancel_out.status.success(), "{}", cancel_out.text);
        assert!(
            cancel_out.text.contains("Proceed? [y/N] "),
            "expected interactive prompt in PTY output:\n{}",
            cancel_out.text
        );
        assert!(
            cancel_out
                .text
                .contains("repair cancelled; .ord and .git were not modified"),
            "expected cancellation message:\n{}",
            cancel_out.text
        );
        assert!(!lock_path.exists(), "cancelled fix must not recreate lock");

        // Confirm at interactive prompt (`y`).
        let apply_out = run_ord_in_pty(&ord, &["--no-pager", "doctor", "--fix"], b"y\n");
        assert!(apply_out.status.success(), "{}", apply_out.text);
        assert!(
            apply_out.text.contains("Proceed? [y/N] "),
            "expected interactive prompt in PTY output:\n{}",
            apply_out.text
        );
        assert!(
            apply_out.text.contains("repaired 1 item(s):"),
            "expected repair summary:\n{}",
            apply_out.text
        );
        assert!(lock_path.exists(), "confirmed fix must recreate .ord/lock");
    }
}
