//! Integration tests verifying `ProgressReporter` wiring, TTY output,
//! prompt clearing before `confirm_fix`, `--json`/`--quiet` suppression, and
//! unchanged exit codes across `ord pr sync`, `ord pr create`, `ord pr check`,
//! and `ord doctor` / `ord doctor --fix`.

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
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use pqvcs_cli_test_support::git::{git_ok, init_git, ok_ord_in_process, run_ord_in_process};
    use pqvcs_cli_test_support::{shared_keys, OrdHarness, TestDir};

    use super::assert_no_progress_on_stderr;
    use crate::unix_pty::{run_ord_in_pty, run_ord_in_pty_with_env};

    fn write_executable(dir: &TestDir, name: &str, script: &str) -> PathBuf {
        let path = dir.path().join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn setup_stacked_repo(name: &str) -> (OrdHarness, TestDir) {
        let remote_dir = TestDir::new(&format!("{name}-remote"));
        let origin_bare = remote_dir.path().join("origin.git");
        let status = std::process::Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(&origin_bare)
            .status()
            .unwrap();
        assert!(status.success());

        let ord = OrdHarness::sharing_keys(name, shared_keys());
        init_git(&ord, "false");
        ok_ord_in_process(&ord, &["init"]);
        fs::write(ord.work().join("README.md"), "root\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "initial"]);
        git_ok(
            &ord,
            &["remote", "add", "origin", origin_bare.to_str().unwrap()],
        );
        git_ok(&ord, &["push", "-u", "origin", "main"]);

        // Create a 2-branch stack: main -> feat/one -> feat/two.
        ok_ord_in_process(&ord, &["branch", "create", "feat/one"]);
        ok_ord_in_process(&ord, &["switch", "feat/one"]);
        fs::write(ord.work().join("one.txt"), "one\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "feat one"]);

        ok_ord_in_process(&ord, &["branch", "create", "feat/two"]);
        ok_ord_in_process(&ord, &["switch", "feat/two"]);
        fs::write(ord.work().join("two.txt"), "two\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "feat two"]);

        (ord, remote_dir)
    }

    #[test]
    fn pr_check_json_and_quiet_suppress_progress_and_preserve_exit_codes() {
        let (ord, _remote) = setup_stacked_repo("pr-check-progress-suppress");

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
        let (ord, _remote) = setup_stacked_repo("pr-create-sync-tty-progress");
        let tools = TestDir::new_executable("pr-create-sync-tty-tools");
        let slow_gh = write_executable(
            &tools,
            "slow-gh.sh",
            r#"#!/bin/sh
set -eu
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  if [ -n "${ORD_GH_DELAY:-}" ]; then
    case "$*" in
      *"--head feat/two"*) ;;
      *) sleep "$ORD_GH_DELAY" ;;
    esac
  fi
  # Return empty for open list during create; return OPEN PRs during sync head lookup.
  case "$*" in
    *"--head feat/one"*)
      printf '10\tfeat one\tOPEN\talice\tmain\tfeat/one\tdeadbeef01\thttps://github.com/acme/widgets/pull/10\n'
      ;;
    *"--head feat/two"*)
      printf '11\tfeat two\tOPEN\talice\tfeat/one\tfeat/two\tdeadbeef02\thttps://github.com/acme/widgets/pull/11\n'
      ;;
  esac
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then
  case "$*" in
    *"--head feat/one"*)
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
        let slow_env: &[(&str, Option<&OsStr>)] = &[
            ("ORD_GH", Some(slow_gh.as_os_str())),
            ("ORD_GH_DELAY", Some(OsStr::new("0.18"))),
            ("NO_COLOR", Some(OsStr::new("1"))),
        ];
        let fast_env: &[(&str, Option<&OsStr>)] = &[
            ("ORD_GH", Some(slow_gh.as_os_str())),
            ("NO_COLOR", Some(OsStr::new("1"))),
        ];

        // 1. Interactive TTY `ord pr create --stack` (>150ms) emits lowercase phases with counts.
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
            slow_env,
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

        // 3. Interactive TTY `ord pr sync` (>150ms) emits lowercase forge lookup phase.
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
            slow_env,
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
