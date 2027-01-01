//! CLI integration tests for `ord git sync` failure and degraded-mode handling.

use std::fs;

use crate::in_process_runner::{run_ord_in_process_with_env, GitProbeInProcessExt};
use pqvcs_cli_test_support::git::{colocated_repo, GitProbe};

#[test]
fn git_sync_fails_when_git_unavailable_unless_allow_unavailable_is_passed() {
    let ord = colocated_repo("colocate-sync-unavailable");
    let missing_git = ord.dir().join("missing-git-bin");
    let missing_env = [("ORD_GIT", Some(missing_git.as_os_str()))];

    // 1. Default `ord git sync` fails with exit code 1 and never prints "nothing changed".
    let fail_out = run_ord_in_process_with_env(&ord, &ord.work(), ["git", "sync"], &missing_env);
    assert_eq!(fail_out.status.code(), Some(1), "{fail_out:?}");
    let fail_stdout = String::from_utf8_lossy(&fail_out.stdout);
    let fail_stderr = String::from_utf8_lossy(&fail_out.stderr);
    assert!(
        !fail_stdout.contains("Git sync: nothing changed."),
        "stdout={fail_stdout}"
    );
    assert!(
        fail_stderr.contains("Git") || fail_stderr.contains("git"),
        "expected Git error on stderr: {fail_stderr}"
    );

    // 2. Explicit `--allow-unavailable` exits 0 with a clear degraded status message.
    let degraded_out = run_ord_in_process_with_env(
        &ord,
        &ord.work(),
        ["git", "sync", "--allow-unavailable"],
        &missing_env,
    );
    assert_eq!(degraded_out.status.code(), Some(0), "{degraded_out:?}");
    let degraded_stdout = String::from_utf8_lossy(&degraded_out.stdout);
    let degraded_stderr = String::from_utf8_lossy(&degraded_out.stderr);
    assert!(
        degraded_stdout.contains("degraded"),
        "expected degraded notice on stdout: {degraded_stdout}"
    );
    assert!(
        !degraded_stdout.contains("Git sync: nothing changed."),
        "stdout={degraded_stdout}"
    );
    assert!(
        degraded_stderr.contains("ord: warning:"),
        "expected warning on stderr: {degraded_stderr}"
    );

    // 3. Ordinary `ord save` in a colocated repo with missing Git still warns and succeeds.
    fs::write(ord.work().join("offline.txt"), b"saved without git\n").unwrap();
    let save_out = run_ord_in_process_with_env(
        &ord,
        &ord.work(),
        ["save", "-m", "offline save"],
        &missing_env,
    );
    assert_eq!(save_out.status.code(), Some(0), "{save_out:?}");
    let save_stderr = String::from_utf8_lossy(&save_out.stderr);
    assert!(
        save_stderr.contains("ord: warning:"),
        "expected warning on stderr: {save_stderr}"
    );
}

#[test]
fn git_sync_fails_on_safe_directory_refusal_unless_allow_unavailable_is_passed() {
    let ord = colocated_repo("colocate-sync-safe-dir");
    let probe = GitProbe::new(&ord);
    let unsafe_env = [("TEST_GIT_MODE", Some(std::ffi::OsStr::new("unsafe")))];

    let fail_out = probe.run_in_process_with_env(&ord, &ord.work(), ["git", "sync"], &unsafe_env);
    assert_eq!(fail_out.status.code(), Some(1), "{fail_out:?}");
    let fail_stdout = String::from_utf8_lossy(&fail_out.stdout);
    let fail_stderr = String::from_utf8_lossy(&fail_out.stderr);
    assert!(
        !fail_stdout.contains("Git sync: nothing changed."),
        "stdout={fail_stdout}"
    );
    assert!(
        fail_stderr.contains("safe.directory") || fail_stderr.contains("dubious ownership"),
        "expected safe.directory refusal on stderr: {fail_stderr}"
    );

    let degraded_out = probe.run_in_process_with_env(
        &ord,
        &ord.work(),
        ["git", "sync", "--allow-unavailable"],
        &unsafe_env,
    );
    assert_eq!(degraded_out.status.code(), Some(0), "{degraded_out:?}");
    let degraded_stdout = String::from_utf8_lossy(&degraded_out.stdout);
    assert!(
        degraded_stdout.contains("degraded"),
        "expected degraded notice on stdout: {degraded_stdout}"
    );
    assert!(
        !degraded_stdout.contains("Git sync: nothing changed."),
        "stdout={degraded_stdout}"
    );
}
