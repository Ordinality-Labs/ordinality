//! CLI integration tests for `ord git sync` failure and degraded-mode handling.

use std::fs;

use pqvcs_cli_test_support::common::git::{colocated_repo, ord_command, GitProbe};

#[test]
fn git_sync_fails_when_git_unavailable_unless_allow_unavailable_is_passed() {
    let ord = colocated_repo("colocate-sync-unavailable");
    let missing_git = ord.dir().join("missing-git-bin");

    // 1. Default `ord git sync` fails with exit code 1 and never prints "nothing changed".
    let mut sync_fail = ord_command(&ord, &["git", "sync"]);
    sync_fail.env("ORD_GIT", &missing_git);
    let fail_out = sync_fail.output().unwrap();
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
    let mut sync_degraded = ord_command(&ord, &["git", "sync", "--allow-unavailable"]);
    sync_degraded.env("ORD_GIT", &missing_git);
    let degraded_out = sync_degraded.output().unwrap();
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
    let mut save_cmd = ord_command(&ord, &["save", "-m", "offline save"]);
    save_cmd.env("ORD_GIT", &missing_git);
    let save_out = save_cmd.output().unwrap();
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

    let mut sync_fail = probe.command(&ord, &["git", "sync"]);
    sync_fail.env("TEST_GIT_MODE", "unsafe");
    let fail_out = sync_fail.output().unwrap();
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

    let mut sync_degraded = probe.command(&ord, &["git", "sync", "--allow-unavailable"]);
    sync_degraded.env("TEST_GIT_MODE", "unsafe");
    let degraded_out = sync_degraded.output().unwrap();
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
