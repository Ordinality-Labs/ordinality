//! Integration tests for delayed lock wait notices, sibling `.ord/lock.owner`
//! holder metadata, rich `CliError::Locked` diagnostics, `--lock-timeout`, and
//! `ORD_LOCK_TIMEOUT`.

use std::fs;
use std::time::{Duration, Instant};

use pqvcs_cli::repo::{
    read_lock_owner, LockMode, LockOptions, Repo, LOCK_OWNER_FILE, LOCK_TIMEOUT_ENV, LOCK_WAIT_ENV,
};

use crate::common::{stderr, stdout, OrdHarness};

fn init_repo(name: &str) -> OrdHarness {
    let ord = OrdHarness::shared(name);
    let out = ord.run(["init", "--no-git"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    ord
}

#[test]
fn contending_text_command_emits_one_wait_notice_after_grace_period_and_completes() {
    let ord = init_repo("lock-wait-notice-success");
    let work = ord.work();
    let holder_opts = LockOptions {
        timeout: Some(Duration::from_secs(5)),
        suppress_wait_notice: true,
        command_name: Some("save".to_owned()),
    };
    let holder = Repo::open_with_options(&work, LockMode::Write, &holder_opts).unwrap();
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(1350));
        drop(holder);
    });

    let out = ord.run(["--lock-timeout", "5s", "log"]);
    releaser.join().unwrap();

    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let err = stderr(&out);
    let lines: Vec<&str> = err.lines().collect();
    assert_eq!(lines.len(), 1, "expected exactly one wait notice: {err:?}");
    let line = lines[0];
    assert!(line.contains("waiting for repository read lock"), "{line}");
    assert!(
        line.contains(&format!("PID {}", std::process::id())),
        "{line}"
    );
    assert!(line.contains("command 'save'"), "{line}");
}

#[test]
fn contending_text_command_times_out_with_rich_diagnostic_and_recovery_guidance() {
    let ord = init_repo("lock-timeout-rich-error");
    let work = ord.work();
    let holder_opts = LockOptions {
        timeout: Some(Duration::from_secs(5)),
        suppress_wait_notice: true,
        command_name: Some("save".to_owned()),
    };
    let _holder = Repo::open_with_options(&work, LockMode::Write, &holder_opts).unwrap();

    let out = ord
        .command(["--lock-timeout", "200ms", "status"])
        .env_remove(LOCK_WAIT_ENV)
        .env_remove(LOCK_TIMEOUT_ENV)
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "{}", stdout(&out));
    let err = stderr(&out);
    let lines: Vec<&str> = err.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "short timeout must not emit a wait notice before the error: {err:?}"
    );
    let line = lines[0];
    assert!(line.contains("the repository is locked"), "{line}");
    assert!(line.contains("lock"), "{line}");
    assert!(line.contains("write lock"), "{line}");
    assert!(
        line.contains(&format!("PID {}", std::process::id())),
        "{line}"
    );
    assert!(line.contains("command 'save'"), "{line}");
    assert!(line.contains("--lock-timeout"), "{line}");
    assert!(line.contains("ORD_LOCK_TIMEOUT"), "{line}");
    assert!(!line.contains("waiting for repository"), "{line}");
}

#[test]
fn contending_json_command_suppresses_wait_notice_on_timeout_and_success() {
    let ord = init_repo("lock-json-clean-stderr");
    let work = ord.work();
    let holder_opts = LockOptions {
        timeout: Some(Duration::from_secs(5)),
        suppress_wait_notice: true,
        command_name: Some("save".to_owned()),
    };

    // Timeout past the 1s grace period: zero wait notices, single JSON error envelope.
    {
        let _holder = Repo::open_with_options(&work, LockMode::Write, &holder_opts).unwrap();
        let out = ord
            .command(["--lock-timeout", "1200ms", "verify", "--json"])
            .env_remove(LOCK_WAIT_ENV)
            .env_remove(LOCK_TIMEOUT_ENV)
            .output()
            .unwrap();

        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty(), "{}", stdout(&out));
        let err = stderr(&out);
        let lines: Vec<&str> = err.lines().collect();
        assert_eq!(
            lines.len(),
            1,
            "JSON mode must emit only the single error envelope: {err:?}"
        );
        let line = lines[0];
        assert!(
            line.starts_with(
                "{\"schema\":\"ordinality.cli.v1\",\"command\":\"verify\",\"ok\":false,\"error\":{"
            ),
            "{line}"
        );
        assert!(line.contains("\"kind\":\"locked\""), "{line}");
        assert!(line.contains("\"lock_path\":\""), "{line}");
        assert!(line.contains("\"requested_mode\":\"read\""), "{line}");
        assert!(line.contains("\"waited_ms\":"), "{line}");
        assert!(
            line.contains(&format!(
                "\"holder\":{{\"pid\":{},\"command\":\"save\",\"mode\":\"write\",\"started_at\":\"",
                std::process::id()
            )),
            "{line}"
        );
        assert!(!line.contains("waiting for repository"), "{line}");
    }

    // Contention past 1s that clears in time: empty stderr on --json success.
    {
        let holder = Repo::open_with_options(&work, LockMode::Write, &holder_opts).unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1250));
            drop(holder);
        });
        let out = ord
            .command(["--lock-timeout", "5s", "verify", "--json"])
            .env_remove(LOCK_WAIT_ENV)
            .env_remove(LOCK_TIMEOUT_ENV)
            .output()
            .unwrap();
        releaser.join().unwrap();

        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert!(
            out.stderr.is_empty(),
            "successful --json run must write zero bytes to stderr: {}",
            stderr(&out)
        );
        assert!(
            stdout(&out).starts_with(
                "{\"schema\":\"ordinality.cli.v1\",\"command\":\"verify\",\"ok\":true,"
            ),
            "{}",
            stdout(&out)
        );
    }
}

#[test]
fn lock_timeout_flag_and_env_override_default_and_reject_invalid_values() {
    let ord = init_repo("lock-timeout-controls");
    let work = ord.work();
    let _holder = Repo::open(&work, LockMode::Write).unwrap();

    // --lock-timeout 0s fails immediately without ORD_TEST_LOCK_WAIT_MS.
    let started = Instant::now();
    let out = ord
        .command(["--lock-timeout", "0s", "log"])
        .env_remove(LOCK_WAIT_ENV)
        .env_remove(LOCK_TIMEOUT_ENV)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(started.elapsed() < Duration::from_secs(3));

    // ORD_LOCK_TIMEOUT=200ms overrides default without ORD_TEST_LOCK_WAIT_MS.
    let started = Instant::now();
    let out = ord
        .command(["log"])
        .env_remove(LOCK_WAIT_ENV)
        .env(LOCK_TIMEOUT_ENV, "200ms")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(started.elapsed() >= Duration::from_millis(180));
    assert!(started.elapsed() < Duration::from_secs(3));

    // --lock-timeout takes precedence over ORD_LOCK_TIMEOUT.
    let started = Instant::now();
    let out = ord
        .command(["--lock-timeout", "0s", "log"])
        .env_remove(LOCK_WAIT_ENV)
        .env(LOCK_TIMEOUT_ENV, "30s")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(started.elapsed() < Duration::from_secs(3));

    // Invalid --lock-timeout exits 2 (usage error).
    let bad_flag = ord.run(["--lock-timeout", "bogus", "log"]);
    assert_eq!(bad_flag.status.code(), Some(2));

    // Invalid ORD_LOCK_TIMEOUT exits 1 with a clear diagnostic.
    let bad_env = ord
        .command(["log"])
        .env(LOCK_TIMEOUT_ENV, "bogus")
        .output()
        .unwrap();
    assert_eq!(bad_env.status.code(), Some(1));
    assert!(
        stderr(&bad_env).contains("invalid lock timeout 'bogus'"),
        "{}",
        stderr(&bad_env)
    );

    // Invalid ORD_LOCK_TIMEOUT in --json mode emits one valid JSON error envelope.
    let bad_env_json = ord
        .command(["verify", "--json"])
        .env(LOCK_TIMEOUT_ENV, "bogus")
        .output()
        .unwrap();
    assert_eq!(bad_env_json.status.code(), Some(1));
    assert!(bad_env_json.stdout.is_empty());
    let json_err = stderr(&bad_env_json);
    assert!(
        json_err.contains("\"kind\":\"invalid_lock_timeout\""),
        "{json_err}"
    );
}

#[test]
fn lock_owner_sibling_file_lifecycle_and_resilience() {
    let ord = init_repo("lock-owner-lifecycle");
    let work = ord.work();
    let ord_dir = work.join(".ord");
    let lock_file = ord_dir.join("lock");
    let owner_file = ord_dir.join(LOCK_OWNER_FILE);

    // Sibling file is created on write lock, OS lock file stays 0 bytes, and owner file is removed on drop.
    {
        let opts = LockOptions {
            timeout: Some(Duration::from_secs(1)),
            suppress_wait_notice: true,
            command_name: Some("status".to_owned()),
        };
        let _holder = Repo::open_with_options(&work, LockMode::Write, &opts).unwrap();
        assert_eq!(fs::metadata(&lock_file).unwrap().len(), 0);
        let holder = read_lock_owner(&ord_dir).expect("lock.owner should exist while held");
        assert_eq!(holder.pid, std::process::id());
        assert_eq!(holder.command, "status");
        assert_eq!(holder.mode, "write");

        // Removing lock.owner while the OS lock is held must NOT break mutual exclusion.
        fs::remove_file(&owner_file).unwrap();
        let out = ord
            .command(["--lock-timeout", "0s", "log"])
            .env_remove(LOCK_WAIT_ENV)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr(&out).contains("holder details unavailable"),
            "{}",
            stderr(&out)
        );
    }
    assert!(!owner_file.exists());

    // Stale lock.owner when no OS lock is held must not block commands.
    fs::write(
        &owner_file,
        "pid = 999999\ncommand = stale-cmd\nmode = write\nstarted_at = 2020-01-01T00:00:00Z\n",
    )
    .unwrap();
    let out = ord.run(["status"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        !owner_file.exists(),
        "stale lock.owner should be replaced and cleaned up when ord status finishes"
    );
}
