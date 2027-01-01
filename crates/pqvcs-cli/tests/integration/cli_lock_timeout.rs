//! Integration tests for `lock_timeout_ms` configuration and `--lock-timeout`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::path::Path;

use pqvcs_cli::repo::Config;

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn assert_no_config_temps(repo_root: &Path) {
    let temps: Vec<_> = fs::read_dir(repo_root.join(".ord"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("config.tmp-"))
        .collect();
    assert!(temps.is_empty(), "stray config temp files: {temps:?}");
}

#[test]
fn config_lock_timeout_ms_get_set_list_and_unset() {
    let ord = OrdHarness::shared("cfg-lock-timeout");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    let get_default = ord.run_in_process(["config", "get", "lock_timeout_ms", "--json"]);
    assert_eq!(
        get_default.status.code(),
        Some(0),
        "{}",
        stderr(&get_default)
    );
    assert!(
        stdout(&get_default).contains("\"value\":null"),
        "{}",
        stdout(&get_default)
    );

    let set_out = ord.run_in_process(["config", "set", "lock_timeout_ms", "2500"]);
    assert_eq!(set_out.status.code(), Some(0), "{}", stderr(&set_out));
    assert_eq!(stdout(&set_out), "lock_timeout_ms = 2500\n");

    let list_json = ord.run_in_process(["config", "list", "--local", "--json"]);
    assert_eq!(list_json.status.code(), Some(0), "{}", stderr(&list_json));
    assert!(
        stdout(&list_json).contains("\"lock_timeout_ms\":2500"),
        "{}",
        stdout(&list_json)
    );

    let bad = ord.run_in_process(["config", "set", "lock_timeout_ms", "abc"]);
    assert_eq!(bad.status.code(), Some(1));

    let unset_out = ord.run_in_process(["config", "unset", "lock_timeout_ms", "--json"]);
    assert_eq!(unset_out.status.code(), Some(0), "{}", stderr(&unset_out));
    assert!(
        stdout(&unset_out).contains("\"value\":null"),
        "{}",
        stdout(&unset_out)
    );

    let disk = fs::read(ord.work().join(".ord/config")).unwrap();
    let parsed = Config::parse(&disk).unwrap();
    assert_eq!(parsed.lock_timeout_ms, None);
    assert_no_config_temps(&ord.work());
}

#[test]
fn lock_timeout_flag_reports_escaped_holder_diagnostics_and_stable_json_kind() {
    let ord = OrdHarness::shared("cli-lock-timeout");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    let held = pqvcs_cli::repo::Repo::open_with_options(
        &ord.work(),
        pqvcs_cli::repo::LockMode::Write,
        Some(std::time::Duration::from_secs(1)),
        Some("save\x1b[31m"),
    )
    .unwrap();

    let human = ord.run(["--lock-timeout", "30ms", "status"]);
    assert_eq!(human.status.code(), Some(1));
    let err_text = stderr(&human);
    assert!(
        err_text.contains("the repository is locked by another ord process"),
        "{err_text}"
    );
    assert!(
        err_text.contains(&format!("pid {}", std::process::id())),
        "{err_text}"
    );
    assert!(err_text.contains("command 'save\\x1b[31m'"), "{err_text}");
    assert!(!err_text.contains('\x1b'), "{err_text}");

    let json_out = ord.run(["--lock-timeout=30ms", "status", "--json"]);
    assert_eq!(json_out.status.code(), Some(1));
    let json_err = stderr(&json_out);
    assert!(json_err.contains("\"kind\":\"locked\""), "{json_err}");

    drop(held);
}
