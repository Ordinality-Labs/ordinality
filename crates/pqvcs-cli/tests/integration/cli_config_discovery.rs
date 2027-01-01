//! CLI integration tests for `ord config path`, `ord config get --local`,
//! layered local `ord config set` validation, and built-in command alias protection.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::path::Path;

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness, TestDir};

#[test]
fn config_path_and_local_get_behave_consistently_inside_and_outside_repos() {
    let ord = OrdHarness::shared("prefs-path-local-get");
    let outside = TestDir::new("prefs-outside-repo");

    // Outside a repository, `config path`, `config path --local`, and
    // `config get --local` all fail with the same NoRepository error and exit code 1.
    for args in [
        &["config", "path"][..],
        &["config", "path", "--local"],
        &["config", "get", "--local", "merge.tool"],
    ] {
        let out = ord.run_in_process_in(outside.path(), args);
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        assert!(
            stderr(&out).contains("not in an ord repository (no .ord directory here or above)"),
            "args={args:?}, stderr={}",
            stderr(&out)
        );
    }

    for args in [
        &["config", "path", "--local", "--json"][..],
        &["config", "get", "--local", "merge.tool", "--json"],
    ] {
        let out = ord.run_in_process_in(outside.path(), args);
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        let err = stderr(&out);
        assert!(err.contains("\"ok\":false"), "args={args:?}, stderr={err}");
        assert!(
            err.contains("not in an ord repository (no .ord directory here or above)"),
            "args={args:?}, stderr={err}"
        );
    }

    // Inside a repository (including from a nested subdirectory), `config path`
    // and `config get --local` resolve the discovered `.ord` directory without
    // falling back to global preferences.
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );
    let nested = ord.work().join("nested").join("dir");
    fs::create_dir_all(&nested).unwrap();

    assert_eq!(
        ord.run_in_process(["config", "set", "--global", "merge.tool", "meld"])
            .status
            .code(),
        Some(0)
    );
    // Global value must not satisfy `config get --local`.
    let missing_local = ord.run_in_process_in(&nested, ["config", "get", "--local", "merge.tool"]);
    assert_eq!(missing_local.status.code(), Some(1));

    // Setting global `merge.tool_cmd` allows `config set --local merge.tool custom`
    // through the layered validation view without double-reading local preferences.
    assert_eq!(
        ord.run_in_process([
            "config",
            "set",
            "--global",
            "merge.tool_cmd",
            "custom-merge $BASE $LOCAL $REMOTE $OUTPUT",
        ])
        .status
        .code(),
        Some(0)
    );
    let set_custom = ord.run_in_process(["config", "set", "--local", "merge.tool", "custom"]);
    assert_eq!(set_custom.status.code(), Some(0), "{}", stderr(&set_custom));

    let local_get = ord.run_in_process_in(&nested, ["config", "get", "--local", "merge.tool"]);
    assert_eq!(local_get.status.code(), Some(0), "{}", stderr(&local_get));
    assert_eq!(stdout(&local_get), "custom\n");

    let local_get_json = ord.run_in_process_in(
        &nested,
        ["config", "get", "--local", "merge.tool", "--json"],
    );
    assert_eq!(
        local_get_json.status.code(),
        Some(0),
        "{}",
        stderr(&local_get_json)
    );
    assert!(
        stdout(&local_get_json).contains(
            "\"key\":\"merge.tool\",\"value\":\"custom\",\"mutable\":true,\"scope\":\"local\""
        ),
        "{}",
        stdout(&local_get_json)
    );

    let expected_repo_dir = fs::canonicalize(ord.work().join(".ord")).unwrap();

    let path_auto = ord.run_in_process_in(&nested, ["config", "path"]);
    assert_eq!(path_auto.status.code(), Some(0), "{}", stderr(&path_auto));
    assert_eq!(
        fs::canonicalize(Path::new(stdout(&path_auto).trim())).unwrap(),
        expected_repo_dir.join("config")
    );

    let path_local = ord.run_in_process_in(&nested, ["config", "path", "--local"]);
    assert_eq!(path_local.status.code(), Some(0), "{}", stderr(&path_local));
    assert_eq!(
        fs::canonicalize(Path::new(stdout(&path_local).trim())).unwrap(),
        expected_repo_dir.join("preferences")
    );

    let path_local_json = ord.run_in_process_in(&nested, ["config", "path", "--local", "--json"]);
    assert_eq!(
        path_local_json.status.code(),
        Some(0),
        "{}",
        stderr(&path_local_json)
    );
    assert!(
        stdout(&path_local_json).contains("\"scope\":\"local\""),
        "{}",
        stdout(&path_local_json)
    );

    // Built-in commands `key`, `gc`, `provenance`, and `redo` cannot be shadowed by aliases.
    for builtin in ["key", "gc", "provenance", "redo"] {
        let shadow = ord.run_in_process([
            "config",
            "set",
            "--global",
            &format!("alias.{builtin}"),
            "status",
        ]);
        assert_eq!(
            shadow.status.code(),
            Some(1),
            "expected alias.{builtin} to be rejected as shadowing a built-in"
        );
    }
}

#[cfg(unix)]
#[test]
fn read_only_config_commands_skip_oplog_while_log_rejects_symlinked_oplog() {
    use std::os::unix::fs::symlink;

    let ord = OrdHarness::shared("config-skips-oplog");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let oplog = ord.work().join(".ord/oplog");
    let target = ord.work().join("real-oplog");
    pqvcs_kernel::atomic_rename::rename_with_retry(&oplog, &target).unwrap();
    symlink(&target, &oplog).unwrap();

    let get = ord.run_in_process(["config", "get", "format", "--json"]);
    assert_eq!(get.status.code(), Some(0), "{}", stderr(&get));
    assert!(stdout(&get).contains("\"value\":1"), "{}", stdout(&get));

    let list = ord.run_in_process(["config", "list", "--json"]);
    assert_eq!(list.status.code(), Some(0), "{}", stderr(&list));
    assert!(stdout(&list).contains("\"format\":1"), "{}", stdout(&list));

    let log = ord.run_in_process(["log"]);
    assert_ne!(
        log.status.code(),
        Some(0),
        "ord log must reject a symlinked .ord/oplog"
    );
}

#[test]
fn read_only_config_commands_succeed_with_missing_or_locked_repo_lock() {
    let ord = OrdHarness::shared("config-lock-free");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Missing `.ord/lock`: read-only config queries must succeed without recreating `.ord/lock`.
    let lock_path = ord.work().join(".ord/lock");
    fs::remove_file(&lock_path).unwrap();
    assert!(!lock_path.exists());

    for args in [
        &["config", "get", "format", "--json"][..],
        &["config", "list", "--local", "--json"],
        &["config", "list", "--json"],
    ] {
        let out = ord.run_in_process(args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "args={args:?}, {}",
            stderr(&out)
        );
    }
    assert!(
        !lock_path.exists(),
        "read-only config commands must not recreate .ord/lock"
    );

    // Exclusive write lock held on `.ord/lock`: read-only config queries must not block,
    // while write commands (`config set`) must still fail with `locked`.
    let held = pqvcs_cli::repo::Repo::open_with_options(
        &ord.work(),
        pqvcs_cli::repo::LockMode::Write,
        Some(std::time::Duration::from_secs(1)),
        Some("writer"),
    )
    .unwrap();

    let get_out = ord.run_in_process([
        "--lock-timeout",
        "30ms",
        "config",
        "get",
        "format",
        "--json",
    ]);
    assert_eq!(get_out.status.code(), Some(0), "{}", stderr(&get_out));
    assert!(
        stdout(&get_out).contains("\"value\":1"),
        "{}",
        stdout(&get_out)
    );

    let list_local = ord.run_in_process([
        "--lock-timeout",
        "30ms",
        "config",
        "list",
        "--local",
        "--json",
    ]);
    assert_eq!(list_local.status.code(), Some(0), "{}", stderr(&list_local));
    assert!(
        stdout(&list_local).contains("\"format\":1"),
        "{}",
        stdout(&list_local)
    );

    let list_auto = ord.run_in_process(["--lock-timeout", "30ms", "config", "list", "--json"]);
    assert_eq!(list_auto.status.code(), Some(0), "{}", stderr(&list_auto));
    assert!(
        stdout(&list_auto).contains("\"format\":1"),
        "{}",
        stdout(&list_auto)
    );

    let set_out = ord.run_in_process([
        "--lock-timeout",
        "30ms",
        "config",
        "set",
        "lock_timeout_ms",
        "1000",
        "--json",
    ]);
    assert_eq!(
        set_out.status.code(),
        Some(1),
        "config set must still block on .ord/lock"
    );
    assert!(
        stderr(&set_out).contains("\"kind\":\"locked\""),
        "{}",
        stderr(&set_out)
    );

    drop(held);
}

#[test]
fn read_only_config_commands_succeed_in_locked_secondary_workspace() {
    let ord = OrdHarness::shared("config-lock-free-secondary");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let ws_dir = TestDir::new("config-lock-free-ws");
    let ws_root = ws_dir.path().join("secondary");
    let add_ws = ord.run_in_process([
        "workspace",
        "add",
        ws_root.to_str().unwrap(),
        "--name",
        "cfg-secondary",
    ]);
    assert_eq!(add_ws.status.code(), Some(0), "{}", stderr(&add_ws));

    let held = pqvcs_cli::repo::Repo::open_with_options(
        &ws_root,
        pqvcs_cli::repo::LockMode::Write,
        Some(std::time::Duration::from_secs(1)),
        Some("ws-writer"),
    )
    .unwrap();

    let get_out = ord.run_in_process_in(
        &ws_root,
        [
            "--lock-timeout",
            "30ms",
            "config",
            "get",
            "format",
            "--json",
        ],
    );
    assert_eq!(get_out.status.code(), Some(0), "{}", stderr(&get_out));
    assert!(
        stdout(&get_out).contains("\"value\":1"),
        "{}",
        stdout(&get_out)
    );

    let list_out = ord.run_in_process_in(
        &ws_root,
        ["--lock-timeout", "30ms", "config", "list", "--json"],
    );
    assert_eq!(list_out.status.code(), Some(0), "{}", stderr(&list_out));
    assert!(
        stdout(&list_out).contains("\"format\":1"),
        "{}",
        stdout(&list_out)
    );

    drop(held);
}
