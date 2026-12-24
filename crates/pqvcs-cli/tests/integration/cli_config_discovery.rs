//! CLI integration tests for `ord config path`, `ord config get --local`,
//! layered local `ord config set` validation, and built-in command alias protection.

use std::fs;
use std::path::Path;

use pqvcs_cli_test_support::common::{stderr, stdout, OrdHarness, TestDir};

#[test]
fn config_path_and_local_get_behave_consistently_inside_and_outside_repos() {
    let ord = OrdHarness::new("prefs-path-local-get");
    let outside = TestDir::new("prefs-outside-repo");

    // Outside a repository, `config path`, `config path --local`, and
    // `config get --local` all fail with the same NoRepository error and exit code 1.
    for args in [
        &["config", "path"][..],
        &["config", "path", "--local"],
        &["config", "get", "--local", "merge.tool"],
    ] {
        let out = ord.command_in(outside.path(), args).output().unwrap();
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
        let out = ord.command_in(outside.path(), args).output().unwrap();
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
    assert_eq!(ord.run(["init", "--no-git"]).status.code(), Some(0));
    let nested = ord.work().join("nested").join("dir");
    fs::create_dir_all(&nested).unwrap();

    assert_eq!(
        ord.run(["config", "set", "--global", "merge.tool", "meld"])
            .status
            .code(),
        Some(0)
    );
    // Global value must not satisfy `config get --local`.
    let missing_local = ord
        .command_in(&nested, ["config", "get", "--local", "merge.tool"])
        .output()
        .unwrap();
    assert_eq!(missing_local.status.code(), Some(1));

    // Setting global `merge.tool_cmd` allows `config set --local merge.tool custom`
    // through the layered validation view without double-reading local preferences.
    assert_eq!(
        ord.run([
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
    let set_custom = ord.run(["config", "set", "--local", "merge.tool", "custom"]);
    assert_eq!(set_custom.status.code(), Some(0), "{}", stderr(&set_custom));

    let local_get = ord
        .command_in(&nested, ["config", "get", "--local", "merge.tool"])
        .output()
        .unwrap();
    assert_eq!(local_get.status.code(), Some(0), "{}", stderr(&local_get));
    assert_eq!(stdout(&local_get), "custom\n");

    let local_get_json = ord
        .command_in(
            &nested,
            ["config", "get", "--local", "merge.tool", "--json"],
        )
        .output()
        .unwrap();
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

    let path_auto = ord
        .command_in(&nested, ["config", "path"])
        .output()
        .unwrap();
    assert_eq!(path_auto.status.code(), Some(0), "{}", stderr(&path_auto));
    assert_eq!(
        fs::canonicalize(Path::new(stdout(&path_auto).trim())).unwrap(),
        expected_repo_dir.join("config")
    );

    let path_local = ord
        .command_in(&nested, ["config", "path", "--local"])
        .output()
        .unwrap();
    assert_eq!(path_local.status.code(), Some(0), "{}", stderr(&path_local));
    assert_eq!(
        fs::canonicalize(Path::new(stdout(&path_local).trim())).unwrap(),
        expected_repo_dir.join("preferences")
    );

    let path_local_json = ord
        .command_in(&nested, ["config", "path", "--local", "--json"])
        .output()
        .unwrap();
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
        let shadow = ord.run([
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
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let oplog = ord.work().join(".ord/oplog");
    let target = ord.work().join("real-oplog");
    pqvcs_kernel::atomic_rename::rename_with_retry(&oplog, &target).unwrap();
    symlink(&target, &oplog).unwrap();

    let get = ord.run(["config", "get", "format", "--json"]);
    assert_eq!(get.status.code(), Some(0), "{}", stderr(&get));
    assert!(stdout(&get).contains("\"value\":1"), "{}", stdout(&get));

    let list = ord.run(["config", "list", "--json"]);
    assert_eq!(list.status.code(), Some(0), "{}", stderr(&list));
    assert!(stdout(&list).contains("\"format\":1"), "{}", stdout(&list));

    let log = ord.run(["log"]);
    assert_ne!(
        log.status.code(),
        Some(0),
        "ord log must reject a symlinked .ord/oplog"
    );
}
