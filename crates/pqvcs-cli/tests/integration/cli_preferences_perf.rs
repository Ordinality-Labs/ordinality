//! Regression tests ensuring `ord config path`, `ord config set`, `ord log --ops`,
//! and `ord log -r` avoid redundant repository locks and preference reloads.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness, TestDir};

fn canonicalize_entry(path: &Path) -> PathBuf {
    assert!(
        path.is_absolute(),
        "expected absolute path, got {}",
        path.display()
    );
    let parent = fs::canonicalize(path.parent().expect("path has parent")).unwrap();
    parent.join(path.file_name().expect("path has file name"))
}

#[test]
fn config_path_skips_repo_lock_and_config_parse() {
    use pqvcs_cli::repo::{LockMode, Repo, LOCK_WAIT_ENV};

    let ord = OrdHarness::shared("prefs-path-locked");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    // Hold an exclusive write lock on `.ord/lock` so any `Repo::open` would fail
    // immediately with `LOCK_WAIT_ENV=0`.
    let _write_lock = Repo::open(&ord.work(), LockMode::Write).unwrap();

    let expected_repo_dir = fs::canonicalize(ord.work().join(".ord")).unwrap();
    let expected_repo_config = expected_repo_dir.join("config");
    let expected_local_prefs = expected_repo_dir.join("preferences");

    let auto_out = ord.run_in_process_with_env(
        &ord.work(),
        ["config", "path"],
        &[(LOCK_WAIT_ENV, Some(OsStr::new("0")))],
    );
    assert_eq!(auto_out.status.code(), Some(0), "{}", stderr(&auto_out));
    assert_eq!(
        canonicalize_entry(Path::new(stdout(&auto_out).trim())),
        expected_repo_config
    );

    let auto_json_out = ord.run_in_process_with_env(
        &ord.work(),
        ["config", "path", "--json"],
        &[(LOCK_WAIT_ENV, Some(OsStr::new("0")))],
    );
    assert_eq!(
        auto_json_out.status.code(),
        Some(0),
        "{}",
        stderr(&auto_json_out)
    );
    assert!(
        stdout(&auto_json_out).contains("\"command\":\"config path\",\"ok\":true")
            && stdout(&auto_json_out).contains("\"scope\":\"repo\""),
        "{}",
        stdout(&auto_json_out)
    );

    let local_out = ord.run_in_process_with_env(
        &ord.work(),
        ["config", "path", "--local"],
        &[(LOCK_WAIT_ENV, Some(OsStr::new("0")))],
    );
    assert_eq!(local_out.status.code(), Some(0), "{}", stderr(&local_out));
    assert_eq!(
        canonicalize_entry(Path::new(stdout(&local_out).trim())),
        expected_local_prefs
    );

    let local_json_out = ord.run_in_process_with_env(
        &ord.work(),
        ["config", "path", "--local", "--json"],
        &[(LOCK_WAIT_ENV, Some(OsStr::new("0")))],
    );
    assert_eq!(
        local_json_out.status.code(),
        Some(0),
        "{}",
        stderr(&local_json_out)
    );
    assert!(
        stdout(&local_json_out).contains("\"command\":\"config path\",\"ok\":true")
            && stdout(&local_json_out).contains("\"scope\":\"local\""),
        "{}",
        stdout(&local_json_out)
    );

    // Outside a repository, `ord config path` still fails with NoRepository.
    let outside = TestDir::new("prefs-path-outside");
    let outside_auto = ord.run_in_process_in(outside.path(), ["config", "path"]);
    assert_ne!(outside_auto.status.code(), Some(0));
    let outside_local = ord.run_in_process_in(outside.path(), ["config", "path", "--local"]);
    assert_ne!(outside_local.status.code(), Some(0));
}

#[test]
fn local_merge_tool_set_reuses_local_prefs_and_falls_back_to_global() {
    let ord = OrdHarness::shared("prefs-merge-tool-fallback");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    // Setting `merge.tool = custom` without any `merge.tool_cmd` fails.
    let fail_custom = ord.run_in_process(["config", "set", "--local", "merge.tool", "custom"]);
    assert_ne!(fail_custom.status.code(), Some(0));

    // Defining `merge.tool_cmd` globally allows local `merge.tool = custom`.
    let set_global_cmd = ord.run_in_process([
        "config",
        "set",
        "--global",
        "merge.tool_cmd",
        "mymerge {base} {local} {remote} {output}",
    ]);
    assert_eq!(
        set_global_cmd.status.code(),
        Some(0),
        "{}",
        stderr(&set_global_cmd)
    );
    let set_local_custom = ord.run_in_process(["config", "set", "--local", "merge.tool", "custom"]);
    assert_eq!(
        set_local_custom.status.code(),
        Some(0),
        "{}",
        stderr(&set_local_custom)
    );

    // Clear local `merge.tool` and global `merge.tool_cmd`, then define local `merge.tool_cmd`.
    assert_eq!(
        ord.run_in_process(["config", "unset", "--local", "merge.tool"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["config", "unset", "--global", "merge.tool_cmd"])
            .status
            .code(),
        Some(0)
    );
    let set_local_cmd = ord.run_in_process([
        "config",
        "set",
        "--local",
        "merge.tool_cmd",
        "localmerge {base} {local} {remote} {output}",
    ]);
    assert_eq!(
        set_local_cmd.status.code(),
        Some(0),
        "{}",
        stderr(&set_local_cmd)
    );

    // Corrupt global preferences; local `merge.tool = custom` and unrelated local
    // preference keys must still succeed without reading global preferences.
    let global_prefs = ord.dir().join("config-home").join("preferences");
    fs::write(&global_prefs, "corrupt line without equals\n").unwrap();

    let set_local_custom_again =
        ord.run_in_process(["config", "set", "--local", "merge.tool", "custom"]);
    assert_eq!(
        set_local_custom_again.status.code(),
        Some(0),
        "{}",
        stderr(&set_local_custom_again)
    );
    let set_local_editor = ord.run_in_process(["config", "set", "--local", "core.editor", "vim"]);
    assert_eq!(
        set_local_editor.status.code(),
        Some(0),
        "{}",
        stderr(&set_local_editor)
    );
}

#[test]
fn log_ops_skips_preferences_and_log_revset_uses_preloaded_aliases() {
    let ord = OrdHarness::shared("log-prefs-lazy");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
    let save1 = ord.run_in_process(["save", "-m", "first commit"]);
    assert_eq!(save1.status.code(), Some(0), "{}", stderr(&save1));
    fs::write(ord.work().join("b.txt"), b"world\n").unwrap();
    let save2 = ord.run_in_process(["save", "-m", "second commit"]);
    assert_eq!(save2.status.code(), Some(0), "{}", stderr(&save2));

    let set_alias = ord.run_in_process([
        "config",
        "set",
        "--local",
        "revset-alias.first",
        "description(\"first commit\")",
    ]);
    assert_eq!(set_alias.status.code(), Some(0), "{}", stderr(&set_alias));

    let by_alias_out = ord.run_in_process(["log", "--no-graph", "-r", "first"]);
    assert_eq!(
        by_alias_out.status.code(),
        Some(0),
        "{}",
        stderr(&by_alias_out)
    );
    let by_alias: Vec<String> = stdout(&by_alias_out).lines().map(str::to_owned).collect();
    assert_eq!(by_alias.len(), 1, "{by_alias:?}");
    assert!(by_alias[0].contains("first commit"), "{by_alias:?}");

    let all_with_alias_out = ord.run_in_process(["log", "--no-graph", "--all", "-r", "first"]);
    assert_eq!(
        all_with_alias_out.status.code(),
        Some(0),
        "{}",
        stderr(&all_with_alias_out)
    );
    let all_with_alias: Vec<String> = stdout(&all_with_alias_out)
        .lines()
        .map(str::to_owned)
        .collect();
    assert!(
        all_with_alias.iter().any(|l| l.contains("first commit")),
        "{all_with_alias:?}"
    );

    // Corrupt both local and global preferences files; `ord log -r @` fails when
    // loading preferences, while `ord log --ops` skips preference I/O and succeeds.
    fs::write(
        ord.work().join(".ord").join("preferences"),
        "invalid pref syntax\n",
    )
    .unwrap();
    let global_dir = ord.dir().join("config-home");
    fs::create_dir_all(&global_dir).unwrap();
    fs::write(global_dir.join("preferences"), "invalid pref syntax\n").unwrap();

    let rev_log_fail = ord.run_in_process(["log", "-r", "@"]);
    assert!(!rev_log_fail.status.success());

    let ops_res = ord.run_in_process(["log", "--ops"]);
    assert_eq!(ops_res.status.code(), Some(0), "{}", stderr(&ops_res));
    let ops_out: Vec<String> = stdout(&ops_res).lines().map(str::to_owned).collect();
    assert!(ops_out.iter().any(|l| l.contains("save")), "{ops_out:?}");
    assert!(ops_out.iter().any(|l| l.contains("init")), "{ops_out:?}");
}
