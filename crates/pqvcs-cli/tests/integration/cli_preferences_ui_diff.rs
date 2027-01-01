//! CLI integration tests for `ui.*` and `diff.*` user preferences and styled
//! `ord config list` output.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::ffi::OsStr;
use std::fs;

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness, TestDir};

#[test]
fn ui_and_diff_preferences_validation_precedence_and_styled_config_list() {
    let ord = OrdHarness::shared("prefs-ui-diff-styled-list");
    let config_home = TestDir::new("prefs-ui-diff-home");
    let config_home_str = config_home.path().to_str().unwrap();

    let run_cfg = |args: &[&str]| {
        ord.run_in_process_with_env(
            &ord.work(),
            args,
            &[
                ("ORD_CONFIG_HOME", Some(OsStr::new(config_home_str))),
                ("NO_COLOR", None),
                ("TERM", None),
                ("CLICOLOR_FORCE", None),
                ("ORD_PAGER", None),
                ("PAGER", None),
                ("ORD_DIFFTOOL", None),
            ],
        )
    };

    assert_eq!(run_cfg(&["init", "--no-git"]).status.code(), Some(0));

    // Built-in defaults via `ord config get`.
    for (key, expected) in [
        ("ui.color", "auto"),
        ("ui.pager", "auto"),
        ("ui.time", "auto"),
        ("diff.context", "3"),
    ] {
        let out = run_cfg(&["config", "get", key]);
        assert_eq!(out.status.code(), Some(0), "{key}: {}", stderr(&out));
        assert_eq!(stdout(&out).trim(), expected, "{key}");
    }

    // Strict validation rejects invalid values for all new keys.
    for (key, bad_val) in [
        ("ui.color", "rainbow"),
        ("ui.pager", "   "),
        ("ui.pager", "less 'unterminated"),
        ("ui.time", "epoch"),
        ("diff.context", "-1"),
        ("diff.context", "abc"),
        ("diff.tool", "nonexistent-tool"),
        ("diff.tool", "custom"),
        ("diff.tool_cmd", "   "),
    ] {
        let out = run_cfg(&["config", "set", "--global", key, bad_val]);
        assert_ne!(
            out.status.code(),
            Some(0),
            "expected {key}={bad_val:?} to fail"
        );
    }

    // Set global and local preferences, including additive deny_paths to test `[merged]`.
    for args in [
        &["config", "set", "--global", "ui.color", "always"][..],
        &["config", "set", "--global", "ui.pager", "never"][..],
        &["config", "set", "--global", "ui.time", "relative"][..],
        &["config", "set", "--global", "diff.context", "5"][..],
        &["config", "set", "--global", "agent.deny_paths", ".env*"][..],
        &["config", "set", "--local", "agent.deny_paths", "Cargo.lock"][..],
        &["config", "set", "--local", "user.name", "Local User"][..],
    ] {
        let out = run_cfg(args);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", stderr(&out));
    }

    // Fast-path `ord config list` honors `ui.color = always` and emits styled output with scope tags.
    let styled_list = run_cfg(&["config", "list"]);
    assert_eq!(
        styled_list.status.code(),
        Some(0),
        "{}",
        stderr(&styled_list)
    );
    let styled_out = stdout(&styled_list);
    assert!(
        styled_out.as_bytes().contains(&0x1b),
        "expected ANSI escapes with ui.color = always:\n{styled_out}"
    );
    assert!(styled_out.contains("[repo]"), "{styled_out}");
    assert!(styled_out.contains("[global]"), "{styled_out}");
    assert!(styled_out.contains("[local]"), "{styled_out}");
    assert!(styled_out.contains("[merged]"), "{styled_out}");

    // `--color never` and `NO_COLOR=1` override `ui.color = always` and emit plain `key = value` without scope tags.
    let plain_flag = run_cfg(&["config", "list", "--color", "never"]);
    assert_eq!(plain_flag.status.code(), Some(0), "{}", stderr(&plain_flag));
    let plain_out = stdout(&plain_flag);
    assert!(
        !plain_out.as_bytes().contains(&0x1b),
        "expected zero ANSI bytes with --color never:\n{plain_out}"
    );
    assert!(plain_out.contains("ui.color = always\n"), "{plain_out}");
    assert!(!plain_out.contains("[global]"), "{plain_out}");

    let no_color_out = ord.run_in_process_with_env(
        &ord.work(),
        ["config", "list"],
        &[
            ("ORD_CONFIG_HOME", Some(OsStr::new(config_home_str))),
            ("NO_COLOR", Some(OsStr::new("1"))),
            ("TERM", None),
            ("CLICOLOR_FORCE", None),
        ],
    );
    assert_eq!(no_color_out.status.code(), Some(0));
    assert!(
        !stdout(&no_color_out).as_bytes().contains(&0x1b),
        "NO_COLOR=1 must override ui.color = always"
    );

    // `--json` forces plain uncolored JSON regardless of `ui.color = always`.
    let json_list = run_cfg(&["config", "list", "--json"]);
    assert_eq!(json_list.status.code(), Some(0), "{}", stderr(&json_list));
    let json_out = stdout(&json_list);
    assert!(!json_out.as_bytes().contains(&0x1b), "{json_out}");
    assert!(
        json_out.contains("\"schema\":\"ordinality.cli.v1\""),
        "{json_out}"
    );
    assert!(json_out.contains("\"key\":\"ui.color\""), "{json_out}");

    // Local `ui.color = never` overrides global `ui.color = always`.
    assert_eq!(
        run_cfg(&["config", "set", "--local", "ui.color", "never"])
            .status
            .code(),
        Some(0)
    );
    let local_never = run_cfg(&["config", "list"]);
    assert_eq!(local_never.status.code(), Some(0));
    assert!(
        !stdout(&local_never).as_bytes().contains(&0x1b),
        "local ui.color = never must override global ui.color = always"
    );

    // `CLICOLOR_FORCE=1` overrides local `ui.color = never`.
    let forced_out = ord.run_in_process_with_env(
        &ord.work(),
        ["config", "list"],
        &[
            ("ORD_CONFIG_HOME", Some(OsStr::new(config_home_str))),
            ("CLICOLOR_FORCE", Some(OsStr::new("1"))),
            ("NO_COLOR", None),
            ("TERM", None),
        ],
    );
    assert_eq!(forced_out.status.code(), Some(0));
    assert!(
        stdout(&forced_out).as_bytes().contains(&0x1b),
        "CLICOLOR_FORCE=1 must override ui.color = never"
    );

    // `ui.time = relative` formats timestamps relatively in `ord log` when `--time` is omitted; `--time utc` overrides it.
    fs::write(ord.work().join("notes.txt"), "line1\n").unwrap();
    assert_eq!(run_cfg(&["save", "-m", "first"]).status.code(), Some(0));
    let log_rel = run_cfg(&["log", "-n", "1"]);
    assert_eq!(log_rel.status.code(), Some(0), "{}", stderr(&log_rel));
    assert!(
        stdout(&log_rel).contains("just now") || stdout(&log_rel).contains("ago"),
        "expected relative time from ui.time = relative:\n{}",
        stdout(&log_rel)
    );
    let log_utc = run_cfg(&["log", "-n", "1", "--time", "utc"]);
    assert_eq!(log_utc.status.code(), Some(0), "{}", stderr(&log_utc));
    assert!(
        stdout(&log_utc).contains("T") && stdout(&log_utc).contains("Z"),
        "expected UTC timestamp with --time utc:\n{}",
        stdout(&log_utc)
    );

    // `diff.context = 5` applies to `diff`, `show`, `range-diff`, and `shelve show`; `-U 1` overrides it.
    let initial: String = (1..=15).map(|i| format!("line-{i:02}\n")).collect();
    fs::write(ord.work().join("big.txt"), &initial).unwrap();
    assert_eq!(run_cfg(&["save", "-m", "base"]).status.code(), Some(0));

    let edited = initial.replace("line-08\n", "line-08-edited\n");
    fs::write(ord.work().join("big.txt"), &edited).unwrap();

    // `ord diff` with `diff.context = 5` shows 5 lines of context (`line-03` .. `line-13`).
    let diff_pref = run_cfg(&["diff"]);
    assert_eq!(diff_pref.status.code(), Some(0), "{}", stderr(&diff_pref));
    let diff_pref_out = stdout(&diff_pref);
    assert!(diff_pref_out.contains(" line-03\n"), "{diff_pref_out}");
    assert!(diff_pref_out.contains(" line-13\n"), "{diff_pref_out}");
    assert!(!diff_pref_out.contains(" line-02\n"), "{diff_pref_out}");

    // `-U 1` overrides `diff.context = 5`.
    let diff_u1 = run_cfg(&["diff", "-U", "1"]);
    assert_eq!(diff_u1.status.code(), Some(0), "{}", stderr(&diff_u1));
    let diff_u1_out = stdout(&diff_u1);
    assert!(diff_u1_out.contains(" line-07\n"), "{diff_u1_out}");
    assert!(!diff_u1_out.contains(" line-03\n"), "{diff_u1_out}");

    // `ord show` respects `diff.context = 5` and `-U 1`.
    let show_pref = run_cfg(&["show"]);
    assert_eq!(show_pref.status.code(), Some(0), "{}", stderr(&show_pref));
    assert!(
        stdout(&show_pref).contains(" line-03\n"),
        "{}",
        stdout(&show_pref)
    );
    let show_u1 = run_cfg(&["show", "-U", "1"]);
    assert_eq!(show_u1.status.code(), Some(0), "{}", stderr(&show_u1));
    assert!(
        !stdout(&show_u1).contains(" line-03\n"),
        "{}",
        stdout(&show_u1)
    );

    // `ord shelve show` respects `diff.context = 5` and `-U 1`.
    assert_eq!(
        run_cfg(&["shelve", "push", "ctx-test"]).status.code(),
        Some(0)
    );
    let shelve_pref = run_cfg(&["shelve", "show", "ctx-test"]);
    assert_eq!(
        shelve_pref.status.code(),
        Some(0),
        "{}",
        stderr(&shelve_pref)
    );
    assert!(
        stdout(&shelve_pref).contains(" line-03\n"),
        "{}",
        stdout(&shelve_pref)
    );
    let shelve_u1 = run_cfg(&["shelve", "show", "ctx-test", "-U", "1"]);
    assert_eq!(shelve_u1.status.code(), Some(0), "{}", stderr(&shelve_u1));
    assert!(
        !stdout(&shelve_u1).contains(" line-03\n"),
        "{}",
        stdout(&shelve_u1)
    );
    assert_eq!(
        run_cfg(&["shelve", "pop", "ctx-test"]).status.code(),
        Some(0)
    );

    // `ord range-diff` respects `diff.context = 5` and `-U 1`.
    assert_eq!(run_cfg(&["save", "-m", "edit-v1"]).status.code(), Some(0));
    let edited_v2 = initial.replace("line-08\n", "line-08-edited-v2\n");
    fs::write(ord.work().join("big.txt"), &edited_v2).unwrap();
    assert_eq!(
        run_cfg(&["squash", "--from", "@", "--into", "@-"])
            .status
            .code(),
        Some(0)
    );
    let rd_pref = run_cfg(&["range-diff", "-r", "@-"]);
    assert_eq!(rd_pref.status.code(), Some(0), "{}", stderr(&rd_pref));
    assert!(
        stdout(&rd_pref).contains("line-04") && stdout(&rd_pref).contains("line-13"),
        "expected 5-line context in range-diff:\n{}",
        stdout(&rd_pref)
    );
    let rd_u1 = run_cfg(&["range-diff", "-r", "@-", "-U", "1"]);
    assert_eq!(rd_u1.status.code(), Some(0), "{}", stderr(&rd_u1));
    assert!(
        !stdout(&rd_u1).contains("line-04") && !stdout(&rd_u1).contains("line-13"),
        "expected -U 1 to override diff.context in range-diff:\n{}",
        stdout(&rd_u1)
    );

    // Unset works in global and local scopes.
    assert_eq!(
        run_cfg(&["config", "unset", "--global", "diff.context"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        stdout(&run_cfg(&["config", "get", "diff.context"])).trim(),
        "3"
    );
}

#[cfg(unix)]
#[test]
fn diff_tool_and_tool_cmd_preferences_launch_tool_and_respect_bypass_flags() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::shared_executable("prefs-diff-tool");
    let config_home = TestDir::new("prefs-diff-tool-home");
    let config_home_str = config_home.path().to_str().unwrap();

    let marker = ord.work().parent().unwrap().join("difftool-ran.txt");
    let script = ord.work().parent().unwrap().join("fake-difftool.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '%s|%s\\n' \"$1\" \"$2\" >> '{}'\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let run_cfg = |args: &[&str]| {
        ord.run_in_process_with_env(
            &ord.work(),
            args,
            &[
                ("ORD_CONFIG_HOME", Some(OsStr::new(config_home_str))),
                ("ORD_DIFFTOOL", None),
            ],
        )
    };

    assert_eq!(run_cfg(&["init", "--no-git"]).status.code(), Some(0));
    fs::write(ord.work().join("hello.txt"), "before\n").unwrap();
    assert_eq!(run_cfg(&["save", "-m", "v1"]).status.code(), Some(0));
    fs::write(ord.work().join("hello.txt"), "after\n").unwrap();

    // Configure diff.tool_cmd then diff.tool = custom in global scope.
    let tool_cmd = format!("'{}' $LOCAL $REMOTE", script.display());
    assert_eq!(
        run_cfg(&["config", "set", "--global", "diff.tool_cmd", &tool_cmd])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_cfg(&["config", "set", "--global", "diff.tool", "custom"])
            .status
            .code(),
        Some(0)
    );

    // Bypass flags must NOT launch the external diff tool.
    for bypass in [
        &["diff", "--stat"][..],
        &["diff", "--name-only"][..],
        &["diff", "--name-status"][..],
        &["diff", "--word-diff"][..],
        &["diff", "--json"][..],
    ] {
        let out = run_cfg(bypass);
        assert_eq!(out.status.code(), Some(0), "{bypass:?}: {}", stderr(&out));
        assert!(
            !marker.exists(),
            "{bypass:?} must bypass configured diff.tool"
        );
    }

    // Plain `ord diff` launches the configured diff tool.
    let diff_out = run_cfg(&["diff"]);
    assert_eq!(diff_out.status.code(), Some(0), "{}", stderr(&diff_out));
    assert!(
        marker.is_file(),
        "expected configured diff.tool to launch on `ord diff`"
    );
    let recorded = fs::read_to_string(&marker).unwrap();
    assert!(recorded.contains('|'), "{recorded}");
}

#[test]
fn diff_lazy_preferences_validation_json_context_and_revset_aliases() {
    let ord = OrdHarness::shared("prefs-diff-lazy");
    let config_home = TestDir::new("prefs-diff-lazy-home");
    let config_home_str = config_home.path().to_str().unwrap();

    let run_cfg = |args: &[&str]| {
        ord.run_in_process_with_env(
            &ord.work(),
            args,
            &[
                ("ORD_CONFIG_HOME", Some(OsStr::new(config_home_str))),
                ("NO_COLOR", Some(OsStr::new("1"))),
                ("ORD_PAGER", None),
                ("PAGER", None),
                ("ORD_DIFFTOOL", None),
            ],
        )
    };

    assert_eq!(run_cfg(&["init", "--no-git"]).status.code(), Some(0));
    let initial: String = (1..=15).map(|i| format!("line-{i:02}\n")).collect();
    fs::write(ord.work().join("big.txt"), &initial).unwrap();
    assert_eq!(run_cfg(&["save", "-m", "base"]).status.code(), Some(0));
    let edited = initial.replace("line-08\n", "line-08-edited\n");
    fs::write(ord.work().join("big.txt"), &edited).unwrap();

    // 1. `--width` and `--overflow` fail without `--side-by-side` or `diff.layout=side-by-side`.
    for bad_args in [
        &["diff", "--width", "100"][..],
        &["diff", "--overflow", "truncate"][..],
        &["diff", "--json", "--width", "100"][..],
        &["diff", "--json", "--overflow", "truncate"][..],
    ] {
        let out = run_cfg(bad_args);
        assert_ne!(
            out.status.code(),
            Some(0),
            "expected {bad_args:?} to fail without side-by-side layout"
        );
    }

    // Setting `diff.layout = side-by-side` allows `--width` and `--overflow` without `--side-by-side`.
    assert_eq!(
        run_cfg(&["config", "set", "--local", "diff.layout", "side-by-side"])
            .status
            .code(),
        Some(0)
    );
    for ok_args in [
        &["diff", "--width", "100"][..],
        &["diff", "--overflow", "truncate"][..],
        &["diff", "--json", "--width", "100"][..],
        &["diff", "--json", "--overflow", "truncate"][..],
    ] {
        let out = run_cfg(ok_args);
        assert_eq!(out.status.code(), Some(0), "{ok_args:?}: {}", stderr(&out));
    }
    assert_eq!(
        run_cfg(&["config", "unset", "--local", "diff.layout"])
            .status
            .code(),
        Some(0)
    );

    // 2. `diff.context = 5` still controls JSON hunk context lines when `-U` is omitted,
    //    and explicit `-U 1` overrides it.
    assert_eq!(
        run_cfg(&["config", "set", "--local", "diff.context", "5"])
            .status
            .code(),
        Some(0)
    );
    let json_pref = run_cfg(&["diff", "--json"]);
    assert_eq!(json_pref.status.code(), Some(0), "{}", stderr(&json_pref));
    let json_pref_out = stdout(&json_pref);
    assert!(
        json_pref_out.contains(" line-03\\n") && json_pref_out.contains(" line-13\\n"),
        "expected diff.context=5 in `ord diff --json`:\n{json_pref_out}"
    );
    let json_u1 = run_cfg(&["diff", "--json", "-U", "1"]);
    assert_eq!(json_u1.status.code(), Some(0), "{}", stderr(&json_u1));
    let json_u1_out = stdout(&json_u1);
    assert!(
        json_u1_out.contains(" line-07\\n") && !json_u1_out.contains(" line-03\\n"),
        "expected `-U 1` to override diff.context in `ord diff --json`:\n{json_u1_out}"
    );

    // 3. Revset aliases in preferences still resolve under `--json` with `-r`, `--from`, `--to`.
    assert_eq!(
        run_cfg(&["config", "set", "--local", "revset-alias.cur", "@"])
            .status
            .code(),
        Some(0)
    );
    let json_alias = run_cfg(&["diff", "--stat", "--json", "-r", "cur"]);
    assert_eq!(json_alias.status.code(), Some(0), "{}", stderr(&json_alias));
    assert!(
        stdout(&json_alias).contains("\"path\":\"big.txt\""),
        "{}",
        stdout(&json_alias)
    );

    // 4. Write an invalid local preferences file: JSON fast paths that need no
    //    preference keys must succeed without reading it, whereas paths that
    //    consult `diff.context`, `diff.layout`, or revset aliases must load it
    //    and report the error.
    let local_prefs_path = ord.work().join(".ord").join("preferences");
    fs::write(&local_prefs_path, "not a valid preference line\n").unwrap();

    for skip_args in [
        &["diff", "--stat", "--json"][..],
        &["diff", "--name-only", "--json"][..],
        &["diff", "--name-status", "--json"][..],
        &["diff", "--json", "-U", "3"][..],
    ] {
        let out = run_cfg(skip_args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{skip_args:?} should skip preference loading, got stderr: {}",
            stderr(&out)
        );
    }

    for load_args in [
        &["diff", "--json"][..],
        &["diff", "--stat", "--json", "-r", "@"][..],
        &["diff", "--json", "--width", "100"][..],
    ] {
        let out = run_cfg(load_args);
        assert_ne!(
            out.status.code(),
            Some(0),
            "{load_args:?} must load preferences and fail on corrupt preferences file"
        );
    }
}
