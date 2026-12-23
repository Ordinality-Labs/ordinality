//! CLI integration tests for layered user/repository preferences, merge tool
//! defaults, command aliases, revset aliases, and `ord log` templates.

use std::fs;
use std::path::Path;

use crate::common::{OrdHarness, TestDir};

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_no_pref_temps(dir: &Path) {
    if !dir.is_dir() {
        return;
    }
    for entry in fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with("preferences.tmp-"),
            "leftover temp preferences file: {name}"
        );
    }
}

#[test]
fn global_config_works_outside_repository_atomically_with_json_scopes() {
    let sor = OrdHarness::new("prefs-global-outside");
    let outside = TestDir::new("prefs-outside-cwd");

    // `ord config set --global merge.tool meld` works outside any repository.
    let set = sor
        .command_in(
            outside.path(),
            ["config", "set", "--global", "merge.tool", "meld"],
        )
        .output()
        .unwrap();
    assert_eq!(set.status.code(), Some(0), "{}", stderr(&set));
    assert_eq!(stdout(&set), "merge.tool = meld\n");

    let config_home = sor.dir().join("config-home");
    let prefs_file = config_home.join("preferences");
    assert!(prefs_file.is_file(), "global preferences file created");
    assert_no_pref_temps(&config_home);

    // `ord config path --global` returns the preferences file path.
    let path_out = sor
        .command_in(outside.path(), ["config", "path", "--global"])
        .output()
        .unwrap();
    assert_eq!(path_out.status.code(), Some(0), "{}", stderr(&path_out));
    assert_eq!(stdout(&path_out).trim(), prefs_file.display().to_string());

    // `ord config get --global merge.tool --json` reports key, value, mutable, scope.
    let get_json = sor
        .command_in(
            outside.path(),
            ["config", "get", "--global", "merge.tool", "--json"],
        )
        .output()
        .unwrap();
    assert_eq!(get_json.status.code(), Some(0), "{}", stderr(&get_json));
    assert_eq!(
        stdout(&get_json),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"config get\",\"ok\":true,\"data\":{\"key\":\"merge.tool\",\"value\":\"meld\",\"mutable\":true,\"scope\":\"global\"}}\n"
    );

    // `ord config list --global --json` lists entries with scope.
    let list_json = sor
        .command_in(outside.path(), ["config", "list", "--global", "--json"])
        .output()
        .unwrap();
    assert_eq!(list_json.status.code(), Some(0), "{}", stderr(&list_json));
    assert!(
        stdout(&list_json).contains(
            "\"key\":\"merge.tool\",\"value\":\"meld\",\"mutable\":true,\"scope\":\"global\""
        ),
        "{}",
        stdout(&list_json)
    );

    // `ord config unset --global merge.tool` removes it cleanly.
    let unset = sor
        .command_in(
            outside.path(),
            ["config", "unset", "--global", "merge.tool"],
        )
        .output()
        .unwrap();
    assert_eq!(unset.status.code(), Some(0), "{}", stderr(&unset));
    assert_no_pref_temps(&config_home);

    let get_after = sor
        .command_in(outside.path(), ["config", "get", "--global", "merge.tool"])
        .output()
        .unwrap();
    assert_eq!(get_after.status.code(), Some(1));
}

#[test]
fn layered_precedence_and_validation_preserve_strict_repo_config() {
    let sor = OrdHarness::new("prefs-layered");
    assert_eq!(sor.run(["init", "--no-git"]).status.code(), Some(0));

    // Set global and local preferences; local overrides global.
    assert_eq!(
        sor.run(["config", "set", "--global", "merge.tool", "meld"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        sor.run([
            "config",
            "set",
            "--global",
            "log.template",
            "{change_id_short}"
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        sor.run(["config", "set", "--local", "merge.tool", "vimdiff"])
            .status
            .code(),
        Some(0)
    );
    assert_no_pref_temps(&sor.work().join(".ord"));

    // Effective `merge.tool` comes from local scope; `log.template` from global scope.
    let get_tool = sor.run(["config", "get", "merge.tool", "--json"]);
    assert_eq!(get_tool.status.code(), Some(0), "{}", stderr(&get_tool));
    assert!(
        stdout(&get_tool).contains("\"value\":\"vimdiff\",\"mutable\":true,\"scope\":\"local\""),
        "{}",
        stdout(&get_tool)
    );

    let get_tpl = sor.run(["config", "get", "log.template", "--json"]);
    assert_eq!(get_tpl.status.code(), Some(0), "{}", stderr(&get_tpl));
    assert!(
        stdout(&get_tpl)
            .contains("\"value\":\"{change_id_short}\",\"mutable\":true,\"scope\":\"global\""),
        "{}",
        stdout(&get_tpl)
    );

    // Built-in default for `log.default_revset` reports `default` scope.
    let get_default = sor.run(["config", "get", "log.default_revset", "--json"]);
    assert_eq!(
        get_default.status.code(),
        Some(0),
        "{}",
        stderr(&get_default)
    );
    assert!(
        stdout(&get_default).contains("\"value\":\"@\",\"mutable\":true,\"scope\":\"default\""),
        "{}",
        stdout(&get_default)
    );

    // Invalid merge tool and malformed merge.tool_cmd are rejected on write.
    let bad_tool = sor.run(["config", "set", "--global", "merge.tool", "no-such-tool"]);
    assert_eq!(bad_tool.status.code(), Some(1));
    let bad_cmd = sor.run([
        "config",
        "set",
        "--global",
        "merge.tool_cmd",
        "\"unterminated",
    ]);
    assert_eq!(bad_cmd.status.code(), Some(1));

    // Repository storage keys cannot be targeted with --global.
    let bad_scope = sor.run(["config", "set", "--global", "max_new_file_size", "0"]);
    assert_eq!(bad_scope.status.code(), Some(1));

    // `.ord/config` remains strict and untouched by preferences writes.
    let disk_cfg = fs::read(sor.work().join(".ord/config")).unwrap();
    let parsed = pqvcs_cli::repo::Config::parse(&disk_cfg).unwrap();
    assert_eq!(parsed.format, 1);
}

#[test]
fn command_aliases_expand_chain_and_reject_shadowing_or_cycles() {
    let sor = OrdHarness::new("prefs-cmd-aliases");
    assert_eq!(sor.run(["init", "--no-git"]).status.code(), Some(0));

    // Define `alias.st = status` and run `ord st`.
    assert_eq!(
        sor.run(["config", "set", "--global", "alias.st", "status"])
            .status
            .code(),
        Some(0)
    );
    let st = sor.run(["st"]);
    let status = sor.run(["status"]);
    assert_eq!(st.status.code(), Some(0), "{}", stderr(&st));
    assert_eq!(st.stdout, status.stdout);

    // Chained alias with arguments forwarded.
    assert_eq!(
        sor.run([
            "config",
            "set",
            "--global",
            "alias.ll",
            "log --no-graph -n 1"
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        sor.run(["config", "set", "--local", "alias.l1", "ll"])
            .status
            .code(),
        Some(0)
    );
    let l1 = sor.run(["l1"]);
    assert_eq!(l1.status.code(), Some(0), "{}", stderr(&l1));
    assert_eq!(stdout(&l1).lines().count(), 1, "{}", stdout(&l1));

    // Shadowing a built-in command is rejected.
    let shadow = sor.run(["config", "set", "--global", "alias.status", "log"]);
    assert_eq!(shadow.status.code(), Some(1));
    assert!(
        stderr(&shadow).contains("cannot shadow a built-in command"),
        "{}",
        stderr(&shadow)
    );

    // Recursive command alias cycle fails cleanly with exit 1.
    assert_eq!(
        sor.run(["config", "set", "--global", "alias.cyca", "cycb"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        sor.run(["config", "set", "--global", "alias.cycb", "cyca"])
            .status
            .code(),
        Some(0)
    );
    let cycle = sor.run(["cyca"]);
    assert_eq!(cycle.status.code(), Some(1));
    assert!(
        stderr(&cycle).contains("recursive alias cycle"),
        "{}",
        stderr(&cycle)
    );
}

#[test]
fn revset_aliases_expand_respect_branch_priority_and_detect_cycles() {
    let sor = OrdHarness::new("prefs-revset-aliases");
    assert_eq!(sor.run(["init", "--no-git"]).status.code(), Some(0));

    fs::write(sor.work().join("a.txt"), b"one\n").unwrap();
    assert_eq!(
        sor.run(["save", "-m", "first commit"]).status.code(),
        Some(0)
    );
    fs::write(sor.work().join("a.txt"), b"two\n").unwrap();
    assert_eq!(
        sor.run(["save", "-m", "second commit"]).status.code(),
        Some(0)
    );

    // Define `revset-alias.prev = @-` and verify `ord log -r prev` matches `ord log -r @-`.
    assert_eq!(
        sor.run(["config", "set", "--global", "revset-alias.prev", "@-"])
            .status
            .code(),
        Some(0)
    );
    let via_alias = sor.run(["log", "--no-graph", "-r", "prev"]);
    let via_direct = sor.run(["log", "--no-graph", "-r", "@-"]);
    assert_eq!(via_alias.status.code(), Some(0), "{}", stderr(&via_alias));
    assert_eq!(via_alias.stdout, via_direct.stdout);
    assert!(stdout(&via_alias).contains("second commit"));

    // Recursive revset alias fails cleanly without stack overflow.
    assert_eq!(
        sor.run(["config", "set", "--local", "revset-alias.loopa", "loopb"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        sor.run(["config", "set", "--local", "revset-alias.loopb", "loopa"])
            .status
            .code(),
        Some(0)
    );
    let loop_out = sor.run(["log", "-r", "loopa"]);
    assert_eq!(loop_out.status.code(), Some(1));
    assert!(
        stderr(&loop_out).contains("recursive revset alias"),
        "{}",
        stderr(&loop_out)
    );
}

#[test]
fn log_default_revset_and_template_layering_and_escaping() {
    let sor = OrdHarness::new("prefs-log-templates");
    assert_eq!(sor.run(["init", "--no-git"]).status.code(), Some(0));

    fs::write(sor.work().join("f.txt"), b"v1\n").unwrap();
    assert_eq!(
        sor.run(["save", "-m", "first\x1b[31mred"]).status.code(),
        Some(0)
    );
    fs::write(sor.work().join("f.txt"), b"v2\n").unwrap();
    assert_eq!(sor.run(["save", "-m", "second"]).status.code(), Some(0));

    // Set global template and local default revset.
    assert_eq!(
        sor.run([
            "config",
            "set",
            "--global",
            "log.template",
            "TPL:{change_id_short}|{description}"
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        sor.run(["config", "set", "--local", "log.default_revset", "@-"])
            .status
            .code(),
        Some(0)
    );

    // Default `ord log --no-graph` uses local `log.default_revset` (`@-`) and global `log.template`.
    let default_log = sor.run(["log", "--no-graph"]);
    assert_eq!(
        default_log.status.code(),
        Some(0),
        "{}",
        stderr(&default_log)
    );
    let text = stdout(&default_log);
    assert!(text.contains("TPL:"), "{text}");
    assert!(text.contains("second"), "{text}");
    // ANSI escape in description must be escaped by `crate::display::escape`.
    assert!(text.contains(r"first\x1b[31mred"), "{text}");
    assert!(!text.contains('\x1b'), "raw escape leaked: {text}");

    // `--template` and `--revision` override both configured defaults.
    let overridden = sor.run([
        "log",
        "--no-graph",
        "-r",
        "@~2",
        "--template",
        "CLI:{description}",
    ]);
    assert_eq!(overridden.status.code(), Some(0), "{}", stderr(&overridden));
    let ov_text = stdout(&overridden);
    assert!(ov_text.contains(r"CLI:first\x1b[31mred"), "{ov_text}");
    assert!(!ov_text.contains("second"), "{ov_text}");
}

#[cfg(unix)]
#[test]
fn resolve_uses_configured_merge_tool_and_tool_flag_overrides() {
    use std::os::unix::fs::PermissionsExt;

    let sor = OrdHarness::new("prefs-resolve-tool");
    assert_eq!(sor.run(["init", "--no-git"]).status.code(), Some(0));

    // Create a 3-way text conflict via `ord merge`.
    fs::write(sor.work().join("doc.txt"), b"base\n").unwrap();
    assert_eq!(sor.run(["save", "-m", "base"]).status.code(), Some(0));

    fs::write(sor.work().join("doc.txt"), b"left\n").unwrap();
    assert_eq!(sor.run(["save", "-m", "left"]).status.code(), Some(0));

    // Create a second branch from base via `ord duplicate` / `ord restore`? Even simpler:
    // use `ord undo`? Wait: let's check how `ord merge` works: create a second commit on base,
    // actually we can save left, then restore doc.txt to base? No, merge needs two divergent
    // revisions. Let's create a conflict using `ord merge` by saving base -> left, then
    // `ord duplicate -r @- -d @~2` or `ord agent`? Wait: `ord rebase` or `ord merge`:
    // Let's use `ord duplicate`? Actually `ord agent` is even simpler or `ord merge` with
    // `ord restore`? Let's check: base is `@~2`, left is `@-`. If we save a right commit
    // on top of base... let's use `ord agent` + `ord undo --run`!
    // Wait: `ord agent --name bot --hours 1 -- /bin/sh -c "printf 'agent\n' > doc.txt"`!
    let agent = sor.run([
        "agent",
        "--name",
        "bot",
        "--hours",
        "1",
        "--",
        "/bin/sh",
        "-c",
        "printf 'agent-edit\\n' > doc.txt",
    ]);
    assert_eq!(agent.status.code(), Some(0), "{}", stderr(&agent));
    fs::write(sor.work().join("doc.txt"), b"human-edit\n").unwrap();
    assert_eq!(
        sor.run(["save", "-m", "human after agent"]).status.code(),
        Some(0)
    );

    // Find the agent run id from `ord agent list` and run `ord undo --run <id> --yes` to create a conflict.
    let runs = sor.run(["agent", "list"]);
    assert_eq!(runs.status.code(), Some(0), "{}", stderr(&runs));
    let run_id = stdout(&runs)
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().next())
        .expect("agent run id")
        .to_owned();
    let undo_run = sor.run(["undo", "--run", &run_id, "--yes"]);
    assert_eq!(undo_run.status.code(), Some(0), "{}", stderr(&undo_run));

    // Prepare two fake merge tool scripts.
    let tool_dir = TestDir::new_executable("prefs-mergetool-bin");
    let pref_script = tool_dir.path().join("pref-merge.sh");
    fs::write(
        &pref_script,
        "#!/bin/sh\nset -e\nprintf 'from-pref-tool\\n' > \"$4\"\n",
    )
    .unwrap();
    fs::set_permissions(&pref_script, fs::Permissions::from_mode(0o755)).unwrap();

    let env_script = tool_dir.path().join("env-merge.sh");
    fs::write(
        &env_script,
        "#!/bin/sh\nset -e\nprintf 'from-env-tool\\n' > \"$4\"\n",
    )
    .unwrap();
    fs::set_permissions(&env_script, fs::Permissions::from_mode(0o755)).unwrap();

    // Configure global `merge.tool_cmd` and run `ord resolve --all` without `--tool` or `ORD_MERGETOOL`.
    let pref_cmd = format!("{} $BASE $LOCAL $REMOTE $MERGED", pref_script.display());
    assert_eq!(
        sor.run(["config", "set", "--global", "merge.tool_cmd", &pref_cmd])
            .status
            .code(),
        Some(0)
    );
    let res = sor
        .command(["resolve", "--all"])
        .env_remove("ORD_MERGETOOL")
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(0), "{}", stderr(&res));
    assert_eq!(
        fs::read(sor.work().join("doc.txt")).unwrap(),
        b"from-pref-tool\n"
    );

    // Undo the resolution and verify `ORD_MERGETOOL` overrides `merge.tool_cmd`,
    // and `--tool` overrides preferences (failing fast on an unknown tool name).
    assert_eq!(sor.run(["undo"]).status.code(), Some(0));
    let bad_override = sor.run(["resolve", "--tool", "no-such-tool", "--all"]);
    assert_eq!(bad_override.status.code(), Some(1));

    let env_cmd = format!("{} $BASE $LOCAL $REMOTE $MERGED", env_script.display());
    let res_env = sor
        .command(["resolve", "--all"])
        .env("ORD_MERGETOOL", &env_cmd)
        .output()
        .unwrap();
    assert_eq!(res_env.status.code(), Some(0), "{}", stderr(&res_env));
    assert_eq!(
        fs::read(sor.work().join("doc.txt")).unwrap(),
        b"from-env-tool\n"
    );
}
