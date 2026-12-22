//! Integration tests for shell completions, short built-in aliases,
//! user-scoped configuration (`ord config --user`), custom user aliases,
//! and cross-repository user preferences (`mergetool`, `color`, `pager`, `editor`).

use std::fs;
use std::path::Path;

use crate::common::{OrdHarness, TestDir};

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn assert_no_user_config_temps(config_path: &Path) {
    let Some(parent) = config_path.parent() else {
        return;
    };
    if !parent.is_dir() {
        return;
    }
    let temps: Vec<_> = fs::read_dir(parent)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("config.tmp-"))
        .collect();
    assert!(temps.is_empty(), "stray user config temp files: {temps:?}");
}

#[test]
fn completions_generates_non_empty_scripts_for_all_supported_shells_outside_repo() {
    let sor = OrdHarness::new("completions-shells");
    for shell in ["bash", "zsh", "fish", "powershell"] {
        let out = sor.run(["completions", shell]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "ord completions {shell} failed: {}",
            stderr(&out)
        );
        let script = stdout(&out);
        assert!(
            !script.trim().is_empty(),
            "ord completions {shell} produced empty output"
        );
        for subcommand in [
            "status",
            "log",
            "save",
            "rebase",
            "duplicate",
            "config",
            "completions",
        ] {
            assert!(
                script.contains(subcommand),
                "ord completions {shell} missing subcommand '{subcommand}'"
            );
        }
    }
}

#[test]
fn builtin_short_aliases_work_and_appear_in_help() {
    let sor = OrdHarness::new("builtin-aliases");

    // Verify `ord --help` displays visible aliases.
    let help = sor.run(["--help"]);
    assert_eq!(help.status.code(), Some(0), "{}", stderr(&help));
    let help_text = stdout(&help);
    for alias in ["st", "lg", "sv", "rb", "dup"] {
        assert!(
            help_text.contains(alias),
            "ord --help missing visible alias '{alias}':\n{help_text}"
        );
    }

    // Initialize a repository and exercise `st`, `sv`, `lg`, `dup`, `rb`.
    let init = sor.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(sor.work().join("hello.txt"), b"v1\n").unwrap();

    // `ord st` matches `ord status`.
    let st = sor.run(["st"]);
    let status = sor.run(["status"]);
    assert_eq!(st.status.code(), Some(0), "{}", stderr(&st));
    assert_eq!(stdout(&st), stdout(&status));

    // `ord sv -m ...` works like `ord save -m ...`.
    let sv = sor.run(["sv", "-m", "first via sv"]);
    assert_eq!(sv.status.code(), Some(0), "{}", stderr(&sv));
    assert!(stdout(&sv).starts_with("saved "), "{}", stdout(&sv));

    // `ord lg` matches `ord log`.
    let lg = sor.run(["lg", "--no-graph"]);
    let log = sor.run(["log", "--no-graph"]);
    assert_eq!(lg.status.code(), Some(0), "{}", stderr(&lg));
    assert_eq!(stdout(&lg), stdout(&log));
    assert!(stdout(&lg).contains("first via sv"), "{}", stdout(&lg));

    // `ord dup @-` invokes duplicate.
    let dup = sor.run(["dup", "@-"]);
    assert_eq!(dup.status.code(), Some(0), "{}", stderr(&dup));
    assert!(stdout(&dup).contains("duplicated "), "{}", stdout(&dup));

    // `ord rb --help` invokes rebase help cleanly.
    let rb_help = sor.run(["rb", "--help"]);
    let rebase_help = sor.run(["rebase", "--help"]);
    assert_eq!(rb_help.status.code(), Some(0), "{}", stderr(&rb_help));
    assert!(
        stdout(&rb_help).contains("Rebase revisions")
            || stdout(&rb_help).contains("--onto")
            || stdout(&rb_help).contains("--destination"),
        "rb --help: {}\nrebase --help: {}",
        stdout(&rb_help),
        stdout(&rebase_help)
    );
}

#[test]
fn user_config_crud_works_outside_and_inside_repo_with_json_and_creates_parents() {
    let sor = OrdHarness::new("user-config-crud");
    let nested_cfg = sor.dir().join("nested").join("deep").join("ord-config");
    assert!(!nested_cfg.exists());

    let run_cfg = |args: &[&str]| {
        let mut cmd = sor.command(args);
        cmd.env("ORD_CONFIG", &nested_cfg);
        cmd.output().unwrap()
    };

    // Outside any repository: path, list, set, get, unset all work.
    let path_out = run_cfg(&["config", "--user", "path"]);
    assert_eq!(path_out.status.code(), Some(0), "{}", stderr(&path_out));
    assert_eq!(stdout(&path_out).trim(), nested_cfg.display().to_string());

    let path_json = run_cfg(&["config", "--user", "path", "--json"]);
    assert_eq!(path_json.status.code(), Some(0), "{}", stderr(&path_json));
    assert!(
        stdout(&path_json).starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"config path\",\"ok\":true,\"data\":{\"scope\":\"user\",\"path\":"
        ),
        "{}",
        stdout(&path_json)
    );

    // Empty list before file creation.
    let list_empty = run_cfg(&["config", "--user", "list"]);
    assert_eq!(list_empty.status.code(), Some(0), "{}", stderr(&list_empty));
    assert_eq!(stdout(&list_empty), "");

    // Set all 5 preference families; creates missing parent directories atomically.
    for (key, value) in [
        ("color", "auto"),
        ("pager", "less -FRX"),
        ("editor", "vim"),
        ("mergetool", "vimdiff"),
        ("alias.co", "restore"),
    ] {
        let set = run_cfg(&["config", "--user", "set", key, value]);
        assert_eq!(set.status.code(), Some(0), "set {key}: {}", stderr(&set));
        assert_eq!(stdout(&set), format!("{key} = {value}\n"));
    }
    assert!(nested_cfg.is_file(), "user config file should be created");
    assert_no_user_config_temps(&nested_cfg);

    // Get works in text and JSON modes (also test flag after subcommand).
    let get_color = run_cfg(&["config", "get", "--user", "color"]);
    assert_eq!(get_color.status.code(), Some(0), "{}", stderr(&get_color));
    assert_eq!(stdout(&get_color), "auto\n");

    let get_json = run_cfg(&["config", "--user", "get", "mergetool", "--json"]);
    assert_eq!(get_json.status.code(), Some(0), "{}", stderr(&get_json));
    assert_eq!(
        stdout(&get_json),
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"config get\",\"ok\":true,\"data\":{\"scope\":\"user\",\"key\":\"mergetool\",\"value\":\"vimdiff\",\"mutable\":true}}\n"
    );

    // List JSON includes all five preference families.
    let list_json = run_cfg(&["config", "--user", "list", "--json"]);
    assert_eq!(list_json.status.code(), Some(0), "{}", stderr(&list_json));
    let list_text = stdout(&list_json);
    for needle in [
        "\"scope\":\"user\"",
        "\"color\":\"auto\"",
        "\"pager\":\"less -FRX\"",
        "\"editor\":\"vim\"",
        "\"mergetool\":\"vimdiff\"",
        "\"aliases\":[{\"name\":\"co\",\"value\":\"restore\"}]",
    ] {
        assert!(list_text.contains(needle), "missing {needle}: {list_text}");
    }

    // Unset removes key and subsequent get fails cleanly with JSON error envelope.
    let unset = run_cfg(&["config", "--user", "unset", "pager", "--json"]);
    assert_eq!(unset.status.code(), Some(0), "{}", stderr(&unset));
    assert!(
        stdout(&unset).contains("\"unset\":true"),
        "{}",
        stdout(&unset)
    );

    let get_unset = run_cfg(&["config", "--user", "get", "pager", "--json"]);
    assert_eq!(get_unset.status.code(), Some(1));
    assert!(get_unset.stdout.is_empty());
    assert!(
        stderr(&get_unset).contains("\"kind\":\"unset_config_key\""),
        "{}",
        stderr(&get_unset)
    );

    // Also succeeds inside an Ordinality repository without affecting `.sor/config`.
    let init = sor.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    let repo_cfg_before = fs::read(sor.work().join(".sor/config")).unwrap();

    let set_in_repo = run_cfg(&["config", "--user", "set", "color", "never"]);
    assert_eq!(
        set_in_repo.status.code(),
        Some(0),
        "{}",
        stderr(&set_in_repo)
    );
    let repo_cfg_after = fs::read(sor.work().join(".sor/config")).unwrap();
    assert_eq!(repo_cfg_before, repo_cfg_after);

    // Repo-scoped `ord config set` without `--user` still rejects user-only keys
    // (`alias.*` is handled by layered preferences in `.sor/preferences`, never `.sor/config`).
    for key in ["color", "pager", "editor", "mergetool"] {
        let out = sor.run(["config", "set", key, "auto", "--json"]);
        assert_eq!(out.status.code(), Some(1), "repo set {key} should fail");
        assert!(
            stderr(&out).contains("\"kind\":\"unknown_config_key\""),
            "repo set {key}: {}",
            stderr(&out)
        );
    }
    assert_eq!(
        repo_cfg_before,
        fs::read(sor.work().join(".sor/config")).unwrap()
    );
}

#[test]
fn custom_user_aliases_expand_reject_builtin_shadowing_and_stop_cycles() {
    let sor = OrdHarness::new("user-aliases");
    let init = sor.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(sor.work().join("file.txt"), b"original\n").unwrap();
    let save = sor.run(["save", "-m", "base commit"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Define custom alias `alias.co = restore` and `alias.ll = log --no-graph -n 1`.
    let set_co = sor.run(["config", "--user", "set", "alias.co", "restore"]);
    assert_eq!(set_co.status.code(), Some(0), "{}", stderr(&set_co));
    let set_ll = sor.run(["config", "--user", "set", "alias.ll", "log --no-graph -n 2"]);
    assert_eq!(set_ll.status.code(), Some(0), "{}", stderr(&set_ll));

    // Modify file and restore via `ord co file.txt`.
    fs::write(sor.work().join("file.txt"), b"dirty\n").unwrap();
    let co = sor.run(["co", "file.txt"]);
    assert_eq!(co.status.code(), Some(0), "{}", stderr(&co));
    assert_eq!(
        fs::read_to_string(sor.work().join("file.txt")).unwrap(),
        "original\n"
    );

    // Multi-arg alias works, including with leading `-C`.
    let external = TestDir::new("alias-external");
    let mut cmd = sor.command_in(external.path(), ["-C", sor.work().to_str().unwrap(), "ll"]);
    let ll_out = cmd.output().unwrap();
    assert_eq!(ll_out.status.code(), Some(0), "{}", stderr(&ll_out));
    assert!(
        stdout(&ll_out).contains("base commit"),
        "{}",
        stdout(&ll_out)
    );

    // Built-in command and built-in alias shadowing are rejected.
    for forbidden in [
        "alias.status",
        "alias.st",
        "alias.log",
        "alias.lg",
        "alias.config",
    ] {
        let out = sor.run(["config", "--user", "set", forbidden, "version"]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "setting {forbidden} should fail"
        );
        assert!(
            stderr(&out).contains("cannot shadow built-in"),
            "{forbidden}: {}",
            stderr(&out)
        );
    }

    // Cyclic aliases fail with a clear error message.
    assert_eq!(
        sor.run(["config", "--user", "set", "alias.loop1", "loop2"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        sor.run(["config", "--user", "set", "alias.loop2", "loop1"])
            .status
            .code(),
        Some(0)
    );
    let cycle = sor.run(["loop1"]);
    assert_eq!(cycle.status.code(), Some(1));
    assert!(
        stderr(&cycle).contains("cyclic alias expansion"),
        "{}",
        stderr(&cycle)
    );
}

#[test]
fn color_preference_applies_across_repos_and_respects_no_color_and_json() {
    let sor = OrdHarness::new("color-pref");
    let init = sor.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    fs::write(sor.work().join("a.txt"), b"hello\n").unwrap();

    // Default (unset -> auto) on non-TTY pipe emits no ANSI escapes.
    let plain = sor.run(["status"]);
    assert_eq!(plain.status.code(), Some(0), "{}", stderr(&plain));
    assert!(!stdout(&plain).contains('\x1b'), "{}", stdout(&plain));

    // `color = always` emits ANSI escapes in human output.
    let set_always = sor.run(["config", "--user", "set", "color", "always"]);
    assert_eq!(set_always.status.code(), Some(0), "{}", stderr(&set_always));

    let colored = sor.run(["status"]);
    assert_eq!(colored.status.code(), Some(0), "{}", stderr(&colored));
    assert!(stdout(&colored).contains('\x1b'), "{}", stdout(&colored));

    // `NO_COLOR=1` overrides `color = always`.
    let mut no_color_cmd = sor.command(["status"]);
    no_color_cmd.env("NO_COLOR", "1");
    let no_color = no_color_cmd.output().unwrap();
    assert_eq!(no_color.status.code(), Some(0), "{}", stderr(&no_color));
    assert!(!stdout(&no_color).contains('\x1b'), "{}", stdout(&no_color));

    // `--json` output stays strictly free of ANSI escapes even with `color = always`.
    let json_out = sor.run(["config", "--user", "list", "--json"]);
    assert_eq!(json_out.status.code(), Some(0), "{}", stderr(&json_out));
    assert!(!stdout(&json_out).contains('\x1b'), "{}", stdout(&json_out));
}

#[test]
fn mergetool_user_config_is_fallback_when_ord_mergetool_is_unset() {
    let sor = OrdHarness::new("mergetool-fallback");
    let init = sor.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Set a preset name in user config `mergetool`.
    let set_mt = sor.run(["config", "--user", "set", "mergetool", "vimdiff"]);
    assert_eq!(set_mt.status.code(), Some(0), "{}", stderr(&set_mt));

    // Running `ord resolve --tool default --all` with no conflicts should pass tool
    // validation (proving `mergetool` user config was loaded as fallback) and fail
    // only on "no conflicted paths to resolve".
    let mut cmd = sor.command(["resolve", "--tool", "default", "--all"]);
    cmd.env_remove("ORD_MERGETOOL");
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("no conflicted paths to resolve"),
        "expected tool validation to succeed via user config, got: {}",
        stderr(&out)
    );

    // Unsetting `mergetool` without ORD_MERGETOOL fails tool validation cleanly.
    let unset_mt = sor.run(["config", "--user", "unset", "mergetool"]);
    assert_eq!(unset_mt.status.code(), Some(0), "{}", stderr(&unset_mt));
    let mut cmd2 = sor.command(["resolve", "--tool", "default", "--all"]);
    cmd2.env_remove("ORD_MERGETOOL");
    let out2 = cmd2.output().unwrap();
    assert_eq!(out2.status.code(), Some(1));
    assert!(
        stderr(&out2).contains("requires $ORD_MERGETOOL or user config 'mergetool'"),
        "got: {}",
        stderr(&out2)
    );
}
