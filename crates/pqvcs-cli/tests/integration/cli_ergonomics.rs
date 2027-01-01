//! Integration tests for CLI ergonomics: typo hints, shell completions,
//! `ord doctor`, global `--quiet`/`--verbose`, `user.name`/`user.email`
//! preferences, and Git identity import during `ord init`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use crate::in_process_runner::run_ord_in_process;
use pqvcs_cli_test_support::git::{git, init_git};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

#[test]
fn typo_hints_exit_2_and_suggest_similar_commands_and_flags() {
    let ord = OrdHarness::shared("ergonomics-typos");

    let subcmd = ord.run_in_process(["stauts"]);
    assert_eq!(subcmd.status.code(), Some(2));
    let subcmd_err = stderr(&subcmd);
    assert!(
        subcmd_err.contains("status"),
        "expected `ord stauts` to suggest `status`, got:\n{subcmd_err}"
    );

    let flag = ord.run_in_process(["status", "--jsno"]);
    assert_eq!(flag.status.code(), Some(2));
    let flag_err = stderr(&flag);
    assert!(
        flag_err.contains("--json"),
        "expected `ord status --jsno` to suggest `--json`, got:\n{flag_err}"
    );
}

#[test]
fn completions_generates_scripts_outside_repository() {
    let ord = OrdHarness::shared("ergonomics-completions");

    // Full four-shell coverage lives in cli_presentation.rs; all shells share
    // one repository-independent code path, so spawn a single binary here to
    // keep end-to-end process exit status, stdout wiring, and zero-file checks.
    let out = ord.run(["completions", "bash"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "ord completions bash failed: {}",
        stderr(&out)
    );
    let script = stdout(&out);
    assert!(
        !script.trim().is_empty() && script.contains("ord"),
        "expected non-empty completion script for bash, got:\n{script}"
    );
    assert!(
        out.stderr.is_empty(),
        "unexpected stderr for bash: {}",
        stderr(&out)
    );

    // Running completions outside a repo should not create any files.
    assert_eq!(fs::read_dir(ord.work()).unwrap().count(), 0);
}

#[test]
fn doctor_works_outside_and_inside_repository_in_text_and_json() {
    let ord = OrdHarness::shared("ergonomics-doctor");

    // Outside a repository: text output.
    let outside_text = ord.run_in_process(["doctor"]);
    assert_eq!(
        outside_text.status.code(),
        Some(0),
        "{}",
        stderr(&outside_text)
    );
    let outside_str = stdout(&outside_text);
    for expected in [
        "keystore:",
        "repository:",
        "not inside an ord repository",
        "preferences:",
        "git:",
    ] {
        assert!(
            outside_str.contains(expected),
            "expected `{expected}` in `ord doctor` outside repo:\n{outside_str}"
        );
    }

    // Outside a repository: JSON output.
    let outside_json = ord.run_in_process(["doctor", "--json"]);
    assert_eq!(
        outside_json.status.code(),
        Some(0),
        "{}",
        stderr(&outside_json)
    );
    let outside_json_str = stdout(&outside_json);
    assert!(
        outside_json_str.contains("\"command\":\"doctor\"")
            && outside_json_str.contains("\"ok\":true")
            && outside_json_str.contains("\"healthy\":true")
            && outside_json_str.contains("\"in_repository\":false"),
        "unexpected `ord doctor --json` outside repo:\n{outside_json_str}"
    );

    // Initialize a repository and re-run doctor.
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let inside_text = ord.run_in_process(["doctor"]);
    assert_eq!(
        inside_text.status.code(),
        Some(0),
        "{}",
        stderr(&inside_text)
    );
    let inside_str = stdout(&inside_text);
    assert!(
        inside_str.contains("healthy at "),
        "expected healthy repository report:\n{inside_str}"
    );

    let inside_json = ord.run_in_process(["doctor", "--json"]);
    assert_eq!(
        inside_json.status.code(),
        Some(0),
        "{}",
        stderr(&inside_json)
    );
    let inside_json_str = stdout(&inside_json);
    assert!(
        inside_json_str.contains("\"command\":\"doctor\"")
            && inside_json_str.contains("\"ok\":true")
            && inside_json_str.contains("\"healthy\":true")
            && inside_json_str.contains("\"in_repository\":true"),
        "unexpected `ord doctor --json` inside repo:\n{inside_json_str}"
    );
}

#[test]
fn global_quiet_and_verbose_flags_work_and_conflict() {
    let ord = OrdHarness::shared("ergonomics-verbosity");

    let quiet_ver = ord.run_in_process(["--quiet", "version"]);
    assert_eq!(quiet_ver.status.code(), Some(0), "{}", stderr(&quiet_ver));
    assert!(
        quiet_ver.stdout.is_empty(),
        "expected --quiet version to suppress stdout, got: {}",
        stdout(&quiet_ver)
    );
    assert!(quiet_ver.stderr.is_empty());

    let verbose_ver = ord.run_in_process(["--verbose", "version"]);
    assert_eq!(
        verbose_ver.status.code(),
        Some(0),
        "{}",
        stderr(&verbose_ver)
    );
    assert!(stdout(&verbose_ver).starts_with("ord "));
    assert!(
        stderr(&verbose_ver).contains("ord: verbose:"),
        "expected verbose diagnostic on stderr, got: {}",
        stderr(&verbose_ver)
    );

    let conflict = ord.run_in_process(["--quiet", "--verbose", "version"]);
    assert_eq!(conflict.status.code(), Some(2));

    let quiet_init = ord.run_in_process(["-q", "init", "--no-git"]);
    assert_eq!(quiet_init.status.code(), Some(0), "{}", stderr(&quiet_init));
    assert!(
        quiet_init.stdout.is_empty(),
        "expected `-q init` to suppress advisory summary, got: {}",
        stdout(&quiet_init)
    );

    let verbose_doctor = ord.run_in_process(["-v", "doctor"]);
    assert_eq!(
        verbose_doctor.status.code(),
        Some(0),
        "{}",
        stderr(&verbose_doctor)
    );
    assert!(
        stderr(&verbose_doctor).contains("ord: verbose:"),
        "expected verbose diagnostic on stderr, got: {}",
        stderr(&verbose_doctor)
    );
}

#[test]
fn config_supports_user_name_and_user_email_and_blocks_builtin_alias_shadowing() {
    let ord = OrdHarness::shared("ergonomics-user-prefs");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let set_name = ord.run_in_process(["config", "set", "user.name", "Ada Lovelace"]);
    assert_eq!(set_name.status.code(), Some(0), "{}", stderr(&set_name));
    let set_email = ord.run_in_process(["config", "set", "user.email", "ada@example.com"]);
    assert_eq!(set_email.status.code(), Some(0), "{}", stderr(&set_email));

    let get_name = ord.run_in_process(["config", "get", "user.name"]);
    assert_eq!(get_name.status.code(), Some(0), "{}", stderr(&get_name));
    assert_eq!(stdout(&get_name).trim(), "Ada Lovelace");

    let get_email = ord.run_in_process(["config", "get", "user.email"]);
    assert_eq!(get_email.status.code(), Some(0), "{}", stderr(&get_email));
    assert_eq!(stdout(&get_email).trim(), "ada@example.com");

    // Built-in commands `completions` and `doctor` cannot be shadowed by aliases.
    for builtin in ["completions", "doctor"] {
        let shadow = ord.run_in_process(["config", "set", &format!("alias.{builtin}"), "status"]);
        assert_eq!(
            shadow.status.code(),
            Some(1),
            "expected alias.{builtin} to be rejected"
        );
    }
}

#[test]
fn init_imports_git_identity_and_respects_no_git_and_global_precedence() {
    // Case 1: Normal colocated init imports Git user.name and user.email.
    let ord = OrdHarness::shared("ergonomics-init-git-id");
    init_git(&ord, "false");
    let _ = git(&ord, ["config", "user.name", "Grace Hopper"]);
    let _ = git(&ord, ["config", "user.email", "grace@example.com"]);

    let init = run_ord_in_process(&ord, &["init"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let name = ord.run_in_process(["config", "get", "--local", "user.name"]);
    assert_eq!(name.status.code(), Some(0), "{}", stderr(&name));
    assert_eq!(stdout(&name).trim(), "Grace Hopper");

    let email = ord.run_in_process(["config", "get", "--local", "user.email"]);
    assert_eq!(email.status.code(), Some(0), "{}", stderr(&email));
    assert_eq!(stdout(&email).trim(), "grace@example.com");

    // Case 2: --no-git skips Git identity import even if a Git repo exists.
    let no_git_ord = OrdHarness::shared("ergonomics-init-no-git-id");
    init_git(&no_git_ord, "false");
    let _ = git(&no_git_ord, ["config", "user.name", "Should Not Import"]);
    let _ = git(&no_git_ord, ["config", "user.email", "skip@example.com"]);

    let out = run_ord_in_process(&no_git_ord, &["init", "--no-git"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        no_git_ord
            .run_in_process(["config", "get", "--local", "user.name"])
            .status
            .code(),
        Some(1)
    );

    // Case 3: Existing user-global user.name is preserved while unset user.email is imported.
    let global_ord = OrdHarness::shared("ergonomics-init-global-pref");
    init_git(&global_ord, "false");
    let _ = git(&global_ord, ["config", "user.name", "Git Name"]);
    let _ = git(&global_ord, ["config", "user.email", "git@example.com"]);

    let set_global =
        global_ord.run_in_process(["config", "set", "--global", "user.name", "Global Name"]);
    assert_eq!(set_global.status.code(), Some(0), "{}", stderr(&set_global));

    let out = run_ord_in_process(&global_ord, &["init"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // Effective user.name stays Global Name and is NOT written to local preferences.
    let eff_name = global_ord.run_in_process(["config", "get", "user.name"]);
    assert_eq!(eff_name.status.code(), Some(0), "{}", stderr(&eff_name));
    assert_eq!(stdout(&eff_name).trim(), "Global Name");
    assert_eq!(
        global_ord
            .run_in_process(["config", "get", "--local", "user.name"])
            .status
            .code(),
        Some(1)
    );
    // Unset user.email IS imported locally.
    let local_email = global_ord.run_in_process(["config", "get", "--local", "user.email"]);
    assert_eq!(
        local_email.status.code(),
        Some(0),
        "{}",
        stderr(&local_email)
    );
    assert_eq!(stdout(&local_email).trim(), "git@example.com");
}

#[cfg(unix)]
#[test]
fn init_skips_non_utf8_git_identity_with_warning_without_failing() {
    let ord = OrdHarness::shared("ergonomics-init-non-utf8-git-id");
    init_git(&ord, "false");
    let _ = git(&ord, ["config", "user.email", "valid@example.com"]);

    // Append raw non-UTF-8 user.name directly to .git/config.
    let git_config_path = ord.work().join(".git/config");
    let mut bytes = fs::read(&git_config_path).unwrap();
    bytes.extend_from_slice(b"\n[user]\n\tname = bad-\xff-name\n");
    fs::write(&git_config_path, bytes).unwrap();

    let init = run_ord_in_process(&ord, &["init"]);
    assert_eq!(
        init.status.code(),
        Some(0),
        "ord init should succeed despite non-UTF-8 Git user.name: {}",
        stderr(&init)
    );
    let err = stderr(&init);
    assert!(
        err.contains("ord: warning:") && err.contains("user.name") && err.contains("UTF-8"),
        "expected UTF-8 warning on stderr, got:\n{err}"
    );

    // user.name was skipped, but valid UTF-8 user.email was imported.
    assert_eq!(
        ord.run_in_process(["config", "get", "--local", "user.name"])
            .status
            .code(),
        Some(1)
    );
    let email = ord.run_in_process(["config", "get", "--local", "user.email"]);
    assert_eq!(email.status.code(), Some(0), "{}", stderr(&email));
    assert_eq!(stdout(&email).trim(), "valid@example.com");
}

fn run_dynamic_complete(ord: &OrdHarness, shell: &str, words: &[&str]) -> std::process::Output {
    use std::ffi::OsStr;

    let mut args = vec!["--"];
    args.extend_from_slice(words);
    let index = words.len().saturating_sub(1).to_string();
    ord.run_in_process_with_env(
        &ord.work(),
        &args,
        &[
            ("COMPLETE", Some(OsStr::new(shell))),
            ("_CLAP_COMPLETE_INDEX", Some(OsStr::new(&index))),
            ("_CLAP_IFS", Some(OsStr::new("\n"))),
        ],
    )
}

#[test]
fn dynamic_completion_returns_live_repo_candidates_across_shells() {
    use pqvcs_cli_test_support::run_ok;
    let ord = OrdHarness::shared("ergonomics-dynamic-complete-live");
    run_ok(ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("notes.txt"), b"hello completion\n").unwrap();
    run_ok(
        ord.run_in_process(["save", "-m", "dynamic completion change"]),
        "save",
    );
    run_ok(
        ord.run_in_process(["branch", "create", "feature/tab-complete"]),
        "branch create",
    );
    run_ok(ord.run_in_process(["tag", "set", "v2.1.0"]), "tag set");
    let ws_dir = ord.dir().join("ws-alpha-dir");
    run_ok(
        ord.run_in_process([
            "workspace",
            "add",
            ws_dir.to_str().unwrap(),
            "--name",
            "ws-alpha",
        ]),
        "workspace add",
    );

    for shell in ["bash", "zsh", "fish", "powershell"] {
        // Branch completion on `ord switch`
        let sw = run_dynamic_complete(&ord, shell, &["ord", "switch", "fe"]);
        assert_eq!(sw.status.code(), Some(0), "{shell}: {}", stderr(&sw));
        assert!(sw.stderr.is_empty(), "{shell} unexpected stderr");
        let sw_out = stdout(&sw);
        assert!(
            sw_out.contains("feature/tab-complete"),
            "{shell} switch missing branch candidate:\n{sw_out}"
        );
        if shell != "bash" {
            assert!(
                sw_out.contains("dynamic completion change"),
                "{shell} switch missing contextual help:\n{sw_out}"
            );
        }

        // Tag completion on `ord tag delete`
        let tg = run_dynamic_complete(&ord, shell, &["ord", "tag", "delete", "v2"]);
        assert_eq!(tg.status.code(), Some(0), "{shell}: {}", stderr(&tg));
        assert!(tg.stderr.is_empty());
        assert!(
            stdout(&tg).contains("v2.1.0"),
            "{shell} tag delete missing v2.1.0:\n{}",
            stdout(&tg)
        );

        // Revision completion on `ord show`
        let sh = run_dynamic_complete(&ord, shell, &["ord", "show", ""]);
        assert_eq!(sh.status.code(), Some(0), "{shell}: {}", stderr(&sh));
        assert!(sh.stderr.is_empty());
        let sh_out = stdout(&sh);
        assert!(sh_out.contains('@'), "{shell} show missing @:\n{sh_out}");
        assert!(
            sh_out.contains("feature/tab-complete"),
            "{shell} show missing branch:\n{sh_out}"
        );
        assert!(
            sh_out.contains("v2.1.0"),
            "{shell} show missing tag ref:\n{sh_out}"
        );

        // Config key completion on `ord config get`
        let cfg = run_dynamic_complete(&ord, shell, &["ord", "config", "get", "log."]);
        assert_eq!(cfg.status.code(), Some(0), "{shell}: {}", stderr(&cfg));
        assert!(cfg.stderr.is_empty());
        let cfg_out = stdout(&cfg);
        assert!(
            cfg_out.contains("log.default_revset") && cfg_out.contains("log.template"),
            "{shell} config get missing log.* keys:\n{cfg_out}"
        );

        // Workspace completion on `ord workspace forget`
        let ws = run_dynamic_complete(&ord, shell, &["ord", "workspace", "forget", "ws-"]);
        assert_eq!(ws.status.code(), Some(0), "{shell}: {}", stderr(&ws));
        assert!(ws.stderr.is_empty());
        assert!(
            stdout(&ws).contains("ws-alpha"),
            "{shell} workspace forget missing ws-alpha:\n{}",
            stdout(&ws)
        );
    }
}

#[test]
fn dynamic_completion_outside_repo_completes_static_and_global_config_keys() {
    let ord = OrdHarness::shared("ergonomics-dynamic-complete-outside");

    let sub = run_dynamic_complete(&ord, "fish", &["ord", "st"]);
    assert_eq!(sub.status.code(), Some(0));
    assert!(sub.stderr.is_empty());
    let sub_out = stdout(&sub);
    assert!(sub_out.contains("status") && sub_out.contains("stash"));

    let cfg = run_dynamic_complete(&ord, "fish", &["ord", "config", "get", "--global", "log."]);
    assert_eq!(cfg.status.code(), Some(0));
    assert!(cfg.stderr.is_empty());
    assert!(stdout(&cfg).contains("log.default_revset"));

    let sw = run_dynamic_complete(&ord, "fish", &["ord", "switch", ""]);
    assert_eq!(sw.status.code(), Some(0));
    assert!(sw.stderr.is_empty());
    let sw_out = stdout(&sw);
    assert!(
        sw_out.contains("--create") && sw_out.contains("--detach"),
        "expected static flags for `ord switch` outside repo, got:\n{sw_out}"
    );
    assert_eq!(fs::read_dir(ord.work()).unwrap().count(), 0);
}

#[test]
fn dynamic_completion_returns_cleanly_under_active_write_lock() {
    use pqvcs_cli_test_support::run_ok;
    let ord = OrdHarness::shared("ergonomics-dynamic-complete-locked");
    run_ok(ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"locked\n").unwrap();
    run_ok(ord.run_in_process(["save", "-m", "locked commit"]), "save");
    run_ok(
        ord.run_in_process(["branch", "create", "locked-branch"]),
        "branch",
    );

    let lock_path = ord.work().join(".ord").join("lock");
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    lock_file.lock().unwrap();

    let out = run_dynamic_complete(&ord, "bash", &["ord", "switch", ""]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    assert!(
        !stdout(&out).contains("locked-branch"),
        "expected no live repo candidates while write lock is held, got:\n{}",
        stdout(&out)
    );

    drop(lock_file);

    // After releasing the lock, live branch completion succeeds again.
    let unlocked = run_dynamic_complete(&ord, "bash", &["ord", "switch", ""]);
    assert_eq!(unlocked.status.code(), Some(0));
    assert!(unlocked.stderr.is_empty());
    assert!(stdout(&unlocked).contains("locked-branch"));
}

#[test]
fn dynamic_completion_scoped_factory_handles_registration_aliases_help_and_stashes() {
    use pqvcs_cli_test_support::run_ok;
    let ord = OrdHarness::shared("ergonomics-dynamic-complete-scoped");
    run_ok(ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("file.txt"), b"base\n").unwrap();
    run_ok(ord.run_in_process(["save", "-m", "base commit"]), "save");
    run_ok(
        ord.run_in_process(["branch", "create", "feature/alias-test"]),
        "branch",
    );
    fs::write(ord.work().join("file.txt"), b"stashed edit\n").unwrap();
    run_ok(
        ord.run_in_process(["stash", "push", "-m", "wip-stash"]),
        "stash push",
    );

    for shell in ["bash", "zsh", "fish", "powershell"] {
        // Dynamic registration without `--` separator.
        let empty: &[&str] = &[];
        let reg = ord.run_in_process_with_env(
            &ord.work(),
            empty,
            &[("COMPLETE", Some(std::ffi::OsStr::new(shell)))],
        );
        assert_eq!(reg.status.code(), Some(0), "{shell}: {}", stderr(&reg));
        assert!(reg.stderr.is_empty(), "{shell} registration stderr");
        let reg_out = stdout(&reg);
        assert!(
            !reg_out.trim().is_empty(),
            "{shell} registration output should not be empty"
        );

        // Global flag value completion (`ord --color <TAB>`).
        let color = run_dynamic_complete(&ord, shell, &["ord", "--color", ""]);
        assert_eq!(color.status.code(), Some(0), "{shell}: {}", stderr(&color));
        assert!(color.stderr.is_empty());
        let color_out = stdout(&color);
        assert!(
            color_out.contains("auto")
                && color_out.contains("always")
                && color_out.contains("never"),
            "{shell} --color missing expected values:\n{color_out}"
        );

        // Visible alias completion (`ord checkout fe<TAB>` and `ord bookmark delete fe<TAB>`).
        let checkout = run_dynamic_complete(&ord, shell, &["ord", "checkout", "fe"]);
        assert_eq!(checkout.status.code(), Some(0));
        assert!(checkout.stderr.is_empty());
        assert!(
            stdout(&checkout).contains("feature/alias-test"),
            "{shell} checkout alias missing branch:\n{}",
            stdout(&checkout)
        );

        let bookmark = run_dynamic_complete(&ord, shell, &["ord", "bookmark", "delete", "fe"]);
        assert_eq!(bookmark.status.code(), Some(0));
        assert!(bookmark.stderr.is_empty());
        assert!(
            stdout(&bookmark).contains("feature/alias-test"),
            "{shell} bookmark delete alias missing branch:\n{}",
            stdout(&bookmark)
        );

        // Help subcommand completion (`ord help branch <TAB>`).
        let help_branch = run_dynamic_complete(&ord, shell, &["ord", "help", "branch", ""]);
        assert_eq!(help_branch.status.code(), Some(0));
        assert!(help_branch.stderr.is_empty());
        let help_out = stdout(&help_branch);
        assert!(
            help_out.contains("create") && help_out.contains("delete"),
            "{shell} help branch missing nested subcommands:\n{help_out}"
        );

        // Stash and shelve completion (`ord stash show <TAB>` and `ord shelve show <TAB>`).
        for sub in ["stash", "shelve"] {
            let st = run_dynamic_complete(&ord, shell, &["ord", sub, "show", ""]);
            assert_eq!(st.status.code(), Some(0));
            assert!(st.stderr.is_empty());
            assert!(
                stdout(&st).contains("stash@{0}"),
                "{shell} {sub} show missing stash@{{0}}:\n{}",
                stdout(&st)
            );
        }
    }
}
