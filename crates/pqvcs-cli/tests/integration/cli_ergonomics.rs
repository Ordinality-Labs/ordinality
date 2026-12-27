//! Integration tests for CLI ergonomics: typo hints, shell completions,
//! `ord doctor`, global `--quiet`/`--verbose`, `user.name`/`user.email`
//! preferences, and Git identity import during `ord init`.

use std::fs;

use pqvcs_cli_test_support::git::{git, init_git, isolate_git};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

#[test]
fn typo_hints_exit_2_and_suggest_similar_commands_and_flags() {
    let ord = OrdHarness::new("ergonomics-typos");

    let subcmd = ord.run(["stauts"]);
    assert_eq!(subcmd.status.code(), Some(2));
    let subcmd_err = stderr(&subcmd);
    assert!(
        subcmd_err.contains("status"),
        "expected `ord stauts` to suggest `status`, got:\n{subcmd_err}"
    );

    let flag = ord.run(["status", "--jsno"]);
    assert_eq!(flag.status.code(), Some(2));
    let flag_err = stderr(&flag);
    assert!(
        flag_err.contains("--json"),
        "expected `ord status --jsno` to suggest `--json`, got:\n{flag_err}"
    );
}

#[test]
fn completions_generates_scripts_outside_repository() {
    let ord = OrdHarness::new("ergonomics-completions");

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
    let ord = OrdHarness::new("ergonomics-doctor");

    // Outside a repository: text output.
    let outside_text = ord.run(["doctor"]);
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
    let outside_json = ord.run(["doctor", "--json"]);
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
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let inside_text = ord.run(["doctor"]);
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

    let inside_json = ord.run(["doctor", "--json"]);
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
    let ord = OrdHarness::new("ergonomics-verbosity");

    let quiet_ver = ord.run(["--quiet", "version"]);
    assert_eq!(quiet_ver.status.code(), Some(0), "{}", stderr(&quiet_ver));
    assert!(
        quiet_ver.stdout.is_empty(),
        "expected --quiet version to suppress stdout, got: {}",
        stdout(&quiet_ver)
    );
    assert!(quiet_ver.stderr.is_empty());

    let verbose_ver = ord.run(["--verbose", "version"]);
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

    let conflict = ord.run(["--quiet", "--verbose", "version"]);
    assert_eq!(conflict.status.code(), Some(2));

    let quiet_init = ord.run(["-q", "init", "--no-git"]);
    assert_eq!(quiet_init.status.code(), Some(0), "{}", stderr(&quiet_init));
    assert!(
        quiet_init.stdout.is_empty(),
        "expected `-q init` to suppress advisory summary, got: {}",
        stdout(&quiet_init)
    );

    let verbose_doctor = ord.run(["-v", "doctor"]);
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
    let ord = OrdHarness::new("ergonomics-user-prefs");
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let set_name = ord.run(["config", "set", "user.name", "Ada Lovelace"]);
    assert_eq!(set_name.status.code(), Some(0), "{}", stderr(&set_name));
    let set_email = ord.run(["config", "set", "user.email", "ada@example.com"]);
    assert_eq!(set_email.status.code(), Some(0), "{}", stderr(&set_email));

    let get_name = ord.run(["config", "get", "user.name"]);
    assert_eq!(get_name.status.code(), Some(0), "{}", stderr(&get_name));
    assert_eq!(stdout(&get_name).trim(), "Ada Lovelace");

    let get_email = ord.run(["config", "get", "user.email"]);
    assert_eq!(get_email.status.code(), Some(0), "{}", stderr(&get_email));
    assert_eq!(stdout(&get_email).trim(), "ada@example.com");

    // Built-in commands `completions` and `doctor` cannot be shadowed by aliases.
    for builtin in ["completions", "doctor"] {
        let shadow = ord.run(["config", "set", &format!("alias.{builtin}"), "status"]);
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
    let ord = OrdHarness::new("ergonomics-init-git-id");
    init_git(&ord, "false");
    let _ = git(&ord, ["config", "user.name", "Grace Hopper"]);
    let _ = git(&ord, ["config", "user.email", "grace@example.com"]);

    let mut init_cmd = ord.command(["init"]);
    isolate_git(&mut init_cmd, &ord);
    let init = init_cmd.output().unwrap();
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let name = ord.run(["config", "get", "--local", "user.name"]);
    assert_eq!(name.status.code(), Some(0), "{}", stderr(&name));
    assert_eq!(stdout(&name).trim(), "Grace Hopper");

    let email = ord.run(["config", "get", "--local", "user.email"]);
    assert_eq!(email.status.code(), Some(0), "{}", stderr(&email));
    assert_eq!(stdout(&email).trim(), "grace@example.com");

    // Case 2: --no-git skips Git identity import even if a Git repo exists.
    let no_git_ord = OrdHarness::new("ergonomics-init-no-git-id");
    init_git(&no_git_ord, "false");
    let _ = git(&no_git_ord, ["config", "user.name", "Should Not Import"]);
    let _ = git(&no_git_ord, ["config", "user.email", "skip@example.com"]);

    let mut init_no_git = no_git_ord.command(["init", "--no-git"]);
    isolate_git(&mut init_no_git, &no_git_ord);
    let out = init_no_git.output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        no_git_ord
            .run(["config", "get", "--local", "user.name"])
            .status
            .code(),
        Some(1)
    );

    // Case 3: Existing user-global user.name is preserved while unset user.email is imported.
    let global_ord = OrdHarness::new("ergonomics-init-global-pref");
    init_git(&global_ord, "false");
    let _ = git(&global_ord, ["config", "user.name", "Git Name"]);
    let _ = git(&global_ord, ["config", "user.email", "git@example.com"]);

    let set_global = global_ord.run(["config", "set", "--global", "user.name", "Global Name"]);
    assert_eq!(set_global.status.code(), Some(0), "{}", stderr(&set_global));

    let mut init_global = global_ord.command(["init"]);
    isolate_git(&mut init_global, &global_ord);
    let out = init_global.output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // Effective user.name stays Global Name and is NOT written to local preferences.
    let eff_name = global_ord.run(["config", "get", "user.name"]);
    assert_eq!(eff_name.status.code(), Some(0), "{}", stderr(&eff_name));
    assert_eq!(stdout(&eff_name).trim(), "Global Name");
    assert_eq!(
        global_ord
            .run(["config", "get", "--local", "user.name"])
            .status
            .code(),
        Some(1)
    );
    // Unset user.email IS imported locally.
    let local_email = global_ord.run(["config", "get", "--local", "user.email"]);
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
    let ord = OrdHarness::new("ergonomics-init-non-utf8-git-id");
    init_git(&ord, "false");
    let _ = git(&ord, ["config", "user.email", "valid@example.com"]);

    // Append raw non-UTF-8 user.name directly to .git/config.
    let git_config_path = ord.work().join(".git/config");
    let mut bytes = fs::read(&git_config_path).unwrap();
    bytes.extend_from_slice(b"\n[user]\n\tname = bad-\xff-name\n");
    fs::write(&git_config_path, bytes).unwrap();

    let mut init_cmd = ord.command(["init"]);
    isolate_git(&mut init_cmd, &ord);
    let init = init_cmd.output().unwrap();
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
        ord.run(["config", "get", "--local", "user.name"])
            .status
            .code(),
        Some(1)
    );
    let email = ord.run(["config", "get", "--local", "user.email"]);
    assert_eq!(email.status.code(), Some(0), "{}", stderr(&email));
    assert_eq!(stdout(&email).trim(), "valid@example.com");
}
