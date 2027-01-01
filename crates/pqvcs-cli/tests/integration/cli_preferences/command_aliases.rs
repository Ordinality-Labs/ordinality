//! Integration tests for command alias expansion with leading global flags
//! and rejection of aliases that shadow built-in commands.

use crate::in_process_runner::OrdHarnessInProcessExt;
use pqvcs_cli_test_support::{stderr, OrdHarness, TestDir};

#[test]
fn command_aliases_expand_after_global_flags_and_reject_new_builtins() {
    let ord = OrdHarness::shared("prefs-cmd-aliases-global-flags");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );
    let set = ord.run_in_process(["config", "set", "--global", "alias.st", "status"]);
    assert_eq!(set.status.code(), Some(0), "{}", stderr(&set));

    let assert_alias_matches = |cwd: &std::path::Path, prefix: &[&str]| {
        let alias_args: Vec<&str> = prefix.iter().copied().chain(["st"]).collect();
        let builtin_args: Vec<&str> = prefix.iter().copied().chain(["status"]).collect();
        let via_alias = ord.run_in_process_in(cwd, &alias_args);
        let via_builtin = ord.run_in_process_in(cwd, &builtin_args);
        assert_eq!(
            via_alias.status.code(),
            Some(0),
            "args={alias_args:?} stderr={}",
            stderr(&via_alias)
        );
        assert_eq!(via_alias.stdout, via_builtin.stdout, "args={alias_args:?}");
    };

    // Leading --no-pager, -q/--quiet, --color (both forms), and --time (both forms) still expand aliases.
    for prefix in [
        &["--no-pager"][..],
        &["-q"],
        &["--quiet"],
        &["--color=never"],
        &["--color", "never"],
        &["--time=utc"],
        &["--time", "utc"],
        &["--no-pager", "--quiet", "--color=never", "--time=utc"],
        &["-q", "--color", "never", "--time", "utc", "--no-pager"],
    ] {
        assert_alias_matches(&ord.work(), prefix);
    }

    // Mixed -C / -R / --repository ordering from outside the repository directory.
    let outside = TestDir::new("prefs-alias-outside-cwd");
    let repo_str = ord.work().to_string_lossy().into_owned();
    let repo_eq = format!("--repository={repo_str}");
    for prefix in [
        &["-C", &repo_str, "--no-pager", "--color=never", "--time=utc"][..],
        &[
            "--no-pager",
            "-q",
            "-C",
            &repo_str,
            "--color",
            "never",
            "--time",
            "utc",
        ],
        &["--color=never", "-R", &repo_str, "--no-pager"],
        &["--quiet", "--time=utc", &repo_eq, "--no-pager"],
    ] {
        assert_alias_matches(outside.path(), prefix);
    }

    // Missing value for value-taking global flags delegates to clap (exit code 2).
    for flag in ["--color", "--time"] {
        let out = ord.run_in_process([flag]);
        assert_eq!(out.status.code(), Some(2), "{flag}: {}", stderr(&out));
    }

    // `config set` rejects aliases shadowing `redo`, `provenance`, `gc`, and `key`.
    for builtin in ["redo", "provenance", "gc", "key"] {
        let key = format!("alias.{builtin}");
        let out = ord.run_in_process(["config", "set", "--global", &key, "status"]);
        assert_eq!(out.status.code(), Some(1), "expected rejection for {key}");
        assert!(
            stderr(&out).contains("cannot shadow a built-in command"),
            "unexpected stderr for {key}: {}",
            stderr(&out)
        );
    }
}
