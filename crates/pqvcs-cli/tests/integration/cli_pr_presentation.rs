//! End-to-end presentation, sanitization, paging, and diagnostic tests for
//! all 14 forge-backed `ord pr` subcommands.

#[cfg(unix)]
mod unix_pr_presentation_tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use pqvcs_cli::term::strip_ansi;
    use pqvcs_cli_test_support::git::{git_ok, init_git, ok_ord_in_process, ord_command};
    use pqvcs_cli_test_support::{shared_keys, stderr, stdout, OrdHarness, TestDir};

    use crate::unix_pty::run_ord_in_pty_with_env;

    fn make_colocated_with_remote(name: &str, remote_url: &str) -> OrdHarness {
        let ord = OrdHarness::sharing_keys(name, shared_keys());
        init_git(&ord, "false");
        ok_ord_in_process(&ord, &["init"]);
        fs::write(ord.work().join("README.md"), "hello\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "initial"]);
        git_ok(&ord, &["remote", "add", "origin", remote_url]);
        ord
    }

    fn write_executable(dir: &TestDir, name: &str, script: &str) -> PathBuf {
        let path = dir.path().join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn standard_fake_gh(dir: &TestDir) -> PathBuf {
        write_executable(
            dir,
            "fake-gh.sh",
            r#"#!/bin/sh
set -eu
case "$1:$2" in
  pr:list)
    printf '42\tAdd styling\tOPEN\talice\tmain\tfeat/style\tdeadbeef01\thttps://github.com/acme/widgets/pull/42\n'
    ;;
  pr:view)
    printf '42\tAdd styling\tOPEN\talice\tmain\tfeat/style\tdeadbeef01\thttps://github.com/acme/widgets/pull/42\tBody line 1\\nBody line 2\tfalse\n'
    ;;
  pr:diff)
    printf 'diff --git a/README.md b/README.md\nindex 1111111..2222222 100644\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-hello\n+world\n'
    ;;
  pr:create)
    printf 'https://github.com/acme/widgets/pull/42\n'
    ;;
  pr:checkout|pr:close|pr:reopen|pr:ready|pr:review|pr:merge)
    ;;
  pr:edit)
    printf 'https://github.com/acme/widgets/pull/42\n'
    ;;
  pr:checks)
    printf '[{"name":"build","state":"PASS","bucket":"pass","link":"https://ci.example/1"},{"name":"lint","state":"FAIL","bucket":"fail","link":"https://ci.example/2"},{"name":"e2e","state":"PENDING","bucket":"pending","link":"https://ci.example/3"},{"name":"docs","state":"SKIPPED","bucket":"skipping","link":"https://ci.example/4"}]\n'
    ;;
  pr:status)
    printf '{"currentBranch":{"number":42,"title":"Add styling","state":"OPEN","baseRefName":"main","headRefName":"feat/style","url":"https://github.com/acme/widgets/pull/42"},"createdBy":[{"number":42,"title":"Add styling","state":"OPEN","baseRefName":"main","headRefName":"feat/style","url":"https://github.com/acme/widgets/pull/42"}],"needsReview":[{"number":9,"title":"Review me","state":"OPEN","baseRefName":"main","headRefName":"feat/review","url":"https://github.com/acme/widgets/pull/9"}]}\n'
    ;;
  *)
    echo "unexpected gh args: $*" >&2
    exit 1
    ;;
esac
"#,
        )
    }

    #[test]
    fn cli_pr_all_14_subcommands_color_parity_and_suppression() {
        let ord = make_colocated_with_remote("pr-14-parity", "git@github.com:acme/widgets.git");
        let tools = TestDir::new_executable("pr-14-parity-tools");
        let gh = standard_fake_gh(&tools);

        // Create a local branch ahead of main so `pr create` and `pr sync` have a valid branch.
        let sw = ord_command(&ord, &["switch", "-c", "feat/style"])
            .output()
            .unwrap();
        assert!(sw.status.success(), "{sw:?}");
        fs::write(ord.work().join("style.txt"), "styled\n").unwrap();
        let sv = ord_command(&ord, &["save", "-m", "Add styling"])
            .output()
            .unwrap();
        assert!(sv.status.success(), "{sv:?}");

        let cases: &[&[&str]] = &[
            &["pr", "list"],
            &["pr", "view", "42"],
            &["pr", "create", "--dry-run", "--title", "Add styling"],
            &["pr", "sync", "--dry-run"],
            &["pr", "checkout", "42", "--dry-run"],
            &["pr", "checks", "42"],
            &["pr", "edit", "42", "--title", "New title", "--dry-run"],
            &["pr", "close", "42", "--dry-run"],
            &["pr", "reopen", "42", "--dry-run"],
            &["pr", "ready", "42", "--dry-run"],
            &["pr", "diff", "42"],
            &["pr", "status"],
            &["pr", "review", "42", "--approve", "--dry-run"],
            &["pr", "merge", "42", "--squash", "--dry-run"],
        ];
        assert_eq!(cases.len(), 14);

        for args in cases {
            let mut colored_args = vec!["--color=always"];
            colored_args.extend_from_slice(args);
            let colored = ord_command(&ord, &colored_args)
                .env("ORD_GH", &gh)
                .env_remove("NO_COLOR")
                .env("TERM", "xterm-256color")
                .output()
                .unwrap();
            assert!(
                colored.status.success(),
                "{args:?} colored failed: {}",
                stderr(&colored)
            );
            let colored_text = stdout(&colored);
            assert!(
                colored_text.as_bytes().contains(&0x1b),
                "{args:?} expected ANSI escapes under --color=always, got:\n{colored_text}"
            );

            let mut plain_args = vec!["--color=never"];
            plain_args.extend_from_slice(args);
            let plain = ord_command(&ord, &plain_args)
                .env("ORD_GH", &gh)
                .output()
                .unwrap();
            assert!(
                plain.status.success(),
                "{args:?} plain failed: {}",
                stderr(&plain)
            );
            let plain_text = stdout(&plain);
            assert!(
                !plain_text.as_bytes().contains(&0x1b),
                "{args:?} leaked ANSI under --color=never:\n{plain_text}"
            );
            assert_eq!(
                strip_ansi(&colored_text),
                plain_text,
                "{args:?} violated strip_ansi(colored) == plain"
            );

            // NO_COLOR=1 must suppress all ANSI bytes.
            let no_color = ord_command(&ord, args)
                .env("ORD_GH", &gh)
                .env("NO_COLOR", "1")
                .env("CLICOLOR_FORCE", "1")
                .output()
                .unwrap();
            assert!(no_color.status.success(), "{args:?} NO_COLOR failed");
            assert!(
                !no_color.stdout.contains(&0x1b),
                "{args:?} leaked ANSI under NO_COLOR=1"
            );

            // TERM=dumb must suppress all ANSI bytes.
            let dumb = ord_command(&ord, args)
                .env("ORD_GH", &gh)
                .env("TERM", "dumb")
                .env_remove("NO_COLOR")
                .output()
                .unwrap();
            assert!(dumb.status.success(), "{args:?} TERM=dumb failed");
            assert!(
                !dumb.stdout.contains(&0x1b),
                "{args:?} leaked ANSI under TERM=dumb"
            );

            // --json must emit zero ANSI bytes even if --color=always is set.
            let mut json_args = vec!["--color=always", "--json"];
            json_args.extend_from_slice(args);
            let json_out = ord_command(&ord, &json_args)
                .env("ORD_GH", &gh)
                .env("CLICOLOR_FORCE", "1")
                .output()
                .unwrap();
            assert!(
                json_out.status.success(),
                "{args:?} --json failed: {}",
                stderr(&json_out)
            );
            assert!(
                !json_out.stdout.contains(&0x1b),
                "{args:?} leaked ANSI under --json"
            );
        }
    }

    #[test]
    fn cli_pr_checks_styles_four_buckets_distinctly() {
        let ord =
            make_colocated_with_remote("pr-checks-buckets", "git@github.com:acme/widgets.git");
        let tools = TestDir::new_executable("pr-checks-buckets-tools");
        let gh = standard_fake_gh(&tools);

        let colored = ord_command(&ord, &["--color=always", "pr", "checks", "42"])
            .env("ORD_GH", &gh)
            .env_remove("NO_COLOR")
            .output()
            .unwrap();
        assert!(colored.status.success(), "{}", stderr(&colored));
        let colored_text = stdout(&colored);

        let plain = ord_command(&ord, &["--color=never", "pr", "checks", "42"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(plain.status.success(), "{}", stderr(&plain));
        let plain_text = stdout(&plain);

        assert_eq!(strip_ansi(&colored_text), plain_text);
        assert!(
            colored_text.contains("\x1b[1;32m[PASS]\x1b[0m"),
            "{colored_text}"
        );
        assert!(
            colored_text.contains("\x1b[1;31m[FAIL]\x1b[0m"),
            "{colored_text}"
        );
        assert!(
            colored_text.contains("\x1b[1;33m[PENDING]\x1b[0m"),
            "{colored_text}"
        );
        assert!(
            colored_text.contains("\x1b[2m[SKIPPED]\x1b[0m"),
            "{colored_text}"
        );
    }

    #[test]
    fn cli_pr_view_and_diff_sanitize_hostile_text_and_preserve_raw_diff_pipe() {
        let ord = make_colocated_with_remote("pr-hostile", "git@github.com:acme/widgets.git");
        let tools = TestDir::new_executable("pr-hostile-tools");
        let gh = write_executable(
            &tools,
            "fake-gh-hostile.sh",
            r#"#!/bin/sh
set -eu
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  printf '42\tTitle \033[31mred\007 \342\200\256bidi\tOPEN\talice\tmain\tfeat/\342\200\256evil\tdead\007beef\thttps://example.test/pr/42\tBody \033[31mline1\\n\\t\342\200\256line2\tfalse\n'
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "diff" ]; then
  printf 'diff --git a/a.txt b/a.txt\nindex 111..222 100644\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-\033[31mold\007\n+\t\342\200\256new\n'
  exit 0
fi
exit 1
"#,
        );

        // Colored (TerminalSanitized) `pr view` escapes title, refs, head, body, and patch.
        let view_colored = ord_command(&ord, &["--color=always", "pr", "view", "42"])
            .env("ORD_GH", &gh)
            .env_remove("NO_COLOR")
            .output()
            .unwrap();
        assert!(view_colored.status.success(), "{}", stderr(&view_colored));
        let view_stripped = strip_ansi(&stdout(&view_colored));
        assert!(
            view_stripped.contains("Title \\x1b[31mred\\x07 \\xe2\\x80\\xaebidi"),
            "{view_stripped}"
        );
        assert!(
            view_stripped.contains("feat/\\xe2\\x80\\xaeevil"),
            "{view_stripped}"
        );
        assert!(view_stripped.contains("dead\\x07beef"), "{view_stripped}");
        assert!(
            view_stripped.contains("Body \\x1b[31mline1\n\t\\xe2\\x80\\xaeline2"),
            "{view_stripped}"
        );
        assert!(
            view_stripped.contains("-\\x1b[31mold\\x07\n"),
            "{view_stripped}"
        );
        assert!(
            view_stripped.contains("+\t\\xe2\\x80\\xaenew\n"),
            "{view_stripped}"
        );
        assert!(!view_stripped.contains('\u{202e}'), "{view_stripped}");
        assert!(!view_stripped.contains('\x07'), "{view_stripped}");

        // Colored (TerminalSanitized) `pr diff` escapes hostile bytes in patch.
        let diff_colored = ord_command(&ord, &["--color=always", "pr", "diff", "42"])
            .env("ORD_GH", &gh)
            .env_remove("NO_COLOR")
            .output()
            .unwrap();
        assert!(diff_colored.status.success(), "{}", stderr(&diff_colored));
        let diff_stripped = strip_ansi(&stdout(&diff_colored));
        assert!(
            diff_stripped.contains("-\\x1b[31mold\\x07\n"),
            "{diff_stripped}"
        );
        assert!(
            diff_stripped.contains("+\t\\xe2\\x80\\xaenew\n"),
            "{diff_stripped}"
        );
        assert!(!diff_stripped.contains('\u{202e}'), "{diff_stripped}");
        assert!(!diff_stripped.contains('\x07'), "{diff_stripped}");

        // Piped (Raw) `pr diff` preserves raw bytes verbatim so `git apply` / `ord apply` works.
        let diff_raw = ord_command(&ord, &["pr", "diff", "42"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(diff_raw.status.success(), "{}", stderr(&diff_raw));
        assert!(
            diff_raw.stdout.windows(7).any(|w| w == b"-\x1b[31mo"),
            "expected raw ANSI bytes preserved in piped PatchRenderMode::Raw"
        );
        assert!(
            diff_raw.stdout.contains(&0x07),
            "expected raw C0 byte preserved in piped PatchRenderMode::Raw"
        );
        assert!(
            stdout(&diff_raw).contains('\u{202e}'),
            "expected raw bidi byte preserved in piped PatchRenderMode::Raw"
        );
    }

    #[test]
    fn cli_pr_list_view_and_diff_honor_pager_no_pager_and_quiet() {
        let ord = make_colocated_with_remote("pr-pager", "git@github.com:acme/widgets.git");
        let tools = TestDir::new_executable("pr-pager-tools");
        let gh = standard_fake_gh(&tools);
        let pager_log = tools.path().join("pager.log");
        let fake_pager = write_executable(
            &tools,
            "fake-pager.sh",
            &format!(
                "#!/bin/sh\nprintf 'PAGED\\n' >> \"{log}\"\ncat\n",
                log = pager_log.display()
            ),
        );

        let config_home = tools.path().join("config-home");
        fs::create_dir_all(&config_home).unwrap();
        let cfg = ord_command(
            &ord,
            &[
                "config",
                "set",
                "--global",
                "ui.pager",
                fake_pager.to_str().unwrap(),
            ],
        )
        .env("ORD_CONFIG_HOME", &config_home)
        .output()
        .unwrap();
        assert!(cfg.status.success(), "{}", stderr(&cfg));

        let env_pairs: Vec<(&str, Option<&OsStr>)> = vec![
            ("ORD_GH", Some(gh.as_os_str())),
            ("ORD_CONFIG_HOME", Some(config_home.as_os_str())),
            ("TERM", Some(OsStr::new("xterm-256color"))),
        ];

        for args in [
            &["pr", "list"][..],
            &["pr", "view", "42"][..],
            &["pr", "diff", "42"][..],
        ] {
            let _ = fs::remove_file(&pager_log);
            let paged = run_ord_in_pty_with_env(&ord, args, &env_pairs, b"");
            assert!(
                paged.status.success(),
                "{args:?} PTY failed: {}",
                paged.text
            );
            let log = fs::read_to_string(&pager_log).unwrap_or_default();
            assert!(
                log.contains("PAGED"),
                "{args:?} did not route through ui.pager; log={log:?}, text={:?}",
                paged.text
            );

            // --no-pager must bypass the configured pager.
            let _ = fs::remove_file(&pager_log);
            let mut no_pager_args = vec!["--no-pager"];
            no_pager_args.extend_from_slice(args);
            let unpaged = run_ord_in_pty_with_env(&ord, &no_pager_args, &env_pairs, b"");
            assert!(
                unpaged.status.success(),
                "{args:?} --no-pager failed: {}",
                unpaged.text
            );
            assert!(
                !pager_log.exists(),
                "{args:?} --no-pager unexpectedly invoked pager"
            );

            // --quiet must suppress human output and skip the pager.
            let mut quiet_args = vec!["--quiet"];
            quiet_args.extend_from_slice(args);
            let quiet = ord_command(&ord, &quiet_args)
                .env("ORD_GH", &gh)
                .env("ORD_CONFIG_HOME", &config_home)
                .output()
                .unwrap();
            assert!(quiet.status.success(), "{args:?} --quiet failed");
            assert!(
                quiet.stdout.is_empty(),
                "{args:?} --quiet emitted unexpected stdout: {:?}",
                stdout(&quiet)
            );
        }
    }

    #[test]
    fn cli_pr_forge_errors_preserve_multiline_stderr_exit_status_and_hints() {
        let ord = make_colocated_with_remote("pr-forge-diag", "git@github.com:acme/widgets.git");
        let tools = TestDir::new_executable("pr-forge-diag-tools");

        // 1. Missing binary hint.
        let missing = ord_command(&ord, &["pr", "list"])
            .env("ORD_GH", tools.path().join("does-not-exist-gh"))
            .output()
            .unwrap();
        assert!(!missing.status.success());
        let missing_err = stderr(&missing);
        assert!(
            missing_err.contains("gh could not be started"),
            "{missing_err}"
        );
        assert!(
            missing_err.contains("install the forge CLI"),
            "{missing_err}"
        );

        // 2. Auth failure with multi-line stderr & control bytes on `gh`.
        let gh_auth = write_executable(
            &tools,
            "gh-auth.sh",
            r#"#!/bin/sh
printf 'line 1: \033[31mTo get started\nline 2: please run gh auth login\n' >&2
exit 4
"#,
        );
        let auth = ord_command(&ord, &["pr", "list"])
            .env("ORD_GH", &gh_auth)
            .output()
            .unwrap();
        assert!(!auth.status.success());
        let auth_err = stderr(&auth);
        assert!(auth_err.contains("exit status 4"), "{auth_err}");
        assert!(
            auth_err.contains("line 1: \\x1b[31mTo get started"),
            "{auth_err}"
        );
        assert!(
            auth_err.contains("line 2: please run gh auth login"),
            "{auth_err}"
        );
        assert!(
            auth_err.contains("authenticate your forge CLI"),
            "{auth_err}"
        );

        // 3. Rate limit on `glab` with multi-line stderr.
        let glab_rate = write_executable(
            &tools,
            "glab-rate.sh",
            "#!/bin/sh\nprintf 'HTTP 429 Too Many Requests\\nAPI rate limit exceeded\\n' >&2\nexit 7\n",
        );
        let rate = ord_command(
            &ord,
            &["pr", "list", "--forge", "gitlab", "--repo", "org/proj"],
        )
        .env("ORD_GLAB", &glab_rate)
        .output()
        .unwrap();
        assert!(!rate.status.success());
        let rate_err = stderr(&rate);
        assert!(rate_err.contains("exit status 7"), "{rate_err}");
        assert!(
            rate_err.contains("HTTP 429 Too Many Requests"),
            "{rate_err}"
        );
        assert!(rate_err.contains("API rate limit exceeded"), "{rate_err}");
        assert!(rate_err.contains("rate limit"), "{rate_err}");

        // 4. Merge conflict / branch protection on `gh`.
        let gh_conflict = write_executable(
            &tools,
            "gh-conflict.sh",
            "#!/bin/sh\nprintf 'GraphQL: Pull request #42 is not mergeable\\nmerge conflict in src/lib.rs\\n' >&2\nexit 1\n",
        );
        let conflict = ord_command(&ord, &["pr", "merge", "42"])
            .env("ORD_GH", &gh_conflict)
            .output()
            .unwrap();
        assert!(!conflict.status.success());
        let conflict_err = stderr(&conflict);
        assert!(conflict_err.contains("exit status 1"), "{conflict_err}");
        assert!(conflict_err.contains("is not mergeable"), "{conflict_err}");
        assert!(
            conflict_err.contains("merge conflict in src/lib.rs"),
            "{conflict_err}"
        );
        assert!(
            conflict_err.contains("resolve merge conflicts"),
            "{conflict_err}"
        );
    }
}
