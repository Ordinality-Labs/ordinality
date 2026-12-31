//! End-to-end presentation, sanitization, paging, and diagnostic tests for
//! all 14 forge-backed `ord pr` subcommands.

#[cfg(unix)]
mod unix_pr_presentation_tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use pqvcs_cli::term::strip_ansi;
    use pqvcs_cli_test_support::forge::{
        mock_forge_commands, ForgeCommandGuard, ForgeCommandOutput,
    };
    use pqvcs_cli_test_support::git::{
        colocated_with_remote, ok_ord_in_process, run_ord_in_process_with_env,
    };
    use pqvcs_cli_test_support::{stderr, stdout, OrdHarness, TestDir};

    use crate::unix_pty::run_ord_in_pty_with_env;

    fn run_ord_with_env(
        ord: &OrdHarness,
        args: &[&str],
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> std::process::Output {
        run_ord_in_process_with_env(ord, &ord.work(), args, extra_env)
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

    fn mock_standard_gh() -> ForgeCommandGuard {
        mock_forge_commands(|tool, args| {
            assert_eq!(tool, "gh");
            match (args.first().map(String::as_str), args.get(1).map(String::as_str)) {
                (Some("pr"), Some("list")) => ForgeCommandOutput::ok(
                    "42\tAdd styling\tOPEN\talice\tmain\tfeat/style\tdeadbeef01\thttps://github.com/acme/widgets/pull/42\n",
                ),
                (Some("pr"), Some("view")) => ForgeCommandOutput::ok(
                    "42\tAdd styling\tOPEN\talice\tmain\tfeat/style\tdeadbeef01\thttps://github.com/acme/widgets/pull/42\tBody line 1\\nBody line 2\tfalse\n",
                ),
                (Some("pr"), Some("diff")) => ForgeCommandOutput::ok(
                    "diff --git a/README.md b/README.md\nindex 1111111..2222222 100644\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-hello\n+world\n",
                ),
                (Some("pr"), Some("create")) | (Some("pr"), Some("edit")) => {
                    ForgeCommandOutput::ok("https://github.com/acme/widgets/pull/42\n")
                }
                (Some("pr"), Some("checkout" | "close" | "reopen" | "ready" | "review" | "merge")) => {
                    ForgeCommandOutput::ok("")
                }
                (Some("pr"), Some("checks")) => ForgeCommandOutput::ok(
                    "[{\"name\":\"build\",\"state\":\"PASS\",\"bucket\":\"pass\",\"link\":\"https://ci.example/1\"},{\"name\":\"lint\",\"state\":\"FAIL\",\"bucket\":\"fail\",\"link\":\"https://ci.example/2\"},{\"name\":\"e2e\",\"state\":\"PENDING\",\"bucket\":\"pending\",\"link\":\"https://ci.example/3\"},{\"name\":\"docs\",\"state\":\"SKIPPED\",\"bucket\":\"skipping\",\"link\":\"https://ci.example/4\"}]\n",
                ),
                (Some("pr"), Some("status")) => ForgeCommandOutput::ok(
                    "{\"currentBranch\":{\"number\":42,\"title\":\"Add styling\",\"state\":\"OPEN\",\"baseRefName\":\"main\",\"headRefName\":\"feat/style\",\"url\":\"https://github.com/acme/widgets/pull/42\"},\"createdBy\":[{\"number\":42,\"title\":\"Add styling\",\"state\":\"OPEN\",\"baseRefName\":\"main\",\"headRefName\":\"feat/style\",\"url\":\"https://github.com/acme/widgets/pull/42\"}],\"needsReview\":[{\"number\":9,\"title\":\"Review me\",\"state\":\"OPEN\",\"baseRefName\":\"main\",\"headRefName\":\"feat/review\",\"url\":\"https://github.com/acme/widgets/pull/9\"}]}\n",
                ),
                _ => ForgeCommandOutput::err(
                    1,
                    format!("unexpected gh args: {}", args.join(" ")),
                ),
            }
        })
    }

    #[test]
    fn cli_pr_all_14_subcommands_color_parity_and_suppression() {
        let ord = colocated_with_remote("pr-14-parity", "git@github.com:acme/widgets.git");
        let _forge = mock_standard_gh();

        // Create a local branch ahead of main so `pr create` and `pr sync` have a valid branch.
        ok_ord_in_process(&ord, &["switch", "-c", "feat/style"]);
        fs::write(ord.work().join("style.txt"), "styled\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "Add styling"]);

        let cases: &[&[&str]] = &[
            &["pr", "list", "--forge", "github", "--repo", "acme/widgets"],
            &[
                "pr",
                "view",
                "42",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            &[
                "pr",
                "create",
                "--dry-run",
                "--title",
                "Add styling",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            &[
                "pr",
                "sync",
                "--dry-run",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            &[
                "pr",
                "checkout",
                "42",
                "--dry-run",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            &[
                "pr",
                "checks",
                "42",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            &[
                "pr",
                "edit",
                "42",
                "--title",
                "New title",
                "--dry-run",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            &[
                "pr",
                "close",
                "42",
                "--dry-run",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            &[
                "pr",
                "reopen",
                "42",
                "--dry-run",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            &[
                "pr",
                "ready",
                "42",
                "--dry-run",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            &[
                "pr",
                "diff",
                "42",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            &[
                "pr",
                "status",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            &[
                "pr",
                "review",
                "42",
                "--approve",
                "--dry-run",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            &[
                "pr",
                "merge",
                "42",
                "--squash",
                "--dry-run",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
        ];
        assert_eq!(cases.len(), 14);

        for args in cases {
            let mut colored_args = vec!["--color=always"];
            colored_args.extend_from_slice(args);
            let colored = run_ord_with_env(
                &ord,
                &colored_args,
                &[
                    ("NO_COLOR", None),
                    ("CLICOLOR_FORCE", None),
                    ("TERM", Some(OsStr::new("xterm-256color"))),
                ],
            );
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
            let plain = run_ord_with_env(
                &ord,
                &plain_args,
                &[
                    ("NO_COLOR", None),
                    ("CLICOLOR_FORCE", None),
                    ("TERM", Some(OsStr::new("xterm-256color"))),
                ],
            );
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
            let no_color = run_ord_with_env(
                &ord,
                args,
                &[
                    ("NO_COLOR", Some(OsStr::new("1"))),
                    ("CLICOLOR_FORCE", Some(OsStr::new("1"))),
                    ("TERM", Some(OsStr::new("xterm-256color"))),
                ],
            );
            assert!(no_color.status.success(), "{args:?} NO_COLOR failed");
            assert!(
                !no_color.stdout.contains(&0x1b),
                "{args:?} leaked ANSI under NO_COLOR=1"
            );

            // TERM=dumb must suppress all ANSI bytes.
            let dumb = run_ord_with_env(
                &ord,
                args,
                &[
                    ("NO_COLOR", None),
                    ("CLICOLOR_FORCE", None),
                    ("TERM", Some(OsStr::new("dumb"))),
                ],
            );
            assert!(dumb.status.success(), "{args:?} TERM=dumb failed");
            assert!(
                !dumb.stdout.contains(&0x1b),
                "{args:?} leaked ANSI under TERM=dumb"
            );

            // --json must emit zero ANSI bytes even if --color=always is set.
            let mut json_args = vec!["--color=always", "--json"];
            json_args.extend_from_slice(args);
            let json_out = run_ord_with_env(
                &ord,
                &json_args,
                &[
                    ("NO_COLOR", None),
                    ("CLICOLOR_FORCE", Some(OsStr::new("1"))),
                    ("TERM", Some(OsStr::new("xterm-256color"))),
                ],
            );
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
        let ord = colocated_with_remote("pr-checks-buckets", "git@github.com:acme/widgets.git");
        let _forge = mock_standard_gh();

        let colored = run_ord_with_env(
            &ord,
            &[
                "--color=always",
                "pr",
                "checks",
                "42",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            &[
                ("NO_COLOR", None),
                ("CLICOLOR_FORCE", None),
                ("TERM", Some(OsStr::new("xterm-256color"))),
            ],
        );
        assert!(colored.status.success(), "{}", stderr(&colored));
        let colored_text = stdout(&colored);

        let plain = run_ord_with_env(
            &ord,
            &[
                "--color=never",
                "pr",
                "checks",
                "42",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            &[
                ("NO_COLOR", None),
                ("CLICOLOR_FORCE", None),
                ("TERM", Some(OsStr::new("xterm-256color"))),
            ],
        );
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
        let ord = colocated_with_remote("pr-hostile", "git@github.com:acme/widgets.git");
        let _forge = mock_forge_commands(|tool, args| {
            assert_eq!(tool, "gh");
            match (args.first().map(String::as_str), args.get(1).map(String::as_str)) {
                (Some("pr"), Some("view")) => ForgeCommandOutput::ok(
                    "42\tTitle \x1b[31mred\x07 \u{202e}bidi\tOPEN\talice\tmain\tfeat/\u{202e}evil\tdead\x07beef\thttps://example.test/pr/42\tBody \x1b[31mline1\\n\\t\u{202e}line2\tfalse\n",
                ),
                (Some("pr"), Some("diff")) => ForgeCommandOutput::ok(
                    "diff --git a/a.txt b/a.txt\nindex 111..222 100644\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-\x1b[31mold\x07\n+\t\u{202e}new\n",
                ),
                _ => ForgeCommandOutput::err(1, "unexpected args"),
            }
        });

        // Colored (TerminalSanitized) `pr view` escapes title, refs, head, body, and patch.
        let view_colored = run_ord_with_env(
            &ord,
            &[
                "--color=always",
                "pr",
                "view",
                "42",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            &[
                ("NO_COLOR", None),
                ("CLICOLOR_FORCE", None),
                ("TERM", Some(OsStr::new("xterm-256color"))),
            ],
        );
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
        let diff_colored = run_ord_with_env(
            &ord,
            &[
                "--color=always",
                "pr",
                "diff",
                "42",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            &[
                ("NO_COLOR", None),
                ("CLICOLOR_FORCE", None),
                ("TERM", Some(OsStr::new("xterm-256color"))),
            ],
        );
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
        let diff_raw = run_ord_with_env(
            &ord,
            &[
                "pr",
                "diff",
                "42",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            &[
                ("NO_COLOR", None),
                ("CLICOLOR_FORCE", None),
                ("TERM", Some(OsStr::new("xterm-256color"))),
            ],
        );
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
        let ord = colocated_with_remote("pr-pager", "git@github.com:acme/widgets.git");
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
        let cfg = run_ord_with_env(
            &ord,
            &[
                "config",
                "set",
                "--global",
                "ui.pager",
                fake_pager.to_str().unwrap(),
            ],
            &[("ORD_CONFIG_HOME", Some(config_home.as_os_str()))],
        );
        assert!(cfg.status.success(), "{}", stderr(&cfg));

        let env_pairs: Vec<(&str, Option<&OsStr>)> = vec![
            ("ORD_GH", Some(gh.as_os_str())),
            ("ORD_CONFIG_HOME", Some(config_home.as_os_str())),
            ("TERM", Some(OsStr::new("xterm-256color"))),
        ];

        for args in [
            &["pr", "list", "--forge", "github", "--repo", "acme/widgets"][..],
            &[
                "pr",
                "view",
                "42",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ][..],
            &[
                "pr",
                "diff",
                "42",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ][..],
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
            let quiet = run_ord_with_env(
                &ord,
                &quiet_args,
                &[
                    ("ORD_GH", Some(gh.as_os_str())),
                    ("ORD_CONFIG_HOME", Some(config_home.as_os_str())),
                ],
            );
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
        let ord = colocated_with_remote("pr-forge-diag", "git@github.com:acme/widgets.git");
        let tools = TestDir::new_executable("pr-forge-diag-tools");

        // 1. Missing binary hint.
        let missing_gh = tools.path().join("does-not-exist-gh");
        let missing = run_ord_with_env(
            &ord,
            &["pr", "list", "--forge", "github", "--repo", "acme/widgets"],
            &[("ORD_GH", Some(missing_gh.as_os_str()))],
        );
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
        {
            let _forge = mock_forge_commands(|tool, _| {
                assert_eq!(tool, "gh");
                ForgeCommandOutput::err(
                    4,
                    "line 1: \x1b[31mTo get started\nline 2: please run gh auth login\n",
                )
            });
            let auth = run_ord_with_env(
                &ord,
                &["pr", "list", "--forge", "github", "--repo", "acme/widgets"],
                &[],
            );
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
        }

        // 3. Rate limit on `glab` with multi-line stderr.
        {
            let _forge = mock_forge_commands(|tool, _| {
                assert_eq!(tool, "glab");
                ForgeCommandOutput::err(7, "HTTP 429 Too Many Requests\nAPI rate limit exceeded\n")
            });
            let rate = run_ord_with_env(
                &ord,
                &["pr", "list", "--forge", "gitlab", "--repo", "org/proj"],
                &[],
            );
            assert!(!rate.status.success());
            let rate_err = stderr(&rate);
            assert!(rate_err.contains("exit status 7"), "{rate_err}");
            assert!(
                rate_err.contains("HTTP 429 Too Many Requests"),
                "{rate_err}"
            );
            assert!(rate_err.contains("API rate limit exceeded"), "{rate_err}");
            assert!(rate_err.contains("rate limit"), "{rate_err}");
        }

        // 4. Merge conflict / branch protection on `gh`.
        {
            let _forge = mock_forge_commands(|tool, _| {
                assert_eq!(tool, "gh");
                ForgeCommandOutput::err(
                    1,
                    "GraphQL: Pull request #42 is not mergeable\nmerge conflict in src/lib.rs\n",
                )
            });
            let conflict = run_ord_with_env(
                &ord,
                &[
                    "pr",
                    "merge",
                    "42",
                    "--forge",
                    "github",
                    "--repo",
                    "acme/widgets",
                ],
                &[],
            );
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
}
