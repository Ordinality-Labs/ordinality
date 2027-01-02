use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use super::fast_path::{match_fast_path, FastPath, FastPathCommand};
use crate::term::{Presentation, TimeChoice, UiPreferences, Verbosity};

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn fast_path(
    command: FastPathCommand,
    json: bool,
    change_dir: &[&str],
    repository: Option<&str>,
) -> FastPath {
    FastPath {
        command,
        json,
        color: None,
        no_pager: false,
        time: None,
        non_interactive: false,
        lock_timeout: None,
        quiet: false,
        verbose: false,
        change_dir: change_dir.iter().map(PathBuf::from).collect(),
        repository: repository.map(PathBuf::from),
    }
}

fn log_cmd(count: Option<u64>) -> FastPathCommand {
    FastPathCommand::Log {
        count,
        revision: None,
        all: false,
        no_graph: false,
        stat: false,
        reverse: false,
    }
}

fn diff_cmd(revision: Option<&str>, stat: bool) -> FastPathCommand {
    FastPathCommand::Diff {
        revision: revision.map(str::to_owned),
        stat,
    }
}

fn show_cmd(revision: Option<&str>, stat: bool) -> FastPathCommand {
    FastPathCommand::Show {
        revision: revision.map(str::to_owned),
        stat,
    }
}

#[test]
fn fast_path_matches_trailing_directory_flags_and_read_commands() {
    assert_eq!(
        match_fast_path(&os_args(&["version", "-C", "."])),
        Some(fast_path(FastPathCommand::Version, false, &["."], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["version", "-R.", "--json"])),
        Some(fast_path(FastPathCommand::Version, true, &[], Some(".")))
    );
    assert_eq!(
        match_fast_path(&os_args(&["status", "-C", "."])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: false },
            false,
            &["."],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C", "a", "status", "-Cb", "--no-snapshot"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            false,
            &["a", "b"],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["status", "--repository=repo", "--json"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: false },
            true,
            &[],
            Some("repo")
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "list", "-C", "repo"])),
        Some(fast_path(
            FastPathCommand::ConfigList {
                global: false,
                local: false,
            },
            false,
            &["repo"],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "-R", "repo", "get", "format"])),
        Some(fast_path(
            FastPathCommand::ConfigGet {
                key: "format".to_owned(),
                global: false,
                local: false,
            },
            false,
            &[],
            Some("repo")
        ))
    );

    assert_eq!(
        match_fast_path(&os_args(&["who"])),
        Some(fast_path(FastPathCommand::Who, false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["who", "--json", "-C", "repo"])),
        Some(fast_path(FastPathCommand::Who, true, &["repo"], None))
    );

    assert_eq!(
        match_fast_path(&os_args(&["branch"])),
        Some(fast_path(FastPathCommand::BranchList, false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["bookmark", "--json"])),
        Some(fast_path(FastPathCommand::BranchList, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["branch", "list", "-R", "repo"])),
        Some(fast_path(
            FastPathCommand::BranchList,
            false,
            &[],
            Some("repo")
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["bookmark", "-C", "repo", "list", "--json"])),
        Some(fast_path(
            FastPathCommand::BranchList,
            true,
            &["repo"],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["branch", "-v"])),
        Some(FastPath {
            verbose: true,
            ..fast_path(FastPathCommand::BranchList, false, &[], None)
        })
    );

    assert_eq!(
        match_fast_path(&os_args(&["diff"])),
        Some(fast_path(diff_cmd(None, false), false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["diff", "--repository", "repo", "--json"])),
        Some(fast_path(diff_cmd(None, false), true, &[], Some("repo")))
    );
    assert_eq!(
        match_fast_path(&os_args(&["diff", "--stat"])),
        Some(fast_path(diff_cmd(None, true), false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["diff", "-r", "@"])),
        Some(fast_path(diff_cmd(Some("@"), false), false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["diff", "-r@-", "--stat"])),
        Some(fast_path(diff_cmd(Some("@-"), true), false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["diff", "--revision", "@", "--json"])),
        Some(fast_path(diff_cmd(Some("@"), false), true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["diff", "--revision=@-", "--stat"])),
        Some(fast_path(diff_cmd(Some("@-"), true), false, &[], None))
    );

    assert_eq!(
        match_fast_path(&os_args(&["log"])),
        Some(fast_path(log_cmd(None), false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["log", "-n", "1"])),
        Some(fast_path(log_cmd(Some(1)), false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["log", "-n10", "-C", "repo", "--json"])),
        Some(fast_path(log_cmd(Some(10)), true, &["repo"], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["log", "-n0", "--no-pager"])),
        Some(FastPath {
            no_pager: true,
            ..fast_path(log_cmd(Some(0)), false, &[], None)
        })
    );
    assert_eq!(
        match_fast_path(&os_args(&["log", "-r", "@", "--no-graph", "--all"])),
        Some(fast_path(
            FastPathCommand::Log {
                count: None,
                revision: Some("@".to_owned()),
                all: true,
                no_graph: true,
                stat: false,
                reverse: false,
            },
            false,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&[
            "log",
            "--revision=@-",
            "-n5",
            "--stat",
            "--reverse",
        ])),
        Some(fast_path(
            FastPathCommand::Log {
                count: Some(5),
                revision: Some("@-".to_owned()),
                all: false,
                no_graph: false,
                stat: true,
                reverse: true,
            },
            false,
            &[],
            None
        ))
    );

    assert_eq!(
        match_fast_path(&os_args(&["context"])),
        Some(fast_path(FastPathCommand::Context, false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["context", "-Rrepo", "--json"])),
        Some(fast_path(FastPathCommand::Context, true, &[], Some("repo")))
    );

    assert_eq!(
        match_fast_path(&os_args(&["show"])),
        Some(fast_path(show_cmd(None, false), false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["show", "--json", "-C", "repo"])),
        Some(fast_path(show_cmd(None, false), true, &["repo"], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["show", "@-"])),
        Some(fast_path(show_cmd(Some("@-"), false), false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["show", "--stat"])),
        Some(fast_path(show_cmd(None, true), false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["show", "--stat", "@-"])),
        Some(fast_path(show_cmd(Some("@-"), true), false, &[], None))
    );
}

#[test]
fn fast_path_matches_sidecar_global_flags_and_time_option() {
    // ord -C <repo> --lock-timeout 5s --no-pager --json status --no-snapshot
    assert_eq!(
        match_fast_path(&os_args(&[
            "-C",
            "repo",
            "--lock-timeout",
            "5s",
            "--no-pager",
            "--json",
            "status",
            "--no-snapshot",
        ])),
        Some(FastPath {
            no_pager: true,
            lock_timeout: Some(Duration::from_secs(5)),
            ..fast_path(
                FastPathCommand::Status { no_snapshot: true },
                true,
                &["repo"],
                None,
            )
        })
    );

    // ord --lock-timeout 5s --non-interactive --json branch list
    assert_eq!(
        match_fast_path(&os_args(&[
            "--lock-timeout",
            "5s",
            "--non-interactive",
            "--json",
            "branch",
            "list",
        ])),
        Some(FastPath {
            non_interactive: true,
            lock_timeout: Some(Duration::from_secs(5)),
            ..fast_path(FastPathCommand::BranchList, true, &[], None)
        })
    );

    // ord --time utc log -n 10
    assert_eq!(
        match_fast_path(&os_args(&["--time", "utc", "log", "-n", "10"])),
        Some(FastPath {
            time: Some(TimeChoice::Utc),
            ..fast_path(log_cmd(Some(10)), false, &[], None)
        })
    );

    // Trailing forms and `=` syntax for --lock-timeout, --non-interactive, --time
    assert_eq!(
        match_fast_path(&os_args(&[
            "status",
            "--lock-timeout=500ms",
            "--non-interactive",
            "--time=relative",
        ])),
        Some(FastPath {
            time: Some(TimeChoice::Relative),
            non_interactive: true,
            lock_timeout: Some(Duration::from_millis(500)),
            ..fast_path(
                FastPathCommand::Status { no_snapshot: false },
                false,
                &[],
                None
            )
        })
    );

    // ord-tui log invocation with --all and -n
    assert_eq!(
        match_fast_path(&os_args(&[
            "-C",
            "repo",
            "--lock-timeout",
            "2m",
            "--no-pager",
            "--json",
            "log",
            "--all",
            "-n",
            "100",
        ])),
        Some(FastPath {
            no_pager: true,
            lock_timeout: Some(Duration::from_secs(120)),
            ..fast_path(
                FastPathCommand::Log {
                    count: Some(100),
                    revision: None,
                    all: true,
                    no_graph: false,
                    stat: false,
                    reverse: false,
                },
                true,
                &["repo"],
                None,
            )
        })
    );
}

#[test]
fn fast_path_rejects_trailing_dir_conflicts_and_unsupported_read_flags() {
    for args in [
        &["-C", ".", "status", "-R", "."][..],
        &["-R", ".", "status", "-C", "."],
        &["status", "-C", ".", "-R", "."],
        &["status", "-R", "a", "-R", "b"],
        &["status", "--repository", "a", "--repository=b"],
        &["status", "-C"],
        &["status", "-C", ""],
        &["status", "-C", "-h"],
        &["status", "-R"],
        &["status", "-R", "-h"],
        &["status", "--repository"],
        &["status", "--repository="],
        &["status", "--time"],
        &["status", "--time="],
        &["status", "--time", "invalid"],
        &["status", "--time=UTC"],
        &["status", "--time", "utc", "--time=relative"],
        &["status", "--lock-timeout"],
        &["status", "--lock-timeout="],
        &["status", "--lock-timeout", "invalid"],
        &["status", "--lock-timeout", "-5s"],
        &["status", "--lock-timeout", "5s", "--lock-timeout=10s"],
        &["status", "--non-interactive", "--non-interactive"],
        &["who", "file.txt"],
        &["who", "-r", "@", "file.txt"],
        &["who", "-h"],
        &["branch", "list", "-v"],
        &["branch", "list", "--verbose"],
        &["bookmark", "list", "-v"],
        &["bookmark", "list", "--verbose"],
        &["-v", "branch", "list"],
        &["branch", "-v", "list"],
        &["branch", "list", "list"],
        &["branch", "create", "feat"],
        &["branch", "--help"],
        &["diff", "file.txt"],
        &["diff", "-r"],
        &["diff", "-r", ""],
        &["diff", "-r", "-h"],
        &["diff", "--revision="],
        &["diff", "-r", "@", "-r", "@-"],
        &["diff", "-r@", "--revision=@-"],
        &["diff", "--stat", "--stat"],
        &["diff", "--from", "@-", "--to", "@"],
        &["diff", "--", "file.txt"],
        &["log", "-n"],
        &["log", "-n", ""],
        &["log", "-n", "-1"],
        &["log", "-n", "abc"],
        &["log", "-n", "+1"],
        &["log", "-n+1"],
        &["log", "-n", "1", "-n", "2"],
        &["log", "-n1", "-n2"],
        &["log", "-r"],
        &["log", "-r", ""],
        &["log", "-r", "-n", "1"],
        &["log", "--revision="],
        &["log", "-r", "@", "--revision", "@-"],
        &["log", "--no-graph", "--no-graph"],
        &["log", "--all", "--all"],
        &["log", "--stat", "--stat"],
        &["log", "--reverse", "--reverse"],
        &["log", "--limit", "5"],
        &["log", "--oneline"],
        &["log", "--revisions", "@"],
        &["log", "--ops"],
        &["log", "--", "file.txt"],
        &["log", "--help"],
        &["context", "--section", "status"],
        &["context", "--max-bytes", "1024"],
        &["show", "-r", "@"],
        &["show", "--revision", "@"],
        &["show", "--stat", "--stat"],
        &["show", "@-", "file.txt"],
        &["show", "--", "@-"],
    ] {
        assert_eq!(match_fast_path(&os_args(args)), None, "args={args:?}");
    }
}

#[cfg(unix)]
#[test]
fn fast_path_rejects_non_utf8_trailing_dir_and_log_count() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let bad = OsStr::from_bytes(b"\xff").to_os_string();
    assert_eq!(
        match_fast_path(&[OsString::from("status"), OsString::from("-C"), bad.clone()]),
        None
    );
    assert_eq!(
        match_fast_path(&[OsString::from("log"), OsString::from("-n"), bad]),
        None
    );
}

#[test]
fn fast_path_read_commands_and_trailing_dir_flags_match_clap_parity() {
    let dir = pqvcs_cli_test_support::TestDir::new("cli-fast-path-read-parity");
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    let init_out = crate::run_in_process(&repo_dir, ["init", "--no-git"]);
    assert_eq!(
        init_out.exit_code,
        0,
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    std::fs::write(repo_dir.join("hello.txt"), "hello world\n").unwrap();
    let save_out = crate::run_in_process(&repo_dir, ["save", "-m", "initial commit"]);
    assert_eq!(
        save_out.exit_code,
        0,
        "save failed: {}",
        String::from_utf8_lossy(&save_out.stderr)
    );
    std::fs::write(repo_dir.join("hello.txt"), "hello fast path\n").unwrap();

    let cases: &[&[&str]] = &[
        &["status", "-C", "repo"],
        &["status", "-R", "repo", "--json"],
        &[
            "-C",
            "repo",
            "--lock-timeout",
            "5s",
            "--no-pager",
            "--json",
            "status",
            "--no-snapshot",
        ],
        &[
            "-C",
            "repo",
            "--lock-timeout=5s",
            "--non-interactive",
            "--json",
            "branch",
            "list",
        ],
        &["who", "-C", "repo"],
        &["who", "--repository=repo", "--json"],
        &["branch", "-C", "repo"],
        &["branch", "list", "-R", "repo", "--json"],
        &["bookmark", "-C", "repo", "--json"],
        &["diff", "-C", "repo"],
        &["diff", "-R", "repo", "--json"],
        &["diff", "-C", "repo", "--stat"],
        &["diff", "-C", "repo", "-r", "@"],
        &["diff", "-C", "repo", "--revision=@-", "--stat", "--json"],
        &["log", "-C", "repo"],
        &["log", "-n", "1", "-C", "repo"],
        &["log", "-n1", "--repository=repo", "--json"],
        &["--time", "utc", "-C", "repo", "log", "-n", "10"],
        &[
            "--time=relative",
            "-C",
            "repo",
            "log",
            "-n",
            "1",
            "--no-graph",
        ],
        &["log", "-C", "repo", "--all", "-n", "2", "--json"],
        &["log", "-C", "repo", "-r", "@", "--stat", "--reverse"],
        &["context", "-C", "repo"],
        &["context", "-R", "repo", "--json"],
        &["show", "-C", "repo"],
        &["show", "-R", "repo", "--json"],
        &["show", "-C", "repo", "@-"],
        &["show", "-C", "repo", "--stat"],
        &["show", "-C", "repo", "@-", "--stat", "--json"],
    ];

    for &args in cases {
        let os = os_args(args);
        let fast =
            match_fast_path(&os).unwrap_or_else(|| panic!("expected fast path match for {args:?}"));
        let fast_out = crate::run_in_process(dir.path(), args.iter().copied());
        assert_eq!(
            fast_out.exit_code,
            0,
            "fast path failed for {args:?}: {}",
            String::from_utf8_lossy(&fast_out.stderr)
        );

        let mut argv = vec![OsString::from("ord")];
        argv.extend(os);
        let cli = super::dispatch::parse_cli_from(&argv)
            .unwrap_or_else(|e| panic!("clap parse failed for {args:?}: {e}"));
        assert_eq!(fast.lock_timeout, cli.global.lock_timeout, "args={args:?}");
        assert_eq!(
            fast.non_interactive, cli.global.non_interactive,
            "args={args:?}"
        );
        assert_eq!(fast.time, cli.global.time, "args={args:?}");

        let presentation = if fast.is_json() {
            Presentation::json()
        } else {
            Presentation::resolve_with_tty_probes_and_prefs(
                cli.global.color,
                cli.global.no_pager,
                cli.global.time,
                false,
                Verbosity::Normal,
                &UiPreferences::default(),
                || false,
                || false,
            )
        };
        let clap_stdout = crate::commands::OutputBuffer::new();
        let clap_stderr = crate::commands::OutputBuffer::new();
        super::run_with_sinks(
            &cli,
            Some(dir.path()),
            Some((clap_stdout.clone(), clap_stderr.clone())),
            None,
            presentation,
            None,
            None,
        )
        .unwrap_or_else(|e| panic!("clap run failed for {args:?}: {e}"));

        assert_eq!(
            String::from_utf8(fast_out.stdout).unwrap(),
            String::from_utf8(clap_stdout.take_bytes()).unwrap(),
            "stdout mismatch for {args:?}"
        );
        assert_eq!(
            String::from_utf8(fast_out.stderr).unwrap(),
            String::from_utf8(clap_stderr.take_bytes()).unwrap(),
            "stderr mismatch for {args:?}"
        );
    }

    // Trailing -C and -R conflict must fall back to clap and fail with exit code 2.
    let conflict_out = crate::run_in_process(dir.path(), ["status", "-C", "repo", "-R", "repo"]);
    assert_eq!(
        conflict_out.exit_code,
        2,
        "expected usage error for conflicting -C and -R, got stderr: {}",
        String::from_utf8_lossy(&conflict_out.stderr)
    );
}
