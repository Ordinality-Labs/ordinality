use std::ffi::OsString;
use std::path::PathBuf;

use super::alias::expand_cli_aliases_from;
use super::fast_path::{match_fast_path, FastPath, FastPathCommand};
use crate::term::ColorChoice;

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

#[test]
fn fast_path_matches_exact_commands() {
    let config_list = FastPathCommand::ConfigList {
        global: false,
        local: false,
    };
    let config_path = FastPathCommand::ConfigPath {
        global: false,
        local: false,
    };
    assert_eq!(
        match_fast_path(&os_args(&["version"])),
        Some(fast_path(FastPathCommand::Version, false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--version"])),
        Some(fast_path(FastPathCommand::Version, false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-V"])),
        Some(fast_path(FastPathCommand::Version, false, &[], None))
    );
    for (flagged_version, expected_no_pager, expected_color) in [
        (&["--no-pager", "--version"][..], true, None),
        (&["--no-pager", "-V"], true, None),
        (
            &["--color=never", "--version"],
            false,
            Some(ColorChoice::Never),
        ),
        (
            &["--color=auto", "--version"],
            false,
            Some(ColorChoice::Auto),
        ),
        (&["--color=always", "-V"], false, Some(ColorChoice::Always)),
        (
            &["--color", "never", "--version"],
            false,
            Some(ColorChoice::Never),
        ),
        (
            &["--no-pager", "--color=never", "--version"],
            true,
            Some(ColorChoice::Never),
        ),
        (
            &["--color=never", "--no-pager", "-V"],
            true,
            Some(ColorChoice::Never),
        ),
    ] {
        assert_eq!(
            match_fast_path(&os_args(flagged_version)),
            Some(FastPath {
                no_pager: expected_no_pager,
                color: expected_color,
                ..fast_path(FastPathCommand::Version, false, &[], None)
            }),
            "args={flagged_version:?}"
        );
    }
    assert_eq!(
        match_fast_path(&os_args(&["version", "--json"])),
        Some(fast_path(FastPathCommand::Version, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "version"])),
        Some(fast_path(FastPathCommand::Version, true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C", ".", "version"])),
        Some(fast_path(FastPathCommand::Version, false, &["."], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C.", "version", "--json"])),
        Some(fast_path(FastPathCommand::Version, true, &["."], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C", "a", "-C", "b", "version"])),
        Some(fast_path(
            FastPathCommand::Version,
            false,
            &["a", "b"],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-R", ".", "version"])),
        Some(fast_path(FastPathCommand::Version, false, &[], Some(".")))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--repository", ".", "version"])),
        Some(fast_path(FastPathCommand::Version, false, &[], Some(".")))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--repository=.", "version", "--json"])),
        Some(fast_path(FastPathCommand::Version, true, &[], Some(".")))
    );
    assert_eq!(
        match_fast_path(&os_args(&["status"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: false },
            false,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["status", "--json"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: false },
            true,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "status"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: false },
            true,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["status", "--no-snapshot"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            false,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["status", "--json", "--no-snapshot"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            true,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["status", "--no-snapshot", "--json"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            true,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "status", "--no-snapshot"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            true,
            &[],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C", ".", "status"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: false },
            false,
            &["."],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&[
            "-C",
            "a",
            "-Cb",
            "status",
            "--json",
            "--no-snapshot"
        ])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            true,
            &["a", "b"],
            None
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-R", ".", "status", "--no-snapshot"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: true },
            false,
            &[],
            Some(".")
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-R.", "--json", "status"])),
        Some(fast_path(
            FastPathCommand::Status { no_snapshot: false },
            true,
            &[],
            Some(".")
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "list"])),
        Some(fast_path(config_list.clone(), false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "list", "--json"])),
        Some(fast_path(config_list.clone(), true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "--json", "list"])),
        Some(fast_path(config_list.clone(), true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "config", "list"])),
        Some(fast_path(config_list.clone(), true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C", ".", "config", "list"])),
        Some(fast_path(config_list.clone(), false, &["."], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-R", ".", "config", "list", "--json"])),
        Some(fast_path(config_list, true, &[], Some(".")))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "path"])),
        Some(fast_path(config_path.clone(), false, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "path", "--json"])),
        Some(fast_path(config_path.clone(), true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "--json", "path"])),
        Some(fast_path(config_path.clone(), true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "config", "path"])),
        Some(fast_path(config_path.clone(), true, &[], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["-C", ".", "config", "path"])),
        Some(fast_path(config_path.clone(), false, &["."], None))
    );
    assert_eq!(
        match_fast_path(&os_args(&["--repository=.", "config", "path", "--json"])),
        Some(fast_path(config_path, true, &[], Some(".")))
    );
}

#[test]
fn fast_path_matches_scripted_global_flags_and_scoped_config() {
    assert_eq!(
        match_fast_path(&os_args(&["-q", "version"])),
        Some(FastPath {
            quiet: true,
            ..fast_path(FastPathCommand::Version, false, &[], None)
        })
    );
    assert_eq!(
        match_fast_path(&os_args(&["--quiet", "version"])),
        Some(FastPath {
            quiet: true,
            ..fast_path(FastPathCommand::Version, false, &[], None)
        })
    );
    assert_eq!(
        match_fast_path(&os_args(&["-v", "version", "--no-pager", "--color=never"])),
        Some(FastPath {
            verbose: true,
            no_pager: true,
            color: Some(ColorChoice::Never),
            ..fast_path(FastPathCommand::Version, false, &[], None)
        })
    );
    assert_eq!(
        match_fast_path(&os_args(&["--verbose", "version", "--json"])),
        Some(FastPath {
            verbose: true,
            ..fast_path(FastPathCommand::Version, true, &[], None)
        })
    );
    assert_eq!(
        match_fast_path(&os_args(&[
            "--no-pager",
            "--color",
            "never",
            "-q",
            "status",
            "--no-snapshot",
        ])),
        Some(FastPath {
            color: Some(ColorChoice::Never),
            no_pager: true,
            quiet: true,
            ..fast_path(
                FastPathCommand::Status { no_snapshot: true },
                false,
                &[],
                None
            )
        })
    );
    assert_eq!(
        match_fast_path(&os_args(&[
            "status",
            "--color=always",
            "--no-pager",
            "-v",
            "--json",
        ])),
        Some(FastPath {
            color: Some(ColorChoice::Always),
            no_pager: true,
            verbose: true,
            ..fast_path(
                FastPathCommand::Status { no_snapshot: false },
                true,
                &[],
                None
            )
        })
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "list", "--global", "--no-pager"])),
        Some(FastPath {
            no_pager: true,
            ..fast_path(
                FastPathCommand::ConfigList {
                    global: true,
                    local: false,
                },
                false,
                &[],
                None,
            )
        })
    );
    assert_eq!(
        match_fast_path(&os_args(&[
            "--color",
            "auto",
            "config",
            "--no-pager",
            "list",
            "--local",
            "--json",
        ])),
        Some(FastPath {
            color: Some(ColorChoice::Auto),
            no_pager: true,
            ..fast_path(
                FastPathCommand::ConfigList {
                    global: false,
                    local: true,
                },
                true,
                &[],
                None,
            )
        })
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "path", "--local", "-q"])),
        Some(FastPath {
            quiet: true,
            ..fast_path(
                FastPathCommand::ConfigPath {
                    global: false,
                    local: true,
                },
                false,
                &[],
                None,
            )
        })
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "path", "--global"])),
        Some(fast_path(
            FastPathCommand::ConfigPath {
                global: true,
                local: false,
            },
            false,
            &[],
            None,
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "get", "format"])),
        Some(fast_path(
            FastPathCommand::ConfigGet {
                key: "format".to_owned(),
                global: false,
                local: false,
            },
            false,
            &[],
            None,
        ))
    );
    assert_eq!(
        match_fast_path(&os_args(&[
            "--no-pager",
            "config",
            "--color=never",
            "get",
            "--local",
            "user.name",
            "--json",
        ])),
        Some(FastPath {
            color: Some(ColorChoice::Never),
            no_pager: true,
            ..fast_path(
                FastPathCommand::ConfigGet {
                    key: "user.name".to_owned(),
                    global: false,
                    local: true,
                },
                true,
                &[],
                None,
            )
        })
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "get", "user.email", "--global", "-v"])),
        Some(FastPath {
            verbose: true,
            ..fast_path(
                FastPathCommand::ConfigGet {
                    key: "user.email".to_owned(),
                    global: true,
                    local: false,
                },
                false,
                &[],
                None,
            )
        })
    );
}

#[test]
fn fast_path_falls_through_for_flags_help_and_extra_args() {
    for args in [
        &[][..],
        &["-h"],
        &["--help"],
        &["version", "--help"],
        &["version", "-h"],
        &["version", "--json", "--json"],
        &["--json", "version", "--json"],
        &["-C", ".", "--version"],
        &["-C", ".", "-V"],
        &["-R", ".", "--version"],
        &["--version", "--extra"],
        &["-V", "--extra"],
        &["--no-pager", "--no-pager", "--version"],
        &["--color=invalid", "--version"],
        &["--color", "invalid", "--version"],
        &["--color=never", "--color=always", "--version"],
        &["--color", "--version"],
        &["--no-pager", "--version", "--extra"],
        &["--no-pager"],
        &["--color=never"],
        &["-C"],
        &["-R"],
        &["--repository"],
        &["--repository=", "status"],
        &["-C", "", "status"],
        &["-C", "-h", "status"],
        &["-R", "-h", "status"],
        &["-C", ".", "-R", ".", "status"],
        &["-R", ".", "-C", ".", "status"],
        &["-C", ".", "--repository=.", "status"],
        &["-R", "a", "-R", "b", "status"],
        &["--repository", "a", "--repository=b", "status"],
        &["status", "--help"],
        &["status", "--no-snapshot", "--no-snapshot"],
        &["status", "--json", "--json"],
        &["status", "-C", ".", "-R", "."],
        &["-q", "status", "--json"],
        &["--json", "status", "--quiet"],
        &["-q", "-v", "status"],
        &["--quiet", "status", "--verbose"],
        &["-q", "status", "-q"],
        &["-v", "status", "--verbose"],
        &["--no-pager", "status", "--no-pager"],
        &["--color", "never", "status", "--color=auto"],
        &["--color", "invalid", "status"],
        &["--color=NEVER", "status"],
        &["--color=", "status"],
        &["--color"],
        &["status", "--color"],
        &["--", "status"],
        &["config"],
        &["config", "--help"],
        &["config", "--local", "list"],
        &["config", "--global", "path"],
        &["config", "list", "--help"],
        &["config", "list", "--global", "--local"],
        &["config", "list", "--local", "--local"],
        &["config", "list", "--global", "--global"],
        &["config", "list", "--json", "--extra"],
        &["config", "--json", "list", "--json"],
        &["config", "list", "path"],
        &["config", "path", "--help"],
        &["config", "path", "--global", "--local"],
        &["config", "get"],
        &["config", "get", "--local"],
        &["config", "get", "--help"],
        &["config", "get", "-h"],
        &["config", "get", "-x"],
        &["config", "get", ""],
        &["config", "get", "format", "extra"],
        &["config", "get", "format", "--global", "--local"],
        &["save", "-m", "hi"],
    ] {
        assert_eq!(match_fast_path(&os_args(args)), None, "args={args:?}");
    }
}

#[test]
fn fast_path_runs_after_alias_expansion_and_preserves_verbosity() {
    let dir = pqvcs_cli_test_support::TestDir::new("cli-fast-path-alias");
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    let init_out = crate::run_in_process(&repo_dir, ["init", "--no-git"]);
    assert_eq!(
        init_out.exit_code,
        0,
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let set_st = crate::run_in_process(
        &repo_dir,
        [
            "config",
            "set",
            "--local",
            "alias.st",
            "status --no-snapshot",
        ],
    );
    assert_eq!(
        set_st.exit_code,
        0,
        "set alias.st failed: {}",
        String::from_utf8_lossy(&set_st.stderr)
    );
    let set_fmt = crate::run_in_process(
        &repo_dir,
        [
            "config",
            "set",
            "--local",
            "alias.fmt",
            "config get --local format",
        ],
    );
    assert_eq!(
        set_fmt.exit_code,
        0,
        "set alias.fmt failed: {}",
        String::from_utf8_lossy(&set_fmt.stderr)
    );

    // Raw alias invocation misses initial fast path, but expanded args match it.
    let raw_st = os_args(&["ord", "--no-pager", "st", "--json", "--color=never"]);
    assert_eq!(match_fast_path(&raw_st[1..]), None);
    let expanded_st = expand_cli_aliases_from(Some(&repo_dir), raw_st).expect("expand st");
    assert_eq!(
        match_fast_path(&expanded_st[1..]),
        Some(FastPath {
            color: Some(ColorChoice::Never),
            no_pager: true,
            ..fast_path(
                FastPathCommand::Status { no_snapshot: true },
                true,
                &[],
                None
            )
        })
    );

    let st_out = crate::run_in_process(&repo_dir, ["--no-pager", "st", "--json", "--color=never"]);
    assert_eq!(
        st_out.exit_code,
        0,
        "st failed: {}",
        String::from_utf8_lossy(&st_out.stderr)
    );
    let st_stdout = String::from_utf8(st_out.stdout).unwrap();
    assert!(st_stdout.contains(r#""command":"status""#), "{st_stdout}");

    let fmt_out = crate::run_in_process(&repo_dir, ["fmt"]);
    assert_eq!(
        fmt_out.exit_code,
        0,
        "fmt failed: {}",
        String::from_utf8_lossy(&fmt_out.stderr)
    );
    let fmt_stdout = String::from_utf8(fmt_out.stdout).unwrap();
    assert!(!fmt_stdout.trim().is_empty(), "expected format value");

    // Quiet and verbose flags are honored on the fast path.
    let quiet_ver = crate::run_in_process(&repo_dir, ["-q", "version"]);
    assert_eq!(quiet_ver.exit_code, 0);
    assert!(
        quiet_ver.stdout.is_empty(),
        "expected empty stdout for -q version, got {:?}",
        String::from_utf8_lossy(&quiet_ver.stdout)
    );

    let verbose_ver = crate::run_in_process(&repo_dir, ["-v", "version"]);
    assert_eq!(verbose_ver.exit_code, 0);
    let verbose_stderr = String::from_utf8(verbose_ver.stderr).unwrap();
    assert!(
        verbose_stderr.contains("running command: version"),
        "{verbose_stderr}"
    );
}

#[cfg(unix)]
#[test]
fn fast_path_rejects_non_utf8_trailing_arg() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let bad = OsStr::from_bytes(b"\xff").to_os_string();
    assert_eq!(
        match_fast_path(&[OsString::from("version"), bad.clone()]),
        None
    );
    assert_eq!(
        match_fast_path(&[
            OsString::from("config"),
            OsString::from("list"),
            bad.clone()
        ]),
        None
    );
    assert_eq!(
        match_fast_path(&[OsString::from("-C"), bad.clone(), OsString::from("status")]),
        None
    );
    assert_eq!(
        match_fast_path(&[OsString::from("-R"), bad, OsString::from("status")]),
        None
    );
}

#[test]
fn run_with_sinks_reuses_caller_cwd_for_c_and_r_and_rejects_conflict() {
    let dir = pqvcs_cli_test_support::TestDir::new("cli-caller-cwd");
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    let init_out = crate::run_in_process(&repo_dir, ["init", "--no-git"]);
    assert_eq!(
        init_out.exit_code,
        0,
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    // -C with relative path resolved against caller_cwd
    let cli_c = super::dispatch::parse_cli_from(&os_args(&[
        "ord", "-C", "repo", "log", "-n", "1", "--json",
    ]))
    .expect("parse -C");
    let stdout_c = crate::commands::OutputBuffer::new();
    let stderr_c = crate::commands::OutputBuffer::new();
    super::run_with_sinks(
        &cli_c,
        Some(dir.path()),
        Some((stdout_c.clone(), stderr_c)),
        None,
        crate::term::Presentation::json(),
        None,
        None,
    )
    .expect("-C should resolve relative to caller_cwd");
    let out_c = String::from_utf8(stdout_c.take_bytes()).unwrap();
    assert!(out_c.contains(r#""command":"log""#), "{out_c}");

    // -R with relative path resolved against caller_cwd
    let cli_r = super::dispatch::parse_cli_from(&os_args(&[
        "ord", "-R", "repo", "log", "-n", "1", "--json",
    ]))
    .expect("parse -R");
    let stdout_r = crate::commands::OutputBuffer::new();
    let stderr_r = crate::commands::OutputBuffer::new();
    super::run_with_sinks(
        &cli_r,
        Some(dir.path()),
        Some((stdout_r.clone(), stderr_r)),
        None,
        crate::term::Presentation::json(),
        None,
        None,
    )
    .expect("-R should resolve relative to caller_cwd");
    let out_r = String::from_utf8(stdout_r.take_bytes()).unwrap();
    assert!(out_r.contains(r#""command":"log""#), "{out_r}");

    // -C combined with -R must still be rejected
    let cli_both = super::dispatch::parse_cli_from(&os_args(&[
        "ord", "-C", "repo", "-R", "repo", "log", "-n", "1", "--json",
    ]));
    match cli_both {
        Err(err) => {
            assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        }
        Ok(cli) => {
            let err = super::run_with_sinks(
                &cli,
                Some(dir.path()),
                Some((
                    crate::commands::OutputBuffer::new(),
                    crate::commands::OutputBuffer::new(),
                )),
                None,
                crate::term::Presentation::json(),
                None,
                None,
            )
            .expect_err("-C combined with -R must be rejected");
            assert!(
                err.to_string().contains("-C") && err.to_string().contains("-R"),
                "{err}"
            );
        }
    }
}
