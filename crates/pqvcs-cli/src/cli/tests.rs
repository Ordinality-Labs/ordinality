use super::*;

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

#[test]
fn fast_path_matches_exact_commands() {
    assert_eq!(
        match_fast_path(&os_args(&["version"])),
        Some(FastPath::Version { json: false })
    );
    assert_eq!(
        match_fast_path(&os_args(&["--version"])),
        Some(FastPath::Version { json: false })
    );
    assert_eq!(
        match_fast_path(&os_args(&["-V"])),
        Some(FastPath::Version { json: false })
    );
    assert_eq!(
        match_fast_path(&os_args(&["version", "--json"])),
        Some(FastPath::Version { json: true })
    );
    assert_eq!(
        match_fast_path(&os_args(&["status"])),
        Some(FastPath::Status)
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "list"])),
        Some(FastPath::ConfigList { json: false })
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "list", "--json"])),
        Some(FastPath::ConfigList { json: true })
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "path"])),
        Some(FastPath::ConfigPath { json: false })
    );
    assert_eq!(
        match_fast_path(&os_args(&["config", "path", "--json"])),
        Some(FastPath::ConfigPath { json: true })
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
        &["--json", "version"],
        &["-C", ".", "version"],
        &["-C", ".", "--version"],
        &["-C", ".", "-V"],
        &["--version", "--extra"],
        &["-V", "--extra"],
        &["-R", ".", "version"],
        &["--repository", ".", "version"],
        &["status", "--help"],
        &["status", "--json"],
        &["-C", ".", "status"],
        &["-R", ".", "status"],
        &["config"],
        &["config", "--help"],
        &["config", "list", "--help"],
        &["config", "list", "--json", "--extra"],
        &["config", "path", "--help"],
        &["config", "get", "format"],
        &["save", "-m", "hi"],
    ] {
        assert_eq!(match_fast_path(&os_args(args)), None, "args={args:?}");
    }
}

#[cfg(unix)]
#[test]
fn fast_path_rejects_non_utf8_trailing_arg() {
    use std::os::unix::ffi::OsStrExt;
    let bad = OsStr::from_bytes(b"\xff").to_os_string();
    assert_eq!(
        match_fast_path(&[OsString::from("version"), bad.clone()]),
        None
    );
    assert_eq!(
        match_fast_path(&[OsString::from("config"), OsString::from("list"), bad]),
        None
    );
}

#[test]
fn lazy_dispatch_parses_global_flags_and_selected_subcommand() {
    let parsed = try_parse_lazy(&os_args(&["ord", "config", "get", "format", "--json"]))
        .expect("config get --json should use lazy parser");
    assert_eq!(parsed.global, GlobalArgs::default());
    match parsed.command {
        Command::Config(ConfigCommand::Get(args)) => {
            assert_eq!(args.key, "format");
            assert!(args.json);
            assert!(!args.global);
            assert!(!args.local);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let parsed = try_parse_lazy(&os_args(&["ord", "-C", ".", "version", "--json"]))
        .expect("-C . version --json should use lazy parser");
    assert_eq!(parsed.global.change_dir, vec![PathBuf::from(".")]);
    assert!(parsed.global.repository.is_none());
    match parsed.command {
        Command::Version(args) => assert!(args.json),
        other => panic!("unexpected command: {other:?}"),
    }

    let parsed = try_parse_lazy(&os_args(&[
        "ord",
        "-C",
        "a",
        "-Cb",
        "--no-pager",
        "--color=never",
        "--time",
        "utc",
        "status",
        "--json",
    ]))
    .expect("flagged status --json should use lazy parser");
    assert_eq!(
        parsed.global,
        GlobalArgs {
            change_dir: vec![PathBuf::from("a"), PathBuf::from("b")],
            repository: None,
            color: ColorChoice::Never,
            no_pager: true,
            time: Some(TimeChoice::Utc),
        }
    );
    match parsed.command {
        Command::Status(args) => assert!(args.json),
        other => panic!("unexpected command: {other:?}"),
    }

    let parsed = try_parse_lazy(&os_args(&[
        "ord",
        "--repository=repo",
        "--color",
        "always",
        "--time=relative",
        "tag",
        "list",
        "--json",
    ]))
    .expect("flagged tag list --json should use lazy parser");
    assert_eq!(
        parsed.global,
        GlobalArgs {
            change_dir: Vec::new(),
            repository: Some(PathBuf::from("repo")),
            color: ColorChoice::Always,
            no_pager: false,
            time: Some(TimeChoice::Relative),
        }
    );
    match parsed.command {
        Command::Tag(TagCommand::List(args)) => assert!(args.json),
        other => panic!("unexpected command: {other:?}"),
    }

    // `--help` / `-h` after `--` belongs to the wrapped command, not ord.
    let parsed = try_parse_lazy(&os_args(&[
        "ord",
        "agent",
        "--",
        "echo",
        "-h",
        "--no-pager",
    ]))
    .expect("agent command after -- should use lazy parser");
    match parsed.command {
        Command::Agent(args) => {
            assert!(args.subcommand.is_none());
            assert_eq!(args.command, os_args(&["echo", "-h", "--no-pager"]));
        }
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn lazy_dispatch_falls_back_for_help_conflicts_trailing_globals_and_errors() {
    for args in [
        &["ord"][..],
        &["ord", "-h"],
        &["ord", "--help"],
        &["ord", "help"],
        &["ord", "help", "status"],
        &["ord", "-V"],
        &["ord", "--version"],
        &["ord", "-C", ".", "--version"],
        &["ord", "status", "--help"],
        &["ord", "status", "-h"],
        &["ord", "config", "--help"],
        &["ord", "config", "get", "--help"],
        &["ord", "config", "help", "get"],
        &["ord", "-C", ".", "-R", ".", "status"],
        &["ord", "-C", ".", "--repository=.", "status"],
        &["ord", "-R", "a", "-R", "b", "status"],
        &["ord", "--no-pager", "--no-pager", "status"],
        &["ord", "--color", "auto", "--color", "never", "status"],
        &["ord", "--color", "invalid", "status"],
        &["ord", "--time", "invalid", "status"],
        &["ord", "-C", "-R", "status"],
        &["ord", "--unknown-flag", "status"],
        &["ord", "no-such-command"],
        &["ord", "status", "--no-such-flag"],
        &["ord", "status", "-V"],
        &["ord", "status", "--no-pager"],
        &["ord", "status", "-C", "."],
        &["ord", "config", "set", "core.editor", "--no-pager"],
        &["ord", "config", "get"],
        &["ord", "agent", "--name", "bot"],
    ] {
        assert!(
            try_parse_lazy(&os_args(args)).is_none(),
            "expected fallback to Cli::parse_from for {args:?}"
        );
    }
}
