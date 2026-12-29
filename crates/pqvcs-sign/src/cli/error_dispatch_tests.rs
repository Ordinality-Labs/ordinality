use std::ffi::OsString;

use clap::{Command as ClapCommand, CommandFactory, FromArgMatches};

use super::{
    build_scoped_command, build_shallow_error_command, parse_cli_from, scan_stage_one,
    top_level_usage, validate_cli, Cli, KeyChild, KeyDispatch, StageOneMatch, TopCommand,
};

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn count_subcommands(cmd: &ClapCommand) -> usize {
    cmd.get_subcommands()
        .map(|sub| 1usize.saturating_add(count_subcommands(sub)))
        .sum()
}

fn parse_full_cli(args: &[OsString]) -> Result<Cli, clap::Error> {
    let mut cmd = Cli::command().override_usage(top_level_usage());
    let matches = cmd.try_get_matches_from_mut(args)?;
    let cli = Cli::from_arg_matches(&matches).map_err(|err| err.format(&mut cmd))?;
    validate_cli(&cli, &mut cmd)?;
    Ok(cli)
}

fn assert_parse_os_matches_full_cli(full_args: &[OsString]) {
    let expected = parse_full_cli(full_args);
    let actual = parse_cli_from(full_args);

    match (expected, actual) {
        (Ok(exp), Ok(act)) => {
            assert_eq!(
                format!("{exp:?}"),
                format!("{act:?}"),
                "parsed Cli mismatch for args={full_args:?}"
            );
        }
        (Err(exp), Err(act)) => {
            assert_eq!(
                exp.kind(),
                act.kind(),
                "clap error kind mismatch for args={full_args:?}\nexpected:\n{}\nactual:\n{}",
                exp.render(),
                act.render(),
            );
            assert_eq!(
                exp.exit_code(),
                act.exit_code(),
                "exit code mismatch for args={full_args:?}"
            );
            assert_eq!(
                exp.render().to_string(),
                act.render().to_string(),
                "rendered output mismatch for args={full_args:?}"
            );
        }
        (Ok(exp), Err(act)) => {
            panic!(
                "expected Ok({exp:?}) for args={full_args:?}, got Err:\n{}",
                act.render()
            );
        }
        (Err(exp), Ok(act)) => {
            panic!(
                "expected Err({}) for args={full_args:?}, got Ok({act:?})",
                exp.render()
            );
        }
    }
}

fn assert_parse_matches_full_cli(args: &[&str]) {
    for bin in ["pqvcs-sign", "pqvcs-sign.exe"] {
        let mut full_args = Vec::with_capacity(args.len().saturating_add(1));
        full_args.push(OsString::from(bin));
        full_args.extend(args.iter().map(OsString::from));
        assert_parse_os_matches_full_cli(&full_args);
    }
}

#[test]
fn shallow_error_command_has_seven_argument_free_stubs_and_non_global_args() {
    let shallow = build_shallow_error_command();
    assert_eq!(count_subcommands(&shallow), TopCommand::ALL.len());
    assert!(
        !shallow.is_disable_help_subcommand_set(),
        "shallow error command must keep built-in help subcommand enabled"
    );
    for arg in shallow.get_arguments() {
        assert!(
            !arg.is_global_set(),
            "shallow error root arg {:?} should be non-global",
            arg.get_id()
        );
    }
    for sub in shallow.get_subcommands() {
        assert_eq!(count_subcommands(sub), 0, "sub={:?}", sub.get_name());
        assert_eq!(sub.get_arguments().count(), 0, "sub={:?}", sub.get_name());
    }
}

#[test]
fn key_error_invocations_stay_scoped_to_key() {
    let cases: &[(&[&str], bool)] = &[
        (&["pqvcs-sign", "key", "--bogus"], false),
        (&["pqvcs-sign", "key", "--unknown"], false),
        (&["pqvcs-sign", "key", "bogus"], false),
        (&["pqvcs-sign", "key", "unknown-child"], false),
        (&["pqvcs-sign", "key", "help", "unknown-child"], true),
        (&["pqvcs-sign", "help", "key", "unknown-child"], true),
    ];

    for (args, expected_via_help) in cases {
        let stage_one = scan_stage_one(&os_args(args))
            .unwrap_or_else(|| panic!("expected scoped key match for {args:?}"));
        assert_eq!(
            stage_one,
            StageOneMatch {
                top: TopCommand::Key,
                key_dispatch: Some(KeyDispatch::ShallowError),
                via_help: *expected_via_help,
            },
            "args={args:?}"
        );
        let scoped = build_scoped_command(stage_one);
        assert_eq!(
            count_subcommands(&scoped),
            1usize.saturating_add(KeyChild::ALL.len()),
            "expected key + 3 shallow children for {args:?}"
        );
        for key_sub in scoped.get_subcommands() {
            assert_eq!(key_sub.get_name(), "key");
            for child in key_sub.get_subcommands() {
                assert_eq!(
                    child.get_arguments().count(),
                    0,
                    "child {:?} should be shallow for {args:?}",
                    child.get_name()
                );
            }
        }
    }
}

#[test]
fn shallow_root_and_scoped_key_errors_match_full_cli_byte_for_byte() {
    let cases: &[&[&str]] = &[
        &["bogus"],
        &["--bogus"],
        &["--bogus", "sign"],
        &["key", "--bogus"],
        &["key", "bogus"],
        &["key", "help", "bogus"],
        &["key", "--key-file"],
        &["key", "--key-file", "-h"],
        &["key", "--"],
        &["help", "key", "bogus"],
        &["help", "bogus"],
        &["--version", "sign"],
        &["--version", "sign", "file.bin"],
        &["--version", "sign", "--unknown"],
        &["--version", "sign", "--help"],
        &["--version", "key"],
        &["--version", "key", "--bogus"],
        &["--version", "bogus"],
        &["--version", "--help"],
        &["--version", "help", "sign"],
        &["--version", "--json"],
        &["--json"],
        &["--quiet"],
        &["--color", "never"],
        &["--json", "--quiet"],
        &["--"],
        &["--", "sign"],
    ];

    for args in cases {
        assert_parse_matches_full_cli(args);
    }
}

#[cfg(unix)]
#[test]
fn non_utf8_flag_tokens_match_full_cli_error_output() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let bad_flag = OsStr::from_bytes(b"--\xff").to_os_string();
    let bad_val = OsStr::from_bytes(b"\xff").to_os_string();

    for full_args in [
        vec![OsString::from("pqvcs-sign"), bad_flag.clone()],
        vec![
            OsString::from("pqvcs-sign"),
            bad_flag.clone(),
            OsString::from("sign"),
        ],
        vec![
            OsString::from("pqvcs-sign"),
            OsString::from("--color"),
            bad_val.clone(),
        ],
        vec![
            OsString::from("pqvcs-sign"),
            OsString::from("key"),
            bad_flag,
        ],
        vec![OsString::from("pqvcs-sign"), OsString::from("key"), bad_val],
    ] {
        assert_parse_os_matches_full_cli(&full_args);
    }
}
