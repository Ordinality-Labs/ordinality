//! Unit tests for shallow top-level help command construction and detection.

use std::ffi::OsString;

use clap::Command as ClapCommand;

use super::build_cli_command;
use super::dispatch::{
    build_scoped_command, build_shallow_top_level_command, is_top_level_help_request,
    parse_cli_from, scan_stage_one, TopCommand,
};

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn count_subcommands(cmd: &ClapCommand) -> usize {
    cmd.get_subcommands()
        .map(|sub| 1 + count_subcommands(sub))
        .sum()
}

#[test]
fn shallow_top_level_help_has_no_subcommands_and_matches_full_cli() {
    let shallow = build_shallow_top_level_command();
    assert_eq!(
        count_subcommands(&shallow),
        0,
        "shallow top-level help command should hold only GlobalArgs with 0 subcommands"
    );

    for yes in [
        &["ord"][..],
        &["ord", "-h"],
        &["ord", "--help"],
        &["ord", "help"],
        &["ord", "help", "--all"],
        &["ord", "--color", "never", "--help"],
        &["ord", "--color", "never", "help", "--all"],
        &["ord", "-C", ".", "-h"],
        &["ord", "-C", ".", "help"],
        &["ord", "-C", ".", "help", "--all"],
    ] {
        assert!(is_top_level_help_request(&os_args(yes)), "args={yes:?}");
    }
    for no in [
        &["ord", "help", "status"][..],
        &["ord", "help", "revsets"],
        &["ord", "help", "--all", "status"],
        &["ord", "help", "status", "--all"],
        &["ord", "status", "--help"],
        &["ord", "-C", "-h"],
        &["ord", "--unknown", "--help"],
        &["ord", "--version"],
        &["ord", "-V"],
        &["ord", "--color", "invalid"],
        &["ord", "completions", "bash"],
    ] {
        assert!(!is_top_level_help_request(&os_args(no)), "args={no:?}");
    }

    let mut full = build_cli_command();
    for args in [
        &["ord"][..],
        &["ord", "-h"],
        &["ord", "--help"],
        &["ord", "help"],
        &["ord", "-C", ".", "help"],
        &["ord", "--color", "never", "--help"],
    ] {
        let expected = full.try_get_matches_from_mut(args).unwrap_err();
        let actual = parse_cli_from(&os_args(args)).unwrap_err();
        assert_eq!(actual.kind(), expected.kind(), "args={args:?}");
        assert_eq!(actual.exit_code(), expected.exit_code(), "args={args:?}");
        assert_eq!(
            actual.render().to_string(),
            expected.render().to_string(),
            "args={args:?}"
        );
    }

    let full_help = parse_cli_from(&os_args(&["ord", "--help"])).unwrap_err();
    let help_all = parse_cli_from(&os_args(&["ord", "help", "--all"])).unwrap_err();
    assert_eq!(help_all.exit_code(), 0);
    assert_eq!(
        help_all.render().to_string(),
        full_help.render().to_string(),
        "expected `ord help --all` to match `ord --help`"
    );

    let short_help = parse_cli_from(&os_args(&["ord", "-h"])).unwrap_err();
    assert_eq!(short_help.exit_code(), 0);
    let short_text = short_help.render().to_string();
    assert!(
        short_text.lines().count() <= 40,
        "expected shallow `ord -h` <= 40 lines, got {}:\n{short_text}",
        short_text.lines().count()
    );
}

#[test]
fn lazy_help_subcommand_dispatch_matches_full_cli_without_full_tree() {
    let mut full = build_cli_command();
    let full_count = count_subcommands(&full);
    assert!(full_count >= 70, "full_count={full_count}");

    for (args, expected_top, max_subcommands) in [
        (&["ord", "help", "status"][..], TopCommand::Status, 1usize),
        (&["ord", "help", "log"], TopCommand::Log, 1),
        (&["ord", "-C", ".", "help", "status"], TopCommand::Status, 1),
        (&["ord", "help", "bookmark"], TopCommand::Branch, 6),
        (&["ord", "help", "checkout"], TopCommand::Switch, 1),
        (&["ord", "help", "git", "push"], TopCommand::Git, 25),
        (&["ord", "help", "bookmark", "list"], TopCommand::Branch, 6),
        (&["ord", "help", "config", "get"], TopCommand::Config, 8),
    ] {
        let os = os_args(args);
        let stage_one =
            scan_stage_one(&os).unwrap_or_else(|| panic!("expected stage_one match for {args:?}"));
        assert!(stage_one.via_help(), "expected via_help=true for {args:?}");
        assert_eq!(stage_one.top(), expected_top, "args={args:?}");
        let scoped = build_scoped_command(stage_one);
        let scoped_count = count_subcommands(&scoped);
        assert!(
            scoped_count <= max_subcommands && scoped_count < full_count / 4,
            "expected scoped tree <= {max_subcommands} for {args:?}, got {scoped_count} (full={full_count})"
        );

        let expected = full.try_get_matches_from_mut(args).unwrap_err();
        let actual = parse_cli_from(&os).unwrap_err();
        assert_eq!(actual.kind(), expected.kind(), "args={args:?}");
        assert_eq!(actual.exit_code(), expected.exit_code(), "args={args:?}");
        assert_eq!(
            actual.render().to_string(),
            expected.render().to_string(),
            "args={args:?}"
        );
    }

    // Unknown `help <unknown>` must still fall back to full `build_cli_command()`.
    assert_eq!(scan_stage_one(&os_args(&["ord", "help", "unknown"])), None);
    assert_eq!(scan_stage_one(&os_args(&["ord", "help", "revsets"])), None);

    // Built-in help topics also recognize leading global flags on the fast path.
    assert!(super::help_topic_text(&os_args(&["-C", ".", "help", "revsets"])).is_some());
    assert!(super::help_topic_text(&os_args(&["--color=never", "help", "templates"])).is_some());
    assert_eq!(
        super::help_topic_text(&os_args(&["--unknown", "help", "revsets"])),
        None
    );
}
