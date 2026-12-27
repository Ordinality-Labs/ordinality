//! Unit tests for shallow top-level help command construction and detection.

use std::ffi::OsString;

use clap::Command as ClapCommand;

use super::dispatch::{
    build_shallow_top_level_command, is_top_level_help_request, parse_cli_from, TopCommand,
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
fn shallow_top_level_help_has_no_nested_subcommands_or_extra_args() {
    let shallow = build_shallow_top_level_command();
    assert_eq!(count_subcommands(&shallow), TopCommand::ALL.len());
    for sub in shallow.get_subcommands() {
        assert_eq!(count_subcommands(sub), 0, "sub={:?}", sub.get_name());
        assert_eq!(sub.get_arguments().count(), 0, "sub={:?}", sub.get_name());
        let expect_hidden = matches!(sub.get_name(), "hosted" | "rehearse" | "shelve");
        assert_eq!(sub.is_hide_set(), expect_hidden, "sub={:?}", sub.get_name());
    }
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
