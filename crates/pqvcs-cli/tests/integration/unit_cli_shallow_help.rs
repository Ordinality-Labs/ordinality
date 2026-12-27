//! Unit tests for shallow top-level help command construction and detection.

use std::ffi::OsString;

use clap::{Command as ClapCommand, FromArgMatches};

use pqvcs_cli::test_hooks::{
    build_cli_command, build_scoped_command, build_shallow_top_level_command,
    build_version_command, help_topic_text, is_top_level_help_request, is_version_request,
    parse_cli_from, scan_stage_one, targets_proof_verify, Cli, HelpLevel, NestedChild, TopCommand,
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
fn subcommand_help_and_nested_child_help_build_minimal_scoped_trees() {
    for (args, expected_top, expected_child, expected_help_level, expected_subcommands) in [
        (
            &["ord", "help", "status"][..],
            TopCommand::Status,
            None,
            HelpLevel::Root,
            1usize,
        ),
        (
            &["ord", "--color=never", "help", "status"],
            TopCommand::Status,
            None,
            HelpLevel::Root,
            1,
        ),
        (
            &["ord", "help", "checkout"],
            TopCommand::Switch,
            None,
            HelpLevel::Root,
            1,
        ),
        (
            &["ord", "help", "git", "sync"],
            TopCommand::Git,
            Some(NestedChild::GitSync),
            HelpLevel::Root,
            2,
        ),
        (
            &["ord", "-C", ".", "help", "git", "sync"],
            TopCommand::Git,
            Some(NestedChild::GitSync),
            HelpLevel::Root,
            2,
        ),
        (
            &["ord", "help", "bookmark", "list"],
            TopCommand::Branch,
            Some(NestedChild::BranchList),
            HelpLevel::Root,
            2,
        ),
        (
            &["ord", "help", "agent", "show"],
            TopCommand::Agent,
            Some(NestedChild::AgentShow),
            HelpLevel::Root,
            2,
        ),
        (
            &["ord", "git", "sync", "--help"],
            TopCommand::Git,
            Some(NestedChild::GitSync),
            HelpLevel::None,
            2,
        ),
        (
            &["ord", "git", "sync", "-h"],
            TopCommand::Git,
            Some(NestedChild::GitSync),
            HelpLevel::None,
            2,
        ),
        (
            &["ord", "git", "-C", ".", "sync", "--help"],
            TopCommand::Git,
            Some(NestedChild::GitSync),
            HelpLevel::None,
            2,
        ),
        (
            &["ord", "git", "help", "sync"],
            TopCommand::Git,
            Some(NestedChild::GitSync),
            HelpLevel::Group,
            2,
        ),
        (
            &["ord", "bookmark", "help", "list"],
            TopCommand::Branch,
            Some(NestedChild::BranchList),
            HelpLevel::Group,
            2,
        ),
        (
            &["ord", "agent", "show", "--help"],
            TopCommand::Agent,
            Some(NestedChild::AgentShow),
            HelpLevel::None,
            2,
        ),
        (
            &["ord", "agent", "help", "show"],
            TopCommand::Agent,
            Some(NestedChild::AgentShow),
            HelpLevel::Group,
            2,
        ),
        (
            &["ord", "config", "set", "-h"],
            TopCommand::Config,
            Some(NestedChild::ConfigSet),
            HelpLevel::None,
            2,
        ),
    ] {
        let os = os_args(args);
        let stage_one =
            scan_stage_one(&os).unwrap_or_else(|| panic!("expected stage_one match for {args:?}"));
        assert_eq!(stage_one.top(), expected_top, "args={args:?}");
        assert_eq!(stage_one.child(), expected_child, "args={args:?}");
        assert_eq!(stage_one.help_level(), expected_help_level, "args={args:?}");
        let scoped = build_scoped_command(stage_one);
        assert_eq!(
            count_subcommands(&scoped),
            expected_subcommands,
            "args={args:?}"
        );
    }

    // Group-level help (no child or help flag preceding child) keeps child=None.
    for (args, expected_top, expected_help_level) in [
        (
            &["ord", "help", "git"][..],
            TopCommand::Git,
            HelpLevel::Root,
        ),
        (
            &["ord", "help", "bookmark"],
            TopCommand::Branch,
            HelpLevel::Root,
        ),
        (
            &["ord", "help", "agent"],
            TopCommand::Agent,
            HelpLevel::Root,
        ),
        (&["ord", "git", "--help"], TopCommand::Git, HelpLevel::None),
        (
            &["ord", "git", "-h", "sync"],
            TopCommand::Git,
            HelpLevel::None,
        ),
        (&["ord", "git", "help"], TopCommand::Git, HelpLevel::None),
        (
            &["ord", "agent", "--help"],
            TopCommand::Agent,
            HelpLevel::None,
        ),
        (
            &["ord", "branch", "--help"],
            TopCommand::Branch,
            HelpLevel::None,
        ),
        (
            &["ord", "stash", "--help"],
            TopCommand::Stash,
            HelpLevel::None,
        ),
    ] {
        let stage_one = scan_stage_one(&os_args(args))
            .unwrap_or_else(|| panic!("expected stage_one match for {args:?}"));
        assert_eq!(stage_one.top(), expected_top, "args={args:?}");
        assert_eq!(stage_one.child(), None, "args={args:?}");
        assert_eq!(stage_one.help_level(), expected_help_level, "args={args:?}");
    }

    // Unknown help targets and built-in help topics do not match stage_one.
    for none_args in [
        &["ord", "help"][..],
        &["ord", "help", "--all"],
        &["ord", "help", "--help"],
        &["ord", "help", "revsets"],
        &["ord", "help", "templates"],
        &["ord", "help", "unknown"],
    ] {
        assert_eq!(
            scan_stage_one(&os_args(none_args)),
            None,
            "args={none_args:?}"
        );
    }

    // Built-in help topics also recognize leading global flags on the fast path.
    assert!(help_topic_text(&os_args(&["-C", ".", "help", "revsets"])).is_some());
    assert!(help_topic_text(&os_args(&["--color=never", "help", "templates"])).is_some());
    assert_eq!(
        help_topic_text(&os_args(&["--unknown", "help", "revsets"])),
        None
    );

    // `help proof verify` must not trigger proof-verify exit code 64 handling.
    assert!(targets_proof_verify(&os_args(&["ord", "proof", "verify"])));
    assert!(!targets_proof_verify(&os_args(&[
        "ord", "help", "proof", "verify"
    ])));
    assert!(!targets_proof_verify(&os_args(&[
        "ord", "proof", "help", "verify"
    ])));
}

#[test]
fn flagged_version_detection_and_zero_subcommand_builder() {
    let version_cmd = build_version_command();
    assert_eq!(count_subcommands(&version_cmd), 0);

    for yes in [
        &["ord", "--version"][..],
        &["ord", "-V"],
        &["ord", "--no-pager", "--version"],
        &["ord", "--color=never", "--version"],
        &["ord", "--color", "never", "-V"],
        &["ord", "-C", ".", "-V"],
        &["ord", "-R", ".", "--version"],
        &["ord", "--json", "--version"],
        &["ord", "-q", "--version"],
        &["ord", "-C", ".", "-R", ".", "--version"],
        &["ord", "-q", "-v", "--version"],
        &["ord", "--color=invalid", "--version"],
        &["ord", "--lock-timeout=bad", "--version"],
        &["ord", "--no-pager", "--no-pager", "--version"],
        &["ord", "--version", "--no-pager"],
    ] {
        assert!(is_version_request(&os_args(yes)), "args={yes:?}");
    }

    for no in [
        &["ord"][..],
        &["ord", "--help"],
        &["ord", "version"],
        &["ord", "--no-pager", "status"],
        &["ord", "--unknown", "--version"],
        &["ord", "--version", "--unknown"],
        &["ord", "--version", "--", "status"],
        &["ord", "--version", "status"],
        &["ord", "--version", "--help"],
        &["ord", "--version", "--version"],
    ] {
        assert!(!is_version_request(&os_args(no)), "args={no:?}");
    }
}

#[test]
fn parity_subcommand_help_nested_help_and_flagged_version_against_full_cli() {
    let mut full = build_cli_command();
    full.build();

    for args in [
        // Subcommand help (with/without leading global flags and aliases)
        &["help", "status"][..],
        &["--color=never", "help", "status"],
        &["-C", ".", "help", "status"],
        &["--no-pager", "help", "git"],
        &["help", "git", "sync"],
        &["--color=never", "help", "git", "sync"],
        &["-C", ".", "help", "config", "set"],
        &["help", "bookmark"],
        &["help", "bookmark", "list"],
        &["help", "checkout"],
        &["help", "agent"],
        &["help", "agent", "show"],
        &["help", "git", "lfs"],
        &["help", "git", "unknown-child"],
        &["help", "unknown"],
        &["-C", ".", "-R", ".", "help", "status"],
        &["--color=invalid", "help", "status"],
        // Group-level and nested child help
        &["git", "--help"],
        &["git", "-h"],
        &["git", "sync", "--help"],
        &["git", "sync", "-h"],
        &["git", "-C", ".", "sync", "--help"],
        &["git", "help", "sync"],
        &["git", "lfs", "--help"],
        &["config", "set", "-h"],
        &["bookmark", "--help"],
        &["bookmark", "list", "--help"],
        &["bookmark", "help", "list"],
        &["agent", "--help"],
        &["agent", "show", "--help"],
        &["agent", "help", "show"],
        &["stash", "--help"],
        &["stash", "push", "--help"],
        // Flagged --version / -V (valid and invalid/conflicting global flags)
        &["--no-pager", "--version"],
        &["--no-pager", "-V"],
        &["--color=never", "--version"],
        &["--color=always", "--version"],
        &["--color", "never", "-V"],
        &["-C", ".", "-V"],
        &["-C", ".", "--version"],
        &["-R", ".", "--version"],
        &["--json", "--version"],
        &["-q", "--version"],
        &["-v", "--version"],
        &["--time=utc", "--version"],
        &["--lock-timeout=5s", "--version"],
        &["--version", "--no-pager"],
        &["-C", ".", "-R", ".", "--version"],
        &["-q", "-v", "--version"],
        &["--color=invalid", "--version"],
        &["--lock-timeout=bad", "--version"],
        &["--no-pager", "--no-pager", "--version"],
        &["--version", "--unknown"],
        &["--version", "--", "status"],
        &["--unknown", "--version"],
    ] {
        let mut full_args = Vec::with_capacity(args.len() + 1);
        full_args.push(OsString::from("ord"));
        full_args.extend(args.iter().map(OsString::from));

        let expected = full
            .try_get_matches_from_mut(&full_args)
            .and_then(|m| Cli::from_arg_matches(&m).map_err(|e| e.format(&mut full)))
            .expect_err(&format!("expected clap Err for {args:?}"));
        let actual = parse_cli_from(&full_args)
            .expect_err(&format!("expected parse_cli_from Err for {args:?}"));

        assert_eq!(
            expected.kind(),
            actual.kind(),
            "error kind mismatch for {args:?}\nexpected:\n{}\nactual:\n{}",
            expected.render(),
            actual.render(),
        );
        assert_eq!(
            expected.exit_code(),
            actual.exit_code(),
            "exit code mismatch for {args:?}"
        );
        assert_eq!(
            expected.render().to_string(),
            actual.render().to_string(),
            "rendered output mismatch for {args:?}"
        );
    }

    // Built-in help topics and unknown help targets keep exact in-process behavior.
    let cwd = std::env::temp_dir();
    let revsets = pqvcs_cli::run_in_process(&cwd, ["help", "revsets"]);
    assert_eq!(revsets.exit_code, 0);
    assert!(String::from_utf8_lossy(&revsets.stdout).contains("Ordinality Revset Syntax Guide"));
    assert!(revsets.stderr.is_empty());

    let templates = pqvcs_cli::run_in_process(&cwd, ["help", "templates"]);
    assert_eq!(templates.exit_code, 0);
    assert!(
        String::from_utf8_lossy(&templates.stdout).contains("Ordinality Log Template Syntax Guide")
    );
    assert!(templates.stderr.is_empty());

    let unknown = pqvcs_cli::run_in_process(&cwd, ["help", "unknown"]);
    assert_eq!(unknown.exit_code, 2);
    assert!(unknown.stdout.is_empty());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("unrecognized subcommand 'unknown'"));
}
