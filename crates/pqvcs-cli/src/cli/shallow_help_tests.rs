//! Unit tests for shallow top-level help command construction and detection.

use std::ffi::OsString;

use clap::error::ErrorKind;
use clap::{Command as ClapCommand, CommandFactory, FromArgMatches};

use super::dispatch::{
    build_root_error_command, build_scoped_command, build_shallow_error_command,
    build_shallow_top_level_command, build_version_command, is_top_level_help_request,
    is_version_request, parse_cli_from, scan_stage_one, targets_proof_verify, HelpLevel,
    NestedChild, TopCommand,
};
use super::{build_cli_command, Cli};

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

    let mut full_all = super::build_all_cli_command();
    let expected_all = full_all
        .try_get_matches_from_mut(["ord", "--help"])
        .unwrap_err();
    let help_all = parse_cli_from(&os_args(&["ord", "help", "--all"])).unwrap_err();
    assert_eq!(help_all.exit_code(), 0);
    let help_all_text = help_all.render().to_string();
    assert_eq!(
        help_all_text,
        expected_all.render().to_string(),
        "expected `ord help --all` to match `build_all_cli_command()`"
    );

    let long_help_text = parse_cli_from(&os_args(&["ord", "--help"]))
        .unwrap_err()
        .render()
        .to_string();
    for (label, text) in [
        ("ord --help", &long_help_text),
        ("ord help --all", &help_all_text),
    ] {
        let tag_line = text
            .lines()
            .find(|line| line.trim_start().starts_with("tag "))
            .unwrap_or_else(|| panic!("expected `tag` row in {label}:\n{text}"));
        assert!(
            tag_line.contains("annotated") && tag_line.contains("signed"),
            "expected `{label}` tag row to mention annotated and signed tags, got: {tag_line}"
        );
    }

    let short_help = parse_cli_from(&os_args(&["ord", "-h"])).unwrap_err();
    assert_eq!(short_help.exit_code(), 0);
    let short_text = short_help.render().to_string();
    assert!(
        short_text.lines().count() <= 42,
        "expected shallow `ord -h` <= 42 lines, got {}:\n{short_text}",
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

    // Built-in help topics recognize leading and trailing global flags on the fast path
    // and fall back to clap on unknown, duplicate, or conflicting flags.
    assert!(super::help_topic_text(&os_args(&["-C", ".", "help", "revsets"])).is_some());
    assert!(super::help_topic_text(&os_args(&["--color=never", "help", "templates"])).is_some());
    assert!(super::help_topic_text(&os_args(&["help", "revsets", "--color=always"])).is_some());
    assert!(super::help_topic_text(&os_args(&[
        "--no-pager",
        "help",
        "templates",
        "--color",
        "never",
    ]))
    .is_some());
    for invalid in [
        &["--unknown", "help", "revsets"][..],
        &["help", "revsets", "--unknown"],
        &["help", "revsets", "--color=invalid"],
        &["-q", "help", "revsets", "-v"],
        &["-C", ".", "help", "revsets", "-R", "."],
        &["--color=never", "help", "templates", "--color=always"],
        &["help", "revsets", "extra"],
    ] {
        assert_eq!(
            super::help_topic_text(&os_args(invalid)),
            None,
            "expected clap fallback for {invalid:?}"
        );
    }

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
    let revsets = super::run_in_process(&cwd, ["help", "revsets"]);
    assert_eq!(revsets.exit_code, 0);
    assert!(String::from_utf8_lossy(&revsets.stdout).contains("Ordinality Revset Syntax Guide"));
    assert!(revsets.stderr.is_empty());

    let templates = super::run_in_process(&cwd, ["help", "templates"]);
    assert_eq!(templates.exit_code, 0);
    assert!(
        String::from_utf8_lossy(&templates.stdout).contains("Ordinality Log Template Syntax Guide")
    );
    assert!(templates.stderr.is_empty());

    let unknown = super::run_in_process(&cwd, ["help", "unknown"]);
    assert_eq!(unknown.exit_code, 2);
    assert!(unknown.stdout.is_empty());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("unrecognized subcommand 'unknown'"));
}

#[test]
fn pure_group_help_uses_shallow_children_without_args() {
    let mut group_count = 0usize;
    for top in TopCommand::ALL {
        if !top.is_group() {
            continue;
        }
        group_count += 1;
        let args = os_args(&["ord", top.cli_name(), "--help"]);
        let stage_one = scan_stage_one(&args)
            .unwrap_or_else(|| panic!("expected stage_one match for group {}", top.cli_name()));
        assert_eq!(stage_one.top(), top);
        assert_eq!(stage_one.child(), None);

        let scoped = build_scoped_command(stage_one);
        let top_sub = scoped
            .get_subcommands()
            .find(|sub| sub.get_name() == top.cli_name())
            .unwrap_or_else(|| panic!("missing top subcommand {} in scoped tree", top.cli_name()));

        let child_names: Vec<&str> = top_sub
            .get_subcommands()
            .filter(|sub| sub.get_name() != "help")
            .map(ClapCommand::get_name)
            .collect();
        let expected_names: Vec<&str> = NestedChild::children_for_group(top)
            .iter()
            .map(|child| child.cli_name())
            .collect();
        assert_eq!(
            child_names,
            expected_names,
            "shallow group {} child names/order mismatch",
            top.cli_name()
        );

        for child in top_sub
            .get_subcommands()
            .filter(|sub| sub.get_name() != "help")
        {
            assert_eq!(
                child.get_arguments().count(),
                0,
                "shallow group child `{} {}` must have zero arguments",
                top.cli_name(),
                child.get_name()
            );
            assert_eq!(
                count_subcommands(child),
                0,
                "shallow group child `{} {}` must have zero nested subcommands",
                top.cli_name(),
                child.get_name()
            );
        }
    }
    assert_eq!(
        group_count, 15,
        "expected 15 pure subcommand groups in TopCommand::ALL"
    );
}

#[test]
fn shallow_error_command_has_zero_nested_subcommands_or_child_args() {
    let shallow_err = build_shallow_error_command();
    assert!(
        !shallow_err.is_disable_help_subcommand_set(),
        "shallow error command must use clap's built-in help subcommand"
    );
    assert_eq!(
        count_subcommands(&shallow_err),
        TopCommand::ALL.len(),
        "shallow error command must register only TopCommand::ALL stubs before clap attaches built-in help"
    );
    let top_subs: Vec<&ClapCommand> = shallow_err.get_subcommands().collect();
    assert_eq!(top_subs.len(), TopCommand::ALL.len());
    for sub in top_subs {
        assert_eq!(
            count_subcommands(sub),
            0,
            "shallow error stub `{}` must have zero nested subcommands",
            sub.get_name()
        );
        assert_eq!(
            sub.get_arguments().count(),
            0,
            "shallow error stub `{}` must have zero arguments",
            sub.get_name()
        );
    }

    for args in [
        &["ord", "help", "bogus"][..],
        &["ord", "help", "-h"],
        &["ord", "help", "--bogus"],
        &["ord", "help", "--all", "--json"],
        &["ord", "--json", "help", "bogus"],
        &["ord", "help", "statu"],
        &["ord", "help", "--json"],
        &["ord", "help", "help", "bogus"],
    ] {
        let err = build_shallow_error_command()
            .try_get_matches_from(args)
            .expect_err(&format!("expected shallow error for {args:?}"));
        assert_eq!(
            err.kind(),
            ErrorKind::InvalidSubcommand,
            "expected ErrorKind::InvalidSubcommand directly from build_shallow_error_command for {args:?}, got:\n{}",
            err.render(),
        );
    }
}

#[test]
fn parity_group_help_usage_errors_and_json_quiet_conflicts() {
    let mut full = build_cli_command();

    for args in [
        // Pure group help
        &["git", "--help"][..],
        &["pr", "--help"],
        &["key", "--help"],
        &["rehearse", "--help"],
        &["git"],
        &["pr"],
        &["key"],
        &["rehearse"],
        // Unknown commands and typo suggestions
        &["unknown-cmd"],
        &["statu"],
        &["brnch"],
        &["stack", "--help"],
        &["hlp"],
        &["help", "unknown"],
        &["help", "bogus"],
        &["help", "-h"],
        &["help", "--bogus"],
        &["help", "--all", "--json"],
        &["--json", "help", "bogus"],
        &["help", "statu"],
        &["help", "--json"],
        &["help", "help", "bogus"],
        // Valid help fallback paths that reach build_shallow_error_command()
        &["help", "help"],
        &["-vC", ".", "help"],
        &["-vC", ".", "help", "status"],
        &["-vC", ".", "help", "git", "sync"],
        &["git", "unknown-child"],
        &["git", "syn"],
        // Unknown top-level flags, combined short conflicts, and missing subcommand with global flags
        &["--unknown-flag"],
        &["--unknown-flag", "status"],
        &["--no-pager"],
        &["--json"],
        &["--json", "--quiet"],
        &["-qv", "status"],
        &["-C", "."],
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

    // Lightweight root error builder matches Cli::command() for --json + --quiet conflict.
    let mut full_cmd = super::color::apply_clap_color(Cli::command(), clap::ColorChoice::Never);
    let expected_conflict = full_cmd.error(
        ErrorKind::ArgumentConflict,
        "--json can't be combined with --quiet",
    );
    let mut shallow_root = build_root_error_command(clap::ColorChoice::Never);
    let actual_conflict = shallow_root.error(
        ErrorKind::ArgumentConflict,
        "--json can't be combined with --quiet",
    );
    assert_eq!(actual_conflict.kind(), expected_conflict.kind());
    assert_eq!(actual_conflict.exit_code(), expected_conflict.exit_code());
    assert_eq!(
        actual_conflict.render().to_string(),
        expected_conflict.render().to_string()
    );

    let cwd = std::env::temp_dir();
    let in_proc = super::run_in_process(&cwd, ["--json", "--quiet", "status"]);
    assert_eq!(in_proc.exit_code, expected_conflict.exit_code());
    assert!(in_proc.stdout.is_empty());
    let stderr = String::from_utf8(in_proc.stderr).unwrap();
    assert!(
        stderr.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"status\",\"ok\":false,\"error\":{\"kind\":\"invalid_usage\",\"message\":\"--json can't be combined with --quiet\""
        ),
        "unexpected --json --quiet stderr: {stderr}"
    );
    assert!(stderr.ends_with("}}\n"), "unexpected stderr: {stderr}");
}
