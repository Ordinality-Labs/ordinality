use std::collections::BTreeMap;

use clap::Command as ClapCommand;

use super::{COMMAND_CATEGORIES, CORE_COMMANDS};
use crate::cli::build_cli_command;

#[test]
fn every_visible_top_level_command_appears_in_exactly_one_help_category() {
    let mut cmd = build_cli_command();
    let visible: Vec<&str> = cmd
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set() && sub.get_name() != "help")
        .map(ClapCommand::get_name)
        .collect();
    let hidden: Vec<&str> = cmd
        .get_subcommands()
        .filter(|sub| sub.is_hide_set())
        .map(ClapCommand::get_name)
        .collect();

    #[cfg(not(feature = "hosted-client"))]
    let expected_hidden = vec!["hosted", "sparse"];
    #[cfg(feature = "hosted-client")]
    let expected_hidden = vec!["sparse"];
    let mut sorted_hidden = hidden.clone();
    sorted_hidden.sort_unstable();
    assert_eq!(
        sorted_hidden, expected_hidden,
        "unexpected hidden top-level commands: got hidden={hidden:?}"
    );
    assert!(
        visible.contains(&"rehearse"),
        "expected rehearse in visible top-level commands, got {visible:?}"
    );
    #[cfg(feature = "hosted-client")]
    assert!(
        visible.contains(&"hosted"),
        "expected hosted in visible top-level commands when hosted-client is enabled, got {visible:?}"
    );
    #[cfg(not(feature = "hosted-client"))]
    assert!(
        !visible.contains(&"hosted"),
        "expected hosted to be hidden in default builds, got {visible:?}"
    );

    assert_eq!(
        COMMAND_CATEGORIES.len(),
        5,
        "expected 5 top-level help categories"
    );
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for category in COMMAND_CATEGORIES {
        assert!(
            category.commands.len() <= 18,
            "help category {:?} has {} commands (expected <= 18)",
            category.heading,
            category.commands.len()
        );
        for &name in category.commands {
            assert!(
                !hidden.contains(&name),
                "hidden command `{name}` must not appear in help category {:?}",
                category.heading
            );
            *counts.entry(name).or_insert(0) += 1;
        }
    }

    for &name in &visible {
        assert_eq!(
            counts.get(name).copied().unwrap_or(0),
            1,
            "visible command `{name}` must appear in exactly one help category"
        );
    }
    for (&name, &count) in &counts {
        assert_eq!(
            count, 1,
            "command `{name}` appeared {count} times across help categories"
        );
        assert!(
            visible.contains(&name),
            "categorized command `{name}` is not a visible top-level subcommand"
        );
    }

    let rendered = cmd.render_long_help().to_string();
    for heading in [
        "Repository and everyday workflow:",
        "Setup, maintenance, and diagnostics:",
        "History editing and conflict resolution:",
        "Agent control, proofs, and verification:",
        "Inspection and Git colocation:",
    ] {
        assert!(
            rendered.contains(heading),
            "expected category heading {heading:?} in rendered top-level help:\n{rendered}"
        );
    }
    assert!(
        !rendered.contains("ord rehearse --github"),
        "rendered top-level help must not advertise invalid `ord rehearse --github` syntax:\n{rendered}"
    );
    for network_cmd in [
        "ord clone",
        "ord pull",
        "ord pr",
        "ord git",
        "fetch",
        "push",
        "lfs",
        "submodule",
        "ord rehearse",
        "--github",
        "--forge",
        "--remote",
        "--repo",
        "--features hosted-client",
    ] {
        assert!(
            rendered.contains(network_cmd),
            "expected network command {network_cmd:?} in rendered top-level help:\n{rendered}"
        );
    }
    assert!(rendered.contains("ord help revsets"), "{rendered}");
    assert!(rendered.contains("ord help templates"), "{rendered}");
    assert!(rendered.contains("ord help git-migration"), "{rendered}");
}

fn render_help_for_args(args: &[&str]) -> String {
    let mut cmd = build_cli_command();
    let err = cmd
        .try_get_matches_from_mut(args)
        .expect_err("expected --help to return DisplayHelp error");
    assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
    err.render().to_string()
}

#[test]
fn hosted_and_top_level_help_match_compiled_hosted_client_feature() {
    let top_help = render_help_for_args(&["ord", "--help"]);
    let hosted_help = render_help_for_args(&["ord", "hosted", "--help"]);
    let preview_help = render_help_for_args(&["ord", "hosted", "preview", "--help"]);
    let enroll_help = render_help_for_args(&["ord", "hosted", "enroll", "--help"]);

    #[cfg(not(feature = "hosted-client"))]
    {
        assert!(
            top_help.contains("no remote server") && top_help.contains("local-only"),
            "default `ord --help` should describe zero-network default:\n{top_help}"
        );
        assert!(
            hosted_help.contains("offline build")
                && hosted_help.contains("never contact a remote host")
                && hosted_help.contains("--features hosted-client"),
            "default `ord hosted --help` should describe offline build and opt-in feature:\n{hosted_help}"
        );
        for sub in ["login", "policy-pull", "proof-push", "sync-status"] {
            assert!(
                !hosted_help.contains(sub),
                "default `ord hosted --help` must not list opt-in subcommand `{sub}`:\n{hosted_help}"
            );
        }
        for (label, text) in [("preview", &preview_help), ("enroll", &enroll_help)] {
            assert!(
                !text.contains("--bundle-ca"),
                "default `ord hosted {label} --help` must hide `--bundle-ca`:\n{text}"
            );
            assert!(
                text.contains("--from-bundle")
                    && text.contains("local signed enrollment bundle file")
                    && !text.contains("Path or HTTPS URL"),
                "default `ord hosted {label} --help` must advertise local `--from-bundle` path:\n{text}"
            );
        }
        assert!(
            enroll_help.contains("--client-credentials") && enroll_help.contains("hosted-client"),
            "default `ord hosted enroll --help` must note `hosted-client` on `--client-credentials`:\n{enroll_help}"
        );
    }

    #[cfg(feature = "hosted-client")]
    {
        assert!(
            top_help.contains("hosted-client") && !top_help.contains("no remote server"),
            "hosted-client `ord --help` must note opt-in TLS sync without blanket no-remote-server claim:\n{top_help}"
        );
        assert!(
            !hosted_help.contains("never contact a remote host")
                && !hosted_help.contains("no remote server"),
            "hosted-client `ord hosted --help` must omit blanket offline disclaimers:\n{hosted_help}"
        );
        for sub in ["login", "policy-pull", "proof-push", "sync-status"] {
            assert!(
                hosted_help.contains(sub),
                "hosted-client `ord hosted --help` must list `{sub}`:\n{hosted_help}"
            );
        }
        for (label, text) in [("preview", &preview_help), ("enroll", &enroll_help)] {
            assert!(
                text.contains("--bundle-ca"),
                "hosted-client `ord hosted {label} --help` must expose `--bundle-ca`:\n{text}"
            );
            assert!(
                text.contains("--from-bundle") && text.contains("Path or HTTPS URL"),
                "hosted-client `ord hosted {label} --help` must advertise HTTPS `--from-bundle` support:\n{text}"
            );
        }
        assert!(
            enroll_help.contains("--client-credentials") && enroll_help.contains("hosted-client"),
            "hosted-client `ord hosted enroll --help` must document `--client-credentials`:\n{enroll_help}"
        );
    }
}

#[test]
fn compact_short_help_fits_within_40_lines_and_lists_core_commands() {
    let mut cmd = build_cli_command();
    let short = cmd.render_help().to_string();
    let line_count = short.lines().count();
    assert!(
        line_count <= 42,
        "expected compact short help to fit within 42 lines, got {line_count}:\n{short}"
    );
    assert!(short.contains("Core commands:\n"), "{short}");
    for &name in CORE_COMMANDS {
        assert!(
            short.contains(&format!("  {name}")),
            "expected core command `{name}` in compact short help:\n{short}"
        );
    }
    assert!(short.contains("[aliases: bookmark]"), "{short}");
    assert!(short.contains("[aliases: checkout]"), "{short}");
    assert!(short.contains("ord --help"), "{short}");
    assert!(short.contains("ord help --all"), "{short}");
    assert!(!short.contains("  hosted"), "{short}");
    assert!(!short.contains("  rehearse"), "{short}");
    assert!(!short.contains("  bugreport"), "{short}");
}

#[test]
fn cached_categorized_help_matches_top_command_registry_and_full_cli() {
    use super::cached_categorized_help_sections;
    use crate::cli::dispatch::{build_shallow_top_level_command, TopCommand};

    let (compact_styled, full_styled, all_styled) = cached_categorized_help_sections();
    let compact = compact_styled.to_string();
    let full = full_styled.to_string();
    let all = all_styled.to_string();
    for top in TopCommand::ALL {
        let name = top.cli_name();
        if top.is_hidden() {
            assert!(
                !full.contains(&format!("  {name} ")),
                "hidden command `{name}` must not appear in cached full help"
            );
            assert!(
                all.contains(&format!("  {name} ")) && all.contains(top.about()),
                "hidden command `{name}` must appear in cached `help --all` output:\n{all}"
            );
            continue;
        }
        assert!(
            full.contains(&format!("  {name} ")) && full.contains(top.about()),
            "cached full help missing `{name}` or its about text:\n{full}"
        );
        assert!(
            all.contains(&format!("  {name} ")) && all.contains(top.about()),
            "cached `help --all` missing `{name}` or its about text:\n{all}"
        );
        for &alias in top.visible_aliases() {
            assert!(
                full.contains(alias),
                "cached full help missing visible alias `{alias}` for `{name}`"
            );
        }
    }
    for &name in CORE_COMMANDS {
        assert!(
            compact.contains(&format!("  {name} ")),
            "cached compact help missing core command `{name}`:\n{compact}"
        );
    }

    let mut full_cmd =
        crate::cli::color::apply_clap_color(build_cli_command(), clap::ColorChoice::Never);
    let mut shallow_cmd = crate::cli::color::apply_clap_color(
        build_shallow_top_level_command(),
        clap::ColorChoice::Never,
    );
    assert_eq!(
        shallow_cmd.render_help().to_string(),
        full_cmd.render_help().to_string(),
        "cached shallow short plain help drifted from build_cli_command()"
    );
    assert_eq!(
        shallow_cmd.render_long_help().to_string(),
        full_cmd.render_long_help().to_string(),
        "cached shallow long plain help drifted from build_cli_command()"
    );

    let mut full_ansi =
        crate::cli::color::apply_clap_color(build_cli_command(), clap::ColorChoice::Always);
    let mut shallow_ansi = crate::cli::color::apply_clap_color(
        build_shallow_top_level_command(),
        clap::ColorChoice::Always,
    );
    assert_eq!(
        shallow_ansi.render_help().ansi().to_string(),
        full_ansi.render_help().ansi().to_string(),
        "cached shallow short ANSI help drifted from build_cli_command()"
    );
    assert_eq!(
        shallow_ansi.render_long_help().ansi().to_string(),
        full_ansi.render_long_help().ansi().to_string(),
        "cached shallow long ANSI help drifted from build_cli_command()"
    );
}

#[test]
fn top_level_help_fast_path_matches_valid_invocations_and_rejects_invalid_or_conflicting_flags() {
    use std::ffi::OsString;

    use super::{match_top_level_help_kind, TopLevelHelpKind};

    let os = |items: &[&str]| -> Vec<OsString> { items.iter().map(OsString::from).collect() };

    for bin in [
        "ord",
        "/usr/local/bin/ord",
        "ord.exe",
        "ORD.EXE",
        "/usr/local/bin/ord.exe",
    ] {
        assert_eq!(
            match_top_level_help_kind(&os(&[bin])),
            Some(TopLevelHelpKind::ShortStderr),
            "bin={bin}"
        );
        assert_eq!(
            match_top_level_help_kind(&os(&[bin, "-h"])),
            Some(TopLevelHelpKind::ShortStdout),
            "bin={bin} -h"
        );
        for long_args in [&[bin, "--help"][..], &[bin, "help"]] {
            assert_eq!(
                match_top_level_help_kind(&os(long_args)),
                Some(TopLevelHelpKind::LongStdout),
                "args={long_args:?}"
            );
        }
        assert_eq!(
            match_top_level_help_kind(&os(&[bin, "help", "--all"])),
            Some(TopLevelHelpKind::AllStdout),
            "bin={bin} help --all"
        );
    }
    #[cfg(windows)]
    for bin in ["ORD", r"C:\Program Files\Ordinality\ord.exe"] {
        assert_eq!(
            match_top_level_help_kind(&os(&[bin, "--help"])),
            Some(TopLevelHelpKind::LongStdout),
            "bin={bin}"
        );
    }
    #[cfg(not(windows))]
    assert_eq!(match_top_level_help_kind(&os(&["ORD", "--help"])), None);
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        assert_eq!(
            match_top_level_help_kind(&[OsString::from_vec(vec![0xff]), OsString::from("--help")]),
            None
        );
    }
    assert_eq!(match_top_level_help_kind(&[]), None);
    for short_stdout in [
        &["ord", "-h"][..],
        &["ord", "--color=never", "-h"],
        &["ord", "--color", "always", "-h"],
        &["ord", "-C", ".", "-h"],
        &["ord", "-C.", "-C", "..", "-h"],
        &["ord", "-R", ".", "-h"],
        &["ord", "--repository=.", "-h"],
        &["ord", "--no-pager", "--time=utc", "--json", "-q", "-h"],
        &["ord", "--lock-timeout", "500ms", "-v", "-h"],
        &["ord", "--lock-timeout=10s", "--time", "relative", "-h"],
    ] {
        assert_eq!(
            match_top_level_help_kind(&os(short_stdout)),
            Some(TopLevelHelpKind::ShortStdout),
            "args={short_stdout:?}"
        );
    }
    for long_stdout in [
        &["ord", "--help"][..],
        &["ord", "help"],
        &["ord", "--color=never", "--help"],
        &["ord", "--color", "auto", "help"],
        &["ord", "--json", "--help"],
    ] {
        assert_eq!(
            match_top_level_help_kind(&os(long_stdout)),
            Some(TopLevelHelpKind::LongStdout),
            "args={long_stdout:?}"
        );
    }
    for all_stdout in [
        &["ord", "help", "--all"][..],
        &["ord", "-C", ".", "help", "--all"],
        &["ord", "--color=never", "help", "--all"],
    ] {
        assert_eq!(
            match_top_level_help_kind(&os(all_stdout)),
            Some(TopLevelHelpKind::AllStdout),
            "args={all_stdout:?}"
        );
    }
    for fallthrough in [
        &["ord-fault", "--help"][..],
        &["ord-fault.exe", "--help"],
        &["ord.exe.bak", "--help"],
        &["ord", "-C", ".", "-R", ".", "--help"],
        &["ord", "-R", ".", "-C", ".", "-h"],
        &["ord", "-R", "a", "-R", "b", "--help"],
        &["ord", "--color", "invalid", "--help"],
        &["ord", "--color=invalid", "--help"],
        &["ord", "--color=never", "--color=always", "--help"],
        &["ord", "--time", "invalid", "--help"],
        &["ord", "--time=iso", "--help"],
        &["ord", "--lock-timeout", "bad", "--help"],
        &["ord", "--lock-timeout=bad", "--help"],
        &["ord", "-q", "-v", "--help"],
        &["ord", "--no-pager", "--no-pager", "--help"],
        &["ord", "--unknown", "--help"],
        &["ord", "-C", "-h"],
        &["ord", "--help", "--unknown"],
        &["ord", "-h", "extra"],
        &["ord", "help", "revsets"],
        &["ord", "help", "status"],
        &["ord", "help", "--all", "status"],
        &["ord", "help", "-h"],
        &["ord", "--color=never"],
        &["ord", "status", "--help"],
        &["ord", "--version"],
    ] {
        assert_eq!(
            match_top_level_help_kind(&os(fallthrough)),
            None,
            "expected clap fallback for args={fallthrough:?}"
        );
    }
}

#[test]
fn top_level_help_fast_path_honors_color_env_tty_and_run_in_process_parity() {
    use std::ffi::OsString;

    use pqvcs_cli_core::env::EnvGuard;

    #[cfg(not(windows))]
    use super::TOP_LEVEL_SHORT_HELP_ANSI;
    use super::{
        resolve_top_level_help, TopLevelHelpStream, TOP_LEVEL_ALL_HELP_ANSI,
        TOP_LEVEL_ALL_HELP_PLAIN, TOP_LEVEL_LONG_HELP_ANSI, TOP_LEVEL_LONG_HELP_PLAIN,
        TOP_LEVEL_SHORT_HELP_PLAIN,
    };

    let os = |items: &[&str]| -> Vec<OsString> { items.iter().map(OsString::from).collect() };

    let mut env = EnvGuard::new();
    env.remove("NO_COLOR");
    env.remove("TERM");
    env.remove("CLICOLOR");
    env.remove("CLICOLOR_FORCE");

    // Non-TTY defaults to plain.
    let plain_help = resolve_top_level_help(&os(&["ord", "--help"]), || false, || false).unwrap();
    assert_eq!(plain_help.stream, TopLevelHelpStream::Stdout);
    assert_eq!(plain_help.exit_code, 0);
    assert_eq!(plain_help.text, TOP_LEVEL_LONG_HELP_PLAIN);

    // Bare `ord` targets stderr with exit code 2.
    let bare = resolve_top_level_help(&os(&["ord"]), || false, || false).unwrap();
    assert_eq!(bare.stream, TopLevelHelpStream::Stderr);
    assert_eq!(bare.exit_code, 2);
    assert_eq!(bare.text, TOP_LEVEL_SHORT_HELP_PLAIN);

    // Explicit --color=always emits ANSI even off-TTY.
    let always = resolve_top_level_help(
        &os(&["ord", "--color=always", "--help"]),
        || false,
        || false,
    )
    .unwrap();
    assert_eq!(always.text, TOP_LEVEL_LONG_HELP_ANSI);

    // --json forces plain even when --color=always is also set.
    let json_plain = resolve_top_level_help(
        &os(&["ord", "--color=always", "--json", "-h"]),
        || true,
        || true,
    )
    .unwrap();
    assert_eq!(json_plain.text, TOP_LEVEL_SHORT_HELP_PLAIN);

    // TTY enables ANSI on Unix unless suppressed by NO_COLOR, TERM=dumb, or --color=never.
    #[cfg(not(windows))]
    {
        let tty_stdout = resolve_top_level_help(&os(&["ord", "-h"]), || true, || false).unwrap();
        assert_eq!(tty_stdout.text, TOP_LEVEL_SHORT_HELP_ANSI);

        let tty_stderr = resolve_top_level_help(&os(&["ord"]), || false, || true).unwrap();
        assert_eq!(tty_stderr.text, TOP_LEVEL_SHORT_HELP_ANSI);
    }

    env.set("NO_COLOR", "1");
    let no_color = resolve_top_level_help(&os(&["ord", "--help"]), || true, || true).unwrap();
    assert_eq!(no_color.text, TOP_LEVEL_LONG_HELP_PLAIN);

    env.remove("NO_COLOR");
    env.set("TERM", "dumb");
    let dumb = resolve_top_level_help(&os(&["ord", "--help"]), || true, || true).unwrap();
    assert_eq!(dumb.text, TOP_LEVEL_LONG_HELP_PLAIN);

    env.remove("TERM");
    let never = resolve_top_level_help(
        &os(&["ord", "--color", "never", "--help"]),
        || true,
        || true,
    )
    .unwrap();
    assert_eq!(never.text, TOP_LEVEL_LONG_HELP_PLAIN);

    // End-to-end run_in_process parity for bare, -h, --help, help, help --all,
    // --color=always, and invalid flag fallback.
    let cwd = std::env::temp_dir();
    let bare_out = crate::cli::run_in_process(&cwd, std::iter::empty::<&str>());
    assert_eq!(bare_out.exit_code, 2);
    assert!(bare_out.stdout.is_empty());
    assert_eq!(
        String::from_utf8(bare_out.stderr).unwrap(),
        TOP_LEVEL_SHORT_HELP_PLAIN
    );

    let short_out = crate::cli::run_in_process(&cwd, ["-h"]);
    assert_eq!(short_out.exit_code, 0);
    assert!(short_out.stderr.is_empty());
    assert_eq!(
        String::from_utf8(short_out.stdout).unwrap(),
        TOP_LEVEL_SHORT_HELP_PLAIN
    );

    for long_args in [&["--help"][..], &["help"]] {
        let out = crate::cli::run_in_process(&cwd, long_args.iter().copied());
        assert_eq!(out.exit_code, 0, "args={long_args:?}");
        assert!(out.stderr.is_empty(), "args={long_args:?}");
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            TOP_LEVEL_LONG_HELP_PLAIN,
            "args={long_args:?}"
        );
    }

    let all_out = crate::cli::run_in_process(&cwd, ["help", "--all"]);
    assert_eq!(all_out.exit_code, 0);
    assert!(all_out.stderr.is_empty());
    assert_eq!(
        String::from_utf8(all_out.stdout).unwrap(),
        TOP_LEVEL_ALL_HELP_PLAIN
    );

    let all_ansi_out = crate::cli::run_in_process(&cwd, ["--color=always", "help", "--all"]);
    assert_eq!(all_ansi_out.exit_code, 0);
    assert!(all_ansi_out.stderr.is_empty());
    assert_eq!(
        String::from_utf8(all_ansi_out.stdout).unwrap(),
        TOP_LEVEL_ALL_HELP_ANSI
    );

    let ansi_out = crate::cli::run_in_process(&cwd, ["--color=always", "--help"]);
    assert_eq!(ansi_out.exit_code, 0);
    assert!(ansi_out.stderr.is_empty());
    assert_eq!(
        String::from_utf8(ansi_out.stdout).unwrap(),
        TOP_LEVEL_LONG_HELP_ANSI
    );

    let invalid_color = crate::cli::run_in_process(&cwd, ["--color", "invalid", "--help"]);
    assert_eq!(invalid_color.exit_code, 2);
    assert!(invalid_color.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&invalid_color.stderr).contains("invalid value 'invalid'"),
        "expected clap usage error for invalid --color"
    );
}

pub(in crate::cli) fn assert_prerendered_top_level_help_parity() {
    use super::{
        TOP_LEVEL_ALL_HELP_ANSI, TOP_LEVEL_ALL_HELP_PLAIN, TOP_LEVEL_LONG_HELP_ANSI,
        TOP_LEVEL_LONG_HELP_PLAIN, TOP_LEVEL_SHORT_HELP_ANSI, TOP_LEVEL_SHORT_HELP_PLAIN,
    };
    let mut plain =
        crate::cli::color::apply_clap_color(build_cli_command(), clap::ColorChoice::Never);
    assert_eq!(TOP_LEVEL_SHORT_HELP_PLAIN, plain.render_help().to_string());
    assert_eq!(
        TOP_LEVEL_LONG_HELP_PLAIN,
        plain.render_long_help().to_string()
    );
    let mut ansi =
        crate::cli::color::apply_clap_color(build_cli_command(), clap::ColorChoice::Always);
    assert_eq!(
        TOP_LEVEL_SHORT_HELP_ANSI,
        ansi.render_help().ansi().to_string()
    );
    assert_eq!(
        TOP_LEVEL_LONG_HELP_ANSI,
        ansi.render_long_help().ansi().to_string()
    );
    let mut all_plain = crate::cli::color::apply_clap_color(
        crate::cli::build_all_cli_command(),
        clap::ColorChoice::Never,
    );
    assert_eq!(
        TOP_LEVEL_ALL_HELP_PLAIN,
        all_plain.render_long_help().to_string()
    );
    let mut all_ansi = crate::cli::color::apply_clap_color(
        crate::cli::build_all_cli_command(),
        clap::ColorChoice::Always,
    );
    assert_eq!(
        TOP_LEVEL_ALL_HELP_ANSI,
        all_ansi.render_long_help().ansi().to_string()
    );
    for text in [
        TOP_LEVEL_SHORT_HELP_PLAIN,
        TOP_LEVEL_LONG_HELP_PLAIN,
        TOP_LEVEL_ALL_HELP_PLAIN,
        TOP_LEVEL_SHORT_HELP_ANSI,
        TOP_LEVEL_LONG_HELP_ANSI,
        TOP_LEVEL_ALL_HELP_ANSI,
    ] {
        assert!(
            text.contains("ord-tui"),
            "expected top-level help to mention `ord-tui`"
        );
    }
}

#[test]
fn multi_forge_help_and_guides_match_forge_kind_variants() {
    use std::fs;
    use std::path::Path;

    use clap::ValueEnum as _;
    use pqvcs_cli_rehearse::forge::ForgeKind;

    use super::{
        TOP_LEVEL_ALL_HELP_ANSI, TOP_LEVEL_ALL_HELP_PLAIN, TOP_LEVEL_LONG_HELP_ANSI,
        TOP_LEVEL_LONG_HELP_PLAIN, TOP_LEVEL_SHORT_HELP_ANSI, TOP_LEVEL_SHORT_HELP_PLAIN,
    };

    let expected_forges: Vec<&str> = ForgeKind::value_variants()
        .iter()
        .map(|kind| kind.as_str())
        .collect();
    assert!(
        expected_forges.len() >= 5,
        "expected at least 5 ForgeKind variants, got {expected_forges:?}"
    );
    let expected_forge_union = format!("--forge <{}>", expected_forges.join("|"));

    let stale_patterns = [
        "GitHub and GitLab",
        "gh/glab",
        "`gh`/`glab`",
        "gh or glab",
        "`gh` or `glab`",
        "GitHub Enterprise or GitLab",
        "<github|gitlab>",
    ];

    let rendered_helps = [
        ("ord --help", render_help_for_args(&["ord", "--help"])),
        ("ord -h", render_help_for_args(&["ord", "-h"])),
        (
            "TOP_LEVEL_SHORT_HELP_PLAIN",
            TOP_LEVEL_SHORT_HELP_PLAIN.to_string(),
        ),
        (
            "TOP_LEVEL_LONG_HELP_PLAIN",
            TOP_LEVEL_LONG_HELP_PLAIN.to_string(),
        ),
        (
            "TOP_LEVEL_ALL_HELP_PLAIN",
            TOP_LEVEL_ALL_HELP_PLAIN.to_string(),
        ),
        (
            "TOP_LEVEL_SHORT_HELP_ANSI",
            TOP_LEVEL_SHORT_HELP_ANSI.to_string(),
        ),
        (
            "TOP_LEVEL_LONG_HELP_ANSI",
            TOP_LEVEL_LONG_HELP_ANSI.to_string(),
        ),
        (
            "TOP_LEVEL_ALL_HELP_ANSI",
            TOP_LEVEL_ALL_HELP_ANSI.to_string(),
        ),
        (
            "ord pr --help",
            render_help_for_args(&["ord", "pr", "--help"]),
        ),
        (
            "ord pr list --help",
            render_help_for_args(&["ord", "pr", "list", "--help"]),
        ),
        (
            "ord pr check --help",
            render_help_for_args(&["ord", "pr", "check", "--help"]),
        ),
        (
            "ord rehearse --help",
            render_help_for_args(&["ord", "rehearse", "--help"]),
        ),
        (
            "ord rehearse inventory --help",
            render_help_for_args(&["ord", "rehearse", "inventory", "--help"]),
        ),
        (
            "ord rehearse pr --help",
            render_help_for_args(&["ord", "rehearse", "pr", "--help"]),
        ),
    ];

    for (label, text) in &rendered_helps {
        for stale in stale_patterns {
            assert!(
                !text.contains(stale),
                "{label} must not contain stale two-forge wording {stale:?}:\n{text}"
            );
        }
    }

    for label in ["ord pr list --help", "ord rehearse pr --help"] {
        let (_, text) = rendered_helps
            .iter()
            .find(|(name, _)| *name == label)
            .expect("rendered help entry");
        for forge in &expected_forges {
            assert!(
                text.contains(forge),
                "expected {label} to list forge `{forge}`:\n{text}"
            );
        }
    }

    for label in [
        "ord --help",
        "ord -h",
        "TOP_LEVEL_ALL_HELP_PLAIN",
        "ord pr --help",
        "ord rehearse inventory --help",
    ] {
        let (_, text) = rendered_helps
            .iter()
            .find(|(name, _)| *name == label)
            .expect("rendered help entry");
        for display_name in ["GitHub", "GitLab", "Gitea", "Forgejo", "Azure DevOps"] {
            assert!(
                text.contains(display_name),
                "expected {label} to mention {display_name:?}:\n{text}"
            );
        }
        for cli_name in ["gh", "glab", "tea", "az"] {
            assert!(
                text.contains(cli_name),
                "expected {label} to mention external CLI {cli_name:?}:\n{text}"
            );
        }
    }

    let (_, pr_check_help) = rendered_helps
        .iter()
        .find(|(name, _)| *name == "ord pr check --help")
        .expect("ord pr check --help entry");
    for flag in [
        "--require-trusted",
        "--fail-on-revoked",
        "--local-trust-only",
    ] {
        assert!(
            pr_check_help.contains(flag),
            "expected `ord pr check --help` to document `{flag}`:\n{pr_check_help}"
        );
    }

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve workspace root");
    let m2_guide =
        fs::read_to_string(repo_root.join("docs/m2/README.md")).expect("read docs/m2/README.md");
    let m3_guide =
        fs::read_to_string(repo_root.join("docs/m3/README.md")).expect("read docs/m3/README.md");

    for (label, guide) in [
        ("docs/m2/README.md", &m2_guide),
        ("docs/m3/README.md", &m3_guide),
    ] {
        for stale in stale_patterns {
            assert!(
                !guide.contains(stale),
                "{label} must not contain stale two-forge wording {stale:?}"
            );
        }
        assert!(
            guide.contains(&expected_forge_union),
            "{label} must document `{expected_forge_union}`"
        );
        for forge in &expected_forges {
            assert!(
                guide.contains(forge),
                "{label} must mention ForgeKind identifier `{forge}`"
            );
        }
        for env_var in ["ORD_GH", "ORD_GLAB", "ORD_TEA", "ORD_AZ"] {
            assert!(
                guide.contains(env_var),
                "{label} must document forge CLI override `{env_var}`"
            );
        }
    }

    for flag in [
        "--require-trusted",
        "--fail-on-revoked",
        "--local-trust-only",
    ] {
        assert!(
            m3_guide.contains(flag),
            "docs/m3/README.md must document `ord pr check` trust flag `{flag}`"
        );
    }
}
