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

    assert!(
        hidden.contains(&"hosted") && !hidden.contains(&"rehearse"),
        "expected hosted to remain hidden and rehearse to be visible, got hidden={hidden:?}"
    );
    assert!(
        visible.contains(&"rehearse"),
        "expected rehearse in visible top-level commands, got {visible:?}"
    );

    assert_eq!(
        COMMAND_CATEGORIES.len(),
        5,
        "expected 5 top-level help categories"
    );
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for category in COMMAND_CATEGORIES {
        assert!(
            category.commands.len() <= 16,
            "help category {:?} has {} commands (expected <= 16)",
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
}

#[test]
fn compact_short_help_fits_within_40_lines_and_lists_core_commands() {
    let mut cmd = build_cli_command();
    let short = cmd.render_help().to_string();
    let line_count = short.lines().count();
    assert!(
        line_count <= 40,
        "expected compact short help to fit within 40 lines, got {line_count}:\n{short}"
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

    let (compact, full) = cached_categorized_help_sections();
    for top in TopCommand::ALL {
        let name = top.cli_name();
        if top.is_hidden() {
            assert!(
                !full.contains(&format!("  {name} ")),
                "hidden command `{name}` must not appear in cached full help"
            );
            continue;
        }
        assert!(
            full.contains(&format!("  {name} ")) && full.contains(top.about()),
            "cached full help missing `{name}` or its about text:\n{full}"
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

    let mut full_cmd = build_cli_command();
    let mut shallow_cmd = build_shallow_top_level_command();
    assert_eq!(
        shallow_cmd.render_help().to_string(),
        full_cmd.render_help().to_string(),
        "cached shallow short help drifted from build_cli_command()"
    );
    assert_eq!(
        shallow_cmd.render_long_help().to_string(),
        full_cmd.render_long_help().to_string(),
        "cached shallow long help drifted from build_cli_command()"
    );
}
