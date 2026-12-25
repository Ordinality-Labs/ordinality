//! Early CLI color and JSON flag scanning for `clap` diagnostics and pre-parse
//! error formatting.

use std::ffi::OsString;

use clap::Command as ClapCommand;

use crate::term::ColorChoice;

/// Scans CLI arguments before `--` for an explicit `--color` value and `--json`
/// so pre-parse errors and `clap` diagnostics honor color suppression rules.
pub(super) fn scan_color_and_json(args: &[OsString]) -> (ColorChoice, bool) {
    let mut color = ColorChoice::Auto;
    let mut is_json = false;
    let mut idx = 1usize;
    while let Some(arg) = args.get(idx) {
        let Some(text) = arg.to_str() else {
            idx = idx.saturating_add(1);
            continue;
        };
        if text == "--" {
            break;
        }
        if text == "--json" {
            is_json = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--color" {
            if let Some(next) = args.get(idx.saturating_add(1)).and_then(|v| v.to_str()) {
                if let Some(parsed) = parse_color_choice(next) {
                    color = parsed;
                    idx = idx.saturating_add(2);
                    continue;
                }
            }
        } else if let Some(rest) = text.strip_prefix("--color=") {
            if let Some(parsed) = parse_color_choice(rest) {
                color = parsed;
            }
        }
        idx = idx.saturating_add(1);
    }
    (color, is_json)
}

fn parse_color_choice(value: &str) -> Option<ColorChoice> {
    match value {
        "auto" => Some(ColorChoice::Auto),
        "always" => Some(ColorChoice::Always),
        "never" => Some(ColorChoice::Never),
        _ => None,
    }
}

pub(super) fn resolve_clap_color_choice(args: &[OsString]) -> clap::ColorChoice {
    let (color, is_json) = scan_color_and_json(args);
    if is_json || color == ColorChoice::Never {
        return clap::ColorChoice::Never;
    }
    if color == ColorChoice::Always {
        return clap::ColorChoice::Always;
    }
    if pqvcs_cli_core::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return clap::ColorChoice::Never;
    }
    if pqvcs_cli_core::env::var_os("TERM").is_some_and(|v| v == "dumb") {
        return clap::ColorChoice::Never;
    }
    clap::ColorChoice::Auto
}

pub(super) fn apply_clap_color(cmd: ClapCommand, color: clap::ColorChoice) -> ClapCommand {
    let cmd = cmd.color(color);
    if color == clap::ColorChoice::Never {
        cmd.styles(clap::builder::Styles::plain())
    } else {
        cmd
    }
}
