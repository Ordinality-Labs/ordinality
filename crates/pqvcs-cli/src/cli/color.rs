//! Early CLI color and JSON flag scanning for `clap` diagnostics and pre-parse
//! error formatting.

use std::ffi::OsString;

use clap::Command as ClapCommand;

use crate::term::ColorChoice;

/// Scans CLI arguments before `--` for an explicit `--color` value and `--json`
/// so pre-parse errors and `clap` diagnostics honor color suppression rules.
pub(super) fn scan_color_and_json(args: &[OsString]) -> (Option<ColorChoice>, bool) {
    let mut color = None;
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
            if let Some(next) = args.get(idx.saturating_add(1)).and_then(|v| v.to_str())
                && let Some(parsed) = parse_color_choice(next)
            {
                color = Some(parsed);
                idx = idx.saturating_add(2);
                continue;
            }
        } else if let Some(rest) = text.strip_prefix("--color=")
            && let Some(parsed) = parse_color_choice(rest)
        {
            color = Some(parsed);
        }
        idx = idx.saturating_add(1);
    }
    (color, is_json)
}

fn parse_color_choice(value: &str) -> Option<ColorChoice> {
    ColorChoice::parse(value)
}

pub(super) fn resolve_clap_color_choice(args: &[OsString]) -> clap::ColorChoice {
    let (color, is_json) = scan_color_and_json(args);
    if is_json || color == Some(ColorChoice::Never) {
        return clap::ColorChoice::Never;
    }
    if color == Some(ColorChoice::Always) {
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

fn should_emit_clap_ansi_with_tty(color: clap::ColorChoice, is_terminal: bool) -> bool {
    match color {
        clap::ColorChoice::Always => true,
        clap::ColorChoice::Never => false,
        clap::ColorChoice::Auto => {
            if pqvcs_cli_core::env::var_os("CLICOLOR_FORCE")
                .is_some_and(|v| !v.is_empty() && v != "0")
            {
                return true;
            }
            if pqvcs_cli_core::env::var_os("CLICOLOR").is_some_and(|v| v == "0") {
                return false;
            }
            is_terminal
        }
    }
}

pub(super) fn render_clap_error_with_tty(
    err: &clap::Error,
    color: clap::ColorChoice,
    is_terminal: bool,
) -> String {
    let styled = err.render();
    if should_emit_clap_ansi_with_tty(color, is_terminal) {
        styled.ansi().to_string()
    } else {
        styled.to_string()
    }
}

pub(super) fn exit_clap_error(
    err: &clap::Error,
    color: clap::ColorChoice,
    exit_code_override: Option<u8>,
) -> std::process::ExitCode {
    let use_stderr = err.use_stderr();
    let is_terminal = if use_stderr {
        std::io::IsTerminal::is_terminal(&std::io::stderr())
    } else {
        std::io::IsTerminal::is_terminal(&std::io::stdout())
    };
    let rendered = render_clap_error_with_tty(err, color, is_terminal);
    let _ = if use_stderr {
        std::io::Write::write_all(&mut std::io::stderr().lock(), rendered.as_bytes())
    } else {
        std::io::Write::write_all(&mut std::io::stdout().lock(), rendered.as_bytes())
    };
    let code = exit_code_override.unwrap_or_else(|| u8::try_from(err.exit_code()).unwrap_or(2));
    std::process::ExitCode::from(code)
}
