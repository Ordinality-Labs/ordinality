//! Shared early CLI error rendering for `run_binary` and `run_in_process`.
//!
//! Ensures alias/preference load failures, `clap` argument-parsing errors, and
//! `--json` + `--quiet` conflicts emit identical `ordinality.cli.v1` JSON error
//! envelopes on stderr (with empty stdout) when `--json` is active, while
//! preserving existing human-mode formatting, ANSI color rules, `--help` /
//! `--version` stdout behavior, and exit codes (`1`, `2`, `64`).

use std::ffi::OsString;

use clap::error::ErrorKind;

mod git_hints;

use super::{alias, color, dispatch};
use crate::commands::RunContext;
use crate::error::CliError;

/// Infers a best-effort canonical `command` label from leading CLI arguments
/// before full `clap` parsing succeeds, falling back to `"ord"` when no known
/// command is present.
pub(super) fn infer_command(args: &[OsString]) -> String {
    if let Some(stage_one) = dispatch::scan_stage_one(args) {
        let top = stage_one.top();
        if let Some(child) = stage_one.child() {
            return format!("{} {}", top.cli_name(), child.cli_name());
        }
        return canonical_top_command_name(top).to_owned();
    }
    if let Some(scan) = alias::scan_leading_for_alias(args)
        && let Some(token) = args.get(scan.candidate_idx).and_then(|arg| arg.to_str())
        && let Some(top) = dispatch::TopCommand::from_name(token)
    {
        return canonical_top_command_name(top).to_owned();
    }
    "ord".to_owned()
}

fn canonical_top_command_name(top: dispatch::TopCommand) -> &'static str {
    match top {
        dispatch::TopCommand::Blame => "file annotate",
        _ => top.cli_name(),
    }
}

/// Renders an alias-expansion or preference-load error to `ctx` and returns
/// exit code `1`.
pub(super) fn render_alias_error(
    ctx: &RunContext,
    early_json: bool,
    early_command: Option<&str>,
    err: &CliError,
) -> u8 {
    if early_json {
        let command = early_command.unwrap_or("ord");
        pqvcs_cli_runtime::json::eprint_error_stream(ctx, command, err);
        return 1;
    }
    let rendered = err.diagnostic().render_terminal();
    ctx.write_error(rendered.strip_prefix("ord: ").unwrap_or(&rendered));
    1
}

/// Renders a `clap::Error` from argument parsing to `ctx` and returns the
/// process exit code (`0` for help/version, `64` for `ord proof verify` usage
/// errors, or `2` for general usage errors).
pub(super) fn render_clap_error(
    ctx: &RunContext,
    expanded_args: &[OsString],
    err: &clap::Error,
) -> u8 {
    let is_help_or_version = matches!(
        err.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    );
    let (_, is_json) = color::scan_color_and_json(expanded_args);
    let exit_code = if is_help_or_version {
        0
    } else if dispatch::targets_proof_verify(expanded_args) {
        64
    } else {
        u8::try_from(err.exit_code()).unwrap_or(2)
    };

    let git_hint = (!is_help_or_version)
        .then(|| git_hints::lookup_git_verb_hint(expanded_args, err))
        .flatten();

    if is_json && !is_help_or_version {
        let command = infer_command(expanded_args);
        let plain = match git_hint {
            Some(hint) => git_hints::render_git_verb_hint(hint, false),
            None => err.render().to_string(),
        };
        let message = plain.trim_end();
        let envelope = pqvcs_cli_runtime::json::error_with_fields(
            &command,
            "invalid_usage",
            message,
            vec![(
                "clap_kind",
                pqvcs_cli_runtime::json::Json::text(format!("{:?}", err.kind())),
            )],
        );
        ctx.write_stderr(&envelope);
        return exit_code;
    }

    let clap_color = color::resolve_clap_color_choice(expanded_args);
    let use_stderr = err.use_stderr();
    let is_terminal = if use_stderr {
        ctx.stderr_is_terminal()
    } else {
        ctx.stdout_is_terminal()
    };
    let rendered = match git_hint {
        Some(hint) => {
            let use_ansi = color::should_emit_clap_ansi_with_tty(clap_color, is_terminal);
            git_hints::render_git_verb_hint(hint, use_ansi)
        }
        None => color::render_clap_error_with_tty(err, clap_color, is_terminal),
    };
    if use_stderr {
        ctx.write_stderr(&rendered);
    } else {
        let _ = ctx.write_stdout(&rendered);
    }
    exit_code
}

/// Renders the `--json` + `--quiet` argument conflict as an
/// `ordinality.cli.v1` JSON error envelope on stderr and returns exit code `2`.
pub(super) fn render_json_quiet_conflict(ctx: &RunContext, command: &str) -> u8 {
    let envelope = pqvcs_cli_runtime::json::error_with_fields(
        command,
        "invalid_usage",
        "--json can't be combined with --quiet",
        vec![(
            "clap_kind",
            pqvcs_cli_runtime::json::Json::text("ArgumentConflict"),
        )],
    );
    ctx.write_stderr(&envelope);
    2
}
