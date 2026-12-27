//! Binary entrypoint (`run_binary`) and fast-path process execution for `ord`.

use std::ffi::OsString;
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::CommandFactory;
use pqvcs_cli_core::helpers;
use pqvcs_cli_runtime::term::UiPreferences;

use super::{
    color, complete, dispatch, execute_fast_path_binary, expand_cli_aliases_from, finish_exit_code,
    help, help_topic_text, json_command, load_ui_preferences, match_fast_path, run_with_sinks, Cli,
    Command,
};
use crate::commands::proof_show::ProofCommand;
use crate::commands::RunContext;
use crate::term::{Presentation, Verbosity};

/// Parse command-line arguments and execute the requested `ord` subcommand,
/// returning the process exit code (0 success, 1 failure, 2 usage error,
/// 3 incomplete proof evidence).
pub fn run_binary() -> ExitCode {
    if complete::try_handle_env_completion() {
        return ExitCode::SUCCESS;
    }
    crate::ensure_dead_run_closer_registered();
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    if let Some(rest) = raw_args.get(1..) {
        if let Some(code) = pqvcs_cli_proof::commands::auto_pack::try_run_internal_worker_args(rest)
        {
            return ExitCode::from(code);
        }
        if let Some(topic_text) = help_topic_text(rest) {
            let _ = std::io::Write::write_all(&mut std::io::stdout().lock(), topic_text.as_bytes());
            return ExitCode::SUCCESS;
        }
        if let Some(top_help) = help::resolve_top_level_help(
            &raw_args,
            || std::io::IsTerminal::is_terminal(&std::io::stdout()),
            || std::io::IsTerminal::is_terminal(&std::io::stderr()),
        ) {
            return top_help.write_and_exit_code();
        }
        if let Some(fast) = match_fast_path(rest) {
            return execute_fast_path_binary(&fast);
        }
    }

    let (early_color, early_json) = color::scan_color_and_json(&raw_args);
    let expanded_args = match expand_cli_aliases_from(None, raw_args) {
        Ok(args) => args,
        Err(e) => {
            let stderr_color = Presentation::resolve_stderr_color_with_prefs(
                early_color,
                early_json,
                &UiPreferences::default(),
            );
            let _stderr_guard = helpers::set_stderr_color_guard(stderr_color);
            let rendered = e.diagnostic().render_terminal();
            helpers::write_error(rendered.strip_prefix("ord: ").unwrap_or(&rendered));
            return ExitCode::FAILURE;
        }
    };
    if let Some(rest) = expanded_args.get(1..)
        && let Some(fast) = match_fast_path(rest)
    {
        return execute_fast_path_binary(&fast);
    }
    let cli = match dispatch::parse_cli_from(&expanded_args) {
        Ok(cli) => cli,
        Err(err) => {
            let clap_color = color::resolve_clap_color_choice(&expanded_args);
            let override_code = (dispatch::targets_proof_verify(&expanded_args)
                && !matches!(
                    err.kind(),
                    clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
                ))
            .then_some(64);
            return color::exit_clap_error(&err, clap_color, override_code);
        }
    };
    let is_proof_verify = matches!(&cli.command, Command::Proof(ProofCommand::Verify(_)));
    let json_cmd = json_command(&cli);
    if cli.global.quiet && json_cmd.is_some() {
        let mut cmd = color::apply_clap_color(
            Cli::command(),
            color::resolve_clap_color_choice(&expanded_args),
        );
        let err = cmd.error(
            ErrorKind::ArgumentConflict,
            "--json can't be combined with --quiet",
        );
        return color::exit_clap_error(&err, clap::ColorChoice::Never, None);
    }
    let verbosity =
        Verbosity::from_flags(cli.global.quiet && json_cmd.is_none(), cli.global.verbose);
    let ui_prefs = if json_cmd.is_some() {
        UiPreferences::default()
    } else {
        load_ui_preferences(
            None,
            &cli.global.change_dir,
            cli.global.repository.as_deref(),
        )
    };
    let presentation = Presentation::resolve_with_prefs(
        cli.global.color,
        cli.global.no_pager,
        cli.global.time,
        json_cmd.is_some(),
        verbosity,
        &ui_prefs,
    );
    let _stderr_guard = helpers::set_stderr_color_guard(presentation.stderr_color);
    let ctx = RunContext::current();
    match ctx {
        Ok(ctx) => {
            let ctx = ctx.with_presentation(presentation);
            ExitCode::from(finish_exit_code(
                run_with_sinks(
                    &cli,
                    Some(ctx.work_dir()),
                    None,
                    presentation,
                    ui_prefs.pager,
                ),
                json_cmd,
                is_proof_verify,
                &ctx,
            ))
        }
        Err(e) => {
            let rendered = e.diagnostic().render_terminal();
            helpers::write_error(rendered.strip_prefix("ord: ").unwrap_or(&rendered));
            ExitCode::FAILURE
        }
    }
}
