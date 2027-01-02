//! Binary entrypoint (`run_binary`) and fast-path process execution for `ord`.

use std::ffi::OsString;
use std::process::ExitCode;

use pqvcs_cli_core::helpers;
use pqvcs_cli_runtime::term::UiPreferences;

use super::{
    cli_flags_decide_ui_prefs, color, complete, dispatch, early_error, execute_fast_path_binary,
    expand_cli_aliases_with_state, finish_exit_code, help, is_directory_free_global_config,
    json_command, match_fast_path, run_with_sinks, startup_prefs_mode, Command, StartupPrefsMode,
    StartupState, StartupUiContext,
};
use crate::commands::proof_show::ProofCommand;
use crate::commands::RunContext;
use crate::term::{Presentation, Verbosity};

/// Parse command-line arguments and execute the requested `ord` subcommand,
/// returning the process exit code (0 success, 1 failure, 2 usage error,
/// 3 incomplete proof evidence).
pub fn run_binary() -> ExitCode {
    #[cfg(target_os = "linux")]
    if let Some(code) = pqvcs_cli_agent::try_run_linux_proxy_bridge() {
        return code;
    }
    if complete::try_handle_env_completion() {
        return ExitCode::SUCCESS;
    }
    crate::ensure_dead_run_closer_registered();
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    let mut startup_state = StartupState::new(None);
    if let Some(rest) = raw_args.get(1..) {
        if let Some(topic_req) = help::parse_help_topic(rest) {
            let presentation = Presentation::resolve_with_prefs(
                topic_req.color,
                topic_req.no_pager,
                None,
                topic_req.json,
                topic_req.verbosity(),
                &UiPreferences::default(),
            );
            let rendered = help::format_help_topic(topic_req.topic, presentation.style());
            if let Err(e) = crate::term::print_paged(&rendered, presentation) {
                let _stderr_guard = helpers::set_stderr_color_guard(presentation.stderr_color);
                let rendered_err = e.diagnostic().render_terminal();
                helpers::write_error(rendered_err.strip_prefix("ord: ").unwrap_or(&rendered_err));
                return ExitCode::FAILURE;
            }
            return ExitCode::SUCCESS;
        }
        if let Some(top_help) = help::resolve_top_level_help(
            &raw_args,
            crate::term::stdout_is_terminal,
            crate::term::stderr_is_terminal,
        ) {
            return top_help.write_and_exit_code();
        }
        if let Some(fast) = match_fast_path(rest) {
            return execute_fast_path_binary(&fast, &mut startup_state);
        }
    }

    let (early_color, early_json) = color::scan_color_and_json(&raw_args);
    let early_command = early_json.then(|| early_error::infer_command(&raw_args));
    let expanded_args = match expand_cli_aliases_with_state(&mut startup_state, raw_args) {
        Ok(args) => args,
        Err(e) => {
            let presentation = Presentation::resolve_with_prefs(
                early_color,
                false,
                None,
                early_json,
                Verbosity::Normal,
                &UiPreferences::default(),
            );
            let _stderr_guard = helpers::set_stderr_color_guard(presentation.stderr_color);
            let early_ctx = RunContext::without_directory(presentation);
            return ExitCode::from(early_error::render_alias_error(
                &early_ctx,
                early_json,
                early_command.as_deref(),
                &e,
            ));
        }
    };
    if let Some(rest) = expanded_args.get(1..)
        && let Some(fast) = match_fast_path(rest)
    {
        return execute_fast_path_binary(&fast, &mut startup_state);
    }
    let cli = match dispatch::parse_cli_from(&expanded_args) {
        Ok(cli) => cli,
        Err(err) => {
            let early_ctx = RunContext::without_directory(Presentation::plain());
            return ExitCode::from(early_error::render_clap_error(
                &early_ctx,
                &expanded_args,
                &err,
            ));
        }
    };
    let is_proof_verify = matches!(&cli.command, Command::Proof(ProofCommand::Verify(_)));
    let json_cmd = json_command(&cli);
    if cli.global.quiet
        && let Some(command) = json_cmd
    {
        let early_ctx = RunContext::without_directory(Presentation::json());
        return ExitCode::from(early_error::render_json_quiet_conflict(&early_ctx, command));
    }
    let verbosity =
        Verbosity::from_flags(cli.global.quiet && json_cmd.is_none(), cli.global.verbose);
    let prefs_mode = startup_prefs_mode(&cli.command);
    let skip_ui_prefs = json_cmd.is_some()
        || prefs_mode == StartupPrefsMode::None
        || cli_flags_decide_ui_prefs(
            cli.global.color,
            cli.global.no_pager,
            cli.global.time,
            verbosity,
        );
    let startup = if skip_ui_prefs {
        let resolved_ctx = (prefs_mode != StartupPrefsMode::GlobalOnly)
            .then(|| {
                startup_state
                    .take_matching_context(&cli.global.change_dir, cli.global.repository.as_deref())
            })
            .flatten();
        StartupUiContext {
            ui_prefs: UiPreferences::default(),
            resolved_ctx,
        }
    } else if prefs_mode == StartupPrefsMode::GlobalOnly && is_directory_free_global_config(&cli) {
        startup_state.load_global_ui_preferences_without_directory()
    } else {
        startup_state.load_ui_preferences(
            &cli.global.change_dir,
            cli.global.repository.as_deref(),
            prefs_mode,
        )
    };
    let presentation = if json_cmd.is_some() {
        Presentation {
            verbosity,
            ..Presentation::json()
        }
    } else if prefs_mode == StartupPrefsMode::None {
        Presentation {
            verbosity,
            ..Presentation::plain()
        }
    } else {
        Presentation::resolve_with_prefs(
            cli.global.color,
            cli.global.no_pager,
            cli.global.time,
            false,
            verbosity,
            &startup.ui_prefs,
        )
    };
    let _stderr_guard = helpers::set_stderr_color_guard(presentation.stderr_color);
    let finish_ctx = RunContext::without_directory(presentation);
    ExitCode::from(finish_exit_code(
        run_with_sinks(
            &cli,
            None,
            None,
            None,
            presentation,
            startup.ui_prefs.pager,
            startup.resolved_ctx,
        ),
        json_cmd,
        is_proof_verify,
        &finish_ctx,
    ))
}
