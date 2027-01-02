//! In-process CLI execution with captured stdout/stderr sinks.

use std::ffi::{OsStr, OsString};
use std::path::Path;

use super::fast_path::FastPathCommand;
use super::{
    cli_flags_decide_ui_prefs, color, dispatch, early_error, expand_cli_aliases_with_state, help,
    json_command, match_fast_path, run_fast_path, run_with_sinks, startup_prefs_mode, Command,
    FastPath, StartupPrefsMode, StartupState, StartupUiContext,
};
use crate::commands::proof_show::ProofCommand;
use crate::commands::{OutputBuffer, RunContext};
use crate::error::CliError;
use crate::term::{Presentation, UiPreferences, Verbosity};
use pqvcs_cli_core::helpers;

fn write_cli_error(ctx: &RunContext, e: &CliError) {
    let rendered = e.diagnostic().render_terminal();
    ctx.write_error(rendered.strip_prefix("ord: ").unwrap_or(&rendered));
}

pub(super) fn finish_exit_code(
    result: Result<(), CliError>,
    json_cmd: Option<&'static str>,
    is_proof_verify: bool,
    ctx: &RunContext,
) -> u8 {
    match result {
        Ok(()) => 0,
        Err(e) => {
            if let CliError::ProofCreate {
                output,
                exit_code,
                to_stderr,
            }
            | CliError::ProofVerify {
                output,
                exit_code,
                to_stderr,
            } = &e
            {
                if *to_stderr {
                    ctx.write_stderr(output);
                } else {
                    let _ = ctx.print_stdout(output);
                }
                return *exit_code;
            }
            if let CliError::RehearseExit { exit_code }
            | CliError::DoctorExit { exit_code }
            | CliError::ForgeExit { exit_code }
            | CliError::AgentExit { exit_code }
            | CliError::DiffExit { exit_code } = &e
            {
                return *exit_code;
            }
            if let Some(command) = json_cmd {
                pqvcs_cli_runtime::json::eprint_error_stream(ctx, command, &e);
                return 1;
            }
            if is_proof_verify && matches!(e, CliError::Io { .. }) {
                write_cli_error(ctx, &e);
                return 74;
            }
            write_cli_error(ctx, &e);
            1
        }
    }
}

/// Captured result of executing the `ord` CLI in-process via [`run_in_process`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InProcessOutput {
    /// Process-equivalent exit code (0 success, 1 failure, 2 usage error, etc.).
    pub exit_code: i32,
    /// Captured standard output bytes.
    pub stdout: Vec<u8>,
    /// Captured standard error bytes.
    pub stderr: Vec<u8>,
}

fn execute_fast_path_in_process(
    fast: &FastPath,
    caller_cwd: &Path,
    base_ctx: RunContext,
    stdout_buf: &OutputBuffer,
    stderr_buf: &OutputBuffer,
    startup_state: &mut StartupState,
) -> i32 {
    let is_json = fast.is_json();
    let verbosity = fast.verbosity();
    let prefs_mode = fast.startup_prefs_mode();
    let skip_ui_prefs = is_json
        || prefs_mode == StartupPrefsMode::None
        || cli_flags_decide_ui_prefs(fast.color, fast.no_pager, fast.time, verbosity);
    let startup = if skip_ui_prefs {
        StartupUiContext {
            ui_prefs: UiPreferences::default(),
            resolved_ctx: (fast.command != FastPathCommand::Version
                && prefs_mode != StartupPrefsMode::GlobalOnly)
                .then(|| {
                    startup_state
                        .take_matching_context(&fast.change_dir, fast.repository.as_deref())
                })
                .flatten(),
        }
    } else {
        startup_state.load_ui_preferences(&fast.change_dir, fast.repository.as_deref(), prefs_mode)
    };
    let presentation = if is_json {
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
        Presentation::resolve_with_tty_probes_and_prefs(
            fast.color,
            fast.no_pager,
            fast.time,
            false,
            verbosity,
            &startup.ui_prefs,
            || base_ctx.stdout_is_terminal(),
            || base_ctx.stderr_is_terminal(),
        )
    };
    let _stderr_color_guard =
        helpers::set_stderr_color_guard(presentation.resolve_stderr_color_with(
            || base_ctx.stderr_is_terminal(),
            || pqvcs_cli_runtime::VtEnableResult::Enabled,
        ));
    let result = run_fast_path(
        fast,
        Some(caller_cwd),
        Some((stdout_buf.clone(), stderr_buf.clone())),
        presentation,
        startup.ui_prefs.pager,
        startup.resolved_ctx,
    );
    let finish_ctx = base_ctx.with_presentation(presentation);
    let code = finish_exit_code(result, fast.json_command(), false, &finish_ctx);
    i32::from(code)
}

/// Parses `args` (excluding `argv[0]`) and executes the `ord` CLI in-process
/// starting from `caller_cwd`, capturing stdout and stderr without mutating
/// the process working directory or process-wide environment.
pub fn run_in_process<I, S>(caller_cwd: &Path, args: I) -> InProcessOutput
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    run_in_process_inner(caller_cwd, args, None)
}

/// Variant of [`run_in_process`] that injects `stdin` bytes as an in-memory
/// standard input buffer for commands that read from stdin (such as `ord apply`).
pub fn run_in_process_with_stdin<I, S>(caller_cwd: &Path, args: I, stdin: &[u8]) -> InProcessOutput
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    run_in_process_inner(caller_cwd, args, Some(stdin.to_vec()))
}

/// Variant of [`run_in_process`] that writes into caller-supplied shared byte
/// buffers so streaming commands (such as `ord agent watch`) can be observed
/// live from another thread while executing in-process.
#[cfg(any(test, debug_assertions))]
pub fn run_in_process_with_buffers<I, S>(
    caller_cwd: &Path,
    args: I,
    stdout_buf: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    stderr_buf: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
) -> i32
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    run_in_process_with_buffers_inner(
        caller_cwd,
        args,
        None,
        OutputBuffer::from_shared(stdout_buf),
        OutputBuffer::from_shared(stderr_buf),
    )
}

fn run_in_process_inner<I, S>(caller_cwd: &Path, args: I, stdin: Option<Vec<u8>>) -> InProcessOutput
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let stdout_buf = OutputBuffer::new();
    let stderr_buf = OutputBuffer::new();
    let exit_code = run_in_process_with_buffers_inner(
        caller_cwd,
        args,
        stdin,
        stdout_buf.clone(),
        stderr_buf.clone(),
    );
    InProcessOutput {
        exit_code,
        stdout: stdout_buf.take_bytes(),
        stderr: stderr_buf.take_bytes(),
    }
}

fn run_in_process_with_buffers_inner<I, S>(
    caller_cwd: &Path,
    args: I,
    stdin: Option<Vec<u8>>,
    stdout_buf: OutputBuffer,
    stderr_buf: OutputBuffer,
) -> i32
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    crate::ensure_dead_run_closer_registered();
    let _stderr_guard =
        pqvcs_cli_core::stderr::bind_io(stdout_buf.shared_buffer(), stderr_buf.shared_buffer());
    let base_ctx = match RunContext::resolve_from(caller_cwd, &[], None) {
        Ok(ctx) => ctx.with_output_buffers(stdout_buf.clone(), stderr_buf.clone()),
        Err(e) => {
            let msg = format!("{}\n", e.diagnostic().render_terminal());
            let _ = std::io::Write::write_all(
                &mut *stderr_buf
                    .shared_buffer()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()),
                msg.as_bytes(),
            );
            return 1;
        }
    };

    let mut raw_args: Vec<OsString> = vec![OsString::from("ord")];
    raw_args.extend(args.into_iter().map(|a| a.as_ref().to_os_string()));

    let mut completion_out = Vec::new();
    if super::complete::try_handle_env_completion_in_process(
        &raw_args,
        caller_cwd,
        &mut completion_out,
    ) {
        let _ = std::io::Write::write_all(
            &mut *stdout_buf
                .shared_buffer()
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
            &completion_out,
        );
        return 0;
    }

    let mut startup_state = StartupState::new(Some(caller_cwd));
    if let Some(rest) = raw_args.get(1..) {
        if let Some(topic_req) = help::parse_help_topic(rest) {
            let presentation = Presentation::resolve_with_tty_probes_and_prefs(
                topic_req.color,
                topic_req.no_pager,
                None,
                topic_req.json,
                topic_req.verbosity(),
                &UiPreferences::default(),
                || base_ctx.stdout_is_terminal(),
                || base_ctx.stderr_is_terminal(),
            );
            if !presentation.is_quiet() {
                let rendered = help::format_help_topic(topic_req.topic, presentation.style());
                let _ = base_ctx.write_stdout(&rendered);
            }
            return 0;
        }
        if let Some(top_help) = super::help::top_level::resolve_top_level_help_with_vt(
            &raw_args,
            || base_ctx.stdout_is_terminal(),
            || base_ctx.stderr_is_terminal(),
            || pqvcs_cli_runtime::VtEnableResult::Enabled,
            || pqvcs_cli_runtime::VtEnableResult::Enabled,
        ) {
            match top_help.stream {
                super::help::TopLevelHelpStream::Stdout => {
                    let _ = base_ctx.write_stdout(top_help.text);
                }
                super::help::TopLevelHelpStream::Stderr => {
                    base_ctx.write_stderr(top_help.text);
                }
            }
            return i32::from(top_help.exit_code);
        }
        if let Some(fast) = match_fast_path(rest) {
            return execute_fast_path_in_process(
                &fast,
                caller_cwd,
                base_ctx,
                &stdout_buf,
                &stderr_buf,
                &mut startup_state,
            );
        }
    }

    let (early_color, early_json) = color::scan_color_and_json(&raw_args);
    let early_command = early_json.then(|| early_error::infer_command(&raw_args));
    let expanded_args = match expand_cli_aliases_with_state(&mut startup_state, raw_args) {
        Ok(args) => args,
        Err(e) => {
            let presentation = Presentation::resolve_with_tty_probes_and_prefs(
                early_color,
                false,
                None,
                early_json,
                Verbosity::Normal,
                &UiPreferences::default(),
                || base_ctx.stdout_is_terminal(),
                || base_ctx.stderr_is_terminal(),
            );
            let early_ctx = base_ctx.with_presentation(presentation);
            let code = early_error::render_alias_error(
                &early_ctx,
                early_json,
                early_command.as_deref(),
                &e,
            );
            return i32::from(code);
        }
    };
    if let Some(rest) = expanded_args.get(1..)
        && let Some(fast) = match_fast_path(rest)
    {
        return execute_fast_path_in_process(
            &fast,
            caller_cwd,
            base_ctx,
            &stdout_buf,
            &stderr_buf,
            &mut startup_state,
        );
    }

    let cli = match dispatch::parse_cli_from(&expanded_args) {
        Ok(cli) => cli,
        Err(err) => {
            let code = early_error::render_clap_error(&base_ctx, &expanded_args, &err);
            return i32::from(code);
        }
    };

    let is_proof_verify = matches!(&cli.command, Command::Proof(ProofCommand::Verify(_)));
    let json_cmd = json_command(&cli);
    if cli.global.quiet
        && let Some(command) = json_cmd
    {
        let code = early_error::render_json_quiet_conflict(&base_ctx, command);
        return i32::from(code);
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
        Presentation::resolve_with_tty_probes_and_prefs(
            cli.global.color,
            cli.global.no_pager,
            cli.global.time,
            false,
            verbosity,
            &startup.ui_prefs,
            || base_ctx.stdout_is_terminal(),
            || base_ctx.stderr_is_terminal(),
        )
    };
    let _stderr_color_guard =
        helpers::set_stderr_color_guard(presentation.resolve_stderr_color_with(
            || base_ctx.stderr_is_terminal(),
            || pqvcs_cli_runtime::VtEnableResult::Enabled,
        ));
    let result = run_with_sinks(
        &cli,
        Some(caller_cwd),
        Some((stdout_buf.clone(), stderr_buf.clone())),
        stdin,
        presentation,
        startup.ui_prefs.pager,
        startup.resolved_ctx,
    );
    let finish_ctx = base_ctx.with_presentation(presentation);
    let code = finish_exit_code(result, json_cmd, is_proof_verify, &finish_ctx);
    i32::from(code)
}
