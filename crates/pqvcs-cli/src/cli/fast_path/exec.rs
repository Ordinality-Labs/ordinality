//! Execution helpers for matched fast-path `ord` invocations.

use std::path::Path;
use std::process::ExitCode;

use super::{FastPath, FastPathCommand};
use crate::cli::{
    cli_flags_decide_ui_prefs, finish_exit_code, StartupPrefsMode, StartupState, StartupUiContext,
};
use crate::commands::branch::{self, BranchArgs, BranchCommand, BranchListArgs};
use crate::commands::config::{self, ConfigCommand, ConfigGetArgs, ConfigListArgs, ConfigPathArgs};
use crate::commands::context;
use crate::commands::diff::{self, DiffArgs};
use crate::commands::log::{self, LogArgs};
use crate::commands::show::{self, ShowArgs};
use crate::commands::status::{self, StatusArgs};
use crate::commands::version::{self, VersionArgs};
use crate::commands::who::{self, WhoArgs};
use crate::commands::{OutputBuffer, RunContext};
use crate::term::Presentation;
use crate::CliError;
use pqvcs_cli_inspect::commands::context::ContextArgs;

pub(in crate::cli) fn run_fast_path(
    fast: &FastPath,
    caller_cwd: Option<&Path>,
    sinks: Option<(OutputBuffer, OutputBuffer)>,
    presentation: Presentation,
    pager_cmd: Option<String>,
    preloaded_ctx: Option<RunContext>,
) -> Result<(), CliError> {
    let resolved = match preloaded_ctx {
        Some(ctx) => ctx,
        None if fast.is_directory_free() && caller_cwd.is_none() => {
            RunContext::without_directory(presentation)
        }
        None => match caller_cwd {
            Some(cwd) => {
                RunContext::resolve_from(cwd, &fast.change_dir, fast.repository.as_deref())?
            }
            None => RunContext::resolve(&fast.change_dir, fast.repository.as_deref())?,
        },
    };
    let base = match sinks {
        Some((stdout, stderr)) => resolved.with_output_buffers(stdout, stderr),
        None => resolved,
    }
    .with_non_interactive(fast.non_interactive)
    .with_pager_cmd(pager_cmd)
    .with_lock_timeout(fast.lock_timeout);
    match &fast.command {
        FastPathCommand::Version => {
            let version_presentation = Presentation {
                verbosity: fast.verbosity(),
                ..if fast.json {
                    Presentation::json()
                } else {
                    Presentation::plain()
                }
            };
            if !fast.change_dir.is_empty() || fast.repository.is_some() {
                version_presentation.verbose(&format!(
                    "working directory: {}",
                    crate::display::escape(base.repo_dir().as_os_str().as_encoded_bytes())
                ));
            } else {
                version_presentation.verbose("running command: version");
            }
            version::version(
                &VersionArgs {},
                &base.with_presentation(version_presentation),
            )
        }
        FastPathCommand::Status { no_snapshot } => {
            log_working_directory(presentation, &base);
            status::status(
                &StatusArgs {
                    no_snapshot: *no_snapshot,
                },
                &base
                    .with_presentation(presentation)
                    .with_command_label("status"),
            )
        }
        FastPathCommand::ConfigList { global, local } => {
            if fast.is_directory_free() {
                presentation.verbose("running command: config");
            } else {
                log_working_directory(presentation, &base);
            }
            config::config(
                &ConfigCommand::List(ConfigListArgs {
                    global: *global,
                    local: *local,
                    when_path: None,
                    when_remote: None,
                }),
                &base
                    .with_presentation(presentation)
                    .with_command_label("config"),
            )
        }
        FastPathCommand::ConfigPath { global, local } => {
            if fast.is_directory_free() {
                presentation.verbose("running command: config");
            } else {
                log_working_directory(presentation, &base);
            }
            config::config(
                &ConfigCommand::Path(ConfigPathArgs {
                    global: *global,
                    local: *local,
                }),
                &base
                    .with_presentation(presentation)
                    .with_command_label("config"),
            )
        }
        FastPathCommand::ConfigGet { key, global, local } => {
            if fast.is_directory_free() {
                presentation.verbose("running command: config");
            } else {
                log_working_directory(presentation, &base);
            }
            config::config(
                &ConfigCommand::Get(ConfigGetArgs {
                    key: key.clone(),
                    global: *global,
                    local: *local,
                    when_path: None,
                    when_remote: None,
                }),
                &base
                    .with_presentation(presentation)
                    .with_command_label("config"),
            )
        }
        FastPathCommand::Who => {
            log_working_directory(presentation, &base);
            who::who(
                &WhoArgs {
                    revision: None,
                    count: None,
                    owners: false,
                    path: None,
                },
                &base
                    .with_presentation(presentation)
                    .with_command_label("who"),
            )
        }
        FastPathCommand::BranchList => {
            log_working_directory(presentation, &base);
            branch::branch(
                &BranchArgs {
                    subcommand: Some(BranchCommand::List(BranchListArgs::default())),
                },
                &base
                    .with_presentation(presentation)
                    .with_command_label("branch"),
            )
        }
        FastPathCommand::Diff { revision, stat } => {
            log_working_directory(presentation, &base);
            let mut args = DiffArgs::default();
            args.revision.clone_from(revision);
            args.stat = *stat;
            diff::diff(
                &args,
                &base
                    .with_presentation(presentation)
                    .with_command_label("diff"),
            )
        }
        FastPathCommand::Log {
            count,
            revision,
            all,
            no_graph,
            stat,
            reverse,
        } => {
            log_working_directory(presentation, &base);
            let mut args = LogArgs::default();
            args.count = *count;
            args.revision.clone_from(revision);
            args.all = *all;
            args.no_graph = *no_graph;
            args.stat = *stat;
            args.reverse = *reverse;
            log::log(
                &args,
                &base
                    .with_presentation(presentation)
                    .with_command_label("log"),
            )
        }
        FastPathCommand::Context => {
            log_working_directory(presentation, &base);
            context::context(
                &ContextArgs::default(),
                &base
                    .with_presentation(presentation)
                    .with_command_label("context"),
            )
        }
        FastPathCommand::Show { revision, stat } => {
            log_working_directory(presentation, &base);
            let mut args = ShowArgs::default();
            args.revision.clone_from(revision);
            args.stat = *stat;
            show::show(
                &args,
                &base
                    .with_presentation(presentation)
                    .with_command_label("show"),
            )
        }
    }
}

fn log_working_directory(presentation: Presentation, base: &RunContext) {
    presentation.verbose(&format!(
        "working directory: {}",
        crate::display::escape(base.repo_dir().as_os_str().as_encoded_bytes())
    ));
}

pub(in crate::cli) fn execute_fast_path_binary(
    fast: &FastPath,
    startup_state: &mut StartupState,
) -> ExitCode {
    if fast.command == FastPathCommand::Version
        && fast.change_dir.is_empty()
        && fast.repository.is_none()
    {
        let presentation = Presentation {
            verbosity: fast.verbosity(),
            ..if fast.is_json() {
                Presentation::json()
            } else {
                Presentation::plain()
            }
        };
        presentation.verbose("running command: version");
        let ctx =
            RunContext::without_directory(presentation).with_non_interactive(fast.non_interactive);
        let result = version::version(&VersionArgs {}, &ctx);
        return ExitCode::from(finish_exit_code(result, fast.json_command(), false, &ctx));
    }
    let is_json = fast.is_json();
    let verbosity = fast.verbosity();
    let prefs_mode = fast.startup_prefs_mode();
    let skip_ui_prefs = is_json
        || prefs_mode == StartupPrefsMode::None
        || cli_flags_decide_ui_prefs(fast.color, fast.no_pager, fast.time, verbosity);
    let startup = if skip_ui_prefs {
        StartupUiContext {
            ui_prefs: pqvcs_cli_runtime::term::UiPreferences::default(),
            resolved_ctx: (fast.command != FastPathCommand::Version
                && prefs_mode != StartupPrefsMode::GlobalOnly)
                .then(|| {
                    startup_state
                        .take_matching_context(&fast.change_dir, fast.repository.as_deref())
                })
                .flatten(),
        }
    } else if prefs_mode == StartupPrefsMode::GlobalOnly && fast.is_directory_free() {
        startup_state.load_global_ui_preferences_without_directory()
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
        Presentation::resolve_with_prefs(
            fast.color,
            fast.no_pager,
            fast.time,
            false,
            verbosity,
            &startup.ui_prefs,
        )
    };
    let _stderr_guard = presentation.install_stderr_color_guard();
    let result = run_fast_path(
        fast,
        None,
        None,
        presentation,
        startup.ui_prefs.pager,
        startup.resolved_ctx,
    );
    if result.is_ok() {
        return ExitCode::SUCCESS;
    }
    let ctx = RunContext::without_directory(presentation);
    ExitCode::from(finish_exit_code(result, fast.json_command(), false, &ctx))
}
