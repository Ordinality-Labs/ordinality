//! Fast-path matcher and executor for common read-only `ord` invocations that
//! bypass full `clap::Command` construction.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::{finish_exit_code, StartupPrefsMode, StartupState, StartupUiContext};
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
use crate::term::{ColorChoice, Presentation, Verbosity};
use crate::CliError;
use pqvcs_cli_core::helpers;
use pqvcs_cli_inspect::commands::context::ContextArgs;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum FastPathCommand {
    Version,
    Status {
        no_snapshot: bool,
    },
    ConfigList {
        global: bool,
        local: bool,
    },
    ConfigPath {
        global: bool,
        local: bool,
    },
    ConfigGet {
        key: String,
        global: bool,
        local: bool,
    },
    Who,
    BranchList,
    Diff,
    Log {
        count: Option<u64>,
    },
    Context,
    Show,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FastPath {
    pub(super) command: FastPathCommand,
    pub(super) json: bool,
    pub(super) color: Option<ColorChoice>,
    pub(super) no_pager: bool,
    pub(super) quiet: bool,
    pub(super) verbose: bool,
    pub(super) change_dir: Vec<PathBuf>,
    pub(super) repository: Option<PathBuf>,
}

impl FastPath {
    pub(super) fn is_json(&self) -> bool {
        self.json
    }

    pub(super) fn verbosity(&self) -> Verbosity {
        Verbosity::from_flags(self.quiet && !self.json, self.verbose)
    }

    pub(super) fn startup_prefs_mode(&self) -> StartupPrefsMode {
        match &self.command {
            FastPathCommand::Version
            | FastPathCommand::ConfigPath { .. }
            | FastPathCommand::ConfigGet { .. } => StartupPrefsMode::None,
            FastPathCommand::ConfigList { global: true, .. } => StartupPrefsMode::GlobalOnly,
            FastPathCommand::Status { .. }
            | FastPathCommand::ConfigList { global: false, .. }
            | FastPathCommand::Who
            | FastPathCommand::BranchList
            | FastPathCommand::Diff
            | FastPathCommand::Log { .. }
            | FastPathCommand::Context
            | FastPathCommand::Show => StartupPrefsMode::Repository,
        }
    }

    pub(super) fn is_directory_free(&self) -> bool {
        self.change_dir.is_empty()
            && self.repository.is_none()
            && matches!(
                self.command,
                FastPathCommand::Version
                    | FastPathCommand::ConfigList { global: true, .. }
                    | FastPathCommand::ConfigPath { global: true, .. }
                    | FastPathCommand::ConfigGet { global: true, .. }
            )
    }

    pub(super) fn json_command(&self) -> Option<&'static str> {
        self.json.then_some(match &self.command {
            FastPathCommand::Version => "version",
            FastPathCommand::Status { .. } => "status",
            FastPathCommand::ConfigList { .. } => "config list",
            FastPathCommand::ConfigPath { .. } => "config path",
            FastPathCommand::ConfigGet { .. } => "config get",
            FastPathCommand::Who => "who",
            FastPathCommand::BranchList => "branch list",
            FastPathCommand::Diff => "diff",
            FastPathCommand::Log { .. } => "log",
            FastPathCommand::Context => "context",
            FastPathCommand::Show => "show",
        })
    }
}

#[derive(Default)]
struct SharedGlobalFlags {
    json: bool,
    color: Option<ColorChoice>,
    no_pager: bool,
    quiet: bool,
    verbose: bool,
    change_dir: Vec<PathBuf>,
    repository: Option<PathBuf>,
}

impl SharedGlobalFlags {
    /// Attempts to consume a shared global flag at `args[idx]`.
    ///
    /// Returns:
    /// - `Ok(Some(next_idx))` when a valid shared global flag was consumed.
    /// - `Ok(None)` when `args[idx]` is not a shared global flag.
    /// - `Err(())` when `args[idx]` is a duplicate, conflicting, or invalid
    ///   shared global flag so the caller falls back to `clap`.
    fn try_consume(&mut self, args: &[OsString], idx: usize) -> Result<Option<usize>, ()> {
        let text = args.get(idx).and_then(|a| a.to_str()).ok_or(())?;
        match text {
            "--json" => {
                if self.json || self.quiet {
                    return Err(());
                }
                self.json = true;
                Ok(Some(idx.saturating_add(1)))
            }
            "--no-pager" => {
                if self.no_pager {
                    return Err(());
                }
                self.no_pager = true;
                Ok(Some(idx.saturating_add(1)))
            }
            "-q" | "--quiet" => {
                if self.quiet || self.verbose || self.json {
                    return Err(());
                }
                self.quiet = true;
                Ok(Some(idx.saturating_add(1)))
            }
            "-v" | "--verbose" => {
                if self.verbose || self.quiet {
                    return Err(());
                }
                self.verbose = true;
                Ok(Some(idx.saturating_add(1)))
            }
            "--color" => {
                if self.color.is_some() {
                    return Err(());
                }
                let val = args
                    .get(idx.saturating_add(1))
                    .and_then(|a| a.to_str())
                    .ok_or(())?;
                self.color = Some(ColorChoice::parse(val).ok_or(())?);
                Ok(Some(idx.saturating_add(2)))
            }
            "-C" => {
                if self.repository.is_some() {
                    return Err(());
                }
                let val = args
                    .get(idx.saturating_add(1))
                    .and_then(|a| a.to_str())
                    .ok_or(())?;
                if val.is_empty() || val.starts_with('-') {
                    return Err(());
                }
                self.change_dir.push(PathBuf::from(val));
                Ok(Some(idx.saturating_add(2)))
            }
            "-R" | "--repository" => {
                if !self.change_dir.is_empty() || self.repository.is_some() {
                    return Err(());
                }
                let val = args
                    .get(idx.saturating_add(1))
                    .and_then(|a| a.to_str())
                    .ok_or(())?;
                if val.is_empty() || val.starts_with('-') {
                    return Err(());
                }
                self.repository = Some(PathBuf::from(val));
                Ok(Some(idx.saturating_add(2)))
            }
            _ => {
                if let Some(rest) = text.strip_prefix("--color=") {
                    if self.color.is_some() {
                        return Err(());
                    }
                    self.color = Some(ColorChoice::parse(rest).ok_or(())?);
                    Ok(Some(idx.saturating_add(1)))
                } else if let Some(rest) = text.strip_prefix("-C") {
                    if rest.is_empty() || rest.starts_with('-') || self.repository.is_some() {
                        return Err(());
                    }
                    self.change_dir.push(PathBuf::from(rest));
                    Ok(Some(idx.saturating_add(1)))
                } else if let Some(rest) = text.strip_prefix("--repository=") {
                    if rest.is_empty()
                        || rest.starts_with('-')
                        || !self.change_dir.is_empty()
                        || self.repository.is_some()
                    {
                        return Err(());
                    }
                    self.repository = Some(PathBuf::from(rest));
                    Ok(Some(idx.saturating_add(1)))
                } else if let Some(rest) = text.strip_prefix("-R") {
                    if rest.is_empty()
                        || rest.starts_with('-')
                        || !self.change_dir.is_empty()
                        || self.repository.is_some()
                    {
                        return Err(());
                    }
                    self.repository = Some(PathBuf::from(rest));
                    Ok(Some(idx.saturating_add(1)))
                } else {
                    Ok(None)
                }
            }
        }
    }
}

fn match_version_flag_fast_path(args: &[OsString]) -> Option<FastPath> {
    let mut no_pager = false;
    let mut color: Option<ColorChoice> = None;
    let mut idx: usize = 0;

    while let Some(arg) = args.get(idx) {
        let text = arg.to_str()?;
        if text == "--version" || text == "-V" {
            if idx.saturating_add(1) == args.len() {
                return Some(FastPath {
                    command: FastPathCommand::Version,
                    json: false,
                    color,
                    no_pager,
                    quiet: false,
                    verbose: false,
                    change_dir: Vec::new(),
                    repository: None,
                });
            }
            return None;
        }
        if text == "--no-pager" {
            if no_pager {
                return None;
            }
            no_pager = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--color" {
            if color.is_some() {
                return None;
            }
            let val = args.get(idx.saturating_add(1))?.to_str()?;
            color = Some(ColorChoice::parse(val)?);
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(val) = text.strip_prefix("--color=") {
            if color.is_some() {
                return None;
            }
            color = Some(ColorChoice::parse(val)?);
            idx = idx.saturating_add(1);
            continue;
        }
        return None;
    }

    None
}

pub(super) fn match_fast_path(args: &[OsString]) -> Option<FastPath> {
    if let Some(version_fast) = match_version_flag_fast_path(args) {
        return Some(version_fast);
    }

    let mut globals = SharedGlobalFlags::default();
    let mut idx: usize = 0;

    while let Some(arg) = args.get(idx) {
        if let Some(next_idx) = globals.try_consume(args, idx).ok()? {
            idx = next_idx;
            continue;
        }
        let text = arg.to_str()?;
        if text.starts_with('-') {
            return None;
        }
        break;
    }

    let (cmd_os, tail) = args.get(idx..)?.split_first()?;
    let cmd = cmd_os.to_str()?;
    let command = match cmd {
        "version" => {
            consume_only_globals(tail, &mut globals)?;
            FastPathCommand::Version
        }
        "status" => {
            let mut no_snapshot = false;
            let mut tail_idx: usize = 0;
            while let Some(arg) = tail.get(tail_idx) {
                if let Some(next_idx) = globals.try_consume(tail, tail_idx).ok()? {
                    tail_idx = next_idx;
                    continue;
                }
                match arg.to_str()? {
                    "--no-snapshot" if !no_snapshot => {
                        no_snapshot = true;
                        tail_idx = tail_idx.saturating_add(1);
                    }
                    _ => return None,
                }
            }
            FastPathCommand::Status { no_snapshot }
        }
        "config" => parse_config_fast_path(tail, &mut globals)?,
        "who" => {
            consume_only_globals(tail, &mut globals)?;
            FastPathCommand::Who
        }
        "branch" | "bookmark" => parse_branch_fast_path(tail, &mut globals)?,
        "diff" => {
            consume_only_globals(tail, &mut globals)?;
            FastPathCommand::Diff
        }
        "log" => parse_log_fast_path(tail, &mut globals)?,
        "context" => {
            consume_only_globals(tail, &mut globals)?;
            FastPathCommand::Context
        }
        "show" => {
            consume_only_globals(tail, &mut globals)?;
            FastPathCommand::Show
        }
        _ => return None,
    };

    Some(FastPath {
        command,
        json: globals.json,
        color: globals.color,
        no_pager: globals.no_pager,
        quiet: globals.quiet,
        verbose: globals.verbose,
        change_dir: globals.change_dir,
        repository: globals.repository,
    })
}

fn consume_only_globals(tail: &[OsString], globals: &mut SharedGlobalFlags) -> Option<()> {
    let mut tail_idx: usize = 0;
    while tail_idx < tail.len() {
        tail_idx = globals.try_consume(tail, tail_idx).ok()??;
    }
    Some(())
}

fn parse_branch_fast_path(
    tail: &[OsString],
    globals: &mut SharedGlobalFlags,
) -> Option<FastPathCommand> {
    let mut saw_list = false;
    let mut idx: usize = 0;
    while let Some(arg) = tail.get(idx) {
        let text = arg.to_str()?;
        // `BranchListArgs` defines its own `-v`/`--verbose` that shadows
        // `GlobalArgs::verbose`, so fall back to `clap` whenever `list` is
        // combined with `-v`/`--verbose`.
        if saw_list && matches!(text, "-v" | "--verbose") {
            return None;
        }
        if let Some(next_idx) = globals.try_consume(tail, idx).ok()? {
            idx = next_idx;
            continue;
        }
        if !saw_list && text == "list" {
            if globals.verbose {
                return None;
            }
            saw_list = true;
            idx = idx.saturating_add(1);
            continue;
        }
        return None;
    }
    Some(FastPathCommand::BranchList)
}

fn parse_log_fast_path(
    tail: &[OsString],
    globals: &mut SharedGlobalFlags,
) -> Option<FastPathCommand> {
    let mut count: Option<u64> = None;
    let mut idx: usize = 0;
    while let Some(arg) = tail.get(idx) {
        if let Some(next_idx) = globals.try_consume(tail, idx).ok()? {
            idx = next_idx;
            continue;
        }
        let text = arg.to_str()?;
        if text == "-n" {
            if count.is_some() {
                return None;
            }
            let val = tail.get(idx.saturating_add(1))?.to_str()?;
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            count = Some(val.parse::<u64>().ok()?);
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(rest) = text.strip_prefix("-n") {
            if count.is_some() || rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            count = Some(rest.parse::<u64>().ok()?);
            idx = idx.saturating_add(1);
            continue;
        }
        return None;
    }
    Some(FastPathCommand::Log { count })
}

enum ConfigSubcommand {
    List,
    Path,
    Get,
}

fn parse_config_fast_path(
    tail: &[OsString],
    globals: &mut SharedGlobalFlags,
) -> Option<FastPathCommand> {
    let mut sub: Option<ConfigSubcommand> = None;
    let mut global = false;
    let mut local = false;
    let mut key: Option<String> = None;
    let mut idx: usize = 0;

    while let Some(arg) = tail.get(idx) {
        if let Some(next_idx) = globals.try_consume(tail, idx).ok()? {
            idx = next_idx;
            continue;
        }
        let text = arg.to_str()?;
        match (&sub, text) {
            (None, "list") => sub = Some(ConfigSubcommand::List),
            (None, "path") => sub = Some(ConfigSubcommand::Path),
            (None, "get") => sub = Some(ConfigSubcommand::Get),
            (Some(_), "--global") => {
                if global || local {
                    return None;
                }
                global = true;
            }
            (Some(_), "--local") => {
                if local || global {
                    return None;
                }
                local = true;
            }
            (Some(ConfigSubcommand::Get), val)
                if key.is_none() && !val.is_empty() && !val.starts_with('-') =>
            {
                key = Some(val.to_owned());
            }
            _ => return None,
        }
        idx = idx.saturating_add(1);
    }

    match sub? {
        ConfigSubcommand::List => Some(FastPathCommand::ConfigList { global, local }),
        ConfigSubcommand::Path => Some(FastPathCommand::ConfigPath { global, local }),
        ConfigSubcommand::Get => Some(FastPathCommand::ConfigGet {
            key: key?,
            global,
            local,
        }),
    }
}

pub(super) fn run_fast_path(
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
    .with_pager_cmd(pager_cmd);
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
            presentation.verbose(&format!(
                "working directory: {}",
                crate::display::escape(base.repo_dir().as_os_str().as_encoded_bytes())
            ));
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
                presentation.verbose(&format!(
                    "working directory: {}",
                    crate::display::escape(base.repo_dir().as_os_str().as_encoded_bytes())
                ));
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
                presentation.verbose(&format!(
                    "working directory: {}",
                    crate::display::escape(base.repo_dir().as_os_str().as_encoded_bytes())
                ));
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
                presentation.verbose(&format!(
                    "working directory: {}",
                    crate::display::escape(base.repo_dir().as_os_str().as_encoded_bytes())
                ));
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
        FastPathCommand::Diff => {
            log_working_directory(presentation, &base);
            diff::diff(
                &DiffArgs::default(),
                &base
                    .with_presentation(presentation)
                    .with_command_label("diff"),
            )
        }
        FastPathCommand::Log { count } => {
            log_working_directory(presentation, &base);
            let mut args = LogArgs::default();
            args.count = *count;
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
        FastPathCommand::Show => {
            log_working_directory(presentation, &base);
            show::show(
                &ShowArgs::default(),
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

pub(super) fn execute_fast_path_binary(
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
        let ctx = RunContext::without_directory(presentation);
        let result = version::version(&VersionArgs {}, &ctx);
        return ExitCode::from(finish_exit_code(result, fast.json_command(), false, &ctx));
    }
    let is_json = fast.is_json();
    let prefs_mode = fast.startup_prefs_mode();
    let startup = if is_json || prefs_mode == StartupPrefsMode::None {
        StartupUiContext {
            ui_prefs: pqvcs_cli_runtime::term::UiPreferences::default(),
            resolved_ctx: (fast.command != FastPathCommand::Version)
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
            verbosity: fast.verbosity(),
            ..Presentation::json()
        }
    } else if prefs_mode == StartupPrefsMode::None {
        Presentation {
            verbosity: fast.verbosity(),
            ..Presentation::plain()
        }
    } else {
        Presentation::resolve_with_prefs(
            fast.color,
            fast.no_pager,
            None,
            false,
            fast.verbosity(),
            &startup.ui_prefs,
        )
    };
    let _stderr_guard = helpers::set_stderr_color_guard(presentation.stderr_color);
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
