//! Fast-path matcher and executor for common read-only `ord` invocations that
//! bypass full `clap::Command` construction.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

mod exec;

pub(super) use exec::{execute_fast_path_binary, run_fast_path};

use super::dispatch::parse_lock_timeout;
use super::StartupPrefsMode;
use crate::term::{ColorChoice, TimeChoice, Verbosity};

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
    Diff {
        revision: Option<String>,
        stat: bool,
    },
    Log {
        count: Option<u64>,
        revision: Option<String>,
        all: bool,
        no_graph: bool,
        stat: bool,
        reverse: bool,
    },
    Context,
    Show {
        revision: Option<String>,
        stat: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FastPath {
    pub(super) command: FastPathCommand,
    pub(super) json: bool,
    pub(super) color: Option<ColorChoice>,
    pub(super) no_pager: bool,
    pub(super) time: Option<TimeChoice>,
    pub(super) non_interactive: bool,
    pub(super) lock_timeout: Option<Duration>,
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
            | FastPathCommand::Diff { .. }
            | FastPathCommand::Log { .. }
            | FastPathCommand::Context
            | FastPathCommand::Show { .. } => StartupPrefsMode::Repository,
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
            FastPathCommand::Diff { .. } => "diff",
            FastPathCommand::Log { .. } => "log",
            FastPathCommand::Context => "context",
            FastPathCommand::Show { .. } => "show",
        })
    }
}

fn parse_time_choice(value: &str) -> Option<TimeChoice> {
    match value {
        "relative" => Some(TimeChoice::Relative),
        "utc" => Some(TimeChoice::Utc),
        _ => None,
    }
}

#[derive(Default)]
struct SharedGlobalFlags {
    json: bool,
    color: Option<ColorChoice>,
    no_pager: bool,
    time: Option<TimeChoice>,
    non_interactive: bool,
    lock_timeout: Option<Duration>,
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
            "--non-interactive" => {
                if self.non_interactive {
                    return Err(());
                }
                self.non_interactive = true;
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
            "--time" => {
                if self.time.is_some() {
                    return Err(());
                }
                let val = args
                    .get(idx.saturating_add(1))
                    .and_then(|a| a.to_str())
                    .ok_or(())?;
                self.time = Some(parse_time_choice(val).ok_or(())?);
                Ok(Some(idx.saturating_add(2)))
            }
            "--lock-timeout" => {
                if self.lock_timeout.is_some() {
                    return Err(());
                }
                let val = args
                    .get(idx.saturating_add(1))
                    .and_then(|a| a.to_str())
                    .ok_or(())?;
                self.lock_timeout = Some(parse_lock_timeout(val).map_err(|_| ())?);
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
                } else if let Some(rest) = text.strip_prefix("--time=") {
                    if self.time.is_some() {
                        return Err(());
                    }
                    self.time = Some(parse_time_choice(rest).ok_or(())?);
                    Ok(Some(idx.saturating_add(1)))
                } else if let Some(rest) = text.strip_prefix("--lock-timeout=") {
                    if self.lock_timeout.is_some() {
                        return Err(());
                    }
                    self.lock_timeout = Some(parse_lock_timeout(rest).map_err(|_| ())?);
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
                    time: None,
                    non_interactive: false,
                    lock_timeout: None,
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
        "diff" => parse_diff_fast_path(tail, &mut globals)?,
        "log" => parse_log_fast_path(tail, &mut globals)?,
        "context" => {
            consume_only_globals(tail, &mut globals)?;
            FastPathCommand::Context
        }
        "show" => parse_show_fast_path(tail, &mut globals)?,
        _ => return None,
    };

    Some(FastPath {
        command,
        json: globals.json,
        color: globals.color,
        no_pager: globals.no_pager,
        time: globals.time,
        non_interactive: globals.non_interactive,
        lock_timeout: globals.lock_timeout,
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

/// Attempts to consume `-r <REV>`, `-r<REV>`, `--revision <REV>`, or
/// `--revision=<REV>` at `tail[idx]`.
fn try_consume_revision_flag(
    tail: &[OsString],
    idx: usize,
    revision: &mut Option<String>,
) -> Result<Option<usize>, ()> {
    let text = tail.get(idx).and_then(|a| a.to_str()).ok_or(())?;
    if text == "-r" || text == "--revision" {
        if revision.is_some() {
            return Err(());
        }
        let val = tail
            .get(idx.saturating_add(1))
            .and_then(|a| a.to_str())
            .ok_or(())?;
        if val.is_empty() || val.starts_with('-') {
            return Err(());
        }
        *revision = Some(val.to_owned());
        return Ok(Some(idx.saturating_add(2)));
    }
    if let Some(rest) = text
        .strip_prefix("--revision=")
        .or_else(|| text.strip_prefix("-r"))
    {
        if revision.is_some() || rest.is_empty() || rest.starts_with('-') {
            return Err(());
        }
        *revision = Some(rest.to_owned());
        return Ok(Some(idx.saturating_add(1)));
    }
    Ok(None)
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

fn parse_diff_fast_path(
    tail: &[OsString],
    globals: &mut SharedGlobalFlags,
) -> Option<FastPathCommand> {
    let mut revision: Option<String> = None;
    let mut stat = false;
    let mut idx: usize = 0;
    while let Some(arg) = tail.get(idx) {
        if let Some(next_idx) = globals.try_consume(tail, idx).ok()? {
            idx = next_idx;
            continue;
        }
        if let Some(next_idx) = try_consume_revision_flag(tail, idx, &mut revision).ok()? {
            idx = next_idx;
            continue;
        }
        match arg.to_str()? {
            "--stat" if !stat => {
                stat = true;
                idx = idx.saturating_add(1);
            }
            _ => return None,
        }
    }
    Some(FastPathCommand::Diff { revision, stat })
}

fn parse_log_fast_path(
    tail: &[OsString],
    globals: &mut SharedGlobalFlags,
) -> Option<FastPathCommand> {
    let mut count: Option<u64> = None;
    let mut revision: Option<String> = None;
    let mut all = false;
    let mut no_graph = false;
    let mut stat = false;
    let mut reverse = false;
    let mut idx: usize = 0;
    while let Some(arg) = tail.get(idx) {
        if let Some(next_idx) = globals.try_consume(tail, idx).ok()? {
            idx = next_idx;
            continue;
        }
        if let Some(next_idx) = try_consume_revision_flag(tail, idx, &mut revision).ok()? {
            idx = next_idx;
            continue;
        }
        let text = arg.to_str()?;
        match text {
            "-n" => {
                if count.is_some() {
                    return None;
                }
                let val = tail.get(idx.saturating_add(1))?.to_str()?;
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                count = Some(val.parse::<u64>().ok()?);
                idx = idx.saturating_add(2);
            }
            "--all" if !all => {
                all = true;
                idx = idx.saturating_add(1);
            }
            "--no-graph" if !no_graph => {
                no_graph = true;
                idx = idx.saturating_add(1);
            }
            "--stat" if !stat => {
                stat = true;
                idx = idx.saturating_add(1);
            }
            "--reverse" if !reverse => {
                reverse = true;
                idx = idx.saturating_add(1);
            }
            _ => {
                let rest = text.strip_prefix("-n")?;
                if count.is_some() || rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                count = Some(rest.parse::<u64>().ok()?);
                idx = idx.saturating_add(1);
            }
        }
    }
    Some(FastPathCommand::Log {
        count,
        revision,
        all,
        no_graph,
        stat,
        reverse,
    })
}

fn parse_show_fast_path(
    tail: &[OsString],
    globals: &mut SharedGlobalFlags,
) -> Option<FastPathCommand> {
    let mut revision: Option<String> = None;
    let mut stat = false;
    let mut idx: usize = 0;
    while let Some(arg) = tail.get(idx) {
        if let Some(next_idx) = globals.try_consume(tail, idx).ok()? {
            idx = next_idx;
            continue;
        }
        let text = arg.to_str()?;
        match text {
            "--stat" if !stat => {
                stat = true;
                idx = idx.saturating_add(1);
            }
            val if revision.is_none() && !val.is_empty() && !val.starts_with('-') => {
                revision = Some(val.to_owned());
                idx = idx.saturating_add(1);
            }
            _ => return None,
        }
    }
    Some(FastPathCommand::Show { revision, stat })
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
