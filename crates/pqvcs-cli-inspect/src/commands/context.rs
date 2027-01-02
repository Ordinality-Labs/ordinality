//! `ord context`: read-only, budget-capped repository orientation packet for
//! coding agents and humans.
//!
//! Acquires a single [`LockMode::Read`] lock, reuses the read-only working-copy
//! scan pipeline without taking snapshots or touching signing keys, and emits
//! either a bounded `ordinality.cli.v1` JSON packet or a concise human summary.

use std::collections::BTreeSet;
use std::path::PathBuf;

use super::RunContext;
use crate::error::CliError;
use crate::repo::LockMode;

mod active_run;
mod budget;
#[cfg(test)]
mod budget_tests;
mod budget_write;
mod collect;
mod collect_sections;
pub(crate) use self::collect_sections::effective_active_branch;
mod render;
#[cfg(test)]
mod render_tests;

/// Default maximum JSON payload size in bytes (64 KiB).
pub(crate) const DEFAULT_MAX_BYTES: usize = 65_536;
/// Minimum allowed `--max-bytes` budget so the envelope and budget metadata fit.
const MIN_MAX_BYTES: usize = 512;
/// Default number of recent revisions included in the `log` section.
pub(crate) const DEFAULT_LOG_LIMIT: usize = 10;

/// Selectable sections of `ord context`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum ContextSection {
    /// Working-copy status, conflicts, rescues, Git state, and warnings.
    Status,
    /// Per-file diffstat line counts for the working copy (without unified hunks).
    Diffstat,
    /// Active branch, branch stack, and local branches summary.
    Branches,
    /// Recent revision summaries walking back from `@`.
    Log,
    /// Active `ord agent` run identity and resolved guardrail policy.
    Agent,
    /// Sibling workspace summaries.
    Workspaces,
}

impl ContextSection {
    /// All selectable sections in deterministic order.
    pub(crate) const ALL: [Self; 6] = [
        Self::Agent,
        Self::Status,
        Self::Diffstat,
        Self::Branches,
        Self::Log,
        Self::Workspaces,
    ];
}

/// Arguments of `ord context`.
#[derive(Debug)]
pub struct ContextArgs {
    /// Maximum JSON output size in bytes (default 65536).
    pub(crate) max_bytes: usize,
    /// Maximum number of recent revisions to include in the `log` section (default 10).
    pub(crate) log_limit: usize,
    /// Restrict output to specific sections (repeatable or comma-separated; defaults to all).
    pub(crate) sections: Vec<ContextSection>,
    /// Resolve agent guardrails with this named profile active.
    pub(crate) profile: Option<String>,
    /// Limit status and diffstat output to these file or directory paths (repeatable).
    pub(crate) paths: Vec<PathBuf>,
}

impl Default for ContextArgs {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            log_limit: DEFAULT_LOG_LIMIT,
            sections: Vec::new(),
            profile: None,
            paths: Vec::new(),
        }
    }
}

impl ContextArgs {
    pub(crate) fn enabled_sections(&self) -> BTreeSet<ContextSection> {
        if self.sections.is_empty() {
            ContextSection::ALL.into_iter().collect()
        } else {
            self.sections.iter().copied().collect()
        }
    }
}

fn parse_max_bytes(raw: &str) -> Result<usize, String> {
    let value: usize = raw
        .parse()
        .map_err(|_| format!("invalid byte budget '{raw}'"))?;
    if value < MIN_MAX_BYTES {
        return Err(format!("byte budget must be at least {MIN_MAX_BYTES}"));
    }
    Ok(value)
}

/// Collects a read-only, budget-capped repository orientation snapshot.
pub fn context(args: &ContextArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    let repo = ctx.open_repo(LockMode::Read)?;
    let packet = collect::collect_context(&repo, args, ctx)?;

    if ctx.is_json() {
        return budget::print_budgeted_json(ctx, &packet, args.max_bytes);
    }

    let text = render::render_context_text(&packet, ctx.presentation().style());
    ctx.print_human(&text)
}

impl clap::ValueEnum for ContextSection {
    fn value_variants<'a>() -> &'a [Self] {
        &[
            Self::Status,
            Self::Diffstat,
            Self::Branches,
            Self::Log,
            Self::Agent,
            Self::Workspaces,
        ]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Status => clap::builder::PossibleValue::new("status")
                .help("Working-copy status, conflicts, rescues, Git state, and warnings"),
            Self::Diffstat => clap::builder::PossibleValue::new("diffstat")
                .help("Per-file diffstat line counts for the working copy (without unified hunks)"),
            Self::Branches => clap::builder::PossibleValue::new("branches")
                .help("Active branch, branch stack, and local branches summary"),
            Self::Log => clap::builder::PossibleValue::new("log")
                .help("Recent revision summaries walking back from `@`"),
            Self::Agent => clap::builder::PossibleValue::new("agent")
                .help("Active `ord agent` run identity and resolved guardrail policy"),
            Self::Workspaces => {
                clap::builder::PossibleValue::new("workspaces").help("Sibling workspace summaries")
            }
        })
    }
}

impl clap::Args for ContextArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            clap::Arg::new("max_bytes")
                .value_parser(clap::builder::ValueParser::new(parse_max_bytes))
                .long("max-bytes")
                .value_name("BYTES")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| (DEFAULT_MAX_BYTES).to_string())
                        .as_str()
                })
                .help("Maximum JSON output size in bytes (default 65536)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::usize_arg("log_limit").long("log-limit").value_name("N").default_value({ static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new(); DEFAULT.get_or_init(|| (DEFAULT_LOG_LIMIT).to_string()).as_str() }).help("Maximum number of recent revisions to include in the `log` section (default 10)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::value_enums::<ContextSection>("sections").long("section").value_name("SECTION").value_delimiter(',').help("Restrict output to specific sections (repeatable or comma-separated; defaults to all)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("profile")
                .long("profile")
                .value_name("NAME")
                .help("Resolve agent guardrails with this named profile active"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::paths("paths").long("path").value_name("PATH").help("Limit status and diffstat output to these file or directory paths (repeatable)"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ContextArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            max_bytes: pqvcs_cli_runtime::cli_args::take_req(matches, "max_bytes")?,
            log_limit: pqvcs_cli_runtime::cli_args::take_req(matches, "log_limit")?,
            sections: pqvcs_cli_runtime::cli_args::take_vec(matches, "sections")?,
            profile: pqvcs_cli_runtime::cli_args::take_opt(matches, "profile")?,
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
