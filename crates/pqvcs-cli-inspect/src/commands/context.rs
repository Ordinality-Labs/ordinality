//! `ord context`: read-only, budget-capped repository orientation packet for
//! coding agents and humans.
//!
//! Acquires a single [`LockMode::Read`] lock, reuses the read-only working-copy
//! scan pipeline without taking snapshots or touching signing keys, and emits
//! either a bounded `ordinality.cli.v1` JSON packet or a concise human summary.

use std::collections::BTreeSet;
use std::path::PathBuf;

use clap::{Args, ValueEnum};

use super::RunContext;
use crate::error::CliError;
use crate::repo::LockMode;

mod budget;
mod budget_write;
mod collect;
mod collect_sections;
mod render;

/// Default maximum JSON payload size in bytes (64 KiB).
pub(crate) const DEFAULT_MAX_BYTES: usize = 65_536;
/// Minimum allowed `--max-bytes` budget so the envelope and budget metadata fit.
const MIN_MAX_BYTES: usize = 512;
/// Default number of recent revisions included in the `log` section.
pub(crate) const DEFAULT_LOG_LIMIT: usize = 10;

/// Selectable sections of `ord context`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, ValueEnum)]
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
#[derive(Debug, Args)]
pub struct ContextArgs {
    /// Maximum JSON output size in bytes (default 65536).
    #[arg(
        long = "max-bytes",
        value_name = "BYTES",
        default_value_t = DEFAULT_MAX_BYTES,
        value_parser = parse_max_bytes
    )]
    pub(crate) max_bytes: usize,
    /// Maximum number of recent revisions to include in the `log` section (default 10).
    #[arg(
        long = "log-limit",
        value_name = "N",
        default_value_t = DEFAULT_LOG_LIMIT
    )]
    pub(crate) log_limit: usize,
    /// Restrict output to specific sections (repeatable or comma-separated; defaults to all).
    #[arg(
        long = "section",
        value_enum,
        value_name = "SECTION",
        value_delimiter = ','
    )]
    pub(crate) sections: Vec<ContextSection>,
    /// Resolve agent guardrails with this named profile active.
    #[arg(long = "profile", value_name = "NAME")]
    pub(crate) profile: Option<String>,
    /// Limit status and diffstat output to these file or directory paths (repeatable).
    #[arg(long = "path", value_name = "PATH")]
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
        let rendered = budget::render_budgeted_json(&packet, args.max_bytes);
        return ctx.write_stdout(&rendered);
    }

    let text = render::render_context_text(&packet, ctx.presentation().style());
    ctx.print_human(&text)
}
