//! `ord rehearse inventory`: list integration candidates and say why each is
//! or is not available. Read-only (`docs/m9/requirements.md` R3, R4).
//!
//! The command name is a proposal pending decision D5.

use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::PathBuf;

use clap::builder::TypedValueParser as _;
use clap::{Args, Subcommand, ValueEnum};

use super::RunContext;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::rehearse::capped::DEFAULT_CAP_BYTES;
use crate::rehearse::github;
use crate::rehearse::inventory::{self, Request, DEFAULT_LIMIT, MAX_LIMIT};
use crate::rehearse::pairs::{self, PairsRequest};
use crate::rehearse::{pairs_export, pairs_matrix, pairs_render, render};
use crate::repo::{LockMode, Repo};
use crate::term;

/// Subcommands of `ord rehearse`.
#[derive(Debug, Subcommand)]
pub enum RehearseCommand {
    /// List integration candidates and their availability. Writes nothing.
    Inventory(InventoryArgs),
    /// Merge every candidate onto one base, then every pair, in memory.
    /// Writes nothing.
    Pairs(PairsArgs),
    /// Inspect one GitHub pull request's metadata and diff via `gh` (read-only).
    Pr(PrArgs),
}

/// Arguments of `ord rehearse pr`.
#[derive(Debug, Args)]
pub struct PrArgs {
    /// Pull request number on GitHub.
    #[arg(value_name = "NUMBER")]
    pub number: u64,
    /// GitHub repository (`OWNER/REPO`). Opt-in read-only `gh pr view`/`gh pr diff`.
    #[arg(long, value_name = "OWNER/REPO")]
    pub github: String,
    /// Show only pull request metadata without fetching the unified diff.
    #[arg(long)]
    pub no_diff: bool,
    /// Emit machine-readable JSON in the `ordinality.cli.v1` envelope.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord rehearse inventory`.
#[derive(Debug, Args)]
pub struct InventoryArgs {
    /// Add a revision or Git commit to the listing. May be repeated.
    #[arg(long = "candidate", value_name = "REV")]
    pub candidates: Vec<String>,
    /// Also list open pull requests of OWNER/REPO through `gh`. This is the
    /// only option that may use the network; it fetches nothing.
    #[arg(long, value_name = "OWNER/REPO")]
    pub github: Option<String>,
    /// List at most this many candidates (default 256, maximum 1024).
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_LIMIT,
        value_parser = clap::value_parser!(u16).range(1..=1024).map(usize::from)
    )]
    pub limit: usize,
    /// Emit machine-readable JSON (`pqvcs/rehearsal-inventory/v1` in the
    /// `ordinality.cli.v1` envelope).
    #[arg(long)]
    pub json: bool,
}

/// Output format for `ord rehearse pairs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum PairsFormat {
    /// Human-readable summary and non-disjoint pair details.
    #[default]
    Text,
    /// Symmetric terminal conflict matrix with legend, index key, and details.
    Matrix,
    /// Graphviz DOT graph export.
    Dot,
    /// Mermaid flowchart export.
    Mermaid,
}

/// Arguments of `ord rehearse pairs`.
#[derive(Debug, Args)]
pub struct PairsArgs {
    /// Add a revision or Git commit to the candidates. May be repeated.
    #[arg(long = "candidate", value_name = "REV")]
    pub candidates: Vec<String>,
    /// Also rehearse open pull requests of OWNER/REPO listed through `gh`.
    /// Fetches nothing: a head that is not local is reported unavailable.
    #[arg(long, value_name = "OWNER/REPO")]
    pub github: Option<String>,
    /// Rehearse at most this many candidates (default 256, maximum 1024).
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_LIMIT,
        value_parser = clap::value_parser!(u16).range(1..=1024).map(usize::from)
    )]
    pub limit: usize,
    /// The base every candidate is integrated onto: an ord revision or a Git
    /// commit. Default: the one base all available candidates declare.
    #[arg(long, value_name = "REV")]
    pub base: Option<String>,
    /// Stop with an incomplete result after this many MiB of new objects.
    #[arg(long, value_name = "MIB", default_value_t = DEFAULT_CAP_BYTES >> 20, value_parser = clap::value_parser!(u32).range(1..=65536).map(u64::from))]
    pub overlay_cap_mib: u64,
    /// Output format (`text`, `matrix`, `dot`, or `mermaid`).
    #[arg(
        long = "format",
        value_enum,
        default_value_t = PairsFormat::Text,
        conflicts_with = "json"
    )]
    pub format: PairsFormat,
    /// Emit machine-readable JSON (`pqvcs/rehearsal/v1` in the
    /// `ordinality.cli.v1` envelope).
    #[arg(long)]
    pub json: bool,
}

/// Dispatches an `ord rehearse` subcommand.
pub fn rehearse(command: &RehearseCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        RehearseCommand::Inventory(args) => inventory(args, ctx),
        RehearseCommand::Pairs(args) => pairs(args, ctx),
        RehearseCommand::Pr(args) => pr(args),
    }
}

fn pr(args: &PrArgs) -> Result<(), CliError> {
    let view = github::view(&args.github, args.number)?;
    let diff = if args.no_diff {
        None
    } else {
        Some(github::diff(&args.github, args.number)?)
    };

    let body = if args.json {
        let data = Json::Object(vec![
            ("repo", Json::text(&args.github)),
            ("number", Json::Number(view.number)),
            ("title", Json::text(&view.title)),
            ("state", Json::text(&view.state)),
            ("author", Json::text(&view.author)),
            ("base_ref", Json::text(&view.base_ref)),
            ("head_ref", Json::text(&view.head_ref)),
            ("head_oid", Json::text(&view.head_oid)),
            ("url", Json::text(&view.url)),
            ("body", Json::text(&view.body)),
            ("diff", diff.as_deref().map_or(Json::Null, Json::text)),
        ]);
        json::success("rehearse pr", data)
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "PR #{}: {}", view.number, view.title);
        let _ = writeln!(out, "Repo:   {}", args.github);
        let _ = writeln!(out, "State:  {}", view.state);
        if !view.author.is_empty() {
            let _ = writeln!(out, "Author: {}", view.author);
        }
        let _ = writeln!(out, "Refs:   {} <- {}", view.base_ref, view.head_ref);
        if !view.head_oid.is_empty() {
            let _ = writeln!(out, "Head:   {}", view.head_oid);
        }
        if !view.url.is_empty() {
            let _ = writeln!(out, "URL:    {}", view.url);
        }
        if !view.body.trim().is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "{}", view.body.trim_end());
        }
        if let Some(ref patch) = diff {
            if !patch.is_empty() {
                let _ = writeln!(out);
                out.push_str(patch);
                if !patch.ends_with('\n') {
                    out.push('\n');
                }
            }
        }
        out
    };

    let mut out = io::stdout().lock();
    out.write_all(body.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<stdout>"),
            source,
        })
}

fn inventory(args: &InventoryArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let request = Request {
        explicit: args.candidates.clone(),
        github: args.github.clone(),
        limit: args.limit.clamp(1, MAX_LIMIT),
    };
    let listing = inventory::collect(&repo, &request)?;
    if args.json {
        let body = render::json(&listing);
        term::print_direct(&body)
    } else {
        let presentation = ctx.presentation();
        let body = render::text(&listing, presentation.style());
        term::print_paged(&body, presentation)
    }
}

fn pairs(args: &PairsArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let request = PairsRequest {
        candidates: Request {
            explicit: args.candidates.clone(),
            github: args.github.clone(),
            limit: args.limit.clamp(1, MAX_LIMIT),
        },
        base: args.base.clone(),
        cap_bytes: args.overlay_cap_mib.saturating_mul(1 << 20),
    };
    let result = pairs::rehearse(&repo, &request)?;
    if args.json {
        let body = pairs_render::json(&result);
        return term::print_direct(&body);
    }
    let presentation = ctx.presentation();
    match args.format {
        PairsFormat::Text => {
            let body = pairs_render::text(&result, presentation.style());
            term::print_paged(&body, presentation)
        }
        PairsFormat::Matrix => {
            let body = pairs_matrix::render(&result, presentation.style());
            term::print_paged(&body, presentation)
        }
        PairsFormat::Dot => {
            let body = pairs_export::render_dot(&result);
            term::print_direct(&body)
        }
        PairsFormat::Mermaid => {
            let body = pairs_export::render_mermaid(&result);
            term::print_direct(&body)
        }
    }
}
