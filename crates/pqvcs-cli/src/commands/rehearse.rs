//! `ord rehearse inventory`: list integration candidates and say why each is
//! or is not available. Read-only (`docs/m9/requirements.md` R3, R4).
//!
//! The command name is a proposal pending decision D5.

use std::io::{self, Write};
use std::path::PathBuf;

use clap::builder::TypedValueParser as _;
use clap::{Args, Subcommand};

use super::RunContext;
use crate::error::CliError;
use crate::rehearse::inventory::{self, Request, DEFAULT_LIMIT, MAX_LIMIT};
use crate::rehearse::render;
use crate::repo::{LockMode, Repo};

/// Subcommands of `ord rehearse`.
#[derive(Debug, Subcommand)]
pub enum RehearseCommand {
    /// List integration candidates and their availability. Writes nothing.
    Inventory(InventoryArgs),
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

/// Dispatches an `ord rehearse` subcommand.
pub fn rehearse(command: &RehearseCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        RehearseCommand::Inventory(args) => inventory(args, ctx),
    }
}

fn inventory(args: &InventoryArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let request = Request {
        explicit: args.candidates.clone(),
        github: args.github.clone(),
        limit: args.limit.clamp(1, MAX_LIMIT),
    };
    let listing = inventory::collect(&repo, &request)?;
    let body = if args.json {
        render::json(&listing)
    } else {
        render::text(&listing)
    };
    let mut out = io::stdout().lock();
    out.write_all(body.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<stdout>"),
            source,
        })
}
