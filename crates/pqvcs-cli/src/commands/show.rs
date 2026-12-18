//! `ord show [REV] [--stat | --name-status] [-U N] [--color=...] [PATH...]`.
//!
//! Opens the repository under `LockMode::Read` without taking a snapshot,
//! prints revision metadata from [`Listing::revision_row`], and renders the
//! patch against the revision's first parent.

use std::env;
use std::path::PathBuf;

use clap::Args;

use crate::commands::diff::{load_flat, load_parent_flat};
use crate::commands::log::{self, Listing};
use crate::commands::save::paths_for_repo;
use crate::diff::{diff_trees, ColorChoice, DiffFormat, DiffOptions};
use crate::error::CliError;
use crate::repo::{LockMode, Repo};
use crate::revset;

/// Arguments of `ord show`.
#[derive(Debug, Args)]
pub struct ShowArgs {
    /// Revision to inspect (defaults to `@`).
    #[arg(value_name = "REV")]
    pub rev: Option<String>,
    /// Show a diffstat summary instead of unified hunks.
    #[arg(long, conflicts_with = "name_status")]
    pub stat: bool,
    /// Show only changed path names and status letters.
    #[arg(long = "name-status", conflicts_with = "stat")]
    pub name_status: bool,
    /// Number of context lines around each hunk.
    #[arg(short = 'U', long = "unified", value_name = "N", default_value_t = 3)]
    pub unified: usize,
    /// When to emit ANSI color escape codes.
    #[arg(long, value_enum, default_value_t = ColorChoice::Auto)]
    pub color: ColorChoice,
    /// Optional paths (files or directories) to restrict the patch to.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

impl ShowArgs {
    fn options(&self) -> DiffOptions {
        let format = if self.stat {
            DiffFormat::Stat
        } else if self.name_status {
            DiffFormat::NameStatus
        } else {
            DiffFormat::Unified
        };
        DiffOptions {
            format,
            context: self.unified,
            color: self.color.should_color(),
        }
    }
}

/// Prints a revision's metadata and its patch against its first parent.
pub fn show(args: &ShowArgs) -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Read)?;
    let idx = log::open_index(&repo)?;
    let path_filters = paths_for_repo(&repo, &cwd, &args.paths)?;

    let rev_expr = args.rev.as_deref().unwrap_or("@");
    let rev_id = revset::resolve(&repo, &idx, rev_expr)?;

    let mut listing = Listing::open(&repo, &idx, log::warn_unreadable_key)?;
    let change = listing.change(&rev_id)?;
    let row = listing.revision_row(&rev_id, &change);

    let old_flat = load_parent_flat(&repo, &change)?;
    let new_flat = load_flat(&repo, &change.tree)?;
    let opts = args.options();
    let patch = diff_trees(repo.store(), &old_flat, &new_flat, &path_filters, &opts)?;

    let mut out = String::with_capacity(row.len().saturating_add(patch.len()).saturating_add(2));
    out.push_str(&row);
    out.push('\n');
    if !patch.is_empty() {
        out.push('\n');
        out.push_str(&patch);
    }
    log::print(&out)
}
