//! `ord diff` — inspect line-level diffs or diffstats between revisions.
//!
//! Strictly read-only: opens the repository with [`LockMode::Read`], takes no
//! working-copy snapshot, and never writes to the object store or operation log.

use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::diff_engine::{
    self, diff_trees_for_paths, normalize_path_filters, render_name_only, render_patch,
    render_stat, DEFAULT_CONTEXT,
};
use super::log::print;
use super::{open_index_read_only, RunContext};
use crate::error::CliError;
use crate::json::{self, Json};
use crate::repo::{LockMode, Repo};
use crate::revset;

/// Arguments of `ord diff`.
#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Show changes introduced by this revision compared to its first parent.
    #[arg(
        short = 'r',
        long = "revision",
        value_name = "REV",
        conflicts_with_all = ["from", "to"]
    )]
    pub revision: Option<String>,
    /// Base revision to compare from.
    #[arg(long = "from", value_name = "REV", conflicts_with = "revision")]
    pub from: Option<String>,
    /// Target revision to compare to (defaults to `@`).
    #[arg(long = "to", value_name = "REV", conflicts_with = "revision")]
    pub to: Option<String>,
    /// Show diffstat summary instead of unified hunks.
    #[arg(long = "stat", conflicts_with = "name_only")]
    pub stat: bool,
    /// Show only changed file paths.
    #[arg(long = "name-only", conflicts_with = "stat")]
    pub name_only: bool,
    /// Number of unchanged context lines around each hunk (default 3).
    #[arg(short = 'U', long = "context", value_name = "LINES", default_value_t = DEFAULT_CONTEXT)]
    pub context: usize,
    /// Emit machine-readable JSON (`ordinality.cli.v1`).
    #[arg(long)]
    pub json: bool,
    /// Optional paths to restrict the diff.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Runs `ord diff` strictly read-only.
pub fn diff(args: &DiffArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let filters = normalize_path_filters(
        repo.root(),
        ctx.work_dir(),
        &args.paths,
        repo.config().case_insensitive,
    )?;
    let idx = open_index_read_only(&repo)?;

    let (from_rev, to_rev) = resolve_endpoints(&repo, &idx, args)?;
    let from_tree = match &from_rev {
        Some(id) => Some(load_change(&repo, id)?.tree),
        None => None,
    };
    let to_change = load_change(&repo, &to_rev)?;

    let report = diff_trees_for_paths(
        &repo,
        from_tree.as_ref(),
        &to_change.tree,
        &filters,
        args.context,
    )?;

    if args.json {
        let include_hunks = !args.stat && !args.name_only;
        let (files_json, summary_json) = diff_engine::to_json(&report, include_hunks);
        let data = Json::Object(vec![
            (
                "from_revision",
                match &from_rev {
                    Some(id) => Json::text(hex::encode(id.digest())),
                    None => Json::Null,
                },
            ),
            ("to_revision", Json::text(hex::encode(to_rev.digest()))),
            ("files", files_json),
            ("summary", summary_json),
        ]);
        return print(&json::success("diff", data));
    }

    let text = if args.name_only {
        render_name_only(&report)
    } else if args.stat {
        render_stat(&report)
    } else {
        render_patch(&report)
    };
    print(&text)
}

fn resolve_endpoints(
    repo: &Repo,
    idx: &crate::ops::OpIndex,
    args: &DiffArgs,
) -> Result<(Option<ObjectId>, ObjectId), CliError> {
    if let Some(rev_expr) = args.revision.as_deref() {
        let target = revset::resolve(repo, idx, rev_expr)?;
        let change = load_change(repo, &target)?;
        return Ok((change.parents.first().cloned(), target));
    }
    if args.from.is_some() || args.to.is_some() {
        let from_id = revset::resolve(repo, idx, args.from.as_deref().unwrap_or("@"))?;
        let to_id = revset::resolve(repo, idx, args.to.as_deref().unwrap_or("@"))?;
        return Ok((Some(from_id), to_id));
    }
    let target = revset::resolve(repo, idx, "@")?;
    let change = load_change(repo, &target)?;
    Ok((change.parents.first().cloned(), target))
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    let bytes = repo.store().get(id)?;
    Ok(Change::decode(&bytes).map_err(KernelError::from)?)
}
