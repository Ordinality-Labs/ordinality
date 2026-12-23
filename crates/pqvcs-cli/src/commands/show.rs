//! `ord show` — inspect metadata, signer attribution, diffstat, and patch for
//! a single revision.
//!
//! Strictly read-only: opens the repository with [`LockMode::Read`], takes no
//! working-copy snapshot, and never writes to the object store or operation log.

use std::fmt::Write as _;

use clap::Args;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::KernelError;

use super::diff_engine::{
    self, bytes_to_json_string, diff_trees_for_paths, render_patch, render_stat, DEFAULT_CONTEXT,
};
use super::log::{
    format_time, hex_prefix, prefix, print, warn_unreadable_key, Listing, CHANGE_PREFIX, HEX_PREFIX,
};
use super::{open_index_read_only, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::repo::{LockMode, Repo};
use crate::revset;

/// Arguments of `ord show`.
#[derive(Debug, Args)]
pub struct ShowArgs {
    /// Revision or revset expression to inspect (defaults to `@`).
    #[arg(value_name = "REV")]
    pub revision: Option<String>,
    /// Show diffstat without the unified patch.
    #[arg(long = "stat")]
    pub stat: bool,
    /// Suppress unified patch output (and diffstat unless `--stat` is set).
    #[arg(long = "no-patch")]
    pub no_patch: bool,
    /// Number of unchanged context lines around each hunk (default 3).
    #[arg(short = 'U', long = "context", value_name = "LINES", default_value_t = DEFAULT_CONTEXT)]
    pub context: usize,
    /// Emit machine-readable JSON (`ordinality.cli.v1`).
    #[arg(long)]
    pub json: bool,
}

/// Runs `ord show` strictly read-only.
pub fn show(args: &ShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let mut listing = Listing::open(&repo, &idx, warn_unreadable_key)?;

    let rev_id = resolve_single_revision(&repo, &idx, &mut listing, args.revision.as_deref())?;
    let change = listing.change(&rev_id)?;
    let (time, signer, tag) = listing.revision_origin(&rev_id, &change);
    let git_commit = listing.git_for_revision(&rev_id)?;
    let observed_identity = listing.observed_identity(&rev_id)?;

    let parent_tree = match change.parents.first() {
        Some(parent_id) => Some(listing.change(parent_id)?.tree),
        None => None,
    };

    let show_stat = args.stat || !args.no_patch;
    let show_patch = !args.stat && !args.no_patch;

    let report = if show_stat || show_patch || args.json {
        Some(diff_trees_for_paths(
            &repo,
            parent_tree.as_ref(),
            &change.tree,
            &[],
            args.context,
        )?)
    } else {
        None
    };

    let change_id_full = change.id.render();
    let change_id_prefix = prefix(&change_id_full, CHANGE_PREFIX).to_owned();
    let rev_hex = hex::encode(rev_id.digest());
    let rev_prefix = hex_prefix(rev_id.digest(), HEX_PREFIX);
    let timestamp = format_time(time);
    let signer_display = format!("{signer}{tag}");

    if args.json {
        let parents_json: Vec<Json> = change
            .parents
            .iter()
            .map(|p| Json::text(hex::encode(p.digest())))
            .collect();
        let mut fields = vec![
            ("change_id", Json::text(change_id_full)),
            ("change_id_prefix", Json::text(change_id_prefix)),
            ("revision", Json::text(rev_hex)),
            ("revision_prefix", Json::text(rev_prefix)),
            ("parents", Json::Array(parents_json)),
            ("time", Json::Number(time)),
            ("timestamp", Json::text(timestamp)),
            ("signer", Json::text(signer_display)),
            (
                "description",
                Json::text(bytes_to_json_string(&change.description)),
            ),
        ];
        if let Some(git_id) = &git_commit {
            fields.push(("git_commit", Json::text(hex::encode(git_id.bytes()))));
        }
        if let Some(report) = &report {
            let (files_json, summary_json) = diff_engine::to_json(report, show_patch);
            fields.push(("files", files_json));
            fields.push(("summary", summary_json));
        }
        return print(&json::success("show", Json::Object(fields)));
    }

    let mut out = String::new();
    let _ = writeln!(out, "change:      {change_id_prefix}");
    let _ = writeln!(out, "revision:    {rev_prefix}");
    if change.parents.is_empty() {
        let _ = writeln!(out, "parents:     none");
    } else {
        let parent_list: Vec<String> = change
            .parents
            .iter()
            .map(|p| hex_prefix(p.digest(), HEX_PREFIX))
            .collect();
        let _ = writeln!(out, "parents:     {}", parent_list.join(", "));
    }
    let _ = writeln!(out, "time:        {timestamp}");
    let _ = writeln!(out, "signer:      {signer_display}");
    if let Some(git_id) = &git_commit {
        let _ = writeln!(
            out,
            "git:         {}",
            hex_prefix(git_id.bytes(), HEX_PREFIX)
        );
    }
    if let Some((author, committer)) = observed_identity {
        let _ = writeln!(out, "git author:  {} (unverified)", escape(&author));
        let _ = writeln!(out, "git commit:  {} (unverified)", escape(&committer));
    }
    if change.description.is_empty() {
        let _ = writeln!(out, "description: (no description)");
    } else {
        let _ = writeln!(out, "description: {}", escape(&change.description));
    }

    if let Some(report) = &report {
        if !report.files.is_empty() {
            if show_stat {
                let stat = render_stat(report);
                if !stat.is_empty() {
                    out.push('\n');
                    out.push_str(&stat);
                }
            }
            if show_patch {
                let patch = render_patch(report);
                if !patch.is_empty() {
                    out.push('\n');
                    out.push_str(&patch);
                }
            }
        }
    }

    print(&out)
}

fn resolve_single_revision(
    repo: &Repo,
    idx: &crate::ops::OpIndex,
    listing: &mut Listing<'_>,
    expr: Option<&str>,
) -> Result<ObjectId, CliError> {
    let expr = expr.unwrap_or("@");
    match revset::resolve(repo, idx, expr) {
        Ok(id) => Ok(id),
        Err(CliError::UnknownRevision(_)) => {
            let set = revset::resolve_log_set(repo, idx, expr, listing)?;
            if set.len() == 1 {
                return set
                    .into_iter()
                    .next()
                    .ok_or_else(|| CliError::UnknownRevision(expr.to_owned()));
            }
            if set.is_empty() {
                Err(CliError::UnknownRevision(expr.to_owned()))
            } else {
                Err(KernelError::InvalidParams(
                    "revset matched multiple revisions; specify a single revision for `ord show`",
                )
                .into())
            }
        }
        Err(other) => Err(other),
    }
}
