//! `ord show [REV] [PATHS...]`: inspect one revision's metadata, signer
//! provenance, and unified diff in a single read-only command.
//!
//! Opens the repository under [`LockMode::Read`], never writes snapshots or
//! operations, and scans unsaved working-copy edits into an ephemeral
//! [`ScanOverlayStore`] whenever the target revision expression references `@`
//! (including the default `@`).

use std::fmt::Write as _;
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::diff::{
    compute_tree_diffs, diff_files_json, diff_summary_json, render_patches_styled_with_options,
    render_stat_entries_styled, render_stat_summary_styled, DiffOptions,
};
use super::file_diff::DEFAULT_CONTEXT_LINES;
use super::integrate::load_change;
use super::log::{format_time, hex_prefix, prefix, warn_unreadable_key, Listing};
use super::save::{paths_for_repo, print_snapshot_warnings};
use super::{open_index_read_only, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::term::{
    format_timestamp, print_direct, print_paged, CHANGE_PREFIX, HEX_PREFIX, RUN_PREFIX,
};
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;

/// Arguments of `ord show`.
#[derive(Debug, Default, Args)]
pub struct ShowArgs {
    /// Revision or revset expression to inspect (defaults to `@`).
    #[arg(value_name = "REV")]
    pub revision: Option<String>,
    /// Number of unchanged context lines around each unified diff hunk.
    #[arg(
        short = 'U',
        long = "context",
        value_name = "N",
        default_value_t = DEFAULT_CONTEXT_LINES
    )]
    pub context: usize,
    /// Show per-file change kinds and line counts instead of unified hunks.
    #[arg(long)]
    pub stat: bool,
    /// Show inline word-level diffs (`[-removed-]{+added+}`) instead of whole-line hunks.
    #[arg(long = "word-diff", conflicts_with = "stat")]
    pub word_diff: bool,
    /// Detect renamed files (optional similarity percentage 0..=100, default 50).
    #[arg(
        short = 'M',
        long = "find-renames",
        value_name = "PERCENT",
        num_args = 0..=1,
        default_missing_value = "50",
        value_parser = clap::value_parser!(u8).range(0..=100)
    )]
    pub find_renames: Option<u8>,
    /// Detect copied files as well as renames (optional similarity percentage 0..=100, default 50).
    #[arg(
        short = 'c',
        long = "find-copies",
        value_name = "PERCENT",
        num_args = 0..=1,
        default_missing_value = "50",
        value_parser = clap::value_parser!(u8).range(0..=100)
    )]
    pub find_copies: Option<u8>,
    /// Write the JSON envelope (`ordinality.cli.v1`) instead of human-readable text.
    #[arg(long)]
    pub json: bool,
    /// Limit diff output to these file or directory paths.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Shows revision metadata, signer provenance, and unified diff under a shared
/// read lock.
pub fn show(args: &ShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let include = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let rev_expr = args.revision.as_deref().unwrap_or("@");

    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let simulated_view = if rev_expr.contains('@') && idx.current_view().is_some() {
        let scan = scan_revision_with_store(&repo, &idx, &[], &overlay)?;
        if !args.json {
            print_snapshot_warnings(&scan.report);
        }
        scan.changed.map(|(view, _)| view)
    } else {
        None
    };

    let effective_view = match simulated_view {
        Some(view) => view,
        None => {
            let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
                "show needs the init operation first",
            ))?;
            let bytes = overlay.get(view_id)?;
            View::decode(&bytes).map_err(KernelError::from)?
        }
    };

    let to_id = revset::resolve_with(&repo, &overlay, &idx, Some(&effective_view), rev_expr)?;
    let to_change = load_change(&overlay, &to_id)?;
    let from_id = to_change.parents.first().cloned();
    let from_tree = match &from_id {
        Some(id) => Some(load_change(&overlay, id)?.tree),
        None => None,
    };

    let mut listing = Listing::open_with_store_and_presentation(
        &repo,
        &overlay,
        &idx,
        warn_unreadable_key,
        ctx.presentation(),
    )?;
    let (time, signer, raw_tag) = listing.revision_origin(&to_id, &to_change);
    let tag_clean = raw_tag.trim().trim_matches(['[', ']']);

    let creator = idx.creator(&to_id);
    let signer_key_id = creator.map(|op| hex::encode(op.signer.as_bytes()));
    let agent_run = creator.and_then(|op| op.run.as_deref()).map(hex::encode);

    let branches: Vec<String> = effective_view
        .branches()
        .iter()
        .filter(|(_, rev)| *rev == to_id)
        .map(|(name, _)| escape(name))
        .collect();
    let tags: Vec<String> = effective_view
        .tags()
        .iter()
        .filter(|(_, rev)| *rev == to_id)
        .map(|(name, _)| escape(name))
        .collect();

    let include_patch = !args.stat;
    let options = DiffOptions {
        context: args.context,
        include_patch,
        word_diff: args.word_diff,
        find_renames: args.find_renames,
        find_copies: args.find_copies,
    };
    let diffs = compute_tree_diffs(
        &overlay,
        from_tree.as_ref(),
        &to_change.tree,
        &include,
        repo.config().case_insensitive,
        options,
    )?;

    let change_id_full = to_change.id.render();
    let rev_full = to_id.render();
    let description_escaped = escape(&to_change.description);

    if args.json {
        let parents_json: Vec<Json> = to_change
            .parents
            .iter()
            .map(|p| Json::text(p.render()))
            .collect();
        let branches_json: Vec<Json> = branches.iter().cloned().map(Json::text).collect();
        let tags_json: Vec<Json> = tags.iter().cloned().map(Json::text).collect();
        return print_direct(&json::success(
            "show",
            Json::Object(vec![
                ("change_id", Json::text(change_id_full)),
                ("revision", Json::text(rev_full)),
                ("parents", Json::Array(parents_json)),
                ("time", Json::text(format_time(time))),
                ("time_ms", Json::Number(time)),
                ("signer", Json::text(signer)),
                (
                    "signer_key_id",
                    signer_key_id.map_or(Json::Null, Json::text),
                ),
                ("agent_run", agent_run.map_or(Json::Null, Json::text)),
                (
                    "tag",
                    if tag_clean.is_empty() {
                        Json::Null
                    } else {
                        Json::text(tag_clean)
                    },
                ),
                ("branches", Json::Array(branches_json)),
                ("tags", Json::Array(tags_json)),
                ("description", Json::text(description_escaped)),
                (
                    "from",
                    from_id
                        .as_ref()
                        .map_or(Json::Null, |id| Json::text(id.render())),
                ),
                ("to", Json::text(to_id.render())),
                ("files", diff_files_json(&diffs, include_patch)),
                ("summary", diff_summary_json(&diffs)),
            ]),
        ));
    }

    let style = ctx.presentation().style();
    let time_mode = ctx.presentation().time;
    let now_ms = SystemClock.now();
    let mut out = String::new();

    let change_short = prefix(&change_id_full, CHANGE_PREFIX);
    let rev_hex = hex::encode(to_id.digest());
    let rev_short = prefix(&rev_hex, HEX_PREFIX);
    let _ = writeln!(
        out,
        "{} {} ({})",
        style.header("Change:"),
        style.change_id_unique(change_short),
        style.dim(&change_id_full),
    );
    let _ = writeln!(
        out,
        "{} {} ({})",
        style.header("Revision:"),
        style.revision_id_unique(rev_short),
        style.dim(&rev_full),
    );
    if !to_change.parents.is_empty() {
        let parent_labels: Vec<String> = to_change
            .parents
            .iter()
            .map(|p| hex_prefix(p.digest(), HEX_PREFIX))
            .collect();
        let _ = writeln!(
            out,
            "{} {}",
            style.header("Parents:"),
            parent_labels.join(" ")
        );
    }
    if !branches.is_empty() {
        let _ = writeln!(
            out,
            "{} {}",
            style.header("Branches:"),
            style.branch_badge(&branches.join(", "))
        );
    }
    if !tags.is_empty() {
        let _ = writeln!(
            out,
            "{} {}",
            style.header("Tags:"),
            style.branch_badge(&tags.join(", "))
        );
    }
    let _ = writeln!(
        out,
        "{} {}",
        style.header("Date:"),
        style.timestamp(&format_timestamp(time, time_mode, now_ms))
    );
    let signer_line = if tag_clean.is_empty() {
        style.signer(&signer)
    } else {
        format!(
            "{} {}",
            style.signer(&signer),
            style.warning(&format!("[{tag_clean}]"))
        )
    };
    let _ = writeln!(out, "{} {signer_line}", style.header("Signer:"));
    if let Some(op) = creator {
        if let Some(run) = &op.run {
            let _ = writeln!(
                out,
                "{} {}",
                style.header("Agent run:"),
                hex_prefix(run, RUN_PREFIX)
            );
        }
    }
    let _ = writeln!(out);
    if description_escaped.is_empty() {
        let _ = writeln!(out, "    {}", style.dim("(no description)"));
    } else {
        let _ = writeln!(out, "    {description_escaped}");
    }
    let _ = writeln!(out);

    if args.stat {
        if diffs.is_empty() {
            let _ = writeln!(out, "no changes");
        } else {
            render_stat_entries_styled(&mut out, &diffs, "", style);
            render_stat_summary_styled(&mut out, &diffs, style);
        }
    } else {
        render_patches_styled_with_options(&mut out, &diffs, style, args.word_diff);
    }

    print_paged(&out, ctx.presentation())
}
