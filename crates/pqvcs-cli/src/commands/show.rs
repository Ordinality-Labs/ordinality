//! `ord show`: read-only single-revision metadata, file stats, and unified patch.
//!
//! Opens the repository under [`LockMode::Read`] and [`open_index_read_only`],
//! never takes a persisted working-copy `Snapshot`, and never records an
//! `Operation`. Whenever `ord show` inspects `@`, unsaved working-copy edits
//! are scanned into an ephemeral [`ScanOverlayStore`] so pre-save review
//! reflects the live working tree without mutating `.ord/` or `.git/`.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::diff::{
    diff_files_json, diff_path_entries, diff_summary_json, render_patches_styled,
    render_stat_entries_styled, render_stat_summary_styled, select_changed_paths, FileDiff,
};
use super::file_diff::DEFAULT_CONTEXT_LINES;
use super::integrate::load_change;
use super::log::{format_time, type_name, warn_unreadable_key, Listing, HEX_PREFIX, RUN_PREFIX};
use super::save::{paths_for_repo, print_snapshot_warnings};
use super::{open_index_read_only, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::ops::IndexedOp;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::term::{format_timestamp, print_direct, print_paged, Presentation, Style};
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;
use crate::wc::tree::{EmptyDirs, TreeCache};

/// Arguments of `ord show`.
#[derive(Debug, Default, Args)]
pub struct ShowArgs {
    /// Revision to inspect (alternative to positional `<REV>`, defaults to `@`).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision_flag: Option<String>,
    /// Include per-file change kinds and line counts.
    #[arg(long)]
    pub stat: bool,
    /// Omit unified patch hunks.
    #[arg(long = "no-patch")]
    pub no_patch: bool,
    /// Number of unchanged context lines around each unified diff hunk.
    #[arg(
        short = 'U',
        long = "context",
        value_name = "N",
        default_value_t = DEFAULT_CONTEXT_LINES
    )]
    pub context: usize,
    /// Write the JSON envelope (`ordinality.cli.v1`) instead of human-readable text.
    #[arg(long)]
    pub json: bool,
    /// Revision expression to inspect (defaults to `@`).
    #[arg(value_name = "REV")]
    pub revision: Option<String>,
    /// Limit displayed file stats and patches to these file or directory paths.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

struct RevisionMetadata {
    change_id: String,
    revision: String,
    parents: Vec<String>,
    predecessors: Vec<String>,
    branches: Vec<String>,
    tags: Vec<String>,
    time: u64,
    timestamp_utc: String,
    signer: String,
    op_id: Option<String>,
    op_type: Option<String>,
    op_tag: Option<&'static str>,
    agent_run: Option<String>,
    agent_workload: Option<String>,
    is_working_copy: bool,
    has_conflict: bool,
    description: String,
}

/// Shows metadata, optional file stats, and unified patches for one revision
/// under a shared read lock.
pub fn show(args: &ShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let (rev_expr, raw_paths) = resolve_rev_and_paths(args);
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let include = paths_for_repo(&repo, ctx.work_dir(), &raw_paths)?;

    let stored_view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "show needs the init operation first",
    ))?;
    let stored_view =
        View::decode(&repo.store().get(stored_view_id)?).map_err(KernelError::from)?;

    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let simulated_view = if rev_expr.contains('@') {
        let scan = scan_revision_with_store(&repo, &idx, &[], &overlay)?;
        if !args.json {
            print_snapshot_warnings(&scan.report);
        }
        scan.changed.map(|(view, _)| view)
    } else {
        None
    };

    let used_simulated = simulated_view.is_some();
    let effective_view = simulated_view.unwrap_or_else(|| stored_view.clone());

    let rev_id = revset::resolve_with(&repo, &overlay, &idx, Some(&effective_view), rev_expr)?;
    let change = load_change(&overlay, &rev_id)?;

    let mut listing = Listing::open_with_store_and_presentation(
        &repo,
        &overlay,
        &idx,
        warn_unreadable_key,
        ctx.presentation(),
    )?;

    let mut tree_cache = TreeCache::new(&overlay);
    let has_conflict = tree_cache.has_conflict(&change.tree)?;

    let creator = idx.creator(&rev_id).or_else(|| {
        if used_simulated && rev_id == effective_view.working_copy {
            idx.creator(&stored_view.working_copy)
        } else {
            None
        }
    });

    let metadata = collect_metadata(
        &mut listing,
        &rev_id,
        &change,
        &effective_view,
        creator,
        has_conflict,
    );

    let parent_tree = match change.parents.first() {
        Some(parent_id) => Some(load_change(&overlay, parent_id)?.tree),
        None => None,
    };

    let tree_diff = match &parent_tree {
        Some(old_tree) => tree_cache.diff_trees(old_tree, &change.tree)?,
        None => tree_cache.diff_from_empty_with(&change.tree, EmptyDirs::Keep)?,
    };

    let changed_paths: BTreeSet<Vec<u8>> = tree_diff.keys().cloned().collect();
    let selected = select_changed_paths(&changed_paths, &include, repo.config().case_insensitive)?;

    let include_patch = !args.no_patch;
    let mut diffs = Vec::with_capacity(selected.len());
    for path in &selected {
        let Some(entry) = tree_diff.get(path) else {
            continue;
        };
        if entry.old == entry.new {
            continue;
        }
        diffs.push(diff_path_entries(
            &overlay,
            path,
            entry.old.as_ref(),
            entry.new.as_ref(),
            args.context,
            include_patch,
        )?);
    }

    if args.json {
        return print_direct(&json::success(
            "show",
            show_json(&metadata, &diffs, include_patch),
        ));
    }

    let now_ms = SystemClock.now();
    let out = render_show_text(
        &metadata,
        &diffs,
        args.stat,
        include_patch,
        ctx.presentation(),
        now_ms,
    );
    print_paged(&out, ctx.presentation())
}

fn resolve_rev_and_paths(args: &ShowArgs) -> (&str, Vec<PathBuf>) {
    if let Some(flag_rev) = args.revision_flag.as_deref() {
        let mut paths = Vec::with_capacity(
            args.paths
                .len()
                .saturating_add(usize::from(args.revision.is_some())),
        );
        if let Some(first) = &args.revision {
            paths.push(PathBuf::from(first));
        }
        paths.extend(args.paths.iter().cloned());
        (flag_rev, paths)
    } else {
        let rev = args.revision.as_deref().unwrap_or("@");
        (rev, args.paths.clone())
    }
}

fn collect_metadata<S: ObjectStore>(
    listing: &mut Listing<'_, S>,
    rev_id: &ObjectId,
    change: &Change,
    view: &View,
    creator: Option<&IndexedOp>,
    has_conflict: bool,
) -> RevisionMetadata {
    let mut branches: Vec<String> = view
        .branches()
        .iter()
        .filter(|(_, target)| target == rev_id)
        .map(|(name, _)| escape(name))
        .collect();
    branches.sort();

    let mut tags: Vec<String> = view
        .tags()
        .iter()
        .filter(|(_, target)| target == rev_id)
        .map(|(name, _)| escape(name))
        .collect();
    tags.sort();

    let signer = match creator {
        Some(op) => listing.signer(op),
        None => "unknown signer".to_owned(),
    };
    let op_id = creator.map(|op| op.op_id.render());
    let op_type = creator.map(|op| type_name(op.op_type));
    let op_tag = creator.and_then(|op| match op.op_type {
        op_type::RESCUE => Some("rescue"),
        op_type::RUN_CLOSED => Some("run closed"),
        _ => None,
    });
    let agent_run = creator.and_then(|op| op.run.as_deref().map(hex::encode));
    let agent_workload = creator.and_then(|op| {
        op.run
            .as_deref()
            .and_then(|run| listing.workload(op, run))
            .map(|w| escape(&w))
    });

    RevisionMetadata {
        change_id: change.id.render(),
        revision: rev_id.render(),
        parents: change.parents.iter().map(ObjectId::render).collect(),
        predecessors: change.predecessors.iter().map(ObjectId::render).collect(),
        branches,
        tags,
        time: change.time,
        timestamp_utc: format_time(change.time),
        signer,
        op_id,
        op_type,
        op_tag,
        agent_run,
        agent_workload,
        is_working_copy: rev_id == &view.working_copy,
        has_conflict,
        description: escape(&change.description),
    }
}

fn show_json(meta: &RevisionMetadata, diffs: &[FileDiff], include_patch: bool) -> Json {
    let mut fields = vec![
        ("change_id", Json::text(meta.change_id.clone())),
        ("revision", Json::text(meta.revision.clone())),
        (
            "parents",
            Json::Array(meta.parents.iter().cloned().map(Json::text).collect()),
        ),
        (
            "predecessors",
            Json::Array(meta.predecessors.iter().cloned().map(Json::text).collect()),
        ),
        (
            "branches",
            Json::Array(meta.branches.iter().cloned().map(Json::text).collect()),
        ),
        (
            "tags",
            Json::Array(meta.tags.iter().cloned().map(Json::text).collect()),
        ),
        ("time", Json::Number(meta.time)),
        ("timestamp", Json::text(meta.timestamp_utc.clone())),
        ("signer", Json::text(meta.signer.clone())),
        ("op_id", Json::opt_text(meta.op_id.clone())),
        ("op_type", Json::opt_text(meta.op_type.clone())),
        ("agent_run", Json::opt_text(meta.agent_run.clone())),
        (
            "agent_workload",
            Json::opt_text(meta.agent_workload.clone()),
        ),
        ("is_working_copy", Json::Bool(meta.is_working_copy)),
        ("has_conflict", Json::Bool(meta.has_conflict)),
        ("description", Json::text(meta.description.clone())),
        ("files", diff_files_json(diffs, include_patch)),
        ("summary", diff_summary_json(diffs)),
    ];
    if let Some(tag) = meta.op_tag {
        fields.push(("op_tag", Json::text(tag)));
    }
    Json::Object(fields)
}

fn render_show_text(
    meta: &RevisionMetadata,
    diffs: &[FileDiff],
    show_stat: bool,
    include_patch: bool,
    presentation: Presentation,
    now_ms: u64,
) -> String {
    let style: Style = presentation.style();
    let mut out = String::new();

    let mut badges = Vec::new();
    if meta.is_working_copy {
        badges.push(if meta.has_conflict {
            style.conflict("@")
        } else {
            style.working_copy("@")
        });
    }
    if meta.has_conflict {
        badges.push(style.conflict("[conflict]"));
    }
    if !meta.branches.is_empty() {
        badges.push(style.branch_badge(&format!("[{}]", meta.branches.join(", "))));
    }
    if !meta.tags.is_empty() {
        badges.push(style.branch_badge(&format!("[tag: {}]", meta.tags.join(", "))));
    }
    let badge_suffix = if badges.is_empty() {
        String::new()
    } else {
        format!("  {}", badges.join(" "))
    };

    let _ = writeln!(
        out,
        "{}       {}{badge_suffix}",
        style.header("change:"),
        style.change_id_unique(&meta.change_id),
    );
    let _ = writeln!(
        out,
        "{}     {}",
        style.header("revision:"),
        style.revision_id_unique(&meta.revision),
    );
    if meta.parents.is_empty() {
        let _ = writeln!(
            out,
            "{}      {}",
            style.header("parents:"),
            style.dim("(none)")
        );
    } else {
        let _ = writeln!(
            out,
            "{}      {}",
            style.header("parents:"),
            meta.parents.join(", "),
        );
    }
    if !meta.predecessors.is_empty() {
        let _ = writeln!(
            out,
            "{} {}",
            style.header("predecessors:"),
            meta.predecessors.join(", "),
        );
    }
    if !meta.branches.is_empty() {
        let _ = writeln!(
            out,
            "{}     {}",
            style.header("branches:"),
            style.branch_badge(&meta.branches.join(", ")),
        );
    }
    if !meta.tags.is_empty() {
        let _ = writeln!(
            out,
            "{}         {}",
            style.header("tags:"),
            style.branch_badge(&meta.tags.join(", ")),
        );
    }
    let formatted_time = format_timestamp(meta.time, presentation.time, now_ms);
    let _ = writeln!(
        out,
        "{}         {}",
        style.header("time:"),
        style.timestamp(&formatted_time),
    );
    let tag_suffix = meta.op_tag.map_or_else(String::new, |t| {
        format!(" {}", style.warning(&format!("[{t}]")))
    });
    let _ = writeln!(
        out,
        "{}       {}{tag_suffix}",
        style.header("signer:"),
        style.signer(&meta.signer),
    );
    if let Some(run_hex) = &meta.agent_run {
        let run_short = run_hex.get(..RUN_PREFIX).unwrap_or(run_hex.as_str());
        let workload = meta
            .agent_workload
            .as_deref()
            .unwrap_or("(workload unknown)");
        let _ = writeln!(
            out,
            "{}    {} {}",
            style.header("agent run:"),
            style.signer_agent(run_short),
            workload,
        );
    }
    if let (Some(op_id), Some(op_type)) = (&meta.op_id, &meta.op_type) {
        let op_short = op_id
            .split_once(':')
            .map_or(op_id.as_str(), |(_, hex_part)| {
                hex_part.get(..HEX_PREFIX).unwrap_or(hex_part)
            });
        let _ = writeln!(
            out,
            "{}    {}",
            style.header("operation:"),
            style.dim(&format!("{op_short} ({op_type})")),
        );
    }
    if meta.has_conflict {
        let _ = writeln!(
            out,
            "{}    {}",
            style.header("conflicts:"),
            style.conflict("yes"),
        );
    }

    let _ = writeln!(out);
    if meta.description.is_empty() {
        let _ = writeln!(out, "    {}", style.dim("(no description)"));
    } else {
        let _ = writeln!(out, "    {}", meta.description);
    }

    if show_stat {
        let _ = writeln!(out);
        if diffs.is_empty() {
            let _ = writeln!(out, "no changes");
        } else {
            render_stat_entries_styled(&mut out, diffs, "", style);
            render_stat_summary_styled(&mut out, diffs, style);
        }
    }

    if include_patch && !diffs.is_empty() {
        let _ = writeln!(out);
        render_patches_styled(&mut out, diffs, style);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_rev_and_paths_handles_default_positional_and_flag_forms() {
        let default_args = ShowArgs::default();
        assert_eq!(resolve_rev_and_paths(&default_args), ("@", Vec::new()));

        let positional = ShowArgs {
            revision: Some("@-".to_owned()),
            paths: vec![PathBuf::from("src/lib.rs")],
            ..ShowArgs::default()
        };
        assert_eq!(
            resolve_rev_and_paths(&positional),
            ("@-", vec![PathBuf::from("src/lib.rs")])
        );

        let flag_with_paths = ShowArgs {
            revision_flag: Some("@--".to_owned()),
            revision: Some("README.md".to_owned()),
            paths: vec![PathBuf::from("src")],
            ..ShowArgs::default()
        };
        assert_eq!(
            resolve_rev_and_paths(&flag_with_paths),
            (
                "@--",
                vec![PathBuf::from("README.md"), PathBuf::from("src")]
            )
        );
    }
}
