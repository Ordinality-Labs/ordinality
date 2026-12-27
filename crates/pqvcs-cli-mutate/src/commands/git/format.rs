//! Human-readable summary formatters for `ord git` and `ord pull` commands.

use std::fmt::Write as _;

use pqvcs_kernel::git::HeadState;

use super::super::diff::{render_stat_entries_styled, render_stat_summary_styled, FileDiff};
use crate::display::escape;
use crate::git::import::ImportSummary;
use crate::git::sync::{ExportSummary, RefChangeKind};
use crate::term::Style;

pub(super) fn format_colocate_already(style: Style) -> String {
    format!(
        "{} {}\n",
        style.ok("already colocated with Git;"),
        style.dim("nothing to do"),
    )
}

pub(super) fn format_colocate_success(style: Style) -> String {
    format!(
        "{} {}\n",
        style.ok("colocated with Git;"),
        style.dim("use Git normally, or run 'ord git sync' for an explicit sync"),
    )
}

pub(super) fn format_push_stack_up_to_date(style: Style) -> String {
    format!(
        "{} {}\n",
        style.header("Git push:"),
        style.ok("stack is already up to date."),
    )
}

pub(super) fn format_fetch_summary(imported: &ImportSummary, style: Style) -> String {
    if imported.is_empty() {
        return format!(
            "{} from Git and synced remote-tracking refs.\n",
            style.ok("Fetched"),
        );
    }
    let mut out = String::new();
    if imported.commits > 0 {
        let count = format!("{} {}", imported.commits, commit_noun(imported.commits));
        let _ = writeln!(
            out,
            "{} from Git and imported {}.",
            style.ok("Fetched"),
            style.header(&count),
        );
    } else {
        let _ = writeln!(
            out,
            "{} from Git and synced remote-tracking refs.",
            style.ok("Fetched"),
        );
    }
    if !imported.parked_refs.is_empty() {
        let _ = writeln!(out, "{}", style.warning("Parked refs:"));
        for git_ref in &imported.parked_refs {
            let _ = writeln!(out, "  {}", style.dim(&escape(git_ref)));
        }
    }
    out
}

fn format_push_targets(specs: &[String], push_tags: bool, style: Style) -> String {
    let mut parts: Vec<String> = specs
        .iter()
        .map(|s| style.branch_badge(&escape(s.as_bytes())))
        .collect();
    if push_tags {
        parts.push(style.branch_badge("tags"));
    }
    parts.join(", ")
}

pub(super) fn format_push_dry_run(
    remote: &str,
    specs: &[String],
    force_with_lease: bool,
    push_tags: bool,
    delete: bool,
    style: Style,
) -> String {
    let mut out = String::new();
    let mode = if force_with_lease {
        format!(" {}", style.warning("(--force-with-lease)"))
    } else {
        String::new()
    };
    let targets = format_push_targets(specs, push_tags, style);
    if delete {
        let _ = writeln!(
            out,
            "{} {targets} on {}{mode}.",
            style.deleted("Would delete"),
            style.dim(&escape(remote.as_bytes())),
        );
    } else {
        let _ = writeln!(
            out,
            "{} {targets} to {}{mode}.",
            style.header("Would push"),
            style.dim(&escape(remote.as_bytes())),
        );
    }
    out
}

pub(super) fn format_push_summary(
    remote: &str,
    specs: &[String],
    force_with_lease: bool,
    push_tags: bool,
    delete: bool,
    export: &ExportSummary,
    style: Style,
) -> String {
    let mut out = String::new();
    if export.commits > 0 {
        let count = format!("{} {}", export.commits, commit_noun(export.commits));
        let _ = writeln!(
            out,
            "{} {} to Git.",
            style.ok("Exported"),
            style.header(&count)
        );
    }
    let mode = if force_with_lease {
        format!(" {}", style.warning("(--force-with-lease)"))
    } else {
        String::new()
    };
    let targets = format_push_targets(specs, push_tags, style);
    if delete {
        let _ = writeln!(
            out,
            "{} {targets} on {}{mode} and synced remote-tracking refs.",
            style.deleted("Deleted"),
            style.dim(&escape(remote.as_bytes())),
        );
    } else {
        let _ = writeln!(
            out,
            "{} {targets} to {}{mode} and synced remote-tracking refs.",
            style.ok("Pushed"),
            style.dim(&escape(remote.as_bytes())),
        );
    }
    out
}

pub(super) fn commit_noun(count: usize) -> &'static str {
    if count == 1 {
        "commit"
    } else {
        "commits"
    }
}

pub(super) fn sync_is_noop(import: &ImportSummary, export: &ExportSummary) -> bool {
    let degraded = import.unavailable || export.unavailable || export.reimported.unavailable;
    !degraded
        && import.is_empty()
        && export.reimported.is_empty()
        && export.commits == 0
        && export.updates.is_empty()
        && export.head.is_none()
        && export.warnings.is_empty()
}

pub(super) fn format_sync_summary(
    import: &ImportSummary,
    export: &ExportSummary,
    style: Style,
) -> String {
    if sync_is_noop(import, export) {
        return format!(
            "{} {}\n",
            style.header("Git sync:"),
            style.dim("nothing changed."),
        );
    }

    let mut combined_import = import.clone();
    combined_import.extend(export.reimported.clone());
    let degraded = combined_import.unavailable || export.unavailable;

    let mut out = String::new();
    if combined_import.commits > 0 {
        let count = format!(
            "{} {}",
            combined_import.commits,
            commit_noun(combined_import.commits)
        );
        let _ = writeln!(
            out,
            "{} {} from Git.",
            style.ok("Imported"),
            style.header(&count),
        );
    }
    if !combined_import.parked_refs.is_empty() {
        let _ = writeln!(out, "{}", style.warning("Parked refs:"));
        for git_ref in &combined_import.parked_refs {
            let _ = writeln!(out, "  {}", style.dim(&escape(git_ref)));
        }
    }
    if export.commits > 0 {
        let count = format!("{} {}", export.commits, commit_noun(export.commits));
        let _ = writeln!(
            out,
            "{} {} to Git.",
            style.ok("Exported"),
            style.header(&count)
        );
    }
    if !export.updates.is_empty() {
        let _ = writeln!(out, "{}", style.header("Updated refs:"));
        for update in &export.updates {
            let styled_action = match update.kind {
                RefChangeKind::Created => style.added("created"),
                RefChangeKind::Updated => style.modified("updated"),
                RefChangeKind::Deleted => style.deleted("deleted"),
            };
            let _ = writeln!(
                out,
                "  {styled_action} {}",
                style.branch_badge(&escape(&update.name)),
            );
        }
    }
    if let Some(head) = &export.head {
        match head {
            HeadState::Attached(name) => {
                let _ = writeln!(
                    out,
                    "{} {}",
                    style.header("Updated HEAD:"),
                    style.branch_badge(&escape(name)),
                );
            }
            HeadState::Detached(id) => {
                let _ = writeln!(
                    out,
                    "{} {} {}",
                    style.header("Updated HEAD:"),
                    style.dim("detached at"),
                    style.revision_id_unique(&hex::encode(id.bytes())),
                );
            }
            HeadState::Unborn(name) => {
                let _ = writeln!(
                    out,
                    "{} {} {}",
                    style.header("Updated HEAD:"),
                    style.dim("unborn"),
                    style.branch_badge(&escape(name)),
                );
            }
        }
    }
    if !export.warnings.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            style.warning(&format!("Warnings ({}):", export.warnings.len())),
        );
        for warning in &export.warnings {
            let _ = writeln!(out, "  {}", style.warning(&escape(warning.as_bytes())));
        }
    }
    if degraded {
        if out.is_empty() {
            let _ = writeln!(
                out,
                "{} {}",
                style.warning("Git sync: degraded"),
                style.dim("(Git unavailable; no Git refs were synced)."),
            );
        } else {
            let _ = writeln!(
                out,
                "{} {}",
                style.warning("Git sync: degraded"),
                style.dim("(Git became unavailable before sync completed)."),
            );
        }
    }
    out
}

pub(super) fn format_pull_up_to_date(style: Style) -> String {
    format!("{}\n", style.ok("Already up to date."))
}

pub(super) fn format_pull_ahead(
    branch: &str,
    upstream_ref: &str,
    ahead: usize,
    style: Style,
) -> String {
    let branch_s = escape(branch.as_bytes());
    let upstream_s = escape(upstream_ref.as_bytes());
    let count = format!("{ahead} {}", commit_noun(ahead));
    format!(
        "{} is {} of {} ({}); nothing to pull.\n",
        style.branch_badge(&branch_s),
        style.ok("ahead"),
        style.dim(&upstream_s),
        style.header(&count),
    )
}

pub(super) fn format_pull_fast_forward(
    branch: &str,
    rev_prefix: &str,
    upstream_ref: &str,
    commit_count: usize,
    diffs: &[FileDiff],
    style: Style,
) -> String {
    let branch_s = escape(branch.as_bytes());
    let upstream_s = escape(upstream_ref.as_bytes());
    let count = format!("{commit_count} {}", commit_noun(commit_count));
    let mut out = format!(
        "{} {} to {} ({}, {})\n",
        style.ok("Fast-forwarded"),
        style.branch_badge(&branch_s),
        style.revision_id_unique(rev_prefix),
        style.dim(&upstream_s),
        style.header(&count),
    );
    if !diffs.is_empty() {
        render_stat_entries_styled(&mut out, diffs, "  ", style);
        render_stat_summary_styled(&mut out, diffs, style);
    }
    out
}

pub(super) fn format_pull_dry_run_fetch(
    remote: &str,
    branch: &str,
    upstream_ref: &str,
    style: Style,
) -> String {
    format!(
        "{} {} and integrate {} into {}.\n",
        style.header("Would fetch from"),
        style.dim(&escape(remote.as_bytes())),
        style.dim(&escape(upstream_ref.as_bytes())),
        style.branch_badge(&escape(branch.as_bytes())),
    )
}

pub(super) fn format_pull_dry_run_up_to_date(
    remote: &str,
    branch: &str,
    upstream_ref: &str,
    style: Style,
) -> String {
    format!(
        "{} {}; {} is currently {} with {}.\n",
        style.header("Would fetch from"),
        style.dim(&escape(remote.as_bytes())),
        style.branch_badge(&escape(branch.as_bytes())),
        style.ok("up to date"),
        style.dim(&escape(upstream_ref.as_bytes())),
    )
}

pub(super) fn format_pull_dry_run_ahead(
    remote: &str,
    branch: &str,
    upstream_ref: &str,
    ahead: usize,
    style: Style,
) -> String {
    let count = format!("{ahead} {}", commit_noun(ahead));
    format!(
        "{} {}; {} is {} of {} ({}).\n",
        style.header("Would fetch from"),
        style.dim(&escape(remote.as_bytes())),
        style.branch_badge(&escape(branch.as_bytes())),
        style.ok("ahead"),
        style.dim(&escape(upstream_ref.as_bytes())),
        style.header(&count),
    )
}

pub(super) fn format_pull_dry_run_merge(
    remote: &str,
    branch: &str,
    upstream_ref: &str,
    style: Style,
) -> String {
    format!(
        "{} {} and {} {} into {}.\n",
        style.header("Would fetch from"),
        style.dim(&escape(remote.as_bytes())),
        style.header("merge"),
        style.dim(&escape(upstream_ref.as_bytes())),
        style.branch_badge(&escape(branch.as_bytes())),
    )
}

pub(super) fn format_pull_dry_run_rebase(
    remote: &str,
    branch: &str,
    upstream_ref: &str,
    style: Style,
) -> String {
    format!(
        "{} {} and {} {} onto {}.\n",
        style.header("Would fetch from"),
        style.dim(&escape(remote.as_bytes())),
        style.header("rebase"),
        style.branch_badge(&escape(branch.as_bytes())),
        style.dim(&escape(upstream_ref.as_bytes())),
    )
}
