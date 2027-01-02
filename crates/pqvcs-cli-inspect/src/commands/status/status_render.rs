//! Human-readable rendering for `ord status`.

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;

use pqvcs_kernel::history::View;

use super::{
    kind_name, line, render_git_section, render_parked_branches, status_json, ConflictItem,
    GitObservation, LineEndings, PathChange, PathChangeKind, PathReason, PortabilityItem,
    RescueItem, StatusReport, TooLargeItem,
};
use crate::commands::log::prefix;
use crate::commands::RunContext;
use crate::display::{escape, shell_quote};
use crate::error::CliError;
use crate::term::{shortest_unique_prefixes, Style, CHANGE_PREFIX, HEX_PREFIX, MIN_UNIQUE_PREFIX};

impl PathChange {
    pub(super) fn render(&self, style: Style) -> String {
        let path = escape(&self.path);
        match self.kind {
            PathChangeKind::Added => format!("  {} {path}", style.added("added")),
            PathChangeKind::Modified { line_endings } => {
                let marker = style.modified("modified");
                match line_endings {
                    LineEndings::No => format!("  {marker} {path}"),
                    LineEndings::Only => {
                        format!("  {marker} {path} {}", style.dim("(line endings only)"))
                    }
                    LineEndings::GitIgnoresOnly => format!(
                        "  {marker} {path} {}",
                        style.dim("(line endings only (Git sees no change))")
                    ),
                }
            }
            PathChangeKind::Deleted => format!("  {} {path}", style.deleted("deleted")),
            PathChangeKind::KindChanged { from, to } => format!(
                "  {} {path} ({} -> {})",
                style.kind_changed("kind changed"),
                kind_name(from),
                kind_name(to)
            ),
        }
    }
}

pub(crate) fn render_active_banners(out: &mut String, status: &StatusReport, style: Style) {
    if let Some(bisect) = &status.bisect {
        super::bisect::render_bisect_banner(out, bisect, style);
    }
    if let Some(rebase) = &status.rebase {
        super::rebase::render_rebase_banner(out, rebase, style);
    }
}

pub(crate) fn render_conflicts_section(
    out: &mut String,
    conflicts: &[ConflictItem],
    style: Style,
    max_items: Option<usize>,
) {
    if conflicts.is_empty() {
        return;
    }
    line(out, &style.conflict("conflicts:"));
    let limit = max_items.unwrap_or(conflicts.len());
    for item in conflicts.iter().take(limit) {
        let kind_desc = match item.origin {
            Some(origin) => format!("{}, {origin}", item.kind),
            None => item.kind.to_owned(),
        };
        if item.is_multi_sided {
            line(
                out,
                &format!(
                    "  {} ({kind_desc}; {} sides, {} bases)",
                    style.conflict(&escape(&item.path)),
                    item.sides_count,
                    item.bases_count,
                ),
            );
        } else {
            line(
                out,
                &format!(
                    "  {} ({kind_desc}; {}: {}, {}: {}, {}: {})",
                    style.conflict(&escape(&item.path)),
                    item.current_label,
                    item.current_kind,
                    item.base_label,
                    item.base_kind,
                    item.other_label,
                    item.other_kind,
                ),
            );
        }
    }
    if conflicts.len() > limit {
        let omitted = conflicts.len().saturating_sub(limit);
        line(out, &format!("  ... and {omitted} more conflict(s)"));
    }
    line(
        out,
        &format!(
            "  {}",
            style.dim(
                "hint: run 'ord resolve --list' to inspect or 'ord resolve --take <side> <path>' to resolve"
            )
        ),
    );
}

pub(crate) fn render_unmaterialized_section(
    out: &mut String,
    items: &[PathReason],
    style: Style,
    max_items: Option<usize>,
) {
    if items.is_empty() {
        return;
    }
    line(out, &style.warning("unmaterialized paths:"));
    let limit = max_items.unwrap_or(items.len());
    for item in items.iter().take(limit) {
        line(
            out,
            &format!("  {}: {}", escape(&item.path), escape(&item.reason)),
        );
    }
    if items.len() > limit {
        let omitted = items.len().saturating_sub(limit);
        line(
            out,
            &format!("  ... and {omitted} more unmaterialized path(s)"),
        );
    }
}

pub(crate) fn render_pending_section(
    out: &mut String,
    items: &[PathReason],
    style: Style,
    max_items: Option<usize>,
) {
    if items.is_empty() {
        return;
    }
    line(out, &style.warning("pending paths:"));
    let limit = max_items.unwrap_or(items.len());
    for item in items.iter().take(limit) {
        line(
            out,
            &format!("  {}: {}", escape(&item.path), escape(&item.reason)),
        );
    }
    if items.len() > limit {
        let omitted = items.len().saturating_sub(limit);
        line(out, &format!("  ... and {omitted} more pending path(s)"));
    }
}

pub(crate) fn render_too_large_section(
    out: &mut String,
    items: &[TooLargeItem],
    style: Style,
    max_items: Option<usize>,
) {
    if items.is_empty() {
        return;
    }
    line(out, &style.warning("too large to add automatically:"));
    let limit = max_items.unwrap_or(items.len());
    for item in items.iter().take(limit) {
        let quoted = shell_quote(&escape(&item.path));
        line(
            out,
            &format!(
                "  {} ({} bytes); add with: ord save --include {quoted} or ord file track {quoted}",
                escape(&item.path),
                item.bytes,
            ),
        );
    }
    if items.len() > limit {
        let omitted = items.len().saturating_sub(limit);
        line(out, &format!("  ... and {omitted} more too-large path(s)"));
    }
}

pub(crate) fn render_rescues_section(
    out: &mut String,
    rescues: &[RescueItem],
    change_unique: &HashMap<String, usize>,
    style: Style,
    max_items: Option<usize>,
) {
    if rescues.is_empty() {
        return;
    }
    line(out, &style.warning("rescues:"));
    let limit = max_items.unwrap_or(rescues.len());
    for rescue in rescues.iter().take(limit) {
        let u = change_unique
            .get(&rescue.change_id)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let styled_id = style.format_unique_prefix(
            prefix(&rescue.change_id, CHANGE_PREFIX),
            u,
            Style::change_id_unique,
        );
        line(
            out,
            &format!("  rescued {} files into {styled_id}", rescue.files_count),
        );
    }
    if rescues.len() > limit {
        let omitted = rescues.len().saturating_sub(limit);
        line(out, &format!("  ... and {omitted} more rescue(s)"));
    }
}

pub(crate) fn render_portability_section(
    out: &mut String,
    items: &[PortabilityItem],
    style: Style,
    max_items: Option<usize>,
) {
    if items.is_empty() {
        return;
    }
    line(out, &style.warning("portability warnings:"));
    let limit = max_items.unwrap_or(items.len());
    for item in items.iter().take(limit) {
        line(out, &format!("  {}: {}", escape(&item.path), item.reason));
    }
    if items.len() > limit {
        let omitted = items.len().saturating_sub(limit);
        line(
            out,
            &format!("  ... and {omitted} more portability warning(s)"),
        );
    }
}

pub(crate) fn render_warnings_section(
    out: &mut String,
    warnings: &[String],
    style: Style,
    max_items: Option<usize>,
) {
    if warnings.is_empty() {
        return;
    }
    line(out, &style.warning("warnings:"));
    let limit = max_items.unwrap_or(warnings.len());
    for warning in warnings.iter().take(limit) {
        line(out, &format!("  {}", escape(warning.as_bytes())));
    }
    if warnings.len() > limit {
        let omitted = warnings.len().saturating_sub(limit);
        line(out, &format!("  ... and {omitted} more warning(s)"));
    }
}

pub(crate) fn render_git_alerts(
    out: &mut String,
    observation: &GitObservation,
    view: &View,
    rev_unique: &HashMap<String, usize>,
    style: Style,
    max_sparse: Option<usize>,
) {
    match observation {
        GitObservation::Unavailable(reason) => {
            line(out, &style.header("git:"));
            line(
                out,
                &format!(
                    "  {} {reason}; install or repair Git 2.34 or newer, then run 'ord git sync'",
                    style.warning("bridge off:")
                ),
            );
        }
        GitObservation::OwnershipRefused(message) => {
            line(out, &style.header("git:"));
            line(
                out,
                &format!(
                    "  {} Git refused the repository ({}); review safe.directory, then run 'ord git sync'",
                    style.warning("bridge off:"),
                    escape(message.trim().as_bytes())
                ),
            );
        }
        GitObservation::Active {
            state,
            operation,
            sparse,
            pending_index,
            ..
        } => {
            let has_parked = view
                .branches()
                .iter()
                .any(|(name, _)| name.starts_with(b"parked:"));
            if !*pending_index && operation.is_none() && sparse.is_empty() && !has_parked {
                return;
            }
            line(out, &style.header("git:"));
            if has_parked {
                render_parked_branches(out, state, view, rev_unique, style);
            }
            if *pending_index {
                line(
                    out,
                    &format!(
                        "  {} it will retry at the start of the next command",
                        style.warning("index update: pending;")
                    ),
                );
            }
            if let Some(operation) = operation {
                line(
                    out,
                    &format!(
                        "  {}",
                        style.warning(&format!("git {operation} in progress"))
                    ),
                );
            }
            if !sparse.is_empty() {
                line(
                    out,
                    &format!("  {}", style.warning("outside Git's sparse checkout:")),
                );
                let limit = max_sparse.unwrap_or(sparse.len());
                for path in sparse.iter().take(limit) {
                    line(out, &format!("    {}", escape(path)));
                }
                if sparse.len() > limit {
                    let omitted = sparse.len().saturating_sub(limit);
                    line(out, &format!("    ... and {omitted} more path(s)"));
                }
            }
        }
    }
}

fn render_description_summary(bytes: &[u8], style: Style) -> String {
    let first_line = bytes.split(|&b| b == b'\n').next().unwrap_or_default();
    let trimmed = first_line.strip_suffix(b"\r").unwrap_or(first_line);
    if trimmed.is_empty() {
        style.dim("(no description)")
    } else {
        escape(trimmed)
    }
}

pub(super) fn render_status_text(status: &StatusReport, style: Style) -> String {
    let mut visible_changes: Vec<&str> = vec![status.working_copy.as_str()];
    for rescue in &status.rescues {
        visible_changes.push(rescue.change_id.as_str());
    }
    let change_unique = shortest_unique_prefixes(visible_changes, MIN_UNIQUE_PREFIX);

    let parent_parts = status.parent.as_deref().and_then(|p| p.split_once(':'));
    let parked_hexes: Vec<String> = status
        .git
        .as_ref()
        .map(|(_, view)| {
            view.branches()
                .iter()
                .filter(|(name, _)| name.starts_with(b"parked:"))
                .map(|(_, rev)| hex::encode(rev.digest()))
                .collect()
        })
        .unwrap_or_default();
    let mut visible_revs: Vec<&str> = Vec::new();
    if let Some((_, hex_id)) = parent_parts {
        visible_revs.push(hex_id);
    }
    for hex_id in &parked_hexes {
        visible_revs.push(hex_id.as_str());
    }
    let rev_unique = shortest_unique_prefixes(visible_revs, MIN_UNIQUE_PREFIX);

    let mut out = String::new();
    render_active_banners(&mut out, status, style);
    if status.git.is_none()
        && let Some(branch) = &status.branch
    {
        line(
            &mut out,
            &format!(
                "{} {}",
                style.header("branch:"),
                style.branch_badge(&escape(branch))
            ),
        );
    }
    let wc_u = change_unique
        .get(&status.working_copy)
        .copied()
        .unwrap_or(MIN_UNIQUE_PREFIX);
    line(
        &mut out,
        &format!(
            "{} {} {}",
            style.header("working copy:"),
            style.format_unique_prefix(
                prefix(&status.working_copy, CHANGE_PREFIX),
                wc_u,
                Style::change_id_unique,
            ),
            render_description_summary(&status.working_copy_description, style),
        ),
    );
    line(
        &mut out,
        &match parent_parts {
            Some((alg, hex_id)) => {
                let rev_u = rev_unique.get(hex_id).copied().unwrap_or(MIN_UNIQUE_PREFIX);
                let parent_desc = status.parent_description.as_deref().unwrap_or_default();
                format!(
                    "{} {alg}:{} {}",
                    style.header("parent:"),
                    style.format_unique_prefix(
                        prefix(hex_id, HEX_PREFIX),
                        rev_u,
                        Style::revision_id_unique,
                    ),
                    render_description_summary(parent_desc, style),
                )
            }
            None => format!("{} {}", style.header("parent:"), style.dim("none")),
        },
    );
    if let Some((observation, view)) = &status.git {
        render_git_section(&mut out, observation, view, &rev_unique, style);
    }
    if status.changes.is_empty() {
        line(
            &mut out,
            &format!("{} {}", style.header("changes:"), style.dim("none")),
        );
    } else {
        line(&mut out, &style.header("changes:"));
        for change in &status.changes {
            line(&mut out, &change.render(style));
        }
    }
    render_conflicts_section(&mut out, &status.conflicts, style, None);
    render_unmaterialized_section(&mut out, &status.unmaterialized, style, None);
    render_pending_section(&mut out, &status.pending, style, None);
    render_too_large_section(&mut out, &status.too_large, style, None);
    if !status.submodules.is_empty() {
        line(&mut out, "submodules (use 'ord git submodule' to update):");
        for item in &status.submodules {
            line(
                &mut out,
                &format!("  {}: {}", escape(&item.path), item.description),
            );
        }
    }
    if !status.lfs_missing.is_empty() {
        line(&mut out, "lfs objects missing (pointer kept as is):");
        for item in &status.lfs_missing {
            line(
                &mut out,
                &format!(
                    "  {} (oid {}, {} bytes); run: ord git lfs pull",
                    escape(&item.path),
                    item.oid_prefix,
                    item.size
                ),
            );
        }
    }
    render_rescues_section(&mut out, &status.rescues, &change_unique, style, None);
    render_portability_section(&mut out, &status.portability, style, None);
    out
}

pub(super) fn print_status(
    report: &StatusReport,
    json: bool,
    ctx: &RunContext,
) -> Result<(), CliError> {
    if json {
        status_json::print_status_json(ctx, report)
    } else {
        let text = render_status_text(report, ctx.presentation().style());
        ctx.print_human(&text)
    }
}

pub(super) fn write_status(
    report: &StatusReport,
    json: bool,
    ctx: &RunContext,
    out: &mut impl Write,
) -> Result<(), CliError> {
    if json {
        status_json::write_status_json(out, report)
    } else {
        let text = render_status_text(report, ctx.presentation().style());
        out.write_all(text.as_bytes())
            .map_err(|source| CliError::Io {
                path: PathBuf::from("<status output>"),
                source,
            })
    }
}
