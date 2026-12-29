//! Human-readable formatting helpers for `ord resolve`.

use std::collections::BTreeSet;
use std::path::PathBuf;

use crate::display::escape;
use crate::error::CliError;
use crate::repo::LockMode;
use crate::term::Style;
use crate::wc::checkout::CheckoutReport;
use crate::wc::conflict;
use crate::wc::state::WcState;

use super::super::save::paths_for_repo;
use super::super::{open_index_read_only, RunContext};
use super::{
    conflict_entries, is_conflict_modified_on_disk, load_conflict, load_target_revision,
    resolve_conflict_path,
};

pub(super) fn render_conflict_list(
    ctx: &RunContext,
    rev_expr: Option<&str>,
    raw_paths: &[PathBuf],
) -> Result<String, CliError> {
    let style = ctx.presentation().style();
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let target = load_target_revision(&repo, &idx, rev_expr)?;
    let conflicts = conflict_entries(&target.flat);
    if conflicts.is_empty() {
        return Ok(format_no_conflicts(style));
    }
    let target_paths = if raw_paths.is_empty() {
        conflicts.keys().cloned().collect::<Vec<_>>()
    } else {
        let paths = paths_for_repo(&repo, ctx.work_dir(), raw_paths)?;
        let folding = repo.config().name_folding();
        let mut out = Vec::with_capacity(paths.len());
        let mut seen = BTreeSet::new();
        for req in &paths {
            let resolved = resolve_conflict_path(&conflicts, req, folding)?;
            if seen.insert(resolved.clone()) {
                out.push(resolved);
            }
        }
        out
    };
    let wc_state = if target.is_wc {
        Some(WcState::load(&repo)?)
    } else {
        None
    };
    let mut out = String::new();
    for path in target_paths {
        let Some(entry) = conflicts.get(&path) else {
            continue;
        };
        let conflict = load_conflict(&repo, &entry.target)?;
        let summary = conflict::summarize_multi(repo.store(), &conflict)?;
        let modified = match &wc_state {
            Some(state) => is_conflict_modified_on_disk(&repo, state, &path, &conflict)?,
            None => false,
        };
        out.push_str(&format_conflict_entry(&path, &summary, modified, style));
    }
    Ok(out)
}

pub(super) fn format_no_conflicts(style: Style) -> String {
    format!("{}\n", style.ok("no conflicts"))
}

pub(super) fn format_conflict_entry(
    path: &[u8],
    summary: &conflict::ConflictSummary,
    modified: bool,
    style: Style,
) -> String {
    let status = if modified {
        format!(" {}", style.warning("(modified on disk)"))
    } else {
        String::new()
    };
    let kind_desc = match conflict::origin_label(summary.origin) {
        Some(origin) => format!("{}, {origin}", summary.kind.as_str()),
        None => summary.kind.as_str().to_owned(),
    };
    let badge = if summary.is_multi_sided() {
        format!("[{kind_desc}, {} sides]", summary.adds.len())
    } else {
        format!("[{kind_desc}]")
    };
    let mut out = format!(
        "{} {}{status}\n",
        style.path(&escape(path)),
        style.conflict(&badge),
    );
    if let Some(hunks) = summary.hunk_count {
        let word = if hunks == 1 { "hunk" } else { "hunks" };
        out.push_str(&format!(
            "  {}   {hunks} conflicting {word}\n",
            style.dim("hunks:"),
        ));
    }
    if summary.is_multi_sided() {
        for (idx, side) in summary.adds.iter().enumerate() {
            let prefix = format!("side {}:", idx.saturating_add(1));
            let padded = format!("{prefix:<8}");
            out.push_str(&format!(
                "  {} {}\n",
                style.dim(&padded),
                side.render_detailed()
            ));
        }
        for (idx, base) in summary.bases.iter().enumerate() {
            let prefix = format!("base {}:", idx.saturating_add(1));
            let padded = format!("{prefix:<8}");
            out.push_str(&format!(
                "  {} {}\n",
                style.dim(&padded),
                base.render_detailed()
            ));
        }
    } else {
        let (cur_label, base_label, oth_label) = conflict::side_labels(summary.origin);
        let cur_prefix = format!("{cur_label}:");
        let base_prefix = format!("{base_label}:");
        let oth_prefix = format!("{oth_label}:");
        let cur_padded = format!("{cur_prefix:<8}");
        let base_padded = format!("{base_prefix:<8}");
        let oth_padded = format!("{oth_prefix:<8}");
        out.push_str(&format!(
            "  {} {}\n  {} {}\n  {} {}\n",
            style.dim(&cur_padded),
            summary.current.render_detailed(),
            style.dim(&base_padded),
            summary.after.render_detailed(),
            style.dim(&oth_padded),
            summary.before.render_detailed(),
        ));
    }
    out
}

pub(super) fn render_partial_tool_summary(
    committed: &[Vec<u8>],
    remaining: &[Vec<u8>],
    style: Style,
) -> String {
    let saved_list: Vec<String> = committed.iter().map(|p| style.path(&escape(p))).collect();
    let remaining_list: Vec<String> = remaining.iter().map(|p| style.path(&escape(p))).collect();
    format!(
        "{} {} resolved file(s): {}\n{} ({}): {}\n",
        style.ok("saved"),
        committed.len(),
        saved_list.join(", "),
        style.warning("remaining conflict(s)"),
        remaining.len(),
        remaining_list.join(", "),
    )
}

pub(super) fn render_resolved(
    resolved: &[(Vec<u8>, String)],
    report: Option<&CheckoutReport>,
    style: Style,
) -> String {
    let mut out = String::new();
    for (path, how) in resolved {
        out.push_str(&format!(
            "{} {} {}\n",
            style.ok("resolved"),
            style.path(&escape(path)),
            style.dim(&format!("({how})")),
        ));
    }
    if let Some(report) = report {
        for rescue in &report.rescues {
            let change: String = rescue.change.render().chars().take(8).collect();
            out.push_str(&format!(
                "{} {} files into {}\n",
                style.warning("rescued"),
                rescue.paths.len(),
                style.change_id_unique(&change),
            ));
        }
        for path in &report.unmaterialized {
            out.push_str(&format!(
                "{} {}\n",
                style.warning("unmaterialized"),
                style.path(&escape(path)),
            ));
        }
        for path in &report.pending {
            out.push_str(&format!(
                "{} {}\n",
                style.dim("pending"),
                style.path(&escape(path)),
            ));
        }
    }
    out
}
