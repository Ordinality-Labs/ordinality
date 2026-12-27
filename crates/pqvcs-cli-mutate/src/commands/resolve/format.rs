//! Human-readable formatting helpers for `ord resolve`.

use crate::display::escape;
use crate::wc::checkout::CheckoutReport;
use crate::wc::conflict;

pub(super) fn format_conflict_entry(
    path: &[u8],
    summary: &conflict::ConflictSummary,
    modified: bool,
) -> String {
    let status = if modified { " (modified on disk)" } else { "" };
    let kind_desc = match conflict::origin_label(summary.origin) {
        Some(origin) => format!("{}, {origin}", summary.kind.as_str()),
        None => summary.kind.as_str().to_owned(),
    };
    let mut out = if summary.is_multi_sided() {
        format!(
            "{} [{kind_desc}, {} sides]{status}\n",
            escape(path),
            summary.adds.len(),
        )
    } else {
        format!("{} [{kind_desc}]{status}\n", escape(path))
    };
    if let Some(hunks) = summary.hunk_count {
        let word = if hunks == 1 { "hunk" } else { "hunks" };
        out.push_str(&format!("  hunks:   {hunks} conflicting {word}\n"));
    }
    if summary.is_multi_sided() {
        for (idx, side) in summary.adds.iter().enumerate() {
            let prefix = format!("side {}:", idx.saturating_add(1));
            out.push_str(&format!("  {prefix:<8} {}\n", side.render_detailed()));
        }
        for (idx, base) in summary.bases.iter().enumerate() {
            let prefix = format!("base {}:", idx.saturating_add(1));
            out.push_str(&format!("  {prefix:<8} {}\n", base.render_detailed()));
        }
    } else {
        let (cur_label, base_label, oth_label) = conflict::side_labels(summary.origin);
        let cur_prefix = format!("{cur_label}:");
        let base_prefix = format!("{base_label}:");
        let oth_prefix = format!("{oth_label}:");
        out.push_str(&format!(
            "  {cur_prefix:<8} {}\n  {base_prefix:<8} {}\n  {oth_prefix:<8} {}\n",
            summary.current.render_detailed(),
            summary.after.render_detailed(),
            summary.before.render_detailed(),
        ));
    }
    out
}

pub(super) fn render_partial_tool_summary(committed: &[Vec<u8>], remaining: &[Vec<u8>]) -> String {
    let saved_list: Vec<String> = committed.iter().map(|p| escape(p)).collect();
    let remaining_list: Vec<String> = remaining.iter().map(|p| escape(p)).collect();
    format!(
        "saved {} resolved file(s): {}\nremaining conflict(s) ({}): {}\n",
        committed.len(),
        saved_list.join(", "),
        remaining.len(),
        remaining_list.join(", "),
    )
}

pub(super) fn render_resolved(
    resolved: &[(Vec<u8>, String)],
    report: Option<&CheckoutReport>,
) -> String {
    let mut out = String::new();
    for (path, how) in resolved {
        out.push_str(&format!("resolved {} ({how})\n", escape(path)));
    }
    if let Some(report) = report {
        for rescue in &report.rescues {
            let change: String = rescue.change.render().chars().take(8).collect();
            out.push_str(&format!(
                "rescued {} files into {change}\n",
                rescue.paths.len()
            ));
        }
        for path in &report.unmaterialized {
            out.push_str(&format!("unmaterialized {}\n", escape(path)));
        }
        for path in &report.pending {
            out.push_str(&format!("pending {}\n", escape(path)));
        }
    }
    out
}
