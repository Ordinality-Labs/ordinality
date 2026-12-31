//! Human-readable table formatting for `ord agent list`.

use std::fmt::Write as _;

use pqvcs_kernel::clock::{Clock, SystemClock};

use super::metadata::{format_list_summary, format_run_status_label};
use super::{RunStatus, RunSummary};
use crate::commands::{log, RunContext};
use crate::display::escape;

/// Formats an elapsed duration in whole seconds as `12s`, `3m 45s`, `1h 02m`,
/// or `-` for open runs.
pub(super) fn format_duration(secs: Option<u64>) -> String {
    let Some(s) = secs else {
        return "-".to_owned();
    };
    if s < 60 {
        return format!("{s}s");
    }
    if s < 3_600 {
        let mins = s.checked_div(60).unwrap_or(0);
        let rem_secs = s.checked_rem(60).unwrap_or(0);
        return format!("{mins}m {rem_secs:02}s");
    }
    let hours = s.checked_div(3_600).unwrap_or(0);
    let mins = s
        .checked_rem(3_600)
        .unwrap_or(0)
        .checked_div(60)
        .unwrap_or(0);
    format!("{hours}h {mins:02}m")
}

pub(super) fn style_run_status(
    status: RunStatus,
    exit_code: Option<i32>,
    text: &str,
    style: crate::term::Style,
) -> String {
    match status {
        RunStatus::Active => style.branch_badge(text),
        RunStatus::Ended if exit_code.is_some_and(|code| code != 0) => style.conflict(text),
        RunStatus::Ended => style.ok(text),
        RunStatus::Closed => style.warning(text),
        RunStatus::Dead => style.conflict(text),
    }
}

/// Renders non-empty `ord agent list` output with an aligned column header row.
pub(super) fn render_agent_list_table(runs: &[RunSummary], ctx: &RunContext) -> String {
    let presentation = ctx.presentation();
    let style = presentation.style();
    let now_ms = SystemClock.now();
    let run_unique = crate::term::shortest_unique_prefixes(
        runs.iter().map(|r| r.run_id.as_str()),
        crate::term::MIN_UNIQUE_PREFIX,
    );
    let run_w = log::RUN_PREFIX.max("RUN".len());
    let status_labels: Vec<String> = runs
        .iter()
        .map(|run| format_run_status_label(run.status, run.exit_code))
        .collect();
    let status_w = status_labels
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(6)
        .max("STATUS".len());
    let started_strings: Vec<String> = runs
        .iter()
        .map(|run| crate::term::format_timestamp(run.started_at, presentation.time, now_ms))
        .collect();
    let ended_strings: Vec<String> = runs
        .iter()
        .map(|run| {
            run.ended_at.map_or_else(
                || "-".to_owned(),
                |t| crate::term::format_timestamp(t, presentation.time, now_ms),
            )
        })
        .collect();
    let started_w = started_strings
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(0)
        .max("STARTED".len());
    let ended_w = ended_strings
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(0)
        .max(20);
    let duration_strings: Vec<String> = runs
        .iter()
        .map(|run| format_duration(run.duration_secs))
        .collect();
    let duration_w = duration_strings
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(0)
        .max("DURATION".len());
    let ops_strings: Vec<String> = runs
        .iter()
        .map(|run| {
            let ops_word = if run.operations == 1 { "op" } else { "ops" };
            format!("{} {ops_word}", run.operations)
        })
        .collect();
    let ops_w = ops_strings
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(0)
        .max("OPS".len());
    let workload_plain: Vec<String> = runs
        .iter()
        .map(|run| {
            run.workload
                .as_deref()
                .map_or_else(|| "(workload unknown)".to_owned(), escape)
        })
        .collect();
    let workload_w = workload_plain
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(0)
        .max("WORKLOAD".len());

    let mut out = String::new();
    let header_line = format!(
        "{:<run_w$}  {:<status_w$}  {:<started_w$}  {:<ended_w$}  {:<duration_w$}  {:<ops_w$}  {:<workload_w$}  SUMMARY",
        "RUN", "STATUS", "STARTED", "ENDED", "DURATION", "OPS", "WORKLOAD",
    );
    let _ = writeln!(out, "{}", style.header(&header_line));

    for (
        (((((run, status_plain), started_plain), ended_plain), duration_plain), ops_plain),
        workload_text,
    ) in runs
        .iter()
        .zip(&status_labels)
        .zip(&started_strings)
        .zip(&ended_strings)
        .zip(&duration_strings)
        .zip(&ops_strings)
        .zip(&workload_plain)
    {
        let displayed = log::prefix(&run.run_id, log::RUN_PREFIX);
        let unique_len = run_unique
            .get(&run.run_id)
            .copied()
            .unwrap_or(crate::term::MIN_UNIQUE_PREFIX);
        let prefix_styled =
            style.format_unique_prefix(displayed, unique_len, crate::term::Style::change_id_unique);
        let status_padded = format!("{status_plain:<status_w$}");
        let status_styled = style_run_status(run.status, run.exit_code, &status_padded, style);
        let started_padded = format!("{started_plain:<started_w$}");
        let started_styled = style.timestamp(&started_padded);
        let ended_padded = format!("{ended_plain:<ended_w$}");
        let ended_styled = if run.ended_at.is_some() {
            style.timestamp(&ended_padded)
        } else {
            style.dim(&ended_padded)
        };
        let duration_padded = format!("{duration_plain:<duration_w$}");
        let duration_styled = style.dim(&duration_padded);
        let ops_padded = format!("{ops_plain:<ops_w$}");
        let undone = if run.undone {
            format!("  {}", style.warning("[undone]"))
        } else {
            String::new()
        };
        let sandbox_badge = match run.sandbox_mode.as_deref() {
            Some("off") => format!("  {}", style.warning("[sandbox:off]")),
            Some(mode) => format!("  {}", style.dim(&format!("[sandbox:{mode}]"))),
            None => String::new(),
        };
        let summary_suffix =
            match format_list_summary(run.description.as_deref(), run.command.as_deref()) {
                Some((text, true)) => format!("  {}", style.dim(&text)),
                Some((text, false)) => format!("  {text}"),
                None => String::new(),
            };
        let has_trailing =
            !undone.is_empty() || !sandbox_badge.is_empty() || !summary_suffix.is_empty();
        let workload_cell = if has_trailing {
            format!("{workload_text:<workload_w$}")
        } else {
            workload_text.clone()
        };
        let workload_styled = if run.workload.is_some() {
            workload_cell
        } else {
            style.dim(&workload_cell)
        };
        let _ = writeln!(
            out,
            "{prefix_styled}  {status_styled}  {started_styled}  {ended_styled}  {duration_styled}  {ops_padded}  {workload_styled}{undone}{sandbox_badge}{summary_suffix}",
        );
    }

    out
}
