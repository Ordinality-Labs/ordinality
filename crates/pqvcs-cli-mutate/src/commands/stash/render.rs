//! Pure rendering helpers for `ord stash` human-readable output.
//!
//! All untrusted repository bytes (descriptions, paths, etc.) are escaped
//! through [`crate::display::escape`] before being wrapped in ANSI SGR
//! sequences, preserving `strip_ansi(colored) == plain`.

use std::collections::HashMap;
use std::fmt::Write as _;

use super::super::log::{prefix, CHANGE_PREFIX, HEX_PREFIX};
use crate::display::escape;
use crate::term::{
    format_timestamp, shortest_unique_prefixes, Style, TimeFormat, MIN_UNIQUE_PREFIX,
};

/// Pre-loaded data for rendering one row of `ord stash list`.
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct StashListRow {
    pub index: usize,
    pub change_id_full: String,
    pub rev_hex_full: String,
    pub time_ms: u64,
    pub file_count: usize,
    pub description: Vec<u8>,
}

/// Pre-loaded metadata for rendering the header block of `ord stash show`.
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct StashShowHeader<'a> {
    pub index: usize,
    pub change_id_full: &'a str,
    pub rev_hex_full: &'a str,
    pub rev_full: &'a str,
    pub time_ms: u64,
    pub description: &'a [u8],
}

pub(super) fn format_file_count(count: usize) -> String {
    if count == 1 {
        "1 file".to_owned()
    } else {
        format!("{count} files")
    }
}

#[doc(hidden)]
pub fn render_stash_list(
    rows: &[StashListRow],
    style: Style,
    time_mode: TimeFormat,
    now_ms: u64,
) -> String {
    if rows.is_empty() {
        return format!("{}\n", style.dim("no stashes"));
    }

    let change_uniques: HashMap<String, usize> = shortest_unique_prefixes(
        rows.iter().map(|r| r.change_id_full.as_str()),
        MIN_UNIQUE_PREFIX,
    );
    let rev_uniques: HashMap<String, usize> = shortest_unique_prefixes(
        rows.iter().map(|r| r.rev_hex_full.as_str()),
        MIN_UNIQUE_PREFIX,
    );

    let mut out = String::new();
    for row in rows {
        let name = format!("stash@{{{}}}", row.index);
        let change_short = prefix(&row.change_id_full, CHANGE_PREFIX);
        let change_ulen = change_uniques
            .get(&row.change_id_full)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let rev_short = prefix(&row.rev_hex_full, HEX_PREFIX);
        let rev_ulen = rev_uniques
            .get(&row.rev_hex_full)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let ts = format_timestamp(row.time_ms, time_mode, now_ms);
        let files = format_file_count(row.file_count);

        let _ = write!(
            out,
            "{}  {} {}  {}  {}",
            style.branch_badge(&name),
            style.format_unique_prefix(change_short, change_ulen, Style::change_id_unique),
            style.format_unique_prefix(rev_short, rev_ulen, Style::revision_id_unique),
            style.timestamp(&ts),
            style.dim(&files),
        );
        if !row.description.is_empty() {
            out.push_str("  ");
            out.push_str(&escape(&row.description));
        }
        out.push('\n');
    }
    out
}

#[doc(hidden)]
pub fn render_stash_show_header(
    out: &mut String,
    header: &StashShowHeader<'_>,
    style: Style,
    time_mode: TimeFormat,
    now_ms: u64,
) {
    let stash_name = format!("stash@{{{}}}", header.index);
    let change_short = prefix(header.change_id_full, CHANGE_PREFIX);
    let rev_short = prefix(header.rev_hex_full, HEX_PREFIX);
    let ts = format_timestamp(header.time_ms, time_mode, now_ms);
    let desc = escape(header.description);

    let _ = writeln!(
        out,
        "{}    {}",
        style.header("Stash:"),
        style.branch_badge(&stash_name),
    );
    let _ = writeln!(
        out,
        "{}   {} ({})",
        style.header("Change:"),
        style.change_id_unique(change_short),
        style.dim(header.change_id_full),
    );
    let _ = writeln!(
        out,
        "{} {} ({})",
        style.header("Revision:"),
        style.revision_id_unique(rev_short),
        style.dim(header.rev_full),
    );
    let _ = writeln!(
        out,
        "{}  {}",
        style.header("Created:"),
        style.timestamp(&ts),
    );
    if desc.is_empty() {
        let _ = writeln!(
            out,
            "{}  {}",
            style.header("Message:"),
            style.dim("(no description)"),
        );
    } else {
        let _ = writeln!(out, "{}  {desc}", style.header("Message:"));
    }
    out.push('\n');
}

#[doc(hidden)]
pub fn render_stash_push(
    change_short: &str,
    rev_short: &str,
    description: &[u8],
    style: Style,
) -> String {
    let mut out = format!(
        "{} {} {}",
        style.ok("stashed"),
        style.change_id_unique(change_short),
        style.revision_id_unique(rev_short),
    );
    if !description.is_empty() {
        out.push_str(": ");
        out.push_str(&escape(description));
    }
    out.push('\n');
    out
}

#[doc(hidden)]
pub fn render_stash_pop(
    index: usize,
    change_short: &str,
    rev_short: &str,
    description: &[u8],
    conflict_count: usize,
    style: Style,
) -> String {
    let name = format!("stash@{{{index}}}");
    let mut out = format!(
        "{} {} ({} {})",
        style.ok("popped"),
        style.branch_badge(&name),
        style.change_id_unique(change_short),
        style.revision_id_unique(rev_short),
    );
    if !description.is_empty() {
        out.push_str(": ");
        out.push_str(&escape(description));
    }
    out.push('\n');
    if conflict_count > 0 {
        let conflict_summary = format!(
            "{conflict_count} conflicted {}",
            if conflict_count == 1 { "path" } else { "paths" },
        );
        let _ = writeln!(
            out,
            "{}; run {} to inspect",
            style.conflict(&conflict_summary),
            style.header("'ord resolve --list'"),
        );
    }
    out
}

#[doc(hidden)]
pub fn render_stash_pop_dry_run_conflicts(conflict_count: usize, style: Style) -> String {
    if conflict_count == 0 {
        return String::new();
    }
    let notice = format!(
        "would create {conflict_count} {}",
        if conflict_count == 1 {
            "conflict"
        } else {
            "conflicts"
        },
    );
    format!("{}\n", style.warning(&notice))
}

#[doc(hidden)]
pub fn render_stash_drop(index: usize, rev_short: &str, style: Style) -> String {
    let name = format!("stash@{{{index}}}");
    format!(
        "{} {} ({})\n",
        style.ok("dropped"),
        style.branch_badge(&name),
        style.revision_id_unique(rev_short),
    )
}
