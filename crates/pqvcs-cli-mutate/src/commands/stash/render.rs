//! Pure rendering helpers for `ord stash` human-readable output.
//!
//! All untrusted repository bytes (descriptions, names, paths, etc.) are escaped
//! through [`crate::display::escape`] before being wrapped in ANSI SGR
//! sequences, preserving `strip_ansi(colored) == plain`.

use std::collections::HashMap;
use std::fmt::Write as _;

use super::super::log::{prefix, CHANGE_PREFIX, HEX_PREFIX};
use crate::display::escape;
use crate::term::{
    format_timestamp, shortest_unique_prefixes, Style, TimeFormat, MIN_UNIQUE_PREFIX,
};

/// Pre-loaded data for rendering one oplog row of `ord stash list`.
pub(super) struct StashListRow {
    pub(super) index: usize,
    pub(super) name: Option<String>,
    pub(super) change_id_full: String,
    pub(super) rev_hex_full: String,
    pub(super) time_ms: u64,
    pub(super) file_count: usize,
    pub(super) description: Vec<u8>,
}

/// Pre-loaded data for rendering one legacy `.ord/shelves/` row of `ord stash list`.
pub(super) struct LegacyShelfListRow<'a> {
    pub(super) name: &'a str,
    pub(super) time_ms: u64,
    pub(super) message: Option<&'a str>,
}

/// Pre-loaded metadata for rendering the header block of `ord stash show`.
pub(super) struct StashShowHeader<'a> {
    pub(super) index: usize,
    pub(super) name: Option<&'a str>,
    pub(super) change_id_full: &'a str,
    pub(super) rev_hex_full: &'a str,
    pub(super) rev_full: &'a str,
    pub(super) time_ms: u64,
    pub(super) description: &'a [u8],
}

/// Pre-loaded metadata for rendering the header block of a legacy shelf in `ord stash show`.
pub(super) struct LegacyShelfShowHeader<'a> {
    pub(super) name: &'a str,
    pub(super) time_ms: u64,
    pub(super) message: Option<&'a str>,
    pub(super) paths: Option<&'a [String]>,
}

pub(super) fn format_file_count(count: usize) -> String {
    if count == 1 {
        "1 file".to_owned()
    } else {
        format!("{count} files")
    }
}

pub(super) fn render_stash_list(
    rows: &[StashListRow],
    legacy: &[LegacyShelfListRow<'_>],
    style: Style,
    time_mode: TimeFormat,
    now_ms: u64,
) -> String {
    if rows.is_empty() && legacy.is_empty() {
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
        let stash_ref = format!("stash@{{{}}}", row.index);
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

        let _ = write!(out, "{}", style.branch_badge(&stash_ref));
        if let Some(name) = &row.name {
            let bracketed = format!("[{}]", escape(name.as_bytes()));
            let _ = write!(out, "  {}", style.branch_badge(&bracketed));
        }
        let _ = write!(
            out,
            "  {} {}  {}  {}",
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

    for shelf in legacy {
        let ts = format_timestamp(shelf.time_ms, time_mode, now_ms);
        let escaped_name = escape(shelf.name.as_bytes());
        let _ = write!(
            out,
            "{}  {}  {}",
            style.branch_badge(&escaped_name),
            style.dim("[legacy shelf]"),
            style.timestamp(&ts),
        );
        if let Some(msg) = shelf.message
            && !msg.is_empty()
        {
            out.push_str("  ");
            out.push_str(&escape(msg.as_bytes()));
        }
        out.push('\n');
    }

    out
}

pub(super) fn render_stash_show_header(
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

    if let Some(name) = header.name {
        let escaped_name = escape(name.as_bytes());
        let _ = writeln!(
            out,
            "{}    {} ({})",
            style.header("Stash:"),
            style.branch_badge(&stash_name),
            style.branch_badge(&escaped_name),
        );
    } else {
        let _ = writeln!(
            out,
            "{}    {}",
            style.header("Stash:"),
            style.branch_badge(&stash_name),
        );
    }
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

pub(super) fn render_legacy_shelf_show_header(
    out: &mut String,
    header: &LegacyShelfShowHeader<'_>,
    style: Style,
    time_mode: TimeFormat,
    now_ms: u64,
) {
    let escaped_name = escape(header.name.as_bytes());
    let ts = format_timestamp(header.time_ms, time_mode, now_ms);
    let _ = writeln!(
        out,
        "{}    {} {}",
        style.header("Stash:"),
        style.branch_badge(&escaped_name),
        style.dim("(legacy shelf)"),
    );
    let _ = writeln!(
        out,
        "{}  {}",
        style.header("Created:"),
        style.timestamp(&ts),
    );
    if let Some(msg) = header.message
        && !msg.is_empty()
    {
        let _ = writeln!(
            out,
            "{}  {}",
            style.header("Message:"),
            escape(msg.as_bytes()),
        );
    }
    if let Some(paths) = header.paths {
        let joined: Vec<String> = paths.iter().map(|p| escape(p.as_bytes())).collect();
        let _ = writeln!(out, "{}    {}", style.header("Paths:"), joined.join(", "));
    }
    out.push('\n');
}

pub(super) fn render_stash_push(
    change_short: &str,
    rev_short: &str,
    name: Option<&str>,
    description: &[u8],
    style: Style,
) -> String {
    let mut out = format!(
        "{} {} {}",
        style.ok("stashed"),
        style.change_id_unique(change_short),
        style.revision_id_unique(rev_short),
    );
    if let Some(n) = name {
        let escaped_name = escape(n.as_bytes());
        let _ = write!(out, " ({})", style.branch_badge(&escaped_name));
    }
    if !description.is_empty() {
        out.push_str(": ");
        out.push_str(&escape(description));
    }
    out.push('\n');
    out
}

pub(super) fn render_stash_apply_or_pop_oplog(
    verb: &str,
    index: usize,
    name: Option<&str>,
    change_short: &str,
    rev_short: &str,
    description: &[u8],
    style: Style,
) -> String {
    let stash_ref = format!("stash@{{{index}}}");
    let mut out = format!("{} {}", style.ok(verb), style.branch_badge(&stash_ref));
    if let Some(n) = name {
        let bracketed = format!("[{}]", escape(n.as_bytes()));
        let _ = write!(out, " {}", style.branch_badge(&bracketed));
    }
    let _ = write!(
        out,
        " ({} {})",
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

pub(super) fn render_stash_apply_or_pop_legacy(verb: &str, name: &str, style: Style) -> String {
    let escaped_name = escape(name.as_bytes());
    format!(
        "{} legacy shelf {}\n",
        style.ok(verb),
        style.branch_badge(&escaped_name),
    )
}

pub(super) fn render_stash_conflicts(
    out: &mut String,
    conflict_strings: &[String],
    drop_on_clean: bool,
    display_label: &str,
    drop_selector_hint: &str,
    style: Style,
) {
    if conflict_strings.is_empty() {
        return;
    }
    let header = format!(
        "conflicts in {} {}:",
        conflict_strings.len(),
        if conflict_strings.len() == 1 {
            "path"
        } else {
            "paths"
        },
    );
    let _ = writeln!(out, "{}", style.conflict(&header));
    for path in conflict_strings {
        let _ = writeln!(out, "  {path}");
    }
    if drop_on_clean {
        let _ = writeln!(
            out,
            "{} {display_label} because conflicts occurred; run {} and then {}",
            style.warning("kept"),
            style.header("'ord resolve'"),
            style.header(&format!("'ord stash drop {drop_selector_hint}'")),
        );
    } else {
        let _ = writeln!(
            out,
            "run {} to inspect conflicts",
            style.header("'ord resolve --list'"),
        );
    }
}

pub(super) fn render_stash_pop_dry_run_conflicts(conflict_count: usize, style: Style) -> String {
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

pub(super) fn render_stash_drop(
    index: usize,
    name: Option<&str>,
    rev_short: &str,
    style: Style,
) -> String {
    let stash_ref = format!("stash@{{{index}}}");
    match name {
        Some(n) => {
            let bracketed = format!("[{}]", escape(n.as_bytes()));
            format!(
                "{} {} {} ({})\n",
                style.ok("dropped"),
                style.branch_badge(&stash_ref),
                style.branch_badge(&bracketed),
                style.revision_id_unique(rev_short),
            )
        }
        None => format!(
            "{} {} ({})\n",
            style.ok("dropped"),
            style.branch_badge(&stash_ref),
            style.revision_id_unique(rev_short),
        ),
    }
}

pub(super) fn render_stash_drop_legacy(name: &str, style: Style) -> String {
    let escaped_name = escape(name.as_bytes());
    format!(
        "{} legacy shelf {}\n",
        style.ok("dropped"),
        style.branch_badge(&escaped_name),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strip_ansi(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                i += 2;
                while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                let ch = s[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        out
    }

    #[test]
    fn stash_list_colored_matches_plain_and_escapes_control_chars() {
        let now = 1_700_000_000_000u64;
        let rows = vec![
            StashListRow {
                index: 0,
                name: Some("wip-name".to_owned()),
                change_id_full: "kmzqwpstabcdef123456".to_owned(),
                rev_hex_full: "deadbeef0011223344556677".to_owned(),
                time_ms: now - 120_000,
                file_count: 2,
                description: b"wip \x1b[31mred\x1b[0m\nline".to_vec(),
            },
            StashListRow {
                index: 1,
                name: None,
                change_id_full: "kmzqwxyzabcdef123456".to_owned(),
                rev_hex_full: "deadcafe0011223344556677".to_owned(),
                time_ms: now - 3_600_000,
                file_count: 1,
                description: Vec::new(),
            },
        ];

        for time_mode in [TimeFormat::Utc, TimeFormat::Relative] {
            let plain = render_stash_list(&rows, &[], Style::plain(), time_mode, now);
            let colored = render_stash_list(&rows, &[], Style::colored(), time_mode, now);
            assert!(colored.contains('\x1b'));
            assert!(!plain.contains('\x1b'));
            assert_eq!(strip_ansi(&colored), plain);
            assert!(plain.contains("[wip-name]"));
            assert!(plain.contains("2 files"));
            assert!(plain.contains("1 file"));
            // Raw ESC from description must be escaped before ANSI styling.
            assert!(!plain.contains("\x1b[31m"));
            assert!(!colored.contains("\x1b[31mred"));
        }
    }

    #[test]
    fn stash_list_empty_state_matches_plain() {
        let plain = render_stash_list(&[], &[], Style::plain(), TimeFormat::Utc, 0);
        let colored = render_stash_list(&[], &[], Style::colored(), TimeFormat::Utc, 0);
        assert_eq!(plain, "no stashes\n");
        assert!(colored.contains('\x1b'));
        assert_eq!(strip_ansi(&colored), plain);
    }

    #[test]
    fn stash_show_header_and_mutations_match_plain() {
        let now = 1_700_000_000_000u64;
        let header = StashShowHeader {
            index: 0,
            name: None,
            change_id_full: "kmzqwpstabcdef123456",
            rev_hex_full: "deadbeef0011223344556677",
            rev_full: "sha384:deadbeef0011223344556677",
            time_ms: now,
            description: b"fix \x1b[32minject\x1b[0m",
        };
        let mut plain_hdr = String::new();
        let mut colored_hdr = String::new();
        render_stash_show_header(
            &mut plain_hdr,
            &header,
            Style::plain(),
            TimeFormat::Utc,
            now,
        );
        render_stash_show_header(
            &mut colored_hdr,
            &header,
            Style::colored(),
            TimeFormat::Utc,
            now,
        );
        assert!(colored_hdr.contains('\x1b'));
        assert!(!plain_hdr.contains('\x1b'));
        assert_eq!(strip_ansi(&colored_hdr), plain_hdr);
        assert!(plain_hdr.contains("Stash:    stash@{0}"));
        assert!(plain_hdr.contains("Change:   kmzqwpst"));
        assert!(plain_hdr.contains("Revision: deadbeef0011"));
        assert!(plain_hdr.contains("Created:  "));
        assert!(plain_hdr.contains("Message:  "));
        assert!(!colored_hdr.contains("\x1b[32minject"));

        let push_plain = render_stash_push(
            "kmzqwpst",
            "deadbeef0011",
            Some("wip"),
            b"draft",
            Style::plain(),
        );
        let push_colored = render_stash_push(
            "kmzqwpst",
            "deadbeef0011",
            Some("wip"),
            b"draft",
            Style::colored(),
        );
        assert_eq!(strip_ansi(&push_colored), push_plain);

        let pop_plain = render_stash_apply_or_pop_oplog(
            "popped",
            0,
            None,
            "kmzqwpst",
            "deadbeef0011",
            b"wip",
            Style::plain(),
        );
        let pop_colored = render_stash_apply_or_pop_oplog(
            "popped",
            0,
            None,
            "kmzqwpst",
            "deadbeef0011",
            b"wip",
            Style::colored(),
        );
        assert_eq!(strip_ansi(&pop_colored), pop_plain);

        let dry_plain = render_stash_pop_dry_run_conflicts(1, Style::plain());
        let dry_colored = render_stash_pop_dry_run_conflicts(1, Style::colored());
        assert_eq!(strip_ansi(&dry_colored), dry_plain);

        let drop_plain = render_stash_drop(0, Some("wip"), "deadbeef0011", Style::plain());
        let drop_colored = render_stash_drop(0, Some("wip"), "deadbeef0011", Style::colored());
        assert_eq!(strip_ansi(&drop_colored), drop_plain);
    }
}
