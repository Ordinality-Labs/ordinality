//! Pure rendering helpers for `ord shelve` human-readable output.
//!
//! All untrusted repository bytes (shelf names, messages, file paths) are
//! escaped through [`crate::display::escape`] before being wrapped in ANSI SGR
//! sequences, preserving `strip_ansi(colored) == plain`.

use std::fmt::Write as _;

use super::super::shelve_store::ShelfManifest;
use crate::display::escape;
use crate::term::{format_timestamp, Style, TimeFormat};

/// Pre-loaded data for rendering one row of `ord shelve list`.
pub(super) struct ShelveListRow<'a> {
    pub(super) shelf: &'a ShelfManifest,
    pub(super) file_count: usize,
}

fn format_file_count(count: usize) -> String {
    if count == 1 {
        "1 file".to_owned()
    } else {
        format!("{count} files")
    }
}

pub(super) fn render_shelve_list(
    rows: &[ShelveListRow<'_>],
    style: Style,
    time_mode: TimeFormat,
    now_ms: u64,
) -> String {
    if rows.is_empty() {
        return format!("{}\n", style.dim("no shelves"));
    }

    let mut out = String::new();
    for row in rows {
        let shelf = row.shelf;
        let name = escape(shelf.name.as_bytes());
        let ts = format_timestamp(shelf.created_at, time_mode, now_ms);
        let files = format_file_count(row.file_count);

        let _ = write!(
            out,
            "{}  {}  {}",
            style.branch_badge(&name),
            style.timestamp(&ts),
            style.dim(&files),
        );
        if let Some(msg) = &shelf.message
            && !msg.is_empty()
        {
            out.push_str("  ");
            out.push_str(&escape(msg.as_bytes()));
        }
        out.push('\n');
    }
    out
}

pub(super) fn render_shelve_show_header(
    out: &mut String,
    shelf: &ShelfManifest,
    style: Style,
    time_mode: TimeFormat,
    now_ms: u64,
) {
    let name = escape(shelf.name.as_bytes());
    let ts = format_timestamp(shelf.created_at, time_mode, now_ms);

    let _ = writeln!(
        out,
        "{}   {}",
        style.header("Shelf:"),
        style.branch_badge(&name),
    );
    let _ = writeln!(out, "{} {}", style.header("Created:"), style.timestamp(&ts),);
    if let Some(msg) = &shelf.message {
        let _ = writeln!(
            out,
            "{} {}",
            style.header("Message:"),
            escape(msg.as_bytes()),
        );
    }
    if let Some(paths) = &shelf.paths {
        let joined: Vec<String> = paths
            .iter()
            .map(|p| style.path(&escape(p.as_bytes())))
            .collect();
        let _ = writeln!(out, "{}   {}", style.header("Paths:"), joined.join(", "));
    }
    out.push('\n');
}

pub(super) fn render_shelve_push(name: &str, message: Option<&str>, style: Style) -> String {
    let escaped_name = escape(name.as_bytes());
    match message {
        Some(msg) => format!(
            "{} {}: {}\n",
            style.ok("shelved"),
            style.branch_badge(&escaped_name),
            escape(msg.as_bytes()),
        ),
        None => format!(
            "{} {}\n",
            style.ok("shelved"),
            style.branch_badge(&escaped_name),
        ),
    }
}

pub(super) fn render_shelve_apply_or_pop(
    name: &str,
    dropped: bool,
    drop_on_clean: bool,
    conflict_strings: &[String],
    style: Style,
) -> String {
    let mut text = String::new();
    let verb = if dropped { "popped" } else { "applied" };
    let escaped_name = escape(name.as_bytes());
    let _ = writeln!(
        text,
        "{} shelf {}",
        style.ok(verb),
        style.branch_badge(&escaped_name),
    );
    if !conflict_strings.is_empty() {
        let header = format!(
            "conflicts in {} {}:",
            conflict_strings.len(),
            if conflict_strings.len() == 1 {
                "path"
            } else {
                "paths"
            },
        );
        let _ = writeln!(text, "{}", style.conflict(&header));
        for path in conflict_strings {
            let _ = writeln!(text, "  {}", style.path(path));
        }
        if drop_on_clean {
            let drop_cmd = format!("'ord shelve drop {escaped_name}'");
            let _ = writeln!(
                text,
                "{} {} because conflicts occurred; run {} and then {}",
                style.warning("kept shelf"),
                style.branch_badge(&escaped_name),
                style.header("'ord resolve'"),
                style.header(&drop_cmd),
            );
        } else {
            let _ = writeln!(
                text,
                "run {} to resolve conflicts",
                style.header("'ord resolve'"),
            );
        }
    }
    text
}

pub(super) fn render_shelve_dry_run_conflicts(
    out: &mut String,
    conflict_strings: &[String],
    style: Style,
) {
    if conflict_strings.is_empty() {
        return;
    }
    let header = format!("conflicts ({}):", conflict_strings.len());
    let _ = writeln!(out, "{}", style.warning(&header));
    for path in conflict_strings {
        let _ = writeln!(out, "  {}", style.path(path));
    }
}

pub(super) fn render_shelve_drop(name: &str, dry_run: bool, style: Style) -> String {
    let escaped_name = escape(name.as_bytes());
    if dry_run {
        format!(
            "{} shelf {}\n",
            style.header("would drop"),
            style.branch_badge(&escaped_name),
        )
    } else {
        format!(
            "{} shelf {}\n",
            style.ok("dropped"),
            style.branch_badge(&escaped_name),
        )
    }
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::hash::ObjectId;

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

    fn fake_manifest() -> ShelfManifest {
        let id = ObjectId::parse(&format!("sha384:{}", "a".repeat(96))).unwrap();
        ShelfManifest {
            name: "feature-wip".to_owned(),
            message: Some("msg \x1b[31mred\x1b[0m".to_owned()),
            created_at: 1_700_000_000_000,
            base_tree: id.clone(),
            shelf_tree: id,
            paths: Some(vec!["src/a.rs".to_owned(), "src/b\x1b[32m.rs".to_owned()]),
        }
    }

    #[test]
    fn shelve_list_and_show_headers_match_plain_and_escape_controls() {
        let manifest = fake_manifest();
        let now = 1_700_000_060_000u64;
        let rows = [ShelveListRow {
            shelf: &manifest,
            file_count: 2,
        }];

        for time_mode in [TimeFormat::Utc, TimeFormat::Relative] {
            let plain = render_shelve_list(&rows, Style::plain(), time_mode, now);
            let colored = render_shelve_list(&rows, Style::colored(), time_mode, now);
            assert!(colored.contains('\x1b'));
            assert!(!plain.contains('\x1b'));
            assert_eq!(strip_ansi(&colored), plain);
            assert!(plain.contains("feature-wip"));
            assert!(plain.contains("2 files"));
            assert!(!colored.contains("\x1b[31mred"));
        }

        let empty_plain = render_shelve_list(&[], Style::plain(), TimeFormat::Utc, now);
        let empty_colored = render_shelve_list(&[], Style::colored(), TimeFormat::Utc, now);
        assert_eq!(empty_plain, "no shelves\n");
        assert!(empty_colored.contains('\x1b'));
        assert_eq!(strip_ansi(&empty_colored), empty_plain);

        let mut plain_hdr = String::new();
        let mut colored_hdr = String::new();
        render_shelve_show_header(
            &mut plain_hdr,
            &manifest,
            Style::plain(),
            TimeFormat::Utc,
            now,
        );
        render_shelve_show_header(
            &mut colored_hdr,
            &manifest,
            Style::colored(),
            TimeFormat::Utc,
            now,
        );
        assert!(colored_hdr.contains('\x1b'));
        assert!(!plain_hdr.contains('\x1b'));
        assert_eq!(strip_ansi(&colored_hdr), plain_hdr);
        assert!(plain_hdr.contains("Shelf:   feature-wip"));
        assert!(plain_hdr.contains("Created: "));
        assert!(plain_hdr.contains("Message: "));
        assert!(plain_hdr.contains("Paths:   src/a.rs, "));
        assert!(!colored_hdr.contains("\x1b[32m.rs"));
    }

    #[test]
    fn shelve_mutations_match_plain() {
        let push_plain = render_shelve_push("wip", Some("desc"), Style::plain());
        let push_colored = render_shelve_push("wip", Some("desc"), Style::colored());
        assert_eq!(strip_ansi(&push_colored), push_plain);
        assert_eq!(push_plain, "shelved wip: desc\n");

        let conflicts = vec!["a.txt".to_owned(), "b.txt".to_owned()];
        let pop_plain = render_shelve_apply_or_pop("wip", false, true, &conflicts, Style::plain());
        let pop_colored =
            render_shelve_apply_or_pop("wip", false, true, &conflicts, Style::colored());
        assert_eq!(strip_ansi(&pop_colored), pop_plain);
        assert!(pop_plain.contains("conflicts in 2 paths:"));
        assert!(pop_plain.contains("kept shelf wip because conflicts occurred"));

        let apply_plain =
            render_shelve_apply_or_pop("wip", false, false, &conflicts, Style::plain());
        let apply_colored =
            render_shelve_apply_or_pop("wip", false, false, &conflicts, Style::colored());
        assert_eq!(strip_ansi(&apply_colored), apply_plain);
        assert!(apply_plain.contains("run 'ord resolve' to resolve conflicts"));

        let mut dry_plain = String::new();
        let mut dry_colored = String::new();
        render_shelve_dry_run_conflicts(&mut dry_plain, &conflicts, Style::plain());
        render_shelve_dry_run_conflicts(&mut dry_colored, &conflicts, Style::colored());
        assert_eq!(strip_ansi(&dry_colored), dry_plain);

        for dry in [false, true] {
            let drop_plain = render_shelve_drop("wip", dry, Style::plain());
            let drop_colored = render_shelve_drop("wip", dry, Style::colored());
            assert_eq!(strip_ansi(&drop_colored), drop_plain);
        }
    }
}
