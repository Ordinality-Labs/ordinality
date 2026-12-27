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
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct ShelveListRow<'a> {
    pub shelf: &'a ShelfManifest,
    pub file_count: usize,
}

fn format_file_count(count: usize) -> String {
    if count == 1 {
        "1 file".to_owned()
    } else {
        format!("{count} files")
    }
}

#[doc(hidden)]
pub fn render_shelve_list(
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

#[doc(hidden)]
pub fn render_shelve_show_header(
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

#[doc(hidden)]
pub fn render_shelve_push(name: &str, message: Option<&str>, style: Style) -> String {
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

#[doc(hidden)]
pub fn render_shelve_apply_or_pop(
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

#[doc(hidden)]
pub fn render_shelve_dry_run_conflicts(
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

#[doc(hidden)]
pub fn render_shelve_drop(name: &str, dry_run: bool, style: Style) -> String {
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
