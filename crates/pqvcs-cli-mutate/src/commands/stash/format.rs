//! Semantic `Style` formatters for `ord stash` mutation output.

use std::fmt::Write as _;

use crate::commands::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use crate::commands::stash_ops::{DropTarget, ResolvedStash};
use crate::display::escape;
use crate::term::Style;

/// Formats the human output for `ord stash apply` and `ord stash pop`.
pub(in crate::commands) fn format_apply_or_pop(
    resolved: &ResolvedStash,
    should_drop: bool,
    drop_after: bool,
    conflict_count: usize,
    style: Style,
) -> String {
    let verb = if should_drop { "popped" } else { "applied" };
    let mut out = match resolved {
        ResolvedStash::Signed {
            index,
            entry,
            name,
            message,
            change,
            ..
        } => {
            let label = format!("stash@{{{index}}}");
            let change_id = change.id.render();
            let change_short = prefix(&change_id, CHANGE_PREFIX);
            let rev_short = hex_prefix(entry.revision.digest(), HEX_PREFIX);
            let mut s = format!(
                "{verb} {} ({} {})",
                style.branch_badge(&label),
                style.change_id_unique(change_short),
                style.revision_id_unique(&rev_short),
            );
            if let Some(n) = name {
                s.push_str(" [");
                s.push_str(&style.branch_badge(&escape(n.as_bytes())));
                s.push(']');
            }
            if !message.is_empty() {
                s.push_str(": ");
                s.push_str(&escape(message.as_bytes()));
            }
            s
        }
        ResolvedStash::Legacy(m) => {
            let mut s = format!(
                "{verb} shelf {}",
                style.branch_badge(&escape(m.name.as_bytes())),
            );
            if let Some(msg) = &m.message
                && !msg.is_empty()
            {
                s.push_str(": ");
                s.push_str(&escape(msg.as_bytes()));
            }
            s
        }
    };
    out.push('\n');
    if conflict_count > 0 {
        let count_text = format!(
            "{conflict_count} conflicted {}",
            if conflict_count == 1 { "path" } else { "paths" },
        );
        let _ = writeln!(
            out,
            "{}; run 'ord resolve --list' to inspect",
            style.conflict(&count_text),
        );
        if drop_after {
            let kept = format!("kept {} due to conflicts", resolved.display_label());
            let _ = writeln!(out, "{}", style.warning(&kept));
        }
    }
    out
}

/// Formats the conflict-count footer line for `ord stash apply --dry-run` and
/// `ord stash pop --dry-run`. Returns an empty string when `conflict_count == 0`.
pub(in crate::commands) fn format_apply_or_pop_dry_run_conflicts(
    conflict_count: usize,
    style: Style,
) -> String {
    if conflict_count == 0 {
        return String::new();
    }
    let line = format!(
        "would create {conflict_count} {}",
        if conflict_count == 1 {
            "conflict"
        } else {
            "conflicts"
        },
    );
    format!("{}\n", style.conflict(&line))
}

/// Formats the human output for `ord stash drop --dry-run`.
pub(in crate::commands) fn format_drop_dry_run(target: &DropTarget, style: Style) -> String {
    match target {
        DropTarget::Resolved(resolved) => match resolved.as_ref() {
            ResolvedStash::Signed { index, name, .. } => {
                format_drop_dry_run_signed(*index, name.as_deref(), style)
            }
            ResolvedStash::Legacy(m) => format_drop_dry_run_legacy(&m.name, style),
        },
        DropTarget::CorruptLegacyShelf(name) => format_drop_dry_run_corrupt_legacy(name, style),
    }
}

/// Formats the human output for `ord stash drop --dry-run` on a signed stash.
pub(in crate::commands) fn format_drop_dry_run_signed(
    index: usize,
    name: Option<&str>,
    style: Style,
) -> String {
    let label = format!("stash@{{{index}}}");
    match name {
        Some(n) => format!(
            "{} {} ({})\n",
            style.header("would drop"),
            style.branch_badge(&label),
            style.branch_badge(&escape(n.as_bytes())),
        ),
        None => format!(
            "{} {}\n",
            style.header("would drop"),
            style.branch_badge(&label),
        ),
    }
}

/// Formats the human output for `ord stash drop --dry-run` on a legacy shelf.
pub(in crate::commands) fn format_drop_dry_run_legacy(name: &str, style: Style) -> String {
    format!(
        "{} shelf {}\n",
        style.header("would drop"),
        style.branch_badge(&escape(name.as_bytes())),
    )
}

/// Formats the human output for `ord stash drop --dry-run` on a corrupt legacy shelf.
pub(in crate::commands) fn format_drop_dry_run_corrupt_legacy(name: &str, style: Style) -> String {
    let label = format!("corrupt legacy shelf {}", escape(name.as_bytes()));
    format!("{} {}\n", style.header("would drop"), style.warning(&label))
}

/// Formats the human output for `ord stash drop` on a signed stash.
pub(in crate::commands) fn format_drop_signed(
    index: usize,
    rev_prefix: &str,
    style: Style,
) -> String {
    let label = format!("stash@{{{index}}}");
    format!(
        "dropped {} ({})\n",
        style.branch_badge(&label),
        style.revision_id_unique(rev_prefix),
    )
}

/// Formats the human output for `ord stash drop` on a legacy shelf.
pub(in crate::commands) fn format_drop_legacy(name: &str, style: Style) -> String {
    format!(
        "dropped shelf {}\n",
        style.branch_badge(&escape(name.as_bytes())),
    )
}

/// Formats the human output for `ord stash drop` on a corrupt legacy shelf.
pub(in crate::commands) fn format_drop_corrupt_legacy(name: &str, style: Style) -> String {
    let label = format!("corrupt legacy shelf {}", escape(name.as_bytes()));
    format!("dropped {}\n", style.warning(&label))
}

/// Formats the human output for `ord stash clear --dry-run`.
pub(in crate::commands) fn format_clear_dry_run(count: usize, style: Style) -> String {
    let line = format!(
        "would clear {count} {}",
        if count == 1 { "stash" } else { "stashes" },
    );
    format!("{}\n", style.header(&line))
}

/// Formats the human output for `ord stash clear` when no stashes exist.
pub(in crate::commands) fn format_clear_empty(style: Style) -> String {
    format!("{}\n", style.dim("no stashes to clear"))
}

/// Formats the human output for `ord stash clear` after dropping `count` stashes.
pub(in crate::commands) fn format_clear_done(count: usize, style: Style) -> String {
    format!(
        "{} {count} {}\n",
        style.ok("cleared"),
        if count == 1 { "stash" } else { "stashes" },
    )
}
