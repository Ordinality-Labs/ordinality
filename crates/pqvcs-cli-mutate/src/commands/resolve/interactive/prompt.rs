//! Interactive wizard prompt formatting and action-side parsing.

use std::str::FromStr;

use crate::term::Style;

use super::super::interactive_hunk::format_prompt;
use super::super::{conflict, ConflictOrigin, ConflictSideArg};

#[cfg(test)]
pub(in crate::commands::resolve) fn wizard_prompt(summary: &conflict::ConflictSummary) -> String {
    wizard_prompt_with_options(summary, true, false, summary.kind.is_text(), Style::plain())
}

#[cfg(test)]
pub(in crate::commands::resolve) fn wizard_prompt_styled(
    summary: &conflict::ConflictSummary,
    allow_mark_resolved: bool,
    allow_hunks: bool,
    allow_edit: bool,
    style: Style,
) -> String {
    wizard_prompt_with_options(summary, allow_mark_resolved, allow_hunks, allow_edit, style)
}

#[cfg(test)]
pub(in crate::commands::resolve) fn wizard_prompt_with_options(
    summary: &conflict::ConflictSummary,
    allow_mark_resolved: bool,
    allow_hunks: bool,
    allow_edit: bool,
    style: Style,
) -> String {
    wizard_prompt_with_state(
        summary,
        allow_mark_resolved,
        allow_hunks,
        allow_edit,
        false,
        style,
    )
}

pub(in crate::commands::resolve) fn wizard_prompt_with_state(
    summary: &conflict::ConflictSummary,
    allow_mark_resolved: bool,
    allow_hunks: bool,
    allow_edit: bool,
    can_undo: bool,
    style: Style,
) -> String {
    let mut options = vec!["p=preview".to_owned(), "d=diff".to_owned()];
    if allow_hunks {
        options.push("h=hunks".to_owned());
    }
    if summary.is_multi_sided() {
        options.push(format!("side-1..=side-{}", summary.adds.len()));
        match summary.bases.len() {
            0 => {}
            1 => options.push("base-1".to_owned()),
            m => options.push(format!("base-1..=base-{m}")),
        }
    } else {
        let (cur, base, oth) = conflict::side_labels(summary.origin);
        match summary.origin {
            ConflictOrigin::UndoRun => {
                options.push(format!("c={cur}"));
                options.push(format!("a={base}"));
                options.push(format!("t={oth}"));
            }
            ConflictOrigin::Merge | ConflictOrigin::Rebase => {
                options.push(format!("o={cur}"));
                options.push(format!("b={base}"));
                options.push(format!("t={oth}"));
            }
        }
    }
    options.push("all <side>".to_owned());
    options.push("m=mergetool".to_owned());
    if allow_edit {
        options.push("e=edit".to_owned());
    }
    if allow_mark_resolved {
        options.push("r=mark-resolved".to_owned());
    }
    if can_undo {
        options.push("u=undo".to_owned());
    }
    options.push("s=skip".to_owned());
    options.push("q=quit".to_owned());
    format_prompt("Action", &options, style)
}

#[cfg(test)]
pub(in crate::commands::resolve) fn unrecognized_action_message(
    summary: &conflict::ConflictSummary,
    allow_mark_resolved: bool,
    allow_hunks: bool,
    allow_edit: bool,
) -> String {
    unrecognized_action_message_with_state(
        summary,
        allow_mark_resolved,
        allow_hunks,
        allow_edit,
        false,
    )
}

pub(in crate::commands::resolve) fn unrecognized_action_message_with_state(
    summary: &conflict::ConflictSummary,
    allow_mark_resolved: bool,
    allow_hunks: bool,
    allow_edit: bool,
    can_undo: bool,
) -> String {
    let h_opt = if allow_hunks { "h, " } else { "" };
    let e_opt = if allow_edit { "e, " } else { "" };
    let r_opt = if allow_mark_resolved { "r, " } else { "" };
    let u_opt = if can_undo { "u, " } else { "" };
    if summary.is_multi_sided() {
        let base_opt = match summary.bases.len() {
            0 => String::new(),
            1 => ", base-1".to_owned(),
            m => format!(", base-1..=base-{m}"),
        };
        return format!(
            "unrecognized action; enter p, {h_opt}side-1..=side-{}{base_opt}, all <side>, d, m, {e_opt}{r_opt}s, {u_opt}or q\n",
            summary.adds.len(),
        );
    }
    format!(
        "unrecognized action; enter p, {h_opt}o/c, b/a, t, all <side>, d, m, {e_opt}{r_opt}s, {u_opt}or q\n"
    )
}

pub(in crate::commands::resolve) fn parse_wizard_side(choice: &str) -> Option<ConflictSideArg> {
    match choice {
        "o" | "c" => Some(ConflictSideArg::Current),
        "b" | "a" => Some(ConflictSideArg::After),
        "t" | "other" => Some(ConflictSideArg::Before),
        "k" => Some(ConflictSideArg::Both),
        _ => ConflictSideArg::from_str(choice).ok(),
    }
}
