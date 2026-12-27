//! Interactive rebase todo template rendering, parsing, and validation.

use std::collections::HashMap;

use pqvcs_kernel::hash::ObjectId;

use super::super::integrate::rev_prefix;
use crate::error::CliError;

/// Allowed actions in an `ord rebase -i` todo plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TodoAction {
    /// Keep the revision as-is.
    Pick,
    /// Keep the revision and edit its description.
    Reword,
    /// Meld the revision into the previous one and edit the combined message.
    Squash,
    /// Meld the revision into the previous one and discard its message.
    Fixup,
    /// Drop the revision from the stack.
    Drop,
}

impl TodoAction {
    fn parse(token: &str) -> Option<Self> {
        match token {
            "pick" | "p" => Some(Self::Pick),
            "reword" | "r" => Some(Self::Reword),
            "squash" | "s" => Some(Self::Squash),
            "fixup" | "f" => Some(Self::Fixup),
            "drop" | "d" => Some(Self::Drop),
            _ => None,
        }
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Pick => "pick",
            Self::Reword => "reword",
            Self::Squash => "squash",
            Self::Fixup => "fixup",
            Self::Drop => "drop",
        }
    }
}

/// One validated instruction from an interactive rebase todo plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TodoEntry {
    /// Action to perform on this revision.
    pub action: TodoAction,
    /// Target revision ID.
    pub rev_id: ObjectId,
}

/// Metadata for one revision in the editable interactive rebase stack.
#[derive(Debug, Clone)]
pub(super) struct StackItem {
    pub(super) rev_id: ObjectId,
    pub(super) description: Vec<u8>,
}

/// Renders the initial oldest-first todo list shown in the user's editor.
pub(super) fn render_todo_template(base_id: Option<&ObjectId>, items: &[StackItem]) -> String {
    let mut out = String::new();
    for item in items {
        let prefix = rev_prefix(&item.rev_id);
        let subject = first_line_subject(&item.description);
        if subject.is_empty() {
            out.push_str(&format!("pick {prefix} (no description)\n"));
        } else {
            out.push_str(&format!("pick {prefix} {subject}\n"));
        }
    }

    let base_label = base_id.map_or_else(|| "root".to_owned(), rev_prefix);
    let tip_label = items
        .last()
        .map_or_else(|| "empty".to_owned(), |i| rev_prefix(&i.rev_id));
    let count = items.len();
    let noun = if count == 1 { "revision" } else { "revisions" };

    out.push_str(&format!(
        "\n# Rebase {base_label}..{tip_label} ({count} {noun})\n\
         #\n\
         # Commands:\n\
         # p, pick <rev>   = use revision\n\
         # r, reword <rev> = use revision, but edit the commit message\n\
         # s, squash <rev> = use revision, but meld into previous revision (edit message)\n\
         # f, fixup <rev>  = like \"squash\", but discard this revision's message\n\
         # d, drop <rev>   = remove revision\n\
         #\n\
         # These lines can be re-ordered; they are executed from top to bottom.\n\
         # If you remove a line here, that revision will be dropped.\n\
         # However, if you remove everything, the rebase will be aborted.\n"
    ));
    out
}

/// Parses and validates an edited todo plan against `allowed_revs` (the
/// revisions in the editable interactive range).
///
/// Rejects empty plans, unknown/unsupported actions, missing/invalid/ambiguous
/// revision IDs, duplicate revisions, and `squash`/`fixup` without a preceding
/// `pick` or `reword`.
pub fn parse_todo_plan(raw: &str, allowed_revs: &[ObjectId]) -> Result<Vec<TodoEntry>, CliError> {
    let hex_by_rev: Vec<(ObjectId, String, String)> = allowed_revs
        .iter()
        .map(|id| (id.clone(), hex::encode(id.digest()), id.render()))
        .collect();

    let mut entries: Vec<TodoEntry> = Vec::new();
    let mut seen_line: HashMap<ObjectId, usize> = HashMap::new();
    let mut has_target = false;

    for (idx, raw_line) in raw.lines().enumerate() {
        let line_no = idx.saturating_add(1);
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let mut parts = trimmed.split_whitespace();
        let action_tok = parts.next().unwrap_or_default();
        let Some(action) = TodoAction::parse(action_tok) else {
            return Err(CliError::Integrate(format!(
                "invalid rebase plan at line {line_no}: unknown or unsupported action '{action_tok}' (expected pick, reword, squash, fixup, or drop)"
            )));
        };

        let Some(rev_tok) = parts.next() else {
            return Err(CliError::Integrate(format!(
                "invalid rebase plan at line {line_no}: missing revision ID for action '{}'",
                action.name(),
            )));
        };

        let rev_id = resolve_plan_revision(rev_tok, &hex_by_rev, line_no)?;

        if let Some(prev_line) = seen_line.insert(rev_id.clone(), line_no) {
            return Err(CliError::Integrate(format!(
                "invalid rebase plan at line {line_no}: duplicate revision '{rev_tok}' (already listed on line {prev_line})"
            )));
        }

        match action {
            TodoAction::Pick | TodoAction::Reword => {
                has_target = true;
            }
            TodoAction::Squash | TodoAction::Fixup => {
                if !has_target {
                    return Err(CliError::Integrate(format!(
                        "invalid rebase plan at line {line_no}: cannot '{}' revision '{rev_tok}' without a preceding pick or reword revision",
                        action.name(),
                    )));
                }
            }
            TodoAction::Drop => {}
        }

        entries.push(TodoEntry { action, rev_id });
    }

    if entries.is_empty() {
        return Err(CliError::Editor(
            "aborting interactive rebase due to empty plan".to_owned(),
        ));
    }

    Ok(entries)
}

fn resolve_plan_revision(
    token: &str,
    candidates: &[(ObjectId, String, String)],
    line_no: usize,
) -> Result<ObjectId, CliError> {
    let lower = token.to_ascii_lowercase();
    let matches: Vec<&ObjectId> = candidates
        .iter()
        .filter(|(_, hex_digest, rendered)| {
            rendered.eq_ignore_ascii_case(token)
                || (lower.len() >= 4
                    && lower.bytes().all(|b| b.is_ascii_hexdigit())
                    && hex_digest.starts_with(&lower))
        })
        .map(|(id, _, _)| id)
        .collect();

    match matches.as_slice() {
        [only] => Ok((*only).clone()),
        [] => Err(CliError::Integrate(format!(
            "invalid rebase plan at line {line_no}: unknown revision '{token}' (not in the interactive rebase range)"
        ))),
        _ => Err(CliError::Integrate(format!(
            "invalid rebase plan at line {line_no}: ambiguous revision prefix '{token}'"
        ))),
    }
}

fn first_line_subject(desc: &[u8]) -> String {
    let text = String::from_utf8_lossy(desc);
    text.lines().next().unwrap_or_default().trim().to_owned()
}
