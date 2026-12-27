//! Interactive rebase todo template rendering, parsing, and validation.

use std::collections::HashMap;

use pqvcs_kernel::hash::ObjectId;

use super::super::integrate::rev_prefix;
use crate::error::CliError;

/// Allowed actions in an `ord rebase -i` todo plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TodoAction {
    Pick,
    Reword,
    Squash,
    Fixup,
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
pub(super) struct TodoEntry {
    pub(super) action: TodoAction,
    pub(super) rev_id: ObjectId,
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
pub(super) fn parse_todo_plan(
    raw: &str,
    allowed_revs: &[ObjectId],
) -> Result<Vec<TodoEntry>, CliError> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel::hash::HashAlgorithm;

    fn fake_rev(label: &[u8]) -> ObjectId {
        ObjectId::of_encoded(HashAlgorithm::Sha384, label)
    }

    #[test]
    fn parse_valid_plan_with_shorthands_and_comments() {
        let a = fake_rev(b"commit-a");
        let b = fake_rev(b"commit-b");
        let c = fake_rev(b"commit-c");
        let d = fake_rev(b"commit-d");
        let e = fake_rev(b"commit-e");
        let raw = format!(
            "# header comment\n\
             \n\
             p {} first\n\
             s {} fold with msg\n\
             r {} edit msg\n\
             f {} fold no msg\n\
             d {} remove me\n",
            rev_prefix(&a),
            rev_prefix(&b),
            rev_prefix(&c),
            rev_prefix(&d),
            rev_prefix(&e),
        );
        let parsed = parse_todo_plan(
            &raw,
            &[a.clone(), b.clone(), c.clone(), d.clone(), e.clone()],
        )
        .unwrap();
        assert_eq!(
            parsed,
            vec![
                TodoEntry {
                    action: TodoAction::Pick,
                    rev_id: a
                },
                TodoEntry {
                    action: TodoAction::Squash,
                    rev_id: b
                },
                TodoEntry {
                    action: TodoAction::Reword,
                    rev_id: c
                },
                TodoEntry {
                    action: TodoAction::Fixup,
                    rev_id: d
                },
                TodoEntry {
                    action: TodoAction::Drop,
                    rev_id: e
                },
            ]
        );
    }

    #[test]
    fn rejects_empty_or_comment_only_plan() {
        let a = fake_rev(b"commit-a");
        let err = parse_todo_plan("  \n# only comments\n\n", &[a]).unwrap_err();
        assert!(matches!(err, CliError::Editor(msg) if msg.contains("empty plan")));
    }

    #[test]
    fn rejects_unknown_action_and_edit_exec() {
        let a = fake_rev(b"commit-a");
        for bad_action in ["edit", "exec", "bogus"] {
            let raw = format!("{bad_action} {} subject\n", rev_prefix(&a));
            let err = parse_todo_plan(&raw, std::slice::from_ref(&a)).unwrap_err();
            assert!(
                err.to_string().contains("unknown or unsupported action"),
                "unexpected error for {bad_action}: {err}"
            );
        }
    }

    #[test]
    fn rejects_duplicate_and_unknown_revisions() {
        let a = fake_rev(b"commit-a");
        let b = fake_rev(b"commit-b");
        let dup_raw = format!("pick {}\npick {}\n", rev_prefix(&a), rev_prefix(&a));
        let err = parse_todo_plan(&dup_raw, &[a.clone(), b.clone()]).unwrap_err();
        assert!(err.to_string().contains("duplicate revision"), "{err}");

        let unk_raw = "pick deadbeef1234 nonexistent\n";
        let err = parse_todo_plan(unk_raw, &[a, b]).unwrap_err();
        assert!(err.to_string().contains("unknown revision"), "{err}");
    }

    #[test]
    fn rejects_first_line_or_post_drop_squash_and_fixup() {
        let a = fake_rev(b"commit-a");
        let b = fake_rev(b"commit-b");
        for action in ["squash", "fixup"] {
            let first = format!("{action} {}\n", rev_prefix(&a));
            let err = parse_todo_plan(&first, &[a.clone(), b.clone()]).unwrap_err();
            assert!(
                err.to_string()
                    .contains("without a preceding pick or reword"),
                "{err}"
            );

            let after_drop = format!("drop {}\n{action} {}\n", rev_prefix(&a), rev_prefix(&b));
            let err = parse_todo_plan(&after_drop, &[a.clone(), b.clone()]).unwrap_err();
            assert!(
                err.to_string()
                    .contains("without a preceding pick or reword"),
                "{err}"
            );
        }
    }
}
