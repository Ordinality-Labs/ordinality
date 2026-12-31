//! Unified interactive rebase todo template rendering, parsing, and validation.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::private_fs;
use pqvcs_cli_engine::commands::rebase_state::TodoStep;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::ChangeId;

use super::super::editor::InteractiveEditor;
use super::super::integrate::rev_prefix;
use crate::error::CliError;

/// Metadata for one revision in the editable interactive rebase stack.
#[derive(Debug, Clone)]
pub(super) struct StackItem {
    pub(super) rev_id: ObjectId,
    pub(super) description: Vec<u8>,
}

/// Planned verb emitted by the deterministic autosquash planner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PlannedVerb {
    Pick,
    Fixup,
    Squash,
}

impl PlannedVerb {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pick => "pick",
            Self::Fixup => "fixup",
            Self::Squash => "squash",
        }
    }
}

/// One planned entry produced by [`plan_todo_items`].
#[derive(Debug, Clone)]
pub(super) struct PlannedItem<'a> {
    pub(super) verb: PlannedVerb,
    pub(super) item: &'a StackItem,
}

fn parse_autosquash_directive(subject: &str) -> Option<(PlannedVerb, &str)> {
    if let Some(rest) = subject.strip_prefix("fixup! ") {
        let target = rest.trim();
        if !target.is_empty() {
            return Some((PlannedVerb::Fixup, target));
        }
    } else if let Some(rest) = subject.strip_prefix("squash! ") {
        let target = rest.trim();
        if !target.is_empty() {
            return Some((PlannedVerb::Squash, target));
        }
    }
    None
}

/// Computes the deterministic todo plan for `items` (oldest-first).
///
/// When `autosquash` is `true`, each `fixup! <target>` or `squash! <target>`
/// revision is matched against the earliest preceding non-fixup revision in
/// `items` (exact subject match first, then unique prefix match), moved
/// immediately after its target (and any earlier fixup/squash revisions for
/// that target), and marked `fixup` or `squash`. Unmatched revisions stay in
/// place as `pick`.
pub(super) fn plan_todo_items(items: &[StackItem], autosquash: bool) -> Vec<PlannedItem<'_>> {
    if !autosquash || items.is_empty() {
        return items
            .iter()
            .map(|item| PlannedItem {
                verb: PlannedVerb::Pick,
                item,
            })
            .collect();
    }

    let subjects: Vec<String> = items
        .iter()
        .map(|item| first_line_subject(&item.description))
        .collect();
    let directives: Vec<Option<(PlannedVerb, &str)>> = subjects
        .iter()
        .map(|s| parse_autosquash_directive(s))
        .collect();

    let mut attached: Vec<Vec<(PlannedVerb, usize)>> = vec![Vec::new(); items.len()];
    let mut moved = vec![false; items.len()];

    for (i, directive) in directives.iter().enumerate() {
        let Some((verb, target)) = *directive else {
            continue;
        };
        let is_non_fixup = |j: usize| directives.get(j).is_some_and(Option::is_none);
        let exact = (0..i)
            .find(|&j| is_non_fixup(j) && subjects.get(j).is_some_and(|s| s.as_str() == target));
        let matched_target = exact.or_else(|| {
            let mut prefix_matches = (0..i).filter(|&j| {
                is_non_fixup(j) && subjects.get(j).is_some_and(|s| s.starts_with(target))
            });
            let first = prefix_matches.next()?;
            if prefix_matches.next().is_some() {
                None
            } else {
                Some(first)
            }
        });

        if let Some(target_idx) = matched_target {
            if let Some(slot) = attached.get_mut(target_idx) {
                slot.push((verb, i));
            }
            if let Some(flag) = moved.get_mut(i) {
                *flag = true;
            }
        }
    }

    let mut planned = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        if moved.get(i).copied().unwrap_or(false) {
            continue;
        }
        planned.push(PlannedItem {
            verb: PlannedVerb::Pick,
            item,
        });
        if let Some(children) = attached.get(i) {
            for &(verb, child_idx) in children {
                if let Some(child_item) = items.get(child_idx) {
                    planned.push(PlannedItem {
                        verb,
                        item: child_item,
                    });
                }
            }
        }
    }
    planned
}

/// Strips a leading `squash! <subject>` header line from `desc`, returning any
/// remaining body text trimmed of leading/trailing blank lines.
pub(super) fn strip_squash_header(desc: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(desc);
    let mut lines = text.splitn(2, '\n');
    let first = lines.next().unwrap_or_default().trim();
    if first.starts_with("squash! ") || first == "squash!" {
        let rest = lines.next().unwrap_or_default();
        let body = rest.trim_matches(['\r', '\n']);
        if body.trim().is_empty() {
            Vec::new()
        } else {
            body.as_bytes().to_vec()
        }
    } else {
        text.trim_matches(['\r', '\n']).as_bytes().to_vec()
    }
}

pub(super) fn join_descriptions(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b"\n\n");
        }
        out.extend_from_slice(part);
    }
    out
}

pub(super) fn reword_message_template(existing: &[u8], rev_id: &ObjectId) -> String {
    let text = String::from_utf8_lossy(existing);
    let mut out = String::new();
    out.push_str(&text);
    if !text.ends_with('\n') && !text.is_empty() {
        out.push('\n');
    }
    out.push_str(&format!(
        "\n# Rewording revision {}.\n\
         # Lines starting with '#' will be ignored, and an empty message aborts.\n",
        rev_prefix(rev_id),
    ));
    out
}

pub(super) fn squash_message_template(combined: &[u8], count: usize) -> String {
    let text = String::from_utf8_lossy(combined);
    let mut out = String::new();
    out.push_str(&text);
    if !text.ends_with('\n') && !text.is_empty() {
        out.push('\n');
    }
    out.push_str(&format!(
        "\n# This is a combination of {count} revisions.\n\
         # Lines starting with '#' will be ignored, and an empty message aborts.\n"
    ));
    out
}

pub(super) fn combine_autosquash_descriptions(
    head_desc: &[u8],
    squash_revs: &[&ObjectId],
    desc_by_rev: &HashMap<ObjectId, Vec<u8>>,
) -> Vec<u8> {
    let mut owned_parts: Vec<Vec<u8>> = Vec::new();
    if !head_desc.is_empty() {
        owned_parts.push(head_desc.to_vec());
    }
    for rev in squash_revs {
        if let Some(d) = desc_by_rev.get(*rev) {
            let body = strip_squash_header(d);
            if !body.is_empty() {
                owned_parts.push(body);
            }
        }
    }
    let part_refs: Vec<&[u8]> = owned_parts.iter().map(Vec::as_slice).collect();
    join_descriptions(&part_refs)
}

/// Renders the initial oldest-first todo list shown in the user's editor.
pub(super) fn render_todo_template(
    base_id: Option<&ObjectId>,
    items: &[StackItem],
    exec_cmds: &[String],
    autosquash: bool,
) -> String {
    let planned = plan_todo_items(items, autosquash);
    let mut out = String::new();
    for (idx, entry) in planned.iter().enumerate() {
        let prefix = rev_prefix(&entry.item.rev_id);
        let subject = first_line_subject(&entry.item.description);
        let verb = entry.verb.as_str();
        if subject.is_empty() {
            let _ = writeln!(out, "{verb} {prefix} (no description)");
        } else {
            let _ = writeln!(out, "{verb} {prefix} {subject}");
        }
        let next_folds_into_this = planned
            .get(idx.saturating_add(1))
            .is_some_and(|next| matches!(next.verb, PlannedVerb::Fixup | PlannedVerb::Squash));
        if !next_folds_into_this {
            for cmd in exec_cmds {
                let _ = writeln!(out, "exec {cmd}");
            }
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
         # e, edit <rev>   = use revision, but stop for amending\n\
         # s, squash <rev> = use revision, but meld into previous revision (edit message)\n\
         # f, fixup <rev>  = like \"squash\", but discard this revision's message\n\
         # d, drop <rev>   = remove revision\n\
         # x, exec <cmd>   = run shell command after the preceding revision\n\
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
/// Supports all 7 verbs (`pick`, `reword`, `edit`, `squash`, `fixup`, `drop`,
/// `exec`) and their single-letter shorthands (`p`, `r`, `e`, `s`, `f`, `d`,
/// `x`). Rejects empty plans, unknown/unsupported actions, missing/invalid/
/// ambiguous revision IDs, duplicate revisions, empty `exec` commands, and
/// `squash`/`fixup` without a preceding `pick`, `reword`, or `edit`.
pub(super) fn parse_todo_plan(
    raw: &str,
    allowed_revs: &[ObjectId],
) -> Result<Vec<TodoStep>, CliError> {
    let hex_by_rev: Vec<(ObjectId, String, String)> = allowed_revs
        .iter()
        .map(|id| (id.clone(), hex::encode(id.digest()), id.render()))
        .collect();

    let mut steps: Vec<TodoStep> = Vec::new();
    let mut seen_line: HashMap<ObjectId, usize> = HashMap::new();
    let mut has_target = false;

    for (idx, raw_line) in raw.lines().enumerate() {
        let line_no = idx.saturating_add(1);
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let action_tok = parts.next().unwrap_or_default();
        let rest = parts.next().unwrap_or_default().trim();

        if matches!(action_tok, "x" | "exec") {
            if rest.is_empty() {
                return Err(CliError::Integrate(format!(
                    "invalid rebase plan at line {line_no}: 'exec' requires a shell command"
                )));
            }
            steps.push(TodoStep::Exec(rest.to_owned()));
            continue;
        }

        let canonical_verb = match action_tok {
            "pick" | "p" => "pick",
            "reword" | "r" => "reword",
            "edit" | "e" => "edit",
            "squash" | "s" => "squash",
            "fixup" | "f" => "fixup",
            "drop" | "d" => "drop",
            _ => {
                return Err(CliError::Integrate(format!(
                    "invalid rebase plan at line {line_no}: unknown or unsupported action '{action_tok}' (expected pick, reword, edit, squash, fixup, drop, or exec)"
                )));
            }
        };

        let Some(rev_tok) = rest.split_whitespace().next() else {
            return Err(CliError::Integrate(format!(
                "invalid rebase plan at line {line_no}: missing revision ID for action '{canonical_verb}'"
            )));
        };

        let rev_id = resolve_plan_revision(rev_tok, &hex_by_rev, line_no)?;

        if let Some(prev_line) = seen_line.insert(rev_id.clone(), line_no) {
            return Err(CliError::Integrate(format!(
                "invalid rebase plan at line {line_no}: duplicate revision '{rev_tok}' (already listed on line {prev_line})"
            )));
        }

        let step = match canonical_verb {
            "pick" => {
                has_target = true;
                TodoStep::Pick(rev_id)
            }
            "reword" => {
                has_target = true;
                TodoStep::Reword(rev_id)
            }
            "edit" => {
                has_target = true;
                TodoStep::Edit(rev_id)
            }
            "squash" => {
                if !has_target {
                    return Err(CliError::Integrate(format!(
                        "invalid rebase plan at line {line_no}: cannot squash or fixup without a previous commit in the todo list ('squash' on '{rev_tok}' without a preceding pick or reword/edit)"
                    )));
                }
                TodoStep::Squash(rev_id)
            }
            "fixup" => {
                if !has_target {
                    return Err(CliError::Integrate(format!(
                        "invalid rebase plan at line {line_no}: cannot squash or fixup without a previous commit in the todo list ('fixup' on '{rev_tok}' without a preceding pick or reword/edit)"
                    )));
                }
                TodoStep::Fixup(rev_id)
            }
            "drop" => TodoStep::Drop(rev_id),
            _ => unreachable!(),
        };

        steps.push(step);
    }

    if steps.is_empty() {
        return Err(CliError::Editor(
            "aborting interactive rebase due to empty plan".to_owned(),
        ));
    }

    Ok(steps)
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

struct TempTodoDir(PathBuf);

impl Drop for TempTodoDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn edit_todo_file(
    spec: &InteractiveEditor,
    initial_template: &str,
) -> Result<String, CliError> {
    let spec = spec.command();
    let base_tmp = std::env::temp_dir();
    let mut dir_path = None;
    for _ in 0..16u8 {
        let nonce = ChangeId::random()?.render();
        let candidate = base_tmp.join(format!("ord-rebase-{}-{nonce}", std::process::id()));
        match private_fs::create_private_dir(&candidate) {
            Ok(()) => {
                dir_path = Some(candidate);
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(CliError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    }
    let tmp = TempTodoDir(dir_path.ok_or_else(|| {
        CliError::Editor("could not create a unique temporary directory for editor".to_owned())
    })?);
    let todo_path = tmp.0.join("ORD_REBASE_TODO");
    write_private_file(&todo_path, initial_template.as_bytes())?;

    let mut cmd =
        pqvcs_cli_core::executable::command_for_script(&spec.program, None).map_err(|source| {
            CliError::Editor(format!(
                "failed to launch editor '{}': {source}",
                crate::display::escape(spec.program.as_encoded_bytes())
            ))
        })?;
    cmd.args(&spec.args).arg(&todo_path);

    let status = cmd.status().map_err(|source| {
        CliError::Editor(format!(
            "failed to launch editor '{}': {source}",
            crate::display::escape(spec.program.as_encoded_bytes())
        ))
    })?;
    if !status.success() {
        let detail = match status.code() {
            Some(code) => format!("exit status {code}"),
            None => "terminated by signal".to_owned(),
        };
        return Err(CliError::Editor(format!(
            "editor '{}' failed ({detail}); aborting",
            crate::display::escape(spec.program.as_encoded_bytes())
        )));
    }
    fs::read_to_string(&todo_path).map_err(|source| CliError::Io {
        path: todo_path,
        source,
    })
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    private_fs::write_private_file(path, bytes).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::{parse_todo_plan, rev_prefix, CliError, ObjectId, TodoStep};
    use pqvcs_kernel::hash::HashAlgorithm;

    fn fake_rev(label: &[u8]) -> ObjectId {
        ObjectId::of_encoded(HashAlgorithm::Sha384, label)
    }

    #[test]
    fn parse_valid_plan_with_all_seven_verbs_and_shorthands() {
        let a = fake_rev(b"commit-a");
        let b = fake_rev(b"commit-b");
        let c = fake_rev(b"commit-c");
        let d = fake_rev(b"commit-d");
        let e = fake_rev(b"commit-e");
        let f = fake_rev(b"commit-f");
        let raw = format!(
            "# header comment\n\n\
             p {} first\n\
             x cargo test --quiet\n\
             s {} fold with msg\n\
             r {} edit msg\n\
             f {} fold no msg\n\
             e {} stop to amend\n\
             d {} remove me\n",
            rev_prefix(&a),
            rev_prefix(&b),
            rev_prefix(&c),
            rev_prefix(&d),
            rev_prefix(&e),
            rev_prefix(&f),
        );
        let parsed = parse_todo_plan(
            &raw,
            &[
                a.clone(),
                b.clone(),
                c.clone(),
                d.clone(),
                e.clone(),
                f.clone(),
            ],
        )
        .unwrap();
        assert_eq!(
            parsed,
            vec![
                TodoStep::Pick(a),
                TodoStep::Exec("cargo test --quiet".to_owned()),
                TodoStep::Squash(b),
                TodoStep::Reword(c),
                TodoStep::Fixup(d),
                TodoStep::Edit(e),
                TodoStep::Drop(f),
            ]
        );
    }

    #[test]
    fn rejects_empty_unknown_duplicate_and_leading_squash_or_fixup() {
        let a = fake_rev(b"commit-a");
        let b = fake_rev(b"commit-b");
        let err = parse_todo_plan("  \n# only comments\n\n", std::slice::from_ref(&a)).unwrap_err();
        assert!(matches!(err, CliError::Editor(msg) if msg.contains("empty plan")));

        let bad_act = format!("bogus {} subject\n", rev_prefix(&a));
        let err = parse_todo_plan(&bad_act, std::slice::from_ref(&a)).unwrap_err();
        assert!(err.to_string().contains("unknown or unsupported action"));

        let empty_exec = "exec   \n";
        let err = parse_todo_plan(empty_exec, std::slice::from_ref(&a)).unwrap_err();
        assert!(err.to_string().contains("requires a shell command"));

        let dup_raw = format!("pick {}\npick {}\n", rev_prefix(&a), rev_prefix(&a));
        let err = parse_todo_plan(&dup_raw, &[a.clone(), b.clone()]).unwrap_err();
        assert!(err.to_string().contains("duplicate revision"), "{err}");

        let unk_raw = "pick deadbeef1234 nonexistent\n";
        let err = parse_todo_plan(unk_raw, &[a.clone(), b.clone()]).unwrap_err();
        assert!(err.to_string().contains("unknown revision"), "{err}");

        for action in ["squash", "fixup"] {
            let first = format!("{action} {}\n", rev_prefix(&a));
            let err = parse_todo_plan(&first, &[a.clone(), b.clone()]).unwrap_err();
            assert!(
                err.to_string()
                    .contains("cannot squash or fixup without a previous commit"),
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
