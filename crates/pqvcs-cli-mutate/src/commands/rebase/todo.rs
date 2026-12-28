//! Unified interactive rebase todo template rendering, parsing, and validation.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use pqvcs_cli_engine::commands::rebase_state::TodoStep;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::ChangeId;

use super::super::editor::EditorCommand;
use super::super::integrate::rev_prefix;
use crate::error::CliError;

/// Metadata for one revision in the editable interactive rebase stack.
#[derive(Debug, Clone)]
pub(super) struct StackItem {
    pub(super) rev_id: ObjectId,
    pub(super) description: Vec<u8>,
}

/// Renders the initial oldest-first todo list shown in the user's editor.
pub(super) fn render_todo_template(
    base_id: Option<&ObjectId>,
    items: &[StackItem],
    exec_cmds: &[String],
) -> String {
    let mut out = String::new();
    for item in items {
        let prefix = rev_prefix(&item.rev_id);
        let subject = first_line_subject(&item.description);
        if subject.is_empty() {
            let _ = writeln!(out, "pick {prefix} (no description)");
        } else {
            let _ = writeln!(out, "pick {prefix} {subject}");
        }
        for cmd in exec_cmds {
            let _ = writeln!(out, "exec {cmd}");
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
    spec: &EditorCommand,
    initial_template: &str,
) -> Result<String, CliError> {
    let base_tmp = std::env::temp_dir();
    let mut dir_path = None;
    for _ in 0..16u8 {
        let nonce = ChangeId::random()?.render();
        let candidate = base_tmp.join(format!("ord-rebase-{}-{nonce}", std::process::id()));
        match create_private_dir(&candidate) {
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

#[cfg(unix)]
fn create_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir(path)
}

#[cfg(unix)]
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    file.write_all(bytes).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(not(unix))]
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    file.write_all(bytes).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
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
