//! Todo-list formatting/parsing and `.ord/rebase-state` persistence for
//! interactive rebase (`ord rebase -i` / `--exec` / `--continue` / `--abort`).

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};
use pqvcs_kernel::hash::ObjectId;

use super::integrate::rev_prefix;
use crate::error::CliError;
use crate::repo::Repo;

const REBASE_STATE_FILE: &str = "rebase-state";
const REBASE_STATE_SCHEMA: &str = "pqvcs/rebase-state/v1";

/// One parsed instruction in an interactive rebase todo list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TodoStep {
    Pick(ObjectId),
    Reword(ObjectId),
    Squash(ObjectId),
    Fixup(ObjectId),
    Drop(ObjectId),
    Edit(ObjectId),
    Exec(String),
}

impl TodoStep {
    fn encode_state_line(&self) -> String {
        match self {
            Self::Pick(id) => format!("step=pick {}", id.render()),
            Self::Reword(id) => format!("step=reword {}", id.render()),
            Self::Squash(id) => format!("step=squash {}", id.render()),
            Self::Fixup(id) => format!("step=fixup {}", id.render()),
            Self::Drop(id) => format!("step=drop {}", id.render()),
            Self::Edit(id) => format!("step=edit {}", id.render()),
            Self::Exec(cmd) => format!("step=exec {cmd}"),
        }
    }

    fn decode_state_line(rest: &str) -> Result<Self, CliError> {
        let Some((verb, arg)) = rest.split_once(' ') else {
            return Err(CliError::Integrate(
                "corrupt rebase-state: malformed step line".to_owned(),
            ));
        };
        if verb == "exec" {
            return Ok(Self::Exec(arg.to_owned()));
        }
        let oid = ObjectId::parse(arg)
            .map_err(|_| CliError::Integrate(format!("corrupt rebase-state: invalid OID {arg}")))?;
        match verb {
            "pick" => Ok(Self::Pick(oid)),
            "reword" => Ok(Self::Reword(oid)),
            "squash" => Ok(Self::Squash(oid)),
            "fixup" => Ok(Self::Fixup(oid)),
            "drop" => Ok(Self::Drop(oid)),
            "edit" => Ok(Self::Edit(oid)),
            _ => Err(CliError::Integrate(format!(
                "corrupt rebase-state: unknown verb '{verb}'"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct RebaseState {
    pub(crate) original_view_id: ObjectId,
    pub(crate) current_head: ObjectId,
    pub(crate) had_commit_step: bool,
    pub(crate) trailing_empty_wc: Option<ObjectId>,
    pub(crate) rewritten: HashMap<ObjectId, ObjectId>,
    pub(crate) created: Vec<ObjectId>,
    pub(crate) remaining: VecDeque<TodoStep>,
}

fn state_path(repo: &Repo) -> PathBuf {
    repo.workspace_dir().join(REBASE_STATE_FILE)
}

pub(crate) fn has_rebase_in_progress(repo: &Repo) -> bool {
    state_path(repo).is_file()
}

pub(crate) fn save_state(repo: &Repo, state: &RebaseState) -> Result<(), CliError> {
    let mut out = String::new();
    let _ = writeln!(out, "schema={REBASE_STATE_SCHEMA}");
    let _ = writeln!(out, "original_view={}", state.original_view_id.render());
    let _ = writeln!(out, "current_head={}", state.current_head.render());
    let _ = writeln!(out, "had_commit_step={}", state.had_commit_step);
    if let Some(wc) = &state.trailing_empty_wc {
        let _ = writeln!(out, "trailing_empty_wc={}", wc.render());
    }
    let mut rewritten_pairs: Vec<(&ObjectId, &ObjectId)> = state.rewritten.iter().collect();
    rewritten_pairs.sort_by_key(|a| a.0.render());
    for (old_id, new_id) in rewritten_pairs {
        let _ = writeln!(out, "rewritten={} {}", old_id.render(), new_id.render());
    }
    for id in &state.created {
        let _ = writeln!(out, "created={}", id.render());
    }
    for step in &state.remaining {
        let _ = writeln!(out, "{}", step.encode_state_line());
    }
    let path = state_path(repo);
    atomic_publish_file(&path, out.as_bytes(), AtomicPublishOptions::default()).map_err(|source| {
        CliError::Io {
            path,
            source: source.into(),
        }
    })
}

pub(crate) fn load_state(repo: &Repo) -> Result<RebaseState, CliError> {
    let path = state_path(repo);
    let raw = fs::read_to_string(&path).map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            CliError::Integrate("no interactive rebase in progress".to_owned())
        } else {
            CliError::Io {
                path: path.clone(),
                source,
            }
        }
    })?;
    let mut schema_ok = false;
    let mut original_view_id = None;
    let mut current_head = None;
    let mut had_commit_step = false;
    let mut trailing_empty_wc = None;
    let mut rewritten = HashMap::new();
    let mut created = Vec::new();
    let mut remaining = VecDeque::new();

    for line in raw.lines() {
        if line.is_empty() {
            continue;
        }
        if let Some(val) = line.strip_prefix("schema=") {
            if val != REBASE_STATE_SCHEMA {
                return Err(CliError::Integrate(format!(
                    "unsupported rebase-state schema '{val}'"
                )));
            }
            schema_ok = true;
        } else if let Some(val) = line.strip_prefix("original_view=") {
            original_view_id = Some(ObjectId::parse(val).map_err(|_| {
                CliError::Integrate("corrupt rebase-state: invalid original_view".to_owned())
            })?);
        } else if let Some(val) = line.strip_prefix("current_head=") {
            current_head = Some(ObjectId::parse(val).map_err(|_| {
                CliError::Integrate("corrupt rebase-state: invalid current_head".to_owned())
            })?);
        } else if let Some(val) = line.strip_prefix("had_commit_step=") {
            had_commit_step = val == "true";
        } else if let Some(val) = line.strip_prefix("trailing_empty_wc=") {
            trailing_empty_wc = Some(ObjectId::parse(val).map_err(|_| {
                CliError::Integrate("corrupt rebase-state: invalid trailing_empty_wc".to_owned())
            })?);
        } else if let Some(val) = line.strip_prefix("rewritten=") {
            let Some((old_s, new_s)) = val.split_once(' ') else {
                return Err(CliError::Integrate(
                    "corrupt rebase-state: malformed rewritten entry".to_owned(),
                ));
            };
            let old_id = ObjectId::parse(old_s).map_err(|_| {
                CliError::Integrate("corrupt rebase-state: invalid rewritten old OID".to_owned())
            })?;
            let new_id = ObjectId::parse(new_s).map_err(|_| {
                CliError::Integrate("corrupt rebase-state: invalid rewritten new OID".to_owned())
            })?;
            rewritten.insert(old_id, new_id);
        } else if let Some(val) = line.strip_prefix("created=") {
            created.push(ObjectId::parse(val).map_err(|_| {
                CliError::Integrate("corrupt rebase-state: invalid created OID".to_owned())
            })?);
        } else if let Some(val) = line.strip_prefix("step=") {
            remaining.push_back(TodoStep::decode_state_line(val)?);
        }
    }

    if !schema_ok {
        return Err(CliError::Integrate(
            "corrupt rebase-state: missing schema header".to_owned(),
        ));
    }
    Ok(RebaseState {
        original_view_id: original_view_id.ok_or_else(|| {
            CliError::Integrate("corrupt rebase-state: missing original_view".to_owned())
        })?,
        current_head: current_head.ok_or_else(|| {
            CliError::Integrate("corrupt rebase-state: missing current_head".to_owned())
        })?,
        had_commit_step,
        trailing_empty_wc,
        rewritten,
        created,
        remaining,
    })
}

pub(crate) fn remove_state(repo: &Repo) -> Result<(), CliError> {
    let path = state_path(repo);
    match fs::remove_file(&path) {
        Ok(()) => crate::repo::flush_dir(repo.workspace_dir()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CliError::Io { path, source }),
    }
}

/// Formats the initial todo list shown in `$EDITOR` for `ord rebase -i`.
pub(crate) fn format_todo_list(commits: &[(ObjectId, String)], exec_cmds: &[String]) -> String {
    let mut out = String::new();
    for (oid, summary) in commits {
        let short = rev_prefix(oid);
        if summary.is_empty() {
            let _ = writeln!(out, "pick {short}");
        } else {
            let _ = writeln!(out, "pick {short} {summary}");
        }
        for cmd in exec_cmds {
            let _ = writeln!(out, "exec {cmd}");
        }
    }
    out.push_str(
        "\n\
         # Interactive rebase todo list:\n\
         # Commands:\n\
         #   p, pick <rev>   = use commit\n\
         #   r, reword <rev> = use commit, but edit the commit message\n\
         #   e, edit <rev>   = use commit, but stop for amending\n\
         #   s, squash <rev> = use commit, but meld into previous commit\n\
         #   f, fixup <rev>  = like squash, but discard this commit's message\n\
         #   d, drop <rev>   = remove commit\n\
         #   x, exec <cmd>   = run shell command after the preceding commit\n\
         #\n\
         # Lines starting with '#' are ignored. An empty todo list aborts the rebase.\n",
    );
    out
}

/// Parses an edited todo list, resolving short OID prefixes against `known`.
pub(crate) fn parse_todo_list(raw: &str, known: &[ObjectId]) -> Result<Vec<TodoStep>, CliError> {
    let mut steps = Vec::new();
    for (line_no, raw_line) in raw.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let verb = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("").trim();
        match verb {
            "x" | "exec" => {
                if rest.is_empty() {
                    return Err(CliError::Integrate(format!(
                        "rebase todo line {}: 'exec' requires a command",
                        line_no.saturating_add(1)
                    )));
                }
                steps.push(TodoStep::Exec(rest.to_owned()));
            }
            "p" | "pick" | "r" | "reword" | "s" | "squash" | "f" | "fixup" | "d" | "drop" | "e"
            | "edit" => {
                let rev_token = rest.split_whitespace().next().unwrap_or("");
                if rev_token.is_empty() {
                    return Err(CliError::Integrate(format!(
                        "rebase todo line {}: '{verb}' requires a revision",
                        line_no.saturating_add(1)
                    )));
                }
                let oid = resolve_todo_oid(rev_token, known, line_no)?;
                let step = match verb {
                    "p" | "pick" => TodoStep::Pick(oid),
                    "r" | "reword" => TodoStep::Reword(oid),
                    "s" | "squash" => TodoStep::Squash(oid),
                    "f" | "fixup" => TodoStep::Fixup(oid),
                    "d" | "drop" => TodoStep::Drop(oid),
                    "e" | "edit" => TodoStep::Edit(oid),
                    _ => unreachable!(),
                };
                steps.push(step);
            }
            other => {
                return Err(CliError::Integrate(format!(
                    "rebase todo line {}: unknown command '{other}'",
                    line_no.saturating_add(1)
                )));
            }
        }
    }
    Ok(steps)
}

fn resolve_todo_oid(token: &str, known: &[ObjectId], line_no: usize) -> Result<ObjectId, CliError> {
    if let Ok(full) = ObjectId::parse(token) {
        return Ok(full);
    }
    let needle = token.to_ascii_lowercase();
    let matches: Vec<&ObjectId> = known
        .iter()
        .filter(|oid| {
            let rendered = oid.render();
            let digest = hex::encode(oid.digest());
            rendered.starts_with(&needle) || digest.starts_with(&needle)
        })
        .collect();
    match matches.as_slice() {
        [only] => Ok((*only).clone()),
        [] => Err(CliError::Integrate(format!(
            "rebase todo line {}: unknown revision '{token}'",
            line_no.saturating_add(1)
        ))),
        _ => Err(CliError::Integrate(format!(
            "rebase todo line {}: ambiguous revision prefix '{token}'",
            line_no.saturating_add(1)
        ))),
    }
}
