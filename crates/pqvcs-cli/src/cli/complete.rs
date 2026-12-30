//! Native dynamic shell completion engine backed by `clap_complete` and
//! strictly read-only, non-blocking repository queries.

use std::collections::{HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::path::Path;

use clap::Command as ClapCommand;
use clap_complete::engine::{ArgValueCompleter, CompletionCandidate};
use clap_complete::CompleteEnv;
use pqvcs_cli_agent::commands::agent::{read_run_checkpoints, CheckpointEntry};
use pqvcs_cli_core::helpers::{load_change_from_store, load_view};
use pqvcs_cli_core::keys::AGENT_RUN_VAR;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::prefs::PrefKey;
use pqvcs_cli_core::repo::{LockProbeStatus, Repo};
use pqvcs_cli_engine::commands::log_helpers::type_name as op_type_name;
use pqvcs_cli_inspect::commands::config::storage_key_catalog;
use pqvcs_cli_runtime::term::{CHANGE_PREFIX, HEX_PREFIX, RUN_PREFIX};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

mod in_process;
mod scope;
mod templates;

use self::in_process::completion_cwd;
pub(super) use self::in_process::try_handle_env_completion_in_process;
pub(super) use self::scope::{build_completion_command, classify_completion_scope};
#[cfg(test)]
pub(super) use self::scope::{build_shallow_completion_command, CompletionScope};
use self::templates::complete_templates;
#[cfg(test)]
pub(super) use self::templates::complete_templates_in_dir;

/// Maximum number of recent revisions traversed during revision completion so
/// large repositories stay bounded and responsive.
pub(crate) const MAX_RECENT_REVISIONS: usize = 32;

/// Maximum number of recent operations returned during operation-ID completion.
pub(crate) const MAX_RECENT_OPS: usize = 32;

/// Maximum number of trailing operation log entries scanned for operation-ID completion.
const MAX_RECENT_OP_SCAN: usize = 4096;

/// Maximum number of recent agent runs returned during run-ID completion.
pub(crate) const MAX_RECENT_RUNS: usize = 32;

/// Maximum number of trailing operation log entries scanned for run-ID completion.
const MAX_RECENT_RUN_OPS: usize = 4096;

/// Maximum number of local checkpoints returned during checkpoint completion.
pub(crate) const MAX_RECENT_CHECKPOINTS: usize = 32;

/// Maximum character length of a revision description shown in completion help.
const MAX_HELP_DESC_CHARS: usize = 48;

/// Handles a dynamic shell completion invocation when `COMPLETE` is set in the
/// environment, before alias expansion or normal command dispatch.
///
/// Returns `true` if the process was invoked for shell completion (in which
/// case the caller should exit cleanly with status 0 and no stderr output).
pub(super) fn try_handle_env_completion() -> bool {
    let Some(val) = std::env::var_os("COMPLETE") else {
        return false;
    };
    if val.is_empty() || val == OsStr::new("0") {
        return false;
    }
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    let complete_index = std::env::var_os("_CLAP_COMPLETE_INDEX");
    let scope = classify_completion_scope(&raw_args, &val, complete_index.as_deref());
    let current_dir = std::env::current_dir().ok();
    let _ = CompleteEnv::with_factory(|| build_completion_command(scope))
        .bin("ord")
        .try_complete(raw_args, current_dir.as_deref());
    true
}

fn with_arg_completer(cmd: ClapCommand, arg_id: &str, completer: ArgValueCompleter) -> ClapCommand {
    cmd.mut_args(|arg| {
        if arg.get_id() == arg_id {
            arg.add(completer.clone())
        } else {
            arg
        }
    })
}

fn with_args_completer(
    cmd: ClapCommand,
    arg_ids: &[&str],
    completer: ArgValueCompleter,
) -> ClapCommand {
    cmd.mut_args(|arg| {
        if arg_ids.iter().any(|&id| arg.get_id() == id) {
            arg.add(completer.clone())
        } else {
            arg
        }
    })
}

/// Attaches dynamic [`ArgValueCompleter`] hooks to `ord`'s subcommand arguments in place.
pub(super) fn attach_completers(cmd: ClapCommand) -> ClapCommand {
    cmd.mut_subcommands(|sub| match sub.get_name() {
        "switch" => {
            let sub = with_arg_completer(sub, "target", ArgValueCompleter::new(complete_branches));
            with_arg_completer(sub, "revision", ArgValueCompleter::new(complete_revisions))
        }
        "branch" => sub.mut_subcommands(|nested| match nested.get_name() {
            "delete" => {
                with_arg_completer(nested, "name", ArgValueCompleter::new(complete_branches))
            }
            "set" => {
                let nested =
                    with_arg_completer(nested, "name", ArgValueCompleter::new(complete_branches));
                with_arg_completer(
                    nested,
                    "revision",
                    ArgValueCompleter::new(complete_revisions),
                )
            }
            "create" => with_arg_completer(
                nested,
                "revision",
                ArgValueCompleter::new(complete_revisions),
            ),
            _ => nested,
        }),
        "tag" => sub.mut_subcommands(|nested| match nested.get_name() {
            "delete" => with_arg_completer(nested, "name", ArgValueCompleter::new(complete_tags)),
            "set" => {
                let nested =
                    with_arg_completer(nested, "name", ArgValueCompleter::new(complete_tags));
                with_arg_completer(
                    nested,
                    "revision",
                    ArgValueCompleter::new(complete_revisions),
                )
            }
            _ => nested,
        }),
        "edit" => with_arg_completer(sub, "target", ArgValueCompleter::new(complete_revisions)),
        "show" | "evolog" | "describe" | "split" => {
            with_arg_completer(sub, "revision", ArgValueCompleter::new(complete_revisions))
        }
        "log" => {
            let sub =
                with_arg_completer(sub, "revision", ArgValueCompleter::new(complete_revisions));
            with_arg_completer(sub, "template", ArgValueCompleter::new(complete_templates))
        }
        "diff" => with_args_completer(
            sub,
            &["revision", "from", "to"],
            ArgValueCompleter::new(complete_revisions),
        ),
        "rebase" => with_args_completer(
            sub,
            &[
                "revision",
                "source",
                "branch",
                "destination",
                "insert_after",
                "insert_before",
                "base",
            ],
            ArgValueCompleter::new(complete_revisions),
        ),
        "squash" => with_args_completer(
            sub,
            &["revision", "from", "into"],
            ArgValueCompleter::new(complete_revisions),
        ),
        "merge" | "abandon" | "cherry-pick" | "revert" => {
            with_arg_completer(sub, "revisions", ArgValueCompleter::new(complete_revisions))
        }
        "duplicate" => with_args_completer(
            sub,
            &["revisions", "destination"],
            ArgValueCompleter::new(complete_revisions),
        ),
        "undo" => {
            let sub = with_arg_completer(sub, "op", ArgValueCompleter::new(complete_ops));
            let sub = with_arg_completer(sub, "run", ArgValueCompleter::new(complete_runs));
            with_arg_completer(sub, "revision", ArgValueCompleter::new(complete_revisions))
        }
        "op" => sub.mut_subcommands(|nested| match nested.get_name() {
            "show" | "restore" => {
                with_arg_completer(nested, "op", ArgValueCompleter::new(complete_ops))
            }
            "diff" => with_args_completer(
                nested,
                &["from", "to"],
                ArgValueCompleter::new(complete_ops),
            ),
            _ => nested,
        }),
        "agent" => {
            let runs = ArgValueCompleter::new(complete_runs);
            let sub = with_arg_completer(sub, "base", ArgValueCompleter::new(complete_revisions));
            sub.mut_subcommands(|nested| match nested.get_name() {
                "show" | "diff" | "review" | "close" => {
                    with_arg_completer(nested, "run", runs.clone())
                }
                "compare" | "watch" => with_arg_completer(nested, "runs", runs.clone()),
                "promote" => with_args_completer(nested, &["run", "discard"], runs.clone()),
                "rollback" => {
                    let nested = with_arg_completer(nested, "run", runs.clone());
                    with_arg_completer(nested, "name", ArgValueCompleter::new(complete_checkpoints))
                }
                "checkpoint" => nested.mut_subcommands(|leaf| match leaf.get_name() {
                    "list" => with_arg_completer(leaf, "run", runs.clone()),
                    _ => leaf,
                }),
                _ => nested,
            })
        }
        "blame" => with_args_completer(
            sub,
            &["revision", "ignore_revs"],
            ArgValueCompleter::new(complete_revisions),
        ),
        "file" => sub.mut_subcommands(|nested| match nested.get_name() {
            "annotate" => with_args_completer(
                nested,
                &["revision", "ignore_revs"],
                ArgValueCompleter::new(complete_revisions),
            ),
            "show" | "list" | "search" => with_arg_completer(
                nested,
                "revision",
                ArgValueCompleter::new(complete_revisions),
            ),
            _ => nested,
        }),
        "restore" => with_arg_completer(sub, "from", ArgValueCompleter::new(complete_revisions)),
        "resolve" | "who" => {
            with_arg_completer(sub, "revision", ArgValueCompleter::new(complete_revisions))
        }
        "range-diff" => with_args_completer(
            sub,
            &["revision", "specs"],
            ArgValueCompleter::new(complete_revisions),
        ),
        "bisect" => sub.mut_subcommands(|nested| match nested.get_name() {
            "start" => with_args_completer(
                nested,
                &["bad", "good"],
                ArgValueCompleter::new(complete_revisions),
            ),
            "good" | "bad" => with_arg_completer(
                nested,
                "revision",
                ArgValueCompleter::new(complete_revisions),
            ),
            "skip" => with_arg_completer(
                nested,
                "revisions",
                ArgValueCompleter::new(complete_revisions),
            ),
            _ => nested,
        }),
        "absorb" => with_args_completer(
            sub,
            &["from", "into"],
            ArgValueCompleter::new(complete_revisions),
        ),
        "provenance" => {
            with_arg_completer(sub, "revset", ArgValueCompleter::new(complete_revisions))
        }
        "workspace" => sub.mut_subcommands(|nested| match nested.get_name() {
            "add" => with_arg_completer(
                nested,
                "revision",
                ArgValueCompleter::new(complete_revisions),
            ),
            "forget" | "root" | "remove" => {
                with_arg_completer(nested, "name", ArgValueCompleter::new(complete_workspaces))
            }
            "rename" => with_arg_completer(
                nested,
                "old_name",
                ArgValueCompleter::new(complete_workspaces),
            ),
            _ => nested,
        }),
        "config" => sub.mut_subcommands(|nested| match nested.get_name() {
            "get" | "set" | "unset" => {
                with_arg_completer(nested, "key", ArgValueCompleter::new(complete_config_keys))
            }
            _ => nested,
        }),
        "stash" => sub.mut_subcommands(|nested| match nested.get_name() {
            "show" | "apply" | "pop" | "drop" => {
                with_arg_completer(nested, "stash", ArgValueCompleter::new(complete_stashes))
            }
            _ => nested,
        }),
        "shelve" => sub.mut_subcommands(|nested| match nested.get_name() {
            "show" | "apply" | "pop" | "drop" => {
                with_arg_completer(nested, "name", ArgValueCompleter::new(complete_stashes))
            }
            _ => nested,
        }),
        _ => sub,
    })
}

/// Opens the repository nearest to `cwd` in strictly read-only, non-blocking
/// mode and loads the current [`View`].
///
/// Returns `None` silently when outside a repository, when `.ord/lock` is
/// missing or held by an active writer, or when any read fails.
fn open_view_read_only_nonblocking(cwd: &Path) -> Option<(Repo, View)> {
    let (repo, lock_status) = Repo::open_read_only_nonblocking(cwd).ok()?;
    if lock_status != LockProbeStatus::Available {
        return None;
    }
    let (idx, _report) = OpIndex::open_read_only(&repo).ok()?;
    let view_id = idx.current_view()?;
    let view = load_view(repo.store(), view_id).ok()?;
    Some((repo, view))
}

fn hex_prefix(bytes: &[u8], len: usize) -> String {
    let encoded = hex::encode(bytes);
    encoded.get(..len).unwrap_or(&encoded).to_owned()
}

fn summarize_description(bytes: &[u8]) -> Option<String> {
    let first_line = bytes.split(|&b| b == b'\n' || b == b'\r').next()?;
    let trimmed = first_line.trim_ascii();
    if trimmed.is_empty() {
        return None;
    }
    let escaped = crate::display::escape(trimmed);
    let mut chars = escaped.chars();
    let mut out = String::new();
    for _ in 0..MAX_HELP_DESC_CHARS {
        let Some(ch) = chars.next() else {
            return Some(out);
        };
        out.push(ch);
    }
    if chars.next().is_some() {
        out.push_str("...");
    }
    Some(out)
}

fn describe_target(repo: &Repo, rev_id: &ObjectId, kind: &str) -> String {
    if let Ok(change) = load_change_from_store(repo.store(), rev_id) {
        let rendered = change.id.render();
        let ch_prefix = rendered.get(..CHANGE_PREFIX).unwrap_or(&rendered);
        match summarize_description(&change.description) {
            Some(desc) => format!("{kind} ({ch_prefix}): {desc}"),
            None => format!("{kind} ({ch_prefix})"),
        }
    } else {
        let rev_hex = hex_prefix(rev_id.digest(), HEX_PREFIX);
        format!("{kind} ({rev_hex})")
    }
}

/// Completes local branch names from the current repository view.
fn complete_branches(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(cwd) = completion_cwd() else {
        return Vec::new();
    };
    complete_branches_in_dir(&cwd, current)
}

pub(crate) fn complete_branches_in_dir(cwd: &Path, current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let Some((repo, view)) = open_view_read_only_nonblocking(cwd) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (name_bytes, rev_id) in view.branches() {
        let Ok(name) = std::str::from_utf8(name_bytes) else {
            continue;
        };
        if !name.starts_with(prefix) {
            continue;
        }
        let help = describe_target(&repo, rev_id, "branch");
        out.push(CompletionCandidate::new(name).help(Some(help.into())));
    }
    out
}

/// Completes lightweight tag names from the current repository view.
fn complete_tags(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(cwd) = completion_cwd() else {
        return Vec::new();
    };
    complete_tags_in_dir(&cwd, current)
}

pub(crate) fn complete_tags_in_dir(cwd: &Path, current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let Some((repo, view)) = open_view_read_only_nonblocking(cwd) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (name_bytes, rev_id) in view.tags() {
        let Ok(name) = std::str::from_utf8(name_bytes) else {
            continue;
        };
        if !name.starts_with(prefix) {
            continue;
        }
        let help = describe_target(&repo, rev_id, "tag");
        out.push(CompletionCandidate::new(name).help(Some(help.into())));
    }
    out
}

/// Completes revision targets: `@`, `@-`, local branches, `tag:<name>` entries,
/// and a bounded set of recent change and revision prefixes.
fn complete_revisions(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(cwd) = completion_cwd() else {
        return Vec::new();
    };
    complete_revisions_in_dir(&cwd, current)
}

pub(crate) fn complete_revisions_in_dir(cwd: &Path, current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let Some((repo, view)) = open_view_read_only_nonblocking(cwd) else {
        return Vec::new();
    };

    let mut out = Vec::new();

    if "@".starts_with(prefix) {
        out.push(CompletionCandidate::new("@").help(Some("working-copy change".into())));
    }
    if "@-".starts_with(prefix) {
        out.push(CompletionCandidate::new("@-").help(Some("parent of working-copy change".into())));
    }

    for (name_bytes, rev_id) in view.branches() {
        let Ok(name) = std::str::from_utf8(name_bytes) else {
            continue;
        };
        if !name.starts_with(prefix) {
            continue;
        }
        let help = describe_target(&repo, rev_id, "branch");
        out.push(CompletionCandidate::new(name).help(Some(help.into())));
    }

    for (name_bytes, rev_id) in view.tags() {
        let Ok(name) = std::str::from_utf8(name_bytes) else {
            continue;
        };
        let tag_ref = format!("tag:{name}");
        if !tag_ref.starts_with(prefix) {
            continue;
        }
        let help = describe_target(&repo, rev_id, "tag");
        out.push(CompletionCandidate::new(tag_ref).help(Some(help.into())));
    }

    // Bounded BFS over recent changes reachable from `@` and local branch tips.
    let mut queue: VecDeque<ObjectId> = VecDeque::new();
    for (_, rev_id) in view.all_working_copies() {
        queue.push_back(rev_id.clone());
    }
    for (_, rev_id) in view.branches() {
        queue.push_back(rev_id.clone());
    }

    let mut visited: HashSet<ObjectId> = HashSet::new();
    let mut seen_changes: HashSet<String> = HashSet::new();
    let mut loaded: usize = 0;

    while loaded < MAX_RECENT_REVISIONS {
        let Some(rev_id) = queue.pop_front() else {
            break;
        };
        if !visited.insert(rev_id.clone()) {
            continue;
        }
        let Ok(change) = load_change_from_store(repo.store(), &rev_id) else {
            continue;
        };
        loaded = loaded.saturating_add(1);
        for parent in &change.parents {
            if !visited.contains(parent) {
                queue.push_back(parent.clone());
            }
        }

        let desc = summarize_description(&change.description);

        let rendered = change.id.render();
        let ch_prefix = rendered.get(..CHANGE_PREFIX).unwrap_or(&rendered);
        if ch_prefix.starts_with(prefix) && seen_changes.insert(ch_prefix.to_owned()) {
            let help = desc.clone().unwrap_or_else(|| "change".to_owned());
            out.push(CompletionCandidate::new(ch_prefix).help(Some(help.into())));
        }

        let rev_hex = hex_prefix(rev_id.digest(), HEX_PREFIX);
        if rev_hex.starts_with(prefix) {
            let help = match &desc {
                Some(d) => format!("rev: {d}"),
                None => "revision".to_owned(),
            };
            out.push(CompletionCandidate::new(rev_hex).help(Some(help.into())));
        }
    }

    out
}

/// Completes known repository configuration keys and layered preference keys.
///
/// Works even outside a repository (for example, `ord config get --global`).
pub(crate) fn complete_config_keys(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &(key, desc) in PrefKey::KNOWN_KEYS {
        if key.starts_with(prefix) {
            out.push(CompletionCandidate::new(key).help(Some(desc.into())));
        }
    }
    for (key, mutable) in storage_key_catalog() {
        if key.starts_with(prefix) {
            let help = if mutable {
                "repo config (local)"
            } else {
                "repo config (local, read-only)"
            };
            out.push(CompletionCandidate::new(key).help(Some(help.into())));
        }
    }
    out
}

/// Completes tracked secondary workspace names from the current repository view.
fn complete_workspaces(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(cwd) = completion_cwd() else {
        return Vec::new();
    };
    complete_workspaces_in_dir(&cwd, current)
}

pub(crate) fn complete_workspaces_in_dir(cwd: &Path, current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let Some((repo, view)) = open_view_read_only_nonblocking(cwd) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (name_bytes, rev_id) in view.workspaces() {
        let Ok(name) = std::str::from_utf8(name_bytes) else {
            continue;
        };
        if !name.starts_with(prefix) {
            continue;
        }
        let help = describe_target(&repo, rev_id, "workspace");
        out.push(CompletionCandidate::new(name).help(Some(help.into())));
    }
    out
}

/// Completes active signed stashes (both `stash@{N}` and named stashes) plus
/// legacy `.ord/shelves/*.json` entries without blocking on `.ord/lock`.
fn complete_stashes(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(cwd) = completion_cwd() else {
        return Vec::new();
    };
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let Ok((repo, lock_status)) = Repo::open_read_only_nonblocking(&cwd) else {
        return Vec::new();
    };
    if lock_status != LockProbeStatus::Available {
        return Vec::new();
    }
    let Ok((idx, _report)) = OpIndex::open_read_only(&repo) else {
        return Vec::new();
    };
    let mut stack = Vec::new();
    for op in idx.ops() {
        if op.undone {
            continue;
        }
        match op.op_type {
            op_type::STASH_PUSH => {
                if let Some(stashed_rev) = op.created.first() {
                    stack.push((op.op_id.clone(), stashed_rev.clone()));
                }
            }
            op_type::STASH_POP | op_type::STASH_DROP => {
                if let Some(target_op) = &op.second_input {
                    stack.retain(|(op_id, _)| op_id != target_op);
                }
            }
            _ => {}
        }
    }
    stack.reverse();

    let mut out = Vec::new();
    for (index, (_op_id, stash_id)) in stack.iter().enumerate() {
        let label = format!("stash@{{{index}}}");
        let help = repo
            .store()
            .get(stash_id)
            .ok()
            .and_then(|raw| Change::decode(&raw).ok())
            .map(|c| {
                let text = String::from_utf8_lossy(&c.description);
                text.lines().next().unwrap_or("").trim().to_owned()
            });
        if label.starts_with(prefix) {
            let mut cand = CompletionCandidate::new(label);
            if let Some(h) = &help
                && !h.is_empty()
            {
                cand = cand.help(Some(h.clone().into()));
            }
            out.push(cand);
        }
        if let Some(first_line) = help
            && let Some(named) = first_line.strip_prefix("ord-stash-name: ")
        {
            let named = named.trim();
            if !named.is_empty() && named.starts_with(prefix) {
                out.push(CompletionCandidate::new(named).help(Some("Named signed stash".into())));
            }
        }
    }
    let shelves_dir = repo.dir().join("shelves");
    if let Ok(entries) = std::fs::read_dir(&shelves_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json")
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                && stem.starts_with(prefix)
            {
                out.push(CompletionCandidate::new(stem).help(Some("Legacy shelf".into())));
            }
        }
    }
    out
}

/// Completes recorded agent run IDs from the operation index without blocking
/// on `.ord/lock`, bounded by [`MAX_RECENT_RUN_OPS`] and [`MAX_RECENT_RUNS`].
fn complete_runs(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(cwd) = completion_cwd() else {
        return Vec::new();
    };
    complete_runs_in_dir(&cwd, current)
}

pub(crate) fn complete_runs_in_dir(cwd: &Path, current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let Ok((repo, lock_status)) = Repo::open_read_only_nonblocking(cwd) else {
        return Vec::new();
    };
    if lock_status != LockProbeStatus::Available {
        return Vec::new();
    }
    let Ok((idx, _report)) = OpIndex::open_read_only(&repo) else {
        return Vec::new();
    };

    let mut seen: HashSet<&[u8]> = HashSet::new();
    let mut out = Vec::new();
    for op in idx.ops().iter().rev().take(MAX_RECENT_RUN_OPS) {
        if out.len() >= MAX_RECENT_RUNS {
            break;
        }
        if op.op_type != op_type::RUN_START {
            continue;
        }
        let Some(run) = op.run.as_deref() else {
            continue;
        };
        if !seen.insert(run) {
            continue;
        }
        let full_hex = hex::encode(run);
        let value = if prefix.len() > RUN_PREFIX {
            full_hex.as_str()
        } else {
            full_hex.get(..RUN_PREFIX).unwrap_or(&full_hex)
        };
        if !value.starts_with(prefix) {
            continue;
        }
        let help = if op.undone {
            "agent run (undone)"
        } else {
            "agent run"
        };
        out.push(CompletionCandidate::new(value).help(Some(help.into())));
    }
    out
}

/// Completes `@` and recent operation IDs from the operation index without
/// blocking on `.ord/lock`, bounded by [`MAX_RECENT_OP_SCAN`] and
/// [`MAX_RECENT_OPS`].
fn complete_ops(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(cwd) = completion_cwd() else {
        return Vec::new();
    };
    complete_ops_in_dir(&cwd, current)
}

pub(crate) fn complete_ops_in_dir(cwd: &Path, current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let Ok((repo, lock_status)) = Repo::open_read_only_nonblocking(cwd) else {
        return Vec::new();
    };
    if lock_status != LockProbeStatus::Available {
        return Vec::new();
    }
    let Ok((idx, _report)) = OpIndex::open_read_only(&repo) else {
        return Vec::new();
    };
    if idx.ops().is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    if "@".starts_with(prefix) {
        out.push(CompletionCandidate::new("@").help(Some("latest operation".into())));
    }

    let mut op_count: usize = 0;
    for op in idx.ops().iter().rev().take(MAX_RECENT_OP_SCAN) {
        if op_count >= MAX_RECENT_OPS {
            break;
        }
        let full_hex = hex::encode(op.op_id.digest());
        let value = if prefix.len() > HEX_PREFIX {
            full_hex.as_str()
        } else {
            full_hex.get(..HEX_PREFIX).unwrap_or(&full_hex)
        };
        if !value.starts_with(prefix) {
            continue;
        }
        let kind = op_type_name(op.op_type);
        let help = if op.undone {
            format!("{kind} (undone)")
        } else {
            kind
        };
        out.push(CompletionCandidate::new(value).help(Some(help.into())));
        op_count = op_count.saturating_add(1);
    }
    out
}

fn active_agent_run_from_env() -> Option<[u8; 16]> {
    let raw = pqvcs_cli_core::env::var_os(AGENT_RUN_VAR)?
        .into_string()
        .ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let decoded = hex::decode(trimmed).ok()?;
    <[u8; 16]>::try_from(decoded.as_slice()).ok()
}

/// Completes local agent checkpoint names stored under
/// `.ord/runs/<run_id>/checkpoints` in read-only, non-blocking mode.
///
/// Resolves candidate runs from `ORD_AGENT_RUN` when active, or otherwise from
/// recent `RUN_START` operations via `OpIndex::open_read_only`.
fn complete_checkpoints(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(cwd) = completion_cwd() else {
        return Vec::new();
    };
    complete_checkpoints_in_dir(&cwd, current)
}

pub(crate) fn complete_checkpoints_in_dir(cwd: &Path, current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let Ok((repo, lock_status)) = Repo::open_read_only_nonblocking(cwd) else {
        return Vec::new();
    };
    if lock_status != LockProbeStatus::Available {
        return Vec::new();
    }
    let Ok((idx, _report)) = OpIndex::open_read_only(&repo) else {
        return Vec::new();
    };

    let candidate_runs: Vec<[u8; 16]> = if let Some(active_run) = active_agent_run_from_env() {
        vec![active_run]
    } else {
        let mut seen_runs: HashSet<[u8; 16]> = HashSet::new();
        let mut runs = Vec::new();
        for op in idx.ops().iter().rev().take(MAX_RECENT_RUN_OPS) {
            if runs.len() >= MAX_RECENT_RUNS {
                break;
            }
            if op.op_type != op_type::RUN_START {
                continue;
            }
            let Some(run) = op.run.as_deref().and_then(|r| <[u8; 16]>::try_from(r).ok()) else {
                continue;
            };
            if seen_runs.insert(run) {
                runs.push(run);
            }
        }
        runs
    };

    let mut seen_names: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for run in candidate_runs {
        if out.len() >= MAX_RECENT_CHECKPOINTS {
            break;
        }
        let run_prefix = hex_prefix(&run, RUN_PREFIX);
        let checkpoints: Vec<CheckpointEntry> = read_run_checkpoints(&repo, &run);
        for cp in checkpoints.into_iter().rev() {
            if out.len() >= MAX_RECENT_CHECKPOINTS {
                break;
            }
            if !cp.name.starts_with(prefix) || !seen_names.insert(cp.name.clone()) {
                continue;
            }
            let summary = cp
                .message
                .as_deref()
                .and_then(|m| summarize_description(m.as_bytes()));
            let help = match summary {
                Some(desc) => format!("checkpoint ({run_prefix}): {desc}"),
                None => format!("checkpoint ({run_prefix})"),
            };
            out.push(CompletionCandidate::new(cp.name).help(Some(help.into())));
        }
    }
    out
}
