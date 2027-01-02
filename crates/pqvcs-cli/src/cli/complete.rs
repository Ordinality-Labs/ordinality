//! Native dynamic shell completion engine backed by `clap_complete` and
//! strictly read-only, non-blocking repository queries.

use std::collections::{HashSet, VecDeque};
use std::ffi::OsStr;
use std::path::Path;

use clap::Command as ClapCommand;
use clap_complete::engine::{ArgValueCompleter, CompletionCandidate};
use pqvcs_cli_core::helpers::{load_change_from_store, load_view};
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::{LockProbeStatus, Repo};
use pqvcs_cli_engine::commands::log_helpers::type_name as op_type_name;
use pqvcs_cli_runtime::term::{CHANGE_PREFIX, HEX_PREFIX};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;

mod agent_stashes;
mod conflict_paths;
mod fix_tools;
mod in_process;
mod revsets;
mod scope;
mod static_values;
mod templates;

use self::agent_stashes::{complete_checkpoints, complete_runs, complete_stashes};
#[cfg(test)]
pub(crate) use self::agent_stashes::{complete_checkpoints_in_dir, complete_runs_in_dir};
use self::conflict_paths::complete_conflict_paths;
#[cfg(test)]
pub(super) use self::conflict_paths::complete_conflict_paths_in_dir;
use self::fix_tools::complete_fix_tools;
#[cfg(test)]
pub(super) use self::fix_tools::complete_fix_tools_in_dir;
pub(super) use self::in_process::try_handle_env_completion_in_process;
#[cfg(test)]
pub(super) use self::in_process::{
    append_root_command_alias_candidates, rewrite_leading_command_alias,
};
use self::in_process::{completion_cwd, run_process_env_completion};
use self::revsets::{
    append_revset_candidates, matches_colon_branch_in_view, prepend_candidate_prefix,
    split_op_range_prefix, split_revset_token, RevsetSplit,
};
#[cfg(test)]
pub(super) use self::revsets::{
    split_revset_token as split_revset_token_for_test, RevsetSplit as RevsetSplitForTest,
    REVSET_FUNCTION_COMPLETIONS,
};
#[cfg(test)]
pub(super) use self::scope::{
    build_completion_command, build_shallow_completion_command, classify_completion_scope,
    classify_completion_scope_words, CompletionScope,
};
pub(crate) use self::static_values::{complete_config_keys, complete_op_types};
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

/// Maximum number of conflicted working-copy paths returned during `ord resolve`
/// completion so repositories with many conflicts stay responsive.
pub(crate) const MAX_CONFLICT_PATHS: usize = 64;

/// Maximum character length of a revision description shown in completion help.
const MAX_HELP_DESC_CHARS: usize = 48;

/// Handles a dynamic shell completion invocation when `COMPLETE` is set in the
/// environment, before normal command dispatch.
///
/// Returns `true` if the process was invoked for shell completion (in which
/// case the caller should exit cleanly with status 0 and no stderr output).
pub(super) fn try_handle_env_completion() -> bool {
    run_process_env_completion()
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
            "rename" => {
                with_arg_completer(nested, "first", ArgValueCompleter::new(complete_branches))
            }
            "track" | "untrack" => {
                with_arg_completer(nested, "branch", ArgValueCompleter::new(complete_branches))
            }
            _ => nested,
        }),
        "tag" => sub.mut_subcommands(|nested| match nested.get_name() {
            "delete" | "show" | "verify" => {
                with_arg_completer(nested, "name", ArgValueCompleter::new(complete_tags))
            }
            "set" => {
                let nested =
                    with_arg_completer(nested, "name", ArgValueCompleter::new(complete_tags));
                with_arg_completer(
                    nested,
                    "revision",
                    ArgValueCompleter::new(complete_revisions),
                )
            }
            "list" => with_args_completer(
                nested,
                &["contains", "points_at"],
                ArgValueCompleter::new(complete_revisions),
            ),
            "describe" => with_arg_completer(
                nested,
                "revision",
                ArgValueCompleter::new(complete_revisions),
            ),
            _ => nested,
        }),
        "edit" => with_arg_completer(sub, "target", ArgValueCompleter::new(complete_revisions)),
        "show" | "evolog" | "describe" | "split" => {
            with_arg_completer(sub, "revision", ArgValueCompleter::new(complete_revisions))
        }
        "archive" => with_arg_completer(sub, "rev", ArgValueCompleter::new(complete_revisions)),
        "log" => {
            let sub =
                with_arg_completer(sub, "revision", ArgValueCompleter::new(complete_revisions));
            let sub =
                with_arg_completer(sub, "template", ArgValueCompleter::new(complete_templates));
            with_arg_completer(sub, "op_type", ArgValueCompleter::new(complete_op_types))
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
        "save" => with_args_completer(
            sub,
            &["fixup", "squash"],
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
            "log" => {
                with_arg_completer(nested, "op_type", ArgValueCompleter::new(complete_op_types))
            }
            "show" | "restore" => {
                with_arg_completer(nested, "op", ArgValueCompleter::new(complete_ops))
            }
            "diff" => with_args_completer(
                nested,
                &["from", "to"],
                ArgValueCompleter::new(complete_ops),
            ),
            "abandon" => {
                with_arg_completer(nested, "range", ArgValueCompleter::new(complete_op_ranges))
            }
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
                "checkpoint" => {
                    let checkpoints = ArgValueCompleter::new(complete_checkpoints);
                    nested.mut_subcommands(|leaf| match leaf.get_name() {
                        "list" => with_arg_completer(leaf, "run", runs.clone()),
                        "show" => {
                            let leaf = with_arg_completer(leaf, "run", runs.clone());
                            with_arg_completer(leaf, "name", checkpoints.clone())
                        }
                        "diff" => {
                            let leaf = with_arg_completer(leaf, "run", runs.clone());
                            with_args_completer(leaf, &["from", "to"], checkpoints.clone())
                        }
                        _ => leaf,
                    })
                }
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
        "resolve" => {
            let sub =
                with_arg_completer(sub, "revision", ArgValueCompleter::new(complete_revisions));
            with_arg_completer(
                sub,
                "paths",
                ArgValueCompleter::new(complete_conflict_paths),
            )
        }
        "fix" => {
            let sub = with_args_completer(
                sub,
                &["source", "revset"],
                ArgValueCompleter::new(complete_revisions),
            );
            with_arg_completer(sub, "tool", ArgValueCompleter::new(complete_fix_tools))
        }
        "pr" => sub.mut_subcommands(|nested| match nested.get_name() {
            "check" => {
                let nested = with_args_completer(
                    nested,
                    &["head", "base"],
                    ArgValueCompleter::new(complete_branches),
                );
                with_args_completer(
                    nested,
                    &["against", "compare"],
                    ArgValueCompleter::new(complete_revisions),
                )
            }
            "list" | "create" => with_args_completer(
                nested,
                &["head", "base"],
                ArgValueCompleter::new(complete_branches),
            ),
            "merge" => with_args_completer(
                nested,
                &["base", "upto"],
                ArgValueCompleter::new(complete_branches),
            ),
            "checks" | "edit" | "status" | "sync" => {
                with_arg_completer(nested, "base", ArgValueCompleter::new(complete_branches))
            }
            _ => nested,
        }),
        "who" => with_arg_completer(sub, "revision", ArgValueCompleter::new(complete_revisions)),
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
        "proof" => sub.mut_subcommands(|nested| match nested.get_name() {
            "create" => {
                let nested = with_arg_completer(
                    nested,
                    "revision",
                    ArgValueCompleter::new(complete_revisions),
                );
                with_arg_completer(nested, "run", ArgValueCompleter::new(complete_runs))
            }
            _ => nested,
        }),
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
        "rehearse" => {
            let revs = ArgValueCompleter::new(complete_revisions);
            sub.mut_subcommands(|nested| match nested.get_name() {
                "inventory" => with_arg_completer(nested, "candidates", revs.clone()),
                "pairs" | "plan" => {
                    with_args_completer(nested, &["candidates", "base"], revs.clone())
                }
                "package" => with_args_completer(nested, &["candidate", "base"], revs.clone()),
                _ => nested,
            })
        }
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

/// Completes tag names from the current repository view.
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
    let Some(raw) = current.to_str() else {
        return Vec::new();
    };
    let repo_view = open_view_read_only_nonblocking(cwd);
    let RevsetSplit::Complete {
        prefix: revset_prefix,
        leaf: prefix,
    } = split_revset_token(raw, |segment| {
        repo_view
            .as_ref()
            .is_some_and(|(_, view)| matches_colon_branch_in_view(view, segment))
    })
    else {
        return Vec::new();
    };
    let mut out = Vec::new();

    if let Some((repo, view)) = repo_view {
        if "@".starts_with(prefix) {
            out.push(CompletionCandidate::new("@").help(Some("working-copy change".into())));
        }
        if "@-".starts_with(prefix) {
            out.push(
                CompletionCandidate::new("@-").help(Some("parent of working-copy change".into())),
            );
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

        append_revset_candidates(Some(repo.dir()), prefix, &mut out);
    } else {
        append_revset_candidates(None, prefix, &mut out);
    }

    prepend_candidate_prefix(revset_prefix, out)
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

/// Completes operation ranges (`<OP>`, `..<OP>`, `..=<OP>`) by preserving an
/// optional `..` or `..=` prefix over [`complete_ops_in_dir`].
fn complete_op_ranges(current: &OsStr) -> Vec<CompletionCandidate> {
    completion_cwd().map_or_else(Vec::new, |cwd| complete_op_ranges_in_dir(&cwd, current))
}

pub(super) fn complete_op_ranges_in_dir(cwd: &Path, current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(raw) = current.to_str() else {
        return Vec::new();
    };
    let (prefix, leaf) = split_op_range_prefix(raw);
    prepend_candidate_prefix(prefix, complete_ops_in_dir(cwd, OsStr::new(leaf)))
}
