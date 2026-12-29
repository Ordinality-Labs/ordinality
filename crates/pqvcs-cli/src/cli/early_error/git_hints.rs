//! Curated Git-to-`ord` migration hints for unrecognized subcommands at top
//! level (`ord <verb>`) and under `ord git` (`ord git <verb>`).

use std::ffi::OsString;

use clap::error::{ContextKind, ContextValue, ErrorKind};

use crate::cli::dispatch::{self, TopCommand};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HintScope {
    TopLevel,
    GitGroup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct GitVerbHint {
    pub(super) verb: &'static str,
    pub(super) suggestion: &'static str,
    pub(super) scope: HintScope,
}

/// Looks up a curated Git-migration hint when `err` is an unrecognized
/// subcommand error at top level or under `ord git`.
pub(super) fn lookup_git_verb_hint(
    expanded_args: &[OsString],
    err: &clap::Error,
) -> Option<GitVerbHint> {
    if err.kind() != ErrorKind::InvalidSubcommand {
        return None;
    }
    let invalid = match err.get(ContextKind::InvalidSubcommand) {
        Some(ContextValue::String(s)) => s.as_str(),
        _ => return None,
    };
    let scope = match dispatch::scan_stage_one(expanded_args) {
        None => HintScope::TopLevel,
        Some(stage) if stage.top() == TopCommand::Git && stage.child().is_none() => {
            HintScope::GitGroup
        }
        Some(_) => return None,
    };

    let (verb, suggestion) = match (scope, invalid) {
        (_, "commit") => (
            "commit",
            "Ordinality has no staging area; use `ord save -m \"<message>\"` to describe the current change and start a new one (or `ord describe -m \"<message>\"` to edit only the message)",
        ),
        (_, "add") => (
            "add",
            "Ordinality snapshots working-copy edits automatically (no staging area); use `ord save -m \"<message>\" <path>...` to save specific paths or `ord file track <path>` to track ignored/oversized files",
        ),
        (_, "rm") => (
            "rm",
            "delete files normally (Ordinality snapshots deletions automatically), or run `ord file untrack <path>` to stop tracking an ignored file while keeping it on disk",
        ),
        (_, "mv") => (
            "mv",
            "move or rename files normally (Ordinality snapshots working-copy renames automatically)",
        ),
        (_, "grep") => (
            "grep",
            "use `ord file search <pattern>` to search tracked files at any revision",
        ),
        (_, "reset") => (
            "reset",
            "use `ord restore <path>` to discard file edits, `ord undo` to revert the last operation, or `ord op restore <op-id>` to jump back to an earlier repository state",
        ),
        (_, "worktree") => (
            "worktree",
            "use `ord workspace <add|list|remove|...>` to manage linked working copies",
        ),
        (HintScope::TopLevel, "remote") => (
            "remote",
            "use `ord git remote <list|add|remove|rename|set-url|show>` to manage Git remotes",
        ),
        (_, "reflog") => (
            "reflog",
            "use `ord op log` to inspect the signed operation log, or `ord evolog` to inspect a change's evolution",
        ),
        (_, "cherry") => (
            "cherry",
            "use `ord cherry-pick <rev>` to replay commits, or `ord log -r '<upstream>..@'` to inspect local revisions not yet upstream",
        ),
        _ => return None,
    };

    Some(GitVerbHint {
        verb,
        suggestion,
        scope,
    })
}

/// Formats a curated Git-verb unrecognized-subcommand diagnostic without
/// unrelated `clap` edit-distance guesses.
pub(super) fn render_git_verb_hint(hint: GitVerbHint, use_ansi: bool) -> String {
    let usage = match hint.scope {
        HintScope::TopLevel => "ord [OPTIONS] <COMMAND>",
        HintScope::GitGroup => "ord git <COMMAND>",
    };
    if use_ansi {
        format!(
            "\x1b[1m\x1b[31merror:\x1b[0m unrecognized subcommand '\x1b[33m{}\x1b[0m'\n\n  \
             \x1b[1m\x1b[32mtip:\x1b[0m {}\n  \
             \x1b[1m\x1b[32mtip:\x1b[0m run `\x1b[1mord help git-migration\x1b[0m` for the full Git-to-ord command table\n\n\
             \x1b[1m\x1b[4mUsage:\x1b[0m \x1b[1m{}\x1b[0m\n\n\
             For more information, try '\x1b[1m--help\x1b[0m'.\n",
            hint.verb, hint.suggestion, usage
        )
    } else {
        format!(
            "error: unrecognized subcommand '{}'\n\n  \
             tip: {}\n  \
             tip: run `ord help git-migration` for the full Git-to-ord command table\n\n\
             Usage: {}\n\n\
             For more information, try '--help'.\n",
            hint.verb, hint.suggestion, usage
        )
    }
}
