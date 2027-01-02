//! Stage-one completion scope classification and lightweight `clap::Command`
//! builders for dynamic shell completion (`COMPLETE=<shell>`).

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
#[cfg(test)]
use std::path::Path;

use clap::{Args, Command as ClapCommand};
use pqvcs_cli_core::prefs::is_builtin_command;
use pqvcs_cli_inspect::commands::version;

use super::super::dispatch::{
    build_scoped_command, scan_leading_global_flags, HelpLevel, LeadingScan, NestedChild,
    StageOneMatch, TopCommand,
};
use super::super::help::CLI_LONG_ABOUT;
use super::super::GlobalArgs;
use super::attach_completers;

const HELP_SUBCOMMAND_ABOUT: &str = "Print this message or the help of the given subcommand(s)";

/// Scoped `clap::Command` construction strategy selected by stage-one
/// completion scanning before `clap_complete` evaluates the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cli) enum CompletionScope {
    /// `COMPLETE=<shell>` without `--` or without words after `--`: emit shell
    /// registration script using only the root binary name.
    Registration,
    /// Cursor is at or before the top-level subcommand position (including
    /// global flags and global flag values, outside `ord help`).
    ShallowRoot,
    /// Cursor is completing a top-level target under `ord help <subcommand>`.
    ShallowRootHelp,
    /// Cursor is strictly after a recognized top-level subcommand (and
    /// optionally a recognized nested child subcommand).
    Scoped(StageOneMatch),
    /// Unrecognized tokens or ambiguous syntax before the cursor: fall back to
    /// the full completion command tree without categorized help.
    FullFallback,
}

fn is_value_taking_global_flag(token: &OsStr) -> bool {
    matches!(
        token.to_str(),
        Some("-C" | "-R" | "--repository" | "--color" | "--time" | "--lock-timeout")
    )
}

/// Returns the index of the first value consumed by a value-taking global flag
/// in `args[start..end]` that matches a top-level command name or `"help"`.
///
/// `clap_complete::engine::complete` checks `find_subcommand` before
/// `ParseState::Opt`, so if a flag value happens to be named like a subcommand
/// (for example `ord -C status <TAB>`), `clap_complete` descends into that
/// subcommand.
fn find_subcommand_named_flag_value(args: &[OsString], start: usize, end: usize) -> Option<usize> {
    let mut idx = start;
    while idx < end {
        let arg = args.get(idx)?;
        if is_value_taking_global_flag(arg) {
            let val_idx = idx.saturating_add(1);
            if val_idx < end
                && let Some(val) = args.get(val_idx).and_then(|v| v.to_str())
                && (val == "help" || TopCommand::from_name(val).is_some())
            {
                return Some(val_idx);
            }
            idx = idx.saturating_add(2);
            continue;
        }
        idx = idx.saturating_add(1);
    }
    None
}

fn has_subcommand_named_flag_value(args: &[OsString], start: usize, end: usize) -> bool {
    find_subcommand_named_flag_value(args, start, end).is_some()
}

/// Returns `true` if `args[start..]` contains no `"--"` escape separator and no
/// token matching `"help"` or any top-level subcommand name/alias.
///
/// Because `ord`'s root command has no positional arguments and
/// `clap_complete::engine::complete` only descends into a child command when
/// `find_subcommand` matches, any prefix satisfying this predicate is
/// guaranteed to stay at root.
fn stays_at_root(args: &[OsString], start: usize) -> bool {
    let Some(slice) = args.get(start..) else {
        return true;
    };
    slice.iter().all(|arg| {
        let Some(text) = arg.to_str() else {
            return false;
        };
        text != "--" && text != "help" && TopCommand::from_name(text).is_none()
    })
}

/// Returns `true` if `args[start..]` contains no `"--"` escape separator and no
/// token matching `"help"` or any canonical top-level command name.
///
/// Inside `ord help`, `clap`'s help subtree contains only canonical command
/// names and `"help"` (no visible aliases), so any prefix satisfying this
/// predicate stays inside `ord help`.
fn stays_in_help_root(args: &[OsString], start: usize) -> bool {
    let Some(slice) = args.get(start..) else {
        return true;
    };
    slice.iter().all(|arg| {
        let Some(text) = arg.to_str() else {
            return false;
        };
        if text == "--" || text == "help" {
            return false;
        }
        TopCommand::from_name(text).is_none_or(|top| text != top.cli_name())
    })
}

/// Routes a subcommand-named value consumed by a value-taking global flag at
/// `val_idx` (for example `ord -C status ""`) to a scoped command when no
/// deeper ambiguity exists.
fn classify_subcommand_named_flag_value(prefix: &[OsString], val_idx: usize) -> CompletionScope {
    let Some(val) = prefix.get(val_idx).and_then(|v| v.to_str()) else {
        return CompletionScope::FullFallback;
    };
    let after_val = val_idx.saturating_add(1);
    if val == "help" {
        return classify_help_subcommand(prefix, after_val);
    }
    let Some(top) = TopCommand::from_name(val) else {
        return CompletionScope::FullFallback;
    };
    if !top.has_subcommands() || after_val == prefix.len() {
        CompletionScope::Scoped(StageOneMatch::new(top, None, HelpLevel::None))
    } else {
        CompletionScope::FullFallback
    }
}

/// Extracts the command-line words following the `--` separator, matching
/// `clap_complete::CompleteEnv::try_complete`.
#[cfg(test)]
fn extract_completion_words(raw_args: &[OsString]) -> Option<&[OsString]> {
    let rest = raw_args.get(1..)?;
    let dash_pos = rest.iter().position(|arg| arg == OsStr::new("--"))?;
    let words = rest.get(dash_pos.saturating_add(1)..)?;
    if words.is_empty() {
        None
    } else {
        Some(words)
    }
}

/// Determines the 0-based cursor word index into `words` for the active shell.
///
/// Fish and PowerShell always complete the final word (`words.len() - 1`),
/// while Bash, Zsh, and Elvish pass `_CLAP_COMPLETE_INDEX`.
#[cfg(test)]
fn resolve_cursor_index(
    shell_env: &OsStr,
    words_len: usize,
    complete_index_env: Option<&OsStr>,
) -> usize {
    let stem = Path::new(shell_env)
        .file_stem()
        .unwrap_or(shell_env)
        .to_str();
    if matches!(
        stem,
        Some("fish" | "pwsh" | "powershell" | "powershell_ise")
    ) {
        words_len.saturating_sub(1)
    } else {
        complete_index_env
            .and_then(|v| v.to_str())
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0)
    }
}

/// Checks whether `prefix[start..]` consists solely of valid leading global
/// flags followed by a trailing value-taking global flag whose value is at the
/// cursor.
fn is_trailing_global_flag_value(prefix: &[OsString], start: usize) -> bool {
    let Some(last) = prefix.last() else {
        return false;
    };
    if !is_value_taking_global_flag(last) {
        return false;
    }
    let before_last = prefix.len().saturating_sub(1);
    if before_last < start {
        return false;
    }
    let Some(head) = prefix.get(..before_last) else {
        return false;
    };
    matches!(
        scan_leading_global_flags(head, start),
        LeadingScan::EndOfArgs
    ) && !has_subcommand_named_flag_value(head, start, before_last)
}

/// Classifies a `COMPLETE=<shell>` invocation into a [`CompletionScope`] using
/// only the words strictly before the cursor index.
#[cfg(test)]
pub(in crate::cli) fn classify_completion_scope(
    raw_args: &[OsString],
    shell_env: &OsStr,
    complete_index_env: Option<&OsStr>,
) -> CompletionScope {
    let Some(words) = extract_completion_words(raw_args) else {
        return CompletionScope::Registration;
    };
    let cursor_index = resolve_cursor_index(shell_env, words.len(), complete_index_env);
    classify_completion_scope_words(words, cursor_index)
}

/// Classifies already-extracted completion words (starting with the binary
/// name at index 0) and an explicit 0-based `cursor_index` into a
/// [`CompletionScope`].
pub(in crate::cli) fn classify_completion_scope_words(
    words: &[OsString],
    cursor_index: usize,
) -> CompletionScope {
    if words.is_empty() {
        return CompletionScope::Registration;
    }
    let prefix_end = cursor_index.min(words.len());
    let Some(prefix) = words.get(..prefix_end) else {
        return CompletionScope::ShallowRoot;
    };
    if prefix.len() <= 1 {
        return CompletionScope::ShallowRoot;
    }

    match scan_leading_global_flags(prefix, 1) {
        LeadingScan::EndOfArgs => {
            if let Some(val_idx) = find_subcommand_named_flag_value(prefix, 1, prefix.len()) {
                classify_subcommand_named_flag_value(prefix, val_idx)
            } else {
                CompletionScope::ShallowRoot
            }
        }
        LeadingScan::Fallback => {
            if is_trailing_global_flag_value(prefix, 1) || stays_at_root(prefix, 1) {
                CompletionScope::ShallowRoot
            } else {
                CompletionScope::FullFallback
            }
        }
        LeadingScan::VersionFlag(idx) => {
            if let Some(val_idx) = find_subcommand_named_flag_value(prefix, 1, idx) {
                classify_subcommand_named_flag_value(prefix, val_idx)
            } else if idx.saturating_add(1) == prefix.len() || stays_at_root(prefix, 1) {
                CompletionScope::ShallowRoot
            } else {
                CompletionScope::FullFallback
            }
        }
        LeadingScan::HelpFlag => {
            if prefix
                .last()
                .and_then(|v| v.to_str())
                .is_some_and(|s| s == "-h" || s == "--help")
            {
                let before_last = prefix.len().saturating_sub(1);
                if let Some(head) = prefix.get(..before_last)
                    && matches!(scan_leading_global_flags(head, 1), LeadingScan::EndOfArgs)
                    && !has_subcommand_named_flag_value(head, 1, before_last)
                {
                    return CompletionScope::ShallowRoot;
                }
            }
            CompletionScope::FullFallback
        }
        LeadingScan::Token(top_idx) => {
            if let Some(val_idx) = find_subcommand_named_flag_value(prefix, 1, top_idx) {
                return classify_subcommand_named_flag_value(prefix, val_idx);
            }
            let Some(top_name) = prefix.get(top_idx).and_then(|v| v.to_str()) else {
                return CompletionScope::FullFallback;
            };
            if top_name == "help" {
                return classify_help_subcommand(prefix, top_idx.saturating_add(1));
            }
            let Some(top) = TopCommand::from_name(top_name) else {
                return if stays_at_root(prefix, top_idx.saturating_add(1)) {
                    CompletionScope::ShallowRoot
                } else {
                    CompletionScope::FullFallback
                };
            };
            classify_top_subcommand(prefix, top, top_idx.saturating_add(1))
        }
    }
}

fn classify_help_subcommand(prefix: &[OsString], after_help: usize) -> CompletionScope {
    match scan_leading_global_flags(prefix, after_help) {
        LeadingScan::EndOfArgs => {
            if has_subcommand_named_flag_value(prefix, after_help, prefix.len()) {
                CompletionScope::FullFallback
            } else {
                CompletionScope::ShallowRootHelp
            }
        }
        LeadingScan::Fallback => {
            if is_trailing_global_flag_value(prefix, after_help)
                || stays_in_help_root(prefix, after_help)
            {
                CompletionScope::ShallowRootHelp
            } else {
                CompletionScope::FullFallback
            }
        }
        LeadingScan::HelpFlag | LeadingScan::VersionFlag(_) => CompletionScope::FullFallback,
        LeadingScan::Token(target_idx) => {
            if has_subcommand_named_flag_value(prefix, after_help, target_idx) {
                return CompletionScope::FullFallback;
            }
            let Some(target_name) = prefix.get(target_idx).and_then(|v| v.to_str()) else {
                return CompletionScope::FullFallback;
            };
            if target_name == "help" {
                return CompletionScope::ShallowRootHelp;
            }
            // `clap`'s auto-generated `help` subtree copies canonical subcommand
            // names without visible aliases; stay in `ShallowRootHelp` for
            // visible aliases or unknown tokens when no subsequent token matches
            // a canonical help target.
            let Some(top) = TopCommand::from_name(target_name) else {
                return if stays_in_help_root(prefix, target_idx.saturating_add(1)) {
                    CompletionScope::ShallowRootHelp
                } else {
                    CompletionScope::FullFallback
                };
            };
            if target_name != top.cli_name() {
                return if stays_in_help_root(prefix, target_idx.saturating_add(1)) {
                    CompletionScope::ShallowRootHelp
                } else {
                    CompletionScope::FullFallback
                };
            }
            let child = if top.has_subcommands() {
                let after_target = target_idx.saturating_add(1);
                if let LeadingScan::Token(child_idx) =
                    scan_leading_global_flags(prefix, after_target)
                    && !has_subcommand_named_flag_value(prefix, after_target, child_idx)
                {
                    prefix
                        .get(child_idx)
                        .and_then(|v| v.to_str())
                        .and_then(|name| NestedChild::from_group_and_name(top, name))
                } else {
                    None
                }
            } else {
                None
            };
            CompletionScope::Scoped(StageOneMatch::new(top, child, HelpLevel::Root))
        }
    }
}

fn classify_top_subcommand(
    prefix: &[OsString],
    top: TopCommand,
    after_top: usize,
) -> CompletionScope {
    if !top.has_subcommands() {
        return CompletionScope::Scoped(StageOneMatch::new(top, None, HelpLevel::None));
    }

    let child_idx = if top == TopCommand::Agent {
        if after_top < prefix.len() {
            Some(after_top)
        } else {
            None
        }
    } else {
        match scan_leading_global_flags(prefix, after_top) {
            LeadingScan::Token(idx) if !has_subcommand_named_flag_value(prefix, after_top, idx) => {
                Some(idx)
            }
            _ => None,
        }
    };

    let Some(child_idx) = child_idx else {
        return CompletionScope::Scoped(StageOneMatch::new(top, None, HelpLevel::None));
    };
    let Some(child_name) = prefix.get(child_idx).and_then(|v| v.to_str()) else {
        return CompletionScope::Scoped(StageOneMatch::new(top, None, HelpLevel::None));
    };

    if child_name == "help" {
        let after_child_help = child_idx.saturating_add(1);
        let child = match scan_leading_global_flags(prefix, after_child_help) {
            LeadingScan::Token(target_idx)
                if !has_subcommand_named_flag_value(prefix, after_child_help, target_idx) =>
            {
                prefix
                    .get(target_idx)
                    .and_then(|v| v.to_str())
                    .and_then(|name| NestedChild::from_group_and_name(top, name))
            }
            _ => None,
        };
        let help_level = if child.is_some() {
            HelpLevel::Group
        } else {
            HelpLevel::None
        };
        return CompletionScope::Scoped(StageOneMatch::new(top, child, help_level));
    }

    let child = NestedChild::from_group_and_name(top, child_name);
    CompletionScope::Scoped(StageOneMatch::new(top, child, HelpLevel::None))
}

/// Attaches [`GlobalArgs`] with `global = false` so `clap::Command::build()`
/// does not clone all 10 global flags into every shallow subcommand stub.
fn augment_non_global_args(cmd: ClapCommand) -> ClapCommand {
    GlobalArgs::augment_args(cmd).mut_args(|arg| arg.global(false))
}

/// Builds a lightweight shallow root `clap::Command` containing non-global
/// [`GlobalArgs`] and lightweight command stubs from [`TopCommand::ALL`]
/// without subcommand arguments, nested subcommands, or categorized help
/// templates.
///
/// Always disables `clap`'s automatic `help` subtree cloning:
/// - When `expand_help_subcommand` is `false` (`ShallowRoot`), attaches the
///   top-level command stubs plus a single lightweight `help` stub to `root`.
/// - When `expand_help_subcommand` is `true` (`ShallowRootHelp`), constructs an
///   explicit `help` subcommand (without global arguments, matching `clap`'s
///   autogenerated help subtree) containing lightweight canonical stubs for
///   [`TopCommand::ALL`] and `help`.
#[cfg(test)]
pub(in crate::cli) fn build_shallow_completion_command(
    expand_help_subcommand: bool,
) -> ClapCommand {
    build_shallow_completion_command_with_aliases(expand_help_subcommand, &BTreeMap::new())
}

/// Builds a lightweight shallow root `clap::Command`, optionally registering
/// lightweight stubs for effective `alias.<name>` entries when
/// `expand_help_subcommand` is `false` (`ShallowRoot`).
pub(in crate::cli) fn build_shallow_completion_command_with_aliases(
    expand_help_subcommand: bool,
    command_aliases: &BTreeMap<String, String>,
) -> ClapCommand {
    let mut root = augment_non_global_args(
        ClapCommand::new("ord")
            .long_about(CLI_LONG_ABOUT)
            .version(version::CLAP_VERSION)
            .arg_required_else_help(true)
            .subcommand_required(true)
            .disable_help_subcommand(true),
    );
    if !expand_help_subcommand {
        for top in TopCommand::ALL {
            let mut sub = ClapCommand::new(top.cli_name())
                .about(top.about())
                .hide(top.is_hidden())
                .disable_help_subcommand(true)
                .disable_help_flag(true)
                .disable_version_flag(true);
            for &alias in top.visible_aliases() {
                sub = sub.visible_alias(alias);
            }
            root = root.subcommand(sub);
        }
        root = root.subcommand(
            ClapCommand::new("help")
                .about(HELP_SUBCOMMAND_ABOUT)
                .disable_help_subcommand(true)
                .disable_help_flag(true)
                .disable_version_flag(true),
        );
        for (name, target) in command_aliases {
            if is_builtin_command(name) || TopCommand::from_name(name).is_some() || name == "help" {
                continue;
            }
            let escaped = crate::display::escape(target.as_bytes());
            root = root.subcommand(
                ClapCommand::new(name.clone())
                    .about(format!("alias: {escaped}"))
                    .disable_help_subcommand(true)
                    .disable_help_flag(true)
                    .disable_version_flag(true),
            );
        }
        return root;
    }

    let mut help_cmd = ClapCommand::new("help")
        .about(HELP_SUBCOMMAND_ABOUT)
        .disable_help_subcommand(true)
        .disable_help_flag(true)
        .disable_version_flag(true);
    for top in TopCommand::ALL {
        help_cmd = help_cmd.subcommand(
            ClapCommand::new(top.cli_name())
                .about(top.about())
                .hide(top.is_hidden())
                .disable_help_subcommand(true)
                .disable_help_flag(true)
                .disable_version_flag(true),
        );
    }
    let help_inner = ClapCommand::new("help")
        .about(HELP_SUBCOMMAND_ABOUT)
        .disable_help_subcommand(true)
        .disable_help_flag(true)
        .disable_version_flag(true);
    root.subcommand(help_cmd.subcommand(help_inner))
}

/// Builds the scoped `clap::Command` for a classified [`CompletionScope`].
#[cfg(test)]
pub(in crate::cli) fn build_completion_command(scope: CompletionScope) -> ClapCommand {
    build_completion_command_with_aliases(scope, &BTreeMap::new())
}

/// Builds the scoped `clap::Command` for a classified [`CompletionScope`],
/// including effective user command aliases in `ShallowRoot`.
pub(in crate::cli) fn build_completion_command_with_aliases(
    scope: CompletionScope,
    command_aliases: &BTreeMap<String, String>,
) -> ClapCommand {
    match scope {
        CompletionScope::Registration => ClapCommand::new("ord"),
        CompletionScope::ShallowRoot => {
            build_shallow_completion_command_with_aliases(false, command_aliases)
        }
        CompletionScope::ShallowRootHelp => {
            build_shallow_completion_command_with_aliases(true, command_aliases)
        }
        CompletionScope::Scoped(stage_one) => attach_completers(build_scoped_command(stage_one)),
        CompletionScope::FullFallback => super::super::build_cli_command_for_completion(),
    }
}
