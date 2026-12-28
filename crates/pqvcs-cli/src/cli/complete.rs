//! Native dynamic shell completion engine backed by `clap_complete` and
//! strictly read-only, non-blocking repository queries.

use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use clap::{Args, Command as ClapCommand};
use clap_complete::engine::{ArgValueCompleter, CompletionCandidate};
use clap_complete::env::Shells;
use clap_complete::CompleteEnv;
use pqvcs_cli_core::helpers::{load_change_from_store, load_view};
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::prefs::PrefKey;
use pqvcs_cli_core::repo::{LockProbeStatus, Repo};
use pqvcs_cli_inspect::commands::config::storage_key_catalog;
use pqvcs_cli_runtime::term::{CHANGE_PREFIX, HEX_PREFIX};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::dispatch::{
    build_scoped_command, scan_leading_global_flags, HelpLevel, LeadingScan, NestedChild,
    StageOneMatch, TopCommand,
};
use super::help::CLI_LONG_ABOUT;
use super::GlobalArgs;
use crate::commands::version;

/// Maximum number of recent revisions traversed during revision completion so
/// large repositories stay bounded and responsive.
pub(crate) const MAX_RECENT_REVISIONS: usize = 32;

/// Maximum character length of a revision description shown in completion help.
const MAX_HELP_DESC_CHARS: usize = 48;

/// Scoped `clap::Command` construction strategy selected by stage-one
/// completion scanning before `clap_complete` evaluates the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CompletionScope {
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
    /// the full `build_cli_command` tree.
    FullFallback,
}

fn is_value_taking_global_flag(token: &OsStr) -> bool {
    matches!(
        token.to_str(),
        Some("-C" | "-R" | "--repository" | "--color" | "--time" | "--lock-timeout")
    )
}

/// Returns `true` if any value consumed by a value-taking global flag in
/// `args[start..end]` matches a top-level command name or `"help"`.
///
/// `clap_complete::engine::complete` checks `find_subcommand` before
/// `ParseState::Opt`, so if a flag value happens to be named like a subcommand
/// (for example `ord -C status <TAB>`), we fall back to the full tree to
/// preserve exact `clap_complete` behavior.
fn has_subcommand_named_flag_value(args: &[OsString], start: usize, end: usize) -> bool {
    let mut idx = start;
    while idx < end {
        let Some(arg) = args.get(idx) else {
            break;
        };
        if is_value_taking_global_flag(arg) {
            if let Some(val) = args.get(idx.saturating_add(1)).and_then(|v| v.to_str())
                && (val == "help" || TopCommand::from_name(val).is_some())
            {
                return true;
            }
            idx = idx.saturating_add(2);
            continue;
        }
        idx = idx.saturating_add(1);
    }
    false
}

/// Extracts the command-line words following the `--` separator, matching
/// `clap_complete::CompleteEnv::try_complete`.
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
pub(super) fn classify_completion_scope(
    raw_args: &[OsString],
    shell_env: &OsStr,
    complete_index_env: Option<&OsStr>,
) -> CompletionScope {
    let Some(words) = extract_completion_words(raw_args) else {
        return CompletionScope::Registration;
    };
    let cursor_index = resolve_cursor_index(shell_env, words.len(), complete_index_env);
    let prefix_end = cursor_index.min(words.len());
    let Some(prefix) = words.get(..prefix_end) else {
        return CompletionScope::ShallowRoot;
    };
    if prefix.len() <= 1 {
        return CompletionScope::ShallowRoot;
    }

    match scan_leading_global_flags(prefix, 1) {
        LeadingScan::EndOfArgs => {
            if has_subcommand_named_flag_value(prefix, 1, prefix.len()) {
                CompletionScope::FullFallback
            } else {
                CompletionScope::ShallowRoot
            }
        }
        LeadingScan::Fallback => {
            if is_trailing_global_flag_value(prefix, 1) {
                CompletionScope::ShallowRoot
            } else {
                CompletionScope::FullFallback
            }
        }
        LeadingScan::VersionFlag(idx) => {
            if idx.saturating_add(1) == prefix.len()
                && !has_subcommand_named_flag_value(prefix, 1, idx)
            {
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
            if has_subcommand_named_flag_value(prefix, 1, top_idx) {
                return CompletionScope::FullFallback;
            }
            let Some(top_name) = prefix.get(top_idx).and_then(|v| v.to_str()) else {
                return CompletionScope::FullFallback;
            };
            if top_name == "help" {
                return classify_help_subcommand(prefix, top_idx.saturating_add(1));
            }
            let Some(top) = TopCommand::from_name(top_name) else {
                return CompletionScope::FullFallback;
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
            if is_trailing_global_flag_value(prefix, after_help) {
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
            // names without visible aliases; fall back for alias or unknown
            // targets so `clap_complete` sees the full `help` subcommand list.
            let Some(top) = TopCommand::from_name(target_name) else {
                return CompletionScope::FullFallback;
            };
            if target_name != top.cli_name() {
                return CompletionScope::FullFallback;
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

/// Builds a lightweight shallow root `clap::Command` containing [`GlobalArgs`]
/// and 51 top-level command stubs from [`TopCommand::ALL`] without subcommand
/// arguments, nested subcommands, or categorized help templates.
///
/// When `expand_help_subcommand` is `false` (normal top-level completion outside
/// `ord help`), disables `clap`'s automatic `help` subtree cloning and adds a
/// single lightweight `help` stub instead so `cmd.build()` does not duplicate
/// all 51 subcommands.
pub(super) fn build_shallow_completion_command(expand_help_subcommand: bool) -> ClapCommand {
    let mut root = GlobalArgs::augment_args(
        ClapCommand::new("ord")
            .long_about(CLI_LONG_ABOUT)
            .version(version::CLAP_VERSION)
            .arg_required_else_help(true)
            .subcommand_required(true),
    );
    for top in TopCommand::ALL {
        let mut sub = ClapCommand::new(top.cli_name())
            .about(top.about())
            .hide(top.is_hidden());
        for &alias in top.visible_aliases() {
            sub = sub.visible_alias(alias);
        }
        root = root.subcommand(sub);
    }
    if !expand_help_subcommand {
        root = root.disable_help_subcommand(true).subcommand(
            ClapCommand::new("help")
                .about("Print this message or the help of the given subcommand(s)"),
        );
    }
    root
}

/// Builds the scoped `clap::Command` for a classified [`CompletionScope`].
pub(super) fn build_completion_command(scope: CompletionScope) -> ClapCommand {
    match scope {
        CompletionScope::Registration => ClapCommand::new("ord"),
        CompletionScope::ShallowRoot => build_shallow_completion_command(false),
        CompletionScope::ShallowRootHelp => build_shallow_completion_command(true),
        CompletionScope::Scoped(stage_one) => attach_completers(build_scoped_command(stage_one)),
        CompletionScope::FullFallback => super::build_cli_command(),
    }
}

thread_local! {
    static COMPLETION_CWD: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

struct CompletionCwdGuard(Option<PathBuf>);

impl CompletionCwdGuard {
    fn enter(cwd: &Path) -> Self {
        let prev = COMPLETION_CWD.with(|slot| slot.replace(Some(cwd.to_path_buf())));
        Self(prev)
    }
}

impl Drop for CompletionCwdGuard {
    fn drop(&mut self) {
        let prev = self.0.take();
        COMPLETION_CWD.with(|slot| {
            slot.replace(prev);
        });
    }
}

fn completion_cwd() -> Option<PathBuf> {
    COMPLETION_CWD
        .with(|slot| slot.borrow().clone())
        .or_else(|| std::env::current_dir().ok())
}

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

/// In-process counterpart to [`try_handle_env_completion`] that reads
/// `COMPLETE`, `_CLAP_COMPLETE_INDEX`, and `_CLAP_IFS` from thread-local test
/// env overrides and resolves repositories against `cwd` without mutating
/// process-global environment variables or working directory.
pub(super) fn try_handle_env_completion_in_process(
    raw_args: &[OsString],
    cwd: &Path,
    stdout: &mut Vec<u8>,
) -> bool {
    let Some(val) = pqvcs_cli_core::env::var_os("COMPLETE") else {
        return false;
    };
    if val.is_empty() || val == OsStr::new("0") {
        return false;
    }
    let complete_index = pqvcs_cli_core::env::var_os("_CLAP_COMPLETE_INDEX");
    let scope = classify_completion_scope(raw_args, &val, complete_index.as_deref());
    let _cwd_guard = CompletionCwdGuard::enter(cwd);
    let mut cmd = build_completion_command(scope);
    cmd.build();

    let mut args: Vec<OsString> = raw_args.to_vec();
    let completer = if args.is_empty() {
        OsString::from("ord")
    } else {
        args.remove(0)
    };
    let escape_index = args
        .iter()
        .position(|a| *a == "--")
        .map(|i| i.saturating_add(1))
        .unwrap_or(args.len());
    args.drain(0..escape_index);

    let shells = Shells::builtins();
    let shell_key = Path::new(&val)
        .file_stem()
        .and_then(|s| s.to_str())
        .or_else(|| val.to_str())
        .unwrap_or_default();
    let Some(shell) = shells.completer(shell_key) else {
        return true;
    };
    if args.is_empty() {
        let completer_str = completer.to_string_lossy();
        let _ = shell.write_registration("COMPLETE", "ord", "ord", &completer_str, stdout);
        return true;
    }

    let ifs = pqvcs_cli_core::env::var("_CLAP_IFS").ok();
    let shell_name = shell.name();
    let index: usize = if matches!(shell_name, "fish" | "powershell") {
        args.len().saturating_sub(1)
    } else {
        complete_index
            .as_deref()
            .and_then(|v| v.to_str())
            .and_then(|s| s.parse().ok())
            .unwrap_or_default()
    };
    if shell_name == "zsh" && args.len() == index {
        args.push(OsString::new());
    }
    let Ok(completions) = clap_complete::engine::complete(&mut cmd, args, index, Some(cwd)) else {
        return true;
    };
    match shell_name {
        "bash" | "elvish" => {
            for (i, candidate) in completions.iter().enumerate() {
                if i != 0 {
                    let _ = write!(stdout, "{}", ifs.as_deref().unwrap_or("\n"));
                }
                let _ = write!(stdout, "{}", candidate.get_value().to_string_lossy());
            }
        }
        "fish" | "powershell" => {
            for candidate in &completions {
                let _ = write!(stdout, "{}", candidate.get_value().to_string_lossy());
                if let Some(help) = candidate.get_help() {
                    let _ = write!(
                        stdout,
                        "\t{}",
                        help.to_string().lines().next().unwrap_or_default()
                    );
                }
                let _ = writeln!(stdout);
            }
        }
        "zsh" => {
            for (i, candidate) in completions.iter().enumerate() {
                if i != 0 {
                    let _ = write!(stdout, "{}", ifs.as_deref().unwrap_or("\n"));
                }
                let val = candidate
                    .get_value()
                    .to_string_lossy()
                    .replace('\\', "\\\\")
                    .replace(':', "\\:");
                let _ = write!(stdout, "{val}");
                if let Some(help) = candidate.get_help() {
                    let help_line = help
                        .to_string()
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .replace('\\', "\\\\");
                    let _ = write!(stdout, ":{help_line}");
                }
            }
        }
        _ => {}
    }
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

/// Attaches dynamic [`ArgValueCompleter`] hooks to `ord`'s subcommand arguments
/// in place without reordering subcommands or positional arguments.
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
        "show" => with_arg_completer(sub, "revision", ArgValueCompleter::new(complete_revisions)),
        "log" => with_arg_completer(sub, "revision", ArgValueCompleter::new(complete_revisions)),
        "workspace" => sub.mut_subcommands(|nested| match nested.get_name() {
            "add" => with_arg_completer(
                nested,
                "revision",
                ArgValueCompleter::new(complete_revisions),
            ),
            "forget" => {
                with_arg_completer(nested, "name", ArgValueCompleter::new(complete_workspaces))
            }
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
    queue.push_back(view.working_copy.clone());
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
