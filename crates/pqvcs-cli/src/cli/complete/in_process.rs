//! Shared dynamic shell completion runner (process and in-process) without
//! mutating process-global environment variables or working directory.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use clap_complete::engine::CompletionCandidate;
use clap_complete::env::Shells;
use pqvcs_cli_core::prefs::{expand_command_alias, is_builtin_command, LayeredPreferences};
use pqvcs_cli_core::repo::{LockProbeStatus, Repo};

use super::super::dispatch::{scan_leading_global_flags, LeadingScan, TopCommand};
use super::scope::{build_completion_command, classify_completion_scope_words, CompletionScope};

thread_local! {
    static COMPLETION_CWD: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

struct CompletionCwdGuard(Option<PathBuf>);

impl CompletionCwdGuard {
    fn enter(cwd: Option<&Path>) -> Self {
        let prev = COMPLETION_CWD.with(|slot| slot.replace(cwd.map(Path::to_path_buf)));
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

pub(super) fn completion_cwd() -> Option<PathBuf> {
    COMPLETION_CWD
        .with(|slot| slot.borrow().clone())
        .or_else(|| std::env::current_dir().ok())
}

#[derive(Debug, Default)]
struct LeadingCompletionScan {
    candidate_idx: Option<usize>,
    change_dir: Vec<PathBuf>,
    repository: Option<PathBuf>,
}

/// Scans `prefix[1..]` for leading global flags (`-C`, `-R`, `--repository`,
/// etc.) and an optional leading command/alias token strictly before the
/// completion cursor.
fn scan_leading_for_completion(prefix: &[OsString]) -> LeadingCompletionScan {
    let mut scan = LeadingCompletionScan::default();
    let mut idx: usize = 1;

    while let Some(arg) = prefix.get(idx) {
        let Some(text) = arg.to_str() else {
            return scan;
        };
        if matches!(text, "--" | "-h" | "--help" | "-V" | "--version") {
            return scan;
        }
        if text == "-C" {
            if let Some(dir) = prefix.get(idx.saturating_add(1)) {
                scan.change_dir.push(PathBuf::from(dir));
                idx = idx.saturating_add(2);
                continue;
            }
            return scan;
        }
        if let Some(rest) = text.strip_prefix("-C")
            && !rest.is_empty()
        {
            scan.change_dir.push(PathBuf::from(rest));
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "-R" || text == "--repository" {
            if let Some(dir) = prefix.get(idx.saturating_add(1)) {
                scan.repository = Some(PathBuf::from(dir));
                idx = idx.saturating_add(2);
                continue;
            }
            return scan;
        }
        if let Some(rest) = text.strip_prefix("--repository=") {
            scan.repository = Some(PathBuf::from(rest));
            idx = idx.saturating_add(1);
            continue;
        }
        if let Some(rest) = text.strip_prefix("-R")
            && !rest.is_empty()
        {
            scan.repository = Some(PathBuf::from(rest));
            idx = idx.saturating_add(1);
            continue;
        }
        if matches!(
            text,
            "--json" | "--no-pager" | "--non-interactive" | "-q" | "--quiet" | "-v" | "--verbose"
        ) {
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--color" || text == "--time" || text == "--lock-timeout" {
            if let Some(next) = prefix.get(idx.saturating_add(1))
                && !next.as_encoded_bytes().starts_with(b"-")
            {
                idx = idx.saturating_add(2);
                continue;
            }
            return scan;
        }
        if text.starts_with("--color=")
            || text.starts_with("--time=")
            || text.starts_with("--lock-timeout=")
        {
            idx = idx.saturating_add(1);
            continue;
        }
        if text.starts_with('-') {
            return scan;
        }
        scan.candidate_idx = Some(idx);
        return scan;
    }

    scan
}

fn resolve_completion_target_dir(
    base_cwd: Option<&Path>,
    change_dir: &[PathBuf],
    repository: Option<&Path>,
) -> Option<PathBuf> {
    if !change_dir.is_empty() && repository.is_some() {
        return None;
    }
    if let Some(repo_path) = repository {
        return if repo_path.is_absolute() {
            Some(repo_path.to_path_buf())
        } else {
            base_cwd.map(|cwd| cwd.join(repo_path))
        };
    }
    if change_dir.is_empty() {
        return base_cwd.map(Path::to_path_buf);
    }
    let mut dir: Option<PathBuf> = base_cwd.map(Path::to_path_buf);
    for step in change_dir {
        if step.is_absolute() {
            dir = Some(step.clone());
        } else {
            let cur = dir.as_mut()?;
            cur.push(step);
        }
    }
    dir
}

fn load_completion_command_aliases(target_dir: Option<&Path>) -> BTreeMap<String, String> {
    let repo_dir = target_dir.and_then(|dir| {
        Repo::open_read_only_nonblocking(dir)
            .ok()
            .and_then(|(repo, lock_status)| {
                (lock_status == LockProbeStatus::Available).then(|| repo.dir().to_path_buf())
            })
    });
    if let Some(dir) = repo_dir.as_deref()
        && let Ok(prefs) = LayeredPreferences::load(Some(dir))
    {
        return prefs.command_aliases();
    }
    LayeredPreferences::load(None)
        .map(|prefs| prefs.command_aliases())
        .unwrap_or_default()
}

/// Expands a leading command alias token strictly before `cursor_index`,
/// splicing the expanded tokens into `words` and shifting `cursor_index` by
/// `expanded.len() - 1`.
///
/// Degrades silently on built-in commands, unknown tokens, alias cycles,
/// excessive depth, or malformed quotes.
pub(in crate::cli) fn rewrite_leading_command_alias(
    words: &mut Vec<OsString>,
    cursor_index: &mut usize,
    aliases: &BTreeMap<String, String>,
) {
    let prefix_end = (*cursor_index).min(words.len());
    let Some(prefix) = words.get(..prefix_end) else {
        return;
    };
    let scan = scan_leading_for_completion(prefix);
    if !scan.change_dir.is_empty() && scan.repository.is_some() {
        return;
    }
    let Some(candidate_idx) = scan.candidate_idx else {
        return;
    };
    if candidate_idx >= *cursor_index {
        return;
    }
    let Some(token) = words.get(candidate_idx).and_then(|v| v.to_str()) else {
        return;
    };
    let Ok(Some(expanded)) = expand_command_alias(token, aliases) else {
        return;
    };
    if expanded.is_empty() {
        return;
    }
    let shift = expanded.len().saturating_sub(1);
    words.splice(
        candidate_idx..=candidate_idx,
        expanded.into_iter().map(OsString::from),
    );
    *cursor_index = cursor_index.saturating_add(shift);
}

/// Returns the current UTF-8 prefix when `scope` is [`CompletionScope::ShallowRoot`]
/// and the cursor sits at the root subcommand position (not completing a flag,
/// flag value, `--` escape, or anything after an existing command token).
fn root_alias_prefix(
    scope: CompletionScope,
    words: &[OsString],
    cursor_index: usize,
) -> Option<String> {
    if scope != CompletionScope::ShallowRoot {
        return None;
    }
    let prefix_end = cursor_index.min(words.len());
    let prefix = words.get(..prefix_end)?;
    if !matches!(scan_leading_global_flags(prefix, 1), LeadingScan::EndOfArgs) {
        return None;
    }
    let current = match words.get(cursor_index) {
        Some(raw) => raw.to_str()?,
        None => "",
    };
    if current.starts_with('-') {
        return None;
    }
    Some(current.to_owned())
}

/// Appends prefix-matched effective user command aliases as completion
/// candidates (excluding built-in commands and `help`) with escaped
/// `alias: <target>` help text.
pub(in crate::cli) fn append_root_command_alias_candidates(
    prefix: &str,
    command_aliases: &BTreeMap<String, String>,
    completions: &mut Vec<CompletionCandidate>,
) {
    for (name, target) in command_aliases {
        if is_builtin_command(name) || TopCommand::from_name(name).is_some() || name == "help" {
            continue;
        }
        if !name.starts_with(prefix) {
            continue;
        }
        let escaped = crate::display::escape(target.as_bytes());
        completions.push(
            CompletionCandidate::new(name.as_str()).help(Some(format!("alias: {escaped}").into())),
        );
    }
}

fn run_env_completion<W: Write>(
    shell_env: &OsStr,
    complete_index: Option<&OsStr>,
    ifs: Option<&str>,
    raw_args: &[OsString],
    cwd: Option<&Path>,
    out: &mut W,
) -> bool {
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
    let shell_key = Path::new(shell_env)
        .file_stem()
        .and_then(|s| s.to_str())
        .or_else(|| shell_env.to_str())
        .unwrap_or_default();
    let Some(shell) = shells.completer(shell_key) else {
        return true;
    };
    if args.is_empty() {
        let completer_str = completer.to_string_lossy();
        let _ = shell.write_registration("COMPLETE", "ord", "ord", &completer_str, out);
        return true;
    }

    let shell_name = shell.name();
    let mut index: usize = if matches!(shell_name, "fish" | "powershell") {
        args.len().saturating_sub(1)
    } else {
        complete_index
            .and_then(|v| v.to_str())
            .and_then(|s| s.parse().ok())
            .unwrap_or_default()
    };
    if shell_name == "zsh" && args.len() == index {
        args.push(OsString::new());
    }

    let initial_prefix_end = index.min(args.len());
    let initial_scan = args
        .get(..initial_prefix_end)
        .map(scan_leading_for_completion)
        .unwrap_or_default();
    let needs_leading_alias = !(!initial_scan.change_dir.is_empty()
        && initial_scan.repository.is_some())
        && initial_scan
            .candidate_idx
            .filter(|&candidate_idx| candidate_idx < index)
            .and_then(|candidate_idx| args.get(candidate_idx))
            .and_then(|arg| arg.to_str())
            .is_some_and(|token| !is_builtin_command(token));
    let mut command_aliases: Option<BTreeMap<String, String>> = None;
    if needs_leading_alias {
        let alias_target_dir = resolve_completion_target_dir(
            cwd,
            &initial_scan.change_dir,
            initial_scan.repository.as_deref(),
        );
        let aliases = load_completion_command_aliases(alias_target_dir.as_deref());
        rewrite_leading_command_alias(&mut args, &mut index, &aliases);
        command_aliases = Some(aliases);
    }

    let final_prefix_end = index.min(args.len());
    let final_scan = args
        .get(..final_prefix_end)
        .map(scan_leading_for_completion)
        .unwrap_or_default();
    let effective_cwd = resolve_completion_target_dir(
        cwd,
        &final_scan.change_dir,
        final_scan.repository.as_deref(),
    )
    .filter(|dir| dir.is_dir())
    .or_else(|| cwd.map(Path::to_path_buf));

    let scope = classify_completion_scope_words(&args, index);
    let alias_prefix = root_alias_prefix(scope, &args, index);
    let _cwd_guard = CompletionCwdGuard::enter(effective_cwd.as_deref());
    let mut cmd = build_completion_command(scope);
    cmd.build();

    let Ok(mut completions) =
        clap_complete::engine::complete(&mut cmd, args, index, effective_cwd.as_deref())
    else {
        return true;
    };
    if let Some(prefix) = alias_prefix.as_deref() {
        let aliases = command_aliases.get_or_insert_with(|| {
            let alias_target_dir = resolve_completion_target_dir(
                cwd,
                &initial_scan.change_dir,
                initial_scan.repository.as_deref(),
            );
            load_completion_command_aliases(alias_target_dir.as_deref())
        });
        append_root_command_alias_candidates(prefix, aliases, &mut completions);
    }
    match shell_name {
        "bash" | "elvish" => {
            for (i, candidate) in completions.iter().enumerate() {
                if i != 0 {
                    let _ = write!(out, "{}", ifs.unwrap_or("\n"));
                }
                let _ = write!(out, "{}", candidate.get_value().to_string_lossy());
            }
        }
        "fish" | "powershell" => {
            for candidate in &completions {
                let _ = write!(out, "{}", candidate.get_value().to_string_lossy());
                if let Some(help) = candidate.get_help() {
                    let _ = write!(
                        out,
                        "\t{}",
                        help.to_string().lines().next().unwrap_or_default()
                    );
                }
                let _ = writeln!(out);
            }
        }
        "zsh" => {
            for (i, candidate) in completions.iter().enumerate() {
                if i != 0 {
                    let _ = write!(out, "{}", ifs.unwrap_or("\n"));
                }
                let val = candidate
                    .get_value()
                    .to_string_lossy()
                    .replace('\\', "\\\\")
                    .replace(':', "\\:");
                let _ = write!(out, "{val}");
                if let Some(help) = candidate.get_help() {
                    let help_line = help
                        .to_string()
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .replace('\\', "\\\\");
                    let _ = write!(out, ":{help_line}");
                }
            }
        }
        _ => {}
    }
    true
}

/// Process-level dynamic shell completion entrypoint reading `COMPLETE`,
/// `_CLAP_COMPLETE_INDEX`, and `_CLAP_IFS` from process environment variables
/// and writing completions to stdout without mutating process-global state.
pub(super) fn run_process_env_completion() -> bool {
    let Some(val) = std::env::var_os("COMPLETE") else {
        return false;
    };
    if val.is_empty() || val == OsStr::new("0") {
        return false;
    }
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    let complete_index = std::env::var_os("_CLAP_COMPLETE_INDEX");
    let ifs = std::env::var("_CLAP_IFS").ok();
    let current_dir = std::env::current_dir().ok();
    let mut stdout = BufWriter::new(std::io::stdout().lock());
    let handled = run_env_completion(
        &val,
        complete_index.as_deref(),
        ifs.as_deref(),
        &raw_args,
        current_dir.as_deref(),
        &mut stdout,
    );
    let _ = stdout.flush();
    handled
}

/// In-process counterpart to [`super::try_handle_env_completion`] that reads
/// `COMPLETE`, `_CLAP_COMPLETE_INDEX`, and `_CLAP_IFS` from thread-local test
/// env overrides and resolves repositories against `cwd` without mutating
/// process-global environment variables or working directory.
pub(in crate::cli) fn try_handle_env_completion_in_process(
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
    let ifs = pqvcs_cli_core::env::var("_CLAP_IFS").ok();
    run_env_completion(
        &val,
        complete_index.as_deref(),
        ifs.as_deref(),
        raw_args,
        Some(cwd),
        stdout,
    )
}
