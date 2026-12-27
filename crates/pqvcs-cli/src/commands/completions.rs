//! `ord completions <shell>`: generates shell completion scripts (static or
//! dynamic) and Unix manual pages (`*.1`) for `ord` or `ordinality` without
//! requiring a repository, and supplies dynamic value completers for branches,
//! revisions, and stashes when invoked via `COMPLETE=<shell>`.

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Command as ClapCommand, ValueEnum};
use clap_complete::engine::{ArgValueCompleter, CompletionCandidate};
use clap_complete::env::Shells;
use clap_complete::{generate, Shell};
use clap_mangen::Man;
use pqvcs_cli_core::helpers::load_view;
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::{open_index_read_only, RunContext};
use crate::error::CliError;

/// Shells supported by `ord completions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CompletionShell {
    /// GNU Bash completion script.
    Bash,
    /// Zsh completion script.
    Zsh,
    /// Fish shell completion script.
    Fish,
    /// PowerShell completion script.
    Powershell,
}

impl CompletionShell {
    const fn to_clap_shell(self) -> Shell {
        match self {
            Self::Bash => Shell::Bash,
            Self::Zsh => Shell::Zsh,
            Self::Fish => Shell::Fish,
            Self::Powershell => Shell::PowerShell,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
            Self::Powershell => "powershell",
        }
    }
}

/// Arguments of `ord completions`.
#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Target shell to generate completions for (omit when using `--man-dir`).
    #[arg(value_enum, value_name = "SHELL", required_unless_present = "man_dir")]
    pub shell: Option<CompletionShell>,
    /// Executable name to embed in generated completion scripts or man pages
    /// (defaults to the invoked binary name, e.g. `ord` or `ordinality`).
    #[arg(long = "command-name", value_name = "NAME")]
    pub command_name: Option<String>,
    /// Emit a dynamic completion registration script that queries `ord` at tab-completion time.
    #[arg(long, conflicts_with = "man_dir")]
    pub dynamic: bool,
    /// Write Unix manual pages (`*.1`) for the command and all visible subcommands into `<DIR>`.
    #[arg(long = "man-dir", value_name = "DIR", conflicts_with = "shell")]
    pub man_dir: Option<PathBuf>,
}

/// Resolves the command name from `--command-name` or `argv[0]`, defaulting to
/// `"ord"` for unrecognized names.
fn resolve_command_name(explicit: Option<&str>) -> Result<String, CliError> {
    if let Some(name) = explicit {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(KernelError::InvalidParams(
                "command name must be non-empty ASCII alphanumeric, '-', or '_'",
            )
            .into());
        }
        return Ok(name.to_owned());
    }
    if let Some(arg0) = std::env::args_os().next()
        && let Some(stem) = Path::new(&arg0).file_stem().and_then(|s| s.to_str())
        && stem.eq_ignore_ascii_case("ordinality")
    {
        return Ok("ordinality".to_owned());
    }
    Ok("ord".to_owned())
}

/// Generates shell completions or Unix man pages to stdout or `--man-dir`.
pub fn completions(args: &CompletionsArgs, ctx: &RunContext) -> Result<(), CliError> {
    let cmd_name = resolve_command_name(args.command_name.as_deref())?;
    if let Some(man_dir) = &args.man_dir {
        return generate_man_pages(&cmd_name, man_dir, ctx);
    }
    let shell = args.shell.ok_or(KernelError::InvalidParams(
        "either <SHELL> or --man-dir <DIR> must be specified",
    ))?;
    ctx.presentation().verbose(&format!(
        "generating {} shell completions for {cmd_name}",
        shell.as_str()
    ));

    let mut buf = Vec::new();
    if args.dynamic {
        let shells = Shells::builtins();
        let completer = shells
            .completer(shell.as_str())
            .ok_or(KernelError::InvalidParams(
                "unsupported shell for dynamic completions",
            ))?;
        completer
            .write_registration("COMPLETE", &cmd_name, &cmd_name, &cmd_name, &mut buf)
            .map_err(|e| CliError::Io {
                path: PathBuf::from("standard output"),
                source: e,
            })?;
    } else {
        let mut cmd = crate::cli::build_cli_command();
        generate(shell.to_clap_shell(), &mut cmd, &cmd_name, &mut buf);
    }

    let mut out = ctx.stdout_writer();
    match out.write_all(&buf).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(CliError::Io {
            path: PathBuf::from("standard output"),
            source: e,
        }),
        _ => Ok(()),
    }
}

/// Generates `<cmd_name>.1` and `<cmd_name>-<subcommand>.1` Unix man pages
/// into `man_dir` using `clap_mangen`.
fn generate_man_pages(cmd_name: &str, man_dir: &Path, ctx: &RunContext) -> Result<(), CliError> {
    let target_dir = ctx.resolve_external(man_dir);
    fs::create_dir_all(&target_dir).map_err(|e| CliError::Io {
        path: target_dir.clone(),
        source: e,
    })?;

    let mut root = crate::cli::build_cli_command().bin_name(cmd_name.to_owned());
    root.build();
    let mut written = 0usize;

    write_man_file(&target_dir, &format!("{cmd_name}.1"), cmd_name, &root)?;
    written = written.saturating_add(1);

    for sub in root.get_subcommands() {
        if sub.is_hide_set() || sub.get_name() == "help" {
            continue;
        }
        let sub_name = sub.get_name();
        let page_name = format!("{cmd_name}-{sub_name}");
        let sub_cmd = sub.clone().bin_name(format!("{cmd_name} {sub_name}"));
        write_man_file(&target_dir, &format!("{page_name}.1"), &page_name, &sub_cmd)?;
        written = written.saturating_add(1);
    }

    ctx.presentation().verbose(&format!(
        "generated {written} man page(s) in {}",
        target_dir.display()
    ));
    Ok(())
}

fn write_man_file(
    dir: &Path,
    filename: &str,
    title: &str,
    cmd: &ClapCommand,
) -> Result<(), CliError> {
    let path = dir.join(filename);
    let mut buf = Vec::new();
    Man::new(cmd.clone())
        .title(title.to_ascii_uppercase())
        .render(&mut buf)
        .map_err(|e| CliError::Io {
            path: path.clone(),
            source: e,
        })?;
    fs::write(&path, &buf).map_err(|e| CliError::Io { path, source: e })
}

/// Builds the full `clap::Command` with dynamic value completers attached for
/// branches, revisions, and stashes (used by `CompleteEnv` when `COMPLETE` is set).
pub(crate) fn build_completable_cli_command() -> ClapCommand {
    let cmd = crate::cli::build_cli_command();
    let cmd = attach_arg_completer(cmd, &["switch"], "target", complete_branches);
    let cmd = attach_arg_completer(cmd, &["branch", "set"], "name", complete_branches);
    let cmd = attach_arg_completer(cmd, &["branch", "delete"], "name", complete_branches);

    let cmd = attach_arg_completer(cmd, &["rebase"], "source", complete_revisions);
    let cmd = attach_arg_completer(cmd, &["rebase"], "destination", complete_revisions);
    let cmd = attach_arg_completer(cmd, &["diff"], "revision", complete_revisions);
    let cmd = attach_arg_completer(cmd, &["show"], "revision", complete_revisions);
    let cmd = attach_arg_completer(cmd, &["log"], "revisions", complete_revisions);
    let cmd = attach_arg_completer(cmd, &["restore"], "from", complete_revisions);
    let cmd = attach_arg_completer(cmd, &["describe"], "revision", complete_revisions);
    let cmd = attach_arg_completer(cmd, &["squash"], "from", complete_revisions);
    let cmd = attach_arg_completer(cmd, &["squash"], "into", complete_revisions);
    let cmd = attach_arg_completer(cmd, &["split"], "revision", complete_revisions);
    let cmd = attach_arg_completer(cmd, &["abandon"], "revisions", complete_revisions);

    let cmd = attach_arg_completer(cmd, &["stash", "show"], "stash", complete_stashes);
    let cmd = attach_arg_completer(cmd, &["stash", "apply"], "stash", complete_stashes);
    let cmd = attach_arg_completer(cmd, &["stash", "pop"], "stash", complete_stashes);
    let cmd = attach_arg_completer(cmd, &["stash", "drop"], "stash", complete_stashes);
    let cmd = attach_arg_completer(cmd, &["shelve", "show"], "name", complete_stashes);
    let cmd = attach_arg_completer(cmd, &["shelve", "apply"], "name", complete_stashes);
    let cmd = attach_arg_completer(cmd, &["shelve", "pop"], "name", complete_stashes);
    attach_arg_completer(cmd, &["shelve", "drop"], "name", complete_stashes)
}

fn attach_arg_completer<F>(
    cmd: ClapCommand,
    path: &[&str],
    arg_id: &str,
    completer: F,
) -> ClapCommand
where
    F: Fn(&OsStr) -> Vec<CompletionCandidate> + Send + Sync + 'static,
{
    let Some((first, rest)) = path.split_first() else {
        if cmd.get_arguments().any(|a| a.get_id().as_str() == arg_id) {
            let pos_ids: Vec<String> = cmd
                .get_positionals()
                .map(|a| a.get_id().as_str().to_owned())
                .collect();
            let is_pos = pos_ids.iter().any(|id| id == arg_id);
            let mut updated = cmd.mut_arg(arg_id, |arg| arg.add(ArgValueCompleter::new(completer)));
            if is_pos {
                for (i, id) in pos_ids.iter().enumerate() {
                    let idx = i.saturating_add(1);
                    updated = updated.mut_arg(id, move |arg| arg.index(idx));
                }
            }
            return updated;
        }
        return cmd;
    };
    if !cmd.get_subcommands().any(|s| s.get_name() == *first) {
        return cmd;
    }
    let first_owned = (*first).to_owned();
    let rest_owned: Vec<String> = rest.iter().map(|s| (*s).to_owned()).collect();
    let arg_owned = arg_id.to_owned();
    cmd.mut_subcommand(&first_owned, move |sub| {
        let rest_refs: Vec<&str> = rest_owned.iter().map(String::as_str).collect();
        attach_arg_completer(sub, &rest_refs, &arg_owned, completer)
    })
}

fn open_repo_index_view_read_only() -> Option<(
    Repo,
    pqvcs_cli_core::ops::OpIndex,
    pqvcs_kernel::history::View,
)> {
    let cwd = std::env::current_dir().ok()?;
    let repo = Repo::open(&cwd, LockMode::Read).ok()?;
    let idx = open_index_read_only(&repo).ok()?;
    let view_id = idx.current_view()?.clone();
    let view = load_view(repo.store(), &view_id).ok()?;
    Some((repo, idx, view))
}

fn complete_branches(current: &OsStr) -> Vec<CompletionCandidate> {
    let prefix = current.to_string_lossy();
    let Some((_repo, _idx, view)) = open_repo_index_view_read_only() else {
        return Vec::new();
    };
    view.branches()
        .iter()
        .filter_map(|(name, _)| std::str::from_utf8(name).ok())
        .filter(|name| name.starts_with(prefix.as_ref()))
        .map(CompletionCandidate::new)
        .collect()
}

fn complete_revisions(current: &OsStr) -> Vec<CompletionCandidate> {
    let prefix = current.to_string_lossy();
    let mut candidates = Vec::new();
    if "@".starts_with(prefix.as_ref()) {
        candidates.push(CompletionCandidate::new("@").help(Some("Working-copy revision".into())));
    }
    let Some((_repo, _idx, view)) = open_repo_index_view_read_only() else {
        return candidates;
    };
    for (name, _) in view.branches() {
        if let Ok(s) = std::str::from_utf8(name)
            && s.starts_with(prefix.as_ref())
        {
            candidates.push(CompletionCandidate::new(s).help(Some("Branch".into())));
        }
    }
    for (name, _) in view.tags() {
        if let Ok(s) = std::str::from_utf8(name) {
            let tagged = format!("tag:{s}");
            if tagged.starts_with(prefix.as_ref()) {
                candidates.push(CompletionCandidate::new(tagged).help(Some("Tag".into())));
            }
        }
    }
    candidates
}

fn complete_stashes(current: &OsStr) -> Vec<CompletionCandidate> {
    let prefix = current.to_string_lossy();
    let Some((repo, idx, _view)) = open_repo_index_view_read_only() else {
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

    let mut candidates = Vec::new();
    for (index, (_op_id, stash_id)) in stack.iter().enumerate() {
        let label = format!("stash@{{{index}}}");
        let help = repo
            .store()
            .get(stash_id)
            .ok()
            .and_then(|raw| Change::decode(&raw).ok())
            .map(|c| {
                let text = String::from_utf8_lossy(&c.description);
                let first = text.lines().next().unwrap_or("").trim();
                first.to_owned()
            });
        if label.starts_with(prefix.as_ref()) {
            let mut cand = CompletionCandidate::new(label);
            if let Some(h) = &help
                && !h.is_empty()
            {
                cand = cand.help(Some(h.clone().into()));
            }
            candidates.push(cand);
        }
        if let Some(first_line) = help
            && let Some(named) = first_line.strip_prefix("ord-stash-name: ")
        {
            let named = named.trim();
            if !named.is_empty() && named.starts_with(prefix.as_ref()) {
                candidates
                    .push(CompletionCandidate::new(named).help(Some("Named signed stash".into())));
            }
        }
    }
    let shelves_dir = repo.dir().join("shelves");
    if let Ok(entries) = fs::read_dir(&shelves_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json")
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                && stem.starts_with(prefix.as_ref())
            {
                candidates.push(CompletionCandidate::new(stem).help(Some("Legacy shelf".into())));
            }
        }
    }
    candidates
}
