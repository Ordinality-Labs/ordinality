//! `ord sparse` subcommands for managing Git sparse-checkout in colocated
//! repositories while preserving Ordinality's skip-worktree index tracking.

use std::ffi::OsStr;

use clap::{Args, Subcommand};
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::colocate::is_colocated;
use pqvcs_cli_git::git::config::read_uncached;
use pqvcs_cli_git::git::index::sparse_paths;
use pqvcs_kernel::KernelError;

use super::save::write_stdout;
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::json;
use crate::repo::LockMode;
use crate::CliError;

/// Stable schema tag for `ord sparse --json` payloads.
pub(crate) const SPARSE_JSON_SCHEMA: &str = "pqvcs/sparse/v1";

/// Subcommands of `ord sparse`.
#[derive(Debug, Subcommand)]
pub enum SparseCommand {
    /// Initialize Git sparse-checkout in a colocated repository.
    Init(SparseInitArgs),
    /// Replace the active sparse-checkout patterns or cone directories.
    Set(SparseSetArgs),
    /// Add patterns or cone directories to the active sparse-checkout list.
    Add(SparseAddArgs),
    /// List active sparse-checkout patterns and skip-worktree index entries.
    List(SparseListArgs),
    /// Disable sparse-checkout and materialize the full working tree.
    Disable(SparseDisableArgs),
}

/// Arguments of `ord sparse init`.
#[derive(Debug, Default, Args)]
pub struct SparseInitArgs {
    /// Enable cone mode (directory-based matching; Git default).
    #[arg(long, conflicts_with = "no_cone")]
    pub cone: bool,
    /// Disable cone mode and use gitignore-style path patterns.
    #[arg(long = "no-cone", conflicts_with = "cone")]
    pub no_cone: bool,
}

/// Arguments of `ord sparse set`.
#[derive(Debug, Args)]
pub struct SparseSetArgs {
    /// Use non-cone (gitignore-style) pattern matching.
    #[arg(long = "no-cone")]
    pub no_cone: bool,
    /// Directories (in cone mode) or path patterns (in `--no-cone` mode) to include.
    #[arg(required = true, value_name = "PATH")]
    pub paths: Vec<String>,
}

/// Arguments of `ord sparse add`.
#[derive(Debug, Args)]
pub struct SparseAddArgs {
    /// Directories (in cone mode) or path patterns (in `--no-cone` mode) to add.
    #[arg(required = true, value_name = "PATH")]
    pub paths: Vec<String>,
}

/// Arguments of `ord sparse list`.
#[derive(Debug, Default, Args)]
pub struct SparseListArgs {}

/// Arguments of `ord sparse disable`.
#[derive(Debug, Default, Args)]
pub struct SparseDisableArgs {}

fn validate_sparse_paths(paths: &[String]) -> Result<(), CliError> {
    for p in paths {
        if p.is_empty() || p.bytes().any(|b| b == 0) {
            return Err(KernelError::InvalidParams(
                "sparse path must be non-empty and contain no NUL bytes",
            )
            .into());
        }
    }
    Ok(())
}

fn open_colocated_git(
    ctx: &RunContext,
    lock_mode: LockMode,
) -> Result<(crate::repo::Repo, Git), CliError> {
    let repo = ctx.open_repo(lock_mode)?;
    if !is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    if matches!(lock_mode, LockMode::Write) {
        refuse_git_in_progress(&repo, false)?;
    }
    let git = Git::find(repo.root()).map_err(|reason| CliError::Git {
        command: "sparse-checkout".to_owned(),
        status: None,
        stderr: reason.0.to_owned(),
    })?;
    Ok((repo, git))
}

/// Ensures Git's `extensions.worktreeConfig` is enabled when operating in a
/// colocated repository with linked worktrees so `core.sparseCheckout` and
/// `core.sparseCheckoutCone` are written to per-worktree `config.worktree`
/// instead of the shared `.git/config`.
fn ensure_worktree_config_isolation(repo: &crate::repo::Repo, git: &Git) -> Result<(), CliError> {
    let has_linked_worktrees = repo.is_secondary_workspace()
        || git
            .common_dir()
            .join("worktrees")
            .read_dir()
            .is_ok_and(|mut entries| entries.next().is_some());
    if !has_linked_worktrees {
        return Ok(());
    }
    let enabled = git
        .run(
            &[
                OsStr::new("config"),
                OsStr::new("--bool"),
                OsStr::new("--get"),
                OsStr::new("extensions.worktreeConfig"),
            ],
            b"",
        )
        .ok()
        .is_some_and(|out| out.trim_ascii() == b"true");
    if enabled {
        return Ok(());
    }
    let _ = git.run(
        &[
            OsStr::new("config"),
            OsStr::new("core.repositoryFormatVersion"),
            OsStr::new("1"),
        ],
        b"",
    )?;
    let _ = git.run(
        &[
            OsStr::new("config"),
            OsStr::new("extensions.worktreeConfig"),
            OsStr::new("true"),
        ],
        b"",
    )?;
    Ok(())
}

fn read_sparse_state(git: &Git) -> Result<(bool, Vec<String>, Vec<String>), CliError> {
    let cfg = read_uncached(git)?;
    let patterns = if cfg.sparse_checkout {
        let out = git.run(&[OsStr::new("sparse-checkout"), OsStr::new("list")], b"")?;
        String::from_utf8_lossy(&out)
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect()
    } else {
        Vec::new()
    };
    let skipped = sparse_paths(git, &cfg)?
        .into_iter()
        .map(|p| String::from_utf8_lossy(&p).into_owned())
        .collect();
    Ok((cfg.sparse_checkout, patterns, skipped))
}

fn emit_sparse_output(
    ctx: &RunContext,
    command: &str,
    action: &str,
    sparse_checkout: bool,
    patterns: &[String],
    skipped: &[String],
) -> Result<(), CliError> {
    if ctx.is_json() {
        let out = json::success_stream(command, 384, |w| {
            w.object(|obj| {
                obj.field_str("schema", SPARSE_JSON_SCHEMA);
                obj.field_str("action", action);
                obj.field_bool("sparse_checkout", sparse_checkout);
                obj.field_array("patterns", |arr| {
                    for p in patterns {
                        arr.str(p);
                    }
                });
                obj.field_u64("skip_worktree_count", skipped.len() as u64);
                obj.field_array("skip_worktree_paths", |arr| {
                    for p in skipped {
                        arr.str(p);
                    }
                });
            });
        });
        return write_stdout(ctx, &out);
    }

    let mut out = String::new();
    match action {
        "list" => {
            if !sparse_checkout && patterns.is_empty() {
                out.push_str("Sparse checkout is disabled.\n");
            } else {
                for p in patterns {
                    out.push_str(p);
                    out.push('\n');
                }
            }
        }
        "init" => {
            out.push_str(&format!(
                "Initialized sparse checkout ({} path(s) marked skip-worktree).\n",
                skipped.len()
            ));
        }
        "set" => {
            out.push_str(&format!(
                "Updated sparse checkout ({} pattern(s), {} path(s) marked skip-worktree).\n",
                patterns.len(),
                skipped.len()
            ));
        }
        "add" => {
            out.push_str(&format!(
                "Added to sparse checkout ({} pattern(s), {} path(s) marked skip-worktree).\n",
                patterns.len(),
                skipped.len()
            ));
        }
        "disable" => {
            out.push_str("Disabled sparse checkout.\n");
        }
        _ => {}
    }
    write_stdout(ctx, &out)
}

/// Runs `ord sparse <subcommand>` (deprecated compatibility shim).
pub fn sparse(cmd: &SparseCommand, ctx: &RunContext) -> Result<(), CliError> {
    ctx.write_warning("`ord sparse` is deprecated; use `ord git sparse` instead.");
    sparse_with_prefix(cmd, ctx, "sparse")
}

/// Runs `ord git sparse <subcommand>`.
pub fn git_sparse(cmd: &SparseCommand, ctx: &RunContext) -> Result<(), CliError> {
    sparse_with_prefix(cmd, ctx, "git sparse")
}

fn sparse_with_prefix(
    cmd: &SparseCommand,
    ctx: &RunContext,
    command_prefix: &str,
) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    match cmd {
        SparseCommand::Init(args) => {
            let (repo, git) = open_colocated_git(ctx, LockMode::Write)?;
            ensure_worktree_config_isolation(&repo, &git)?;
            let mut git_args: Vec<&OsStr> = vec![OsStr::new("sparse-checkout"), OsStr::new("init")];
            if args.no_cone {
                git_args.push(OsStr::new("--no-cone"));
            } else {
                git_args.push(OsStr::new("--cone"));
            }
            let _ = git.run(&git_args, b"")?;
            let (enabled, patterns, skipped) = read_sparse_state(&git)?;
            let command = format!("{command_prefix} init");
            emit_sparse_output(ctx, &command, "init", enabled, &patterns, &skipped)
        }
        SparseCommand::Set(args) => {
            validate_sparse_paths(&args.paths)?;
            let (repo, git) = open_colocated_git(ctx, LockMode::Write)?;
            ensure_worktree_config_isolation(&repo, &git)?;
            let mut git_args: Vec<&OsStr> = vec![OsStr::new("sparse-checkout"), OsStr::new("set")];
            if args.no_cone {
                git_args.push(OsStr::new("--no-cone"));
            }
            git_args.push(OsStr::new("--"));
            for p in &args.paths {
                git_args.push(OsStr::new(p.as_str()));
            }
            let _ = git.run(&git_args, b"")?;
            let (enabled, patterns, skipped) = read_sparse_state(&git)?;
            let command = format!("{command_prefix} set");
            emit_sparse_output(ctx, &command, "set", enabled, &patterns, &skipped)
        }
        SparseCommand::Add(args) => {
            validate_sparse_paths(&args.paths)?;
            let (repo, git) = open_colocated_git(ctx, LockMode::Write)?;
            ensure_worktree_config_isolation(&repo, &git)?;
            let mut git_args: Vec<&OsStr> = vec![
                OsStr::new("sparse-checkout"),
                OsStr::new("add"),
                OsStr::new("--"),
            ];
            for p in &args.paths {
                git_args.push(OsStr::new(p.as_str()));
            }
            let _ = git.run(&git_args, b"")?;
            let (enabled, patterns, skipped) = read_sparse_state(&git)?;
            let command = format!("{command_prefix} add");
            emit_sparse_output(ctx, &command, "add", enabled, &patterns, &skipped)
        }
        SparseCommand::List(_) => {
            let (_repo, git) = open_colocated_git(ctx, LockMode::Read)?;
            let (enabled, patterns, skipped) = read_sparse_state(&git)?;
            let command = format!("{command_prefix} list");
            emit_sparse_output(ctx, &command, "list", enabled, &patterns, &skipped)
        }
        SparseCommand::Disable(_) => {
            let (repo, git) = open_colocated_git(ctx, LockMode::Write)?;
            ensure_worktree_config_isolation(&repo, &git)?;
            let _ = git.run(&[OsStr::new("sparse-checkout"), OsStr::new("disable")], b"")?;
            let (enabled, patterns, skipped) = read_sparse_state(&git)?;
            let command = format!("{command_prefix} disable");
            emit_sparse_output(ctx, &command, "disable", enabled, &patterns, &skipped)
        }
    }
}
