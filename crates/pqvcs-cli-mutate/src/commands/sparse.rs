//! `ord sparse` subcommands for managing Git sparse-checkout in colocated
//! repositories while preserving Ordinality's skip-worktree index tracking.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;

use clap::{Args, Subcommand};
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::colocate::is_colocated;
use pqvcs_cli_git::git::config::{
    find_and_read, find_and_read_read_only, read as read_git_config, FoundGitConfig, GitConfig,
};
use pqvcs_cli_git::git::index::sparse_paths;
use pqvcs_cli_git::git::promisor::{
    collect_promisor_entries_in_tree, fetch_promisor_oids, hydrate_promisor_entries, PromisorEntry,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::open_index_read_only;
use super::save::write_stdout;
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::json;
use crate::repo::{LockMode, Repo};
use crate::wc::state::{fingerprint_of_metadata, mtime_ns, Entry, PathState, WcRecord, WcState};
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
) -> Result<(crate::repo::Repo, Git, GitConfig), CliError> {
    let repo = ctx.open_repo(lock_mode)?;
    if !is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    if matches!(lock_mode, LockMode::Write) {
        refuse_git_in_progress(&repo, false)?;
    }
    let found = match lock_mode {
        LockMode::Read => find_and_read_read_only(&repo)?,
        LockMode::Write => find_and_read(&repo)?,
    };
    let (git, cfg) = match found {
        FoundGitConfig::Ready(git, cfg) => (git, *cfg),
        FoundGitConfig::Unavailable(reason) => {
            return Err(CliError::Git {
                command: "sparse-checkout".to_owned(),
                status: None,
                stderr: reason.0.to_owned(),
            });
        }
    };
    Ok((repo, git, cfg))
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

fn read_sparse_state(
    git: &Git,
    cfg: &GitConfig,
    precomputed_skipped: Option<&[Vec<u8>]>,
) -> Result<(bool, Vec<String>, Vec<String>), CliError> {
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
    let skipped = match precomputed_skipped {
        Some(paths) => paths
            .iter()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect(),
        None => sparse_paths(git, cfg)?
            .into_iter()
            .map(|p| String::from_utf8_lossy(&p).into_owned())
            .collect(),
    };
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

fn current_wc_tree(repo: &Repo) -> Result<Option<pqvcs_kernel::hash::ObjectId>, CliError> {
    let idx = open_index_read_only(repo)?;
    let Some(view_id) = idx.current_view() else {
        return Ok(None);
    };
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let wc_id = repo.workspace_working_copy(&view)?;
    let change = Change::decode(&repo.store().get(wc_id)?).map_err(KernelError::from)?;
    Ok(Some(change.tree))
}

fn path_matches_cone_dirs(path: &[u8], dirs: &[String], include_root_files: bool) -> bool {
    if include_root_files && !path.contains(&b'/') {
        return true;
    }
    for raw in dirs {
        let trimmed = raw.trim_matches('/');
        if trimmed.is_empty() {
            return true;
        }
        let prefix = trimmed.as_bytes();
        if path == prefix || (path.starts_with(prefix) && path.get(prefix.len()) == Some(&b'/')) {
            return true;
        }
    }
    false
}

fn dir_may_match_cone_dirs(dir: &[u8], dirs: &[String]) -> bool {
    for raw in dirs {
        let trimmed = raw.trim_matches('/');
        if trimmed.is_empty() {
            return true;
        }
        let prefix = trimmed.as_bytes();
        if dir == prefix
            || (dir.starts_with(prefix) && dir.get(prefix.len()) == Some(&b'/'))
            || (prefix.starts_with(dir) && prefix.get(dir.len()) == Some(&b'/'))
        {
            return true;
        }
    }
    false
}

fn prefetch_promisor_for_sparse(
    repo: &Repo,
    git: &Git,
    cfg: &GitConfig,
    include_path: impl Fn(&[u8]) -> bool,
    include_dir: impl Fn(&[u8]) -> bool,
) -> Result<Option<pqvcs_kernel::hash::ObjectId>, CliError> {
    if !cfg.is_partial_clone() {
        return Ok(None);
    }
    let Some(tree_id) = current_wc_tree(repo)? else {
        return Ok(None);
    };
    let entries =
        collect_promisor_entries_in_tree(repo.store(), &tree_id, include_path, include_dir)?;
    if !entries.is_empty() {
        let oids: Vec<_> = entries.iter().map(|e| e.promisor.id.clone()).collect();
        fetch_promisor_oids(git, cfg, &oids)?;
    }
    Ok(Some(tree_id))
}

fn hydrate_in_cone_promisor_entries(
    repo: &Repo,
    git: &Git,
    cfg: &GitConfig,
    tree_id: Option<&pqvcs_kernel::hash::ObjectId>,
    skipped: &[Vec<u8>],
    include_dir: impl Fn(&[u8]) -> bool,
) -> Result<(), CliError> {
    if !cfg.is_partial_clone() {
        return Ok(());
    }
    let Some(tree_id) = tree_id else {
        return Ok(());
    };
    let skipped_set: HashSet<&[u8]> = skipped.iter().map(Vec::as_slice).collect();
    let entries: Vec<PromisorEntry> = collect_promisor_entries_in_tree(
        repo.store(),
        tree_id,
        |path| !skipped_set.contains(path),
        include_dir,
    )?;
    if entries.is_empty() {
        return Ok(());
    }
    let _replacements = repo.with_store_batch(|batch| {
        hydrate_promisor_entries(repo, batch, git, cfg, Some(tree_id), &entries)
    })?;

    let mut wc_state = WcState::load(repo)?;
    let mut updated = false;
    for entry in &entries {
        let rel = String::from_utf8_lossy(&entry.path);
        let disk_path = repo
            .root()
            .join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        if let Ok(meta) = fs::symlink_metadata(&disk_path) {
            let record = WcRecord {
                state: PathState::Normal(Entry {
                    kind: entry.kind,
                    target: entry.target.clone(),
                }),
                size: meta.len(),
                mtime_ns: mtime_ns(&meta),
                fingerprint: fingerprint_of_metadata(&meta),
            };
            wc_state.records.insert(entry.path.clone(), record);
            updated = true;
        }
    }
    if updated {
        wc_state.save(repo)?;
    }
    Ok(())
}

fn run_git_sparse(git: &Git, cfg: &GitConfig, args: &[&OsStr]) -> Result<(), CliError> {
    if cfg.is_partial_clone() {
        let _ = git.run_no_lazy_fetch(args, b"")?;
    } else {
        let _ = git.run(args, b"")?;
    }
    Ok(())
}

fn sparse_with_prefix(
    cmd: &SparseCommand,
    ctx: &RunContext,
    command_prefix: &str,
) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    match cmd {
        SparseCommand::Init(args) => {
            let (repo, git, _cfg) = open_colocated_git(ctx, LockMode::Write)?;
            ensure_worktree_config_isolation(&repo, &git)?;
            let mut git_args: Vec<&OsStr> = vec![OsStr::new("sparse-checkout"), OsStr::new("init")];
            if args.no_cone {
                git_args.push(OsStr::new("--no-cone"));
            } else {
                git_args.push(OsStr::new("--cone"));
            }
            let _ = git.run(&git_args, b"")?;
            let updated_cfg = read_git_config(&git, &repo)?;
            let (enabled, patterns, skipped) = read_sparse_state(&git, &updated_cfg, None)?;
            let command = format!("{command_prefix} init");
            emit_sparse_output(ctx, &command, "init", enabled, &patterns, &skipped)
        }
        SparseCommand::Set(args) => {
            validate_sparse_paths(&args.paths)?;
            let (repo, git, cfg) = open_colocated_git(ctx, LockMode::Write)?;
            ensure_worktree_config_isolation(&repo, &git)?;
            let tree_id = prefetch_promisor_for_sparse(
                &repo,
                &git,
                &cfg,
                |path| {
                    if args.no_cone {
                        true
                    } else {
                        path_matches_cone_dirs(path, &args.paths, true)
                    }
                },
                |dir| {
                    if args.no_cone {
                        true
                    } else {
                        dir_may_match_cone_dirs(dir, &args.paths)
                    }
                },
            )?;
            let mut git_args: Vec<&OsStr> = vec![OsStr::new("sparse-checkout"), OsStr::new("set")];
            if args.no_cone {
                git_args.push(OsStr::new("--no-cone"));
            }
            git_args.push(OsStr::new("--"));
            for p in &args.paths {
                git_args.push(OsStr::new(p.as_str()));
            }
            run_git_sparse(&git, &cfg, &git_args)?;
            let updated_cfg = read_git_config(&git, &repo)?;
            let skipped_bytes = sparse_paths(&git, &updated_cfg)?;
            hydrate_in_cone_promisor_entries(
                &repo,
                &git,
                &updated_cfg,
                tree_id.as_ref(),
                &skipped_bytes,
                |dir| {
                    if args.no_cone {
                        true
                    } else {
                        dir_may_match_cone_dirs(dir, &args.paths)
                    }
                },
            )?;
            let (enabled, patterns, skipped) =
                read_sparse_state(&git, &updated_cfg, Some(&skipped_bytes))?;
            let command = format!("{command_prefix} set");
            emit_sparse_output(ctx, &command, "set", enabled, &patterns, &skipped)
        }
        SparseCommand::Add(args) => {
            validate_sparse_paths(&args.paths)?;
            let (repo, git, cfg) = open_colocated_git(ctx, LockMode::Write)?;
            ensure_worktree_config_isolation(&repo, &git)?;
            let tree_id = prefetch_promisor_for_sparse(
                &repo,
                &git,
                &cfg,
                |path| path_matches_cone_dirs(path, &args.paths, false),
                |dir| dir_may_match_cone_dirs(dir, &args.paths),
            )?;
            let mut git_args: Vec<&OsStr> = vec![
                OsStr::new("sparse-checkout"),
                OsStr::new("add"),
                OsStr::new("--"),
            ];
            for p in &args.paths {
                git_args.push(OsStr::new(p.as_str()));
            }
            run_git_sparse(&git, &cfg, &git_args)?;
            let updated_cfg = read_git_config(&git, &repo)?;
            let skipped_bytes = sparse_paths(&git, &updated_cfg)?;
            hydrate_in_cone_promisor_entries(
                &repo,
                &git,
                &updated_cfg,
                tree_id.as_ref(),
                &skipped_bytes,
                |_| true,
            )?;
            let (enabled, patterns, skipped) =
                read_sparse_state(&git, &updated_cfg, Some(&skipped_bytes))?;
            let command = format!("{command_prefix} add");
            emit_sparse_output(ctx, &command, "add", enabled, &patterns, &skipped)
        }
        SparseCommand::List(_) => {
            let (_repo, git, cfg) = open_colocated_git(ctx, LockMode::Read)?;
            let (enabled, patterns, skipped) = read_sparse_state(&git, &cfg, None)?;
            let command = format!("{command_prefix} list");
            emit_sparse_output(ctx, &command, "list", enabled, &patterns, &skipped)
        }
        SparseCommand::Disable(_) => {
            let (repo, git, cfg) = open_colocated_git(ctx, LockMode::Write)?;
            ensure_worktree_config_isolation(&repo, &git)?;
            let tree_id = prefetch_promisor_for_sparse(&repo, &git, &cfg, |_| true, |_| true)?;
            run_git_sparse(
                &git,
                &cfg,
                &[OsStr::new("sparse-checkout"), OsStr::new("disable")],
            )?;
            let updated_cfg = read_git_config(&git, &repo)?;
            let skipped_bytes = sparse_paths(&git, &updated_cfg)?;
            hydrate_in_cone_promisor_entries(
                &repo,
                &git,
                &updated_cfg,
                tree_id.as_ref(),
                &skipped_bytes,
                |_| true,
            )?;
            let (enabled, patterns, skipped) =
                read_sparse_state(&git, &updated_cfg, Some(&skipped_bytes))?;
            let command = format!("{command_prefix} disable");
            emit_sparse_output(ctx, &command, "disable", enabled, &patterns, &skipped)
        }
    }
}

#[cfg(test)]
mod tests;
