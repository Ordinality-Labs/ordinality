//! `ord git colocate`, `ord git sync`, `ord git fetch`, `ord git push`, and
//! the machine-readable `ord git mapping`.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt::Write as _;

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::HeadState;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::RunContext;
use crate::display::escape;
use crate::git::binary::Git;
use crate::git::import::ImportSummary;
use crate::git::sync::{ExportSummary, RefChangeKind};
use crate::git::{lfs, submodule};
use crate::json::{self, Json};
use crate::keys::LazySigner;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::wc::tree::{flatten, EmptyDirs};
use crate::CliError;

/// Stable schema tag for `ord git colocate --json` payloads.
pub const GIT_COLOCATE_JSON_SCHEMA: &str = "pqvcs/git-colocate/v1";
/// Stable schema tag for `ord git sync --json` payloads.
pub const GIT_SYNC_JSON_SCHEMA: &str = "pqvcs/git-sync/v1";
/// Stable schema tag for `ord git fetch --json` payloads.
pub const GIT_FETCH_JSON_SCHEMA: &str = "pqvcs/git-fetch/v1";
/// Stable schema tag for `ord git push --json` payloads.
pub const GIT_PUSH_JSON_SCHEMA: &str = "pqvcs/git-push/v1";

/// Commands for the colocated Git bridge.
#[derive(Debug, Subcommand)]
pub enum GitCommand {
    /// Set up colocation with Git.
    Colocate(ColocateArgs),
    /// Import from and export to colocated Git.
    Sync(SyncArgs),
    /// Fetch from a Git remote and immediately sync remote-tracking refs into Ordinality.
    Fetch(FetchArgs),
    /// Export local changes, push to a Git remote, and sync updated remote-tracking refs.
    Push(PushArgs),
    /// Delegate Git LFS operations and keep Ordinality synchronized.
    Lfs(LfsArgs),
    /// Delegate Git submodule operations and keep Ordinality synchronized.
    Submodule(SubmoduleArgs),
    /// List every Git commit the Repository records, with its Revision.
    Mapping(MappingArgs),
}

/// Arguments of `ord git colocate`.
#[derive(Debug, Default, Args)]
pub struct ColocateArgs {
    /// Emit machine-readable JSON under the ordinality.cli.v1 envelope.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord git sync`.
#[derive(Debug, Default, Args)]
pub struct SyncArgs {
    /// Emit machine-readable JSON under the ordinality.cli.v1 envelope.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord git fetch`.
#[derive(Debug, Args)]
pub struct FetchArgs {
    /// Remove remote-tracking references that no longer exist on the remote.
    #[arg(long)]
    pub prune: bool,
    /// Fetch all configured remotes.
    #[arg(long, conflicts_with = "remote")]
    pub all: bool,
    /// Emit machine-readable JSON under the ordinality.cli.v1 envelope.
    #[arg(long)]
    pub json: bool,
    /// Remote name to fetch from (defaults to Git's configured remote).
    pub remote: Option<String>,
    /// Optional refspecs to fetch.
    pub refspecs: Vec<String>,
}

/// Arguments of `ord git push`.
#[derive(Debug, Args)]
pub struct PushArgs {
    /// Push all local branches in the current stack using `--force-with-lease`.
    #[arg(long, conflicts_with = "refspecs")]
    pub stack: bool,
    /// Force-update remote refs safely using `--force-with-lease`.
    #[arg(long)]
    pub force: bool,
    /// Set upstream tracking for pushed branches.
    #[arg(short = 'u', long)]
    pub set_upstream: bool,
    /// Show the target remote, planned branches, and force mode without pushing.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Include the remote's trunk branch when pushing with `--stack`.
    #[arg(long, requires = "stack")]
    pub include_trunk: bool,
    /// Skip repository `pre-push` hooks (allowed for human device signers only; refused in `ord agent` runs).
    #[arg(long)]
    pub no_verify: bool,
    /// Emit machine-readable JSON under the ordinality.cli.v1 envelope.
    #[arg(long)]
    pub json: bool,
    /// Remote name to push to (defaults to the branch's configured remote or `origin`).
    pub remote: Option<String>,
    /// Optional refspecs to push (defaults to the current branch).
    pub refspecs: Vec<String>,
}

/// Arguments of `ord git lfs`.
#[derive(Debug, Args)]
pub struct LfsArgs {
    /// Git LFS subcommand to run.
    #[command(subcommand)]
    pub command: LfsCommand,
}

/// Subcommands of `ord git lfs`.
#[derive(Debug, Subcommand)]
pub enum LfsCommand {
    /// Download and check out Git LFS objects, then sync Ordinality.
    Pull(GitPassthroughArgs),
    /// Download Git LFS objects without modifying the working tree.
    Fetch(GitPassthroughArgs),
    /// Upload Git LFS objects to a Git remote.
    Push(GitPassthroughArgs),
    /// Populate working-tree files from local Git LFS storage, then sync Ordinality.
    Checkout(GitPassthroughArgs),
    /// Show Git LFS status for the working tree.
    Status(GitPassthroughArgs),
}

/// Arguments of `ord git submodule`.
#[derive(Debug, Args)]
pub struct SubmoduleArgs {
    /// Git submodule subcommand to run.
    #[command(subcommand)]
    pub command: SubmoduleCommand,
}

/// Subcommands of `ord git submodule`.
#[derive(Debug, Subcommand)]
pub enum SubmoduleCommand {
    /// Initialize recorded submodules, then sync Ordinality.
    Init(GitPassthroughArgs),
    /// Update registered submodules to match recorded commits, then sync Ordinality.
    Update(GitPassthroughArgs),
    /// Synchronize submodules' remote URL configuration, then sync Ordinality.
    Sync(GitPassthroughArgs),
    /// Show the status of submodules.
    Status(GitPassthroughArgs),
    /// Add a new Git submodule, then sync Ordinality.
    Add(GitPassthroughArgs),
}

/// Trailing arguments forwarded directly to a delegated Git subcommand.
#[derive(Debug, Args)]
pub struct GitPassthroughArgs {
    /// Additional arguments forwarded directly to Git.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,
}

/// Arguments of `ord git mapping`.
#[derive(Debug, Args)]
pub struct MappingArgs {
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Runs a Git bridge command.
pub fn git(command: &GitCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        GitCommand::Colocate(args) => colocate(args, ctx),
        GitCommand::Sync(args) => sync(args, ctx),
        GitCommand::Fetch(args) => fetch(args, ctx),
        GitCommand::Push(args) => push(args, ctx),
        GitCommand::Lfs(args) => git_lfs(args, ctx),
        GitCommand::Submodule(args) => git_submodule(args, ctx),
        GitCommand::Mapping(args) => mapping(args, ctx),
    }
}

/// Opens the repository with its writing lock and locates the key store.
fn open_write(ctx: &RunContext) -> Result<(Repo, OpIndex, KeyStore), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let idx = super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    Ok((repo, idx, key_store))
}

/// Prints `<Git_ID> <Revision>` per line, sorted, for every Git commit in the
/// replayed Mapping, including commits of older and undone exports and imports.
/// Reads under the shared lock, like `ord log`, and warns on stderr if `.git`
/// has moved ahead of the last sync without mutating the repository.
fn mapping(args: &MappingArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    crate::git::import::warn_if_git_stale(&repo, &idx);
    let mapping = crate::git::mapping::load(&repo, &idx)?;
    let mut entries: Vec<(String, String)> = mapping
        .commits()
        .map(|(git, revision)| (hex::encode(git.bytes()), revision.render()))
        .collect();
    entries.sort_unstable();
    if args.json {
        let entries = entries
            .into_iter()
            .map(|(git, revision)| {
                Json::Object(vec![
                    ("git", Json::text(git)),
                    ("revision", Json::text(revision)),
                ])
            })
            .collect();
        super::log::print(&json::success(
            "git mapping",
            Json::Object(vec![("entries", Json::Array(entries))]),
        ))
    } else {
        let mut lines = String::new();
        for (git, revision) in entries {
            lines.push_str(&format!("{git} {revision}\n"));
        }
        super::log::print(&lines)
    }
}

fn colocate(args: &ColocateArgs, ctx: &RunContext) -> Result<(), CliError> {
    let (repo, mut idx, key_store) = open_write(ctx)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    if crate::git::colocate::read_config(&repo)?.is_some() {
        if args.json {
            let out = json::success_stream("git colocate", 192, |w| {
                w.object(|obj| {
                    obj.field_str("schema", GIT_COLOCATE_JSON_SCHEMA);
                    obj.field_bool("already_colocated", true);
                    obj.field_bool("colocated", true);
                });
            });
            return super::save::write_stdout(&out);
        }
        return super::save::write_stdout("already colocated with Git; nothing to do\n");
    }
    crate::git::colocate::colocate(&repo)?;
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    super::save::print_snapshot_warnings(&report);
    let git_dir = bridge.git().map(|g| g.git_dir().to_path_buf());
    let git_config = bridge.config().cloned();
    super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
    if args.json {
        let out = json::success_stream("git colocate", 256, |w| {
            w.object(|obj| {
                obj.field_str("schema", GIT_COLOCATE_JSON_SCHEMA);
                obj.field_bool("already_colocated", false);
                obj.field_bool("colocated", true);
            });
        });
        return super::save::write_stdout(&out);
    }
    let notices =
        format_colocation_interop_notices(&repo, &idx, git_dir.as_deref(), git_config.as_ref())?;
    let mut out = String::from(
        "colocated with Git; use Git normally, or run 'ord git sync' for an explicit sync\n",
    );
    out.push_str(&notices);
    super::save::write_stdout(&out)
}

fn sync(args: &SyncArgs, ctx: &RunContext) -> Result<(), CliError> {
    let (repo, mut idx, key_store) = open_write(ctx)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    let (report, import_summary, mut bridge) =
        super::prepare_sync(&repo, &mut idx, &signer, &key_store)?;
    super::save::print_snapshot_warnings(&report);
    let export_summary =
        super::finish_sync_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
    if args.json {
        let mut combined_import = import_summary.clone();
        combined_import.extend(export_summary.reimported.clone());
        let changed = !(combined_import.is_empty()
            && export_summary.commits == 0
            && export_summary.updates.is_empty()
            && export_summary.head.is_none()
            && export_summary.warnings.is_empty());
        let out = json::success_stream("git sync", 384, |w| {
            w.object(|obj| {
                obj.field_str("schema", GIT_SYNC_JSON_SCHEMA);
                obj.field_bool("changed", changed);
                obj.field_u64("imported_commits", combined_import.commits as u64);
                obj.field_array("parked_refs", |arr| {
                    for r in &combined_import.parked_refs {
                        arr.str(&String::from_utf8_lossy(r));
                    }
                });
                obj.field_u64("exported_commits", export_summary.commits as u64);
                obj.field_array("updated_refs", |arr| {
                    for update in &export_summary.updates {
                        let action = match update.kind {
                            RefChangeKind::Created => "created",
                            RefChangeKind::Updated => "updated",
                            RefChangeKind::Deleted => "deleted",
                        };
                        arr.object(|u| {
                            u.field_str("action", action);
                            u.field_str("name", &String::from_utf8_lossy(&update.name));
                        });
                    }
                });
            });
        });
        return super::save::write_stdout(&out);
    }
    let output = format_sync_summary(&import_summary, &export_summary);
    super::save::write_stdout(&output)
}

fn validate_git_arg(value: &str, label: &'static str) -> Result<(), CliError> {
    if value.is_empty() || value.starts_with('-') {
        return Err(KernelError::InvalidParams(label).into());
    }
    Ok(())
}

fn find_checked_git(repo: &Repo, command: &str) -> Result<Git, CliError> {
    if repo.lock_mode() == LockMode::Read {
        return match crate::git::config::find_and_read_read_only(repo)? {
            crate::git::config::FoundGitConfig::Ready(git, _cfg) => Ok(git),
            crate::git::config::FoundGitConfig::Unavailable(reason) => Err(CliError::Git {
                command: command.to_owned(),
                status: None,
                stderr: reason.0.to_owned(),
            }),
        };
    }
    let git = Git::find(repo.root()).map_err(|reason| CliError::Git {
        command: command.to_owned(),
        status: None,
        stderr: reason.0.to_owned(),
    })?;
    let _ = crate::git::config::read(&git, repo)?;
    Ok(git)
}

fn fetch(args: &FetchArgs, ctx: &RunContext) -> Result<(), CliError> {
    if let Some(remote) = &args.remote {
        validate_git_arg(
            remote,
            "remote name must be non-empty and not start with '-'",
        )?;
    }
    for refspec in &args.refspecs {
        validate_git_arg(refspec, "refspec must be non-empty and not start with '-'")?;
    }
    let (repo, mut idx, key_store) = open_write(ctx)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    super::prepare_before_snapshot(&repo, &mut idx, &signer, &key_store)?;
    let git = find_checked_git(&repo, "fetch")?;

    let mut git_args: Vec<&OsStr> = vec![OsStr::new("fetch")];
    if args.prune {
        git_args.push(OsStr::new("--prune"));
    }
    if args.all {
        git_args.push(OsStr::new("--all"));
    }
    if let Some(remote) = &args.remote {
        git_args.push(OsStr::new(remote.as_str()));
    }
    for refspec in &args.refspecs {
        git_args.push(OsStr::new(refspec.as_str()));
    }
    // Release the repository write lock during remote network I/O so concurrent
    // `ord` commands do not block until `LOCK_WAIT`.
    drop(signer);
    drop(idx);
    drop(repo);
    if args.json {
        let _ = git.run(&git_args, b"")?;
    } else {
        git.run_interactive(&git_args)?;
    }

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    let mut post_bridge = super::BridgeContext::default();
    let imported = crate::git::sync::import_before_snapshot_with_context(
        &repo,
        &mut idx,
        &signer,
        &mut post_bridge,
    )?;
    if args.json {
        let out = json::success_stream("git fetch", 256, |w| {
            w.object(|obj| {
                obj.field_str("schema", GIT_FETCH_JSON_SCHEMA);
                obj.field_bool("prune", args.prune);
                obj.field_bool("all", args.all);
                match &args.remote {
                    Some(remote) => obj.field_str("remote", remote),
                    None => obj.field_null("remote"),
                }
                obj.field_array("refspecs", |arr| {
                    for spec in &args.refspecs {
                        arr.str(spec);
                    }
                });
                obj.field_u64("imported_commits", imported.commits as u64);
                obj.field_array("parked_refs", |arr| {
                    for r in &imported.parked_refs {
                        arr.str(&String::from_utf8_lossy(r));
                    }
                });
            });
        });
        return super::save::write_stdout(&out);
    }
    let output = format_fetch_summary(&imported);
    super::save::write_stdout(&output)
}

struct PushPlan {
    git: Git,
    remote: String,
    push_specs: Vec<String>,
    use_force_with_lease: bool,
}

fn resolve_push_plan(repo: &Repo, idx: &OpIndex, args: &PushArgs) -> Result<PushPlan, CliError> {
    let git = find_checked_git(repo, "push")?;
    let current_branch = current_attached_branch(&git);
    let remote = resolve_push_remote(&git, args.remote.as_deref(), current_branch.as_deref())?;

    let mut push_specs: Vec<String> = Vec::new();
    let use_force_with_lease;
    if args.stack {
        use_force_with_lease = true;
        push_specs = collect_stack_branches(repo, idx, &git, &remote, args.include_trunk)?;
    } else {
        use_force_with_lease = args.force;
        if !args.refspecs.is_empty() {
            push_specs.extend(args.refspecs.iter().cloned());
        } else if let Some(branch) = current_branch {
            push_specs.push(branch);
        } else {
            return Err(CliError::Git {
                command: "push".to_owned(),
                status: None,
                stderr: "HEAD is detached; pass a branch or refspec to push".to_owned(),
            });
        }
    }

    Ok(PushPlan {
        git,
        remote,
        push_specs,
        use_force_with_lease,
    })
}

fn push_dry_run(args: &PushArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    crate::git::import::warn_if_git_stale(&repo, &idx);

    let plan = resolve_push_plan(&repo, &idx, args)?;
    if args.json {
        let up_to_date = args.stack && plan.push_specs.is_empty();
        let out = json::success_stream("git push", 256, |w| {
            w.object(|obj| {
                obj.field_str("schema", GIT_PUSH_JSON_SCHEMA);
                obj.field_bool("dry_run", true);
                obj.field_bool("up_to_date", up_to_date);
                obj.field_str("remote", &plan.remote);
                obj.field_bool("force_with_lease", plan.use_force_with_lease);
                obj.field_array("refspecs", |arr| {
                    for spec in &plan.push_specs {
                        arr.str(spec);
                    }
                });
                obj.field_u64("exported_commits", 0);
            });
        });
        return super::save::write_stdout(&out);
    }
    if args.stack && plan.push_specs.is_empty() {
        return super::save::write_stdout("Git push: stack is already up to date.\n");
    }
    let output = format_push_dry_run(&plan.remote, &plan.push_specs, plan.use_force_with_lease);
    super::save::write_stdout(&output)
}

fn push(args: &PushArgs, ctx: &RunContext) -> Result<(), CliError> {
    if let Some(remote) = &args.remote {
        validate_git_arg(
            remote,
            "remote name must be non-empty and not start with '-'",
        )?;
    }
    for refspec in &args.refspecs {
        validate_git_arg(refspec, "refspec must be non-empty and not start with '-'")?;
    }
    if args.dry_run {
        return push_dry_run(args, ctx);
    }
    let (repo, mut idx, key_store) = open_write(ctx)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    if args.no_verify && signer.is_agent() {
        return Err(CliError::AgentNoVerify);
    }
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    let push_hooks_enabled = repo.config().git_pre_push_enabled();
    let (report, _pre_import, mut bridge) =
        super::prepare_sync(&repo, &mut idx, &signer, &key_store)?;
    super::save::print_snapshot_warnings(&report);
    let export_summary =
        super::finish_sync_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;

    let PushPlan {
        git,
        remote,
        push_specs,
        use_force_with_lease,
    } = resolve_push_plan(&repo, &idx, args)?;
    if args.stack && push_specs.is_empty() {
        if args.json {
            let out = json::success_stream("git push", 256, |w| {
                w.object(|obj| {
                    obj.field_str("schema", GIT_PUSH_JSON_SCHEMA);
                    obj.field_bool("dry_run", false);
                    obj.field_bool("up_to_date", true);
                    obj.field_str("remote", &remote);
                    obj.field_bool("force_with_lease", use_force_with_lease);
                    obj.field_array("refspecs", |_| {});
                    obj.field_u64("exported_commits", export_summary.commits as u64);
                });
            });
            return super::save::write_stdout(&out);
        }
        return super::save::write_stdout("Git push: stack is already up to date.\n");
    }

    let mut git_args: Vec<&OsStr> = vec![OsStr::new("push")];
    if use_force_with_lease {
        git_args.push(OsStr::new("--force-with-lease"));
    }
    if args.set_upstream {
        git_args.push(OsStr::new("--set-upstream"));
    }
    if args.no_verify {
        eprintln!("ord: warning: skipping pre-push hooks (--no-verify)");
        git_args.push(OsStr::new("--no-verify"));
    }
    git_args.push(OsStr::new(remote.as_str()));
    for spec in &push_specs {
        git_args.push(OsStr::new(spec.as_str()));
    }
    let run_push_hooks = push_hooks_enabled && !args.no_verify;
    if run_push_hooks {
        crate::hooks::validate_git_hook(repo.root(), "pre-push")?;
    }
    // Release the repository write lock during remote network I/O so concurrent
    // `ord` commands do not block until `LOCK_WAIT`.
    drop(signer);
    drop(idx);
    drop(repo);
    if args.json {
        if run_push_hooks {
            let _ = git.run_with_hooks(&git_args, b"")?;
        } else {
            let _ = git.run(&git_args, b"")?;
        }
    } else if run_push_hooks {
        git.run_interactive_with_hooks(&git_args)?;
    } else {
        git.run_interactive(&git_args)?;
    }

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    let mut post_bridge = super::BridgeContext::default();
    let _post_import = crate::git::sync::import_before_snapshot_with_context(
        &repo,
        &mut idx,
        &signer,
        &mut post_bridge,
    )?;
    if args.json {
        let out = json::success_stream("git push", 320, |w| {
            w.object(|obj| {
                obj.field_str("schema", GIT_PUSH_JSON_SCHEMA);
                obj.field_bool("dry_run", false);
                obj.field_bool("up_to_date", false);
                obj.field_str("remote", &remote);
                obj.field_bool("force_with_lease", use_force_with_lease);
                obj.field_array("refspecs", |arr| {
                    for spec in &push_specs {
                        arr.str(spec);
                    }
                });
                obj.field_u64("exported_commits", export_summary.commits as u64);
            });
        });
        return super::save::write_stdout(&out);
    }
    let output = format_push_summary(&remote, &push_specs, use_force_with_lease, &export_summary);
    super::save::write_stdout(&output)
}

fn git_lfs(args: &LfsArgs, ctx: &RunContext) -> Result<(), CliError> {
    let (subcmd, passthrough, mutating) = match &args.command {
        LfsCommand::Pull(extra) => ("pull", extra, true),
        LfsCommand::Fetch(extra) => ("fetch", extra, false),
        LfsCommand::Push(extra) => ("push", extra, false),
        LfsCommand::Checkout(extra) => ("checkout", extra, true),
        LfsCommand::Status(extra) => ("status", extra, false),
    };
    run_delegated_git_subcommand("lfs", subcmd, &passthrough.args, mutating, ctx)
}

fn git_submodule(args: &SubmoduleArgs, ctx: &RunContext) -> Result<(), CliError> {
    let (subcmd, passthrough, mutating) = match &args.command {
        SubmoduleCommand::Init(extra) => ("init", extra, true),
        SubmoduleCommand::Update(extra) => ("update", extra, true),
        SubmoduleCommand::Sync(extra) => ("sync", extra, true),
        SubmoduleCommand::Status(extra) => ("status", extra, false),
        SubmoduleCommand::Add(extra) => ("add", extra, true),
    };
    run_delegated_git_subcommand("submodule", subcmd, &passthrough.args, mutating, ctx)
}

fn run_delegated_git_subcommand(
    group: &str,
    subcmd: &str,
    extra_args: &[String],
    mutating: bool,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let lock_mode = if mutating {
        LockMode::Write
    } else {
        LockMode::Read
    };
    let repo = Repo::open(ctx.repo_dir(), lock_mode)?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    let git = find_checked_git(&repo, group)?;

    let mut git_args: Vec<&OsStr> = Vec::with_capacity(extra_args.len().saturating_add(2));
    git_args.push(OsStr::new(group));
    git_args.push(OsStr::new(subcmd));
    for arg in extra_args {
        git_args.push(OsStr::new(arg.as_str()));
    }

    // Release the repository lock during Git execution / network I/O so
    // concurrent `ord` commands do not block until `LOCK_WAIT`.
    drop(repo);
    git.run_interactive(&git_args)?;

    if mutating {
        let (repo, mut idx, key_store) = open_write(ctx)?;
        let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
        let (report, import_summary, mut bridge) =
            super::prepare_sync(&repo, &mut idx, &signer, &key_store)?;
        super::save::print_snapshot_warnings(&report);
        let export_summary =
            super::finish_sync_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
        let summary = format_sync_summary(&import_summary, &export_summary);
        if summary != "Git sync: nothing changed.\n" {
            super::save::write_stdout(&summary)?;
        }
    }
    Ok(())
}

/// Inspects a newly initialized or colocated repository for active Git hooks,
/// submodules, and Git LFS pointers, returning actionable opt-in guidance when
/// any are detected.
pub(crate) fn format_colocation_interop_notices(
    repo: &Repo,
    idx: &OpIndex,
    git_dir: Option<&std::path::Path>,
    git_config: Option<&crate::git::config::GitConfig>,
) -> Result<String, CliError> {
    let mut out = String::new();
    if !repo.config().git_hooks {
        let detected_hooks = match (git_dir, git_config) {
            (Some(git_dir), Some(config)) => crate::hooks::detect_git_hooks_in(
                repo.root(),
                git_dir,
                config.hooks_path.as_deref(),
            ),
            _ => crate::hooks::detect_git_hooks(repo.root()),
        };
        if !detected_hooks.is_empty() {
            let _ = writeln!(
                out,
                "note: detected Git hooks ({}); run `ord config set git_hooks true` to enable them during `ord save` and `ord git push`",
                detected_hooks.join(", ")
            );
        }
    }

    let Some(view_id) = idx.current_view() else {
        return Ok(out);
    };
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let change =
        Change::decode(&repo.store().get(&view.working_copy)?).map_err(KernelError::from)?;
    let tree = Tree::decode(&repo.store().get(&change.tree)?).map_err(KernelError::from)?;
    let mut entries = BTreeMap::new();
    flatten(repo.store(), &tree, &mut entries, None, EmptyDirs::Omit)?;

    let submodules = submodule::report(repo.store(), repo.root(), &entries)?;
    if !submodules.is_empty() {
        let noun = if submodules.len() == 1 {
            "submodule"
        } else {
            "submodules"
        };
        let _ = writeln!(
            out,
            "note: detected {} Git {noun}; run `ord git submodule update --init` to manage them with automatic sync",
            submodules.len()
        );
    }

    let lfs_count = lfs::count_pointers(repo.store(), &entries);
    if lfs_count > 0 {
        let noun = if lfs_count == 1 {
            "pointer"
        } else {
            "pointers"
        };
        let _ = writeln!(
            out,
            "note: detected {lfs_count} Git LFS {noun}; run `ord git lfs pull` to fetch objects (and `ord config set git_hooks true` for `pre-push` uploads)"
        );
    }

    Ok(out)
}

fn current_attached_branch(git: &Git) -> Option<String> {
    let out = git
        .run(
            &[
                OsStr::new("symbolic-ref"),
                OsStr::new("--quiet"),
                OsStr::new("HEAD"),
            ],
            b"",
        )
        .ok()?;
    let full = std::str::from_utf8(&out).ok()?.trim();
    full.strip_prefix("refs/heads/").map(str::to_owned)
}

fn resolve_push_remote(
    git: &Git,
    explicit: Option<&str>,
    current_branch: Option<&str>,
) -> Result<String, CliError> {
    if let Some(remote) = explicit {
        return Ok(remote.to_owned());
    }
    if let Some(branch) = current_branch {
        let key = format!("branch.{branch}.remote");
        if let Ok(out) = git.run(
            &[
                OsStr::new("config"),
                OsStr::new("--get"),
                OsStr::new(key.as_str()),
            ],
            b"",
        ) {
            if let Ok(text) = std::str::from_utf8(&out) {
                let remote = text.trim();
                if !remote.is_empty() {
                    return Ok(remote.to_owned());
                }
            }
        }
    }
    let out = git.run(&[OsStr::new("remote")], b"")?;
    let remotes: Vec<&str> = std::str::from_utf8(&out)
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if remotes.contains(&"origin") {
        return Ok("origin".to_owned());
    }
    if let [only] = remotes.as_slice() {
        return Ok((*only).to_owned());
    }
    Err(CliError::Git {
        command: "push".to_owned(),
        status: None,
        stderr: "no default Git remote found; pass a remote name explicitly".to_owned(),
    })
}

fn resolve_remote_trunk(git: &Git, remote: &str) -> Option<String> {
    let head_ref = format!("refs/remotes/{remote}/HEAD");
    let out = git
        .run(
            &[
                OsStr::new("symbolic-ref"),
                OsStr::new("--quiet"),
                OsStr::new(head_ref.as_str()),
            ],
            b"",
        )
        .ok()?;
    let full = std::str::from_utf8(&out).ok()?.trim();
    let prefix = format!("refs/remotes/{remote}/");
    full.strip_prefix(&prefix)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

fn is_excluded_trunk(branch: &str, remote_trunk: Option<&str>) -> bool {
    match remote_trunk {
        Some(trunk) => branch == trunk,
        None => matches!(branch, "main" | "master"),
    }
}

fn collect_stack_branches(
    repo: &Repo,
    idx: &OpIndex,
    git: &Git,
    remote: &str,
    include_trunk: bool,
) -> Result<Vec<String>, CliError> {
    let Some(view_id) = idx.current_view() else {
        return Ok(Vec::new());
    };
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let wc = Change::decode(&repo.store().get(&view.working_copy)?).map_err(KernelError::from)?;
    let reachable = crate::revset::ancestors_of(repo, wc.parents)?;
    let mapping = crate::git::mapping::load_read_only(repo, idx)?;
    let remote_trunk = (!include_trunk)
        .then(|| resolve_remote_trunk(git, remote))
        .flatten();

    let mut branches = Vec::new();
    for (name_bytes, rev) in view.branches() {
        if crate::git::drift::base_for_parked_branch(name_bytes).is_some() {
            continue;
        }
        if !reachable.contains(rev) {
            continue;
        }
        let Ok(branch) = std::str::from_utf8(name_bytes) else {
            continue;
        };
        if !include_trunk && is_excluded_trunk(branch, remote_trunk.as_deref()) {
            continue;
        }
        let local_ref = format!("refs/heads/{branch}");
        let exported_hex = mapping
            .git_for_revision(rev)
            .map(|git_id| hex::encode(git_id.bytes()));
        let local_head_hex = git
            .run(
                &[
                    OsStr::new("rev-parse"),
                    OsStr::new("--verify"),
                    OsStr::new("--quiet"),
                    OsStr::new(local_ref.as_str()),
                ],
                b"",
            )
            .ok()
            .and_then(|out| std::str::from_utf8(&out).ok().map(|s| s.trim().to_owned()));
        let needs_export = match (&exported_hex, &local_head_hex) {
            (Some(expected), Some(actual)) => expected != actual,
            _ => true,
        };
        if !needs_export {
            let remote_ref = format!("refs/remotes/{remote}/{branch}");
            // Skip branches that are already equal to or behind their remote-tracking ref.
            let remote_exists = git
                .run(
                    &[
                        OsStr::new("rev-parse"),
                        OsStr::new("--verify"),
                        OsStr::new("--quiet"),
                        OsStr::new(remote_ref.as_str()),
                    ],
                    b"",
                )
                .is_ok();
            if remote_exists
                && git
                    .run(
                        &[
                            OsStr::new("merge-base"),
                            OsStr::new("--is-ancestor"),
                            OsStr::new(local_ref.as_str()),
                            OsStr::new(remote_ref.as_str()),
                        ],
                        b"",
                    )
                    .is_ok()
            {
                continue;
            }
        }
        branches.push(branch.to_owned());
    }
    Ok(branches)
}

fn format_fetch_summary(imported: &ImportSummary) -> String {
    if imported.is_empty() {
        return "Fetched from Git and synced remote-tracking refs.\n".to_owned();
    }
    let mut out = String::new();
    if imported.commits > 0 {
        let _ = writeln!(
            out,
            "Fetched from Git and imported {} {}.",
            imported.commits,
            commit_noun(imported.commits)
        );
    } else {
        let _ = writeln!(out, "Fetched from Git and synced remote-tracking refs.");
    }
    if !imported.parked_refs.is_empty() {
        let _ = writeln!(out, "Parked refs:");
        for git_ref in &imported.parked_refs {
            let _ = writeln!(out, "  {}", escape(git_ref));
        }
    }
    out
}

fn format_push_dry_run(remote: &str, specs: &[String], force_with_lease: bool) -> String {
    let mut out = String::new();
    let mode = if force_with_lease {
        " (--force-with-lease)"
    } else {
        ""
    };
    let escaped_specs: Vec<String> = specs.iter().map(|s| escape(s.as_bytes())).collect();
    let _ = writeln!(
        out,
        "Would push {} to {}{mode}.",
        escaped_specs.join(", "),
        escape(remote.as_bytes())
    );
    out
}

fn format_push_summary(
    remote: &str,
    specs: &[String],
    force_with_lease: bool,
    export: &ExportSummary,
) -> String {
    let mut out = String::new();
    if export.commits > 0 {
        let _ = writeln!(
            out,
            "Exported {} {} to Git.",
            export.commits,
            commit_noun(export.commits)
        );
    }
    let mode = if force_with_lease {
        " (--force-with-lease)"
    } else {
        ""
    };
    let escaped_specs: Vec<String> = specs.iter().map(|s| escape(s.as_bytes())).collect();
    let _ = writeln!(
        out,
        "Pushed {} to {}{mode} and synced remote-tracking refs.",
        escaped_specs.join(", "),
        escape(remote.as_bytes())
    );
    out
}

fn commit_noun(count: usize) -> &'static str {
    if count == 1 {
        "commit"
    } else {
        "commits"
    }
}

fn format_sync_summary(import: &ImportSummary, export: &ExportSummary) -> String {
    let mut combined_import = import.clone();
    combined_import.extend(export.reimported.clone());

    if combined_import.is_empty()
        && export.commits == 0
        && export.updates.is_empty()
        && export.head.is_none()
        && export.warnings.is_empty()
    {
        return "Git sync: nothing changed.\n".to_owned();
    }

    let mut out = String::new();
    if combined_import.commits > 0 {
        let _ = writeln!(
            out,
            "Imported {} {} from Git.",
            combined_import.commits,
            commit_noun(combined_import.commits)
        );
    }
    if !combined_import.parked_refs.is_empty() {
        let _ = writeln!(out, "Parked refs:");
        for git_ref in &combined_import.parked_refs {
            let _ = writeln!(out, "  {}", escape(git_ref));
        }
    }
    if export.commits > 0 {
        let _ = writeln!(
            out,
            "Exported {} {} to Git.",
            export.commits,
            commit_noun(export.commits)
        );
    }
    if !export.updates.is_empty() {
        let _ = writeln!(out, "Updated refs:");
        for update in &export.updates {
            let action = match update.kind {
                RefChangeKind::Created => "created",
                RefChangeKind::Updated => "updated",
                RefChangeKind::Deleted => "deleted",
            };
            let _ = writeln!(out, "  {action} {}", escape(&update.name));
        }
    }
    if let Some(head) = &export.head {
        match head {
            HeadState::Attached(name) => {
                let _ = writeln!(out, "Updated HEAD: {}", escape(name));
            }
            HeadState::Detached(id) => {
                let _ = writeln!(out, "Updated HEAD: detached at {}", hex::encode(id.bytes()));
            }
            HeadState::Unborn(name) => {
                let _ = writeln!(out, "Updated HEAD: unborn {}", escape(name));
            }
        }
    }
    if !export.warnings.is_empty() {
        let _ = writeln!(out, "Warnings ({}):", export.warnings.len());
        for warning in &export.warnings {
            let _ = writeln!(out, "  {warning}");
        }
    }
    out
}

#[cfg(test)]
mod tests;
