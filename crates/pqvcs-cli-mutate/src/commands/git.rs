//! `ord git colocate`, `ord git sync`, `ord git fetch`, `ord git push`, and
//! the machine-readable `ord git mapping`.

use std::ffi::OsStr;

use clap::{Args, Subcommand};
use pqvcs_cli_git::BridgeContextGitExt;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_keystore::KeyStore;

use super::RunContext;
use crate::git::binary::Git;
use crate::git::sync::ExportSummary;
use crate::git::GitUnavailablePolicy;
use crate::keys::ensure_key_store_outside_repo;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::CliError;

mod clone_pull;
mod pull_stack;
mod remote;
mod setup_signing;
use clone_pull::validate_git_arg;
pub use clone_pull::{CloneArgs, PullArgs};
use format::{format_fetch_summary, format_push_dry_run, format_push_summary, format_sync_summary};
pub use remote::{RemoteArgs, RemoteCommand};
pub use setup_signing::SetupSigningArgs;

/// Commands for the colocated Git bridge.
#[derive(Debug, Subcommand)]
pub enum GitCommand {
    /// Set up colocation with Git.
    Colocate(ColocateArgs),
    /// Import from and export to colocated Git.
    Sync(SyncArgs),
    /// Clone a Git repository and initialize Ordinality colocation in one step.
    Clone(CloneArgs),
    /// Fetch from a Git remote and immediately sync remote-tracking refs into Ordinality.
    Fetch(FetchArgs),
    /// Fetch from a Git remote and integrate upstream commits into the active branch (`--ff-only` by default; pass `--rebase` or `--merge` when diverged).
    Pull(PullArgs),
    /// Export local changes, push to a Git remote, and sync updated remote-tracking refs.
    Push(PushArgs),
    /// List, add, remove, rename, update URLs, or inspect Git remotes in a colocated repository.
    Remote(RemoteArgs),
    /// Delegate Git LFS operations and keep Ordinality synchronized.
    Lfs(LfsArgs),
    /// Delegate Git submodule operations and keep Ordinality synchronized.
    Submodule(SubmoduleArgs),
    /// Manage Git sparse-checkout patterns in a colocated repository.
    Sparse(SparseArgs),
    /// List every Git commit the Repository records, with its Revision.
    Mapping(MappingArgs),
    /// Configure forge-compatible SSH (or dual SSH + .pqsig) Git commit and tag signing.
    SetupSigning(SetupSigningArgs),
}

/// Arguments of `ord git colocate`.
#[derive(Debug, Default, Args)]
pub struct ColocateArgs {}

/// Arguments of `ord git sync`.
#[derive(Debug, Default, Args)]
pub struct SyncArgs {
    /// Exit 0 with a degraded status message when Git is unavailable or refuses repository ownership.
    #[arg(long = "allow-unavailable")]
    pub allow_unavailable: bool,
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
    /// Remote name to fetch from (defaults to Git's configured remote).
    pub remote: Option<String>,
    /// Optional refspecs to fetch.
    pub refspecs: Vec<String>,
}

/// Arguments of `ord git push`.
#[derive(Debug, Args)]
pub struct PushArgs {
    /// Push all local branches in the current stack using `--force-with-lease`.
    #[arg(long, conflicts_with_all = ["refspecs", "tags", "delete"])]
    pub stack: bool,
    /// Push all local tags (`refs/tags/*`) to the remote.
    #[arg(long, conflicts_with_all = ["stack", "delete"])]
    pub tags: bool,
    /// Delete the specified ref(s) on the remote.
    #[arg(
        short = 'd',
        long = "delete",
        value_name = "REF",
        conflicts_with_all = ["stack", "tags", "set_upstream", "refspecs"]
    )]
    pub delete: Vec<String>,
    /// Force-update remote refs safely using `--force-with-lease`.
    #[arg(short = 'f', long)]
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

/// Arguments of `ord git sparse`.
#[derive(Debug, Args)]
pub struct SparseArgs {
    /// Git sparse-checkout subcommand to run.
    #[command(subcommand)]
    pub command: super::sparse::SparseCommand,
}

/// Arguments of `ord git mapping`.
#[derive(Debug, Args)]
pub struct MappingArgs {}

/// Runs a Git bridge command.
pub fn git(command: &GitCommand, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    match command {
        GitCommand::Colocate(args) => colocate(args, ctx),
        GitCommand::Sync(args) => sync(args, ctx),
        GitCommand::Clone(args) => clone_pull::clone_repo(args, ctx, "git clone"),
        GitCommand::Fetch(args) => fetch(args, ctx, "git fetch"),
        GitCommand::Pull(args) => clone_pull::pull(args, ctx, "git pull"),
        GitCommand::Push(args) => push(args, ctx, "git push"),
        GitCommand::Remote(args) => remote::remote(args, ctx),
        GitCommand::Lfs(args) => git_lfs(args, ctx),
        GitCommand::Submodule(args) => git_submodule(args, ctx),
        GitCommand::Sparse(args) => super::sparse::git_sparse(&args.command, ctx),
        GitCommand::Mapping(args) => mapping(args, ctx),
        GitCommand::SetupSigning(args) => setup_signing::setup_signing(args, ctx),
    }
}

/// Top-level `ord clone` entrypoint.
pub fn clone_top(args: &CloneArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    clone_pull::clone_repo(args, ctx, "clone")
}

/// Top-level `ord fetch` entrypoint.
pub fn fetch_top(args: &FetchArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    fetch(args, ctx, "fetch")
}

/// Top-level `ord pull` entrypoint.
pub fn pull_top(args: &PullArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    clone_pull::pull(args, ctx, "pull")
}

/// Top-level `ord push` entrypoint.
pub fn push_top(args: &PushArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    push(args, ctx, "push")
}

/// Opens the repository with its writing lock and locates the key store.
fn open_write(ctx: &RunContext) -> Result<(Repo, OpIndex, KeyStore), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    let idx = super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    Ok((repo, idx, key_store))
}

/// Prints `<Git_ID> <Revision>` per line, sorted, for every Git commit in the
/// replayed Mapping, including commits of older and undone exports and imports.
/// Reads under the shared lock, like `ord log`, and warns on stderr if `.git`
/// has moved ahead of the last sync without mutating the repository.
fn mapping(_args: &MappingArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let mapping = crate::git::mapping::load_read_only(&repo, &idx)?;
    let mut entries: Vec<(String, String)> = mapping
        .commits()
        .map(|(git, revision)| (hex::encode(git.bytes()), revision.render()))
        .collect();
    entries.sort_unstable();
    if ctx.is_json() {
        let warnings: Vec<&'static str> =
            pqvcs_cli_git::git::import::stale_git_warning_with_mapping(&repo, &idx, &mapping)
                .into_iter()
                .collect();
        json_output::print_mapping_json(ctx, &entries, &warnings)
    } else {
        if !ctx.presentation().is_quiet()
            && let Some(warning) =
                pqvcs_cli_git::git::import::stale_git_warning_with_mapping(&repo, &idx, &mapping)
        {
            ctx.write_warning(warning);
        }
        let mut lines = String::new();
        for (git, revision) in entries {
            lines.push_str(&format!("{git} {revision}\n"));
        }
        super::log::print(&lines, ctx)
    }
}

fn colocate(_args: &ColocateArgs, ctx: &RunContext) -> Result<(), CliError> {
    let (repo, mut idx, key_store) = open_write(ctx)?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    if crate::git::colocate::read_config(&repo)?.is_some() {
        if ctx.is_json() {
            return super::save::write_stdout(ctx, &json_output::format_colocate_json(true));
        }
        return super::save::write_stdout(ctx, "already colocated with Git; nothing to do\n");
    }
    let mut progress = pqvcs_cli_runtime::term::ProgressReporter::new(ctx);
    progress.phase("initializing Git colocation...");
    crate::git::colocate::colocate(&repo)?;
    progress.phase("importing Git history and snapshotting working copy...");
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    progress.clear();
    super::save::print_snapshot_warnings(ctx, &report);
    let common_dir = bridge.git().map(|g| g.common_dir().to_path_buf());
    let git_config = bridge.config().cloned();
    progress.phase("exporting repository to Git...");
    super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
    progress.finish();
    if ctx.is_json() {
        return super::save::write_stdout(ctx, &json_output::format_colocate_json(false));
    }
    let notices =
        format_colocation_interop_notices(&repo, &idx, common_dir.as_deref(), git_config.as_ref())?;
    let mut out = String::from(
        "colocated with Git; use Git normally, or run 'ord git sync' for an explicit sync\n",
    );
    out.push_str(&notices);
    super::save::write_stdout(ctx, &out)
}

fn sync(args: &SyncArgs, ctx: &RunContext) -> Result<(), CliError> {
    let (repo, mut idx, key_store) = open_write(ctx)?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    let policy = if args.allow_unavailable {
        GitUnavailablePolicy::WarnAndContinue
    } else {
        GitUnavailablePolicy::Fail
    };
    let mut progress = pqvcs_cli_runtime::term::ProgressReporter::new(ctx);
    progress.phase("importing from Git...");
    let (report, import_summary, mut bridge) =
        super::prepare_sync(&repo, &mut idx, &signer, &signer, policy)?;
    progress.clear();
    super::save::print_snapshot_warnings(ctx, &report);
    let export_summary = if args.allow_unavailable && import_summary.unavailable {
        ExportSummary {
            unavailable: true,
            ..ExportSummary::default()
        }
    } else {
        progress.phase("exporting to Git...");
        super::finish_sync_with_context(&repo, &mut idx, &signer, Some(&mut bridge), policy)?
    };
    progress.finish();
    if ctx.is_json() {
        let out = json_output::format_sync_json(&import_summary, &export_summary);
        return super::save::write_stdout(ctx, &out);
    }
    let output = format_sync_summary(&import_summary, &export_summary);
    super::save::write_stdout(ctx, &output)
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

fn fetch(args: &FetchArgs, ctx: &RunContext, json_cmd: &str) -> Result<(), CliError> {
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
    let verified_key_store = ensure_key_store_outside_repo(repo.root(), &key_store)?;
    let signer =
        ctx.lazy_signer_from_verified(&repo, verified_key_store.clone(), SystemClock.now())?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    super::prepare_before_snapshot(&repo, &mut idx, &signer, &signer)?;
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
    if ctx.is_json() {
        let _ = git.run(&git_args, b"")?;
    } else {
        run_git_interactive(ctx, &git, &git_args, false)?;
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let signer = ctx.lazy_signer_from_verified(&repo, verified_key_store, SystemClock.now())?;
    let mut post_bridge = super::BridgeContext::default();
    let imported = crate::git::sync::import_before_snapshot_with_context(
        &repo,
        &mut idx,
        &signer,
        &mut post_bridge,
    )?;
    if ctx.is_json() {
        let out = json_output::format_fetch_json(json_cmd, args, &imported);
        return super::save::write_stdout(ctx, &out);
    }
    let output = format_fetch_summary(&imported);
    super::save::write_stdout(ctx, &output)
}

struct PushPlan {
    git: Git,
    remote: String,
    push_specs: Vec<String>,
    use_force_with_lease: bool,
    push_tags: bool,
    delete: bool,
}

impl PushPlan {
    fn json_refspecs(&self) -> Vec<String> {
        if self.delete {
            return self
                .push_specs
                .iter()
                .map(|spec| format!(":{spec}"))
                .collect();
        }
        let mut specs = self.push_specs.clone();
        if self.push_tags {
            specs.push("refs/tags/*".to_owned());
        }
        specs
    }
}

fn collect_bidirectional_stack_branches(
    repo: &Repo,
    idx: &OpIndex,
    git: &Git,
    remote: &str,
    include_trunk: bool,
) -> Result<Vec<String>, CliError> {
    let Some(view_id) = idx.current_view() else {
        return Ok(Vec::new());
    };
    let view = crate::helpers::load_view(repo.store(), view_id)?;
    let active_wc = repo.workspace_working_copy(&view)?;
    let mapping = crate::git::mapping::load_read_only(repo, idx)?;
    let remote_trunk = pqvcs_cli_git::git::remotes::resolve_remote_trunk(git, remote);
    let trunk_revs = pqvcs_cli_git::git::remotes::collect_trunk_revs(
        &view,
        &mapping,
        remote,
        remote_trunk.as_deref(),
    );
    let ordered = super::integrate::discover_stack_branches(
        repo.store(),
        &view,
        active_wc,
        &trunk_revs,
        include_trunk,
        |name_bytes| {
            if crate::git::drift::base_for_parked_branch(name_bytes).is_some() {
                return true;
            }
            if !include_trunk
                && let Ok(branch) = std::str::from_utf8(name_bytes)
                && pqvcs_cli_git::git::remotes::is_excluded_trunk(branch, remote_trunk.as_deref())
            {
                return true;
            }
            false
        },
    )?;
    pqvcs_cli_git::git::remotes::filter_pushable_stack_branches(repo, idx, git, remote, &ordered)
}

fn resolve_push_plan(repo: &Repo, idx: &OpIndex, args: &PushArgs) -> Result<PushPlan, CliError> {
    let git = find_checked_git(repo, "push")?;
    let current_branch = current_attached_branch(&git);
    let remote = resolve_push_remote(&git, args.remote.as_deref(), current_branch.as_deref())?;

    let mut push_specs: Vec<String> = Vec::new();
    let use_force_with_lease;
    let push_tags = args.tags;
    let delete = !args.delete.is_empty();
    if args.stack {
        use_force_with_lease = true;
        push_specs =
            collect_bidirectional_stack_branches(repo, idx, &git, &remote, args.include_trunk)?;
    } else if delete {
        use_force_with_lease = args.force;
        push_specs.extend(args.delete.iter().cloned());
    } else if push_tags {
        use_force_with_lease = args.force;
        push_specs.extend(args.refspecs.iter().cloned());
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
        push_tags,
        delete,
    })
}

fn push_dry_run(args: &PushArgs, ctx: &RunContext, json_cmd: &str) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    if !ctx.is_json()
        && !ctx.presentation().is_quiet()
        && let Some(warning) = crate::git::import::stale_git_warning(&repo, &idx)
    {
        ctx.write_warning(warning);
    }

    let plan = resolve_push_plan(&repo, &idx, args)?;
    if ctx.is_json() {
        let up_to_date = args.stack && plan.push_specs.is_empty();
        let json_specs = plan.json_refspecs();
        let out = json_output::format_push_json(
            json_cmd,
            true,
            up_to_date,
            &plan.remote,
            plan.use_force_with_lease,
            &json_specs,
            0,
        );
        return super::save::write_stdout(ctx, &out);
    }
    if args.stack && plan.push_specs.is_empty() {
        return super::save::write_stdout(ctx, "Git push: stack is already up to date.\n");
    }
    let output = format_push_dry_run(
        &plan.remote,
        &plan.push_specs,
        plan.use_force_with_lease,
        plan.push_tags,
        plan.delete,
    );
    super::save::write_stdout(ctx, &output)
}

fn run_approved_git_push(
    git: &Git,
    args: &[&OsStr],
    _approval: &pqvcs_cli_runtime::RemoteActionApproval,
) -> Result<Vec<u8>, CliError> {
    git.run(args, b"")
}

fn run_approved_git_push_with_hooks(
    git: &Git,
    args: &[&OsStr],
    _approval: &pqvcs_cli_runtime::RemoteActionApproval,
) -> Result<Vec<u8>, CliError> {
    git.run_with_hooks(args, b"")
}

fn run_approved_git_push_interactive(
    ctx: &RunContext,
    git: &Git,
    args: &[&OsStr],
    run_hooks: bool,
    _approval: &pqvcs_cli_runtime::RemoteActionApproval,
) -> Result<(), CliError> {
    run_git_interactive(ctx, git, args, run_hooks)
}

fn push(args: &PushArgs, ctx: &RunContext, json_cmd: &str) -> Result<(), CliError> {
    if let Some(remote) = &args.remote {
        validate_git_arg(
            remote,
            "remote name must be non-empty and not start with '-'",
        )?;
    }
    for refspec in &args.refspecs {
        validate_git_arg(refspec, "refspec must be non-empty and not start with '-'")?;
    }
    for target in &args.delete {
        validate_git_arg(
            target,
            "delete ref must be non-empty and not start with '-'",
        )?;
    }
    if args.dry_run {
        return push_dry_run(args, ctx, json_cmd);
    }
    let (mut repo, mut idx, key_store) = open_write(ctx)?;
    let verified_key_store = ensure_key_store_outside_repo(repo.root(), &key_store)?;
    let mut signer =
        ctx.lazy_signer_from_verified(&repo, verified_key_store.clone(), SystemClock.now())?;
    let signer_is_agent = signer.is_agent();
    if args.no_verify && signer_is_agent {
        return Err(CliError::AgentNoVerify);
    }
    let approval = if ctx.in_agent_run() || signer_is_agent {
        let repo_dir = repo.dir().to_path_buf();
        let mut details = format!("remote: {}", args.remote.as_deref().unwrap_or("<default>"));
        if args.stack {
            details.push_str(", stack: true");
        }
        if args.tags {
            details.push_str(", tags: true");
        }
        if !args.delete.is_empty() {
            details.push_str(&format!(", delete: {}", args.delete.join(", ")));
        }
        if !args.refspecs.is_empty() {
            details.push_str(&format!(", refspecs: {}", args.refspecs.join(", ")));
        }
        let action_label = format!("ord {json_cmd}");
        // Release the repository write lock before prompting an interactive
        // operator so concurrent `ord` commands do not block waiting on locks.
        drop(signer);
        drop(idx);
        drop(repo);
        let token = ctx.authorize_remote_action_for_signer(
            Some(&repo_dir),
            signer_is_agent,
            &action_label,
            &details,
        )?;
        let (reopened_repo, reopened_idx, _) = open_write(ctx)?;
        repo = reopened_repo;
        idx = reopened_idx;
        signer =
            ctx.lazy_signer_from_verified(&repo, verified_key_store.clone(), SystemClock.now())?;
        token
    } else {
        ctx.authorize_remote_action_for_signer(
            Some(repo.dir()),
            false,
            "ord git push",
            "non-agent push",
        )?
    };
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    let push_hooks_enabled = repo.config().git_pre_push_enabled();
    let (report, _pre_import, mut bridge) = super::prepare_sync(
        &repo,
        &mut idx,
        &signer,
        &signer,
        GitUnavailablePolicy::Fail,
    )?;
    super::save::print_snapshot_warnings(ctx, &report);
    let export_summary = super::finish_sync_with_context(
        &repo,
        &mut idx,
        &signer,
        Some(&mut bridge),
        GitUnavailablePolicy::Fail,
    )?;

    let plan = resolve_push_plan(&repo, &idx, args)?;
    let json_specs = plan.json_refspecs();
    let PushPlan {
        git,
        remote,
        push_specs,
        use_force_with_lease,
        push_tags,
        delete,
    } = plan;
    if args.stack && push_specs.is_empty() {
        if ctx.is_json() {
            let out = json_output::format_push_json(
                json_cmd,
                false,
                true,
                &remote,
                use_force_with_lease,
                &[],
                export_summary.commits,
            );
            return super::save::write_stdout(ctx, &out);
        }
        return super::save::write_stdout(ctx, "Git push: stack is already up to date.\n");
    }

    let mut git_args: Vec<&OsStr> = vec![OsStr::new("push")];
    if use_force_with_lease {
        git_args.push(OsStr::new("--force-with-lease"));
    }
    if args.set_upstream {
        git_args.push(OsStr::new("--set-upstream"));
    }
    if delete {
        git_args.push(OsStr::new("--delete"));
    }
    if args.no_verify {
        ctx.write_warning("skipping pre-push hooks (--no-verify)");
        git_args.push(OsStr::new("--no-verify"));
    }
    git_args.push(OsStr::new(remote.as_str()));
    if push_tags {
        git_args.push(OsStr::new("--tags"));
    }
    for spec in &push_specs {
        git_args.push(OsStr::new(spec.as_str()));
    }
    let signer_kind = if signer.is_agent() {
        crate::hooks::SignerKind::Agent
    } else {
        crate::hooks::SignerKind::Device
    };
    let repo_root = repo.root().to_path_buf();
    let repo_config = repo.config().clone();
    let run_push_hooks = push_hooks_enabled && !args.no_verify;
    if run_push_hooks {
        crate::hooks::validate_git_hook(&repo_root, "pre-push")?;
    }
    // Release the repository write lock before running `pre-push` hooks and
    // remote network I/O so concurrent `ord` commands do not block until
    // `LOCK_WAIT`.
    drop(signer);
    drop(idx);
    drop(repo);
    if !args.no_verify {
        crate::hooks::run_pre_push(&repo_root, &repo_config, signer_kind)?;
        if !push_hooks_enabled && crate::hooks::has_git_hook(&repo_root, "pre-push") {
            ctx.write_warning(
                "skipping Git pre-push hook (run `ord config set git_pre_push_hook true` to enable)",
            );
        }
    }
    if ctx.is_json() {
        if run_push_hooks {
            let _ = run_approved_git_push_with_hooks(&git, &git_args, &approval)?;
        } else {
            let _ = run_approved_git_push(&git, &git_args, &approval)?;
        }
    } else {
        run_approved_git_push_interactive(ctx, &git, &git_args, run_push_hooks, &approval)?;
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let signer = ctx.lazy_signer_from_verified(&repo, verified_key_store, SystemClock.now())?;
    let mut post_bridge = super::BridgeContext::default();
    let _post_import = crate::git::sync::import_before_snapshot_with_context(
        &repo,
        &mut idx,
        &signer,
        &mut post_bridge,
    )?;
    if ctx.is_json() {
        let out = json_output::format_push_json(
            json_cmd,
            false,
            false,
            &remote,
            use_force_with_lease,
            &json_specs,
            export_summary.commits,
        );
        return super::save::write_stdout(ctx, &out);
    }
    let output = format_push_summary(
        &remote,
        &push_specs,
        use_force_with_lease,
        push_tags,
        delete,
        &export_summary,
    );
    super::save::write_stdout(ctx, &output)
}

pub(super) fn run_git_interactive(
    ctx: &RunContext,
    git: &Git,
    args: &[&OsStr],
    allow_hooks: bool,
) -> Result<(), CliError> {
    if ctx.has_output_buffers() {
        let mut stdout = ctx.stdout_writer();
        let mut stderr = ctx.stderr_writer();
        git.run_interactive_to(
            args,
            ctx.stdin_is_interactive(),
            allow_hooks,
            &mut stdout,
            &mut stderr,
        )
    } else if allow_hooks {
        git.run_interactive_with_hooks(args, ctx.stdin_is_interactive())
    } else {
        git.run_interactive(args, ctx.stdin_is_interactive())
    }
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
    let repo = ctx.open_repo(lock_mode)?;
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

    let repo_dir = repo.dir().to_path_buf();
    // Release the repository lock during approval prompting and Git execution /
    // network I/O so concurrent `ord` commands do not block until `LOCK_WAIT`.
    drop(repo);
    if group == "lfs" && subcmd == "push" {
        let details = if extra_args.is_empty() {
            "args: <default>".to_owned()
        } else {
            format!("args: {}", extra_args.join(" "))
        };
        let approval =
            ctx.authorize_remote_action(Some(&repo_dir), "ord git lfs push", &details)?;
        run_approved_git_push_interactive(ctx, &git, &git_args, false, &approval)?;
    } else {
        run_git_interactive(ctx, &git, &git_args, false)?;
    }

    if mutating {
        let (repo, mut idx, key_store) = open_write(ctx)?;
        let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
        let (report, import_summary, mut bridge) = super::prepare_sync(
            &repo,
            &mut idx,
            &signer,
            &signer,
            GitUnavailablePolicy::Fail,
        )?;
        super::save::print_snapshot_warnings(ctx, &report);
        let export_summary = super::finish_sync_with_context(
            &repo,
            &mut idx,
            &signer,
            Some(&mut bridge),
            GitUnavailablePolicy::Fail,
        )?;
        let summary = format_sync_summary(&import_summary, &export_summary);
        if summary != "Git sync: nothing changed.\n" {
            super::save::write_stdout(ctx, &summary)?;
        }
    }
    Ok(())
}

pub(crate) use super::git_notices::format_colocation_interop_notices;
#[cfg(test)]
use pqvcs_cli_git::git::remotes::is_excluded_trunk;
use pqvcs_cli_git::git::remotes::{current_attached_branch, resolve_push_remote};

mod format;
mod json_output;
#[cfg(test)]
mod tests;
