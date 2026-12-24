//! `ord git colocate`, `ord git sync`, `ord git fetch`, `ord git push`, and
//! the machine-readable `ord git mapping`.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::HeadState;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::branch::{record_head_selection, HeadSelection};
use super::dry_run::{render_dry_run_preview, run_dry_run};
use super::init::InitArgs;
use super::integrate::load_change;
use super::log::{hex_prefix, HEX_PREFIX};
use super::rebase::RebaseArgs;
use super::save::id_prefix;
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::bridge_context::DesiredHead;
use crate::display::escape;
use crate::git::binary::Git;
use crate::git::drift::ref_for_branch;
use crate::git::import::ImportSummary;
use crate::git::sync::{ExportSummary, RefChangeKind};
use crate::helpers::load_view;
use crate::json::{self, Json};
use crate::keys::LazySigner;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout;
use crate::CliError;

/// Commands for the colocated Git bridge.
#[derive(Debug, Subcommand)]
pub enum GitCommand {
    /// Set up colocation with Git.
    Colocate,
    /// Import from and export to colocated Git.
    Sync,
    /// Clone a Git repository and initialize Ordinality colocation in one step.
    Clone(CloneArgs),
    /// Fetch from a Git remote and immediately sync remote-tracking refs into Ordinality.
    Fetch(FetchArgs),
    /// Fetch from a Git remote and fast-forward or rebase the active branch onto its upstream.
    Pull(PullArgs),
    /// Export local changes, push to a Git remote, and sync updated remote-tracking refs.
    Push(PushArgs),
    /// List every Git commit the Repository records, with its Revision.
    Mapping(MappingArgs),
}

/// Arguments of `ord git clone`.
#[derive(Debug, Args)]
pub struct CloneArgs {
    /// Remote repository URL or local path to clone.
    pub url: String,
    /// Target directory to clone into (defaults to the repository name derived from URL).
    pub directory: Option<PathBuf>,
    /// Branch to check out after cloning.
    #[arg(short = 'b', long = "branch", value_name = "BRANCH")]
    pub branch: Option<String>,
    /// Create a shallow clone with history truncated to the specified number of commits.
    #[arg(long, value_name = "DEPTH")]
    pub depth: Option<u32>,
}

/// Arguments of `ord git pull`.
#[derive(Debug, Args)]
pub struct PullArgs {
    /// Rebase local commits onto the upstream branch when diverged (default behavior).
    #[arg(long)]
    pub rebase: bool,
    /// Refuse to rebase; fail if a fast-forward is not possible.
    #[arg(long, conflicts_with = "rebase")]
    pub ff_only: bool,
    /// Allow pull during an active Git operation or with unsaved working-copy edits.
    #[arg(long)]
    pub force: bool,
    /// Show what pull would change without fetching or modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Remote name to fetch from (defaults to the current branch's configured remote or `origin`).
    pub remote: Option<String>,
    /// Remote branch name to integrate (defaults to the current branch's upstream branch).
    pub branch: Option<String>,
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
    /// Remote name to push to (defaults to the branch's configured remote or `origin`).
    pub remote: Option<String>,
    /// Optional refspecs to push (defaults to the current branch).
    pub refspecs: Vec<String>,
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
        GitCommand::Colocate => colocate(ctx),
        GitCommand::Sync => sync(ctx),
        GitCommand::Clone(args) => clone_repo(args, ctx),
        GitCommand::Fetch(args) => fetch(args, ctx),
        GitCommand::Pull(args) => pull(args, ctx),
        GitCommand::Push(args) => push(args, ctx),
        GitCommand::Mapping(args) => mapping(args, ctx),
    }
}

/// Opens the repository with its writing lock and locates the key store.
fn open_write(ctx: &RunContext) -> Result<(Repo, OpIndex, KeyStore), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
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

fn colocate(ctx: &RunContext) -> Result<(), CliError> {
    let (repo, mut idx, key_store) = open_write(ctx)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    if crate::git::colocate::read_config(&repo)?.is_some() {
        return super::save::write_stdout("already colocated with Git; nothing to do\n");
    }
    crate::git::colocate::colocate(&repo)?;
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    super::save::print_snapshot_warnings(&report);
    super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
    super::save::write_stdout(
        "colocated with Git; use Git normally, or run 'ord git sync' for an explicit sync\n",
    )
}

fn sync(ctx: &RunContext) -> Result<(), CliError> {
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
    let git = Git::find(repo.root()).map_err(|reason| CliError::Git {
        command: command.to_owned(),
        status: None,
        stderr: reason.0.to_owned(),
    })?;
    let _ = crate::git::config::read(&git, repo)?;
    Ok(git)
}

fn derive_clone_dir_name(url: &str) -> Result<String, CliError> {
    let trimmed = url.trim_end_matches(['/', '\\']);
    let segment = trimmed
        .rsplit(['/', '\\', ':'])
        .next()
        .unwrap_or("")
        .strip_suffix(".git")
        .unwrap_or_else(|| trimmed.rsplit(['/', '\\', ':']).next().unwrap_or(""));
    if segment.is_empty() || segment == "." || segment == ".." {
        return Err(KernelError::InvalidParams(
            "could not derive target directory from clone URL; specify a destination directory",
        )
        .into());
    }
    Ok(segment.to_owned())
}

fn clone_repo(args: &CloneArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_git_arg(
        &args.url,
        "clone URL must be non-empty and not start with '-'",
    )?;
    if let Some(branch) = &args.branch {
        validate_git_arg(
            branch,
            "branch name must be non-empty and not start with '-'",
        )?;
    }
    let target_dir = match &args.directory {
        Some(dir) => ctx.resolve_external(dir),
        None => ctx.external_dir().join(derive_clone_dir_name(&args.url)?),
    };
    let git = Git::find(ctx.external_dir()).map_err(|reason| CliError::Git {
        command: "clone".to_owned(),
        status: None,
        stderr: reason.0.to_owned(),
    })?;

    let depth_str = args.depth.map(|d| d.to_string());
    let mut git_args: Vec<&OsStr> = vec![OsStr::new("clone")];
    if let Some(branch) = &args.branch {
        git_args.push(OsStr::new("--branch"));
        git_args.push(OsStr::new(branch.as_str()));
    }
    if let Some(depth) = &depth_str {
        git_args.push(OsStr::new("--depth"));
        git_args.push(OsStr::new(depth.as_str()));
    }
    git_args.push(OsStr::new("--"));
    git_args.push(OsStr::new(args.url.as_str()));
    git_args.push(target_dir.as_os_str());

    // No `.ord` repository exists yet, so no `.ord` write lock is held during network I/O.
    git.run_clone_interactive(ctx.external_dir(), &git_args)?;

    super::init::init(
        &InitArgs {
            git: true,
            no_git: false,
            strict: false,
            sha512: false,
            directory: Some(target_dir),
        },
        ctx,
    )
}

fn resolve_upstream_branch(git: &Git, current_branch: &str, explicit: Option<&str>) -> String {
    if let Some(branch) = explicit {
        return branch.to_owned();
    }
    let key = format!("branch.{current_branch}.merge");
    if let Ok(out) = git.run(
        &[
            OsStr::new("config"),
            OsStr::new("--get"),
            OsStr::new(key.as_str()),
        ],
        b"",
    ) {
        if let Ok(text) = std::str::from_utf8(&out) {
            let trimmed = text.trim();
            if let Some(branch) = trimmed.strip_prefix("refs/heads/") {
                if !branch.is_empty() {
                    return branch.to_owned();
                }
            } else if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    current_branch.to_owned()
}

fn pull(args: &PullArgs, ctx: &RunContext) -> Result<(), CliError> {
    if let Some(remote) = &args.remote {
        validate_git_arg(
            remote,
            "remote name must be non-empty and not start with '-'",
        )?;
    }
    if let Some(branch) = &args.branch {
        validate_git_arg(
            branch,
            "branch name must be non-empty and not start with '-'",
        )?;
    }
    if args.dry_run {
        return pull_dry_run(args, ctx);
    }

    let (repo, mut idx, key_store) = open_write(ctx)?;
    refuse_git_in_progress(&repo, args.force)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    super::prepare_before_snapshot(&repo, &mut idx, &signer, &key_store)?;
    let git = find_checked_git(&repo, "pull")?;
    let current_branch = current_attached_branch(&git).ok_or_else(|| CliError::Git {
        command: "pull".to_owned(),
        status: None,
        stderr: "HEAD is detached; switch to a branch before pulling".to_owned(),
    })?;
    let remote = resolve_push_remote(&git, args.remote.as_deref(), Some(&current_branch))?;
    let upstream_branch = resolve_upstream_branch(&git, &current_branch, args.branch.as_deref());

    let mut fetch_args: Vec<&OsStr> = vec![OsStr::new("fetch"), OsStr::new(remote.as_str())];
    if let Some(branch) = &args.branch {
        fetch_args.push(OsStr::new(branch.as_str()));
    }
    // Release the repository write lock during remote network I/O so concurrent
    // `ord` commands do not block until `LOCK_WAIT`.
    drop(signer);
    drop(idx);
    drop(repo);
    git.run_interactive(&fetch_args)?;

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    let mut bridge = super::BridgeContext::default();
    let _imported = crate::git::sync::import_before_snapshot_with_context(
        &repo,
        &mut idx,
        &signer,
        &mut bridge,
    )?;
    let report =
        crate::wc::scan::snapshot_with_context(&repo, &mut idx, &signer, &[], &mut bridge)?;
    super::save::print_snapshot_warnings(&report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "pull requires the init operation first",
        ))?;
    let view = load_view(repo.store(), &view_id)?;
    let current_wc = load_change(repo.store(), &view.working_copy)?;
    let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
    let parent_tree = match current_wc.parents.first() {
        Some(parent) => load_change(repo.store(), parent)?.tree,
        None => empty_tree,
    };
    if current_wc.tree != parent_tree && !args.force {
        return Err(CliError::Integrate(
            "working copy has unsaved changes; run 'ord save', 'ord stash push', or pass --force"
                .to_owned(),
        ));
    }

    let upstream_ref = format!("{remote}/{upstream_branch}");
    let mapping = crate::git::mapping::load(&repo, &idx)?;
    let upstream_rev = mapping
        .remote_branches()
        .get(upstream_ref.as_bytes())
        .cloned()
        .or_else(|| revset::resolve(&repo, &idx, &upstream_ref).ok())
        .ok_or_else(|| CliError::UnknownRevision(upstream_ref.clone()))?;

    let local_rev = view.branch(current_branch.as_bytes()).cloned();
    if local_rev.as_ref() == Some(&upstream_rev) {
        return super::save::write_stdout("Already up to date.\n");
    }

    let upstream_ancestors = revset::ancestors_of(&repo, [upstream_rev.clone()])?;
    let can_ff = match &local_rev {
        None => true,
        Some(local) => upstream_ancestors.contains(local),
    };
    if let Some(local) = &local_rev {
        let local_ancestors = revset::ancestors_of(&repo, [local.clone()])?;
        if local_ancestors.contains(&upstream_rev) {
            return super::save::write_stdout("Already up to date.\n");
        }
    }

    if can_ff {
        let upstream_change = load_change(repo.store(), &upstream_rev)?;
        let now = SystemClock.now();
        let new_wc_change = Change {
            id: ChangeId::random()?,
            parents: vec![upstream_rev.clone()],
            predecessors: vec![view.working_copy.clone()],
            tree: upstream_change.tree.clone(),
            description: Vec::new(),
            time: now,
        };
        let mut branches = view.branches().to_vec();
        branches.retain(|(name, _)| name.as_slice() != current_branch.as_bytes());
        branches.push((current_branch.as_bytes().to_vec(), upstream_rev.clone()));
        let (new_wc_rev, next_view, next_view_id) = repo.with_store_batch(|batch| {
            let new_wc_rev = batch.put(&new_wc_change.encode()?)?;
            let next_view =
                View::new_with_tags(new_wc_rev.clone(), branches, view.tags().to_vec())?;
            let next_view_id = batch.put(&next_view.encode()?)?;
            Ok((new_wc_rev, next_view, next_view_id))
        })?;

        let needs_checkout = current_wc.tree != upstream_change.tree;
        if needs_checkout {
            checkout::begin(&repo, &current_wc.tree, &upstream_change.tree)?;
        }
        let op = record(
            &repo,
            &mut idx,
            signer.resolve()?,
            op_type::SWITCH,
            &next_view,
            std::slice::from_ref(&new_wc_rev),
            None,
        )?;
        let sel = HeadSelection::Attached(current_branch.as_bytes().to_vec());
        let _ = record_head_selection(&repo, &view_id, &sel);
        let _ = record_head_selection(&repo, &next_view_id, &sel);
        bridge.set_desired_head(DesiredHead::Attached(ref_for_branch(
            current_branch.as_bytes(),
        )));

        if needs_checkout {
            checkout::checkout(
                &repo,
                &mut idx,
                &signer,
                &current_wc.tree,
                &upstream_change.tree,
            )
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })?;
        }
        let out = format!(
            "Fast-forwarded {} to {} ({})\n",
            escape(current_branch.as_bytes()),
            hex_prefix(upstream_rev.digest(), HEX_PREFIX),
            escape(upstream_ref.as_bytes()),
        );
        return super::save::write_stdout(&out)
            .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
    }

    if args.ff_only {
        return Err(CliError::Integrate(format!(
            "cannot fast-forward '{}': diverged from '{}'; re-run without --ff-only to rebase",
            escape(current_branch.as_bytes()),
            escape(upstream_ref.as_bytes()),
        )));
    }

    // Diverged: release our write lock and delegate to conflict-preserving `ord rebase`.
    drop(bridge);
    drop(signer);
    drop(idx);
    drop(repo);
    super::rebase::rebase(
        &RebaseArgs {
            revision: None,
            source: None,
            branch: Some(current_branch),
            destination: vec![upstream_ref],
            force: args.force,
            dry_run: false,
        },
        ctx,
    )
}

fn pull_dry_run(args: &PullArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord git pull", |state| {
        if !crate::git::colocate::is_colocated(state.repo) {
            return Err(CliError::NotColocated);
        }
        let git = find_checked_git(state.repo, "pull")?;
        let current_branch = current_attached_branch(&git).ok_or_else(|| CliError::Git {
            command: "pull".to_owned(),
            status: None,
            stderr: "HEAD is detached; switch to a branch before pulling".to_owned(),
        })?;
        let remote = resolve_push_remote(&git, args.remote.as_deref(), Some(&current_branch))?;
        let upstream_branch =
            resolve_upstream_branch(&git, &current_branch, args.branch.as_deref());
        let upstream_ref = format!("{remote}/{upstream_branch}");

        let view = state.effective_view()?;
        let mapping = crate::git::mapping::load_read_only(state.repo, state.idx)?;
        let Some(upstream_rev) = mapping
            .remote_branches()
            .get(upstream_ref.as_bytes())
            .cloned()
        else {
            return super::save::write_stdout(&format!(
                "Would fetch from {} and integrate {} into {}.\n",
                escape(remote.as_bytes()),
                escape(upstream_ref.as_bytes()),
                escape(current_branch.as_bytes()),
            ));
        };
        let local_rev = view.branch(current_branch.as_bytes()).cloned();
        if local_rev.as_ref() == Some(&upstream_rev) {
            return super::save::write_stdout(&format!(
                "Would fetch from {}; {} is currently up to date with {}.\n",
                escape(remote.as_bytes()),
                escape(current_branch.as_bytes()),
                escape(upstream_ref.as_bytes()),
            ));
        }
        let upstream_ancestors = revset::ancestors_of_with(state.overlay, [upstream_rev.clone()])?;
        let can_ff = match &local_rev {
            None => true,
            Some(local) => upstream_ancestors.contains(local),
        };
        if can_ff {
            let current_wc = load_change(state.overlay, &view.working_copy)?;
            let upstream_change = load_change(state.overlay, &upstream_rev)?;
            let header = format!(
                "would fast-forward {} to {} ({})",
                escape(current_branch.as_bytes()),
                hex_prefix(upstream_rev.digest(), HEX_PREFIX),
                escape(upstream_ref.as_bytes()),
            );
            let out = render_dry_run_preview(
                state.overlay,
                &header,
                &current_wc.tree,
                &upstream_change.tree,
            )?;
            super::save::write_stdout(&out)
        } else if args.ff_only {
            Err(CliError::Integrate(format!(
                "cannot fast-forward '{}': diverged from '{}'",
                escape(current_branch.as_bytes()),
                escape(upstream_ref.as_bytes()),
            )))
        } else {
            super::save::write_stdout(&format!(
                "Would fetch from {} and rebase {} onto {}.\n",
                escape(remote.as_bytes()),
                escape(current_branch.as_bytes()),
                escape(upstream_ref.as_bytes()),
            ))
        }
    })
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
    git.run_interactive(&git_args)?;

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
    let output = format_fetch_summary(&imported);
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
    let (repo, mut idx, key_store) = open_write(ctx)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    let (report, _pre_import, mut bridge) =
        super::prepare_sync(&repo, &mut idx, &signer, &key_store)?;
    super::save::print_snapshot_warnings(&report);
    let export_summary =
        super::finish_sync_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;

    let git = find_checked_git(&repo, "push")?;
    let current_branch = current_attached_branch(&git);
    let remote = resolve_push_remote(&git, args.remote.as_deref(), current_branch.as_deref())?;

    let mut push_specs: Vec<String> = Vec::new();
    let use_force_with_lease;
    if args.stack {
        use_force_with_lease = true;
        push_specs = collect_stack_branches(&repo, &idx, &git, &remote, args.include_trunk)?;
        if push_specs.is_empty() {
            return super::save::write_stdout("Git push: stack is already up to date.\n");
        }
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

    if args.dry_run {
        let output =
            format_push_dry_run(&remote, &push_specs, use_force_with_lease, &export_summary);
        return super::save::write_stdout(&output);
    }

    let mut git_args: Vec<&OsStr> = vec![OsStr::new("push")];
    if use_force_with_lease {
        git_args.push(OsStr::new("--force-with-lease"));
    }
    if args.set_upstream {
        git_args.push(OsStr::new("--set-upstream"));
    }
    git_args.push(OsStr::new(remote.as_str()));
    for spec in &push_specs {
        git_args.push(OsStr::new(spec.as_str()));
    }
    // Release the repository write lock during remote network I/O so concurrent
    // `ord` commands do not block until `LOCK_WAIT`.
    drop(signer);
    drop(idx);
    drop(repo);
    git.run_interactive(&git_args)?;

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
    let output = format_push_summary(&remote, &push_specs, use_force_with_lease, &export_summary);
    super::save::write_stdout(&output)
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

fn format_push_dry_run(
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
mod tests {
    use super::*;
    use crate::git::sync::ExportRefChange;

    #[test]
    fn format_sync_summary_reports_nothing_changed_when_empty() {
        let out = format_sync_summary(&ImportSummary::default(), &ExportSummary::default());
        assert_eq!(out, "Git sync: nothing changed.\n");
    }

    #[test]
    fn format_sync_summary_reports_imports_exports_refs_head_and_warnings() {
        let import = ImportSummary {
            commits: 2,
            parked_refs: vec![b"refs/ord/parked/main/1".to_vec()],
        };
        let export = ExportSummary {
            commits: 1,
            updates: vec![
                ExportRefChange {
                    name: b"refs/heads/main".to_vec(),
                    kind: RefChangeKind::Updated,
                },
                ExportRefChange {
                    name: b"refs/heads/old".to_vec(),
                    kind: RefChangeKind::Deleted,
                },
            ],
            head: Some(HeadState::Attached(b"refs/heads/main".to_vec())),
            warnings: vec!["could not export parent".to_owned()],
            reimported: ImportSummary {
                commits: 1,
                parked_refs: Vec::new(),
            },
        };
        let out = format_sync_summary(&import, &export);
        assert_eq!(
            out,
            concat!(
                "Imported 3 commits from Git.\n",
                "Parked refs:\n",
                "  refs/ord/parked/main/1\n",
                "Exported 1 commit to Git.\n",
                "Updated refs:\n",
                "  updated refs/heads/main\n",
                "  deleted refs/heads/old\n",
                "Updated HEAD: refs/heads/main\n",
                "Warnings (1):\n",
                "  could not export parent\n",
            )
        );
    }

    #[test]
    fn is_excluded_trunk_uses_remote_head_or_falls_back_to_main_and_master() {
        assert!(is_excluded_trunk("main", None));
        assert!(is_excluded_trunk("master", None));
        assert!(!is_excluded_trunk("develop", None));
        assert!(!is_excluded_trunk("feat-1", None));

        assert!(is_excluded_trunk("develop", Some("develop")));
        assert!(!is_excluded_trunk("main", Some("develop")));
        assert!(!is_excluded_trunk("master", Some("develop")));
    }

    #[test]
    fn format_push_dry_run_includes_remote_branches_and_force_mode() {
        let specs = vec!["feat-1".to_owned(), "feat-2".to_owned()];
        let out = format_push_dry_run("origin", &specs, true, &ExportSummary::default());
        assert_eq!(
            out,
            "Would push feat-1, feat-2 to origin (--force-with-lease).\n"
        );

        let plain = format_push_dry_run(
            "upstream",
            &["feat-1".to_owned()],
            false,
            &ExportSummary::default(),
        );
        assert_eq!(plain, "Would push feat-1 to upstream.\n");
    }
}
