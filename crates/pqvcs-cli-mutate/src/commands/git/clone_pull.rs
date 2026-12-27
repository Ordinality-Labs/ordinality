//! `ord git clone` and `ord git pull` implementations.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::path::PathBuf;

use clap::Args;
use pqvcs_cli_git::git::remotes::{
    collect_trunk_revs, is_excluded_trunk, observe_all_upstreams, resolve_remote_trunk,
    BranchUpstream,
};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::dry_run::{render_dry_run_preview, run_dry_run};
use super::super::init::InitArgs;
use super::super::integrate::{discover_stack_branches, format_conflict_summary, load_change};
use super::super::log::{hex_prefix, HEX_PREFIX};
use super::super::merge::MergeArgs;
use super::super::rebase::{self, RebaseArgs};
use super::super::save::id_prefix;
use super::super::undo::refuse_git_in_progress;
use super::super::RunContext;
use super::{
    current_attached_branch, find_checked_git, json_output, open_write, resolve_push_remote,
};
use crate::bridge_context::DesiredHead;
use crate::display::escape;
use crate::git::binary::Git;
use crate::git::drift::ref_for_branch;
use crate::head::{self, LocalHead};
use crate::helpers::load_view;
use crate::keys::{ensure_key_store_outside_repo, LazySigner};
use crate::ops::record;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout;
use crate::CliError;
use pqvcs_cli_runtime::OutputBuffer;

/// Arguments of `ord clone` / `ord git clone`.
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
    /// Initialize and clone submodules recursively.
    #[arg(long)]
    pub recursive: bool,
}

/// Arguments of `ord pull` / `ord git pull`.
#[derive(Debug, Args)]
pub struct PullArgs {
    /// Rebase local commits onto the upstream branch when diverged.
    #[arg(long, conflicts_with_all = ["ff_only", "merge"])]
    pub rebase: bool,
    /// Create a native merge revision when local and upstream branches have diverged.
    #[arg(long, conflicts_with_all = ["rebase", "ff_only", "stack"])]
    pub merge: bool,
    /// Refuse to rebase or merge; fail if a fast-forward is not possible.
    #[arg(long, conflicts_with_all = ["rebase", "merge", "stack"])]
    pub ff_only: bool,
    /// Fetch trunk and restack all local branches in the current stack onto trunk.
    #[arg(long, conflicts_with_all = ["merge", "ff_only"])]
    pub stack: bool,
    /// Prune stale remote-tracking refs and remove local branches whose upstream is gone and merged into trunk.
    #[arg(long)]
    pub prune: bool,
    /// Allow pull during an active Git operation or with unsaved working-copy edits.
    #[arg(long)]
    pub force: bool,
    /// Show what pull would change without fetching or modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Remote name to fetch from (defaults to the current branch's configured remote or `origin`).
    pub remote: Option<String>,
    /// Remote branch name to integrate (defaults to the current branch's upstream branch or remote trunk).
    pub branch: Option<String>,
}

pub(super) fn validate_git_arg(value: &str, label: &'static str) -> Result<(), CliError> {
    if value.is_empty() || value.starts_with('-') {
        return Err(KernelError::InvalidParams(label).into());
    }
    Ok(())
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

pub(super) fn clone_repo(
    args: &CloneArgs,
    ctx: &RunContext,
    json_cmd: &str,
) -> Result<(), CliError> {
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
    // Validate key-store boundary before cloning so a key store inside the
    // target directory fails cleanly without leaving a half-cloned repository.
    let key_store = ctx.key_store()?;
    ensure_key_store_outside_repo(&target_dir, &key_store)?;

    let existed_before = target_dir.exists();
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
    if args.recursive {
        git_args.push(OsStr::new("--recursive"));
    }
    git_args.push(OsStr::new("--"));
    git_args.push(OsStr::new(args.url.as_str()));
    git_args.push(target_dir.as_os_str());

    // No `.ord` repository exists yet, so no `.ord` write lock is held during network I/O.
    if ctx.is_json() {
        let _ = git.run_clone(ctx.external_dir(), &git_args)?;
    } else {
        git.run_clone_interactive(ctx.external_dir(), &git_args)?;
    }

    let init_ctx = if ctx.is_json() {
        ctx.clone()
            .with_output_buffers(OutputBuffer::new(), OutputBuffer::new())
    } else {
        ctx.clone()
    };
    let init_res = super::super::init::init(
        &InitArgs {
            git: true,
            no_git: false,
            strict: false,
            sha512: false,
            directory: Some(target_dir.clone()),
        },
        &init_ctx,
    );
    if let Err(err) = init_res {
        if !existed_before && target_dir.exists() {
            if fs::remove_dir_all(&target_dir).is_ok() {
                return Err(err);
            }
            return Err(CliError::Integrate(format!(
                "colocated initialization failed after cloning into '{}': {err}; \
                 cleanup failed — remove the directory or run 'ord init {}' to recover",
                escape(target_dir.as_os_str().as_encoded_bytes()),
                escape(target_dir.as_os_str().as_encoded_bytes()),
            )));
        }
        return Err(CliError::Integrate(format!(
            "colocated initialization failed after cloning into '{}': {err}; \
             Git clone was left intact — resolve the error and run 'ord init {}' to finish setup",
            escape(target_dir.as_os_str().as_encoded_bytes()),
            escape(target_dir.as_os_str().as_encoded_bytes()),
        )));
    }
    if ctx.is_json() {
        let out = json_output::format_clone_json(
            json_cmd,
            &args.url,
            &target_dir,
            args.branch.as_deref(),
            args.depth,
            args.recursive,
        );
        return super::super::save::write_stdout(ctx, &out);
    }
    Ok(())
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
    ) && let Ok(text) = std::str::from_utf8(&out)
    {
        let trimmed = text.trim();
        if let Some(branch) = trimmed.strip_prefix("refs/heads/") {
            if !branch.is_empty() {
                return branch.to_owned();
            }
        } else if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    current_branch.to_owned()
}

fn resolve_trunk_branch(
    git: &Git,
    remote: &str,
    explicit: Option<&str>,
) -> Result<String, CliError> {
    if let Some(branch) = explicit {
        return Ok(branch.to_owned());
    }
    if let Some(trunk) = resolve_remote_trunk(git, remote) {
        return Ok(trunk);
    }
    for candidate in ["main", "master"] {
        let remote_ref = format!("refs/remotes/{remote}/{candidate}");
        if git
            .run(
                &[
                    OsStr::new("rev-parse"),
                    OsStr::new("--verify"),
                    OsStr::new("--quiet"),
                    OsStr::new(remote_ref.as_str()),
                ],
                b"",
            )
            .is_ok()
        {
            return Ok(candidate.to_owned());
        }
        let local_ref = format!("refs/heads/{candidate}");
        if git
            .run(
                &[
                    OsStr::new("rev-parse"),
                    OsStr::new("--verify"),
                    OsStr::new("--quiet"),
                    OsStr::new(local_ref.as_str()),
                ],
                b"",
            )
            .is_ok()
        {
            return Ok(candidate.to_owned());
        }
    }
    Err(CliError::Git {
        command: "pull".to_owned(),
        status: None,
        stderr: "could not determine trunk branch; pass a remote branch name explicitly".to_owned(),
    })
}

/// Evaluates local branches whose upstream is `[gone]` and partitions them into
/// `(safe_to_prune, skipped_unmerged)`.
fn partition_prunable_branches(
    repo: &Repo,
    view: &View,
    upstreams: &HashMap<Vec<u8>, BranchUpstream>,
    trunk_branch: &str,
    upstream_rev: &ObjectId,
) -> Result<(Vec<String>, Vec<String>), CliError> {
    let trunk_ancestors = revset::ancestors_of(repo, [upstream_rev.clone()])?;
    let upstream_change = load_change(repo.store(), upstream_rev)?;
    let mut prunable = Vec::new();
    let mut skipped = Vec::new();
    for (name_bytes, rev) in view.branches() {
        if crate::git::drift::base_for_parked_branch(name_bytes).is_some() {
            continue;
        }
        let Ok(name) = std::str::from_utf8(name_bytes) else {
            continue;
        };
        if name == trunk_branch {
            continue;
        }
        let Some(up) = upstreams.get(name_bytes.as_slice()) else {
            continue;
        };
        if !up.gone {
            continue;
        }
        let is_merged = if trunk_ancestors.contains(rev) {
            true
        } else {
            let change = load_change(repo.store(), rev)?;
            change.parents.as_slice() == [upstream_rev.clone()]
                && change.tree == upstream_change.tree
        };
        if is_merged {
            prunable.push(name.to_owned());
        } else {
            skipped.push(name.to_owned());
        }
    }
    prunable.sort();
    skipped.sort();
    Ok((prunable, skipped))
}

#[allow(clippy::too_many_arguments)]
fn apply_branch_prunes(
    repo: &Repo,
    idx: &mut crate::ops::OpIndex,
    signer: &LazySigner<'_>,
    bridge: &mut super::super::BridgeContext,
    prunable: &[String],
    current_branch: Option<&str>,
    trunk_branch: &str,
) -> Result<Option<ObjectId>, CliError> {
    if prunable.is_empty() {
        return Ok(None);
    }
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "pull requires the init operation first",
        ))?;
    let view = load_view(repo.store(), &view_id)?;
    let prune_set: std::collections::HashSet<&[u8]> =
        prunable.iter().map(|b| b.as_bytes()).collect();
    let mut branches = view.branches().to_vec();
    branches.retain(|(name, _)| !prune_set.contains(name.as_slice()));
    let next_view = View::new_with_workspaces(
        view.working_copy.clone(),
        branches,
        view.tags().to_vec(),
        view.workspaces().to_vec(),
    )?;
    let before_head = head::read(repo)?;
    let op = record(
        repo,
        idx,
        signer.resolve()?,
        op_type::BRANCH,
        &next_view,
        &[],
        None,
    )?;
    if let Some(active) = current_branch
        && prune_set.contains(active.as_bytes())
    {
        if next_view.branch(trunk_branch.as_bytes()).is_some() {
            head::write_transition(
                repo,
                &op,
                before_head,
                &LocalHead::Attached(trunk_branch.as_bytes().to_vec()),
            )?;
            bridge.set_desired_head(DesiredHead::Attached(ref_for_branch(
                trunk_branch.as_bytes(),
            )));
        } else {
            head::write_transition(repo, &op, before_head, &LocalHead::Detached)?;
            bridge.set_desired_head(DesiredHead::Detached);
        }
    }
    Ok(Some(op))
}

pub(super) fn pull(args: &PullArgs, ctx: &RunContext, json_cmd: &str) -> Result<(), CliError> {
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
        return pull_dry_run(args, ctx, json_cmd);
    }

    let (repo, mut idx, key_store) = open_write(ctx)?;
    refuse_git_in_progress(&repo, args.force)?;
    let verified_key_store = ensure_key_store_outside_repo(repo.root(), &key_store)?;
    let signer = LazySigner::from_verified(&repo, verified_key_store.clone(), SystemClock.now())?
        .with_notice(ctx.stderr_writer());
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    super::super::prepare_before_snapshot(&repo, &mut idx, &signer, &signer)?;
    let git = find_checked_git(&repo, "pull")?;
    let current_branch = current_attached_branch(&git);
    let remote = resolve_push_remote(&git, args.remote.as_deref(), current_branch.as_deref())?;
    let upstream_branch = if args.stack {
        resolve_trunk_branch(&git, &remote, args.branch.as_deref())?
    } else if let Some(ref branch) = current_branch {
        resolve_upstream_branch(&git, branch, args.branch.as_deref())
    } else {
        resolve_trunk_branch(&git, &remote, args.branch.as_deref())?
    };

    let mut fetch_args: Vec<&OsStr> = vec![OsStr::new("fetch")];
    if args.prune {
        fetch_args.push(OsStr::new("--prune"));
    }
    fetch_args.push(OsStr::new(remote.as_str()));
    if !args.prune
        && let Some(branch) = &args.branch
    {
        fetch_args.push(OsStr::new(branch.as_str()));
    }
    // Release the repository write lock during remote network I/O so concurrent
    // `ord` commands do not block until `LOCK_WAIT`.
    drop(signer);
    drop(idx);
    drop(repo);
    if ctx.is_json() {
        let _ = git.run(&fetch_args, b"")?;
    } else {
        git.run_interactive(&fetch_args)?;
    }

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let mut idx = super::super::open_index_write(&repo)?;
    let signer = LazySigner::from_verified(&repo, verified_key_store, SystemClock.now())?
        .with_notice(ctx.stderr_writer());
    let mut bridge = super::super::BridgeContext::default();
    let _imported = crate::git::sync::import_before_snapshot_with_context(
        &repo,
        &mut idx,
        &signer,
        &mut bridge,
    )?;
    let report =
        crate::wc::scan::snapshot_with_context(&repo, &mut idx, &signer, &[], &mut bridge)?;
    super::super::save::print_snapshot_warnings(ctx, &report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "pull requires the init operation first",
        ))?;
    let view = load_view(repo.store(), &view_id)?;
    let active_wc = repo.workspace_working_copy(&view)?.clone();
    let current_wc = load_change(repo.store(), &active_wc)?;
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

    if args.stack {
        return pull_stack(
            args,
            ctx,
            json_cmd,
            &repo,
            &mut idx,
            &signer,
            &mut bridge,
            &git,
            &view,
            &active_wc,
            &current_wc,
            &mapping,
            &remote,
            current_branch.as_deref(),
            &upstream_branch,
            &upstream_ref,
            &upstream_rev,
        );
    }

    let upstreams_after_fetch = if args.prune {
        observe_all_upstreams(&git)
    } else {
        HashMap::new()
    };

    let Some(current_branch) = current_branch else {
        let should_delegate = pull_detached(
            args,
            ctx,
            json_cmd,
            &repo,
            &mut idx,
            &signer,
            &mut bridge,
            &view,
            &current_wc,
            &remote,
            &upstream_branch,
            &upstream_ref,
            &upstream_rev,
            &upstreams_after_fetch,
        )?;
        if !should_delegate {
            return Ok(());
        }
        drop(bridge);
        drop(signer);
        drop(idx);
        drop(repo);
        let sub_ctx = if ctx.is_json() {
            ctx.clone()
                .with_output_buffers(OutputBuffer::new(), OutputBuffer::new())
        } else {
            ctx.clone()
        };
        let action = if args.merge {
            let merge_msg = format!("Merge {upstream_ref} into HEAD");
            super::super::merge::merge(
                &MergeArgs {
                    revisions: vec![upstream_ref.clone()],
                    message: Some(merge_msg),
                    no_ff: false,
                    force: args.force,
                    dry_run: false,
                },
                &sub_ctx,
            )?;
            "merge"
        } else {
            super::super::rebase::rebase(
                &RebaseArgs {
                    revision: None,
                    source: None,
                    branch: Some("@".to_owned()),
                    destination: vec![upstream_ref.clone()],
                    force: args.force,
                    dry_run: false,
                },
                &sub_ctx,
            )?;
            "rebase"
        };
        if ctx.is_json() {
            let rev_str = upstream_rev.render();
            let out = json_output::format_pull_json(
                json_cmd,
                action,
                false,
                &remote,
                "HEAD",
                &upstream_ref,
                Some(&rev_str),
            );
            return super::super::save::write_stdout(ctx, &out);
        }
        return Ok(());
    };

    let local_rev = view.branch(current_branch.as_bytes()).cloned();
    if local_rev.as_ref() == Some(&upstream_rev) {
        if ctx.is_json() {
            let rev_str = upstream_rev.render();
            let out = json_output::format_pull_json(
                json_cmd,
                "up_to_date",
                false,
                &remote,
                &current_branch,
                &upstream_ref,
                Some(&rev_str),
            );
            return super::super::save::write_stdout(ctx, &out);
        }
        return super::super::save::write_stdout(ctx, "Already up to date.\n");
    }

    let upstream_ancestors = revset::ancestors_of(&repo, [upstream_rev.clone()])?;
    let can_ff = match &local_rev {
        None => true,
        Some(local) => upstream_ancestors.contains(local),
    };
    if let Some(local) = &local_rev {
        let local_ancestors = revset::ancestors_of(&repo, [local.clone()])?;
        if local_ancestors.contains(&upstream_rev) {
            if ctx.is_json() {
                let rev_str = local.render();
                let out = json_output::format_pull_json(
                    json_cmd,
                    "up_to_date",
                    false,
                    &remote,
                    &current_branch,
                    &upstream_ref,
                    Some(&rev_str),
                );
                return super::super::save::write_stdout(ctx, &out);
            }
            return super::super::save::write_stdout(ctx, "Already up to date.\n");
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
        let before_head = head::read(&repo)?;
        let (new_wc_rev, next_view) = repo.with_store_batch(|batch| {
            let new_wc_rev = batch.put(&new_wc_change.encode()?)?;
            let next_view = View::new_with_workspaces(
                view.working_copy.clone(),
                branches,
                view.tags().to_vec(),
                view.workspaces().to_vec(),
            )?
            .with_workspace_revision(repo.workspace_name().as_bytes(), new_wc_rev.clone())?;
            Ok((new_wc_rev, next_view))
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
        head::write_transition(
            &repo,
            &op,
            before_head,
            &LocalHead::Attached(current_branch.as_bytes().to_vec()),
        )?;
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
        let out = if ctx.is_json() {
            let rev_str = upstream_rev.render();
            json_output::format_pull_json(
                json_cmd,
                "fast_forward",
                false,
                &remote,
                &current_branch,
                &upstream_ref,
                Some(&rev_str),
            )
        } else {
            format!(
                "Fast-forwarded {} to {} ({})\n",
                escape(current_branch.as_bytes()),
                hex_prefix(upstream_rev.digest(), HEX_PREFIX),
                escape(upstream_ref.as_bytes()),
            )
        };
        return super::super::save::write_stdout(ctx, &out)
            .and_then(|()| {
                super::super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            })
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
    }

    if args.ff_only {
        return Err(CliError::Integrate(format!(
            "cannot fast-forward '{}': diverged from '{}'; run 'ord pull --rebase' or 'ord pull --merge'",
            escape(current_branch.as_bytes()),
            escape(upstream_ref.as_bytes()),
        )));
    }

    // Diverged: release our write lock and delegate to native `ord merge` or `ord rebase`.
    drop(bridge);
    drop(signer);
    drop(idx);
    drop(repo);
    let sub_ctx = if ctx.is_json() {
        ctx.clone()
            .with_output_buffers(OutputBuffer::new(), OutputBuffer::new())
    } else {
        ctx.clone()
    };
    let action = if args.merge {
        let merge_msg = format!("Merge {} into {}", upstream_ref, current_branch);
        super::super::merge::merge(
            &MergeArgs {
                revisions: vec![upstream_ref.clone()],
                message: Some(merge_msg),
                no_ff: false,
                force: args.force,
                dry_run: false,
            },
            &sub_ctx,
        )?;
        "merge"
    } else {
        super::super::rebase::rebase(
            &RebaseArgs {
                revision: None,
                source: None,
                branch: Some(current_branch.clone()),
                destination: vec![upstream_ref.clone()],
                force: args.force,
                dry_run: false,
            },
            &sub_ctx,
        )?;
        "rebase"
    };
    if ctx.is_json() {
        let rev_str = upstream_rev.render();
        let out = json_output::format_pull_json(
            json_cmd,
            action,
            false,
            &remote,
            &current_branch,
            &upstream_ref,
            Some(&rev_str),
        );
        return super::super::save::write_stdout(ctx, &out);
    }
    Ok(())
}

fn pull_dry_run(args: &PullArgs, ctx: &RunContext, json_cmd: &str) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, json_cmd, |state| {
        if !crate::git::colocate::is_colocated(state.repo) {
            return Err(CliError::NotColocated);
        }
        let git = find_checked_git(state.repo, "pull")?;
        let current_branch = current_attached_branch(&git);
        let remote = resolve_push_remote(&git, args.remote.as_deref(), current_branch.as_deref())?;
        let upstream_branch = if args.stack {
            resolve_trunk_branch(&git, &remote, args.branch.as_deref())?
        } else if let Some(ref branch) = current_branch {
            resolve_upstream_branch(&git, branch, args.branch.as_deref())
        } else {
            resolve_trunk_branch(&git, &remote, args.branch.as_deref())?
        };
        let upstream_ref = format!("{remote}/{upstream_branch}");

        let view = state.effective_view()?;
        let mapping = crate::git::mapping::load_read_only(state.repo, state.idx)?;

        if args.stack {
            let active_wc = state.repo.workspace_working_copy(&view)?;
            let remote_trunk = resolve_remote_trunk(&git, &remote);
            let mut trunk_revs =
                collect_trunk_revs(&view, &mapping, &remote, remote_trunk.as_deref());
            if let Some(rev) = view.branch(upstream_branch.as_bytes())
                && !trunk_revs.contains(rev)
            {
                trunk_revs.push(rev.clone());
            }
            if let Some(rev) = mapping.remote_branches().get(upstream_ref.as_bytes())
                && !trunk_revs.contains(rev)
            {
                trunk_revs.push(rev.clone());
            }
            let stack_entries = discover_stack_branches(
                state.overlay,
                &view,
                active_wc,
                &trunk_revs,
                false,
                |name_bytes| {
                    if crate::git::drift::base_for_parked_branch(name_bytes).is_some() {
                        return true;
                    }
                    let Ok(name) = std::str::from_utf8(name_bytes) else {
                        return true;
                    };
                    name == upstream_branch || is_excluded_trunk(name, remote_trunk.as_deref())
                },
            )?;
            let stack_names: Vec<String> = stack_entries.iter().map(|(n, _)| n.clone()).collect();
            let upstream_rev = mapping
                .remote_branches()
                .get(upstream_ref.as_bytes())
                .cloned();
            let rev_str = upstream_rev.as_ref().map(ObjectId::render);
            if ctx.is_json() {
                let out = json_output::format_pull_stack_json(
                    json_cmd,
                    "stack_rebase",
                    true,
                    &remote,
                    current_branch.as_deref(),
                    &upstream_ref,
                    rev_str.as_deref(),
                    &stack_names,
                    0,
                    &[],
                    &[],
                );
                return super::super::save::write_stdout(ctx, &out);
            }
            let summary = if stack_names.is_empty() {
                format!(
                    "Would fetch from {} and update {} (no open stack branches to restack).\n",
                    escape(remote.as_bytes()),
                    escape(upstream_ref.as_bytes()),
                )
            } else {
                let escaped_stack: Vec<String> =
                    stack_names.iter().map(|n| escape(n.as_bytes())).collect();
                format!(
                    "Would fetch from {} and restack {} onto {}.\n",
                    escape(remote.as_bytes()),
                    escaped_stack.join(", "),
                    escape(upstream_ref.as_bytes()),
                )
            };
            return super::super::save::write_stdout(ctx, &summary);
        }

        let display_branch = current_branch.as_deref().unwrap_or("HEAD");
        let Some(upstream_rev) = mapping
            .remote_branches()
            .get(upstream_ref.as_bytes())
            .cloned()
        else {
            if ctx.is_json() {
                let out = json_output::format_pull_json(
                    json_cmd,
                    "fetch",
                    true,
                    &remote,
                    display_branch,
                    &upstream_ref,
                    None,
                );
                return super::super::save::write_stdout(ctx, &out);
            }
            return super::super::save::write_stdout(
                ctx,
                &format!(
                    "Would fetch from {} and integrate {} into {}.\n",
                    escape(remote.as_bytes()),
                    escape(upstream_ref.as_bytes()),
                    escape(display_branch.as_bytes()),
                ),
            );
        };
        let local_rev = match &current_branch {
            Some(branch) => view.branch(branch.as_bytes()).cloned(),
            None => load_change(state.overlay, state.repo.workspace_working_copy(&view)?)?
                .parents
                .first()
                .cloned(),
        };
        if local_rev.as_ref() == Some(&upstream_rev) {
            if ctx.is_json() {
                let rev_str = upstream_rev.render();
                let out = json_output::format_pull_json(
                    json_cmd,
                    "up_to_date",
                    true,
                    &remote,
                    display_branch,
                    &upstream_ref,
                    Some(&rev_str),
                );
                return super::super::save::write_stdout(ctx, &out);
            }
            return super::super::save::write_stdout(
                ctx,
                &format!(
                    "Would fetch from {}; {} is currently up to date with {}.\n",
                    escape(remote.as_bytes()),
                    escape(display_branch.as_bytes()),
                    escape(upstream_ref.as_bytes()),
                ),
            );
        }
        let upstream_ancestors = revset::ancestors_of_with(state.overlay, [upstream_rev.clone()])?;
        let can_ff = match &local_rev {
            None => true,
            Some(local) => upstream_ancestors.contains(local),
        };
        if can_ff {
            if ctx.is_json() {
                let rev_str = upstream_rev.render();
                let out = json_output::format_pull_json(
                    json_cmd,
                    "fast_forward",
                    true,
                    &remote,
                    display_branch,
                    &upstream_ref,
                    Some(&rev_str),
                );
                return super::super::save::write_stdout(ctx, &out);
            }
            let current_wc = load_change(state.overlay, &view.working_copy)?;
            let upstream_change = load_change(state.overlay, &upstream_rev)?;
            let header = format!(
                "would fast-forward {} to {} ({})",
                escape(display_branch.as_bytes()),
                hex_prefix(upstream_rev.digest(), HEX_PREFIX),
                escape(upstream_ref.as_bytes()),
            );
            let out = render_dry_run_preview(
                state.overlay,
                &header,
                &current_wc.tree,
                &upstream_change.tree,
                ctx.presentation().style(),
            )?;
            super::super::save::write_stdout(ctx, &out)
        } else if args.ff_only {
            Err(CliError::Integrate(format!(
                "cannot fast-forward '{}': diverged from '{}'; run 'ord pull --rebase' or 'ord pull --merge'",
                escape(display_branch.as_bytes()),
                escape(upstream_ref.as_bytes()),
            )))
        } else if args.merge {
            if ctx.is_json() {
                let rev_str = upstream_rev.render();
                let out = json_output::format_pull_json(
                    json_cmd,
                    "merge",
                    true,
                    &remote,
                    display_branch,
                    &upstream_ref,
                    Some(&rev_str),
                );
                return super::super::save::write_stdout(ctx, &out);
            }
            super::super::save::write_stdout(
                ctx,
                &format!(
                    "Would fetch from {} and merge {} into {}.\n",
                    escape(remote.as_bytes()),
                    escape(upstream_ref.as_bytes()),
                    escape(display_branch.as_bytes()),
                ),
            )
        } else {
            if ctx.is_json() {
                let rev_str = upstream_rev.render();
                let out = json_output::format_pull_json(
                    json_cmd,
                    "rebase",
                    true,
                    &remote,
                    display_branch,
                    &upstream_ref,
                    Some(&rev_str),
                );
                return super::super::save::write_stdout(ctx, &out);
            }
            super::super::save::write_stdout(
                ctx,
                &format!(
                    "Would fetch from {} and rebase {} onto {}.\n",
                    escape(remote.as_bytes()),
                    escape(display_branch.as_bytes()),
                    escape(upstream_ref.as_bytes()),
                ),
            )
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn pull_stack(
    args: &PullArgs,
    ctx: &RunContext,
    json_cmd: &str,
    repo: &Repo,
    idx: &mut crate::ops::OpIndex,
    signer: &LazySigner<'_>,
    bridge: &mut super::super::BridgeContext,
    git: &Git,
    view: &View,
    active_wc: &ObjectId,
    current_wc: &Change,
    mapping: &crate::git::mapping::Mapping,
    remote: &str,
    current_branch: Option<&str>,
    trunk_branch: &str,
    upstream_ref: &str,
    upstream_rev: &ObjectId,
) -> Result<(), CliError> {
    let upstreams_after_fetch = if args.prune {
        observe_all_upstreams(git)
    } else {
        HashMap::new()
    };

    let remote_trunk = resolve_remote_trunk(git, remote);
    let mut trunk_revs = collect_trunk_revs(view, mapping, remote, remote_trunk.as_deref());
    if let Some(rev) = view.branch(trunk_branch.as_bytes())
        && !trunk_revs.contains(rev)
    {
        trunk_revs.push(rev.clone());
    }
    if !trunk_revs.contains(upstream_rev) {
        trunk_revs.push(upstream_rev.clone());
    }

    let stack_entries = discover_stack_branches(
        repo.store(),
        view,
        active_wc,
        &trunk_revs,
        false,
        |name_bytes| {
            if crate::git::drift::base_for_parked_branch(name_bytes).is_some() {
                return true;
            }
            let Ok(name) = std::str::from_utf8(name_bytes) else {
                return true;
            };
            name == trunk_branch || is_excluded_trunk(name, remote_trunk.as_deref())
        },
    )?;
    let stack_names: Vec<String> = stack_entries.iter().map(|(n, _)| n.clone()).collect();
    let upstream_ancestors = revset::ancestors_of(repo, [upstream_rev.clone()])?;

    let mut stack_tips: Vec<ObjectId> = stack_entries.iter().map(|(_, rev)| rev.clone()).collect();
    let wc_parent = current_wc.parents.first().cloned();
    let wc_above_trunk = wc_parent
        .as_ref()
        .is_some_and(|parent| !upstream_ancestors.contains(parent));
    if wc_above_trunk {
        stack_tips.push(active_wc.clone());
    }

    let local_trunk_rev = view.branch(trunk_branch.as_bytes());
    let trunk_ff = match local_trunk_rev {
        Some(local_rev) if local_rev != upstream_rev && upstream_ancestors.contains(local_rev) => {
            Some((trunk_branch.as_bytes(), upstream_rev))
        }
        _ => None,
    };
    let advance_wc_to_dest = !wc_above_trunk
        && wc_parent
            .as_ref()
            .is_some_and(|p| p != upstream_rev && upstream_ancestors.contains(p));

    let outcome = rebase::execute_stack_rebase(
        repo,
        idx,
        signer,
        bridge,
        view,
        &stack_tips,
        upstream_rev,
        trunk_ff,
        advance_wc_to_dest,
    )?;

    let (pruned_branches, skipped_prune_branches) = if args.prune {
        let post_view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "pull requires the init operation first",
            ))?;
        let post_view = load_view(repo.store(), &post_view_id)?;
        let (prunable, skipped) = partition_prunable_branches(
            repo,
            &post_view,
            &upstreams_after_fetch,
            trunk_branch,
            upstream_rev,
        )?;
        for skipped_branch in &skipped {
            ctx.write_warning(&format!(
                "refusing to prune branch '{}' (upstream is gone, but branch has unmerged commits not in '{}')",
                escape(skipped_branch.as_bytes()),
                escape(upstream_ref.as_bytes()),
            ));
        }
        let _prune_op = apply_branch_prunes(
            repo,
            idx,
            signer,
            bridge,
            &prunable,
            current_branch,
            trunk_branch,
        )?;
        (prunable, skipped)
    } else {
        (Vec::new(), Vec::new())
    };

    if outcome.op_id.is_some() || !pruned_branches.is_empty() {
        let finish_res = super::super::finish_with_context(repo, idx, signer, Some(bridge));
        if let Err(source) = finish_res {
            if let Some(op) = outcome.op_id.as_ref() {
                return Err(CliError::RecordedThenFailed {
                    op: id_prefix(op),
                    source: Box::new(source),
                });
            }
            return Err(source);
        }
    }

    let action = if outcome.rebased_count > 0 {
        "stack_rebase"
    } else if outcome.trunk_fast_forwarded || outcome.op_id.is_some() {
        "fast_forward"
    } else if !pruned_branches.is_empty() {
        "prune"
    } else {
        "up_to_date"
    };

    if ctx.is_json() {
        let rev_str = upstream_rev.render();
        let out = json_output::format_pull_stack_json(
            json_cmd,
            action,
            false,
            remote,
            current_branch,
            upstream_ref,
            Some(&rev_str),
            &stack_names,
            outcome.rebased_count,
            &pruned_branches,
            &skipped_prune_branches,
        );
        return super::super::save::write_stdout(ctx, &out);
    }

    let mut out = String::new();
    if outcome.trunk_fast_forwarded {
        out.push_str(&format!(
            "Fast-forwarded {} to {} ({})\n",
            escape(trunk_branch.as_bytes()),
            hex_prefix(upstream_rev.digest(), HEX_PREFIX),
            escape(upstream_ref.as_bytes()),
        ));
    }
    if outcome.rebased_count > 0 {
        out.push_str(&format!(
            "Restacked {} {} onto {} ({} {}).\n",
            stack_names.len(),
            if stack_names.len() == 1 {
                "branch"
            } else {
                "branches"
            },
            escape(upstream_ref.as_bytes()),
            outcome.rebased_count,
            if outcome.rebased_count == 1 {
                "revision"
            } else {
                "revisions"
            },
        ));
        if !outcome.conflicted_revs.is_empty() {
            out.push_str(&format_conflict_summary(
                &outcome.conflicted_revs,
                &outcome.working_copy,
            ));
        }
    }
    if !pruned_branches.is_empty() {
        let escaped: Vec<String> = pruned_branches
            .iter()
            .map(|b| escape(b.as_bytes()))
            .collect();
        out.push_str(&format!(
            "Pruned merged branches: {}.\n",
            escaped.join(", ")
        ));
    }
    if out.is_empty() {
        out.push_str("Already up to date.\n");
    }
    super::super::save::write_stdout(ctx, &out)
}

#[allow(clippy::too_many_arguments)]
fn pull_detached(
    args: &PullArgs,
    ctx: &RunContext,
    json_cmd: &str,
    repo: &Repo,
    idx: &mut crate::ops::OpIndex,
    signer: &LazySigner<'_>,
    bridge: &mut super::super::BridgeContext,
    view: &View,
    current_wc: &Change,
    remote: &str,
    upstream_branch: &str,
    upstream_ref: &str,
    upstream_rev: &ObjectId,
    upstreams_after_fetch: &HashMap<Vec<u8>, BranchUpstream>,
) -> Result<bool, CliError> {
    let wc_parent = current_wc.parents.first().cloned();
    if wc_parent.as_ref() == Some(upstream_rev) {
        if args.prune {
            let (prunable, skipped) = partition_prunable_branches(
                repo,
                view,
                upstreams_after_fetch,
                upstream_branch,
                upstream_rev,
            )?;
            for skipped_branch in &skipped {
                ctx.write_warning(&format!(
                    "refusing to prune branch '{}' (upstream is gone, but branch has unmerged commits not in '{}')",
                    escape(skipped_branch.as_bytes()),
                    escape(upstream_ref.as_bytes()),
                ));
            }
            if apply_branch_prunes(repo, idx, signer, bridge, &prunable, None, upstream_branch)?
                .is_some()
            {
                super::super::finish_with_context(repo, idx, signer, Some(bridge))?;
            }
        }
        if ctx.is_json() {
            let rev_str = upstream_rev.render();
            let out = json_output::format_pull_json(
                json_cmd,
                "up_to_date",
                false,
                remote,
                "HEAD",
                upstream_ref,
                Some(&rev_str),
            );
            super::super::save::write_stdout(ctx, &out)?;
            return Ok(false);
        }
        super::super::save::write_stdout(ctx, "Already up to date.\n")?;
        return Ok(false);
    }

    let upstream_ancestors = revset::ancestors_of(repo, [upstream_rev.clone()])?;
    let can_ff = match &wc_parent {
        None => true,
        Some(local) => upstream_ancestors.contains(local),
    };
    if let Some(local) = &wc_parent {
        let local_ancestors = revset::ancestors_of(repo, [local.clone()])?;
        if local_ancestors.contains(upstream_rev) {
            if ctx.is_json() {
                let rev_str = local.render();
                let out = json_output::format_pull_json(
                    json_cmd,
                    "up_to_date",
                    false,
                    remote,
                    "HEAD",
                    upstream_ref,
                    Some(&rev_str),
                );
                super::super::save::write_stdout(ctx, &out)?;
                return Ok(false);
            }
            super::super::save::write_stdout(ctx, "Already up to date.\n")?;
            return Ok(false);
        }
    }

    if can_ff {
        let upstream_change = load_change(repo.store(), upstream_rev)?;
        let now = SystemClock.now();
        let new_wc_change = Change {
            id: ChangeId::random()?,
            parents: vec![upstream_rev.clone()],
            predecessors: vec![view.working_copy.clone()],
            tree: upstream_change.tree.clone(),
            description: Vec::new(),
            time: now,
        };
        let before_head = head::read(repo)?;
        let (new_wc_rev, next_view) = repo.with_store_batch(|batch| {
            let new_wc_rev = batch.put(&new_wc_change.encode()?)?;
            let next_view = View::new_with_workspaces(
                view.working_copy.clone(),
                view.branches().to_vec(),
                view.tags().to_vec(),
                view.workspaces().to_vec(),
            )?
            .with_workspace_revision(repo.workspace_name().as_bytes(), new_wc_rev.clone())?;
            Ok((new_wc_rev, next_view))
        })?;

        let needs_checkout = current_wc.tree != upstream_change.tree;
        if needs_checkout {
            checkout::begin(repo, &current_wc.tree, &upstream_change.tree)?;
        }
        let op = record(
            repo,
            idx,
            signer.resolve()?,
            op_type::SWITCH,
            &next_view,
            std::slice::from_ref(&new_wc_rev),
            None,
        )?;
        head::write_transition(repo, &op, before_head, &LocalHead::Detached)?;
        bridge.set_desired_head(DesiredHead::Detached);

        if needs_checkout {
            checkout::checkout(repo, idx, signer, &current_wc.tree, &upstream_change.tree)
                .map_err(|source| CliError::RecordedThenFailed {
                    op: id_prefix(&op),
                    source: Box::new(source),
                })?;
        }
        let out = if ctx.is_json() {
            let rev_str = upstream_rev.render();
            json_output::format_pull_json(
                json_cmd,
                "fast_forward",
                false,
                remote,
                "HEAD",
                upstream_ref,
                Some(&rev_str),
            )
        } else {
            format!(
                "Fast-forwarded HEAD to {} ({})\n",
                hex_prefix(upstream_rev.digest(), HEX_PREFIX),
                escape(upstream_ref.as_bytes()),
            )
        };
        super::super::save::write_stdout(ctx, &out)
            .and_then(|()| super::super::finish_with_context(repo, idx, signer, Some(bridge)))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })?;
        return Ok(false);
    }

    if args.ff_only {
        return Err(CliError::Integrate(format!(
            "cannot fast-forward detached HEAD: diverged from '{}'; run 'ord pull --rebase' or 'ord pull --merge'",
            escape(upstream_ref.as_bytes()),
        )));
    }

    Ok(true)
}
