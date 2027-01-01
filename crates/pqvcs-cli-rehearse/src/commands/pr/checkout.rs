//! `ord pr checkout` implementation with isolated secondary workspace support
//! (`--workspace <PATH>`, `--isolated`) and clean-working-copy guard (`--force`).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use pqvcs_cli_engine::commands::workspace::{
    create_workspace, remove_workspace, CreateWorkspaceOptions, RemoveWorkspaceOptions,
};
use pqvcs_cli_engine::commands::{
    has_colocated_git, open_index_read_only, open_index_write, BridgeContext,
};
use pqvcs_cli_git::git::GitUnavailablePolicy;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::render::{escape_command, style_pr_id};
use super::{resolve_target_releasing_lock, ForgeOverrideArgs, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::forge::{adapter_for, validate_pr_number, PlannedForgeOp};
use crate::json;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;

/// Subdirectory inside `<primary>/.ord/` holding managed secondary workspaces
/// created by `ord pr checkout --isolated`.
const PR_WORKSPACES_DIR: &str = "pr-workspaces";

/// Maximum collision suffix tried when allocating a unique `pr-<number>` name.
const MAX_ISOLATED_SUFFIX: u32 = 1000;

/// Arguments of `ord pr checkout`.
#[derive(Debug)]
pub struct PrCheckoutArgs {
    /// Pull request or merge request number.
    pub number: u64,
    /// Check out the pull request into a secondary workspace at PATH (linked Git worktree).
    pub workspace: Option<PathBuf>,
    /// Check out the pull request into a managed isolated workspace under `.ord/pr-workspaces/<name>`.
    pub isolated: bool,
    /// Allow in-place checkout even when the active working copy has unsaved edits.
    pub force: bool,
    /// Print the planned forge command without contacting the network or mutating local state.
    pub dry_run: bool,
    /// Shared forge overrides.
    pub overrides: ForgeOverrideArgs,
}

/// Resolved target workspace `(name, root)` for an isolated `ord pr checkout`.
struct WorkspaceTarget {
    name: String,
    root: PathBuf,
}

pub(super) fn checkout(args: &PrCheckoutArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_pr_number(args.number)?;
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let planned_cmd = adapter.plan_command(
        &target,
        PlannedForgeOp::Checkout {
            number: args.number,
        },
    )?;

    let is_isolated = args.workspace.is_some() || args.isolated;
    let mut workspace_target: Option<WorkspaceTarget> = None;
    let mut colocated_synced = false;
    let mut warnings: Vec<String> = Vec::new();

    if is_isolated {
        if args.dry_run {
            workspace_target = Some(plan_isolated_workspace_read_only(args, ctx)?);
        } else {
            let provisioned = provision_checkout_workspace(args, ctx)?;
            if let Err(checkout_err) =
                adapter.checkout(&target, args.number, Some(&provisioned.root))
            {
                rollback_checkout_workspace(ctx, &provisioned.name);
                return Err(checkout_err);
            }
            match sync_colocated_after_checkout(ctx, Some(&provisioned.root)) {
                Ok(synced) => colocated_synced = synced,
                Err(err) => {
                    warnings.push(format!(
                        "colocated Ordinality sync failed after checkout ({err}); run 'ord git sync' to synchronize"
                    ));
                }
            }
            workspace_target = Some(provisioned);
        }
    } else if !args.dry_run {
        if !args.force {
            refuse_dirty_working_copy_for_checkout(ctx)?;
        }
        adapter.checkout(&target, args.number, None)?;
        match sync_colocated_after_checkout(ctx, None) {
            Ok(synced) => colocated_synced = synced,
            Err(err) => {
                warnings.push(format!(
                    "colocated Ordinality sync failed after checkout ({err}); run 'ord git sync' to synchronize"
                ));
            }
        }
    }

    if ctx.is_json() {
        let repo_arg = target.repo_arg();
        let workspace_path = workspace_target
            .as_ref()
            .map(|ws| ws.root.display().to_string());
        json::print_success_stream(ctx, "pr checkout", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_u64("number", args.number);
                obj.field_bool("dry_run", args.dry_run);
                obj.field_bool("isolated", is_isolated);
                obj.field_opt_str(
                    "workspace",
                    workspace_target.as_ref().map(|ws| ws.name.as_str()),
                );
                obj.field_opt_str("workspace_path", workspace_path.as_deref());
                obj.field_bool("colocated_synced", colocated_synced);
                obj.field_array("warnings", |arr| {
                    for warning in &warnings {
                        arr.str(warning);
                    }
                });
                if args.dry_run {
                    obj.field_array("command", |arr| {
                        for arg in &planned_cmd {
                            arr.str(arg);
                        }
                    });
                }
            });
        })
    } else if args.dry_run {
        let style = ctx.presentation().style();
        let mut out = String::new();
        if let Some(ws) = &workspace_target {
            let _ = writeln!(
                out,
                "{} {} in {} into workspace {} ({}).",
                style.warning("Would check out"),
                style_pr_id(style, target.kind.short_label(), args.number),
                escape(target.repo_arg().as_bytes()),
                escape(ws.name.as_bytes()),
                escape(ws.root.as_os_str().as_encoded_bytes()),
            );
        } else {
            let _ = writeln!(
                out,
                "{} {} in {}.",
                style.warning("Would check out"),
                style_pr_id(style, target.kind.short_label(), args.number),
                escape(target.repo_arg().as_bytes())
            );
        }
        let _ = writeln!(
            out,
            "{}",
            style.dim(&format!("  command: {}", escape_command(&planned_cmd)))
        );
        ctx.print_human(&out)
    } else {
        if !ctx.presentation().is_quiet() {
            for warning in &warnings {
                ctx.write_warning(warning);
            }
        }
        let style = ctx.presentation().style();
        if let Some(ws) = &workspace_target {
            ctx.print_human(&format!(
                "{} {} in {} into workspace {} ({}).\n",
                style.ok("Checked out"),
                style_pr_id(style, target.kind.short_label(), args.number),
                escape(target.repo_arg().as_bytes()),
                escape(ws.name.as_bytes()),
                escape(ws.root.as_os_str().as_encoded_bytes()),
            ))
        } else {
            ctx.print_human(&format!(
                "{} {} in {}.\n",
                style.ok("Checked out"),
                style_pr_id(style, target.kind.short_label(), args.number),
                escape(target.repo_arg().as_bytes())
            ))
        }
    }
}

/// Returns `<primary>/.ord/pr-workspaces/<name>`.
fn pr_workspace_root(primary_ord_dir: &Path, name: &str) -> PathBuf {
    primary_ord_dir.join(PR_WORKSPACES_DIR).join(name)
}

/// Resolves the target secondary workspace `(name, root)` without mutating
/// repository state, enforcing that the repository is colocated with Git.
fn resolve_workspace_target(
    args: &PrCheckoutArgs,
    ctx: &RunContext,
    repo: &Repo,
    idx: &OpIndex,
) -> Result<WorkspaceTarget, CliError> {
    if !has_colocated_git(repo) {
        return Err(CliError::Workspace(
            "isolated 'ord pr checkout' requires a Git-colocated repository so a linked Git worktree can be created; run 'ord git colocate' first"
                .to_owned(),
        ));
    }

    if let Some(path) = &args.workspace {
        let ws_root = if path.is_absolute() {
            path.clone()
        } else {
            ctx.external_dir().join(path)
        };
        let ws_name = ws_root
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| {
                CliError::Workspace(
                    "could not infer a UTF-8 workspace name from the target path".to_owned(),
                )
            })?
            .to_owned();
        Repo::validate_workspace_name(&ws_name)?;
        return Ok(WorkspaceTarget {
            name: ws_name,
            root: ws_root,
        });
    }

    let base_name = format!("pr-{}", args.number);
    let view = idx
        .current_view()
        .map(|view_id| -> Result<View, CliError> {
            Ok(View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?)
        })
        .transpose()?;

    let is_available = |candidate: &str| -> bool {
        let in_view = view
            .as_ref()
            .is_some_and(|v| v.workspace(candidate.as_bytes()).is_some());
        !in_view && !pr_workspace_root(repo.dir(), candidate).exists()
    };

    if is_available(&base_name) {
        let root = pr_workspace_root(repo.dir(), &base_name);
        return Ok(WorkspaceTarget {
            name: base_name,
            root,
        });
    }

    for suffix in 2..=MAX_ISOLATED_SUFFIX {
        let candidate = format!("{base_name}-{suffix}");
        if is_available(&candidate) {
            let root = pr_workspace_root(repo.dir(), &candidate);
            return Ok(WorkspaceTarget {
                name: candidate,
                root,
            });
        }
    }

    Err(CliError::Workspace(format!(
        "workspace '{base_name}' and all fallback suffixes already exist; remove an unused workspace with 'ord workspace remove <NAME>' or pass '--workspace <PATH>'"
    )))
}

/// Plans an isolated workspace target under a brief read lock (for `--dry-run`).
fn plan_isolated_workspace_read_only(
    args: &PrCheckoutArgs,
    ctx: &RunContext,
) -> Result<WorkspaceTarget, CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    resolve_workspace_target(args, ctx, &repo, &idx)
}

/// Provisions a secondary workspace and linked Git worktree, then releases the
/// repository write lock before returning.
fn provision_checkout_workspace(
    args: &PrCheckoutArgs,
    ctx: &RunContext,
) -> Result<WorkspaceTarget, CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = open_index_write(&repo)?;
    let target = resolve_workspace_target(args, ctx, &repo, &idx)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let created = create_workspace(
        &repo,
        &mut idx,
        &signer,
        &CreateWorkspaceOptions {
            name: &target.name,
            root: &target.root,
            revision: None,
        },
    )?;
    drop(signer);
    drop(idx);
    drop(repo);
    Ok(WorkspaceTarget {
        name: created.name,
        root: created.root,
    })
}

/// Rolls back a freshly provisioned workspace when the external forge CLI fails.
fn rollback_checkout_workspace(ctx: &RunContext, ws_name: &str) {
    let cleanup = (|| -> Result<(), CliError> {
        let repo = ctx.open_repo(LockMode::Write)?;
        let mut idx = open_index_write(&repo)?;
        let key_store = ctx.key_store()?;
        let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
        let _ = remove_workspace(
            &repo,
            &mut idx,
            &signer,
            ws_name,
            RemoveWorkspaceOptions {
                force: true,
                allow_unsaved_changes: true,
            },
        )?;
        Ok(())
    })();
    if let Err(err) = cleanup
        && !ctx.is_json()
        && !ctx.presentation().is_quiet()
    {
        ctx.write_warning(&format!(
            "could not clean up workspace '{}' after failed checkout: {err}",
            escape(ws_name.as_bytes())
        ));
    }
}

/// Refuses an in-place `ord pr checkout` when the active working copy has
/// unsaved edits compared to its parent tree.
fn refuse_dirty_working_copy_for_checkout(ctx: &RunContext) -> Result<(), CliError> {
    let repo = match ctx.open_repo(LockMode::Read) {
        Ok(repo) => repo,
        Err(CliError::NoRepository) => return Ok(()),
        Err(err) => return Err(err),
    };
    let idx = open_index_read_only(&repo)?;
    let Some(view_id) = idx.current_view() else {
        return Ok(());
    };
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let scan = scan_revision_with_store(&repo, &idx, &[], &overlay)?;
    let effective_view = match scan.changed {
        Some((view, _)) => view,
        None => View::decode(&overlay.get(view_id)?).map_err(KernelError::from)?,
    };
    let active_wc = repo.workspace_working_copy(&effective_view)?;
    let current = Change::decode(&overlay.get(active_wc)?).map_err(KernelError::from)?;
    let parent_tree = match current.parents.first() {
        Some(parent) => {
            Change::decode(&overlay.get(parent)?)
                .map_err(KernelError::from)?
                .tree
        }
        None => ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?),
    };
    if current.tree != parent_tree {
        return Err(CliError::Workspace(
            "cannot check out pull request in place: working copy has unsaved edits; use '--workspace <PATH>' or '--isolated' to check out into a separate workspace, save them with 'ord save' or 'ord stash push', or pass '--force' to proceed anyway"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Attempts to import checked-out Git state back into a colocated Ordinality
/// repository. Returns `Ok(true)` when a colocated repository was synced,
/// `Ok(false)` when outside an Ordinality repository or not colocated, and
/// `Err(err)` when opening or synchronizing failed.
fn sync_colocated_after_checkout(
    ctx: &RunContext,
    workspace_root: Option<&Path>,
) -> Result<bool, CliError> {
    let repo = match workspace_root {
        Some(ws_root) => Repo::open(ws_root, LockMode::Write)?,
        None => match ctx.open_repo(LockMode::Write) {
            Ok(repo) => repo,
            Err(CliError::NoRepository) => return Ok(false),
            Err(err) => return Err(err),
        },
    };
    if !crate::git::colocate::is_colocated(&repo) {
        return Ok(false);
    }
    let mut idx = open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let mut bridge = BridgeContext::default();
    let _ = crate::git::sync::import_before_snapshot_with_context_and_policy(
        &repo,
        &mut idx,
        &signer,
        &mut bridge,
        GitUnavailablePolicy::Fail,
    )?;
    Ok(true)
}

impl clap::Args for PrCheckoutArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("number")
                .required(true)
                .value_name("NUMBER")
                .help("Pull request or merge request number"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("workspace")
                .long("workspace")
                .value_name("PATH")
                .conflicts_with("isolated")
                .help("Check out the pull request into a secondary workspace at PATH (linked Git worktree)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("isolated")
                .long("isolated")
                .conflicts_with("workspace")
                .help("Check out the pull request into a managed isolated workspace under `.ord/pr-workspaces/<name>`"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .long("force")
                .help(
                    "Allow in-place checkout even when the active working copy has unsaved edits",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Print the planned forge command without contacting the network or mutating local state"),
        );
        cmd = <ForgeOverrideArgs as clap::Args>::augment_args(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrCheckoutArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            number: pqvcs_cli_runtime::cli_args::take_req(matches, "number")?,
            workspace: pqvcs_cli_runtime::cli_args::take_opt(matches, "workspace")?,
            isolated: pqvcs_cli_runtime::cli_args::take_flag(matches, "isolated"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            overrides: <ForgeOverrideArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
