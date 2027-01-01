//! `ord workspace {add, list, root, resolve, rename, remove, forget, prune, update-stale}`:
//! native multi-workspace management and linked Git worktree colocation.

use std::fmt::Write as _;
use std::path::PathBuf;

use pqvcs_cli_core::workspace_registry;
use pqvcs_cli_engine::commands::workspace::{create_workspace, CreateWorkspaceOptions};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::save::print_snapshot_warnings;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::ops::record;
use crate::repo::{LockMode, Repo};
use crate::term::{format_timestamp, shortest_unique_prefixes, Style, MIN_UNIQUE_PREFIX};
use crate::wc::checkout;

pub use super::workspace_lifecycle::{
    WorkspacePruneArgs, WorkspaceRemoveArgs, WorkspaceRenameArgs, WorkspaceRootArgs,
};
pub use super::workspace_resolve::WorkspaceResolveArgs;

/// Subcommands of `ord workspace`.
#[derive(Debug)]
pub enum WorkspaceCommand {
    /// Add a new secondary workspace (and linked Git worktree when colocated).
    Add(WorkspaceAddArgs),
    /// List workspaces tracked in the repository View.
    List(WorkspaceListArgs),
    /// Print the root directory path of the current or named workspace.
    Root(WorkspaceRootArgs),
    /// Resolve a single workspace's path, availability, and staleness in O(1) (read-only).
    Resolve(WorkspaceResolveArgs),
    /// Rename a secondary workspace in the View, local registry, and workspace pointer.
    Rename(WorkspaceRenameArgs),
    /// Remove a secondary workspace directory, registry entry, and View entry.
    Remove(WorkspaceRemoveArgs),
    /// Stop tracking a secondary workspace in the repository View.
    Forget(WorkspaceForgetArgs),
    /// Prune stale secondary workspaces whose directories no longer exist on disk.
    Prune(WorkspacePruneArgs),
    /// Update a stale workspace working copy to match its current revision in the View.
    UpdateStale(WorkspaceUpdateStaleArgs),
}

/// Arguments of `ord workspace add`.
#[derive(Debug)]
pub struct WorkspaceAddArgs {
    /// Directory path for the new workspace (or an existing linked Git worktree).
    pub path: PathBuf,
    /// Name for the workspace (defaults to the directory basename).
    pub name: Option<String>,
    /// Revision to base the new workspace on (defaults to `@-`, or the initial root).
    pub revision: Option<String>,
}

/// Arguments of `ord workspace list`.
#[derive(Debug)]
pub struct WorkspaceListArgs {
    /// Inspect active agent runs, dirty counts, conflicts, and stale state for each workspace (read-only).
    pub status: bool,
}

/// Arguments of `ord workspace forget`.
#[derive(Debug)]
pub struct WorkspaceForgetArgs {
    /// Name of the secondary workspace to forget.
    pub name: String,
}

/// Arguments of `ord workspace update-stale`.
#[derive(Debug)]
pub struct WorkspaceUpdateStaleArgs {}

/// Dispatches an `ord workspace` subcommand.
pub fn workspace(command: &WorkspaceCommand, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    match command {
        WorkspaceCommand::Add(args) => add(args, ctx),
        WorkspaceCommand::List(args) => list(args, ctx),
        WorkspaceCommand::Root(args) => super::workspace_lifecycle::root(args, ctx),
        WorkspaceCommand::Resolve(args) => super::workspace_resolve::resolve(args, ctx),
        WorkspaceCommand::Rename(args) => super::workspace_lifecycle::rename(args, ctx),
        WorkspaceCommand::Remove(args) => super::workspace_lifecycle::remove(args, ctx),
        WorkspaceCommand::Forget(args) => forget(args, ctx),
        WorkspaceCommand::Prune(args) => super::workspace_lifecycle::prune(args, ctx),
        WorkspaceCommand::UpdateStale(args) => update_stale(args, ctx),
    }
}

fn add(args: &WorkspaceAddArgs, ctx: &RunContext) -> Result<(), CliError> {
    let ws_root = if args.path.is_absolute() {
        args.path.clone()
    } else {
        ctx.external_dir().join(&args.path)
    };
    let name = match &args.name {
        Some(n) => n.clone(),
        None => ws_root
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| {
                CliError::Workspace(
                    "could not infer a UTF-8 workspace name from the target path; pass --name"
                        .to_owned(),
                )
            })?
            .to_owned(),
    };
    Repo::validate_workspace_name(&name)?;

    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let created = create_workspace(
        &repo,
        &mut idx,
        &signer,
        &CreateWorkspaceOptions {
            name: &name,
            root: &ws_root,
            revision: args.revision.as_deref(),
        },
    )?;

    let change_id = created.change_id;
    let new_rev = created.revision;
    let op = created.op;
    let rev_hex = hex::encode(new_rev.digest());
    let write_res = if ctx.is_json() {
        json::print_success_stream(ctx, "workspace add", |w| {
            w.object(|o| {
                o.field_str("name", &created.name);
                o.field_str("path", &created.root.display().to_string());
                o.field_str("change_id", &change_id);
                o.field_str("revision", &format_object_id(&new_rev));
                o.field_bool("git_worktree", created.git_worktree);
                o.field_str("operation", &format_object_id(&op));
            });
        })
    } else {
        let style = ctx.presentation().style();
        let output = format!(
            "{} workspace {} at {} ({} {})\n",
            style.ok("added"),
            style.branch_badge(&escape(created.name.as_bytes())),
            style.path(&escape(created.root.as_os_str().as_encoded_bytes())),
            style.format_unique_prefix(
                prefix(&change_id, CHANGE_PREFIX),
                MIN_UNIQUE_PREFIX,
                Style::change_id_unique,
            ),
            style.format_unique_prefix(
                prefix(&rev_hex, HEX_PREFIX),
                MIN_UNIQUE_PREFIX,
                Style::revision_id_unique,
            ),
        );
        ctx.print_human(&output)
    };
    write_res
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: hex_prefix(op.digest(), HEX_PREFIX),
            source: Box::new(source),
        })
}

fn list(args: &WorkspaceListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let Some(view_id) = idx.current_view() else {
        if ctx.is_json() {
            return json::print_success_stream(ctx, "workspace list", |w| {
                w.object(|o| {
                    o.field_array("workspaces", |_| {});
                });
            });
        }
        return Ok(());
    };
    let view = load_view(&repo, view_id)?;
    let active_name = repo.workspace_name();

    let mut entries: Vec<(String, ObjectId, bool)> =
        Vec::with_capacity(1usize.saturating_add(view.workspaces().len()));
    entries.push((
        Repo::DEFAULT_WORKSPACE_NAME.to_owned(),
        view.default_working_copy().clone(),
        active_name == Repo::DEFAULT_WORKSPACE_NAME,
    ));
    for (name_bytes, rev) in view.workspaces() {
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let current = active_name.as_bytes() == name_bytes.as_slice();
        entries.push((name, rev.clone(), current));
    }

    if args.status {
        return super::workspace_status::list_with_status(&repo, &idx, &entries, ctx);
    }

    if ctx.is_json() {
        let mut items = Vec::with_capacity(entries.len());
        for (name, rev, current) in &entries {
            let change = load_change(&repo, rev)?;
            items.push((name.as_str(), *current, change, rev));
        }
        return json::print_success_stream(ctx, "workspace list", |w| {
            w.object(|o| {
                o.field_array("workspaces", |a| {
                    for (name, current, change, rev) in &items {
                        a.object(|item| {
                            item.field_str("name", name);
                            item.field_bool("current", *current);
                            item.field_str("change_id", &change.id.render());
                            item.field_str("revision", &format_object_id(rev));
                            item.field_str("description", &escape(&change.description));
                        });
                    }
                });
            });
        });
    }

    let mut rows = Vec::with_capacity(entries.len());
    for (name, rev, current) in &entries {
        let change = load_change(&repo, rev)?;
        let change_id = change.id.render();
        let rev_hex = hex::encode(rev.digest());
        rows.push((name, *current, change_id, rev_hex, change));
    }
    let change_unique = shortest_unique_prefixes(
        rows.iter().map(|(_, _, cid, _, _)| cid.as_str()),
        MIN_UNIQUE_PREFIX,
    );
    let rev_unique = shortest_unique_prefixes(
        rows.iter().map(|(_, _, _, rhex, _)| rhex.as_str()),
        MIN_UNIQUE_PREFIX,
    );
    let presentation = ctx.presentation();
    let style = presentation.style();
    let now_ms = SystemClock.now();

    let mut out = String::new();
    for (name, current, change_id, rev_hex, change) in &rows {
        let marker = if *current {
            style.working_copy("*")
        } else {
            " ".to_owned()
        };
        let change_u = change_unique
            .get(change_id)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let rev_u = rev_unique
            .get(rev_hex)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let change_styled = style.format_unique_prefix(
            prefix(change_id, CHANGE_PREFIX),
            change_u,
            Style::change_id_unique,
        );
        let rev_styled = style.format_unique_prefix(
            prefix(rev_hex, HEX_PREFIX),
            rev_u,
            Style::revision_id_unique,
        );
        let time_styled =
            style.timestamp(&format_timestamp(change.time, presentation.time, now_ms));
        let desc = if change.description.is_empty() {
            style.dim("(no description)")
        } else {
            escape(&change.description)
        };
        let _ = writeln!(
            out,
            "{marker} {}: {change_styled} {rev_styled}  {time_styled}  {desc}",
            style.branch_badge(&escape(name.as_bytes())),
        );
    }
    ctx.print_paged(&out)
}

fn forget(args: &WorkspaceForgetArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.name == Repo::DEFAULT_WORKSPACE_NAME {
        return Err(CliError::Workspace(
            "cannot forget the default workspace".to_owned(),
        ));
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) = super::prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "workspace forget requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;
    if view.workspace(args.name.as_bytes()).is_none() {
        return Err(CliError::entity_not_found(
            crate::error::EntityKind::Workspace,
            args.name.as_bytes(),
            view.workspaces().iter().map(|(k, _)| k.as_slice()),
        ));
    }
    let next_view = view.without_workspace(args.name.as_bytes())?;
    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::WORKSPACE,
        &next_view,
        &[],
        None,
    )?;
    let _ = workspace_registry::remove_workspace_root(repo.dir(), &args.name);

    let write_res = if ctx.is_json() {
        json::print_success_stream(ctx, "workspace forget", |w| {
            w.object(|o| {
                o.field_str("name", &args.name);
                o.field_str("operation", &format_object_id(&op));
            });
        })
    } else {
        let style = ctx.presentation().style();
        let output = format!(
            "{} workspace {}\n",
            style.ok("forgot"),
            style.branch_badge(&escape(args.name.as_bytes())),
        );
        ctx.print_human(&output)
    };
    write_res
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: hex_prefix(op.digest(), HEX_PREFIX),
            source: Box::new(source),
        })
}

fn update_stale(_args: &WorkspaceUpdateStaleArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let mut notice = ctx.stderr_writer();
    let signer = pqvcs_cli_core::keys::current_signer_with_notice(
        &repo,
        &key_store,
        SystemClock.now(),
        &mut notice,
    )?;

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "workspace update-stale requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;
    let target_rev = repo.workspace_working_copy(&view)?.clone();
    let recorded_rev = repo.read_wc_rev()?;
    let updated = recorded_rev.as_ref() != Some(&target_rev);

    if updated {
        let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
        let from_tree = match &recorded_rev {
            Some(old_rev) => load_change(&repo, old_rev)
                .map(|c| c.tree)
                .unwrap_or_else(|_| empty_tree.clone()),
            None => empty_tree,
        };
        let to_tree = load_change(&repo, &target_rev)?.tree;
        if from_tree != to_tree {
            checkout::begin(&repo, &from_tree, &to_tree)?;
            let _ = checkout::checkout_with_state(
                &repo, &mut idx, &signer, &from_tree, &to_tree, None, None,
            )?;
        }
        repo.write_wc_rev(&target_rev)?;
    }

    let target_change = load_change(&repo, &target_rev)?;
    if ctx.is_json() {
        json::print_success_stream(ctx, "workspace update-stale", |w| {
            w.object(|o| {
                o.field_str("workspace", repo.workspace_name());
                o.field_bool("updated", updated);
                o.field_str("change_id", &target_change.id.render());
                o.field_str("revision", &format_object_id(&target_rev));
            });
        })
    } else if updated {
        let style = ctx.presentation().style();
        let change_id = target_change.id.render();
        let rev_hex = hex::encode(target_rev.digest());
        let output = format!(
            "{} workspace {} to {} {}\n",
            style.ok("updated"),
            style.branch_badge(&escape(repo.workspace_name().as_bytes())),
            style.format_unique_prefix(
                prefix(&change_id, CHANGE_PREFIX),
                MIN_UNIQUE_PREFIX,
                Style::change_id_unique,
            ),
            style.format_unique_prefix(
                prefix(&rev_hex, HEX_PREFIX),
                MIN_UNIQUE_PREFIX,
                Style::revision_id_unique,
            ),
        );
        ctx.print_human(&output)
    } else {
        let style = ctx.presentation().style();
        let output = format!(
            "workspace {} is {}\n",
            style.branch_badge(&escape(repo.workspace_name().as_bytes())),
            style.dim("already up to date"),
        );
        ctx.print_human(&output)
    }
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn format_object_id(id: &ObjectId) -> String {
    format!("{}:{}", id.alg().name(), hex::encode(id.digest()))
}

impl clap::Subcommand for WorkspaceCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<WorkspaceAddArgs as clap::Args>::augment_args(
            clap::Command::new("add")
                .about("Add a new secondary workspace (and linked Git worktree when colocated)"),
        ));
        cmd = cmd.subcommand(<WorkspaceListArgs as clap::Args>::augment_args(
            clap::Command::new("list").about("List workspaces tracked in the repository View"),
        ));
        cmd = cmd.subcommand(<WorkspaceRootArgs as clap::Args>::augment_args(
            clap::Command::new("root")
                .about("Print the root directory path of the current or named workspace"),
        ));
        cmd = cmd.subcommand(<WorkspaceResolveArgs as clap::Args>::augment_args(clap::Command::new("resolve").about("Resolve a single workspace's path, availability, and staleness in O(1) (read-only)")));
        cmd = cmd.subcommand(<WorkspaceRenameArgs as clap::Args>::augment_args(
            clap::Command::new("rename").about(
                "Rename a secondary workspace in the View, local registry, and workspace pointer",
            ),
        ));
        cmd = cmd.subcommand(<WorkspaceRemoveArgs as clap::Args>::augment_args(
            clap::Command::new("remove")
                .about("Remove a secondary workspace directory, registry entry, and View entry"),
        ));
        cmd = cmd.subcommand(<WorkspaceForgetArgs as clap::Args>::augment_args(
            clap::Command::new("forget")
                .about("Stop tracking a secondary workspace in the repository View"),
        ));
        cmd = cmd.subcommand(<WorkspacePruneArgs as clap::Args>::augment_args(
            clap::Command::new("prune").about(
                "Prune stale secondary workspaces whose directories no longer exist on disk",
            ),
        ));
        cmd = cmd.subcommand(<WorkspaceUpdateStaleArgs as clap::Args>::augment_args(
            clap::Command::new("update-stale").about(
                "Update a stale workspace working copy to match its current revision in the View",
            ),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(
            name,
            "add"
                | "list"
                | "root"
                | "resolve"
                | "rename"
                | "remove"
                | "forget"
                | "prune"
                | "update-stale"
        )
    }
}

impl clap::FromArgMatches for WorkspaceCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(pqvcs_cli_runtime::cli_args::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "add" => Ok(Self::Add(
                <WorkspaceAddArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "list" => Ok(Self::List(
                <WorkspaceListArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            )),
            "root" => Ok(Self::Root(
                <WorkspaceRootArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            )),
            "resolve" => Ok(Self::Resolve(
                <WorkspaceResolveArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            )),
            "rename" => Ok(Self::Rename(
                <WorkspaceRenameArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            )),
            "remove" => Ok(Self::Remove(
                <WorkspaceRemoveArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            )),
            "forget" => Ok(Self::Forget(
                <WorkspaceForgetArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            )),
            "prune" => Ok(Self::Prune(
                <WorkspacePruneArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            )),
            "update-stale" => Ok(Self::UpdateStale(
                <WorkspaceUpdateStaleArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for WorkspaceAddArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("path")
                .required(true)
                .value_name("PATH")
                .help("Directory path for the new workspace (or an existing linked Git worktree)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .long("name")
                .value_name("NAME")
                .help("Name for the workspace (defaults to the directory basename)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .help(
                    "Revision to base the new workspace on (defaults to `@-`, or the initial root)",
                ),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for WorkspaceAddArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            path: pqvcs_cli_runtime::cli_args::take_req(matches, "path")?,
            name: pqvcs_cli_runtime::cli_args::take_opt(matches, "name")?,
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for WorkspaceListArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("status").long("status").help("Inspect active agent runs, dirty counts, conflicts, and stale state for each workspace (read-only)"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for WorkspaceListArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            status: pqvcs_cli_runtime::cli_args::take_flag(matches, "status"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for WorkspaceForgetArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Name of the secondary workspace to forget"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for WorkspaceForgetArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            name: pqvcs_cli_runtime::cli_args::take_req(matches, "name")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for WorkspaceUpdateStaleArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for WorkspaceUpdateStaleArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(_matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {})
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
