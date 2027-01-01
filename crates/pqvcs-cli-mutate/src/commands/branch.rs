//! `ord branch {list, create, set, rename, track, untrack, delete}`: local
//! named branches stored in `View` and synced with colocated Git `refs/heads/*`.

mod manage;

use std::collections::{hash_map::Entry, HashMap};
use std::fmt::Write as _;

use pqvcs_cli_git::git::remotes::{
    has_configured_branch_upstream, observe_all_upstreams_in_process,
    set_and_record_branch_upstream, BranchUpstream,
};
use pqvcs_cli_git::{BridgeContext, BridgeContextGitExt};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitSyncRecord, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::integrate::after_snapshot;
use super::log::{prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::git::refs::valid_ref_name;
use crate::head::{self, LocalHead};
use crate::helpers::load_view;
use crate::json;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::term::{format_timestamp, shortest_unique_prefixes, Style, MIN_UNIQUE_PREFIX};

/// Top-level arguments of `ord branch` (and `ord bookmark`).
#[derive(Debug)]
pub struct BranchArgs {
    /// Branch subcommand (defaults to `list` when omitted).
    pub subcommand: Option<BranchCommand>,
}

/// Subcommands of `ord branch`.
#[derive(Debug)]
pub enum BranchCommand {
    /// List local branches in the current view.
    List(BranchListArgs),
    /// Create a new local branch pointing to a saved revision.
    Create(BranchCreateArgs),
    /// Create or move a local branch pointing to a saved revision.
    Set(BranchSetArgs),
    /// Rename a local branch (defaults to the active branch when `<old>` is omitted).
    Rename(BranchRenameArgs),
    /// Configure upstream tracking for a local branch in colocated `.git/config`.
    Track(BranchTrackArgs),
    /// Clear upstream tracking for a local branch in colocated `.git/config`.
    Untrack(BranchUntrackArgs),
    /// Delete a local branch from the current view.
    Delete(BranchDeleteArgs),
}

/// Arguments of `ord branch list`.
#[derive(Debug, Default)]
pub struct BranchListArgs {
    /// Show upstream tracking branch, ahead/behind counts, and `[gone]` status.
    pub verbose: bool,
}

/// Arguments of `ord branch create`.
#[derive(Debug)]
pub struct BranchCreateArgs {
    /// Branch name (must be a valid Git branch ref name).
    pub name: String,
    /// Target revision (defaults to `@-`).
    pub revision: Option<String>,
    /// Configure upstream tracking for the new branch (e.g. `origin/main`).
    pub track: Option<String>,
}

/// Arguments of `ord branch set`.
#[derive(Debug)]
pub struct BranchSetArgs {
    /// Branch name (must be a valid Git branch ref name).
    pub name: String,
    /// Target revision (defaults to `@-`).
    pub revision: Option<String>,
    /// Move an existing branch with the same name.
    pub force: bool,
}

/// Arguments of `ord branch rename`.
#[derive(Debug)]
pub struct BranchRenameArgs {
    /// Existing branch name to rename (omit to rename the currently active branch), or new branch name when only one argument is given.
    pub first: String,
    /// New branch name (when renaming a named branch).
    pub second: Option<String>,
    /// Overwrite an existing target branch or rename a branch checked out in another workspace.
    pub force: bool,
}

/// Arguments of `ord branch track`.
#[derive(Debug)]
pub struct BranchTrackArgs {
    /// Upstream ref to track (e.g. `origin/main` or `refs/remotes/origin/main`).
    pub upstream: String,
    /// Local branch to configure (defaults to the currently active branch).
    pub branch: Option<String>,
}

/// Arguments of `ord branch untrack`.
#[derive(Debug)]
pub struct BranchUntrackArgs {
    /// Local branch whose upstream tracking to clear (defaults to the currently active branch).
    pub branch: Option<String>,
}

/// Arguments of `ord branch delete`.
#[derive(Debug)]
pub struct BranchDeleteArgs {
    /// Name of the branch to delete.
    pub name: String,
    /// Allow deleting the currently active branch (detaches local HEAD).
    pub force: bool,
}

/// Dispatches an `ord branch` invocation.
pub fn branch(args: &BranchArgs, ctx: &RunContext) -> Result<(), CliError> {
    match &args.subcommand {
        None => list(&BranchListArgs::default(), ctx),
        Some(BranchCommand::List(list_args)) => list(list_args, ctx),
        Some(BranchCommand::Create(create_args)) => set_branch(
            &create_args.name,
            create_args.revision.as_deref(),
            false,
            create_args.track.as_deref(),
            "branch create",
            ctx,
        ),
        Some(BranchCommand::Set(set_args)) => set_branch(
            &set_args.name,
            set_args.revision.as_deref(),
            set_args.force,
            None,
            "branch set",
            ctx,
        ),
        Some(BranchCommand::Rename(rename_args)) => manage::rename(rename_args, ctx),
        Some(BranchCommand::Track(track_args)) => manage::track(track_args, ctx),
        Some(BranchCommand::Untrack(untrack_args)) => manage::untrack(untrack_args, ctx),
        Some(BranchCommand::Delete(del_args)) => delete(del_args, ctx),
    }
}

/// Returns `true` when two branch names collide as a directory/file prefix
/// (for example `feat` and `feat/a`), which Git's ref namespace forbids.
pub(crate) fn branch_path_collides(a: &[u8], b: &[u8]) -> bool {
    (a.starts_with(b) && a.get(b.len()) == Some(&b'/'))
        || (b.starts_with(a) && b.get(a.len()) == Some(&b'/'))
}

/// Finds an existing branch in `branches` whose name has a path-prefix
/// collision with `candidate`.
pub(crate) fn find_branch_conflict<'a>(
    branches: &'a [(Vec<u8>, ObjectId)],
    candidate: &[u8],
) -> Option<&'a [u8]> {
    branches
        .iter()
        .find(|(existing, _)| branch_path_collides(existing.as_slice(), candidate))
        .map(|(existing, _)| existing.as_slice())
}

/// Finds an existing branch in `branches` (excluding `exclude`) whose name has
/// a path-prefix collision with `candidate`.
pub(crate) fn find_branch_conflict_excluding<'a>(
    branches: &'a [(Vec<u8>, ObjectId)],
    candidate: &[u8],
    exclude: &[u8],
) -> Option<&'a [u8]> {
    branches
        .iter()
        .filter(|(existing, _)| existing.as_slice() != exclude)
        .find(|(existing, _)| branch_path_collides(existing.as_slice(), candidate))
        .map(|(existing, _)| existing.as_slice())
}

/// Validates a local branch name against Git ref rules.
pub(crate) fn validate_branch_name(name: &str) -> Result<(), CliError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.first() == Some(&b'-') || bytes == b"HEAD" || bytes == b"@" {
        return Err(CliError::Branch(format!(
            "invalid branch name '{}'",
            escape(bytes)
        )));
    }
    let full_ref = [b"refs/heads/", bytes].concat();
    if !valid_ref_name(&full_ref) {
        return Err(CliError::Branch(format!(
            "invalid branch name '{}': must be a valid Git ref name",
            escape(bytes)
        )));
    }
    Ok(())
}

/// Resolves the currently active attached branch name, if any.
///
/// Prefers `.ord/head` when present; otherwise falls back to the latest
/// colocated Git sync point (in colocated repos) or `main` when `main` matches
/// the working copy's first parent (in standalone repos).
pub(crate) fn effective_active_branch(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
) -> Result<Option<Vec<u8>>, CliError> {
    if let Some(local_head) = head::read(repo)? {
        return Ok(match local_head {
            LocalHead::Attached(name) if view.branch(&name).is_some() => Some(name),
            LocalHead::Attached(_) | LocalHead::Detached => None,
        });
    }
    if crate::git::colocate::is_colocated(repo)
        && let Some(sync_id) = idx.last_git_sync()
    {
        let sync = GitSyncRecord::decode(&store.get(sync_id)?).map_err(KernelError::from)?;
        if let Some(HeadState::Attached(ref_name)) =
            sync.head_for_workspace(repo.workspace_name().as_bytes())
            && let Some(branch) = ref_name.strip_prefix(b"refs/heads/")
            && !branch.is_empty()
            && view.branch(branch).is_some()
        {
            return Ok(Some(branch.to_vec()));
        }
        return Ok(None);
    }
    let wc = load_change(store, repo.workspace_working_copy(view)?)?;
    if !wc.parents.is_empty() && view.branch(b"main") == wc.parents.first() {
        return Ok(Some(b"main".to_vec()));
    }
    Ok(None)
}

fn load_branch_upstreams(repo: &Repo, idx: &OpIndex) -> HashMap<Vec<u8>, BranchUpstream> {
    let mut bridge = BridgeContext::default();
    if !bridge.is_colocated(repo) {
        return HashMap::new();
    }
    let Ok(dirs) = bridge.resolved_git_dirs(repo) else {
        return HashMap::new();
    };
    // Zero-child-process fast path: check `.git/config` before loading Git config.
    if !has_configured_branch_upstream(&dirs.common_dir) {
        return HashMap::new();
    }
    let (git, cfg) = match crate::git::config::find_and_read_read_only(repo) {
        Ok(crate::git::config::FoundGitConfig::Ready(git, cfg)) => (git, cfg),
        _ => return HashMap::new(),
    };
    if cfg.branch_remotes.is_empty() || cfg.branch_merges.is_empty() {
        return HashMap::new();
    }
    let Ok(state) = crate::git::import::fast_files::observe_git_state(
        repo,
        idx,
        &git,
        &cfg,
        &mut bridge,
        &dirs,
    ) else {
        return HashMap::new();
    };
    observe_all_upstreams_in_process(&git, &cfg, &state)
}

fn format_branch_upstream(up: &BranchUpstream) -> String {
    let name = escape(&up.name);
    if up.gone {
        return format!("[{name}] [gone]");
    }
    match (up.ahead, up.behind) {
        (0, 0) => format!("[{name}]"),
        (ahead, 0) => format!("[{name}: ahead {ahead}]"),
        (0, behind) => format!("[{name}: behind {behind}]"),
        (ahead, behind) => format!("[{name}: ahead {ahead}, behind {behind}]"),
    }
}

fn list(args: &BranchListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let view = match idx.current_view() {
        Some(view_id) => Some(load_view(repo.store(), view_id)?),
        None => None,
    };
    let (active, head_warning) = match &view {
        Some(view) => match effective_active_branch(&repo, repo.store(), &idx, view) {
            Ok(active) => (active, None),
            Err(err @ CliError::CorruptLocalMetadata { .. }) => (
                None,
                Some(format!(
                    "{err}; showing local branches without an active marker (run 'ord doctor' or 'ord verify --repair' to rebuild .ord/head)"
                )),
            ),
            Err(err) => return Err(err),
        },
        None => (None, None),
    };
    let upstreams = if args.verbose || ctx.is_json() {
        load_branch_upstreams(&repo, &idx)
    } else {
        HashMap::new()
    };

    let mut changes: HashMap<&ObjectId, Change> = HashMap::new();

    if ctx.is_json() {
        let branch_count = view.as_ref().map_or(0, |v| v.branches().len());
        let capacity = 160usize.saturating_add(branch_count.saturating_mul(256));
        let body = json::try_success_stream("branch list", capacity, |w| {
            w.object(|obj| -> Result<(), CliError> {
                obj.field_object("head", |head_obj| match &active {
                    Some(name) => {
                        let name_esc = crate::display::escape_cow(name);
                        head_obj.field_str("state", "attached");
                        head_obj.field_str("branch", &name_esc);
                    }
                    None => {
                        head_obj.field_str("state", "detached");
                        head_obj.field_null("branch");
                    }
                });
                obj.field_array("branches", |arr| -> Result<(), CliError> {
                    if let Some(view) = &view {
                        for (name, rev) in view.branches() {
                            let change = load_change_cached(repo.store(), &mut changes, rev)?;
                            let is_active = active.as_deref() == Some(name.as_slice());
                            let name_esc = crate::display::escape_cow(name);
                            let rev_str = format_object_id(rev);
                            let change_id = change.id.render();
                            arr.object(|item| {
                                item.field_str("name", &name_esc);
                                item.field_str("revision", &rev_str);
                                item.field_str("change_id", &change_id);
                                item.field_bool("active", is_active);
                                if let Some(up) = upstreams.get(name.as_slice()) {
                                    let up_name = crate::display::escape_cow(&up.name);
                                    item.field_object("upstream", |up_obj| {
                                        up_obj.field_str("name", &up_name);
                                        up_obj.field_u64("ahead", up.ahead);
                                        up_obj.field_u64("behind", up.behind);
                                        up_obj.field_bool("gone", up.gone);
                                    });
                                }
                            });
                        }
                    }
                    Ok(())
                })?;
                if let Some(warning) = &head_warning {
                    obj.field_str("warning", warning);
                }
                Ok(())
            })
        })?;
        return write_stdout(ctx, &body);
    }

    if let Some(warning) = head_warning {
        ctx.write_warning(&warning);
    }

    let mut rows = Vec::new();
    if let Some(view) = &view {
        rows.reserve(view.branches().len());
        for (name, rev) in view.branches() {
            let change = load_change_cached(repo.store(), &mut changes, rev)?;
            let is_active = active.as_deref() == Some(name.as_slice());
            let change_id = change.id.render();
            let rev_hex = hex::encode(rev.digest());
            rows.push((name, is_active, change_id, rev_hex, rev));
        }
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
    for (name, is_active, change_id, rev_hex, rev) in &rows {
        let Some(change) = changes.get(rev) else {
            continue;
        };
        let marker = if *is_active {
            format!("{} ", style.working_copy("*"))
        } else {
            "  ".to_owned()
        };
        let change_u = change_unique
            .get(change_id)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let rev_u = rev_unique
            .get(rev_hex)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let _ = write!(
            out,
            "{}{}  {} {}  {}",
            marker,
            style.branch_badge(&escape(name)),
            style.format_unique_prefix(
                prefix(change_id, CHANGE_PREFIX),
                change_u,
                Style::change_id_unique,
            ),
            style.format_unique_prefix(
                prefix(rev_hex, HEX_PREFIX),
                rev_u,
                Style::revision_id_unique,
            ),
            style.timestamp(&format_timestamp(change.time, presentation.time, now_ms)),
        );
        if args.verbose
            && let Some(up) = upstreams.get(name.as_slice())
        {
            out.push_str("  ");
            out.push_str(&format_branch_upstream(up));
        }
        if !change.description.is_empty() {
            out.push_str("  ");
            out.push_str(&escape(&change.description));
        }
        out.push('\n');
    }
    ctx.print_paged(&out)
}

fn set_branch(
    name: &str,
    revision: Option<&str>,
    force: bool,
    track: Option<&str>,
    json_cmd: &'static str,
    ctx: &RunContext,
) -> Result<(), CliError> {
    validate_branch_name(name)?;

    let repo = ctx.open_repo(LockMode::Write)?;
    let resolved_track = match track {
        Some(upstream) => Some(manage::validate_colocated_track(
            &repo,
            upstream,
            "use '--track'",
        )?),
        None => None,
    };
    let mut idx = super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let (target, target_change, previous, next_view) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "branch requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;

        let rev_expr = revision.unwrap_or("@-");
        let target = revset::resolve(&repo, &idx, rev_expr)?;
        if target == *repo.workspace_working_copy(&view)? {
            return Err(CliError::Branch(
                "cannot point a branch at the working-copy change '@'; save it first or target a saved revision such as '@-'"
                    .to_owned(),
            ));
        }

        let name_bytes = name.as_bytes();
        if let Some(conflict) = find_branch_conflict(view.branches(), name_bytes) {
            return Err(CliError::Branch(format!(
                "cannot create branch '{}': conflicts with existing branch '{}'; delete '{}' or choose a different name",
                escape(name_bytes),
                escape(conflict),
                escape(conflict),
            )));
        }
        let previous = view.branch(name_bytes).cloned();
        if previous.is_some() && !force {
            return Err(CliError::Branch(format!(
                "branch '{}' already exists; pass --force to move it",
                escape(name_bytes)
            )));
        }

        let mut branches = view.branches().to_vec();
        branches.retain(|(existing, _)| existing.as_slice() != name_bytes);
        branches.push((name_bytes.to_vec(), target.clone()));
        let next_view = view.with_branches(branches)?;
        let target_change = load_change(repo.store(), &target)?;
        Ok((target, target_change, previous, next_view))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::BRANCH,
        &next_view,
        &[],
        None,
    )?;

    let name_bytes = name.as_bytes();
    let created = previous.is_none();
    let tracked_display = resolved_track.as_ref().map(|(_, up)| up.display.as_str());

    super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
        .and_then(|()| {
            if let Some((git, resolved)) = &resolved_track {
                set_and_record_branch_upstream(&repo, &op, git, name, resolved)?;
            }
            if ctx.is_json() {
                let prev_str = previous.as_ref().map(format_object_id);
                json::print_success_stream(ctx, json_cmd, |w| {
                    w.object(|o| {
                        o.field_str("name", &escape(name_bytes));
                        o.field_str("revision", &format_object_id(&target));
                        o.field_str("change_id", &target_change.id.render());
                        o.field_bool("created", created);
                        o.field_opt_str("previous_revision", prev_str.as_deref());
                        o.field_str("op_id", &format_object_id(&op));
                        if let Some(up) = tracked_display {
                            o.field_str("upstream", up);
                        }
                    });
                })
            } else {
                let style = ctx.presentation().style();
                let verb = if created { "created" } else { "moved" };
                let change_id = target_change.id.render();
                let rev_hex = hex::encode(target.digest());
                let suffix = match tracked_display {
                    Some(up) => format!(", tracking {up}"),
                    None => String::new(),
                };
                let output = format!(
                    "{} branch {} -> {} {}{suffix}\n",
                    style.ok(verb),
                    style.branch_badge(&escape(name_bytes)),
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
            }
        })
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn delete(args: &BranchDeleteArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) = super::prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let (previous, was_active, before_head, next_view) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "branch requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;

        let name_bytes = args.name.as_bytes();
        let Some(previous) = view.branch(name_bytes).cloned() else {
            return Err(CliError::entity_not_found(
                crate::error::EntityKind::Branch,
                name_bytes,
                view.branches().iter().map(|(k, _)| k.as_slice()),
            ));
        };

        let active = effective_active_branch(&repo, repo.store(), &idx, &view)?;
        let was_active = active.as_deref() == Some(name_bytes);
        if was_active && !args.force {
            return Err(CliError::Branch(format!(
                "cannot delete the currently active branch '{}'; switch to another branch, detach first, or pass --force",
                escape(name_bytes)
            )));
        }
        let before_head = head::read(&repo)?;

        let mut branches = view.branches().to_vec();
        branches.retain(|(existing, _)| existing.as_slice() != name_bytes);
        let next_view = view.with_branches(branches)?;
        Ok((previous, was_active, before_head, next_view))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::BRANCH,
        &next_view,
        &[],
        None,
    )?;

    let name_bytes = args.name.as_bytes();
    let detached_head = was_active
        || matches!(
            &before_head,
            Some(LocalHead::Attached(current)) if current.as_slice() == name_bytes
        );

    let post = (|| -> Result<(), CliError> {
        if detached_head {
            head::write_transition(&repo, &op, before_head, &LocalHead::Detached)?;
        }
        super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
        if ctx.is_json() {
            json::print_success_stream(ctx, "branch delete", |w| {
                w.object(|o| {
                    o.field_str("name", &escape(name_bytes));
                    o.field_str("previous_revision", &format_object_id(&previous));
                    o.field_bool("detached_head", detached_head);
                    o.field_str("op_id", &format_object_id(&op));
                });
            })
        } else if detached_head {
            let style = ctx.presentation().style();
            let output = format!(
                "{} branch {} ({})\n",
                style.ok("deleted"),
                style.branch_badge(&escape(name_bytes)),
                style.warning("HEAD is now detached"),
            );
            ctx.print_human(&output)
        } else {
            let style = ctx.presentation().style();
            let output = format!(
                "{} branch {}\n",
                style.ok("deleted"),
                style.branch_badge(&escape(name_bytes)),
            );
            ctx.print_human(&output)
        }
    })();
    post.map_err(|source| CliError::RecordedThenFailed {
        op: id_prefix(&op),
        source: Box::new(source),
    })
}

fn load_change(store: &dyn ObjectStore, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&store.get(id)?).map_err(KernelError::from)?)
}

fn load_change_cached<'c, 'k>(
    store: &dyn ObjectStore,
    cache: &'c mut HashMap<&'k ObjectId, Change>,
    id: &'k ObjectId,
) -> Result<&'c Change, CliError> {
    match cache.entry(id) {
        Entry::Occupied(entry) => Ok(entry.into_mut()),
        Entry::Vacant(entry) => Ok(entry.insert(load_change(store, id)?)),
    }
}

fn format_object_id(id: &ObjectId) -> String {
    format!("{}:{}", id.alg().name(), hex::encode(id.digest()))
}

mod cli_args;
