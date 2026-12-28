//! `ord tag {list, set, delete}`: lightweight tags stored in `View` and synced
//! with colocated Git `refs/tags/*`.

use std::collections::{hash_map::Entry, HashMap};
use std::fmt::Write as _;

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::save::print_snapshot_warnings;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::git::refs::valid_ref_name;
use crate::json;
use crate::keys::LazySigner;
use crate::ops::record;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::term::{format_timestamp, shortest_unique_prefixes, Style, MIN_UNIQUE_PREFIX};

/// Subcommands of `ord tag`.
#[derive(Debug, Subcommand)]
pub enum TagCommand {
    /// List lightweight tags in the current view.
    List(TagListArgs),
    /// Create or move a lightweight tag pointing to a saved revision.
    Set(TagSetArgs),
    /// Delete a lightweight tag from the current view.
    Delete(TagDeleteArgs),
}

/// Arguments of `ord tag list`.
#[derive(Debug, Default, Args)]
pub struct TagListArgs {}

/// Arguments of `ord tag set`.
#[derive(Debug, Args)]
pub struct TagSetArgs {
    /// Tag name (must be a valid Git tag ref name).
    pub name: String,
    /// Target revision (defaults to `@-`).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// Overwrite an existing tag with the same name.
    #[arg(short = 'f', long)]
    pub force: bool,
    /// Preview the tag update without modifying `.ord/` or Git refs.
    #[arg(long)]
    pub dry_run: bool,
}

/// Arguments of `ord tag delete`.
#[derive(Debug, Args)]
pub struct TagDeleteArgs {
    /// Name of the tag to delete.
    pub name: String,
    /// Preview the tag deletion without modifying `.ord/` or Git refs.
    #[arg(long)]
    pub dry_run: bool,
}

/// Dispatches an `ord tag` subcommand.
pub fn tag(command: &TagCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        TagCommand::List(args) => list(args, ctx),
        TagCommand::Set(args) => set(args, ctx),
        TagCommand::Delete(args) => delete(args, ctx),
    }
}

fn tag_path_collides(a: &[u8], b: &[u8]) -> bool {
    (a.starts_with(b) && a.get(b.len()) == Some(&b'/'))
        || (b.starts_with(a) && b.get(a.len()) == Some(&b'/'))
}

fn find_tag_conflict<'a>(tags: &'a [(Vec<u8>, ObjectId)], candidate: &[u8]) -> Option<&'a [u8]> {
    tags.iter()
        .find(|(existing, _)| tag_path_collides(existing.as_slice(), candidate))
        .map(|(existing, _)| existing.as_slice())
}

fn validate_tag_name(name: &str) -> Result<(), CliError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.first() == Some(&b'-') {
        return Err(CliError::Tag(format!(
            "invalid tag name '{}'",
            escape(bytes)
        )));
    }
    let full_ref = [b"refs/tags/", bytes].concat();
    if !valid_ref_name(&full_ref) {
        return Err(CliError::Tag(format!(
            "invalid tag name '{}': must be a valid Git ref name",
            escape(bytes)
        )));
    }
    Ok(())
}

fn list(_args: &TagListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let view = match idx.current_view() {
        Some(view_id) => Some(load_view(&repo, view_id)?),
        None => None,
    };

    let mut changes: HashMap<&ObjectId, Change> = HashMap::new();

    if ctx.is_json() {
        let tag_count = view.as_ref().map_or(0, |v| v.tags().len());
        let capacity = 128usize.saturating_add(tag_count.saturating_mul(224));
        let body = json::try_success_stream("tag list", capacity, |w| {
            w.object(|obj| -> Result<(), CliError> {
                obj.field_array("tags", |arr| -> Result<(), CliError> {
                    if let Some(view) = &view {
                        for (name, rev) in view.tags() {
                            let change = load_change_cached(&repo, &mut changes, rev)?;
                            let name_esc = crate::display::escape_cow(name);
                            let rev_str = format_object_id(rev);
                            let change_id = change.id.render();
                            arr.object(|item| {
                                item.field_str("name", &name_esc);
                                item.field_str("revision", &rev_str);
                                item.field_str("change_id", &change_id);
                            });
                        }
                    }
                    Ok(())
                })
            })
        })?;
        return ctx.write_stdout(&body);
    }

    let mut rows = Vec::new();
    if let Some(view) = &view {
        rows.reserve(view.tags().len());
        for (name, rev) in view.tags() {
            let change = load_change_cached(&repo, &mut changes, rev)?;
            let change_id = change.id.render();
            let rev_hex = hex::encode(rev.digest());
            rows.push((name, change_id, rev_hex, rev));
        }
    }
    let change_unique = shortest_unique_prefixes(
        rows.iter().map(|(_, cid, _, _)| cid.as_str()),
        MIN_UNIQUE_PREFIX,
    );
    let rev_unique = shortest_unique_prefixes(
        rows.iter().map(|(_, _, rhex, _)| rhex.as_str()),
        MIN_UNIQUE_PREFIX,
    );
    let presentation = ctx.presentation();
    let style = presentation.style();
    let now_ms = SystemClock.now();

    let mut out = String::new();
    for (name, change_id, rev_hex, rev) in &rows {
        let Some(change) = changes.get(rev) else {
            continue;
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
            "{}  {} {}  {}",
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
        if !change.description.is_empty() {
            out.push_str("  ");
            out.push_str(&escape(&change.description));
        }
        out.push('\n');
    }
    ctx.print_paged(&out)
}

fn set(args: &TagSetArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return set_dry_run(args, ctx);
    }
    validate_tag_name(&args.name)?;

    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    if !ctx.is_json() {
        print_snapshot_warnings(ctx, &report);
    }

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "tag requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;

    let rev_expr = args.revision.as_deref().unwrap_or("@-");
    let target = revset::resolve(&repo, &idx, rev_expr)?;
    if let Some((ws_name, _)) = view.all_working_copies().find(|(_, wc)| *wc == &target) {
        if ws_name == repo.workspace_name().as_bytes() {
            return Err(CliError::Tag(
                "cannot tag the working-copy change '@'; save it first or target a saved revision such as '@-'"
                    .to_owned(),
            ));
        }
        return Err(CliError::Tag(format!(
            "cannot tag working-copy change of workspace '{}'; save it first or target a saved revision",
            escape(ws_name),
        )));
    }

    let name_bytes = args.name.as_bytes();
    if let Some(conflict) = find_tag_conflict(view.tags(), name_bytes) {
        return Err(CliError::Tag(format!(
            "cannot create tag '{}': conflicts with existing tag '{}'; delete '{}' or choose a different name",
            escape(name_bytes),
            escape(conflict),
            escape(conflict),
        )));
    }
    let previous = view.tag(name_bytes).cloned();
    if previous.is_some() && !args.force {
        return Err(CliError::Tag(format!(
            "tag '{}' already exists; pass --force to overwrite it",
            escape(name_bytes)
        )));
    }

    let mut tags = view.tags().to_vec();
    tags.retain(|(existing, _)| existing.as_slice() != name_bytes);
    tags.push((name_bytes.to_vec(), target.clone()));
    let next_view = View::new_with_workspaces(
        view.default_working_copy().clone(),
        view.branches().to_vec(),
        tags,
        view.workspaces().to_vec(),
    )?;

    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::TAG,
        &next_view,
        &[],
        None,
    )?;

    let target_change = load_change(&repo, &target)?;
    let write_res = if ctx.is_json() {
        let output = format_tag_set_json(
            name_bytes,
            &target,
            &target_change,
            previous.as_ref(),
            Some(&op),
            false,
        );
        ctx.write_stdout(&output)
    } else {
        let style = ctx.presentation().style();
        let change_id = target_change.id.render();
        let rev_hex = hex::encode(target.digest());
        let text = format!(
            "{} {} -> {} {}\n",
            style.ok("tagged"),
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
        ctx.print_human(&text)
    };
    write_res
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: hex_prefix(op.digest(), HEX_PREFIX),
            source: Box::new(source),
        })
}

fn set_dry_run(args: &TagSetArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_tag_name(&args.name)?;

    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    if !ctx.is_json() {
        super::undo::warn_dry_run_preflight(&repo, &idx, "ord tag set", ctx)?;
    }

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "tag requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;

    let rev_expr = args.revision.as_deref().unwrap_or("@-");
    let target = revset::resolve(&repo, &idx, rev_expr)?;
    if let Some((ws_name, _)) = view.all_working_copies().find(|(_, wc)| *wc == &target) {
        if ws_name == repo.workspace_name().as_bytes() {
            return Err(CliError::Tag(
                "cannot tag the working-copy change '@'; save it first or target a saved revision such as '@-'"
                    .to_owned(),
            ));
        }
        return Err(CliError::Tag(format!(
            "cannot tag working-copy change of workspace '{}'; save it first or target a saved revision",
            escape(ws_name),
        )));
    }

    let name_bytes = args.name.as_bytes();
    if let Some(conflict) = find_tag_conflict(view.tags(), name_bytes) {
        return Err(CliError::Tag(format!(
            "cannot create tag '{}': conflicts with existing tag '{}'; delete '{}' or choose a different name",
            escape(name_bytes),
            escape(conflict),
            escape(conflict),
        )));
    }
    let previous = view.tag(name_bytes).cloned();
    if previous.is_some() && !args.force {
        return Err(CliError::Tag(format!(
            "tag '{}' already exists; pass --force to overwrite it",
            escape(name_bytes)
        )));
    }

    let target_change = load_change(&repo, &target)?;
    if ctx.is_json() {
        let body = format_tag_set_json(
            name_bytes,
            &target,
            &target_change,
            previous.as_ref(),
            None,
            true,
        );
        return ctx.write_stdout(&body);
    }

    let text = match &previous {
        Some(prev) => format!(
            "would move tag {} -> {} {} (was {})\n",
            escape(name_bytes),
            prefix(&target_change.id.render(), CHANGE_PREFIX),
            hex_prefix(target.digest(), HEX_PREFIX),
            hex_prefix(prev.digest(), HEX_PREFIX),
        ),
        None => format!(
            "would create tag {} -> {} {}\n",
            escape(name_bytes),
            prefix(&target_change.id.render(), CHANGE_PREFIX),
            hex_prefix(target.digest(), HEX_PREFIX),
        ),
    };
    ctx.write_stdout(&text)
}

fn delete(args: &TagDeleteArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return delete_dry_run(args, ctx);
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
    let (report, mut bridge) = super::prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    if !ctx.is_json() {
        print_snapshot_warnings(ctx, &report);
    }

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "tag requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;

    let name_bytes = args.name.as_bytes();
    let Some(previous) = view.tag(name_bytes).cloned() else {
        return Err(CliError::Tag(format!(
            "tag '{}' does not exist",
            escape(name_bytes)
        )));
    };

    let mut tags = view.tags().to_vec();
    tags.retain(|(existing, _)| existing.as_slice() != name_bytes);
    let next_view = View::new_with_workspaces(
        view.default_working_copy().clone(),
        view.branches().to_vec(),
        tags,
        view.workspaces().to_vec(),
    )?;

    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::TAG,
        &next_view,
        &[],
        None,
    )?;

    let write_res = if ctx.is_json() {
        let output = format_tag_delete_json(name_bytes, &previous, Some(&op), false);
        ctx.write_stdout(&output)
    } else {
        let style = ctx.presentation().style();
        let text = format!(
            "{} tag {}\n",
            style.ok("deleted"),
            style.branch_badge(&escape(name_bytes)),
        );
        ctx.print_human(&text)
    };
    write_res
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: hex_prefix(op.digest(), HEX_PREFIX),
            source: Box::new(source),
        })
}

fn delete_dry_run(args: &TagDeleteArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    if !ctx.is_json() {
        super::undo::warn_dry_run_preflight(&repo, &idx, "ord tag delete", ctx)?;
    }

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "tag requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;

    let name_bytes = args.name.as_bytes();
    let Some(previous) = view.tag(name_bytes).cloned() else {
        return Err(CliError::Tag(format!(
            "tag '{}' does not exist",
            escape(name_bytes)
        )));
    };

    if ctx.is_json() {
        let body = format_tag_delete_json(name_bytes, &previous, None, true);
        return ctx.write_stdout(&body);
    }

    let text = format!(
        "would delete tag {} (was {})\n",
        escape(name_bytes),
        hex_prefix(previous.digest(), HEX_PREFIX),
    );
    ctx.write_stdout(&text)
}

fn format_tag_set_json(
    name_bytes: &[u8],
    target: &ObjectId,
    target_change: &Change,
    previous: Option<&ObjectId>,
    op_id: Option<&ObjectId>,
    dry_run: bool,
) -> String {
    let created = previous.is_none();
    let action = if created { "create" } else { "move" };
    let name_esc = crate::display::escape_cow(name_bytes);
    let rev_str = format_object_id(target);
    let change_id = target_change.id.render();
    let prev_str = previous.map(format_object_id);
    let op_str = op_id.map(format_object_id);
    json::success_stream("tag set", 256, |w| {
        w.object(|obj| {
            obj.field_bool("dry_run", dry_run);
            obj.field_str("action", action);
            obj.field_str("name", &name_esc);
            obj.field_str("revision", &rev_str);
            obj.field_str("change_id", &change_id);
            obj.field_bool("created", created);
            match &prev_str {
                Some(prev) => obj.field_str("previous_revision", prev),
                None => obj.field_null("previous_revision"),
            }
            match &op_str {
                Some(op) => obj.field_str("op_id", op),
                None => obj.field_null("op_id"),
            }
        });
    })
}

fn format_tag_delete_json(
    name_bytes: &[u8],
    previous: &ObjectId,
    op_id: Option<&ObjectId>,
    dry_run: bool,
) -> String {
    let name_esc = crate::display::escape_cow(name_bytes);
    let prev_str = format_object_id(previous);
    let op_str = op_id.map(format_object_id);
    json::success_stream("tag delete", 192, |w| {
        w.object(|obj| {
            obj.field_bool("dry_run", dry_run);
            obj.field_str("action", "delete");
            obj.field_str("name", &name_esc);
            obj.field_str("previous_revision", &prev_str);
            match &op_str {
                Some(op) => obj.field_str("op_id", op),
                None => obj.field_null("op_id"),
            }
        });
    })
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_change_cached<'c, 'k>(
    repo: &Repo,
    cache: &'c mut HashMap<&'k ObjectId, Change>,
    id: &'k ObjectId,
) -> Result<&'c Change, CliError> {
    match cache.entry(id) {
        Entry::Occupied(entry) => Ok(entry.into_mut()),
        Entry::Vacant(entry) => Ok(entry.insert(load_change(repo, id)?)),
    }
}

fn format_object_id(id: &ObjectId) -> String {
    format!("{}:{}", id.alg().name(), hex::encode(id.digest()))
}
