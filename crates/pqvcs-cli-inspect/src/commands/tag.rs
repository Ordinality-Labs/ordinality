//! `ord tag {list, set, show, verify, delete}`: lightweight, annotated, and
//! signed tags stored in `View` and synced with colocated Git `refs/tags/*`.

mod inspect;
mod set;

use std::collections::{hash_map::Entry, HashMap};
use std::fmt::Write as _;

use clap::{Args, Subcommand};
use pqvcs_cli_git::git::tag::detect_git_tag_signature_kind;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::tag::Tag;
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
use crate::term::{format_timestamp, shortest_unique_prefixes, Style, MIN_UNIQUE_PREFIX};

/// Subcommands of `ord tag`.
#[derive(Debug, Subcommand)]
pub enum TagCommand {
    /// List tags in the current view.
    List(TagListArgs),
    /// Create or move a tag pointing to a saved revision.
    Set(TagSetArgs),
    /// Show metadata and message for a tag.
    Show {
        /// Name of the tag to show.
        name: String,
    },
    /// Verify the signature of a signed tag.
    Verify {
        /// Name of the tag to verify.
        name: String,
    },
    /// Delete a tag from the current view.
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
    /// Create an annotated tag object.
    #[arg(short = 'a', long = "annotate")]
    pub annotate: bool,
    /// Tag message (implies an annotated tag).
    #[arg(
        short = 'm',
        long = "message",
        value_name = "MSG",
        conflicts_with = "file"
    )]
    pub message: Option<String>,
    /// Read tag message from a file, or `-` for stdin (implies an annotated tag).
    #[arg(
        short = 'F',
        long = "file",
        value_name = "PATH",
        conflicts_with = "message"
    )]
    pub file: Option<String>,
    /// Create a signed annotated tag.
    #[arg(short = 's', long = "sign", conflicts_with = "no_sign")]
    pub sign: bool,
    /// Do not sign the tag even if Git `tag.gpgsign` is enabled.
    #[arg(long = "no-sign", conflicts_with = "sign")]
    pub no_sign: bool,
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
        TagCommand::Set(args) => set::set(args, ctx),
        TagCommand::Show { name } => inspect::show(name, ctx),
        TagCommand::Verify { name } => inspect::verify(name, ctx),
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

fn classify_tag(repo: &Repo, view: &View, name: &[u8]) -> Result<(&'static str, bool), CliError> {
    let Some(tag_obj_id) = view.tag_object(name) else {
        return Ok(("lightweight", false));
    };
    let tag = load_tag(repo, tag_obj_id)?;
    let signed = tag.signature.is_some()
        || tag
            .git_tag_body
            .as_deref()
            .and_then(detect_git_tag_signature_kind)
            .is_some();
    if signed {
        Ok(("signed", true))
    } else {
        Ok(("annotated", false))
    }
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
        let capacity = 128usize.saturating_add(tag_count.saturating_mul(256));
        let body = json::try_success_stream("tag list", capacity, |w| {
            w.object(|obj| -> Result<(), CliError> {
                obj.field_array("tags", |arr| -> Result<(), CliError> {
                    if let Some(view) = &view {
                        for (name, rev) in view.tags() {
                            let change = load_change_cached(&repo, &mut changes, rev)?;
                            let (tag_type, signed) = classify_tag(&repo, view, name)?;
                            let name_esc = crate::display::escape_cow(name);
                            let rev_str = format_object_id(rev);
                            let change_id = change.id.render();
                            arr.object(|item| {
                                item.field_str("name", &name_esc);
                                item.field_str("tag_type", tag_type);
                                item.field_bool("signed", signed);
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
            let (tag_type, _) = classify_tag(&repo, view, name)?;
            let change_id = change.id.render();
            let rev_hex = hex::encode(rev.digest());
            rows.push((name, tag_type, change_id, rev_hex, rev));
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
    for (name, tag_type, change_id, rev_hex, rev) in &rows {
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
        let type_badge = if *tag_type == "lightweight" {
            String::new()
        } else {
            format!(" [{tag_type}]")
        };
        let _ = write!(
            out,
            "{}{}  {} {}  {}",
            style.branch_badge(&escape(name)),
            type_badge,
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
    let mut tag_objects = view.tag_objects().to_vec();
    tag_objects.retain(|(existing, _)| existing.as_slice() != name_bytes);
    let next_view = View::new_with_tag_objects(
        view.default_working_copy().clone(),
        view.branches().to_vec(),
        tags,
        view.workspaces().to_vec(),
        tag_objects,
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

fn load_tag(repo: &Repo, id: &ObjectId) -> Result<Tag, CliError> {
    Ok(Tag::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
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
