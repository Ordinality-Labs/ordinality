//! `ord tag {list, set, show, verify, delete}`: lightweight, annotated, and
//! signed tags stored in `View` and synced with colocated Git `refs/tags/*`.

mod inspect;
mod set;

use std::collections::{hash_map::Entry, HashMap};
use std::fmt::Write as _;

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
#[derive(Debug)]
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
#[derive(Debug, Default)]
pub struct TagListArgs {}

/// Arguments of `ord tag set`.
#[derive(Debug)]
pub struct TagSetArgs {
    /// Tag name (must be a valid Git tag ref name).
    pub name: String,
    /// Target revision (defaults to `@-`).
    pub revision: Option<String>,
    /// Create an annotated tag object.
    pub annotate: bool,
    /// Tag message (implies an annotated tag).
    pub message: Option<String>,
    /// Read tag message from a file, or `-` for stdin (implies an annotated tag).
    pub file: Option<String>,
    /// Create a signed annotated tag.
    pub sign: bool,
    /// Do not sign the tag even if Git `tag.gpgsign` is enabled.
    pub no_sign: bool,
    /// Overwrite an existing tag with the same name.
    pub force: bool,
    /// Preview the tag update without modifying `.ord/` or Git refs.
    pub dry_run: bool,
}

/// Arguments of `ord tag delete`.
#[derive(Debug)]
pub struct TagDeleteArgs {
    /// Name of the tag to delete.
    pub name: String,
    /// Preview the tag deletion without modifying `.ord/` or Git refs.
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

impl clap::Subcommand for TagCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<TagListArgs as clap::Args>::augment_args(
            clap::Command::new("list").about("List tags in the current view"),
        ));
        cmd = cmd.subcommand(<TagSetArgs as clap::Args>::augment_args(
            clap::Command::new("set").about("Create or move a tag pointing to a saved revision"),
        ));
        cmd = cmd.subcommand({
            let mut sub = clap::Command::new("show").about("Show metadata and message for a tag");
            sub = sub.arg(
                pqvcs_cli_runtime::cli_args::string("name")
                    .required(true)
                    .value_name("NAME")
                    .help("Name of the tag to show"),
            );
            sub
        });
        cmd = cmd.subcommand({
            let mut sub =
                clap::Command::new("verify").about("Verify the signature of a signed tag");
            sub = sub.arg(
                pqvcs_cli_runtime::cli_args::string("name")
                    .required(true)
                    .value_name("NAME")
                    .help("Name of the tag to verify"),
            );
            sub
        });
        cmd = cmd.subcommand(<TagDeleteArgs as clap::Args>::augment_args(
            clap::Command::new("delete").about("Delete a tag from the current view"),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(name, "list" | "set" | "show" | "verify" | "delete")
    }
}

impl clap::FromArgMatches for TagCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(pqvcs_cli_runtime::cli_args::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "list" => Ok(Self::List(
                <TagListArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "set" => Ok(Self::Set(
                <TagSetArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "show" => Ok(Self::Show {
                name: pqvcs_cli_runtime::cli_args::take_req(&mut sub_matches, "name")?,
            }),
            "verify" => Ok(Self::Verify {
                name: pqvcs_cli_runtime::cli_args::take_req(&mut sub_matches, "name")?,
            }),
            "delete" => Ok(Self::Delete(
                <TagDeleteArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for TagListArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for TagListArgs {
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

impl clap::Args for TagSetArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Tag name (must be a valid Git tag ref name)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .help("Target revision (defaults to `@-`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("annotate")
                .short('a')
                .long("annotate")
                .help("Create an annotated tag object"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("message")
                .short('m')
                .long("message")
                .value_name("MSG")
                .conflicts_with("file")
                .help("Tag message (implies an annotated tag)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("file")
                .short('F')
                .long("file")
                .value_name("PATH")
                .conflicts_with("message")
                .help("Read tag message from a file, or `-` for stdin (implies an annotated tag)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("sign")
                .short('s')
                .long("sign")
                .conflicts_with("no_sign")
                .help("Create a signed annotated tag"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_sign")
                .long("no-sign")
                .conflicts_with("sign")
                .help("Do not sign the tag even if Git `tag.gpgsign` is enabled"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .short('f')
                .long("force")
                .help("Overwrite an existing tag with the same name"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .long("dry-run")
                .help("Preview the tag update without modifying `.ord/` or Git refs"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for TagSetArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            name: pqvcs_cli_runtime::cli_args::take_req(matches, "name")?,
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            annotate: pqvcs_cli_runtime::cli_args::take_flag(matches, "annotate"),
            message: pqvcs_cli_runtime::cli_args::take_opt(matches, "message")?,
            file: pqvcs_cli_runtime::cli_args::take_opt(matches, "file")?,
            sign: pqvcs_cli_runtime::cli_args::take_flag(matches, "sign"),
            no_sign: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_sign"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for TagDeleteArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Name of the tag to delete"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .long("dry-run")
                .help("Preview the tag deletion without modifying `.ord/` or Git refs"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for TagDeleteArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            name: pqvcs_cli_runtime::cli_args::take_req(matches, "name")?,
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
