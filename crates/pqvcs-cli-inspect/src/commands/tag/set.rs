//! `ord tag set` implementation (lightweight, annotated, and signed tags).

use std::fs;
use std::io::{self, Read};

use pqvcs_cli_engine::commands::editor::{
    prompt_message_with, resolve_interactive_editor_for_repo,
};
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::colocate;
use pqvcs_cli_git::git::mapping;
use pqvcs_cli_git::git::tag::{
    build_unsigned_git_tag_body, read_git_tag_signing_config, sign_git_tag_body,
    GitTagSigningConfig,
};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::tag::Tag;
use pqvcs_kernel::KernelError;

use super::super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::super::save::print_snapshot_warnings;
use super::super::RunContext;
use super::{
    find_tag_conflict, format_object_id, load_change, load_view, validate_tag_name, TagSetArgs,
};
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::keys::LazySigner;
use crate::ops::record;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::term::{Style, MIN_UNIQUE_PREFIX};

/// Maximum tag message file size (1 MiB).
const MAX_TAG_MESSAGE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TagKind {
    Lightweight,
    Annotated,
    Signed,
}

impl TagKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Lightweight => "lightweight",
            Self::Annotated => "annotated",
            Self::Signed => "signed",
        }
    }
}

struct TagPlan {
    kind: TagKind,
    signing_mode: String,
    git_cfg: Option<GitTagSigningConfig>,
}

fn resolve_tag_plan(repo: &Repo, args: &TagSetArgs) -> Result<TagPlan, CliError> {
    let git_cfg = if colocate::is_colocated(repo) {
        match Git::find(repo.root()) {
            Ok(git) => Some(read_git_tag_signing_config(&git)?),
            Err(_) => None,
        }
    } else {
        None
    };
    let git_auto_sign = git_cfg.as_ref().is_some_and(|c| c.tag_gpgsign);
    let has_message = args.message.is_some() || args.file.is_some();
    let wants_sign =
        args.sign || (!args.no_sign && git_auto_sign && (args.annotate || has_message));
    let is_annotated = args.annotate || has_message || wants_sign;

    let kind = if wants_sign {
        TagKind::Signed
    } else if is_annotated {
        TagKind::Annotated
    } else {
        TagKind::Lightweight
    };
    let signing_mode = if !wants_sign {
        "none".to_owned()
    } else if let Some(cfg) = &git_cfg {
        format!("native+git({})", cfg.gpg_format)
    } else {
        "native".to_owned()
    };

    Ok(TagPlan {
        kind,
        signing_mode,
        git_cfg,
    })
}

fn read_tag_message_from_args(
    args: &TagSetArgs,
    ctx: &RunContext,
) -> Result<Option<Vec<u8>>, CliError> {
    if let Some(msg) = &args.message {
        if msg.len() > MAX_TAG_MESSAGE_BYTES {
            return Err(CliError::Tag("tag message exceeds 1 MiB limit".to_owned()));
        }
        return Ok(Some(msg.as_bytes().to_vec()));
    }
    if let Some(path) = &args.file {
        let bytes = if path == "-" {
            let mut buf = Vec::new();
            io::stdin()
                .take((MAX_TAG_MESSAGE_BYTES as u64).saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(|e| CliError::io("-", e))?;
            buf
        } else {
            fs::read(path).map_err(|e| CliError::io(path, e))?
        };
        if bytes.len() > MAX_TAG_MESSAGE_BYTES {
            return Err(CliError::Tag(
                "tag message file exceeds 1 MiB limit".to_owned(),
            ));
        }
        return Ok(Some(bytes));
    }
    // Editor fallback: resolve and guard editor under a short read lock, then
    // release the lock before spawning the editor.
    let editor_cmd = {
        let repo = ctx.open_repo(LockMode::Read)?;
        resolve_interactive_editor_for_repo(
            &repo,
            ctx,
            ctx.stdin_is_interactive(),
            "ord tag set",
            "pass '-m <MESSAGE>' or '-F <PATH>' to provide the tag message without launching an editor",
        )?
    };
    let template = format!(
        "\n# Write a message for tag '{}'.\n# Lines starting with '#' will be ignored.\n",
        args.name
    );
    let edited = prompt_message_with(&editor_cmd, &template)?;
    Ok(Some(edited.into_bytes()))
}

fn resolve_tagger_identity(git_cfg: Option<&GitTagSigningConfig>, key_id_hex: &str) -> Vec<u8> {
    if let Some(cfg) = git_cfg {
        match (cfg.user_name.as_deref(), cfg.user_email.as_deref()) {
            (Some(name), Some(email)) => return format!("{name} <{email}>").into_bytes(),
            (Some(name), None) => return name.as_bytes().to_vec(),
            _ => {}
        }
    }
    let short: String = key_id_hex.chars().take(16).collect();
    format!("Ordinality <{short}@ordinality>").into_bytes()
}

pub(super) fn set(args: &TagSetArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return set_dry_run(args, ctx);
    }
    validate_tag_name(&args.name)?;

    // Determine whether we need to prompt an editor BEFORE taking the write lock.
    let preflight_plan = {
        let repo = ctx.open_repo(LockMode::Read)?;
        resolve_tag_plan(&repo, args)?
    };
    let message_bytes = if preflight_plan.kind != TagKind::Lightweight {
        read_tag_message_from_args(args, ctx)?
    } else {
        None
    };

    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
    let (report, mut bridge) = super::super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    if !ctx.is_json() {
        print_snapshot_warnings(ctx, &report);
    }

    let plan = resolve_tag_plan(&repo, args)?;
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

    let mut tag_objects = view.tag_objects().to_vec();
    tag_objects.retain(|(existing, _)| existing.as_slice() != name_bytes);

    let resolved_signer = signer.resolve()?;
    let tag_object_id = if plan.kind != TagKind::Lightweight {
        let now = SystemClock.now();
        let key_id_hex = hex::encode(resolved_signer.key().public().key_id().as_bytes());
        let tagger = resolve_tagger_identity(plan.git_cfg.as_ref(), &key_id_hex);
        let msg = message_bytes.unwrap_or_default();

        let git_tag_body = if let Some(git_cfg) = &plan.git_cfg {
            let map = mapping::load_read_only(&repo, &idx)?;
            if let Some(commit_git_id) = map.git_for_revision(&target) {
                let unsigned =
                    build_unsigned_git_tag_body(commit_git_id, name_bytes, &tagger, now, &msg);
                if plan.kind == TagKind::Signed {
                    Some(sign_git_tag_body(git_cfg, &unsigned)?)
                } else {
                    Some(unsigned)
                }
            } else {
                None
            }
        } else {
            None
        };

        let tag_obj = if plan.kind == TagKind::Signed {
            Tag::sign(
                target.clone(),
                tagger,
                now,
                msg,
                git_tag_body,
                resolved_signer.key(),
            )?
        } else {
            Tag {
                target: target.clone(),
                tagger,
                time: now,
                message: msg,
                signature: None,
                git_tag_body,
            }
        };
        let id = repo.store().put(&tag_obj.encode()?)?;
        tag_objects.push((name_bytes.to_vec(), id.clone()));
        Some(id)
    } else {
        None
    };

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
        resolved_signer,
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
            tag_object_id.as_ref(),
            plan.kind,
            &plan.signing_mode,
            false,
        );
        ctx.write_stdout(&output)
    } else {
        let style = ctx.presentation().style();
        let change_id = target_change.id.render();
        let rev_hex = hex::encode(target.digest());
        let label = match plan.kind {
            TagKind::Lightweight => "tagged",
            TagKind::Annotated => "tagged (annotated)",
            TagKind::Signed => "tagged (signed)",
        };
        let text = format!(
            "{} {} -> {} {}\n",
            style.ok(label),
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
        .and_then(|()| {
            super::super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
        })
        .map_err(|source| CliError::RecordedThenFailed {
            op: hex_prefix(op.digest(), HEX_PREFIX),
            source: Box::new(source),
        })
}

fn set_dry_run(args: &TagSetArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_tag_name(&args.name)?;

    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::super::open_index_read_only(&repo)?;
    if !ctx.is_json() {
        super::super::undo::warn_dry_run_preflight(&repo, &idx, "ord tag set", ctx)?;
    }

    let plan = resolve_tag_plan(&repo, args)?;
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
            None,
            plan.kind,
            &plan.signing_mode,
            true,
        );
        return ctx.write_stdout(&body);
    }

    let mode_detail = match plan.kind {
        TagKind::Lightweight => String::new(),
        TagKind::Annotated => " annotated".to_string(),
        TagKind::Signed => format!(" signed (signing: {})", plan.signing_mode),
    };
    let text = match &previous {
        Some(prev) => format!(
            "would move{mode_detail} tag {} -> {} {} (was {})\n",
            escape(name_bytes),
            prefix(&target_change.id.render(), CHANGE_PREFIX),
            hex_prefix(target.digest(), HEX_PREFIX),
            hex_prefix(prev.digest(), HEX_PREFIX),
        ),
        None => format!(
            "would create{mode_detail} tag {} -> {} {}\n",
            escape(name_bytes),
            prefix(&target_change.id.render(), CHANGE_PREFIX),
            hex_prefix(target.digest(), HEX_PREFIX),
        ),
    };
    ctx.write_stdout(&text)
}

#[allow(clippy::too_many_arguments)]
fn format_tag_set_json(
    name_bytes: &[u8],
    target: &ObjectId,
    target_change: &Change,
    previous: Option<&ObjectId>,
    op_id: Option<&ObjectId>,
    tag_object_id: Option<&ObjectId>,
    kind: TagKind,
    signing_mode: &str,
    dry_run: bool,
) -> String {
    let created = previous.is_none();
    let action = if created { "create" } else { "move" };
    let name_esc = crate::display::escape_cow(name_bytes);
    let rev_str = format_object_id(target);
    let change_id = target_change.id.render();
    let prev_str = previous.map(format_object_id);
    let op_str = op_id.map(format_object_id);
    let tag_obj_str = tag_object_id.map(format_object_id);
    json::success_stream("tag set", 320, |w| {
        w.object(|obj| {
            obj.field_bool("dry_run", dry_run);
            obj.field_str("action", action);
            obj.field_str("name", &name_esc);
            obj.field_str("tag_type", kind.as_str());
            obj.field_str("signing_mode", signing_mode);
            obj.field_str("revision", &rev_str);
            obj.field_str("change_id", &change_id);
            obj.field_bool("created", created);
            match &tag_obj_str {
                Some(id) => obj.field_str("tag_object_id", id),
                None => obj.field_null("tag_object_id"),
            }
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
