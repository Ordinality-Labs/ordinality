//! `ord stash show` implementation for both oplog stashes and legacy shelves.

use std::fmt::Write as _;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Tree;

use super::super::diff::{
    compute_tree_diffs, render_patches_styled_with_options, render_stat_entries_styled,
    render_stat_summary_styled, write_diff_files, write_diff_summary, DiffDetail, DiffOptions,
    PatchRenderMode,
};
use super::super::integrate::load_change;
use super::super::RunContext;
use super::render::{
    render_legacy_shelf_show_header, render_stash_show_header, LegacyShelfShowHeader,
    StashShowHeader,
};
use super::{resolve_stash, ResolvedStash, StashShowArgs};
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::prefs::{resolve_diff_context, LayeredPreferences};
use crate::repo::{LockMode, Repo};

pub(super) fn show(args: &StashShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let prefs = LayeredPreferences::load(Some(repo.dir()))?;
    let context = resolve_diff_context(args.context, &prefs)?;
    let idx = super::super::open_index_read_only(&repo)?;
    let resolved = resolve_stash(&repo, repo.store(), &idx, args.stash.as_deref())?;

    let (base_tree, stash_tree) = match &resolved {
        ResolvedStash::Oplog { change, .. } => {
            let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
            let base = match change.parents.first() {
                Some(parent) => load_change(repo.store(), parent)?.tree,
                None => empty_tree,
            };
            (base, change.tree.clone())
        }
        ResolvedStash::Legacy(shelf) => (shelf.base_tree.clone(), shelf.shelf_tree.clone()),
    };

    let include_patch = !args.stat;
    let options = DiffOptions {
        context,
        detail: if include_patch {
            DiffDetail::FullPatch
        } else {
            DiffDetail::StatsOnly
        },
        word_diff: false,
        find_renames: None,
        find_copies: None,
    };
    let diffs = compute_tree_diffs(
        repo.store(),
        Some(&base_tree),
        &stash_tree,
        &[],
        repo.config().case_insensitive,
        options,
    )?;

    if ctx.is_json() {
        return json::print_success_stream(ctx, "stash show", |w| {
            w.object(|obj| {
                obj.field_object("stash", |s| match &resolved {
                    ResolvedStash::Oplog {
                        index,
                        entry,
                        change,
                        name,
                        message,
                    } => {
                        s.field_u64("index", *index as u64);
                        s.field_str(
                            "name",
                            &name.clone().unwrap_or_else(|| format!("stash@{{{index}}}")),
                        );
                        s.field_bool("legacy", false);
                        s.field_str("op_id", &entry.op_id.render());
                        s.field_str("revision", &entry.revision.render());
                        s.field_str("change_id", &change.id.render());
                        s.field_str("message", &escape(message));
                        s.field_u64("time", change.time);
                    }
                    ResolvedStash::Legacy(shelf) => {
                        s.field_str("name", &shelf.name);
                        s.field_bool("legacy", true);
                        s.field_str("base_tree", &shelf.base_tree.render());
                        s.field_str("shelf_tree", &shelf.shelf_tree.render());
                        s.field_u64("time", shelf.created_at);
                        if let Some(msg) = &shelf.message {
                            s.field_str("message", msg);
                        }
                        if let Some(paths) = &shelf.paths {
                            s.field_array("paths", |arr| {
                                for p in paths {
                                    arr.str(p);
                                }
                            });
                        }
                    }
                });
                obj.field_array("files", |arr| write_diff_files(arr, &diffs, include_patch));
                obj.field_object("summary", |summary| write_diff_summary(summary, &diffs));
            });
        });
    }

    let now_ms = SystemClock.now();
    let presentation = ctx.presentation();
    let style = presentation.style();
    let mut out = String::new();
    match &resolved {
        ResolvedStash::Oplog {
            index,
            entry,
            change,
            name,
            message,
        } => {
            let change_id_full = change.id.render();
            let rev_full = entry.revision.render();
            let rev_hex_full = hex::encode(entry.revision.digest());
            let header = StashShowHeader {
                index: *index,
                name: name.as_deref(),
                change_id_full: &change_id_full,
                rev_hex_full: &rev_hex_full,
                rev_full: &rev_full,
                time_ms: change.time,
                description: message,
            };
            render_stash_show_header(&mut out, &header, style, presentation.time, now_ms);
        }
        ResolvedStash::Legacy(shelf) => {
            let header = LegacyShelfShowHeader {
                name: &shelf.name,
                time_ms: shelf.created_at,
                message: shelf.message.as_deref(),
                paths: shelf.paths.as_deref(),
            };
            render_legacy_shelf_show_header(&mut out, &header, style, presentation.time, now_ms);
        }
    }
    if args.stat {
        if diffs.is_empty() {
            let _ = writeln!(out, "{}", style.dim("no changes"));
        } else {
            render_stat_entries_styled(&mut out, &diffs, "", style);
            render_stat_summary_styled(&mut out, &diffs, style);
        }
    } else {
        render_patches_styled_with_options(
            &mut out,
            &diffs,
            style,
            false,
            PatchRenderMode::from_context(ctx),
        );
    }
    ctx.print_paged(&out)
}
