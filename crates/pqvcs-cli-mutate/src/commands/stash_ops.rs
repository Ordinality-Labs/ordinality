//! Unified stash metadata encoding, selector resolution, and legacy
//! `.ord/shelves/<name>.json` read-compatibility helpers shared by `ord stash`
//! and `ord shelve`.

use std::fmt::Write as _;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::diff::{
    compute_tree_diffs, render_patches_styled_with_options, render_stat_entries_styled,
    render_stat_summary_styled, write_diff_files, write_diff_summary, DiffDetail, DiffOptions,
    PatchRenderMode, PatchRenderOptions,
};
use super::integrate::{after_snapshot, load_change};
use super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::shelve_store::{
    delete_shelf, load_shelf, scan_shelves, shelf_exists, validate_shelf_name, DamagedShelfEntry,
    ShelfManifest,
};
use super::stash::{
    active_stashes, format as stash_format, ActiveStash, StashClearArgs, StashDropArgs,
    StashListArgs, StashShowArgs,
};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json::{self, Json};
use crate::keys::LazySigner;
use crate::ops::{record, OpIndex};
use crate::prefs::{resolve_diff_context, LayeredPreferences};
use crate::repo::{LockMode, Repo};
use crate::term::format_timestamp;
use crate::wc::tree::TreeCache;

const STASH_NAME_PREFIX: &str = "ord-stash-name: ";

/// Encodes an optional stash name and optional message into `Change.description`.
///
/// Unnamed stashes store the raw message bytes directly for 100% backward
/// compatibility with existing `ord stash` entries.
pub(crate) fn encode_stash_description(
    name: Option<&str>,
    message: Option<&str>,
) -> Result<Vec<u8>, CliError> {
    let msg = message.unwrap_or("");
    match name {
        None => Ok(msg.as_bytes().to_vec()),
        Some(raw_name) => {
            validate_shelf_name(raw_name)?;
            if msg.is_empty() {
                Ok(format!("{STASH_NAME_PREFIX}{raw_name}").into_bytes())
            } else {
                Ok(format!("{STASH_NAME_PREFIX}{raw_name}\n{msg}").into_bytes())
            }
        }
    }
}

/// Decodes `(name, message)` from a stashed `Change.description`.
pub(crate) fn parse_stash_description(description: &[u8]) -> (Option<String>, String) {
    if let Ok(text) = std::str::from_utf8(description)
        && let Some(rest) = text.strip_prefix(STASH_NAME_PREFIX)
    {
        return match rest.split_once('\n') {
            Some((name, msg)) => (Some(name.to_owned()), msg.to_owned()),
            None => (Some(rest.to_owned()), String::new()),
        };
    }
    (None, String::from_utf8_lossy(description).into_owned())
}

/// A resolved stash entry from either the signed operation log or a legacy
/// `.ord/shelves/<name>.json` manifest.
#[derive(Debug, Clone)]
pub(crate) enum ResolvedStash {
    Signed {
        index: usize,
        entry: ActiveStash,
        name: Option<String>,
        message: String,
        change: Change,
        base_tree: ObjectId,
    },
    Legacy(ShelfManifest),
}

impl ResolvedStash {
    pub(crate) fn base_tree(&self) -> &ObjectId {
        match self {
            Self::Signed { base_tree, .. } => base_tree,
            Self::Legacy(m) => &m.base_tree,
        }
    }

    pub(crate) fn stash_tree(&self) -> &ObjectId {
        match self {
            Self::Signed { change, .. } => &change.tree,
            Self::Legacy(m) => &m.shelf_tree,
        }
    }

    pub(crate) fn display_label(&self) -> String {
        match self {
            Self::Signed {
                index,
                name: Some(n),
                ..
            } => format!("stash@{{{index}}} ({})", escape(n.as_bytes())),
            Self::Signed {
                index, name: None, ..
            } => format!("stash@{{{index}}}"),
            Self::Legacy(m) => format!("shelf {}", escape(m.name.as_bytes())),
        }
    }

    pub(crate) fn name(&self) -> Option<&str> {
        match self {
            Self::Signed { name, .. } => name.as_deref(),
            Self::Legacy(m) => Some(m.name.as_str()),
        }
    }

    pub(crate) fn message(&self) -> &str {
        match self {
            Self::Signed { message, .. } => message.as_str(),
            Self::Legacy(m) => m.message.as_deref().unwrap_or(""),
        }
    }

    pub(crate) fn created_at(&self) -> u64 {
        match self {
            Self::Signed { change, .. } => change.time,
            Self::Legacy(m) => m.created_at,
        }
    }
}

pub(crate) fn stash_base_tree(
    repo: &Repo,
    store: &dyn ObjectStore,
    stashed_change: &Change,
) -> Result<ObjectId, CliError> {
    match stashed_change.parents.first() {
        Some(parent) => Ok(load_change(store, parent)?.tree),
        None => Ok(ObjectId::of_encoded(
            repo.config().hash,
            &Tree::empty().encode()?,
        )),
    }
}

/// Checks whether a stash or legacy shelf with `name` already exists.
pub(crate) fn stash_name_exists(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    name: &str,
) -> Result<bool, CliError> {
    for entry in active_stashes(idx) {
        let change = load_change(store, &entry.revision)?;
        let (entry_name, _) = parse_stash_description(&change.description);
        if entry_name.as_deref() == Some(name) {
            return Ok(true);
        }
    }
    shelf_exists(repo, name)
}

/// Resolves a stash selector (`0`, `stash@{0}`, `<name>`, Op_ID prefix, or
/// legacy `.ord/shelves/<name>.json`) against both the signed operation log
/// and legacy shelf manifests.
pub(crate) fn resolve_unified_stash(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    selector: Option<&str>,
) -> Result<ResolvedStash, CliError> {
    let stashes = active_stashes(idx);
    let Some(raw) = selector else {
        let Some(entry) = stashes.first() else {
            return Err(CliError::Stash("no stash entries found".to_owned()));
        };
        return build_signed_resolved(repo, store, 0, entry.clone());
    };

    // 1. Index selector: `0` or `stash@{0}`.
    let index_str = raw
        .strip_prefix("stash@{")
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(raw);
    if let Ok(index) = index_str.parse::<usize>() {
        let entry = stashes
            .get(index)
            .ok_or_else(|| CliError::Stash(format!("stash@{{{index}}} does not exist")))?;
        return build_signed_resolved(repo, store, index, entry.clone());
    }

    // 2. Exact name match among active signed stashes.
    for (index, entry) in stashes.iter().enumerate() {
        let change = load_change(store, &entry.revision)?;
        let (name, message) = parse_stash_description(&change.description);
        if name.as_deref() == Some(raw) {
            let base_tree = stash_base_tree(repo, store, &change)?;
            return Ok(ResolvedStash::Signed {
                index,
                entry: entry.clone(),
                name,
                message,
                change,
                base_tree,
            });
        }
    }

    // 3. Legacy `.ord/shelves/<name>.json` compatibility fallback.
    if validate_shelf_name(raw).is_ok() && shelf_exists(repo, raw)? {
        let manifest = load_shelf(repo, raw)?;
        return Ok(ResolvedStash::Legacy(manifest));
    }

    // 4. Op_ID hex prefix match among active signed stashes.
    let needle = raw.trim().to_ascii_lowercase();
    let matches: Vec<(usize, &ActiveStash)> = stashes
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            let full = entry.op_id.render();
            let digest = hex::encode(entry.op_id.digest());
            full.starts_with(&needle) || digest.starts_with(&needle)
        })
        .collect();
    match matches.as_slice() {
        [(index, entry)] => build_signed_resolved(repo, store, *index, (*entry).clone()),
        [] => Err(CliError::Stash(format!(
            "unknown stash '{}'",
            escape(raw.as_bytes())
        ))),
        _ => Err(CliError::Stash(format!(
            "ambiguous stash selector '{}'",
            escape(raw.as_bytes())
        ))),
    }
}

fn build_signed_resolved(
    repo: &Repo,
    store: &dyn ObjectStore,
    index: usize,
    entry: ActiveStash,
) -> Result<ResolvedStash, CliError> {
    let change = load_change(store, &entry.revision)?;
    let (name, message) = parse_stash_description(&change.description);
    let base_tree = stash_base_tree(repo, store, &change)?;
    Ok(ResolvedStash::Signed {
        index,
        entry,
        name,
        message,
        change,
        base_tree,
    })
}

fn format_damaged_shelf_warning(entry: &DamagedShelfEntry) -> String {
    let shown = escape(entry.path.as_os_str().as_encoded_bytes());
    if let Some(ref name) = entry.shelf_name {
        format!(
            "ignoring damaged legacy shelf {shown}: {}; run 'ord verify --repair' or 'ord stash drop {} --force'",
            entry.reason,
            escape(name.as_bytes()),
        )
    } else {
        format!(
            "ignoring damaged shelf entry {shown}: {}; run 'ord verify --repair'",
            entry.reason,
        )
    }
}

pub(crate) fn list_stashes(_args: &StashListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let stashes = active_stashes(&idx);
    let shelf_scan = scan_shelves(&repo)?;
    let legacy_shelves = shelf_scan.shelves;
    let damaged_shelves = shelf_scan.damaged;

    if ctx.is_json() {
        let mut items = Vec::with_capacity(stashes.len().saturating_add(legacy_shelves.len()));
        for (i, entry) in stashes.iter().enumerate() {
            let change = load_change(repo.store(), &entry.revision)?;
            let (name, message) = parse_stash_description(&change.description);
            let mut fields = vec![
                ("index", Json::Number(i as u64)),
                ("name", Json::text(format!("stash@{{{i}}}"))),
                ("op_id", Json::text(entry.op_id.render())),
                ("revision", Json::text(entry.revision.render())),
                ("change_id", Json::text(change.id.render())),
                ("message", Json::text(escape(message.as_bytes()))),
                ("time", Json::Number(change.time)),
                ("legacy", Json::Bool(false)),
            ];
            if let Some(custom_name) = name {
                fields.push(("label", Json::text(escape(custom_name.as_bytes()))));
            }
            items.push(Json::Object(fields));
        }
        for shelf in &legacy_shelves {
            items.push(Json::Object(vec![
                ("name", Json::text(escape(shelf.name.as_bytes()))),
                ("label", Json::text(escape(shelf.name.as_bytes()))),
                (
                    "message",
                    Json::text(escape(shelf.message.as_deref().unwrap_or("").as_bytes())),
                ),
                ("time", Json::Number(shelf.created_at)),
                ("legacy", Json::Bool(true)),
            ]));
        }
        let mut payload = vec![("stashes", Json::Array(items))];
        if !damaged_shelves.is_empty() {
            let damaged_items = damaged_shelves
                .iter()
                .map(|entry| {
                    let mut fields = vec![
                        (
                            "path",
                            Json::text(escape(entry.path.as_os_str().as_encoded_bytes())),
                        ),
                        ("file_name", Json::text(escape(entry.file_name.as_bytes()))),
                        ("error", Json::text(escape(entry.reason.as_bytes()))),
                    ];
                    if let Some(ref name) = entry.shelf_name {
                        fields.push(("name", Json::text(escape(name.as_bytes()))));
                    }
                    Json::Object(fields)
                })
                .collect();
            payload.push(("damaged_shelves", Json::Array(damaged_items)));
        }
        let body = json::success("stash list", Json::Object(payload));
        return write_stdout(ctx, &body);
    }

    for entry in &damaged_shelves {
        ctx.write_warning(&format_damaged_shelf_warning(entry));
    }

    let presentation = ctx.presentation();
    let style = presentation.style();
    if stashes.is_empty() && legacy_shelves.is_empty() {
        return ctx.print_paged(&format!("{}\n", style.dim("no stashes")));
    }

    let now_ms = SystemClock.now();
    let mut cache = TreeCache::new(repo.store());
    let mut out = String::new();
    for (i, entry) in stashes.iter().enumerate() {
        let change = load_change(repo.store(), &entry.revision)?;
        let (name, message) = parse_stash_description(&change.description);
        let base_tree = stash_base_tree(&repo, repo.store(), &change)?;
        let file_count = cache.diff_trees(&base_tree, &change.tree)?.len();
        let files = if file_count == 1 {
            "1 file".to_owned()
        } else {
            format!("{file_count} files")
        };
        let label = format!("stash@{{{i}}}");
        let ts = format_timestamp(change.time, presentation.time, now_ms);
        let _ = write!(
            out,
            "{}  {} {}  {}  {}",
            style.branch_badge(&label),
            style.change_id_unique(prefix(&change.id.render(), CHANGE_PREFIX)),
            style.revision_id_unique(&hex_prefix(entry.revision.digest(), HEX_PREFIX)),
            style.timestamp(&ts),
            style.dim(&files),
        );
        if let Some(n) = name {
            out.push_str("  [");
            out.push_str(&escape(n.as_bytes()));
            out.push(']');
        }
        if !message.is_empty() {
            out.push_str("  ");
            out.push_str(&escape(message.as_bytes()));
        }
        out.push('\n');
    }
    for shelf in &legacy_shelves {
        let _ = write!(
            out,
            "{}  {}",
            style.branch_badge(&escape(shelf.name.as_bytes())),
            style.dim("(legacy shelf)")
        );
        if let Some(msg) = &shelf.message
            && !msg.is_empty()
        {
            out.push_str("  ");
            out.push_str(&escape(msg.as_bytes()));
        }
        out.push('\n');
    }
    ctx.print_paged(&out)
}

pub(in crate::commands) enum DropTarget {
    Resolved(Box<ResolvedStash>),
    CorruptLegacyShelf(String),
}

impl DropTarget {
    fn display_label(&self) -> String {
        match self {
            Self::Resolved(resolved) => resolved.display_label(),
            Self::CorruptLegacyShelf(name) => {
                format!("corrupt legacy shelf {}", escape(name.as_bytes()))
            }
        }
    }

    fn name(&self) -> Option<&str> {
        match self {
            Self::Resolved(resolved) => resolved.name(),
            Self::CorruptLegacyShelf(name) => Some(name.as_str()),
        }
    }
}

fn resolve_drop_target(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    selector: Option<&str>,
    force: bool,
) -> Result<DropTarget, CliError> {
    match resolve_unified_stash(repo, store, idx, selector) {
        Ok(resolved) => Ok(DropTarget::Resolved(Box::new(resolved))),
        Err(CliError::Shelve(_))
            if force
                && let Some(raw) = selector
                && validate_shelf_name(raw).is_ok()
                && shelf_exists(repo, raw)? =>
        {
            Ok(DropTarget::CorruptLegacyShelf(raw.to_owned()))
        }
        Err(err) => Err(err),
    }
}

pub(crate) fn drop_stash(args: &StashDropArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        let repo = ctx.open_repo(LockMode::Read)?;
        refuse_git_in_progress(&repo, args.force)?;
        let idx = super::open_index_read_only(&repo)?;
        let target =
            resolve_drop_target(&repo, repo.store(), &idx, args.stash.as_deref(), args.force)?;
        if ctx.is_json() {
            let mut fields = vec![
                ("label", Json::text(target.display_label())),
                ("dry_run", Json::Bool(true)),
                ("dropped", Json::Bool(false)),
            ];
            if let Some(name) = target.name() {
                fields.push(("name", Json::text(escape(name.as_bytes()))));
            }
            if matches!(target, DropTarget::CorruptLegacyShelf(_)) {
                fields.push(("corrupt_legacy", Json::Bool(true)));
            }
            return write_stdout(ctx, &json::success("stash drop", Json::Object(fields)));
        }
        return write_stdout(
            ctx,
            &stash_format::format_drop_dry_run(&target, ctx.presentation().style()),
        );
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = super::prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let (view, target) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "stash requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let target =
            resolve_drop_target(&repo, repo.store(), &idx, args.stash.as_deref(), args.force)?;
        Ok((view, target))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    match target {
        DropTarget::Resolved(resolved) => match *resolved {
            ResolvedStash::Signed {
                index, entry, name, ..
            } => {
                let resolved_signer = signer
                    .resolve()
                    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
                let op = record(
                    &repo,
                    &mut idx,
                    resolved_signer,
                    op_type::STASH_DROP,
                    &view,
                    &[],
                    Some(&entry.op_id),
                )
                .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

                let text = if ctx.is_json() {
                    let mut fields = vec![
                        ("label", Json::text(format!("stash@{{{index}}}"))),
                        ("dry_run", Json::Bool(false)),
                        ("dropped", Json::Bool(true)),
                    ];
                    if let Some(n) = name {
                        fields.push(("name", Json::text(escape(n.as_bytes()))));
                    }
                    json::success("stash drop", Json::Object(fields))
                } else {
                    stash_format::format_drop_signed(
                        index,
                        &hex_prefix(entry.revision.digest(), HEX_PREFIX),
                        ctx.presentation().style(),
                    )
                };
                let write_res = if ctx.is_json() {
                    write_stdout(ctx, &text)
                } else {
                    ctx.print_human(&text)
                };
                write_res
                    .and_then(|()| {
                        super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
                    })
                    .map_err(|source| CliError::RecordedThenFailed {
                        op: id_prefix(&op),
                        source: Box::new(source),
                    })
            }
            ResolvedStash::Legacy(manifest) => {
                delete_shelf(&repo, &manifest.name)?;
                let text = if ctx.is_json() {
                    json::success(
                        "stash drop",
                        Json::Object(vec![
                            (
                                "label",
                                Json::text(format!("shelf {}", escape(manifest.name.as_bytes()))),
                            ),
                            ("name", Json::text(escape(manifest.name.as_bytes()))),
                            ("dry_run", Json::Bool(false)),
                            ("dropped", Json::Bool(true)),
                        ]),
                    )
                } else {
                    stash_format::format_drop_legacy(&manifest.name, ctx.presentation().style())
                };
                let write_res = if ctx.is_json() {
                    write_stdout(ctx, &text)
                } else {
                    ctx.print_human(&text)
                };
                write_res.and_then(|()| {
                    super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
                })
            }
        },
        DropTarget::CorruptLegacyShelf(name) => {
            delete_shelf(&repo, &name)?;
            let escaped = escape(name.as_bytes());
            let text = if ctx.is_json() {
                json::success(
                    "stash drop",
                    Json::Object(vec![
                        (
                            "label",
                            Json::text(format!("corrupt legacy shelf {escaped}")),
                        ),
                        ("name", Json::text(escaped)),
                        ("dry_run", Json::Bool(false)),
                        ("dropped", Json::Bool(true)),
                        ("corrupt_legacy", Json::Bool(true)),
                    ]),
                )
            } else {
                stash_format::format_drop_corrupt_legacy(&name, ctx.presentation().style())
            };
            let write_res = if ctx.is_json() {
                write_stdout(ctx, &text)
            } else {
                ctx.print_human(&text)
            };
            write_res.and_then(|()| {
                super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
            })
        }
    }
}

pub(crate) fn clear_stashes(args: &StashClearArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        let repo = ctx.open_repo(LockMode::Read)?;
        refuse_git_in_progress(&repo, args.force)?;
        let idx = super::open_index_read_only(&repo)?;
        let count = active_stashes(&idx).len();
        if ctx.is_json() {
            return write_stdout(
                ctx,
                &json::success(
                    "stash clear",
                    Json::Object(vec![
                        ("dry_run", Json::Bool(true)),
                        ("cleared", Json::Number(count as u64)),
                    ]),
                ),
            );
        }
        return write_stdout(
            ctx,
            &stash_format::format_clear_dry_run(count, ctx.presentation().style()),
        );
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    let (report, mut bridge) = super::prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let (view, stashes) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "stash requires the init operation first",
            ))?;
        let view = load_view(repo.store(), &view_id)?;
        let stashes = active_stashes(&idx);
        Ok((view, stashes))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let count = stashes.len();
    if count == 0 {
        let text = if ctx.is_json() {
            json::success(
                "stash clear",
                Json::Object(vec![
                    ("dry_run", Json::Bool(false)),
                    ("cleared", Json::Number(0)),
                ]),
            )
        } else {
            stash_format::format_clear_empty(ctx.presentation().style())
        };
        let write_res = if ctx.is_json() {
            write_stdout(ctx, &text)
        } else {
            ctx.print_human(&text)
        };
        return write_res.and_then(|()| {
            super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
        });
    }

    let resolved_signer = signer
        .resolve()
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let mut last_op = None;
    for entry in &stashes {
        let op = record(
            &repo,
            &mut idx,
            resolved_signer,
            op_type::STASH_DROP,
            &view,
            &[],
            Some(&entry.op_id),
        )
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
        last_op = Some(op);
    }

    let text = if ctx.is_json() {
        json::success(
            "stash clear",
            Json::Object(vec![
                ("dry_run", Json::Bool(false)),
                ("cleared", Json::Number(count as u64)),
            ]),
        )
    } else {
        stash_format::format_clear_done(count, ctx.presentation().style())
    };
    let write_res = if ctx.is_json() {
        write_stdout(ctx, &text)
    } else {
        ctx.print_human(&text)
    };
    let res = write_res
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)));
    match (res, last_op) {
        (Ok(()), _) => Ok(()),
        (Err(source), Some(op)) => Err(CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        }),
        (Err(source), None) => Err(source),
    }
}

pub(crate) fn show(args: &StashShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let prefs = LayeredPreferences::load(Some(repo.dir()))?;
    let context = resolve_diff_context(args.context, &prefs)?;
    let idx = super::open_index_read_only(&repo)?;
    let resolved = resolve_unified_stash(&repo, repo.store(), &idx, args.stash.as_deref())?;

    let include_patch = !args.stat;
    let options = DiffOptions {
        context,
        detail: if include_patch {
            DiffDetail::FullPatch
        } else {
            DiffDetail::StatsOnly
        },
        ..DiffOptions::default()
    };
    let diffs = compute_tree_diffs(
        repo.store(),
        Some(resolved.base_tree()),
        resolved.stash_tree(),
        &[],
        repo.config().name_folding(),
        options,
    )?;

    let label = resolved.display_label();
    if ctx.is_json() {
        return json::print_success_stream(ctx, "stash show", |w| {
            w.object(|obj| {
                obj.field_str("label", &label);
                obj.field_str("name", resolved.name().unwrap_or(&label));
                obj.field_str("message", resolved.message());
                obj.field_bool("legacy", matches!(resolved, ResolvedStash::Legacy(_)));
                obj.field_u64("time", resolved.created_at());
                obj.field_array("files", |arr| write_diff_files(arr, &diffs, include_patch));
                obj.field_object("summary", |summary| write_diff_summary(summary, &diffs));
            });
        });
    }

    let now_ms = SystemClock.now();
    let presentation = ctx.presentation();
    let style = presentation.style();
    let ts = format_timestamp(resolved.created_at(), presentation.time, now_ms);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}    {}",
        style.header("Stash:"),
        style.branch_badge(&label)
    );
    let _ = writeln!(
        out,
        "{}  {}",
        style.header("Created:"),
        style.timestamp(&ts)
    );
    if !resolved.message().is_empty() {
        let _ = writeln!(
            out,
            "{}  {}",
            style.header("Message:"),
            escape(resolved.message().as_bytes())
        );
    }
    out.push('\n');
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
            PatchRenderOptions {
                word_diff: false,
                syntax: style.is_enabled(),
                mode: PatchRenderMode::from_context(ctx),
            },
        );
    }
    ctx.print_paged(&out)
}

#[cfg(test)]
mod tests {
    use super::{encode_stash_description, parse_stash_description};

    #[test]
    fn stash_description_round_trips_named_and_unnamed() {
        let unnamed = encode_stash_description(None, Some("quick wip")).unwrap();
        assert_eq!(unnamed, b"quick wip");
        assert_eq!(
            parse_stash_description(&unnamed),
            (None, "quick wip".to_owned())
        );

        let named_with_msg = encode_stash_description(Some("auth-wip"), Some("refactor")).unwrap();
        assert_eq!(
            parse_stash_description(&named_with_msg),
            (Some("auth-wip".to_owned()), "refactor".to_owned())
        );

        let named_no_msg = encode_stash_description(Some("only-name"), None).unwrap();
        assert_eq!(
            parse_stash_description(&named_no_msg),
            (Some("only-name".to_owned()), String::new())
        );
    }
}
