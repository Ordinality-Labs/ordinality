//! `ord op {log, show, diff, restore}`: inspection and restoration of the Operation_Log.
//!
//! `log`, `show`, and `diff` open the repository with [`LockMode::Read`] and
//! [`OpIndex::open_read_only`], never taking a working-copy snapshot or
//! mutating `.ord/`. `restore` restores the output state of a past operation
//! by recording a new signed forward operation under [`LockMode::Write`].

use std::collections::BTreeMap;
use std::fmt::Write as _;

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::dry_run::{render_wc_diff, run_dry_run};
use super::integrate::after_snapshot;
use super::log::{
    format_time, hex_prefix, prefix, print, render_git_operation, type_name, warn_unreadable_key,
    Listing, OpsQuery, CHANGE_PREFIX, HEX_PREFIX,
};
use super::save::id_prefix;
use super::undo::{refuse_git_in_progress, working_copy_tree};
use super::{open_index_read_only, open_index_write, prepare_for_recovery, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::keys::LazySigner;
use crate::op_resolve::resolve_op_or_latest;
use crate::ops::{record, IndexedOp};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;
use crate::wc::tree::TreeCache;

/// Subcommands of `ord op`.
#[derive(Debug, Subcommand)]
pub enum OpCommand {
    /// List operations newest first.
    Log(OpLogArgs),
    /// Show metadata, created revisions, working-copy change, and branch deltas for one operation.
    Show(OpShowArgs),
    /// Compare repository state between two operations.
    Diff(OpDiffArgs),
    /// Restore the repository and working copy to a past operation's output state.
    Restore(OpRestoreArgs),
}

/// Arguments of `ord op log`.
#[derive(Debug, Args)]
pub struct OpLogArgs {
    /// Show at most this many operations.
    #[arg(short = 'n', value_name = "COUNT")]
    pub count: Option<u64>,
}

/// Arguments of `ord op show`.
#[derive(Debug, Args)]
pub struct OpShowArgs {
    /// Operation to inspect (`Op_ID` hex prefix, optional `<alg>:` prefix, or `@` for latest).
    #[arg(value_name = "OP")]
    pub op: String,
    /// Show working-copy paths changed by this operation.
    #[arg(long)]
    pub stat: bool,
}

/// Arguments of `ord op diff`.
#[derive(Debug, Args)]
pub struct OpDiffArgs {
    /// Starting operation (`Op_ID` prefix or `@`).
    #[arg(long, value_name = "OP1")]
    pub from: String,
    /// Ending operation (`Op_ID` prefix or `@`; defaults to `@`).
    #[arg(long, value_name = "OP2")]
    pub to: Option<String>,
    /// Show working-copy paths changed between the two operations.
    #[arg(long)]
    pub stat: bool,
}

/// Arguments of `ord op restore`.
#[derive(Debug, Args)]
pub struct OpRestoreArgs {
    /// Operation to restore (`Op_ID` hex prefix, optional `<alg>:` prefix, or `@` for latest).
    #[arg(value_name = "OP")]
    pub op: String,
    /// Show what restoring this operation would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Allow restore during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
}

/// Dispatches an `ord op` subcommand.
pub fn op(command: &OpCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        OpCommand::Log(args) => op_log(args, ctx),
        OpCommand::Show(args) => op_show(args, ctx),
        OpCommand::Diff(args) => op_diff(args, ctx),
        OpCommand::Restore(args) => op_restore(args, ctx),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BranchDeltaKind {
    Added,
    Moved,
    Deleted,
}

impl BranchDeltaKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Moved => "moved",
            Self::Deleted => "deleted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BranchDelta {
    name: Vec<u8>,
    kind: BranchDeltaKind,
    before: Option<ObjectId>,
    after: Option<ObjectId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathStatus {
    Added,
    Modified,
    Deleted,
}

impl PathStatus {
    fn code(self) -> char {
        match self {
            Self::Added => 'A',
            Self::Modified => 'M',
            Self::Deleted => 'D',
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PathChange {
    status: PathStatus,
    path: Vec<u8>,
}

fn op_log(args: &OpLogArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let mut listing = Listing::open(&repo, &idx, warn_unreadable_key)?;
    let limit = args
        .count
        .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));

    if ctx.json() {
        let mut items = Vec::new();
        for op in idx.ops().iter().rev().take(limit) {
            items.push(op_metadata_json(&mut listing, op)?);
        }
        return print(&json::success(
            "op log",
            Json::Object(vec![("operations", Json::Array(items))]),
        ));
    }

    let text = listing.operations(&OpsQuery {
        limit,
        op_type: None,
        author: None,
        since_ms: None,
        until_ms: None,
        reverse: false,
    })?;
    print(&text)
}

fn op_show(args: &OpShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let mut listing = Listing::open(&repo, &idx, warn_unreadable_key)?;

    let target = resolve_op_or_latest(&idx, &args.op)?;
    let before_view = match &target.input_view {
        Some(id) => Some(load_view(repo.store(), id)?),
        None => None,
    };
    let after_view = load_view(repo.store(), &target.output_view)?;

    let before_wc = before_view.as_ref().map(|v| v.working_copy.clone());
    let after_wc = after_view.working_copy.clone();
    let wc_changed = before_wc.as_ref() != Some(&after_wc);
    let branches = diff_branches(before_view.as_ref(), &after_view);
    let stat = if args.stat {
        Some(diff_working_copy_paths(
            repo.store(),
            &listing,
            before_view.as_ref(),
            &after_view,
        )?)
    } else {
        None
    };

    if ctx.json() {
        let mut created_json = Vec::with_capacity(target.created.len());
        for rev_id in &target.created {
            let change = listing.change(rev_id)?;
            created_json.push(Json::Object(vec![
                ("change_id", Json::text(change.id.render())),
                ("revision", Json::text(rev_id.render())),
                ("description", Json::text(escape(&change.description))),
            ]));
        }

        let mut fields = op_metadata_fields(&mut listing, &target)?;
        fields.push(("created_revisions", Json::Array(created_json)));
        fields.push((
            "working_copy",
            Json::Object(vec![
                (
                    "before",
                    Json::opt_text(before_wc.as_ref().map(ObjectId::render)),
                ),
                ("after", Json::text(after_wc.render())),
                ("changed", Json::Bool(wc_changed)),
            ]),
        ));
        fields.push(("branches", branch_deltas_json(&branches)));
        if let Some(paths) = &stat {
            fields.push(("stat", path_changes_json(paths)));
        }
        return print(&json::success("op show", Json::Object(fields)));
    }

    let time = listing.time(&target);
    let signer = listing.signer(&target);
    let git_summary = listing
        .git_operation_info(&target)?
        .map(|info| render_git_operation(target.op_type, info));

    let mut out = String::new();
    let _ = writeln!(out, "op:           {}", target.op_id.render());
    let _ = writeln!(out, "time:         {}", format_time(time));
    let _ = writeln!(out, "type:         {}", type_name(target.op_type));
    let _ = writeln!(out, "signer:       {signer}");
    let _ = writeln!(
        out,
        "undone:       {}",
        if target.undone { "yes" } else { "no" }
    );
    if let Some(second) = &target.second_input {
        let label = match target.op_type {
            op_type::UNDO | op_type::UNDO_SELECTIVE => "undo target:",
            op_type::OP_RESTORE => "restored op:",
            op_type::UNDO_RUN | op_type::RUN_CLOSED => "run start:  ",
            _ => "target:     ",
        };
        let _ = writeln!(out, "{label}  {}", second.render());
    }
    if let Some(summary) = git_summary {
        let _ = writeln!(out, "git sync:     {summary}");
    }

    if target.created.is_empty() {
        let _ = writeln!(out, "created:      (none)");
    } else {
        let _ = writeln!(out, "created ({}):", target.created.len());
        for rev_id in &target.created {
            let change = listing.change(rev_id)?;
            let mut line = format!(
                "  {} {}",
                prefix(&change.id.render(), CHANGE_PREFIX),
                hex_prefix(rev_id.digest(), HEX_PREFIX),
            );
            if !change.description.is_empty() {
                line.push_str("  ");
                line.push_str(&escape(&change.description));
            }
            let _ = writeln!(out, "{line}");
        }
    }

    write_working_copy_delta(&mut out, &listing, before_wc.as_ref(), &after_wc)?;
    write_branch_deltas(&mut out, &branches);
    if let Some(paths) = &stat {
        write_path_changes(&mut out, paths);
    }

    print(&out)
}

fn op_diff(args: &OpDiffArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let mut listing = Listing::open(&repo, &idx, warn_unreadable_key)?;

    let from_op = resolve_op_or_latest(&idx, &args.from)?;
    let to_spec = args.to.as_deref().unwrap_or("@");
    let to_op = resolve_op_or_latest(&idx, to_spec)?;

    let from_view = load_view(repo.store(), &from_op.output_view)?;
    let to_view = load_view(repo.store(), &to_op.output_view)?;

    let wc_changed = from_view.working_copy != to_view.working_copy;
    let branches = diff_branches(Some(&from_view), &to_view);
    let stat = if args.stat {
        Some(diff_working_copy_paths(
            repo.store(),
            &listing,
            Some(&from_view),
            &to_view,
        )?)
    } else {
        None
    };

    if ctx.json() {
        let mut fields = vec![
            ("from", op_metadata_json(&mut listing, &from_op)?),
            ("to", op_metadata_json(&mut listing, &to_op)?),
            (
                "working_copy",
                Json::Object(vec![
                    ("before", Json::text(from_view.working_copy.render())),
                    ("after", Json::text(to_view.working_copy.render())),
                    ("changed", Json::Bool(wc_changed)),
                ]),
            ),
            ("branches", branch_deltas_json(&branches)),
        ];
        if let Some(paths) = &stat {
            fields.push(("stat", path_changes_json(paths)));
        }
        return print(&json::success("op diff", Json::Object(fields)));
    }

    let from_time = listing.time(&from_op);
    let to_time = listing.time(&to_op);

    let mut out = String::new();
    let _ = writeln!(
        out,
        "from:         {} ({}, {})",
        from_op.op_id.render(),
        format_time(from_time),
        type_name(from_op.op_type),
    );
    let _ = writeln!(
        out,
        "to:           {} ({}, {})",
        to_op.op_id.render(),
        format_time(to_time),
        type_name(to_op.op_type),
    );
    write_working_copy_delta(
        &mut out,
        &listing,
        Some(&from_view.working_copy),
        &to_view.working_copy,
    )?;
    write_branch_deltas(&mut out, &branches);
    if let Some(paths) = &stat {
        write_path_changes(&mut out, paths);
    }

    print(&out)
}

fn op_restore(args: &OpRestoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return op_restore_dry_run(args, ctx);
    }
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;

    let (report, _) = prepare_for_recovery(&repo, &mut idx, &signer, &key_store, &[])?;
    for warning in &report.warnings {
        eprintln!("ord: warning: {warning}");
    }

    let (target, view, from, to) = (|| -> Result<_, CliError> {
        let target = resolve_op_or_latest(&idx, &args.op)?;
        let view = load_view(repo.store(), &target.output_view)?;
        let current = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "op restore needs the init operation first",
            ))?;
        let current_view = load_view(repo.store(), &current)?;
        let from = working_copy_tree(repo.store(), &current_view)?;
        let to = working_copy_tree(repo.store(), &view)?;
        checkout::begin(&repo, &from, &to)?;
        Ok((target, view, from, to))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        signer
            .resolve()
            .map_err(|error| after_snapshot(report.op.as_ref(), error))?,
        op_type::OP_RESTORE,
        &view,
        &[],
        Some(&target.op_id),
    )
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    checkout::checkout(&repo, &mut idx, &signer, &from, &to)
        .and_then(|_| super::finish(&repo, &mut idx, &signer))
        .and_then(|()| {
            if ctx.json() {
                print(&json::success(
                    "op restore",
                    Json::Object(vec![
                        ("op_id", Json::text(op.render())),
                        ("target_op_id", Json::text(target.op_id.render())),
                        ("target_op_type", Json::text(type_name(target.op_type))),
                        ("working_copy", Json::text(view.working_copy.render())),
                        ("dry_run", Json::Bool(false)),
                    ]),
                ))
            } else {
                print(&format!(
                    "restored operation {} ({}) as {}\n",
                    id_prefix(&target.op_id),
                    type_name(target.op_type),
                    id_prefix(&op),
                ))
            }
        })
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn op_restore_dry_run(args: &OpRestoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord op restore", |state| {
        let target = resolve_op_or_latest(state.idx, &args.op)?;
        let target_view = load_view(state.overlay, &target.output_view)?;
        let current_view = state.effective_view()?;
        let from = working_copy_tree(state.overlay, &current_view)?;
        let to = working_copy_tree(state.overlay, &target_view)?;
        let branches = diff_branches(Some(&current_view), &target_view);

        if ctx.json() {
            let wc_diff = render_wc_diff(state.overlay, &from, &to)?;
            return print(&json::success(
                "op restore",
                Json::Object(vec![
                    ("target_op_id", Json::text(target.op_id.render())),
                    ("target_op_type", Json::text(type_name(target.op_type))),
                    (
                        "working_copy",
                        Json::text(target_view.working_copy.render()),
                    ),
                    ("branches", branch_deltas_json(&branches)),
                    ("wc_diff", Json::text(wc_diff)),
                    ("dry_run", Json::Bool(true)),
                ]),
            ));
        }

        let mut out = String::new();
        let _ = writeln!(
            out,
            "would restore operation {} ({})",
            id_prefix(&target.op_id),
            type_name(target.op_type),
        );
        out.push_str(&render_wc_diff(state.overlay, &from, &to)?);
        write_branch_deltas(&mut out, &branches);
        print(&out)
    })
}

fn load_view(store: &dyn ObjectStore, id: &ObjectId) -> Result<View, CliError> {
    let bytes = store.get(id)?;
    View::decode(&bytes)
        .map_err(KernelError::from)
        .map_err(CliError::from)
}

fn diff_branches(before: Option<&View>, after: &View) -> Vec<BranchDelta> {
    let before_map: BTreeMap<&[u8], &ObjectId> = before.map_or_else(BTreeMap::new, |view| {
        view.branches()
            .iter()
            .map(|(name, id)| (name.as_slice(), id))
            .collect()
    });
    let after_map: BTreeMap<&[u8], &ObjectId> = after
        .branches()
        .iter()
        .map(|(name, id)| (name.as_slice(), id))
        .collect();

    let mut deltas = Vec::new();
    for (&name, &after_id) in &after_map {
        match before_map.get(name) {
            None => deltas.push(BranchDelta {
                name: name.to_vec(),
                kind: BranchDeltaKind::Added,
                before: None,
                after: Some(after_id.clone()),
            }),
            Some(&before_id) if before_id != after_id => deltas.push(BranchDelta {
                name: name.to_vec(),
                kind: BranchDeltaKind::Moved,
                before: Some(before_id.clone()),
                after: Some(after_id.clone()),
            }),
            Some(_) => {}
        }
    }
    for (&name, &before_id) in &before_map {
        if !after_map.contains_key(name) {
            deltas.push(BranchDelta {
                name: name.to_vec(),
                kind: BranchDeltaKind::Deleted,
                before: Some(before_id.clone()),
                after: None,
            });
        }
    }
    deltas.sort_by(|a, b| a.name.cmp(&b.name));
    deltas
}

fn diff_working_copy_paths(
    store: &dyn ObjectStore,
    listing: &Listing<'_>,
    before_view: Option<&View>,
    after_view: &View,
) -> Result<Vec<PathChange>, CliError> {
    let after_change = listing.change(&after_view.working_copy)?;
    let mut cache = TreeCache::new(store);
    let diff = match before_view {
        Some(before) => {
            let before_change = listing.change(&before.working_copy)?;
            cache.diff_trees(&before_change.tree, &after_change.tree)?
        }
        None => cache.diff_from_empty(&after_change.tree)?,
    };
    let mut out = Vec::with_capacity(diff.len());
    for (path, entry) in diff {
        let status = match (&entry.old, &entry.new) {
            (None, Some(_)) => PathStatus::Added,
            (Some(_), Some(_)) => PathStatus::Modified,
            (Some(_), None) => PathStatus::Deleted,
            (None, None) => continue,
        };
        out.push(PathChange { status, path });
    }
    Ok(out)
}

fn format_short_rev(listing: &Listing<'_>, id: &ObjectId) -> Result<String, CliError> {
    let change = listing.change(id)?;
    Ok(format!(
        "{} {}",
        prefix(&change.id.render(), CHANGE_PREFIX),
        hex_prefix(id.digest(), HEX_PREFIX),
    ))
}

fn write_working_copy_delta(
    out: &mut String,
    listing: &Listing<'_>,
    before: Option<&ObjectId>,
    after: &ObjectId,
) -> Result<(), CliError> {
    let after_label = format_short_rev(listing, after)?;
    match before {
        None => {
            let _ = writeln!(out, "working copy: (none) -> {after_label}");
        }
        Some(prev) if prev == after => {
            let _ = writeln!(out, "working copy: unchanged ({after_label})");
        }
        Some(prev) => {
            let before_label = format_short_rev(listing, prev)?;
            let _ = writeln!(out, "working copy: {before_label} -> {after_label}");
        }
    }
    Ok(())
}

fn write_branch_deltas(out: &mut String, deltas: &[BranchDelta]) {
    if deltas.is_empty() {
        let _ = writeln!(out, "branches:     (no changes)");
        return;
    }
    let _ = writeln!(out, "branches ({}):", deltas.len());
    for delta in deltas {
        let name = escape(&delta.name);
        match delta.kind {
            BranchDeltaKind::Added => {
                if let Some(after) = &delta.after {
                    let _ = writeln!(
                        out,
                        "  added   {name} -> {}",
                        hex_prefix(after.digest(), HEX_PREFIX),
                    );
                }
            }
            BranchDeltaKind::Moved => {
                if let (Some(before), Some(after)) = (&delta.before, &delta.after) {
                    let _ = writeln!(
                        out,
                        "  moved   {name}: {} -> {}",
                        hex_prefix(before.digest(), HEX_PREFIX),
                        hex_prefix(after.digest(), HEX_PREFIX),
                    );
                }
            }
            BranchDeltaKind::Deleted => {
                if let Some(before) = &delta.before {
                    let _ = writeln!(
                        out,
                        "  deleted {name} (was {})",
                        hex_prefix(before.digest(), HEX_PREFIX),
                    );
                }
            }
        }
    }
}

fn write_path_changes(out: &mut String, changes: &[PathChange]) {
    if changes.is_empty() {
        let _ = writeln!(out, "changed paths: (none)");
        return;
    }
    let _ = writeln!(out, "changed paths ({}):", changes.len());
    for item in changes {
        let _ = writeln!(out, "  {} {}", item.status.code(), escape(&item.path));
    }
}

fn op_metadata_json(listing: &mut Listing<'_>, op: &IndexedOp) -> Result<Json, CliError> {
    Ok(Json::Object(op_metadata_fields(listing, op)?))
}

fn op_metadata_fields(
    listing: &mut Listing<'_>,
    op: &IndexedOp,
) -> Result<Vec<(&'static str, Json)>, CliError> {
    let time = listing.time(op);
    let signer = listing.signer(op);
    let workload = op
        .run
        .as_deref()
        .and_then(|run| listing.workload(op, run))
        .map(|w| escape(&w));
    let git_sync = listing
        .git_operation_info(op)?
        .map(|info| {
            Json::Object(vec![
                (
                    "commits",
                    Json::Number(u64::try_from(info.commits).unwrap_or(u64::MAX)),
                ),
                (
                    "refs_since_previous_sync",
                    Json::Array(
                        info.refs_since_previous_sync
                            .iter()
                            .map(|r| Json::text(escape(r)))
                            .collect(),
                    ),
                ),
            ])
        })
        .unwrap_or(Json::Null);

    Ok(vec![
        ("op_id", Json::text(op.op_id.render())),
        (
            "position",
            Json::Number(u64::try_from(op.position).unwrap_or(u64::MAX)),
        ),
        ("time", Json::Number(time)),
        ("timestamp", Json::text(format_time(time))),
        ("op_type", Json::text(type_name(op.op_type))),
        ("signer", Json::text(signer)),
        (
            "signer_key_id",
            Json::text(hex::encode(op.signer.as_bytes())),
        ),
        (
            "agent_run",
            Json::opt_text(op.run.as_deref().map(hex::encode)),
        ),
        ("workload", Json::opt_text(workload)),
        (
            "input_view",
            Json::opt_text(op.input_view.as_ref().map(ObjectId::render)),
        ),
        ("output_view", Json::text(op.output_view.render())),
        (
            "second_input",
            Json::opt_text(op.second_input.as_ref().map(ObjectId::render)),
        ),
        (
            "created",
            Json::Array(
                op.created
                    .iter()
                    .map(|id| Json::text(id.render()))
                    .collect(),
            ),
        ),
        ("undone", Json::Bool(op.undone)),
        ("git_sync", git_sync),
    ])
}

fn branch_deltas_json(deltas: &[BranchDelta]) -> Json {
    Json::Array(
        deltas
            .iter()
            .map(|d| {
                Json::Object(vec![
                    ("name", Json::text(escape(&d.name))),
                    ("status", Json::text(d.kind.as_str())),
                    (
                        "before",
                        Json::opt_text(d.before.as_ref().map(ObjectId::render)),
                    ),
                    (
                        "after",
                        Json::opt_text(d.after.as_ref().map(ObjectId::render)),
                    ),
                ])
            })
            .collect(),
    )
}

fn path_changes_json(changes: &[PathChange]) -> Json {
    Json::Array(
        changes
            .iter()
            .map(|c| {
                Json::Object(vec![
                    ("status", Json::text(c.status.as_str())),
                    ("path", Json::text(escape(&c.path))),
                ])
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::hash::HashAlgorithm;

    use super::*;

    fn oid(label: &[u8]) -> ObjectId {
        ObjectId::of_encoded(HashAlgorithm::Sha384, label)
    }

    #[test]
    fn diff_branches_detects_added_moved_and_deleted() {
        let wc = oid(b"wc");
        let r1 = oid(b"r1");
        let r2 = oid(b"r2");
        let r3 = oid(b"r3");

        let before = View::new(
            wc.clone(),
            vec![
                (b"keep".to_vec(), r1.clone()),
                (b"move".to_vec(), r1.clone()),
                (b"drop".to_vec(), r2.clone()),
            ],
        )
        .unwrap();
        let after = View::new(
            wc,
            vec![
                (b"add".to_vec(), r3.clone()),
                (b"keep".to_vec(), r1.clone()),
                (b"move".to_vec(), r2.clone()),
            ],
        )
        .unwrap();

        let deltas = diff_branches(Some(&before), &after);
        assert_eq!(
            deltas,
            vec![
                BranchDelta {
                    name: b"add".to_vec(),
                    kind: BranchDeltaKind::Added,
                    before: None,
                    after: Some(r3),
                },
                BranchDelta {
                    name: b"drop".to_vec(),
                    kind: BranchDeltaKind::Deleted,
                    before: Some(r2.clone()),
                    after: None,
                },
                BranchDelta {
                    name: b"move".to_vec(),
                    kind: BranchDeltaKind::Moved,
                    before: Some(r1),
                    after: Some(r2),
                },
            ]
        );
    }

    #[test]
    fn diff_branches_from_empty_reports_all_as_added() {
        let wc = oid(b"wc");
        let r1 = oid(b"r1");
        let after = View::new(wc, vec![(b"main".to_vec(), r1.clone())]).unwrap();

        let deltas = diff_branches(None, &after);
        assert_eq!(
            deltas,
            vec![BranchDelta {
                name: b"main".to_vec(),
                kind: BranchDeltaKind::Added,
                before: None,
                after: Some(r1),
            }]
        );
    }
}
