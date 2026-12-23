//! `ord stash {push, list, show, apply, pop, drop}`: local signed stash stack
//! stored in `View` (`pqvcs/view/v3`) with 3-way structural tree merge on
//! reapply.

use std::fmt::Write as _;
use std::rc::Rc;

use clap::{Args, Subcommand};
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::dry_run::{render_dry_run_preview, render_wc_diff, run_dry_run};
use super::file_diff::{diff_text_lines, DEFAULT_CONTEXT_LINES};
use super::integrate::load_change;
use super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json::{self, Json};
use crate::keys::LazySigner;
use crate::ops::record;
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;
use crate::wc::merge::is_utf8_text;
use crate::wc::state::Entry;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

/// Subcommands of `ord stash`.
#[derive(Debug, Subcommand)]
pub enum StashCommand {
    /// Save dirty working-copy edits onto the stash stack and reset to `@-`.
    Push(StashPushArgs),
    /// List stashes in the current view without mutating the repository.
    List(StashListArgs),
    /// Show metadata and file diffs for a stash without mutating the repository.
    Show(StashShowArgs),
    /// Reapply a stash onto the working copy via 3-way merge, keeping the stash entry.
    Apply(StashApplyArgs),
    /// Reapply a stash onto the working copy via 3-way merge and drop it if clean.
    Pop(StashPopArgs),
    /// Remove a stash entry from the stash stack.
    Drop(StashDropArgs),
}

/// Arguments of `ord stash push`.
#[derive(Debug, Args)]
pub struct StashPushArgs {
    /// Optional description for the stashed change.
    #[arg(short = 'm', long = "message", value_name = "MESSAGE")]
    pub message: Option<String>,
    /// Show what stash push would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Allow stashing during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
}

/// Arguments of `ord stash list`.
#[derive(Debug, Args)]
pub struct StashListArgs {
    /// Emit machine-readable JSON (`ordinality.cli.v1`).
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord stash show`.
#[derive(Debug, Args)]
pub struct StashShowArgs {
    /// Zero-based stash index (defaults to 0, the most recent stash).
    #[arg(value_name = "INDEX")]
    pub index: Option<usize>,
    /// Emit machine-readable JSON (`ordinality.cli.v1`).
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord stash apply`.
#[derive(Debug, Args)]
pub struct StashApplyArgs {
    /// Zero-based stash index (defaults to 0, the most recent stash).
    #[arg(value_name = "INDEX")]
    pub index: Option<usize>,
    /// Show what stash apply would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Allow applying a stash during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
}

/// Arguments of `ord stash pop`.
#[derive(Debug, Args)]
pub struct StashPopArgs {
    /// Zero-based stash index (defaults to 0, the most recent stash).
    #[arg(value_name = "INDEX")]
    pub index: Option<usize>,
    /// Show what stash pop would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Allow popping a stash during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
}

/// Arguments of `ord stash drop`.
#[derive(Debug, Args)]
pub struct StashDropArgs {
    /// Zero-based stash index (defaults to 0, the most recent stash).
    #[arg(value_name = "INDEX")]
    pub index: Option<usize>,
    /// Show what stash drop would remove without modifying the repository.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Allow dropping a stash during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
}

/// Dispatches an `ord stash` subcommand.
pub fn stash(command: &StashCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        StashCommand::Push(args) => push(args, ctx),
        StashCommand::List(args) => list(args, ctx),
        StashCommand::Show(args) => show(args, ctx),
        StashCommand::Apply(args) => apply_or_pop(
            args.index.unwrap_or(0),
            false,
            args.dry_run,
            args.force,
            ctx,
        ),
        StashCommand::Pop(args) => {
            apply_or_pop(args.index.unwrap_or(0), true, args.dry_run, args.force, ctx)
        }
        StashCommand::Drop(args) => drop_stash(args, ctx),
    }
}

fn empty_tree_id(alg: HashAlgorithm) -> Result<ObjectId, CliError> {
    let encoded = Tree::empty().encode()?;
    Ok(ObjectId::of_encoded(alg, &encoded))
}

/// Returns the base tree ID of `change` (its first parent's tree, or an empty
/// tree stored in `store` if the change has no parents).
fn base_tree_id_writable(store: &dyn ObjectStore, change: &Change) -> Result<ObjectId, CliError> {
    if let Some(parent_id) = change.parents.first() {
        Ok(load_change(store, parent_id)?.tree)
    } else {
        Ok(store.put(&Tree::empty().encode()?)?)
    }
}

/// Returns the base tree ID of `change` for read-only inspection, inserting an
/// in-memory empty tree into `cache` if the change has no parents.
fn base_tree_id_readonly(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    cache: &mut TreeCache<'_>,
    change: &Change,
) -> Result<ObjectId, CliError> {
    if let Some(parent_id) = change.parents.first() {
        Ok(load_change(store, parent_id)?.tree)
    } else {
        let id = empty_tree_id(alg)?;
        cache.insert(id.clone(), Rc::new(Tree::empty()));
        Ok(id)
    }
}

fn select_stash(view: &View, index: usize) -> Result<ObjectId, CliError> {
    let stashes = view.stashes();
    if stashes.is_empty() {
        return Err(CliError::Stash("no stashes found".to_owned()));
    }
    stashes.get(index).cloned().ok_or_else(|| {
        CliError::Stash(format!(
            "stash index {index} out of range (repository has {} {})",
            stashes.len(),
            if stashes.len() == 1 {
                "stash"
            } else {
                "stashes"
            },
        ))
    })
}

fn format_stash_summary(index: usize, rev: &ObjectId, change: &Change) -> String {
    let mut line = format!(
        "stash@{{{index}}}  {} {}",
        prefix(&change.id.render(), CHANGE_PREFIX),
        hex_prefix(rev.digest(), HEX_PREFIX),
    );
    if !change.description.is_empty() {
        line.push_str("  ");
        line.push_str(&escape(&change.description));
    }
    line
}

fn push(args: &StashPushArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return push_dry_run(args, ctx);
    }
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    let (report, _) = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "stash requires the init operation first",
        ))?;
    let view = load_view(repo.store(), &view_id)?;
    let current = load_change(repo.store(), &view.working_copy)?;
    let base_tree = base_tree_id_writable(repo.store(), &current)?;

    if current.tree == base_tree {
        return write_stdout("nothing to stash\n");
    }

    let now = SystemClock.now();
    let description = args
        .message
        .as_deref()
        .map(|m| m.as_bytes().to_vec())
        .unwrap_or_else(|| current.description.clone());
    let stash_change = Change {
        id: ChangeId::random()?,
        parents: current.parents.clone(),
        predecessors: Vec::new(),
        tree: current.tree.clone(),
        description,
        time: now,
    };
    let stash_id = repo.store().put(&stash_change.encode()?)?;

    let restored_change = Change {
        id: current.id,
        parents: current.parents.clone(),
        predecessors: vec![view.working_copy.clone()],
        tree: base_tree.clone(),
        description: current.description.clone(),
        time: now,
    };
    let restored_id = repo.store().put(&restored_change.encode()?)?;

    let mut next_stashes = Vec::with_capacity(view.stashes().len().saturating_add(1));
    next_stashes.push(stash_id.clone());
    next_stashes.extend_from_slice(view.stashes());

    let next_view = View::new_with_tags_and_stashes(
        restored_id.clone(),
        view.branches().to_vec(),
        view.tags().to_vec(),
        next_stashes,
    )?;

    checkout::begin(&repo, &current.tree, &base_tree)?;
    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::STASH,
        &next_view,
        &[stash_id.clone(), restored_id],
        None,
    )?;
    if let Err(source) = checkout::checkout(&repo, &mut idx, &signer, &current.tree, &base_tree) {
        return Err(CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        });
    }

    let text = format!(
        "stashed {}\n",
        format_stash_summary(0, &stash_id, &stash_change)
    );
    write_stdout(&text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn push_dry_run(args: &StashPushArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord stash push", |state| {
        let view = state.effective_view()?;
        let current = load_change(state.overlay, &view.working_copy)?;
        let base_tree = base_tree_id_writable(state.overlay, &current)?;
        if current.tree == base_tree {
            return write_stdout("nothing to stash\n");
        }
        let header = match &args.message {
            Some(msg) if !msg.is_empty() => format!(
                "would stash working-copy changes as stash@{{0}} ({})",
                escape(msg.as_bytes())
            ),
            _ => "would stash working-copy changes as stash@{0}".to_owned(),
        };
        let preview = render_dry_run_preview(state.overlay, &header, &current.tree, &base_tree)?;
        write_stdout(&preview)
    })
}

fn list(args: &StashListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let view = match idx.current_view() {
        Some(view_id) => Some(load_view(repo.store(), view_id)?),
        None => None,
    };

    if args.json {
        let mut items = Vec::new();
        if let Some(view) = &view {
            for (index, rev) in view.stashes().iter().enumerate() {
                let change = load_change(repo.store(), rev)?;
                items.push(Json::Object(vec![
                    ("index", Json::Number(u64::try_from(index).unwrap_or(0))),
                    ("change_id", Json::text(change.id.render())),
                    ("revision", Json::text(rev.render())),
                    (
                        "parent",
                        Json::opt_text(change.parents.first().map(ObjectId::render)),
                    ),
                    ("description", Json::text(escape(&change.description))),
                    ("time_ms", Json::Number(change.time)),
                ]));
            }
        }
        let body = json::success(
            "stash list",
            Json::Object(vec![("stashes", Json::Array(items))]),
        );
        return write_stdout(&body);
    }

    let mut out = String::new();
    if let Some(view) = &view {
        for (index, rev) in view.stashes().iter().enumerate() {
            let change = load_change(repo.store(), rev)?;
            let _ = writeln!(out, "{}", format_stash_summary(index, rev, &change));
        }
    }
    write_stdout(&out)
}

struct ShowFileDiff {
    path: Vec<u8>,
    status: &'static str,
    code: char,
    insertions: usize,
    deletions: usize,
    binary: bool,
    diff: String,
}

fn read_entry_text_bytes(
    store: &dyn ObjectStore,
    entry: Option<&Entry>,
) -> Result<Option<Vec<u8>>, CliError> {
    let Some(entry) = entry else {
        return Ok(Some(Vec::new()));
    };
    match entry.kind {
        EntryKind::File | EntryKind::Executable | EntryKind::Symlink => {
            let bytes = read_file(store, &entry.target)?;
            if is_utf8_text(&bytes) {
                Ok(Some(bytes))
            } else {
                Ok(None)
            }
        }
        EntryKind::Directory | EntryKind::Conflict | EntryKind::Submodule => Ok(None),
    }
}

fn show(args: &StashShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "stash requires the init operation first",
        ))?;
    let view = load_view(repo.store(), &view_id)?;
    let index = args.index.unwrap_or(0);
    let stash_rev = select_stash(&view, index)?;
    let stash_change = load_change(repo.store(), &stash_rev)?;

    let mut cache = TreeCache::new(repo.store());
    let base_tree =
        base_tree_id_readonly(repo.store(), repo.config().hash, &mut cache, &stash_change)?;
    let diff_map = cache.diff_trees(&base_tree, &stash_change.tree)?;

    let mut files = Vec::with_capacity(diff_map.len());
    for (path, change) in diff_map {
        let (status, code) = match (&change.old, &change.new) {
            (None, Some(new)) if new.kind == EntryKind::Conflict => ("conflicted", 'C'),
            (Some(_), Some(new)) if new.kind == EntryKind::Conflict => ("conflicted", 'C'),
            (None, Some(_)) => ("added", 'A'),
            (Some(_), None) => ("deleted", 'D'),
            (Some(_), Some(_)) => ("modified", 'M'),
            (None, None) => continue,
        };
        let old_text = read_entry_text_bytes(repo.store(), change.old.as_ref())?;
        let new_text = read_entry_text_bytes(repo.store(), change.new.as_ref())?;
        let (insertions, deletions, binary, diff) = match (old_text, new_text) {
            (Some(before), Some(after)) => {
                let d = diff_text_lines(&before, &after, DEFAULT_CONTEXT_LINES);
                (d.insertions, d.deletions, false, d.hunks)
            }
            _ => (0, 0, true, String::new()),
        };
        files.push(ShowFileDiff {
            path,
            status,
            code,
            insertions,
            deletions,
            binary,
            diff,
        });
    }

    if args.json {
        let files_json: Vec<Json> = files
            .iter()
            .map(|f| {
                Json::Object(vec![
                    ("path", Json::text(escape(&f.path))),
                    ("status", Json::text(f.status)),
                    (
                        "insertions",
                        Json::Number(u64::try_from(f.insertions).unwrap_or(0)),
                    ),
                    (
                        "deletions",
                        Json::Number(u64::try_from(f.deletions).unwrap_or(0)),
                    ),
                    ("binary", Json::Bool(f.binary)),
                    ("diff", Json::text(f.diff.clone())),
                ])
            })
            .collect();
        let body = json::success(
            "stash show",
            Json::Object(vec![
                ("index", Json::Number(u64::try_from(index).unwrap_or(0))),
                ("change_id", Json::text(stash_change.id.render())),
                ("revision", Json::text(stash_rev.render())),
                (
                    "parent",
                    Json::opt_text(stash_change.parents.first().map(ObjectId::render)),
                ),
                ("description", Json::text(escape(&stash_change.description))),
                ("time_ms", Json::Number(stash_change.time)),
                ("files", Json::Array(files_json)),
            ]),
        );
        return write_stdout(&body);
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        format_stash_summary(index, &stash_rev, &stash_change)
    );
    for file in &files {
        let _ = writeln!(out, "{} {}", file.code, escape(&file.path));
        if file.binary {
            let _ = writeln!(out, "  (binary or non-text entry)");
        } else if !file.diff.is_empty() {
            out.push_str(&file.diff);
        }
    }
    write_stdout(&out)
}

fn apply_or_pop(
    index: usize,
    drop_after: bool,
    dry_run: bool,
    force: bool,
    ctx: &RunContext,
) -> Result<(), CliError> {
    if dry_run {
        return apply_or_pop_dry_run(index, drop_after, force, ctx);
    }

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    let (report, _) = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "stash requires the init operation first",
        ))?;
    let view = load_view(repo.store(), &view_id)?;
    let stash_rev = select_stash(&view, index)?;
    let stash_change = load_change(repo.store(), &stash_rev)?;
    let stash_parent_tree = base_tree_id_writable(repo.store(), &stash_change)?;
    let current_wc = load_change(repo.store(), &view.working_copy)?;

    let merged = tree_merge::merge_trees(
        repo.store(),
        repo.config().hash,
        &stash_parent_tree,
        &current_wc.tree,
        &stash_change.tree,
        ConflictOrigin::Stash,
    )?;

    let has_conflicts = !merged.conflicts.is_empty();
    let will_drop = drop_after && !has_conflicts;
    let tree_changed = merged.tree != current_wc.tree;

    if !tree_changed && !will_drop {
        let text = if has_conflicts {
            format!(
                "applied stash@{{{index}}} with {} {} (stash entry kept)\n",
                merged.conflicts.len(),
                if merged.conflicts.len() == 1 {
                    "conflict"
                } else {
                    "conflicts"
                },
            )
        } else {
            format!("stash@{{{index}}} already matches the working copy\n")
        };
        return write_stdout(&text);
    }

    let mut next_stashes = view.stashes().to_vec();
    if will_drop {
        next_stashes.remove(index);
    }

    let (next_wc_id, created) = if tree_changed {
        let next_wc_change = Change {
            id: current_wc.id,
            parents: current_wc.parents.clone(),
            predecessors: vec![view.working_copy.clone()],
            tree: merged.tree.clone(),
            description: current_wc.description.clone(),
            time: SystemClock.now(),
        };
        let id = repo.store().put(&next_wc_change.encode()?)?;
        (id.clone(), vec![id])
    } else {
        (view.working_copy.clone(), Vec::new())
    };

    let next_view = View::new_with_tags_and_stashes(
        next_wc_id,
        view.branches().to_vec(),
        view.tags().to_vec(),
        next_stashes,
    )?;

    if tree_changed {
        checkout::begin(&repo, &current_wc.tree, &merged.tree)?;
    }
    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::STASH,
        &next_view,
        &created,
        None,
    )?;
    if tree_changed {
        if let Err(source) =
            checkout::checkout(&repo, &mut idx, &signer, &current_wc.tree, &merged.tree)
        {
            return Err(CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
        }
    }

    let mut out = String::new();
    if will_drop {
        let _ = writeln!(
            out,
            "popped {}",
            format_stash_summary(index, &stash_rev, &stash_change)
        );
    } else if has_conflicts {
        let kept_note = if drop_after {
            " (stash entry kept due to conflicts)"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "applied {} with {} {}{kept_note}",
            format_stash_summary(index, &stash_rev, &stash_change),
            merged.conflicts.len(),
            if merged.conflicts.len() == 1 {
                "conflict"
            } else {
                "conflicts"
            },
        );
        for path in &merged.conflicts {
            let _ = writeln!(out, "conflict {}", escape(path));
        }
    } else {
        let _ = writeln!(
            out,
            "applied {}",
            format_stash_summary(index, &stash_rev, &stash_change)
        );
    }

    write_stdout(&out)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn apply_or_pop_dry_run(
    index: usize,
    drop_after: bool,
    force: bool,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let cmd = if drop_after {
        "ord stash pop"
    } else {
        "ord stash apply"
    };
    run_dry_run(ctx, force, cmd, |state| {
        let view = state.effective_view()?;
        let stash_rev = select_stash(&view, index)?;
        let stash_change = load_change(state.overlay, &stash_rev)?;
        let stash_parent_tree = base_tree_id_writable(state.overlay, &stash_change)?;
        let current_wc = load_change(state.overlay, &view.working_copy)?;

        let merged = tree_merge::merge_trees(
            state.overlay,
            state.repo.config().hash,
            &stash_parent_tree,
            &current_wc.tree,
            &stash_change.tree,
            ConflictOrigin::Stash,
        )?;

        let has_conflicts = !merged.conflicts.is_empty();
        let mut out = String::new();
        if drop_after && !has_conflicts {
            let _ = writeln!(
                out,
                "would pop {}",
                format_stash_summary(index, &stash_rev, &stash_change)
            );
        } else if has_conflicts {
            let kept_note = if drop_after {
                " (would keep stash entry due to conflicts)"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "would apply {} with {} {}{kept_note}",
                format_stash_summary(index, &stash_rev, &stash_change),
                merged.conflicts.len(),
                if merged.conflicts.len() == 1 {
                    "conflict"
                } else {
                    "conflicts"
                },
            );
            for path in &merged.conflicts {
                let _ = writeln!(out, "conflict {}", escape(path));
            }
        } else {
            let _ = writeln!(
                out,
                "would apply {}",
                format_stash_summary(index, &stash_rev, &stash_change)
            );
        }
        out.push_str(&render_wc_diff(
            state.overlay,
            &current_wc.tree,
            &merged.tree,
        )?);
        write_stdout(&out)
    })
}

fn drop_stash(args: &StashDropArgs, ctx: &RunContext) -> Result<(), CliError> {
    let index = args.index.unwrap_or(0);
    if args.dry_run {
        return run_dry_run(ctx, args.force, "ord stash drop", |state| {
            let view = state.effective_view()?;
            let stash_rev = select_stash(&view, index)?;
            let stash_change = load_change(state.overlay, &stash_rev)?;
            let text = format!(
                "would drop {}\n",
                format_stash_summary(index, &stash_rev, &stash_change)
            );
            write_stdout(&text)
        });
    }

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    let (report, _) = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "stash requires the init operation first",
        ))?;
    let view = load_view(repo.store(), &view_id)?;
    let stash_rev = select_stash(&view, index)?;
    let stash_change = load_change(repo.store(), &stash_rev)?;

    let mut next_stashes = view.stashes().to_vec();
    next_stashes.remove(index);
    let next_view = View::new_with_tags_and_stashes(
        view.working_copy.clone(),
        view.branches().to_vec(),
        view.tags().to_vec(),
        next_stashes,
    )?;

    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::STASH,
        &next_view,
        &[],
        None,
    )?;

    let text = format!(
        "dropped {}\n",
        format_stash_summary(index, &stash_rev, &stash_change)
    );
    write_stdout(&text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}
