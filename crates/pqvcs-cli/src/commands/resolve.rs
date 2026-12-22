//! `ord resolve` — inspect and resolve working-copy conflicts.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use clap::{ArgGroup, Args, ValueEnum};
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, Change, Conflict, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::display::escape;
use crate::error::CliError;
use crate::keys::current_signer;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout::{self, CheckoutReport};
use crate::wc::conflict;
use crate::wc::file_kind::{self, ConflictSideKinds};
use crate::wc::portable::fold_key;
use crate::wc::scan;
use crate::wc::state::{mtime_ns, Entry, PathState, WcState};
use crate::wc::tree::{build_tree, flatten, join, EmptyDirs};

use super::integrate::after_snapshot;
use super::mergetool;
use super::save::{id_prefix, paths_for_repo, print_snapshot_warnings, write_stdout};
use super::RunContext;

/// Which side of a conflict to inspect or apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConflictSideArg {
    /// The working-copy / ours side of the conflict.
    #[value(alias = "ours")]
    Current,
    /// The base / after-agent-run side of the conflict.
    #[value(alias = "base")]
    After,
    /// The other / theirs / before-agent-run side of the conflict.
    #[value(alias = "theirs")]
    Before,
}

impl ConflictSideArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::After => "after",
            Self::Before => "before",
        }
    }
}

/// Arguments of `ord resolve`.
#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("mode")
        .required(true)
        .args(["list", "extract", "take", "mark_resolved", "tool"])
))]
pub struct ResolveArgs {
    /// List all conflicted paths with their conflict kind and sides.
    #[arg(long, conflicts_with_all = ["extract", "side", "take", "mark_resolved", "tool", "all", "paths"])]
    pub list: bool,

    /// Write one side of a conflicted path to this destination without changing repository state.
    #[arg(
        long,
        value_name = "DEST",
        requires = "side",
        conflicts_with_all = ["take", "mark_resolved", "tool", "all"]
    )]
    pub extract: Option<PathBuf>,

    /// Which conflict side to extract (used with --extract).
    #[arg(long, value_enum, requires = "extract")]
    pub side: Option<ConflictSideArg>,

    /// Resolve the given conflicted paths by taking this side.
    #[arg(long, value_enum, conflicts_with_all = ["extract", "side", "mark_resolved", "tool"])]
    pub take: Option<ConflictSideArg>,

    /// Resolve the given conflicted paths using their current on-disk state.
    #[arg(long, conflicts_with_all = ["extract", "side", "take", "tool"])]
    pub mark_resolved: bool,

    /// Allow --mark-resolved when a text file still contains Ordinality conflict markers.
    #[arg(long, requires = "mark_resolved")]
    pub allow_markers: bool,

    /// Launch an external 3-way merge tool (presets: vimdiff, meld, kdiff3, code, smerge, opendiff; or custom/env via $ORD_MERGETOOL).
    #[arg(
        long,
        value_name = "TOOL",
        conflicts_with_all = ["extract", "side", "take", "mark_resolved"]
    )]
    pub tool: Option<String>,

    /// Target all conflicted paths in the working copy.
    #[arg(long, conflicts_with_all = ["list", "extract", "side", "paths"])]
    pub all: bool,

    /// Allow resolve during a Git operation (reserved for the Git bridge).
    #[arg(long)]
    pub force: bool,

    /// Conflicted paths to inspect or resolve.
    pub paths: Vec<PathBuf>,
}

/// Inspects or resolves working-copy conflicts.
pub fn resolve(args: &ResolveArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.list {
        return list_conflicts(ctx);
    }
    if let (Some(dest), Some(side)) = (&args.extract, args.side) {
        return extract_side(ctx, dest, side, &args.paths);
    }
    if let Some(side) = args.take {
        return apply_resolution(
            ctx,
            args.force,
            args.all,
            &args.paths,
            ResolutionMode::Take(side),
        );
    }
    if args.mark_resolved {
        return apply_resolution(
            ctx,
            args.force,
            args.all,
            &args.paths,
            ResolutionMode::MarkResolved {
                allow_markers: args.allow_markers,
            },
        );
    }
    if let Some(tool) = args.tool.as_deref() {
        return apply_tool_workflow(ctx, args.force, args.all, &args.paths, tool);
    }
    Err(CliError::Resolve(
        "choose one of --list, --extract, --take, --mark-resolved, or --tool".to_owned(),
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolutionMode {
    Take(ConflictSideArg),
    MarkResolved { allow_markers: bool },
}

struct PreparedToolFile {
    conflict_id: ObjectId,
    base_bytes: Vec<u8>,
    current_bytes: Vec<u8>,
    other_bytes: Vec<u8>,
    initial_output: Vec<u8>,
    resolved_kind: EntryKind,
}

struct WorkingCopy {
    view: View,
    change: Change,
    flat: BTreeMap<Vec<u8>, Entry>,
}

struct PreparedResolution {
    resolved_paths: Vec<Vec<u8>>,
    current: Change,
    next_view: View,
    resolved_id: ObjectId,
    target_tree: ObjectId,
}

fn list_conflicts(ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let wc = load_working_copy(&repo, &idx)?;
    let conflicts = conflict_entries(&wc.flat);
    if conflicts.is_empty() {
        return write_stdout("no conflicts\n");
    }
    let wc_state = WcState::load(&repo)?;
    let mut out = String::new();
    for (path, entry) in conflicts {
        let conflict = load_conflict(&repo, &entry.target)?;
        let summary = conflict::summarize(repo.store(), &conflict)?;
        let modified = is_conflict_modified_on_disk(&repo, &wc_state, &path, &conflict)?;
        let status = if modified { " (modified on disk)" } else { "" };
        let (cur_label, base_label, oth_label) = conflict::side_labels(summary.origin);
        let cur_prefix = format!("{cur_label}:");
        let base_prefix = format!("{base_label}:");
        let oth_prefix = format!("{oth_label}:");
        let kind_desc = match conflict::origin_label(summary.origin) {
            Some(origin) => format!("{}, {origin}", summary.kind.as_str()),
            None => summary.kind.as_str().to_owned(),
        };
        out.push_str(&format!(
            "{} [{kind_desc}]{status}\n  {cur_prefix:<8} {}\n  {base_prefix:<8} {}\n  {oth_prefix:<8} {}\n",
            escape(&path),
            summary.current.render_detailed(),
            summary.after.render_detailed(),
            summary.before.render_detailed(),
        ));
    }
    write_stdout(&out)
}

fn is_conflict_modified_on_disk(
    repo: &Repo,
    wc_state: &WcState,
    path: &[u8],
    conflict: &Conflict,
) -> Result<bool, CliError> {
    let abs = disk_path(repo.root(), path)?;
    let meta = match fs::symlink_metadata(&abs) {
        Ok(meta) => Some(meta),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            None
        }
        Err(source) => return Err(CliError::Io { path: abs, source }),
    };

    if let Some(rec) = wc_state.records.get(path) {
        if let PathState::ConflictWritten { written, .. } = &rec.state {
            return match (written, meta) {
                (None, None) => Ok(false),
                (None, Some(_)) | (Some(_), None) => Ok(true),
                (Some(written_id), Some(meta)) => {
                    if !meta.file_type().is_file() {
                        return Ok(true);
                    }
                    if wc_state.is_fresh(rec, meta.len(), mtime_ns(&meta)) {
                        return Ok(false);
                    }
                    let disk_bytes = fs::read(&abs).map_err(|source| CliError::Io {
                        path: abs.clone(),
                        source,
                    })?;
                    let expected_bytes = read_file(repo.store(), written_id)?;
                    Ok(disk_bytes != expected_bytes)
                }
            };
        }
    }

    let expected = conflict::render(repo.store(), conflict)?;
    match (expected, meta) {
        (None, None) => Ok(false),
        (None, Some(_)) | (Some(_), None) => Ok(true),
        (Some(expected_bytes), Some(meta)) => {
            if !meta.file_type().is_file() {
                return Ok(true);
            }
            let disk_bytes = fs::read(&abs).map_err(|source| CliError::Io {
                path: abs.clone(),
                source,
            })?;
            Ok(disk_bytes != expected_bytes)
        }
    }
}

fn extract_side(
    ctx: &RunContext,
    dest: &Path,
    side_arg: ConflictSideArg,
    raw_paths: &[PathBuf],
) -> Result<(), CliError> {
    if raw_paths.len() != 1 {
        return Err(CliError::Resolve(
            "--extract requires exactly one conflicted path".to_owned(),
        ));
    }
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let paths = paths_for_repo(&repo, ctx.work_dir(), raw_paths)?;
    let Some(req_path) = paths.first() else {
        return Err(CliError::Resolve(
            "--extract requires exactly one conflicted path".to_owned(),
        ));
    };
    let wc = load_working_copy(&repo, &idx)?;
    let conflicts = conflict_entries(&wc.flat);
    let resolved = resolve_conflict_path(&conflicts, req_path, repo.config().case_insensitive)?;
    let entry = conflicts
        .get(&resolved)
        .ok_or_else(|| not_conflicted_error(req_path, &conflicts))?;
    let conflict = load_conflict(&repo, &entry.target)?;
    let side = select_side(&conflict, side_arg);

    let dest_abs = normalize_extract_path(ctx.external_dir(), dest);
    let trusted_anchor = extract_trusted_anchor(ctx.external_dir(), dest, &dest_abs);
    match (side.kind, &side.target) {
        (None, None) => {
            return Err(CliError::Resolve(format!(
                "cannot extract {} side of {}: side is absent",
                side_arg.as_str(),
                escape(&resolved)
            )));
        }
        (Some(EntryKind::File | EntryKind::Executable), Some(target)) => {
            reject_symlink_leaf(&dest_abs)?;
            let bytes = read_file(repo.store(), target)?;
            write_extracted_file(
                &dest_abs,
                &bytes,
                side.kind == Some(EntryKind::Executable),
                trusted_anchor,
            )?;
        }
        (Some(EntryKind::Symlink), Some(target)) => {
            let bytes = read_file(repo.store(), target)?;
            write_extracted_symlink(&dest_abs, &bytes, trusted_anchor)?;
        }
        (Some(EntryKind::Directory), Some(target)) => {
            reject_symlink_leaf(&dest_abs)?;
            let tree = Tree::decode(&repo.store().get(target)?).map_err(KernelError::from)?;
            extract_tree(repo.store(), &tree, &dest_abs, trusted_anchor)?;
        }
        (Some(EntryKind::Submodule), Some(_)) => {
            return Err(CliError::Resolve(format!(
                "cannot extract {} side of {}: submodule entries cannot be extracted",
                side_arg.as_str(),
                escape(&resolved)
            )));
        }
        _ => {
            return Err(KernelError::InvalidParams("invalid conflict side").into());
        }
    }

    let text = format!(
        "extracted {} side of {} to {}\n",
        side_arg.as_str(),
        escape(&resolved),
        escape(dest.as_os_str().as_encoded_bytes())
    );
    write_stdout(&text)
}

fn apply_resolution(
    ctx: &RunContext,
    force: bool,
    all: bool,
    raw_paths: &[PathBuf],
    mode: ResolutionMode,
) -> Result<(), CliError> {
    if all && !raw_paths.is_empty() {
        return Err(CliError::Resolve(
            "--all cannot be combined with explicit path arguments".to_owned(),
        ));
    }
    if !all && raw_paths.is_empty() {
        let flag = match mode {
            ResolutionMode::Take(_) => "--take",
            ResolutionMode::MarkResolved { .. } => "--mark-resolved",
        };
        return Err(CliError::Resolve(format!(
            "{flag} requires at least one conflicted path (or pass --all)"
        )));
    }
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let paths = if all {
        Vec::new()
    } else {
        paths_for_repo(&repo, ctx.work_dir(), raw_paths)?
    };

    // Run recovery, dead-run cleanup, and Git import before inspecting
    // conflicts, without snapshotting targeted conflict paths yet.
    super::prepare_before_snapshot(&repo, &mut idx, &signer, &key_store)?;

    let pre_wc = load_working_copy(&repo, &idx)?;
    let pre_conflicts = conflict_entries(&pre_wc.flat);
    let case_insensitive = repo.config().case_insensitive;
    let resolved_paths = if all {
        if pre_conflicts.is_empty() {
            return Err(CliError::Resolve(
                "there are no conflicted paths to resolve".to_owned(),
            ));
        }
        pre_conflicts.keys().cloned().collect::<Vec<_>>()
    } else {
        let mut out = Vec::with_capacity(paths.len());
        let mut seen = BTreeSet::new();
        for req in &paths {
            let resolved = resolve_conflict_path(&pre_conflicts, req, case_insensitive)?;
            if seen.insert(resolved.clone()) {
                out.push(resolved);
            }
        }
        out
    };

    // Validate conflict markers before snapshotting unrelated edits so a
    // refused `--mark-resolved` records no operation at all.
    if let ResolutionMode::MarkResolved {
        allow_markers: false,
    } = mode
    {
        for path in &resolved_paths {
            check_disk_markers(&repo, path)?;
        }
    }

    // Snapshot unrelated working-copy edits while preserving targeted
    // `EntryKind::Conflict` entries intact for resolution.
    let report = scan::snapshot_preserving_conflicts(&repo, &mut idx, &signer, &resolved_paths)?;
    print_snapshot_warnings(&report);
    let snapshot_op = report.op.clone();

    let result = (|| -> Result<PreparedResolution, CliError> {
        let wc = load_working_copy(&repo, &idx)?;
        let conflicts = conflict_entries(&wc.flat);
        let wc_state = match mode {
            ResolutionMode::MarkResolved { .. } => WcState::load(&repo)?,
            ResolutionMode::Take(_) => WcState::default(),
        };

        let mut target_flat = wc.flat;
        for path in &resolved_paths {
            let entry = conflicts
                .get(path)
                .ok_or_else(|| not_conflicted_error(path, &conflicts))?;
            match mode {
                ResolutionMode::Take(side_arg) => {
                    let conflict = load_conflict(&repo, &entry.target)?;
                    let side = select_side(&conflict, side_arg);
                    apply_conflict_side(repo.store(), &mut target_flat, path, side)?;
                }
                ResolutionMode::MarkResolved { allow_markers } => {
                    let conflict = load_conflict(&repo, &entry.target)?;
                    apply_disk_state(
                        &repo,
                        &mut target_flat,
                        path,
                        &conflict,
                        &wc_state,
                        allow_markers,
                    )?;
                }
            }
        }

        let target_tree = build_tree(repo.store(), &target_flat)?;
        let resolved_change = Change {
            id: wc.change.id,
            parents: wc.change.parents.clone(),
            predecessors: vec![wc.view.working_copy.clone()],
            tree: target_tree.clone(),
            description: wc.change.description.clone(),
            time: SystemClock.now(),
        };
        let resolved_id = repo.store().put(&resolved_change.encode()?)?;
        let next_view = View::new_with_tags(
            resolved_id.clone(),
            wc.view.branches().to_vec(),
            wc.view.tags().to_vec(),
        )?;
        Ok(PreparedResolution {
            resolved_paths,
            current: wc.change,
            next_view,
            resolved_id,
            target_tree,
        })
    })();

    let PreparedResolution {
        resolved_paths,
        current,
        next_view,
        resolved_id,
        target_tree,
    } = match result {
        Ok(v) => v,
        Err(err) => return Err(after_snapshot(snapshot_op.as_ref(), err)),
    };

    checkout::begin(&repo, &current.tree, &target_tree)
        .map_err(|err| after_snapshot(snapshot_op.as_ref(), err))?;
    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &next_view,
        std::slice::from_ref(&resolved_id),
        None,
    )
    .map_err(|err| after_snapshot(snapshot_op.as_ref(), err))?;
    let checkout_report = checkout::checkout(&repo, &mut idx, &signer, &current.tree, &target_tree)
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })?;

    let how = match mode {
        ResolutionMode::Take(side) => format!("took {}", side.as_str()),
        ResolutionMode::MarkResolved { .. } => "marked resolved".to_owned(),
    };
    let text = render_resolved(&resolved_paths, &how, Some(&checkout_report));
    write_stdout(&text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn apply_tool_workflow(
    ctx: &RunContext,
    force: bool,
    all: bool,
    raw_paths: &[PathBuf],
    tool: &str,
) -> Result<(), CliError> {
    if all && !raw_paths.is_empty() {
        return Err(CliError::Resolve(
            "--all cannot be combined with explicit path arguments".to_owned(),
        ));
    }
    if !all && raw_paths.is_empty() {
        return Err(CliError::Resolve(
            "--tool requires at least one conflicted path (or pass --all)".to_owned(),
        ));
    }

    // Validate tool selection and $ORD_MERGETOOL before opening or snapshotting
    // the repository so mistyped tool names fail fast with zero history mutations.
    mergetool::validate_tool(tool)?;

    let key_store = KeyStore::device_default()?;
    let (resolved_paths, snapshot_op) = {
        let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
        super::undo::refuse_git_in_progress(&repo, force)?;
        let mut idx = super::open_index_write(&repo)?;
        let signer = current_signer(&repo, &key_store, SystemClock.now())?;
        let paths = if all {
            Vec::new()
        } else {
            paths_for_repo(&repo, ctx.work_dir(), raw_paths)?
        };

        super::prepare_before_snapshot(&repo, &mut idx, &signer, &key_store)?;

        let pre_wc = load_working_copy(&repo, &idx)?;
        let pre_conflicts = conflict_entries(&pre_wc.flat);
        let case_insensitive = repo.config().case_insensitive;
        let resolved_paths = if all {
            if pre_conflicts.is_empty() {
                return Err(CliError::Resolve(
                    "there are no conflicted paths to resolve".to_owned(),
                ));
            }
            pre_conflicts.keys().cloned().collect::<Vec<_>>()
        } else {
            let mut out = Vec::with_capacity(paths.len());
            let mut seen = BTreeSet::new();
            for req in &paths {
                let resolved = resolve_conflict_path(&pre_conflicts, req, case_insensitive)?;
                if seen.insert(resolved.clone()) {
                    out.push(resolved);
                }
            }
            out
        };

        // Validate every targeted conflict is a text file before snapshotting
        // unrelated edits so non-text conflicts fail without mutating history.
        for path in &resolved_paths {
            let entry = pre_conflicts
                .get(path)
                .ok_or_else(|| not_conflicted_error(path, &pre_conflicts))?;
            let conflict = load_conflict(&repo, &entry.target)?;
            validate_tool_conflict(repo.store(), path, &conflict)?;
        }

        let report =
            scan::snapshot_preserving_conflicts(&repo, &mut idx, &signer, &resolved_paths)?;
        print_snapshot_warnings(&report);
        (resolved_paths, report.op)
    };
    // `repo` and its OS file lock are now dropped before any external merge tool runs.

    let total = resolved_paths.len();
    let how = format!("merged with {}", escape(tool.as_bytes()));
    let mut committed_paths: Vec<Vec<u8>> = Vec::with_capacity(total);

    for (index, path) in resolved_paths.iter().enumerate() {
        let step_result = (|| -> Result<(), CliError> {
            let prepared = prepare_tool_file(ctx, path)?;

            let progress = format!(
                "[{}/{}] merging {} with {}\n",
                index.saturating_add(1),
                total,
                escape(path),
                escape(tool.as_bytes()),
            );
            write_stdout(&progress)?;

            let merged_bytes = mergetool::run_merge_tool(
                tool,
                path,
                &prepared.base_bytes,
                &prepared.current_bytes,
                &prepared.other_bytes,
                &prepared.initial_output,
            )?;

            let checkout_report = commit_tool_resolution(
                ctx,
                force,
                &key_store,
                path,
                &prepared.conflict_id,
                prepared.resolved_kind,
                &merged_bytes,
            )?;

            let text = render_resolved(std::slice::from_ref(path), &how, Some(&checkout_report));
            write_stdout(&text)?;
            Ok(())
        })();

        match step_result {
            Ok(()) => committed_paths.push(path.clone()),
            Err(err) => {
                if !committed_paths.is_empty() {
                    let remaining = resolved_paths.get(index..).unwrap_or(&[]);
                    let summary = render_partial_tool_summary(&committed_paths, remaining);
                    let _ = write_stdout(&summary);
                    return Err(err);
                }
                return Err(after_snapshot(snapshot_op.as_ref(), err));
            }
        }
    }

    Ok(())
}

fn prepare_tool_file(ctx: &RunContext, path: &[u8]) -> Result<PreparedToolFile, CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let wc = load_working_copy(&repo, &idx)?;
    let entry = wc.flat.get(path).filter(|e| e.kind == EntryKind::Conflict);
    let Some(entry) = entry else {
        return Err(CliError::Resolve(format!(
            "cannot launch merge tool for {}: conflict was already resolved or modified by another command; run 'ord status' to inspect the working copy",
            escape(path)
        )));
    };
    let conflict_id = entry.target.clone();
    let conflict = load_conflict(&repo, &conflict_id)?;
    validate_tool_conflict(repo.store(), path, &conflict)?;

    let base_bytes = load_tool_side_bytes(repo.store(), &conflict.base)?;
    let current_bytes = load_tool_side_bytes(repo.store(), &conflict.current)?;
    let other_bytes = load_tool_side_bytes(repo.store(), &conflict.other)?;
    let wc_state = WcState::load(&repo)?;
    let initial_output = load_tool_initial_output(&repo, &wc_state, path, &conflict)?;
    let resolved_kind = file_kind::classify_regular_file_for_platform(
        false,
        false,
        ConflictSideKinds::from_conflict(&conflict).preferred_kind(),
    );

    Ok(PreparedToolFile {
        conflict_id,
        base_bytes,
        current_bytes,
        other_bytes,
        initial_output,
        resolved_kind,
    })
}

fn load_tool_initial_output(
    repo: &Repo,
    wc_state: &WcState,
    path: &[u8],
    conflict: &Conflict,
) -> Result<Vec<u8>, CliError> {
    if is_conflict_modified_on_disk(repo, wc_state, path, conflict)? {
        let abs = disk_path(repo.root(), path)?;
        match fs::symlink_metadata(&abs) {
            Ok(meta) if meta.file_type().is_file() => {
                return fs::read(&abs).map_err(|source| CliError::Io { path: abs, source });
            }
            Ok(_) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(source) => return Err(CliError::Io { path: abs, source }),
        }
    }
    Ok(conflict::render(repo.store(), conflict)?.unwrap_or_default())
}

fn commit_tool_resolution(
    ctx: &RunContext,
    force: bool,
    key_store: &KeyStore,
    path: &[u8],
    expected_conflict_id: &ObjectId,
    resolved_kind: EntryKind,
    merged_bytes: &[u8],
) -> Result<CheckoutReport, CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, force)?;
    let mut idx = super::open_index_write(&repo)?;
    let signer = current_signer(&repo, key_store, SystemClock.now())?;
    super::prepare_before_snapshot(&repo, &mut idx, &signer, key_store)?;

    let wc = load_working_copy(&repo, &idx)?;
    match wc.flat.get(path) {
        Some(entry) if entry.kind == EntryKind::Conflict => {
            if &entry.target != expected_conflict_id {
                return Err(CliError::Resolve(format!(
                    "cannot commit merge for {}: conflict changed while the merge tool was open; run 'ord resolve --list' and re-run the merge tool",
                    escape(path)
                )));
            }
        }
        _ => {
            return Err(CliError::Resolve(format!(
                "cannot commit merge for {}: conflict was already resolved or modified by another command while the merge tool was open; run 'ord status' to inspect the working copy",
                escape(path)
            )));
        }
    }

    let target = store_file(
        repo.store(),
        repo.config().hash,
        merged_bytes,
        &ChunkerParams::default(),
    )?;
    let mut target_flat = wc.flat;
    target_flat.insert(
        path.to_vec(),
        Entry {
            kind: resolved_kind,
            target,
        },
    );

    let target_tree = build_tree(repo.store(), &target_flat)?;
    let resolved_change = Change {
        id: wc.change.id,
        parents: wc.change.parents.clone(),
        predecessors: vec![wc.view.working_copy.clone()],
        tree: target_tree.clone(),
        description: wc.change.description.clone(),
        time: SystemClock.now(),
    };
    let resolved_id = repo.store().put(&resolved_change.encode()?)?;
    let next_view = View::new_with_tags(
        resolved_id.clone(),
        wc.view.branches().to_vec(),
        wc.view.tags().to_vec(),
    )?;

    checkout::begin(&repo, &wc.change.tree, &target_tree)?;
    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &next_view,
        std::slice::from_ref(&resolved_id),
        None,
    )?;
    let checkout_report =
        checkout::checkout(&repo, &mut idx, &signer, &wc.change.tree, &target_tree).map_err(
            |source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            },
        )?;
    super::finish(&repo, &mut idx, &signer).map_err(|source| CliError::RecordedThenFailed {
        op: id_prefix(&op),
        source: Box::new(source),
    })?;
    Ok(checkout_report)
}

fn render_partial_tool_summary(committed: &[Vec<u8>], remaining: &[Vec<u8>]) -> String {
    let saved_list: Vec<String> = committed.iter().map(|p| escape(p)).collect();
    let remaining_list: Vec<String> = remaining.iter().map(|p| escape(p)).collect();
    format!(
        "saved {} resolved file(s): {}\nremaining conflict(s) ({}): {}\n",
        committed.len(),
        saved_list.join(", "),
        remaining.len(),
        remaining_list.join(", "),
    )
}

fn load_working_copy(repo: &Repo, idx: &OpIndex) -> Result<WorkingCopy, CliError> {
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "resolve needs the init operation first",
        ))?;
    let view = View::decode(&repo.store().get(&view_id)?).map_err(KernelError::from)?;
    let change =
        Change::decode(&repo.store().get(&view.working_copy)?).map_err(KernelError::from)?;
    let root = Tree::decode(&repo.store().get(&change.tree)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(repo.store(), &root, &mut flat, None, EmptyDirs::Keep)?;
    Ok(WorkingCopy { view, change, flat })
}

fn conflict_entries(flat: &BTreeMap<Vec<u8>, Entry>) -> BTreeMap<Vec<u8>, Entry> {
    flat.iter()
        .filter(|(_, entry)| entry.kind == EntryKind::Conflict)
        .map(|(path, entry)| (path.clone(), entry.clone()))
        .collect()
}

fn load_conflict(repo: &Repo, id: &ObjectId) -> Result<Conflict, CliError> {
    Ok(Conflict::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn select_side(conflict: &Conflict, side: ConflictSideArg) -> &pqvcs_kernel::history::ConflictSide {
    match side {
        ConflictSideArg::Current => &conflict.current,
        ConflictSideArg::After => &conflict.base,
        ConflictSideArg::Before => &conflict.other,
    }
}

fn resolve_conflict_path(
    conflicts: &BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
    case_insensitive: bool,
) -> Result<Vec<u8>, CliError> {
    if conflicts.contains_key(path) {
        return Ok(path.to_vec());
    }
    if case_insensitive && !path.is_empty() {
        let wanted: Vec<Vec<u8>> = path.split(|&b| b == b'/').map(fold_key).collect();
        let matches: Vec<&Vec<u8>> = conflicts
            .keys()
            .filter(|candidate| {
                let parts: Vec<Vec<u8>> = candidate.split(|&b| b == b'/').map(fold_key).collect();
                parts == wanted
            })
            .collect();
        match matches.as_slice() {
            [only] => return Ok((*only).clone()),
            [] => {}
            _ => {
                return Err(CliError::Kernel(KernelError::InvalidParams(
                    "ambiguous path differing only in case; pass the exact spelling",
                )));
            }
        }
    }
    Err(not_conflicted_error(path, conflicts))
}

fn not_conflicted_error(path: &[u8], conflicts: &BTreeMap<Vec<u8>, Entry>) -> CliError {
    CliError::NotConflicted {
        path: escape(path),
        conflicted: conflicts.keys().map(|p| escape(p)).collect(),
    }
}

fn validate_tool_conflict(
    store: &dyn ObjectStore,
    path: &[u8],
    conflict: &Conflict,
) -> Result<(), CliError> {
    let kind = conflict::classify(store, conflict)?;
    if !kind.is_text() {
        return Err(CliError::Resolve(format!(
            "cannot launch merge tool for {} conflict at {}; use 'ord resolve --take <side>' or 'ord resolve --extract <dest> --side <side>' instead",
            kind.as_str(),
            escape(path)
        )));
    }
    let has_non_file_side = [
        conflict.current.kind,
        conflict.base.kind,
        conflict.other.kind,
    ]
    .into_iter()
    .flatten()
    .any(|k| !matches!(k, EntryKind::File | EntryKind::Executable));
    if has_non_file_side {
        return Err(CliError::Resolve(format!(
            "cannot launch merge tool for non-file conflict at {}; use 'ord resolve --take <side>' or 'ord resolve --extract <dest> --side <side>' instead",
            escape(path)
        )));
    }
    Ok(())
}

fn load_tool_side_bytes(
    store: &dyn ObjectStore,
    side: &pqvcs_kernel::history::ConflictSide,
) -> Result<Vec<u8>, CliError> {
    match (side.kind, &side.target) {
        (Some(EntryKind::File | EntryKind::Executable), Some(target)) => {
            read_file(store, target).map_err(CliError::from)
        }
        (None, None) => Ok(Vec::new()),
        _ => Err(KernelError::InvalidParams("invalid conflict side").into()),
    }
}

fn apply_conflict_side(
    store: &dyn ObjectStore,
    target_flat: &mut BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
    side: &pqvcs_kernel::history::ConflictSide,
) -> Result<(), CliError> {
    target_flat.remove(path);
    match (side.kind, &side.target) {
        (None, None) => Ok(()),
        (Some(EntryKind::Directory), Some(tree_id)) => {
            // Validate the stored tree before inserting it into the target tree.
            let _ = Tree::decode(&store.get(tree_id)?).map_err(KernelError::from)?;
            target_flat.insert(
                path.to_vec(),
                Entry {
                    kind: EntryKind::Directory,
                    target: tree_id.clone(),
                },
            );
            Ok(())
        }
        (Some(kind), Some(target)) if kind != EntryKind::Conflict => {
            target_flat.insert(
                path.to_vec(),
                Entry {
                    kind,
                    target: target.clone(),
                },
            );
            Ok(())
        }
        _ => Err(KernelError::InvalidParams("invalid conflict side").into()),
    }
}

fn conflict_markers_error(path: &[u8]) -> CliError {
    let escaped = escape(path);
    CliError::Resolve(format!(
        "refusing to mark {escaped} resolved: file still contains conflict markers; edit it to remove the markers, use 'ord resolve --take <side> {escaped}', or pass --allow-markers if the marker lines are intentional"
    ))
}

fn check_disk_markers(repo: &Repo, path: &[u8]) -> Result<(), CliError> {
    let abs = disk_path(repo.root(), path)?;
    let meta = match fs::symlink_metadata(&abs) {
        Ok(meta) => meta,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(());
        }
        Err(source) => return Err(CliError::Io { path: abs, source }),
    };
    if !meta.file_type().is_file() {
        return Ok(());
    }
    let bytes = fs::read(&abs).map_err(|source| CliError::Io {
        path: abs.clone(),
        source,
    })?;
    if conflict::contains_markers(&bytes) {
        return Err(conflict_markers_error(path));
    }
    Ok(())
}

#[derive(Default)]
struct ConflictDirSides {
    current: BTreeMap<Vec<u8>, Entry>,
    other: BTreeMap<Vec<u8>, Entry>,
    base: BTreeMap<Vec<u8>, Entry>,
}

impl ConflictDirSides {
    fn side_kinds(&self, path: &[u8]) -> ConflictSideKinds {
        ConflictSideKinds {
            current: self.current.get(path).map(|e| e.kind),
            other: self.other.get(path).map(|e| e.kind),
            base: self.base.get(path).map(|e| e.kind),
        }
    }
}

fn flatten_conflict_dir_side(
    store: &dyn ObjectStore,
    prefix: &[u8],
    side: &pqvcs_kernel::history::ConflictSide,
) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    let mut out = BTreeMap::new();
    if let (Some(EntryKind::Directory), Some(tree_id)) = (side.kind, &side.target) {
        let tree = Tree::decode(&store.get(tree_id)?).map_err(KernelError::from)?;
        let mut rel_map = BTreeMap::new();
        flatten(store, &tree, &mut rel_map, None, EmptyDirs::Omit)?;
        for (rel, entry) in rel_map {
            out.insert(join(prefix, &rel), entry);
        }
    }
    Ok(out)
}

fn flatten_conflict_dir_sides(
    store: &dyn ObjectStore,
    prefix: &[u8],
    conflict: &Conflict,
) -> Result<ConflictDirSides, CliError> {
    Ok(ConflictDirSides {
        current: flatten_conflict_dir_side(store, prefix, &conflict.current)?,
        other: flatten_conflict_dir_side(store, prefix, &conflict.other)?,
        base: flatten_conflict_dir_side(store, prefix, &conflict.base)?,
    })
}

fn apply_disk_state(
    repo: &Repo,
    target_flat: &mut BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
    conflict: &Conflict,
    wc_state: &WcState,
    allow_markers: bool,
) -> Result<(), CliError> {
    apply_disk_state_for_platform(
        repo,
        target_flat,
        path,
        conflict,
        wc_state,
        allow_markers,
        cfg!(unix),
    )
}

fn apply_disk_state_for_platform(
    repo: &Repo,
    target_flat: &mut BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
    conflict: &Conflict,
    wc_state: &WcState,
    allow_markers: bool,
    is_unix: bool,
) -> Result<(), CliError> {
    target_flat.remove(path);
    let abs = disk_path(repo.root(), path)?;
    let meta = match fs::symlink_metadata(&abs) {
        Ok(meta) => meta,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(());
        }
        Err(source) => return Err(CliError::Io { path: abs, source }),
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        let link = fs::read_link(&abs).map_err(|source| CliError::Io {
            path: abs.clone(),
            source,
        })?;
        let bytes = os_bytes(link.as_os_str()).ok_or(CliError::Kernel(
            KernelError::InvalidParams("symlink target is not valid Unicode on this platform"),
        ))?;
        let target = store_file(
            repo.store(),
            repo.config().hash,
            &bytes,
            &ChunkerParams::default(),
        )?;
        target_flat.insert(
            path.to_vec(),
            Entry {
                kind: EntryKind::Symlink,
                target,
            },
        );
        return Ok(());
    }
    if ft.is_file() {
        let bytes = fs::read(&abs).map_err(|source| CliError::Io {
            path: abs.clone(),
            source,
        })?;
        if !allow_markers && conflict::contains_markers(&bytes) {
            return Err(conflict_markers_error(path));
        }
        let kind = file_kind::classify_resolved_file_for_platform(
            is_unix,
            file_kind::owner_exec_bit(&meta),
            path,
            ConflictSideKinds::from_conflict(conflict),
            wc_state.records.get(path).map(|r| &r.state),
        )?;
        let target = store_file(
            repo.store(),
            repo.config().hash,
            &bytes,
            &ChunkerParams::default(),
        )?;
        target_flat.insert(path.to_vec(), Entry { kind, target });
        return Ok(());
    }
    if ft.is_dir() {
        let dir_sides = flatten_conflict_dir_sides(repo.store(), path, conflict)?;
        scan_dir_into_flat(repo, &abs, path, wc_state, &dir_sides, is_unix, target_flat)?;
        return Ok(());
    }
    Err(CliError::Resolve(format!(
        "cannot mark {} resolved: unsupported file type on disk",
        escape(path)
    )))
}

fn scan_dir_into_flat(
    repo: &Repo,
    dir: &Path,
    prefix: &[u8],
    wc_state: &WcState,
    dir_sides: &ConflictDirSides,
    is_unix: bool,
    out: &mut BTreeMap<Vec<u8>, Entry>,
) -> Result<(), CliError> {
    let entries = fs::read_dir(dir).map_err(|source| CliError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| CliError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let os_name = entry.file_name();
        let name = os_bytes(&os_name).ok_or(CliError::Kernel(KernelError::InvalidParams(
            "path is not valid Unicode on this platform",
        )))?;
        if name == b".sor" || name == b".git" {
            continue;
        }
        if check_entry_name(&name).is_err() {
            return Err(CliError::Kernel(KernelError::InvalidParams(
                "path contains a name a tree cannot hold",
            )));
        }
        children.push((name, entry.path()));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, child_abs) in children {
        let child_rel = join(prefix, &name);
        let meta = fs::symlink_metadata(&child_abs).map_err(|source| CliError::Io {
            path: child_abs.clone(),
            source,
        })?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let link = fs::read_link(&child_abs).map_err(|source| CliError::Io {
                path: child_abs.clone(),
                source,
            })?;
            let bytes = os_bytes(link.as_os_str()).ok_or(CliError::Kernel(
                KernelError::InvalidParams("symlink target is not valid Unicode on this platform"),
            ))?;
            let target = store_file(
                repo.store(),
                repo.config().hash,
                &bytes,
                &ChunkerParams::default(),
            )?;
            out.insert(
                child_rel,
                Entry {
                    kind: EntryKind::Symlink,
                    target,
                },
            );
        } else if ft.is_file() {
            let bytes = fs::read(&child_abs).map_err(|source| CliError::Io {
                path: child_abs.clone(),
                source,
            })?;
            let kind = file_kind::classify_resolved_file_for_platform(
                is_unix,
                file_kind::owner_exec_bit(&meta),
                &child_rel,
                dir_sides.side_kinds(&child_rel),
                wc_state.records.get(&child_rel).map(|r| &r.state),
            )?;
            let target = store_file(
                repo.store(),
                repo.config().hash,
                &bytes,
                &ChunkerParams::default(),
            )?;
            out.insert(child_rel, Entry { kind, target });
        } else if ft.is_dir() {
            scan_dir_into_flat(
                repo, &child_abs, &child_rel, wc_state, dir_sides, is_unix, out,
            )?;
        }
    }
    Ok(())
}

fn extract_tree(
    store: &dyn ObjectStore,
    tree: &Tree,
    dest: &Path,
    trusted_anchor: Option<&Path>,
) -> Result<(), CliError> {
    let mut entries = BTreeMap::new();
    flatten(store, tree, &mut entries, None, EmptyDirs::Keep)?;
    ensure_dir_no_symlinks(dest, trusted_anchor)?;
    for (rel, entry) in entries {
        let full = disk_path(dest, &rel)?;
        match entry.kind {
            EntryKind::Directory => {
                ensure_dir_no_symlinks(&full, Some(dest))?;
            }
            EntryKind::File | EntryKind::Executable => {
                let bytes = read_file(store, &entry.target)?;
                write_extracted_file(
                    &full,
                    &bytes,
                    entry.kind == EntryKind::Executable,
                    Some(dest),
                )?;
            }
            EntryKind::Symlink => {
                let bytes = read_file(store, &entry.target)?;
                write_extracted_symlink(&full, &bytes, Some(dest))?;
            }
            EntryKind::Submodule | EntryKind::Conflict => {}
        }
    }
    Ok(())
}

fn write_extracted_file(
    dest: &Path,
    bytes: &[u8],
    executable: bool,
    trusted_anchor: Option<&Path>,
) -> Result<(), CliError> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir_no_symlinks(parent, trusted_anchor)?;
        }
    }
    reject_symlink_leaf(dest)?;
    let mut file = open_extracted_file_nofollow(dest)?;
    file.write_all(bytes).map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        file.set_permissions(perms).map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
    }
    #[cfg(not(unix))]
    let _ = executable;
    Ok(())
}

fn write_extracted_symlink(
    dest: &Path,
    target_bytes: &[u8],
    trusted_anchor: Option<&Path>,
) -> Result<(), CliError> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir_no_symlinks(parent, trusted_anchor)?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if let Ok(meta) = fs::symlink_metadata(dest) {
            if !meta.file_type().is_dir() {
                fs::remove_file(dest).map_err(|source| CliError::Io {
                    path: dest.to_path_buf(),
                    source,
                })?;
            }
        }
        let target = OsStr::from_bytes(target_bytes);
        std::os::unix::fs::symlink(target, dest).map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        write_extracted_file(dest, target_bytes, false, trusted_anchor)
    }
}

/// Joins relative destinations against `cwd` and strips trailing slashes and
/// `.` components so `symlink_metadata` inspects the leaf itself rather than
/// following a symlink via POSIX trailing-slash resolution.
fn normalize_extract_path(cwd: &Path, dest: &Path) -> PathBuf {
    let raw = if dest.is_absolute() {
        dest.to_path_buf()
    } else {
        cwd.join(dest)
    };
    let mut out = PathBuf::new();
    for comp in raw.components() {
        if comp != Component::CurDir {
            out.push(comp.as_os_str());
        }
    }
    if out.as_os_str().is_empty() {
        cwd.to_path_buf()
    } else {
        out
    }
}

/// Returns `Some(cwd)` when `dest_abs` descends strictly beneath `cwd` without
/// `..` components, so walking components starts at `cwd` instead of re-checking
/// OS-level symlinks above `cwd`.
fn extract_trusted_anchor<'a>(cwd: &'a Path, dest: &Path, dest_abs: &Path) -> Option<&'a Path> {
    let has_parent_dir = dest.components().any(|c| matches!(c, Component::ParentDir));
    if has_parent_dir {
        return None;
    }
    dest_abs.starts_with(cwd).then_some(cwd)
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn symlink_extract_error(path: &Path) -> CliError {
    CliError::Resolve(format!(
        "cannot extract through symlink {}",
        escape(path.as_os_str().as_encoded_bytes())
    ))
}

fn reject_symlink_leaf(path: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse(&meta) => Err(CliError::Resolve(format!(
            "cannot extract to symlink {}",
            escape(path.as_os_str().as_encoded_bytes())
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotADirectory => Ok(()),
        Err(source) => Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Rewrites macOS top-level OS symlinks (`/var`, `/tmp`, `/etc`) to their
/// canonical `/private/...` targets when they appear as a proper ancestor prefix.
#[cfg(target_os = "macos")]
fn rewrite_macos_os_prefix(path: &Path) -> PathBuf {
    for (alias, real) in [
        ("/var", "/private/var"),
        ("/tmp", "/private/tmp"),
        ("/etc", "/private/etc"),
    ] {
        if let Ok(rest) = path.strip_prefix(alias) {
            if !rest.as_os_str().is_empty() {
                return Path::new(real).join(rest);
            }
        }
    }
    path.to_path_buf()
}

/// Walks every component of `dir` (starting from `trusted_anchor` when
/// applicable) using `symlink_metadata`, rejecting any symlink or non-directory
/// component and creating missing directories one component at a time.
fn ensure_dir_no_symlinks(dir: &Path, trusted_anchor: Option<&Path>) -> Result<(), CliError> {
    #[cfg(target_os = "macos")]
    let owned_dir;
    let (mut cur, remainder): (PathBuf, &Path) = match trusted_anchor
        .and_then(|anchor| dir.strip_prefix(anchor).ok().map(|rest| (anchor, rest)))
    {
        Some((anchor, rest)) if !rest.components().any(|c| matches!(c, Component::ParentDir)) => {
            (anchor.to_path_buf(), rest)
        }
        _ => {
            #[cfg(target_os = "macos")]
            {
                owned_dir = rewrite_macos_os_prefix(dir);
                (PathBuf::new(), owned_dir.as_path())
            }
            #[cfg(not(target_os = "macos"))]
            {
                (PathBuf::new(), dir)
            }
        }
    };

    for comp in remainder.components() {
        match comp {
            Component::Prefix(p) => {
                cur.push(p.as_os_str());
            }
            Component::RootDir => {
                cur.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                cur.pop();
            }
            Component::Normal(part) => {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if is_symlink_or_reparse(&meta) => {
                        return Err(symlink_extract_error(&cur));
                    }
                    Ok(meta) if meta.file_type().is_dir() => {}
                    Ok(_) => {
                        return Err(CliError::Resolve(format!(
                            "cannot extract through non-directory {}",
                            escape(cur.as_os_str().as_encoded_bytes())
                        )));
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        match fs::create_dir(&cur) {
                            Ok(()) => {}
                            Err(create_err)
                                if create_err.kind() == io::ErrorKind::AlreadyExists =>
                            {
                                let meta =
                                    fs::symlink_metadata(&cur).map_err(|source| CliError::Io {
                                        path: cur.clone(),
                                        source,
                                    })?;
                                if is_symlink_or_reparse(&meta) {
                                    return Err(symlink_extract_error(&cur));
                                }
                                if !meta.file_type().is_dir() {
                                    return Err(CliError::Resolve(format!(
                                        "cannot extract through non-directory {}",
                                        escape(cur.as_os_str().as_encoded_bytes())
                                    )));
                                }
                            }
                            Err(source) => {
                                return Err(CliError::Io { path: cur, source });
                            }
                        }
                    }
                    Err(source) => {
                        return Err(CliError::Io { path: cur, source });
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn open_extracted_file_nofollow(dest: &Path) -> Result<fs::File, CliError> {
    use rustix::fs::{open, Mode, OFlags};

    let fd = open(
        dest,
        OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::TRUNC
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP | Mode::ROTH | Mode::WOTH,
    )
    .map_err(|err| {
        if err == rustix::io::Errno::LOOP {
            CliError::Resolve(format!(
                "cannot extract to symlink {}",
                escape(dest.as_os_str().as_encoded_bytes())
            ))
        } else {
            CliError::Io {
                path: dest.to_path_buf(),
                source: io::Error::from(err),
            }
        }
    })?;
    let file = fs::File::from(fd);
    let meta = file.metadata().map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(CliError::Resolve(format!(
            "cannot extract to non-regular file {}",
            escape(dest.as_os_str().as_encoded_bytes())
        )));
    }
    Ok(file)
}

#[cfg(windows)]
fn open_extracted_file_nofollow(dest: &Path) -> Result<fs::File, CliError> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dest)
        .map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
    let meta = file.metadata().map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || meta.file_type().is_symlink() {
        return Err(CliError::Resolve(format!(
            "cannot extract to symlink {}",
            escape(dest.as_os_str().as_encoded_bytes())
        )));
    }
    if !meta.is_file() {
        return Err(CliError::Resolve(format!(
            "cannot extract to non-regular file {}",
            escape(dest.as_os_str().as_encoded_bytes())
        )));
    }
    file.set_len(0).map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_extracted_file_nofollow(dest: &Path) -> Result<fs::File, CliError> {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dest)
        .map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })
}

fn disk_path(root: &Path, rel: &[u8]) -> Result<PathBuf, CliError> {
    let mut out = root.to_path_buf();
    for comp in rel.split(|&b| b == b'/') {
        if comp.is_empty() {
            continue;
        }
        let os = bytes_to_os(comp).ok_or(CliError::Kernel(KernelError::InvalidParams(
            "path is not valid Unicode on this platform",
        )))?;
        out.push(os);
    }
    Ok(out)
}

#[cfg(unix)]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(s.as_bytes().to_vec())
}

#[cfg(not(unix))]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    s.to_str().map(|s| s.as_bytes().to_vec())
}

#[cfg(unix)]
fn bytes_to_os(bytes: &[u8]) -> Option<&OsStr> {
    use std::os::unix::ffi::OsStrExt;
    Some(OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn bytes_to_os(bytes: &[u8]) -> Option<&OsStr> {
    std::str::from_utf8(bytes).ok().map(OsStr::new)
}

fn render_resolved(paths: &[Vec<u8>], how: &str, report: Option<&CheckoutReport>) -> String {
    let mut out = String::new();
    for path in paths {
        out.push_str(&format!("resolved {} ({how})\n", escape(path)));
    }
    if let Some(report) = report {
        for rescue in &report.rescues {
            let change: String = rescue.change.render().chars().take(8).collect();
            out.push_str(&format!(
                "rescued {} files into {change}\n",
                rescue.paths.len()
            ));
        }
        for path in &report.unmaterialized {
            out.push_str("unmaterialized ");
            out.push_str(&escape(path));
            out.push('\n');
        }
        for path in &report.pending {
            out.push_str("pending ");
            out.push_str(&escape(path));
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use pqvcs_kernel::crypto::Profile;
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::{ChangeId, ConflictOrigin, ConflictSide, TreeEntry};

    use super::*;
    use crate::keys::Signer;
    use crate::ops::test_support::TestDir;
    use crate::wc::state::WcRecord;

    #[test]
    fn prepare_tool_file_reads_torn_tail_without_modifying_oplog() {
        let dir = TestDir::new();
        let root = dir.0.clone();
        let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let mut idx = super::super::open_index_write(&repo).unwrap();
        let signer =
            Signer::Device(pqvcs_kernel::crypto::KeyPair::generate(Profile::Default).unwrap());

        let base_blob = store_file(
            repo.store(),
            HashAlgorithm::Sha384,
            b"base\n",
            &ChunkerParams::default(),
        )
        .unwrap();
        let cur_blob = store_file(
            repo.store(),
            HashAlgorithm::Sha384,
            b"current\n",
            &ChunkerParams::default(),
        )
        .unwrap();
        let oth_blob = store_file(
            repo.store(),
            HashAlgorithm::Sha384,
            b"other\n",
            &ChunkerParams::default(),
        )
        .unwrap();
        let conflict = Conflict {
            base: ConflictSide {
                kind: Some(EntryKind::File),
                target: Some(base_blob),
            },
            current: ConflictSide {
                kind: Some(EntryKind::File),
                target: Some(cur_blob),
            },
            other: ConflictSide {
                kind: Some(EntryKind::File),
                target: Some(oth_blob),
            },
            origin: ConflictOrigin::Merge,
        };
        let conflict_id = repo.store().put(&conflict.encode().unwrap()).unwrap();
        let tree = Tree::new(vec![TreeEntry {
            name: b"a.txt".to_vec(),
            kind: EntryKind::Conflict,
            target: conflict_id.clone(),
        }])
        .unwrap();
        let tree_id = repo.store().put(&tree.encode().unwrap()).unwrap();
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree: tree_id,
            description: Vec::new(),
            time: SystemClock.now(),
        };
        let rev_id = repo.store().put(&change.encode().unwrap()).unwrap();
        let view = View::new(rev_id.clone(), Vec::new()).unwrap();
        record(
            &repo,
            &mut idx,
            &signer,
            op_type::INIT,
            &view,
            std::slice::from_ref(&rev_id),
            None,
        )
        .unwrap();

        fs::write(root.join("a.txt"), b"current\n").unwrap();

        let repo_dir = repo.dir().to_path_buf();
        drop(idx);
        drop(repo);

        // Append 40 bytes of an unfinished frame to simulate a crash tail.
        let oplog_path = repo_dir.join("oplog");
        let mut torn = fs::read(&oplog_path).unwrap();
        let prefix: Vec<u8> = torn.iter().take(40).copied().collect();
        torn.extend_from_slice(&prefix);
        fs::write(&oplog_path, &torn).unwrap();

        let entries_before = || {
            let mut names: Vec<String> = fs::read_dir(&repo_dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        };
        let before_names = entries_before();

        let ctx = RunContext::resolve_from(&root, &[], None).unwrap();
        let prepared = prepare_tool_file(&ctx, b"a.txt").unwrap();
        assert_eq!(prepared.conflict_id, conflict_id);
        assert_eq!(prepared.base_bytes, b"base\n");
        assert_eq!(prepared.current_bytes, b"current\n");
        assert_eq!(prepared.other_bytes, b"other\n");

        // The torn tail and repository directory must remain completely untouched.
        assert_eq!(fs::read(&oplog_path).unwrap(), torn);
        assert_eq!(entries_before(), before_names);
    }

    fn temp_repo(label: &str) -> (PathBuf, Repo) {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ord-resolve-unit-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let repo = Repo::init(&dir, HashAlgorithm::Sha384, Profile::Default).unwrap();
        (dir, repo)
    }

    fn store_bytes(repo: &Repo, bytes: &[u8]) -> ObjectId {
        store_file(
            repo.store(),
            repo.config().hash,
            bytes,
            &ChunkerParams::default(),
        )
        .unwrap()
    }

    fn side(kind: EntryKind, target: ObjectId) -> ConflictSide {
        ConflictSide {
            kind: Some(kind),
            target: Some(target),
        }
    }

    fn empty_side() -> ConflictSide {
        ConflictSide {
            kind: None,
            target: None,
        }
    }

    #[test]
    fn apply_disk_state_non_unix_preserves_executable_for_file_conflict() {
        let (dir, repo) = temp_repo("file-exec");
        let id_a = store_bytes(&repo, b"#!/bin/sh\necho a\n");
        let id_b = store_bytes(&repo, b"#!/bin/sh\necho b\n");
        let conflict = Conflict {
            base: side(EntryKind::Executable, id_a.clone()),
            current: side(EntryKind::Executable, id_a),
            other: side(EntryKind::File, id_b),
            origin: ConflictOrigin::Merge,
        };

        fs::write(repo.root().join("deploy.sh"), b"#!/bin/sh\necho merged\n").unwrap();
        let mut flat = BTreeMap::new();
        apply_disk_state_for_platform(
            &repo,
            &mut flat,
            b"deploy.sh",
            &conflict,
            &WcState::default(),
            false,
            false,
        )
        .unwrap();

        assert_eq!(
            flat.get(b"deploy.sh".as_slice()).unwrap().kind,
            EntryKind::Executable
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_disk_state_non_unix_preserves_executable_in_dir_conflict() {
        let (dir, repo) = temp_repo("dir-exec");
        let script_id = store_bytes(&repo, b"#!/bin/sh\necho run\n");
        let note_id = store_bytes(&repo, b"readme\n");

        let mut cur_entries = BTreeMap::new();
        cur_entries.insert(
            b"deploy.sh".to_vec(),
            Entry {
                kind: EntryKind::Executable,
                target: script_id.clone(),
            },
        );
        cur_entries.insert(
            b"notes.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: note_id.clone(),
            },
        );
        let cur_tree = build_tree(repo.store(), &cur_entries).unwrap();

        let mut other_entries = BTreeMap::new();
        other_entries.insert(
            b"sub/helper.sh".to_vec(),
            Entry {
                kind: EntryKind::Executable,
                target: script_id,
            },
        );
        let other_tree = build_tree(repo.store(), &other_entries).unwrap();

        let conflict = Conflict {
            base: empty_side(),
            current: side(EntryKind::Directory, cur_tree),
            other: side(EntryKind::Directory, other_tree),
            origin: ConflictOrigin::Merge,
        };

        fs::create_dir_all(repo.root().join("scripts/sub")).unwrap();
        fs::write(
            repo.root().join("scripts/deploy.sh"),
            b"#!/bin/sh\necho merged\n",
        )
        .unwrap();
        fs::write(
            repo.root().join("scripts/sub/helper.sh"),
            b"#!/bin/sh\necho helper\n",
        )
        .unwrap();
        fs::write(repo.root().join("scripts/notes.txt"), b"updated\n").unwrap();

        let mut flat = BTreeMap::new();
        apply_disk_state_for_platform(
            &repo,
            &mut flat,
            b"scripts",
            &conflict,
            &WcState::default(),
            false,
            false,
        )
        .unwrap();

        assert_eq!(
            flat.get(b"scripts/deploy.sh".as_slice()).unwrap().kind,
            EntryKind::Executable
        );
        assert_eq!(
            flat.get(b"scripts/sub/helper.sh".as_slice()).unwrap().kind,
            EntryKind::Executable
        );
        assert_eq!(
            flat.get(b"scripts/notes.txt".as_slice()).unwrap().kind,
            EntryKind::File
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_disk_state_non_unix_preserves_symlink_fallback_and_rejects_mixed() {
        let (dir, repo) = temp_repo("symlink-fallback");
        let target_a = store_bytes(&repo, b"target-a");
        let target_b = store_bytes(&repo, b"target-b");

        // 1. Symlink-only conflict resolves plain file as EntryKind::Symlink.
        let symlink_conflict = Conflict {
            base: empty_side(),
            current: side(EntryKind::Symlink, target_a.clone()),
            other: side(EntryKind::Symlink, target_b.clone()),
            origin: ConflictOrigin::Merge,
        };
        fs::write(repo.root().join("link"), b"target-merged").unwrap();
        let mut flat = BTreeMap::new();
        apply_disk_state_for_platform(
            &repo,
            &mut flat,
            b"link",
            &symlink_conflict,
            &WcState::default(),
            false,
            false,
        )
        .unwrap();
        assert_eq!(
            flat.get(b"link".as_slice()).unwrap().kind,
            EntryKind::Symlink
        );

        // 2. PathState::SymlinkAsFile in WcState preserves EntryKind::Symlink.
        let mut wc_state = WcState::default();
        wc_state.records.insert(
            b"link-from-state".to_vec(),
            WcRecord {
                state: PathState::SymlinkAsFile {
                    target: target_a.clone(),
                },
                size: 8,
                mtime_ns: 0,
            },
        );
        let empty_conflict = Conflict {
            base: empty_side(),
            current: empty_side(),
            other: empty_side(),
            origin: ConflictOrigin::Merge,
        };
        fs::write(repo.root().join("link-from-state"), b"target-a").unwrap();
        apply_disk_state_for_platform(
            &repo,
            &mut flat,
            b"link-from-state",
            &empty_conflict,
            &wc_state,
            false,
            false,
        )
        .unwrap();
        assert_eq!(
            flat.get(b"link-from-state".as_slice()).unwrap().kind,
            EntryKind::Symlink
        );

        // 3. Mixed symlink-vs-file conflict returns an actionable error.
        let mixed_conflict = Conflict {
            base: empty_side(),
            current: side(EntryKind::Symlink, target_a),
            other: side(EntryKind::File, target_b),
            origin: ConflictOrigin::Merge,
        };
        fs::write(repo.root().join("mixed"), b"plain contents").unwrap();
        let err = apply_disk_state_for_platform(
            &repo,
            &mut flat,
            b"mixed",
            &mixed_conflict,
            &WcState::default(),
            false,
            false,
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("ord resolve --take"),
            "expected guidance to use ord resolve --take, got: {msg}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
