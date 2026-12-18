//! `ord resolve` — inspect and resolve working-copy conflicts.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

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
use crate::wc::portable::fold_key;
use crate::wc::scan;
use crate::wc::state::{mtime_ns, Entry, PathState, WcState};
use crate::wc::tree::{build_tree, flatten, join, EmptyDirs};

use super::save::{paths_for_repo, print_snapshot_warnings, write_stdout};

/// Which side of a conflict to inspect or apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConflictSideArg {
    /// The working-copy side before the conflicting undo.
    Current,
    /// The side after the agent run (base).
    After,
    /// The side before the agent run (other).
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
        .args(["list", "extract", "take", "mark_resolved"])
))]
pub struct ResolveArgs {
    /// List all conflicted paths with their conflict kind and sides.
    #[arg(long, conflicts_with_all = ["extract", "side", "take", "mark_resolved", "paths"])]
    pub list: bool,

    /// Write one side of a conflicted path to this destination without changing repository state.
    #[arg(
        long,
        value_name = "DEST",
        requires = "side",
        conflicts_with_all = ["take", "mark_resolved"]
    )]
    pub extract: Option<PathBuf>,

    /// Which conflict side to extract (used with --extract).
    #[arg(long, value_enum, requires = "extract")]
    pub side: Option<ConflictSideArg>,

    /// Resolve the given conflicted paths by taking this side.
    #[arg(long, value_enum, conflicts_with_all = ["extract", "side", "mark_resolved"])]
    pub take: Option<ConflictSideArg>,

    /// Resolve the given conflicted paths using their current on-disk state.
    #[arg(long, conflicts_with_all = ["extract", "side", "take"])]
    pub mark_resolved: bool,

    /// Allow --mark-resolved when a text file still contains Ordinality conflict markers.
    #[arg(long, requires = "mark_resolved")]
    pub allow_markers: bool,

    /// Allow resolve during a Git operation (reserved for the Git bridge).
    #[arg(long)]
    pub force: bool,

    /// Conflicted paths to inspect or resolve.
    pub paths: Vec<PathBuf>,
}

/// Inspects or resolves working-copy conflicts.
pub fn resolve(args: &ResolveArgs) -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    if args.list {
        return list_conflicts(&cwd);
    }
    if let (Some(dest), Some(side)) = (&args.extract, args.side) {
        return extract_side(&cwd, dest, side, &args.paths);
    }
    if let Some(side) = args.take {
        return apply_resolution(&cwd, args.force, &args.paths, ResolutionMode::Take(side));
    }
    if args.mark_resolved {
        return apply_resolution(
            &cwd,
            args.force,
            &args.paths,
            ResolutionMode::MarkResolved {
                allow_markers: args.allow_markers,
            },
        );
    }
    Err(CliError::Resolve(
        "choose one of --list, --extract, --take, or --mark-resolved".to_owned(),
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolutionMode {
    Take(ConflictSideArg),
    MarkResolved { allow_markers: bool },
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

fn list_conflicts(cwd: &Path) -> Result<(), CliError> {
    let repo = Repo::open(cwd, LockMode::Read)?;
    let (idx, _) = OpIndex::open(&repo)?;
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
        out.push_str(&format!(
            "{} [{}]{status}\n  current: {}\n  after:   {}\n  before:  {}\n",
            escape(&path),
            summary.kind.as_str(),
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
    cwd: &Path,
    dest: &Path,
    side_arg: ConflictSideArg,
    raw_paths: &[PathBuf],
) -> Result<(), CliError> {
    if raw_paths.len() != 1 {
        return Err(CliError::Resolve(
            "--extract requires exactly one conflicted path".to_owned(),
        ));
    }
    let repo = Repo::open(cwd, LockMode::Read)?;
    let (idx, _) = OpIndex::open(&repo)?;
    let paths = paths_for_repo(&repo, cwd, raw_paths)?;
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

    let dest_abs = if dest.is_absolute() {
        dest.to_path_buf()
    } else {
        cwd.join(dest)
    };
    match (side.kind, &side.target) {
        (None, None) => {
            return Err(CliError::Resolve(format!(
                "cannot extract {} side of {}: side is absent",
                side_arg.as_str(),
                escape(&resolved)
            )));
        }
        (Some(EntryKind::File | EntryKind::Executable), Some(target)) => {
            let bytes = read_file(repo.store(), target)?;
            write_extracted_file(&dest_abs, &bytes, side.kind == Some(EntryKind::Executable))?;
        }
        (Some(EntryKind::Symlink), Some(target)) => {
            let bytes = read_file(repo.store(), target)?;
            write_extracted_symlink(&dest_abs, &bytes)?;
        }
        (Some(EntryKind::Directory), Some(target)) => {
            let tree = Tree::decode(&repo.store().get(target)?).map_err(KernelError::from)?;
            extract_tree(repo.store(), &tree, &dest_abs)?;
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
    cwd: &Path,
    force: bool,
    raw_paths: &[PathBuf],
    mode: ResolutionMode,
) -> Result<(), CliError> {
    if raw_paths.is_empty() {
        let flag = match mode {
            ResolutionMode::Take(_) => "--take",
            ResolutionMode::MarkResolved { .. } => "--mark-resolved",
        };
        return Err(CliError::Resolve(format!(
            "{flag} requires at least one conflicted path"
        )));
    }
    let repo = Repo::open(cwd, LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, force)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let paths = paths_for_repo(&repo, cwd, raw_paths)?;

    // Run recovery, dead-run cleanup, and Git import before inspecting
    // conflicts, without snapshotting targeted conflict paths yet.
    super::prepare_before_snapshot(&repo, &mut idx, &signer, &key_store)?;

    let pre_wc = load_working_copy(&repo, &idx)?;
    let pre_conflicts = conflict_entries(&pre_wc.flat);
    let case_insensitive = repo.config().case_insensitive;
    let mut resolved_paths = Vec::with_capacity(paths.len());
    let mut seen = BTreeSet::new();
    for req in &paths {
        let resolved = resolve_conflict_path(&pre_conflicts, req, case_insensitive)?;
        if seen.insert(resolved.clone()) {
            resolved_paths.push(resolved);
        }
    }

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
                    apply_disk_state(&repo, &mut target_flat, path, allow_markers)?;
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
        let next_view = View::new(resolved_id.clone(), wc.view.branches().to_vec())?;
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

    let text = render_resolved(&resolved_paths, mode, &checkout_report);
    write_stdout(&text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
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

fn apply_disk_state(
    repo: &Repo,
    target_flat: &mut BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
    allow_markers: bool,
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
        let kind = if is_executable(&meta) {
            EntryKind::Executable
        } else {
            EntryKind::File
        };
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
        scan_dir_into_flat(repo, &abs, path, target_flat)?;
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
            let kind = if is_executable(&meta) {
                EntryKind::Executable
            } else {
                EntryKind::File
            };
            let target = store_file(
                repo.store(),
                repo.config().hash,
                &bytes,
                &ChunkerParams::default(),
            )?;
            out.insert(child_rel, Entry { kind, target });
        } else if ft.is_dir() {
            scan_dir_into_flat(repo, &child_abs, &child_rel, out)?;
        }
    }
    Ok(())
}

fn extract_tree(store: &dyn ObjectStore, tree: &Tree, dest: &Path) -> Result<(), CliError> {
    let mut entries = BTreeMap::new();
    flatten(store, tree, &mut entries, None, EmptyDirs::Keep)?;
    fs::create_dir_all(dest).map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    for (rel, entry) in entries {
        let full = disk_path(dest, &rel)?;
        match entry.kind {
            EntryKind::Directory => {
                fs::create_dir_all(&full).map_err(|source| CliError::Io {
                    path: full.clone(),
                    source,
                })?;
            }
            EntryKind::File | EntryKind::Executable => {
                let bytes = read_file(store, &entry.target)?;
                write_extracted_file(&full, &bytes, entry.kind == EntryKind::Executable)?;
            }
            EntryKind::Symlink => {
                let bytes = read_file(store, &entry.target)?;
                write_extracted_symlink(&full, &bytes)?;
            }
            EntryKind::Submodule | EntryKind::Conflict => {}
        }
    }
    Ok(())
}

fn write_extracted_file(dest: &Path, bytes: &[u8], executable: bool) -> Result<(), CliError> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| CliError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    fs::write(dest, bytes).map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        fs::set_permissions(dest, perms).map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
    }
    #[cfg(not(unix))]
    let _ = executable;
    Ok(())
}

fn write_extracted_symlink(dest: &Path, target_bytes: &[u8]) -> Result<(), CliError> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| CliError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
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
        write_extracted_file(dest, target_bytes, false)
    }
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
fn is_executable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_meta: &fs::Metadata) -> bool {
    false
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

fn render_resolved(paths: &[Vec<u8>], mode: ResolutionMode, report: &CheckoutReport) -> String {
    let mut out = String::new();
    let how = match mode {
        ResolutionMode::Take(side) => format!("took {}", side.as_str()),
        ResolutionMode::MarkResolved { .. } => "marked resolved".to_owned(),
    };
    for path in paths {
        out.push_str(&format!("resolved {} ({how})\n", escape(path)));
    }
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
    out
}

fn id_prefix(id: &ObjectId) -> String {
    let hex = hex::encode(id.digest());
    let prefix: String = hex.chars().take(12).collect();
    format!("{}:{prefix}", id.alg().name())
}

fn after_snapshot(snapshot: Option<&ObjectId>, error: CliError) -> CliError {
    match snapshot {
        Some(op) => CliError::RecordedThenFailed {
            op: id_prefix(op),
            source: Box::new(error),
        },
        None => error,
    }
}
