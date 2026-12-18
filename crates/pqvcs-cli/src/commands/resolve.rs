//! `ord resolve` — inspect and resolve working-copy conflicts.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use clap::{Args, ValueEnum};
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
use crate::wc::conflict::{self, Side};
use crate::wc::portable::fold_key;
use crate::wc::state::Entry;
use crate::wc::tree::{build_tree, flatten, join, EmptyDirs};

use super::save::{paths_for_repo, print_snapshot_warnings, write_stdout};

/// Environment variable naming the default external 3-way merge tool.
pub const MERGE_TOOL_ENV: &str = "ORD_MERGE_TOOL";

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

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
pub struct ResolveArgs {
    /// List conflicted paths with their conflict kind and sides.
    #[arg(
        long,
        conflicts_with_all = ["extract", "side", "take", "mark_resolved", "ours", "theirs", "base", "tool"]
    )]
    pub list: bool,

    /// Write one side of a conflicted path to this destination without changing repository state.
    #[arg(
        long,
        value_name = "DEST",
        requires = "side",
        conflicts_with_all = ["list", "take", "mark_resolved", "ours", "theirs", "base", "tool"]
    )]
    pub extract: Option<PathBuf>,

    /// Which conflict side to extract (used with --extract).
    #[arg(long, value_enum, requires = "extract")]
    pub side: Option<ConflictSideArg>,

    /// Resolve the given conflicted paths by taking this side.
    #[arg(
        long,
        value_enum,
        conflicts_with_all = ["list", "extract", "side", "mark_resolved", "ours", "theirs", "base", "tool"]
    )]
    pub take: Option<ConflictSideArg>,

    /// Resolve the given conflicted paths using their current on-disk state.
    #[arg(
        long,
        conflicts_with_all = ["list", "extract", "side", "take", "ours", "theirs", "base", "tool"]
    )]
    pub mark_resolved: bool,

    /// Resolve conflicts by keeping the `current` side.
    #[arg(
        long,
        conflicts_with_all = ["list", "extract", "side", "take", "mark_resolved", "theirs", "base", "tool"]
    )]
    pub ours: bool,

    /// Resolve conflicts by taking the `other` (`before`) side.
    #[arg(
        long,
        conflicts_with_all = ["list", "extract", "side", "take", "mark_resolved", "ours", "base", "tool"]
    )]
    pub theirs: bool,

    /// Resolve conflicts by taking the `base` (`after`) side.
    #[arg(
        long,
        conflicts_with_all = ["list", "extract", "side", "take", "mark_resolved", "ours", "theirs", "tool"]
    )]
    pub base: bool,

    /// External 3-way merge tool command to run on text conflicts.
    #[arg(
        long,
        value_name = "COMMAND",
        conflicts_with_all = ["list", "extract", "side", "take", "mark_resolved", "ours", "theirs", "base"]
    )]
    pub tool: Option<String>,

    /// Allow resolve during a Git operation (reserved for the Git bridge).
    #[arg(long)]
    pub force: bool,

    /// Conflicted paths to inspect or resolve (defaults to all conflicted paths for `--list`, `--ours`, `--theirs`, `--base`, and `--tool`).
    pub paths: Vec<PathBuf>,
}

/// Inspects or resolves working-copy conflicts.
pub fn resolve(args: &ResolveArgs) -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    if args.list {
        return list_conflicts(&cwd, &args.paths);
    }
    if let (Some(dest), Some(side)) = (&args.extract, args.side) {
        return extract_side(&cwd, dest, side, &args.paths);
    }
    apply_resolution(&cwd, args)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResolutionMode {
    Take(ConflictSideArg),
    MarkResolved,
    Tool(String),
}

struct WorkingCopy {
    view: View,
    change: Change,
    flat: BTreeMap<Vec<u8>, Entry>,
}

struct PreparedResolution {
    resolved_paths: Vec<Vec<u8>>,
    mode: ResolutionMode,
    current: Change,
    next_view: View,
    resolved_id: ObjectId,
    target_tree: ObjectId,
}

fn choose_mode(args: &ResolveArgs) -> Result<ResolutionMode, CliError> {
    if let Some(side) = args.take {
        return Ok(ResolutionMode::Take(side));
    }
    if args.mark_resolved {
        return Ok(ResolutionMode::MarkResolved);
    }
    if args.ours {
        return Ok(ResolutionMode::Take(ConflictSideArg::Current));
    }
    if args.theirs {
        return Ok(ResolutionMode::Take(ConflictSideArg::Before));
    }
    if args.base {
        return Ok(ResolutionMode::Take(ConflictSideArg::After));
    }
    if let Some(tool) = &args.tool {
        if tool.trim().is_empty() {
            return Err(CliError::MergeTool {
                message: "merge tool command must not be empty".to_owned(),
            });
        }
        return Ok(ResolutionMode::Tool(tool.clone()));
    }
    if let Ok(tool) = env::var(MERGE_TOOL_ENV) {
        if !tool.trim().is_empty() {
            return Ok(ResolutionMode::Tool(tool));
        }
    }
    Err(CliError::NoMergeTool)
}

fn list_conflicts(cwd: &Path, raw_paths: &[PathBuf]) -> Result<(), CliError> {
    let repo = Repo::open(cwd, LockMode::Write)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let requested_paths = paths_for_repo(&repo, cwd, raw_paths)?;
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);

    let result = (|| -> Result<(), CliError> {
        let wc = load_working_copy(&repo, &idx)?;
        let conflicts = conflict_entries(&wc.flat);
        let selected_paths = if requested_paths.is_empty() {
            conflicts.keys().cloned().collect::<Vec<_>>()
        } else {
            resolve_requested_paths(&conflicts, &requested_paths, repo.config().case_insensitive)?
        };
        if selected_paths.is_empty() {
            write_stdout("no conflicts\n")?;
            return super::finish(&repo, &mut idx, &signer);
        }
        let mut out = String::new();
        for path in selected_paths {
            let entry = conflicts
                .get(&path)
                .ok_or_else(|| not_conflicted_error(&path, &conflicts))?;
            let conflict = load_conflict(&repo, &entry.target)?;
            let summary = conflict::summarize(repo.store(), &conflict)?;
            out.push_str(&format!(
                "{} [{}]\n  current: {}\n  after:   {}\n  before:  {}\n",
                escape(&path),
                summary.kind.as_str(),
                summary.current.render_detailed(),
                summary.after.render_detailed(),
                summary.before.render_detailed(),
            ));
        }
        write_stdout(&out)?;
        super::finish(&repo, &mut idx, &signer)
    })();
    result.map_err(|err| after_snapshot(report.op.as_ref(), err))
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

fn apply_resolution(cwd: &Path, args: &ResolveArgs) -> Result<(), CliError> {
    if args.paths.is_empty() {
        if args.take.is_some() {
            return Err(CliError::Resolve(
                "--take requires at least one conflicted path".to_owned(),
            ));
        }
        if args.mark_resolved {
            return Err(CliError::Resolve(
                "--mark-resolved requires at least one conflicted path".to_owned(),
            ));
        }
    }
    let repo = Repo::open(cwd, LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, args.force)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let paths = paths_for_repo(&repo, cwd, &args.paths)?;
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);
    let snapshot_op = report.op.clone();

    let result = (|| -> Result<Option<PreparedResolution>, CliError> {
        let wc = load_working_copy(&repo, &idx)?;
        let conflicts = conflict_entries(&wc.flat);
        let case_insensitive = repo.config().case_insensitive;
        let resolved_paths = if paths.is_empty() {
            conflicts.keys().cloned().collect::<Vec<_>>()
        } else {
            resolve_requested_paths(&conflicts, &paths, case_insensitive)?
        };
        if resolved_paths.is_empty() {
            return Ok(None);
        }

        let mode = choose_mode(args)?;
        if matches!(mode, ResolutionMode::Tool(_)) {
            for path in &resolved_paths {
                let entry = conflicts
                    .get(path)
                    .ok_or_else(|| not_conflicted_error(path, &conflicts))?;
                let conflict = load_conflict(&repo, &entry.target)?;
                let kind = conflict::classify(repo.store(), &conflict)?;
                if !kind.is_text() {
                    return Err(CliError::MergeToolUnsupportedKind {
                        path: escape(path),
                        kind: kind.as_str(),
                    });
                }
            }
        }

        let mut target_flat = wc.flat;
        for path in &resolved_paths {
            let entry = conflicts
                .get(path)
                .ok_or_else(|| not_conflicted_error(path, &conflicts))?;
            match &mode {
                ResolutionMode::Take(side_arg) => {
                    let conflict = load_conflict(&repo, &entry.target)?;
                    let side = select_side(&conflict, *side_arg);
                    apply_conflict_side(repo.store(), &mut target_flat, path, side)?;
                }
                ResolutionMode::MarkResolved => {
                    apply_disk_state(&repo, &mut target_flat, path)?;
                }
                ResolutionMode::Tool(command) => {
                    let conflict = load_conflict(&repo, &entry.target)?;
                    let merged = run_merge_tool(&repo, command, path, &conflict)?;
                    target_flat.insert(path.clone(), merged);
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
        Ok(Some(PreparedResolution {
            resolved_paths,
            mode,
            current: wc.change,
            next_view,
            resolved_id,
            target_tree,
        }))
    })();

    let Some(PreparedResolution {
        resolved_paths,
        mode,
        current,
        next_view,
        resolved_id,
        target_tree,
    }) = (match result {
        Ok(v) => v,
        Err(err) => return Err(after_snapshot(snapshot_op.as_ref(), err)),
    })
    else {
        return write_stdout("no conflicts\n")
            .and_then(|()| super::finish(&repo, &mut idx, &signer))
            .map_err(|err| after_snapshot(snapshot_op.as_ref(), err));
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

    let text = render_resolved(&resolved_paths, &mode, &checkout_report);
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

fn resolve_requested_paths(
    conflicts: &BTreeMap<Vec<u8>, Entry>,
    requested: &[Vec<u8>],
    case_insensitive: bool,
) -> Result<Vec<Vec<u8>>, CliError> {
    let mut resolved_paths = Vec::with_capacity(requested.len());
    let mut seen = BTreeSet::new();
    for req in requested {
        let resolved = resolve_conflict_path(conflicts, req, case_insensitive)?;
        if seen.insert(resolved.clone()) {
            resolved_paths.push(resolved);
        }
    }
    Ok(resolved_paths)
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

fn apply_disk_state(
    repo: &Repo,
    target_flat: &mut BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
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

/// RAII temporary directory inside `.sor/tmp` that always removes itself on drop.
struct TempMergeDir {
    path: PathBuf,
}

impl TempMergeDir {
    fn create(repo: &Repo) -> Result<Self, CliError> {
        let parent = repo.dir().join("tmp");
        fs::create_dir_all(&parent).map_err(|source| CliError::Io {
            path: parent.clone(),
            source,
        })?;
        let pid = std::process::id();
        for _ in 0..1024u32 {
            let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!("resolve-{pid}-{seq}"));
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(CliError::Io {
                        path: candidate,
                        source,
                    });
                }
            }
        }
        Err(CliError::MergeTool {
            message: "could not create temporary directory for merge tool".to_owned(),
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempMergeDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_merge_tool(
    repo: &Repo,
    command_str: &str,
    path: &[u8],
    conflict: &Conflict,
) -> Result<Entry, CliError> {
    let current = Side::load(repo.store(), &conflict.current)?;
    let base = Side::load(repo.store(), &conflict.base)?;
    let other = Side::load(repo.store(), &conflict.other)?;

    let temp_dir = TempMergeDir::create(repo)?;
    let base_path = temp_dir.path().join("base");
    let current_path = temp_dir.path().join("current");
    let other_path = temp_dir.path().join("other");
    let output_path = temp_dir.path().join("output");

    write_side_file(&base_path, &base)?;
    write_side_file(&current_path, &current)?;
    write_side_file(&other_path, &other)?;
    write_bytes(&output_path, b"")?;

    let (program, args) = build_tool_invocation(
        command_str,
        &base_path,
        &current_path,
        &other_path,
        &output_path,
    )?;

    let status = Command::new(&program)
        .args(&args)
        .env("ORD_MERGE_BASE", &base_path)
        .env("ORD_MERGE_CURRENT", &current_path)
        .env("ORD_MERGE_OTHER", &other_path)
        .env("ORD_MERGE_OUTPUT", &output_path)
        .status()
        .map_err(|source| CliError::MergeTool {
            message: format!(
                "could not launch '{}': {source}",
                escape(program.as_encoded_bytes())
            ),
        })?;

    if !status.success() {
        let detail = match status.code() {
            Some(code) => format!("exited with status {code}"),
            None => "terminated by signal".to_owned(),
        };
        return Err(CliError::MergeTool {
            message: format!(
                "'{}' {detail} for {}; conflict left intact",
                escape(program.as_encoded_bytes()),
                escape(path)
            ),
        });
    }

    let merged_bytes = fs::read(&output_path).map_err(|source| CliError::MergeTool {
        message: format!(
            "merge tool did not produce output file for {}: {source}",
            escape(path)
        ),
    })?;
    let target = store_file(
        repo.store(),
        repo.config().hash,
        &merged_bytes,
        &ChunkerParams::default(),
    )?;
    let kind = merged_entry_kind(conflict);
    Ok(Entry { kind, target })
}

fn merged_entry_kind(conflict: &Conflict) -> EntryKind {
    if conflict.current.kind == Some(EntryKind::Executable)
        || (conflict.current.kind.is_none() && conflict.other.kind == Some(EntryKind::Executable))
    {
        EntryKind::Executable
    } else {
        EntryKind::File
    }
}

fn write_side_file(path: &Path, side: &Side) -> Result<(), CliError> {
    let bytes = match side {
        Side::Bytes(b) => b.as_slice(),
        Side::Absent | Side::Opaque => b"",
    };
    write_bytes(path, bytes)
}

fn write_bytes(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    fs::write(path, bytes).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Splits a command string into argv tokens (supporting single quotes, double
/// quotes, and backslash escapes) and substitutes `$base`, `$current`,
/// `$other`, and `$output` placeholders. If no placeholder appears, the four
/// paths are appended as positional arguments in order.
fn build_tool_invocation(
    command: &str,
    base: &Path,
    current: &Path,
    other: &Path,
    output: &Path,
) -> Result<(OsString, Vec<OsString>), CliError> {
    let tokens = split_command_words(command)?;
    let Some((first, rest)) = tokens.split_first() else {
        return Err(CliError::MergeTool {
            message: "merge tool command must not be empty".to_owned(),
        });
    };
    let program = OsString::from(first);
    let mut used_placeholder = false;
    let mut args = Vec::with_capacity(rest.len().saturating_add(4));
    for token in rest {
        let (substituted, replaced) = substitute_placeholders(token, base, current, other, output);
        if replaced {
            used_placeholder = true;
        }
        args.push(substituted);
    }
    if !used_placeholder {
        args.push(base.as_os_str().to_os_string());
        args.push(current.as_os_str().to_os_string());
        args.push(other.as_os_str().to_os_string());
        args.push(output.as_os_str().to_os_string());
    }
    Ok((program, args))
}

fn substitute_placeholders(
    token: &str,
    base: &Path,
    current: &Path,
    other: &Path,
    output: &Path,
) -> (OsString, bool) {
    let replacements: [(&str, &Path); 4] = [
        ("$base", base),
        ("$current", current),
        ("$other", other),
        ("$output", output),
    ];
    for (name, path) in replacements {
        if token == name {
            return (path.as_os_str().to_os_string(), true);
        }
    }
    let mut out = OsString::new();
    let mut rest = token;
    let mut replaced = false;
    while !rest.is_empty() {
        let mut matched = false;
        for (name, path) in replacements {
            if let Some(after) = rest.strip_prefix(name) {
                out.push(path.as_os_str());
                rest = after;
                replaced = true;
                matched = true;
                break;
            }
        }
        if !matched {
            if let Some(ch) = rest.chars().next() {
                let mut buf = [0u8; 4];
                out.push(ch.encode_utf8(&mut buf));
                rest = rest.get(ch.len_utf8()..).unwrap_or_default();
            } else {
                break;
            }
        }
    }
    (out, replaced)
}

fn split_command_words(input: &str) -> Result<Vec<String>, CliError> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => match chars.next() {
                    Some(escaped) => current.push(escaped),
                    None => {
                        return Err(CliError::MergeTool {
                            message: "unterminated escape in merge tool command".to_owned(),
                        });
                    }
                },
                _ => current.push(ch),
            }
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                in_word = true;
            }
            '"' => {
                in_double = true;
                in_word = true;
            }
            '\\' => {
                in_word = true;
                match chars.next() {
                    Some(escaped) => current.push(escaped),
                    None => {
                        return Err(CliError::MergeTool {
                            message: "unterminated escape in merge tool command".to_owned(),
                        });
                    }
                }
            }
            c if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut current));
                    in_word = false;
                }
            }
            _ => {
                in_word = true;
                current.push(ch);
            }
        }
    }
    if in_single || in_double {
        return Err(CliError::MergeTool {
            message: "unclosed quote in merge tool command".to_owned(),
        });
    }
    if in_word {
        words.push(current);
    }
    Ok(words)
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

fn render_resolved(paths: &[Vec<u8>], mode: &ResolutionMode, report: &CheckoutReport) -> String {
    let mut out = String::new();
    let how = match mode {
        ResolutionMode::Take(side) => format!("took {}", side.as_str()),
        ResolutionMode::MarkResolved => "marked resolved".to_owned(),
        ResolutionMode::Tool(_) => "merged".to_owned(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_command_words_handles_quotes_and_escapes() {
        assert_eq!(
            split_command_words("my-tool --flag 'with space' \"two\\ words\"").unwrap(),
            vec!["my-tool", "--flag", "with space", "two words"]
        );
        assert!(split_command_words("my-tool 'unclosed").is_err());
        assert!(split_command_words("my-tool \"unclosed").is_err());
        assert!(split_command_words("my-tool trailing\\").is_err());
    }

    #[test]
    fn build_tool_invocation_appends_positional_paths_by_default() {
        let (prog, args) = build_tool_invocation(
            "merge-script --quiet",
            Path::new("/tmp/base"),
            Path::new("/tmp/current"),
            Path::new("/tmp/other"),
            Path::new("/tmp/output"),
        )
        .unwrap();
        assert_eq!(prog, OsString::from("merge-script"));
        assert_eq!(
            args,
            vec![
                OsString::from("--quiet"),
                OsString::from("/tmp/base"),
                OsString::from("/tmp/current"),
                OsString::from("/tmp/other"),
                OsString::from("/tmp/output"),
            ]
        );
    }

    #[test]
    fn build_tool_invocation_substitutes_placeholders() {
        let (prog, args) = build_tool_invocation(
            "kdiff3 $base $current $other -o $output --out=$output",
            Path::new("/tmp/b"),
            Path::new("/tmp/c"),
            Path::new("/tmp/o"),
            Path::new("/tmp/out"),
        )
        .unwrap();
        assert_eq!(prog, OsString::from("kdiff3"));
        assert_eq!(
            args,
            vec![
                OsString::from("/tmp/b"),
                OsString::from("/tmp/c"),
                OsString::from("/tmp/o"),
                OsString::from("-o"),
                OsString::from("/tmp/out"),
                OsString::from("--out=/tmp/out"),
            ]
        );
    }
}
