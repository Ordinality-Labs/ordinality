//! Incremental tree lookup and patching helpers for `ord resolve`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;

use pqvcs_cli_core::helpers::{classify_metadata_at, FsEntryKind};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{
    check_entry_name, Change, ConflictSide, EntryKind, MultiConflict, Tree, View,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::display::escape;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::conflict;
use crate::wc::file_kind::{self, ConflictSideKinds};
use crate::wc::portable::{is_hfs_repository_alias, NameFolding};
use crate::wc::state::{Entry, WcState};
use crate::wc::tree::{build_tree, flatten, join, EmptyDirs, TreeCache, TreePatch};

use super::super::integrate::resolve_single;
use super::{conflict_entries, conflict_markers_error, disk_path, os_bytes, resolve_conflict_path};

pub(super) struct TargetRevisionMeta {
    pub(super) view: View,
    pub(super) rev_id: ObjectId,
    pub(super) is_wc: bool,
    pub(super) change: Change,
}

pub(super) fn load_target_revision_meta(
    repo: &Repo,
    idx: &OpIndex,
    rev_expr: Option<&str>,
) -> Result<TargetRevisionMeta, CliError> {
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "resolve needs the init operation first",
        ))?;
    let view = View::decode(&repo.store().get(&view_id)?).map_err(KernelError::from)?;
    load_target_revision_meta_in(repo, repo.store(), idx, &view, rev_expr)
}

pub(super) fn load_target_revision_meta_in(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    rev_expr: Option<&str>,
) -> Result<TargetRevisionMeta, CliError> {
    let rev_id = match rev_expr {
        None => repo.workspace_working_copy(view)?.clone(),
        Some(expr) => resolve_single(repo, store, idx, view, expr)?,
    };
    load_revision_meta_by_id_in(repo, store, view.clone(), &rev_id)
}

pub(super) fn load_revision_meta_by_id(
    repo: &Repo,
    idx: &OpIndex,
    rev_id: &ObjectId,
) -> Result<TargetRevisionMeta, CliError> {
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "resolve needs the init operation first",
        ))?;
    let view = View::decode(&repo.store().get(&view_id)?).map_err(KernelError::from)?;
    load_revision_meta_by_id_in(repo, repo.store(), view, rev_id)
}

pub(super) fn load_revision_meta_by_id_in(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: View,
    rev_id: &ObjectId,
) -> Result<TargetRevisionMeta, CliError> {
    let is_wc = rev_id == repo.workspace_working_copy(&view)?;
    let change = Change::decode(&store.get(rev_id)?).map_err(KernelError::from)?;
    Ok(TargetRevisionMeta {
        view,
        rev_id: rev_id.clone(),
        is_wc,
        change,
    })
}

pub(super) fn load_working_copy_meta(
    repo: &Repo,
    idx: &OpIndex,
) -> Result<TargetRevisionMeta, CliError> {
    load_target_revision_meta(repo, idx, None)
}

pub(super) fn collect_conflicts_in_tree(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    let root = Tree::decode(&store.get(tree_id)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(store, &root, &mut flat, None, EmptyDirs::Keep)?;
    Ok(conflict_entries(&flat))
}

pub(super) fn conflict_entry_at(
    cache: &mut TreeCache<'_>,
    tree_id: &ObjectId,
    path: &[u8],
) -> Result<Option<Entry>, CliError> {
    Ok(cache
        .flat_entry_at(tree_id, path)?
        .filter(|entry| entry.kind == EntryKind::Conflict))
}

/// Resolves targeted conflict paths from `tree_id` without flattening the full
/// tree when explicit exact paths are given. Falls back to full conflict
/// collection only for `--all`, case-insensitive spelling fallback, or
/// formatting `CliError::NotConflicted`.
pub(super) fn resolve_conflict_paths_incremental(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
    all: bool,
    requested: &[Vec<u8>],
    folding: NameFolding,
) -> Result<Vec<(Vec<u8>, Entry)>, CliError> {
    if all {
        let conflicts = collect_conflicts_in_tree(store, tree_id)?;
        if conflicts.is_empty() {
            return Err(CliError::Resolve(
                "there are no conflicted paths to resolve".to_owned(),
            ));
        }
        return Ok(conflicts.into_iter().collect());
    }

    let mut cache = TreeCache::new(store);
    let mut all_conflicts: Option<BTreeMap<Vec<u8>, Entry>> = None;
    let mut out = Vec::with_capacity(requested.len());
    let mut seen = BTreeSet::new();
    for req in requested {
        if let Some(entry) = conflict_entry_at(&mut cache, tree_id, req)? {
            if seen.insert(req.clone()) {
                out.push((req.clone(), entry));
            }
            continue;
        }
        let conflicts = match &all_conflicts {
            Some(map) => map,
            None => all_conflicts.insert(collect_conflicts_in_tree(store, tree_id)?),
        };
        let resolved = resolve_conflict_path(conflicts, req, folding)?;
        if seen.insert(resolved.clone())
            && let Some(entry) = conflicts.get(&resolved)
        {
            out.push((resolved, entry.clone()));
        }
    }
    Ok(out)
}

pub(super) fn patch_for_conflict_side(
    cache: &mut TreeCache<'_>,
    side: &ConflictSide,
) -> Result<TreePatch, CliError> {
    match (side.kind, &side.target) {
        (None, None) => Ok(TreePatch::Remove),
        (Some(EntryKind::Directory), Some(tree_id)) => {
            // Validate the stored tree before splicing it into the target tree.
            let _ = cache.load(tree_id)?;
            Ok(TreePatch::Set(Entry {
                kind: EntryKind::Directory,
                target: tree_id.clone(),
            }))
        }
        (Some(kind), Some(target)) if kind != EntryKind::Conflict => Ok(TreePatch::Set(Entry {
            kind,
            target: target.clone(),
        })),
        _ => Err(CliError::Resolve("invalid conflict side".to_owned())),
    }
}

#[derive(Default)]
struct ConflictDirSides {
    sides: Vec<BTreeMap<Vec<u8>, Entry>>,
}

impl ConflictDirSides {
    fn side_kinds(&self, path: &[u8]) -> ConflictSideKinds {
        ConflictSideKinds::from_kinds(self.sides.iter().map(|tree| tree.get(path).map(|e| e.kind)))
    }
}

fn flatten_conflict_dir_side(
    store: &dyn ObjectStore,
    prefix: &[u8],
    side: &ConflictSide,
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
    conflict: &MultiConflict,
) -> Result<ConflictDirSides, CliError> {
    let mut sides = Vec::with_capacity(conflict.adds.len().saturating_add(conflict.bases.len()));
    for side in conflict.adds.iter().chain(conflict.bases.iter()) {
        sides.push(flatten_conflict_dir_side(store, prefix, side)?);
    }
    Ok(ConflictDirSides { sides })
}

pub(super) fn patch_for_disk_state(
    repo: &Repo,
    store: &dyn ObjectStore,
    path: &[u8],
    conflict: &MultiConflict,
    wc_state: &WcState,
    allow_markers: bool,
) -> Result<TreePatch, CliError> {
    patch_for_disk_state_for_platform(
        repo,
        store,
        path,
        conflict,
        wc_state,
        allow_markers,
        cfg!(unix),
    )
}

pub(super) fn patch_for_disk_state_for_platform(
    repo: &Repo,
    store: &dyn ObjectStore,
    path: &[u8],
    conflict: &MultiConflict,
    wc_state: &WcState,
    allow_markers: bool,
    is_unix: bool,
) -> Result<TreePatch, CliError> {
    let abs = disk_path(repo.root(), path)?;
    let meta = match fs::symlink_metadata(&abs) {
        Ok(meta) => meta,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(TreePatch::Remove);
        }
        Err(source) => return Err(CliError::Io { path: abs, source }),
    };
    match classify_metadata_at(&abs, &meta) {
        FsEntryKind::Symlink => {
            let link = fs::read_link(&abs).map_err(|source| CliError::Io {
                path: abs.clone(),
                source,
            })?;
            let bytes = os_bytes(link.as_os_str()).ok_or(CliError::Kernel(
                KernelError::InvalidParams("symlink target is not valid Unicode on this platform"),
            ))?;
            let target = store_file(store, repo.config().hash, &bytes, &ChunkerParams::default())?;
            Ok(TreePatch::Set(Entry {
                kind: EntryKind::Symlink,
                target,
            }))
        }
        FsEntryKind::RealFile => {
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
                ConflictSideKinds::from_multi_conflict(conflict),
                wc_state.records.get(path).map(|r| &r.state),
            )?;
            let target = store_file(store, repo.config().hash, &bytes, &ChunkerParams::default())?;
            Ok(TreePatch::Set(Entry { kind, target }))
        }
        FsEntryKind::RealDir => {
            let dir_sides = flatten_conflict_dir_sides(store, path, conflict)?;
            let mut subtree_flat = BTreeMap::new();
            scan_dir_into_subtree(
                repo,
                store,
                &abs,
                b"",
                path,
                wc_state,
                &dir_sides,
                is_unix,
                &mut subtree_flat,
            )?;
            if subtree_flat.is_empty() {
                return Ok(TreePatch::Remove);
            }
            let sub_tree_id = build_tree(store, &subtree_flat)?;
            Ok(TreePatch::Set(Entry {
                kind: EntryKind::Directory,
                target: sub_tree_id,
            }))
        }
        FsEntryKind::ReparsePoint | FsEntryKind::Other => Err(CliError::Resolve(format!(
            "cannot mark {} resolved: unsupported file type on disk",
            escape(path)
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_dir_into_subtree(
    repo: &Repo,
    store: &dyn ObjectStore,
    dir: &Path,
    rel_prefix: &[u8],
    repo_prefix: &[u8],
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
        if name == b".ord" || name == b".git" {
            continue;
        }
        if check_entry_name(&name).is_err() {
            return Err(CliError::Kernel(KernelError::InvalidParams(
                "path contains a name a tree cannot hold",
            )));
        }
        if is_hfs_repository_alias(&name) {
            return Err(CliError::Kernel(KernelError::InvalidParams(
                "path contains a repository directory alias",
            )));
        }
        children.push((name, entry.path()));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, child_abs) in children {
        let child_rel = join(rel_prefix, &name);
        let child_repo = join(repo_prefix, &name);
        let meta = fs::symlink_metadata(&child_abs).map_err(|source| CliError::Io {
            path: child_abs.clone(),
            source,
        })?;
        match classify_metadata_at(&child_abs, &meta) {
            FsEntryKind::Symlink => {
                let link = fs::read_link(&child_abs).map_err(|source| CliError::Io {
                    path: child_abs.clone(),
                    source,
                })?;
                let bytes = os_bytes(link.as_os_str()).ok_or(CliError::Kernel(
                    KernelError::InvalidParams(
                        "symlink target is not valid Unicode on this platform",
                    ),
                ))?;
                let target =
                    store_file(store, repo.config().hash, &bytes, &ChunkerParams::default())?;
                out.insert(
                    child_rel,
                    Entry {
                        kind: EntryKind::Symlink,
                        target,
                    },
                );
            }
            FsEntryKind::RealFile => {
                let bytes = fs::read(&child_abs).map_err(|source| CliError::Io {
                    path: child_abs.clone(),
                    source,
                })?;
                let kind = file_kind::classify_resolved_file_for_platform(
                    is_unix,
                    file_kind::owner_exec_bit(&meta),
                    &child_repo,
                    dir_sides.side_kinds(&child_repo),
                    wc_state.records.get(&child_repo).map(|r| &r.state),
                )?;
                let target =
                    store_file(store, repo.config().hash, &bytes, &ChunkerParams::default())?;
                out.insert(child_rel, Entry { kind, target });
            }
            FsEntryKind::RealDir => {
                scan_dir_into_subtree(
                    repo,
                    store,
                    &child_abs,
                    &child_rel,
                    &child_repo,
                    wc_state,
                    dir_sides,
                    is_unix,
                    out,
                )?;
            }
            FsEntryKind::ReparsePoint | FsEntryKind::Other => {}
        }
    }
    Ok(())
}
