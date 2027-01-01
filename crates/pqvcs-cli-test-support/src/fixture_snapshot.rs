//! Working-copy, view-tree, and `.ord` store snapshot helpers for CLI tests.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{
    Change, Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, View,
};
use pqvcs_kernel::store::ObjectStore;

use crate::{join, OrdHarness};

/// Map of `/`-separated working-copy file paths to their raw bytes.
pub type FileState = BTreeMap<Vec<u8>, Vec<u8>>;

/// Which metadata directories [`disk_files`] skips when walking a working copy.
#[derive(Clone, Copy, Debug)]
pub enum DiskSkip {
    /// Skip `.ord` at the working-copy root only.
    RootOrd,
    /// Skip `.ord` and `.git` at the working-copy root.
    RootOrdAndGit,
    /// Skip `.ord` and `.git` at any depth.
    AnyOrdAndGit,
}

impl DiskSkip {
    fn should_skip(self, prefix: &[u8], name: &[u8]) -> bool {
        match self {
            Self::RootOrd => prefix.is_empty() && name == b".ord",
            Self::RootOrdAndGit => prefix.is_empty() && matches!(name, b".ord" | b".git"),
            Self::AnyOrdAndGit => matches!(name, b".ord" | b".git"),
        }
    }
}

/// Recursively reads all files under `root` into a [`FileState`], applying
/// `skip` to metadata directories.
pub fn disk_files(root: &Path, skip: DiskSkip) -> FileState {
    let mut out = FileState::new();
    collect_disk(root, b"", skip, &mut out);
    out
}

fn collect_disk(dir: &Path, prefix: &[u8], skip: DiskSkip, out: &mut FileState) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let os_name = entry.file_name();
        let name = os_name.to_str().unwrap().as_bytes();
        if skip.should_skip(prefix, name) {
            continue;
        }
        let path = join(prefix, name);
        let file_type = entry.file_type().unwrap();
        if file_type.is_dir() {
            collect_disk(&entry.path(), &path, skip, out);
        } else if file_type.is_file() {
            out.insert(path, fs::read(entry.path()).unwrap());
        } else {
            panic!("unexpected non-file entry in the generated working copy: {entry:?}");
        }
    }
}

/// Decodes `view_id`'s working-copy tree (including `UndoRun` conflicts) using
/// caller-provided constructors for file/directory conflict sides, conflicts,
/// and the resulting tree type.
pub fn tree_in_view<S, C, T>(
    repo: &Repo,
    view_id: &ObjectId,
    make_file: fn(Vec<u8>) -> S,
    make_dir: fn(FileState) -> S,
    make_conflict: fn(Option<S>, Option<S>, Option<S>) -> C,
    make_tree: fn(FileState, BTreeMap<Vec<u8>, C>) -> T,
) -> T {
    let view = View::decode(&repo.store().get(view_id).unwrap()).unwrap();
    let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    let mut files = FileState::new();
    let mut conflicts = BTreeMap::new();
    flatten_view_tree(
        repo,
        &change.tree,
        b"",
        make_file,
        make_dir,
        make_conflict,
        &mut files,
        &mut conflicts,
    );
    make_tree(files, conflicts)
}

#[allow(clippy::too_many_arguments)]
fn flatten_view_tree<S, C>(
    repo: &Repo,
    tree_id: &ObjectId,
    prefix: &[u8],
    make_file: fn(Vec<u8>) -> S,
    make_dir: fn(FileState) -> S,
    make_conflict: fn(Option<S>, Option<S>, Option<S>) -> C,
    files: &mut FileState,
    conflicts: &mut BTreeMap<Vec<u8>, C>,
) {
    let tree = Tree::decode(&repo.store().get(tree_id).unwrap()).unwrap();
    assert!(prefix.is_empty() || !tree.entries().is_empty());
    for entry in tree.entries() {
        let path = join(prefix, &entry.name);
        match entry.kind {
            EntryKind::Directory => flatten_view_tree(
                repo,
                &entry.target,
                &path,
                make_file,
                make_dir,
                make_conflict,
                files,
                conflicts,
            ),
            EntryKind::File => {
                files.insert(path, read_file(repo.store(), &entry.target).unwrap());
            }
            EntryKind::Conflict => {
                let conflict = Conflict::decode(&repo.store().get(&entry.target).unwrap()).unwrap();
                assert_eq!(conflict.origin, ConflictOrigin::UndoRun);
                conflicts.insert(
                    path,
                    make_conflict(
                        read_side(repo, &conflict.base, make_file, make_dir, make_conflict),
                        read_side(repo, &conflict.current, make_file, make_dir, make_conflict),
                        read_side(repo, &conflict.other, make_file, make_dir, make_conflict),
                    ),
                );
            }
            other => panic!("the generated trees contain no {other:?} entries"),
        }
    }
}

/// Decodes one [`ConflictSide`] into a file or directory side value.
fn read_side<S, C>(
    repo: &Repo,
    side: &ConflictSide,
    make_file: fn(Vec<u8>) -> S,
    make_dir: fn(FileState) -> S,
    make_conflict: fn(Option<S>, Option<S>, Option<S>) -> C,
) -> Option<S> {
    match (side.kind, &side.target) {
        (None, None) => None,
        (Some(EntryKind::File), Some(target)) => {
            Some(make_file(read_file(repo.store(), target).unwrap()))
        }
        (Some(EntryKind::Directory), Some(target)) => {
            let mut files = FileState::new();
            let mut conflicts = BTreeMap::new();
            flatten_view_tree(
                repo,
                target,
                b"",
                make_file,
                make_dir,
                make_conflict,
                &mut files,
                &mut conflicts,
            );
            assert!(conflicts.is_empty());
            assert!(!files.is_empty());
            Some(make_dir(files))
        }
        _ => panic!("unexpected conflict side: {side:?}"),
    }
}

/// Snapshot of `.ord`'s persisted store state (`oplog`, `wc-state`, and `objects/`).
#[derive(Debug, PartialEq, Eq)]
pub struct OrdStoreSnapshot {
    pub oplog: Vec<u8>,
    pub wc_state: Option<Vec<u8>>,
    pub objects: BTreeMap<PathBuf, Vec<u8>>,
}

fn collect_dir_bytes(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            collect_dir_bytes(root, &path, out);
        } else {
            let rel = path.strip_prefix(root).unwrap().to_path_buf();
            out.insert(rel, fs::read(&path).unwrap());
        }
    }
}

/// Reads `.ord/oplog`, `.ord/wc-state`, and every file under `.ord/objects`.
pub fn ord_store_snapshot(ord: &OrdHarness) -> OrdStoreSnapshot {
    let ord_dir = ord.work().join(".ord");
    let oplog = fs::read(ord_dir.join("oplog")).unwrap();
    let wc_state = fs::read(ord_dir.join("wc-state")).ok();
    let mut objects = BTreeMap::new();
    let objects_dir = ord_dir.join("objects");
    collect_dir_bytes(&objects_dir, &objects_dir, &mut objects);
    OrdStoreSnapshot {
        oplog,
        wc_state,
        objects,
    }
}
