//! Read-only-store tree materialization for `ord bisect`.
//!
//! Applies tree diffs directly into a working copy (or materializes a full tree
//! into an isolated temporary directory) without creating `Change` objects,
//! writing to `.ord/oplog`, writing to `.ord/objects`, or touching `.ord/` or
//! `.git/`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::wc::state::Entry;
use crate::wc::tree::{flatten, EmptyDirs, TreeCache};

/// RAII temporary directory used by `ord bisect run --isolated`.
#[derive(Debug)]
pub(crate) struct IsolatedDir {
    path: PathBuf,
}

impl IsolatedDir {
    /// Creates a fresh temporary directory under the system temp directory.
    pub(crate) fn create() -> Result<Self, CliError> {
        let mut bytes = [0u8; 8];
        pqvcs_cli_engine::commands::bisect::fill_random_bytes(&mut bytes).map_err(|source| {
            CliError::Io {
                path: std::env::temp_dir(),
                source,
            }
        })?;
        let name = format!("ord-bisect-{}-{}", std::process::id(), hex::encode(bytes));
        let path = std::env::temp_dir().join(name);
        fs::create_dir_all(&path).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })?;
        Ok(Self { path })
    }

    /// Returns the path of the isolated temporary directory.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for IsolatedDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Applies the diff from `from_tree` to `to_tree` onto `root` without mutating
/// `.ord/oplog`, `.ord/objects`, `.ord/`, or `.git/`.
pub(crate) fn materialize_tree_diff(
    store: &dyn ObjectStore,
    root: &Path,
    from_tree: &ObjectId,
    to_tree: &ObjectId,
) -> Result<(), CliError> {
    if from_tree == to_tree {
        return Ok(());
    }
    let mut cache = TreeCache::new(store);
    let diff = cache.diff_trees(from_tree, to_tree)?;

    let mut removals: Vec<Vec<u8>> = Vec::new();
    let mut writes: Vec<(Vec<u8>, Entry)> = Vec::new();
    for (path, change) in diff {
        match (change.old, change.new) {
            (Some(_), None) => removals.push(path),
            (_, Some(new_entry)) => writes.push((path, new_entry)),
            (None, None) => {}
        }
    }

    // Remove deleted paths deepest-first so empty directories prune cleanly.
    removals.sort_by(|a, b| path_depth(b).cmp(&path_depth(a)).then_with(|| b.cmp(a)));
    for rel in &removals {
        let abs = safe_join(root, rel)?;
        remove_path_if_exists(&abs)?;
        prune_empty_parents(root, &abs);
    }

    // Write added/updated paths shallowest-first.
    writes.sort_by(|(a, _), (b, _)| path_depth(a).cmp(&path_depth(b)).then_with(|| a.cmp(b)));
    for (rel, entry) in &writes {
        let abs = safe_join(root, rel)?;
        write_entry(store, &abs, entry)?;
    }

    Ok(())
}

/// Materializes all entries of `tree_id` into an empty directory `target_dir`.
pub(crate) fn materialize_tree_full(
    store: &dyn ObjectStore,
    target_dir: &Path,
    tree_id: &ObjectId,
) -> Result<(), CliError> {
    let bytes = store.get(tree_id)?;
    let tree = Tree::decode(&bytes).map_err(KernelError::from)?;
    let mut flat: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
    flatten(store, &tree, &mut flat, None, EmptyDirs::Keep)?;

    let mut entries: Vec<(Vec<u8>, Entry)> = flat.into_iter().collect();
    entries.sort_by(|(a, _), (b, _)| path_depth(a).cmp(&path_depth(b)).then_with(|| a.cmp(b)));
    for (rel, entry) in &entries {
        let abs = safe_join(target_dir, rel)?;
        write_entry(store, &abs, entry)?;
    }
    Ok(())
}

fn path_depth(path: &[u8]) -> usize {
    path.split(|&b| b == b'/').count()
}

/// Joins a `/`-separated tree path onto `root`, refusing traversal or
/// reserved `.ord`/`.git` repository metadata directories.
fn safe_join(root: &Path, rel: &[u8]) -> Result<PathBuf, CliError> {
    if rel.is_empty() {
        return Err(CliError::Bisect("empty path in tree".to_owned()));
    }
    let rel_str = std::str::from_utf8(rel).map_err(|_| {
        CliError::Bisect("non-UTF-8 path cannot be materialized by bisect".to_owned())
    })?;
    let mut out = root.to_path_buf();
    let mut first = true;
    for part in rel_str.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(CliError::Bisect(format!(
                "refusing unsafe tree path component '{part}'"
            )));
        }
        if first && (part == ".ord" || part == ".git") {
            return Err(CliError::Bisect(format!(
                "refusing to overwrite reserved directory '{part}'"
            )));
        }
        first = false;
        let comp = Path::new(part);
        if comp.components().count() != 1
            || !matches!(comp.components().next(), Some(Component::Normal(_)))
        {
            return Err(CliError::Bisect(format!(
                "refusing non-normal tree path component '{part}'"
            )));
        }
        out.push(part);
    }
    Ok(out)
}

fn remove_path_if_exists(path: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                fs::remove_dir_all(path).map_err(|source| CliError::Io {
                    path: path.to_path_buf(),
                    source,
                })
            } else {
                fs::remove_file(path).map_err(|source| CliError::Io {
                    path: path.to_path_buf(),
                    source,
                })
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn prune_empty_parents(root: &Path, removed: &Path) {
    let mut cur = removed.parent();
    while let Some(dir) = cur {
        if dir == root {
            break;
        }
        if fs::remove_dir(dir).is_err() {
            break;
        }
        cur = dir.parent();
    }
}

fn write_entry(store: &dyn ObjectStore, abs: &Path, entry: &Entry) -> Result<(), CliError> {
    if let Some(parent) = abs.parent() {
        fs::create_dir_all(parent).map_err(|source| CliError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    match entry.kind {
        EntryKind::File | EntryKind::Executable => {
            let bytes = read_file(store, &entry.target)?;
            remove_path_if_exists(abs)?;
            let mut file = File::create(abs).map_err(|source| CliError::Io {
                path: abs.to_path_buf(),
                source,
            })?;
            file.write_all(&bytes).map_err(|source| CliError::Io {
                path: abs.to_path_buf(),
                source,
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = if entry.kind == EntryKind::Executable {
                    0o755
                } else {
                    0o644
                };
                let perms = fs::Permissions::from_mode(mode);
                fs::set_permissions(abs, perms).map_err(|source| CliError::Io {
                    path: abs.to_path_buf(),
                    source,
                })?;
            }
        }
        EntryKind::Symlink => {
            let bytes = read_file(store, &entry.target)?;
            remove_path_if_exists(abs)?;
            create_symlink(abs, &bytes)?;
        }
        EntryKind::Conflict | EntryKind::Submodule | EntryKind::Directory => {
            // Historical conflict/submodule/directory entries are not materialized
            // as ordinary files during bisect; skip without failing the session.
        }
    }
    Ok(())
}

#[cfg(unix)]
fn create_symlink(abs: &Path, target_bytes: &[u8]) -> Result<(), CliError> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let target = OsStr::from_bytes(target_bytes);
    std::os::unix::fs::symlink(target, abs).map_err(|source| CliError::Io {
        path: abs.to_path_buf(),
        source,
    })
}

#[cfg(not(unix))]
fn create_symlink(abs: &Path, target_bytes: &[u8]) -> Result<(), CliError> {
    let mut file = File::create(abs).map_err(|source| CliError::Io {
        path: abs.to_path_buf(),
        source,
    })?;
    file.write_all(target_bytes).map_err(|source| CliError::Io {
        path: abs.to_path_buf(),
        source,
    })
}
