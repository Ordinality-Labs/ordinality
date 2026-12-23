//! Shared Merkle tree path lookup and relative path normalization for
//! `ord log` and `ord who`.

use std::ffi::OsStr;
use std::io;
use std::path::{Component, Path, PathBuf};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::repo::Repo;

fn io_err(path: PathBuf, source: io::Error) -> CliError {
    CliError::Io { path, source }
}

/// What a Tree holds at a path: its kind and target. `None` when nothing is
/// there.
pub type TreeEntry = Option<(EntryKind, ObjectId)>;

/// The entry at `names` below the Tree `root`. An empty `names` is the root
/// itself, as a directory. A name that isn't there, or that sits below
/// something that isn't a directory, is `None`.
pub fn lookup(repo: &Repo, root: &ObjectId, names: &[Vec<u8>]) -> Result<TreeEntry, CliError> {
    lookup_in_store(repo.store(), root, names)
}

/// Store-aware variant of [`lookup`] that reads trees from `store`.
pub fn lookup_in_store(
    store: &dyn ObjectStore,
    root: &ObjectId,
    names: &[Vec<u8>],
) -> Result<TreeEntry, CliError> {
    let mut tree_id = root.clone();
    let mut names = names.iter();
    let mut is_root = true;
    loop {
        let Some(name) = names.next() else {
            return Ok(Some((EntryKind::Directory, tree_id)));
        };
        let bytes = store.get(&tree_id)?;
        let tree = match Tree::decode(&bytes) {
            Ok(tree) => tree,
            // A directory entry whose target is another kind of object is a
            // kind mismatch, which reads as nothing there (Requirement 3.6).
            Err(_) if !is_root && !has_tree_tag(&bytes) => return Ok(None),
            // Anything tagged as a Tree that doesn't decode is a damaged
            // object, not a deleted path (Requirement 18.2).
            Err(e) => return Err(KernelError::from(e).into()),
        };
        is_root = false;
        let Some(entry) = tree.get(name) else {
            return Ok(None);
        };
        if names.len() == 0 {
            return Ok(Some((entry.kind, entry.target.clone())));
        }
        if entry.kind != EntryKind::Directory {
            return Ok(None);
        }
        tree_id = entry.target.clone();
    }
}

/// Whether `bytes` start with the Tree domain tag.
fn has_tree_tag(bytes: &[u8]) -> bool {
    bytes
        .strip_prefix(Tree::TAG.name().as_bytes())
        .is_some_and(|rest| rest.first() == Some(&0))
}

/// The path's components below the Working_Copy root, as the names a Tree
/// uses. `..` and `.` are resolved by name; a path that leaves the root, or
/// holds a name that isn't valid UTF-8 on Windows, is an error.
pub fn repo_names(root: &Path, cwd: &Path, path: &Path) -> Result<Vec<Vec<u8>>, CliError> {
    let outside = || {
        io_err(
            path.to_path_buf(),
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "path is outside the repository",
            ),
        )
    };
    let joined = std::path::absolute(cwd.join(path)).map_err(|e| io_err(path.to_path_buf(), e))?;
    let target = normalize(&joined).ok_or_else(outside)?;
    let root = normalize(root).ok_or_else(outside)?;
    let relative = target.strip_prefix(&root).map_err(|_| outside())?;
    relative
        .components()
        .map(|c| match c {
            Component::Normal(name) => name_bytes(name).ok_or_else(|| {
                io_err(
                    path.to_path_buf(),
                    io::Error::new(io::ErrorKind::InvalidInput, "name is not valid UTF-8"),
                )
            }),
            _ => Err(outside()),
        })
        .collect()
}

/// `path` with `.` removed and each `..` cancelling the name before it, or
/// `None` if a `..` would go above the root.
fn normalize(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    Some(out)
}

/// A file name as the bytes a Tree stores: the OS bytes on Unix, UTF-8 on
/// Windows (Requirement 10.6).
#[cfg(unix)]
fn name_bytes(name: &OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(name.as_bytes().to_vec())
}

/// See the Unix version.
#[cfg(not(unix))]
fn name_bytes(name: &OsStr) -> Option<Vec<u8>> {
    name.to_str().map(|s| s.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(root: &str, cwd: &str, path: &str) -> Result<Vec<String>, CliError> {
        repo_names(Path::new(root), Path::new(cwd), Path::new(path)).map(|v| {
            v.into_iter()
                .map(|n| String::from_utf8(n).unwrap())
                .collect()
        })
    }

    #[test]
    fn paths_are_read_from_the_current_directory() {
        let root = std::env::temp_dir().join("sor-who-root");
        let sub = root.join("sub");
        let (root, sub) = (root.to_str().unwrap(), sub.to_str().unwrap());
        assert_eq!(names(root, sub, "a/b").unwrap(), ["sub", "a", "b"]);
        assert_eq!(names(root, sub, "../a").unwrap(), ["a"]);
        assert_eq!(names(root, sub, "./a/../b").unwrap(), ["sub", "b"]);
        assert_eq!(names(root, root, ".").unwrap(), Vec::<String>::new());
        assert_eq!(names(root, sub, "..").unwrap(), Vec::<String>::new());
        assert_eq!(names(root, root, "x/").unwrap(), ["x"]);
    }

    #[test]
    fn paths_outside_the_root_are_errors() {
        let root = std::env::temp_dir().join("sor-who-root");
        let sub = root.join("sub");
        let (root, sub) = (root.to_str().unwrap(), sub.to_str().unwrap());
        assert!(names(root, sub, "../..").is_err());
        assert!(names(root, root, "../x").is_err());
        let sibling = format!("{root}-other");
        assert!(names(root, root, &sibling).is_err());
    }
}
