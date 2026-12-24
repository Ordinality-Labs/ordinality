//! Git LFS pointer detection (M9 R16).
//!
//! Ord stores Git's own conversion output for a `filter=lfs` path, which is
//! the LFS pointer text. This module only recognises that text and checks
//! `.git/lfs/objects`. It never fetches, writes or deletes an LFS object.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::wc::state::Entry;

/// Git LFS pointers are at most 1024 bytes (the spec says they stay small).
const MAX_POINTER_BYTES: usize = 1024;
const VERSION_LINE: &str = "version https://git-lfs.github.com/spec/v1";

/// A parsed LFS pointer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pointer {
    /// Lowercase hex SHA-256 of the large object.
    pub oid: String,
    /// Size of the large object in bytes.
    pub size: u64,
}

/// Parses LFS pointer text, or `None` when `bytes` is anything else.
pub(crate) fn parse_pointer(bytes: &[u8]) -> Option<Pointer> {
    if bytes.len() > MAX_POINTER_BYTES {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.lines();
    if lines.next()? != VERSION_LINE {
        return None;
    }
    let (mut oid, mut size) = (None, None);
    for line in lines {
        let (key, value) = line.split_once(' ')?;
        match key {
            "oid" => {
                let hex = value.strip_prefix("sha256:")?;
                if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                    return None;
                }
                oid = Some(hex.to_owned());
            }
            "size" => size = Some(value.parse::<u64>().ok()?),
            _ => {}
        }
    }
    Some(Pointer {
        oid: oid?,
        size: size?,
    })
}

/// Resolves the Git LFS storage directory from optional `lfs.storage` Git config,
/// falling back to `<git_dir>/lfs` when unset or empty.
///
/// Relative `lfs.storage` paths are resolved relative to `work_tree`, matching
/// `git-lfs-config(5)`.
pub fn storage_dir(git_dir: &Path, work_tree: &Path, configured: Option<&Path>) -> PathBuf {
    match configured.filter(|path| !path.as_os_str().is_empty()) {
        Some(path) if path.is_absolute() => path.to_path_buf(),
        Some(path) => work_tree.join(path),
        None => git_dir.join("lfs"),
    }
}

/// Where git-lfs keeps the object for `oid` below `storage_dir`
/// (`<storage_dir>/objects/<oid[0..2]>/<oid[2..4]>/<oid>`).
pub(crate) fn object_path_in(storage_dir: &Path, oid: &str) -> PathBuf {
    storage_dir
        .join("objects")
        .join(&oid[0..2])
        .join(&oid[2..4])
        .join(oid)
}

/// Where git-lfs keeps the object for `oid` below the default `<git_dir>/lfs`
/// storage directory.
pub fn object_path(git_dir: &Path, oid: &str) -> PathBuf {
    object_path_in(&git_dir.join("lfs"), oid)
}

/// A tree path whose LFS object is absent locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingObject {
    /// Tree path of the pointer file.
    pub path: Vec<u8>,
    /// The pointer's object id and size.
    pub pointer: Pointer,
}

/// Lists pointer files in `entries` whose object is not in
/// `<git_dir>/lfs/objects`. The pointer stays in the Tree untouched.
pub fn missing_objects(
    store: &dyn ObjectStore,
    git_dir: &Path,
    entries: &BTreeMap<Vec<u8>, Entry>,
) -> Result<Vec<MissingObject>, CliError> {
    missing_objects_in(store, &git_dir.join("lfs"), entries)
}

/// Lists pointer files in `entries` whose object is not in
/// `<storage_dir>/objects`. The pointer stays in the Tree untouched.
pub fn missing_objects_in(
    store: &dyn ObjectStore,
    storage_dir: &Path,
    entries: &BTreeMap<Vec<u8>, Entry>,
) -> Result<Vec<MissingObject>, CliError> {
    let mut out = Vec::new();
    for (path, entry) in entries {
        let Some(pointer) = read_entry_pointer(store, entry) else {
            continue;
        };
        if !object_path_in(storage_dir, &pointer.oid).is_file() {
            out.push(MissingObject {
                path: path.clone(),
                pointer,
            });
        }
    }
    Ok(out)
}

/// Counts how many entries in `entries` are valid Git LFS pointer files.
pub fn count_pointers(store: &dyn ObjectStore, entries: &BTreeMap<Vec<u8>, Entry>) -> usize {
    entries
        .values()
        .filter(|entry| read_entry_pointer(store, entry).is_some())
        .count()
}

fn read_entry_pointer(store: &dyn ObjectStore, entry: &Entry) -> Option<Pointer> {
    if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
        return None;
    }
    // Only small blobs can be pointers; a larger or chunked file is
    // skipped after one object read, never reassembled.
    match store.get(&entry.target) {
        Ok(encoded) if encoded.len() <= MAX_POINTER_BYTES + 256 => {}
        _ => return None,
    }
    let content = read_file(store, &entry.target).ok()?;
    parse_pointer(&content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_dir_falls_back_to_git_dir_and_resolves_relative_or_absolute() {
        let work_tree = Path::new("/tmp/repo");
        let git_dir = Path::new("/tmp/repo/.git");
        assert_eq!(
            storage_dir(git_dir, work_tree, None),
            PathBuf::from("/tmp/repo/.git/lfs")
        );
        assert_eq!(
            storage_dir(git_dir, work_tree, Some(Path::new(""))),
            PathBuf::from("/tmp/repo/.git/lfs")
        );
        assert_eq!(
            storage_dir(git_dir, work_tree, Some(Path::new(".lfs-cache"))),
            PathBuf::from("/tmp/repo/.lfs-cache")
        );
        assert_eq!(
            storage_dir(git_dir, work_tree, Some(Path::new("/var/cache/lfs"))),
            PathBuf::from("/var/cache/lfs")
        );
    }

    #[test]
    fn object_path_in_uses_custom_storage_objects_subdir() {
        let oid = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        assert_eq!(
            object_path_in(Path::new("/var/cache/lfs"), oid),
            PathBuf::from("/var/cache/lfs/objects/ab/cd").join(oid)
        );
    }
}
