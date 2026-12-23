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
pub fn parse_pointer(bytes: &[u8]) -> Option<Pointer> {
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

/// shortcut: assumes the default .git/lfs storage, not lfs.storage;\n/// upgrade when a repository sets lfs.storage.\n/// Where git-lfs keeps the object for `oid` below `git_dir`.
pub fn object_path(git_dir: &Path, oid: &str) -> PathBuf {
    git_dir
        .join("lfs")
        .join("objects")
        .join(&oid[0..2])
        .join(&oid[2..4])
        .join(oid)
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
    let mut out = Vec::new();
    for (path, entry) in entries {
        if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
            continue;
        }
        // Only small blobs can be pointers; a larger or chunked file is
        // skipped after one object read, never reassembled.
        match store.get(&entry.target) {
            Ok(encoded) if encoded.len() <= MAX_POINTER_BYTES + 256 => {}
            _ => continue,
        }
        let Ok(content) = read_file(store, &entry.target) else {
            continue;
        };
        let Some(pointer) = parse_pointer(&content) else {
            continue;
        };
        if !object_path(git_dir, &pointer.oid).is_file() {
            out.push(MissingObject {
                path: path.clone(),
                pointer,
            });
        }
    }
    Ok(out)
}
