//! Cached last-index state and remembered `skip-worktree` persistence under `.ord/git/`.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{git_index_checksum, GitId, ObjectFormat};
use pqvcs_kernel::hash::HashAlgorithm;

use super::super::binary::Git;
use super::super::config::{GitConfig, RefStorage};
use super::{dirc, IndexSnapshot, SKIP_WORKTREE_FILE};
use crate::git::atomic_write::{atomic_write_with_retry, WriteDurability};

/// The rebuildable last-index cache file inside `.ord/git/`.
const LAST_INDEX_STATE_FILE: &str = "last-index-state";

/// Path to the optional last-index cache under `.ord/git/`.
pub(super) fn last_index_state_path(git: &Git) -> PathBuf {
    git.work_tree()
        .join(".ord")
        .join("git")
        .join(LAST_INDEX_STATE_FILE)
}

/// Removes the optional last-index cache when caching is disabled or the index
/// was rolled back to an unborn `HEAD`.
pub(crate) fn remove_last_index_state(git: &Git) {
    let _ = fs::remove_file(last_index_state_path(git));
}

/// Current `last-index-state` cache format version.
const LAST_INDEX_STATE_FORMAT: u32 = 2;

/// Reads the optional last-index cache. The file is only an optimization: if
/// it is absent, unreadable, malformed, or uses a legacy format (such as
/// `format = 1`), the caller treats it as a cache miss and rebuilds cleanly.
fn read_last_index_state(path: &Path) -> Option<(Vec<u8>, GitId)> {
    let text = fs::read_to_string(path).ok()?;
    let mut format = None;
    let mut digest = None;
    let mut tree = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("format = ") {
            format = value.parse::<u32>().ok();
        } else if let Some(value) = line.strip_prefix("state-sha384 = ") {
            digest = hex::decode(value).ok();
        } else if let Some(value) = line.strip_prefix("tree = ") {
            let bytes = hex::decode(value).ok()?;
            let obj_format = match bytes.len() {
                20 => ObjectFormat::Sha1,
                32 => ObjectFormat::Sha256,
                _ => return None,
            };
            tree = GitId::new(obj_format, &bytes).ok();
        }
    }
    if format != Some(LAST_INDEX_STATE_FORMAT) {
        return None;
    }
    Some((digest?, tree?))
}

/// A digest binding the tree ID, index byte length, and verified trailing DIRC
/// checksum without copying or re-hashing the full index buffer. Binding all
/// three ensures that a tampered cache file or corrupted/modified index never
/// looks clean.
fn index_state_digest_v2(tree: &GitId, index_len: usize, dirc_checksum: &[u8]) -> Vec<u8> {
    let tree_len = (tree.bytes().len() as u64).to_be_bytes();
    let index_len_bytes = (index_len as u64).to_be_bytes();
    let checksum_len = (dirc_checksum.len() as u64).to_be_bytes();
    HashAlgorithm::Sha384.digest_slices(&[
        b"pqvcs/git-index-state/v2\0",
        &tree_len,
        tree.bytes(),
        &index_len_bytes,
        &checksum_len,
        dirc_checksum,
    ])
}

/// The cached target tree when `snapshot` is a verified DIRC index matching
/// the index the Bridge installed for `old_head_tree` after its last reset.
#[doc(hidden)]
pub fn cached_index_tree(
    git: &Git,
    snapshot: &IndexSnapshot,
    old_head_tree: Option<&GitId>,
) -> Option<GitId> {
    let bytes = snapshot.bytes.as_ref()?;
    let (digest, tree) = read_last_index_state(&last_index_state_path(git))?;
    if Some(&tree) != old_head_tree {
        return None;
    }
    let checksum = match snapshot.parsed.as_deref() {
        Some(validated) if validated.format == tree.format() => validated.checksum.as_slice(),
        _ => dirc::verify_dirc_checksum(tree.format(), bytes)?,
    };
    if digest != index_state_digest_v2(&tree, bytes.len(), checksum) {
        return None;
    }
    Some(tree)
}

/// Writes the format-2 last-index cache atomically using an already-verified
/// trailing DIRC checksum so the full index buffer does not need to be hashed
/// again.
pub(super) fn write_last_index_state_with_checksum(
    path: &Path,
    index_len: usize,
    dirc_checksum: &[u8],
    tree: &GitId,
) -> Result<(), CliError> {
    let text = format!(
        "format = {LAST_INDEX_STATE_FORMAT}\nstate-sha384 = {}\ntree = {}\n",
        hex::encode(index_state_digest_v2(tree, index_len, dirc_checksum)),
        hex::encode(tree.bytes())
    );
    // The cache is rebuildable, so it does not pay for file and directory
    // fsyncs. The rename is still atomic to concurrent readers; after a power
    // loss the file may be absent or malformed, both of which fall back to Git.
    atomic_write_with_retry(path, text.as_bytes(), WriteDurability::NONE)
}

/// Writes the last-index cache atomically. The digest is SHA-384 regardless
/// of Git's object format; it binds the tree, index length, and verified DIRC
/// checksum together.
#[doc(hidden)]
pub fn write_last_index_state(path: &Path, index: &[u8], tree: &GitId) -> Result<(), CliError> {
    let checksum = dirc::verify_dirc_checksum(tree.format(), index)
        .map(<[u8]>::to_vec)
        .unwrap_or_else(|| git_index_checksum(tree.format(), index));
    write_last_index_state_with_checksum(path, index.len(), &checksum, tree)
}

#[doc(hidden)]
pub fn state_path(repo: &Repo) -> PathBuf {
    repo.workspace_dir().join("git").join(SKIP_WORKTREE_FILE)
}

#[cfg(debug_assertions)]
std::thread_local! {
    static READ_MARKED_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static REPLACEMENT_REF_PROBE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn reset_read_marked_count() {
    READ_MARKED_CALLS.with(|count| count.set(0));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn read_marked_count() -> usize {
    READ_MARKED_CALLS.with(std::cell::Cell::get)
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn reset_replacement_ref_probe_count() {
    REPLACEMENT_REF_PROBE_CALLS.with(|count| count.set(0));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn replacement_ref_probe_count() -> usize {
    REPLACEMENT_REF_PROBE_CALLS.with(std::cell::Cell::get)
}

/// Reads the remembered skip-worktree set; empty when the file is missing.
/// NUL-separated paths have no invalid encoding, so any content parses.
pub fn read_marked(path: &Path) -> Result<BTreeSet<Vec<u8>>, CliError> {
    #[cfg(debug_assertions)]
    READ_MARKED_CALLS.with(|count| count.set(count.get().saturating_add(1)));
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(CliError::io(path, e)),
    };
    Ok(bytes
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(<[u8]>::to_vec)
        .collect())
}

/// Writes the remembered skip-worktree set, NUL-separated and sorted,
/// through a temporary file renamed into place.
pub fn write_marked(path: &Path, marked: &BTreeSet<Vec<u8>>) -> Result<(), CliError> {
    let mut bytes = Vec::new();
    for path in marked {
        bytes.extend_from_slice(path);
        bytes.push(0);
    }
    atomic_write_with_retry(path, &bytes, WriteDurability::FULL)
}

/// Whether Git replacement refs might affect a replacement-aware command in
/// this repository. Errs on the side of `true` whenever it cannot tell.
pub(crate) fn replacement_refs_may_apply(git: &Git, cfg: &GitConfig) -> bool {
    if !matches!(cfg.ref_storage, RefStorage::Files) {
        return true;
    }
    loose_replacement_refs_may_apply_in(git.common_dir())
}

/// Conservative check for whether Git replacement refs might apply when
/// [`GitConfig`] is unavailable. Treats reftable repositories (or unreadable
/// metadata) as potentially having replacement refs.
pub(crate) fn replacement_refs_may_apply_without_config(git: &Git) -> bool {
    let common = git.common_dir();
    match common.join("reftable").try_exists() {
        Ok(false) => {}
        _ => return true,
    }
    loose_replacement_refs_may_apply_in(common)
}

fn loose_replacement_refs_may_apply_in(common: &Path) -> bool {
    #[cfg(debug_assertions)]
    REPLACEMENT_REF_PROBE_CALLS.with(|count| count.set(count.get().saturating_add(1)));
    match fs::read_dir(common.join("refs").join("replace")) {
        Ok(mut entries) => {
            if entries.next().is_some() {
                return true;
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return true,
    }
    match fs::read(common.join("packed-refs")) {
        Ok(bytes) => bytes
            .windows(b" refs/replace/".len())
            .any(|w| w == b" refs/replace/"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}
