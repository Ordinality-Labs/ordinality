//! Cached last-index state and remembered `skip-worktree` persistence under `.ord/git/`.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use pqvcs_cli_core::repo::{flush_dir, Repo};
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::hash::HashAlgorithm;

use super::super::binary::Git;
use super::{IndexSnapshot, SKIP_WORKTREE_FILE, TEMP_INDEX_COUNTER};

/// The rebuildable last-index cache file inside `.ord/git/`.
const LAST_INDEX_STATE_FILE: &str = "last-index-state";

/// Path to the optional last-index cache under `.ord/git/`.
pub(super) fn last_index_state_path(git: &Git) -> PathBuf {
    git.work_tree()
        .join(".ord")
        .join("git")
        .join(LAST_INDEX_STATE_FILE)
}

/// Reads the optional last-index cache. The file is only an optimization: if
/// it is absent, unreadable or malformed, the caller falls back to Git.
fn read_last_index_state(path: &Path) -> Option<(Vec<u8>, GitId)> {
    let text = fs::read_to_string(path).ok()?;
    let mut digest = None;
    let mut tree = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("state-sha384 = ") {
            digest = hex::decode(value).ok();
        } else if let Some(value) = line.strip_prefix("tree = ") {
            let bytes = hex::decode(value).ok()?;
            let format = match bytes.len() {
                20 => ObjectFormat::Sha1,
                32 => ObjectFormat::Sha256,
                _ => return None,
            };
            tree = GitId::new(format, &bytes).ok();
        }
    }
    Some((digest?, tree?))
}

/// A digest binding the tree ID to the exact index bytes. Binding both is
/// essential: a cache file whose tree field alone was edited or corrupted must
/// never make an unrelated index look clean.
fn index_state_digest(index: &[u8], tree: &GitId) -> Vec<u8> {
    let mut data = b"pqvcs/git-index-state/v1\0".to_vec();
    data.extend_from_slice(&(tree.bytes().len() as u64).to_be_bytes());
    data.extend_from_slice(tree.bytes());
    data.extend_from_slice(&(index.len() as u64).to_be_bytes());
    data.extend_from_slice(index);
    HashAlgorithm::Sha384.digest(&data)
}

/// The cached target tree when `snapshot` is byte-for-byte the index the
/// Bridge installed for `old_head_tree` after its last reset.
pub(super) fn cached_index_tree(
    git: &Git,
    snapshot: &IndexSnapshot,
    old_head_tree: Option<&GitId>,
) -> Option<GitId> {
    let bytes = snapshot.bytes.as_ref()?;
    let (digest, tree) = read_last_index_state(&last_index_state_path(git))?;
    if Some(&tree) != old_head_tree || digest != index_state_digest(bytes, &tree) {
        return None;
    }
    Some(tree)
}

/// Writes the last-index cache atomically. The digest is SHA-384 regardless
/// of Git's object format; it identifies index bytes and their tree together.
pub(super) fn write_last_index_state(
    path: &Path,
    index: &[u8],
    tree: &GitId,
) -> Result<(), CliError> {
    let parent = path
        .parent()
        .ok_or(CliError::GitData("last-index state path"))?;
    fs::create_dir_all(parent).map_err(|e| CliError::io(parent, e))?;
    let seq = TEMP_INDEX_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(
        "{LAST_INDEX_STATE_FILE}.tmp-{}-{seq}",
        std::process::id()
    ));
    let text = format!(
        "format = 1\nstate-sha384 = {}\ntree = {}\n",
        hex::encode(index_state_digest(index, tree)),
        hex::encode(tree.bytes())
    );
    // The cache is rebuildable, so it does not pay for file and directory
    // fsyncs. The rename is still atomic to concurrent readers; after a power
    // loss the file may be absent or malformed, both of which fall back to Git.
    let written = fs::write(&temp, text).and_then(|()| fs::rename(&temp, path));
    if let Err(error) = written {
        let _ = fs::remove_file(&temp);
        return Err(CliError::io(path, error));
    }
    Ok(())
}

pub(super) fn state_path(repo: &Repo) -> PathBuf {
    repo.dir().join("git").join(SKIP_WORKTREE_FILE)
}

/// Reads the remembered skip-worktree set; empty when the file is missing.
/// NUL-separated paths have no invalid encoding, so any content parses.
pub(super) fn read_marked(path: &Path) -> Result<BTreeSet<Vec<u8>>, CliError> {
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
pub(super) fn write_marked(path: &Path, marked: &BTreeSet<Vec<u8>>) -> Result<(), CliError> {
    let parent = path
        .parent()
        .ok_or(CliError::GitData("skip-worktree state path"))?;
    fs::create_dir_all(parent).map_err(|e| CliError::io(parent, e))?;
    let mut bytes = Vec::new();
    for path in marked {
        bytes.extend_from_slice(path);
        bytes.push(0);
    }
    let temp = parent.join(format!("{SKIP_WORKTREE_FILE}.tmp-{}", std::process::id()));
    let written = fs::File::create(&temp)
        .and_then(|mut f| f.write_all(&bytes).and_then(|()| f.sync_all()))
        .and_then(|()| fs::rename(&temp, path));
    if let Err(e) = written {
        let _ = fs::remove_file(&temp);
        return Err(CliError::io(path, e));
    }
    flush_dir(parent)
}
