//! Per-file action classification and line diffstat helpers for `ord agent show`.

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::object::{check_object, Blob, FileManifest, ObjectKind};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::{DiffStat, FileAction, MAX_DIFFSTAT_BYTES};
use crate::wc::state::Entry;
use crate::wc::tree::TreeDiffEntry;
use crate::CliError;

pub(super) fn classify_and_stat_change(
    store: &dyn ObjectStore,
    diff: &TreeDiffEntry,
) -> Result<(FileAction, DiffStat), CliError> {
    match (&diff.old, &diff.new) {
        (None, Some(new_entry)) => {
            let stat = if is_regular_file(new_entry) {
                compute_line_diffstat(store, None, Some(&new_entry.target))?
            } else {
                DiffStat::Unavailable
            };
            Ok((FileAction::Added, stat))
        }
        (Some(old_entry), None) => {
            let stat = if is_regular_file(old_entry) {
                compute_line_diffstat(store, Some(&old_entry.target), None)?
            } else {
                DiffStat::Unavailable
            };
            Ok((FileAction::Deleted, stat))
        }
        (Some(old_entry), Some(new_entry)) => {
            let stat = if is_regular_file(old_entry) && is_regular_file(new_entry) {
                compute_line_diffstat(store, Some(&old_entry.target), Some(&new_entry.target))?
            } else {
                DiffStat::Unavailable
            };
            Ok((FileAction::Modified, stat))
        }
        (None, None) => Ok((
            FileAction::Deleted,
            DiffStat::Lines {
                added: 0,
                removed: 0,
            },
        )),
    }
}

fn is_regular_file(entry: &Entry) -> bool {
    matches!(entry.kind, EntryKind::File | EntryKind::Executable)
}

fn compute_line_diffstat(
    store: &dyn ObjectStore,
    old_id: Option<&ObjectId>,
    new_id: Option<&ObjectId>,
) -> Result<DiffStat, CliError> {
    let old_bytes = match old_id {
        Some(id) => match read_blob_for_diffstat(store, id)? {
            Some(bytes) => Some(bytes),
            None => return Ok(DiffStat::Unavailable),
        },
        None => None,
    };
    let new_bytes = match new_id {
        Some(id) => match read_blob_for_diffstat(store, id)? {
            Some(bytes) => Some(bytes),
            None => return Ok(DiffStat::Unavailable),
        },
        None => None,
    };

    if old_bytes.as_deref().is_some_and(is_binary_or_non_utf8)
        || new_bytes.as_deref().is_some_and(is_binary_or_non_utf8)
    {
        return Ok(DiffStat::Binary);
    }

    let old_lines = old_bytes.as_deref().map_or_else(Vec::new, split_lines);
    let new_lines = new_bytes.as_deref().map_or_else(Vec::new, split_lines);
    let matched = if old_lines.is_empty() || new_lines.is_empty() {
        0
    } else {
        super::super::file_diff::match_lines(&old_lines, &new_lines).len()
    };
    let added = u64::try_from(new_lines.len().saturating_sub(matched)).unwrap_or(u64::MAX);
    let removed = u64::try_from(old_lines.len().saturating_sub(matched)).unwrap_or(u64::MAX);
    Ok(DiffStat::Lines { added, removed })
}

fn read_blob_for_diffstat(
    store: &dyn ObjectStore,
    id: &ObjectId,
) -> Result<Option<Vec<u8>>, CliError> {
    let encoded = store.get(id)?;
    match check_object(&encoded).map_err(KernelError::from)? {
        ObjectKind::Blob => {
            let blob = Blob::decode(&encoded).map_err(KernelError::from)?;
            if u64::try_from(blob.content.len()).unwrap_or(u64::MAX) > MAX_DIFFSTAT_BYTES {
                return Ok(None);
            }
            Ok(Some(blob.content))
        }
        ObjectKind::FileManifest => {
            let manifest = FileManifest::decode(&encoded).map_err(KernelError::from)?;
            if manifest.total_length > MAX_DIFFSTAT_BYTES {
                return Ok(None);
            }
            let bytes = read_file(store, id)?;
            Ok(Some(bytes))
        }
        _ => Ok(None),
    }
}

fn is_binary_or_non_utf8(bytes: &[u8]) -> bool {
    super::super::file_search::is_binary_content(bytes) || std::str::from_utf8(bytes).is_err()
}

fn split_lines(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let trimmed = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    trimmed
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .collect()
}
