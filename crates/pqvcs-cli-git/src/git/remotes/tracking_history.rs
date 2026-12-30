//! Bounded local-only Git branch tracking transition log stored in
//! `.ord/git/tracking-history`.
//!
//! Mirrors the atomic write and 64-entry history pattern in
//! `pqvcs_cli_core::head` so `ord undo` and `ord redo` can restore colocated
//! `.git/config` `branch.<name>.remote` and `branch.<name>.merge` values
//! without altering frozen M8 kernel wire formats.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::{flush_dir, LockMode, Repo};
use pqvcs_cli_core::temp_name;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::KernelError;

use super::{
    read_branch_tracking_config, set_branch_upstream, BranchTrackingConfig, ResolvedUpstream,
};
use crate::git::binary::Git;

/// File name of the local tracking transition history inside `.ord/git/`.
const TRACKING_HISTORY_FILE: &str = "tracking-history";

/// Maximum accepted size of `.ord/git/tracking-history` in bytes.
const MAX_TRACKING_HISTORY_BYTES: u64 = 64 * 1024;

/// Maximum number of operation entries retained in `.ord/git/tracking-history`.
const MAX_HISTORY_ENTRIES: usize = 64;

/// Format header version line.
const FORMAT_HEADER: &[u8] = b"v1";

/// One branch's before/after `.git/config` tracking transition for an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchTrackingTransition {
    /// Local branch name (without `refs/heads/`).
    pub branch: String,
    /// Tracking keys immediately before the operation.
    pub before: BranchTrackingConfig,
    /// Tracking keys immediately after the operation.
    pub after: BranchTrackingConfig,
}

/// All branch tracking transitions recorded for a single operation ID.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TrackingHistoryEntry {
    op_id: String,
    transitions: Vec<BranchTrackingTransition>,
}

/// Path to `<repo>/.ord/git/tracking-history`.
pub fn history_path(repo: &Repo) -> PathBuf {
    repo.dir().join("git").join(TRACKING_HISTORY_FILE)
}

/// Records `transitions` keyed by `op_id` in `.ord/git/tracking-history`.
///
/// Writes atomically (temp file, `sync_all`, rename with retry, and parent
/// directory flush) and caps retained history to the most recent 64 operations.
pub fn record_tracking_transitions(
    repo: &Repo,
    op_id: &ObjectId,
    transitions: &[BranchTrackingTransition],
) -> Result<(), CliError> {
    require_write_lock(repo)?;
    if transitions.is_empty() {
        return Ok(());
    }
    let mut entries = read_entries_lenient(repo).unwrap_or_default();
    let rendered = op_id.render();
    entries.retain(|entry| entry.op_id != rendered);
    entries.push(TrackingHistoryEntry {
        op_id: rendered,
        transitions: transitions.to_vec(),
    });
    if entries.len() > MAX_HISTORY_ENTRIES {
        let excess = entries.len().saturating_sub(MAX_HISTORY_ENTRIES);
        entries.drain(..excess);
    }
    write_entries(repo, &entries)
}

/// Sets `branch.<branch>.remote` and `branch.<branch>.merge` to `upstream` and
/// records the before/after transition under `op_id` in `.ord/git/tracking-history`.
pub fn set_and_record_branch_upstream(
    repo: &Repo,
    op_id: &ObjectId,
    git: &Git,
    branch: &str,
    upstream: &ResolvedUpstream,
) -> Result<(), CliError> {
    let before = read_branch_tracking_config(git, branch)?;
    set_branch_upstream(git, branch, upstream)?;
    let after = BranchTrackingConfig {
        remote: Some(upstream.remote.clone()),
        merge: Some(upstream.merge.clone()),
    };
    record_tracking_transitions(
        repo,
        op_id,
        &[BranchTrackingTransition {
            branch: branch.to_owned(),
            before,
            after,
        }],
    )
}

/// Looks up recorded `.git/config` tracking transitions for `op_id`.
///
/// Returns `Ok(None)` when `.ord/git/tracking-history` is absent, truncated,
/// unreadable as valid entries, or does not contain `op_id`.
pub fn lookup_tracking_transitions(
    repo: &Repo,
    op_id: &ObjectId,
) -> Result<Option<Vec<BranchTrackingTransition>>, CliError> {
    let Some(entries) = read_entries_lenient(repo) else {
        return Ok(None);
    };
    let needle = op_id.render();
    Ok(entries
        .into_iter()
        .rev()
        .find(|entry| entry.op_id == needle)
        .map(|entry| entry.transitions))
}

fn require_write_lock(repo: &Repo) -> Result<(), CliError> {
    if repo.lock_mode() != LockMode::Write {
        return Err(KernelError::InvalidParams(
            "writing .ord/git/tracking-history requires LockMode::Write",
        )
        .into());
    }
    Ok(())
}

/// Reads all valid entries from `.ord/git/tracking-history`, returning `None`
/// if the file is absent, non-regular, oversized, or unreadable. Truncated or
/// malformed trailing lines are skipped gracefully so earlier intact entries
/// remain usable.
fn read_entries_lenient(repo: &Repo) -> Option<Vec<TrackingHistoryEntry>> {
    let path = history_path(repo);
    let bytes = match read_bounded(&path, MAX_TRACKING_HISTORY_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound | BoundedFile::NotRegular | BoundedFile::TooLarge) | Err(_) => {
            return None;
        }
    };
    parse_entries_lenient(&bytes)
}

fn parse_entries_lenient(bytes: &[u8]) -> Option<Vec<TrackingHistoryEntry>> {
    if bytes.is_empty() {
        return None;
    }
    let mut lines = bytes.split(|&b| b == b'\n');
    let first = strip_cr(lines.next()?);
    if first != FORMAT_HEADER {
        return None;
    }
    let mut entries: Vec<TrackingHistoryEntry> = Vec::new();
    for raw in lines {
        let line = strip_cr(raw);
        if line.is_empty() {
            continue;
        }
        let Some((op_id, transition)) = parse_transition_line(line) else {
            // Gracefully stop at a truncated or malformed tail line.
            break;
        };
        if let Some(last) = entries.last_mut()
            && last.op_id == op_id
        {
            last.transitions.push(transition);
        } else {
            entries.push(TrackingHistoryEntry {
                op_id,
                transitions: vec![transition],
            });
        }
    }
    Some(entries)
}

fn render_entries(entries: &[TrackingHistoryEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(FORMAT_HEADER);
    out.push(b'\n');
    for entry in entries {
        for t in &entry.transitions {
            out.extend_from_slice(b"transition ");
            out.extend_from_slice(entry.op_id.as_bytes());
            out.push(b' ');
            out.extend_from_slice(hex::encode(t.branch.as_bytes()).as_bytes());
            out.push(b' ');
            encode_opt_str(&mut out, t.before.remote.as_deref());
            out.push(b' ');
            encode_opt_str(&mut out, t.before.merge.as_deref());
            out.push(b' ');
            encode_opt_str(&mut out, t.after.remote.as_deref());
            out.push(b' ');
            encode_opt_str(&mut out, t.after.merge.as_deref());
            out.push(b'\n');
        }
    }
    out
}

fn encode_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(s) => {
            out.push(b'=');
            out.extend_from_slice(hex::encode(s.as_bytes()).as_bytes());
        }
        None => out.push(b'-'),
    }
}

fn decode_opt_str(field: &[u8]) -> Option<Option<String>> {
    if field == b"-" {
        return Some(None);
    }
    let hex_bytes = field.strip_prefix(b"=")?;
    let decoded = hex::decode(hex_bytes).ok()?;
    let s = String::from_utf8(decoded).ok()?;
    Some(Some(s))
}

fn parse_transition_line(line: &[u8]) -> Option<(String, BranchTrackingTransition)> {
    let rest = line.strip_prefix(b"transition ")?;
    let mut parts = rest.split(|&b| b == b' ');
    let op_id_bytes = parts.next()?;
    let branch_hex = parts.next()?;
    let before_remote = parts.next()?;
    let before_merge = parts.next()?;
    let after_remote = parts.next()?;
    let after_merge = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let op_id = std::str::from_utf8(op_id_bytes).ok()?.to_owned();
    if op_id.is_empty() {
        return None;
    }
    let branch_bytes = hex::decode(branch_hex).ok()?;
    let branch = String::from_utf8(branch_bytes).ok()?;
    if branch.is_empty() {
        return None;
    }
    let transition = BranchTrackingTransition {
        branch,
        before: BranchTrackingConfig {
            remote: decode_opt_str(before_remote)?,
            merge: decode_opt_str(before_merge)?,
        },
        after: BranchTrackingConfig {
            remote: decode_opt_str(after_remote)?,
            merge: decode_opt_str(after_merge)?,
        },
    };
    Some((op_id, transition))
}

fn strip_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn write_entries(repo: &Repo, entries: &[TrackingHistoryEntry]) -> Result<(), CliError> {
    let mut trimmed = entries.to_vec();
    let bytes = loop {
        let rendered = render_entries(&trimmed);
        if u64::try_from(rendered.len()).is_ok_and(|n| n <= MAX_TRACKING_HISTORY_BYTES) {
            break rendered;
        }
        if trimmed.len() <= 1 {
            return Err(CliError::Branch(
                ".ord/git/tracking-history exceeds maximum allowed size".to_owned(),
            ));
        }
        trimmed.remove(0);
    };

    let git_meta_dir = repo.dir().join("git");
    fs::create_dir_all(&git_meta_dir).map_err(|source| io_err(&git_meta_dir, source))?;

    let (temp, mut handle) = temp_name::create_temp_file(&git_meta_dir, |suffix| {
        format!("{TRACKING_HISTORY_FILE}.tmp-{suffix}")
    })
    .map_err(|(path, source)| io_err(&path, source))?;

    if let Err(source) = handle.write_all(&bytes).and_then(|()| handle.sync_all()) {
        drop(handle);
        let _ = fs::remove_file(&temp);
        return Err(io_err(&temp, source));
    }
    drop(handle);

    let target = history_path(repo);
    if let Err(source) = pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &target) {
        let _ = fs::remove_file(&temp);
        return Err(io_err(&target, source));
    }
    flush_dir(&git_meta_dir)
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests;
