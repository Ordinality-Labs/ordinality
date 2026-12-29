//! In-process DIRC v2/v3/v4 `skip-worktree` marking with lock-guarded
//! compare-and-swap and crash-safe `.ord/git/skip-worktree` ordering.

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::time::Duration;

use pqvcs_cli_core::repo::{flush_dir, Repo};
use pqvcs_cli_core::CliError;
use pqvcs_kernel::atomic_rename::rename_with_retry;

use super::super::binary::Git;
use super::dirc::{self, DircEntry};
use super::lock::{lock_path, OwnedIndexLock, TempIndex};
use super::snapshot::{index_matches_under_lock, snapshot_index};
use super::state::{read_marked, state_path, write_marked};
use super::{in_progress, MarkOutcome};

/// Maximum number of compare-and-swap retries when `.git/index` changes
/// concurrently between snapshot and lock acquisition without lock contention.
const MAX_CAS_RETRIES: usize = 4;

/// Attempts to apply `mark` and `unmark` `skip_worktree` updates directly on a
/// DIRC v2/v3/v4 `.git/index` in process.
///
/// Returns:
/// - `Ok(Some(outcome))` when handled completely in process (`Applied`,
///   `Pending`, or `InProgress`).
/// - `Ok(None)` when `.git/index` is missing, uses an unsupported layout or
///   flag (`"link"`, `"sdir"`, directory mode `0o040000`, non-zero
///   merge stage, `assume_valid`, `intent_to_add`), or concurrent CAS retries
///   were exhausted, signalling the caller to fall back to Git.
pub(super) fn try_mark_in_process(
    git: &Git,
    repo: &Repo,
    mark: &[Vec<u8>],
    unmark: &[Vec<u8>],
    schedule: &[u64],
) -> Result<Option<MarkOutcome>, CliError> {
    let state_file = state_path(repo);
    let mut waits = schedule.iter();
    let mut cas_retries = 0usize;

    loop {
        let snapshot = snapshot_index(git.git_dir())?;
        let Some(bytes) = snapshot.bytes.as_deref() else {
            return Ok(None);
        };
        let Some(validated) = dirc::parse_dirc_validated_auto(bytes, None) else {
            return Ok(None);
        };
        if validated.has_non_zero_stage || validated.has_assume_valid || validated.has_intent_to_add
        {
            return Ok(None);
        }
        let Some(parsed) = validated.as_parsed(bytes) else {
            return Ok(None);
        };

        let indexed: HashSet<&[u8]> = parsed
            .entries
            .iter()
            .map(|entry| entry.path.as_ref())
            .collect();
        let indexed_mark: Vec<&[u8]> = mark
            .iter()
            .map(Vec::as_slice)
            .filter(|path| indexed.contains(path))
            .collect();
        let indexed_unmark: Vec<&[u8]> = unmark
            .iter()
            .map(Vec::as_slice)
            .filter(|path| indexed.contains(path))
            .collect();

        let remembered = read_marked(&state_file)?;
        let mut after_update = remembered.clone();
        for path in unmark {
            after_update.remove(path);
        }
        for path in &indexed_mark {
            after_update.insert((*path).to_vec());
        }
        if indexed_mark.is_empty() && indexed_unmark.is_empty() {
            if after_update != remembered {
                write_marked(&state_file, &after_update)?;
            }
            return Ok(Some(MarkOutcome::Applied));
        }

        if lock_path(git.git_dir()).try_exists().unwrap_or(false) {
            match waits.next() {
                Some(&ms) => {
                    std::thread::sleep(Duration::from_millis(ms));
                    continue;
                }
                None => return Ok(Some(MarkOutcome::Pending)),
            }
        }

        let mut before_update = remembered.clone();
        for path in &indexed_mark {
            before_update.insert((*path).to_vec());
        }

        let mark_set: HashSet<&[u8]> = indexed_mark.into_iter().collect();
        let unmark_set: HashSet<&[u8]> = indexed_unmark.into_iter().collect();

        let mut entries = Vec::with_capacity(parsed.entries.len());
        let mut changed = false;
        for entry in &parsed.entries {
            // `mark` wins when a path is in both lists.
            let skip_worktree = if mark_set.contains(entry.path.as_ref()) {
                true
            } else if unmark_set.contains(entry.path.as_ref()) {
                false
            } else {
                entry.skip_worktree
            };
            if skip_worktree != entry.skip_worktree {
                changed = true;
            }
            entries.push(DircEntry {
                stat: entry.stat,
                mode: entry.mode,
                oid: entry.oid.to_vec(),
                skip_worktree,
                path: entry.path.to_vec(),
            });
        }

        let temp = if changed {
            let Some((buf, _checksum)) = dirc::serialize_dirc_with_checksum(
                validated.format,
                &entries,
                Some(validated.version),
            ) else {
                return Ok(None);
            };
            let temp = TempIndex::new(git.git_dir());
            fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&temp.path)
                .and_then(|mut file| {
                    file.write_all(&buf)?;
                    file.sync_all()?;
                    Ok(())
                })
                .map_err(|e| CliError::io(&temp.path, e))?;
            Some(temp)
        } else {
            None
        };

        let Some(lock) = OwnedIndexLock::acquire(git.git_dir())? else {
            drop(temp);
            match waits.next() {
                Some(&ms) => {
                    std::thread::sleep(Duration::from_millis(ms));
                    continue;
                }
                None => return Ok(Some(MarkOutcome::Pending)),
            }
        };

        if let Some(operation) = in_progress(git.git_dir())? {
            return Ok(Some(MarkOutcome::InProgress(operation)));
        }
        if !index_matches_under_lock(git.git_dir(), &snapshot)? {
            drop(lock);
            drop(temp);
            if cas_retries >= MAX_CAS_RETRIES {
                return Ok(None);
            }
            cas_retries = cas_retries.saturating_add(1);
            continue;
        }

        // Crash-recovery ordering: write `before_update` before replacing
        // `.git/index`, and write `after_update` only after the rename succeeds.
        if before_update != remembered {
            write_marked(&state_file, &before_update)?;
        }
        if let Some(temp) = temp {
            let index = git.index_path();
            rename_with_retry(&temp.path, &index).map_err(|e| CliError::io(index.as_path(), e))?;
            lock.remove()?;
            flush_dir(git.git_dir())?;
        } else {
            lock.remove()?;
        }
        if after_update != before_update {
            write_marked(&state_file, &after_update)?;
        }
        return Ok(Some(MarkOutcome::Applied));
    }
}
