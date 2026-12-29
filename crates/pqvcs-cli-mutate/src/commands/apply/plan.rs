//! Atomic in-memory staging and tree planning for `ord apply`.

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_cli_engine::commands::apply_core::hunk::{
    apply_hunks_exact, diagnose_bytes_line_ending_mismatch, diagnose_hunk_line_ending_mismatch,
    expected_deleted_file, materialize_created_file, synthesize_absent_file_three_way,
    synthesize_three_way, HunkFailure, LineEndingMismatch,
};
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{ConflictOrigin, EntryKind};
use pqvcs_kernel::store::ObjectStore;

use crate::commands::integrate::load_change;
use crate::display::escape;
use crate::error::CliError;
use crate::repo::Repo;
use crate::wc::merge::looks_binary;
use crate::wc::state::Entry;
use crate::wc::tree::{CachedTrees, TreeCache};
use crate::wc::tree_merge::merge_trees_with_cache;

use super::binary::{apply_binary_block, BinaryBlockKind};
use super::parser::{FilePatch, Hunk, PatchOp};
use super::{ApplyPlan, FileOutcome, FileOutcomeStatus};

#[derive(Debug, Clone)]
enum StagedFile {
    Present { bytes: Vec<u8>, kind: EntryKind },
    Absent,
}

#[derive(Debug, Clone)]
struct FileOutcomeRecord {
    status: FileOutcomeStatus,
    old_path: Option<Vec<u8>>,
    hunks: usize,
    binary: bool,
}

fn effective_kind(base: EntryKind, mode_executable: Option<bool>) -> EntryKind {
    match mode_executable {
        Some(true) => EntryKind::Executable,
        Some(false) => EntryKind::File,
        None => base,
    }
}

pub(super) fn plan_apply(
    repo: Option<&Repo>,
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    active_wc: &ObjectId,
    patches: &[FilePatch],
    three_way: bool,
    cached_trees: Option<CachedTrees>,
) -> Result<ApplyPlan, CliError> {
    let current = load_change(store, active_wc)?;
    let mut cache = match cached_trees {
        Some(cached) => TreeCache::with_cached_trees(store, cached),
        None => TreeCache::new(store),
    };
    if let Some(repo) = repo
        && cache.cached_root_stats(&current.tree).is_none()
    {
        cache.load_local_stats(repo);
    }
    let mut staged: BTreeMap<Vec<u8>, StagedFile> = BTreeMap::new();
    let mut exact_changes: BTreeMap<Vec<u8>, Option<Entry>> = BTreeMap::new();
    let mut three_way_base: BTreeMap<Vec<u8>, Option<Entry>> = BTreeMap::new();
    let mut three_way_theirs: BTreeMap<Vec<u8>, Option<Entry>> = BTreeMap::new();
    let mut file_records: BTreeMap<Vec<u8>, FileOutcomeRecord> = BTreeMap::new();
    let mut hunks_applied = 0usize;
    let mut hunks_conflicted = 0usize;

    for fp in patches {
        let is_binary = fp.binary.is_some();
        let allow_binary_target = is_binary || fp.hunks.is_empty();
        let hunk_count = fp.hunks.len();

        match fp.op {
            PatchOp::Create => {
                let existing = load_staged_entry(
                    &mut cache,
                    store,
                    &current.tree,
                    &mut staged,
                    &fp.path,
                    allow_binary_target,
                )?;
                let created_bytes = if let Some(ref bp) = fp.binary {
                    apply_binary_block(&bp.forward, None)?
                } else {
                    materialize_created_file(&fp.hunks).map_err(|err| {
                        CliError::Apply(format!(
                            "patch failed for {} ({}): {}",
                            escape(&fp.path),
                            err.header,
                            err.reason
                        ))
                    })?
                };
                let kind = if fp.executable {
                    EntryKind::Executable
                } else {
                    EntryKind::File
                };
                match existing {
                    StagedFile::Absent => {
                        let blob_id =
                            store_file(store, hash_alg, &created_bytes, &ChunkerParams::default())?;
                        exact_changes.insert(
                            fp.path.clone(),
                            Some(Entry {
                                kind,
                                target: blob_id,
                            }),
                        );
                        staged.insert(
                            fp.path.clone(),
                            StagedFile::Present {
                                bytes: created_bytes,
                                kind,
                            },
                        );
                        hunks_applied = hunks_applied.saturating_add(hunk_count);
                        record_file_outcome(
                            &mut file_records,
                            &fp.path,
                            None,
                            FileOutcomeStatus::Created,
                            hunk_count,
                            is_binary,
                        );
                    }
                    StagedFile::Present { .. } => {
                        if !three_way {
                            return Err(CliError::Apply(format!(
                                "patch failed for {}: file already exists",
                                escape(&fp.path)
                            )));
                        }
                        let blob_id =
                            store_file(store, hash_alg, &created_bytes, &ChunkerParams::default())?;
                        three_way_base.insert(fp.path.clone(), None);
                        three_way_theirs.insert(
                            fp.path.clone(),
                            Some(Entry {
                                kind,
                                target: blob_id,
                            }),
                        );
                        hunks_conflicted = hunks_conflicted.saturating_add(hunk_count.max(1));
                        record_file_outcome(
                            &mut file_records,
                            &fp.path,
                            None,
                            FileOutcomeStatus::Conflicted,
                            hunk_count,
                            is_binary,
                        );
                    }
                }
            }
            PatchOp::Delete => {
                let existing = load_staged_entry(
                    &mut cache,
                    store,
                    &current.tree,
                    &mut staged,
                    &fp.path,
                    allow_binary_target || fp.old_path.is_some(),
                )?;
                let expected_bytes = if let Some(ref bp) = fp.binary {
                    match &bp.reverse {
                        Some(rev) if rev.kind == BinaryBlockKind::Literal => Some(rev.data.clone()),
                        _ => None,
                    }
                } else if let Some(ref src_path) = fp.old_path {
                    // Reversed copy: reconstruct expected copied bytes from source when present.
                    let src = load_staged_entry(
                        &mut cache,
                        store,
                        &current.tree,
                        &mut staged,
                        src_path,
                        true,
                    )?;
                    match src {
                        StagedFile::Present { bytes, .. } if fp.hunks.is_empty() => Some(bytes),
                        StagedFile::Present { bytes, .. } => {
                            apply_hunks_exact(&bytes, &fp.hunks).ok()
                        }
                        StagedFile::Absent => None,
                    }
                } else {
                    Some(expected_deleted_file(&fp.hunks).map_err(|err| {
                        CliError::Apply(format!(
                            "patch failed for {} ({}): {}",
                            escape(&fp.path),
                            err.header,
                            err.reason
                        ))
                    })?)
                };

                match existing {
                    StagedFile::Absent => {
                        if !three_way {
                            return Err(CliError::Apply(format!(
                                "patch failed for {}: file does not exist",
                                escape(&fp.path)
                            )));
                        }
                        record_file_outcome(
                            &mut file_records,
                            &fp.path,
                            None,
                            FileOutcomeStatus::Deleted,
                            hunk_count,
                            is_binary,
                        );
                    }
                    StagedFile::Present { bytes, kind } => {
                        let matches_expected =
                            expected_bytes.as_ref().is_none_or(|exp| bytes == *exp);
                        if matches_expected {
                            exact_changes.insert(fp.path.clone(), None);
                            staged.insert(fp.path.clone(), StagedFile::Absent);
                            hunks_applied = hunks_applied.saturating_add(hunk_count);
                            record_file_outcome(
                                &mut file_records,
                                &fp.path,
                                None,
                                FileOutcomeStatus::Deleted,
                                hunk_count,
                                is_binary,
                            );
                        } else if !three_way {
                            let header = fp.hunks.first().map_or("delete", |h| h.header.as_str());
                            let reason = (!is_binary)
                                .then_some(expected_bytes.as_deref())
                                .flatten()
                                .and_then(|exp| diagnose_bytes_line_ending_mismatch(&bytes, exp))
                                .map_or(
                                    "working copy content does not match deleted lines",
                                    LineEndingMismatch::diagnostic_message,
                                );
                            return Err(CliError::Apply(format!(
                                "patch failed for {} ({header}): {reason}",
                                escape(&fp.path)
                            )));
                        } else if let Some(exp) = expected_bytes {
                            let base_blob =
                                store_file(store, hash_alg, &exp, &ChunkerParams::default())?;
                            three_way_base.insert(
                                fp.path.clone(),
                                Some(Entry {
                                    kind,
                                    target: base_blob,
                                }),
                            );
                            three_way_theirs.insert(fp.path.clone(), None);
                            hunks_conflicted = hunks_conflicted.saturating_add(hunk_count.max(1));
                            record_file_outcome(
                                &mut file_records,
                                &fp.path,
                                None,
                                FileOutcomeStatus::Conflicted,
                                hunk_count,
                                is_binary,
                            );
                        }
                    }
                }
            }
            PatchOp::Modify => {
                let existing = load_staged_entry(
                    &mut cache,
                    store,
                    &current.tree,
                    &mut staged,
                    &fp.path,
                    allow_binary_target,
                )?;
                match existing {
                    StagedFile::Absent => {
                        if !three_way || is_binary {
                            return Err(CliError::Apply(format!(
                                "patch failed for {}: file does not exist",
                                escape(&fp.path)
                            )));
                        }
                        let (base_bytes, theirs_bytes) =
                            synthesize_absent_file_three_way(&fp.hunks);
                        let base_blob =
                            store_file(store, hash_alg, &base_bytes, &ChunkerParams::default())?;
                        let theirs_blob =
                            store_file(store, hash_alg, &theirs_bytes, &ChunkerParams::default())?;
                        three_way_base.insert(
                            fp.path.clone(),
                            Some(Entry {
                                kind: EntryKind::File,
                                target: base_blob,
                            }),
                        );
                        three_way_theirs.insert(
                            fp.path.clone(),
                            Some(Entry {
                                kind: EntryKind::File,
                                target: theirs_blob,
                            }),
                        );
                        hunks_conflicted = hunks_conflicted.saturating_add(hunk_count.max(1));
                        record_file_outcome(
                            &mut file_records,
                            &fp.path,
                            None,
                            FileOutcomeStatus::Conflicted,
                            hunk_count,
                            false,
                        );
                    }
                    StagedFile::Present { bytes, kind } => {
                        let new_kind = effective_kind(kind, fp.mode_executable);
                        if let Some(ref bp) = fp.binary {
                            let updated_bytes = apply_binary_block(&bp.forward, Some(&bytes))?;
                            let blob_id = store_file(
                                store,
                                hash_alg,
                                &updated_bytes,
                                &ChunkerParams::default(),
                            )?;
                            exact_changes.insert(
                                fp.path.clone(),
                                Some(Entry {
                                    kind: new_kind,
                                    target: blob_id,
                                }),
                            );
                            staged.insert(
                                fp.path.clone(),
                                StagedFile::Present {
                                    bytes: updated_bytes,
                                    kind: new_kind,
                                },
                            );
                            record_file_outcome(
                                &mut file_records,
                                &fp.path,
                                None,
                                FileOutcomeStatus::Modified,
                                0,
                                true,
                            );
                        } else {
                            match apply_hunks_exact(&bytes, &fp.hunks) {
                                Ok(updated_bytes) => {
                                    let blob_id = store_file(
                                        store,
                                        hash_alg,
                                        &updated_bytes,
                                        &ChunkerParams::default(),
                                    )?;
                                    exact_changes.insert(
                                        fp.path.clone(),
                                        Some(Entry {
                                            kind: new_kind,
                                            target: blob_id,
                                        }),
                                    );
                                    staged.insert(
                                        fp.path.clone(),
                                        StagedFile::Present {
                                            bytes: updated_bytes,
                                            kind: new_kind,
                                        },
                                    );
                                    hunks_applied = hunks_applied.saturating_add(hunk_count);
                                    record_file_outcome(
                                        &mut file_records,
                                        &fp.path,
                                        None,
                                        FileOutcomeStatus::Modified,
                                        hunk_count,
                                        false,
                                    );
                                }
                                Err(failure) => {
                                    if !three_way {
                                        return Err(format_hunk_failure(
                                            &fp.path, &bytes, &fp.hunks, &failure,
                                        ));
                                    }
                                    let (base_bytes, theirs_bytes) =
                                        synthesize_three_way(&bytes, &fp.hunks);
                                    let base_blob = store_file(
                                        store,
                                        hash_alg,
                                        &base_bytes,
                                        &ChunkerParams::default(),
                                    )?;
                                    let theirs_blob = store_file(
                                        store,
                                        hash_alg,
                                        &theirs_bytes,
                                        &ChunkerParams::default(),
                                    )?;
                                    three_way_base.insert(
                                        fp.path.clone(),
                                        Some(Entry {
                                            kind,
                                            target: base_blob,
                                        }),
                                    );
                                    three_way_theirs.insert(
                                        fp.path.clone(),
                                        Some(Entry {
                                            kind: new_kind,
                                            target: theirs_blob,
                                        }),
                                    );
                                    hunks_conflicted =
                                        hunks_conflicted.saturating_add(hunk_count.max(1));
                                    record_file_outcome(
                                        &mut file_records,
                                        &fp.path,
                                        None,
                                        FileOutcomeStatus::Modified,
                                        hunk_count,
                                        false,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            PatchOp::Rename | PatchOp::Copy => {
                let is_rename = fp.op == PatchOp::Rename;
                let src_path = fp.old_path.as_deref().ok_or_else(|| {
                    CliError::Apply(format!(
                        "patch failed for {}: missing source path",
                        escape(&fp.path)
                    ))
                })?;
                let src_state = load_staged_entry(
                    &mut cache,
                    store,
                    &current.tree,
                    &mut staged,
                    src_path,
                    allow_binary_target,
                )?;
                let StagedFile::Present { bytes, kind } = src_state else {
                    return Err(CliError::Apply(format!(
                        "patch failed for {}: source file '{}' does not exist",
                        escape(&fp.path),
                        escape(src_path)
                    )));
                };
                if src_path != fp.path.as_slice() {
                    let dst_state = load_staged_entry(
                        &mut cache,
                        store,
                        &current.tree,
                        &mut staged,
                        &fp.path,
                        true,
                    )?;
                    if matches!(dst_state, StagedFile::Present { .. }) {
                        return Err(CliError::Apply(format!(
                            "patch failed for {}: destination file already exists",
                            escape(&fp.path)
                        )));
                    }
                }
                let updated_bytes = if let Some(ref bp) = fp.binary {
                    apply_binary_block(&bp.forward, Some(&bytes))?
                } else if !fp.hunks.is_empty() {
                    apply_hunks_exact(&bytes, &fp.hunks).map_err(|failure| {
                        format_hunk_failure(&fp.path, &bytes, &fp.hunks, &failure)
                    })?
                } else {
                    bytes
                };
                let new_kind = effective_kind(kind, fp.mode_executable);
                let blob_id =
                    store_file(store, hash_alg, &updated_bytes, &ChunkerParams::default())?;
                if is_rename && src_path != fp.path.as_slice() {
                    exact_changes.insert(src_path.to_vec(), None);
                    staged.insert(src_path.to_vec(), StagedFile::Absent);
                }
                exact_changes.insert(
                    fp.path.clone(),
                    Some(Entry {
                        kind: new_kind,
                        target: blob_id,
                    }),
                );
                staged.insert(
                    fp.path.clone(),
                    StagedFile::Present {
                        bytes: updated_bytes,
                        kind: new_kind,
                    },
                );
                hunks_applied = hunks_applied.saturating_add(hunk_count);
                record_file_outcome(
                    &mut file_records,
                    &fp.path,
                    Some(src_path.to_vec()),
                    if is_rename {
                        FileOutcomeStatus::Renamed
                    } else {
                        FileOutcomeStatus::Copied
                    },
                    hunk_count,
                    is_binary,
                );
            }
        }
    }

    let (target_tree, conflicts) = if three_way_theirs.is_empty() {
        let tree = cache.patch_tree(store, &current.tree, &exact_changes)?;
        (tree, Vec::new())
    } else {
        let base_tree = cache.patch_tree(store, &current.tree, &three_way_base)?;
        let mut combined_theirs = exact_changes;
        for (path, entry) in three_way_theirs {
            combined_theirs.insert(path, entry);
        }
        let theirs_tree = cache.patch_tree(store, &current.tree, &combined_theirs)?;
        let merged = merge_trees_with_cache(
            &mut cache,
            hash_alg,
            &base_tree,
            &current.tree,
            &theirs_tree,
            ConflictOrigin::Merge,
        )?;
        (merged.tree, merged.conflicts)
    };

    let conflict_set: BTreeSet<&[u8]> = conflicts.iter().map(Vec::as_slice).collect();
    let files = file_records
        .into_iter()
        .map(|(path, rec)| {
            let final_status = if conflict_set.contains(path.as_slice()) {
                FileOutcomeStatus::Conflicted
            } else {
                rec.status
            };
            FileOutcome {
                path,
                old_path: rec.old_path,
                status: final_status,
                hunks: rec.hunks,
                binary: rec.binary,
            }
        })
        .collect();

    Ok(ApplyPlan {
        current,
        target_tree,
        files,
        conflicts,
        hunks_applied,
        hunks_conflicted,
        cached_trees: cache.into_cached_trees(),
    })
}

fn format_hunk_failure(
    path: &[u8],
    working_copy: &[u8],
    hunks: &[Hunk],
    failure: &HunkFailure,
) -> CliError {
    let reason: &str = match diagnose_hunk_line_ending_mismatch(working_copy, hunks) {
        Some(mismatch) => mismatch.diagnostic_message(),
        None => failure.reason.as_str(),
    };
    CliError::Apply(format!(
        "patch failed for {} (hunk {}, {}): {reason}",
        escape(path),
        failure.hunk_index,
        failure.header,
    ))
}

fn load_staged_entry(
    cache: &mut TreeCache<'_>,
    store: &dyn ObjectStore,
    root: &ObjectId,
    staged: &mut BTreeMap<Vec<u8>, StagedFile>,
    path: &[u8],
    allow_binary: bool,
) -> Result<StagedFile, CliError> {
    if let Some(existing) = staged.get(path) {
        if !allow_binary
            && let StagedFile::Present { bytes, .. } = existing
            && looks_binary(bytes)
        {
            return Err(CliError::Apply(format!(
                "cannot apply text patch to binary file: {}",
                escape(path)
            )));
        }
        return Ok(existing.clone());
    }
    let state = match cache.entry_at(root, path)? {
        None => StagedFile::Absent,
        Some(entry) => match entry.kind {
            EntryKind::File | EntryKind::Executable => {
                let bytes = read_file(store, &entry.target)?;
                if !allow_binary && looks_binary(&bytes) {
                    return Err(CliError::Apply(format!(
                        "cannot apply text patch to binary file: {}",
                        escape(path)
                    )));
                }
                StagedFile::Present {
                    bytes,
                    kind: entry.kind,
                }
            }
            EntryKind::Conflict => {
                return Err(CliError::PathConflicted(path.to_vec()));
            }
            EntryKind::Symlink => {
                return Err(CliError::Apply(format!(
                    "cannot apply text patch to symlink: {}",
                    escape(path)
                )));
            }
            EntryKind::Directory => {
                return Err(CliError::Apply(format!(
                    "cannot apply patch to directory: {}",
                    escape(path)
                )));
            }
            EntryKind::Submodule => {
                return Err(CliError::Apply(format!(
                    "cannot apply text patch to submodule: {}",
                    escape(path)
                )));
            }
        },
    };
    staged.insert(path.to_vec(), state.clone());
    Ok(state)
}

fn record_file_outcome(
    records: &mut BTreeMap<Vec<u8>, FileOutcomeRecord>,
    path: &[u8],
    old_path: Option<Vec<u8>>,
    status: FileOutcomeStatus,
    hunks: usize,
    binary: bool,
) {
    if let Some(entry) = records.get_mut(path) {
        entry.status = status;
        if old_path.is_some() {
            entry.old_path = old_path;
        }
        entry.hunks = entry.hunks.saturating_add(hunks);
        entry.binary |= binary;
    } else {
        records.insert(
            path.to_vec(),
            FileOutcomeRecord {
                status,
                old_path,
                hunks,
                binary,
            },
        );
    }
}
