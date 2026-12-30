//! Atomic in-memory staging and tree planning for `ord apply`.
use pqvcs_cli_engine::commands::apply_core::hunk::{
    apply_hunks_exact, diagnose_bytes_line_ending_mismatch, diagnose_hunk_line_ending_mismatch,
    expected_deleted_file, materialize_created_file, synthesize_absent_file_three_way,
    synthesize_three_way, HunkFailure, LineEndingMismatch,
};
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{ConflictOrigin, EntryKind};
use pqvcs_kernel::store::ObjectStore;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::binary::{apply_binary_block, BinaryBlockKind};
use super::parser::{FilePatch, Hunk, PatchOp};
use super::{ApplyPlan, FileOutcome, FileOutcomeStatus};
use crate::commands::integrate::load_change;
use crate::display::escape;
use crate::error::CliError;
use crate::repo::Repo;
use crate::wc::merge::looks_binary;
use crate::wc::portable::NameFolding;
use crate::wc::state::Entry;
use crate::wc::tree::{CachedTrees, TreeCache};
use crate::wc::tree_merge::merge_trees_with_resolution_cache;
use pqvcs_cli_wc::wc::resolution_cache::open_resolution_cache_if_enabled;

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

#[allow(clippy::too_many_arguments)]
pub(super) fn plan_apply(
    repo: Option<&Repo>,
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    active_wc: &ObjectId,
    patches: &[FilePatch],
    three_way: bool,
    folding: NameFolding,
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
    let mut resolver = FoldedPathResolver::new(folding, current.tree.clone());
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
                let create_res = resolver.resolve_create_target(&mut cache, &fp.path)?;
                let target_path = create_res.target_path;
                let lookup_path = create_res.collision.as_deref().unwrap_or(&target_path);
                let existing = load_staged_entry(
                    &mut cache,
                    store,
                    &current.tree,
                    &mut staged,
                    lookup_path,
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
                            target_path.clone(),
                            Some(Entry {
                                kind,
                                target: blob_id,
                            }),
                        );
                        staged.insert(
                            target_path.clone(),
                            StagedFile::Present {
                                bytes: created_bytes,
                                kind,
                            },
                        );
                        resolver.mark_created(&target_path, kind);
                        hunks_applied = hunks_applied.saturating_add(hunk_count);
                        record_file_outcome(
                            &mut file_records,
                            &target_path,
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
                        three_way_base.insert(lookup_path.to_vec(), None);
                        three_way_theirs.insert(
                            lookup_path.to_vec(),
                            Some(Entry {
                                kind,
                                target: blob_id,
                            }),
                        );
                        hunks_conflicted = hunks_conflicted.saturating_add(hunk_count.max(1));
                        record_file_outcome(
                            &mut file_records,
                            lookup_path,
                            None,
                            FileOutcomeStatus::Conflicted,
                            hunk_count,
                            is_binary,
                        );
                    }
                }
            }
            PatchOp::Delete => {
                let target_path = resolver.resolve_existing(&mut cache, &fp.path)?;
                let existing = load_staged_entry(
                    &mut cache,
                    store,
                    &current.tree,
                    &mut staged,
                    &target_path,
                    allow_binary_target || fp.old_path.is_some(),
                )?;
                let expected_bytes = if let Some(ref bp) = fp.binary {
                    match &bp.reverse {
                        Some(rev) if rev.kind == BinaryBlockKind::Literal => Some(rev.data.clone()),
                        _ => None,
                    }
                } else if let Some(ref src_path) = fp.old_path {
                    // Reversed copy: reconstruct expected copied bytes from source when present.
                    let canonical_src = resolver.resolve_existing(&mut cache, src_path)?;
                    let src = load_staged_entry(
                        &mut cache,
                        store,
                        &current.tree,
                        &mut staged,
                        &canonical_src,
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
                            &target_path,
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
                            exact_changes.insert(target_path.clone(), None);
                            staged.insert(target_path.clone(), StagedFile::Absent);
                            resolver.mark_deleted(&target_path);
                            hunks_applied = hunks_applied.saturating_add(hunk_count);
                            record_file_outcome(
                                &mut file_records,
                                &target_path,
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
                                target_path.clone(),
                                Some(Entry {
                                    kind,
                                    target: base_blob,
                                }),
                            );
                            three_way_theirs.insert(target_path.clone(), None);
                            hunks_conflicted = hunks_conflicted.saturating_add(hunk_count.max(1));
                            record_file_outcome(
                                &mut file_records,
                                &target_path,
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
                let target_path = resolver.resolve_existing(&mut cache, &fp.path)?;
                let existing = load_staged_entry(
                    &mut cache,
                    store,
                    &current.tree,
                    &mut staged,
                    &target_path,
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
                            target_path.clone(),
                            Some(Entry {
                                kind: EntryKind::File,
                                target: base_blob,
                            }),
                        );
                        three_way_theirs.insert(
                            target_path.clone(),
                            Some(Entry {
                                kind: EntryKind::File,
                                target: theirs_blob,
                            }),
                        );
                        hunks_conflicted = hunks_conflicted.saturating_add(hunk_count.max(1));
                        record_file_outcome(
                            &mut file_records,
                            &target_path,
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
                                target_path.clone(),
                                Some(Entry {
                                    kind: new_kind,
                                    target: blob_id,
                                }),
                            );
                            staged.insert(
                                target_path.clone(),
                                StagedFile::Present {
                                    bytes: updated_bytes,
                                    kind: new_kind,
                                },
                            );
                            record_file_outcome(
                                &mut file_records,
                                &target_path,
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
                                        target_path.clone(),
                                        Some(Entry {
                                            kind: new_kind,
                                            target: blob_id,
                                        }),
                                    );
                                    staged.insert(
                                        target_path.clone(),
                                        StagedFile::Present {
                                            bytes: updated_bytes,
                                            kind: new_kind,
                                        },
                                    );
                                    hunks_applied = hunks_applied.saturating_add(hunk_count);
                                    record_file_outcome(
                                        &mut file_records,
                                        &target_path,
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
                                        target_path.clone(),
                                        Some(Entry {
                                            kind,
                                            target: base_blob,
                                        }),
                                    );
                                    three_way_theirs.insert(
                                        target_path.clone(),
                                        Some(Entry {
                                            kind: new_kind,
                                            target: theirs_blob,
                                        }),
                                    );
                                    hunks_conflicted =
                                        hunks_conflicted.saturating_add(hunk_count.max(1));
                                    record_file_outcome(
                                        &mut file_records,
                                        &target_path,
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
                let canonical_src = resolver.resolve_existing(&mut cache, src_path)?;
                let src_state = load_staged_entry(
                    &mut cache,
                    store,
                    &current.tree,
                    &mut staged,
                    &canonical_src,
                    allow_binary_target,
                )?;
                let StagedFile::Present { bytes, kind } = src_state else {
                    return Err(CliError::Apply(format!(
                        "patch failed for {}: source file '{}' does not exist",
                        escape(&fp.path),
                        escape(src_path)
                    )));
                };
                if is_rename {
                    resolver.mark_deleted(&canonical_src);
                }
                let dst_res = resolver.resolve_create_target(&mut cache, &fp.path)?;
                let canonical_dst = dst_res.target_path;
                if let Some(ref colliding) = dst_res.collision {
                    let dst_state = load_staged_entry(
                        &mut cache,
                        store,
                        &current.tree,
                        &mut staged,
                        colliding,
                        true,
                    )?;
                    if matches!(dst_state, StagedFile::Present { .. }) {
                        return Err(CliError::Apply(format!(
                            "patch failed for {}: destination file already exists",
                            escape(&fp.path)
                        )));
                    }
                } else if !folding.any() && canonical_src != canonical_dst {
                    let dst_state = load_staged_entry(
                        &mut cache,
                        store,
                        &current.tree,
                        &mut staged,
                        &canonical_dst,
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
                if is_rename && canonical_src != canonical_dst {
                    exact_changes.insert(canonical_src.clone(), None);
                    staged.insert(canonical_src.clone(), StagedFile::Absent);
                }
                exact_changes.insert(
                    canonical_dst.clone(),
                    Some(Entry {
                        kind: new_kind,
                        target: blob_id,
                    }),
                );
                staged.insert(
                    canonical_dst.clone(),
                    StagedFile::Present {
                        bytes: updated_bytes,
                        kind: new_kind,
                    },
                );
                resolver.mark_created(&canonical_dst, new_kind);
                hunks_applied = hunks_applied.saturating_add(hunk_count);
                record_file_outcome(
                    &mut file_records,
                    &canonical_dst,
                    Some(canonical_src),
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
        let res_cache = repo.and_then(|r| open_resolution_cache_if_enabled(r.dir(), false));
        let merged = merge_trees_with_resolution_cache(
            &mut cache,
            hash_alg,
            &base_tree,
            &current.tree,
            &theirs_tree,
            ConflictOrigin::Merge,
            res_cache.as_ref(),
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

#[derive(Debug, Clone)]
struct DirEntryInfo {
    kind: EntryKind,
    tree_target: Option<ObjectId>,
}

#[derive(Debug, Default)]
struct DirIndex {
    entries: BTreeMap<Vec<u8>, DirEntryInfo>,
    by_folded: HashMap<Vec<u8>, Vec<Vec<u8>>>,
}

impl DirIndex {
    fn insert(&mut self, name: Vec<u8>, info: DirEntryInfo, folding: NameFolding) {
        let key = folding.key(&name);
        let bucket = self.by_folded.entry(key).or_default();
        if !bucket.iter().any(|existing| existing == &name) {
            bucket.push(name.clone());
        }
        self.entries.insert(name, info);
    }

    fn remove(&mut self, name: &[u8], folding: NameFolding) {
        if self.entries.remove(name).is_some() {
            let key = folding.key(name);
            if let Some(bucket) = self.by_folded.get_mut(&key) {
                bucket.retain(|existing| existing.as_slice() != name);
                if bucket.is_empty() {
                    self.by_folded.remove(&key);
                }
            }
        }
    }

    fn lookup(
        &self,
        comp: &[u8],
        full_path: &[u8],
        folding: NameFolding,
    ) -> Result<Option<(Vec<u8>, DirEntryInfo)>, CliError> {
        if let Some(info) = self.entries.get(comp) {
            return Ok(Some((comp.to_vec(), info.clone())));
        }
        let key = folding.key(comp);
        match self.by_folded.get(&key).map(Vec::as_slice) {
            None | Some([]) => Ok(None),
            Some([only]) => Ok(self
                .entries
                .get(only)
                .map(|info| (only.clone(), info.clone()))),
            Some(_) => Err(CliError::AmbiguousPath(full_path.to_vec())),
        }
    }
}

struct CreateResolution {
    target_path: Vec<u8>,
    collision: Option<Vec<u8>>,
}

struct FoldedPathResolver {
    folding: NameFolding,
    root_tree: ObjectId,
    dirs: HashMap<Vec<u8>, DirIndex>,
}

impl FoldedPathResolver {
    fn new(folding: NameFolding, root_tree: ObjectId) -> Self {
        Self {
            folding,
            root_tree,
            dirs: HashMap::new(),
        }
    }

    fn ensure_dir_indexed(
        &mut self,
        cache: &mut TreeCache<'_>,
        dir_path: &[u8],
        tree_target: Option<&ObjectId>,
    ) -> Result<&DirIndex, CliError> {
        if !self.dirs.contains_key(dir_path) {
            let mut index = DirIndex::default();
            let loaded = if dir_path.is_empty() {
                Some(cache.load(&self.root_tree)?)
            } else if let Some(target) = tree_target {
                cache.load_if_tree(target)?
            } else {
                None
            };
            if let Some(tree) = loaded {
                for entry in tree.entries() {
                    let target = (entry.kind == EntryKind::Directory).then(|| entry.target.clone());
                    index.insert(
                        entry.name.clone(),
                        DirEntryInfo {
                            kind: entry.kind,
                            tree_target: target,
                        },
                        self.folding,
                    );
                }
            }
            self.dirs.insert(dir_path.to_vec(), index);
        }
        Ok(self.dirs.entry(dir_path.to_vec()).or_default())
    }

    fn resolve_existing(
        &mut self,
        cache: &mut TreeCache<'_>,
        path: &[u8],
    ) -> Result<Vec<u8>, CliError> {
        if !self.folding.any() || path.is_empty() {
            return Ok(path.to_vec());
        }
        let components: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
        let mut cur_dir = Vec::new();
        let mut cur_target = Some(self.root_tree.clone());

        for (idx, &comp) in components.iter().enumerate() {
            let folding = self.folding;
            let dir = self.ensure_dir_indexed(cache, &cur_dir, cur_target.as_ref())?;
            let matched = dir.lookup(comp, path, folding)?;
            let Some((matched_name, info)) = matched else {
                for &rem in components.get(idx..).unwrap_or_default() {
                    push_path_component(&mut cur_dir, rem);
                }
                return Ok(cur_dir);
            };
            push_path_component(&mut cur_dir, &matched_name);
            let next_idx = idx.saturating_add(1);
            if next_idx == components.len() {
                return Ok(cur_dir);
            }
            if info.kind != EntryKind::Directory {
                for &rem in components.get(next_idx..).unwrap_or_default() {
                    push_path_component(&mut cur_dir, rem);
                }
                return Ok(cur_dir);
            }
            cur_target = info.tree_target;
        }
        Ok(cur_dir)
    }

    fn resolve_create_target(
        &mut self,
        cache: &mut TreeCache<'_>,
        path: &[u8],
    ) -> Result<CreateResolution, CliError> {
        if !self.folding.any() || path.is_empty() {
            return Ok(CreateResolution {
                target_path: path.to_vec(),
                collision: None,
            });
        }
        let components: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
        let Some((&leaf, ancestors)) = components.split_last() else {
            return Ok(CreateResolution {
                target_path: path.to_vec(),
                collision: None,
            });
        };
        let mut cur_dir = Vec::new();
        let mut cur_target = Some(self.root_tree.clone());

        for (idx, &comp) in ancestors.iter().enumerate() {
            let folding = self.folding;
            let dir = self.ensure_dir_indexed(cache, &cur_dir, cur_target.as_ref())?;
            let matched = dir.lookup(comp, path, folding)?;
            let Some((matched_name, info)) = matched else {
                for &rem in components.get(idx..).unwrap_or_default() {
                    push_path_component(&mut cur_dir, rem);
                }
                return Ok(CreateResolution {
                    target_path: cur_dir,
                    collision: None,
                });
            };
            push_path_component(&mut cur_dir, &matched_name);
            if info.kind != EntryKind::Directory {
                return Err(CliError::Apply(format!(
                    "patch failed for {}: parent '{}' is not a directory",
                    escape(path),
                    escape(&cur_dir)
                )));
            }
            cur_target = info.tree_target;
        }

        let folding = self.folding;
        let parent_dir = self.ensure_dir_indexed(cache, &cur_dir, cur_target.as_ref())?;
        let leaf_match = parent_dir.lookup(leaf, path, folding)?;
        let mut target_path = cur_dir.clone();
        push_path_component(&mut target_path, leaf);
        let collision = leaf_match.map(|(matched_name, _)| {
            let mut p = cur_dir;
            push_path_component(&mut p, &matched_name);
            p
        });
        Ok(CreateResolution {
            target_path,
            collision,
        })
    }

    fn mark_created(&mut self, path: &[u8], kind: EntryKind) {
        if !self.folding.any() || path.is_empty() {
            return;
        }
        let components: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
        let Some((&leaf, ancestors)) = components.split_last() else {
            return;
        };
        let mut cur_dir = Vec::new();
        for &comp in ancestors {
            let dir = self.dirs.entry(cur_dir.clone()).or_default();
            if !dir.entries.contains_key(comp) {
                dir.insert(
                    comp.to_vec(),
                    DirEntryInfo {
                        kind: EntryKind::Directory,
                        tree_target: None,
                    },
                    self.folding,
                );
            }
            push_path_component(&mut cur_dir, comp);
        }
        let parent = self.dirs.entry(cur_dir).or_default();
        parent.insert(
            leaf.to_vec(),
            DirEntryInfo {
                kind,
                tree_target: None,
            },
            self.folding,
        );
    }

    fn mark_deleted(&mut self, path: &[u8]) {
        if !self.folding.any() || path.is_empty() {
            return;
        }
        let mut cur_path = path.to_vec();
        loop {
            let (parent, name) = split_parent(&cur_path);
            let Some(dir) = self.dirs.get_mut(parent) else {
                break;
            };
            dir.remove(name, self.folding);
            if !dir.entries.is_empty() || parent.is_empty() {
                break;
            }
            let parent_owned = parent.to_vec();
            self.dirs.remove(&parent_owned);
            cur_path = parent_owned;
        }
    }
}

fn push_path_component(buf: &mut Vec<u8>, comp: &[u8]) {
    if !buf.is_empty() {
        buf.push(b'/');
    }
    buf.extend_from_slice(comp);
}

fn split_parent(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(pos) => (
            path.get(..pos).unwrap_or_default(),
            path.get(pos.saturating_add(1)..).unwrap_or_default(),
        ),
        None => (b"", path),
    }
}
