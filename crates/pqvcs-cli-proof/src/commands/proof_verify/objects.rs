//! Content-addressed object resolution for `ord proof verify`.
//!
//! Memoizes the last successful loose path layout per object root to avoid
//! repeated stat misses, falls back to remaining layouts and packfile snapshots
//! on misses, and parallelizes object reads and SHA-384 verification across
//! bounded worker threads with deterministic budget and error enforcement.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::RwLock;

use pqvcs_kernel::regular_file;
use pqvcs_kernel_store::pack_cache::{PackCache, PackIndexSnapshot, PackReadSnapshot};

use super::super::proof_verify_decode::{decode_object_root_bytes, verify_packed_object_candidate};
use crate::error::CliError;

const MAX_OBJECT_ROOT_FILE_BYTES: u64 = 256 << 20;
#[cfg(test)]
pub(super) const MAX_OBJECT_ROOT_FILES: usize = 4_096;
#[cfg(not(test))]
const MAX_OBJECT_ROOT_FILES: usize = 4_096;
const MAX_OBJECT_ROOT_TOTAL_BYTES: u64 = 256 << 20;

const LOOSE_LAYOUT_COUNT: usize = 5;
const UNSET_LAYOUT: usize = LOOSE_LAYOUT_COUNT;
const PARALLEL_OBJECT_THRESHOLD: usize = 8;
const MAX_OBJECT_VERIFY_WORKERS: usize = 8;

type ResolvedObjectMap = BTreeMap<Vec<u8>, Vec<u8>>;

#[derive(Debug, Clone, Copy)]
pub(in crate::commands) struct ObjectRootBudget {
    pub(in crate::commands) max_file_bytes: u64,
    pub(in crate::commands) max_files: usize,
    pub(in crate::commands) max_total_bytes: u64,
}

impl Default for ObjectRootBudget {
    fn default() -> Self {
        Self {
            max_file_bytes: MAX_OBJECT_ROOT_FILE_BYTES,
            max_files: MAX_OBJECT_ROOT_FILES,
            max_total_bytes: MAX_OBJECT_ROOT_TOTAL_BYTES,
        }
    }
}

#[cfg(test)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct ObjectResolveStats {
    pub(super) loose_probes: usize,
    pub(super) parallel_chunks: usize,
}

enum FileEvent {
    FileSeen(PathBuf),
    BytesCharged { path: PathBuf, bytes: u64 },
    Error(CliError),
}

struct ObjectResolveOutcome {
    object_id: [u8; 48],
    events: Vec<FileEvent>,
    object_bytes: Option<Vec<u8>>,
}

struct ResolveContext<'a> {
    roots: &'a [PathBuf],
    budget: ObjectRootBudget,
    preferred_layouts: &'a [AtomicUsize],
    pack_caches: &'a [Option<PackCache>],
    pack_snapshots: &'a [RwLock<Option<(PackIndexSnapshot, PackReadSnapshot<'a>)>>],
    #[cfg(test)]
    loose_probes: &'a AtomicUsize,
}

fn default_worker_count() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .clamp(1, MAX_OBJECT_VERIFY_WORKERS)
}

fn loose_candidate_path(
    root: &Path,
    object_hex: &str,
    prefix_1: &str,
    prefix_2: &str,
    rest_94: &str,
    layout_idx: usize,
) -> Option<PathBuf> {
    match layout_idx {
        0 => Some(root.join(object_hex)),
        1 => Some(root.join(prefix_1).join(object_hex)),
        2 => Some(root.join(prefix_1).join(prefix_2).join(object_hex)),
        3 => Some(root.join("sha384").join(prefix_1).join(rest_94)),
        4 => Some(root.join(prefix_1).join(rest_94)),
        _ => None,
    }
}

fn probe_order(preferred: usize) -> [usize; LOOSE_LAYOUT_COUNT] {
    match preferred {
        1 => [1, 0, 2, 3, 4],
        2 => [2, 0, 1, 3, 4],
        3 => [3, 0, 1, 2, 4],
        4 => [4, 0, 1, 2, 3],
        _ => [0, 1, 2, 3, 4],
    }
}

pub(super) fn read_object_root_file(
    path: &Path,
    max_file_bytes: u64,
    total_bytes: u64,
    max_total_bytes: u64,
) -> Result<Vec<u8>, CliError> {
    let file = regular_file::open_read_only(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let file_len = file
        .metadata()
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .len();
    if file_len > max_file_bytes {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("object root file exceeds per-file limit of {max_file_bytes} bytes"),
            ),
        });
    }
    if total_bytes
        .checked_add(file_len)
        .is_none_or(|sum| sum > max_total_bytes)
    {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("object root total bytes exceed budget of {max_total_bytes} bytes"),
            ),
        });
    }
    let remaining = max_total_bytes.saturating_sub(total_bytes);
    let max_read = max_file_bytes.min(remaining);
    let bytes = match regular_file::read_bounded_from_file(file, Some(file_len), max_read).map_err(
        |source| CliError::Io {
            path: path.to_path_buf(),
            source,
        },
    )? {
        Some(bytes) => bytes,
        None if max_file_bytes <= remaining => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("object root file exceeds per-file limit of {max_file_bytes} bytes"),
                ),
            });
        }
        None => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("object root total bytes exceed budget of {max_total_bytes} bytes"),
                ),
            });
        }
    };
    let actual_len = u64::try_from(bytes.len()).map_err(|_| CliError::Io {
        path: path.to_path_buf(),
        source: std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("object root file exceeds per-file limit of {max_file_bytes} bytes"),
        ),
    })?;
    if actual_len > max_file_bytes {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("object root file exceeds per-file limit of {max_file_bytes} bytes"),
            ),
        });
    }
    if total_bytes
        .checked_add(actual_len)
        .is_none_or(|sum| sum > max_total_bytes)
    {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("object root total bytes exceed budget of {max_total_bytes} bytes"),
            ),
        });
    }
    Ok(bytes)
}

pub(in crate::commands) fn increment_files_seen(
    files_seen: &mut usize,
    max_files: usize,
    path: &Path,
) -> Result<(), CliError> {
    let next = files_seen.checked_add(1).ok_or_else(|| CliError::Io {
        path: path.to_path_buf(),
        source: std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("object root file count exceeds budget of {max_files} files"),
        ),
    })?;
    if next > max_files {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("object root file count exceeds budget of {max_files} files"),
            ),
        });
    }
    *files_seen = next;
    Ok(())
}

fn verify_object_candidate(
    path: &Path,
    expected_id: &[u8; 48],
    budget: ObjectRootBudget,
    files_seen: &mut usize,
    total_bytes: &mut u64,
) -> Result<Option<Vec<u8>>, CliError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(source)
            if matches!(
                source.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None);
        }
        Err(source) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    if !metadata.is_file() {
        return Ok(None);
    }
    increment_files_seen(files_seen, budget.max_files, path)?;
    let raw_bytes = read_object_root_file(
        path,
        budget.max_file_bytes,
        *total_bytes,
        budget.max_total_bytes,
    )?;
    decode_object_root_bytes(
        path,
        expected_id,
        raw_bytes,
        budget.max_file_bytes,
        budget.max_total_bytes,
        total_bytes,
    )
}

fn resolve_single_object(
    ctx: &ResolveContext<'_>,
    object_id: [u8; 48],
    base_files_seen: usize,
    base_total_bytes: u64,
) -> ObjectResolveOutcome {
    let mut events = Vec::new();
    let mut local_files_seen = base_files_seen;
    let mut local_total_bytes = base_total_bytes;

    let object_hex = hex::encode(object_id);
    let (Some(prefix_1), Some(prefix_2), Some(rest_94)) = (
        object_hex.get(..2),
        object_hex.get(2..4),
        object_hex.get(2..),
    ) else {
        return ObjectResolveOutcome {
            object_id,
            events,
            object_bytes: None,
        };
    };

    for (root_idx, root) in ctx.roots.iter().enumerate() {
        let preferred = ctx
            .preferred_layouts
            .get(root_idx)
            .map_or(UNSET_LAYOUT, |slot| slot.load(Ordering::Relaxed));

        for layout_idx in probe_order(preferred) {
            let Some(candidate) =
                loose_candidate_path(root, &object_hex, prefix_1, prefix_2, rest_94, layout_idx)
            else {
                continue;
            };
            #[cfg(test)]
            ctx.loose_probes.fetch_add(1, Ordering::Relaxed);

            let files_before = local_files_seen;
            let bytes_before = local_total_bytes;
            match verify_object_candidate(
                &candidate,
                &object_id,
                ctx.budget,
                &mut local_files_seen,
                &mut local_total_bytes,
            ) {
                Ok(Some(object_bytes)) => {
                    if let Some(slot) = ctx.preferred_layouts.get(root_idx) {
                        slot.store(layout_idx, Ordering::Relaxed);
                    }
                    if local_files_seen > files_before {
                        events.push(FileEvent::FileSeen(candidate.clone()));
                    }
                    events.push(FileEvent::BytesCharged {
                        path: candidate,
                        bytes: local_total_bytes.saturating_sub(bytes_before),
                    });
                    return ObjectResolveOutcome {
                        object_id,
                        events,
                        object_bytes: Some(object_bytes),
                    };
                }
                Ok(None) => {
                    if local_files_seen > files_before {
                        events.push(FileEvent::FileSeen(candidate.clone()));
                        events.push(FileEvent::BytesCharged {
                            path: candidate,
                            bytes: local_total_bytes.saturating_sub(bytes_before),
                        });
                    }
                }
                Err(err) => {
                    if local_files_seen > files_before {
                        events.push(FileEvent::FileSeen(candidate));
                    }
                    events.push(FileEvent::Error(err));
                    return ObjectResolveOutcome {
                        object_id,
                        events,
                        object_bytes: None,
                    };
                }
            }
        }

        if let Some(pack_snapshot) = ctx.pack_snapshots.get(root_idx) {
            let packs_dir = root.join("packs");
            let files_before = local_files_seen;
            let bytes_before = local_total_bytes;
            match verify_packed_object_candidate(
                root,
                ctx.pack_caches.get(root_idx).and_then(Option::as_ref),
                pack_snapshot,
                &object_id,
                ctx.budget,
                &mut local_files_seen,
                &mut local_total_bytes,
            ) {
                Ok(Some(object_bytes)) => {
                    if local_files_seen > files_before {
                        events.push(FileEvent::FileSeen(packs_dir.clone()));
                    }
                    events.push(FileEvent::BytesCharged {
                        path: packs_dir,
                        bytes: local_total_bytes.saturating_sub(bytes_before),
                    });
                    return ObjectResolveOutcome {
                        object_id,
                        events,
                        object_bytes: Some(object_bytes),
                    };
                }
                Ok(None) => {
                    if local_files_seen > files_before {
                        events.push(FileEvent::FileSeen(packs_dir.clone()));
                        events.push(FileEvent::BytesCharged {
                            path: packs_dir,
                            bytes: local_total_bytes.saturating_sub(bytes_before),
                        });
                    }
                }
                Err(err) => {
                    if local_files_seen > files_before {
                        events.push(FileEvent::FileSeen(packs_dir));
                    }
                    events.push(FileEvent::Error(err));
                    return ObjectResolveOutcome {
                        object_id,
                        events,
                        object_bytes: None,
                    };
                }
            }
        }
    }

    ObjectResolveOutcome {
        object_id,
        events,
        object_bytes: None,
    }
}

fn apply_outcome(
    outcome: ObjectResolveOutcome,
    budget: ObjectRootBudget,
    files_seen: &mut usize,
    total_bytes: &mut u64,
    objects: &mut BTreeMap<Vec<u8>, Vec<u8>>,
) -> Result<(), CliError> {
    for event in outcome.events {
        match event {
            FileEvent::FileSeen(path) => {
                increment_files_seen(files_seen, budget.max_files, &path)?;
            }
            FileEvent::BytesCharged { path, bytes } => {
                let next_total = total_bytes
                    .checked_add(bytes)
                    .filter(|&sum| sum <= budget.max_total_bytes)
                    .ok_or_else(|| CliError::Io {
                        path,
                        source: std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "object root total bytes exceed budget of {} bytes",
                                budget.max_total_bytes
                            ),
                        ),
                    })?;
                *total_bytes = next_total;
            }
            FileEvent::Error(err) => return Err(err),
        }
    }
    if let Some(object_bytes) = outcome.object_bytes {
        objects.insert(outcome.object_id.to_vec(), object_bytes);
    }
    Ok(())
}

fn resolve_chunk_parallel(
    ctx: &ResolveContext<'_>,
    chunk: &[[u8; 48]],
    worker_count: usize,
    base_files_seen: usize,
    base_total_bytes: u64,
) -> Vec<ObjectResolveOutcome> {
    let active_workers = worker_count.min(chunk.len()).max(1);
    let next_idx = AtomicUsize::new(0);
    let mut ordered: Vec<Option<ObjectResolveOutcome>> = (0..chunk.len()).map(|_| None).collect();

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(active_workers);
        for _ in 0..active_workers {
            handles.push(scope.spawn(|| {
                let mut local_results = Vec::new();
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some(&object_id) = chunk.get(idx) else {
                        break;
                    };
                    let outcome =
                        resolve_single_object(ctx, object_id, base_files_seen, base_total_bytes);
                    local_results.push((idx, outcome));
                }
                local_results
            }));
        }

        for handle in handles {
            if let Ok(local_results) = handle.join() {
                for (idx, outcome) in local_results {
                    if let Some(slot) = ordered.get_mut(idx) {
                        *slot = Some(outcome);
                    }
                }
            }
        }
    });

    ordered.into_iter().flatten().collect()
}

fn resolve_objects_internal(
    roots: &[PathBuf],
    required: &BTreeSet<[u8; 48]>,
    budget: ObjectRootBudget,
    worker_count: usize,
) -> Result<(ResolvedObjectMap, usize, usize), CliError> {
    let mut objects = BTreeMap::new();
    let mut files_seen = 0usize;
    let mut total_bytes = 0u64;
    let mut parallel_chunks = 0usize;

    let preferred_layouts: Vec<AtomicUsize> = (0..roots.len())
        .map(|_| AtomicUsize::new(UNSET_LAYOUT))
        .collect();
    let pack_caches: Vec<Option<PackCache>> = roots
        .iter()
        .map(|root| {
            let packs_dir = root.join("packs");
            match fs::symlink_metadata(&packs_dir) {
                Ok(metadata) if metadata.is_dir() => Some(PackCache::new(packs_dir)),
                _ => None,
            }
        })
        .collect();
    let pack_snapshots: Vec<RwLock<Option<(PackIndexSnapshot, PackReadSnapshot<'_>)>>> =
        (0..roots.len()).map(|_| RwLock::new(None)).collect();
    #[cfg(test)]
    let loose_probes = AtomicUsize::new(0);

    let ctx = ResolveContext {
        roots,
        budget,
        preferred_layouts: &preferred_layouts,
        pack_caches: &pack_caches,
        pack_snapshots: &pack_snapshots,
        #[cfg(test)]
        loose_probes: &loose_probes,
    };

    let required_ids: Vec<[u8; 48]> = required.iter().copied().collect();
    let use_parallel = required_ids.len() >= PARALLEL_OBJECT_THRESHOLD && worker_count > 1;

    if !use_parallel {
        for object_id in required_ids {
            let outcome = resolve_single_object(&ctx, object_id, files_seen, total_bytes);
            apply_outcome(
                outcome,
                budget,
                &mut files_seen,
                &mut total_bytes,
                &mut objects,
            )?;
        }
    } else if let Some((&first_id, rest_ids)) = required_ids.split_first() {
        // Warm up layout memoization on the first object before fanning out
        // across workers so each root performs at most one initial layout probe.
        let first_outcome = resolve_single_object(&ctx, first_id, files_seen, total_bytes);
        apply_outcome(
            first_outcome,
            budget,
            &mut files_seen,
            &mut total_bytes,
            &mut objects,
        )?;

        let chunk_size = worker_count.saturating_mul(4).max(16);
        for chunk in rest_ids.chunks(chunk_size) {
            parallel_chunks = parallel_chunks.saturating_add(1);
            let outcomes =
                resolve_chunk_parallel(&ctx, chunk, worker_count, files_seen, total_bytes);
            for outcome in outcomes {
                apply_outcome(
                    outcome,
                    budget,
                    &mut files_seen,
                    &mut total_bytes,
                    &mut objects,
                )?;
            }
        }
    }

    #[cfg(test)]
    let total_probes = loose_probes.load(Ordering::Relaxed);
    #[cfg(not(test))]
    let total_probes = 0;

    Ok((objects, total_probes, parallel_chunks))
}

#[cfg(test)]
pub(super) fn resolve_objects_from_roots_with_budget_and_stats(
    roots: &[PathBuf],
    required: &BTreeSet<[u8; 48]>,
    budget: ObjectRootBudget,
    worker_override: Option<usize>,
) -> Result<(ResolvedObjectMap, ObjectResolveStats), CliError> {
    let workers = worker_override
        .unwrap_or_else(default_worker_count)
        .clamp(1, MAX_OBJECT_VERIFY_WORKERS);
    let (objects, loose_probes, parallel_chunks) =
        resolve_objects_internal(roots, required, budget, workers)?;
    Ok((
        objects,
        ObjectResolveStats {
            loose_probes,
            parallel_chunks,
        },
    ))
}

pub(super) fn resolve_objects_from_roots_with_budget(
    roots: &[PathBuf],
    required: &BTreeSet<[u8; 48]>,
    budget: ObjectRootBudget,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, CliError> {
    let (objects, _, _) =
        resolve_objects_internal(roots, required, budget, default_worker_count())?;
    Ok(objects)
}

pub(crate) fn resolve_objects_from_roots(
    roots: &[PathBuf],
    required: &BTreeSet<[u8; 48]>,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, CliError> {
    resolve_objects_from_roots_with_budget(roots, required, ObjectRootBudget::default())
}
