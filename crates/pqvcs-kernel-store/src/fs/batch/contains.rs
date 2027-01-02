//! Parallel batched existence probing for [`FsStoreBatch`].

use std::io;
use std::path::PathBuf;
use std::sync::PoisonError;

use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::{try_map_parallel, ObjectStore};

use super::FsStoreBatch;

#[derive(Clone, Copy)]
enum DirStatus {
    Known,
    Missing,
    Unknown,
}

struct UnresolvedProbe<'a> {
    idx: usize,
    id: &'a ObjectId,
    /// Precomputed `(target, dir)` when shard directory caches were consulted
    /// under the state lock; `None` when both `known_dirs` and `missing_dirs`
    /// were empty so path formatting runs in parallel outside the lock.
    paths: Option<(PathBuf, PathBuf)>,
    dir_status: DirStatus,
}

struct ProbeOutcome {
    idx: usize,
    found: bool,
    discovered_dir: Option<(PathBuf, bool)>,
}

impl FsStoreBatch<'_> {
    pub(super) fn contains_batch_impl(&self, ids: &[&ObjectId]) -> Result<Vec<bool>, KernelError> {
        match ids {
            [] => return Ok(Vec::new()),
            [single] => return Ok(vec![self.contains(single)?]),
            _ => {}
        }

        let mut results = vec![false; ids.len()];
        let mut unresolved: Vec<UnresolvedProbe<'_>> = Vec::new();

        // Phase 1: Single lock pass to check staged/in-flight state and read
        // cached pack snapshot + shard directory caches.
        let cached_snapshot = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let has_dir_cache = !state.known_dirs.is_empty() || !state.missing_dirs.is_empty();
            for (idx, &id) in ids.iter().enumerate() {
                if state.contains_staged_or_packed(id) {
                    if let Some(slot) = results.get_mut(idx) {
                        *slot = true;
                    }
                    continue;
                }
                if has_dir_cache {
                    let target = self.store.object_path(id);
                    let dir = target
                        .parent()
                        .ok_or_else(|| io::Error::other("object path has no parent directory"))?
                        .to_path_buf();
                    let dir_status = if state.known_dirs.contains(&dir) {
                        DirStatus::Known
                    } else if state.missing_dirs.contains(&dir) {
                        DirStatus::Missing
                    } else {
                        DirStatus::Unknown
                    };
                    unresolved.push(UnresolvedProbe {
                        idx,
                        id,
                        paths: Some((target, dir)),
                        dir_status,
                    });
                } else {
                    unresolved.push(UnresolvedProbe {
                        idx,
                        id,
                        paths: None,
                        dir_status: DirStatus::Unknown,
                    });
                }
            }
            state.pack_snapshot.clone()
        };

        if unresolved.is_empty() {
            return Ok(results);
        }

        // Phase 2: Lock-free parallel probing across pack snapshot and loose paths.
        let (pack_snapshot, loaded_snapshot) = match cached_snapshot {
            Some(snapshot) => (snapshot, false),
            None => (self.store.pack_index_snapshot()?, true),
        };

        let outcomes = try_map_parallel(&unresolved, |item| {
            if pack_snapshot.contains(item.id)? {
                return Ok(ProbeOutcome {
                    idx: item.idx,
                    found: true,
                    discovered_dir: None,
                });
            }
            match item.dir_status {
                DirStatus::Missing => Ok(ProbeOutcome {
                    idx: item.idx,
                    found: false,
                    discovered_dir: None,
                }),
                DirStatus::Known => {
                    let found = match &item.paths {
                        Some((target, _)) => self.store.loose_path_exists(target)?,
                        None => self
                            .store
                            .loose_path_exists(&self.store.object_path(item.id))?,
                    };
                    Ok(ProbeOutcome {
                        idx: item.idx,
                        found,
                        discovered_dir: None,
                    })
                }
                DirStatus::Unknown => {
                    let (target, dir) = match &item.paths {
                        Some((target, dir)) => (target.clone(), dir.clone()),
                        None => {
                            let target = self.store.object_path(item.id);
                            let dir = target
                                .parent()
                                .ok_or_else(|| {
                                    io::Error::other("object path has no parent directory")
                                })?
                                .to_path_buf();
                            (target, dir)
                        }
                    };
                    let existed = dir.try_exists()?;
                    let found = if existed {
                        self.store.loose_path_exists(&target)?
                    } else {
                        false
                    };
                    Ok(ProbeOutcome {
                        idx: item.idx,
                        found,
                        discovered_dir: Some((dir, existed)),
                    })
                }
            }
        })?;

        // Phase 3: Merge results and update directory + pack snapshot caches under one lock pass.
        let mut has_discovered_dir = false;
        for outcome in &outcomes {
            if outcome.found
                && let Some(slot) = results.get_mut(outcome.idx)
            {
                *slot = true;
            }
            if outcome.discovered_dir.is_some() {
                has_discovered_dir = true;
            }
        }

        if loaded_snapshot || has_discovered_dir {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if loaded_snapshot && state.pack_snapshot.is_none() {
                state.pack_snapshot = Some(pack_snapshot);
            }
            for outcome in outcomes {
                if let Some((dir, existed)) = outcome.discovered_dir {
                    if existed {
                        state.missing_dirs.remove(&dir);
                        state.known_dirs.insert(dir);
                    } else if !state.known_dirs.contains(&dir) {
                        state.missing_dirs.insert(dir);
                    }
                }
            }
        }

        Ok(results)
    }
}
