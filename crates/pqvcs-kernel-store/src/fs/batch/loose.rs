//! Loose-file disk staging and non-Linux batch flushing for [`FsStoreBatch`].

use std::collections::HashSet;
use std::fs;
#[cfg(not(target_os = "linux"))]
use std::fs::File;
#[cfg(not(target_os = "linux"))]
use std::io;
use std::io::Write;
use std::path::PathBuf;
use std::sync::PoisonError;

#[cfg(not(target_os = "linux"))]
use super::super::batch_pack::publish_pack_writer;
#[cfg(debug_assertions)]
use super::super::stage_write_hook;
use super::super::{create_temp, record_missing_parents};
#[cfg(not(target_os = "linux"))]
use super::super::{publish_immutable_object, run_fs_sync_tasks, sync_dir, sync_dirs, FsSyncTask};
#[cfg(not(target_os = "linux"))]
use super::BATCH_CHUNK_SIZE;
#[cfg(target_os = "linux")]
use super::LINUX_SYNCFS_THRESHOLD;
use super::{FsStoreBatch, StagedWrite};
use crate::pack_cache::PackIndexSnapshot;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;

impl FsStoreBatch<'_> {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::fs) fn stage_loose_to_disk(
        &self,
        id: ObjectId,
        target: PathBuf,
        dir: PathBuf,
        dir_existed: bool,
        encoded: &[u8],
        force_loose: bool,
        snapshot_to_cache: Option<PackIndexSnapshot>,
    ) -> Result<(), KernelError> {
        let raw_len = u64::try_from(encoded.len()).unwrap_or(u64::MAX);
        let mut created_parents = HashSet::new();
        if !dir_existed {
            record_missing_parents(&dir, &mut created_parents)?;
            fs::create_dir_all(&dir)?;
        }

        let (temp, mut file) = create_temp(&dir)?;
        #[cfg(debug_assertions)]
        stage_write_hook::run();
        let disk_bytes = super::super::loose::encode_loose_bytes(encoded);
        if let Err(e) = file.write_all(&disk_bytes) {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Err(e.into());
        }

        let encoded_len = u64::try_from(disk_bytes.len()).unwrap_or(u64::MAX);
        #[cfg(target_os = "linux")]
        {
            let mut files_to_drop = Vec::new();
            let mut duplicate_temp: Option<PathBuf> = None;
            {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(pack_snapshot) = snapshot_to_cache
                    && state.pack_snapshot.is_none()
                {
                    state.pack_snapshot = Some(pack_snapshot);
                }
                state.missing_dirs.remove(&dir);
                state.known_dirs.insert(dir.clone());
                state.created_parents.extend(created_parents);
                if force_loose && let Some(removed) = state.mem_staged.remove(&id) {
                    let removed_len = u64::try_from(removed.len()).unwrap_or(u64::MAX);
                    state.mem_staged_bytes = state.mem_staged_bytes.saturating_sub(removed_len);
                    state.staged_raw_bytes = state.staged_raw_bytes.saturating_sub(removed_len);
                }
                if state.staged_paths.contains_key(&id) {
                    files_to_drop.push(file);
                    duplicate_temp = Some(temp);
                } else {
                    let next_len = state.staged.len().saturating_add(1);
                    let retained_file = if next_len < LINUX_SYNCFS_THRESHOLD {
                        Some(file)
                    } else {
                        files_to_drop.push(file);
                        if next_len == LINUX_SYNCFS_THRESHOLD {
                            for item in &mut state.staged {
                                if let Some(retained) = item.file.take() {
                                    files_to_drop.push(retained);
                                }
                            }
                        }
                        None
                    };
                    state.staged_paths.insert(id.clone(), temp.clone());
                    if !force_loose {
                        state.non_preserved_loose_count =
                            state.non_preserved_loose_count.saturating_add(1);
                        state.staged_raw_bytes = state.staged_raw_bytes.saturating_add(raw_len);
                    }
                    state.staged.push(StagedWrite {
                        id,
                        temp,
                        target,
                        dir,
                        len: encoded_len,
                        raw_len,
                        file: retained_file,
                        preserve_loose: force_loose,
                    });
                }
            }
            drop(files_to_drop);
            if let Some(dup) = duplicate_temp {
                let _ = fs::remove_file(&dup);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut duplicate: Option<(File, PathBuf)> = None;
            let should_flush = {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(pack_snapshot) = snapshot_to_cache
                    && state.pack_snapshot.is_none()
                {
                    state.pack_snapshot = Some(pack_snapshot);
                }
                state.missing_dirs.remove(&dir);
                state.known_dirs.insert(dir.clone());
                state.created_parents.extend(created_parents);
                if force_loose && let Some(removed) = state.mem_staged.remove(&id) {
                    let removed_len = u64::try_from(removed.len()).unwrap_or(u64::MAX);
                    state.mem_staged_bytes = state.mem_staged_bytes.saturating_sub(removed_len);
                    state.staged_raw_bytes = state.staged_raw_bytes.saturating_sub(removed_len);
                }
                if state.staged_paths.contains_key(&id) {
                    duplicate = Some((file, temp));
                    false
                } else {
                    state.staged_paths.insert(id.clone(), temp.clone());
                    if !force_loose {
                        state.non_preserved_loose_count =
                            state.non_preserved_loose_count.saturating_add(1);
                        state.staged_raw_bytes = state.staged_raw_bytes.saturating_add(raw_len);
                    }
                    state.staged.push(StagedWrite {
                        id,
                        temp,
                        target,
                        dir,
                        len: encoded_len,
                        raw_len,
                        file: Some(file),
                        preserve_loose: force_loose,
                    });
                    state.staged.len() >= BATCH_CHUNK_SIZE
                }
            };
            if let Some((dup_file, dup_temp)) = duplicate {
                drop(dup_file);
                let _ = fs::remove_file(&dup_temp);
            } else if should_flush {
                self.flush_staged()?;
            }
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn finish_non_linux(self) -> Result<(), KernelError> {
        let pack_writer = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.pack_writer.take()
        };
        publish_pack_writer(self.store, pack_writer)?;
        self.flush_staged()?;
        let (dirs, mut parents, published_count, published_bytes) = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            (
                state.touched_dirs.drain().collect::<Vec<_>>(),
                state.created_parents.drain().collect::<Vec<_>>(),
                state.published_loose_count,
                state.published_loose_bytes,
            )
        };

        sync_dirs(dirs)?;
        // Sync lazily created directory parents deepest-first so each new
        // subdirectory entry is durable in its parent after its own entries.
        parents.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
        for parent in &parents {
            sync_dir(parent)?;
        }
        self.store
            .record_loose_objects_added(published_count, published_bytes);
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn flush_staged(&self) -> io::Result<()> {
        let mut staged = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.staged.is_empty() {
                return Ok(());
            }
            state.non_preserved_loose_count = 0;
            std::mem::take(&mut state.staged)
        };

        let sync_tasks: Vec<FsSyncTask> = staged
            .iter_mut()
            .filter_map(|item| item.file.take().map(FsSyncTask::File))
            .collect();
        let sync_result = run_fs_sync_tasks(sync_tasks);

        if let Err(e) = sync_result {
            {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                for item in &staged {
                    if state.staged_paths.get(&item.id) == Some(&item.temp) {
                        state.staged_paths.remove(&item.id);
                    }
                }
            }
            for item in staged {
                drop(item.file);
                let _ = fs::remove_file(&item.temp);
            }
            return Err(e);
        }

        let mut touched_dirs = Vec::with_capacity(staged.len());
        let mut flushed_keys = Vec::with_capacity(staged.len());
        let mut published_count: u64 = 0;
        let mut published_bytes: u64 = 0;
        let mut iter = staged.into_iter();
        while let Some(item) = iter.next() {
            let StagedWrite {
                id,
                temp,
                target,
                dir,
                len,
                file,
                raw_len: _,
                preserve_loose: _,
            } = item;
            drop(file);
            if let Err(e) = publish_immutable_object(&temp, &target) {
                flushed_keys.push((id, temp));
                let mut remaining_files = Vec::new();
                for rest in iter {
                    flushed_keys.push((rest.id, rest.temp.clone()));
                    remaining_files.push((rest.file, rest.temp));
                }
                {
                    let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    state.touched_dirs.extend(touched_dirs);
                    state.published_loose_count =
                        state.published_loose_count.saturating_add(published_count);
                    state.published_loose_bytes =
                        state.published_loose_bytes.saturating_add(published_bytes);
                    for (flushed_id, flushed_temp) in &flushed_keys {
                        if state.staged_paths.get(flushed_id) == Some(flushed_temp) {
                            state.staged_paths.remove(flushed_id);
                        }
                    }
                }
                for (rest_file, rest_temp) in remaining_files {
                    drop(rest_file);
                    let _ = fs::remove_file(&rest_temp);
                }
                return Err(e);
            }
            published_count = published_count.saturating_add(1);
            published_bytes = published_bytes.saturating_add(len);
            flushed_keys.push((id, temp));
            touched_dirs.push(dir);
        }

        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.touched_dirs.extend(touched_dirs);
        state.published_loose_count = state.published_loose_count.saturating_add(published_count);
        state.published_loose_bytes = state.published_loose_bytes.saturating_add(published_bytes);
        for (flushed_id, flushed_temp) in &flushed_keys {
            if state.staged_paths.get(flushed_id) == Some(flushed_temp) {
                state.staged_paths.remove(flushed_id);
            }
        }
        Ok(())
    }
}
