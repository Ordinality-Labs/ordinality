//! Linux-specific sync and cleanup helpers for [`FsStoreBatch`](super::FsStoreBatch).

use std::collections::HashSet;
use std::fs::{self, File};
use std::io;
use std::path::PathBuf;

use super::batch::StagedWrite;
use super::{publish_immutable_object, run_fs_sync_tasks, sync_dir, sync_dirs, FsSyncTask};
#[cfg(debug_assertions)]
use super::{sync_data_hook, syncfs_hook};
use pqvcs_kernel::error::KernelError;

/// Loose objects already renamed into `.ord/objects` on Linux whose durability
/// barrier is deferred to a caller's immediately following coalesced
/// `syncfs(2)` (for example, `record_batch_coalesced_with_op_ids`).
///
/// If the caller's `syncfs(2)` succeeds, call [`mark_synced`](Self::mark_synced).
/// If `syncfs(2)` returns `ENOSYS` or `EPERM`, call
/// [`sync_targeted`](Self::sync_targeted) to flush each published file and
/// directory via targeted `sync_data` + `sync_dir`.
#[derive(Debug)]
#[must_use = "call mark_synced() after syncfs succeeds or sync_targeted() on ENOSYS/EPERM"]
pub struct PublishedLooseBatch {
    pub(super) published_targets: Vec<PathBuf>,
    pub(super) touched_dirs: HashSet<PathBuf>,
    pub(super) parents: Vec<PathBuf>,
}

impl PublishedLooseBatch {
    /// Marks this published batch as durable after a same-filesystem `syncfs(2)`.
    pub fn mark_synced(self) {}

    /// Flushes every published loose object file, touched shard directory, and
    /// lazily created parent directory via targeted `sync_data` + `sync_dir`.
    pub fn sync_targeted(self) -> Result<(), KernelError> {
        sync_published_targeted_linux(self.published_targets, self.touched_dirs, self.parents)
    }
}

pub(super) fn publish_staged_objects_linux(
    staged: Vec<StagedWrite>,
    touched_dirs: &mut HashSet<PathBuf>,
) -> Result<(Vec<PathBuf>, u64, u64), KernelError> {
    let mut published_targets = Vec::with_capacity(staged.len());
    let mut published_count: u64 = 0;
    let mut published_bytes: u64 = 0;
    let mut iter = staged.into_iter();
    while let Some(item) = iter.next() {
        let StagedWrite {
            id: _,
            temp,
            target,
            dir,
            len,
            file,
            preserve_loose: _,
        } = item;
        drop(file);
        if let Err(e) = publish_immutable_object(&temp, &target) {
            cleanup_staged(iter);
            return Err(e.into());
        }
        published_targets.push(target);
        published_count = published_count.saturating_add(1);
        published_bytes = published_bytes.saturating_add(len);
        touched_dirs.insert(dir);
    }
    Ok((published_targets, published_count, published_bytes))
}

pub(super) fn sync_published_targeted_linux(
    published_targets: Vec<PathBuf>,
    touched_dirs: HashSet<PathBuf>,
    mut parents: Vec<PathBuf>,
) -> Result<(), KernelError> {
    if !published_targets.is_empty() {
        let sync_tasks: Vec<FsSyncTask> = published_targets
            .into_iter()
            .map(FsSyncTask::TempPath)
            .collect();
        run_fs_sync_tasks(sync_tasks)?;
    }
    let dirs: Vec<PathBuf> = touched_dirs.into_iter().collect();
    sync_dirs(dirs)?;
    parents.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
    for parent in &parents {
        sync_dir(parent)?;
    }
    Ok(())
}

pub(super) fn finish_targeted_linux(
    mut staged: Vec<StagedWrite>,
    mut touched_dirs: HashSet<PathBuf>,
    mut parents: Vec<PathBuf>,
) -> Result<(u64, u64), KernelError> {
    // Phase 1: make all staged file payloads durable in parallel before
    // publishing any content-addressed entry via rename.
    let sync_tasks: Vec<FsSyncTask> = staged
        .iter_mut()
        .map(|item| match item.file.take() {
            Some(file) => FsSyncTask::File(file),
            None => FsSyncTask::TempPath(item.temp.clone()),
        })
        .collect();
    let sync_res = run_fs_sync_tasks(sync_tasks);
    if let Err(e) = sync_res {
        cleanup_staged(staged);
        return Err(e.into());
    }

    // Phase 2: publish all staged files, then sync each unique touched
    // shard directory in parallel and any newly created parent
    // directories deepest-first.
    let (_, published_count, published_bytes) =
        publish_staged_objects_linux(staged, &mut touched_dirs)?;
    let dirs: Vec<PathBuf> = touched_dirs.into_iter().collect();

    sync_dirs(dirs)?;
    parents.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
    for parent in &parents {
        sync_dir(parent)?;
    }
    Ok((published_count, published_bytes))
}

pub(super) fn is_syncfs_unsupported(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(code)
            if code == rustix::io::Errno::NOSYS.raw_os_error()
                || code == rustix::io::Errno::PERM.raw_os_error()
    )
}

pub(super) fn cleanup_staged(staged: impl IntoIterator<Item = StagedWrite>) {
    for item in staged {
        drop(item.file);
        let _ = fs::remove_file(&item.temp);
    }
}

pub(super) fn sync_staged_file(file: &File) -> io::Result<()> {
    #[cfg(debug_assertions)]
    sync_data_hook::before_call()?;
    file.sync_data()
}

pub(super) fn syncfs_dir(dir: &File) -> io::Result<()> {
    #[cfg(debug_assertions)]
    syncfs_hook::before_call()?;
    rustix::fs::syncfs(dir).map_err(io::Error::from)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn finish_two_phase_same_mount_linux<E, F1, F2>(
    store: &super::FsStore,
    pack_writer: Option<super::super::pack::StreamingPackWriter>,
    staged: Vec<StagedWrite>,
    mut touched_dirs: HashSet<PathBuf>,
    parents: Vec<PathBuf>,
    has_phase1_extra: bool,
    publish_objects_extra: F1,
    has_phase2_extra: bool,
    publish_marker_extra: F2,
) -> Result<bool, E>
where
    E: From<KernelError>,
    F1: FnOnce() -> Result<(), E>,
    F2: FnOnce() -> Result<(), E>,
{
    if pack_writer.is_none() && staged.is_empty() && !has_phase1_extra && !has_phase2_extra {
        return Ok(true);
    }

    if let Err(err) = super::batch_pack::publish_pack_writer(store, pack_writer) {
        cleanup_staged(staged);
        return Err(err.into());
    }
    if staged.is_empty() && !has_phase1_extra && !has_phase2_extra {
        return Ok(true);
    }

    let objects_path = store.root.join("objects");
    let sync_dir_handle = File::open(&objects_path).or_else(|_| File::open(&store.root));
    let objects_dir = match sync_dir_handle {
        Ok(dir) => dir,
        Err(e) => {
            cleanup_staged(staged);
            return Err(KernelError::from(e).into());
        }
    };

    // Phase 1: persist all staged object payloads and pre-staged marker
    // temp payloads before renaming any object or marker into place.
    match syncfs_dir(&objects_dir) {
        Ok(()) => {}
        Err(e) if is_syncfs_unsupported(&e) => {
            if !staged.is_empty() {
                let (published_count, published_bytes) =
                    finish_targeted_linux(staged, touched_dirs, parents)?;
                store.record_loose_objects_added(published_count, published_bytes);
            }
            return Ok(false);
        }
        Err(e) => {
            cleanup_staged(staged);
            return Err(KernelError::from(e).into());
        }
    }

    let (_, published_count, published_bytes) =
        publish_staged_objects_linux(staged, &mut touched_dirs)?;
    store.record_loose_objects_added(published_count, published_bytes);

    if has_phase1_extra {
        publish_objects_extra()?;
    }

    // Phase 2: persist all loose object directory entries and created
    // parent directories before publishing the recovery marker.
    if published_count > 0 || has_phase1_extra {
        match syncfs_dir(&objects_dir) {
            Ok(()) => {}
            Err(e) if is_syncfs_unsupported(&e) => {
                sync_published_targeted_linux(Vec::new(), touched_dirs, parents)?;
                return Ok(false);
            }
            Err(e) => return Err(KernelError::from(e).into()),
        }
    }

    if has_phase2_extra {
        publish_marker_extra()?;
    }
    Ok(true)
}

pub(super) fn finish_phase1_same_mount_linux<E, F>(
    store: &super::FsStore,
    pack_writer: Option<super::super::pack::StreamingPackWriter>,
    staged: Vec<StagedWrite>,
    touched_dirs: HashSet<PathBuf>,
    parents: Vec<PathBuf>,
    has_extra: bool,
    publish_extra: F,
) -> Result<bool, E>
where
    E: From<KernelError>,
    F: FnOnce() -> Result<(), E>,
{
    if pack_writer.is_none() && staged.is_empty() && !has_extra {
        return Ok(true);
    }

    if let Err(err) = super::batch_pack::publish_pack_writer(store, pack_writer) {
        cleanup_staged(staged);
        return Err(err.into());
    }
    if staged.is_empty() && !has_extra {
        return Ok(true);
    }

    let objects_path = store.root.join("objects");
    let sync_dir_handle = File::open(&objects_path).or_else(|_| File::open(&store.root));
    let objects_dir = match sync_dir_handle {
        Ok(dir) => dir,
        Err(e) => {
            cleanup_staged(staged);
            return Err(KernelError::from(e).into());
        }
    };

    // Phase 1: make all staged object payloads and any same-mount staged
    // temp files durable before renaming any entry into place.
    match syncfs_dir(&objects_dir) {
        Ok(()) => {}
        Err(e) if is_syncfs_unsupported(&e) => {
            if !staged.is_empty() {
                let (published_count, published_bytes) =
                    finish_targeted_linux(staged, touched_dirs, parents)?;
                store.record_loose_objects_added(published_count, published_bytes);
            }
            return Ok(false);
        }
        Err(e) => {
            cleanup_staged(staged);
            return Err(KernelError::from(e).into());
        }
    }

    let mut published_count: u64 = 0;
    let mut published_bytes: u64 = 0;
    let mut iter = staged.into_iter();
    while let Some(item) = iter.next() {
        let StagedWrite {
            id: _,
            temp,
            target,
            dir: _,
            len,
            file,
            preserve_loose: _,
        } = item;
        drop(file);
        if let Err(e) = publish_immutable_object(&temp, &target) {
            cleanup_staged(iter);
            return Err(KernelError::from(e).into());
        }
        published_count = published_count.saturating_add(1);
        published_bytes = published_bytes.saturating_add(len);
    }

    if has_extra {
        publish_extra()?;
    }
    store.record_loose_objects_added(published_count, published_bytes);
    Ok(true)
}
