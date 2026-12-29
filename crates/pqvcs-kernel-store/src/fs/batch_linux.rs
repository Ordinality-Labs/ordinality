//! Linux-specific sync and cleanup helpers for [`FsStoreBatch`](super::FsStoreBatch).

use std::collections::HashSet;
use std::fs::{self, File};
use std::io;
use std::path::PathBuf;

use super::super::pack::{FinalizedPack, StreamingPackWriter};
use super::batch::{StagedWrite, LINUX_SYNCFS_THRESHOLD};
use super::{
    publish_immutable_object, run_fs_sync_tasks, sync_dir, sync_dirs, FsStore, FsSyncTask,
};
#[cfg(debug_assertions)]
use super::{sync_data_hook, syncfs_hook};
use pqvcs_kernel::atomic_rename::AtomicPublishSyncMode;
use pqvcs_kernel::error::KernelError;

/// Loose objects (and any promoted packfile `.idx` file) already renamed into
/// `.ord/objects` on Linux whose durability barrier is deferred to a caller's
/// immediately following coalesced `syncfs(2)` (for example,
/// `record_batch_coalesced_with_op_ids`).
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

    /// Flushes every published file (loose objects and any deferred `.idx`),
    /// touched directory (loose shard directories and `packs_dir`), and lazily
    /// created parent directory via targeted `sync_data` + `sync_dir`.
    pub fn sync_targeted(self) -> Result<(), KernelError> {
        sync_published_targeted_linux(self.published_targets, self.touched_dirs, self.parents)
    }
}

/// Makes a finalized `.pack` file, its `packs_dir` directory entry, and any
/// newly created ancestor directories of `packs_dir` durable via targeted
/// `sync_data` + `sync_dir` before `.idx` publication.
fn sync_finalized_pack_targeted(
    finalized: &FinalizedPack,
    parents: &[PathBuf],
) -> Result<(), KernelError> {
    let pack_file = File::open(finalized.pack_path())?;
    sync_staged_file(&pack_file)?;
    drop(pack_file);
    sync_dir(finalized.packs_dir())?;
    let mut pack_parents: Vec<&PathBuf> = parents
        .iter()
        .filter(|p| finalized.packs_dir().starts_with(p.as_path()))
        .collect();
    pack_parents.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
    for parent in pack_parents {
        sync_dir(parent)?;
    }
    Ok(())
}

fn finalize_pack_for_linux(
    pack_writer: Option<StreamingPackWriter>,
    staged: &mut Vec<StagedWrite>,
) -> Result<Option<FinalizedPack>, KernelError> {
    let Some(pw) = pack_writer else {
        return Ok(None);
    };
    match pw.finalize_and_rename_pack(false) {
        Ok(finalized) => Ok(finalized),
        Err(err) => {
            cleanup_staged(std::mem::take(staged));
            Err(err)
        }
    }
}

/// Completes [`FsStoreBatch::finish`] on Linux.
pub(super) fn finish_linux(
    store: &FsStore,
    pack_writer: Option<StreamingPackWriter>,
    mut staged: Vec<StagedWrite>,
    mut touched_dirs: HashSet<PathBuf>,
    parents: Vec<PathBuf>,
) -> Result<(), KernelError> {
    if let Some(finalized) = finalize_pack_for_linux(pack_writer, &mut staged)? {
        return finish_promoted_pack_linux(store, finalized, staged, touched_dirs, parents);
    }
    if staged.is_empty() {
        return Ok(());
    }

    if staged.len() < LINUX_SYNCFS_THRESHOLD {
        let (published_count, published_bytes) =
            finish_targeted_linux(staged, touched_dirs, parents)?;
        store.record_loose_objects_added(published_count, published_bytes);
        return Ok(());
    }

    let objects_dir = match File::open(store.root.join("objects")) {
        Ok(dir) => dir,
        Err(e) => {
            cleanup_staged(staged);
            return Err(e.into());
        }
    };

    // Publish all staged files and flush their payloads, directory entries,
    // and lazily created parent directories in a single syncfs barrier.
    let (published_targets, published_count, published_bytes) =
        publish_staged_objects_linux(staged, &mut touched_dirs)?;

    match syncfs_dir(&objects_dir) {
        Ok(()) => {
            store.record_loose_objects_added(published_count, published_bytes);
            Ok(())
        }
        Err(e) if is_syncfs_unsupported(&e) => {
            sync_published_targeted_linux(published_targets, touched_dirs, parents)?;
            store.record_loose_objects_added(published_count, published_bytes);
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Completes [`FsStoreBatch::publish_without_sync`] on Linux.
pub(super) fn publish_without_sync_linux(
    store: &FsStore,
    pack_writer: Option<StreamingPackWriter>,
    mut staged: Vec<StagedWrite>,
    mut touched_dirs: HashSet<PathBuf>,
    parents: Vec<PathBuf>,
) -> Result<PublishedLooseBatch, KernelError> {
    if let Some(finalized) = finalize_pack_for_linux(pack_writer, &mut staged)? {
        return publish_promoted_pack_without_sync_linux(
            store,
            finalized,
            staged,
            touched_dirs,
            parents,
        );
    }
    if staged.is_empty() {
        return Ok(PublishedLooseBatch {
            published_targets: Vec::new(),
            touched_dirs,
            parents,
        });
    }
    let (published_targets, published_count, published_bytes) =
        publish_staged_objects_linux(staged, &mut touched_dirs)?;
    store.record_loose_objects_added(published_count, published_bytes);
    Ok(PublishedLooseBatch {
        published_targets,
        touched_dirs,
        parents,
    })
}

/// Completes [`FsStoreBatch::finish_without_sync`] on Linux.
pub(super) fn finish_without_sync_linux(
    store: &FsStore,
    pack_writer: Option<StreamingPackWriter>,
    mut staged: Vec<StagedWrite>,
) -> Result<(), KernelError> {
    if let Some(finalized) = finalize_pack_for_linux(pack_writer, &mut staged)? {
        if let Err(err) = finalized.publish_index(AtomicPublishSyncMode::None, false) {
            cleanup_staged(staged);
            return Err(err);
        }
        store.notify_pack_published();
    }
    if staged.is_empty() {
        return Ok(());
    }
    let mut unused_dirs = HashSet::new();
    let (_, published_count, published_bytes) =
        publish_staged_objects_linux(staged, &mut unused_dirs)?;
    store.record_loose_objects_added(published_count, published_bytes);
    Ok(())
}

/// Completes [`FsStoreBatch::finish_with_same_mount_publish`] on Linux.
pub(super) fn finish_with_same_mount_publish_linux<E, F>(
    store: &FsStore,
    pack_writer: Option<StreamingPackWriter>,
    mut staged: Vec<StagedWrite>,
    mut touched_dirs: HashSet<PathBuf>,
    parents: Vec<PathBuf>,
    has_extra: bool,
    publish_extra: F,
) -> Result<bool, E>
where
    E: From<KernelError>,
    F: FnOnce() -> Result<(), E>,
{
    if let Some(finalized) = finalize_pack_for_linux(pack_writer, &mut staged)? {
        return finish_promoted_pack_same_mount_linux(
            store,
            finalized,
            staged,
            touched_dirs,
            parents,
            has_extra,
            publish_extra,
        );
    }
    if staged.is_empty() && !has_extra {
        return Ok(true);
    }

    if staged.len() < LINUX_SYNCFS_THRESHOLD {
        if !staged.is_empty() {
            let (published_count, published_bytes) =
                finish_targeted_linux(staged, touched_dirs, parents)?;
            store.record_loose_objects_added(published_count, published_bytes);
        }
        return Ok(false);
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

    // Publish all staged native objects and external same-mount items,
    // then issue one syncfs barrier to make all payloads, directory
    // entries, and created parent directories durable together.
    let (published_targets, published_count, published_bytes) =
        publish_staged_objects_linux(staged, &mut touched_dirs)?;

    if has_extra {
        publish_extra()?;
    }

    match syncfs_dir(&objects_dir) {
        Ok(()) => {
            store.record_loose_objects_added(published_count, published_bytes);
            Ok(true)
        }
        Err(e) if is_syncfs_unsupported(&e) => {
            sync_published_targeted_linux(published_targets, touched_dirs, parents)?;
            store.record_loose_objects_added(published_count, published_bytes);
            Ok(false)
        }
        Err(e) => Err(KernelError::from(e).into()),
    }
}

/// Finishes a promoted packfile batch on Linux using two coalesced `syncfs(2)`
/// barriers (Phase 1 for `.pack` + staged loose payloads, Phase 2 for `.idx` +
/// loose renames), falling back cleanly to targeted `.pack`-before-`.idx` sync
/// on `ENOSYS`/`EPERM`.
fn finish_promoted_pack_linux(
    store: &FsStore,
    finalized: FinalizedPack,
    staged: Vec<StagedWrite>,
    mut touched_dirs: HashSet<PathBuf>,
    parents: Vec<PathBuf>,
) -> Result<(), KernelError> {
    let objects_dir = match File::open(store.root.join("objects")) {
        Ok(dir) => dir,
        Err(e) => {
            cleanup_staged(staged);
            return Err(e.into());
        }
    };

    // Phase 1: make `.pack` data/entry, created parent dirs, and any staged
    // loose payloads durable before renaming `.idx` into place.
    match syncfs_dir(&objects_dir) {
        Ok(()) => {
            let idx_path = finalized.idx_path().to_path_buf();
            let packs_dir = finalized.packs_dir().to_path_buf();
            if let Err(err) = finalized.publish_index(AtomicPublishSyncMode::None, false) {
                cleanup_staged(staged);
                return Err(err);
            }
            store.notify_pack_published();

            let (mut published_targets, published_count, published_bytes) = if staged.is_empty() {
                (Vec::new(), 0, 0)
            } else {
                publish_staged_objects_linux(staged, &mut touched_dirs)?
            };

            // Phase 2: make `.idx`, loose renames, and directory entries durable.
            match syncfs_dir(&objects_dir) {
                Ok(()) => {
                    if published_count > 0 {
                        store.record_loose_objects_added(published_count, published_bytes);
                    }
                    Ok(())
                }
                Err(e) if is_syncfs_unsupported(&e) => {
                    published_targets.push(idx_path);
                    touched_dirs.insert(packs_dir);
                    sync_published_targeted_linux(published_targets, touched_dirs, parents)?;
                    if published_count > 0 {
                        store.record_loose_objects_added(published_count, published_bytes);
                    }
                    Ok(())
                }
                Err(e) => Err(e.into()),
            }
        }
        Err(e) if is_syncfs_unsupported(&e) => {
            if let Err(err) = sync_finalized_pack_targeted(&finalized, &parents) {
                cleanup_staged(staged);
                return Err(err);
            }
            if let Err(err) = finalized.publish_index(AtomicPublishSyncMode::SyncData, true) {
                cleanup_staged(staged);
                return Err(err);
            }
            store.notify_pack_published();
            if !staged.is_empty() {
                let (published_count, published_bytes) =
                    finish_targeted_linux(staged, touched_dirs, parents)?;
                store.record_loose_objects_added(published_count, published_bytes);
            }
            Ok(())
        }
        Err(e) => {
            cleanup_staged(staged);
            Err(e.into())
        }
    }
}

/// Runs Phase 1 `syncfs(2)` for a promoted packfile batch, renames `.idx`
/// without sync alongside any staged loose objects, and records `.idx` and
/// `packs_dir` in [`PublishedLooseBatch`] so the caller's Phase 2 `syncfs(2)`
/// (or `sync_targeted()` fallback) completes durability.
fn publish_promoted_pack_without_sync_linux(
    store: &FsStore,
    finalized: FinalizedPack,
    staged: Vec<StagedWrite>,
    mut touched_dirs: HashSet<PathBuf>,
    parents: Vec<PathBuf>,
) -> Result<PublishedLooseBatch, KernelError> {
    let objects_dir = match File::open(store.root.join("objects")) {
        Ok(dir) => dir,
        Err(e) => {
            cleanup_staged(staged);
            return Err(e.into());
        }
    };

    // Phase 1: `.pack` must be durable before `.idx` is renamed into place.
    let deferred_idx = match syncfs_dir(&objects_dir) {
        Ok(()) => {
            let idx_path = finalized.idx_path().to_path_buf();
            let packs_dir = finalized.packs_dir().to_path_buf();
            if let Err(err) = finalized.publish_index(AtomicPublishSyncMode::None, false) {
                cleanup_staged(staged);
                return Err(err);
            }
            store.notify_pack_published();
            Some((idx_path, packs_dir))
        }
        Err(e) if is_syncfs_unsupported(&e) => {
            if let Err(err) = sync_finalized_pack_targeted(&finalized, &parents) {
                cleanup_staged(staged);
                return Err(err);
            }
            if let Err(err) = finalized.publish_index(AtomicPublishSyncMode::SyncData, true) {
                cleanup_staged(staged);
                return Err(err);
            }
            store.notify_pack_published();
            None
        }
        Err(e) => {
            cleanup_staged(staged);
            return Err(e.into());
        }
    };

    let (mut published_targets, published_count, published_bytes) = if staged.is_empty() {
        (Vec::new(), 0, 0)
    } else {
        publish_staged_objects_linux(staged, &mut touched_dirs)?
    };
    if published_count > 0 {
        store.record_loose_objects_added(published_count, published_bytes);
    }
    if let Some((idx_path, packs_dir)) = deferred_idx {
        published_targets.push(idx_path);
        touched_dirs.insert(packs_dir);
    }
    Ok(PublishedLooseBatch {
        published_targets,
        touched_dirs,
        parents,
    })
}

/// Finishes a promoted packfile batch together with `publish_extra` using two
/// coalesced `syncfs(2)` barriers on Linux, falling back cleanly on
/// `ENOSYS`/`EPERM`.
fn finish_promoted_pack_same_mount_linux<E, F>(
    store: &FsStore,
    finalized: FinalizedPack,
    staged: Vec<StagedWrite>,
    mut touched_dirs: HashSet<PathBuf>,
    parents: Vec<PathBuf>,
    has_extra: bool,
    publish_extra: F,
) -> Result<bool, E>
where
    E: From<KernelError>,
    F: FnOnce() -> Result<(), E>,
{
    let objects_path = store.root.join("objects");
    let sync_dir_handle = File::open(&objects_path).or_else(|_| File::open(&store.root));
    let objects_dir = match sync_dir_handle {
        Ok(dir) => dir,
        Err(e) => {
            cleanup_staged(staged);
            return Err(KernelError::from(e).into());
        }
    };

    // Phase 1: flush `.pack`, created parent dirs, staged loose payloads, and
    // any caller same-mount staged files before publishing `.idx`.
    match syncfs_dir(&objects_dir) {
        Ok(()) => {
            let idx_path = finalized.idx_path().to_path_buf();
            let packs_dir = finalized.packs_dir().to_path_buf();
            if let Err(err) = finalized.publish_index(AtomicPublishSyncMode::None, false) {
                cleanup_staged(staged);
                return Err(err.into());
            }
            store.notify_pack_published();

            let (mut published_targets, published_count, published_bytes) = if staged.is_empty() {
                (Vec::new(), 0, 0)
            } else {
                publish_staged_objects_linux(staged, &mut touched_dirs)?
            };

            if has_extra {
                publish_extra()?;
            }

            // Phase 2: flush `.idx`, loose renames, and external markers.
            match syncfs_dir(&objects_dir) {
                Ok(()) => {
                    if published_count > 0 {
                        store.record_loose_objects_added(published_count, published_bytes);
                    }
                    Ok(true)
                }
                Err(e) if is_syncfs_unsupported(&e) => {
                    published_targets.push(idx_path);
                    touched_dirs.insert(packs_dir);
                    sync_published_targeted_linux(published_targets, touched_dirs, parents)?;
                    if published_count > 0 {
                        store.record_loose_objects_added(published_count, published_bytes);
                    }
                    Ok(false)
                }
                Err(e) => Err(KernelError::from(e).into()),
            }
        }
        Err(e) if is_syncfs_unsupported(&e) => {
            if let Err(err) = sync_finalized_pack_targeted(&finalized, &parents) {
                cleanup_staged(staged);
                return Err(err.into());
            }
            if let Err(err) = finalized.publish_index(AtomicPublishSyncMode::SyncData, true) {
                cleanup_staged(staged);
                return Err(err.into());
            }
            store.notify_pack_published();
            if !staged.is_empty() {
                let (published_count, published_bytes) =
                    finish_targeted_linux(staged, touched_dirs, parents)?;
                store.record_loose_objects_added(published_count, published_bytes);
            }
            if has_extra {
                publish_extra()?;
            }
            Ok(false)
        }
        Err(e) => {
            cleanup_staged(staged);
            Err(KernelError::from(e).into())
        }
    }
}

/// Runs Phase 1 `syncfs(2)` for a batch (with optional finalized `.pack`),
/// publishes `.idx` without sync alongside loose renames and `publish_extra`,
/// and defers Phase 2 durability to the caller's subsequent `syncfs(2)`.
pub(super) fn finish_phase1_with_pack_linux<E, F>(
    store: &FsStore,
    finalized: Option<FinalizedPack>,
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
    let objects_path = store.root.join("objects");
    let sync_dir_handle = File::open(&objects_path).or_else(|_| File::open(&store.root));
    let objects_dir = match sync_dir_handle {
        Ok(dir) => dir,
        Err(e) => {
            cleanup_staged(staged);
            return Err(KernelError::from(e).into());
        }
    };

    // Phase 1: make `.pack`, staged loose payloads, and any same-mount staged
    // temp files durable before renaming `.idx`, loose objects, or extra markers.
    match syncfs_dir(&objects_dir) {
        Ok(()) => {}
        Err(e) if is_syncfs_unsupported(&e) => {
            if let Some(finalized) = finalized {
                if let Err(err) = sync_finalized_pack_targeted(&finalized, &parents) {
                    cleanup_staged(staged);
                    return Err(err.into());
                }
                if let Err(err) = finalized.publish_index(AtomicPublishSyncMode::SyncData, true) {
                    cleanup_staged(staged);
                    return Err(err.into());
                }
                store.notify_pack_published();
            }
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

    if let Some(finalized) = finalized {
        if let Err(err) = finalized.publish_index(AtomicPublishSyncMode::None, false) {
            cleanup_staged(staged);
            return Err(err.into());
        }
        store.notify_pack_published();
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
    if published_count > 0 {
        store.record_loose_objects_added(published_count, published_bytes);
    }
    Ok(true)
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
    store: &FsStore,
    pack_writer: Option<StreamingPackWriter>,
    mut staged: Vec<StagedWrite>,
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

    let finalized = finalize_pack_for_linux(pack_writer, &mut staged)?;
    if finalized.is_none() && staged.is_empty() && !has_phase1_extra && !has_phase2_extra {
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

    // Phase 1: persist `.pack`, all staged object payloads, and pre-staged
    // marker temp payloads before renaming `.idx`, any object, or any marker.
    match syncfs_dir(&objects_dir) {
        Ok(()) => {}
        Err(e) if is_syncfs_unsupported(&e) => {
            if let Some(finalized) = finalized {
                if let Err(err) = sync_finalized_pack_targeted(&finalized, &parents) {
                    cleanup_staged(staged);
                    return Err(err.into());
                }
                if let Err(err) = finalized.publish_index(AtomicPublishSyncMode::SyncData, true) {
                    cleanup_staged(staged);
                    return Err(err.into());
                }
                store.notify_pack_published();
            }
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

    let deferred_idx = if let Some(finalized) = finalized {
        let idx_path = finalized.idx_path().to_path_buf();
        let packs_dir = finalized.packs_dir().to_path_buf();
        if let Err(err) = finalized.publish_index(AtomicPublishSyncMode::None, false) {
            cleanup_staged(staged);
            return Err(err.into());
        }
        store.notify_pack_published();
        Some((idx_path, packs_dir))
    } else {
        None
    };

    let (_, published_count, published_bytes) = if staged.is_empty() {
        (Vec::new(), 0, 0)
    } else {
        publish_staged_objects_linux(staged, &mut touched_dirs)?
    };
    if published_count > 0 {
        store.record_loose_objects_added(published_count, published_bytes);
    }

    if has_phase1_extra {
        publish_objects_extra()?;
    }

    // Phase 2: persist `.idx`, all loose object directory entries, and created
    // parent directories before publishing the recovery marker.
    if deferred_idx.is_some() || published_count > 0 || has_phase1_extra {
        match syncfs_dir(&objects_dir) {
            Ok(()) => {}
            Err(e) if is_syncfs_unsupported(&e) => {
                let mut published_targets = Vec::new();
                if let Some((idx_path, packs_dir)) = deferred_idx {
                    published_targets.push(idx_path);
                    touched_dirs.insert(packs_dir);
                }
                sync_published_targeted_linux(published_targets, touched_dirs, parents)?;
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
