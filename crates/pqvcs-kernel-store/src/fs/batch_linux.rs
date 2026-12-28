//! Linux-specific publish, sync, and cleanup helpers for [`FsStoreBatch`](super::FsStoreBatch).

use std::collections::HashSet;
use std::fs::{self, File};
use std::io;
use std::path::PathBuf;
use std::sync::PoisonError;

use super::super::pack::StreamingPackWriter;
use super::batch::{FsStoreBatch, StagedWrite, LINUX_SYNCFS_THRESHOLD};
use super::batch_pack::publish_pack_writer;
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

impl<'a> FsStoreBatch<'a> {
    /// Returns `true` when the number of staged objects is strictly below
    /// [`LINUX_SYNCFS_THRESHOLD`], so [`finish`](Self::finish) will use
    /// targeted per-file `sync_data` and `sync_dir` instead of `syncfs(2)`.
    pub fn below_syncfs_threshold(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.staged.len() < LINUX_SYNCFS_THRESHOLD
    }

    /// Publishes staged objects without per-file or per-directory durability
    /// barriers, for callers (such as `ord init` staging) that flush the
    /// entire staging directory in one pass before publishing via atomic
    /// rename.
    #[doc(hidden)]
    pub fn finish_without_sync(self) -> Result<(), KernelError> {
        let (pack_writer, staged, _, _) = self.take_staged_linux();
        if let Err(err) = publish_pack_writer(self.store, pack_writer) {
            cleanup_staged(staged);
            return Err(err);
        }
        if staged.is_empty() {
            return Ok(());
        }
        let (published_count, published_bytes) = publish_staged_writes(staged, None, None)?;
        self.store
            .record_loose_objects_added(published_count, published_bytes);
        Ok(())
    }

    fn take_staged_linux(
        &self,
    ) -> (
        Option<StreamingPackWriter>,
        Vec<StagedWrite>,
        HashSet<PathBuf>,
        Vec<PathBuf>,
    ) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let pack_writer = state.pack_writer.take();
        if pack_writer.is_none() && state.staged.is_empty() {
            return (None, Vec::new(), HashSet::new(), Vec::new());
        }
        state.staged_paths.clear();
        (
            pack_writer,
            std::mem::take(&mut state.staged),
            std::mem::take(&mut state.touched_dirs),
            state.created_parents.drain().collect::<Vec<_>>(),
        )
    }

    /// Flushes any remaining staged objects and makes all renamed entries and
    /// lazily created parent directories durable.
    ///
    /// Call this before appending the commit-point operation that references
    /// the stored objects.
    pub fn finish(self) -> Result<(), KernelError> {
        let (pack_writer, staged, mut touched_dirs, parents) = self.take_staged_linux();
        if pack_writer.is_none() && staged.is_empty() {
            return Ok(());
        }

        if let Err(err) = publish_pack_writer(self.store, pack_writer) {
            cleanup_staged(staged);
            return Err(err);
        }
        if staged.is_empty() {
            return Ok(());
        }

        if staged.len() < LINUX_SYNCFS_THRESHOLD {
            let (published_count, published_bytes) =
                finish_targeted_linux(staged, touched_dirs, parents)?;
            self.store
                .record_loose_objects_added(published_count, published_bytes);
            return Ok(());
        }

        let objects_dir = match File::open(self.store.root.join("objects")) {
            Ok(dir) => dir,
            Err(e) => {
                cleanup_staged(staged);
                return Err(e.into());
            }
        };

        // Publish all staged files and flush their payloads, directory entries,
        // and lazily created parent directories in a single syncfs barrier.
        let mut published_targets = Vec::with_capacity(staged.len());
        let (published_count, published_bytes) = publish_staged_writes(
            staged,
            Some(&mut published_targets),
            Some(&mut touched_dirs),
        )?;

        match syncfs_dir(&objects_dir) {
            Ok(()) => {
                self.store
                    .record_loose_objects_added(published_count, published_bytes);
                Ok(())
            }
            Err(e) if is_syncfs_unsupported(&e) => {
                sync_published_targeted_linux(published_targets, touched_dirs, parents)?;
                self.store
                    .record_loose_objects_added(published_count, published_bytes);
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Renames all staged loose objects into `.ord/objects` on Linux without
    /// issuing any `syncfs(2)`, `sync_data`, or `sync_dir` barrier, deferring
    /// durability to the caller's immediately following same-filesystem
    /// `syncfs(2)` (for example, `record_batch_coalesced_with_op_ids`).
    ///
    /// Call [`PublishedLooseBatch::mark_synced`] if that `syncfs(2)` succeeds,
    /// or [`PublishedLooseBatch::sync_targeted`] if it returns `ENOSYS`/`EPERM`.
    pub fn publish_without_sync(self) -> Result<PublishedLooseBatch, KernelError> {
        let (pack_writer, staged, mut touched_dirs, parents) = self.take_staged_linux();
        if let Err(err) = publish_pack_writer(self.store, pack_writer) {
            cleanup_staged(staged);
            return Err(err);
        }
        if staged.is_empty() {
            return Ok(PublishedLooseBatch {
                published_targets: Vec::new(),
                touched_dirs,
                parents,
            });
        }
        let mut published_targets = Vec::with_capacity(staged.len());
        let (published_count, published_bytes) = publish_staged_writes(
            staged,
            Some(&mut published_targets),
            Some(&mut touched_dirs),
        )?;
        self.store
            .record_loose_objects_added(published_count, published_bytes);
        Ok(PublishedLooseBatch {
            published_targets,
            touched_dirs,
            parents,
        })
    }

    /// Flushes this batch together with an external same-filesystem staging
    /// publisher (such as Git loose objects on the same mount) using a single
    /// `syncfs(2)` barrier on Linux when this batch reaches
    /// [`LINUX_SYNCFS_THRESHOLD`].
    ///
    /// Returns `Ok(true)` if both this batch and `publish_extra` were flushed
    /// via `syncfs(2)` (or both were empty), or `Ok(false)` if this batch is
    /// below [`LINUX_SYNCFS_THRESHOLD`] (in which case `publish_extra` was not
    /// called and only this batch was flushed via targeted `sync_data` +
    /// `sync_dir`) or `syncfs(2)` is unsupported (`ENOSYS`/`EPERM`, in which
    /// case `publish_extra` has already run and this batch's published objects
    /// and directories have been flushed via targeted `sync_data` + `sync_dir`
    /// and the caller must flush its own published items independently).
    pub fn finish_with_same_mount_publish<E, F>(
        self,
        has_extra: bool,
        publish_extra: F,
    ) -> Result<bool, E>
    where
        E: From<KernelError>,
        F: FnOnce() -> Result<(), E>,
    {
        let (pack_writer, staged, mut touched_dirs, parents) = self.take_staged_linux();
        if pack_writer.is_none() && staged.is_empty() && !has_extra {
            return Ok(true);
        }

        if let Err(err) = publish_pack_writer(self.store, pack_writer) {
            cleanup_staged(staged);
            return Err(err.into());
        }
        if staged.is_empty() && !has_extra {
            return Ok(true);
        }

        if staged.len() < LINUX_SYNCFS_THRESHOLD {
            if !staged.is_empty() {
                let (published_count, published_bytes) =
                    finish_targeted_linux(staged, touched_dirs, parents)?;
                self.store
                    .record_loose_objects_added(published_count, published_bytes);
            }
            return Ok(false);
        }

        let objects_path = self.store.root.join("objects");
        let sync_dir_handle = File::open(&objects_path).or_else(|_| File::open(&self.store.root));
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
        let mut published_targets = Vec::with_capacity(staged.len());
        let (published_count, published_bytes) = publish_staged_writes(
            staged,
            Some(&mut published_targets),
            Some(&mut touched_dirs),
        )?;

        if has_extra {
            publish_extra()?;
        }

        match syncfs_dir(&objects_dir) {
            Ok(()) => {
                self.store
                    .record_loose_objects_added(published_count, published_bytes);
                Ok(true)
            }
            Err(e) if is_syncfs_unsupported(&e) => {
                sync_published_targeted_linux(published_targets, touched_dirs, parents)?;
                self.store
                    .record_loose_objects_added(published_count, published_bytes);
                Ok(false)
            }
            Err(e) => Err(KernelError::from(e).into()),
        }
    }

    /// Runs Phase 1 `syncfs(2)` on Linux, publishes all staged objects and
    /// calls `publish_extra` (such as renaming a same-mount marker), and
    /// defers the Phase 2 directory-entry barrier to the caller's immediately
    /// following coalesced `syncfs(2)` (e.g. `record_batch_coalesced`).
    ///
    /// Returns `Ok(true)` if Phase 1 `syncfs(2)` succeeded and both staged
    /// objects and `publish_extra` were published, or `Ok(false)` if
    /// `syncfs(2)` returned `ENOSYS`/`EPERM` (in which case staged objects
    /// were flushed via targeted `sync_data` + `sync_dir` and `publish_extra`
    /// was not called).
    pub fn finish_phase1_with_same_mount_publish<E, F>(
        self,
        has_extra: bool,
        publish_extra: F,
    ) -> Result<bool, E>
    where
        E: From<KernelError>,
        F: FnOnce() -> Result<(), E>,
    {
        let (pack_writer, staged, touched_dirs, parents) = self.take_staged_linux();
        if pack_writer.is_none() && staged.is_empty() && !has_extra {
            return Ok(true);
        }

        if let Err(err) = publish_pack_writer(self.store, pack_writer) {
            cleanup_staged(staged);
            return Err(err.into());
        }
        if staged.is_empty() && !has_extra {
            return Ok(true);
        }

        let objects_path = self.store.root.join("objects");
        let sync_dir_handle = File::open(&objects_path).or_else(|_| File::open(&self.store.root));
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
                    self.store
                        .record_loose_objects_added(published_count, published_bytes);
                }
                return Ok(false);
            }
            Err(e) => {
                cleanup_staged(staged);
                return Err(KernelError::from(e).into());
            }
        }

        let (published_count, published_bytes) = publish_staged_writes(staged, None, None)?;

        if has_extra {
            publish_extra()?;
        }
        self.store
            .record_loose_objects_added(published_count, published_bytes);
        Ok(true)
    }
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
    let (published_count, published_bytes) =
        publish_staged_writes(staged, None, Some(&mut touched_dirs))?;
    let dirs: Vec<PathBuf> = touched_dirs.into_iter().collect();

    sync_dirs(dirs)?;
    parents.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
    for parent in &parents {
        sync_dir(parent)?;
    }
    Ok((published_count, published_bytes))
}

pub(super) fn publish_staged_writes(
    staged: Vec<StagedWrite>,
    mut published_targets: Option<&mut Vec<PathBuf>>,
    mut touched_dirs: Option<&mut HashSet<PathBuf>>,
) -> Result<(u64, u64), KernelError> {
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
        if let Some(targets) = published_targets.as_deref_mut() {
            targets.push(target);
        }
        if let Some(dirs) = touched_dirs.as_deref_mut() {
            dirs.insert(dir);
        }
        published_count = published_count.saturating_add(1);
        published_bytes = published_bytes.saturating_add(len);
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
