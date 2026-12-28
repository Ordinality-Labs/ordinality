//! Linux-specific publish and durability helpers for [`super::batch::FsStoreBatch`].

use std::collections::HashSet;
use std::fs::{self, File};
use std::io;
use std::path::PathBuf;

#[cfg(debug_assertions)]
use super::syncfs_hook;
use super::{
    batch::StagedWrite, publish_immutable_object, run_fs_sync_tasks, sync_dir, sync_dirs,
    FsSyncTask,
};
use pqvcs_kernel::error::KernelError;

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
            temp,
            target,
            dir,
            len,
            file,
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

pub(super) fn syncfs_dir(dir: &File) -> io::Result<()> {
    #[cfg(debug_assertions)]
    syncfs_hook::before_call()?;
    rustix::fs::syncfs(dir).map_err(io::Error::from)
}
