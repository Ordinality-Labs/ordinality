//! Two-phase same-mount Linux publish helper for [`FsStoreBatch`](super::super::batch::FsStoreBatch).

use std::collections::HashSet;
use std::fs::File;
use std::path::PathBuf;

use super::super::super::pack::StreamingPackWriter;
use super::super::batch::StagedWrite;
use super::super::FsStore;
use super::{
    cleanup_staged, finalize_pack_for_linux, finish_targeted_linux, is_syncfs_unsupported,
    publish_staged_objects_linux, sync_finalized_pack_targeted, sync_published_targeted_linux,
    syncfs_dir,
};
use pqvcs_kernel::atomic_rename::AtomicPublishSyncMode;
use pqvcs_kernel::error::KernelError;

#[allow(clippy::too_many_arguments)]
pub(in super::super) fn finish_two_phase_same_mount_linux<E, F1, F2>(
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
