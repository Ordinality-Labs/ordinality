//! Shared storage I/O helpers and `StorageFs` delegation utilities for `pqvcs-server-sim` tests.

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::{FenceToken, PublishReceipt, StorageFs, StoragePath};
use pqvcs_server_sim_fs::{SimFs, SimStorageCounts, SimStorageFs};

pub fn read_all<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
) -> Result<Vec<u8>, StorageFailure> {
    let mut out = Vec::new();
    let mut offset = 0u64;
    loop {
        let mut chunk = [0u8; 8192];
        let count = storage.read_at(path, offset, &mut chunk)?;
        if count == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&chunk[..count]);
        offset = offset
            .checked_add(u64::try_from(count).map_err(|_| StorageFailure::OutOfRange)?)
            .ok_or(StorageFailure::OutOfRange)?;
    }
}

pub fn zero_counts(storage: &SimStorageFs) -> bool {
    let counts = storage.counts();
    counts.read_at == 0
        && counts.stat == 0
        && counts.create_exclusive == 0
        && counts.publish == 0
        && counts.sync_dir == 0
}

pub fn mutation_delta(before: SimStorageCounts, after: SimStorageCounts) -> u64 {
    (after.create_exclusive - before.create_exclusive)
        + (after.publish - before.publish)
        + (after.sync_dir - before.sync_dir)
}

pub fn sync_staged_temp(
    fs: &mut SimFs,
    temporary: &StoragePath,
    staged: &[u8],
    created_temporary: &mut bool,
) -> Result<(), StorageFailure> {
    if !*created_temporary {
        fs.create_exclusive(temporary, staged)?;
        *created_temporary = true;
    }
    fs.sync_dir(&temporary.parent())
}

pub fn publish_no_replace_mem(
    staged: &[u8],
    published: &mut Option<Vec<u8>>,
) -> Result<PublishReceipt, StorageFailure> {
    if published.is_some() {
        return Err(StorageFailure::AlreadyExists);
    }
    *published = Some(staged.to_vec());
    Ok(PublishReceipt {
        generation: 1,
        fence: FenceToken::new(1),
    })
}

#[doc(hidden)]
#[macro_export]
macro_rules! delegate_storage_fs {
    (read_at => $self:ident . $($field:tt)+) => {
        fn read_at(
            &mut $self,
            path: &pqvcs_server_foundation::storage::StoragePath,
            offset: u64,
            buf: &mut [u8],
        ) -> Result<usize, pqvcs_server_error::error::StorageFailure> {
            $self.$($field)+.read_at(path, offset, buf)
        }
    };
    (publish => $self:ident . $($field:tt)+) => {
        fn publish(
            &mut $self,
            path: &pqvcs_server_foundation::storage::StoragePath,
            bytes: &[u8],
            mode: pqvcs_server_foundation::storage::PublishMode,
        ) -> Result<pqvcs_server_foundation::storage::PublishReceipt, pqvcs_server_error::error::StorageFailure> {
            $self.$($field)+.publish(path, bytes, mode)
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! delegate_sync_data {
    () => {
        fn sync_data(&mut self) -> Result<(), pqvcs_server_error::error::StorageFailure> {
            $crate::storage::sync_staged_temp(
                &mut self.fs,
                &self.temporary,
                &self.staged,
                &mut self.created_temporary,
            )
        }
    };
}

pub use crate::{delegate_storage_fs, delegate_sync_data};
