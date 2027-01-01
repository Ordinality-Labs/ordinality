//! Low-level storage I/O helpers for `witness_quorum_v2`.

use std::collections::BTreeSet;

use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::storage::{
    BoundedReadError, CreateExclusiveOutcome, FenceToken, PublishMode, PublishReceipt, StorageFs,
    StoragePath,
};
use pqvcs_server_proofs_custody::floor_custody::FloorStorageFs;
use pqvcs_wire::roster_transition::VerifiedRosterEpoch;
use pqvcs_wire::sha384;

use super::{
    WitnessPublisherReceipt, WitnessQuorumFloor, WitnessQuorumV2Error, WitnessQuorumV2Paths,
    MAX_RECEIPT_BYTES,
};

pub(super) fn publish_conflict(error: StorageFailure) -> WitnessQuorumV2Error {
    match error {
        StorageFailure::AlreadyExists
        | StorageFailure::GenerationMismatch { .. }
        | StorageFailure::FenceMismatch { .. } => WitnessQuorumV2Error::PublishConflict(error),
        other => WitnessQuorumV2Error::Storage(other),
    }
}

pub(super) fn write_global_bytes<S: FloorStorageFs>(
    storage: &mut S,
    paths: &WitnessQuorumV2Paths,
    bytes: &[u8],
    expected: Option<(u64, FenceToken)>,
) -> Result<PublishReceipt, WitnessQuorumV2Error> {
    let mode = match expected {
        Some((generation, fence)) => PublishMode::ReplaceExpected { generation, fence },
        None => PublishMode::NoReplace,
    };
    let receipt = storage
        .publish(paths.global_floor(), bytes, mode)
        .map_err(publish_conflict)?;
    storage
        .sync_dir(&paths.global_floor().parent())
        .map_err(WitnessQuorumV2Error::Storage)?;
    Ok(receipt)
}

pub(super) fn write_epoch_state_bytes<S: FloorStorageFs>(
    storage: &mut S,
    paths: &WitnessQuorumV2Paths,
    epoch: u64,
    bytes: &[u8],
    expected: Option<(u64, FenceToken)>,
) -> Result<PublishReceipt, WitnessQuorumV2Error> {
    let path = paths.epoch_state_path(epoch)?;
    let metadata = match expected {
        Some(value) => Some(value),
        None => match storage.object_metadata(&path) {
            Ok(value) => Some(value),
            Err(StorageFailure::NotFound) => None,
            Err(error) => return Err(WitnessQuorumV2Error::Storage(error)),
        },
    };
    let mode = match metadata {
        Some((generation, fence)) => PublishMode::ReplaceExpected { generation, fence },
        None => PublishMode::NoReplace,
    };
    let receipt = match storage.publish(&path, bytes, mode) {
        Ok(receipt) => receipt,
        Err(StorageFailure::AlreadyExists) if metadata.is_none() => {
            expect_exact(storage, &path, bytes, false)?;
            let (generation, fence) = storage
                .object_metadata(&path)
                .map_err(WitnessQuorumV2Error::Storage)?;
            PublishReceipt { generation, fence }
        }
        Err(error) => return Err(publish_conflict(error)),
    };
    storage
        .sync_dir(&path.parent())
        .map_err(WitnessQuorumV2Error::Storage)?;
    Ok(receipt)
}

pub(super) fn read_object<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    limit: usize,
) -> Result<Option<Vec<u8>>, WitnessQuorumV2Error> {
    read_object_with_mode(storage, path, limit, false)
}

fn read_object_with_mode<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    limit: usize,
    stop_at_limit: bool,
) -> Result<Option<Vec<u8>>, WitnessQuorumV2Error> {
    match storage.read_object_bounded(path, 0, limit, stop_at_limit) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(BoundedReadError::NotFoundAtStart) => Ok(None),
        Err(BoundedReadError::NotFoundMidRead) => {
            Err(WitnessQuorumV2Error::Storage(StorageFailure::NotFound))
        }
        Err(BoundedReadError::ZeroReadBound | BoundedReadError::OffsetOverflow { .. }) => Err(
            WitnessQuorumV2Error::Storage(StorageFailure::BoundsExceeded),
        ),
        Err(
            BoundedReadError::SizeLimitExceeded { .. }
            | BoundedReadError::ProtocolCountViolation { .. },
        ) => Err(WitnessQuorumV2Error::Storage(StorageFailure::Corrupted)),
        Err(BoundedReadError::Storage(error)) => Err(WitnessQuorumV2Error::Storage(error)),
    }
}

pub(super) fn expect_exact<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    bytes: &[u8],
    stop_at_limit: bool,
) -> Result<(), WitnessQuorumV2Error> {
    let actual =
        read_object_with_mode(storage, path, bytes.len().saturating_add(1), stop_at_limit)?
            .ok_or(WitnessQuorumV2Error::Storage(StorageFailure::Corrupted))?;
    if actual == bytes {
        Ok(())
    } else {
        Err(WitnessQuorumV2Error::ForkHaltEvidence)
    }
}

pub(super) fn put_immutable_batch<S: StorageFs>(
    storage: &mut S,
    items: &[(&StoragePath, &[u8])],
    stop_at_limit: bool,
) -> Result<(), WitnessQuorumV2Error> {
    if items.is_empty() {
        return Ok(());
    }
    let outcomes = storage
        .create_exclusive_batch(items)
        .map_err(WitnessQuorumV2Error::Storage)?;
    if outcomes.len() != items.len() {
        let err = BackendError::new(BackendErrorKind::ProtocolViolation);
        return Err(WitnessQuorumV2Error::Storage(StorageFailure::Backend(err)));
    }
    let mut parents = BTreeSet::new();
    for ((path, bytes), outcome) in items.iter().zip(outcomes) {
        if outcome == CreateExclusiveOutcome::AlreadyExists {
            expect_exact(storage, path, bytes, stop_at_limit)?;
        }
        parents.insert(path.parent());
    }
    let sync_paths: Vec<&StoragePath> = parents.iter().collect();
    storage
        .sync_dirs(&sync_paths)
        .map_err(WitnessQuorumV2Error::Storage)
}

pub(super) fn load_prior_heartbeat_serial<S: StorageFs>(
    storage: &mut S,
    paths: &WitnessQuorumV2Paths,
    verified: &VerifiedRosterEpoch,
    epoch: u64,
    global: &WitnessQuorumFloor,
) -> Result<Option<u64>, WitnessQuorumV2Error> {
    if global.size == 0 {
        return Ok(None);
    }
    let bytes = read_object(
        storage,
        &paths.receipt_path(epoch, global.size)?,
        MAX_RECEIPT_BYTES,
    )?
    .ok_or(WitnessQuorumV2Error::InvalidState("missingFloorReceipt"))?;
    let receipt = WitnessPublisherReceipt::decode(&bytes)?;
    let receipt_epoch_valid =
        if verified.continuity_floor() == global.size && verified.continuity_floor() != 0 {
            receipt
                .epoch
                .checked_add(1)
                .is_some_and(|predecessor| predecessor == global.epoch)
        } else {
            receipt.epoch == global.epoch
        };
    if sha384(&bytes) != global.receipt_digest
        || receipt.size != global.size
        || receipt.root != global.root
        || receipt.operators != global.counted_operators
        || !receipt_epoch_valid
    {
        return Err(WitnessQuorumV2Error::InvalidState("floorReceipt"));
    }
    Ok(Some(receipt.heartbeat_serial))
}
