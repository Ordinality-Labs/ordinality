//! Low-level storage I/O helpers for `witness_quorum_v2`.

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::{BoundedReadError, StorageFs, StoragePath};

use super::WitnessQuorumV2Error;

pub(super) fn publish_conflict(error: StorageFailure) -> WitnessQuorumV2Error {
    match error {
        StorageFailure::AlreadyExists
        | StorageFailure::GenerationMismatch { .. }
        | StorageFailure::FenceMismatch { .. } => WitnessQuorumV2Error::PublishConflict(error),
        other => WitnessQuorumV2Error::Storage(other),
    }
}

pub(super) fn read_object<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    limit: usize,
) -> Result<Option<Vec<u8>>, WitnessQuorumV2Error> {
    match storage.read_object_bounded(path, 0, limit, false) {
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
