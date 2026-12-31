#[cfg(feature = "postgres")]
use std::collections::BTreeMap;

#[cfg(any(feature = "postgres", test))]
use pqvcs_server_error::StorageFailure;
#[cfg(feature = "postgres")]
use pqvcs_server_error::{BackendError, BackendErrorKind};
#[cfg(any(feature = "postgres", test))]
use pqvcs_server_foundation::storage::StoragePath;
#[cfg(feature = "postgres")]
use pqvcs_server_foundation::storage::{FenceToken, StorageObjectMetadata};

#[cfg(feature = "postgres")]
use crate::pool::DurableTx;
#[cfg(all(not(feature = "postgres"), test))]
use crate::{CORRUPT, MAX_ID_BYTES, MAX_OUTBOX_ITEMS, MAX_RECORD_BYTES};
#[cfg(feature = "postgres")]
use crate::{CORRUPT, MAX_ID_BYTES, MAX_OUTBOX_ITEMS, MAX_RECORD_BYTES, UNAVAILABLE};

#[cfg(any(feature = "postgres", test))]
pub(crate) fn prefix_range_bounds(prefix: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut lower = Vec::with_capacity(prefix.len() + 1);
    lower.extend_from_slice(prefix);
    lower.push(b'/');
    let mut upper = Vec::with_capacity(prefix.len() + 1);
    upper.extend_from_slice(prefix);
    upper.push(b'0');
    (lower, upper)
}

#[cfg(any(feature = "postgres", test))]
pub(crate) fn check_file(path: &StoragePath) -> Result<(), StorageFailure> {
    if path.is_root() {
        Err(StorageFailure::InvalidPath)
    } else {
        Ok(())
    }
}
#[cfg(any(feature = "postgres", test))]
pub(crate) fn check_id(v: &[u8]) -> Result<(), StorageFailure> {
    if v.is_empty() || v.len() > MAX_ID_BYTES {
        Err(StorageFailure::BoundsExceeded)
    } else {
        Ok(())
    }
}
#[cfg(any(feature = "postgres", test))]
pub(crate) fn check_record(v: &[u8]) -> Result<(), StorageFailure> {
    if v.is_empty() || v.len() > MAX_RECORD_BYTES {
        Err(StorageFailure::BoundsExceeded)
    } else {
        Ok(())
    }
}
#[cfg(any(feature = "postgres", test))]
pub(crate) fn check_outbox(v: &[Vec<u8>]) -> Result<(), StorageFailure> {
    if v.len() > MAX_OUTBOX_ITEMS {
        return Err(StorageFailure::BoundsExceeded);
    }
    let mut total = 0usize;
    for item in v {
        check_record(item)?;
        total = total
            .checked_add(item.len())
            .ok_or(StorageFailure::BoundsExceeded)?;
        if total > MAX_RECORD_BYTES {
            return Err(StorageFailure::BoundsExceeded);
        }
    }
    Ok(())
}
#[cfg(any(feature = "postgres", test))]
pub(crate) fn decode_u64(bytes: &[u8]) -> Result<u64, StorageFailure> {
    Ok(u64::from_be_bytes(bytes.try_into().map_err(|_| CORRUPT)?))
}
#[cfg(feature = "postgres")]
pub(crate) fn decode_digest(bytes: &[u8]) -> Result<[u8; 48], StorageFailure> {
    bytes.try_into().map_err(|_| CORRUPT)
}
#[cfg(feature = "postgres")]
pub(crate) fn decode_object_metadata(
    generation: &[u8],
    fence: &[u8],
    digest: &[u8],
) -> Result<(StorageObjectMetadata, [u8; 48]), StorageFailure> {
    Ok((
        StorageObjectMetadata {
            generation: decode_u64(generation)?,
            fence: FenceToken::new(decode_u64(fence)?),
        },
        decode_digest(digest)?,
    ))
}
#[cfg(feature = "postgres")]
pub(crate) struct ExpectedBatchObject {
    pub(crate) path_bytes: Vec<u8>,
    pub(crate) digest: [u8; 48],
    pub(crate) fence: FenceToken,
}

#[cfg(feature = "postgres")]
#[derive(Clone)]
pub(crate) struct ObservedBatchRow {
    pub(crate) path_bytes: Vec<u8>,
    pub(crate) generation: Vec<u8>,
    pub(crate) fence: Vec<u8>,
    pub(crate) digest: Vec<u8>,
}

#[cfg(feature = "postgres")]
pub(crate) fn verify_created_batch_metadata(
    expected: &[ExpectedBatchObject],
    observed_rows: &[ObservedBatchRow],
) -> Result<(), StorageFailure> {
    if observed_rows.len() != expected.len() {
        return Err(StorageFailure::Corrupted);
    }
    let mut by_path: BTreeMap<&[u8], (StorageObjectMetadata, [u8; 48])> = BTreeMap::new();
    for row in observed_rows {
        let decoded = decode_object_metadata(&row.generation, &row.fence, &row.digest)?;
        if by_path.insert(row.path_bytes.as_slice(), decoded).is_some() {
            return Err(CORRUPT);
        }
    }
    for entry in expected {
        let Some((metadata, stored_digest)) = by_path.get(entry.path_bytes.as_slice()) else {
            return Err(StorageFailure::Corrupted);
        };
        if *stored_digest != entry.digest
            || metadata.generation != 0
            || metadata.fence != entry.fence
        {
            return Err(StorageFailure::Corrupted);
        }
    }
    Ok(())
}

#[cfg(feature = "postgres")]
pub(crate) fn fresh_fence(tx: &mut DurableTx<'_>) -> Result<u64, StorageFailure> {
    let v: i64 = tx
        .query_one("SELECT nextval('pqvcs_hosted_store.fence_seq')", &[])?
        .get(0);
    u64::try_from(v).map_err(|_| StorageFailure::BoundsExceeded)
}

#[cfg(feature = "postgres")]
pub(crate) fn map_pg_error(error: postgres::Error) -> StorageFailure {
    if error.is_closed() {
        return UNAVAILABLE;
    }
    if let Some(db) = error.as_db_error() {
        return match db.code().code() {
            "23505" => StorageFailure::AlreadyExists,
            "55P03" | "40P01" | "40001" => StorageFailure::Busy,
            "57014" => StorageFailure::Timeout,
            "42501" => StorageFailure::PermissionDenied,
            "53100" | "53200" | "53300" => {
                StorageFailure::Backend(BackendError::new(BackendErrorKind::CapacityExceeded))
            }
            _ => UNAVAILABLE,
        };
    }
    UNAVAILABLE
}
