//! Bounded single-query and multi-slice object reads for [`crate::PgHostedStore`].

use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::storage::BoundedReadError;
#[cfg(feature = "postgres")]
use pqvcs_server_foundation::storage::StoragePath;

use crate::CORRUPT;
#[cfg(feature = "postgres")]
use crate::{check_file, PgHostedStore};

/// Single-query bounded object read SQL.
///
/// When `$5` (`reject_oversized`, i.e. `!stop_at_limit`) is true and the stored
/// tail length `octet_length(c.body)::bigint - $6` exceeds `$7` (`max_bytes`),
/// the second column evaluates to `NULL` so PostgreSQL transfers zero payload
/// bytes while still returning `octet_length(c.body)` for fail-closed rejection.
#[cfg(any(feature = "postgres", test))]
pub(crate) const READ_OBJECT_BOUNDED_SQL: &str = "\
SELECT octet_length(c.body),\
CASE WHEN $5 AND octet_length(c.body)::bigint - $6 > $7 THEN NULL \
ELSE substring(c.body from $3 for $4) END \
FROM pqvcs_hosted_store.objects o \
JOIN pqvcs_hosted_store.chunks c ON c.scope_key=o.scope_key AND c.digest=o.digest \
WHERE o.scope_key=$1 AND o.path=$2";

pub(crate) fn pg_read_at_slice_bounds(offset: u64, requested_len: usize) -> (i32, i32) {
    if requested_len == 0 {
        return (1, 0);
    }
    match offset
        .checked_add(1)
        .and_then(|start| i32::try_from(start).ok())
    {
        Some(start) => {
            let len = i32::try_from(requested_len).unwrap_or(i32::MAX);
            (start, len)
        }
        None => (1, 0),
    }
}

pub(crate) fn finalize_read_at_slice(
    offset: u64,
    total_len: i32,
    slice: &[u8],
    buf: &mut [u8],
) -> Result<usize, StorageFailure> {
    let total_len = u64::try_from(total_len).map_err(|_| CORRUPT)?;
    if offset > total_len {
        return Err(StorageFailure::OutOfRange);
    }
    let remaining = usize::try_from(total_len - offset).unwrap_or(usize::MAX);
    let expected = buf.len().min(remaining);
    if slice.len() != expected {
        return Err(CORRUPT);
    }
    buf[..expected].copy_from_slice(slice);
    Ok(expected)
}

/// Core bounded-read loop over a slice-fetching callback.
///
/// The callback receives `(start_1based, slice_len, reject_oversized, start_offset_i64, max_bytes_i64)`
/// matching [`READ_OBJECT_BOUNDED_SQL`] parameters `$3..=$7` and returns
/// `Ok(None)` when no object row exists or `Ok(Some((total_len, maybe_slice)))`.
pub(crate) fn read_object_bounded_with<F>(
    max_read_bytes: usize,
    start_offset: u64,
    max_bytes: usize,
    stop_at_limit: bool,
    mut fetch_slice: F,
) -> Result<Vec<u8>, BoundedReadError>
where
    F: FnMut(i32, i32, bool, i64, i64) -> Result<Option<(i32, Option<Vec<u8>>)>, StorageFailure>,
{
    if max_read_bytes == 0 {
        return Err(BoundedReadError::ZeroReadBound);
    }
    if stop_at_limit && max_bytes == 0 {
        return Ok(Vec::new());
    }

    let reject_oversized = !stop_at_limit;
    let start_offset_i64 = i64::try_from(start_offset).unwrap_or(i64::MAX);
    let max_bytes_i64 = i64::try_from(max_bytes).unwrap_or(i64::MAX);
    let max_bytes_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);

    let mut bytes = Vec::new();
    let mut offset = start_offset;

    loop {
        let remaining_budget = max_bytes.saturating_sub(bytes.len());
        if stop_at_limit && remaining_budget == 0 {
            return Ok(bytes);
        }
        let slice_len = remaining_budget.min(max_read_bytes);
        let (pg_start, pg_len) = pg_read_at_slice_bounds(offset, slice_len);

        let row = fetch_slice(
            pg_start,
            pg_len,
            reject_oversized,
            start_offset_i64,
            max_bytes_i64,
        )
        .map_err(BoundedReadError::Storage)?;

        let Some((total_len_i32, maybe_slice)) = row else {
            return if offset == start_offset && bytes.is_empty() {
                Err(BoundedReadError::NotFoundAtStart)
            } else {
                Err(BoundedReadError::NotFoundMidRead)
            };
        };

        let total_len =
            u64::try_from(total_len_i32).map_err(|_| BoundedReadError::Storage(CORRUPT))?;
        if offset > total_len || start_offset > total_len {
            return Err(BoundedReadError::Storage(StorageFailure::OutOfRange));
        }

        let tail_total = total_len - start_offset;
        if reject_oversized && tail_total > max_bytes_u64 {
            return Err(BoundedReadError::SizeLimitExceeded {
                bytes_read: bytes.len(),
            });
        }

        let slice = maybe_slice.ok_or(BoundedReadError::Storage(CORRUPT))?;
        let remaining_at_offset = usize::try_from(total_len - offset).unwrap_or(usize::MAX);
        let expected = slice_len.min(remaining_at_offset);
        if slice.len() != expected {
            return Err(BoundedReadError::Storage(CORRUPT));
        }

        let count_u64 =
            u64::try_from(slice.len()).map_err(|_| BoundedReadError::OffsetOverflow { offset })?;
        let next_offset = offset
            .checked_add(count_u64)
            .ok_or(BoundedReadError::OffsetOverflow { offset })?;
        let next_len =
            bytes
                .len()
                .checked_add(slice.len())
                .ok_or(BoundedReadError::SizeLimitExceeded {
                    bytes_read: bytes.len(),
                })?;
        if next_len > max_bytes {
            return Err(BoundedReadError::SizeLimitExceeded {
                bytes_read: bytes.len(),
            });
        }

        let done = next_offset >= total_len || (stop_at_limit && next_len >= max_bytes);
        if bytes.is_empty() && done {
            return Ok(slice);
        }
        if bytes.is_empty() {
            let target_total = usize::try_from(tail_total.min(max_bytes_u64)).unwrap_or(max_bytes);
            bytes
                .try_reserve(target_total)
                .map_err(|_| BoundedReadError::Storage(StorageFailure::BoundsExceeded))?;
        }
        bytes.extend_from_slice(&slice);
        offset = next_offset;
        if done {
            return Ok(bytes);
        }
    }
}

#[cfg(feature = "postgres")]
impl PgHostedStore {
    pub(crate) fn read_object_bounded_impl(
        &mut self,
        path: &StoragePath,
        start_offset: u64,
        max_bytes: usize,
        stop_at_limit: bool,
    ) -> Result<Vec<u8>, BoundedReadError> {
        if self.config.max_read_bytes == 0 {
            return Err(BoundedReadError::ZeroReadBound);
        }
        check_file(path).map_err(BoundedReadError::Storage)?;
        if stop_at_limit && max_bytes == 0 {
            return Ok(Vec::new());
        }
        let path_bytes = path.as_bytes();
        let mut client = self.checkout().map_err(BoundedReadError::Storage)?;
        let scope_key = &self.scope_key[..];
        read_object_bounded_with(
            self.config.max_read_bytes,
            start_offset,
            max_bytes,
            stop_at_limit,
            |pg_start, pg_len, reject_oversized, start_offset_i64, max_bytes_i64| {
                let row = client.query_opt(
                    READ_OBJECT_BOUNDED_SQL,
                    &[
                        &scope_key,
                        &path_bytes,
                        &pg_start,
                        &pg_len,
                        &reject_oversized,
                        &start_offset_i64,
                        &max_bytes_i64,
                    ],
                )?;
                Ok(row.map(|r| (r.get::<_, i32>(0), r.get::<_, Option<Vec<u8>>>(1))))
            },
        )
    }
}
