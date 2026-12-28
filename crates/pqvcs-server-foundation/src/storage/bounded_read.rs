//! Bounded object and tail-read helpers built on [`StorageFs`].

use pqvcs_server_error::error::StorageFailure;

use super::{StorageFs, StoragePath};

/// Default initial chunk size in bytes for the adaptive fallback in
/// [`StorageFs::read_object_bounded`].
const DEFAULT_BOUNDED_READ_INITIAL_CHUNK_BYTES: usize = 8192;

/// How [`StorageFailure::OutOfRange`] is treated during [`read_bounded_object`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum OutOfRangePolicy {
    /// Propagate `StorageFailure::OutOfRange` as an error.
    Error,
    /// Treat `StorageFailure::OutOfRange` as EOF only after at least one byte
    /// has been read (`offset != options.start_offset`).
    EofAfterStart,
    /// Treat `StorageFailure::OutOfRange` as EOF at any offset.
    EofAlways,
}

/// Explicit configuration for [`read_bounded_object`].
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundedReadOptions {
    /// Byte offset to begin reading from.
    pub start_offset: u64,
    /// Optional maximum total bytes to read from `start_offset`.
    pub max_bytes: Option<usize>,
    /// Preferred per-call chunk size in bytes.
    pub chunk_bytes: usize,
    /// Optional initial chunk size in bytes for the first read call before
    /// escalating to `chunk_bytes` after the first full chunk read.
    pub initial_chunk_bytes: Option<usize>,
    /// Whether to clamp `chunk_bytes` to `storage.max_read_bytes()`.
    pub clamp_to_adapter_max: bool,
    /// When `true` and `max_bytes` is `Some(limit)`, stop cleanly once `limit`
    /// bytes have been read instead of treating additional bytes as an error.
    pub stop_at_limit: bool,
    /// When `true`, treat a short read (`0 < count < chunk.len()`) as EOF.
    pub stop_on_short_read: bool,
    /// How `StorageFailure::OutOfRange` is handled.
    pub out_of_range: OutOfRangePolicy,
    /// When `true`, halve the chunk size (down to 1) and retry on
    /// `StorageFailure::BoundsExceeded`.
    pub halve_on_bounds_exceeded: bool,
}

impl BoundedReadOptions {
    /// Constructs standard options starting at offset 0 with `chunk_bytes` and
    /// `max_bytes`, stopping only on `count == 0`, with no adapter clamping,
    /// prefix stop, `OutOfRange` EOF, or halving retry.
    pub const fn new(chunk_bytes: usize, max_bytes: Option<usize>) -> Self {
        Self {
            start_offset: 0,
            max_bytes,
            chunk_bytes,
            initial_chunk_bytes: None,
            clamp_to_adapter_max: false,
            stop_at_limit: false,
            stop_on_short_read: false,
            out_of_range: OutOfRangePolicy::Error,
            halve_on_bounds_exceeded: false,
        }
    }
}

/// Successful output of [`read_bounded_object`].
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedReadOutput {
    /// Bytes read from the object.
    pub bytes: Vec<u8>,
    /// Effective chunk size in bytes after any `BoundsExceeded` halving retry.
    pub effective_chunk_bytes: usize,
}

/// Typed failure returned by [`read_bounded_object`].
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedReadError {
    /// `StorageFailure::NotFound` occurred at the initial read (`bytes.is_empty()`
    /// and `offset == options.start_offset`).
    NotFoundAtStart,
    /// `StorageFailure::NotFound` occurred after one or more bytes were already read.
    NotFoundMidRead,
    /// Effective read chunk size was zero (`chunk_bytes == 0` or clamped adapter
    /// `max_read_bytes() == 0`).
    ZeroReadBound,
    /// Object exceeded `max_bytes` or total length addition overflowed `usize`.
    SizeLimitExceeded {
        /// Bytes accumulated before the overflowing read.
        bytes_read: usize,
    },
    /// Byte offset arithmetic overflowed `u64` or read count could not convert to `u64`.
    OffsetOverflow {
        /// Offset prior to the overflowing addition.
        offset: u64,
    },
    /// Adapter returned a byte count greater than the supplied buffer length.
    ProtocolCountViolation {
        /// Bytes accumulated before the invalid read.
        bytes_read: usize,
    },
    /// Underlying storage failure.
    Storage(StorageFailure),
}

pub(super) fn read_object_bounded_default<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
    start_offset: u64,
    max_bytes: usize,
    stop_at_limit: bool,
) -> Result<Vec<u8>, BoundedReadError> {
    let max_read = storage.max_read_bytes();
    if max_read == 0 {
        return Err(BoundedReadError::ZeroReadBound);
    }
    if stop_at_limit && max_bytes == 0 {
        return Ok(Vec::new());
    }
    let max_chunk = if stop_at_limit {
        max_bytes.min(max_read)
    } else {
        max_bytes.saturating_add(1).min(max_read)
    };
    let chunk_bytes = max_chunk.max(1);
    let initial_chunk = DEFAULT_BOUNDED_READ_INITIAL_CHUNK_BYTES.min(chunk_bytes);
    let mut options = BoundedReadOptions::new(chunk_bytes, Some(max_bytes));
    options.start_offset = start_offset;
    options.initial_chunk_bytes = Some(initial_chunk);
    options.clamp_to_adapter_max = true;
    options.stop_at_limit = stop_at_limit;
    options.stop_on_short_read = true;
    read_bounded_object(storage, path, options).map(|output| output.bytes)
}

/// Reads an object (or bounded prefix/tail) from `storage` using chunked
/// [`StorageFs::read_at`] calls configured by `options`.
#[doc(hidden)]
pub fn read_bounded_object<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
    options: BoundedReadOptions,
) -> Result<BoundedReadOutput, BoundedReadError> {
    let mut scratch = Vec::new();
    read_bounded_object_with_scratch(storage, path, options, &mut scratch)
}

/// Reads an object (or bounded prefix/tail) from `storage` using chunked
/// [`StorageFs::read_at`] calls configured by `options`, reusing `scratch` as
/// the per-chunk read buffer across calls.
#[doc(hidden)]
pub fn read_bounded_object_with_scratch<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
    options: BoundedReadOptions,
    scratch: &mut Vec<u8>,
) -> Result<BoundedReadOutput, BoundedReadError> {
    let mut bytes = Vec::new();
    let mut offset = options.start_offset;
    let mut chunk_size = options
        .initial_chunk_bytes
        .map_or(options.chunk_bytes, |initial| {
            initial.min(options.chunk_bytes)
        });
    let mut pending_escalation = chunk_size < options.chunk_bytes;

    loop {
        if options.stop_at_limit
            && let Some(limit) = options.max_bytes
            && bytes.len() >= limit
        {
            return Ok(BoundedReadOutput {
                bytes,
                effective_chunk_bytes: chunk_size,
            });
        }

        let mut buf_len = if options.clamp_to_adapter_max {
            chunk_size.min(storage.max_read_bytes())
        } else {
            chunk_size
        };
        if options.stop_at_limit
            && let Some(limit) = options.max_bytes
        {
            buf_len = buf_len.min(limit.saturating_sub(bytes.len()));
        }
        if buf_len == 0 {
            return Err(BoundedReadError::ZeroReadBound);
        }

        if scratch.len() < buf_len {
            if scratch.capacity() < buf_len {
                *scratch = vec![0u8; buf_len];
            } else {
                scratch.resize(buf_len, 0);
            }
        }
        let Some(chunk) = scratch.get_mut(..buf_len) else {
            return Err(BoundedReadError::ZeroReadBound);
        };
        let count = match storage.read_at(path, offset, chunk) {
            Ok(count) => count,
            Err(StorageFailure::BoundsExceeded)
                if options.halve_on_bounds_exceeded && chunk_size > 1 =>
            {
                chunk_size = chunk_size.saturating_div(2).max(1);
                pending_escalation = false;
                continue;
            }
            Err(StorageFailure::NotFound) if offset == options.start_offset && bytes.is_empty() => {
                return Err(BoundedReadError::NotFoundAtStart);
            }
            Err(StorageFailure::NotFound) => return Err(BoundedReadError::NotFoundMidRead),
            Err(StorageFailure::OutOfRange) => match options.out_of_range {
                OutOfRangePolicy::EofAlways => {
                    return Ok(BoundedReadOutput {
                        bytes,
                        effective_chunk_bytes: chunk_size,
                    });
                }
                OutOfRangePolicy::EofAfterStart if offset != options.start_offset => {
                    return Ok(BoundedReadOutput {
                        bytes,
                        effective_chunk_bytes: chunk_size,
                    });
                }
                OutOfRangePolicy::Error | OutOfRangePolicy::EofAfterStart => {
                    return Err(BoundedReadError::Storage(StorageFailure::OutOfRange));
                }
            },
            Err(failure) => return Err(BoundedReadError::Storage(failure)),
        };

        if count > buf_len {
            return Err(BoundedReadError::ProtocolCountViolation {
                bytes_read: bytes.len(),
            });
        }
        if count == 0 {
            return Ok(BoundedReadOutput {
                bytes,
                effective_chunk_bytes: chunk_size,
            });
        }
        if let Some(limit) = options.max_bytes {
            let next_len =
                bytes
                    .len()
                    .checked_add(count)
                    .ok_or(BoundedReadError::SizeLimitExceeded {
                        bytes_read: bytes.len(),
                    })?;
            if next_len > limit {
                return Err(BoundedReadError::SizeLimitExceeded {
                    bytes_read: bytes.len(),
                });
            }
        }
        let Some(source) = scratch.get(..count) else {
            return Err(BoundedReadError::ProtocolCountViolation {
                bytes_read: bytes.len(),
            });
        };
        let count_u64 =
            u64::try_from(count).map_err(|_| BoundedReadError::OffsetOverflow { offset })?;
        let next_offset = offset
            .checked_add(count_u64)
            .ok_or(BoundedReadError::OffsetOverflow { offset })?;

        bytes
            .try_reserve(count)
            .map_err(|_| BoundedReadError::Storage(StorageFailure::BoundsExceeded))?;
        bytes.extend_from_slice(source);
        offset = next_offset;

        if options.stop_on_short_read && count < buf_len {
            return Ok(BoundedReadOutput {
                bytes,
                effective_chunk_bytes: chunk_size,
            });
        }
        if pending_escalation && count == buf_len {
            chunk_size = options.chunk_bytes;
            pending_escalation = false;
        }
    }
}
