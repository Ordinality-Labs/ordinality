use super::{MAX_STORAGE_PATH_BYTES, MAX_STORAGE_SEGMENTS, MAX_STORAGE_SEGMENT_BYTES};
use pqvcs_server_error::error::{DomainError, RefusalReason};
use std::cmp::Ordering;
use std::fmt;
use std::sync::{Arc, LazyLock};

static EMPTY_STORAGE_PATH_BYTES: LazyLock<Arc<[u8]>> = LazyLock::new(|| Arc::from([]));

const STACK_PARSE_BUF_BYTES: usize = 256;

fn parse_normalized_into(bytes: &[u8], out: &mut [u8]) -> Result<(), DomainError> {
    if out.len() < bytes.len() {
        return Err(DomainError::refused(RefusalReason::InvalidStoragePath));
    }

    let mut segment_count = 0usize;
    let mut segment_len = 0usize;
    let mut segment_all_dots = true;
    let mut index = 0usize;

    while let (Some(&byte), Some(slot)) = (bytes.get(index), out.get_mut(index)) {
        if byte == b'/' {
            if segment_len == 0 || (segment_all_dots && segment_len <= 2) {
                return Err(DomainError::refused(RefusalReason::InvalidStoragePath));
            }
            segment_count = segment_count.saturating_add(1);
            if segment_count > MAX_STORAGE_SEGMENTS {
                return Err(DomainError::refused(RefusalReason::InvalidStoragePath));
            }
            *slot = 0;
            segment_len = 0;
            segment_all_dots = true;
        } else {
            if byte == b'\\' || byte < 0x20 {
                return Err(DomainError::refused(RefusalReason::InvalidStoragePath));
            }
            segment_len = segment_len.saturating_add(1);
            if segment_len > MAX_STORAGE_SEGMENT_BYTES {
                return Err(DomainError::refused(RefusalReason::InvalidStoragePath));
            }
            if byte != b'.' {
                segment_all_dots = false;
            }
            *slot = byte;
        }
        index = index.saturating_add(1);
    }

    if segment_len == 0 || (segment_all_dots && segment_len <= 2) {
        return Err(DomainError::refused(RefusalReason::InvalidStoragePath));
    }
    segment_count = segment_count.saturating_add(1);
    if segment_count > MAX_STORAGE_SEGMENTS {
        return Err(DomainError::refused(RefusalReason::InvalidStoragePath));
    }

    Ok(())
}

/// A relative storage path made of nonempty non-traversing byte segments.
///
/// The empty path is the storage root and is valid for `sync_dir` only. File
/// operations validate that the path is not root at the adapter boundary.
#[derive(Clone)]
pub struct StoragePath {
    /// NUL-separated segment bytes. Because valid segments forbid NUL and all
    /// bytes below `0x20`, lexicographic comparison over `active_bytes()` is
    /// identical to segment-by-segment lexicographic comparison.
    bytes: Arc<[u8]>,
    /// Active prefix length in `bytes`, allowing zero-allocation `parent()`.
    len: usize,
}

impl StoragePath {
    fn active_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&self.bytes)
    }

    /// The storage root.
    pub fn root() -> Self {
        Self {
            bytes: Arc::clone(&EMPTY_STORAGE_PATH_BYTES),
            len: 0,
        }
    }

    /// Parses `/`-separated relative path bytes. Empty input is the root.
    ///
    /// Rejects absolute-looking leading separators, empty segments, `.` and
    /// `..`, backslash, NUL and ASCII control bytes. Validation is byte-wise
    /// so behavior does not change between Linux and Windows adapters.
    pub fn parse(bytes: &[u8]) -> Result<Self, DomainError> {
        if bytes.is_empty() {
            return Ok(Self::root());
        }
        if bytes.len() > MAX_STORAGE_PATH_BYTES {
            return Err(DomainError::refused(RefusalReason::InvalidStoragePath));
        }

        let flat: Arc<[u8]> = if bytes.len() <= STACK_PARSE_BUF_BYTES {
            let mut stack_buf = [0u8; STACK_PARSE_BUF_BYTES];
            let Some(prefix) = stack_buf.get_mut(..bytes.len()) else {
                return Err(DomainError::refused(RefusalReason::InvalidStoragePath));
            };
            parse_normalized_into(bytes, prefix)?;
            Arc::from(&*prefix)
        } else {
            let mut heap_buf = vec![0u8; bytes.len()];
            parse_normalized_into(bytes, &mut heap_buf)?;
            Arc::from(heap_buf)
        };

        Ok(Self {
            bytes: flat,
            len: bytes.len(),
        })
    }

    /// Whether this is the storage root.
    pub fn is_root(&self) -> bool {
        self.len == 0
    }

    /// Path segments in order.
    pub fn segments(&self) -> impl Iterator<Item = &[u8]> + '_ {
        self.active_bytes()
            .split(|byte| *byte == 0)
            .filter(|segment| !segment.is_empty())
    }

    /// Encoded relative-path length in bytes.
    pub const fn encoded_len(&self) -> usize {
        self.len
    }

    /// The parent directory, or root when this path has no parent.
    pub fn parent(&self) -> Self {
        match self.active_bytes().iter().rposition(|byte| *byte == 0) {
            Some(sep_index) => Self {
                bytes: Arc::clone(&self.bytes),
                len: sep_index,
            },
            None => Self::root(),
        }
    }

    /// Whether `self` begins with all segments of `prefix`.
    pub fn starts_with(&self, prefix: &Self) -> bool {
        if prefix.is_root() {
            return true;
        }
        let self_bytes = self.active_bytes();
        let prefix_bytes = prefix.active_bytes();
        self_bytes.starts_with(prefix_bytes)
            && (self_bytes.len() == prefix_bytes.len()
                || self_bytes.get(prefix_bytes.len()) == Some(&0))
    }

    /// Encodes the path with `/` separators. The root encodes as empty bytes.
    pub fn as_bytes(&self) -> Vec<u8> {
        self.active_bytes()
            .iter()
            .map(|&byte| if byte == 0 { b'/' } else { byte })
            .collect()
    }
}

impl PartialEq for StoragePath {
    fn eq(&self, other: &Self) -> bool {
        self.active_bytes() == other.active_bytes()
    }
}

impl Eq for StoragePath {}

impl PartialOrd for StoragePath {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for StoragePath {
    fn cmp(&self, other: &Self) -> Ordering {
        self.active_bytes().cmp(other.active_bytes())
    }
}

impl fmt::Debug for StoragePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoragePath")
            .field("bytes", &self.active_bytes())
            .finish()
    }
}

#[cfg(test)]
mod tests;
