//! Git pack index v2 (`.idx`) reader with lazy header-only loading,
//! on-demand disk binary search, and automatic promotion to memory on hot
//! bulk workloads.

use std::cmp::Ordering;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use pqvcs_kernel::git::{GitId, ObjectFormat};

#[cfg(debug_assertions)]
use super::{record_idx_bytes_read, record_idx_promotion, record_idx_seek};

/// Pack index v2 magic bytes (`\xfftOc`).
const IDX_V2_MAGIC: [u8; 4] = [0xff, 0x74, 0x4f, 0x63];
/// Pack index v2 header + 256-entry fanout table size in bytes.
const IDX_HEADER_AND_FANOUT_LEN: usize = 8 + 256 * 4;
/// Maximum `.idx` file size promoted into memory (64 MiB).
const MAX_PACK_IDX_BYTES: u64 = 64 * 1024 * 1024;
/// `.idx` files at or below this threshold (256 KiB) are read into memory
/// eagerly on open so small repositories pay zero seeks during lookups.
const EAGER_LOAD_IDX_THRESHOLD: u64 = 256 * 1024;
/// Maximum remaining OID range size (in bytes) read in a single I/O call
/// during file-backed binary search.
const IDX_LINEAR_WINDOW_BYTES: usize = 4096;
/// Number of non-empty-bucket lookups on a file-backed index before promoting
/// it to in-memory storage (when `file_len <= MAX_PACK_IDX_BYTES`).
const IDX_PROMOTE_AFTER_LOOKUPS: usize = 64;

#[derive(Debug)]
struct IdxLayout {
    fanout: [u32; 256],
    object_count: u64,
    oids_offset: u64,
    offsets32_offset: u64,
    offsets64_offset: u64,
    offsets64_count: u64,
}

#[derive(Debug)]
enum PackIndexStorage {
    InMemory(Vec<u8>),
    FileBacked {
        file: File,
        file_len: u64,
        lookups: usize,
    },
}

/// Parsed Git pack index v2 (`.idx`) supporting SHA-1 and SHA-256 with 32-bit
/// and 64-bit packfile offsets.
#[derive(Debug)]
#[doc(hidden)]
pub struct PackIndex {
    format: ObjectFormat,
    fanout: [u32; 256],
    storage: PackIndexStorage,
    object_count: u64,
    oids_offset: u64,
    offsets32_offset: u64,
    offsets64_offset: u64,
    offsets64_count: u64,
}

impl PackIndex {
    /// Parses a pack index v2 byte buffer for the given [`ObjectFormat`].
    pub fn parse(data: Vec<u8>, format: ObjectFormat) -> Option<Self> {
        let header_slice = data.get(..IDX_HEADER_AND_FANOUT_LEN)?;
        let header: &[u8; IDX_HEADER_AND_FANOUT_LEN] = header_slice.try_into().ok()?;
        let file_len = u64::try_from(data.len()).ok()?;
        let layout = parse_header_and_layout(header, file_len, format)?;
        Some(Self {
            format,
            fanout: layout.fanout,
            storage: PackIndexStorage::InMemory(data),
            object_count: layout.object_count,
            oids_offset: layout.oids_offset,
            offsets32_offset: layout.offsets32_offset,
            offsets64_offset: layout.offsets64_offset,
            offsets64_count: layout.offsets64_count,
        })
    }

    /// Opens a pack index v2 file on disk for the given [`ObjectFormat`].
    ///
    /// Small `.idx` files (`<= 256 KiB`) are read into memory eagerly. Larger
    /// files read only the 1,032-byte header and fanout table, validate file
    /// bounds, and keep the file handle open for on-demand binary search.
    pub fn open(path: &Path, format: ObjectFormat) -> Option<Self> {
        let mut file = File::open(path).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() {
            return None;
        }
        let file_len = meta.len();
        let min_header = u64::try_from(IDX_HEADER_AND_FANOUT_LEN).ok()?;
        if file_len < min_header {
            return None;
        }

        if file_len <= EAGER_LOAD_IDX_THRESHOLD {
            let cap = usize::try_from(file_len).ok()?;
            let mut data = vec![0u8; cap];
            file.read_exact(&mut data).ok()?;
            #[cfg(debug_assertions)]
            record_idx_bytes_read(data.len());
            return Self::parse(data, format);
        }

        let mut header = [0u8; IDX_HEADER_AND_FANOUT_LEN];
        file.read_exact(&mut header).ok()?;
        #[cfg(debug_assertions)]
        record_idx_bytes_read(header.len());
        let layout = parse_header_and_layout(&header, file_len, format)?;
        Some(Self {
            format,
            fanout: layout.fanout,
            storage: PackIndexStorage::FileBacked {
                file,
                file_len,
                lookups: 0,
            },
            object_count: layout.object_count,
            oids_offset: layout.oids_offset,
            offsets32_offset: layout.offsets32_offset,
            offsets64_offset: layout.offsets64_offset,
            offsets64_count: layout.offsets64_count,
        })
    }

    /// Looks up `id` via fanout-bounded binary search and returns its byte
    /// offset in the corresponding `.pack` file, resolving 64-bit offsets when
    /// the MSB of the 32-bit offset entry is set.
    pub fn find_offset(&mut self, id: &GitId) -> Option<u64> {
        if id.format() != self.format || self.object_count == 0 {
            return None;
        }
        let target = id.bytes();
        let hash_len = self.format.digest_len();
        let first_byte = usize::from(*target.first()?);

        let lo = if first_byte == 0 {
            0u64
        } else {
            u64::from(*self.fanout.get(first_byte.checked_sub(1)?)?)
        };
        let hi = u64::from(*self.fanout.get(first_byte)?);
        if lo >= hi || hi > self.object_count {
            return None;
        }

        // Promote hot file-backed indexes into memory during bulk workloads.
        let should_promote = match &mut self.storage {
            PackIndexStorage::InMemory(_) => false,
            PackIndexStorage::FileBacked {
                file_len, lookups, ..
            } => {
                *lookups = lookups.saturating_add(1);
                *lookups >= IDX_PROMOTE_AFTER_LOOKUPS && *file_len <= MAX_PACK_IDX_BYTES
            }
        };
        if should_promote {
            self.promote_to_memory()?;
        }

        match &mut self.storage {
            PackIndexStorage::InMemory(data) => find_offset_in_memory(
                data,
                target,
                hash_len,
                lo,
                hi,
                self.oids_offset,
                self.offsets32_offset,
                self.offsets64_offset,
                self.offsets64_count,
            ),
            PackIndexStorage::FileBacked { file, .. } => find_offset_in_file(
                file,
                target,
                hash_len,
                lo,
                hi,
                self.oids_offset,
                self.offsets32_offset,
                self.offsets64_offset,
                self.offsets64_count,
            ),
        }
    }

    fn promote_to_memory(&mut self) -> Option<()> {
        let PackIndexStorage::FileBacked { file, file_len, .. } = &mut self.storage else {
            return Some(());
        };
        let cap = usize::try_from(*file_len).ok()?;
        let mut data = vec![0u8; cap];
        file.seek(SeekFrom::Start(0)).ok()?;
        #[cfg(debug_assertions)]
        record_idx_seek();
        file.read_exact(&mut data).ok()?;
        #[cfg(debug_assertions)]
        {
            record_idx_bytes_read(data.len());
            record_idx_promotion();
        }
        self.storage = PackIndexStorage::InMemory(data);
        Some(())
    }
}

fn parse_header_and_layout(
    header: &[u8; IDX_HEADER_AND_FANOUT_LEN],
    file_len: u64,
    format: ObjectFormat,
) -> Option<IdxLayout> {
    if header.get(0..4) != Some(&IDX_V2_MAGIC) {
        return None;
    }
    let version = read_be_u32(header, 4)?;
    if version != 2 {
        return None;
    }

    // Validate that the 256-entry fanout table is monotonically non-decreasing.
    let mut fanout = [0u32; 256];
    let mut prev = 0u32;
    for (i, slot) in fanout.iter_mut().enumerate() {
        let offset = 8usize.checked_add(i.checked_mul(4)?)?;
        let val = read_be_u32(header, offset)?;
        if val < prev {
            return None;
        }
        *slot = val;
        prev = val;
    }
    let object_count = u64::from(prev);

    let hash_len = u64::try_from(format.digest_len()).ok()?;
    let oids_offset = u64::try_from(IDX_HEADER_AND_FANOUT_LEN).ok()?;
    let oids_len = object_count.checked_mul(hash_len)?;
    let crc_offset = oids_offset.checked_add(oids_len)?;
    let crc_len = object_count.checked_mul(4)?;
    let offsets32_offset = crc_offset.checked_add(crc_len)?;
    let offsets32_len = object_count.checked_mul(4)?;
    let offsets64_offset = offsets32_offset.checked_add(offsets32_len)?;
    let trailer_len = hash_len.checked_mul(2)?;
    let min_len = offsets64_offset.checked_add(trailer_len)?;
    if file_len < min_len {
        return None;
    }
    let large_bytes = file_len.checked_sub(min_len)?;
    if large_bytes.checked_rem(8)? != 0 {
        return None;
    }
    let offsets64_count = large_bytes.checked_div(8)?;

    Some(IdxLayout {
        fanout,
        object_count,
        oids_offset,
        offsets32_offset,
        offsets64_offset,
        offsets64_count,
    })
}

#[allow(clippy::too_many_arguments)]
fn find_offset_in_memory(
    data: &[u8],
    target: &[u8],
    hash_len: usize,
    lo: u64,
    hi: u64,
    oids_offset: u64,
    offsets32_offset: u64,
    offsets64_offset: u64,
    offsets64_count: u64,
) -> Option<u64> {
    let oids_off = usize::try_from(oids_offset).ok()?;
    let mut left = usize::try_from(lo).ok()?;
    let mut right = usize::try_from(hi).ok()?;
    while left < right {
        let mid = left.checked_add(right.checked_sub(left)?.checked_div(2)?)?;
        let oid_start = oids_off.checked_add(mid.checked_mul(hash_len)?)?;
        let oid_end = oid_start.checked_add(hash_len)?;
        let candidate = data.get(oid_start..oid_end)?;
        match candidate.cmp(target) {
            Ordering::Less => left = mid.checked_add(1)?,
            Ordering::Greater => right = mid,
            Ordering::Equal => {
                return offset_at_in_memory(
                    data,
                    u64::try_from(mid).ok()?,
                    offsets32_offset,
                    offsets64_offset,
                    offsets64_count,
                );
            }
        }
    }
    None
}

fn offset_at_in_memory(
    data: &[u8],
    index: u64,
    offsets32_offset: u64,
    offsets64_offset: u64,
    offsets64_count: u64,
) -> Option<u64> {
    let pos = usize::try_from(offsets32_offset.checked_add(index.checked_mul(4)?)?).ok()?;
    let raw = read_be_u32(data, pos)?;
    if (raw & 0x8000_0000) == 0 {
        Some(u64::from(raw))
    } else {
        let large_idx = u64::from(raw & 0x7fff_ffff);
        if large_idx >= offsets64_count {
            return None;
        }
        let pos64 =
            usize::try_from(offsets64_offset.checked_add(large_idx.checked_mul(8)?)?).ok()?;
        read_be_u64(data, pos64)
    }
}

#[allow(clippy::too_many_arguments)]
fn find_offset_in_file(
    file: &mut File,
    target: &[u8],
    hash_len: usize,
    lo: u64,
    hi: u64,
    oids_offset: u64,
    offsets32_offset: u64,
    offsets64_offset: u64,
    offsets64_count: u64,
) -> Option<u64> {
    let hash_len_u64 = u64::try_from(hash_len).ok()?;
    let window_threshold = u64::try_from(IDX_LINEAR_WINDOW_BYTES).ok()?;
    let mut left = lo;
    let mut right = hi;
    let mut oid_buf = [0u8; 32];
    let oid_slice = oid_buf.get_mut(..hash_len)?;

    while left < right {
        let remaining = right.checked_sub(left)?;
        let remaining_bytes = remaining.checked_mul(hash_len_u64)?;
        if remaining_bytes <= window_threshold {
            let window_len = usize::try_from(remaining_bytes).ok()?;
            let mut window = [0u8; IDX_LINEAR_WINDOW_BYTES];
            let window_slice = window.get_mut(..window_len)?;
            let window_start = oids_offset.checked_add(left.checked_mul(hash_len_u64)?)?;
            file.seek(SeekFrom::Start(window_start)).ok()?;
            #[cfg(debug_assertions)]
            record_idx_seek();
            file.read_exact(window_slice).ok()?;
            #[cfg(debug_assertions)]
            record_idx_bytes_read(window_slice.len());

            let mut w_left = 0usize;
            let mut w_right = usize::try_from(remaining).ok()?;
            while w_left < w_right {
                let w_mid = w_left.checked_add(w_right.checked_sub(w_left)?.checked_div(2)?)?;
                let start = w_mid.checked_mul(hash_len)?;
                let end = start.checked_add(hash_len)?;
                let candidate = window_slice.get(start..end)?;
                match candidate.cmp(target) {
                    Ordering::Less => w_left = w_mid.checked_add(1)?,
                    Ordering::Greater => w_right = w_mid,
                    Ordering::Equal => {
                        let matched_idx = left.checked_add(u64::try_from(w_mid).ok()?)?;
                        return offset_at_file(
                            file,
                            matched_idx,
                            offsets32_offset,
                            offsets64_offset,
                            offsets64_count,
                        );
                    }
                }
            }
            return None;
        }

        let mid = left.checked_add(remaining.checked_div(2)?)?;
        let oid_pos = oids_offset.checked_add(mid.checked_mul(hash_len_u64)?)?;
        file.seek(SeekFrom::Start(oid_pos)).ok()?;
        #[cfg(debug_assertions)]
        record_idx_seek();
        file.read_exact(oid_slice).ok()?;
        #[cfg(debug_assertions)]
        record_idx_bytes_read(oid_slice.len());

        match (&*oid_slice).cmp(target) {
            Ordering::Less => left = mid.checked_add(1)?,
            Ordering::Greater => right = mid,
            Ordering::Equal => {
                return offset_at_file(
                    file,
                    mid,
                    offsets32_offset,
                    offsets64_offset,
                    offsets64_count,
                );
            }
        }
    }
    None
}

fn offset_at_file(
    file: &mut File,
    index: u64,
    offsets32_offset: u64,
    offsets64_offset: u64,
    offsets64_count: u64,
) -> Option<u64> {
    let pos32 = offsets32_offset.checked_add(index.checked_mul(4)?)?;
    file.seek(SeekFrom::Start(pos32)).ok()?;
    #[cfg(debug_assertions)]
    record_idx_seek();
    let mut buf4 = [0u8; 4];
    file.read_exact(&mut buf4).ok()?;
    #[cfg(debug_assertions)]
    record_idx_bytes_read(buf4.len());
    let raw = u32::from_be_bytes(buf4);
    if (raw & 0x8000_0000) == 0 {
        Some(u64::from(raw))
    } else {
        let large_idx = u64::from(raw & 0x7fff_ffff);
        if large_idx >= offsets64_count {
            return None;
        }
        let pos64 = offsets64_offset.checked_add(large_idx.checked_mul(8)?)?;
        file.seek(SeekFrom::Start(pos64)).ok()?;
        #[cfg(debug_assertions)]
        record_idx_seek();
        let mut buf8 = [0u8; 8];
        file.read_exact(&mut buf8).ok()?;
        #[cfg(debug_assertions)]
        record_idx_bytes_read(buf8.len());
        Some(u64::from_be_bytes(buf8))
    }
}

pub(super) fn read_be_u32(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes: [u8; 4] = data.get(offset..end)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn read_be_u64(data: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let bytes: [u8; 8] = data.get(offset..end)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}
