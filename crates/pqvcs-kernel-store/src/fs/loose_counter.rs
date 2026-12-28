//! Advisory loose-object count and byte total cache for [`super::FsStore`].
//!
//! Stored at `<root>/loose-objects.cache` (outside `<root>/objects/` so the
//! content-addressed object tree remains pure). The file is strictly advisory:
//! object reads and verification never depend on it, writes never issue
//! `fsync`/`syncfs` barriers, and any missing, unreadable, corrupt, or
//! algorithm-mismatched file causes callers to fall back to one exact
//! [`super::FsStore::list_loose_objects`] scan to rebuild it.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::regular_file;

/// File name of the advisory loose-object counter inside `<root>/`.
pub(super) const LOOSE_COUNTER_FILE: &str = "loose-objects.cache";

/// Temporary file prefix used for atomic counter replacement inside `<root>/`.
const LOOSE_COUNTER_TEMP_PREFIX: &str = "loose-objects.cache.tmp-";

/// Magic header and schema version for `<root>/loose-objects.cache`.
const COUNTER_MAGIC: &[u8; 8] = b"ORDLSE\x00\x01";

/// Fixed serialized size in bytes:
/// 8-byte magic + 1-byte alg + 7-byte reserved + 8-byte count + 8-byte bytes + 8-byte checksum.
const COUNTER_LEN: usize = 40;
const CHECKSUM_OFFSET: usize = 32;
const MAX_TEMP_ATTEMPTS: u32 = 64;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Approximate loose-object count and total byte size tracked for one hash algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LooseObjectStats {
    /// Number of loose object files for the store's active hash algorithm.
    pub count: u64,
    /// Sum of loose object file sizes in bytes for the store's active hash algorithm.
    pub bytes: u64,
}

/// Path to the advisory loose-object counter file under `root`.
pub(super) fn counter_path(root: &Path) -> PathBuf {
    root.join(LOOSE_COUNTER_FILE)
}

/// Reads and validates `<root>/loose-objects.cache` for `expected_alg`.
///
/// Returns `None` if the file is missing, non-regular (e.g. symlink or FIFO),
/// truncated/oversized, corrupt, or recorded for a different hash algorithm.
pub(super) fn read_loose_counter(
    root: &Path,
    expected_alg: HashAlgorithm,
) -> Option<LooseObjectStats> {
    let path = counter_path(root);
    let (mut file, meta) = regular_file::open_with_metadata(&path, false).ok()?;
    if meta.len() != u64::try_from(COUNTER_LEN).ok()? {
        return None;
    }
    let mut buf = [0u8; COUNTER_LEN];
    file.read_exact(&mut buf).ok()?;
    decode_counter(&buf, expected_alg)
}

/// Best-effort atomic write of `<root>/loose-objects.cache` without `fsync`.
///
/// Never returns an error because the counter is strictly advisory.
pub(super) fn write_loose_counter(root: &Path, alg: HashAlgorithm, stats: LooseObjectStats) {
    let encoded = encode_counter(alg, stats);
    let Ok((temp_path, mut file)) = create_counter_temp(root) else {
        return;
    };
    let written = file.write_all(&encoded);
    drop(file);
    let target = counter_path(root);
    if written.is_err() || rename_with_retry(&temp_path, &target).is_err() {
        let _ = fs::remove_file(&temp_path);
    }
}

/// Increments an existing valid counter for `alg` by `(count, bytes)`.
///
/// If the counter file is missing, corrupt, or for a different algorithm, this
/// intentionally leaves it untouched so the next auto-pack check falls back to
/// one exact scan rather than seeding an inaccurate partial count from zero.
pub(super) fn record_loose_objects_added(root: &Path, alg: HashAlgorithm, count: u64, bytes: u64) {
    if count == 0 {
        return;
    }
    let Some(current) = read_loose_counter(root, alg) else {
        return;
    };
    write_loose_counter(
        root,
        alg,
        LooseObjectStats {
            count: current.count.saturating_add(count),
            bytes: current.bytes.saturating_add(bytes),
        },
    );
}

/// Decrements an existing valid counter for `alg` by `(count, bytes)`.
pub(super) fn record_loose_objects_removed(
    root: &Path,
    alg: HashAlgorithm,
    count: u64,
    bytes: u64,
) {
    if count == 0 {
        return;
    }
    let Some(current) = read_loose_counter(root, alg) else {
        return;
    };
    write_loose_counter(
        root,
        alg,
        LooseObjectStats {
            count: current.count.saturating_sub(count),
            bytes: current.bytes.saturating_sub(bytes),
        },
    );
}

fn create_counter_temp(root: &Path) -> io::Result<(PathBuf, File)> {
    let pid = super::cached_pid();
    let mut attempts: u32 = 0;
    loop {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = root.join(format!("{LOOSE_COUNTER_TEMP_PREFIX}{pid}-{n}"));
        attempts = attempts.saturating_add(1);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempts < MAX_TEMP_ATTEMPTS => {}
            Ok(file) => return Ok((path, file)),
            Err(e) => return Err(e),
        }
    }
}

fn alg_to_tag(alg: HashAlgorithm) -> u8 {
    match alg {
        HashAlgorithm::Sha384 => 0,
        HashAlgorithm::Sha512 => 1,
    }
}

fn tag_to_alg(tag: u8) -> Option<HashAlgorithm> {
    match tag {
        0 => Some(HashAlgorithm::Sha384),
        1 => Some(HashAlgorithm::Sha512),
        _ => None,
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn encode_counter(alg: HashAlgorithm, stats: LooseObjectStats) -> [u8; COUNTER_LEN] {
    let mut buf = [0u8; COUNTER_LEN];
    {
        let mut offset = 0usize;
        let mut write_slice = |src: &[u8]| {
            if let Some(dst) = buf.get_mut(offset..offset.saturating_add(src.len())) {
                dst.copy_from_slice(src);
            }
            offset = offset.saturating_add(src.len());
        };
        write_slice(COUNTER_MAGIC);
        write_slice(&[alg_to_tag(alg)]);
        write_slice(&[0u8; 7]);
        write_slice(&stats.count.to_le_bytes());
        write_slice(&stats.bytes.to_le_bytes());
    }
    let checksum = fnv1a_64(buf.get(..CHECKSUM_OFFSET).unwrap_or(&[]));
    if let Some(dst) = buf.get_mut(CHECKSUM_OFFSET..) {
        dst.copy_from_slice(&checksum.to_le_bytes());
    }
    buf
}

fn decode_counter(
    buf: &[u8; COUNTER_LEN],
    expected_alg: HashAlgorithm,
) -> Option<LooseObjectStats> {
    let (magic, rest) = buf.split_at_checked(8)?;
    if magic != COUNTER_MAGIC {
        return None;
    }
    let (alg_byte, rest) = rest.split_first()?;
    if tag_to_alg(*alg_byte) != Some(expected_alg) {
        return None;
    }
    let (reserved, rest) = rest.split_at_checked(7)?;
    if reserved.iter().any(|&b| b != 0) {
        return None;
    }
    let (count_bytes, rest) = rest.split_at_checked(8)?;
    let (bytes_bytes, checksum_bytes) = rest.split_at_checked(8)?;
    let expected_checksum = fnv1a_64(buf.get(..CHECKSUM_OFFSET)?);
    let stored_checksum = u64::from_le_bytes(checksum_bytes.try_into().ok()?);
    if stored_checksum != expected_checksum {
        return None;
    }
    Some(LooseObjectStats {
        count: u64::from_le_bytes(count_bytes.try_into().ok()?),
        bytes: u64::from_le_bytes(bytes_bytes.try_into().ok()?),
    })
}
