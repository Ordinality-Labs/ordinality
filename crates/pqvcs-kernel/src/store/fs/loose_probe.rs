//! Active-algorithm loose-object probing and listing helpers for [`FsStore`].
//!
//! Avoids walking `HashAlgorithm::ALL`, hex-decoding filenames, or sorting
//! when deciding whether automatic post-save compaction should trigger.

use std::fs;
use std::io;
use std::path::Path;

use super::{FsStore, TEMP_PREFIX};
use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};

/// Fixed shard prefixes sampled for O(1) loose-object threshold estimation.
///
/// With 4 shards out of 256 (scale factor 64), below-threshold saves read at
/// most 4 shard directories instead of walking all 256 shards across both hash
/// trees.
const SAMPLE_SHARDS: [&str; 4] = ["00", "01", "02", "03"];
/// Extrapolation multiplier (`256 / SAMPLE_SHARDS.len()`).
const SAMPLE_SCALE: u64 = 64;
const _: () = assert!(SAMPLE_SHARDS.len() as u64 * SAMPLE_SCALE == 256);

/// Minimum custom count threshold eligible for O(1) shard sampling.
///
/// Below 256, a single loose object lands in only 1 of 256 shards, so we fall
/// back to an active-alg early-exit scan that stops as soon as the threshold
/// is reached.
const MIN_SAMPLED_COUNT_THRESHOLD: u64 = 256;

/// Minimum custom byte threshold eligible for O(1) shard sampling (256 KiB).
///
/// Below 256 KiB, a single file in an unsampled shard could cross the byte
/// threshold, so we fall back to an active-alg early-exit scan.
const MIN_SAMPLED_BYTES_THRESHOLD: u64 = 256 * 1024;

fn is_valid_shard_prefix(prefix: &str) -> bool {
    prefix.len() == 2
        && prefix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_loose_object_filename(name: &str, expected_rest_len: usize) -> bool {
    !name.starts_with(TEMP_PREFIX)
        && name.len() == expected_rest_len
        && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Scans a single shard directory for valid loose object files, accumulating
/// `count` and (only when `bytes_threshold > 0`) `bytes`, returning `Ok(true)`
/// immediately as soon as `count * scale >= count_threshold` or
/// `bytes * scale >= bytes_threshold`.
fn scan_shard_until_threshold(
    shard_path: &Path,
    expected_rest_len: usize,
    scale: u64,
    count_threshold: u64,
    bytes_threshold: u64,
    count: &mut u64,
    bytes: &mut u64,
) -> io::Result<bool> {
    let entries = match fs::read_dir(shard_path) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(rest) = name.to_str() else {
            continue;
        };
        if !is_loose_object_filename(rest, expected_rest_len) || !entry.file_type()?.is_file() {
            continue;
        }
        *count = count.saturating_add(1);
        if count_threshold > 0 && count.saturating_mul(scale) >= count_threshold {
            return Ok(true);
        }
        if bytes_threshold > 0 {
            let len = match entry.metadata() {
                Ok(meta) => meta.len(),
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            *bytes = bytes.saturating_add(len);
            if bytes.saturating_mul(scale) >= bytes_threshold {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

impl FsStore {
    /// Constant-time shard-sampled threshold probe restricted to `self.alg`.
    ///
    /// Returns `Ok(false)` immediately when both thresholds are `0`. For
    /// default and large thresholds (`count_threshold == 0 || >= 256` and
    /// `bytes_threshold == 0 || >= 256 KiB`), probes only a fixed 4-shard
    /// sample under `objects/<alg>/` and extrapolates by `64x`, early-exiting
    /// as soon as either threshold is crossed. For custom small thresholds,
    /// performs an early-exit scan over `objects/<alg>/` shards that stops as
    /// soon as either threshold is reached.
    pub fn probe_loose_objects_exceed_threshold(
        &self,
        count_threshold: u64,
        bytes_threshold: u64,
    ) -> Result<bool, KernelError> {
        if count_threshold == 0 && bytes_threshold == 0 {
            return Ok(false);
        }
        let use_sampling = (count_threshold == 0 || count_threshold >= MIN_SAMPLED_COUNT_THRESHOLD)
            && (bytes_threshold == 0 || bytes_threshold >= MIN_SAMPLED_BYTES_THRESHOLD);
        if !use_sampling {
            return self.loose_objects_exceed_threshold_exact(count_threshold, bytes_threshold);
        }

        let alg_dir = self.root.join("objects").join(self.alg.name());
        let expected_rest_len = self.alg.len().saturating_mul(2).saturating_sub(2);
        let mut sample_count: u64 = 0;
        let mut sample_bytes: u64 = 0;
        for shard in SAMPLE_SHARDS {
            if scan_shard_until_threshold(
                &alg_dir.join(shard),
                expected_rest_len,
                SAMPLE_SCALE,
                count_threshold,
                bytes_threshold,
                &mut sample_count,
                &mut sample_bytes,
            )? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Exact early-exit loose-object threshold check restricted to `self.alg`.
    ///
    /// Walks shard directories under `objects/<alg>/` without hex-decoding or
    /// sorting, stopping immediately once either `count_threshold` or
    /// `bytes_threshold` is reached.
    pub fn loose_objects_exceed_threshold_exact(
        &self,
        count_threshold: u64,
        bytes_threshold: u64,
    ) -> Result<bool, KernelError> {
        if count_threshold == 0 && bytes_threshold == 0 {
            return Ok(false);
        }
        let alg_dir = self.root.join("objects").join(self.alg.name());
        let shards = match fs::read_dir(&alg_dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let expected_rest_len = self.alg.len().saturating_mul(2).saturating_sub(2);
        let mut total_count: u64 = 0;
        let mut total_bytes: u64 = 0;
        for shard in shards {
            let shard = shard?;
            let shard_name = shard.file_name();
            let Some(prefix) = shard_name.to_str() else {
                continue;
            };
            if !is_valid_shard_prefix(prefix) || !shard.file_type()?.is_dir() {
                continue;
            }
            if scan_shard_until_threshold(
                &shard.path(),
                expected_rest_len,
                1,
                count_threshold,
                bytes_threshold,
                &mut total_count,
                &mut total_bytes,
            )? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Lists all loose objects stored under `<root>/objects/<self.alg>/`,
    /// returning each `(ObjectId, file_size_bytes)` in deterministic order.
    pub fn list_active_loose_objects(&self) -> Result<Vec<(ObjectId, u64)>, KernelError> {
        let mut out = Vec::new();
        self.collect_loose_objects_for_alg(self.alg, &mut out)?;
        out.sort_by(|a, b| a.0.digest().cmp(b.0.digest()));
        Ok(out)
    }

    pub(super) fn collect_loose_objects_for_alg(
        &self,
        alg: HashAlgorithm,
        out: &mut Vec<(ObjectId, u64)>,
    ) -> Result<(), KernelError> {
        let alg_dir = self.root.join("objects").join(alg.name());
        let shards = match fs::read_dir(&alg_dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let expected_rest_len = alg.len().saturating_mul(2).saturating_sub(2);
        for shard in shards {
            let shard = shard?;
            let shard_name = shard.file_name();
            let Some(prefix) = shard_name.to_str() else {
                continue;
            };
            if !is_valid_shard_prefix(prefix) || !shard.file_type()?.is_dir() {
                continue;
            }
            let entries = match fs::read_dir(shard.path()) {
                Ok(entries) => entries,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            for entry in entries {
                let entry = entry?;
                let name = entry.file_name();
                let Some(rest) = name.to_str() else {
                    continue;
                };
                if !is_loose_object_filename(rest, expected_rest_len)
                    || !entry.file_type()?.is_file()
                {
                    continue;
                }
                let full_hex = format!("{prefix}{rest}");
                let Ok(digest) = hex::decode(&full_hex) else {
                    continue;
                };
                if let Ok(id) = ObjectId::from_digest(alg, &digest) {
                    let len = match entry.metadata() {
                        Ok(meta) => meta.len(),
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(e.into()),
                    };
                    out.push((id, len));
                }
            }
        }
        Ok(())
    }
}
