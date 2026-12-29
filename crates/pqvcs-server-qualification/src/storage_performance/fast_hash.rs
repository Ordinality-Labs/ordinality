//! Crate-private deterministic fast hasher and group contiguity validation for
//! bounded offline DF-02 qualification checks.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hash, Hasher};

use super::{StorageGroupEntry, StoragePerformanceError};

const FX_MULTIPLIER: u64 = 0x517c_c1b7_2722_0a95;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct StorageGroupKey(pub(super) [u8; 16], pub(super) u64);

impl Hash for StorageGroupKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
        state.write_u64(self.1);
    }
}

/// Deterministic non-cryptographic hasher for bounded offline qualification tables.
#[derive(Debug, Default)]
pub(super) struct FastHasher {
    state: u64,
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.state
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        if let [a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7] = *bytes {
            let w0 = u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7]);
            let w1 = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
            let h = (self.state.rotate_left(5) ^ w0).wrapping_mul(FX_MULTIPLIER);
            self.state = (h.rotate_left(5) ^ w1).wrapping_mul(FX_MULTIPLIER);
            return;
        }
        match bytes.as_chunks::<8>() {
            (&[w0, w1, w2, w3, w4, w5], &[]) => {
                let mut h = self.state;
                h = (h.rotate_left(5) ^ u64::from_le_bytes(w0)).wrapping_mul(FX_MULTIPLIER);
                h = (h.rotate_left(5) ^ u64::from_le_bytes(w1)).wrapping_mul(FX_MULTIPLIER);
                h = (h.rotate_left(5) ^ u64::from_le_bytes(w2)).wrapping_mul(FX_MULTIPLIER);
                h = (h.rotate_left(5) ^ u64::from_le_bytes(w3)).wrapping_mul(FX_MULTIPLIER);
                h = (h.rotate_left(5) ^ u64::from_le_bytes(w4)).wrapping_mul(FX_MULTIPLIER);
                h = (h.rotate_left(5) ^ u64::from_le_bytes(w5)).wrapping_mul(FX_MULTIPLIER);
                self.state = h;
            }
            (chunks, remainder) => {
                let mut h = self.state;
                for &word in chunks {
                    h = (h.rotate_left(5) ^ u64::from_le_bytes(word)).wrapping_mul(FX_MULTIPLIER);
                }
                if !remainder.is_empty() {
                    let mut tail = 0u64;
                    for &byte in remainder {
                        tail = tail.rotate_left(8) | u64::from(byte);
                    }
                    h = (h.rotate_left(5) ^ tail).wrapping_mul(FX_MULTIPLIER);
                }
                self.state = h;
            }
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.state = (self.state.rotate_left(5) ^ u64::from(i)).wrapping_mul(FX_MULTIPLIER);
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.state = (self.state.rotate_left(5) ^ u64::from(i)).wrapping_mul(FX_MULTIPLIER);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.state = (self.state.rotate_left(5) ^ u64::from(i)).wrapping_mul(FX_MULTIPLIER);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.state = (self.state.rotate_left(5) ^ i).wrapping_mul(FX_MULTIPLIER);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.state = (self.state.rotate_left(5) ^ u64::try_from(i).unwrap_or(u64::MAX))
            .wrapping_mul(FX_MULTIPLIER);
    }
}

/// Deterministic `BuildHasher` producing [`FastHasher`] instances.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct FastBuildHasher;

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher::default()
    }
}

pub(super) type FastHashMap<K, V> = HashMap<K, V, FastBuildHasher>;
pub(super) type FastHashSet<T> = HashSet<T, FastBuildHasher>;

#[derive(Debug, Clone, Copy)]
struct RepoSerialRange {
    min_serial: u64,
    max_serial: u64,
    count: u64,
}

impl RepoSerialRange {
    #[inline]
    fn new(serial: u64) -> Self {
        Self {
            min_serial: serial,
            max_serial: serial,
            count: 1,
        }
    }

    #[inline]
    fn record(&mut self, serial: u64) {
        if serial < self.min_serial {
            self.min_serial = serial;
        }
        if serial > self.max_serial {
            self.max_serial = serial;
        }
        self.count = self.count.saturating_add(1);
    }

    #[inline]
    fn is_contiguous(self) -> bool {
        self.max_serial.checked_sub(self.min_serial) == self.count.checked_sub(1)
    }
}

/// Validates in a single pass that every sealed group contains `expected_frames`
/// distinct promises, no serial overflows `u64::MAX`, and each repository's
/// distinct group serials form a contiguous sequence.
pub(super) fn validate_group_contiguity(
    groups: &FastHashMap<StorageGroupKey, StorageGroupEntry>,
    expected_frames: usize,
) -> Result<(), StoragePerformanceError> {
    let mut single_repo: Option<([u8; 16], RepoSerialRange)> = None;
    let mut multi_repos: Option<FastHashMap<[u8; 16], RepoSerialRange>> = None;

    for (&StorageGroupKey(repository, serial), entry) in groups {
        if entry.promises.len() != expected_frames {
            return Err(StoragePerformanceError::GroupSweepMismatch);
        }
        if serial.checked_add(1).is_none() {
            return Err(StoragePerformanceError::GroupSweepMismatch);
        }

        if let Some(repos) = multi_repos.as_mut() {
            match repos.entry(repository) {
                Entry::Vacant(vacant) => {
                    vacant.insert(RepoSerialRange::new(serial));
                }
                Entry::Occupied(mut occupied) => {
                    occupied.get_mut().record(serial);
                }
            }
        } else if let Some((first_repo, range)) = single_repo.as_mut() {
            if *first_repo == repository {
                range.record(serial);
            } else {
                let mut repos = FastHashMap::with_capacity_and_hasher(4, FastBuildHasher);
                repos.insert(*first_repo, *range);
                repos.insert(repository, RepoSerialRange::new(serial));
                single_repo = None;
                multi_repos = Some(repos);
            }
        } else {
            single_repo = Some((repository, RepoSerialRange::new(serial)));
        }
    }

    if let Some((_, range)) = single_repo {
        if !range.is_contiguous() {
            return Err(StoragePerformanceError::GroupSweepMismatch);
        }
    } else if let Some(repos) = multi_repos {
        for range in repos.values() {
            if !range.is_contiguous() {
                return Err(StoragePerformanceError::GroupSweepMismatch);
            }
        }
    }
    Ok(())
}
