//! `pqvcs-server-foundation-test-support`: dev-only in-memory [`StorageFs`] and
//! [`FloorStorageFs`] test double shared across server crate test suites.
//!
//! This crate is never a normal or build dependency of any workspace crate.

#![forbid(unsafe_code)]
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[cfg(not(debug_assertions))]
compile_error!(
    "pqvcs-server-foundation-test-support is dev-only and must never be compiled into a release build"
);

use std::collections::BTreeMap;

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::{
    CreateExclusiveOutcome, FenceToken, FloorStorageFs, PublishMode, PublishReceipt, StorageFs,
    StorageObjectMetadata, StoragePath, DEFAULT_MAX_OBJECT_BYTES,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoopStorageMode {
    Failing,
    NotFound,
    Succeeding,
}

/// No-op [`StorageFs`] stub with constructors for error-returning and
/// success-returning test doubles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoopStorageFs {
    mode: NoopStorageMode,
}

impl NoopStorageFs {
    /// Returns a no-op stub whose read/stat return `NotFound`,
    /// `create_exclusive` returns `AlreadyExists`, `publish` returns
    /// `Corrupted`, and `sync_dir` succeeds.
    pub const fn failing() -> Self {
        Self {
            mode: NoopStorageMode::Failing,
        }
    }

    /// Returns a no-op stub whose read, stat, create, and publish methods all
    /// return `NotFound` while `sync_dir` succeeds.
    pub const fn not_found() -> Self {
        Self {
            mode: NoopStorageMode::NotFound,
        }
    }

    /// Returns a no-op stub whose `read_at` returns `Ok(0)`, `stat` returns
    /// `NotFound`, `create_exclusive` and `sync_dir` return `Ok(())`, and
    /// `publish` returns a fixed receipt `(generation: 1, fence: 1)`.
    pub const fn succeeding() -> Self {
        Self {
            mode: NoopStorageMode::Succeeding,
        }
    }
}

impl Default for NoopStorageFs {
    fn default() -> Self {
        Self::failing()
    }
}

impl StorageFs for NoopStorageFs {
    fn read_at(
        &mut self,
        _path: &StoragePath,
        _offset: u64,
        _buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        match self.mode {
            NoopStorageMode::Failing | NoopStorageMode::NotFound => Err(StorageFailure::NotFound),
            NoopStorageMode::Succeeding => Ok(0),
        }
    }

    fn stat(&mut self, _path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        Err(StorageFailure::NotFound)
    }

    fn create_exclusive(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        match self.mode {
            NoopStorageMode::Failing => Err(StorageFailure::AlreadyExists),
            NoopStorageMode::NotFound => Err(StorageFailure::NotFound),
            NoopStorageMode::Succeeding => Ok(()),
        }
    }

    fn publish(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
        _mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        match self.mode {
            NoopStorageMode::Failing => Err(StorageFailure::Corrupted),
            NoopStorageMode::NotFound => Err(StorageFailure::NotFound),
            NoopStorageMode::Succeeding => Ok(PublishReceipt {
                generation: 1,
                fence: FenceToken::new(1),
            }),
        }
    }

    fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
        Ok(())
    }
}

/// In-memory [`StorageFs`] and [`FloorStorageFs`] test double with call
/// counters, optional limits, recording hooks, and fault-injection toggles.
#[derive(Debug, Default)]
pub struct MockFloorFs {
    pub objects: BTreeMap<StoragePath, (Vec<u8>, u64, u64)>,
    pub create_single_calls: usize,
    pub create_batch_calls: usize,
    pub last_batch_len: usize,
    pub sync_dirs_calls: Vec<Vec<StoragePath>>,
    pub truncate_outcomes: bool,
    pub corrupt_path: Option<StoragePath>,
    pub max_read_bytes: Option<usize>,
    pub max_object_bytes: Option<usize>,
    pub eof_out_of_range: bool,
    pub initial_publish_fence: Option<u64>,
    pub sync_failures: usize,
    pub fail_sync_dir_once: Option<(StoragePath, StorageFailure)>,
    pub fail_create_once: Option<StorageFailure>,
    pub synced_dirs: Vec<StoragePath>,
    pub bytes_read: BTreeMap<StoragePath, usize>,
    pub track_bytes_read: bool,
    pub events: Vec<String>,
    pub record_events: bool,
    pub publish_race_once: Option<(StoragePath, Vec<u8>)>,
}

impl MockFloorFs {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bytes(&self, path: &StoragePath) -> Option<&[u8]> {
        self.objects.get(path).map(|(bytes, _, _)| bytes.as_slice())
    }

    pub fn file_len(&self, path: &StoragePath) -> Option<usize> {
        self.objects.get(path).map(|(bytes, _, _)| bytes.len())
    }

    pub fn insert_raw(&mut self, path: &StoragePath, bytes: Vec<u8>) {
        let next_gen = self
            .objects
            .get(path)
            .map_or(1, |(_, generation, _)| generation.saturating_add(1));
        self.objects
            .insert(path.clone(), (bytes, next_gen, next_gen));
    }

    pub fn event_count(&self, kind: &str, path: &StoragePath) -> usize {
        let needle = format!("{kind}:{}", String::from_utf8_lossy(&path.as_bytes()));
        self.events.iter().filter(|event| **event == needle).count()
    }

    pub fn bytes_read_for(&self, path: &StoragePath) -> usize {
        self.bytes_read.get(path).copied().unwrap_or(0)
    }

    fn record_event(&mut self, kind: &str, path: &StoragePath) {
        self.events.push(format!(
            "{kind}:{}",
            String::from_utf8_lossy(&path.as_bytes())
        ));
    }

    fn check_object_size(&self, bytes: &[u8]) -> Result<(), StorageFailure> {
        if let Some(limit) = self.max_object_bytes
            && bytes.len() > limit
        {
            return Err(StorageFailure::BoundsExceeded);
        }
        Ok(())
    }
}

impl StorageFs for MockFloorFs {
    fn max_read_bytes(&self) -> usize {
        self.max_read_bytes.unwrap_or(usize::MAX)
    }

    fn max_object_bytes(&self) -> usize {
        self.max_object_bytes.unwrap_or(DEFAULT_MAX_OBJECT_BYTES)
    }

    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        if offset == 0 && self.record_events {
            self.record_event("read_start", path);
        }
        let Some((bytes, _, _)) = self.objects.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        let start = if self.eof_out_of_range {
            let start = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
            if start >= bytes.len() {
                return Err(StorageFailure::OutOfRange);
            }
            start
        } else {
            let start = usize::try_from(offset).unwrap_or(bytes.len());
            if start >= bytes.len() {
                return Ok(0);
            }
            start
        };
        let slice = &bytes[start..];
        let n = slice.len().min(buf.len());
        buf[..n].copy_from_slice(&slice[..n]);
        if self.corrupt_path.as_ref() == Some(path) && n > 0 {
            buf[0] ^= 0xff;
        }
        if self.track_bytes_read {
            *self.bytes_read.entry(path.clone()).or_default() += n;
        }
        Ok(n)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        let Some((_, generation, fence)) = self.objects.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        Ok(StorageObjectMetadata {
            generation: *generation,
            fence: FenceToken::new(*fence),
        })
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.create_single_calls += 1;
        if self.record_events {
            self.record_event("create", path);
        }
        if let Some(err) = self.fail_create_once.take() {
            return Err(err);
        }
        self.check_object_size(bytes)?;
        if self.objects.contains_key(path) {
            return Err(StorageFailure::AlreadyExists);
        }
        self.objects.insert(path.clone(), (bytes.to_vec(), 1, 1));
        Ok(())
    }

    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        self.create_batch_calls += 1;
        self.last_batch_len = items.len();
        let mut outcomes = Vec::with_capacity(items.len());
        for (path, bytes) in items {
            if self.record_events {
                self.record_event("create", path);
            }
            if let Some(err) = self.fail_create_once.take() {
                return Err(err);
            }
            self.check_object_size(bytes)?;
            if self.objects.contains_key(*path) {
                outcomes.push(CreateExclusiveOutcome::AlreadyExists);
            } else {
                self.objects
                    .insert((*path).clone(), ((*bytes).to_vec(), 1, 1));
                outcomes.push(CreateExclusiveOutcome::Created);
            }
        }
        if self.truncate_outcomes {
            outcomes.pop();
        }
        Ok(outcomes)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        if let Some((race_path, race_bytes)) = self.publish_race_once.take() {
            if race_path == *path && bytes != race_bytes.as_slice() {
                let race_mode = match self.objects.get(path) {
                    Some((_, generation, fence)) => PublishMode::ReplaceExpected {
                        generation: *generation,
                        fence: FenceToken::new(*fence),
                    },
                    None => PublishMode::NoReplace,
                };
                self.publish(path, &race_bytes, race_mode)?;
            } else {
                self.publish_race_once = Some((race_path, race_bytes));
            }
        }
        if self.record_events {
            self.record_event("publish", path);
        }
        self.check_object_size(bytes)?;
        let (generation, fence) = match mode {
            PublishMode::NoReplace => {
                if self.objects.contains_key(path) {
                    return Err(StorageFailure::AlreadyExists);
                }
                (1, self.initial_publish_fence.unwrap_or(1))
            }
            PublishMode::ReplaceExpected { generation, fence } => {
                let Some((_, g, f)) = self.objects.get(path) else {
                    return Err(StorageFailure::NotFound);
                };
                if *g != generation {
                    return Err(StorageFailure::GenerationMismatch {
                        expected: generation,
                        actual: *g,
                    });
                }
                if *f != fence.get() {
                    return Err(StorageFailure::FenceMismatch {
                        expected: fence.get(),
                        actual: *f,
                    });
                }
                (generation + 1, fence.get() + 1)
            }
        };
        self.objects
            .insert(path.clone(), (bytes.to_vec(), generation, fence));
        Ok(PublishReceipt {
            generation,
            fence: FenceToken::new(fence),
        })
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        if self.record_events {
            self.record_event("sync", path);
        }
        if self.sync_failures > 0 {
            self.sync_failures -= 1;
            return Err(StorageFailure::Cancelled);
        }
        if let Some((target, err)) = self.fail_sync_dir_once.take() {
            if target == *path {
                return Err(err);
            }
            self.fail_sync_dir_once = Some((target, err));
        }
        self.synced_dirs.push(path.clone());
        Ok(())
    }

    fn sync_dirs(&mut self, paths: &[&StoragePath]) -> Result<(), StorageFailure> {
        self.sync_dirs_calls
            .push(paths.iter().map(|p| (*p).clone()).collect());
        for path in paths {
            self.sync_dir(path)?;
        }
        Ok(())
    }
}

impl FloorStorageFs for MockFloorFs {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        let Some((_, generation, fence)) = self.objects.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        Ok((*generation, FenceToken::new(*fence)))
    }
}
