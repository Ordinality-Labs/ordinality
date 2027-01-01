//! Binary snapshot serialization and restoration for [`super::SimFs`].
//!
//! Intended strictly for dev/test fixture caching across isolated test
//! processes. Preserves volatile files, durable files, dirty directory
//! markers, synced directories, storage counters, byte/metadata counters,
//! operation ordinals, crash mode, post-crash state epoch, and next create
//! fence tokens.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use pqvcs_server_foundation::storage::{FenceToken, StoragePath};

use super::{CrashMode, SimFs, SimFsFileEntry};
use crate::storage::SimStorageCounts;

const SIMFS_SNAPSHOT_MAGIC: [u8; 4] = *b"OSFS";
const SIMFS_SNAPSHOT_VERSION: u32 = 1;

struct SnapshotWriter {
    buf: Vec<u8>,
}

impl SnapshotWriter {
    fn new() -> Self {
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(&SIMFS_SNAPSHOT_MAGIC);
        buf.extend_from_slice(&SIMFS_SNAPSHOT_VERSION.to_le_bytes());
        Self { buf }
    }

    fn write_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    fn write_bool(&mut self, value: bool) {
        self.write_u8(u8::from(value));
    }

    fn write_u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    fn write_len(&mut self, len: usize) {
        let len = u64::try_from(len).unwrap_or(u64::MAX);
        self.write_u64(len);
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        self.write_len(bytes.len());
        self.buf.extend_from_slice(bytes);
    }

    fn write_path(&mut self, path: &StoragePath) {
        let bytes = path.as_bytes();
        self.write_bytes(&bytes);
    }

    fn write_file_map(&mut self, files: &BTreeMap<StoragePath, SimFsFileEntry>) {
        self.write_len(files.len());
        for (path, entry) in files {
            self.write_path(path);
            self.write_bytes(entry.bytes.as_ref());
            self.write_u64(entry.generation);
            self.write_u64(entry.fence.get());
            self.write_bool(entry.data_durable);
        }
    }

    fn write_durable_map(
        &mut self,
        durable: &BTreeMap<StoragePath, SimFsFileEntry>,
        volatile: &BTreeMap<StoragePath, SimFsFileEntry>,
    ) {
        self.write_len(durable.len());
        for (path, entry) in durable {
            self.write_path(path);
            if volatile.get(path) == Some(entry) {
                self.write_bool(true);
            } else {
                self.write_bool(false);
                self.write_bytes(entry.bytes.as_ref());
                self.write_u64(entry.generation);
                self.write_u64(entry.fence.get());
                self.write_bool(entry.data_durable);
            }
        }
    }

    fn finish(self) -> Vec<u8> {
        self.buf
    }
}

struct SnapshotReader<'a> {
    rest: &'a [u8],
}

impl<'a> SnapshotReader<'a> {
    fn new(bytes: &'a [u8]) -> Option<Self> {
        let mut reader = Self { rest: bytes };
        if reader.read_fixed::<4>()? != SIMFS_SNAPSHOT_MAGIC {
            return None;
        }
        if reader.read_u32()? != SIMFS_SNAPSHOT_VERSION {
            return None;
        }
        Some(reader)
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.rest.split_at_checked(len)?;
        self.rest = tail;
        Some(head)
    }

    fn read_fixed<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn read_u8(&mut self) -> Option<u8> {
        Some(self.read_fixed::<1>()?[0])
    }

    fn read_bool(&mut self) -> Option<bool> {
        match self.read_u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    fn read_u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.read_fixed::<4>()?))
    }

    fn read_u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.read_fixed::<8>()?))
    }

    fn read_len(&mut self) -> Option<usize> {
        usize::try_from(self.read_u64()?).ok()
    }

    fn read_bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.read_len()?;
        self.take(len)
    }

    fn read_path(&mut self) -> Option<StoragePath> {
        let bytes = self.read_bytes()?;
        StoragePath::parse(bytes).ok()
    }

    fn read_file_map(&mut self) -> Option<BTreeMap<StoragePath, SimFsFileEntry>> {
        let count = self.read_len()?;
        if count > self.rest.len() {
            return None;
        }
        let mut files = BTreeMap::new();
        for _ in 0..count {
            let path = self.read_path()?;
            let bytes: Arc<[u8]> = Arc::from(self.read_bytes()?);
            let generation = self.read_u64()?;
            let fence = FenceToken::new(self.read_u64()?);
            let data_durable = self.read_bool()?;
            files.insert(
                path,
                SimFsFileEntry {
                    bytes,
                    generation,
                    fence,
                    data_durable,
                },
            );
        }
        Some(files)
    }

    fn read_durable_map(
        &mut self,
        volatile: &BTreeMap<StoragePath, SimFsFileEntry>,
    ) -> Option<BTreeMap<StoragePath, SimFsFileEntry>> {
        let count = self.read_len()?;
        if count > self.rest.len() {
            return None;
        }
        let mut files = BTreeMap::new();
        for _ in 0..count {
            let path = self.read_path()?;
            let entry = if self.read_bool()? {
                volatile.get(&path)?.clone()
            } else {
                let bytes: Arc<[u8]> = Arc::from(self.read_bytes()?);
                let generation = self.read_u64()?;
                let fence = FenceToken::new(self.read_u64()?);
                let data_durable = self.read_bool()?;
                SimFsFileEntry {
                    bytes,
                    generation,
                    fence,
                    data_durable,
                }
            };
            files.insert(path, entry);
        }
        Some(files)
    }

    fn finish(self) -> Option<()> {
        self.rest.is_empty().then_some(())
    }
}

impl SimFs {
    /// Encodes the deterministic filesystem state into a binary snapshot for
    /// cross-process test fixture caching.
    ///
    /// Preserves volatile files, durable files, dirty directory markers,
    /// synced directories, storage counters, byte and metadata counters,
    /// operation ordinals, crash mode, post-crash state epoch, and create
    /// fences. Active fault injections and transient crash-plan recorders are
    /// not serialized.
    pub fn encode_snapshot(&self) -> Vec<u8> {
        let mut writer = SnapshotWriter::new();
        writer.write_file_map(&self.volatile);
        writer.write_durable_map(&self.durable, &self.volatile);

        writer.write_len(self.dirty_by_dir.len());
        for (dir, children) in &self.dirty_by_dir {
            writer.write_path(dir);
            writer.write_len(children.len());
            for child in children {
                writer.write_path(child);
            }
        }

        writer.write_len(self.synced_dirs.len());
        for dir in &self.synced_dirs {
            writer.write_path(dir);
        }

        writer.write_u64(self.counts.read_at);
        writer.write_u64(self.counts.stat);
        writer.write_u64(self.counts.create_exclusive);
        writer.write_u64(self.counts.publish);
        writer.write_u64(self.counts.sync_dir);
        writer.write_u64(self.counts.list_prefix);
        writer.write_u64(self.counts.unlink);

        writer.write_u64(self.bytes_read);
        writer.write_u64(self.bytes_written);
        writer.write_u64(self.metadata_reads.get());
        writer.write_u64(self.operation_ordinal);
        writer.write_u64(self.post_crash_state_epoch);

        match self.crash_mode {
            CrashMode::DropUnsynced => writer.write_u8(0),
            CrashMode::KeepTornPrefix(prefix_len) => {
                writer.write_u8(1);
                writer.write_len(prefix_len);
            }
        }

        writer.write_len(self.next_create_fences.len());
        for (path, next_fence) in &self.next_create_fences {
            writer.write_path(path);
            writer.write_u64(*next_fence);
        }

        writer.finish()
    }

    /// Restores a [`SimFs`] from bytes previously produced by
    /// [`Self::encode_snapshot`]. Returns `None` on magic/version mismatch,
    /// invalid paths, truncated input, or trailing bytes.
    pub fn decode_snapshot(bytes: &[u8]) -> Option<Self> {
        let mut reader = SnapshotReader::new(bytes)?;
        let volatile = reader.read_file_map()?;
        let durable = reader.read_durable_map(&volatile)?;

        let dirty_dir_count = reader.read_len()?;
        if dirty_dir_count > reader.rest.len() {
            return None;
        }
        let mut dirty_by_dir = BTreeMap::new();
        for _ in 0..dirty_dir_count {
            let dir = reader.read_path()?;
            let child_count = reader.read_len()?;
            if child_count > reader.rest.len() {
                return None;
            }
            let mut children = BTreeSet::new();
            for _ in 0..child_count {
                children.insert(reader.read_path()?);
            }
            dirty_by_dir.insert(dir, children);
        }

        let synced_dir_count = reader.read_len()?;
        if synced_dir_count > reader.rest.len() {
            return None;
        }
        let mut synced_dirs = BTreeSet::new();
        for _ in 0..synced_dir_count {
            synced_dirs.insert(reader.read_path()?);
        }

        let counts = SimStorageCounts {
            read_at: reader.read_u64()?,
            stat: reader.read_u64()?,
            create_exclusive: reader.read_u64()?,
            publish: reader.read_u64()?,
            sync_dir: reader.read_u64()?,
            list_prefix: reader.read_u64()?,
            unlink: reader.read_u64()?,
        };

        let bytes_read = reader.read_u64()?;
        let bytes_written = reader.read_u64()?;
        let metadata_reads = Cell::new(reader.read_u64()?);
        let operation_ordinal = reader.read_u64()?;
        let post_crash_state_epoch = reader.read_u64()?;

        let crash_mode = match reader.read_u8()? {
            0 => CrashMode::DropUnsynced,
            1 => CrashMode::KeepTornPrefix(reader.read_len()?),
            _ => return None,
        };

        let fence_count = reader.read_len()?;
        if fence_count > reader.rest.len() {
            return None;
        }
        let mut next_create_fences = BTreeMap::new();
        for _ in 0..fence_count {
            let path = reader.read_path()?;
            let next_fence = reader.read_u64()?;
            next_create_fences.insert(path, next_fence);
        }

        reader.finish()?;

        Some(Self {
            volatile,
            durable,
            dirty_by_dir,
            synced_dirs,
            faults: BTreeMap::new(),
            faults_after: BTreeMap::new(),
            counts,
            bytes_read,
            bytes_written,
            metadata_reads,
            operation_ordinal,
            crash_mode,
            crash_plan: None,
            crash_plan_base: 0,
            crash_capture: None,
            crash_enumeration: None,
            post_crash_state_epoch,
            next_create_fences,
        })
    }
}
