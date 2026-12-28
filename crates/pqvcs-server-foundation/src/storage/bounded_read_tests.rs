use pqvcs_server_error::error::StorageFailure;

use super::{
    read_object_bounded_default, BoundedReadError, BoundedStorageFs, FenceToken, PublishMode,
    PublishReceipt, StorageBounds, StorageFs, StorageObjectMetadata, StoragePath,
    DEFAULT_MAX_OBJECT_BYTES,
};

struct InMemoryStorage {
    data: Vec<u8>,
    max_read: usize,
    read_at_calls: Vec<(u64, usize)>,
    bounded_calls: usize,
    override_bounded: bool,
    protocol_oversize: bool,
}

impl InMemoryStorage {
    fn new(data: Vec<u8>, max_read: usize) -> Self {
        Self {
            data,
            max_read,
            read_at_calls: Vec::new(),
            bounded_calls: 0,
            override_bounded: false,
            protocol_oversize: false,
        }
    }
}

impl StorageFs for InMemoryStorage {
    fn max_read_bytes(&self) -> usize {
        self.max_read
    }

    fn read_at(
        &mut self,
        _path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.read_at_calls.push((offset, buf.len()));
        let start = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
        if start > self.data.len() {
            return Err(StorageFailure::OutOfRange);
        }
        let available = self.data.len() - start;
        let count = available.min(buf.len());
        buf[..count].copy_from_slice(&self.data[start..start + count]);
        Ok(count)
    }

    fn read_object_bounded(
        &mut self,
        path: &StoragePath,
        start_offset: u64,
        max_bytes: usize,
        stop_at_limit: bool,
    ) -> Result<Vec<u8>, BoundedReadError> {
        if !self.override_bounded {
            return read_object_bounded_default(self, path, start_offset, max_bytes, stop_at_limit);
        }
        self.bounded_calls += 1;
        if self.protocol_oversize {
            return Ok(vec![0xAA; max_bytes.saturating_add(1)]);
        }
        let start = usize::try_from(start_offset)
            .map_err(|_| BoundedReadError::Storage(StorageFailure::OutOfRange))?;
        if start > self.data.len() {
            return Err(BoundedReadError::Storage(StorageFailure::OutOfRange));
        }
        let remaining = self.data.len() - start;
        if !stop_at_limit && remaining > max_bytes {
            return Err(BoundedReadError::SizeLimitExceeded { bytes_read: 0 });
        }
        let take = remaining.min(max_bytes);
        Ok(self.data[start..start + take].to_vec())
    }

    fn stat(&mut self, _path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        Err(StorageFailure::NotFound)
    }

    fn create_exclusive(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        Ok(())
    }

    fn publish(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
        _mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        Ok(PublishReceipt {
            generation: 1,
            fence: FenceToken::new(1),
        })
    }

    fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
        Ok(())
    }
}

fn path() -> StoragePath {
    StoragePath::parse(b"obj/test").unwrap()
}

#[test]
fn default_read_object_bounded_stops_in_one_call_for_small_object() {
    let mut storage = InMemoryStorage::new(vec![0x42; 32], DEFAULT_MAX_OBJECT_BYTES);
    let out = storage.read_object_bounded(&path(), 0, 32, false).unwrap();
    assert_eq!(out, vec![0x42; 32]);
    assert_eq!(storage.read_at_calls, vec![(0, 33)]);
}

#[test]
fn default_read_object_bounded_escalates_from_initial_chunk_to_max_read() {
    let payload = vec![0x5A; 20_000];
    let mut storage = InMemoryStorage::new(payload.clone(), DEFAULT_MAX_OBJECT_BYTES);
    let out = storage
        .read_object_bounded(&path(), 0, 100_000, false)
        .unwrap();
    assert_eq!(out, payload);
    assert_eq!(storage.read_at_calls, vec![(0, 8192), (8192, 100_001)]);
}

#[test]
fn default_read_object_bounded_rejects_oversized_and_truncates_when_stop_at_limit() {
    let payload = vec![0x33; 64];
    let mut storage = InMemoryStorage::new(payload, DEFAULT_MAX_OBJECT_BYTES);
    assert_eq!(
        storage.read_object_bounded(&path(), 0, 32, false),
        Err(BoundedReadError::SizeLimitExceeded { bytes_read: 0 })
    );
    let prefix = storage.read_object_bounded(&path(), 10, 32, true).unwrap();
    assert_eq!(prefix.len(), 32);
    assert_eq!(storage.read_at_calls.last(), Some(&(10, 32)));
}

#[test]
fn default_read_object_bounded_handles_zero_max_read_and_zero_stop_at_limit() {
    let mut zero_read = InMemoryStorage::new(vec![1, 2, 3], 0);
    assert_eq!(
        zero_read.read_object_bounded(&path(), 0, 10, false),
        Err(BoundedReadError::ZeroReadBound)
    );

    let mut storage = InMemoryStorage::new(vec![1, 2, 3], 64);
    assert_eq!(
        storage.read_object_bounded(&path(), 0, 0, true).unwrap(),
        Vec::<u8>::new()
    );
    assert!(storage.read_at_calls.is_empty());
}

#[test]
fn bounded_storage_fs_forwards_and_enforces_path_object_and_read_bounds() {
    let mut inner = InMemoryStorage::new(vec![0x11; 64], 1024);
    inner.override_bounded = true;
    let bounds = StorageBounds::new(1024, 128, 32).unwrap();
    let mut bounded = BoundedStorageFs::new(inner, bounds);

    // Root path rejected before dispatch.
    assert_eq!(
        bounded.read_object_bounded(&StoragePath::root(), 0, 64, false),
        Err(BoundedReadError::Storage(StorageFailure::InvalidPath))
    );
    assert_eq!(bounded.inner().bounded_calls, 0);

    // Oversized path rejected before dispatch.
    let long_path = StoragePath::parse(b"a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/pqrstuvwxyz").unwrap();
    assert_eq!(
        bounded.read_object_bounded(&long_path, 0, 64, false),
        Err(BoundedReadError::Storage(StorageFailure::BoundsExceeded))
    );
    assert_eq!(bounded.inner().bounded_calls, 0);

    // Normal read forwards to inner `read_object_bounded`.
    let out = bounded.read_object_bounded(&path(), 0, 64, false).unwrap();
    assert_eq!(out.len(), 64);
    assert_eq!(bounded.inner().bounded_calls, 1);

    // Object larger than `max_object_bytes` rejected with BoundsExceeded even if caller allows more.
    let mut large_inner = InMemoryStorage::new(vec![0x22; 200], 1024);
    large_inner.override_bounded = true;
    let mut large_bounded = BoundedStorageFs::new(large_inner, bounds);
    assert_eq!(
        large_bounded.read_object_bounded(&path(), 0, 512, false),
        Err(BoundedReadError::Storage(StorageFailure::BoundsExceeded))
    );

    // Protocol violation if inner returns more than `effective_limit`.
    let mut bad_inner = InMemoryStorage::new(vec![0x22; 32], 1024);
    bad_inner.override_bounded = true;
    bad_inner.protocol_oversize = true;
    let mut bad_bounded = BoundedStorageFs::new(bad_inner, bounds);
    assert_eq!(
        bad_bounded.read_object_bounded(&path(), 0, 32, false),
        Err(BoundedReadError::ProtocolCountViolation { bytes_read: 33 })
    );
}

#[test]
fn bounded_storage_fs_respects_tighter_max_read_bytes_cap() {
    let inner = InMemoryStorage::new(vec![0x77; 100], 1024);
    let bounds = StorageBounds::new(32, 1024, 1024).unwrap();
    let mut bounded = BoundedStorageFs::new(inner, bounds);

    let out = bounded.read_object_bounded(&path(), 0, 128, false).unwrap();
    assert_eq!(out, vec![0x77; 100]);
    assert!(
        bounded
            .inner()
            .read_at_calls
            .iter()
            .all(|(_, len)| *len <= 32),
        "all read_at calls must respect wrapper max_read_bytes cap: {:?}",
        bounded.inner().read_at_calls
    );
}

#[test]
fn mut_ref_forwards_read_object_bounded() {
    let mut inner = InMemoryStorage::new(vec![0x99; 48], 1024);
    inner.override_bounded = true;
    let mut_ref: &mut InMemoryStorage = &mut inner;
    let out = mut_ref.read_object_bounded(&path(), 8, 40, false).unwrap();
    assert_eq!(out, vec![0x99; 40]);
    assert_eq!(inner.bounded_calls, 1);
}
