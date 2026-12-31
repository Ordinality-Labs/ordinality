use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::storage::{
    CreateExclusiveOutcome, FenceToken, PublishMode, PublishReceipt, StorageFs,
    StorageObjectMetadata, StoragePath,
};
use pqvcs_server_ops::cas::{CasNonce, CasStore, ObjectHasher};
use pqvcs_server_proofs::floor_custody::FloorStorageFs;
use pqvcs_server_sim::realfs::{RealFs, RealFsArtifactScan};

const MAGIC: &[u8; 8] = b"ORFobj1\0";
const HEADER_LEN: usize = 32;

fn encode_object(
    generation: u64,
    fence: FenceToken,
    payload: &[u8],
) -> Result<Vec<u8>, StorageFailure> {
    let payload_len = u64::try_from(payload.len()).map_err(|_| StorageFailure::BoundsExceeded)?;
    let mut out = Vec::with_capacity(HEADER_LEN.saturating_add(payload.len()));
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(&fence.get().to_be_bytes());
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

struct TempRoot {
    _dir: pqvcs_server_sim_test_support::RealOsTestDir,
    path: PathBuf,
}

impl TempRoot {
    fn new(label: &str) -> Self {
        let dir = pqvcs_server_sim_test_support::RealOsTestDir::new("pqvcs-realfs-unit", label);
        let path = dir.path().to_path_buf();
        Self { _dir: dir, path }
    }
}

#[test]
fn realfs_header_validation_and_seek_read_at() {
    let root = TempRoot::new("read-at");
    let mut storage = RealFs::new(root.path.clone());
    let path = StoragePath::parse(b"dir/object").expect("valid path");
    let payload = b"0123456789abcdef";
    storage
        .create_exclusive(&path, payload)
        .expect("create object");

    let meta = storage.stat(&path).expect("stat object");
    assert_eq!(meta.generation, 0);
    assert_eq!(meta.fence, FenceToken::new(0));
    assert_eq!(
        storage.object_metadata(&path).expect("floor metadata"),
        (0, FenceToken::new(0))
    );

    let mut chunk = [0u8; 6];
    assert_eq!(storage.read_at(&path, 0, &mut chunk).expect("chunk 0"), 6);
    assert_eq!(&chunk, b"012345");
    assert_eq!(storage.read_at(&path, 6, &mut chunk).expect("chunk 1"), 6);
    assert_eq!(&chunk, b"6789ab");
    assert_eq!(storage.read_at(&path, 12, &mut chunk).expect("chunk 2"), 4);
    assert_eq!(&chunk[..4], b"cdef");
    assert_eq!(storage.read_at(&path, 16, &mut chunk).expect("eof"), 0);
    assert_eq!(storage.read_at(&path, 4, &mut []).expect("empty buf"), 0);
    assert_eq!(
        storage.read_at(&path, 17, &mut chunk),
        Err(StorageFailure::OutOfRange)
    );
    assert_eq!(
        storage.read_at(&StoragePath::root(), 0, &mut chunk),
        Err(StorageFailure::InvalidPath)
    );
    assert_eq!(
        storage.stat(&StoragePath::root()),
        Err(StorageFailure::InvalidPath)
    );
    assert_eq!(
        storage.object_metadata(&StoragePath::root()),
        Err(StorageFailure::InvalidPath)
    );
}

#[test]
fn realfs_rejects_corrupt_truncated_and_oversized_objects() {
    let root = TempRoot::new("corrupt");
    let mut storage = RealFs::new(root.path.clone());
    let path = StoragePath::parse(b"obj").expect("valid path");
    let host = root.path.join("obj");
    let mut buf = [0u8; 16];

    // Truncated header (< 32 bytes)
    fs::write(&host, b"ORFobj1\0short").expect("write short");
    assert_eq!(storage.stat(&path), Err(StorageFailure::Corrupted));
    assert_eq!(
        storage.object_metadata(&path),
        Err(StorageFailure::Corrupted)
    );
    assert_eq!(
        storage.read_at(&path, 0, &mut buf),
        Err(StorageFailure::Corrupted)
    );

    // Bad magic with valid length
    let mut bad_magic = encode_object(1, FenceToken::new(1), b"hello").expect("encode");
    bad_magic[0] = b'X';
    fs::write(&host, &bad_magic).expect("write bad magic");
    assert_eq!(storage.stat(&path), Err(StorageFailure::Corrupted));
    assert_eq!(
        storage.object_metadata(&path),
        Err(StorageFailure::Corrupted)
    );
    assert_eq!(
        storage.read_at(&path, 0, &mut buf),
        Err(StorageFailure::Corrupted)
    );

    // Truncated payload
    let mut truncated = encode_object(1, FenceToken::new(1), b"hello").expect("encode");
    truncated.pop();
    fs::write(&host, &truncated).expect("write truncated");
    assert_eq!(storage.stat(&path), Err(StorageFailure::Corrupted));
    assert_eq!(
        storage.object_metadata(&path),
        Err(StorageFailure::Corrupted)
    );
    assert_eq!(
        storage.read_at(&path, 0, &mut buf),
        Err(StorageFailure::Corrupted)
    );

    // Oversized payload
    let mut oversized = encode_object(1, FenceToken::new(1), b"hello").expect("encode");
    oversized.push(0xff);
    fs::write(&host, &oversized).expect("write oversized");
    assert_eq!(storage.stat(&path), Err(StorageFailure::Corrupted));
    assert_eq!(
        storage.object_metadata(&path),
        Err(StorageFailure::Corrupted)
    );
    assert_eq!(
        storage.read_at(&path, 0, &mut buf),
        Err(StorageFailure::Corrupted)
    );
}

#[test]
fn realfs_create_exclusive_batch_preserves_durability_and_scan_invariants() {
    let root = TempRoot::new("batch");
    let mut storage = RealFs::new(root.path.clone());
    let p0 = StoragePath::parse(b"objects/a").expect("valid path");
    let p1 = StoragePath::parse(b"objects/b").expect("valid path");
    let p2 = StoragePath::parse(b"objects/c").expect("valid path");

    // Empty batch leaves root untouched.
    assert_eq!(storage.create_exclusive_batch(&[]), Ok(Vec::new()));
    assert_eq!(
        RealFs::scan_readonly(&root.path).expect("scan empty"),
        RealFsArtifactScan::default()
    );

    // Root path rejected before creating any object.
    let root_path = StoragePath::root();
    assert_eq!(
        storage.create_exclusive_batch(&[(&p0, b"alpha"), (&root_path, b"bad")]),
        Err(StorageFailure::InvalidPath)
    );
    assert_eq!(
        RealFs::scan_readonly(&root.path).expect("scan after invalid"),
        RealFsArtifactScan::default()
    );

    // Batch creates multiple objects atomically under one lock pass.
    let outcomes = storage
        .create_exclusive_batch(&[(&p0, b"alpha"), (&p1, b"beta")])
        .expect("initial batch");
    assert_eq!(
        outcomes,
        vec![
            CreateExclusiveOutcome::Created,
            CreateExclusiveOutcome::Created
        ]
    );
    let expected_bytes = (HEADER_LEN + 5 + HEADER_LEN + 4) as u64;
    assert_eq!(storage.bytes_written(), expected_bytes);
    assert_eq!(
        RealFs::scan_readonly(&root.path).expect("scan after initial batch"),
        RealFsArtifactScan {
            temporary_files: 0,
            lock_directories: 0,
            logical_objects: 2,
            corrupt_objects: 0,
            unexpected_entries: 0,
        }
    );

    // Mixed batch with existing object, new object, and duplicate path in same batch.
    let mixed = storage
        .create_exclusive_batch(&[
            (&p0, b"different-alpha"),
            (&p2, b"gamma"),
            (&p2, b"gamma-dup"),
        ])
        .expect("mixed batch");
    assert_eq!(
        mixed,
        vec![
            CreateExclusiveOutcome::AlreadyExists,
            CreateExclusiveOutcome::Created,
            CreateExclusiveOutcome::AlreadyExists,
        ]
    );
    assert_eq!(
        RealFs::scan_readonly(&root.path).expect("scan after mixed batch"),
        RealFsArtifactScan {
            temporary_files: 0,
            lock_directories: 0,
            logical_objects: 3,
            corrupt_objects: 0,
            unexpected_entries: 0,
        }
    );

    // Existing object bytes were not overwritten.
    let mut buf = [0u8; 16];
    let n0 = storage.read_at(&p0, 0, &mut buf).expect("read p0");
    assert_eq!(&buf[..n0], b"alpha");
    let n2 = storage.read_at(&p2, 0, &mut buf).expect("read p2");
    assert_eq!(&buf[..n2], b"gamma");
}

/// TEST-ONLY non-cryptographic `ObjectHasher` backed by `crc32c`.
///
/// Deterministic for large-object CAS reread tests, not collision
/// resistant, and must never be used as production evidence.
#[derive(Debug, Clone, Copy, Default)]
struct FastCrc32cHasher;

impl ObjectHasher for FastCrc32cHasher {
    fn digest(&self, bytes: &[u8]) -> Digest48 {
        let lo = crc32c::crc32c(bytes);
        let hi = crc32c::crc32c_append(lo ^ 0xa5a5_5a5a, &(bytes.len() as u64).to_be_bytes());
        let mut out = [0u8; 48];
        out[..4].copy_from_slice(&lo.to_be_bytes());
        out[4..8].copy_from_slice(&hi.to_be_bytes());
        Digest48::from_array(out)
    }
}

#[test]
fn realfs_cas_large_reread_uses_at_most_two_read_at_calls() {
    struct CountingRealFs {
        inner: RealFs,
        read_calls: BTreeMap<StoragePath, usize>,
    }

    impl StorageFs for CountingRealFs {
        fn max_read_bytes(&self) -> usize {
            self.inner.max_read_bytes()
        }
        fn max_object_bytes(&self) -> usize {
            self.inner.max_object_bytes()
        }
        fn read_at(
            &mut self,
            path: &StoragePath,
            offset: u64,
            buf: &mut [u8],
        ) -> Result<usize, StorageFailure> {
            *self.read_calls.entry(path.clone()).or_default() += 1;
            self.inner.read_at(path, offset, buf)
        }
        fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
            self.inner.stat(path)
        }
        fn create_exclusive(
            &mut self,
            path: &StoragePath,
            bytes: &[u8],
        ) -> Result<(), StorageFailure> {
            self.inner.create_exclusive(path, bytes)
        }
        fn create_exclusive_batch(
            &mut self,
            items: &[(&StoragePath, &[u8])],
        ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
            self.inner.create_exclusive_batch(items)
        }
        fn publish(
            &mut self,
            path: &StoragePath,
            bytes: &[u8],
            mode: PublishMode,
        ) -> Result<PublishReceipt, StorageFailure> {
            self.inner.publish(path, bytes, mode)
        }
        fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
            self.inner.sync_dir(path)
        }
    }

    let root = TempRoot::new("wide-reread");
    let storage = CountingRealFs {
        inner: RealFs::new(root.path.clone()),
        read_calls: BTreeMap::new(),
    };
    let mut store = CasStore::new(storage, FastCrc32cHasher);
    let payload_4m = vec![0xABu8; 4 * 1024 * 1024];
    let reference = store
        .put(&payload_4m, CasNonce::from_u64(1))
        .expect("put 4 MiB on RealFs");
    let reads = store
        .storage()
        .read_calls
        .get(reference.path())
        .copied()
        .unwrap_or(0);
    assert!(
        reads <= 2,
        "4 MiB RealFs reread should issue at most 2 read_at calls, got {reads}"
    );
    let scan = RealFs::scan_readonly(&root.path).expect("scan readonly");
    assert_eq!(scan.temporary_files, 0);
    assert_eq!(scan.lock_directories, 0);
    assert_eq!(scan.corrupt_objects, 0);
    assert_eq!(scan.unexpected_entries, 0);
    assert_eq!(scan.logical_objects, 2);
}

#[test]
fn realfs_parallel_batch_64_objects_and_sync_dirs_preserve_invariants() {
    let root = TempRoot::new("parallel-64");
    let mut storage = RealFs::new(root.path.clone());

    let mut paths = Vec::with_capacity(64);
    let mut payloads = Vec::with_capacity(64);
    for i in 0..64u8 {
        let path = StoragePath::parse(format!("objects/s{}/obj-{i:02}", i % 4).as_bytes())
            .expect("valid path");
        let payload = vec![i.wrapping_mul(31).wrapping_add(7); 4096];
        paths.push(path);
        payloads.push(payload);
    }
    let batch: Vec<(&StoragePath, &[u8])> = paths
        .iter()
        .zip(&payloads)
        .map(|(p, b)| (p, b.as_slice()))
        .collect();
    let outcomes = storage
        .create_exclusive_batch(&batch)
        .expect("64-object parallel batch");
    assert_eq!(outcomes.len(), 64);
    assert!(outcomes
        .iter()
        .all(|o| *o == CreateExclusiveOutcome::Created));

    let dirs: Vec<StoragePath> = (0..4)
        .map(|s| StoragePath::parse(format!("objects/s{s}").as_bytes()).expect("dir path"))
        .collect();
    let objects_root = StoragePath::parse(b"objects").expect("objects root");
    let sync_list: Vec<&StoragePath> = vec![
        &dirs[0],
        &dirs[1],
        &dirs[2],
        &dirs[3],
        &dirs[0],
        &objects_root,
    ];
    storage.sync_dirs(&sync_list).expect("sync_dirs succeeds");

    // Verify all 64 objects read back identically.
    let mut buf = vec![0u8; 4096];
    for (path, expected) in paths.iter().zip(&payloads) {
        let n = storage.read_at(path, 0, &mut buf).expect("read back");
        assert_eq!(&buf[..n], expected.as_slice());
    }

    let scan = RealFs::scan_readonly(&root.path).expect("scan readonly");
    assert_eq!(
        scan,
        RealFsArtifactScan {
            temporary_files: 0,
            lock_directories: 0,
            logical_objects: 64,
            corrupt_objects: 0,
            unexpected_entries: 0,
        }
    );

    // Missing directory fails closed on Unix.
    #[cfg(unix)]
    {
        let missing = StoragePath::parse(b"objects/does-not-exist").expect("missing path");
        assert_eq!(
            storage.sync_dirs(&[&objects_root, &missing]),
            Err(StorageFailure::NotFound)
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn realfs_linux_syncfs_threshold_transitions_and_descriptor_release() {
    use pqvcs_server_sim_helper::realfs::{syncfs_hook, LINUX_SYNCFS_THRESHOLD};

    assert_eq!(LINUX_SYNCFS_THRESHOLD, 2);

    let root = TempRoot::new("linux-syncfs-threshold");
    let mut storage = RealFs::new(root.path.clone());
    syncfs_hook::reset();

    // Below threshold: 1 staged write uses per-file sync_all, not syncfs.
    let p0 = StoragePath::parse(b"objects/s0/obj-0").expect("valid path");
    let outcomes = storage
        .create_exclusive_batch(&[(&p0, b"single")])
        .expect("single-item batch");
    assert_eq!(outcomes, vec![CreateExclusiveOutcome::Created]);
    let (syncfs_calls, file_syncs, dir_syncs, retained) = syncfs_hook::take_counts();
    assert_eq!(syncfs_calls, 0);
    assert_eq!(file_syncs, 1);
    assert_eq!(dir_syncs, 0);
    assert_eq!(retained, None);

    // Below threshold: 1 unique directory (even with duplicate entries) uses sync_dir.
    let s0 = StoragePath::parse(b"objects/s0").expect("dir path");
    storage.sync_dirs(&[&s0, &s0]).expect("single unique dir");
    let (syncfs_calls, file_syncs, dir_syncs, _) = syncfs_hook::take_counts();
    assert_eq!(syncfs_calls, 0);
    assert_eq!(file_syncs, 0);
    assert_eq!(dir_syncs, 1);

    // Mixed batch with 1 existing + 1 new has only 1 staged write (< threshold).
    let p1 = StoragePath::parse(b"objects/s1/obj-1").expect("valid path");
    let outcomes = storage
        .create_exclusive_batch(&[(&p0, b"ignored"), (&p1, b"second")])
        .expect("mixed single-new batch");
    assert_eq!(
        outcomes,
        vec![
            CreateExclusiveOutcome::AlreadyExists,
            CreateExclusiveOutcome::Created,
        ]
    );
    let (syncfs_calls, file_syncs, dir_syncs, retained) = syncfs_hook::take_counts();
    assert_eq!(syncfs_calls, 0);
    assert_eq!(file_syncs, 1);
    assert_eq!(dir_syncs, 0);
    assert_eq!(retained, None);

    // At threshold (2 staged writes across 2 dirs) + 2 unique dirs:
    // 1 syncfs in Phase 1, 1 syncfs in Phase 2, 0 fallback syncs, 0 retained handles.
    let p2 = StoragePath::parse(b"objects/s0/obj-2").expect("valid path");
    let p3 = StoragePath::parse(b"objects/s1/obj-3").expect("valid path");
    let outcomes = storage
        .create_exclusive_batch(&[(&p2, b"alpha"), (&p3, b"beta")])
        .expect("threshold batch");
    assert_eq!(
        outcomes,
        vec![
            CreateExclusiveOutcome::Created,
            CreateExclusiveOutcome::Created,
        ]
    );
    let s1 = StoragePath::parse(b"objects/s1").expect("dir path");
    storage.sync_dirs(&[&s0, &s1]).expect("threshold sync_dirs");
    let (syncfs_calls, file_syncs, dir_syncs, retained) = syncfs_hook::take_counts();
    assert_eq!(syncfs_calls, 2);
    assert_eq!(file_syncs, 0);
    assert_eq!(dir_syncs, 0);
    assert_eq!(retained, Some(0));

    // Larger batch (16 objects across 4 dirs) also releases all descriptors and uses 2 syncfs.
    let mut paths = Vec::with_capacity(16);
    let mut payloads = Vec::with_capacity(16);
    for i in 0..16u8 {
        paths.push(
            StoragePath::parse(format!("objects/s{}/batch-{i:02}", i % 4).as_bytes())
                .expect("valid path"),
        );
        payloads.push(vec![i.wrapping_add(11); 1024]);
    }
    let batch: Vec<(&StoragePath, &[u8])> = paths
        .iter()
        .zip(&payloads)
        .map(|(p, b)| (p, b.as_slice()))
        .collect();
    let outcomes = storage
        .create_exclusive_batch(&batch)
        .expect("16-object batch");
    assert!(outcomes
        .iter()
        .all(|o| *o == CreateExclusiveOutcome::Created));
    let s2 = StoragePath::parse(b"objects/s2").expect("dir path");
    let s3 = StoragePath::parse(b"objects/s3").expect("dir path");
    storage
        .sync_dirs(&[&s0, &s1, &s2, &s3])
        .expect("4-dir sync_dirs");
    let (syncfs_calls, file_syncs, dir_syncs, retained) = syncfs_hook::take_counts();
    assert_eq!(syncfs_calls, 2);
    assert_eq!(file_syncs, 0);
    assert_eq!(dir_syncs, 0);
    assert_eq!(retained, Some(0));

    let mut buf = vec![0u8; 1024];
    for (path, expected) in paths.iter().zip(&payloads) {
        let n = storage.read_at(path, 0, &mut buf).expect("read back");
        assert_eq!(&buf[..n], expected.as_slice());
    }
    let scan = RealFs::scan_readonly(&root.path).expect("scan readonly");
    assert_eq!(
        scan,
        RealFsArtifactScan {
            temporary_files: 0,
            lock_directories: 0,
            logical_objects: 20,
            corrupt_objects: 0,
            unexpected_entries: 0,
        }
    );
}

#[cfg(target_os = "linux")]
#[test]
fn realfs_linux_syncfs_enosys_and_eperm_fall_back_to_parallel_syncs() {
    use pqvcs_server_sim_helper::realfs::syncfs_hook;

    for (label, errno) in [
        ("enosys", rustix::io::Errno::NOSYS.raw_os_error()),
        ("eperm", rustix::io::Errno::PERM.raw_os_error()),
    ] {
        let root = TempRoot::new(&format!("linux-fallback-{label}"));
        let mut storage = RealFs::new(root.path.clone());

        let mut paths = Vec::with_capacity(8);
        let mut payloads = Vec::with_capacity(8);
        for i in 0..8u8 {
            paths.push(
                StoragePath::parse(format!("objects/s{}/obj-{i:02}", i % 4).as_bytes())
                    .expect("valid path"),
            );
            payloads.push(vec![i.wrapping_mul(17).wrapping_add(3); 2048]);
        }
        let batch: Vec<(&StoragePath, &[u8])> = paths
            .iter()
            .zip(&payloads)
            .map(|(p, b)| (p, b.as_slice()))
            .collect();

        syncfs_hook::fail_with_errno(errno);
        let outcomes = storage
            .create_exclusive_batch(&batch)
            .expect("batch falls back on unsupported syncfs");
        assert_eq!(outcomes.len(), 8);
        assert!(outcomes
            .iter()
            .all(|o| *o == CreateExclusiveOutcome::Created));

        let dirs: Vec<StoragePath> = (0..4)
            .map(|s| StoragePath::parse(format!("objects/s{s}").as_bytes()).expect("dir path"))
            .collect();
        let dir_refs: Vec<&StoragePath> = dirs.iter().collect();
        storage
            .sync_dirs(&dir_refs)
            .expect("sync_dirs falls back on unsupported syncfs");

        let (syncfs_calls, file_syncs, dir_syncs, retained) = syncfs_hook::take_counts();
        assert_eq!(syncfs_calls, 2, "{label}: attempted syncfs in both phases");
        assert_eq!(file_syncs, 8, "{label}: reopened and synced all 8 files");
        assert_eq!(dir_syncs, 4, "{label}: synced all 4 unique dirs");
        assert_eq!(
            retained,
            Some(0),
            "{label}: handles were released before fallback"
        );

        let mut buf = vec![0u8; 2048];
        for (path, expected) in paths.iter().zip(&payloads) {
            let n = storage.read_at(path, 0, &mut buf).expect("read back");
            assert_eq!(&buf[..n], expected.as_slice());
        }
        let scan = RealFs::scan_readonly(&root.path).expect("scan readonly");
        assert_eq!(
            scan,
            RealFsArtifactScan {
                temporary_files: 0,
                lock_directories: 0,
                logical_objects: 8,
                corrupt_objects: 0,
                unexpected_entries: 0,
            }
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn realfs_linux_sync_dirs_multi_directory_not_found_fails_closed() {
    use pqvcs_server_sim_helper::realfs::syncfs_hook;

    let root = TempRoot::new("linux-sync-dirs-not-found");
    let mut storage = RealFs::new(root.path.clone());

    let p0 = StoragePath::parse(b"objects/s0/a").expect("valid path");
    let p1 = StoragePath::parse(b"objects/s1/b").expect("valid path");
    storage
        .create_exclusive_batch(&[(&p0, b"a"), (&p1, b"b")])
        .expect("seed dirs");
    let _ = syncfs_hook::take_counts();

    let s0 = StoragePath::parse(b"objects/s0").expect("dir path");
    let s1 = StoragePath::parse(b"objects/s1").expect("dir path");
    let missing = StoragePath::parse(b"objects/missing").expect("missing path");

    for case in [
        vec![&s0, &missing],
        vec![&missing, &s0],
        vec![&s0, &s1, &missing],
    ] {
        syncfs_hook::reset();
        assert_eq!(storage.sync_dirs(&case), Err(StorageFailure::NotFound));
        let (syncfs_calls, _, dir_syncs, _) = syncfs_hook::take_counts();
        assert_eq!(syncfs_calls, 0);
        assert_eq!(dir_syncs, 0);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn realfs_linux_syncfs_256_object_batch_uses_two_barriers() {
    use pqvcs_server_sim_helper::realfs::syncfs_hook;

    let root = TempRoot::new("linux-syncfs-256");
    let mut storage = RealFs::new(root.path.clone());
    syncfs_hook::reset();

    let mut paths = Vec::with_capacity(256);
    let mut payloads = Vec::with_capacity(256);
    for i in 0..256u16 {
        paths.push(
            StoragePath::parse(format!("objects/s{:02x}/obj-{i:03}", i % 16).as_bytes())
                .expect("valid path"),
        );
        payloads.push(vec![(i as u8).wrapping_mul(29).wrapping_add(5); 4096]);
    }
    let batch: Vec<(&StoragePath, &[u8])> = paths
        .iter()
        .zip(&payloads)
        .map(|(p, b)| (p, b.as_slice()))
        .collect();

    let outcomes = storage
        .create_exclusive_batch(&batch)
        .expect("256-object batch");
    assert_eq!(outcomes.len(), 256);
    assert!(outcomes
        .iter()
        .all(|o| *o == CreateExclusiveOutcome::Created));

    let dirs: Vec<StoragePath> = (0..16u8)
        .map(|s| StoragePath::parse(format!("objects/s{s:02x}").as_bytes()).expect("dir path"))
        .collect();
    let objects_root = StoragePath::parse(b"objects").expect("objects root");
    let mut dir_refs: Vec<&StoragePath> = dirs.iter().collect();
    dir_refs.push(&objects_root);
    storage.sync_dirs(&dir_refs).expect("256-object sync_dirs");

    let (syncfs_calls, file_syncs, dir_syncs, retained) = syncfs_hook::take_counts();
    assert_eq!(syncfs_calls, 2);
    assert_eq!(file_syncs, 0);
    assert_eq!(dir_syncs, 0);
    assert_eq!(retained, Some(0));

    let scan = RealFs::scan_readonly(&root.path).expect("scan readonly");
    assert_eq!(
        scan,
        RealFsArtifactScan {
            temporary_files: 0,
            lock_directories: 0,
            logical_objects: 256,
            corrupt_objects: 0,
            unexpected_entries: 0,
        }
    );
}
