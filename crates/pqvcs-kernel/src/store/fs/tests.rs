use super::*;
use crate::store::test_dir::TestDir;
use std::cell::RefCell;

static CWD_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn get_rejects_oversized_object() {
    let dir = TestDir::new("oversized-object");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"object");
    let path = store.object_path(&id);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    File::create(&path)
        .unwrap()
        .set_len(MAX_OBJECT_LEN + 1)
        .unwrap();
    assert!(matches!(
        store.get(&id),
        Err(KernelError::Io(e)) if e.kind() == io::ErrorKind::InvalidData
    ));
}

struct CountingReader<R> {
    inner: R,
    reads: usize,
}

impl<R> CountingReader<R> {
    fn new(inner: R) -> Self {
        Self { inner, reads: 0 }
    }
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        self.inner.read(buf)
    }
}

#[test]
fn read_object_from_preallocates_for_typical_object() {
    let payload = vec![0x5Au8; 4_114];
    let mut reader = CountingReader::new(payload.as_slice());

    let bytes = read_object_from(&mut reader, payload.len() as u64).unwrap();

    assert_eq!(bytes, payload);
    assert_eq!(
        reader.reads, 1,
        "expected exactly 1 read() call, got {}",
        reader.reads
    );
}

#[test]
fn read_object_from_handles_empty_object() {
    let mut reader = CountingReader::new([].as_slice());

    let bytes = read_object_from(&mut reader, 0).unwrap();

    assert!(bytes.is_empty());
    assert_eq!(
        reader.reads, 1,
        "expected exactly 1 read() call, got {}",
        reader.reads
    );
}

#[test]
fn read_object_from_handles_toctou_shrink() {
    let payload = vec![0xA5u8; 128];
    let mut reader = CountingReader::new(payload.as_slice());

    let bytes = read_object_from(&mut reader, 4_114).unwrap();

    assert_eq!(bytes, payload);
    assert!(
        reader.reads <= 2,
        "expected at most 2 read() calls, got {}",
        reader.reads
    );
}

#[test]
fn read_object_from_rejects_toctou_growth_past_max_object_len() {
    let mut reader = CountingReader::new(io::repeat(0xAB));

    let err = read_object_from(&mut reader, 64).unwrap_err();

    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn read_object_from_rejects_oversized_hint_before_reading() {
    let mut reader = CountingReader::new(io::repeat(0xAB));

    let err = read_object_from(&mut reader, MAX_OBJECT_LEN + 1).unwrap_err();

    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(reader.reads, 0);
}

struct ChunkedReader<'a> {
    data: &'a [u8],
    chunk_size: usize,
    reads: usize,
}

impl<'a> ChunkedReader<'a> {
    fn new(data: &'a [u8], chunk_size: usize) -> Self {
        Self {
            data,
            chunk_size,
            reads: 0,
        }
    }
}

impl Read for ChunkedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        let n = self.data.len().min(buf.len()).min(self.chunk_size);
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

#[test]
fn read_object_from_handles_chunked_short_reads() {
    let payload: Vec<u8> = (0u8..100).collect();
    let mut reader = ChunkedReader::new(&payload, 17);

    let bytes = read_object_from(&mut reader, payload.len() as u64).unwrap();

    assert_eq!(bytes, payload);
    // 100 bytes in 17-byte chunks takes 6 reads (5*17 + 15) with no trailing EOF probe.
    assert_eq!(reader.reads, 6);
}

#[test]
fn read_object_from_handles_concurrent_growth_within_limit() {
    let payload: Vec<u8> = (0u8..200).collect();
    let mut reader = CountingReader::new(payload.as_slice());

    let bytes = read_object_from(&mut reader, 64).unwrap();

    assert_eq!(bytes, payload);
}

#[test]
fn read_object_from_handles_concurrent_growth_from_empty_hint() {
    let payload: Vec<u8> = (0u8..42).collect();
    let mut reader = CountingReader::new(payload.as_slice());

    let bytes = read_object_from(&mut reader, 0).unwrap();

    assert_eq!(bytes, payload);
}

struct InterruptedReader<'a> {
    data: &'a [u8],
    interrupt_every_other: bool,
    step: usize,
}

impl Read for InterruptedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.step += 1;
        if self.interrupt_every_other && self.step % 2 == 1 {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "simulated EINTR",
            ));
        }
        let n = self.data.len().min(buf.len()).min(16);
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

#[test]
fn read_object_from_retries_on_interrupted() {
    let payload: Vec<u8> = (0u8..50).collect();
    let mut reader = InterruptedReader {
        data: &payload,
        interrupt_every_other: true,
        step: 0,
    };

    let bytes = read_object_from(&mut reader, payload.len() as u64).unwrap();

    assert_eq!(bytes, payload);
    assert!(reader.step > 4);
}

#[cfg(unix)]
#[test]
fn get_refuses_object_symlinks_and_fifos() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new("not-regular-object");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let target = dir.path().join("object");
    fs::write(&target, b"object").unwrap();
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"object");
    let path = store.object_path(&id);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    symlink(&target, &path).unwrap();
    assert!(matches!(store.get(&id), Err(KernelError::Io(_))));
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{mkfifoat, Mode, CWD};

        fs::remove_file(&path).unwrap();
        mkfifoat(CWD, &path, Mode::RUSR | Mode::WUSR).unwrap();
        assert!(matches!(
            store.get(&id),
            Err(KernelError::Io(e)) if e.kind() == io::ErrorKind::InvalidData
        ));
    }
}

struct CwdGuard(PathBuf);

impl CwdGuard {
    fn enter(path: &Path) -> Self {
        let original = std::env::current_dir().unwrap();
        std::env::set_current_dir(path).unwrap();
        Self(original)
    }
}

impl Drop for CwdGuard {
    fn drop(&mut self) {
        std::env::set_current_dir(&self.0).unwrap();
    }
}

#[test]
fn put_accepts_a_relative_store_root_when_its_top_directory_is_missing() {
    let _lock = CWD_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let dir = TestDir::new("fs-relative-root");
    let _cwd = CwdGuard::enter(dir.path());
    let store = FsStore::new("store", HashAlgorithm::Sha384);
    let encoded = encoded_blob(b"relative-root");

    let id = store.put(&encoded).unwrap();

    assert_eq!(store.get(&id).unwrap(), encoded);
    assert!(Path::new("store").is_dir());
}

#[test]
fn put_syncs_the_parent_of_every_directory_it_creates() {
    let dir = TestDir::new("fs-dir-sync");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let objects = dir.path().join("objects");
    let blob = crate::object::Blob { content: vec![1] };
    let encoded = crate::encoding::Canonical::encode(&blob).unwrap();
    synced::take();
    let id = store.put(&encoded).unwrap();
    let shard = store.object_path(&id).parent().unwrap().to_path_buf();
    let alg_dir = objects.join("sha384");
    // objects/ and objects/sha384/ and the shard were all new: each
    // one's parent is synced when it is created, top down, then the shard
    // after the rename.
    assert_eq!(
        synced::take(),
        vec![
            dir.path().to_path_buf(),
            objects.clone(),
            alg_dir.clone(),
            shard.clone()
        ]
    );

    // A second object in a new shard: only that shard is new.
    let other = (2u8..)
        .map(|n| {
            crate::encoding::Canonical::encode(&crate::object::Blob { content: vec![n] }).unwrap()
        })
        .find(|e| {
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, e);
            store.object_path(&id).parent().unwrap() != shard
        })
        .unwrap();
    let id2 = store.put(&other).unwrap();
    let shard2 = store.object_path(&id2).parent().unwrap().to_path_buf();
    assert_eq!(synced::take(), vec![alg_dir.clone(), shard2.clone()]);

    // Into an existing shard: just the shard, after the rename.
    let same_shard = (1000u32..)
        .map(|n| {
            crate::encoding::Canonical::encode(&crate::object::Blob {
                content: n.to_be_bytes().to_vec(),
            })
            .unwrap()
        })
        .find(|e| {
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, e);
            store.object_path(&id).parent().unwrap() == shard2
        })
        .unwrap();
    store.put(&same_shard).unwrap();
    assert_eq!(synced::take(), vec![shard2]);

    // An object already stored writes and syncs nothing.
    store.put(&encoded).unwrap();
    assert!(synced::take().is_empty());
}

#[test]
fn create_temp_retries_a_taken_name_and_only_that() {
    let dir = TestDir::new("fs-create-temp");
    let tried = RefCell::new(Vec::new());
    let (path, file) = create_temp_with(dir.path(), |p| {
        tried.borrow_mut().push(p.to_path_buf());
        if tried.borrow().len() <= 3 {
            std::fs::write(p, b"theirs")?;
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        OpenOptions::new().write(true).create_new(true).open(p)
    })
    .unwrap();
    drop(file);
    let tried = tried.into_inner();
    assert_eq!(tried.len(), 4);
    assert_eq!(tried.last(), Some(&path));
    let unique: std::collections::HashSet<_> = tried.iter().collect();
    assert_eq!(unique.len(), 4, "{tried:?}");
    let prefix = format!("{TEMP_PREFIX}{}-", std::process::id());
    for p in &tried {
        let name = p.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with(&prefix), "{name}");
    }
    for p in &tried[..3] {
        assert_eq!(std::fs::read(p).unwrap(), b"theirs");
    }

    let calls = RefCell::new(0u32);
    let err = create_temp_with(dir.path(), |_| {
        *calls.borrow_mut() += 1;
        Err(io::ErrorKind::PermissionDenied.into())
    })
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(calls.into_inner(), 1);
}

#[test]
fn create_temp_stops_after_a_thousand_taken_names() {
    let dir = TestDir::new("fs-create-temp-cap");
    let tried = RefCell::new(Vec::new());
    let err = create_temp_with(dir.path(), |p| {
        tried.borrow_mut().push(p.to_path_buf());
        Err(io::ErrorKind::AlreadyExists.into())
    })
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    let tried = tried.into_inner();
    assert_eq!(tried.len(), 1_000);
    let unique: std::collections::HashSet<_> = tried.iter().collect();
    assert_eq!(unique.len(), 1_000, "{tried:?}");

    let (path, file) = create_temp(dir.path()).unwrap();
    drop(file);
    assert!(path.exists());
}

fn encoded_blob(payload: &[u8]) -> Vec<u8> {
    use crate::encoding::Canonical;
    crate::object::Blob {
        content: payload.to_vec(),
    }
    .encode()
    .unwrap()
}

fn assert_no_temp_files(root: &Path) {
    let objects = root.join("objects");
    if !objects.exists() {
        return;
    }
    let mut stack = vec![objects];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                assert!(
                    !name.starts_with(TEMP_PREFIX),
                    "leftover temp file: {}",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn batch_round_trip_across_chunks_and_no_temp_files_left() {
    let dir = TestDir::new("fs-batch-roundtrip");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch();

    let count = BATCH_CHUNK_SIZE * 2 + 17;
    let mut expected = Vec::with_capacity(count);
    for i in 0..count {
        let bytes = encoded_blob(format!("object-{i}").as_bytes());
        let id = batch.put(&bytes).unwrap();
        assert!(batch.contains(&id).unwrap());
        assert_eq!(batch.get(&id).unwrap(), bytes);
        expected.push((id, bytes));
    }
    assert!(format!("{batch:?}").contains("FsStoreBatch"));

    batch.finish().unwrap();
    assert_no_temp_files(dir.path());

    for (id, bytes) in &expected {
        assert!(store.contains(id).unwrap());
        assert_eq!(store.get(id).unwrap(), *bytes);
    }
}

#[test]
fn batch_get_reads_an_object_flushed_between_staged_lookup_and_read() {
    let dir = TestDir::new("fs-batch-get-flush");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch();
    let encoded = encoded_blob(b"flushed-before-read");
    let id = batch.put(&encoded).unwrap();

    let item = {
        let mut state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.staged.pop().unwrap()
    };
    let temp = item.temp.clone();
    let target = item.target.clone();
    batch_get_hook::set(move || {
        drop(item.file);
        fs::rename(&temp, &target).unwrap();
    });

    assert_eq!(batch.get(&id).unwrap(), encoded);
}

#[test]
fn batch_deduplicates_and_never_overwrites_existing() {
    let dir = TestDir::new("fs-batch-dedup");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let existing = encoded_blob(b"already-there");
    let existing_id = store.put(&existing).unwrap();
    let existing_path = store.object_path(&existing_id);
    let mut corrupt = existing.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(&existing_path, &corrupt).unwrap();

    let dup = encoded_blob(b"duplicate-in-batch");
    let batch = store.batch();
    assert_eq!(batch.put(&existing).unwrap(), existing_id);
    let id1 = batch.put(&dup).unwrap();
    let id2 = batch.put(&dup).unwrap();
    assert_eq!(id1, id2);

    // Force a chunk flush, then put the same object again across chunks.
    for i in 0..BATCH_CHUNK_SIZE {
        batch
            .put(&encoded_blob(format!("filler-{i}").as_bytes()))
            .unwrap();
    }
    assert_eq!(batch.put(&dup).unwrap(), id1);
    batch.finish().unwrap();

    assert_no_temp_files(dir.path());
    assert_eq!(store.get(&id1).unwrap(), dup);
    assert_eq!(fs::read(&existing_path).unwrap(), corrupt);
}

#[test]
fn batch_drop_without_finish_removes_uncommitted_temp_files() {
    let dir = TestDir::new("fs-batch-drop");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let mut ids = Vec::new();
    {
        let batch = store.batch();
        for i in 0..5 {
            let bytes = encoded_blob(format!("uncommitted-{i}").as_bytes());
            let id = batch.put(&bytes).unwrap();
            assert!(batch.contains(&id).unwrap());
            assert!(!store.contains(&id).unwrap());
            ids.push(id);
        }
    }
    for id in &ids {
        assert!(!store.contains(id).unwrap());
    }
    assert_no_temp_files(dir.path());
}

#[test]
fn batch_rejects_invalid_objects_and_works_with_store_file() {
    let dir = TestDir::new("fs-batch-store-file");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch();

    assert!(matches!(
        batch.put(b"not an object"),
        Err(KernelError::Decode(_))
    ));

    let data: Vec<u8> = (0u8..=255).cycle().take(1_500_000).collect();
    let params = crate::chunk::ChunkerParams::default();
    let id = crate::chunk::store_file(&batch, HashAlgorithm::Sha384, &data, &params).unwrap();
    batch.finish().unwrap();

    assert_no_temp_files(dir.path());
    assert_eq!(crate::chunk::read_file(&store, &id).unwrap(), data);
}

#[test]
fn batch_empty_finish_is_ok() {
    let dir = TestDir::new("fs-batch-empty");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    store.batch().finish().unwrap();
    assert!(!dir.path().join("objects").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn batch_finish_sync_failure_removes_every_staged_temp_file() {
    let dir = TestDir::new("fs-batch-sync-failure");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch();
    let mut ids = Vec::new();
    for i in 0..5 {
        ids.push(
            batch
                .put(&encoded_blob(format!("sync-failure-{i}").as_bytes()))
                .unwrap(),
        );
    }

    // Inject a failure on Phase 1 syncfs (call index 0), before any rename.
    syncfs_hook::fail_on_call(0);
    let err = batch.finish().unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(syncfs_hook::take_count(), 1);
    assert_no_temp_files(dir.path());
    for id in &ids {
        assert!(!store.contains(id).unwrap());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn batch_finish_small_batches_use_targeted_sync_and_large_batches_use_syncfs() {
    let dir = TestDir::new("fs-batch-syncfs-threshold");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let objects = dir.path().join("objects");
    let alg_dir = objects.join("sha384");

    // Empty batch skips both syncfs and sync_dir calls.
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    store.batch().finish().unwrap();
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());

    // Small batches (1, 2, 3 objects) use per-file sync_data + targeted
    // sync_dir and zero syncfs calls.
    let mut first_small_bytes = None;
    for count in 1..LINUX_SYNCFS_THRESHOLD {
        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let batch = store.batch();
        let mut ids = Vec::with_capacity(count);
        let mut expected_shards = HashSet::new();
        let mut expected_parents = HashSet::new();
        for i in 0..count {
            let bytes = encoded_blob(format!("small-batch-{count}-{i}").as_bytes());
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
            let shard = store.object_path(&id).parent().unwrap().to_path_buf();
            if !shard.exists() {
                record_missing_parents(&shard, &mut expected_parents).unwrap();
            }
            expected_shards.insert(shard);
            let put_id = batch.put(&bytes).unwrap();
            assert_eq!(put_id, id);
            if first_small_bytes.is_none() {
                first_small_bytes = Some(bytes.clone());
            }
            ids.push((id, bytes));
        }
        {
            let state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
            assert_eq!(state.staged.len(), count);
            assert!(
                state.staged.iter().all(|item| item.file.is_some()),
                "count={count} should retain open file handles below threshold"
            );
        }
        batch.finish().unwrap();

        assert_eq!(syncfs_hook::take_count(), 0, "count={count}");
        assert_eq!(sync_data_hook::take_count(), count, "count={count}");

        let synced_dirs = synced::take();
        assert_eq!(
            synced_dirs.len(),
            expected_shards.len() + expected_parents.len(),
            "count={count}: {synced_dirs:?}"
        );
        let actual_shards: HashSet<PathBuf> = synced_dirs[..expected_shards.len()]
            .iter()
            .cloned()
            .collect();
        assert_eq!(actual_shards, expected_shards, "count={count}");

        let mut expected_parents_ordered: Vec<PathBuf> = expected_parents.into_iter().collect();
        expected_parents_ordered.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
        if count == 1 {
            // First batch on an empty store creates objects/, objects/sha384/,
            // and the shard, so parents are synced deepest-first:
            // alg_dir -> objects -> root.
            assert_eq!(
                expected_parents_ordered,
                vec![alg_dir.clone(), objects.clone(), dir.path().to_path_buf()]
            );
        }
        assert_eq!(
            &synced_dirs[expected_shards.len()..],
            expected_parents_ordered.as_slice(),
            "count={count}"
        );
        assert_no_temp_files(dir.path());
        for (id, bytes) in &ids {
            assert_eq!(store.get(id).unwrap(), *bytes);
        }
    }

    // Two objects landing in the same existing shard sync that shard only once.
    let same_shard_first = encoded_blob(b"same-shard-seed");
    let seed_id = store.put(&same_shard_first).unwrap();
    let target_shard = store.object_path(&seed_id).parent().unwrap().to_path_buf();
    let mut same_shard_objs = Vec::new();
    for n in 0u32.. {
        let bytes = encoded_blob(format!("same-shard-pair-{n}").as_bytes());
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
        if store.object_path(&id).parent().unwrap() == target_shard {
            same_shard_objs.push((id, bytes));
            if same_shard_objs.len() == 2 {
                break;
            }
        }
    }
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    let batch = store.batch();
    for (_, bytes) in &same_shard_objs {
        batch.put(bytes).unwrap();
    }
    batch.finish().unwrap();
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 2);
    assert_eq!(synced::take(), vec![target_shard]);
    assert_no_temp_files(dir.path());

    // Batches at or above LINUX_SYNCFS_THRESHOLD drop retained handles and
    // use exactly 2 syncfs barriers and zero sync_dir / sync_data calls.
    for count in [LINUX_SYNCFS_THRESHOLD, 5, BATCH_CHUNK_SIZE * 2 + 17] {
        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let batch = store.batch();
        let mut ids = Vec::with_capacity(count);
        for i in 0..count {
            let bytes = encoded_blob(format!("syncfs-count-{count}-{i}").as_bytes());
            ids.push((batch.put(&bytes).unwrap(), bytes));
        }
        {
            let state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
            assert_eq!(state.staged.len(), count);
            assert!(
                state.staged.iter().all(|item| item.file.is_none()),
                "count={count} should drop all retained file handles at/above threshold"
            );
        }
        batch.finish().unwrap();
        assert_eq!(syncfs_hook::take_count(), 2, "count={count}");
        assert_eq!(sync_data_hook::take_count(), 0, "count={count}");
        assert!(synced::take().is_empty(), "count={count}");
        assert_no_temp_files(dir.path());
        for (id, bytes) in &ids {
            assert_eq!(store.get(id).unwrap(), *bytes);
        }
    }

    // Batch containing only already-existing objects skips syncfs, sync_data, and sync_dir.
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    let batch = store.batch();
    batch.put(first_small_bytes.as_ref().unwrap()).unwrap();
    batch.finish().unwrap();
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn batch_finish_small_sync_data_failure_removes_every_staged_temp_file() {
    let dir = TestDir::new("fs-batch-small-sync-data-failure");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch();
    let mut ids = Vec::new();
    for i in 0..(LINUX_SYNCFS_THRESHOLD - 1) {
        ids.push(
            batch
                .put(&encoded_blob(format!("small-sync-failure-{i}").as_bytes()))
                .unwrap(),
        );
    }

    synced::take();
    syncfs_hook::reset();
    // Inject failure on the second staged file's sync_data call (index 1).
    sync_data_hook::fail_on_call(1);
    let err = batch.finish().unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 2);
    assert!(synced::take().is_empty());
    assert_no_temp_files(dir.path());
    for id in &ids {
        assert!(!store.contains(id).unwrap());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn batch_finish_small_rename_failure_cleans_every_unrenamed_temp_file() {
    for failing in 0..(LINUX_SYNCFS_THRESHOLD - 1) {
        let dir = TestDir::new(&format!("fs-batch-small-rename-failure-{failing}"));
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = store.batch();
        let mut objects = Vec::new();
        for i in 0..(LINUX_SYNCFS_THRESHOLD - 1) {
            let encoded = encoded_blob(format!("small-rename-failure-{i}").as_bytes());
            let id = batch.put(&encoded).unwrap();
            objects.push((id, encoded));
        }

        fs::create_dir(store.object_path(&objects[failing].0)).unwrap();
        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let err = batch.finish().unwrap_err();
        assert!(matches!(err, KernelError::Io(_)), "{err:?}");
        assert_eq!(syncfs_hook::take_count(), 0);
        assert_eq!(sync_data_hook::take_count(), objects.len());
        assert!(synced::take().is_empty());
        assert_no_temp_files(dir.path());

        for (i, (id, encoded)) in objects.iter().enumerate() {
            let path = store.object_path(id);
            if i < failing {
                assert_eq!(fs::read(&path).unwrap(), *encoded);
            } else if i == failing {
                assert!(path.is_dir(), "{} is not the blocking dir", path.display());
            } else {
                assert!(
                    !path.exists(),
                    "{} was renamed after the failure",
                    path.display()
                );
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn batch_finish_large_rename_failure_cleans_every_unrenamed_temp_file() {
    let dir = TestDir::new("fs-batch-large-rename-failure");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch();
    let mut first = None;
    for i in 0..BATCH_CHUNK_SIZE + 5 {
        let encoded = encoded_blob(format!("large-rename-failure-{i}").as_bytes());
        let id = batch.put(&encoded).unwrap();
        first.get_or_insert(id);
    }
    fs::create_dir(store.object_path(first.as_ref().unwrap())).unwrap();

    syncfs_hook::reset();
    let err = batch.finish().unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    // Phase 1 syncfs ran, rename failed on the first item, Phase 2 skipped.
    assert_eq!(syncfs_hook::take_count(), 1);
    assert_no_temp_files(dir.path());
}

#[test]
fn run_bounded_parallel_processes_all_items_and_propagates_errors() {
    run_bounded_parallel::<usize>(&[], |_| Ok(())).unwrap();
    let single = AtomicUsize::new(0);
    run_bounded_parallel(&[1usize], |v| {
        single.fetch_add(*v, Ordering::Relaxed);
        Ok(())
    })
    .unwrap();
    assert_eq!(single.load(Ordering::Relaxed), 1);

    let items: Vec<usize> = (1..=32).collect();
    let sum = AtomicUsize::new(0);
    run_bounded_parallel(&items, |v| {
        sum.fetch_add(*v, Ordering::Relaxed);
        Ok(())
    })
    .unwrap();
    assert_eq!(sum.load(Ordering::Relaxed), 32 * 33 / 2);

    let err = run_bounded_parallel(&items, |v| {
        if *v == 17 {
            return Err(io::Error::other("boom"));
        }
        Ok(())
    })
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Other);
}

#[test]
fn batch_finish_rename_failure_cleans_the_current_and_remaining_temp_files() {
    for failing in [0, 2, 4] {
        let dir = TestDir::new(&format!("fs-batch-rename-failure-{failing}"));
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = store.batch();
        let mut objects = Vec::new();
        for i in 0..5 {
            let encoded = encoded_blob(format!("rename-failure-{i}").as_bytes());
            let id = batch.put(&encoded).unwrap();
            objects.push((id, encoded));
        }

        fs::create_dir(store.object_path(&objects[failing].0)).unwrap();
        let err = batch.finish().unwrap_err();
        assert!(matches!(err, KernelError::Io(_)), "{err:?}");
        assert_no_temp_files(dir.path());

        for (i, (id, encoded)) in objects.iter().enumerate() {
            let path = store.object_path(id);
            if i < failing {
                assert_eq!(fs::read(&path).unwrap(), *encoded);
            } else if i == failing {
                assert!(
                    path.is_dir(),
                    "{} is not the blocking directory",
                    path.display()
                );
            } else {
                assert!(
                    !path.exists(),
                    "{} was renamed after the failure",
                    path.display()
                );
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn batch_put_chunk_flush_rename_failure_cleans_every_temp_file() {
    let dir = TestDir::new("fs-batch-put-flush-rename-failure");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = store.batch();
    let mut first = None;
    for i in 0..BATCH_CHUNK_SIZE - 1 {
        let encoded = encoded_blob(format!("chunk-failure-{i}").as_bytes());
        let id = batch.put(&encoded).unwrap();
        first.get_or_insert(id);
    }
    fs::create_dir(store.object_path(first.as_ref().unwrap())).unwrap();

    let err = batch.put(&encoded_blob(b"chunk-failure-last")).unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_no_temp_files(dir.path());
}

#[test]
fn write_atomically_rename_failure_removes_the_temp_file() {
    let dir = TestDir::new("fs-write-atomically-rename-failure");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let encoded = encoded_blob(b"write-atomically-rename-failure");
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
    let target = store.object_path(&id);
    fs::create_dir_all(&target).unwrap();

    write_atomically(&target, &encoded).unwrap_err();
    assert!(target.is_dir());
    assert_no_temp_files(dir.path());
}

#[test]
fn record_missing_parents_walks_up_to_first_existing_ancestor() {
    let dir = TestDir::new("fs-batch-parents");
    let root = dir.path();
    let objects = root.join("objects");
    let alg = objects.join("sha384");
    let shard = alg.join("ab");

    // Empty root: shard, alg, and objects will all be created, so parents
    // needing sync are alg, objects, and root.
    let mut parents = HashSet::new();
    record_missing_parents(&shard, &mut parents).unwrap();
    assert_eq!(
        parents,
        HashSet::from([alg.clone(), objects.clone(), root.to_path_buf()])
    );

    // Once objects/ exists (as after `ord init`), only alg and objects need sync.
    fs::create_dir_all(&objects).unwrap();
    parents.clear();
    record_missing_parents(&shard, &mut parents).unwrap();
    assert_eq!(parents, HashSet::from([alg.clone(), objects.clone()]));

    // Once objects/<alg>/ exists, only alg needs sync for a new shard.
    fs::create_dir_all(&alg).unwrap();
    parents.clear();
    record_missing_parents(&shard, &mut parents).unwrap();
    assert_eq!(parents, HashSet::from([alg]));
}

#[test]
fn fs_store_and_batch_put_get_batch_preserve_integrity_and_cleanup() {
    let dir = TestDir::new("fs-put-get-batch");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let objects: Vec<Vec<u8>> = (0..20)
        .map(|i| encoded_blob(format!("batch-fs-{i}").as_bytes()))
        .collect();
    let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();

    let batch = store.batch();
    let ids = batch.put_batch(&refs).unwrap();
    let id_refs: Vec<&ObjectId> = ids.iter().collect();
    // Readable via get_batch while still staged.
    assert_eq!(batch.get_batch(&id_refs).unwrap(), objects);
    batch.finish().unwrap();
    assert_no_temp_files(dir.path());

    // Readable via FsStore::get_batch after commit.
    assert_eq!(store.get_batch(&id_refs).unwrap(), objects);

    // Corrupting two objects deterministically reports the lower-indexed one.
    for idx in [4, 15] {
        let path = store.object_path(&ids[idx]);
        let mut corrupt = objects[idx].clone();
        *corrupt.last_mut().unwrap() ^= 0xFF;
        fs::write(&path, &corrupt).unwrap();
    }
    let err = store.get_batch(&id_refs).unwrap_err();
    assert!(
        matches!(err, KernelError::Integrity(ref id) if *id == ids[4]),
        "expected integrity error for index 4, got {err:?}"
    );
}

#[test]
fn fs_store_put_batch_rename_failure_leaves_no_temp_files() {
    let dir = TestDir::new("fs-put-batch-rename-failure");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let objects: Vec<Vec<u8>> = (0..8)
        .map(|i| encoded_blob(format!("put-batch-fail-{i}").as_bytes()))
        .collect();
    let blocked_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &objects[3]);
    let blocked_path = store.object_path(&blocked_id);
    // Make target a directory so rename fails for index 3; wait: try_exists()
    // returns true for a directory, so test FsStoreBatch::put_batch + finish()
    // where the directory is created after staging.
    let batch = store.batch();
    let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
    let ids = batch.put_batch(&refs).unwrap();
    assert_eq!(ids[3], blocked_id);
    fs::create_dir_all(&blocked_path).unwrap();

    let err = batch.finish().unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_no_temp_files(dir.path());
}

#[test]
fn pack_objects_and_transparent_reads_after_removing_loose_copies() {
    let dir = TestDir::new("fs-pack-transparent");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let b1 = encoded_blob(&b"alpha ".repeat(512));
    let b2 = encoded_blob(&b"beta ".repeat(512));
    let b3 = encoded_blob(b"short");
    let id1 = store.put(&b1).unwrap();
    let id2 = store.put(&b2).unwrap();
    let id3 = store.put(&b3).unwrap();

    let loose = store.list_loose_objects().unwrap();
    assert_eq!(loose.len(), 3);

    let summary = store
        .pack_objects(&[id1.clone(), id2.clone(), id3.clone()])
        .unwrap();
    assert_eq!(summary.object_count, 3);
    assert!(summary.pack_bytes < summary.uncompressed_bytes);
    assert!(store.pack_contains(&id1).unwrap());
    assert!(store.pack_contains(&id2).unwrap());
    assert!(store.pack_contains(&id3).unwrap());

    let removed = store
        .remove_loose_objects(&[id1.clone(), id2.clone(), id3.clone()])
        .unwrap();
    assert_eq!(removed.files_removed, 3);
    assert!(store.list_loose_objects().unwrap().is_empty());

    // Transparent reads and contains succeed from packfile.
    assert!(store.contains(&id1).unwrap());
    assert!(store.contains(&id2).unwrap());
    assert!(store.contains(&id3).unwrap());
    assert_eq!(store.get(&id1).unwrap(), b1);
    assert_eq!(store.get(&id2).unwrap(), b2);
    assert_eq!(store.get(&id3).unwrap(), b3);

    // Re-putting an already-packed object does not recreate a loose copy.
    assert_eq!(store.put(&b1).unwrap(), id1);
    assert!(store.list_loose_objects().unwrap().is_empty());
}

#[test]
fn pack_objects_transparent_batch_reads_and_dedup_writes() {
    let dir = TestDir::new("fs-pack-batch");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let objects: Vec<Vec<u8>> = (0..6)
        .map(|i| encoded_blob(format!("packed-batch-{i}").as_bytes()))
        .collect();
    let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
    let ids = store.put_batch(&refs).unwrap();
    store.pack_objects(&ids).unwrap();
    store.remove_loose_objects(&ids).unwrap();
    assert!(store.list_loose_objects().unwrap().is_empty());

    // Batch reads transparently serve packed objects.
    let id_refs: Vec<&ObjectId> = ids.iter().collect();
    assert_eq!(store.get_batch(&id_refs).unwrap(), objects);

    // Re-putting packed objects via FsStore::put_batch or FsStoreBatch::put_batch
    // does not recreate loose copies.
    assert_eq!(store.put_batch(&refs).unwrap(), ids);
    assert!(store.list_loose_objects().unwrap().is_empty());

    let batch = store.batch();
    assert_eq!(batch.put_batch(&refs).unwrap(), ids);
    assert_eq!(batch.get_batch(&id_refs).unwrap(), objects);
    batch.finish().unwrap();
    assert!(store.list_loose_objects().unwrap().is_empty());
}

#[test]
fn simulated_crash_before_pack_publication_leaves_loose_objects_readable() {
    let dir = TestDir::new("fs-pack-crash");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let b1 = encoded_blob(b"crash-safe object one");
    let b2 = encoded_blob(b"crash-safe object two");
    let id1 = store.put(&b1).unwrap();
    let id2 = store.put(&b2).unwrap();

    pack::publish_hook::fail_before_idx();
    assert!(store.pack_objects(&[id1.clone(), id2.clone()]).is_err());

    // Loose objects remain intact and readable.
    assert_eq!(store.list_loose_objects().unwrap().len(), 2);
    assert_eq!(store.get(&id1).unwrap(), b1);
    assert_eq!(store.get(&id2).unwrap(), b2);

    // Orphaned .pack file is listed as a temp file and can be removed.
    let temps = store.list_temp_files().unwrap();
    assert_eq!(temps.len(), 1);
    let paths: Vec<PathBuf> = temps.into_iter().map(|(p, _)| p).collect();
    let stats = store.remove_files(&paths).unwrap();
    assert_eq!(stats.files_removed, 1);
    assert!(store.list_temp_files().unwrap().is_empty());
}

#[test]
fn publish_immutable_object_succeeds_and_removes_temp_when_target_already_exists() {
    let dir = TestDir::new("fs-publish-existing-target");
    let temp = dir.path().join(".tmp-1");
    let target = dir.path().join("object");
    fs::write(&temp, b"same-bytes").unwrap();
    fs::write(&target, b"same-bytes").unwrap();

    publish_immutable_object_with(
        &temp,
        &target,
        |_, _| Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        is_existing_regular_file,
    )
    .unwrap();

    assert!(!temp.exists());
    assert_eq!(fs::read(&target).unwrap(), b"same-bytes");
}

#[test]
fn publish_immutable_object_retries_transient_busy_error_without_sleeping() {
    let dir = TestDir::new("fs-publish-retry-success");
    let temp = dir.path().join(".tmp-2");
    let target = dir.path().join("object");
    fs::write(&temp, b"payload").unwrap();

    let mut attempts = 0usize;
    let mut waits = Vec::new();
    publish_immutable_object_with(
        &temp,
        &target,
        |from, to| {
            atomic_rename::rename_with_retry_using(
                from,
                to,
                |src, dst| {
                    attempts += 1;
                    if attempts <= 2 {
                        Err(io::Error::from(io::ErrorKind::PermissionDenied))
                    } else {
                        fs::rename(src, dst)
                    }
                },
                |ms| waits.push(ms),
            )
        },
        is_existing_regular_file,
    )
    .unwrap();

    assert_eq!(attempts, 3);
    assert_eq!(waits, vec![50, 100]);
    assert!(!temp.exists());
    assert_eq!(fs::read(&target).unwrap(), b"payload");
}

#[test]
fn publish_immutable_object_rejects_directory_target_and_removes_temp() {
    let dir = TestDir::new("fs-publish-dir-target");
    let temp = dir.path().join(".tmp-3");
    let target = dir.path().join("blocking-dir");
    fs::write(&temp, b"payload").unwrap();
    fs::create_dir(&target).unwrap();

    let err = publish_immutable_object_with(
        &temp,
        &target,
        |_, _| Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        is_existing_regular_file,
    )
    .unwrap_err();

    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(!temp.exists());
    assert!(target.is_dir());
}

#[test]
fn pack_cache_reuses_verified_index_and_handle_across_repeated_reads() {
    let dir = TestDir::new("fs-pack-cache-reuse");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let objects: Vec<Vec<u8>> = (0..12)
        .map(|i| encoded_blob(format!("cached-fs-object-{i}-{}", "a".repeat(128)).as_bytes()))
        .collect();
    let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
    let ids = store.put_batch(&refs).unwrap();

    store.pack_objects(&ids).unwrap();
    store.remove_loose_objects(&ids).unwrap();

    // Repeated pack_contains, get, and get_batch calls (including through a cloned FsStore)
    // should load and CRC32C-verify the .idx file once and open the .pack file once.
    let cloned = store.clone();
    let id_refs: Vec<&ObjectId> = ids.iter().collect();
    for _ in 0..3 {
        for (id, expected) in ids.iter().zip(objects.iter()) {
            assert!(store.pack_contains(id).unwrap());
            assert_eq!(store.get(id).unwrap(), *expected);
        }
        assert_eq!(cloned.get_batch(&id_refs).unwrap(), objects);
    }

    assert_eq!(store.pack_cache().index_load_count(), 1);
    assert_eq!(store.pack_cache().pack_open_count(), 1);
    assert_eq!(store.pack_cache().open_handle_count(), 1);
}

#[test]
fn pack_cache_refreshes_incrementally_after_pack_objects_and_external_writer() {
    let dir = TestDir::new("fs-pack-cache-incremental");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let b1 = encoded_blob(b"pack-one-object");
    let id1 = store.put(&b1).unwrap();
    store.pack_objects(std::slice::from_ref(&id1)).unwrap();
    store
        .remove_loose_objects(std::slice::from_ref(&id1))
        .unwrap();

    assert_eq!(store.get(&id1).unwrap(), b1);
    assert_eq!(store.pack_cache().index_load_count(), 1);

    // Second pack published in-process via FsStore::pack_objects.
    let b2 = encoded_blob(b"pack-two-object");
    let id2 = store.put(&b2).unwrap();
    store.pack_objects(std::slice::from_ref(&id2)).unwrap();
    store
        .remove_loose_objects(std::slice::from_ref(&id2))
        .unwrap();

    assert!(store.pack_contains(&id2).unwrap());
    assert_eq!(store.get(&id2).unwrap(), b2);
    assert_eq!(store.pack_cache().index_load_count(), 2);

    // Third pack published by an external writer (simulated via a separate FsStore).
    let external = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let b3 = encoded_blob(b"pack-three-external-object");
    let id3 = external.put(&b3).unwrap();
    external.pack_objects(std::slice::from_ref(&id3)).unwrap();
    external
        .remove_loose_objects(std::slice::from_ref(&id3))
        .unwrap();

    assert!(store.pack_contains(&id3).unwrap());
    assert_eq!(store.get(&id3).unwrap(), b3);
    assert_eq!(store.get(&id1).unwrap(), b1);
    assert_eq!(store.pack_cache().index_load_count(), 3);
}

#[test]
fn pack_cache_preserves_error_parity_on_corrupt_index_and_pack() {
    let dir_idx = TestDir::new("fs-pack-cache-corrupt-idx");
    let store_idx = FsStore::new(dir_idx.path(), HashAlgorithm::Sha384);
    let b1 = encoded_blob(b"corrupt-index-target");
    let id1 = store_idx.put(&b1).unwrap();
    let summary1 = store_idx.pack_objects(std::slice::from_ref(&id1)).unwrap();
    store_idx
        .remove_loose_objects(std::slice::from_ref(&id1))
        .unwrap();

    let mut idx_bytes = fs::read(&summary1.idx_path).unwrap();
    idx_bytes[17] ^= 0x01;
    fs::write(&summary1.idx_path, &idx_bytes).unwrap();

    for _ in 0..2 {
        assert!(matches!(
            store_idx.get(&id1),
            Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
        ));
        assert!(matches!(
            store_idx.pack_contains(&id1),
            Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
        ));
    }
    assert_eq!(store_idx.pack_cache().index_load_count(), 0);

    let dir_pack = TestDir::new("fs-pack-cache-corrupt-pack");
    let store_pack = FsStore::new(dir_pack.path(), HashAlgorithm::Sha384);
    let b2 = encoded_blob(&b"corrupt-pack-target ".repeat(64));
    let id2 = store_pack.put(&b2).unwrap();
    let summary2 = store_pack.pack_objects(std::slice::from_ref(&id2)).unwrap();
    store_pack
        .remove_loose_objects(std::slice::from_ref(&id2))
        .unwrap();

    let mut pack_bytes = fs::read(&summary2.pack_path).unwrap();
    let mid = pack_bytes.len() / 2;
    pack_bytes[mid] ^= 0xFF;
    fs::write(&summary2.pack_path, &pack_bytes).unwrap();

    assert!(matches!(
        store_pack.get(&id2),
        Err(KernelError::Integrity(ref got)) if *got == id2
    ));
}

#[test]
fn pack_index_snapshot_reuses_cache_and_invalidates_after_pack_objects() {
    let dir = TestDir::new("fs-pack-snapshot");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let b1 = encoded_blob(b"snapshot-pack-one");
    let b2 = encoded_blob(b"snapshot-pack-two");
    let id1 = store.put(&b1).unwrap();
    let id2 = store.put(&b2).unwrap();

    let snap0 = store.pack_index_snapshot().unwrap();
    assert!(!snap0.contains(&id1).unwrap());
    assert!(!snap0.contains(&id2).unwrap());
    assert_eq!(store.pack_cache().index_load_count(), 0);

    store.pack_objects(std::slice::from_ref(&id1)).unwrap();
    let snap1 = store.pack_index_snapshot().unwrap();
    assert!(snap1.contains(&id1).unwrap());
    assert!(!snap1.contains(&id2).unwrap());
    assert_eq!(store.pack_cache().index_load_count(), 1);

    // Subsequent snapshot and batch writes reuse the cached index without reloading.
    let batch = store.batch();
    let id1_again = batch.put(&b1).unwrap();
    assert_eq!(id1_again, id1);
    batch.finish().unwrap();
    assert_eq!(store.pack_cache().index_load_count(), 1);

    // Packing a second object invalidates the cache so a new snapshot sees both.
    store.pack_objects(std::slice::from_ref(&id2)).unwrap();
    let snap2 = store.pack_index_snapshot().unwrap();
    assert!(snap2.contains(&id1).unwrap());
    assert!(snap2.contains(&id2).unwrap());
    assert_eq!(store.pack_cache().index_load_count(), 2);
}

#[test]
fn in_place_corrupt_cached_index_is_detected_by_fs_store() {
    let dir = TestDir::new("fs-inplace-corrupt-idx");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let b1 = encoded_blob(b"warm-cached-idx-target");
    let id1 = store.put(&b1).unwrap();
    let summary = store.pack_objects(std::slice::from_ref(&id1)).unwrap();
    store
        .remove_loose_objects(std::slice::from_ref(&id1))
        .unwrap();

    // Warm the cache first.
    assert!(store.pack_contains(&id1).unwrap());
    assert_eq!(store.pack_cache().index_load_count(), 1);

    // Corrupt the cached .idx file in place (append a byte so length changes
    // without touching the parent directory's entry list).
    let mut idx_bytes = fs::read(&summary.idx_path).unwrap();
    idx_bytes.push(0xFF);
    fs::write(&summary.idx_path, &idx_bytes).unwrap();

    assert!(matches!(
        store.pack_contains(&id1),
        Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
    ));
    assert!(matches!(
        store.pack_index_snapshot(),
        Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
    ));
    assert!(matches!(
        store.get(&id1),
        Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
    ));
}

#[test]
fn pack_objects_produces_byte_identical_pack_and_index_with_parallel_io() {
    let dir_a = TestDir::new("fs-pack-det-a");
    let dir_b = TestDir::new("fs-pack-det-b");
    let store_a = FsStore::new(dir_a.path(), HashAlgorithm::Sha384);
    let store_b = FsStore::new(dir_b.path(), HashAlgorithm::Sha384);

    let objects: Vec<Vec<u8>> = (0..48)
        .map(|i| encoded_blob(format!("parallel-pack-item-{i}-{}", "z".repeat(i * 16)).as_bytes()))
        .collect();
    let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
    let ids_a = store_a.put_batch(&refs).unwrap();
    let mut ids_b = store_b.put_batch(&refs).unwrap();
    ids_b.reverse();

    let sum_a = store_a.pack_objects(&ids_a).unwrap();
    let sum_b = store_b.pack_objects(&ids_b).unwrap();

    assert_eq!(sum_a.pack_path.file_name(), sum_b.pack_path.file_name());
    assert_eq!(
        fs::read(&sum_a.pack_path).unwrap(),
        fs::read(&sum_b.pack_path).unwrap()
    );
    assert_eq!(
        fs::read(&sum_a.idx_path).unwrap(),
        fs::read(&sum_b.idx_path).unwrap()
    );
}

fn prepared_blob(alg: HashAlgorithm, payload: &[u8]) -> PreparedObject {
    let bytes = encoded_blob(payload);
    let id = ObjectId::of_encoded(alg, &bytes);
    PreparedObject::new_validated(id, bytes)
}

#[test]
fn fs_store_put_batch_and_put_prepared_batch_deduplicate_and_preserve_order() {
    let dir = TestDir::new("fs-store-batch-dedup");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Pre-populate one loose object and corrupt it on disk to verify it is never overwritten.
    let existing_loose = encoded_blob(b"existing-loose-obj");
    let existing_loose_id = store.put(&existing_loose).unwrap();
    let existing_loose_path = store.object_path(&existing_loose_id);
    let mut corrupt = existing_loose.clone();
    *corrupt.last_mut().unwrap() ^= 0x01;
    fs::write(&existing_loose_path, &corrupt).unwrap();

    // Pre-populate one packed object with its loose copy removed.
    let existing_packed = encoded_blob(b"existing-packed-obj");
    let existing_packed_id = store.put(&existing_packed).unwrap();
    store
        .pack_objects(std::slice::from_ref(&existing_packed_id))
        .unwrap();
    store
        .remove_loose_objects(std::slice::from_ref(&existing_packed_id))
        .unwrap();

    // Empty batches return empty Vec.
    assert!(store.put_batch(&[]).unwrap().is_empty());
    assert!(store.put_prepared_batch(Vec::new()).unwrap().is_empty());

    // Single-object put_batch fast path.
    let single = encoded_blob(b"single-put-batch");
    let single_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &single);
    assert_eq!(
        store.put_batch(&[single.as_slice()]).unwrap(),
        vec![single_id.clone()]
    );
    assert_eq!(store.get(&single_id).unwrap(), single);

    // Multi-object put_batch with intra-batch duplicates, existing loose, and packed objects.
    let fresh_a = encoded_blob(b"put-batch-fresh-a");
    let fresh_b = encoded_blob(b"put-batch-fresh-b");
    let id_a = ObjectId::of_encoded(HashAlgorithm::Sha384, &fresh_a);
    let id_b = ObjectId::of_encoded(HashAlgorithm::Sha384, &fresh_b);
    let batch_ids = store
        .put_batch(&[
            fresh_a.as_slice(),
            existing_loose.as_slice(),
            fresh_b.as_slice(),
            fresh_a.as_slice(),
            existing_packed.as_slice(),
        ])
        .unwrap();
    assert_eq!(
        batch_ids,
        vec![
            id_a.clone(),
            existing_loose_id.clone(),
            id_b.clone(),
            id_a.clone(),
            existing_packed_id.clone(),
        ]
    );
    assert_eq!(store.get(&id_a).unwrap(), fresh_a);
    assert_eq!(store.get(&id_b).unwrap(), fresh_b);
    assert_eq!(fs::read(&existing_loose_path).unwrap(), corrupt);
    assert!(!store.object_path(&existing_packed_id).exists());
    assert_no_temp_files(dir.path());

    // Multi-object put_prepared_batch with intra-batch duplicates, existing loose, and packed.
    let prep_c = prepared_blob(HashAlgorithm::Sha384, b"put-prepared-fresh-c");
    let prep_d = prepared_blob(HashAlgorithm::Sha384, b"put-prepared-fresh-d");
    let id_c = prep_c.id().clone();
    let id_d = prep_d.id().clone();
    let bytes_c = prep_c.as_bytes().to_vec();
    let bytes_d = prep_d.as_bytes().to_vec();
    let prep_ids = store
        .put_prepared_batch(vec![
            prep_c.clone(),
            PreparedObject::new_validated(existing_loose_id.clone(), existing_loose.clone()),
            prep_d,
            prep_c,
            PreparedObject::new_validated(existing_packed_id.clone(), existing_packed.clone()),
        ])
        .unwrap();
    assert_eq!(
        prep_ids,
        vec![
            id_c.clone(),
            existing_loose_id,
            id_d.clone(),
            id_c.clone(),
            existing_packed_id.clone(),
        ]
    );
    assert_eq!(store.get(&id_c).unwrap(), bytes_c);
    assert_eq!(store.get(&id_d).unwrap(), bytes_d);
    assert_eq!(fs::read(&existing_loose_path).unwrap(), corrupt);
    assert!(!store.object_path(&existing_packed_id).exists());
    assert_no_temp_files(dir.path());
}

#[test]
fn fs_store_put_batch_and_put_prepared_batch_reject_invalid_inputs_cleanly() {
    let dir = TestDir::new("fs-store-batch-errors");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Invalid encoded bytes in put_batch fail before writing any object or temp file.
    let valid = encoded_blob(b"valid-before-invalid");
    let valid_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &valid);
    let err = store
        .put_batch(&[valid.as_slice(), b"not-a-valid-object"])
        .unwrap_err();
    assert!(matches!(err, KernelError::Decode(_)), "{err:?}");
    assert!(!store.contains(&valid_id).unwrap());
    assert_no_temp_files(dir.path());

    // Hash algorithm mismatch in put_prepared_batch fails before writing any object or temp file.
    let wrong_alg = prepared_blob(HashAlgorithm::Sha512, b"wrong-alg-obj");
    let ok_obj = prepared_blob(HashAlgorithm::Sha384, b"ok-before-wrong-alg");
    let ok_id = ok_obj.id().clone();
    let err = store
        .put_prepared_batch(vec![ok_obj, wrong_alg])
        .unwrap_err();
    assert!(matches!(err, KernelError::InvalidParams(_)), "{err:?}");
    assert!(!store.contains(&ok_id).unwrap());
    assert_no_temp_files(dir.path());
}

#[cfg(target_os = "linux")]
#[test]
fn fs_store_put_batch_sync_counts_across_small_and_large_batches() {
    let dir = TestDir::new("fs-store-put-batch-syncs");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Empty batch performs zero syncs.
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    assert!(store.put_batch(&[]).unwrap().is_empty());
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());

    // Single-object fast path delegates to FsStore::put (write_atomically).
    let single = encoded_blob(b"fs-put-batch-single");
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    let single_ids = store.put_batch(&[single.as_slice()]).unwrap();
    assert_eq!(single_ids.len(), 1);
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(!synced::take().is_empty());

    // Small batches (2..LINUX_SYNCFS_THRESHOLD) use per-file sync_data + targeted
    // sync_dir and zero syncfs calls.
    for count in 2..LINUX_SYNCFS_THRESHOLD {
        let objects: Vec<Vec<u8>> = (0..count)
            .map(|i| encoded_blob(format!("fs-put-batch-small-{count}-{i}").as_bytes()))
            .collect();
        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
        let mut expected_shards = HashSet::new();
        let mut expected_parents = HashSet::new();
        for bytes in &objects {
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, bytes);
            let shard = store.object_path(&id).parent().unwrap().to_path_buf();
            if !shard.exists() {
                record_missing_parents(&shard, &mut expected_parents).unwrap();
            }
            expected_shards.insert(shard);
        }

        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let ids = store.put_batch(&refs).unwrap();
        assert_eq!(ids.len(), count);
        assert_eq!(syncfs_hook::take_count(), 0, "count={count}");
        assert_eq!(sync_data_hook::take_count(), count, "count={count}");
        assert_eq!(
            synced::take().len(),
            expected_shards.len() + expected_parents.len(),
            "count={count}"
        );
        assert_no_temp_files(dir.path());
        for (id, bytes) in ids.iter().zip(objects.iter()) {
            assert_eq!(store.get(id).unwrap(), *bytes);
        }
    }

    // Large batches (>= LINUX_SYNCFS_THRESHOLD) use exactly 2 syncfs barriers
    // and zero sync_data / sync_dir calls.
    let mut large_objects = Vec::new();
    for count in [LINUX_SYNCFS_THRESHOLD, 10] {
        let objects: Vec<Vec<u8>> = (0..count)
            .map(|i| encoded_blob(format!("fs-put-batch-large-{count}-{i}").as_bytes()))
            .collect();
        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();

        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let ids = store.put_batch(&refs).unwrap();
        assert_eq!(ids.len(), count);
        assert_eq!(syncfs_hook::take_count(), 2, "count={count}");
        assert_eq!(sync_data_hook::take_count(), 0, "count={count}");
        assert!(synced::take().is_empty(), "count={count}");
        assert_no_temp_files(dir.path());
        for (id, bytes) in ids.iter().zip(objects.iter()) {
            assert_eq!(store.get(id).unwrap(), *bytes);
        }
        if large_objects.is_empty() {
            large_objects = objects;
        }
    }

    // Re-putting already-existing objects skips all sync calls.
    let existing_refs: Vec<&[u8]> = large_objects.iter().map(Vec::as_slice).collect();
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    let ids = store.put_batch(&existing_refs).unwrap();
    assert_eq!(ids.len(), large_objects.len());
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());

    // Re-putting already-packed objects skips all sync calls and creates no loose files.
    store.pack_objects(&ids).unwrap();
    store.remove_loose_objects(&ids).unwrap();
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    assert_eq!(store.put_batch(&existing_refs).unwrap(), ids);
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());
    for id in &ids {
        assert!(!store.object_path(id).exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn fs_store_put_prepared_batch_sync_counts_across_small_and_large_batches() {
    let dir = TestDir::new("fs-store-put-prepared-batch-syncs");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Empty batch performs zero syncs.
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    assert!(store.put_prepared_batch(Vec::new()).unwrap().is_empty());
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());

    // Small batches (1..LINUX_SYNCFS_THRESHOLD) use per-file sync_data + targeted
    // sync_dir and zero syncfs calls.
    for count in 1..LINUX_SYNCFS_THRESHOLD {
        let prepared: Vec<PreparedObject> = (0..count)
            .map(|i| {
                prepared_blob(
                    HashAlgorithm::Sha384,
                    format!("fs-put-prepared-small-{count}-{i}").as_bytes(),
                )
            })
            .collect();
        let expected: Vec<(ObjectId, Vec<u8>)> = prepared
            .iter()
            .map(|o| (o.id().clone(), o.as_bytes().to_vec()))
            .collect();
        let mut expected_shards = HashSet::new();
        let mut expected_parents = HashSet::new();
        for (id, _) in &expected {
            let shard = store.object_path(id).parent().unwrap().to_path_buf();
            if !shard.exists() {
                record_missing_parents(&shard, &mut expected_parents).unwrap();
            }
            expected_shards.insert(shard);
        }

        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let ids = store.put_prepared_batch(prepared).unwrap();
        assert_eq!(ids.len(), count);
        assert_eq!(syncfs_hook::take_count(), 0, "count={count}");
        assert_eq!(sync_data_hook::take_count(), count, "count={count}");
        assert_eq!(
            synced::take().len(),
            expected_shards.len() + expected_parents.len(),
            "count={count}"
        );
        assert_no_temp_files(dir.path());
        for (id, (expected_id, bytes)) in ids.iter().zip(expected.iter()) {
            assert_eq!(id, expected_id);
            assert_eq!(store.get(id).unwrap(), *bytes);
        }
    }

    // Large batches (>= LINUX_SYNCFS_THRESHOLD) use exactly 2 syncfs barriers
    // and zero sync_data / sync_dir calls.
    let mut large_prepared = Vec::new();
    for count in [LINUX_SYNCFS_THRESHOLD, 10] {
        let prepared: Vec<PreparedObject> = (0..count)
            .map(|i| {
                prepared_blob(
                    HashAlgorithm::Sha384,
                    format!("fs-put-prepared-large-{count}-{i}").as_bytes(),
                )
            })
            .collect();
        let expected: Vec<(ObjectId, Vec<u8>)> = prepared
            .iter()
            .map(|o| (o.id().clone(), o.as_bytes().to_vec()))
            .collect();
        if large_prepared.is_empty() {
            large_prepared = prepared.clone();
        }

        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let ids = store.put_prepared_batch(prepared).unwrap();
        assert_eq!(ids.len(), count);
        assert_eq!(syncfs_hook::take_count(), 2, "count={count}");
        assert_eq!(sync_data_hook::take_count(), 0, "count={count}");
        assert!(synced::take().is_empty(), "count={count}");
        assert_no_temp_files(dir.path());
        for (id, (expected_id, bytes)) in ids.iter().zip(expected.iter()) {
            assert_eq!(id, expected_id);
            assert_eq!(store.get(id).unwrap(), *bytes);
        }
    }

    // Re-putting already-existing objects skips all sync calls.
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    let ids = store.put_prepared_batch(large_prepared.clone()).unwrap();
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());

    // Re-putting already-packed objects skips all sync calls and creates no loose files.
    store.pack_objects(&ids).unwrap();
    store.remove_loose_objects(&ids).unwrap();
    synced::take();
    syncfs_hook::reset();
    sync_data_hook::reset();
    assert_eq!(store.put_prepared_batch(large_prepared).unwrap(), ids);
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert!(synced::take().is_empty());
    for id in &ids {
        assert!(!store.object_path(id).exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn fs_store_batch_writes_clean_up_temp_files_on_sync_failures() {
    let dir = TestDir::new("fs-store-batch-sync-failures");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Small put_batch: injected sync_data failure cleans up all temp files.
    let small_objs: Vec<Vec<u8>> = (0..2)
        .map(|i| encoded_blob(format!("small-put-batch-err-{i}").as_bytes()))
        .collect();
    let small_ids: Vec<ObjectId> = small_objs
        .iter()
        .map(|b| ObjectId::of_encoded(HashAlgorithm::Sha384, b))
        .collect();
    let small_refs: Vec<&[u8]> = small_objs.iter().map(Vec::as_slice).collect();
    syncfs_hook::reset();
    sync_data_hook::fail_on_call(1);
    let err = store.put_batch(&small_refs).unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 2);
    assert_no_temp_files(dir.path());
    for id in &small_ids {
        assert!(!store.contains(id).unwrap());
    }

    // Large put_batch: injected Phase 1 syncfs failure cleans up all temp files.
    let large_objs: Vec<Vec<u8>> = (0..LINUX_SYNCFS_THRESHOLD + 2)
        .map(|i| encoded_blob(format!("large-put-batch-err-{i}").as_bytes()))
        .collect();
    let large_ids: Vec<ObjectId> = large_objs
        .iter()
        .map(|b| ObjectId::of_encoded(HashAlgorithm::Sha384, b))
        .collect();
    let large_refs: Vec<&[u8]> = large_objs.iter().map(Vec::as_slice).collect();
    sync_data_hook::reset();
    syncfs_hook::fail_on_call(0);
    let err = store.put_batch(&large_refs).unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(syncfs_hook::take_count(), 1);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert_no_temp_files(dir.path());
    for id in &large_ids {
        assert!(!store.contains(id).unwrap());
    }

    // Small put_prepared_batch: injected sync_data failure cleans up all temp files.
    let small_prep: Vec<PreparedObject> = (0..2)
        .map(|i| {
            prepared_blob(
                HashAlgorithm::Sha384,
                format!("small-prep-batch-err-{i}").as_bytes(),
            )
        })
        .collect();
    let small_prep_ids: Vec<ObjectId> = small_prep.iter().map(|o| o.id().clone()).collect();
    syncfs_hook::reset();
    sync_data_hook::fail_on_call(0);
    let err = store.put_prepared_batch(small_prep).unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(syncfs_hook::take_count(), 0);
    assert_eq!(sync_data_hook::take_count(), 1);
    assert_no_temp_files(dir.path());
    for id in &small_prep_ids {
        assert!(!store.contains(id).unwrap());
    }

    // Large put_prepared_batch: injected Phase 1 syncfs failure cleans up all temp files.
    let large_prep: Vec<PreparedObject> = (0..LINUX_SYNCFS_THRESHOLD + 2)
        .map(|i| {
            prepared_blob(
                HashAlgorithm::Sha384,
                format!("large-prep-batch-err-{i}").as_bytes(),
            )
        })
        .collect();
    let large_prep_ids: Vec<ObjectId> = large_prep.iter().map(|o| o.id().clone()).collect();
    sync_data_hook::reset();
    syncfs_hook::fail_on_call(0);
    let err = store.put_prepared_batch(large_prep).unwrap_err();
    assert!(matches!(err, KernelError::Io(_)), "{err:?}");
    assert_eq!(syncfs_hook::take_count(), 1);
    assert_eq!(sync_data_hook::take_count(), 0);
    assert_no_temp_files(dir.path());
    for id in &large_prep_ids {
        assert!(!store.contains(id).unwrap());
    }
}
