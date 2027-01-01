use std::cell::RefCell;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use pqvcs_kernel::store::PreparedObject;

use super::{
    filler, hash_chunk, read_file, run_pipelined_chunks, store_file, store_file_reader,
    ChunkerParams, HashAlgorithm, KernelError, MemoryStore, ObjectId, ObjectStore,
    MAX_BATCH_CHUNKS, MIB,
};

struct NonSyncStore {
    inner: RefCell<MemoryStore>,
}

impl NonSyncStore {
    fn new(alg: HashAlgorithm) -> Self {
        Self {
            inner: RefCell::new(MemoryStore::new(alg)),
        }
    }
}

impl ObjectStore for NonSyncStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.borrow().put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.inner.borrow().get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.borrow().contains(id)
    }
}

struct FailOnFirstBatchStore {
    inner: MemoryStore,
}

impl FailOnFirstBatchStore {
    fn new(alg: HashAlgorithm) -> Self {
        Self {
            inner: MemoryStore::new(alg),
        }
    }
}

impl ObjectStore for FailOnFirstBatchStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }

    fn put_prepared_batch_reclaim(
        &self,
        _objects: Vec<PreparedObject>,
    ) -> Result<(Vec<ObjectId>, Vec<Vec<u8>>), KernelError> {
        Err(KernelError::Io(io::Error::new(
            io::ErrorKind::WriteZero,
            "synthetic flush failure",
        )))
    }
}

#[test]
fn store_file_multi_window_matches_store_file_reader_parity() {
    // 10 MiB exceeds the 8 MiB PREPARED_WINDOW_MAX_BYTES window cap so
    // store_file exercises multi-window overlapped cutting/hashing/flushing.
    let original = filler(10 * MIB + 317);
    let mut edited = original.clone();
    // Modify a middle region to test deduplication parity on edited files.
    for b in &mut edited[5 * MIB..5 * MIB + 4096] {
        *b ^= 0xA5;
    }

    let param_sets = [
        ChunkerParams::default(),
        ChunkerParams {
            min: 16 << 10,
            avg: 64 << 10,
            max: 256 << 10,
            normalization: 1,
        },
    ];

    for params in &param_sets {
        let slice_store = MemoryStore::new(HashAlgorithm::Sha384);
        let reader_store = MemoryStore::new(HashAlgorithm::Sha384);

        let slice_orig = store_file(&slice_store, HashAlgorithm::Sha384, &original, params)
            .expect("store_file original");
        let (reader_orig, reader_orig_len) = store_file_reader(
            &reader_store,
            HashAlgorithm::Sha384,
            io::Cursor::new(&original),
            params,
        )
        .expect("store_file_reader original");

        assert_eq!(slice_orig, reader_orig);
        assert_eq!(reader_orig_len, original.len() as u64);
        assert_eq!(
            slice_store.get(&slice_orig).unwrap(),
            reader_store.get(&reader_orig).unwrap()
        );
        assert_eq!(read_file(&slice_store, &slice_orig).unwrap(), original);

        let slice_edit = store_file(&slice_store, HashAlgorithm::Sha384, &edited, params)
            .expect("store_file edited");
        let (reader_edit, reader_edit_len) = store_file_reader(
            &reader_store,
            HashAlgorithm::Sha384,
            io::Cursor::new(&edited),
            params,
        )
        .expect("store_file_reader edited");

        assert_eq!(slice_edit, reader_edit);
        assert_eq!(reader_edit_len, edited.len() as u64);
        assert_eq!(
            slice_store.get(&slice_edit).unwrap(),
            reader_store.get(&reader_edit).unwrap()
        );
        assert_eq!(read_file(&slice_store, &slice_edit).unwrap(), edited);
    }
}

#[test]
fn run_pipelined_chunks_multi_window_error_precedence() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    // 80 chunks of 16 KiB each: window 0 has 64 chunks (1 MiB >= PARALLEL_MIN_BYTES),
    // window 1 has 16 chunks (256 KiB >= PARALLEL_MIN_BYTES).
    let payloads: Vec<Vec<u8>> = (0..80usize)
        .map(|i| vec![(i % 251) as u8; 16 << 10])
        .collect();

    // 1. Delayed worker error in window 0 (idx 5) beats iterator error at start
    //    of window 1 (idx 64).
    let iter_err_at_64 = payloads.iter().enumerate().map(|(i, p)| {
        if i == MAX_BATCH_CHUNKS {
            return Err(KernelError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "iterator error at 64",
            )));
        }
        Ok((p.as_slice(), p.len() as u64))
    });
    let err = run_pipelined_chunks(
        &store,
        HashAlgorithm::Sha384,
        iter_err_at_64,
        4,
        |idx, content| {
            if idx == 5 {
                std::thread::sleep(Duration::from_millis(20));
                return Err(KernelError::NotFound(ObjectId::of_encoded(
                    HashAlgorithm::Sha384,
                    &idx.to_be_bytes(),
                )));
            }
            hash_chunk(HashAlgorithm::Sha384, content)
        },
    )
    .unwrap_err();
    let expected5 = ObjectId::of_encoded(HashAlgorithm::Sha384, &5usize.to_be_bytes());
    assert!(
        matches!(err, KernelError::NotFound(ref id) if *id == expected5),
        "window 0 worker error must beat window 1 iterator error, got {err:?}"
    );

    // 2. Worker error in partial window 1 (idx 66) beats later iterator error
    //    in window 1 (idx 70).
    let iter_err_at_70 = payloads.iter().enumerate().map(|(i, p)| {
        if i == 70 {
            return Err(KernelError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "iterator error at 70",
            )));
        }
        Ok((p.as_slice(), p.len() as u64))
    });
    let err2 = run_pipelined_chunks(
        &store,
        HashAlgorithm::Sha384,
        iter_err_at_70,
        4,
        |idx, content| {
            if idx == 66 {
                std::thread::sleep(Duration::from_millis(20));
                return Err(KernelError::NotFound(ObjectId::of_encoded(
                    HashAlgorithm::Sha384,
                    &idx.to_be_bytes(),
                )));
            }
            hash_chunk(HashAlgorithm::Sha384, content)
        },
    )
    .unwrap_err();
    let expected66 = ObjectId::of_encoded(HashAlgorithm::Sha384, &66usize.to_be_bytes());
    assert!(
        matches!(err2, KernelError::NotFound(ref id) if *id == expected66),
        "window 1 worker error at 66 must beat iterator error at 70, got {err2:?}"
    );

    // 3. Iterator error in window 1 surfaces when window 0 succeeds.
    let iter_err_clean = payloads.iter().enumerate().map(|(i, p)| {
        if i == 68 {
            return Err(KernelError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "iterator error at 68",
            )));
        }
        Ok((p.as_slice(), p.len() as u64))
    });
    let err3 = run_pipelined_chunks(
        &store,
        HashAlgorithm::Sha384,
        iter_err_clean,
        4,
        |_, content| hash_chunk(HashAlgorithm::Sha384, content),
    )
    .unwrap_err();
    assert!(
        matches!(err3, KernelError::Io(ref e) if e.kind() == io::ErrorKind::BrokenPipe),
        "expected BrokenPipe iterator error, got {err3:?}"
    );
}

#[test]
fn run_pipelined_chunks_multi_window_panic_and_flush_error_cancel_workers() {
    let payloads: Vec<Vec<u8>> = (0..128usize)
        .map(|i| vec![(i % 251) as u8; 16 << 10])
        .collect();

    // 1. Panic in window 1 cancels without deadlocking.
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let panic_iter = payloads.iter().map(|p| Ok((p.as_slice(), p.len() as u64)));
    let panic_err = run_pipelined_chunks(
        &store,
        HashAlgorithm::Sha384,
        panic_iter,
        4,
        |idx, content| {
            if idx == MAX_BATCH_CHUNKS + 2 {
                panic!("synthetic window-1 worker panic");
            }
            hash_chunk(HashAlgorithm::Sha384, content)
        },
    )
    .unwrap_err();
    assert!(
        matches!(panic_err, KernelError::Io(_)),
        "expected Io error on window-1 worker panic, got {panic_err:?}"
    );

    // 2. Flush failure on window 0 while window 1 is in-flight drops the
    //    in-flight handle and joins all workers before returning.
    let failing_store = FailOnFirstBatchStore::new(HashAlgorithm::Sha384);
    let active_in_window1 = AtomicUsize::new(0);
    let flush_iter = payloads.iter().map(|p| Ok((p.as_slice(), p.len() as u64)));
    let flush_err = run_pipelined_chunks(
        &failing_store,
        HashAlgorithm::Sha384,
        flush_iter,
        4,
        |idx, content| {
            if idx >= MAX_BATCH_CHUNKS {
                active_in_window1.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(2));
                let res = hash_chunk(HashAlgorithm::Sha384, content);
                active_in_window1.fetch_sub(1, Ordering::SeqCst);
                return res;
            }
            hash_chunk(HashAlgorithm::Sha384, content)
        },
    )
    .unwrap_err();
    assert!(
        matches!(flush_err, KernelError::Io(ref e) if e.kind() == io::ErrorKind::WriteZero),
        "expected WriteZero flush error, got {flush_err:?}"
    );
    assert_eq!(
        active_in_window1.load(Ordering::SeqCst),
        0,
        "all window-1 workers must exit before run_pipelined_chunks returns on flush error"
    );
}

#[test]
fn run_pipelined_chunks_and_store_file_support_non_sync_store() {
    // Compile-time check: NonSyncStore is !Sync (contains RefCell), yet
    // store_file and run_pipelined_chunks accept &dyn ObjectStore.
    let non_sync = NonSyncStore::new(HashAlgorithm::Sha384);
    let reference = MemoryStore::new(HashAlgorithm::Sha384);

    let data = filler(9 * MIB + 123);
    let params = ChunkerParams {
        min: 16 << 10,
        avg: 64 << 10,
        max: 256 << 10,
        normalization: 1,
    };

    let non_sync_id = store_file(&non_sync, HashAlgorithm::Sha384, &data, &params).unwrap();
    let ref_id = store_file(&reference, HashAlgorithm::Sha384, &data, &params).unwrap();
    assert_eq!(non_sync_id, ref_id);
    assert_eq!(read_file(&non_sync, &non_sync_id).unwrap(), data);
}
