use super::*;
use super::{filler, MIB};
use pqvcs_kernel::chunk::cdc::{CdcConfig, ReaderCdc};
use pqvcs_kernel::chunk::map_reader_chunk;
use pqvcs_kernel::chunk::pipeline::{run_pipelined_owned_chunks, store_owned_chunks_serial};
use pqvcs_kernel::store::MemoryStore;

#[test]
fn store_file_reader_pipelined_parity_across_stores() {
    use std::cell::RefCell;
    use std::rc::Rc;

    struct NonSyncStore {
        inner: MemoryStore,
        puts: RefCell<usize>,
    }

    impl ObjectStore for NonSyncStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            *self.puts.borrow_mut() += 1;
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    struct NonSendReader {
        inner: io::Cursor<Vec<u8>>,
        _not_send: Rc<RefCell<()>>,
    }

    impl io::Read for NonSendReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.inner.read(buf)
        }
    }

    let make_reader = |bytes: &[u8]| NonSendReader {
        inner: io::Cursor::new(bytes.to_vec()),
        _not_send: Rc::new(RefCell::new(())),
    };

    // Small chunks over 2 MiB produce > MAX_BATCH_CHUNKS (64), exercising multiple windows.
    let data = filler(2 * MIB);
    let params = ChunkerParams {
        min: 8 << 10,
        avg: 16 << 10,
        max: 32 << 10,
        normalization: 1,
    };

    let ref_store = MemoryStore::new(HashAlgorithm::Sha384);
    let expected_id = store_file(&ref_store, HashAlgorithm::Sha384, &data, &params).unwrap();
    let expected_manifest_bytes = ref_store.get(&expected_id).unwrap();

    // Serial owned-chunk reference matches store_file.
    let serial_store = MemoryStore::new(HashAlgorithm::Sha384);
    let serial_cdc = ReaderCdc::new(
        io::Cursor::new(data.as_slice()),
        CdcConfig::from_params(&params).unwrap(),
    );
    let serial_chunks = store_owned_chunks_serial(
        &serial_store,
        HashAlgorithm::Sha384,
        serial_cdc.map(map_reader_chunk),
    )
    .unwrap();
    assert!(serial_chunks.len() > MAX_BATCH_CHUNKS);
    let serial_manifest = FileManifest {
        chunker_id: CHUNKER_ID.to_owned(),
        params,
        total_length: data.len() as u64,
        chunks: serial_chunks,
    };
    assert_eq!(serial_manifest.encode().unwrap(), expected_manifest_bytes);

    // MemoryStore.
    let mem = MemoryStore::new(HashAlgorithm::Sha384);
    let (mem_id, mem_len) =
        store_file_reader(&mem, HashAlgorithm::Sha384, make_reader(&data), &params).unwrap();
    assert_eq!(mem_id, expected_id);
    assert_eq!(mem_len, data.len() as u64);
    assert_eq!(mem.get(&mem_id).unwrap(), expected_manifest_bytes);
    assert_eq!(read_file(&mem, &mem_id).unwrap(), data);

    // FsStore.
    let dir_fs = crate::unit::test_dir::TestDir::new("chunk-reader-pipelined-fs");
    let fs_store = pqvcs_kernel::store::FsStore::new(dir_fs.path(), HashAlgorithm::Sha384);
    let (fs_id, fs_len) = store_file_reader(
        &fs_store,
        HashAlgorithm::Sha384,
        make_reader(&data),
        &params,
    )
    .unwrap();
    assert_eq!(fs_id, expected_id);
    assert_eq!(fs_len, data.len() as u64);
    assert_eq!(fs_store.get(&fs_id).unwrap(), expected_manifest_bytes);
    assert_eq!(read_file(&fs_store, &fs_id).unwrap(), data);

    // FsStoreBatch.
    let dir_batch = crate::unit::test_dir::TestDir::new("chunk-reader-pipelined-batch");
    let fs_store_b = pqvcs_kernel::store::FsStore::new(dir_batch.path(), HashAlgorithm::Sha384);
    let batch = fs_store_b.batch();
    let (batch_id, batch_len) =
        store_file_reader(&batch, HashAlgorithm::Sha384, make_reader(&data), &params).unwrap();
    batch.finish().unwrap();
    assert_eq!(batch_id, expected_id);
    assert_eq!(batch_len, data.len() as u64);
    assert_eq!(fs_store_b.get(&batch_id).unwrap(), expected_manifest_bytes);
    assert_eq!(read_file(&fs_store_b, &batch_id).unwrap(), data);

    // !Sync store with !Send reader.
    let non_sync = NonSyncStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        puts: RefCell::new(0),
    };
    let (ns_id, ns_len) = store_file_reader(
        &non_sync,
        HashAlgorithm::Sha384,
        make_reader(&data),
        &params,
    )
    .unwrap();
    assert_eq!(ns_id, expected_id);
    assert_eq!(ns_len, data.len() as u64);
    assert_eq!(non_sync.get(&ns_id).unwrap(), expected_manifest_bytes);
    assert!(*non_sync.puts.borrow() > MAX_BATCH_CHUNKS);
    assert_eq!(read_file(&non_sync, &ns_id).unwrap(), data);
}

#[test]
fn store_file_reader_rejects_mismatched_algorithm_across_stores() {
    use std::cell::RefCell;

    struct NonSyncStore {
        inner: MemoryStore,
        _marker: RefCell<()>,
    }

    impl ObjectStore for NonSyncStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let data = filler(2 * MIB);
    let params = ChunkerParams::default();

    let mem = MemoryStore::new(HashAlgorithm::Sha512);
    assert!(matches!(
        store_file_reader(&mem, HashAlgorithm::Sha384, io::Cursor::new(&data), &params),
        Err(KernelError::InvalidParams(_))
    ));

    let dir = crate::unit::test_dir::TestDir::new("chunk-reader-alg-mismatch-fs");
    let fs_store = pqvcs_kernel::store::FsStore::new(dir.path(), HashAlgorithm::Sha512);
    assert!(matches!(
        store_file_reader(
            &fs_store,
            HashAlgorithm::Sha384,
            io::Cursor::new(&data),
            &params
        ),
        Err(KernelError::InvalidParams(_))
    ));

    let batch = fs_store.batch();
    assert!(matches!(
        store_file_reader(
            &batch,
            HashAlgorithm::Sha384,
            io::Cursor::new(&data),
            &params
        ),
        Err(KernelError::InvalidParams(_))
    ));
    batch.finish().unwrap();

    let non_sync = NonSyncStore {
        inner: MemoryStore::new(HashAlgorithm::Sha512),
        _marker: RefCell::new(()),
    };
    assert!(matches!(
        store_file_reader(
            &non_sync,
            HashAlgorithm::Sha384,
            io::Cursor::new(&data),
            &params
        ),
        Err(KernelError::InvalidParams(_))
    ));
}

#[test]
fn store_file_reader_fault_injection_mid_stream_eintr_and_store_errors() {
    use std::cell::Cell;

    // 1. Mid-stream reader error stops reading immediately (no extra reads after error).
    struct FailAfterBytesReader<'a> {
        data: &'a [u8],
        pos: usize,
        fail_at: usize,
        failed: bool,
        reads_after_fail: usize,
    }

    impl io::Read for FailAfterBytesReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.failed {
                self.reads_after_fail += 1;
                return Err(io::Error::other("read called after prior error"));
            }
            if self.pos >= self.fail_at {
                self.failed = true;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "synthetic mid-stream read failure",
                ));
            }
            let remaining = self
                .fail_at
                .saturating_sub(self.pos)
                .min(self.data.len() - self.pos);
            let n = buf.len().min(remaining).min(16 << 10);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    let data = filler(3 * MIB);
    let small_params = ChunkerParams {
        min: 8 << 10,
        avg: 16 << 10,
        max: 32 << 10,
        normalization: 1,
    };

    // Fail after > 1 MiB (during StreamCDC across multiple windows).
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut reader = FailAfterBytesReader {
        data: &data,
        pos: 0,
        fail_at: 2 * MIB + 1234,
        failed: false,
        reads_after_fail: 0,
    };
    let err =
        store_file_reader(&store, HashAlgorithm::Sha384, &mut reader, &small_params).unwrap_err();
    assert!(
        matches!(err, KernelError::Io(ref e) if e.kind() == io::ErrorKind::PermissionDenied),
        "expected PermissionDenied Io error, got {err:?}"
    );
    assert!(reader.failed);
    assert_eq!(
        reader.reads_after_fail, 0,
        "store_file_reader must stop reading immediately after an I/O error"
    );

    // 2. EINTR retries during both prefix read and StreamCDC streaming.
    struct EintrReader<'a> {
        data: &'a [u8],
        pos: usize,
        call: usize,
        eintr_count: usize,
    }

    impl io::Read for EintrReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.call += 1;
            if self.call.is_multiple_of(3) {
                self.eintr_count += 1;
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "synthetic EINTR",
                ));
            }
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let n = buf.len().min(self.data.len() - self.pos).min(32 << 10);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    let ref_store = MemoryStore::new(HashAlgorithm::Sha384);
    let expected_id = store_file(&ref_store, HashAlgorithm::Sha384, &data, &small_params).unwrap();

    let eintr_store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut eintr_reader = EintrReader {
        data: &data,
        pos: 0,
        call: 0,
        eintr_count: 0,
    };
    let (eintr_id, eintr_len) = store_file_reader(
        &eintr_store,
        HashAlgorithm::Sha384,
        &mut eintr_reader,
        &small_params,
    )
    .unwrap();
    assert!(eintr_reader.eintr_count > 10);
    assert_eq!(eintr_id, expected_id);
    assert_eq!(eintr_len, data.len() as u64);
    assert_eq!(
        eintr_store.get(&eintr_id).unwrap(),
        ref_store.get(&expected_id).unwrap()
    );

    // 3. Store failure on the second put_prepared_batch window stops cleanly.
    struct FailingPreparedBatchStore {
        inner: MemoryStore,
        calls: Cell<usize>,
        fail_on_call: usize,
    }

    impl ObjectStore for FailingPreparedBatchStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
        fn put_prepared_batch(
            &self,
            objects: Vec<pqvcs_kernel::store::PreparedObject>,
        ) -> Result<Vec<ObjectId>, KernelError> {
            let n = self.calls.get() + 1;
            self.calls.set(n);
            if n == self.fail_on_call {
                return Err(KernelError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "synthetic store failure on second window",
                )));
            }
            self.inner.put_prepared_batch(objects)
        }
    }

    let failing_store = FailingPreparedBatchStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        calls: Cell::new(0),
        fail_on_call: 2,
    };
    let err = store_file_reader(
        &failing_store,
        HashAlgorithm::Sha384,
        io::Cursor::new(&data),
        &small_params,
    )
    .unwrap_err();
    assert!(
        matches!(err, KernelError::Io(ref e) if e.kind() == io::ErrorKind::WriteZero),
        "expected WriteZero Io error from store, got {err:?}"
    );
    assert_eq!(failing_store.calls.get(), 2);
}

#[test]
fn run_pipelined_owned_chunks_reports_lowest_index_error_deterministically() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let make_iter = || {
        (0..32usize).map(|i| {
            let bytes = format!("owned-chunk-payload-{i}").into_bytes();
            let len = bytes.len() as u64;
            Ok((bytes, len))
        })
    };

    let err = run_pipelined_owned_chunks(
        &store,
        HashAlgorithm::Sha384,
        make_iter(),
        4,
        |idx, content| {
            if idx == 7 {
                std::thread::sleep(std::time::Duration::from_millis(20));
                let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &idx.to_be_bytes());
                return Err(KernelError::NotFound(id));
            }
            if idx == 19 || idx == 25 {
                let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &idx.to_be_bytes());
                return Err(KernelError::NotFound(id));
            }
            prepare_chunk(HashAlgorithm::Sha384, content)
        },
    )
    .unwrap_err();

    let expected = ObjectId::of_encoded(HashAlgorithm::Sha384, &7usize.to_be_bytes());
    assert!(
        matches!(err, KernelError::NotFound(ref id) if *id == expected),
        "expected lowest-index error for index 7, got {err:?}"
    );

    // Delayed worker error at index 4 takes precedence over later iterator error at index 10.
    let iter_with_err = (0..16usize).map(|i| {
        if i == 10 {
            return Err(KernelError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "iterator error at 10",
            )));
        }
        let bytes = format!("owned-chunk-iter-err-{i}").into_bytes();
        let len = bytes.len() as u64;
        Ok((bytes, len))
    });
    let err = run_pipelined_owned_chunks(
        &store,
        HashAlgorithm::Sha384,
        iter_with_err,
        4,
        |idx, content| {
            if idx == 4 {
                std::thread::sleep(std::time::Duration::from_millis(20));
                let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &idx.to_be_bytes());
                return Err(KernelError::NotFound(id));
            }
            prepare_chunk(HashAlgorithm::Sha384, content)
        },
    )
    .unwrap_err();
    let expected4 = ObjectId::of_encoded(HashAlgorithm::Sha384, &4usize.to_be_bytes());
    assert!(
        matches!(err, KernelError::NotFound(ref id) if *id == expected4),
        "expected worker error at index 4 to beat iterator error at index 10, got {err:?}"
    );
}

#[test]
fn run_pipelined_owned_chunks_propagates_worker_panic_without_deadlock() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let iter = (0..96usize).map(|i| {
        let bytes = format!("owned-panic-payload-{i}").into_bytes();
        let len = bytes.len() as u64;
        Ok((bytes, len))
    });

    let err = run_pipelined_owned_chunks(&store, HashAlgorithm::Sha384, iter, 3, |idx, content| {
        if idx == 5 {
            panic!("synthetic owned-chunk worker panic for deadlock regression test");
        }
        prepare_chunk(HashAlgorithm::Sha384, content)
    })
    .unwrap_err();

    assert!(
        matches!(err, KernelError::Io(_)),
        "expected Io error for worker panic, got {err:?}"
    );
}
