use super::*;
use super::{filler, MIB};
use pqvcs_kernel::chunk::cdc::{CdcConfig, ReaderCdc};
use pqvcs_kernel::chunk::map_reader_chunk;
use pqvcs_kernel::chunk::pipeline::{
    peek_owned_chunks, peek_slice_chunks, prepare_encoded_chunk, run_pipelined_owned_chunks,
    store_owned_chunks_serial,
};
use pqvcs_kernel::object::{chunk_header, CHUNK_HEADER_LEN};
use pqvcs_kernel::store::MemoryStore;

#[test]
fn hash_chunk_matches_encode_chunk_object_id() {
    for payload in [
        Vec::new(),
        b"small chunk".to_vec(),
        filler(64 << 10),
        filler(256 << 10),
    ] {
        let encoded = encode_chunk(&payload).unwrap();
        for alg in HashAlgorithm::ALL {
            assert_eq!(
                hash_chunk(alg, &payload).unwrap(),
                ObjectId::of_encoded(alg, &encoded)
            );
        }
    }
}

#[test]
fn store_file_skips_encoding_and_writing_duplicate_chunks() {
    use std::cell::Cell;

    struct CountingPreparedStore {
        inner: MemoryStore,
        contains_calls: Cell<usize>,
        put_calls: Cell<usize>,
        put_prepared_batches: Cell<usize>,
        put_prepared_objects: Cell<usize>,
    }

    impl CountingPreparedStore {
        fn new(alg: HashAlgorithm) -> Self {
            Self {
                inner: MemoryStore::new(alg),
                contains_calls: Cell::new(0),
                put_calls: Cell::new(0),
                put_prepared_batches: Cell::new(0),
                put_prepared_objects: Cell::new(0),
            }
        }

        fn reset(&self) {
            self.contains_calls.set(0);
            self.put_calls.set(0);
            self.put_prepared_batches.set(0);
            self.put_prepared_objects.set(0);
        }
    }

    impl ObjectStore for CountingPreparedStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.put_calls.set(self.put_calls.get() + 1);
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.contains_calls.set(self.contains_calls.get() + 1);
            self.inner.contains(id)
        }

        fn put_prepared_batch(
            &self,
            objects: Vec<pqvcs_kernel::store::PreparedObject>,
        ) -> Result<Vec<ObjectId>, KernelError> {
            self.put_prepared_batches
                .set(self.put_prepared_batches.get() + 1);
            self.put_prepared_objects
                .set(self.put_prepared_objects.get() + objects.len());
            self.inner.put_prepared_batch(objects)
        }
    }

    let store = CountingPreparedStore::new(HashAlgorithm::Sha384);
    let data = filler(2 * MIB);
    let params = ChunkerParams {
        min: 16 << 10,
        avg: 64 << 10,
        max: 256 << 10,
        normalization: 1,
    };

    let first_id = store_file(&store, HashAlgorithm::Sha384, &data, &params).unwrap();
    let manifest = manifest_of(&store.inner, &first_id);
    assert!(manifest.chunks.len() > 1);
    assert_eq!(store.put_prepared_objects.get(), manifest.chunks.len());
    assert_eq!(store.put_calls.get(), 1, "only manifest uses put");

    // Re-storing the exact same file hits store.contains() for every chunk and
    // skips encoding and put_prepared_batch completely.
    store.reset();
    let second_id = store_file(&store, HashAlgorithm::Sha384, &data, &params).unwrap();
    assert_eq!(second_id, first_id);
    assert_eq!(store.contains_calls.get(), manifest.chunks.len());
    assert_eq!(store.put_prepared_batches.get(), 0);
    assert_eq!(store.put_prepared_objects.get(), 0);
    assert_eq!(store.put_calls.get(), 1, "only manifest uses put");
    assert_eq!(read_file(&store, &second_id).unwrap(), data);

    // Intra-window duplicate chunks are encoded and written only once.
    let intra_store = CountingPreparedStore::new(HashAlgorithm::Sha384);
    let repeated_chunk = filler(32 << 10);
    let unique_chunk = vec![0xA5u8; 32 << 10];
    let items: Vec<(&[u8], u64)> = vec![
        (&repeated_chunk, repeated_chunk.len() as u64),
        (&unique_chunk, unique_chunk.len() as u64),
        (&repeated_chunk, repeated_chunk.len() as u64),
        (&repeated_chunk, repeated_chunk.len() as u64),
    ];
    let chunks = run_pipelined_chunks(
        &intra_store,
        HashAlgorithm::Sha384,
        items.into_iter().map(Ok),
        2,
        |_, content| hash_chunk(HashAlgorithm::Sha384, content),
    )
    .unwrap();
    assert_eq!(chunks.len(), 4);
    assert_eq!(chunks[0].0, chunks[2].0);
    assert_eq!(chunks[0].0, chunks[3].0);
    assert_ne!(chunks[0].0, chunks[1].0);
    assert_eq!(
        intra_store.put_prepared_objects.get(),
        2,
        "only the 2 distinct chunks should be encoded and written"
    );
}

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
    let dir_fs = crate::test_dir::TestDir::new("chunk-reader-pipelined-fs");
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
    let dir_batch = crate::test_dir::TestDir::new("chunk-reader-pipelined-batch");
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

    let dir = crate::test_dir::TestDir::new("chunk-reader-alg-mismatch-fs");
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
            prepare_chunk(HashAlgorithm::Sha384, &content)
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
            prepare_chunk(HashAlgorithm::Sha384, &content)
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
        prepare_chunk(HashAlgorithm::Sha384, &content)
    })
    .unwrap_err();

    assert!(
        matches!(err, KernelError::Io(_)),
        "expected Io error for worker panic, got {err:?}"
    );
}

#[test]
fn reader_cdc_cursor_compaction_pre_prefixed_and_max_size_16mib() {
    // 1. Multiple cursor compactions, partial reads, and EINTR retries with small max_size.
    let data = filler(2 * MIB + 17_321);
    let params = ChunkerParams {
        min: 8 << 10,
        avg: 16 << 10,
        max: 32 << 10,
        normalization: 1,
    };
    let config = CdcConfig::from_params(&params).unwrap();
    let cdc = ReaderCdc::new(ShortReader::new(&data, 4_099), config);

    let mut reassembled = Vec::with_capacity(data.len());
    let mut chunk_count = 0usize;
    for item in cdc {
        let encoded = item.unwrap();
        assert!(encoded.len() > CHUNK_HEADER_LEN);
        let payload = &encoded[CHUNK_HEADER_LEN..];
        let expected_header = chunk_header(payload.len()).unwrap();
        assert_eq!(&encoded[..CHUNK_HEADER_LEN], &expected_header);
        assert_eq!(encoded, encode_chunk(payload).unwrap());

        let prepared_in_place = prepare_encoded_chunk(HashAlgorithm::Sha384, encoded.clone());
        let prepared_from_slice = prepare_chunk(HashAlgorithm::Sha384, payload).unwrap();
        assert_eq!(prepared_in_place.id(), prepared_from_slice.id());
        assert_eq!(prepared_in_place.as_bytes(), prepared_from_slice.as_bytes());

        reassembled.extend_from_slice(payload);
        chunk_count += 1;
    }
    assert!(
        chunk_count > 64,
        "expected many cuts across multiple buffer compactions"
    );
    assert_eq!(reassembled, data);

    // 2. Maximum supported max_size (16 MiB) preserves exact parity with store_file.
    let max16_params = ChunkerParams {
        min: 1 << 20,
        avg: 4 << 20,
        max: 16 << 20,
        normalization: 1,
    };
    let big_data = filler(17 * MIB + 123);
    let s_slice = MemoryStore::new(HashAlgorithm::Sha384);
    let s_reader = MemoryStore::new(HashAlgorithm::Sha384);
    let id_slice = store_file(&s_slice, HashAlgorithm::Sha384, &big_data, &max16_params).unwrap();
    let (id_reader, len_reader) = store_file_reader(
        &s_reader,
        HashAlgorithm::Sha384,
        ShortReader::new(&big_data, 512 << 10),
        &max16_params,
    )
    .unwrap();
    assert_eq!(id_reader, id_slice);
    assert_eq!(len_reader, big_data.len() as u64);
    assert_eq!(
        s_reader.get(&id_reader).unwrap(),
        s_slice.get(&id_slice).unwrap()
    );
}

#[test]
fn run_pipelined_chunks_preserves_order_and_deduplicates_across_windows() {
    use std::cell::Cell;

    struct CountingStore {
        inner: MemoryStore,
        put_prepared_objects: Cell<usize>,
        put_prepared_batches: Cell<usize>,
    }

    impl ObjectStore for CountingStore {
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
            self.put_prepared_batches
                .set(self.put_prepared_batches.get() + 1);
            self.put_prepared_objects
                .set(self.put_prepared_objects.get() + objects.len());
            self.inner.put_prepared_batch(objects)
        }
    }

    // 80 chunks (> MAX_BATCH_CHUNKS = 64) with intentional intra-window duplicates.
    let mut payloads: Vec<Vec<u8>> = (0..80usize)
        .map(|i| format!("ordered-chunk-{i:03}").into_bytes())
        .collect();
    // Duplicate indices 10..15 to match index 0 within the first window.
    let dup_payload = payloads[0].clone();
    for slot in &mut payloads[10..15] {
        *slot = dup_payload.clone();
    }

    let expected: Vec<(ObjectId, u64)> = payloads
        .iter()
        .map(|p| {
            (
                hash_chunk(HashAlgorithm::Sha384, p).unwrap(),
                p.len() as u64,
            )
        })
        .collect();

    let store = CountingStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        put_prepared_objects: Cell::new(0),
        put_prepared_batches: Cell::new(0),
    };
    let iter = payloads.iter().map(|p| Ok((p.as_slice(), p.len() as u64)));

    // Delay lower indices within each small group so workers finish out of order.
    let actual = run_pipelined_chunks(&store, HashAlgorithm::Sha384, iter, 4, |idx, content| {
        if idx % 7 == 0 {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        hash_chunk(HashAlgorithm::Sha384, content)
    })
    .unwrap();

    assert_eq!(
        actual, expected,
        "pipelined chunks must preserve exact order"
    );
    assert_eq!(
        store.put_prepared_objects.get(),
        75,
        "5 intra-window duplicates must be deduplicated before encoding/storing"
    );
    assert!(
        store.put_prepared_batches.get() >= 2,
        "75 unique chunks must flush across at least two MAX_BATCH_CHUNKS windows"
    );
}

#[test]
fn run_pipelined_chunks_worker_error_beats_later_iterator_error_and_panic_cancels() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let payloads: Vec<Vec<u8>> = (0..16usize)
        .map(|i| format!("slice-iter-err-{i}").into_bytes())
        .collect();
    let iter_with_err = payloads.iter().enumerate().map(|(i, p)| {
        if i == 10 {
            return Err(KernelError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "iterator error at 10",
            )));
        }
        Ok((p.as_slice(), p.len() as u64))
    });

    let err = run_pipelined_chunks(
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
            hash_chunk(HashAlgorithm::Sha384, content)
        },
    )
    .unwrap_err();
    let expected4 = ObjectId::of_encoded(HashAlgorithm::Sha384, &4usize.to_be_bytes());
    assert!(
        matches!(err, KernelError::NotFound(ref id) if *id == expected4),
        "expected delayed worker error at index 4 to beat iterator error at index 10, got {err:?}"
    );

    // Panic cancellation must wake blocked/active workers without deadlocking.
    let panic_payloads: Vec<Vec<u8>> = (0..64usize)
        .map(|i| format!("slice-panic-cancel-{i}").into_bytes())
        .collect();
    let panic_iter = panic_payloads
        .iter()
        .map(|p| Ok((p.as_slice(), p.len() as u64)));
    let panic_err = run_pipelined_chunks(&store, HashAlgorithm::Sha384, panic_iter, 4, |idx, c| {
        if idx == 3 {
            panic!("synthetic slice worker panic");
        }
        hash_chunk(HashAlgorithm::Sha384, c)
    })
    .unwrap_err();
    assert!(
        matches!(panic_err, KernelError::Io(_)),
        "expected Io error on worker panic, got {panic_err:?}"
    );
}

#[test]
fn worker_count_is_capped_for_small_multi_chunk_files_and_respects_batch_bytes() {
    // 1. Slice peeking caps worker_count to exact chunk count for 2..=8 chunks.
    for n in 2..=8usize {
        let payloads: Vec<Vec<u8>> = (0..n).map(|i| vec![i as u8; 64 << 10]).collect();
        let mut iter = payloads.iter().map(|p| Ok((p.as_slice(), p.len() as u64)));
        let (peeked, worker_count) = peek_slice_chunks(&mut iter, 16).unwrap();
        assert_eq!(peeked.len(), n);
        assert_eq!(
            worker_count, n,
            "2..=8 chunk slice file must cap workers to {n}"
        );
        assert!(
            iter.next().is_none(),
            "EOF should be reached during peek for {n} chunks"
        );
    }

    // More chunks than available caps at available and leaves the rest in the iterator.
    let many: Vec<Vec<u8>> = (0..20usize).map(|i| vec![i as u8; 1024]).collect();
    let mut many_iter = many.iter().map(|p| Ok((p.as_slice(), p.len() as u64)));
    let (peeked, worker_count) = peek_slice_chunks(&mut many_iter, 16).unwrap();
    assert_eq!(peeked.len(), 16);
    assert_eq!(worker_count, 16);
    assert_eq!(many_iter.count(), 4);

    // Single chunk or available <= 1 yields worker_count <= 1 (serial fallback).
    let mut single_iter = std::iter::once(Ok((many[0].as_slice(), many[0].len() as u64)));
    let (single_peeked, single_workers) = peek_slice_chunks(&mut single_iter, 16).unwrap();
    assert_eq!(single_peeked.len(), 1);
    assert_eq!(single_workers, 1);

    let mut avail1_iter = many.iter().map(|p| Ok((p.as_slice(), p.len() as u64)));
    let (avail1_peeked, avail1_workers) = peek_slice_chunks(&mut avail1_iter, 1).unwrap();
    assert_eq!(avail1_peeked.len(), 1);
    assert_eq!(avail1_workers, 1);

    // 2. Owned peeking caps worker_count to exact chunk count for 2..=8 chunks.
    for n in 2..=8usize {
        let mut iter = (0..n).map(|i| Ok((vec![i as u8; 64 << 10], (64 << 10) as u64)));
        let (peeked, worker_count, hit_eof) = peek_owned_chunks(&mut iter, 16, 1 << 20).unwrap();
        assert_eq!(peeked.len(), n);
        assert_eq!(
            worker_count, n,
            "2..=8 chunk reader file must cap workers to {n}"
        );
        assert!(hit_eof);
    }

    // Owned peeking respects MAX_BATCH_BYTES (32 MiB) when max_chunk_bytes is 16 MiB.
    let big_chunk_len: u64 = 16 << 20;
    let mut big_iter = (0..6usize).map(|_| Ok((vec![0u8; 64], big_chunk_len)));
    let (big_peeked, big_workers, big_eof) =
        peek_owned_chunks(&mut big_iter, 16, big_chunk_len).unwrap();
    assert_eq!(
        big_peeked.len(),
        2,
        "must stop at 2 * 16 MiB = 32 MiB MAX_BATCH_BYTES"
    );
    assert_eq!(big_workers, 2);
    assert!(!big_eof);
    assert_eq!(big_iter.count(), 4);

    // Owned peeking with available == 1 yields worker_count == 1 (serial fallback).
    let mut owned_avail1 = (0..5usize).map(|i| Ok((vec![i as u8; 1024], 1024u64)));
    let (oa1_peeked, oa1_workers, oa1_eof) =
        peek_owned_chunks(&mut owned_avail1, 1, 1 << 20).unwrap();
    assert_eq!(oa1_peeked.len(), 2);
    assert_eq!(oa1_workers, 1);
    assert!(!oa1_eof);

    // 3. End-to-end store_file and store_file_reader parity on 2-chunk to 8-chunk files.
    let params = ChunkerParams::default();
    for file_mib in [1usize, 2] {
        let data = filler(file_mib * MIB + 128 * 1024);
        let slice_store = MemoryStore::new(HashAlgorithm::Sha384);
        let reader_store = MemoryStore::new(HashAlgorithm::Sha384);

        let slice_id = store_file(&slice_store, HashAlgorithm::Sha384, &data, &params).unwrap();
        let (reader_id, reader_len) = store_file_reader(
            &reader_store,
            HashAlgorithm::Sha384,
            io::Cursor::new(&data),
            &params,
        )
        .unwrap();

        assert_eq!(reader_id, slice_id);
        assert_eq!(reader_len, data.len() as u64);
        let manifest = manifest_of(&slice_store, &slice_id);
        assert!(
            (2..=12).contains(&manifest.chunks.len()),
            "expected small multi-chunk file, got {} chunks",
            manifest.chunks.len()
        );
        assert_eq!(read_file(&slice_store, &slice_id).unwrap(), data);
        assert_eq!(read_file(&reader_store, &reader_id).unwrap(), data);
    }
}

#[test]
fn store_file_reader_duplicate_heavy_streams_and_fs_batch_reclaim_buffers() {
    let params = ChunkerParams {
        min: 8 << 10,
        avg: 16 << 10,
        max: 32 << 10,
        normalization: 1,
    };
    let block = filler(128 << 10);
    let mut dup_heavy = Vec::with_capacity(3 * MIB);
    for _ in 0..24 {
        dup_heavy.extend_from_slice(&block);
    }

    let ref_store = MemoryStore::new(HashAlgorithm::Sha384);
    let expected_id = store_file(&ref_store, HashAlgorithm::Sha384, &dup_heavy, &params).unwrap();
    let expected_manifest = ref_store.get(&expected_id).unwrap();

    // 1. MemoryStore: initial ingest + 100%-duplicate re-ingest match store_file.
    let mem = MemoryStore::new(HashAlgorithm::Sha384);
    for _ in 0..2 {
        let (id, len) = store_file_reader(
            &mem,
            HashAlgorithm::Sha384,
            ShortReader::new(&dup_heavy, 16 << 10),
            &params,
        )
        .unwrap();
        assert_eq!(id, expected_id);
        assert_eq!(len, dup_heavy.len() as u64);
        assert_eq!(mem.get(&id).unwrap(), expected_manifest);
    }
    assert_eq!(read_file(&mem, &expected_id).unwrap(), dup_heavy);

    // 2. FsStoreBatch: initial ingest + 100%-duplicate re-ingest match store_file.
    let dir = crate::test_dir::TestDir::new("chunk-reader-dup-heavy-fs-batch");
    let fs_store = pqvcs_kernel::store::FsStore::new(dir.path(), HashAlgorithm::Sha384);
    for _ in 0..2 {
        let batch = fs_store.batch();
        let (id, len) = store_file_reader(
            &batch,
            HashAlgorithm::Sha384,
            ShortReader::new(&dup_heavy, 16 << 10),
            &params,
        )
        .unwrap();
        batch.finish().unwrap();
        assert_eq!(id, expected_id);
        assert_eq!(len, dup_heavy.len() as u64);
        assert_eq!(fs_store.get(&id).unwrap(), expected_manifest);
    }
    assert_eq!(read_file(&fs_store, &expected_id).unwrap(), dup_heavy);

    // 3. Direct put_prepared_batch_reclaim returns cleared buffers on FsStore/FsStoreBatch
    //    and leaves MemoryStore on the default no-reclaim implementation.
    let make_prepared = || {
        (0..4usize)
            .map(|i| prepare_chunk(HashAlgorithm::Sha384, &vec![i as u8 + 1; 4_096]).unwrap())
            .collect::<Vec<_>>()
    };
    let (mem_ids, mem_reclaimed) = mem.put_prepared_batch_reclaim(make_prepared()).unwrap();
    assert_eq!(mem_ids.len(), 4);
    assert!(mem_reclaimed.is_empty());

    let (fs_ids, fs_reclaimed) = fs_store
        .put_prepared_batch_reclaim(make_prepared())
        .unwrap();
    assert_eq!(fs_ids, mem_ids);
    assert_eq!(fs_reclaimed.len(), 4);
    assert!(fs_reclaimed
        .iter()
        .all(|b| b.is_empty() && b.capacity() >= 4_096));

    let batch = fs_store.batch();
    let (batch_ids, batch_reclaimed) = batch.put_prepared_batch_reclaim(make_prepared()).unwrap();
    batch.finish().unwrap();
    assert_eq!(batch_ids, mem_ids);
    assert_eq!(batch_reclaimed.len(), 4);
    assert!(batch_reclaimed
        .iter()
        .all(|b| b.is_empty() && b.capacity() >= 4_096));
}
