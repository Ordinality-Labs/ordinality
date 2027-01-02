use std::cell::{Cell, RefCell};

use super::{
    encode_chunk, filler, hash_chunk, io, manifest_of, read_file, run_pipelined_chunks,
    store_chunks_serial, store_file, store_file_reader, ChunkerParams, HashAlgorithm, KernelError,
    ObjectId, ObjectStore, ShortReader, MAX_BATCH_CHUNKS, MIB,
};
use pqvcs_kernel::chunk::pipeline::{
    prepare_encoded_chunk, run_pipelined_owned_chunks, store_owned_chunks_serial,
};
use pqvcs_kernel::store::{MemoryStore, PreparedObject};

struct CountingBatchProbeStore {
    inner: MemoryStore,
    contains_calls: Cell<usize>,
    contains_batch_calls: Cell<usize>,
    contains_batch_sizes: RefCell<Vec<usize>>,
    put_prepared_objects: Cell<usize>,
    mismatched_delta: Cell<isize>,
}

impl CountingBatchProbeStore {
    fn new(alg: HashAlgorithm) -> Self {
        Self {
            inner: MemoryStore::new(alg),
            contains_calls: Cell::new(0),
            contains_batch_calls: Cell::new(0),
            contains_batch_sizes: RefCell::new(Vec::new()),
            put_prepared_objects: Cell::new(0),
            mismatched_delta: Cell::new(0),
        }
    }

    fn reset(&self) {
        self.contains_calls.set(0);
        self.contains_batch_calls.set(0);
        self.contains_batch_sizes.borrow_mut().clear();
        self.put_prepared_objects.set(0);
    }
}

impl ObjectStore for CountingBatchProbeStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.contains_calls
            .set(self.contains_calls.get().saturating_add(1));
        self.inner.contains(id)
    }

    fn contains_batch(&self, ids: &[&ObjectId]) -> Result<Vec<bool>, KernelError> {
        self.contains_batch_calls
            .set(self.contains_batch_calls.get().saturating_add(1));
        self.contains_batch_sizes.borrow_mut().push(ids.len());
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(self.inner.contains(id)?);
        }
        let delta = self.mismatched_delta.get();
        if delta < 0 {
            let remove = delta.unsigned_abs();
            let new_len = out.len().saturating_sub(remove);
            out.truncate(new_len);
        } else if delta > 0 {
            let extra = usize::try_from(delta).unwrap_or(0);
            out.extend(std::iter::repeat_n(false, extra));
        }
        Ok(out)
    }

    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        self.put_prepared_objects.set(
            self.put_prepared_objects
                .get()
                .saturating_add(objects.len()),
        );
        self.inner.put_prepared_batch(objects)
    }
}

#[test]
fn prepared_window_batcher_uses_one_contains_batch_per_window_and_zero_contains() {
    let store = CountingBatchProbeStore::new(HashAlgorithm::Sha384);
    let data = filler(2 * MIB);
    let params = ChunkerParams {
        min: 8 << 10,
        avg: 16 << 10,
        max: 32 << 10,
        normalization: 1,
    };

    // 1. store_file on multi-window file (> MAX_BATCH_CHUNKS chunks).
    let manifest_id = store_file(&store, HashAlgorithm::Sha384, &data, &params).unwrap();
    let manifest = manifest_of(&store.inner, &manifest_id);
    assert!(
        manifest.chunks.len() > MAX_BATCH_CHUNKS,
        "test file must span multiple windows"
    );
    let expected_windows = manifest.chunks.len().div_ceil(MAX_BATCH_CHUNKS);
    assert_eq!(
        store.contains_calls.get(),
        0,
        "PreparedWindowBatcher must never call per-chunk contains()"
    );
    assert_eq!(store.contains_batch_calls.get(), expected_windows);
    assert_eq!(store.put_prepared_objects.get(), manifest.chunks.len());

    // 2. Warm re-ingestion via store_file_reader (both Cursor and ShortReader).
    store.reset();
    let (reader_id, reader_len) = store_file_reader(
        &store,
        HashAlgorithm::Sha384,
        io::Cursor::new(&data),
        &params,
    )
    .unwrap();
    assert_eq!(reader_id, manifest_id);
    assert_eq!(reader_len, data.len() as u64);
    assert_eq!(store.contains_calls.get(), 0);
    assert!(store.contains_batch_calls.get() >= 1);
    assert!(store.contains_batch_calls.get() <= expected_windows.saturating_add(1));
    assert_eq!(store.put_prepared_objects.get(), 0);
    assert_eq!(read_file(&store, &reader_id).unwrap(), data);

    store.reset();
    let (short_id, short_len) = store_file_reader(
        &store,
        HashAlgorithm::Sha384,
        ShortReader::new(&data, 4096),
        &params,
    )
    .unwrap();
    assert_eq!(short_id, manifest_id);
    assert_eq!(short_len, data.len() as u64);
    assert_eq!(store.contains_calls.get(), 0);
    assert!(store.contains_batch_calls.get() >= 1);
    assert_eq!(store.put_prepared_objects.get(), 0);
}

#[test]
fn serial_and_owned_chunk_pipelines_batch_contains_probes_and_deduplicate_windows() {
    let repeated = filler(32 << 10);
    let unique = vec![0x5Au8; 32 << 10];

    // store_chunks_serial
    let serial_store = CountingBatchProbeStore::new(HashAlgorithm::Sha384);
    let slice_items: Vec<(&[u8], u64)> = vec![
        (&repeated, repeated.len() as u64),
        (&unique, unique.len() as u64),
        (&repeated, repeated.len() as u64),
        (&repeated, repeated.len() as u64),
    ];
    let serial_chunks = store_chunks_serial(
        &serial_store,
        HashAlgorithm::Sha384,
        slice_items.iter().copied().map(Ok),
    )
    .unwrap();
    assert_eq!(serial_chunks.len(), 4);
    assert_eq!(serial_store.contains_calls.get(), 0);
    assert_eq!(serial_store.contains_batch_calls.get(), 1);
    assert_eq!(
        *serial_store.contains_batch_sizes.borrow(),
        vec![2],
        "intra-window duplicates must be deduplicated before contains_batch"
    );
    assert_eq!(serial_store.put_prepared_objects.get(), 2);

    // run_pipelined_chunks
    let pipe_store = CountingBatchProbeStore::new(HashAlgorithm::Sha384);
    let pipe_chunks = run_pipelined_chunks(
        &pipe_store,
        HashAlgorithm::Sha384,
        slice_items.into_iter().map(Ok),
        2,
        |_, content| hash_chunk(HashAlgorithm::Sha384, content),
    )
    .unwrap();
    assert_eq!(pipe_chunks, serial_chunks);
    assert_eq!(pipe_store.contains_calls.get(), 0);
    assert_eq!(pipe_store.contains_batch_calls.get(), 1);
    assert_eq!(*pipe_store.contains_batch_sizes.borrow(), vec![2]);

    // store_owned_chunks_serial
    let owned_serial_store = CountingBatchProbeStore::new(HashAlgorithm::Sha384);
    let owned_items: Vec<(Vec<u8>, u64)> = vec![
        (encode_chunk(&repeated).unwrap(), repeated.len() as u64),
        (encode_chunk(&unique).unwrap(), unique.len() as u64),
        (encode_chunk(&repeated).unwrap(), repeated.len() as u64),
    ];
    let owned_serial = store_owned_chunks_serial(
        &owned_serial_store,
        HashAlgorithm::Sha384,
        owned_items.clone().into_iter().map(Ok),
    )
    .unwrap();
    assert_eq!(owned_serial.len(), 3);
    assert_eq!(owned_serial_store.contains_calls.get(), 0);
    assert_eq!(owned_serial_store.contains_batch_calls.get(), 1);
    assert_eq!(*owned_serial_store.contains_batch_sizes.borrow(), vec![2]);
    assert_eq!(owned_serial_store.put_prepared_objects.get(), 2);

    // run_pipelined_owned_chunks
    let owned_pipe_store = CountingBatchProbeStore::new(HashAlgorithm::Sha384);
    let owned_pipe = run_pipelined_owned_chunks(
        &owned_pipe_store,
        HashAlgorithm::Sha384,
        owned_items.into_iter().map(Ok),
        2,
        |_, encoded| Ok(prepare_encoded_chunk(HashAlgorithm::Sha384, encoded)),
    )
    .unwrap();
    assert_eq!(owned_pipe, owned_serial);
    assert_eq!(owned_pipe_store.contains_calls.get(), 0);
    assert_eq!(owned_pipe_store.contains_batch_calls.get(), 1);
    assert_eq!(*owned_pipe_store.contains_batch_sizes.borrow(), vec![2]);
}

#[test]
fn prepared_window_batcher_rejects_contains_batch_length_mismatch() {
    let chunk_a = filler(32 << 10);
    let chunk_b = vec![0x3Cu8; 32 << 10];

    for delta in [-1isize, 1isize] {
        // Slice window path
        let store = CountingBatchProbeStore::new(HashAlgorithm::Sha384);
        store.mismatched_delta.set(delta);
        let items = [
            Ok((chunk_a.as_slice(), chunk_a.len() as u64)),
            Ok((chunk_b.as_slice(), chunk_b.len() as u64)),
        ];
        let err =
            store_chunks_serial(&store, HashAlgorithm::Sha384, items.into_iter()).unwrap_err();
        assert!(
            matches!(err, KernelError::InvalidParams(_)),
            "expected InvalidParams for slice contains_batch delta {delta}, got {err:?}"
        );

        // Prepared window path
        let owned_store = CountingBatchProbeStore::new(HashAlgorithm::Sha384);
        owned_store.mismatched_delta.set(delta);
        let owned_items = [
            Ok((encode_chunk(&chunk_a).unwrap(), chunk_a.len() as u64)),
            Ok((encode_chunk(&chunk_b).unwrap(), chunk_b.len() as u64)),
        ];
        let err =
            store_owned_chunks_serial(&owned_store, HashAlgorithm::Sha384, owned_items.into_iter())
                .unwrap_err();
        assert!(
            matches!(err, KernelError::InvalidParams(_)),
            "expected InvalidParams for prepared contains_batch delta {delta}, got {err:?}"
        );
    }
}
