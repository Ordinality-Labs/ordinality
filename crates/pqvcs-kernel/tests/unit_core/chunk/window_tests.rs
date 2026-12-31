use std::cell::{Cell, RefCell};
use std::io;
use std::rc::Rc;

use pqvcs_kernel::chunk::cdc::{CdcConfig, ReaderCdc};
use pqvcs_kernel::chunk::{
    read_file, store_file, store_file_reader, ChunkerParams, CHUNK_THRESHOLD, MAX_BATCH_CHUNKS,
};
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::{MemoryStore, ObjectStore, PreparedObject};

use super::{filler, manifest_of, ShortReader, MIB};

const WINDOW_MAX_BYTES: u64 = 8 << 20;

/// `!Send` reader wrapping `ShortReader` in `Rc<RefCell<...>>` to verify
/// `store_file_reader` keeps reader I/O strictly on the calling thread.
struct NonSendReader<'a> {
    inner: Rc<RefCell<ShortReader<'a>>>,
}

impl io::Read for NonSendReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.borrow_mut().read(buf)
    }
}

/// `!Sync` store wrapper that counts direct `put` vs `put_prepared_batch_reclaim`
/// calls while keeping all store operations on the calling thread.
struct NonSyncCountingStore {
    inner: MemoryStore,
    put_calls: Cell<usize>,
    reclaim_calls: Cell<usize>,
}

impl NonSyncCountingStore {
    fn new(alg: HashAlgorithm) -> Self {
        Self {
            inner: MemoryStore::new(alg),
            put_calls: Cell::new(0),
            reclaim_calls: Cell::new(0),
        }
    }
}

impl ObjectStore for NonSyncCountingStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.put_calls.set(self.put_calls.get() + 1);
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
        objects: Vec<PreparedObject>,
    ) -> Result<(Vec<ObjectId>, Vec<Vec<u8>>), KernelError> {
        self.reclaim_calls.set(self.reclaim_calls.get() + 1);
        self.inner.put_prepared_batch_reclaim(objects)
    }
}

#[test]
fn reader_cdc_cut_window_ranges_matches_fastcdc_and_bounds_compactions() {
    let data = filler(12 * MIB + 37_123);
    let params = ChunkerParams::default();
    let config = CdcConfig::from_params(&params).unwrap();

    let ref_store = MemoryStore::new(HashAlgorithm::Sha384);
    let ref_id = store_file(&ref_store, HashAlgorithm::Sha384, &data, &params).unwrap();
    let expected_manifest = manifest_of(&ref_store, &ref_id);
    let expected_lens: Vec<usize> = expected_manifest
        .chunks
        .iter()
        .map(|(_, len)| *len as usize)
        .collect();

    let mut cdc = ReaderCdc::new(ShortReader::new(&data, 13_337), config);
    let mut ranges = Vec::with_capacity(MAX_BATCH_CHUNKS);
    let mut actual_lens = Vec::new();
    let mut rebuilt = Vec::with_capacity(data.len());
    let mut windows = 0usize;
    let mut prev_compactions = 0usize;

    while let Some(buf) = cdc
        .cut_window_ranges(MAX_BATCH_CHUNKS, WINDOW_MAX_BYTES, &mut ranges)
        .unwrap()
    {
        windows += 1;
        assert!(!ranges.is_empty());
        for &(offset, len) in &ranges {
            let slice = &buf[offset..offset + len];
            actual_lens.push(len);
            rebuilt.extend_from_slice(slice);
        }
        let now_compactions = cdc.compaction_count();
        assert!(
            now_compactions <= prev_compactions + 1,
            "window {windows} compacted more than once ({prev_compactions} -> {now_compactions})"
        );
        prev_compactions = now_compactions;
    }

    assert_eq!(actual_lens, expected_lens);
    assert_eq!(rebuilt, data);
    assert!(
        cdc.compaction_count() <= windows,
        "compactions ({}) must not exceed window count ({windows})",
        cdc.compaction_count()
    );
    assert!(
        cdc.compaction_count() <= 3,
        "12 MiB stream with 9 MiB window buffer should compact at most 3 times, got {}",
        cdc.compaction_count()
    );
}

#[test]
fn store_file_reader_window_parity_boundaries_non_send_and_non_sync() {
    let params = ChunkerParams::default();
    let threshold = CHUNK_THRESHOLD as usize;

    // 1. Threshold boundaries: CHUNK_THRESHOLD - 1, CHUNK_THRESHOLD, CHUNK_THRESHOLD + 1.
    for len in [threshold - 1, threshold, threshold + 1] {
        let data = filler(len);
        let slice_store = MemoryStore::new(HashAlgorithm::Sha384);
        let reader_store = NonSyncCountingStore::new(HashAlgorithm::Sha384);

        let expected_id = store_file(&slice_store, HashAlgorithm::Sha384, &data, &params).unwrap();
        let reader = NonSendReader {
            inner: Rc::new(RefCell::new(ShortReader::new(&data, 8_191))),
        };
        let (actual_id, actual_len) =
            store_file_reader(&reader_store, HashAlgorithm::Sha384, reader, &params).unwrap();

        assert_eq!(actual_id, expected_id, "len={len}");
        assert_eq!(actual_len, len as u64, "len={len}");
        assert_eq!(
            reader_store.get(&actual_id).unwrap(),
            slice_store.get(&expected_id).unwrap(),
            "encoded object mismatch for len={len}"
        );
        assert_eq!(read_file(&reader_store, &actual_id).unwrap(), data);
    }

    // 2. Single-chunk file at CHUNK_THRESHOLD with large max_size uses direct put.
    let single_chunk_params = ChunkerParams {
        min: 1 << 20,
        avg: 1 << 20,
        max: 4 << 20,
        normalization: 1,
    };
    let one_mib = filler(threshold);
    let slice_store = MemoryStore::new(HashAlgorithm::Sha384);
    let expected_id = store_file(
        &slice_store,
        HashAlgorithm::Sha384,
        &one_mib,
        &single_chunk_params,
    )
    .unwrap();
    let counting = NonSyncCountingStore::new(HashAlgorithm::Sha384);
    let (reader_id, reader_len) = store_file_reader(
        &counting,
        HashAlgorithm::Sha384,
        ShortReader::new(&one_mib, 16_384),
        &single_chunk_params,
    )
    .unwrap();
    assert_eq!(reader_id, expected_id);
    assert_eq!(reader_len, threshold as u64);
    assert_eq!(
        counting.reclaim_calls.get(),
        0,
        "single-chunk file must use direct store.put instead of batch reclaim"
    );
    assert_eq!(
        counting.put_calls.get(),
        2,
        "single-chunk file must call direct put for chunk + manifest"
    );

    // 3. Multi-window stream (> 9 MiB) with !Send reader, !Sync store, and dedup re-ingest.
    let large = filler(10 * MIB + 19_457);
    let mut edited = large.clone();
    edited[3 * MIB..3 * MIB + 4_096].fill(0xA5);

    let slice_store = MemoryStore::new(HashAlgorithm::Sha384);
    let orig_expected = store_file(&slice_store, HashAlgorithm::Sha384, &large, &params).unwrap();
    let edit_expected = store_file(&slice_store, HashAlgorithm::Sha384, &edited, &params).unwrap();

    let reader_store = NonSyncCountingStore::new(HashAlgorithm::Sha384);
    let orig_reader = NonSendReader {
        inner: Rc::new(RefCell::new(ShortReader::new(&large, 32_771))),
    };
    let (orig_id, orig_len) =
        store_file_reader(&reader_store, HashAlgorithm::Sha384, orig_reader, &params).unwrap();
    assert_eq!(orig_id, orig_expected);
    assert_eq!(orig_len, large.len() as u64);

    let edit_reader = NonSendReader {
        inner: Rc::new(RefCell::new(ShortReader::new(&edited, 32_771))),
    };
    let (edit_id, edit_len) =
        store_file_reader(&reader_store, HashAlgorithm::Sha384, edit_reader, &params).unwrap();
    assert_eq!(edit_id, edit_expected);
    assert_eq!(edit_len, edited.len() as u64);
    assert_eq!(
        reader_store.get(&edit_id).unwrap(),
        slice_store.get(&edit_expected).unwrap()
    );
    assert_eq!(read_file(&reader_store, &edit_id).unwrap(), edited);
}

#[test]
fn reader_cdc_progressive_buffer_growth_stops_at_eof_for_small_streams() {
    let params = ChunkerParams::default();
    let config = CdcConfig::from_params(&params).unwrap();

    // 64 KiB stream must stay at 64 KiB without doubling or allocating 9 MiB.
    let small = filler(64 << 10);
    let mut small_cdc = ReaderCdc::new(ShortReader::new(&small, 16 << 10), config);
    let mut ranges = Vec::with_capacity(MAX_BATCH_CHUNKS);
    let _ = small_cdc
        .cut_window_ranges(MAX_BATCH_CHUNKS, WINDOW_MAX_BYTES, &mut ranges)
        .unwrap();
    assert!(
        small_cdc.buffer_len() <= 64 << 10,
        "64 KiB stream over-allocated buffer to {} bytes",
        small_cdc.buffer_len()
    );

    // 1 MiB stream (CHUNK_THRESHOLD) must stay at 1 MiB without allocating 9 MiB.
    let one_mib = filler(MIB);
    let mut one_mib_cdc = ReaderCdc::new(ShortReader::new(&one_mib, 64 << 10), config);
    ranges.clear();
    let mut total_bytes = 0usize;
    while let Some(buf) = one_mib_cdc
        .cut_window_ranges(MAX_BATCH_CHUNKS, WINDOW_MAX_BYTES, &mut ranges)
        .unwrap()
    {
        for &(offset, len) in &ranges {
            total_bytes += buf[offset..offset + len].len();
        }
    }
    assert_eq!(total_bytes, one_mib.len());
    assert!(
        one_mib_cdc.buffer_len() <= MIB,
        "1 MiB stream over-allocated buffer to {} bytes",
        one_mib_cdc.buffer_len()
    );
}

#[test]
fn store_file_reader_double_buffered_error_paths_cancel_in_flight_cleanly() {
    struct FailAfterReader<'a> {
        data: &'a [u8],
        pos: usize,
        fail_at: usize,
    }

    impl io::Read for FailAfterReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.fail_at {
                return Err(io::Error::other("injected mid-stream read error"));
            }
            let remaining = (self.fail_at - self.pos).min(self.data.len() - self.pos);
            let n = remaining.min(buf.len()).min(64 << 10);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    struct FailOnFlushStore {
        inner: MemoryStore,
        fail_on_batch: usize,
        batches: Cell<usize>,
    }

    impl ObjectStore for FailOnFlushStore {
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
            objects: Vec<PreparedObject>,
        ) -> Result<(Vec<ObjectId>, Vec<Vec<u8>>), KernelError> {
            let n = self.batches.get() + 1;
            self.batches.set(n);
            if n == self.fail_on_batch {
                return Err(KernelError::Io(io::Error::other(
                    "injected store batch flush error",
                )));
            }
            self.inner.put_prepared_batch_reclaim(objects)
        }
    }

    let params = ChunkerParams::default();
    // 20 MiB spans 3 windows (> 9 MiB) so an in-flight hashing job is active
    // both during window 2 reads and during window 1 flush.
    let data = filler(20 * MIB + 7_777);

    // 1. io::Read error while window 1 is hashing in flight.
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let failing_reader = FailAfterReader {
        data: &data,
        pos: 0,
        fail_at: 11 * MIB,
    };
    let err = store_file_reader(&store, HashAlgorithm::Sha384, failing_reader, &params)
        .expect_err("mid-stream io::Read error must fail store_file_reader");
    assert!(matches!(err, KernelError::Io(_)));

    // 2. ObjectStore flush error while window 2 is hashing in flight.
    let failing_store = FailOnFlushStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        fail_on_batch: 1,
        batches: Cell::new(0),
    };
    let err = store_file_reader(
        &failing_store,
        HashAlgorithm::Sha384,
        ShortReader::new(&data, 64 << 10),
        &params,
    )
    .expect_err("store batch flush error must fail store_file_reader");
    assert!(matches!(err, KernelError::Io(_)));

    // 3. Subsequent valid multi-window call succeeds cleanly on the same global pool.
    let ok_store = MemoryStore::new(HashAlgorithm::Sha384);
    let ref_store = MemoryStore::new(HashAlgorithm::Sha384);
    let expected = store_file(&ref_store, HashAlgorithm::Sha384, &data, &params).unwrap();
    let (actual, len) = store_file_reader(
        &ok_store,
        HashAlgorithm::Sha384,
        ShortReader::new(&data, 64 << 10),
        &params,
    )
    .unwrap();
    assert_eq!(actual, expected);
    assert_eq!(len, data.len() as u64);
}
